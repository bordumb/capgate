//! End-to-end acceptance and negative-control verification for `EE Spec 0006`:
//! 1. Multi-UID `RunnerUidPool` isolation, `PoolExhausted` refusal, `require_enforced` fail-closed
//!    host gating, quarantine-before-reuse (`Draining -> Quarantined` under fault injection),
//!    and cross-replica PostgreSQL fleet tombstone kill-switches (including `Hop.version = 3`
//!    `TombstoneDependency` revocations immediately cutting off open handles with `EACCES`).
//! 2. Two-tenant (`tenants/acme`, `tenants/globex`), multi-adapter (`namespace_id = 1, 2, 7`)
//!    compliance redaction via `capgate-ee audit export-redacted` with strict TOML/JSON
//!    `RedactionPolicy`, multi-encoding vault secret + API-key + PII scrubbing, and negative
//!    controls (unknown policy keys rejected fail-closed; disabled detector caught by scanner).
//! 3. Pure Apache-2.0 offline counsel verification via standalone `capgate verify-receipt
//!    --redacted --require-final-anchor --witness-proof` and `capgate audit explain --redacted`.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use capgate_crypto::{KeyPair, ValidatedEpoch, random_object_id};
use capgate_ee_broker::{
    AuthInjectionScheme, HttpBrokerRequest, NAMESPACE_HTTP_BROKER, NAMESPACE_TREASURY_CREDIT,
    PinnedServiceRoute, SecretValue, SecretlessHttpBrokerAdapter, SecretlessVault,
    TREASURY_ISSUE_CREDIT_OP_BIT, TreasuryCreditAdapter, TreasuryCreditCall,
};
use capgate_ee_postgres::{EphemeralPostgresCluster, PostgresStateBackend, PostgresTlsMode};
use capgate_ee_sessions::{
    FleetSessionSupervisor, HostModeVerdict, MultiUidRunnerSupervisor, OidcAssertionClaims,
    OidcIssuerPolicy, RealHostRunnerOps, RoleCeiling, RunnerAdmitParams, RunnerHandleError,
    RunnerIsolationOps, RunnerUidPool, SessionDirPaths, SessionStatus, UidSlotState,
    mint_signed_oidc_assertion,
};
use capgate_ee_siem::{RedactionPolicy, ScrubDetectorConfig, scan_archive_for_disclosures};
use capgate_ee_witness::MerkleWitnessService;
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, MAX_QUOTA_SLOTS, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ParsedRecord,
    ProfileId, QuotaLimit, RecordDomain, ResourceScope, SCHEMA_VERSION_V2, SuiteId, TypedToolCall,
    parse_lower_hex, to_hex,
};
use capgate_runtime::{AnchoredClock, EvaluatorBackend, Gateway, WorkspaceExecutor};
use capgate_sdk::{
    ActionStream, CustodyEpochInput, GrantV2Params, Provisioning, attenuate_grant_v2,
    build_adapter_call_v2, extract_chain_dependencies, init_custody_dir, mint_root_grant_v2,
    mint_root_grant_v3, save_public_key, sign_revoke_submission, sign_typed_action,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HTTP_GET_OP_BIT: u8 = 0;
const HTTP_POST_OP_BIT: u8 = 1;

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let id = random_object_id().expect("random id");
        let dir =
            std::env::temp_dir().join(format!("cg-ee06-{prefix}-{}", &to_hex(id.as_bytes())[..12]));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ee_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate-ee")
}

fn build_oss_capgate_bin() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("repo root");
    let st = Command::new("cargo")
        .args(["build", "--offline", "--locked", "-p", "capgate-cli"])
        .current_dir(root_dir)
        .status()
        .expect("build pure Apache-2.0 capgate-cli");
    assert!(st.success(), "building OSS capgate-cli failed");
    root_dir.join("target/debug/capgate")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix time")
        .as_secs()
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write test file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

struct FaultableRunnerOps {
    inner: RealHostRunnerOps,
    fail_unmount: Arc<AtomicBool>,
    fail_uid_sweep: Arc<AtomicBool>,
}

impl FaultableRunnerOps {
    fn linux_enforced() -> (Self, Arc<AtomicBool>, Arc<AtomicBool>) {
        let fail_unmount = Arc::new(AtomicBool::new(false));
        let fail_uid_sweep = Arc::new(AtomicBool::new(false));
        let ops = Self {
            inner: RealHostRunnerOps::with_probe("linux", true, true),
            fail_unmount: Arc::clone(&fail_unmount),
            fail_uid_sweep: Arc::clone(&fail_uid_sweep),
        };
        (ops, fail_unmount, fail_uid_sweep)
    }
}

impl RunnerIsolationOps for FaultableRunnerOps {
    fn host_mode_verdict(
        &self,
        require_enforced: bool,
    ) -> Result<HostModeVerdict, capgate_runtime::RuntimeError> {
        self.inner.host_mode_verdict(require_enforced)
    }

    fn prepare_session_dirs(
        &self,
        runtime_root: &Path,
        session_id: ObjectId,
        uid: u32,
    ) -> Result<SessionDirPaths, capgate_runtime::RuntimeError> {
        self.inner
            .prepare_session_dirs(runtime_root, session_id, uid)
    }

    fn verify_unmount(&self, mount_dir: &Path, uid: u32) -> Result<(), String> {
        if self.fail_unmount.load(Ordering::SeqCst) {
            return Err(format!("injected busy mount at {}", mount_dir.display()));
        }
        self.inner.verify_unmount(mount_dir, uid)
    }

    fn sweep_uid_processes(&self, uid: u32) -> Result<(), String> {
        if self.fail_uid_sweep.load(Ordering::SeqCst) {
            return Err(format!("injected lingering process under uid {uid}"));
        }
        self.inner.sweep_uid_processes(uid)
    }

    fn wipe_scratch_dir(&self, scratch_dir: &Path) -> Result<(), String> {
        self.inner.wipe_scratch_dir(scratch_dir)
    }
}

struct RunnerFixture {
    dep: Deployment,
    epoch: ValidatedEpoch,
    root: KeyPair,
    gw: KeyPair,
    oidc_issuer: KeyPair,
    oidc_kid_name: CanonicalName,
    oidc_policy: OidcIssuerPolicy,
    now: u64,
}

fn setup_runner_fixture(pg_url: &str, aud: &str) -> RunnerFixture {
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("root key");
    let gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("gw key");
    let oidc_issuer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("oidc issuer key");
    let dep = Deployment {
        audience: CanonicalName::parse(aud).expect("aud"),
        workspace: random_object_id().expect("ws id"),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 300,
        valid_until: now + 86_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .expect("build epoch");
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 86_400)
        .expect("provision postgres");
    let mut ceilings = BTreeMap::new();
    let mut ns = BTreeSet::new();
    ns.insert(NAMESPACE_FILESYSTEM);
    let ceiling = RoleCeiling::new(
        ns,
        vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").expect("src scope")],
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask(),
        3_600,
        [None; MAX_QUOTA_SLOTS],
    )
    .expect("role ceiling");
    ceilings.insert(CanonicalName::parse("runner-agent").expect("role"), ceiling);
    let oidc_kid_name = CanonicalName::parse("idp-key-1").expect("kid name");
    let mut issuer_keys = BTreeMap::new();
    issuer_keys.insert(oidc_kid_name.clone(), oidc_issuer.public_key());
    let oidc_policy = OidcIssuerPolicy::new(
        "https://idp.enterprise.example".to_owned(),
        dep.audience.clone(),
        3_600,
        issuer_keys,
        ceilings,
    )
    .expect("oidc policy");
    RunnerFixture {
        dep,
        epoch,
        root,
        gw,
        oidc_issuer,
        oidc_kid_name,
        oidc_policy,
        now,
    }
}

fn mint_oidc_for_leaf(fx: &RunnerFixture, sub: &str, leaf_kid: [u8; 32]) -> String {
    let subject = CanonicalName::parse(sub).expect("sub");
    let roles = [CanonicalName::parse("runner-agent").expect("role")];
    let claims = OidcAssertionClaims {
        issuer_key_id: &fx.oidc_kid_name,
        issuer: "https://idp.enterprise.example",
        subject: &subject,
        audience: fx.dep.audience.as_str(),
        leaf_kid: &leaf_kid,
        roles: &roles,
        issued_at: fx.now - 5,
        not_before: fx.now - 5,
        expires_at: fx.now + 1_800,
    };
    mint_signed_oidc_assertion(&fx.oidc_issuer, &claims).expect("mint oidc")
}

fn mint_runner_leaf_and_token(fx: &RunnerFixture, sub: &str) -> (KeyPair, Vec<u8>, String) {
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf key");
    let chain = mint_root_grant_v2(
        &fx.root,
        &leaf.public_key(),
        fx.dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").expect("src"),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::ListDirectory.required_mask(),
            can_delegate: false,
            not_before: fx.now - 30,
            exp: fx.now + 1_800,
        },
    )
    .expect("mint leaf chain");
    let token = mint_oidc_for_leaf(fx, sub, leaf.kid());
    (leaf, chain, token)
}

fn read_only_admit<'a>(
    fx: &'a RunnerFixture,
    sub: &str,
    chain: &'a [u8],
    token: &'a str,
    require_enforced: bool,
) -> RunnerAdmitParams<'a> {
    RunnerAdmitParams::read_only(
        &fx.dep,
        CanonicalName::parse("repo-main").expect("ws"),
        CanonicalName::parse(sub).expect("sub"),
        chain,
        token,
        fx.now + 900,
        require_enforced,
    )
    .expect("admit params")
}

#[test]
fn runner_uid_pool_validation_and_enforced_host_fail_closed() {
    assert!(RunnerUidPool::new(0, 61005, 1000).is_err());
    assert!(RunnerUidPool::new(61005, 61001, 1000).is_err());
    assert!(RunnerUidPool::new(61000, 61010, 61005).is_err());
    assert!(RunnerUidPool::new(61000, 61010, 0).is_err());
    assert!(RunnerUidPool::new(61000, 66000, 1000).is_err());
    let pool = RunnerUidPool::new(61001, 61004, 1000).expect("valid pool");
    assert_eq!(pool.capacity(), 4);

    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("host-gate");
    let fx = setup_runner_fixture(pg.connection_string(), "runner-host-gate");
    let non_linux_ops = Arc::new(RealHostRunnerOps::with_probe("macos", false, true));
    let sup = MultiUidRunnerSupervisor::initialize_with_ops(
        pg.connection_string(),
        PostgresTlsMode::DisableLoopbackOnly,
        CanonicalName::parse("runner-mac").expect("host"),
        pool,
        tmp.path().join("run"),
        fx.oidc_policy.clone(),
        non_linux_ops,
    )
    .expect("init supervisor");
    let (_leaf, chain, token) = mint_runner_leaf_and_token(&fx, "agent-enforced");
    let err = sup
        .admit(
            read_only_admit(&fx, "agent-enforced", &chain, &token, true),
            fx.now,
        )
        .expect_err("require_enforced on macOS must fail closed");
    assert!(
        err.to_string().contains("Linux FUSE"),
        "unexpected error: {err}"
    );
}

#[test]
fn multi_uid_isolation_pool_exhaustion_and_quarantine_before_reuse() {
    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("uid-pool");
    let fx = setup_runner_fixture(pg.connection_string(), "runner-isolation");
    let pool = RunnerUidPool::new(61001, 61002, 501).expect("2-slot pool");
    let (ops, fail_unmount, fail_uid_sweep) = FaultableRunnerOps::linux_enforced();
    let sup = MultiUidRunnerSupervisor::initialize_with_ops(
        pg.connection_string(),
        PostgresTlsMode::DisableLoopbackOnly,
        CanonicalName::parse("runner-vm-01").expect("host"),
        pool,
        tmp.path().join("run"),
        fx.oidc_policy.clone(),
        Arc::new(ops),
    )
    .expect("init supervisor");

    let (_l1, c1, t1) = mint_runner_leaf_and_token(&fx, "agent-1");
    let (_l2, c2, t2) = mint_runner_leaf_and_token(&fx, "agent-2");
    let (_l3, c3, t3) = mint_runner_leaf_and_token(&fx, "agent-3");
    assert!(
        sup.admit(read_only_admit(&fx, "agent-1", &c1, &t2, true), fx.now)
            .is_err(),
        "mismatched OIDC cnf.kid must fail closed"
    );

    let s1 = sup
        .admit(read_only_admit(&fx, "agent-1", &c1, &t1, true), fx.now)
        .expect("admit s1");
    let s2 = sup
        .admit(read_only_admit(&fx, "agent-2", &c2, &t2, true), fx.now)
        .expect("admit s2");
    assert_eq!(s1.leased_uid, 61001);
    assert_eq!(s2.leased_uid, 61002);
    assert_ne!(s1.mount_dir, s2.mount_dir);
    assert!(!s1.mount_contract.allow_other());
    assert!(s1.mount_contract.seccomp_unotify());
    assert_eq!(s1.mount_contract.mode(), EnforcementMode::Enforced);

    let exhausted = sup
        .admit(read_only_admit(&fx, "agent-3", &c3, &t3, true), fx.now)
        .expect_err("pool must refuse 3rd concurrent session");
    assert!(exhausted.to_string().contains("PoolExhausted"));

    // Fault-inject lingering process + busy mount on UID 61001 -> Draining -> Quarantined!
    fail_unmount.store(true, Ordering::SeqCst);
    fail_uid_sweep.store(true, Ordering::SeqCst);
    let q_out = sup
        .teardown_authorized(&fx.dep, s1.session_id, &fx.root, fx.now + 1)
        .expect("teardown s1");
    assert!(
        matches!(q_out.slot_state, UidSlotState::Quarantined { ref reason, .. }
            if reason.contains("unmount:") && reason.contains("uid_sweep:")),
        "expected Quarantined slot with both fault reasons, got {:?}",
        q_out.slot_state
    );
    assert!(s1.handle_gate.check_open_handle().is_err());
    assert_eq!(sup.status().expect("status").quarantined_count(), 1);
    assert!(
        sup.admit(read_only_admit(&fx, "agent-3", &c3, &t3, true), fx.now + 2)
            .is_err(),
        "quarantined UID 61001 must never be leased to a new session"
    );

    // Clear faults, release UID 61002 -> s3 gets 61002 (never 61001); remediate 61001 -> Available.
    fail_unmount.store(false, Ordering::SeqCst);
    fail_uid_sweep.store(false, Ordering::SeqCst);
    let ok_out = sup
        .teardown_authorized(&fx.dep, s2.session_id, &fx.root, fx.now + 3)
        .expect("teardown s2");
    assert_eq!(ok_out.slot_state, UidSlotState::Available);
    let s3 = sup
        .admit(read_only_admit(&fx, "agent-3", &c3, &t3, true), fx.now + 4)
        .expect("admit s3");
    assert_eq!(s3.leased_uid, 61002);
    let rem = sup
        .remediate_quarantined_uid(61001, fx.now + 5)
        .expect("remediate 61001");
    assert_eq!(rem, UidSlotState::Available);
    assert_eq!(
        sup.status()
            .expect("status after remediate")
            .quarantined_count(),
        0
    );
}

fn mint_kill_switch_chains(
    fx: &RunnerFixture,
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, KeyPair, KeyPair) {
    let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").expect("src");
    let mask =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    let parent_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("parent a");
    let leaf_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf a");
    let parent_a_chain = mint_root_grant_v2(
        &fx.root,
        &parent_a.public_key(),
        fx.dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask,
            can_delegate: true,
            not_before: fx.now - 30,
            exp: fx.now + 1_800,
        },
    )
    .expect("parent_a chain");
    let chain_a = attenuate_grant_v2(
        &parent_a,
        &parent_a_chain,
        &leaf_a.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask,
            can_delegate: false,
            not_before: fx.now - 20,
            exp: fx.now + 1_500,
        },
    )
    .expect("chain_a");

    let branch_x = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("branch x");
    let branch_x_chain = mint_root_grant_v2(
        &fx.root,
        &branch_x.public_key(),
        fx.dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask,
            can_delegate: false,
            not_before: fx.now - 30,
            exp: fx.now + 1_800,
        },
    )
    .expect("branch_x chain");
    let (deps_bx, _) =
        extract_chain_dependencies(&[(&branch_x_chain, None)], &fx.dep).expect("deps bx");
    let leaf_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf b");
    let chain_b = mint_root_grant_v3(
        &fx.root,
        &leaf_b.public_key(),
        fx.dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask,
            can_delegate: false,
            not_before: fx.now - 20,
            exp: fx.now + 1_500,
        },
        deps_bx,
    )
    .expect("chain_b");
    (
        parent_a_chain,
        chain_a,
        branch_x_chain,
        chain_b,
        leaf_a,
        leaf_b,
    )
}

#[test]
fn fleet_tombstone_kill_switch_cross_replica_and_v3_dependency() {
    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("kill-switch");
    let fx = setup_runner_fixture(pg.connection_string(), "runner-kill-switch");
    let pool = RunnerUidPool::new(62001, 62004, 501).expect("4-slot pool");
    let (ops, _, _) = FaultableRunnerOps::linux_enforced();
    let sup = MultiUidRunnerSupervisor::initialize_with_ops(
        pg.connection_string(),
        PostgresTlsMode::DisableLoopbackOnly,
        CanonicalName::parse("runner-vm-02").expect("host"),
        pool,
        tmp.path().join("run"),
        fx.oidc_policy.clone(),
        Arc::new(ops),
    )
    .expect("init supervisor");

    let (parent_a_chain, chain_a, branch_x_chain, chain_b, leaf_a, leaf_b) =
        mint_kill_switch_chains(&fx);
    let (leaf_c, chain_c, tok_c) = mint_runner_leaf_and_token(&fx, "agent-c");
    let tok_a = mint_oidc_for_leaf(&fx, "agent-a", leaf_a.kid());
    let tok_b = mint_oidc_for_leaf(&fx, "agent-b", leaf_b.kid());

    let sa = sup
        .admit(
            read_only_admit(&fx, "agent-a", &chain_a, &tok_a, true),
            fx.now,
        )
        .expect("admit a");
    let sb = sup
        .admit(
            read_only_admit(&fx, "agent-b", &chain_b, &tok_b, true),
            fx.now,
        )
        .expect("admit b");
    let sc = sup
        .admit(
            read_only_admit(&fx, "agent-c", &chain_c, &tok_c, true),
            fx.now,
        )
        .expect("admit c");
    assert!(sa.handle_gate.check_open_handle().is_ok());
    assert!(sb.handle_gate.check_open_handle().is_ok());
    assert!(sc.handle_gate.check_open_handle().is_ok());

    // Submit revocations on a second PostgresStateBackend gateway replica!
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(&ws_dir).expect("ws dir");
    let replica_b = PostgresStateBackend::connect_replica(pg.connection_string(), fx.dep.clone())
        .expect("connect replica b");
    let exec_b = WorkspaceExecutor::open(&ws_dir, EnforcementMode::Cooperative, "replica-b")
        .expect("exec b");
    let mut gw_b = Gateway::with_backend(
        replica_b,
        EvaluatorBackend::ReferenceRust,
        fx.gw,
        exec_b,
        AnchoredClock::from_system_checked(0).expect("clock"),
    )
    .expect("gw b");
    let rev_a = sign_revoke_submission(&parent_a_chain, 0, &fx.root, fx.epoch.policy(), fx.now + 1)
        .expect("sign rev a");
    let rev_bx =
        sign_revoke_submission(&branch_x_chain, 0, &fx.root, fx.epoch.policy(), fx.now + 1)
            .expect("sign rev bx");
    assert_eq!(
        gw_b.submit_revoke(&rev_a)
            .expect("submit rev a")
            .decision
            .decision,
        DecisionKind::RevokedAck
    );
    assert_eq!(
        gw_b.submit_revoke(&rev_bx)
            .expect("submit rev bx")
            .decision
            .decision,
        DecisionKind::RevokedAck
    );

    // Runner polls fleet revocations -> Session A and v3-dependent Session B cut off with EACCES!
    let poll = sup
        .poll_fleet_revocations(&fx.dep, fx.now + 3)
        .expect("poll revocations");
    assert!(poll.checked_to_index >= 2);
    assert_eq!(poll.revoked_sessions.len(), 2);
    assert_eq!(
        sa.handle_gate.check_open_handle().unwrap_err(),
        RunnerHandleError::RevokedEacces {
            session_id: sa.session_id,
            uid: sa.leased_uid
        }
    );
    assert_eq!(
        sb.handle_gate.check_open_handle().unwrap_err().errno(),
        RunnerHandleError::POSIX_EACCES
    );
    assert!(
        sc.handle_gate.check_open_handle().is_ok(),
        "unaffected sibling session C must stay active"
    );

    let fleet_sup = FleetSessionSupervisor::initialize(pg.connection_string()).expect("fleet sup");
    let insp_a = fleet_sup
        .inspect_session(&fx.dep, sa.session_id, &fx.root, fx.now + 4)
        .expect("inspect a");
    let insp_b = fleet_sup
        .inspect_session(&fx.dep, sb.session_id, &fx.root, fx.now + 4)
        .expect("inspect b");
    let insp_c = fleet_sup
        .inspect_session(&fx.dep, sc.session_id, &leaf_c, fx.now + 4)
        .expect("inspect c");
    assert_eq!(insp_a.status(), SessionStatus::Revoked);
    assert!(insp_a.terminated_by_revocation());
    assert_eq!(insp_b.status(), SessionStatus::Revoked);
    assert!(insp_b.terminated_by_revocation());
    assert_eq!(insp_c.status(), SessionStatus::Active);
    assert!(!insp_c.terminated_by_revocation());
}

struct MultiTenantWorkloadResult {
    dep: Deployment,
    custody_dir: PathBuf,
    anchor_path: PathBuf,
    witness_proof_path: PathBuf,
    witness_pub_path: PathBuf,
    vault_config_path: PathBuf,
    vault: SecretlessVault,
}

fn spawn_loopback_ok_http_server(expected_requests: usize) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
    let addr = listener.local_addr().expect("local addr").to_string();
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        for _ in 0..expected_requests {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.read(&mut buf);
                let body = r#"{"status":"ok"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });
    (addr, handle)
}

fn build_test_vault_and_file(
    tmp_dir: &Path,
    secret: &str,
    host_port: &str,
) -> (SecretlessVault, PathBuf) {
    let mut vault = SecretlessVault::new();
    vault
        .insert_secret(
            CanonicalName::parse("acme-api-key").expect("sec id"),
            SecretValue::new(secret.as_bytes().to_vec()).expect("sec val"),
        )
        .expect("insert secret");
    vault
        .register_route(
            PinnedServiceRoute::new(
                NAMESPACE_HTTP_BROKER,
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "tenants").expect("route"),
                host_port,
                "/v1",
                AuthInjectionScheme::BearerToken,
                CanonicalName::parse("acme-api-key").expect("sec id"),
            )
            .expect("pinned route"),
        )
        .expect("register http route");
    vault
        .register_route(
            PinnedServiceRoute::new(
                NAMESPACE_TREASURY_CREDIT,
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "ledgers").expect("route"),
                host_port,
                "/v1",
                AuthInjectionScheme::BearerToken,
                CanonicalName::parse("acme-api-key").expect("sec id"),
            )
            .expect("pinned route"),
        )
        .expect("register treasury route");
    let vault_cfg_path = tmp_dir.join("vault.json");
    write_private_file(
        &vault_cfg_path,
        json!({
            "secrets": [{ "id": "acme-api-key", "value": secret }],
            "routes": [
                {
                    "namespace_id": NAMESPACE_HTTP_BROKER,
                    "prefix": "tenants",
                    "match_mode": "prefix",
                    "host_port": host_port,
                    "base_path": "/v1",
                    "scheme": "bearer",
                    "secret_id": "acme-api-key"
                },
                {
                    "namespace_id": NAMESPACE_TREASURY_CREDIT,
                    "prefix": "ledgers",
                    "match_mode": "prefix",
                    "host_port": host_port,
                    "base_path": "/v1",
                    "scheme": "bearer",
                    "secret_id": "acme-api-key"
                }
            ]
        })
        .to_string()
        .as_bytes(),
    );
    (vault, vault_cfg_path)
}

fn submit_fs_workload(
    gw: &mut Gateway<PostgresStateBackend>,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    root: &KeyPair,
    vault_secret: &str,
    now: u64,
) {
    let fs_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("fs leaf");
    let fs_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            root,
            &fs_leaf.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "tenants").expect("t"),
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: CallOperation::ReadFile.required_mask()
                    | CallOperation::WriteFile.required_mask()
                    | CallOperation::ListDirectory.required_mask(),
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3_600,
            },
        )
        .expect("fs chain"),
    )
    .expect("decode fs chain");
    let mut fs_stream = ActionStream::new(fs_chain, &fs_leaf, 1).expect("fs stream");
    let url_encoded_secret = "vlt_super_secret_987654321%21";
    let b64_secret = STANDARD.encode(vault_secret.as_bytes());
    let b64url_secret = URL_SAFE_NO_PAD.encode(vault_secret.as_bytes());
    let hex_secret = to_hex(vault_secret.as_bytes());
    let calls = vec![
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "tenants/acme/docs/public.txt").expect("r1"),
            None,
        )
        .expect("c1"),
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "tenants/acme/docs/notes.txt").expect("w1"),
            Some(format!(
                "token=sk_live_acme_99999999 email=alice@acme.example url={url_encoded_secret} b64={b64_secret}"
            )),
        )
        .expect("c2"),
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "tenants/acme/items/ghp_1234567890abcdef1234")
                .expect("r2"),
            None,
        )
        .expect("c3"),
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "tenants/acme/records/user-ssn-123-45-6789")
                .expect("r3"),
            None,
        )
        .expect("c4"),
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, &format!("tenants/acme/encoded/{hex_secret}"))
                .expect("r4"),
            None,
        )
        .expect("c5"),
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(
                MatchMode::Exact,
                &format!("tenants/acme/encoded/{b64url_secret}"),
            )
            .expect("r5"),
            None,
        )
        .expect("c6"),
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "tenants/globex/secrets/plan.txt").expect("r6"),
            None,
        )
        .expect("c7"),
    ];
    for call in calls {
        let sub = fs_stream
            .sign_next(epoch.policy(), now_unix(), call)
            .expect("sign fs");
        let res = gw.submit_action(&sub).expect("submit fs");
        fs_stream.observe_decision(&res.decision);
    }
}

fn submit_adapter_workloads(
    gw: &mut Gateway<PostgresStateBackend>,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    root: &KeyPair,
    now: u64,
) {
    // Namespace 2 (HTTP): clean acme GET + globex POST (with PAN & AKIA!).
    let http_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("http leaf");
    let http_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            root,
            &http_leaf.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_HTTP_BROKER,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "tenants")
                    .expect("http"),
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: (1u64 << HTTP_GET_OP_BIT) | (1u64 << HTTP_POST_OP_BIT),
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3_600,
            },
        )
        .expect("http chain"),
    )
    .expect("decode http chain");
    let acme_get = build_adapter_call_v2(
        SuiteId::HybridEd25519MlDsa65,
        NAMESPACE_HTTP_BROKER,
        HTTP_GET_OP_BIT,
        ResourceScope::parse_resource(MatchMode::Exact, "tenants/acme/api/status").expect("s"),
        None,
        HttpBrokerRequest::new(1, Vec::new())
            .expect("acme get req")
            .encode(),
    )
    .expect("acme get");
    let globex_post = build_adapter_call_v2(
        SuiteId::HybridEd25519MlDsa65,
        NAMESPACE_HTTP_BROKER,
        HTTP_POST_OP_BIT,
        ResourceScope::parse_resource(MatchMode::Exact, "tenants/globex/api/charge").expect("c"),
        None,
        HttpBrokerRequest::new(
            1,
            br#"{"pan":"4111-1111-1111-1111","key":"AKIA1234567890ABCDEF"}"#.to_vec(),
        )
        .expect("globex post req")
        .encode(),
    )
    .expect("globex post");
    let sub_h1 = sign_typed_action(
        &http_chain,
        &http_leaf,
        epoch.policy(),
        1,
        now_unix(),
        acme_get,
    )
    .expect("h1");
    let sub_h2 = sign_typed_action(
        &http_chain,
        &http_leaf,
        epoch.policy(),
        2,
        now_unix(),
        globex_post,
    )
    .expect("h2");
    let _ = gw.submit_action(&sub_h1).expect("submit h1");
    let _ = gw.submit_action(&sub_h2).expect("submit h2");

    // Namespace 7 (TreasuryCredit): acme credit (adapter body -> withheld!) + globex credit.
    let tr_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("tr leaf");
    let tr_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            root,
            &tr_leaf.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_TREASURY_CREDIT,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "ledgers")
                    .expect("tr"),
                excludes: Vec::new(),
                quotas: vec![QuotaLimit::new(0, 500, 10_000).expect("q")],
                mask: 1u64 << TREASURY_ISSUE_CREDIT_OP_BIT,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3_600,
            },
        )
        .expect("tr chain"),
    )
    .expect("decode tr chain");
    let tr_acme = build_adapter_call_v2(
        SuiteId::HybridEd25519MlDsa65,
        NAMESPACE_TREASURY_CREDIT,
        TREASURY_ISSUE_CREDIT_OP_BIT,
        ResourceScope::parse_resource(MatchMode::Exact, "ledgers/acme/usd/acct-1/inv-1")
            .expect("o1"),
        Some([0x11; 64]),
        TreasuryCreditCall::new(250, CanonicalName::parse("usd").expect("usd"), "acme-memo")
            .expect("tr acme body")
            .encode(),
    )
    .expect("tr acme");
    let tr_globex = build_adapter_call_v2(
        SuiteId::HybridEd25519MlDsa65,
        NAMESPACE_TREASURY_CREDIT,
        TREASURY_ISSUE_CREDIT_OP_BIT,
        ResourceScope::parse_resource(MatchMode::Exact, "ledgers/globex/usd/acct-2/inv-2")
            .expect("o2"),
        Some([0x22; 64]),
        TreasuryCreditCall::new(
            300,
            CanonicalName::parse("usd").expect("usd"),
            "globex-memo",
        )
        .expect("tr globex body")
        .encode(),
    )
    .expect("tr globex");
    let sub_t1 =
        sign_typed_action(&tr_chain, &tr_leaf, epoch.policy(), 1, now_unix(), tr_acme).expect("t1");
    let sub_t2 = sign_typed_action(
        &tr_chain,
        &tr_leaf,
        epoch.policy(),
        2,
        now_unix(),
        tr_globex,
    )
    .expect("t2");
    let _ = gw.submit_action(&sub_t1).expect("submit t1");
    let _ = gw.submit_action(&sub_t2).expect("submit t2");
}

fn seed_two_tenant_multi_adapter_workload(
    pg_url: &str,
    tmp_dir: &Path,
) -> MultiTenantWorkloadResult {
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("root");
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("gw");
    let gw_suite = gw_key.suite();
    let witness_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("witness");
    let dep = Deployment {
        audience: CanonicalName::parse("compliance-fleet").expect("aud"),
        workspace: random_object_id().expect("ws"),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root.public_key(),
        gateway: gw_key.public_key(),
        valid_from: now - 300,
        valid_until: now + 86_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .expect("epoch");
    let backend = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 86_400)
        .expect("provision");
    let ws_dir = tmp_dir.join("ws");
    fs::create_dir_all(ws_dir.join("tenants/acme/docs")).expect("acme docs");
    fs::create_dir_all(ws_dir.join("tenants/acme/items")).expect("acme items");
    fs::create_dir_all(ws_dir.join("tenants/acme/records")).expect("acme records");
    fs::create_dir_all(ws_dir.join("tenants/acme/encoded")).expect("acme encoded");
    fs::create_dir_all(ws_dir.join("tenants/globex/secrets")).expect("globex secrets");
    fs::write(ws_dir.join("tenants/acme/docs/public.txt"), b"hello acme").expect("public");
    fs::write(
        ws_dir.join("tenants/globex/secrets/plan.txt"),
        b"globex secret",
    )
    .expect("globex");

    let (mock_addr, mock_handle) = spawn_loopback_ok_http_server(4);
    let vault_secret = "vlt_super_secret_987654321!";
    let (vault, vault_config_path) = build_test_vault_and_file(tmp_dir, vault_secret, &mock_addr);
    let vault_arc = Arc::new(vault);
    let exec = WorkspaceExecutor::open(&ws_dir, EnforcementMode::Cooperative, "exec-compliance")
        .expect("exec");
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).expect("clock"),
    )
    .expect("gw");
    gw.register_adapter(Arc::new(SecretlessHttpBrokerAdapter::new(
        Arc::clone(&vault_arc),
        Duration::from_secs(5),
    )))
    .expect("register http adapter");
    gw.register_adapter(Arc::new(TreasuryCreditAdapter::new(
        Arc::clone(&vault_arc),
        Duration::from_secs(5),
    )))
    .expect("register treasury adapter");

    submit_fs_workload(&mut gw, &dep, &epoch, &root, vault_secret, now);
    submit_adapter_workloads(&mut gw, &dep, &epoch, &root, now);
    mock_handle.join().expect("mock http server");
    let _ = gw.append_checkpoint().expect("append checkpoint");

    let raw_jsonl = tmp_dir.join("raw-audit.jsonl");
    let raw_sidecar = tmp_dir.join("raw-sidecar.bin");
    gw.store()
        .export_bundle(&raw_jsonl, &raw_sidecar)
        .expect("export raw");
    let raw_lines: Vec<String> = fs::read_to_string(&raw_jsonl)
        .expect("read raw jsonl")
        .lines()
        .map(str::to_owned)
        .collect();
    let last_hex = raw_lines
        .last()
        .expect("last line")
        .strip_prefix("{\"record\":\"")
        .and_then(|s| s.strip_suffix("\"}"))
        .expect("hex record");
    let cp_bytes = parse_lower_hex(last_hex).expect("decode cp hex");
    let (dom, body, _) = ParsedRecord::peek_header(&cp_bytes).expect("cp header");
    assert_eq!(dom, RecordDomain::Checkpoint);
    let cp_common = ParsedRecord::peek_common(&body).expect("cp common");
    let cp_hash = capgate_crypto::digest_slot(gw_suite, DomainId::RecordDigest, &cp_bytes);
    let anchor_path = tmp_dir.join("checkpoint.anchor");
    write_private_file(
        &anchor_path,
        format!("{} {}\n", cp_common.log_index, to_hex(cp_hash.as_bytes())).as_bytes(),
    );

    let custody_dir = tmp_dir.join("custody");
    init_custody_dir(
        &dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 86_400,
        }],
        Some(anchor_path.as_path()),
        &custody_dir,
    )
    .expect("init custody dir");

    let witness = MerkleWitnessService::initialize(
        pg_url,
        CanonicalName::parse("witness-compliance").expect("wid"),
        "witness-tok",
    )
    .expect("init witness");
    witness
        .register_deployment(&dep, epoch.trust(), 3_600, now)
        .expect("register witness dep");
    witness
        .submit_checkpoint(&cp_bytes, now + 1)
        .expect("submit cp");
    let sealed = witness
        .seal_epoch(&witness_key, now + 1)
        .expect("seal witness");
    let proof_bytes = witness
        .load_inclusion_proof(&dep, Some(sealed.witness_epoch()))
        .expect("load witness proof");
    let witness_proof_path = tmp_dir.join("witness-proof.bin");
    let witness_pub_path = tmp_dir.join("witness.pub");
    write_private_file(&witness_proof_path, &proof_bytes);
    save_public_key(&witness_pub_path, &witness_key.public_key()).expect("save witness pub");

    let reloaded_vault =
        SecretlessVault::from_json_bytes(&fs::read(&vault_config_path).expect("read vault"))
            .expect("reload vault");
    MultiTenantWorkloadResult {
        dep,
        custody_dir,
        anchor_path,
        witness_proof_path,
        witness_pub_path,
        vault_config_path,
        vault: reloaded_vault,
    }
}

fn verify_pure_oss_counsel_bundle(dep_dir: &Path, wl: &MultiTenantWorkloadResult) {
    let oss_bin = build_oss_capgate_bin();
    let verify_out = Command::new(&oss_bin)
        .args([
            "verify-receipt",
            "--redacted",
            "--jsonl",
            dep_dir.join("records.jsonl").to_str().expect("jsonl"),
            "--sidecar",
            dep_dir.join("sidecar.bin").to_str().expect("sidecar"),
            "--omission-manifest",
            dep_dir
                .join("omission-manifest.json")
                .to_str()
                .expect("manifest"),
            "--trusted-history",
            wl.custody_dir.join("history.bin").to_str().expect("th"),
            "--effective-intervals",
            wl.custody_dir.join("intervals.txt").to_str().expect("iv"),
            "--anchor",
            wl.anchor_path.to_str().expect("anchor"),
            "--require-final-anchor",
            "--witness-proof",
            dep_dir.join("witness-proof.bin").to_str().expect("wp"),
            "--witness-key",
            wl.witness_pub_path.to_str().expect("wpub"),
            "--audience",
            wl.dep.audience.as_str(),
            "--workspace",
            &to_hex(wl.dep.workspace.as_bytes()),
        ])
        .output()
        .expect("run pure Apache-2.0 capgate verify-receipt");
    assert!(
        verify_out.status.success(),
        "OSS verify-receipt --redacted --witness-proof failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        verify_stdout.contains("DERIVED REDACTED REPORT VERIFIED")
            && verify_stdout.contains("disclosed_actions=1")
            && verify_stdout.contains("withheld_actions=10")
            && verify_stdout.contains("anchored=true"),
        "unexpected verify-receipt output: {verify_stdout}"
    );

    let explain_out = Command::new(&oss_bin)
        .args([
            "audit",
            "explain",
            dep_dir.to_str().expect("dep_dir"),
            "--trust",
            wl.custody_dir.to_str().expect("custody_dir"),
            "--witness-proof",
            dep_dir.join("witness-proof.bin").to_str().expect("wp"),
            "--witness-key",
            wl.witness_pub_path.to_str().expect("wpub"),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .expect("run pure Apache-2.0 capgate audit explain");
    assert!(
        explain_out.status.success(),
        "OSS audit explain failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&explain_out.stdout),
        String::from_utf8_lossy(&explain_out.stderr)
    );
    let explain_json: Value =
        serde_json::from_slice(&explain_out.stdout).expect("parse explain json");
    assert_eq!(explain_json["derived_redacted_report"], true);
}

#[test]
fn compliance_redaction_two_tenant_multi_adapter_and_oss_counsel_verification() {
    // Negative control 1: strict TOML/JSON RedactionPolicy rejects unknown keys fail-closed.
    assert!(
        RedactionPolicy::from_toml_str(
            "profile_name = \"external-counsel\"\nallowed_deployments = [\"*\"]\nunknown_typo = true\n"
        )
        .is_err()
    );
    assert!(
        RedactionPolicy::from_json_bytes(
            br#"{"profile_name":"external-counsel","allowed_deployments":["*"],"extra":1}"#
        )
        .is_err()
    );

    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("compliance-redact");
    let wl = seed_two_tenant_multi_adapter_workload(pg.connection_string(), tmp.path());

    let policy_toml = format!(
        r#"
profile_name = "external-counsel"
allowed_deployments = ["{}/{}"]
always_withhold_write_bodies = true
always_withhold_adapter_bodies = true

[[disclose_scopes]]
namespace_id = 1
match_mode = "prefix"
path = "tenants/acme"

[[disclose_scopes]]
namespace_id = 2
match_mode = "prefix"
path = "tenants/acme"

[[disclose_scopes]]
namespace_id = 7
match_mode = "prefix"
path = "ledgers/acme"

[scrub_detectors]
vault_secrets = true
api_keys = true
pii_email = true
pii_ssn = true
pii_pan = true
"#,
        wl.dep.audience.as_str(),
        to_hex(wl.dep.workspace.as_bytes())
    );
    let policy_path = tmp.path().join("external-counsel.toml");
    write_private_file(&policy_path, policy_toml.as_bytes());
    let out_dir = tmp.path().join("redacted-export");

    let output = Command::new(ee_bin())
        .args([
            "audit",
            "export-redacted",
            "--policy",
            policy_path.to_str().expect("policy"),
            "--pg-url",
            pg.connection_string(),
            "--audience",
            wl.dep.audience.as_str(),
            "--workspace",
            &to_hex(wl.dep.workspace.as_bytes()),
            "--vault-config",
            wl.vault_config_path.to_str().expect("vault"),
            "--witness-proof",
            wl.witness_proof_path.to_str().expect("wp"),
            "--require-final-anchor",
            "--out",
            out_dir.to_str().expect("out"),
        ])
        .output()
        .expect("run capgate-ee audit export-redacted");
    assert!(
        output.status.success(),
        "export-redacted failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value =
        serde_json::from_slice(&output.stdout).expect("parse export-redacted json");
    assert_eq!(summary["profile_name"], "external-counsel");
    let dep_entry = &summary["deployments"][0];
    assert_eq!(dep_entry["disclosed_actions"], 1);
    assert_eq!(dep_entry["withheld_actions"], 10);
    assert_eq!(dep_entry["witness_proof_file"], "witness-proof.bin");

    // Assert ZERO tenants/globex, ZERO vault secrets (raw/hex/base64/URL), ZERO API keys, ZERO PII!
    let findings = scan_archive_for_disclosures(
        &out_dir,
        &ScrubDetectorConfig::default(),
        Some(&wl.vault),
        &[
            "tenants/globex",
            "ledgers/globex",
            "sk_live_acme",
            "ghp_",
            "AKIA",
            "alice@acme.example",
            "123-45-6789",
        ],
    )
    .expect("scan archive");
    assert!(
        findings.is_empty(),
        "exported compliance archive leaked sensitive data: {findings:?}"
    );

    // Negative control 2: even with always_withhold_write_bodies = false, scrub_detectors MUST
    // still withhold the write body containing URL-encoded/base64 vault secret + sk_ + email!
    let scrub_writes_path = tmp.path().join("scrub-writes-policy.toml");
    write_private_file(
        &scrub_writes_path,
        policy_toml
            .replace(
                "always_withhold_write_bodies = true",
                "always_withhold_write_bodies = false",
            )
            .as_bytes(),
    );
    let scrub_writes_out = tmp.path().join("scrub-writes-export");
    let sw_run = Command::new(ee_bin())
        .args([
            "audit",
            "export-redacted",
            "--policy",
            scrub_writes_path.to_str().expect("sw policy"),
            "--pg-url",
            pg.connection_string(),
            "--vault-config",
            wl.vault_config_path.to_str().expect("vault"),
            "--require-final-anchor",
            "--out",
            scrub_writes_out.to_str().expect("sw out"),
        ])
        .output()
        .expect("run scrub-writes export-redacted");
    assert!(sw_run.status.success());
    let sw_findings = scan_archive_for_disclosures(
        &scrub_writes_out,
        &ScrubDetectorConfig::default(),
        Some(&wl.vault),
        &[
            "tenants/globex",
            "sk_live_acme",
            "alice@acme.example",
            "123-45-6789",
        ],
    )
    .expect("scan scrub-writes archive");
    assert!(
        sw_findings.is_empty(),
        "scrub_detectors failed to catch secret/PII when write-body toggle disabled: {sw_findings:?}"
    );

    // Negative control 3: disabling secret/PII detectors leaks them and MUST be caught by scanner!
    let weak_policy_path = tmp.path().join("weak-policy.toml");
    write_private_file(
        &weak_policy_path,
        policy_toml
            .replace(
                "always_withhold_write_bodies = true",
                "always_withhold_write_bodies = false",
            )
            .replace("vault_secrets = true", "vault_secrets = false")
            .replace("api_keys = true", "api_keys = false")
            .replace("pii_email = true", "pii_email = false")
            .replace("pii_ssn = true", "pii_ssn = false")
            .as_bytes(),
    );
    let weak_out = tmp.path().join("weak-export");
    let weak_run = Command::new(ee_bin())
        .args([
            "audit",
            "export-redacted",
            "--policy",
            weak_policy_path.to_str().expect("weak policy"),
            "--pg-url",
            pg.connection_string(),
            "--require-final-anchor",
            "--out",
            weak_out.to_str().expect("weak out"),
        ])
        .output()
        .expect("run weak export-redacted");
    assert!(weak_run.status.success());
    let weak_findings = scan_archive_for_disclosures(
        &weak_out,
        &ScrubDetectorConfig::default(),
        Some(&wl.vault),
        &["ghp_", "alice@acme.example", "123-45-6789"],
    )
    .expect("scan weak archive");
    assert!(
        weak_findings.iter().any(|f| f.category == "vault_secret")
            && weak_findings.iter().any(|f| f.category == "api_key")
            && weak_findings.iter().any(|f| f.category == "pii_email")
            && weak_findings.iter().any(|f| f.category == "pii_ssn"),
        "negative control scanner failed to catch disabled detectors: {weak_findings:?}"
    );

    // Gate 3: Independent pure Apache-2.0 offline counsel verification!
    let dep_dir = out_dir.join(dep_entry["dir"].as_str().expect("dir"));
    verify_pure_oss_counsel_bundle(&dep_dir, &wl);
}

#[test]
fn runner_cli_end_to_end_admit_status_serve_and_teardown() {
    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("runner-cli");
    let fx = setup_runner_fixture(pg.connection_string(), "runner-cli-e2e");
    let (_leaf, chain, token) = mint_runner_leaf_and_token(&fx, "cli-agent-1");
    let oidc_policy_path = tmp.path().join("oidc-policy.json");
    let chain_path = tmp.path().join("leaf.cap");
    let token_path = tmp.path().join("oidc.jwt");
    let root_key_path = tmp.path().join("root.key");
    let runtime_root = tmp.path().join("runtime");
    let oidc_policy_json = json!({
        "issuer": "https://idp.enterprise.example",
        "required_audience": fx.dep.audience.as_str(),
        "max_token_lifetime_s": 3_600,
        "issuer_keys": {
            fx.oidc_kid_name.as_str(): to_hex(&fx.oidc_issuer.public_key().to_bytes()),
        },
        "role_ceilings": {
            "runner-agent": {
                "allowed_namespaces": [NAMESPACE_FILESYSTEM],
                "allowed_scopes": [{ "kind": "fs", "match_mode": "prefix", "path": "src" }],
                "allowed_ops_mask": CallOperation::ReadFile.required_mask()
                    | CallOperation::ListDirectory.required_mask(),
                "max_ttl_s": 3_600,
                "quota_ceilings": []
            }
        }
    });
    write_private_file(&oidc_policy_path, oidc_policy_json.to_string().as_bytes());
    write_private_file(&chain_path, &chain);
    write_private_file(&token_path, token.as_bytes());
    capgate_sdk::save_secret_key(&root_key_path, &fx.root).expect("save root key");

    let ws_hex = to_hex(fx.dep.workspace.as_bytes());
    let lease_exp = (fx.now + 900).to_string();
    let common = [
        "--pg-url",
        pg.connection_string(),
        "--runner-host",
        "runner-cli-01",
        "--uid-min",
        "63001",
        "--uid-max",
        "63002",
        "--runtime-root",
        runtime_root.to_str().expect("rt"),
        "--oidc-policy",
        oidc_policy_path.to_str().expect("oidc"),
    ];

    let admit_out = Command::new(ee_bin())
        .arg("runner-admit")
        .args(common)
        .args([
            "--audience",
            fx.dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--workspace-name",
            "repo-main",
            "--principal",
            "cli-agent-1",
            "--chain",
            chain_path.to_str().expect("chain"),
            "--oidc-token",
            token_path.to_str().expect("tok"),
            "--lease-expires-at",
            &lease_exp,
        ])
        .output()
        .expect("run runner-admit");
    assert!(
        admit_out.status.success(),
        "runner-admit failed: {}",
        String::from_utf8_lossy(&admit_out.stderr)
    );
    let admitted: Value = serde_json::from_slice(&admit_out.stdout).expect("parse admit json");
    let sid = admitted["session_id"].as_str().expect("session_id");
    assert_eq!(admitted["leased_uid"], 63001);
    assert_eq!(admitted["allow_other"], false);

    let status_out = Command::new(ee_bin())
        .arg("runner-status")
        .args(common)
        .output()
        .expect("run runner-status");
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("parse status");
    assert_eq!(status_json["active_count"], 1);
    assert_eq!(status_json["available_count"], 1);

    let serve_out = Command::new(ee_bin())
        .arg("runner-serve")
        .args(common)
        .args([
            "--audience",
            fx.dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--max-polls",
            "1",
            "--poll-interval-ms",
            "10",
        ])
        .output()
        .expect("run runner-serve");
    assert!(
        serve_out.status.success(),
        "runner-serve failed: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );

    let td_out = Command::new(ee_bin())
        .arg("runner-teardown")
        .args(common)
        .args([
            "--audience",
            fx.dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--session-id",
            sid,
            "--operator-key",
            root_key_path.to_str().expect("op key"),
        ])
        .output()
        .expect("run runner-teardown");
    assert!(
        td_out.status.success(),
        "runner-teardown failed: {}",
        String::from_utf8_lossy(&td_out.stderr)
    );
    let td_json: Value = serde_json::from_slice(&td_out.stdout).expect("parse teardown");
    assert_eq!(td_json["slot_state"], "AVAILABLE");
}
