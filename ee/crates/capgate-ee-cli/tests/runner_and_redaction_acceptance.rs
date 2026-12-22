//! End-to-end acceptance and negative-control verification for `EE Spec 0006`:
//! 1. Multi-UID `RunnerUidPool` isolation, `PoolExhausted` refusal, `require_enforced` fail-closed
//!    host gating, quarantine-before-reuse (`Draining -> Quarantined` under fault injection),
//!    and cross-replica PostgreSQL fleet tombstone kill-switches (including `Hop.version = 3`
//!    `TombstoneDependency` revocations immediately cutting off open handles with `EACCES`).
//! 2. Real two-process CLI paths (`capgate-ee runner-admit` -> Replica B revocation / `session-teardown`
//!    -> `capgate-ee runner-serve --max-polls 1` -> `capgate-ee runner-status`).
//! 3. Two-tenant (`tenants/acme`, `tenants/globex`), multi-adapter (`namespace_id = 1, 2, 7`)
//!    compliance redaction via `capgate-ee audit export-redacted`, custody disjointness negative
//!    controls on `--bundle-dir`, disabled-detector negative controls, and pure Apache-2.0 offline
//!    counsel verification (`capgate verify-receipt --redacted --require-final-anchor --witness-proof`
//!    + `capgate audit explain --json`).

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use capgate_crypto::{KeyPair, ValidatedEpoch, random_object_id};
use capgate_ee_broker::{
    HttpBrokerRequest, NAMESPACE_HTTP_BROKER, NAMESPACE_TREASURY_CREDIT,
    SecretlessHttpBrokerAdapter, SecretlessVault, TREASURY_ISSUE_CREDIT_OP_BIT,
    TreasuryCreditAdapter, TreasuryCreditCall,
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
    mint_root_grant_v3, save_public_key, save_secret_key, sign_revoke_submission,
    sign_typed_action,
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
    let root_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("repo root")
        .to_path_buf();
    let st = Command::new("cargo")
        .args(["build", "--offline", "--locked", "-p", "capgate-cli"])
        .current_dir(&root_dir)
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

fn build_runner_oidc_policy(
    dep: &Deployment,
    kid_name: &CanonicalName,
    issuer_pub: capgate_protocol::EncodedKey,
) -> OidcIssuerPolicy {
    let mut ceilings = BTreeMap::new();
    let ns = BTreeSet::from([NAMESPACE_FILESYSTEM]);
    let ceiling = RoleCeiling::new(
        ns,
        vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").expect("src")],
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask(),
        3_600,
        [None; MAX_QUOTA_SLOTS],
    )
    .expect("role ceiling");
    ceilings.insert(CanonicalName::parse("runner-agent").expect("role"), ceiling);
    let issuer_keys = BTreeMap::from([(kid_name.clone(), issuer_pub)]);
    OidcIssuerPolicy::new(
        "https://idp.enterprise.example".to_owned(),
        dep.audience.clone(),
        3_600,
        issuer_keys,
        ceilings,
    )
    .expect("oidc policy")
}

fn setup_runner_fixture(pg_url: &str, aud: &str) -> RunnerFixture {
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("root");
    let gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("gw");
    let oidc_issuer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("oidc");
    let dep = Deployment {
        audience: CanonicalName::parse(aud).expect("aud"),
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
        gateway: gw.public_key(),
        valid_from: now - 300,
        valid_until: now + 86_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .expect("epoch");
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 86_400).expect("pg");
    let oidc_kid_name = CanonicalName::parse("idp-key-1").expect("kid");
    let oidc_policy = build_runner_oidc_policy(&dep, &oidc_kid_name, oidc_issuer.public_key());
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

fn write_runner_oidc_policy_json(fx: &RunnerFixture, path: &Path) {
    let doc = json!({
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
    write_private_file(path, doc.to_string().as_bytes());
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
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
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
    .expect("leaf chain");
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

fn init_faultable_supervisor(
    pg_url: &str,
    host: &str,
    pool: RunnerUidPool,
    runtime_root: PathBuf,
    oidc_policy: OidcIssuerPolicy,
) -> (MultiUidRunnerSupervisor, Arc<AtomicBool>, Arc<AtomicBool>) {
    let (ops, fail_unmount, fail_uid_sweep) = FaultableRunnerOps::linux_enforced();
    let sup = MultiUidRunnerSupervisor::initialize_with_ops(
        pg_url,
        PostgresTlsMode::DisableLoopbackOnly,
        CanonicalName::parse(host).expect("host"),
        pool,
        runtime_root,
        oidc_policy,
        Arc::new(ops),
    )
    .expect("init supervisor");
    (sup, fail_unmount, fail_uid_sweep)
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
    let sup = MultiUidRunnerSupervisor::initialize_with_ops(
        pg.connection_string(),
        PostgresTlsMode::DisableLoopbackOnly,
        CanonicalName::parse("runner-mac").expect("host"),
        pool,
        tmp.path().join("run"),
        fx.oidc_policy.clone(),
        Arc::new(RealHostRunnerOps::with_probe("macos", false, true)),
    )
    .expect("init supervisor");
    let (_leaf, chain, token) = mint_runner_leaf_and_token(&fx, "agent-enforced");
    let err = sup
        .admit(
            read_only_admit(&fx, "agent-enforced", &chain, &token, true),
            fx.now,
        )
        .expect_err("require_enforced on macOS must fail closed");
    assert!(err.to_string().contains("Linux FUSE"), "unexpected: {err}");
}

#[test]
fn multi_uid_isolation_pool_exhaustion_and_quarantine_before_reuse() {
    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("uid-pool");
    let fx = setup_runner_fixture(pg.connection_string(), "runner-isolation");
    let pool = RunnerUidPool::new(61001, 61002, 501).expect("2-slot pool");
    let (sup, fail_unmount, fail_uid_sweep) = init_faultable_supervisor(
        pg.connection_string(),
        "runner-vm-01",
        pool,
        tmp.path().join("run"),
        fx.oidc_policy.clone(),
    );
    let (_l1, c1, t1) = mint_runner_leaf_and_token(&fx, "agent-1");
    let (_l2, c2, t2) = mint_runner_leaf_and_token(&fx, "agent-2");
    let (_l3, c3, t3) = mint_runner_leaf_and_token(&fx, "agent-3");
    assert!(
        sup.admit(read_only_admit(&fx, "agent-1", &c1, &t2, true), fx.now)
            .is_err()
    );
    let s1 = sup
        .admit(read_only_admit(&fx, "agent-1", &c1, &t1, true), fx.now)
        .expect("admit s1");
    let s2 = sup
        .admit(read_only_admit(&fx, "agent-2", &c2, &t2, true), fx.now)
        .expect("admit s2");
    assert_eq!((s1.leased_uid, s2.leased_uid), (61001, 61002));
    assert!(!s1.mount_contract.allow_other() && s1.mount_contract.seccomp_unotify());
    let exhausted = sup
        .admit(read_only_admit(&fx, "agent-3", &c3, &t3, true), fx.now)
        .expect_err("pool must refuse 3rd concurrent session");
    assert!(exhausted.to_string().contains("PoolExhausted"));
    assert_quarantine_and_remediation(
        &sup,
        &fx,
        &s1,
        &s2,
        (&c3, &t3),
        &fail_unmount,
        &fail_uid_sweep,
    );
}

fn assert_quarantine_and_remediation(
    sup: &MultiUidRunnerSupervisor,
    fx: &RunnerFixture,
    s1: &capgate_ee_sessions::AdmittedRunnerSession,
    s2: &capgate_ee_sessions::AdmittedRunnerSession,
    (c3, t3): (&[u8], &str),
    fail_unmount: &AtomicBool,
    fail_uid_sweep: &AtomicBool,
) {
    fail_unmount.store(true, Ordering::SeqCst);
    fail_uid_sweep.store(true, Ordering::SeqCst);
    let q_out = sup
        .teardown_authorized(&fx.dep, s1.session_id, &fx.root, fx.now + 1)
        .expect("teardown s1");
    assert!(matches!(
        q_out.slot_state,
        UidSlotState::Quarantined { ref reason, .. }
            if reason.contains("unmount:") && reason.contains("uid_sweep:")
    ));
    assert!(s1.handle_gate.check_open_handle().is_err());
    assert_eq!(sup.status().expect("status").quarantined_count(), 1);
    assert!(
        sup.admit(read_only_admit(fx, "agent-3", c3, t3, true), fx.now + 2)
            .is_err()
    );
    fail_unmount.store(false, Ordering::SeqCst);
    fail_uid_sweep.store(false, Ordering::SeqCst);
    assert_eq!(
        sup.teardown_authorized(&fx.dep, s2.session_id, &fx.root, fx.now + 3)
            .expect("teardown s2")
            .slot_state,
        UidSlotState::Available
    );
    let s3 = sup
        .admit(read_only_admit(fx, "agent-3", c3, t3, true), fx.now + 4)
        .expect("admit s3");
    assert_eq!(s3.leased_uid, 61002);
    assert_eq!(
        sup.remediate_quarantined_uid(61001, fx.now + 5)
            .expect("remediate"),
        UidSlotState::Available
    );
    assert_eq!(sup.status().expect("status").quarantined_count(), 0);
}

fn mint_two_hop_chain(fx: &RunnerFixture) -> (Vec<u8>, Vec<u8>, KeyPair) {
    let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").expect("src");
    let mask =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    let parent = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("parent");
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let p_chain = mint_root_grant_v2(
        &fx.root,
        &parent.public_key(),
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
    .expect("parent chain");
    let chain = attenuate_grant_v2(
        &parent,
        &p_chain,
        &leaf.public_key(),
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
    .expect("leaf chain");
    (p_chain, chain, leaf)
}

fn mint_v3_dependent_chain(fx: &RunnerFixture) -> (Vec<u8>, Vec<u8>, KeyPair) {
    let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").expect("src");
    let mask =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    let branch = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("branch");
    let b_chain = mint_root_grant_v2(
        &fx.root,
        &branch.public_key(),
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
    .expect("branch chain");
    let (deps, _) = extract_chain_dependencies(&[(&b_chain, None)], &fx.dep).expect("deps");
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf b");
    let chain = mint_root_grant_v3(
        &fx.root,
        &leaf.public_key(),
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
        deps,
    )
    .expect("v3 chain");
    (b_chain, chain, leaf)
}

fn submit_revokes_on_replica_b(
    pg_url: &str,
    ws_dir: &Path,
    fx: &RunnerFixture,
    gw_key: KeyPair,
    chains_to_revoke: &[&[u8]],
) {
    fs::create_dir_all(ws_dir).expect("ws dir");
    let replica = PostgresStateBackend::connect_replica(pg_url, fx.dep.clone()).expect("replica");
    let exec =
        WorkspaceExecutor::open(ws_dir, EnforcementMode::Cooperative, "replica-b").expect("exec");
    let mut gw = Gateway::with_backend(
        replica,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).expect("clock"),
    )
    .expect("gw");
    for (i, ch) in chains_to_revoke.iter().enumerate() {
        let rev = sign_revoke_submission(ch, 0, &fx.root, fx.epoch.policy(), fx.now + 1 + i as u64)
            .expect("sign rev");
        assert_eq!(
            gw.submit_revoke(&rev)
                .expect("submit rev")
                .decision
                .decision,
            DecisionKind::RevokedAck
        );
    }
}

fn assert_kill_switch_outcomes(
    pg_url: &str,
    fx: &RunnerFixture,
    sa: &capgate_ee_sessions::AdmittedRunnerSession,
    sb: &capgate_ee_sessions::AdmittedRunnerSession,
    sc: &capgate_ee_sessions::AdmittedRunnerSession,
    leaf_c: &KeyPair,
) {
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
    assert!(sc.handle_gate.check_open_handle().is_ok());
    let fleet_sup = FleetSessionSupervisor::initialize(pg_url).expect("fleet sup");
    for sid in [sa.session_id, sb.session_id] {
        let insp = fleet_sup
            .inspect_session(&fx.dep, sid, &fx.root, fx.now + 4)
            .expect("inspect");
        assert_eq!(insp.status(), SessionStatus::Revoked);
        assert!(insp.terminated_by_revocation());
    }
    let insp_c = fleet_sup
        .inspect_session(&fx.dep, sc.session_id, leaf_c, fx.now + 4)
        .expect("inspect c");
    assert_eq!(insp_c.status(), SessionStatus::Active);
    assert!(!insp_c.terminated_by_revocation());
}

#[test]
fn fleet_tombstone_kill_switch_cross_replica_and_v3_dependency() {
    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("kill-switch");
    let fx = setup_runner_fixture(pg.connection_string(), "runner-kill-switch");
    let pool = RunnerUidPool::new(62001, 62004, 501).expect("4-slot pool");
    let (sup, _, _) = init_faultable_supervisor(
        pg.connection_string(),
        "runner-vm-02",
        pool,
        tmp.path().join("run"),
        fx.oidc_policy.clone(),
    );
    let (parent_a_chain, chain_a, leaf_a) = mint_two_hop_chain(&fx);
    let (branch_x_chain, chain_b, leaf_b) = mint_v3_dependent_chain(&fx);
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
    let gw_b = KeyPair::from_secret_bytes(&fx.gw.to_secret_bytes()).expect("clone gw key");
    submit_revokes_on_replica_b(
        pg.connection_string(),
        &tmp.path().join("ws"),
        &fx,
        gw_b,
        &[&parent_a_chain, &branch_x_chain],
    );
    let poll = sup
        .poll_fleet_revocations(&fx.dep, fx.now + 3)
        .expect("poll revocations");
    assert_eq!(poll.revoked_sessions.len(), 2);
    assert_kill_switch_outcomes(pg.connection_string(), &fx, &sa, &sb, &sc, &leaf_c);
}

fn run_cli_json(subcmd: &str, args: &[&str]) -> Value {
    let out = Command::new(ee_bin())
        .arg(subcmd)
        .args(args)
        .output()
        .expect("run capgate-ee");
    assert!(
        out.status.success(),
        "capgate-ee {subcmd} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse cli json")
}

fn admit_cli_session(
    common: &[&str],
    fx: &RunnerFixture,
    tmp: &Path,
    sub: &str,
) -> (Value, Vec<u8>) {
    let (_leaf, chain, tok) = mint_runner_leaf_and_token(fx, sub);
    let c_p = tmp.join(format!("{sub}.cap"));
    let t_p = tmp.join(format!("{sub}.jwt"));
    write_private_file(&c_p, &chain);
    write_private_file(&t_p, tok.as_bytes());
    let ws_hex = to_hex(fx.dep.workspace.as_bytes());
    let lease_exp = (fx.now + 900).to_string();
    let mut args = common.to_vec();
    args.extend([
        "--audience",
        fx.dep.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--workspace-name",
        "repo-main",
        "--principal",
        sub,
        "--chain",
        c_p.to_str().expect("c"),
        "--oidc-token",
        t_p.to_str().expect("t"),
        "--lease-expires-at",
        &lease_exp,
    ]);
    (run_cli_json("runner-admit", &args), chain)
}

#[test]
fn two_process_runner_cli_rehydrates_revokes_and_reaps_session_teardown() {
    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("runner-cli-2proc");
    let fx = setup_runner_fixture(pg.connection_string(), "runner-cli-2proc");
    let (oidc_path, root_path, rt_dir) = (
        tmp.path().join("oidc.json"),
        tmp.path().join("root.key"),
        tmp.path().join("rt"),
    );
    write_runner_oidc_policy_json(&fx, &oidc_path);
    save_secret_key(&root_path, &fx.root).expect("save root");
    let pg_s = pg.connection_string();
    let ws_hex = to_hex(fx.dep.workspace.as_bytes());
    let common = [
        "--pg-url",
        pg_s,
        "--runner-host",
        "runner-2p",
        "--uid-min",
        "63001",
        "--uid-max",
        "63002",
        "--runtime-root",
        rt_dir.to_str().expect("rt"),
        "--oidc-policy",
        oidc_path.to_str().expect("oidc"),
    ];
    let (a1, c1) = admit_cli_session(&common, &fx, tmp.path(), "proc-agent-1");
    let (a2, _) = admit_cli_session(&common, &fx, tmp.path(), "proc-agent-2");
    assert_eq!(
        (a1["leased_uid"].as_u64(), a2["leased_uid"].as_u64()),
        (Some(63001), Some(63002))
    );
    let gw_b = KeyPair::from_secret_bytes(&fx.gw.to_secret_bytes()).expect("clone gw");
    submit_revokes_on_replica_b(pg_s, &tmp.path().join("ws"), &fx, gw_b, &[&c1]);
    assert_two_process_serve_reaps_and_revokes(
        &common,
        &fx,
        &ws_hex,
        &root_path,
        a1["session_id"].as_str().expect("s1"),
        a2["session_id"].as_str().expect("s2"),
    );
}

fn run_cli_session_teardown(pg_s: &str, fx: &RunnerFixture, ws_hex: &str, sid2: &str, rk: &Path) {
    let td2 = Command::new(ee_bin())
        .args([
            "session-teardown",
            "--pg-url",
            pg_s,
            "--audience",
            fx.dep.audience.as_str(),
            "--workspace",
            ws_hex,
            "--session-id",
            sid2,
            "--operator-key",
            rk.to_str().expect("rk"),
        ])
        .output()
        .expect("session-teardown");
    assert!(td2.status.success());
}

fn assert_two_process_serve_reaps_and_revokes(
    common: &[&str],
    fx: &RunnerFixture,
    ws_hex: &str,
    root_path: &Path,
    sid1_hex: &str,
    sid2_hex: &str,
) {
    let pg_s = common[1];
    run_cli_session_teardown(pg_s, fx, ws_hex, sid2_hex, root_path);
    let mut serve_args = common.to_vec();
    serve_args.extend([
        "--audience",
        fx.dep.audience.as_str(),
        "--workspace",
        ws_hex,
        "--max-polls",
        "1",
        "--poll-interval-ms",
        "10",
    ]);
    let serve = run_cli_json("runner-serve", &serve_args);
    assert_eq!(
        (
            serve["revoked_count"].as_u64(),
            serve["reaped_count"].as_u64()
        ),
        (Some(1), Some(1))
    );
    let st = run_cli_json("runner-status", common);
    assert_eq!(
        (st["available_count"].as_u64(), st["active_count"].as_u64()),
        (Some(2), Some(0))
    );
    let sid1 = ObjectId::from_bytes(
        parse_lower_hex(sid1_hex)
            .expect("hex")
            .try_into()
            .expect("16B"),
    )
    .expect("oid");
    let insp1 = FleetSessionSupervisor::initialize(pg_s)
        .expect("fleet")
        .inspect_session(&fx.dep, sid1, &fx.root, fx.now + 5)
        .expect("insp1");
    assert_eq!(insp1.status(), SessionStatus::Revoked);
    assert!(insp1.terminated_by_revocation());
}

struct MultiTenantWorkloadResult {
    dep: Deployment,
    raw_dir: PathBuf,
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
    let cfg = json!({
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
    });
    let path = tmp_dir.join("vault.json");
    let raw = cfg.to_string();
    write_private_file(&path, raw.as_bytes());
    let vault = SecretlessVault::from_json_bytes(raw.as_bytes()).expect("parse vault");
    (vault, path)
}

fn build_fs_workload_calls(vault_secret: &str) -> Vec<TypedToolCall> {
    let url_sec = "vlt_super_secret_987654321%21";
    let b64_sec = STANDARD.encode(vault_secret.as_bytes());
    let b64url_sec = URL_SAFE_NO_PAD.encode(vault_secret.as_bytes());
    let hex_sec = to_hex(vault_secret.as_bytes());
    let fs_read = |p: &str| {
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, p).expect("fs path"),
            None,
        )
        .expect("read call")
    };
    vec![
        fs_read("tenants/acme/docs/public.txt"),
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "tenants/acme/docs/notes.txt").expect("w1"),
            Some(format!(
                "token=sk_live_acme_99999999 email=alice@acme.example url={url_sec} b64={b64_sec}"
            )),
        )
        .expect("write call"),
        fs_read("tenants/acme/items/ghp_1234567890abcdef1234"),
        fs_read("tenants/acme/records/user-ssn-123-45-6789"),
        fs_read(&format!("tenants/acme/encoded/{hex_sec}")),
        fs_read(&format!("tenants/acme/encoded/{b64url_sec}")),
        fs_read("tenants/globex/secrets/plan.txt"),
    ]
}

fn submit_fs_workload(
    gw: &mut Gateway<PostgresStateBackend>,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    root: &KeyPair,
    vault_secret: &str,
    now: u64,
) {
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("fs leaf");
    let chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            root,
            &leaf.public_key(),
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
    .expect("decode fs");
    let mut stream = ActionStream::new(chain, &leaf, 1).expect("stream");
    for call in build_fs_workload_calls(vault_secret) {
        let sub = stream
            .sign_next(epoch.policy(), now_unix(), call)
            .expect("sign");
        let res = gw.submit_action(&sub).expect("submit");
        stream.observe_decision(&res.decision);
    }
}

fn mint_adapter_leaf_chain(
    root: &KeyPair,
    dep: &Deployment,
    ns: u16,
    prefix: &str,
    mask: u64,
    quotas: Vec<QuotaLimit>,
    now: u64,
) -> (KeyPair, DelegationChain) {
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("adapter leaf");
    let raw = mint_root_grant_v2(
        root,
        &leaf.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: ns,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, prefix).expect("sc"),
            excludes: Vec::new(),
            quotas,
            mask,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3_600,
        },
    )
    .expect("adapter chain");
    (leaf, DelegationChain::decode_exact(&raw).expect("decode"))
}

fn submit_http_workload(
    gw: &mut Gateway<PostgresStateBackend>,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    root: &KeyPair,
    now: u64,
) {
    let (leaf, chain) = mint_adapter_leaf_chain(
        root,
        dep,
        NAMESPACE_HTTP_BROKER,
        "tenants",
        (1u64 << HTTP_GET_OP_BIT) | (1u64 << HTTP_POST_OP_BIT),
        Vec::new(),
        now,
    );
    let calls = [
        build_adapter_call_v2(
            SuiteId::HybridEd25519MlDsa65,
            NAMESPACE_HTTP_BROKER,
            HTTP_GET_OP_BIT,
            ResourceScope::parse_resource(MatchMode::Exact, "tenants/acme/api/status").expect("s"),
            None,
            HttpBrokerRequest::new(1, Vec::new()).expect("r").encode(),
        )
        .expect("acme get"),
        build_adapter_call_v2(
            SuiteId::HybridEd25519MlDsa65,
            NAMESPACE_HTTP_BROKER,
            HTTP_POST_OP_BIT,
            ResourceScope::parse_resource(MatchMode::Exact, "tenants/globex/api/charge")
                .expect("c"),
            None,
            HttpBrokerRequest::new(
                1,
                br#"{"pan":"4111-1111-1111-1111","key":"AKIA1234567890ABCDEF"}"#.to_vec(),
            )
            .expect("p")
            .encode(),
        )
        .expect("globex post"),
    ];
    for (seq, call) in calls.into_iter().enumerate() {
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            (seq + 1) as u64,
            now_unix(),
            call,
        )
        .expect("sign http");
        let _ = gw.submit_action(&sub).expect("submit http");
    }
}

fn submit_treasury_workload(
    gw: &mut Gateway<PostgresStateBackend>,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    root: &KeyPair,
    now: u64,
) {
    let (leaf, chain) = mint_adapter_leaf_chain(
        root,
        dep,
        NAMESPACE_TREASURY_CREDIT,
        "ledgers",
        1u64 << TREASURY_ISSUE_CREDIT_OP_BIT,
        vec![QuotaLimit::new(0, 500, 10_000).expect("q")],
        now,
    );
    let items = [
        (
            "ledgers/acme/usd/acct-1/inv-1",
            250u64,
            "acme-memo",
            [0x11; 64],
        ),
        (
            "ledgers/globex/usd/acct-2/inv-2",
            300u64,
            "globex-memo",
            [0x22; 64],
        ),
    ];
    for (idx, (path, amt, memo, cas)) in items.into_iter().enumerate() {
        let call = build_adapter_call_v2(
            SuiteId::HybridEd25519MlDsa65,
            NAMESPACE_TREASURY_CREDIT,
            TREASURY_ISSUE_CREDIT_OP_BIT,
            ResourceScope::parse_resource(MatchMode::Exact, path).expect("p"),
            Some(cas),
            TreasuryCreditCall::new(amt, CanonicalName::parse("usd").expect("usd"), memo)
                .expect("body")
                .encode(),
        )
        .expect("tr call");
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            (idx + 1) as u64,
            now_unix(),
            call,
        )
        .expect("sign tr");
        let _ = gw.submit_action(&sub).expect("submit tr");
    }
}

fn write_anchor_and_custody(
    tmp_dir: &Path,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    gw_suite: SuiteId,
    raw_jsonl: &Path,
    now: u64,
) -> (Vec<u8>, PathBuf, PathBuf) {
    let raw_txt = fs::read_to_string(raw_jsonl).expect("read raw");
    let cp_hex = raw_txt
        .lines()
        .last()
        .expect("last")
        .strip_prefix("{\"record\":\"")
        .and_then(|s| s.strip_suffix("\"}"))
        .expect("hex");
    let cp_bytes = parse_lower_hex(cp_hex).expect("cp hex");
    let (dom, body, _) = ParsedRecord::peek_header(&cp_bytes).expect("cp hdr");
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
        dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 86_400,
        }],
        Some(anchor_path.as_path()),
        &custody_dir,
    )
    .expect("custody");
    (cp_bytes, custody_dir, anchor_path)
}

fn seal_witness_proof(
    pg_url: &str,
    tmp_dir: &Path,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    cp_bytes: &[u8],
    now: u64,
) -> (PathBuf, PathBuf) {
    let witness_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("wkey");
    let witness = MerkleWitnessService::initialize(
        pg_url,
        CanonicalName::parse("witness-compliance").expect("wid"),
        "witness-tok",
    )
    .expect("witness");
    witness
        .register_deployment(dep, epoch.trust(), 3_600, now)
        .expect("reg");
    witness.submit_checkpoint(cp_bytes, now + 1).expect("cp");
    let sealed = witness.seal_epoch(&witness_key, now + 1).expect("seal");
    let proof_bytes = witness
        .load_inclusion_proof(dep, Some(sealed.witness_epoch()))
        .expect("proof");
    let wp_path = tmp_dir.join("witness-proof.bin");
    let wpub_path = tmp_dir.join("witness.pub");
    write_private_file(&wp_path, &proof_bytes);
    save_public_key(&wpub_path, &witness_key.public_key()).expect("wpub");
    (wp_path, wpub_path)
}

fn open_compliance_gateway(
    pg_url: &str,
    ws_dir: &Path,
    epoch: &ValidatedEpoch,
    gw_key: KeyPair,
    vault_arc: Arc<SecretlessVault>,
    now: u64,
) -> Gateway<PostgresStateBackend> {
    for sub in [
        "tenants/acme/docs",
        "tenants/acme/items",
        "tenants/acme/records",
        "tenants/acme/encoded",
        "tenants/globex/secrets",
    ] {
        fs::create_dir_all(ws_dir.join(sub)).expect("mkdir");
    }
    fs::write(ws_dir.join("tenants/acme/docs/public.txt"), b"hello acme").expect("public");
    fs::write(
        ws_dir.join("tenants/globex/secrets/plan.txt"),
        b"globex secret",
    )
    .expect("globex");
    let backend =
        PostgresStateBackend::provision(pg_url, epoch, now - 300, now + 86_400).expect("pg");
    let exec = WorkspaceExecutor::open(ws_dir, EnforcementMode::Cooperative, "exec-compliance")
        .expect("e");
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
    .expect("http");
    gw.register_adapter(Arc::new(TreasuryCreditAdapter::new(
        vault_arc,
        Duration::from_secs(5),
    )))
    .expect("tr");
    gw
}

fn provision_compliance_epoch(
    now: u64,
    root: &KeyPair,
    gw_key: &KeyPair,
) -> (Deployment, ValidatedEpoch) {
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
    (dep, epoch)
}

fn seed_two_tenant_multi_adapter_workload(
    pg_url: &str,
    tmp_dir: &Path,
) -> MultiTenantWorkloadResult {
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("root");
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("gw");
    let gw_suite = gw_key.suite();
    let (dep, epoch) = provision_compliance_epoch(now, &root, &gw_key);
    let (mock_addr, mock_handle) = spawn_loopback_ok_http_server(4);
    let vault_secret = "vlt_super_secret_987654321!";
    let (vault, vault_config_path) = build_test_vault_and_file(tmp_dir, vault_secret, &mock_addr);
    let mut gw = open_compliance_gateway(
        pg_url,
        &tmp_dir.join("ws"),
        &epoch,
        gw_key,
        Arc::new(vault),
        now,
    );
    submit_fs_workload(&mut gw, &dep, &epoch, &root, vault_secret, now);
    submit_http_workload(&mut gw, &dep, &epoch, &root, now);
    submit_treasury_workload(&mut gw, &dep, &epoch, &root, now);
    mock_handle.join().expect("mock server");
    let _ = gw.append_checkpoint().expect("cp");
    let raw_dir = tmp_dir.join("raw-bundle");
    fs::create_dir_all(&raw_dir).expect("raw dir");
    let raw_jsonl = raw_dir.join("audit.jsonl");
    gw.store()
        .export_bundle(&raw_jsonl, &raw_dir.join("sidecar.bin"))
        .expect("export");
    let (cp_bytes, custody_dir, anchor_path) =
        write_anchor_and_custody(tmp_dir, &dep, &epoch, gw_suite, &raw_jsonl, now);
    let (witness_proof_path, witness_pub_path) =
        seal_witness_proof(pg_url, tmp_dir, &dep, &epoch, &cp_bytes, now);
    let vault =
        SecretlessVault::from_json_bytes(&fs::read(&vault_config_path).expect("r")).expect("v");
    MultiTenantWorkloadResult {
        dep,
        raw_dir,
        custody_dir,
        anchor_path,
        witness_proof_path,
        witness_pub_path,
        vault_config_path,
        vault,
    }
}

fn verify_oss_receipt_cli(oss_bin: &Path, dep_dir: &Path, wl: &MultiTenantWorkloadResult) {
    let ws_hex = to_hex(wl.dep.workspace.as_bytes());
    let v_out = Command::new(oss_bin)
        .args([
            "verify-receipt",
            "--redacted",
            "--jsonl",
            dep_dir.join("records.jsonl").to_str().expect("j"),
            "--sidecar",
            dep_dir.join("sidecar.bin").to_str().expect("s"),
            "--omission-manifest",
            dep_dir.join("omission-manifest.json").to_str().expect("m"),
            "--trusted-history",
            wl.custody_dir.join("history.bin").to_str().expect("th"),
            "--effective-intervals",
            wl.custody_dir.join("intervals.txt").to_str().expect("iv"),
            "--anchor",
            wl.anchor_path.to_str().expect("a"),
            "--require-final-anchor",
            "--witness-proof",
            dep_dir.join("witness-proof.bin").to_str().expect("wp"),
            "--witness-key",
            wl.witness_pub_path.to_str().expect("wk"),
            "--audience",
            wl.dep.audience.as_str(),
            "--workspace",
            &ws_hex,
        ])
        .output()
        .expect("oss verify-receipt");
    assert!(
        v_out.status.success(),
        "OSS verify failed: {}",
        String::from_utf8_lossy(&v_out.stderr)
    );
    let vs = String::from_utf8_lossy(&v_out.stdout);
    assert!(
        vs.contains("DERIVED REDACTED REPORT VERIFIED")
            && vs.contains("disclosed_actions=1")
            && vs.contains("withheld_actions=10")
    );
}

fn verify_oss_explain_cli(oss_bin: &Path, dep_dir: &Path, wl: &MultiTenantWorkloadResult) {
    let e_out = Command::new(oss_bin)
        .args([
            "audit",
            "explain",
            dep_dir.to_str().expect("d"),
            "--trust",
            wl.custody_dir.to_str().expect("c"),
            "--witness-proof",
            dep_dir.join("witness-proof.bin").to_str().expect("wp"),
            "--witness-key",
            wl.witness_pub_path.to_str().expect("wk"),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .expect("oss audit explain");
    assert!(
        e_out.status.success(),
        "OSS explain failed: {}",
        String::from_utf8_lossy(&e_out.stderr)
    );
    let ej: Value = serde_json::from_slice(&e_out.stdout).expect("explain json");
    assert_eq!(ej["derived_redacted_report"], true);
}

fn assert_bundle_dir_custody_disjointness(
    tmp: &Path,
    policy_path: &Path,
    wl: &MultiTenantWorkloadResult,
) {
    let ws_hex = to_hex(wl.dep.workspace.as_bytes());
    let iv_path = wl.custody_dir.join("intervals.txt");
    let base = [
        "audit",
        "export-redacted",
        "--policy",
        policy_path.to_str().expect("p"),
        "--bundle-dir",
        wl.raw_dir.to_str().expect("b"),
        "--audience",
        wl.dep.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--effective-intervals",
        iv_path.to_str().expect("iv"),
    ];
    let missing_th = Command::new(ee_bin())
        .args(base)
        .args(["--out", tmp.join("b-missing").to_str().expect("o")])
        .output()
        .expect("missing th");
    assert!(!missing_th.status.success());
    let aliased_th = Command::new(ee_bin())
        .args(base)
        .args([
            "--trusted-history",
            wl.raw_dir.join("sidecar.bin").to_str().expect("sc"),
            "--out",
            tmp.join("b-alias").to_str().expect("o"),
        ])
        .output()
        .expect("aliased th");
    assert!(!aliased_th.status.success());
    let ok = Command::new(ee_bin())
        .args(base)
        .args([
            "--trusted-history",
            wl.custody_dir.join("history.bin").to_str().expect("th"),
            "--vault-config",
            wl.vault_config_path.to_str().expect("v"),
            "--out",
            tmp.join("b-ok").to_str().expect("o"),
        ])
        .output()
        .expect("disjoint th");
    assert!(ok.status.success());
}

fn assert_scrub_writes_still_redacts(
    pg_url: &str,
    tmp: &Path,
    policy_toml: &str,
    wl: &MultiTenantWorkloadResult,
) {
    let sw_path = tmp.join("scrub-writes.toml");
    write_private_file(
        &sw_path,
        policy_toml
            .replace(
                "always_withhold_write_bodies = true",
                "always_withhold_write_bodies = false",
            )
            .as_bytes(),
    );
    let sw_out = tmp.join("sw-out");
    let sw = Command::new(ee_bin())
        .args([
            "audit",
            "export-redacted",
            "--policy",
            sw_path.to_str().expect("p"),
            "--pg-url",
            pg_url,
            "--vault-config",
            wl.vault_config_path.to_str().expect("v"),
            "--require-final-anchor",
            "--out",
            sw_out.to_str().expect("o"),
        ])
        .output()
        .expect("sw export");
    assert!(sw.status.success());
    assert!(
        scan_archive_for_disclosures(
            &sw_out,
            &ScrubDetectorConfig::default(),
            Some(&wl.vault),
            &[
                "tenants/globex",
                "sk_live_acme",
                "alice@acme.example",
                "123-45-6789"
            ],
        )
        .expect("scan sw")
        .is_empty()
    );
}

fn assert_disabled_detectors_caught(
    pg_url: &str,
    tmp: &Path,
    policy_toml: &str,
    wl: &MultiTenantWorkloadResult,
) {
    let weak_path = tmp.join("weak.toml");
    write_private_file(
        &weak_path,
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
    let weak_out = tmp.join("weak-out");
    let wk = Command::new(ee_bin())
        .args([
            "audit",
            "export-redacted",
            "--policy",
            weak_path.to_str().expect("p"),
            "--pg-url",
            pg_url,
            "--require-final-anchor",
            "--out",
            weak_out.to_str().expect("o"),
        ])
        .output()
        .expect("weak export");
    assert!(wk.status.success());
    let wf = scan_archive_for_disclosures(
        &weak_out,
        &ScrubDetectorConfig::default(),
        Some(&wl.vault),
        &["ghp_", "alice@acme.example", "123-45-6789"],
    )
    .expect("scan weak");
    assert!(
        wf.iter().any(|f| f.category == "vault_secret")
            && wf.iter().any(|f| f.category == "api_key")
            && wf.iter().any(|f| f.category == "pii_email")
            && wf.iter().any(|f| f.category == "pii_ssn")
    );
}

fn build_counsel_policy_toml(dep: &Deployment) -> String {
    format!(
        "profile_name = \"external-counsel\"\nallowed_deployments = [\"{}/{}\"]\nalways_withhold_write_bodies = true\nalways_withhold_adapter_bodies = true\n[[disclose_scopes]]\nnamespace_id = 1\nmatch_mode = \"prefix\"\npath = \"tenants/acme\"\n[[disclose_scopes]]\nnamespace_id = 2\nmatch_mode = \"prefix\"\npath = \"tenants/acme\"\n[[disclose_scopes]]\nnamespace_id = 7\nmatch_mode = \"prefix\"\npath = \"ledgers/acme\"\n[scrub_detectors]\nvault_secrets = true\napi_keys = true\npii_email = true\npii_ssn = true\npii_pan = true\n",
        dep.audience.as_str(),
        to_hex(dep.workspace.as_bytes())
    )
}

fn export_primary_counsel_bundle(
    pg_url: &str,
    policy_path: &Path,
    wl: &MultiTenantWorkloadResult,
    out_dir: &Path,
) -> Value {
    let ws_hex = to_hex(wl.dep.workspace.as_bytes());
    run_cli_json(
        "audit",
        &[
            "export-redacted",
            "--policy",
            policy_path.to_str().expect("p"),
            "--pg-url",
            pg_url,
            "--audience",
            wl.dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--vault-config",
            wl.vault_config_path.to_str().expect("v"),
            "--witness-proof",
            wl.witness_proof_path.to_str().expect("wp"),
            "--require-final-anchor",
            "--out",
            out_dir.to_str().expect("o"),
        ],
    )
}

#[test]
fn compliance_redaction_two_tenant_multi_adapter_and_oss_counsel_verification() {
    assert!(
        RedactionPolicy::from_toml_str(
            "profile_name = \"x\"\nallowed_deployments = [\"*\"]\nunknown = 1\n"
        )
        .is_err()
    );
    assert!(
        RedactionPolicy::from_json_bytes(
            br#"{"profile_name":"x","allowed_deployments":["*"],"extra":1}"#
        )
        .is_err()
    );
    let pg = EphemeralPostgresCluster::start().expect("ephemeral pg");
    let tmp = TempTestDir::new("compliance-redact");
    let wl = seed_two_tenant_multi_adapter_workload(pg.connection_string(), tmp.path());
    let policy_toml = build_counsel_policy_toml(&wl.dep);
    let policy_path = tmp.path().join("external-counsel.toml");
    write_private_file(&policy_path, policy_toml.as_bytes());
    let out_dir = tmp.path().join("redacted-export");
    let summary =
        export_primary_counsel_bundle(pg.connection_string(), &policy_path, &wl, &out_dir);
    let dep_entry = &summary["deployments"][0];
    assert_eq!(summary["profile_name"], "external-counsel");
    assert_eq!(
        (
            dep_entry["disclosed_actions"].as_u64(),
            dep_entry["withheld_actions"].as_u64()
        ),
        (Some(1), Some(10))
    );
    assert_eq!(dep_entry["witness_proof_file"], "witness-proof.bin");
    let forbidden = [
        "tenants/globex",
        "ledgers/globex",
        "sk_live_acme",
        "ghp_",
        "AKIA",
        "alice@acme.example",
        "123-45-6789",
    ];
    assert!(
        scan_archive_for_disclosures(
            &out_dir,
            &ScrubDetectorConfig::default(),
            Some(&wl.vault),
            &forbidden
        )
        .expect("scan")
        .is_empty()
    );
    assert_bundle_dir_custody_disjointness(tmp.path(), &policy_path, &wl);
    assert_scrub_writes_still_redacts(pg.connection_string(), tmp.path(), &policy_toml, &wl);
    assert_disabled_detectors_caught(pg.connection_string(), tmp.path(), &policy_toml, &wl);
    let dep_dir = out_dir.join(dep_entry["dir"].as_str().expect("dir"));
    let oss_bin = build_oss_capgate_bin();
    verify_oss_receipt_cli(&oss_bin, &dep_dir, &wl);
    verify_oss_explain_cli(&oss_bin, &dep_dir, &wl);
}
