//! Portable deterministic unit & integration tests for [`EnforcedVfsEngine`],
//! [`KeyringGatewaySource`] (over live `GatewayServer` Unix sockets), [`PrivateReviewOverlay`],
//! and [`RunningControlServer`] (`Spec 0026 §3.2–3.3`).
//!
//! Runs on both macOS and Linux under `cargo test --workspace`.

use super::control::{
    ControlEndpointGuard, RunningControlServer, send_control_freeze, send_control_install_chain,
};
use super::ipc_source::{KeyringGatewaySource, SourceConnectParams};
use super::setup::passed_env::{PassedVariables, SealGuard};
use super::types::{INO_ROOT, OverlayBudgets, VfsFault, VfsNodeKind};
use super::vfs::{EnforcedVfsEngine, VfsInitParams};
use capgate_protocol::{
    CallOperation, CanonicalName, DelegationChain, Deployment, EnforcementMode, MatchMode,
    NAMESPACE_FILESYSTEM, ProfileId, ResourceScope, SCHEMA_VERSION, SCHEMA_VERSION_V2, SuiteId,
    to_hex,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, GatewayClient, GatewayServer, StateStore,
    WorkspaceExecutor,
    local_session::{
        LocalSessionLifecycle, LocalSessionStore, PrepareEnforcedParams, SessionChangesMode,
        WorkspaceTreeSnapshot,
    },
    random_object_id,
};
use capgate_sdk::{
    GrantParams, GrantV2Params, KeyPair, Provisioning, ValidatedEpoch,
    access::{AccessRequestSubmission, AccessStore, ApprovalAuthority, ApprovalTerms},
    extract_chain_dependencies, mint_root_grant, mint_root_grant_v2, mint_root_grant_v3,
    sign_revoke_submission,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) struct TempHarnessDir(PathBuf);

impl TempHarnessDir {
    pub(super) fn new(tag: &str) -> Self {
        let nonce = random_object_id().unwrap();
        let short = &to_hex(nonce.as_bytes())[..12];
        let dir = std::env::temp_dir().join(format!("cg-vfs-{tag}-{short}"));
        let _ = fs::remove_dir_all(&dir);
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempHarnessDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) struct LiveGatewayFixture {
    _tmp: TempHarnessDir,
    pub(super) deployment: Deployment,
    pub(super) root_kp: KeyPair,
    pub(super) gw_pub: capgate_protocol::EncodedKey,
    pub(super) epoch: ValidatedEpoch,
    pub(super) sock_path: PathBuf,
    pub(super) shared_gateway: Arc<Mutex<Gateway>>,
    pub(super) base_snapshot: WorkspaceTreeSnapshot,
    pub(super) ws_dir: PathBuf,
    pub(super) now: u64,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl LiveGatewayFixture {
    fn start(tag: &str, schema: u16) -> Self {
        Self::start_observed(tag, schema, |_| {}, |_| {})
    }

    /// Start with extra gateway `setup` and an `observe` hook run between requests.
    pub(super) fn start_observed(
        tag: &str,
        schema: u16,
        setup: impl FnOnce(&mut Gateway),
        observe: impl FnMut(&Gateway) + Send + 'static,
    ) -> Self {
        let tmp = TempHarnessDir::new(tag);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ws_dir = tmp.path().join("ws");
        fs::create_dir_all(ws_dir.join("src/auth")).unwrap();
        fs::create_dir_all(ws_dir.join("src/payments")).unwrap();
        fs::create_dir_all(ws_dir.join("src/billing")).unwrap();
        fs::write(
            ws_dir.join("src/auth/login.rs"),
            b"pub fn login() -> bool { true }\n",
        )
        .unwrap();
        fs::write(ws_dir.join("src/auth/.env"), b"AUTH_SECRET=top-secret\n").unwrap();
        fs::write(
            ws_dir.join("src/private.rs"),
            b"const MASTER: &str = \"hidden\";\n",
        )
        .unwrap();
        fs::write(
            ws_dir.join("src/payments/stripe.rs"),
            b"pub fn charge_cents() -> u64 { 500 }\n",
        )
        .unwrap();
        fs::write(ws_dir.join("src/payments/other.rs"), b"pub fn other() {}\n").unwrap();
        fs::write(
            ws_dir.join("src/billing/ledger.rs"),
            b"pub struct Ledger;\n",
        )
        .unwrap();

        let base_snapshot = WorkspaceTreeSnapshot::scan_dir(&ws_dir, false).unwrap();
        let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_pub = gw_kp.public_key();
        let deployment = Deployment {
            audience: CanonicalName::parse("vfs-ipc-test").unwrap(),
            workspace: random_object_id().unwrap(),
        };
        let mode = if cfg!(target_os = "linux") {
            EnforcementMode::Enforced
        } else {
            EnforcementMode::Cooperative
        };
        let prov = Provisioning {
            deployment: deployment.clone(),
            profile: ProfileId::Default,
            mode,
            epoch: 1,
            ttl_limit: 7_200,
            skew: 30,
            root: root_kp.public_key(),
            gateway: gw_pub.clone(),
            valid_from: now - 300,
            valid_until: now + 14_400,
        };
        let epoch = if schema == SCHEMA_VERSION_V2 {
            prov.build_with_schema(SCHEMA_VERSION_V2).unwrap()
        } else {
            prov.build().unwrap()
        };

        let db_path = tmp.path().join("gw.db");
        let store =
            StateStore::provision_with_window(&db_path, &epoch, &ws_dir, now - 300, now + 14_400)
                .unwrap();
        let exec = WorkspaceExecutor::open(&ws_dir, mode, "test-vfs-exec").unwrap();
        let clock = AnchoredClock::from_system_checked(0).unwrap();
        let mut gw =
            Gateway::new(store, EvaluatorBackend::ReferenceRust, gw_kp, exec, clock).unwrap();
        setup(&mut gw);
        let sock_path = tmp.path().join("gw.sock");
        let server = GatewayServer::bind(&gw, &sock_path, 0o600, None).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let shared_gateway = Arc::new(Mutex::new(gw));
        let gw_bg = Arc::clone(&shared_gateway);
        let join = std::thread::spawn(move || {
            let _ = server.serve_shared_observed(gw_bg, u64::MAX, &stop_flag, observe);
        });

        Self {
            _tmp: tmp,
            deployment,
            root_kp,
            gw_pub,
            epoch,
            sock_path,
            shared_gateway,
            base_snapshot,
            ws_dir,
            now,
            stop,
            join: Some(join),
        }
    }

    pub(super) fn revoke_chain_hop(&self, chain: &DelegationChain, hop_index: u8) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .max(self.now);
        let rev = sign_revoke_submission(
            chain.raw(),
            hop_index,
            &self.root_kp,
            self.epoch.policy(),
            now,
        )
        .unwrap();
        let mut client =
            GatewayClient::connect(&self.sock_path, &self.gw_pub, &self.root_kp).unwrap();
        let rep = client.submit_revoke_report(&rev).unwrap();
        assert_eq!(
            rep.receipt.decision.decision,
            capgate_protocol::DecisionKind::RevokedAck
        );
    }
}

impl Drop for LiveGatewayFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&self.sock_path);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn held_handle_revocation_carve_out_denial_and_v1_v2_read_slice_parity() {
    let fx = LiveGatewayFixture::start("rev-v2", SCHEMA_VERSION_V2);
    let worker_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let ex_env = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/.env").unwrap();
    let mask_rl =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();

    let chain_a_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker_a.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: vec![ex_env],
            quotas: Vec::new(),
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    let chain_b_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker_b.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: vec![ex_env],
            quotas: Vec::new(),
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    let chain_a = DelegationChain::decode_exact(&chain_a_raw).unwrap();
    let chain_b = DelegationChain::decode_exact(&chain_b_raw).unwrap();

    let mut vfs_a = EnforcedVfsEngine::new(VfsInitParams {
        source: KeyringGatewaySource::connect_primary(SourceConnectParams {
            leaf_key: worker_a,
            primary_chain: chain_a.clone(),
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        })
        .unwrap(),
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_auth,
        primary_excludes: vec![ex_env],
        review_overlay: false,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();

    let mut vfs_b = EnforcedVfsEngine::new(VfsInitParams {
        source: KeyringGatewaySource::connect_primary(SourceConnectParams {
            leaf_key: worker_b,
            primary_chain: chain_b,
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        })
        .unwrap(),
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_auth,
        primary_excludes: vec![ex_env],
        review_overlay: false,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();

    // Virtual root (`INO_ROOT`) `readdir` returns top-level synthetic prefix (`src`) so `ls .` / `rg` work:
    let root_dh = vfs_a.opendir(INO_ROOT).unwrap();
    let root_entries = vfs_a.readdir(INO_ROOT, root_dh, 0).unwrap();
    assert_eq!(root_entries.len(), 1);
    assert_eq!(root_entries[0].name, "src");
    vfs_a.release(INO_ROOT, root_dh).unwrap();

    // Synthetic ancestor `src` allows traversal to `auth`, but denies `readdir` (`ls src`) and `private.rs`:
    let src_attr = vfs_a.lookup(INO_ROOT, "src").unwrap();
    assert_eq!(src_attr.kind, VfsNodeKind::Directory);
    let src_dh = vfs_a.opendir(src_attr.ino).unwrap();
    assert_eq!(
        vfs_a.readdir(src_attr.ino, src_dh, 0),
        Err(VfsFault::Denied)
    );
    vfs_a.release(src_attr.ino, src_dh).unwrap();
    assert_eq!(
        vfs_a.lookup(src_attr.ino, "private.rs"),
        Err(VfsFault::Denied)
    );

    // Granted directory `src/auth`: carved-out `.env` returns `Denied` (`EACCES`), missing file returns `Missing` (`ENOENT`):
    let auth_attr = vfs_a.lookup(src_attr.ino, "auth").unwrap();
    assert_eq!(vfs_a.lookup(auth_attr.ino, ".env"), Err(VfsFault::Denied));
    assert_eq!(
        vfs_a.lookup(auth_attr.ino, "absent.rs"),
        Err(VfsFault::Missing)
    );
    let auth_dh = vfs_a.opendir(auth_attr.ino).unwrap();
    let entries = vfs_a.readdir(auth_attr.ino, auth_dh, 0).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "login.rs");
    vfs_a.release(auth_attr.ino, auth_dh).unwrap();

    // Open `src/auth/login.rs` on BOTH sibling engines, read a slice (`ReadSlice` offset=7, size=5):
    let login_a = vfs_a.lookup(auth_attr.ino, "login.rs").unwrap();
    let fh_a = vfs_a.open(login_a.ino, false, false, false).unwrap();
    assert_eq!(vfs_a.read(login_a.ino, fh_a, 7, 5).unwrap(), b"login");

    let src_b = vfs_b.lookup(INO_ROOT, "src").unwrap();
    let auth_b = vfs_b.lookup(src_b.ino, "auth").unwrap();
    let login_b = vfs_b.lookup(auth_b.ino, "login.rs").unwrap();
    let fh_b = vfs_b.open(login_b.ino, false, false, false).unwrap();
    assert_eq!(vfs_b.read(login_b.ino, fh_b, 0, 6).unwrap(), b"pub fn");

    // Revoke `chain_a` live while `fh_a` is HELD OPEN!
    fx.revoke_chain_hop(&chain_a, 0);

    // Very next `read` on ALREADY-OPEN `fh_a` AND `readdir(INO_ROOT)` MUST fail with `VfsFault::Denied` (`EACCES`),
    // `release` MUST still succeed without leaking handles, and sibling `vfs_b` stays readable!
    assert_eq!(vfs_a.read(login_a.ino, fh_a, 0, 16), Err(VfsFault::Denied));
    let rev_root_dh = vfs_a.opendir(INO_ROOT).unwrap();
    assert_eq!(
        vfs_a.readdir(INO_ROOT, rev_root_dh, 0),
        Err(VfsFault::Denied)
    );
    vfs_a.release(INO_ROOT, rev_root_dh).unwrap();
    assert_eq!(vfs_a.open_handle_count(), 1);
    vfs_a.release(login_a.ino, fh_a).unwrap();
    assert_eq!(vfs_a.open_handle_count(), 0);
    assert_eq!(
        vfs_b.read(login_b.ino, fh_b, 0, 32).unwrap(),
        b"pub fn login() -> bool { true }\n"
    );
    vfs_b.release(login_b.ino, fh_b).unwrap();

    // Verify `Policy.schema = 1` whole-file `ReadFile` compatibility:
    let fx_v1 = LiveGatewayFixture::start("rev-v1", SCHEMA_VERSION);
    let w_v1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let c_v1_raw = mint_root_grant(
        &fx_v1.root_kp,
        &w_v1.public_key(),
        fx_v1.deployment.clone(),
        GrantParams {
            scope: scope_auth,
            mask: mask_rl,
            can_delegate: false,
            not_before: fx_v1.now - 60,
            exp: fx_v1.now + 3600,
        },
    )
    .unwrap();
    let c_v1 = DelegationChain::decode_exact(&c_v1_raw).unwrap();
    let mut vfs_v1 = EnforcedVfsEngine::new(VfsInitParams {
        source: KeyringGatewaySource::connect_primary(SourceConnectParams {
            leaf_key: w_v1,
            primary_chain: c_v1,
            epoch: fx_v1.epoch.clone(),
            gateway_pub: fx_v1.gw_pub.clone(),
            gateway_socket: fx_v1.sock_path.clone(),
            now: fx_v1.now,
        })
        .unwrap(),
        base_snapshot: fx_v1.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_auth,
        primary_excludes: Vec::new(),
        review_overlay: false,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();
    let s1 = vfs_v1.lookup(INO_ROOT, "src").unwrap();
    let a1 = vfs_v1.lookup(s1.ino, "auth").unwrap();
    let l1 = vfs_v1.lookup(a1.ino, "login.rs").unwrap();
    let h1 = vfs_v1.open(l1.ino, false, false, false).unwrap();
    assert_eq!(vfs_v1.read(l1.ino, h1, 7, 5).unwrap(), b"login");
    vfs_v1.release(l1.ino, h1).unwrap();
}

#[test]
fn live_control_socket_v3_hot_reload_tether_guards_expiry_and_asymmetric_revocation() {
    let fx = LiveGatewayFixture::start("hot-reload", SCHEMA_VERSION_V2);
    let tmp = TempHarnessDir::new("hot-stores");
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let mask_rl =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();

    let primary_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    let primary_chain = DelegationChain::decode_exact(&primary_raw).unwrap();

    let session_store = LocalSessionStore::open_or_init(&tmp.path().join("sessions")).unwrap();
    let session_id = random_object_id().unwrap();
    let (ctl_guard, ctl_listener) = ControlEndpointGuard::bind_private().unwrap();
    let ctl_sock = ctl_guard.socket_path().to_path_buf();

    let worker_copy = KeyPair::from_secret_bytes(&worker.to_secret_bytes()).unwrap();
    let engine = Arc::new(Mutex::new(
        EnforcedVfsEngine::new(VfsInitParams {
            source: KeyringGatewaySource::connect_primary(SourceConnectParams {
                leaf_key: worker_copy,
                primary_chain: primary_chain.clone(),
                epoch: fx.epoch.clone(),
                gateway_pub: fx.gw_pub.clone(),
                gateway_socket: fx.sock_path.clone(),
                now: fx.now,
            })
            .unwrap(),
            base_snapshot: fx.base_snapshot.clone(),
            backing: None,
            delta_overlay: false,
            primary_include: scope_auth,
            primary_excludes: Vec::new(),
            review_overlay: false,
            budgets: OverlayBudgets::default(),
        })
        .unwrap(),
    ));
    let mut ctl_srv = RunningControlServer::spawn(
        ctl_guard,
        ctl_listener,
        Arc::clone(&engine),
        session_store,
        session_id,
        ProfileId::Default,
        Arc::new(SealGuard::new(
            PassedVariables::default(),
            || unreachable!(),
        )),
    );

    // Before hot-reload: `src/payments` is completely invisible (`Denied`):
    {
        let mut g = engine.lock().unwrap();
        let s = g.lookup(INO_ROOT, "src").unwrap();
        assert_eq!(g.lookup(s.ino, "payments"), Err(VfsFault::Denied));
    }

    // Negative control 1: untethered `Hop.version = 2` grant for `src/payments/stripe.rs` MUST be rejected!
    let stripe_scope = ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap();
    let untethered_v2 = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: stripe_scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: fx.now - 10,
            exp: fx.now + 300,
        },
    )
    .unwrap();
    assert!(send_control_install_chain(&ctl_sock, &untethered_v2).is_err());

    // Negative control 2: `Hop.version = 3` tethered to a DIFFERENT unrelated chain MUST be rejected!
    let decoy_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 10,
            exp: fx.now + 600,
        },
    )
    .unwrap();
    let (decoy_deps, _) =
        extract_chain_dependencies(&[(&decoy_raw, None)], &fx.deployment).unwrap();
    let wrong_tether_v3 = mint_root_grant_v3(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: stripe_scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: fx.now - 10,
            exp: fx.now + 300,
        },
        decoy_deps,
    )
    .unwrap();
    assert!(send_control_install_chain(&ctl_sock, &wrong_tether_v3).is_err());

    // Negative controls 3-5: tethered `Hop.version = 3` chains with `PrefixSubtree`, `can_delegate`,
    // or `WriteFile` bit set MUST all be rejected on `ctl.sock`!
    let (primary_deps_nc, _) =
        extract_chain_dependencies(&[(&primary_raw, None)], &fx.deployment).unwrap();
    for (bad_scope, bad_mask, bad_del) in [
        (
            ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/payments").unwrap(),
            CallOperation::ReadFile.required_mask(),
            false,
        ),
        (stripe_scope, CallOperation::ReadFile.required_mask(), true),
        (
            stripe_scope,
            CallOperation::ReadFile.required_mask() | CallOperation::WriteFile.required_mask(),
            false,
        ),
    ] {
        let bad_v3 = mint_root_grant_v3(
            &fx.root_kp,
            &worker.public_key(),
            fx.deployment.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: bad_scope,
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: bad_mask,
                can_delegate: bad_del,
                not_before: fx.now - 10,
                exp: fx.now + 300,
            },
            primary_deps_nc.clone(),
        )
        .unwrap();
        assert!(send_control_install_chain(&ctl_sock, &bad_v3).is_err());
    }

    // Positive: `AccessStore` `request -> approve` produces a `Hop.version = 3` chain tethered to `primary_raw`;
    // hot-installing over `ctl_sock` immediately unlocks `src/payments/stripe.rs`!
    let approve_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .max(fx.now);
    let access_store = AccessStore::open_or_init(&tmp.path().join("access")).unwrap();
    let (req_view, _) = access_store
        .submit_request(
            &fx.epoch,
            AccessRequestSubmission {
                session_chain_bytes: &primary_raw,
                leaf_key: &worker,
                namespace_id: NAMESPACE_FILESYSTEM,
                op_mask: CallOperation::ReadFile.required_mask(),
                target_scope: stripe_scope,
                requested_duration_s: 300,
                reason: "inspect stripe charge helper",
                now: approve_now,
            },
        )
        .unwrap();
    let (_, approved_stripe_raw) = access_store
        .approve_request(
            &fx.epoch,
            req_view.request_id(),
            ApprovalAuthority::SingleKey {
                issuer_key: &fx.root_kp,
                issuer_chain_bytes: None,
            },
            ApprovalTerms {
                approved_duration_s: Some(15),
                quotas: Vec::new(),
                now: approve_now,
            },
        )
        .unwrap();
    send_control_install_chain(&ctl_sock, &approved_stripe_raw).unwrap();

    // Also install a second tethered `Hop v3` grant for `src/billing/ledger.rs` (`exp = fx.now + 600`):
    let ledger_scope = ResourceScope::parse_fs(MatchMode::Exact, "src/billing/ledger.rs").unwrap();
    let (primary_deps, _) =
        extract_chain_dependencies(&[(&primary_raw, None)], &fx.deployment).unwrap();
    let approved_ledger_raw = mint_root_grant_v3(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ledger_scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: fx.now - 10,
            exp: fx.now + 600,
        },
        primary_deps,
    )
    .unwrap();
    let ledger_chain = DelegationChain::decode_exact(&approved_ledger_raw).unwrap();
    send_control_install_chain(&ctl_sock, &approved_ledger_raw).unwrap();

    let (login_ino, fh_login, stripe_ino, fh_stripe, ledger_ino, fh_ledger) = {
        let mut g = engine.lock().unwrap();
        let src = g.lookup(INO_ROOT, "src").unwrap();
        let pay = g.lookup(src.ino, "payments").unwrap();
        // `ls src/payments` and `cat src/payments/other.rs` remain `Denied` (`EACCES`):
        let pay_dh = g.opendir(pay.ino).unwrap();
        assert_eq!(g.readdir(pay.ino, pay_dh, 0), Err(VfsFault::Denied));
        g.release(pay.ino, pay_dh).unwrap();
        assert_eq!(g.lookup(pay.ino, "other.rs"), Err(VfsFault::Denied));

        let stripe = g.lookup(pay.ino, "stripe.rs").unwrap();
        let fh_s = g.open(stripe.ino, false, false, false).unwrap();
        assert_eq!(
            g.read(stripe.ino, fh_s, 0, 64).unwrap(),
            b"pub fn charge_cents() -> u64 { 500 }\n"
        );

        let bill = g.lookup(src.ino, "billing").unwrap();
        let ledger = g.lookup(bill.ino, "ledger.rs").unwrap();
        let fh_l = g.open(ledger.ino, false, false, false).unwrap();
        assert_eq!(
            g.read(ledger.ino, fh_l, 0, 64).unwrap(),
            b"pub struct Ledger;\n"
        );

        let auth = g.lookup(src.ino, "auth").unwrap();
        let login = g.lookup(auth.ino, "login.rs").unwrap();
        let fh_a = g.open(login.ino, false, false, false).unwrap();
        (login.ino, fh_a, stripe.ino, fh_s, ledger.ino, fh_l)
    };

    // Automatic expiry eviction: advance clock past `stripe`'s 15s lease (`approve_now + 20`, within `skew = 30`):
    {
        let mut g = engine.lock().unwrap();
        g.set_clock_override(Some(approve_now + 20));
        assert_eq!(g.read(stripe_ino, fh_stripe, 0, 16), Err(VfsFault::Denied));
        let src = g.lookup(INO_ROOT, "src").unwrap();
        assert_eq!(g.lookup(src.ino, "payments"), Err(VfsFault::Denied));
        // Primary `login.rs` and longer-lived `ledger.rs` still read cleanly:
        assert_eq!(g.read(login_ino, fh_login, 0, 6).unwrap(), b"pub fn");
        assert_eq!(
            g.read(ledger_ino, fh_ledger, 0, 64).unwrap(),
            b"pub struct Ledger;\n"
        );
        g.set_clock_override(None);
    }

    // Asymmetric revocation 1: revoke ONLY supplemental `ledger_chain` -> `ledger` open fd fails,
    // while primary `login.rs` open fd continues working!
    let ledger_re_raw = mint_root_grant_v3(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: stripe_scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: fx.now - 10,
            exp: fx.now + 600,
        },
        extract_chain_dependencies(&[(&primary_raw, None)], &fx.deployment)
            .unwrap()
            .0,
    )
    .unwrap();
    send_control_install_chain(&ctl_sock, &ledger_re_raw).unwrap();
    let (stripe2_ino, fh_stripe2) = {
        let mut g = engine.lock().unwrap();
        let src = g.lookup(INO_ROOT, "src").unwrap();
        let pay = g.lookup(src.ino, "payments").unwrap();
        let st = g.lookup(pay.ino, "stripe.rs").unwrap();
        let fh = g.open(st.ino, false, false, false).unwrap();
        (st.ino, fh)
    };
    fx.revoke_chain_hop(&ledger_chain, 0);
    {
        let mut g = engine.lock().unwrap();
        assert_eq!(g.read(ledger_ino, fh_ledger, 0, 16), Err(VfsFault::Denied));
        assert_eq!(g.read(login_ino, fh_login, 0, 6).unwrap(), b"pub fn");
        assert_eq!(g.read(stripe2_ino, fh_stripe2, 0, 6).unwrap(), b"pub fn");
    }

    // Asymmetric revocation 2: revoke PRIMARY `primary_chain` (`index = 0`) -> cuts off open fds
    // on BOTH primary `login.rs` AND tethered supplemental `stripe.rs` immediately!
    fx.revoke_chain_hop(&primary_chain, 0);
    {
        let mut g = engine.lock().unwrap();
        assert_eq!(g.read(login_ino, fh_login, 0, 16), Err(VfsFault::Denied));
        assert_eq!(
            g.read(stripe2_ino, fh_stripe2, 0, 16),
            Err(VfsFault::Denied)
        );
        g.release(login_ino, fh_login).unwrap();
        g.release(stripe_ino, fh_stripe).unwrap();
        g.release(ledger_ino, fh_ledger).unwrap();
        g.release(stripe2_ino, fh_stripe2).unwrap();
        assert_eq!(g.open_handle_count(), 0);
    }
    ctl_srv.shutdown();
}

pub(super) fn start_review_session(
    store: &LocalSessionStore,
    fx: &LiveGatewayFixture,
    workspace: &CanonicalName,
    worker_chain: &[u8],
    control_socket: &Path,
) -> capgate_protocol::ObjectId {
    if cfg!(target_os = "linux") {
        return store
            .prepare_enforced_session(PrepareEnforcedParams {
                workspace_name: workspace,
                changes: SessionChangesMode::Review,
                session_id: None,
                worker_chain_bytes: worker_chain,
                epoch: &fx.epoch,
                live_state: None,
                bound_state_deployment: None,
                control_socket_path: control_socket,
                now: fx.now,
            })
            .unwrap()
            .session_id;
    }
    let (view, _) = store
        .create_staged_review_session(workspace, worker_chain, &fx.epoch, None, fx.now)
        .unwrap();
    view.session_id()
}

#[test]
fn a_running_session_cannot_be_frozen_while_a_change_holds_a_passed_value() {
    const TOKEN: &str = "synthetic-token-91c4";
    let fx = LiveGatewayFixture::start("seal", SCHEMA_VERSION_V2);
    let tmp = TempHarnessDir::new("seal-store");
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::ListDirectory.required_mask()
                | CallOperation::WriteFile.required_mask(),
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    let store = LocalSessionStore::open_or_init(&tmp.path().join("sessions")).unwrap();
    let workspace = CanonicalName::parse("proj").unwrap();
    store
        .init_workspace(&workspace, &fx.ws_dir, ProfileId::Default)
        .unwrap();
    let (ctl_guard, ctl_listener) = ControlEndpointGuard::bind_private().unwrap();
    let ctl_sock = ctl_guard.socket_path().to_path_buf();
    let session_id = start_review_session(&store, &fx, &workspace, &raw, &ctl_sock);
    let engine = EnforcedVfsEngine::new(VfsInitParams {
        source: KeyringGatewaySource::connect_primary(SourceConnectParams {
            leaf_key: worker,
            primary_chain: DelegationChain::decode_exact(&raw).unwrap(),
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        })
        .unwrap(),
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope,
        primary_excludes: Vec::new(),
        review_overlay: true,
        budgets: OverlayBudgets::default(),
    });
    let engine = Arc::new(Mutex::new(engine.unwrap()));
    let names = ["AGENT_TOKEN".to_owned()];
    let passed = PassedVariables::read(&names, &[], |_| Some(TOKEN.into()));
    let seal = SealGuard::new(passed.ok().unwrap(), || fx.base_snapshot.clone());
    let mut server = RunningControlServer::spawn(
        ctl_guard,
        ctl_listener,
        Arc::clone(&engine),
        store,
        session_id,
        ProfileId::Default,
        Arc::new(seal),
    );

    let auth = {
        let mut g = engine.lock().unwrap();
        let src = g.lookup(INO_ROOT, "src").unwrap();
        let auth = g.lookup(src.ino, "auth").unwrap();
        let (file, handle) = g.create(auth.ino, "notes.txt", 0o644, false).unwrap();
        g.write(file.ino, handle, 0, TOKEN.as_bytes()).unwrap();
        g.release(file.ino, handle).unwrap();
        auth.ino
    };
    let refused = send_control_freeze(&ctl_sock).unwrap_err();
    assert!(
        refused.contains("src/auth/notes.txt contains the value of AGENT_TOKEN"),
        "{refused}"
    );
    assert!(!refused.contains(TOKEN));
    // The session can still correct the file, and then freezing works.
    assert!(engine.lock().unwrap().is_writable_mount());
    engine.lock().unwrap().unlink(auth, "notes.txt").unwrap();
    send_control_freeze(&ctl_sock).unwrap();
    assert!(!engine.lock().unwrap().is_writable_mount());
    server.shutdown();
}

#[test]
fn private_review_overlay_atomic_editor_save_enospc_rollback_freeze_cutoff_and_revocation() {
    let fx = LiveGatewayFixture::start("review-ov", SCHEMA_VERSION_V2);
    let tmp = TempHarnessDir::new("review-store");
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let ex_env = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/.env").unwrap();
    let mask_rlw = CallOperation::ReadFile.required_mask()
        | CallOperation::ListDirectory.required_mask()
        | CallOperation::WriteFile.required_mask();

    let worker_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: vec![ex_env],
            quotas: Vec::new(),
            mask: mask_rlw,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    let worker_chain = DelegationChain::decode_exact(&worker_raw).unwrap();

    let session_store = LocalSessionStore::open_or_init(&tmp.path().join("sessions")).unwrap();
    let ws_name = CanonicalName::parse("proj").unwrap();
    let _ = session_store
        .init_workspace(&ws_name, &fx.ws_dir, ProfileId::Default)
        .unwrap();

    // Tight deterministic budgets to test `ENOSPC` rollback without allocating 32 MiB:
    let tight_budgets = OverlayBudgets {
        max_events: 28,
        max_entries: 7, // projected entries: `src`, `src/auth`, `src/auth/login.rs` (3) -> room for 4 more
        max_file_bytes: 128,
        max_total_bytes: 256,
    };

    let (ctl_guard, ctl_listener) = ControlEndpointGuard::bind_private().unwrap();
    let ctl_sock = ctl_guard.socket_path().to_path_buf();

    // Create a session directory in `session_store` so `send_control_freeze` + `freeze_or_diff_session` compose end-to-end:
    let session_id = start_review_session(&session_store, &fx, &ws_name, &worker_raw, &ctl_sock);

    let engine = Arc::new(Mutex::new(
        EnforcedVfsEngine::new(VfsInitParams {
            source: KeyringGatewaySource::connect_primary(SourceConnectParams {
                leaf_key: worker,
                primary_chain: worker_chain.clone(),
                epoch: fx.epoch.clone(),
                gateway_pub: fx.gw_pub.clone(),
                gateway_socket: fx.sock_path.clone(),
                now: fx.now,
            })
            .unwrap(),
            base_snapshot: fx.base_snapshot.clone(),
            backing: None,
            delta_overlay: false,
            primary_include: scope_auth,
            primary_excludes: vec![ex_env],
            review_overlay: true,
            budgets: tight_budgets,
        })
        .unwrap(),
    ));
    let mut ctl_srv = RunningControlServer::spawn(
        ctl_guard,
        ctl_listener,
        Arc::clone(&engine),
        session_store.clone(),
        session_id,
        ProfileId::Default,
        Arc::new(SealGuard::new(
            PassedVariables::default(),
            || unreachable!(),
        )),
    );

    let open_writer_handle = {
        let mut g = engine.lock().unwrap();
        let src = g.lookup(INO_ROOT, "src").unwrap();
        // Writing outside granted `src/auth` or to carved-out `src/auth/.env` MUST fail with `Denied`:
        assert_eq!(
            g.create(src.ino, "escape.rs", 0o644, false),
            Err(VfsFault::Denied)
        );
        let auth = g.lookup(src.ino, "auth").unwrap();
        assert_eq!(
            g.create(auth.ino, ".env", 0o644, false),
            Err(VfsFault::Denied)
        );

        // 1. Atomic editor save + cross-directory regular-file rename + `O_APPEND`:
        let sub_dir = g.mkdir(auth.ino, "subdir").unwrap();
        assert_eq!(
            g.getattr(sub_dir.ino, None).unwrap().kind,
            VfsNodeKind::Directory
        );

        let (tmp_attr, tmp_fh) = g.create(sub_dir.ino, "login.rs.tmp", 0o644, false).unwrap();
        let new_code = b"pub fn login() -> bool { false }\nTRAILING";
        assert_eq!(
            g.write(tmp_attr.ino, tmp_fh, 0, new_code).unwrap(),
            new_code.len() as u32
        );
        let trunc_attr = g.truncate(tmp_attr.ino, Some(tmp_fh), 33).unwrap();
        assert_eq!(trunc_attr.size, 33);
        let _ = g.chmod(tmp_attr.ino, 0o755).unwrap();
        g.fsync(tmp_attr.ino, tmp_fh).unwrap();
        g.release(tmp_attr.ino, tmp_fh).unwrap();
        // Cross-directory move from `src/auth/subdir/login.rs.tmp` -> `src/auth/login.rs`:
        g.rename(sub_dir.ino, "login.rs.tmp", auth.ino, "login.rs", false)
            .unwrap();
        g.rmdir(auth.ino, "subdir").unwrap();
        assert!(g.export_review_overlay().unwrap().is_some());

        // Backing workspace file MUST remain completely untouched!
        assert_eq!(
            fs::read(fx.ws_dir.join("src/auth/login.rs")).unwrap(),
            b"pub fn login() -> bool { true }\n"
        );

        // 2. Delete-and-recreate + `O_APPEND` writes (`offset` ignored, appended to EOF):
        let (sc_attr, sc_fh) = g.create(auth.ino, "scratch.rs", 0o644, false).unwrap();
        g.release(sc_attr.ino, sc_fh).unwrap();
        g.unlink(auth.ino, "scratch.rs").unwrap();
        assert_eq!(g.lookup(auth.ino, "scratch.rs"), Err(VfsFault::Missing));
        let (sc2_attr, sc2_fh) = g.create(auth.ino, "scratch.rs", 0o644, true).unwrap();
        g.write(sc2_attr.ino, sc2_fh, 0, b"// rec").unwrap();
        g.write(sc2_attr.ino, sc2_fh, 0, b"reated\n").unwrap();

        // 3. `ENOSPC` (`VfsFault::NoSpace`) budget exhaustion MUST preserve prior staged state untouched!
        let big_payload = vec![b'x'; 200]; // > max_file_bytes (128)
        assert_eq!(
            g.write(sc2_attr.ino, sc2_fh, 0, &big_payload),
            Err(VfsFault::NoSpace)
        );
        let read_fh = g.open(sc2_attr.ino, false, false, false).unwrap();
        assert_eq!(
            g.read(sc2_attr.ino, read_fh, 0, 64).unwrap(),
            b"// recreated\n"
        );
        g.release(sc2_attr.ino, read_fh).unwrap();

        (auth.ino, sc2_attr.ino, sc2_fh)
    };

    // 3b. Pre-validation negative control: `validate_freeze_preflight` with mismatched policy
    //     MUST fail closed BEFORE signaling `ctl.sock`, leaving the live overlay writable!
    let wrong_epoch = Provisioning {
        deployment: Deployment {
            audience: CanonicalName::parse("wrong-audience").unwrap(),
            workspace: fx.deployment.workspace,
        },
        profile: ProfileId::Default,
        mode: fx.epoch.policy().mode,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: fx.root_kp.public_key(),
        gateway: fx.gw_pub.clone(),
        valid_from: fx.now - 300,
        valid_until: fx.now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    assert!(
        session_store
            .validate_freeze_preflight(session_id, &wrong_epoch, None, fx.now)
            .is_err()
    );
    assert!(engine.lock().unwrap().is_writable_mount());
    session_store
        .validate_freeze_preflight(session_id, &fx.epoch, None, fx.now)
        .unwrap();

    // 4. Live `send_control_freeze` (`capgate session freeze`) flips generation and immediately
    //    blocks ALREADY-OPEN writable `sc2_fh` (`VfsFault::Frozen` -> `EACCES`) and new `create` (`ReadOnlyFs` -> `EROFS`)!
    send_control_freeze(&ctl_sock).unwrap();
    {
        let mut g = engine.lock().unwrap();
        assert!(!g.is_writable_mount());
        assert_eq!(g.generation(), 2);
        assert_eq!(
            g.write(
                open_writer_handle.1,
                open_writer_handle.2,
                0,
                b"after-freeze"
            ),
            Err(VfsFault::Frozen)
        );
        assert_eq!(
            g.create(open_writer_handle.0, "late.rs", 0o644, false),
            Err(VfsFault::ReadOnlyFs)
        );
        g.release(open_writer_handle.1, open_writer_handle.2)
            .unwrap();
    }

    // Seal frozen candidate in `LocalSessionStore` and verify 1-for-1 manifest changes!
    let (frozen_view, manifest, rendered_diff) = session_store
        .freeze_or_diff_session(session_id, Some(&fx.epoch), None, Some(fx.now))
        .unwrap();
    assert_eq!(frozen_view.status(), LocalSessionLifecycle::Frozen);
    assert_eq!(manifest.changes().len(), 2); // modified `src/auth/login.rs` + added `src/auth/scratch.rs`
    assert!(rendered_diff.contains("src/auth/login.rs"));
    assert!(rendered_diff.contains("src/auth/scratch.rs"));
    ctl_srv.shutdown();

    // 5. Held writable overlay handle revocation: revoking primary grant immediately denies open-fd overlay write!
    let w2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let w2_raw = mint_root_grant_v2(
        &fx.root_kp,
        &w2.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: mask_rlw,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    let w2_chain = DelegationChain::decode_exact(&w2_raw).unwrap();
    let mut vfs2 = EnforcedVfsEngine::new(VfsInitParams {
        source: KeyringGatewaySource::connect_primary(SourceConnectParams {
            leaf_key: w2,
            primary_chain: w2_chain.clone(),
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        })
        .unwrap(),
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_auth,
        primary_excludes: Vec::new(),
        review_overlay: true,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();
    let s2 = vfs2.lookup(INO_ROOT, "src").unwrap();
    let a2 = vfs2.lookup(s2.ino, "auth").unwrap();
    let (f_attr, f_wfh) = vfs2.create(a2.ino, "live.rs", 0o644, false).unwrap();
    vfs2.write(f_attr.ino, f_wfh, 0, b"ok").unwrap();
    fx.revoke_chain_hop(&w2_chain, 0);
    assert_eq!(
        vfs2.write(f_attr.ino, f_wfh, 2, b"denied"),
        Err(VfsFault::Denied)
    );
    assert_eq!(
        vfs2.rename(a2.ino, "live.rs", a2.ino, "moved.rs", false),
        Err(VfsFault::Denied)
    );
    vfs2.release(f_attr.ino, f_wfh).unwrap();
}

#[test]
fn empty_subtree_review_overlay_revokes_held_writer_over_gateway() {
    let fx = LiveGatewayFixture::start("empty-sub", SCHEMA_VERSION_V2);
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    // `src/new_feature` does NOT exist in `base_snapshot` (zero pre-existing entries in subtree!):
    let scope_new = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/new_feature").unwrap();
    let mask_rlw = CallOperation::ReadFile.required_mask()
        | CallOperation::ListDirectory.required_mask()
        | CallOperation::WriteFile.required_mask();
    let raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_new,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: mask_rlw,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&raw).unwrap();
    let mut vfs = EnforcedVfsEngine::new(VfsInitParams {
        source: KeyringGatewaySource::connect_primary(SourceConnectParams {
            leaf_key: worker,
            primary_chain: chain.clone(),
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        })
        .unwrap(),
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_new,
        primary_excludes: Vec::new(),
        review_overlay: true,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();

    let src = vfs.lookup(INO_ROOT, "src").unwrap();
    let feat = vfs.lookup(src.ino, "new_feature").unwrap();
    let (file_attr, wfh) = vfs.create(feat.ino, "mod.rs", 0o644, false).unwrap();
    assert_eq!(
        vfs.write(file_attr.ino, wfh, 0, b"pub fn v1() {}\n"),
        Ok(15)
    );

    // Revoke the empty-subtree primary grant live!
    fx.revoke_chain_hop(&chain, 0);
    // Synthetic in-scope gateway liveness probe MUST catch revocation and return `Denied` (`EACCES`)!
    assert_eq!(
        vfs.write(file_attr.ino, wfh, 15, b"post-revoke"),
        Err(VfsFault::Denied)
    );
    assert_eq!(vfs.read(file_attr.ino, wfh, 0, 15), Err(VfsFault::Denied));
    vfs.release(file_attr.ino, wfh).unwrap();
}

#[test]
fn degraded_fuse_detach_marks_workspace_and_refuses_reuse_until_clean() {
    let tmp = TempHarnessDir::new("degraded");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(ws_dir.join("src")).unwrap();
    fs::write(ws_dir.join("src/lib.rs"), b"pub fn ok() {}\n").unwrap();

    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("degraded-test").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Enforced,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let chain_raw = mint_root_grant_v2(
        &root_kp,
        &worker_kp.public_key(),
        dep,
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3600,
        },
    )
    .unwrap();

    let session_store = LocalSessionStore::open_or_init(&tmp.path().join("sessions")).unwrap();
    let ws_name = CanonicalName::parse("repo").unwrap();
    session_store
        .init_workspace(&ws_name, &ws_dir, ProfileId::Default)
        .unwrap();
    let (ctl_guard, _ctl_listener) = ControlEndpointGuard::bind_private().unwrap();
    let prep = session_store
        .prepare_enforced_session(PrepareEnforcedParams {
            workspace_name: &ws_name,
            changes: SessionChangesMode::ReadOnly,
            session_id: None,
            worker_chain_bytes: &chain_raw,
            epoch: &epoch,
            live_state: None,
            bound_state_deployment: None,
            control_socket_path: ctl_guard.socket_path(),
            now,
        })
        .unwrap();
    let _ = session_store
        .finish_enforced_session(prep.session_id, None, 137, true)
        .unwrap();

    let reuse_err = session_store
        .prepare_enforced_session(PrepareEnforcedParams {
            workspace_name: &ws_name,
            changes: SessionChangesMode::ReadOnly,
            session_id: None,
            worker_chain_bytes: &chain_raw,
            epoch: &epoch,
            live_state: None,
            bound_state_deployment: None,
            control_socket_path: ctl_guard.socket_path(),
            now,
        })
        .err()
        .expect("must refuse workspace reuse after degraded MNT_DETACH");
    assert!(
        reuse_err.to_string().contains("MNT_DETACH"),
        "unexpected error: {reuse_err}"
    );
}

#[test]
fn embedded_open_time_auth_cuts_ipc_and_enforces_zero_window_revocation_and_expiry() {
    use super::revocation::SessionRevocationTracker;
    use std::sync::atomic::AtomicU64;

    let tracker = Arc::new(SessionRevocationTracker::default());
    let tracker_obs = Arc::clone(&tracker);
    let record_count = Arc::new(AtomicU64::new(0));
    let record_count_obs = Arc::clone(&record_count);
    let fx = LiveGatewayFixture::start_observed(
        "fast-open-zero-win",
        SCHEMA_VERSION_V2,
        |_| {},
        move |gw| {
            tracker_obs.sync_from_store(gw.store());
            if let Ok(recs) = gw.store().load_log_records() {
                record_count_obs.store(recs.len() as u64, Ordering::SeqCst);
            }
        },
    );
    // Write a 200 KiB file (> 64 KiB ReadSlice prefix) to exercise both prefix cache and tail slice.
    let big_bytes: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
    fs::write(fx.ws_dir.join("src/auth/big.bin"), &big_bytes).unwrap();
    let base_snapshot = WorkspaceTreeSnapshot::scan_dir(&fx.ws_dir, false).unwrap();

    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let mask_rl =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    let chain_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 300,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_raw).unwrap();

    let source = KeyringGatewaySource::connect_primary_with_revocation(
        SourceConnectParams {
            leaf_key: worker,
            primary_chain: chain.clone(),
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        },
        Some(Arc::clone(&tracker)),
    )
    .unwrap();
    let mut vfs = EnforcedVfsEngine::new(VfsInitParams {
        source,
        base_snapshot,
        backing: None,
        delta_overlay: false,
        primary_include: scope_auth,
        primary_excludes: Vec::new(),
        review_overlay: false,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();

    // 1. Lookup + getattr + open + multi-chunk read on small file emits ONLY 1 action (3 log records: Auth + Dispatch + Exec).
    let before_recs = record_count.load(Ordering::SeqCst);
    let src_attr = vfs.lookup(INO_ROOT, "src").unwrap();
    let auth_attr = vfs.lookup(src_attr.ino, "auth").unwrap();
    let login_attr = vfs.lookup(auth_attr.ino, "login.rs").unwrap();
    let _ = vfs.getattr(login_attr.ino, None).unwrap();
    let fh = vfs.open(login_attr.ino, false, false, false).unwrap();
    let _ = vfs.getattr(login_attr.ino, Some(fh)).unwrap();
    let c1 = vfs.read(login_attr.ino, fh, 0, 10).unwrap();
    let c2 = vfs.read(login_attr.ino, fh, 10, 10).unwrap();
    let c3 = vfs.read(login_attr.ino, fh, 20, 64).unwrap();
    let combined = [c1, c2, c3].concat();
    assert_eq!(combined, b"pub fn login() -> bool { true }\n");
    let after_small_recs = record_count.load(Ordering::SeqCst);
    assert_eq!(
        after_small_recs - before_recs,
        3,
        "expected exactly 1 authorized ReadSlice (3 log records: Auth+Dispatch+Exec), got {}",
        after_small_recs - before_recs
    );

    // 2. Large file (> 64 KiB): prefix served from open-time cache, tail fetched cleanly via ReadSlice.
    let big_attr = vfs.lookup(auth_attr.ino, "big.bin").unwrap();
    let big_fh = vfs.open(big_attr.ino, false, false, false).unwrap();
    let p0 = vfs.read(big_attr.ino, big_fh, 0, 32_768).unwrap();
    let p1 = vfs.read(big_attr.ino, big_fh, 32_768, 32_768).unwrap();
    let tail = vfs.read(big_attr.ino, big_fh, 150_000, 50_000).unwrap();
    assert_eq!(p0, &big_bytes[..32_768]);
    assert_eq!(p1, &big_bytes[32_768..65_536]);
    assert_eq!(tail, &big_bytes[150_000..200_000]);

    // 3. Instant expiry cutoff on held open handle (no IPC lag, zero window).
    vfs.set_clock_override(Some(fx.now + 300));
    assert_eq!(vfs.read(login_attr.ino, fh, 0, 16), Err(VfsFault::Denied));
    vfs.set_clock_override(Some(fx.now));
    assert!(vfs.read(login_attr.ino, fh, 0, 16).is_ok());

    // 4. Zero-window synchronous revocation on held open handles AND synthetic traversal ancestors!
    fx.revoke_chain_hop(&chain, 0);
    assert_eq!(vfs.read(login_attr.ino, fh, 0, 16), Err(VfsFault::Denied));
    assert_eq!(vfs.read(big_attr.ino, big_fh, 0, 16), Err(VfsFault::Denied));
    assert_eq!(vfs.lookup(INO_ROOT, "src"), Err(VfsFault::Denied));
    assert_eq!(vfs.getattr(src_attr.ino, None), Err(VfsFault::Denied));

    // 5. Negative control: halted embedded gateway fails closed immediately.
    tracker.mark_halted();
    assert_eq!(vfs.read(login_attr.ino, fh, 0, 16), Err(VfsFault::Denied));

    vfs.release(login_attr.ino, fh).unwrap();
    vfs.release(big_attr.ino, big_fh).unwrap();
}

#[test]
fn metered_filesystem_grant_enforces_exact_quota_on_open_handles() {
    use super::revocation::SessionRevocationTracker;
    use capgate_protocol::QuotaLimit;

    let tracker = Arc::new(SessionRevocationTracker::default());
    let tracker_obs = Arc::clone(&tracker);
    let fx = LiveGatewayFixture::start_observed(
        "metered-open-quota",
        SCHEMA_VERSION_V2,
        |_| {},
        move |gw| tracker_obs.sync_from_store(gw.store()),
    );
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let mask_rl =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    // File `src/auth/login.rs` is 32 bytes (> max_per_call=16), total budget 24 bytes.
    let chain_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 16, 24).unwrap(),
            ],
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 300,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_raw).unwrap();
    let source = KeyringGatewaySource::connect_primary_with_revocation(
        SourceConnectParams {
            leaf_key: worker,
            primary_chain: chain,
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        },
        Some(tracker),
    )
    .unwrap();
    let mut vfs = EnforcedVfsEngine::new(VfsInitParams {
        source,
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_auth,
        primary_excludes: Vec::new(),
        review_overlay: false,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();

    let src = vfs.lookup(INO_ROOT, "src").unwrap();
    let auth = vfs.lookup(src.ino, "auth").unwrap();
    let login = vfs.lookup(auth.ino, "login.rs").unwrap();
    // Open MUST succeed on a 32-byte file even though max_per_call is 16 bytes (0-byte open probe).
    let fh = vfs.open(login.ino, false, false, false).unwrap();
    assert_eq!(vfs.read(login.ino, fh, 0, 12).unwrap(), b"pub fn login");
    assert_eq!(vfs.read(login.ino, fh, 12, 12).unwrap(), b"() -> bool {");
    // 24/24 bytes spent: neither a new slice nor re-reading offset 0 may bypass the byte quota.
    assert_eq!(vfs.read(login.ino, fh, 24, 1), Err(VfsFault::Denied));
    assert_eq!(vfs.read(login.ino, fh, 0, 1), Err(VfsFault::Denied));
    vfs.release(login.ino, fh).unwrap();
}

#[test]
fn whole_tree_root_lookup_and_opendir_fail_closed_after_revocation_without_live_tracker() {
    let fx = LiveGatewayFixture::start("whole-tree-root-revoke", SCHEMA_VERSION_V2);
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let scope_all = ResourceScope::parse_fs(MatchMode::WholeTree, "").unwrap();
    let mask_rl =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    let chain_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_all,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 300,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_raw).unwrap();
    let source = KeyringGatewaySource::connect_primary(SourceConnectParams {
        leaf_key: worker,
        primary_chain: chain.clone(),
        epoch: fx.epoch.clone(),
        gateway_pub: fx.gw_pub.clone(),
        gateway_socket: fx.sock_path.clone(),
        now: fx.now,
    })
    .unwrap();
    let mut vfs = EnforcedVfsEngine::new(VfsInitParams {
        source,
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_all,
        primary_excludes: Vec::new(),
        review_overlay: false,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();

    // Before revocation: missing file under WholeTree root returns Missing, opendir succeeds.
    assert_eq!(vfs.lookup(INO_ROOT, "absent.txt"), Err(VfsFault::Missing));
    let dir_fh = vfs.opendir(INO_ROOT).unwrap();
    vfs.release(INO_ROOT, dir_fh).unwrap();

    // Revoke primary grant over socket.
    fx.revoke_chain_hop(&chain, 0);

    // After revocation: both lookup of an absent file and opendir/getattr on INO_ROOT MUST fail closed.
    assert_eq!(vfs.lookup(INO_ROOT, "absent.txt"), Err(VfsFault::Denied));
    assert_eq!(vfs.opendir(INO_ROOT), Err(VfsFault::Denied));
    assert_eq!(vfs.getattr(INO_ROOT, None), Err(VfsFault::Denied));
}

#[test]
fn whole_tree_root_metered_grant_fails_closed_after_revocation_with_live_tracker() {
    use super::revocation::SessionRevocationTracker;
    use capgate_protocol::QuotaLimit;

    let tracker = Arc::new(SessionRevocationTracker::default());
    let tracker_obs = Arc::clone(&tracker);
    let fx = LiveGatewayFixture::start_observed(
        "whole-tree-metered-revoke",
        SCHEMA_VERSION_V2,
        |_| {},
        move |gw| tracker_obs.sync_from_store(gw.store()),
    );
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let scope_all = ResourceScope::parse_fs(MatchMode::WholeTree, "").unwrap();
    let mask_rl =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    let chain_raw = mint_root_grant_v2(
        &fx.root_kp,
        &worker.public_key(),
        fx.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_all,
            excludes: Vec::new(),
            quotas: vec![QuotaLimit::new(0, 1, 20).unwrap()],
            mask: mask_rl,
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 300,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_raw).unwrap();
    let source = KeyringGatewaySource::connect_primary_with_revocation(
        SourceConnectParams {
            leaf_key: worker,
            primary_chain: chain.clone(),
            epoch: fx.epoch.clone(),
            gateway_pub: fx.gw_pub.clone(),
            gateway_socket: fx.sock_path.clone(),
            now: fx.now,
        },
        Some(tracker),
    )
    .unwrap();
    let mut vfs = EnforcedVfsEngine::new(VfsInitParams {
        source,
        base_snapshot: fx.base_snapshot.clone(),
        backing: None,
        delta_overlay: false,
        primary_include: scope_all,
        primary_excludes: Vec::new(),
        review_overlay: false,
        budgets: OverlayBudgets::default(),
    })
    .unwrap();

    assert_eq!(vfs.lookup(INO_ROOT, "absent.txt"), Err(VfsFault::Missing));
    let dir_fh = vfs.opendir(INO_ROOT).unwrap();
    vfs.release(INO_ROOT, dir_fh).unwrap();

    fx.revoke_chain_hop(&chain, 0);

    assert_eq!(vfs.lookup(INO_ROOT, "absent.txt"), Err(VfsFault::Denied));
    assert_eq!(vfs.opendir(INO_ROOT), Err(VfsFault::Denied));
    assert_eq!(vfs.getattr(INO_ROOT, None), Err(VfsFault::Denied));
}
