//! Non-blocking three-phase adapter concurrency and duplicate in-flight retry negative control.

use capgate_protocol::{
    AdapterCallV2, CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment,
    DomainId, EncodedKey, EnforcementMode, MAX_QUOTA_SLOTS, MatchMode, NAMESPACE_FILESYSTEM,
    ProfileId, ResourceScope, SCHEMA_VERSION_V2, SuiteId, TypedToolCall, to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AnchoredClock, EvaluatorBackend, Gateway, GatewayClient, GatewayServer,
    ResourceAdapter, RuntimeError, StateStore, WorkspaceExecutor, random_object_id,
};
use capgate_sdk::{
    GrantV2Params, KeyPair, Provisioning, ValidatedEpoch, mint_root_grant_v2,
    sign_revoke_submission, sign_typed_action,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct SlowAdapter {
    started: Mutex<Option<mpsc::Sender<()>>>,
    execs: Arc<AtomicUsize>,
    delay: Duration,
}

impl ResourceAdapter for SlowAdapter {
    fn namespace_id(&self) -> u16 {
        10
    }
    fn executor_id(&self) -> &str {
        "slow-test-adapter"
    }
    fn derive_cost(&self, _call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        Ok([1, 0])
    }
    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        _call: &TypedToolCall,
        _profile: ProfileId,
    ) -> AdapterExecOutcome {
        self.execs.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = self.started.lock().unwrap().take() {
            let _ = tx.send(());
        }
        std::thread::sleep(self.delay);
        AdapterExecOutcome::Succeeded {
            output: b"slow-ok".to_vec(),
            effect_digest: None,
        }
    }
}

struct ConcurrencyFixture {
    dir: PathBuf,
    sock: PathBuf,
    gw_pub: EncodedKey,
    root_kp: KeyPair,
    slow_leaf: Arc<KeyPair>,
    fast_leaf: KeyPair,
    slow_sub: Vec<u8>,
    fast_sub: Vec<u8>,
    rev_sub: Vec<u8>,
    started_rx: mpsc::Receiver<()>,
    execs: Arc<AtomicUsize>,
    srv_handle: std::thread::JoinHandle<()>,
}

fn create_temp_workspace() -> (PathBuf, PathBuf) {
    let nonce = random_object_id().unwrap();
    let dir = std::env::temp_dir().join(format!("cg-conc-{}", &to_hex(nonce.as_bytes())[..12]));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/doc.txt"), b"hello-concurrent\n").unwrap();
    (dir, ws)
}

fn build_epoch(
    deployment: &Deployment,
    root_pub: EncodedKey,
    gw_pub: EncodedKey,
    now: u64,
) -> ValidatedEpoch {
    Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root_pub,
        gateway: gw_pub,
        valid_from: now - 3600,
        valid_until: now + 86_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap()
}

fn sign_slow_request(
    root_kp: &KeyPair,
    leaf: &KeyPair,
    deployment: &Deployment,
    epoch: &ValidatedEpoch,
    now: u64,
) -> Vec<u8> {
    let raw = mint_root_grant_v2(
        root_kp,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: 10,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "billing").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 1,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3600,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&raw).unwrap();
    let body = b"payload".to_vec();
    let digest = capgate_crypto::digest_slot(leaf.suite(), DomainId::CallArgs, &body).into_bytes();
    let call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(
            10,
            0,
            ResourceScope::parse_resource(MatchMode::Exact, "billing/charge_1").unwrap(),
            None,
            digest,
            body,
        )
        .unwrap(),
    )
    .unwrap();
    sign_typed_action(&chain, leaf, epoch.policy(), 1, now, call).unwrap()
}

fn sign_fast_and_revoke(
    root_kp: &KeyPair,
    leaf: &KeyPair,
    deployment: &Deployment,
    epoch: &ValidatedEpoch,
    now: u64,
) -> (Vec<u8>, Vec<u8>) {
    let raw = mint_root_grant_v2(
        root_kp,
        &leaf.public_key(),
        deployment.clone(),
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
    let chain = DelegationChain::decode_exact(&raw).unwrap();
    let call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/doc.txt").unwrap(),
        None,
    )
    .unwrap();
    let act = sign_typed_action(&chain, leaf, epoch.policy(), 1, now, call).unwrap();
    let rev = sign_revoke_submission(&raw, 0, root_kp, epoch.policy(), now).unwrap();
    (act, rev)
}

fn setup_concurrency_fixture() -> ConcurrencyFixture {
    let (dir, ws) = create_temp_workspace();
    let (db, sock) = (dir.join("gw.db"), dir.join("gw.sock"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let slow_leaf = Arc::new(KeyPair::generate(SuiteId::Ed25519Compat).unwrap());
    let fast_leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_pub = gw_kp.public_key();
    let deployment = Deployment {
        audience: CanonicalName::parse("conc.example").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = build_epoch(&deployment, root_kp.public_key(), gw_pub.clone(), now);
    let (started_tx, started_rx) = mpsc::channel();
    let execs = Arc::new(AtomicUsize::new(0));
    let slow_adapter = Arc::new(SlowAdapter {
        started: Mutex::new(Some(started_tx)),
        execs: Arc::clone(&execs),
        delay: Duration::from_millis(800),
    });
    let mut gw = super::process::open_state(|| {
        let store = StateStore::provision_with_root(&db, &epoch, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp,
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap()
    });
    gw.register_adapter(slow_adapter).unwrap();
    let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
    let slow_sub = sign_slow_request(&root_kp, &slow_leaf, &deployment, &epoch, now);
    let (fast_sub, rev_sub) = sign_fast_and_revoke(&root_kp, &fast_leaf, &deployment, &epoch, now);
    let srv_handle = std::thread::spawn(move || {
        let _ = server.serve(&mut gw, Some(4));
    });
    ConcurrencyFixture {
        dir,
        sock,
        gw_pub,
        root_kp,
        slow_leaf,
        fast_leaf,
        slow_sub,
        fast_sub,
        rev_sub,
        started_rx,
        execs,
        srv_handle,
    }
}

#[test]
fn slow_adapter_does_not_block_reads_or_revokes_and_rejects_duplicate_inflight_retry() {
    let fx = setup_concurrency_fixture();
    let (sock_slow, gw_pub_slow, slow_sub_bg, slow_leaf_bg) = (
        fx.sock.clone(),
        fx.gw_pub.clone(),
        fx.slow_sub.clone(),
        Arc::clone(&fx.slow_leaf),
    );
    let slow_handle = std::thread::spawn(move || {
        let mut client = GatewayClient::connect(&sock_slow, &gw_pub_slow, &slow_leaf_bg).unwrap();
        client.submit_action_report(&slow_sub_bg).unwrap()
    });
    fx.started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("slow adapter must enter Phase 2");

    let t_fast = Instant::now();
    let mut fast_client = GatewayClient::connect(&fx.sock, &fx.gw_pub, &fx.fast_leaf).unwrap();
    let fast_rep = fast_client.submit_action_report(&fx.fast_sub).unwrap();
    assert_eq!(fast_rep.receipt.decision.decision, DecisionKind::Allow);
    assert!(
        t_fast.elapsed() < Duration::from_millis(450),
        "read was head-of-line blocked: {:?}",
        t_fast.elapsed()
    );

    let mut dup_client = GatewayClient::connect(&fx.sock, &fx.gw_pub, &fx.slow_leaf).unwrap();
    let dup_err = dup_client
        .submit_action_report(&fx.slow_sub)
        .expect_err("duplicate in-flight retry must fail closed");
    assert!(
        dup_err.to_string().contains("in flight") || dup_err.to_string().contains("conflict"),
        "unexpected duplicate retry error: {dup_err}"
    );
    assert_eq!(fx.execs.load(Ordering::SeqCst), 1);

    let t_rev = Instant::now();
    let mut rev_client = GatewayClient::connect(&fx.sock, &fx.gw_pub, &fx.root_kp).unwrap();
    let rev_rep = rev_client.submit_revoke_report(&fx.rev_sub).unwrap();
    assert_eq!(rev_rep.receipt.decision.decision, DecisionKind::RevokedAck);
    assert!(
        t_rev.elapsed() < Duration::from_millis(450),
        "revoke was head-of-line blocked: {:?}",
        t_rev.elapsed()
    );

    let slow_rep = slow_handle.join().unwrap();
    assert_eq!(slow_rep.receipt.decision.decision, DecisionKind::Allow);
    assert_eq!(fx.execs.load(Ordering::SeqCst), 1);
    fx.srv_handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&fx.dir);
}

struct LimitedServer {
    dir: PathBuf,
    sock: PathBuf,
    gw_pub: EncodedKey,
    root_kp: KeyPair,
    epoch: ValidatedEpoch,
    deployment: Deployment,
    now: u64,
    srv_handle: std::thread::JoinHandle<u64>,
}

fn start_limited_server(max_requests: u64) -> LimitedServer {
    let (dir, ws) = create_temp_workspace();
    let (db, sock) = (dir.join("gw.db"), dir.join("gw.sock"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_pub = gw_kp.public_key();
    let deployment = Deployment {
        audience: CanonicalName::parse("burst.example").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = build_epoch(&deployment, root_kp.public_key(), gw_pub.clone(), now);
    let mut gw = super::process::open_state(|| {
        let store = StateStore::provision_with_root(&db, &epoch, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp,
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap()
    });
    let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
    let srv_handle = std::thread::spawn(move || server.serve(&mut gw, Some(max_requests)).unwrap());
    LimitedServer {
        dir,
        sock,
        gw_pub,
        root_kp,
        epoch,
        deployment,
        now,
        srv_handle,
    }
}

fn spawn_burst_caller(
    srv: &LimitedServer,
    leaf: &Arc<KeyPair>,
    chain: &DelegationChain,
    barrier: &Arc<std::sync::Barrier>,
    seq: u64,
) -> std::thread::JoinHandle<bool> {
    let (s, gp, lf, ch, pol, bar, now) = (
        srv.sock.clone(),
        srv.gw_pub.clone(),
        Arc::clone(leaf),
        chain.clone(),
        srv.epoch.policy().clone(),
        Arc::clone(barrier),
        srv.now,
    );
    std::thread::spawn(move || {
        let call = TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/doc.txt").unwrap(),
            None,
        )
        .unwrap();
        let sub = sign_typed_action(&ch, &lf, &pol, seq, now, call).unwrap();
        bar.wait();
        GatewayClient::connect(&s, &gp, &lf)
            .and_then(|mut c| c.submit_action_report(&sub))
            .is_ok()
    })
}

#[test]
fn concurrent_serve_respects_exact_max_requests_limit_under_burst() {
    let srv = start_limited_server(2);
    let leaf = Arc::new(KeyPair::generate(SuiteId::Ed25519Compat).unwrap());
    let raw = mint_root_grant_v2(
        &srv.root_kp,
        &leaf.public_key(),
        srv.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: srv.now - 60,
            exp: srv.now + 3600,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&raw).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(5));
    let handles: Vec<_> = (1..=5u64)
        .map(|seq| spawn_burst_caller(&srv, &leaf, &chain, &barrier, seq))
        .collect();
    let ok_count = handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .filter(|&ok| ok)
        .count();
    let handled = srv.srv_handle.join().unwrap();
    assert_eq!(handled, 2, "serve(Some(2)) must never over-admit requests");
    assert!(
        ok_count <= 2,
        "at most 2 concurrent callers may succeed, got {ok_count}"
    );
    let _ = std::fs::remove_dir_all(&srv.dir);
}
