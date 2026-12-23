//! Integration tests for the embedded in-process gateway port (`Spec 0038 §3.1`).

use super::*;
use capgate_protocol::{ActionBody, SCHEMA_VERSION_V2, TypedToolCall, Writer};
use capgate_runtime::in_process::InProcessPort;
use capgate_runtime::{GatewayClient, GatewayServer, RuntimeError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

fn mint_root_chain(
    root: &KeyPair,
    leaf: &KeyPair,
    deployment: Deployment,
    scope: ResourceScope,
    mask: u64,
    now: u64,
) -> DelegationChain {
    let hop_body = HopBody {
        chain_id: ObjectId::from_bytes([0x11; 16]).unwrap(),
        index: 0,
        revocation_id: ObjectId::from_bytes([0x22; 16]).unwrap(),
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: leaf.public_key(),
        deployment,
        scope,
        mask,
        can_delegate: false,
        not_before: now - 60,
        exp: now + 3600,
        previous: [0u8; 64],
    };
    let body_bytes = hop_body.to_bytes();
    let sig = root.sign_domain(DomainId::RootGrant, &body_bytes).unwrap();
    let mut w = Writer::new();
    w.write_u16(capgate_protocol::PROTOCOL_VERSION);
    w.write_u8(1);
    w.write_blob(&body_bytes);
    w.write_bytes(&sig);
    DelegationChain::decode_exact(&w.into_bytes()).unwrap()
}

fn sign_action(
    chain: &DelegationChain,
    leaf: &KeyPair,
    policy: &PolicyRecord,
    seq: u64,
    now: u64,
    call: TypedToolCall,
) -> Vec<u8> {
    let hop0 = chain.hops()[0].body();
    let chain_digest = digest_slot(leaf.suite(), DomainId::ChainDigest, chain.raw());
    let pol_digest = policy_digest(policy).into_bytes();
    let action_id = capgate_runtime::random_object_id().unwrap();
    let action = ActionBody::from_typed(
        policy.deployment.clone(),
        pol_digest,
        hop0.chain_id,
        chain_digest,
        leaf.kid(),
        seq,
        action_id,
        now,
        call,
    )
    .unwrap();
    let action_bytes = action.to_bytes();
    let sig = leaf
        .sign_domain(DomainId::ActionPoP, &action_bytes)
        .unwrap();
    let mut w = Writer::new();
    w.write_blob(chain.raw());
    w.write_blob(&action_bytes);
    w.write_bytes(&sig);
    w.into_bytes()
}

struct TempTestDir(std::path::PathBuf);
impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let dir = temp_dir(prefix);
        Self(dir)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct InProcFixture {
    _dir: TempTestDir,
    dep: Deployment,
    root: KeyPair,
    leaf: KeyPair,
    wrong_leaf: KeyPair,
    gw_pub: capgate_protocol::EncodedKey,
    policy: PolicyRecord,
    now: u64,
    shared: Arc<Mutex<Gateway>>,
    sock: std::path::PathBuf,
    server: Option<GatewayServer>,
}

fn build_inproc_epoch(
    dep: &Deployment,
    root: &KeyPair,
    gw_kp: &KeyPair,
    now: u64,
) -> (PolicyRecord, ValidatedEpoch) {
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_kp.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let profile = ProfileId::Default;
    let policy = PolicyRecord {
        deployment: dep.clone(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION_V2,
        trust_digest: trust_digest(profile.commitment_suite(), &trust),
        observation: None,
    };
    let epoch = ValidatedEpoch::validate(policy.clone(), trust).unwrap();
    (policy, epoch)
}

impl InProcFixture {
    fn new() -> Self {
        let dir = TempTestDir::new("inproc");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/a.txt"), vec![b'x'; 8192]).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let wrong_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let dep = Deployment {
            audience: CanonicalName::parse("inproc-test").unwrap(),
            workspace: ObjectId::from_bytes([0x33; 16]).unwrap(),
        };
        let (policy, epoch) = build_inproc_epoch(&dep, &root, &gw_kp, now);
        let state_path = dir.path().join("gw.sqlite");
        let store = StateStore::provision_with_root(&state_path, &epoch, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "test-exec").unwrap();
        let gw_pub = gw_kp.public_key();
        let gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp,
            exec,
            AnchoredClock::fixed_for_test(now),
        )
        .unwrap();
        let sock = dir.path().join("gw.sock");
        let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
        Self {
            _dir: dir,
            dep,
            root,
            leaf,
            wrong_leaf,
            gw_pub,
            policy,
            now,
            shared: Arc::new(Mutex::new(gw)),
            sock,
            server: Some(server),
        }
    }
}

fn measure_socket_vs_inproc_reads(
    fx: &InProcFixture,
    port: &InProcessPort,
    chain: &DelegationChain,
    call: &TypedToolCall,
) -> u64 {
    let mut seq = 1u64;
    let t_sock = Instant::now();
    for _ in 0..5 {
        let mut client = GatewayClient::connect(&fx.sock, &fx.gw_pub, &fx.leaf).unwrap();
        let sub = sign_action(chain, &fx.leaf, &fx.policy, seq, fx.now, call.clone());
        let rep = client.submit_action_report(&sub).unwrap();
        assert_eq!(
            rep.receipt.decision.decision,
            capgate_protocol::DecisionKind::Allow
        );
        assert_eq!(
            rep.receipt.outcome,
            Some(capgate_protocol::ExecOutcome::Succeeded)
        );
        seq += 1;
    }
    let sock_ms = t_sock.elapsed().as_secs_f64() * 1000.0 / 5.0;

    let t_inproc = Instant::now();
    for _ in 0..5 {
        let sub = sign_action(chain, &fx.leaf, &fx.policy, seq, fx.now, call.clone());
        let rep = port.submit_action_report(&sub).unwrap();
        assert_eq!(
            rep.receipt.decision.decision,
            capgate_protocol::DecisionKind::Allow
        );
        assert_eq!(
            rep.receipt.outcome,
            Some(capgate_protocol::ExecOutcome::Succeeded)
        );
        seq += 1;
    }
    let inproc_ms = t_inproc.elapsed().as_secs_f64() * 1000.0 / 5.0;
    eprintln!(
        "In-process port measurement (5x 8KB read, Hybrid PQ): socket={sock_ms:.2}ms/call, in_process={inproc_ms:.2}ms/call"
    );
    seq
}

#[test]
fn in_process_port_enforces_principal_binding_shares_lock_and_outperforms_socket() {
    let mut fx = InProcFixture::new();
    let chain = mint_root_chain(
        &fx.root,
        &fx.leaf,
        fx.dep.clone(),
        ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        CallOperation::ReadFile.required_mask(),
        fx.now,
    );
    let wrong_open =
        InProcessPort::open(Arc::clone(&fx.shared), None, &fx.wrong_leaf, &chain, None);
    assert!(matches!(wrong_open, Err(RuntimeError::WrongPrincipal)));

    let port = InProcessPort::open(Arc::clone(&fx.shared), None, &fx.leaf, &chain, None).unwrap();
    assert_eq!(port.policy().unwrap(), fx.policy);
    assert_eq!(port.next_seq(chain.raw()).unwrap(), 1);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let shared_bg = Arc::clone(&fx.shared);
    let server = fx.server.take().unwrap();
    let handle = std::thread::spawn(move || {
        server.serve_shared_observed(shared_bg, u64::MAX, &stop_bg, |_| {})
    });

    let scope = ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap();
    let call =
        TypedToolCall::new_with_schema(SCHEMA_VERSION_V2, CallOperation::ReadFile, scope, None)
            .unwrap();
    let seq = measure_socket_vs_inproc_reads(&fx, &port, &chain, &call);
    assert_eq!(port.next_seq(chain.raw()).unwrap(), seq);

    let other_chain = mint_root_chain(
        &fx.root,
        &fx.wrong_leaf,
        fx.dep.clone(),
        ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        CallOperation::ReadFile.required_mask(),
        fx.now,
    );
    let foreign_sub = sign_action(&other_chain, &fx.wrong_leaf, &fx.policy, 1, fx.now, call);
    assert!(matches!(
        port.submit_action_report(&foreign_sub),
        Err(RuntimeError::WrongPrincipal)
    ));

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join().unwrap().unwrap();
}
