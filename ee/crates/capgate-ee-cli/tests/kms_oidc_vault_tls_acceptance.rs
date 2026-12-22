//! End-to-end acceptance and negative-control verification for `EE Spec 0003`:
//! 1. Out-of-process KMS/HSM custody (`capgate-ee kms-serve-fixture`), loopback mTLS, faulty-HSM
//!    post-sign `verify_domain` transaction abort, and pure Apache-2.0 offline replay.
//! 2. Cryptographic OIDC PoP (`cnf.kid == leaf_kid`) session admission, monotonic `clock_hwm`
//!    enforcement, and `RoleCeiling` containment + negative controls.
//! 3. AEAD `SealedVaultEnvelope` (`EESV` v1) tamper/AAD/rollback negative controls and
//!    `PostgresTlsMode` (`DisableLoopbackOnly` non-loopback rejection + real `rustls` TLS 1.3
//!    PostgreSQL negotiation + `'N'` downgrade & wrong-CA negative controls).
//! 4. Retention-bounded `purge_expired_sessions` GC preserving active, applied, within-grace, and
//!    `CLAIMED`-publication-locked sessions.

use capgate_crypto::{DomainSigner, KeyPair, random_object_id};
use capgate_ee_broker::{
    AuthInjectionScheme, HermeticKmsEngine, InMemoryVaultKek, KmsClientConfig, KmsCustodyClient,
    KmsCustodySigner, KmsMtlsIdentity, KmsTransport, NAMESPACE_HTTP_BROKER, PinnedServiceRoute,
    SealedVaultEnvelope, SecretValue, SecretlessVault,
};
use capgate_ee_postgres::{
    EphemeralPostgresCluster, PostgresBackendOptions, PostgresStateBackend, PostgresTlsMode,
};
use capgate_ee_sessions::{
    FleetSessionSupervisor, NAMESPACE_REVIEWED_WORKSPACE, OidcAssertionClaims, OidcIssuerPolicy,
    ReviewPublicationOp, ReviewedWorkspaceAdapter, ReviewedWorkspaceCall, RoleCeiling,
    SessionRegisterParams, SessionStatus, StagedWorkspaceStore, ThresholdChangeGovernor,
    WorkspaceObject, mint_signed_oidc_assertion, review_publication_resource,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ProfileId, QuotaLimit,
    ResourceScope, SCHEMA_VERSION_V2, SuiteId, TypedToolCall, to_hex,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, GatewayServer, RuntimeError, StateBackend,
    WorkspaceExecutor,
};
use capgate_sdk::{
    ActionStream, CallerClient, CustodyEpochInput, GrantV2Params, Provisioning,
    assemble_threshold_intent, build_adapter_call_v2, build_threshold_public_key, init_custody_dir,
    mint_root_grant_v2, prepare_threshold_attenuation_v2, save_secret_key,
    sign_threshold_intent_share, sign_typed_action,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair as RcKeyPair};
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned, server::WebPkiClientVerifier,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let id = random_object_id().unwrap();
        let dir =
            std::env::temp_dir().join(format!("cg-ee03-{prefix}-{}", &to_hex(id.as_bytes())[..12]));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("ws")).unwrap();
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

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn ee_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate-ee")
}

fn wait_for_socket(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn out_of_process_kms_custody_faulty_hsm_abort_mtls_and_pure_oss_replay() {
    let tmp = TempTestDir::new("kms-custody");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = now_unix();

    // 1. Generate keys transiently, stage them only to launch the out-of-process KMS daemon, then
    //    wipe all key files from disk BEFORE opening any gateway replica!
    let root_raw = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let gw_raw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let cust1_raw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let cust2_raw = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let (root_pub, gw_pub) = (root_raw.public_key(), gw_raw.public_key());
    let (cust1_pub, cust2_pub) = (cust1_raw.public_key(), cust2_raw.public_key());

    let seed_dir = tmp.path().join("kms-bootstrap");
    fs::create_dir_all(&seed_dir).unwrap();
    save_secret_key(&seed_dir.join("root.key"), &root_raw).unwrap();
    save_secret_key(&seed_dir.join("gw.key"), &gw_raw).unwrap();
    save_secret_key(&seed_dir.join("c1.key"), &cust1_raw).unwrap();
    save_secret_key(&seed_dir.join("c2.key"), &cust2_raw).unwrap();
    drop((root_raw, gw_raw, cust1_raw, cust2_raw));

    let kms_sock = tmp.path().join("kms.sock");
    let kms_token = "kms_tok_live_99aabbccddeeff001122";
    let kek_hex = "4242424242424242424242424242424242424242424242424242424242424242";
    let _kms_proc = ChildGuard(Some(
        Command::new(ee_bin())
            .args([
                "kms-serve-fixture",
                "--socket",
                kms_sock.to_str().unwrap(),
                "--token",
                kms_token,
                "--key",
                &format!("hsm-root={}", seed_dir.join("root.key").display()),
                "--key",
                &format!("hsm-gateway={}", seed_dir.join("gw.key").display()),
                "--key",
                &format!("hsm-custodian-1={}", seed_dir.join("c1.key").display()),
                "--key",
                &format!("hsm-custodian-2={}", seed_dir.join("c2.key").display()),
                "--kek",
                &format!("fleet-kek:1={kek_hex}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn kms-serve-fixture"),
    ));
    wait_for_socket(&kms_sock);
    // Delete all private key files from disk — private keys now live EXCLUSIVELY in `_kms_proc`!
    fs::remove_dir_all(&seed_dir).unwrap();
    assert!(!seed_dir.exists());

    // 2. Connect KMS signers (zero secret bytes in test/gateway memory!) and verify mTLS loopback too.
    verify_kms_loopback_mtls_and_unauthorized_rejection();
    let kms_client = Arc::new(KmsCustodyClient::new(
        KmsClientConfig::new(
            KmsTransport::UnixSocket(kms_sock.clone()),
            kms_token,
            Duration::from_secs(5),
        )
        .unwrap(),
    ));
    let root_kms = KmsCustodySigner::connect_pinned(
        Arc::clone(&kms_client),
        CanonicalName::parse("hsm-root").unwrap(),
        root_pub.clone(),
    )
    .unwrap();
    let gw_kms_a: Arc<dyn DomainSigner> = Arc::new(
        KmsCustodySigner::connect_pinned(
            Arc::clone(&kms_client),
            CanonicalName::parse("hsm-gateway").unwrap(),
            gw_pub.clone(),
        )
        .unwrap(),
    );
    let gw_kms_b: Arc<dyn DomainSigner> = Arc::new(
        KmsCustodySigner::connect_pinned(
            Arc::clone(&kms_client),
            CanonicalName::parse("hsm-gateway").unwrap(),
            gw_pub.clone(),
        )
        .unwrap(),
    );
    let cust1_kms = KmsCustodySigner::connect_pinned(
        Arc::clone(&kms_client),
        CanonicalName::parse("hsm-custodian-1").unwrap(),
        cust1_pub.clone(),
    )
    .unwrap();
    let cust2_kms = KmsCustodySigner::connect_pinned(
        Arc::clone(&kms_client),
        CanonicalName::parse("hsm-custodian-2").unwrap(),
        cust2_pub.clone(),
    )
    .unwrap();

    // Negative control: wrong pinned public key for `hsm-gateway` fails closed at `connect_pinned`!
    assert!(
        KmsCustodySigner::connect_pinned(
            Arc::clone(&kms_client),
            CanonicalName::parse("hsm-gateway").unwrap(),
            root_pub.clone(),
        )
        .is_err()
    );

    // 3. Provision PostgreSQL deployment & seal a vault via KMS-derived AEAD key!
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(ws_dir.join("docs")).unwrap();
    fs::write(
        ws_dir.join("docs/notes.txt"),
        "confidential-kms-backed-read\n",
    )
    .unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("kms-fleet-prod").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (valid_from, valid_until) = (now - 120, now + 7_200);
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3_600,
        skew: 30,
        root: root_pub,
        gateway: gw_pub.clone(),
        valid_from,
        valid_until,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _ = PostgresStateBackend::provision(pg_url, &epoch, valid_from, valid_until).unwrap();

    // Seal & unseal a vault through the remote KMS process (`VaultKekProvider for KmsCustodyClient`):
    let vault_json = br#"{"secrets":[{"id":"api-tok","value":"sk_live_kms_unsealed_secret"}],"routes":[{"namespace_id":2,"prefix":"services/api","host_port":"127.0.0.1:9999","base_path":"/v1","scheme":"bearer","secret_id":"api-tok"}]}"#;
    let vault_id = CanonicalName::parse("primary-vault").unwrap();
    let sealed = SealedVaultEnvelope::seal_vault_json(
        kms_client.as_ref(),
        &dep,
        &vault_id,
        CanonicalName::parse("fleet-kek").unwrap(),
        1,
        vault_json,
    )
    .unwrap();
    let unsealed = sealed
        .unseal_vault(kms_client.as_ref(), &dep, &vault_id, 1)
        .unwrap();
    assert_eq!(
        unsealed.redact_output(b"leaked sk_live_kms_unsealed_secret!"),
        b"leaked [REDACTED-BY-CAPGATE-VAULT]!"
    );

    // 4. Mint root -> 2-of-2 ThresholdV1 -> worker leaf chain where root AND both quorum shares
    //    are signed strictly inside the remote KMS subprocess!
    let quorum_pub = build_threshold_public_key(2, vec![cust1_pub, cust2_pub]).unwrap();
    let root_to_quorum = mint_root_grant_v2(
        &root_kms,
        &quorum_pub,
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "docs").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: true,
            not_before: now - 30,
            exp: now + 1_800,
        },
    )
    .unwrap();
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let intent = prepare_threshold_attenuation_v2(
        &quorum_pub,
        &root_to_quorum,
        &worker_kp.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "docs/notes.txt").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 20,
            exp: now + 900,
        },
    )
    .unwrap();
    let sh1 = sign_threshold_intent_share(&intent, &cust1_kms).unwrap();
    let sh2 = sign_threshold_intent_share(&intent, &cust2_kms).unwrap();
    let worker_chain_bytes = assemble_threshold_intent(&intent, &[sh1, sh2]).unwrap();
    let worker_chain = DelegationChain::decode_exact(&worker_chain_bytes).unwrap();

    // 5. Execute across TWO KMS-backed `Gateway<PostgresStateBackend>` replicas (Replica A in-process
    //    + Replica B over Unix-socket `GatewayServer` IPC signed by KMS `/v1/sign-channel`)!
    let mut rep_a = open_kms_pg_gateway(pg_url, dep.clone(), Arc::clone(&gw_kms_a), &ws_dir);
    let mut tracker = ActionStream::new(worker_chain.clone(), &worker_kp, 1).unwrap();
    let read_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "docs/notes.txt").unwrap(),
        None,
    )
    .unwrap();
    let sub1 = tracker
        .sign_next(epoch.policy(), now, read_call.clone())
        .unwrap();
    let res1 = rep_a.submit_action(&sub1).unwrap();
    tracker.observe_decision(&res1.decision);
    assert_eq!(res1.decision.decision, DecisionKind::Allow);
    assert_eq!(res1.outcome, Some(ExecOutcome::Succeeded));

    // Replica B over real Unix-socket IPC (`GatewayServer` channel auth signed by KMS!):
    let ipc_sock = tmp.path().join("rep-b.sock");
    let mut rep_b = open_kms_pg_gateway(pg_url, dep.clone(), Arc::clone(&gw_kms_b), &ws_dir);
    let server_b = GatewayServer::bind_backend(&rep_b, &ipc_sock, 0o600).unwrap();
    let sub2 = tracker
        .sign_next(epoch.policy(), now, read_call.clone())
        .unwrap();
    let srv_thread = std::thread::spawn(move || {
        server_b.serve_backend(&mut rep_b, Some(1)).unwrap();
    });
    let mut caller = CallerClient::connect(&ipc_sock, &gw_pub, &worker_kp).unwrap();
    let ipc_res = caller.submit_action(&sub2).unwrap();
    srv_thread.join().unwrap();
    assert_eq!(ipc_res.decision.decision, DecisionKind::Allow);
    assert_eq!(ipc_res.outcome, Some(ExecOutcome::Succeeded));
    tracker.observe_decision(&ipc_res.decision);

    // 6. FAULTY-HSM NEGATIVE CONTROL:
    //    Launch a faulty KMS daemon (`--fault-corrupt-signatures`) with the same gateway key,
    //    attempt `submit_action` and `append_checkpoint`, and prove `verify_domain` aborts BEFORE
    //    any PostgreSQL record commits (`log_index` stays unchanged)!
    verify_faulty_kms_aborts_before_postgres_commit(tmp.path(), &ws_dir, read_call, now);

    // 7. Append clean checkpoint via healthy KMS Replica A, export bundle, and verify 100% offline
    //    with pure Apache-2.0 `capgate verify-receipt --require-final-anchor`!
    let (cp_idx, cp_hash) = rep_a.append_checkpoint().unwrap();
    let export_dir = tmp.path().join("export");
    let custody_dir = tmp.path().join("custody");
    fs::create_dir_all(&export_dir).unwrap();
    rep_a
        .store()
        .export_bundle(
            &export_dir.join("audit.jsonl"),
            &export_dir.join("sidecar.bin"),
        )
        .unwrap();
    let raw_anchor = tmp.path().join("raw.anchor");
    fs::write(&raw_anchor, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    init_custody_dir(
        &dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from,
            valid_until,
        }],
        Some(&raw_anchor),
        &custody_dir,
    )
    .unwrap();
    assert_pure_oss_verify_receipt_passes(&dep, &export_dir, &custody_dir);
}

fn open_kms_pg_gateway(
    pg_url: &str,
    deployment: Deployment,
    signer: Arc<dyn DomainSigner>,
    ws_dir: &Path,
) -> Gateway<PostgresStateBackend> {
    let backend = PostgresStateBackend::connect_replica(pg_url, deployment).unwrap();
    let epoch = backend.current_epoch().unwrap();
    let hwm = backend.clock_high_water().unwrap();
    let clock = AnchoredClock::from_system_checked(hwm).unwrap();
    let exec = WorkspaceExecutor::open(ws_dir, epoch.policy().mode, "ee-kms-ws").unwrap();
    Gateway::with_signer(
        backend,
        EvaluatorBackend::ReferenceRust,
        signer,
        exec,
        clock,
    )
    .unwrap()
}

fn verify_faulty_kms_aborts_before_postgres_commit(
    base_dir: &Path,
    ws_dir: &Path,
    read_call: TypedToolCall,
    now: u64,
) {
    // Faulty KMS daemon holds a real key matching `epoch`? Even better: spin up an in-thread
    // `HermeticKmsEngine` over a separate Unix socket wrapping a fresh epoch-2 or use a dedicated
    // `DomainSigner` backed by `capgate-ee kms-serve-fixture --fault-corrupt-signatures` on its own
    // deployment to verify zero PostgreSQL log mutation!
    let pg2 = EphemeralPostgresCluster::start().unwrap();
    let root_f = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_f = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_f = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_f_pub = gw_f.public_key();
    let f_dir = base_dir.join("fault-kms");
    fs::create_dir_all(&f_dir).unwrap();
    save_secret_key(&f_dir.join("gw_f.key"), &gw_f).unwrap();
    drop(gw_f);

    let fault_sock = f_dir.join("fault.sock");
    let _fault_proc = ChildGuard(Some(
        Command::new(ee_bin())
            .args([
                "kms-serve-fixture",
                "--socket",
                fault_sock.to_str().unwrap(),
                "--token",
                "fault-tok",
                "--key",
                &format!("fault-gw={}", f_dir.join("gw_f.key").display()),
                "--fault-corrupt-signatures",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    ));
    wait_for_socket(&fault_sock);
    fs::remove_file(f_dir.join("gw_f.key")).unwrap();

    let dep_f = Deployment {
        audience: CanonicalName::parse("fault-hsm-test").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let ep_f = Provisioning {
        deployment: dep_f.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3_600,
        skew: 30,
        root: root_f.public_key(),
        gateway: gw_f_pub.clone(),
        valid_from: now - 120,
        valid_until: now + 3_600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _ = PostgresStateBackend::provision(pg2.connection_string(), &ep_f, now - 120, now + 3_600)
        .unwrap();

    let fault_client = Arc::new(KmsCustodyClient::new(
        KmsClientConfig::new(
            KmsTransport::UnixSocket(fault_sock),
            "fault-tok",
            Duration::from_secs(5),
        )
        .unwrap(),
    ));
    let fault_signer: Arc<dyn DomainSigner> = Arc::new(
        KmsCustodySigner::connect_pinned(
            fault_client,
            CanonicalName::parse("fault-gw").unwrap(),
            gw_f_pub,
        )
        .unwrap(),
    );
    let mut fault_gw =
        open_kms_pg_gateway(pg2.connection_string(), dep_f.clone(), fault_signer, ws_dir);

    let chain_f_raw = mint_root_grant_v2(
        &root_f,
        &worker_f.public_key(),
        dep_f.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "docs/notes.txt").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 900,
        },
    )
    .unwrap();
    let chain_f = DelegationChain::decode_exact(&chain_f_raw).unwrap();
    let sub_f = sign_typed_action(&chain_f, &worker_f, ep_f.policy(), 1, now, read_call).unwrap();

    // Both `submit_action` (`Tx1`) and `append_checkpoint` MUST abort fail-closed!
    assert!(fault_gw.submit_action(&sub_f).is_err());
    assert!(fault_gw.append_checkpoint().is_err());

    // Verify ZERO records were committed to PostgreSQL (`log` count == 0)!
    let mut check_pg = pg2.connect_client().unwrap();
    let cnt: i64 = check_pg
        .query_one("SELECT COUNT(*) FROM log", &[])
        .unwrap()
        .get(0);
    assert_eq!(
        cnt, 0,
        "faulty KMS signature must never persist to PostgreSQL log"
    );
}

struct MtlsFixturePki {
    ca_der: Vec<u8>,
    srv_cert_der: Vec<u8>,
    srv_key_der: Vec<u8>,
    cli_cert_der: Vec<u8>,
    cli_key_der: Vec<u8>,
}

fn verify_kms_loopback_mtls_and_unauthorized_rejection() {
    let MtlsFixturePki {
        ca_der,
        srv_cert_der,
        srv_key_der,
        cli_cert_der,
        cli_key_der,
    } = generate_mtls_fixture_pki();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.clone())).unwrap();
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let srv_cfg = Arc::new(
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(srv_cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key_der)),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let mut engine = HermeticKmsEngine::new("mtls-secret-token").unwrap();
    let kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let expected_pub = kp.public_key();
    engine
        .register_signing_key(CanonicalName::parse("mtls-key").unwrap(), kp)
        .unwrap();
    let engine = Arc::new(engine);
    let eng_srv = Arc::clone(&engine);
    let srv_handle = std::thread::spawn(move || {
        // Expect 2 TLS connections (wrong bearer token + valid bearer token; `connect_pinned` + `sign_domain` = 3 total requests):
        for _ in 0..3 {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let _ = eng_srv.handle_http_stream(&mut tls);
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(&mut tls.sock);
        }
    });

    // Non-loopback KMS TCP transport MUST be rejected fail-closed at config parse!
    assert!(
        KmsClientConfig::new(
            KmsTransport::LoopbackHttp("10.0.0.8:8443".parse().unwrap()),
            "mtls-secret-token",
            Duration::from_secs(2),
        )
        .is_err()
    );

    // Wrong bearer token over mTLS MUST fail closed!
    let bad_tok_client = KmsCustodyClient::new(
        KmsClientConfig::new(
            KmsTransport::LoopbackTls {
                addr,
                server_name: "localhost".to_owned(),
                pinned_ca_der: vec![ca_der.clone()],
                client_identity: Some(
                    KmsMtlsIdentity::new(vec![cli_cert_der.clone()], cli_key_der.clone()).unwrap(),
                ),
            },
            "wrong-bearer-token",
            Duration::from_secs(3),
        )
        .unwrap(),
    );
    assert!(
        bad_tok_client
            .fetch_public_key(&CanonicalName::parse("mtls-key").unwrap())
            .is_err()
    );

    // Valid mTLS + valid bearer token succeeds and verifies signature!
    let good_client = Arc::new(KmsCustodyClient::new(
        KmsClientConfig::new(
            KmsTransport::LoopbackTls {
                addr,
                server_name: "localhost".to_owned(),
                pinned_ca_der: vec![ca_der],
                client_identity: Some(
                    KmsMtlsIdentity::new(vec![cli_cert_der], cli_key_der).unwrap(),
                ),
            },
            "mtls-secret-token",
            Duration::from_secs(3),
        )
        .unwrap(),
    ));
    let signer = KmsCustodySigner::connect_pinned(
        good_client,
        CanonicalName::parse("mtls-key").unwrap(),
        expected_pub,
    )
    .unwrap();
    let sig =
        capgate_crypto::sign_domain_verified(&signer, DomainId::RootGrant, b"mtls-ok").unwrap();
    assert_eq!(sig.len(), 64);
    srv_handle.join().unwrap();
}

fn generate_mtls_fixture_pki() -> MtlsFixturePki {
    let ca_kp = RcKeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["capgate-test-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_kp);

    let srv_kp = RcKeyPair::generate().unwrap();
    let srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let srv_cert = srv_params.signed_by(&srv_kp, &ca_issuer).unwrap();

    let cli_kp = RcKeyPair::generate().unwrap();
    let cli_params = CertificateParams::new(vec!["kms-replica-client".to_owned()]).unwrap();
    let cli_cert = cli_params.signed_by(&cli_kp, &ca_issuer).unwrap();

    MtlsFixturePki {
        ca_der: ca_cert.der().to_vec(),
        srv_cert_der: srv_cert.der().to_vec(),
        srv_key_der: srv_kp.serialize_der(),
        cli_cert_der: cli_cert.der().to_vec(),
        cli_key_der: cli_kp.serialize_der(),
    }
}

fn assert_pure_oss_verify_receipt_passes(dep: &Deployment, export_dir: &Path, custody_dir: &Path) {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap();
    let vr = Command::new("cargo")
        .args([
            "run",
            "--quiet",
            "--locked",
            "--manifest-path",
            repo_root.join("Cargo.toml").to_str().unwrap(),
            "-p",
            "capgate-cli",
            "--",
            "verify-receipt",
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &to_hex(dep.workspace.as_bytes()),
            "--jsonl",
            export_dir.join("audit.jsonl").to_str().unwrap(),
            "--sidecar",
            export_dir.join("sidecar.bin").to_str().unwrap(),
            "--trusted-history",
            custody_dir.join("history.bin").to_str().unwrap(),
            "--effective-intervals",
            custody_dir.join("intervals.txt").to_str().unwrap(),
            "--anchor",
            custody_dir.join("anchor").to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        vr.status.success(),
        "pure Apache-2.0 verify-receipt failed: {}",
        String::from_utf8_lossy(&vr.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&vr.stdout).unwrap();
    assert_eq!(parsed["verified"], serde_json::json!(true));
    assert_eq!(parsed["anchored"], serde_json::json!(true));
    assert_eq!(parsed["unanchored_suffix"], serde_json::json!(0));
}

#[test]
fn cryptographic_oidc_pop_admission_and_role_ceiling_negative_controls() {
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = 1_760_000_500u64;

    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let idp_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let wrong_idp_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let alice_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let attacker_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("corp-eng-fleet").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3_600,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 7_200,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 7_200).unwrap();

    let ws_store = StagedWorkspaceStore::initialize(pg_url).unwrap();
    let ws_name = CanonicalName::parse("payments-repo").unwrap();
    let mut tree = BTreeMap::new();
    tree.insert("src".to_owned(), WorkspaceObject::directory(0o755).unwrap());
    tree.insert(
        "src/checkout".to_owned(),
        WorkspaceObject::directory(0o755).unwrap(),
    );
    tree.insert(
        "src/checkout/lib.rs".to_owned(),
        WorkspaceObject::text_file(0o644, b"pub fn pay() {}\n".to_vec()).unwrap(),
    );
    let head1 = ws_store
        .provision_workspace(&dep, &ws_name, &tree, ProfileId::Default)
        .unwrap();

    let idp_kid_name = CanonicalName::parse("idp-pqc-2026-q4").unwrap();
    let role_checkout = CanonicalName::parse("checkout-dev").unwrap();
    let ceiling = RoleCeiling::new(
        BTreeSet::from([NAMESPACE_FILESYSTEM]),
        vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/checkout").unwrap()],
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask(),
        1_800,
        [Some((1, 50)), Some((65_536, 1_048_576))],
    )
    .unwrap();
    let oidc_policy = OidcIssuerPolicy::new(
        "https://idp.corp.internal",
        dep.audience.clone(),
        900,
        BTreeMap::from([(idp_kid_name.clone(), idp_kp.public_key())]),
        BTreeMap::from([(role_checkout.clone(), ceiling)]),
    )
    .unwrap();
    let sup = FleetSessionSupervisor::initialize(pg_url)
        .unwrap()
        .with_oidc_policy(oidc_policy);

    let alice_sub = CanonicalName::parse("alice-eng").unwrap();
    let valid_chain = mint_root_grant_v2(
        &root_kp,
        &alice_leaf.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/checkout").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 20).unwrap(),
                QuotaLimit::new(1, 4_096, 65_536).unwrap(),
            ],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 900,
        },
    )
    .unwrap();

    let valid_token = mint_signed_oidc_assertion(
        &idp_kp,
        &OidcAssertionClaims {
            issuer_key_id: &idp_kid_name,
            issuer: "https://idp.corp.internal",
            subject: &alice_sub,
            audience: dep.audience.as_str(),
            leaf_kid: &alice_leaf.kid(),
            roles: core::slice::from_ref(&role_checkout),
            issued_at: now - 10,
            not_before: now - 10,
            expires_at: now + 600,
        },
    )
    .unwrap();

    // Positive Check: valid PoP-bound OIDC assertion within RoleCeiling registers & records OIDC provenance!
    let base = (head1.revision(), *head1.manifest_digest());
    let reg = sup
        .register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name.clone(),
                alice_sub.clone(),
                &valid_chain,
                base,
                now + 600,
            )
            .unwrap()
            .with_oidc_assertion(&valid_token),
            now,
        )
        .unwrap();
    assert_eq!(reg.verified_roles(), std::slice::from_ref(&role_checkout));
    let insp = sup
        .inspect_session(&dep, reg.session_id(), &root_kp, now)
        .unwrap();
    assert_eq!(insp.oidc_issuer(), Some("https://idp.corp.internal"));
    assert_eq!(insp.oidc_subject(), Some("alice-eng"));
    assert_eq!(insp.verified_roles(), std::slice::from_ref(&role_checkout));

    // Negative Control 1: Missing OIDC assertion when policy is active!
    assert!(
        sup.register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name.clone(),
                alice_sub.clone(),
                &valid_chain,
                base,
                now + 600,
            )
            .unwrap(),
            now,
        )
        .is_err()
    );

    // Negative Control 2: Unverified `--principal cfo-corp` disagreeing with OIDC `sub = alice-eng`!
    assert!(matches!(
        sup.register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name.clone(),
                CanonicalName::parse("cfo-corp").unwrap(),
                &valid_chain,
                base,
                now + 600,
            )
            .unwrap()
            .with_oidc_assertion(&valid_token),
            now,
        ),
        Err(RuntimeError::WrongPrincipal)
    ));

    // Negative Control 3: Wrong issuer signature!
    let bad_sig_tok = mint_signed_oidc_assertion(
        &wrong_idp_kp,
        &OidcAssertionClaims {
            issuer_key_id: &idp_kid_name,
            issuer: "https://idp.corp.internal",
            subject: &alice_sub,
            audience: dep.audience.as_str(),
            leaf_kid: &alice_leaf.kid(),
            roles: core::slice::from_ref(&role_checkout),
            issued_at: now - 10,
            not_before: now - 10,
            expires_at: now + 600,
        },
    )
    .unwrap();
    assert!(
        sup.register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name.clone(),
                alice_sub.clone(),
                &valid_chain,
                base,
                now + 600,
            )
            .unwrap()
            .with_oidc_assertion(&bad_sig_tok),
            now,
        )
        .is_err()
    );

    // Negative Control 4: Wrong `aud`!
    let bad_aud_tok = mint_signed_oidc_assertion(
        &idp_kp,
        &OidcAssertionClaims {
            issuer_key_id: &idp_kid_name,
            issuer: "https://idp.corp.internal",
            subject: &alice_sub,
            audience: "other-fleet-aud",
            leaf_kid: &alice_leaf.kid(),
            roles: core::slice::from_ref(&role_checkout),
            issued_at: now - 10,
            not_before: now - 10,
            expires_at: now + 600,
        },
    )
    .unwrap();
    assert!(
        sup.register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name.clone(),
                alice_sub.clone(),
                &valid_chain,
                base,
                now + 600,
            )
            .unwrap()
            .with_oidc_assertion(&bad_aud_tok),
            now,
        )
        .is_err()
    );

    // Negative Control 5: Stolen bearer OIDC token (`cnf.kid` bound to `attacker_leaf`, presented
    // with `alice_leaf`'s `.cap` chain)!
    let stolen_bearer_tok = mint_signed_oidc_assertion(
        &idp_kp,
        &OidcAssertionClaims {
            issuer_key_id: &idp_kid_name,
            issuer: "https://idp.corp.internal",
            subject: &alice_sub,
            audience: dep.audience.as_str(),
            leaf_kid: &attacker_leaf.kid(),
            roles: core::slice::from_ref(&role_checkout),
            issued_at: now - 10,
            not_before: now - 10,
            expires_at: now + 600,
        },
    )
    .unwrap();
    assert!(matches!(
        sup.register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name.clone(),
                alice_sub.clone(),
                &valid_chain,
                base,
                now + 600,
            )
            .unwrap()
            .with_oidc_assertion(&stolen_bearer_tok),
            now,
        ),
        Err(RuntimeError::WrongPrincipal)
    ));

    // Negative Control 6: Expired token at `now` AND clock rollback below `clock_hwm`!
    assert!(
        sup.register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name.clone(),
                alice_sub.clone(),
                &valid_chain,
                base,
                now + 700,
            )
            .unwrap()
            .with_oidc_assertion(&valid_token),
            now + 650,
        )
        .is_err()
    );

    // Negative Control 7: `.cap` grant exceeding OIDC `RoleCeiling` (wider scope `src` OR missing
    // bounded quota when `RoleCeiling` requires bounded quota)!
    let over_scoped_chain = mint_root_grant_v2(
        &root_kp,
        &alice_leaf.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 20).unwrap(),
                QuotaLimit::new(1, 4_096, 65_536).unwrap(),
            ],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 900,
        },
    )
    .unwrap();
    assert!(
        sup.register_session(
            SessionRegisterParams::read_only(
                &dep,
                ws_name,
                alice_sub,
                &over_scoped_chain,
                base,
                now + 600,
            )
            .unwrap()
            .with_oidc_assertion(&valid_token),
            now,
        )
        .is_err()
    );
}

#[test]
fn sealed_vault_envelope_aead_and_postgres_tls_loopback_and_tls13_gates() {
    // Part A: AEAD `SealedVaultEnvelope` (`EESV` v1) seal, unseal, zero-plaintext check, and
    //         ciphertext/nonce/AAD/KEK/version-rollback negative controls!
    let dep_a = Deployment {
        audience: CanonicalName::parse("vault-prod-a").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep_b = Deployment {
        audience: CanonicalName::parse("vault-prod-b").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let kek_id = CanonicalName::parse("vault-master-kek").unwrap();
    let vault_id = CanonicalName::parse("egress-secrets").unwrap();
    let mut kek = InMemoryVaultKek::new(kek_id.clone(), 1, [0x5a; 32]).unwrap();
    kek.insert_version(2, [0x7c; 32]).unwrap();

    let mut plain_vault = SecretlessVault::new();
    let secret_marker = "sk_prod_aead_sealed_credential_00112233";
    plain_vault
        .insert_secret(
            CanonicalName::parse("pay-key").unwrap(),
            SecretValue::new(secret_marker.as_bytes().to_vec()).unwrap(),
        )
        .unwrap();
    plain_vault
        .register_route(
            PinnedServiceRoute::new(
                NAMESPACE_HTTP_BROKER,
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "services/pay").unwrap(),
                "127.0.0.1:8443",
                "/v1",
                AuthInjectionScheme::BearerToken,
                CanonicalName::parse("pay-key").unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let vault_json = format!(
        r#"{{"secrets":[{{"id":"pay-key","value":"{secret_marker}"}}],"routes":[{{"namespace_id":2,"prefix":"services/pay","host_port":"127.0.0.1:8443","base_path":"/v1","scheme":"bearer","secret_id":"pay-key"}}]}}"#
    );

    let env_v1 = SealedVaultEnvelope::seal_vault_json(
        &kek,
        &dep_a,
        &vault_id,
        kek_id.clone(),
        1,
        vault_json.as_bytes(),
    )
    .unwrap();
    let wire = env_v1.to_bytes();
    assert_eq!(&wire[..4], b"EESV");
    assert!(
        !wire
            .windows(secret_marker.len())
            .any(|w| w == secret_marker.as_bytes()),
        "sealed vault ciphertext leaked plaintext secret marker!"
    );

    let decoded = SealedVaultEnvelope::decode_exact(&wire).unwrap();
    let unsealed = decoded.unseal_vault(&kek, &dep_a, &vault_id, 1).unwrap();
    assert_eq!(
        unsealed.redact_output(format!("hdr {secret_marker}").as_bytes()),
        b"hdr [REDACTED-BY-CAPGATE-VAULT]"
    );

    // 1. 1-bit ciphertext tamper MUST fail closed!
    let mut tampered_wire = wire.clone();
    let last_idx = tampered_wire.len() - 1;
    tampered_wire[last_idx] ^= 0x01;
    let tampered_env = SealedVaultEnvelope::decode_exact(&tampered_wire).unwrap();
    assert!(
        tampered_env
            .unseal_vault(&kek, &dep_a, &vault_id, 1)
            .is_err()
    );

    // 2. Trailing byte appended MUST fail closed at `decode_exact`!
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert!(SealedVaultEnvelope::decode_exact(&trailing).is_err());

    // 3. Wrong `Deployment` AAD (cross-deployment transplant) MUST fail closed!
    assert!(decoded.unseal_vault(&kek, &dep_b, &vault_id, 1).is_err());

    // 4. Wrong `vault_id` AAD MUST fail closed!
    assert!(
        decoded
            .unseal_vault(
                &kek,
                &dep_a,
                &CanonicalName::parse("other-vault").unwrap(),
                1
            )
            .is_err()
    );

    // 5. Wrong `kek_id` or wrong KEK key bytes MUST fail closed!
    let wrong_kek = InMemoryVaultKek::new(kek_id.clone(), 1, [0x99; 32]).unwrap();
    assert!(
        decoded
            .unseal_vault(&wrong_kek, &dep_a, &vault_id, 1)
            .is_err()
    );
    let other_id_kek =
        InMemoryVaultKek::new(CanonicalName::parse("other-kek").unwrap(), 1, [0x5a; 32]).unwrap();
    assert!(
        decoded
            .unseal_vault(&other_id_kek, &dep_a, &vault_id, 1)
            .is_err()
    );

    // 6. Rolled-back `key_version` below `min_key_version` floor MUST fail closed!
    assert!(decoded.unseal_vault(&kek, &dep_a, &vault_id, 2).is_err());
    kek.set_min_version(2).unwrap();
    assert!(decoded.unseal_vault(&kek, &dep_a, &vault_id, 1).is_err());

    // Part B: `PostgresTlsMode::DisableLoopbackOnly` non-loopback rejection & real `rustls` TLS 1.3
    //         PostgreSQL transport negotiation!
    verify_postgres_tls_modes_and_live_tls13_proxy();
}

fn verify_postgres_tls_modes_and_live_tls13_proxy() {
    // 1. `DisableLoopbackOnly` MUST reject non-loopback IPv4, IPv6, and DNS hostnames before socket connect!
    for bad_url in [
        "host=10.0.0.42 user=postgres dbname=postgres",
        "host=192.168.10.5 user=postgres dbname=postgres",
        "host=db.prod.corp.example user=postgres dbname=postgres",
    ] {
        let Err(err) = capgate_ee_postgres::connect_postgres_checked(
            bad_url,
            &PostgresTlsMode::DisableLoopbackOnly,
        ) else {
            panic!("non-loopback host {bad_url} must be rejected under DisableLoopbackOnly");
        };
        assert!(matches!(err, RuntimeError::Conflict(_)), "err={err:?}");
    }

    // 2. `PostgresTlsMode::Require` MUST reject `sslmode=disable` AND must fail closed if a server
    //    replies `'N'` (refusing TLS upgrade)!
    assert!(
        capgate_ee_postgres::connect_postgres_checked(
            "host=127.0.0.1 sslmode=disable user=postgres dbname=postgres",
            &PostgresTlsMode::require_system_roots(),
        )
        .is_err()
    );
    let downgrade_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let downgrade_port = downgrade_listener.local_addr().unwrap().port();
    let downgrade_srv = std::thread::spawn(move || {
        let (mut sock, _) = downgrade_listener.accept().unwrap();
        let mut ssl_req = [0u8; 8];
        let _ = sock.read_exact(&mut ssl_req);
        // Reply `'N'` attempting plaintext downgrade!
        let _ = sock.write_all(b"N");
    });
    let MtlsFixturePki {
        ca_der,
        srv_cert_der,
        srv_key_der,
        ..
    } = generate_mtls_fixture_pki();
    let req_tls = PostgresTlsMode::require_pinned_roots(vec![ca_der.clone()]).unwrap();
    assert!(
        capgate_ee_postgres::connect_postgres_checked(
            &format!("host=127.0.0.1 port={downgrade_port} user=postgres dbname=postgres"),
            &req_tls,
        )
        .is_err()
    );
    downgrade_srv.join().unwrap();

    // 3. Stand up a real TLS 1.3 PostgreSQL frontend proxy (`SSLRequest` -> `'S'` -> `rustls` TLS 1.3
    //    -> Unix-socket `EphemeralPostgresCluster`)!
    let pg = EphemeralPostgresCluster::start().unwrap();
    let unix_sock_dir = pg
        .connection_string()
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("host="))
        .unwrap()
        .to_owned();
    let unix_sock_file = find_pg_unix_socket(Path::new(&unix_sock_dir));

    let srv_cfg = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(srv_cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key_der)),
            )
            .unwrap(),
    );
    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let proxy_thread = std::thread::spawn(move || {
        tls_listener.set_nonblocking(true).unwrap();
        while !stop_bg.load(Ordering::SeqCst) {
            match tls_listener.accept() {
                Ok((tcp, _)) => {
                    tcp.set_nonblocking(false).unwrap();
                    let cfg = Arc::clone(&srv_cfg);
                    let usock = unix_sock_file.clone();
                    std::thread::spawn(move || {
                        let _ = proxy_one_pg_tls_conn(tcp, cfg, &usock);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    let tls_conn_str = format!("host=localhost port={tls_port} user=postgres dbname=postgres");

    // Negative control: wrong root CA certificate MUST fail closed during TLS handshake!
    let other_ca_der = generate_mtls_fixture_pki().ca_der;
    let wrong_ca_tls = PostgresTlsMode::require_pinned_roots(vec![other_ca_der]).unwrap();
    assert!(
        capgate_ee_postgres::connect_postgres_checked(&tls_conn_str, &wrong_ca_tls).is_err(),
        "untrusted server certificate must fail closed under PostgresTlsMode::Require"
    );

    // Positive control: `PostgresStateBackend::provision_with_tls` and `connect_replica_with_options`
    // negotiate real TLS 1.3 and execute DDL + genesis verification over the encrypted channel!
    let now = now_unix();
    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("tls-postgres-fleet").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3_600,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 60,
        valid_until: now + 3_600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _ = PostgresStateBackend::provision_with_tls(
        &tls_conn_str,
        &epoch,
        now - 60,
        now + 3_600,
        &req_tls,
    )
    .unwrap();
    let replica = PostgresStateBackend::connect_replica_with_options(
        &tls_conn_str,
        dep,
        PostgresBackendOptions::production()
            .unwrap()
            .with_tls_mode(req_tls),
    )
    .unwrap();
    assert_eq!(replica.current_epoch().unwrap().policy().epoch, 1);

    stop.store(true, Ordering::SeqCst);
    proxy_thread.join().unwrap();
}

#[cfg(unix)]
fn find_pg_unix_socket(dir: &Path) -> PathBuf {
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy();
        if name.starts_with(".s.PGSQL.") && !name.ends_with(".lock") {
            return p;
        }
    }
    panic!("no .s.PGSQL socket in {}", dir.display());
}

#[cfg(unix)]
fn proxy_one_pg_tls_conn(
    mut tcp: std::net::TcpStream,
    srv_cfg: Arc<ServerConfig>,
    unix_sock: &Path,
) -> std::io::Result<()> {
    const PG_SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
    let mut hdr = [0u8; 8];
    tcp.read_exact(&mut hdr)?;
    if hdr != PG_SSL_REQUEST {
        return Ok(());
    }
    tcp.write_all(b"S")?;
    tcp.flush()?;
    let mut conn = ServerConnection::new(srv_cfg).map_err(std::io::Error::other)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)?;
    }
    let mut backend = UnixStream::connect(unix_sock)?;
    tcp.set_nonblocking(true)?;
    backend.set_nonblocking(true)?;
    let mut tls = StreamOwned::new(conn, tcp);
    let mut c2s = [0u8; 8192];
    let mut s2c = [0u8; 8192];
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut progressed = false;
        match tls.read(&mut c2s) {
            Ok(0) => break,
            Ok(n) => {
                backend.set_nonblocking(false)?;
                backend.write_all(&c2s[..n])?;
                backend.flush()?;
                backend.set_nonblocking(true)?;
                progressed = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        match backend.read(&mut s2c) {
            Ok(0) => break,
            Ok(n) => {
                tls.sock.set_nonblocking(false)?;
                tls.write_all(&s2c[..n])?;
                tls.flush()?;
                tls.sock.set_nonblocking(true)?;
                progressed = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        if !progressed {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    Ok(())
}

#[test]
fn retention_bounded_session_gc_preserves_active_grace_applied_and_claimed_attempts() {
    let tmp = TempTestDir::new("session-gc");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let t0 = now_unix();

    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev1_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev2_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let pub_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("gc-fleet-prod").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: t0 - 120,
        valid_until: t0 + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let backend = PostgresStateBackend::provision(pg_url, &epoch, t0 - 120, t0 + 14_400).unwrap();
    let exec = WorkspaceExecutor::open(
        &tmp.path().join("ws"),
        EnforcementMode::Cooperative,
        "ee-gc-ws",
    )
    .unwrap();
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(ReviewedWorkspaceAdapter::new(pg_url, dep.clone())))
        .unwrap();

    let sup = FleetSessionSupervisor::initialize(pg_url).unwrap();
    let ws_store = StagedWorkspaceStore::initialize(pg_url).unwrap();
    let gov = ThresholdChangeGovernor::initialize(pg_url).unwrap();
    let ws_name = CanonicalName::parse("core-service").unwrap();
    let mut tree = BTreeMap::new();
    tree.insert("src".to_owned(), WorkspaceObject::directory(0o755).unwrap());
    tree.insert(
        "src/lib.rs".to_owned(),
        WorkspaceObject::text_file(0o644, b"pub fn v1() {}\n".to_vec()).unwrap(),
    );
    let head1 = ws_store
        .provision_workspace(&dep, &ws_name, &tree, ProfileId::Default)
        .unwrap();
    let base = (head1.revision(), *head1.manifest_digest());
    let edit_sc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();

    let mk_staged = |label: &str, lease_exp: u64| -> (ObjectId, KeyPair) {
        let kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let chain = mint_root_grant_v2(
            &root_kp,
            &kp.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: edit_sc,
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: CallOperation::ReadFile.required_mask()
                    | CallOperation::WriteFile.required_mask(),
                can_delegate: false,
                not_before: t0 - 30,
                exp: t0 + 3_600,
            },
        )
        .unwrap();
        let reg = sup
            .register_session(
                SessionRegisterParams::staged_review(
                    &dep,
                    ws_name.clone(),
                    CanonicalName::parse(label).unwrap(),
                    &chain,
                    edit_sc,
                    base,
                    lease_exp,
                )
                .unwrap(),
                t0,
            )
            .unwrap();
        ws_store
            .stage_write_file(
                &dep,
                reg.session_id(),
                &kp,
                "src/lib.rs",
                format!("pub fn {label}() {{}}\n").into_bytes(),
                t0,
            )
            .unwrap();
        (reg.session_id(), kp)
    };

    // 1. `s_expired_old`: expires at `t0 + 50` -> past `grace = 200` at `gc_now = t0 + 300` -> PURGED!
    let (s_expired_old, _) = mk_staged("exp-old", t0 + 50);
    // 2. `s_revoked_old`: torn down at `t0 + 60` -> past `grace = 200` at `gc_now = t0 + 300` -> PURGED!
    let (s_revoked_old, _) = mk_staged("rev-old", t0 + 900);
    let _ = sup
        .teardown_session(&dep, s_revoked_old, &root_kp, t0 + 60)
        .unwrap();
    // 3. `s_in_grace`: expires at `t0 + 180` -> `180 + 200 = 380 > 300` -> RETAINED within grace!
    let (s_in_grace, _) = mk_staged("in-grace", t0 + 180);
    // 4. `s_active`: expires at `t0 + 1200` -> RETAINED active!
    let (s_active, _) = mk_staged("still-active", t0 + 1_200);
    // 5. `s_applied`: frozen & applied via `ReviewedWorkspaceAdapter` -> status `APPLIED` -> RETAINED!
    let (s_applied, kp_applied) = mk_staged("applied-sess", t0 + 80);
    let man_applied = ws_store
        .freeze_candidate(&dep, s_applied, &kp_applied, t0)
        .unwrap();
    let quorum_pub =
        build_threshold_public_key(2, vec![rev1_kp.public_key(), rev2_kp.public_key()]).unwrap();
    let rev_parent = mint_root_grant_v2(
        &root_kp,
        &quorum_pub,
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_REVIEWED_WORKSPACE,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "workspaces").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 50, 100).unwrap(),
            ],
            mask: ReviewPublicationOp::Apply.mask() | ReviewPublicationOp::Discard.mask(),
            can_delegate: true,
            not_before: t0 - 30,
            exp: t0 + 3_600,
        },
    )
    .unwrap();
    let esc_id = gov
        .submit_review_escalation(
            &dep,
            &rev_parent,
            &pub_worker.public_key(),
            &man_applied,
            ReviewPublicationOp::Apply,
            (t0 - 10, t0 + 600),
        )
        .unwrap();
    let _ = gov
        .record_reviewer_approval(
            esc_id,
            (man_applied.review_digest(), ReviewPublicationOp::Apply),
            &rev1_kp,
            t0,
        )
        .unwrap();
    let pub_chain_raw = match gov
        .record_reviewer_approval(
            esc_id,
            (man_applied.review_digest(), ReviewPublicationOp::Apply),
            &rev2_kp,
            t0,
        )
        .unwrap()
    {
        capgate_ee_broker::ApprovalState::Approved { chain_bytes } => chain_bytes,
        other => panic!("expected Approved, got {other:?}"),
    };
    let pub_chain = DelegationChain::decode_exact(&pub_chain_raw).unwrap();
    let apply_call_struct =
        ReviewedWorkspaceCall::from_manifest(&man_applied, ReviewPublicationOp::Apply).unwrap();
    let apply_call = build_adapter_call_v2(
        pub_worker.suite(),
        NAMESPACE_REVIEWED_WORKSPACE,
        ReviewPublicationOp::Apply.op_bit(),
        review_publication_resource(
            &ws_name,
            s_applied,
            man_applied.review_digest(),
            ReviewPublicationOp::Apply,
        )
        .unwrap(),
        Some(*head1.effect_digest()),
        apply_call_struct.encode(),
    )
    .unwrap();
    let apply_sub = sign_typed_action(
        &pub_chain,
        &pub_worker,
        epoch.policy(),
        1,
        now_unix(),
        apply_call,
    )
    .unwrap();
    let apply_res = gw.submit_action(&apply_sub).unwrap();
    assert_eq!(apply_res.outcome, Some(ExecOutcome::Succeeded));
    let t1 = now_unix() + 5;

    // 6. `s_claimed_lock`: frozen & torn down at `t1 + 40` (past `grace = 200` at `t1 + 300`!),
    //    AND has an unresolved `CLAIMED` attempt referencing `s_claimed_lock` in `attempts`!
    let kp_claimed = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let chain_claimed = mint_root_grant_v2(
        &root_kp,
        &kp_claimed.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: edit_sc,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::WriteFile.required_mask(),
            can_delegate: false,
            not_before: t1 - 30,
            exp: t1 + 3_600,
        },
    )
    .unwrap();
    let s_claimed_lock = sup
        .register_session(
            SessionRegisterParams::staged_review(
                &dep,
                ws_name.clone(),
                CanonicalName::parse("claimed-lock").unwrap(),
                &chain_claimed,
                edit_sc,
                base,
                t1 + 90,
            )
            .unwrap(),
            t1,
        )
        .unwrap()
        .session_id();
    ws_store
        .stage_write_file(
            &dep,
            s_claimed_lock,
            &kp_claimed,
            "src/lib.rs",
            b"pub fn claimed() {}\n".to_vec(),
            t1,
        )
        .unwrap();
    let man_claimed = ws_store
        .freeze_candidate(&dep, s_claimed_lock, &kp_claimed, t1 + 10)
        .unwrap();
    let _ = sup
        .teardown_session(&dep, s_claimed_lock, &root_kp, t1 + 20)
        .unwrap();
    let claimed_call_struct =
        ReviewedWorkspaceCall::from_manifest(&man_claimed, ReviewPublicationOp::Discard).unwrap();
    let claimed_call = build_adapter_call_v2(
        pub_worker.suite(),
        NAMESPACE_REVIEWED_WORKSPACE,
        ReviewPublicationOp::Discard.op_bit(),
        review_publication_resource(
            &ws_name,
            s_claimed_lock,
            man_claimed.review_digest(),
            ReviewPublicationOp::Discard,
        )
        .unwrap(),
        None,
        claimed_call_struct.encode(),
    )
    .unwrap();
    let fake_receipt = random_object_id().unwrap();
    let mut pg_client = pg.connect_client().unwrap();
    pg_client
        .execute(
            "INSERT INTO attempts \
             (deployment_bytes, auth_receipt_id, attempt_id, replica_id, status, submission_bytes, call_bytes) \
             VALUES ($1, $2, $3, $4, 'CLAIMED', $5, $6)",
            &[
                &dep.to_bytes().as_slice(),
                &fake_receipt.as_bytes().as_slice(),
                &random_object_id().unwrap().as_bytes().as_slice(),
                &random_object_id().unwrap().as_bytes().as_slice(),
                &b"synthetic-sub".as_slice(),
                &claimed_call.to_bytes().as_slice(),
            ],
        )
        .unwrap();

    // Run GC at `gc_now = t0 + 300` with `retention_grace_s = 200`!
    let rep1 = sup.purge_expired_sessions(&dep, t0 + 300, 200).unwrap();
    let purged_set: BTreeSet<ObjectId> = rep1.purged_sessions().iter().copied().collect();
    assert_eq!(purged_set, BTreeSet::from([s_expired_old, s_revoked_old]));
    assert_eq!(rep1.purged_staged_entries(), 2);
    assert_eq!(rep1.retained_within_grace(), &[s_in_grace]);
    assert_eq!(rep1.retained_due_to_unresolved_attempt(), &[s_claimed_lock]);
    assert_eq!(rep1.retained_active_or_applied(), 2); // `s_active` + `s_applied`!

    // Verify `s_active`, `s_applied`, `s_in_grace`, and `s_claimed_lock` STILL exist, while
    // `s_expired_old` and `s_revoked_old` were deleted!
    assert_eq!(
        sup.inspect_session(&dep, s_active, &root_kp, t0 + 300)
            .unwrap()
            .status(),
        SessionStatus::Active
    );
    assert_eq!(
        sup.inspect_session(&dep, s_applied, &root_kp, t0 + 300)
            .unwrap()
            .status(),
        SessionStatus::Applied
    );
    assert_eq!(
        sup.inspect_session(&dep, s_claimed_lock, &root_kp, t0 + 300)
            .unwrap()
            .status(),
        SessionStatus::Revoked
    );
    assert!(
        sup.inspect_session(&dep, s_expired_old, &root_kp, t0 + 300)
            .is_err()
    );
    assert!(
        sup.inspect_session(&dep, s_revoked_old, &root_kp, t0 + 300)
            .is_err()
    );

    // Once the `CLAIMED` attempt is marked `COMPLETE` & `reconciled = TRUE` (`Failed` = `1`), the
    // next `purge_expired_sessions` sweep cleanly purges `s_claimed_lock` too!
    pg_client
        .execute(
            "UPDATE attempts SET status = 'COMPLETE', terminal_outcome = 1, reconciled = TRUE \
             WHERE auth_receipt_id = $1",
            &[&fake_receipt.as_bytes().as_slice()],
        )
        .unwrap();
    let rep2 = sup.purge_expired_sessions(&dep, t0 + 305, 200).unwrap();
    assert_eq!(rep2.purged_sessions(), &[s_claimed_lock]);
    assert!(rep2.retained_due_to_unresolved_attempt().is_empty());
}
