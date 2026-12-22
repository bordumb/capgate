//! End-to-end acceptance and negative-control verification for `EE Spec 0005`:
//! 1. Multi-deployment ($M = 5$) zero-payload RFC 9162 Merkle witness grid (`capgate-ee witness-*`)
//!    signing epoch tree heads via an out-of-process `HermeticKmsEngine` (`DomainSigner`), proving
//!    zero path/argument/payload bytes exist anywhere in witness tables, rejecting non-`Checkpoint`
//!    log records, and verifying all 5 deployments offline with pure Apache-2.0
//!    `capgate verify-receipt --witness-proof --witness-key --require-final-anchor` ( zero `ee/`).
//! 2. Rollback & split-view equivocation trap (`WitnessEquivocationAlert` durably committed before
//!    returning `HTTP 409` / error without overwriting the witnessed head) and missed-checkpoint
//!    `max_silence_s` SLA alert (`MissedCheckpointAlert`), plus HTTP clock/duplicate-JSON/auth controls.
//! 3. Crash-resumable hash-linked SIEM cursor shipping (`capgate-ee siem-ship`, `ee_siem_cursors`)
//!    across injected `503` sink failures, `SplunkHec` & TLS 1.3 transport, pre-network tamper halt,
//!    and multi-deployment `capgate-ee fleet-report --json` reporting locked `ExecOutcome::Unknown`
//!    attempts, quota pools, witness anchors, and SIEM cursor lag.

use capgate_crypto::{KeyPair, random_object_id, sign_log_record};
use capgate_ee_broker::{
    AuthInjectionScheme, HermeticKmsEngine, NAMESPACE_TREASURY_CREDIT, PinnedServiceRoute,
    SecretValue, SecretlessVault, TREASURY_ISSUE_CREDIT_OP_BIT, TreasuryCreditAdapter,
    TreasuryCreditCall,
};
use capgate_ee_postgres::{EphemeralPostgresCluster, PostgresStateBackend};
use capgate_ee_siem::{SiemCursorShipper, SiemSinkConfig, SiemSinkTransport, SiemWireFormat};
use capgate_ee_witness::{
    MerkleWitnessService, WitnessError, WitnessGridClient, WitnessGridEndpoint,
};
use capgate_protocol::{
    CallOperation, CanonicalName, CheckpointRecordBody, DecisionKind, DelegationChain, Deployment,
    EnforcementMode, ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM, ParsedRecord, ProfileId,
    QuotaLimit, RecordCommon, RecordDomain, ResourceScope, SCHEMA_VERSION_V2, SuiteId,
    TypedToolCall, parse_lower_hex, to_hex,
};
use capgate_runtime::{AnchoredClock, EvaluatorBackend, Gateway, WorkspaceExecutor};
use capgate_sdk::{
    ActionStream, CustodyEpochInput, GrantV2Params, Provisioning, build_adapter_call_v2,
    init_custody_dir, mint_root_grant_v2, save_public_key, save_secret_key, sign_typed_action,
    verify_event_stream_continuity,
};
use rcgen::generate_simple_self_signed;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let id = random_object_id().unwrap();
        let dir =
            std::env::temp_dir().join(format!("cg-ee05-{prefix}-{}", &to_hex(id.as_bytes())[..12]));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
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

fn ee_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate-ee")
}

fn oss_capgate_bin() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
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
            assert!(st.success());
            root_dir.join("target/debug/capgate")
        })
        .clone()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

struct ProvisionedDeploymentFixture {
    dep: Deployment,
    gw_pub: capgate_protocol::EncodedKey,
    epoch: capgate_crypto::ValidatedEpoch,
    export_jsonl: PathBuf,
    export_sidecar: PathBuf,
    custody_dir: PathBuf,
    final_checkpoint_raw: Vec<u8>,
    non_checkpoint_auth_raw: Vec<u8>,
}

fn provision_and_exercise_deployment(
    base_dir: &Path,
    pg_url: &str,
    idx: usize,
    secret_payload_canary: &str,
) -> ProvisionedDeploymentFixture {
    let now = now_unix();
    let ddir = base_dir.join(format!("dep-{idx}"));
    fs::create_dir_all(ddir.join("ws/secrets")).unwrap();

    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse(&format!("vpc-regulated-site-{idx}")).unwrap(),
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
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let backend = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 14_400).unwrap();
    let exec = WorkspaceExecutor::open(
        &ddir.join("ws"),
        EnforcementMode::Cooperative,
        &format!("exec-site-{idx}"),
    )
    .unwrap();
    let gw_pub = gw_kp.public_key();
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();

    let chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root_kp,
            &worker_kp.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "secrets").unwrap(),
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: CallOperation::WriteFile.required_mask()
                    | CallOperation::ReadFile.required_mask(),
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3_600,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let mut stream = ActionStream::new(chain, &worker_kp, 1).unwrap();
    let write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "secrets/customer_ssn.txt").unwrap(),
        Some(format!("{secret_payload_canary}-site-{idx}\n")),
    )
    .unwrap();
    let res = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), write_call)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&res.decision);
    assert_eq!(res.decision.decision, DecisionKind::Allow);
    assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
    let write_call2 = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "secrets/audit_notes.txt").unwrap(),
        Some(format!("{secret_payload_canary}-notes-{idx}\n")),
    )
    .unwrap();
    let res2 = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), write_call2)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&res2.decision);
    assert_eq!(res2.outcome, Some(ExecOutcome::Succeeded));
    let read_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "secrets/customer_ssn.txt").unwrap(),
        None,
    )
    .unwrap();
    let res3 = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), read_call)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&res3.decision);
    assert_eq!(res3.outcome, Some(ExecOutcome::Succeeded));
    let _ = gw.append_checkpoint().unwrap();

    let export_jsonl = ddir.join("audit.jsonl");
    let export_sidecar = ddir.join("sidecar.bin");
    gw.store()
        .export_bundle(&export_jsonl, &export_sidecar)
        .unwrap();

    let custody_dir = ddir.join("custody");
    init_custody_dir(
        &dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 14_400,
        }],
        None,
        &custody_dir,
    )
    .unwrap();

    let lines: Vec<String> = fs::read_to_string(&export_jsonl)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let extract_rec = |line: &str| -> Vec<u8> {
        let hex_str = line
            .strip_prefix("{\"record\":\"")
            .and_then(|s| s.strip_suffix("\"}"))
            .unwrap();
        parse_lower_hex(hex_str).unwrap()
    };
    let non_checkpoint_auth_raw = extract_rec(&lines[0]);
    let final_checkpoint_raw = extract_rec(lines.last().unwrap());
    assert_eq!(
        ParsedRecord::peek_header(&final_checkpoint_raw).unwrap().0,
        RecordDomain::Checkpoint
    );

    ProvisionedDeploymentFixture {
        dep,
        gw_pub,
        epoch,
        export_jsonl,
        export_sidecar,
        custody_dir,
        final_checkpoint_raw,
        non_checkpoint_auth_raw,
    }
}

#[test]
fn five_deployment_rfc9162_witness_grid_kms_epoch_zero_payload_and_pure_oss_replay() {
    let tmp = TempTestDir::new("witness-grid-5");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();

    let secret_canary = "SUPER_SECRET_PAYLOAD_DO_NOT_LEAK_TO_WITNESS";
    let mut fixtures = Vec::new();
    for idx in 0..5 {
        fixtures.push(provision_and_exercise_deployment(
            tmp.path(),
            pg_url,
            idx,
            secret_canary,
        ));
    }

    // Start an out-of-process `HermeticKmsEngine` holding the witness root signing key (`Cnsa2MlDsa87`)!
    let witness_kp = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let witness_pub_path = tmp.path().join("witness.pub");
    save_public_key(&witness_pub_path, &witness_kp.public_key()).unwrap();
    let kms_sock = tmp.path().join("witness-kms.sock");
    let kms_tok = "kms_witness_custody_tok_11223344";
    let mut kms_engine = HermeticKmsEngine::new(kms_tok).unwrap();
    kms_engine
        .register_signing_key(
            CanonicalName::parse("kms-witness-root").unwrap(),
            witness_kp,
        )
        .unwrap();
    let kms_sock_bg = kms_sock.clone();
    let _kms_thread = std::thread::spawn(move || {
        let _ = kms_engine.serve_unix_until_shutdown(&kms_sock_bg, None);
    });
    wait_for_socket(&kms_sock);

    // Launch `capgate-ee witness-serve` over Unix domain socket backed by KMS custody!
    let witness_sock = tmp.path().join("witness.sock");
    let witness_tok = "witness_grid_bearer_tok_55667788";
    let _witness_proc = ChildGuard(Some(
        Command::new(ee_bin())
            .args([
                "witness-serve",
                "--pg-url",
                pg_url,
                "--witness-id",
                "global-merkle-witness-1",
                "--token",
                witness_tok,
                "--witness-kms-uri",
                "kms-witness-root",
                "--witness-pub",
                witness_pub_path.to_str().unwrap(),
                "--witness-kms-socket",
                kms_sock.to_str().unwrap(),
                "--witness-kms-token",
                kms_tok,
                "--socket",
                witness_sock.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn capgate-ee witness-serve"),
    ));
    wait_for_socket(&witness_sock);

    let w_client = WitnessGridClient::new(
        WitnessGridEndpoint::UnixSocket(witness_sock.clone()),
        witness_tok,
        Duration::from_secs(5),
    )
    .unwrap();

    // Register all 5 deployments via `capgate-ee witness-register` CLI and submit checkpoints:
    for (i, fx) in fixtures.iter().enumerate() {
        let trust_path = tmp.path().join(format!("trust-{i}.bin"));
        fs::write(&trust_path, fx.epoch.trust_bytes()).unwrap();
        let reg_st = Command::new(ee_bin())
            .args([
                "witness-register",
                "--socket",
                witness_sock.to_str().unwrap(),
                "--token",
                witness_tok,
                "--audience",
                fx.dep.audience.as_str(),
                "--workspace",
                &to_hex(fx.dep.workspace.as_bytes()),
                "--trust",
                trust_path.to_str().unwrap(),
                "--max-silence",
                "300",
            ])
            .status()
            .unwrap();
        assert!(reg_st.success());

        // Negative control: submitting a non-Checkpoint `Auth` record MUST fail closed!
        let (bad_code, _) = w_client
            .post_json(
                "/v1/witness/submit",
                &json!({ "checkpoint_hex": to_hex(&fx.non_checkpoint_auth_raw) }),
            )
            .unwrap();
        assert_eq!(bad_code, 400);

        let cp_path = tmp.path().join(format!("cp-{i}.bin"));
        fs::write(&cp_path, &fx.final_checkpoint_raw).unwrap();
        let sub_out = Command::new(ee_bin())
            .args([
                "witness-submit",
                "--socket",
                witness_sock.to_str().unwrap(),
                "--token",
                witness_tok,
                "--checkpoint",
                cp_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(sub_out.status.success());
        let sub_json: Value = serde_json::from_slice(&sub_out.stdout).unwrap();
        assert_eq!(sub_json["idempotent"], json!(false));

        // Idempotent resubmission of the exact same signed Checkpoint succeeds cleanly without equivocation!
        let (idem_code, idem_resp) = w_client
            .post_json(
                "/v1/witness/submit",
                &json!({ "checkpoint_hex": to_hex(&fx.final_checkpoint_raw) }),
            )
            .unwrap();
        assert_eq!(idem_code, 200);
        assert_eq!(idem_resp["idempotent"], json!(true));
    }

    // Seal epoch 1 over RPC (signing `WitnessTreeHead` via `HermeticKmsEngine`!) and fetch proof for dep 0:
    let proof0_path = tmp.path().join("proof-0.cpwp");
    let seal_out = Command::new(ee_bin())
        .args([
            "witness-seal-epoch",
            "--socket",
            witness_sock.to_str().unwrap(),
            "--token",
            witness_tok,
            "--audience",
            fixtures[0].dep.audience.as_str(),
            "--workspace",
            &to_hex(fixtures[0].dep.workspace.as_bytes()),
            "--out-proof",
            proof0_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        seal_out.status.success(),
        "witness-seal-epoch failed: {}",
        String::from_utf8_lossy(&seal_out.stderr)
    );
    let seal_json: Value = serde_json::from_slice(&seal_out.stdout).unwrap();
    assert_eq!(seal_json["witness_epoch"], json!(1));
    assert_eq!(seal_json["leaf_count"], json!(5));
    assert_eq!(seal_json["silence_alerts_emitted"], json!(0));

    // Zero-payload database audit: inspect EVERY row across all witness tables in PostgreSQL and prove
    // zero occurrence of `"customer_ssn"` or `secret_canary` exists anywhere!
    verify_zero_payload_in_witness_tables(pg_url, &[secret_canary.as_bytes(), b"customer_ssn"]);

    // Pure Apache-2.0 offline replay (`capgate verify-receipt --witness-proof --witness-key --require-final-anchor`)
    // across ALL 5 deployments without `ee/`!
    let oss_bin = oss_capgate_bin();
    for (i, fx) in fixtures.iter().enumerate() {
        let proof_path = if i == 0 {
            proof0_path.clone()
        } else {
            let p = tmp.path().join(format!("proof-{i}.cpwp"));
            let (pcode, presp) = w_client
                .post_json(
                    "/v1/witness/proof",
                    &json!({
                        "audience": fx.dep.audience.as_str(),
                        "workspace": to_hex(fx.dep.workspace.as_bytes()),
                        "witness_epoch": 1,
                    }),
                )
                .unwrap();
            assert_eq!(pcode, 200);
            fs::write(
                &p,
                parse_lower_hex(presp["proof_hex"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            p
        };

        let vr = Command::new(&oss_bin)
            .args([
                "verify-receipt",
                "--audience",
                fx.dep.audience.as_str(),
                "--workspace",
                &to_hex(fx.dep.workspace.as_bytes()),
                "--jsonl",
                fx.export_jsonl.to_str().unwrap(),
                "--sidecar",
                fx.export_sidecar.to_str().unwrap(),
                "--trusted-history",
                fx.custody_dir.join("history.bin").to_str().unwrap(),
                "--effective-intervals",
                fx.custody_dir.join("intervals.txt").to_str().unwrap(),
                "--witness-proof",
                proof_path.to_str().unwrap(),
                "--witness-key",
                witness_pub_path.to_str().unwrap(),
                "--require-final-anchor",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            vr.status.success(),
            "pure Apache-2.0 verify-receipt --witness-proof failed for dep {i}: {}",
            String::from_utf8_lossy(&vr.stderr)
        );
        let vr_json: Value = serde_json::from_slice(&vr.stdout).unwrap();
        assert_eq!(vr_json["verified"], json!(true));
        assert_eq!(vr_json["anchored"], json!(true));
        assert_eq!(vr_json["unanchored_suffix"], json!(0));
        assert_eq!(vr_json["quota_completeness_certified"], json!(true));

        // Negative control: truncating the final Checkpoint from `audit.jsonl` MUST fail
        // `verify-receipt --witness-proof --require-final-anchor` (`MissingAnchor`)!
        let truncated_jsonl = tmp.path().join(format!("truncated-{i}.jsonl"));
        let raw_jsonl_str = fs::read_to_string(&fx.export_jsonl).unwrap();
        let all_lines: Vec<&str> = raw_jsonl_str.lines().collect();
        fs::write(
            &truncated_jsonl,
            format!("{}\n", all_lines[..all_lines.len() - 1].join("\n")),
        )
        .unwrap();
        let vr_trunc = Command::new(&oss_bin)
            .args([
                "verify-receipt",
                "--audience",
                fx.dep.audience.as_str(),
                "--workspace",
                &to_hex(fx.dep.workspace.as_bytes()),
                "--jsonl",
                truncated_jsonl.to_str().unwrap(),
                "--sidecar",
                fx.export_sidecar.to_str().unwrap(),
                "--trusted-history",
                fx.custody_dir.join("history.bin").to_str().unwrap(),
                "--effective-intervals",
                fx.custody_dir.join("intervals.txt").to_str().unwrap(),
                "--witness-proof",
                proof_path.to_str().unwrap(),
                "--witness-key",
                witness_pub_path.to_str().unwrap(),
                "--require-final-anchor",
            ])
            .output()
            .unwrap();
        assert!(!vr_trunc.status.success());
    }
}

fn verify_zero_payload_in_witness_tables(pg_url: &str, forbidden_substrings: &[&[u8]]) {
    let mut client = postgres::Client::connect(pg_url, postgres::NoTls).unwrap();
    for (table, cols) in [
        (
            "ee_witness_deployments",
            &[
                "deployment_digest",
                "deployment_bytes",
                "trust_bundle_bytes",
            ][..],
        ),
        (
            "ee_witness_signer_history",
            &["deployment_digest", "kid"][..],
        ),
        (
            "ee_witness_heads",
            &[
                "deployment_digest",
                "deployment_bytes",
                "head_record_hash",
                "checkpoint_sig",
                "signed_checkpoint_bytes",
            ][..],
        ),
        (
            "ee_witness_epochs",
            &["root_hash", "signed_tree_head_bytes"][..],
        ),
        (
            "ee_witness_proofs",
            &[
                "deployment_digest",
                "deployment_bytes",
                "head_record_hash",
                "proof_bytes",
            ][..],
        ),
    ] {
        let sql = format!("SELECT {} FROM {table}", cols.join(", "));
        let rows = client.query(&sql, &[]).unwrap();
        assert!(!rows.is_empty(), "expected populated witness table {table}");
        for row in rows {
            for (idx, col_name) in cols.iter().enumerate() {
                let bytes: &[u8] = row.get(idx);
                for needle in forbidden_substrings {
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == *needle),
                        "forbidden payload bytes leaked into {table}.{col_name}",
                    );
                }
            }
        }
    }
}

#[test]
fn witness_equivocation_rollback_split_view_and_missed_checkpoint_silence_traps() {
    let tmp = TempTestDir::new("witness-traps");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = now_unix();

    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let witness_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep_active = Deployment {
        audience: CanonicalName::parse("prod-equiv-site").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep_silent = Deployment {
        audience: CanonicalName::parse("prod-silent-site").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let ep_active = Provisioning {
        deployment: dep_active.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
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
    let ep_silent = Provisioning {
        deployment: dep_silent.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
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

    let svc = MerkleWitnessService::initialize(
        pg_url,
        CanonicalName::parse("trap-witness").unwrap(),
        "witness_trap_tok_12345678",
    )
    .unwrap();
    svc.register_deployment(&dep_active, ep_active.trust(), 300, now)
        .unwrap();
    // Register `dep_silent` with a 60-second `max_silence_s` SLA and never submit a checkpoint!
    svc.register_deployment(&dep_silent, ep_silent.trust(), 60, now)
        .unwrap();

    let mk_signed_cp = |log_index: u64, prev_hash: [u8; 64], ts: u64| -> (Vec<u8>, [u8; 64]) {
        let cp = CheckpointRecordBody {
            common: RecordCommon {
                deployment: dep_active.clone(),
                log_index,
                recorded_at: ts,
                policy_digest: *ep_active.policy_digest().as_bytes(),
                signer_kid: gw_kp.kid(),
                previous_record_hash: prev_hash,
            },
            record_count: log_index - 1,
            head_record_hash: prev_hash,
        };
        let (raw, h) = sign_log_record(&gw_kp, RecordDomain::Checkpoint, &cp.to_bytes()).unwrap();
        (raw, h.into_bytes())
    };

    // Commit valid checkpoint at `log_index = 4`:
    let (cp4_a, hash4_a) = mk_signed_cp(4, [0x44; 64], now);
    let out4 = svc.submit_checkpoint(&cp4_a, now).unwrap();
    assert_eq!(out4.log_index(), 4);
    assert_eq!(out4.head_record_hash(), &hash4_a);

    // Equivocation Trap 1 (Rollback): Submit valid signed checkpoint at `log_index = 2 < 4`!
    let (cp2_rollback, _) = mk_signed_cp(2, [0x22; 64], now + 1);
    assert!(matches!(
        svc.submit_checkpoint(&cp2_rollback, now + 1),
        Err(WitnessError::EquivocationDetected(_))
    ));

    // Equivocation Trap 2 (Split-View Fork): Submit valid signed checkpoint at `log_index = 4`
    // with a DIFFERENT `head_record_hash` (`prev_hash = [0x99; 64]`) over the live HTTP socket (`HTTP 409`)!
    let sock = tmp.path().join("trap.sock");
    let witness_key_path = tmp.path().join("w.key");
    save_secret_key(&witness_key_path, &witness_kp).unwrap();
    let _srv = ChildGuard(Some(
        Command::new(ee_bin())
            .args([
                "witness-serve",
                "--pg-url",
                pg_url,
                "--witness-id",
                "trap-witness",
                "--token",
                "witness_trap_tok_12345678",
                "--witness-key",
                witness_key_path.to_str().unwrap(),
                "--socket",
                sock.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    ));
    wait_for_socket(&sock);
    let cli = WitnessGridClient::new(
        WitnessGridEndpoint::UnixSocket(sock.clone()),
        "witness_trap_tok_12345678",
        Duration::from_secs(5),
    )
    .unwrap();

    // Negative HTTP controls: wrong token (`401`) and forbidden `"now"` field (`400`)!
    let bad_cli = WitnessGridClient::new(
        WitnessGridEndpoint::UnixSocket(sock.clone()),
        "wrong_tok_99999999",
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        bad_cli
            .post_json("/v1/witness/seal-epoch", &json!({}))
            .unwrap()
            .0,
        401
    );
    assert_eq!(
        cli.post_json("/v1/witness/seal-epoch", &json!({ "now": now + 9999 }))
            .unwrap()
            .0,
        400
    );

    let (cp4_fork, _) = mk_signed_cp(4, [0x99; 64], now + 2);
    let (fork_code, fork_resp) = cli
        .post_json(
            "/v1/witness/submit",
            &json!({ "checkpoint_hex": to_hex(&cp4_fork) }),
        )
        .unwrap();
    assert_eq!(fork_code, 409);
    assert_eq!(fork_resp["error"], json!("equivocation_detected"));
    assert_eq!(fork_resp["committed_log_index"], json!(4));
    assert_eq!(fork_resp["committed_head_hash"], json!(to_hex(&hash4_a)));

    // Seal epoch at `now + 120` (`120 > max_silence_s = 60` for `dep_silent`!) -> emits `MissedCheckpointAlert`
    // AND preserves `dep_active`'s original `hash4_a` head untouched!
    let sealed = svc.seal_epoch(&witness_kp, now + 120).unwrap();
    assert_eq!(sealed.silence_alerts().len(), 1);
    assert_eq!(sealed.silence_alerts()[0].deployment(), &dep_silent);

    let alerts_out = Command::new(ee_bin())
        .args([
            "witness-alerts",
            "--socket",
            sock.to_str().unwrap(),
            "--token",
            "witness_trap_tok_12345678",
        ])
        .output()
        .unwrap();
    assert!(alerts_out.status.success());
    let alerts_json: Value = serde_json::from_slice(&alerts_out.stdout).unwrap();
    assert_eq!(
        alerts_json["equivocation_alerts"].as_array().unwrap().len(),
        2
    );
    assert_eq!(alerts_json["silence_alerts"].as_array().unwrap().len(), 1);
}

#[test]
fn crash_resumable_siem_cursor_continuity_tamper_halt_and_multi_deployment_fleet_report() {
    let tmp = TempTestDir::new("siem-and-fleet");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = now_unix();

    // Deployment 1: Filesystem writes + read + checkpoint (`10` records `1..=10`, streamed to SIEM across a mid-stream HTTP 503 failure!)
    let secret_body = "PRIVATE_WRITE_FILE_BODY_MUST_NEVER_APPEAR_IN_SIEM";
    let fx1 = provision_and_exercise_deployment(tmp.path(), pg_url, 1, secret_body);

    // Deployment 2: Treasury connector with an injected `-32006` (`ExecOutcome::Unknown`) timeout
    // so `fleet-report --json` verifies `locked_unknown_attempts == 1` and locked `quota_pools`!
    let dep2 = provision_deployment_with_locked_unknown_attempt(tmp.path(), pg_url, now);

    // Register & witness `fx1` at epoch 1 while leaving `dep2` unwitnessed so `fleet-report` verifies both!
    let witness_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let w_svc = MerkleWitnessService::initialize(
        pg_url,
        CanonicalName::parse("fleet-witness").unwrap(),
        "fleet_witness_tok_1234",
    )
    .unwrap();
    w_svc
        .register_deployment(&fx1.dep, fx1.epoch.trust(), 300, now)
        .unwrap();
    w_svc
        .submit_checkpoint(&fx1.final_checkpoint_raw, now)
        .unwrap();
    let _ = w_svc.seal_epoch(&witness_kp, now + 1).unwrap();

    // Non-loopback raw HTTP SIEM sink MUST be rejected fail-closed!
    assert!(SiemSinkTransport::loopback_http("8.8.8.8:8088".parse().unwrap()).is_err());

    // Stand up mock SIEM NDJSON sink that accepts batch 1 (`200`), fails batch 2 with `503`,
    // and then accepts all remaining batches on retry!
    let received_ndjson = Arc::new(Mutex::new(String::new()));
    let fail_on_call_2 = Arc::new(AtomicUsize::new(0));
    let (siem_addr, _siem_srv) = spawn_mock_siem_ndjson_sink(
        "siem_hec_secret_12345678",
        Arc::clone(&received_ndjson),
        Arc::clone(&fail_on_call_2),
        Some(2),
    );

    // First `capgate-ee siem-ship` (`--batch-size 2`): ships batch 1 (`1..=2`), hits `503` on batch 2 (`3..=4`)!
    let run1 = Command::new(ee_bin())
        .args([
            "siem-ship",
            "--pg-url",
            pg_url,
            "--audience",
            fx1.dep.audience.as_str(),
            "--workspace",
            &to_hex(fx1.dep.workspace.as_bytes()),
            "--sink-id",
            "soc-primary-ndjson",
            "--sink-addr",
            &siem_addr.to_string(),
            "--sink-path",
            "/v1/siem/ndjson",
            "--format",
            "ndjson",
            "--sink-token",
            "siem_hec_secret_12345678",
            "--batch-size",
            "2",
        ])
        .output()
        .unwrap();
    assert!(!run1.status.success(), "expected 503 failure on batch 2");

    // Check `fleet-report --json` mid-outage: `fx1` has `last_acked_log_index == 2` and `lag_records > 0`,
    // while `dep2` has `locked_unknown_attempts == 1`!
    let fr_mid = run_fleet_report_json(pg_url);
    assert_eq!(fr_mid["deployment_count"], json!(2));
    assert_eq!(fr_mid["all_deployments_healthy"], json!(true));
    assert_eq!(fr_mid["latest_global_witness_epoch"], json!(1));
    let deps_mid = fr_mid["deployments"].as_array().unwrap();
    let d1_mid = deps_mid
        .iter()
        .find(|d| d["audience"] == json!(fx1.dep.audience.as_str()))
        .unwrap();
    assert_eq!(d1_mid["siem_sinks"][0]["last_acked_log_index"], json!(2));
    assert!(d1_mid["siem_sinks"][0]["lag_records"].as_u64().unwrap() >= 5);
    let d2_mid = deps_mid
        .iter()
        .find(|d| d["audience"] == json!(dep2.audience.as_str()))
        .unwrap();
    assert_eq!(d2_mid["locked_unknown_attempts"], json!(1));
    assert_eq!(
        d2_mid["quota_pools"][0]["unresolved_reserved"],
        json!([1, 500])
    );

    // Restart `capgate-ee siem-ship`: resumes seamlessly from `last_acked_log_index = 2` to head!
    let run2 = Command::new(ee_bin())
        .args([
            "siem-ship",
            "--pg-url",
            pg_url,
            "--audience",
            fx1.dep.audience.as_str(),
            "--workspace",
            &to_hex(fx1.dep.workspace.as_bytes()),
            "--sink-id",
            "soc-primary-ndjson",
            "--sink-addr",
            &siem_addr.to_string(),
            "--sink-path",
            "/v1/siem/ndjson",
            "--format",
            "ndjson",
            "--sink-token",
            "siem_hec_secret_12345678",
            "--batch-size",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        run2.status.success(),
        "resumed siem-ship failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let run2_json: Value = serde_json::from_slice(&run2.stdout).unwrap();
    assert_eq!(run2_json["previous_acked_log_index"], json!(2));
    let total_idx = run2_json["new_acked_log_index"].as_u64().unwrap();
    assert!(total_idx >= 7);

    // Verify the concatenated SIEM stream passes `capgate_sdk::verify_event_stream_continuity`
    // with ZERO duplicates, ZERO gaps, and ZERO `secret_body` payload leakage!
    let full_stream = received_ndjson.lock().unwrap().clone();
    assert!(!full_stream.contains(secret_body));
    let continuity = verify_event_stream_continuity(&full_stream, &fx1.dep, &fx1.gw_pub).unwrap();
    assert_eq!(continuity.first_log_index, 1);
    assert_eq!(continuity.last_log_index, total_idx);
    assert_eq!(continuity.events_verified, total_idx);
    assert!(continuity.anchored_by_final_checkpoint);

    // Also verify TLS 1.3 + `SplunkHec` (`--format hec`) SIEM sink shipping!
    verify_tls13_splunk_hec_and_pre_network_tamper_halt(tmp.path(), pg_url, &fx1.dep, total_idx);

    // Re-check `fleet-report --json` (and human output): `soc-primary-ndjson` now has `lag_records == 0`!
    let fr_after = run_fleet_report_json(pg_url);
    let d1_after = fr_after["deployments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["audience"] == json!(fx1.dep.audience.as_str()))
        .unwrap();
    assert_eq!(d1_after["siem_sinks"][0]["lag_records"], json!(0));
}

fn run_fleet_report_json(pg_url: &str) -> Value {
    let human = Command::new(ee_bin())
        .args(["fleet-report", "--pg-url", pg_url])
        .output()
        .unwrap();
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("FLEET REPORT"));

    let out = Command::new(ee_bin())
        .args(["fleet-report", "--pg-url", pg_url, "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).unwrap()
}

fn provision_deployment_with_locked_unknown_attempt(
    base_dir: &Path,
    pg_url: &str,
    now: u64,
) -> Deployment {
    let ddir = base_dir.join("dep-unknown");
    fs::create_dir_all(ddir.join("ws")).unwrap();
    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("treasury-locked-site").unwrap(),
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
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let backend = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 14_400).unwrap();

    // Sidecar that drops connection AFTER receiving request -> `ExecOutcome::Unknown`!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let drop_addr = listener.local_addr().unwrap();
    let _drop_srv = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let mut r = stream;
            let _ = r.read(&mut buf);
            drop(r);
        }
    });

    let mut vault = SecretlessVault::new();
    vault
        .insert_secret(
            CanonicalName::parse("trs-sec").unwrap(),
            SecretValue::new(b"trs_secret_123456".to_vec()).unwrap(),
        )
        .unwrap();
    vault
        .register_route(
            PinnedServiceRoute::new(
                NAMESPACE_TREASURY_CREDIT,
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "ledgers/main").unwrap(),
                &drop_addr.to_string(),
                "/v1/credits",
                AuthInjectionScheme::BearerToken,
                CanonicalName::parse("trs-sec").unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let exec = WorkspaceExecutor::open(&ddir.join("ws"), EnforcementMode::Cooperative, "exec-unk")
        .unwrap();
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(TreasuryCreditAdapter::new(
        Arc::new(vault),
        Duration::from_millis(500),
    )))
    .unwrap();

    let target =
        ResourceScope::parse_resource(MatchMode::Exact, "ledgers/main/usd/acct-1/inv-1").unwrap();
    let chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root_kp,
            &worker_kp.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_TREASURY_CREDIT,
                scope: target,
                excludes: Vec::new(),
                quotas: vec![
                    QuotaLimit::new(0, 1, 5).unwrap(),
                    QuotaLimit::new(1, 1000, 5000).unwrap(),
                ],
                mask: 1,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3_600,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let payload =
        TreasuryCreditCall::new(500, CanonicalName::parse("usd").unwrap(), "credit").unwrap();
    let call = build_adapter_call_v2(
        worker_kp.suite(),
        NAMESPACE_TREASURY_CREDIT,
        TREASURY_ISSUE_CREDIT_OP_BIT,
        target,
        Some([0x55; 64]),
        payload.encode(),
    )
    .unwrap();
    let sub = sign_typed_action(&chain, &worker_kp, epoch.policy(), 1, now_unix(), call).unwrap();
    let res = gw.submit_action(&sub).unwrap();
    assert_eq!(res.outcome, Some(ExecOutcome::Unknown));
    dep
}

fn verify_tls13_splunk_hec_and_pre_network_tamper_halt(
    base_dir: &Path,
    pg_url: &str,
    dep: &Deployment,
    expected_records: u64,
) {
    let cert_key = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let ca_pem = cert_key.cert.pem();
    let ca_path = base_dir.join("siem-ca.pem");
    fs::write(&ca_path, ca_pem.as_bytes()).unwrap();
    let cert_der = CertificateDer::from(cert_key.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        cert_key.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let hec_events = Arc::new(AtomicUsize::new(0));
    let hec_events_bg = Arc::clone(&hec_events);
    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let stop_tls = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_tls);
    let _tls_srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            let Ok((tcp, _)) = tls_listener.accept() else {
                break;
            };
            let Ok(conn) = ServerConnection::new(Arc::clone(&srv_cfg)) else {
                continue;
            };
            let mut stream = StreamOwned::new(conn, tcp);
            if let Some(body) = read_simple_http_body(&mut stream) {
                for line in String::from_utf8_lossy(&body).lines() {
                    let v: Value = serde_json::from_str(line).unwrap();
                    assert!(v.get("event").is_some());
                    hec_events_bg.fetch_add(1, Ordering::SeqCst);
                }
                let ok = b"{\"text\":\"Success\",\"code\":0}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    ok.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(ok);
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        }
    });

    let hec_out = Command::new(ee_bin())
        .args([
            "siem-ship",
            "--pg-url",
            pg_url,
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &to_hex(dep.workspace.as_bytes()),
            "--sink-id",
            "splunk-hec-tls13",
            "--sink-addr",
            &tls_addr.to_string(),
            "--sink-path",
            "/services/collector/event",
            "--format",
            "hec",
            "--sink-token",
            "hec_tok_99887766",
            "--sink-tls-ca",
            ca_path.to_str().unwrap(),
            "--sink-tls-server-name",
            "localhost",
        ])
        .output()
        .unwrap();
    assert!(
        hec_out.status.success(),
        "TLS 1.3 HEC siem-ship failed: {}",
        String::from_utf8_lossy(&hec_out.stderr)
    );
    assert_eq!(hec_events.load(Ordering::SeqCst) as u64, expected_records);

    // Pre-network tamper negative control: corrupt `ee_siem_cursors.last_record_hash` for a new
    // sink `"tampered-sink"` at `log_index = 1` and prove `SiemCursorShipper` halts fail-closed
    // BEFORE opening any network socket (`0` sink hits)!
    let tamper_hits = Arc::new(AtomicUsize::new(0));
    let (tamper_addr, _tamper_srv) = spawn_mock_siem_ndjson_sink(
        "tok_tamper_12345",
        Arc::new(Mutex::new(String::new())),
        Arc::clone(&tamper_hits),
        None,
    );
    let mut pg_cli = postgres::Client::connect(pg_url, postgres::NoTls).unwrap();
    pg_cli
        .execute(
            "INSERT INTO ee_siem_cursors (deployment_bytes, sink_id, last_acked_log_index, last_record_hash, updated_at) \
             VALUES ($1, 'tampered-sink', 1, $2, 100)",
            &[&dep.to_bytes().as_slice(), &[0xfe_u8; 64].as_slice()],
        )
        .unwrap();
    let shipper = SiemCursorShipper::initialize(pg_url).unwrap();
    let tamper_cfg = SiemSinkConfig::new(
        CanonicalName::parse("tampered-sink").unwrap(),
        SiemSinkTransport::loopback_http(tamper_addr).unwrap(),
        "/v1/siem/ndjson",
        SiemWireFormat::Ndjson,
        Some("tok_tamper_12345".into()),
        Duration::from_secs(3),
    )
    .unwrap();
    assert!(
        shipper
            .ship_until_caught_up(dep, &tamper_cfg, 10, now_unix())
            .is_err()
    );
    assert_eq!(tamper_hits.load(Ordering::SeqCst), 0);
    stop_tls.store(true, Ordering::SeqCst);
}

fn spawn_mock_siem_ndjson_sink(
    expected_tok: &str,
    collected: Arc<Mutex<String>>,
    call_counter: Arc<AtomicUsize>,
    fail_503_on_call: Option<usize>,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let exp_auth = format!("Bearer {expected_tok}");
    let handle = std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                break;
            };
            let call_no = call_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let Some((auth, body)) = read_http_auth_and_body(&mut stream) else {
                continue;
            };
            if auth != exp_auth {
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                continue;
            }
            if fail_503_on_call == Some(call_no) {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"retry\":true}\n",
                );
                continue;
            }
            collected
                .lock()
                .unwrap()
                .push_str(&String::from_utf8(body).unwrap());
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            );
            let _ = stream.flush();
        }
    });
    (addr, handle)
}

fn read_http_auth_and_body(stream: &mut impl Read) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut b).ok()? == 0 {
            return None;
        }
        head.push(b[0]);
    }
    let head_str = core::str::from_utf8(&head[..head.len() - 4]).ok()?;
    let mut auth = String::new();
    let mut len = 0usize;
    for line in head_str.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().ok()?;
            }
        }
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).ok()?;
    Some((auth, body))
}

fn read_simple_http_body(stream: &mut impl Read) -> Option<Vec<u8>> {
    read_http_auth_and_body(stream).map(|(_, b)| b)
}

#[test]
fn round1_audit_witness_trust_cutoffs_skew_monotonicity_and_siem_signature_guards() {
    let tmp = TempTestDir::new("r1-audit-witness-siem");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = now_unix();

    verify_witness_trust_downgrade_and_checkpoint_clock_guards(pg_url, now);
    verify_siem_non_checkpoint_signature_cutoff_and_tls_host_guards(tmp.path(), pg_url);
}

fn verify_witness_trust_downgrade_and_checkpoint_clock_guards(pg_url: &str, now: u64) {
    use capgate_protocol::{TrustBundle, TrustEntry, TrustRole};

    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp_2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("r1-witness-guards").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let mk_trust = |epoch: u64, entries: Vec<TrustEntry>| TrustBundle { epoch, entries };
    let entry_for = |kp: &KeyPair, revoked_at: u64| TrustEntry {
        role: TrustRole::ReceiptSigner,
        key: kp.public_key(),
        valid_from: now - 600,
        valid_until: now + 14_400,
        revoked_at,
    };

    let svc = MerkleWitnessService::initialize(
        pg_url,
        CanonicalName::parse("r1-witness").unwrap(),
        "r1_witness_tok_12345678",
    )
    .unwrap();

    // Register epoch 2 with `gw_kp` having `revoked_at = now + 50`:
    let trust_ep2 = mk_trust(2, vec![entry_for(&gw_kp, now + 50)]);
    svc.register_deployment(&dep, &trust_ep2, 300, now).unwrap();

    // 1. Epoch regression (`epoch = 1 < 2`) MUST fail closed!
    let trust_ep1 = mk_trust(1, vec![entry_for(&gw_kp, now + 50)]);
    assert!(
        svc.register_deployment(&dep, &trust_ep1, 300, now + 1)
            .is_err()
    );

    // 2. Direct `revoked_at` weakening (`0` or `now + 100 > now + 50`) MUST fail closed!
    let trust_cleared = mk_trust(3, vec![entry_for(&gw_kp, 0)]);
    assert!(
        svc.register_deployment(&dep, &trust_cleared, 300, now + 1)
            .is_err()
    );
    let trust_later = mk_trust(3, vec![entry_for(&gw_kp, now + 100)]);
    assert!(
        svc.register_deployment(&dep, &trust_later, 300, now + 1)
            .is_err()
    );

    // 3. Multi-epoch omit-then-resurrect (`epoch 3` omits `gw_kp`, `epoch 4` re-adds `gw_kp` with `revoked_at = 0`) MUST ALSO fail closed!
    let trust_ep3_rotated = mk_trust(3, vec![entry_for(&gw_kp_2, 0)]);
    svc.register_deployment(&dep, &trust_ep3_rotated, 300, now + 2)
        .unwrap();
    let trust_ep4_resurrect = mk_trust(4, vec![entry_for(&gw_kp_2, 0), entry_for(&gw_kp, 0)]);
    assert!(
        svc.register_deployment(&dep, &trust_ep4_resurrect, 300, now + 3)
            .is_err()
    );

    // 4. Checkpoint `recorded_at` skew & monotonicity guards:
    let mk_cp = |idx: u64, prev: [u8; 64], ts: u64| -> Vec<u8> {
        let cp = CheckpointRecordBody {
            common: RecordCommon {
                deployment: dep.clone(),
                log_index: idx,
                recorded_at: ts,
                policy_digest: [0x55; 64],
                signer_kid: gw_kp_2.kid(),
                previous_record_hash: prev,
            },
            record_count: idx - 1,
            head_record_hash: prev,
        };
        sign_log_record(&gw_kp_2, RecordDomain::Checkpoint, &cp.to_bytes())
            .unwrap()
            .0
    };

    // Postdated checkpoint (`now + 3600 > now + 60`) MUST fail closed!
    let cp_future = mk_cp(2, [0x11; 64], now + 3_600);
    assert!(svc.submit_checkpoint(&cp_future, now).is_err());

    // Valid head at `log_index = 2, recorded_at = now + 10`:
    let cp_valid = mk_cp(2, [0x22; 64], now + 10);
    svc.submit_checkpoint(&cp_valid, now + 10).unwrap();

    // Advancing checkpoint (`log_index = 4 > 2`) with regressing `recorded_at = now + 5 < now + 10` MUST fail closed!
    let cp_regress_ts = mk_cp(4, [0x33; 64], now + 5);
    assert!(svc.submit_checkpoint(&cp_regress_ts, now + 10).is_err());
}

fn verify_siem_non_checkpoint_signature_cutoff_and_tls_host_guards(
    dir: &std::path::Path,
    pg_url: &str,
) {
    use capgate_crypto::digest_slot;
    use capgate_protocol::DomainId;

    // 1. Empty CA PEM (`roots.is_empty()`) MUST fail closed, and `VerifiedTls` formats `Host` from `server_name`!
    assert!(
        SiemSinkTransport::verified_tls("127.0.0.1:8443".parse().unwrap(), "siem.internal", b"")
            .is_err()
    );
    let cert = rcgen::generate_simple_self_signed(vec!["siem.internal".to_owned()]).unwrap();
    let tls_t = SiemSinkTransport::verified_tls(
        "127.0.0.1:8443".parse().unwrap(),
        "siem.internal",
        cert.cert.pem().as_bytes(),
    )
    .unwrap();
    assert_eq!(tls_t.host_header_value(), "siem.internal");
    let loop_t = SiemSinkTransport::loopback_http("127.0.0.1:8080".parse().unwrap()).unwrap();
    assert_eq!(loop_t.host_header_value(), "localhost");

    // 2. Provision a deployment and exercise an action WITHOUT writing a trailing Checkpoint,
    //    then corrupt 1 signature byte on `log_index = 1` (`Auth` row) AND recompute `record_hash`
    //    + cascade `previous_record_hash`? Even simpler: ship `batch_size = 1` on `log_index = 1`
    //    (`Auth` row alone, zero `Checkpoint` rows in batch!) with a forged signature byte and
    //    matching recomputed `record_hash`!
    let fx = provision_and_exercise_deployment(dir, pg_url, 77, "non-cp-sig-guard");
    let mut pg_cli = postgres::Client::connect(pg_url, postgres::NoTls).unwrap();
    let dep_bytes = fx.dep.to_bytes();
    let row1 = pg_cli
        .query_one(
            "SELECT record_bytes FROM log WHERE deployment_bytes = $1 AND log_index = 1",
            &[&dep_bytes.as_slice()],
        )
        .unwrap();
    let mut forged_bytes: Vec<u8> = row1.get(0);
    let last_idx = forged_bytes.len() - 1;
    forged_bytes[last_idx] ^= 0xff;
    let forged_hash =
        digest_slot(fx.gw_pub.suite, DomainId::RecordDigest, &forged_bytes).into_bytes();
    pg_cli
        .execute(
            "UPDATE log SET record_bytes = $1, record_hash = $2 WHERE deployment_bytes = $3 AND log_index = 1",
            &[
                &forged_bytes.as_slice(),
                &forged_hash.as_slice(),
                &dep_bytes.as_slice(),
            ],
        )
        .unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let (sink_addr, _srv) = spawn_mock_siem_ndjson_sink(
        "sig_guard_tok_1234",
        Arc::new(Mutex::new(String::new())),
        Arc::clone(&hits),
        None,
    );
    let shipper = SiemCursorShipper::initialize(pg_url).unwrap();
    let sink_cfg = SiemSinkConfig::new(
        CanonicalName::parse("forged-auth-sig-sink").unwrap(),
        SiemSinkTransport::loopback_http(sink_addr).unwrap(),
        "/v1/siem/ndjson",
        SiemWireFormat::Ndjson,
        Some("sig_guard_tok_1234".into()),
        Duration::from_secs(3),
    )
    .unwrap();
    // `batch_size = 1` loads ONLY `log_index = 1` (`Auth`, non-checkpoint) -> MUST halt pre-network (`0` hits)!
    assert!(
        shipper
            .ship_until_caught_up(&fx.dep, &sink_cfg, 1, now_unix())
            .is_err()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3. Also test `historical_trust` cutoff enforcement on a valid signed non-checkpoint `Auth` row (`batch_size = 1`)!
    let fx_cut = provision_and_exercise_deployment(dir, pg_url, 78, "cutoff-guard");
    let dep_cut_bytes = fx_cut.dep.to_bytes();
    let early_cutoff = 1u64.to_le_bytes();
    pg_cli
        .execute(
            "UPDATE historical_trust SET cutoff = $1 WHERE deployment_bytes = $2 AND kid = $3",
            &[
                &early_cutoff.as_slice(),
                &dep_cut_bytes.as_slice(),
                &capgate_crypto::key_id(&fx_cut.gw_pub).as_slice(),
            ],
        )
        .unwrap();
    assert!(
        shipper
            .ship_until_caught_up(&fx_cut.dep, &sink_cfg, 1, now_unix())
            .is_err()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}
