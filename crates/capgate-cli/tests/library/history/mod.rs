//! Spec 0027 acceptance and negative-control suite:
//! 1. Redacted audit bundles (`capgate audit redact`, `verify-receipt --redacted`, `audit explain`)
//!    with secret-byte absence scans and tamper negative controls.
//! 2. Live `Policy.schema = 1 -> Policy.schema = 2` epoch rotation, v1 sequence & tombstone
//!    carryover, schema downgrade rejection, and mixed-history offline replay.
//! 3. Signed `O(tail)` SQLite `checkpoint_snapshots` reopen vs `open_full_genesis` parity,
//!    CLI `--verify-from-genesis`, and 1-byte snapshot/tail/durable-state corruption rejection.

use capgate_crypto::redaction::{OmissionEntry, OmissionEntryFields, OmissionKind};
use capgate_crypto::{KeyPair, ValidatedEpoch, compute_effect_digest, key_id};
use capgate_protocol::{
    AdapterCallV2, BackendId, CallOperation, CanonicalName, DecisionKind, DelegationChain,
    Deployment, EnforcementMode, ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ProfileId,
    QuotaLimit, ReasonCode, ResourceScope, SCHEMA_VERSION, SCHEMA_VERSION_V2, SuiteId,
    TombstoneDependency, TypedToolCall, to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AdapterReconcileOutcome, AnchoredClock, EpochError, EvaluatorBackend,
    Gateway, GatewayConfig, ResourceAdapter, RuntimeError, StateStore, WorkspaceExecutor,
};
use capgate_sdk::{
    CustodyEpochInput, GrantParams, GrantV2Params, Provisioning, attenuate_grant_v2,
    attenuate_grant_v3, init_custody_dir, load_secret_key, mint_root_grant, mint_root_grant_v2,
    save_secret_key, sign_revoke_submission, sign_typed_action,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NS_CUSTOM: u16 = 7;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("cg-s27-{label}-{}-{nanos}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn capgate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

fn run_cli(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(capgate_bin()).args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn sqlite_exec(db: &Path, sql: &str) {
    let script = r#"
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.executescript(sys.argv[2])
conn.commit()
conn.close()
"#;
    let out = Command::new("python3")
        .args(["-c", script, db.to_str().unwrap(), sql])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sqlite_exec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct MockMeteredAdapter {
    fail_unknown_once: Mutex<bool>,
    reconciled: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
}

impl MockMeteredAdapter {
    fn new(fail_unknown_once: bool) -> Self {
        Self {
            fail_unknown_once: Mutex::new(fail_unknown_once),
            reconciled: Mutex::new(BTreeMap::new()),
        }
    }
}

impl ResourceAdapter for MockMeteredAdapter {
    fn namespace_id(&self) -> u16 {
        NS_CUSTOM
    }

    fn executor_id(&self) -> &str {
        "mock-metered-ns7"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let body_len = call
            .adapter_v2()
            .map(|a| a.adapter_body().len() as u64)
            .unwrap_or(0);
        Ok([1, body_len.max(10)])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let mut flag = self.fail_unknown_once.lock().unwrap();
        let body = call
            .adapter_v2()
            .map(|a| a.adapter_body().to_vec())
            .unwrap_or_default();
        self.reconciled
            .lock()
            .unwrap()
            .insert(*idempotency_key, body.clone());
        if *flag {
            *flag = false;
            return AdapterExecOutcome::Uncertain(RuntimeError::Backend(
                "simulated transport timeout".into(),
            ));
        }
        let eff = compute_effect_digest(profile, &body).into_bytes();
        AdapterExecOutcome::Succeeded {
            output: b"ok-ns7".to_vec(),
            effect_digest: Some(eff),
        }
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        _call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        if let Some(body) = self.reconciled.lock().unwrap().get(idempotency_key) {
            let eff = compute_effect_digest(profile, body).into_bytes();
            Ok(AdapterReconcileOutcome::Succeeded {
                output: Some(b"reconciled-ns7".to_vec()),
                effect_digest: Some(eff),
            })
        } else {
            Ok(AdapterReconcileOutcome::ConfirmedNoEffect)
        }
    }
}

fn make_deployment(aud: &str, ws_byte: u8) -> Deployment {
    Deployment {
        audience: CanonicalName::parse(aud).unwrap(),
        workspace: ObjectId::from_bytes([ws_byte; 16]).unwrap(),
    }
}

fn make_epoch(
    deployment: &Deployment,
    root: &KeyPair,
    gw: &KeyPair,
    epoch: u64,
    schema: u16,
    now: u64,
) -> ValidatedEpoch {
    Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch,
        ttl_limit: 3600,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 300,
        valid_until: now + 7200,
    }
    .build_with_schema(schema)
    .unwrap()
}

fn dir_contains_secret(dir: &Path, secret: &[u8]) -> bool {
    let secret_hex = to_hex(secret).into_bytes();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if dir_contains_secret(&path, secret) {
                return true;
            }
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        if bytes.windows(secret.len()).any(|w| w == secret)
            || bytes.windows(secret_hex.len()).any(|w| w == secret_hex)
        {
            return true;
        }
    }
    false
}

#[test]
fn gate1_redacted_bundle_verification_and_tamper_negative_controls() {
    let tmp = TempDir::new("gate1");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/public.txt"), b"public-readme").unwrap();

    let deployment = make_deployment("redact-demo", 0x27);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_fs = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let store =
        StateStore::provision_with_window(&db_path, &epoch, &ws, now - 300, now + 7200).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(MockMeteredAdapter::new(false)))
        .unwrap();

    // 1. Disclosed read_file + sensitive write_file (namespace 1) + sensitive AdapterCallV2 (namespace 7).
    let fs_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_fs.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 10, 100).unwrap()],
            mask: 7,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let fs_chain = DelegationChain::decode_exact(&fs_chain_bytes).unwrap();

    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/ledger").unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 500, 5000).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();

    let secret_write = b"SYNTHETIC_SECRET_WRITE_PAYLOAD_987654321";
    let secret_api = b"SYNTHETIC_SECRET_API_BODY_TOKEN_XYZ_777";

    // seq 1: public read_file
    let read_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
        None,
    )
    .unwrap();
    let read_sub =
        sign_typed_action(&fs_chain, &leaf_fs, epoch.policy(), 1, now, read_call).unwrap();
    let read_res = gw.submit_action(&read_sub).unwrap();
    assert_eq!(read_res.decision.decision, DecisionKind::Allow);

    // seq 2: sensitive write_file
    let write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/secret.txt").unwrap(),
        Some(String::from_utf8(secret_write.to_vec()).unwrap()),
    )
    .unwrap();
    let write_sub =
        sign_typed_action(&fs_chain, &leaf_fs, epoch.policy(), 2, now, write_call).unwrap();
    let write_res = gw.submit_action(&write_sub).unwrap();
    assert_eq!(write_res.decision.decision, DecisionKind::Allow);

    // seq 1 on api_chain: sensitive AdapterCallV2
    let api_args_digest = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        secret_api,
    )
    .into_bytes();
    let api_call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(
            NS_CUSTOM,
            0,
            ResourceScope::parse_resource(MatchMode::Exact, "svc/ledger/charge").unwrap(),
            None,
            api_args_digest,
            secret_api.to_vec(),
        )
        .unwrap(),
    )
    .unwrap();
    let api_sub =
        sign_typed_action(&api_chain, &leaf_api, epoch.policy(), 1, now, api_call).unwrap();
    let api_res = gw.submit_action(&api_sub).unwrap();
    assert_eq!(api_res.decision.decision, DecisionKind::Allow);

    // seq 3 on fs_chain: another public read AFTER the withheld write to prove stream continuity!
    let read2_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
        None,
    )
    .unwrap();
    let read2_sub =
        sign_typed_action(&fs_chain, &leaf_fs, epoch.policy(), 3, now, read2_call).unwrap();
    let read2_res = gw.submit_action(&read2_sub).unwrap();
    assert_eq!(read2_res.decision.decision, DecisionKind::Allow);

    // Revoke api_chain (must NEVER be withheld!).
    let rev_sub = sign_revoke_submission(&api_chain_bytes, 0, &root, epoch.policy(), now).unwrap();
    let rev_res = gw.submit_revoke(&rev_sub).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);

    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();

    // Export source incident bundle + independent custody directory.
    let src_dir = tmp.path().join("src_incident");
    fs::create_dir_all(&src_dir).unwrap();
    gw.export_bundle(&src_dir.join("audit.jsonl"), &src_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let anchor_file = tmp.path().join("anchor.txt");
    fs::write(&anchor_file, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    let custody_dir = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 7200,
        }],
        Some(&anchor_file),
        &custody_dir,
    )
    .unwrap();

    // Confirm raw source bundle DOES contain the secrets (sanity check for our test scanner!).
    assert!(dir_contains_secret(&src_dir, secret_write));
    assert!(dir_contains_secret(&src_dir, secret_api));

    // 2. Run `capgate audit redact --withhold-all-payloads --json`.
    let dst_dir = tmp.path().join("redacted_out");
    let (ok, stdout, stderr) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        src_dir.to_str().unwrap(),
        "--trust",
        custody_dir.to_str().unwrap(),
        "--out",
        dst_dir.to_str().unwrap(),
        "--withhold-all-payloads",
        "--json",
    ]);
    assert!(ok, "audit redact failed: stdout={stdout} stderr={stderr}");
    let redact_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(redact_json["derived_redacted_report"], true);
    assert_eq!(redact_json["disclosed_actions_replayed"], 2);
    assert_eq!(redact_json["withheld_actions_commitment_checked"], 2);

    // 3. Assert ZERO secret bytes (raw OR lowercase hex) exist anywhere in <DST_DIR>!
    assert!(
        !dir_contains_secret(&dst_dir, secret_write),
        "write secret leaked into redacted bundle"
    );
    assert!(
        !dir_contains_secret(&dst_dir, secret_api),
        "adapter secret leaked into redacted bundle"
    );
    assert!(
        !dir_contains_secret(&dst_dir, b"src/secret.txt"),
        "withheld write path leaked into redacted bundle"
    );
    assert!(
        !dir_contains_secret(&dst_dir, b"svc/ledger/charge"),
        "withheld adapter path leaked into redacted bundle"
    );

    // 4. Verify <DST_DIR> with `capgate verify-receipt --redacted --require-final-anchor` (JSON + text).
    let ws_hex = to_hex(deployment.workspace.as_bytes());
    let (ok, v_json_out, v_err) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody_dir.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--redacted",
        "--json",
    ]);
    assert!(ok, "verify-receipt --redacted failed: {v_err}");
    let vj: Value = serde_json::from_str(&v_json_out).unwrap();
    assert_eq!(vj["verified"], true);
    assert_eq!(vj["derived_redacted_report"], true);
    assert_eq!(vj["disclosed_actions_replayed"], 2);
    assert_eq!(vj["withheld_actions_commitment_checked"], 2);
    assert_eq!(vj["anchored"], true);
    assert_eq!(vj["unanchored_suffix"], 0);
    assert_eq!(vj["revoked"], 1);
    assert_eq!(vj["withheld_verifications"].as_array().unwrap().len(), 2);

    let (ok, v_text_out, v_text_err) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody_dir.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--redacted",
    ]);
    assert!(ok, "verify-receipt --redacted text failed: {v_text_err}");
    assert!(v_text_out.contains("DERIVED REDACTED REPORT"));

    // 5. Verify `capgate audit explain <DST_DIR> --trust <CUSTODY> --require-final-anchor`.
    let (ok, exp_json, exp_err) = run_cli(&[
        "audit",
        "explain",
        dst_dir.to_str().unwrap(),
        "--trust",
        custody_dir.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(ok, "audit explain redacted failed: {exp_err}");
    let ej: Value = serde_json::from_str(&exp_json).unwrap();
    assert_eq!(ej["derived_redacted_report"], true);
    assert_eq!(ej["disclosed_actions_replayed"], 2);
    assert_eq!(ej["withheld_actions_commitment_checked"], 2);

    let (ok, exp_text, _) = run_cli(&[
        "audit",
        "explain",
        dst_dir.to_str().unwrap(),
        "--trust",
        custody_dir.to_str().unwrap(),
        "--require-final-anchor",
    ]);
    assert!(ok);
    assert!(exp_text.contains("DERIVED REDACTED REPORT"));

    // 6. Negative Control (a): Full unredacted `verify-receipt` (without `--redacted`) MUST fail closed!
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody_dir.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
    ]);
    assert!(
        !ok,
        "unredacted verify-receipt MUST reject a redacted bundle"
    );

    // 7. Negative Control (b): Delete one OmissionEntry OR mutate action_digest -> MUST fail closed!
    let orig_manifest = fs::read_to_string(dst_dir.join("omission-manifest.json")).unwrap();
    let mut parsed_m: Value = serde_json::from_str(&orig_manifest).unwrap();
    parsed_m["omissions"].as_array_mut().unwrap().pop();
    let deleted_manifest_path = tmp.path().join("deleted-manifest.json");
    fs::write(&deleted_manifest_path, parsed_m.to_string()).unwrap();
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--omission-manifest",
        deleted_manifest_path.to_str().unwrap(),
    ]);
    assert!(!ok, "deleted OmissionEntry MUST fail closed");

    let mut mutated_m: Value = serde_json::from_str(&orig_manifest).unwrap();
    mutated_m["omissions"][0]["action_digest"] = Value::String("00".repeat(64));
    let mutated_manifest_path = tmp.path().join("mutated-manifest.json");
    fs::write(&mutated_manifest_path, mutated_m.to_string()).unwrap();
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--omission-manifest",
        mutated_manifest_path.to_str().unwrap(),
    ]);
    assert!(!ok, "mutated OmissionEntry action_digest MUST fail closed");

    // 8. Negative Control (c): Omit one Record row in records.jsonl -> MUST fail closed!
    let orig_lines: Vec<String> = fs::read_to_string(dst_dir.join("records.jsonl"))
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    let mut dropped = orig_lines.clone();
    dropped.remove(0);
    let dropped_jsonl = tmp.path().join("dropped-records.jsonl");
    fs::write(&dropped_jsonl, format!("{}\n", dropped.join("\n"))).unwrap();
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dropped_jsonl.to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--omission-manifest",
        dst_dir.join("omission-manifest.json").to_str().unwrap(),
    ]);
    assert!(
        !ok,
        "omitting a Record row in records.jsonl MUST fail closed"
    );

    // 9. Negative Control (d): Withholding a Revoke decision in OmissionEntry is forbidden.
    let bad_rev_entry = OmissionEntry::new(OmissionEntryFields {
        log_index: 1,
        record_hash: [0x11; 64],
        receipt_id: ObjectId::from_bytes([0x22; 16]).unwrap(),
        kind: OmissionKind::ActionSubmission,
        action_digest: [0x33; 64],
        chain_digest: [0x44; 64],
        omitted_byte_len: 10,
        reason: "attempt_hide_revoke".into(),
        decision: DecisionKind::RevokedAck,
        reason_code: ReasonCode::Ok,
        backend: BackendId::ReferenceRust,
        host_flags: 0,
        stream_key_bytes: None,
        stream_seq_after: None,
        reserved_quotas: vec![],
    });
    assert!(
        bad_rev_entry.is_err(),
        "OmissionEntry MUST forbid DecisionKind::RevokedAck"
    );
}

#[test]
fn gate2_live_schema_v1_to_v2_epoch_rotation_and_tombstone_carryover() {
    let tmp = TempDir::new("gate2");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src/auth")).unwrap();
    fs::write(ws.join("src/public.txt"), b"hello-v1").unwrap();
    fs::write(ws.join("src/auth/secret.key"), b"excluded-secret").unwrap();

    let deployment = make_deployment("rotate-v1-v2", 0x28);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let lead = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_revoked = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_active = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_v2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_dep = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let t0 = unix_now();
    let ep1_from = t0 - 300;
    let ep1_until = t0 + 7200;
    let epoch1 = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION, t0);

    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    let db_path = tmp.path().join("state.db");
    let store =
        StateStore::provision_with_window(&db_path, &epoch1, &ws, ep1_from, ep1_until).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        load_secret_key(&gw_key_path).unwrap(),
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();

    // Mint two v1 grants in Epoch 1: one to revoke before rotation, one to carry across rotation.
    let v1_rev_bytes = mint_root_grant(
        &root,
        &leaf_revoked.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 7,
            can_delegate: false,
            not_before: t0 - 60,
            exp: t0 + 1800,
        },
    )
    .unwrap();
    let v1_rev_chain = DelegationChain::decode_exact(&v1_rev_bytes).unwrap();
    let v1_active_bytes = mint_root_grant(
        &root,
        &leaf_active.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 7,
            can_delegate: false,
            not_before: t0 - 60,
            exp: t0 + 1800,
        },
    )
    .unwrap();
    let v1_active_chain = DelegationChain::decode_exact(&v1_active_bytes).unwrap();

    // Epoch 1 negative control: Hop.version = 2 MUST fail closed under schema = 1!
    let v2_hop_bytes = mint_root_grant_v2(
        &root,
        &leaf_v2.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap()],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 7,
            can_delegate: true,
            not_before: t0 - 60,
            exp: t0 + 1800,
        },
    )
    .unwrap();
    let v2_hop_chain = DelegationChain::decode_exact(&v2_hop_bytes).unwrap();
    let bad_v2_in_ep1 = sign_typed_action(
        &v2_hop_chain,
        &leaf_v2,
        epoch1.policy(),
        1,
        t0,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        gw.submit_action(&bad_v2_in_ep1).is_err(),
        "Hop.version >= 2 MUST be rejected under Epoch 1 (schema = 1)"
    );

    // Execute v1 write on active chain + read then revoke on revoked chain during Epoch 1.
    let r1 = sign_typed_action(
        &v1_active_chain,
        &leaf_active,
        epoch1.policy(),
        1,
        t0,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/v1_note.txt").unwrap(),
            Some("V1_SECRET_NOTE_ALPHA".to_owned()),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&r1).unwrap().decision.decision,
        DecisionKind::Allow
    );

    let r_rev_ok = sign_typed_action(
        &v1_rev_chain,
        &leaf_revoked,
        epoch1.policy(),
        1,
        t0,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&r_rev_ok).unwrap().decision.decision,
        DecisionKind::Allow
    );

    let rev_ep1 = sign_revoke_submission(&v1_rev_bytes, 0, &root, epoch1.policy(), t0).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_ep1).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    gw.shutdown().unwrap();

    // Advance cleanly past the Epoch 1 recorded second before rotating to Epoch 2 (schema = 2).
    let last_hwm = {
        let s = StateStore::open_existing(&db_path, &deployment).unwrap();
        s.clock_high_water().unwrap()
    };
    let mut t_rot = unix_now();
    while t_rot <= last_hwm {
        std::thread::sleep(Duration::from_millis(120));
        t_rot = unix_now();
    }
    let epoch2 = make_epoch(&deployment, &root, &gw_key, 2, SCHEMA_VERSION_V2, t_rot);
    let ep2_from = t_rot;
    let ep2_until = t_rot + 7200;
    {
        let mut s = StateStore::open_existing(&db_path, &deployment).unwrap();
        s.activate_epoch(
            &epoch2,
            epoch2.policy_digest().as_bytes(),
            ep2_from,
            ep2_until,
        )
        .unwrap();
        // Negative control: schema downgrade 2 -> 1 MUST fail closed with EpochError::SchemaDowngrade!
        let bad_downgrade = make_epoch(&deployment, &root, &gw_key, 3, SCHEMA_VERSION, t_rot);
        let err = s
            .activate_epoch(
                &bad_downgrade,
                bad_downgrade.policy_digest().as_bytes(),
                t_rot + 1,
                t_rot + 7200,
            )
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::Epoch(EpochError::SchemaDowngrade)),
            "expected SchemaDowngrade, got {err:?}"
        );
    }

    // Reopen Gateway in Epoch 2 (schema = 2) with a custom namespace-7 adapter (fail-unknown-once -> Reconcile!).
    let store2 = StateStore::open_existing(&db_path, &deployment).unwrap();
    let exec2 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw2 = Gateway::new(
        store2,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec2,
        AnchoredClock::from_system_checked(last_hwm).unwrap(),
    )
    .unwrap();
    gw2.register_adapter(Arc::new(MockMeteredAdapter::new(true)))
        .unwrap();

    // (a) Epoch-1-revoked v1 branch MUST STILL DENY (Revoked) in Epoch 2!
    let rev_branch_in_ep2 = sign_typed_action(
        &v1_rev_chain,
        &leaf_revoked,
        epoch2.policy(),
        2,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let res_rev = gw2.submit_action(&rev_branch_in_ep2).unwrap();
    assert_eq!(res_rev.decision.decision, DecisionKind::Deny);
    assert_eq!(res_rev.decision.reason, ReasonCode::Revoked);

    // (b) Epoch-1 active v1 branch continues seamlessly at seq = 2 in Epoch 2!
    let active_v1_in_ep2 = sign_typed_action(
        &v1_active_chain,
        &leaf_active,
        epoch2.policy(),
        2,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw2.submit_action(&active_v1_in_ep2)
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );

    // (c) Hop.version = 2 carve-out denies src/auth/secret.key and Hop.version = 3 dependency works!
    let v2_att_bytes = attenuate_grant_v2(
        &leaf_v2,
        &v2_hop_bytes,
        &lead.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap()],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 7,
            can_delegate: true,
            not_before: t_rot - 30,
            exp: t_rot + 1200,
        },
    )
    .unwrap();
    let v3_dep_bytes = attenuate_grant_v3(
        &lead,
        &v2_att_bytes,
        &leaf_dep.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap()],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 7,
            can_delegate: false,
            not_before: t_rot - 20,
            exp: t_rot + 900,
        },
        vec![TombstoneDependency::from_chain_hop(&v1_active_chain, 0).unwrap()],
    )
    .unwrap();
    let v3_dep_chain = DelegationChain::decode_exact(&v3_dep_bytes).unwrap();
    let denied_carve = sign_typed_action(
        &v3_dep_chain,
        &leaf_dep,
        epoch2.policy(),
        1,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/auth/secret.key").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let res_carve = gw2.submit_action(&denied_carve).unwrap();
    assert_eq!(res_carve.decision.decision, DecisionKind::Deny);
    assert_eq!(res_carve.decision.reason, ReasonCode::ResourceDenied);

    let ok_v3_start = gw2.store().current_log_index().unwrap() + 1;
    let ok_v3 = sign_typed_action(
        &v3_dep_chain,
        &leaf_dep,
        epoch2.policy(),
        1,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw2.submit_action(&ok_v3).unwrap().decision.decision,
        DecisionKind::Allow
    );
    let ok_v3_end = gw2.store().current_log_index().unwrap();

    let ok_v3_b_start = ok_v3_end + 1;
    let ok_v3_b = sign_typed_action(
        &v3_dep_chain,
        &leaf_dep,
        epoch2.policy(),
        2,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/v1_note.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw2.submit_action(&ok_v3_b).unwrap().decision.decision,
        DecisionKind::Allow
    );
    let ok_v3_b_end = gw2.store().current_log_index().unwrap();

    // (d) Namespace-7 ResourcePath AdapterCallV2 -> Unknown -> RecordDomain::Reconcile(Succeeded)!
    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/treasury").unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 500, 5000).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: t_rot - 30,
            exp: t_rot + 1200,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();
    let payload_v2 = b"V2_SENSITIVE_TREASURY_TRANSFER";
    let args_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        payload_v2,
    )
    .into_bytes();
    let api_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch2.policy(),
        1,
        t_rot,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/treasury/payout").unwrap(),
                None,
                args_dig,
                payload_v2.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let uncertain = gw2.submit_action(&api_sub).unwrap();
    assert_eq!(uncertain.outcome, Some(ExecOutcome::Unknown));
    let reconciled = gw2.reconcile_attempt(uncertain.auth_receipt_id).unwrap();
    assert!(matches!(
        reconciled,
        AdapterReconcileOutcome::Succeeded { .. }
    ));

    let (cp_idx, cp_hash) = gw2.append_checkpoint().unwrap();
    let inc_dir = tmp.path().join("mixed_incident");
    fs::create_dir_all(&inc_dir).unwrap();
    gw2.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw2.shutdown().unwrap();

    // Independent custody with BOTH Epoch 1 (shortened to [ep1_from, ep2_from)) and Epoch 2!
    let anchor_file = tmp.path().join("mixed.anchor");
    fs::write(&anchor_file, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    let custody = tmp.path().join("mixed_custody");
    init_custody_dir(
        &deployment,
        &[
            CustodyEpochInput {
                policy_bytes: epoch1.policy_bytes(),
                trust_bytes: epoch1.trust_bytes(),
                valid_from: ep1_from,
                valid_until: ep2_from,
            },
            CustodyEpochInput {
                policy_bytes: epoch2.policy_bytes(),
                trust_bytes: epoch2.trust_bytes(),
                valid_from: ep2_from,
                valid_until: ep2_until,
            },
        ],
        Some(&anchor_file),
        &custody,
    )
    .unwrap();

    let ws_hex = to_hex(deployment.workspace.as_bytes());
    // Full genesis verify-receipt on unified schema 1 + schema 2 log!
    let (ok, out, err) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        inc_dir.join("audit.jsonl").to_str().unwrap(),
        "--sidecar",
        inc_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(ok, "mixed schema 1->2 verify-receipt failed: {out} {err}");
    let vj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(vj["verified"], true);
    assert_eq!(vj["reconciled"], 1);
    assert_eq!(vj["revoked"], 1);
    assert_eq!(vj["denied"], 2);

    // audit explain on unified mixed log!
    let (ok, exp_out, exp_err) = run_cli(&[
        "audit",
        "explain",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "mixed schema 1->2 audit explain failed: {exp_out} {exp_err}"
    );

    // audit redact + verify-receipt --redacted on unified mixed log!
    let red_dir = tmp.path().join("mixed_redacted");
    let (ok, _, err) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--out",
        red_dir.to_str().unwrap(),
        "--withhold-all-payloads",
    ]);
    assert!(ok, "mixed audit redact failed: {err}");
    assert!(!dir_contains_secret(&red_dir, b"V1_SECRET_NOTE_ALPHA"));
    assert!(!dir_contains_secret(&red_dir, payload_v2));
    let (ok, _, err) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        red_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        red_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--redacted",
    ]);
    assert!(ok, "mixed verify-receipt --redacted failed: {err}");

    // policy suggest + policy simulate on unified mixed schema 1 + schema 2 log!
    let journal_sha = to_hex(&capgate_crypto::raw_sha512(
        &fs::read(inc_dir.join("audit.jsonl")).unwrap(),
    ));
    let leaf_dep_hex = to_hex(&leaf_dep.kid());
    fs::write(
        custody.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             mixed-worker s1 ep2-train {leaf_dep_hex} {ok_v3_start} {ok_v3_end} {ep1_from} {ep2_until} passed training\n\
             mixed-worker s2 ep2-eval {leaf_dep_hex} {ok_v3_b_start} {ok_v3_b_end} {ep1_from} {ep2_until} passed held-out\n"
        ),
    )
    .unwrap();
    let prop_path = tmp.path().join("mixed_proposal.toml");
    let (ok, ps_out, ps_err) = run_cli(&[
        "policy",
        "suggest",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--subject",
        "mixed-worker",
        "--out",
        prop_path.to_str().unwrap(),
        "--show-paths",
    ]);
    assert!(ok, "mixed policy suggest failed: {ps_out} {ps_err}");
    let (ok, sim_out, sim_err) = run_cli(&[
        "policy",
        "simulate",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--candidate",
        prop_path.to_str().unwrap(),
        "--show-paths",
    ]);
    assert!(ok, "mixed policy simulate failed: {sim_out} {sim_err}");
}

#[test]
fn gate3_checkpoint_snapshot_reopen_parity_and_corruption_rejection() {
    let tmp = TempDir::new("gate3");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/item.txt"), b"snapshot-parity-bytes").unwrap();

    let deployment = make_deployment("snap-parity", 0x29);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_rev = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();

    let store =
        StateStore::provision_with_window(&db_path, &epoch, &ws, now - 300, now + 7200).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        load_secret_key(&gw_key_path).unwrap(),
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(MockMeteredAdapter::new(true)))
        .unwrap();

    let chain_bytes = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 10, 5000).unwrap()],
            mask: 7,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3000,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let rev_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_rev.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 7,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3000,
        },
    )
    .unwrap();
    let rev_chain = DelegationChain::decode_exact(&rev_chain_bytes).unwrap();
    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/jobs").unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 500, 5000).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3000,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();

    // Seed pre-checkpoint history: 15 allows (45 records) + 1 Unknown attempt (3 records) + 1 revoke (1 record).
    let mut seq = 0u64;
    let mut first_sub_bytes = Vec::new();
    for _ in 0..15 {
        seq += 1;
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/item.txt").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        if seq == 1 {
            first_sub_bytes = sub.clone();
        }
        assert_eq!(
            gw.submit_action(&sub).unwrap().decision.decision,
            DecisionKind::Allow
        );
    }
    let api_body = b"job-payload-before-cp";
    let api_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        api_body,
    )
    .into_bytes();
    let api_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/jobs/1").unwrap(),
                None,
                api_dig,
                api_body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let unknown_res = gw.submit_action(&api_sub).unwrap();
    assert_eq!(unknown_res.outcome, Some(ExecOutcome::Unknown));

    let rev_sub = sign_revoke_submission(&rev_chain_bytes, 0, &root, epoch.policy(), now).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_sub).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );

    // Explicit checkpoint persists signed snapshot!
    let (cp_idx, _) = gw.append_checkpoint().unwrap();

    // Append an uncheckpointed tail (1 Reconcile + 16 Allow * 3 + 1 Deny = 50 tail records!).
    let rec = gw.reconcile_attempt(unknown_res.auth_receipt_id).unwrap();
    assert!(matches!(rec, AdapterReconcileOutcome::Succeeded { .. }));
    for _ in 0..16 {
        seq += 1;
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/item.txt").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            gw.submit_action(&sub).unwrap().decision.decision,
            DecisionKind::Allow
        );
    }
    let deny_sub = sign_typed_action(
        &rev_chain,
        &leaf_rev,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/item.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&deny_sub).unwrap().decision.decision,
        DecisionKind::Deny
    );
    drop(gw);

    // Copy DB into two identical copies to compare `open_existing` vs `open_full_genesis`.
    let db_snap = tmp.path().join("snap.db");
    let db_gen = tmp.path().join("gen.db");
    fs::copy(&db_path, &db_snap).unwrap();
    fs::copy(&db_path, &db_gen).unwrap();

    let s_snap = StateStore::open_existing(&db_snap, &deployment).unwrap();
    let s_gen = StateStore::open_full_genesis(&db_gen, &deployment).unwrap();
    assert_eq!(
        s_snap.last_open_replayed_records(),
        50,
        "snapshot-accelerated open MUST replay only the 50 tail records"
    );
    assert_eq!(
        s_gen.last_open_replayed_records(),
        cp_idx + 50,
        "open_full_genesis MUST replay all records from genesis"
    );
    assert_eq!(
        s_snap.current_log_index().unwrap(),
        s_gen.current_log_index().unwrap()
    );
    assert_eq!(
        s_snap.clock_high_water().unwrap(),
        s_gen.clock_high_water().unwrap()
    );
    let leaf_kid = key_id(&leaf.public_key());
    assert_eq!(
        s_snap.next_seq_for_stream(&chain_bytes, &leaf_kid).unwrap(),
        s_gen.next_seq_for_stream(&chain_bytes, &leaf_kid).unwrap()
    );
    let root_kid = key_id(&root.public_key());
    let tk_fs =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root_kid, chain.hops()[0].body());
    let tk_api =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root_kid, api_chain.hops()[0].body());
    assert_eq!(
        s_snap.quota_usage(&tk_fs).unwrap(),
        s_gen.quota_usage(&tk_fs).unwrap()
    );
    assert_eq!(
        s_snap.quota_usage(&tk_api).unwrap(),
        s_gen.quota_usage(&tk_api).unwrap()
    );
    assert_eq!(
        s_snap.quota_usage(&tk_api).unwrap().settled,
        [1, api_body.len() as u64]
    );
    assert_eq!(s_snap.quota_usage(&tk_api).unwrap().reserved, [0, 0]);
    drop(s_snap);
    drop(s_gen);

    // Verify pre-checkpoint idempotent action retry resolves identically on snapshot-reopened gateway!
    {
        let cfg = GatewayConfig {
            state: &db_snap,
            workspace: &ws,
            deployment: deployment.clone(),
            gateway_key: &gw_key_path,
            exports: None,
        };
        let mut gw_s = cfg.open(load_secret_key).unwrap();
        gw_s.finalize_checkpoint_or_halt().unwrap();
        let replay_res = gw_s.submit_action(&first_sub_bytes).unwrap();
        assert!(replay_res.replayed);
        assert_eq!(replay_res.outcome, Some(ExecOutcome::Succeeded));
    }

    // Verify CLI `--verify-from-genesis` on `capgate checkpoint` succeeds cleanly.
    let ws_hex = to_hex(deployment.workspace.as_bytes());
    let (ok, cp_out, cp_err) = run_cli(&[
        "checkpoint",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--state",
        db_gen.to_str().unwrap(),
        "--gateway-key",
        gw_key_path.to_str().unwrap(),
        "--workspace-dir",
        ws.to_str().unwrap(),
        "--verify-from-genesis",
    ]);
    assert!(
        ok,
        "checkpoint --verify-from-genesis failed: {cp_out} {cp_err}"
    );

    // Negative controls: 1-byte mutation of checkpoint_snapshots MUST fail StateStore::open_existing closed!
    let mutate_and_assert_rejected = |label: &str, sql: &str| {
        let bad_db = tmp.path().join(format!("bad-{label}.db"));
        fs::copy(&db_path, &bad_db).unwrap();
        sqlite_exec(&bad_db, sql);
        assert!(
            StateStore::open_existing(&bad_db, &deployment).is_err(),
            "mutation '{label}' MUST fail StateStore::open_existing closed"
        );
    };

    mutate_and_assert_rejected(
        "snapshot-bytes-flip",
        "UPDATE checkpoint_snapshots SET snapshot_bytes = CAST((CASE WHEN hex(substr(snapshot_bytes, 1, 1)) = 'FF' THEN X'00' ELSE X'ff' END) || substr(snapshot_bytes, 2) AS BLOB);",
    );
    mutate_and_assert_rejected(
        "signature-flip",
        "UPDATE checkpoint_snapshots SET signature = CAST((CASE WHEN hex(substr(signature, 1, 1)) = 'FF' THEN X'00' ELSE X'ff' END) || substr(signature, 2) AS BLOB);",
    );
    mutate_and_assert_rejected(
        "head-hash-flip",
        "UPDATE checkpoint_snapshots SET head_record_hash = zeroblob(64);",
    );
    mutate_and_assert_rejected(
        "duplicate-row",
        "INSERT INTO checkpoint_snapshots SELECT checkpoint_log_index + 1, head_record_hash, policy_digest, snapshot_bytes, snapshot_sha512, signer_kid, signature FROM checkpoint_snapshots;",
    );
    mutate_and_assert_rejected("delete-tombstone", "DELETE FROM tombstones;");
    mutate_and_assert_rejected("decrement-stream", "UPDATE streams SET seq = 0;");
    mutate_and_assert_rejected(
        "tail-record-flip",
        "UPDATE log SET record_bytes = CAST(substr(record_bytes, 1, length(record_bytes) - 1) || (CASE WHEN hex(substr(record_bytes, length(record_bytes), 1)) = 'FF' THEN X'00' ELSE X'ff' END) AS BLOB) WHERE log_index = (SELECT MAX(log_index) FROM log);",
    );
}

fn open_gw_with_custom_adapter(
    db_path: &Path,
    ws: &Path,
    deployment: &Deployment,
    gw_key_path: &Path,
    fail_unknown_once: bool,
) -> Gateway {
    let cfg = GatewayConfig {
        state: db_path,
        workspace: ws,
        deployment: deployment.clone(),
        gateway_key: gw_key_path,
        exports: None,
    };
    let mut gw = cfg.open(load_secret_key).unwrap();
    gw.register_adapter(Arc::new(MockMeteredAdapter::new(fail_unknown_once)))
        .unwrap();
    gw
}

#[test]
fn round2_pre_checkpoint_action_order_and_reconcile_rollback_tamper_rejected() {
    let tmp = TempDir::new("r2-tamper");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.txt"), b"hello-a").unwrap();

    let deployment = make_deployment("r2-tamper", 0x51);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_rev = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600).unwrap();

    let chain_bytes = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 7,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3000,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let rev_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_rev.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3000,
        },
    )
    .unwrap();
    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/jobs").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3000,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();

    let first_sub = sign_typed_action(
        &chain,
        &leaf,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let rev_sub = sign_revoke_submission(&rev_chain_bytes, 0, &root, epoch.policy(), now).unwrap();
    let api_body = b"job-payload-1";
    let api_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        api_body,
    )
    .into_bytes();
    let rec_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/jobs/1").unwrap(),
                None,
                api_dig,
                api_body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();

    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, true);
    assert_eq!(
        gw.submit_action(&first_sub).unwrap().decision.decision,
        DecisionKind::Allow
    );
    assert_eq!(
        gw.submit_revoke(&rev_sub).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    let rec_res = gw.submit_action(&rec_sub).unwrap();
    assert_eq!(rec_res.outcome, Some(ExecOutcome::Unknown));
    let reconciled = gw.reconcile_attempt(rec_res.auth_receipt_id).unwrap();
    assert!(matches!(
        reconciled,
        AdapterReconcileOutcome::Succeeded { .. }
    ));
    gw.shutdown().unwrap();

    // (a) Tampered pre-checkpoint action_ids.auth_record MUST fail closed on duplicate retry!
    let db_a = tmp.path().join("tamper-action.db");
    fs::copy(&db_path, &db_a).unwrap();
    sqlite_exec(
        &db_a,
        "UPDATE action_ids SET auth_record = CAST(substr(auth_record, 1, length(auth_record) - 1) || (CASE WHEN hex(substr(auth_record, length(auth_record), 1)) = 'FF' THEN X'00' ELSE X'ff' END) AS BLOB);",
    );
    let mut gw_a = open_gw_with_custom_adapter(&db_a, &ws, &deployment, &gw_key_path, false);
    assert!(
        gw_a.submit_action(&first_sub).is_err(),
        "tampered pre-checkpoint action_ids.auth_record MUST fail closed"
    );

    // (b) Tampered pre-checkpoint order_ids.auth_record MUST fail closed on duplicate revoke retry!
    let db_b = tmp.path().join("tamper-order.db");
    fs::copy(&db_path, &db_b).unwrap();
    sqlite_exec(
        &db_b,
        "UPDATE order_ids SET auth_record = CAST(substr(order_ids.auth_record, 1, length(order_ids.auth_record) - 1) || (CASE WHEN hex(substr(order_ids.auth_record, length(order_ids.auth_record), 1)) = 'FF' THEN X'00' ELSE X'ff' END) AS BLOB);",
    );
    let mut gw_b = open_gw_with_custom_adapter(&db_b, &ws, &deployment, &gw_key_path, false);
    assert!(
        gw_b.submit_revoke(&rev_sub).is_err(),
        "tampered pre-checkpoint order_ids.auth_record MUST fail closed"
    );

    // (c) Reconcile rollback (`UPDATE attempt_log_refs SET reconcile_log_index = NULL`) MUST fail closed!
    let db_c = tmp.path().join("tamper-reconcile.db");
    fs::copy(&db_path, &db_c).unwrap();
    sqlite_exec(
        &db_c,
        "UPDATE attempt_log_refs SET reconcile_log_index = NULL;",
    );
    let mut gw_c = open_gw_with_custom_adapter(&db_c, &ws, &deployment, &gw_key_path, false);
    assert!(
        gw_c.submit_action(&rec_sub).is_err(),
        "reconcile rollback via NULL reconcile_log_index MUST fail closed"
    );
}

#[test]
fn round2_snapshot_reopen_evaluates_active_attempt_at_recorded_at_within_skew() {
    let tmp = TempDir::new("r2-skew");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();

    let deployment = make_deployment("r2-skew", 0x52);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600).unwrap();

    // `not_before = now - 1`, `issued_at = not_before - 2 = now - 3` (within `policy.skew = 30`),
    // while `Auth.common.recorded_at >= now > hop.not_before`!
    let hop_not_before = now - 1;
    let chain_bytes = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/skew").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 1,
            can_delegate: false,
            not_before: hop_not_before,
            exp: now + 3000,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let body = b"skew-check";
    let dig = capgate_crypto::digest_slot(
        leaf.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        body,
    )
    .into_bytes();
    let sub = sign_typed_action(
        &chain,
        &leaf,
        epoch.policy(),
        1,
        hop_not_before - 2,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/skew/item").unwrap(),
                None,
                dig,
                body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();

    // Leave attempt unresolved (`Unknown`) across checkpoint so it is captured in `snapshot.active_attempts`!
    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, true);
    let res = gw.submit_action(&sub).unwrap();
    assert_eq!(res.outcome, Some(ExecOutcome::Unknown));
    gw.shutdown().unwrap();

    // Both snapshot reopen (`open_existing`) and `open_full_genesis` MUST succeed identically!
    let s_snap = StateStore::open_existing(&db_path, &deployment).unwrap();
    assert_eq!(s_snap.last_open_replayed_records(), 0);
    drop(s_snap);
    let s_gen = StateStore::open_full_genesis(&db_path, &deployment).unwrap();
    assert!(s_gen.last_open_replayed_records() >= 4);
}

#[test]
fn round2_policy_suggest_and_simulate_reject_redacted_bundles() {
    let tmp = TempDir::new("r2-pol-red");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.txt"), b"alpha").unwrap();
    fs::write(ws.join("src/b.txt"), b"beta").unwrap();

    let deployment = make_deployment("r2-pol-red", 0x53);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600).unwrap();

    let chain_bytes = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 7,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3000,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let inc_dir = tmp.path().join("incident");
    fs::create_dir_all(&inc_dir).unwrap();
    let anchor_path = tmp.path().join("anchor");
    let cfg = GatewayConfig {
        state: &db_path,
        workspace: &ws,
        deployment: deployment.clone(),
        gateway_key: &gw_key_path,
        exports: None,
    };
    let mut gw = cfg.open(load_secret_key).unwrap();
    for (seq, path) in [(1u64, "src/a.txt"), (2u64, "src/b.txt")] {
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            gw.submit_action(&sub).unwrap().decision.decision,
            DecisionKind::Allow
        );
    }
    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    fs::write(&anchor_path, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let custody = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 60,
            valid_until: now + 3600,
        }],
        Some(&anchor_path),
        &custody,
    )
    .unwrap();

    // First generate a valid candidate proposal from the unredacted bundle.
    let full_sha = to_hex(&capgate_crypto::raw_sha512(
        &fs::read(inc_dir.join("audit.jsonl")).unwrap(),
    ));
    let leaf_hex = to_hex(&leaf.kid());
    fs::write(
        custody.join("tasks.txt"),
        format!(
            "{full_sha}\n\
             worker s1 t1 {leaf_hex} 1 3 {} {} passed training\n\
             worker s2 t2 {leaf_hex} 4 6 {} {} passed held-out\n",
            now - 60,
            now + 3600,
            now - 60,
            now + 3600
        ),
    )
    .unwrap();
    let prop_path = tmp.path().join("proposal.toml");
    let (ok, out, err) = run_cli(&[
        "policy",
        "suggest",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--subject",
        "worker",
        "--out",
        prop_path.to_str().unwrap(),
    ]);
    assert!(ok, "unredacted policy suggest failed: {out} {err}");

    // Now redact the bundle and point `tasks.txt` at the redacted `records.jsonl`.
    let red_dir = tmp.path().join("redacted");
    let (ok, _, err) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--out",
        red_dir.to_str().unwrap(),
        "--keep-path",
        "src/a.txt",
        "--require-final-anchor",
    ]);
    assert!(ok, "audit redact failed: {err}");
    let red_sha = to_hex(&capgate_crypto::raw_sha512(
        &fs::read(red_dir.join("records.jsonl")).unwrap(),
    ));
    fs::write(
        custody.join("tasks.txt"),
        format!(
            "{red_sha}\n\
             worker s1 t1 {leaf_hex} 1 3 {} {} passed training\n\
             worker s2 t2 {leaf_hex} 4 6 {} {} passed held-out\n",
            now - 60,
            now + 3600,
            now - 60,
            now + 3600
        ),
    )
    .unwrap();

    let (ok_sug, _, _) = run_cli(&[
        "policy",
        "suggest",
        "--evidence",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--subject",
        "worker",
        "--out",
        tmp.path().join("bad_prop.toml").to_str().unwrap(),
    ]);
    assert!(
        !ok_sug,
        "policy suggest MUST fail closed on redacted bundle"
    );
    let (ok_sim, _, _) = run_cli(&[
        "policy",
        "simulate",
        "--evidence",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--candidate",
        prop_path.to_str().unwrap(),
    ]);
    assert!(
        !ok_sim,
        "policy simulate MUST fail closed on redacted bundle"
    );
}

#[test]
fn round2_redacted_effect_verification_exec_reconcile_and_strict_verdict_rejection() {
    let tmp = TempDir::new("r2-effects");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();

    let deployment = make_deployment("r2-effects", 0x54);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_fs = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600).unwrap();

    let fs_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root,
            &leaf_fs.public_key(),
            deployment.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
                excludes: vec![],
                quotas: vec![],
                mask: 7,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3000,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root,
            &leaf_api.public_key(),
            deployment.clone(),
            GrantV2Params {
                namespace_id: NS_CUSTOM,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/ledger")
                    .unwrap(),
                excludes: vec![],
                quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
                mask: 1,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3000,
            },
        )
        .unwrap(),
    )
    .unwrap();

    let inc_dir = tmp.path().join("incident");
    fs::create_dir_all(&inc_dir).unwrap();
    let anchor_path = tmp.path().join("anchor");
    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, true);

    // 1. Direct WriteFile -> Exec with effect_digest (withheld by --withhold-all-payloads).
    let write_body = "SECRET_WRITE_CONTENT_99";
    let w_sub = sign_typed_action(
        &fs_chain,
        &leaf_fs,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/w.txt").unwrap(),
            Some(write_body.to_owned()),
        )
        .unwrap(),
    )
    .unwrap();
    let w_res = gw.submit_action(&w_sub).unwrap();
    assert_eq!(w_res.outcome, Some(ExecOutcome::Succeeded));

    // 2. Custom adapter -> Exec(Unknown) -> Reconcile(Succeeded) with output + effect_digest.
    let api_body = b"SECRET_LEDGER_BODY";
    let api_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        api_body,
    )
    .into_bytes();
    let a_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/ledger/tx1").unwrap(),
                None,
                api_dig,
                api_body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let a_res = gw.submit_action(&a_sub).unwrap();
    assert_eq!(a_res.outcome, Some(ExecOutcome::Unknown));
    let a_rec = gw.reconcile_attempt(a_res.auth_receipt_id).unwrap();
    assert!(matches!(a_rec, AdapterReconcileOutcome::Succeeded { .. }));

    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    fs::write(&anchor_path, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let custody = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 60,
            valid_until: now + 3600,
        }],
        Some(&anchor_path),
        &custody,
    )
    .unwrap();

    let red_dir = tmp.path().join("redacted");
    let (ok, _, err) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--out",
        red_dir.to_str().unwrap(),
        "--withhold-all-payloads",
        "--require-final-anchor",
    ]);
    assert!(ok, "audit redact failed: {err}");

    // Verify withheld WriteFile --effect-for succeeds on exact bytes and fails on 1-byte tamper!
    let w_eff_good = tmp.path().join("w_eff_good");
    let w_eff_bad = tmp.path().join("w_eff_bad");
    fs::write(&w_eff_good, write_body.as_bytes()).unwrap();
    fs::write(&w_eff_bad, b"SECRET_WRITE_CONTENT_98").unwrap();
    let w_rid = to_hex(w_res.auth_receipt_id.as_bytes());
    let (ok, out, err) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--effect-for",
        &w_rid,
        "--effect",
        w_eff_good.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(ok, "redacted Exec --effect-for failed: {out} {err}");
    let vj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(vj["coverage"]["effects_verified"], 1);
    let (ok_bad, _, _) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--effect-for",
        &w_rid,
        "--effect",
        w_eff_bad.to_str().unwrap(),
    ]);
    assert!(
        !ok_bad,
        "1-byte tampered --effect on withheld Exec MUST fail closed"
    );

    // Verify withheld Reconcile --output-for + --effect-for succeed on exact bytes & fail on tamper!
    let a_rid = to_hex(a_res.auth_receipt_id.as_bytes());
    let r_out_good = tmp.path().join("r_out_good");
    let r_out_bad = tmp.path().join("r_out_bad");
    let r_eff_good = tmp.path().join("r_eff_good");
    let r_eff_bad = tmp.path().join("r_eff_bad");
    fs::write(&r_out_good, b"reconciled-ns7").unwrap();
    fs::write(&r_out_bad, b"reconciled-ns8").unwrap();
    fs::write(&r_eff_good, api_body).unwrap();
    fs::write(&r_eff_bad, b"SECRET_LEDGER_BODZ").unwrap();
    let (ok, out, err) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--output-for",
        &a_rid,
        "--output",
        r_out_good.to_str().unwrap(),
        "--effect-for",
        &a_rid,
        "--effect",
        r_eff_good.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "redacted Reconcile --output-for/--effect-for failed: {out} {err}"
    );
    let rj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rj["coverage"]["outputs_verified"], 1);
    assert_eq!(rj["coverage"]["effects_verified"], 1);
    let (ok_bad_eff, _, _) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--effect-for",
        &a_rid,
        "--effect",
        r_eff_bad.to_str().unwrap(),
    ]);
    assert!(
        !ok_bad_eff,
        "tampered --effect on withheld Reconcile MUST fail closed"
    );
    let (ok_bad_out, _, _) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--output-for",
        &a_rid,
        "--output",
        r_out_bad.to_str().unwrap(),
    ]);
    assert!(
        !ok_bad_out,
        "tampered --output on withheld Reconcile MUST fail closed"
    );

    // verify-receipt --redacted --strict-verdict MUST fail closed when actions are withheld!
    let ws_hex = to_hex(deployment.workspace.as_bytes());
    let (ok_strict, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        red_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        red_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--strict-verdict",
    ]);
    assert!(
        !ok_strict,
        "verify-receipt --redacted --strict-verdict MUST fail closed when actions are withheld"
    );
}

#[test]
fn round2_keep_path_discloses_non_filesystem_resource_path_and_withholds_outside() {
    let tmp = TempDir::new("r2-keep-res");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let deployment = make_deployment("r2-keep-res", 0x55);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600).unwrap();

    let chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root,
            &leaf.public_key(),
            deployment.clone(),
            GrantV2Params {
                namespace_id: NS_CUSTOM,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc").unwrap(),
                excludes: vec![],
                quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
                mask: 1,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3000,
            },
        )
        .unwrap(),
    )
    .unwrap();

    let inc_dir = tmp.path().join("incident");
    fs::create_dir_all(&inc_dir).unwrap();
    let anchor_path = tmp.path().join("anchor");
    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, false);

    let empty_dig = capgate_crypto::digest_slot(
        leaf.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        b"",
    )
    .into_bytes();
    for (seq, path) in [(1u64, "svc/ledger/tx1"), (2u64, "svc/payroll/run1")] {
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_adapter_v2(
                AdapterCallV2::new(
                    NS_CUSTOM,
                    0,
                    ResourceScope::parse_resource(MatchMode::Exact, path).unwrap(),
                    None,
                    empty_dig,
                    vec![],
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            gw.submit_action(&sub).unwrap().decision.decision,
            DecisionKind::Allow
        );
    }
    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    fs::write(&anchor_path, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let custody = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 60,
            valid_until: now + 3600,
        }],
        Some(&anchor_path),
        &custody,
    )
    .unwrap();

    // Bare `--keep-path svc/ledger` MUST match non-filesystem ResourcePath `svc/ledger/tx1`
    // and withhold `svc/payroll/run1`!
    let red_dir = tmp.path().join("redacted");
    let (ok, out, err) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--out",
        red_dir.to_str().unwrap(),
        "--keep-path",
        "svc/ledger",
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "audit redact --keep-path svc/ledger failed: {out} {err}"
    );
    let rj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rj["disclosed_actions_replayed"], 1);
    assert_eq!(rj["withheld_actions_commitment_checked"], 1);
    assert!(!dir_contains_secret(&red_dir, b"svc/payroll/run1"));

    // Sibling `audit explain --path svc/ledger/tx1` MUST also match the ResourcePath action!
    let (ok, exp_out, exp_err) = run_cli(&[
        "audit",
        "explain",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--path",
        "svc/ledger/tx1",
        "--show-paths",
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "audit explain --path svc/ledger/tx1 failed: {exp_out} {exp_err}"
    );
    let ej: Value = serde_json::from_str(&exp_out).unwrap();
    let auth_rows: Vec<_> = ej["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["kind"] == "authorization")
        .collect();
    assert_eq!(auth_rows.len(), 1);
    assert_eq!(auth_rows[0]["path"], "svc/ledger/tx1");
}
