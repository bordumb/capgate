use capgate_crypto::random_object_id;
use capgate_protocol::{
    CallOperation, CanonicalName, Deployment, EnforcementMode, MatchMode, NAMESPACE_FILESYSTEM,
    ProfileId, ResourceScope, SCHEMA_VERSION_V2, SuiteId, to_hex,
};
use capgate_runtime::{RuntimeError, local_session::LocalSessionStore};
use capgate_sdk::{GrantV2Params, KeyPair, Provisioning, mint_root_grant_v2};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const SYNTHETIC_SECRET: &str = "DEMO_STRIPE_SECRET=sk_demo_never_disclose_9f8a7b";

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nonce = to_hex(random_object_id().unwrap().as_bytes());
        let p = std::env::temp_dir().join(format!("cg-0024-{prefix}-{nonce}"));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        unlock_all(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn unlock_all(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(m) = fs::symlink_metadata(p) else {
        return;
    };
    if m.file_type().is_symlink() || !m.is_dir() {
        return;
    }
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    if let Ok(rd) = fs::read_dir(p) {
        for item in rd.flatten() {
            unlock_all(&item.path());
        }
    }
}

fn capgate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

fn assert_no_secret_bytes_in_tree(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            assert_no_secret_bytes_in_tree(&path);
        } else {
            let bytes = fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(SYNTHETIC_SECRET.len())
                    .any(|w| w == SYNTHETIC_SECRET.as_bytes()),
                "synthetic secret leaked into {}",
                path.display()
            );
            assert!(
                !bytes
                    .windows(b"sk_demo_never_disclose".len())
                    .any(|w| w == b"sk_demo_never_disclose"),
                "synthetic secret token leaked into {}",
                path.display()
            );
        }
    }
}

#[test]
fn five_beat_live_pq_execution_under_five_seconds_zero_secret_leak_and_followup_tamper_detection() {
    let tmp = TempDir::new("quickstart");
    // Deliberately include spaces and a literal `$1` shell token in `--keep` so any unquoted or
    // double-quoted command interpolation would expand `$1` and fail closed!
    let keep_dir = tmp.path().join("kept try $1");

    // 1. Run `capgate demo --keep <KEEP> --json` and enforce `< 5s` wall-clock budget!
    let t0 = Instant::now();
    let out = Command::new(capgate_bin())
        .args(["demo", "--keep", keep_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("spawn capgate demo");
    let wall_elapsed = t0.elapsed();
    assert!(
        out.status.success(),
        "capgate demo failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        wall_elapsed.as_secs_f64() < 5.0,
        "capgate demo exceeded 5s budget: {:?}",
        wall_elapsed
    );

    // 2. Verify `.env.production` genuinely exists on disk with its synthetic secret, while ZERO
    //    secret bytes appear in stdout, stderr, `<KEEP>/audit/**`, or `<KEEP>/trust/**`, and
    //    `<KEEP>/state` was deleted before offline replay!
    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let stderr_str = String::from_utf8(out.stderr).unwrap();
    assert!(!stdout_str.contains("sk_demo_never_disclose"));
    assert!(!stderr_str.contains("sk_demo_never_disclose"));
    let env_on_disk =
        fs::read_to_string(keep_dir.join("workspace/payments-app/src/checkout/.env.production"))
            .unwrap();
    assert_eq!(env_on_disk.trim(), SYNTHETIC_SECRET);
    assert!(
        !keep_dir.join("state").exists(),
        "state directory must be deleted before offline replay"
    );
    assert_no_secret_bytes_in_tree(&keep_dir.join("audit"));
    assert_no_secret_bytes_in_tree(&keep_dir.join("trust"));

    // Verify all required Spec 0024 §3.1.2 artifacts exist on disk, and verify NO duplicate
    // `audit/audit.jsonl` or shadow `trust/cooperative-*.bin` files exist!
    for rel in [
        "trust/trust-epoch-1.bin",
        "trust/policy-epoch-1.bin",
        "trust/effective-intervals.txt",
        "trust/checkpoint.anchor",
        "audit/records.jsonl",
        "audit/sidecar.bin",
        "audit/unit-catalog.toml",
        "audit/rev2.snapshot",
    ] {
        assert!(
            keep_dir.join(rel).is_file(),
            "missing required demo artifact {rel}"
        );
    }
    assert!(
        !keep_dir.join("audit/audit.jsonl").exists(),
        "audit/ must export single canonical records.jsonl without duplicate audit.jsonl"
    );
    assert!(
        !keep_dir.join("trust/cooperative-policy.bin").exists(),
        "trust/ must not export shadow cooperative-policy.bin"
    );
    assert!(
        !keep_dir.join("trust/cooperative-trust.bin").exists(),
        "trust/ must not export shadow cooperative-trust.bin"
    );

    // 3. Assert all 11 exact cryptographic decisions across Beats 1..=5!
    let rep: Value = serde_json::from_str(&stdout_str).expect("valid demo JSON");
    assert_five_beat_json_decisions(&rep);

    // 4. Execute the EXACT follow-up commands emitted by `capgate demo --keep <KEEP>` under a
    //    minimal system PATH (`/usr/bin:/bin`, WITHOUT `target/debug` on PATH!) to prove the
    //    printed executable path is self-contained and every command is idempotent on re-paste!
    assert_followup_commands_and_negative_controls(&rep, &keep_dir);
}

fn assert_five_beat_json_decisions(rep: &Value) {
    assert_eq!(rep["host_containment"]["mode"], "cooperative");
    assert_eq!(rep["state_removed_before_verify"], true);
    let b1 = &rep["beats"]["beat_1_carve_out"];
    assert_eq!(b1["tax_read_decision"], "Allow");
    assert_eq!(b1["tax_read_outcome"], "Succeeded");
    assert_eq!(b1["env_read_decision"], "Deny");
    assert_eq!(b1["env_read_reason"], "ResourceDenied");

    let b2 = rep["beats"]["beat_2_subagent_budget"].as_array().unwrap();
    assert_eq!(b2.len(), 3);
    assert_eq!(b2[0]["decision"], "Allow");
    assert_eq!(b2[0]["remaining_usd_cent"], 2500);
    assert_eq!(b2[1]["decision"], "Allow");
    assert_eq!(b2[1]["remaining_usd_cent"], 0);
    assert_eq!(b2[2]["decision"], "Deny");
    assert_eq!(b2[2]["reason"], "QuotaExceeded");
    assert_eq!(b2[2]["remaining_usd_cent"], 0);

    let b3 = &rep["beats"]["beat_3_staged_cas"];
    assert_eq!(b3["base_unmodified_before_apply"], true);
    assert_eq!(b3["apply_decision"], "Allow");
    assert_eq!(b3["apply_outcome"], "Succeeded");
    assert_eq!(b3["racing_decision"], "Allow");
    assert_eq!(b3["racing_outcome"], "PreconditionFailed");

    let b4 = &rep["beats"]["beat_4_threshold_cross_branch"];
    assert_eq!(b4["treasury_read_decision"], "Allow");
    assert_eq!(b4["treasury_read_outcome"], "Succeeded");
    assert_eq!(b4["revoke_decision"], "RevokedAck");
    assert_eq!(b4["primary_post_revoke_decision"], "Deny");
    assert_eq!(b4["primary_post_revoke_reason"], "Revoked");
    assert_eq!(b4["cross_branch_post_revoke_decision"], "Deny");
    assert_eq!(b4["cross_branch_post_revoke_reason"], "Revoked");

    let ov = &rep["offline_verification"];
    assert_eq!(ov["verified"], true);
    assert_eq!(ov["anchored"], true);
    assert_eq!(ov["unanchored_suffix"], 0);
    assert_eq!(ov["settled_usd_cent"], 5000);
    assert_eq!(ov["ceiling_usd_cent"], 5000);
    assert_eq!(ov["unit"], "usd_cent");
    assert_eq!(ov["rev2_effect_verified"], true);
}

fn assert_followup_commands_and_negative_controls(rep: &Value, keep_dir: &Path) {
    let minimal_path = "/usr/bin:/bin";
    assert_tamper_followup_and_paired_conflicts(rep, keep_dir, minimal_path);

    let explain_cmd = rep["followup_commands"]["audit_explain"].as_str().unwrap();
    assert!(explain_cmd.contains("--effect-for "));
    assert!(explain_cmd.contains("rev2.snapshot"));
    let explain_out = Command::new("/bin/sh")
        .args(["-c", explain_cmd])
        .env("PATH", minimal_path)
        .output()
        .unwrap();
    assert!(
        explain_out.status.success(),
        "audit explain follow-up failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&explain_out.stdout),
        String::from_utf8_lossy(&explain_out.stderr)
    );
    let explain_txt = String::from_utf8_lossy(&explain_out.stdout);
    assert!(
        explain_txt.contains("usd_cent"),
        "expected usd_cent unit in audit explain output:\n{explain_txt}"
    );
    assert!(
        explain_txt.contains("supplied post-mutation effect matches signed adapter assertion"),
        "expected verified rev2.snapshot effect assertion in audit explain output:\n{explain_txt}"
    );

    let run_cmd = rep["followup_commands"]["isolated_run"].as_str().unwrap();
    for attempt in 1..=2 {
        let run_out = Command::new("/bin/sh")
            .args(["-c", run_cmd])
            .env("PATH", minimal_path)
            .output()
            .unwrap();
        assert!(
            run_out.status.success(),
            "attempt {attempt}: isolated_run follow-up failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        let run_txt = String::from_utf8_lossy(&run_out.stdout);
        assert!(run_txt.contains("tax.rs"));
        assert!(!run_txt.contains(".env.production"));
    }
}

fn assert_tamper_followup_and_paired_conflicts(rep: &Value, keep_dir: &Path, minimal_path: &str) {
    let tamper_cmd = rep["followup_commands"]["tamper_verify"].as_str().unwrap();
    for attempt in 1..=2 {
        let tamper_out = Command::new("/bin/sh")
            .args(["-c", tamper_cmd])
            .env("PATH", minimal_path)
            .output()
            .unwrap();
        assert!(
            !tamper_out.status.success(),
            "attempt {attempt}: expected tampered log verification to fail closed!"
        );
        let tamper_stderr = String::from_utf8_lossy(&tamper_out.stderr);
        assert!(
            !tamper_stderr.contains("not found") && !tamper_stderr.contains("File exists"),
            "attempt {attempt}: unexpected shell error in tamper_cmd: {tamper_stderr}"
        );
    }
    let tampered_explain = Command::new(capgate_bin())
        .args([
            "audit",
            "explain",
            keep_dir.join("audit-tampered").to_str().unwrap(),
            "--trust",
            keep_dir.join("trust").to_str().unwrap(),
            "--require-final-anchor",
        ])
        .output()
        .unwrap();
    assert!(
        !tampered_explain.status.success(),
        "audit explain MUST fail closed on audit-tampered/records.jsonl!"
    );

    let conflict_dir = keep_dir.join("audit-conflict");
    fs::create_dir_all(&conflict_dir).unwrap();
    for f in ["records.jsonl", "sidecar.bin"] {
        fs::copy(keep_dir.join("audit").join(f), conflict_dir.join(f)).unwrap();
    }
    fs::write(
        conflict_dir.join("audit.jsonl"),
        fs::read(keep_dir.join("audit-tampered/records.jsonl")).unwrap(),
    )
    .unwrap();
    let conflict_explain = Command::new(capgate_bin())
        .args([
            "audit",
            "explain",
            conflict_dir.to_str().unwrap(),
            "--trust",
            keep_dir.join("trust").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!conflict_explain.status.success());
    assert!(
        String::from_utf8_lossy(&conflict_explain.stderr)
            .contains("conflicting audit.jsonl and records.jsonl"),
        "stderr={}",
        String::from_utf8_lossy(&conflict_explain.stderr)
    );
}

#[test]
fn create_staged_review_session_rejects_enforced_policy_mode_fail_closed() {
    let tmp = TempDir::new("enforced-reject");
    let src = tmp.path().join("src-app");
    fs::create_dir_all(src.join("src")).unwrap();
    fs::write(src.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let store = LocalSessionStore::open_or_init(&tmp.path().join("sessions")).unwrap();
    let ws_name = CanonicalName::parse("app").unwrap();
    store
        .init_workspace(&ws_name, &src, ProfileId::Default)
        .unwrap();

    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = 1_750_000_000u64;
    let deployment = Deployment {
        audience: CanonicalName::parse("test-aud").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let enforced_epoch = Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Enforced,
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
    let chain = mint_root_grant_v2(
        &root_kp,
        &worker_kp.public_key(),
        deployment,
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::WriteFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 600,
        },
    )
    .unwrap();

    let err = store
        .create_staged_review_session(&ws_name, &chain, &enforced_epoch, None, now)
        .expect_err("Enforced epoch must be rejected by create_staged_review_session");
    assert!(
        matches!(err, RuntimeError::Conflict(msg) if msg.contains("Cooperative")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn ephemeral_demo_human_output_cleans_up_and_non_empty_keep_dir_fails_closed() {
    let tmp = TempDir::new("non-empty-keep");
    let occupied = tmp.path().join("existing");
    fs::create_dir_all(&occupied).unwrap();
    let sentinel = occupied.join("precious.txt");
    fs::write(&sentinel, "do-not-overwrite\n").unwrap();

    // Non-empty `--keep` directory MUST fail closed without modifying `precious.txt`!
    let bad = Command::new(capgate_bin())
        .args(["demo", "--keep", occupied.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("non-empty"),
        "stderr={}",
        String::from_utf8_lossy(&bad.stderr)
    );
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "do-not-overwrite\n");

    // Ephemeral `capgate demo` (without `--keep`) prints all 5 beats + host banner + `VERIFIED` and exits 0!
    let ok = Command::new(capgate_bin())
        .arg("demo")
        .output()
        .expect("run ephemeral capgate demo");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let txt = String::from_utf8(ok.stdout).unwrap();
    assert!(txt.contains("[capgate demo] host="));
    assert!(txt.contains("[1/5]"));
    assert!(txt.contains("[2/5]"));
    assert!(txt.contains("[3/5]"));
    assert!(txt.contains("[4/5]"));
    assert!(txt.contains("[5/5]"));
    assert!(txt.contains("VERIFIED records="));
    assert!(!txt.contains("sk_demo_never_disclose"));
}
