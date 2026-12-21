use capgate_crypto::random_object_id;
use capgate_protocol::to_hex;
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
    let keep_dir = tmp.path().join("kept-try");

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

    // Verify all required Spec 0024 §3.1.2 artifacts exist on disk:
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

    // 3. Assert all 11 exact cryptographic decisions across Beats 1..=5!
    let rep: Value = serde_json::from_str(&stdout_str).expect("valid demo JSON");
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

    // 4. Execute the EXACT follow-up commands emitted by `capgate demo --keep <KEEP>`!
    let cap_dir = Path::new(capgate_bin()).parent().unwrap();
    let path_env = format!(
        "{}:{}",
        cap_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // Challenge 1 (Negative Control): copy `<KEEP>/audit` -> `<KEEP>/audit-tampered`, corrupt 1 byte,
    // and assert `capgate verify-receipt --require-final-anchor` fails closed!
    let tamper_cmd = rep["followup_commands"]["tamper_verify"].as_str().unwrap();
    let tamper_out = Command::new("/bin/sh")
        .args(["-c", tamper_cmd])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        !tamper_out.status.success(),
        "expected tampered log verification to fail closed, but it succeeded!"
    );

    // Challenge 2 (Positive Check): `<KEEP>/audit` remained untouched so `capgate audit explain`
    // exits 0 immediately after Challenge 1!
    let explain_cmd = rep["followup_commands"]["audit_explain"].as_str().unwrap();
    let explain_out = Command::new("/bin/sh")
        .args(["-c", explain_cmd])
        .env("PATH", &path_env)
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

    // Challenge 3 (Positive Check): isolated `capgate run` hides `.env.production` while showing `tax.rs`!
    let run_cmd = rep["followup_commands"]["isolated_run"].as_str().unwrap();
    let run_out = Command::new("/bin/sh")
        .args(["-c", run_cmd])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "isolated_run follow-up failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_txt = String::from_utf8_lossy(&run_out.stdout);
    assert!(run_txt.contains("tax.rs"));
    assert!(!run_txt.contains(".env.production"));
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
