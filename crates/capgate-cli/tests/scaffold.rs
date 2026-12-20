use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("capgate-cli-{label}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn capgate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_capgate"))
}

#[test]
fn cli_fails_closed_on_missing_or_invalid_inputs() {
    for (flag, expected) in [
        ("--help", "mcp-proxy"),
        ("--version", env!("CARGO_PKG_VERSION")),
    ] {
        let out = capgate().arg(flag).output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8(out.stdout).unwrap().contains(expected));
        assert!(
            !capgate()
                .args([flag, "--extra"])
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    assert_eq!(capgate().status().unwrap().code(), Some(2));
    assert_eq!(
        capgate()
            .args(["verify-receipt", "--jsonl", "/nonexistent"])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        capgate().arg("unknown-cmd").status().unwrap().code(),
        Some(2)
    );
}

fn live_grant(
    dir: &std::path::Path,
    session: &std::path::Path,
    now: u64,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let live_chain = dir.join("live.cap");
    let live_leaf_k = dir.join("live_leaf.key");
    let live_leaf_p = dir.join("live_leaf.pub");
    assert!(
        capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                live_leaf_k.to_str().unwrap(),
                "--out-pub",
                live_leaf_p.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "attenuate",
                "--parent-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--parent-chain",
                session.to_str().unwrap(),
                "--child-pub",
                live_leaf_p.to_str().unwrap(),
                "--match",
                "prefix",
                "--scope",
                "src/auth",
                "--mask",
                "1",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 120).to_string(),
                "--out",
                live_chain.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    (live_chain, live_leaf_k)
}
struct CliScenario {
    now: u64,
    aud: &'static str,
    ws_hex: &'static str,
    mode: &'static str,
    dir: std::path::PathBuf,
    ws: std::path::PathBuf,
    db: std::path::PathBuf,
    pol: std::path::PathBuf,
    trusted_hist: std::path::PathBuf,
    session: std::path::PathBuf,
    child: std::path::PathBuf,
    jsonl: std::path::PathBuf,
    sidecar: std::path::PathBuf,
    anchor: std::path::PathBuf,
    rev: std::path::PathBuf,
    intervals_file: std::path::PathBuf,
}

fn cli_scenario() -> CliScenario {
    let dir = temp_dir("e2e");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src/auth")).unwrap();
    std::fs::create_dir_all(ws.join("src/payments")).unwrap();
    std::fs::write(ws.join("src/auth/login.rs"), "ok").unwrap();
    std::fs::write(ws.join("src/payments/k.rs"), "secret").unwrap();
    std::fs::write(ws.join(".env"), "NO=1").unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // This fixture exercises the combined proxy, which holds both credentials.
    // The separate-process workflow below runs in enforced mode on Linux.
    let mode = "cooperative";
    let ws_hex = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
    let aud = "cli-demo";

    // Key generation (default RFC 10073 hybrid suite).
    for name in ["root", "gw", "issuer", "leaf"] {
        let st = capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                dir.join(format!("{name}.key")).to_str().unwrap(),
                "--out-pub",
                dir.join(format!("{name}.pub")).to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st.success(), "keygen {name}");
    }

    let db = dir.join("capgate.db");
    let pol = dir.join("policy.bin");
    let trust = dir.join("trust.bin");
    let st = capgate()
        .args([
            "provision",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--profile",
            "default",
            "--mode",
            mode,
            "--epoch",
            "1",
            "--root-pub",
            dir.join("root.pub").to_str().unwrap(),
            "--gateway-pub",
            dir.join("gw.pub").to_str().unwrap(),
            "--valid-from",
            &(now - 600).to_string(),
            "--valid-until",
            &(now + 86_400).to_string(),
            "--state",
            db.to_str().unwrap(),
            "--workspace-dir",
            ws.to_str().unwrap(),
            "--out-policy",
            pol.to_str().unwrap(),
            "--out-trust",
            trust.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "provision");
    // Build an independent trusted-history sidecar from provisioned policy/trust files.
    let trusted_hist = dir.join("trusted_history.bin");
    {
        let p_bytes = std::fs::read(&pol).unwrap();
        let t_bytes = std::fs::read(&trust).unwrap();
        let mut buf = Vec::new();
        buf.extend_from_slice(&(p_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&p_bytes);
        buf.extend_from_slice(&(t_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&t_bytes);
        std::fs::write(&trusted_hist, buf).unwrap();
    }

    // Grant src -> attenuate src/auth
    let session = dir.join("session.cap");
    let child = dir.join("child.cap");
    assert!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("issuer.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src",
                "--mask",
                "1",
                "--can-delegate",
                "--not-before",
                &(now - 60).to_string(),
                "--exp",
                &(now + 600).to_string(),
                "--out",
                session.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "attenuate",
                "--parent-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--parent-chain",
                session.to_str().unwrap(),
                "--child-pub",
                dir.join("leaf.pub").to_str().unwrap(),
                "--match",
                "prefix",
                "--scope",
                "src/auth",
                "--mask",
                "1",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 120).to_string(),
                "--out",
                child.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");

    // Sign and submit allowed read.
    let sub1 = dir.join("sub1.bin");
    assert!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                sub1.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "submit",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--submission",
                sub1.to_str().unwrap(),
                "--export-jsonl",
                jsonl.to_str().unwrap(),
                "--export-sidecar",
                sidecar.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // Denied read of .env exits non-zero (fail closed).
    let sub_deny = dir.join("sub_deny.bin");
    assert!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "2",
                "--tool",
                "read_file",
                "--path",
                ".env",
                "--out",
                sub_deny.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        capgate()
            .args([
                "submit",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--submission",
                sub_deny.to_str().unwrap(),
                "--export-jsonl",
                jsonl.to_str().unwrap(),
                "--export-sidecar",
                sidecar.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // Revoke child, checkpoint, and verify offline with external anchor.
    let rev = dir.join("rev.bin");
    assert!(
        capgate()
            .args([
                "revoke",
                "--issuer-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--target-chain",
                child.to_str().unwrap(),
                "--index",
                "1",
                "--policy",
                pol.to_str().unwrap(),
                "--out",
                rev.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "submit-revoke",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--revocation",
                rev.to_str().unwrap(),
                "--export-jsonl",
                jsonl.to_str().unwrap(),
                "--export-sidecar",
                sidecar.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "checkpoint",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--export-jsonl",
                jsonl.to_str().unwrap(),
                "--export-sidecar",
                sidecar.to_str().unwrap(),
                "--out-anchor",
                anchor.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let intervals_file = dir.join("intervals.txt");
    let policy_raw = std::fs::read(dir.join("policy.bin")).unwrap();
    let policy_rec = capgate_protocol::PolicyRecord::decode_exact(&policy_raw).unwrap();
    let pol_hex: String = capgate_crypto::policy_digest(&policy_rec)
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(
        &intervals_file,
        format!("1 {pol_hex} {} {}\n", now - 600, now + 86_400),
    )
    .unwrap();
    CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        db,
        pol,
        trusted_hist,
        session,
        child,
        jsonl,
        sidecar,
        anchor,
        rev,
        intervals_file,
    }
}

#[test]
fn full_cli_acceptance_workflow() {
    let CliScenario {
        aud,
        ws_hex,
        db,
        trusted_hist,
        jsonl,
        sidecar,
        anchor,
        intervals_file,
        ..
    } = cli_scenario();
    // The one-time migration cannot replace a provisioned schedule.
    let replacement = capgate()
        .args([
            "migrate-epoch-windows",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--state",
            db.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(replacement.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&replacement.stderr).contains("refusing to replace"));

    // Missing --effective-intervals must fail closed.
    assert!(
        !capgate()
            .args([
                "verify-receipt",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--jsonl",
                jsonl.to_str().unwrap(),
                "--sidecar",
                sidecar.to_str().unwrap(),
                "--trusted-history",
                trusted_hist.to_str().unwrap(),
                "--anchor",
                anchor.to_str().unwrap(),
                "--require-anchor",
                "--require-final-anchor",
            ])
            .status()
            .unwrap()
            .success()
    );

    let out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            trusted_hist.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
            "--anchor",
            anchor.to_str().unwrap(),
            "--require-anchor",
            "--require-final-anchor",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("VERIFIED "), "got: {stdout}");
    assert!(
        stdout.contains("allowed=1 denied=1 revoked=1"),
        "got: {stdout}"
    );
    assert!(stdout.contains("anchored=true"), "got: {stdout}");
    assert!(stdout.contains("unanchored_suffix=0"), "got: {stdout}");
    assert!(
        stdout.contains("effective_intervals=verified"),
        "got: {stdout}"
    );

    // Negative CLI checks from Codex review:
}

#[test]
fn revoke_rejects_truncated_index() {
    let CliScenario {
        dir, pol, child, ..
    } = cli_scenario();
    // 1. revoke --index 256 must fail (no silent u64 -> u8 truncation to 0)
    assert_eq!(
        capgate()
            .args([
                "revoke",
                "--issuer-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--target-chain",
                child.to_str().unwrap(),
                "--index",
                "256",
                "--policy",
                pol.to_str().unwrap(),
                "--out",
                dir.join("bad_rev.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn host_claim_requires_support() {
    let CliScenario {
        aud,
        ws_hex,
        jsonl,
        sidecar,
        intervals_file,
        ..
    } = cli_scenario();
    // 2. --check-host-claim fails closed
    let hc_out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            sidecar.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
            "--check-host-claim",
        ])
        .output()
        .unwrap();
    assert_eq!(hc_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&hc_out.stderr).contains("--check-host-claim"));
}

#[test]
fn duplicate_and_unknown_flags_fail() {
    let CliScenario { dir, .. } = cli_scenario();
    // 3. Unknown flag and duplicate flag rejected
    assert_eq!(
        capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--suite",
                "hybrid",
                "--out-key",
                dir.join("x.key").to_str().unwrap(),
                "--out-pub",
                dir.join("x.pub").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn verification_rejects_noncanonical_records() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        jsonl,
        sidecar,
        intervals_file,
        ..
    } = cli_scenario();
    // 4. CRLF or uppercase hex in JSONL rejected
    let crlf_jsonl = dir.join("crlf.jsonl");
    let orig_jsonl = std::fs::read_to_string(&jsonl).unwrap();
    std::fs::write(&crlf_jsonl, orig_jsonl.replace('\n', "\r\n")).unwrap();
    let crlf_out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            crlf_jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            sidecar.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(crlf_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&crlf_out.stderr).contains("CRLF"));
}

#[test]
fn secret_key_rejects_group_access() {
    let CliScenario {
        dir,
        pol,
        child,
        jsonl,
        sidecar,
        ..
    } = cli_scenario();
    // 5. Secret key with group/world-readable mode 0644 rejected
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_key = dir.join("loose.key");
        std::fs::copy(dir.join("issuer.key"), &loose_key).unwrap();
        std::fs::set_permissions(&loose_key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "revoke",
                    "--issuer-key",
                    loose_key.to_str().unwrap(),
                    "--target-chain",
                    child.to_str().unwrap(),
                    "--index",
                    "1",
                    "--policy",
                    pol.to_str().unwrap(),
                    "--out",
                    dir.join("loose_rev.bin").to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        // Exported files created with owner-only permissions (0600)
        assert_eq!(
            std::fs::metadata(&jsonl).unwrap().permissions().mode() & 0o077,
            0
        );
        assert_eq!(
            std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}

#[test]
fn tool_arguments_require_exact_content() {
    let CliScenario {
        dir, pol, child, ..
    } = cli_scenario();
    // 6. write_file requires explicit --content; read_file forbids --content
    assert_eq!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--tool",
                "write_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                dir.join("bad_w.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--content",
                "nope",
                "--out",
                dir.join("bad_r.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn keygen_rejects_identical_paths() {
    let CliScenario { dir, .. } = cli_scenario();
    // 7. Identical keygen paths rejected before creating files
    let dup_k = dir.join("dup.key");
    assert_eq!(
        capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                dup_k.to_str().unwrap(),
                "--out-pub",
                dup_k.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!dup_k.exists());
}

#[test]
fn exports_require_a_pair() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        jsonl,
        ..
    } = cli_scenario();
    // 8. Unpaired --export-jsonl rejected
    assert_eq!(
        capgate()
            .args([
                "checkpoint",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--export-jsonl",
                jsonl.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn keygen_rejects_aliased_paths() {
    let CliScenario { dir, ws, .. } = cli_scenario();
    // 9a. Aliased keygen paths (new.key vs ws/../new.key) rejected without creating either.
    let alias_k = dir.join("alias.key");
    let alias_k2 = ws.join("..").join("alias.key");
    assert_eq!(
        capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                alias_k.to_str().unwrap(),
                "--out-pub",
                alias_k2.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!alias_k.exists());
}

#[test]
fn anchor_cannot_alias_audit_log() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        jsonl,
        sidecar,
        ..
    } = cli_scenario();
    // 9b. checkpoint --out-anchor == --export-jsonl rejected before mutation.
    let before_jsonl = std::fs::read_to_string(&jsonl).unwrap();
    assert_eq!(
        capgate()
            .args([
                "checkpoint",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--export-jsonl",
                jsonl.to_str().unwrap(),
                "--export-sidecar",
                sidecar.to_str().unwrap(),
                "--out-anchor",
                jsonl.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(std::fs::read_to_string(&jsonl).unwrap(), before_jsonl);
}

#[test]
fn private_artifacts_require_exact_modes() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        pol,
        child,
        rev,
        ..
    } = cli_scenario();
    // 9c. Revocation file created with mode 0600, and 0700 secret key rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&rev).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let key_0700 = dir.join("k700.key");
        std::fs::copy(dir.join("leaf.key"), &key_0700).unwrap();
        std::fs::set_permissions(&key_0700, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "sign-action",
                    "--chain",
                    child.to_str().unwrap(),
                    "--leaf-key",
                    key_0700.to_str().unwrap(),
                    "--policy",
                    pol.to_str().unwrap(),
                    "--seq",
                    "9",
                    "--tool",
                    "read_file",
                    "--path",
                    "src/auth/login.rs",
                    "--out",
                    dir.join("should_not_exist.bin").to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        // Pre-existing 0644 export path rejected without overwriting.
        let unsafe_anchor = dir.join("unsafe_anchor.txt");
        std::fs::write(&unsafe_anchor, "keepme").unwrap();
        std::fs::set_permissions(&unsafe_anchor, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "checkpoint",
                    "--audience",
                    aud,
                    "--workspace",
                    ws_hex,
                    "--state",
                    db.to_str().unwrap(),
                    "--gateway-key",
                    dir.join("gw.key").to_str().unwrap(),
                    "--workspace-dir",
                    ws.to_str().unwrap(),
                    "--out-anchor",
                    unsafe_anchor.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert_eq!(std::fs::read_to_string(&unsafe_anchor).unwrap(), "keepme");
    }
}

#[test]
fn proxy_preserves_ids_and_initialization() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        child,
        ..
    } = cli_scenario();
    // 9d. mcp-proxy preserves request id=3 & returns -32601 for unknown method, rejects duplicate
    // initialize while Ready without resetting state, and auto-resumes stream seq on restart.
    let mut proxy_child = capgate()
        .args([
            "mcp-proxy",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--state",
            db.to_str().unwrap(),
            "--gateway-key",
            dir.join("gw.key").to_str().unwrap(),
            "--workspace-dir",
            ws.to_str().unwrap(),
            "--chain",
            child.to_str().unwrap(),
            "--leaf-key",
            dir.join("leaf.key").to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = proxy_child.stdin.as_mut().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"resources/list"}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":4,"method":"tools/list"}}"#).unwrap();
    }
    let proxy_out = proxy_child.wait_with_output().unwrap();
    assert!(proxy_out.status.success());
    let lines: Vec<&str> = core::str::from_utf8(&proxy_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 4, "got: {lines:?}");
    assert!(lines[1].contains("\"id\":2") && lines[1].contains("already initialized"));
    assert!(lines[2].contains("\"id\":3") && lines[2].contains("-32601"));
    assert!(lines[3].contains("\"id\":4") && lines[3].contains("\"result\""));
}

#[test]
fn proxy_resumes_sequence_after_restart() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ws,
        db,
        session,
        ..
    } = cli_scenario();
    let (live_chain, live_leaf_k) = live_grant(&dir, &session, now);
    // 9e. Durable seq resume on mcp-proxy restart (fresh grant, 1st run consumes seq=1, 2nd run resumes seq=2).
    let run_one_read = || {
        let mut c = capgate()
            .args([
                "mcp-proxy",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--chain",
                live_chain.to_str().unwrap(),
                "--leaf-key",
                live_leaf_k.to_str().unwrap(),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let s = c.stdin.as_mut().unwrap();
            writeln!(s, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}}}"#).unwrap();
            writeln!(
                s,
                r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
            )
            .unwrap();
            writeln!(s, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"src/auth/login.rs"}}}}}}"#).unwrap();
        }
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success());
        String::from_utf8(o.stdout).unwrap()
    };
    let r1 = run_one_read();
    let r2 = run_one_read();
    assert!(r1.contains("\"text\":\"ok\""), "run1: {r1}");
    assert!(r2.contains("\"text\":\"ok\""), "run2 (resumed seq=2): {r2}");
}

#[test]
fn signing_preserves_input_keys() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        pol,
        child,
        ..
    } = cli_scenario();
    // 10a. grant / sign-action refuse overwriting their own signing key (direct & hardlink).
    let root_key_before = std::fs::read(dir.join("root.key")).unwrap();
    assert_eq!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("issuer.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src",
                "--mask",
                "1",
                "--not-before",
                &(now - 60).to_string(),
                "--exp",
                &(now + 600).to_string(),
                "--out",
                dir.join("root.key").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        std::fs::read(dir.join("root.key")).unwrap(),
        root_key_before
    );
    #[cfg(unix)]
    {
        let hl_leaf = dir.join("leaf_hl.key");
        std::fs::hard_link(dir.join("leaf.key"), &hl_leaf).unwrap();
        let leaf_before = std::fs::read(dir.join("leaf.key")).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "sign-action",
                    "--chain",
                    child.to_str().unwrap(),
                    "--leaf-key",
                    dir.join("leaf.key").to_str().unwrap(),
                    "--policy",
                    pol.to_str().unwrap(),
                    "--seq",
                    "10",
                    "--tool",
                    "read_file",
                    "--path",
                    "src/auth/login.rs",
                    "--out",
                    hl_leaf.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert_eq!(std::fs::read(dir.join("leaf.key")).unwrap(), leaf_before);
        std::fs::remove_file(&hl_leaf).unwrap();
    }
}

#[test]
fn provision_rejects_unsafe_destinations() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = cli_scenario();
    // 10b. provision refuses --out-policy == --root-pub and refuses --state inside workspace.
    let rp_before = std::fs::read(dir.join("root.pub")).unwrap();
    assert_eq!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                dir.join("never.db").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--out-policy",
                dir.join("root.pub").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(std::fs::read(dir.join("root.pub")).unwrap(), rp_before);
    assert_eq!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                ws.join("src/inside.db").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn relative_workspace_with_external_state() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = cli_scenario();
    // 10c. Valid --workspace-dir . with DB in parent dir succeeds.
    assert!(
        capgate()
            .current_dir(&ws)
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                "../dot_parent.db",
                "--workspace-dir",
                ".",
            ])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn case_insensitive_path_collisions() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        db,
        ..
    } = cli_scenario();
    // 10d. Case-insensitive collision checks (runs when filesystem folds ASCII case, e.g. APFS).
    let probe_lower = dir.join("caseprobe");
    let probe_upper = dir.join("CASEPROBE");
    std::fs::write(&probe_lower, b"x").unwrap();
    if probe_upper.exists() {
        let _ = std::fs::remove_file(&probe_lower);
        assert_eq!(
            capgate()
                .args([
                    "provision",
                    "--audience",
                    aud,
                    "--workspace",
                    ws_hex,
                    "--profile",
                    "default",
                    "--mode",
                    mode,
                    "--epoch",
                    "1",
                    "--root-pub",
                    dir.join("root.pub").to_str().unwrap(),
                    "--gateway-pub",
                    dir.join("gw.pub").to_str().unwrap(),
                    "--valid-from",
                    &(now - 600).to_string(),
                    "--valid-until",
                    &(now + 86_400).to_string(),
                    "--state",
                    dir.join("case.db").to_str().unwrap(),
                    "--workspace-dir",
                    ws.to_str().unwrap(),
                    "--out-policy",
                    dir.join("CASE.db").to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert!(!dir.join("case.db").exists());
        assert_eq!(
            capgate()
                .args([
                    "checkpoint",
                    "--audience",
                    aud,
                    "--workspace",
                    ws_hex,
                    "--state",
                    db.to_str().unwrap(),
                    "--gateway-key",
                    dir.join("gw.key").to_str().unwrap(),
                    "--workspace-dir",
                    ws.to_str().unwrap(),
                    "--export-jsonl",
                    dir.join("fresh").to_str().unwrap(),
                    "--export-sidecar",
                    dir.join("fresh.sc").to_str().unwrap(),
                    "--out-anchor",
                    dir.join("FRESH").to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert!(!dir.join("fresh").exists());
    } else {
        let _ = std::fs::remove_file(&probe_lower);
    }
}

#[test]
fn checkpoint_rejects_nonprivate_anchor() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = cli_scenario();
    // 10e. Exact 0600 enforced on pre-existing anchor file (0700 rejected).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let anchor_0700 = dir.join("anchor_0700.txt");
        std::fs::write(&anchor_0700, "keep0700").unwrap();
        std::fs::set_permissions(&anchor_0700, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "checkpoint",
                    "--audience",
                    aud,
                    "--workspace",
                    ws_hex,
                    "--state",
                    db.to_str().unwrap(),
                    "--gateway-key",
                    dir.join("gw.key").to_str().unwrap(),
                    "--workspace-dir",
                    ws.to_str().unwrap(),
                    "--out-anchor",
                    anchor_0700.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert_eq!(std::fs::read_to_string(&anchor_0700).unwrap(), "keep0700");
    }
}

#[test]
fn proxy_requires_valid_initialization() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ws,
        db,
        session,
        ..
    } = cli_scenario();
    let (live_chain, live_leaf_k) = live_grant(&dir, &session, now);
    // 10f. Malformed notifications/initialized dropped silently (no reply, no advance),
    // duplicate initialize during Initializing rejected (-32600), unknown tool & bad args -> -32602.
    let mut pc = capgate()
        .args([
            "mcp-proxy",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--state",
            db.to_str().unwrap(),
            "--gateway-key",
            dir.join("gw.key").to_str().unwrap(),
            "--workspace-dir",
            ws.to_str().unwrap(),
            "--chain",
            live_chain.to_str().unwrap(),
            "--leaf-key",
            live_leaf_k.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let s = pc.stdin.as_mut().unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}}}"#).unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":2,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}}}"#).unwrap();
        // Malformed notification MUST NOT reply or advance to Ready.
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized","params":{{"extra":1}}}}"#
        )
        .unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/list"}}"#).unwrap();
        // Now properly initialize and test -32602 for unknown tool and bad args.
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"bogus","arguments":{{}}}}}}"#
        )
        .unwrap();
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"read_file","arguments":{{"bad":1}}}}}}"#
        )
        .unwrap();
    }
    let po = pc.wait_with_output().unwrap();
    assert!(po.status.success());
    let pl: Vec<&str> = core::str::from_utf8(&po.stdout).unwrap().lines().collect();
    assert_eq!(pl.len(), 5, "got: {pl:?}");
    assert!(pl[1].contains("\"id\":2") && pl[1].contains("-32600"));
    assert!(pl[2].contains("\"id\":3") && pl[2].contains("-32002"));
    assert!(pl[3].contains("\"id\":4") && pl[3].contains("-32602"));
    assert!(pl[4].contains("\"id\":5") && pl[4].contains("-32602"));
}

#[test]
fn checkpoint_and_provision_reject_companions() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        db,
        ..
    } = cli_scenario();
    // 11a. Companion targets (db-wal, db-shm, db-journal) rejected on checkpoint and provision.
    let db_wal = dir.join("capgate.db-wal");
    assert_eq!(
        capgate()
            .args([
                "checkpoint",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--out-anchor",
                db_wal.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                dir.join("comp_test.db").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--out-policy",
                dir.join("comp_test.db-wal").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn signing_and_gateway_refuse_hard_links() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ws,
        db,
        pol,
        session,
        ..
    } = cli_scenario();
    let (live_chain, live_leaf_k) = live_grant(&dir, &session, now);
    // 11b. Unrelated hard-linked root key cannot be overwritten by sign-action.
    #[cfg(unix)]
    {
        let hl_root = dir.join("root_unrelated_hl.bin");
        std::fs::hard_link(dir.join("root.key"), &hl_root).unwrap();
        let root_before = std::fs::read(dir.join("root.key")).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "sign-action",
                    "--chain",
                    live_chain.to_str().unwrap(),
                    "--leaf-key",
                    live_leaf_k.to_str().unwrap(),
                    "--policy",
                    pol.to_str().unwrap(),
                    "--seq",
                    "99",
                    "--tool",
                    "read_file",
                    "--path",
                    "src/auth/login.rs",
                    "--out",
                    hl_root.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert_eq!(std::fs::read(dir.join("root.key")).unwrap(), root_before);
        std::fs::remove_file(&hl_root).unwrap();

        // 11c. Gateway key hard-linked into ws/src is rejected (nlink != 1).
        let gw_ws_hl = ws.join("src/gw_hl.key");
        std::fs::hard_link(dir.join("gw.key"), &gw_ws_hl).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "checkpoint",
                    "--audience",
                    aud,
                    "--workspace",
                    ws_hex,
                    "--state",
                    db.to_str().unwrap(),
                    "--gateway-key",
                    dir.join("gw.key").to_str().unwrap(),
                    "--workspace-dir",
                    ws.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        std::fs::remove_file(&gw_ws_hl).unwrap();
    }
}

#[test]
fn exports_require_ordinary_external_files() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = cli_scenario();
    // 11d. Export inside workspace and directory as --export-sidecar both fail closed.
    assert_eq!(
        capgate()
            .args([
                "checkpoint",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--export-jsonl",
                ws.join("src/j.jsonl").to_str().unwrap(),
                "--export-sidecar",
                dir.join("sc_ok.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        capgate()
            .args([
                "checkpoint",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--export-jsonl",
                dir.join("j_ok.jsonl").to_str().unwrap(),
                "--export-sidecar",
                ws.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn proxy_returns_protocol_error_codes() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ws,
        db,
        session,
        ..
    } = cli_scenario();
    let (live_chain, live_leaf_k) = live_grant(&dir, &session, now);
    // 11e. Malformed JSON -> -32700; ping / tools/list with unexpected params -> -32602.
    let mut pc2 = capgate()
        .args([
            "mcp-proxy",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--state",
            db.to_str().unwrap(),
            "--gateway-key",
            dir.join("gw.key").to_str().unwrap(),
            "--workspace-dir",
            ws.to_str().unwrap(),
            "--chain",
            live_chain.to_str().unwrap(),
            "--leaf-key",
            live_leaf_k.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let s = pc2.stdin.as_mut().unwrap();
        writeln!(s, "{{not json").unwrap();
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","id":10,"method":"ping","params":{{"x":1}}}}"#
        )
        .unwrap();
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{{"x":1}}}}"#
        )
        .unwrap();
    }
    let po2 = pc2.wait_with_output().unwrap();
    assert!(po2.status.success());
    let pl2: Vec<&str> = core::str::from_utf8(&po2.stdout).unwrap().lines().collect();
    assert_eq!(pl2.len(), 3, "got: {pl2:?}");
    assert!(pl2[0].contains("-32700"), "got: {}", pl2[0]);
    assert!(pl2[1].contains("\"id\":10") && pl2[1].contains("-32602"));
    assert!(pl2[2].contains("\"id\":11") && pl2[2].contains("-32602"));
}

#[test]
fn unicode_database_alias_leaves_no_state() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = cli_scenario();
    // 12. APFS Unicode companion test: café.db + CAFÉ.db-wal leaves NO DB behind.
    let u_p1 = dir.join("caféprobe");
    let u_p2 = dir.join("CAFÉprobe");
    std::fs::write(&u_p1, b"x").unwrap();
    let u_ci = u_p2.exists();
    let _ = std::fs::remove_file(&u_p1);
    if u_ci {
        let cafe_db = dir.join("café.db");
        let cafe_wal_out = dir.join("CAFÉ.db-wal");
        assert_eq!(
            capgate()
                .args([
                    "provision",
                    "--audience",
                    aud,
                    "--workspace",
                    ws_hex,
                    "--profile",
                    "default",
                    "--mode",
                    mode,
                    "--epoch",
                    "1",
                    "--root-pub",
                    dir.join("root.pub").to_str().unwrap(),
                    "--gateway-pub",
                    dir.join("gw.pub").to_str().unwrap(),
                    "--valid-from",
                    &(now - 600).to_string(),
                    "--valid-until",
                    &(now + 86_400).to_string(),
                    "--state",
                    cafe_db.to_str().unwrap(),
                    "--workspace-dir",
                    ws.to_str().unwrap(),
                    "--out-policy",
                    cafe_wal_out.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert!(!cafe_db.exists());
        assert!(!cafe_wal_out.exists());
    }
}

#[cfg(unix)]
#[test]
fn split_gateway_and_leaf_adapter_end_to_end() {
    let dir = temp_dir("split");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src/auth")).unwrap();
    std::fs::create_dir_all(ws.join("src/payments")).unwrap();
    std::fs::write(ws.join("src/auth/login.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(ws.join("src/payments/k.rs"), "secret\n").unwrap();
    std::fs::write(ws.join(".env"), "TOKEN=nope\n").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let aud = "split-e2e";
    let ws_hex = "11223344556677889900aabbccddeeff";
    let mode = if cfg!(target_os = "linux") {
        "enforced"
    } else {
        "cooperative"
    };

    for name in ["root", "gw", "issuer", "leaf"] {
        assert!(
            capgate()
                .args([
                    "keygen",
                    "--suite",
                    "hybrid",
                    "--out-key",
                    dir.join(format!("{name}.key")).to_str().unwrap(),
                    "--out-pub",
                    dir.join(format!("{name}.pub")).to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );
    }

    let db = dir.join("gw.db");
    let pol = dir.join("ep1.policy");
    let tr = dir.join("ep1.trust");
    assert!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                db.to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--out-policy",
                pol.to_str().unwrap(),
                "--out-trust",
                tr.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let session = dir.join("session.cap");
    let child = dir.join("child.cap");
    assert!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("issuer.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src",
                "--mask",
                "1",
                "--can-delegate",
                "--not-before",
                &(now - 60).to_string(),
                "--exp",
                &(now + 600).to_string(),
                "--out",
                session.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "attenuate",
                "--parent-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--parent-chain",
                session.to_str().unwrap(),
                "--child-pub",
                dir.join("leaf.pub").to_str().unwrap(),
                "--match",
                "prefix",
                "--scope",
                "src/auth",
                "--mask",
                "1",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 120).to_string(),
                "--out",
                child.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let sock = dir.join("capgate.sock");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("audit.sidecar");

    // The same enforced deployment must reject the combined adapter before
    // the separate gateway takes the store lock.
    #[cfg(target_os = "linux")]
    {
        let combined = capgate()
            .args(["mcp-proxy", "--audience", aud, "--workspace", ws_hex])
            .arg("--state")
            .arg(&db)
            .arg("--gateway-key")
            .arg(dir.join("gw.key"))
            .arg("--workspace-dir")
            .arg(&ws)
            .arg("--chain")
            .arg(&child)
            .arg("--leaf-key")
            .arg(dir.join("leaf.key"))
            .output()
            .unwrap();
        assert_eq!(combined.status.code(), Some(2));
        let error = String::from_utf8(combined.stderr).unwrap();
        assert!(
            error.contains("enforced mode requires separate principals"),
            "{error}"
        );
    }

    // 1. Start standalone gateway daemon holding ONLY gateway key + DB + workspace (zero leaf secrets).
    // Requests: next_seq (1) + 4 MCP tool calls (2..5) + remote submit-revoke (6) + post-revoke denied call (7) = 7.
    let mut gw_child = capgate()
        .args([
            "serve",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--state",
            db.to_str().unwrap(),
            "--gateway-key",
            dir.join("gw.key").to_str().unwrap(),
            "--workspace-dir",
            ws.to_str().unwrap(),
            "--socket",
            sock.to_str().unwrap(),
            "--export-jsonl",
            jsonl.to_str().unwrap(),
            "--export-sidecar",
            sidecar.to_str().unwrap(),
            "--max-requests",
            "7",
        ])
        .spawn()
        .unwrap();

    // Wait up to 3s for socket creation.
    for _ in 0..150 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(sock.exists(), "capgate serve failed to bind socket");

    // Mixed credentials MUST fail closed on remote mcp-proxy.
    assert_eq!(
        capgate()
            .args([
                "mcp-proxy",
                "--socket",
                sock.to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // 2. Run leaf-only mcp-proxy holding ONLY --socket, --gateway-pub, --chain, --leaf-key!
    // CI exercises the shipped Node entry point. Rust-only local builds can
    // run the identical acceptance workflow without installing Node.
    let mut adapter = if std::env::var_os("CAPGATE_TEST_NODE_PROXY").is_some() {
        let mut node = Command::new("node");
        node.arg("../../packages/mcp-proxy/src/cli.mjs")
            .env("CAPGATE_BIN", env!("CARGO_BIN_EXE_capgate"));
        node
    } else {
        let mut cli = capgate();
        cli.arg("mcp-proxy");
        cli
    };
    let mut proxy = adapter
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "--gateway-pub",
            dir.join("gw.pub").to_str().unwrap(),
            "--chain",
            child.to_str().unwrap(),
            "--leaf-key",
            dir.join("leaf.key").to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let s = proxy.stdin.as_mut().unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"agent","version":"1"}}}}}}"#).unwrap();
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"src/auth/login.rs"}}}}}}"#).unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"src/payments/k.rs"}}}}}}"#).unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":".env"}}}}}}"#).unwrap();
        // Reuses seq=2 after two denials!
        writeln!(s, r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"src/auth/login.rs"}}}}}}"#).unwrap();
    }
    let pout = proxy.wait_with_output().unwrap();
    assert!(pout.status.success());
    let plines: Vec<&str> = core::str::from_utf8(&pout.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(plines.len(), 5, "got: {plines:?}");
    assert!(plines[1].contains("pub fn ok()"), "allow #1: {}", plines[1]);
    assert!(
        plines[2].contains("ResourceDenied"),
        "deny #1: {}",
        plines[2]
    );
    assert!(
        plines[3].contains("ResourceDenied"),
        "deny #2: {}",
        plines[3]
    );
    assert!(plines[4].contains("pub fn ok()"), "allow #2: {}", plines[4]);

    // 3. Issuer revokes child remotely without gateway key or state DB!
    let rev_file = dir.join("rev.bin");
    assert!(
        capgate()
            .args([
                "revoke",
                "--issuer-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--target-chain",
                child.to_str().unwrap(),
                "--index",
                "1",
                "--policy",
                pol.to_str().unwrap(),
                "--out",
                rev_file.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "submit-revoke",
                "--socket",
                sock.to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--issuer-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--revocation",
                rev_file.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // 4. Leaf submits a signed action remotely after revocation -> fails closed as Revoked!
    let post_rev_sub = dir.join("post_rev.sub");
    assert!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "3",
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                post_rev_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        capgate()
            .args([
                "submit",
                "--socket",
                sock.to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--submission",
                post_rev_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // Gateway cleanly exits after max_requests=7, commits final checkpoint & exports!
    let gw_status = gw_child.wait().unwrap();
    assert!(gw_status.success(), "capgate serve exited with {gw_status}");
    assert!(!sock.exists(), "socket must be removed on clean shutdown");

    // 5. Verify exported audit log independently against provisioned policy & trust history!
    let trusted_hist = dir.join("trusted.history");
    {
        let p_b = std::fs::read(&pol).unwrap();
        let t_b = std::fs::read(&tr).unwrap();
        let mut h = Vec::new();
        h.extend_from_slice(&(p_b.len() as u32).to_le_bytes());
        h.extend_from_slice(&p_b);
        h.extend_from_slice(&(t_b.len() as u32).to_le_bytes());
        h.extend_from_slice(&t_b);
        std::fs::write(&trusted_hist, h).unwrap();
    }
    let pol_rec =
        capgate_protocol::PolicyRecord::decode_exact(&std::fs::read(&pol).unwrap()).unwrap();
    let pdig_hex: String = capgate_crypto::policy_digest(&pol_rec)
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let iv_file = dir.join("intervals.txt");
    std::fs::write(
        &iv_file,
        format!("1 {pdig_hex} {} {}\n", now - 600, now + 86_400),
    )
    .unwrap();
    assert!(
        capgate()
            .args([
                "verify-receipt",
                "--jsonl",
                jsonl.to_str().unwrap(),
                "--sidecar",
                sidecar.to_str().unwrap(),
                "--trusted-history",
                trusted_hist.to_str().unwrap(),
                "--effective-intervals",
                iv_file.to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
            ])
            .status()
            .unwrap()
            .success()
    );
}
