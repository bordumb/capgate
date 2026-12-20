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

#[test]
fn full_cli_acceptance_workflow() {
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
    let mode = if cfg!(target_os = "linux") {
        "enforced"
    } else {
        "cooperative"
    };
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
        ])
        .status()
        .unwrap();
    assert!(st.success(), "provision");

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
            sidecar.to_str().unwrap(),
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

    // Negative CLI checks from Codex review:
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
    // 2. --check-host-claim fails closed
    assert_eq!(
        capgate()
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
                "--check-host-claim",
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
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
    // 4. CRLF or uppercase hex in JSONL rejected
    let crlf_jsonl = dir.join("crlf.jsonl");
    let orig_jsonl = std::fs::read_to_string(&jsonl).unwrap();
    std::fs::write(&crlf_jsonl, orig_jsonl.replace('\n', "\r\n")).unwrap();
    assert_eq!(
        capgate()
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
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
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
