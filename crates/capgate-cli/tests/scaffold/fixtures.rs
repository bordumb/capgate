use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) fn temp_dir(label: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("capgate-cli-{label}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(super) fn capgate() -> Command {
    Command::new(env!("CARGO_BIN_EXE_capgate"))
}

pub(super) fn live_grant(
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
pub(super) struct CliScenario {
    pub(super) now: u64,
    pub(super) aud: &'static str,
    pub(super) ws_hex: &'static str,
    pub(super) mode: &'static str,
    pub(super) dir: std::path::PathBuf,
    pub(super) ws: std::path::PathBuf,
    pub(super) db: std::path::PathBuf,
    pub(super) pol: std::path::PathBuf,
    pub(super) trusted_hist: std::path::PathBuf,
    pub(super) session: std::path::PathBuf,
    pub(super) child: std::path::PathBuf,
    pub(super) jsonl: std::path::PathBuf,
    pub(super) sidecar: std::path::PathBuf,
    pub(super) anchor: std::path::PathBuf,
    pub(super) rev: std::path::PathBuf,
    pub(super) intervals_file: std::path::PathBuf,
}

pub(super) fn keypair(dir: &std::path::Path, name: &str) {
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

pub(super) fn keyed() -> CliScenario {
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
    keypair(&dir, "root");
    keypair(&dir, "gw");

    let db = dir.join("capgate.db");
    let pol = dir.join("policy.bin");
    let trusted_hist = dir.join("trusted_history.bin");
    let session = dir.join("session.cap");
    let child = dir.join("child.cap");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let rev = dir.join("rev.bin");
    let intervals_file = dir.join("intervals.txt");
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

pub(super) fn provisioned() -> CliScenario {
    let fixture = keyed();
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        ref dir,
        ref ws,
        ref db,
        ref pol,
        ..
    } = fixture;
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
    fixture
}

pub(super) fn granted() -> CliScenario {
    let fixture = provisioned();
    let CliScenario {
        now,
        aud,
        ws_hex,
        ref dir,
        ref session,
        ref child,
        ..
    } = fixture;
    keypair(dir, "issuer");
    keypair(dir, "leaf");
    // Grant src -> attenuate src/auth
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

    fixture
}

pub(super) fn signed_revocation(fixture: &CliScenario) {
    let CliScenario {
        dir,
        child,
        pol,
        rev,
        ..
    } = fixture;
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
}

pub(super) fn exported() -> CliScenario {
    let fixture = granted();
    let CliScenario {
        ref dir,
        ref child,
        ref pol,
        aud,
        ws_hex,
        ref ws,
        ref db,
        ref jsonl,
        ref sidecar,
        ..
    } = fixture;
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

    fixture
}

pub(super) fn audited() -> CliScenario {
    let fixture = exported();
    let CliScenario {
        now,
        aud,
        ws_hex,
        ref dir,
        ref ws,
        ref db,
        ref pol,
        ref trusted_hist,
        ref child,
        ref jsonl,
        ref sidecar,
        ref anchor,
        ref rev,
        ref intervals_file,
        ..
    } = fixture;
    // Build an independent trusted-history sidecar from provisioned policy/trust files.
    let trust = dir.join("trust.bin");
    {
        let p_bytes = std::fs::read(pol).unwrap();
        let t_bytes = std::fs::read(&trust).unwrap();
        let mut buf = Vec::new();
        buf.extend_from_slice(&(p_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&p_bytes);
        buf.extend_from_slice(&(t_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&t_bytes);
        std::fs::write(trusted_hist, buf).unwrap();
    }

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
    signed_revocation(&fixture);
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
    let policy_raw = std::fs::read(dir.join("policy.bin")).unwrap();
    let policy_rec = capgate_protocol::PolicyRecord::decode_exact(&policy_raw).unwrap();
    let pol_hex: String =
        capgate_protocol::to_hex(capgate_crypto::policy_digest(&policy_rec).as_bytes());
    std::fs::write(
        intervals_file,
        format!("1 {pol_hex} {} {}\n", now - 600, now + 86_400),
    )
    .unwrap();
    fixture
}
