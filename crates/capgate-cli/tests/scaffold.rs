#[path = "scaffold/evidence.rs"]
mod evidence;
#[path = "scaffold/fixtures.rs"]
mod fixtures;
#[path = "scaffold/flags.rs"]
mod flags;
#[path = "scaffold/paths.rs"]
mod paths;
#[path = "scaffold/proxy.rs"]
mod proxy;

use fixtures::*;

use std::process::Command;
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

    // Start standalone gateway daemon holding ONLY gateway key + DB + workspace (zero leaf secrets).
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

    // Run leaf-only mcp-proxy holding ONLY --socket, --gateway-pub, --chain, --leaf-key!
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

    // Issuer revokes child remotely without gateway key or state DB!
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

    // Leaf submits a signed action remotely after revocation -> fails closed as Revoked!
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

    // Verify exported audit log independently against provisioned policy & trust history!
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
    let pdig_hex: String =
        capgate_protocol::to_hex(capgate_crypto::policy_digest(&pol_rec).as_bytes());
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

#[test]
fn cli_schema_v2_carve_out_quota_cas_and_audit_effect_workflow() {
    let dir = temp_dir("v2cli");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/.env"), "SECRET=1\n").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let aud = "cli-v2";
    let ws_hex = "223344556677889900aabbccddeeff11";
    let mode = if cfg!(target_os = "linux") {
        "enforced"
    } else {
        "cooperative"
    };

    for name in ["root", "gw", "leaf"] {
        assert!(
            capgate()
                .args([
                    "keygen",
                    "--suite",
                    "ed25519",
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
                "ed25519",
                "--mode",
                mode,
                "--schema",
                "2",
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

    let grant_cap = dir.join("leaf.cap");
    assert!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("leaf.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src",
                "--exclude-exact",
                "src/.env",
                "--quota",
                "0:1:2",
                "--quota",
                "1:32:32",
                "--ops",
                "write_file",
                "--not-before",
                &(now - 60).to_string(),
                "--exp",
                &(now + 600).to_string(),
                "--out",
                grant_cap.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let body_file = dir.join("payload.bin");
    let raw_payload = b"\xff\x00binary-v2-payload";
    std::fs::write(&body_file, raw_payload).unwrap();
    let sub1 = dir.join("sub1.bin");
    assert!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                grant_cap.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--tool",
                "write_file",
                "--path",
                "src/artifact.bin",
                "--expected-pre-state",
                "absent",
                "--body-file",
                body_file.to_str().unwrap(),
                "--out",
                sub1.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let incident = dir.join("incident");
    std::fs::create_dir_all(&incident).unwrap();
    let jsonl = incident.join("audit.jsonl");
    let sidecar = incident.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");

    let submit_out = capgate()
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
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        submit_out.status.success(),
        "{}",
        String::from_utf8_lossy(&submit_out.stderr)
    );
    let receipt_json: serde_json::Value = serde_json::from_slice(&submit_out.stdout).unwrap();
    let receipt_hex = receipt_json["receipt_id"].as_str().unwrap();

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

    let custody = dir.join("custody");
    assert!(
        capgate()
            .args([
                "custody",
                "init",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--policy",
                pol.to_str().unwrap(),
                "--trust",
                tr.to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--anchor",
                anchor.to_str().unwrap(),
                "--out",
                custody.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let vr_out = capgate()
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
            custody.join("history.bin").to_str().unwrap(),
            "--effective-intervals",
            custody.join("intervals.txt").to_str().unwrap(),
            "--anchor",
            custody.join("anchor").to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(vr_out.status.success());
    let vr_json: serde_json::Value = serde_json::from_slice(&vr_out.stdout).unwrap();
    assert_eq!(
        vr_json["quota_completeness_certified"],
        serde_json::json!(true)
    );
    let pools = vr_json["quota_pools"].as_array().unwrap();
    assert_eq!(pools.len(), 1);
    assert_eq!(
        pools[0]["settled"],
        serde_json::json!([1, raw_payload.len()])
    );
    assert_eq!(pools[0]["ceiling"], serde_json::json!([2, 32]));

    let explain_out = capgate()
        .args([
            "audit",
            "explain",
            incident.to_str().unwrap(),
            "--trust",
            custody.to_str().unwrap(),
            "--effect-for",
            receipt_hex,
            "--effect",
            ws.join("src/artifact.bin").to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        explain_out.status.success(),
        "{}",
        String::from_utf8_lossy(&explain_out.stderr)
    );
    let exp_json: serde_json::Value = serde_json::from_slice(&explain_out.stdout).unwrap();
    assert_eq!(exp_json["coverage"]["effects_verified"], 1);
}
