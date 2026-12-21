use super::*;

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
    } = granted();
    // mcp-proxy preserves request id=3 & returns -32601 for unknown method, rejects duplicate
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
    } = granted();
    let (live_chain, live_leaf_k) = live_grant(&dir, &session, now);
    // Durable seq resume on mcp-proxy restart (fresh grant, 1st run consumes seq=1, 2nd run resumes seq=2).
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
    } = granted();
    let (live_chain, live_leaf_k) = live_grant(&dir, &session, now);
    // Malformed notifications/initialized dropped silently (no reply, no advance),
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
    } = granted();
    let (live_chain, live_leaf_k) = live_grant(&dir, &session, now);
    // Malformed JSON -> -32700; ping / tools/list with unexpected params -> -32602.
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
fn multiplexed_proxy_isolates_multiple_principals_on_one_stdio_pipe() {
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
    } = granted();
    std::fs::write(ws.join("src/payments/k.rs"), "pay-ok").unwrap();

    // Principal alpha: src/auth (read_file)
    let (alpha_chain, alpha_key) = live_grant(&dir, &session, now);
    // Principal beta: src/payments (read_file) under the same issuer session (`src`)
    keypair(&dir, "beta_leaf");
    let beta_chain = dir.join("beta.cap");
    assert!(
        capgate()
            .args([
                "attenuate",
                "--parent-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--parent-chain",
                session.to_str().unwrap(),
                "--child-pub",
                dir.join("beta_leaf.pub").to_str().unwrap(),
                "--match",
                "prefix",
                "--scope",
                "src/payments",
                "--ops",
                "read_file",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 120).to_string(),
                "--out",
                beta_chain.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let alpha_spec = format!("alpha={}:{}", alpha_chain.display(), alpha_key.display());
    let beta_spec = format!(
        "beta={}:{}",
        beta_chain.display(),
        dir.join("beta_leaf.key").display()
    );

    let run_batch = |calls: &[&str]| -> Vec<String> {
        let mut child = capgate()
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
                "--principal",
                &alpha_spec,
                "--principal",
                &beta_spec,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let s = child.stdin.as_mut().unwrap();
            writeln!(s, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"mux","version":"1"}}}}}}"#).unwrap();
            writeln!(
                s,
                r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
            )
            .unwrap();
            for line in calls {
                writeln!(s, "{line}").unwrap();
            }
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "mux stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    };

    let lines = run_batch(&[
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"principal":"alpha","path":"src/auth/login.rs"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"principal":"alpha","path":"src/payments/k.rs"}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"principal":"beta","path":"src/payments/k.rs"}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_file","arguments":{"principal":"ghost","path":"src/auth/login.rs"}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/auth/login.rs"}}}"#,
    ]);
    assert_eq!(lines.len(), 7, "got: {lines:?}");
    assert!(lines[1].contains("\"principal\""));
    assert!(lines[2].contains("\"text\":\"ok\""));
    assert!(lines[3].contains("ResourceDenied"));
    assert!(lines[4].contains("\"text\":\"pay-ok\""));
    assert!(lines[5].contains("-32602") && lines[5].contains("unknown principal"));
    assert!(lines[6].contains("-32602"));

    // Revoke alpha only; verify beta continues succeeding on the multiplexed proxy!
    let rev_alpha = dir.join("rev_alpha.bin");
    assert!(
        capgate()
            .args([
                "revoke",
                "--issuer-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--target-chain",
                alpha_chain.to_str().unwrap(),
                "--index",
                "1",
                "--policy",
                pol.to_str().unwrap(),
                "--out",
                rev_alpha.to_str().unwrap(),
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
                rev_alpha.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let after_rev = run_batch(&[
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"principal":"alpha","path":"src/auth/login.rs"}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"principal":"beta","path":"src/payments/k.rs"}}}"#,
    ]);
    assert!(after_rev[1].contains("Revoked"), "got: {:?}", after_rev);
    assert!(
        after_rev[2].contains("\"text\":\"pay-ok\""),
        "got: {:?}",
        after_rev
    );
}

#[test]
fn multi_chain_keyring_routes_disjoint_scopes_and_enforces_local_exclusions() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ws,
        db,
        session,
        ..
    } = granted();
    std::fs::create_dir_all(ws.join("src/docs")).unwrap();
    std::fs::write(ws.join("src/docs/CHANGELOG.md"), "notes-v1").unwrap();
    std::fs::write(ws.join("src/auth/canary.env"), "CANARY=1").unwrap();

    keypair(&dir, "kr_leaf");
    let g_auth = dir.join("kr_auth.cap");
    let g_docs = dir.join("kr_docs.cap");
    assert!(
        capgate()
            .args([
                "attenuate",
                "--parent-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--parent-chain",
                session.to_str().unwrap(),
                "--child-pub",
                dir.join("kr_leaf.pub").to_str().unwrap(),
                "--match",
                "prefix",
                "--scope",
                "src/auth",
                "--ops",
                "read_file",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 120).to_string(),
                "--out",
                g_auth.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("kr_leaf.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "exact",
                "--scope",
                "src/docs/CHANGELOG.md",
                "--ops",
                "read_file,write_file",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 120).to_string(),
                "--out",
                g_docs.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let mut child = capgate()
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
            g_auth.to_str().unwrap(),
            "--chain",
            g_docs.to_str().unwrap(),
            "--leaf-key",
            dir.join("kr_leaf.key").to_str().unwrap(),
            "--exclude-exact",
            "src/auth/canary.env",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let s = child.stdin.as_mut().unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"kr","version":"1"}}}}}}"#).unwrap();
        writeln!(
            s,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"src/auth/login.rs"}}}}}}"#).unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"write_file","arguments":{{"path":"src/docs/CHANGELOG.md","content":"notes-v2"}}}}}}"#).unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"src/auth/canary.env"}}}}}}"#).unwrap();
        writeln!(s, r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"src/payments/k.rs"}}}}}}"#).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = core::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines.len(), 5, "got: {lines:?}");
    assert!(lines[1].contains("\"text\":\"ok\""));
    assert!(lines[2].contains("\"text\":\"ok\""));
    assert!(lines[3].contains("LocalKeyringPolicy") && lines[3].contains("excluded"));
    assert!(lines[4].contains("LocalKeyringPolicy") && lines[4].contains("no capability chain"));
}
