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
