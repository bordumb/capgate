//! Provision, act, export and verify, as an outside Rust program would.

use super::*;

#[test]
fn public_workflow_and_independent_replay() {
    let f = Fixture::new();
    let reopen = opening();
    let mut config = f.config();
    let jsonl = f.dir.join("audit");
    let sidecar = f.dir.join("sidecar");
    let anchor = f.dir.join("anchor");
    config.exports = Some(ExportPaths {
        jsonl: &jsonl,
        sidecar: &sidecar,
    });
    let submit = |kind, bytes: Vec<u8>| {
        let input = f.dir.join("request");
        write_artifact(&input, Artifact::Submission(&bytes), &[]).unwrap();
        let report = config
            .submit_file(kind, &input, load_secret_key, |_| {})
            .unwrap();
        report.checkpoint.unwrap();
        assert!(report.export.unwrap().is_some());
        report.receipt
    };
    let allowed = submit(RequestKind::Action, f.action(1, "src/data"));
    assert_eq!(allowed.decision.decision, DecisionKind::Allow);
    assert_eq!(allowed.outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(allowed.output.unwrap(), b"hello");
    let denied = submit(RequestKind::Action, f.action(2, "src/other"));
    assert_eq!(denied.decision.reason, ReasonCode::ResourceDenied);
    assert_eq!(denied.outcome, None);
    assert_eq!(
        submit(RequestKind::Revoke, f.revoke()).decision.decision,
        DecisionKind::RevokedAck
    );
    assert_eq!(
        submit(RequestKind::Action, f.action(2, "src/data"))
            .decision
            .reason,
        ReasonCode::Revoked
    );

    let cp = config.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);
    assert_eq!(
        fs::read_to_string(&anchor).unwrap(),
        format!("{} {}\n", cp.index, to_hex(&cp.hash))
    );
    let history = f.dir.join("history");
    let windows = f.dir.join("windows");
    let mut bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &history,
        effective_intervals: &windows,
        anchor: Some(&anchor),
    };
    let requirements = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let report = bundle.verify(&config.deployment, requirements).unwrap();
    assert!(report.anchored);
    assert_eq!(report.head_hash, cp.hash);
    assert_eq!(
        (
            report.allowed_count,
            report.denied_count,
            report.revoked_count,
            report.succeeded_count
        ),
        (1, 2, 1, 1)
    );
    bundle.anchor = None;
    assert!(bundle.verify(&config.deployment, requirements).is_err());
    bundle.anchor = Some(&anchor);
    let absent = f.dir.join("absent");
    bundle.trusted_history = &absent;
    let err = bundle.verify(&config.deployment, requirements).unwrap_err();
    use std::error::Error as _;
    assert!(matches!(
        &err,
        capgate_sdk::SdkError::EvidenceSource {
            label: "history.bin",
            ..
        }
    ));
    assert_eq!(
        err.source()
            .unwrap()
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    bundle.trusted_history = &history;
    bundle.effective_intervals = &absent;
    assert!(bundle.verify(&config.deployment, requirements).is_err());
    bundle.effective_intervals = &windows;
    // A valid sidecar from a different deployment authority is not an independent pin.
    let other = Fixture::new();
    let other_history = other.dir.join("history");
    bundle.trusted_history = &other_history;
    let err = bundle.verify(&config.deployment, requirements).unwrap_err();
    assert!(matches!(
        err,
        capgate_sdk::SdkError::HistoryMismatch { epoch: 1 }
    ));
    bundle.trusted_history = &history;
    let audit = fs::read(&jsonl).unwrap();
    fs::write(&jsonl, &audit[..audit.len() - 1]).unwrap();
    assert!(bundle.verify(&config.deployment, requirements).is_err());
    fs::write(&jsonl, audit).unwrap();
    fs::write(&sidecar, [1, 0, 0]).unwrap();
    assert!(bundle.verify(&config.deployment, requirements).is_err());
}

#[test]
fn failed_export_retains_the_committed_action_and_outcome() {
    let f = Fixture::new();
    let _reopen = opening();
    let mut config = f.config();
    let jsonl = f.dir.join("audit");
    let sidecar = f.dir.join("sidecar");
    config.exports = Some(ExportPaths {
        jsonl: &jsonl,
        sidecar: &sidecar,
    });
    let input = f.dir.join("signed");
    let bytes = f.action(1, "src/data");
    write_artifact(&input, Artifact::Submission(&bytes), &[]).unwrap();
    let mut observed = None;
    let report = config
        .submit_file(RequestKind::Action, &input, load_secret_key, |receipt| {
            observed = Some(receipt.auth_receipt_id);
            // Invalidate a destination after preflight and commit, before publication.
            fs::create_dir(&sidecar).unwrap();
        })
        .unwrap();
    assert_eq!(observed, Some(report.receipt.auth_receipt_id));
    assert_eq!(report.receipt.decision.decision, DecisionKind::Allow);
    assert_eq!(report.receipt.outcome, Some(ExecOutcome::Succeeded));
    report.checkpoint.unwrap();
    assert!(report.export.is_err());
}

#[test]
fn invalid_exports_cannot_trigger_recovery() {
    let f = Fixture::new();
    let _reopen = opening();
    let mut config = f.config();
    let bytes = f.action(1, "src/data");
    {
        let mut gw = config.open(load_secret_key).unwrap();
        assert_eq!(
            gw.authorize_action_tx(&bytes).unwrap().1.decision,
            DecisionKind::Allow
        );
        // Simulate interruption between authorization and claiming the attempt.
    }
    let bad = f.dir.join("invalid");
    write_artifact(&bad, Artifact::Submission(b"unrelated data"), &[]).unwrap();
    let jsonl = f.dir.join("audit");
    config.exports = Some(ExportPaths {
        jsonl: &jsonl,
        sidecar: &bad,
    });
    assert!(config.open(load_secret_key).is_err());
    {
        let store = StateStore::open_existing(&f.state, &config.deployment).unwrap();
        assert!(store.has_incomplete_attempts().unwrap());
        assert_eq!(store.load_log_records().unwrap().len(), 1);
    }
    assert_eq!(fs::read(&bad).unwrap(), b"unrelated data");
    config.exports = None;
    let mut gw = config.open(load_secret_key).unwrap();
    assert!(!gw.store().has_incomplete_attempts().unwrap());
    assert_eq!(gw.store().load_log_records().unwrap().len(), 2);
    gw.finalize_checkpoint_or_halt().unwrap();
    assert!(gw.submit_action(&bytes).unwrap().replayed);
}

#[test]
fn mcp_session_uses_caller_signing_and_resumes_the_stream() {
    let f = Fixture::new();
    let _reopen = opening();
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/data"}}}"#,
        "\n",
    );
    for _ in 0..2 {
        let session = McpSession::local(
            &f.config(),
            &f.dir.join("chain"),
            &f.dir.join("leaf"),
            None,
            load_secret_key,
        )
        .unwrap();
        let mut output = Vec::new();
        session
            .run(input.as_bytes(), &mut output, sign_typed_action)
            .unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("-32002"));
        assert!(lines[2].contains("hello"), "{output}");
    }
}

#[test]
fn same_signed_requests_match_cli_on_equivalent_state() {
    use std::process::Command;
    let f = Fixture::new();
    let run = |command: &str, args: &[&str]| {
        crate::process::run(
            Command::new(env!("CARGO_BIN_EXE_capgate"))
                .current_dir(&f.dir)
                .args([
                    command,
                    "--audience",
                    "consumer",
                    "--workspace",
                    &"41".repeat(16),
                    "--state",
                    "cli.db",
                    "--workspace-dir",
                    "workspace",
                ])
                .args(args),
        )
        .unwrap()
    };
    let provision = run(
        "provision",
        &[
            "--profile",
            "ed25519",
            "--mode",
            "cooperative",
            "--epoch",
            "1",
            "--root-pub",
            "root.pub",
            "--gateway-pub",
            "gateway.pub",
            "--valid-from",
            &(f.now - 600).to_string(),
            "--valid-until",
            &(f.now + 86400).to_string(),
            "--out-policy",
            "cli.policy",
            "--out-trust",
            "cli.trust",
        ],
    );
    assert!(provision.status.success(), "{:?}", provision.stderr);
    for name in ["policy", "trust"] {
        assert_eq!(
            fs::read(f.dir.join(name)).unwrap(),
            fs::read(f.dir.join(format!("cli.{name}"))).unwrap()
        );
    }
    let config = f.config();
    let input = f.dir.join("signed");
    for (kind, bytes) in [
        (RequestKind::Action, f.action(1, "src/data")),
        (RequestKind::Action, f.action(2, "src/other")),
        (RequestKind::Revoke, f.revoke()),
        (RequestKind::Action, f.action(2, "src/data")),
    ] {
        write_artifact(&input, Artifact::Submission(&bytes), &[]).unwrap();
        let report = {
            let _reopen = opening();
            config
                .submit_file(kind, &input, load_secret_key, |_| {})
                .unwrap()
        };
        report.checkpoint.unwrap();
        report.export.unwrap();
        let receipt = report.receipt;
        let (cmd, flag) = match kind {
            RequestKind::Action => ("submit", "--submission"),
            RequestKind::Revoke => ("submit-revoke", "--revocation"),
        };
        let cli = run(cmd, &["--gateway-key", "gateway", flag, "signed"]);
        assert_eq!(
            cli.status.success(),
            receipt.decision.decision != DecisionKind::Deny
        );
        let stdout = String::from_utf8(cli.stdout).unwrap();
        let (line, id) = stdout.trim_end().split_once(" receipt_id=").unwrap();
        let mut expected = format!(
            "decision={:?} reason={:?} replayed={}",
            receipt.decision.decision, receipt.decision.reason, receipt.replayed
        );
        if kind == RequestKind::Action {
            expected.push_str(&format!(" outcome={:?}", receipt.outcome));
        }
        assert_eq!(line, expected);
        assert_eq!(capgate_protocol::parse_lower_hex(id).unwrap().len(), 16);
    }
}

#[test]
fn action_stream_preserves_sequence_across_denials_and_advances_on_allows() {
    let f = Fixture::new();
    let reopen = opening();
    let config = GatewayConfig {
        deployment: f.epoch.policy().deployment.clone(),
        state: &f.state,
        gateway_key: &f.dir.join("gateway"),
        workspace: &f.workspace,
        exports: None,
    };
    let mut gw = config.open(load_secret_key).unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&f.chain).unwrap();
    let mut stream = capgate_sdk::ActionStream::new(chain, &f.leaf, 1).unwrap();
    assert_eq!(stream.next_seq(), Some(1));

    // 1. Allowed read at seq=1 advances next_seq -> 2.
    let ok_call = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
        None,
    )
    .unwrap();
    let sub1 = stream
        .sign_next(f.epoch.policy(), f.now, ok_call.clone())
        .unwrap();
    let res1 = gw.submit_action(&sub1).unwrap();
    assert_eq!(res1.decision.decision, DecisionKind::Allow);
    stream.observe_decision(&res1.decision);
    assert_eq!(stream.next_seq(), Some(2));

    // 2. Denied read at seq=2 keeps next_seq == 2.
    let bad_call = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/other").unwrap(),
        None,
    )
    .unwrap();
    let sub2_deny = stream.sign_next(f.epoch.policy(), f.now, bad_call).unwrap();
    let res2_deny = gw.submit_action(&sub2_deny).unwrap();
    assert_eq!(res2_deny.decision.decision, DecisionKind::Deny);
    assert_eq!(res2_deny.decision.reason, ReasonCode::ResourceDenied);
    stream.observe_decision(&res2_deny.decision);
    assert_eq!(stream.next_seq(), Some(2));

    // 3. Subsequent allowed read automatically reuses seq=2 with a fresh action_id and succeeds!
    let sub2_allow = stream.sign_next(f.epoch.policy(), f.now, ok_call).unwrap();
    let res2_allow = gw.submit_action(&sub2_allow).unwrap();
    assert_eq!(res2_allow.decision.decision, DecisionKind::Allow);
    stream.observe_decision(&res2_allow.decision);
    assert_eq!(stream.next_seq(), Some(3));
    drop(reopen);
}

#[cfg(unix)]
#[test]
fn sdk_caller_client_and_audit_submission_metadata_work_without_cli_subprocesses() {
    let f = Fixture::scoped(MatchMode::Exact, "src/data", 5);
    let sock_dir = PathBuf::from(format!(
        "/tmp/cg-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&sock_dir)
            .unwrap();
    }
    let sock = sock_dir.join("s.sock");
    let jsonl = f.dir.join("sdk-audit.jsonl");
    let sidecar = f.dir.join("sdk-sidecar.bin");
    let anchor = f.dir.join("sdk-anchor.txt");

    let mut gw = {
        let _guard = opening();
        let cfg = GatewayConfig {
            deployment: f.epoch.policy().deployment.clone(),
            state: &f.state,
            gateway_key: &f.dir.join("gateway"),
            workspace: &f.workspace,
            exports: None,
        };
        cfg.open(load_secret_key).unwrap()
    };
    let server = capgate_runtime::GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
    let srv_thread = std::thread::spawn(move || {
        let count = server.serve(&mut gw, Some(3)).unwrap();
        drop(server);
        drop(gw);
        count
    });

    let gw_pub = capgate_sdk::load_public_key(&f.dir.join("gateway.pub")).unwrap();
    let mut client = capgate_sdk::CallerClient::connect(&sock, &gw_pub, &f.leaf).unwrap();
    let start_seq = client.next_seq(&f.chain).unwrap();
    assert_eq!(start_seq, 1);

    let chain = capgate_protocol::DelegationChain::decode_exact(&f.chain).unwrap();
    let mut stream = capgate_sdk::ActionStream::new(chain, &f.leaf, start_seq).unwrap();
    let payload_str = "pure-rust-sdk-write-v1";
    let write_call = TypedToolCall::new(
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
        Some(payload_str.into()),
    )
    .unwrap();
    let signed_sub = stream
        .sign_next(client.policy(), f.now, write_call)
        .unwrap();
    let res = client.submit_action(&signed_sub).unwrap();
    assert_eq!(res.decision.decision, DecisionKind::Allow);
    assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
    stream.observe_decision(&res.decision);
    assert_eq!(stream.next_seq(), Some(2));

    let rev_bytes = sign_revoke_submission(&f.chain, 1, &f.issuer, client.policy(), f.now).unwrap();
    let mut issuer_client = capgate_sdk::CallerClient::connect(&sock, &gw_pub, &f.issuer).unwrap();
    let rev_res = issuer_client.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);
    assert_eq!(srv_thread.join().unwrap(), 3);

    let reopen = opening();
    let cfg = GatewayConfig {
        deployment: f.epoch.policy().deployment.clone(),
        state: &f.state,
        gateway_key: &f.dir.join("gateway"),
        workspace: &f.workspace,
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);

    let inv = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &f.dir.join("history"),
        effective_intervals: &f.dir.join("windows"),
        anchor: Some(&anchor),
    }
    .investigate(
        &f.epoch.policy().deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
        Default::default(),
    )
    .unwrap();

    let act = inv.action(res.auth_receipt_id).unwrap();
    assert_eq!(act.action_seq(), 1);
    assert_eq!(act.issued_at(), f.now);
    assert_eq!(act.pop_signature_len(), 64);
    assert_eq!(
        act.submission_sha512(),
        &capgate_crypto::raw_sha512(&signed_sub)
    );
    assert_eq!(
        act.write_content_sha512(),
        Some(&capgate_crypto::raw_sha512(payload_str.as_bytes()))
    );
    assert_eq!(
        inv.verified_action_submission(res.auth_receipt_id),
        Some(signed_sub.as_slice())
    );
    let _ = fs::remove_dir_all(&sock_dir);
}
