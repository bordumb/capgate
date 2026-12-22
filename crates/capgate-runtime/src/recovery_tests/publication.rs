use super::*;

mod lifecycle;

thread_local! {
    pub(crate) static BREAK_EXPORT: Cell<bool> = const { Cell::new(false) };
    pub(crate) static DROP_REPLY: Cell<bool> = const { Cell::new(false) };
    pub(crate) static LEGACY: Cell<bool> = const { Cell::new(false) };
}

struct FaultGuard;

impl FaultGuard {
    fn arm(fault: Fault) -> Self {
        BREAK_EXPORT.set(matches!(fault, Fault::Publication));
        DROP_REPLY.set(matches!(fault, Fault::Loss));
        LEGACY.set(matches!(fault, Fault::OldServer));
        Self
    }
}

impl Drop for FaultGuard {
    fn drop(&mut self) {
        BREAK_EXPORT.set(false);
        DROP_REPLY.set(false);
        LEGACY.set(false);
    }
}

struct StopGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for StopGuard<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn serve_one<T>(
    server: &GatewayServer,
    gw: &mut Gateway,
    fault: Fault,
    invoke: impl FnOnce() -> T,
) -> T {
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let _fault = FaultGuard::arm(fault);
            server.serve_until_stopped(gw, 1, &stop).unwrap()
        });
        let out = {
            let _stop = StopGuard(&stop);
            invoke()
        };
        assert_eq!(handle.join().unwrap(), 1);
        out
    })
}

fn key(path: &Path) -> Result<KeyPair, CryptoError> {
    KeyPair::from_secret_bytes(&fs::read(path).unwrap())
}

fn check_recovery(dir: &Path, receipt: Option<&ActionResult>) {
    let output = dir.join("ws/output");
    assert_eq!(fs::read(&output).unwrap(), b"effect");
    fs::write(&output, b"sentinel").unwrap();
    if dir.join("side").is_dir() {
        fs::remove_dir(dir.join("side")).unwrap();
    }
    let mut gw = open(dir);
    gw.export_bundle(&dir.join("log"), &dir.join("side"))
        .unwrap();
    gw.recover_incomplete().unwrap();
    gw.finalize_checkpoint_or_halt().unwrap();
    let retry = gw
        .submit_action(&fs::read(dir.join("request")).unwrap())
        .unwrap();
    assert!(retry.replayed);
    assert_eq!(retry.outcome, Some(ExecOutcome::Succeeded));
    assert!(retry.output.is_none());
    if let Some(receipt) = receipt {
        assert_eq!(receipt.decision.decision, DecisionKind::Allow);
        assert_eq!(receipt.outcome, Some(ExecOutcome::Succeeded));
        assert_eq!(retry.auth_receipt_id, receipt.auth_receipt_id);
        assert_eq!(
            retry.decision.encode_payload(),
            receipt.decision.encode_payload()
        );
    }
    assert_eq!(fs::read(output).unwrap(), b"sentinel");
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_write_distinguishes_preflight_and_failed_publication() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    setup(&dir, 300);
    let config = GatewayConfig {
        state: &dir.join("db"),
        workspace: &dir.join("ws"),
        deployment: deployment(),
        gateway_key: &dir.join("key"),
        exports: Some(ExportPaths {
            jsonl: &dir.join("log"),
            sidecar: &dir.join("side"),
        }),
    };
    fs::create_dir(dir.join("side")).unwrap();
    assert!(matches!(
        config.submit_file(RequestKind::Action, &dir.join("request"), key, |_| panic!()),
        Err(RuntimeError::ExportPreflight(_))
    ));
    assert!(!dir.join("ws/output").exists());
    fs::remove_dir(dir.join("side")).unwrap();
    let report = config
        .submit_file(RequestKind::Action, &dir.join("request"), key, |_| {
            fs::create_dir(dir.join("side")).unwrap();
        })
        .unwrap();
    report.checkpoint.unwrap();
    assert!(report.export.is_err());
    check_recovery(&dir, Some(&report.receipt));
}

#[derive(Clone, Copy)]
enum Fault {
    Publication,
    Loss,
    OldServer,
    InterruptedOutcome,
    Preflight,
    None,
}

fn socket_request<T>(
    dir: &Path,
    fault: Fault,
    invoke: impl FnOnce(&Path, &capgate_protocol::EncodedKey, &KeyPair) -> T,
) -> T {
    let mut gw = open(dir);
    if matches!(fault, Fault::InterruptedOutcome) {
        interrupt_outcome(&mut gw);
    }
    let socket = dir.join("s");
    let server = GatewayServer::bind(
        &gw,
        &socket,
        0o600,
        Some(ServerExportConfig {
            jsonl_path: dir.join("log"),
            sidecar_path: dir.join("side"),
        }),
    )
    .unwrap();
    let gateway = key(&dir.join("key")).unwrap().public_key();
    let leaf = key(&dir.join("leaf")).unwrap();
    if matches!(fault, Fault::Preflight) {
        fs::create_dir(dir.join("side")).unwrap();
    }
    serve_one(&server, &mut gw, fault, || invoke(&socket, &gateway, &leaf))
}

#[test]
fn socket_preserves_committed_write_on_publication_failure() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let result = socket_request(&dir, Fault::Publication, |s, g, l| {
        GatewayClient::connect(s, g, l).unwrap().submit_action(&sub)
    });
    let Err(RuntimeError::CommittedExport { receipt, .. }) = result else {
        panic!("{result:?}")
    };
    check_recovery(&dir, Some(&receipt));
}

fn sign(
    chain: &DelegationChain,
    leaf: &KeyPair,
    policy: &PolicyRecord,
    seq: u64,
    _now: u64,
    call: capgate_protocol::TypedToolCall,
) -> Result<Vec<u8>, RuntimeError> {
    let grant = chain.hops()[0].body();
    Ok(build_action_submission(
        chain.raw(),
        chain,
        leaf,
        &policy.deployment,
        *capgate_crypto::policy_digest(policy).as_bytes(),
        grant.chain_id,
        seq,
        ObjectId::from_bytes([4; 16])?,
        grant.not_before + 30,
        call.try_into()?,
    ))
}

const WRITE:&[u8]=br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"output","content":"effect"}}}
"#;

#[test]
fn mcp_write_preserves_publication_failure() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    setup(&dir, 300);
    let mut out = Vec::new();
    let result = socket_request(&dir, Fault::Publication, |s, g, l| {
        let chain = DelegationChain::decode_exact(&fs::read(dir.join("chain")).unwrap()).unwrap();
        McpSession::remote(s, g, l, chain, Some(1))
            .unwrap()
            .run(WRITE, &mut out, sign)
    });
    let response = String::from_utf8(out).unwrap();
    let Err(RuntimeError::CommittedExport { receipt, .. }) = result else {
        panic!("{result:?} {response}")
    };
    assert!(response.contains(&format!(
        r#""receipt_id":"{}""#,
        capgate_protocol::to_hex(receipt.auth_receipt_id.as_bytes())
    )));
    assert!(response.contains(r#""export":"failed""#));
    assert!(response.contains(r#""outcome":"Succeeded""#));
    check_recovery(&dir, Some(&receipt));
}

#[test]
fn lost_reply_ends_mcp_session_without_repeating_write() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    setup(&dir, 300);
    let mut out = Vec::new();
    let result = socket_request(&dir, Fault::Loss, |s, g, l| {
        let chain = DelegationChain::decode_exact(&fs::read(dir.join("chain")).unwrap()).unwrap();
        McpSession::remote(s, g, l, chain, Some(1))
            .unwrap()
            .run(WRITE, &mut out, sign)
    });
    let Err(RuntimeError::SubmissionUncertain(source)) = result else {
        panic!("{result:?}")
    };
    let response = String::from_utf8(out).unwrap();
    assert!(response.contains(r#""submission":"unknown""#));
    assert!(response.contains(&format!(r#""cause_code":{}"#, source.code() as u8)));
    assert!(!response.contains("receipt_id"));
    check_recovery(&dir, None);
}

#[test]
fn socket_preflight_rejection_has_no_receipt_or_effect() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let result = socket_request(&dir, Fault::Preflight, |s, g, l| {
        GatewayClient::connect(s, g, l)
            .unwrap()
            .submit_action_report(&sub)
    });
    assert!(matches!(result, Err(RuntimeError::ExportPreflight(_))));
    assert!(!dir.join("ws/output").exists());
    assert!(open(&dir).store().load_log_records().unwrap().is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn report_request_does_not_fall_back_on_an_old_server() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let result = socket_request(&dir, Fault::OldServer, |s, g, l| {
        GatewayClient::connect(s, g, l).unwrap().submit_action(&sub)
    });
    assert!(matches!(result, Err(RuntimeError::State(_))));
    assert!(!dir.join("ws/output").exists());
    assert!(open(&dir).store().load_log_records().unwrap().is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn identical_write_matches_local_legacy_and_report_methods() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (epoch, sub) = setup(&dir, 300);
    let local = open(&dir).submit_action(&sub).unwrap();
    for version in 0..=2 {
        let other = second_store(&dir, &epoch);
        let remote = socket_request(&other, Fault::None, |s, g, l| {
            let mut client = GatewayClient::connect(s, g, l).unwrap();
            if version == 0 {
                client.legacy_action(&sub).unwrap()
            } else if version == 1 {
                client.prior_action(&sub).unwrap()
            } else {
                let report = client.submit_action_report(&sub).unwrap();
                assert_eq!(report.export.unwrap(), Some(3));
                report.receipt
            }
        });
        assert_eq!(
            local.decision.encode_payload(),
            remote.decision.encode_payload()
        );
        assert_eq!(local.outcome, remote.outcome);
        assert_eq!(local.output, remote.output);
        check_recovery(&other, Some(&remote));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn local_mcp_preserves_failed_export() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    setup(&dir, 300);
    let config = GatewayConfig {
        state: &dir.join("db"),
        workspace: &dir.join("ws"),
        deployment: deployment(),
        gateway_key: &dir.join("key"),
        exports: Some(ExportPaths {
            jsonl: &dir.join("log"),
            sidecar: &dir.join("side"),
        }),
    };
    let mut out = Vec::new();
    let session =
        McpSession::local(&config, &dir.join("chain"), &dir.join("leaf"), None, key).unwrap();
    let _fault = FaultGuard::arm(Fault::Publication);
    let result = session.run(WRITE, &mut out, sign);
    let Err(RuntimeError::CommittedExport { receipt, .. }) = result else {
        panic!("{result:?}")
    };
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains(r#""export":"failed""#)
    );
    check_recovery(&dir, Some(&receipt));
}

#[test]
fn outcome_storage_failure_preserves_authorization_and_never_repeats_write() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let mut gw = open(&dir);
    interrupt_outcome(&mut gw);
    let error = gw.submit_action(&sub).unwrap_err();
    let RuntimeError::ExecutionUncertain { receipt, source } = error else {
        panic!("{error:?}")
    };
    assert_eq!(source.code(), ErrorCode::State);
    assert_eq!(receipt.outcome, None);
    assert_eq!(receipt.decision.decision, DecisionKind::Allow);
    let receipt_id = receipt.auth_receipt_id;
    assert_eq!(fs::read(dir.join("ws/output")).unwrap(), b"effect");
    assert!(matches!(
        gw.store().incomplete_attempts().unwrap()[0].phase,
        AttemptPhase::Claimed { .. }
    ));
    drop(gw);
    fs::write(dir.join("ws/output"), b"sentinel").unwrap();
    let mut gw = open(&dir);
    assert_eq!(gw.recover_incomplete().unwrap(), (0, 1));
    gw.finalize_checkpoint_or_halt().unwrap();
    let replay = gw.submit_action(&sub).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.outcome, Some(ExecOutcome::Unknown));
    assert_eq!(replay.auth_receipt_id, receipt_id);
    assert_eq!(fs::read(dir.join("ws/output")).unwrap(), b"sentinel");
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}

fn interrupt_outcome(gw: &mut Gateway) {
    gw.store
        .conn_mut()
        .execute_batch(
            "CREATE TEMP TRIGGER interrupt_outcome
        BEFORE UPDATE OF status ON attempts WHEN NEW.status='TERMINAL'
        BEGIN SELECT RAISE(ABORT,'interrupted outcome'); END;",
        )
        .unwrap();
}

#[test]
fn socket_preserves_authorization_on_interrupted_outcome() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let error = socket_request(&dir, Fault::InterruptedOutcome, |s, g, l| {
        GatewayClient::connect(s, g, l).unwrap().submit_action(&sub)
    })
    .unwrap_err();
    let RuntimeError::ExecutionUncertain { receipt, source } = error else {
        panic!("{error:?}")
    };
    assert_eq!(source.code(), ErrorCode::State);
    assert!(receipt.outcome.is_none());
    assert_eq!(fs::read(dir.join("ws/output")).unwrap(), b"effect");
    fs::write(dir.join("ws/output"), b"sentinel").unwrap();
    let mut gw = open(&dir);
    assert_eq!(gw.recover_incomplete().unwrap(), (0, 1));
    gw.finalize_checkpoint_or_halt().unwrap();
    let retry = gw.submit_action(&sub).unwrap();
    assert_eq!(retry.auth_receipt_id, receipt.auth_receipt_id);
    assert!(retry.replayed);
    assert_eq!(retry.outcome, Some(ExecOutcome::Unknown));
    assert_eq!(fs::read(dir.join("ws/output")).unwrap(), b"sentinel");
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mcp_distinguishes_denial_from_failed_execution() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    for (path, decision, outcome, code) in [
        ("other", "Deny", "null", -32001),
        ("output", "Allow", r#""Failed""#, -32003),
    ] {
        let dir = private_dir();
        setup(&dir, 300);
        fs::create_dir(dir.join("ws/output")).unwrap();
        let input = std::str::from_utf8(WRITE).unwrap().replace("output", path);
        let mut out = Vec::new();
        socket_request(&dir, Fault::None, |s, g, l| {
            let chain =
                DelegationChain::decode_exact(&fs::read(dir.join("chain")).unwrap()).unwrap();
            McpSession::remote(s, g, l, chain, Some(1))
                .unwrap()
                .run(input.as_bytes(), &mut out, sign)
                .unwrap()
        });
        let response = String::from_utf8(out).unwrap();
        for field in [
            format!(r#""decision":"{decision}""#),
            format!(r#""outcome":{outcome}"#),
            format!(r#""code":{code}"#),
            r#""export":"published""#.into(),
            r#""receipt_id":""#.into(),
        ] {
            assert!(response.contains(&field), "{response}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn socket_and_library_preserve_same_malformed_submission_category() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    for revoke in [false, true] {
        let dir = private_dir();
        setup(&dir, 300);
        let mut gw = open(&dir);
        let local = if revoke {
            gw.submit_revoke(&[])
        } else {
            gw.submit_action(&[])
        }
        .unwrap_err();
        drop(gw);
        let remote = socket_request(&dir, Fault::None, |s, g, l| {
            let mut client = GatewayClient::connect(s, g, l).unwrap();
            if revoke {
                client.submit_revoke(&[])
            } else {
                client.submit_action(&[])
            }
        })
        .unwrap_err();
        assert_eq!(remote.code(), local.code());
        assert_eq!(remote.code(), ErrorCode::Protocol);
        fs::remove_dir_all(dir).unwrap();
    }
}

fn second_store(dir: &Path, epoch: &ValidatedEpoch) -> std::path::PathBuf {
    let other = private_dir();
    fs::create_dir(other.join("ws")).unwrap();
    for name in ["key", "leaf", "request", "issuer"] {
        fs::copy(dir.join(name), other.join(name)).unwrap();
    }
    StateStore::provision_with_root(&other.join("db"), epoch, &other.join("ws")).unwrap();

    other
}

#[test]
fn revocation_denial_and_exact_retries_match_across_transports() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (epoch, action) = setup(&dir, 300);
    let other = second_store(&dir, &epoch);
    let order = fs::read(dir.join("revoke")).unwrap();
    let issuer = key(&dir.join("issuer")).unwrap();
    let mut remote = open(&other);
    let socket = other.join("s");
    let server = GatewayServer::bind(&remote, &socket, 0o600, None).unwrap();
    let gateway = key(&dir.join("key")).unwrap().public_key();
    let leaf = key(&dir.join("leaf")).unwrap();
    let mut local = open(&dir);
    for kind in [RequestKind::Revoke, RequestKind::Action] {
        let mut first = None;
        for retry in [false, true] {
            let expected = match kind {
                RequestKind::Revoke => local.submit_revoke(&order),
                RequestKind::Action => local.submit_action(&action),
            }
            .unwrap();
            let actual = serve_one(&server, &mut remote, Fault::None, || match kind {
                RequestKind::Revoke => GatewayClient::connect(&socket, &gateway, &issuer)
                    .unwrap()
                    .submit_revoke(&order),
                RequestKind::Action => GatewayClient::connect(&socket, &gateway, &leaf)
                    .unwrap()
                    .submit_action(&action),
            })
            .unwrap();
            assert_eq!(
                expected.decision.encode_payload(),
                actual.decision.encode_payload()
            );
            assert_eq!(expected.outcome, actual.outcome);
            assert_eq!(expected.output, actual.output);
            assert_eq!(actual.replayed, retry);
            assert_eq!(expected.replayed, retry);
            let ids = (expected.auth_receipt_id, actual.auth_receipt_id);
            assert_eq!(*first.get_or_insert(ids), ids);
            if kind == RequestKind::Action {
                assert_eq!(actual.decision.decision, DecisionKind::Deny);
                assert_eq!(
                    actual.decision.reason,
                    capgate_protocol::ReasonCode::Revoked
                );
            } else {
                assert_eq!(actual.decision.decision, DecisionKind::RevokedAck);
            }
        }
    }
    drop(local);
    drop(server);
    drop(remote);
    for d in [dir, other] {
        assert!(!d.join("ws/output").exists());
        fs::remove_dir_all(d).unwrap();
    }
}

#[test]
fn terminal_retries_preserve_outcome_but_never_output_or_effects() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    for expected in [ExecOutcome::Succeeded, ExecOutcome::Failed] {
        let dir = private_dir();
        let (_, sub) = setup(&dir, 300);
        let output = dir.join("ws/output");
        if expected == ExecOutcome::Failed {
            fs::create_dir(&output).unwrap();
        }
        let mut gw = open(&dir);
        let first = gw.submit_action(&sub).unwrap();
        assert_eq!(first.outcome, Some(expected));
        if output.is_dir() {
            fs::remove_dir(&output).unwrap();
        }
        fs::write(&output, b"replacement").unwrap();
        let check = |result: ActionResult| {
            assert!(result.replayed);
            assert_eq!(result.auth_receipt_id, first.auth_receipt_id);
            assert_eq!(result.outcome, Some(expected));
            assert!(result.output.is_none());
            assert_eq!(fs::read(&output).unwrap(), b"replacement");
        };
        check(gw.submit_action(&sub).unwrap());
        gw.shutdown().unwrap();
        check(socket_request(&dir, Fault::None, |s, g, l| {
            GatewayClient::connect(s, g, l)
                .unwrap()
                .submit_action(&sub)
                .unwrap()
        }));
        let mut gw = open(&dir);
        gw.store
            .conn_mut()
            .execute_batch("DELETE FROM temp.receipt_outcomes; DELETE FROM temp.snapshot_anchor;")
            .unwrap();
        assert!(gw.submit_action(&sub).is_err());
        assert_eq!(fs::read(&output).unwrap(), b"replacement");
        drop(gw);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn local_mcp_tools_list_reports_structured_preflight_failure() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    setup(&dir, 300);
    let config = GatewayConfig {
        state: &dir.join("db"),
        workspace: &dir.join("ws"),
        deployment: deployment(),
        gateway_key: &dir.join("key"),
        exports: Some(ExportPaths {
            jsonl: &dir.join("log"),
            sidecar: &dir.join("side"),
        }),
    };
    let session =
        McpSession::local(&config, &dir.join("chain"), &dir.join("leaf"), None, key).unwrap();
    fs::create_dir(dir.join("side")).unwrap();
    let list = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
"#;
    let mut out = Vec::new();
    let _ = session.run(&list[..], &mut out, sign);
    let response = String::from_utf8(out).unwrap();
    let line = response.lines().nth(1).unwrap();
    assert!(line.contains(r#""code":-32005"#), "{line}");
    assert!(line.contains(r#""runtime_code":19"#), "{line}");
    assert!(line.contains(r#""export":"preflight_failed""#), "{line}");
    assert!(
        line.contains(&format!(r#""cause_code":{}"#, ErrorCode::State as u8)),
        "{line}"
    );
    let expected = crate::operations::preflight(&mut open(&dir), config.exports).unwrap_err();
    let message = crate::classifier::json_str(&expected.to_string());
    assert!(line.contains(&format!(r#""message":{message}"#)), "{line}");
    assert!(!line.contains("receipt_id"), "{line}");
    fs::remove_dir_all(dir).unwrap();
}
