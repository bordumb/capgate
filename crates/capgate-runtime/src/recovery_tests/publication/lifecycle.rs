use super::*;

/// Simulate an exit after authorization and before the dispatch claim.
fn with_pending_write(run: impl FnOnce(&Path, GatewayConfig<'_>, ObjectId)) {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let (id, decision, _) = open(&dir).authorize_action_tx(&sub).unwrap();
    assert_eq!(decision.decision, DecisionKind::Allow);
    fs::write(dir.join("ws/output"), b"replacement").unwrap();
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
    run(&dir, config, id);
    assert_eq!(fs::read(dir.join("ws/output")).unwrap(), b"replacement");
    let gw = open(&dir);
    assert!(!gw.store().has_incomplete_attempts().unwrap());
    assert!(!gw.store().is_checkpoint_required().unwrap());
    assert_eq!(gw.store().non_checkpoint_since_last().unwrap(), 0);
    assert_eq!(gw.store().load_log_records().unwrap().len(), 3);
    assert_eq!(
        fs::read_to_string(dir.join("log")).unwrap().lines().count(),
        3
    );
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}

fn assert_canceled_retry(receipt: &ActionResult, id: ObjectId) {
    assert_eq!(receipt.auth_receipt_id, id);
    assert!(receipt.replayed);
    assert_eq!(receipt.outcome, Some(ExecOutcome::NotExecuted));
    assert!(receipt.output.is_none());
}

#[test]
fn file_retry_settles_recovery_before_admission() {
    with_pending_write(|dir, config, id| {
        let report = config
            .submit_file(RequestKind::Action, &dir.join("request"), key, |receipt| {
                assert_canceled_retry(receipt, id)
            })
            .unwrap();
        assert_canceled_retry(&report.receipt, id);
        report.checkpoint.unwrap();
        assert_eq!(report.export.unwrap(), Some(3));
    });
}

#[test]
fn local_mcp_retry_settles_recovery_before_admission() {
    with_pending_write(|dir, config, id| {
        let session =
            McpSession::local(&config, &dir.join("chain"), &dir.join("leaf"), Some(1), key)
                .unwrap();
        let mut out = Vec::new();
        session.run(WRITE, &mut out, sign).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(
            output.contains(&capgate_protocol::to_hex(id.as_bytes())),
            "{output}"
        );
        assert!(output.contains(r#""replayed":true"#));
        assert!(output.contains(r#""outcome":"NotExecuted""#));
    });
}

#[test]
fn socket_retry_settles_recovery_before_admission() {
    with_pending_write(|dir, config, id| {
        let mut gw = config.open_for_requests(key, Startup::Listener).unwrap();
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
        let receipt = serve_one(&server, &mut gw, Fault::None, || {
            GatewayClient::connect(
                &socket,
                &key(&dir.join("key")).unwrap().public_key(),
                &key(&dir.join("leaf")).unwrap(),
            )
            .unwrap()
            .submit_action(&fs::read(dir.join("request")).unwrap())
            .unwrap()
        });
        assert_canceled_retry(&receipt, id);
    });
}

#[test]
fn session_keeps_operation_checkpoint_and_export_failures() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let mut gw = open(&dir);
    gw.submit_action(&sub).unwrap();
    gw.clock = AnchoredClock::fixed_for_test(0);
    let paths = Some(ExportPaths {
        jsonl: &dir.join("log"),
        sidecar: &dir.join("side"),
    });
    let _fault = FaultGuard::arm(Fault::Publication);
    let error = finish_session::<()>(&mut gw, paths, Err(RuntimeError::IpcDeadline)).unwrap_err();
    let RuntimeError::Session {
        operation: Some(operation),
        checkpoint: Some(checkpoint),
        export: Some(export),
    } = error
    else {
        panic!("{error:?}")
    };
    assert!(matches!(*operation, RuntimeError::IpcDeadline));
    assert!(matches!(*checkpoint, RuntimeError::Clock(_)));
    assert!(matches!(
        *export,
        RuntimeError::Filesystem(_) | RuntimeError::State(_)
    ));
    assert!(gw.store().is_checkpoint_required().unwrap());
    assert!(gw.store().is_export_halted().unwrap());
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checkpoint_failure_still_publishes_committed_rows() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let mut gw = open(&dir);
    gw.submit_action(&sub).unwrap();
    gw.clock = AnchoredClock::fixed_for_test(0);
    let paths = ExportPaths {
        jsonl: &dir.join("log"),
        sidecar: &dir.join("side"),
    };
    assert!(matches!(
        finish_session(&mut gw, Some(paths), Ok(())),
        Err(RuntimeError::Clock(_))
    ));
    assert_eq!(fs::read_to_string(paths.jsonl).unwrap().lines().count(), 3);
    assert!(gw.store().is_checkpoint_required().unwrap());
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}
