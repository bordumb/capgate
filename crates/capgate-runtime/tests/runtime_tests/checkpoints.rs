use super::*;

#[test]
fn checkpoint_debt_is_independent_of_export_halt() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    // 27b (P1-4c & P1-5a): binary file at genesis does not halt; corrupt row 2 after valid row 1
    // halts; independent checkpoint_debt is NOT cleared by export_bundle alone and clears on checkpoint.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db27 = dir.join("p27.db");
        let s27 = StateStore::provision_with_root(&db27, &epoch1, &ws).unwrap();
        let e27 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw27 = Gateway::new(
            s27,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e27,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let bin2 = dir.join("bin2_genesis.bin");
        let sc27 = dir.join("sc27.bin");
        std::fs::write(&bin2, [0xff, 0xfe]).unwrap();
        std::fs::set_permissions(&bin2, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gw27.preflight_exports_or_halt(&bin2, &sc27).is_err());
        assert!(!gw27.store().is_export_halted().unwrap());
        assert_eq!(gw27.store().pinned_export_paths().unwrap(), (None, None));
        // P1-4d: genesis file starting with {"record":" followed by non-UTF-8 MUST NOT pin!
        let rec_bin = dir.join("rec_nonutf8_genesis.bin");
        let mut rb = b"{\"record\":\"".to_vec();
        rb.extend_from_slice(&[0xff, 0xfe]);
        std::fs::write(&rec_bin, rb).unwrap();
        std::fs::set_permissions(&rec_bin, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gw27.preflight_exports_or_halt(&rec_bin, &sc27).is_err());
        assert!(!gw27.store().is_export_halted().unwrap());
        assert_eq!(gw27.store().pinned_export_paths().unwrap(), (None, None));

        // P1 migration: opening an unrelated 0600 SQLite DB with only `todo` must NOT create checkpoint_debt.
        let todo_db = dir.join("unrelated_todo.db");
        {
            let c = rusqlite::Connection::open(&todo_db).unwrap();
            c.execute_batch("CREATE TABLE todo (id INTEGER PRIMARY KEY, item TEXT);")
                .unwrap();
        }
        std::fs::set_permissions(&todo_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(StateStore::open_existing(&todo_db, &deployment).is_err());
        {
            let c = rusqlite::Connection::open(&todo_db).unwrap();
            let has_debt: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='checkpoint_debt'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                has_debt, 0,
                "rejected open must NOT mutate foreign SQLite schema"
            );
        }

        // Append two records, export row 1, append corrupt non-UTF-8 row 2 -> must halt!
        gw27.append_checkpoint().unwrap();
        let j27 = dir.join("j27.jsonl");
        gw27.export_bundle(&j27, &sc27).unwrap();
        gw27.append_checkpoint().unwrap();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&j27).unwrap();
            f.write_all(&[0xff, 0xfe, b'\n']).unwrap();
        }
        assert!(gw27.preflight_exports_or_halt(&j27, &sc27).is_err());
        assert!(gw27.store().is_export_halted().unwrap());

        // Clear export halt by repairing j27, then verify independent checkpoint_debt (P1-5a).
        std::fs::write(&j27, "").unwrap();
        gw27.export_bundle(&j27, &sc27).unwrap();
        assert!(!gw27.store().is_export_halted().unwrap());
        gw27.persist_checkpoint_halt().unwrap();
        assert!(gw27.store().is_checkpoint_required().unwrap());
        assert!(!gw27.store().is_export_halted().unwrap());
        // export_bundle alone MUST NOT clear checkpoint_debt!
        gw27.export_bundle(&j27, &sc27).unwrap();
        assert!(gw27.store().is_checkpoint_required().unwrap());
        // Explicit debt still needs a checkpoint even when the last record was a checkpoint.
        assert_eq!(gw27.store().non_checkpoint_since_last().unwrap(), 0);
        let before = gw27.store().load_log_records().unwrap().len();
        gw27.finalize_checkpoint_or_halt().unwrap();
        assert!(!gw27.store().is_checkpoint_required().unwrap());
        gw27.finalize_checkpoint_or_halt().unwrap();
        assert_eq!(gw27.store().load_log_records().unwrap().len(), before + 1);
    }
}

#[cfg(unix)]
#[test]
fn uncheckpointed_tail_blocks_admission() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                deployment,
                epoch1,
                gw_secret_bytes,
                ..
            },
        leaf,
        pol1_digest,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let db27 = dir.join("p27.db");
    let s27 = StateStore::provision_with_root(&db27, &epoch1, &ws).unwrap();
    let e27 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw27 = Gateway::new(
        s27,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e27,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw27.append_checkpoint().unwrap();
    // 28a (P1-5f): legacy required=0 with an uncheckpointed non-checkpoint tail MUST block
    // new admissions on reopen until append_checkpoint() commits.
    let tail_sub = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0xF1; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    gw27.submit_action(&tail_sub).unwrap();
    drop(gw27);
    {
        let c = rusqlite::Connection::open(&db27).unwrap();
        c.execute(
            "INSERT INTO checkpoint_debt (id, required) VALUES (1, 0) \
                 ON CONFLICT(id) DO UPDATE SET required = 0",
            [],
        )
        .unwrap();
    }
    let s28 = StateStore::open_existing(&db27, &deployment).unwrap();
    assert!(s28.non_checkpoint_since_last().unwrap() > 0);
    assert!(!s28.is_checkpoint_required().unwrap());
    let e28 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28 = Gateway::new(
        s28,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let tail_sub2 = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0xF2; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    assert!(
        gw28.submit_action(&tail_sub2).is_err(),
        "P1-5f: uncheckpointed tail must block admission even with required=0"
    );
    gw28.append_checkpoint().unwrap();
    assert!(!gw28.store().is_checkpoint_required().unwrap());
    assert_eq!(gw28.store().non_checkpoint_since_last().unwrap(), 0);
    gw28.submit_action(&tail_sub2).unwrap();
    gw28.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn automatic_checkpoint_clears_debt() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                deployment,
                epoch1,
                gw_secret_bytes,
                ..
            },
        leaf,
        pol1_digest,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    // 28b (P1-5e + P2): hitting the real 1,024-event auto-checkpoint clears checkpoint_debt
    // atomically so shutdown + reopen admits the next action immediately; sample fresh
    // issued_at per submission so slow debug runs cannot hit FreshnessFailed.
    let db28b = dir.join("p28b.db");
    let s28b = StateStore::provision_with_root(&db28b, &epoch1, &ws).unwrap();
    let e28b = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28b = Gateway::new(
        s28b,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28b,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    for seq in 0u64..1024 {
        let mut id_b = [0u8; 16];
        id_b[..8].copy_from_slice(&seq.to_le_bytes());
        id_b[8] = 0xAA;
        let deny_sub = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes(id_b).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "other/denied.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let r = gw28b.submit_action(&deny_sub).unwrap();
        assert_eq!(r.decision.decision, DecisionKind::Deny);
    }
    assert_eq!(gw28b.store().non_checkpoint_since_last().unwrap(), 0);
    assert!(
        !gw28b.store().is_checkpoint_required().unwrap(),
        "P1-5e: auto-checkpoint at 1024 events must clear checkpoint_debt atomically"
    );
    gw28b.shutdown().unwrap();

    let s28b2 = StateStore::open_existing(&db28b, &deployment).unwrap();
    let e28b2 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28b2 = Gateway::new(
        s28b2,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28b2,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let next_ok = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0xF9; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    assert_eq!(
        gw28b2.submit_action(&next_ok).unwrap().decision.decision,
        DecisionKind::Allow
    );
}

#[cfg(unix)]
#[test]
fn recovery_checkpoint_resets_session_debt() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                deployment,
                epoch1,
                gw_secret_bytes,
                ..
            },
        leaf,
        pol1_digest,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    // 28c (P1-5g): when recover_incomplete commits the 1,024-event auto-checkpoint, the
    // SAME Gateway instance must reset its session debt flags and immediately admit work.
    let db28c = dir.join("p28c.db");
    let s28c = StateStore::provision_with_root(&db28c, &epoch1, &ws).unwrap();
    let e28c = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28c = Gateway::new(
        s28c,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28c,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    for seq in 0u64..1022 {
        let mut id_b = [0u8; 16];
        id_b[..8].copy_from_slice(&seq.to_le_bytes());
        id_b[8] = 0xAB;
        let deny_sub = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes(id_b).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "other/denied.txt").unwrap(),
                content: Vec::new(),
            },
        );
        assert_eq!(
            gw28c.submit_action(&deny_sub).unwrap().decision.decision,
            DecisionKind::Deny
        );
    }
    // Event 1,023: PENDING authorization (not yet dispatched) -> drop to simulate crash.
    let pend_1023 = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0xFA; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    let (_, dec_1023, _) = gw28c.authorize_action_tx(&pend_1023).unwrap();
    assert_eq!(dec_1023.decision, DecisionKind::Allow);
    assert_eq!(gw28c.store().non_checkpoint_since_last().unwrap(), 1023);
    drop(gw28c);

    let s28c2 = StateStore::open_existing(&db28c, &deployment).unwrap();
    let e28c2 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28c2 = Gateway::new(
        s28c2,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28c2,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    assert_eq!(gw28c2.recover_incomplete().unwrap(), (1, 0));
    assert_eq!(gw28c2.store().load_log_records().unwrap().len(), 1025);
    assert_eq!(gw28c2.store().non_checkpoint_since_last().unwrap(), 0);
    assert!(!gw28c2.store().is_checkpoint_required().unwrap());
    assert!(!gw28c2.store().has_incomplete_attempts().unwrap());
    let after_rec = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0xFB; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    let rec_res = gw28c2.submit_action(&after_rec).unwrap();
    assert!(!rec_res.replayed);
    assert_eq!(rec_res.decision.decision, DecisionKind::Allow);
    assert_eq!(
        rec_res.outcome,
        Some(capgate_protocol::ExecOutcome::Succeeded)
    );
    gw28c2.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn recovery_requires_checkpoint_even_after_pending_was_checkpointed() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                deployment,
                epoch1,
                gw_secret_bytes,
                ..
            },
        leaf,
        pol1_digest,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    // 28d. Below threshold, the recovery outcome must be checkpointed before
    // admission even when the pending authorization was already checkpointed.
    let new_gateway = |store: StateStore| {
        let clock = AnchoredClock::from_system_checked(store.clock_high_water().unwrap()).unwrap();
        Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap(),
            clock,
        )
        .unwrap()
    };
    let signed_read = |seq, id| {
        build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            seq,
            ObjectId::from_bytes([id; 16]).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        )
    };
    for checkpoint_pending in [false, true] {
        let db = dir.join(format!("p28d-{checkpoint_pending}.db"));
        let mut gw = new_gateway(StateStore::provision_with_root(&db, &epoch1, &ws).unwrap());
        let (_, decision, _) = gw.authorize_action_tx(&signed_read(1, 0xFC)).unwrap();
        assert_eq!(decision.decision, DecisionKind::Allow);
        if checkpoint_pending {
            gw.append_checkpoint().unwrap();
        }
        drop(gw);

        let store = StateStore::open_existing(&db, &deployment).unwrap();
        assert_eq!(store.is_checkpoint_required().unwrap(), !checkpoint_pending);
        let mut gw = new_gateway(store);
        assert_eq!(gw.recover_incomplete().unwrap(), (1, 0));
        let tail = if checkpoint_pending { 1 } else { 2 };
        assert_eq!(gw.store().non_checkpoint_since_last().unwrap(), tail);
        assert!(gw.store().is_checkpoint_required().unwrap());
        assert!(!gw.store().has_incomplete_attempts().unwrap());

        let next = signed_read(2, 0xFD);
        let err = gw.submit_action(&next).unwrap_err();
        assert!(
            matches!(err, capgate_runtime::RuntimeError::CheckpointRequired),
            "expected pending-checkpoint conflict below threshold, got: {err:?}"
        );
        assert_eq!(gw.store().non_checkpoint_since_last().unwrap(), tail);
        gw.append_checkpoint().unwrap();
        let result = gw.submit_action(&next).unwrap();
        assert!(!result.replayed);
        assert_eq!(result.decision.decision, DecisionKind::Allow);
        gw.shutdown().unwrap();
    }
}
