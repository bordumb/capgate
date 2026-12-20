use super::*;

#[test]
fn conflicting_export_halts_admissions_across_restart() {
    let Workspace {
        dir,
        ws,
        epoch1,
        deployment,
        gw_key,
        ..
    } = workspace();
    let db_path = dir.join("capgate.db");
    let store = StateStore::provision_with_root(&db_path, &epoch1, &ws).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let clock = AnchoredClock::from_system_checked(0).unwrap();
    let mut gw = Gateway::new(store, EvaluatorBackend::ReferenceRust, gw_key, exec, clock).unwrap();
    gw.append_checkpoint().unwrap();
    let bad_export = dir.join("conflict.jsonl");
    std::fs::write(&bad_export, "{\"record\":\"deadbeef\"}\n").unwrap();
    assert!(gw.sync_jsonl_export(&bad_export).is_err());
    assert!(matches!(
        gw.authorize_action_tx(b"anything"),
        Err(capgate_runtime::RuntimeError::AuditHalted)
    ));
    assert!(gw.store().is_export_halted().unwrap());
    drop(gw);
    assert!(
        StateStore::open_existing(&db_path, &deployment)
            .unwrap()
            .is_export_halted()
            .unwrap()
    );
}

#[test]
fn export_halt_retains_original_targets() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 8c. export_bundle targeting DB or WAL path fails closed without touching DB!
    let guard_db = dir.join("guard.db");
    let guard_store = StateStore::provision_with_root(&guard_db, &epoch1, &ws).unwrap();
    let guard_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut guard_gw = Gateway::new(
        guard_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        guard_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let ok_j = dir.join("guard.jsonl");
    let wal_path = dir.join("guard.db-wal");
    assert!(guard_gw.export_bundle(&ok_j, &guard_db).is_err());
    assert!(guard_gw.export_bundle(&ok_j, &wal_path).is_err());
    assert!(guard_gw.sync_jsonl_export(&guard_db).is_err());

    // 8d. First halt pin cannot be replaced by a failing sync_jsonl_export(&B).
    let conflict_a = dir.join("conflict_a.jsonl");
    let conflict_b = dir.join("conflict_b.jsonl");
    let ok_sc = dir.join("guard.sidecar");
    std::fs::write(&conflict_a, "{\"record\":\"aaaa\"}\n").unwrap();
    std::fs::write(&conflict_b, "{\"record\":\"bbbb\"}\n").unwrap();
    assert!(guard_gw.export_bundle(&conflict_a, &ok_sc).is_err());
    assert!(guard_gw.store().is_export_halted().unwrap());
    assert!(guard_gw.sync_jsonl_export(&conflict_b).is_err());
    // Original pin A is preserved! Repairing B cannot clear the halt.
    let _ = std::fs::remove_file(&conflict_b);
    assert!(guard_gw.export_bundle(&conflict_b, &ok_sc).is_err());
    assert!(guard_gw.store().is_export_halted().unwrap());
    drop(guard_gw);
}

#[test]
fn missing_export_directory_halts_gateway() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 8e. Missing parent dir on export_bundle still persists halt flag.
    let miss_db = dir.join("miss.db");
    let miss_store = StateStore::provision_with_root(&miss_db, &epoch1, &ws).unwrap();
    let miss_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut miss_gw = Gateway::new(
        miss_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        miss_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    assert!(
        miss_gw
            .export_bundle(&dir.join("no_such_dir/a.jsonl"), &dir.join("sc.bin"))
            .is_err()
    );
    assert!(miss_gw.store().is_export_halted().unwrap());
}

#[test]
fn missing_sidecar_preserves_destination() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 9a. Missing sidecar dir persists the requested pair so unrelated destinations cannot clear halt.
    let miss2_db = dir.join("miss2.db");
    let miss2_store = StateStore::provision_with_root(&miss2_db, &epoch1, &ws).unwrap();
    let miss2_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut miss2_gw = Gateway::new(
        miss2_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        miss2_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let orig_j = dir.join("orig_j.jsonl");
    assert!(
        miss2_gw
            .export_bundle(&orig_j, &dir.join("missing_sc_dir/sc.bin"))
            .is_err()
    );
    assert!(miss2_gw.store().is_export_halted().unwrap());
    // Trying to clear using unrelated paths MUST fail!
    assert!(
        miss2_gw
            .export_bundle(&dir.join("other_j.jsonl"), &dir.join("other_s.bin"))
            .is_err()
    );
    assert!(miss2_gw.store().is_export_halted().unwrap());
    drop(miss2_gw);
}

#[test]
fn jsonl_rejects_database_companions() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 9b. Gateway::sync_jsonl_export rejects db-journal companion and paths inside workspace.
    let jdb = dir.join("jguard.db");
    let jstore = StateStore::provision_with_root(&jdb, &epoch1, &ws).unwrap();
    let jexec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut jgw = Gateway::new(
        jstore,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        jexec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    assert!(
        jgw.sync_jsonl_export(&dir.join("jguard.db-journal"))
            .is_err()
    );
    assert!(jgw.sync_jsonl_export(&ws.join("src/bad.jsonl")).is_err());
    // Missing descendant inside workspace must fail WITHOUT durably pinning!
    assert!(
        jgw.export_bundle(
            &ws.join("missing_ws_sub/a.jsonl"),
            &dir.join("ok_outside.bin")
        )
        .is_err()
    );
    assert!(!jgw.store().is_export_halted().unwrap());
    drop(jgw);
}

#[test]
fn renamed_workspace_prevents_admission_and_export() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                now,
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
    // 9b2. Renamed bound workspace root with replacement dir at old path fails closed on export
    // and admission (using the epoch's trusted signer with a passing pre-rename control!).
    #[cfg(unix)]
    {
        let mv_ws = dir.join("mv_ws");
        let mv_ws_new = dir.join("mv_ws_new");
        std::fs::create_dir_all(mv_ws.join("src")).unwrap();
        std::fs::write(mv_ws.join("src/a.txt"), "orig").unwrap();
        let mv_db = dir.join("mv.db");
        let mv_store = StateStore::provision_with_root(&mv_db, &epoch1, &mv_ws).unwrap();
        let mv_exec =
            WorkspaceExecutor::open(&mv_ws, EnforcementMode::Cooperative, "local").unwrap();
        let mv_gw_key = KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap();
        let mut mv_gw = Gateway::new(
            mv_store,
            EvaluatorBackend::ReferenceRust,
            mv_gw_key,
            mv_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        // Control call BEFORE rename succeeds with the trusted signer.
        let mv_sub_ok = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes([0x23; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let ctrl = mv_gw.submit_action(&mv_sub_ok).unwrap();
        assert_eq!(ctrl.decision.decision, DecisionKind::Allow);
        let log_len_before = mv_gw.store().load_log_records().unwrap().len();

        std::fs::rename(&mv_ws, &mv_ws_new).unwrap();
        std::fs::create_dir_all(mv_ws.join("src")).unwrap();
        std::fs::write(mv_ws.join("src/a.txt"), "replacement").unwrap();

        let mv_sub_after = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            2,
            ObjectId::from_bytes([0x24; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let err = mv_gw.submit_action(&mv_sub_after).unwrap_err();
        assert!(
            matches!(err, capgate_runtime::RuntimeError::Conflict(m) if m.contains("workspace")),
            "expected workspace conflict, got: {err:?}"
        );
        assert_eq!(
            mv_gw.store().load_log_records().unwrap().len(),
            log_len_before
        );
        assert!(
            mv_gw
                .export_bundle(&mv_ws_new.join("j.jsonl"), &dir.join("mv_sc.bin"))
                .is_err()
        );
        assert!(!mv_ws_new.join("j.jsonl").exists());

        // Symlink-relative provision_with_root(link/../moved.db) inside workspace fails closed.
        let nested = ws.join("src/nested");
        std::fs::create_dir_all(&nested).unwrap();
        let ws_link = dir.join("ws_nested_link");
        std::os::unix::fs::symlink(&nested, &ws_link).unwrap();
        assert!(
            StateStore::provision_with_root(&ws_link.join("../moved.db"), &epoch1, &ws).is_err()
        );
        assert!(!ws.join("src/moved.db").exists());
    }
}

#[test]
fn case_folded_export_collision_halts() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 9d. Case-insensitive APFS export_bundle("casebundle", "CASEBUNDLE") fails closed,
    // keeps JSONL intact, and persists export_halted = true.
    let probe_l = dir.join("cbprobe");
    let probe_u = dir.join("CBPROBE");
    std::fs::write(&probe_l, b"x").unwrap();
    let is_ci = probe_u.exists();
    let _ = std::fs::remove_file(&probe_l);
    if is_ci {
        let cb_db = dir.join("cb.db");
        let cb_store = StateStore::provision_with_root(&cb_db, &epoch1, &ws).unwrap();
        let cb_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut cb_gw = Gateway::new(
            cb_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            cb_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        // Preflight rejects casebundle/CASEBUNDLE without creating files or halting;
        // post-commit export_bundle rejects AND persists durable halt.
        assert!(
            cb_gw
                .validate_export_targets(&dir.join("casebundle"), &dir.join("CASEBUNDLE"))
                .is_err()
        );
        assert!(!dir.join("casebundle").exists());
        assert!(!cb_gw.store().is_export_halted().unwrap());
        assert!(
            cb_gw
                .export_bundle(&dir.join("casebundle"), &dir.join("CASEBUNDLE"))
                .is_err()
        );
        assert!(!dir.join("casebundle").exists());
        assert!(cb_gw.store().is_export_halted().unwrap());
    }
}

#[test]
fn jsonl_only_halt_preserves_empty_sidecar_pin() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();

    // 10a. JSONL-only halt preserves empty sidecar pin when an unrelated export fails.
    let jonly_db = dir.join("jonly.db");
    let jonly_store = StateStore::provision_with_root(&jonly_db, &epoch1, &ws).unwrap();
    let jonly_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut jonly_gw = Gateway::new(
        jonly_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        jonly_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let bad_j1 = dir.join("bad_j1.jsonl");
    std::fs::write(&bad_j1, "{\"record\":\"1111\"}\n").unwrap();
    assert!(jonly_gw.sync_jsonl_export(&bad_j1).is_err());
    let (pj, ps) = jonly_gw.store().pinned_export_paths().unwrap();
    assert!(pj.is_some() && ps.is_none());
    // Unrelated export_bundle must fail pin check WITHOUT populating empty sidecar pin!
    assert!(
        jonly_gw
            .export_bundle(&dir.join("other_j2.jsonl"), &dir.join("other_s2.bin"))
            .is_err()
    );
    let (_, ps_after) = jonly_gw.store().pinned_export_paths().unwrap();
    assert!(ps_after.is_none());
}

#[test]
fn export_preflight_rejects_conflict() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 10b. Preflight rejects 0644 JSONL and conflicting 0600 JSONL before dispatch.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pre_db = dir.join("pre.db");
        let pre_store = StateStore::provision_with_root(&pre_db, &epoch1, &ws).unwrap();
        let pre_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let pre_gw = Gateway::new(
            pre_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            pre_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let j_0644 = dir.join("j0644.jsonl");
        std::fs::write(&j_0644, "").unwrap();
        std::fs::set_permissions(&j_0644, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            pre_gw
                .validate_export_targets(&j_0644, &dir.join("sc_pre.bin"))
                .is_err()
        );
        let j_conflict = dir.join("jconf.jsonl");
        std::fs::write(&j_conflict, "{\"record\":\"dead\"}\n").unwrap();
        std::fs::set_permissions(&j_conflict, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            pre_gw
                .validate_export_targets(&j_conflict, &dir.join("sc_pre.bin"))
                .is_err()
        );
    }
}

#[test]
fn identical_exports_pin_only_jsonl() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();

    // 12a. Direct export_bundle(A, A) halts with JSONL pin only (sidecar_pin = None),
    // rejects unrelated (B, B.sc), and recovers cleanly with (A, A.sc) without editing SQLite!
    let aa_db = dir.join("aa.db");
    let aa_store = StateStore::provision_with_root(&aa_db, &epoch1, &ws).unwrap();
    let aa_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut aa_gw = Gateway::new(
        aa_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        aa_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let path_a = dir.join("aa_log.jsonl");
    let path_a_sc = dir.join("aa_log.sc");
    assert!(aa_gw.export_bundle(&path_a, &path_a).is_err());
    assert!(aa_gw.store().is_export_halted().unwrap());
    let (pj, ps) = aa_gw.store().pinned_export_paths().unwrap();
    assert!(pj.is_some() && ps.is_none());
    // Unrelated (B, B) MUST fail without touching sidecar_pin!
    assert!(
        aa_gw
            .export_bundle(&dir.join("bb.jsonl"), &dir.join("bb.jsonl"))
            .is_err()
    );
    let (_, ps2) = aa_gw.store().pinned_export_paths().unwrap();
    assert!(ps2.is_none());
    // Corrected (A, A.sc) recovers cleanly and clears the halt!
    aa_gw.export_bundle(&path_a, &path_a_sc).unwrap();
    assert!(!aa_gw.store().is_export_halted().unwrap());
    assert!(path_a.exists() && path_a_sc.exists());
}

#[test]
fn relative_export_paths_survive_directory_creation() {
    let dir = temp_dir("relative");
    let mut rel_gw = export_gateway(&dir, "rel.db");
    let _cwd_lock = CWD.lock().unwrap();
    // 10c. Missing-parent relative path halt pin matches canonical path after dir creation.
    let rel_missing_dir = dir.join("later_dir");
    let rel_j = dir.join("rel_ok.jsonl");
    let rel_s = rel_missing_dir.join("sc.bin");
    let guard = CwdGuard(std::env::current_dir().unwrap());
    std::env::set_current_dir(&dir).unwrap();
    let res_fail = rel_gw.export_bundle(
        std::path::Path::new("rel_ok.jsonl"),
        std::path::Path::new("later_dir/sc.bin"),
    );
    assert!(res_fail.is_err());
    std::fs::create_dir_all(&rel_missing_dir).unwrap();
    let res_ok = rel_gw.export_bundle(
        std::path::Path::new("rel_ok.jsonl"),
        std::path::Path::new("later_dir/sc.bin"),
    );
    drop(guard);
    assert!(
        res_ok.is_ok(),
        "expected relative recovery after dir creation: {res_ok:?}"
    );
    assert!(rel_j.exists() && rel_s.exists());
    assert!(!rel_gw.store().is_export_halted().unwrap());
}

#[test]
fn invalid_parent_and_name_fail_validation() {
    let dir = temp_dir("export");
    let rel_gw = export_gateway(&dir, "rel.db");
    // 11a. Regular file as sidecar parent & 360-char basename fail validate_export_targets!
    let file_parent = dir.join("not_a_dir");
    std::fs::write(&file_parent, b"file").unwrap();
    assert!(
        rel_gw
            .validate_export_targets(&dir.join("ok_j11.jsonl"), &file_parent.join("sc.bin"))
            .is_err()
    );
    let long_name = "x".repeat(360);
    assert!(
        rel_gw
            .validate_export_targets(&dir.join("ok_j11.jsonl"), &dir.join(long_name))
            .is_err()
    );
}

#[test]
fn unicode_pair_alias_rejected_before_creation() {
    let dir = temp_dir("export");
    let rel_gw = export_gateway(&dir, "rel.db");
    // 11b. Unicode case-folded absent pair (élog / Élog) rejected in preflight on APFS.
    let probe_u1 = dir.join("éprobe");
    let probe_u2 = dir.join("Éprobe");
    std::fs::write(&probe_u1, b"x").unwrap();
    let is_unicode_ci = probe_u2.exists();
    let _ = std::fs::remove_file(&probe_u1);
    if is_unicode_ci {
        assert!(
            rel_gw
                .validate_export_targets(&dir.join("élog"), &dir.join("Élog"))
                .is_err()
        );
        assert!(!dir.join("élog").exists());
    }
}

#[cfg(unix)]
#[test]
fn missing_parent_pin_resolves_symlink_before_dotdot() {
    let dir = temp_dir("symlink");
    // 11c. Symlink-aware missing-parent pin: link -> base/sub, link/../missing/side.bin pins base/missing/side.bin.
    #[cfg(unix)]
    {
        let base = dir.join("sym_base");
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let link = dir.join("sym_link");
        std::os::unix::fs::symlink(&sub, &link).unwrap();
        let mut sym_gw = export_gateway(&dir, "sym.db");
        let sym_target = link.join("../missing/side.bin");
        assert!(
            sym_gw
                .export_bundle(&dir.join("sym_j.jsonl"), &sym_target)
                .is_err()
        );
        let expected_sc = std::fs::canonicalize(&base)
            .unwrap()
            .join("missing/side.bin");
        let (_, pin_s) = sym_gw.store().pinned_export_paths().unwrap();
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(pin_s.as_deref(), Some(expected_sc.as_os_str().as_bytes()));
    }
}

#[cfg(unix)]
#[test]
fn nonprivate_sidecar_halts_publication() {
    let dir = temp_dir("export");
    let mut rel_gw = export_gateway(&dir, "rel.db");
    // 11d. Post-commit export_bundle failure on a 0644 sidecar sets export_halted = true.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sc0644 = dir.join("sc0644.bin");
        std::fs::write(&sc0644, b"old").unwrap();
        std::fs::set_permissions(&sc0644, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            rel_gw
                .export_bundle(&dir.join("j_for_0644.jsonl"), &sc0644)
                .is_err()
        );
        assert!(rel_gw.store().is_export_halted().unwrap());
    }
}
