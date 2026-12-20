use super::*;

#[test]
fn invalid_export_parents_preserve_pins() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    // 15a (platform-independent, outside is_unicode_ci):
    // ENOTDIR (regular_file/sub/log) and 360-char basename under missing parent do NOT pin!
    {
        let e15a_db = dir.join("e15a.db");
        let e15a_store = StateStore::provision_with_root(&e15a_db, &epoch1, &ws).unwrap();
        let e15a_exec =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut e15a_gw = Gateway::new(
            e15a_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e15a_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let reg_file = dir.join("reg_parent");
        std::fs::write(&reg_file, b"x").unwrap();
        assert!(
            e15a_gw
                .sync_jsonl_export(&reg_file.join("sub/log"))
                .is_err()
        );
        assert!(e15a_gw.store().is_export_halted().unwrap());
        assert_eq!(e15a_gw.store().pinned_export_paths().unwrap(), (None, None));
        assert!(
            e15a_gw
                .export_bundle(
                    &dir.join("missing_long").join("q".repeat(360)),
                    &dir.join("e15_sc.bin"),
                )
                .is_err()
        );
        let (pj15, _) = e15a_gw.store().pinned_export_paths().unwrap();
        assert!(pj15.is_none());
        // Valid replacement clears halt cleanly.
        e15a_gw
            .export_bundle(&dir.join("e15_ok.jsonl"), &dir.join("e15_sc.bin"))
            .unwrap();
        assert!(!e15a_gw.store().is_export_halted().unwrap());
        // P2: on an unhalted store, export_bundle(A, A) with a 360-char basename
        // must halt WITHOUT pinning A!
        let long_a = dir.join("a".repeat(360));
        assert!(e15a_gw.export_bundle(&long_a, &long_a).is_err());
        assert!(e15a_gw.store().is_export_halted().unwrap());
        assert_eq!(e15a_gw.store().pinned_export_paths().unwrap(), (None, None));
        e15a_gw
            .export_bundle(&dir.join("e15_ok1b.jsonl"), &dir.join("e15_sc1b.bin"))
            .unwrap();
        assert!(!e15a_gw.store().is_export_halted().unwrap());

        // Also verify lone unusable pin reconciliation on reopen (set directly in DB).
        drop(e15a_gw);
        {
            let c = rusqlite::Connection::open(&e15a_db).unwrap();
            let long_canon = std::fs::canonicalize(&dir).unwrap().join("a".repeat(360));
            let long_bytes = long_canon.to_string_lossy().into_owned().into_bytes();
            c.execute(
                "UPDATE meta SET export_halted = 1, export_jsonl_path = ?1, export_sidecar_path = NULL WHERE id = 1",
                rusqlite::params![long_bytes],
            )
            .unwrap();
        }
        let e15a_store2 = StateStore::open_existing(&e15a_db, &deployment).unwrap();
        let e15a_exec2 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut e15a_gw2 = Gateway::new(
            e15a_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e15a_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(e15a_gw2.store().is_export_halted().unwrap());
        assert_eq!(
            e15a_gw2.store().pinned_export_paths().unwrap(),
            (None, None),
            "expected lone unusable pin cleared on reopen"
        );
        e15a_gw2
            .export_bundle(&dir.join("e15_ok2.jsonl"), &dir.join("e15_sc2.bin"))
            .unwrap();
        assert!(!e15a_gw2.store().is_export_halted().unwrap());
    }
}

#[test]
fn workspace_identity_on_recovery() {
    let Scenario {
        base:
            Workspace {
                dir,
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
    // 14. Independent Unix test (runs on case-sensitive Linux CI too!):
    // rename between WorkspaceExecutor::open and Gateway::new fails closed with a workspace
    // conflict, leaving an existing PENDING attempt untouched until the bound root returns.
    #[cfg(unix)]
    {
        let rn_ws = dir.join("rn_ws");
        let rn_ws_new = dir.join("rn_ws_new");
        let rn_ws_fake = dir.join("rn_ws_fake");
        std::fs::create_dir_all(rn_ws.join("src")).unwrap();
        std::fs::write(rn_ws.join("src/a.txt"), "orig").unwrap();
        let rn_db = dir.join("rn.db");
        let rn_store = StateStore::provision_with_root(&rn_db, &epoch1, &rn_ws).unwrap();
        let rn_exec =
            WorkspaceExecutor::open(&rn_ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rn_gw = Gateway::new(
            rn_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rn_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let pending_sub = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes([0x25; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let (_, dec, _) = rn_gw.authorize_action_tx(&pending_sub).unwrap();
        assert_eq!(dec.decision, DecisionKind::Allow);
        let log_len_before = rn_gw.store().load_log_records().unwrap().len();
        drop(rn_gw);

        let rn_store2 = StateStore::open_existing(&rn_db, &deployment).unwrap();
        let rn_exec2 =
            WorkspaceExecutor::open(&rn_ws, EnforcementMode::Cooperative, "local").unwrap();
        std::fs::rename(&rn_ws, &rn_ws_new).unwrap();
        std::fs::create_dir_all(&rn_ws).unwrap();
        let err = match Gateway::new(
            rn_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rn_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        ) {
            Ok(_) => panic!("expected workspace conflict on Gateway::new"),
            Err(e) => e,
        };
        assert!(
            matches!(err, capgate_runtime::RuntimeError::Conflict(m) if m.contains("workspace")),
            "expected workspace conflict, got: {err:?}"
        );
        // Restore original bound root: log is untouched and pending attempt recovers cleanly.
        std::fs::rename(&rn_ws, &rn_ws_fake).unwrap();
        std::fs::rename(&rn_ws_new, &rn_ws).unwrap();
        let rn_store3 = StateStore::open_existing(&rn_db, &deployment).unwrap();
        assert_eq!(rn_store3.load_log_records().unwrap().len(), log_len_before);
        assert!(rn_store3.has_incomplete_attempts().unwrap());
        let rn_exec3 =
            WorkspaceExecutor::open(&rn_ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rn_gw3 = Gateway::new(
            rn_store3,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rn_exec3,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let (canceled, unknown) = rn_gw3.recover_incomplete().unwrap();
        assert_eq!((canceled, unknown), (1, 0));
    }
}

#[test]
fn temporary_directory_permissions_preserve_pins() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    // 16. P1-2: transient EACCES (0500 dir) MUST preserve pins and propagate error!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Skip only if running as root (root bypasses 0500 directory permissions).
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            let p_db = dir.join("perm.db");
            let p_store = StateStore::provision_with_root(&p_db, &epoch1, &ws).unwrap();
            let p_exec =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let mut p_gw = Gateway::new(
                p_store,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                p_exec,
                AnchoredClock::from_system_checked(0).unwrap(),
            )
            .unwrap();
            let p_dir = dir.join("perm_missing");
            let p_j = p_dir.join("log.jsonl");
            let p_s = dir.join("perm_valid.sc");
            assert!(p_gw.export_bundle(&p_j, &p_s).is_err());
            let pins_before = p_gw.store().pinned_export_paths().unwrap();
            assert!(pins_before.0.is_some() && pins_before.1.is_some());
            drop(p_gw);

            std::fs::create_dir_all(&p_dir).unwrap();
            std::fs::set_permissions(&p_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let p_store2 = StateStore::open_existing(&p_db, &deployment).unwrap();
            let p_exec2 =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let reopen_res = Gateway::new(
                p_store2,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                p_exec2,
                AnchoredClock::from_system_checked(0).unwrap(),
            );
            // Restore perms before asserting so cleanup always succeeds on panic.
            std::fs::set_permissions(&p_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                reopen_res.is_err(),
                "expected transient EACCES failure propagated from Gateway::new"
            );
            let p_store3 = StateStore::open_existing(&p_db, &deployment).unwrap();
            assert_eq!(
                p_store3.pinned_export_paths().unwrap(),
                pins_before,
                "transient EACCES must NOT erase pinned export paths"
            );
            let p_exec3 =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let mut p_gw3 = Gateway::new(
                p_store3,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                p_exec3,
                AnchoredClock::from_system_checked(0).unwrap(),
            )
            .unwrap();
            assert!(
                p_gw3
                    .export_bundle(&dir.join("unrelated.jsonl"), &p_s)
                    .is_err(),
                "unrelated JSONL must NOT clear halt after transient error"
            );
            p_gw3.export_bundle(&p_j, &p_s).unwrap();
            assert!(!p_gw3.store().is_export_halted().unwrap());
        }
    }
}

#[test]
fn relative_pins_survive_reopen() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    let _cwd_lock = CWD.lock().unwrap();
    // 17. P1-3: bare relative missing/log and missing/side.sc (no leading './',
    // no existing ancestor) MUST pin both resolved paths and block unrelated recovery.
    {
        let orig_cwd = std::env::current_dir().unwrap();
        let rel_base = dir.join("rel17_base");
        std::fs::create_dir_all(&rel_base).unwrap();
        let rel_db = dir.join("rel17.db");
        let rel_store = StateStore::provision_with_root(&rel_db, &epoch1, &ws).unwrap();
        let rel_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rel_gw = Gateway::new(
            rel_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rel_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let _guard = CwdGuard(orig_cwd);
        std::env::set_current_dir(&rel_base).unwrap();
        assert!(
            rel_gw
                .export_bundle(
                    std::path::Path::new("missing/log"),
                    std::path::Path::new("missing/side.sc"),
                )
                .is_err()
        );
        let (rpj, rps) = rel_gw.store().pinned_export_paths().unwrap();
        assert!(
            rpj.is_some() && rps.is_some(),
            "bare relative missing-dir export must pin both paths"
        );
        drop(rel_gw);

        let rel_store2 = StateStore::open_existing(&rel_db, &deployment).unwrap();
        let rel_exec2 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rel_gw2 = Gateway::new(
            rel_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rel_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            rel_gw2
                .export_bundle(&dir.join("other.jsonl"), &dir.join("other.sc"))
                .is_err(),
            "unrelated pair must NOT clear halt for bare relative missing-dir pin"
        );
        std::fs::create_dir_all(rel_base.join("missing")).unwrap();
        rel_gw2
            .export_bundle(
                std::path::Path::new("missing/log"),
                std::path::Path::new("missing/side.sc"),
            )
            .unwrap();
        assert!(!rel_gw2.store().is_export_halted().unwrap());
    }
}

#[test]
fn changed_export_targets_preserve_original_pins() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    // 18. P1-1 & P1-2: final symlinks rejected before writing; changed pinned leaf
    // (temporarily symlinked) preserves original pin bytes and fails reopen with Conflict!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sym_db = dir.join("sym18.db");
        let sym_store = StateStore::provision_with_root(&sym_db, &epoch1, &ws).unwrap();
        let sym_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut sym_gw = Gateway::new(
            sym_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            sym_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        sym_gw.append_checkpoint().unwrap();

        let victim_j = dir.join("victim_j.jsonl");
        let victim_s = dir.join("victim_s.bin");
        std::fs::write(&victim_j, b"keep-j").unwrap();
        std::fs::write(&victim_s, b"keep-s").unwrap();
        std::fs::set_permissions(&victim_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&victim_s, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link_j = dir.join("link_j.jsonl");
        let link_s = dir.join("link_s.bin");
        std::os::unix::fs::symlink(&victim_j, &link_j).unwrap();
        std::os::unix::fs::symlink(&victim_s, &link_s).unwrap();

        assert!(sym_gw.sync_jsonl_export(&link_j).is_err());
        assert_eq!(std::fs::read(&victim_j).unwrap(), b"keep-j");
        assert!(
            sym_gw
                .export_bundle(&link_j, &dir.join("ok18.bin"))
                .is_err()
        );
        assert_eq!(std::fs::read(&victim_j).unwrap(), b"keep-j");
        // Clear the valid sidecar pin left by the rejected link_j attempt.
        sym_gw
            .export_bundle(&dir.join("ok18.jsonl"), &dir.join("ok18.bin"))
            .unwrap();
        assert!(
            sym_gw
                .export_bundle(&dir.join("ok18_reset.jsonl"), &link_s)
                .is_err()
        );
        assert_eq!(std::fs::read(&victim_s).unwrap(), b"keep-s");

        // Recover cleanly first, then pin a real conflicting JSONL and replace its leaf with a symlink.
        sym_gw
            .export_bundle(&dir.join("ok18_reset.jsonl"), &dir.join("ok18_reset.bin"))
            .unwrap();
        let conf_j = dir.join("conf18.jsonl");
        let conf_s = dir.join("conf18.bin");
        std::fs::write(&conf_j, "{\"bad\":1}\n").unwrap();
        std::fs::set_permissions(&conf_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(sym_gw.export_bundle(&conf_j, &conf_s).is_err());
        let saved_pins = sym_gw.store().pinned_export_paths().unwrap();
        assert!(saved_pins.0.is_some() && saved_pins.1.is_some());
        drop(sym_gw);

        // Temporarily turn pinned JSONL leaf into a symlink to another regular file outside ws.
        std::fs::remove_file(&conf_j).unwrap();
        std::os::unix::fs::symlink(&victim_j, &conf_j).unwrap();
        let sym_store2 = StateStore::open_existing(&sym_db, &deployment).unwrap();
        let sym_exec2 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let reopen_err = Gateway::new(
            sym_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            sym_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(
            matches!(reopen_err, Err(capgate_runtime::RuntimeError::Conflict(_))),
            "changed pinned leaf must fail reopen with Conflict"
        );
        let check_sym = StateStore::open_existing(&sym_db, &deployment).unwrap();
        assert_eq!(
            check_sym.pinned_export_paths().unwrap(),
            saved_pins,
            "changed pinned leaf must NOT clear original pin"
        );
        drop(check_sym);

        // Restore original conflicting file: unrelated JSONL must still be refused!
        std::fs::remove_file(&conf_j).unwrap();
        std::fs::write(&conf_j, "{\"bad\":1}\n").unwrap();
        std::fs::set_permissions(&conf_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sym_store3 = StateStore::open_existing(&sym_db, &deployment).unwrap();
        let sym_exec3 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut sym_gw3 = Gateway::new(
            sym_store3,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            sym_exec3,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            sym_gw3
                .export_bundle(&dir.join("unrel18.jsonl"), &conf_s)
                .is_err()
        );
        drop(sym_gw3);

        // 19a. Replacing a pinned parent directory with a regular file (ENOTDIR) returns Conflict
        // and preserves both pins.
        let p19_dir = dir.join("p19_dir");
        let p19_dir_bak = dir.join("p19_dir_bak");
        std::fs::create_dir_all(&p19_dir).unwrap();
        let p19_j = p19_dir.join("conf.jsonl");
        let p19_s = p19_dir.join("conf.bin");
        std::fs::write(&p19_j, "{\"bad\":1}\n").unwrap();
        std::fs::set_permissions(&p19_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        let db19 = dir.join("p19.db");
        let s19 = StateStore::provision_with_root(&db19, &epoch1, &ws).unwrap();
        let e19 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw19 = Gateway::new(
            s19,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(gw19.export_bundle(&p19_j, &p19_s).is_err());
        let pins19 = gw19.store().pinned_export_paths().unwrap();
        assert!(pins19.0.is_some() && pins19.1.is_some());
        drop(gw19);

        std::fs::rename(&p19_dir, &p19_dir_bak).unwrap();
        std::fs::write(&p19_dir, b"not-a-dir").unwrap();
        let s19_nd = StateStore::open_existing(&db19, &deployment).unwrap();
        let e19_nd = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let nd_err = Gateway::new(
            s19_nd,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19_nd,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(matches!(
            nd_err,
            Err(capgate_runtime::RuntimeError::Conflict(_))
        ));
        let s19_chk = StateStore::open_existing(&db19, &deployment).unwrap();
        assert_eq!(s19_chk.pinned_export_paths().unwrap(), pins19);
        drop(s19_chk);
        std::fs::remove_file(&p19_dir).unwrap();
        std::fs::rename(&p19_dir_bak, &p19_dir).unwrap();

        // 19b. Temporary hard link from sidecar name to pinned JSONL returns Conflict and preserves
        // both pins instead of classifying as PairAlias.
        std::fs::hard_link(&p19_j, &p19_s).unwrap();
        let s19_hl = StateStore::open_existing(&db19, &deployment).unwrap();
        let e19_hl = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let hl_err = Gateway::new(
            s19_hl,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19_hl,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(matches!(
            hl_err,
            Err(capgate_runtime::RuntimeError::Conflict(_))
        ));
        let s19_chk2 = StateStore::open_existing(&db19, &deployment).unwrap();
        assert_eq!(s19_chk2.pinned_export_paths().unwrap(), pins19);
        drop(s19_chk2);
        std::fs::remove_file(&p19_s).unwrap();
        std::fs::write(&p19_j, "").unwrap();
        let s19_ok = StateStore::open_existing(&db19, &deployment).unwrap();
        let e19_ok = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw19_ok = Gateway::new(
            s19_ok,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19_ok,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            gw19_ok
                .export_bundle(&p19_j, &dir.join("unrel19.bin"))
                .is_err(),
            "unrelated sidecar must still be refused after hard-link removal"
        );
        gw19_ok.export_bundle(&p19_j, &p19_s).unwrap();
        assert!(!gw19_ok.store().is_export_halted().unwrap());
    }
}

#[test]
fn invalid_sidecar_cannot_displace_pin() {
    let Workspace {
        dir,
        ws,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    // 23b. preflight_exports_or_halt does not pin a bogus sidecar (non-sidecar bytes) on JSONL
    // conflict, and never populates an empty sidecar slot from a mismatched request.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db23b = dir.join("p23b.db");
        let s23b = StateStore::provision_with_root(&db23b, &epoch1, &ws).unwrap();
        let e23b = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw23b = Gateway::new(
            s23b,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e23b,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let (cp_idx, cp_hash) = gw23b.append_checkpoint().unwrap();
        // 23c. verify_anchor_matches_log accepts real checkpoint and rejects foreign/ahead anchors.
        gw23b
            .store()
            .verify_anchor_matches_log(cp_idx, &cp_hash)
            .unwrap();
        assert!(
            gw23b
                .store()
                .verify_anchor_matches_log(cp_idx, &[0xFF; 64])
                .is_err()
        );
        assert!(
            gw23b
                .store()
                .verify_anchor_matches_log(cp_idx + 1, &cp_hash)
                .is_err()
        );

        let j23a = dir.join("p23a.jsonl");
        let fake_sc = dir.join("fake_key_sidecar.bin");
        let bin_j = dir.join("unrelated_key.bin");
        std::fs::write(&bin_j, [0x01, 0xff, 0xfe, 0x00, 0x42]).unwrap();
        std::fs::set_permissions(&bin_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&fake_sc, b"not-a-sidecar-key-bytes").unwrap();
        std::fs::set_permissions(&fake_sc, std::fs::Permissions::from_mode(0o600)).unwrap();
        // P1-4b: unrelated binary file supplied as JSONL must NOT halt or displace pins!
        assert!(gw23b.preflight_exports_or_halt(&bin_j, &fake_sc).is_err());
        assert!(!gw23b.store().is_export_halted().unwrap());
        assert_eq!(gw23b.store().pinned_export_paths().unwrap(), (None, None));

        // P1-4a: empty 0600 sidecar with two hard links must NOT be pinned on JSONL conflict!
        std::fs::write(&j23a, "{\"record\":\"deadbeef\"}\n").unwrap();
        std::fs::set_permissions(&j23a, std::fs::Permissions::from_mode(0o600)).unwrap();
        let empty_sc = dir.join("empty23.bin");
        let empty_sc_hl = dir.join("empty23_hl.bin");
        std::fs::write(&empty_sc, b"").unwrap();
        std::fs::set_permissions(&empty_sc, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&empty_sc, &empty_sc_hl).unwrap();
        assert!(gw23b.preflight_exports_or_halt(&j23a, &empty_sc).is_err());
        let (pj, ps) = gw23b.store().pinned_export_paths().unwrap();
        assert!(pj.is_some(), "conflicting JSONL must be pinned");
        assert!(ps.is_none(), "hard-linked empty sidecar must NOT be pinned");

        // Mismatched preflight(B, other) must NOT populate the empty sidecar slot.
        let j23b = dir.join("p23b.jsonl");
        let other_sc = dir.join("other23.bin");
        std::fs::write(&j23b, "{\"record\":\"cafebabe\"}\n").unwrap();
        std::fs::set_permissions(&j23b, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gw23b.preflight_exports_or_halt(&j23b, &other_sc).is_err());
        let (pj2, ps2) = gw23b.store().pinned_export_paths().unwrap();
        assert_eq!(pj2, pj);
        assert!(ps2.is_none());
    }
}
