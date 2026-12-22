use super::*;

fn case_insensitive(dir: &std::path::Path) -> bool {
    let probe_u1 = dir.join("éprobe");
    let probe_u2 = dir.join("Éprobe");
    std::fs::write(&probe_u1, b"x").unwrap();
    let is_unicode_ci = probe_u2.exists();
    let _ = std::fs::remove_file(&probe_u1);
    is_unicode_ci
}

#[test]
fn unicode_companion_and_export_aliases() {
    let dir = temp_dir("unicode");
    if !case_insensitive(&dir) {
        return;
    }
    let cu_gw = export_gateway(&dir, "café0.db");
    assert!(
        cu_gw
            .validate_export_targets(&dir.join("CAFÉ0.DB-journal"), &dir.join("cu_sc.bin"))
            .is_err()
    );
    assert!(
        cu_gw
            .validate_export_targets(&dir.join("cu_j.jsonl"), &dir.join("CAFÉ0.DB-journal"))
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn repair_uses_existing_spelling() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    if !case_insensitive(&dir) {
        return;
    }
    // 12c. APFS case-spelling consistency: trigger conflict via PREVIOUS.JSONL on existing
    // previous.jsonl, repair in place, and recover via either spelling.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let prev_db = dir.join("prev.db");
        let prev_store = StateStore::provision_with_root(&prev_db, &epoch1, &ws).unwrap();
        let prev_exec =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut prev_gw = Gateway::new(
            prev_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            prev_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let prev_j = dir.join("previous.jsonl");
        let prev_upper = dir.join("PREVIOUS.JSONL");
        let prev_sc = dir.join("prev_sc.bin");
        std::fs::write(&prev_j, "{\"record\":\"bad\"}\n").unwrap();
        std::fs::set_permissions(&prev_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(prev_gw.export_bundle(&prev_upper, &prev_sc).is_err());
        assert!(prev_gw.store().is_export_halted().unwrap());
        std::fs::write(&prev_j, "").unwrap();
        prev_gw.export_bundle(&prev_j, &prev_sc).unwrap();
        assert!(!prev_gw.store().is_export_halted().unwrap());
    }
}

#[test]
fn unicode_companion_never_pinned() {
    let dir = temp_dir("unicode");
    if !case_insensitive(&dir) {
        return;
    }
    let mut cu2_gw = export_gateway(&dir, "café2.db");
    assert!(
        cu2_gw
            .sync_jsonl_export(&dir.join("CAFÉ2.DB-journal"))
            .is_err()
    );
    // Unusable target (companion alias) MUST NOT pin jsonl_pin!
    let (p2j, p2s) = cu2_gw.store().pinned_export_paths().unwrap();
    assert!(p2j.is_none() && p2s.is_none());
    // Valid replacement recovers cleanly and clears the halt!
    cu2_gw
        .export_bundle(&dir.join("cu2_ok.jsonl"), &dir.join("cu2_ok.sc"))
        .unwrap();
    assert!(!cu2_gw.store().is_export_halted().unwrap());
}

#[test]
fn overlong_target_never_pinned() {
    let dir = temp_dir("unicode");
    let mut cu2_gw = export_gateway(&dir, "café2.db");
    // 13b. export_bundle with 360-char JSONL basename halts WITHOUT pinning the unusable name.
    assert!(
        cu2_gw
            .export_bundle(&dir.join("z".repeat(360)), &dir.join("cu2_ok2.sc"))
            .is_err()
    );
    assert!(cu2_gw.store().is_export_halted().unwrap());
    let (p3j, _) = cu2_gw.store().pinned_export_paths().unwrap();
    assert!(p3j.is_none());
    cu2_gw
        .export_bundle(&dir.join("cu2_ok2.jsonl"), &dir.join("cu2_ok2.sc"))
        .unwrap();
    assert!(!cu2_gw.store().is_export_halted().unwrap());
}

#[test]
fn unicode_alias_releases_only_sidecar() {
    let dir = temp_dir("unicode");
    if !case_insensitive(&dir) {
        return;
    }
    let mut cu2_gw = export_gateway(&dir, "café2.db");
    // 13c. Missing parent with Unicode alias (missing/élog, missing/Élog): once dir exists,
    // retrying the pinned alias clears ONLY sidecar_pin so (missing/élog, missing/side.sc) recovers!
    let mdir = dir.join("m_unicode");
    let mj = mdir.join("élog");
    let ms_bad = mdir.join("Élog");
    let ms_good = mdir.join("side.sc");
    assert!(cu2_gw.export_bundle(&mj, &ms_bad).is_err());
    assert!(cu2_gw.store().is_export_halted().unwrap());
    std::fs::create_dir_all(&mdir).unwrap();
    assert!(cu2_gw.export_bundle(&mj, &ms_bad).is_err());
    let (mpj, mps) = cu2_gw.store().pinned_export_paths().unwrap();
    assert!(
        mpj.is_some() && mps.is_none(),
        "expected sidecar pin cleared"
    );
    cu2_gw.export_bundle(&mj, &ms_good).unwrap();
    assert!(!cu2_gw.store().is_export_halted().unwrap());
}

#[test]
fn reconcile_unicode_target_after_reopen() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    if !case_insensitive(&dir) {
        return;
    }
    // 15b. Pinned (missing/élog, missing/Élog) with élog ALREADY created before reopen
    // reconciles automatically in Gateway::new() and recovers with (missing/élog, missing/side.sc)!
    let e15_db = dir.join("e15b.db");
    let e15_store = StateStore::provision_with_root(&e15_db, &epoch1, &ws).unwrap();
    let e15_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut e15_gw = Gateway::new(
        e15_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e15_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let m15_dir = dir.join("m15_uni");
    let m15_j = m15_dir.join("élog");
    let m15_s_bad = m15_dir.join("Élog");
    let m15_s_good = m15_dir.join("side.sc");
    assert!(e15_gw.export_bundle(&m15_j, &m15_s_bad).is_err());
    let orig_pins = e15_gw.store().pinned_export_paths().unwrap();
    drop(e15_gw);

    // P1-1: replacing missing parent with a symlink to the bound workspace
    // MUST fail reconciliation WITHOUT overwriting the original pin!
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&ws, &m15_dir).unwrap();
        let redir_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
        let redir_exec =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let redir_err = Gateway::new(
            redir_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            redir_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(
            redir_err.is_err(),
            "expected workspace redirection error on reopen"
        );
        let check_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
        assert_eq!(
            check_store.pinned_export_paths().unwrap(),
            orig_pins,
            "symlink redirection must NOT rewrite pinned export paths"
        );
        drop(check_store);
        std::fs::remove_file(&m15_dir).unwrap();

        // P1-3: replacing missing parent with a symlink to a DIFFERENT external
        // directory MUST fail reconciliation WITHOUT rewriting the JSONL pin!
        let ext_other = dir.join("ext_other_dir");
        std::fs::create_dir_all(&ext_other).unwrap();
        std::os::unix::fs::symlink(&ext_other, &m15_dir).unwrap();
        let redir_ext_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
        let redir_ext_exec =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let redir_ext_err = Gateway::new(
            redir_ext_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            redir_ext_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(
            redir_ext_err.is_err(),
            "expected external parent symlink redirection error on reopen"
        );
        let check_store2 = StateStore::open_existing(&e15_db, &deployment).unwrap();
        assert_eq!(
            check_store2.pinned_export_paths().unwrap(),
            orig_pins,
            "external parent symlink redirection must NOT rewrite pinned export paths"
        );
        drop(check_store2);
        std::fs::remove_file(&m15_dir).unwrap();
    }

    std::fs::create_dir_all(&m15_dir).unwrap();
    std::fs::write(&m15_j, "").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&m15_j, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let e15_store2 = StateStore::open_existing(&e15_db, &deployment).unwrap();
    let e15_exec2 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut e15_gw2 = Gateway::new(
        e15_store2,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e15_exec2,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let (pj_rec, ps_rec) = e15_gw2.store().pinned_export_paths().unwrap();
    assert!(
        pj_rec.is_some() && ps_rec.is_none(),
        "expected alias sidecar pin reconciled on reopen"
    );
    e15_gw2.export_bundle(&m15_j, &m15_s_good).unwrap();
    assert!(!e15_gw2.store().is_export_halted().unwrap());
}

#[test]
fn preserve_original_pin_after_case_change() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = workspace();
    if !case_insensitive(&dir) {
        return;
    }
    let e15_db = dir.join("e15b.db");
    let e15_store = StateStore::provision_with_root(&e15_db, &epoch1, &ws).unwrap();
    let e15_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut e15_gw2 = Gateway::new(
        e15_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e15_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    // P2: APFS on-disk spelling Élog when original pin was élog:
    // original pin bytes remain élog, and recovery with (élog, side.sc) succeeds!
    let m15u_dir = dir.join("m15_upper");
    let m15u_j = m15u_dir.join("élog");
    let m15u_s_bad = m15u_dir.join("Élog");
    let m15u_s_good = m15u_dir.join("side.sc");
    assert!(e15_gw2.export_bundle(&m15u_j, &m15u_s_bad).is_err());
    let orig_u_pin_j = e15_gw2.store().pinned_export_paths().unwrap().0.unwrap();
    drop(e15_gw2);
    std::fs::create_dir_all(&m15u_dir).unwrap();
    std::fs::write(&m15u_s_bad, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&m15u_s_bad, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let e15u_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
    let e15u_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut e15u_gw = Gateway::new(
        e15u_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e15u_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let (pj_u, ps_u) = e15u_gw.store().pinned_export_paths().unwrap();
    assert_eq!(pj_u.as_deref(), Some(orig_u_pin_j.as_slice()));
    assert!(ps_u.is_none());
    e15u_gw.export_bundle(&m15u_j, &m15u_s_good).unwrap();
    assert!(!e15u_gw.store().is_export_halted().unwrap());
}
