use super::*;

#[test]
fn exclusive_store_lock_rejects_reopen_and_symlink_aliases() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        ..
    } = workspace();
    let db_path = dir.join("capgate.db");
    let _store = StateStore::provision_with_root(&db_path, &epoch1, &ws).unwrap();
    assert!(StateStore::open_existing(&db_path, &deployment).is_err());
    #[cfg(unix)]
    {
        let alias = dir.join("db_alias.db");
        std::os::unix::fs::symlink(&db_path, &alias).unwrap();
        assert!(StateStore::open_existing(&alias, &deployment).is_err());
    }
}

#[test]
fn missing_verified_evaluator_fails_closed() {
    let dir = temp_dir("missing-evaluator");
    let elf_backend = EvaluatorBackend::VerifiedRattleElf {
        elf_path: dir.join("nonexistent"),
        expected_sha256: [0; 32],
        expected_sha512: [0; 64],
        timeout: std::time::Duration::from_secs(1),
    };
    assert!(elf_backend.evaluate(b"anything").is_err());
}

#[test]
fn workspace_binding_rejects_a_different_directory() {
    let Workspace {
        dir,
        ws,
        epoch1,
        gw_key,
        ..
    } = workspace();
    let db2 = dir.join("bound.db");
    let other_ws = dir.join("other_ws");
    std::fs::create_dir_all(&other_ws).unwrap();
    let bound_store = StateStore::provision_with_root(&db2, &epoch1, &ws).unwrap();
    let other_exec =
        WorkspaceExecutor::open(&other_ws, EnforcementMode::Cooperative, "local").unwrap();
    assert!(
        Gateway::new(
            bound_store,
            EvaluatorBackend::ReferenceRust,
            gw_key,
            other_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .is_err()
    );
}

#[test]
fn unbound_store_cannot_start_gateway() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 1. Unbound StateStore::provision() MUST be rejected by Gateway::new().
    let unbound_db = dir.join("unbound.db");
    let unbound_store = StateStore::provision(&unbound_db, &epoch1).unwrap();
    let exec_unbound = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    assert!(
        Gateway::new(
            unbound_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            exec_unbound,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .is_err()
    );
}

#[test]
fn empty_store_rejects_invalid_metadata() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        ..
    } = workspace();

    // 8a. Empty log with nonzero clock_hwm (lost checkpoint-only log) fails open_existing.
    let empty_hwm_db = dir.join("empty_hwm.db");
    drop(StateStore::provision_with_root(&empty_hwm_db, &epoch1, &ws).unwrap());
    {
        let c = rusqlite::Connection::open(&empty_hwm_db).unwrap();
        c.execute("UPDATE meta SET clock_hwm = 100 WHERE id = 1", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&empty_hwm_db, &deployment).is_err());

    // 8b. Empty log with mismatched epochs deployment fails open_existing.
    let empty_dep_db = dir.join("empty_dep.db");
    drop(StateStore::provision_with_root(&empty_dep_db, &epoch1, &ws).unwrap());
    let wrong_dep = Deployment {
        audience: CanonicalName::parse("other-aud").unwrap(),
        workspace: ObjectId::from_bytes([0x99; 16]).unwrap(),
    };
    {
        let c = rusqlite::Connection::open(&empty_dep_db).unwrap();
        c.execute(
            "UPDATE meta SET deployment = ?1 WHERE id = 1",
            rusqlite::params![wrong_dep.to_bytes()],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&empty_dep_db, &wrong_dep).is_err());
}

#[test]
fn provision_refuses_existing_companions() {
    let Workspace {
        dir, ws, epoch1, ..
    } = workspace();
    // 23a. Provisioning rejects any pre-existing SQLite companion sentinel (even 0600).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["-wal", "-shm", "-journal"] {
            let db23 = dir.join(format!("comp23{suffix}.db"));
            let comp = std::path::PathBuf::from(format!("{}{suffix}", db23.display()));
            std::fs::write(&comp, b"sentinel").unwrap();
            std::fs::set_permissions(&comp, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                StateStore::provision_with_root(&db23, &epoch1, &ws).is_err(),
                "provision must reject pre-existing {suffix}"
            );
            assert_eq!(
                std::fs::read(&comp).unwrap(),
                b"sentinel",
                "provision must NOT delete pre-existing {suffix}"
            );
        }
    }
}
