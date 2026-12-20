use super::*;

fn recorded_store() -> (std::path::PathBuf, Deployment, ValidatedEpoch, Gateway) {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                deployment,
                gw_key,
                epoch1,
                ..
            },
        epoch2,
        sub,
        rev,
        ..
    } = scenario();
    // 2. Provision bound store, execute an action, revoke the grant.
    let db_path = dir.join("main.db");
    let store = StateStore::provision_with_root(&db_path, &epoch1, &ws).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();

    assert_eq!(
        gw.submit_action(&sub).unwrap().decision.decision,
        DecisionKind::Allow
    );
    assert_eq!(
        gw.submit_revoke(&rev).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );

    (dir, deployment, epoch2, gw)
}

#[test]
fn bound_store_replay_rejects_inconsistent_state() {
    let (dir, deployment, _, mut gw) = recorded_store();
    let db_path = dir.join("main.db");
    // 3. validate_export_targets rejects identical path before writing without halting.
    let same = dir.join("same.bin");
    assert!(gw.validate_export_targets(&same, &same).is_err());
    assert!(!gw.store().is_export_halted().unwrap());
    let jsonl = dir.join("ok.jsonl");
    let sidecar = dir.join("ok.sidecar");
    gw.export_bundle(&jsonl, &sidecar).unwrap();
    #[cfg(unix)]
    {
        let hard_sc = dir.join("hard_sc.bin");
        std::fs::hard_link(&jsonl, &hard_sc).unwrap();
        assert!(gw.export_bundle(&jsonl, &hard_sc).is_err());
        // JSONL content was NOT overwritten by sidecar!
        let text = std::fs::read_to_string(&jsonl).unwrap();
        assert!(text.starts_with("{\"record\":\""));
    }

    // 4. Halted conflict cannot be bypassed by exporting to a different JSONL path.
    let bad_jsonl = dir.join("bad.jsonl");
    std::fs::write(&bad_jsonl, "{\"record\":\"deadbeef\"}\n").unwrap();
    assert!(gw.sync_jsonl_export(&bad_jsonl).is_err());
    let dodge_jsonl = dir.join("dodge.jsonl");
    assert!(gw.export_bundle(&dodge_jsonl, &sidecar).is_err());
    assert!(gw.store().is_export_halted().unwrap());

    // 5. Clean shutdown appends a final checkpoint.
    gw.shutdown().unwrap();

    // 6. Hard-linked DB across different directories fails open_existing.
    #[cfg(unix)]
    {
        let other_dir = dir.join("other");
        std::fs::create_dir_all(&other_dir).unwrap();
        let hl_db = other_dir.join("hl.db");
        std::fs::hard_link(&db_path, &hl_db).unwrap();
        assert!(StateStore::open_existing(&hl_db, &deployment).is_err());
        assert!(StateStore::open_existing(&db_path, &deployment).is_err());
        std::fs::remove_file(&hl_db).unwrap();
    }

    // Sanity check: unmodified DB reopens cleanly.
    drop(StateStore::open_existing(&db_path, &deployment).unwrap());
}

fn snapshot() -> (std::path::PathBuf, Deployment, ValidatedEpoch) {
    let (dir, deployment, epoch2, gw) = recorded_store();
    gw.shutdown().unwrap();
    let path = dir.join("copy.db");
    std::fs::copy(dir.join("main.db"), &path).unwrap();
    drop(StateStore::open_existing(&path, &deployment).unwrap());
    (path, deployment, epoch2)
}

#[test]
fn reopen_rejects_lost_tombstone() {
    // 7a. Lost tombstone after signed revocation ACK fails open_existing.
    let (p_tomb, deployment, _) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_tomb).unwrap();
        c.execute("DELETE FROM tombstones", []).unwrap();
    }
    assert!(StateStore::open_existing(&p_tomb, &deployment).is_err());
}

#[test]
fn reopen_rejects_stale_current_epoch() {
    // 7b. Stale meta.current_epoch when epoch 2 exists fails open_existing.
    let (p_ep, deployment, epoch2) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_ep).unwrap();
        c.execute(
            "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                2i64,
                epoch2.policy_bytes(),
                epoch2.trust_bytes(),
                epoch2.policy_digest().as_bytes().as_slice(),
            ],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&p_ep, &deployment).is_err());
}

#[test]
fn reopen_rejects_stale_clock() {
    // 7c. Stale meta.clock_hwm behind recorded_at fails open_existing.
    let (p_hwm, deployment, _) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_hwm).unwrap();
        c.execute("UPDATE meta SET clock_hwm = 0 WHERE id = 1", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&p_hwm, &deployment).is_err());
}

#[test]
fn reopen_rejects_incorrect_record_hash() {
    // 7d. Stale cached log.record_hash fails open_existing.
    let (p_hash, deployment, _) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_hash).unwrap();
        c.execute(
            "UPDATE log SET record_hash = ?1 WHERE log_index = (SELECT MAX(log_index) FROM log)",
            rusqlite::params![vec![0xAAu8; 64]],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&p_hash, &deployment).is_err());
}

#[test]
fn reopen_rejects_incorrect_domain() {
    // 7e. Tampered cached log.domain fails open_existing.
    let (p_dom, deployment, _) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_dom).unwrap();
        c.execute("UPDATE log SET domain = 9 WHERE log_index = 1", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&p_dom, &deployment).is_err());
}

#[test]
fn reopen_rejects_reverted_attempt() {
    // 7f. Completed attempt reverted to CLAIMED (unchanged row count!) fails open_existing.
    let (p_att, deployment, _) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_att).unwrap();
        c.execute("UPDATE attempts SET status = 'CLAIMED'", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&p_att, &deployment).is_err());
}

#[test]
fn reopen_rejects_missing_root_binding() {
    // 7g. Missing root_bindings row fails open_existing.
    let (p_rb, deployment, _) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_rb).unwrap();
        c.execute("DELETE FROM root_bindings", []).unwrap();
    }
    assert!(StateStore::open_existing(&p_rb, &deployment).is_err());
}

#[test]
fn reopen_rejects_stale_epoch_digest() {
    // 7h. Stale epochs.policy_digest fails open_existing immediately.
    let (p_pd, deployment, _) = snapshot();
    {
        let c = rusqlite::Connection::open(&p_pd).unwrap();
        c.execute(
            "UPDATE epochs SET policy_digest = ?1 WHERE epoch = 1",
            rusqlite::params![vec![0x55u8; 64]],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&p_pd, &deployment).is_err());
}
