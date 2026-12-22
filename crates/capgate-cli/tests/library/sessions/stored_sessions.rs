//! File modes, crash recovery and access to stored sessions.

use super::*;

#[test]
fn executable_file_modes_crash_linearizability_and_private_session_store_guards() {
    let tmp = TempDir::new("modes-and-crash");
    let dir = tmp.path();

    // 1. Defect 4c: Pre-existing 0777 or symlinked `--session-store` MUST fail closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let world_dir = dir.join("world_accessible_store");
        fs::create_dir_all(&world_dir).unwrap();
        fs::set_permissions(&world_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(LocalSessionStore::open_or_init(&world_dir).is_err());

        let real_dir = dir.join("real_private_store");
        fs::create_dir_all(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_dir = dir.join("symlink_store");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(LocalSessionStore::open_or_init(&sym_dir).is_err());
    }

    // 2. Defect 5a + Defect 4a/4b: `0755` executable file preservation AND crash-consistent `reconcile`!
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("spec-0023-crash").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = build_epoch(
        dep.clone(),
        1,
        ProfileId::Default,
        EnforcementMode::Cooperative,
        root.public_key(),
        gw_kp.public_key(),
        (now - 300, now + 3600),
    );
    let worker_chain = mint_root_grant_v2(
        &root,
        &worker.public_key(),
        dep,
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x07,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();

    let src = dir.join("src_tree");
    fs::create_dir_all(src.join("src/auth")).unwrap();
    fs::write(src.join("src/auth/login.rs"), "#!/bin/sh\necho old\n").unwrap();

    let store = LocalSessionStore::open_or_init(&dir.join("cstore")).unwrap();
    let ws_name = CanonicalName::parse("payments").unwrap();
    let head1 = store
        .init_workspace(&ws_name, &src, ProfileId::Default)
        .unwrap();
    assert_eq!(head1.revision(), 1);

    // Worker creates a new `0755` script `src/auth/hook.sh` and toggles `+x` (`0644 -> 0755`) on `src/auth/login.rs`!
    let allowlist = ScrubbedEnvAllowlist::default();
    let host_caps = HostContainmentCapabilities::probe();
    let cmd = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "printf '#!/bin/sh\\necho hook\\n' > src/auth/hook.sh && chmod 755 src/auth/hook.sh src/auth/login.rs"
            .to_owned(),
    ];
    let run_view = run_bounded_subprocess_session(
        &store,
        SessionRunParams {
            workspace_name: ws_name.clone(),
            requested_mode: Some(EnforcementMode::Cooperative),
            changes: SessionChangesMode::Review,
            session_id: None,
            worker_chain_bytes: &worker_chain,
            epoch: &epoch,
            live_state: None,
            host_caps: &host_caps,
            env_allowlist: &allowlist,
            now,
            command: &cmd,
        },
    )
    .unwrap();
    let sid = run_view.session_id();
    let (frozen_view, manifest, rendered) = store
        .freeze_or_diff_session(sid, Some(&epoch), None, Some(now))
        .unwrap();
    assert_eq!(frozen_view.status(), LocalSessionLifecycle::Frozen);
    #[cfg(unix)]
    {
        assert!(
            rendered.contains("@@ add src/auth/hook.sh mode=0000->0755 @@"),
            "rendered={rendered}"
        );
        assert!(
            rendered.contains("@@ modify src/auth/login.rs mode=0644->0755 @@"),
            "rendered={rendered}"
        );
    }

    // Build canonical `apply` `TypedToolCall` (`namespace_id = 4`):
    let payload = WorkspaceRevisionCallPayload::from_spec(WorkspaceRevisionCallSpec {
        op_bit: OP_BIT_WORKSPACE_APPLY,
        workspace_name: ws_name.clone(),
        session_id: sid,
        review_id: manifest.review_id(),
        base_revision: 1,
        candidate_sha512: *manifest.candidate_sha512(),
        changed_paths: manifest.changes().len() as u32,
        changed_bytes: manifest.changed_bytes(),
    });
    let apply_call = build_adapter_call_v2(
        SuiteId::HybridEd25519MlDsa65,
        NAMESPACE_LOCAL_WORKSPACE_REVISION,
        OP_BIT_WORKSPACE_APPLY,
        ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
        Some(*head1.effect_digest()),
        payload.to_bytes(),
    )
    .unwrap();

    // Simulate Crash Scenario A: `rev_2.snap`, `rev_2_tree`, and `ledger/<K1>.bin` were written to disk,
    // THEN process crashed BEFORE `head.bin` rename (`head.bin` is still at `r1` without `K1`)!
    let k1 = [0x11u8; 32];
    let rev2_snap = store.revision_snapshot_path(&ws_name, 2);
    let rev2_tree = dir.join("cstore/workspaces/payments/revisions/rev_2_tree");
    let cand_snap_bytes = fs::read(
        dir.join("cstore/sessions")
            .join(to_hex(sid.as_bytes()))
            .join("candidate.snap"),
    )
    .unwrap();
    fs::write(&rev2_snap, &cand_snap_bytes).unwrap();
    fs::create_dir_all(&rev2_tree).unwrap();
    fs::write(rev2_tree.join("orphan.txt"), b"orphan").unwrap();
    let mut lw = capgate_protocol::Writer::new();
    lw.write_bytes(b"CGWL\x01\0");
    lw.write_u8(OP_BIT_WORKSPACE_APPLY);
    lw.write_bytes(sid.as_bytes());
    lw.write_bytes(manifest.review_id().as_bytes());
    lw.write_u64(2);
    lw.write_bytes(&[0xAAu8; 64]);
    lw.write_blob(b"staged-uncommitted\n");
    let k1_ledger_path = dir
        .join("cstore/workspaces/payments/ledger")
        .join(format!("{}.bin", to_hex(&k1)));
    fs::write(&k1_ledger_path, lw.into_bytes()).unwrap();

    let adapter = LocalWorkspaceRevisionAdapter::new(store.clone());
    // `reconcile(k1)` MUST observe `(2, k1)` is NOT committed in `head.bin`, clean up uncommitted
    // `ledger/k1.bin` + orphan `rev_2.*`, and return `ConfirmedNoEffect`!
    assert_eq!(
        adapter
            .reconcile(&k1, &apply_call, ProfileId::Default)
            .unwrap(),
        AdapterReconcileOutcome::ConfirmedNoEffect
    );
    assert!(!k1_ledger_path.exists());
    assert!(!rev2_snap.exists());
    assert!(!rev2_tree.exists());

    // Save `Frozen` `meta.bin` snapshot so we can also simulate Crash Scenario B right after `head.bin` commits!
    let meta_path = dir
        .join("cstore/sessions")
        .join(to_hex(sid.as_bytes()))
        .join("meta.bin");
    let frozen_meta_bytes = fs::read(&meta_path).unwrap();

    // Fresh `execute(k2)` now succeeds cleanly (`r1 -> r2`) with zero `EEXIST`!
    let k2 = [0x22u8; 32];
    match adapter.execute(&k2, &apply_call, ProfileId::Default) {
        AdapterExecOutcome::Succeeded { effect_digest, .. } => {
            assert!(effect_digest.is_some());
        }
        other => panic!("expected Succeeded on k2 after orphan cleanup, got {other:?}"),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let hook_mode = fs::symlink_metadata(rev2_tree.join("src/auth/hook.sh"))
            .unwrap()
            .mode()
            & 0o777;
        let login_mode = fs::symlink_metadata(rev2_tree.join("src/auth/login.rs"))
            .unwrap()
            .mode()
            & 0o777;
        assert_eq!(hook_mode, 0o755);
        assert_eq!(login_mode, 0o755);
    }

    // Simulate Crash Scenario B: `head.bin` committed `(2, k2)` and `ledger/k2.bin` is durable,
    // THEN process crashed BEFORE `meta.bin` updated from `Frozen` to `Applied`!
    fs::write(&meta_path, &frozen_meta_bytes).unwrap();
    assert_eq!(
        store.inspect_session(sid).unwrap().status(),
        LocalSessionLifecycle::Frozen
    );
    match adapter
        .reconcile(&k2, &apply_call, ProfileId::Default)
        .unwrap()
    {
        AdapterReconcileOutcome::Succeeded { effect_digest, .. } => {
            assert!(effect_digest.is_some());
        }
        other => panic!("expected Succeeded on k2 after head.bin commit, got {other:?}"),
    }
    let healed = store.inspect_session(sid).unwrap();
    assert_eq!(healed.status(), LocalSessionLifecycle::Applied);
    assert_eq!(healed.published_revision(), Some(2));
}
