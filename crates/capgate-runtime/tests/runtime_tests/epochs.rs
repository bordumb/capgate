use super::*;

#[test]
fn epoch_activation_rejects_switching_enforcement_mode() {
    let Workspace {
        dir,
        ws,
        deployment,
        epoch1,
        now,
        ..
    } = workspace();
    let mut store = StateStore::provision_with_root(&dir.join("capgate.db"), &epoch1, &ws).unwrap();
    let entries = epoch1.trust().entries.clone();
    let trust2 = TrustBundle { epoch: 2, entries };
    let policy2 = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Enforced,
        epoch: 2,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust2),
    };
    let epoch2 = ValidatedEpoch::validate(policy2, trust2).unwrap();
    assert!(
        store
            .activate_epoch(&epoch2, epoch2.policy_digest().as_bytes(), now, now + 3600)
            .is_err()
    );
}

#[test]
fn epoch_order_crosses_signed_boundary() {
    let Workspace {
        dir,
        ws,
        now,
        deployment,
        root_pub,
        gw_pub,
        epoch1,
        ..
    } = workspace();
    // 9c. Unsigned u64 epoch ordering across i64::MAX (activate 2^63 after 1, export, reopen).
    let hi_ep_num = 1u64 << 63;
    let hi_ep = make_epoch(hi_ep_num, &root_pub, &gw_pub, &deployment, now);
    let hi_db = dir.join("hi_epoch.db");
    let mut hi_store = StateStore::provision_with_root(&hi_db, &epoch1, &ws).unwrap();
    hi_store
        .activate_epoch(&hi_ep, hi_ep.policy_digest().as_bytes(), now, now + 86_400)
        .unwrap();
    let sc_bytes = hi_store.load_sidecar_bytes().unwrap();
    // First blob pair in sidecar must be epoch 1, NOT epoch 2^63!
    let mut r = capgate_protocol::Reader::new(&sc_bytes);
    let first_pol = r.read_blob(4096, "pol").unwrap();
    assert_eq!(PolicyRecord::decode_exact(first_pol).unwrap().epoch, 1);
    drop(hi_store);
    let reopened = StateStore::open_existing(&hi_db, &deployment).unwrap();
    assert_eq!(reopened.current_epoch().unwrap().policy().epoch, hi_ep_num);
    drop(reopened);
}

#[test]
fn epoch_rotation_preserves_revocation_cutoff() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                now,
                deployment,
                root_pub,
                gw_pub,
                epoch1,
                gw_secret_bytes,
                ..
            },
        leaf,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    // 20. Final-review P0: epoch 2 cuts off a root or receipt key; epoch 3 resetting revoked_at to 0
    // MUST be rejected on activate_epoch AND blocked on live transactions even if inserted directly.
    {
        for revoke_receipt in [false, true] {
            let r_db = dir.join(if revoke_receipt {
                "rev_receipt.db"
            } else {
                "rev_root.db"
            });
            let mut r_store = StateStore::provision_with_root(&r_db, &epoch1, &ws).unwrap();
            let make_rev_epoch = |ep: u64, root_rev: u64, gw_rev: u64| {
                let mut entries = vec![
                    TrustEntry {
                        role: TrustRole::Root,
                        key: root_pub.clone(),
                        valid_from: now - 3600,
                        valid_until: now + 86_400,
                        revoked_at: root_rev,
                    },
                    TrustEntry {
                        role: TrustRole::ReceiptSigner,
                        key: gw_pub.clone(),
                        valid_from: now - 3600,
                        valid_until: now + 86_400,
                        revoked_at: gw_rev,
                    },
                ];
                entries.sort_by_key(|e| (e.role, key_id(&e.key)));
                let trust = TrustBundle { epoch: ep, entries };
                let policy = PolicyRecord {
                    deployment: deployment.clone(),
                    profile: ProfileId::Ed25519Compat,
                    mode: EnforcementMode::Cooperative,
                    epoch: ep,
                    ttl_limit: 86_400,
                    skew: 30,
                    schema: SCHEMA_VERSION,
                    trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
                };
                ValidatedEpoch::validate(policy, trust).unwrap()
            };
            let ep2 = if revoke_receipt {
                make_rev_epoch(2, 0, now - 10)
            } else {
                make_rev_epoch(2, now - 10, 0)
            };
            let ep3_unrevoked = make_rev_epoch(3, 0, 0);
            r_store
                .activate_epoch(&ep2, ep2.policy_digest().as_bytes(), now - 5, now + 86_400)
                .unwrap();
            assert!(
                r_store
                    .activate_epoch(
                        &ep3_unrevoked,
                        ep3_unrevoked.policy_digest().as_bytes(),
                        now,
                        now + 86_400,
                    )
                    .is_err(),
                "activate_epoch must reject clearing historical revoked_at"
            );
            drop(r_store);

            // Simulate direct DB injection bypassing activate_epoch: live paths must STILL fail closed.
            {
                let c = rusqlite::Connection::open(&r_db).unwrap();
                c.execute(
                    "UPDATE epoch_windows SET valid_until = ?1 WHERE epoch = 2",
                    rusqlite::params![(now - 1) as i64],
                )
                .unwrap();
                c.execute(
                    "INSERT INTO epoch_windows (epoch, valid_from, valid_until) VALUES (3, ?1, ?2)",
                    rusqlite::params![(now - 1) as i64, (now + 86_400) as i64],
                )
                .unwrap();
                c.execute(
                    "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (3, ?1, ?2, ?3)",
                    rusqlite::params![
                        ep3_unrevoked.policy_bytes(),
                        ep3_unrevoked.trust_bytes(),
                        ep3_unrevoked.policy_digest().as_bytes().as_slice(),
                    ],
                )
                .unwrap();
                c.execute("UPDATE meta SET current_epoch = 3 WHERE id = 1", [])
                    .unwrap();
            }
            let r_store2 = StateStore::open_existing(&r_db, &deployment).unwrap();
            let r_exec2 =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let mut r_gw = Gateway::new(
                r_store2,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                r_exec2,
                AnchoredClock::from_system_checked(0).unwrap(),
            )
            .unwrap();
            let sub_r = build_action_submission(
                &chain_bytes,
                &chain,
                &leaf,
                &deployment,
                *ep3_unrevoked.policy_digest().as_bytes(),
                chain_id,
                1,
                ObjectId::from_bytes([if revoke_receipt { 0x91 } else { 0x92 }; 16]).unwrap(),
                now,
                ToolCallRecord {
                    schema: SCHEMA_VERSION,
                    operation: CallOperation::ReadFile,
                    resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                    content: Vec::new(),
                },
            );
            let res = r_gw.submit_action(&sub_r);
            assert!(
                matches!(
                    res,
                    Err(capgate_runtime::RuntimeError::Crypto(
                        capgate_crypto::CryptoError::KeyRevoked { .. }
                    ))
                ),
                "revoked key must stay blocked in epoch 3, got: {res:?}"
            );
        }
    }
}

#[test]
fn anchored_clock_tracks_second_boundary() {
    // 21. Final-review P1-1: AnchoredClock preserves subsecond precision through addition so
    // crossing a wall-second boundary advances mono_s accurately and avoids false zero-skew drift.
    {
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let wait_ms = (1000 - start.subsec_millis()).saturating_add(20).min(1050);
        let clock = AnchoredClock::from_system_checked(start.as_secs()).unwrap();
        let target_s = start.as_secs() + 1;
        std::thread::sleep(std::time::Duration::from_millis(u64::from(wait_ms)));
        let sampled = clock.sample_checked(0, 0).unwrap();
        assert!(
            sampled >= target_s,
            "expected sampled >= {target_s} after crossing second boundary, got {sampled}"
        );
    }
}

#[test]
fn retired_key_cannot_return_after_cutoff() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                now,
                root,
                deployment,
                root_pub,
                gw_pub,
                epoch1,
                gw_secret_bytes,
                ..
            },
        leaf,
        ..
    } = scenario();
    // 22. P1-A: a retired, cut-off key K from epoch 2 removed in epoch 3 MUST NOT
    // sign in a delegated leaf role under a distinct active root; a distinct key still succeeds.
    {
        let retired_k = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let retired_k_pub = retired_k.public_key();
        let p22_db = dir.join("p22_retired_k.db");
        let mut p22_store = StateStore::provision_with_root(&p22_db, &epoch1, &ws).unwrap();
        let mut ep2_entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::Root,
                key: retired_k_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: now - 10,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        ep2_entries.sort_by_key(|e| (e.role, key_id(&e.key)));
        let ep2_trust = TrustBundle {
            epoch: 2,
            entries: ep2_entries,
        };
        let ep2_policy = PolicyRecord {
            deployment: deployment.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 2,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &ep2_trust),
        };
        let ep2 = ValidatedEpoch::validate(ep2_policy, ep2_trust).unwrap();
        let ep3 = make_epoch(3, &root_pub, &gw_pub, &deployment, now);
        p22_store
            .activate_epoch(&ep2, ep2.policy_digest().as_bytes(), now - 10, now + 86_400)
            .unwrap();
        p22_store
            .activate_epoch(&ep3, ep3.policy_digest().as_bytes(), now, now + 86_400)
            .unwrap();
        let p22_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut p22_gw = Gateway::new(
            p22_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            p22_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();

        let bad_cid = ObjectId::from_bytes([0xC1; 16]).unwrap();
        let bad_hop0 = build_signed_hop(
            &root,
            DomainId::RootGrant,
            &HopBody {
                chain_id: bad_cid,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xC5; 16]).unwrap(),
                parent_kid: root.kid(),
                parent_suite: root.suite(),
                child: retired_k_pub,
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let bad_chain_bytes = DelegationChain::encode_from_signed(&[bad_hop0]).unwrap();
        let bad_chain = DelegationChain::decode_exact(&bad_chain_bytes).unwrap();
        let bad_sub = build_action_submission(
            &bad_chain_bytes,
            &bad_chain,
            &retired_k,
            &deployment,
            *ep3.policy_digest().as_bytes(),
            bad_cid,
            1,
            ObjectId::from_bytes([0xC2; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        assert!(
            p22_gw.submit_action(&bad_sub).is_err(),
            "retired cut-off key K must be rejected in delegated leaf role"
        );

        // Positive control: distinct fresh leaf key under active root succeeds in epoch 3.
        let good_cid = ObjectId::from_bytes([0xC3; 16]).unwrap();
        let good_hop0 = build_signed_hop(
            &root,
            DomainId::RootGrant,
            &HopBody {
                chain_id: good_cid,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xC6; 16]).unwrap(),
                parent_kid: root.kid(),
                parent_suite: root.suite(),
                child: leaf.public_key(),
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let good_chain_bytes = DelegationChain::encode_from_signed(&[good_hop0]).unwrap();
        let good_chain = DelegationChain::decode_exact(&good_chain_bytes).unwrap();
        let good_sub = build_action_submission(
            &good_chain_bytes,
            &good_chain,
            &leaf,
            &deployment,
            *ep3.policy_digest().as_bytes(),
            good_cid,
            1,
            ObjectId::from_bytes([0xC4; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let ok = p22_gw.submit_action(&good_sub).unwrap();
        assert_eq!(ok.decision.decision, DecisionKind::Allow);
        assert_eq!(ok.outcome, Some(capgate_protocol::ExecOutcome::Succeeded));
    }
}

#[cfg(unix)]
#[test]
fn epoch_windows_cover_activation_reopen_and_replay() {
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
        epoch2,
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
    // 29. P1-3d: live effective-window enforcement across provisioning,
    // activation, live actions/checkpoints, reopen, and offline replay.
    {
        let t0 = cur_now();
        // 29a. Future-window provisioned epoch rejects live actions and checkpoints until valid_from.
        let db_fut = dir.join("p29_fut.db");
        let mut s_fut =
            StateStore::provision_with_window(&db_fut, &epoch1, &ws, t0 + 60, t0 + 120).unwrap();
        let ep2_dig = *epoch2.policy_digest().as_bytes();
        // Use a contiguous boundary so a gap cannot mask the clock check.
        assert!(matches!(
            s_fut.activate_epoch(&epoch2, &ep2_dig, t0 + 120, t0 + 240),
            Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("outside the new epoch")
        ));
        let mut gw_fut = new_gateway(s_fut);
        assert!(
            matches!(
                gw_fut.submit_action(&signed_read(1, 0xE1)),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: action before epoch valid_from must fail closed"
        );
        assert!(
            matches!(
                gw_fut.append_checkpoint(),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: checkpoint before epoch valid_from must fail closed"
        );
        drop(gw_fut);

        // 29b. Expired-window provisioned epoch rejects live actions and checkpoints at/after valid_until.
        let db_exp = dir.join("p29_exp.db");
        let mut s_exp =
            StateStore::provision_with_window(&db_exp, &epoch1, &ws, t0 - 120, t0 - 1).unwrap();
        assert!(matches!(
            s_exp.activate_epoch(&epoch2, &ep2_dig, t0 - 1, t0),
            Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("outside the new epoch")
        ));
        let mut gw_exp = new_gateway(s_exp);
        assert!(
            matches!(
                gw_exp.submit_action(&signed_read(1, 0xE2)),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: action after epoch valid_until must fail closed"
        );
        assert!(
            matches!(
                gw_exp.append_checkpoint(),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: checkpoint after epoch valid_until must fail closed"
        );
        drop(gw_exp);

        // 29c. Rotate at a contiguous boundary and replay both epochs.
        // Keep the first clock inside the old window without racing a two-second deadline.
        let db_rot = dir.join("p29_rot.db");
        let boundary = t0;
        let s_rot =
            StateStore::provision_with_window(&db_rot, &epoch1, &ws, t0 - 60, boundary).unwrap();
        let mut gw_rot = Gateway::new(
            s_rot,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap(),
            AnchoredClock::fixed_for_test(t0 - 10),
        )
        .unwrap();
        let r1 = gw_rot.submit_action(&signed_read(1, 0xE3)).unwrap();
        assert_eq!(r1.decision.decision, DecisionKind::Allow);
        gw_rot.shutdown().unwrap();

        let mut s_rot2 = StateStore::open_existing(&db_rot, &deployment).unwrap();
        // Wrong pinned policy digest fails closed.
        assert!(
            s_rot2
                .activate_epoch(&epoch2, &[0x99; 64], boundary, boundary + 3600)
                .is_err()
        );
        // Gap after epoch 1 (boundary + 1 > boundary) fails closed.
        assert!(
            matches!(
                s_rot2.activate_epoch(&epoch2, &ep2_dig, boundary + 1, boundary + 3600),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("gap")
            ),
            "P1-3d: gap between epoch windows must fail closed"
        );
        // Overlap with epoch 1 start (t0 - 60 <= cur_from) fails closed.
        assert!(
            matches!(
                s_rot2.activate_epoch(&epoch2, &ep2_dig, t0 - 60, boundary + 3600),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("overlap")
            ),
            "P1-3d: overlapping epoch window must fail closed"
        );
        assert_eq!(s_rot2.current_epoch().unwrap().policy().epoch, 1);

        s_rot2
            .activate_epoch(&epoch2, &ep2_dig, boundary, boundary + 3600)
            .unwrap();
        let mut gw_rot2 = new_gateway(s_rot2);
        let sub_ep2 = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            ep2_dig,
            chain_id,
            2,
            ObjectId::from_bytes([0xE4; 16]).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let r2 = gw_rot2.submit_action(&sub_ep2).unwrap();
        assert_eq!(r2.decision.decision, DecisionKind::Allow);
        gw_rot2.shutdown().unwrap();

        // Reopen validates persisted epoch_windows against full signed log AND external replay matches!
        let s_rot3 = StateStore::open_existing(&db_rot, &deployment).unwrap();
        let persisted_ivs = s_rot3.epoch_intervals().unwrap();
        assert_eq!(persisted_ivs.len(), 2);
        assert_eq!(persisted_ivs[0].valid_until, boundary);
        assert_eq!(persisted_ivs[1].valid_from, boundary);
        let recs = s_rot3.load_log_records().unwrap();
        let mut hist = BTreeMap::new();
        hist.insert(1, epoch1.clone());
        hist.insert(2, epoch2.clone());
        let rep = capgate_crypto::verify_log_from_genesis(
            &recs,
            &deployment,
            &hist,
            &capgate_crypto::VerifyOptions {
                effective_intervals: Some(persisted_ivs.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rep.allowed_count, 2);
        assert_eq!(rep.succeeded_count, 2);
        drop(s_rot3);
        check_window_migration(&db_rot, &deployment, &persisted_ivs, &recs);
    }
}

fn check_window_migration(
    path: &std::path::Path,
    deployment: &Deployment,
    intervals: &[capgate_crypto::EpochInterval],
    records: &[Vec<u8>],
) {
    let migrate = |pins: &[capgate_crypto::EpochInterval]| {
        StateStore::migrate_epoch_windows(path, deployment, pins)
    };
    let open = || StateStore::open_existing(path, deployment);
    let sql = |stmt: &str| {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch(stmt)
            .unwrap();
    };
    // Neither an existing schedule nor a damaged partial one may be overwritten.
    assert!(migrate(intervals).is_err());
    sql("DELETE FROM epoch_windows WHERE epoch = 1");
    assert!(open().is_err());
    assert!(migrate(intervals).is_err());

    // Older stores may have no table, or an empty table from a prior open.
    for stmt in ["DROP TABLE epoch_windows", "DELETE FROM epoch_windows"] {
        sql(stmt);
        assert!(
            open()
                .err()
                .unwrap()
                .to_string()
                .contains("migrate-epoch-windows")
        );
        assert!(migrate(&intervals[..1]).is_err());
        let mut wrong = intervals.to_vec();
        wrong[1].policy_digest[0] ^= 1;
        assert!(migrate(&wrong).unwrap_err().to_string().contains("digest"));
        let mut gap = intervals.to_vec();
        gap[1].valid_from += 1;
        assert!(
            migrate(&gap)
                .unwrap_err()
                .to_string()
                .contains("contiguous")
        );
        let mut misplaced = intervals.to_vec();
        misplaced[0].valid_until = misplaced[0].valid_from + 1;
        misplaced[1].valid_from = misplaced[0].valid_until;
        assert!(
            migrate(&misplaced)
                .unwrap_err()
                .to_string()
                .contains("startup log replay")
        );
        // The failed migrations rolled back. An independently correct schedule still works.
        migrate(intervals).unwrap();
        let store = open().unwrap();
        assert_eq!(store.epoch_intervals().unwrap(), intervals);
        assert_eq!(store.load_log_records().unwrap(), records);
    }
}
