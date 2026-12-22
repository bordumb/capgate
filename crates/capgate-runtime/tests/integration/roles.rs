use super::*;
use capgate_runtime::{EpochError, RuntimeError};

#[test]
fn recorded_leaf_cannot_be_promoted() {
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
        pol1_digest,
        ..
    } = scenario();
    // 24a (P1-C): activating an epoch that promotes a previously recorded leaf into Root fails
    // and leaves epoch 1, log, and reopen intact.
    {
        let db24 = dir.join("p24.db");
        let s24 = StateStore::provision_with_root(&db24, &epoch1, &ws).unwrap();
        let e24 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw24 = Gateway::new(
            s24,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e24,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let cid24 = ObjectId::from_bytes([0xD1; 16]).unwrap();
        let h0 = build_signed_hop(
            &root,
            DomainId::RootGrant,
            &HopBody {
                chain_id: cid24,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xD2; 16]).unwrap(),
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
        let cb24 = DelegationChain::encode_from_signed(&[h0]).unwrap();
        let ch24 = DelegationChain::decode_exact(&cb24).unwrap();
        let sub24 = build_action_submission(
            &cb24,
            &ch24,
            &leaf,
            &deployment,
            pol1_digest,
            cid24,
            1,
            ObjectId::from_bytes([0xD3; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        gw24.submit_action(&sub24).unwrap();
        let log_len24 = gw24.store().load_log_records().unwrap().len();
        drop(gw24);

        let mut s24_rot = StateStore::open_existing(&db24, &deployment).unwrap();
        let make_ep2 = |mut entries: Vec<TrustEntry>| {
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: 2, entries };
            let policy = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Ed25519Compat,
                mode: EnforcementMode::Cooperative,
                epoch: 2,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
                observation: None,
            };
            ValidatedEpoch::validate(policy, trust).unwrap()
        };
        let ep2_promote_leaf = make_ep2(vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::Root,
                key: leaf.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ]);
        let promote_err = s24_rot
            .activate_epoch(
                &ep2_promote_leaf,
                ep2_promote_leaf.policy_digest().as_bytes(),
                now,
                now + 86_400,
            )
            .expect_err("P1-C: promoting recorded leaf into Root must fail");
        assert!(
            matches!(
                promote_err,
                RuntimeError::Epoch(EpochError::DelegatedPromotion)
            ),
            "expected delegated/leaf error, got: {promote_err}"
        );
        assert_eq!(s24_rot.current_epoch().unwrap().policy().epoch, 1);
        assert_eq!(s24_rot.load_log_records().unwrap().len(), log_len24);
        drop(s24_rot);
        let s24_reopen = StateStore::open_existing(&db24, &deployment).unwrap();
        assert_eq!(s24_reopen.current_epoch().unwrap().policy().epoch, 1);
    }
}

#[test]
fn existing_trust_keys_cannot_swap_roles() {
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
    let db = dir.join("roles.db");
    let mut store = StateStore::provision_with_root(&db, &epoch1, &ws).unwrap();
    let swapped = make_epoch(2, &gw_pub, &root_pub, &deployment, now);
    let result = store.activate_epoch(
        &swapped,
        swapped.policy_digest().as_bytes(),
        now,
        now + 86_400,
    );
    assert!(matches!(
        result,
        Err(RuntimeError::Epoch(EpochError::RoleChange))
    ));
    assert_eq!(store.current_epoch().unwrap().policy().epoch, 1);
    assert!(store.load_log_records().unwrap().is_empty());
    drop(store);
    let reopened = StateStore::open_existing(&db, &deployment).unwrap();
    assert_eq!(reopened.current_epoch().unwrap().policy().epoch, 1);
}

#[test]
fn component_ownership_survives_rotation() {
    let Workspace {
        dir,
        ws,
        now,
        deployment,
        ..
    } = workspace();
    // 24c (P1-E): reusing a hybrid component public key under a different kid across epochs fails!
    {
        let h_root1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let h_root2_other = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let h_gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        // Construct h_root_reused with h_root1's Ed25519 component + h_root2_other's ML-DSA-65 component.
        let s1 = h_root1.to_secret_bytes();
        let s2 = h_root2_other.to_secret_bytes();
        let mut reused_secret = Vec::with_capacity(65);
        reused_secret.push(SuiteId::HybridEd25519MlDsa65.as_u8());
        reused_secret.extend_from_slice(&s1[1..33]);
        reused_secret.extend_from_slice(&s2[33..65]);
        let h_root_reused = KeyPair::from_secret_bytes(&reused_secret).unwrap();
        let make_h_ep = |ep: u64, rkey: &capgate_protocol::EncodedKey| {
            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: rkey.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: h_gw.public_key(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: ep, entries };
            let policy = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Default,
                mode: EnforcementMode::Cooperative,
                epoch: ep,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
                observation: None,
            };
            ValidatedEpoch::validate(policy, trust).unwrap()
        };
        let db24e = dir.join("p24e.db");
        let mut s24e =
            StateStore::provision_with_root(&db24e, &make_h_ep(1, &h_root1.public_key()), &ws)
                .unwrap();
        let ep_h_reused = make_h_ep(2, &h_root_reused.public_key());
        assert!(
            s24e.activate_epoch(
                &ep_h_reused,
                ep_h_reused.policy_digest().as_bytes(),
                now,
                now + 86_400,
            )
            .is_err(),
            "P1-E: reusing Ed25519 component across hybrid roots must fail"
        );
        // Positive control: retaining the exact same composite or rotating to a fully fresh key succeeds.
        let ep_h_other = make_h_ep(2, &h_root2_other.public_key());
        s24e.activate_epoch(
            &ep_h_other,
            ep_h_other.policy_digest().as_bytes(),
            now,
            now + 86_400,
        )
        .unwrap();
    }
}

#[test]
fn rotation_after_same_second_event_is_rejected() {
    let Scenario {
        base:
            Workspace {
                dir,
                ws,
                now,
                deployment,
                gw_pub,
                epoch1,
                gw_secret_bytes,
                ..
            },
        epoch2,
        ..
    } = scenario();
    // 25. P1-3a: same-second rotation after a recorded event MUST be rejected;
    // waiting until the next wall second succeeds and produces a disjointly verifiable log!
    {
        let db25 = dir.join("p25_rot.db");
        let s25 = StateStore::provision_with_root(&db25, &epoch1, &ws).unwrap();
        let e25 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw25 = Gateway::new(
            s25,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e25,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        gw25.append_checkpoint().unwrap();
        let t1 = gw25.store().clock_high_water().unwrap();
        drop(gw25);

        let mut s25_r = StateStore::open_existing(&db25, &deployment).unwrap();
        let cur_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if cur_s == t1 {
            assert!(
                s25_r
                    .activate_epoch(&epoch2, epoch2.policy_digest().as_bytes(), t1, now + 86_400,)
                    .is_err(),
                "same-second rotation must fail closed"
            );
            while std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                <= t1
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        s25_r
            .activate_epoch(
                &epoch2,
                epoch2.policy_digest().as_bytes(),
                t1 + 1,
                now + 86_400,
            )
            .unwrap();
        let e25_r = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw25_r = Gateway::new(
            s25_r,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e25_r,
            AnchoredClock::from_system_checked(t1 + 1).unwrap(),
        )
        .unwrap();
        gw25_r.append_checkpoint().unwrap();
        let recs = gw25_r.store().load_log_records().unwrap();
        let mut hist = BTreeMap::new();
        hist.insert(1, epoch1.clone());
        hist.insert(2, epoch2.clone());
        let ivs = vec![
            capgate_crypto::EpochInterval {
                epoch: 1,
                policy_digest: *epoch1.policy_digest().as_bytes(),
                valid_from: 0,
                valid_until: t1 + 1,
            },
            capgate_crypto::EpochInterval {
                epoch: 2,
                policy_digest: *epoch2.policy_digest().as_bytes(),
                valid_from: t1 + 1,
                valid_until: u64::MAX,
            },
        ];
        // Also verify P1-3c: same-second epoch-1 + epoch-2 log MUST fail store reconciliation!
        let ep1_cp = gw25_r.store().load_log_records().unwrap()[0].clone();
        let ep1_hash =
            capgate_crypto::digest_slot(SuiteId::Ed25519Compat, DomainId::RecordDigest, &ep1_cp)
                .into_bytes();
        let bad_ep2_body = capgate_protocol::CheckpointRecordBody {
            common: capgate_protocol::RecordCommon {
                deployment: deployment.clone(),
                log_index: 2,
                recorded_at: t1,
                policy_digest: *epoch2.policy_digest().as_bytes(),
                signer_kid: key_id(&gw_pub),
                previous_record_hash: ep1_hash,
            },
            record_count: 1,
            head_record_hash: ep1_hash,
        };
        let mut bw = capgate_protocol::Writer::new();
        bad_ep2_body.encode(&mut bw);
        let (bad_ep2_rec, _) = capgate_crypto::sign_log_record(
            &KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            capgate_protocol::RecordDomain::Checkpoint,
            &bw.into_bytes(),
        )
        .unwrap();
        let bad_recs = vec![ep1_cp, bad_ep2_rec];
        assert!(
            matches!(
                capgate_crypto::verify_log_for_store_reconciliation(&bad_recs, &deployment, &hist),
                Err(capgate_crypto::CryptoError::SameSecondEpoch { .. })
            ),
            "P1-3c: same-second epoch advance must fail reconciliation"
        );
        verify_log_from_genesis(
            &recs,
            &deployment,
            &hist,
            &VerifyOptions {
                effective_intervals: Some(ivs),
                ..Default::default()
            },
        )
        .unwrap();
    }
}

#[test]
fn startup_rejects_swapped_roles() {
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
    // 26a (P1-F): empty-log startup rejects swapped trust roles before any write.
    {
        let db26f = dir.join("p26f.db");
        let s26f = StateStore::provision_with_root(&db26f, &epoch1, &ws).unwrap();
        drop(s26f);
        let mut swapped_entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: gw_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: root_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        swapped_entries.sort_by_key(|e| (e.role, key_id(&e.key)));
        let swapped_trust = TrustBundle {
            epoch: 2,
            entries: swapped_entries,
        };
        let swapped_pol = PolicyRecord {
            deployment: deployment.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 2,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &swapped_trust),
            observation: None,
        };
        let swapped_ep = ValidatedEpoch::validate(swapped_pol, swapped_trust).unwrap();
        {
            let c = rusqlite::Connection::open(&db26f).unwrap();
            c.execute(
                "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (2, ?1, ?2, ?3)",
                rusqlite::params![
                    swapped_ep.policy_bytes(),
                    swapped_ep.trust_bytes(),
                    swapped_ep.policy_digest().as_bytes().as_slice(),
                ],
            )
            .unwrap();
            c.execute("UPDATE meta SET current_epoch = 2 WHERE id = 1", [])
                .unwrap();
        }
        assert!(
            StateStore::open_existing(&db26f, &deployment).is_err(),
            "P1-F: empty-log startup must reject swapped trust roles"
        );
    }
}

#[test]
fn reject_delegated_component_reuse() {
    let Workspace {
        dir,
        ws,
        now,
        deployment,
        ..
    } = workspace();
    // 26b (P1-G): component reuse between trusted root and delegated leaf rejected in BOTH directions.
    {
        let r1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let r2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_h = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let leaf_h = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let mk_mixed = |a: &KeyPair, b: &KeyPair| {
            let sa = a.to_secret_bytes();
            let sb = b.to_secret_bytes();
            let mut buf = Vec::with_capacity(65);
            buf.push(SuiteId::HybridEd25519MlDsa65.as_u8());
            buf.extend_from_slice(&sa[1..33]);
            buf.extend_from_slice(&sb[33..65]);
            KeyPair::from_secret_bytes(&buf).unwrap()
        };
        let leaf_sharing_r1 = mk_mixed(&r1, &leaf_h);
        let r2_sharing_leaf = mk_mixed(&leaf_h, &r2);
        let mk_ep = |ep: u64, rk: &capgate_protocol::EncodedKey| {
            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: rk.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: gw_h.public_key(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: ep, entries };
            let pol = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Default,
                mode: EnforcementMode::Cooperative,
                epoch: ep,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
                observation: None,
            };
            ValidatedEpoch::validate(pol, trust).unwrap()
        };
        let db26g = dir.join("p26g.db");
        let mut s26g =
            StateStore::provision_with_root(&db26g, &mk_ep(1, &r1.public_key()), &ws).unwrap();
        let ep2_r2 = mk_ep(2, &r2.public_key());
        s26g.activate_epoch(
            &ep2_r2,
            ep2_r2.policy_digest().as_bytes(),
            now - 5,
            now + 86_400,
        )
        .unwrap();
        let e26g = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw26g = Gateway::new(
            s26g,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_h.to_secret_bytes()).unwrap(),
            e26g,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        // Forward: delegated leaf sharing retired r1's Ed25519 component must fail live.
        let cid_f = ObjectId::from_bytes([0xE1; 16]).unwrap();
        let hop_f = build_signed_hop(
            &r2,
            DomainId::RootGrant,
            &HopBody {
                chain_id: cid_f,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xE2; 16]).unwrap(),
                parent_kid: r2.kid(),
                parent_suite: r2.suite(),
                child: leaf_sharing_r1.public_key(),
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let cbf = DelegationChain::encode_from_signed(&[hop_f]).unwrap();
        let chf = DelegationChain::decode_exact(&cbf).unwrap();
        let sub_f = build_action_submission(
            &cbf,
            &chf,
            &leaf_sharing_r1,
            &deployment,
            *ep2_r2.policy_digest().as_bytes(),
            cid_f,
            1,
            ObjectId::from_bytes([0xE3; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        assert!(
            gw26g.submit_action(&sub_f).is_err(),
            "P1-G forward: delegated leaf reusing retired root component must fail"
        );
        // Reverse: valid read with leaf_h, then promoting a new root sharing leaf_h's component fails.
        let cid_ok = ObjectId::from_bytes([0xE4; 16]).unwrap();
        let hop_ok = build_signed_hop(
            &r2,
            DomainId::RootGrant,
            &HopBody {
                chain_id: cid_ok,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xE5; 16]).unwrap(),
                parent_kid: r2.kid(),
                parent_suite: r2.suite(),
                child: leaf_h.public_key(),
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let cbok = DelegationChain::encode_from_signed(&[hop_ok]).unwrap();
        let chok = DelegationChain::decode_exact(&cbok).unwrap();
        let sub_ok = build_action_submission(
            &cbok,
            &chok,
            &leaf_h,
            &deployment,
            *ep2_r2.policy_digest().as_bytes(),
            cid_ok,
            1,
            ObjectId::from_bytes([0xE6; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        gw26g.submit_action(&sub_ok).unwrap();
        drop(gw26g);
        let mut s26g_r = StateStore::open_existing(&db26g, &deployment).unwrap();
        let ep3_share = mk_ep(3, &r2_sharing_leaf.public_key());
        let ep3_err = s26g_r
            .activate_epoch(
                &ep3_share,
                ep3_share.policy_digest().as_bytes(),
                now,
                now + 86_400,
            )
            .expect_err("P1-G reverse: new root reusing recorded leaf component must fail");
        assert!(
            matches!(ep3_err, RuntimeError::Epoch(EpochError::ComponentReuse)),
            "expected component reuse error, got: {ep3_err}"
        );
    }
}

#[test]
fn same_second_rotation_fails_reconciliation() {
    let Workspace {
        now,
        deployment,
        root_pub,
        gw_pub,
        gw_secret_bytes,
        ..
    } = workspace();
    // 27a (P1-3d): same-second epoch 0 -> epoch 1 MUST fail reconciliation.
    {
        let make_ep_num = |ep: u64| {
            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: root_pub.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: gw_pub.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: ep, entries };
            let pol = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Ed25519Compat,
                mode: EnforcementMode::Cooperative,
                epoch: ep,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
                observation: None,
            };
            ValidatedEpoch::validate(pol, trust).unwrap()
        };
        let ep0 = make_ep_num(0);
        let ep1_z = make_ep_num(1);
        let gw_kp = KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap();
        let mk_cp = |idx: u64, prev: [u8; 64], ep: &ValidatedEpoch| {
            let body = capgate_protocol::CheckpointRecordBody {
                common: capgate_protocol::RecordCommon {
                    deployment: deployment.clone(),
                    log_index: idx,
                    recorded_at: now,
                    policy_digest: *ep.policy_digest().as_bytes(),
                    signer_kid: key_id(&gw_pub),
                    previous_record_hash: prev,
                },
                record_count: idx - 1,
                head_record_hash: prev,
            };
            let mut w = capgate_protocol::Writer::new();
            body.encode(&mut w);
            capgate_crypto::sign_log_record(
                &gw_kp,
                capgate_protocol::RecordDomain::Checkpoint,
                &w.into_bytes(),
            )
            .unwrap()
        };
        let (r1, h1) = mk_cp(1, [0u8; 64], &ep0);
        let (r2, _) = mk_cp(2, h1.into_bytes(), &ep1_z);
        let mut h01 = BTreeMap::new();
        h01.insert(0, ep0);
        h01.insert(1, ep1_z);
        assert!(
            matches!(
                capgate_crypto::verify_log_for_store_reconciliation(&[r1, r2], &deployment, &h01),
                Err(capgate_crypto::CryptoError::SameSecondEpoch { .. })
            ),
            "P1-3d: same-second epoch 0 -> 1 must fail reconciliation"
        );
    }
}
