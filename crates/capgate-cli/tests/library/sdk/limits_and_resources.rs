//! Exclusions, limits, preconditions and custom resource types.

use super::*;

#[test]
fn schema_v2_range_reads_enforce_schema_match_and_verify_offline() {
    let dir = std::env::temp_dir().join(format!(
        "capgate-v2-{}",
        to_hex(random_object_id().unwrap().as_bytes())
    ));
    let workspace = dir.join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::write(workspace.join("src/data"), b"0123456789abcdef").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deployment = Deployment {
        audience: CanonicalName::parse("consumer").unwrap(),
        workspace: ObjectId::from_bytes([0x42; 16]).unwrap(),
    };
    let key = || KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let (root, gw, leaf) = (key(), key(), key());
    for (name, k) in [("root", &root), ("gateway", &gw), ("leaf", &leaf)] {
        save_keypair_exclusive(&dir.join(name), &dir.join(format!("{name}.pub")), k).unwrap();
    }
    let epoch = Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86400,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 600,
        valid_until: now + 86400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let state = dir.join("state.db");
    let gateway_key = dir.join("gateway");
    let reopen = opening();
    ProvisionFiles {
        policy: Some(&dir.join("policy")),
        trust: Some(&dir.join("trust")),
        ..Default::default()
    }
    .provision(&state, &workspace, &epoch, now - 600, now + 86400)
    .unwrap();
    let mut history = Writer::new();
    history.write_blob(epoch.policy_bytes());
    history.write_blob(epoch.trust_bytes());
    let history_path = dir.join("history");
    let windows_path = dir.join("windows");
    fs::write(&history_path, history.into_bytes()).unwrap();
    fs::write(
        &windows_path,
        format!(
            "1 {} {} {}\n",
            to_hex(epoch.policy_digest().as_bytes()),
            now - 600,
            now + 86400
        ),
    )
    .unwrap();
    let scope = ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap();
    let chain_bytes = mint_root_grant(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantParams {
            scope,
            mask: 1,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 900,
        },
    )
    .unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_bytes).unwrap();
    let jsonl = dir.join("audit");
    let sidecar = dir.join("sidecar");
    let anchor = dir.join("anchor");
    let config = GatewayConfig {
        state: &state,
        workspace: &workspace,
        gateway_key: &gateway_key,
        deployment: deployment.clone(),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };

    // A schema-1 call signed against the schema-2 policy digest must be rejected before commit.
    let wrong_schema_call =
        TypedToolCall::new_with_schema(SCHEMA_VERSION, CallOperation::ReadFile, scope, None)
            .unwrap();
    let wrong_sub =
        sign_typed_action(&chain, &leaf, epoch.policy(), 1, now, wrong_schema_call).unwrap();
    {
        let mut gw_inst = config.open(load_secret_key).unwrap();
        assert!(gw_inst.submit_action(&wrong_sub).is_err());
    }

    let submit_slice = |seq: u64, slice: ReadSlice| {
        let call = TypedToolCall::new_read_slice(scope, slice).unwrap();
        let sub = sign_typed_action(&chain, &leaf, epoch.policy(), seq, now, call).unwrap();
        let input = dir.join("req");
        write_artifact(&input, Artifact::Submission(&sub), &[]).unwrap();
        let report = config
            .submit_file(RequestKind::Action, &input, load_secret_key, |_| {})
            .unwrap();
        report.checkpoint.unwrap();
        assert!(report.export.unwrap().is_some());
        report.receipt
    };

    // Zero-byte stat probe, mid-file slice, and past-EOF clamped slice.
    let stat_slice = ReadSlice::new(0, 0).unwrap();
    let stat_res = submit_slice(1, stat_slice);
    assert_eq!(stat_res.decision.decision, DecisionKind::Allow);
    let stat_out = stat_res.output.unwrap();
    assert_eq!(
        decode_read_slice_output(&stat_out, stat_slice, 16 << 20).unwrap(),
        (16, &[][..])
    );

    let mid_slice = ReadSlice::new(4, 6).unwrap();
    let mid_res = submit_slice(2, mid_slice);
    let mid_out = mid_res.output.unwrap();
    assert_eq!(
        decode_read_slice_output(&mid_out, mid_slice, 16 << 20).unwrap(),
        (16, &b"456789"[..])
    );

    let tail_slice = ReadSlice::new(12, 32).unwrap();
    let tail_res = submit_slice(3, tail_slice);
    let tail_out = tail_res.output.unwrap();
    assert_eq!(
        decode_read_slice_output(&tail_out, tail_slice, 16 << 20).unwrap(),
        (16, &b"cdef"[..])
    );

    let _cp = config.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);

    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &history_path,
        effective_intervals: &windows_path,
        anchor: Some(&anchor),
    };
    let requirements = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let report = bundle.verify(&deployment, requirements).unwrap();
    assert_eq!(report.succeeded_count, 3);

    let mut supplied = std::collections::BTreeMap::new();
    supplied.insert(stat_res.auth_receipt_id, stat_out);
    supplied.insert(mid_res.auth_receipt_id, mid_out);
    supplied.insert(tail_res.auth_receipt_id, tail_out);
    assert!(
        bundle
            .investigate(&deployment, requirements, supplied.clone())
            .is_ok()
    );

    // Tampered slice payload length must fail independent replay even before digest check.
    supplied.insert(
        mid_res.auth_receipt_id,
        encode_read_slice_output(16, b"45678"),
    );
    assert!(
        bundle
            .investigate(&deployment, requirements, supplied)
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schema_v2_carve_outs_subtree_quotas_cas_and_effect_commitments() {
    use capgate_protocol::{NAMESPACE_FILESYSTEM, QuotaLimit};
    use capgate_runtime::StateBackend;
    use capgate_sdk::{
        GrantV2Params, attenuate_grant_v2, build_adapter_call_v2, compute_effect_digest,
        mint_root_grant_v2,
    };

    let dir = std::env::temp_dir().join(format!(
        "cg-v2-core-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws/packages/parser/src")).unwrap();
    fs::create_dir_all(dir.join("ws/packages/parser/secrets")).unwrap();
    fs::write(dir.join("ws/packages/parser/.env"), "API_KEY=topsecret\n").unwrap();
    fs::write(
        dir.join("ws/packages/parser/secrets/prod.key"),
        "PRIVATE_KEY\n",
    )
    .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let orch = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let worker_a = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let worker_b = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("v2.composable").unwrap(),
        workspace: ObjectId::from_bytes([0x7c; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = opening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();

    let ex_env = ResourceScope::parse_fs(MatchMode::Exact, "packages/parser/.env").unwrap();
    let ex_sec =
        ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser/secrets").unwrap();
    let orch_chain_raw = mint_root_grant_v2(
        &root,
        &orch.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser").unwrap(),
            excludes: vec![ex_sec, ex_env],
            quotas: vec![
                QuotaLimit::new(0, 1, 5).unwrap(),
                QuotaLimit::new(1, 64, 100).unwrap(),
            ],
            mask: 5, // read_file (1) + write_file (4)
            can_delegate: true,
            not_before: now - 60,
            exp: now + 900,
        },
    )
    .unwrap();

    // Negative attenuation check: dropping `.env` carve-out or omitting quota slot 1 fails closed!
    assert!(
        attenuate_grant_v2(
            &orch,
            &orch_chain_raw,
            &worker_a.public_key(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser")
                    .unwrap(),
                excludes: vec![ex_sec],
                quotas: vec![
                    QuotaLimit::new(0, 1, 4).unwrap(),
                    QuotaLimit::new(1, 64, 80).unwrap(),
                ],
                mask: 5,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 300,
            },
        )
        .is_err()
    );

    // Sibling A: `packages/parser` preserving both carve-outs, `80`-byte leaf quota.
    let chain_a_raw = attenuate_grant_v2(
        &orch,
        &orch_chain_raw,
        &worker_a.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser").unwrap(),
            excludes: vec![ex_env, ex_sec],
            quotas: vec![
                QuotaLimit::new(0, 1, 4).unwrap(),
                QuotaLimit::new(1, 64, 80).unwrap(),
            ],
            mask: 5,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    // Sibling B: write-only (`mask = 4`, zero read access!) on `packages/parser/src` (disjoint from
    // `.env` and `secrets/*`, so `excludes = []` is sound!), sharing Orchestrator's `100`-byte pool.
    let chain_b_raw = attenuate_grant_v2(
        &orch,
        &orch_chain_raw,
        &worker_b.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser/src")
                .unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 4).unwrap(),
                QuotaLimit::new(1, 64, 80).unwrap(),
            ],
            mask: 4,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let chain_a = capgate_protocol::DelegationChain::decode_exact(&chain_a_raw).unwrap();
    let chain_b = capgate_protocol::DelegationChain::decode_exact(&chain_b_raw).unwrap();
    let orch_tk =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root.kid(), chain_a.hops()[0].body());

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();

    // 1. Worker A attempts to read carved-out `.env` -> `Deny(ResourceDenied)` and consumes 0 quota.
    let deny_sub = sign_typed_action(
        &chain_a,
        &worker_a,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(SCHEMA_VERSION_V2, CallOperation::ReadFile, ex_env, None)
            .unwrap(),
    )
    .unwrap();
    let deny_res = gw.submit_action(&deny_sub).unwrap();
    assert_eq!(deny_res.decision.decision, DecisionKind::Deny);
    assert_eq!(deny_res.decision.reason, ReasonCode::ResourceDenied);
    assert_eq!(gw.store().quota_usage(&orch_tk).unwrap().settled, [0, 0]);

    // 2. Worker A performs create-only CAS (`expected_pre_state = [0; 64]`) writing 40 binary bytes.
    let ast_scope =
        ResourceScope::parse_fs(MatchMode::Exact, "packages/parser/src/ast.bin").unwrap();
    let v1_bytes = vec![0xffu8; 40];
    let cas_create = build_adapter_call_v2(
        worker_a.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        Some([0u8; 64]),
        v1_bytes.clone(),
    )
    .unwrap();
    let sub_a1 =
        sign_typed_action(&chain_a, &worker_a, epoch.policy(), 1, now, cas_create).unwrap();
    let res_a1 = gw.submit_action(&sub_a1).unwrap();
    assert_eq!(res_a1.decision.decision, DecisionKind::Allow);
    assert_eq!(res_a1.outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(
        fs::read(dir.join("ws/packages/parser/src/ast.bin")).unwrap(),
        v1_bytes
    );

    // 3. Worker B races with stale create-only CAS (`[0; 64]`, 50 bytes) -> `PreconditionFailed`,
    //    zero file mutation, AND 50-byte reservation is released!
    let stale_bytes = vec![0xaau8; 50];
    let cas_conflict = build_adapter_call_v2(
        worker_b.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        Some([0u8; 64]),
        stale_bytes,
    )
    .unwrap();
    let sub_b1 =
        sign_typed_action(&chain_b, &worker_b, epoch.policy(), 1, now, cas_conflict).unwrap();
    let res_b1 = gw.submit_action(&sub_b1).unwrap();
    assert_eq!(res_b1.decision.decision, DecisionKind::Allow);
    assert_eq!(res_b1.outcome, Some(ExecOutcome::PreconditionFailed));
    assert_eq!(
        fs::read(dir.join("ws/packages/parser/src/ast.bin")).unwrap(),
        v1_bytes
    );
    let counts_after_conflict = StateBackend::quota_usage(gw.store(), &orch_tk).unwrap();
    assert_eq!(counts_after_conflict.settled, [1, 40]);
    assert_eq!(counts_after_conflict.reserved, [0, 0]);
    assert_eq!(counts_after_conflict.released, [1, 50]);

    // 4. Worker B retries with matching `expected_pre_state = D(EffectDigest, v1_bytes)` (45 bytes) -> `Succeeded`!
    let v1_eff = compute_effect_digest(ProfileId::Ed25519Compat, &v1_bytes).into_bytes();
    let v2_bytes = vec![0x42u8; 45];
    let cas_swap = build_adapter_call_v2(
        worker_b.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        Some(v1_eff),
        v2_bytes.clone(),
    )
    .unwrap();
    let sub_b2 = sign_typed_action(&chain_b, &worker_b, epoch.policy(), 2, now, cas_swap).unwrap();
    let res_b2 = gw.submit_action(&sub_b2).unwrap();
    assert_eq!(res_b2.decision.decision, DecisionKind::Allow);
    assert_eq!(res_b2.outcome, Some(ExecOutcome::Succeeded));

    // 5. Shared ancestor pool enforcement: Orchestrator has `85 / 100` bytes settled. Even though
    //    Worker A still has `40 / 80` bytes left locally, a `20`-byte write (`85 + 20 = 105 > 100`)
    //    is denied with `ReasonCode::QuotaExceeded`!
    let over_pool = build_adapter_call_v2(
        worker_a.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        None,
        vec![0x11u8; 20],
    )
    .unwrap();
    let sub_a2 = sign_typed_action(&chain_a, &worker_a, epoch.policy(), 2, now, over_pool).unwrap();
    let res_a2 = gw.submit_action(&sub_a2).unwrap();
    assert_eq!(res_a2.decision.decision, DecisionKind::Deny);
    assert_eq!(res_a2.decision.reason, ReasonCode::QuotaExceeded);
    drop(gw);

    // Reopen SQLite (running full log consistency + `quotas::rebuild`) and commit final checkpoint.
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    let reopened = StateStore::open_existing(&state, &deployment).unwrap();
    let final_counts = reopened.quota_usage(&orch_tk).unwrap();
    assert_eq!(final_counts.settled, [2, 85]);
    assert_eq!(final_counts.reserved, [0, 0]);
    assert_eq!(final_counts.released, [1, 50]);
    drop(reopened);
    drop(guard);

    // 6. Offline audit verifies write-only Worker B's committed `effect_digest` against `v2_bytes`
    //    and rejects a 1-byte tampered candidate file!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let inv = bundle
        .investigate_with_effects(
            &deployment,
            reqs,
            Default::default(),
            Default::default(),
            std::collections::BTreeMap::from([(res_b2.auth_receipt_id, v2_bytes.clone())]),
        )
        .unwrap();
    assert_eq!(inv.report().precondition_failed_count, 1);
    assert!(inv.verified_effect_ids().contains(&res_b2.auth_receipt_id));
    assert_eq!(
        inv.report().quota_settled.get(&orch_tk).copied(),
        Some([2, 85])
    );
    assert_eq!(
        inv.report().quota_released.get(&orch_tk).copied(),
        Some([1, 50])
    );

    let mut tampered = v2_bytes;
    tampered[0] ^= 0xff;
    assert!(
        bundle
            .investigate_with_effects(
                &deployment,
                reqs,
                Default::default(),
                Default::default(),
                std::collections::BTreeMap::from([(res_b2.auth_receipt_id, tampered)]),
            )
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schema_v2_two_domain_resource_adapter_composition_and_unknown_quota_lock() {
    use capgate_protocol::QuotaLimit;
    use capgate_runtime::{AdapterExecOutcome, ResourceAdapter, RuntimeError};
    use capgate_sdk::{GrantV2Params, build_adapter_call_v2, mint_root_grant_v2};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockWarehouseAdapter {
        inject_uncertain: AtomicBool,
    }

    impl ResourceAdapter for MockWarehouseAdapter {
        fn namespace_id(&self) -> u16 {
            2
        }

        fn executor_id(&self) -> &str {
            "mock-sql-warehouse"
        }

        fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
            let body = call
                .adapter_v2()
                .ok_or(RuntimeError::Executor("expected AdapterCallV2".into()))?
                .adapter_body();
            let raw: [u8; 8] = body
                .try_into()
                .map_err(|_| RuntimeError::Executor("expected 8-byte row limit".into()))?;
            Ok([1, u64::from_le_bytes(raw)])
        }

        fn execute(
            &self,
            idempotency_key: &[u8; 32],
            call: &TypedToolCall,
            profile: ProfileId,
        ) -> AdapterExecOutcome {
            if self.inject_uncertain.load(Ordering::SeqCst) {
                return AdapterExecOutcome::Uncertain(RuntimeError::Executor(
                    "simulated upstream connection drop".into(),
                ));
            }
            let out = format!(
                "rows_ok:idk={}:target={}",
                &to_hex(idempotency_key)[..16],
                call.resource().path_str()
            )
            .into_bytes();
            let eff = capgate_crypto::compute_effect_digest(profile, &out).into_bytes();
            AdapterExecOutcome::Succeeded {
                output: out,
                effect_digest: Some(eff),
            }
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "cg-v2-ns2-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws")).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("v2.warehouse").unwrap(),
        workspace: ObjectId::from_bytes([0x8d; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = opening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();

    // Grant `warehouses/analytics` minus `warehouses/analytics/pii`, capped at `100` rows total!
    let chain_raw = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/analytics")
                .unwrap(),
            excludes: vec![
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/analytics/pii")
                    .unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 1, 5).unwrap(),
                QuotaLimit::new(1, 60, 100).unwrap(),
            ],
            mask: 1 << 3,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_raw).unwrap();
    let root_tk =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root.kid(), chain.hops()[0].body());

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();
    let adapter = Arc::new(MockWarehouseAdapter {
        inject_uncertain: AtomicBool::new(false),
    });
    gw.register_adapter(adapter.clone()).unwrap();

    let orders_target =
        ResourceScope::parse_resource(MatchMode::Exact, "warehouses/analytics/orders").unwrap();

    // 1. 30-row query succeeds (`settled = [1, 30]`).
    let q1 = build_adapter_call_v2(
        leaf.suite(),
        2,
        3,
        orders_target,
        None,
        30u64.to_le_bytes().to_vec(),
    )
    .unwrap();
    let r1 = gw
        .submit_action(&sign_typed_action(&chain, &leaf, epoch.policy(), 1, now, q1).unwrap())
        .unwrap();
    assert_eq!(r1.decision.decision, DecisionKind::Allow);
    assert_eq!(r1.outcome, Some(ExecOutcome::Succeeded));

    // 2. 50-row query drops upstream -> `ExecOutcome::Unknown` holds the `50`-row reservation!
    adapter.inject_uncertain.store(true, Ordering::SeqCst);
    let q2 = build_adapter_call_v2(
        leaf.suite(),
        2,
        3,
        orders_target,
        None,
        50u64.to_le_bytes().to_vec(),
    )
    .unwrap();
    let r2 = gw
        .submit_action(&sign_typed_action(&chain, &leaf, epoch.policy(), 2, now, q2).unwrap())
        .unwrap();
    assert_eq!(r2.decision.decision, DecisionKind::Allow);
    assert_eq!(r2.outcome, Some(ExecOutcome::Unknown));

    // 3. Follow-up 25-row query (`30 settled + 50 locked + 25 = 105 > 100`) -> `Deny(QuotaExceeded)`!
    adapter.inject_uncertain.store(false, Ordering::SeqCst);
    let q3 = build_adapter_call_v2(
        leaf.suite(),
        2,
        3,
        orders_target,
        None,
        25u64.to_le_bytes().to_vec(),
    )
    .unwrap();
    let r3 = gw
        .submit_action(&sign_typed_action(&chain, &leaf, epoch.policy(), 3, now, q3).unwrap())
        .unwrap();
    assert_eq!(r3.decision.decision, DecisionKind::Deny);
    assert_eq!(r3.decision.reason, ReasonCode::QuotaExceeded);
    drop(gw);

    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(guard);

    // 4. Vendor-independent offline verifier (with ZERO `MockWarehouseAdapter` registered!)
    //    verifies the entire log from genesis and reproduces exact settled + locked reservations!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();
    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    }
    .verify(
        &deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 2);
    assert_eq!(report.denied_count, 1);
    assert_eq!(report.unknown_count, 1);
    assert_eq!(report.quota_settled.get(&root_tk).copied(), Some([1, 30]));
    assert_eq!(report.quota_reserved.get(&root_tk).copied(), Some([1, 50]));
    assert!(
        report
            .host_assertions
            .iter()
            .any(|s| s.contains("adapter_cost ns=2 cost=[1, 30]"))
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schema_v2_reconcile_attempt_panic_lock_and_cost_verifier_audit() {
    use capgate_protocol::QuotaLimit;
    use capgate_runtime::{
        AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError, StateBackend,
    };
    use capgate_sdk::{
        AdapterCostVerifier, GrantV2Params, audit::EventKind, build_adapter_call_v2,
        compute_effect_digest, mint_root_grant_v2,
    };
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum FaultMode {
        PreFlightReject,
        WorkerPanic,
        UncertainDrop,
        Normal,
    }

    struct ReconcilableBrokerAdapter {
        exec_mode: Mutex<FaultMode>,
        reconcile_reply: Mutex<AdapterReconcileOutcome>,
    }

    impl ResourceAdapter for ReconcilableBrokerAdapter {
        fn namespace_id(&self) -> u16 {
            2
        }

        fn executor_id(&self) -> &str {
            "mock-reconcilable-broker"
        }

        fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
            let body = call
                .adapter_v2()
                .ok_or(RuntimeError::Executor("expected AdapterCallV2".into()))?
                .adapter_body();
            let raw: [u8; 8] = body
                .try_into()
                .map_err(|_| RuntimeError::Executor("expected 8-byte units".into()))?;
            Ok([1, u64::from_le_bytes(raw)])
        }

        fn execute(
            &self,
            _idempotency_key: &[u8; 32],
            _call: &TypedToolCall,
            profile: ProfileId,
        ) -> AdapterExecOutcome {
            let mode = *self.exec_mode.lock().unwrap();
            match mode {
                FaultMode::PreFlightReject => AdapterExecOutcome::ConfirmedNoEffect(
                    RuntimeError::Executor("pre-dispatch validation rejected zero-effect".into()),
                ),
                FaultMode::WorkerPanic => panic!("simulated adapter worker panic mid-flight"),
                FaultMode::UncertainDrop => AdapterExecOutcome::Uncertain(RuntimeError::Executor(
                    "upstream reply lost".into(),
                )),
                FaultMode::Normal => {
                    let out = b"normal-ok".to_vec();
                    let eff = compute_effect_digest(profile, &out).into_bytes();
                    AdapterExecOutcome::Succeeded {
                        output: out,
                        effect_digest: Some(eff),
                    }
                }
            }
        }

        fn reconcile(
            &self,
            _idempotency_key: &[u8; 32],
            _call: &TypedToolCall,
            _profile: ProfileId,
        ) -> Result<AdapterReconcileOutcome, RuntimeError> {
            Ok(self.reconcile_reply.lock().unwrap().clone())
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "cg-v2-rec-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws")).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("v2.reconcile").unwrap(),
        workspace: ObjectId::from_bytes([0x9e; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = opening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();

    let chain_raw = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "payments/payouts")
                .unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 80, 100).unwrap(),
            ],
            mask: 1 << 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_raw).unwrap();
    let root_tk =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root.kid(), chain.hops()[0].body());

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();
    let adapter = Arc::new(ReconcilableBrokerAdapter {
        exec_mode: Mutex::new(FaultMode::PreFlightReject),
        reconcile_reply: Mutex::new(AdapterReconcileOutcome::StillUncertain),
    });
    gw.register_adapter(adapter.clone()).unwrap();
    let target =
        ResourceScope::parse_resource(MatchMode::Exact, "payments/payouts/transfer").unwrap();
    let mk_sub = |seq: u64, units: u64| {
        let call = build_adapter_call_v2(
            leaf.suite(),
            2,
            1,
            target,
            None,
            units.to_le_bytes().to_vec(),
        )
        .unwrap();
        sign_typed_action(&chain, &leaf, epoch.policy(), seq, now, call).unwrap()
    };

    // 1. Pre-flight ConfirmedNoEffect (`ExecOutcome::Failed`) RELEASES its 60-unit reservation!
    let r1 = gw.submit_action(&mk_sub(1, 60)).unwrap();
    assert_eq!(r1.outcome, Some(ExecOutcome::Failed));
    let c1 = StateBackend::quota_usage(gw.store(), &root_tk).unwrap();
    assert_eq!(c1.settled, [0, 0]);
    assert_eq!(c1.reserved, [0, 0]);
    assert_eq!(c1.released, [1, 60]);

    // 2. Worker panic maps to `ExecOutcome::Unknown` and LOCKS its 60-unit reservation!
    *adapter.exec_mode.lock().unwrap() = FaultMode::WorkerPanic;
    let r2 = gw.submit_action(&mk_sub(2, 60)).unwrap();
    assert_eq!(r2.outcome, Some(ExecOutcome::Unknown));
    let c2 = StateBackend::quota_usage(gw.store(), &root_tk).unwrap();
    assert_eq!(c2.reserved, [1, 60]);

    // 2a. `ProviderConflict` keeps `r2`'s 60-unit reservation locked; a 50-unit call is still denied (`60 + 50 > 100`).
    *adapter.reconcile_reply.lock().unwrap() = AdapterReconcileOutcome::ProviderConflict;
    assert_eq!(
        gw.reconcile_attempt(r2.auth_receipt_id).unwrap(),
        AdapterReconcileOutcome::ProviderConflict
    );
    *adapter.exec_mode.lock().unwrap() = FaultMode::Normal;
    let r_blocked = gw.submit_action(&mk_sub(3, 50)).unwrap();
    assert_eq!(r_blocked.decision.decision, DecisionKind::Deny);
    assert_eq!(r_blocked.decision.reason, ReasonCode::QuotaExceeded);

    // 2b. Reconciling `r2` as `ConfirmedNoEffect` appends `RecordDomain::Reconcile(Failed)` and RELEASES the 60 units!
    *adapter.reconcile_reply.lock().unwrap() = AdapterReconcileOutcome::ConfirmedNoEffect;
    assert_eq!(
        gw.reconcile_attempt(r2.auth_receipt_id).unwrap(),
        AdapterReconcileOutcome::ConfirmedNoEffect
    );
    assert!(gw.reconcile_attempt(r2.auth_receipt_id).is_err());
    let c2_rel = StateBackend::quota_usage(gw.store(), &root_tk).unwrap();
    assert_eq!(c2_rel.reserved, [0, 0]);
    assert_eq!(c2_rel.released, [2, 120]);

    // 3. Now an uncertain 70-unit call (`seq = 3`, since `r_blocked` was denied and didn't advance seq!)
    //    locks 70 units, and reconciling as `Succeeded` SETTLES those 70 units with output + effect digests!
    *adapter.exec_mode.lock().unwrap() = FaultMode::UncertainDrop;
    let r3 = gw.submit_action(&mk_sub(3, 70)).unwrap();
    assert_eq!(r3.outcome, Some(ExecOutcome::Unknown));
    let rec_out = b"settled-transfer-70".to_vec();
    let rec_eff_bytes = b"ledger-post-state-70".to_vec();
    let rec_eff_dig = compute_effect_digest(ProfileId::Ed25519Compat, &rec_eff_bytes).into_bytes();
    *adapter.reconcile_reply.lock().unwrap() = AdapterReconcileOutcome::Succeeded {
        output: Some(rec_out.clone()),
        effect_digest: Some(rec_eff_dig),
    };
    let rec_res = gw.reconcile_attempt(r3.auth_receipt_id).unwrap();
    assert!(matches!(rec_res, AdapterReconcileOutcome::Succeeded { .. }));
    drop(gw);

    // Reopen SQLite (running full `verify_log_consistency` + `quotas::rebuild` over `Reconcile` records) and checkpoint!
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    let reopened = StateStore::open_existing(&state, &deployment).unwrap();
    let final_q = reopened.quota_usage(&root_tk).unwrap();
    assert_eq!(final_q.settled, [1, 70]);
    assert_eq!(final_q.reserved, [0, 0]);
    assert_eq!(final_q.released, [2, 120]);
    drop(reopened);
    drop(guard);

    // 4. Offline verification with deterministic `AdapterCostVerifier`: matching verifier passes, tampered verifier fails!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let exact_verifier: AdapterCostVerifier = Arc::new(|call| {
        let raw: [u8; 8] = call
            .adapter_v2()
            .ok_or("missing AdapterCallV2")?
            .adapter_body()
            .try_into()
            .map_err(|_| "bad body len")?;
        Ok([1, u64::from_le_bytes(raw)])
    });
    let rep = bundle
        .verify_with_cost_verifiers(&deployment, reqs, BTreeMap::from([(2u16, exact_verifier)]))
        .unwrap();
    assert_eq!(rep.reconciled_count, 2);
    assert_eq!(rep.succeeded_count, 1);
    assert_eq!(rep.failed_count, 2);
    assert_eq!(rep.unknown_count, 0);
    assert!(
        !rep.host_assertions
            .iter()
            .any(|s| s.contains("adapter_cost"))
    );
    assert_eq!(rep.quota_settled.get(&root_tk).copied(), Some([1, 70]));
    assert_eq!(rep.quota_reserved.get(&root_tk).copied(), Some([0, 0]));
    assert_eq!(rep.quota_released.get(&root_tk).copied(), Some([2, 120]));

    let wrong_verifier: AdapterCostVerifier = Arc::new(|_| Ok([1, 999]));
    assert!(
        bundle
            .verify_with_cost_verifiers(&deployment, reqs, BTreeMap::from([(2u16, wrong_verifier)]))
            .is_err()
    );

    let inv = bundle
        .investigate_with_effects(
            &deployment,
            reqs,
            BTreeMap::from([(r3.auth_receipt_id, rec_out)]),
            BTreeMap::new(),
            BTreeMap::from([(r3.auth_receipt_id, rec_eff_bytes)]),
        )
        .unwrap();
    assert!(inv.verified_effect_ids().contains(&r3.auth_receipt_id));
    let tl = inv.timeline(&Default::default()).unwrap();
    assert_eq!(
        tl.iter()
            .filter(|e| matches!(e.kind, EventKind::Reconcile { .. }))
            .count(),
        2
    );
    let _ = fs::remove_dir_all(&dir);
}
