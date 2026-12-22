//! Merging work from gateways that were not connected.

use super::*;

struct MeteredTelemetryAdapter {
    force_unknown_on_mode_3: bool,
}

impl ResourceAdapter for MeteredTelemetryAdapter {
    fn namespace_id(&self) -> u16 {
        2
    }
    fn executor_id(&self) -> &str {
        "edge-telemetry-v2"
    }
    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        let body = call.adapter_v2().unwrap().adapter_body();
        let units = u64::from_le_bytes(body[1..9].try_into().unwrap());
        Ok([1, units])
    }
    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> AdapterExecOutcome {
        let mode = call.adapter_v2().unwrap().adapter_body()[0];
        if self.force_unknown_on_mode_3 && mode == 3 {
            return AdapterExecOutcome::Uncertain(RuntimeError::Filesystem(
                "radio link dropped mid-burst".into(),
            ));
        }
        AdapterExecOutcome::Succeeded {
            output: b"ack".to_vec(),
            effect_digest: None,
        }
    }
}

#[test]
fn three_enclave_disconnected_merge_across_two_domains_and_fault_injected_negative_controls() {
    let tmp = TempDir::new("edge-merge");
    let dir = tmp.path();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mission_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    save_public_key(&dir.join("mission_root.pub"), &mission_root.public_key()).unwrap();

    // Signed mission parent `.cap` grant (`200`-byte ceiling on `namespace_id = 1`, `can_delegate = true`)!
    let mission_dep = Deployment {
        audience: CanonicalName::parse("tactical-mission-parent").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let mission_grant = mint_root_grant_v2(
        &mission_root,
        &KeyPair::generate(SuiteId::HybridEd25519MlDsa65)
            .unwrap()
            .public_key(),
        mission_dep,
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 50, 50).unwrap(),
                QuotaLimit::new(1, 100, 200).unwrap(),
            ],
            mask: 0x03,
            can_delegate: true,
            not_before: now - 120,
            exp: now + 3600,
        },
    )
    .unwrap();
    fs::write(dir.join("mission_fs.cap"), &mission_grant).unwrap();

    // Helper to build a real live enclave gateway, execute filesystem & telemetry actions,
    // optionally rotate epochs (`epoch 1 -> epoch 2`), and export independent evidence + custody dirs!
    let build_enclave = |name: &str,
                         deployment: Deployment,
                         root_kp: &KeyPair,
                         fs_quota_total: Option<u64>,
                         fs_reads: &[u32],
                         ns2_quota_total: u64,
                         ns2_calls: &[(u8, u64)],
                         rotate_epoch_2: bool,
                         anchor_final: bool,
                         forced_chain_id: Option<ObjectId>|
     -> (PathBuf, PathBuf, Deployment) {
        let enc_dir = dir.join(name);
        let ws_dir = enc_dir.join("ws");
        let ev_dir = enc_dir.join("evidence");
        let cu_dir = enc_dir.join("custody");
        fs::create_dir_all(ws_dir.join("intel")).unwrap();
        fs::write(ws_dir.join("intel/map.bin"), vec![b'M'; 128]).unwrap();
        fs::create_dir_all(&ev_dir).unwrap();

        let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_sec = gw_kp.to_secret_bytes();
        let ep1_from = now - 300;
        let ep1_until = if rotate_epoch_2 { now + 1 } else { now + 3600 };
        let ep1 = build_epoch(
            deployment.clone(),
            1,
            ProfileId::Default,
            EnforcementMode::Cooperative,
            root_kp.public_key(),
            gw_kp.public_key(),
            (ep1_from, ep1_until),
        );
        let store = open_state(|| {
            StateStore::provision_with_window(
                &enc_dir.join("state.sqlite"),
                &ep1,
                &ws_dir,
                ep1_from,
                ep1_until,
            )
        })
        .unwrap();
        let exec = WorkspaceExecutor::open(&ws_dir, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp,
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        gw.register_adapter(Arc::new(MeteredTelemetryAdapter {
            force_unknown_on_mode_3: true,
        }))
        .unwrap();

        let mut active_policy = ep1.policy().clone();
        let mut epoch_inputs = vec![(
            ep1.policy_bytes().to_vec(),
            ep1.trust_bytes().to_vec(),
            ep1_from,
            ep1_until,
        )];

        if rotate_epoch_2 {
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let gw_pub = KeyPair::from_secret_bytes(&gw_sec).unwrap().public_key();
            let ep2_from = ep1_until;
            let ep2_until = now + 7200;
            let ep2 = build_epoch(
                deployment.clone(),
                2,
                ProfileId::Default,
                EnforcementMode::Cooperative,
                root_kp.public_key(),
                gw_pub,
                (ep2_from, ep2_until),
            );
            gw.store_mut()
                .activate_epoch(&ep2, ep2.policy_digest().as_bytes(), ep2_from, ep2_until)
                .unwrap();
            active_policy = ep2.policy().clone();
            epoch_inputs.push((
                ep2.policy_bytes().to_vec(),
                ep2.trust_bytes().to_vec(),
                ep2_from,
                ep2_until,
            ));
        }

        let grant_nb = if rotate_epoch_2 { ep1_until } else { now - 60 };
        let grant_exp = grant_nb + 1800;
        let leaf_fs = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let fs_quotas = match fs_quota_total {
            Some(tot) => vec![
                QuotaLimit::new(0, 10, 15).unwrap(),
                QuotaLimit::new(1, tot.min(80), tot).unwrap(),
            ],
            None => Vec::new(),
        };
        let fs_chain_raw = if let Some(cid) = forced_chain_id {
            let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel").unwrap();
            let body = HopBody {
                chain_id: cid,
                index: 0,
                revocation_id: random_object_id().unwrap(),
                parent_kid: root_kp.kid(),
                parent_suite: root_kp.suite(),
                child: leaf_fs.public_key(),
                deployment: deployment.clone(),
                scope,
                mask: 0x03,
                can_delegate: false,
                not_before: grant_nb,
                exp: grant_exp,
                previous: [0u8; 64],
            };
            let ext = HopV2Ext::new(&scope, NAMESPACE_FILESYSTEM, Vec::new(), fs_quotas).unwrap();
            let b_bytes = body.to_v2_bytes(&ext).unwrap();
            let sig = root_kp.sign_domain(DomainId::RootGrant, &b_bytes).unwrap();
            DelegationChain::encode_from_signed(&[SignedObject {
                body: b_bytes,
                signature: sig,
            }
            .to_bytes()])
            .unwrap()
        } else {
            mint_root_grant_v2(
                root_kp,
                &leaf_fs.public_key(),
                deployment.clone(),
                GrantV2Params {
                    namespace_id: NAMESPACE_FILESYSTEM,
                    scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel").unwrap(),
                    excludes: Vec::new(),
                    quotas: fs_quotas,
                    mask: 0x03,
                    can_delegate: false,
                    not_before: grant_nb,
                    exp: grant_exp,
                },
            )
            .unwrap()
        };
        let fs_chain = DelegationChain::decode_exact(&fs_chain_raw).unwrap();
        let mut seq = 1u64;
        for &nbytes in fs_reads {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let call = TypedToolCall::new_read_slice(
                ResourceScope::parse_fs(MatchMode::Exact, "intel/map.bin").unwrap(),
                ReadSlice::new(0, nbytes).unwrap(),
            )
            .unwrap();
            let sub =
                sign_typed_action(&fs_chain, &leaf_fs, &active_policy, seq, ts, call).unwrap();
            assert_eq!(
                gw.submit_action(&sub).unwrap().outcome,
                Some(ExecOutcome::Succeeded)
            );
            seq += 1;
        }

        // Domain 2 (`namespace_id = 2`, `ResourcePath` metered telemetry):
        let leaf_ns2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let ns2_chain_raw = mint_root_grant_v2(
            root_kp,
            &leaf_ns2.public_key(),
            deployment.clone(),
            GrantV2Params {
                namespace_id: 2,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "uplink").unwrap(),
                excludes: Vec::new(),
                quotas: vec![
                    QuotaLimit::new(0, 10, 15).unwrap(),
                    QuotaLimit::new(1, ns2_quota_total.min(80), ns2_quota_total).unwrap(),
                ],
                mask: 0x01,
                can_delegate: false,
                not_before: grant_nb,
                exp: grant_exp,
            },
        )
        .unwrap();
        let ns2_chain = DelegationChain::decode_exact(&ns2_chain_raw).unwrap();
        for (seq2, &(mode, units)) in (1u64..).zip(ns2_calls.iter()) {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut body = vec![mode];
            body.extend_from_slice(&units.to_le_bytes());
            let call = build_adapter_call_v2(
                leaf_ns2.suite(),
                2,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "uplink/burst").unwrap(),
                None,
                body,
            )
            .unwrap();
            let sub =
                sign_typed_action(&ns2_chain, &leaf_ns2, &active_policy, seq2, ts, call).unwrap();
            let _ = gw.submit_action(&sub).unwrap();
        }

        let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
        if !anchor_final {
            // Append one unanchored trailing record AFTER the anchor checkpoint!
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let call = TypedToolCall::new_read_slice(
                ResourceScope::parse_fs(MatchMode::Exact, "intel/map.bin").unwrap(),
                ReadSlice::new(0, 5).unwrap(),
            )
            .unwrap();
            let sub =
                sign_typed_action(&fs_chain, &leaf_fs, &active_policy, seq, ts, call).unwrap();
            let _ = gw.submit_action(&sub).unwrap();
        }
        gw.export_bundle(&ev_dir.join("audit.jsonl"), &ev_dir.join("sidecar.bin"))
            .unwrap();
        let raw_anchor = enc_dir.join("raw_anchor");
        fs::write(&raw_anchor, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
        let borrowed: Vec<CustodyEpochInput<'_>> = epoch_inputs
            .iter()
            .map(|(pb, tb, vf, vu)| CustodyEpochInput {
                policy_bytes: pb,
                trust_bytes: tb,
                valid_from: *vf,
                valid_until: *vu,
            })
            .collect();
        init_custody_dir(&deployment, &borrowed, Some(&raw_anchor), &cu_dir).unwrap();
        let _ = sign_revoke_submission::<KeyPair>;
        (ev_dir, cu_dir, deployment)
    };

    let dep1 = Deployment {
        audience: CanonicalName::parse("edge-unit-alpha").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep2 = Deployment {
        audience: CanonicalName::parse("edge-unit-bravo").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep3 = Deployment {
        audience: CanonicalName::parse("edge-unit-charlie").unwrap(),
        workspace: random_object_id().unwrap(),
    };

    // Enclave 1 (`80` units): settles `50` FS bytes, settles `60` NS2 units.
    let (ev1, cu1, _) = build_enclave(
        "e1",
        dep1.clone(),
        &mission_root,
        Some(80),
        &[30, 20],
        80,
        &[(0, 60)],
        false,
        true,
        None,
    );
    // Enclave 2 (`70` units): rotates `epoch 1 -> epoch 2`, settles `45` FS bytes, settles `50` NS2 units.
    let (ev2, cu2, _) = build_enclave(
        "e2",
        dep2.clone(),
        &mission_root,
        Some(70),
        &[45],
        70,
        &[(0, 50)],
        true,
        true,
        None,
    );
    // Enclave 3 (`50` units): settles `20` FS bytes; on NS2 settles `20` units + locks `15` units in `Unknown` (`mode = 3`)!
    let (ev3, cu3, _) = build_enclave(
        "e3",
        dep3.clone(),
        &mission_root,
        Some(50),
        &[20],
        50,
        &[(0, 20), (3, 15)],
        false,
        true,
        None,
    );

    // 1. Verify CLI `capgate audit merge-enclaves` on Domain 1 (`FsPath`, `namespace_id = 1`) using signed `--mission-grant` (`80 + 70 + 50 == 200` <= `200`)!
    let merge_fs = run_cli_json(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--label",
            "alpha",
            "--enclave",
            ev2.to_str().unwrap(),
            "--trust",
            cu2.to_str().unwrap(),
            "--label",
            "bravo",
            "--enclave",
            ev3.to_str().unwrap(),
            "--trust",
            cu3.to_str().unwrap(),
            "--label",
            "charlie",
            "--require-final-anchor",
            "--json",
        ],
    );
    assert_eq!(merge_fs["namespace_id"], 1);
    assert_eq!(merge_fs["allocated_ceiling_sum"][1], "200");
    assert_eq!(merge_fs["settled_sum"][1], "115");
    assert_eq!(merge_fs["active_sum"][1], "115");
    assert_eq!(merge_fs["cross_enclave_wall_clock_order"], false);
    assert_eq!(merge_fs["enclaves"][1]["highest_activated_epoch"], 2);

    // 2. Verify CLI `capgate audit merge-enclaves` on Domain 2 (`ResourcePath`, `namespace_id = 2`):
    // Without `--allow-host-asserted-costs` (or a registered `AdapterCostVerifier`), external
    // `namespace_id >= 2` MUST fail closed rather than silently trusting gateway `req_cost`!
    fs::write(
        dir.join("edge_units.json"),
        "{\"2\": {\"0\": \"bursts\", \"1\": \"packets\"}}\n",
    )
    .unwrap();
    let unverified_ns2_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--namespace",
            "2",
            "--mission-quota",
            "1:200",
            "--unit-catalog",
            "edge_units.json",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--require-final-anchor",
        ],
    );
    assert!(
        unverified_ns2_err.contains("AdapterCostVerifier"),
        "unexpected unverified_ns2_err: {unverified_ns2_err}"
    );

    let merge_ns2 = run_cli_json(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--namespace",
            "2",
            "--mission-quota",
            "1:200",
            "--unit-catalog",
            "edge_units.json",
            "--allow-host-asserted-costs",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--enclave",
            ev2.to_str().unwrap(),
            "--trust",
            cu2.to_str().unwrap(),
            "--enclave",
            ev3.to_str().unwrap(),
            "--trust",
            cu3.to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ],
    );
    assert_eq!(merge_ns2["namespace_id"], 2);
    assert_eq!(merge_ns2["costs_independently_verified"], false);
    assert!(merge_ns2["total_host_assertions"].as_u64().unwrap() > 0);
    assert!(
        !merge_ns2["enclaves"][0]["host_assertions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        merge_ns2["quota_units"],
        serde_json::json!(["bursts", "packets"])
    );
    assert_eq!(merge_ns2["allocated_ceiling_sum"][1], "200");
    assert_eq!(merge_ns2["settled_sum"][1], "130");
    assert_eq!(merge_ns2["reserved_sum"][1], "15");
    assert_eq!(merge_ns2["active_sum"][1], "145");

    // SDK `verify_and_merge_enclaves` on `namespace_id = 2` fails closed with `UnverifiedNamespaceCost`
    // when no verifier is registered, and passes with `costs_independently_verified == true` once registered!
    let ns2_mission = MissionAuthority::from_pinned_envelope(
        vec![mission_root.public_key()],
        2,
        [None, Some(200)],
    )
    .unwrap();
    let ns2_inputs = [EnclaveBundleInput {
        label: CanonicalName::parse("alpha").unwrap(),
        deployment: dep1.clone(),
        bundle: ReceiptBundle {
            jsonl: &ev1.join("audit.jsonl"),
            sidecar: &ev1.join("sidecar.bin"),
            trusted_history: &cu1.join("history.bin"),
            effective_intervals: &cu1.join("intervals.txt"),
            anchor: Some(&cu1.join("anchor")),
        },
    }];
    let ns2_reqs = VerificationRequirements {
        strict_verdict: false,
        require_anchor: true,
        require_final_anchor: true,
        require_strict_read_log: false,
    };
    assert!(matches!(
        verify_and_merge_enclaves(&ns2_mission, &ns2_inputs, ns2_reqs, Default::default()),
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::UnverifiedNamespaceCost { namespace_id: 2 }
        ))
    ));
    let mut ns2_verifiers: BTreeMap<u16, AdapterCostVerifier> = BTreeMap::new();
    ns2_verifiers.insert(
        2,
        Arc::new(|call| {
            let body = call
                .adapter_v2()
                .ok_or_else(|| "missing adapter_v2".to_owned())?
                .adapter_body();
            let units = u64::from_le_bytes(body[1..9].try_into().map_err(|_| "bad len")?);
            Ok([1, units])
        }),
    );
    let ns2_verified_rep =
        verify_and_merge_enclaves(&ns2_mission, &ns2_inputs, ns2_reqs, ns2_verifiers).unwrap();
    assert!(ns2_verified_rep.costs_independently_verified());

    // --- Negative Control 1: Over-allocated sub-grants (`80 + 70 + 51 = 201 > 200`) MUST fail closed! ---
    let dep3_over = Deployment {
        audience: CanonicalName::parse("edge-unit-charlie-over").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev3_over, cu3_over, _) = build_enclave(
        "e3_over",
        dep3_over,
        &mission_root,
        Some(51),
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let over_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--enclave",
            ev2.to_str().unwrap(),
            "--trust",
            cu2.to_str().unwrap(),
            "--enclave",
            ev3_over.to_str().unwrap(),
            "--trust",
            cu3_over.to_str().unwrap(),
            "--require-final-anchor",
        ],
    );
    assert!(over_err.contains("sum to 201, exceeding mission ceiling 200"));

    // --- Negative Control 2: Unbounded root grant (`fs_quota_total = None`) under bounded mission slot MUST fail closed! ---
    let dep_unb = Deployment {
        audience: CanonicalName::parse("edge-unit-unbounded").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev_unb, cu_unb, _) = build_enclave(
        "e_unb",
        dep_unb.clone(),
        &mission_root,
        None,
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let mission_auth =
        MissionAuthority::from_mission_grant(vec![mission_root.public_key()], &mission_grant)
            .unwrap();
    let unb_res = verify_and_merge_enclaves(
        &mission_auth,
        &[EnclaveBundleInput {
            label: CanonicalName::parse("unb").unwrap(),
            deployment: dep_unb,
            bundle: ReceiptBundle {
                jsonl: &ev_unb.join("audit.jsonl"),
                sidecar: &ev_unb.join("sidecar.bin"),
                trusted_history: &cu_unb.join("history.bin"),
                effective_intervals: &cu_unb.join("intervals.txt"),
                anchor: Some(&cu_unb.join("anchor")),
            },
        }],
        VerificationRequirements {
            strict_verdict: false,
            require_anchor: true,
            require_final_anchor: true,
            require_strict_read_log: false,
        },
        Default::default(),
    );
    assert!(matches!(
        unb_res,
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::UnboundedSubGrantSlot { .. }
        ))
    ));

    // --- Negative Control 3: Duplicate `Deployment` across two enclaves MUST fail closed! ---
    let (ev1_dup, cu1_dup, _) = build_enclave(
        "e1_dup",
        dep1.clone(),
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let dup_dep_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--enclave",
            ev1_dup.to_str().unwrap(),
            "--trust",
            cu1_dup.to_str().unwrap(),
        ],
    );
    assert!(dup_dep_err.contains("share deployment"));

    // --- Negative Control 4: Shared `StreamKey` / `chain_id` lineage across distinct deployments MUST fail closed! ---
    let shared_cid = random_object_id().unwrap();
    let dep_s1 = Deployment {
        audience: CanonicalName::parse("edge-fork-a").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep_s2 = Deployment {
        audience: CanonicalName::parse("edge-fork-b").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (evs1, cus1, _) = build_enclave(
        "es1",
        dep_s1,
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        Some(shared_cid),
    );
    let (evs2, cus2, _) = build_enclave(
        "es2",
        dep_s2,
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        Some(shared_cid),
    );
    let shared_stream_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            evs1.to_str().unwrap(),
            "--trust",
            cus1.to_str().unwrap(),
            "--enclave",
            evs2.to_str().unwrap(),
            "--trust",
            cus2.to_str().unwrap(),
        ],
    );
    assert!(shared_stream_err.contains("share stream/chain lineage"));

    // --- Negative Control 5: Untrusted rogue root key in an enclave MUST fail closed! ---
    let rogue_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep_rogue = Deployment {
        audience: CanonicalName::parse("edge-rogue").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev_rogue, cu_rogue, _) = build_enclave(
        "e_rogue",
        dep_rogue,
        &rogue_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let rogue_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev_rogue.to_str().unwrap(),
            "--trust",
            cu_rogue.to_str().unwrap(),
        ],
    );
    assert!(rogue_err.contains("not authorized by mission authority"));

    // --- Negative Control 6: Unanchored trailing suffix MUST fail closed under `--require-final-anchor`! ---
    let dep_trunc = Deployment {
        audience: CanonicalName::parse("edge-unanchored").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev_trunc, cu_trunc, _) = build_enclave(
        "e_trunc",
        dep_trunc,
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        false,
        None,
    );
    let trunc_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev_trunc.to_str().unwrap(),
            "--trust",
            cu_trunc.to_str().unwrap(),
            "--require-final-anchor",
        ],
    );
    assert!(trunc_err.contains("unanchored trailing record"));
}
