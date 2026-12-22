//! The stateless hash signature suite: a fixed vector, a live gateway and what must be refused.

use super::*;

#[test]
fn pure_fips_205_slh_dsa_shake_256f_pinned_vector_and_profile_stateless_hash_agility_and_negative_controls()
 {
    // 1. Pinned deterministic FIPS 205 `SLH-DSA-SHAKE-256f` vector over `T(4, RootGrant, b"capgate-0022-pinned-vector")` with `ctx = C(2)`
    //    (cross-checked byte-for-byte against OpenSSL 4.1.1 `pkeyutl -sign -pkeyopt deterministic:1`).
    let mut pinned_seed = [0u8; SLH_DSA_SHAKE_256F_SEED_LEN];
    for (i, b) in pinned_seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(19).wrapping_add(0x42);
    }
    let pinned_pk = slh_public_key_from_seed(&pinned_seed);
    assert_eq!(pinned_pk.len(), SLH_DSA_SHAKE_256F_PK_LEN);
    assert_eq!(
        to_hex(&pinned_pk),
        "0215283b4e6174879aadc0d3e6f90c1f3245586b7e91a4b7caddf00316293c4f55f05154530e634573d220db216dc6d315cc45a720680dedd2f19cc89111df2a"
    );
    let transcript = build_transcript(
        SuiteId::SlhDsaShake256f,
        DomainId::RootGrant,
        b"capgate-0022-pinned-vector",
    );
    let ctx = DomainId::RootGrant.context_bytes();
    let pinned_sig = slh_sign_pure_deterministic(&pinned_seed, &transcript, &ctx).unwrap();
    assert_eq!(pinned_sig.len(), SLH_DSA_SHAKE_256F_SIG_LEN);
    assert_eq!(
        digest(&pinned_sig),
        "9abafb15e524eaa98d55bd87fb9b1cf7d4009c6552fba658045d3f0130aa5d403dde3b1942eeef54b81b991fc239d2beb697e68868860a5b065889401131e631"
    );
    assert_eq!(
        to_hex(&pinned_sig[..32]),
        "375cc8263f74ec37f70ca469b7a6dd048c9937bda03d995f47ac47058d5bacc9"
    );
    assert_eq!(
        to_hex(&pinned_sig[49_824..]),
        "dab74818fe73a225b86492df39d91e984cd71a33743526dd30236f92a23e6fc9"
    );
    if let Some(openssl_bin) = ["/opt/homebrew/bin/openssl", "openssl"]
        .into_iter()
        .find(|bin| {
            run(Command::new(bin).args(["list", "-signature-algorithms"]))
                .ok()
                .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("SLH-DSA-SHAKE-256f"))
        })
    {
        let vdir = TempDir::new("ossl-pin-check");
        // PKCS#8 DER prefix for SLH-DSA-SHAKE-256f (OID 2.16.840.1.101.3.4.3.31) + 128-byte raw SK.
        let mut sk_der =
            capgate_protocol::parse_lower_hex("308193020100300b060960864801650304031f048180")
                .unwrap();
        sk_der.extend_from_slice(&capgate_crypto::slh_dsa::slh_secret_key_from_seed(
            &pinned_seed,
        ));
        let sk_p = vdir.path().join("sk.der");
        let msg_p = vdir.path().join("msg.bin");
        let sig_p = vdir.path().join("sig.bin");
        fs::write(&sk_p, &sk_der).unwrap();
        fs::write(&msg_p, &transcript).unwrap();
        let hex_ctx = format!("hexcontext-string:{}", to_hex(&ctx));
        assert!(
            run(Command::new(openssl_bin)
                .args(["pkeyutl", "-sign", "-keyform", "DER", "-inkey"])
                .arg(&sk_p)
                .arg("-in")
                .arg(&msg_p)
                .arg("-out")
                .arg(&sig_p)
                .args(["-pkeyopt", &hex_ctx, "-pkeyopt", "deterministic:1"]))
            .unwrap()
            .status
            .success()
        );
        assert_eq!(fs::read(&sig_p).unwrap(), pinned_sig);
    }
    slh_verify_pure(&pinned_pk, &transcript, &ctx, &pinned_sig).unwrap();
    // Determinism check: identical seed + transcript + context produces byte-for-byte identical signature.
    assert_eq!(
        pinned_sig,
        slh_sign_pure_deterministic(&pinned_seed, &transcript, &ctx).unwrap()
    );
    // Reject >255-byte context string (FIPS 205 pure domain boundary).
    assert!(slh_sign_pure_deterministic(&pinned_seed, &transcript, &[0xaa; 256]).is_err());

    // 2. End-to-end `ProfileId::StatelessHash = 4` workflow via CLI + live gateway + offline `verify-receipt`!
    // Use `SlhDsaShake256f (4)` Root AND `SlhDsaShake256f (4)` Gateway ReceiptSigner, delegating downward to:
    // - Branch A: 8-hop chain `4 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1` (`HybridEd25519MlDsa65` leaf)!
    // - Branch B: 2-hop chain `4 -> 2` (`Cnsa2MlDsa87` leaf)!
    // - Branch C: 2-hop chain `4 -> ThresholdV1(2-of-2 over {1, 2}) -> 1`!
    let env = V2PolicyEnv::new(
        "stateless-hash",
        ProfileId::StatelessHash,
        SuiteId::SlhDsaShake256f,
        SuiteId::SlhDsaShake256f,
    );
    let dir = env.tmp.path();
    fs::create_dir_all(env.ws_dir.join("archive")).unwrap();
    fs::write(env.ws_dir.join("archive/record.txt"), "pq-stateless-ok").unwrap();

    // Verify CLI `keygen --suite slh-dsa` round-trips cleanly.
    run_cli(
        dir,
        &[
            "keygen",
            "--suite",
            "slh-dsa",
            "--out-key",
            "cli_slh.key",
            "--out-pub",
            "cli_slh.pub",
        ],
    )
    .status
    .success()
    .then_some(())
    .expect("cli slh-dsa keygen");
    assert_eq!(
        load_secret_key(&dir.join("cli_slh.key")).unwrap().suite(),
        SuiteId::SlhDsaShake256f
    );

    // Branch A: 8-hop `4 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1` chain!
    let hop_keys: Vec<KeyPair> = (0..8)
        .map(|_| KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap())
        .collect();
    let mut chain_8 = mint_root_grant(
        &env.root,
        &hop_keys[0].public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    for idx in 0..7 {
        let is_last = idx == 6;
        chain_8 = attenuate_grant(
            &hop_keys[idx],
            &chain_8,
            &hop_keys[idx + 1].public_key(),
            GrantParams {
                scope: if is_last {
                    ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap()
                } else {
                    ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap()
                },
                mask: if is_last { 0x01 } else { 0x03 },
                can_delegate: !is_last,
                not_before: env.now - 40 + (idx as u64),
                exp: env.now + 900 - (idx as u64) * 10,
            },
        )
        .unwrap();
    }
    assert!(chain_8.len() < MAX_CHAIN_BYTES);
    let leaf_8 = &hop_keys[7];

    // Branch B: `4 -> 2` (`SlhDsaShake256f` Root -> `Cnsa2MlDsa87` leaf)!
    let cnsa_leaf = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let chain_4_to_2 = mint_root_grant(
        &env.root,
        &cnsa_leaf.public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();

    // Branch C: `4 -> ThresholdV1(2-of-2 over {1, 2}) -> 1`!
    let q_m1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let q_m2 = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let q_pub = build_threshold_public_key(2, vec![q_m1.public_key(), q_m2.public_key()]).unwrap();
    let q_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_to_q = mint_root_grant(
        &env.root,
        &q_pub,
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let q_intent = capgate_sdk::prepare_threshold_attenuation(
        &q_pub,
        &root_to_q,
        &q_leaf.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 40,
            exp: env.now + 800,
        },
    )
    .unwrap();
    let s1 = sign_threshold_intent_share(&q_intent, &q_m1).unwrap();
    let s2 = sign_threshold_intent_share(&q_intent, &q_m2).unwrap();
    let chain_4_to_5_to_1 = assemble_threshold_intent(&q_intent, &[s1, s2]).unwrap();

    let mut gw = env.open_gateway();
    let read_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
        None,
    )
    .unwrap();

    let decoded_chain_8 = DelegationChain::decode_exact(&chain_8).unwrap();
    let sub_8 = sign_typed_action(
        &decoded_chain_8,
        leaf_8,
        &env.policy,
        1,
        env.now,
        read_call.clone(),
    )
    .unwrap();
    // Verify Stage 2 `EvaluateRawChainV2` obligations also round-trip on the 8-hop `4 -> 1 -> ... -> 1` chain!
    let epoch = ValidatedEpoch::validate(
        env.policy.clone(),
        TrustBundle::decode_exact(&fs::read(dir.join("trust.bin")).unwrap()).unwrap(),
    )
    .unwrap();
    let stage2_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x77; 32],
        policy_bytes: env.policy.to_bytes(),
        anchor: env.root.public_key(),
        now: env.now,
        leaf_seq: 0,
        revoked: false,
        req_cost: [0; 2],
        hop_quota_used: [[0; 2]; 8],
        submission_bytes: sub_8.clone(),
    })
    .unwrap()
    .encode_envelope()
    .unwrap();
    let obligations = derive_stage2_obligations(&stage2_env).unwrap();
    let verified_s2 = verify_stage2_obligations(&stage2_env, &obligations, &epoch).unwrap();
    assert_eq!(verified_s2.decision().decision, DecisionKind::Allow);

    for (chain_bytes, leaf_kp) in [
        (&chain_8, leaf_8),
        (&chain_4_to_2, &cnsa_leaf),
        (&chain_4_to_5_to_1, &q_leaf),
    ] {
        let dec = DelegationChain::decode_exact(chain_bytes).unwrap();
        let issued_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let sub = sign_typed_action(&dec, leaf_kp, &env.policy, 1, issued_now, read_call.clone())
            .unwrap();
        let res = gw.submit_action(&sub).unwrap();
        assert_eq!(res.decision.decision, DecisionKind::Allow);
        assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
        assert_eq!(res.output.as_deref(), Some(b"pq-stateless-ok".as_slice()));
    }
    env.checkpoint_and_export(&mut gw, true);

    // Offline `ReceiptBundle::verify` + CLI `verify-receipt --require-final-anchor` over `SlhDsaShake256f` records!
    let report = ReceiptBundle {
        jsonl: &env.incident_dir.join("audit.jsonl"),
        sidecar: &env.incident_dir.join("sidecar.bin"),
        trusted_history: &env.custody_dir.join("history.bin"),
        effective_intervals: &env.custody_dir.join("intervals.txt"),
        anchor: Some(&env.custody_dir.join("anchor")),
    }
    .verify(
        &env.deployment,
        VerificationRequirements {
            strict_verdict: false,
            require_anchor: true,
            require_final_anchor: true,
            require_strict_read_log: false,
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 3);
    assert_eq!(report.succeeded_count, 3);
    assert!(report.anchored && report.unanchored_suffix_records == 0);

    // --- Negative Control A: `SuiteId = 4` rejected under `ProfileId` `1`, `2`, and `3`! ---
    for rejected_profile in [
        ProfileId::Default,
        ProfileId::Cnsa2,
        ProfileId::Ed25519Compat,
    ] {
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: env.root.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: env.gw_kp.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let tb = TrustBundle { epoch: 1, entries };
        let pol = PolicyRecord {
            deployment: env.deployment.clone(),
            epoch: 1,
            profile: rejected_profile,
            mode: EnforcementMode::Cooperative,
            ttl_limit: 3600,
            skew: 30,
            schema: SCHEMA_VERSION_V2,
            trust_digest: trust_digest(rejected_profile.commitment_suite(), &tb),
            observation: None,
        };
        assert!(matches!(
            ValidatedEpoch::validate(pol, tb),
            Err(CryptoError::SuiteRejectedByProfile(
                SuiteId::SlhDsaShake256f
            ))
        ));
    }

    // Also verify CLI `provision` rejects `--profile default` with an `slh-dsa` root key!
    save_public_key(&dir.join("slh_root.pub"), &env.root.public_key()).unwrap();
    save_public_key(&dir.join("slh_gw.pub"), &env.gw_kp.public_key()).unwrap();
    let ws_hex = to_hex(env.deployment.workspace.as_bytes());
    let err_txt = run_cli_err(
        dir,
        &[
            "provision",
            "--audience",
            "spec-0022",
            "--workspace",
            &ws_hex,
            "--profile",
            "default",
            "--mode",
            "cooperative",
            "--epoch",
            "1",
            "--root-pub",
            "slh_root.pub",
            "--gateway-pub",
            "slh_gw.pub",
            "--valid-from",
            &(env.now - 60).to_string(),
            "--valid-until",
            &(env.now + 600).to_string(),
            "--state",
            "bad_default.sqlite",
            "--workspace-dir",
            "ws",
        ],
    );
    assert!(err_txt.contains("SlhDsaShake256f"));

    // --- Negative Control B: Upward edges `(1 -> 4)`, `(2 -> 4)`, and `(5 -> 4)` rejected under `StatelessHash`! ---
    let slh_child = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    for upward_root_suite in [SuiteId::HybridEd25519MlDsa65, SuiteId::Cnsa2MlDsa87] {
        let up_root = KeyPair::generate(upward_root_suite).unwrap();
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: up_root.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: env.gw_kp.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let tb = TrustBundle { epoch: 1, entries };
        let pol = PolicyRecord {
            deployment: env.deployment.clone(),
            epoch: 1,
            profile: ProfileId::StatelessHash,
            mode: EnforcementMode::Cooperative,
            ttl_limit: 3600,
            skew: 30,
            schema: SCHEMA_VERSION_V2,
            trust_digest: trust_digest(ProfileId::StatelessHash.commitment_suite(), &tb),
            observation: None,
        };
        let up_epoch = ValidatedEpoch::validate(pol, tb).unwrap();
        let up_chain_raw = mint_root_grant(
            &up_root,
            &slh_child.public_key(),
            env.deployment.clone(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: env.now - 50,
                exp: env.now + 500,
            },
        )
        .unwrap();
        let decoded_up = capgate_protocol::DelegationChain::decode_exact(&up_chain_raw).unwrap();
        assert!(matches!(
            verify_chain(&decoded_up, &up_epoch, env.now),
            Err(CryptoError::EdgeRejectedByProfile {
                parent,
                child: SuiteId::SlhDsaShake256f
            }) if parent == upward_root_suite
        ));
    }

    // `(5 -> 4)` upward edge from `ThresholdV1` over `{1, 2}` to `SlhDsaShake256f (4)` must also fail closed!
    let mut q_entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: q_pub.clone(),
            valid_from: env.now - 100,
            valid_until: env.now + 1000,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: env.gw_kp.public_key(),
            valid_from: env.now - 100,
            valid_until: env.now + 1000,
            revoked_at: 0,
        },
    ];
    q_entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
    let q_tb = TrustBundle {
        epoch: 1,
        entries: q_entries,
    };
    let q_pol = PolicyRecord {
        deployment: env.deployment.clone(),
        epoch: 1,
        profile: ProfileId::StatelessHash,
        mode: EnforcementMode::Cooperative,
        ttl_limit: 3600,
        skew: 30,
        schema: SCHEMA_VERSION_V2,
        trust_digest: trust_digest(ProfileId::StatelessHash.commitment_suite(), &q_tb),
        observation: None,
    };
    let q_epoch = ValidatedEpoch::validate(q_pol, q_tb).unwrap();
    let up_5_to_4_intent = prepare_threshold_root_grant(
        &q_pub,
        &slh_child.public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 50,
            exp: env.now + 500,
        },
    )
    .unwrap();
    let up_s1 = sign_threshold_intent_share(&up_5_to_4_intent, &q_m1).unwrap();
    let up_s2 = sign_threshold_intent_share(&up_5_to_4_intent, &q_m2).unwrap();
    let up_5_to_4_raw = assemble_threshold_intent(&up_5_to_4_intent, &[up_s1, up_s2]).unwrap();
    let decoded_5_to_4 = capgate_protocol::DelegationChain::decode_exact(&up_5_to_4_raw).unwrap();
    assert!(matches!(
        verify_chain(&decoded_5_to_4, &q_epoch, env.now),
        Err(CryptoError::EdgeRejectedByProfile {
            parent: SuiteId::ThresholdV1,
            child: SuiteId::SlhDsaShake256f,
        })
    ));

    // --- Negative Control C: `SuiteId = 4` forbidden as a member inside `ThresholdV1`! ---
    assert!(
        capgate_protocol::ThresholdPublicKeyPayload::new(1, vec![env.root.public_key()]).is_err()
    );
    assert!(assemble_threshold_public_key(1, vec![env.root.public_key()]).is_err());
    assert!(
        capgate_protocol::ThresholdSignaturePayload::new(
            0x01,
            vec![(SuiteId::SlhDsaShake256f, pinned_sig)]
        )
        .is_err()
    );
    let cli_thresh_err = run_cli_err(
        dir,
        &[
            "threshold-key",
            "--threshold",
            "1",
            "--member",
            "slh_root.pub",
            "--out",
            "bad_thresh.pub",
        ],
    );
    assert!(cli_thresh_err.contains("suites 1..=3"));

    // --- Negative Control D: 3-hop `(4 -> 4 -> 4)` chain exceeds `MAX_CHAIN_BYTES` (`131,072` B) and fails closed! ---
    let slh_hop1 = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    let slh_hop2 = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    let slh_hop3 = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    let chain_4_1 = mint_root_grant(
        &env.root,
        &slh_hop1.public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let chain_4_2 = attenuate_grant(
        &slh_hop1,
        &chain_4_1,
        &slh_hop2.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 40,
            exp: env.now + 900,
        },
    )
    .unwrap();
    assert!(chain_4_2.len() < MAX_CHAIN_BYTES);
    let oversize_res = attenuate_grant(
        &slh_hop2,
        &chain_4_2,
        &slh_hop3.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 800,
        },
    );
    assert!(matches!(
        oversize_res,
        Err(SdkError::Protocol(ProtocolError::LengthOutOfBounds {
            field: "chain",
            len,
        })) if len > MAX_CHAIN_BYTES
    ));

    // --- Stage 2 `MAX_STAGE2_SUBMISSION_BYTES` (`247,496` B) & `MAX_RECORD_BYTES` (`262,144` B) budget check! ---
    // A valid 2-hop `(4 -> 2)` chain (`49,856`-byte root sig + `2,592`-byte ML-DSA-87 child PK + `49,856`-byte hop1 sig
    // + `64`-byte SLH-DSA leaf PK ≈ `103.5` KB `<= MAX_CHAIN_BYTES = 131,072` B) + `63.5` KB `write_file` (`<= MAX_CALL_BYTES = 65,536` B)
    // + Suite-4 leaf `ActionPoP` (`49,856` B) = `~217` KB total submission (`> 201,755` B old Stage 2 bound!):
    // 1) Fits cleanly inside `EvaluateRawChainV2` (`<= MAX_STAGE2_SUBMISSION_BYTES` & `<= MAX_PAYLOAD_BYTES`).
    // 2) When submitted to a gateway whose `ReceiptSigner` is ALSO `SlhDsaShake256f` (`+ 49,856` B record signature + `6,236` B `EvaluateActionV2` > `262,144` B `MAX_RECORD_BYTES`),
    //    `sign_log_record` fails closed with `ProtocolError::LengthOutOfBounds { field: "record", .. }` PRIOR to commit, leaving SQLite `log_records` untouched!
    let cnsa_hop1 = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let chain_4_to_2_write = mint_root_grant_v2(
        &env.root,
        &cnsa_hop1.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            excludes: Vec::new(),
            quotas: vec![QuotaLimit::new(0, 10, 100).unwrap()],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let chain_4_2_1_write = attenuate_grant_v2(
        &cnsa_hop1,
        &chain_4_to_2_write,
        &hop_keys[0].public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            excludes: Vec::new(),
            quotas: vec![QuotaLimit::new(0, 10, 100).unwrap()],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 40,
            exp: env.now + 900,
        },
    )
    .unwrap();
    let _ = chain_4_2_1_write;
    // Build a 2-hop `(4 -> 4)` v2 chain with 4 canonical excludes (~102 KB) + Suite-4 leaf (`49,856` B) + `63.5` KB `write_file`!
    let chain_4_1_write = mint_root_grant_v2(
        &env.root,
        &slh_hop1.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex1").unwrap(),
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex2").unwrap(),
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex3").unwrap(),
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex4").unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100_000, 200_000).unwrap(),
            ],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let chain_2_slh_write = attenuate_grant_v2(
        &slh_hop1,
        &chain_4_1_write,
        &slh_hop2.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100_000, 200_000).unwrap(),
            ],
            mask: 0x07,
            can_delegate: false,
            not_before: env.now - 40,
            exp: env.now + 900,
        },
    )
    .unwrap();
    let dec_2_slh = DelegationChain::decode_exact(&chain_2_slh_write).unwrap();
    let big_body = "x".repeat(65_000);
    let big_write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
        Some(big_body),
    )
    .unwrap();
    let now_fresh = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let big_sub = sign_typed_action(
        &dec_2_slh,
        &slh_hop2,
        &env.policy,
        1,
        now_fresh,
        big_write_call,
    )
    .unwrap();
    assert!(big_sub.len() > 215_000);

    // Stage 2 `EvaluateRawChainV2` accepts and verifies the ~217 KB `(4 -> 4)` + Suite-4 leaf submission!
    let big_s2_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x88; 32],
        policy_bytes: env.policy.to_bytes(),
        anchor: env.root.public_key(),
        now: now_fresh,
        leaf_seq: 0,
        revoked: false,
        req_cost: [1, 65_000],
        hop_quota_used: [[0; 2]; 8],
        submission_bytes: big_sub.clone(),
    })
    .unwrap()
    .encode_envelope()
    .unwrap();
    let big_obls = derive_stage2_obligations(&big_s2_env).unwrap();
    let big_s2_out = verify_stage2_obligations(&big_s2_env, &big_obls, &epoch).unwrap();
    assert_eq!(big_s2_out.decision().decision, DecisionKind::Allow);

    // Submitting `big_sub` to `gw` (whose `ReceiptSigner` adds another 49,856 B signature -> > 262,144 B `MAX_RECORD_BYTES`)
    // MUST fail closed BEFORE commit without mutating `log_records` or `archive/record.txt`!
    let records_before = gw.store().load_log_records().unwrap().len();
    let over_rec_err = gw.submit_action(&big_sub).unwrap_err();
    assert!(
        matches!(
            over_rec_err,
            RuntimeError::Crypto(CryptoError::Protocol(ProtocolError::LengthOutOfBounds {
                field: "record",
                len,
            })) if len > capgate_protocol::MAX_RECORD_BYTES
        ),
        "unexpected error: {over_rec_err:?}"
    );
    assert_eq!(gw.store().load_log_records().unwrap().len(), records_before);
    assert_eq!(
        fs::read_to_string(env.ws_dir.join("archive/record.txt")).unwrap(),
        "pq-stateless-ok"
    );

    let _ = verify_domain;
}
