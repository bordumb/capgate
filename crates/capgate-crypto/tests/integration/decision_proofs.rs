use capgate_crypto::{
    CryptoError, EpochInterval, KeyPair, ValidatedEpoch, VerifyOptions,
    assemble_threshold_public_key, assemble_threshold_signature, digest_slot, key_id,
    policy_digest, sign_log_record, sign_release_manifest, sign_threshold_member_share,
    stage2::{derive_stage2_obligations, verify_stage2_obligations},
    trust_digest, verify_log_from_genesis, verify_release_manifest,
};
use capgate_protocol::{
    ActionBody, ActionSubmission, AdapterCallV2, AuthRecordBody, BackendId, CallOperation,
    CanonicalName, CheckpointRecordBody, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, EnvelopeKind, HOST_FLAGS_ENFORCED_ALL, HopBody, HopV2Ext, MAX_HOPS,
    MAX_QUOTA_SLOTS, MatchMode, ObjectId, PolicyRecord, ProfileId, QuotaLimit, ReasonCode,
    RecordCommon, RecordDomain, RequestKind, ResourceScope, RevokeOrderBody, RevokeSubmission,
    SCHEMA_VERSION, SCHEMA_VERSION_V2, SignedObject, SuiteId, TrustBundle, TrustEntry, TrustRole,
    TypedToolCall, evaluate_envelope,
    stage2::{
        EvaluateRawChainV2, EvaluateRawChainV2Params, ObligationSpan, ObligationsV2,
        RattleReleaseManifestBody, ReleaseManifestParams, SIGNATURE_OBLIGATION_BYTES,
        SignatureObligation,
    },
};
use std::collections::BTreeMap;

fn test_deployment() -> Deployment {
    Deployment {
        audience: CanonicalName::parse("capgate-stage2").unwrap(),
        workspace: ObjectId::from_bytes([0x42; 16]).unwrap(),
    }
}

fn build_epoch(
    dep: &Deployment,
    profile: ProfileId,
    schema: u16,
    root_key: &capgate_protocol::EncodedKey,
    gw_key: &capgate_protocol::EncodedKey,
    window: (u64, u64),
) -> ValidatedEpoch {
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root_key.clone(),
            valid_from: window.0,
            valid_until: window.1,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_key.clone(),
            valid_from: window.0,
            valid_until: window.1,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let td = trust_digest(profile.commitment_suite(), &trust);
    let policy = PolicyRecord {
        deployment: dep.clone(),
        profile,
        mode: EnforcementMode::Enforced,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        schema,
        trust_digest: td,
        observation: None,
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}

fn sign_hop_single(signer: &KeyPair, index: u8, body_bytes: Vec<u8>) -> Vec<u8> {
    let domain = if index == 0 {
        DomainId::RootGrant
    } else {
        DomainId::DelegationHop
    };
    let sig = signer.sign_domain(domain, &body_bytes).unwrap();
    SignedObject {
        body: body_bytes,
        signature: sig,
    }
    .to_bytes()
}

fn sign_hop_threshold(
    threshold_pub: &capgate_protocol::EncodedKey,
    signers: &[&KeyPair],
    index: u8,
    body_bytes: Vec<u8>,
) -> Vec<u8> {
    let domain = if index == 0 {
        DomainId::RootGrant
    } else {
        DomainId::DelegationHop
    };
    let shares: Vec<(u8, Vec<u8>)> = signers
        .iter()
        .map(|kp| sign_threshold_member_share(threshold_pub, kp, domain, &body_bytes).unwrap())
        .collect();
    let sig = assemble_threshold_signature(threshold_pub, domain, &body_bytes, &shares).unwrap();
    SignedObject {
        body: body_bytes,
        signature: sig,
    }
    .to_bytes()
}

fn sample_release_manifest_params(kinds: Vec<u8>, zero_axioms: bool) -> ReleaseManifestParams {
    ReleaseManifestParams {
        target_triple: "x86_64-linux".into(),
        source_git_oid: [0x11; 20],
        rattle_git_oid: [0x22; 20],
        antt_git_oid: [0x33; 20],
        x86_model_git_oid: [0x44; 20],
        guarantee_claim_sha512: [0x55; 64],
        opt_elf_sha256: [0xa1; 32],
        opt_elf_sha512: [0xa2; 64],
        unopt_elf_sha256: [0xb1; 32],
        unopt_elf_sha512: [0xb2; 64],
        supported_cpge_kinds: kinds,
        zero_axioms,
        full_executable_is_built_from: true,
        antt_core_both: true,
        require_guarantee_pin: true,
    }
}

#[test]
fn stage2_single_key_and_cnsa2_round_trip_and_reject_tampering() {
    let dep = test_deployment();
    let now = 10_000u64;
    for (suite, profile) in [
        (SuiteId::HybridEd25519MlDsa65, ProfileId::Default),
        (SuiteId::Cnsa2MlDsa87, ProfileId::Cnsa2),
    ] {
        let root = KeyPair::generate(suite).unwrap();
        let gw = KeyPair::generate(suite).unwrap();
        let lead = KeyPair::generate(suite).unwrap();
        let leaf = KeyPair::generate(suite).unwrap();
        let epoch = build_epoch(
            &dep,
            profile,
            SCHEMA_VERSION,
            &root.public_key(),
            &gw.public_key(),
            (now - 500, now + 5000),
        );

        let chain_id = ObjectId::from_bytes([1; 16]).unwrap();
        let hop0_body = HopBody {
            chain_id,
            index: 0,
            revocation_id: ObjectId::from_bytes([2; 16]).unwrap(),
            parent_kid: root.kid(),
            parent_suite: suite,
            child: lead.public_key(),
            deployment: dep.clone(),
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 0x07,
            can_delegate: true,
            not_before: now - 100,
            exp: now + 900,
            previous: [0u8; 64],
        }
        .to_bytes();
        let hop0_signed = sign_hop_single(&root, 0, hop0_body);
        let hop0_digest = digest_slot(suite, DomainId::HopDigest, &hop0_signed).into_bytes();

        let hop1_body = HopBody {
            chain_id,
            index: 1,
            revocation_id: ObjectId::from_bytes([3; 16]).unwrap(),
            parent_kid: lead.kid(),
            parent_suite: suite,
            child: leaf.public_key(),
            deployment: dep.clone(),
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 50,
            exp: now + 600,
            previous: hop0_digest,
        }
        .to_bytes();
        let hop1_signed = sign_hop_single(&lead, 1, hop1_body);

        let chain_raw = DelegationChain::encode_from_signed(&[hop0_signed, hop1_signed]).unwrap();
        let chain_digest = digest_slot(suite, DomainId::ChainDigest, &chain_raw);
        let call = TypedToolCall::new(
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
            None,
        )
        .unwrap();
        let action_bytes = ActionBody::from_typed(
            dep.clone(),
            *policy_digest(epoch.policy()).as_bytes(),
            chain_id,
            chain_digest,
            leaf.kid(),
            1,
            ObjectId::from_bytes([4; 16]).unwrap(),
            now,
            call,
        )
        .unwrap()
        .to_bytes();
        let action_sig = leaf
            .sign_domain(DomainId::ActionPoP, &action_bytes)
            .unwrap();
        let signed_action = SignedObject {
            body: action_bytes,
            signature: action_sig,
        };
        let mut sub_w = capgate_protocol::Writer::new();
        sub_w.write_blob(&chain_raw);
        signed_action.encode(&mut sub_w);
        let sub_bytes = sub_w.into_bytes();
        let _ = ActionSubmission::decode_exact(&sub_bytes).unwrap();

        let nonce = [0x77; 32];
        let raw_req = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
            nonce,
            policy_bytes: epoch.policy_bytes().to_vec(),
            anchor: root.public_key(),
            now,
            leaf_seq: 0,
            revoked: false,
            req_cost: [0; MAX_QUOTA_SLOTS],
            hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
            submission_bytes: sub_bytes.clone(),
        })
        .unwrap();
        let req_env = raw_req.encode_envelope().unwrap();

        // Stage 1 evaluate_envelope MUST reject Stage 2 kind = 4 fail-closed.
        assert!(evaluate_envelope(&req_env).is_err());

        let resp_env = derive_stage2_obligations(&req_env).unwrap();
        assert!(evaluate_envelope(&resp_env).is_err());
        let decoded_resp = ObligationsV2::decode_envelope(&resp_env).unwrap();
        assert_eq!(decoded_resp.request_kind(), EnvelopeKind::EvaluateActionV1);
        assert_eq!(decoded_resp.obligations().len(), 3);
        for ob in decoded_resp.obligations() {
            assert_eq!(ob.to_bytes().len(), SIGNATURE_OBLIGATION_BYTES);
        }

        let verified = verify_stage2_obligations(&req_env, &resp_env, &epoch).unwrap();
        assert_eq!(verified.decision().decision, DecisionKind::Allow);
        assert_eq!(verified.decision().reason, ReasonCode::Ok);
        assert_eq!(verified.obligations_verified(), 3);

        // Negative control 1: Nonce mismatch fails closed.
        let mut wrong_nonce_resp = ObligationsV2::new(
            [0x88; 32],
            decoded_resp.request_env().to_vec(),
            decoded_resp.decision_env().to_vec(),
            decoded_resp.obligations().to_vec(),
        )
        .unwrap()
        .encode_envelope()
        .unwrap();
        assert!(verify_stage2_obligations(&req_env, &wrong_nonce_resp, &epoch).is_err());

        // Negative control 2: Offset/span tamper inside ObligationsV2 fails closed.
        wrong_nonce_resp.clone_from(&resp_env);
        let first_ob_body_offset_pos = 12
            + 2
            + 32
            + 4
            + decoded_resp.request_env().len()
            + 4
            + decoded_resp.decision_env().len()
            + 1
            + 35;
        wrong_nonce_resp[first_ob_body_offset_pos] ^= 1;
        assert!(verify_stage2_obligations(&req_env, &wrong_nonce_resp, &epoch).is_err());

        // Negative control 2b: Overlapping span where ob[1].body_offset == ob[0].signature_offset + 1
        // MUST be rejected fail-closed by BOTH ObligationsV2::new and ObligationsV2::decode_exact!
        let ob0 = decoded_resp.obligations()[0];
        let ob1 = decoded_resp.obligations()[1];
        let overlapping_body_offset = ob0.signature_offset() + 1;
        let overlapping_ob1 = SignatureObligation::new(
            ob1.index(),
            ob1.domain(),
            ob1.suite(),
            *ob1.signer_kid(),
            ObligationSpan {
                body_offset: overlapping_body_offset,
                body_length: ob1.body_length(),
                signature_offset: overlapping_body_offset + ob1.body_length(),
            },
            ob1.digest(),
        )
        .unwrap();
        let mut overlapping_obs = decoded_resp.obligations().to_vec();
        overlapping_obs[1] = overlapping_ob1;
        assert!(
            ObligationsV2::new(
                nonce,
                decoded_resp.request_env().to_vec(),
                decoded_resp.decision_env().to_vec(),
                overlapping_obs,
            )
            .is_err()
        );
        let mut raw_overlap_payload = resp_env[12..].to_vec();
        let ob1_pos = 2
            + 32
            + 4
            + decoded_resp.request_env().len()
            + 4
            + decoded_resp.decision_env().len()
            + 1
            + SIGNATURE_OBLIGATION_BYTES;
        raw_overlap_payload[ob1_pos..ob1_pos + SIGNATURE_OBLIGATION_BYTES]
            .copy_from_slice(&overlapping_ob1.to_bytes());
        assert!(ObligationsV2::decode_exact(&raw_overlap_payload).is_err());

        // Negative control 3: Digest bit-flip inside ObligationsV2 fails closed.
        let mut bad_digest_resp = resp_env.clone();
        let last = bad_digest_resp.len() - 20;
        bad_digest_resp[last] ^= 0x01;
        assert!(verify_stage2_obligations(&req_env, &bad_digest_resp, &epoch).is_err());

        // Negative control 4: Signature bit-flip inside Submission (digest D(s,d,body) unchanged!)
        // MUST fail full-transcript T(s,d,body) cryptographic verification!
        let mut bad_sig_sub = sub_bytes;
        let last_sig_byte = bad_sig_sub.len() - 5;
        bad_sig_sub[last_sig_byte] ^= 0x01;
        let bad_sig_req_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
            nonce,
            policy_bytes: epoch.policy_bytes().to_vec(),
            anchor: root.public_key(),
            now,
            leaf_seq: 0,
            revoked: false,
            req_cost: [0; MAX_QUOTA_SLOTS],
            hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
            submission_bytes: bad_sig_sub,
        })
        .unwrap()
        .encode_envelope()
        .unwrap();
        let bad_sig_resp_env = derive_stage2_obligations(&bad_sig_req_env).unwrap();
        assert!(matches!(
            verify_stage2_obligations(&bad_sig_req_env, &bad_sig_resp_env, &epoch),
            Err(CryptoError::SignatureVerificationFailed | CryptoError::InvalidSignatureEncoding(_))
        ));
    }
}

#[test]
fn stage2_threshold_v1_schema_v2_resource_domain_round_trips_and_catches_share_tamper() {
    let dep = test_deployment();
    let now = 20_000u64;
    let r1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let r2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let r3 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_quorum =
        assemble_threshold_public_key(2, vec![r1.public_key(), r2.public_key(), r3.public_key()])
            .unwrap();

    let m1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let m2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let mid_quorum =
        assemble_threshold_public_key(2, vec![m1.public_key(), m2.public_key()]).unwrap();

    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let epoch = build_epoch(
        &dep,
        ProfileId::Default,
        SCHEMA_VERSION_V2,
        &root_quorum,
        &gw.public_key(),
        (now - 500, now + 5000),
    );

    let chain_id = ObjectId::from_bytes([0x10; 16]).unwrap();
    let inc0 = ResourceScope::parse_resource(MatchMode::PrefixSubtree, "services/billing").unwrap();
    let ex0 =
        vec![ResourceScope::parse_resource(MatchMode::Exact, "services/billing/admin").unwrap()];
    let q0 = vec![
        QuotaLimit::new(0, 5, 50).unwrap(),
        QuotaLimit::new(1, 1000, 10_000).unwrap(),
    ];
    let ext0 = HopV2Ext::new(&inc0, 2, ex0.clone(), q0).unwrap();
    let hop0_bytes = HopBody {
        chain_id,
        index: 0,
        revocation_id: ObjectId::from_bytes([0x11; 16]).unwrap(),
        parent_kid: key_id(&root_quorum),
        parent_suite: SuiteId::ThresholdV1,
        child: mid_quorum.clone(),
        deployment: dep.clone(),
        scope: inc0,
        mask: (1u64 << 42) | 3,
        can_delegate: true,
        not_before: now - 100,
        exp: now + 900,
        previous: [0u8; 64],
    }
    .to_v2_bytes(&ext0)
    .unwrap();
    let hop0_signed = sign_hop_threshold(&root_quorum, &[&r1, &r3], 0, hop0_bytes);
    let hop0_digest =
        digest_slot(SuiteId::ThresholdV1, DomainId::HopDigest, &hop0_signed).into_bytes();

    let inc1 = ResourceScope::parse_resource(MatchMode::PrefixSubtree, "services/billing").unwrap();
    let q1 = vec![
        QuotaLimit::new(0, 2, 20).unwrap(),
        QuotaLimit::new(1, 500, 5_000).unwrap(),
    ];
    let ext1 = HopV2Ext::new(&inc1, 2, ex0, q1).unwrap();
    let hop1_bytes = HopBody {
        chain_id,
        index: 1,
        revocation_id: ObjectId::from_bytes([0x12; 16]).unwrap(),
        parent_kid: key_id(&mid_quorum),
        parent_suite: SuiteId::ThresholdV1,
        child: leaf.public_key(),
        deployment: dep.clone(),
        scope: inc1,
        mask: 1u64 << 42,
        can_delegate: false,
        not_before: now - 50,
        exp: now + 600,
        previous: hop0_digest,
    }
    .to_v2_bytes(&ext1)
    .unwrap();
    let hop1_signed = sign_hop_threshold(&mid_quorum, &[&m1, &m2], 1, hop1_bytes);

    let chain_raw = DelegationChain::encode_from_signed(&[hop0_signed, hop1_signed]).unwrap();
    let chain_digest = digest_slot(leaf.suite(), DomainId::ChainDigest, &chain_raw);

    let target =
        ResourceScope::parse_resource(MatchMode::Exact, "services/billing/invoices").unwrap();
    let adapter_body = b"{\"amount\":250}".to_vec();
    let args_digest = *digest_slot(leaf.suite(), DomainId::CallArgs, &adapter_body).as_bytes();
    let call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(2, 42, target, None, args_digest, adapter_body).unwrap(),
    )
    .unwrap();
    let action_bytes = ActionBody::from_typed(
        dep.clone(),
        *policy_digest(epoch.policy()).as_bytes(),
        chain_id,
        chain_digest,
        leaf.kid(),
        1,
        ObjectId::from_bytes([0x13; 16]).unwrap(),
        now,
        call,
    )
    .unwrap()
    .to_bytes();
    let action_sig = leaf
        .sign_domain(DomainId::ActionPoP, &action_bytes)
        .unwrap();
    let mut sub_w = capgate_protocol::Writer::new();
    sub_w.write_blob(&chain_raw);
    SignedObject {
        body: action_bytes,
        signature: action_sig,
    }
    .encode(&mut sub_w);
    let sub_bytes = sub_w.into_bytes();

    let mut used = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
    used[0] = [3, 400];
    used[1] = [1, 200];

    let req_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x99; 32],
        policy_bytes: epoch.policy_bytes().to_vec(),
        anchor: root_quorum.clone(),
        now,
        leaf_seq: 0,
        revoked: false,
        req_cost: [1, 250],
        hop_quota_used: used,
        submission_bytes: sub_bytes.clone(),
    })
    .unwrap()
    .encode_envelope()
    .unwrap();

    let resp_env = derive_stage2_obligations(&req_env).unwrap();
    let decoded_resp = ObligationsV2::decode_envelope(&resp_env).unwrap();
    assert_eq!(decoded_resp.request_kind(), EnvelopeKind::EvaluateActionV2);
    assert_eq!(decoded_resp.request_env().len(), 12 + 6224);
    assert_eq!(decoded_resp.obligations().len(), 3);
    assert_eq!(decoded_resp.obligations()[0].suite(), SuiteId::ThresholdV1);
    assert_eq!(decoded_resp.obligations()[1].suite(), SuiteId::ThresholdV1);

    let out = verify_stage2_obligations(&req_env, &resp_env, &epoch).unwrap();
    assert_eq!(out.decision().decision, DecisionKind::Allow);
    assert_eq!(out.decision().effective_caps, 1u64 << 42);

    // Negative A: Flipping 1 bit inside hop 0's ThresholdV1 share breaks hop 1's `previous`
    // HopDigest commitment and is rejected fail-closed during Stage 2 derivation.
    let ob0 = &decoded_resp.obligations()[0];
    let mut bad_hop0_sub = sub_bytes;
    bad_hop0_sub[ob0.signature_offset() as usize + 12] ^= 0x80;
    let bad_hop0_req_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x99; 32],
        policy_bytes: epoch.policy_bytes().to_vec(),
        anchor: root_quorum.clone(),
        now,
        leaf_seq: 0,
        revoked: false,
        req_cost: [1, 250],
        hop_quota_used: used,
        submission_bytes: bad_hop0_sub,
    })
    .unwrap()
    .encode_envelope()
    .unwrap();
    assert!(derive_stage2_obligations(&bad_hop0_req_env).is_err());

    // Negative B: Flipping 1 bit inside hop 1's self-delimiting ThresholdV1 share signature
    // (with matching Action.chain_digest so Stage 2 derivation succeeds) MUST fail closed during
    // host `verify_stage2_obligations` full-transcript signature verification!
    let mut tampered_chain_raw = chain_raw;
    let last_hop_sig_byte = tampered_chain_raw.len() - 8;
    tampered_chain_raw[last_hop_sig_byte] ^= 0x40;
    let tampered_cd = digest_slot(leaf.suite(), DomainId::ChainDigest, &tampered_chain_raw);
    let tampered_call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(
            2,
            42,
            target,
            None,
            args_digest,
            b"{\"amount\":250}".to_vec(),
        )
        .unwrap(),
    )
    .unwrap();
    let tampered_act_bytes = ActionBody::from_typed(
        dep,
        *policy_digest(epoch.policy()).as_bytes(),
        chain_id,
        tampered_cd,
        leaf.kid(),
        1,
        ObjectId::from_bytes([0x14; 16]).unwrap(),
        now,
        tampered_call,
    )
    .unwrap()
    .to_bytes();
    let tampered_act_sig = leaf
        .sign_domain(DomainId::ActionPoP, &tampered_act_bytes)
        .unwrap();
    let mut bad_w = capgate_protocol::Writer::new();
    bad_w.write_blob(&tampered_chain_raw);
    SignedObject {
        body: tampered_act_bytes,
        signature: tampered_act_sig,
    }
    .encode(&mut bad_w);
    let bad_req_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x99; 32],
        policy_bytes: epoch.policy_bytes().to_vec(),
        anchor: root_quorum.clone(),
        now,
        leaf_seq: 0,
        revoked: false,
        req_cost: [1, 250],
        hop_quota_used: used,
        submission_bytes: bad_w.into_bytes(),
    })
    .unwrap()
    .encode_envelope()
    .unwrap();
    let bad_resp_env = derive_stage2_obligations(&bad_req_env).unwrap();
    assert!(matches!(
        verify_stage2_obligations(&bad_req_env, &bad_resp_env, &epoch),
        Err(CryptoError::SignatureVerificationFailed | CryptoError::InvalidSignatureEncoding(_))
    ));

    // Negative C: Reusing a root ThresholdV1 member key (`r2`) as a child / intermediate member
    // MUST fail closed in both `derive_stage2_obligations` and `verify_action_submission`!
    let reused_mid_quorum =
        assemble_threshold_public_key(2, vec![r2.public_key(), m1.public_key()]).unwrap();
    let reused_inc =
        ResourceScope::parse_resource(MatchMode::PrefixSubtree, "services/billing").unwrap();
    let reused_ext = HopV2Ext::new(&reused_inc, 2, vec![], vec![]).unwrap();
    let reused_hop0_bytes = HopBody {
        chain_id,
        index: 0,
        revocation_id: ObjectId::from_bytes([0x15; 16]).unwrap(),
        parent_kid: key_id(&root_quorum),
        parent_suite: SuiteId::ThresholdV1,
        child: reused_mid_quorum.clone(),
        deployment: test_deployment(),
        scope: reused_inc,
        mask: 1u64 << 42,
        can_delegate: true,
        not_before: now - 100,
        exp: now + 900,
        previous: [0u8; 64],
    }
    .to_v2_bytes(&reused_ext)
    .unwrap();
    let reused_hop0_signed = sign_hop_threshold(&root_quorum, &[&r1, &r3], 0, reused_hop0_bytes);
    let reused_hop0_digest = digest_slot(
        SuiteId::ThresholdV1,
        DomainId::HopDigest,
        &reused_hop0_signed,
    )
    .into_bytes();
    let reused_hop1_bytes = HopBody {
        chain_id,
        index: 1,
        revocation_id: ObjectId::from_bytes([0x16; 16]).unwrap(),
        parent_kid: key_id(&reused_mid_quorum),
        parent_suite: SuiteId::ThresholdV1,
        child: leaf.public_key(),
        deployment: test_deployment(),
        scope: reused_inc,
        mask: 1u64 << 42,
        can_delegate: false,
        not_before: now - 50,
        exp: now + 600,
        previous: reused_hop0_digest,
    }
    .to_v2_bytes(&reused_ext)
    .unwrap();
    let reused_hop1_signed =
        sign_hop_threshold(&reused_mid_quorum, &[&r2, &m1], 1, reused_hop1_bytes);
    let reused_chain_raw =
        DelegationChain::encode_from_signed(&[reused_hop0_signed, reused_hop1_signed]).unwrap();
    let reused_cd = digest_slot(leaf.suite(), DomainId::ChainDigest, &reused_chain_raw);
    let reused_target =
        ResourceScope::parse_resource(MatchMode::Exact, "services/billing/invoices").unwrap();
    let reused_call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(
            2,
            42,
            reused_target,
            None,
            args_digest,
            b"{\"amount\":250}".to_vec(),
        )
        .unwrap(),
    )
    .unwrap();
    let reused_act_bytes = ActionBody::from_typed(
        test_deployment(),
        *policy_digest(epoch.policy()).as_bytes(),
        chain_id,
        reused_cd,
        leaf.kid(),
        1,
        ObjectId::from_bytes([0x17; 16]).unwrap(),
        now,
        reused_call,
    )
    .unwrap()
    .to_bytes();
    let reused_act_sig = leaf
        .sign_domain(DomainId::ActionPoP, &reused_act_bytes)
        .unwrap();
    let mut reused_w = capgate_protocol::Writer::new();
    reused_w.write_blob(&reused_chain_raw);
    SignedObject {
        body: reused_act_bytes,
        signature: reused_act_sig,
    }
    .encode(&mut reused_w);
    let reused_sub_bytes = reused_w.into_bytes();
    let reused_sub = ActionSubmission::decode_exact(&reused_sub_bytes).unwrap();
    assert!(capgate_crypto::verify_action_submission(&reused_sub, &epoch, now).is_err());
    let reused_req_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0xaa; 32],
        policy_bytes: epoch.policy_bytes().to_vec(),
        anchor: root_quorum,
        now,
        leaf_seq: 0,
        revoked: false,
        req_cost: [0, 0],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        submission_bytes: reused_sub_bytes,
    })
    .unwrap()
    .encode_envelope()
    .unwrap();
    assert!(derive_stage2_obligations(&reused_req_env).is_err());
}

#[test]
fn strict_verdict_release_manifest_accepts_qualified_rattle_records_and_rejects_every_fault() {
    let dep = test_deployment();
    let now = 30_000u64;
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let publisher = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let wrong_publisher = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let epoch = build_epoch(
        &dep,
        ProfileId::Default,
        SCHEMA_VERSION_V2,
        &root.public_key(),
        &gw.public_key(),
        (now - 500, now + 5000),
    );

    // Build a schema = 2 v2 action Auth record + Revoke Auth record + Checkpoint record
    // tagged with BackendId::VerifiedRattleElf and matching opt_elf digests.
    let chain_id = ObjectId::from_bytes([0x21; 16]).unwrap();
    let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser").unwrap();
    let ext = HopV2Ext::new(
        &inc,
        1,
        vec![ResourceScope::parse_fs(MatchMode::Exact, "packages/parser/.env").unwrap()],
        vec![QuotaLimit::new(0, 5, 50).unwrap()],
    )
    .unwrap();
    let hop0_bytes = HopBody {
        chain_id,
        index: 0,
        revocation_id: ObjectId::from_bytes([0x22; 16]).unwrap(),
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: leaf.public_key(),
        deployment: dep.clone(),
        scope: inc,
        mask: CallOperation::ReadFile.required_mask(),
        can_delegate: false,
        not_before: now - 100,
        exp: now + 900,
        previous: [0u8; 64],
    }
    .to_v2_bytes(&ext)
    .unwrap();
    let hop0_signed = sign_hop_single(&root, 0, hop0_bytes);
    let chain_raw = DelegationChain::encode_from_signed(&[hop0_signed]).unwrap();
    let chain_digest = digest_slot(leaf.suite(), DomainId::ChainDigest, &chain_raw);

    let call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "packages/parser/lib.rs").unwrap(),
        None,
    )
    .unwrap();
    let action_bytes = ActionBody::from_typed(
        dep.clone(),
        *policy_digest(epoch.policy()).as_bytes(),
        chain_id,
        chain_digest,
        leaf.kid(),
        1,
        ObjectId::from_bytes([0x23; 16]).unwrap(),
        now,
        call,
    )
    .unwrap()
    .to_bytes();
    let action_sig = leaf
        .sign_domain(DomainId::ActionPoP, &action_bytes)
        .unwrap();
    let mut sub_w = capgate_protocol::Writer::new();
    sub_w.write_blob(&chain_raw);
    SignedObject {
        body: action_bytes,
        signature: action_sig,
    }
    .encode(&mut sub_w);
    let sub_bytes = sub_w.into_bytes();
    let sub = ActionSubmission::decode_exact(&sub_bytes).unwrap();
    let verified_act = capgate_crypto::verify_action_submission(&sub, &epoch, now).unwrap();
    let eval_req = verified_act
        .build_eval_envelope_v2(0, false, [1, 0], [[0; MAX_QUOTA_SLOTS]; MAX_HOPS])
        .unwrap();
    let eval_dec = evaluate_envelope(&eval_req).unwrap();

    let auth1_body = AuthRecordBody {
        common: RecordCommon {
            deployment: dep.clone(),
            log_index: 1,
            recorded_at: now,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw.kid(),
            previous_record_hash: [0u8; 64],
        },
        receipt_id: ObjectId::from_bytes([0x31; 16]).unwrap(),
        request_kind: RequestKind::Action,
        evidence: sub_bytes.clone(),
        eval_request: eval_req.clone(),
        decision: eval_dec.clone(),
        backend: BackendId::VerifiedRattleElf,
        elf_sha256: [0xa1; 32],
        elf_sha512: [0xa2; 64],
        host_flags: HOST_FLAGS_ENFORCED_ALL,
    }
    .to_bytes();
    let (rec1, h1) = sign_log_record(&gw, RecordDomain::Auth, &auth1_body).unwrap();

    // Record 2: Revoke Auth record using unopt_elf digests
    let order_bytes = RevokeOrderBody {
        deployment: dep.clone(),
        policy_digest: *epoch.policy_digest().as_bytes(),
        chain_id,
        index: 0,
        revocation_id: ObjectId::from_bytes([0x22; 16]).unwrap(),
        target_chain_digest: *digest_slot(root.suite(), DomainId::ChainDigest, &chain_raw)
            .as_bytes(),
        issuer_kid: root.kid(),
        order_id: ObjectId::from_bytes([0x24; 16]).unwrap(),
        issued_at: now + 1,
    }
    .to_bytes();
    let order_sig = root
        .sign_domain(DomainId::Revocation, &order_bytes)
        .unwrap();
    let mut rev_w = capgate_protocol::Writer::new();
    rev_w.write_blob(&chain_raw);
    SignedObject {
        body: order_bytes,
        signature: order_sig,
    }
    .encode(&mut rev_w);
    let rev_bytes = rev_w.into_bytes();
    let rev_sub = RevokeSubmission::decode_exact(&rev_bytes).unwrap();
    let verified_rev = capgate_crypto::verify_revoke_submission(&rev_sub, &epoch, now + 1).unwrap();
    let rev_eval_req = verified_rev.build_eval_envelope(false).unwrap();
    let rev_eval_dec = evaluate_envelope(&rev_eval_req).unwrap();

    let auth2_body = AuthRecordBody {
        common: RecordCommon {
            deployment: dep.clone(),
            log_index: 2,
            recorded_at: now + 1,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw.kid(),
            previous_record_hash: h1.into_bytes(),
        },
        receipt_id: ObjectId::from_bytes([0x32; 16]).unwrap(),
        request_kind: RequestKind::Revoke,
        evidence: rev_bytes,
        eval_request: rev_eval_req,
        decision: rev_eval_dec,
        backend: BackendId::VerifiedRattleElf,
        elf_sha256: [0xb1; 32],
        elf_sha512: [0xb2; 64],
        host_flags: HOST_FLAGS_ENFORCED_ALL,
    }
    .to_bytes();
    let (rec2, h2) = sign_log_record(&gw, RecordDomain::Auth, &auth2_body).unwrap();

    let cp_body = CheckpointRecordBody {
        common: RecordCommon {
            deployment: dep.clone(),
            log_index: 3,
            recorded_at: now + 2,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw.kid(),
            previous_record_hash: h2.into_bytes(),
        },
        record_count: 2,
        head_record_hash: h2.into_bytes(),
    }
    .to_bytes();
    let (rec3, _) = sign_log_record(&gw, RecordDomain::Checkpoint, &cp_body).unwrap();

    let records = vec![rec1, rec2, rec3];
    let intervals = vec![EpochInterval {
        epoch: 1,
        policy_digest: *epoch.policy_digest().as_bytes(),
        valid_from: now - 500,
        valid_until: now + 5000,
    }];
    let history = BTreeMap::from([(1, epoch.clone())]);

    // Positive: valid publisher-signed manifest covering [1, 2, 6] passes strict_verdict!
    let full_body =
        RattleReleaseManifestBody::new(sample_release_manifest_params(vec![1, 2, 6], true))
            .unwrap();
    let full_manifest_bytes = sign_release_manifest(&publisher, &full_body)
        .unwrap()
        .to_bytes();
    let verified_manifest =
        verify_release_manifest(&full_manifest_bytes, &publisher.public_key()).unwrap();
    let report = verify_log_from_genesis(
        &records,
        &dep,
        &history,
        &VerifyOptions {
            strict_verdict: true,
            strict_manifest: Some(verified_manifest.clone()),
            effective_intervals: Some(intervals.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.record_count, 3);
    assert_eq!(
        report.backends_seen.into_iter().collect::<Vec<_>>(),
        vec![2]
    );

    // Negative 1: Missing manifest under strict_verdict fails closed.
    assert!(matches!(
        verify_log_from_genesis(
            &records,
            &dep,
            &history,
            &VerifyOptions {
                strict_verdict: true,
                strict_manifest: None,
                effective_intervals: Some(intervals.clone()),
                ..Default::default()
            }
        ),
        Err(CryptoError::StrictVerdictUnavailable)
    ));

    // Negative 2: Wrong publisher public key fails closed.
    assert!(verify_release_manifest(&full_manifest_bytes, &wrong_publisher.public_key()).is_err());

    // Negative 3: zero_axioms = false fails closed even when validly signed by publisher.
    let unproved_body =
        RattleReleaseManifestBody::new(sample_release_manifest_params(vec![1, 2, 6], false))
            .unwrap();
    let unproved_bytes = sign_release_manifest(&publisher, &unproved_body)
        .unwrap()
        .to_bytes();
    assert!(matches!(
        verify_release_manifest(&unproved_bytes, &publisher.public_key()),
        Err(CryptoError::StrictVerdictRejected(_))
    ));

    // Negative 4: Omitted EvaluateActionV2 (kind = 6) coverage ([1, 2] only) fails closed on v2 log!
    let v1_only_body =
        RattleReleaseManifestBody::new(sample_release_manifest_params(vec![1, 2], true)).unwrap();
    let v1_only_bytes = sign_release_manifest(&publisher, &v1_only_body)
        .unwrap()
        .to_bytes();
    let v1_only_verified =
        verify_release_manifest(&v1_only_bytes, &publisher.public_key()).unwrap();
    assert!(matches!(
        verify_log_from_genesis(
            &records,
            &dep,
            &history,
            &VerifyOptions {
                strict_verdict: true,
                strict_manifest: Some(v1_only_verified),
                effective_intervals: Some(intervals.clone()),
                ..Default::default()
            }
        ),
        Err(CryptoError::StrictVerdictRejected(_))
    ));

    // Negative 5: ReferenceRust record fails closed under strict_verdict!
    let rust_auth1 = AuthRecordBody {
        common: RecordCommon {
            deployment: dep.clone(),
            log_index: 1,
            recorded_at: now,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw.kid(),
            previous_record_hash: [0u8; 64],
        },
        receipt_id: ObjectId::from_bytes([0x41; 16]).unwrap(),
        request_kind: RequestKind::Action,
        evidence: sub_bytes.clone(),
        eval_request: eval_req.clone(),
        decision: eval_dec.clone(),
        backend: BackendId::ReferenceRust,
        elf_sha256: [0; 32],
        elf_sha512: [0; 64],
        host_flags: 0,
    }
    .to_bytes();
    let (rust_rec1, _) = sign_log_record(&gw, RecordDomain::Auth, &rust_auth1).unwrap();
    assert!(matches!(
        verify_log_from_genesis(
            &[rust_rec1],
            &dep,
            &history,
            &VerifyOptions {
                strict_verdict: true,
                strict_manifest: Some(verified_manifest.clone()),
                effective_intervals: Some(intervals.clone()),
                ..Default::default()
            }
        ),
        Err(CryptoError::StrictVerdictRejected(_))
    ));

    // Negative 6: 1-bit ELF digest mismatch (either SHA-256 or SHA-512) fails closed!
    let mut bad_sha512 = [0xa2; 64];
    bad_sha512[63] ^= 1;
    let mismatch_auth1 = AuthRecordBody {
        common: RecordCommon {
            deployment: dep.clone(),
            log_index: 1,
            recorded_at: now,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw.kid(),
            previous_record_hash: [0u8; 64],
        },
        receipt_id: ObjectId::from_bytes([0x42; 16]).unwrap(),
        request_kind: RequestKind::Action,
        evidence: sub_bytes,
        eval_request: eval_req,
        decision: eval_dec,
        backend: BackendId::VerifiedRattleElf,
        elf_sha256: [0xa1; 32],
        elf_sha512: bad_sha512,
        host_flags: HOST_FLAGS_ENFORCED_ALL,
    }
    .to_bytes();
    let (mismatch_rec1, _) = sign_log_record(&gw, RecordDomain::Auth, &mismatch_auth1).unwrap();
    assert!(matches!(
        verify_log_from_genesis(
            &[mismatch_rec1],
            &dep,
            &history,
            &VerifyOptions {
                strict_verdict: true,
                strict_manifest: Some(verified_manifest),
                effective_intervals: Some(intervals),
                ..Default::default()
            }
        ),
        Err(CryptoError::StrictVerdictRejected(_))
    ));
}
