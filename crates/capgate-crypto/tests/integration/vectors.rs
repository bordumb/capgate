use capgate_crypto::CryptoError;
use capgate_crypto::{
    KeyPair, ValidatedEpoch, VerifyOptions, digest_slot, is_canonical_edwards_y, key_id,
    policy_digest, trust_digest, verify_chain, verify_domain, verify_log_from_genesis,
};
use capgate_protocol::{
    CanonicalName, DelegationChain, Deployment, DomainId, EnforcementMode, HopBody, MatchMode,
    ObjectId, PolicyRecord, ProfileId, ResourceScope, SuiteId, TrustBundle, TrustEntry, TrustRole,
};
use serde_json::Value;
use std::collections::BTreeMap;

use capgate_protocol::{parse_lower_hex, to_hex};

fn from_hex(s: &str) -> Vec<u8> {
    parse_lower_hex(s).unwrap()
}

fn load_vectors() -> Value {
    let raw = std::fs::read_to_string("../../docs/vectors/v1.json").unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn framing_digest_slots_match_v1_vectors() {
    let v = load_vectors();
    for case in v["framing"].as_array().unwrap() {
        let suite = SuiteId::from_u8(case["suite"].as_u64().unwrap() as u8).unwrap();
        let expected_slot = from_hex(case["slot"].as_str().unwrap());
        let got = digest_slot(suite, DomainId::Output, b"hello");
        assert_eq!(got.as_bytes().as_slice(), expected_slot.as_slice());
    }
}

#[test]
fn full_v1_audit_log_replays_and_rejects_substituted_auth() {
    let v = load_vectors();
    let trust = TrustBundle::decode_exact(&from_hex(v["trust"].as_str().unwrap())).unwrap();
    let policy = PolicyRecord::decode_exact(&from_hex(v["policy"].as_str().unwrap())).unwrap();
    let deployment = policy.deployment.clone();
    let epoch = ValidatedEpoch::validate(policy, trust).unwrap();

    let mut history = BTreeMap::new();
    history.insert(1, epoch);

    let records: Vec<Vec<u8>> = v["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| from_hex(x.as_str().unwrap()))
        .collect();
    let expected_head = from_hex(v["head"].as_str().unwrap());

    let mut outputs = BTreeMap::new();
    outputs.insert(ObjectId::from_bytes([16; 16]).unwrap(), b"hello".to_vec());

    let v1_intervals = vec![capgate_crypto::EpochInterval {
        epoch: 1,
        policy_digest: *history[&1].policy_digest().as_bytes(),
        valid_from: 0,
        valid_until: u64::MAX,
    }];
    let report = verify_log_from_genesis(
        &records,
        &deployment,
        &history,
        &VerifyOptions {
            supplied_outputs: outputs,
            effective_intervals: Some(v1_intervals.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(to_hex(&report.head_hash), to_hex(&expected_head));
    assert_eq!(report.record_count, 6);
    assert_eq!(report.allowed_count, 1);
    assert_eq!(report.denied_count, 1);
    assert_eq!(report.revoked_count, 1);
    assert_eq!(report.succeeded_count, 1);
    assert_eq!(report.checkpoints_verified, 1);
    assert!(report.pending_auth_ids.is_empty());
    assert!(!report.anchored);

    // Anchor truncation / mismatch must fail.
    let err = verify_log_from_genesis(
        &records[..5],
        &deployment,
        &history,
        &VerifyOptions {
            expected_checkpoint_index: Some(6),
            expected_checkpoint_hash: Some(report.head_hash),
            require_anchor: true,
            effective_intervals: Some(v1_intervals.clone()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::MissingAnchor));

    // Exact anchor check succeeds.
    let anchored = verify_log_from_genesis(
        &records,
        &deployment,
        &history,
        &VerifyOptions {
            expected_checkpoint_index: Some(6),
            expected_checkpoint_hash: Some(report.head_hash),
            require_anchor: true,
            effective_intervals: Some(v1_intervals.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(anchored.anchored);
    assert_eq!(anchored.unanchored_suffix_records, 0);

    // Substituted auth record (valid gateway sig, altered path `login.rS`) MUST fail!
    let sub_auth = vec![from_hex(v["substitutedAuth"].as_str().unwrap())];
    let sub_err = verify_log_from_genesis(
        &sub_auth,
        &deployment,
        &history,
        &VerifyOptions {
            effective_intervals: Some(v1_intervals),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        sub_err,
        CryptoError::ReconstructedRequestMismatch { .. }
    ));

    // Strict verdict rejects reference-rust backend.
    let strict_err = verify_log_from_genesis(
        &records,
        &deployment,
        &history,
        &VerifyOptions {
            strict_verdict: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(strict_err, CryptoError::StrictVerdictUnavailable));
}

#[test]
fn all_three_suites_sign_verify_and_fail_both_branches() {
    for suite in [
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::Cnsa2MlDsa87,
        SuiteId::Ed25519Compat,
    ] {
        let kp = KeyPair::generate(suite).unwrap();
        let secret = kp.to_secret_bytes();
        let reloaded = KeyPair::from_secret_bytes(&secret).unwrap();
        assert_eq!(kp.public_key(), reloaded.public_key());

        let sig = kp
            .sign_domain(DomainId::ActionPoP, b"test-payload")
            .unwrap();
        assert_eq!(Some(sig.len()), suite.fixed_signature_len());
        verify_domain(&kp.public_key(), DomainId::ActionPoP, b"test-payload", &sig).unwrap();

        // Wrong domain fails.
        assert!(
            verify_domain(
                &kp.public_key(),
                DomainId::Revocation,
                b"test-payload",
                &sig
            )
            .is_err()
        );

        // Corrupt first byte (ML-DSA branch for hybrid/cnsa2; R for ed25519).
        let mut bad_first = sig.clone();
        bad_first[0] ^= 0x01;
        assert!(
            verify_domain(
                &kp.public_key(),
                DomainId::ActionPoP,
                b"test-payload",
                &bad_first
            )
            .is_err()
        );

        // Corrupt last byte (Ed25519 branch for hybrid!).
        let mut bad_last = sig.clone();
        let last = bad_last.len() - 1;
        bad_last[last] ^= 0x01;
        assert!(
            verify_domain(
                &kp.public_key(),
                DomainId::ActionPoP,
                b"test-payload",
                &bad_last
            )
            .is_err()
        );
    }
}

#[test]
fn mixed_suite_cnsa2_to_hybrid_allowed_in_default_only() {
    let root = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("mixed-test").unwrap(),
        workspace: ObjectId::from_bytes([7; 16]).unwrap(),
    };
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: 1,
            valid_until: 5000,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw.public_key(),
            valid_from: 1,
            valid_until: 5000,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let policy = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Enforced,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: 1,
        trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
        observation: None,
    };
    let epoch = ValidatedEpoch::validate(policy, trust).unwrap();
    let _ = policy_digest(epoch.policy());

    let hop0_body = HopBody {
        chain_id: ObjectId::from_bytes([8; 16]).unwrap(),
        index: 0,
        revocation_id: ObjectId::from_bytes([9; 16]).unwrap(),
        parent_kid: root.kid(),
        parent_suite: SuiteId::Cnsa2MlDsa87,
        child: leaf.public_key(),
        deployment,
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        mask: 1,
        can_delegate: false,
        not_before: 100,
        exp: 2000,
        previous: [0u8; 64],
    };
    let body_bytes = hop0_body.to_bytes();
    let sig = root.sign_domain(DomainId::RootGrant, &body_bytes).unwrap();
    let mut w = capgate_protocol::Writer::new();
    w.write_blob(&body_bytes);
    w.write_bytes(&sig);
    let chain_bytes = DelegationChain::encode_from_signed(&[w.into_bytes()]).unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();

    // Allowed under ProfileId::Default (edge 2 -> 1).
    let verified = verify_chain(&chain, &epoch, 1000).unwrap();
    assert_eq!(verified.root_suite, SuiteId::Cnsa2MlDsa87);
    assert_eq!(verified.leaf_key.suite, SuiteId::HybridEd25519MlDsa65);

    // Rejected under ProfileId::Cnsa2.
    let cnsa_trust = TrustBundle {
        epoch: 1,
        entries: vec![TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: 1,
            valid_until: 5000,
            revoked_at: 0,
        }],
    };
    let cnsa_policy = PolicyRecord {
        deployment: epoch.policy().deployment.clone(),
        profile: ProfileId::Cnsa2,
        mode: EnforcementMode::Enforced,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: 1,
        trust_digest: trust_digest(ProfileId::Cnsa2.commitment_suite(), &cnsa_trust),
        observation: None,
    };
    let cnsa_epoch = ValidatedEpoch::validate(cnsa_policy, cnsa_trust).unwrap();
    assert!(verify_chain(&chain, &cnsa_epoch, 1000).is_err());
}

#[test]
fn non_canonical_edwards_y_is_rejected() {
    // y = p = 2^255 - 19 (non-canonical)
    let p = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    assert!(!is_canonical_edwards_y(&p));
    // y = p - 1 is canonical
    let mut p_minus_1 = p;
    p_minus_1[0] -= 1;
    assert!(is_canonical_edwards_y(&p_minus_1));
    // y = 0 is canonical (negative-zero per RFC 8032 §5.1.3 concerns recovered x == 0, checked by dalek).
    assert!(is_canonical_edwards_y(&[0u8; 32]));
}

#[test]
fn codex_b8bd602_security_regressions() {
    let v = load_vectors();
    let trust = TrustBundle::decode_exact(&from_hex(v["trust"].as_str().unwrap())).unwrap();
    let policy = PolicyRecord::decode_exact(&from_hex(v["policy"].as_str().unwrap())).unwrap();
    let deployment = policy.deployment.clone();
    let epoch1 = ValidatedEpoch::validate(policy.clone(), trust.clone()).unwrap();
    let records: Vec<Vec<u8>> = v["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| from_hex(x.as_str().unwrap()))
        .collect();

    // 1. Retroactive compromise cutoff in epoch 2 rejects epoch-1 records at 1000..=1005.
    let mut rev_trust = trust.clone();
    rev_trust.epoch = 2;
    rev_trust.entries[1].revoked_at = 999; // receipt signer retroactively revoked
    let mut rev_policy = policy.clone();
    rev_policy.epoch = 2;
    rev_policy.trust_digest = trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &rev_trust);
    let epoch2 = ValidatedEpoch::validate(rev_policy, rev_trust).unwrap();
    let mut history = BTreeMap::new();
    history.insert(1, epoch1.clone());
    history.insert(2, epoch2);
    let ep1_iv = vec![capgate_crypto::EpochInterval {
        epoch: 1,
        policy_digest: *epoch1.policy_digest().as_bytes(),
        valid_from: 0,
        valid_until: u64::MAX,
    }];
    // Missing effective_intervals must fail closed on external verify_log_from_genesis (P1-3b).
    assert!(matches!(
        verify_log_from_genesis(&records, &deployment, &history, &VerifyOptions::default()),
        Err(CryptoError::MissingIntervals)
    ));
    let err = verify_log_from_genesis(
        &records,
        &deployment,
        &history,
        &VerifyOptions {
            effective_intervals: Some(ep1_iv.clone()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::KeyRevoked { .. }));

    // 2. Unmatched supplied output (for a denied or non-existent receipt ID) must fail.
    let mut single_history = BTreeMap::new();
    single_history.insert(1, epoch1);
    let mut bad_outputs = BTreeMap::new();
    bad_outputs.insert(ObjectId::from_bytes([0xee; 16]).unwrap(), b"bogus".to_vec());
    let err = verify_log_from_genesis(
        &records,
        &deployment,
        &single_history,
        &VerifyOptions {
            supplied_outputs: bad_outputs,
            effective_intervals: Some(ep1_iv),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::UnmatchedOutput(_)));

    // 3. Directory encoding rejects slashes, empty, `.`, `..`, and NUL.
    for bad in [
        b"foo/bar".as_slice(),
        b"".as_slice(),
        b".".as_slice(),
        b"..".as_slice(),
        b"a\0b".as_slice(),
    ] {
        assert!(capgate_crypto::encode_directory_output(vec![bad.to_vec()]).is_err());
    }

    // 4. strict_verdict always fails closed without Stage 1 manifest evidence.
    let strict_err = verify_log_from_genesis(
        &records,
        &deployment,
        &single_history,
        &VerifyOptions {
            strict_verdict: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(strict_err, CryptoError::StrictVerdictUnavailable));

    // 5. ValidatedEpoch::validate enforces canonical policy bounds (e.g. skew <= 30).
    let mut bad_policy = policy.clone();
    bad_policy.skew = 31;
    assert!(ValidatedEpoch::validate(bad_policy, trust).is_err());

    // 6. KeyPair::from_secret_bytes rejects identical hybrid component seeds (RFC 10073 §9.3).
    let mut bad_secret = vec![SuiteId::HybridEd25519MlDsa65.as_u8()];
    bad_secret.extend_from_slice(&[0x42; 32]);
    bad_secret.extend_from_slice(&[0x42; 32]);
    assert!(KeyPair::from_secret_bytes(&bad_secret).is_err());
}

#[test]
fn openssl_3_5_bidirectional_interop_vectors() {
    let raw = std::fs::read_to_string("../../docs/vectors/crypto-interop-v1.json").unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let vecs = doc["vectors"].as_array().unwrap();
    let mut expected = std::collections::BTreeSet::from([
        ("openssl", 1),
        ("openssl", 2),
        ("openssl", 3),
        ("capgate-crypto", 1),
        ("capgate-crypto", 2),
        ("capgate-crypto", 3),
    ]);
    for v in vecs {
        let name = v["name"].as_str().unwrap();
        let signer = v["signer"].as_str().unwrap();
        let suite_id = u8::try_from(v["suite"].as_u64().unwrap()).unwrap();
        assert!(
            expected.remove(&(signer, suite_id)),
            "{name}: duplicate or unexpected vector"
        );
        assert_eq!(v["seed_hex"].is_string(), signer == "capgate-crypto");
        let suite = SuiteId::from_u8(suite_id).unwrap();
        let domain =
            DomainId::from_u8(u8::try_from(v["domain"].as_u64().unwrap()).unwrap()).unwrap();
        let payload = from_hex(v["payload_hex"].as_str().unwrap());
        let pk_raw = from_hex(v["public_key_hex"].as_str().unwrap());
        let sig = from_hex(v["signature_hex"].as_str().unwrap());
        let key = capgate_protocol::EncodedKey::new(suite, pk_raw).unwrap();

        verify_domain(&key, domain, &payload, &sig)
            .unwrap_or_else(|e| panic!("interop vector {name} failed verify_domain: {e}"));

        // If seed_hex is present, verify deterministic re-signing matches byte for byte.
        if let Some(seed_hex) = v.get("seed_hex").and_then(|s| s.as_str()) {
            let kp = KeyPair::from_secret_bytes(&from_hex(seed_hex)).unwrap();
            assert_eq!(kp.public_key(), key, "{name}: derived public key mismatch");
            let resigned = kp.sign_domain(domain, &payload).unwrap();
            assert_eq!(resigned, sig, "{name}: deterministic signature mismatch");
        }

        // Negative checks: flipping signature bytes (including BOTH hybrid components) must fail.
        let mut bad_sig = sig.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        assert!(verify_domain(&key, domain, &payload, &bad_sig).is_err());
        if suite == SuiteId::HybridEd25519MlDsa65 {
            let mut bad_ml = sig.clone();
            bad_ml[0] ^= 0x01;
            assert!(verify_domain(&key, domain, &payload, &bad_ml).is_err());
        }
        // Wrong domain context must fail.
        let wrong_domain = if domain == DomainId::ActionPoP {
            DomainId::RootGrant
        } else {
            DomainId::ActionPoP
        };
        assert!(verify_domain(&key, wrong_domain, &payload, &sig).is_err());
    }
    assert!(expected.is_empty(), "missing interop cases: {expected:?}");
}

/// The first v1 record was signed at t=1000 under epoch 1.
fn replay_first_record(second_epoch_start: u64, cutoffs: &[u64]) -> Result<(), CryptoError> {
    let v = load_vectors();
    let mut trust = TrustBundle::decode_exact(&from_hex(v["trust"].as_str().unwrap())).unwrap();
    let mut policy = PolicyRecord::decode_exact(&from_hex(v["policy"].as_str().unwrap())).unwrap();
    let mut history = BTreeMap::new();
    for (i, cutoff) in std::iter::once(0)
        .chain(cutoffs.iter().copied())
        .enumerate()
    {
        policy.epoch = i as u64 + 1;
        trust.epoch = policy.epoch;
        trust
            .entries
            .iter_mut()
            .find(|entry| entry.role == TrustRole::ReceiptSigner)
            .unwrap()
            .revoked_at = cutoff;
        policy.trust_digest = trust_digest(policy.profile.commitment_suite(), &trust);
        history.insert(
            policy.epoch,
            ValidatedEpoch::validate(policy.clone(), trust.clone()).unwrap(),
        );
    }
    let window = |epoch, valid_from, valid_until| capgate_crypto::EpochInterval {
        epoch,
        policy_digest: *history[&epoch].policy_digest().as_bytes(),
        valid_from,
        valid_until,
    };
    let options = VerifyOptions {
        effective_intervals: Some(vec![
            window(1, 0, second_epoch_start),
            window(2, second_epoch_start, u64::MAX),
        ]),
        ..Default::default()
    };
    let record = from_hex(v["records"][0].as_str().unwrap());
    verify_log_from_genesis(&[record], &policy.deployment, &history, &options).map(|_| ())
}

#[test]
fn earliest_nonzero_cutoff_applies_across_all_trusted_epochs() {
    replay_first_record(1001, &[1002, 1001, 0]).unwrap();
    for cutoffs in [[1000, 1002, 0], [1002, 1000, 0], [0, 1002, 1000]] {
        assert!(matches!(
            replay_first_record(1001, &cutoffs),
            Err(CryptoError::KeyRevoked { at: 1000 })
        ));
    }
}

#[test]
fn activation_boundary_belongs_to_the_next_epoch() {
    replay_first_record(1001, &[0]).unwrap();
    assert!(
        matches!(replay_first_record(1000, &[0]), Err(CryptoError::LogVerificationFailed(msg)) if msg.contains("active epoch is 2"))
    );
}

#[test]
fn threshold_v1_quorum_enforces_k_of_n_anti_transplant_and_rfc10073_separation() {
    use capgate_crypto::{
        assemble_threshold_public_key, assemble_threshold_signature, sign_threshold_member_share,
        validate_key_for_profile,
    };
    use capgate_protocol::{ProfileId, ThresholdSignaturePayload};

    let m1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let m2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let m3 = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();

    // 2-of-3 mixed PQ quorum (Suite 1 + Suite 2) is valid under ProfileId::Default!
    let q23 =
        assemble_threshold_public_key(2, vec![m3.public_key(), m1.public_key(), m2.public_key()])
            .unwrap();
    validate_key_for_profile(&q23, ProfileId::Default).unwrap();
    assert!(validate_key_for_profile(&q23, ProfileId::Cnsa2).is_err());
    assert!(validate_key_for_profile(&q23, ProfileId::Ed25519Compat).is_err());

    let msg = b"break-glass-hop-payload";
    let s1 = sign_threshold_member_share(&q23, &m1, DomainId::DelegationHop, msg).unwrap();
    let s2 = sign_threshold_member_share(&q23, &m2, DomainId::DelegationHop, msg).unwrap();
    let s3 = sign_threshold_member_share(&q23, &m3, DomainId::DelegationHop, msg).unwrap();

    // Every 2-member combination verifies.
    for pair in [
        &[s1.clone(), s2.clone()],
        &[s1.clone(), s3.clone()],
        &[s2.clone(), s3.clone()],
    ] {
        let sig = assemble_threshold_signature(&q23, DomainId::DelegationHop, msg, pair).unwrap();
        verify_domain(&q23, DomainId::DelegationHop, msg, &sig).unwrap();
    }

    // 1-of-3 (sub-quorum), duplicate slot, and 3-of-3 (non-canonical over-signing) all fail closed!
    assert!(
        assemble_threshold_signature(
            &q23,
            DomainId::DelegationHop,
            msg,
            std::slice::from_ref(&s1)
        )
        .is_err()
    );
    assert!(
        assemble_threshold_signature(
            &q23,
            DomainId::DelegationHop,
            msg,
            &[s1.clone(), s1.clone()]
        )
        .is_err()
    );
    assert!(
        assemble_threshold_signature(
            &q23,
            DomainId::DelegationHop,
            msg,
            &[s1.clone(), s2.clone(), s3.clone()]
        )
        .is_err()
    );
    // Forged raw 1-bit bitmap directly fed into `verify_domain` also fails closed.
    let sub_quorum_raw =
        ThresholdSignaturePayload::new(1u8 << s1.0, vec![(m1.suite(), s1.1.clone())])
            .unwrap()
            .to_bytes()
            .unwrap();
    assert!(verify_domain(&q23, DomainId::DelegationHop, msg, &sub_quorum_raw).is_err());

    // Anti-transplant: member 1's share signed for `q23` CANNOT verify under a different `2-of-2`
    // quorum `q22` containing `m1` and `m2`, nor as a standalone `m1` signature!
    let q22 = assemble_threshold_public_key(2, vec![m1.public_key(), m2.public_key()]).unwrap();
    let s2_for_q22 = sign_threshold_member_share(&q22, &m2, DomainId::DelegationHop, msg).unwrap();
    let s1_slot_in_q22 = sign_threshold_member_share(&q22, &m1, DomainId::DelegationHop, msg)
        .unwrap()
        .0;
    assert!(
        assemble_threshold_signature(
            &q22,
            DomainId::DelegationHop,
            msg,
            &[(s1_slot_in_q22, s1.1.clone()), s2_for_q22]
        )
        .is_err()
    );
    assert!(verify_domain(&m1.public_key(), DomainId::DelegationHop, msg, &s1.1).is_err());
    // Domain separation: `s1.1` is signed strictly under `DomainId::ThresholdShare = 17` over the
    // length-delimited `qpayload`, so even feeding `qpayload` itself to standalone `verify_domain`
    // under the outer `DomainId::DelegationHop` MUST fail closed!
    let qpayload = capgate_crypto::quorum_member_payload(
        DomainId::DelegationHop,
        &capgate_crypto::key_id(&q23),
        s1.0,
        msg,
    );
    assert!(verify_domain(&m1.public_key(), DomainId::DelegationHop, &qpayload, &s1.1).is_err());
    verify_domain(&m1.public_key(), DomainId::ThresholdShare, &qpayload, &s1.1).unwrap();
    assert!(sign_threshold_member_share(&q23, &m1, DomainId::ThresholdShare, msg).is_err());

    // RFC 10073 §9.3: smuggling an Ed25519 component from `m1` as a standalone member or
    // smuggling an Ed25519Compat member into `ProfileId::Default` must fail closed!
    let ed_only = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let q_mixed_ed =
        assemble_threshold_public_key(2, vec![m1.public_key(), ed_only.public_key()]).unwrap();
    assert!(validate_key_for_profile(&q_mixed_ed, ProfileId::Default).is_err());

    let reused_ed_pk = capgate_protocol::EncodedKey::new(
        SuiteId::Ed25519Compat,
        m1.public_key().raw[1952..].to_vec(),
    )
    .unwrap();
    assert!(assemble_threshold_public_key(2, vec![m1.public_key(), reused_ed_pk]).is_err());

    // Role-specific SuitePolicy: ThresholdV1 MUST be rejected on `TrustRole::ReceiptSigner`
    // and on non-delegating leaf hops (`can_delegate = false`)!
    let valid_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let mut bad_entries = vec![
        capgate_protocol::TrustEntry {
            role: TrustRole::Root,
            key: valid_root.public_key(),
            valid_from: 100,
            valid_until: 5000,
            revoked_at: 0,
        },
        capgate_protocol::TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: q23.clone(),
            valid_from: 100,
            valid_until: 5000,
            revoked_at: 0,
        },
    ];
    bad_entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
    let bad_trust = TrustBundle {
        epoch: 1,
        entries: bad_entries,
    };
    let dep = capgate_protocol::Deployment {
        audience: capgate_protocol::CanonicalName::parse("role.guard").unwrap(),
        workspace: capgate_protocol::ObjectId::from_bytes([0x71; 16]).unwrap(),
    };
    let bad_pol = PolicyRecord {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: capgate_protocol::EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        schema: capgate_protocol::SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &bad_trust),
        observation: None,
    };
    assert_eq!(
        ValidatedEpoch::validate(bad_pol, bad_trust).unwrap_err(),
        CryptoError::KeyRoleMismatch
    );

    let valid_gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let mut ok_entries = vec![
        capgate_protocol::TrustEntry {
            role: TrustRole::Root,
            key: valid_root.public_key(),
            valid_from: 100,
            valid_until: 5000,
            revoked_at: 0,
        },
        capgate_protocol::TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: valid_gw.public_key(),
            valid_from: 100,
            valid_until: 5000,
            revoked_at: 0,
        },
    ];
    ok_entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
    let ok_trust = TrustBundle {
        epoch: 1,
        entries: ok_entries,
    };
    let ok_pol = PolicyRecord {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: capgate_protocol::EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        schema: capgate_protocol::SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &ok_trust),
        observation: None,
    };
    let ok_epoch = ValidatedEpoch::validate(ok_pol, ok_trust).unwrap();

    let non_delegating_hop = capgate_protocol::HopBody {
        chain_id: capgate_protocol::ObjectId::from_bytes([0x82; 16]).unwrap(),
        index: 0,
        revocation_id: capgate_protocol::ObjectId::from_bytes([0x83; 16]).unwrap(),
        parent_kid: valid_root.kid(),
        parent_suite: valid_root.suite(),
        child: q23,
        deployment: dep,
        scope: capgate_protocol::ResourceScope::parse_fs(
            capgate_protocol::MatchMode::Exact,
            "src/a",
        )
        .unwrap(),
        mask: 1,
        can_delegate: false,
        not_before: 200,
        exp: 600,
        previous: [0u8; 64],
    };
    let hop_bytes = non_delegating_hop.to_bytes();
    let hop_sig = valid_root
        .sign_domain(DomainId::RootGrant, &hop_bytes)
        .unwrap();
    let mut hw = capgate_protocol::Writer::new();
    hw.write_blob(&hop_bytes);
    hw.write_bytes(&hop_sig);
    let bad_chain = capgate_protocol::DelegationChain::decode_exact(
        &capgate_protocol::DelegationChain::encode_from_signed(&[hw.into_bytes()]).unwrap(),
    )
    .unwrap();
    assert!(capgate_crypto::verify_chain(&bad_chain, &ok_epoch, 300).is_err());
}
