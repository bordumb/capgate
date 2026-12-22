use capgate_protocol::{
    ActionRequestFields, ActionSubmission, AuthRecordBody, CallOperation, CanonicalDigest64,
    CheckpointRecordBody, DecisionFrameV1, DomainId, ENVELOPE_HEADER_BYTES, EnvelopeKind,
    EvaluateActionRequestV1, HashAlgId, MatchMode, ParsedRecord, PolicyRecord, ProtocolError,
    ReasonCode, ResourceScope, RevokeRequestV1, RevokeSubmission, SuiteId, ToolCallRecord,
    TrustBundle, build_transcript, decode_envelope, evaluate_envelope, validate_fs_path,
    verify_decision_response,
};
use serde_json::Value;

use capgate_protocol::{parse_lower_hex, to_hex};

fn from_hex(s: &str) -> Vec<u8> {
    parse_lower_hex(s).unwrap()
}

fn load_vectors() -> Value {
    let raw = std::fs::read_to_string("../../docs/vectors/v1.json").unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn all_v1_fixture_codecs_round_trip_byte_for_byte() {
    let v = load_vectors();

    let trust_bytes = from_hex(v["trust"].as_str().unwrap());
    let trust = TrustBundle::decode_exact(&trust_bytes).unwrap();
    assert_eq!(trust.to_bytes(), trust_bytes);
    assert_eq!(trust.entries.len(), 2);

    let policy_bytes = from_hex(v["policy"].as_str().unwrap());
    let policy = PolicyRecord::decode_exact(&policy_bytes).unwrap();
    assert_eq!(policy.to_bytes(), policy_bytes);

    let call_bytes = from_hex(v["call"].as_str().unwrap());
    let call = ToolCallRecord::decode_exact(&call_bytes).unwrap();
    assert_eq!(call.to_bytes().unwrap(), call_bytes);
    assert_eq!(call.operation, CallOperation::ReadFile);
    assert_eq!(call.resource.path_str(), "src/auth/login.rs");

    let submission_bytes = from_hex(v["submission"].as_str().unwrap());
    let submission = ActionSubmission::decode_exact(&submission_bytes).unwrap();
    assert_eq!(submission.encode(), submission_bytes);
    assert_eq!(submission.chain().hops().len(), 2);

    let expected_transcript = from_hex(v["actionTranscript"].as_str().unwrap());
    let got_transcript = build_transcript(
        SuiteId::Ed25519Compat,
        DomainId::ActionPoP,
        submission.action_bytes(),
    );
    assert_eq!(got_transcript, expected_transcript);

    let revoke_sub_bytes = from_hex(v["revocation"].as_str().unwrap());
    let revoke_sub = RevokeSubmission::decode_exact(&revoke_sub_bytes).unwrap();
    assert_eq!(revoke_sub.encode(), revoke_sub_bytes);
    assert_eq!(revoke_sub.order().index, 1);

    let req_env = from_hex(v["request"].as_str().unwrap());
    let (kind, payload) = decode_envelope(&req_env).unwrap();
    assert_eq!(kind, EnvelopeKind::EvaluateActionV1);
    let req = EvaluateActionRequestV1::decode_exact(payload).unwrap();
    assert_eq!(req.encode_envelope(), req_env);

    let rev_env = from_hex(v["revoke"].as_str().unwrap());
    let (rkind, rpayload) = decode_envelope(&rev_env).unwrap();
    assert_eq!(rkind, EnvelopeKind::RevokeV1);
    let rev = RevokeRequestV1::decode_exact(rpayload).unwrap();
    assert_eq!(rev.encode_envelope(), rev_env);

    let allow_env = from_hex(v["allow"].as_str().unwrap());
    let (_, apayload) = decode_envelope(&allow_env).unwrap();
    let allow = DecisionFrameV1::decode_exact(apayload).unwrap();
    assert_eq!(allow.encode_envelope(), allow_env);

    let ack_env = from_hex(v["ack"].as_str().unwrap());
    let (_, kpayload) = decode_envelope(&ack_env).unwrap();
    let ack = DecisionFrameV1::decode_exact(kpayload).unwrap();
    assert_eq!(ack.encode_envelope(), ack_env);
}

#[test]
fn evaluator_matches_every_v1_fixture_case_and_precedence() {
    let v = load_vectors();
    let req_env = from_hex(v["request"].as_str().unwrap());
    let allow_env = from_hex(v["allow"].as_str().unwrap());
    let rev_env = from_hex(v["revoke"].as_str().unwrap());
    let ack_env = from_hex(v["ack"].as_str().unwrap());

    assert_eq!(evaluate_envelope(&req_env).unwrap(), allow_env);
    verify_decision_response(&req_env, &allow_env).unwrap();
    assert_eq!(evaluate_envelope(&rev_env).unwrap(), ack_env);
    verify_decision_response(&rev_env, &ack_env).unwrap();

    for case in v["failures"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let offset = case["offset"].as_u64().unwrap() as usize;
        let value = case["value"].as_u64().unwrap() as u8;
        let expected = from_hex(case["reply"].as_str().unwrap());
        let mut mutated = req_env.clone();
        mutated[ENVELOPE_HEADER_BYTES + offset] = value;
        let got = evaluate_envelope(&mutated).unwrap();
        assert_eq!(to_hex(&got), to_hex(&expected), "failure case: {name}");
    }

    for case in v["combined"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let expected = from_hex(case["reply"].as_str().unwrap());
        let mut mutated = req_env.clone();
        for edit in case["edits"].as_array().unwrap() {
            let off = edit[0].as_u64().unwrap() as usize;
            let val = edit[1].as_u64().unwrap() as u8;
            mutated[ENVELOPE_HEADER_BYTES + off] = val;
        }
        let got = evaluate_envelope(&mutated).unwrap();
        assert_eq!(to_hex(&got), to_hex(&expected), "combined case: {name}");
    }

    // Framing failures must error rather than return a fabricated decision.
    assert!(matches!(
        evaluate_envelope(&req_env[..5]),
        Err(ProtocolError::Truncated)
    ));
    let mut trailing = req_env.clone();
    trailing.push(0);
    assert!(matches!(
        evaluate_envelope(&trailing),
        Err(ProtocolError::TrailingBytes)
    ));
    assert!(matches!(
        evaluate_envelope(&allow_env),
        Err(ProtocolError::InvalidEnvelope(_))
    ));
}

#[test]
fn framing_transcripts_match_vectors() {
    let v = load_vectors();
    for case in v["framing"].as_array().unwrap() {
        let suite = SuiteId::from_u8(case["suite"].as_u64().unwrap() as u8).unwrap();
        let ctx = from_hex(case["context"].as_str().unwrap());
        assert_eq!(DomainId::Output.context_bytes().as_slice(), ctx.as_slice());
        let expected = from_hex(case["transcript"].as_str().unwrap());
        assert_eq!(
            build_transcript(suite, DomainId::Output, b"hello"),
            expected
        );
    }
}

#[test]
fn scope_grammar_and_containment_laws() {
    for good in [
        "src",
        "src/auth",
        "src/auth/login.rs",
        "a_1-2.txt",
        ".env",
        "...",
    ] {
        validate_fs_path(good.as_bytes()).unwrap();
    }
    for bad in [
        "",
        "/",
        "/src",
        "src/",
        "src//a",
        "./src",
        "../src",
        "src/./a",
        "src/../a",
        "src\\a",
        "src/\0a",
        "src/\x1fa",
        "src/\x7fa",
    ] {
        assert!(
            validate_fs_path(bad.as_bytes()).is_err(),
            "should reject {bad:?}"
        );
    }

    let parent = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let exact_same = ResourceScope::parse_fs(MatchMode::Exact, "src/auth").unwrap();
    let child = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap();
    let sibling = ResourceScope::parse_fs(MatchMode::Exact, "src/auth2/login.rs").unwrap();
    let env_file = ResourceScope::parse_fs(MatchMode::Exact, ".env").unwrap();
    let cli = ResourceScope::parse_fs_cli(MatchMode::PrefixSubtree, "./src/auth").unwrap();

    assert_eq!(cli, parent);
    assert!(parent.contains(&exact_same));
    assert!(parent.contains(&child));
    assert!(!parent.contains(&sibling));
    assert!(!parent.contains(&env_file));
    assert!(!exact_same.contains(&child));
    assert!(exact_same.contains(&exact_same));
    assert!(!exact_same.contains(&parent));

    // Malformed decision must zero every byte after offset 7.
    let m = DecisionFrameV1::malformed().encode_payload();
    assert_eq!(m[6], 0);
    assert_eq!(m[7], ReasonCode::Malformed as u8);
    assert!(m[8..].iter().all(|&b| b == 0));
}

#[test]
fn wide_utf8_and_punctuation_scope_grammar() {
    for good in [
        "Preview Content/icon.png",
        "Sources/Launch Screen.txt",
        "src/routes/[id].tsx",
        "node_modules/@types/node/index.d.ts",
        "src/c++/bridge.txt",
        "docs/café-日本語.md",
        "emoji/🚀.txt",
    ] {
        validate_fs_path(good.as_bytes()).unwrap_or_else(|e| panic!("should accept {good:?}: {e}"));
    }
    let bad_utf8: &[&[u8]] = &[
        b"src/\x80",
        b"src/\xc0\xaf",
        b"src/\xc1\xbf",
        b"src/\xe0\x80\xaf",
        b"src/\xed\xa0\x80",
        b"src/\xed\xbf\xbf",
        b"src/\xf0\x80\x80\x80",
        b"src/\xf4\x90\x80\x80",
        b"src/\xf5\x80\x80\x80",
        b"src/\xc3",
        b"src/\xc3/a",
        b"src/\xe2\x82",
        b"src/\xe2\x82/a",
        b"src/\xf0\x9f\x9a",
        b"src/\xf0\x9f\x9a/a",
    ];
    for &bad in bad_utf8 {
        assert!(validate_fs_path(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn request_constructors_reject_zero_caps_and_invalid_counts() {
    let v = load_vectors();

    let req_env = from_hex(v["request"].as_str().unwrap());
    let (_, rp) = decode_envelope(&req_env).unwrap();
    let base = EvaluateActionRequestV1::decode_exact(rp).unwrap();
    assert!(
        EvaluateActionRequestV1::new(ActionRequestFields {
            hop_count: base.hop_count(),
            hash_alg: base.hash_alg(),
            now_unix_s: base.now_unix_s(),
            state_seq: base.state_seq(),
            state_revoked: base.state_revoked(),
            action_seq: base.action_seq(),
            requested_caps: 0,
            req_resource: *base.req_resource(),
            hop_caps: *base.hop_caps(),
            hop_not_before: *base.hop_not_before(),
            hop_exp_s: *base.hop_exp_s(),
            hop_scopes: *base.hop_scopes(),
            action_digest: base.action_digest(),
            chain_digest: base.chain_digest(),
        })
        .is_err()
    );
    assert!(
        EvaluateActionRequestV1::new(ActionRequestFields {
            hop_count: 9,
            hash_alg: base.hash_alg(),
            now_unix_s: base.now_unix_s(),
            state_seq: base.state_seq(),
            state_revoked: base.state_revoked(),
            action_seq: base.action_seq(),
            requested_caps: base.requested_caps(),
            req_resource: *base.req_resource(),
            hop_caps: *base.hop_caps(),
            hop_not_before: *base.hop_not_before(),
            hop_exp_s: *base.hop_exp_s(),
            hop_scopes: *base.hop_scopes(),
            action_digest: base.action_digest(),
            chain_digest: base.chain_digest(),
        })
        .is_err()
    );
    assert!(
        RevokeRequestV1::new(
            HashAlgId::Sha512,
            false,
            0,
            0,
            CanonicalDigest64::zero(HashAlgId::Sha512),
            CanonicalDigest64::zero(HashAlgId::Sha512),
        )
        .is_err()
    );
}

#[test]
fn checkpoint_rejects_overflowing_record_count() {
    let v = load_vectors();
    let records = v["records"].as_array().unwrap();
    let cp_raw = from_hex(records[5].as_str().unwrap());
    let (_, mut cp_body, _) = ParsedRecord::peek_header(&cp_raw).unwrap();
    let count_off = cp_body.len() - 64 - 8;
    cp_body[count_off..count_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(CheckpointRecordBody::decode_exact(&cp_body).is_err());
}

#[test]
fn replaying_a_decision_does_not_bind_the_signed_path() {
    let v = load_vectors();
    let sub_raw = from_hex(v["substitutedAuth"].as_str().unwrap());
    let (_, sub_body, _) = ParsedRecord::peek_header(&sub_raw).unwrap();
    let auth = AuthRecordBody::decode_exact(&sub_body).unwrap();
    verify_decision_response(&auth.eval_request, &auth.decision).unwrap();
    let ev = ActionSubmission::decode_exact(&auth.evidence).unwrap();
    let (_, sub_req_payload) = decode_envelope(&auth.eval_request).unwrap();
    let frame_req = EvaluateActionRequestV1::decode_exact(sub_req_payload).unwrap();
    assert_eq!(
        ev.action().call().resource().path_str(),
        "src/auth/login.rs"
    );
    assert_eq!(frame_req.req_resource().path_str(), "src/auth/login.rS");
    assert_ne!(ev.action().call().resource(), frame_req.req_resource());
}

#[test]
fn authorization_requires_evidence() {
    let v = load_vectors();
    let raw = from_hex(v["substitutedAuth"].as_str().unwrap());
    let (_, body, _) = ParsedRecord::peek_header(&raw).unwrap();
    let mut bad_auth = AuthRecordBody::decode_exact(&body).unwrap();
    bad_auth.evidence.clear();
    assert!(AuthRecordBody::decode_exact(&bad_auth.to_bytes()).is_err());
}

#[test]
fn first_hop_requires_index_zero() {
    let v = load_vectors();
    let mut bad_chain = from_hex(v["chain"].as_str().unwrap());
    // version(2) + count(1) + body_len(4) + hop.version(2) + chain_id(16) + index(1)
    bad_chain[2 + 1 + 4 + 2 + 16] = 1;
    assert!(capgate_protocol::DelegationChain::decode_exact(&bad_chain).is_err());
}

#[test]
fn lowercase_hex_is_canonical_for_all_bytes() {
    let bytes: Vec<u8> = (0..=255).collect();
    assert_eq!(to_hex(&[]), "");
    assert_eq!(from_hex(""), Vec::<u8>::new());
    assert_eq!(to_hex(&[0, 15, 16, 171, 255]), "000f10abff");
    assert_eq!(from_hex(&to_hex(&bytes)), bytes);
    for invalid in ["a", "AA", "1g", "é", " 1", "00\n"] {
        assert!(capgate_protocol::parse_lower_hex(invalid).is_err());
    }
}
