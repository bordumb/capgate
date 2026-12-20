use capgate_protocol::{
    ActionSubmission, CallOperation, DecisionFrameV1, DomainId, ENVELOPE_HEADER_BYTES,
    EnvelopeKind, EvaluateActionRequestV1, MatchMode, PolicyRecord, ProtocolError, ReasonCode,
    ResourceScope, RevokeRequestV1, RevokeSubmission, SuiteId, ToolCallRecord, TrustBundle,
    build_transcript, decode_envelope, evaluate_envelope, validate_fs_path,
    verify_decision_response,
};
use serde_json::Value;

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    assert_eq!(submission.chain.hops.len(), 2);

    let expected_transcript = from_hex(v["actionTranscript"].as_str().unwrap());
    let got_transcript = build_transcript(
        SuiteId::Ed25519Compat,
        DomainId::ActionPoP,
        &submission.action_bytes,
    );
    assert_eq!(got_transcript, expected_transcript);

    let revoke_sub_bytes = from_hex(v["revocation"].as_str().unwrap());
    let revoke_sub = RevokeSubmission::decode_exact(&revoke_sub_bytes).unwrap();
    assert_eq!(revoke_sub.encode(), revoke_sub_bytes);
    assert_eq!(revoke_sub.order.index, 1);

    let req_env = from_hex(v["request"].as_str().unwrap());
    let (kind, payload) = decode_envelope(&req_env).unwrap();
    assert_eq!(kind, EnvelopeKind::EvaluateActionV1);
    let req = EvaluateActionRequestV1::decode_exact(payload).unwrap();
    assert_eq!(req.encode_envelope().unwrap(), req_env);

    let rev_env = from_hex(v["revoke"].as_str().unwrap());
    let (rkind, rpayload) = decode_envelope(&rev_env).unwrap();
    assert_eq!(rkind, EnvelopeKind::RevokeV1);
    let rev = RevokeRequestV1::decode_exact(rpayload).unwrap();
    assert_eq!(rev.encode_envelope().unwrap(), rev_env);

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
    for good in ["src", "src/auth", "src/auth/login.rs", "a_1-2.txt", ".env"] {
        validate_fs_path(good.as_bytes()).unwrap();
    }
    for bad in [
        "", "/", "/src", "src/", "src//a", "./src", "../src", "src/./a", "src/../a", "src\\a",
        "src/a b", "src/\0a", "café",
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
