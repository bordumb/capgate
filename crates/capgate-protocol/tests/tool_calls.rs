use capgate_protocol::{
    CallOperation::*, MAX_CALL_BYTES, MAX_READ_SLICE_BYTES, MatchMode::*, ReadSlice, ResourceScope,
    SCHEMA_VERSION, SCHEMA_VERSION_V2, ToolCallRecord, TypedToolCall, decode_read_slice_output,
    encode_read_slice_output,
};

#[test]
fn typed_calls_round_trip_without_changing_wire_bytes() {
    let path = ResourceScope::parse_fs(Exact, "file").unwrap();
    for (op, content) in [
        (ReadFile, None),
        (ListDirectory, None),
        (WriteFile, Some("")),
        (WriteFile, Some("é\n")),
    ] {
        let call = TypedToolCall::new(op, path, content.map(str::to_owned)).unwrap();
        let wire = ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: op,
            resource: path,
            content: content.unwrap_or("").as_bytes().to_vec(),
        };
        let mut bytes = call.to_bytes();
        assert_eq!(wire.to_bytes().unwrap(), bytes);
        assert_eq!(TypedToolCall::decode_exact(&bytes).unwrap(), call);
        assert_eq!(TypedToolCall::try_from(wire).unwrap(), call);
        bytes.push(0);
        assert!(TypedToolCall::decode_exact(&bytes).is_err());
    }
}

#[test]
fn typed_call_rejects_invalid_fields_and_over_budget_payloads() {
    let path = ResourceScope::parse_fs(Exact, "file").unwrap();
    let prefix = ResourceScope::parse_fs(PrefixSubtree, "file").unwrap();
    for (op, scope, content) in [
        (ReadFile, path, Some("")),
        (ListDirectory, path, Some("x")),
        (WriteFile, path, None),
        (ReadFile, prefix, None),
    ] {
        assert!(TypedToolCall::new(op, scope, content.map(str::to_owned)).is_err());
    }
    let blank = TypedToolCall::new(WriteFile, path, Some(String::new())).unwrap();
    let capacity = MAX_CALL_BYTES - blank.to_bytes().len();
    let max = TypedToolCall::new(WriteFile, path, Some("a".repeat(capacity))).unwrap();
    assert_eq!(max.to_bytes().len(), MAX_CALL_BYTES);
    assert_eq!(TypedToolCall::decode_exact(&max.to_bytes()).unwrap(), max);
    assert!(TypedToolCall::new(WriteFile, path, Some("a".repeat(capacity + 1))).is_err());
    for (op, schema, scope, bytes) in [
        (WriteFile, SCHEMA_VERSION, path, vec![255]),
        (ReadFile, 0, path, vec![]),
        (ReadFile, SCHEMA_VERSION, prefix, vec![]),
        (ListDirectory, SCHEMA_VERSION, path, vec![1]),
    ] {
        let raw = ToolCallRecord {
            schema,
            operation: op,
            resource: scope,
            content: bytes,
        };
        assert!(TypedToolCall::decode_exact(&raw.to_bytes().unwrap()).is_err());
        assert!(TypedToolCall::try_from(raw).is_err());
    }
}

#[test]
fn schema_v2_read_slice_round_trips_and_enforces_bounds() {
    let path = ResourceScope::parse_fs(Exact, "src/large.bin").unwrap();
    let slice = ReadSlice::new(4096, 131_072).unwrap();
    assert_eq!(slice.offset(), 4096);
    assert_eq!(slice.max_bytes(), 131_072);
    assert_eq!(slice.expected_len(1024), 0);
    assert_eq!(slice.expected_len(5000), 904);
    assert_eq!(slice.expected_len(1_000_000), 131_072);

    let call = TypedToolCall::new_read_slice(path, slice).unwrap();
    assert_eq!(call.schema(), SCHEMA_VERSION_V2);
    assert_eq!(call.operation(), ReadFile);
    assert_eq!(call.read_slice(), Some(slice));
    assert!(call.clone().with_schema(SCHEMA_VERSION).is_err());

    let bytes = call.to_bytes();
    assert_eq!(TypedToolCall::decode_exact(&bytes).unwrap(), call);
    let raw = ToolCallRecord::from(call.clone());
    assert_eq!(raw.schema, SCHEMA_VERSION_V2);
    assert_eq!(raw.content.len(), ReadSlice::WIRE_BYTES);
    assert_eq!(TypedToolCall::try_from(raw).unwrap(), call);

    // Schema 1 rejects range payloads on ReadFile; schema 2 rejects malformed lengths and bounds.
    let v1_slice = ToolCallRecord {
        schema: SCHEMA_VERSION,
        operation: ReadFile,
        resource: path,
        content: slice.to_bytes().to_vec(),
    };
    assert!(TypedToolCall::decode_exact(&v1_slice.to_bytes().unwrap()).is_err());
    assert!(TypedToolCall::try_from(v1_slice).is_err());

    assert!(ReadSlice::new(0, MAX_READ_SLICE_BYTES).is_ok());
    assert!(ReadSlice::new(0, MAX_READ_SLICE_BYTES + 1).is_err());
    assert!(ReadSlice::new(u64::MAX, 1).is_err());
    for bad_len in [1usize, 11, 13] {
        let bad = ToolCallRecord {
            schema: SCHEMA_VERSION_V2,
            operation: ReadFile,
            resource: path,
            content: vec![0; bad_len],
        };
        assert!(TypedToolCall::decode_exact(&bad.to_bytes().unwrap()).is_err());
    }

    let encoded = encode_read_slice_output(5000, &[7u8; 904]);
    let (total, data) = decode_read_slice_output(&encoded, slice, 16 << 20).unwrap();
    assert_eq!(total, 5000);
    assert_eq!(data, &[7u8; 904]);
    // Mismatched slice byte count or oversized total_size must fail closed.
    let wrong_len = encode_read_slice_output(5000, &[7u8; 903]);
    assert!(decode_read_slice_output(&wrong_len, slice, 16 << 20).is_err());
    let oversize = encode_read_slice_output((16 << 20) + 1, &[7u8; 131_072]);
    assert!(decode_read_slice_output(&oversize, slice, 16 << 20).is_err());
}

#[test]
fn schema_v2_carve_out_lattice_quota_precedence_and_inactive_slots_fail_closed() {
    use capgate_protocol::{
        ACTION_V2_BYTES, ActionRequestV2Fields, AdapterCallV2, CanonicalDigest64, DecisionFrameV1,
        DecisionKind, EvaluateActionRequestV2, HashAlgId, HopV2Ext, MAX_HOP_EXCLUDES, MAX_HOPS,
        MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, QuotaLimit, ReasonCode, ScopeKind,
        carve_out_rule_contains, carve_out_rule_matches, decode_envelope, evaluate_action_v2,
        evaluate_envelope, validate_canonical_excludes,
    };

    let fs_root = ResourceScope::parse_fs(PrefixSubtree, "packages/parser").unwrap();
    let ex_env = ResourceScope::parse_fs(Exact, "packages/parser/.env").unwrap();
    let ex_sec = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/secrets").unwrap();

    // Canonical exclude ordering: Exact (1) < PrefixSubtree (2).
    assert!(validate_canonical_excludes(&fs_root, &[ex_env, ex_sec]).is_ok());
    assert!(validate_canonical_excludes(&fs_root, &[ex_sec, ex_env]).is_err());
    // Self-contradictory empty rule (`include == exclude`) and nested redundant excludes fail closed.
    assert!(validate_canonical_excludes(&fs_root, &[fs_root]).is_err());
    let ex_sec_sub = ResourceScope::parse_fs(Exact, "packages/parser/secrets/prod.key").unwrap();
    assert!(validate_canonical_excludes(&fs_root, &[ex_sec, ex_sec_sub]).is_err());

    // Exact match checks `include \ excludes`.
    let ok_target = ResourceScope::parse_fs(Exact, "packages/parser/src/lexer.rs").unwrap();
    assert!(carve_out_rule_matches(
        &fs_root,
        &[ex_env, ex_sec],
        &ok_target
    ));
    assert!(!carve_out_rule_matches(
        &fs_root,
        &[ex_env, ex_sec],
        &ex_env
    ));
    assert!(!carve_out_rule_matches(
        &fs_root,
        &[ex_env, ex_sec],
        &ex_sec_sub
    ));

    // Tree-interval narrowing law `carve_out_rule_contains`:
    // 1. Disjoint child avoids parent exclusions cleanly with `0` excludes.
    let child_disjoint = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/src").unwrap();
    assert!(carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &child_disjoint,
        &[]
    ));
    // 2. Child inside parent exclusion is rejected.
    assert!(!carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &ex_sec,
        &[]
    ));
    // 3. Overlapping child that drops or narrows a parent exclusion is rejected; preserving or widening it succeeds.
    assert!(!carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &fs_root,
        &[ex_env]
    ));
    assert!(!carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &fs_root,
        &[ex_env, ex_sec_sub]
    ));
    let wider_sec = ResourceScope::parse_fs(PrefixSubtree, "packages/parser").unwrap();
    assert!(!carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &fs_root,
        &[wider_sec]
    )); // empty self-contradictory child rule!
    let ex_secrets_parent = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/sec").unwrap();
    let ex_sec_under_sec =
        ResourceScope::parse_fs(PrefixSubtree, "packages/parser/sec/keys").unwrap();
    assert!(carve_out_rule_contains(
        &fs_root,
        &[ex_sec_under_sec],
        &fs_root,
        &[ex_secrets_parent]
    ));

    // Non-filesystem namespace (`>= 2`) requires `ScopeKind::ResourcePath` (`2`), while `1` requires `FsPath`.
    let res_scope = ResourceScope::parse_resource(PrefixSubtree, "v1/tenants/acme").unwrap();
    assert_eq!(res_scope.kind(), ScopeKind::ResourcePath);
    assert!(HopV2Ext::new(&res_scope, NAMESPACE_FILESYSTEM, vec![], vec![]).is_err());
    assert!(HopV2Ext::new(&fs_root, 2, vec![], vec![]).is_err());
    let res_target = ResourceScope::parse_resource(Exact, "v1/tenants/acme/orders").unwrap();
    let adapter_call = AdapterCallV2::new(
        2,
        5,
        res_target,
        Some([0x11; 64]),
        [0x22; 64],
        vec![1, 2, 3],
    )
    .unwrap();
    let typed_v2 = TypedToolCall::new_adapter_v2(adapter_call).unwrap();
    assert_eq!(
        TypedToolCall::decode_exact(&typed_v2.to_bytes()).unwrap(),
        typed_v2
    );

    // EvaluateActionRequestV2 (`6,224` bytes): test allow, quota exceeded, escalation, and inactive-slot corruption.
    let q0_parent = QuotaLimit::new(0, 1, 5).unwrap();
    let q1_parent = QuotaLimit::new(1, 64, 100).unwrap();
    assert!(QuotaLimit::new(0, 0, 5).is_err());
    assert!(QuotaLimit::new(0, 6, 5).is_err());
    assert!(QuotaLimit::new(2, 1, 5).is_err());

    let mut hop_namespaces = [0u16; MAX_HOPS];
    let mut hop_caps = [0u64; MAX_HOPS];
    let mut hop_not_before = [0u64; MAX_HOPS];
    let mut hop_exp_s = [0u64; MAX_HOPS];
    let mut hop_includes = core::array::from_fn(|_| None);
    let mut hop_exclude_counts = [0u8; MAX_HOPS];
    let mut hop_excludes: [[Option<ResourceScope>; MAX_HOP_EXCLUDES]; MAX_HOPS] =
        core::array::from_fn(|_| core::array::from_fn(|_| None));
    let mut hop_quota_active = [[false; MAX_QUOTA_SLOTS]; MAX_HOPS];
    let mut hop_quota_per_call = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
    let mut hop_quota_total = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
    let mut hop_quota_used = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];

    for i in 0..2 {
        hop_namespaces[i] = NAMESPACE_FILESYSTEM;
        hop_caps[i] = 5;
        hop_not_before[i] = 100;
        hop_exp_s[i] = 200;
        hop_quota_active[i] = [true, true];
        hop_quota_per_call[i] = [q0_parent.max_per_call(), q1_parent.max_per_call()];
        hop_quota_total[i] = [q0_parent.max_total(), q1_parent.max_total()];
    }
    hop_includes[0] = Some(fs_root);
    hop_exclude_counts[0] = 2;
    hop_excludes[0][0] = Some(ex_env);
    hop_excludes[0][1] = Some(ex_sec);
    hop_includes[1] = Some(child_disjoint);
    hop_quota_used[0] = [2, 60];
    hop_quota_used[1] = [1, 20];

    let base_fields = ActionRequestV2Fields {
        hop_count: 2,
        hash_alg: HashAlgId::Sha512,
        req_namespace_id: NAMESPACE_FILESYSTEM,
        state_revoked: false,
        now_unix_s: 150,
        state_seq: 4,
        action_seq: 5,
        requested_caps: 4,
        req_cost: [1, 40],
        req_resource: ok_target,
        hop_namespaces,
        hop_caps,
        hop_not_before,
        hop_exp_s,
        hop_includes,
        hop_exclude_counts,
        hop_excludes,
        hop_quota_active,
        hop_quota_per_call,
        hop_quota_total,
        hop_quota_used,
        action_digest: CanonicalDigest64::from_slot(HashAlgId::Sha512, [0xaa; 64]).unwrap(),
        chain_digest: CanonicalDigest64::from_slot(HashAlgId::Sha512, [0xbb; 64]).unwrap(),
    };
    let req_ok = EvaluateActionRequestV2::new(base_fields.clone()).unwrap();
    assert_eq!(req_ok.encode_payload().len(), ACTION_V2_BYTES);
    let dec_ok = evaluate_action_v2(&req_ok);
    assert_eq!(dec_ok.decision, DecisionKind::Allow);
    assert_eq!(dec_ok.next_seq, 5);

    // Ancestor quota pool overflow (`60 + 41 = 101 > 100`) -> `Deny(QuotaExceeded)`!
    let mut over_total = base_fields.clone();
    over_total.req_cost = [1, 41];
    let dec_quota = evaluate_action_v2(&EvaluateActionRequestV2::new(over_total).unwrap());
    assert_eq!(dec_quota.decision, DecisionKind::Deny);
    assert_eq!(dec_quota.reason, ReasonCode::QuotaExceeded);

    // Precedence check: `ResourceDenied` (7) beats `QuotaExceeded` (10)!
    let mut res_and_quota = base_fields.clone();
    res_and_quota.req_resource = ex_env;
    res_and_quota.req_cost = [1, 999];
    let dec_res = evaluate_action_v2(&EvaluateActionRequestV2::new(res_and_quota).unwrap());
    assert_eq!(dec_res.reason, ReasonCode::ResourceDenied);

    // Child omitting ancestor quota slot -> `Deny(Escalation)`!
    let mut omit_slot = base_fields;
    omit_slot.hop_quota_active[1][1] = false;
    omit_slot.hop_quota_per_call[1][1] = 0;
    omit_slot.hop_quota_total[1][1] = 0;
    omit_slot.hop_quota_used[1][1] = 0;
    let dec_esc = evaluate_action_v2(&EvaluateActionRequestV2::new(omit_slot).unwrap());
    assert_eq!(dec_esc.reason, ReasonCode::Escalation);

    // Corrupting a reserved/inactive byte inside the 6,224-byte CPGE frame fails closed as `Malformed`.
    let mut raw_env = req_ok.encode_envelope();
    raw_env[12 + 12] = 1; // reserved header byte inside CPG2 payload
    let resp_env = evaluate_envelope(&raw_env).unwrap();
    let (_, dp) = decode_envelope(&resp_env).unwrap();
    let mal = DecisionFrameV1::decode_exact(dp).unwrap();
    assert_eq!(mal.decision, DecisionKind::Deny);
    assert_eq!(mal.reason, ReasonCode::Malformed);
}
