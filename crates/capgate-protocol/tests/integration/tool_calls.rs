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
    assert_eq!(call.operation_opt(), Some(ReadFile));
    assert_eq!(call.read_slice(), Some(slice));
    assert!(call.clone().with_schema(SCHEMA_VERSION).is_err());

    let bytes = call.to_bytes();
    assert_eq!(TypedToolCall::decode_exact(&bytes).unwrap(), call);
    let raw = ToolCallRecord::try_from(call.clone()).unwrap();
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
fn segment_carve_outs_and_whole_tree_cover_fs_and_resource_paths_with_fixed_wire_sizes() {
    use capgate_protocol::{ACTION_V2_BYTES, SCOPE_BYTES};
    assert_eq!(SCOPE_BYTES, 132);
    assert_eq!(ACTION_V2_BYTES, 6_224);
    let whole_fs = ResourceScope::parse_fs(WholeTree, "").unwrap();
    let ex_prefix_env = ResourceScope::parse_fs(SegmentPrefix, ".env").unwrap();
    assert_fs_whole_tree_and_canonical_exclude_rules(whole_fs, ex_prefix_env);
    assert_resource_path_segment_carve_outs();
    assert_segment_carve_out_escalation_lattice(whole_fs, ex_prefix_env);
}

fn assert_fs_whole_tree_and_canonical_exclude_rules(
    whole_fs: ResourceScope,
    ex_prefix_env: ResourceScope,
) {
    use capgate_protocol::{ProtocolError, carve_out_rule_matches, validate_canonical_excludes};
    let ex_seg_priv = ResourceScope::parse_fs(SegmentName, "private").unwrap();
    let ex_msgs = ResourceScope::parse_fs(PrefixSubtree, "apps/Messages").unwrap();
    let excludes = [ex_msgs, ex_seg_priv, ex_prefix_env];
    validate_canonical_excludes(&whole_fs, &excludes).unwrap();
    for allowed in [
        "src/env.rs",
        "src/private_helpers.rs",
        "apps/Mail/inbox.txt",
        "README.md",
    ] {
        assert!(carve_out_rule_matches(
            &whole_fs,
            &excludes,
            &ResourceScope::parse_fs(Exact, allowed).unwrap()
        ));
    }
    for denied in [
        ".env",
        ".env.local",
        "src/api/.env.production",
        "src/api/.env.swp",
        "private/key.pem",
        "src/billing/private/keys.pem",
        "apps/Messages/chat.db",
    ] {
        assert!(!carve_out_rule_matches(
            &whole_fs,
            &excludes,
            &ResourceScope::parse_fs(Exact, denied).unwrap()
        ));
    }
    assert_eq!(
        validate_canonical_excludes(&whole_fs, &[ex_prefix_env, ex_seg_priv]),
        Err(ProtocolError::InvalidScope(
            "hop excludes must be strictly sorted by (match_mode, pattern)"
        ))
    );
    let ex_seg_env = ResourceScope::parse_fs(SegmentName, ".env").unwrap();
    assert_eq!(
        validate_canonical_excludes(&whole_fs, &[ex_seg_env, ex_prefix_env]),
        Err(ProtocolError::InvalidScope(
            "redundant nested exclude scopes are forbidden"
        ))
    );
    let exact_inc = ResourceScope::parse_fs(Exact, "src/lib.rs").unwrap();
    assert_eq!(
        validate_canonical_excludes(&exact_inc, &[ex_prefix_env]),
        Err(ProtocolError::InvalidScope(
            "Exact include scope cannot carry excludes"
        ))
    );
}

fn assert_resource_path_segment_carve_outs() {
    use capgate_protocol::{carve_out_rule_matches, validate_canonical_excludes};
    let res_inc = ResourceScope::parse_resource(PrefixSubtree, "tenants/acme").unwrap();
    let res_ex_priv = ResourceScope::parse_resource(SegmentName, "private").unwrap();
    let res_ex_sec = ResourceScope::parse_resource(SegmentPrefix, "secret_").unwrap();
    validate_canonical_excludes(&res_inc, &[res_ex_priv, res_ex_sec]).unwrap();
    assert!(carve_out_rule_matches(
        &res_inc,
        &[res_ex_priv, res_ex_sec],
        &ResourceScope::parse_resource(Exact, "tenants/acme/proj/public_key").unwrap()
    ));
    assert!(!carve_out_rule_matches(
        &res_inc,
        &[res_ex_priv, res_ex_sec],
        &ResourceScope::parse_resource(Exact, "tenants/acme/proj/private/key").unwrap()
    ));
    assert!(!carve_out_rule_matches(
        &res_inc,
        &[res_ex_priv, res_ex_sec],
        &ResourceScope::parse_resource(Exact, "tenants/acme/proj/secret_token").unwrap()
    ));
}

fn build_two_hop_v2_request(
    parent_scope: ResourceScope,
    parent_ex: ResourceScope,
    child_scope: ResourceScope,
    child_ex: Vec<ResourceScope>,
) -> capgate_protocol::EvaluateActionRequestV2 {
    use capgate_protocol::{
        CanonicalDigest64, EvaluateActionRequestV2, HashAlgId, MAX_HOP_EXCLUDES, MAX_HOPS,
        MAX_QUOTA_SLOTS,
    };
    let mut hop_caps = [0u64; MAX_HOPS];
    let (mut hop_nb, mut hop_exp, mut hop_ns) =
        ([0u64; MAX_HOPS], [0u64; MAX_HOPS], [0u16; MAX_HOPS]);
    let (mut hop_scopes, mut hop_ex_counts) = ([None; MAX_HOPS], [0u8; MAX_HOPS]);
    let mut hop_excludes = [[None; MAX_HOP_EXCLUDES]; MAX_HOPS];
    (
        hop_caps[0],
        hop_caps[1],
        hop_nb[0],
        hop_nb[1],
        hop_exp[0],
        hop_exp[1],
    ) = (1, 1, 100, 100, 200, 200);
    (hop_ns[0], hop_ns[1], hop_scopes[0], hop_scopes[1]) =
        (1, 1, Some(parent_scope), Some(child_scope));
    (hop_ex_counts[0], hop_ex_counts[1], hop_excludes[0][0]) =
        (1, child_ex.len() as u8, Some(parent_ex));
    for (i, ex) in child_ex.into_iter().enumerate() {
        hop_excludes[1][i] = Some(ex);
    }
    let d = CanonicalDigest64::from_slot(HashAlgId::Sha512, [0x11; 64]).unwrap();
    EvaluateActionRequestV2::new(capgate_protocol::ActionRequestV2Fields {
        hop_count: 2,
        hash_alg: HashAlgId::Sha512,
        now_unix_s: 150,
        state_seq: 0,
        state_revoked: false,
        action_seq: 1,
        req_namespace_id: 1,
        requested_caps: 1,
        req_resource: ResourceScope::parse_fs(Exact, "src/main.rs").unwrap(),
        req_cost: [0; MAX_QUOTA_SLOTS],
        hop_namespaces: hop_ns,
        hop_caps,
        hop_not_before: hop_nb,
        hop_exp_s: hop_exp,
        hop_includes: hop_scopes,
        hop_exclude_counts: hop_ex_counts,
        hop_excludes,
        hop_quota_active: [[false; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_per_call: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_total: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        action_digest: d,
        chain_digest: d,
    })
    .unwrap()
}

fn assert_segment_carve_out_escalation_lattice(
    whole_fs: ResourceScope,
    ex_prefix_env: ResourceScope,
) {
    use capgate_protocol::{ACTION_V2_BYTES, DecisionKind, ReasonCode, evaluate_action_v2};
    let src_sub = ResourceScope::parse_fs(PrefixSubtree, "src").unwrap();
    let dropped = build_two_hop_v2_request(whole_fs, ex_prefix_env, src_sub, vec![]);
    assert_eq!(dropped.encode_payload().len(), ACTION_V2_BYTES);
    let dropped_dec = evaluate_action_v2(&dropped);
    assert_eq!(dropped_dec.decision, DecisionKind::Deny);
    assert_eq!(dropped_dec.reason, ReasonCode::Escalation);

    let preserved = build_two_hop_v2_request(whole_fs, ex_prefix_env, src_sub, vec![ex_prefix_env]);
    assert_eq!(evaluate_action_v2(&preserved).decision, DecisionKind::Allow);
}

#[test]
fn schema_v2_carve_out_lattice_and_adapter_call_invertibility() {
    use capgate_protocol::{
        AdapterCallV2, HopV2Ext, NAMESPACE_FILESYSTEM, ScopeKind, carve_out_rule_contains,
        carve_out_rule_matches, validate_canonical_excludes,
    };

    let fs_root = ResourceScope::parse_fs(PrefixSubtree, "packages/parser").unwrap();
    let ex_env = ResourceScope::parse_fs(Exact, "packages/parser/.env").unwrap();
    let ex_sec = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/secrets").unwrap();
    assert!(validate_canonical_excludes(&fs_root, &[ex_env, ex_sec]).is_ok());
    assert!(validate_canonical_excludes(&fs_root, &[ex_sec, ex_env]).is_err());
    assert!(validate_canonical_excludes(&fs_root, &[fs_root]).is_err());
    let ex_sec_sub = ResourceScope::parse_fs(Exact, "packages/parser/secrets/prod.key").unwrap();
    assert!(validate_canonical_excludes(&fs_root, &[ex_sec, ex_sec_sub]).is_err());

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

    let child_disjoint = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/src").unwrap();
    assert!(carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &child_disjoint,
        &[]
    ));
    assert!(!carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &ex_sec,
        &[]
    ));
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
    assert!(!carve_out_rule_contains(
        &fs_root,
        &[ex_env, ex_sec],
        &fs_root,
        &[fs_root]
    ));
    let ex_parent = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/sec").unwrap();
    let ex_child = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/sec/keys").unwrap();
    assert!(carve_out_rule_contains(
        &fs_root,
        &[ex_child],
        &fs_root,
        &[ex_parent]
    ));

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
    assert_eq!(typed_v2.operation_opt(), None);
    assert_eq!(typed_v2.requested_caps(), 1u64 << 5);
    assert_eq!(typed_v2.operation_label(), "ns2:op5");
    let v2_bytes = typed_v2.to_bytes();
    assert_eq!(TypedToolCall::decode_exact(&v2_bytes).unwrap(), typed_v2);
    // Legacy ToolCallRecord rejects AdapterCallV2 fail-closed (no lossy conversion).
    assert!(ToolCallRecord::try_from(typed_v2).is_err());
    assert!(ToolCallRecord::decode_exact(&v2_bytes).is_err());
}

#[test]
fn schema_v2_quota_precedence_reconcile_record_and_inactive_slots() {
    use capgate_protocol::{
        ACTION_V2_BYTES, ActionRequestV2Fields, CanonicalDigest64, CanonicalName, DecisionFrameV1,
        DecisionKind, Deployment, EvaluateActionRequestV2, ExecOutcome, HashAlgId,
        MAX_HOP_EXCLUDES, MAX_HOPS, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, ObjectId, QuotaLimit,
        ReasonCode, ReconcileRecordBody, RecordCommon, decode_envelope, evaluate_action_v2,
        evaluate_envelope,
    };

    let fs_root = ResourceScope::parse_fs(PrefixSubtree, "packages/parser").unwrap();
    let ex_env = ResourceScope::parse_fs(Exact, "packages/parser/.env").unwrap();
    let ex_sec = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/secrets").unwrap();
    let child_disjoint = ResourceScope::parse_fs(PrefixSubtree, "packages/parser/src").unwrap();
    let ok_target = ResourceScope::parse_fs(Exact, "packages/parser/src/lexer.rs").unwrap();
    let q0 = QuotaLimit::new(0, 1, 5).unwrap();
    let q1 = QuotaLimit::new(1, 64, 100).unwrap();
    assert!(QuotaLimit::new(0, 0, 5).is_err());
    assert!(QuotaLimit::new(0, 6, 5).is_err());
    assert!(QuotaLimit::new(2, 1, 5).is_err());

    let mut fields = ActionRequestV2Fields {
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
        hop_namespaces: [0; MAX_HOPS],
        hop_caps: [0; MAX_HOPS],
        hop_not_before: [0; MAX_HOPS],
        hop_exp_s: [0; MAX_HOPS],
        hop_includes: core::array::from_fn(|_| None),
        hop_exclude_counts: [0; MAX_HOPS],
        hop_excludes: [[None; MAX_HOP_EXCLUDES]; MAX_HOPS],
        hop_quota_active: [[false; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_per_call: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_total: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        action_digest: CanonicalDigest64::from_slot(HashAlgId::Sha512, [0xaa; 64]).unwrap(),
        chain_digest: CanonicalDigest64::from_slot(HashAlgId::Sha512, [0xbb; 64]).unwrap(),
    };
    for i in 0..2 {
        fields.hop_namespaces[i] = NAMESPACE_FILESYSTEM;
        fields.hop_caps[i] = 5;
        fields.hop_not_before[i] = 100;
        fields.hop_exp_s[i] = 200;
        fields.hop_quota_active[i] = [true, true];
        fields.hop_quota_per_call[i] = [q0.max_per_call(), q1.max_per_call()];
        fields.hop_quota_total[i] = [q0.max_total(), q1.max_total()];
    }
    fields.hop_includes[0] = Some(fs_root);
    fields.hop_exclude_counts[0] = 2;
    fields.hop_excludes[0][0] = Some(ex_env);
    fields.hop_excludes[0][1] = Some(ex_sec);
    fields.hop_includes[1] = Some(child_disjoint);
    fields.hop_quota_used[0] = [2, 60];
    fields.hop_quota_used[1] = [1, 20];

    let req_ok = EvaluateActionRequestV2::new(fields.clone()).unwrap();
    assert_eq!(req_ok.encode_payload().len(), ACTION_V2_BYTES);
    assert_eq!(evaluate_action_v2(&req_ok).decision, DecisionKind::Allow);

    let mut over = fields.clone();
    over.req_cost = [1, 41];
    assert_eq!(
        evaluate_action_v2(&EvaluateActionRequestV2::new(over).unwrap()).reason,
        ReasonCode::QuotaExceeded
    );

    let mut res_and_quota = fields.clone();
    res_and_quota.req_resource = ex_env;
    res_and_quota.req_cost = [1, 999];
    assert_eq!(
        evaluate_action_v2(&EvaluateActionRequestV2::new(res_and_quota).unwrap()).reason,
        ReasonCode::ResourceDenied
    );

    let mut omit_slot = fields;
    omit_slot.hop_quota_active[1][1] = false;
    omit_slot.hop_quota_per_call[1][1] = 0;
    omit_slot.hop_quota_total[1][1] = 0;
    omit_slot.hop_quota_used[1][1] = 0;
    assert_eq!(
        evaluate_action_v2(&EvaluateActionRequestV2::new(omit_slot).unwrap()).reason,
        ReasonCode::Escalation
    );

    let mut raw_env = req_ok.encode_envelope();
    raw_env[12 + 12] = 1;
    let resp_env = evaluate_envelope(&raw_env).unwrap();
    let (_, dp) = decode_envelope(&resp_env).unwrap();
    assert_eq!(
        DecisionFrameV1::decode_exact(dp).unwrap().reason,
        ReasonCode::Malformed
    );

    let common = RecordCommon {
        deployment: Deployment {
            audience: CanonicalName::parse("prod").unwrap(),
            workspace: ObjectId::from_bytes([1; 16]).unwrap(),
        },
        log_index: 3,
        recorded_at: 160,
        policy_digest: [2; 64],
        signer_kid: [3; 32],
        previous_record_hash: [4; 64],
    };
    let rec = ReconcileRecordBody::new(
        common.clone(),
        ObjectId::from_bytes([5; 16]).unwrap(),
        ObjectId::from_bytes([6; 16]).unwrap(),
        CanonicalName::parse("sql-broker").unwrap(),
        ExecOutcome::Succeeded,
        [7; 64],
        Some([8; 64]),
    )
    .unwrap();
    assert_eq!(
        ReconcileRecordBody::decode_exact(&rec.to_bytes()).unwrap(),
        rec
    );
    assert!(
        ReconcileRecordBody::new(
            common,
            ObjectId::from_bytes([5; 16]).unwrap(),
            ObjectId::from_bytes([6; 16]).unwrap(),
            CanonicalName::parse("sql-broker").unwrap(),
            ExecOutcome::Unknown,
            [0; 64],
            None,
        )
        .is_err()
    );
}
