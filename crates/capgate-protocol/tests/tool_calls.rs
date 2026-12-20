use capgate_protocol::{
    CallOperation::*, MAX_CALL_BYTES, MatchMode::*, ResourceScope, SCHEMA_VERSION, ToolCallRecord,
    TypedToolCall,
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
