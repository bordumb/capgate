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
