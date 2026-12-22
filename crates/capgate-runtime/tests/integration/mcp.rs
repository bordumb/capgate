use super::*;

#[test]
fn read_file_reconstructs_validated_arguments() {
    // Valid read_file call
    let ok = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/auth/login.rs"}}}"#;
    let msg = classify_mcp_message(ok).unwrap();
    match msg {
        McpMessage::ToolsCall { id, call } => {
            let recon = reconstruct_tools_call_json(&id, &call);
            assert!(recon.contains("\"read_file\""));
            assert!(recon.contains("src/auth/login.rs"));
        }
        _ => panic!("expected ToolsCall"),
    }
}

#[test]
fn strict_mcp_classifier_rejects_ambiguous_inputs() {
    // Duplicate object key at top level AND nested inside arguments
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .is_err()
    );
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a","path":"b"}}}"#).is_err());
    // Batches rejected
    assert!(classify_mcp_message(br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#).is_err());
    // Unsupported methods rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"resources/read"}"#).is_err()
    );
    // Extra argument field rejected
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a","extra":"x"}}}"#).is_err());
    // Unsafe integer ID > 2^53 - 1 rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":9007199254740992,"method":"ping"}"#)
            .is_err()
    );
}

#[test]
fn invalid_numeric_argument_preserves_id() {
    // Valid JSON numbers (-1, 0.5) as tool arguments preserve request ID and return InvalidParams (-32602).
    for bad_arg in [
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":-1}}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":0.5}}}"#.as_slice(),
    ] {
        let (maybe_id, err) = capgate_runtime::classify_mcp_message_with_id(bad_arg).unwrap_err();
        assert_eq!(maybe_id, Some(capgate_runtime::RpcId::Int(7)));
        assert!(matches!(err, capgate_runtime::JsonError::InvalidParams(_)), "got: {err:?}");
    }
}

#[test]
fn rejects_noncanonical_paths_and_deep_json() {
    // Non-canonical path rejected
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./src/a"}}}"#).is_err());
    // Unsupported notification silently ignored
    assert_eq!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","method":"notifications/progress"}"#).unwrap(),
        McpMessage::IgnoredNotification
    );
    // Nesting depth > 16 rejected
    let deep = format!("{}{}{}", "[".repeat(17), "0", "]".repeat(17));
    assert!(capgate_runtime::parse_strict_json(deep.as_bytes()).is_err());
}

#[test]
fn initialize_and_ping_require_valid_parameters() {
    // initialize with params=false rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":false}"#)
            .is_err()
    );
    // initialize with restricted number nested inside capabilities.experimental rejected.
    assert!(
        classify_mcp_message(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{"experimental":{"n":9007199254740992}},"clientInfo":{"name":"t","version":"1"}}}"#
        )
        .is_err()
    );
    // ping with non-empty params rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1}}"#)
            .is_err()
    );
}
#[test]
fn initialize_requires_protocol_and_client_details() {
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .is_err()
    );
    assert!(classify_mcp_message(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#
    )
    .is_ok());
}
