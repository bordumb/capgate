//! Shared newline-framed JSON-RPC session for cooperative and split gateways.
use crate::classifier::{json_str, rpc_id_json};
use crate::files::{MAX_INPUT_BYTES, ensure_outside_workspace, read_bounded_regular_file};
use crate::operations::{Startup, finish_session, preflight, submit_and_publish};
use crate::{
    ExportPaths, Gateway, GatewayConfig, JsonError, MAX_MCP_MESSAGE_BYTES, McpMessage,
    MultiplexedMcpMessage, RpcId, RuntimeError, classify_mcp_message_with_id,
    classify_multiplexed_mcp_message_with_id,
};
use RuntimeError::{Filesystem, Mcp};
use capgate_crypto::{KeyPair, key_id};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, EnforcementMode, ExecOutcome,
    PolicyRecord, Reader, TypedToolCall, to_hex,
};
use std::{
    collections::BTreeMap,
    fmt::Display,
    io::{BufRead, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Pass the SDK's sign_typed_action. Only classified calls are offered for signing.
pub type SignAction<E> =
    fn(&DelegationChain, &KeyPair, &PolicyRecord, u64, u64, TypedToolCall) -> Result<Vec<u8>, E>;

#[derive(PartialEq, Eq)]
enum Phase {
    Uninitialized,
    Initializing,
    Ready,
}

enum Endpoint<'a> {
    Local {
        gw: Box<Gateway>,
        exports: Option<ExportPaths<'a>>,
        leaf: Box<KeyPair>,
    },
    #[cfg(unix)]
    Remote {
        client: Box<crate::GatewayClient<'a>>,
        leaf: &'a KeyPair,
    },
}

pub struct McpSession<'a> {
    endpoint: Endpoint<'a>,
    chain: DelegationChain,
    seq: Option<u64>,
    phase: Phase,
}

fn check_leaf(chain: &DelegationChain, leaf: &KeyPair) -> Result<(), RuntimeError> {
    let hop = chain
        .hops()
        .last()
        .ok_or(RuntimeError::Conflict("empty delegation chain"))?;
    if key_id(&hop.body().child) != leaf.kid() {
        return Err(RuntimeError::Conflict(
            "leaf key does not match the final child key in chain",
        ));
    }
    Ok(())
}

fn check_deployment(chain: &DelegationChain, policy: &PolicyRecord) -> Result<(), RuntimeError> {
    if policy.deployment != chain.hops()[0].body().deployment {
        return Err(RuntimeError::Conflict(
            "gateway deployment does not match chain deployment",
        ));
    }
    Ok(())
}

impl<'a> McpSession<'a> {
    /// Load the caller key only after establishing that the gateway is cooperative.
    pub fn local<E: Display>(
        config: &GatewayConfig<'a>,
        chain_path: &Path,
        leaf_path: &Path,
        start_seq: Option<u64>,
        load_key: impl Fn(&Path) -> Result<KeyPair, E>,
    ) -> Result<Self, RuntimeError> {
        config.check_paths(&[("leaf key", leaf_path), ("chain", chain_path)])?;
        ensure_outside_workspace("leaf key", leaf_path, config.workspace).map_err(Filesystem)?;
        let gw = config.open_for_requests(&load_key, Startup::Caller)?;
        let epoch = gw.store().current_epoch()?;
        if epoch.policy().mode != EnforcementMode::Cooperative {
            return Err(RuntimeError::Conflict(
                "combined mcp-proxy holds leaf and gateway keys; enforced mode requires separate principals",
            ));
        }
        let chain = DelegationChain::decode_exact(
            &read_bounded_regular_file(chain_path, MAX_INPUT_BYTES, "chain").map_err(Filesystem)?,
        )?;
        let leaf = load_key(leaf_path).map_err(|e| Filesystem(e.to_string()))?;
        check_leaf(&chain, &leaf)?;
        check_deployment(&chain, epoch.policy())?;
        let seq = match start_seq {
            Some(seq) => seq,
            None => gw.store().next_seq_for_chain(&chain, &leaf.kid())?,
        };
        Ok(Self {
            endpoint: Endpoint::Local {
                gw: Box::new(gw),
                exports: config.exports,
                leaf: Box::new(leaf),
            },
            chain,
            seq: Some(seq),
            phase: Phase::Uninitialized,
        })
    }

    #[cfg(unix)]
    pub fn remote(
        socket: &Path,
        gateway: &capgate_protocol::EncodedKey,
        leaf: &'a KeyPair,
        chain: DelegationChain,
        start_seq: Option<u64>,
    ) -> Result<Self, RuntimeError> {
        check_leaf(&chain, leaf)?;
        let mut client = crate::GatewayClient::connect(socket, gateway, leaf)?;
        check_deployment(&chain, client.policy())?;
        let seq = match start_seq {
            Some(seq) => seq,
            None => client.next_seq(chain.raw())?,
        };
        Ok(Self {
            endpoint: Endpoint::Remote {
                client: Box::new(client),
                leaf,
            },
            chain,
            seq: Some(seq),
            phase: Phase::Uninitialized,
        })
    }

    /// Process one connection. EOF finalizes local checkpoint debt and configured exports.
    pub fn run<E: Display>(
        mut self,
        mut input: impl BufRead,
        mut output: impl Write,
        sign: SignAction<E>,
    ) -> Result<(), RuntimeError> {
        let result = self.process_messages(&mut input, &mut output, sign);
        match self.endpoint {
            Endpoint::Local {
                mut gw, exports, ..
            } => finish_session(&mut gw, exports, result),
            #[cfg(unix)]
            Endpoint::Remote { .. } => result,
        }
    }

    fn process_messages<E: Display>(
        &mut self,
        input: &mut impl BufRead,
        output: &mut impl Write,
        sign: SignAction<E>,
    ) -> Result<(), RuntimeError> {
        while let Some(line) = read_bounded_line(input, MAX_MCP_MESSAGE_BYTES).map_err(Mcp)? {
            if !line.iter().all(u8::is_ascii_whitespace) {
                self.handle(&line, output, sign)?;
            }
        }
        Ok(())
    }

    fn handle<E: Display>(
        &mut self,
        raw_line: &[u8],
        out: &mut impl Write,
        sign: SignAction<E>,
    ) -> Result<(), RuntimeError> {
        let msg = match classify_mcp_message_with_id(raw_line) {
            Ok(m) => m,
            Err((maybe_id, e)) => {
                let code = match e {
                    JsonError::InvalidSyntax(_)
                    | JsonError::InvalidUtf8
                    | JsonError::InvalidEscape
                    | JsonError::InvalidNumber(_)
                    | JsonError::TrailingData
                    | JsonError::NestingTooDeep
                    | JsonError::DuplicateKey(_) => -32700,
                    JsonError::UnsupportedMethod(_) => -32601,
                    JsonError::InvalidParams(_) => -32602,
                    _ => -32600,
                };
                return write_rpc_error(out, maybe_id.as_ref(), code, &e.to_string());
            }
        };
        match msg {
            McpMessage::InitializedNotification => {
                if self.phase == Phase::Initializing {
                    self.phase = Phase::Ready;
                }
            }
            McpMessage::IgnoredNotification => {}
            McpMessage::Initialize { id } => {
                if self.phase != Phase::Uninitialized {
                    write_rpc_error(out, &id, -32600, "server already initialized")?;
                    return Ok(());
                }
                self.phase = Phase::Initializing;
                write_rpc_result(
                    out,
                    &id,
                    "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"capgate\",\"version\":\"0.1.0\"}}",
                )?;
            }
            McpMessage::Ping { id } => {
                write_rpc_result(out, &id, "{}")?;
            }
            McpMessage::ToolsList { id } => {
                if self.phase != Phase::Ready {
                    write_rpc_error(out, &id, -32002, "server not initialized")?;
                    return Ok(());
                }
                if let Endpoint::Local { gw, exports, .. } = &mut self.endpoint
                    && let Err(e) = preflight(gw, *exports)
                {
                    return submission_error(out, &id, e);
                }
                write_rpc_result(
                    out,
                    &id,
                    "{\"tools\":[\
                                {\"name\":\"read_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"],\"additionalProperties\":false}},\
                                {\"name\":\"list_directory\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"],\"additionalProperties\":false}},\
                                {\"name\":\"write_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"}},\"required\":[\"path\",\"content\"],\"additionalProperties\":false}}\
                            ]}",
                )?;
            }
            McpMessage::ToolsCall { id, call } => {
                if self.phase != Phase::Ready {
                    return write_rpc_error(out, &id, -32002, "server not initialized");
                }
                let seq = self.seq.ok_or(RuntimeError::Conflict(
                    "stream sequence exhausted; use a fresh leaf key",
                ))?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| RuntimeError::Clock("system clock before UNIX epoch"))?
                    .as_secs();
                let op = call.operation();
                let submit = match &mut self.endpoint {
                    Endpoint::Local { gw, leaf, exports } => {
                        submit_and_publish(gw, *exports, |gw| {
                            let epoch = gw.store().current_epoch()?;
                            let call = call.with_schema(epoch.policy().schema)?;
                            let sub = sign(&self.chain, leaf, epoch.policy(), seq, now, call)
                                .map_err(|e| Mcp(e.to_string()))?;
                            gw.submit_action(&sub)
                        })
                    }
                    #[cfg(unix)]
                    Endpoint::Remote { client, leaf } => {
                        let call = call.with_schema(client.policy().schema)?;
                        sign(&self.chain, leaf, client.policy(), seq, now, call)
                            .map_err(|e| Mcp(e.to_string()))
                            .and_then(|sub| client.submit_action_report(&sub))
                    }
                };
                let report = match submit {
                    Ok(result) => result,
                    Err(e) => return submission_error(out, &id, e),
                };
                let publication = if matches!(&report.export, Ok(Some(_))) {
                    "published"
                } else {
                    "disabled"
                };
                let res = match report.into_receipt() {
                    Ok(receipt) => receipt,
                    Err(err) => return submission_error(out, &id, err),
                };
                let allowed = res.decision.decision == DecisionKind::Allow;
                if allowed && res.replayed {
                    return write_error_data(
                        out,
                        Some(&id),
                        -32003,
                        "replayed receipt without new execution or output",
                        Some(&receipt_fields(&res, publication)),
                    );
                }
                if allowed {
                    self.seq = res.decision.next_seq.checked_add(1);
                }
                if !allowed || res.outcome != Some(ExecOutcome::Succeeded) {
                    let (code, msg) = if allowed {
                        (-32003, format!("execution failed: {:?}", res.outcome))
                    } else {
                        (-32001, format!("denied: {:?}", res.decision.reason))
                    };
                    let fields = receipt_fields(&res, publication);
                    return write_error_data(out, Some(&id), code, &msg, Some(&fields));
                }
                let out_bytes = res.output.as_deref().unwrap_or(&[]);
                match format_tool_output(op, out_bytes) {
                    Ok(text) => {
                        write_rpc_result(
                            out,
                            &id,
                            &format!(
                                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}",
                                json_str(&text)
                            ),
                        )?;
                    }
                    Err(err_msg) => {
                        write_error_data(
                            out,
                            Some(&id),
                            -32004,
                            &err_msg,
                            Some(&receipt_fields(&res, publication)),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn read_bounded_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().map_err(|e| e.to_string())?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("truncated MCP line missing LF".into());
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return Err("MCP line exceeds 524288 bytes".into());
            }
            buf.extend_from_slice(&avail[..pos]);
            reader.consume(pos + 1);
            return Ok(Some(buf));
        }
        if buf.len() + avail.len() > max_bytes {
            return Err("MCP line exceeds 524288 bytes".into());
        }
        let len = avail.len();
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
}
fn format_tool_output(op: CallOperation, bytes: &[u8]) -> Result<String, String> {
    match op {
        CallOperation::WriteFile => Ok("ok".into()),
        CallOperation::ReadFile => core::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| "read_file output is non-UTF-8 binary data".into()),
        CallOperation::ListDirectory => {
            let mut r = Reader::new(bytes);
            let count = r.read_u32().map_err(|e| e.to_string())? as usize;
            let mut names = Vec::with_capacity(count);
            for _ in 0..count {
                let raw = r
                    .read_blob(bytes.len(), "dirent.name")
                    .map_err(|e| e.to_string())?;
                let s =
                    core::str::from_utf8(raw).map_err(|_| "directory entry is not valid UTF-8")?;
                names.push(json_str(s));
            }
            r.finish().map_err(|e| e.to_string())?;
            Ok(format!("[{}]", names.join(",")))
        }
    }
}

fn write_rpc_result(
    out: &mut impl Write,
    id: &RpcId,
    result_json: &str,
) -> Result<(), RuntimeError> {
    writeln!(
        out,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result_json}}}",
        rpc_id_json(id)
    )
    .map_err(|e| Mcp(e.to_string()))?;
    out.flush().map_err(|e| Mcp(e.to_string()))
}

fn receipt_fields(receipt: &crate::ActionResult, export: &str) -> String {
    let outcome = receipt
        .outcome
        .map_or_else(|| "null".into(), |o| json_str(&format!("{o:?}")));
    format!(
        r#""receipt_id":"{}","decision":"{:?}","reason":"{:?}","outcome":{outcome},"replayed":{},"export":"{export}""#,
        to_hex(receipt.auth_receipt_id.as_bytes()),
        receipt.decision.decision,
        receipt.decision.reason,
        receipt.replayed
    )
}

fn submission_error(
    out: &mut impl Write,
    id: &RpcId,
    err: RuntimeError,
) -> Result<(), RuntimeError> {
    let (code, fields, stop) = match &err {
        RuntimeError::CommittedExport { receipt, source } => (
            -32005,
            format!(
                r#"{},"cause_code":{}"#,
                receipt_fields(receipt, "failed"),
                source.code() as u8
            ),
            true,
        ),
        RuntimeError::ExecutionUncertain { receipt, source } => (
            -32006,
            format!(
                r#"{},"submission":"unknown","cause_code":{}"#,
                receipt_fields(receipt, "not_attempted"),
                source.code() as u8
            ),
            true,
        ),
        RuntimeError::SubmissionUncertain(source) => (
            -32006,
            format!(
                r#""submission":"unknown","cause_code":{}"#,
                source.code() as u8
            ),
            true,
        ),
        RuntimeError::ExportPreflight(source) => (
            -32005,
            format!(
                r#""submission":"rejected","export":"preflight_failed","cause_code":{}"#,
                source.code() as u8
            ),
            false,
        ),
        _ => (-32002, r#""submission":"error""#.into(), false),
    };
    let data = format!(r#""runtime_code":{},{fields}"#, err.code() as u8);
    let sent = write_error_data(out, Some(id), code, &err.to_string(), Some(&data));
    // Retain the original receipt and uncertainty even if the caller disconnected.
    if stop { Err(err) } else { sent }
}

fn write_rpc_error<'id>(
    out: &mut impl Write,
    id: impl Into<Option<&'id RpcId>>,
    code: i32,
    msg: &str,
) -> Result<(), RuntimeError> {
    write_error_data(out, id.into(), code, msg, None)
}

fn write_error_data(
    out: &mut impl Write,
    id: Option<&RpcId>,
    code: i32,
    msg: &str,
    fields: Option<&str>,
) -> Result<(), RuntimeError> {
    let data = fields
        .map(|fields| format!(r#","data":{{{fields}}}"#))
        .unwrap_or_default();
    writeln!(
        out,
        r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":{code},"message":{}{data}}}}}"#,
        id.map(rpc_id_json).unwrap_or_else(|| "null".into()),
        json_str(msg)
    )
    .and_then(|_| out.flush())
    .map_err(|e| Mcp(e.to_string()))
}

pub const MAX_MULTIPLEXED_PRINCIPALS: usize = 64;

/// Named principal binding for `MultiplexedMcpSession::remote`.
pub struct MultiplexedPrincipal<'a> {
    pub name: CanonicalName,
    pub chain: DelegationChain,
    pub leaf: &'a KeyPair,
}

struct LocalPrincipalSlot {
    chain: DelegationChain,
    leaf: KeyPair,
    seq: Option<u64>,
}

#[cfg(unix)]
struct RemotePrincipalSlot<'a> {
    chain: DelegationChain,
    leaf: &'a KeyPair,
    client: crate::GatewayClient<'a>,
    seq: Option<u64>,
}

enum MultiplexedEndpoint<'a> {
    Local {
        gw: Box<Gateway>,
        exports: Option<ExportPaths<'a>>,
        principals: BTreeMap<CanonicalName, LocalPrincipalSlot>,
    },
    #[cfg(unix)]
    Remote {
        principals: BTreeMap<CanonicalName, RemotePrincipalSlot<'a>>,
    },
}

/// Multi-principal MCP multiplexer hosting 1..=64 isolated caller streams on one stdio pipe.
/// Every `tools/call` routes by explicit `principal` name, signing with that principal's leaf
/// key and tracking its sequence counter independently.
pub struct MultiplexedMcpSession<'a> {
    endpoint: MultiplexedEndpoint<'a>,
    phase: Phase,
}

impl<'a> MultiplexedMcpSession<'a> {
    pub fn local<E: Display>(
        config: &GatewayConfig<'a>,
        bindings: &[(CanonicalName, &Path, &Path)],
        load_key: impl Fn(&Path) -> Result<KeyPair, E>,
    ) -> Result<Self, RuntimeError> {
        if bindings.is_empty() || bindings.len() > MAX_MULTIPLEXED_PRINCIPALS {
            return Err(RuntimeError::Conflict(
                "multiplexed mcp-proxy requires 1..=64 principals",
            ));
        }
        let mut path_checks = Vec::with_capacity(bindings.len() * 2);
        for (_, chain_path, leaf_path) in bindings {
            path_checks.push(("leaf key", *leaf_path));
            path_checks.push(("chain", *chain_path));
            ensure_outside_workspace("leaf key", leaf_path, config.workspace)
                .map_err(Filesystem)?;
        }
        config.check_paths(&path_checks)?;
        let gw = config.open_for_requests(&load_key, Startup::Caller)?;
        let epoch = gw.store().current_epoch()?;
        if epoch.policy().mode != EnforcementMode::Cooperative {
            return Err(RuntimeError::Conflict(
                "combined mcp-proxy holds leaf and gateway keys; enforced mode requires separate principals",
            ));
        }
        let mut principals = BTreeMap::new();
        for (name, chain_path, leaf_path) in bindings {
            if principals.contains_key(name) {
                return Err(RuntimeError::Conflict(
                    "duplicate principal name in multiplexed mcp-proxy",
                ));
            }
            let chain = DelegationChain::decode_exact(
                &read_bounded_regular_file(chain_path, MAX_INPUT_BYTES, "chain")
                    .map_err(Filesystem)?,
            )?;
            let leaf = load_key(leaf_path).map_err(|e| Filesystem(e.to_string()))?;
            check_leaf(&chain, &leaf)?;
            check_deployment(&chain, epoch.policy())?;
            let seq = gw.store().next_seq_for_chain(&chain, &leaf.kid())?;
            principals.insert(
                name.clone(),
                LocalPrincipalSlot {
                    chain,
                    leaf,
                    seq: Some(seq),
                },
            );
        }
        Ok(Self {
            endpoint: MultiplexedEndpoint::Local {
                gw: Box::new(gw),
                exports: config.exports,
                principals,
            },
            phase: Phase::Uninitialized,
        })
    }

    #[cfg(unix)]
    pub fn remote(
        socket: &Path,
        gateway: &capgate_protocol::EncodedKey,
        bindings: Vec<MultiplexedPrincipal<'a>>,
    ) -> Result<Self, RuntimeError> {
        if bindings.is_empty() || bindings.len() > MAX_MULTIPLEXED_PRINCIPALS {
            return Err(RuntimeError::Conflict(
                "multiplexed mcp-proxy requires 1..=64 principals",
            ));
        }
        let mut principals = BTreeMap::new();
        for item in bindings {
            if principals.contains_key(&item.name) {
                return Err(RuntimeError::Conflict(
                    "duplicate principal name in multiplexed mcp-proxy",
                ));
            }
            check_leaf(&item.chain, item.leaf)?;
            let mut client = crate::GatewayClient::connect(socket, gateway, item.leaf)?;
            check_deployment(&item.chain, client.policy())?;
            let seq = client.next_seq(item.chain.raw())?;
            principals.insert(
                item.name,
                RemotePrincipalSlot {
                    chain: item.chain,
                    leaf: item.leaf,
                    client,
                    seq: Some(seq),
                },
            );
        }
        Ok(Self {
            endpoint: MultiplexedEndpoint::Remote { principals },
            phase: Phase::Uninitialized,
        })
    }

    pub fn run<E: Display>(
        mut self,
        mut input: impl BufRead,
        mut output: impl Write,
        sign: SignAction<E>,
    ) -> Result<(), RuntimeError> {
        let result = self.process_messages(&mut input, &mut output, sign);
        match self.endpoint {
            MultiplexedEndpoint::Local {
                mut gw, exports, ..
            } => finish_session(&mut gw, exports, result),
            #[cfg(unix)]
            MultiplexedEndpoint::Remote { .. } => result,
        }
    }

    fn process_messages<E: Display>(
        &mut self,
        input: &mut impl BufRead,
        output: &mut impl Write,
        sign: SignAction<E>,
    ) -> Result<(), RuntimeError> {
        while let Some(line) = read_bounded_line(input, MAX_MCP_MESSAGE_BYTES).map_err(Mcp)? {
            if !line.iter().all(u8::is_ascii_whitespace) {
                self.handle(&line, output, sign)?;
            }
        }
        Ok(())
    }

    fn handle<E: Display>(
        &mut self,
        raw_line: &[u8],
        out: &mut impl Write,
        sign: SignAction<E>,
    ) -> Result<(), RuntimeError> {
        let msg = match classify_multiplexed_mcp_message_with_id(raw_line) {
            Ok(m) => m,
            Err((maybe_id, e)) => {
                let code = match e {
                    JsonError::InvalidSyntax(_)
                    | JsonError::InvalidUtf8
                    | JsonError::InvalidEscape
                    | JsonError::InvalidNumber(_)
                    | JsonError::TrailingData
                    | JsonError::NestingTooDeep
                    | JsonError::DuplicateKey(_) => -32700,
                    JsonError::UnsupportedMethod(_) => -32601,
                    JsonError::InvalidParams(_) => -32602,
                    _ => -32600,
                };
                return write_rpc_error(out, maybe_id.as_ref(), code, &e.to_string());
            }
        };
        match msg {
            MultiplexedMcpMessage::InitializedNotification => {
                if self.phase == Phase::Initializing {
                    self.phase = Phase::Ready;
                }
            }
            MultiplexedMcpMessage::IgnoredNotification => {}
            MultiplexedMcpMessage::Initialize { id } => {
                if self.phase != Phase::Uninitialized {
                    write_rpc_error(out, &id, -32600, "server already initialized")?;
                    return Ok(());
                }
                self.phase = Phase::Initializing;
                write_rpc_result(
                    out,
                    &id,
                    "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"capgate\",\"version\":\"0.1.0\"}}",
                )?;
            }
            MultiplexedMcpMessage::Ping { id } => {
                write_rpc_result(out, &id, "{}")?;
            }
            MultiplexedMcpMessage::ToolsList { id } => {
                if self.phase != Phase::Ready {
                    write_rpc_error(out, &id, -32002, "server not initialized")?;
                    return Ok(());
                }
                if let MultiplexedEndpoint::Local { gw, exports, .. } = &mut self.endpoint
                    && let Err(e) = preflight(gw, *exports)
                {
                    return submission_error(out, &id, e);
                }
                write_rpc_result(
                    out,
                    &id,
                    "{\"tools\":[\
                        {\"name\":\"read_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"principal\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"}},\"required\":[\"principal\",\"path\"],\"additionalProperties\":false}},\
                        {\"name\":\"list_directory\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"principal\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"}},\"required\":[\"principal\",\"path\"],\"additionalProperties\":false}},\
                        {\"name\":\"write_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"principal\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"}},\"required\":[\"principal\",\"path\",\"content\"],\"additionalProperties\":false}}\
                    ]}",
                )?;
            }
            MultiplexedMcpMessage::ToolsCall {
                id,
                principal,
                call,
            } => {
                if self.phase != Phase::Ready {
                    return write_rpc_error(out, &id, -32002, "server not initialized");
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| RuntimeError::Clock("system clock before UNIX epoch"))?
                    .as_secs();
                let op = call.operation();
                let (submit, seq_slot) = match &mut self.endpoint {
                    MultiplexedEndpoint::Local {
                        gw,
                        exports,
                        principals,
                    } => {
                        let Some(slot) = principals.get_mut(&principal) else {
                            return write_rpc_error(
                                out,
                                &id,
                                -32602,
                                &format!("unknown principal: {}", principal.as_str()),
                            );
                        };
                        let seq = slot.seq.ok_or(RuntimeError::Conflict(
                            "stream sequence exhausted; use a fresh leaf key",
                        ))?;
                        let res = submit_and_publish(gw, *exports, |gw| {
                            let epoch = gw.store().current_epoch()?;
                            let call = call.with_schema(epoch.policy().schema)?;
                            let sub = sign(&slot.chain, &slot.leaf, epoch.policy(), seq, now, call)
                                .map_err(|e| Mcp(e.to_string()))?;
                            gw.submit_action(&sub)
                        });
                        (res, &mut slot.seq)
                    }
                    #[cfg(unix)]
                    MultiplexedEndpoint::Remote { principals } => {
                        let Some(slot) = principals.get_mut(&principal) else {
                            return write_rpc_error(
                                out,
                                &id,
                                -32602,
                                &format!("unknown principal: {}", principal.as_str()),
                            );
                        };
                        let seq = slot.seq.ok_or(RuntimeError::Conflict(
                            "stream sequence exhausted; use a fresh leaf key",
                        ))?;
                        let res = call
                            .with_schema(slot.client.policy().schema)
                            .map_err(RuntimeError::from)
                            .and_then(|call| {
                                sign(&slot.chain, slot.leaf, slot.client.policy(), seq, now, call)
                                    .map_err(|e| Mcp(e.to_string()))
                            })
                            .and_then(|sub| slot.client.submit_action_report(&sub));
                        (res, &mut slot.seq)
                    }
                };
                let report = match submit {
                    Ok(result) => result,
                    Err(e) => return submission_error(out, &id, e),
                };
                let publication = if matches!(&report.export, Ok(Some(_))) {
                    "published"
                } else {
                    "disabled"
                };
                let res = match report.into_receipt() {
                    Ok(receipt) => receipt,
                    Err(err) => return submission_error(out, &id, err),
                };
                let allowed = res.decision.decision == DecisionKind::Allow;
                if allowed && res.replayed {
                    return write_error_data(
                        out,
                        Some(&id),
                        -32003,
                        "replayed receipt without new execution or output",
                        Some(&receipt_fields(&res, publication)),
                    );
                }
                if allowed {
                    *seq_slot = res.decision.next_seq.checked_add(1);
                }
                if !allowed || res.outcome != Some(ExecOutcome::Succeeded) {
                    let (code, msg) = if allowed {
                        (-32003, format!("execution failed: {:?}", res.outcome))
                    } else {
                        (-32001, format!("denied: {:?}", res.decision.reason))
                    };
                    let fields = receipt_fields(&res, publication);
                    return write_error_data(out, Some(&id), code, &msg, Some(&fields));
                }
                let out_bytes = res.output.as_deref().unwrap_or(&[]);
                match format_tool_output(op, out_bytes) {
                    Ok(text) => {
                        write_rpc_result(
                            out,
                            &id,
                            &format!(
                                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}",
                                json_str(&text)
                            ),
                        )?;
                    }
                    Err(err_msg) => {
                        write_error_data(
                            out,
                            Some(&id),
                            -32004,
                            &err_msg,
                            Some(&receipt_fields(&res, publication)),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}
