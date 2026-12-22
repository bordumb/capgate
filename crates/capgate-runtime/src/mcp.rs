//! Shared newline-framed JSON-RPC session for cooperative and split gateways.
use crate::classifier::{
    classify_mcp_message_with_dynamic, classify_multiplexed_mcp_message_with_dynamic, json_str,
    rpc_id_json,
};
use crate::files::{MAX_INPUT_BYTES, ensure_outside_workspace, read_bounded_regular_file};
use crate::operations::{Startup, finish_session, preflight, submit_and_publish};
use crate::{
    ExportPaths, Gateway, GatewayConfig, JsonError, MAX_MCP_MESSAGE_BYTES, McpMessage,
    McpToolProvider, MultiplexedMcpMessage, ResourceAdapter, RpcId, RuntimeError,
};
use RuntimeError::{Filesystem, Mcp};
use capgate_crypto::{KeyPair, key_id};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, EnforcementMode, ExecOutcome,
    MatchMode, NAMESPACE_FILESYSTEM, PolicyRecord, Reader, ResourceScope, SuiteId, TypedToolCall,
    to_hex,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    io::{BufRead, Write},
    path::Path,
    sync::Arc,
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

struct ChainSlot {
    chain: DelegationChain,
    seq: Option<u64>,
}

pub struct McpSession<'a> {
    endpoint: Endpoint<'a>,
    chains: Vec<ChainSlot>,
    exclusions: Vec<ResourceScope>,
    tools: Option<Arc<dyn McpToolProvider>>,
    phase: Phase,
}

fn select_session_chain(
    chains: &[ChainSlot],
    exclusions: &[ResourceScope],
    namespace_id: u16,
    req_bit: u64,
    target: &ResourceScope,
    now_unix_s: u64,
) -> Result<usize, &'static str> {
    if namespace_id == NAMESPACE_FILESYSTEM && exclusions.iter().any(|ex| ex.contains(target)) {
        return Err("excluded by local --exclude-exact/--exclude-prefix guard");
    }
    if chains.len() == 1 {
        return Ok(0);
    }
    let mut best: Option<(usize, (bool, usize))> = None;
    let mut tied = false;
    for (idx, slot) in chains.iter().enumerate() {
        let mut mask = u64::MAX;
        let mut contains = true;
        for hop in slot.chain.hops() {
            let b = hop.body();
            mask &= b.mask;
            if hop.namespace_id() != namespace_id
                || now_unix_s < b.not_before
                || now_unix_s >= b.exp
                || !capgate_protocol::carve_out_rule_matches(&b.scope, hop.excludes(), target)
            {
                contains = false;
            }
        }
        if !contains || (mask & req_bit) == 0 {
            continue;
        }
        let leaf_scope = &slot
            .chain
            .hops()
            .last()
            .expect("non-empty chain")
            .body()
            .scope;
        let spec = (
            leaf_scope.match_mode() == MatchMode::Exact,
            leaf_scope.path_str().len(),
        );
        match best {
            None => {
                best = Some((idx, spec));
                tied = false;
            }
            Some((_, best_spec)) if spec > best_spec => {
                best = Some((idx, spec));
                tied = false;
            }
            Some((_, best_spec)) if spec == best_spec => {
                tied = true;
            }
            Some(_) => {}
        }
    }
    match best {
        None => Err("no capability chain in keyring authorizes requested operation and path"),
        Some(_) if tied => {
            Err("ambiguous capability keyring: multiple chains match with equal specificity")
        }
        Some((idx, _)) => Ok(idx),
    }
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
        Self::local_keyring(
            config,
            &[chain_path],
            leaf_path,
            start_seq,
            Vec::new(),
            load_key,
        )
    }

    pub fn local_keyring<E: Display>(
        config: &GatewayConfig<'a>,
        chain_paths: &[&Path],
        leaf_path: &Path,
        start_seq: Option<u64>,
        exclusions: Vec<ResourceScope>,
        load_key: impl Fn(&Path) -> Result<KeyPair, E>,
    ) -> Result<Self, RuntimeError> {
        Self::local_keyring_with_adapters(
            config,
            chain_paths,
            leaf_path,
            start_seq,
            exclusions,
            Vec::new(),
            load_key,
        )
    }

    pub fn local_keyring_with_adapters<E: Display>(
        config: &GatewayConfig<'a>,
        chain_paths: &[&Path],
        leaf_path: &Path,
        start_seq: Option<u64>,
        exclusions: Vec<ResourceScope>,
        adapters: Vec<Arc<dyn ResourceAdapter>>,
        load_key: impl Fn(&Path) -> Result<KeyPair, E>,
    ) -> Result<Self, RuntimeError> {
        if chain_paths.is_empty() || chain_paths.len() > 64 {
            return Err(RuntimeError::Conflict(
                "mcp-proxy keyring requires 1..=64 chains",
            ));
        }
        if chain_paths.len() > 1 && start_seq.is_some() {
            return Err(RuntimeError::Conflict(
                "--start-seq cannot be combined with multiple --chain grants",
            ));
        }
        let mut checks = vec![("leaf key", leaf_path)];
        for &cp in chain_paths {
            checks.push(("chain", cp));
        }
        config.check_paths(&checks)?;
        ensure_outside_workspace("leaf key", leaf_path, config.workspace).map_err(Filesystem)?;
        let gw =
            config.open_for_requests_with_adapters(false, adapters, &load_key, Startup::Caller)?;
        let epoch = gw.store().current_epoch()?;
        if epoch.policy().mode != EnforcementMode::Cooperative {
            return Err(RuntimeError::Conflict(
                "combined mcp-proxy holds leaf and gateway keys; enforced mode requires separate principals",
            ));
        }
        let leaf = load_key(leaf_path).map_err(|e| Filesystem(e.to_string()))?;
        let chains = load_local_chains(&gw, epoch.policy(), chain_paths, &leaf, start_seq)?;
        Ok(Self {
            endpoint: Endpoint::Local {
                gw: Box::new(gw),
                exports: config.exports,
                leaf: Box::new(leaf),
            },
            chains,
            exclusions,
            tools: None,
            phase: Phase::Uninitialized,
        })
    }

    /// Attach a domain-blind dynamic MCP tool provider (for non-filesystem adapters).
    pub fn with_tool_provider(mut self, provider: Arc<dyn McpToolProvider>) -> Self {
        self.tools = Some(provider);
        self
    }

    fn leaf_suite(&self) -> SuiteId {
        match &self.endpoint {
            Endpoint::Local { leaf, .. } => leaf.suite(),
            #[cfg(unix)]
            Endpoint::Remote { leaf, .. } => leaf.suite(),
        }
    }

    #[cfg(unix)]
    pub fn remote(
        socket: &Path,
        gateway: &capgate_protocol::EncodedKey,
        leaf: &'a KeyPair,
        chain: DelegationChain,
        start_seq: Option<u64>,
    ) -> Result<Self, RuntimeError> {
        Self::remote_keyring(socket, gateway, leaf, vec![chain], start_seq, Vec::new())
    }

    #[cfg(unix)]
    pub fn remote_keyring(
        socket: &Path,
        gateway: &capgate_protocol::EncodedKey,
        leaf: &'a KeyPair,
        raw_chains: Vec<DelegationChain>,
        start_seq: Option<u64>,
        exclusions: Vec<ResourceScope>,
    ) -> Result<Self, RuntimeError> {
        if raw_chains.is_empty() || raw_chains.len() > 64 {
            return Err(RuntimeError::Conflict(
                "mcp-proxy keyring requires 1..=64 chains",
            ));
        }
        if raw_chains.len() > 1 && start_seq.is_some() {
            return Err(RuntimeError::Conflict(
                "--start-seq cannot be combined with multiple --chain grants",
            ));
        }
        for c in &raw_chains {
            check_leaf(c, leaf)?;
        }
        let mut client = crate::GatewayClient::connect(socket, gateway, leaf)?;
        let mut seen_hops: BTreeSet<[u8; 64]> = BTreeSet::new();
        let mut chains = Vec::with_capacity(raw_chains.len());
        for chain in raw_chains {
            check_deployment(&chain, client.policy())?;
            let hop_digest = capgate_crypto::terminal_hop_digest(&chain);
            if !seen_hops.insert(hop_digest) {
                return Err(RuntimeError::Conflict(
                    "duplicate leaf grant in mcp-proxy keyring",
                ));
            }
            let seq = match start_seq {
                Some(seq) => seq,
                None => client.next_seq(chain.raw())?,
            };
            chains.push(ChainSlot {
                chain,
                seq: Some(seq),
            });
        }
        Ok(Self {
            endpoint: Endpoint::Remote {
                client: Box::new(client),
                leaf,
            },
            chains,
            exclusions,
            tools: None,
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
        let suite = self.leaf_suite();
        let msg = match classify_session_line(raw_line, self.tools.as_deref(), suite) {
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
                    concat!(
                        "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"capgate\",\"version\":\"",
                        env!("CARGO_PKG_VERSION"),
                        "\"}}"
                    ),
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
                let tools_json = render_tools_list_result(self.tools.as_deref(), false);
                write_rpc_result(out, &id, &tools_json)?;
            }
            McpMessage::ToolsCall { id, call } => {
                if self.phase != Phase::Ready {
                    return write_rpc_error(out, &id, -32002, "server not initialized");
                }
                let op_opt = call.operation_opt();
                if op_opt.is_none() && self.tools.is_none() {
                    return write_rpc_error(out, &id, -32601, "unsupported non-filesystem tool");
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| RuntimeError::Clock("system clock before UNIX epoch"))?
                    .as_secs();
                let chain_idx = match select_session_chain(
                    &self.chains,
                    &self.exclusions,
                    call.namespace_id(),
                    call.requested_caps(),
                    call.resource(),
                    now,
                ) {
                    Ok(idx) => idx,
                    Err(reason) => {
                        return write_error_data(
                            out,
                            Some(&id),
                            -32001,
                            &format!("denied locally before signing: {reason}"),
                            Some(r#""decision":"Deny","reason":"LocalKeyringPolicy""#),
                        );
                    }
                };
                let seq = self.chains[chain_idx].seq.ok_or(RuntimeError::Conflict(
                    "stream sequence exhausted; use a fresh leaf key",
                ))?;
                let active_chain = &self.chains[chain_idx].chain;
                let submit = match &mut self.endpoint {
                    Endpoint::Local { gw, leaf, exports } => {
                        submit_and_publish(gw, *exports, |gw| {
                            let epoch = gw.store().current_epoch()?;
                            let call = call.with_schema(epoch.policy().call_schema())?;
                            let sub = sign(active_chain, leaf, epoch.policy(), seq, now, call)
                                .map_err(|e| Mcp(e.to_string()))?;
                            gw.submit_action(&sub)
                        })
                    }
                    #[cfg(unix)]
                    Endpoint::Remote { client, leaf } => {
                        let call = call.with_schema(client.policy().call_schema())?;
                        sign(active_chain, leaf, client.policy(), seq, now, call)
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
                    self.chains[chain_idx].seq = res.decision.next_seq.checked_add(1);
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
                match format_call_output(op_opt, out_bytes) {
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
    tools: Option<Arc<dyn McpToolProvider>>,
    phase: Phase,
}

impl<'a> MultiplexedMcpSession<'a> {
    pub fn local<E: Display>(
        config: &GatewayConfig<'a>,
        bindings: &[(CanonicalName, &Path, &Path)],
        load_key: impl Fn(&Path) -> Result<KeyPair, E>,
    ) -> Result<Self, RuntimeError> {
        Self::local_with_adapters(config, bindings, Vec::new(), load_key)
    }

    pub fn local_with_adapters<E: Display>(
        config: &GatewayConfig<'a>,
        bindings: &[(CanonicalName, &Path, &Path)],
        adapters: Vec<Arc<dyn ResourceAdapter>>,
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
        let gw =
            config.open_for_requests_with_adapters(false, adapters, &load_key, Startup::Caller)?;
        let epoch = gw.store().current_epoch()?;
        if epoch.policy().mode != EnforcementMode::Cooperative {
            return Err(RuntimeError::Conflict(
                "combined mcp-proxy holds leaf and gateway keys; enforced mode requires separate principals",
            ));
        }
        let principals = load_local_principals(&gw, epoch.policy(), bindings, &load_key)?;
        Ok(Self {
            endpoint: MultiplexedEndpoint::Local {
                gw: Box::new(gw),
                exports: config.exports,
                principals,
            },
            tools: None,
            phase: Phase::Uninitialized,
        })
    }

    /// Attach a domain-blind dynamic MCP tool provider (for non-filesystem adapters).
    pub fn with_tool_provider(mut self, provider: Arc<dyn McpToolProvider>) -> Self {
        self.tools = Some(provider);
        self
    }

    fn principal_suite(&self, principal: &CanonicalName) -> Option<SuiteId> {
        match &self.endpoint {
            MultiplexedEndpoint::Local { principals, .. } => {
                principals.get(principal).map(|s| s.leaf.suite())
            }
            #[cfg(unix)]
            MultiplexedEndpoint::Remote { principals } => {
                principals.get(principal).map(|s| s.leaf.suite())
            }
        }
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
            tools: None,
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
        let msg = match classify_multiplexed_line(raw_line, self.tools.as_deref(), |p| {
            self.principal_suite(p)
        }) {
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
                    concat!(
                        "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"capgate\",\"version\":\"",
                        env!("CARGO_PKG_VERSION"),
                        "\"}}"
                    ),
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
                let tools_json = render_tools_list_result(self.tools.as_deref(), true);
                write_rpc_result(out, &id, &tools_json)?;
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
                let op_opt = call.operation_opt();
                if op_opt.is_none() && self.tools.is_none() {
                    return write_rpc_error(out, &id, -32601, "unsupported non-filesystem tool");
                }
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
                            let call = call.with_schema(epoch.policy().call_schema())?;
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
                            .with_schema(slot.client.policy().call_schema())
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
                match format_call_output(op_opt, out_bytes) {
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

fn load_local_chains(
    gw: &Gateway,
    policy: &PolicyRecord,
    chain_paths: &[&Path],
    leaf: &KeyPair,
    start_seq: Option<u64>,
) -> Result<Vec<ChainSlot>, RuntimeError> {
    let mut seen_hops: BTreeSet<[u8; 64]> = BTreeSet::new();
    let mut chains = Vec::with_capacity(chain_paths.len());
    for &cp in chain_paths {
        let chain = DelegationChain::decode_exact(
            &read_bounded_regular_file(cp, MAX_INPUT_BYTES, "chain").map_err(Filesystem)?,
        )?;
        check_leaf(&chain, leaf)?;
        check_deployment(&chain, policy)?;
        if !seen_hops.insert(capgate_crypto::terminal_hop_digest(&chain)) {
            return Err(RuntimeError::Conflict(
                "duplicate leaf grant in mcp-proxy keyring",
            ));
        }
        let seq = match start_seq {
            Some(seq) => seq,
            None => gw.store().next_seq_for_chain(&chain, &leaf.kid())?,
        };
        chains.push(ChainSlot {
            chain,
            seq: Some(seq),
        });
    }
    Ok(chains)
}

fn load_local_principals<E: Display>(
    gw: &Gateway,
    policy: &PolicyRecord,
    bindings: &[(CanonicalName, &Path, &Path)],
    load_key: &impl Fn(&Path) -> Result<KeyPair, E>,
) -> Result<BTreeMap<CanonicalName, LocalPrincipalSlot>, RuntimeError> {
    let mut principals = BTreeMap::new();
    for (name, chain_path, leaf_path) in bindings {
        if principals.contains_key(name) {
            return Err(RuntimeError::Conflict(
                "duplicate principal name in multiplexed mcp-proxy",
            ));
        }
        let chain = DelegationChain::decode_exact(
            &read_bounded_regular_file(chain_path, MAX_INPUT_BYTES, "chain").map_err(Filesystem)?,
        )?;
        let leaf = load_key(leaf_path).map_err(|e| Filesystem(e.to_string()))?;
        check_leaf(&chain, &leaf)?;
        check_deployment(&chain, policy)?;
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
    Ok(principals)
}

fn classify_session_line(
    raw_line: &[u8],
    tools: Option<&dyn McpToolProvider>,
    suite: SuiteId,
) -> Result<McpMessage, (Option<RpcId>, JsonError)> {
    match tools {
        Some(provider) => {
            let f =
                |name: &str, args: &[(String, crate::JsonValue)], _p: Option<&CanonicalName>| {
                    provider.classify_call(suite, name, args)
                };
            classify_mcp_message_with_dynamic(raw_line, Some(&f))
        }
        None => classify_mcp_message_with_dynamic(raw_line, None),
    }
}

fn classify_multiplexed_line(
    raw_line: &[u8],
    tools: Option<&dyn McpToolProvider>,
    suite_for: impl Fn(&CanonicalName) -> Option<SuiteId>,
) -> Result<MultiplexedMcpMessage, (Option<RpcId>, JsonError)> {
    match tools {
        Some(provider) => {
            let f = |name: &str, args: &[(String, crate::JsonValue)], p: Option<&CanonicalName>| {
                let pname =
                    p.ok_or_else(|| JsonError::InvalidParams("missing string principal".into()))?;
                let suite = suite_for(pname).ok_or_else(|| {
                    JsonError::InvalidParams(format!("unknown principal: {}", pname.as_str()))
                })?;
                provider.classify_call(suite, name, args)
            };
            classify_multiplexed_mcp_message_with_dynamic(raw_line, Some(&f))
        }
        None => classify_multiplexed_mcp_message_with_dynamic(raw_line, None),
    }
}

fn render_tools_list_result(tools: Option<&dyn McpToolProvider>, multiplexed: bool) -> String {
    let mut entries: Vec<String> = if multiplexed {
        vec![
            r#"{"name":"read_file","inputSchema":{"type":"object","properties":{"principal":{"type":"string"},"path":{"type":"string"}},"required":["principal","path"],"additionalProperties":false}}"#.to_owned(),
            r#"{"name":"list_directory","inputSchema":{"type":"object","properties":{"principal":{"type":"string"},"path":{"type":"string"}},"required":["principal","path"],"additionalProperties":false}}"#.to_owned(),
            r#"{"name":"write_file","inputSchema":{"type":"object","properties":{"principal":{"type":"string"},"path":{"type":"string"},"content":{"type":"string"}},"required":["principal","path","content"],"additionalProperties":false}}"#.to_owned(),
        ]
    } else {
        vec![
            r#"{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}}"#.to_owned(),
            r#"{"name":"list_directory","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}}"#.to_owned(),
            r#"{"name":"write_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"],"additionalProperties":false}}"#.to_owned(),
        ]
    };
    if let Some(provider) = tools {
        entries.extend(provider.tool_list_json_entries(multiplexed));
    }
    format!("{{\"tools\":[{}]}}", entries.join(","))
}

fn format_call_output(op: Option<CallOperation>, bytes: &[u8]) -> Result<String, String> {
    match op {
        Some(fs_op) => format_tool_output(fs_op, bytes),
        None => core::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "adapter output is not valid UTF-8".to_owned()),
    }
}
