use capgate_crypto::{
    KeyPair, ValidatedEpoch, VerifyOptions, key_id, trust_digest, verify_log_from_genesis,
};
use capgate_protocol::{
    CanonicalName, DecisionKind, Deployment, EnforcementMode, MatchMode, ObjectId, PolicyRecord,
    ProfileId, Reader, ResourceScope, SCHEMA_VERSION, SuiteId, TrustBundle, TrustEntry, TrustRole,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, McpMessage, RpcId, StateStore, WorkspaceExecutor,
    classify_mcp_message,
};
use capgate_sdk::{
    GrantParams, attenuate_grant, load_public_key, load_secret_key, mint_root_grant,
    save_public_key, save_secret_key, sign_action_submission, sign_revoke_submission,
};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix_s() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock before UNIX epoch".into())
}

fn parse_flag(args: &[String], name: &str) -> Result<String, String> {
    for i in 0..args.len() {
        if args[i] == name {
            return args
                .get(i + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"));
        }
    }
    Err(format!("missing required flag {name}"))
}

fn opt_flag(args: &[String], name: &str) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("hex string must have even length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| format!("invalid hex byte at offset {i}"))?;
        out.push(b);
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_id(s: &str) -> Result<ObjectId, String> {
    let raw = parse_hex(s)?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| "object id must be exactly 16 bytes (32 hex chars)".to_string())?;
    ObjectId::from_bytes(arr).map_err(|e| e.to_string())
}

fn parse_suite(s: &str) -> Result<SuiteId, String> {
    match s {
        "hybrid" | "hybrid-ed25519-mldsa65" => Ok(SuiteId::HybridEd25519MlDsa65),
        "cnsa2" | "cnsa2-mldsa87" => Ok(SuiteId::Cnsa2MlDsa87),
        "ed25519" | "ed25519-compat" => Ok(SuiteId::Ed25519Compat),
        other => Err(format!("unknown suite: {other}")),
    }
}

fn parse_profile(s: &str) -> Result<ProfileId, String> {
    match s {
        "default" => Ok(ProfileId::Default),
        "cnsa2" => Ok(ProfileId::Cnsa2),
        "ed25519" | "ed25519-compat" => Ok(ProfileId::Ed25519Compat),
        other => Err(format!("unknown profile: {other}")),
    }
}

fn parse_mode(s: &str) -> Result<EnforcementMode, String> {
    match s {
        "enforced" => Ok(EnforcementMode::Enforced),
        "cooperative" => Ok(EnforcementMode::Cooperative),
        other => Err(format!("unknown mode: {other}")),
    }
}

fn parse_match_mode(s: &str) -> Result<MatchMode, String> {
    match s {
        "exact" => Ok(MatchMode::Exact),
        "prefix" | "subtree" => Ok(MatchMode::PrefixSubtree),
        other => Err(format!("unknown match mode: {other}")),
    }
}

fn parse_u64(s: &str, label: &str) -> Result<u64, String> {
    s.parse::<u64>()
        .map_err(|_| format!("invalid integer for {label}: {s}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args
        .first()
        .map(String::as_str)
        .ok_or("usage: capgate <keygen|provision|grant|attenuate|revoke|submit|submit-revoke|checkpoint|mcp-proxy|verify-receipt> [flags]")?;
    let rest = &args[1..];

    match cmd {
        "keygen" => {
            let suite = parse_suite(&parse_flag(rest, "--suite")?)?;
            let out_key = PathBuf::from(parse_flag(rest, "--out-key")?);
            let out_pub = PathBuf::from(parse_flag(rest, "--out-pub")?);
            let kp = KeyPair::generate(suite).map_err(|e| e.to_string())?;
            save_secret_key(&out_key, &kp).map_err(|e| e.to_string())?;
            save_public_key(&out_pub, &kp.public_key()).map_err(|e| e.to_string())?;
            println!("generated {:?} keypair kid={}", suite, to_hex(&kp.kid()));
            Ok(())
        }
        "provision" => {
            let audience = CanonicalName::parse(&parse_flag(rest, "--audience")?)
                .map_err(|e| e.to_string())?;
            let workspace = parse_id(&parse_flag(rest, "--workspace")?)?;
            let profile = parse_profile(&parse_flag(rest, "--profile")?)?;
            let mode = parse_mode(&parse_flag(rest, "--mode")?)?;
            let epoch_num = parse_u64(&parse_flag(rest, "--epoch")?, "--epoch")?;
            let ttl_limit = opt_flag(rest, "--ttl-limit")
                .map(|v| parse_u64(&v, "--ttl-limit"))
                .transpose()?
                .unwrap_or(86_400);
            let skew = opt_flag(rest, "--skew")
                .map(|v| parse_u64(&v, "--skew"))
                .transpose()?
                .unwrap_or(30);
            let root_pub = load_public_key(Path::new(&parse_flag(rest, "--root-pub")?))
                .map_err(|e| e.to_string())?;
            let gw_pub = load_public_key(Path::new(&parse_flag(rest, "--gateway-pub")?))
                .map_err(|e| e.to_string())?;
            let valid_from = parse_u64(&parse_flag(rest, "--valid-from")?, "--valid-from")?;
            let valid_until = parse_u64(&parse_flag(rest, "--valid-until")?, "--valid-until")?;
            let state_path = PathBuf::from(parse_flag(rest, "--state")?);

            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: root_pub,
                    valid_from,
                    valid_until,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: gw_pub,
                    valid_from,
                    valid_until,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle {
                epoch: epoch_num,
                entries,
            };
            let policy = PolicyRecord {
                deployment: Deployment {
                    audience,
                    workspace,
                },
                profile,
                mode,
                epoch: epoch_num,
                ttl_limit,
                skew,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(profile.commitment_suite(), &trust),
            };
            let validated = ValidatedEpoch::validate(policy, trust).map_err(|e| e.to_string())?;
            let _ = StateStore::provision(&state_path, &validated).map_err(|e| e.to_string())?;
            if let Some(p_out) = opt_flag(rest, "--out-policy") {
                std::fs::write(p_out, validated.policy_bytes()).map_err(|e| e.to_string())?;
            }
            if let Some(t_out) = opt_flag(rest, "--out-trust") {
                std::fs::write(t_out, validated.trust_bytes()).map_err(|e| e.to_string())?;
            }
            println!(
                "provisioned deployment epoch={epoch_num} policy_digest={}",
                to_hex(validated.policy_digest().as_bytes())
            );
            Ok(())
        }
        "grant" => {
            let root_key = load_secret_key(Path::new(&parse_flag(rest, "--root-key")?))
                .map_err(|e| e.to_string())?;
            let child_pub = load_public_key(Path::new(&parse_flag(rest, "--child-pub")?))
                .map_err(|e| e.to_string())?;
            let audience = CanonicalName::parse(&parse_flag(rest, "--audience")?)
                .map_err(|e| e.to_string())?;
            let workspace = parse_id(&parse_flag(rest, "--workspace")?)?;
            let mode = parse_match_mode(&parse_flag(rest, "--match")?)?;
            let scope = ResourceScope::parse_fs_cli(mode, &parse_flag(rest, "--scope")?)
                .map_err(|e| e.to_string())?;
            let mask = parse_u64(&parse_flag(rest, "--mask")?, "--mask")?;
            let can_delegate = has_flag(rest, "--can-delegate");
            let not_before = parse_u64(&parse_flag(rest, "--not-before")?, "--not-before")?;
            let exp = parse_u64(&parse_flag(rest, "--exp")?, "--exp")?;
            let out = PathBuf::from(parse_flag(rest, "--out")?);
            let bytes = mint_root_grant(
                &root_key,
                &child_pub,
                Deployment {
                    audience,
                    workspace,
                },
                GrantParams {
                    scope,
                    mask,
                    can_delegate,
                    not_before,
                    exp,
                },
            )
            .map_err(|e| e.to_string())?;
            std::fs::write(&out, bytes).map_err(|e| e.to_string())?;
            Ok(())
        }
        "attenuate" => {
            let parent_key = load_secret_key(Path::new(&parse_flag(rest, "--parent-key")?))
                .map_err(|e| e.to_string())?;
            let parent_chain =
                std::fs::read(parse_flag(rest, "--parent-chain")?).map_err(|e| e.to_string())?;
            let child_pub = load_public_key(Path::new(&parse_flag(rest, "--child-pub")?))
                .map_err(|e| e.to_string())?;
            let mode = parse_match_mode(&parse_flag(rest, "--match")?)?;
            let scope = ResourceScope::parse_fs_cli(mode, &parse_flag(rest, "--scope")?)
                .map_err(|e| e.to_string())?;
            let mask = parse_u64(&parse_flag(rest, "--mask")?, "--mask")?;
            let can_delegate = has_flag(rest, "--can-delegate");
            let not_before = parse_u64(&parse_flag(rest, "--not-before")?, "--not-before")?;
            let exp = parse_u64(&parse_flag(rest, "--exp")?, "--exp")?;
            let out = PathBuf::from(parse_flag(rest, "--out")?);
            let bytes = attenuate_grant(
                &parent_key,
                &parent_chain,
                &child_pub,
                GrantParams {
                    scope,
                    mask,
                    can_delegate,
                    not_before,
                    exp,
                },
            )
            .map_err(|e| e.to_string())?;
            std::fs::write(&out, bytes).map_err(|e| e.to_string())?;
            Ok(())
        }
        "revoke" => {
            let issuer = load_secret_key(Path::new(&parse_flag(rest, "--issuer-key")?))
                .map_err(|e| e.to_string())?;
            let chain_bytes =
                std::fs::read(parse_flag(rest, "--target-chain")?).map_err(|e| e.to_string())?;
            let index = parse_u64(&parse_flag(rest, "--index")?, "--index")? as u8;
            let policy_bytes =
                std::fs::read(parse_flag(rest, "--policy")?).map_err(|e| e.to_string())?;
            let policy = PolicyRecord::decode_exact(&policy_bytes).map_err(|e| e.to_string())?;
            let issued_at = opt_flag(rest, "--issued-at")
                .map(|v| parse_u64(&v, "--issued-at"))
                .transpose()?
                .unwrap_or(now_unix_s()?);
            let out = PathBuf::from(parse_flag(rest, "--out")?);
            let bytes = sign_revoke_submission(&chain_bytes, index, &issuer, &policy, issued_at)
                .map_err(|e| e.to_string())?;
            std::fs::write(out, bytes).map_err(|e| e.to_string())?;
            Ok(())
        }
        "sign-action" => {
            let chain_bytes =
                std::fs::read(parse_flag(rest, "--chain")?).map_err(|e| e.to_string())?;
            let leaf = load_secret_key(Path::new(&parse_flag(rest, "--leaf-key")?))
                .map_err(|e| e.to_string())?;
            let policy_bytes =
                std::fs::read(parse_flag(rest, "--policy")?).map_err(|e| e.to_string())?;
            let policy = PolicyRecord::decode_exact(&policy_bytes).map_err(|e| e.to_string())?;
            let seq = parse_u64(&parse_flag(rest, "--seq")?, "--seq")?;
            let issued_at = opt_flag(rest, "--issued-at")
                .map(|v| parse_u64(&v, "--issued-at"))
                .transpose()?
                .unwrap_or(now_unix_s()?);
            let tool = parse_flag(rest, "--tool")?;
            let op = capgate_protocol::CallOperation::from_tool_name(&tool)
                .ok_or_else(|| format!("unknown tool: {tool}"))?;
            let resource =
                ResourceScope::parse_fs_cli(MatchMode::Exact, &parse_flag(rest, "--path")?)
                    .map_err(|e| e.to_string())?;
            let content = opt_flag(rest, "--content")
                .map(|s| s.into_bytes())
                .unwrap_or_default();
            let call = capgate_protocol::ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: op,
                resource,
                content,
            };
            let out = PathBuf::from(parse_flag(rest, "--out")?);
            let bytes = sign_action_submission(&chain_bytes, &leaf, &policy, seq, issued_at, call)
                .map_err(|e| e.to_string())?;
            std::fs::write(out, bytes).map_err(|e| e.to_string())?;
            Ok(())
        }
        "submit" | "submit-revoke" | "checkpoint" => {
            let mut gw = open_gateway(rest)?;
            match cmd {
                "submit" => {
                    let sub_bytes = std::fs::read(parse_flag(rest, "--submission")?)
                        .map_err(|e| e.to_string())?;
                    let res = gw.submit_action(&sub_bytes).map_err(|e| e.to_string())?;
                    maybe_export(&mut gw, rest)?;
                    println!(
                        "decision={:?} reason={:?} replayed={} outcome={:?} receipt_id={}",
                        res.decision.decision,
                        res.decision.reason,
                        res.replayed,
                        res.outcome,
                        to_hex(res.auth_receipt_id.as_bytes())
                    );
                    if res.decision.decision != DecisionKind::Allow {
                        return Err(format!("denied: {:?}", res.decision.reason));
                    }
                    Ok(())
                }
                "submit-revoke" => {
                    let rev_bytes = std::fs::read(parse_flag(rest, "--revocation")?)
                        .map_err(|e| e.to_string())?;
                    let res = gw.submit_revoke(&rev_bytes).map_err(|e| e.to_string())?;
                    maybe_export(&mut gw, rest)?;
                    println!(
                        "decision={:?} reason={:?} replayed={} receipt_id={}",
                        res.decision.decision,
                        res.decision.reason,
                        res.replayed,
                        to_hex(res.auth_receipt_id.as_bytes())
                    );
                    Ok(())
                }
                "checkpoint" => {
                    let (idx, hash) = gw.append_checkpoint().map_err(|e| e.to_string())?;
                    maybe_export(&mut gw, rest)?;
                    let anchor_str = format!("{idx} {}\n", to_hex(&hash));
                    if let Some(out) = opt_flag(rest, "--out-anchor") {
                        std::fs::write(out, &anchor_str).map_err(|e| e.to_string())?;
                    }
                    print!("{anchor_str}");
                    Ok(())
                }
                _ => unreachable!(),
            }
        }
        "mcp-proxy" => {
            let mut gw = open_gateway(rest)?;
            let chain_bytes =
                std::fs::read(parse_flag(rest, "--chain")?).map_err(|e| e.to_string())?;
            let leaf = load_secret_key(Path::new(&parse_flag(rest, "--leaf-key")?))
                .map_err(|e| e.to_string())?;
            let mut seq = opt_flag(rest, "--start-seq")
                .map(|v| parse_u64(&v, "--start-seq"))
                .transpose()?
                .unwrap_or(1);

            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            for line in stdin.lock().lines() {
                let line = line.map_err(|e| e.to_string())?;
                if line.trim().is_empty() {
                    continue;
                }
                let msg = match classify_mcp_message(line.as_bytes()) {
                    Ok(m) => m,
                    Err(e) => {
                        writeln!(
                            out,
                            "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32600,\"message\":\"{}\"}}}}",
                            e
                        )
                        .map_err(|io| io.to_string())?;
                        out.flush().map_err(|io| io.to_string())?;
                        continue;
                    }
                };
                match msg {
                    McpMessage::InitializedNotification | McpMessage::IgnoredNotification => {}
                    McpMessage::Initialize { id } => {
                        write_rpc_result(
                            &mut out,
                            &id,
                            "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"capgate\",\"version\":\"0.1.0\"}}",
                        )?;
                    }
                    McpMessage::Ping { id } => {
                        write_rpc_result(&mut out, &id, "{}")?;
                    }
                    McpMessage::ToolsList { id } => {
                        write_rpc_result(
                            &mut out,
                            &id,
                            "{\"tools\":[{\"name\":\"read_file\"},{\"name\":\"list_directory\"},{\"name\":\"write_file\"}]}",
                        )?;
                    }
                    McpMessage::ToolsCall { id, call } => {
                        let epoch = gw.store().current_epoch().map_err(|e| e.to_string())?;
                        let now = now_unix_s()?;
                        let sub = sign_action_submission(
                            &chain_bytes,
                            &leaf,
                            epoch.policy(),
                            seq,
                            now,
                            call,
                        )
                        .map_err(|e| e.to_string())?;
                        match gw.submit_action(&sub) {
                            Ok(res) if res.decision.decision == DecisionKind::Allow => {
                                seq += 1;
                                maybe_export(&mut gw, rest)?;
                                let text =
                                    String::from_utf8_lossy(res.output.as_deref().unwrap_or(&[]));
                                let escaped = json_str(&text);
                                write_rpc_result(
                                    &mut out,
                                    &id,
                                    &format!(
                                        "{{\"content\":[{{\"type\":\"text\",\"text\":{escaped}}}]}}"
                                    ),
                                )?;
                            }
                            Ok(res) => {
                                maybe_export(&mut gw, rest)?;
                                write_rpc_error(
                                    &mut out,
                                    &id,
                                    -32001,
                                    &format!("denied: {:?}", res.decision.reason),
                                )?;
                            }
                            Err(e) => {
                                write_rpc_error(&mut out, &id, -32002, &e.to_string())?;
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        "verify-receipt" => {
            let jsonl_path = PathBuf::from(parse_flag(rest, "--jsonl")?);
            let sidecar_path = PathBuf::from(parse_flag(rest, "--sidecar")?);
            let audience = CanonicalName::parse(&parse_flag(rest, "--audience")?)
                .map_err(|e| e.to_string())?;
            let workspace = parse_id(&parse_flag(rest, "--workspace")?)?;
            let deployment = Deployment {
                audience,
                workspace,
            };
            let jsonl = std::fs::read_to_string(&jsonl_path).map_err(|e| e.to_string())?;
            let mut records = Vec::new();
            for line in jsonl.lines() {
                let hex = line
                    .strip_prefix("{\"record\":\"")
                    .and_then(|s| s.strip_suffix("\"}"))
                    .ok_or("invalid canonical JSONL line")?;
                records.push(parse_hex(hex)?);
            }
            let sidecar = std::fs::read(&sidecar_path).map_err(|e| e.to_string())?;
            let mut r = Reader::new(&sidecar);
            let mut history = BTreeMap::new();
            while r.remaining() > 0 {
                let p_bytes = r
                    .read_blob(4096, "sidecar.policy")
                    .map_err(|e| e.to_string())?;
                let t_bytes = r
                    .read_blob(131_072, "sidecar.trust")
                    .map_err(|e| e.to_string())?;
                let p = PolicyRecord::decode_exact(p_bytes).map_err(|e| e.to_string())?;
                let t = TrustBundle::decode_exact(t_bytes).map_err(|e| e.to_string())?;
                let ep = ValidatedEpoch::validate(p, t).map_err(|e| e.to_string())?;
                if history.insert(ep.policy().epoch, ep).is_some() {
                    return Err("duplicate epoch in sidecar".into());
                }
            }
            let mut opts = VerifyOptions {
                strict_verdict: has_flag(rest, "--strict-verdict"),
                require_anchor: has_flag(rest, "--require-anchor"),
                require_final_anchor: has_flag(rest, "--require-final-anchor"),
                ..Default::default()
            };
            if let Some(anchor_path) = opt_flag(rest, "--anchor") {
                let text = std::fs::read_to_string(anchor_path).map_err(|e| e.to_string())?;
                let mut parts = text.split_whitespace();
                let idx = parse_u64(parts.next().ok_or("empty anchor")?, "anchor index")?;
                let hash_raw = parse_hex(parts.next().ok_or("missing anchor hash")?)?;
                let hash: [u8; 64] = hash_raw
                    .try_into()
                    .map_err(|_| "anchor hash must be 64 bytes".to_string())?;
                opts.expected_checkpoint_index = Some(idx);
                opts.expected_checkpoint_hash = Some(hash);
            }
            let report = verify_log_from_genesis(&records, &deployment, &history, &opts)
                .map_err(|e| e.to_string())?;
            println!(
                "VERIFIED records={} allowed={} denied={} revoked={} succeeded={} failed={} not_executed={} unknown={} checkpoints={} anchored={} unanchored_suffix={} head={}",
                report.record_count,
                report.allowed_count,
                report.denied_count,
                report.revoked_count,
                report.succeeded_count,
                report.failed_count,
                report.not_executed_count,
                report.unknown_count,
                report.checkpoints_verified,
                report.anchored,
                report.unanchored_suffix_records,
                to_hex(&report.head_hash)
            );
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn open_gateway(args: &[String]) -> Result<Gateway, String> {
    let audience =
        CanonicalName::parse(&parse_flag(args, "--audience")?).map_err(|e| e.to_string())?;
    let workspace = parse_id(&parse_flag(args, "--workspace")?)?;
    let state_path = PathBuf::from(parse_flag(args, "--state")?);
    let gw_key = load_secret_key(Path::new(&parse_flag(args, "--gateway-key")?))
        .map_err(|e| e.to_string())?;
    let ws_dir = PathBuf::from(parse_flag(args, "--workspace-dir")?);
    let store = StateStore::open_existing(
        &state_path,
        &Deployment {
            audience,
            workspace,
        },
    )
    .map_err(|e| e.to_string())?;
    let epoch = store.current_epoch().map_err(|e| e.to_string())?;
    let hwm = store.clock_high_water().map_err(|e| e.to_string())?;
    let executor = WorkspaceExecutor::open(&ws_dir, epoch.policy().mode, "local")
        .map_err(|e| e.to_string())?;
    let clock = AnchoredClock::from_system_checked(hwm).map_err(|e| e.to_string())?;
    Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        executor,
        clock,
    )
    .map_err(|e| e.to_string())
}

fn maybe_export(gw: &mut Gateway, args: &[String]) -> Result<(), String> {
    if let (Some(jsonl), Some(sidecar)) = (
        opt_flag(args, "--export-jsonl"),
        opt_flag(args, "--export-sidecar"),
    ) {
        gw.export_bundle(Path::new(&jsonl), Path::new(&sidecar))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn rpc_id_json(id: &RpcId) -> String {
    match id {
        RpcId::Str(s) => json_str(s),
        RpcId::Int(n) => n.to_string(),
    }
}

fn write_rpc_result(out: &mut impl Write, id: &RpcId, result_json: &str) -> Result<(), String> {
    writeln!(
        out,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result_json}}}",
        rpc_id_json(id)
    )
    .map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn write_rpc_error(out: &mut impl Write, id: &RpcId, code: i32, msg: &str) -> Result<(), String> {
    writeln!(
        out,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        rpc_id_json(id),
        json_str(msg)
    )
    .map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}
