use super::CliResult;
use super::args::{ParsedArgs, parse_scope_for_ns};
use super::format::format_shell_command;
use super::home::{
    DeploymentHome, reject_home_conflicts, resolve_gateway_paths, write_private_file,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM,
    PolicyRecord, ReadSlice, ReasonCode, RequestKind, ResourceScope, SCHEMA_VERSION_V2,
    TypedToolCall, parse_lower_hex, to_hex,
};
use capgate_runtime::{
    ActionResult, Artifact, McpSession, MultiplexedMcpSession, MultiplexedPrincipal,
    PublishedSubmission, RuntimeError, StateStore,
};
use capgate_sdk::{
    build_adapter_call_v2, load_public_key, load_secret_key, read_input, sign_typed_action,
};
use std::io::Write;
use std::path::Path;

struct CallHintCtx<'a> {
    home: Option<&'a DeploymentHome>,
    chain_path: Option<&'a Path>,
    leaf_key_path: Option<&'a Path>,
    namespace: Option<&'a str>,
    scope_path: Option<&'a str>,
    tool: Option<&'a str>,
    op_bit: Option<&'a str>,
}

fn build_access_request_hint(ctx: &CallHintCtx<'_>) -> Option<String> {
    let home = ctx.home?;
    let chain = ctx.chain_path?;
    let leaf = ctx.leaf_key_path?;
    let scope = ctx.scope_path?;
    let mut argv = vec![
        "capgate".to_owned(),
        "access".to_owned(),
        "request".to_owned(),
        "--home".to_owned(),
        home.root().display().to_string(),
    ];
    argv.extend([
        "--session-chain".to_owned(),
        chain.display().to_string(),
        "--leaf-key".to_owned(),
        leaf.display().to_string(),
    ]);
    if let Some(ns) = ctx.namespace {
        argv.push("--namespace".to_owned());
        argv.push(ns.to_owned());
    }
    argv.extend(["--scope".to_owned(), scope.to_owned()]);
    if let Some(tool) = ctx.tool {
        argv.extend(["--ops".to_owned(), tool.to_owned()]);
    } else if let Some(bit_s) = ctx.op_bit
        && let Ok(bit) = bit_s.parse::<u32>()
        && bit < 64
    {
        argv.extend(["--mask".to_owned(), (1u64 << bit).to_string()]);
    } else {
        return None;
    }
    argv.extend(["--duration".to_owned(), "15m".to_owned()]);
    Some(format_shell_command(&argv))
}

fn build_audit_explain_hint(home: Option<&DeploymentHome>, receipt_hex: &str) -> String {
    match home {
        Some(h) => format_shell_command(&[
            "capgate".to_owned(),
            "audit".to_owned(),
            "explain".to_owned(),
            "--home".to_owned(),
            h.root().display().to_string(),
            "--receipt".to_owned(),
            receipt_hex.to_owned(),
        ]),
        None => "capgate audit explain --help --verbose".to_owned(),
    }
}

fn denial_hint(
    reason: ReasonCode,
    outcome: Option<ExecOutcome>,
    receipt_hex: &str,
    ctx: Option<&CallHintCtx<'_>>,
) -> Option<String> {
    let home = ctx.and_then(|c| c.home);
    if outcome == Some(ExecOutcome::PreconditionFailed) {
        return Some(build_audit_explain_hint(home, receipt_hex));
    }
    match reason {
        ReasonCode::ResourceDenied | ReasonCode::CapDenied => ctx
            .and_then(build_access_request_hint)
            .or_else(|| Some(build_audit_explain_hint(home, receipt_hex))),
        ReasonCode::Expired | ReasonCode::NotYetValid => {
            Some("capgate grant --help --verbose".to_owned())
        }
        ReasonCode::Revoked | ReasonCode::QuotaExceeded | ReasonCode::Escalation => {
            Some(build_audit_explain_hint(home, receipt_hex))
        }
        ReasonCode::Replay => Some("capgate call --help --verbose".to_owned()),
        _ => None,
    }
}

fn print_receipt(
    kind: RequestKind,
    res: &ActionResult,
    as_json: bool,
    hint_ctx: Option<&CallHintCtx<'_>>,
) -> CliResult<()> {
    let receipt_hex = to_hex(res.auth_receipt_id.as_bytes());
    let hint = if res.decision.decision == DecisionKind::Deny
        || res.outcome == Some(ExecOutcome::PreconditionFailed)
    {
        denial_hint(res.decision.reason, res.outcome, &receipt_hex, hint_ctx)
    } else {
        None
    };
    let line = format_receipt_line(kind, res, &receipt_hex, hint.as_deref(), as_json);
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("stdout write failed: {e}"))?;
    if !as_json && let Some(h) = hint {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "hint: {h}");
        let _ = stderr.flush();
    }
    Ok(())
}

fn format_receipt_line(
    kind: RequestKind,
    res: &ActionResult,
    receipt_hex: &str,
    hint: Option<&str>,
    as_json: bool,
) -> String {
    if as_json {
        return match kind {
            RequestKind::Action => serde_json::json!({
                "decision": format!("{:?}", res.decision.decision),
                "reason": format!("{:?}", res.decision.reason),
                "replayed": res.replayed,
                "outcome": res.outcome.map(|o| format!("{o:?}")),
                "receipt_id": receipt_hex,
                "hint": hint,
            })
            .to_string(),
            RequestKind::Revoke => serde_json::json!({
                "decision": format!("{:?}", res.decision.decision),
                "reason": format!("{:?}", res.decision.reason),
                "replayed": res.replayed,
                "receipt_id": receipt_hex,
            })
            .to_string(),
        };
    }
    match kind {
        RequestKind::Action => format!(
            "decision={:?} reason={:?} replayed={} outcome={:?} receipt_id={receipt_hex}",
            res.decision.decision, res.decision.reason, res.replayed, res.outcome,
        ),
        RequestKind::Revoke => format!(
            "decision={:?} reason={:?} replayed={} receipt_id={receipt_hex}",
            res.decision.decision, res.decision.reason, res.replayed,
        ),
    }
}

const CALL_VALUE_FLAGS: &[&str] = &[
    "--home",
    "--audience",
    "--workspace",
    "--state",
    "--gateway-key",
    "--workspace-dir",
    "--export-jsonl",
    "--export-sidecar",
    "--socket",
    "--gateway-pub",
    "--chain",
    "--leaf-key",
    "--policy",
    "--issued-at",
    "--namespace",
    "--tool",
    "--op-bit",
    "--path",
    "--content",
    "--body-file",
    "--expected-pre-state",
    "--offset",
    "--max-bytes",
    "--connector",
    "--op",
    "--fields-json",
];

/// One-shot sign-and-submit command (`Spec 0029 §4.5`): queries `next_seq`, signs in memory,
/// and submits exactly once with zero automatic retries.
pub(super) fn call(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        rest,
        CALL_VALUE_FLAGS,
        &["--field"],
        &["--allow-denied-receipt", "--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    reject_home_conflicts(&p, &["--policy"])?;
    let policy_opt = match home.as_ref() {
        Some(h) => Some(h.policy_path()),
        None => p.opt_path("--policy").map(Path::to_path_buf),
    };
    let (chain_bytes, leaf, policy, typed_call) = if p.opt("--connector").is_some() {
        super::connector::build_cli_connector_call(&p, home.as_ref(), policy_opt.as_deref())?
    } else {
        parse_cli_action_inputs(&p, policy_opt.as_deref())?
    };
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_bytes)?;
    let issued_at = p.issued_at()?;
    let allow_denied = p.has("--allow-denied-receipt");
    let as_json = p.has("--json");
    let ctx = CallExecCtx {
        p: &p,
        home: home.as_ref(),
        chain: &chain,
        leaf: &leaf,
        policy: &policy,
        issued_at,
        allow_denied,
        as_json,
    };
    if p.opt("--socket").is_some() {
        return call_via_socket(&ctx, typed_call);
    }
    call_via_local(&ctx, typed_call)
}

struct CallExecCtx<'a> {
    p: &'a ParsedArgs,
    home: Option<&'a DeploymentHome>,
    chain: &'a capgate_protocol::DelegationChain,
    leaf: &'a capgate_sdk::KeyPair,
    policy: &'a PolicyRecord,
    issued_at: u64,
    allow_denied: bool,
    as_json: bool,
}

#[cfg(unix)]
fn call_via_socket(ctx: &CallExecCtx<'_>, typed_call: TypedToolCall) -> CliResult<()> {
    ctx.p.remote()?;
    let gw_pub_path = match (ctx.p.opt_path("--gateway-pub"), ctx.home) {
        (Some(gp), _) => gp.to_path_buf(),
        (None, Some(h)) => h.gateway_pub_path(),
        (None, None) => return Err("--socket requires --gateway-pub PATH (or --home)".into()),
    };
    let gateway_pub = load_public_key(&gw_pub_path)?;
    let mut client =
        capgate_runtime::GatewayClient::connect(ctx.p.path("--socket")?, &gateway_pub, ctx.leaf)?;
    let seq = client.next_seq(ctx.chain.raw())?;
    let signed = sign_typed_action(
        ctx.chain,
        ctx.leaf,
        ctx.policy,
        seq,
        ctx.issued_at,
        typed_call,
    )?;
    let hint_ctx = CallHintCtx {
        home: ctx.home,
        chain_path: ctx.p.opt_path("--chain"),
        leaf_key_path: ctx.p.opt_path("--leaf-key"),
        namespace: ctx.p.opt("--namespace"),
        scope_path: ctx.p.opt("--path"),
        tool: ctx.p.opt("--tool"),
        op_bit: ctx.p.opt("--op-bit"),
    };
    let report = client.submit_action_report(&signed)?;
    let printed = print_receipt(
        RequestKind::Action,
        &report.receipt,
        ctx.as_json,
        Some(&hint_ctx),
    );
    finish_submission(
        RequestKind::Action,
        report,
        Ok(()),
        printed,
        ctx.allow_denied,
    )
}

#[cfg(not(unix))]
fn call_via_socket(_ctx: &CallExecCtx<'_>, _typed_call: TypedToolCall) -> CliResult<()> {
    Err("remote --socket call requires Unix".into())
}

fn call_via_local(ctx: &CallExecCtx<'_>, typed_call: TypedToolCall) -> CliResult<()> {
    let owned = resolve_gateway_paths(ctx.p, ctx.home)?;
    let store = StateStore::open_existing(&owned.state, &owned.deployment)?;
    let seq = store.next_seq_for_stream(ctx.chain.raw(), &ctx.leaf.kid())?;
    drop(store);
    let signed = sign_typed_action(
        ctx.chain,
        ctx.leaf,
        ctx.policy,
        seq,
        ctx.issued_at,
        typed_call,
    )?;
    let dir = ctx
        .home
        .map(|h| h.root().to_path_buf())
        .unwrap_or_else(std::env::temp_dir);
    let nonce = capgate_runtime::random_object_id()?;
    let tmp_path = dir.join(format!(".capgate-call-{}.bin", to_hex(nonce.as_bytes())));
    write_private_file(&tmp_path, &signed)?;
    let hint_ctx = CallHintCtx {
        home: ctx.home,
        chain_path: ctx.p.opt_path("--chain"),
        leaf_key_path: ctx.p.opt_path("--leaf-key"),
        namespace: ctx.p.opt("--namespace"),
        scope_path: ctx.p.opt("--path"),
        tool: ctx.p.opt("--tool"),
        op_bit: ctx.p.opt("--op-bit"),
    };
    let mut printed = Ok(());
    let adapters = super::connector::load_home_connector_adapters(ctx.home)?;
    let submit_res = owned.as_config().submit_file_with_adapters(
        false,
        RequestKind::Action,
        &tmp_path,
        adapters,
        load_secret_key,
        |receipt| {
            printed = print_receipt(RequestKind::Action, receipt, ctx.as_json, Some(&hint_ctx));
        },
    );
    let _ = std::fs::remove_file(&tmp_path);
    let report = submit_res?;
    finish_submission(
        RequestKind::Action,
        PublishedSubmission {
            receipt: report.receipt,
            export: report.export,
        },
        report.checkpoint,
        printed,
        ctx.allow_denied,
    )
}

fn parse_cli_action_inputs(
    p: &ParsedArgs,
    policy_opt: Option<&Path>,
) -> CliResult<(Vec<u8>, capgate_sdk::KeyPair, PolicyRecord, TypedToolCall)> {
    let offset = p.opt_number("--offset")?;
    let max_bytes: Option<u32> = p
        .opt_number("--max-bytes")?
        .map(|n| u32::try_from(n).map_err(|_| "--max-bytes exceeds u32::MAX"))
        .transpose()?;
    let use_adapter_v2 = p.opt("--namespace").is_some()
        || p.opt("--op-bit").is_some()
        || p.opt("--expected-pre-state").is_some()
        || p.opt("--body-file").is_some();
    if use_adapter_v2 {
        build_cli_adapter_v2_call(p, policy_opt, offset, max_bytes)
    } else {
        build_cli_legacy_call(p, policy_opt, offset, max_bytes)
    }
}

pub(super) fn submit(rest: &[String], kind: RequestKind) -> CliResult<()> {
    let (input, principal, bool_flags): (&str, &str, &[&str]) = match kind {
        RequestKind::Action => (
            "--submission",
            "--leaf-key",
            &["--allow-denied-receipt", "--json", "--verify-from-genesis"],
        ),
        RequestKind::Revoke => (
            "--revocation",
            "--issuer-key",
            &["--json", "--verify-from-genesis"],
        ),
    };
    let p = ParsedArgs::parse(
        rest,
        &[
            "--home",
            "--audience",
            "--workspace",
            "--state",
            "--gateway-key",
            "--workspace-dir",
            input,
            "--export-jsonl",
            "--export-sidecar",
            "--socket",
            "--gateway-pub",
            principal,
        ],
        bool_flags,
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let allow_denied = p.has("--allow-denied-receipt");
    let as_json = p.has("--json");
    let submit_hint_ctx = CallHintCtx {
        home: home.as_ref(),
        chain_path: None,
        leaf_key_path: None,
        namespace: None,
        scope_path: None,
        tool: None,
        op_bit: None,
    };
    let (report, checkpoint, printed) = if p.opt("--socket").is_some() {
        #[cfg(not(unix))]
        return Err("remote --socket submission requires Unix".into());
        #[cfg(unix)]
        {
            p.remote()?;
            let bytes = read_input(p.path(input)?)?;
            let gw_pub_path = match (p.opt_path("--gateway-pub"), home.as_ref()) {
                (Some(gp), _) => gp.to_path_buf(),
                (None, Some(h)) => h.gateway_pub_path(),
                (None, None) => {
                    return Err("--socket requires --gateway-pub PATH (or --home)".into());
                }
            };
            let gateway = load_public_key(&gw_pub_path)?;
            let key = load_secret_key(p.path(principal)?)?;
            let mut client =
                capgate_runtime::GatewayClient::connect(p.path("--socket")?, &gateway, &key)?;
            let report = match kind {
                RequestKind::Action => client.submit_action_report(&bytes)?,
                RequestKind::Revoke => client.submit_revoke_report(&bytes)?,
            };
            let printed = print_receipt(kind, &report.receipt, as_json, Some(&submit_hint_ctx));
            (report, Ok(()), printed)
        }
    } else {
        for flag in ["--gateway-pub", principal] {
            if p.opt(flag).is_some() {
                return Err(format!("{flag} requires --socket").into());
            }
        }
        let owned = resolve_gateway_paths(&p, home.as_ref())?;
        let mut printed = Ok(());
        let report = owned.as_config().submit_file_with_genesis_check(
            p.has("--verify-from-genesis"),
            kind,
            p.path(input)?,
            load_secret_key,
            |receipt| printed = print_receipt(kind, receipt, as_json, Some(&submit_hint_ctx)),
        )?;
        (
            PublishedSubmission {
                receipt: report.receipt,
                export: report.export,
            },
            report.checkpoint,
            printed,
        )
    };
    finish_submission(kind, report, checkpoint, printed, allow_denied)
}

// The one-shot observer prints before publication. A remote caller receives the
// same receipt after publication. Preserve all independent post-commit failures.
fn finish_submission(
    kind: RequestKind,
    report: PublishedSubmission,
    checkpoint: Result<(), RuntimeError>,
    printed: CliResult<()>,
    allow_denied: bool,
) -> CliResult<()> {
    let res = report.receipt;
    let mut errors = Vec::new();
    if let Err(e) = report.export {
        errors.push(format!("export failed: {e}"));
    }
    if let Err(e) = checkpoint {
        errors.push(format!("checkpoint failed: {e}"));
    }
    if let Err(e) = printed {
        errors.push(e.to_string());
    }
    if !errors.is_empty() {
        return Err(format!(
            "committed receipt_id={} but {}",
            to_hex(res.auth_receipt_id.as_bytes()),
            errors.join(", ")
        )
        .into());
    }
    if kind == RequestKind::Action {
        if res.decision.decision != DecisionKind::Allow {
            if allow_denied
                && res.decision.decision == DecisionKind::Deny
                && res.decision.reason != ReasonCode::Malformed
                && res.outcome.is_none()
            {
                return Ok(());
            }
            return Err(format!("denied: {:?}", res.decision.reason).into());
        }
        if res.replayed {
            return Err("replayed exact ALLOW receipt without re-executing".into());
        }
        if res.outcome != Some(ExecOutcome::Succeeded) {
            return Err(format!("execution failed: {:?}", res.outcome).into());
        }
    }
    Ok(())
}

pub(super) fn sign_action(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--chain",
            "--leaf-key",
            "--policy",
            "--seq",
            "--issued-at",
            "--namespace",
            "--tool",
            "--op-bit",
            "--path",
            "--content",
            "--body-file",
            "--expected-pre-state",
            "--offset",
            "--max-bytes",
            "--out",
        ],
        &[],
    )?;

    let seq = p.number("--seq")?;
    let issued_at = p.issued_at()?;
    let (chain_bytes, leaf, policy, call) = parse_cli_action_inputs(&p, p.opt_path("--policy"))?;
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_bytes)?;
    let bytes = sign_typed_action(&chain, &leaf, &policy, seq, issued_at, call)?;

    let mut protected_inputs = vec!["--chain", "--leaf-key", "--policy"];
    if p.opt("--body-file").is_some() {
        protected_inputs.push("--body-file");
    }
    p.write(Artifact::Submission(&bytes), &protected_inputs)
}

fn build_cli_adapter_v2_call(
    p: &ParsedArgs,
    policy_opt: Option<&Path>,
    offset: Option<u64>,
    max_bytes: Option<u32>,
) -> CliResult<(Vec<u8>, capgate_sdk::KeyPair, PolicyRecord, TypedToolCall)> {
    let ns_u64 = p
        .opt_number("--namespace")?
        .unwrap_or(u64::from(NAMESPACE_FILESYSTEM));
    let namespace_id = u16::try_from(ns_u64)
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("--namespace must be in 1..=65535 (got {ns_u64})"))?;
    let op_bit = parse_cli_v2_op_bit(p, namespace_id)?;
    let target = parse_scope_for_ns(namespace_id, MatchMode::Exact, p.req("--path")?)?;
    let expected_pre_state = parse_cli_expected_pre_state(p.opt("--expected-pre-state"))?;
    let adapter_body = load_cli_v2_adapter_body(p, offset, max_bytes)?;
    let chain_bytes = read_input(p.path("--chain")?)?;
    let leaf = load_secret_key(p.path("--leaf-key")?)?;
    let policy_path = policy_opt.ok_or("missing required flag --policy")?;
    let policy = PolicyRecord::decode_exact(&read_input(policy_path)?)?;
    if policy.schema < SCHEMA_VERSION_V2 {
        return Err("schema-v2 adapter action flags require policy schema >= 2".into());
    }
    let call = build_adapter_call_v2(
        leaf.suite(),
        namespace_id,
        op_bit,
        target,
        expected_pre_state,
        adapter_body,
    )?;
    Ok((chain_bytes, leaf, policy, call))
}

fn parse_cli_v2_op_bit(p: &ParsedArgs, namespace_id: u16) -> CliResult<u8> {
    match (p.opt("--op-bit"), p.opt("--tool")) {
        (Some(_), Some(_)) => Err("specify either --op-bit or --tool, not both".into()),
        (Some(_), None) => {
            let raw = p.number("--op-bit")?;
            Ok(u8::try_from(raw)
                .ok()
                .filter(|&b| b < 64)
                .ok_or_else(|| format!("--op-bit out of range (0..=63): {raw}"))?)
        }
        (None, Some(tool)) => {
            if namespace_id != NAMESPACE_FILESYSTEM {
                return Err("--tool applies only to --namespace 1; use --op-bit".into());
            }
            Ok(
                match CallOperation::from_tool_name(tool)
                    .ok_or_else(|| format!("unknown tool: {tool}"))?
                {
                    CallOperation::ReadFile => 0,
                    CallOperation::ListDirectory => 1,
                    CallOperation::WriteFile => 2,
                },
            )
        }
        (None, None) => Err("missing required flag --tool (or --op-bit)".into()),
    }
}

fn parse_cli_expected_pre_state(raw: Option<&str>) -> CliResult<Option<[u8; 64]>> {
    match raw {
        None => Ok(None),
        Some("absent") => Ok(Some([0u8; 64])),
        Some(hex) => {
            let decoded = parse_lower_hex(hex)?;
            let arr: [u8; 64] = decoded
                .try_into()
                .map_err(|_| "--expected-pre-state must be 'absent' or 128 lowercase hex chars")?;
            Ok(Some(arr))
        }
    }
}

fn load_cli_v2_adapter_body(
    p: &ParsedArgs,
    offset: Option<u64>,
    max_bytes: Option<u32>,
) -> CliResult<Vec<u8>> {
    match (
        p.opt_path("--body-file"),
        p.opt("--content"),
        offset,
        max_bytes,
    ) {
        (Some(path), None, None, None) => Ok(read_input(path)?),
        (None, Some(text), None, None) => Ok(text.as_bytes().to_vec()),
        (None, None, Some(off), Some(len)) => Ok(ReadSlice::new(off, len)?.to_bytes().to_vec()),
        (None, None, None, None) => Ok(Vec::new()),
        _ => Err(
            "specify at most one payload source: --body-file, --content, or (--offset + --max-bytes)"
                .into(),
        ),
    }
}

fn build_cli_legacy_call(
    p: &ParsedArgs,
    policy_opt: Option<&Path>,
    offset: Option<u64>,
    max_bytes: Option<u32>,
) -> CliResult<(Vec<u8>, capgate_sdk::KeyPair, PolicyRecord, TypedToolCall)> {
    let tool = p.req("--tool")?;
    let op = CallOperation::from_tool_name(tool).ok_or_else(|| format!("unknown tool: {tool}"))?;
    let resource = ResourceScope::parse_fs_cli(MatchMode::Exact, p.req("--path")?)?;
    let content = p.opt("--content").map(str::to_owned);
    let raw_call = match (offset, max_bytes) {
        (None, None) => TypedToolCall::new(op, resource, content)?,
        (Some(off), Some(len)) => {
            if op != CallOperation::ReadFile || content.is_some() {
                return Err(
                    "--offset and --max-bytes apply only to read_file without --content".into(),
                );
            }
            TypedToolCall::new_read_slice(resource, ReadSlice::new(off, len)?)?
        }
        _ => return Err("--offset and --max-bytes must be provided together".into()),
    };
    let chain_bytes = read_input(p.path("--chain")?)?;
    let leaf = load_secret_key(p.path("--leaf-key")?)?;
    let policy_path = policy_opt.ok_or("missing required flag --policy")?;
    let policy = PolicyRecord::decode_exact(&read_input(policy_path)?)?;
    let call = raw_call.with_schema(policy.call_schema())?;
    Ok((chain_bytes, leaf, policy, call))
}

fn parse_principal_binding(
    spec: &str,
) -> Result<(CanonicalName, &std::path::Path, &std::path::Path), String> {
    let (name_raw, rest) = spec.split_once('=').ok_or_else(|| {
        format!("invalid --principal '{spec}': expected NAME=CHAIN_PATH:LEAF_KEY_PATH")
    })?;
    let (chain_raw, key_raw) = rest.split_once(':').ok_or_else(|| {
        format!("invalid --principal '{spec}': expected NAME=CHAIN_PATH:LEAF_KEY_PATH")
    })?;
    if chain_raw.is_empty() || key_raw.is_empty() {
        return Err(format!(
            "invalid --principal '{spec}': chain and leaf-key paths must be non-empty"
        ));
    }
    let name = CanonicalName::parse(name_raw)
        .map_err(|e| format!("invalid principal name '{name_raw}': {e}"))?;
    Ok((
        name,
        std::path::Path::new(chain_raw),
        std::path::Path::new(key_raw),
    ))
}

pub(super) fn mcp_proxy(rest: &[String]) -> CliResult<()> {
    // Supports BOTH:
    // 1. Leaf-only remote mode (`--socket` + `--gateway-pub` + (`--chain`... + `--leaf-key` | `--principal ...`)),
    //    holding zero gateway secrets and compatible with enforced & cooperative modes.
    // 2. Combined single-process local mode (explicitly cooperative-only per §1).
    let p = ParsedArgs::parse_with_multi(
        rest,
        &[
            "--home",
            "--audience",
            "--workspace",
            "--state",
            "--gateway-key",
            "--workspace-dir",
            "--leaf-key",
            "--start-seq",
            "--export-jsonl",
            "--export-sidecar",
            "--socket",
            "--gateway-pub",
        ],
        &[
            "--chain",
            "--principal",
            "--exclude-exact",
            "--exclude-prefix",
            "--connector",
        ],
        &[],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let connector_tools =
        super::connector::load_mcp_connector_tools(home.as_ref(), p.multi("--connector"))?;

    if p.opt("--socket").is_some() {
        #[cfg(not(unix))]
        return Err("remote --socket mcp-proxy requires Unix".into());
        #[cfg(unix)]
        p.remote()?;
    } else if p.opt("--gateway-pub").is_some() {
        return Err("--gateway-pub requires --socket".into());
    }

    let mut exclusions = Vec::new();
    for exact in p.multi("--exclude-exact") {
        exclusions.push(ResourceScope::parse_fs_cli(MatchMode::Exact, exact)?);
    }
    for prefix in p.multi("--exclude-prefix") {
        exclusions.push(ResourceScope::parse_fs_cli(
            MatchMode::PrefixSubtree,
            prefix,
        )?);
    }

    let principals = p.multi("--principal");
    let chain_args = p.multi("--chain");
    if !principals.is_empty() {
        return run_mcp_multiplexed(
            &p,
            home.as_ref(),
            principals,
            chain_args,
            &exclusions,
            connector_tools,
        );
    }

    if chain_args.is_empty() {
        return Err("missing required flag --chain".into());
    }
    let start = p.opt_number("--start-seq")?;
    if chain_args.len() > 1 && start.is_some() {
        return Err("--start-seq cannot be combined with multiple --chain grants".into());
    }
    let chain_paths: Vec<&std::path::Path> = chain_args.iter().map(std::path::Path::new).collect();
    let leaf_path = p.path("--leaf-key")?;
    #[cfg(unix)]
    let leaf;
    let owned_local;
    let mut session = if p.opt("--socket").is_some() {
        #[cfg(not(unix))]
        return Err("remote --socket mcp-proxy requires Unix".into());
        #[cfg(unix)]
        {
            let mut chains = Vec::with_capacity(chain_paths.len());
            for cp in &chain_paths {
                chains.push(capgate_protocol::DelegationChain::decode_exact(
                    &read_input(cp)?,
                )?);
            }
            leaf = load_secret_key(leaf_path)?;
            let gw_pub_path = match (p.opt_path("--gateway-pub"), home.as_ref()) {
                (Some(gp), _) => gp.to_path_buf(),
                (None, Some(h)) => h.gateway_pub_path(),
                (None, None) => {
                    return Err("--socket requires --gateway-pub PATH (or --home)".into());
                }
            };
            let gw_pub = load_public_key(&gw_pub_path)?;
            McpSession::remote_keyring(
                p.path("--socket")?,
                &gw_pub,
                &leaf,
                chains,
                start,
                exclusions,
            )?
        }
    } else {
        owned_local = resolve_gateway_paths(&p, home.as_ref())?;
        let adapters = super::connector::load_home_connector_adapters(home.as_ref())?;
        McpSession::local_keyring_with_adapters(
            &owned_local.as_config(),
            &chain_paths,
            leaf_path,
            start,
            exclusions,
            adapters,
            load_secret_key,
        )?
    };
    if let Some(tools) = connector_tools {
        session = session.with_tool_provider(tools);
    }
    Ok(session.run(
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        sign_typed_action,
    )?)
}

fn run_mcp_multiplexed(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    principals: &[String],
    chain_args: &[String],
    exclusions: &[ResourceScope],
    connector_tools: Option<std::sync::Arc<dyn capgate_runtime::McpToolProvider>>,
) -> CliResult<()> {
    if !chain_args.is_empty()
        || p.opt("--leaf-key").is_some()
        || p.opt("--start-seq").is_some()
        || !exclusions.is_empty()
    {
        return Err(
            "--principal cannot be combined with --chain, --leaf-key, --start-seq, or --exclude-*"
                .into(),
        );
    }
    let parsed: Vec<(CanonicalName, &std::path::Path, &std::path::Path)> = principals
        .iter()
        .map(|s| parse_principal_binding(s))
        .collect::<Result<_, _>>()?;
    if p.opt("--socket").is_some() {
        #[cfg(unix)]
        return run_mcp_multiplexed_remote(p, home, &parsed, connector_tools);
    }
    let owned = resolve_gateway_paths(p, home)?;
    let adapters = super::connector::load_home_connector_adapters(home)?;
    let mut session = MultiplexedMcpSession::local_with_adapters(
        &owned.as_config(),
        &parsed,
        adapters,
        load_secret_key,
    )?;
    if let Some(tools) = connector_tools {
        session = session.with_tool_provider(tools);
    }
    Ok(session.run(
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        sign_typed_action,
    )?)
}

#[cfg(unix)]
fn run_mcp_multiplexed_remote(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    parsed: &[(CanonicalName, &std::path::Path, &std::path::Path)],
    connector_tools: Option<std::sync::Arc<dyn capgate_runtime::McpToolProvider>>,
) -> CliResult<()> {
    let gw_pub_path = match (p.opt_path("--gateway-pub"), home) {
        (Some(gp), _) => gp.to_path_buf(),
        (None, Some(h)) => h.gateway_pub_path(),
        (None, None) => return Err("--socket requires --gateway-pub PATH (or --home)".into()),
    };
    let gw_pub = load_public_key(&gw_pub_path)?;
    let mut loaded = Vec::with_capacity(parsed.len());
    for (name, chain_path, key_path) in parsed {
        let chain = capgate_protocol::DelegationChain::decode_exact(&read_input(chain_path)?)?;
        loaded.push((name.clone(), chain, load_secret_key(key_path)?));
    }
    let refs: Vec<MultiplexedPrincipal<'_>> = loaded
        .iter()
        .map(|(name, chain, leaf)| MultiplexedPrincipal {
            name: name.clone(),
            chain: chain.clone(),
            leaf,
        })
        .collect();
    let mut session = MultiplexedMcpSession::remote(p.path("--socket")?, &gw_pub, refs)?;
    if let Some(tools) = connector_tools {
        session = session.with_tool_provider(tools);
    }
    Ok(session.run(
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        sign_typed_action,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_protocol::{DecisionFrameV1, ObjectId};

    #[test]
    fn committed_receipt_reports_every_publication_and_output_failure() {
        let report = PublishedSubmission {
            receipt: ActionResult {
                auth_receipt_id: ObjectId::from_bytes([1; 16]).unwrap(),
                decision: DecisionFrameV1::malformed(),
                replayed: false,
                outcome: None,
                output: None,
            },
            export: Err(RuntimeError::AuditHalted),
        };
        let msg = finish_submission(
            RequestKind::Action,
            report,
            Err(RuntimeError::CheckpointRequired),
            Err("stdout write failed".into()),
            true,
        )
        .unwrap_err()
        .to_string();
        for field in [
            "receipt_id=01010101010101010101010101010101",
            "export failed",
            "checkpoint failed",
            "stdout write failed",
        ] {
            assert!(msg.contains(field), "{msg}");
        }
    }
}
