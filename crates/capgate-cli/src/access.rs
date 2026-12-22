//! CLI subcommands for `capgate access` dynamic cross-branch elevation (`Spec 0021 §3.2`, `Spec 0006`).

use super::CliResult;
use super::args::{ParsedArgs, parse_duration_s, parse_id, parse_quota_spec, parse_scope_for_ns};
use super::enforced_session::install_chain_into_live_session;
use super::help::{command_usage, is_help, print_help};
use capgate_protocol::{
    CallOperation, MatchMode, NAMESPACE_FILESYSTEM, PolicyRecord, TrustBundle, to_hex,
};
use capgate_runtime::{Artifact, local_session::LocalSessionStore, write_artifact};
use capgate_sdk::{
    ValidatedEpoch,
    access::{
        AccessRequestSubmission, AccessRequestView, AccessStore, ApprovalAuthority, ApprovalTerms,
    },
    load_public_key, load_secret_key, read_input,
};
use serde_json::json;
use std::io::Write;
use std::path::Path;

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    let sub = rest.first().map(String::as_str).ok_or(
        "expected access <request|inspect|status|prepare-approve|approve|deny|cancel|install>",
    )?;
    let tail = &rest[1..];
    if is_help(tail) {
        return print_help(command_usage("access").unwrap_or("capgate access"));
    }
    match sub {
        "request" => run_request(tail),
        "inspect" | "status" => run_inspect(tail),
        "prepare-approve" => run_prepare_approve(tail),
        "approve" => run_approve(tail),
        "deny" => run_deny(tail),
        "cancel" => run_cancel(tail),
        "install" => run_install(tail),
        _ => Err(
            "expected access <request|inspect|status|prepare-approve|approve|deny|cancel|install>"
                .into(),
        ),
    }
}

fn run_request(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &[
            "--store",
            "--policy",
            "--trust",
            "--session-chain",
            "--leaf-key",
            "--namespace",
            "--scope",
            "--mask",
            "--ops",
            "--duration",
            "--reason",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let epoch = load_epoch(&p)?;
    let ns_u64 = p
        .opt_number("--namespace")?
        .unwrap_or(u64::from(NAMESPACE_FILESYSTEM));
    let namespace_id = u16::try_from(ns_u64)
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("--namespace must be in 1..=65535 (got {ns_u64})"))?;
    let op_mask = parse_access_mask(&p, namespace_id)?;
    let target_scope = parse_scope_for_ns(namespace_id, MatchMode::Exact, p.req("--scope")?)?;
    let requested_duration_s = parse_duration_s(p.req("--duration")?)?;
    let session_chain_bytes = read_input(p.path("--session-chain")?)?;
    let leaf_key = load_secret_key(p.path("--leaf-key")?)?;
    let store = AccessStore::open_or_init(p.path("--store")?)?;
    let (view, coalesced) = store.submit_request(
        &epoch,
        AccessRequestSubmission {
            session_chain_bytes: &session_chain_bytes,
            leaf_key: &leaf_key,
            namespace_id,
            op_mask,
            target_scope,
            requested_duration_s,
            reason: p.opt("--reason").unwrap_or(""),
            now: p.issued_at()?,
        },
    )?;
    print_view(&view, Some(coalesced), p.has("--json"))
}

fn run_inspect(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(tail, &["--store", "--request", "--issued-at"], &["--json"])?;
    let store = AccessStore::open_or_init(p.path("--store")?)?;
    let view = store.inspect_request(parse_id(p.req("--request")?)?, p.issued_at()?)?;
    print_view(&view, None, p.has("--json"))
}

fn run_prepare_approve(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        tail,
        &[
            "--store",
            "--request",
            "--policy",
            "--trust",
            "--threshold-pub",
            "--issuer-chain",
            "--duration",
            "--issued-at",
            "--out",
        ],
        &["--quota"],
        &[],
    )?;
    let epoch = load_epoch(&p)?;
    let store = AccessStore::open_or_init(p.path("--store")?)?;
    let threshold_pub = load_public_key(p.path("--threshold-pub")?)?;
    let issuer_chain = p.opt_path("--issuer-chain").map(read_input).transpose()?;
    let dur_opt = p.opt("--duration").map(parse_duration_s).transpose()?;
    let quotas = parse_quotas(p.multi("--quota"))?;
    let intent = store.prepare_threshold_approval_intent(
        &epoch,
        parse_id(p.req("--request")?)?,
        &threshold_pub,
        issuer_chain.as_deref(),
        ApprovalTerms {
            approved_duration_s: dur_opt,
            quotas,
            now: p.issued_at()?,
        },
    )?;
    p.write(
        Artifact::Grant(&intent),
        &["--threshold-pub", "--policy", "--trust"],
    )
}

fn run_approve(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        tail,
        &[
            "--store",
            "--request",
            "--policy",
            "--trust",
            "--issuer-key",
            "--threshold-pub",
            "--issuer-chain",
            "--intent",
            "--duration",
            "--issued-at",
            "--out",
        ],
        &["--share", "--quota"],
        &["--json"],
    )?;
    let epoch = load_epoch(&p)?;
    let store = AccessStore::open_or_init(p.path("--store")?)?;
    let issuer_chain = p.opt_path("--issuer-chain").map(read_input).transpose()?;
    let dur_opt = p.opt("--duration").map(parse_duration_s).transpose()?;
    let quotas = parse_quotas(p.multi("--quota"))?;
    let request_id = parse_id(p.req("--request")?)?;
    let now = p.issued_at()?;
    let (view, chain_bytes) = approve_with_parsed_authority(
        &p,
        &store,
        &epoch,
        ParsedApproveCtx {
            request_id,
            issuer_chain: issuer_chain.as_deref(),
            dur_opt,
            quotas,
            now,
        },
    )?;
    if let Some(out_path) = p.opt_path("--out") {
        write_artifact(out_path, Artifact::Grant(&chain_bytes), &[])?;
    }
    print_view(&view, None, p.has("--json"))
}

struct ParsedApproveCtx<'a> {
    request_id: capgate_protocol::ObjectId,
    issuer_chain: Option<&'a [u8]>,
    dur_opt: Option<u64>,
    quotas: Vec<capgate_protocol::QuotaLimit>,
    now: u64,
}

fn approve_with_parsed_authority(
    p: &ParsedArgs,
    store: &AccessStore,
    epoch: &ValidatedEpoch,
    ctx: ParsedApproveCtx<'_>,
) -> CliResult<(AccessRequestView, Vec<u8>)> {
    match (p.opt_path("--issuer-key"), p.opt_path("--threshold-pub")) {
        (Some(key_path), None) => {
            if !p.multi("--share").is_empty() || p.opt("--intent").is_some() {
                return Err("--intent/--share cannot be combined with --issuer-key".into());
            }
            let issuer_key = load_secret_key(key_path)?;
            Ok(store.approve_request(
                epoch,
                ctx.request_id,
                ApprovalAuthority::SingleKey {
                    issuer_key: &issuer_key,
                    issuer_chain_bytes: ctx.issuer_chain,
                },
                ApprovalTerms {
                    approved_duration_s: ctx.dur_opt,
                    quotas: ctx.quotas,
                    now: ctx.now,
                },
            )?)
        }
        (None, Some(th_path)) => {
            let intent_path = p
                .opt_path("--intent")
                .ok_or("--threshold-pub requires --intent from `capgate access prepare-approve`")?;
            let share_paths = p.multi("--share");
            if share_paths.is_empty() {
                return Err("--threshold-pub requires at least one --share file".into());
            }
            let threshold_pub = load_public_key(th_path)?;
            let intent_bytes = read_input(intent_path)?;
            let mut shares = Vec::with_capacity(share_paths.len());
            for sp in share_paths {
                shares.push(read_input(Path::new(sp))?);
            }
            Ok(store.approve_request(
                epoch,
                ctx.request_id,
                ApprovalAuthority::ThresholdQuorum {
                    threshold_pub: &threshold_pub,
                    issuer_chain_bytes: ctx.issuer_chain,
                    intent_bytes: &intent_bytes,
                    share_blobs: &shares,
                },
                ApprovalTerms {
                    approved_duration_s: ctx.dur_opt,
                    quotas: ctx.quotas,
                    now: ctx.now,
                },
            )?)
        }
        _ => Err("specify exactly one of --issuer-key or --threshold-pub".into()),
    }
}

fn run_deny(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &[
            "--store",
            "--request",
            "--policy",
            "--trust",
            "--decider-key",
            "--issuer-chain",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let epoch = load_epoch(&p)?;
    let store = AccessStore::open_or_init(p.path("--store")?)?;
    let decider_key = load_secret_key(p.path("--decider-key")?)?;
    let issuer_chain = p.opt_path("--issuer-chain").map(read_input).transpose()?;
    let view = store.deny_request(
        &epoch,
        parse_id(p.req("--request")?)?,
        &decider_key,
        issuer_chain.as_deref(),
        p.issued_at()?,
    )?;
    print_view(&view, None, p.has("--json"))
}

fn run_cancel(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &["--store", "--request", "--leaf-key", "--issued-at"],
        &["--json"],
    )?;
    let store = AccessStore::open_or_init(p.path("--store")?)?;
    let leaf_key = load_secret_key(p.path("--leaf-key")?)?;
    let view = store.cancel_request(parse_id(p.req("--request")?)?, &leaf_key, p.issued_at()?)?;
    print_view(&view, None, p.has("--json"))
}

fn run_install(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &[
            "--store",
            "--request",
            "--leaf-key",
            "--session",
            "--session-store",
            "--out",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let live_target = match (p.opt("--session"), p.opt_path("--session-store")) {
        (Some(sid_raw), Some(sdir)) => Some((parse_id(sid_raw)?, sdir)),
        (None, None) => None,
        _ => return Err("supply --session ID and --session-store DIR together".into()),
    };
    let store = AccessStore::open_or_init(p.path("--store")?)?;
    let leaf_key = load_secret_key(p.path("--leaf-key")?)?;
    let now = p.issued_at()?;
    let request_id = parse_id(p.req("--request")?)?;
    if let Some((session_id, sstore_dir)) = live_target {
        let (_, preview_chain) =
            store.load_approved_chain_for_install(request_id, &leaf_key, now)?;
        let session_store = LocalSessionStore::open_or_init(sstore_dir)?;
        install_chain_into_live_session(&session_store, session_id, &preview_chain, now)?;
    }
    let (view, chain_bytes) = store.record_installed(request_id, &leaf_key, now)?;
    if let Some(out_path) = p.opt_path("--out") {
        write_artifact(out_path, Artifact::Grant(&chain_bytes), &[])?;
    }
    print_view(&view, None, p.has("--json"))
}

fn load_epoch(p: &ParsedArgs) -> CliResult<ValidatedEpoch> {
    let policy = PolicyRecord::decode_exact(&read_input(p.path("--policy")?)?)?;
    let trust = TrustBundle::decode_exact(&read_input(p.path("--trust")?)?)?;
    Ok(ValidatedEpoch::validate(policy, trust)?)
}

fn parse_access_mask(p: &ParsedArgs, namespace_id: u16) -> CliResult<u64> {
    match (p.opt("--mask"), p.opt("--ops")) {
        (Some(_), Some(_)) => Err("specify either --mask or --ops, not both".into()),
        (Some(raw), None) => Ok(raw
            .parse::<u64>()
            .map_err(|_| format!("invalid --mask: {raw}"))?),
        (None, Some(ops)) => {
            if namespace_id != NAMESPACE_FILESYSTEM {
                return Err(
                    "--ops applies only to --namespace 1; use --mask for external namespaces"
                        .into(),
                );
            }
            Ok(CallOperation::parse_ops_mask(ops)?)
        }
        (None, None) => Err("missing required flag --mask (or --ops)".into()),
    }
}

fn parse_quotas(specs: &[String]) -> CliResult<Vec<capgate_protocol::QuotaLimit>> {
    specs
        .iter()
        .map(|s| parse_quota_spec(s).map_err(Into::into))
        .collect()
}

fn print_view(view: &AccessRequestView, coalesced: Option<bool>, as_json: bool) -> CliResult<()> {
    let req_hex = to_hex(view.request_id().as_bytes());
    let mut out = std::io::stdout().lock();
    if as_json {
        let mut obj = json!({
            "request_id": req_hex,
            "stage": view.stage().as_str(),
            "audience": view.deployment().audience.as_str(),
            "workspace": to_hex(view.deployment().workspace.as_bytes()),
            "requester_leaf_kid": to_hex(view.requester_leaf_kid()),
            "session_chain_id": to_hex(view.session_chain_id().as_bytes()),
            "namespace_id": view.namespace_id(),
            "op_mask": view.op_mask(),
            "target_scope": view.target_scope().path_str(),
            "requested_at": view.requested_at(),
            "deadline_ceiling": view.deadline_ceiling(),
            "untrusted_requester_reason": view.escaped_reason(),
            "decided_by_kid": view.decided_by_kid().map(|k| to_hex(k)),
            "decided_at": view.decided_at(),
            "approved_exp": view.approved_exp(),
            "issued_chain_sha512": view.issued_chain_sha512().map(|d| to_hex(d)),
            "installed_at": view.installed_at(),
        });
        if let Some(c) = coalesced {
            obj["coalesced"] = json!(c);
        }
        writeln!(out, "{obj}")?;
        return Ok(());
    }
    writeln!(
        out,
        "request_id={req_hex} stage={} requester_kid={} session_chain_id={} ns={} op_mask={} scope={} deadline_ceiling={}",
        view.stage().as_str(),
        to_hex(view.requester_leaf_kid()),
        to_hex(view.session_chain_id().as_bytes()),
        view.namespace_id(),
        view.op_mask(),
        view.target_scope().path_str(),
        view.deadline_ceiling(),
    )?;
    if !view.escaped_reason().is_empty() {
        writeln!(out, "untrusted_requester_note={:?}", view.escaped_reason())?;
    }
    if let Some(approver) = view.decided_by_kid() {
        writeln!(
            out,
            "decided_by_kid={} approved_exp={:?}",
            to_hex(approver),
            view.approved_exp()
        )?;
    }
    Ok(())
}
