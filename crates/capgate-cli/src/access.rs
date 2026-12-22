//! CLI subcommands for `capgate access` dynamic cross-branch elevation (`Spec 0021 §3.2`,
//! `Spec 0006`, `Spec 0029 §4.2, §4.4, §4.7`).

use super::CliResult;
use super::args::{
    ParsedArgs, parse_duration_s, parse_quota_spec_with_catalog, parse_scope_for_ns,
};
use super::enforced_session::{
    OpenConnection, install_chain_into_live_session, list_open_connections,
};
use super::help::{detect_help_mode, render_command_help};
use super::home::{DeploymentHome, reject_home_conflicts, resolve_unit_catalog};
use capgate_protocol::{
    CallOperation, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord, TrustBundle, to_hex,
};
use capgate_runtime::{Artifact, local_session::LocalSessionStore, write_artifact};
use capgate_sdk::{
    UnitCatalog, ValidatedEpoch,
    access::{
        AccessRequestStage, AccessRequestSubmission, AccessRequestView, AccessStore,
        ApprovalAuthority, ApprovalTerms,
    },
    load_public_key, load_secret_key, read_input,
};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    let sub = rest.first().map(String::as_str).ok_or(
        "expected access <list|request|inspect|status|prepare-approve|approve|deny|cancel|install>",
    )?;
    let tail = &rest[1..];
    if let Some(mode) = detect_help_mode(tail) {
        if render_command_help(&["access", sub], mode)? {
            return Ok(());
        }
        let _ = render_command_help(&["access"], mode)?;
        return Ok(());
    }
    match sub {
        "list" => run_list(tail),
        "request" => run_request(tail),
        "inspect" | "status" => run_inspect(tail),
        "prepare-approve" => run_prepare_approve(tail),
        "approve" => run_approve(tail),
        "deny" => run_deny(tail),
        "cancel" => run_cancel(tail),
        "install" => run_install(tail),
        _ => Err(
            "expected access <list|request|inspect|status|prepare-approve|approve|deny|cancel|install>"
                .into(),
        ),
    }
}

fn run_list(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &["--home", "--store", "--status", "--issued-at"],
        &["--json"],
    )?;
    let status_filter = parse_access_status_filter(p.opt("--status"))?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_access_store(&p, home.as_ref())?;
    let views: Vec<AccessRequestView> = store
        .list_requests(p.issued_at()?)?
        .into_iter()
        .filter(|v| status_filter.is_none_or(|st| v.stage() == st))
        .collect();
    let mut out = std::io::stdout().lock();
    if p.has("--json") {
        let arr = views
            .iter()
            .map(|v| {
                let connections = open_connections(home.as_ref(), v)?;
                Ok(view_json(v, None, connections.as_deref()))
            })
            .collect::<CliResult<Vec<Value>>>()?;
        writeln!(out, "{}", serde_json::to_string(&arr)?)?;
        return Ok(());
    }
    if views.is_empty() {
        writeln!(out, "No access requests.")?;
        return Ok(());
    }
    for v in &views {
        let hex = to_hex(v.request_id().as_bytes());
        writeln!(
            out,
            "{}  {:<14} ns={} mask={} scope={} deadline={}",
            &hex[..8],
            v.stage().as_str(),
            v.namespace_id(),
            v.op_mask(),
            v.target_scope().path_str(),
            v.deadline_ceiling(),
        )?;
    }
    Ok(())
}

fn parse_access_status_filter(opt: Option<&str>) -> CliResult<Option<AccessRequestStage>> {
    match opt {
        None => Ok(None),
        Some("pending") => Ok(Some(AccessRequestStage::Pending)),
        Some("approved" | "approved_issued") => Ok(Some(AccessRequestStage::ApprovedIssued)),
        Some("installed") => Ok(Some(AccessRequestStage::Installed)),
        Some("denied") => Ok(Some(AccessRequestStage::Denied)),
        Some("expired") => Ok(Some(AccessRequestStage::Expired)),
        Some("cancelled") => Ok(Some(AccessRequestStage::Cancelled)),
        Some(other) => Err(format!(
            "unknown --status '{other}' (expected pending, approved, installed, denied, expired, or cancelled)"
        )
        .into()),
    }
}

fn run_request(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &[
            "--home",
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
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let epoch = load_epoch(&p, home.as_ref())?;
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
    let store = open_access_store(&p, home.as_ref())?;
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
    print_view(&view, Some(coalesced), home.as_ref(), p.has("--json"))
}

fn run_inspect(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &["--home", "--store", "--request", "--issued-at"],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_access_store(&p, home.as_ref())?;
    let req_id = resolve_request_id(&store, p.req("--request")?)?;
    let view = store.inspect_request(req_id, p.issued_at()?)?;
    print_view(&view, None, home.as_ref(), p.has("--json"))
}

fn run_prepare_approve(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        tail,
        &[
            "--home",
            "--store",
            "--request",
            "--policy",
            "--trust",
            "--threshold-pub",
            "--issuer-chain",
            "--duration",
            "--unit-catalog",
            "--issued-at",
            "--out",
        ],
        &["--quota"],
        &[],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let epoch = load_epoch(&p, home.as_ref())?;
    let store = open_access_store(&p, home.as_ref())?;
    let req_id = resolve_request_id(&store, p.req("--request")?)?;
    let now = p.issued_at()?;
    let current = store.inspect_request(req_id, now)?;
    let connections = open_connections(home.as_ref(), &current)?;
    write_connection_lines(&mut std::io::stderr().lock(), connections.as_deref())?;
    let catalog = resolve_unit_catalog(p.opt_path("--unit-catalog"), home.as_ref())?;
    let threshold_pub = load_public_key(p.path("--threshold-pub")?)?;
    let issuer_chain = p.opt_path("--issuer-chain").map(read_input).transpose()?;
    let dur_opt = p.opt("--duration").map(parse_duration_s).transpose()?;
    let quotas = parse_quotas(p.multi("--quota"), current.namespace_id(), &catalog)?;
    let intent = store.prepare_threshold_approval_intent(
        &epoch,
        req_id,
        &threshold_pub,
        issuer_chain.as_deref(),
        ApprovalTerms {
            approved_duration_s: dur_opt,
            quotas,
            now,
        },
    )?;
    let protected = vec![("--threshold-pub", p.path("--threshold-pub")?)];
    Ok(write_artifact(
        p.path("--out")?,
        Artifact::Grant(&intent),
        &protected,
    )?)
}

fn run_approve(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        tail,
        &[
            "--home",
            "--store",
            "--request",
            "--policy",
            "--trust",
            "--issuer-key",
            "--threshold-pub",
            "--issuer-chain",
            "--intent",
            "--duration",
            "--unit-catalog",
            "--issued-at",
            "--out",
        ],
        &["--share", "--quota"],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let epoch = load_epoch(&p, home.as_ref())?;
    let store = open_access_store(&p, home.as_ref())?;
    let request_id = resolve_request_id(&store, p.req("--request")?)?;
    let now = p.issued_at()?;
    let current = store.inspect_request(request_id, now)?;
    // Say where the file could go before the approval exists, and stop if that cannot be told.
    let connections = open_connections(home.as_ref(), &current)?;
    write_connection_lines(&mut std::io::stderr().lock(), connections.as_deref())?;
    let catalog = resolve_unit_catalog(p.opt_path("--unit-catalog"), home.as_ref())?;
    let issuer_chain = p.opt_path("--issuer-chain").map(read_input).transpose()?;
    let dur_opt = p.opt("--duration").map(parse_duration_s).transpose()?;
    let quotas = parse_quotas(p.multi("--quota"), current.namespace_id(), &catalog)?;
    let (view, chain_bytes) = approve_with_parsed_authority(
        &p,
        home.as_ref(),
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
    if p.has("--json") {
        return print_view(&view, None, home.as_ref(), true);
    }
    // The connections were already listed above.
    Ok(write_view_fields(&mut std::io::stdout().lock(), &view)?)
}

struct ParsedApproveCtx<'a> {
    request_id: ObjectId,
    issuer_chain: Option<&'a [u8]>,
    dur_opt: Option<u64>,
    quotas: Vec<capgate_protocol::QuotaLimit>,
    now: u64,
}

fn approve_with_parsed_authority(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    store: &AccessStore,
    epoch: &ValidatedEpoch,
    ctx: ParsedApproveCtx<'_>,
) -> CliResult<(AccessRequestView, Vec<u8>)> {
    let default_root = home
        .filter(|h| h.has_root_key() && h.root_key_path().is_file())
        .map(DeploymentHome::root_key_path);
    let issuer_key_opt = p
        .opt_path("--issuer-key")
        .map(Path::to_path_buf)
        .or_else(|| {
            if p.opt("--threshold-pub").is_none() {
                default_root
            } else {
                None
            }
        });
    match (issuer_key_opt, p.opt_path("--threshold-pub")) {
        (Some(key_path), None) => approve_single_key(p, store, epoch, &key_path, ctx),
        (None, Some(th_path)) => approve_threshold_quorum(p, store, epoch, th_path, ctx),
        _ => Err("specify exactly one of --issuer-key or --threshold-pub".into()),
    }
}

fn approve_single_key(
    p: &ParsedArgs,
    store: &AccessStore,
    epoch: &ValidatedEpoch,
    key_path: &Path,
    ctx: ParsedApproveCtx<'_>,
) -> CliResult<(AccessRequestView, Vec<u8>)> {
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

fn approve_threshold_quorum(
    p: &ParsedArgs,
    store: &AccessStore,
    epoch: &ValidatedEpoch,
    th_path: &Path,
    ctx: ParsedApproveCtx<'_>,
) -> CliResult<(AccessRequestView, Vec<u8>)> {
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

fn run_deny(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &[
            "--home",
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
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let epoch = load_epoch(&p, home.as_ref())?;
    let store = open_access_store(&p, home.as_ref())?;
    let decider_path = resolve_decider_key_path(&p, home.as_ref())?;
    let decider_key = load_secret_key(&decider_path)?;
    let issuer_chain = p.opt_path("--issuer-chain").map(read_input).transpose()?;
    let req_id = resolve_request_id(&store, p.req("--request")?)?;
    let view = store.deny_request(
        &epoch,
        req_id,
        &decider_key,
        issuer_chain.as_deref(),
        p.issued_at()?,
    )?;
    print_view(&view, None, home.as_ref(), p.has("--json"))
}

fn run_cancel(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &[
            "--home",
            "--store",
            "--request",
            "--leaf-key",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_access_store(&p, home.as_ref())?;
    let leaf_key = load_secret_key(p.path("--leaf-key")?)?;
    let req_id = resolve_request_id(&store, p.req("--request")?)?;
    let view = store.cancel_request(req_id, &leaf_key, p.issued_at()?)?;
    print_view(&view, None, home.as_ref(), p.has("--json"))
}

fn run_install(tail: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        tail,
        &[
            "--home",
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
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    reject_home_conflicts(&p, &["--session-store"])?;
    let store = open_access_store(&p, home.as_ref())?;
    let leaf_key = load_secret_key(p.path("--leaf-key")?)?;
    let now = p.issued_at()?;
    let request_id = resolve_request_id(&store, p.req("--request")?)?;
    if let Some(sid_raw) = p.opt("--session") {
        let sstore_dir = match (p.opt_path("--session-store"), home.as_ref()) {
            (Some(d), None) => d.to_path_buf(),
            (None, Some(h)) => h.sessions_dir(),
            _ => return Err("supply --session ID with --session-store DIR or --home DIR".into()),
        };
        let session_store = LocalSessionStore::open_or_init(&sstore_dir)?;
        let session_id = session_store.resolve_session_id(sid_raw)?;
        let (_, preview_chain) =
            store.load_approved_chain_for_install(request_id, &leaf_key, now)?;
        install_chain_into_live_session(&session_store, session_id, &preview_chain)?;
    }
    let (view, chain_bytes) = store.record_installed(request_id, &leaf_key, now)?;
    if let Some(out_path) = p.opt_path("--out") {
        write_artifact(out_path, Artifact::Grant(&chain_bytes), &[])?;
    }
    print_view(&view, None, home.as_ref(), p.has("--json"))
}

fn open_access_store(p: &ParsedArgs, home: Option<&DeploymentHome>) -> CliResult<AccessStore> {
    reject_home_conflicts(p, &["--store"])?;
    let dir = match home {
        Some(h) => h.access_dir(),
        None => p.path("--store")?.to_path_buf(),
    };
    Ok(AccessStore::open_or_init(&dir)?)
}

fn load_epoch(p: &ParsedArgs, home: Option<&DeploymentHome>) -> CliResult<ValidatedEpoch> {
    reject_home_conflicts(p, &["--policy", "--trust"])?;
    if let Some(h) = home {
        return h.load_epoch();
    }
    let policy = PolicyRecord::decode_exact(&read_input(p.path("--policy")?)?)?;
    let trust = TrustBundle::decode_exact(&read_input(p.path("--trust")?)?)?;
    Ok(ValidatedEpoch::validate(policy, trust)?)
}

fn resolve_decider_key_path(p: &ParsedArgs, home: Option<&DeploymentHome>) -> CliResult<PathBuf> {
    if let Some(explicit) = p.opt_path("--decider-key") {
        return Ok(explicit.to_path_buf());
    }
    if let Some(h) = home
        && h.has_root_key()
        && h.root_key_path().is_file()
    {
        return Ok(h.root_key_path());
    }
    Err("missing required flag --decider-key".into())
}

fn resolve_request_id(store: &AccessStore, raw: &str) -> CliResult<ObjectId> {
    Ok(store.resolve_request_id(raw)?)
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

fn parse_quotas(
    specs: &[String],
    namespace_id: u16,
    catalog: &UnitCatalog,
) -> CliResult<Vec<capgate_protocol::QuotaLimit>> {
    specs
        .iter()
        .map(|s| parse_quota_spec_with_catalog(s, namespace_id, catalog).map_err(Into::into))
        .collect()
}

/// Connections the requesting session can send files over, or `None` when no `--home` says which
/// sessions exist (`Spec 0031 §3.4`).
fn open_connections(
    home: Option<&DeploymentHome>,
    view: &AccessRequestView,
) -> CliResult<Option<Vec<OpenConnection>>> {
    home.map(|h| {
        Ok(list_open_connections(
            &h.sessions_dir(),
            view.session_chain_id(),
        )?)
    })
    .transpose()
}

fn write_connection_lines(
    out: &mut impl Write,
    connections: Option<&[OpenConnection]>,
) -> std::io::Result<()> {
    let Some(connections) = connections else {
        return writeln!(
            out,
            "connection=unknown: add --home DIR to see whether this session can send files out"
        );
    };
    for connection in connections {
        writeln!(
            out,
            "connection={} session={}: this session can send any file it may read to that host",
            connection.target,
            &to_hex(connection.session_id.as_bytes())[..8],
        )?;
    }
    Ok(())
}

fn view_json(
    view: &AccessRequestView,
    coalesced: Option<bool>,
    connections: Option<&[OpenConnection]>,
) -> Value {
    let connections: Option<Vec<Value>> = connections.map(|open| {
        open.iter()
            .map(|c| {
                json!({
                    "host": c.target.to_string(),
                    "session_id": to_hex(c.session_id.as_bytes()),
                })
            })
            .collect()
    });
    let mut obj = json!({
        "request_id": to_hex(view.request_id().as_bytes()),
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
        "open_connections": connections,
    });
    if let Some(c) = coalesced {
        obj["coalesced"] = json!(c);
    }
    obj
}

fn print_view(
    view: &AccessRequestView,
    coalesced: Option<bool>,
    home: Option<&DeploymentHome>,
    as_json: bool,
) -> CliResult<()> {
    let connections = open_connections(home, view)?;
    let mut out = std::io::stdout().lock();
    if as_json {
        writeln!(
            out,
            "{}",
            view_json(view, coalesced, connections.as_deref())
        )?;
        return Ok(());
    }
    write_view_fields(&mut out, view)?;
    write_connection_lines(&mut out, connections.as_deref())?;
    Ok(())
}

fn write_view_fields(out: &mut impl Write, view: &AccessRequestView) -> std::io::Result<()> {
    let req_hex = to_hex(view.request_id().as_bytes());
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
