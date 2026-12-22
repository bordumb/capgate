//! CLI subcommands for `EE Spec 0004` networked approval daemon (`approval-serve`,
//! `approval-submit`, `approval-inspect`, `approval-approve`, and `approval-reject`).

use crate::kms_cli::resolve_tls_mode;
use crate::{EeCliResult, Flags, load_private_vault_config, write_exclusive_binary};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use capgate_crypto::key_id;
use capgate_ee_broker::{
    ApprovalDaemonClient, ApprovalDaemonEndpoint, ApprovalDaemonService, EscalationRequestInput,
    OwnershipRoutingPolicy, RegisteredWebAuthnCredential, RoutedEscalationRequest,
    WebAuthnAssertion, WebAuthnPublicKeyP256,
};
use capgate_protocol::{
    EncodedKey, MatchMode, QuotaLimit, Reader, ResourceScope, parse_lower_hex, to_hex,
};
use capgate_sdk::{load_secret_key, read_input, sign_threshold_intent_share};
use serde_json::{Value, json};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn cmd_approval_serve(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--routing-policy",
            "--token",
            "--socket",
            "--addr",
            "--vault-config",
            "--webauthn-keys",
            "--max-requests",
        ],
    )?;
    if f.opt("--socket").is_some() == f.opt("--addr").is_some() {
        return Err("specify exactly one of --socket or --addr for approval-serve".into());
    }
    let tls_mode = resolve_tls_mode(&f)?;
    let pol_raw = read_input(Path::new(f.req("--routing-policy")?))?;
    let policy = OwnershipRoutingPolicy::from_json_bytes(&pol_raw)?;
    let vault = match f.opt("--vault-config") {
        Some(p) => Some(Arc::new(load_private_vault_config(Path::new(p))?)),
        None => None,
    };
    let svc = ApprovalDaemonService::initialize_with_tls(
        f.req("--pg-url")?,
        tls_mode,
        policy,
        vault,
        f.req("--token")?,
    )?;
    if let Some(wa_path) = f.opt("--webauthn-keys") {
        register_webauthn_keys_file(&svc, Path::new(wa_path))?;
    }
    let max_reqs = match f.opt("--max-requests") {
        Some(raw) => Some(raw.parse::<usize>()?),
        None => None,
    };
    #[cfg(unix)]
    if let Some(sock) = f.opt("--socket") {
        svc.serve_unix_until_shutdown(Path::new(sock), max_reqs)?;
        return Ok(());
    }
    let addr: std::net::SocketAddr = f.req("--addr")?.parse()?;
    if addr.port() == 0 || !addr.ip().is_loopback() {
        return Err("approval-serve --addr requires a literal loopback SocketAddr".into());
    }
    let listener = TcpListener::bind(addr)?;
    svc.serve_tcp_until_shutdown(listener, max_reqs)?;
    Ok(())
}

fn register_webauthn_keys_file(svc: &ApprovalDaemonService, path: &Path) -> EeCliResult<()> {
    let raw = read_input(path)?;
    let arr: Vec<Value> = serde_json::from_slice(&raw)?;
    for entry in &arr {
        let cred = parse_single_webauthn_key_entry(entry)?;
        svc.register_custodian_webauthn_key(&cred)?;
    }
    Ok(())
}

fn parse_single_webauthn_key_entry(entry: &Value) -> EeCliResult<RegisteredWebAuthnCredential> {
    let obj = entry
        .as_object()
        .ok_or("webauthn key entry must be a JSON object")?;
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "member_pub_hex"
                | "credential_id_b64url"
                | "rp_id"
                | "origin"
                | "public_key_cose_b64url"
                | "sign_count"
        ) {
            return Err(format!("unknown field {k} in --webauthn-keys JSON").into());
        }
    }
    let pub_raw = parse_lower_hex(
        obj.get("member_pub_hex")
            .and_then(Value::as_str)
            .ok_or("missing member_pub_hex")?,
    )?;
    let mut r = Reader::new(&pub_raw);
    let member_pub = EncodedKey::decode(&mut r)?;
    r.finish()?;
    let cred_id = URL_SAFE_NO_PAD.decode(
        obj.get("credential_id_b64url")
            .and_then(Value::as_str)
            .ok_or("missing credential_id_b64url")?,
    )?;
    let pk_bytes = URL_SAFE_NO_PAD.decode(
        obj.get("public_key_cose_b64url")
            .and_then(Value::as_str)
            .ok_or("missing public_key_cose_b64url")?,
    )?;
    let rp_id = obj
        .get("rp_id")
        .and_then(Value::as_str)
        .ok_or("missing rp_id")?;
    let origin = obj
        .get("origin")
        .and_then(Value::as_str)
        .ok_or("missing origin")?;
    let sign_count = u32::try_from(obj.get("sign_count").and_then(Value::as_u64).unwrap_or(0))?;
    Ok(RegisteredWebAuthnCredential::new(
        key_id(&member_pub),
        cred_id,
        rp_id,
        origin,
        WebAuthnPublicKeyP256::from_cose_or_sec1_bytes(&pk_bytes)?,
        sign_count,
    )?)
}

pub(crate) fn cmd_approval_submit(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--originating-chain",
            "--leaf-key",
            "--namespace",
            "--target",
            "--op-mask",
            "--duration",
            "--quota-slot0",
            "--quota-slot1",
            "--call-digest",
            "--note",
            "--now",
        ],
    )?;
    let client = build_approval_cli_client(&f)?;
    let now = resolve_cli_now(f.opt("--now"))?;
    let orig_chain = read_input(Path::new(f.req("--originating-chain")?))?;
    let leaf_kp = load_secret_key(Path::new(f.req("--leaf-key")?))?;
    let ns = u16::try_from(f.u64("--namespace")?)?;
    let target = parse_cli_target_scope(f.req("--target")?)?;
    let quotas = parse_cli_quotas(f.opt("--quota-slot0"), f.opt("--quota-slot1"))?;
    let call_digest = match f.opt("--call-digest") {
        Some(hex_str) => parse_lower_hex(hex_str)?
            .try_into()
            .map_err(|_| "--call-digest must be 128 lowercase hex chars")?,
        None => [0u8; 64],
    };
    let req = RoutedEscalationRequest::sign_with_leaf(
        EscalationRequestInput {
            originating_chain_bytes: orig_chain,
            namespace_id: ns,
            target_scope: target,
            op_mask: f.u64("--op-mask")?,
            requested_quotas: quotas,
            requested_duration_s: f.u64("--duration")?,
            call_digest,
            untrusted_note: f.opt("--note").unwrap_or("").to_owned(),
            issued_at: now,
        },
        &leaf_kp,
    )?;
    let resp = client.post_json(
        "/v1/approvals/submit",
        &json!({ "request_hex": to_hex(&req.encode()), "now": now }),
    )?;
    println!("{resp}");
    Ok(())
}

pub(crate) fn cmd_approval_inspect(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--request-id",
            "--out-chain",
            "--out-intent",
            "--now",
        ],
    )?;
    let client = build_approval_cli_client(&f)?;
    let now = resolve_cli_now(f.opt("--now"))?;
    let resp = client.post_json(
        "/v1/approvals/inspect",
        &json!({ "request_id": f.req("--request-id")?, "now": now }),
    )?;
    if let (Some(out_intent), Some(intent_hex)) = (
        f.opt("--out-intent"),
        resp.get("intent_hex").and_then(Value::as_str),
    ) {
        write_exclusive_binary(Path::new(out_intent), &parse_lower_hex(intent_hex)?)?;
    }
    if let (Some(out_chain), Some(chain_hex)) = (
        f.opt("--out-chain"),
        resp.get("chain_hex").and_then(Value::as_str),
    ) {
        write_exclusive_binary(Path::new(out_chain), &parse_lower_hex(chain_hex)?)?;
    }
    println!("{resp}");
    Ok(())
}

pub(crate) fn cmd_approval_approve(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--request-id",
            "--member-key",
            "--webauthn-assertion",
            "--out-chain",
            "--now",
        ],
    )?;
    let client = build_approval_cli_client(&f)?;
    let now = resolve_cli_now(f.opt("--now"))?;
    let req_id_hex = f.req("--request-id")?;
    let insp = client.post_json(
        "/v1/approvals/inspect",
        &json!({ "request_id": req_id_hex, "now": now }),
    )?;
    let intent_hex = insp
        .get("intent_hex")
        .and_then(Value::as_str)
        .ok_or("approval daemon inspect missing intent_hex")?;
    let intent_bytes = parse_lower_hex(intent_hex)?;
    let member_kp = load_secret_key(Path::new(f.req("--member-key")?))?;
    let share_bytes = sign_threshold_intent_share(&intent_bytes, &member_kp)?;
    let wa_val = match f.opt("--webauthn-assertion") {
        Some(p) => WebAuthnAssertion::from_json_bytes(&read_input(Path::new(p))?)?.to_json_value(),
        None => Value::Null,
    };
    let resp = client.post_json(
        "/v1/approvals/approve",
        &json!({
            "request_id": req_id_hex,
            "share_hex": to_hex(&share_bytes),
            "webauthn_assertion": wa_val,
            "now": now,
        }),
    )?;
    if let (Some(out_chain), Some(chain_hex)) = (
        f.opt("--out-chain"),
        resp.get("chain_hex").and_then(Value::as_str),
    ) {
        write_exclusive_binary(Path::new(out_chain), &parse_lower_hex(chain_hex)?)?;
    }
    println!("{resp}");
    Ok(())
}

pub(crate) fn cmd_approval_reject(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--request-id",
            "--member-key",
            "--now",
        ],
    )?;
    let client = build_approval_cli_client(&f)?;
    let now = resolve_cli_now(f.opt("--now"))?;
    let req_id_hex = f.req("--request-id")?;
    let insp = client.post_json(
        "/v1/approvals/inspect",
        &json!({ "request_id": req_id_hex, "now": now }),
    )?;
    let intent_hex = insp
        .get("intent_hex")
        .and_then(Value::as_str)
        .ok_or("approval daemon inspect missing intent_hex")?;
    let intent_bytes = parse_lower_hex(intent_hex)?;
    let member_kp = load_secret_key(Path::new(f.req("--member-key")?))?;
    let share_bytes = sign_threshold_intent_share(&intent_bytes, &member_kp)?;
    let resp = client.post_json(
        "/v1/approvals/reject",
        &json!({
            "request_id": req_id_hex,
            "share_hex": to_hex(&share_bytes),
            "now": now,
        }),
    )?;
    println!("{resp}");
    Ok(())
}

fn build_approval_cli_client(f: &Flags<'_>) -> EeCliResult<ApprovalDaemonClient> {
    if f.opt("--socket").is_some() == f.opt("--addr").is_some() {
        return Err("specify exactly one of --socket or --addr".into());
    }
    let endpoint = match f.opt("--socket") {
        #[cfg(unix)]
        Some(sock) => ApprovalDaemonEndpoint::UnixSocket(Path::new(sock).to_path_buf()),
        #[cfg(not(unix))]
        Some(_) => return Err("--socket requires unix".into()),
        None => ApprovalDaemonEndpoint::LoopbackHttp(f.req("--addr")?.parse()?),
    };
    Ok(ApprovalDaemonClient::new(
        endpoint,
        f.req("--token")?,
        Duration::from_secs(5),
    )?)
}

fn resolve_cli_now(opt_now: Option<&str>) -> EeCliResult<u64> {
    match opt_now {
        Some(raw) => Ok(raw.parse::<u64>()?),
        None => Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
    }
}

fn parse_cli_target_scope(spec: &str) -> EeCliResult<ResourceScope> {
    if let Some(p) = spec.strip_prefix("fs:exact:") {
        return Ok(ResourceScope::parse_fs(MatchMode::Exact, p)?);
    }
    if let Some(p) = spec.strip_prefix("fs:prefix:") {
        return Ok(ResourceScope::parse_fs(MatchMode::PrefixSubtree, p)?);
    }
    if let Some(p) = spec.strip_prefix("resource:exact:") {
        return Ok(ResourceScope::parse_resource(MatchMode::Exact, p)?);
    }
    if let Some(p) = spec.strip_prefix("resource:prefix:") {
        return Ok(ResourceScope::parse_resource(MatchMode::PrefixSubtree, p)?);
    }
    Ok(ResourceScope::parse_resource(MatchMode::Exact, spec)?)
}

fn parse_cli_quotas(slot0: Option<&str>, slot1: Option<&str>) -> EeCliResult<Vec<QuotaLimit>> {
    let mut out = Vec::new();
    for (slot_id, opt) in [(0u8, slot0), (1u8, slot1)] {
        if let Some(raw) = opt {
            let (pc_s, tot_s) = raw
                .split_once(':')
                .ok_or("--quota-slotN expects <max_per_call>:<max_total>")?;
            out.push(QuotaLimit::new(
                slot_id,
                pc_s.parse::<u64>()?,
                tot_s.parse::<u64>()?,
            )?);
        }
    }
    Ok(out)
}
