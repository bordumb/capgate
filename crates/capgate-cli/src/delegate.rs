use super::CliResult;
use super::args::{ParsedArgs, ParsedGrant};
use super::format::CliError;
use super::home::{
    DeploymentHome, reject_home_conflicts, resolve_unit_catalog, write_private_file,
};
use capgate_protocol::{
    DelegationChain, Deployment, EncodedKey, PolicyRecord, RequestKind, TombstoneDependency, to_hex,
};
use capgate_runtime::{Artifact, RuntimeError, local_session::LocalSessionStore};
use capgate_sdk::{
    GrantParams, GrantV2Params, attenuate_grant, attenuate_grant_v2, attenuate_grant_v3,
    load_public_key, load_secret_key, mint_root_grant, mint_root_grant_v2, mint_root_grant_v3,
    read_input, sign_revoke_submission,
};
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) const GRANT_MULTI_FLAGS: &[&str] = &[
    "--exclude",
    "--exclude-exact",
    "--exclude-prefix",
    "--exclude-segment",
    "--exclude-segment-prefix",
    "--quota",
    "--depends-on",
];

pub(super) enum ResolvedCliGrant {
    V1(GrantParams),
    V2(GrantV2Params),
    V3(GrantV2Params, Vec<TombstoneDependency>),
}

pub(super) fn parse_resolved_root_grant(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
) -> CliResult<(Deployment, EncodedKey, ResolvedCliGrant)> {
    reject_home_conflicts(p, &["--audience", "--workspace"])?;
    let deployment = match home {
        Some(h) => h.deployment(),
        None => p.deployment()?,
    };
    let catalog = resolve_unit_catalog(p.opt_path("--unit-catalog"), home)?;
    let has_dep_flags = !p.multi("--depends-on").is_empty();
    let grant_params = p.grant_any_with_force_v2(has_dep_flags, &catalog)?;
    let dep_info = p.parse_depends_on_specs(&deployment)?;
    let child_pub = load_public_key(p.path("--child-pub")?)?;
    let resolved = match (grant_params, dep_info) {
        (ParsedGrant::V1(params), None) => ResolvedCliGrant::V1(params),
        (ParsedGrant::V2(params), None) => ResolvedCliGrant::V2(params),
        (ParsedGrant::V2(mut params), Some((deps, max_exp))) => {
            clamp_grant_exp(&mut params, max_exp)?;
            ResolvedCliGrant::V3(params, deps)
        }
        (ParsedGrant::V1(_), Some(_)) => {
            return Err("--depends-on requires schema v2/v3 grant parameters".into());
        }
    };
    Ok((deployment, child_pub, resolved))
}

pub(super) fn parse_resolved_attenuation(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
) -> CliResult<(Vec<u8>, EncodedKey, ResolvedCliGrant)> {
    let catalog = resolve_unit_catalog(p.opt_path("--unit-catalog"), home)?;
    let has_dep_flags = !p.multi("--depends-on").is_empty();
    let grant_params = p.grant_any_with_force_v2(has_dep_flags, &catalog)?;
    let parent_chain = read_input(p.path("--parent-chain")?)?;
    let parsed_parent = DelegationChain::decode_exact(&parent_chain)?;
    let parent_has_v3 = parsed_parent
        .hops()
        .last()
        .is_some_and(|h| !h.dependencies().is_empty());
    let dep_info = p.parse_depends_on_specs(&parsed_parent.hops()[0].body().deployment)?;
    let child_pub = load_public_key(p.path("--child-pub")?)?;
    let resolved = match (grant_params, dep_info, parent_has_v3) {
        (ParsedGrant::V1(params), None, false) => ResolvedCliGrant::V1(params),
        (ParsedGrant::V2(params), None, false) => ResolvedCliGrant::V2(params),
        (ParsedGrant::V1(v1), None, true) => {
            ResolvedCliGrant::V3(lift_v1_to_v2_params(v1), Vec::new())
        }
        (ParsedGrant::V2(mut params), dep_opt, _) => {
            let deps = match dep_opt {
                Some((deps, max_exp)) => {
                    clamp_grant_exp(&mut params, max_exp)?;
                    deps
                }
                None => Vec::new(),
            };
            ResolvedCliGrant::V3(params, deps)
        }
        (ParsedGrant::V1(_), Some(_), _) => {
            return Err("cross-branch dependencies require schema v2/v3 grant parameters".into());
        }
    };
    Ok((parent_chain, child_pub, resolved))
}

fn lift_v1_to_v2_params(v1: GrantParams) -> GrantV2Params {
    GrantV2Params {
        namespace_id: capgate_protocol::NAMESPACE_FILESYSTEM,
        scope: v1.scope,
        excludes: Vec::new(),
        quotas: Vec::new(),
        mask: v1.mask,
        can_delegate: v1.can_delegate,
        not_before: v1.not_before,
        exp: v1.exp,
    }
}

pub(super) fn grant(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        rest,
        &[
            "--home",
            "--root-key",
            "--child-pub",
            "--audience",
            "--workspace",
            "--namespace",
            "--match",
            "--scope",
            "--mask",
            "--ops",
            "--not-before",
            "--issued-at",
            "--exp",
            "--ttl",
            "--unit-catalog",
            "--out",
        ],
        GRANT_MULTI_FLAGS,
        &["--can-delegate"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let (deployment, child_pub, resolved) = parse_resolved_root_grant(&p, home.as_ref())?;
    let root_key_path = resolve_root_key_path(&p, home.as_ref())?;
    let root_key = load_secret_key(&root_key_path)?;
    let bytes = match resolved {
        ResolvedCliGrant::V1(params) => mint_root_grant(&root_key, &child_pub, deployment, params)?,
        ResolvedCliGrant::V2(params) => {
            mint_root_grant_v2(&root_key, &child_pub, deployment, params)?
        }
        ResolvedCliGrant::V3(params, deps) => {
            mint_root_grant_v3(&root_key, &child_pub, deployment, params, deps)?
        }
    };
    let protected = vec![
        ("--root-key", root_key_path.as_path()),
        ("--child-pub", p.path("--child-pub")?),
    ];
    Ok(capgate_runtime::write_artifact(
        p.path("--out")?,
        Artifact::Grant(&bytes),
        &protected,
    )?)
}

pub(super) fn attenuate(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        rest,
        &[
            "--home",
            "--parent-key",
            "--parent-chain",
            "--child-pub",
            "--namespace",
            "--match",
            "--scope",
            "--mask",
            "--ops",
            "--not-before",
            "--issued-at",
            "--exp",
            "--ttl",
            "--unit-catalog",
            "--out",
        ],
        GRANT_MULTI_FLAGS,
        &["--can-delegate"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let (parent_chain, child_pub, resolved) = parse_resolved_attenuation(&p, home.as_ref())?;
    let parent_key = load_secret_key(p.path("--parent-key")?)?;
    let bytes = match resolved {
        ResolvedCliGrant::V1(params) => {
            attenuate_grant(&parent_key, &parent_chain, &child_pub, params)?
        }
        ResolvedCliGrant::V2(params) => {
            attenuate_grant_v2(&parent_key, &parent_chain, &child_pub, params)?
        }
        ResolvedCliGrant::V3(params, deps) => {
            attenuate_grant_v3(&parent_key, &parent_chain, &child_pub, params, deps)?
        }
    };
    p.write(
        Artifact::Grant(&bytes),
        &["--parent-key", "--parent-chain", "--child-pub"],
    )
}

fn clamp_grant_exp(params: &mut GrantV2Params, max_exp: u64) -> CliResult<()> {
    params.exp = params.exp.min(max_exp);
    if params.exp <= params.not_before {
        return Err(
            "clamped --exp (bounded by --depends-on session lifetime) is <= --not-before".into(),
        );
    }
    Ok(())
}

pub(super) fn revoke(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--home",
            "--issuer-key",
            "--target-chain",
            "--index",
            "--policy",
            "--issued-at",
            "--out",
            "--socket",
            "--gateway-pub",
        ],
        &["--submit", "--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    reject_home_conflicts(&p, &["--policy"])?;
    let index = parse_hop_index(&p)?;
    let issuer_path = resolve_issuer_key_path(&p, home.as_ref())?;
    let issuer = load_secret_key(&issuer_path)?;
    let policy_path = match home.as_ref() {
        Some(h) => h.policy_path(),
        None => p.path("--policy")?.to_path_buf(),
    };
    let chain_bytes = read_input(p.path("--target-chain")?)?;
    let policy = PolicyRecord::decode_exact(&read_input(&policy_path)?)?;
    let bytes = sign_revoke_submission(&chain_bytes, index, &issuer, &policy, p.issued_at()?)?;
    dispatch_revoke_output(
        &p,
        home.as_ref(),
        &issuer,
        &issuer_path,
        &policy_path,
        &bytes,
    )
}

fn dispatch_revoke_output(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    issuer: &capgate_sdk::KeyPair,
    issuer_path: &Path,
    policy_path: &Path,
    order_bytes: &[u8],
) -> CliResult<()> {
    let targets = usize::from(p.opt("--out").is_some())
        + usize::from(p.opt("--socket").is_some())
        + usize::from(p.has("--submit"));
    if targets != 1 {
        return Err(CliError::new(
            "conflicting_flags",
            "specify exactly one of --out PATH, --socket PATH, or --submit",
        )
        .into());
    }
    if let Some(out) = p.opt_path("--out") {
        let protected = vec![
            ("--issuer-key", issuer_path),
            ("--target-chain", p.path("--target-chain")?),
            ("--policy", policy_path),
        ];
        return Ok(capgate_runtime::write_artifact(
            out,
            Artifact::Submission(order_bytes),
            &protected,
        )?);
    }
    submit_signed_revoke_order(
        p.opt_path("--socket"),
        p.opt_path("--gateway-pub"),
        home,
        issuer,
        order_bytes,
        &[],
        p.has("--json"),
    )
}

/// Submit an already-signed revocation order via `--socket` or local `--home` gateway,
/// preserving the signed order bytes on uncertain transport outcomes (`Spec 0029 §4.6`).
pub(super) fn submit_signed_revoke_order(
    socket: Option<&Path>,
    gateway_pub_opt: Option<&Path>,
    home: Option<&DeploymentHome>,
    issuer: &capgate_sdk::KeyPair,
    order_bytes: &[u8],
    also_ended: &[capgate_protocol::ObjectId],
    as_json: bool,
) -> CliResult<()> {
    let result = send_revoke_order(socket, gateway_pub_opt, home, issuer, order_bytes)?;
    match result {
        Ok(receipt) => print_revoke_ack(&receipt, also_ended, as_json),
        Err(err @ RuntimeError::SubmissionUncertain(_)) => {
            let saved = preserve_order_file(home.map(DeploymentHome::root), order_bytes)?;
            Err(CliError::new(
                "revocation_unconfirmed",
                format!(
                    "revocation unconfirmed ({err}); signed order saved to {}",
                    saved.display()
                ),
            )
            .with_why("re-submit the saved order file to confirm the revocation latch")
            .into())
        }
        Err(err) => Err(err.into()),
    }
}

fn send_revoke_order(
    socket: Option<&Path>,
    gateway_pub_opt: Option<&Path>,
    home: Option<&DeploymentHome>,
    issuer: &capgate_sdk::KeyPair,
    order_bytes: &[u8],
) -> CliResult<Result<capgate_runtime::ActionResult, RuntimeError>> {
    if let Some(sock) = socket {
        #[cfg(not(unix))]
        {
            let _ = (sock, gateway_pub_opt, issuer);
            return Err("remote --socket revocation requires Unix".into());
        }
        #[cfg(unix)]
        {
            let gw_pub_path = match (gateway_pub_opt, home) {
                (Some(gp), _) => gp.to_path_buf(),
                (None, Some(h)) => h.gateway_pub_path(),
                (None, None) => {
                    return Err("--socket requires --gateway-pub PATH (or --home)".into());
                }
            };
            let gateway_pub = load_public_key(&gw_pub_path)?;
            let mut client = capgate_runtime::GatewayClient::connect(sock, &gateway_pub, issuer)?;
            return Ok(client.submit_revoke_report(order_bytes).map(|r| r.receipt));
        }
    }
    let h = home.ok_or("--submit requires --home DIR (or supply --socket)")?;
    #[cfg(unix)]
    if let Some(mut client) = connect_running_session_gateway(h, issuer)? {
        return Ok(client.submit_revoke_report(order_bytes).map(|r| r.receipt));
    }
    let owned = h.gateway_config_owned()?;
    let tmp_order = preserve_order_file(Some(h.root()), order_bytes)?;
    let res = owned.as_config().submit_file_with_genesis_check(
        false,
        RequestKind::Revoke,
        &tmp_order,
        load_secret_key,
        |_| {},
    );
    let _ = std::fs::remove_file(&tmp_order);
    Ok(res.and_then(|r| {
        r.checkpoint?;
        let _ = r.export?;
        Ok(r.receipt)
    }))
}

/// A running enforced session holds the lock on its home's state, so an order must go through
/// that session's gateway. Connecting authenticates it against the pinned gateway key, which
/// skips stale entries left by a crashed session.
#[cfg(unix)]
fn connect_running_session_gateway<'a>(
    home: &DeploymentHome,
    issuer: &'a capgate_sdk::KeyPair,
) -> CliResult<Option<capgate_runtime::GatewayClient<'a>>> {
    let gateway_pub = load_public_key(&home.gateway_pub_path())?;
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    Ok(store
        .list_session_gateway_sockets()?
        .iter()
        .find_map(|sock| capgate_runtime::GatewayClient::connect(sock, &gateway_pub, issuer).ok()))
}

fn preserve_order_file(base_dir: Option<&Path>, order_bytes: &[u8]) -> CliResult<PathBuf> {
    let dir = base_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let nonce = capgate_runtime::random_object_id()?;
    let path = dir.join(format!(
        "unconfirmed-revoke-{}.bin",
        to_hex(nonce.as_bytes())
    ));
    write_private_file(&path, order_bytes)?;
    Ok(path)
}

fn print_revoke_ack(
    receipt: &capgate_runtime::ActionResult,
    also_ended: &[capgate_protocol::ObjectId],
    as_json: bool,
) -> CliResult<()> {
    let receipt_hex = to_hex(receipt.auth_receipt_id.as_bytes());
    let ended_hex: Vec<String> = also_ended.iter().map(|id| to_hex(id.as_bytes())).collect();
    let mut out = std::io::stdout().lock();
    if as_json {
        let val = json!({
            "decision": format!("{:?}", receipt.decision.decision),
            "reason": format!("{:?}", receipt.decision.reason),
            "replayed": receipt.replayed,
            "receipt_id": receipt_hex,
            "also_ended": ended_hex,
        });
        writeln!(out, "{val}")?;
    } else if ended_hex.is_empty() {
        writeln!(out, "revoked receipt={receipt_hex}")?;
    } else {
        writeln!(
            out,
            "revoked receipt={receipt_hex} also_ended={}",
            ended_hex.join(",")
        )?;
    }
    out.flush()?;
    Ok(())
}

fn parse_hop_index(p: &ParsedArgs) -> CliResult<u8> {
    let index_u64 = p.number("--index")?;
    let index = u8::try_from(index_u64)
        .map_err(|_| format!("--index out of range (0..=7): {index_u64}"))?;
    if index as usize >= capgate_protocol::MAX_HOPS {
        return Err(format!("--index out of range (0..=7): {index}").into());
    }
    Ok(index)
}

fn resolve_root_key_path(p: &ParsedArgs, home: Option<&DeploymentHome>) -> CliResult<PathBuf> {
    if let Some(explicit) = p.opt_path("--root-key") {
        return Ok(explicit.to_path_buf());
    }
    if let Some(h) = home {
        if !h.has_root_key() || !h.root_key_path().is_file() {
            return Err(CliError::new(
                "missing_root_key",
                "deployment home has no local root.key (initialized with --root-pub)",
            )
            .with_why("pass --root-key PATH or use 'capgate cosign'")
            .into());
        }
        return Ok(h.root_key_path());
    }
    Err("missing required flag --root-key".into())
}

fn resolve_issuer_key_path(p: &ParsedArgs, home: Option<&DeploymentHome>) -> CliResult<PathBuf> {
    if let Some(explicit) = p.opt_path("--issuer-key") {
        return Ok(explicit.to_path_buf());
    }
    if let Some(h) = home
        && h.has_root_key()
        && h.root_key_path().is_file()
    {
        return Ok(h.root_key_path());
    }
    Err("missing required flag --issuer-key".into())
}
