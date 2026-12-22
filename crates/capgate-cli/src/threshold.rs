use super::CliResult;
use super::args::ParsedArgs;
use super::delegate::{
    GRANT_MULTI_FLAGS, ResolvedCliGrant, parse_resolved_attenuation, parse_resolved_root_grant,
};
use super::help::{detect_help_mode, render_command_help};
use super::home::DeploymentHome;
use capgate_protocol::{PolicyRecord, to_hex};
use capgate_runtime::Artifact;
use capgate_sdk::{
    assemble_threshold_intent, build_threshold_public_key, load_public_key, load_secret_key,
    prepare_threshold_attenuation, prepare_threshold_attenuation_v2,
    prepare_threshold_attenuation_v3, prepare_threshold_revocation, prepare_threshold_root_grant,
    prepare_threshold_root_grant_v2, prepare_threshold_root_grant_v3, public_key_id, read_input,
    save_public_key, sign_threshold_intent_share,
};
use std::io::Write;
use std::path::Path;

pub(super) fn threshold_key(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(rest, &["--threshold", "--out"], &["--member"], &[])?;
    let k_u64 = p.number("--threshold")?;
    let k =
        u8::try_from(k_u64).map_err(|_| format!("--threshold out of range (1..=4): {k_u64}"))?;
    let member_paths = p.multi("--member");
    if member_paths.is_empty() || member_paths.len() > capgate_protocol::MAX_THRESHOLD_MEMBERS {
        return Err("threshold-key requires 1..=4 --member public key files".into());
    }
    let out_path = p.path("--out")?;
    let mut members = Vec::with_capacity(member_paths.len());
    for mp in member_paths {
        let mpath = Path::new(mp);
        if mpath == out_path {
            return Err("--out must be distinct from all --member paths".into());
        }
        members.push(load_public_key(mpath)?);
    }
    let n = members.len();
    let key = build_threshold_public_key(k, members)?;
    save_public_key(out_path, &key)?;
    let kid = to_hex(&public_key_id(&key));
    writeln!(
        std::io::stdout().lock(),
        "assembled ThresholdV1 key k={k} n={n} kid={kid}"
    )?;
    Ok(())
}

pub(super) fn cosign(rest: &[String]) -> CliResult<()> {
    let sub = rest.first().map(String::as_str).ok_or(
        "expected cosign <prepare-grant|prepare-attenuate|prepare-revoke|sign-share|assemble>",
    )?;
    let tail = &rest[1..];
    match sub {
        "prepare-grant" => cosign_prepare_grant(tail),
        "prepare-attenuate" => cosign_prepare_attenuate(tail),
        "prepare-revoke" => cosign_prepare_revoke(tail),
        "sign-share" => cosign_sign_share(tail),
        "assemble" => cosign_assemble(tail),
        _ => Err(
            "expected cosign <prepare-grant|prepare-attenuate|prepare-revoke|sign-share|assemble>"
                .into(),
        ),
    }
}

fn cosign_prepare_grant(tail: &[String]) -> CliResult<()> {
    if let Some(mode) = detect_help_mode(tail) {
        let _ = render_command_help(&["cosign", "prepare-grant"], mode)?;
        return Ok(());
    }
    let p = ParsedArgs::parse_with_multi(
        tail,
        &[
            "--home",
            "--threshold-pub",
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
    let threshold_pub = load_public_key(p.path("--threshold-pub")?)?;
    let bytes = match resolved {
        ResolvedCliGrant::V1(params) => {
            prepare_threshold_root_grant(&threshold_pub, &child_pub, deployment, params)?
        }
        ResolvedCliGrant::V2(params) => {
            prepare_threshold_root_grant_v2(&threshold_pub, &child_pub, deployment, params)?
        }
        ResolvedCliGrant::V3(params, deps) => {
            prepare_threshold_root_grant_v3(&threshold_pub, &child_pub, deployment, params, deps)?
        }
    };
    p.write(Artifact::Grant(&bytes), &["--threshold-pub", "--child-pub"])
}

fn cosign_prepare_attenuate(tail: &[String]) -> CliResult<()> {
    if let Some(mode) = detect_help_mode(tail) {
        let _ = render_command_help(&["cosign", "prepare-attenuate"], mode)?;
        return Ok(());
    }
    let p = ParsedArgs::parse_with_multi(
        tail,
        &[
            "--home",
            "--threshold-pub",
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
    let threshold_pub = load_public_key(p.path("--threshold-pub")?)?;
    let bytes = match resolved {
        ResolvedCliGrant::V1(params) => {
            prepare_threshold_attenuation(&threshold_pub, &parent_chain, &child_pub, params)?
        }
        ResolvedCliGrant::V2(params) => {
            prepare_threshold_attenuation_v2(&threshold_pub, &parent_chain, &child_pub, params)?
        }
        ResolvedCliGrant::V3(params, deps) => prepare_threshold_attenuation_v3(
            &threshold_pub,
            &parent_chain,
            &child_pub,
            params,
            deps,
        )?,
    };
    p.write(
        Artifact::Grant(&bytes),
        &["--threshold-pub", "--parent-chain", "--child-pub"],
    )
}

fn cosign_prepare_revoke(tail: &[String]) -> CliResult<()> {
    if let Some(mode) = detect_help_mode(tail) {
        let _ = render_command_help(&["cosign", "prepare-revoke"], mode)?;
        return Ok(());
    }
    let p = ParsedArgs::parse(
        tail,
        &[
            "--threshold-pub",
            "--target-chain",
            "--index",
            "--policy",
            "--issued-at",
            "--out",
        ],
        &[],
    )?;
    let index_u64 = p.number("--index")?;
    let index = u8::try_from(index_u64)
        .map_err(|_| format!("--index out of range (0..=7): {index_u64}"))?;
    if index as usize >= capgate_protocol::MAX_HOPS {
        return Err(format!("--index out of range (0..=7): {index}").into());
    }
    let policy = PolicyRecord::decode_exact(&read_input(p.path("--policy")?)?)?;
    let bytes = prepare_threshold_revocation(
        &load_public_key(p.path("--threshold-pub")?)?,
        &read_input(p.path("--target-chain")?)?,
        index,
        &policy,
        p.issued_at()?,
    )?;
    p.write(
        Artifact::Submission(&bytes),
        &["--threshold-pub", "--target-chain", "--policy"],
    )
}

fn cosign_sign_share(tail: &[String]) -> CliResult<()> {
    if let Some(mode) = detect_help_mode(tail) {
        let _ = render_command_help(&["cosign", "sign-share"], mode)?;
        return Ok(());
    }
    let p = ParsedArgs::parse(tail, &["--intent", "--signer-key", "--out"], &[])?;
    let bytes = sign_threshold_intent_share(
        &read_input(p.path("--intent")?)?,
        &load_secret_key(p.path("--signer-key")?)?,
    )?;
    p.write(Artifact::Submission(&bytes), &["--intent", "--signer-key"])
}

fn cosign_assemble(tail: &[String]) -> CliResult<()> {
    if let Some(mode) = detect_help_mode(tail) {
        let _ = render_command_help(&["cosign", "assemble"], mode)?;
        return Ok(());
    }
    let p = ParsedArgs::parse_with_multi(tail, &["--intent", "--out"], &["--share"], &[])?;
    let share_paths = p.multi("--share");
    if share_paths.is_empty() || share_paths.len() > capgate_protocol::MAX_THRESHOLD_MEMBERS {
        return Err("cosign assemble requires 1..=4 --share files".into());
    }
    let out_path = p.path("--out")?;
    let intent_path = p.path("--intent")?;
    let mut shares = Vec::with_capacity(share_paths.len());
    for sp in share_paths {
        let spath = Path::new(sp);
        if spath == out_path {
            return Err("--out must be distinct from all --share paths".into());
        }
        shares.push(read_input(spath)?);
    }
    let bytes = assemble_threshold_intent(&read_input(intent_path)?, &shares)?;
    p.write(Artifact::Submission(&bytes), &["--intent"])
}
