use super::CliResult;
use super::args::{ParsedArgs, ParsedGrant};
use capgate_protocol::{
    DelegationChain, Deployment, EncodedKey, PolicyRecord, TombstoneDependency,
};
use capgate_runtime::Artifact;
use capgate_sdk::{
    GrantParams, GrantV2Params, attenuate_grant, attenuate_grant_v2, attenuate_grant_v3,
    load_public_key, load_secret_key, mint_root_grant, mint_root_grant_v2, mint_root_grant_v3,
    read_input, sign_revoke_submission,
};

pub(super) const GRANT_MULTI_FLAGS: &[&str] = &[
    "--exclude-exact",
    "--exclude-prefix",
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
) -> CliResult<(Deployment, EncodedKey, ResolvedCliGrant)> {
    let deployment = p.deployment()?;
    let has_dep_flags = !p.multi("--depends-on").is_empty();
    let grant_params = p.grant_any_with_force_v2(has_dep_flags)?;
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
) -> CliResult<(Vec<u8>, EncodedKey, ResolvedCliGrant)> {
    let has_dep_flags = !p.multi("--depends-on").is_empty();
    let grant_params = p.grant_any_with_force_v2(has_dep_flags)?;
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
            "--exp",
            "--out",
        ],
        GRANT_MULTI_FLAGS,
        &["--can-delegate"],
    )?;
    let (deployment, child_pub, resolved) = parse_resolved_root_grant(&p)?;
    let root_key = load_secret_key(p.path("--root-key")?)?;
    let bytes = match resolved {
        ResolvedCliGrant::V1(params) => mint_root_grant(&root_key, &child_pub, deployment, params)?,
        ResolvedCliGrant::V2(params) => {
            mint_root_grant_v2(&root_key, &child_pub, deployment, params)?
        }
        ResolvedCliGrant::V3(params, deps) => {
            mint_root_grant_v3(&root_key, &child_pub, deployment, params, deps)?
        }
    };
    p.write(Artifact::Grant(&bytes), &["--root-key", "--child-pub"])
}

pub(super) fn attenuate(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        rest,
        &[
            "--parent-key",
            "--parent-chain",
            "--child-pub",
            "--namespace",
            "--match",
            "--scope",
            "--mask",
            "--ops",
            "--not-before",
            "--exp",
            "--out",
        ],
        GRANT_MULTI_FLAGS,
        &["--can-delegate"],
    )?;
    let (parent_chain, child_pub, resolved) = parse_resolved_attenuation(&p)?;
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
            "--issuer-key",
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

    let issuer = load_secret_key(p.path("--issuer-key")?)?;
    let chain_bytes = read_input(p.path("--target-chain")?)?;
    let policy = PolicyRecord::decode_exact(&read_input(p.path("--policy")?)?)?;
    let issued_at = p.issued_at()?;
    let bytes = sign_revoke_submission(&chain_bytes, index, &issuer, &policy, issued_at)?;
    p.write(
        Artifact::Submission(&bytes),
        &["--issuer-key", "--target-chain", "--policy"],
    )
}
