use super::CliResult;
use super::args::{ParsedArgs, ParsedGrant};
use capgate_protocol::PolicyRecord;
use capgate_runtime::Artifact;
use capgate_sdk::{
    attenuate_grant, attenuate_grant_v2, load_public_key, load_secret_key, mint_root_grant,
    mint_root_grant_v2, read_input, sign_revoke_submission,
};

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
        &["--exclude-exact", "--exclude-prefix", "--quota"],
        &["--can-delegate"],
    )?;

    let deployment = p.deployment()?;
    let grant_params = p.grant_any()?;
    let root_key = load_secret_key(p.path("--root-key")?)?;
    let child_pub = load_public_key(p.path("--child-pub")?)?;
    let bytes = match grant_params {
        ParsedGrant::V1(params) => mint_root_grant(&root_key, &child_pub, deployment, params)?,
        ParsedGrant::V2(params) => mint_root_grant_v2(&root_key, &child_pub, deployment, params)?,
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
        &["--exclude-exact", "--exclude-prefix", "--quota"],
        &["--can-delegate"],
    )?;

    let grant_params = p.grant_any()?;
    let parent_key = load_secret_key(p.path("--parent-key")?)?;
    let parent_chain = read_input(p.path("--parent-chain")?)?;
    let child_pub = load_public_key(p.path("--child-pub")?)?;
    let bytes = match grant_params {
        ParsedGrant::V1(params) => attenuate_grant(&parent_key, &parent_chain, &child_pub, params)?,
        ParsedGrant::V2(params) => {
            attenuate_grant_v2(&parent_key, &parent_chain, &child_pub, params)?
        }
    };
    p.write(
        Artifact::Grant(&bytes),
        &["--parent-key", "--parent-chain", "--child-pub"],
    )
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
