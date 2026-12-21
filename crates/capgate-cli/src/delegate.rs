use super::CliResult;
use super::args::ParsedArgs;
use capgate_protocol::PolicyRecord;
use capgate_runtime::Artifact;
use capgate_sdk::{
    attenuate_grant, load_public_key, load_secret_key, mint_root_grant, read_input,
    sign_revoke_submission,
};

pub(super) fn grant(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--root-key",
            "--child-pub",
            "--audience",
            "--workspace",
            "--match",
            "--scope",
            "--mask",
            "--ops",
            "--not-before",
            "--exp",
            "--out",
        ],
        &["--can-delegate"],
    )?;

    let deployment = p.deployment()?;
    let params = p.grant()?;
    let bytes = mint_root_grant(
        &load_secret_key(p.path("--root-key")?)?,
        &load_public_key(p.path("--child-pub")?)?,
        deployment,
        params,
    )?;
    p.write(Artifact::Grant(&bytes), &["--root-key", "--child-pub"])
}

pub(super) fn attenuate(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--parent-key",
            "--parent-chain",
            "--child-pub",
            "--match",
            "--scope",
            "--mask",
            "--ops",
            "--not-before",
            "--exp",
            "--out",
        ],
        &["--can-delegate"],
    )?;

    let params = p.grant()?;
    let bytes = attenuate_grant(
        &load_secret_key(p.path("--parent-key")?)?,
        &read_input(p.path("--parent-chain")?)?,
        &load_public_key(p.path("--child-pub")?)?,
        params,
    )?;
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
