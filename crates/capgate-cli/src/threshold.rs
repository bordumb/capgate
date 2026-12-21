use super::CliResult;
use super::args::ParsedArgs;
use super::help::{is_help, print_help};
use capgate_protocol::{PolicyRecord, to_hex};
use capgate_runtime::Artifact;
use capgate_sdk::{
    assemble_threshold_intent, build_threshold_public_key, load_public_key, load_secret_key,
    prepare_threshold_attenuation, prepare_threshold_revocation, prepare_threshold_root_grant,
    public_key_id, read_input, save_public_key, sign_threshold_intent_share,
};
use std::io::Write;
use std::path::Path;

const PREPARE_GRANT_USAGE: &str = "Usage: capgate cosign prepare-grant --threshold-pub PATH --child-pub PATH --audience NAME --workspace ID --match <exact|prefix> --scope PATH (--mask MASK | --ops read_file,list_directory,write_file) --not-before SEC --exp SEC --out PATH [--can-delegate]";
const PREPARE_ATTENUATE_USAGE: &str = "Usage: capgate cosign prepare-attenuate --threshold-pub PATH --parent-chain PATH --child-pub PATH --match <exact|prefix> --scope PATH (--mask MASK | --ops read_file,list_directory,write_file) --not-before SEC --exp SEC --out PATH [--can-delegate]";
const PREPARE_REVOKE_USAGE: &str = "Usage: capgate cosign prepare-revoke --threshold-pub PATH --target-chain PATH --index <0..7> --policy PATH --out PATH [--issued-at SEC]";
const SIGN_SHARE_USAGE: &str =
    "Usage: capgate cosign sign-share --intent PATH --signer-key PATH --out PATH";
const ASSEMBLE_USAGE: &str =
    "Usage: capgate cosign assemble --intent PATH --share PATH ... --out PATH";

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
        "prepare-grant" => {
            if is_help(tail) {
                return print_help(PREPARE_GRANT_USAGE);
            }
            let p = ParsedArgs::parse(
                tail,
                &[
                    "--threshold-pub",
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
            let bytes = prepare_threshold_root_grant(
                &load_public_key(p.path("--threshold-pub")?)?,
                &load_public_key(p.path("--child-pub")?)?,
                p.deployment()?,
                p.grant()?,
            )?;
            p.write(Artifact::Grant(&bytes), &["--threshold-pub", "--child-pub"])
        }
        "prepare-attenuate" => {
            if is_help(tail) {
                return print_help(PREPARE_ATTENUATE_USAGE);
            }
            let p = ParsedArgs::parse(
                tail,
                &[
                    "--threshold-pub",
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
            let bytes = prepare_threshold_attenuation(
                &load_public_key(p.path("--threshold-pub")?)?,
                &read_input(p.path("--parent-chain")?)?,
                &load_public_key(p.path("--child-pub")?)?,
                p.grant()?,
            )?;
            p.write(
                Artifact::Grant(&bytes),
                &["--threshold-pub", "--parent-chain", "--child-pub"],
            )
        }
        "prepare-revoke" => {
            if is_help(tail) {
                return print_help(PREPARE_REVOKE_USAGE);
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
        "sign-share" => {
            if is_help(tail) {
                return print_help(SIGN_SHARE_USAGE);
            }
            let p = ParsedArgs::parse(tail, &["--intent", "--signer-key", "--out"], &[])?;
            let bytes = sign_threshold_intent_share(
                &read_input(p.path("--intent")?)?,
                &load_secret_key(p.path("--signer-key")?)?,
            )?;
            p.write(Artifact::Submission(&bytes), &["--intent", "--signer-key"])
        }
        "assemble" => {
            if is_help(tail) {
                return print_help(ASSEMBLE_USAGE);
            }
            let p = ParsedArgs::parse_with_multi(tail, &["--intent", "--out"], &["--share"], &[])?;
            let share_paths = p.multi("--share");
            if share_paths.is_empty() || share_paths.len() > capgate_protocol::MAX_THRESHOLD_MEMBERS
            {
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
        _ => Err(
            "expected cosign <prepare-grant|prepare-attenuate|prepare-revoke|sign-share|assemble>"
                .into(),
        ),
    }
}
