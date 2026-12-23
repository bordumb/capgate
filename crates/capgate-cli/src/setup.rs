use super::CliResult;
use super::args::{
    ParsedArgs, parse_duration_s, parse_mode, parse_profile, parse_read_log_mode, parse_suite,
};
use capgate_protocol::{
    ObservationPolicy, SCHEMA_VERSION, SCHEMA_VERSION_V2, SCHEMA_VERSION_V3, to_hex,
};
use capgate_runtime::{ProvisionFiles, migrate_epoch_windows};
use capgate_sdk::{Provisioning, generate_keypair, load_effective_intervals, load_public_key};

pub(super) fn keygen(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(rest, &["--suite", "--out-key", "--out-pub"], &[])?;
    let suite = parse_suite(p.req("--suite")?)?;
    let kid = generate_keypair(suite, p.path("--out-key")?, p.path("--out-pub")?)?;
    println!("generated {:?} keypair kid={}", suite, to_hex(&kid));
    Ok(())
}

pub(super) fn migrate_windows(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--audience",
            "--workspace",
            "--state",
            "--effective-intervals",
        ],
        &[],
    )?;

    let count = migrate_epoch_windows(
        p.path("--state")?,
        &p.deployment()?,
        p.path("--effective-intervals")?,
        load_effective_intervals,
    )?;
    println!("migrated {count} epoch windows");
    Ok(())
}

pub(super) fn provision(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--audience",
            "--workspace",
            "--profile",
            "--mode",
            "--epoch",
            "--ttl-limit",
            "--skew",
            "--schema",
            "--read-log",
            "--root-pub",
            "--gateway-pub",
            "--valid-from",
            "--valid-until",
            "--state",
            "--workspace-dir",
            "--out-policy",
            "--out-trust",
        ],
        &[],
    )?;

    let epoch_num = p.number("--epoch")?;
    let valid_from = p.number("--valid-from")?;
    let valid_until = p.number("--valid-until")?;
    let read_log = p.opt("--read-log").map(parse_read_log_mode).transpose()?;
    let schema = match (p.opt_number("--schema")?, read_log) {
        (None, None) => SCHEMA_VERSION,
        (None, Some(_)) | (Some(3), Some(_)) => SCHEMA_VERSION_V3,
        (Some(1), None) => SCHEMA_VERSION,
        (Some(2), None) => SCHEMA_VERSION_V2,
        (Some(3), None) => {
            return Err("policy schema 3 requires --read-log fast|strict".into());
        }
        (Some(_), Some(_)) => {
            return Err("--read-log requires policy schema 3 (or omit --schema)".into());
        }
        (Some(other), None) => return Err(format!("unsupported policy schema: {other}").into()),
    };
    let root = p.path("--root-pub")?;
    let gateway = p.path("--gateway-pub")?;
    let prov = Provisioning {
        deployment: p.deployment()?,
        profile: parse_profile(p.req("--profile")?)?,
        mode: parse_mode(p.req("--mode")?)?,
        epoch: epoch_num,
        ttl_limit: p
            .opt("--ttl-limit")
            .map(parse_duration_s)
            .transpose()?
            .unwrap_or(86_400),
        skew: p.opt_number("--skew")?.unwrap_or(30),
        root: load_public_key(root)?,
        gateway: load_public_key(gateway)?,
        valid_from,
        valid_until,
    };
    let validated = match read_log {
        Some(release) => {
            prov.build_with_observation(ObservationPolicy::default_filesystem(release))?
        }
        None => prov.build_with_schema(schema)?,
    };
    ProvisionFiles {
        root_public: Some(root),
        gateway_public: Some(gateway),
        policy: p.opt_path("--out-policy"),
        trust: p.opt_path("--out-trust"),
    }
    .provision(
        p.path("--state")?,
        p.path("--workspace-dir")?,
        &validated,
        valid_from,
        valid_until,
    )?;
    println!(
        "provisioned deployment epoch={epoch_num} policy_digest={}",
        to_hex(validated.policy_digest().as_bytes())
    );
    Ok(())
}
