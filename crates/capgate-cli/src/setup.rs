use super::CliResult;
use super::args::{ParsedArgs, parse_duration_s, parse_mode, parse_profile, parse_suite};
use capgate_protocol::{SCHEMA_VERSION, SCHEMA_VERSION_V2, to_hex};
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
    let schema = match p.opt_number("--schema")? {
        None => SCHEMA_VERSION,
        Some(1) => SCHEMA_VERSION,
        Some(2) => SCHEMA_VERSION_V2,
        Some(other) => return Err(format!("unsupported policy schema: {other}").into()),
    };
    let root = p.path("--root-pub")?;
    let gateway = p.path("--gateway-pub")?;
    let validated = Provisioning {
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
    }
    .build_with_schema(schema)?;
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
