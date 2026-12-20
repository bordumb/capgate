use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, Deployment, EnforcementMode, ExecOutcome,
    MatchMode, ObjectId, PolicyRecord, ProfileId, RequestKind, ResourceScope, SCHEMA_VERSION,
    SuiteId, parse_lower_hex, to_hex,
};
use capgate_runtime::{
    ActionResult, Artifact, ExportPaths, GatewayConfig, McpSession, ProvisionFiles,
    migrate_epoch_windows, write_artifact,
};
use capgate_sdk::{
    GrantParams, Provisioning, ReceiptBundle, VerificationRequirements, attenuate_grant,
    generate_keypair, load_effective_intervals, load_public_key, load_secret_key, mint_root_grant,
    read_input, sign_action_submission, sign_revoke_submission, sign_typed_action,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

fn now_unix_s() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock before UNIX epoch".into())
}

/// Strict CLI flag parser rejecting unknown flags, duplicate flags, missing values, and stray args.
struct ParsedArgs {
    values: BTreeMap<String, String>,
    switches: BTreeSet<String>,
}

impl ParsedArgs {
    fn parse(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut switches = BTreeSet::new();
        let mut i = 0;
        while i < args.len() {
            let flag = &args[i];
            if value_flags.contains(&flag.as_str()) {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                if values.insert(flag.clone(), val.clone()).is_some() {
                    return Err(format!("duplicate flag {flag}"));
                }
                i += 2;
            } else if bool_flags.contains(&flag.as_str()) {
                if !switches.insert(flag.clone()) {
                    return Err(format!("duplicate flag {flag}"));
                }
                i += 1;
            } else {
                return Err(format!("unknown or unexpected argument: {flag}"));
            }
        }
        Ok(Self { values, switches })
    }

    fn req(&self, flag: &str) -> Result<&str, String> {
        self.values
            .get(flag)
            .map(String::as_str)
            .ok_or_else(|| format!("missing required flag {flag}"))
    }

    fn opt(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }

    fn has(&self, flag: &str) -> bool {
        self.switches.contains(flag)
    }

    fn path(&self, flag: &str) -> CliResult<&Path> {
        Ok(Path::new(self.req(flag)?))
    }
    fn opt_path(&self, flag: &str) -> Option<&Path> {
        self.opt(flag).map(Path::new)
    }
    fn number(&self, flag: &str) -> CliResult<u64> {
        Ok(parse_u64(self.req(flag)?, flag)?)
    }
    fn opt_number(&self, flag: &str) -> CliResult<Option<u64>> {
        Ok(self.opt(flag).map(|v| parse_u64(v, flag)).transpose()?)
    }

    fn deployment(&self) -> CliResult<Deployment> {
        Ok(Deployment {
            audience: CanonicalName::parse(self.req("--audience")?)?,
            workspace: parse_id(self.req("--workspace")?)?,
        })
    }

    fn grant(&self) -> CliResult<GrantParams> {
        let mode = parse_match_mode(self.req("--match")?)?;
        Ok(GrantParams {
            scope: ResourceScope::parse_fs_cli(mode, self.req("--scope")?)?,
            mask: self.number("--mask")?,
            can_delegate: self.has("--can-delegate"),
            not_before: self.number("--not-before")?,
            exp: self.number("--exp")?,
        })
    }

    fn write(&self, artifact: Artifact<'_>, inputs: &[&str]) -> CliResult<()> {
        let paths = inputs
            .iter()
            .map(|&flag| Ok((flag, self.path(flag)?)))
            .collect::<CliResult<Vec<_>>>()?;
        Ok(write_artifact(self.path("--out")?, artifact, &paths)?)
    }

    fn gateway(&self) -> CliResult<GatewayConfig<'_>> {
        let exports = match (
            self.opt_path("--export-jsonl"),
            self.opt_path("--export-sidecar"),
        ) {
            (Some(jsonl), Some(sidecar)) => Some(ExportPaths { jsonl, sidecar }),
            (None, None) => None,
            _ => {
                return Err("--export-jsonl and --export-sidecar must be supplied together".into());
            }
        };
        Ok(GatewayConfig {
            deployment: self.deployment()?,
            state: self.path("--state")?,
            gateway_key: self.path("--gateway-key")?,
            workspace: self.path("--workspace-dir")?,
            exports,
        })
    }

    #[cfg(unix)]
    fn remote(&self) -> CliResult<()> {
        for flag in [
            "--state",
            "--gateway-key",
            "--workspace-dir",
            "--export-jsonl",
            "--export-sidecar",
        ] {
            if self.opt(flag).is_some() {
                return Err(format!("{flag} is forbidden with --socket").into());
            }
        }
        Ok(())
    }
}

fn parse_id(s: &str) -> Result<ObjectId, String> {
    let raw = parse_lower_hex(s).map_err(|e| e.to_string())?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| "object id must be exactly 16 bytes (32 lowercase hex chars)".to_string())?;
    ObjectId::from_bytes(arr).map_err(|e| e.to_string())
}

fn parse_suite(s: &str) -> Result<SuiteId, String> {
    match s {
        "hybrid" | "hybrid-ed25519-mldsa65" => Ok(SuiteId::HybridEd25519MlDsa65),
        "cnsa2" | "cnsa2-mldsa87" => Ok(SuiteId::Cnsa2MlDsa87),
        "ed25519" | "ed25519-compat" => Ok(SuiteId::Ed25519Compat),
        other => Err(format!("unknown suite: {other}")),
    }
}

fn parse_profile(s: &str) -> Result<ProfileId, String> {
    match s {
        "default" => Ok(ProfileId::Default),
        "cnsa2" => Ok(ProfileId::Cnsa2),
        "ed25519" | "ed25519-compat" => Ok(ProfileId::Ed25519Compat),
        other => Err(format!("unknown profile: {other}")),
    }
}

fn parse_mode(s: &str) -> Result<EnforcementMode, String> {
    match s {
        "enforced" => Ok(EnforcementMode::Enforced),
        "cooperative" => Ok(EnforcementMode::Cooperative),
        other => Err(format!("unknown mode: {other}")),
    }
}

fn parse_match_mode(s: &str) -> Result<MatchMode, String> {
    match s {
        "exact" => Ok(MatchMode::Exact),
        "prefix" | "subtree" => Ok(MatchMode::PrefixSubtree),
        other => Err(format!("unknown match mode: {other}")),
    }
}

fn parse_u64(s: &str, label: &str) -> Result<u64, String> {
    s.parse::<u64>()
        .map_err(|_| format!("invalid integer for {label}: {s}"))
}

fn print_receipt(kind: RequestKind, res: &ActionResult) -> CliResult<()> {
    let line = match kind {
        RequestKind::Action => format!(
            "decision={:?} reason={:?} replayed={} outcome={:?} receipt_id={}",
            res.decision.decision,
            res.decision.reason,
            res.replayed,
            res.outcome,
            to_hex(res.auth_receipt_id.as_bytes())
        ),

        RequestKind::Revoke => format!(
            "decision={:?} reason={:?} replayed={} receipt_id={}",
            res.decision.decision,
            res.decision.reason,
            res.replayed,
            to_hex(res.auth_receipt_id.as_bytes())
        ),
    };
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("stdout write failed: {e}"))?;
    Ok(())
}

fn submit(rest: &[String], kind: RequestKind) -> CliResult<()> {
    let (input, principal) = match kind {
        RequestKind::Action => ("--submission", "--leaf-key"),
        RequestKind::Revoke => ("--revocation", "--issuer-key"),
    };
    let p = ParsedArgs::parse(
        rest,
        &[
            "--audience",
            "--workspace",
            "--state",
            "--gateway-key",
            "--workspace-dir",
            input,
            "--export-jsonl",
            "--export-sidecar",
            "--socket",
            "--gateway-pub",
            principal,
        ],
        &[],
    )?;
    let res = if p.opt("--socket").is_some() {
        #[cfg(not(unix))]
        return Err("remote --socket submission requires Unix".into());
        #[cfg(unix)]
        {
            p.remote()?;
            let bytes = read_input(p.path(input)?)?;
            let gateway = load_public_key(p.path("--gateway-pub")?)?;
            let key = load_secret_key(p.path(principal)?)?;
            let mut client =
                capgate_runtime::GatewayClient::connect(p.path("--socket")?, &gateway, &key)?;
            let report = match kind {
                RequestKind::Action => client.submit_action_report(&bytes)?,
                RequestKind::Revoke => client.submit_revoke_report(&bytes)?,
            };
            let printed = print_receipt(kind, &report.receipt);
            let receipt = report.into_receipt()?;
            printed?;
            receipt
        }
    } else {
        for flag in ["--gateway-pub", principal] {
            if p.opt(flag).is_some() {
                return Err(format!("{flag} requires --socket").into());
            }
        }
        let mut printed = Ok(());
        let report =
            p.gateway()?
                .submit_file(kind, p.path(input)?, load_secret_key, |receipt| {
                    printed = print_receipt(kind, receipt)
                })?;
        report.export?;
        report.checkpoint?;
        printed?;
        report.receipt
    };
    if kind == RequestKind::Action {
        if res.decision.decision != DecisionKind::Allow {
            return Err(format!("denied: {:?}", res.decision.reason).into());
        }
        if res.replayed {
            return Err(
                    "replayed exact ALLOW receipt without re-executing (check audit log for original outcome)"
                        .into(),
                );
        }
        if res.outcome != Some(ExecOutcome::Succeeded) {
            return Err(format!("execution failed: {:?}", res.outcome).into());
        }
    }
    Ok(())
}

const HELP: &str = "Capgate — signed filesystem grants and offline receipt verification

Usage: capgate <command> [flags]

Setup      keygen, provision, migrate-epoch-windows
Delegate   grant, attenuate, revoke
Gateway    serve, checkpoint
Caller     mcp-proxy, sign-action, submit, submit-revoke
Evidence   verify-receipt

Split caller
  capgate mcp-proxy --socket PATH --gateway-pub PATH --chain PATH --leaf-key PATH

Verify a complete log
  capgate verify-receipt --audience NAME --workspace ID --jsonl PATH --sidecar PATH
    --trusted-history PATH --effective-intervals PATH --anchor PATH --require-final-anchor

The Rust backend is experimental. Cooperative mode permits independent file access.
Examples and deployment instructions: https://github.com/bordumb/capgate";

fn run(args: &[String]) -> CliResult<()> {
    if let [flag] = args {
        match flag.as_str() {
            "--version" | "-V" => {
                return Ok(writeln!(
                    std::io::stdout().lock(),
                    "capgate {}",
                    env!("CARGO_PKG_VERSION")
                )?);
            }
            "--help" | "-h" => return Ok(writeln!(std::io::stdout().lock(), "{HELP}")?),
            _ => {}
        }
    }
    let cmd = args.first().map(String::as_str).ok_or(
        "usage: capgate <keygen|provision|migrate-epoch-windows|serve|grant|attenuate|revoke|sign-action|submit|submit-revoke|checkpoint|mcp-proxy|verify-receipt> [flags]",
    )?;
    let rest = &args[1..];

    match cmd {
        "keygen" => {
            let p = ParsedArgs::parse(rest, &["--suite", "--out-key", "--out-pub"], &[])?;
            let suite = parse_suite(p.req("--suite")?)?;
            let kid = generate_keypair(suite, p.path("--out-key")?, p.path("--out-pub")?)?;
            println!("generated {:?} keypair kid={}", suite, to_hex(&kid));
            Ok(())
        }
        "migrate-epoch-windows" => {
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
        "provision" => {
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
            let root = p.path("--root-pub")?;
            let gateway = p.path("--gateway-pub")?;
            let validated = Provisioning {
                deployment: p.deployment()?,
                profile: parse_profile(p.req("--profile")?)?,
                mode: parse_mode(p.req("--mode")?)?,
                epoch: epoch_num,
                ttl_limit: p.opt_number("--ttl-limit")?.unwrap_or(86_400),
                skew: p.opt_number("--skew")?.unwrap_or(30),
                root: load_public_key(root)?,
                gateway: load_public_key(gateway)?,
                valid_from,
                valid_until,
            }
            .build()?;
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
        "grant" => {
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
                    "--not-before",
                    "--exp",
                    "--out",
                ],
                &["--can-delegate"],
            )?;

            let bytes = mint_root_grant(
                &load_secret_key(p.path("--root-key")?)?,
                &load_public_key(p.path("--child-pub")?)?,
                p.deployment()?,
                p.grant()?,
            )?;
            p.write(Artifact::Grant(&bytes), &["--root-key", "--child-pub"])
        }
        "attenuate" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--parent-key",
                    "--parent-chain",
                    "--child-pub",
                    "--match",
                    "--scope",
                    "--mask",
                    "--not-before",
                    "--exp",
                    "--out",
                ],
                &["--can-delegate"],
            )?;

            let bytes = attenuate_grant(
                &load_secret_key(p.path("--parent-key")?)?,
                &read_input(p.path("--parent-chain")?)?,
                &load_public_key(p.path("--child-pub")?)?,
                p.grant()?,
            )?;
            p.write(
                Artifact::Grant(&bytes),
                &["--parent-key", "--parent-chain", "--child-pub"],
            )
        }
        "revoke" => {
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

            let issuer = load_secret_key(p.path("--issuer-key")?)?;
            let chain_bytes = read_input(p.path("--target-chain")?)?;
            let index_u64 = p.number("--index")?;
            let index = u8::try_from(index_u64)
                .map_err(|_| format!("--index out of range (0..=7): {index_u64}"))?;
            if index as usize >= capgate_protocol::MAX_HOPS {
                return Err(format!("--index out of range (0..=7): {index}").into());
            }

            let policy = PolicyRecord::decode_exact(&read_input(p.path("--policy")?)?)?;
            let issued_at = p.opt_number("--issued-at")?.unwrap_or(now_unix_s()?);
            let bytes = sign_revoke_submission(&chain_bytes, index, &issuer, &policy, issued_at)?;
            p.write(
                Artifact::Submission(&bytes),
                &["--issuer-key", "--target-chain", "--policy"],
            )
        }
        "sign-action" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--chain",
                    "--leaf-key",
                    "--policy",
                    "--seq",
                    "--issued-at",
                    "--tool",
                    "--path",
                    "--content",
                    "--out",
                ],
                &[],
            )?;

            let chain_bytes = read_input(p.path("--chain")?)?;
            let leaf = load_secret_key(p.path("--leaf-key")?)?;
            let policy = PolicyRecord::decode_exact(&read_input(p.path("--policy")?)?)?;
            let seq = p.number("--seq")?;
            let issued_at = p.opt_number("--issued-at")?.unwrap_or(now_unix_s()?);
            let tool = p.req("--tool")?;
            let op = CallOperation::from_tool_name(tool)
                .ok_or_else(|| format!("unknown tool: {tool}"))?;
            let resource = ResourceScope::parse_fs_cli(MatchMode::Exact, p.req("--path")?)?;
            let content = match op {
                CallOperation::WriteFile => p
                    .opt("--content")
                    .ok_or(
                        "write_file requires explicit --content (pass --content \"\" for empty)",
                    )?
                    .as_bytes()
                    .to_vec(),
                CallOperation::ReadFile | CallOperation::ListDirectory => {
                    if p.opt("--content").is_some() {
                        return Err(
                            "--content is forbidden for read_file and list_directory".into()
                        );
                    }
                    Vec::new()
                }
            };
            let call = capgate_protocol::ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: op,
                resource,
                content,
            };
            let bytes = sign_action_submission(&chain_bytes, &leaf, &policy, seq, issued_at, call)?;

            p.write(
                Artifact::Submission(&bytes),
                &["--chain", "--leaf-key", "--policy"],
            )
        }
        "serve" => {
            #[cfg(not(unix))]
            {
                let _ = rest;
                return Err("capgate serve requires a Unix platform (macOS or Linux)".into());
            }
            #[cfg(unix)]
            {
                let p = ParsedArgs::parse(
                    rest,
                    &[
                        "--audience",
                        "--workspace",
                        "--state",
                        "--gateway-key",
                        "--workspace-dir",
                        "--socket",
                        "--socket-mode",
                        "--export-jsonl",
                        "--export-sidecar",
                        "--max-requests",
                    ],
                    &[],
                )?;
                let socket_mode = match p.opt("--socket-mode") {
                    None | Some("0600") | Some("600") => 0o600u32,
                    Some("0660") | Some("660") => 0o660u32,
                    Some(other) => {
                        return Err(format!(
                            "invalid --socket-mode '{other}': only 0600 or 0660 is permitted"
                        )
                        .into());
                    }
                };

                p.gateway()?.serve(
                    p.path("--socket")?,
                    socket_mode,
                    p.opt_number("--max-requests")?,
                    load_secret_key,
                )?;
                Ok(())
            }
        }
        "submit" => submit(rest, RequestKind::Action),
        "submit-revoke" => submit(rest, RequestKind::Revoke),
        "checkpoint" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--audience",
                    "--workspace",
                    "--state",
                    "--gateway-key",
                    "--workspace-dir",
                    "--export-jsonl",
                    "--export-sidecar",
                    "--out-anchor",
                ],
                &[],
            )?;

            let cp = p
                .gateway()?
                .checkpoint(p.opt_path("--out-anchor"), load_secret_key)?;
            println!("{} {}", cp.index, to_hex(&cp.hash));
            Ok(())
        }
        "mcp-proxy" => {
            // Supports BOTH:
            // 1. Leaf-only remote mode (`--socket` + `--gateway-pub` + `--chain` + `--leaf-key`),
            //    holding zero gateway secrets and compatible with enforced & cooperative modes.
            // 2. Combined single-process local mode (explicitly cooperative-only per §1).
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--audience",
                    "--workspace",
                    "--state",
                    "--gateway-key",
                    "--workspace-dir",
                    "--chain",
                    "--leaf-key",
                    "--start-seq",
                    "--export-jsonl",
                    "--export-sidecar",
                    "--socket",
                    "--gateway-pub",
                ],
                &[],
            )?;

            let start = p.opt_number("--start-seq")?;
            let chain = p.path("--chain")?;
            let leaf_path = p.path("--leaf-key")?;
            #[cfg(unix)]
            let leaf;
            let session = if p.opt("--socket").is_some() {
                #[cfg(not(unix))]
                return Err("remote --socket mcp-proxy requires Unix".into());
                #[cfg(unix)]
                {
                    p.remote()?;
                    for flag in ["--audience", "--workspace"] {
                        if p.opt(flag).is_some() {
                            return Err(format!("{flag} is forbidden with --socket").into());
                        }
                    }
                    let chain =
                        capgate_protocol::DelegationChain::decode_exact(&read_input(chain)?)?;
                    leaf = load_secret_key(leaf_path)?;
                    let gw_pub = load_public_key(p.path("--gateway-pub")?)?;
                    McpSession::remote(p.path("--socket")?, &gw_pub, &leaf, chain, start)?
                }
            } else {
                if p.opt("--gateway-pub").is_some() {
                    return Err("--gateway-pub requires --socket".into());
                }
                McpSession::local(&p.gateway()?, chain, leaf_path, start, load_secret_key)?
            };
            Ok(session.run(
                std::io::stdin().lock(),
                std::io::stdout().lock(),
                sign_typed_action,
            )?)
        }
        "verify-receipt" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--jsonl",
                    "--sidecar",
                    "--trusted-history",
                    "--effective-intervals",
                    "--audience",
                    "--workspace",
                    "--anchor",
                ],
                &[
                    "--strict-verdict",
                    "--require-anchor",
                    "--require-final-anchor",
                    "--check-host-claim",
                ],
            )?;
            if p.has("--check-host-claim") {
                return Err(
                    "--check-host-claim is not yet supported without authenticated deployment host markers (failing closed)"
                        .into(),
                );
            }

            let report = ReceiptBundle {
                jsonl: p.path("--jsonl")?,
                sidecar: p.path("--sidecar")?,
                trusted_history: p.path("--trusted-history")?,
                effective_intervals: p.path("--effective-intervals")?,
                anchor: p.opt_path("--anchor"),
            }
            .verify(
                &p.deployment()?,
                VerificationRequirements {
                    strict_verdict: p.has("--strict-verdict"),
                    require_anchor: p.has("--require-anchor"),
                    require_final_anchor: p.has("--require-final-anchor"),
                },
            )?;
            println!(
                "VERIFIED records={} allowed={} denied={} revoked={} succeeded={} failed={} not_executed={} unknown={} pending={} verified_outputs={} checkpoints={} anchored={} unanchored_suffix={} effective_intervals=verified backends={:?} head={}",
                report.record_count,
                report.allowed_count,
                report.denied_count,
                report.revoked_count,
                report.succeeded_count,
                report.failed_count,
                report.not_executed_count,
                report.unknown_count,
                report.pending_auth_ids.len(),
                report.verified_output_ids.len(),
                report.checkpoints_verified,
                report.anchored,
                report.unanchored_suffix_records,
                report.backends_seen,
                to_hex(&report.head_hash)
            );
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}").into()),
    }
}
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}
