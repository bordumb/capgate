//! CLI surface for Capgate connectors (`Spec 0034 §3, §4`):
//! `capgate connector new | test | add | list`, plus shared helpers for `serve`, `call`, and
//! code-free offline `verify-receipt --connector`.

use super::CliResult;
use super::args::ParsedArgs;
use super::format::CliError;
use super::home::DeploymentHome;
use capgate_connector::{
    ConnectorMcpTools, ConnectorSpec, FieldType, FieldValue, InstallConnectorOptions,
    NAMESPACE_CONNECTOR, build_connector_call, install_connector, load_examples_for,
    load_installed_connectors, offline_cost_verifier, parse_json_fields, render_http_template,
    render_owner_summary, render_sdk_script_template, render_sdk_template,
    run_connector_test_suite_in_dir,
};
use capgate_protocol::{PolicyRecord, SCHEMA_VERSION_V2, TypedToolCall};
use capgate_runtime::{McpToolProvider, ResourceAdapter};
use capgate_sdk::{AdapterCostVerifier, KeyPair, load_secret_key, read_input};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    let Some((sub, flags)) = rest.split_first() else {
        return Err(CliError::new(
            "missing_subcommand",
            "usage: capgate connector <new|test|add|list> ...",
        )
        .with_next(vec!["capgate".into(), "connector".into(), "--help".into()])
        .into());
    };
    if let Some(mode) = super::help::detect_help_mode(flags)
        && super::help::render_command_help(&["connector", sub.as_str()], mode)?
    {
        return Ok(());
    }
    match sub.as_str() {
        "new" => run_new(flags),
        "test" => run_test(flags),
        "add" => run_add(flags),
        "list" => run_list(flags),
        other => Err(CliError::new(
            "unknown_subcommand",
            format!("unknown connector subcommand '{other}' (expected new, test, add, or list)"),
        )
        .into()),
    }
}

fn split_optional_positional(flags: &[String]) -> (Option<&str>, &[String]) {
    match flags.first() {
        Some(first) if !first.starts_with('-') => (Some(first.as_str()), &flags[1..]),
        _ => (None, flags),
    }
}

fn run_new(flags: &[String]) -> CliResult<()> {
    let (pos, rest) = split_optional_positional(flags);
    let p = ParsedArgs::parse(rest, &["--name", "--out"], &["--sdk", "--json"])?;
    let name = match (pos, p.opt("--name")) {
        (Some(a), None) | (None, Some(a)) => a,
        (Some(_), Some(_)) => {
            return Err("specify connector name positionally or via --name, not both".into());
        }
        (None, None) => {
            return Err("usage: capgate connector new <name> [--sdk] [--out DIR]".into());
        }
    };
    let out_dir = p
        .opt_path("--out")
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(name));
    std::fs::create_dir_all(&out_dir)?;
    let toml_path = out_dir.join(format!("{name}.toml"));
    let mut created = vec![toml_path.display().to_string()];
    if p.has("--sdk") {
        let toml = render_sdk_template(name)?;
        std::fs::write(&toml_path, toml)?;
        let script_path = out_dir.join(format!("{name}.mjs"));
        std::fs::write(&script_path, render_sdk_script_template(name))?;
        created.push(script_path.display().to_string());
    } else {
        let toml = render_http_template(name)?;
        std::fs::write(&toml_path, toml)?;
    }
    if p.has("--json") {
        println!("{}", json!({ "connector": name, "created": created }));
    } else {
        println!(
            "created connector template '{name}': {}",
            created.join(", ")
        );
    }
    Ok(())
}

fn run_test(flags: &[String]) -> CliResult<()> {
    let (pos, rest) = split_optional_positional(flags);
    let p = ParsedArgs::parse(rest, &["--file", "--examples"], &["--json"])?;
    let path_str = match (pos, p.opt("--file")) {
        (Some(a), None) | (None, Some(a)) => a,
        (Some(_), Some(_)) => {
            return Err("specify connector file positionally or via --file, not both".into());
        }
        (None, None) => {
            return Err(
                "usage: capgate connector test <file.toml> [--examples PATH] [--json]".into(),
            );
        }
    };
    let toml_path = Path::new(path_str);
    let spec = ConnectorSpec::parse_file(toml_path)?;
    let examples = match p.opt_path("--examples") {
        Some(ep) => {
            let raw = std::fs::read(ep)?;
            Some(serde_json::from_slice(&raw)?)
        }
        None => load_examples_for(toml_path)?,
    };
    let program_dir = toml_path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let report = run_connector_test_suite_in_dir(&spec, examples.as_ref(), program_dir)?;
    if p.has("--json") {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Connector test: {}", report.connector);
        for row in &report.checks {
            let mark = if row.passed { "PASS" } else { "FAIL" };
            println!(
                "  [{mark}] {:<12} {:<44} {}",
                row.operation, row.check, row.note
            );
        }
    }
    if !report.all_passed {
        return Err(format!(
            "connector '{}' failed one or more safety checks",
            report.connector
        )
        .into());
    }
    Ok(())
}

fn run_add(flags: &[String]) -> CliResult<()> {
    let (pos, rest) = split_optional_positional(flags);
    let p = ParsedArgs::parse_with_multi(
        rest,
        &["--file", "--home", "--ca-cert"],
        &["--credential", "--allow-private-host"],
        &["--yes", "--json"],
    )?;
    let path_str = match (pos, p.opt("--file")) {
        (Some(a), None) | (None, Some(a)) => a,
        (Some(_), Some(_)) => return Err("specify connector file positionally or via --file, not both".into()),
        (None, None) => return Err("usage: capgate connector add <file.toml> --home DIR [--credential NAME=env:VAR|file:PATH] [--yes]".into()),
    };
    let home = DeploymentHome::open(p.path("--home")?)?;
    let toml_path = Path::new(path_str);
    let spec = ConnectorSpec::parse_file(toml_path)?;
    let summary = render_owner_summary(&spec);
    if !p.has("--yes") {
        confirm_owner_install(&spec, &summary)?;
    }
    let opts = parse_install_options(&p)?;
    let connectors_root = home.root().join("connectors");
    let meta = install_connector(&connectors_root, toml_path, &opts, &|var| {
        std::env::var(var).ok()
    })?;
    if p.has("--json") {
        println!("{}", serde_json::to_string_pretty(&meta)?);
    } else {
        println!("{summary}");
        println!(
            "Installed connector '{}' (sha512={}...)",
            meta.name,
            &meta.file_sha512[..16]
        );
    }
    Ok(())
}

fn confirm_owner_install(spec: &ConnectorSpec, summary: &str) -> CliResult<()> {
    let mut stderr = std::io::stderr().lock();
    writeln!(stderr, "{summary}")?;
    if !std::io::stdin().is_terminal() {
        return Err("refusing non-interactive connector installation without --yes".into());
    }
    write!(stderr, "Install connector '{}'? [y/N]: ", spec.name())?;
    stderr.flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err("connector installation cancelled by owner".into());
    }
    Ok(())
}

fn parse_install_options(p: &ParsedArgs) -> CliResult<InstallConnectorOptions> {
    let mut credential_sources = BTreeMap::new();
    for raw in p.multi("--credential") {
        let Some((name, src)) = raw.split_once('=') else {
            return Err(format!(
                "invalid --credential '{raw}': expected NAME=env:VAR or NAME=file:PATH"
            )
            .into());
        };
        if credential_sources
            .insert(name.to_owned(), src.to_owned())
            .is_some()
        {
            return Err(format!("duplicate --credential '{name}'").into());
        }
    }
    Ok(InstallConnectorOptions {
        credential_sources,
        ca_cert_path: p.opt_path("--ca-cert").map(Path::to_path_buf),
        allowed_private_hosts: p.multi("--allow-private-host").to_vec(),
    })
}

fn run_list(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(flags, &["--home"], &["--json"])?;
    let home = DeploymentHome::open(p.path("--home")?)?;
    let dir = home.root().join("connectors");
    let mut items = Vec::new();
    if dir.is_dir() {
        for entry in std::fs::read_dir(&dir)? {
            let meta_path = entry?.path().join("meta.json");
            if meta_path.is_file() {
                let meta: capgate_connector::InstalledConnectorMeta =
                    serde_json::from_slice(&std::fs::read(&meta_path)?)?;
                items.push(meta);
            }
        }
        items.sort_by(|a, b| a.name.cmp(&b.name));
    }
    if p.has("--json") {
        println!("{}", serde_json::to_string_pretty(&items)?);
    } else if items.is_empty() {
        println!("no connectors installed in {}", home.root().display());
    } else {
        for item in &items {
            let kind = if item.program_dir.is_some() {
                "program"
            } else {
                "file"
            };
            println!(
                "{:<20} {:<8} sha512={}...",
                item.name,
                kind,
                &item.file_sha512[..16]
            );
        }
    }
    Ok(())
}

/// Load all installed connectors from `<home>/connectors/` as a domain-blind [`ResourceAdapter`].
pub(super) fn load_home_connector_adapters(
    home: Option<&DeploymentHome>,
) -> CliResult<Vec<Arc<dyn ResourceAdapter>>> {
    let Some(home) = home else {
        return Ok(Vec::new());
    };
    let adapter = load_installed_connectors(&home.root().join("connectors"))?;
    if adapter.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![Arc::new(adapter)])
}

/// Build an MCP tool provider from explicit `--connector` files and `<home>/connectors/`.
pub(super) fn load_mcp_connector_tools(
    home: Option<&DeploymentHome>,
    extra_paths: &[String],
) -> CliResult<Option<Arc<dyn McpToolProvider>>> {
    let mut specs = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for raw in extra_paths {
        let spec = ConnectorSpec::parse_file(Path::new(raw))?;
        if seen.insert(spec.name().to_owned()) {
            specs.push(spec);
        }
    }
    if let Some(h) = home {
        load_installed_connector_specs(&h.root().join("connectors"), &mut seen, &mut specs)?;
    }
    if specs.is_empty() {
        return Ok(None);
    }
    Ok(Some(Arc::new(ConnectorMcpTools::new(specs)?)))
}

fn load_installed_connector_specs(
    dir: &Path,
    seen: &mut std::collections::BTreeSet<String>,
    specs: &mut Vec<ConnectorSpec>,
) -> CliResult<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for entry in entries {
        let toml_path = entry.join("connector.toml");
        if !toml_path.is_file() {
            continue;
        }
        let spec = ConnectorSpec::parse_file(&toml_path)?;
        if seen.insert(spec.name().to_owned()) {
            specs.push(spec);
        }
    }
    Ok(())
}

/// Build code-free offline cost verifiers from `--connector <file.toml>` arguments (`Spec 0034 §3.4`).
pub(super) fn build_connector_cost_verifiers(
    paths: &[String],
) -> CliResult<BTreeMap<u16, AdapterCostVerifier>> {
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut specs = Vec::with_capacity(paths.len());
    for raw in paths {
        specs.push(ConnectorSpec::parse_file(Path::new(raw))?);
    }
    let mut map = BTreeMap::new();
    map.insert(NAMESPACE_CONNECTOR, offline_cost_verifier(specs));
    Ok(map)
}

/// Build a canonical `CGC1` connector call for `capgate call --connector ...`.
pub(super) fn build_cli_connector_call(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    policy_opt: Option<&Path>,
) -> CliResult<(Vec<u8>, KeyPair, PolicyRecord, TypedToolCall)> {
    let conn_ref = p.req("--connector")?;
    let op_name = p.req("--op")?;
    let spec = resolve_connector_spec(conn_ref, home)?;
    let op = spec.operations().get(op_name).ok_or_else(|| {
        format!(
            "unknown operation '{op_name}' on connector '{}'",
            spec.name()
        )
    })?;
    let fields = parse_cli_fields(p, op)?;
    let chain_bytes = read_input(p.path("--chain")?)?;
    let leaf = load_secret_key(p.path("--leaf-key")?)?;
    let policy_path = policy_opt.ok_or("missing required flag --policy")?;
    let policy = PolicyRecord::decode_exact(&read_input(policy_path)?)?;
    if policy.schema < SCHEMA_VERSION_V2 {
        return Err("connector calls require policy schema >= 2".into());
    }
    let call = build_connector_call(&spec, leaf.suite(), op_name, &fields)?;
    Ok((chain_bytes, leaf, policy, call))
}

fn resolve_connector_spec(
    conn_ref: &str,
    home: Option<&DeploymentHome>,
) -> CliResult<ConnectorSpec> {
    let direct = Path::new(conn_ref);
    if direct.is_file() {
        return Ok(ConnectorSpec::parse_file(direct)?);
    }
    if let Some(h) = home {
        let installed = h
            .root()
            .join("connectors")
            .join(conn_ref)
            .join("connector.toml");
        if installed.is_file() {
            return Ok(ConnectorSpec::parse_file(&installed)?);
        }
    }
    Err(format!("connector '{conn_ref}' not found as a TOML file or installed connector").into())
}

fn parse_cli_fields(
    p: &ParsedArgs,
    op: &capgate_connector::OperationSpec,
) -> CliResult<BTreeMap<String, FieldValue>> {
    let mut map: Map<String, Value> = match p.opt("--fields-json") {
        Some(raw) => serde_json::from_str(raw)?,
        None => Map::new(),
    };
    for pair in p.multi("--field") {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("invalid --field '{pair}': expected KEY=VALUE").into());
        };
        let jval = match op.fields.get(k) {
            Some(FieldType::WholeNumber) => {
                let n: u64 = v
                    .parse()
                    .map_err(|_| format!("field '{k}' expects a whole number, got '{v}'"))?;
                json!(n)
            }
            _ => Value::String(v.to_owned()),
        };
        if map.insert(k.to_owned(), jval).is_some() {
            return Err(format!("duplicate field '{k}'").into());
        }
    }
    Ok(parse_json_fields(op, &map)?)
}
