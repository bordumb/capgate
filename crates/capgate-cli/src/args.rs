use super::CliResult;
use super::format::{CliError, closest_match};
use capgate_protocol::{
    CallOperation, CanonicalName, Deployment, EnforcementMode, MatchMode, NAMESPACE_FILESYSTEM,
    ObjectId, ProfileId, QuotaLimit, ResourceScope, SuiteId, parse_lower_hex,
};
use capgate_runtime::{Artifact, write_artifact};
use capgate_sdk::{GrantParams, GrantV2Params, UnitCatalog};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Strict CLI flag parser rejecting unknown flags, duplicate flags, missing values, and stray args.
pub(super) struct ParsedArgs {
    values: BTreeMap<String, String>,
    multi_values: BTreeMap<String, Vec<String>>,
    switches: BTreeSet<String>,
}

impl ParsedArgs {
    pub(super) fn parse(
        args: &[String],
        value_flags: &[&str],
        bool_flags: &[&str],
    ) -> Result<Self, CliError> {
        Self::parse_with_multi(args, value_flags, &[], bool_flags)
    }

    pub(super) fn parse_with_multi(
        args: &[String],
        value_flags: &[&str],
        multi_flags: &[&str],
        bool_flags: &[&str],
    ) -> Result<Self, CliError> {
        let mut values = BTreeMap::new();
        let mut multi_values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut switches = BTreeSet::new();
        let mut i = 0;
        while i < args.len() {
            let flag = &args[i];
            if multi_flags.contains(&flag.as_str()) {
                let val = args.get(i + 1).ok_or_else(|| {
                    CliError::new("missing_value", format!("missing value for {flag}"))
                })?;
                multi_values
                    .entry(flag.clone())
                    .or_default()
                    .push(val.clone());
                i += 2;
            } else if value_flags.contains(&flag.as_str()) {
                let val = args.get(i + 1).ok_or_else(|| {
                    CliError::new("missing_value", format!("missing value for {flag}"))
                })?;
                if values.insert(flag.clone(), val.clone()).is_some() {
                    return Err(CliError::new(
                        "duplicate_flag",
                        format!("duplicate flag {flag}"),
                    ));
                }
                i += 2;
            } else if bool_flags.contains(&flag.as_str()) {
                if !switches.insert(flag.clone()) {
                    return Err(CliError::new(
                        "duplicate_flag",
                        format!("duplicate flag {flag}"),
                    ));
                }
                i += 1;
            } else {
                return Err(unknown_flag_error(
                    flag,
                    value_flags,
                    multi_flags,
                    bool_flags,
                ));
            }
        }
        Ok(Self {
            values,
            multi_values,
            switches,
        })
    }

    /// Report ALL missing required flags together in one structured error (`Spec 0029 §3.6`).
    pub(super) fn require_all(&self, required: &[&str]) -> Result<(), CliError> {
        let missing: Vec<&str> = required
            .iter()
            .copied()
            .filter(|f| !self.values.contains_key(*f) && !self.multi_values.contains_key(*f))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let msg = if missing.len() == 1 {
            format!("missing required flag {}", missing[0])
        } else {
            format!("missing required flags: {}", missing.join(", "))
        };
        Err(CliError::new("missing_flags", msg))
    }

    pub(super) fn multi(&self, flag: &str) -> &[String] {
        self.multi_values
            .get(flag)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub(super) fn req(&self, flag: &str) -> Result<&str, String> {
        self.values
            .get(flag)
            .map(String::as_str)
            .ok_or_else(|| format!("missing required flag {flag}"))
    }

    pub(super) fn opt(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }

    pub(super) fn has(&self, flag: &str) -> bool {
        self.switches.contains(flag)
    }

    pub(super) fn path(&self, flag: &str) -> CliResult<&Path> {
        Ok(Path::new(self.req(flag)?))
    }
    pub(super) fn opt_path(&self, flag: &str) -> Option<&Path> {
        self.opt(flag).map(Path::new)
    }
    pub(super) fn number(&self, flag: &str) -> CliResult<u64> {
        Ok(parse_u64(self.req(flag)?, flag)?)
    }
    pub(super) fn opt_number(&self, flag: &str) -> CliResult<Option<u64>> {
        Ok(self.opt(flag).map(|v| parse_u64(v, flag)).transpose()?)
    }

    pub(super) fn issued_at(&self) -> CliResult<u64> {
        if let Some(value) = self.opt_number("--issued-at")? {
            return Ok(value);
        }
        Ok(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before UNIX epoch")?
            .as_secs())
    }

    pub(super) fn deployment(&self) -> CliResult<Deployment> {
        Ok(Deployment {
            audience: CanonicalName::parse(self.req("--audience")?)?,
            workspace: parse_id(self.req("--workspace")?)?,
        })
    }

    pub(super) fn resolve_grant_window(&self) -> CliResult<(u64, u64)> {
        match (self.opt("--ttl"), self.opt("--exp")) {
            (Some(_), Some(_)) => Err(CliError::new(
                "conflicting_expiry",
                "specify either --ttl or --exp, not both",
            )
            .into()),
            (Some(ttl_raw), None) => {
                let ttl = parse_ttl_duration(ttl_raw)?;
                let not_before = match self.opt_number("--not-before")? {
                    Some(nb) => nb,
                    None => self.issued_at()?,
                };
                let exp = not_before
                    .checked_add(ttl)
                    .ok_or("grant expiry timestamp overflow")?;
                Ok((not_before, exp))
            }
            (None, Some(_)) => Ok((self.number("--not-before")?, self.number("--exp")?)),
            (None, None) => {
                self.require_all(&["--not-before", "--exp"])?;
                Err("missing required flag --exp (or --ttl)".into())
            }
        }
    }

    pub(super) fn grant(&self) -> CliResult<GrantParams> {
        let (not_before, exp) = self.resolve_grant_window()?;
        let mode = parse_match_mode(self.req("--match")?)?;
        let scope = ResourceScope::parse_fs_cli(mode, self.req("--scope")?)?;
        let mask = match (self.opt("--mask"), self.opt("--ops")) {
            (Some(_), Some(_)) => {
                return Err("specify either --mask or --ops, not both".into());
            }
            (Some(raw), None) => parse_u64(raw, "--mask")?,
            (None, Some(ops)) => CallOperation::parse_ops_mask(ops)?,
            (None, None) => return Err("missing required flag --mask (or --ops)".into()),
        };
        Ok(GrantParams {
            scope,
            mask,
            can_delegate: self.has("--can-delegate"),
            not_before,
            exp,
        })
    }

    pub(super) fn grant_any_with_force_v2(
        &self,
        force_v2: bool,
        catalog: &UnitCatalog,
    ) -> CliResult<ParsedGrant> {
        let ex_exact = self.multi("--exclude-exact");
        let ex_prefix = self.multi("--exclude-prefix");
        let ex_rules = self.multi("--exclude");
        let ex_seg = self.multi("--exclude-segment");
        let ex_seg_prefix = self.multi("--exclude-segment-prefix");
        let quota_specs = self.multi("--quota");
        let dep_specs = self.multi("--depends-on");
        let is_whole_tree = matches!(self.opt("--match"), Some("whole-tree" | "whole_tree"));
        if !force_v2
            && !is_whole_tree
            && self.opt("--namespace").is_none()
            && ex_exact.is_empty()
            && ex_prefix.is_empty()
            && ex_rules.is_empty()
            && ex_seg.is_empty()
            && ex_seg_prefix.is_empty()
            && quota_specs.is_empty()
            && dep_specs.is_empty()
        {
            return Ok(ParsedGrant::V1(self.grant()?));
        }
        let ns_u64 = self
            .opt_number("--namespace")?
            .unwrap_or(u64::from(NAMESPACE_FILESYSTEM));
        let namespace_id = u16::try_from(ns_u64)
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("--namespace must be in 1..=65535 (got {ns_u64})"))?;
        let mode = parse_match_mode(self.req("--match")?)?;
        let scope = parse_scope_for_ns(namespace_id, mode, self.req("--scope")?)?;
        let excludes = parse_grant_excludes(
            namespace_id,
            ex_exact,
            ex_prefix,
            ex_rules,
            ex_seg,
            ex_seg_prefix,
        )?;
        let quotas = quota_specs
            .iter()
            .map(|spec| parse_quota_spec_with_catalog(spec, namespace_id, catalog))
            .collect::<Result<Vec<_>, _>>()?;
        let mask = self.parse_v2_grant_mask(namespace_id)?;
        let (not_before, exp) = self.resolve_grant_window()?;
        Ok(ParsedGrant::V2(GrantV2Params {
            namespace_id,
            scope,
            excludes,
            quotas,
            mask,
            can_delegate: self.has("--can-delegate"),
            not_before,
            exp,
        }))
    }

    fn parse_v2_grant_mask(&self, namespace_id: u16) -> CliResult<u64> {
        match (self.opt("--mask"), self.opt("--ops")) {
            (Some(_), Some(_)) => Err("specify either --mask or --ops, not both".into()),
            (Some(raw), None) => Ok(parse_u64(raw, "--mask")?),
            (None, Some(ops)) => {
                if namespace_id != NAMESPACE_FILESYSTEM {
                    return Err(
                        "--ops applies only to --namespace 1; use --mask for external namespaces"
                            .into(),
                    );
                }
                Ok(CallOperation::parse_ops_mask(ops)?)
            }
            (None, None) => Err("missing required flag --mask (or --ops)".into()),
        }
    }

    pub(super) fn parse_depends_on_specs(
        &self,
        expected_deployment: &Deployment,
    ) -> CliResult<Option<(Vec<capgate_protocol::TombstoneDependency>, u64)>> {
        let specs = self.multi("--depends-on");
        if specs.is_empty() {
            return Ok(None);
        }
        let mut owned_chains: Vec<(Vec<u8>, Option<usize>)> = Vec::with_capacity(specs.len());
        for raw in specs {
            let (path_str, idx_opt) = parse_chain_dep_spec(raw)?;
            let bytes = capgate_sdk::read_input(std::path::Path::new(path_str))?;
            owned_chains.push((bytes, idx_opt));
        }
        let borrowed: Vec<(&[u8], Option<usize>)> = owned_chains
            .iter()
            .map(|(b, idx)| (b.as_slice(), *idx))
            .collect();
        Ok(Some(capgate_sdk::extract_chain_dependencies(
            &borrowed,
            expected_deployment,
        )?))
    }

    pub(super) fn write(&self, artifact: Artifact<'_>, inputs: &[&str]) -> CliResult<()> {
        let paths = inputs
            .iter()
            .map(|&flag| Ok((flag, self.path(flag)?)))
            .collect::<CliResult<Vec<_>>>()?;
        Ok(write_artifact(self.path("--out")?, artifact, &paths)?)
    }

    #[cfg(unix)]
    pub(super) fn remote(&self) -> CliResult<()> {
        for flag in [
            "--audience",
            "--workspace",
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
        if self.has("--verify-from-genesis") {
            return Err("--verify-from-genesis is forbidden with --socket".into());
        }
        Ok(())
    }
}

pub(super) fn parse_id(s: &str) -> Result<ObjectId, String> {
    let raw = parse_lower_hex(s).map_err(|e| e.to_string())?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| "object id must be exactly 16 bytes (32 lowercase hex chars)".to_string())?;
    ObjectId::from_bytes(arr).map_err(|e| e.to_string())
}

pub(super) fn parse_suite(s: &str) -> Result<SuiteId, String> {
    match s {
        "hybrid" | "hybrid-ed25519-mldsa65" => Ok(SuiteId::HybridEd25519MlDsa65),
        "cnsa2" | "cnsa2-mldsa87" => Ok(SuiteId::Cnsa2MlDsa87),
        "ed25519" | "ed25519-compat" => Ok(SuiteId::Ed25519Compat),
        "slh-dsa" | "slh-dsa-shake-256f" => Ok(SuiteId::SlhDsaShake256f),
        other => Err(format!("unknown suite: {other}")),
    }
}

pub(super) fn parse_profile(s: &str) -> Result<ProfileId, String> {
    match s {
        "default" => Ok(ProfileId::Default),
        "cnsa2" => Ok(ProfileId::Cnsa2),
        "ed25519" | "ed25519-compat" => Ok(ProfileId::Ed25519Compat),
        "stateless-hash" | "slh-dsa" => Ok(ProfileId::StatelessHash),
        other => Err(format!("unknown profile: {other}")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestedRunMode {
    Enforced,
    Cooperative,
    Auto,
}

pub(super) fn parse_requested_run_mode(s: &str) -> Result<RequestedRunMode, String> {
    match s {
        "enforced" => Ok(RequestedRunMode::Enforced),
        "cooperative" => Ok(RequestedRunMode::Cooperative),
        "auto" => Ok(RequestedRunMode::Auto),
        other => Err(format!(
            "unknown mode: {other} (expected enforced, cooperative, or auto)"
        )),
    }
}

pub(super) fn parse_mode(s: &str) -> Result<EnforcementMode, String> {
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
        "whole-tree" | "whole_tree" => Ok(MatchMode::WholeTree),
        other => Err(format!("unknown match mode: {other}")),
    }
}

fn parse_u64(s: &str, label: &str) -> Result<u64, String> {
    s.parse::<u64>()
        .map_err(|_| format!("invalid integer for {label}: {s}"))
}

pub(super) enum ParsedGrant {
    V1(GrantParams),
    V2(GrantV2Params),
}

pub(super) fn parse_scope_for_ns(
    namespace_id: u16,
    mode: MatchMode,
    raw: &str,
) -> Result<ResourceScope, capgate_protocol::ProtocolError> {
    let effective = if mode == MatchMode::WholeTree && raw == "." {
        ""
    } else {
        raw
    };
    if namespace_id == NAMESPACE_FILESYSTEM {
        ResourceScope::parse_fs_cli(mode, effective)
    } else {
        ResourceScope::parse_resource(mode, effective)
    }
}

/// Sort carve-out exclusions into wire-canonical `(match_mode, path_bytes)` order.
pub(super) fn sort_canonical_excludes(excludes: &mut [ResourceScope]) {
    excludes.sort_by(|a, b| {
        (a.match_mode() as u8)
            .cmp(&(b.match_mode() as u8))
            .then_with(|| a.path_bytes().cmp(b.path_bytes()))
    });
}

const SUPPORTED_EXCLUDE_FORMS: &str = "supported exclusion forms: exact path, prefix subtree (e.g. 'apps/Messages'), segment name (e.g. 'private'), or trailing segment prefix (e.g. '.env*')";

/// Parse an `--except` / `--exclude` rule into a canonical [`ResourceScope`] (`Spec 0037 §3.1.2`).
pub(super) fn parse_exclude_rule(
    project_root: Option<&Path>,
    namespace_id: u16,
    raw: &str,
) -> Result<ResourceScope, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            CliError::new("invalid_exclude_rule", "exclusion rule cannot be empty")
                .with_why(SUPPORTED_EXCLUDE_FORMS),
        );
    }
    if trimmed.contains('?') || trimmed.contains("**") {
        return Err(CliError::new(
            "invalid_exclude_rule",
            format!("unsupported wildcard syntax in exclusion '{trimmed}'"),
        )
        .with_why(SUPPORTED_EXCLUDE_FORMS));
    }
    if trimmed.contains('/') {
        parse_path_exclude_rule(project_root, namespace_id, trimmed)
    } else {
        parse_segment_exclude_rule(namespace_id, trimmed)
    }
}

fn parse_path_exclude_rule(
    project_root: Option<&Path>,
    namespace_id: u16,
    trimmed: &str,
) -> Result<ResourceScope, CliError> {
    if trimmed.contains('*') {
        return Err(CliError::new(
            "invalid_exclude_rule",
            format!("unsupported wildcard inside path exclusion '{trimmed}'"),
        )
        .with_why(SUPPORTED_EXCLUDE_FORMS));
    }
    let had_trailing_slash = trimmed.ends_with('/');
    let norm = trimmed.trim_start_matches("./").trim_end_matches('/');
    if norm.is_empty() || norm == "." {
        return Err(CliError::new(
            "invalid_exclude_rule",
            format!("exclusion '{trimmed}' cannot target the whole root '.'"),
        )
        .with_why(SUPPORTED_EXCLUDE_FORMS));
    }
    let mode = if !had_trailing_slash
        && namespace_id == NAMESPACE_FILESYSTEM
        && project_root.is_some_and(|root| {
            std::fs::symlink_metadata(root.join(norm)).is_ok_and(|m| m.is_file())
        }) {
        MatchMode::Exact
    } else {
        MatchMode::PrefixSubtree
    };
    parse_scope_for_ns(namespace_id, mode, norm).map_err(|e| {
        CliError::new(
            "invalid_exclude_rule",
            format!("invalid path exclusion '{trimmed}': {e}"),
        )
        .with_why(SUPPORTED_EXCLUDE_FORMS)
    })
}

fn parse_segment_exclude_rule(namespace_id: u16, trimmed: &str) -> Result<ResourceScope, CliError> {
    if trimmed == "." || trimmed == ".." {
        return Err(CliError::new(
            "invalid_exclude_rule",
            format!("invalid segment exclusion '{trimmed}'"),
        )
        .with_why(SUPPORTED_EXCLUDE_FORMS));
    }
    if let Some(star_pos) = trimmed.find('*') {
        if star_pos == 0 || star_pos + 1 != trimmed.len() {
            return Err(CliError::new(
                "invalid_exclude_rule",
                format!("unsupported wildcard pattern '{trimmed}'"),
            )
            .with_why(SUPPORTED_EXCLUDE_FORMS));
        }
        return parse_scope_for_ns(namespace_id, MatchMode::SegmentPrefix, &trimmed[..star_pos])
            .map_err(|e| {
                CliError::new(
                    "invalid_exclude_rule",
                    format!("invalid segment prefix exclusion '{trimmed}': {e}"),
                )
                .with_why(SUPPORTED_EXCLUDE_FORMS)
            });
    }
    parse_scope_for_ns(namespace_id, MatchMode::SegmentName, trimmed).map_err(|e| {
        CliError::new(
            "invalid_exclude_rule",
            format!("invalid segment exclusion '{trimmed}': {e}"),
        )
        .with_why(SUPPORTED_EXCLUDE_FORMS)
    })
}

pub(super) fn parse_quota_spec_with_catalog(
    spec: &str,
    namespace_id: u16,
    catalog: &UnitCatalog,
) -> Result<QuotaLimit, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err(format!(
            "invalid --quota '{spec}': expected UNIT_OR_SLOT:MAX_PER_CALL:MAX_TOTAL"
        ));
    }
    let slot = catalog
        .resolve_slot(namespace_id, parts[0])
        .map_err(|e| format!("invalid --quota unit '{}': {e}", parts[0]))?;
    let max_per_call = parse_u64(parts[1], "--quota max_per_call")?;
    let max_total = parse_u64(parts[2], "--quota max_total")?;
    QuotaLimit::new(slot, max_per_call, max_total).map_err(|e| e.to_string())
}

/// Strict relative TTL duration `<N><s|m|h|d>` (`N >= 1`, no bare integers, checked arithmetic)
/// (`Spec 0029 §4.3`).
pub(super) fn parse_ttl_duration(raw: &str) -> Result<u64, String> {
    let (digits, mult) = if let Some(v) = raw.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = raw.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = raw.strip_suffix('h') {
        (v, 3_600u64)
    } else if let Some(v) = raw.strip_suffix('d') {
        (v, 86_400u64)
    } else {
        return Err(format!(
            "invalid --ttl '{raw}': expected positive integer with suffix s, m, h, or d (e.g. 30m, 1h)"
        ));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid --ttl '{raw}': expected positive integer"));
    }
    let n = parse_u64(digits, "--ttl")?;
    if n == 0 {
        return Err("--ttl must be greater than zero".into());
    }
    n.checked_mul(mult)
        .ok_or_else(|| format!("--ttl duration overflow: {raw}"))
}

/// Accept either `<N><s|m|h|d>` or bare integer seconds (used for `--ttl-limit` and `--duration`).
pub(super) fn parse_duration_s(raw: &str) -> Result<u64, String> {
    if raw.ends_with(['s', 'm', 'h', 'd']) {
        return parse_ttl_duration(raw);
    }
    parse_u64(raw, "--duration")
}

fn parse_grant_excludes(
    namespace_id: u16,
    ex_exact: &[String],
    ex_prefix: &[String],
    ex_rules: &[String],
    ex_seg: &[String],
    ex_seg_prefix: &[String],
) -> CliResult<Vec<ResourceScope>> {
    let total =
        ex_exact.len() + ex_prefix.len() + ex_rules.len() + ex_seg.len() + ex_seg_prefix.len();
    let mut excludes = Vec::with_capacity(total);
    for raw in ex_exact {
        excludes.push(parse_scope_for_ns(namespace_id, MatchMode::Exact, raw)?);
    }
    for raw in ex_prefix {
        excludes.push(parse_scope_for_ns(
            namespace_id,
            MatchMode::PrefixSubtree,
            raw,
        )?);
    }
    for raw in ex_rules {
        excludes.push(parse_exclude_rule(None, namespace_id, raw)?);
    }
    for raw in ex_seg {
        excludes.push(parse_scope_for_ns(
            namespace_id,
            MatchMode::SegmentName,
            raw,
        )?);
    }
    for raw in ex_seg_prefix {
        let stripped = raw.strip_suffix('*').unwrap_or(raw);
        if stripped.contains('*') || stripped.contains('?') {
            return Err(CliError::new(
                "invalid_exclude_rule",
                format!("unsupported wildcard in --exclude-segment-prefix '{raw}'"),
            )
            .into());
        }
        excludes.push(parse_scope_for_ns(
            namespace_id,
            MatchMode::SegmentPrefix,
            stripped,
        )?);
    }
    sort_canonical_excludes(&mut excludes);
    Ok(excludes)
}

fn unknown_flag_error(
    flag: &str,
    value_flags: &[&str],
    multi_flags: &[&str],
    bool_flags: &[&str],
) -> CliError {
    let mut all: Vec<&str> =
        Vec::with_capacity(value_flags.len() + multi_flags.len() + bool_flags.len());
    all.extend_from_slice(value_flags);
    all.extend_from_slice(multi_flags);
    all.extend_from_slice(bool_flags);
    let mut err = CliError::new(
        "unknown_flag",
        format!("unknown or unexpected argument: {flag}"),
    );
    if flag.starts_with('-')
        && let Some(suggestion) = closest_match(flag, &all, 2)
    {
        err = err.with_why(format!("did you mean '{suggestion}'?"));
    }
    err
}

fn parse_chain_dep_spec(raw: &str) -> Result<(&str, Option<usize>), String> {
    if let Some((left, right)) = raw.rsplit_once(':')
        && !left.is_empty()
        && !right.is_empty()
        && right.bytes().all(|b| b.is_ascii_digit())
    {
        let idx = parse_u64(right, "--depends-on hop_index")? as usize;
        return Ok((left, Some(idx)));
    }
    Ok((raw, None))
}

pub(super) fn parse_read_log_mode(raw: &str) -> CliResult<capgate_protocol::ObservationRelease> {
    match raw {
        "fast" => Ok(capgate_protocol::ObservationRelease::Fast),
        "strict" => Ok(capgate_protocol::ObservationRelease::Strict),
        _ => Err(format!("unknown --read-log mode {raw:?} (expected 'fast' or 'strict')").into()),
    }
}
