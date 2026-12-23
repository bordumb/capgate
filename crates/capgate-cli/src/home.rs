//! Expert deployment home (`--home DIR`) creation, strict validation, and path resolution
//! (`Spec 0029 §4.1, §4.2`). Never consults §3.1 project links.

use super::{
    CliResult,
    args::{
        ParsedArgs, parse_duration_s, parse_id, parse_mode, parse_profile, parse_read_log_mode,
        parse_ttl_duration,
    },
    format::CliError,
};
use capgate_files::{open_regular, read_bounded};
use capgate_protocol::{
    CanonicalName, Deployment, EnforcementMode, ObjectId, ObservationPolicy, ObservationRelease,
    PolicyRecord, ProfileId, SCHEMA_VERSION_V2, SCHEMA_VERSION_V3, SuiteId, TrustBundle, to_hex,
};
use capgate_runtime::{
    ExportPaths, GatewayConfig, HostContainmentCapabilities, ProvisionFiles, StateStore,
    local_session::LocalSessionStore,
};
use capgate_sdk::{
    CustodyEpochInput, Provisioning, UnitCatalog, ValidatedEpoch, generate_keypair,
    init_custody_dir, load_public_key, pack_trusted_history, read_input, save_public_key,
};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const HOME_MANIFEST_VERSION: u64 = 1;
const DEFAULT_EPOCH_LIFETIME_S: u64 = 365 * 86_400;

/// Validated view of an on-disk `0700` Capgate deployment home.
#[derive(Debug, Clone)]
pub(super) struct DeploymentHome {
    root: PathBuf,
    audience: CanonicalName,
    workspace_id: ObjectId,
    workspace_dir: PathBuf,
    profile: ProfileId,
    mode: EnforcementMode,
    default_ttl_s: u64,
    has_root_key: bool,
    has_gateway_key: bool,
}

/// Parameters for provisioning a fresh `0700` deployment home.
pub(super) struct CreateHomeParams<'a> {
    pub home_dir: &'a Path,
    pub workspace_dir: &'a Path,
    pub audience: CanonicalName,
    pub profile: ProfileId,
    pub mode: EnforcementMode,
    pub default_ttl_s: u64,
    pub ttl_limit_s: u64,
    pub root_pub: Option<&'a Path>,
    pub gateway_pub: Option<&'a Path>,
    pub unit_catalog: Option<&'a Path>,
    pub init_managed_workspace: bool,
    pub read_log: Option<ObservationRelease>,
}

impl DeploymentHome {
    pub(super) fn root(&self) -> &Path {
        &self.root
    }
    pub(super) fn deployment(&self) -> Deployment {
        Deployment {
            audience: self.audience.clone(),
            workspace: self.workspace_id,
        }
    }
    pub(super) fn audience(&self) -> &CanonicalName {
        &self.audience
    }
    pub(super) fn workspace_id(&self) -> ObjectId {
        self.workspace_id
    }
    pub(super) fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }
    pub(super) fn profile(&self) -> ProfileId {
        self.profile
    }
    pub(super) fn mode(&self) -> EnforcementMode {
        self.mode
    }
    pub(super) fn default_ttl_s(&self) -> u64 {
        self.default_ttl_s
    }
    pub(super) fn has_root_key(&self) -> bool {
        self.has_root_key
    }
    pub(super) fn has_gateway_key(&self) -> bool {
        self.has_gateway_key
    }

    pub(super) fn root_key_path(&self) -> PathBuf {
        self.root.join("keys").join("root.key")
    }
    pub(super) fn gateway_key_path(&self) -> PathBuf {
        self.root.join("keys").join("gateway.key")
    }
    pub(super) fn gateway_pub_path(&self) -> PathBuf {
        self.root.join("keys").join("gateway.pub")
    }
    pub(super) fn reviewer_key_path(&self) -> PathBuf {
        self.root.join("keys").join("reviewer.key")
    }
    pub(super) fn reviewer_pub_path(&self) -> PathBuf {
        self.root.join("keys").join("reviewer.pub")
    }
    pub(super) fn policy_path(&self) -> PathBuf {
        self.root.join("policy.bin")
    }
    pub(super) fn trust_path(&self) -> PathBuf {
        self.root.join("trust.bin")
    }
    pub(super) fn state_path(&self) -> PathBuf {
        self.root.join("state").join("gateway.sqlite")
    }
    pub(super) fn custody_dir(&self) -> PathBuf {
        self.root.join("custody")
    }
    pub(super) fn audit_dir(&self) -> PathBuf {
        self.root.join("audit")
    }
    pub(super) fn audit_jsonl_path(&self) -> PathBuf {
        self.audit_dir().join("audit.jsonl")
    }
    pub(super) fn audit_sidecar_path(&self) -> PathBuf {
        self.audit_dir().join("sidecar.bin")
    }
    pub(super) fn sessions_dir(&self) -> PathBuf {
        self.root.join("sessions")
    }
    pub(super) fn access_dir(&self) -> PathBuf {
        self.root.join("access")
    }
    pub(super) fn unit_catalog_path(&self) -> PathBuf {
        self.root.join("unit-catalog.toml")
    }
    pub(super) fn journals_dir(&self) -> PathBuf {
        self.root.join("writeback")
    }
    pub(super) fn legacy_read_log_hint_path(&self) -> PathBuf {
        self.root.join("legacy-read-log-hint-shown")
    }

    pub(super) fn read_log_label(&self) -> &'static str {
        let Ok(epoch) = self.load_epoch() else {
            return "legacy";
        };
        read_log_label_for_policy(epoch.policy())
    }

    /// Perform a signed epoch rotation switching this deployment home's schema 3 read log mode
    /// (`fast` or `strict`), updating SQLite, `policy.bin`, `trust.bin`, and custody history.
    pub(super) fn rotate_read_log_mode(
        &self,
        release: ObservationRelease,
    ) -> CliResult<(u64, [u8; 64])> {
        // Recover any crashed pending fast-mode observation journals under the *current* epoch
        // BEFORE rotating to a new epoch (e.g. fast -> strict), so recovered batches are always
        // recorded under the Fast epoch that opened them (`Spec 0038 §3.5`).
        self.recover_pending_observations_if_local()?;
        let mut store = StateStore::open_existing(&self.state_path(), &self.deployment())?;
        let current = store.current_epoch()?;
        let intervals = store.epoch_intervals()?;
        let hwm = store.clock_high_water()?;
        let cur_from = intervals.last().map_or(0, |iv| iv.valid_from);
        let min_valid_from = cur_from.max(hwm).saturating_add(1);
        let mut now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before UNIX epoch")?
            .as_secs();
        while now < min_valid_from {
            if min_valid_from.saturating_sub(now) > 2 {
                return Err(CliError::new(
                    "clock_behind_state",
                    format!(
                        "system clock ({now}) is behind persisted state timestamp ({min_valid_from})"
                    ),
                )
                .into());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "system clock before UNIX epoch")?
                .as_secs();
        }
        let valid_from = now;
        let valid_until = valid_from.saturating_add(DEFAULT_EPOCH_LIFETIME_S);
        let next_epoch_num = current.policy().epoch + 1;
        let mut next_trust = current.trust().clone();
        next_trust.epoch = next_epoch_num;
        let mut next_policy = current.policy().clone();
        next_policy.epoch = next_epoch_num;
        next_policy.schema = SCHEMA_VERSION_V3;
        next_policy.trust_digest =
            capgate_sdk::trust_digest(next_policy.profile.commitment_suite(), &next_trust);
        next_policy.observation = Some(ObservationPolicy::default_filesystem(release));
        let next_epoch = ValidatedEpoch::validate(next_policy, next_trust)?;
        let digest = *next_epoch.policy_digest().as_bytes();
        store.activate_epoch(&next_epoch, &digest, valid_from, valid_until)?;
        write_private_file(&self.policy_path(), next_epoch.policy_bytes())?;
        write_private_file(&self.trust_path(), next_epoch.trust_bytes())?;
        refresh_home_custody_history(self, &store)?;
        write_private_file(&self.audit_sidecar_path(), &store.load_sidecar_bytes()?)?;
        Ok((next_epoch_num, digest))
    }

    fn recover_pending_observations_if_local(&self) -> CliResult<()> {
        if !self.has_gateway_key || !self.gateway_key_path().is_file() {
            return Ok(());
        }
        let owned = self.gateway_config_owned()?;
        let cfg = owned.as_config();
        let mut gw = cfg.open_with_adapters_and_genesis_check(
            false,
            Vec::new(),
            capgate_sdk::load_secret_key,
        )?;
        let needs_cp = gw.store().is_checkpoint_required()?;
        let has_records = gw.store().current_log_index()? > 0;
        if has_records && !needs_cp {
            let _ = gw.export_bundle_full(&self.audit_jsonl_path(), &self.audit_sidecar_path())?;
        }
        drop(gw);
        if needs_cp {
            let _ = cfg.checkpoint(None, capgate_sdk::load_secret_key)?;
        }
        Ok(())
    }

    pub(super) fn load_epoch(&self) -> CliResult<ValidatedEpoch> {
        let pol = PolicyRecord::decode_exact(&read_input(&self.policy_path())?)?;
        let tr = TrustBundle::decode_exact(&read_input(&self.trust_path())?)?;
        Ok(ValidatedEpoch::validate(pol, tr)?)
    }

    pub(super) fn load_unit_catalog(&self) -> CliResult<UnitCatalog> {
        let path = self.unit_catalog_path();
        if path.symlink_metadata().is_ok() {
            let raw = read_input(&path)?;
            return Ok(UnitCatalog::parse(std::str::from_utf8(&raw)?)?);
        }
        Ok(UnitCatalog::new())
    }

    /// Build a `GatewayConfig` anchored to this deployment home's state, gateway key, workspace,
    /// and default audit export paths.
    pub(super) fn gateway_config_owned(&self) -> CliResult<OwnedGatewayPaths> {
        if !self.has_gateway_key || !self.gateway_key_path().is_file() {
            return Err(CliError::new(
                "missing_gateway_key",
                "deployment home was initialized with --gateway-pub only and has no local gateway.key",
            )
            .with_why("use --socket + --gateway-pub to talk to the remote gateway daemon")
            .into());
        }
        Ok(OwnedGatewayPaths {
            deployment: self.deployment(),
            state: self.state_path(),
            gateway_key: self.gateway_key_path(),
            workspace: self.workspace_dir.clone(),
            export_jsonl: Some(self.audit_jsonl_path()),
            export_sidecar: Some(self.audit_sidecar_path()),
        })
    }

    /// Open and strictly validate an existing `0700` deployment home.
    pub(super) fn open(home_dir: &Path) -> CliResult<Self> {
        validate_existing_private_dir(home_dir)?;
        let canon_home = home_dir.canonicalize()?;
        let manifest_path = canon_home.join("home-manifest.json");
        let file = open_regular(&manifest_path).map_err(|e| {
            CliError::new(
                "invalid_home",
                format!("cannot open deployment home manifest: {e}"),
            )
            .with_help(&["init"])
        })?;
        let raw = read_bounded(file, 64 * 1024)?;
        let val: Value = serde_json::from_slice(&raw)?;
        parse_home_manifest(canon_home, &val)
    }

    /// Create and provision a fresh `0700` deployment home (`Spec 0029 §4.1`).
    pub(super) fn create(params: CreateHomeParams<'_>) -> CliResult<(Self, [u8; 64])> {
        let ws_canon = validate_fresh_home_and_workspace(params.home_dir, params.workspace_dir)?;
        create_home_subdirs(params.home_dir)?;
        let canon_home = params.home_dir.canonicalize()?;
        let suite = default_suite_for_profile(params.profile);
        let (has_root_key, has_gateway_key) =
            setup_home_keys(&canon_home, suite, params.root_pub, params.gateway_pub)?;
        let (workspace_id, policy_digest_bytes) =
            provision_home_epoch(&canon_home, &ws_canon, &params)?;
        if params.init_managed_workspace {
            let store = LocalSessionStore::open_or_init(&canon_home.join("sessions"))?;
            let _ = store.init_workspace(&params.audience, &ws_canon, params.profile)?;
        }
        if let Some(cat_path) = params.unit_catalog {
            let raw = read_input(cat_path)?;
            let _ = UnitCatalog::parse(std::str::from_utf8(&raw)?)?;
            write_private_file(&canon_home.join("unit-catalog.toml"), &raw)?;
        }
        let home = Self {
            root: canon_home,
            audience: params.audience,
            workspace_id,
            workspace_dir: ws_canon,
            profile: params.profile,
            mode: params.mode,
            default_ttl_s: params.default_ttl_s,
            has_root_key,
            has_gateway_key,
        };
        home.write_manifest(params.init_managed_workspace)?;
        Ok((home, policy_digest_bytes))
    }

    fn write_manifest(&self, managed_workspace_initialized: bool) -> CliResult<()> {
        let doc = json!({
            "format_version": HOME_MANIFEST_VERSION,
            "audience": self.audience.as_str(),
            "workspace_id": to_hex(self.workspace_id.as_bytes()),
            "workspace_dir": self.workspace_dir.to_str().ok_or("workspace path must be UTF-8")?,
            "profile": profile_str(self.profile),
            "mode": mode_str(self.mode),
            "default_ttl_s": self.default_ttl_s,
            "has_root_key": self.has_root_key,
            "has_gateway_key": self.has_gateway_key,
            "managed_workspace_initialized": managed_workspace_initialized,
        });
        let bytes = serde_json::to_vec_pretty(&doc)?;
        write_private_file(&self.root.join("home-manifest.json"), &bytes)
    }
}

/// Owned companion backing [`GatewayConfig`] for `--home` or explicit CLI flags.
pub(super) struct OwnedGatewayPaths {
    pub deployment: Deployment,
    pub state: PathBuf,
    pub gateway_key: PathBuf,
    pub workspace: PathBuf,
    pub export_jsonl: Option<PathBuf>,
    pub export_sidecar: Option<PathBuf>,
}

impl OwnedGatewayPaths {
    pub(super) fn as_config(&self) -> GatewayConfig<'_> {
        let exports = match (&self.export_jsonl, &self.export_sidecar) {
            (Some(j), Some(s)) => Some(ExportPaths {
                jsonl: j.as_path(),
                sidecar: s.as_path(),
            }),
            _ => None,
        };
        GatewayConfig {
            deployment: self.deployment.clone(),
            state: self.state.as_path(),
            gateway_key: self.gateway_key.as_path(),
            workspace: self.workspace.as_path(),
            exports,
        }
    }
}

/// Entrypoint for expert `capgate init --home DIR --workspace-dir DIR ...` (`Spec 0029 §4.1`).
pub(super) fn init_expert_home(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--home",
            "--workspace-dir",
            "--audience",
            "--profile",
            "--mode",
            "--ttl",
            "--ttl-limit",
            "--root-pub",
            "--gateway-pub",
            "--unit-catalog",
            "--read-log",
        ],
        &["--json"],
    )?;
    p.require_all(&["--home", "--workspace-dir"])?;
    let (home, policy_digest) = create_home_from_parsed_args(&p)?;
    print_home_init_result(&home, &policy_digest, p.has("--json"))
}

fn create_home_from_parsed_args(p: &ParsedArgs) -> CliResult<(DeploymentHome, [u8; 64])> {
    let ws_dir = p.path("--workspace-dir")?;
    let audience = match p.opt("--audience") {
        Some(a) => CanonicalName::parse(a)?,
        None => derive_audience_from_dir(ws_dir)?,
    };
    let profile = p
        .opt("--profile")
        .map(parse_profile)
        .transpose()?
        .unwrap_or(ProfileId::Default);
    let mode = match p.opt("--mode") {
        Some(m) => parse_mode(m)?,
        None if HostContainmentCapabilities::probe().enforced_ready() => EnforcementMode::Enforced,
        None => EnforcementMode::Cooperative,
    };
    DeploymentHome::create(CreateHomeParams {
        home_dir: p.path("--home")?,
        workspace_dir: ws_dir,
        audience,
        profile,
        mode,
        default_ttl_s: p
            .opt("--ttl")
            .map(parse_ttl_duration)
            .transpose()?
            .unwrap_or(3_600),
        ttl_limit_s: p
            .opt("--ttl-limit")
            .map(parse_duration_s)
            .transpose()?
            .unwrap_or(86_400),
        root_pub: p.opt_path("--root-pub"),
        gateway_pub: p.opt_path("--gateway-pub"),
        unit_catalog: p.opt_path("--unit-catalog"),
        init_managed_workspace: true,
        read_log: Some(
            p.opt("--read-log")
                .map(parse_read_log_mode)
                .transpose()?
                .unwrap_or(ObservationRelease::Fast),
        ),
    })
}

/// Reject explicit flags that conflict with `--home` (`Spec 0029 §4.2`).
pub(super) fn reject_home_conflicts(p: &ParsedArgs, conflicting: &[&str]) -> CliResult<()> {
    if p.opt("--home").is_none() {
        return Ok(());
    }
    for &flag in conflicting {
        if p.opt(flag).is_some() {
            return Err(CliError::new(
                "conflicting_flags",
                format!("{flag} cannot be combined with --home"),
            )
            .with_why("--home supplies this deployment setting directly from home-manifest.json")
            .into());
        }
    }
    Ok(())
}

/// Resolve `UnitCatalog` from explicit `--unit-catalog`, else `--home/unit-catalog.toml`, else defaults.
pub(super) fn resolve_unit_catalog(
    explicit: Option<&Path>,
    home: Option<&DeploymentHome>,
) -> CliResult<UnitCatalog> {
    if let Some(path) = explicit {
        let raw = read_input(path)?;
        return Ok(UnitCatalog::parse(std::str::from_utf8(&raw)?)?);
    }
    if let Some(h) = home {
        return h.load_unit_catalog();
    }
    Ok(UnitCatalog::new())
}

/// Build an owned gateway config from either `--home` or explicit `--audience/--workspace/--state/--gateway-key/--workspace-dir`.
pub(super) fn resolve_gateway_paths(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
) -> CliResult<OwnedGatewayPaths> {
    if let Some(h) = home {
        reject_home_conflicts(
            p,
            &[
                "--audience",
                "--workspace",
                "--state",
                "--gateway-key",
                "--workspace-dir",
            ],
        )?;
        let mut owned = h.gateway_config_owned()?;
        if let (Some(j), Some(s)) = (p.opt_path("--export-jsonl"), p.opt_path("--export-sidecar")) {
            owned.export_jsonl = Some(j.to_path_buf());
            owned.export_sidecar = Some(s.to_path_buf());
        } else if p.opt("--export-jsonl").is_some() || p.opt("--export-sidecar").is_some() {
            return Err("--export-jsonl and --export-sidecar must be supplied together".into());
        }
        return Ok(owned);
    }
    let exports = match (p.opt_path("--export-jsonl"), p.opt_path("--export-sidecar")) {
        (Some(j), Some(s)) => (Some(j.to_path_buf()), Some(s.to_path_buf())),
        (None, None) => (None, None),
        _ => return Err("--export-jsonl and --export-sidecar must be supplied together".into()),
    };
    p.require_all(&[
        "--audience",
        "--workspace",
        "--state",
        "--gateway-key",
        "--workspace-dir",
    ])?;
    Ok(OwnedGatewayPaths {
        deployment: p.deployment()?,
        state: p.path("--state")?.to_path_buf(),
        gateway_key: p.path("--gateway-key")?.to_path_buf(),
        workspace: p.path("--workspace-dir")?.to_path_buf(),
        export_jsonl: exports.0,
        export_sidecar: exports.1,
    })
}

pub(super) fn derive_audience_from_dir(dir: &Path) -> CliResult<CanonicalName> {
    let canon = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let raw = canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project");
    let mut clean = String::new();
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '-' | '_' | '.') {
            clean.push(lower);
        } else {
            clean.push('-');
        }
    }
    let trimmed = clean.trim_matches(|c| c == '-' || c == '.');
    let candidate = if trimmed.is_empty() {
        "project"
    } else {
        trimmed
    };
    Ok(CanonicalName::parse(candidate)?)
}

fn validate_fresh_home_and_workspace(home_dir: &Path, ws_dir: &Path) -> CliResult<PathBuf> {
    let ws_meta = std::fs::symlink_metadata(ws_dir).map_err(|e| {
        CliError::new(
            "invalid_workspace",
            format!("cannot access --workspace-dir '{}': {e}", ws_dir.display()),
        )
    })?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err(CliError::new(
            "invalid_workspace",
            "--workspace-dir must be an existing non-symlink directory",
        )
        .into());
    }
    let ws_canon = ws_dir.canonicalize()?;
    match std::fs::symlink_metadata(home_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CliError::new(
                    "invalid_home",
                    "--home must be a fresh non-symlink directory",
                )
                .into());
            }
            if std::fs::read_dir(home_dir)?.next().is_some() {
                return Err(CliError::new(
                    "invalid_home",
                    format!(
                        "refusing to overwrite non-empty --home '{}'",
                        home_dir.display()
                    ),
                )
                .into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let resolved_home = resolve_candidate_path(home_dir)?;
    if paths_overlap(&resolved_home, &ws_canon) {
        return Err(CliError::new(
            "invalid_home",
            "--home directory must be disjoint from --workspace-dir",
        )
        .with_why("placing keys or gateway state inside the workspace exposes authority artifacts")
        .into());
    }
    Ok(ws_canon)
}

fn resolve_candidate_path(path: &Path) -> CliResult<PathBuf> {
    if path.exists() {
        return Ok(path.canonicalize()?);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut missing = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return Ok(abs);
        };
        missing.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return Ok(abs);
        };
        cur = parent;
    }
    let mut base = cur.canonicalize()?;
    for seg in missing.into_iter().rev() {
        base.push(seg);
    }
    Ok(base)
}

pub(super) fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn create_home_subdirs(home_dir: &Path) -> CliResult<()> {
    create_private_dir_0700(home_dir)?;
    for sub in ["keys", "state", "audit", "sessions", "access", "writeback"] {
        create_private_dir_0700(&home_dir.join(sub))?;
    }
    Ok(())
}

pub(super) fn create_private_dir_0700(dir: &Path) -> CliResult<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn validate_existing_private_dir(dir: &Path) -> CliResult<()> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| {
        CliError::new(
            "invalid_home",
            format!("cannot open --home '{}': {e}", dir.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CliError::new("invalid_home", "--home must be a non-symlink directory").into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o077) != 0 {
            return Err(CliError::new(
                "invalid_home",
                format!(
                    "--home '{}' must have private 0700 permissions (found {:04o})",
                    dir.display(),
                    meta.mode() & 0o777
                ),
            )
            .with_next(vec![
                "chmod".into(),
                "700".into(),
                dir.display().to_string(),
            ])
            .into());
        }
    }
    Ok(())
}

fn setup_home_keys(
    home: &Path,
    suite: SuiteId,
    root_pub: Option<&Path>,
    gateway_pub: Option<&Path>,
) -> CliResult<(bool, bool)> {
    let keys = home.join("keys");
    let has_root_key = match root_pub {
        Some(path) => {
            let pk = load_public_key(path)?;
            save_public_key(&keys.join("root.pub"), &pk)?;
            false
        }
        None => {
            let _ = generate_keypair(suite, &keys.join("root.key"), &keys.join("root.pub"))?;
            true
        }
    };
    let has_gateway_key = match gateway_pub {
        Some(path) => {
            let pk = load_public_key(path)?;
            save_public_key(&keys.join("gateway.pub"), &pk)?;
            false
        }
        None => {
            let _ = generate_keypair(suite, &keys.join("gateway.key"), &keys.join("gateway.pub"))?;
            true
        }
    };
    let _ = generate_keypair(
        suite,
        &keys.join("reviewer.key"),
        &keys.join("reviewer.pub"),
    )?;
    Ok((has_root_key, has_gateway_key))
}

fn provision_home_epoch(
    home: &Path,
    ws_canon: &Path,
    params: &CreateHomeParams<'_>,
) -> CliResult<(ObjectId, [u8; 64])> {
    let workspace_id = capgate_runtime::random_object_id()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before UNIX epoch")?
        .as_secs();
    let (valid_from, valid_until) = (
        now.saturating_sub(60),
        now.saturating_add(DEFAULT_EPOCH_LIFETIME_S),
    );
    let root_pub = home.join("keys").join("root.pub");
    let gw_pub = home.join("keys").join("gateway.pub");
    let validated = build_initial_home_epoch(
        params,
        workspace_id,
        (&root_pub, &gw_pub),
        (valid_from, valid_until),
    )?;
    let (policy_path, trust_path) = (home.join("policy.bin"), home.join("trust.bin"));
    ProvisionFiles {
        root_public: Some(&root_pub),
        gateway_public: Some(&gw_pub),
        policy: Some(&policy_path),
        trust: Some(&trust_path),
    }
    .provision(
        &home.join("state").join("gateway.sqlite"),
        ws_canon,
        &validated,
        valid_from,
        valid_until,
    )?;
    init_custody_dir(
        &validated.policy().deployment,
        &[CustodyEpochInput {
            policy_bytes: validated.policy_bytes(),
            trust_bytes: validated.trust_bytes(),
            valid_from,
            valid_until,
        }],
        None,
        &home.join("custody"),
    )?;
    Ok((workspace_id, *validated.policy_digest().as_bytes()))
}

fn build_initial_home_epoch(
    params: &CreateHomeParams<'_>,
    workspace_id: ObjectId,
    (root_pub, gw_pub): (&Path, &Path),
    (valid_from, valid_until): (u64, u64),
) -> CliResult<ValidatedEpoch> {
    let prov = Provisioning {
        deployment: Deployment {
            audience: params.audience.clone(),
            workspace: workspace_id,
        },
        profile: params.profile,
        mode: params.mode,
        epoch: 1,
        ttl_limit: params.ttl_limit_s,
        skew: 30,
        root: load_public_key(root_pub)?,
        gateway: load_public_key(gw_pub)?,
        valid_from,
        valid_until,
    };
    let validated = match params.read_log {
        Some(release) => {
            prov.build_with_observation(ObservationPolicy::default_filesystem(release))?
        }
        None => prov.build_with_schema(SCHEMA_VERSION_V2)?,
    };
    Ok(validated)
}

fn req_manifest_str<'a>(val: &'a Value, field: &str) -> CliResult<&'a str> {
    val.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {field} in home-manifest.json").into())
}

fn parse_home_manifest(root: PathBuf, val: &Value) -> CliResult<DeploymentHome> {
    if val.get("format_version").and_then(Value::as_u64) != Some(HOME_MANIFEST_VERSION) {
        return Err(CliError::new(
            "invalid_home",
            "unsupported home-manifest.json format_version",
        )
        .into());
    }
    let audience = CanonicalName::parse(req_manifest_str(val, "audience")?)?;
    let workspace_id = parse_id(req_manifest_str(val, "workspace_id")?)?;
    let workspace_dir = PathBuf::from(req_manifest_str(val, "workspace_dir")?);
    if paths_overlap(&root, &workspace_dir) {
        return Err(CliError::new("invalid_home", "home directory overlaps workspace_dir").into());
    }
    validate_manifest_workspace_dir(&root, &workspace_dir)?;
    Ok(DeploymentHome {
        root,
        audience,
        workspace_id,
        workspace_dir,
        profile: parse_profile(req_manifest_str(val, "profile")?)?,
        mode: parse_mode(req_manifest_str(val, "mode")?)?,
        default_ttl_s: val
            .get("default_ttl_s")
            .and_then(Value::as_u64)
            .unwrap_or(3_600),
        has_root_key: val
            .get("has_root_key")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_gateway_key: val
            .get("has_gateway_key")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn validate_manifest_workspace_dir(root: &Path, workspace_dir: &Path) -> CliResult<()> {
    if let Ok(meta) = std::fs::symlink_metadata(workspace_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CliError::new(
                "invalid_home",
                "workspace_dir recorded in home-manifest.json is now a symlink or non-directory",
            )
            .into());
        }
        let canon_ws = workspace_dir.canonicalize()?;
        if paths_overlap(root, &canon_ws) {
            return Err(CliError::new(
                "invalid_home",
                "home directory overlaps canonical workspace_dir",
            )
            .into());
        }
    }
    Ok(())
}

fn default_suite_for_profile(profile: ProfileId) -> SuiteId {
    match profile {
        ProfileId::Default => SuiteId::HybridEd25519MlDsa65,
        ProfileId::Cnsa2 => SuiteId::Cnsa2MlDsa87,
        ProfileId::Ed25519Compat => SuiteId::Ed25519Compat,
        ProfileId::StatelessHash => SuiteId::SlhDsaShake256f,
    }
}

fn profile_str(profile: ProfileId) -> &'static str {
    match profile {
        ProfileId::Default => "default",
        ProfileId::Cnsa2 => "cnsa2",
        ProfileId::Ed25519Compat => "ed25519",
        ProfileId::StatelessHash => "stateless-hash",
    }
}

pub(super) fn mode_str(mode: EnforcementMode) -> &'static str {
    match mode {
        EnforcementMode::Enforced => "enforced",
        EnforcementMode::Cooperative => "cooperative",
    }
}

pub(super) fn write_private_file(path: &Path, bytes: &[u8]) -> CliResult<()> {
    let parent = path.parent().ok_or("path has no parent directory")?;
    let nonce = capgate_runtime::random_object_id()?;
    let tmp = parent.join(format!(".tmp-{}", to_hex(nonce.as_bytes())));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn print_home_init_result(
    home: &DeploymentHome,
    policy_digest: &[u8; 64],
    as_json: bool,
) -> CliResult<()> {
    let read_log_label = home.read_log_label();
    let mut out = std::io::stdout().lock();
    if as_json {
        let val = json!({
            "home_dir": home.root().display().to_string(),
            "workspace_dir": home.workspace_dir().display().to_string(),
            "audience": home.audience().as_str(),
            "workspace_id": to_hex(home.workspace_id().as_bytes()),
            "profile": profile_str(home.profile()),
            "mode": mode_str(home.mode()),
            "read_log": read_log_label,
            "default_ttl_s": home.default_ttl_s(),
            "has_root_key": home.has_root_key(),
            "has_gateway_key": home.has_gateway_key(),
            "policy_digest": to_hex(policy_digest),
        });
        writeln!(out, "{val}")?;
    } else {
        writeln!(
            out,
            "Initialized Capgate deployment home: {}\n  audience={} workspace={} mode={} profile={} read_log={read_log_label}\n  policy_digest={}",
            home.root().display(),
            home.audience().as_str(),
            to_hex(home.workspace_id().as_bytes()),
            mode_str(home.mode()),
            profile_str(home.profile()),
            to_hex(policy_digest),
        )?;
    }
    out.flush()?;
    Ok(())
}

fn read_log_label_for_policy(policy: &PolicyRecord) -> &'static str {
    if policy.schema < SCHEMA_VERSION_V3 {
        return "legacy";
    }
    match policy.observation.as_ref().map(ObservationPolicy::release) {
        Some(ObservationRelease::Fast) => "fast",
        Some(ObservationRelease::Strict) => "strict",
        None => "legacy",
    }
}

fn refresh_home_custody_history(home: &DeploymentHome, store: &StateStore) -> CliResult<()> {
    let epochs = store.all_epochs()?;
    let intervals = store.epoch_intervals()?;
    let mut owned: Vec<(Vec<u8>, Vec<u8>, u64, u64)> = Vec::with_capacity(intervals.len());
    for iv in &intervals {
        let ep = epochs
            .get(&iv.epoch)
            .ok_or_else(|| format!("missing epoch {} in state store", iv.epoch))?;
        owned.push((
            ep.policy_bytes().to_vec(),
            ep.trust_bytes().to_vec(),
            iv.valid_from,
            iv.valid_until,
        ));
    }
    let inputs: Vec<CustodyEpochInput<'_>> = owned
        .iter()
        .map(|(p, t, vf, vu)| CustodyEpochInput {
            policy_bytes: p,
            trust_bytes: t,
            valid_from: *vf,
            valid_until: *vu,
        })
        .collect();
    let (history_bytes, intervals_txt) = pack_trusted_history(&home.deployment(), &inputs)?;
    let custody = home.custody_dir();
    write_private_file(&custody.join("history.bin"), &history_bytes)?;
    write_private_file(&custody.join("intervals.txt"), intervals_txt.as_bytes())?;
    Ok(())
}
