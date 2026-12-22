//! Outside-project registry linking canonical project directories (by path + `(dev, ino)`)
//! to private `0700` deployment homes under `<account_home>/.capgate/projects/` (`Spec 0029 §3.1`).
//!
//! Security invariants:
//! - Resolves `<account_home>` strictly from the OS user database (`getpwuid_r(geteuid())`),
//!   NEVER consulting `$HOME`, `CAPGATE_*`, or any file inside the project.
//! - Serializes registry reads/writes with an advisory `flock` lockfile and atomic renames.
//! - Detects directory replacement at the same path via `(dev, ino)` mismatch and fails closed.

use super::{
    CliResult,
    format::CliError,
    home::{
        CreateHomeParams, DeploymentHome, create_private_dir_0700, derive_audience_from_dir,
        write_private_file,
    },
};
use capgate_files::{
    account_home_dir, lock_private_file_exclusive, open_regular, path_dev_ino_nofollow,
    read_bounded,
};
use capgate_protocol::{EnforcementMode, ProfileId, to_hex};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const REGISTRY_VERSION: u64 = 1;

#[derive(Debug, Clone)]
pub(super) struct ProjectLink {
    pub project_path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub home_dir: PathBuf,
}

pub(super) enum LinkOutcome {
    Created(DeploymentHome),
    AlreadyLinked(DeploymentHome),
    Relinked(DeploymentHome),
}

/// Fail closed if running inside an active Capgate session (`Spec 0029 §3.1`).
pub(super) fn refuse_inside_active_session() -> CliResult<()> {
    if std::env::var_os("CAPGATE_SESSION_ID").is_some() {
        return Err(CliError::new(
            "nested_session_forbidden",
            "everyday Capgate commands cannot run from inside an active Capgate session",
        )
        .with_why("run 'capgate review' or 'capgate revoke' from a host shell outside the session")
        .into());
    }
    Ok(())
}

/// Return `<account_home>/.capgate` verified as a private `0700` non-symlink directory.
pub(super) fn private_registry_root() -> CliResult<PathBuf> {
    let account_home = account_home_dir().map_err(|e| {
        CliError::new(
            "account_home_unavailable",
            format!("cannot resolve OS account home directory: {e}"),
        )
    })?;
    let root = account_home.join(".capgate");
    ensure_registry_dir(&root)?;
    ensure_registry_dir(&root.join("projects"))?;
    Ok(root)
}

/// Find the linked project covering `start_dir` (checking `start_dir` and ancestors).
/// Fails closed if the directory at the recorded path was replaced (different `(dev, ino)`).
pub(super) fn find_linked_project(
    start_dir: &Path,
) -> CliResult<Option<(ProjectLink, DeploymentHome)>> {
    let root = private_registry_root()?;
    let _lock = lock_registry(&root)?;
    let links = read_registry(&root)?;
    let canon_start = start_dir.canonicalize()?;
    let mut cursor: Option<&Path> = Some(canon_start.as_path());
    while let Some(dir) = cursor {
        if let Some(link) = links.iter().find(|l| l.project_path == dir) {
            let (cur_dev, cur_ino) = path_dev_ino_nofollow(&link.project_path)?;
            if (cur_dev, cur_ino) != (link.dev, link.ino) {
                return Err(CliError::new(
                    "directory_replaced",
                    format!(
                        "directory '{}' was replaced since it was linked to Capgate",
                        link.project_path.display()
                    ),
                )
                .with_why("directory inode changed; refusing to reuse the previous deployment home")
                .with_next(vec!["capgate".into(), "init".into(), "--relink".into()])
                .into());
            }
            let home = DeploymentHome::open(&link.home_dir)?;
            return Ok(Some((link.clone(), home)));
        }
        cursor = dir.parent();
    }
    Ok(None)
}

/// Link `project_dir` to a private `0700` deployment home outside the project (`Spec 0029 §3.1`).
pub(super) fn link_or_inspect_project(
    project_dir: &Path,
    mode: EnforcementMode,
    relink: bool,
) -> CliResult<LinkOutcome> {
    let root = private_registry_root()?;
    let _lock = lock_registry(&root)?;
    let meta = std::fs::symlink_metadata(project_dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CliError::new(
            "invalid_project_dir",
            format!(
                "'{}' must be an existing non-symlink directory",
                project_dir.display()
            ),
        )
        .into());
    }
    let canon_project = project_dir.canonicalize()?;
    let (dev, ino) = path_dev_ino_nofollow(&canon_project)?;
    let mut links = read_registry(&root)?;
    if let Some(pos) = links.iter().position(|l| l.project_path == canon_project) {
        let existing = &links[pos];
        if (existing.dev, existing.ino) == (dev, ino) && !relink {
            let home = DeploymentHome::open(&existing.home_dir)?;
            return Ok(LinkOutcome::AlreadyLinked(home));
        }
        if (existing.dev, existing.ino) != (dev, ino) && !relink {
            return Err(CliError::new(
                "directory_replaced",
                format!(
                    "directory '{}' was replaced since it was previously linked",
                    canon_project.display()
                ),
            )
            .with_why("pass --relink to create a fresh deployment home for the new directory")
            .with_next(vec!["capgate".into(), "init".into(), "--relink".into()])
            .into());
        }
        let (home, _) = create_project_home(&root, &canon_project, mode)?;
        links[pos] = ProjectLink {
            project_path: canon_project,
            dev,
            ino,
            home_dir: home.root().to_path_buf(),
        };
        write_registry(&root, &links)?;
        return Ok(LinkOutcome::Relinked(home));
    }
    let (home, _) = create_project_home(&root, &canon_project, mode)?;
    links.push(ProjectLink {
        project_path: canon_project,
        dev,
        ino,
        home_dir: home.root().to_path_buf(),
    });
    write_registry(&root, &links)?;
    Ok(LinkOutcome::Created(home))
}

fn create_project_home(
    registry_root: &Path,
    canon_project: &Path,
    mode: EnforcementMode,
) -> CliResult<(DeploymentHome, [u8; 64])> {
    let audience = derive_audience_from_dir(canon_project)?;
    let nonce = capgate_runtime::random_object_id()?;
    let short = &to_hex(nonce.as_bytes())[..8];
    let home_dir = registry_root
        .join("projects")
        .join(format!("{}-{short}", audience.as_str()));
    DeploymentHome::create(CreateHomeParams {
        home_dir: &home_dir,
        workspace_dir: canon_project,
        audience,
        profile: ProfileId::Default,
        mode,
        default_ttl_s: 3_600,
        ttl_limit_s: 86_400,
        root_pub: None,
        gateway_pub: None,
        unit_catalog: None,
        init_managed_workspace: false,
    })
}

fn ensure_registry_dir(dir: &Path) -> CliResult<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CliError::new(
                    "invalid_registry",
                    format!("'{}' must be a non-symlink directory", dir.display()),
                )
                .into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if (meta.mode() & 0o077) != 0 {
                    return Err(CliError::new(
                        "invalid_registry",
                        format!("'{}' must have 0700 permissions", dir.display()),
                    )
                    .into());
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_private_dir_0700(dir),
        Err(e) => Err(e.into()),
    }
}

fn lock_registry(root: &Path) -> CliResult<std::fs::File> {
    Ok(lock_private_file_exclusive(&root.join("projects.lock"))?)
}

fn read_registry(root: &Path) -> CliResult<Vec<ProjectLink>> {
    let path = root.join("projects.json");
    let file = match open_regular(&path) {
        Ok(f) => f,
        Err(capgate_files::InputError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e.into()),
    };
    let raw = read_bounded(file, 1024 * 1024)?;
    let val: Value = serde_json::from_slice(&raw)?;
    if val.get("format_version").and_then(Value::as_u64) != Some(REGISTRY_VERSION) {
        return Err("unsupported projects.json format_version".into());
    }
    let arr = val
        .get("projects")
        .and_then(Value::as_array)
        .ok_or("missing projects array in projects.json")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let p = item
            .get("project_path")
            .and_then(Value::as_str)
            .ok_or("missing project_path")?;
        let dev = item
            .get("dev")
            .and_then(Value::as_u64)
            .ok_or("missing dev")?;
        let ino = item
            .get("ino")
            .and_then(Value::as_u64)
            .ok_or("missing ino")?;
        let h = item
            .get("home_dir")
            .and_then(Value::as_str)
            .ok_or("missing home_dir")?;
        out.push(ProjectLink {
            project_path: PathBuf::from(p),
            dev,
            ino,
            home_dir: PathBuf::from(h),
        });
    }
    Ok(out)
}

fn write_registry(root: &Path, links: &[ProjectLink]) -> CliResult<()> {
    let rows: Vec<Value> = links
        .iter()
        .map(|l| {
            json!({
                "project_path": l.project_path.display().to_string(),
                "dev": l.dev,
                "ino": l.ino,
                "home_dir": l.home_dir.display().to_string(),
            })
        })
        .collect();
    let doc = json!({
        "format_version": REGISTRY_VERSION,
        "projects": rows,
    });
    let bytes = serde_json::to_vec_pretty(&doc)?;
    write_private_file(&root.join("projects.json"), &bytes)
}
