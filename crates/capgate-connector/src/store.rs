//! Local owner-managed connector installation store (`<home>/connectors/<name>/`, `Spec 0034 §3.3, §4.2.5`).
//!
//! Stores each installed connector's exact TOML file, pinned SHA-512 file digest, pinned program
//! folder digest (for `[program]` connectors), custom CA PEM, private-host allowlist, and owner-only
//! (`0600`) local credentials outside any agent workspace.

use crate::error::ConnectorError;
use crate::registry::{ConnectorAdapter, LoadedConnector};
use crate::schema::{ConnectorBackend, ConnectorSpec};
use crate::scrub::{CredentialStore, SecretValue};
use crate::tls::HttpRuntimePolicy;
use capgate_crypto::raw_sha512;
use capgate_protocol::{Writer, to_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Persisted metadata pinned at `capgate connector add` time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledConnectorMeta {
    pub name: String,
    pub file_sha512: String,
    pub program_dir: Option<String>,
    pub program_dir_sha512: Option<String>,
    pub allowed_private_hosts: Vec<String>,
    pub has_custom_ca: bool,
    pub credential_names: Vec<String>,
}

/// Options supplied by the owner to `capgate connector add`.
#[derive(Debug, Clone, Default)]
pub struct InstallConnectorOptions {
    pub credential_sources: BTreeMap<String, String>,
    pub ca_cert_path: Option<PathBuf>,
    pub allowed_private_hosts: Vec<String>,
}

/// Compute a deterministic SHA-512 digest over all regular files in a program connector folder.
/// Refuses symlinks so a swapped symlink cannot bypass folder pinning (`Spec 0034 §4.2.5`).
pub fn hash_program_dir(dir: &Path) -> Result<[u8; 64], ConnectorError> {
    let mut files = Vec::new();
    collect_regular_files(dir, dir, &mut files)?;
    files.sort();
    let mut w = Writer::new();
    w.write_bytes(b"capgate/connector-dir/v1\0");
    w.write_u32(files.len() as u32);
    for (rel, full) in files {
        let bytes = std::fs::read(&full)?;
        w.write_blob(rel.as_bytes());
        w.write_bytes(&raw_sha512(&bytes));
    }
    Ok(raw_sha512(&w.into_bytes()))
}

fn collect_regular_files(
    base: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), ConnectorError> {
    for entry in std::fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(ConnectorError::PinMismatch(format!(
                "refusing symlink '{}' inside pinned connector folder",
                path.display()
            )));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".git" || name == "node_modules" {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_regular_files(base, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|_| ConnectorError::PinMismatch("relative path strip failed".into()))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Install a validated connector into `<connectors_root>/<name>/` with owner-only permissions.
pub fn install_connector(
    connectors_root: &Path,
    toml_path: &Path,
    opts: &InstallConnectorOptions,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<InstalledConnectorMeta, ConnectorError> {
    let raw = std::fs::read(toml_path)?;
    let spec = ConnectorSpec::parse_bytes(&raw)?;
    let declared = spec.declared_credentials();
    let mut creds = CredentialStore::new();
    for (k, src) in &opts.credential_sources {
        if !declared.contains(&k.as_str()) {
            return Err(ConnectorError::CredentialUnauthorized(k.clone()));
        }
        creds.load_source_with_env(k, src, env_lookup)?;
    }
    creds.verify_all_declared(&declared)?;
    let (program_dir, program_dir_sha512) = pin_program_folder(&spec, toml_path)?;
    let dest = connectors_root.join(&spec.name);
    let has_custom_ca = write_connector_files(&dest, &raw, &declared, &creds, opts)?;
    let meta = InstalledConnectorMeta {
        name: spec.name.clone(),
        file_sha512: to_hex(&spec.file_digest),
        program_dir,
        program_dir_sha512,
        allowed_private_hosts: opts.allowed_private_hosts.clone(),
        has_custom_ca,
        credential_names: declared.iter().map(|s| (*s).to_owned()).collect(),
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| ConnectorError::Runtime(format!("serialize meta: {e}")))?;
    write_private_file(&dest.join("meta.json"), &meta_bytes)?;
    Ok(meta)
}

fn pin_program_folder(
    spec: &ConnectorSpec,
    toml_path: &Path,
) -> Result<(Option<String>, Option<String>), ConnectorError> {
    match &spec.backend {
        ConnectorBackend::Program(_) => {
            let parent = toml_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let abs = std::fs::canonicalize(parent)?;
            let digest = hash_program_dir(&abs)?;
            Ok((Some(abs.display().to_string()), Some(to_hex(&digest))))
        }
        ConnectorBackend::Http { .. } => Ok((None, None)),
    }
}

fn write_connector_files(
    dest: &Path,
    raw_toml: &[u8],
    declared: &[&str],
    creds: &CredentialStore,
    opts: &InstallConnectorOptions,
) -> Result<bool, ConnectorError> {
    create_private_dir(dest)?;
    write_private_file(&dest.join("connector.toml"), raw_toml)?;
    let has_custom_ca = if let Some(ca_path) = &opts.ca_cert_path {
        let pem = std::fs::read(ca_path)?;
        let _ = crate::tls::build_client_config(Some(&pem))?;
        write_private_file(&dest.join("ca.pem"), &pem)?;
        true
    } else {
        false
    };
    let cred_dir = dest.join("credentials");
    create_private_dir(&cred_dir)?;
    for name in declared {
        let secret = creds.get_declared(declared, name)?;
        write_private_file(&cred_dir.join(format!("{name}.secret")), secret.as_bytes())?;
    }
    Ok(has_custom_ca)
}

/// Load all installed connectors from `<connectors_root>` into a `ConnectorAdapter`.
pub fn load_installed_connectors(
    connectors_root: &Path,
) -> Result<ConnectorAdapter, ConnectorError> {
    let mut adapter = ConnectorAdapter::new();
    if !connectors_root.is_dir() {
        return Ok(adapter);
    }
    for entry in std::fs::read_dir(connectors_root)? {
        let dir = entry?.path();
        if !dir.is_dir() || !dir.join("meta.json").is_file() {
            continue;
        }
        adapter.register(load_single_installed(&dir)?)?;
    }
    Ok(adapter)
}

/// Load and verify a single installed connector directory (re-verifying file & folder pins).
pub fn load_single_installed(dir: &Path) -> Result<LoadedConnector, ConnectorError> {
    let meta: InstalledConnectorMeta =
        serde_json::from_slice(&std::fs::read(dir.join("meta.json"))?)
            .map_err(|e| ConnectorError::PinMismatch(format!("corrupt meta.json: {e}")))?;
    let raw = std::fs::read(dir.join("connector.toml"))?;
    let spec = ConnectorSpec::parse_bytes(&raw)?;
    if to_hex(&spec.file_digest) != meta.file_sha512 {
        return Err(ConnectorError::PinMismatch(format!(
            "installed connector '{}' TOML digest changed since connector add",
            meta.name
        )));
    }
    if let (Some(pdir), Some(expected)) = (&meta.program_dir, &meta.program_dir_sha512) {
        let actual = to_hex(&hash_program_dir(Path::new(pdir))?);
        if actual != *expected {
            return Err(ConnectorError::PinMismatch(format!(
                "connector '{}' program folder changed since connector add; re-run `capgate connector add`",
                meta.name
            )));
        }
    }
    let mut creds = CredentialStore::new();
    for name in &meta.credential_names {
        let secret_bytes = std::fs::read(dir.join("credentials").join(format!("{name}.secret")))?;
        creds.insert(name.clone(), SecretValue::new(secret_bytes)?);
    }
    let ca_pem = if meta.has_custom_ca {
        Some(std::fs::read(dir.join("ca.pem"))?)
    } else {
        None
    };
    let http_policy = HttpRuntimePolicy {
        ca_pem,
        allowed_private_hosts: meta.allowed_private_hosts,
        origin_override: None,
    };
    LoadedConnector::new_http(spec, creds, http_policy)
}

fn create_private_dir(path: &Path) -> Result<(), ConnectorError> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), ConnectorError> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
