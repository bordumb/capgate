//! Program folder deterministic pinning (`Spec 0034 §4.2.5`) and subprocess runtime policy types.

use crate::error::ConnectorError;
use capgate_crypto::raw_sha512;
use capgate_protocol::Writer;
use std::path::{Path, PathBuf};

/// Test-only local fake TLS transport override passed inside the typed request (never via env).
#[derive(Debug, Clone)]
pub struct ProgramTestTransport {
    pub origin: String,
    pub ca_pem: String,
}

/// Runtime configuration pinned for an installed `[program]` connector.
#[derive(Debug, Clone)]
pub struct ProgramRuntimePolicy {
    pub program_dir: PathBuf,
    pub expected_dir_sha512: Option<String>,
    pub search_paths: Vec<PathBuf>,
    pub test_transport: Option<ProgramTestTransport>,
}

impl ProgramRuntimePolicy {
    pub fn for_dir(program_dir: PathBuf, expected_dir_sha512: Option<String>) -> Self {
        let mut search_paths = vec![
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
            PathBuf::from("/snap/bin"),
        ];
        search_paths.extend(hosted_toolcache_bins("node"));
        search_paths.extend(hosted_toolcache_bins("Python"));
        Self {
            program_dir,
            expected_dir_sha512,
            search_paths,
            test_transport: None,
        }
    }
}

fn hosted_toolcache_bins(tool: &str) -> Vec<PathBuf> {
    let root = Path::new("/opt/hostedtoolcache").join(tool);
    let Ok(versions) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut ver_dirs: Vec<PathBuf> = versions.flatten().map(|e| e.path()).collect();
    ver_dirs.sort();
    ver_dirs.reverse();
    let mut bins = Vec::new();
    for ver_dir in ver_dirs {
        let Ok(archs) = std::fs::read_dir(ver_dir) else {
            continue;
        };
        for arch_entry in archs.flatten() {
            let bin = arch_entry.path().join("bin");
            if bin.is_dir() {
                bins.push(bin);
            }
        }
    }
    bins
}

/// Deterministically hash every regular file in a connector program folder (`Spec 0034 §4.2.5`).
/// Refuses symlinks so program pins cannot be bypassed by symlink redirection.
pub fn hash_program_dir(dir: &Path) -> Result<[u8; 64], ConnectorError> {
    if !dir.is_dir() {
        return Err(ConnectorError::PinMismatch(format!(
            "program directory '{}' does not exist",
            dir.display()
        )));
    }
    let mut files = Vec::new();
    collect_regular_files(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut w = Writer::new();
    w.write_bytes(b"CGP1");
    w.write_u32(files.len() as u32);
    for (rel, full) in files {
        let content = std::fs::read(&full)?;
        w.write_blob(rel.as_bytes());
        w.write_blob(&content);
    }
    Ok(raw_sha512(&w.into_bytes()))
}

fn collect_regular_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), ConnectorError> {
    for entry in std::fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(ConnectorError::PinMismatch(format!(
                "refused symlink '{}' inside connector program directory",
                path.display()
            )));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".git" || name == "node_modules" {
            continue;
        }
        if meta.is_dir() {
            collect_regular_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| ConnectorError::PinMismatch("path strip failed".into()))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}
