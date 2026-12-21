//! Unknown names, links, mutable filesystems and nested mounts reject the snapshot.
use super::Result;
use capgate_protocol::{MatchMode, ResourceScope};
use capgate_session::view::{Kind, MAX_NODES};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::{fs, path::Path};

pub fn index(root: &Path) -> Result<BTreeMap<String, Kind>> {
    let root = fs::canonicalize(root)?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let mut frozen = false;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let mountpoint = Path::new(fields.nth(4).ok_or("malformed mountinfo")?);
        if mountpoint == root {
            let read_only = |s: &str| s.split(',').any(|opt| opt == "ro");
            if frozen
                || !fields.next().is_some_and(read_only)
                || !line.contains(" - tmpfs ")
                || !fields.next_back().is_some_and(read_only)
            {
                return Err("need read-only tmpfs snapshot".into());
            }
            frozen = true;
        } else if mountpoint.starts_with(&root) {
            return Err("nested mounts unsupported".into());
        }
    }
    if !frozen {
        return Err("missing snapshot mount".into());
    }
    let dev = root.metadata()?.dev();
    let mut entries = BTreeMap::new();
    let mut pending = vec![root.clone()];
    while let Some(parent) = pending.pop() {
        for (n, child) in fs::read_dir(&parent)?.enumerate() {
            let child = child?;
            let meta = child.metadata()?;
            let path = child.path();
            let name = path.strip_prefix(&root)?.to_str().ok_or("non-UTF8 path")?;
            ResourceScope::parse_fs(MatchMode::Exact, name)?;
            if n >= 10_000 || entries.len() >= MAX_NODES || meta.dev() != dev {
                return Err("invalid snapshot size or device".into());
            }
            let kind = if meta.is_dir() {
                pending.push(path.clone());
                Kind::Directory
            } else if meta.is_file() && meta.nlink() == 1 && meta.len() <= 16 << 20 {
                Kind::File
            } else {
                return Err("invalid snapshot entry".into());
            };
            entries.insert(name.into(), kind);
        }
    }
    Ok(entries)
}
