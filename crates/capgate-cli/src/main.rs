use capgate_crypto::{
    KeyPair, ValidatedEpoch, VerifyOptions, key_id, trust_digest, verify_log_from_genesis,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, Deployment, EnforcementMode, ExecOutcome,
    MatchMode, ObjectId, PolicyRecord, ProfileId, Reader, ResourceScope, SCHEMA_VERSION, SuiteId,
    TrustBundle, TrustEntry, TrustRole,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, JsonError, MAX_MCP_MESSAGE_BYTES, McpMessage, RpcId,
    StateStore, WorkspaceExecutor, classify_mcp_message_with_id,
};
#[cfg(unix)]
use capgate_runtime::{GatewayClient, GatewayServer, ServerExportConfig};
use capgate_sdk::{
    GrantParams, attenuate_grant, load_public_key, load_secret_key, mint_root_grant,
    save_keypair_exclusive, sign_action_submission, sign_revoke_submission,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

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
}

/// Strict lowercase ASCII hex decoder (rejects uppercase, non-ASCII, odd lengths without panicking).
fn parse_lower_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.is_ascii() {
        return Err("hex string must be ASCII".into());
    }
    let (pairs, remainder) = s.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("hex string must have even length".into());
    }
    let hex_val = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(format!("invalid lowercase hex byte: 0x{b:02x}")),
        }
    };
    let mut out = Vec::with_capacity(pairs.len());
    for &[high, low] in pairs {
        out.push((hex_val(high)? << 4) | hex_val(low)?);
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_id(s: &str) -> Result<ObjectId, String> {
    let raw = parse_lower_hex(s)?;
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

fn write_file_checked(
    path: &Path,
    data: &[u8],
    require_private_0600: bool,
    forbidden_inputs: &[(&str, &Path)],
) -> Result<(), String> {
    let input_ids = stat_existing_identities(forbidden_inputs)?;
    let canon_out = canonical_path_no_follow(path)?;
    for (flag, ipath) in forbidden_inputs {
        if canonical_path_no_follow(ipath)? == canon_out {
            return Err(format!("{flag} and --out must be distinct paths"));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if require_private_0600 { 0o600 } else { 0o644 })
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err("output path must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.nlink() != 1 {
            return Err("output file must not have multiple hard links".into());
        }
        let out_id = (meta.dev(), meta.ino());
        for (flag, iid) in &input_ids {
            if *iid == out_id {
                return Err(format!("{flag} and --out resolve to the same file inode"));
            }
        }
        if require_private_0600 && (meta.permissions().mode() & 0o777) != 0o600 {
            return Err("output file must have exact mode 0600".into());
        }
    }
    f.set_len(0).map_err(|e| e.to_string())?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())
}

type FileIdEntry = (String, (u64, u64));

#[cfg(unix)]
fn stat_existing_identities(paths: &[(&str, &Path)]) -> Result<Vec<FileIdEntry>, String> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    for (flag, p) in paths {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            if m.file_type().is_symlink() {
                return Err(format!("symlink path rejected for {flag}: {}", p.display()));
            }
            out.push(((*flag).to_string(), (m.dev(), m.ino())));
        }
    }
    Ok(out)
}

#[cfg(not(unix))]
fn stat_existing_identities(_paths: &[(&str, &Path)]) -> Result<Vec<FileIdEntry>, String> {
    Ok(Vec::new())
}

struct ReservedEntry {
    path: PathBuf,
    file: std::fs::File,
    expected_id: Option<(u64, u64)>,
    require_private_0600: bool,
    created_by_us: bool,
}

/// Retains opened descriptors for reserved output files and writes directly through them.
/// On `Drop` (when uncommitted), removes only files WE created whose `(dev, ino)` still matches.
struct ReservedOutputs {
    entries: BTreeMap<String, ReservedEntry>,
    committed: bool,
    seen_ids: Vec<FileIdEntry>,
}

impl ReservedOutputs {
    fn new(forbidden_inputs: &[(&str, &Path)]) -> Result<Self, String> {
        Ok(Self {
            entries: BTreeMap::new(),
            committed: false,
            seen_ids: stat_existing_identities(forbidden_inputs)?,
        })
    }

    /// Reserve an output path exclusively if it does not yet exist; otherwise open it non-blocking
    /// without following symlinks and verify regular file, `nlink == 1`, exact mode `0600` (if
    /// private), and distinctness from all inputs and previously reserved outputs.
    fn reserve(
        &mut self,
        flag: &str,
        path: &Path,
        require_private_0600: bool,
        allow_existing: bool,
    ) -> Result<(), String> {
        let mode = if require_private_0600 { 0o600 } else { 0o644 };
        let mut create_opts = std::fs::OpenOptions::new();
        create_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create_opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
        }
        match create_opts.open(path) {
            Ok(f) => {
                #[cfg(unix)]
                let expected_id = {
                    use std::os::unix::fs::MetadataExt;
                    let m = f.metadata().map_err(|e| e.to_string())?;
                    let id = (m.dev(), m.ino());
                    for (prev_flag, prev_id) in &self.seen_ids {
                        if *prev_id == id {
                            self.entries.insert(
                                flag.to_string(),
                                ReservedEntry {
                                    path: path.to_path_buf(),
                                    file: f,
                                    expected_id: Some(id),
                                    require_private_0600,
                                    created_by_us: true,
                                },
                            );
                            return Err(format!(
                                "{prev_flag} and {flag} resolve to the same file inode"
                            ));
                        }
                    }
                    self.seen_ids.push((flag.to_string(), id));
                    Some(id)
                };
                #[cfg(not(unix))]
                let expected_id: Option<(u64, u64)> = None;
                self.entries.insert(
                    flag.to_string(),
                    ReservedEntry {
                        path: path.to_path_buf(),
                        file: f,
                        expected_id,
                        require_private_0600,
                        created_by_us: true,
                    },
                );
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && allow_existing => {
                let mut open_opts = std::fs::OpenOptions::new();
                open_opts.write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
                let f = open_opts.open(path).map_err(|oe| oe.to_string())?;
                let m = f.metadata().map_err(|oe| oe.to_string())?;
                if !m.file_type().is_file() {
                    return Err(format!("{flag} must be a regular file"));
                }
                #[cfg(unix)]
                let expected_id = {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if m.nlink() != 1 {
                        return Err(format!("{flag} must not have multiple hard links"));
                    }
                    if require_private_0600 && (m.permissions().mode() & 0o777) != 0o600 {
                        return Err(format!("{flag} must have exact mode 0600"));
                    }
                    let id = (m.dev(), m.ino());
                    for (prev_flag, prev_id) in &self.seen_ids {
                        if *prev_id == id {
                            return Err(format!(
                                "{prev_flag} and {flag} resolve to the same file inode"
                            ));
                        }
                    }
                    self.seen_ids.push((flag.to_string(), id));
                    Some(id)
                };
                #[cfg(not(unix))]
                let expected_id: Option<(u64, u64)> = None;
                self.entries.insert(
                    flag.to_string(),
                    ReservedEntry {
                        path: path.to_path_buf(),
                        file: f,
                        expected_id,
                        require_private_0600,
                        created_by_us: false,
                    },
                );
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                "{flag} already exists or collides with another output path: {}",
                path.display()
            )),
            Err(e) => Err(format!("reserve {flag}: {e}")),
        }
    }

    /// Verify inode still matches before writing, then write directly through the retained descriptor.
    fn write_to(&mut self, flag: &str, data: &[u8]) -> Result<(), String> {
        self.verify_still_linked(flag)?;
        use std::io::{Seek, SeekFrom};
        let entry = self
            .entries
            .get_mut(flag)
            .ok_or_else(|| format!("missing retained descriptor for {flag}"))?;
        entry.file.set_len(0).map_err(|e| e.to_string())?;
        entry
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        entry
            .file
            .write_all(data)
            .and_then(|()| entry.file.sync_all())
            .map_err(|e| e.to_string())
    }

    /// Verify that every retained output (new OR existing) still lives at its path with our exact
    /// inode, regular file type, `nlink == 1`, and required mode (`0600` if private) — checked on
    /// BOTH the live path and the retained descriptor before truncation and before commit!
    fn verify_still_linked(&self, flag: &str) -> Result<(), String> {
        let entry = self
            .entries
            .get(flag)
            .ok_or_else(|| format!("missing reserved entry for {flag}"))?;
        let fm = entry.file.metadata().map_err(|e| e.to_string())?;
        if !fm.file_type().is_file() {
            return Err(format!("{flag} descriptor is no longer a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if fm.nlink() != 1 {
                return Err(format!(
                    "{flag} gained extra hard link(s) during command execution"
                ));
            }
            if entry.require_private_0600 && (fm.permissions().mode() & 0o777) != 0o600 {
                return Err(format!(
                    "{flag} permissions changed from exact mode 0600 during command execution"
                ));
            }
            let pm = std::fs::symlink_metadata(&entry.path)
                .map_err(|_| format!("{flag} was removed or replaced during command execution"))?;
            if pm.file_type().is_symlink() || !pm.file_type().is_file() {
                return Err(format!("{flag} is no longer a regular non-symlink file"));
            }
            if let Some(expected_id) = entry.expected_id
                && ((pm.dev(), pm.ino()) != expected_id || (fm.dev(), fm.ino()) != expected_id)
            {
                return Err(format!("{flag} inode changed during command execution"));
            }
            if pm.nlink() != 1 {
                return Err(format!(
                    "{flag} gained extra hard link(s) during command execution"
                ));
            }
            if entry.require_private_0600 && (pm.permissions().mode() & 0o777) != 0o600 {
                return Err(format!(
                    "{flag} permissions changed from exact mode 0600 during command execution"
                ));
            }
        }
        Ok(())
    }

    /// Kernel-authoritative check against DB, `-wal`, `-shm`, `-journal`, and lockfile using the
    /// actual `(dev, ino)` of every reserved output (catches APFS Unicode case-folding and NFC/NFD).
    fn verify_not_db_companion(&self, state_path: &Path) -> Result<(), String> {
        let canon_db = canonical_path_no_follow(state_path)?;
        let db_os = canon_db.as_os_str().to_string_lossy();
        let mut companions = vec![
            canon_db.clone(),
            PathBuf::from(format!("{db_os}-wal")),
            PathBuf::from(format!("{db_os}-shm")),
            PathBuf::from(format!("{db_os}-journal")),
        ];
        #[cfg(unix)]
        if let Ok(m) = std::fs::symlink_metadata(&canon_db) {
            use std::os::unix::fs::MetadataExt;
            let parent = canon_db.parent().unwrap_or_else(|| Path::new("."));
            companions.push(parent.join(format!(".capgate-lock-{}-{}", m.dev(), m.ino())));
        }
        #[cfg(unix)]
        for comp in &companions {
            let Ok(cm) = std::fs::symlink_metadata(comp) else {
                continue;
            };
            use std::os::unix::fs::MetadataExt;
            let cid = (cm.dev(), cm.ino());
            for (flag, entry) in &self.entries {
                if entry.expected_id == Some(cid) {
                    return Err(format!(
                        "{flag} aliases reserved database/companion/lock entry ({})",
                        comp.display()
                    ));
                }
            }
        }
        let _ = companions;
        Ok(())
    }

    /// Disown cleanup for an output that has already been durably published so a later error
    /// on another output (e.g. `--out-anchor`) cannot unlink the published audit export.
    fn release_cleanup(&mut self, flag: &str) {
        if let Some(entry) = self.entries.get_mut(flag) {
            entry.created_by_us = false;
        }
    }

    #[cfg(test)]
    fn owns_cleanup(&self, flag: &str) -> bool {
        self.entries.get(flag).is_some_and(|e| e.created_by_us)
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ReservedOutputs {
    fn drop(&mut self) {
        if !self.committed {
            for entry in self.entries.values() {
                if !entry.created_by_us {
                    continue;
                }
                #[cfg(unix)]
                {
                    let Some(expected_id) = entry.expected_id else {
                        continue;
                    };
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(m) = std::fs::symlink_metadata(&entry.path)
                        && (m.dev(), m.ino()) == expected_id
                    {
                        let _ = std::fs::remove_file(&entry.path);
                    }
                }
                // On non-Unix targets without verified file identity, leave uncertain paths
                // untouched rather than unlinking a potentially replaced file by pathname alone.
                #[cfg(not(unix))]
                {
                    let _ = entry;
                }
            }
        }
    }
}

fn canonical_path_no_follow(path: &Path) -> Result<PathBuf, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("symlink path rejected: {}", path.display()));
        }
        if meta.file_type().is_dir() {
            return std::fs::canonicalize(path).map_err(|e| e.to_string());
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| e.to_string())?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("path missing file name: {}", path.display()))?;
    Ok(canon_parent.join(file_name))
}

fn ensure_outside_workspace(label: &str, target: &Path, ws_root: &Path) -> Result<(), String> {
    let canon_ws = std::fs::canonicalize(ws_root).map_err(|e| e.to_string())?;
    let canon_target = canonical_path_no_follow(target)?;
    if canon_target.starts_with(&canon_ws) {
        return Err(format!(
            "{label} must be located outside --workspace-dir ({})",
            canon_ws.display()
        ));
    }
    Ok(())
}

fn ensure_distinct_paths(entries: &[(&str, &Path)]) -> Result<(), String> {
    let mut resolved: Vec<(&str, PathBuf)> = Vec::with_capacity(entries.len());
    for (flag, path) in entries {
        let canon = canonical_path_no_follow(path)?;
        for (prev_flag, prev_canon) in &resolved {
            if prev_canon == &canon {
                return Err(format!("{prev_flag} and {flag} must be distinct paths"));
            }
            #[cfg(unix)]
            if let (Ok(ma), Ok(mb)) = (
                std::fs::symlink_metadata(prev_canon),
                std::fs::symlink_metadata(&canon),
            ) {
                use std::os::unix::fs::MetadataExt;
                if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                    return Err(format!(
                        "{prev_flag} and {flag} resolve to the same file inode"
                    ));
                }
            }
        }
        resolved.push((flag, canon));
    }
    Ok(())
}

fn collect_opt_paths<'a>(
    p: &'a ParsedArgs,
    flags: &[&'static str],
) -> Vec<(&'static str, &'a Path)> {
    flags
        .iter()
        .filter_map(|&f| p.opt(f).map(|v| (f, Path::new(v))))
        .collect()
}

const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Read a bounded regular non-symlink file without blocking on FIFOs/devices (`O_NONBLOCK`).
fn read_bounded_regular_file(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).map_err(|e| format!("open {label}: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("stat {label}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} must be an ordinary non-symlink regular file"
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes}-byte limit"));
    }
    let mut buf = Vec::new();
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label}: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds {max_bytes}-byte limit"));
    }
    Ok(buf)
}

/// Reject overwriting an existing non-empty anchor file unless it already matches the canonical
/// checkpoint anchor format `<u64> <128 lowercase hex chars>\n` (prevents destroying unrelated
/// 0600 files such as issuer/leaf keys).
fn parse_existing_anchor_pair(path: &Path) -> Result<Option<(u64, [u8; 64])>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat --out-anchor: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("--out-anchor must be an ordinary non-symlink regular file".into());
    }
    if meta.len() == 0 {
        return Ok(None);
    }
    let bytes = read_bounded_regular_file(path, 256, "--out-anchor")?;
    let s = core::str::from_utf8(&bytes).map_err(
        |_| "existing --out-anchor is not a valid checkpoint anchor; refusing overwrite",
    )?;
    let Some(trimmed) = s.strip_suffix('\n') else {
        return Err(
            "existing --out-anchor is not a valid checkpoint anchor; refusing overwrite".into(),
        );
    };
    let Some((idx_s, hash_s)) = trimmed.split_once(' ') else {
        return Err(
            "existing --out-anchor is not a valid checkpoint anchor; refusing overwrite".into(),
        );
    };
    if idx_s.is_empty()
        || !idx_s.bytes().all(|b| b.is_ascii_digit())
        || hash_s.len() != 128
        || !hash_s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(
            "existing --out-anchor is not a valid checkpoint anchor; refusing overwrite".into(),
        );
    }
    let idx = idx_s
        .parse::<u64>()
        .map_err(|_| "existing --out-anchor index overflow; refusing overwrite".to_string())?;
    let hash: [u8; 64] = parse_lower_hex(hash_s)?
        .try_into()
        .map_err(|_| "existing --out-anchor hash must be 64 bytes".to_string())?;
    Ok(Some((idx, hash)))
}

fn validate_existing_anchor_file(path: &Path) -> Result<(), String> {
    let _ = parse_existing_anchor_pair(path)?;
    Ok(())
}

fn parse_effective_intervals(path: &Path) -> Result<Vec<capgate_crypto::EpochInterval>, String> {
    let iv_bytes = read_bounded_regular_file(path, MAX_INPUT_BYTES, "--effective-intervals")?;
    let iv_text =
        core::str::from_utf8(&iv_bytes).map_err(|_| "--effective-intervals must be valid UTF-8")?;
    if iv_text.contains('\r') {
        return Err("CRLF forbidden in --effective-intervals (LF only)".into());
    }
    if iv_text.is_empty() || !iv_text.ends_with('\n') {
        return Err("--effective-intervals must be non-empty and end with a trailing LF".into());
    }
    let parse_strict_u64 = |s: &str, label: &str| -> Result<u64, String> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid {label}: expected unsigned decimal digits without sign"
            ));
        }
        s.parse::<u64>()
            .map_err(|_| format!("invalid {label}: integer overflow"))
    };
    let mut intervals = Vec::new();
    for (lineno, line) in iv_text[..iv_text.len() - 1].split('\n').enumerate() {
        if line.is_empty() {
            return Err(format!(
                "line {}: blank lines forbidden in --effective-intervals",
                lineno + 1
            ));
        }
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() != 4 {
            return Err(format!(
                "line {}: expected exactly 4 single-space-delimited fields (<epoch> <digest> <valid_from> <valid_until>)",
                lineno + 1
            ));
        }
        let epoch = parse_strict_u64(fields[0], "interval.epoch")?;
        let digest_raw = parse_lower_hex(fields[1])?;
        let policy_digest: [u8; 64] = digest_raw
            .try_into()
            .map_err(|_| format!("line {}: policy_digest must be 64 bytes", lineno + 1))?;
        let valid_from = parse_strict_u64(fields[2], "interval.valid_from")?;
        let valid_until = parse_strict_u64(fields[3], "interval.valid_until")?;
        intervals.push(capgate_crypto::EpochInterval {
            epoch,
            policy_digest,
            valid_from,
            valid_until,
        });
    }
    Ok(intervals)
}

/// Stream bounded `(policy_bytes, trust_bytes)` epoch pairs from a sidecar file so >16 MiB
/// histories with many rotations verify consistently with `StateStore::load_sidecar_bytes`.
fn parse_sidecar(path: &Path) -> Result<(BTreeMap<u64, ValidatedEpoch>, Vec<u8>), String> {
    use std::io::{BufReader, Read};
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).map_err(|e| format!("open sidecar: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("stat sidecar: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("sidecar must be an ordinary non-symlink regular file".into());
    }
    let mut r = BufReader::new(f);
    let read_blob_stream = |rdr: &mut BufReader<std::fs::File>,
                            max_len: usize,
                            label: &str,
                            eof_ok: bool|
     -> Result<Option<Vec<u8>>, String> {
        let mut len_buf = [0u8; 4];
        let mut got = 0usize;
        while got < 4 {
            let n = rdr
                .read(&mut len_buf[got..])
                .map_err(|e| format!("read {label}: {e}"))?;
            if n == 0 {
                if got == 0 && eof_ok {
                    return Ok(None);
                }
                return Err(format!("truncated {label}"));
            }
            got += n;
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > max_len {
            return Err(format!("{label} exceeds {max_len}-byte limit"));
        }
        let mut buf = vec![0u8; len];
        rdr.read_exact(&mut buf)
            .map_err(|e| format!("truncated {label}: {e}"))?;
        Ok(Some(buf))
    };
    let mut history = BTreeMap::new();
    let mut last_epoch: Option<u64> = None;
    while let Some(p_bytes) = read_blob_stream(&mut r, 4096, "sidecar.policy", true)? {
        let t_bytes = read_blob_stream(&mut r, 1_048_576, "sidecar.trust", false)?
            .expect("eof_ok=false never returns None");
        let p = PolicyRecord::decode_exact(&p_bytes).map_err(|e| e.to_string())?;
        let t = TrustBundle::decode_exact(&t_bytes).map_err(|e| e.to_string())?;
        let ep = ValidatedEpoch::validate(p, t).map_err(|e| e.to_string())?;
        let num = ep.policy().epoch;
        if let Some(prev) = last_epoch
            && num <= prev
        {
            return Err("sidecar epochs must be strictly increasing".into());
        }
        last_epoch = Some(num);
        history.insert(num, ep);
    }
    if history.is_empty() {
        return Err("sidecar bundle is empty".into());
    }
    Ok((history, Vec::new()))
}

fn parse_canonical_jsonl(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    const MAX_JSONL_LINE: usize = capgate_protocol::MAX_RECORD_BYTES * 2 + 32;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut reader = std::io::BufReader::new(file);
    let mut records = Vec::new();
    while let Some(raw_line) = read_bounded_line(&mut reader, MAX_JSONL_LINE)? {
        if raw_line.contains(&b'\r') {
            return Err("CRLF forbidden in canonical JSONL (LF only)".into());
        }
        let text = core::str::from_utf8(&raw_line).map_err(|_| "audit JSONL line not UTF-8")?;
        let hex = text
            .strip_prefix("{\"record\":\"")
            .and_then(|s| s.strip_suffix("\"}"))
            .ok_or("invalid canonical JSONL line")?;
        let rec = parse_lower_hex(hex)?;
        if rec.len() > capgate_protocol::MAX_RECORD_BYTES {
            return Err("binary record exceeds MAX_RECORD_BYTES".into());
        }
        records.push(rec);
    }
    if records.is_empty() {
        return Err("audit JSONL is empty".into());
    }
    Ok(records)
}

fn read_bounded_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().map_err(|e| e.to_string())?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("truncated MCP line missing LF".into());
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return Err("MCP line exceeds 524288 bytes".into());
            }
            buf.extend_from_slice(&avail[..pos]);
            reader.consume(pos + 1);
            return Ok(Some(buf));
        }
        if buf.len() + avail.len() > max_bytes {
            return Err("MCP line exceeds 524288 bytes".into());
        }
        let len = avail.len();
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).ok_or(
        "usage: capgate <keygen|provision|migrate-epoch-windows|serve|grant|attenuate|revoke|sign-action|submit|submit-revoke|checkpoint|mcp-proxy|verify-receipt> [flags]",
    )?;
    let rest = &args[1..];

    match cmd {
        "keygen" => {
            let p = ParsedArgs::parse(rest, &["--suite", "--out-key", "--out-pub"], &[])?;
            let suite = parse_suite(p.req("--suite")?)?;
            let out_key = Path::new(p.req("--out-key")?);
            let out_pub = Path::new(p.req("--out-pub")?);
            ensure_distinct_paths(&[("--out-key", out_key), ("--out-pub", out_pub)])?;
            let kp = KeyPair::generate(suite).map_err(|e| e.to_string())?;
            save_keypair_exclusive(out_key, out_pub, &kp).map_err(|e| e.to_string())?;
            println!("generated {:?} keypair kid={}", suite, to_hex(&kp.kid()));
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
            let deployment = Deployment {
                audience: CanonicalName::parse(p.req("--audience")?).map_err(|e| e.to_string())?,
                workspace: parse_id(p.req("--workspace")?)?,
            };
            let db = Path::new(p.req("--state")?);
            let pins = Path::new(p.req("--effective-intervals")?);
            ensure_not_db_companion(&p)?;
            ensure_distinct_paths(&[("--state", db), ("--effective-intervals", pins)])?;
            let intervals = parse_effective_intervals(pins)?;
            StateStore::migrate_epoch_windows(db, &deployment, &intervals)
                .map_err(|e| e.to_string())?;
            println!("migrated {} epoch windows", intervals.len());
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
            let audience = CanonicalName::parse(p.req("--audience")?).map_err(|e| e.to_string())?;
            let workspace = parse_id(p.req("--workspace")?)?;
            let profile = parse_profile(p.req("--profile")?)?;
            let mode = parse_mode(p.req("--mode")?)?;
            let epoch_num = parse_u64(p.req("--epoch")?, "--epoch")?;
            let ttl_limit = p
                .opt("--ttl-limit")
                .map(|v| parse_u64(v, "--ttl-limit"))
                .transpose()?
                .unwrap_or(86_400);
            let skew = p
                .opt("--skew")
                .map(|v| parse_u64(v, "--skew"))
                .transpose()?
                .unwrap_or(30);
            let root_pub =
                load_public_key(Path::new(p.req("--root-pub")?)).map_err(|e| e.to_string())?;
            let gw_pub =
                load_public_key(Path::new(p.req("--gateway-pub")?)).map_err(|e| e.to_string())?;
            let valid_from = parse_u64(p.req("--valid-from")?, "--valid-from")?;
            let valid_until = parse_u64(p.req("--valid-until")?, "--valid-until")?;
            let state_path = PathBuf::from(p.req("--state")?);

            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: root_pub,
                    valid_from,
                    valid_until,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: gw_pub,
                    valid_from,
                    valid_until,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle {
                epoch: epoch_num,
                entries,
            };
            let policy = PolicyRecord {
                deployment: Deployment {
                    audience,
                    workspace,
                },
                profile,
                mode,
                epoch: epoch_num,
                ttl_limit,
                skew,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(profile.commitment_suite(), &trust),
            };
            let validated = ValidatedEpoch::validate(policy, trust).map_err(|e| e.to_string())?;
            let workspace_dir = p.req("--workspace-dir")?;
            let ws_path = Path::new(workspace_dir);
            ensure_not_db_companion(&p)?;
            ensure_outside_workspace("--state", &state_path, ws_path)?;
            for (f, op) in collect_opt_paths(&p, &["--out-policy", "--out-trust"]) {
                ensure_not_dir_target(f, op)?;
                ensure_outside_workspace(f, op, ws_path)?;
            }
            ensure_distinct_paths(&collect_opt_paths(
                &p,
                &[
                    "--state",
                    "--workspace-dir",
                    "--root-pub",
                    "--gateway-pub",
                    "--out-policy",
                    "--out-trust",
                ],
            ))?;
            let mut reserved = ReservedOutputs::new(&collect_opt_paths(
                &p,
                &["--workspace-dir", "--root-pub", "--gateway-pub"],
            ))?;
            if let Some(p_out) = p.opt("--out-policy") {
                reserved.reserve("--out-policy", Path::new(p_out), false, false)?;
            }
            if let Some(t_out) = p.opt("--out-trust") {
                reserved.reserve("--out-trust", Path::new(t_out), false, false)?;
            }
            reserved.verify_not_db_companion(&state_path)?;
            let _ = StateStore::provision_with_window(
                &state_path,
                &validated,
                ws_path,
                valid_from,
                valid_until,
            )
            .map_err(|e| e.to_string())?;
            if p.opt("--out-policy").is_some() {
                reserved.write_to("--out-policy", validated.policy_bytes())?;
                reserved.verify_still_linked("--out-policy")?;
            }
            if p.opt("--out-trust").is_some() {
                reserved.write_to("--out-trust", validated.trust_bytes())?;
                reserved.verify_still_linked("--out-trust")?;
            }
            reserved.commit();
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
            let root_key =
                load_secret_key(Path::new(p.req("--root-key")?)).map_err(|e| e.to_string())?;
            let child_pub =
                load_public_key(Path::new(p.req("--child-pub")?)).map_err(|e| e.to_string())?;
            let audience = CanonicalName::parse(p.req("--audience")?).map_err(|e| e.to_string())?;
            let workspace = parse_id(p.req("--workspace")?)?;
            let mode = parse_match_mode(p.req("--match")?)?;
            let scope =
                ResourceScope::parse_fs_cli(mode, p.req("--scope")?).map_err(|e| e.to_string())?;
            let mask = parse_u64(p.req("--mask")?, "--mask")?;
            let not_before = parse_u64(p.req("--not-before")?, "--not-before")?;
            let exp = parse_u64(p.req("--exp")?, "--exp")?;
            let bytes = mint_root_grant(
                &root_key,
                &child_pub,
                Deployment {
                    audience,
                    workspace,
                },
                GrantParams {
                    scope,
                    mask,
                    can_delegate: p.has("--can-delegate"),
                    not_before,
                    exp,
                },
            )
            .map_err(|e| e.to_string())?;
            write_file_checked(
                Path::new(p.req("--out")?),
                &bytes,
                false,
                &[
                    ("--root-key", Path::new(p.req("--root-key")?)),
                    ("--child-pub", Path::new(p.req("--child-pub")?)),
                ],
            )?;
            Ok(())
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
            let parent_key =
                load_secret_key(Path::new(p.req("--parent-key")?)).map_err(|e| e.to_string())?;
            let parent_chain = read_bounded_regular_file(
                Path::new(p.req("--parent-chain")?),
                MAX_INPUT_BYTES,
                "--parent-chain",
            )?;
            let child_pub =
                load_public_key(Path::new(p.req("--child-pub")?)).map_err(|e| e.to_string())?;
            let mode = parse_match_mode(p.req("--match")?)?;
            let scope =
                ResourceScope::parse_fs_cli(mode, p.req("--scope")?).map_err(|e| e.to_string())?;
            let mask = parse_u64(p.req("--mask")?, "--mask")?;
            let not_before = parse_u64(p.req("--not-before")?, "--not-before")?;
            let exp = parse_u64(p.req("--exp")?, "--exp")?;
            let bytes = attenuate_grant(
                &parent_key,
                &parent_chain,
                &child_pub,
                GrantParams {
                    scope,
                    mask,
                    can_delegate: p.has("--can-delegate"),
                    not_before,
                    exp,
                },
            )
            .map_err(|e| e.to_string())?;
            write_file_checked(
                Path::new(p.req("--out")?),
                &bytes,
                false,
                &[
                    ("--parent-key", Path::new(p.req("--parent-key")?)),
                    ("--parent-chain", Path::new(p.req("--parent-chain")?)),
                    ("--child-pub", Path::new(p.req("--child-pub")?)),
                ],
            )?;
            Ok(())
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
            let issuer =
                load_secret_key(Path::new(p.req("--issuer-key")?)).map_err(|e| e.to_string())?;
            let chain_bytes = read_bounded_regular_file(
                Path::new(p.req("--target-chain")?),
                MAX_INPUT_BYTES,
                "--target-chain",
            )?;
            let index_u64 = parse_u64(p.req("--index")?, "--index")?;
            let index = u8::try_from(index_u64)
                .map_err(|_| format!("--index out of range (0..=7): {index_u64}"))?;
            if index as usize >= capgate_protocol::MAX_HOPS {
                return Err(format!("--index out of range (0..=7): {index}"));
            }
            let policy_bytes = read_bounded_regular_file(
                Path::new(p.req("--policy")?),
                MAX_INPUT_BYTES,
                "--policy",
            )?;
            let policy = PolicyRecord::decode_exact(&policy_bytes).map_err(|e| e.to_string())?;
            let issued_at = p
                .opt("--issued-at")
                .map(|v| parse_u64(v, "--issued-at"))
                .transpose()?
                .unwrap_or(now_unix_s()?);
            let bytes = sign_revoke_submission(&chain_bytes, index, &issuer, &policy, issued_at)
                .map_err(|e| e.to_string())?;
            write_file_checked(
                Path::new(p.req("--out")?),
                &bytes,
                true,
                &[
                    ("--issuer-key", Path::new(p.req("--issuer-key")?)),
                    ("--target-chain", Path::new(p.req("--target-chain")?)),
                    ("--policy", Path::new(p.req("--policy")?)),
                ],
            )?;
            Ok(())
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
            let chain_bytes = read_bounded_regular_file(
                Path::new(p.req("--chain")?),
                MAX_INPUT_BYTES,
                "--chain",
            )?;
            let leaf =
                load_secret_key(Path::new(p.req("--leaf-key")?)).map_err(|e| e.to_string())?;
            let policy_bytes = read_bounded_regular_file(
                Path::new(p.req("--policy")?),
                MAX_INPUT_BYTES,
                "--policy",
            )?;
            let policy = PolicyRecord::decode_exact(&policy_bytes).map_err(|e| e.to_string())?;
            let seq = parse_u64(p.req("--seq")?, "--seq")?;
            let issued_at = p
                .opt("--issued-at")
                .map(|v| parse_u64(v, "--issued-at"))
                .transpose()?
                .unwrap_or(now_unix_s()?);
            let tool = p.req("--tool")?;
            let op = CallOperation::from_tool_name(tool)
                .ok_or_else(|| format!("unknown tool: {tool}"))?;
            let resource = ResourceScope::parse_fs_cli(MatchMode::Exact, p.req("--path")?)
                .map_err(|e| e.to_string())?;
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
            let bytes = sign_action_submission(&chain_bytes, &leaf, &policy, seq, issued_at, call)
                .map_err(|e| e.to_string())?;
            write_file_checked(
                Path::new(p.req("--out")?),
                &bytes,
                true,
                &[
                    ("--chain", Path::new(p.req("--chain")?)),
                    ("--leaf-key", Path::new(p.req("--leaf-key")?)),
                    ("--policy", Path::new(p.req("--policy")?)),
                ],
            )?;
            Ok(())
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
                validate_export_pair(&p)?;
                ensure_not_db_companion(&p)?;
                let socket_path = PathBuf::from(p.req("--socket")?);
                let ws_path = Path::new(p.req("--workspace-dir")?);
                ensure_outside_workspace("--socket", &socket_path, ws_path)?;
                ensure_distinct_paths(&collect_opt_paths(
                    &p,
                    &[
                        "--state",
                        "--gateway-key",
                        "--socket",
                        "--export-jsonl",
                        "--export-sidecar",
                    ],
                ))?;
                let socket_mode = match p.opt("--socket-mode") {
                    None | Some("0600") | Some("600") => 0o600u32,
                    Some("0660") | Some("660") => 0o660u32,
                    Some(other) => {
                        return Err(format!(
                            "invalid --socket-mode '{other}': only 0600 or 0660 is permitted"
                        ));
                    }
                };
                let max_requests = p
                    .opt("--max-requests")
                    .map(|v| parse_u64(v, "--max-requests"))
                    .transpose()?;
                let mut gw = open_gateway(&p)?;
                gw.finalize_checkpoint_or_halt()
                    .map_err(|e| e.to_string())?;
                maybe_export(&mut gw, &p)?;
                let export_cfg = match (p.opt("--export-jsonl"), p.opt("--export-sidecar")) {
                    (Some(j), Some(s)) => Some(ServerExportConfig {
                        jsonl_path: PathBuf::from(j),
                        sidecar_path: PathBuf::from(s),
                    }),
                    _ => None,
                };
                let server = GatewayServer::bind(&gw, &socket_path, socket_mode, export_cfg)
                    .map_err(|e| e.to_string())?;
                let serve_res = server
                    .serve(&mut gw, max_requests)
                    .map_err(|e| e.to_string());
                let cp_res = gw.finalize_checkpoint_or_halt().map_err(|e| e.to_string());
                let exp_res = maybe_export(&mut gw, &p);
                serve_res?;
                exp_res?;
                cp_res?;
                Ok(())
            }
        }
        "submit" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--audience",
                    "--workspace",
                    "--state",
                    "--gateway-key",
                    "--workspace-dir",
                    "--submission",
                    "--export-jsonl",
                    "--export-sidecar",
                    "--socket",
                    "--gateway-pub",
                    "--leaf-key",
                ],
                &[],
            )?;
            if p.opt("--socket").is_some() {
                #[cfg(not(unix))]
                return Err("remote --socket submission requires Unix".into());
                #[cfg(unix)]
                {
                    for forbidden in [
                        "--state",
                        "--gateway-key",
                        "--workspace-dir",
                        "--export-jsonl",
                        "--export-sidecar",
                    ] {
                        if p.opt(forbidden).is_some() {
                            return Err(format!(
                                "{forbidden} is forbidden with --socket (caller holds leaf key only)"
                            ));
                        }
                    }
                    let sub_bytes = read_bounded_regular_file(
                        Path::new(p.req("--submission")?),
                        MAX_INPUT_BYTES,
                        "--submission",
                    )?;
                    let gw_pub = load_public_key(Path::new(p.req("--gateway-pub")?))
                        .map_err(|e| e.to_string())?;
                    let leaf = load_secret_key(Path::new(p.req("--leaf-key")?))
                        .map_err(|e| e.to_string())?;
                    let mut client =
                        GatewayClient::connect(Path::new(p.req("--socket")?), &gw_pub, &leaf)
                            .map_err(|e| e.to_string())?;
                    let res = client
                        .submit_action(&sub_bytes)
                        .map_err(|e| e.to_string())?;
                    let line = format!(
                        "decision={:?} reason={:?} replayed={} outcome={:?} receipt_id={}",
                        res.decision.decision,
                        res.decision.reason,
                        res.replayed,
                        res.outcome,
                        to_hex(res.auth_receipt_id.as_bytes())
                    );
                    let mut stdout = std::io::stdout().lock();
                    writeln!(stdout, "{line}")
                        .and_then(|()| stdout.flush())
                        .map_err(|e| format!("stdout write failed: {e}"))?;
                    if res.decision.decision != DecisionKind::Allow {
                        return Err(format!("denied: {:?}", res.decision.reason));
                    }
                    if res.replayed {
                        return Err(
                            "replayed exact ALLOW receipt without re-executing (check audit log for original outcome)"
                                .into(),
                        );
                    }
                    if res.outcome != Some(ExecOutcome::Succeeded) {
                        return Err(format!("execution failed: {:?}", res.outcome));
                    }
                    return Ok(());
                }
            }
            for remote_only in ["--gateway-pub", "--leaf-key"] {
                if p.opt(remote_only).is_some() {
                    return Err(format!("{remote_only} requires --socket"));
                }
            }
            validate_export_pair(&p)?;
            ensure_not_db_companion(&p)?;
            ensure_distinct_paths(&collect_opt_paths(
                &p,
                &[
                    "--state",
                    "--gateway-key",
                    "--submission",
                    "--export-jsonl",
                    "--export-sidecar",
                ],
            ))?;
            // Read and bound submission BEFORE acquiring the sole gateway lock (prevents FIFO DoS).
            let sub_bytes = read_bounded_regular_file(
                Path::new(p.req("--submission")?),
                MAX_INPUT_BYTES,
                "--submission",
            )?;
            let mut gw = open_gateway(&p)?;
            if let Some(a) = p.opt("--out-anchor")
                && let Some((existing_idx, existing_hash)) =
                    parse_existing_anchor_pair(Path::new(a))?
            {
                gw.store()
                    .verify_anchor_matches_log(existing_idx, &existing_hash)
                    .map_err(|e| e.to_string())?;
            }
            validate_configured_exports(&mut gw, &p)?;
            let res = gw.submit_action(&sub_bytes).map_err(|e| e.to_string())?;
            // Finalize a clean one-shot exit checkpoint without skipping committed output or
            // configured export; persists independent checkpoint_debt on failure (P1-5a/5b).
            let checkpoint_res = gw.finalize_checkpoint_or_halt().map_err(|e| e.to_string());
            // Report committed receipt/outcome fallibly BEFORE post-commit export so a broken pipe
            // never panics or skips durable export / halt persistence.
            let line = format!(
                "decision={:?} reason={:?} replayed={} outcome={:?} receipt_id={}",
                res.decision.decision,
                res.decision.reason,
                res.replayed,
                res.outcome,
                to_hex(res.auth_receipt_id.as_bytes())
            );
            let mut stdout = std::io::stdout().lock();
            let print_res = writeln!(stdout, "{line}")
                .and_then(|()| stdout.flush())
                .map_err(|e| format!("stdout write failed: {e}"));
            let export_res = maybe_export(&mut gw, &p);
            export_res?;
            checkpoint_res?;
            print_res?;
            if res.decision.decision != DecisionKind::Allow {
                return Err(format!("denied: {:?}", res.decision.reason));
            }
            if res.replayed {
                return Err(
                    "replayed exact ALLOW receipt without re-executing (check audit log for original outcome)"
                        .into(),
                );
            }
            if res.outcome != Some(ExecOutcome::Succeeded) {
                return Err(format!("execution failed: {:?}", res.outcome));
            }
            Ok(())
        }
        "submit-revoke" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--audience",
                    "--workspace",
                    "--state",
                    "--gateway-key",
                    "--workspace-dir",
                    "--revocation",
                    "--export-jsonl",
                    "--export-sidecar",
                    "--socket",
                    "--gateway-pub",
                    "--issuer-key",
                ],
                &[],
            )?;
            if p.opt("--socket").is_some() {
                #[cfg(not(unix))]
                return Err("remote --socket revocation requires Unix".into());
                #[cfg(unix)]
                {
                    for forbidden in [
                        "--state",
                        "--gateway-key",
                        "--workspace-dir",
                        "--export-jsonl",
                        "--export-sidecar",
                    ] {
                        if p.opt(forbidden).is_some() {
                            return Err(format!(
                                "{forbidden} is forbidden with --socket (caller holds issuer key only)"
                            ));
                        }
                    }
                    let rev_bytes = read_bounded_regular_file(
                        Path::new(p.req("--revocation")?),
                        MAX_INPUT_BYTES,
                        "--revocation",
                    )?;
                    let gw_pub = load_public_key(Path::new(p.req("--gateway-pub")?))
                        .map_err(|e| e.to_string())?;
                    let issuer = load_secret_key(Path::new(p.req("--issuer-key")?))
                        .map_err(|e| e.to_string())?;
                    let mut client =
                        GatewayClient::connect(Path::new(p.req("--socket")?), &gw_pub, &issuer)
                            .map_err(|e| e.to_string())?;
                    let res = client
                        .submit_revoke(&rev_bytes)
                        .map_err(|e| e.to_string())?;
                    let line = format!(
                        "decision={:?} reason={:?} replayed={} receipt_id={}",
                        res.decision.decision,
                        res.decision.reason,
                        res.replayed,
                        to_hex(res.auth_receipt_id.as_bytes())
                    );
                    let mut stdout = std::io::stdout().lock();
                    writeln!(stdout, "{line}")
                        .and_then(|()| stdout.flush())
                        .map_err(|e| format!("stdout write failed: {e}"))?;
                    return Ok(());
                }
            }
            for remote_only in ["--gateway-pub", "--issuer-key"] {
                if p.opt(remote_only).is_some() {
                    return Err(format!("{remote_only} requires --socket"));
                }
            }
            validate_export_pair(&p)?;
            ensure_not_db_companion(&p)?;
            ensure_distinct_paths(&collect_opt_paths(
                &p,
                &[
                    "--state",
                    "--gateway-key",
                    "--revocation",
                    "--export-jsonl",
                    "--export-sidecar",
                ],
            ))?;
            // Read and bound revocation BEFORE acquiring the sole gateway lock (prevents FIFO DoS).
            let rev_bytes = read_bounded_regular_file(
                Path::new(p.req("--revocation")?),
                MAX_INPUT_BYTES,
                "--revocation",
            )?;
            let mut gw = open_gateway(&p)?;
            if let Some(a) = p.opt("--out-anchor")
                && let Some((existing_idx, existing_hash)) =
                    parse_existing_anchor_pair(Path::new(a))?
            {
                gw.store()
                    .verify_anchor_matches_log(existing_idx, &existing_hash)
                    .map_err(|e| e.to_string())?;
            }
            validate_configured_exports(&mut gw, &p)?;
            let res = gw.submit_revoke(&rev_bytes).map_err(|e| e.to_string())?;
            let checkpoint_res = gw.finalize_checkpoint_or_halt().map_err(|e| e.to_string());
            let line = format!(
                "decision={:?} reason={:?} replayed={} receipt_id={}",
                res.decision.decision,
                res.decision.reason,
                res.replayed,
                to_hex(res.auth_receipt_id.as_bytes())
            );
            let mut stdout = std::io::stdout().lock();
            let print_res = writeln!(stdout, "{line}")
                .and_then(|()| stdout.flush())
                .map_err(|e| format!("stdout write failed: {e}"));
            let export_res = maybe_export(&mut gw, &p);
            export_res?;
            checkpoint_res?;
            print_res?;
            Ok(())
        }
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
            validate_export_pair(&p)?;
            ensure_not_db_companion(&p)?;
            ensure_distinct_paths(&collect_opt_paths(
                &p,
                &[
                    "--state",
                    "--gateway-key",
                    "--export-jsonl",
                    "--export-sidecar",
                    "--out-anchor",
                ],
            ))?;
            let ws_path = Path::new(p.req("--workspace-dir")?);
            for (f, op) in
                collect_opt_paths(&p, &["--export-jsonl", "--export-sidecar", "--out-anchor"])
            {
                ensure_not_dir_target(f, op)?;
                ensure_outside_workspace(f, op, ws_path)?;
            }
            let mut reserved =
                ReservedOutputs::new(&collect_opt_paths(&p, &["--state", "--gateway-key"]))?;
            if let Some(j) = p.opt("--export-jsonl") {
                reserved.reserve("--export-jsonl", Path::new(j), true, true)?;
            }
            if let Some(s) = p.opt("--export-sidecar") {
                reserved.reserve("--export-sidecar", Path::new(s), true, true)?;
            }
            if let Some(a) = p.opt("--out-anchor") {
                validate_existing_anchor_file(Path::new(a))?;
                reserved.reserve("--out-anchor", Path::new(a), true, true)?;
            }
            reserved.verify_not_db_companion(Path::new(p.req("--state")?))?;
            let mut gw = open_gateway(&p)?;
            if let Some(a) = p.opt("--out-anchor")
                && let Some((existing_idx, existing_hash)) =
                    parse_existing_anchor_pair(Path::new(a))?
            {
                gw.store()
                    .verify_anchor_matches_log(existing_idx, &existing_hash)
                    .map_err(|e| e.to_string())?;
            }
            validate_configured_exports(&mut gw, &p)?;
            let anchor_str = publish_checkpoint_and_anchor(&mut gw, &p, reserved, |_| Ok(()))?;
            print!("{anchor_str}");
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
            if p.opt("--socket").is_some() {
                #[cfg(not(unix))]
                return Err("remote --socket mcp-proxy requires Unix".into());
                #[cfg(unix)]
                {
                    for forbidden in [
                        "--audience",
                        "--workspace",
                        "--state",
                        "--gateway-key",
                        "--workspace-dir",
                        "--export-jsonl",
                        "--export-sidecar",
                    ] {
                        if p.opt(forbidden).is_some() {
                            return Err(format!(
                                "{forbidden} is forbidden with --socket (leaf-only mcp-proxy holds no gateway credentials)"
                            ));
                        }
                    }
                    let chain_bytes = read_bounded_regular_file(
                        Path::new(p.req("--chain")?),
                        MAX_INPUT_BYTES,
                        "--chain",
                    )?;
                    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_bytes)
                        .map_err(|e| e.to_string())?;
                    let leaf = load_secret_key(Path::new(p.req("--leaf-key")?))
                        .map_err(|e| e.to_string())?;
                    let leaf_hop = chain
                        .hops()
                        .last()
                        .ok_or_else(|| "empty delegation chain".to_string())?;
                    if key_id(&leaf_hop.body().child) != leaf.kid() {
                        return Err(
                            "--leaf-key does not match the final child key in --chain".into()
                        );
                    }
                    let gw_pub = load_public_key(Path::new(p.req("--gateway-pub")?))
                        .map_err(|e| e.to_string())?;
                    let mut client =
                        GatewayClient::connect(Path::new(p.req("--socket")?), &gw_pub, &leaf)
                            .map_err(|e| e.to_string())?;
                    if client.policy().deployment != chain.hops()[0].body().deployment {
                        return Err("gateway deployment does not match --chain deployment".into());
                    }
                    let mut seq = Some(match p.opt("--start-seq") {
                        Some(v) => parse_u64(v, "--start-seq")?,
                        None => client.next_seq(&chain_bytes).map_err(|e| e.to_string())?,
                    });
                    #[derive(PartialEq, Eq)]
                    enum RemoteProxyState {
                        Uninitialized,
                        Initializing,
                        Ready,
                    }
                    let mut state = RemoteProxyState::Uninitialized;
                    let stdin = std::io::stdin();
                    let mut reader = stdin.lock();
                    let stdout = std::io::stdout();
                    let mut out = stdout.lock();
                    while let Some(raw_line) =
                        read_bounded_line(&mut reader, MAX_MCP_MESSAGE_BYTES)?
                    {
                        if raw_line.iter().all(|b| b.is_ascii_whitespace()) {
                            continue;
                        }
                        let msg = match classify_mcp_message_with_id(&raw_line) {
                            Ok(m) => m,
                            Err((maybe_id, e)) => {
                                let code = match e {
                                    JsonError::InvalidSyntax(_)
                                    | JsonError::InvalidUtf8
                                    | JsonError::InvalidEscape
                                    | JsonError::InvalidNumber(_)
                                    | JsonError::TrailingData
                                    | JsonError::NestingTooDeep
                                    | JsonError::DuplicateKey(_) => -32700,
                                    JsonError::UnsupportedMethod(_) => -32601,
                                    JsonError::InvalidParams(_) => -32602,
                                    _ => -32600,
                                };
                                let id_json = maybe_id
                                    .as_ref()
                                    .map(rpc_id_json)
                                    .unwrap_or_else(|| "null".into());
                                writeln!(
                                    out,
                                    "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{code},\"message\":{}}}}}",
                                    json_str(&e.to_string())
                                )
                                .map_err(|io| io.to_string())?;
                                out.flush().map_err(|io| io.to_string())?;
                                continue;
                            }
                        };
                        match msg {
                            McpMessage::InitializedNotification => {
                                if state == RemoteProxyState::Initializing {
                                    state = RemoteProxyState::Ready;
                                }
                            }
                            McpMessage::IgnoredNotification => {}
                            McpMessage::Initialize { id } => {
                                if state != RemoteProxyState::Uninitialized {
                                    write_rpc_error(
                                        &mut out,
                                        &id,
                                        -32600,
                                        "server already initialized",
                                    )?;
                                    continue;
                                }
                                state = RemoteProxyState::Initializing;
                                write_rpc_result(
                                    &mut out,
                                    &id,
                                    "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"capgate\",\"version\":\"0.1.0\"}}",
                                )?;
                            }
                            McpMessage::Ping { id } => {
                                write_rpc_result(&mut out, &id, "{}")?;
                            }
                            McpMessage::ToolsList { id } => {
                                if state != RemoteProxyState::Ready {
                                    write_rpc_error(
                                        &mut out,
                                        &id,
                                        -32002,
                                        "server not initialized",
                                    )?;
                                    continue;
                                }
                                write_rpc_result(
                                    &mut out,
                                    &id,
                                    "{\"tools\":[\
                                        {\"name\":\"read_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"],\"additionalProperties\":false}},\
                                        {\"name\":\"list_directory\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"],\"additionalProperties\":false}},\
                                        {\"name\":\"write_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"}},\"required\":[\"path\",\"content\"],\"additionalProperties\":false}}\
                                    ]}",
                                )?;
                            }
                            McpMessage::ToolsCall { id, call } => {
                                if state != RemoteProxyState::Ready {
                                    write_rpc_error(
                                        &mut out,
                                        &id,
                                        -32002,
                                        "server not initialized",
                                    )?;
                                    continue;
                                }
                                let now = now_unix_s()?;
                                let op = call.operation;
                                let sub = sign_action_submission(
                                    &chain_bytes,
                                    &leaf,
                                    client.policy(),
                                    seq.ok_or("stream sequence exhausted; use a fresh leaf key")?,
                                    now,
                                    call,
                                )
                                .map_err(|e| e.to_string())?;
                                match client.submit_action(&sub) {
                                    Ok(res) if res.decision.decision == DecisionKind::Allow => {
                                        seq = res.decision.next_seq.checked_add(1);
                                        if res.outcome != Some(ExecOutcome::Succeeded) {
                                            write_rpc_error(
                                                &mut out,
                                                &id,
                                                -32003,
                                                &format!("execution failed: {:?}", res.outcome),
                                            )?;
                                            continue;
                                        }
                                        let out_bytes = res.output.as_deref().unwrap_or(&[]);
                                        match format_tool_output(op, out_bytes) {
                                            Ok(text) => {
                                                write_rpc_result(
                                                    &mut out,
                                                    &id,
                                                    &format!(
                                                        "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}",
                                                        json_str(&text)
                                                    ),
                                                )?;
                                            }
                                            Err(err_msg) => {
                                                write_rpc_error(&mut out, &id, -32004, &err_msg)?;
                                            }
                                        }
                                    }
                                    Ok(res) => {
                                        write_rpc_error(
                                            &mut out,
                                            &id,
                                            -32001,
                                            &format!("denied: {:?}", res.decision.reason),
                                        )?;
                                    }
                                    Err(e) => {
                                        write_rpc_error(&mut out, &id, -32002, &e.to_string())?;
                                    }
                                }
                            }
                        }
                    }
                    return Ok(());
                }
            }
            if p.opt("--gateway-pub").is_some() {
                return Err("--gateway-pub requires --socket".into());
            }
            validate_export_pair(&p)?;
            ensure_not_db_companion(&p)?;
            ensure_distinct_paths(&collect_opt_paths(
                &p,
                &[
                    "--state",
                    "--gateway-key",
                    "--chain",
                    "--leaf-key",
                    "--export-jsonl",
                    "--export-sidecar",
                ],
            ))?;
            ensure_outside_workspace(
                "--leaf-key",
                Path::new(p.req("--leaf-key")?),
                Path::new(p.req("--workspace-dir")?),
            )?;
            let mut gw = open_gateway(&p)?;
            if let Some(a) = p.opt("--out-anchor")
                && let Some((existing_idx, existing_hash)) =
                    parse_existing_anchor_pair(Path::new(a))?
            {
                gw.store()
                    .verify_anchor_matches_log(existing_idx, &existing_hash)
                    .map_err(|e| e.to_string())?;
            }
            validate_configured_exports(&mut gw, &p)?;
            if gw
                .store()
                .current_epoch()
                .map_err(|e| e.to_string())?
                .policy()
                .mode
                != EnforcementMode::Cooperative
            {
                return Err(
                    "combined mcp-proxy holds leaf and gateway keys; enforced mode requires separate principals"
                        .into(),
                );
            }
            let chain_bytes = read_bounded_regular_file(
                Path::new(p.req("--chain")?),
                MAX_INPUT_BYTES,
                "--chain",
            )?;
            let leaf =
                load_secret_key(Path::new(p.req("--leaf-key")?)).map_err(|e| e.to_string())?;
            let mut seq = Some(match p.opt("--start-seq") {
                Some(v) => parse_u64(v, "--start-seq")?,
                None => gw
                    .store()
                    .next_seq_for_stream(&chain_bytes, &leaf.kid())
                    .map_err(|e| e.to_string())?,
            });
            #[derive(PartialEq, Eq)]
            enum ProxyState {
                Uninitialized,
                Initializing,
                Ready,
            }
            let mut state = ProxyState::Uninitialized;

            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            while let Some(raw_line) = read_bounded_line(&mut reader, MAX_MCP_MESSAGE_BYTES)? {
                if raw_line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                let msg = match classify_mcp_message_with_id(&raw_line) {
                    Ok(m) => m,
                    Err((maybe_id, e)) => {
                        let code = match e {
                            JsonError::InvalidSyntax(_)
                            | JsonError::InvalidUtf8
                            | JsonError::InvalidEscape
                            | JsonError::InvalidNumber(_)
                            | JsonError::TrailingData
                            | JsonError::NestingTooDeep
                            | JsonError::DuplicateKey(_) => -32700,
                            JsonError::UnsupportedMethod(_) => -32601,
                            JsonError::InvalidParams(_) => -32602,
                            _ => -32600,
                        };
                        let id_json = maybe_id
                            .as_ref()
                            .map(rpc_id_json)
                            .unwrap_or_else(|| "null".into());
                        writeln!(
                            out,
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":{code},\"message\":{}}}}}",
                            json_str(&e.to_string())
                        )
                        .map_err(|io| io.to_string())?;
                        out.flush().map_err(|io| io.to_string())?;
                        continue;
                    }
                };
                match msg {
                    McpMessage::InitializedNotification => {
                        if state == ProxyState::Initializing {
                            state = ProxyState::Ready;
                        }
                    }
                    McpMessage::IgnoredNotification => {}
                    McpMessage::Initialize { id } => {
                        if state != ProxyState::Uninitialized {
                            write_rpc_error(&mut out, &id, -32600, "server already initialized")?;
                            continue;
                        }
                        state = ProxyState::Initializing;
                        write_rpc_result(
                            &mut out,
                            &id,
                            "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"capgate\",\"version\":\"0.1.0\"}}",
                        )?;
                    }
                    McpMessage::Ping { id } => {
                        write_rpc_result(&mut out, &id, "{}")?;
                    }
                    McpMessage::ToolsList { id } => {
                        if state != ProxyState::Ready {
                            write_rpc_error(&mut out, &id, -32002, "server not initialized")?;
                            continue;
                        }
                        if let Err(e) = validate_configured_exports(&mut gw, &p) {
                            write_rpc_error(
                                &mut out,
                                &id,
                                -32005,
                                &format!("export preflight failed: {e}"),
                            )?;
                            continue;
                        }
                        write_rpc_result(
                            &mut out,
                            &id,
                            "{\"tools\":[\
                                {\"name\":\"read_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"],\"additionalProperties\":false}},\
                                {\"name\":\"list_directory\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"],\"additionalProperties\":false}},\
                                {\"name\":\"write_file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"}},\"required\":[\"path\",\"content\"],\"additionalProperties\":false}}\
                            ]}",
                        )?;
                    }
                    McpMessage::ToolsCall { id, call } => {
                        if state != ProxyState::Ready {
                            write_rpc_error(&mut out, &id, -32002, "server not initialized")?;
                            continue;
                        }
                        if let Err(e) = validate_configured_exports(&mut gw, &p) {
                            write_rpc_error(
                                &mut out,
                                &id,
                                -32005,
                                &format!("export preflight failed: {e}"),
                            )?;
                            continue;
                        }
                        let epoch = gw.store().current_epoch().map_err(|e| e.to_string())?;
                        let now = now_unix_s()?;
                        let op = call.operation;
                        let sub = sign_action_submission(
                            &chain_bytes,
                            &leaf,
                            epoch.policy(),
                            seq.ok_or("stream sequence exhausted; use a fresh leaf key")?,
                            now,
                            call,
                        )
                        .map_err(|e| e.to_string())?;
                        match gw.submit_action(&sub) {
                            Ok(res) if res.decision.decision == DecisionKind::Allow => {
                                seq = res.decision.next_seq.checked_add(1);
                                if let Err(export_err) = maybe_export(&mut gw, &p) {
                                    let _ = write_rpc_error(
                                        &mut out,
                                        &id,
                                        -32005,
                                        &format!(
                                            "committed receipt_id={} decision={:?} outcome={:?} but export failed: {export_err}",
                                            to_hex(res.auth_receipt_id.as_bytes()),
                                            res.decision.decision,
                                            res.outcome
                                        ),
                                    );
                                    return Err(export_err);
                                }
                                if res.outcome != Some(ExecOutcome::Succeeded) {
                                    write_rpc_error(
                                        &mut out,
                                        &id,
                                        -32003,
                                        &format!("execution failed: {:?}", res.outcome),
                                    )?;
                                    continue;
                                }
                                let out_bytes = res.output.as_deref().unwrap_or(&[]);
                                match format_tool_output(op, out_bytes) {
                                    Ok(text) => {
                                        write_rpc_result(
                                            &mut out,
                                            &id,
                                            &format!(
                                                "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}",
                                                json_str(&text)
                                            ),
                                        )?;
                                    }
                                    Err(err_msg) => {
                                        write_rpc_error(&mut out, &id, -32004, &err_msg)?;
                                    }
                                }
                            }
                            Ok(res) => {
                                if let Err(export_err) = maybe_export(&mut gw, &p) {
                                    let _ = write_rpc_error(
                                        &mut out,
                                        &id,
                                        -32005,
                                        &format!(
                                            "committed receipt_id={} decision={:?} reason={:?} but export failed: {export_err}",
                                            to_hex(res.auth_receipt_id.as_bytes()),
                                            res.decision.decision,
                                            res.decision.reason
                                        ),
                                    );
                                    return Err(export_err);
                                }
                                write_rpc_error(
                                    &mut out,
                                    &id,
                                    -32001,
                                    &format!("denied: {:?}", res.decision.reason),
                                )?;
                            }
                            Err(e) => {
                                write_rpc_error(&mut out, &id, -32002, &e.to_string())?;
                            }
                        }
                    }
                }
            }
            gw.finalize_checkpoint_or_halt()
                .map_err(|e| e.to_string())?;
            maybe_export(&mut gw, &p)?;
            Ok(())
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
            let audience = CanonicalName::parse(p.req("--audience")?).map_err(|e| e.to_string())?;
            let workspace = parse_id(p.req("--workspace")?)?;
            let deployment = Deployment {
                audience,
                workspace,
            };
            let records = parse_canonical_jsonl(Path::new(p.req("--jsonl")?))?;
            let (sidecar_hist, _) = parse_sidecar(Path::new(p.req("--sidecar")?))?;
            let (trusted_hist, _) = parse_sidecar(Path::new(p.req("--trusted-history")?))?;
            let intervals = parse_effective_intervals(Path::new(p.req("--effective-intervals")?))?;

            // Ensure every sidecar epoch matches the independently pinned trusted history byte-for-byte.
            let sidecar_digests: BTreeSet<[u8; 64]> = sidecar_hist
                .values()
                .map(|ep| *ep.policy_digest().as_bytes())
                .collect();
            for (i, raw) in records.iter().enumerate() {
                let (_, body, _) =
                    capgate_protocol::ParsedRecord::peek_header(raw).map_err(|e| e.to_string())?;
                let common = capgate_protocol::ParsedRecord::peek_common(&body)
                    .map_err(|e| e.to_string())?;
                if !sidecar_digests.contains(&common.policy_digest) {
                    return Err(format!(
                        "record {}: referenced policy digest missing from sidecar",
                        i + 1
                    ));
                }
            }
            for (ep_num, sc_ep) in &sidecar_hist {
                let tr_ep = trusted_hist.get(ep_num).ok_or_else(|| {
                    format!("sidecar epoch {ep_num} missing from trusted history")
                })?;
                if sc_ep.policy_bytes() != tr_ep.policy_bytes()
                    || sc_ep.trust_bytes() != tr_ep.trust_bytes()
                {
                    return Err(format!(
                        "sidecar epoch {ep_num} differs from independently trusted history"
                    ));
                }
            }

            let mut opts = VerifyOptions {
                strict_verdict: p.has("--strict-verdict"),
                require_anchor: p.has("--require-anchor"),
                require_final_anchor: p.has("--require-final-anchor"),
                effective_intervals: Some(intervals),
                ..Default::default()
            };
            if let Some(anchor_path) = p.opt("--anchor") {
                let raw = read_bounded_regular_file(Path::new(anchor_path), 256, "--anchor")?;
                let text = std::str::from_utf8(&raw).map_err(|_| "invalid UTF-8 in --anchor")?;
                let mut parts = text.split_whitespace();
                let idx = parse_u64(parts.next().ok_or("empty anchor")?, "anchor index")?;
                let hash_raw = parse_lower_hex(parts.next().ok_or("missing anchor hash")?)?;
                let hash: [u8; 64] = hash_raw
                    .try_into()
                    .map_err(|_| "anchor hash must be 64 bytes".to_string())?;
                if parts.next().is_some() {
                    return Err("trailing data in anchor file".into());
                }
                opts.expected_checkpoint_index = Some(idx);
                opts.expected_checkpoint_hash = Some(hash);
            }
            let report = verify_log_from_genesis(&records, &deployment, &trusted_hist, &opts)
                .map_err(|e| e.to_string())?;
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
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn format_tool_output(op: CallOperation, bytes: &[u8]) -> Result<String, String> {
    match op {
        CallOperation::WriteFile => Ok("ok".into()),
        CallOperation::ReadFile => core::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| "read_file output is non-UTF-8 binary data".into()),
        CallOperation::ListDirectory => {
            let mut r = Reader::new(bytes);
            let count = r.read_u32().map_err(|e| e.to_string())? as usize;
            let mut names = Vec::with_capacity(count);
            for _ in 0..count {
                let raw = r
                    .read_blob(bytes.len(), "dirent.name")
                    .map_err(|e| e.to_string())?;
                let s =
                    core::str::from_utf8(raw).map_err(|_| "directory entry is not valid UTF-8")?;
                names.push(json_str(s));
            }
            r.finish().map_err(|e| e.to_string())?;
            Ok(format!("[{}]", names.join(",")))
        }
    }
}

fn open_gateway(p: &ParsedArgs) -> Result<Gateway, String> {
    let audience = CanonicalName::parse(p.req("--audience")?).map_err(|e| e.to_string())?;
    let workspace = parse_id(p.req("--workspace")?)?;
    let state_path = PathBuf::from(p.req("--state")?);
    let gw_key_path = Path::new(p.req("--gateway-key")?);
    let ws_dir = PathBuf::from(p.req("--workspace-dir")?);
    ensure_outside_workspace("--state", &state_path, &ws_dir)?;
    ensure_outside_workspace("--gateway-key", gw_key_path, &ws_dir)?;
    let gw_key = load_secret_key(gw_key_path).map_err(|e| e.to_string())?;
    let store = StateStore::open_existing(
        &state_path,
        &Deployment {
            audience,
            workspace,
        },
    )
    .map_err(|e| e.to_string())?;
    let epoch = store.current_epoch().map_err(|e| e.to_string())?;
    let hwm = store.clock_high_water().map_err(|e| e.to_string())?;
    let executor = WorkspaceExecutor::open(&ws_dir, epoch.policy().mode, "local")
        .map_err(|e| e.to_string())?;
    let clock = AnchoredClock::from_system_checked(hwm).map_err(|e| e.to_string())?;
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        executor,
        clock,
    )
    .map_err(|e| e.to_string())?;
    // Validate configured export targets BEFORE crash recovery mutates the log.
    validate_configured_exports(&mut gw, p)?;
    let _ = gw.recover_incomplete().map_err(|e| e.to_string())?;
    Ok(gw)
}

fn validate_export_pair(p: &ParsedArgs) -> Result<(), String> {
    match (p.opt("--export-jsonl"), p.opt("--export-sidecar")) {
        (Some(_), Some(_)) | (None, None) => Ok(()),
        _ => Err("--export-jsonl and --export-sidecar must be supplied together".into()),
    }
}

fn ensure_not_dir_target(flag: &str, path: &Path) -> Result<(), String> {
    if let Ok(m) = std::fs::symlink_metadata(path)
        && m.file_type().is_dir()
    {
        return Err(format!("{flag} must be a regular file, not a directory"));
    }
    Ok(())
}

fn ensure_not_db_companion(p: &ParsedArgs) -> Result<(), String> {
    let Some(state_str) = p.opt("--state") else {
        return Ok(());
    };
    let canon_db = canonical_path_no_follow(Path::new(state_str))?;
    let db_os = canon_db.as_os_str().to_string_lossy();
    let mut reserved = vec![
        canon_db.clone(),
        PathBuf::from(format!("{db_os}-wal")),
        PathBuf::from(format!("{db_os}-shm")),
        PathBuf::from(format!("{db_os}-journal")),
    ];
    #[cfg(unix)]
    if let Ok(m) = std::fs::symlink_metadata(&canon_db) {
        use std::os::unix::fs::MetadataExt;
        let parent = canon_db.parent().unwrap_or_else(|| Path::new("."));
        reserved.push(parent.join(format!(".capgate-lock-{}-{}", m.dev(), m.ino())));
    }
    // Check EVERY input and output flag (never let policy/trust/anchor/exports/keys alias DB companions).
    for (flag, path) in collect_opt_paths(
        p,
        &[
            "--socket",
            "--export-jsonl",
            "--export-sidecar",
            "--out-anchor",
            "--out-policy",
            "--out-trust",
            "--effective-intervals",
            "--submission",
            "--revocation",
            "--chain",
            "--gateway-key",
            "--leaf-key",
            "--root-pub",
            "--gateway-pub",
        ],
    ) {
        ensure_not_dir_target(flag, path)?;
        let canon = canonical_path_no_follow(path)?;
        let cp = canon.parent();
        let cn_low = canon
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase());
        for r in &reserved {
            if &canon == r {
                return Err(format!(
                    "{flag} must not target database, WAL, SHM, journal, or lock file"
                ));
            }
            if let (Some(p1), Some(p2), Some(n1), Some(n2)) = (
                cp,
                r.parent(),
                cn_low.as_deref(),
                r.file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase()),
            ) && p1 == p2
                && n1 == n2
            {
                return Err(format!(
                    "{flag} collides (case-insensitively) with database, WAL, SHM, journal, or lock file"
                ));
            }
            #[cfg(unix)]
            if let (Ok(ma), Ok(mb)) = (
                std::fs::symlink_metadata(&canon),
                std::fs::symlink_metadata(r),
            ) {
                use std::os::unix::fs::MetadataExt;
                if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                    return Err(format!(
                        "{flag} resolves to reserved database/companion/lock inode"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_configured_exports(gw: &mut Gateway, p: &ParsedArgs) -> Result<(), String> {
    if let (Some(jsonl), Some(sidecar)) = (p.opt("--export-jsonl"), p.opt("--export-sidecar")) {
        if let Some(ws) = p.opt("--workspace-dir") {
            let ws_path = Path::new(ws);
            ensure_outside_workspace("--export-jsonl", Path::new(jsonl), ws_path)?;
            ensure_outside_workspace("--export-sidecar", Path::new(sidecar), ws_path)?;
        }
        gw.preflight_exports_or_halt(Path::new(jsonl), Path::new(sidecar))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn maybe_export(gw: &mut Gateway, p: &ParsedArgs) -> Result<(), String> {
    if let (Some(jsonl), Some(sidecar)) = (p.opt("--export-jsonl"), p.opt("--export-sidecar")) {
        gw.export_bundle(Path::new(jsonl), Path::new(sidecar))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn rpc_id_json(id: &RpcId) -> String {
    match id {
        RpcId::Str(s) => json_str(s),
        RpcId::Int(n) => n.to_string(),
    }
}

fn write_rpc_result(out: &mut impl Write, id: &RpcId, result_json: &str) -> Result<(), String> {
    writeln!(
        out,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result_json}}}",
        rpc_id_json(id)
    )
    .map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn write_rpc_error(out: &mut impl Write, id: &RpcId, code: i32, msg: &str) -> Result<(), String> {
    writeln!(
        out,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        rpc_id_json(id),
        json_str(msg)
    )
    .map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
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

fn publish_checkpoint_and_anchor(
    gw: &mut Gateway,
    p: &ParsedArgs,
    mut reserved: ReservedOutputs,
    before_anchor: impl FnOnce(&ReservedOutputs) -> Result<(), String>,
) -> Result<String, String> {
    let (idx, hash) = gw.append_checkpoint().map_err(|e| e.to_string())?;
    maybe_export(gw, p)?;
    // Published JSONL/sidecar now match SQLite; never unlink them if --out-anchor fails!
    reserved.release_cleanup("--export-jsonl");
    reserved.release_cleanup("--export-sidecar");
    before_anchor(&reserved)?;
    let anchor_str = format!("{idx} {}\n", to_hex(&hash));
    if let Some(anchor_path_str) = p.opt("--out-anchor") {
        // Verify existing anchor descriptor hasn't drifted (mode/nlink/inode), then publish
        // atomically via temp file + sync_all + rename + parent fsync so EFBIG or write errors
        // never truncate or corrupt the prior valid anchor (P1-6).
        reserved.verify_still_linked("--out-anchor")?;
        let anchor_path = Path::new(anchor_path_str);
        let parent = anchor_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut tmp_opts = std::fs::OpenOptions::new();
        tmp_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            tmp_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".capgate-anchor-{pid}-{nanos}.tmp"));
        let mut tmp_file = tmp_opts
            .open(&tmp_path)
            .map_err(|e| format!("create anchor temp file: {e}"))?;
        let write_res = tmp_file
            .write_all(anchor_str.as_bytes())
            .and_then(|()| tmp_file.sync_all())
            .and_then(|()| {
                drop(tmp_file);
                reserved
                    .verify_still_linked("--out-anchor")
                    .map_err(|msg| std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg))
            })
            .and_then(|()| std::fs::rename(&tmp_path, anchor_path))
            .and_then(|()| {
                #[cfg(unix)]
                {
                    std::fs::File::open(parent).and_then(|d| d.sync_all())
                }
                #[cfg(not(unix))]
                {
                    Ok(())
                }
            });
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("publish anchor atomically: {e}"));
        }
        reserved.release_cleanup("--out-anchor");
    }
    reserved.commit();
    Ok(anchor_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn checkpoint_preserves_published_exports_on_anchor_failure_and_cleans_unpublished() {
        use capgate_crypto::trust_digest;
        use capgate_protocol::{
            PolicyRecord, ProfileId, SCHEMA_VERSION, TrustBundle, TrustEntry, TrustRole,
        };
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("capgate-cli-reserved-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let db = dir.join("cp.db");

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw_secret = gw_key.to_secret_bytes();
        let deployment = Deployment {
            audience: capgate_protocol::CanonicalName::parse("svc.example").unwrap(),
            workspace: ObjectId::from_bytes([0x44; 16]).unwrap(),
        };
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root_key.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw_key.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let trust = TrustBundle { epoch: 1, entries };
        let policy = PolicyRecord {
            deployment: deployment.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
        };
        let epoch1 = ValidatedEpoch::validate(policy, trust).unwrap();
        let store = StateStore::provision_with_root(&db, &epoch1, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret).unwrap(),
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();

        let j = dir.join("audit.jsonl");
        let s = dir.join("sidecar.bin");
        let a = dir.join("anchor.txt");
        let unpub = dir.join("unpublished.txt");
        let args = vec![
            "--export-jsonl".to_string(),
            j.to_string_lossy().into_owned(),
            "--export-sidecar".to_string(),
            s.to_string_lossy().into_owned(),
            "--out-anchor".to_string(),
            a.to_string_lossy().into_owned(),
        ];
        let p = ParsedArgs::parse(
            &args,
            &["--export-jsonl", "--export-sidecar", "--out-anchor"],
            &[],
        )
        .unwrap();

        let mut reserved = ReservedOutputs::new(&[]).unwrap();
        reserved.reserve("--export-jsonl", &j, true, true).unwrap();
        reserved
            .reserve("--export-sidecar", &s, true, true)
            .unwrap();
        reserved.reserve("--out-anchor", &a, true, true).unwrap();
        reserved
            .reserve("--unpublished", &unpub, true, true)
            .unwrap();

        let log_len_before = gw.store().load_log_records().unwrap().len();

        // Exercise the exact production checkpoint publication function, injecting anchor chmod
        // failure AFTER maybe_export and BEFORE anchor write. Moving or removing EITHER
        // release_cleanup call causes this test to fail immediately.
        let res = publish_checkpoint_and_anchor(&mut gw, &p, reserved, |r| {
            assert!(
                !r.owns_cleanup("--export-jsonl"),
                "JSONL cleanup must be released before anchor write"
            );
            assert!(
                !r.owns_cleanup("--export-sidecar"),
                "sidecar cleanup must be released before anchor write"
            );
            assert!(
                r.owns_cleanup("--out-anchor"),
                "anchor cleanup must remain active until commit"
            );
            std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| e.to_string())
        });
        let err = res.expect_err("expected anchor 0644 drift to fail checkpoint");
        assert!(
            err.contains("0600"),
            "expected anchor mode 0600 error, got: {err}"
        );
        let records = gw.store().load_log_records().unwrap();
        assert_eq!(
            records.len(),
            log_len_before + 1,
            "checkpoint must append exactly one record"
        );
        let (last_domain, _, _) =
            capgate_protocol::ParsedRecord::peek_header(records.last().unwrap()).unwrap();
        assert_eq!(last_domain, capgate_protocol::RecordDomain::Checkpoint);

        // Published JSONL/sidecar remain intact and match SQLite byte-for-byte; anchor and
        // unpublished reservations are removed on Drop.
        assert!(
            !a.exists(),
            "failed anchor reservation should be cleaned up"
        );
        assert!(
            !unpub.exists(),
            "unpublished reservation should be cleaned up"
        );
        assert!(!gw.store().is_export_halted().unwrap());
        let ref_j = dir.join("ref.jsonl");
        let ref_s = dir.join("ref.bin");
        gw.export_bundle(&ref_j, &ref_s).unwrap();
        assert_eq!(std::fs::read(&j).unwrap(), std::fs::read(&ref_j).unwrap());
        assert_eq!(std::fs::read(&s).unwrap(), std::fs::read(&ref_s).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
