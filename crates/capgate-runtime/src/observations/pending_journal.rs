//! Owner-only hash-chained pending observation journal and unclean-stop recovery
//! (`Spec 0038 §3.5`).
//!
//! Each batch writes a header line anchored to the last saved log record followed by
//! hash-chained entry lines written to the OS page cache without `fsync` before bytes are
//! released. After a batch is durably saved to SQLite, its journal file is deleted.

use crate::RuntimeError;
use capgate_crypto::raw_sha512;
use capgate_protocol::{
    DelegationChain, ObservationOpening, ObservationRequest, ObservationResult, ProtocolError,
    Reader, Writer, to_hex,
};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const HEADER_HASH_DOMAIN: &[u8] = b"capgate/obs-journal-hdr/v1\0";
const ENTRY_HASH_DOMAIN: &[u8] = b"capgate/obs-journal-entry/v1\0";

/// Derive the per-store owner-only pending observation journal directory from a SQLite DB path.
pub fn pending_observations_dir(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".obs-pending");
    PathBuf::from(os)
}

/// Anchored batch header stored on line 0 of a pending observation journal file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingJournalHeader {
    anchor_log_index: u64,
    anchor_record_hash: [u8; 64],
    chain_bytes: Vec<u8>,
    leaf_kid: [u8; 32],
    first_seq: u64,
}

impl PendingJournalHeader {
    pub fn new(
        anchor_log_index: u64,
        anchor_record_hash: [u8; 64],
        chain_bytes: Vec<u8>,
        leaf_kid: [u8; 32],
        first_seq: u64,
    ) -> Result<Self, ProtocolError> {
        let _ = DelegationChain::decode_exact(&chain_bytes)?;
        if first_seq == 0 {
            return Err(ProtocolError::ZeroId);
        }
        Ok(Self {
            anchor_log_index,
            anchor_record_hash,
            chain_bytes,
            leaf_kid,
            first_seq,
        })
    }

    pub const fn anchor_log_index(&self) -> u64 {
        self.anchor_log_index
    }

    pub const fn anchor_record_hash(&self) -> &[u8; 64] {
        &self.anchor_record_hash
    }

    pub fn chain_bytes(&self) -> &[u8] {
        &self.chain_bytes
    }

    pub const fn leaf_kid(&self) -> &[u8; 32] {
        &self.leaf_kid
    }

    pub const fn first_seq(&self) -> u64 {
        self.first_seq
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_u8(1);
        w.write_u64(self.anchor_log_index);
        w.write_bytes(&self.anchor_record_hash);
        w.write_blob(&self.chain_bytes);
        w.write_bytes(&self.leaf_kid);
        w.write_u64(self.first_seq);
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let tag = r.read_u8()?;
        if tag != 1 {
            return Err(ProtocolError::InvalidEnum {
                field: "pending_journal_header",
                value: tag,
            });
        }
        let anchor_log_index = r.read_u64()?;
        let anchor_record_hash = r.read_array::<64>()?;
        let chain_bytes = r.read_blob(262_144, "pending journal chain")?.to_vec();
        let _ = DelegationChain::decode_exact(&chain_bytes)?;
        let leaf_kid = r.read_array::<32>()?;
        let first_seq = r.read_u64()?;
        if first_seq == 0 {
            return Err(ProtocolError::ZeroId);
        }
        r.finish()?;
        Ok(Self {
            anchor_log_index,
            anchor_record_hash,
            chain_bytes,
            leaf_kid,
            first_seq,
        })
    }
}

/// One unsaved fast observation entry recorded in a pending journal line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingJournalEntry {
    seq: u64,
    opening: ObservationOpening,
}

impl PendingJournalEntry {
    pub fn new(seq: u64, opening: ObservationOpening) -> Result<Self, ProtocolError> {
        if seq == 0 {
            return Err(ProtocolError::ZeroId);
        }
        Ok(Self { seq, opening })
    }

    pub const fn seq(&self) -> u64 {
        self.seq
    }

    pub const fn opening(&self) -> &ObservationOpening {
        &self.opening
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_u8(2);
        w.write_u64(self.seq);
        w.write_blob(&self.opening.request().to_bytes());
        w.write_blob(&self.opening.result().to_bytes());
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let tag = r.read_u8()?;
        if tag != 2 {
            return Err(ProtocolError::InvalidEnum {
                field: "pending_journal_entry",
                value: tag,
            });
        }
        let seq = r.read_u64()?;
        if seq == 0 {
            return Err(ProtocolError::ZeroId);
        }
        let req_bytes = r.read_blob(131_072, "pending journal request")?;
        let res_bytes = r.read_blob(1024, "pending journal result")?;
        r.finish()?;
        let req = ObservationRequest::decode_exact(req_bytes)?;
        let res = ObservationResult::decode_exact(res_bytes)?;
        Ok(Self {
            seq,
            opening: ObservationOpening::new(req, res),
        })
    }
}

/// Parsed prefix of one pending observation journal file.
#[derive(Debug, Clone)]
pub struct ParsedPendingJournal {
    pub path: PathBuf,
    pub header: PendingJournalHeader,
    pub entries: Vec<PendingJournalEntry>,
    pub dropped_trailing_data: bool,
}

/// Owner-only writer appending hash-chained observation lines to the OS page cache without `fsync`.
pub struct PendingJournalWriter {
    path: PathBuf,
    file: File,
    last_hash: [u8; 64],
    next_seq: u64,
}

impl PendingJournalWriter {
    /// Create a fresh owner-only (`0600`, `O_NOFOLLOW`) pending journal file inside `dir` (`0700`)
    /// and write its anchored header line.
    pub fn create(
        dir: &Path,
        file_name: &str,
        header: &PendingJournalHeader,
    ) -> Result<Self, RuntimeError> {
        ensure_private_journal_dir(dir)?;
        let path = dir.join(file_name);
        let mut file = create_private_journal_file(&path)?;
        let payload = header.to_bytes();
        let hash = header_chain_hash(&payload);
        let line = format!("H {} {}\n", to_hex(&payload), to_hex(&hash));
        file.write_all(line.as_bytes())
            .map_err(|e| RuntimeError::Filesystem(format!("write pending journal header: {e}")))?;
        Ok(Self {
            path,
            file,
            last_hash: hash,
            next_seq: header.first_seq,
        })
    }

    /// Append one hash-chained observation line to the OS before releasing bytes (no `fsync`).
    pub fn append(&mut self, entry: &PendingJournalEntry) -> Result<(), RuntimeError> {
        if entry.seq != self.next_seq {
            return Err(RuntimeError::State(format!(
                "pending journal expected seq {}, got {}",
                self.next_seq, entry.seq
            )));
        }
        let payload = entry.to_bytes();
        let hash = entry_chain_hash(&self.last_hash, &payload);
        let line = format!("E {} {}\n", to_hex(&payload), to_hex(&hash));
        self.file
            .write_all(line.as_bytes())
            .map_err(|e| RuntimeError::Filesystem(format!("append pending journal entry: {e}")))?;
        self.last_hash = hash;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("pending journal seq overflow".into()))?;
        Ok(())
    }

    /// Path of the active journal file on disk.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Delete the journal file after its batch record has been durably saved (`Spec 0038 §3.5`).
    pub fn delete(self) -> Result<(), RuntimeError> {
        let path = self.path;
        drop(self.file);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(RuntimeError::Filesystem(format!(
                "delete pending journal {}: {e}",
                path.display()
            ))),
        }
    }
}

/// List all `*.obs.journal` files in `dir` in deterministic sorted order.
pub fn list_pending_journals(dir: &Path) -> Result<Vec<PathBuf>, RuntimeError> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(RuntimeError::Filesystem(format!(
                "stat pending journal dir {}: {e}",
                dir.display()
            )));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(RuntimeError::Filesystem(format!(
                    "pending journal dir {} is not a real directory",
                    dir.display()
                )));
            }
        }
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)
        .map_err(|e| RuntimeError::Filesystem(format!("read pending journal dir: {e}")))?
    {
        let entry = entry.map_err(|e| RuntimeError::Filesystem(format!("read dir entry: {e}")))?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".obs.journal"))
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Parse the longest unbroken hash-chained prefix of a pending journal file, dropping any torn
/// trailing line (`Spec 0038 §3.5`). Returns `Ok(None)` if line 0 itself is empty or torn.
pub fn parse_pending_journal(path: &Path) -> Result<Option<ParsedPendingJournal>, RuntimeError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        RuntimeError::Filesystem(format!("stat pending journal {}: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RuntimeError::Filesystem(format!(
            "pending journal {} is not a regular file",
            path.display()
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        RuntimeError::Filesystem(format!("read pending journal {}: {e}", path.display()))
    })?;
    Ok(parse_pending_journal_bytes(path.to_path_buf(), &bytes))
}

/// Pure parser over raw journal bytes: returns the longest valid hash-chained prefix.
pub fn parse_pending_journal_bytes(path: PathBuf, bytes: &[u8]) -> Option<ParsedPendingJournal> {
    if bytes.is_empty() {
        return None;
    }
    let has_trailing_nl = bytes.ends_with(b"\n");
    let mut parts: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
    let mut dropped_trailing_data = false;
    if has_trailing_nl {
        parts.pop();
    } else {
        parts.pop();
        dropped_trailing_data = true;
    }
    let first_line = parts.first()?;
    let (header, mut prev_hash) = parse_header_line(first_line)?;
    let mut entries = Vec::new();
    let mut expected_seq = header.first_seq;
    for line in parts.iter().skip(1) {
        match parse_entry_line(line, &prev_hash, expected_seq) {
            Some((entry, next_hash)) => {
                entries.push(entry);
                prev_hash = next_hash;
                expected_seq = match expected_seq.checked_add(1) {
                    Some(s) => s,
                    None => {
                        dropped_trailing_data = true;
                        break;
                    }
                };
            }
            None => {
                dropped_trailing_data = true;
                break;
            }
        }
    }
    Some(ParsedPendingJournal {
        path,
        header,
        entries,
        dropped_trailing_data,
    })
}

fn parse_header_line(line: &[u8]) -> Option<(PendingJournalHeader, [u8; 64])> {
    let text = std::str::from_utf8(line).ok()?;
    let mut fields = text.split(' ');
    if fields.next()? != "H" {
        return None;
    }
    let payload = decode_hex_lower(fields.next()?)?;
    let hash_bytes = decode_hex_lower(fields.next()?)?;
    if fields.next().is_some() || hash_bytes.len() != 64 {
        return None;
    }
    let expected = header_chain_hash(&payload);
    if hash_bytes.as_slice() != expected.as_slice() {
        return None;
    }
    let header = PendingJournalHeader::decode_exact(&payload).ok()?;
    Some((header, expected))
}

fn parse_entry_line(
    line: &[u8],
    prev_hash: &[u8; 64],
    expected_seq: u64,
) -> Option<(PendingJournalEntry, [u8; 64])> {
    let text = std::str::from_utf8(line).ok()?;
    let mut fields = text.split(' ');
    if fields.next()? != "E" {
        return None;
    }
    let payload = decode_hex_lower(fields.next()?)?;
    let hash_bytes = decode_hex_lower(fields.next()?)?;
    if fields.next().is_some() || hash_bytes.len() != 64 {
        return None;
    }
    let expected = entry_chain_hash(prev_hash, &payload);
    if hash_bytes.as_slice() != expected.as_slice() {
        return None;
    }
    let entry = PendingJournalEntry::decode_exact(&payload).ok()?;
    if entry.seq != expected_seq {
        return None;
    }
    Some((entry, expected))
}

fn decode_hex_lower(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[hi_c, lo_c] in b.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_c)?;
        let lo = hex_nibble(lo_c)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn header_chain_hash(payload: &[u8]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(HEADER_HASH_DOMAIN.len() + payload.len());
    buf.extend_from_slice(HEADER_HASH_DOMAIN);
    buf.extend_from_slice(payload);
    raw_sha512(&buf)
}

fn entry_chain_hash(prev_hash: &[u8; 64], payload: &[u8]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(ENTRY_HASH_DOMAIN.len() + 64 + payload.len());
    buf.extend_from_slice(ENTRY_HASH_DOMAIN);
    buf.extend_from_slice(prev_hash);
    buf.extend_from_slice(payload);
    raw_sha512(&buf)
}

fn ensure_private_journal_dir(dir: &Path) -> Result<(), RuntimeError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(RuntimeError::Filesystem(format!(
                    "pending journal path {} is not a real directory",
                    dir.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(RuntimeError::Filesystem(format!(
                        "pending journal dir {} must be owner-only (0700), found {mode:04o}",
                        dir.display()
                    )));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|e| {
                RuntimeError::Filesystem(format!(
                    "create pending journal dir {}: {e}",
                    dir.display()
                ))
            })
        }
        Err(e) => Err(RuntimeError::Filesystem(format!(
            "stat pending journal dir {}: {e}",
            dir.display()
        ))),
    }
}

fn create_private_journal_file(path: &Path) -> Result<File, RuntimeError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|e| {
        RuntimeError::Filesystem(format!("create pending journal {}: {e}", path.display()))
    })
}
