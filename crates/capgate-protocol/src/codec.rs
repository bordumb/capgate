//! Strict packed little-endian codecs and validated types for Spec 0001 §4.A and §4.D.3.

use crate::{
    ADAPTER_CALL_V2_TAG, BackendId, CallOperation, CanonicalDigest64, EnforcementMode, ExecOutcome,
    FILESYSTEM_OBSERVABLE_MASK, HOP_VERSION_V2, HOP_VERSION_V3, HashAlgId, KNOWN_CAPS_MASK,
    MAX_CALL_BYTES, MAX_CHAIN_BYTES, MAX_HOP_DEPENDENCIES, MAX_HOP_EXCLUDES, MAX_HOPS,
    MAX_NAME_BYTES, MAX_OBSERVABLE_ENTRIES, MAX_QUOTA_SLOTS, MAX_READ_SLICE_BYTES,
    MAX_RECORD_BYTES, MAX_SCOPE_LEN, MAX_SKEW_S, MAX_THRESHOLD_MEMBERS, MAX_TRUST_ENTRIES,
    MAX_TTL_LIMIT_S, MIN_TTL_LIMIT_S, NAMESPACE_FILESYSTEM, PROTOCOL_VERSION, ProfileId,
    ProtocolError, RecordDomain, RequestKind, SCHEMA_VERSION, SCHEMA_VERSION_V2, SCHEMA_VERSION_V3,
    SCOPE_BYTES, SuiteId, TOMBSTONE_DEPENDENCY_BYTES, TrustRole,
};

/// Checked little-endian byte reader that enforces exact lengths without overflow or panic.
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub const fn position(&self) -> usize {
        self.pos
    }

    pub const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub fn finish(self) -> Result<(), ProtocolError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(ProtocolError::TrailingBytes)
        }
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtocolError::LengthOverflow)?;
        if end > self.bytes.len() {
            return Err(ProtocolError::Truncated);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let slice = self.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.read_exact(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, ProtocolError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(ProtocolError::InvalidBool(b)),
        }
    }

    pub fn read_u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    pub fn read_u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    pub fn read_u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    pub fn read_blob(
        &mut self,
        max_len: usize,
        field: &'static str,
    ) -> Result<&'a [u8], ProtocolError> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(ProtocolError::LengthOutOfBounds { field, len });
        }
        self.read_exact(len)
    }

    pub fn read_zeros(&mut self, len: usize) -> Result<(), ProtocolError> {
        if self.read_exact(len)?.iter().any(|&b| b != 0) {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(())
    }

    pub fn read_version(&mut self) -> Result<u16, ProtocolError> {
        let v = self.read_u16()?;
        if v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(v));
        }
        Ok(v)
    }

    pub fn read_schema(&mut self) -> Result<u16, ProtocolError> {
        let s = self.read_u16()?;
        if s != SCHEMA_VERSION && s != SCHEMA_VERSION_V2 {
            return Err(ProtocolError::UnsupportedSchema(s));
        }
        Ok(s)
    }

    pub fn read_policy_schema(&mut self) -> Result<u16, ProtocolError> {
        let s = self.read_u16()?;
        if s != SCHEMA_VERSION && s != SCHEMA_VERSION_V2 && s != SCHEMA_VERSION_V3 {
            return Err(ProtocolError::UnsupportedSchema(s));
        }
        Ok(s)
    }

    /// Read canonical signature bytes for `suite` (fixed-length for base suites `1..=4`,
    /// self-delimiting `bitmap:u8 | member_sig[popcount(bitmap)]` for `ThresholdV1`).
    pub fn read_signature_for_suite(&mut self, suite: SuiteId) -> Result<Vec<u8>, ProtocolError> {
        if let Some(fixed_len) = suite.fixed_signature_len() {
            return Ok(self.read_exact(fixed_len)?.to_vec());
        }
        let start = self.pos;
        let bitmap = self.read_u8()?;
        if bitmap == 0 || (bitmap >> MAX_THRESHOLD_MEMBERS) != 0 {
            return Err(ProtocolError::InvalidPolicy(
                "threshold signature bitmap must select 1..=4 member slots",
            ));
        }
        let count = bitmap.count_ones() as usize;
        for _ in 0..count {
            let msuite_raw = self.read_u8()?;
            let msuite = SuiteId::from_u8(msuite_raw).ok_or(ProtocolError::InvalidEnum {
                field: "threshold.member_suite",
                value: msuite_raw,
            })?;
            if !msuite.is_threshold_member_suite() {
                return Err(ProtocolError::InvalidPolicy(
                    "threshold signature shares require member suites 1..=3",
                ));
            }
            let Some(msig_len) = msuite.fixed_signature_len() else {
                return Err(ProtocolError::InvalidPolicy(
                    "nested threshold signature suites are forbidden",
                ));
            };
            let _ = self.read_exact(msig_len)?;
        }
        Ok(self.bytes[start..self.pos].to_vec())
    }
}

/// Checked little-endian byte writer.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_zeros(&mut self, count: usize) {
        self.buf.resize(self.buf.len() + count, 0);
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_blob(&mut self, bytes: &[u8]) {
        let len: u32 = bytes.len().try_into().expect("blob exceeds u32::MAX");
        self.write_u32(len);
        self.write_bytes(bytes);
    }
}

/// Nonzero 16-byte opaque identifier (`id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId([u8; 16]);

impl ObjectId {
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, ProtocolError> {
        if bytes == [0u8; 16] {
            return Err(ProtocolError::ZeroId);
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        Self::from_bytes(r.read_array::<16>()?)
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_bytes(&self.0);
    }
}

/// Canonical ASCII name: 1–128 bytes matching `[a-z0-9][a-z0-9._-]*`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalName(String);

impl CanonicalName {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        Self::from_bytes(raw.as_bytes())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
            return Err(ProtocolError::InvalidName);
        }
        let first = bytes[0];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(ProtocolError::InvalidName);
        }
        if !bytes[1..].iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(ProtocolError::InvalidName);
        }
        Ok(Self(
            String::from_utf8(bytes.to_vec()).map_err(|_| ProtocolError::InvalidName)?,
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let bytes = r.read_blob(MAX_NAME_BYTES, "name")?;
        Self::from_bytes(bytes)
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_blob(self.0.as_bytes());
    }
}

/// Scope resource kind (`FsPath = 1` for workspace paths, `ResourcePath = 2` for non-filesystem adapters).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScopeKind {
    FsPath = 1,
    ResourcePath = 2,
}

impl ScopeKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FsPath),
            2 => Some(Self::ResourcePath),
            _ => None,
        }
    }
}

/// Scope match mode (`Spec 0001 §4.B.2`, `Spec 0037 §3.1`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchMode {
    Exact = 1,
    PrefixSubtree = 2,
    SegmentName = 3,
    SegmentPrefix = 4,
    WholeTree = 5,
}

impl MatchMode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Exact),
            2 => Some(Self::PrefixSubtree),
            3 => Some(Self::SegmentName),
            4 => Some(Self::SegmentPrefix),
            5 => Some(Self::WholeTree),
            _ => None,
        }
    }

    pub const fn is_v1_mode(self) -> bool {
        matches!(self, Self::Exact | Self::PrefixSubtree)
    }

    pub const fn is_valid_include(self) -> bool {
        matches!(self, Self::Exact | Self::PrefixSubtree | Self::WholeTree)
    }

    pub const fn is_valid_exclude(self) -> bool {
        matches!(
            self,
            Self::Exact | Self::PrefixSubtree | Self::SegmentName | Self::SegmentPrefix
        )
    }
}

/// Bounded 132-byte canonical filesystem scope (`Spec 0001 §4.B.2`, `Spec 0037 §3.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResourceScope {
    kind: ScopeKind,
    match_mode: MatchMode,
    len: u16,
    pattern: [u8; MAX_SCOPE_LEN],
}

impl ResourceScope {
    /// Parse a canonical slash-separated segment scope under an explicit [`ScopeKind`].
    pub fn parse_with_kind(
        kind: ScopeKind,
        match_mode: MatchMode,
        path: &str,
    ) -> Result<Self, ProtocolError> {
        let bytes = path.as_bytes();
        validate_scope_pattern(match_mode, bytes)?;
        let mut pattern = [0u8; MAX_SCOPE_LEN];
        pattern[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            kind,
            match_mode,
            len: bytes.len() as u16,
            pattern,
        })
    }

    /// Construct a `WholeTree` scope (`MatchMode::WholeTree = 5`, `len = 0`, all zero pattern).
    pub const fn whole_tree(kind: ScopeKind) -> Self {
        Self {
            kind,
            match_mode: MatchMode::WholeTree,
            len: 0,
            pattern: [0u8; MAX_SCOPE_LEN],
        }
    }

    /// Parse a canonical filesystem path string (no implicit normalization; rejects `./`, `/`, `..`, etc.).
    pub fn parse_fs(match_mode: MatchMode, path: &str) -> Result<Self, ProtocolError> {
        Self::parse_with_kind(ScopeKind::FsPath, match_mode, path)
    }

    /// Parse a canonical non-filesystem resource path string (`ScopeKind::ResourcePath = 2`).
    pub fn parse_resource(match_mode: MatchMode, path: &str) -> Result<Self, ProtocolError> {
        Self::parse_with_kind(ScopeKind::ResourcePath, match_mode, path)
    }

    /// CLI convenience: strip at most one leading `./` before parsing as canonical `FsPath`.
    pub fn parse_fs_cli(match_mode: MatchMode, path: &str) -> Result<Self, ProtocolError> {
        if match_mode == MatchMode::WholeTree {
            return Self::parse_fs(match_mode, path);
        }
        let stripped = path.strip_prefix("./").unwrap_or(path);
        Self::parse_fs(match_mode, stripped)
    }

    pub const fn kind(&self) -> ScopeKind {
        self.kind
    }

    pub const fn match_mode(&self) -> MatchMode {
        self.match_mode
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.pattern[..self.len as usize]
    }

    pub fn path_str(&self) -> &str {
        core::str::from_utf8(self.path_bytes()).expect("ResourceScope validates UTF-8")
    }

    /// Check whether `self` covers `child` per Spec 0001 §4.B.2 and Spec 0037 §3.1.
    pub fn contains(&self, child: &Self) -> bool {
        if self.kind != child.kind {
            return false;
        }
        let parent = self.path_bytes();
        let target = child.path_bytes();
        match self.match_mode {
            MatchMode::WholeTree => true,
            MatchMode::Exact => child.match_mode == MatchMode::Exact && parent == target,
            MatchMode::PrefixSubtree => {
                matches!(
                    child.match_mode,
                    MatchMode::Exact | MatchMode::PrefixSubtree
                ) && path_prefix_contains(parent, target)
            }
            MatchMode::SegmentName => match child.match_mode {
                MatchMode::SegmentName => parent == target,
                MatchMode::Exact | MatchMode::PrefixSubtree => {
                    path_has_segment(target, parent, false)
                }
                MatchMode::SegmentPrefix | MatchMode::WholeTree => false,
            },
            MatchMode::SegmentPrefix => match child.match_mode {
                MatchMode::SegmentName | MatchMode::SegmentPrefix => target.starts_with(parent),
                MatchMode::Exact | MatchMode::PrefixSubtree => {
                    path_has_segment(target, parent, true)
                }
                MatchMode::WholeTree => false,
            },
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let kind_raw = r.read_u8()?;
        let kind = ScopeKind::from_u8(kind_raw).ok_or(ProtocolError::InvalidEnum {
            field: "scope.kind",
            value: kind_raw,
        })?;
        let mode_raw = r.read_u8()?;
        let match_mode = MatchMode::from_u8(mode_raw).ok_or(ProtocolError::InvalidEnum {
            field: "scope.match_mode",
            value: mode_raw,
        })?;
        let len = r.read_u16()?;
        let pattern = r.read_array::<MAX_SCOPE_LEN>()?;
        if (len as usize) > MAX_SCOPE_LEN {
            return Err(ProtocolError::InvalidScope("length exceeds 128"));
        }
        let len_usize = len as usize;
        if pattern[len_usize..].iter().any(|&b| b != 0) {
            return Err(ProtocolError::NonZeroReserved);
        }
        validate_scope_pattern(match_mode, &pattern[..len_usize])?;
        Ok(Self {
            kind,
            match_mode,
            len,
            pattern,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(self.kind as u8);
        w.write_u8(self.match_mode as u8);
        w.write_u16(self.len);
        w.write_bytes(&self.pattern);
    }

    pub fn to_fixed_bytes(&self) -> [u8; SCOPE_BYTES] {
        let mut out = [0u8; SCOPE_BYTES];
        out[0] = self.kind as u8;
        out[1] = self.match_mode as u8;
        out[2..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..].copy_from_slice(&self.pattern);
        out
    }
}

fn path_prefix_contains(parent: &[u8], target: &[u8]) -> bool {
    parent == target
        || (target.len() > parent.len()
            && target.starts_with(parent)
            && target[parent.len()] == b'/')
}

fn path_has_segment(path: &[u8], needle: &[u8], prefix_only: bool) -> bool {
    path.split(|&b| b == b'/').any(|seg| {
        if prefix_only {
            seg.starts_with(needle)
        } else {
            seg == needle
        }
    })
}

fn validate_scope_pattern(match_mode: MatchMode, bytes: &[u8]) -> Result<(), ProtocolError> {
    match match_mode {
        MatchMode::WholeTree => {
            if !bytes.is_empty() {
                return Err(ProtocolError::InvalidScope(
                    "WholeTree scope must have empty pattern",
                ));
            }
            Ok(())
        }
        MatchMode::SegmentName | MatchMode::SegmentPrefix => {
            validate_fs_path(bytes)?;
            if bytes.contains(&b'/') {
                return Err(ProtocolError::InvalidScope(
                    "segment match mode must be a single segment without '/'",
                ));
            }
            Ok(())
        }
        MatchMode::Exact | MatchMode::PrefixSubtree => validate_fs_path(bytes),
    }
}

/// Validate root-relative slash-separated canonical UTF-8 paths (`Spec 0036 §3.1`):
/// allows printable ASCII `0x20..=0x7E` (excluding `/` and `\`) and strictly well-formed
/// RFC 3629 UTF-8 multi-byte sequences; rejects empty paths, `> 128` UTF-8 bytes, empty
/// components, `.`, `..`, leading/trailing slashes, backslashes, NUL/control bytes, and
/// ill-formed UTF-8.
pub fn validate_fs_path(bytes: &[u8]) -> Result<(), ProtocolError> {
    if bytes.is_empty() || bytes.len() > MAX_SCOPE_LEN {
        return Err(ProtocolError::InvalidScope("path length must be 1..=128"));
    }
    if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return Err(ProtocolError::InvalidScope(
            "leading or trailing slash forbidden",
        ));
    }
    let path = core::str::from_utf8(bytes)
        .map_err(|_| ProtocolError::InvalidScope("invalid UTF-8 in path"))?;
    for comp in path.split('/') {
        if comp.is_empty() {
            return Err(ProtocolError::InvalidScope(
                "empty path component forbidden",
            ));
        }
        if comp == "." || comp == ".." {
            return Err(ProtocolError::InvalidScope("dot segments forbidden"));
        }
        if !comp.chars().all(|ch| {
            if ch.is_ascii() {
                let b = ch as u8;
                (0x20..=0x7E).contains(&b) && b != b'/' && b != b'\\'
            } else {
                true
            }
        }) {
            return Err(ProtocolError::InvalidScope("disallowed character in path"));
        }
    }
    Ok(())
}

/// `Deployment = audience:name | workspace:id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Deployment {
    pub audience: CanonicalName,
    pub workspace: ObjectId,
}

impl Deployment {
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        Ok(Self {
            audience: CanonicalName::decode(r)?,
            workspace: ObjectId::decode(r)?,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        self.audience.encode(w);
        self.workspace.encode(w);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(self.audience.as_str().len() + 20);
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// Decoded `ThresholdV1` public key payload (`k:u8 | n:u8 | member_key[n]`, Spec 0018).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdPublicKeyPayload {
    threshold: u8,
    members: Vec<EncodedKey>,
}

impl ThresholdPublicKeyPayload {
    pub fn new(threshold: u8, members: Vec<EncodedKey>) -> Result<Self, ProtocolError> {
        let n = members.len();
        if threshold == 0
            || (threshold as usize) > n
            || n > MAX_THRESHOLD_MEMBERS
            || members.iter().any(|m| !m.suite.is_threshold_member_suite())
        {
            return Err(ProtocolError::InvalidPolicy(
                "threshold public key requires 1 <= k <= n <= 4 member keys from suites 1..=3",
            ));
        }
        Ok(Self { threshold, members })
    }

    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    pub fn members(&self) -> &[EncodedKey] {
        &self.members
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        let payload = Self::decode(&mut r)?;
        r.finish()?;
        Ok(payload)
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let k = r.read_u8()?;
        let n = r.read_u8()?;
        if k == 0 || k > n || (n as usize) > MAX_THRESHOLD_MEMBERS {
            return Err(ProtocolError::InvalidPolicy(
                "threshold public key requires 1 <= k <= n <= 4",
            ));
        }
        let mut members = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let msuite_raw = r.read_u8()?;
            let msuite = SuiteId::from_u8(msuite_raw).ok_or(ProtocolError::InvalidEnum {
                field: "threshold.member_suite",
                value: msuite_raw,
            })?;
            let Some(mpk_len) = msuite.fixed_public_key_len() else {
                return Err(ProtocolError::InvalidPolicy(
                    "nested threshold public keys are forbidden",
                ));
            };
            let mraw = r.read_exact(mpk_len)?.to_vec();
            members.push(EncodedKey {
                suite: msuite,
                raw: mraw,
            });
        }
        Self::new(k, members)
    }

    pub fn to_raw_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut w = Writer::new();
        w.write_u8(self.threshold);
        w.write_u8(self.members.len() as u8);
        for m in &self.members {
            m.encode(&mut w);
        }
        Ok(w.into_bytes())
    }
}

/// Decoded `ThresholdV1` signature payload (`bitmap:u8 | (member_suite:u8 | sig)[popcount]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdSignaturePayload {
    bitmap: u8,
    shares: Vec<(SuiteId, Vec<u8>)>,
}

impl ThresholdSignaturePayload {
    pub fn new(bitmap: u8, shares: Vec<(SuiteId, Vec<u8>)>) -> Result<Self, ProtocolError> {
        if bitmap == 0
            || (bitmap >> MAX_THRESHOLD_MEMBERS) != 0
            || bitmap.count_ones() as usize != shares.len()
        {
            return Err(ProtocolError::InvalidPolicy(
                "threshold signature bitmap disagrees with share count",
            ));
        }
        for (suite, sig) in &shares {
            if !suite.is_threshold_member_suite() {
                return Err(ProtocolError::InvalidPolicy(
                    "threshold signature shares require member suites 1..=3",
                ));
            }
            if suite.fixed_signature_len() != Some(sig.len()) {
                return Err(ProtocolError::LengthOutOfBounds {
                    field: "threshold.member_signature",
                    len: sig.len(),
                });
            }
        }
        Ok(Self { bitmap, shares })
    }

    pub const fn bitmap(&self) -> u8 {
        self.bitmap
    }

    pub fn shares(&self) -> &[(SuiteId, Vec<u8>)] {
        &self.shares
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        let bitmap = r.read_u8()?;
        if bitmap == 0 || (bitmap >> MAX_THRESHOLD_MEMBERS) != 0 {
            return Err(ProtocolError::InvalidPolicy(
                "threshold signature bitmap must select 1..=4 member slots",
            ));
        }
        let count = bitmap.count_ones() as usize;
        let mut shares = Vec::with_capacity(count);
        for _ in 0..count {
            let msuite_raw = r.read_u8()?;
            let msuite = SuiteId::from_u8(msuite_raw).ok_or(ProtocolError::InvalidEnum {
                field: "threshold.member_suite",
                value: msuite_raw,
            })?;
            let Some(msig_len) = msuite.fixed_signature_len() else {
                return Err(ProtocolError::InvalidPolicy(
                    "nested threshold signature suites are forbidden",
                ));
            };
            let sig = r.read_exact(msig_len)?.to_vec();
            shares.push((msuite, sig));
        }
        r.finish()?;
        Self::new(bitmap, shares)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut w = Writer::new();
        w.write_u8(self.bitmap);
        for (suite, sig) in &self.shares {
            w.write_u8(suite.as_u8());
            w.write_bytes(sig);
        }
        Ok(w.into_bytes())
    }
}

/// `Key = suite:u8 | raw_public_key`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EncodedKey {
    pub suite: SuiteId,
    pub raw: Vec<u8>,
}

impl EncodedKey {
    pub fn new(suite: SuiteId, raw: Vec<u8>) -> Result<Self, ProtocolError> {
        if let Some(fixed_len) = suite.fixed_public_key_len() {
            if raw.len() != fixed_len {
                return Err(ProtocolError::LengthOutOfBounds {
                    field: "public_key",
                    len: raw.len(),
                });
            }
        } else {
            let _ = ThresholdPublicKeyPayload::decode_exact(&raw)?;
        }
        Ok(Self { suite, raw })
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let suite_raw = r.read_u8()?;
        let suite = SuiteId::from_u8(suite_raw).ok_or(ProtocolError::InvalidEnum {
            field: "suite",
            value: suite_raw,
        })?;
        let raw = if let Some(fixed_len) = suite.fixed_public_key_len() {
            r.read_exact(fixed_len)?.to_vec()
        } else {
            let start = r.position();
            let _ = ThresholdPublicKeyPayload::decode(r)?;
            r.bytes[start..r.position()].to_vec()
        };
        Ok(Self { suite, raw })
    }

    /// Return the effective base suites (`1..=3`) represented by this key (1 for base suites,
    /// `n` member suites for `ThresholdV1`).
    pub fn effective_base_suites(&self) -> Result<Vec<SuiteId>, ProtocolError> {
        if self.suite.is_base_suite() {
            Ok(vec![self.suite])
        } else {
            let tp = ThresholdPublicKeyPayload::decode_exact(&self.raw)?;
            Ok(tp.members.into_iter().map(|m| m.suite).collect())
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(self.suite.as_u8());
        w.write_bytes(&self.raw);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(1 + self.raw.len());
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// `Signed(s, d, P) = blob(P) | signature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedObject {
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedObject {
    pub fn decode_with_suite(
        r: &mut Reader<'_>,
        suite: SuiteId,
        max_body: usize,
        field: &'static str,
    ) -> Result<Self, ProtocolError> {
        let body = r.read_blob(max_body, field)?.to_vec();
        let signature = r.read_signature_for_suite(suite)?;
        Ok(Self { body, signature })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_blob(&self.body);
        w.write_bytes(&self.signature);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4 + self.body.len() + self.signature.len());
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// `TrustEntry = role:u8 | key:Key | valid_from:time | valid_until:time | revoked_at:time`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEntry {
    pub role: TrustRole,
    pub key: EncodedKey,
    pub valid_from: u64,
    pub valid_until: u64,
    pub revoked_at: u64,
}

impl TrustEntry {
    pub fn is_valid_at(&self, at: u64) -> bool {
        at >= self.valid_from
            && at < self.valid_until
            && (self.revoked_at == 0 || at < self.revoked_at)
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let role_raw = r.read_u8()?;
        let role = TrustRole::from_u8(role_raw).ok_or(ProtocolError::InvalidEnum {
            field: "trust.role",
            value: role_raw,
        })?;
        let key = EncodedKey::decode(r)?;
        let valid_from = r.read_u64()?;
        let valid_until = r.read_u64()?;
        let revoked_at = r.read_u64()?;
        if valid_until <= valid_from {
            return Err(ProtocolError::InvalidWindow);
        }
        Ok(Self {
            role,
            key,
            valid_from,
            valid_until,
            revoked_at,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(self.role as u8);
        self.key.encode(w);
        w.write_u64(self.valid_from);
        w.write_u64(self.valid_until);
        w.write_u64(self.revoked_at);
    }
}

/// `Trust = version:u16 | epoch:u64 | count:u16 | entry[count]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustBundle {
    pub epoch: u64,
    pub entries: Vec<TrustEntry>,
}

impl TrustBundle {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let bundle = Self::decode(&mut r)?;
        r.finish()?;
        Ok(bundle)
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        r.read_version()?;
        let epoch = r.read_u64()?;
        let count = r.read_u16()? as usize;
        if count == 0 || count > MAX_TRUST_ENTRIES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "trust.count",
                len: count,
            });
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(TrustEntry::decode(r)?);
        }
        Ok(Self { epoch, entries })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(PROTOCOL_VERSION);
        w.write_u64(self.epoch);
        w.write_u16(self.entries.len() as u16);
        for entry in &self.entries {
            entry.encode(w);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// Policy-pinned release rule governing whether observation bytes wait for durable batch save
/// (`Spec 0038 §3.2, §3.4`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservationRelease {
    /// Save the signed single-entry observation record before releasing any bytes (`1`).
    Strict = 1,
    /// Append to the pending journal before releasing bytes and sign/save in batches (`2`).
    Fast = 2,
}

impl ObservationRelease {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Strict),
            2 => Some(Self::Fast),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Fast => "fast",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "fast" => Some(Self::Fast),
            _ => None,
        }
    }
}

/// Validated `(namespace_id, op_mask)` entry permitted to use observation records (`Spec 0038 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservableEntry {
    namespace_id: u16,
    op_mask: u64,
}

impl ObservableEntry {
    /// Construct a validated observable namespace/operation mask entry.
    pub fn new(namespace_id: u16, op_mask: u64) -> Result<Self, ProtocolError> {
        if namespace_id == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "observable namespace_id must be non-zero",
            ));
        }
        if op_mask == 0 {
            return Err(ProtocolError::InvalidMask);
        }
        if namespace_id == NAMESPACE_FILESYSTEM && (op_mask & !FILESYSTEM_OBSERVABLE_MASK) != 0 {
            return Err(ProtocolError::InvalidPolicy(
                "filesystem observable mask permits only read_file and list_directory",
            ));
        }
        Ok(Self {
            namespace_id,
            op_mask,
        })
    }

    pub const fn namespace_id(self) -> u16 {
        self.namespace_id
    }

    pub const fn op_mask(self) -> u64 {
        self.op_mask
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let namespace_id = r.read_u16()?;
        let op_mask = r.read_u64()?;
        Self::new(namespace_id, op_mask)
    }

    pub fn encode(self, w: &mut Writer) {
        w.write_u16(self.namespace_id);
        w.write_u64(self.op_mask);
    }
}

/// Policy schema 3 observation configuration (`observation_release` + sorted unique `observable` table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationPolicy {
    release: ObservationRelease,
    observable: Vec<ObservableEntry>,
}

impl ObservationPolicy {
    pub fn new(
        release: ObservationRelease,
        observable: Vec<ObservableEntry>,
    ) -> Result<Self, ProtocolError> {
        if observable.len() > MAX_OBSERVABLE_ENTRIES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "policy.observable",
                len: observable.len(),
            });
        }
        let mut prev_ns: Option<u16> = None;
        for entry in &observable {
            if let Some(prev) = prev_ns
                && entry.namespace_id <= prev
            {
                return Err(ProtocolError::InvalidPolicy(
                    "observable entries must be sorted and unique by namespace_id",
                ));
            }
            prev_ns = Some(entry.namespace_id);
        }
        Ok(Self {
            release,
            observable,
        })
    }

    /// Standard filesystem observation policy permitting `ReadFile | ListDirectory`.
    pub fn default_filesystem(release: ObservationRelease) -> Self {
        Self {
            release,
            observable: vec![ObservableEntry {
                namespace_id: NAMESPACE_FILESYSTEM,
                op_mask: FILESYSTEM_OBSERVABLE_MASK,
            }],
        }
    }

    pub const fn release(&self) -> ObservationRelease {
        self.release
    }

    pub fn observable(&self) -> &[ObservableEntry] {
        &self.observable
    }

    /// Returns `true` iff `(namespace_id, requested_caps)` is nonzero and fully covered by `observable`.
    pub fn covers(&self, namespace_id: u16, requested_caps: u64) -> bool {
        if requested_caps == 0 {
            return false;
        }
        self.observable
            .iter()
            .find(|e| e.namespace_id == namespace_id)
            .is_some_and(|e| (requested_caps & !e.op_mask) == 0)
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let rel_raw = r.read_u8()?;
        let release = ObservationRelease::from_u8(rel_raw).ok_or(ProtocolError::InvalidEnum {
            field: "policy.observation_release",
            value: rel_raw,
        })?;
        let count = r.read_u8()? as usize;
        if count > MAX_OBSERVABLE_ENTRIES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "policy.observable",
                len: count,
            });
        }
        let mut observable = Vec::with_capacity(count);
        for _ in 0..count {
            observable.push(ObservableEntry::decode(r)?);
        }
        Self::new(release, observable)
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(self.release as u8);
        w.write_u8(self.observable.len() as u8);
        for entry in &self.observable {
            entry.encode(w);
        }
    }
}

/// `Policy = version:u16 | deployment | profile:u8 | mode:u8 | epoch:u64 | ttl_limit:u64 | skew:u64 | schema:u16 | trust_digest:b64 [| observation_release:u8 | observable]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRecord {
    pub deployment: Deployment,
    pub profile: ProfileId,
    pub mode: EnforcementMode,
    pub epoch: u64,
    pub ttl_limit: u64,
    pub skew: u64,
    pub schema: u16,
    pub trust_digest: CanonicalDigest64,
    pub observation: Option<ObservationPolicy>,
}

impl PolicyRecord {
    /// Canonical `Call.schema` value bound to this policy (`1` for schema 1; `2` for schemas 2+).
    pub const fn call_schema(&self) -> u16 {
        if self.schema == SCHEMA_VERSION {
            SCHEMA_VERSION
        } else {
            SCHEMA_VERSION_V2
        }
    }

    /// Returns `true` iff this policy permits observation logging for `(namespace_id, requested_caps)`.
    pub fn is_observable(&self, namespace_id: u16, requested_caps: u64) -> bool {
        self.schema >= SCHEMA_VERSION_V3
            && self
                .observation
                .as_ref()
                .is_some_and(|obs| obs.covers(namespace_id, requested_caps))
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let p = Self::decode(&mut r)?;
        r.finish()?;
        Ok(p)
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        r.read_version()?;
        let deployment = Deployment::decode(r)?;
        let profile_raw = r.read_u8()?;
        let profile = ProfileId::from_u8(profile_raw).ok_or(ProtocolError::InvalidEnum {
            field: "policy.profile",
            value: profile_raw,
        })?;
        let mode_raw = r.read_u8()?;
        let mode = EnforcementMode::from_u8(mode_raw).ok_or(ProtocolError::InvalidEnum {
            field: "policy.mode",
            value: mode_raw,
        })?;
        let epoch = r.read_u64()?;
        let ttl_limit = r.read_u64()?;
        if !(MIN_TTL_LIMIT_S..=MAX_TTL_LIMIT_S).contains(&ttl_limit) {
            return Err(ProtocolError::InvalidPolicy("ttl_limit must be 1..=86400"));
        }
        let skew = r.read_u64()?;
        if skew > MAX_SKEW_S {
            return Err(ProtocolError::InvalidPolicy("skew must be 0..=30"));
        }
        let schema = r.read_policy_schema()?;
        let alg = profile.commitment_suite().hash_alg();
        let trust_raw = r.read_array::<64>()?;
        let trust_digest =
            CanonicalDigest64::from_slot(alg, trust_raw).ok_or(ProtocolError::InvalidPadding)?;
        let observation = if schema >= SCHEMA_VERSION_V3 {
            Some(ObservationPolicy::decode(r)?)
        } else {
            None
        };
        Ok(Self {
            deployment,
            profile,
            mode,
            epoch,
            ttl_limit,
            skew,
            schema,
            trust_digest,
            observation,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(PROTOCOL_VERSION);
        self.deployment.encode(w);
        w.write_u8(self.profile as u8);
        w.write_u8(self.mode as u8);
        w.write_u64(self.epoch);
        w.write_u64(self.ttl_limit);
        w.write_u64(self.skew);
        w.write_u16(self.schema);
        w.write_bytes(self.trust_digest.as_bytes());
        if self.schema >= SCHEMA_VERSION_V3
            && let Some(obs) = &self.observation
        {
            obs.encode(w);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(140);
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// Validated quantitative quota bound `(slot_id in 0..=1, 0 < max_per_call <= max_total)` on a v2 hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimit {
    slot_id: u8,
    max_per_call: u64,
    max_total: u64,
}

impl QuotaLimit {
    pub fn new(slot_id: u8, max_per_call: u64, max_total: u64) -> Result<Self, ProtocolError> {
        if (slot_id as usize) >= MAX_QUOTA_SLOTS {
            return Err(ProtocolError::InvalidEnum {
                field: "quota.slot_id",
                value: slot_id,
            });
        }
        if max_per_call == 0 || max_per_call > max_total {
            return Err(ProtocolError::InvalidPolicy(
                "quota requires 0 < max_per_call <= max_total",
            ));
        }
        Ok(Self {
            slot_id,
            max_per_call,
            max_total,
        })
    }

    pub const fn slot_id(self) -> u8 {
        self.slot_id
    }

    pub const fn max_per_call(self) -> u64 {
        self.max_per_call
    }

    pub const fn max_total(self) -> u64 {
        self.max_total
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let slot_id = r.read_u8()?;
        let max_per_call = r.read_u64()?;
        let max_total = r.read_u64()?;
        Self::new(slot_id, max_per_call, max_total)
    }

    pub fn encode(self, w: &mut Writer) {
        w.write_u8(self.slot_id);
        w.write_u64(self.max_per_call);
        w.write_u64(self.max_total);
    }
}

/// Check whether `target` (`MatchMode::Exact`) is matched by `include \ excludes` (Spec 0019 §2.B).
pub fn carve_out_rule_matches(
    include: &ResourceScope,
    excludes: &[ResourceScope],
    target: &ResourceScope,
) -> bool {
    include.contains(target) && !excludes.iter().any(|ex| ex.contains(target))
}

/// Exact set-theoretic containment `(child_inc \ child_ex) ⊆ (parent_inc \ parent_ex)` on segment
/// trees and bounded segment carve-outs (`Spec 0019 §2.B`, `Spec 0037 §3.1`). Rejects
/// self-contradictory empty child rules (`child_inc ⊆ c_ex`) and any child rule that drops or
/// weakens an overlapping parent exclusion.
pub fn carve_out_rule_contains(
    parent_inc: &ResourceScope,
    parent_ex: &[ResourceScope],
    child_inc: &ResourceScope,
    child_ex: &[ResourceScope],
) -> bool {
    if !parent_inc.contains(child_inc) {
        return false;
    }
    if child_ex.iter().any(|c_ex| c_ex.contains(child_inc)) {
        return false;
    }
    for p_ex in parent_ex {
        if p_ex.contains(child_inc) {
            return false;
        }
        let overlaps = match p_ex.match_mode() {
            MatchMode::Exact | MatchMode::PrefixSubtree => child_inc.contains(p_ex),
            MatchMode::SegmentName | MatchMode::SegmentPrefix => {
                child_inc.match_mode() != MatchMode::Exact
            }
            MatchMode::WholeTree => true,
        };
        if overlaps && !child_ex.iter().any(|c_ex| c_ex.contains(p_ex)) {
            return false;
        }
    }
    true
}

/// Validate canonical carve-out exclusions against `include_scope` (valid include/exclude modes,
/// non-wiping, sorted by `(match_mode, path_bytes)`, and pairwise non-redundant; `Spec 0037 §3.1`).
pub fn validate_canonical_excludes(
    include_scope: &ResourceScope,
    excludes: &[ResourceScope],
) -> Result<(), ProtocolError> {
    if !include_scope.match_mode().is_valid_include() {
        return Err(ProtocolError::InvalidScope(
            "hop include scope must be Exact, PrefixSubtree, or WholeTree",
        ));
    }
    if excludes.len() > MAX_HOP_EXCLUDES {
        return Err(ProtocolError::LengthOutOfBounds {
            field: "hop.excludes",
            len: excludes.len(),
        });
    }
    if include_scope.match_mode() == MatchMode::Exact && !excludes.is_empty() {
        return Err(ProtocolError::InvalidScope(
            "Exact include scope cannot carry excludes",
        ));
    }
    let mut prev_sort: Option<(u8, &[u8])> = None;
    for (idx, ex) in excludes.iter().enumerate() {
        validate_single_exclude(include_scope, ex)?;
        let sort_key = (ex.match_mode() as u8, ex.path_bytes());
        if let Some(prev) = prev_sort
            && sort_key <= prev
        {
            return Err(ProtocolError::InvalidScope(
                "hop excludes must be strictly sorted by (match_mode, pattern)",
            ));
        }
        prev_sort = Some(sort_key);
        if excludes
            .iter()
            .enumerate()
            .any(|(other_idx, other)| idx != other_idx && ex.contains(other))
        {
            return Err(ProtocolError::InvalidScope(
                "redundant nested exclude scopes are forbidden",
            ));
        }
    }
    Ok(())
}

fn validate_single_exclude(
    include_scope: &ResourceScope,
    ex: &ResourceScope,
) -> Result<(), ProtocolError> {
    if ex.kind() != include_scope.kind() {
        return Err(ProtocolError::InvalidScope(
            "exclude scope kind must match hop include scope kind",
        ));
    }
    if !ex.match_mode().is_valid_exclude() {
        return Err(ProtocolError::InvalidScope(
            "exclude scope must use Exact, PrefixSubtree, SegmentName, or SegmentPrefix",
        ));
    }
    if ex.contains(include_scope) {
        return Err(ProtocolError::InvalidScope(
            "exclude scope cannot cover or equal hop include scope",
        ));
    }
    if matches!(ex.match_mode(), MatchMode::Exact | MatchMode::PrefixSubtree)
        && !include_scope.contains(ex)
    {
        return Err(ProtocolError::InvalidScope(
            "path exclude scope must be contained within hop include scope",
        ));
    }
    Ok(())
}

/// Version-2 delegation hop extension (`Hop.version = 2`, Spec 0019 §2.B–C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopV2Ext {
    namespace_id: u16,
    excludes: Vec<ResourceScope>,
    quotas: Vec<QuotaLimit>,
}

impl HopV2Ext {
    pub fn new(
        include_scope: &ResourceScope,
        namespace_id: u16,
        excludes: Vec<ResourceScope>,
        quotas: Vec<QuotaLimit>,
    ) -> Result<Self, ProtocolError> {
        if namespace_id == 0 {
            return Err(ProtocolError::InvalidPolicy("hop namespace_id must be > 0"));
        }
        if (namespace_id == NAMESPACE_FILESYSTEM) != (include_scope.kind() == ScopeKind::FsPath) {
            return Err(ProtocolError::InvalidScope(
                "namespace_id 1 requires FsPath; namespace_id >= 2 requires ResourcePath",
            ));
        }
        validate_canonical_excludes(include_scope, &excludes)?;
        if quotas.len() > MAX_QUOTA_SLOTS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop.quotas",
                len: quotas.len(),
            });
        }
        let mut prev_slot: Option<u8> = None;
        for q in &quotas {
            if let Some(prev) = prev_slot
                && q.slot_id() <= prev
            {
                return Err(ProtocolError::InvalidPolicy(
                    "hop quota slots must be strictly sorted",
                ));
            }
            prev_slot = Some(q.slot_id());
        }
        Ok(Self {
            namespace_id,
            excludes,
            quotas,
        })
    }

    pub const fn namespace_id(&self) -> u16 {
        self.namespace_id
    }

    pub fn excludes(&self) -> &[ResourceScope] {
        &self.excludes
    }

    pub fn quotas(&self) -> &[QuotaLimit] {
        &self.quotas
    }

    pub fn quota_for_slot(&self, slot_id: u8) -> Option<QuotaLimit> {
        self.quotas.iter().copied().find(|q| q.slot_id == slot_id)
    }

    pub fn decode_for_scope(
        r: &mut Reader<'_>,
        include_scope: &ResourceScope,
    ) -> Result<Self, ProtocolError> {
        let namespace_id = r.read_u16()?;
        let ex_count = r.read_u8()? as usize;
        if ex_count > MAX_HOP_EXCLUDES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop.excludes",
                len: ex_count,
            });
        }
        let mut excludes = Vec::with_capacity(ex_count);
        for _ in 0..ex_count {
            excludes.push(ResourceScope::decode(r)?);
        }
        let q_count = r.read_u8()? as usize;
        if q_count > MAX_QUOTA_SLOTS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop.quotas",
                len: q_count,
            });
        }
        let mut quotas = Vec::with_capacity(q_count);
        for _ in 0..q_count {
            quotas.push(QuotaLimit::decode(r)?);
        }
        Self::new(include_scope, namespace_id, excludes, quotas)
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(self.namespace_id);
        w.write_u8(self.excludes.len() as u8);
        for ex in &self.excludes {
            ex.encode(w);
        }
        w.write_u8(self.quotas.len() as u8);
        for q in &self.quotas {
            q.encode(w);
        }
    }
}

/// Fixed 160-byte cross-branch tombstone dependency (`Hop.version = 3`, `Spec 0021 §3.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TombstoneDependency {
    root_kid: [u8; 32],
    chain_id: ObjectId,
    parent_kid: [u8; 32],
    previous: [u8; 64],
    revocation_id: ObjectId,
}

impl TombstoneDependency {
    pub fn new(
        root_kid: [u8; 32],
        chain_id: ObjectId,
        parent_kid: [u8; 32],
        previous: [u8; 64],
        revocation_id: ObjectId,
    ) -> Result<Self, ProtocolError> {
        if root_kid == [0u8; 32] || parent_kid == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        Ok(Self {
            root_kid,
            chain_id,
            parent_kid,
            previous,
            revocation_id,
        })
    }

    /// Derive the [`TombstoneDependency`] identifying `hop_index` inside `chain`.
    pub fn from_chain_hop(
        chain: &DelegationChain,
        hop_index: usize,
    ) -> Result<Self, ProtocolError> {
        let hops = chain.hops();
        let target = hops
            .get(hop_index)
            .ok_or(ProtocolError::LengthOutOfBounds {
                field: "dependency.hop_index",
                len: hop_index,
            })?;
        let root_kid = hops[0].body().parent_kid;
        let h = target.body();
        Self::new(
            root_kid,
            h.chain_id,
            h.parent_kid,
            h.previous,
            h.revocation_id,
        )
    }

    pub const fn root_kid(&self) -> &[u8; 32] {
        &self.root_kid
    }
    pub const fn chain_id(&self) -> ObjectId {
        self.chain_id
    }
    pub const fn parent_kid(&self) -> &[u8; 32] {
        &self.parent_kid
    }
    pub const fn previous(&self) -> &[u8; 64] {
        &self.previous
    }
    pub const fn revocation_id(&self) -> ObjectId {
        self.revocation_id
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_bytes(&self.root_kid);
        self.chain_id.encode(w);
        w.write_bytes(&self.parent_kid);
        w.write_bytes(&self.previous);
        self.revocation_id.encode(w);
    }

    pub fn to_bytes(&self) -> [u8; TOMBSTONE_DEPENDENCY_BYTES] {
        let mut out = [0u8; TOMBSTONE_DEPENDENCY_BYTES];
        out[0..32].copy_from_slice(&self.root_kid);
        out[32..48].copy_from_slice(self.chain_id.as_bytes());
        out[48..80].copy_from_slice(&self.parent_kid);
        out[80..144].copy_from_slice(&self.previous);
        out[144..160].copy_from_slice(self.revocation_id.as_bytes());
        out
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let root_kid = r.read_array::<32>()?;
        let chain_id = ObjectId::decode(r)?;
        let parent_kid = r.read_array::<32>()?;
        let previous = r.read_array::<64>()?;
        let revocation_id = ObjectId::decode(r)?;
        Self::new(root_kid, chain_id, parent_kid, previous, revocation_id)
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != TOMBSTONE_DEPENDENCY_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "TombstoneDependency",
                len: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        let dep = Self::decode(&mut r)?;
        r.finish()?;
        Ok(dep)
    }
}

/// Version-3 delegation hop extension (`Hop.version = 3`, `Spec 0021 §3.1`), carrying `1..=4`
/// strictly sorted non-self-lineage cross-branch [`TombstoneDependency`] entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopV3Ext {
    dependencies: Vec<TombstoneDependency>,
}

impl HopV3Ext {
    pub fn new(
        hop_chain_id: ObjectId,
        dependencies: Vec<TombstoneDependency>,
    ) -> Result<Self, ProtocolError> {
        if dependencies.is_empty() || dependencies.len() > MAX_HOP_DEPENDENCIES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop.dependencies",
                len: dependencies.len(),
            });
        }
        let mut prev_bytes: Option<[u8; TOMBSTONE_DEPENDENCY_BYTES]> = None;
        for dep in &dependencies {
            if dep.chain_id() == hop_chain_id {
                return Err(ProtocolError::InvalidPolicy(
                    "hop cross-branch dependency cannot reference its own chain_id",
                ));
            }
            let curr_bytes = dep.to_bytes();
            if let Some(prev) = prev_bytes
                && curr_bytes <= prev
            {
                return Err(ProtocolError::InvalidPolicy(
                    "hop cross-branch dependencies must be strictly sorted with no duplicates",
                ));
            }
            prev_bytes = Some(curr_bytes);
        }
        Ok(Self { dependencies })
    }

    pub fn dependencies(&self) -> &[TombstoneDependency] {
        &self.dependencies
    }

    pub fn decode_for_chain(
        r: &mut Reader<'_>,
        hop_chain_id: ObjectId,
    ) -> Result<Self, ProtocolError> {
        let count = r.read_u8()? as usize;
        if count == 0 || count > MAX_HOP_DEPENDENCIES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop.dependencies",
                len: count,
            });
        }
        let mut deps = Vec::with_capacity(count);
        for _ in 0..count {
            deps.push(TombstoneDependency::decode(r)?);
        }
        Self::new(hop_chain_id, deps)
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(self.dependencies.len() as u8);
        for dep in &self.dependencies {
            dep.encode(w);
        }
    }
}

/// `Hop = version:u16 | chain_id:id | index:u8 | revocation_id:id | parent_kid:b32 | parent_suite:u8 | child:Key | deployment | scope:Scope | mask:u64 | can_delegate:bool | not_before:time | exp:time | previous:b64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopBody {
    pub chain_id: ObjectId,
    pub index: u8,
    pub revocation_id: ObjectId,
    pub parent_kid: [u8; 32],
    pub parent_suite: SuiteId,
    pub child: EncodedKey,
    pub deployment: Deployment,
    pub scope: ResourceScope,
    pub mask: u64,
    pub can_delegate: bool,
    pub not_before: u64,
    pub exp: u64,
    pub previous: [u8; 64],
}

impl HopBody {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let h = Self::decode(&mut r)?;
        r.finish()?;
        Ok(h)
    }

    /// Decode a v1 (`Hop.version = 1`), v2 (`Hop.version = 2`), or v3 (`Hop.version = 3`) hop body.
    pub fn decode_full_exact(
        bytes: &[u8],
    ) -> Result<(Self, Option<HopV2Ext>, Option<HopV3Ext>), ProtocolError> {
        let mut r = Reader::new(bytes);
        let ver = r.read_u16()?;
        if ver != PROTOCOL_VERSION && ver != HOP_VERSION_V2 && ver != HOP_VERSION_V3 {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let allow_v2 = ver >= HOP_VERSION_V2;
        let body = Self::decode_core(&mut r, allow_v2)?;
        let v2_ext = if allow_v2 {
            let ext = HopV2Ext::decode_for_scope(&mut r, &body.scope)?;
            if ext.namespace_id() == NAMESPACE_FILESYSTEM && (body.mask & !KNOWN_CAPS_MASK) != 0 {
                return Err(ProtocolError::InvalidMask);
            }
            Some(ext)
        } else {
            None
        };
        let v3_ext = if ver == HOP_VERSION_V3 {
            Some(HopV3Ext::decode_for_chain(&mut r, body.chain_id)?)
        } else {
            None
        };
        r.finish()?;
        Ok((body, v2_ext, v3_ext))
    }

    /// Decode a v1, v2, or v3 hop body, returning `(body, v2_ext)`.
    pub fn decode_any_exact(bytes: &[u8]) -> Result<(Self, Option<HopV2Ext>), ProtocolError> {
        let (body, v2_ext, _) = Self::decode_full_exact(bytes)?;
        Ok((body, v2_ext))
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        r.read_version()?;
        Self::decode_core(r, false)
    }

    fn decode_core(r: &mut Reader<'_>, allow_v2_domains: bool) -> Result<Self, ProtocolError> {
        let chain_id = ObjectId::decode(r)?;
        let index = r.read_u8()?;
        if index as usize >= MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop.index",
                len: index as usize,
            });
        }
        let revocation_id = ObjectId::decode(r)?;
        let parent_kid = r.read_array::<32>()?;
        let parent_suite_raw = r.read_u8()?;
        let parent_suite =
            SuiteId::from_u8(parent_suite_raw).ok_or(ProtocolError::InvalidEnum {
                field: "hop.parent_suite",
                value: parent_suite_raw,
            })?;
        let child = EncodedKey::decode(r)?;
        let deployment = Deployment::decode(r)?;
        let scope = ResourceScope::decode(r)?;
        if !allow_v2_domains
            && (scope.kind() != ScopeKind::FsPath || !scope.match_mode().is_v1_mode())
        {
            return Err(ProtocolError::InvalidScope(
                "v1 hop requires Exact or PrefixSubtree FsPath scope",
            ));
        }
        if allow_v2_domains && !scope.match_mode().is_valid_include() {
            return Err(ProtocolError::InvalidScope(
                "v2 hop include scope must be Exact, PrefixSubtree, or WholeTree",
            ));
        }
        let mask = r.read_u64()?;
        if mask == 0 || (!allow_v2_domains && (mask & !KNOWN_CAPS_MASK) != 0) {
            return Err(ProtocolError::InvalidMask);
        }
        let can_delegate = r.read_bool()?;
        let not_before = r.read_u64()?;
        let exp = r.read_u64()?;
        if exp <= not_before {
            return Err(ProtocolError::InvalidWindow);
        }
        let previous = r.read_array::<64>()?;
        Ok(Self {
            chain_id,
            index,
            revocation_id,
            parent_kid,
            parent_suite,
            child,
            deployment,
            scope,
            mask,
            can_delegate,
            not_before,
            exp,
            previous,
        })
    }

    fn encode_fields(&self, version: u16, w: &mut Writer) {
        w.write_u16(version);
        self.chain_id.encode(w);
        w.write_u8(self.index);
        self.revocation_id.encode(w);
        w.write_bytes(&self.parent_kid);
        w.write_u8(self.parent_suite.as_u8());
        self.child.encode(w);
        self.deployment.encode(w);
        self.scope.encode(w);
        w.write_u64(self.mask);
        w.write_bool(self.can_delegate);
        w.write_u64(self.not_before);
        w.write_u64(self.exp);
        w.write_bytes(&self.previous);
    }

    pub fn encode(&self, w: &mut Writer) {
        self.encode_fields(PROTOCOL_VERSION, w);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(320);
        self.encode(&mut w);
        w.into_bytes()
    }

    /// Encode a `Hop.version = 2` hop body carrying `ext`, re-verifying all canonical invariants.
    pub fn to_v2_bytes(&self, ext: &HopV2Ext) -> Result<Vec<u8>, ProtocolError> {
        let mut w = Writer::with_capacity(512);
        self.encode_fields(HOP_VERSION_V2, &mut w);
        ext.encode(&mut w);
        let bytes = w.into_bytes();
        let _ = Self::decode_full_exact(&bytes)?;
        Ok(bytes)
    }

    /// Encode a `Hop.version = 3` hop body carrying `v2_ext` and `v3_ext`, re-verifying all invariants.
    pub fn to_v3_bytes(
        &self,
        v2_ext: &HopV2Ext,
        v3_ext: &HopV3Ext,
    ) -> Result<Vec<u8>, ProtocolError> {
        let mut w = Writer::with_capacity(1024);
        self.encode_fields(HOP_VERSION_V3, &mut w);
        v2_ext.encode(&mut w);
        v3_ext.encode(&mut w);
        let bytes = w.into_bytes();
        let _ = Self::decode_full_exact(&bytes)?;
        Ok(bytes)
    }
}

/// Immutable decoded hop paired with its exact signed representation for digest & signature checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSignedHop {
    body: HopBody,
    v2_ext: Option<HopV2Ext>,
    v3_ext: Option<HopV3Ext>,
    body_bytes: Vec<u8>,
    signature: Vec<u8>,
    raw_signed: Vec<u8>,
}

impl ParsedSignedHop {
    pub const fn body(&self) -> &HopBody {
        &self.body
    }
    pub const fn v2_ext(&self) -> Option<&HopV2Ext> {
        self.v2_ext.as_ref()
    }
    pub const fn v3_ext(&self) -> Option<&HopV3Ext> {
        self.v3_ext.as_ref()
    }
    /// Returns `true` when this hop uses `Hop.version >= 2` (carries `HopV2Ext`, including `version = 3`).
    pub const fn is_v2(&self) -> bool {
        self.v2_ext.is_some()
    }
    pub const fn is_v3(&self) -> bool {
        self.v3_ext.is_some()
    }
    pub fn namespace_id(&self) -> u16 {
        self.v2_ext
            .as_ref()
            .map_or(NAMESPACE_FILESYSTEM, HopV2Ext::namespace_id)
    }
    pub fn excludes(&self) -> &[ResourceScope] {
        self.v2_ext.as_ref().map_or(&[], HopV2Ext::excludes)
    }
    pub fn quotas(&self) -> &[QuotaLimit] {
        self.v2_ext.as_ref().map_or(&[], HopV2Ext::quotas)
    }
    pub fn dependencies(&self) -> &[TombstoneDependency] {
        self.v3_ext.as_ref().map_or(&[], HopV3Ext::dependencies)
    }
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    pub fn raw_signed(&self) -> &[u8] {
        &self.raw_signed
    }
}

/// Immutable `Chain = version:u16 | count:u8 | signed_hop[count]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationChain {
    hops: Vec<ParsedSignedHop>,
    raw: Vec<u8>,
}

impl DelegationChain {
    pub fn hops(&self) -> &[ParsedSignedHop] {
        &self.hops
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_CHAIN_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "chain",
                len: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        r.read_version()?;
        let count = r.read_u8()? as usize;
        if count == 0 || count > MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "chain.count",
                len: count,
            });
        }
        let mut hops = Vec::with_capacity(count);
        for i in 0..count {
            let start = r.position();
            let body_slice = r.read_blob(MAX_CHAIN_BYTES, "hop.body")?;
            let (body, v2_ext, v3_ext) = HopBody::decode_full_exact(body_slice)?;
            if body.index as usize != i {
                return Err(ProtocolError::InvalidPolicy(
                    "hop index must match position",
                ));
            }
            if i == 0 && body.previous != [0u8; 64] {
                return Err(ProtocolError::NonZeroReserved);
            }
            let signature = r.read_signature_for_suite(body.parent_suite)?;
            let end = r.position();
            hops.push(ParsedSignedHop {
                body,
                v2_ext,
                v3_ext,
                body_bytes: body_slice.to_vec(),
                signature,
                raw_signed: bytes[start..end].to_vec(),
            });
        }
        r.finish()?;
        Ok(Self {
            hops,
            raw: bytes.to_vec(),
        })
    }

    pub fn encode_from_signed(raw_hops: &[Vec<u8>]) -> Result<Vec<u8>, ProtocolError> {
        if raw_hops.is_empty() || raw_hops.len() > MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "chain.count",
                len: raw_hops.len(),
            });
        }
        let mut w = Writer::new();
        w.write_u16(PROTOCOL_VERSION);
        w.write_u8(raw_hops.len() as u8);
        for h in raw_hops {
            w.write_bytes(h);
        }
        let bytes = w.into_bytes();
        if bytes.len() > MAX_CHAIN_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "chain",
                len: bytes.len(),
            });
        }
        Ok(bytes)
    }

    pub fn leaf_suite(&self) -> SuiteId {
        self.hops
            .last()
            .expect("chain has 1..=8 hops")
            .body
            .child
            .suite
    }
}

/// `Call = schema:u16 | operation:u8 | resource:Scope | content:blob(bytes)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallRecord {
    pub schema: u16,
    pub operation: CallOperation,
    pub resource: ResourceScope,
    pub content: Vec<u8>,
}

/// Validated byte range `[offset, offset + max_bytes)` for schema-v2 `ReadFile` calls.
/// `max_bytes == 0` authorizes a 0-byte size check returning only the 8-byte total file size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadSlice {
    offset: u64,
    max_bytes: u32,
}

impl ReadSlice {
    pub const WIRE_BYTES: usize = 12;

    pub fn new(offset: u64, max_bytes: u32) -> Result<Self, ProtocolError> {
        if max_bytes > MAX_READ_SLICE_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "read_slice.max_bytes",
                len: max_bytes as usize,
            });
        }
        if offset.checked_add(u64::from(max_bytes)).is_none() {
            return Err(ProtocolError::LengthOverflow);
        }
        Ok(Self { offset, max_bytes })
    }

    pub const fn offset(self) -> u64 {
        self.offset
    }

    pub const fn max_bytes(self) -> u32 {
        self.max_bytes
    }

    pub fn expected_len(self, total_size: u64) -> usize {
        total_size
            .saturating_sub(self.offset)
            .min(u64::from(self.max_bytes)) as usize
    }

    pub fn to_bytes(self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..].copy_from_slice(&self.max_bytes.to_le_bytes());
        out
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidScope(
                "schema 2 read content must be empty or 12-byte range",
            ));
        }
        let offset = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
        let max_bytes = u32::from_le_bytes(bytes[8..].try_into().expect("4 bytes"));
        Self::new(offset, max_bytes)
    }
}

/// Encode canonical schema-v2 `ReadSlice` output: `total_size:u64_le || slice_bytes`.
pub fn encode_read_slice_output(total_size: u64, slice_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + slice_bytes.len());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(slice_bytes);
    out
}

/// Validate and split canonical schema-v2 `ReadSlice` output against `slice` and `max_file_bytes`.
pub fn decode_read_slice_output(
    bytes: &[u8],
    slice: ReadSlice,
    max_file_bytes: u64,
) -> Result<(u64, &[u8]), ProtocolError> {
    if bytes.len() < 8 {
        return Err(ProtocolError::Truncated);
    }
    let total_size = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
    if total_size > max_file_bytes {
        return Err(ProtocolError::LengthOutOfBounds {
            field: "read_slice.total_size",
            len: usize::try_from(total_size).unwrap_or(usize::MAX),
        });
    }
    let data = &bytes[8..];
    if data.len() != slice.expected_len(total_size) {
        return Err(ProtocolError::InvalidEnvelope(
            "read_slice output length disagrees with total_size and slice bounds",
        ));
    }
    Ok((total_size, data))
}

/// Validated domain-blind schema-v2 call (`tag = 0x10`, Spec 0019 §2.A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterCallV2 {
    namespace_id: u16,
    op_bit: u8,
    target: ResourceScope,
    expected_pre_state: Option<[u8; 64]>,
    args_digest: [u8; 64],
    adapter_body: Vec<u8>,
}

impl AdapterCallV2 {
    pub fn new(
        namespace_id: u16,
        op_bit: u8,
        target: ResourceScope,
        expected_pre_state: Option<[u8; 64]>,
        args_digest: [u8; 64],
        adapter_body: Vec<u8>,
    ) -> Result<Self, ProtocolError> {
        if namespace_id == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "call namespace_id must be > 0",
            ));
        }
        if op_bit >= 64 {
            return Err(ProtocolError::InvalidEnum {
                field: "adapter_call.op_bit",
                value: op_bit,
            });
        }
        if target.match_mode() != MatchMode::Exact {
            return Err(ProtocolError::InvalidScope("call resource must be Exact"));
        }
        if (namespace_id == NAMESPACE_FILESYSTEM) != (target.kind() == ScopeKind::FsPath) {
            return Err(ProtocolError::InvalidScope(
                "namespace_id 1 requires FsPath; namespace_id >= 2 requires ResourcePath",
            ));
        }
        if namespace_id == NAMESPACE_FILESYSTEM {
            validate_filesystem_adapter_v2(op_bit, expected_pre_state.is_some(), &adapter_body)?;
        }
        let pre_bytes = usize::from(expected_pre_state.is_some()) * 64;
        let wire_len = 2 + 1 + 2 + 1 + SCOPE_BYTES + 1 + pre_bytes + 64 + 4 + adapter_body.len();
        if wire_len > MAX_CALL_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "call",
                len: wire_len,
            });
        }
        Ok(Self {
            namespace_id,
            op_bit,
            target,
            expected_pre_state,
            args_digest,
            adapter_body,
        })
    }

    pub const fn namespace_id(&self) -> u16 {
        self.namespace_id
    }

    pub const fn op_bit(&self) -> u8 {
        self.op_bit
    }

    pub const fn target(&self) -> &ResourceScope {
        &self.target
    }

    pub const fn expected_pre_state(&self) -> Option<&[u8; 64]> {
        self.expected_pre_state.as_ref()
    }

    pub const fn args_digest(&self) -> &[u8; 64] {
        &self.args_digest
    }

    pub fn adapter_body(&self) -> &[u8] {
        &self.adapter_body
    }

    fn encode(&self, w: &mut Writer) {
        w.write_u16(SCHEMA_VERSION_V2);
        w.write_u8(ADAPTER_CALL_V2_TAG);
        w.write_u16(self.namespace_id);
        w.write_u8(self.op_bit);
        self.target.encode(w);
        match &self.expected_pre_state {
            Some(pre) => {
                w.write_bool(true);
                w.write_bytes(pre);
            }
            None => w.write_bool(false),
        }
        w.write_bytes(&self.args_digest);
        w.write_blob(&self.adapter_body);
    }

    fn decode_after_tag(mut r: Reader<'_>) -> Result<Self, ProtocolError> {
        let namespace_id = r.read_u16()?;
        let op_bit = r.read_u8()?;
        let target = ResourceScope::decode(&mut r)?;
        let has_pre = r.read_bool()?;
        let expected_pre_state = if has_pre {
            Some(r.read_array::<64>()?)
        } else {
            None
        };
        let args_digest = r.read_array::<64>()?;
        let adapter_body = r.read_blob(MAX_CALL_BYTES, "adapter_call.body")?.to_vec();
        r.finish()?;
        Self::new(
            namespace_id,
            op_bit,
            target,
            expected_pre_state,
            args_digest,
            adapter_body,
        )
    }
}

fn validate_filesystem_adapter_v2(
    op_bit: u8,
    has_pre_state: bool,
    adapter_body: &[u8],
) -> Result<(), ProtocolError> {
    match op_bit {
        0 => {
            if has_pre_state {
                return Err(ProtocolError::InvalidPolicy(
                    "filesystem read cannot carry expected_pre_state",
                ));
            }
            if !adapter_body.is_empty() {
                let _ = ReadSlice::decode_exact(adapter_body)?;
            }
            Ok(())
        }
        1 => {
            if has_pre_state || !adapter_body.is_empty() {
                return Err(ProtocolError::InvalidPolicy(
                    "filesystem list_directory requires empty body and no expected_pre_state",
                ));
            }
            Ok(())
        }
        2 => Ok(()),
        _ => Err(ProtocolError::InvalidEnum {
            field: "filesystem.op_bit",
            value: op_bit,
        }),
    }
}

/// An immutable, exact-scope operation. Schema 1 carries text only on writes;
/// schema 2 additionally permits 12-byte range parameters on `ReadFile` and domain-blind `AdapterCallV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedToolCall {
    schema: u16,
    resource: ResourceScope,
    kind: ToolKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ToolKind {
    Read,
    ReadSlice(ReadSlice),
    List,
    Write(String),
    AdapterV2(Box<AdapterCallV2>),
}

impl TypedToolCall {
    pub fn new(
        operation: CallOperation,
        resource: ResourceScope,
        content: Option<String>,
    ) -> Result<Self, ProtocolError> {
        Self::new_with_schema(SCHEMA_VERSION, operation, resource, content)
    }

    pub fn new_with_schema(
        schema: u16,
        operation: CallOperation,
        resource: ResourceScope,
        content: Option<String>,
    ) -> Result<Self, ProtocolError> {
        if schema != SCHEMA_VERSION && schema != SCHEMA_VERSION_V2 {
            return Err(ProtocolError::UnsupportedSchema(schema));
        }
        if resource.kind() != ScopeKind::FsPath {
            return Err(ProtocolError::InvalidScope(
                "legacy filesystem call requires FsPath scope",
            ));
        }
        let kind = match (operation, content) {
            (CallOperation::ReadFile, None) => ToolKind::Read,
            (CallOperation::ListDirectory, None) => ToolKind::List,
            (CallOperation::WriteFile, Some(text)) => ToolKind::Write(text),
            (CallOperation::WriteFile, None) => {
                return Err(ProtocolError::InvalidScope(
                    "write content must be explicit",
                ));
            }
            (_, Some(_)) => {
                return Err(ProtocolError::InvalidScope(
                    "read/list content must be empty",
                ));
            }
        };
        let call = Self {
            schema,
            resource,
            kind,
        };
        check_call_size(call.content_len())?;
        if resource.match_mode() != MatchMode::Exact {
            return Err(ProtocolError::InvalidScope("call resource must be Exact"));
        }
        Ok(call)
    }

    pub fn new_read_slice(
        resource: ResourceScope,
        slice: ReadSlice,
    ) -> Result<Self, ProtocolError> {
        if resource.kind() != ScopeKind::FsPath || resource.match_mode() != MatchMode::Exact {
            return Err(ProtocolError::InvalidScope(
                "call resource must be Exact FsPath",
            ));
        }
        Ok(Self {
            schema: SCHEMA_VERSION_V2,
            resource,
            kind: ToolKind::ReadSlice(slice),
        })
    }

    pub fn new_adapter_v2(adapter: AdapterCallV2) -> Result<Self, ProtocolError> {
        let resource = *adapter.target();
        Ok(Self {
            schema: SCHEMA_VERSION_V2,
            resource,
            kind: ToolKind::AdapterV2(Box::new(adapter)),
        })
    }

    pub fn with_schema(mut self, schema: u16) -> Result<Self, ProtocolError> {
        if schema != SCHEMA_VERSION && schema != SCHEMA_VERSION_V2 {
            return Err(ProtocolError::UnsupportedSchema(schema));
        }
        if matches!(self.kind, ToolKind::ReadSlice(_) | ToolKind::AdapterV2(_))
            && schema != SCHEMA_VERSION_V2
        {
            return Err(ProtocolError::InvalidScope(
                "schema 2 call variant cannot be downgraded to schema 1",
            ));
        }
        self.schema = schema;
        Ok(self)
    }

    pub const fn schema(&self) -> u16 {
        self.schema
    }

    pub const fn namespace_id(&self) -> u16 {
        match &self.kind {
            ToolKind::AdapterV2(a) => a.namespace_id(),
            _ => NAMESPACE_FILESYSTEM,
        }
    }

    pub const fn requested_caps(&self) -> u64 {
        match &self.kind {
            ToolKind::AdapterV2(a) => 1u64 << a.op_bit(),
            ToolKind::Read | ToolKind::ReadSlice(_) => CallOperation::ReadFile.required_mask(),
            ToolKind::List => CallOperation::ListDirectory.required_mask(),
            ToolKind::Write(_) => CallOperation::WriteFile.required_mask(),
        }
    }

    pub const fn adapter_v2(&self) -> Option<&AdapterCallV2> {
        match &self.kind {
            ToolKind::AdapterV2(a) => Some(a),
            _ => None,
        }
    }

    pub const fn expected_pre_state(&self) -> Option<&[u8; 64]> {
        match &self.kind {
            ToolKind::AdapterV2(a) => a.expected_pre_state(),
            _ => None,
        }
    }

    /// Return the filesystem [`CallOperation`] when `namespace_id == 1`, or `None` for non-filesystem adapters.
    pub const fn operation_opt(&self) -> Option<CallOperation> {
        match &self.kind {
            ToolKind::Read | ToolKind::ReadSlice(_) => Some(CallOperation::ReadFile),
            ToolKind::List => Some(CallOperation::ListDirectory),
            ToolKind::Write(_) => Some(CallOperation::WriteFile),
            ToolKind::AdapterV2(a) if a.namespace_id() == NAMESPACE_FILESYSTEM => {
                match a.op_bit() {
                    0 => Some(CallOperation::ReadFile),
                    1 => Some(CallOperation::ListDirectory),
                    2 => Some(CallOperation::WriteFile),
                    _ => None,
                }
            }
            ToolKind::AdapterV2(_) => None,
        }
    }

    /// Human/JSON operation label preserving canonical tool names for `namespace_id == 1` and
    /// deterministic `ns<id>:op<bit>` labels for domain-blind adapters.
    pub fn operation_label(&self) -> std::borrow::Cow<'static, str> {
        if let Some(op) = self.operation_opt() {
            std::borrow::Cow::Borrowed(op.tool_name())
        } else if let ToolKind::AdapterV2(a) = &self.kind {
            std::borrow::Cow::Owned(format!("ns{}:op{}", a.namespace_id(), a.op_bit()))
        } else {
            std::borrow::Cow::Borrowed("read_file")
        }
    }

    pub fn read_slice(&self) -> Option<ReadSlice> {
        match &self.kind {
            ToolKind::ReadSlice(slice) => Some(*slice),
            ToolKind::AdapterV2(a)
                if a.namespace_id() == NAMESPACE_FILESYSTEM
                    && a.op_bit() == 0
                    && !a.adapter_body().is_empty() =>
            {
                ReadSlice::decode_exact(a.adapter_body()).ok()
            }
            _ => None,
        }
    }

    pub const fn resource(&self) -> &ResourceScope {
        &self.resource
    }

    pub fn content(&self) -> &str {
        match &self.kind {
            ToolKind::Write(text) => text,
            ToolKind::AdapterV2(a)
                if a.namespace_id() == NAMESPACE_FILESYSTEM && a.op_bit() == 2 =>
            {
                core::str::from_utf8(a.adapter_body()).unwrap_or("")
            }
            _ => "",
        }
    }

    /// Raw write payload bytes for `namespace_id == 1` writes (including arbitrary binary `AdapterCallV2` writes).
    pub fn write_bytes(&self) -> Option<&[u8]> {
        match &self.kind {
            ToolKind::Write(text) => Some(text.as_bytes()),
            ToolKind::AdapterV2(a)
                if a.namespace_id() == NAMESPACE_FILESYSTEM && a.op_bit() == 2 =>
            {
                Some(a.adapter_body())
            }
            _ => None,
        }
    }

    fn content_len(&self) -> usize {
        match &self.kind {
            ToolKind::Write(text) => text.len(),
            ToolKind::ReadSlice(_) => ReadSlice::WIRE_BYTES,
            ToolKind::Read | ToolKind::List => 0,
            ToolKind::AdapterV2(a) => a.adapter_body().len(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.kind {
            ToolKind::AdapterV2(a) => {
                let mut w = Writer::with_capacity(256 + a.adapter_body().len());
                a.encode(&mut w);
                w.into_bytes()
            }
            ToolKind::ReadSlice(slice) => {
                let mut w = Writer::with_capacity(CALL_HEADER_BYTES + ReadSlice::WIRE_BYTES);
                let raw = slice.to_bytes();
                encode_call(
                    &mut w,
                    self.schema,
                    CallOperation::ReadFile,
                    &self.resource,
                    &raw,
                );
                w.into_bytes()
            }
            ToolKind::Read => {
                let mut w = Writer::with_capacity(CALL_HEADER_BYTES);
                encode_call(
                    &mut w,
                    self.schema,
                    CallOperation::ReadFile,
                    &self.resource,
                    &[],
                );
                w.into_bytes()
            }
            ToolKind::List => {
                let mut w = Writer::with_capacity(CALL_HEADER_BYTES);
                encode_call(
                    &mut w,
                    self.schema,
                    CallOperation::ListDirectory,
                    &self.resource,
                    &[],
                );
                w.into_bytes()
            }
            ToolKind::Write(text) => {
                let mut w = Writer::with_capacity(CALL_HEADER_BYTES + text.len());
                encode_call(
                    &mut w,
                    self.schema,
                    CallOperation::WriteFile,
                    &self.resource,
                    text.as_bytes(),
                );
                w.into_bytes()
            }
        }
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_CALL_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "call",
                len: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        let schema = r.read_schema()?;
        let op_raw = r.read_u8()?;
        if op_raw == ADAPTER_CALL_V2_TAG {
            if schema != SCHEMA_VERSION_V2 {
                return Err(ProtocolError::InvalidEnum {
                    field: "call.operation",
                    value: op_raw,
                });
            }
            let adapter = AdapterCallV2::decode_after_tag(r)?;
            return Self::new_adapter_v2(adapter);
        }
        let operation = CallOperation::from_u8(op_raw).ok_or(ProtocolError::InvalidEnum {
            field: "call.operation",
            value: op_raw,
        })?;
        let resource = ResourceScope::decode(&mut r)?;
        if resource.kind() != ScopeKind::FsPath || resource.match_mode() != MatchMode::Exact {
            return Err(ProtocolError::InvalidScope(
                "call resource must be Exact FsPath",
            ));
        }
        let content = r.read_blob(MAX_CALL_BYTES, "call.content")?.to_vec();
        r.finish()?;
        Self::from_parts(schema, operation, resource, content)
    }

    fn from_parts(
        schema: u16,
        operation: CallOperation,
        resource: ResourceScope,
        content: Vec<u8>,
    ) -> Result<Self, ProtocolError> {
        if resource.kind() != ScopeKind::FsPath {
            return Err(ProtocolError::InvalidScope(
                "legacy filesystem call requires FsPath scope",
            ));
        }
        let kind = match operation {
            CallOperation::WriteFile => {
                ToolKind::Write(String::from_utf8(content).map_err(|_| {
                    ProtocolError::InvalidScope("write content must be valid UTF-8")
                })?)
            }
            CallOperation::ReadFile if schema == SCHEMA_VERSION_V2 && !content.is_empty() => {
                ToolKind::ReadSlice(ReadSlice::decode_exact(&content)?)
            }
            _ if !content.is_empty() => {
                return Err(ProtocolError::InvalidScope(
                    "read/list content must be empty",
                ));
            }
            CallOperation::ReadFile => ToolKind::Read,
            CallOperation::ListDirectory => ToolKind::List,
        };
        Ok(Self {
            schema,
            resource,
            kind,
        })
    }
}

/// Deterministically derive `[op_count, byte_count]` cost for the built-in filesystem namespace
/// (`namespace_id = 1`, Spec 0019 §2.C): `slot 0 = 1` operation, `slot 1 = write_bytes.len()` on
/// writes, `slice.max_bytes()` on range reads, and `0` on `list_directory` / full `read_file`.
pub fn derive_filesystem_cost(call: &TypedToolCall) -> [u64; MAX_QUOTA_SLOTS] {
    if let Some(wb) = call.write_bytes() {
        [1, wb.len() as u64]
    } else if let Some(slice) = call.read_slice() {
        [1, u64::from(slice.max_bytes())]
    } else {
        [1, 0]
    }
}

const CALL_HEADER_BYTES: usize = 2 + 1 + SCOPE_BYTES + 4;

fn check_call_size(content: usize) -> Result<(), ProtocolError> {
    let len = CALL_HEADER_BYTES + content;
    if len > MAX_CALL_BYTES {
        return Err(ProtocolError::LengthOutOfBounds { field: "call", len });
    }
    Ok(())
}

fn encode_call(
    w: &mut Writer,
    schema: u16,
    operation: CallOperation,
    resource: &ResourceScope,
    content: &[u8],
) {
    w.write_u16(schema);
    w.write_u8(operation as u8);
    resource.encode(w);
    w.write_blob(content);
}

impl TryFrom<ToolCallRecord> for TypedToolCall {
    type Error = ProtocolError;
    fn try_from(raw: ToolCallRecord) -> Result<Self, ProtocolError> {
        check_call_size(raw.content.len())?;
        if raw.schema != SCHEMA_VERSION && raw.schema != SCHEMA_VERSION_V2 {
            return Err(ProtocolError::UnsupportedSchema(raw.schema));
        }
        if raw.resource.match_mode() != MatchMode::Exact {
            return Err(ProtocolError::InvalidScope("call resource must be Exact"));
        }
        Self::from_parts(raw.schema, raw.operation, raw.resource, raw.content)
    }
}

impl TryFrom<TypedToolCall> for ToolCallRecord {
    type Error = ProtocolError;
    fn try_from(call: TypedToolCall) -> Result<Self, ProtocolError> {
        let (operation, content) = match call.kind {
            ToolKind::Read => (CallOperation::ReadFile, Vec::new()),
            ToolKind::ReadSlice(slice) => (CallOperation::ReadFile, slice.to_bytes().to_vec()),
            ToolKind::List => (CallOperation::ListDirectory, Vec::new()),
            ToolKind::Write(text) => (CallOperation::WriteFile, text.into_bytes()),
            ToolKind::AdapterV2(_) => {
                return Err(ProtocolError::InvalidEnvelope(
                    "ToolCallRecord supports only legacy filesystem calls, not AdapterCallV2",
                ));
            }
        };
        Ok(Self {
            schema: call.schema,
            operation,
            resource: call.resource,
            content,
        })
    }
}

impl ToolCallRecord {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        TypedToolCall::decode_exact(bytes)?.try_into()
    }

    pub fn encode(&self, w: &mut Writer) {
        encode_call(
            w,
            self.schema,
            self.operation,
            &self.resource,
            &self.content,
        );
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        check_call_size(self.content.len())?;
        let mut w = Writer::with_capacity(CALL_HEADER_BYTES + self.content.len());
        self.encode(&mut w);
        Ok(w.into_bytes())
    }
}

/// Immutable parsed `Action = version:u16 | deployment | policy_digest:b64 | chain_id:id | chain_digest:b64 | leaf_kid:b32 | seq:u64 | action_id:id | issued_at:time | call:blob(Call)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionBody {
    deployment: Deployment,
    policy_digest: [u8; 64],
    chain_id: ObjectId,
    chain_digest: CanonicalDigest64,
    leaf_kid: [u8; 32],
    seq: u64,
    action_id: ObjectId,
    issued_at: u64,
    call: TypedToolCall,
    call_bytes: Vec<u8>,
}

impl ActionBody {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        deployment: Deployment,
        policy_digest: [u8; 64],
        chain_id: ObjectId,
        chain_digest: CanonicalDigest64,
        leaf_kid: [u8; 32],
        seq: u64,
        action_id: ObjectId,
        issued_at: u64,
        call: ToolCallRecord,
    ) -> Result<Self, ProtocolError> {
        Self::from_typed(
            deployment,
            policy_digest,
            chain_id,
            chain_digest,
            leaf_kid,
            seq,
            action_id,
            issued_at,
            call.try_into()?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_typed(
        deployment: Deployment,
        policy_digest: [u8; 64],
        chain_id: ObjectId,
        chain_digest: CanonicalDigest64,
        leaf_kid: [u8; 32],
        seq: u64,
        action_id: ObjectId,
        issued_at: u64,
        call: TypedToolCall,
    ) -> Result<Self, ProtocolError> {
        let call_bytes = call.to_bytes();
        Ok(Self {
            deployment,
            policy_digest,
            chain_id,
            chain_digest,
            leaf_kid,
            seq,
            action_id,
            issued_at,
            call,
            call_bytes,
        })
    }

    pub const fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn policy_digest(&self) -> &[u8; 64] {
        &self.policy_digest
    }
    pub const fn chain_id(&self) -> ObjectId {
        self.chain_id
    }
    pub const fn chain_digest(&self) -> CanonicalDigest64 {
        self.chain_digest
    }
    pub const fn leaf_kid(&self) -> &[u8; 32] {
        &self.leaf_kid
    }
    pub const fn seq(&self) -> u64 {
        self.seq
    }
    pub const fn action_id(&self) -> ObjectId {
        self.action_id
    }
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }
    pub const fn call(&self) -> &TypedToolCall {
        &self.call
    }
    pub fn call_bytes(&self) -> &[u8] {
        &self.call_bytes
    }
    pub fn decode_exact(bytes: &[u8], leaf_suite: SuiteId) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        r.read_version()?;
        let deployment = Deployment::decode(&mut r)?;
        let policy_digest = r.read_array::<64>()?;
        let chain_id = ObjectId::decode(&mut r)?;
        let chain_digest_raw = r.read_array::<64>()?;
        let chain_digest = CanonicalDigest64::from_slot(leaf_suite.hash_alg(), chain_digest_raw)
            .ok_or(ProtocolError::InvalidPadding)?;
        let leaf_kid = r.read_array::<32>()?;
        let seq = r.read_u64()?;
        let action_id = ObjectId::decode(&mut r)?;
        let issued_at = r.read_u64()?;
        let call_bytes = r.read_blob(MAX_CALL_BYTES, "action.call")?.to_vec();
        let call = TypedToolCall::decode_exact(&call_bytes)?;
        r.finish()?;
        Ok(Self {
            deployment,
            policy_digest,
            chain_id,
            chain_digest,
            leaf_kid,
            seq,
            action_id,
            issued_at,
            call,
            call_bytes,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(PROTOCOL_VERSION);
        self.deployment.encode(w);
        w.write_bytes(&self.policy_digest);
        self.chain_id.encode(w);
        w.write_bytes(self.chain_digest.as_bytes());
        w.write_bytes(&self.leaf_kid);
        w.write_u64(self.seq);
        self.action_id.encode(w);
        w.write_u64(self.issued_at);
        w.write_blob(&self.call_bytes);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(256 + self.call_bytes.len());
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// Immutable `Submission = blob(Chain) | Signed(leaf_suite, 4, Action)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionSubmission {
    chain: DelegationChain,
    action: ActionBody,
    action_bytes: Vec<u8>,
    signature: Vec<u8>,
    raw_signed_action: Vec<u8>,
}

impl ActionSubmission {
    pub const fn chain(&self) -> &DelegationChain {
        &self.chain
    }
    pub const fn action(&self) -> &ActionBody {
        &self.action
    }
    pub fn action_bytes(&self) -> &[u8] {
        &self.action_bytes
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    pub fn raw_signed_action(&self) -> &[u8] {
        &self.raw_signed_action
    }
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let chain_bytes = r.read_blob(MAX_CHAIN_BYTES, "submission.chain")?;
        let chain = DelegationChain::decode_exact(chain_bytes)?;
        let leaf_suite = chain.leaf_suite();
        if !leaf_suite.is_base_suite() {
            return Err(ProtocolError::InvalidPolicy(
                "ActionPoP leaf suite must be a base suite (ThresholdV1 is restricted to delegating authorities)",
            ));
        }
        let signed_start = r.position();
        let signed = SignedObject::decode_with_suite(
            &mut r,
            leaf_suite,
            MAX_CALL_BYTES + 1024,
            "submission.action",
        )?;
        let signed_end = r.position();
        r.finish()?;
        let action = ActionBody::decode_exact(&signed.body, leaf_suite)?;
        Ok(Self {
            chain,
            action,
            action_bytes: signed.body,
            signature: signed.signature,
            raw_signed_action: bytes[signed_start..signed_end].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4 + self.chain.raw.len() + self.raw_signed_action.len());
        w.write_blob(&self.chain.raw);
        w.write_bytes(&self.raw_signed_action);
        w.into_bytes()
    }
}

/// `Order = version:u16 | deployment | policy_digest:b64 | chain_id:id | index:u8 | revocation_id:id | target_chain_digest:b64 | issuer_kid:b32 | order_id:id | issued_at:time`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeOrderBody {
    pub deployment: Deployment,
    pub policy_digest: [u8; 64],
    pub chain_id: ObjectId,
    pub index: u8,
    pub revocation_id: ObjectId,
    pub target_chain_digest: [u8; 64],
    pub issuer_kid: [u8; 32],
    pub order_id: ObjectId,
    pub issued_at: u64,
}

impl RevokeOrderBody {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        r.read_version()?;
        let deployment = Deployment::decode(&mut r)?;
        let policy_digest = r.read_array::<64>()?;
        let chain_id = ObjectId::decode(&mut r)?;
        let index = r.read_u8()?;
        if index as usize >= MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "order.index",
                len: index as usize,
            });
        }
        let revocation_id = ObjectId::decode(&mut r)?;
        let target_chain_digest = r.read_array::<64>()?;
        let issuer_kid = r.read_array::<32>()?;
        let order_id = ObjectId::decode(&mut r)?;
        let issued_at = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            deployment,
            policy_digest,
            chain_id,
            index,
            revocation_id,
            target_chain_digest,
            issuer_kid,
            order_id,
            issued_at,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(PROTOCOL_VERSION);
        self.deployment.encode(w);
        w.write_bytes(&self.policy_digest);
        self.chain_id.encode(w);
        w.write_u8(self.index);
        self.revocation_id.encode(w);
        w.write_bytes(&self.target_chain_digest);
        w.write_bytes(&self.issuer_kid);
        self.order_id.encode(w);
        w.write_u64(self.issued_at);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(280);
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// Immutable `RevokeSubmission = blob(target_chain) | Signed(issuer_suite, 5, Order)`.
/// `issuer_suite` is verified against the target hop's parent or the chain's root anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeSubmission {
    target_chain: DelegationChain,
    order: RevokeOrderBody,
    order_bytes: Vec<u8>,
    signature: Vec<u8>,
    raw_signed_order: Vec<u8>,
}

impl RevokeSubmission {
    pub const fn target_chain(&self) -> &DelegationChain {
        &self.target_chain
    }
    pub const fn order(&self) -> &RevokeOrderBody {
        &self.order
    }
    pub fn order_bytes(&self) -> &[u8] {
        &self.order_bytes
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    pub fn raw_signed_order(&self) -> &[u8] {
        &self.raw_signed_order
    }
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let chain_bytes = r.read_blob(MAX_CHAIN_BYTES, "revoke.target_chain")?;
        let target_chain = DelegationChain::decode_exact(chain_bytes)?;
        let signed_start = r.position();
        let order_bytes = r.read_blob(1024, "revoke.order")?.to_vec();
        let order = RevokeOrderBody::decode_exact(&order_bytes)?;
        if order.index as usize + 1 != target_chain.hops.len() {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "revoke.target_chain.count",
                len: target_chain.hops.len(),
            });
        }
        let target_hop = &target_chain.hops[order.index as usize].body;
        let root_hop = &target_chain.hops[0].body;
        let issuer_suite = if order.issuer_kid == target_hop.parent_kid {
            target_hop.parent_suite
        } else if order.issuer_kid == root_hop.parent_kid {
            root_hop.parent_suite
        } else {
            // Remaining signature/authority errors handled explicitly during crypto verification.
            return Err(ProtocolError::InvalidPolicy(
                "revoke order issuer_kid matches neither parent nor root",
            ));
        };
        let signature = r.read_signature_for_suite(issuer_suite)?;
        let signed_end = r.position();
        r.finish()?;
        Ok(Self {
            target_chain,
            order,
            order_bytes,
            signature,
            raw_signed_order: bytes[signed_start..signed_end].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w =
            Writer::with_capacity(4 + self.target_chain.raw.len() + self.raw_signed_order.len());
        w.write_blob(&self.target_chain.raw);
        w.write_bytes(&self.raw_signed_order);
        w.into_bytes()
    }
}

/// `Common = version:u16 | deployment | log_index:u64 | recorded_at:time | policy_digest:b64 | signer_kid:b32 | previous_record_hash:b64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordCommon {
    pub deployment: Deployment,
    pub log_index: u64,
    pub recorded_at: u64,
    pub policy_digest: [u8; 64],
    pub signer_kid: [u8; 32],
    pub previous_record_hash: [u8; 64],
}

impl RecordCommon {
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        r.read_version()?;
        let deployment = Deployment::decode(r)?;
        let log_index = r.read_u64()?;
        if log_index == 0 {
            return Err(ProtocolError::InvalidPolicy("log_index must start at 1"));
        }
        let recorded_at = r.read_u64()?;
        let policy_digest = r.read_array::<64>()?;
        let signer_kid = r.read_array::<32>()?;
        let previous_record_hash = r.read_array::<64>()?;
        Ok(Self {
            deployment,
            log_index,
            recorded_at,
            policy_digest,
            signer_kid,
            previous_record_hash,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(PROTOCOL_VERSION);
        self.deployment.encode(w);
        w.write_u64(self.log_index);
        w.write_u64(self.recorded_at);
        w.write_bytes(&self.policy_digest);
        w.write_bytes(&self.signer_kid);
        w.write_bytes(&self.previous_record_hash);
    }
}

/// `Auth = Common | receipt_id:id | request_kind:u8 | evidence:blob | eval_request:blob | decision:blob | backend:u8 | elf_sha256:b32 | elf_sha512:b64 | host_flags:u8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRecordBody {
    pub common: RecordCommon,
    pub receipt_id: ObjectId,
    pub request_kind: RequestKind,
    pub evidence: Vec<u8>,
    pub eval_request: Vec<u8>,
    pub decision: Vec<u8>,
    pub backend: BackendId,
    pub elf_sha256: [u8; 32],
    pub elf_sha512: [u8; 64],
    pub host_flags: u8,
}

impl AuthRecordBody {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let common = RecordCommon::decode(&mut r)?;
        let receipt_id = ObjectId::decode(&mut r)?;
        let kind_raw = r.read_u8()?;
        let request_kind = RequestKind::from_u8(kind_raw).ok_or(ProtocolError::InvalidEnum {
            field: "auth.request_kind",
            value: kind_raw,
        })?;
        let evidence = r.read_blob(MAX_RECORD_BYTES, "auth.evidence")?.to_vec();
        if evidence.is_empty() {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "auth.evidence",
                len: 0,
            });
        }
        let eval_request = r.read_blob(16 * 1024, "auth.eval_request")?.to_vec();
        let (req_kind, _) = crate::decode_envelope(&eval_request)?;
        let valid_kind = match request_kind {
            RequestKind::Action => matches!(
                req_kind,
                crate::EnvelopeKind::EvaluateActionV1 | crate::EnvelopeKind::EvaluateActionV2
            ),
            RequestKind::Revoke => req_kind == crate::EnvelopeKind::RevokeV1,
        };
        if !valid_kind {
            return Err(ProtocolError::InvalidEnvelope(
                "auth.eval_request kind does not match request_kind",
            ));
        }
        let decision = r.read_blob(256, "auth.decision")?.to_vec();
        let (dec_kind, _) = crate::decode_envelope(&decision)?;
        if dec_kind != crate::EnvelopeKind::DecisionV1 {
            return Err(ProtocolError::InvalidEnvelope(
                "auth.decision must be DecisionV1",
            ));
        }
        let backend_raw = r.read_u8()?;
        let backend = BackendId::from_u8(backend_raw).ok_or(ProtocolError::InvalidEnum {
            field: "auth.backend",
            value: backend_raw,
        })?;
        let elf_sha256 = r.read_array::<32>()?;
        let elf_sha512 = r.read_array::<64>()?;
        let host_flags = r.read_u8()?;
        r.finish()?;
        match backend {
            BackendId::ReferenceRust => {
                if elf_sha256 != [0; 32] || elf_sha512 != [0; 64] || host_flags != 0 {
                    return Err(ProtocolError::NonZeroReserved);
                }
            }
            BackendId::VerifiedRattleElf => {
                if host_flags != crate::HOST_FLAGS_ENFORCED_ALL {
                    return Err(ProtocolError::InvalidPolicy(
                        "verified-rattle-elf requires host_flags == 0x07",
                    ));
                }
            }
        }
        Ok(Self {
            common,
            receipt_id,
            request_kind,
            evidence,
            eval_request,
            decision,
            backend,
            elf_sha256,
            elf_sha512,
            host_flags,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        self.common.encode(w);
        self.receipt_id.encode(w);
        w.write_u8(self.request_kind as u8);
        w.write_blob(&self.evidence);
        w.write_blob(&self.eval_request);
        w.write_blob(&self.decision);
        w.write_u8(self.backend as u8);
        w.write_bytes(&self.elf_sha256);
        w.write_bytes(&self.elf_sha512);
        w.write_u8(self.host_flags);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// `Dispatch = Common | auth_receipt_id:id | attempt_id:id | executor_id:name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRecordBody {
    pub common: RecordCommon,
    pub auth_receipt_id: ObjectId,
    pub attempt_id: ObjectId,
    pub executor_id: CanonicalName,
}

impl DispatchRecordBody {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let common = RecordCommon::decode(&mut r)?;
        let auth_receipt_id = ObjectId::decode(&mut r)?;
        let attempt_id = ObjectId::decode(&mut r)?;
        let executor_id = CanonicalName::decode(&mut r)?;
        r.finish()?;
        Ok(Self {
            common,
            auth_receipt_id,
            attempt_id,
            executor_id,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        self.common.encode(w);
        self.auth_receipt_id.encode(w);
        self.attempt_id.encode(w);
        self.executor_id.encode(w);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// `Exec = Common | auth_receipt_id:id | attempt_id:id | executor_id:name | started_at:time | outcome:u8 | output_digest:b64 | [1:u8 | effect_digest:b64]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRecordBody {
    pub common: RecordCommon,
    pub auth_receipt_id: ObjectId,
    pub attempt_id: ObjectId,
    pub executor_id: CanonicalName,
    pub started_at: u64,
    pub outcome: ExecOutcome,
    pub output_digest: [u8; 64],
    pub effect_digest: Option<[u8; 64]>,
}

impl ExecRecordBody {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let common = RecordCommon::decode(&mut r)?;
        let auth_receipt_id = ObjectId::decode(&mut r)?;
        let attempt_id = ObjectId::decode(&mut r)?;
        let executor_id = CanonicalName::decode(&mut r)?;
        let started_at = r.read_u64()?;
        let outcome_raw = r.read_u8()?;
        let outcome = ExecOutcome::from_u8(outcome_raw).ok_or(ProtocolError::InvalidEnum {
            field: "exec.outcome",
            value: outcome_raw,
        })?;
        let output_digest = r.read_array::<64>()?;
        let effect_digest = if r.remaining() == 0 {
            None
        } else {
            let tag = r.read_u8()?;
            if tag != 1 {
                return Err(ProtocolError::NonZeroReserved);
            }
            if !matches!(
                outcome,
                ExecOutcome::Succeeded | ExecOutcome::PreconditionFailed
            ) {
                return Err(ProtocolError::InvalidPolicy(
                    "effect_digest is permitted only on Succeeded or PreconditionFailed outcomes",
                ));
            }
            Some(r.read_array::<64>()?)
        };
        r.finish()?;
        if outcome == ExecOutcome::NotExecuted && started_at != 0 {
            return Err(ProtocolError::InvalidWindow);
        }
        if outcome != ExecOutcome::Succeeded && output_digest != [0; 64] {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            common,
            auth_receipt_id,
            attempt_id,
            executor_id,
            started_at,
            outcome,
            output_digest,
            effect_digest,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        self.common.encode(w);
        self.auth_receipt_id.encode(w);
        self.attempt_id.encode(w);
        self.executor_id.encode(w);
        w.write_u64(self.started_at);
        w.write_u8(self.outcome as u8);
        w.write_bytes(&self.output_digest);
        if let Some(eff) = &self.effect_digest {
            w.write_u8(1);
            w.write_bytes(eff);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// `Checkpoint = Common | record_count:u64 | head_record_hash:b64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRecordBody {
    pub common: RecordCommon,
    pub record_count: u64,
    pub head_record_hash: [u8; 64],
}

impl CheckpointRecordBody {
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let common = RecordCommon::decode(&mut r)?;
        let record_count = r.read_u64()?;
        let head_record_hash = r.read_array::<64>()?;
        r.finish()?;
        // `common.log_index >= 1` is enforced by `RecordCommon::decode`.
        if record_count != common.log_index - 1 {
            return Err(ProtocolError::InvalidPolicy(
                "checkpoint record_count must equal log_index - 1",
            ));
        }
        if head_record_hash != common.previous_record_hash {
            return Err(ProtocolError::InvalidPolicy(
                "checkpoint head_record_hash must equal previous_record_hash",
            ));
        }
        Ok(Self {
            common,
            record_count,
            head_record_hash,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        self.common.encode(w);
        w.write_u64(self.record_count);
        w.write_bytes(&self.head_record_hash);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// Post-`Unknown` / `TimedOut` idempotent reconciliation record (`RecordDomain::Reconcile = 20`,
/// `Policy.schema >= 2`, Spec 0016 §3.3, Spec 0019 §2.C).
///
/// Preserves Spec 0001 §4.D.3's rule that only one terminal `Exec` record is legal per `ALLOW`
/// while recording authoritative post-crash or post-timeout provider settlement (`Succeeded`) or
/// zero-effect confirmation (`Failed` = `ConfirmedNoEffect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileRecordBody {
    common: RecordCommon,
    auth_receipt_id: ObjectId,
    attempt_id: ObjectId,
    executor_id: CanonicalName,
    resolved_outcome: ExecOutcome,
    output_digest: [u8; 64],
    effect_digest: Option<[u8; 64]>,
}

impl ReconcileRecordBody {
    pub fn new(
        common: RecordCommon,
        auth_receipt_id: ObjectId,
        attempt_id: ObjectId,
        executor_id: CanonicalName,
        resolved_outcome: ExecOutcome,
        output_digest: [u8; 64],
        effect_digest: Option<[u8; 64]>,
    ) -> Result<Self, ProtocolError> {
        if !matches!(
            resolved_outcome,
            ExecOutcome::Succeeded | ExecOutcome::Failed
        ) {
            return Err(ProtocolError::InvalidPolicy(
                "reconcile resolved_outcome must be Succeeded or Failed (ConfirmedNoEffect)",
            ));
        }
        if resolved_outcome != ExecOutcome::Succeeded {
            if output_digest != [0; 64] {
                return Err(ProtocolError::NonZeroReserved);
            }
            if effect_digest.is_some() {
                return Err(ProtocolError::InvalidPolicy(
                    "reconcile effect_digest is permitted only on Succeeded resolution",
                ));
            }
        }
        Ok(Self {
            common,
            auth_receipt_id,
            attempt_id,
            executor_id,
            resolved_outcome,
            output_digest,
            effect_digest,
        })
    }

    pub const fn common(&self) -> &RecordCommon {
        &self.common
    }
    pub const fn auth_receipt_id(&self) -> ObjectId {
        self.auth_receipt_id
    }
    pub const fn attempt_id(&self) -> ObjectId {
        self.attempt_id
    }
    pub const fn executor_id(&self) -> &CanonicalName {
        &self.executor_id
    }
    pub const fn resolved_outcome(&self) -> ExecOutcome {
        self.resolved_outcome
    }
    pub const fn output_digest(&self) -> &[u8; 64] {
        &self.output_digest
    }
    pub const fn effect_digest(&self) -> Option<&[u8; 64]> {
        self.effect_digest.as_ref()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let common = RecordCommon::decode(&mut r)?;
        let auth_receipt_id = ObjectId::decode(&mut r)?;
        let attempt_id = ObjectId::decode(&mut r)?;
        let executor_id = CanonicalName::decode(&mut r)?;
        let outcome_raw = r.read_u8()?;
        let resolved_outcome =
            ExecOutcome::from_u8(outcome_raw).ok_or(ProtocolError::InvalidEnum {
                field: "reconcile.resolved_outcome",
                value: outcome_raw,
            })?;
        let output_digest = r.read_array::<64>()?;
        let effect_digest = if r.remaining() == 0 {
            None
        } else {
            let tag = r.read_u8()?;
            if tag != 1 {
                return Err(ProtocolError::NonZeroReserved);
            }
            Some(r.read_array::<64>()?)
        };
        r.finish()?;
        Self::new(
            common,
            auth_receipt_id,
            attempt_id,
            executor_id,
            resolved_outcome,
            output_digest,
            effect_digest,
        )
    }

    pub fn encode(&self, w: &mut Writer) {
        self.common.encode(w);
        self.auth_receipt_id.encode(w);
        self.attempt_id.encode(w);
        self.executor_id.encode(w);
        w.write_u8(self.resolved_outcome as u8);
        w.write_bytes(&self.output_digest);
        if let Some(eff) = &self.effect_digest {
            w.write_u8(1);
            w.write_bytes(eff);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }
}

/// Parsed outer signed log record envelope:
/// - Domains `6, 7, 8, 14, 20`: `domain:u8 | Signed(gw_suite, domain, body)`
/// - Domain `21` (`Observations`): `21:u8 | Signed(gw_suite, 21, body) | openings:blob`, where
///   the record hash covers everything before `openings` (`Spec 0038 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRecord {
    pub domain: RecordDomain,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
    pub openings: Option<Vec<u8>>,
    pub signed_prefix_len: usize,
    pub raw: Vec<u8>,
}

impl ParsedRecord {
    /// Byte slice hashed under `DomainId::RecordDigest` (entire record for domains `6..=20`,
    /// everything preceding `openings:blob` for `RecordDomain::Observations`).
    pub fn hash_input(&self) -> &[u8] {
        &self.raw[..self.signed_prefix_len]
    }

    /// Parse header and body blob without yet knowing signer suite; validates exact trailing
    /// signature length (and optional `openings` blob) once the caller resolves the signer key.
    pub fn peek_header(bytes: &[u8]) -> Result<(RecordDomain, Vec<u8>, &[u8]), ProtocolError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "record",
                len: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        let d_raw = r.read_u8()?;
        let domain = RecordDomain::from_u8(d_raw).ok_or(ProtocolError::InvalidEnum {
            field: "record.domain",
            value: d_raw,
        })?;
        let body = r.read_blob(MAX_RECORD_BYTES, "record.body")?.to_vec();
        let sig = &bytes[r.position()..];
        Ok((domain, body, sig))
    }

    /// Extract `signer_kid` and `common` from the body (all record kinds begin with `RecordCommon`).
    pub fn peek_common(body: &[u8]) -> Result<RecordCommon, ProtocolError> {
        let mut r = Reader::new(body);
        RecordCommon::decode(&mut r)
    }

    pub fn encode_raw(
        domain: RecordDomain,
        body: &[u8],
        signature: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        if domain == RecordDomain::Observations {
            return Err(ProtocolError::InvalidEnvelope(
                "Observations records must use encode_observations_raw with openings",
            ));
        }
        let mut w = Writer::with_capacity(1 + 4 + body.len() + signature.len());
        w.write_u8(domain as u8);
        w.write_blob(body);
        w.write_bytes(signature);
        let out = w.into_bytes();
        if out.len() > MAX_RECORD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "record",
                len: out.len(),
            });
        }
        Ok(out)
    }

    /// Encode a `RecordDomain::Observations` record (`21:u8 | blob(body) | sig | blob(openings)`),
    /// returning `(raw_record, signed_prefix_len)` and enforcing `<= MAX_RECORD_BYTES`.
    pub fn encode_observations_raw(
        body: &[u8],
        signature: &[u8],
        openings: &[u8],
    ) -> Result<(Vec<u8>, usize), ProtocolError> {
        let prefix_len = 1usize
            .checked_add(4)
            .and_then(|n| n.checked_add(body.len()))
            .and_then(|n| n.checked_add(signature.len()))
            .ok_or(ProtocolError::LengthOverflow)?;
        let total_len = prefix_len
            .checked_add(4)
            .and_then(|n| n.checked_add(openings.len()))
            .ok_or(ProtocolError::LengthOverflow)?;
        if total_len > MAX_RECORD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "record",
                len: total_len,
            });
        }
        let mut w = Writer::with_capacity(total_len);
        w.write_u8(RecordDomain::Observations as u8);
        w.write_blob(body);
        w.write_bytes(signature);
        debug_assert_eq!(w.as_bytes().len(), prefix_len);
        w.write_blob(openings);
        Ok((w.into_bytes(), prefix_len))
    }

    /// Verify exact signature length (and `openings` blob for `Observations`) for `suite`.
    pub fn finish_with_suite(bytes: &[u8], suite: SuiteId) -> Result<Self, ProtocolError> {
        let (domain, body, tail) = Self::peek_header(bytes)?;
        let tail_offset = bytes.len() - tail.len();
        let mut sr = Reader::new(tail);
        let parsed_sig =
            sr.read_signature_for_suite(suite)
                .map_err(|_| ProtocolError::LengthOutOfBounds {
                    field: "record.signature",
                    len: tail.len(),
                })?;
        let signed_prefix_len = tail_offset + sr.position();
        let openings = if domain == RecordDomain::Observations {
            Some(sr.read_blob(MAX_RECORD_BYTES, "record.openings")?.to_vec())
        } else {
            None
        };
        sr.finish().map_err(|_| ProtocolError::LengthOutOfBounds {
            field: "record.signature",
            len: tail.len(),
        })?;
        Ok(Self {
            domain,
            body,
            signature: parsed_sig,
            openings,
            signed_prefix_len,
            raw: bytes.to_vec(),
        })
    }
}

/// Canonical digest slot validation helper using an explicit `HashAlgId`.
pub fn parse_digest_slot(
    alg: HashAlgId,
    raw: [u8; 64],
) -> Result<CanonicalDigest64, ProtocolError> {
    CanonicalDigest64::from_slot(alg, raw).ok_or(ProtocolError::InvalidPadding)
}

/// Parse the single canonical operator checkpoint line emitted by the gateway.
pub fn parse_checkpoint_anchor(raw: &[u8]) -> Result<(u64, [u8; 64]), ProtocolError> {
    let invalid = || ProtocolError::InvalidEnvelope("invalid checkpoint anchor");
    let line = core::str::from_utf8(raw)
        .map_err(|_| invalid())?
        .strip_suffix('\n')
        .ok_or_else(invalid)?;
    let (index, hash) = line.split_once(' ').ok_or_else(invalid)?;
    if index.starts_with('0') || !index.bytes().all(|b| b.is_ascii_digit()) || hash.len() != 128 {
        return Err(invalid());
    }
    let index = index.parse::<u64>().map_err(|_| invalid())?;
    let digest = parse_lower_hex(hash)?.try_into().map_err(|_| invalid())?;
    Ok((index, digest))
}

/// Strict lowercase ASCII hex decoder (rejects uppercase, non-ASCII, odd lengths without panicking).
pub fn parse_lower_hex(s: &str) -> Result<Vec<u8>, ProtocolError> {
    if !s.is_ascii() {
        return Err(ProtocolError::InvalidEnvelope("hex string must be ASCII"));
    }
    let (pairs, remainder) = s.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(ProtocolError::InvalidEnvelope(
            "hex string must have even length",
        ));
    }
    let hex_val = |b: u8| -> Result<u8, ProtocolError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(ProtocolError::InvalidEnvelope("invalid lowercase hex byte")),
        }
    };
    let mut out = Vec::with_capacity(pairs.len());
    for &[high, low] in pairs {
        out.push((hex_val(high)? << 4) | hex_val(low)?);
    }
    Ok(out)
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 * bytes.len());
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 15)] as char);
    }
    out
}

/// Fail-closed short-ID prefix lookup error (`Spec 0029 §4.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdPrefixError {
    InvalidFormat,
    NotFound,
    Ambiguous {
        prefix: String,
        matches: Vec<ObjectId>,
    },
}

impl core::fmt::Display for IdPrefixError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidFormat => {
                f.write_str("identifier must be 4 to 32 lowercase hexadecimal characters")
            }
            Self::NotFound => f.write_str("no matching identifier found"),
            Self::Ambiguous { prefix, matches } => {
                let rendered: Vec<String> =
                    matches.iter().map(|id| to_hex(id.as_bytes())).collect();
                write!(
                    f,
                    "ambiguous identifier prefix '{prefix}' matches {} items: {}",
                    matches.len(),
                    rendered.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for IdPrefixError {}

/// Resolve a full 32-hex ID or a `4..=31`-hex prefix against `candidates` (`Spec 0029 §4.4`).
pub fn resolve_hex_id_prefix(
    raw: &str,
    candidates: &[ObjectId],
) -> Result<ObjectId, IdPrefixError> {
    if raw.len() < 4
        || raw.len() > 32
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(IdPrefixError::InvalidFormat);
    }
    if raw.len() == 32 {
        let bytes = parse_lower_hex(raw).map_err(|_| IdPrefixError::InvalidFormat)?;
        let arr: [u8; 16] = bytes.try_into().map_err(|_| IdPrefixError::InvalidFormat)?;
        let id = ObjectId::from_bytes(arr).map_err(|_| IdPrefixError::InvalidFormat)?;
        return candidates
            .iter()
            .copied()
            .find(|&c| c == id)
            .ok_or(IdPrefixError::NotFound);
    }
    let mut matches: Vec<ObjectId> = candidates
        .iter()
        .copied()
        .filter(|id| to_hex(id.as_bytes()).starts_with(raw))
        .collect();
    matches.sort_by_key(|id| *id.as_bytes());
    matches.dedup();
    match matches.len() {
        0 => Err(IdPrefixError::NotFound),
        1 => Ok(matches[0]),
        _ => Err(IdPrefixError::Ambiguous {
            prefix: raw.to_owned(),
            matches,
        }),
    }
}

// --- Schema 3 observation log records (`Spec 0038 §3.3`) ---

/// Observation batch flag: session opened a fast observation log (`Spec 0038 §3.3`).
pub const OBSERVATION_FLAG_OPENED: u8 = 1;
/// Observation batch flag: session closed its observation log (`Spec 0038 §3.3`).
pub const OBSERVATION_FLAG_CLOSED: u8 = 2;
/// Observation batch flag: gateway-only recovery record after an unclean stop (`Spec 0038 §3.3`).
pub const OBSERVATION_FLAG_RECOVERED: u8 = 4;
/// Union of all defined observation batch flags.
pub const OBSERVATION_FLAGS_KNOWN: u8 =
    OBSERVATION_FLAG_OPENED | OBSERVATION_FLAG_CLOSED | OBSERVATION_FLAG_RECOVERED;

const OBSERVATION_REQUEST_TAG: u8 = 1;
const OBSERVATION_RESULT_TAG: u8 = 2;
const OBSERVATION_WITHHELD_TAG: u8 = 0;

/// Canonical salted observation request opening:
/// `Request = 1:u8 | salt:b32 | issued_at:time | call:blob(Call)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationRequest {
    salt: [u8; 32],
    issued_at: u64,
    call: TypedToolCall,
    call_bytes: Vec<u8>,
}

impl ObservationRequest {
    pub fn new(salt: [u8; 32], issued_at: u64, call: TypedToolCall) -> Result<Self, ProtocolError> {
        if salt == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        let call_bytes = call.to_bytes();
        if call_bytes.len() > MAX_CALL_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observation.request.call",
                len: call_bytes.len(),
            });
        }
        Ok(Self {
            salt,
            issued_at,
            call,
            call_bytes,
        })
    }

    pub const fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub const fn call(&self) -> &TypedToolCall {
        &self.call
    }

    pub fn call_bytes(&self) -> &[u8] {
        &self.call_bytes
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(OBSERVATION_REQUEST_TAG);
        w.write_bytes(&self.salt);
        w.write_u64(self.issued_at);
        w.write_blob(&self.call_bytes);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(1 + 32 + 8 + 4 + self.call_bytes.len());
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let tag = r.read_u8()?;
        if tag != OBSERVATION_REQUEST_TAG {
            return Err(ProtocolError::InvalidEnum {
                field: "observation.request.tag",
                value: tag,
            });
        }
        Self::decode_after_tag(r)
    }

    fn decode_after_tag(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let salt = r.read_array::<32>()?;
        let issued_at = r.read_u64()?;
        let raw_call = r.read_blob(MAX_CALL_BYTES, "observation.request.call")?;
        let call = TypedToolCall::decode_exact(raw_call)?;
        if salt == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        Ok(Self {
            salt,
            issued_at,
            call,
            call_bytes: raw_call.to_vec(),
        })
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let req = Self::decode(&mut r)?;
        r.finish()?;
        Ok(req)
    }
}

/// Canonical salted observation result opening:
/// `Result = 2:u8 | salt:b32 | decided_at:time | outcome:u8 | output_digest:b64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationResult {
    salt: [u8; 32],
    decided_at: u64,
    outcome: ExecOutcome,
    output_digest: [u8; 64],
}

impl ObservationResult {
    pub const WIRE_BYTES: usize = 1 + 32 + 8 + 1 + 64;

    pub fn new(
        salt: [u8; 32],
        decided_at: u64,
        outcome: ExecOutcome,
        output_digest: [u8; 64],
    ) -> Result<Self, ProtocolError> {
        if salt == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        if !matches!(outcome, ExecOutcome::Succeeded | ExecOutcome::Failed) {
            return Err(ProtocolError::InvalidPolicy(
                "observation result outcome must be Succeeded or Failed",
            ));
        }
        if outcome == ExecOutcome::Failed && output_digest != [0u8; 64] {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            salt,
            decided_at,
            outcome,
            output_digest,
        })
    }

    pub const fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    pub const fn decided_at(&self) -> u64 {
        self.decided_at
    }

    pub const fn outcome(&self) -> ExecOutcome {
        self.outcome
    }

    pub const fn output_digest(&self) -> &[u8; 64] {
        &self.output_digest
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(OBSERVATION_RESULT_TAG);
        w.write_bytes(&self.salt);
        w.write_u64(self.decided_at);
        w.write_u8(self.outcome as u8);
        w.write_bytes(&self.output_digest);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(Self::WIRE_BYTES);
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let tag = r.read_u8()?;
        if tag != OBSERVATION_RESULT_TAG {
            return Err(ProtocolError::InvalidEnum {
                field: "observation.result.tag",
                value: tag,
            });
        }
        let salt = r.read_array::<32>()?;
        let decided_at = r.read_u64()?;
        let out_raw = r.read_u8()?;
        let outcome = ExecOutcome::from_u8(out_raw).ok_or(ProtocolError::InvalidEnum {
            field: "observation.result.outcome",
            value: out_raw,
        })?;
        let output_digest = r.read_array::<64>()?;
        Self::new(salt, decided_at, outcome, output_digest)
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let res = Self::decode(&mut r)?;
        r.finish()?;
        Ok(res)
    }
}

/// One readable `(Request, Result)` pair inside `Observations` `openings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationOpening {
    request: ObservationRequest,
    result: ObservationResult,
}

impl ObservationOpening {
    pub const fn new(request: ObservationRequest, result: ObservationResult) -> Self {
        Self { request, result }
    }

    pub const fn request(&self) -> &ObservationRequest {
        &self.request
    }

    pub const fn result(&self) -> &ObservationResult {
        &self.result
    }

    pub fn encode(&self, w: &mut Writer) {
        self.request.encode(w);
        self.result.encode(w);
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let request = ObservationRequest::decode(r)?;
        let result = ObservationResult::decode(r)?;
        Ok(Self { request, result })
    }
}

/// One opening slot inside a Spec 0027 redacted `Observations` record (`0:u8` when withheld).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactedObservationSlot {
    Disclosed(Box<ObservationOpening>),
    Withheld,
}

/// Encode unredacted `openings = (Request | Result) * count`.
pub fn encode_observation_openings(openings: &[ObservationOpening]) -> Vec<u8> {
    let mut w = Writer::new();
    for entry in openings {
        entry.encode(&mut w);
    }
    w.into_bytes()
}

/// Decode unredacted `openings` requiring all `count` openings to be present (ordinary verification).
pub fn decode_observation_openings(
    bytes: &[u8],
    count: usize,
) -> Result<Vec<ObservationOpening>, ProtocolError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        out.push(ObservationOpening::decode(&mut r)?);
    }
    r.finish()?;
    Ok(out)
}

/// Encode redacted `openings`, writing `0:u8` for each withheld entry so zero sensitive bytes remain.
pub fn encode_redacted_observation_openings(slots: &[RedactedObservationSlot]) -> Vec<u8> {
    let mut w = Writer::new();
    for slot in slots {
        match slot {
            RedactedObservationSlot::Disclosed(entry) => entry.encode(&mut w),
            RedactedObservationSlot::Withheld => w.write_u8(OBSERVATION_WITHHELD_TAG),
        }
    }
    w.into_bytes()
}

/// Decode `openings` for Spec 0027 redacted verification, distinguishing disclosed entries from `0:u8` withheld markers.
pub fn decode_redacted_observation_openings(
    bytes: &[u8],
    count: usize,
) -> Result<Vec<RedactedObservationSlot>, ProtocolError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let tag = r.read_u8()?;
        match tag {
            OBSERVATION_WITHHELD_TAG => out.push(RedactedObservationSlot::Withheld),
            OBSERVATION_REQUEST_TAG => {
                let request = ObservationRequest::decode_after_tag(&mut r)?;
                let result = ObservationResult::decode(&mut r)?;
                out.push(RedactedObservationSlot::Disclosed(Box::new(
                    ObservationOpening { request, result },
                )));
            }
            other => {
                return Err(ProtocolError::InvalidEnum {
                    field: "observation.opening.tag",
                    value: other,
                });
            }
        }
    }
    r.finish()?;
    Ok(out)
}

/// Parameters for constructing a validated [`ObservationBatch`].
#[derive(Debug, Clone)]
pub struct ObservationBatchParams {
    pub deployment: Deployment,
    pub policy_digest: [u8; 64],
    pub chain_digest: [u8; 64],
    pub leaf_kid: [u8; 32],
    pub batch_id: ObjectId,
    pub first_seq: u64,
    pub flags: u8,
    pub request_digests: Vec<[u8; 64]>,
}

/// Leaf-signed observation batch header (`DomainId::ObservationPoP = 22`, `Spec 0038 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationBatch {
    deployment: Deployment,
    policy_digest: [u8; 64],
    chain_digest: [u8; 64],
    leaf_kid: [u8; 32],
    batch_id: ObjectId,
    first_seq: u64,
    flags: u8,
    request_digests: Vec<[u8; 64]>,
}

impl ObservationBatch {
    pub fn new(params: ObservationBatchParams) -> Result<Self, ProtocolError> {
        if (params.flags & !OBSERVATION_FLAGS_KNOWN) != 0 {
            return Err(ProtocolError::NonZeroReserved);
        }
        if params.leaf_kid == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        if params.first_seq == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "observation batch first_seq must be >= 1",
            ));
        }
        let count = params.request_digests.len();
        if count > usize::from(u16::MAX) {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observation.batch.count",
                len: count,
            });
        }
        if count == 0 && params.flags == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "empty observation batch requires opened, closed, or recovered flag",
            ));
        }
        if count > 0 && params.first_seq.checked_add((count - 1) as u64).is_none() {
            return Err(ProtocolError::LengthOverflow);
        }
        Ok(Self {
            deployment: params.deployment,
            policy_digest: params.policy_digest,
            chain_digest: params.chain_digest,
            leaf_kid: params.leaf_kid,
            batch_id: params.batch_id,
            first_seq: params.first_seq,
            flags: params.flags,
            request_digests: params.request_digests,
        })
    }

    pub const fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn policy_digest(&self) -> &[u8; 64] {
        &self.policy_digest
    }
    pub const fn chain_digest(&self) -> &[u8; 64] {
        &self.chain_digest
    }
    pub const fn leaf_kid(&self) -> &[u8; 32] {
        &self.leaf_kid
    }
    pub const fn batch_id(&self) -> ObjectId {
        self.batch_id
    }
    pub const fn first_seq(&self) -> u64 {
        self.first_seq
    }
    pub const fn flags(&self) -> u8 {
        self.flags
    }
    pub const fn is_opened(&self) -> bool {
        (self.flags & OBSERVATION_FLAG_OPENED) != 0
    }
    pub const fn is_closed(&self) -> bool {
        (self.flags & OBSERVATION_FLAG_CLOSED) != 0
    }
    pub const fn is_recovered(&self) -> bool {
        (self.flags & OBSERVATION_FLAG_RECOVERED) != 0
    }
    pub fn count(&self) -> usize {
        self.request_digests.len()
    }
    pub fn request_digests(&self) -> &[[u8; 64]] {
        &self.request_digests
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(PROTOCOL_VERSION);
        self.deployment.encode(w);
        w.write_bytes(&self.policy_digest);
        w.write_bytes(&self.chain_digest);
        w.write_bytes(&self.leaf_kid);
        self.batch_id.encode(w);
        w.write_u64(self.first_seq);
        w.write_u8(self.flags);
        w.write_u16(self.request_digests.len() as u16);
        for d in &self.request_digests {
            w.write_bytes(d);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(256 + self.request_digests.len() * 64);
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        r.read_version()?;
        let deployment = Deployment::decode(&mut r)?;
        let policy_digest = r.read_array::<64>()?;
        let chain_digest = r.read_array::<64>()?;
        let leaf_kid = r.read_array::<32>()?;
        let batch_id = ObjectId::decode(&mut r)?;
        let first_seq = r.read_u64()?;
        let flags = r.read_u8()?;
        let count = r.read_u16()? as usize;
        if count.saturating_mul(64) > MAX_RECORD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observation.batch.count",
                len: count,
            });
        }
        let mut request_digests = Vec::with_capacity(count);
        for _ in 0..count {
            request_digests.push(r.read_array::<64>()?);
        }
        r.finish()?;
        Self::new(ObservationBatchParams {
            deployment,
            policy_digest,
            chain_digest,
            leaf_kid,
            batch_id,
            first_seq,
            flags,
            request_digests,
        })
    }
}

/// Parameters for constructing a validated [`ObservationsRecordBody`].
#[derive(Debug, Clone)]
pub struct ObservationsRecordParams {
    pub common: RecordCommon,
    pub chain_bytes: Vec<u8>,
    pub batch_bytes: Vec<u8>,
    pub leaf_signature: Vec<u8>,
    pub result_digests: Vec<[u8; 64]>,
    pub backend: BackendId,
}

/// Gateway-signed observation log record body (`DomainId::Observations = 21`, `Spec 0038 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationsRecordBody {
    common: RecordCommon,
    chain_bytes: Vec<u8>,
    batch_bytes: Vec<u8>,
    batch: ObservationBatch,
    leaf_signature: Vec<u8>,
    result_digests: Vec<[u8; 64]>,
    backend: BackendId,
}

impl ObservationsRecordBody {
    pub fn new(params: ObservationsRecordParams) -> Result<Self, ProtocolError> {
        if params.chain_bytes.len() > MAX_CHAIN_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observations.chain",
                len: params.chain_bytes.len(),
            });
        }
        if params.batch_bytes.len() > MAX_RECORD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observations.batch",
                len: params.batch_bytes.len(),
            });
        }
        let _ = crate::DelegationChain::decode_exact(&params.chain_bytes)?;
        let batch = ObservationBatch::decode_exact(&params.batch_bytes)?;
        if batch.deployment() != &params.common.deployment {
            return Err(ProtocolError::InvalidPolicy(
                "observation batch deployment disagrees with record header",
            ));
        }
        if batch.policy_digest() != &params.common.policy_digest {
            return Err(ProtocolError::InvalidPolicy(
                "observation batch policy_digest disagrees with record header",
            ));
        }
        if params.result_digests.len() != batch.count() {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observations.result_digests",
                len: params.result_digests.len(),
            });
        }
        if batch.is_recovered() {
            if !params.leaf_signature.is_empty() {
                return Err(ProtocolError::InvalidPolicy(
                    "recovered observation batch must have an empty leaf_signature",
                ));
            }
        } else if params.leaf_signature.is_empty() {
            return Err(ProtocolError::InvalidPolicy(
                "non-recovered observation batch requires a leaf_signature",
            ));
        }
        Ok(Self {
            common: params.common,
            chain_bytes: params.chain_bytes,
            batch_bytes: params.batch_bytes,
            batch,
            leaf_signature: params.leaf_signature,
            result_digests: params.result_digests,
            backend: params.backend,
        })
    }

    pub const fn common(&self) -> &RecordCommon {
        &self.common
    }
    pub fn chain_bytes(&self) -> &[u8] {
        &self.chain_bytes
    }
    pub fn batch_bytes(&self) -> &[u8] {
        &self.batch_bytes
    }
    pub const fn batch(&self) -> &ObservationBatch {
        &self.batch
    }
    pub fn leaf_signature(&self) -> &[u8] {
        &self.leaf_signature
    }
    pub fn result_digests(&self) -> &[[u8; 64]] {
        &self.result_digests
    }
    pub const fn backend(&self) -> BackendId {
        self.backend
    }

    pub fn encode(&self, w: &mut Writer) {
        self.common.encode(w);
        w.write_blob(&self.chain_bytes);
        w.write_blob(&self.batch_bytes);
        w.write_blob(&self.leaf_signature);
        for d in &self.result_digests {
            w.write_bytes(d);
        }
        w.write_u8(self.backend as u8);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(
            256 + self.chain_bytes.len()
                + self.batch_bytes.len()
                + self.leaf_signature.len()
                + self.result_digests.len() * 64,
        );
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let common = RecordCommon::decode(&mut r)?;
        let chain_bytes = r.read_blob(MAX_CHAIN_BYTES, "observations.chain")?.to_vec();
        let batch_bytes = r
            .read_blob(MAX_RECORD_BYTES, "observations.batch")?
            .to_vec();
        let batch = ObservationBatch::decode_exact(&batch_bytes)?;
        let leaf_signature = r
            .read_blob(MAX_RECORD_BYTES, "observations.leaf_signature")?
            .to_vec();
        let count = batch.count();
        let mut result_digests = Vec::with_capacity(count);
        for _ in 0..count {
            result_digests.push(r.read_array::<64>()?);
        }
        let backend_raw = r.read_u8()?;
        let backend = BackendId::from_u8(backend_raw).ok_or(ProtocolError::InvalidEnum {
            field: "observations.backend",
            value: backend_raw,
        })?;
        r.finish()?;
        Self::new(ObservationsRecordParams {
            common,
            chain_bytes,
            batch_bytes,
            leaf_signature,
            result_digests,
            backend,
        })
    }
}
