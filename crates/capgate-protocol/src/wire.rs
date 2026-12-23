//! CPGE transport envelope and validated fixed-layout v1 evaluator frames (§4.B).
//!
//! Fields of `EvaluateActionRequestV1` and `RevokeRequestV1` are private so callers cannot
//! construct structurally invalid frames that bypass decoding checks.

use crate::{
    ACTION_BYTES, ACTION_V2_BYTES, CanonicalDigest64, DECISION_BYTES, DecisionKind,
    ENVELOPE_HEADER_BYTES, EnvelopeKind, HashAlgId, KNOWN_CAPS_MASK, MAX_HOP_EXCLUDES, MAX_HOPS,
    MAX_PAYLOAD_BYTES, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, PROTOCOL_VERSION, ProtocolError,
    REVOKE_BYTES, Reader, ReasonCode, ResourceScope, SCOPE_BYTES, Writer,
    codec::{MatchMode, ScopeKind, validate_canonical_excludes},
};

pub const CPGE_MAGIC: &[u8; 4] = b"CPGE";
pub const CPGA_MAGIC: &[u8; 4] = b"CPGA";
pub const CPG2_MAGIC: &[u8; 4] = b"CPG2";
pub const CPGR_MAGIC: &[u8; 4] = b"CPGR";
pub const CPGD_MAGIC: &[u8; 4] = b"CPGD";

/// Parsed 12-byte CPGE header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub kind: EnvelopeKind,
    pub payload_len: usize,
}

impl EnvelopeHeader {
    pub fn decode(bytes: &[u8; ENVELOPE_HEADER_BYTES]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        if &r.read_array::<4>()? != CPGE_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        r.read_version()?;
        let kind_raw = r.read_u8()?;
        let kind = EnvelopeKind::from_u8(kind_raw).ok_or(ProtocolError::InvalidEnum {
            field: "envelope.kind",
            value: kind_raw,
        })?;
        r.read_zeros(1)?;
        let payload_len = r.read_u32()? as usize;
        if payload_len == 0 || payload_len > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::InvalidEnvelope(
                "payload length out of bounds",
            ));
        }
        if let Some(expected_len) = kind.fixed_payload_len()
            && payload_len != expected_len
        {
            return Err(ProtocolError::InvalidEnvelope(
                "payload length does not match kind",
            ));
        }
        Ok(Self { kind, payload_len })
    }

    pub fn encode(&self) -> [u8; ENVELOPE_HEADER_BYTES] {
        let mut out = [0u8; ENVELOPE_HEADER_BYTES];
        out[0..4].copy_from_slice(CPGE_MAGIC);
        out[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        out[6] = self.kind as u8;
        out[7] = 0;
        out[8..12].copy_from_slice(&(self.payload_len as u32).to_le_bytes());
        out
    }
}

/// Encode a CPGE message (`Header | payload`).
pub fn encode_envelope(kind: EnvelopeKind, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::InvalidEnvelope(
            "payload length out of bounds",
        ));
    }
    if let Some(expected_len) = kind.fixed_payload_len()
        && payload.len() != expected_len
    {
        return Err(ProtocolError::InvalidEnvelope("payload length mismatch"));
    }
    let header = EnvelopeHeader {
        kind,
        payload_len: payload.len(),
    };
    let mut out = Vec::with_capacity(ENVELOPE_HEADER_BYTES + payload.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    Ok(out)
}

fn encode_fixed_envelope<const N: usize>(kind: EnvelopeKind, payload: &[u8; N]) -> Vec<u8> {
    debug_assert_eq!(Some(N), kind.fixed_payload_len());
    let header = EnvelopeHeader {
        kind,
        payload_len: N,
    };
    let mut out = Vec::with_capacity(ENVELOPE_HEADER_BYTES + N);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    out
}

/// Decode a complete CPGE message with exact length and zero trailing bytes.
pub fn decode_envelope(bytes: &[u8]) -> Result<(EnvelopeKind, &[u8]), ProtocolError> {
    if bytes.len() < ENVELOPE_HEADER_BYTES {
        return Err(ProtocolError::Truncated);
    }
    let mut hdr = [0u8; ENVELOPE_HEADER_BYTES];
    hdr.copy_from_slice(&bytes[..ENVELOPE_HEADER_BYTES]);
    let header = EnvelopeHeader::decode(&hdr)?;
    let total = ENVELOPE_HEADER_BYTES
        .checked_add(header.payload_len)
        .ok_or(ProtocolError::LengthOverflow)?;
    if bytes.len() < total {
        return Err(ProtocolError::Truncated);
    }
    if bytes.len() > total {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok((header.kind, &bytes[ENVELOPE_HEADER_BYTES..]))
}

/// Validated inputs for constructing an [`EvaluateActionRequestV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRequestFields {
    pub hop_count: u8,
    pub hash_alg: HashAlgId,
    pub now_unix_s: u64,
    pub state_seq: u64,
    pub state_revoked: bool,
    pub action_seq: u64,
    pub requested_caps: u64,
    pub req_resource: ResourceScope,
    pub hop_caps: [u64; MAX_HOPS],
    pub hop_not_before: [u64; MAX_HOPS],
    pub hop_exp_s: [u64; MAX_HOPS],
    pub hop_scopes: [Option<ResourceScope>; MAX_HOPS],
    pub action_digest: CanonicalDigest64,
    pub chain_digest: CanonicalDigest64,
}

/// Canonical, structurally validated `EvaluateActionRequestV1` (1,584-byte payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluateActionRequestV1 {
    hop_count: u8,
    hash_alg: HashAlgId,
    now_unix_s: u64,
    state_seq: u64,
    state_revoked: bool,
    action_seq: u64,
    requested_caps: u64,
    req_resource: ResourceScope,
    hop_caps: [u64; MAX_HOPS],
    hop_not_before: [u64; MAX_HOPS],
    hop_exp_s: [u64; MAX_HOPS],
    hop_scopes: [Option<ResourceScope>; MAX_HOPS],
    action_digest: CanonicalDigest64,
    chain_digest: CanonicalDigest64,
}

impl EvaluateActionRequestV1 {
    /// Construct and validate an `EvaluateActionRequestV1` using the exact same checks as decoding.
    pub fn new(fields: ActionRequestFields) -> Result<Self, ProtocolError> {
        let active = fields.hop_count as usize;
        if active == 0 || active > MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop_count",
                len: active,
            });
        }
        if fields.requested_caps == 0 || (fields.requested_caps & !KNOWN_CAPS_MASK) != 0 {
            return Err(ProtocolError::InvalidMask);
        }
        if fields.req_resource.kind() != ScopeKind::FsPath
            || fields.req_resource.match_mode() != MatchMode::Exact
        {
            return Err(ProtocolError::InvalidScope(
                "v1 req_resource must be Exact FsPath",
            ));
        }
        validate_v1_hops(&fields, active)?;
        if fields.action_digest.algorithm() != fields.hash_alg
            || fields.chain_digest.algorithm() != fields.hash_alg
        {
            return Err(ProtocolError::InvalidPadding);
        }
        Ok(Self {
            hop_count: fields.hop_count,
            hash_alg: fields.hash_alg,
            now_unix_s: fields.now_unix_s,
            state_seq: fields.state_seq,
            state_revoked: fields.state_revoked,
            action_seq: fields.action_seq,
            requested_caps: fields.requested_caps,
            req_resource: fields.req_resource,
            hop_caps: fields.hop_caps,
            hop_not_before: fields.hop_not_before,
            hop_exp_s: fields.hop_exp_s,
            hop_scopes: fields.hop_scopes,
            action_digest: fields.action_digest,
            chain_digest: fields.chain_digest,
        })
    }

    pub const fn hop_count(&self) -> u8 {
        self.hop_count
    }
    pub const fn hash_alg(&self) -> HashAlgId {
        self.hash_alg
    }
    pub const fn now_unix_s(&self) -> u64 {
        self.now_unix_s
    }
    pub const fn state_seq(&self) -> u64 {
        self.state_seq
    }
    pub const fn state_revoked(&self) -> bool {
        self.state_revoked
    }
    pub const fn action_seq(&self) -> u64 {
        self.action_seq
    }
    pub const fn requested_caps(&self) -> u64 {
        self.requested_caps
    }
    pub const fn req_resource(&self) -> &ResourceScope {
        &self.req_resource
    }
    pub const fn hop_caps(&self) -> &[u64; MAX_HOPS] {
        &self.hop_caps
    }
    pub const fn hop_not_before(&self) -> &[u64; MAX_HOPS] {
        &self.hop_not_before
    }
    pub const fn hop_exp_s(&self) -> &[u64; MAX_HOPS] {
        &self.hop_exp_s
    }
    pub const fn hop_scopes(&self) -> &[Option<ResourceScope>; MAX_HOPS] {
        &self.hop_scopes
    }
    pub const fn action_digest(&self) -> CanonicalDigest64 {
        self.action_digest
    }
    pub const fn chain_digest(&self) -> CanonicalDigest64 {
        self.chain_digest
    }

    pub fn decode_exact(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != ACTION_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "EvaluateActionRequestV1",
                len: payload.len(),
            });
        }
        let mut r = Reader::new(payload);
        if &r.read_array::<4>()? != CPGA_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        r.read_version()?;
        let hop_count = r.read_u8()?;
        if hop_count == 0 || hop_count as usize > MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop_count",
                len: hop_count as usize,
            });
        }
        let alg_raw = r.read_u8()?;
        let hash_alg = HashAlgId::from_u8(alg_raw).ok_or(ProtocolError::InvalidEnum {
            field: "hash_alg",
            value: alg_raw,
        })?;
        let now_unix_s = r.read_u64()?;
        let state_seq = r.read_u64()?;
        let state_revoked = r.read_bool()?;
        r.read_zeros(7)?;
        let action_seq = r.read_u64()?;
        let requested_caps = r.read_u64()?;
        let req_resource = ResourceScope::decode(&mut r)?;

        let active = hop_count as usize;
        let mut hop_caps = [0u64; MAX_HOPS];
        for slot in &mut hop_caps {
            *slot = r.read_u64()?;
        }
        let mut hop_not_before = [0u64; MAX_HOPS];
        for slot in &mut hop_not_before {
            *slot = r.read_u64()?;
        }
        let mut hop_exp_s = [0u64; MAX_HOPS];
        for slot in &mut hop_exp_s {
            *slot = r.read_u64()?;
        }
        let mut hop_scopes: [Option<ResourceScope>; MAX_HOPS] = core::array::from_fn(|_| None);
        for (i, slot) in hop_scopes.iter_mut().enumerate() {
            if i < active {
                *slot = Some(ResourceScope::decode(&mut r)?);
            } else {
                r.read_zeros(SCOPE_BYTES)?;
            }
        }
        r.read_zeros(28)?;
        let action_digest = CanonicalDigest64::from_slot(hash_alg, r.read_array::<64>()?)
            .ok_or(ProtocolError::InvalidPadding)?;
        let chain_digest = CanonicalDigest64::from_slot(hash_alg, r.read_array::<64>()?)
            .ok_or(ProtocolError::InvalidPadding)?;
        r.finish()?;

        Self::new(ActionRequestFields {
            hop_count,
            hash_alg,
            now_unix_s,
            state_seq,
            state_revoked,
            action_seq,
            requested_caps,
            req_resource,
            hop_caps,
            hop_not_before,
            hop_exp_s,
            hop_scopes,
            action_digest,
            chain_digest,
        })
    }

    pub fn encode_payload(&self) -> [u8; ACTION_BYTES] {
        let mut w = Writer::with_capacity(ACTION_BYTES);
        w.write_bytes(CPGA_MAGIC);
        w.write_u16(PROTOCOL_VERSION);
        w.write_u8(self.hop_count);
        w.write_u8(self.hash_alg as u8);
        w.write_u64(self.now_unix_s);
        w.write_u64(self.state_seq);
        w.write_bool(self.state_revoked);
        w.write_zeros(7);
        w.write_u64(self.action_seq);
        w.write_u64(self.requested_caps);
        self.req_resource.encode(&mut w);
        for &c in &self.hop_caps {
            w.write_u64(c);
        }
        for &nb in &self.hop_not_before {
            w.write_u64(nb);
        }
        for &exp in &self.hop_exp_s {
            w.write_u64(exp);
        }
        for scope in &self.hop_scopes {
            match scope {
                Some(s) => s.encode(&mut w),
                None => w.write_zeros(SCOPE_BYTES),
            }
        }
        w.write_zeros(28);
        w.write_bytes(self.action_digest.as_bytes());
        w.write_bytes(self.chain_digest.as_bytes());
        let bytes = w.into_bytes();
        let mut out = [0u8; ACTION_BYTES];
        out.copy_from_slice(&bytes);
        out
    }

    pub fn encode_envelope(&self) -> Vec<u8> {
        encode_fixed_envelope(EnvelopeKind::EvaluateActionV1, &self.encode_payload())
    }
}

fn validate_v1_hops(fields: &ActionRequestFields, active: usize) -> Result<(), ProtocolError> {
    for i in 0..MAX_HOPS {
        if i < active {
            if fields.hop_caps[i] == 0 || (fields.hop_caps[i] & !KNOWN_CAPS_MASK) != 0 {
                return Err(ProtocolError::InvalidMask);
            }
            if fields.hop_exp_s[i] <= fields.hop_not_before[i] {
                return Err(ProtocolError::InvalidWindow);
            }
            let Some(s) = fields.hop_scopes[i] else {
                return Err(ProtocolError::InvalidScope("missing active hop scope"));
            };
            if s.kind() != ScopeKind::FsPath || !s.match_mode().is_v1_mode() {
                return Err(ProtocolError::InvalidScope(
                    "v1 hop scope must be Exact or PrefixSubtree FsPath",
                ));
            }
        } else if fields.hop_caps[i] != 0
            || fields.hop_not_before[i] != 0
            || fields.hop_exp_s[i] != 0
            || fields.hop_scopes[i].is_some()
        {
            return Err(ProtocolError::NonZeroReserved);
        }
    }
    Ok(())
}

/// Validated inputs for constructing an [`EvaluateActionRequestV2`] (`EnvelopeKind::EvaluateActionV2 = 6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRequestV2Fields {
    pub hop_count: u8,
    pub hash_alg: HashAlgId,
    pub req_namespace_id: u16,
    pub state_revoked: bool,
    pub now_unix_s: u64,
    pub state_seq: u64,
    pub action_seq: u64,
    pub requested_caps: u64,
    pub req_cost: [u64; MAX_QUOTA_SLOTS],
    pub req_resource: ResourceScope,
    pub hop_namespaces: [u16; MAX_HOPS],
    pub hop_caps: [u64; MAX_HOPS],
    pub hop_not_before: [u64; MAX_HOPS],
    pub hop_exp_s: [u64; MAX_HOPS],
    pub hop_includes: [Option<ResourceScope>; MAX_HOPS],
    pub hop_exclude_counts: [u8; MAX_HOPS],
    pub hop_excludes: [[Option<ResourceScope>; MAX_HOP_EXCLUDES]; MAX_HOPS],
    pub hop_quota_active: [[bool; MAX_QUOTA_SLOTS]; MAX_HOPS],
    pub hop_quota_per_call: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    pub hop_quota_total: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    pub hop_quota_used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    pub action_digest: CanonicalDigest64,
    pub chain_digest: CanonicalDigest64,
}

/// Canonical, structurally validated fixed-width `EvaluateActionRequestV2` (6,224-byte payload, Spec 0019 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluateActionRequestV2 {
    hop_count: u8,
    hash_alg: HashAlgId,
    req_namespace_id: u16,
    state_revoked: bool,
    now_unix_s: u64,
    state_seq: u64,
    action_seq: u64,
    requested_caps: u64,
    req_cost: [u64; MAX_QUOTA_SLOTS],
    req_resource: ResourceScope,
    hop_namespaces: [u16; MAX_HOPS],
    hop_caps: [u64; MAX_HOPS],
    hop_not_before: [u64; MAX_HOPS],
    hop_exp_s: [u64; MAX_HOPS],
    hop_includes: [Option<ResourceScope>; MAX_HOPS],
    hop_exclude_counts: [u8; MAX_HOPS],
    hop_excludes: [[Option<ResourceScope>; MAX_HOP_EXCLUDES]; MAX_HOPS],
    hop_quota_active: [[bool; MAX_QUOTA_SLOTS]; MAX_HOPS],
    hop_quota_per_call: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    hop_quota_total: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    hop_quota_used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    action_digest: CanonicalDigest64,
    chain_digest: CanonicalDigest64,
}

impl EvaluateActionRequestV2 {
    pub fn new(fields: ActionRequestV2Fields) -> Result<Self, ProtocolError> {
        let active = fields.hop_count as usize;
        if active == 0 || active > MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop_count",
                len: active,
            });
        }
        if fields.req_namespace_id == 0 {
            return Err(ProtocolError::InvalidPolicy("req_namespace_id must be > 0"));
        }
        if fields.requested_caps == 0
            || (fields.req_namespace_id == NAMESPACE_FILESYSTEM
                && (fields.requested_caps & !KNOWN_CAPS_MASK) != 0)
        {
            return Err(ProtocolError::InvalidMask);
        }
        if fields.req_resource.match_mode() != MatchMode::Exact
            || (fields.req_namespace_id == NAMESPACE_FILESYSTEM)
                != (fields.req_resource.kind() == ScopeKind::FsPath)
        {
            return Err(ProtocolError::InvalidScope(
                "req_resource must be Exact and match req_namespace_id scope kind",
            ));
        }
        validate_v2_hops(&fields, active)?;
        if fields.action_digest.algorithm() != fields.hash_alg
            || fields.chain_digest.algorithm() != fields.hash_alg
        {
            return Err(ProtocolError::InvalidPadding);
        }
        Ok(Self {
            hop_count: fields.hop_count,
            hash_alg: fields.hash_alg,
            req_namespace_id: fields.req_namespace_id,
            state_revoked: fields.state_revoked,
            now_unix_s: fields.now_unix_s,
            state_seq: fields.state_seq,
            action_seq: fields.action_seq,
            requested_caps: fields.requested_caps,
            req_cost: fields.req_cost,
            req_resource: fields.req_resource,
            hop_namespaces: fields.hop_namespaces,
            hop_caps: fields.hop_caps,
            hop_not_before: fields.hop_not_before,
            hop_exp_s: fields.hop_exp_s,
            hop_includes: fields.hop_includes,
            hop_exclude_counts: fields.hop_exclude_counts,
            hop_excludes: fields.hop_excludes,
            hop_quota_active: fields.hop_quota_active,
            hop_quota_per_call: fields.hop_quota_per_call,
            hop_quota_total: fields.hop_quota_total,
            hop_quota_used: fields.hop_quota_used,
            action_digest: fields.action_digest,
            chain_digest: fields.chain_digest,
        })
    }

    pub const fn hop_count(&self) -> u8 {
        self.hop_count
    }
    pub const fn hash_alg(&self) -> HashAlgId {
        self.hash_alg
    }
    pub const fn req_namespace_id(&self) -> u16 {
        self.req_namespace_id
    }
    pub const fn state_revoked(&self) -> bool {
        self.state_revoked
    }
    pub const fn now_unix_s(&self) -> u64 {
        self.now_unix_s
    }
    pub const fn state_seq(&self) -> u64 {
        self.state_seq
    }
    pub const fn action_seq(&self) -> u64 {
        self.action_seq
    }
    pub const fn requested_caps(&self) -> u64 {
        self.requested_caps
    }
    pub const fn req_cost(&self) -> &[u64; MAX_QUOTA_SLOTS] {
        &self.req_cost
    }
    pub const fn req_resource(&self) -> &ResourceScope {
        &self.req_resource
    }
    pub const fn hop_namespaces(&self) -> &[u16; MAX_HOPS] {
        &self.hop_namespaces
    }
    pub const fn hop_caps(&self) -> &[u64; MAX_HOPS] {
        &self.hop_caps
    }
    pub const fn hop_not_before(&self) -> &[u64; MAX_HOPS] {
        &self.hop_not_before
    }
    pub const fn hop_exp_s(&self) -> &[u64; MAX_HOPS] {
        &self.hop_exp_s
    }
    pub const fn hop_includes(&self) -> &[Option<ResourceScope>; MAX_HOPS] {
        &self.hop_includes
    }
    pub const fn hop_exclude_counts(&self) -> &[u8; MAX_HOPS] {
        &self.hop_exclude_counts
    }
    pub const fn hop_excludes(&self) -> &[[Option<ResourceScope>; MAX_HOP_EXCLUDES]; MAX_HOPS] {
        &self.hop_excludes
    }
    pub const fn hop_quota_active(&self) -> &[[bool; MAX_QUOTA_SLOTS]; MAX_HOPS] {
        &self.hop_quota_active
    }
    pub const fn hop_quota_per_call(&self) -> &[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS] {
        &self.hop_quota_per_call
    }
    pub const fn hop_quota_total(&self) -> &[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS] {
        &self.hop_quota_total
    }
    pub const fn hop_quota_used(&self) -> &[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS] {
        &self.hop_quota_used
    }
    pub const fn action_digest(&self) -> CanonicalDigest64 {
        self.action_digest
    }
    pub const fn chain_digest(&self) -> CanonicalDigest64 {
        self.chain_digest
    }

    fn decode_v2_header(r: &mut Reader<'_>) -> Result<(u8, HashAlgId, u16, bool), ProtocolError> {
        if &r.read_array::<4>()? != CPG2_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        r.read_version()?;
        let hop_count = r.read_u8()?;
        let active = hop_count as usize;
        if active == 0 || active > MAX_HOPS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop_count",
                len: active,
            });
        }
        let alg_raw = r.read_u8()?;
        let hash_alg = HashAlgId::from_u8(alg_raw).ok_or(ProtocolError::InvalidEnum {
            field: "hash_alg",
            value: alg_raw,
        })?;
        let req_namespace_id = r.read_u16()?;
        let state_revoked = r.read_bool()?;
        r.read_zeros(5)?;
        Ok((hop_count, hash_alg, req_namespace_id, state_revoked))
    }

    pub fn decode_exact(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != ACTION_V2_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "EvaluateActionRequestV2",
                len: payload.len(),
            });
        }
        let mut r = Reader::new(payload);
        let (hop_count, hash_alg, req_namespace_id, state_revoked) =
            Self::decode_v2_header(&mut r)?;
        let now_unix_s = r.read_u64()?;
        let state_seq = r.read_u64()?;
        let action_seq = r.read_u64()?;
        let requested_caps = r.read_u64()?;
        let req_cost = [r.read_u64()?, r.read_u64()?];
        let req_resource = ResourceScope::decode(&mut r)?;
        r.read_zeros(4)?;
        let hops = decode_v2_hop_arrays(&mut r, hop_count as usize)?;
        let quotas = decode_v2_quota_arrays(&mut r)?;
        let action_digest = CanonicalDigest64::from_slot(hash_alg, r.read_array::<64>()?)
            .ok_or(ProtocolError::InvalidPadding)?;
        let chain_digest = CanonicalDigest64::from_slot(hash_alg, r.read_array::<64>()?)
            .ok_or(ProtocolError::InvalidPadding)?;
        r.finish()?;
        Self::new(ActionRequestV2Fields {
            hop_count,
            hash_alg,
            req_namespace_id,
            state_revoked,
            now_unix_s,
            state_seq,
            action_seq,
            requested_caps,
            req_cost,
            req_resource,
            hop_namespaces: hops.namespaces,
            hop_caps: hops.caps,
            hop_not_before: hops.not_before,
            hop_exp_s: hops.exp_s,
            hop_includes: hops.includes,
            hop_exclude_counts: hops.exclude_counts,
            hop_excludes: hops.excludes,
            hop_quota_active: quotas.active,
            hop_quota_per_call: quotas.per_call,
            hop_quota_total: quotas.total,
            hop_quota_used: quotas.used,
            action_digest,
            chain_digest,
        })
    }

    pub fn encode_payload(&self) -> [u8; ACTION_V2_BYTES] {
        let mut w = Writer::with_capacity(ACTION_V2_BYTES);
        w.write_bytes(CPG2_MAGIC);
        w.write_u16(PROTOCOL_VERSION);
        w.write_u8(self.hop_count);
        w.write_u8(self.hash_alg as u8);
        w.write_u16(self.req_namespace_id);
        w.write_bool(self.state_revoked);
        w.write_zeros(5);
        w.write_u64(self.now_unix_s);
        w.write_u64(self.state_seq);
        w.write_u64(self.action_seq);
        w.write_u64(self.requested_caps);
        for &c in &self.req_cost {
            w.write_u64(c);
        }
        self.req_resource.encode(&mut w);
        w.write_zeros(4);
        self.encode_v2_hops(&mut w);
        self.encode_v2_quotas(&mut w);
        w.write_bytes(self.action_digest.as_bytes());
        w.write_bytes(self.chain_digest.as_bytes());
        let bytes = w.into_bytes();
        let mut out = [0u8; ACTION_V2_BYTES];
        out.copy_from_slice(&bytes);
        out
    }

    fn encode_v2_hops(&self, w: &mut Writer) {
        for &ns in &self.hop_namespaces {
            w.write_u16(ns);
        }
        for &c in &self.hop_caps {
            w.write_u64(c);
        }
        for &nb in &self.hop_not_before {
            w.write_u64(nb);
        }
        for &exp in &self.hop_exp_s {
            w.write_u64(exp);
        }
        for inc in &self.hop_includes {
            match inc {
                Some(s) => s.encode(w),
                None => w.write_zeros(SCOPE_BYTES),
            }
        }
        for &cnt in &self.hop_exclude_counts {
            w.write_u8(cnt);
        }
        for row in &self.hop_excludes {
            for ex in row {
                match ex {
                    Some(s) => s.encode(w),
                    None => w.write_zeros(SCOPE_BYTES),
                }
            }
        }
    }

    fn encode_v2_quotas(&self, w: &mut Writer) {
        for row in &self.hop_quota_active {
            for &act in row {
                w.write_bool(act);
            }
        }
        for row in &self.hop_quota_per_call {
            for &v in row {
                w.write_u64(v);
            }
        }
        for row in &self.hop_quota_total {
            for &v in row {
                w.write_u64(v);
            }
        }
        for row in &self.hop_quota_used {
            for &v in row {
                w.write_u64(v);
            }
        }
    }

    pub fn encode_envelope(&self) -> Vec<u8> {
        encode_fixed_envelope(EnvelopeKind::EvaluateActionV2, &self.encode_payload())
    }
}

struct DecodedV2Hops {
    namespaces: [u16; MAX_HOPS],
    caps: [u64; MAX_HOPS],
    not_before: [u64; MAX_HOPS],
    exp_s: [u64; MAX_HOPS],
    includes: [Option<ResourceScope>; MAX_HOPS],
    exclude_counts: [u8; MAX_HOPS],
    excludes: [[Option<ResourceScope>; MAX_HOP_EXCLUDES]; MAX_HOPS],
}

fn decode_v2_hop_arrays(r: &mut Reader<'_>, active: usize) -> Result<DecodedV2Hops, ProtocolError> {
    let mut namespaces = [0u16; MAX_HOPS];
    for slot in &mut namespaces {
        *slot = r.read_u16()?;
    }
    let mut caps = [0u64; MAX_HOPS];
    for slot in &mut caps {
        *slot = r.read_u64()?;
    }
    let mut not_before = [0u64; MAX_HOPS];
    for slot in &mut not_before {
        *slot = r.read_u64()?;
    }
    let mut exp_s = [0u64; MAX_HOPS];
    for slot in &mut exp_s {
        *slot = r.read_u64()?;
    }
    let mut includes: [Option<ResourceScope>; MAX_HOPS] = core::array::from_fn(|_| None);
    for (i, slot) in includes.iter_mut().enumerate() {
        if i < active {
            *slot = Some(ResourceScope::decode(r)?);
        } else {
            r.read_zeros(SCOPE_BYTES)?;
        }
    }
    let mut exclude_counts = [0u8; MAX_HOPS];
    for slot in &mut exclude_counts {
        *slot = r.read_u8()?;
    }
    let excludes = decode_v2_excludes(r, active, &exclude_counts)?;
    Ok(DecodedV2Hops {
        namespaces,
        caps,
        not_before,
        exp_s,
        includes,
        exclude_counts,
        excludes,
    })
}

fn decode_v2_excludes(
    r: &mut Reader<'_>,
    active: usize,
    exclude_counts: &[u8; MAX_HOPS],
) -> Result<[[Option<ResourceScope>; MAX_HOP_EXCLUDES]; MAX_HOPS], ProtocolError> {
    let mut excludes: [[Option<ResourceScope>; MAX_HOP_EXCLUDES]; MAX_HOPS] =
        core::array::from_fn(|_| core::array::from_fn(|_| None));
    for (i, row) in excludes.iter_mut().enumerate() {
        let ex_cnt = exclude_counts[i] as usize;
        if (i >= active && ex_cnt != 0) || ex_cnt > MAX_HOP_EXCLUDES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "hop_exclude_counts",
                len: ex_cnt,
            });
        }
        for (j, cell) in row.iter_mut().enumerate() {
            if i < active && j < ex_cnt {
                *cell = Some(ResourceScope::decode(r)?);
            } else {
                r.read_zeros(SCOPE_BYTES)?;
            }
        }
    }
    Ok(excludes)
}

struct DecodedV2Quotas {
    active: [[bool; MAX_QUOTA_SLOTS]; MAX_HOPS],
    per_call: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    total: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
}

fn decode_v2_quota_arrays(r: &mut Reader<'_>) -> Result<DecodedV2Quotas, ProtocolError> {
    let mut active = [[false; MAX_QUOTA_SLOTS]; MAX_HOPS];
    for row in &mut active {
        for cell in row {
            *cell = r.read_bool()?;
        }
    }
    let per_call = read_u64_quota_grid(r)?;
    let total = read_u64_quota_grid(r)?;
    let used = read_u64_quota_grid(r)?;
    Ok(DecodedV2Quotas {
        active,
        per_call,
        total,
        used,
    })
}

fn read_u64_quota_grid(
    r: &mut Reader<'_>,
) -> Result<[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS], ProtocolError> {
    let mut grid = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
    for row in &mut grid {
        for cell in row {
            *cell = r.read_u64()?;
        }
    }
    Ok(grid)
}

fn validate_v2_hops(fields: &ActionRequestV2Fields, active: usize) -> Result<(), ProtocolError> {
    for i in 0..MAX_HOPS {
        if i < active {
            validate_active_v2_hop(fields, i)?;
        } else {
            validate_inactive_v2_hop(fields, i)?;
        }
    }
    Ok(())
}

fn validate_active_v2_hop(fields: &ActionRequestV2Fields, i: usize) -> Result<(), ProtocolError> {
    let ns = fields.hop_namespaces[i];
    if ns == 0 {
        return Err(ProtocolError::InvalidPolicy("hop namespace_id must be > 0"));
    }
    if fields.hop_caps[i] == 0
        || (ns == NAMESPACE_FILESYSTEM && (fields.hop_caps[i] & !KNOWN_CAPS_MASK) != 0)
    {
        return Err(ProtocolError::InvalidMask);
    }
    if fields.hop_exp_s[i] <= fields.hop_not_before[i] {
        return Err(ProtocolError::InvalidWindow);
    }
    let Some(inc) = fields.hop_includes[i] else {
        return Err(ProtocolError::InvalidScope("missing active hop scope"));
    };
    if (ns == NAMESPACE_FILESYSTEM) != (inc.kind() == ScopeKind::FsPath) {
        return Err(ProtocolError::InvalidScope(
            "hop scope kind disagrees with hop namespace_id",
        ));
    }
    let ex_cnt = fields.hop_exclude_counts[i] as usize;
    if ex_cnt > MAX_HOP_EXCLUDES {
        return Err(ProtocolError::LengthOutOfBounds {
            field: "hop_exclude_counts",
            len: ex_cnt,
        });
    }
    let mut ex_vec = Vec::with_capacity(ex_cnt);
    for (j, cell) in fields.hop_excludes[i].iter().enumerate() {
        if j < ex_cnt {
            let Some(ex) = *cell else {
                return Err(ProtocolError::InvalidScope("missing active hop exclude"));
            };
            ex_vec.push(ex);
        } else if cell.is_some() {
            return Err(ProtocolError::NonZeroReserved);
        }
    }
    validate_canonical_excludes(&inc, &ex_vec)?;
    validate_v2_hop_quotas(fields, i)
}

fn validate_v2_hop_quotas(fields: &ActionRequestV2Fields, i: usize) -> Result<(), ProtocolError> {
    for s in 0..MAX_QUOTA_SLOTS {
        if fields.hop_quota_active[i][s] {
            let pc = fields.hop_quota_per_call[i][s];
            let tot = fields.hop_quota_total[i][s];
            if pc == 0 || pc > tot {
                return Err(ProtocolError::InvalidPolicy(
                    "quota requires 0 < max_per_call <= max_total",
                ));
            }
        } else if fields.hop_quota_per_call[i][s] != 0
            || fields.hop_quota_total[i][s] != 0
            || fields.hop_quota_used[i][s] != 0
        {
            return Err(ProtocolError::NonZeroReserved);
        }
    }
    Ok(())
}

fn validate_inactive_v2_hop(fields: &ActionRequestV2Fields, i: usize) -> Result<(), ProtocolError> {
    if fields.hop_namespaces[i] != 0
        || fields.hop_caps[i] != 0
        || fields.hop_not_before[i] != 0
        || fields.hop_exp_s[i] != 0
        || fields.hop_includes[i].is_some()
        || fields.hop_exclude_counts[i] != 0
        || fields.hop_excludes[i].iter().any(Option::is_some)
        || fields.hop_quota_active[i].iter().any(|&b| b)
        || fields.hop_quota_per_call[i].iter().any(|&v| v != 0)
        || fields.hop_quota_total[i].iter().any(|&v| v != 0)
        || fields.hop_quota_used[i].iter().any(|&v| v != 0)
    {
        return Err(ProtocolError::NonZeroReserved);
    }
    Ok(())
}

/// Canonical, structurally validated `RevokeRequestV1` (160-byte payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeRequestV1 {
    hash_alg: HashAlgId,
    state_revoked: bool,
    state_seq: u64,
    revoke_seq: u64,
    target_digest: CanonicalDigest64,
    chain_digest: CanonicalDigest64,
}

impl RevokeRequestV1 {
    pub fn new(
        hash_alg: HashAlgId,
        state_revoked: bool,
        state_seq: u64,
        revoke_seq: u64,
        target_digest: CanonicalDigest64,
        chain_digest: CanonicalDigest64,
    ) -> Result<Self, ProtocolError> {
        if state_seq != u64::from(state_revoked) {
            return Err(ProtocolError::InvalidPolicy(
                "revoke state_seq must equal state_revoked",
            ));
        }
        if revoke_seq != 1 {
            return Err(ProtocolError::InvalidPolicy("revoke_seq must be 1"));
        }
        if target_digest.algorithm() != hash_alg || chain_digest.algorithm() != hash_alg {
            return Err(ProtocolError::InvalidPadding);
        }
        Ok(Self {
            hash_alg,
            state_revoked,
            state_seq,
            revoke_seq,
            target_digest,
            chain_digest,
        })
    }

    pub const fn hash_alg(&self) -> HashAlgId {
        self.hash_alg
    }
    pub const fn state_revoked(&self) -> bool {
        self.state_revoked
    }
    pub const fn state_seq(&self) -> u64 {
        self.state_seq
    }
    pub const fn revoke_seq(&self) -> u64 {
        self.revoke_seq
    }
    pub const fn target_digest(&self) -> CanonicalDigest64 {
        self.target_digest
    }
    pub const fn chain_digest(&self) -> CanonicalDigest64 {
        self.chain_digest
    }

    pub fn decode_exact(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != REVOKE_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "RevokeRequestV1",
                len: payload.len(),
            });
        }
        let mut r = Reader::new(payload);
        if &r.read_array::<4>()? != CPGR_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        r.read_version()?;
        let alg_raw = r.read_u8()?;
        let hash_alg = HashAlgId::from_u8(alg_raw).ok_or(ProtocolError::InvalidEnum {
            field: "hash_alg",
            value: alg_raw,
        })?;
        let state_revoked = r.read_bool()?;
        let state_seq = r.read_u64()?;
        let revoke_seq = r.read_u64()?;
        r.read_zeros(8)?;
        let target_digest = CanonicalDigest64::from_slot(hash_alg, r.read_array::<64>()?)
            .ok_or(ProtocolError::InvalidPadding)?;
        let chain_digest = CanonicalDigest64::from_slot(hash_alg, r.read_array::<64>()?)
            .ok_or(ProtocolError::InvalidPadding)?;
        r.finish()?;
        Self::new(
            hash_alg,
            state_revoked,
            state_seq,
            revoke_seq,
            target_digest,
            chain_digest,
        )
    }

    pub fn encode_payload(&self) -> [u8; REVOKE_BYTES] {
        let mut w = Writer::with_capacity(REVOKE_BYTES);
        w.write_bytes(CPGR_MAGIC);
        w.write_u16(PROTOCOL_VERSION);
        w.write_u8(self.hash_alg as u8);
        w.write_bool(self.state_revoked);
        w.write_u64(self.state_seq);
        w.write_u64(self.revoke_seq);
        w.write_zeros(8);
        w.write_bytes(self.target_digest.as_bytes());
        w.write_bytes(self.chain_digest.as_bytes());
        let bytes = w.into_bytes();
        let mut out = [0u8; REVOKE_BYTES];
        out.copy_from_slice(&bytes);
        out
    }

    pub fn encode_envelope(&self) -> Vec<u8> {
        encode_fixed_envelope(EnvelopeKind::RevokeV1, &self.encode_payload())
    }
}

/// Canonical `DecisionFrameV1` (128-byte payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionFrameV1 {
    pub decision: DecisionKind,
    pub reason: ReasonCode,
    pub next_seq: u64,
    pub next_revoked: bool,
    pub effective_caps: u64,
    pub bound_digest: [u8; 64],
}

impl DecisionFrameV1 {
    pub const fn malformed() -> Self {
        Self {
            decision: DecisionKind::Deny,
            reason: ReasonCode::Malformed,
            next_seq: 0,
            next_revoked: false,
            effective_caps: 0,
            bound_digest: [0u8; 64],
        }
    }

    pub const fn deny(reason: ReasonCode, state_seq: u64, state_revoked: bool) -> Self {
        Self {
            decision: DecisionKind::Deny,
            reason,
            next_seq: state_seq,
            next_revoked: state_revoked,
            effective_caps: 0,
            bound_digest: [0u8; 64],
        }
    }

    pub const fn allow(next_seq: u64, effective_caps: u64, action_digest: [u8; 64]) -> Self {
        Self {
            decision: DecisionKind::Allow,
            reason: ReasonCode::Ok,
            next_seq,
            next_revoked: false,
            effective_caps,
            bound_digest: action_digest,
        }
    }

    pub const fn revoked_ack(target_digest: [u8; 64]) -> Self {
        Self {
            decision: DecisionKind::RevokedAck,
            reason: ReasonCode::RevocationApplied,
            next_seq: 1,
            next_revoked: true,
            effective_caps: 0,
            bound_digest: target_digest,
        }
    }

    pub fn decode_exact(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != DECISION_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "DecisionFrameV1",
                len: payload.len(),
            });
        }
        let mut r = Reader::new(payload);
        if &r.read_array::<4>()? != CPGD_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        r.read_version()?;
        let dec_raw = r.read_u8()?;
        let decision = DecisionKind::from_u8(dec_raw).ok_or(ProtocolError::InvalidEnum {
            field: "decision",
            value: dec_raw,
        })?;
        let reason_raw = r.read_u8()?;
        let reason = ReasonCode::from_u8(reason_raw).ok_or(ProtocolError::InvalidEnum {
            field: "reason_code",
            value: reason_raw,
        })?;
        let next_seq = r.read_u64()?;
        let next_revoked = r.read_bool()?;
        r.read_zeros(7)?;
        let effective_caps = r.read_u64()?;
        let bound_digest = r.read_array::<64>()?;
        r.read_zeros(32)?;
        r.finish()?;

        match decision {
            DecisionKind::Allow => {
                if reason != ReasonCode::Ok || next_revoked || effective_caps == 0 {
                    return Err(ProtocolError::DecisionMismatch("invalid ALLOW fields"));
                }
            }
            DecisionKind::Deny => {
                if !matches!(
                    reason,
                    ReasonCode::Malformed
                        | ReasonCode::Revoked
                        | ReasonCode::Replay
                        | ReasonCode::NotYetValid
                        | ReasonCode::Expired
                        | ReasonCode::CapDenied
                        | ReasonCode::ResourceDenied
                        | ReasonCode::Escalation
                        | ReasonCode::QuotaExceeded
                ) {
                    return Err(ProtocolError::DecisionMismatch("invalid DENY reason"));
                }
                if reason == ReasonCode::Malformed && (next_seq != 0 || next_revoked) {
                    return Err(ProtocolError::DecisionMismatch(
                        "MALFORMED must zero state fields",
                    ));
                }
                if effective_caps != 0 || bound_digest != [0u8; 64] {
                    return Err(ProtocolError::DecisionMismatch(
                        "DENY must zero effective_caps and bound_digest",
                    ));
                }
            }
            DecisionKind::RevokedAck => {
                if reason != ReasonCode::RevocationApplied
                    || next_seq != 1
                    || !next_revoked
                    || effective_caps != 0
                {
                    return Err(ProtocolError::DecisionMismatch(
                        "invalid REVOKED_ACK fields",
                    ));
                }
            }
        }
        Ok(Self {
            decision,
            reason,
            next_seq,
            next_revoked,
            effective_caps,
            bound_digest,
        })
    }

    pub fn encode_payload(&self) -> [u8; DECISION_BYTES] {
        let mut w = Writer::with_capacity(DECISION_BYTES);
        w.write_bytes(CPGD_MAGIC);
        w.write_u16(PROTOCOL_VERSION);
        w.write_u8(self.decision as u8);
        w.write_u8(self.reason as u8);
        w.write_u64(self.next_seq);
        w.write_bool(self.next_revoked);
        w.write_zeros(7);
        w.write_u64(self.effective_caps);
        w.write_bytes(&self.bound_digest);
        w.write_zeros(32);
        let bytes = w.into_bytes();
        let mut out = [0u8; DECISION_BYTES];
        out.copy_from_slice(&bytes);
        out
    }

    pub fn encode_envelope(&self) -> Vec<u8> {
        encode_fixed_envelope(EnvelopeKind::DecisionV1, &self.encode_payload())
    }
}
