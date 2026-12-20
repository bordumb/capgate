//! CPGE transport envelope and validated fixed-layout v1 evaluator frames (§4.B).
//!
//! Fields of `EvaluateActionRequestV1` and `RevokeRequestV1` are private so callers cannot
//! construct structurally invalid frames that bypass decoding checks.

use crate::{
    ACTION_BYTES, CanonicalDigest64, DECISION_BYTES, DecisionKind, ENVELOPE_HEADER_BYTES,
    EnvelopeKind, HashAlgId, KNOWN_CAPS_MASK, MAX_HOPS, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION,
    ProtocolError, REVOKE_BYTES, Reader, ReasonCode, ResourceScope, SCOPE_BYTES, Writer,
    codec::MatchMode,
};

pub const CPGE_MAGIC: &[u8; 4] = b"CPGE";
pub const CPGA_MAGIC: &[u8; 4] = b"CPGA";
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
        if payload_len > MAX_PAYLOAD_BYTES || payload_len != kind.payload_len() {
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
    if payload.len() != kind.payload_len() {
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
        if fields.req_resource.match_mode() != MatchMode::Exact {
            return Err(ProtocolError::InvalidScope("req_resource must be Exact"));
        }
        for i in 0..MAX_HOPS {
            if i < active {
                if fields.hop_caps[i] == 0 || (fields.hop_caps[i] & !KNOWN_CAPS_MASK) != 0 {
                    return Err(ProtocolError::InvalidMask);
                }
                if fields.hop_exp_s[i] <= fields.hop_not_before[i] {
                    return Err(ProtocolError::InvalidWindow);
                }
                if fields.hop_scopes[i].is_none() {
                    return Err(ProtocolError::InvalidScope("missing active hop scope"));
                }
            } else if fields.hop_caps[i] != 0
                || fields.hop_not_before[i] != 0
                || fields.hop_exp_s[i] != 0
                || fields.hop_scopes[i].is_some()
            {
                return Err(ProtocolError::NonZeroReserved);
            }
        }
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
        let payload = self.encode_payload();
        encode_envelope(EnvelopeKind::EvaluateActionV1, &payload)
            .expect("EvaluateActionRequestV1 has fixed valid size")
    }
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
        let payload = self.encode_payload();
        encode_envelope(EnvelopeKind::RevokeV1, &payload)
            .expect("RevokeRequestV1 has fixed valid size")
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
                if reason != ReasonCode::Ok
                    || next_revoked
                    || effective_caps == 0
                    || (effective_caps & !KNOWN_CAPS_MASK) != 0
                {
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
        encode_envelope(EnvelopeKind::DecisionV1, &self.encode_payload())
            .expect("DecisionFrameV1 has fixed valid size")
    }
}
