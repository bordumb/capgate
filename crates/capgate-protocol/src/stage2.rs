//! Spec 0002 Stage 2 raw-chain / signature-obligation wire codecs (`CPGE kinds = 4, 5`)
//! and signed Rattle release-manifest wire format (`Spec 0020 §3.2–3.3`).

use crate::{
    ACTION_BYTES, ACTION_V2_BYTES, ActionSubmission, CanonicalDigest64, DECISION_BYTES,
    DecisionFrameV1, DomainId, EncodedKey, EnvelopeKind, EvaluateActionRequestV1,
    EvaluateActionRequestV2, MAX_HOPS, MAX_PAYLOAD_BYTES, MAX_QUOTA_SLOTS, ParsedSignedHop,
    PolicyRecord, ProtocolError, Reader, SCHEMA_VERSION, SuiteId, Writer, decode_envelope,
    encode_envelope, verify_decision_response,
};

pub const STAGE2_VERSION: u16 = 2;
pub const SIGNATURE_OBLIGATION_BYTES: usize = 111;
pub const MAX_STAGE2_POLICY_BYTES: usize = 256;
pub const MAX_STAGE2_SUBMISSION_BYTES: usize =
    4 + crate::MAX_CHAIN_BYTES + 4 + (crate::MAX_CALL_BYTES + 1024) + 49_856;
pub const RELEASE_MANIFEST_VERSION: u16 = 1;
pub const RELEASE_MANIFEST_PREFIX: &[u8] = b"capgate/release-manifest/v1\0";
pub const MAX_RELEASE_MANIFEST_BYTES: usize = 64 * 1024;

/// Byte offsets and body length slicing a signed object inside a canonical `ActionSubmission`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObligationSpan {
    pub body_offset: u32,
    pub body_length: u32,
    pub signature_offset: u32,
}

/// Fixed 111-byte signature obligation slicing an immutable `ActionSubmission` (`Spec 0020 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureObligation {
    index: u8,
    domain: DomainId,
    suite: SuiteId,
    signer_kid: [u8; 32],
    body_offset: u32,
    body_length: u32,
    signature_offset: u32,
    digest: CanonicalDigest64,
}

impl SignatureObligation {
    pub fn new(
        index: u8,
        domain: DomainId,
        suite: SuiteId,
        signer_kid: [u8; 32],
        span: ObligationSpan,
        digest: CanonicalDigest64,
    ) -> Result<Self, ProtocolError> {
        let expected_domain = expected_obligation_domain(index)?;
        if domain != expected_domain {
            return Err(ProtocolError::InvalidPolicy(
                "obligation domain disagrees with obligation index",
            ));
        }
        if index == u8::MAX && !suite.is_base_suite() {
            return Err(ProtocolError::InvalidPolicy(
                "leaf ActionPoP obligation requires a base suite",
            ));
        }
        if signer_kid == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        if span.body_length == 0 {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "obligation.body_length",
                len: 0,
            });
        }
        let expected_sig_offset = span
            .body_offset
            .checked_add(span.body_length)
            .ok_or(ProtocolError::LengthOverflow)?;
        if span.signature_offset != expected_sig_offset {
            return Err(ProtocolError::InvalidEnvelope(
                "obligation signature_offset must immediately follow body span",
            ));
        }
        if digest.algorithm() != suite.hash_alg() {
            return Err(ProtocolError::InvalidPadding);
        }
        Ok(Self {
            index,
            domain,
            suite,
            signer_kid,
            body_offset: span.body_offset,
            body_length: span.body_length,
            signature_offset: span.signature_offset,
            digest,
        })
    }

    pub const fn index(&self) -> u8 {
        self.index
    }
    pub const fn domain(&self) -> DomainId {
        self.domain
    }
    pub const fn suite(&self) -> SuiteId {
        self.suite
    }
    pub const fn signer_kid(&self) -> &[u8; 32] {
        &self.signer_kid
    }
    pub const fn body_offset(&self) -> u32 {
        self.body_offset
    }
    pub const fn body_length(&self) -> u32 {
        self.body_length
    }
    pub const fn signature_offset(&self) -> u32 {
        self.signature_offset
    }
    pub const fn digest(&self) -> CanonicalDigest64 {
        self.digest
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(self.index);
        w.write_u8(self.domain as u8);
        w.write_u8(self.suite.as_u8());
        w.write_bytes(&self.signer_kid);
        w.write_u32(self.body_offset);
        w.write_u32(self.body_length);
        w.write_u32(self.signature_offset);
        w.write_bytes(self.digest.as_bytes());
    }

    pub fn to_bytes(&self) -> [u8; SIGNATURE_OBLIGATION_BYTES] {
        let mut w = Writer::with_capacity(SIGNATURE_OBLIGATION_BYTES);
        self.encode(&mut w);
        let vec = w.into_bytes();
        let mut out = [0u8; SIGNATURE_OBLIGATION_BYTES];
        out.copy_from_slice(&vec);
        out
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let index = r.read_u8()?;
        let domain_raw = r.read_u8()?;
        let domain = DomainId::from_u8(domain_raw).ok_or(ProtocolError::InvalidEnum {
            field: "obligation.domain",
            value: domain_raw,
        })?;
        let suite_raw = r.read_u8()?;
        let suite = SuiteId::from_u8(suite_raw).ok_or(ProtocolError::InvalidEnum {
            field: "obligation.suite",
            value: suite_raw,
        })?;
        let signer_kid = r.read_array::<32>()?;
        let body_offset = r.read_u32()?;
        let body_length = r.read_u32()?;
        let signature_offset = r.read_u32()?;
        let raw_digest = r.read_array::<64>()?;
        let digest = CanonicalDigest64::from_slot(suite.hash_alg(), raw_digest)
            .ok_or(ProtocolError::InvalidPadding)?;
        Self::new(
            index,
            domain,
            suite,
            signer_kid,
            ObligationSpan {
                body_offset,
                body_length,
                signature_offset,
            },
            digest,
        )
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNATURE_OBLIGATION_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "SignatureObligation",
                len: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        let item = Self::decode(&mut r)?;
        r.finish()?;
        Ok(item)
    }
}

fn expected_obligation_domain(index: u8) -> Result<DomainId, ProtocolError> {
    match index {
        0 => Ok(DomainId::RootGrant),
        1..=7 => Ok(DomainId::DelegationHop),
        u8::MAX => Ok(DomainId::ActionPoP),
        other => Err(ProtocolError::InvalidEnum {
            field: "obligation.index",
            value: other,
        }),
    }
}

/// Input parameters for constructing a validated [`EvaluateRawChainV2`] frame.
#[derive(Debug, Clone)]
pub struct EvaluateRawChainV2Params {
    pub nonce: [u8; 32],
    pub policy_bytes: Vec<u8>,
    pub anchor: EncodedKey,
    pub now: u64,
    pub leaf_seq: u64,
    pub revoked: bool,
    pub req_cost: [u64; MAX_QUOTA_SLOTS],
    pub hop_quota_used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    pub submission_bytes: Vec<u8>,
}

/// Canonical, structurally validated Stage 2 `EvaluateRawChainV2` (`CPGE kind = 4`, `Spec 0020 §3.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluateRawChainV2 {
    nonce: [u8; 32],
    policy: PolicyRecord,
    policy_bytes: Vec<u8>,
    anchor: EncodedKey,
    now: u64,
    leaf_seq: u64,
    revoked: bool,
    req_cost: [u64; MAX_QUOTA_SLOTS],
    hop_quota_used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    submission: ActionSubmission,
    submission_bytes: Vec<u8>,
}

impl EvaluateRawChainV2 {
    pub fn new(params: EvaluateRawChainV2Params) -> Result<Self, ProtocolError> {
        if params.nonce == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        if params.policy_bytes.len() > MAX_STAGE2_POLICY_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "stage2.policy",
                len: params.policy_bytes.len(),
            });
        }
        if params.submission_bytes.len() > MAX_STAGE2_SUBMISSION_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "stage2.submission",
                len: params.submission_bytes.len(),
            });
        }
        let policy = PolicyRecord::decode_exact(&params.policy_bytes)?;
        let anchor = EncodedKey::new(params.anchor.suite, params.anchor.raw)?;
        let submission = ActionSubmission::decode_exact(&params.submission_bytes)?;
        validate_stage2_quota_state(
            &policy,
            &submission,
            &params.req_cost,
            &params.hop_quota_used,
        )?;
        let frame = Self {
            nonce: params.nonce,
            policy,
            policy_bytes: params.policy_bytes,
            anchor,
            now: params.now,
            leaf_seq: params.leaf_seq,
            revoked: params.revoked,
            req_cost: params.req_cost,
            hop_quota_used: params.hop_quota_used,
            submission,
            submission_bytes: params.submission_bytes,
        };
        let encoded_len = frame.encode_payload_unchecked().len();
        if encoded_len > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "EvaluateRawChainV2",
                len: encoded_len,
            });
        }
        Ok(frame)
    }

    pub const fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
    pub const fn policy(&self) -> &PolicyRecord {
        &self.policy
    }
    pub fn policy_bytes(&self) -> &[u8] {
        &self.policy_bytes
    }
    pub const fn anchor(&self) -> &EncodedKey {
        &self.anchor
    }
    pub const fn now(&self) -> u64 {
        self.now
    }
    pub const fn leaf_seq(&self) -> u64 {
        self.leaf_seq
    }
    pub const fn revoked(&self) -> bool {
        self.revoked
    }
    pub const fn req_cost(&self) -> &[u64; MAX_QUOTA_SLOTS] {
        &self.req_cost
    }
    pub const fn hop_quota_used(&self) -> &[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS] {
        &self.hop_quota_used
    }
    pub const fn submission(&self) -> &ActionSubmission {
        &self.submission
    }
    pub fn submission_bytes(&self) -> &[u8] {
        &self.submission_bytes
    }
    pub fn requires_v2_eval(&self) -> bool {
        submission_requires_v2_eval(&self.submission)
    }

    fn encode_payload_unchecked(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(256 + self.submission_bytes.len());
        w.write_u16(STAGE2_VERSION);
        w.write_bytes(&self.nonce);
        w.write_blob(&self.policy_bytes);
        self.anchor.encode(&mut w);
        w.write_u64(self.now);
        w.write_u64(self.leaf_seq);
        w.write_bool(self.revoked);
        for &c in &self.req_cost {
            w.write_u64(c);
        }
        for row in &self.hop_quota_used {
            for &used in row {
                w.write_u64(used);
            }
        }
        w.write_blob(&self.submission_bytes);
        w.into_bytes()
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        self.encode_payload_unchecked()
    }

    pub fn encode_envelope(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_envelope(EnvelopeKind::EvaluateRawChainV2, &self.encode_payload())
    }

    pub fn decode_exact(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "EvaluateRawChainV2",
                len: payload.len(),
            });
        }
        let mut r = Reader::new(payload);
        let ver = r.read_u16()?;
        if ver != STAGE2_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let nonce = r.read_array::<32>()?;
        let policy_bytes = r
            .read_blob(MAX_STAGE2_POLICY_BYTES, "stage2.policy")?
            .to_vec();
        let anchor = EncodedKey::decode(&mut r)?;
        let now = r.read_u64()?;
        let leaf_seq = r.read_u64()?;
        let revoked = r.read_bool()?;
        let req_cost = [r.read_u64()?, r.read_u64()?];
        let mut hop_quota_used = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
        for row in &mut hop_quota_used {
            for cell in row {
                *cell = r.read_u64()?;
            }
        }
        let submission_bytes = r
            .read_blob(MAX_STAGE2_SUBMISSION_BYTES, "stage2.submission")?
            .to_vec();
        r.finish()?;
        Self::new(EvaluateRawChainV2Params {
            nonce,
            policy_bytes,
            anchor,
            now,
            leaf_seq,
            revoked,
            req_cost,
            hop_quota_used,
            submission_bytes,
        })
    }

    pub fn decode_envelope(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let (kind, payload) = decode_envelope(bytes)?;
        if kind != EnvelopeKind::EvaluateRawChainV2 {
            return Err(ProtocolError::InvalidEnvelope(
                "expected EvaluateRawChainV2 envelope (kind = 4)",
            ));
        }
        Self::decode_exact(payload)
    }
}

fn submission_requires_v2_eval(submission: &ActionSubmission) -> bool {
    submission.chain().hops().iter().any(ParsedSignedHop::is_v2)
        || submission.action().call().adapter_v2().is_some()
}

fn validate_stage2_quota_state(
    policy: &PolicyRecord,
    submission: &ActionSubmission,
    req_cost: &[u64; MAX_QUOTA_SLOTS],
    hop_quota_used: &[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
) -> Result<(), ProtocolError> {
    let uses_v2 = submission_requires_v2_eval(submission);
    if policy.schema == SCHEMA_VERSION && uses_v2 {
        return Err(ProtocolError::InvalidPolicy(
            "schema 1 policy forbids v2 hops and AdapterCallV2 in Stage 2 request",
        ));
    }
    if !uses_v2 {
        if *req_cost != [0u64; MAX_QUOTA_SLOTS]
            || *hop_quota_used != [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS]
        {
            return Err(ProtocolError::NonZeroReserved);
        }
        return Ok(());
    }
    let hops = submission.chain().hops();
    for (i, row) in hop_quota_used.iter().enumerate() {
        for (s, &used) in row.iter().enumerate() {
            let slot_active = hops
                .get(i)
                .and_then(ParsedSignedHop::v2_ext)
                .and_then(|ext| ext.quota_for_slot(s as u8))
                .is_some();
            if !slot_active && used != 0 {
                return Err(ProtocolError::NonZeroReserved);
            }
        }
    }
    Ok(())
}

/// Canonical, structurally validated Stage 2 `ObligationsV2` (`CPGE kind = 5`, `Spec 0020 §3.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationsV2 {
    nonce: [u8; 32],
    request_kind: EnvelopeKind,
    request_env: Vec<u8>,
    decision_frame: DecisionFrameV1,
    decision_env: Vec<u8>,
    obligations: Vec<SignatureObligation>,
}

impl ObligationsV2 {
    pub fn new(
        nonce: [u8; 32],
        request_env: Vec<u8>,
        decision_env: Vec<u8>,
        obligations: Vec<SignatureObligation>,
    ) -> Result<Self, ProtocolError> {
        if nonce == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        let (request_kind, hop_count) = decode_inner_stage1_action(&request_env)?;
        let decision_frame = verify_decision_response(&request_env, &decision_env)?;
        validate_obligation_sequence(&obligations, hop_count)?;
        let resp = Self {
            nonce,
            request_kind,
            request_env,
            decision_frame,
            decision_env,
            obligations,
        };
        let encoded_len = resp.encode_payload().len();
        if encoded_len > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "ObligationsV2",
                len: encoded_len,
            });
        }
        Ok(resp)
    }

    pub const fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
    pub const fn request_kind(&self) -> EnvelopeKind {
        self.request_kind
    }
    pub fn request_env(&self) -> &[u8] {
        &self.request_env
    }
    pub const fn decision_frame(&self) -> &DecisionFrameV1 {
        &self.decision_frame
    }
    pub fn decision_env(&self) -> &[u8] {
        &self.decision_env
    }
    pub fn obligations(&self) -> &[SignatureObligation] {
        &self.obligations
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(
            64 + self.request_env.len()
                + self.decision_env.len()
                + self.obligations.len() * SIGNATURE_OBLIGATION_BYTES,
        );
        w.write_u16(STAGE2_VERSION);
        w.write_bytes(&self.nonce);
        w.write_blob(&self.request_env);
        w.write_blob(&self.decision_env);
        w.write_u8(self.obligations.len() as u8);
        for ob in &self.obligations {
            ob.encode(&mut w);
        }
        w.into_bytes()
    }

    pub fn encode_envelope(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_envelope(EnvelopeKind::ObligationsV2, &self.encode_payload())
    }

    pub fn decode_exact(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "ObligationsV2",
                len: payload.len(),
            });
        }
        let mut r = Reader::new(payload);
        let ver = r.read_u16()?;
        if ver != STAGE2_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let nonce = r.read_array::<32>()?;
        let request_env = r
            .read_blob(12 + ACTION_V2_BYTES, "obligations.request")?
            .to_vec();
        let decision_env = r
            .read_blob(12 + DECISION_BYTES, "obligations.decision")?
            .to_vec();
        let count = r.read_u8()? as usize;
        if !(2..=MAX_HOPS + 1).contains(&count) {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "obligations.count",
                len: count,
            });
        }
        let mut obligations = Vec::with_capacity(count);
        for _ in 0..count {
            obligations.push(SignatureObligation::decode(&mut r)?);
        }
        r.finish()?;
        Self::new(nonce, request_env, decision_env, obligations)
    }

    pub fn decode_envelope(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let (kind, payload) = decode_envelope(bytes)?;
        if kind != EnvelopeKind::ObligationsV2 {
            return Err(ProtocolError::InvalidEnvelope(
                "expected ObligationsV2 envelope (kind = 5)",
            ));
        }
        Self::decode_exact(payload)
    }
}

fn decode_inner_stage1_action(request_env: &[u8]) -> Result<(EnvelopeKind, u8), ProtocolError> {
    let (kind, payload) = decode_envelope(request_env)?;
    match kind {
        EnvelopeKind::EvaluateActionV1 if payload.len() == ACTION_BYTES => {
            let req = EvaluateActionRequestV1::decode_exact(payload)?;
            Ok((kind, req.hop_count()))
        }
        EnvelopeKind::EvaluateActionV2 if payload.len() == ACTION_V2_BYTES => {
            let req = EvaluateActionRequestV2::decode_exact(payload)?;
            Ok((kind, req.hop_count()))
        }
        _ => Err(ProtocolError::InvalidEnvelope(
            "ObligationsV2 inner request must be canonical EvaluateActionV1 or EvaluateActionV2",
        )),
    }
}

fn validate_obligation_sequence(
    obligations: &[SignatureObligation],
    hop_count: u8,
) -> Result<(), ProtocolError> {
    const CANONICAL_FIRST_HOP_BODY_OFFSET: u32 = 11;
    let expected_len = usize::from(hop_count) + 1;
    if !(2..=MAX_HOPS + 1).contains(&obligations.len()) || obligations.len() != expected_len {
        return Err(ProtocolError::LengthOutOfBounds {
            field: "obligations.count",
            len: obligations.len(),
        });
    }
    if obligations[0].body_offset() != CANONICAL_FIRST_HOP_BODY_OFFSET {
        return Err(ProtocolError::InvalidEnvelope(
            "obligation[0].body_offset must equal canonical Submission first-hop offset (11)",
        ));
    }
    for (pos, ob) in obligations.iter().enumerate() {
        let expected_idx = if pos + 1 == expected_len {
            u8::MAX
        } else {
            pos as u8
        };
        if ob.index() != expected_idx {
            return Err(ProtocolError::InvalidPolicy(
                "obligations must list hop indices 0..hop_count-1 followed by ActionPoP at 255",
            ));
        }
        if let Some(next) = obligations.get(pos + 1) {
            validate_adjacent_obligation_span(ob, next)?;
        }
    }
    Ok(())
}

fn validate_adjacent_obligation_span(
    curr: &SignatureObligation,
    next: &SignatureObligation,
) -> Result<(), ProtocolError> {
    const SIGNED_LEN_PREFIX: u32 = 4;
    const MIN_THRESHOLD_SIG_LEN: u32 = 66;
    const MAX_THRESHOLD_SIG_LEN: u32 = 18_513;

    if let Some(sig_len) = curr.suite().fixed_signature_len() {
        let expected_next = curr
            .signature_offset()
            .checked_add(sig_len as u32)
            .and_then(|end| end.checked_add(SIGNED_LEN_PREFIX))
            .ok_or(ProtocolError::LengthOverflow)?;
        if next.body_offset() != expected_next {
            return Err(ProtocolError::InvalidEnvelope(
                "obligation spans must cover fixed-suite signature and u32 prefix with zero gap or overlap",
            ));
        }
        return Ok(());
    }
    let min_next = curr
        .signature_offset()
        .checked_add(MIN_THRESHOLD_SIG_LEN)
        .and_then(|end| end.checked_add(SIGNED_LEN_PREFIX))
        .ok_or(ProtocolError::LengthOverflow)?;
    let max_next = curr
        .signature_offset()
        .checked_add(MAX_THRESHOLD_SIG_LEN)
        .and_then(|end| end.checked_add(SIGNED_LEN_PREFIX))
        .ok_or(ProtocolError::LengthOverflow)?;
    if !(min_next..=max_next).contains(&next.body_offset()) {
        return Err(ProtocolError::InvalidEnvelope(
            "ThresholdV1 obligation next body_offset falls outside canonical signature bounds",
        ));
    }
    Ok(())
}

/// Parameters for constructing a canonical [`RattleReleaseManifestBody`] (`Spec 0020 §3.3`).
#[derive(Debug, Clone)]
pub struct ReleaseManifestParams {
    pub target_triple: String,
    pub source_git_oid: [u8; 20],
    pub rattle_git_oid: [u8; 20],
    pub antt_git_oid: [u8; 20],
    pub x86_model_git_oid: [u8; 20],
    pub guarantee_claim_sha512: [u8; 64],
    pub opt_elf_sha256: [u8; 32],
    pub opt_elf_sha512: [u8; 64],
    pub unopt_elf_sha256: [u8; 32],
    pub unopt_elf_sha512: [u8; 64],
    pub supported_cpge_kinds: Vec<u8>,
    pub zero_axioms: bool,
    pub full_executable_is_built_from: bool,
    pub antt_core_both: bool,
    pub require_guarantee_pin: bool,
}

/// Unsigned canonical body of a Rattle Stage 1 release qualification manifest (`Spec 0020 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RattleReleaseManifestBody {
    target_triple: String,
    source_git_oid: [u8; 20],
    rattle_git_oid: [u8; 20],
    antt_git_oid: [u8; 20],
    x86_model_git_oid: [u8; 20],
    guarantee_claim_sha512: [u8; 64],
    opt_elf_sha256: [u8; 32],
    opt_elf_sha512: [u8; 64],
    unopt_elf_sha256: [u8; 32],
    unopt_elf_sha512: [u8; 64],
    supported_cpge_kinds: Vec<u8>,
    zero_axioms: bool,
    full_executable_is_built_from: bool,
    antt_core_both: bool,
    require_guarantee_pin: bool,
}

impl RattleReleaseManifestBody {
    pub fn new(params: ReleaseManifestParams) -> Result<Self, ProtocolError> {
        validate_manifest_target(&params.target_triple)?;
        validate_manifest_digests(&params)?;
        validate_manifest_kinds(&params.supported_cpge_kinds)?;
        Ok(Self {
            target_triple: params.target_triple,
            source_git_oid: params.source_git_oid,
            rattle_git_oid: params.rattle_git_oid,
            antt_git_oid: params.antt_git_oid,
            x86_model_git_oid: params.x86_model_git_oid,
            guarantee_claim_sha512: params.guarantee_claim_sha512,
            opt_elf_sha256: params.opt_elf_sha256,
            opt_elf_sha512: params.opt_elf_sha512,
            unopt_elf_sha256: params.unopt_elf_sha256,
            unopt_elf_sha512: params.unopt_elf_sha512,
            supported_cpge_kinds: params.supported_cpge_kinds,
            zero_axioms: params.zero_axioms,
            full_executable_is_built_from: params.full_executable_is_built_from,
            antt_core_both: params.antt_core_both,
            require_guarantee_pin: params.require_guarantee_pin,
        })
    }

    pub fn target_triple(&self) -> &str {
        &self.target_triple
    }
    pub const fn source_git_oid(&self) -> &[u8; 20] {
        &self.source_git_oid
    }
    pub const fn rattle_git_oid(&self) -> &[u8; 20] {
        &self.rattle_git_oid
    }
    pub const fn antt_git_oid(&self) -> &[u8; 20] {
        &self.antt_git_oid
    }
    pub const fn x86_model_git_oid(&self) -> &[u8; 20] {
        &self.x86_model_git_oid
    }
    pub const fn guarantee_claim_sha512(&self) -> &[u8; 64] {
        &self.guarantee_claim_sha512
    }
    pub const fn opt_elf_sha256(&self) -> &[u8; 32] {
        &self.opt_elf_sha256
    }
    pub const fn opt_elf_sha512(&self) -> &[u8; 64] {
        &self.opt_elf_sha512
    }
    pub const fn unopt_elf_sha256(&self) -> &[u8; 32] {
        &self.unopt_elf_sha256
    }
    pub const fn unopt_elf_sha512(&self) -> &[u8; 64] {
        &self.unopt_elf_sha512
    }
    pub fn supported_cpge_kinds(&self) -> &[u8] {
        &self.supported_cpge_kinds
    }
    pub const fn zero_axioms(&self) -> bool {
        self.zero_axioms
    }
    pub const fn full_executable_is_built_from(&self) -> bool {
        self.full_executable_is_built_from
    }
    pub const fn antt_core_both(&self) -> bool {
        self.antt_core_both
    }
    pub const fn require_guarantee_pin(&self) -> bool {
        self.require_guarantee_pin
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(420);
        w.write_u16(RELEASE_MANIFEST_VERSION);
        w.write_blob(self.target_triple.as_bytes());
        w.write_bytes(&self.source_git_oid);
        w.write_bytes(&self.rattle_git_oid);
        w.write_bytes(&self.antt_git_oid);
        w.write_bytes(&self.x86_model_git_oid);
        w.write_bytes(&self.guarantee_claim_sha512);
        w.write_bytes(&self.opt_elf_sha256);
        w.write_bytes(&self.opt_elf_sha512);
        w.write_bytes(&self.unopt_elf_sha256);
        w.write_bytes(&self.unopt_elf_sha512);
        w.write_u8(self.supported_cpge_kinds.len() as u8);
        w.write_bytes(&self.supported_cpge_kinds);
        w.write_bool(self.zero_axioms);
        w.write_bool(self.full_executable_is_built_from);
        w.write_bool(self.antt_core_both);
        w.write_bool(self.require_guarantee_pin);
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let ver = r.read_u16()?;
        if ver != RELEASE_MANIFEST_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let target_raw = r.read_blob(64, "manifest.target_triple")?;
        let target_triple = core::str::from_utf8(target_raw)
            .map_err(|_| ProtocolError::InvalidName)?
            .to_owned();
        let source_git_oid = r.read_array::<20>()?;
        let rattle_git_oid = r.read_array::<20>()?;
        let antt_git_oid = r.read_array::<20>()?;
        let x86_model_git_oid = r.read_array::<20>()?;
        let guarantee_claim_sha512 = r.read_array::<64>()?;
        let opt_elf_sha256 = r.read_array::<32>()?;
        let opt_elf_sha512 = r.read_array::<64>()?;
        let unopt_elf_sha256 = r.read_array::<32>()?;
        let unopt_elf_sha512 = r.read_array::<64>()?;
        let kind_cnt = r.read_u8()? as usize;
        if !(2..=3).contains(&kind_cnt) {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "manifest.supported_cpge_kinds",
                len: kind_cnt,
            });
        }
        let supported_cpge_kinds = r.read_exact(kind_cnt)?.to_vec();
        let zero_axioms = r.read_bool()?;
        let full_executable_is_built_from = r.read_bool()?;
        let antt_core_both = r.read_bool()?;
        let require_guarantee_pin = r.read_bool()?;
        r.finish()?;
        Self::new(ReleaseManifestParams {
            target_triple,
            source_git_oid,
            rattle_git_oid,
            antt_git_oid,
            x86_model_git_oid,
            guarantee_claim_sha512,
            opt_elf_sha256,
            opt_elf_sha512,
            unopt_elf_sha256,
            unopt_elf_sha512,
            supported_cpge_kinds,
            zero_axioms,
            full_executable_is_built_from,
            antt_core_both,
            require_guarantee_pin,
        })
    }
}

fn validate_manifest_target(target: &str) -> Result<(), ProtocolError> {
    let bytes = target.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(ProtocolError::InvalidName);
    }
    Ok(())
}

fn validate_manifest_digests(params: &ReleaseManifestParams) -> Result<(), ProtocolError> {
    if params.source_git_oid == [0u8; 20]
        || params.rattle_git_oid == [0u8; 20]
        || params.antt_git_oid == [0u8; 20]
        || params.x86_model_git_oid == [0u8; 20]
        || params.guarantee_claim_sha512 == [0u8; 64]
        || params.opt_elf_sha256 == [0u8; 32]
        || params.opt_elf_sha512 == [0u8; 64]
        || params.unopt_elf_sha256 == [0u8; 32]
        || params.unopt_elf_sha512 == [0u8; 64]
    {
        return Err(ProtocolError::ZeroId);
    }
    Ok(())
}

fn validate_manifest_kinds(kinds: &[u8]) -> Result<(), ProtocolError> {
    if kinds != [1, 2] && kinds != [1, 2, 6] {
        return Err(ProtocolError::InvalidPolicy(
            "manifest supported_cpge_kinds must be canonical [1, 2] or [1, 2, 6]",
        ));
    }
    Ok(())
}

/// Signed `RattleReleaseManifest` envelope (`publisher_suite:u8 | blob(body) | signature`, `Spec 0020 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RattleReleaseManifest {
    publisher_suite: SuiteId,
    body: RattleReleaseManifestBody,
    body_bytes: Vec<u8>,
    signature: Vec<u8>,
}

impl RattleReleaseManifest {
    pub fn from_signed_parts(
        publisher_suite: SuiteId,
        body_bytes: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<Self, ProtocolError> {
        if !publisher_suite.is_base_suite() {
            return Err(ProtocolError::InvalidPolicy(
                "release manifest publisher must use a base suite",
            ));
        }
        if publisher_suite.fixed_signature_len() != Some(signature.len()) {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "manifest.signature",
                len: signature.len(),
            });
        }
        let body = RattleReleaseManifestBody::decode_exact(&body_bytes)?;
        Ok(Self {
            publisher_suite,
            body,
            body_bytes,
            signature,
        })
    }

    pub const fn publisher_suite(&self) -> SuiteId {
        self.publisher_suite
    }
    pub const fn body(&self) -> &RattleReleaseManifestBody {
        &self.body
    }
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(5 + self.body_bytes.len() + self.signature.len());
        w.write_u8(self.publisher_suite.as_u8());
        w.write_blob(&self.body_bytes);
        w.write_bytes(&self.signature);
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_RELEASE_MANIFEST_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "RattleReleaseManifest",
                len: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        let suite_raw = r.read_u8()?;
        let publisher_suite = SuiteId::from_u8(suite_raw).ok_or(ProtocolError::InvalidEnum {
            field: "manifest.publisher_suite",
            value: suite_raw,
        })?;
        if !publisher_suite.is_base_suite() {
            return Err(ProtocolError::InvalidPolicy(
                "release manifest publisher must use a base suite",
            ));
        }
        let body_bytes = r.read_blob(4096, "manifest.body")?.to_vec();
        let signature = r.read_signature_for_suite(publisher_suite)?;
        r.finish()?;
        Self::from_signed_parts(publisher_suite, body_bytes, signature)
    }
}
