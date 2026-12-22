//! Domain-blind local authenticated dynamic access request coordinator (`Spec 0021 §3.2`, `Spec 0006`).
//!
//! Authenticates requester proof-of-possession over an originating session `.cap` chain, coalesces
//! duplicate pending requests, enforces per-requester rate limits, verifies separate approver
//! identity (both single-key and `SuiteId::ThresholdV1` quorum intents), clamps deadlines to the
//! originating session's lifetime, mints non-delegating `Hop.version = 3` chains tethered via
//! [`TombstoneDependency`] to the originating session, and tracks issuance separately from
//! installation.

use crate::{
    GrantV2Params, SdkError, assemble_threshold_intent, attenuate_grant_v3, effective_chain_exp,
    extract_chain_dependencies, mint_root_grant_v3, prepare_threshold_attenuation_v3,
    prepare_threshold_root_grant_v3,
};
use capgate_crypto::{
    KeyPair, ValidatedEpoch, component_keys, decode_canonical_threshold_key, digest_slot,
    expand_key_kids, key_id, policy_digest, random_object_id, raw_sha512, verify_broker_record,
    verify_chain,
};
use capgate_files::{MAX_INPUT_BYTES, open_regular, read_bounded};
use capgate_protocol::{
    DelegationChain, Deployment, DomainId, EncodedKey, MatchMode, ObjectId, ProtocolError,
    QuotaLimit, Reader, ResourceScope, SCHEMA_VERSION_V2, TrustRole, Writer,
    carve_out_rule_matches,
};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

const ACCESS_STORE_MAGIC: &[u8; 4] = b"CGAR";
const ACCESS_STORE_VERSION: u16 = 1;
const ACCESS_POP_ROLE: &[u8] = b"access-request-v1";
const MAX_REASON_BYTES: usize = 512;
const MAX_ACCESS_RECORDS: usize = 1024;
const DEFAULT_MAX_PENDING_PER_LEAF: usize = 8;
const DEFAULT_MAX_REQUESTS_PER_WINDOW: usize = 16;
const RATE_WINDOW_S: u64 = 60;

/// Explicit lifecycle stages distinguishing request, issuance, installation, denial, expiry, and cancellation.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRequestStage {
    Pending = 1,
    ApprovedIssued = 2,
    Installed = 3,
    Denied = 4,
    Expired = 5,
    Cancelled = 6,
}

impl AccessRequestStage {
    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Pending),
            2 => Some(Self::ApprovedIssued),
            3 => Some(Self::Installed),
            4 => Some(Self::Denied),
            5 => Some(Self::Expired),
            6 => Some(Self::Cancelled),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::ApprovedIssued => "ApprovedIssued",
            Self::Installed => "Installed",
            Self::Denied => "Denied",
            Self::Expired => "Expired",
            Self::Cancelled => "Cancelled",
        }
    }
}

/// Parameters for submitting an authenticated dynamic access request (`Spec 0021 §3.2.2`).
#[derive(Clone)]
pub struct AccessRequestSubmission<'a> {
    pub session_chain_bytes: &'a [u8],
    pub leaf_key: &'a KeyPair,
    pub namespace_id: u16,
    pub op_mask: u64,
    pub target_scope: ResourceScope,
    pub requested_duration_s: u64,
    pub reason: &'a str,
    pub now: u64,
}

/// Optional approval window override, quota limits, and evaluation timestamp (`Spec 0021 §3.2.2`).
#[derive(Debug, Clone)]
pub struct ApprovalTerms {
    pub approved_duration_s: Option<u64>,
    pub quotas: Vec<QuotaLimit>,
    pub now: u64,
}

/// Separate issuing authority used to approve an access request (`SingleKey` or `ThresholdV1`).
pub enum ApprovalAuthority<'a> {
    SingleKey {
        issuer_key: &'a KeyPair,
        issuer_chain_bytes: Option<&'a [u8]>,
    },
    ThresholdQuorum {
        threshold_pub: &'a EncodedKey,
        issuer_chain_bytes: Option<&'a [u8]>,
        intent_bytes: &'a [u8],
        share_blobs: &'a [Vec<u8>],
    },
}

/// Read-only inspection view returned outside any untrusted agent transcript (`Spec 0021 §3.2.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRequestView {
    request_id: ObjectId,
    deployment: Deployment,
    policy_digest: [u8; 64],
    requester_leaf_kid: [u8; 32],
    session_chain_id: ObjectId,
    session_chain_digest: [u8; 64],
    namespace_id: u16,
    op_mask: u64,
    target_scope: ResourceScope,
    requested_at: u64,
    deadline_ceiling: u64,
    escaped_reason: String,
    stage: AccessRequestStage,
    decided_by_kid: Option<[u8; 32]>,
    decided_at: Option<u64>,
    approved_exp: Option<u64>,
    issued_chain_sha512: Option<[u8; 64]>,
    installed_at: Option<u64>,
}

impl AccessRequestView {
    pub const fn request_id(&self) -> ObjectId {
        self.request_id
    }
    pub const fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn policy_digest(&self) -> &[u8; 64] {
        &self.policy_digest
    }
    pub const fn requester_leaf_kid(&self) -> &[u8; 32] {
        &self.requester_leaf_kid
    }
    pub const fn session_chain_id(&self) -> ObjectId {
        self.session_chain_id
    }
    pub const fn session_chain_digest(&self) -> &[u8; 64] {
        &self.session_chain_digest
    }
    pub const fn namespace_id(&self) -> u16 {
        self.namespace_id
    }
    pub const fn op_mask(&self) -> u64 {
        self.op_mask
    }
    pub const fn target_scope(&self) -> &ResourceScope {
        &self.target_scope
    }
    pub const fn requested_at(&self) -> u64 {
        self.requested_at
    }
    pub const fn deadline_ceiling(&self) -> u64 {
        self.deadline_ceiling
    }
    pub fn escaped_reason(&self) -> &str {
        &self.escaped_reason
    }
    pub const fn stage(&self) -> AccessRequestStage {
        self.stage
    }
    pub const fn decided_by_kid(&self) -> Option<&[u8; 32]> {
        self.decided_by_kid.as_ref()
    }
    pub const fn decided_at(&self) -> Option<u64> {
        self.decided_at
    }
    pub const fn approved_exp(&self) -> Option<u64> {
        self.approved_exp
    }
    pub const fn issued_chain_sha512(&self) -> Option<&[u8; 64]> {
        self.issued_chain_sha512.as_ref()
    }
    pub const fn installed_at(&self) -> Option<u64> {
        self.installed_at
    }
}

#[derive(Clone)]
struct StoredAccessRecord {
    request_id: ObjectId,
    deployment: Deployment,
    policy_digest: [u8; 64],
    requester_leaf_pub: EncodedKey,
    session_chain_bytes: Vec<u8>,
    namespace_id: u16,
    op_mask: u64,
    target_scope: ResourceScope,
    requested_at: u64,
    deadline_ceiling: u64,
    escaped_reason: String,
    pop_signature: Vec<u8>,
    stage: AccessRequestStage,
    decided_by_kid: Option<[u8; 32]>,
    decided_at: Option<u64>,
    approved_exp: Option<u64>,
    issued_chain_bytes: Option<Vec<u8>>,
    installed_at: Option<u64>,
}

/// Durable local directory store for dynamic access elevation requests (`Spec 0021 §3.2.2`).
pub struct AccessStore {
    root: PathBuf,
    max_pending_per_leaf: usize,
    max_requests_per_window: usize,
}

impl AccessStore {
    pub fn open_or_init(dir: &Path) -> Result<Self, SdkError> {
        Self::open_with_limits(
            dir,
            DEFAULT_MAX_PENDING_PER_LEAF,
            DEFAULT_MAX_REQUESTS_PER_WINDOW,
        )
    }

    pub fn open_with_limits(
        dir: &Path,
        max_pending_per_leaf: usize,
        max_requests_per_window: usize,
    ) -> Result<Self, SdkError> {
        if max_pending_per_leaf == 0 || max_requests_per_window == 0 {
            return Err(SdkError::InvalidInput("rate limits must be > 0"));
        }
        ensure_private_store_dir(dir)?;
        Ok(Self {
            root: dir.to_path_buf(),
            max_pending_per_leaf,
            max_requests_per_window,
        })
    }

    fn db_path(&self) -> PathBuf {
        self.root.join("requests.bin")
    }

    /// Submit an authenticated access request, returning `(view, coalesced)`.
    pub fn submit_request(
        &self,
        epoch: &ValidatedEpoch,
        req: AccessRequestSubmission<'_>,
    ) -> Result<(AccessRequestView, bool), SdkError> {
        validate_submission_inputs(epoch, &req)?;
        let session_chain = DelegationChain::decode_exact(req.session_chain_bytes)?;
        let verified_session = verify_chain(&session_chain, epoch, req.now)?;
        if verified_session.leaf_key != req.leaf_key.public_key() {
            return Err(SdkError::InvalidInput(
                "requester leaf key does not match session chain leaf",
            ));
        }
        let dep_spec = [(req.session_chain_bytes, None)];
        let _ = extract_chain_dependencies(&dep_spec, &epoch.policy().deployment)?;
        let deadline_ceiling = compute_request_ceiling(epoch, &session_chain, &req)?;
        let escaped_reason = escape_untrusted_reason(req.reason)?;
        let mut records = self.read_raw_records()?;
        expire_authenticated_leaf_pending(&mut records, &verified_session.leaf_kid, req.now);
        if let Some(existing) = find_coalesced_pending(&records, &verified_session, &req) {
            existing.verify_pop()?;
            return Ok((existing.to_view(), true));
        }
        enforce_rate_limits(
            &records,
            &verified_session.leaf_kid,
            req.now,
            self.max_pending_per_leaf,
            self.max_requests_per_window,
        )?;
        let created = build_signed_access_record(epoch, req, deadline_ceiling, escaped_reason)?;
        let view = created.to_view();
        records.push(created);
        self.save_all_records(&records)?;
        Ok((view, false))
    }

    /// Read-only inspection of a request by ID, computing effective `Expired` status at `now` in
    /// memory without mutating `requests.bin` on disk.
    pub fn inspect_request(
        &self,
        request_id: ObjectId,
        now: u64,
    ) -> Result<AccessRequestView, SdkError> {
        let records = self.read_raw_records()?;
        let rec = records
            .iter()
            .find(|r| r.request_id == request_id)
            .ok_or(SdkError::InvalidInput("unknown access request_id"))?;
        rec.verify_pop()?;
        Ok(rec.to_view_at(now))
    }

    /// Prepare a `ThresholdV1` unsigned intent for a pending access request so quorum custodians
    /// can co-sign detached shares (`Spec 0018`, `Spec 0021 §3.2.2`). Strictly read-only on disk.
    pub fn prepare_threshold_approval_intent(
        &self,
        epoch: &ValidatedEpoch,
        request_id: ObjectId,
        threshold_pub: &EncodedKey,
        issuer_chain_bytes: Option<&[u8]>,
        terms: ApprovalTerms,
    ) -> Result<Vec<u8>, SdkError> {
        let records = self.read_raw_records()?;
        let rec = find_mutable_pending_ref(&records, epoch, request_id, terms.now)?;
        verify_threshold_approver_separation(threshold_pub, &rec.requester_leaf_pub)?;
        let issuer_exp =
            verify_issuing_branch(epoch, threshold_pub, issuer_chain_bytes, rec, terms.now)?;
        let final_exp =
            clamp_approved_exp(epoch, rec, terms.approved_duration_s, issuer_exp, terms.now)?;
        let dep_spec = [(rec.session_chain_bytes.as_slice(), None)];
        let (deps, _) = extract_chain_dependencies(&dep_spec, &rec.deployment)?;
        let params = build_supplemental_grant_params(rec, terms.quotas, terms.now, final_exp);
        match issuer_chain_bytes {
            None => prepare_threshold_root_grant_v3(
                threshold_pub,
                &rec.requester_leaf_pub,
                rec.deployment.clone(),
                params,
                deps,
            ),
            Some(parent_bytes) => prepare_threshold_attenuation_v3(
                threshold_pub,
                parent_bytes,
                &rec.requester_leaf_pub,
                params,
                deps,
            ),
        }
    }

    /// Approve a pending request and issue a non-delegating `Hop.version = 3` chain tethered to the
    /// originating session chain (`ApprovedIssued`, `Spec 0021 §3.2.2`).
    pub fn approve_request(
        &self,
        epoch: &ValidatedEpoch,
        request_id: ObjectId,
        authority: ApprovalAuthority<'_>,
        terms: ApprovalTerms,
    ) -> Result<(AccessRequestView, Vec<u8>), SdkError> {
        let now = terms.now;
        let mut records = self.read_raw_records()?;
        let idx = find_pending_index(&records, epoch, request_id, now)?;
        let (chain_bytes, approver_kid, final_exp) = issue_tethered_chain(
            epoch,
            &records[idx],
            authority,
            terms.approved_duration_s,
            terms.quotas,
            now,
        )?;
        let parsed = DelegationChain::decode_exact(&chain_bytes)?;
        let _ = verify_chain(&parsed, epoch, now)?;
        let rec = &mut records[idx];
        rec.stage = AccessRequestStage::ApprovedIssued;
        rec.decided_by_kid = Some(approver_kid);
        rec.decided_at = Some(now);
        rec.approved_exp = Some(final_exp);
        rec.issued_chain_bytes = Some(chain_bytes.clone());
        let view = rec.to_view();
        self.save_all_records(&records)?;
        Ok((view, chain_bytes))
    }

    /// Record explicit denial of a pending request by an independent authority holding an
    /// authorized issuing branch (`Pending -> Denied`, `Spec 0021 §3.2.2`).
    pub fn deny_request(
        &self,
        epoch: &ValidatedEpoch,
        request_id: ObjectId,
        decider_key: &KeyPair,
        issuer_chain_bytes: Option<&[u8]>,
        now: u64,
    ) -> Result<AccessRequestView, SdkError> {
        let mut records = self.read_raw_records()?;
        let idx = find_pending_index(&records, epoch, request_id, now)?;
        let decider_pub = decider_key.public_key();
        verify_single_approver_separation(&decider_pub, &records[idx].requester_leaf_pub)?;
        let _ = verify_issuing_branch(epoch, &decider_pub, issuer_chain_bytes, &records[idx], now)?;
        let rec = &mut records[idx];
        rec.stage = AccessRequestStage::Denied;
        rec.decided_by_kid = Some(decider_key.kid());
        rec.decided_at = Some(now);
        let view = rec.to_view();
        self.save_all_records(&records)?;
        Ok(view)
    }

    /// Cancel an unanswered pending request (`Pending -> Cancelled`, authenticated by requester leaf key).
    pub fn cancel_request(
        &self,
        request_id: ObjectId,
        requester_leaf_key: &KeyPair,
        now: u64,
    ) -> Result<AccessRequestView, SdkError> {
        let mut records = self.read_raw_records()?;
        let rec = records
            .iter_mut()
            .find(|r| r.request_id == request_id)
            .ok_or(SdkError::InvalidInput("unknown access request_id"))?;
        rec.verify_pop()?;
        if rec.requester_leaf_pub != requester_leaf_key.public_key() {
            return Err(SdkError::InvalidInput(
                "only the originating session leaf key can cancel its access request",
            ));
        }
        if now < rec.requested_at {
            return Err(SdkError::InvalidInput(
                "cancellation timestamp precedes request timestamp",
            ));
        }
        if rec.stage == AccessRequestStage::Pending && now >= rec.deadline_ceiling {
            rec.stage = AccessRequestStage::Expired;
            self.save_all_records(&records)?;
            return Err(SdkError::InvalidInput(
                "cannot cancel an access request that has already expired",
            ));
        }
        if rec.stage != AccessRequestStage::Pending {
            return Err(SdkError::InvalidInput(
                "cannot cancel an access request that is no longer Pending",
            ));
        }
        rec.stage = AccessRequestStage::Cancelled;
        rec.decided_at = Some(now);
        let view = rec.to_view();
        self.save_all_records(&records)?;
        Ok(view)
    }

    /// Non-mutating validation of an approved grant ready for installation by `requester_leaf_key`.
    pub fn load_approved_chain_for_install(
        &self,
        request_id: ObjectId,
        requester_leaf_key: &KeyPair,
        now: u64,
    ) -> Result<(AccessRequestView, Vec<u8>), SdkError> {
        let records = self.read_raw_records()?;
        let rec = records
            .iter()
            .find(|r| r.request_id == request_id)
            .ok_or(SdkError::InvalidInput("unknown access request_id"))?;
        rec.verify_pop()?;
        if rec.requester_leaf_pub != requester_leaf_key.public_key() {
            return Err(SdkError::InvalidInput(
                "only the originating session leaf key can install its approved grant",
            ));
        }
        if rec.stage != AccessRequestStage::ApprovedIssued
            && rec.stage != AccessRequestStage::Installed
        {
            return Err(SdkError::InvalidInput(
                "access request must be ApprovedIssued before installation",
            ));
        }
        if rec.decided_at.is_some_and(|decided| now < decided) {
            return Err(SdkError::InvalidInput(
                "installation timestamp precedes approval timestamp",
            ));
        }
        if rec.approved_exp.is_some_and(|exp| now >= exp) {
            return Err(SdkError::InvalidInput(
                "approved grant expired before installation",
            ));
        }
        let chain_bytes = rec
            .issued_chain_bytes
            .clone()
            .ok_or(SdkError::InvalidInput("missing issued chain bytes"))?;
        Ok((rec.to_view(), chain_bytes))
    }

    /// Mark an `ApprovedIssued` grant as `Installed` once loaded into the session keyring,
    /// authenticated by the originating session `requester_leaf_key` (`Spec 0021 §3.2.2`).
    pub fn record_installed(
        &self,
        request_id: ObjectId,
        requester_leaf_key: &KeyPair,
        now: u64,
    ) -> Result<(AccessRequestView, Vec<u8>), SdkError> {
        let mut records = self.read_raw_records()?;
        let rec = records
            .iter_mut()
            .find(|r| r.request_id == request_id)
            .ok_or(SdkError::InvalidInput("unknown access request_id"))?;
        rec.verify_pop()?;
        if rec.requester_leaf_pub != requester_leaf_key.public_key() {
            return Err(SdkError::InvalidInput(
                "only the originating session leaf key can install its approved grant",
            ));
        }
        if rec.stage != AccessRequestStage::ApprovedIssued
            && rec.stage != AccessRequestStage::Installed
        {
            return Err(SdkError::InvalidInput(
                "access request must be ApprovedIssued before installation",
            ));
        }
        if rec.decided_at.is_some_and(|decided| now < decided) {
            return Err(SdkError::InvalidInput(
                "installation timestamp precedes approval timestamp",
            ));
        }
        if rec.approved_exp.is_some_and(|exp| now >= exp) {
            rec.stage = AccessRequestStage::Expired;
            self.save_all_records(&records)?;
            return Err(SdkError::InvalidInput(
                "approved grant expired before installation",
            ));
        }
        let chain_bytes = rec
            .issued_chain_bytes
            .clone()
            .ok_or(SdkError::InvalidInput("missing issued chain bytes"))?;
        if rec.stage == AccessRequestStage::ApprovedIssued {
            rec.stage = AccessRequestStage::Installed;
            rec.installed_at = Some(now);
            let view = rec.to_view();
            self.save_all_records(&records)?;
            return Ok((view, chain_bytes));
        }
        Ok((rec.to_view(), chain_bytes))
    }

    /// List all stored access requests with expiry state projected at `now` (`Spec 0029 §4.4`).
    pub fn list_requests(&self, now: u64) -> Result<Vec<AccessRequestView>, SdkError> {
        let mut records = self.read_raw_records()?;
        let mut out = Vec::with_capacity(records.len());
        for rec in &mut records {
            rec.verify_pop()?;
            if rec.stage == AccessRequestStage::Pending && now >= rec.deadline_ceiling {
                rec.stage = AccessRequestStage::Expired;
            }
            if rec.stage == AccessRequestStage::ApprovedIssued
                && rec.approved_exp.is_some_and(|exp| now >= exp)
            {
                rec.stage = AccessRequestStage::Expired;
            }
            out.push(rec.to_view());
        }
        out.sort_by(|a, b| {
            a.requested_at
                .cmp(&b.requested_at)
                .then_with(|| a.request_id.as_bytes().cmp(b.request_id.as_bytes()))
        });
        Ok(out)
    }

    /// Resolve a full 32-hex request ID or `4..=31`-hex prefix (`Spec 0029 §4.4`).
    pub fn resolve_request_id(
        &self,
        raw: &str,
    ) -> Result<ObjectId, capgate_protocol::IdPrefixError> {
        let records = self
            .read_raw_records()
            .map_err(|_| capgate_protocol::IdPrefixError::NotFound)?;
        let ids: Vec<ObjectId> = records.iter().map(|r| r.request_id).collect();
        capgate_protocol::resolve_hex_id_prefix(raw, &ids)
    }

    fn read_raw_records(&self) -> Result<Vec<StoredAccessRecord>, SdkError> {
        let path = self.db_path();
        let file = match open_regular(&path) {
            Ok(f) => f,
            Err(capgate_files::InputError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(e) => return Err(e.into()),
        };
        let raw = read_bounded(file, MAX_INPUT_BYTES)?;
        decode_store_records(&raw)
    }

    fn save_all_records(&self, records: &[StoredAccessRecord]) -> Result<(), SdkError> {
        let bytes = encode_store_records(records)?;
        let tmp_path = self.root.join("requests.bin.tmp");
        write_private_file(&tmp_path, &bytes)?;
        std::fs::rename(&tmp_path, self.db_path())?;
        Ok(())
    }
}

fn validate_submission_inputs(
    epoch: &ValidatedEpoch,
    req: &AccessRequestSubmission<'_>,
) -> Result<(), SdkError> {
    if epoch.policy().schema < SCHEMA_VERSION_V2 {
        return Err(SdkError::InvalidInput(
            "cross-branch dynamic access elevation requires Policy.schema >= 2",
        ));
    }
    if req.namespace_id == 0 || req.op_mask == 0 || req.requested_duration_s == 0 {
        return Err(SdkError::InvalidInput(
            "namespace_id, op_mask, and requested_duration_s must be > 0",
        ));
    }
    if req.target_scope.match_mode() != MatchMode::Exact {
        return Err(SdkError::InvalidInput(
            "dynamic access elevation requires an Exact target scope (no wildcard approvals)",
        ));
    }
    if (req.namespace_id == capgate_protocol::NAMESPACE_FILESYSTEM)
        != (req.target_scope.kind() == capgate_protocol::ScopeKind::FsPath)
    {
        return Err(SdkError::InvalidInput(
            "target scope kind disagrees with requested namespace_id",
        ));
    }
    if req.namespace_id == capgate_protocol::NAMESPACE_FILESYSTEM
        && (req.op_mask & !capgate_protocol::KNOWN_CAPS_MASK) != 0
    {
        return Err(SdkError::InvalidInput(
            "filesystem access request op_mask contains unknown capability bits",
        ));
    }
    Ok(())
}

fn compute_request_ceiling(
    epoch: &ValidatedEpoch,
    session_chain: &DelegationChain,
    req: &AccessRequestSubmission<'_>,
) -> Result<u64, SdkError> {
    let session_exp = effective_chain_exp(session_chain)?;
    let requested_exp = req.now.saturating_add(req.requested_duration_s);
    let ttl_exp = req.now.saturating_add(epoch.policy().ttl_limit);
    let ceiling = requested_exp.min(session_exp).min(ttl_exp);
    if ceiling <= req.now {
        return Err(SdkError::InvalidInput(
            "originating session chain has already expired",
        ));
    }
    Ok(ceiling)
}

fn escape_untrusted_reason(reason: &str) -> Result<String, SdkError> {
    if reason.len() > MAX_REASON_BYTES {
        return Err(SdkError::InvalidInput(
            "access request reason exceeds 512 bytes",
        ));
    }
    let mut escaped = String::with_capacity(reason.len());
    for ch in reason.chars() {
        if ch.is_control() {
            escaped.push(' ');
        } else {
            escaped.push(ch);
        }
    }
    Ok(escaped.trim().to_owned())
}

fn expire_authenticated_leaf_pending(
    records: &mut [StoredAccessRecord],
    leaf_kid: &[u8; 32],
    now: u64,
) {
    for rec in records {
        if rec.stage == AccessRequestStage::Pending
            && &key_id(&rec.requester_leaf_pub) == leaf_kid
            && now >= rec.requested_at
            && now >= rec.deadline_ceiling
        {
            rec.stage = AccessRequestStage::Expired;
        }
    }
}

fn find_coalesced_pending<'a>(
    records: &'a [StoredAccessRecord],
    verified_session: &capgate_crypto::VerifiedChain,
    req: &AccessRequestSubmission<'_>,
) -> Option<&'a StoredAccessRecord> {
    let session_cd = *verified_session.chain_digest.as_bytes();
    records.iter().find(|r| {
        r.stage == AccessRequestStage::Pending
            && req.now < r.deadline_ceiling
            && key_id(&r.requester_leaf_pub) == verified_session.leaf_kid
            && r.session_chain_digest() == session_cd
            && r.namespace_id == req.namespace_id
            && r.op_mask == req.op_mask
            && r.target_scope == req.target_scope
    })
}

fn enforce_rate_limits(
    records: &[StoredAccessRecord],
    leaf_kid: &[u8; 32],
    now: u64,
    max_pending: usize,
    max_window: usize,
) -> Result<(), SdkError> {
    let pending_cnt = records
        .iter()
        .filter(|r| {
            r.stage == AccessRequestStage::Pending && &key_id(&r.requester_leaf_pub) == leaf_kid
        })
        .count();
    if pending_cnt >= max_pending {
        return Err(SdkError::InvalidInput(
            "access request rate limit exceeded (too many pending requests for session)",
        ));
    }
    let window_start = now.saturating_sub(RATE_WINDOW_S);
    let recent_cnt = records
        .iter()
        .filter(|r| &key_id(&r.requester_leaf_pub) == leaf_kid && r.requested_at >= window_start)
        .count();
    if recent_cnt >= max_window {
        return Err(SdkError::InvalidInput(
            "access request rate limit exceeded (request flood in sliding window)",
        ));
    }
    Ok(())
}

fn build_signed_access_record(
    epoch: &ValidatedEpoch,
    req: AccessRequestSubmission<'_>,
    deadline_ceiling: u64,
    escaped_reason: String,
) -> Result<StoredAccessRecord, SdkError> {
    let request_id = random_object_id()?;
    let pol_digest = *policy_digest(epoch.policy()).as_bytes();
    let mut rec = StoredAccessRecord {
        request_id,
        deployment: epoch.policy().deployment.clone(),
        policy_digest: pol_digest,
        requester_leaf_pub: req.leaf_key.public_key(),
        session_chain_bytes: req.session_chain_bytes.to_vec(),
        namespace_id: req.namespace_id,
        op_mask: req.op_mask,
        target_scope: req.target_scope,
        requested_at: req.now,
        deadline_ceiling,
        escaped_reason,
        pop_signature: Vec::new(),
        stage: AccessRequestStage::Pending,
        decided_by_kid: None,
        decided_at: None,
        approved_exp: None,
        issued_chain_bytes: None,
        installed_at: None,
    };
    let pop_payload = rec.pop_transcript_bytes();
    rec.pop_signature = req
        .leaf_key
        .sign_broker_record(ACCESS_POP_ROLE, &pop_payload)?;
    rec.verify_pop()?;
    Ok(rec)
}

fn find_pending_index(
    records: &[StoredAccessRecord],
    epoch: &ValidatedEpoch,
    request_id: ObjectId,
    now: u64,
) -> Result<usize, SdkError> {
    let idx = records
        .iter()
        .position(|r| r.request_id == request_id)
        .ok_or(SdkError::InvalidInput("unknown access request_id"))?;
    let _ = validate_pending_record(&records[idx], epoch, now)?;
    Ok(idx)
}

fn find_mutable_pending_ref<'a>(
    records: &'a [StoredAccessRecord],
    epoch: &ValidatedEpoch,
    request_id: ObjectId,
    now: u64,
) -> Result<&'a StoredAccessRecord, SdkError> {
    let rec = records
        .iter()
        .find(|r| r.request_id == request_id)
        .ok_or(SdkError::InvalidInput("unknown access request_id"))?;
    validate_pending_record(rec, epoch, now)
}

fn validate_pending_record<'a>(
    rec: &'a StoredAccessRecord,
    epoch: &ValidatedEpoch,
    now: u64,
) -> Result<&'a StoredAccessRecord, SdkError> {
    rec.verify_pop()?;
    if rec.deployment != epoch.policy().deployment {
        return Err(SdkError::InvalidInput(
            "access request deployment disagrees with supplied policy",
        ));
    }
    if rec.policy_digest != *policy_digest(epoch.policy()).as_bytes() {
        return Err(SdkError::InvalidInput(
            "access request policy_digest disagrees with active policy",
        ));
    }
    if now < rec.requested_at {
        return Err(SdkError::InvalidInput(
            "decision timestamp precedes request timestamp",
        ));
    }
    if rec.stage != AccessRequestStage::Pending || now >= rec.deadline_ceiling {
        return Err(SdkError::InvalidInput(
            "access request is no longer Pending or has expired",
        ));
    }
    let session_chain = DelegationChain::decode_exact(&rec.session_chain_bytes)?;
    let _ = verify_chain(&session_chain, epoch, now)?;
    Ok(rec)
}

fn issue_tethered_chain(
    epoch: &ValidatedEpoch,
    rec: &StoredAccessRecord,
    authority: ApprovalAuthority<'_>,
    approved_duration_opt: Option<u64>,
    quotas: Vec<QuotaLimit>,
    now: u64,
) -> Result<(Vec<u8>, [u8; 32], u64), SdkError> {
    let dep_spec = [(rec.session_chain_bytes.as_slice(), None)];
    let (deps, _) = extract_chain_dependencies(&dep_spec, &rec.deployment)?;
    match authority {
        ApprovalAuthority::SingleKey {
            issuer_key,
            issuer_chain_bytes,
        } => issue_single_key_tethered_chain(
            epoch,
            rec,
            (issuer_key, issuer_chain_bytes),
            (approved_duration_opt, quotas, deps, now),
        ),
        ApprovalAuthority::ThresholdQuorum {
            threshold_pub,
            issuer_chain_bytes,
            intent_bytes,
            share_blobs,
        } => issue_threshold_tethered_chain(
            epoch,
            rec,
            ThresholdQuorumInput {
                threshold_pub,
                issuer_chain_bytes,
                intent_bytes,
                share_blobs,
            },
            (approved_duration_opt, quotas, deps, now),
        ),
    }
}

fn issue_single_key_tethered_chain(
    epoch: &ValidatedEpoch,
    rec: &StoredAccessRecord,
    issuer: (&KeyPair, Option<&[u8]>),
    opts: (
        Option<u64>,
        Vec<QuotaLimit>,
        Vec<capgate_protocol::TombstoneDependency>,
        u64,
    ),
) -> Result<(Vec<u8>, [u8; 32], u64), SdkError> {
    let (issuer_key, issuer_chain_bytes) = issuer;
    let (approved_duration_opt, quotas, deps, now) = opts;
    let issuer_pub = issuer_key.public_key();
    verify_single_approver_separation(&issuer_pub, &rec.requester_leaf_pub)?;
    let issuer_exp = verify_issuing_branch(epoch, &issuer_pub, issuer_chain_bytes, rec, now)?;
    let final_exp = clamp_approved_exp(epoch, rec, approved_duration_opt, issuer_exp, now)?;
    let params = build_supplemental_grant_params(rec, quotas, now, final_exp);
    let bytes = match issuer_chain_bytes {
        None => mint_root_grant_v3(
            issuer_key,
            &rec.requester_leaf_pub,
            rec.deployment.clone(),
            params,
            deps,
        )?,
        Some(parent_bytes) => attenuate_grant_v3(
            issuer_key,
            parent_bytes,
            &rec.requester_leaf_pub,
            params,
            deps,
        )?,
    };
    Ok((bytes, issuer_key.kid(), final_exp))
}

struct ThresholdQuorumInput<'a> {
    threshold_pub: &'a EncodedKey,
    issuer_chain_bytes: Option<&'a [u8]>,
    intent_bytes: &'a [u8],
    share_blobs: &'a [Vec<u8>],
}

fn issue_threshold_tethered_chain(
    epoch: &ValidatedEpoch,
    rec: &StoredAccessRecord,
    quorum: ThresholdQuorumInput<'_>,
    opts: (
        Option<u64>,
        Vec<QuotaLimit>,
        Vec<capgate_protocol::TombstoneDependency>,
        u64,
    ),
) -> Result<(Vec<u8>, [u8; 32], u64), SdkError> {
    let ThresholdQuorumInput {
        threshold_pub,
        issuer_chain_bytes,
        intent_bytes,
        share_blobs,
    } = quorum;
    let (approved_duration_opt, mut quotas, deps, now) = opts;
    quotas.sort_by_key(|q| q.slot_id());
    verify_threshold_approver_separation(threshold_pub, &rec.requester_leaf_pub)?;
    let issuer_exp = verify_issuing_branch(epoch, threshold_pub, issuer_chain_bytes, rec, now)?;
    let final_exp = clamp_approved_exp(epoch, rec, approved_duration_opt, issuer_exp, now)?;
    let bytes = assemble_threshold_intent(intent_bytes, share_blobs)?;
    let approved_exp = verify_assembled_threshold_chain(
        epoch,
        rec,
        (threshold_pub, issuer_chain_bytes, &bytes),
        (&quotas, &deps, now, final_exp),
    )?;
    Ok((bytes, key_id(threshold_pub), approved_exp))
}

fn verify_assembled_threshold_chain(
    epoch: &ValidatedEpoch,
    rec: &StoredAccessRecord,
    assembled_ctx: (&EncodedKey, Option<&[u8]>, &[u8]),
    bounds: (
        &[QuotaLimit],
        &[capgate_protocol::TombstoneDependency],
        u64,
        u64,
    ),
) -> Result<u64, SdkError> {
    let (threshold_pub, issuer_chain_bytes, chain_bytes) = assembled_ctx;
    let (quotas, required_deps, now, final_exp) = bounds;
    let chain = DelegationChain::decode_exact(chain_bytes)?;
    let _ = verify_chain(&chain, epoch, now)?;
    verify_assembled_parent_prefix(&chain, issuer_chain_bytes)?;
    let leaf = chain
        .hops()
        .last()
        .ok_or(SdkError::InvalidInput("empty assembled threshold chain"))?;
    let hb = leaf.body();
    let th_kid = key_id(threshold_pub);
    let expected_deps = expected_threshold_dependencies(issuer_chain_bytes, required_deps)?;
    let quotas_match = leaf.v2_ext().is_some_and(|ext| ext.quotas() == quotas);
    let deps_exact = leaf.dependencies() == expected_deps.as_slice();
    if !leaf.is_v3()
        || hb.parent_kid != th_kid
        || hb.parent_suite != capgate_protocol::SuiteId::ThresholdV1
        || hb.child != rec.requester_leaf_pub
        || hb.deployment != rec.deployment
        || leaf.namespace_id() != rec.namespace_id
        || hb.scope != rec.target_scope
        || !leaf.excludes().is_empty()
        || !quotas_match
        || hb.mask != rec.op_mask
        || hb.can_delegate
        || hb.not_before > now
        || hb.exp <= now
        || hb.exp > final_exp
        || !deps_exact
    {
        return Err(SdkError::InvalidInput(
            "assembled threshold intent does not match authorized access request bounds",
        ));
    }
    Ok(hb.exp)
}

fn expected_threshold_dependencies(
    issuer_chain_bytes: Option<&[u8]>,
    required_deps: &[capgate_protocol::TombstoneDependency],
) -> Result<Vec<capgate_protocol::TombstoneDependency>, SdkError> {
    let mut deps = match issuer_chain_bytes {
        Some(parent_bytes) => {
            let parent = DelegationChain::decode_exact(parent_bytes)?;
            parent
                .hops()
                .last()
                .map(|h| h.dependencies().to_vec())
                .unwrap_or_default()
        }
        None => Vec::new(),
    };
    deps.extend_from_slice(required_deps);
    deps.sort_by_key(capgate_protocol::TombstoneDependency::to_bytes);
    deps.dedup();
    if deps.len() > capgate_protocol::MAX_HOP_DEPENDENCIES {
        return Err(SdkError::InvalidInput(
            "combined cross-branch dependencies exceed MAX_HOP_DEPENDENCIES (4)",
        ));
    }
    Ok(deps)
}

fn verify_assembled_parent_prefix(
    chain: &DelegationChain,
    issuer_chain_bytes: Option<&[u8]>,
) -> Result<(), SdkError> {
    match issuer_chain_bytes {
        None => {
            if chain.hops().len() != 1 {
                return Err(SdkError::InvalidInput(
                    "root threshold approval intent must produce a 1-hop chain",
                ));
            }
        }
        Some(parent_bytes) => {
            let parent = DelegationChain::decode_exact(parent_bytes)?;
            let plen = parent.hops().len();
            let prefix_ok = chain.hops().len() == plen + 1
                && parent
                    .hops()
                    .iter()
                    .zip(chain.hops().iter())
                    .all(|(p, c)| p.raw_signed() == c.raw_signed());
            if !prefix_ok {
                return Err(SdkError::InvalidInput(
                    "threshold approval intent prefix disagrees with --issuer-chain",
                ));
            }
        }
    }
    Ok(())
}

fn verify_single_approver_separation(
    approver_pub: &EncodedKey,
    requester_leaf_pub: &EncodedKey,
) -> Result<(), SdkError> {
    if key_id(approver_pub) == key_id(requester_leaf_pub) {
        return Err(SdkError::InvalidInput(
            "self-approval forbidden: approver key matches requester leaf key",
        ));
    }
    let req_comps: BTreeSet<Vec<u8>> = component_keys(requester_leaf_pub).into_iter().collect();
    if component_keys(approver_pub)
        .iter()
        .any(|c| req_comps.contains(c))
    {
        return Err(SdkError::InvalidInput(
            "self-approval forbidden: approver shares RFC 10073 component with requester",
        ));
    }
    Ok(())
}

fn verify_threshold_approver_separation(
    threshold_pub: &EncodedKey,
    requester_leaf_pub: &EncodedKey,
) -> Result<(), SdkError> {
    let _ = decode_canonical_threshold_key(threshold_pub)?;
    let req_kid = key_id(requester_leaf_pub);
    if expand_key_kids(threshold_pub).contains(&req_kid) {
        return Err(SdkError::InvalidInput(
            "self-approval forbidden: requester leaf key is a member of the approving quorum",
        ));
    }
    verify_single_approver_separation(threshold_pub, requester_leaf_pub)
}

fn verify_issuing_branch(
    epoch: &ValidatedEpoch,
    issuer_pub: &EncodedKey,
    issuer_chain_bytes: Option<&[u8]>,
    rec: &StoredAccessRecord,
    now: u64,
) -> Result<u64, SdkError> {
    let Some(parent_bytes) = issuer_chain_bytes else {
        let root_entry = epoch.lookup_key(&key_id(issuer_pub), TrustRole::Root, now)?;
        if &root_entry.key != issuer_pub {
            return Err(SdkError::Crypto(capgate_crypto::CryptoError::UntrustedKey));
        }
        return Ok(root_entry.valid_until);
    };
    let parent_chain = DelegationChain::decode_exact(parent_bytes)?;
    let verified = verify_chain(&parent_chain, epoch, now)?;
    if &verified.leaf_key != issuer_pub {
        return Err(SdkError::InvalidInput(
            "issuer key does not match issuer_chain leaf",
        ));
    }
    for hop in parent_chain.hops() {
        if !hop.body().can_delegate
            || hop.namespace_id() != rec.namespace_id
            || (hop.body().mask & rec.op_mask) != rec.op_mask
            || !carve_out_rule_matches(&hop.body().scope, hop.excludes(), &rec.target_scope)
        {
            return Err(SdkError::InvalidInput(
                "issuing branch does not authorize requested namespace, scope, or op_mask",
            ));
        }
    }
    effective_chain_exp(&parent_chain)
}

fn clamp_approved_exp(
    epoch: &ValidatedEpoch,
    rec: &StoredAccessRecord,
    approved_duration_opt: Option<u64>,
    issuer_exp: u64,
    now: u64,
) -> Result<u64, SdkError> {
    let approver_exp = match approved_duration_opt {
        Some(0) => {
            return Err(SdkError::InvalidInput(
                "approved duration must be > 0 seconds",
            ));
        }
        Some(dur) => now.saturating_add(dur),
        None => rec.deadline_ceiling,
    };
    let ttl_exp = now.saturating_add(epoch.policy().ttl_limit);
    let final_exp = rec
        .deadline_ceiling
        .min(approver_exp)
        .min(issuer_exp)
        .min(ttl_exp);
    if final_exp <= now {
        return Err(SdkError::InvalidInput(
            "clamped approval window is empty at current timestamp",
        ));
    }
    Ok(final_exp)
}

fn build_supplemental_grant_params(
    rec: &StoredAccessRecord,
    quotas: Vec<QuotaLimit>,
    now: u64,
    final_exp: u64,
) -> GrantV2Params {
    GrantV2Params {
        namespace_id: rec.namespace_id,
        scope: rec.target_scope,
        excludes: Vec::new(),
        quotas,
        mask: rec.op_mask,
        can_delegate: false,
        not_before: now,
        exp: final_exp,
    }
}

impl StoredAccessRecord {
    fn session_chain_digest(&self) -> [u8; 64] {
        *digest_slot(
            self.requester_leaf_pub.suite,
            DomainId::ChainDigest,
            &self.session_chain_bytes,
        )
        .as_bytes()
    }

    fn pop_transcript_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(512 + self.session_chain_bytes.len());
        self.request_id.encode(&mut w);
        self.deployment.encode(&mut w);
        w.write_bytes(&self.policy_digest);
        self.requester_leaf_pub.encode(&mut w);
        w.write_blob(&self.session_chain_bytes);
        w.write_u16(self.namespace_id);
        w.write_u64(self.op_mask);
        self.target_scope.encode(&mut w);
        w.write_u64(self.requested_at);
        w.write_u64(self.deadline_ceiling);
        w.into_bytes()
    }

    fn verify_pop(&self) -> Result<(), SdkError> {
        let payload = self.pop_transcript_bytes();
        verify_broker_record(
            &self.requester_leaf_pub,
            ACCESS_POP_ROLE,
            &payload,
            &self.pop_signature,
        )?;
        Ok(())
    }

    fn to_view(&self) -> AccessRequestView {
        self.to_view_with_stage(self.stage)
    }

    fn to_view_at(&self, now: u64) -> AccessRequestView {
        let effective_stage = match self.stage {
            AccessRequestStage::Pending if now >= self.deadline_ceiling => {
                AccessRequestStage::Expired
            }
            AccessRequestStage::ApprovedIssued
                if self.approved_exp.is_some_and(|exp| now >= exp) =>
            {
                AccessRequestStage::Expired
            }
            other => other,
        };
        self.to_view_with_stage(effective_stage)
    }

    fn to_view_with_stage(&self, stage: AccessRequestStage) -> AccessRequestView {
        let session_chain_id = DelegationChain::decode_exact(&self.session_chain_bytes)
            .map(|c| c.hops()[0].body().chain_id)
            .unwrap_or(self.request_id);
        AccessRequestView {
            request_id: self.request_id,
            deployment: self.deployment.clone(),
            policy_digest: self.policy_digest,
            requester_leaf_kid: key_id(&self.requester_leaf_pub),
            session_chain_id,
            session_chain_digest: self.session_chain_digest(),
            namespace_id: self.namespace_id,
            op_mask: self.op_mask,
            target_scope: self.target_scope,
            requested_at: self.requested_at,
            deadline_ceiling: self.deadline_ceiling,
            escaped_reason: self.escaped_reason.clone(),
            stage,
            decided_by_kid: self.decided_by_kid,
            decided_at: self.decided_at,
            approved_exp: self.approved_exp,
            issued_chain_sha512: self.issued_chain_bytes.as_deref().map(raw_sha512),
            installed_at: self.installed_at,
        }
    }

    fn encode(&self, w: &mut Writer) {
        self.request_id.encode(w);
        self.deployment.encode(w);
        w.write_bytes(&self.policy_digest);
        self.requester_leaf_pub.encode(w);
        w.write_blob(&self.session_chain_bytes);
        w.write_u16(self.namespace_id);
        w.write_u64(self.op_mask);
        self.target_scope.encode(w);
        w.write_u64(self.requested_at);
        w.write_u64(self.deadline_ceiling);
        w.write_blob(self.escaped_reason.as_bytes());
        w.write_blob(&self.pop_signature);
        w.write_u8(self.stage as u8);
        encode_opt_array32(w, self.decided_by_kid.as_ref());
        encode_opt_u64(w, self.decided_at);
        encode_opt_u64(w, self.approved_exp);
        match &self.issued_chain_bytes {
            Some(bytes) => {
                w.write_bool(true);
                w.write_blob(bytes);
            }
            None => w.write_bool(false),
        }
        encode_opt_u64(w, self.installed_at);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, SdkError> {
        let request_id = ObjectId::decode(r)?;
        let deployment = Deployment::decode(r)?;
        let policy_digest = r.read_array::<64>()?;
        let requester_leaf_pub = EncodedKey::decode(r)?;
        let session_chain_bytes = r
            .read_blob(capgate_protocol::MAX_CHAIN_BYTES, "access.session_chain")?
            .to_vec();
        let namespace_id = r.read_u16()?;
        let op_mask = r.read_u64()?;
        let target_scope = ResourceScope::decode(r)?;
        let requested_at = r.read_u64()?;
        let deadline_ceiling = r.read_u64()?;
        let reason_bytes = r.read_blob(MAX_REASON_BYTES, "access.reason")?;
        let raw_reason = core::str::from_utf8(reason_bytes)
            .map_err(|_| SdkError::InvalidInput("access.reason must be UTF-8"))?;
        let escaped_reason = escape_untrusted_reason(raw_reason)?;
        let pop_signature = r.read_blob(64 * 1024, "access.pop_sig")?.to_vec();
        let stage_raw = r.read_u8()?;
        let stage = AccessRequestStage::from_u8(stage_raw).ok_or(ProtocolError::InvalidEnum {
            field: "access.stage",
            value: stage_raw,
        })?;
        let decided_by_kid = decode_opt_array32(r)?;
        let decided_at = decode_opt_u64(r)?;
        let approved_exp = decode_opt_u64(r)?;
        let issued_chain_bytes = if r.read_bool()? {
            Some(
                r.read_blob(capgate_protocol::MAX_CHAIN_BYTES, "access.issued_chain")?
                    .to_vec(),
            )
        } else {
            None
        };
        let installed_at = decode_opt_u64(r)?;
        Ok(Self {
            request_id,
            deployment,
            policy_digest,
            requester_leaf_pub,
            session_chain_bytes,
            namespace_id,
            op_mask,
            target_scope,
            requested_at,
            deadline_ceiling,
            escaped_reason,
            pop_signature,
            stage,
            decided_by_kid,
            decided_at,
            approved_exp,
            issued_chain_bytes,
            installed_at,
        })
    }
}

fn encode_opt_array32(w: &mut Writer, opt: Option<&[u8; 32]>) {
    match opt {
        Some(arr) => {
            w.write_bool(true);
            w.write_bytes(arr);
        }
        None => w.write_bool(false),
    }
}

fn decode_opt_array32(r: &mut Reader<'_>) -> Result<Option<[u8; 32]>, ProtocolError> {
    if r.read_bool()? {
        Ok(Some(r.read_array::<32>()?))
    } else {
        Ok(None)
    }
}

fn encode_opt_u64(w: &mut Writer, opt: Option<u64>) {
    match opt {
        Some(v) => {
            w.write_bool(true);
            w.write_u64(v);
        }
        None => w.write_bool(false),
    }
}

fn decode_opt_u64(r: &mut Reader<'_>) -> Result<Option<u64>, ProtocolError> {
    if r.read_bool()? {
        Ok(Some(r.read_u64()?))
    } else {
        Ok(None)
    }
}

fn encode_store_records(records: &[StoredAccessRecord]) -> Result<Vec<u8>, SdkError> {
    if records.len() > MAX_ACCESS_RECORDS {
        return Err(SdkError::InvalidInput("access store exceeds 1024 records"));
    }
    let mut w = Writer::with_capacity(256 * records.len() + 16);
    w.write_bytes(ACCESS_STORE_MAGIC);
    w.write_u16(ACCESS_STORE_VERSION);
    w.write_u32(records.len() as u32);
    for rec in records {
        rec.encode(&mut w);
    }
    Ok(w.into_bytes())
}

fn decode_store_records(bytes: &[u8]) -> Result<Vec<StoredAccessRecord>, SdkError> {
    let mut r = Reader::new(bytes);
    if r.read_array::<4>()? != *ACCESS_STORE_MAGIC {
        return Err(SdkError::Protocol(ProtocolError::InvalidMagic));
    }
    let ver = r.read_u16()?;
    if ver != ACCESS_STORE_VERSION {
        return Err(SdkError::Protocol(ProtocolError::UnsupportedVersion(ver)));
    }
    let count = r.read_u32()? as usize;
    if count > MAX_ACCESS_RECORDS {
        return Err(SdkError::Protocol(ProtocolError::LengthOutOfBounds {
            field: "access.records",
            len: count,
        }));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(StoredAccessRecord::decode(&mut r)?);
    }
    r.finish()?;
    Ok(out)
}

fn ensure_private_store_dir(dir: &Path) -> Result<(), SdkError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SdkError::InvalidInput(
                "access store path must be a regular directory (not a symlink)",
            ));
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), SdkError> {
    let _ = std::fs::remove_file(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
}
