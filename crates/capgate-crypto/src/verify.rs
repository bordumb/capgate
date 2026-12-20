//! Trust bundle validation, delegation chain verification, action/revocation verification,
//! signed record emission, and genesis-to-head offline audit log verification (Spec 0001 §4.A, §4.E).

use crate::{
    CryptoError, KeyPair, digest_slot, key_id, policy_digest, trust_digest, verify_domain,
};
use capgate_protocol::{
    ActionRequestFields, ActionSubmission, AuthRecordBody, BackendId, CallOperation,
    CanonicalDigest64, CheckpointRecordBody, DecisionKind, DelegationChain, Deployment,
    DispatchRecordBody, DomainId, EncodedKey, EvaluateActionRequestV1, ExecOutcome, ExecRecordBody,
    HOST_FLAGS_ENFORCED_ALL, MAX_HOPS, ObjectId, ParsedRecord, PolicyRecord, ProtocolError, Reader,
    RecordDomain, RequestKind, RevokeRequestV1, RevokeSubmission, SuiteId, TrustBundle, TrustEntry,
    TrustRole, decode_envelope, evaluate_action, verify_decision_response,
};
use std::collections::{BTreeMap, BTreeSet};

/// Extract visible component public keys from an `EncodedKey` to detect RFC 10073 §9.3 reuse.
pub fn component_keys(key: &EncodedKey) -> Vec<Vec<u8>> {
    match key.suite {
        SuiteId::HybridEd25519MlDsa65 => {
            if key.raw.len() == 1952 + 32 {
                let (ml, ed) = key.raw.split_at(1952);
                vec![ml.to_vec(), ed.to_vec()]
            } else {
                vec![key.raw.clone()]
            }
        }
        SuiteId::Cnsa2MlDsa87 | SuiteId::Ed25519Compat => vec![key.raw.clone()],
    }
}

/// An immutable, validated `(PolicyRecord, TrustBundle)` snapshot for a single epoch.
#[derive(Debug, Clone)]
pub struct ValidatedEpoch {
    policy: PolicyRecord,
    policy_bytes: Vec<u8>,
    policy_digest: CanonicalDigest64,
    trust: TrustBundle,
    trust_bytes: Vec<u8>,
    trust_digest: CanonicalDigest64,
    keys_by_kid: BTreeMap<[u8; 32], TrustEntry>,
}

impl ValidatedEpoch {
    pub fn validate(policy: PolicyRecord, trust: TrustBundle) -> Result<Self, CryptoError> {
        // Re-decode canonical bytes so public struct inputs cannot bypass TTL, skew, schema,
        // entry count, key length, or validity-window checks.
        let policy_bytes = policy.to_bytes();
        let policy = PolicyRecord::decode_exact(&policy_bytes)?;
        let trust_bytes = trust.to_bytes();
        let trust = TrustBundle::decode_exact(&trust_bytes)?;

        if policy.epoch != trust.epoch {
            return Err(CryptoError::PolicyMismatch(
                "policy and trust epochs disagree",
            ));
        }
        let commit_suite = policy.profile.commitment_suite();
        let expected_trust_digest = trust_digest(commit_suite, &trust);
        if expected_trust_digest != policy.trust_digest {
            return Err(CryptoError::PolicyMismatch("trust_digest mismatch"));
        }

        // Verify strict (role, kid) sort order, unique key IDs, allowed suites, and component separation.
        let mut prev_sort_key: Option<(TrustRole, [u8; 32])> = None;
        let mut keys_by_kid = BTreeMap::new();
        let mut seen_components = BTreeSet::new();
        for entry in &trust.entries {
            if !policy.profile.allows_suite(entry.key.suite) {
                return Err(CryptoError::SuiteRejectedByProfile(entry.key.suite));
            }
            let kid = key_id(&entry.key);
            let sort_key = (entry.role, kid);
            if let Some(prev) = prev_sort_key
                && sort_key <= prev
            {
                return Err(CryptoError::Protocol(ProtocolError::InvalidTrustOrder));
            }
            if keys_by_kid.insert(kid, entry.clone()).is_some() {
                return Err(CryptoError::AmbiguousKeyId);
            }
            for comp in component_keys(&entry.key) {
                if !seen_components.insert(comp) {
                    return Err(CryptoError::InvalidKeyEncoding(
                        "component public key reused across trust entries (RFC 10073 §9.3)",
                    ));
                }
            }
            prev_sort_key = Some(sort_key);
        }

        let policy_digest_val = policy_digest(&policy);
        Ok(Self {
            policy,
            policy_bytes,
            policy_digest: policy_digest_val,
            trust,
            trust_bytes,
            trust_digest: expected_trust_digest,
            keys_by_kid,
        })
    }

    pub const fn policy(&self) -> &PolicyRecord {
        &self.policy
    }
    pub fn policy_bytes(&self) -> &[u8] {
        &self.policy_bytes
    }
    pub const fn policy_digest(&self) -> CanonicalDigest64 {
        self.policy_digest
    }
    pub const fn trust(&self) -> &TrustBundle {
        &self.trust
    }
    pub fn trust_bytes(&self) -> &[u8] {
        &self.trust_bytes
    }
    pub const fn trust_digest(&self) -> CanonicalDigest64 {
        self.trust_digest
    }

    pub fn lookup_key(
        &self,
        kid: &[u8; 32],
        expected_role: TrustRole,
        at: u64,
    ) -> Result<&TrustEntry, CryptoError> {
        let entry = self.keys_by_kid.get(kid).ok_or(CryptoError::UntrustedKey)?;
        if entry.role != expected_role {
            return Err(CryptoError::KeyRoleMismatch);
        }
        if at < entry.valid_from || at >= entry.valid_until {
            return Err(CryptoError::KeyNotValidAt { at });
        }
        if entry.revoked_at != 0 && at >= entry.revoked_at {
            return Err(CryptoError::KeyRevoked { at });
        }
        Ok(entry)
    }

    pub fn is_trusted_kid(&self, kid: &[u8; 32]) -> bool {
        self.keys_by_kid.contains_key(kid)
    }

    pub fn entries(&self) -> &[TrustEntry] {
        &self.trust.entries
    }
}

/// Unique key identifying a hop's permanent revocation tombstone (§4.A.4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TombstoneKey {
    pub deployment_bytes: Vec<u8>,
    pub root_kid: [u8; 32],
    pub chain_id: ObjectId,
    pub parent_kid: [u8; 32],
    pub previous: [u8; 64],
    pub revocation_id: ObjectId,
}

impl TombstoneKey {
    pub fn from_hop(
        deployment: &Deployment,
        root_kid: [u8; 32],
        hop: &capgate_protocol::HopBody,
    ) -> Self {
        Self {
            deployment_bytes: deployment.to_bytes(),
            root_kid,
            chain_id: hop.chain_id,
            parent_kid: hop.parent_kid,
            previous: hop.previous,
            revocation_id: hop.revocation_id,
        }
    }
}

/// Unique key identifying a leaf replay sequence stream (§4.D.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamKey {
    pub deployment_bytes: Vec<u8>,
    pub root_kid: [u8; 32],
    pub chain_id: ObjectId,
    pub leaf_kid: [u8; 32],
}

/// Authenticated delegation chain verified against a `ValidatedEpoch` at time `at`.
#[derive(Debug, Clone)]
pub struct VerifiedChain {
    pub root_kid: [u8; 32],
    pub root_suite: SuiteId,
    pub chain_id: ObjectId,
    pub leaf_key: EncodedKey,
    pub leaf_kid: [u8; 32],
    pub chain_digest: CanonicalDigest64,
    pub hop_kids: Vec<[u8; 32]>,
    pub tombstones: Vec<TombstoneKey>,
}

/// Verify a `DelegationChain` statically against `epoch` (rechecking root validity at `at`).
pub fn verify_chain(
    chain: &DelegationChain,
    epoch: &ValidatedEpoch,
    at: u64,
) -> Result<VerifiedChain, CryptoError> {
    let hops = chain.hops();
    if hops.is_empty() || hops.len() > MAX_HOPS {
        return Err(CryptoError::InvalidDelegation("hop count must be 1..=8"));
    }
    let root_hop = hops[0].body();
    let root_entry = epoch.lookup_key(&root_hop.parent_kid, TrustRole::Root, at)?;
    let root_kid = root_hop.parent_kid;
    let root_suite = root_entry.key.suite;

    if root_hop.parent_suite != root_suite {
        return Err(CryptoError::InvalidDelegation("root parent_suite mismatch"));
    }
    if root_hop.previous != [0u8; 64] {
        return Err(CryptoError::InvalidDelegation(
            "hop 0 previous must be zero",
        ));
    }

    let mut seen_kids = BTreeSet::new();
    seen_kids.insert(root_kid);
    // Seed component separation set from EVERY trusted entry (root + receipt signers).
    let mut seen_components: BTreeSet<Vec<u8>> = epoch
        .entries()
        .iter()
        .flat_map(|e| component_keys(&e.key))
        .collect();
    let mut seen_rev_ids = BTreeSet::new();
    let mut prev_issuer = root_entry.key.clone();
    let mut prev_kid = root_kid;
    let mut prev_digest = [0u8; 64];
    let mut hop_kids = Vec::with_capacity(hops.len());
    let mut tombstones = Vec::with_capacity(hops.len());

    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        if h.index as usize != i {
            return Err(CryptoError::InvalidDelegation("hop index mismatch"));
        }
        if h.chain_id != root_hop.chain_id {
            return Err(CryptoError::InvalidDelegation(
                "chain_id mismatch across hops",
            ));
        }
        if h.deployment != epoch.policy.deployment {
            return Err(CryptoError::InvalidDelegation("deployment mismatch"));
        }
        if !seen_rev_ids.insert(h.revocation_id) {
            return Err(CryptoError::InvalidDelegation(
                "duplicate revocation_id in chain",
            ));
        }
        if h.parent_kid != prev_kid || h.parent_suite != prev_issuer.suite {
            return Err(CryptoError::InvalidDelegation("parent key/suite mismatch"));
        }
        if !epoch.policy.profile.allows_suite(h.child.suite) {
            return Err(CryptoError::SuiteRejectedByProfile(h.child.suite));
        }
        if !epoch
            .policy
            .profile
            .allows_edge(prev_issuer.suite, h.child.suite)
        {
            return Err(CryptoError::EdgeRejectedByProfile {
                parent: prev_issuer.suite,
                child: h.child.suite,
            });
        }
        if i > 0 && !hops[i - 1].body().can_delegate {
            return Err(CryptoError::InvalidDelegation("parent lacks can_delegate"));
        }
        if h.previous != prev_digest {
            return Err(CryptoError::InvalidDelegation(
                "previous hop digest mismatch",
            ));
        }
        if h.not_before < root_entry.valid_from || h.exp > root_entry.valid_until {
            return Err(CryptoError::InvalidDelegation(
                "grant exceeds root validity interval",
            ));
        }
        if h.exp.saturating_sub(h.not_before) > epoch.policy.ttl_limit {
            return Err(CryptoError::InvalidDelegation(
                "grant exceeds policy ttl_limit",
            ));
        }
        let child_kid = key_id(&h.child);
        if epoch.is_trusted_kid(&child_kid) {
            return Err(CryptoError::InvalidDelegation(
                "cannot delegate to a root or receipt key",
            ));
        }
        if !seen_kids.insert(child_kid) {
            return Err(CryptoError::InvalidDelegation(
                "repeated key in delegation chain",
            ));
        }
        for comp in component_keys(&h.child) {
            if !seen_components.insert(comp) {
                return Err(CryptoError::InvalidDelegation(
                    "component public key reused in delegation chain (RFC 10073 §9.3)",
                ));
            }
        }

        let domain = if i == 0 {
            DomainId::RootGrant
        } else {
            DomainId::DelegationHop
        };
        verify_domain(
            &prev_issuer,
            domain,
            hop_rec.body_bytes(),
            hop_rec.signature(),
        )?;

        prev_digest =
            digest_slot(prev_issuer.suite, DomainId::HopDigest, hop_rec.raw_signed()).into_bytes();
        prev_issuer = h.child.clone();
        prev_kid = child_kid;
        hop_kids.push(child_kid);
        tombstones.push(TombstoneKey::from_hop(&h.deployment, root_kid, h));
    }

    let leaf_suite = prev_issuer.suite;
    let chain_digest = digest_slot(leaf_suite, DomainId::ChainDigest, chain.raw());
    Ok(VerifiedChain {
        root_kid,
        root_suite,
        chain_id: root_hop.chain_id,
        leaf_key: prev_issuer,
        leaf_kid: prev_kid,
        chain_digest,
        hop_kids,
        tombstones,
    })
}

/// Opaque, freshly verified `ActionSubmission` owning its exact signed bytes and evaluation time.
/// Cannot be cross-paired with a different submission when constructing the CPGE frame.
#[derive(Debug, Clone)]
pub struct VerifiedAction {
    submission: ActionSubmission,
    evaluated_at: u64,
    chain: VerifiedChain,
    stream: StreamKey,
    action_digest: CanonicalDigest64,
}

impl VerifiedAction {
    pub const fn submission(&self) -> &ActionSubmission {
        &self.submission
    }
    pub const fn evaluated_at(&self) -> u64 {
        self.evaluated_at
    }
    pub const fn chain(&self) -> &VerifiedChain {
        &self.chain
    }
    pub const fn stream(&self) -> &StreamKey {
        &self.stream
    }
    pub const fn action_digest(&self) -> CanonicalDigest64 {
        self.action_digest
    }

    /// Build the canonical `EvaluateActionRequestV1` CPGE bytes solely from this verified object.
    pub fn build_eval_envelope(
        &self,
        state_seq: u64,
        state_revoked: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        let hops = self.submission.chain().hops();
        let mut hop_caps = [0u64; MAX_HOPS];
        let mut hop_not_before = [0u64; MAX_HOPS];
        let mut hop_exp_s = [0u64; MAX_HOPS];
        let mut hop_scopes = core::array::from_fn(|_| None);
        for (i, hop_rec) in hops.iter().enumerate() {
            let h = hop_rec.body();
            hop_caps[i] = h.mask;
            hop_not_before[i] = h.not_before;
            hop_exp_s[i] = h.exp;
            hop_scopes[i] = Some(h.scope);
        }
        let req = EvaluateActionRequestV1::new(ActionRequestFields {
            hop_count: hops.len() as u8,
            hash_alg: self.chain.leaf_key.suite.hash_alg(),
            now_unix_s: self.evaluated_at,
            state_seq,
            state_revoked,
            action_seq: self.submission.action().seq(),
            requested_caps: self.submission.action().call().operation().required_mask(),
            req_resource: *self.submission.action().call().resource(),
            hop_caps,
            hop_not_before,
            hop_exp_s,
            hop_scopes,
            action_digest: self.action_digest,
            chain_digest: self.chain.chain_digest,
        })?;
        Ok(req.encode_envelope())
    }
}

pub fn check_freshness(now: u64, issued_at: u64, skew: u64) -> Result<(), CryptoError> {
    if now.abs_diff(issued_at) <= skew {
        Ok(())
    } else {
        Err(CryptoError::FreshnessFailed)
    }
}

/// Authenticate an `ActionSubmission` with mandatory freshness enforcement at `now`.
pub fn verify_action_submission(
    sub: &ActionSubmission,
    epoch: &ValidatedEpoch,
    now: u64,
) -> Result<VerifiedAction, CryptoError> {
    let chain = verify_chain(sub.chain(), epoch, now)?;
    let a = sub.action();
    if a.deployment() != &epoch.policy.deployment {
        return Err(CryptoError::BindingMismatch("action deployment mismatch"));
    }
    if a.policy_digest() != epoch.policy_digest.as_bytes() {
        return Err(CryptoError::PolicyMismatch("action policy_digest mismatch"));
    }
    if a.chain_id() != chain.chain_id {
        return Err(CryptoError::BindingMismatch("action chain_id mismatch"));
    }
    if a.chain_digest() != chain.chain_digest {
        return Err(CryptoError::BindingMismatch("action chain_digest mismatch"));
    }
    if a.leaf_kid() != &chain.leaf_kid {
        return Err(CryptoError::BindingMismatch("action leaf_kid mismatch"));
    }
    check_freshness(now, a.issued_at(), epoch.policy.skew)?;
    verify_domain(
        &chain.leaf_key,
        DomainId::ActionPoP,
        sub.action_bytes(),
        sub.signature(),
    )?;
    let action_digest = digest_slot(
        chain.leaf_key.suite,
        DomainId::ActionPoP,
        sub.action_bytes(),
    );
    let stream = StreamKey {
        deployment_bytes: epoch.policy.deployment.to_bytes(),
        root_kid: chain.root_kid,
        chain_id: chain.chain_id,
        leaf_kid: chain.leaf_kid,
    };
    Ok(VerifiedAction {
        submission: sub.clone(),
        evaluated_at: now,
        chain,
        stream,
        action_digest,
    })
}

/// Opaque, freshly verified `RevokeSubmission` owning its exact signed bytes and evaluation time.
#[derive(Debug, Clone)]
pub struct VerifiedRevocation {
    submission: RevokeSubmission,
    root_kid: [u8; 32],
    chain_id: ObjectId,
    issuer_kid: [u8; 32],
    issuer_suite: SuiteId,
    target_tombstone: TombstoneKey,
    issuer_prefix_tombstones: Vec<TombstoneKey>,
    target_digest: CanonicalDigest64,
    target_chain_digest: CanonicalDigest64,
    signed_by_root: bool,
}

impl VerifiedRevocation {
    pub const fn submission(&self) -> &RevokeSubmission {
        &self.submission
    }
    pub const fn root_kid(&self) -> &[u8; 32] {
        &self.root_kid
    }
    pub const fn chain_id(&self) -> ObjectId {
        self.chain_id
    }
    pub const fn issuer_kid(&self) -> &[u8; 32] {
        &self.issuer_kid
    }
    pub const fn issuer_suite(&self) -> SuiteId {
        self.issuer_suite
    }
    pub const fn target_tombstone(&self) -> &TombstoneKey {
        &self.target_tombstone
    }
    pub fn issuer_prefix_tombstones(&self) -> &[TombstoneKey] {
        &self.issuer_prefix_tombstones
    }
    pub const fn signed_by_root(&self) -> bool {
        self.signed_by_root
    }

    pub fn build_eval_envelope(
        &self,
        target_already_revoked: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        let req = RevokeRequestV1::new(
            self.issuer_suite.hash_alg(),
            target_already_revoked,
            u64::from(target_already_revoked),
            1,
            self.target_digest,
            self.target_chain_digest,
        )?;
        Ok(req.encode_envelope())
    }
}

/// Authenticate a `RevokeSubmission` with mandatory freshness enforcement at `now` (§4.A.4).
pub fn verify_revoke_submission(
    sub: &RevokeSubmission,
    epoch: &ValidatedEpoch,
    now: u64,
) -> Result<VerifiedRevocation, CryptoError> {
    let target_chain = sub.target_chain();
    let hops = target_chain.hops();
    let prefix = verify_chain(target_chain, epoch, now)?;
    let o = sub.order();
    if o.deployment != epoch.policy.deployment {
        return Err(CryptoError::BindingMismatch("order deployment mismatch"));
    }
    if o.policy_digest != *epoch.policy_digest.as_bytes() {
        return Err(CryptoError::PolicyMismatch("order policy_digest mismatch"));
    }
    if o.chain_id != prefix.chain_id {
        return Err(CryptoError::BindingMismatch("order chain_id mismatch"));
    }
    let idx = o.index as usize;
    if idx + 1 != hops.len() {
        return Err(CryptoError::InvalidDelegation(
            "revoke target_chain length mismatch",
        ));
    }
    let target_hop = hops[idx].body();
    if o.revocation_id != target_hop.revocation_id {
        return Err(CryptoError::BindingMismatch("order revocation_id mismatch"));
    }
    check_freshness(now, o.issued_at, epoch.policy.skew)?;

    let (issuer_key, signed_by_root) = if o.issuer_kid == prefix.root_kid {
        let entry = epoch.lookup_key(&prefix.root_kid, TrustRole::Root, now)?;
        (entry.key.clone(), true)
    } else if idx > 0 && o.issuer_kid == target_hop.parent_kid {
        let mut eff_caps = hops[0].body().mask;
        let mut max_nb = hops[0].body().not_before;
        let mut min_exp = hops[0].body().exp;
        let mut parent_scope = hops[0].body().scope;
        for hop in &hops[1..idx] {
            let h = hop.body();
            if (h.mask & !eff_caps) != 0
                || h.not_before < max_nb
                || h.exp > min_exp
                || !parent_scope.contains(&h.scope)
            {
                return Err(CryptoError::InvalidDelegation("issuing prefix escalates"));
            }
            eff_caps &= h.mask;
            max_nb = h.not_before;
            min_exp = h.exp;
            parent_scope = h.scope;
        }
        if !hops[idx - 1].body().can_delegate {
            return Err(CryptoError::InvalidDelegation("issuer lacks can_delegate"));
        }
        if now < max_nb || now >= min_exp {
            return Err(CryptoError::KeyNotValidAt { at: now });
        }
        (hops[idx - 1].body().child.clone(), false)
    } else {
        return Err(CryptoError::InvalidDelegation(
            "order issuer is neither root nor immediate parent",
        ));
    };

    let issuer_suite = issuer_key.suite;
    let expected_tcd = digest_slot(issuer_suite, DomainId::ChainDigest, target_chain.raw());
    if o.target_chain_digest != *expected_tcd.as_bytes() {
        return Err(CryptoError::BindingMismatch("target_chain_digest mismatch"));
    }
    verify_domain(
        &issuer_key,
        DomainId::Revocation,
        sub.order_bytes(),
        sub.signature(),
    )?;
    let target_digest = digest_slot(issuer_suite, DomainId::OrderDigest, sub.raw_signed_order());
    let target_tombstone = prefix.tombstones[idx].clone();
    let issuer_prefix_tombstones = prefix.tombstones[..idx].to_vec();

    Ok(VerifiedRevocation {
        submission: sub.clone(),
        root_kid: prefix.root_kid,
        chain_id: prefix.chain_id,
        issuer_kid: o.issuer_kid,
        issuer_suite,
        target_tombstone,
        issuer_prefix_tombstones,
        target_digest,
        target_chain_digest: expected_tcd,
        signed_by_root,
    })
}

/// Sign a binary `Record = domain:u8 | Signed(gw_suite, domain, body)`.
pub fn sign_log_record(
    gateway_key: &KeyPair,
    domain: RecordDomain,
    body: &[u8],
) -> Result<(Vec<u8>, CanonicalDigest64), CryptoError> {
    let sig = gateway_key.sign_domain(domain.domain_id(), body)?;
    let raw = ParsedRecord::encode_raw(domain, body, &sig)?;
    let hash = digest_slot(gateway_key.suite(), DomainId::RecordDigest, &raw);
    Ok((raw, hash))
}

/// Compute `D(suite, 13, output)` for a `Succeeded` Exec record.
pub fn compute_output_digest(suite: SuiteId, output_bytes: &[u8]) -> CanonicalDigest64 {
    digest_slot(suite, DomainId::Output, output_bytes)
}

/// Encode canonical directory listing bytes per Spec 0001 §4.D.3:
/// `u32` entry count followed by bytewise-sorted unique `blob(name)` entries.
/// Rejects empty names, `.`, `..`, `/`, and NUL bytes.
pub fn encode_directory_output(mut names: Vec<Vec<u8>>) -> Result<Vec<u8>, ProtocolError> {
    for n in &names {
        if n.is_empty() || n == b"." || n == b".." || n.contains(&b'/') || n.contains(&0) {
            return Err(ProtocolError::InvalidScope("invalid directory entry name"));
        }
    }
    names.sort();
    names.dedup();
    let count: u32 = names
        .len()
        .try_into()
        .map_err(|_| ProtocolError::LengthOverflow)?;
    let mut w = capgate_protocol::Writer::new();
    w.write_u32(count);
    for n in names {
        w.write_blob(&n);
    }
    Ok(w.into_bytes())
}

fn validate_directory_output_bytes(bytes: &[u8]) -> Result<(), ProtocolError> {
    let mut r = Reader::new(bytes);
    let count = r.read_u32()? as usize;
    let mut prev: Option<&[u8]> = None;
    for _ in 0..count {
        let name = r.read_blob(bytes.len(), "dirent.name")?;
        if name.is_empty()
            || name == b"."
            || name == b".."
            || name.contains(&b'/')
            || name.contains(&0)
        {
            return Err(ProtocolError::InvalidScope("invalid directory entry name"));
        }
        if let Some(p) = prev
            && name <= p
        {
            return Err(ProtocolError::InvalidScope(
                "directory entries must be strictly sorted and unique",
            ));
        }
        prev = Some(name);
    }
    r.finish()
}

/// Check that a key has not been retroactively revoked in ANY epoch in `history` at `at`.
fn check_retroactive_revocations(
    kid: &[u8; 32],
    at: u64,
    history: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), CryptoError> {
    for ep in history.values() {
        if let Some(entry) = ep.keys_by_kid.get(kid)
            && entry.revoked_at != 0
            && at >= entry.revoked_at
        {
            return Err(CryptoError::KeyRevoked { at });
        }
    }
    Ok(())
}

/// Enforce historical revocation cutoffs on the root key and EVERY delegated hop key, forbid
/// any delegated (intermediate/leaf) key from reusing a historically trusted root or receipt key,
/// and enforce global component public-key ownership across trusted epochs and delegated hops.
fn check_chain_retroactive_and_roles(
    chain: &VerifiedChain,
    hops: &[capgate_protocol::ParsedSignedHop],
    at: u64,
    history: &BTreeMap<u64, ValidatedEpoch>,
    component_owner: &mut BTreeMap<Vec<u8>, [u8; 32]>,
) -> Result<(), CryptoError> {
    check_retroactive_revocations(&chain.root_kid, at, history)?;
    for (hop, kid) in hops.iter().zip(chain.hop_kids.iter()) {
        for ep in history.values() {
            if ep.is_trusted_kid(kid) {
                return Err(CryptoError::InvalidDelegation(
                    "delegated key collides with historically trusted root or receipt key",
                ));
            }
        }
        check_retroactive_revocations(kid, at, history)?;
        for comp in component_keys(&hop.body().child) {
            if let Some(&owner_kid) = component_owner.get(&comp) {
                if owner_kid != *kid {
                    return Err(CryptoError::InvalidKeyEncoding(
                        "delegated component public key reused under a different key ID (RFC 10073 §9.3)",
                    ));
                }
            } else {
                component_owner.insert(comp, *kid);
            }
        }
    }
    Ok(())
}

/// Check historical revocation cutoffs, role separation, and component ownership for a revocation
/// submission (keeping root cancellation of an inactive/revoked target valid).
fn check_revoke_issuer_retroactive(
    sub: &RevokeSubmission,
    verified: &VerifiedRevocation,
    at: u64,
    history: &BTreeMap<u64, ValidatedEpoch>,
    component_owner: &mut BTreeMap<Vec<u8>, [u8; 32]>,
) -> Result<(), CryptoError> {
    check_retroactive_revocations(verified.root_kid(), at, history)?;
    // Track global component ownership and role separation for ALL hops (including target hop).
    for hop in sub.target_chain().hops() {
        let hkid = key_id(&hop.body().child);
        for ep in history.values() {
            if ep.is_trusted_kid(&hkid) {
                return Err(CryptoError::InvalidDelegation(
                    "revocation target-chain key collides with historically trusted root or receipt key",
                ));
            }
        }
        for comp in component_keys(&hop.body().child) {
            if let Some(&owner_kid) = component_owner.get(&comp) {
                if owner_kid != hkid {
                    return Err(CryptoError::InvalidKeyEncoding(
                        "revocation target-chain component reused under a different key ID (RFC 10073 §9.3)",
                    ));
                }
            } else {
                component_owner.insert(comp, hkid);
            }
        }
    }
    if !verified.signed_by_root() {
        let issuer_kid = &sub.order().issuer_kid;
        for ep in history.values() {
            if ep.is_trusted_kid(issuer_kid) {
                return Err(CryptoError::InvalidDelegation(
                    "revocation issuer collides with historically trusted root or receipt key",
                ));
            }
        }
        check_retroactive_revocations(issuer_kid, at, history)?;
        let target_idx = sub.order().index as usize;
        for hop in sub.target_chain().hops().iter().take(target_idx) {
            let hkid = key_id(&hop.body().child);
            check_retroactive_revocations(&hkid, at, history)?;
        }
    }
    Ok(())
}

/// Summary report returned by offline log verification (Spec 0001 §4.E).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerificationReport {
    pub record_count: u64,
    pub head_hash: [u8; 64],
    pub allowed_count: u64,
    pub denied_count: u64,
    pub revoked_count: u64,
    pub succeeded_count: u64,
    pub failed_count: u64,
    pub not_executed_count: u64,
    pub unknown_count: u64,
    pub verified_output_ids: BTreeSet<ObjectId>,
    pub pending_auth_ids: Vec<ObjectId>,
    pub checkpoints_verified: u64,
    pub anchored: bool,
    pub unanchored_suffix_records: u64,
    pub backends_seen: BTreeSet<u8>,
    pub host_assertions: Vec<String>,
}

/// Externally pinned half-open `[valid_from, valid_until)` activation window for a policy epoch (§4.A.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochInterval {
    pub epoch: u64,
    pub policy_digest: [u8; 64],
    pub valid_from: u64,
    pub valid_until: u64,
}

/// Options for offline genesis-to-head log verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Fail closed until independently verified Stage 1 release manifest evidence is supplied.
    pub strict_verdict: bool,
    pub expected_checkpoint_index: Option<u64>,
    pub expected_checkpoint_hash: Option<[u8; 64]>,
    pub require_anchor: bool,
    /// Require the trusted anchor to commit the FINAL record (`unanchored_suffix_records == 0`).
    pub require_final_anchor: bool,
    /// Optional externally pinned effective-interval activation schedule (non-overlapping,
    /// gap-free, strictly monotone epochs). When supplied, every record's `recorded_at` and
    /// `policy_digest` must match the unique active interval.
    pub effective_intervals: Option<Vec<EpochInterval>>,
    pub supplied_outputs: BTreeMap<ObjectId, Vec<u8>>,
}

/// Independently verify a complete genesis-to-head binary log against externally trusted history.
/// **Requires** `options.effective_intervals` to be `Some(...)` (fails closed otherwise per §4.A.2).
pub fn verify_log_from_genesis(
    records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
) -> Result<AuditVerificationReport, CryptoError> {
    if options.strict_verdict {
        return Err(CryptoError::LogVerificationFailed(
            "strict_verdict requires Stage 1 verified Rattle release manifest evidence (not yet supported in v0.1)".into(),
        ));
    }
    if options.effective_intervals.is_none() {
        return Err(CryptoError::PolicyMismatch(
            "effective_intervals schedule is required for offline log verification",
        ));
    }
    verify_log_inner(records, deployment, history, options)
}

/// Narrow result returned by internal durable-store startup reconciliation (contains counts only;
/// NOT an externally verified `AuditVerificationReport` and carries no anchor/host assertions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationSummary {
    pub record_count: u64,
    pub allowed_count: u64,
    pub denied_count: u64,
    pub revoked_count: u64,
}

/// Internal durable-store startup reconciliation helper (accepts NO `VerifyOptions` and returns
/// counts only; callers performing offline audit MUST use `verify_log_from_genesis` with explicit
/// `effective_intervals`).
pub fn verify_log_for_store_reconciliation(
    records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<ReconciliationSummary, CryptoError> {
    let report = verify_log_inner(records, deployment, history, &VerifyOptions::default())?;
    Ok(ReconciliationSummary {
        record_count: report.record_count,
        allowed_count: report.allowed_count,
        denied_count: report.denied_count,
        revoked_count: report.revoked_count,
    })
}

fn verify_log_inner(
    records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
) -> Result<AuditVerificationReport, CryptoError> {
    if options.strict_verdict {
        return Err(CryptoError::LogVerificationFailed(
            "strict_verdict requires Stage 1 verified Rattle release manifest evidence (not yet supported in v0.1)".into(),
        ));
    }
    if records.is_empty() {
        return Err(CryptoError::LogVerificationFailed("empty log".into()));
    }
    let mut policy_by_digest: BTreeMap<[u8; 64], &ValidatedEpoch> = BTreeMap::new();
    let mut role_by_kid: BTreeMap<[u8; 32], TrustRole> = BTreeMap::new();
    let mut component_owner: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
    for (&map_epoch, epoch) in history {
        if epoch.policy().epoch != map_epoch {
            return Err(CryptoError::PolicyMismatch(
                "history map key does not match epoch.policy.epoch",
            ));
        }
        if &epoch.policy().deployment != deployment {
            return Err(CryptoError::PolicyMismatch(
                "history entry deployment mismatch",
            ));
        }
        if policy_by_digest
            .insert(*epoch.policy_digest().as_bytes(), epoch)
            .is_some()
        {
            return Err(CryptoError::PolicyMismatch(
                "duplicate policy digest in history",
            ));
        }
        // Enforce one role per kid (P1-D) and global component key ownership (P1-E) across all epochs.
        for entry in &epoch.trust().entries {
            let kid = key_id(&entry.key);
            if let Some(&prev_role) = role_by_kid.get(&kid) {
                if prev_role != entry.role {
                    return Err(CryptoError::PolicyMismatch(
                        "key ID changed trust role across policy epochs",
                    ));
                }
            } else {
                role_by_kid.insert(kid, entry.role);
            }
            for comp in component_keys(&entry.key) {
                if let Some(&owner_kid) = component_owner.get(&comp) {
                    if owner_kid != kid {
                        return Err(CryptoError::InvalidKeyEncoding(
                            "component public key reused under a different key ID across policy epochs (RFC 10073 §9.3)",
                        ));
                    }
                } else {
                    component_owner.insert(comp, kid);
                }
            }
        }
    }

    // Validate optional effective-interval activation schedule (§4.A.2).
    if let Some(ref intervals) = options.effective_intervals {
        if intervals.is_empty() {
            return Err(CryptoError::PolicyMismatch(
                "effective_intervals schedule cannot be empty",
            ));
        }
        let mut prev: Option<&EpochInterval> = None;
        for iv in intervals {
            if iv.valid_from >= iv.valid_until {
                return Err(CryptoError::PolicyMismatch(
                    "effective interval must satisfy valid_from < valid_until",
                ));
            }
            let ep = history.get(&iv.epoch).ok_or(CryptoError::PolicyMismatch(
                "effective interval references epoch missing from trusted history",
            ))?;
            if ep.policy_digest().as_bytes() != &iv.policy_digest {
                return Err(CryptoError::PolicyMismatch(
                    "effective interval policy_digest disagrees with trusted history",
                ));
            }
            if let Some(p) = prev {
                if iv.epoch <= p.epoch {
                    return Err(CryptoError::PolicyMismatch(
                        "effective interval epochs must strictly increase",
                    ));
                }
                if iv.valid_from < p.valid_until {
                    return Err(CryptoError::PolicyMismatch("effective intervals overlap"));
                }
                if iv.valid_from > p.valid_until {
                    return Err(CryptoError::PolicyMismatch(
                        "effective intervals contain a gap",
                    ));
                }
            }
            prev = Some(iv);
        }
    }

    let mut prev_hash = [0u8; 64];
    let mut last_recorded_at = 0u64;
    let mut last_epoch: Option<u64> = None;

    let mut root_bindings: BTreeMap<(Vec<u8>, [u8; 32], ObjectId), Vec<u8>> = BTreeMap::new();
    let mut streams: BTreeMap<StreamKey, u64> = BTreeMap::new();
    let mut tombstones: BTreeSet<TombstoneKey> = BTreeSet::new();
    let mut action_ids: BTreeMap<(StreamKey, ObjectId), Vec<u8>> = BTreeMap::new();
    let mut order_ids: BTreeMap<(Vec<u8>, [u8; 32], ObjectId), Vec<u8>> = BTreeMap::new();
    let mut used_receipt_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut used_attempt_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut verified_output_ids: BTreeSet<ObjectId> = BTreeSet::new();

    #[derive(Clone)]
    struct PendingAllow {
        sub: ActionSubmission,
        verified: VerifiedAction,
        attempt_id: Option<ObjectId>,
        dispatched: Option<(ObjectId, u64, String)>,
    }
    let mut pending: BTreeMap<ObjectId, PendingAllow> = BTreeMap::new();

    let mut allowed_count = 0u64;
    let mut denied_count = 0u64;
    let mut revoked_count = 0u64;
    let mut succeeded_count = 0u64;
    let mut failed_count = 0u64;
    let mut not_executed_count = 0u64;
    let mut unknown_count = 0u64;
    let mut checkpoints_verified = 0u64;
    let mut anchor_seen_at: Option<u64> = None;
    let mut backends_seen = BTreeSet::new();
    let mut host_assertions = Vec::new();

    for (idx_zero, raw) in records.iter().enumerate() {
        let expected_index = (idx_zero as u64)
            .checked_add(1)
            .ok_or_else(|| CryptoError::LogVerificationFailed("log index overflow".into()))?;
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        let common = ParsedRecord::peek_common(&body)?;

        if common.deployment != *deployment {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: deployment mismatch"
            )));
        }
        if common.log_index != expected_index {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: expected log_index {expected_index}, got {}",
                common.log_index
            )));
        }
        if common.recorded_at < last_recorded_at {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: non-monotone recorded_at"
            )));
        }
        let prev_recorded_at = last_recorded_at;
        last_recorded_at = common.recorded_at;

        if common.previous_record_hash != prev_hash {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: previous_record_hash mismatch"
            )));
        }

        let epoch = policy_by_digest
            .get(&common.policy_digest)
            .copied()
            .ok_or_else(|| {
                CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: unknown policy_digest (missing trust history)"
                ))
            })?;
        if let Some(prev_ep) = last_epoch {
            if epoch.policy().epoch < prev_ep {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: policy epoch regressed"
                )));
            }
            // Reject advancing policy epoch at the exact same recorded_at second (P1-3c/3d):
            // uses Option so epoch 0 is never confused with the no-previous-record sentinel.
            if epoch.policy().epoch > prev_ep && common.recorded_at <= prev_recorded_at {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: epoch advanced from {prev_ep} to {} at same recorded_at {prev_recorded_at}",
                    epoch.policy().epoch
                )));
            }
        }
        if let Some(ref intervals) = options.effective_intervals {
            let active = intervals
                .iter()
                .find(|iv| iv.valid_from <= common.recorded_at && common.recorded_at < iv.valid_until)
                .ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: recorded_at {} falls outside all effective intervals",
                        common.recorded_at
                    ))
                })?;
            if active.epoch != epoch.policy().epoch || active.policy_digest != common.policy_digest
            {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: epoch {} not active at recorded_at {} (active epoch is {})",
                    epoch.policy().epoch,
                    common.recorded_at,
                    active.epoch
                )));
            }
        }
        last_epoch = Some(epoch.policy().epoch);

        let signer_entry = epoch.lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )?;
        check_retroactive_revocations(&common.signer_kid, common.recorded_at, history)?;
        let signer_suite = signer_entry.key.suite;
        let parsed = ParsedRecord::finish_with_suite(raw, signer_suite)?;
        verify_domain(
            &signer_entry.key,
            domain.domain_id(),
            &parsed.body,
            &parsed.signature,
        )?;
        let record_hash = digest_slot(signer_suite, DomainId::RecordDigest, raw).into_bytes();

        match domain {
            RecordDomain::Auth => {
                let auth = AuthRecordBody::decode_exact(&parsed.body)?;
                if !used_receipt_ids.insert(auth.receipt_id) {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: duplicate receipt_id"
                    )));
                }
                backends_seen.insert(auth.backend as u8);
                if auth.backend == BackendId::VerifiedRattleElf
                    && auth.host_flags != HOST_FLAGS_ENFORCED_ALL
                {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: verified backend missing host_flags 0x07"
                    )));
                }
                host_assertions.push(format!(
                    "record {expected_index}: backend={} host_flags=0x{:02x}",
                    auth.backend as u8, auth.host_flags
                ));

                match auth.request_kind {
                    RequestKind::Action => {
                        let sub = ActionSubmission::decode_exact(&auth.evidence)?;
                        let verified = verify_action_submission(&sub, epoch, common.recorded_at)?;
                        check_chain_retroactive_and_roles(
                            verified.chain(),
                            sub.chain().hops(),
                            common.recorded_at,
                            history,
                            &mut component_owner,
                        )?;
                        let root_key = (
                            deployment.to_bytes(),
                            verified.chain().root_kid,
                            verified.chain().chain_id,
                        );
                        let hop0_bytes = sub.chain().hops()[0].raw_signed();
                        if let Some(existing) = root_bindings.get(&root_key) {
                            if existing.as_slice() != hop0_bytes {
                                return Err(CryptoError::LogVerificationFailed(format!(
                                    "record {expected_index}: conflicting root grant for lineage"
                                )));
                            }
                        } else {
                            root_bindings.insert(root_key, hop0_bytes.to_vec());
                        }
                        let aid_key = (verified.stream().clone(), sub.action().action_id());
                        if action_ids.contains_key(&aid_key) {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: duplicate accepted action_id"
                            )));
                        }
                        let state_seq = *streams.get(verified.stream()).unwrap_or(&0);
                        let state_revoked = verified
                            .chain()
                            .tombstones
                            .iter()
                            .any(|t| tombstones.contains(t));
                        let expected_req =
                            verified.build_eval_envelope(state_seq, state_revoked)?;
                        if auth.eval_request != expected_req {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: reconstructed CPGE request bytes mismatch"
                            )));
                        }
                        let dec = verify_decision_response(&auth.eval_request, &auth.decision)?;
                        action_ids.insert(aid_key, raw.clone());
                        match dec.decision {
                            DecisionKind::Allow => {
                                streams.insert(verified.stream().clone(), dec.next_seq);
                                pending.insert(
                                    auth.receipt_id,
                                    PendingAllow {
                                        sub,
                                        verified,
                                        attempt_id: None,
                                        dispatched: None,
                                    },
                                );
                                allowed_count += 1;
                            }
                            DecisionKind::Deny => {
                                denied_count += 1;
                            }
                            DecisionKind::RevokedAck => {
                                return Err(CryptoError::LogVerificationFailed(format!(
                                    "record {expected_index}: unexpected REVOKED_ACK for action"
                                )));
                            }
                        }
                    }
                    RequestKind::Revoke => {
                        let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
                        let verified = verify_revoke_submission(&sub, epoch, common.recorded_at)?;
                        check_revoke_issuer_retroactive(
                            &sub,
                            &verified,
                            common.recorded_at,
                            history,
                            &mut component_owner,
                        )?;
                        let root_key = (
                            deployment.to_bytes(),
                            *verified.root_kid(),
                            verified.chain_id(),
                        );
                        let hop0_bytes = sub.target_chain().hops()[0].raw_signed();
                        if let Some(existing) = root_bindings.get(&root_key) {
                            if existing.as_slice() != hop0_bytes {
                                return Err(CryptoError::LogVerificationFailed(format!(
                                    "record {expected_index}: conflicting root grant in revoke"
                                )));
                            }
                        } else {
                            root_bindings.insert(root_key, hop0_bytes.to_vec());
                        }
                        if !verified.signed_by_root()
                            && verified
                                .issuer_prefix_tombstones()
                                .iter()
                                .any(|t| tombstones.contains(t))
                        {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: intermediate revoker prefix is revoked"
                            )));
                        }
                        let oid_key = (
                            deployment.to_bytes(),
                            *verified.issuer_kid(),
                            sub.order().order_id,
                        );
                        if order_ids.contains_key(&oid_key) {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: duplicate order_id"
                            )));
                        }
                        let already_rev = tombstones.contains(verified.target_tombstone());
                        let expected_req = verified.build_eval_envelope(already_rev)?;
                        if auth.eval_request != expected_req {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: reconstructed CPGE revoke mismatch"
                            )));
                        }
                        let dec = verify_decision_response(&auth.eval_request, &auth.decision)?;
                        if dec.decision != DecisionKind::RevokedAck {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: expected REVOKED_ACK"
                            )));
                        }
                        order_ids.insert(oid_key, raw.clone());
                        tombstones.insert(verified.target_tombstone().clone());
                        revoked_count += 1;
                    }
                }
            }
            RecordDomain::Dispatch => {
                let d = DispatchRecordBody::decode_exact(&parsed.body)?;
                let entry = pending.get_mut(&d.auth_receipt_id).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: Dispatch without pending ALLOW"
                    ))
                })?;
                if entry.dispatched.is_some() {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: duplicate Dispatch for auth"
                    )));
                }
                if !used_attempt_ids.insert(d.attempt_id) {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: duplicate attempt_id"
                    )));
                }
                let disp_verified =
                    verify_action_submission(&entry.sub, epoch, common.recorded_at)?;
                check_chain_retroactive_and_roles(
                    disp_verified.chain(),
                    entry.sub.chain().hops(),
                    common.recorded_at,
                    history,
                    &mut component_owner,
                )?;
                if entry
                    .verified
                    .chain()
                    .tombstones
                    .iter()
                    .any(|t| tombstones.contains(t))
                {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: Dispatch after target was revoked"
                    )));
                }
                let disp_req =
                    disp_verified.build_eval_envelope(entry.sub.action().seq() - 1, false)?;
                let (_, rp) = decode_envelope(&disp_req)?;
                let eval_req = EvaluateActionRequestV1::decode_exact(rp)?;
                let disp_dec = evaluate_action(&eval_req);
                if disp_dec.decision != DecisionKind::Allow {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: Dispatch no longer eligible ({:?})",
                        disp_dec.reason
                    )));
                }
                entry.attempt_id = Some(d.attempt_id);
                entry.dispatched = Some((
                    d.attempt_id,
                    common.recorded_at,
                    d.executor_id.as_str().to_string(),
                ));
            }
            RecordDomain::Exec => {
                let e = ExecRecordBody::decode_exact(&parsed.body)?;
                let entry = pending.remove(&e.auth_receipt_id).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: Exec without pending ALLOW"
                    ))
                })?;
                match (entry.dispatched, e.outcome) {
                    (None, ExecOutcome::NotExecuted) => {
                        if !used_attempt_ids.insert(e.attempt_id) {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: duplicate attempt_id on NotExecuted"
                            )));
                        }
                        not_executed_count += 1;
                    }
                    (Some((att_id, disp_at, exec_id)), outcome)
                        if outcome != ExecOutcome::NotExecuted =>
                    {
                        if e.attempt_id != att_id
                            || e.started_at != disp_at
                            || e.executor_id.as_str() != exec_id
                        {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: Exec fields mismatch Dispatch"
                            )));
                        }
                        if outcome == ExecOutcome::Succeeded {
                            match entry.sub.action().call().operation() {
                                CallOperation::WriteFile => {
                                    let empty_hash = compute_output_digest(signer_suite, &[]);
                                    if e.output_digest != *empty_hash.as_bytes() {
                                        return Err(CryptoError::LogVerificationFailed(format!(
                                            "record {expected_index}: write success must hash empty bytes"
                                        )));
                                    }
                                }
                                CallOperation::ListDirectory => {
                                    if let Some(output) =
                                        options.supplied_outputs.get(&e.auth_receipt_id)
                                    {
                                        validate_directory_output_bytes(output).map_err(|_| {
                                            CryptoError::LogVerificationFailed(format!(
                                                "record {expected_index}: invalid directory output encoding"
                                            ))
                                        })?;
                                    }
                                }
                                _ => {}
                            }
                            if let Some(output) = options.supplied_outputs.get(&e.auth_receipt_id) {
                                let expected = compute_output_digest(signer_suite, output);
                                if e.output_digest != *expected.as_bytes() {
                                    return Err(CryptoError::LogVerificationFailed(format!(
                                        "record {expected_index}: supplied output digest mismatch"
                                    )));
                                }
                                verified_output_ids.insert(e.auth_receipt_id);
                            }
                        }
                        match outcome {
                            ExecOutcome::Succeeded => succeeded_count += 1,
                            ExecOutcome::Failed | ExecOutcome::TimedOut => failed_count += 1,
                            ExecOutcome::Unknown => unknown_count += 1,
                            ExecOutcome::NotExecuted => unreachable!(),
                        }
                    }
                    _ => {
                        return Err(CryptoError::LogVerificationFailed(format!(
                            "record {expected_index}: invalid Dispatch/Exec pairing"
                        )));
                    }
                }
            }
            RecordDomain::Checkpoint => {
                let cp = CheckpointRecordBody::decode_exact(&parsed.body)?;
                checkpoints_verified += 1;
                if let (Some(exp_idx), Some(exp_hash)) = (
                    options.expected_checkpoint_index,
                    options.expected_checkpoint_hash,
                ) && cp.common.log_index == exp_idx
                {
                    if record_hash == exp_hash {
                        anchor_seen_at = Some(expected_index);
                    } else {
                        return Err(CryptoError::LogVerificationFailed(format!(
                            "record {expected_index}: checkpoint fork vs trusted anchor"
                        )));
                    }
                }
            }
        }
        prev_hash = record_hash;
    }

    // Reject any supplied output that did not match a Succeeded Exec record.
    for id in options.supplied_outputs.keys() {
        if !verified_output_ids.contains(id) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "supplied output for {id:?} did not match any Succeeded Exec record"
            )));
        }
    }

    let anchored = match (
        options.expected_checkpoint_index,
        options.expected_checkpoint_hash,
    ) {
        (Some(_), Some(_)) => {
            if anchor_seen_at.is_none() {
                return Err(CryptoError::LogVerificationFailed(
                    "trusted anchor checkpoint missing or truncated".into(),
                ));
            }
            true
        }
        (None, None) => {
            if options.require_anchor || options.require_final_anchor {
                return Err(CryptoError::LogVerificationFailed(
                    "trusted checkpoint anchor required".into(),
                ));
            }
            false
        }
        _ => {
            return Err(CryptoError::LogVerificationFailed(
                "incomplete anchor specification".into(),
            ));
        }
    };
    let unanchored_suffix_records = anchor_seen_at
        .map(|i| records.len() as u64 - i)
        .unwrap_or(records.len() as u64);
    if options.require_final_anchor && unanchored_suffix_records != 0 {
        return Err(CryptoError::LogVerificationFailed(format!(
            "log has {unanchored_suffix_records} unanchored trailing record(s)"
        )));
    }

    Ok(AuditVerificationReport {
        record_count: records.len() as u64,
        head_hash: prev_hash,
        allowed_count,
        denied_count,
        revoked_count,
        succeeded_count,
        failed_count,
        not_executed_count,
        unknown_count,
        verified_output_ids,
        pending_auth_ids: pending.into_keys().collect(),
        checkpoints_verified,
        anchored,
        unanchored_suffix_records,
        backends_seen,
        host_assertions,
    })
}
