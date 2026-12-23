//! Trust bundle validation, delegation chain verification, action/revocation verification,
//! signed record emission, and genesis-to-head offline audit log verification (Spec 0001 §4.A, §4.E).

use crate::{
    CryptoError, component_keys, decode_canonical_threshold_key, digest_slot, key_id,
    policy_digest, trust_digest, verify_domain,
};
use capgate_protocol::{
    ActionRequestFields, ActionRequestV2Fields, ActionSubmission, AuthRecordBody, BackendId,
    CallOperation, CanonicalDigest64, CheckpointRecordBody, DecisionKind, DelegationChain,
    Deployment, DispatchRecordBody, DomainId, EncodedKey, EnvelopeKind, EvaluateActionRequestV1,
    EvaluateActionRequestV2, ExecOutcome, ExecRecordBody, HOST_FLAGS_ENFORCED_ALL,
    MAX_HOP_EXCLUDES, MAX_HOPS, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, ObjectId, ParsedRecord,
    ParsedSignedHop, PolicyRecord, ProfileId, ProtocolError, Reader, ReconcileRecordBody,
    RecordDomain, RequestKind, RevokeRequestV1, RevokeSubmission, SCHEMA_VERSION_V2, SuiteId,
    ThresholdPublicKeyPayload, TombstoneDependency, TrustBundle, TrustEntry, TrustRole,
    carve_out_rule_contains, decode_envelope, derive_filesystem_cost, evaluate_action,
    evaluate_action_v2, verify_decision_response,
};
use std::collections::{BTreeMap, BTreeSet};

/// Extract `(raw_component_bytes, direct_base_key_kid)` pairs for RFC 10073 §9.3 component
/// ownership tracking across epochs and quorums (Spec 0018 §2).
///
/// Attributing each component of a `ThresholdV1` member to `kid(member_key)` rather than
/// `kid(ThresholdPublicKey)` lets a complete base custodian key participate in `k`-of-`n` quorum
/// rotations `(A,B,C) -> (A,B,D)` and sibling co-signing quorums `(Analyzer, Lead1)` +
/// `(Analyzer, Lead2)`, while still rejecting any hybrid-to-standalone or cross-composite component
/// splitting.
pub fn owned_base_components(key: &EncodedKey) -> Vec<(Vec<u8>, [u8; 32])> {
    match key.suite {
        SuiteId::ThresholdV1 => match ThresholdPublicKeyPayload::decode_exact(&key.raw) {
            Ok(tp) => tp
                .members()
                .iter()
                .flat_map(|m| {
                    let mkid = key_id(m);
                    component_keys(m).into_iter().map(move |c| (c, mkid))
                })
                .collect(),
            Err(_) => vec![(key.raw.clone(), key_id(key))],
        },
        _ => {
            let bkid = key_id(key);
            component_keys(key).into_iter().map(|c| (c, bkid)).collect()
        }
    }
}

/// Return `kid(key)` plus every member `kid` when `key.suite == SuiteId::ThresholdV1`, enforcing
/// role separation and delegated-vs-trusted exclusion across individual quorum custodians.
pub fn expand_key_kids(key: &EncodedKey) -> Vec<[u8; 32]> {
    match key.suite {
        SuiteId::ThresholdV1 => match ThresholdPublicKeyPayload::decode_exact(&key.raw) {
            Ok(tp) => std::iter::once(key_id(key))
                .chain(tp.members().iter().map(key_id))
                .collect(),
            Err(_) => vec![key_id(key)],
        },
        _ => vec![key_id(key)],
    }
}

/// Validate `key` against `profile`, including member-level suite checks and canonical sort/component
/// rules when `key.suite == SuiteId::ThresholdV1` (Spec 0018 §2).
pub fn validate_key_for_profile(key: &EncodedKey, profile: ProfileId) -> Result<(), CryptoError> {
    if !profile.allows_suite(key.suite) {
        return Err(CryptoError::SuiteRejectedByProfile(key.suite));
    }
    if key.suite == SuiteId::ThresholdV1 {
        let tp = decode_canonical_threshold_key(key)?;
        for member in tp.members() {
            if !profile.allows_suite(member.suite) {
                return Err(CryptoError::SuiteRejectedByProfile(member.suite));
            }
        }
    }
    Ok(())
}

/// Validate a delegation edge `parent -> child` against `profile`, checking every `(parent_base, child_base)`
/// member pair when either endpoint uses `SuiteId::ThresholdV1` (Spec 0018 §2).
pub fn validate_edge_for_profile(
    profile: ProfileId,
    parent: &EncodedKey,
    child: &EncodedKey,
) -> Result<(), CryptoError> {
    if !profile.allows_edge(parent.suite, child.suite) {
        return Err(CryptoError::EdgeRejectedByProfile {
            parent: parent.suite,
            child: child.suite,
        });
    }
    for p_base in parent.effective_base_suites()? {
        for c_base in child.effective_base_suites()? {
            if !profile.allows_edge(p_base, c_base) {
                return Err(CryptoError::EdgeRejectedByProfile {
                    parent: p_base,
                    child: c_base,
                });
            }
        }
    }
    Ok(())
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
    trusted_role_by_kid: BTreeMap<[u8; 32], TrustRole>,
}

impl ValidatedEpoch {
    /// Validate a policy and trust bundle under the v1 observation-namespace gate (`Spec 0038 §3.2`),
    /// rejecting any schema 3 policy that lists operations outside filesystem `read_file` and
    /// `list_directory`.
    pub fn validate(policy: PolicyRecord, trust: TrustBundle) -> Result<Self, CryptoError> {
        if let Some(obs) = policy.observation.as_ref() {
            for entry in obs.observable() {
                if entry.namespace_id() != capgate_protocol::NAMESPACE_FILESYSTEM
                    || (entry.op_mask() & !capgate_protocol::FILESYSTEM_OBSERVABLE_MASK) != 0
                {
                    return Err(CryptoError::PolicyMismatch(
                        "v1 observation policy only permits filesystem read_file and list_directory",
                    ));
                }
            }
        }
        Self::validate_with_observable_adapters(policy, trust)
    }

    /// Validate a policy and trust bundle while permitting explicitly registered custom
    /// read-only observable adapter namespaces (`Spec 0038 §5`).
    pub fn validate_with_observable_adapters(
        policy: PolicyRecord,
        trust: TrustBundle,
    ) -> Result<Self, CryptoError> {
        if policy.schema < capgate_protocol::SCHEMA_VERSION_V3 && policy.observation.is_some() {
            return Err(CryptoError::PolicyMismatch(
                "observation policy configuration requires schema >= 3",
            ));
        }
        if policy.schema >= capgate_protocol::SCHEMA_VERSION_V3 && policy.observation.is_none() {
            return Err(CryptoError::PolicyMismatch(
                "schema 3 policy requires observation configuration",
            ));
        }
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

        let (keys_by_kid, trusted_role_by_kid) = validate_trust_entries(&trust, policy.profile)?;

        let policy_digest_val = policy_digest(&policy);
        Ok(Self {
            policy,
            policy_bytes,
            policy_digest: policy_digest_val,
            trust,
            trust_bytes,
            trust_digest: expected_trust_digest,
            keys_by_kid,
            trusted_role_by_kid,
        })
    }
}

type ValidatedTrustMaps = (
    BTreeMap<[u8; 32], TrustEntry>,
    BTreeMap<[u8; 32], TrustRole>,
);

fn validate_trust_entries(
    trust: &TrustBundle,
    profile: ProfileId,
) -> Result<ValidatedTrustMaps, CryptoError> {
    let mut prev_sort_key: Option<(TrustRole, [u8; 32])> = None;
    let mut keys_by_kid = BTreeMap::new();
    let mut trusted_role_by_kid = BTreeMap::new();
    let mut seen_components: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
    for entry in &trust.entries {
        if entry.role == TrustRole::ReceiptSigner && !entry.key.suite.is_base_suite() {
            return Err(CryptoError::KeyRoleMismatch);
        }
        validate_key_for_profile(&entry.key, profile)?;
        let kid = key_id(&entry.key);
        let sort_key = (entry.role, kid);
        if prev_sort_key.is_some_and(|prev| sort_key <= prev) {
            return Err(CryptoError::Protocol(ProtocolError::InvalidTrustOrder));
        }
        if keys_by_kid.insert(kid, entry.clone()).is_some() {
            return Err(CryptoError::AmbiguousKeyId);
        }
        for ekid in expand_key_kids(&entry.key) {
            if *trusted_role_by_kid.entry(ekid).or_insert(entry.role) != entry.role {
                return Err(CryptoError::KeyRoleMismatch);
            }
        }
        for (comp, base_kid) in owned_base_components(&entry.key) {
            if *seen_components.entry(comp).or_insert(base_kid) != base_kid {
                return Err(CryptoError::InvalidKeyEncoding(
                    "component public key reused across trust entries (RFC 10073 §9.3)",
                ));
            }
        }
        prev_sort_key = Some(sort_key);
    }
    Ok((keys_by_kid, trusted_role_by_kid))
}

impl ValidatedEpoch {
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
        self.trusted_role_by_kid.contains_key(kid)
    }

    pub fn is_root_kid(&self, kid: &[u8; 32]) -> bool {
        matches!(self.trusted_role_by_kid.get(kid), Some(TrustRole::Root))
    }

    pub fn require_root_entry(&self, kid: &[u8; 32]) -> Result<&TrustEntry, CryptoError> {
        let entry = self.keys_by_kid.get(kid).ok_or(CryptoError::UntrustedKey)?;
        if entry.role != TrustRole::Root {
            return Err(CryptoError::KeyRoleMismatch);
        }
        Ok(entry)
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

    pub fn from_dependency(deployment: &Deployment, dep: &TombstoneDependency) -> Self {
        Self {
            deployment_bytes: deployment.to_bytes(),
            root_kid: *dep.root_kid(),
            chain_id: dep.chain_id(),
            parent_kid: *dep.parent_kid(),
            previous: *dep.previous(),
            revocation_id: dep.revocation_id(),
        }
    }

    /// Deterministic 64-byte audit grant identifier matching `capgate_sdk::audit::GrantId`.
    pub fn grant_id(&self) -> [u8; 64] {
        use sha2::{Digest, Sha512};
        Sha512::new()
            .chain_update(b"capgate/audit/grant/v1\0")
            .chain_update(&self.deployment_bytes)
            .chain_update(self.root_kid)
            .chain_update(self.chain_id.as_bytes())
            .chain_update(self.parent_kid)
            .chain_update(self.previous)
            .chain_update(self.revocation_id.as_bytes())
            .finalize()
            .into()
    }
}

/// Unique key identifying a leaf replay sequence stream (§4.D.2, Spec 0017).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamKey {
    pub deployment_bytes: Vec<u8>,
    pub root_kid: [u8; 32],
    pub chain_id: ObjectId,
    pub terminal_hop_digest: [u8; 64],
    pub leaf_kid: [u8; 32],
}

/// Authenticated delegation chain verified against a `ValidatedEpoch` at time `at`.
#[derive(Debug, Clone)]
pub struct VerifiedChain {
    pub root_kid: [u8; 32],
    pub root_suite: SuiteId,
    pub chain_id: ObjectId,
    pub terminal_hop_digest: [u8; 64],
    pub leaf_key: EncodedKey,
    pub leaf_kid: [u8; 32],
    pub chain_digest: CanonicalDigest64,
    pub hop_kids: Vec<[u8; 32]>,
    /// Strictly 1-for-1 with the chain's own `0..hops.len()` hops for Spec 0019 quota pools.
    pub tombstones: Vec<TombstoneKey>,
    dependency_tombstones: Vec<TombstoneKey>,
    revocation_tombstones: Vec<TombstoneKey>,
}

impl VerifiedChain {
    /// Deduplicated cross-branch [`TombstoneKey`]s inherited via `Hop.version = 3` (`Spec 0021`).
    pub fn dependency_tombstones(&self) -> &[TombstoneKey] {
        &self.dependency_tombstones
    }

    /// Union of the chain's own hop tombstones and all cross-branch dependency tombstones (`Spec 0021`).
    pub fn revocation_tombstones(&self) -> &[TombstoneKey] {
        &self.revocation_tombstones
    }
}

/// Verify a `DelegationChain` statically against `epoch` (rechecking root validity at `at`).
pub fn verify_chain(
    chain: &DelegationChain,
    epoch: &ValidatedEpoch,
    at: u64,
) -> Result<VerifiedChain, CryptoError> {
    verify_chain_with_dep_cutoff(chain, epoch, at, chain.hops().len())
}

fn verify_chain_with_dep_cutoff(
    chain: &DelegationChain,
    epoch: &ValidatedEpoch,
    at: u64,
    live_dep_cutoff_idx: usize,
) -> Result<VerifiedChain, CryptoError> {
    let hops = chain.hops();
    if hops.is_empty() || hops.len() > MAX_HOPS {
        return Err(CryptoError::InvalidDelegation("hop count must be 1..=8"));
    }
    let root_hop = hops[0].body();
    let root_entry = epoch.lookup_key(&root_hop.parent_kid, TrustRole::Root, at)?;
    let (root_kid, root_suite) = (root_hop.parent_kid, root_entry.key.suite);
    if root_hop.parent_suite != root_suite || root_hop.previous != [0u8; 64] {
        return Err(CryptoError::InvalidDelegation(
            "root parent_suite mismatch or hop 0 previous non-zero",
        ));
    }

    let (mut seen_kids, mut seen_components) = init_chain_seen_sets(epoch, root_entry, root_kid);
    let mut seen_rev_ids = BTreeSet::new();
    let (mut prev_issuer, mut prev_kid, mut prev_digest) =
        (root_entry.key.clone(), root_kid, [0u8; 64]);
    let (mut hop_kids, mut tombstones) = (
        Vec::with_capacity(hops.len()),
        Vec::with_capacity(hops.len()),
    );
    let mut dep_set: BTreeSet<TombstoneKey> = BTreeSet::new();

    for (i, hop_rec) in hops.iter().enumerate() {
        verify_hop_invariants_and_keys(
            epoch,
            root_entry,
            hops,
            i,
            hop_rec,
            &mut HopVerifyState {
                prev_issuer: &prev_issuer,
                prev_kid: &prev_kid,
                prev_digest: &prev_digest,
                seen_rev_ids: &mut seen_rev_ids,
                seen_kids: &mut seen_kids,
                seen_components: &mut seen_components,
            },
        )?;
        let h = hop_rec.body();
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
        prev_kid = key_id(&h.child);
        hop_kids.push(prev_kid);
        tombstones.push(TombstoneKey::from_hop(&h.deployment, root_kid, h));
        collect_hop_dependencies(
            epoch,
            &h.deployment,
            hop_rec.dependencies(),
            (i < live_dep_cutoff_idx).then_some(at),
            &mut dep_set,
        )?;
    }

    Ok(assemble_verified_chain(
        chain.raw(),
        (root_kid, root_suite, root_hop.chain_id),
        (prev_issuer, prev_kid, prev_digest),
        hop_kids,
        tombstones,
        dep_set,
    ))
}

fn assemble_verified_chain(
    raw_chain: &[u8],
    root_meta: ([u8; 32], SuiteId, ObjectId),
    leaf_meta: (EncodedKey, [u8; 32], [u8; 64]),
    hop_kids: Vec<[u8; 32]>,
    tombstones: Vec<TombstoneKey>,
    dep_set: BTreeSet<TombstoneKey>,
) -> VerifiedChain {
    let (root_kid, root_suite, chain_id) = root_meta;
    let (leaf_key, leaf_kid, terminal_hop_digest) = leaf_meta;
    let chain_digest = digest_slot(leaf_key.suite, DomainId::ChainDigest, raw_chain);
    let dependency_tombstones: Vec<TombstoneKey> = dep_set.into_iter().collect();
    let revocation_tombstones = tombstones
        .iter()
        .chain(dependency_tombstones.iter())
        .cloned()
        .collect();
    VerifiedChain {
        root_kid,
        root_suite,
        chain_id,
        terminal_hop_digest,
        leaf_key,
        leaf_kid,
        chain_digest,
        hop_kids,
        tombstones,
        dependency_tombstones,
        revocation_tombstones,
    }
}

fn init_chain_seen_sets(
    epoch: &ValidatedEpoch,
    root_entry: &TrustEntry,
    root_kid: [u8; 32],
) -> (BTreeSet<[u8; 32]>, BTreeSet<Vec<u8>>) {
    let mut seen_kids: BTreeSet<[u8; 32]> = expand_key_kids(&root_entry.key).into_iter().collect();
    seen_kids.insert(root_kid);
    let seen_components: BTreeSet<Vec<u8>> = epoch
        .entries()
        .iter()
        .flat_map(|e| component_keys(&e.key))
        .collect();
    (seen_kids, seen_components)
}

struct HopVerifyState<'a> {
    prev_issuer: &'a EncodedKey,
    prev_kid: &'a [u8; 32],
    prev_digest: &'a [u8; 64],
    seen_rev_ids: &'a mut BTreeSet<ObjectId>,
    seen_kids: &'a mut BTreeSet<[u8; 32]>,
    seen_components: &'a mut BTreeSet<Vec<u8>>,
}

fn verify_hop_invariants_and_keys(
    epoch: &ValidatedEpoch,
    root_entry: &TrustEntry,
    hops: &[ParsedSignedHop],
    i: usize,
    hop_rec: &ParsedSignedHop,
    st: &mut HopVerifyState<'_>,
) -> Result<(), CryptoError> {
    let h = hop_rec.body();
    if hop_rec.is_v2() && epoch.policy.schema < SCHEMA_VERSION_V2 {
        return Err(CryptoError::PolicyMismatch(
            "v2/v3 delegation hop requires policy schema >= 2",
        ));
    }
    if i > 0 && !dependencies_are_subset(hops[i - 1].dependencies(), hop_rec.dependencies()) {
        return Err(CryptoError::InvalidDelegation(
            "child hop cannot drop parent cross-branch revocation dependency",
        ));
    }
    if h.index as usize != i || h.chain_id != hops[0].body().chain_id {
        return Err(CryptoError::InvalidDelegation(
            "hop index or chain_id mismatch across hops",
        ));
    }
    if h.deployment != epoch.policy.deployment || !st.seen_rev_ids.insert(h.revocation_id) {
        return Err(CryptoError::InvalidDelegation(
            "deployment mismatch or duplicate revocation_id in chain",
        ));
    }
    if &h.parent_kid != st.prev_kid || h.parent_suite != st.prev_issuer.suite {
        return Err(CryptoError::InvalidDelegation("parent key/suite mismatch"));
    }
    validate_key_for_profile(&h.child, epoch.policy.profile)?;
    validate_edge_for_profile(epoch.policy.profile, st.prev_issuer, &h.child)?;
    if (h.child.suite == SuiteId::ThresholdV1 && !h.can_delegate)
        || (i > 0 && !hops[i - 1].body().can_delegate)
        || &h.previous != st.prev_digest
    {
        return Err(CryptoError::InvalidDelegation(
            "delegation authority or previous hop digest mismatch",
        ));
    }
    if h.not_before < root_entry.valid_from
        || h.exp > root_entry.valid_until
        || h.exp.saturating_sub(h.not_before) > epoch.policy.ttl_limit
    {
        return Err(CryptoError::InvalidDelegation(
            "grant exceeds root validity interval or policy ttl_limit",
        ));
    }
    verify_delegated_hop_keys_and_components(epoch, &h.child, st)
}

fn verify_delegated_hop_keys_and_components(
    epoch: &ValidatedEpoch,
    child: &EncodedKey,
    st: &mut HopVerifyState<'_>,
) -> Result<(), CryptoError> {
    for ekid in expand_key_kids(child) {
        if epoch.is_trusted_kid(&ekid) {
            return Err(CryptoError::InvalidDelegation(
                "cannot delegate to a root or receipt key",
            ));
        }
        if !st.seen_kids.insert(ekid) {
            return Err(CryptoError::InvalidDelegation(
                "repeated key in delegation chain",
            ));
        }
    }
    for comp in component_keys(child) {
        if !st.seen_components.insert(comp) {
            return Err(CryptoError::InvalidDelegation(
                "component public key reused in delegation chain (RFC 10073 §9.3)",
            ));
        }
    }
    Ok(())
}

pub(crate) fn dependencies_are_subset(
    parent_deps: &[TombstoneDependency],
    child_deps: &[TombstoneDependency],
) -> bool {
    parent_deps.iter().all(|pd| child_deps.contains(pd))
}

fn collect_hop_dependencies(
    epoch: &ValidatedEpoch,
    deployment: &Deployment,
    deps: &[TombstoneDependency],
    live_at: Option<u64>,
    dep_set: &mut BTreeSet<TombstoneKey>,
) -> Result<(), CryptoError> {
    for dep in deps {
        match live_at {
            Some(at) => {
                let _ = epoch.lookup_key(dep.root_kid(), TrustRole::Root, at)?;
            }
            None => {
                let _ = epoch.require_root_entry(dep.root_kid())?;
            }
        }
        dep_set.insert(TombstoneKey::from_dependency(deployment, dep));
    }
    Ok(())
}

/// Verify monotonic hop-to-hop narrowing and enforce the exact half-open `[max_nb, min_exp)`
/// validity window matching `evaluate_action` and `evaluate_action_v2` (Spec 0029 §2.1).
///
/// No `Policy.skew` grace is applied to grant windows: `now < max_nb` fails with
/// [`CryptoError::GrantNotYetValid`] and `now >= min_exp` fails with [`CryptoError::GrantExpired`].
pub fn verify_chain_time_window(
    chain: &DelegationChain,
    now: u64,
) -> Result<(u64, u64), CryptoError> {
    let hops = chain.hops();
    let Some(first) = hops.first() else {
        return Err(CryptoError::InvalidDelegation("empty delegation chain"));
    };
    let mut max_nb = first.body().not_before;
    let mut min_exp = first.body().exp;
    if max_nb >= min_exp {
        return Err(CryptoError::InvalidDelegation(
            "grant not_before must be strictly less than exp",
        ));
    }
    for pair in hops.windows(2) {
        verify_hop_narrowing(&pair[0], &pair[1])?;
        max_nb = pair[1].body().not_before;
        min_exp = pair[1].body().exp;
    }
    if now < max_nb {
        return Err(CryptoError::GrantNotYetValid {
            not_before: max_nb,
            now,
        });
    }
    if now >= min_exp {
        return Err(CryptoError::GrantExpired {
            expired_at: min_exp,
            now,
        });
    }
    Ok((max_nb, min_exp))
}

fn verify_hop_narrowing(
    parent: &ParsedSignedHop,
    child: &ParsedSignedHop,
) -> Result<(), CryptoError> {
    let pbody = parent.body();
    let cbody = child.body();
    if child.namespace_id() != parent.namespace_id() {
        return Err(CryptoError::InvalidDelegation(
            "child hop changes parent namespace",
        ));
    }
    if (cbody.mask & !pbody.mask) != 0
        || cbody.not_before < pbody.not_before
        || cbody.exp > pbody.exp
        || cbody.not_before >= cbody.exp
        || !carve_out_rule_contains(
            &pbody.scope,
            parent.excludes(),
            &cbody.scope,
            child.excludes(),
        )
    {
        return Err(CryptoError::InvalidDelegation(
            "child hop widens parent mask, time window, or resource scope",
        ));
    }
    for pq in parent.quotas() {
        let Some(cq) = child
            .quotas()
            .iter()
            .find(|cq| cq.slot_id() == pq.slot_id())
        else {
            return Err(CryptoError::InvalidDelegation(
                "child hop drops parent quota slot",
            ));
        };
        if cq.max_per_call() > pq.max_per_call() || cq.max_total() > pq.max_total() {
            return Err(CryptoError::InvalidDelegation(
                "child hop widens parent quota limit",
            ));
        }
    }
    Ok(())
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
            requested_caps: self.submission.action().call().requested_caps(),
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

    /// Return `true` when this action uses `Hop.version == 2` or `AdapterCallV2`, requiring
    /// `EvaluateActionRequestV2` (`EnvelopeKind::EvaluateActionV2 = 6`, Spec 0019 §2).
    pub fn requires_v2_eval(&self) -> bool {
        self.submission
            .chain()
            .hops()
            .iter()
            .any(ParsedSignedHop::is_v2)
            || self.submission.action().call().adapter_v2().is_some()
    }

    /// Build the canonical `EvaluateActionRequestV2` CPGE bytes solely from this verified object
    /// and adapter/state inputs.
    pub fn build_eval_envelope_v2(
        &self,
        state_seq: u64,
        state_revoked: bool,
        req_cost: [u64; MAX_QUOTA_SLOTS],
        hop_quota_used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    ) -> Result<Vec<u8>, CryptoError> {
        let hops = self.submission.chain().hops();
        let call = self.submission.action().call();
        let mut fields = ActionRequestV2Fields {
            hop_count: hops.len() as u8,
            hash_alg: self.chain.leaf_key.suite.hash_alg(),
            req_namespace_id: call.namespace_id(),
            state_revoked,
            now_unix_s: self.evaluated_at,
            state_seq,
            action_seq: self.submission.action().seq(),
            requested_caps: call.requested_caps(),
            req_cost,
            req_resource: *call.resource(),
            hop_namespaces: [0; MAX_HOPS],
            hop_caps: [0; MAX_HOPS],
            hop_not_before: [0; MAX_HOPS],
            hop_exp_s: [0; MAX_HOPS],
            hop_includes: core::array::from_fn(|_| None),
            hop_exclude_counts: [0; MAX_HOPS],
            hop_excludes: [[None; MAX_HOP_EXCLUDES]; MAX_HOPS],
            hop_quota_active: [[false; MAX_QUOTA_SLOTS]; MAX_HOPS],
            hop_quota_per_call: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
            hop_quota_total: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
            hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
            action_digest: self.action_digest,
            chain_digest: self.chain.chain_digest,
        };
        populate_v2_hop_fields(&mut fields, hops, &hop_quota_used);
        Ok(EvaluateActionRequestV2::new(fields)?.encode_envelope())
    }
}

fn populate_v2_hop_fields(
    fields: &mut ActionRequestV2Fields,
    hops: &[ParsedSignedHop],
    hop_quota_used: &[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
) {
    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        fields.hop_namespaces[i] = hop_rec.namespace_id();
        fields.hop_caps[i] = h.mask;
        fields.hop_not_before[i] = h.not_before;
        fields.hop_exp_s[i] = h.exp;
        fields.hop_includes[i] = Some(h.scope);
        let exs = hop_rec.excludes();
        fields.hop_exclude_counts[i] = exs.len() as u8;
        for (j, ex) in exs.iter().enumerate() {
            fields.hop_excludes[i][j] = Some(*ex);
        }
        for q in hop_rec.quotas() {
            let s = q.slot_id() as usize;
            fields.hop_quota_active[i][s] = true;
            fields.hop_quota_per_call[i][s] = q.max_per_call();
            fields.hop_quota_total[i][s] = q.max_total();
            fields.hop_quota_used[i][s] = hop_quota_used[i][s];
        }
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
    if !chain.leaf_key.suite.is_base_suite() {
        return Err(CryptoError::KeyRoleMismatch);
    }
    check_action_bindings(sub.action(), &chain, epoch)?;
    check_freshness(now, sub.action().issued_at(), epoch.policy.skew)?;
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
        terminal_hop_digest: chain.terminal_hop_digest,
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

fn check_action_bindings(
    a: &capgate_protocol::ActionBody,
    chain: &VerifiedChain,
    epoch: &ValidatedEpoch,
) -> Result<(), CryptoError> {
    if a.deployment() != &epoch.policy.deployment {
        return Err(CryptoError::BindingMismatch("action deployment mismatch"));
    }
    if a.policy_digest() != epoch.policy_digest.as_bytes() {
        return Err(CryptoError::PolicyMismatch("action policy_digest mismatch"));
    }
    if a.call().schema() != epoch.policy.call_schema() {
        return Err(CryptoError::PolicyMismatch("action call schema mismatch"));
    }
    if let Some(adapter) = a.call().adapter_v2() {
        let expected_args = digest_slot(
            chain.leaf_key.suite,
            DomainId::CallArgs,
            adapter.adapter_body(),
        );
        if adapter.args_digest() != expected_args.as_bytes() {
            return Err(CryptoError::BindingMismatch(
                "adapter call args_digest mismatch",
            ));
        }
        if let Some(pre) = adapter.expected_pre_state()
            && CanonicalDigest64::from_slot(
                epoch.policy.profile.commitment_suite().hash_alg(),
                *pre,
            )
            .is_none()
        {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
        }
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
    Ok(())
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
    if hops.is_empty() || hops.len() > MAX_HOPS {
        return Err(CryptoError::InvalidDelegation("hop count must be 1..=8"));
    }
    let o = sub.order();
    let idx = o.index as usize;
    if idx + 1 != hops.len() {
        return Err(CryptoError::InvalidDelegation(
            "revoke target_chain length mismatch",
        ));
    }
    let signed_by_root = o.issuer_kid == hops[0].body().parent_kid;
    let live_dep_cutoff = if signed_by_root { 0 } else { idx };
    let prefix = verify_chain_with_dep_cutoff(target_chain, epoch, now, live_dep_cutoff)?;
    if o.deployment != epoch.policy.deployment {
        return Err(CryptoError::BindingMismatch("order deployment mismatch"));
    }
    if o.policy_digest != *epoch.policy_digest.as_bytes() {
        return Err(CryptoError::PolicyMismatch("order policy_digest mismatch"));
    }
    if o.chain_id != prefix.chain_id {
        return Err(CryptoError::BindingMismatch("order chain_id mismatch"));
    }
    let target_hop = hops[idx].body();
    if o.revocation_id != target_hop.revocation_id {
        return Err(CryptoError::BindingMismatch("order revocation_id mismatch"));
    }
    check_freshness(now, o.issued_at, epoch.policy.skew)?;

    let issuer_key = if signed_by_root {
        let entry = epoch.lookup_key(&prefix.root_kid, TrustRole::Root, now)?;
        entry.key.clone()
    } else if idx > 0 && o.issuer_kid == target_hop.parent_kid {
        let (max_nb, min_exp) = check_revoke_issuer_prefix(&hops[..idx])?;
        if !hops[idx - 1].body().can_delegate {
            return Err(CryptoError::InvalidDelegation("issuer lacks can_delegate"));
        }
        if now < max_nb || now >= min_exp {
            return Err(CryptoError::KeyNotValidAt { at: now });
        }
        hops[idx - 1].body().child.clone()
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
    let issuer_prefix_tombstones =
        build_issuer_prefix_tombstones(&prefix.tombstones[..idx], &hops[..idx]);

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

fn build_issuer_prefix_tombstones(
    own_prefix: &[TombstoneKey],
    prefix_hops: &[ParsedSignedHop],
) -> Vec<TombstoneKey> {
    let mut out = own_prefix.to_vec();
    let mut dep_set: BTreeSet<TombstoneKey> = BTreeSet::new();
    for hop in prefix_hops {
        let dep_domain = &hop.body().deployment;
        for dep in hop.dependencies() {
            dep_set.insert(TombstoneKey::from_dependency(dep_domain, dep));
        }
    }
    out.extend(dep_set);
    out
}

fn check_revoke_issuer_prefix(hops: &[ParsedSignedHop]) -> Result<(u64, u64), CryptoError> {
    let root_ns = hops[0].namespace_id();
    let mut eff_caps = hops[0].body().mask;
    let mut max_nb = hops[0].body().not_before;
    let mut min_exp = hops[0].body().exp;
    let mut parent_scope = hops[0].body().scope;
    let mut parent_ex = hops[0].excludes();
    let mut eff_quota: [Option<(u64, u64)>; MAX_QUOTA_SLOTS] = core::array::from_fn(|s| {
        hops[0]
            .v2_ext()
            .and_then(|e| e.quota_for_slot(s as u8))
            .map(|q| (q.max_per_call(), q.max_total()))
    });
    for hop in &hops[1..] {
        let h = hop.body();
        if hop.namespace_id() != root_ns
            || (h.mask & !eff_caps) != 0
            || h.not_before < max_nb
            || h.exp > min_exp
            || !carve_out_rule_contains(&parent_scope, parent_ex, &h.scope, hop.excludes())
        {
            return Err(CryptoError::InvalidDelegation("issuing prefix escalates"));
        }
        advance_prefix_quotas(&mut eff_quota, hop)?;
        eff_caps &= h.mask;
        max_nb = h.not_before;
        min_exp = h.exp;
        parent_scope = h.scope;
        parent_ex = hop.excludes();
    }
    Ok((max_nb, min_exp))
}

fn advance_prefix_quotas(
    eff_quota: &mut [Option<(u64, u64)>; MAX_QUOTA_SLOTS],
    hop: &ParsedSignedHop,
) -> Result<(), CryptoError> {
    for (s, slot) in eff_quota.iter_mut().enumerate() {
        let child_q = hop.v2_ext().and_then(|e| e.quota_for_slot(s as u8));
        match (*slot, child_q) {
            (Some((p_pc, p_tot)), Some(cq))
                if cq.max_per_call() <= p_pc && cq.max_total() <= p_tot =>
            {
                *slot = Some((cq.max_per_call(), cq.max_total()));
            }
            (Some(_), _) => {
                return Err(CryptoError::InvalidDelegation(
                    "issuing prefix omits or expands ancestor quota",
                ));
            }
            (None, Some(cq)) => {
                *slot = Some((cq.max_per_call(), cq.max_total()));
            }
            (None, None) => {}
        }
    }
    Ok(())
}

/// Sign a binary `Record = domain:u8 | Signed(gw_suite, domain, body)` and verify the signature
/// against `gateway_key.public_key()` before returning (`Spec 0001 §4.A`, post-sign verification).
pub fn sign_log_record<S: crate::DomainSigner + ?Sized>(
    gateway_key: &S,
    domain: RecordDomain,
    body: &[u8],
) -> Result<(Vec<u8>, CanonicalDigest64), CryptoError> {
    let sig = crate::sign_domain_verified(gateway_key, domain.domain_id(), body)?;
    let raw = ParsedRecord::encode_raw(domain, body, &sig)?;
    let hash = digest_slot(gateway_key.suite(), DomainId::RecordDigest, &raw);
    Ok((raw, hash))
}

/// Sign a `RecordDomain::Observations` record (`21:u8 | Signed(gw_suite, 21, body) | openings:blob`),
/// hashing everything before `openings` under `DomainId::RecordDigest` (`Spec 0038 §3.3`).
pub fn sign_observations_record<S: crate::DomainSigner + ?Sized>(
    gateway_key: &S,
    body: &capgate_protocol::ObservationsRecordBody,
    openings: &[u8],
) -> Result<(Vec<u8>, CanonicalDigest64), CryptoError> {
    let body_bytes = body.to_bytes();
    let sig = crate::sign_domain_verified(gateway_key, DomainId::Observations, &body_bytes)?;
    let (raw, prefix_len) = ParsedRecord::encode_observations_raw(&body_bytes, &sig, openings)?;
    let hash = digest_slot(
        gateway_key.suite(),
        DomainId::RecordDigest,
        &raw[..prefix_len],
    );
    Ok((raw, hash))
}

/// Compute the canonical `DomainId::RecordDigest` hash for any signed log record (`raw`),
/// covering the full record for domains `6..=20` and everything before `openings` for
/// `RecordDomain::Observations` (`Spec 0038 §3.3`).
pub fn compute_record_hash(suite: SuiteId, raw: &[u8]) -> Result<CanonicalDigest64, CryptoError> {
    let parsed = ParsedRecord::finish_with_suite(raw, suite)?;
    Ok(digest_slot(
        suite,
        DomainId::RecordDigest,
        parsed.hash_input(),
    ))
}

/// Compute the salted observation part digest `D(suite, 23, part_bytes)` (`Spec 0038 §3.3`).
pub fn compute_observation_part_digest(suite: SuiteId, part_bytes: &[u8]) -> CanonicalDigest64 {
    digest_slot(suite, DomainId::ObservationPart, part_bytes)
}

/// Sign an [`ObservationBatch`](capgate_protocol::ObservationBatch) under `DomainId::ObservationPoP`.
pub fn sign_observation_batch<S: crate::DomainSigner + ?Sized>(
    leaf_key: &S,
    batch: &capgate_protocol::ObservationBatch,
) -> Result<Vec<u8>, CryptoError> {
    crate::sign_domain_verified(leaf_key, DomainId::ObservationPoP, &batch.to_bytes())
}

/// Compute `D(suite, 13, output)` for a `Succeeded` Exec record.
pub fn compute_output_digest(suite: SuiteId, output_bytes: &[u8]) -> CanonicalDigest64 {
    digest_slot(suite, DomainId::Output, output_bytes)
}

/// Compute `D(profile.commitment_suite(), 18, state_bytes)` for `expected_pre_state` CAS and
/// post-mutation `ExecRecordBody.effect_digest` commitments (Spec 0019 §2.D–E).
pub fn compute_effect_digest(profile: ProfileId, state_bytes: &[u8]) -> CanonicalDigest64 {
    digest_slot(
        profile.commitment_suite(),
        DomainId::EffectDigest,
        state_bytes,
    )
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

mod history;
mod observations;
mod redacted;
mod replay;
mod tail;

pub use crate::redaction::RedactedVerificationReport;
pub use crate::snapshot::TailReplayReport;

/// Verify a redacted audit stream paired with an [`OmissionManifest`](crate::redaction::OmissionManifest)
/// from genesis through `#head` (`Spec 0027 §3.1`).
pub fn verify_redacted_log_from_genesis(
    entries: &[crate::redaction::JournalEntry],
    manifest: &crate::redaction::OmissionManifest,
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
) -> Result<RedactedVerificationReport, CryptoError> {
    redacted::verify_redacted_log_inner(entries, manifest, deployment, history, options)
}

/// Verify `checkpoint_record` and replay only `tail_records` seeded from a signed
/// [`CheckpointStateSnapshot`](crate::snapshot::CheckpointStateSnapshot) (`Spec 0027 §3.3`).
pub fn verify_log_tail_from_snapshot(
    checkpoint_record: &[u8],
    tail_records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    snapshot: &crate::snapshot::CheckpointStateSnapshot,
    options: &VerifyOptions,
) -> Result<TailReplayReport, CryptoError> {
    tail::verify_log_tail_inner(
        checkpoint_record,
        tail_records,
        deployment,
        history,
        snapshot,
        options,
    )
}

/// Full authenticated constraint summary of a root delegation hop (`hop_index == 0`) observed
/// during offline log replay (`Spec 0023 §3.2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootHopSummary {
    pub namespace_id: u16,
    pub scope: capgate_protocol::ResourceScope,
    pub excludes: Vec<capgate_protocol::ResourceScope>,
    pub quotas: Vec<capgate_protocol::QuotaLimit>,
    pub mask: u64,
    pub not_before: u64,
    pub exp: u64,
}

/// Metadata describing an authenticated metered hop observed during offline log replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeteredHopMeta {
    pub namespace_id: u16,
    pub hop_index: u8,
    pub max_per_call: [Option<u64>; MAX_QUOTA_SLOTS],
    pub ceiling: [Option<u64>; MAX_QUOTA_SLOTS],
}

/// Optional deterministic offline cost verifier for a non-filesystem `namespace_id >= 2`
/// (`Spec 0016 §4`, `Spec 0019 §2.C`).
pub type AdapterCostVerifier = std::sync::Arc<
    dyn Fn(&capgate_protocol::TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], String>
        + Send
        + Sync,
>;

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
    pub precondition_failed_count: u64,
    pub reconciled_count: u64,
    pub verified_output_ids: BTreeSet<ObjectId>,
    pub verified_effect_ids: BTreeSet<ObjectId>,
    pub highest_activated_epoch: Option<u64>,
    pub stream_heads: BTreeMap<StreamKey, u64>,
    pub active_root_hops: BTreeMap<TombstoneKey, RootHopSummary>,
    pub quota_meta: BTreeMap<TombstoneKey, MeteredHopMeta>,
    pub quota_settled: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    pub quota_reserved: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    pub quota_released: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    pub pending_auth_ids: Vec<ObjectId>,
    pub checkpoints_verified: u64,
    pub anchored: bool,
    pub unanchored_suffix_records: u64,
    pub backends_seen: BTreeSet<u8>,
    pub host_assertions: Vec<String>,
    pub strict_observations: u64,
    pub fast_observations: u64,
    pub recovered_observations: u64,
    pub recovered_after_revocation_observations: u64,
    pub unclosed_observation_sessions: u64,
    pub any_policy_permitted_fast: bool,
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
#[derive(Clone, Default)]
pub struct VerifyOptions {
    /// Fail closed unless independently verified Stage 1 release manifest evidence is supplied in `strict_manifest`.
    pub strict_verdict: bool,
    /// Optional cryptographically verified `RattleReleaseManifest` required when `strict_verdict` is `true` (`Spec 0020 §3.3`).
    pub strict_manifest: Option<crate::VerifiedReleaseManifest>,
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
    pub supplied_effects: BTreeMap<ObjectId, Vec<u8>>,
    /// Optional per-namespace (`namespace_id >= 2`) deterministic cost verifiers. When registered,
    /// offline replay recomputes `cost` directly from `TypedToolCall` and rejects gateway cost
    /// tampering; when absent, `req_cost` is classified explicitly under `host_assertions`.
    pub adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
    /// Fail closed if any observation was not strict or if any policy in the bundle permitted fast
    /// (`Spec 0038 §3.6`).
    pub require_strict_read_log: bool,
    /// Optional per-namespace (`namespace_id >= 2`) permitted observable operation bitmasks
    /// declared by local read-only adapters (`Spec 0038 §5`). Empty by default so only built-in
    /// filesystem `ReadFile | ListDirectory` observations are permitted.
    pub observable_adapters: BTreeMap<u16, u64>,
}

impl core::fmt::Debug for VerifyOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyOptions")
            .field("strict_verdict", &self.strict_verdict)
            .field("strict_manifest", &self.strict_manifest.is_some())
            .field("expected_checkpoint_index", &self.expected_checkpoint_index)
            .field("expected_checkpoint_hash", &self.expected_checkpoint_hash)
            .field("require_anchor", &self.require_anchor)
            .field("require_final_anchor", &self.require_final_anchor)
            .field("effective_intervals", &self.effective_intervals)
            .field("supplied_outputs", &self.supplied_outputs.len())
            .field("supplied_effects", &self.supplied_effects.len())
            .field(
                "adapter_cost_verifier_namespaces",
                &self.adapter_cost_verifiers.keys().collect::<Vec<_>>(),
            )
            .field("require_strict_read_log", &self.require_strict_read_log)
            .field(
                "observable_adapter_namespaces",
                &self.observable_adapters.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Independently verify a complete genesis-to-head binary log against externally trusted history.
/// **Requires** `options.effective_intervals` to be `Some(...)` (fails closed otherwise per §4.A.2).
pub fn verify_log_from_genesis(
    records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
) -> Result<AuditVerificationReport, CryptoError> {
    replay_with_location(records, deployment, history, options).map_err(|failure| failure.cause)
}

/// A record number is present only for failures during that record's replay.
/// Never expose a partial result or any bytes from the submitted evidence.
#[derive(Debug)]
pub struct ReplayFailure {
    pub record: Option<u64>,
    pub cause: CryptoError,
}

pub fn replay_with_location(
    records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
) -> Result<AuditVerificationReport, ReplayFailure> {
    let mut record = None;
    let result = if options.strict_verdict && options.strict_manifest.is_none() {
        Err(CryptoError::StrictVerdictUnavailable)
    } else if options.effective_intervals.is_none() {
        Err(CryptoError::MissingIntervals)
    } else {
        replay::verify_log_inner(records, deployment, history, options, &mut record)
    };
    result.map_err(|cause| ReplayFailure { record, cause })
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
    let report = replay::verify_log_inner(
        records,
        deployment,
        history,
        &VerifyOptions::default(),
        &mut None,
    )?;
    Ok(ReconciliationSummary {
        record_count: report.record_count,
        allowed_count: report.allowed_count,
        denied_count: report.denied_count,
        revoked_count: report.revoked_count,
    })
}
