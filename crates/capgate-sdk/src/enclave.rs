//! Disconnected multi-enclave partition, non-fork, and budget conservation verification
//! (`Spec 0023 §3.2`, `Spec 0010`, `Spec 0016`).
//!
//! Independently replays $m \ge 1$ disconnected edge enclave evidence bundles from genesis,
//! enforces disjoint `Deployment` and `StreamKey` / `chain_id` lineages, authenticates mission
//! authority delegation across every enclave root grant in the target namespace, and verifies
//! cross-enclave sub-grant ceiling allocation ($\sum T^{(r)}_s \le T_{\text{mission}, s}$) and
//! settled-plus-unresolved conservation without fabricating a cross-machine wall-clock order.

use crate::evidence::parse_sidecar;
use crate::{
    AdapterCostVerifier, ChildHopSpec, ReceiptBundle, SdkError, VerificationRequirements,
    check_parent_to_child_narrowing, read_input,
};
use capgate_crypto::{AuditVerificationReport, RootHopSummary, digest_slot, key_id, verify_domain};
use capgate_files::open_regular;
use capgate_protocol::{
    CanonicalName, DelegationChain, Deployment, DomainId, EncodedKey, MAX_QUOTA_SLOTS,
    NAMESPACE_FILESYSTEM, ObjectId, ParsedSignedHop, Reader, ResourceScope, TrustBundle, TrustRole,
    carve_out_rule_contains, to_hex,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Structured fail-closed failure modes for disconnected multi-enclave merge (`Spec 0023 §3.2.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeVerificationError {
    EmptyEnclaveSet,
    DuplicateDeployment {
        first_enclave: usize,
        second_enclave: usize,
        deployment: Deployment,
    },
    SharedStreamLineage {
        first_enclave: usize,
        second_enclave: usize,
        chain_id: ObjectId,
        leaf_kid: [u8; 32],
    },
    UntrustedMissionRoot {
        enclave: usize,
        root_kid: [u8; 32],
    },
    MissionKeyDefinitionMismatch {
        enclave: usize,
        kid: [u8; 32],
    },
    UnboundedSubGrantSlot {
        enclave: usize,
        slot: u8,
        mission_ceiling: u64,
    },
    SubGrantCeilingExceedsMission {
        slot: u8,
        allocated_sum: u128,
        mission_ceiling: u64,
    },
    CombinedConsumptionExceedsMission {
        slot: u8,
        active_sum: u128,
        mission_ceiling: u64,
    },
    MissionGrantConstraintViolation {
        enclave: usize,
        reason: &'static str,
    },
    UnverifiedNamespaceCost {
        namespace_id: u16,
    },
}

impl core::fmt::Display for MergeVerificationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("merge verification failed: ")?;
        match self {
            Self::EmptyEnclaveSet => f.write_str("at least one enclave bundle is required"),
            Self::DuplicateDeployment {
                first_enclave,
                second_enclave,
                deployment,
            } => write!(
                f,
                "enclaves {first_enclave} and {second_enclave} share deployment {} {}",
                deployment.audience.as_str(),
                to_hex(deployment.workspace.as_bytes())
            ),
            Self::SharedStreamLineage {
                first_enclave,
                second_enclave,
                chain_id,
                ..
            } => write!(
                f,
                "enclaves {first_enclave} and {second_enclave} share stream/chain lineage {}",
                to_hex(chain_id.as_bytes())
            ),
            Self::UntrustedMissionRoot { enclave, root_kid } => write!(
                f,
                "enclave {enclave} metered grant root {} is not authorized by mission authority",
                to_hex(root_kid)
            ),
            _ => self.fmt_quota_detail(f),
        }
    }
}

impl MergeVerificationError {
    fn fmt_quota_detail(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissionKeyDefinitionMismatch { enclave, kid } => {
                write!(
                    f,
                    "enclave {enclave} trust history redefines mission key {}",
                    to_hex(kid)
                )
            }
            Self::UnboundedSubGrantSlot {
                enclave,
                slot,
                mission_ceiling,
            } => write!(
                f,
                "enclave {enclave} root grant leaves constrained mission slot {slot} unbounded (mission ceiling {mission_ceiling})"
            ),
            Self::SubGrantCeilingExceedsMission {
                slot,
                allocated_sum,
                mission_ceiling,
            } => write!(
                f,
                "allocated enclave sub-grant ceilings on slot {slot} sum to {allocated_sum}, exceeding mission ceiling {mission_ceiling}"
            ),
            Self::CombinedConsumptionExceedsMission {
                slot,
                active_sum,
                mission_ceiling,
            } => write!(
                f,
                "combined cross-enclave consumption on slot {slot} is {active_sum}, exceeding mission ceiling {mission_ceiling}"
            ),
            Self::MissionGrantConstraintViolation { enclave, reason } => {
                write!(
                    f,
                    "enclave {enclave} violates mission grant constraint: {reason}"
                )
            }
            Self::UnverifiedNamespaceCost { namespace_id } => write!(
                f,
                "namespace_id {namespace_id} requires a registered AdapterCostVerifier for independent quota replay (or explicit --allow-host-asserted-costs)"
            ),
            _ => Ok(()),
        }
    }
}

impl std::error::Error for MergeVerificationError {}

#[derive(Debug, Clone)]
struct MissionHopRule {
    scope: ResourceScope,
    excludes: Vec<ResourceScope>,
    mask: u64,
    not_before: u64,
    exp: u64,
    max_per_call: [Option<u64>; MAX_QUOTA_SLOTS],
}

/// Externally pinned mission authority descriptor (`Spec 0023 §3.2.1`).
#[derive(Debug, Clone)]
pub struct MissionAuthority {
    authority_keys: BTreeMap<[u8; 32], EncodedKey>,
    namespace_id: u16,
    ceiling: [Option<u64>; MAX_QUOTA_SLOTS],
    grant_rules: Vec<MissionHopRule>,
}

impl MissionAuthority {
    /// Construct a mission authority from trusted root/delegator public keys and an explicit
    /// `(namespace_id, [max_total_slot_0, max_total_slot_1])` mission ceiling envelope.
    pub fn from_pinned_envelope(
        trusted_keys: Vec<EncodedKey>,
        namespace_id: u16,
        ceiling: [Option<u64>; MAX_QUOTA_SLOTS],
    ) -> Result<Self, SdkError> {
        if namespace_id == 0 {
            return Err(SdkError::InvalidInput("mission namespace_id must be >= 1"));
        }
        if ceiling.iter().all(Option::is_none) {
            return Err(SdkError::InvalidInput(
                "mission envelope must constrain at least one quota slot",
            ));
        }
        if ceiling.iter().flatten().any(|&v| v == 0) {
            return Err(SdkError::InvalidInput(
                "mission quota ceiling must be > 0 on constrained slots",
            ));
        }
        let authority_keys = index_unique_authority_keys(trusted_keys)?;
        Ok(Self {
            authority_keys,
            namespace_id,
            ceiling,
            grant_rules: Vec::new(),
        })
    }

    /// Construct a mission authority by cryptographically verifying a signed mission `.cap` parent
    /// grant against `trusted_roots`, deriving `namespace_id`, effective slot ceilings, full
    /// `(scope, excludes, mask, [not_before, exp], max_per_call)` attenuation constraints, and
    /// permitted enclave root keys (`root` plus the delegating leaf key of `mission_chain_bytes`).
    pub fn from_mission_grant(
        trusted_roots: Vec<EncodedKey>,
        mission_chain_bytes: &[u8],
    ) -> Result<Self, SdkError> {
        let roots = index_unique_authority_keys(trusted_roots)?;
        let chain = DelegationChain::decode_exact(mission_chain_bytes)?;
        let hops = chain.hops();
        let hop0 = &hops[0];
        let root_key = roots
            .get(&hop0.body().parent_kid)
            .ok_or(SdkError::InvalidInput(
                "mission grant root key is not in trusted mission roots",
            ))?;
        verify_mission_grant_hops(&chain, root_key)?;
        let last = hops
            .last()
            .ok_or(SdkError::InvalidInput("empty mission grant"))?;
        if !last.body().can_delegate {
            return Err(SdkError::InvalidInput(
                "mission parent grant must carry can_delegate",
            ));
        }
        let (ceiling, grant_rules) = extract_mission_grant_rules(hops);
        let mut allowed = vec![root_key.clone()];
        let leaf_kid = key_id(&last.body().child);
        if leaf_kid != hop0.body().parent_kid {
            allowed.push(last.body().child.clone());
        }
        let mut auth = Self::from_pinned_envelope(allowed, hop0.namespace_id(), ceiling)?;
        auth.grant_rules = grant_rules;
        Ok(auth)
    }

    pub const fn namespace_id(&self) -> u16 {
        self.namespace_id
    }

    pub const fn ceiling(&self) -> &[Option<u64>; MAX_QUOTA_SLOTS] {
        &self.ceiling
    }

    pub fn authorizes_root(&self, root_kid: &[u8; 32]) -> bool {
        self.authority_keys.contains_key(root_kid)
    }
}

/// Load one or more trusted mission root keys from an `EncodedKey` (`.pub`), `TrustBundle`
/// (`trust.bin`), or multi-epoch `history.bin` file without trusting untrusted sidecars.
pub fn load_mission_trust_keys(path: &Path) -> Result<Vec<EncodedKey>, SdkError> {
    let raw = read_input(path)?;
    let mut r = Reader::new(&raw);
    if let Ok(single) = EncodedKey::decode(&mut r)
        && r.finish().is_ok()
    {
        return Ok(vec![single]);
    }
    if let Ok(tb) = TrustBundle::decode_exact(&raw) {
        let keys: Vec<EncodedKey> = tb
            .entries
            .into_iter()
            .filter(|e| e.role == TrustRole::Root)
            .map(|e| e.key)
            .collect();
        if keys.is_empty() {
            return Err(SdkError::InvalidInput(
                "mission TrustBundle contains no Root keys",
            ));
        }
        return Ok(keys);
    }
    let epochs = parse_sidecar(open_regular(path)?)?;
    let mut by_kid = BTreeMap::new();
    for ep in epochs.values() {
        for entry in &ep.trust().entries {
            if entry.role != TrustRole::Root {
                continue;
            }
            let kid = key_id(&entry.key);
            if let Some(prev) = by_kid.insert(kid, entry.key.clone())
                && prev != entry.key
            {
                return Err(SdkError::InvalidInput(
                    "conflicting Root key definition in mission history",
                ));
            }
        }
    }
    if by_kid.is_empty() {
        return Err(SdkError::InvalidInput(
            "mission history contains no Root keys",
        ));
    }
    Ok(by_kid.into_values().collect())
}

/// Single disconnected edge enclave evidence bundle paired with its independent custody inputs.
pub struct EnclaveBundleInput<'a> {
    pub label: CanonicalName,
    pub deployment: Deployment,
    pub bundle: ReceiptBundle<'a>,
}

/// Verified per-enclave replay and quota summary emitted by [`verify_and_merge_enclaves`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnclaveSummary {
    label: CanonicalName,
    deployment: Deployment,
    record_count: u64,
    head_hash: [u8; 64],
    highest_activated_epoch: Option<u64>,
    anchored: bool,
    unanchored_suffix_records: u64,
    stream_count: usize,
    root_grant_count: usize,
    allocated_ceiling: [u128; MAX_QUOTA_SLOTS],
    settled: [u128; MAX_QUOTA_SLOTS],
    reserved: [u128; MAX_QUOTA_SLOTS],
    released: [u128; MAX_QUOTA_SLOTS],
    host_assertions: Vec<String>,
}

impl EnclaveSummary {
    pub const fn label(&self) -> &CanonicalName {
        &self.label
    }
    pub const fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn record_count(&self) -> u64 {
        self.record_count
    }
    pub const fn head_hash(&self) -> &[u8; 64] {
        &self.head_hash
    }
    pub const fn highest_activated_epoch(&self) -> Option<u64> {
        self.highest_activated_epoch
    }
    pub const fn anchored(&self) -> bool {
        self.anchored
    }
    pub const fn unanchored_suffix_records(&self) -> u64 {
        self.unanchored_suffix_records
    }
    pub const fn stream_count(&self) -> usize {
        self.stream_count
    }
    pub const fn root_grant_count(&self) -> usize {
        self.root_grant_count
    }
    pub const fn allocated_ceiling(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.allocated_ceiling
    }
    pub const fn settled(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.settled
    }
    pub const fn reserved(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.reserved
    }
    pub const fn released(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.released
    }
    pub fn host_assertions(&self) -> &[String] {
        &self.host_assertions
    }
}

/// Verified cross-enclave conservation report (`Spec 0023 §3.2.4`).
///
/// Wall-clock timestamps remain informational per enclave; no synthetic cross-machine total order
/// is fabricated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnclaveMergeReport {
    namespace_id: u16,
    mission_ceiling: [Option<u64>; MAX_QUOTA_SLOTS],
    costs_independently_verified: bool,
    total_host_assertions: usize,
    enclaves: Vec<EnclaveSummary>,
    allocated_ceiling_sum: [u128; MAX_QUOTA_SLOTS],
    settled_sum: [u128; MAX_QUOTA_SLOTS],
    reserved_sum: [u128; MAX_QUOTA_SLOTS],
    active_sum: [u128; MAX_QUOTA_SLOTS],
    released_sum: [u128; MAX_QUOTA_SLOTS],
    total_unanchored_suffix_records: u64,
}

impl EnclaveMergeReport {
    pub const fn namespace_id(&self) -> u16 {
        self.namespace_id
    }
    pub const fn mission_ceiling(&self) -> &[Option<u64>; MAX_QUOTA_SLOTS] {
        &self.mission_ceiling
    }
    pub const fn costs_independently_verified(&self) -> bool {
        self.costs_independently_verified
    }
    pub const fn total_host_assertions(&self) -> usize {
        self.total_host_assertions
    }
    pub fn enclaves(&self) -> &[EnclaveSummary] {
        &self.enclaves
    }
    pub const fn allocated_ceiling_sum(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.allocated_ceiling_sum
    }
    pub const fn settled_sum(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.settled_sum
    }
    pub const fn reserved_sum(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.reserved_sum
    }
    pub const fn active_sum(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.active_sum
    }
    pub const fn released_sum(&self) -> &[u128; MAX_QUOTA_SLOTS] {
        &self.released_sum
    }
    pub const fn total_unanchored_suffix_records(&self) -> u64 {
        self.total_unanchored_suffix_records
    }
    pub const fn cross_enclave_wall_clock_order(&self) -> bool {
        false
    }
}

/// Replay every enclave bundle from genesis and verify cross-enclave partition and conservation
/// invariants (`Spec 0023 §3.2`), requiring an independent [`AdapterCostVerifier`] whenever
/// `mission.namespace_id() >= 2`.
pub fn verify_and_merge_enclaves(
    mission: &MissionAuthority,
    enclaves: &[EnclaveBundleInput<'_>],
    requirements: VerificationRequirements,
    cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
) -> Result<EnclaveMergeReport, SdkError> {
    verify_and_merge_enclaves_with_options(mission, enclaves, requirements, cost_verifiers, false)
}

/// Replay every enclave bundle from genesis with explicit control over whether unverified
/// gateway-asserted `req_cost` values are accepted for custom `namespace_id >= 2`.
pub fn verify_and_merge_enclaves_with_options(
    mission: &MissionAuthority,
    enclaves: &[EnclaveBundleInput<'_>],
    requirements: VerificationRequirements,
    cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
    allow_host_asserted_costs: bool,
) -> Result<EnclaveMergeReport, SdkError> {
    if enclaves.is_empty() {
        return Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::EmptyEnclaveSet,
        ));
    }
    let costs_verified = mission.namespace_id == NAMESPACE_FILESYSTEM
        || cost_verifiers.contains_key(&mission.namespace_id);
    if !costs_verified && !allow_host_asserted_costs {
        return Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::UnverifiedNamespaceCost {
                namespace_id: mission.namespace_id,
            },
        ));
    }
    merge_verified_enclave_list(
        mission,
        enclaves,
        requirements,
        &cost_verifiers,
        costs_verified,
    )
}

fn merge_verified_enclave_list(
    mission: &MissionAuthority,
    enclaves: &[EnclaveBundleInput<'_>],
    requirements: VerificationRequirements,
    cost_verifiers: &BTreeMap<u16, AdapterCostVerifier>,
    costs_independently_verified: bool,
) -> Result<EnclaveMergeReport, SdkError> {
    let mut seen_deployments: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut seen_chain_ids: BTreeMap<ObjectId, (usize, [u8; 32])> = BTreeMap::new();
    let mut summaries = Vec::with_capacity(enclaves.len());
    let mut totals = EnclaveQuotaTotals::default();
    let mut total_unanchored = 0u64;
    let mut total_host_assertions = 0usize;

    for (idx, enc) in enclaves.iter().enumerate() {
        check_unique_deployment(&mut seen_deployments, idx, &enc.deployment)?;
        verify_enclave_trust_matches_mission(mission, idx, enc.bundle.trusted_history)?;
        let report = enc.bundle.verify_with_cost_verifiers(
            &enc.deployment,
            requirements,
            cost_verifiers.clone(),
        )?;
        check_disjoint_streams(&mut seen_chain_ids, idx, &report)?;
        let summary = tally_enclave_mission_usage(mission, idx, enc, &report)?;
        for s in 0..MAX_QUOTA_SLOTS {
            totals.allocated[s] += summary.allocated_ceiling[s];
            totals.settled[s] += summary.settled[s];
            totals.reserved[s] += summary.reserved[s];
            totals.released[s] += summary.released[s];
        }
        total_unanchored = total_unanchored.saturating_add(report.unanchored_suffix_records);
        total_host_assertions = total_host_assertions.saturating_add(summary.host_assertions.len());
        summaries.push(summary);
    }

    let active_sum = enforce_mission_conservation(
        mission,
        &totals.allocated,
        &totals.settled,
        &totals.reserved,
    )?;
    Ok(EnclaveMergeReport {
        namespace_id: mission.namespace_id,
        mission_ceiling: mission.ceiling,
        costs_independently_verified,
        total_host_assertions,
        enclaves: summaries,
        allocated_ceiling_sum: totals.allocated,
        settled_sum: totals.settled,
        reserved_sum: totals.reserved,
        active_sum,
        released_sum: totals.released,
        total_unanchored_suffix_records: total_unanchored,
    })
}

fn extract_mission_grant_rules(
    hops: &[ParsedSignedHop],
) -> ([Option<u64>; MAX_QUOTA_SLOTS], Vec<MissionHopRule>) {
    let mut ceiling = [None; MAX_QUOTA_SLOTS];
    let mut rules = Vec::with_capacity(hops.len());
    for hop in hops {
        let mut max_per_call = [None; MAX_QUOTA_SLOTS];
        for q in hop.quotas() {
            let s = q.slot_id() as usize;
            ceiling[s] =
                Some(ceiling[s].map_or(q.max_total(), |prev: u64| prev.min(q.max_total())));
            max_per_call[s] = Some(q.max_per_call());
        }
        let b = hop.body();
        rules.push(MissionHopRule {
            scope: b.scope,
            excludes: hop.excludes().to_vec(),
            mask: b.mask,
            not_before: b.not_before,
            exp: b.exp,
            max_per_call,
        });
    }
    (ceiling, rules)
}

fn index_unique_authority_keys(
    keys: Vec<EncodedKey>,
) -> Result<BTreeMap<[u8; 32], EncodedKey>, SdkError> {
    if keys.is_empty() {
        return Err(SdkError::InvalidInput(
            "mission authority requires at least one trusted public key",
        ));
    }
    let mut out = BTreeMap::new();
    for key in keys {
        let kid = key_id(&key);
        if let Some(prev) = out.insert(kid, key.clone())
            && prev != key
        {
            return Err(SdkError::InvalidInput(
                "duplicate key ID with conflicting bytes in mission authority",
            ));
        }
    }
    Ok(out)
}

fn verify_mission_grant_hops(
    chain: &DelegationChain,
    root_key: &EncodedKey,
) -> Result<(), SdkError> {
    let hops = chain.hops();
    let hop0 = &hops[0];
    let b0 = hop0.body();
    if b0.parent_suite != root_key.suite || b0.not_before >= b0.exp || b0.mask == 0 {
        return Err(SdkError::InvalidInput("invalid mission root grant header"));
    }
    verify_domain(
        root_key,
        DomainId::RootGrant,
        hop0.body_bytes(),
        hop0.signature(),
    )?;
    let mut seen_rev: BTreeSet<ObjectId> = BTreeSet::from([b0.revocation_id]);
    for i in 1..hops.len() {
        verify_mission_child_hop(&hops[..i], &hops[i], &b0.deployment, &mut seen_rev)?;
    }
    Ok(())
}

fn verify_mission_child_hop(
    ancestors: &[ParsedSignedHop],
    child: &ParsedSignedHop,
    deployment: &Deployment,
    seen_rev: &mut BTreeSet<ObjectId>,
) -> Result<(), SdkError> {
    let parent = &ancestors[ancestors.len() - 1];
    let pb = parent.body();
    let cb = child.body();
    let exp_prev = digest_slot(pb.parent_suite, DomainId::HopDigest, parent.raw_signed());
    if !pb.can_delegate
        || cb.chain_id != pb.chain_id
        || cb.index != pb.index.saturating_add(1)
        || !seen_rev.insert(cb.revocation_id)
        || cb.parent_kid != key_id(&pb.child)
        || cb.parent_suite != pb.child.suite
        || &cb.deployment != deployment
        || cb.not_before >= cb.exp
        || cb.mask == 0
        || cb.previous != *exp_prev.as_bytes()
    {
        return Err(SdkError::InvalidInput(
            "invalid attenuated hop in mission parent grant",
        ));
    }
    check_parent_to_child_narrowing(
        ancestors,
        &ChildHopSpec {
            namespace_id: child.namespace_id(),
            mask: cb.mask,
            not_before: cb.not_before,
            exp: cb.exp,
            scope: &cb.scope,
            excludes: child.excludes(),
            quotas: child.quotas(),
        },
    )?;
    verify_domain(
        &pb.child,
        DomainId::DelegationHop,
        child.body_bytes(),
        child.signature(),
    )?;
    Ok(())
}

fn check_unique_deployment(
    seen: &mut BTreeMap<Vec<u8>, usize>,
    idx: usize,
    deployment: &Deployment,
) -> Result<(), SdkError> {
    if let Some(first) = seen.insert(deployment.to_bytes(), idx) {
        return Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::DuplicateDeployment {
                first_enclave: first,
                second_enclave: idx,
                deployment: deployment.clone(),
            },
        ));
    }
    Ok(())
}

fn verify_enclave_trust_matches_mission(
    mission: &MissionAuthority,
    enclave_idx: usize,
    trusted_history_path: &Path,
) -> Result<(), SdkError> {
    let history = parse_sidecar(open_regular(trusted_history_path)?)?;
    for ep in history.values() {
        for entry in &ep.trust().entries {
            let kid = key_id(&entry.key);
            if let Some(expected_key) = mission.authority_keys.get(&kid)
                && expected_key != &entry.key
            {
                return Err(SdkError::MergeVerificationFailed(
                    MergeVerificationError::MissionKeyDefinitionMismatch {
                        enclave: enclave_idx,
                        kid,
                    },
                ));
            }
        }
    }
    Ok(())
}

fn check_disjoint_streams(
    seen_chains: &mut BTreeMap<ObjectId, (usize, [u8; 32])>,
    enclave_idx: usize,
    report: &AuditVerificationReport,
) -> Result<(), SdkError> {
    for sk in report.stream_heads.keys() {
        if let Some(&(first_enclave, _)) = seen_chains.get(&sk.chain_id)
            && first_enclave != enclave_idx
        {
            return Err(SdkError::MergeVerificationFailed(
                MergeVerificationError::SharedStreamLineage {
                    first_enclave,
                    second_enclave: enclave_idx,
                    chain_id: sk.chain_id,
                    leaf_kid: sk.leaf_kid,
                },
            ));
        }
        seen_chains.insert(sk.chain_id, (enclave_idx, sk.leaf_kid));
    }
    Ok(())
}

fn tally_enclave_mission_usage(
    mission: &MissionAuthority,
    enclave_idx: usize,
    enc: &EnclaveBundleInput<'_>,
    report: &AuditVerificationReport,
) -> Result<EnclaveSummary, SdkError> {
    let root_grants = collect_mission_root_grants(mission.namespace_id, report);
    let mut totals = EnclaveQuotaTotals::default();
    for tk in &root_grants {
        accumulate_root_grant_usage(mission, enclave_idx, report, tk, &mut totals)?;
    }
    Ok(EnclaveSummary {
        label: enc.label.clone(),
        deployment: enc.deployment.clone(),
        record_count: report.record_count,
        head_hash: report.head_hash,
        highest_activated_epoch: report.highest_activated_epoch,
        anchored: report.anchored,
        unanchored_suffix_records: report.unanchored_suffix_records,
        stream_count: report.stream_heads.len(),
        root_grant_count: root_grants.len(),
        allocated_ceiling: totals.allocated,
        settled: totals.settled,
        reserved: totals.reserved,
        released: totals.released,
        host_assertions: report.host_assertions.clone(),
    })
}

#[derive(Default)]
struct EnclaveQuotaTotals {
    allocated: [u128; MAX_QUOTA_SLOTS],
    settled: [u128; MAX_QUOTA_SLOTS],
    reserved: [u128; MAX_QUOTA_SLOTS],
    released: [u128; MAX_QUOTA_SLOTS],
}

fn collect_mission_root_grants(
    namespace_id: u16,
    report: &AuditVerificationReport,
) -> BTreeSet<capgate_crypto::TombstoneKey> {
    let mut root_grants = BTreeSet::new();
    for (tk, summary) in &report.active_root_hops {
        if summary.namespace_id == namespace_id {
            root_grants.insert(tk.clone());
        }
    }
    for (tk, meta) in &report.quota_meta {
        if meta.hop_index == 0 && meta.namespace_id == namespace_id {
            root_grants.insert(tk.clone());
        }
    }
    root_grants
}

fn verify_root_hop_against_mission_rules(
    mission: &MissionAuthority,
    enclave_idx: usize,
    summary: &RootHopSummary,
) -> Result<(), SdkError> {
    for rule in &mission.grant_rules {
        let reason = if !carve_out_rule_contains(
            &rule.scope,
            &rule.excludes,
            &summary.scope,
            &summary.excludes,
        ) {
            Some("enclave root grant widens mission grant scope or drops mission carve-out exclude")
        } else if (summary.mask & !rule.mask) != 0 {
            Some("enclave root grant widens mission grant capability mask")
        } else if summary.not_before < rule.not_before || summary.exp > rule.exp {
            Some("enclave root grant validity window exceeds mission grant [not_before, exp]")
        } else {
            check_per_call_narrowing(rule, summary)
        };
        if let Some(reason) = reason {
            return Err(SdkError::MergeVerificationFailed(
                MergeVerificationError::MissionGrantConstraintViolation {
                    enclave: enclave_idx,
                    reason,
                },
            ));
        }
    }
    Ok(())
}

fn check_per_call_narrowing(
    rule: &MissionHopRule,
    summary: &RootHopSummary,
) -> Option<&'static str> {
    for (s, lim_opt) in rule.max_per_call.iter().enumerate() {
        let Some(mission_per_call) = *lim_opt else {
            continue;
        };
        let sub_per_call = summary
            .quotas
            .iter()
            .find(|q| usize::from(q.slot_id()) == s)
            .map(|q| q.max_per_call());
        if sub_per_call.is_none_or(|v| v > mission_per_call) {
            return Some("enclave root grant exceeds mission grant max_per_call limit");
        }
    }
    None
}

fn accumulate_root_grant_usage(
    mission: &MissionAuthority,
    enclave_idx: usize,
    report: &AuditVerificationReport,
    tk: &capgate_crypto::TombstoneKey,
    totals: &mut EnclaveQuotaTotals,
) -> Result<(), SdkError> {
    if !mission.authorizes_root(&tk.root_kid) {
        return Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::UntrustedMissionRoot {
                enclave: enclave_idx,
                root_kid: tk.root_kid,
            },
        ));
    }
    accumulate_root_ceilings(
        mission,
        enclave_idx,
        report.quota_meta.get(tk),
        &mut totals.allocated,
    )?;
    if !mission.grant_rules.is_empty() {
        let summary = report
            .active_root_hops
            .get(tk)
            .ok_or(SdkError::MergeVerificationFailed(
                MergeVerificationError::MissionGrantConstraintViolation {
                    enclave: enclave_idx,
                    reason: "missing root hop constraint summary during replay",
                },
            ))?;
        verify_root_hop_against_mission_rules(mission, enclave_idx, summary)?;
    }
    accumulate_pool_counters(report, tk, totals);
    Ok(())
}

fn accumulate_root_ceilings(
    mission: &MissionAuthority,
    enclave_idx: usize,
    meta: Option<&capgate_crypto::MeteredHopMeta>,
    allocated: &mut [u128; MAX_QUOTA_SLOTS],
) -> Result<(), SdkError> {
    for (s, m_lim_opt) in mission.ceiling.iter().enumerate() {
        match (*m_lim_opt, meta.and_then(|m| m.ceiling[s])) {
            (Some(m_lim), None) => {
                return Err(SdkError::MergeVerificationFailed(
                    MergeVerificationError::UnboundedSubGrantSlot {
                        enclave: enclave_idx,
                        slot: s as u8,
                        mission_ceiling: m_lim,
                    },
                ));
            }
            (_, Some(c)) => allocated[s] += u128::from(c),
            (None, None) => {}
        }
    }
    Ok(())
}

fn accumulate_pool_counters(
    report: &AuditVerificationReport,
    tk: &capgate_crypto::TombstoneKey,
    totals: &mut EnclaveQuotaTotals,
) {
    let st = report
        .quota_settled
        .get(tk)
        .copied()
        .unwrap_or([0; MAX_QUOTA_SLOTS]);
    let rv = report
        .quota_reserved
        .get(tk)
        .copied()
        .unwrap_or([0; MAX_QUOTA_SLOTS]);
    let rl = report
        .quota_released
        .get(tk)
        .copied()
        .unwrap_or([0; MAX_QUOTA_SLOTS]);
    for s in 0..MAX_QUOTA_SLOTS {
        totals.settled[s] += u128::from(st[s]);
        totals.reserved[s] += u128::from(rv[s]);
        totals.released[s] += u128::from(rl[s]);
    }
}

fn enforce_mission_conservation(
    mission: &MissionAuthority,
    allocated_sum: &[u128; MAX_QUOTA_SLOTS],
    settled_sum: &[u128; MAX_QUOTA_SLOTS],
    reserved_sum: &[u128; MAX_QUOTA_SLOTS],
) -> Result<[u128; MAX_QUOTA_SLOTS], SdkError> {
    let mut active_sum = [0u128; MAX_QUOTA_SLOTS];
    for s in 0..MAX_QUOTA_SLOTS {
        active_sum[s] = settled_sum[s] + reserved_sum[s];
        if let Some(m_lim) = mission.ceiling[s] {
            if allocated_sum[s] > u128::from(m_lim) {
                return Err(SdkError::MergeVerificationFailed(
                    MergeVerificationError::SubGrantCeilingExceedsMission {
                        slot: s as u8,
                        allocated_sum: allocated_sum[s],
                        mission_ceiling: m_lim,
                    },
                ));
            }
            if active_sum[s] > u128::from(m_lim) {
                return Err(SdkError::MergeVerificationFailed(
                    MergeVerificationError::CombinedConsumptionExceedsMission {
                        slot: s as u8,
                        active_sum: active_sum[s],
                        mission_ceiling: m_lim,
                    },
                ));
            }
        }
    }
    Ok(active_sum)
}
