//! Multi-chain capability keyring and local path-exclusion selector for a single caller leaf key
//! (Spec 0000 §5, Spec 0008 §4 unambiguous grant selection).

use crate::{ActionStream, SdkError};
use capgate_crypto::{KeyPair, key_id, terminal_hop_digest};
use capgate_protocol::{
    CallOperation, DecisionFrameV1, DelegationChain, Deployment, MatchMode, PolicyRecord,
    ResourceScope, TypedToolCall,
};
use std::collections::BTreeSet;

pub const MAX_KEYRING_CHAINS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringError {
    ExcludedByLocalPolicy,
    NoMatchingChain,
    AmbiguousChainSelection,
    AmbiguousChainRoute,
}

impl core::fmt::Display for KeyringError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ExcludedByLocalPolicy => {
                f.write_str("target path excluded by caller capability keyring")
            }
            Self::NoMatchingChain => {
                f.write_str("no capability chain in keyring authorizes operation and path")
            }
            Self::AmbiguousChainSelection | Self::AmbiguousChainRoute => f.write_str(
                "ambiguous capability keyring route: multiple chains match with equal specificity",
            ),
        }
    }
}

impl std::error::Error for KeyringError {}

/// Compute `(effective_mask, all_hops_contain_target, leaf_specificity)` for `chain` against `target`
/// in the filesystem namespace (`namespace_id == 1`).
pub fn evaluate_chain_fit(
    chain: &DelegationChain,
    target: &ResourceScope,
) -> (u64, bool, (bool, usize)) {
    evaluate_chain_fit_for_ns(chain, capgate_protocol::NAMESPACE_FILESYSTEM, target)
}

/// Compute `(effective_mask, all_hops_match_ns_and_target, leaf_specificity)` for `chain` against
/// `(namespace_id, target)`.
pub fn evaluate_chain_fit_for_ns(
    chain: &DelegationChain,
    namespace_id: u16,
    target: &ResourceScope,
) -> (u64, bool, (bool, usize)) {
    let mut mask = u64::MAX;
    let mut all_contain = true;
    for hop in chain.hops() {
        mask &= hop.body().mask;
        if hop.namespace_id() != namespace_id
            || !capgate_protocol::carve_out_rule_matches(&hop.body().scope, hop.excludes(), target)
        {
            all_contain = false;
        }
    }
    let Some(leaf) = chain.hops().last() else {
        return (0, false, (false, 0));
    };
    let leaf_scope = &leaf.body().scope;
    let specificity = (
        leaf_scope.match_mode() == MatchMode::Exact,
        leaf_scope.path_str().len(),
    );
    (mask, all_contain, specificity)
}

/// Select the unique narrowest chain index from `chains` for `(op, target)`, enforcing `exclusions`
/// first. When `chains.len() == 1` and `target` is not excluded, returns `Ok(0)` so single-chain
/// sessions continue submitting out-of-scope calls for gateway `Deny` receipt recording.
pub fn select_unambiguous_chain(
    chains: &[DelegationChain],
    exclusions: &[ResourceScope],
    op: CallOperation,
    target: &ResourceScope,
) -> Result<usize, KeyringError> {
    select_unambiguous_chain_for_caps(
        chains,
        exclusions,
        capgate_protocol::NAMESPACE_FILESYSTEM,
        op.required_mask(),
        target,
    )
}

/// Domain-blind chain selector over `(namespace_id, requested_caps, target)` supporting both
/// filesystem (`namespace_id == 1`) and `AdapterCallV2` (`namespace_id >= 2`) tool calls.
pub fn select_unambiguous_chain_for_caps(
    chains: &[DelegationChain],
    exclusions: &[ResourceScope],
    namespace_id: u16,
    requested_caps: u64,
    target: &ResourceScope,
) -> Result<usize, KeyringError> {
    select_unambiguous_chain_at(
        chains,
        exclusions,
        namespace_id,
        requested_caps,
        target,
        None,
    )
}

/// Domain-blind chain selector filtering to chains active at `now_opt` (`not_before <= now < exp`
/// across all hops) and failing closed with [`KeyringError::AmbiguousChainRoute`] on specificity ties
/// (`Spec 0021 §3.2.3`).
pub fn select_unambiguous_chain_at(
    chains: &[DelegationChain],
    exclusions: &[ResourceScope],
    namespace_id: u16,
    requested_caps: u64,
    target: &ResourceScope,
    now_opt: Option<u64>,
) -> Result<usize, KeyringError> {
    if exclusions.iter().any(|ex| ex.contains(target)) {
        return Err(KeyringError::ExcludedByLocalPolicy);
    }
    if chains.is_empty() || requested_caps == 0 {
        return Err(KeyringError::NoMatchingChain);
    }
    if chains.len() == 1 && now_opt.is_none() {
        return Ok(0);
    }
    let mut best: Option<(usize, (bool, usize))> = None;
    let mut tied = false;
    for (idx, chain) in chains.iter().enumerate() {
        if let Some(now) = now_opt
            && !chain_active_at(chain, now)
        {
            continue;
        }
        let (mask, contains, spec) = evaluate_chain_fit_for_ns(chain, namespace_id, target);
        if !contains || (mask & requested_caps) != requested_caps {
            continue;
        }
        match best {
            None => {
                best = Some((idx, spec));
                tied = false;
            }
            Some((_, best_spec)) if spec > best_spec => {
                best = Some((idx, spec));
                tied = false;
            }
            Some((_, best_spec)) if spec == best_spec => {
                tied = true;
            }
            Some(_) => {}
        }
    }
    match best {
        None => Err(KeyringError::NoMatchingChain),
        Some(_) if tied => Err(if now_opt.is_some() {
            KeyringError::AmbiguousChainRoute
        } else {
            KeyringError::AmbiguousChainSelection
        }),
        Some((idx, _)) => Ok(idx),
    }
}

fn chain_active_at(chain: &DelegationChain, now: u64) -> bool {
    chain
        .hops()
        .iter()
        .all(|h| h.body().not_before <= now && now < h.body().exp)
}

/// Caller-side keyring managing multiple disjoint capability chains (`1..=64`) bound to a single
/// leaf keypair, with independent per-chain sequence tracking and optional local path exclusions.
pub struct CapabilityKeyring<'a> {
    deployment: Deployment,
    streams: Vec<ActionStream<'a>>,
    chains_snapshot: Vec<DelegationChain>,
    exclusions: Vec<ResourceScope>,
}

impl<'a> CapabilityKeyring<'a> {
    pub fn new(
        leaf: &'a KeyPair,
        chains_with_seq: Vec<(DelegationChain, u64)>,
        exclusions: Vec<ResourceScope>,
    ) -> Result<Self, SdkError> {
        if chains_with_seq.is_empty() || chains_with_seq.len() > MAX_KEYRING_CHAINS {
            return Err(SdkError::InvalidInput(
                "capability keyring requires 1..=64 chains",
            ));
        }
        let deployment = chains_with_seq[0].0.hops()[0].body().deployment.clone();
        let mut seen_hops: BTreeSet<[u8; 64]> = BTreeSet::new();
        let mut streams = Vec::with_capacity(chains_with_seq.len());
        let mut chains_snapshot = Vec::with_capacity(chains_with_seq.len());
        for (chain, start_seq) in chains_with_seq {
            let root_body = chain.hops()[0].body();
            let leaf_body = chain
                .hops()
                .last()
                .ok_or(SdkError::InvalidInput("empty chain"))?
                .body();
            if root_body.deployment != deployment {
                return Err(SdkError::InvalidInput(
                    "all chains in keyring must share one deployment",
                ));
            }
            if key_id(&leaf_body.child) != leaf.kid() || leaf_body.child.suite != leaf.suite() {
                return Err(SdkError::InvalidInput(
                    "signing key does not match chain leaf in keyring",
                ));
            }
            if !seen_hops.insert(terminal_hop_digest(&chain)) {
                return Err(SdkError::InvalidInput(
                    "duplicate leaf grant in capability keyring",
                ));
            }
            chains_snapshot.push(chain.clone());
            streams.push(ActionStream::new(chain, leaf, start_seq)?);
        }
        Ok(Self {
            deployment,
            streams,
            chains_snapshot,
            exclusions,
        })
    }

    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    pub fn stream(&self, index: usize) -> Option<&ActionStream<'a>> {
        self.streams.get(index)
    }

    /// Install a supplemental capability chain (e.g. a newly approved cross-branch `Hop.version = 3`
    /// grant) into a running caller keyring without restarting existing streams (`Spec 0021 §3.2`).
    pub fn install_chain(
        &mut self,
        leaf: &'a KeyPair,
        chain: DelegationChain,
        start_seq: u64,
    ) -> Result<usize, SdkError> {
        if self.streams.len() >= MAX_KEYRING_CHAINS {
            return Err(SdkError::InvalidInput(
                "capability keyring exceeds MAX_KEYRING_CHAINS (64)",
            ));
        }
        let root_body = chain.hops()[0].body();
        let leaf_body = chain
            .hops()
            .last()
            .ok_or(SdkError::InvalidInput("empty chain"))?
            .body();
        if root_body.deployment != self.deployment {
            return Err(SdkError::InvalidInput(
                "all chains in keyring must share one deployment",
            ));
        }
        if key_id(&leaf_body.child) != leaf.kid() || leaf_body.child.suite != leaf.suite() {
            return Err(SdkError::InvalidInput(
                "signing key does not match chain leaf in keyring",
            ));
        }
        let new_term = terminal_hop_digest(&chain);
        if self
            .chains_snapshot
            .iter()
            .any(|c| terminal_hop_digest(c) == new_term)
        {
            return Err(SdkError::InvalidInput(
                "duplicate leaf grant in capability keyring",
            ));
        }
        let idx = self.streams.len();
        self.chains_snapshot.push(chain.clone());
        self.streams
            .push(ActionStream::new(chain, leaf, start_seq)?);
        Ok(idx)
    }

    /// Select the unique narrowest matching chain for `call` and sign at that chain's current
    /// sequence number. Returns `(chain_index, signed_submission_bytes)`.
    pub fn sign_call(
        &self,
        policy: &PolicyRecord,
        issued_at: u64,
        call: TypedToolCall,
    ) -> Result<(usize, Vec<u8>), SdkError> {
        let now_filter = (self.chains_snapshot.len() > 1).then_some(issued_at);
        let idx = select_unambiguous_chain_at(
            &self.chains_snapshot,
            &self.exclusions,
            call.namespace_id(),
            call.requested_caps(),
            call.resource(),
            now_filter,
        )?;
        let signed = self.streams[idx].sign_next(policy, issued_at, call)?;
        Ok((idx, signed))
    }

    /// Observe the committed gateway decision for `chain_index`, advancing only on `Allow`.
    pub fn observe_decision(&mut self, chain_index: usize, decision: &DecisionFrameV1) {
        if let Some(stream) = self.streams.get_mut(chain_index) {
            stream.observe_decision(decision);
        }
    }
}
