//! Pure delegation-chain verification and effective authority inspection (`Spec 0030 §3.2`).

use capgate_crypto::bundle::BundleError;
use capgate_crypto::{TombstoneKey, ValidatedEpoch, verify_chain, verify_chain_time_window};
use capgate_protocol::{
    DelegationChain, ObjectId, PolicyRecord, QuotaLimit, ResourceScope, TrustBundle,
};

/// Verified effective authority projection of a `.cap` [`DelegationChain`].
#[derive(Debug, Clone)]
pub struct InspectedChain {
    pub namespace_id: u16,
    pub scope: ResourceScope,
    pub excludes: Vec<ResourceScope>,
    pub quotas: Vec<QuotaLimit>,
    pub mask: u64,
    pub can_delegate: bool,
    pub not_before: u64,
    pub exp: u64,
    pub hop_count: usize,
    pub leaf_kid: [u8; 32],
    pub root_kid: [u8; 32],
    pub chain_id: ObjectId,
    pub dependencies: Vec<TombstoneKey>,
}

/// Cryptographically verify `chain_bytes` against `(policy_bytes, trust_bytes, now_unix_s)` and
/// return its effective authority projection.
pub fn inspect_chain_bytes(
    chain_bytes: &[u8],
    policy_bytes: &[u8],
    trust_bytes: &[u8],
    now_unix_s: u64,
) -> Result<InspectedChain, BundleError> {
    let policy = PolicyRecord::decode_exact(policy_bytes)?;
    let trust = TrustBundle::decode_exact(trust_bytes)?;
    let epoch = ValidatedEpoch::validate(policy, trust)?;
    let chain = DelegationChain::decode_exact(chain_bytes)?;
    let verified = verify_chain(&chain, &epoch, now_unix_s)?;
    let (not_before, exp) = verify_chain_time_window(&chain, now_unix_s)?;
    let hops = chain.hops();
    let terminal = hops
        .last()
        .ok_or(BundleError::InvalidInput("delegation chain has zero hops"))?;
    let mut excludes: Vec<ResourceScope> = Vec::new();
    for hop in hops {
        for ex in hop.excludes() {
            if !excludes.contains(ex) {
                excludes.push(*ex);
            }
        }
    }
    Ok(InspectedChain {
        namespace_id: terminal.namespace_id(),
        scope: terminal.body().scope,
        excludes,
        quotas: terminal.quotas().to_vec(),
        mask: terminal.body().mask,
        can_delegate: terminal.body().can_delegate,
        not_before,
        exp,
        hop_count: hops.len(),
        leaf_kid: verified.leaf_kid,
        root_kid: verified.root_kid,
        chain_id: verified.chain_id,
        dependencies: verified.dependency_tombstones().to_vec(),
    })
}
