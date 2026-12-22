//! The channel's own grant, which ends with the workspace grant it depends on (`Spec 0031 §3.4`).

use super::target::ChannelTarget;
use capgate_protocol::{DelegationChain, EncodedKey, QuotaLimit};
#[cfg(any(target_os = "linux", test))]
use capgate_sdk::TombstoneKey;
use capgate_sdk::{
    GrantV2Params, KeyPair, SdkError, ValidatedEpoch, extract_chain_dependencies,
    mint_root_grant_v3, verify_chain,
};

pub(crate) const NAMESPACE_OUTBOUND_CONNECTION: u16 = 9;
pub(crate) const OP_BIT_OPEN: u8 = 0;
const OPEN_MASK: u64 = 1 << OP_BIT_OPEN;
/// Connections one session may open in total. This bounds evidence growth from a reconnect loop.
const MAX_CONNECTIONS_PER_SESSION: u64 = 1_000;

/// A verified grant for one destination, tied to the session's workspace grant.
pub(crate) struct ChannelGrant {
    pub(super) target: ChannelTarget,
    #[cfg(any(target_os = "linux", test))]
    pub(super) chain: DelegationChain,
    #[cfg(any(target_os = "linux", test))]
    pub(super) leaf_key: KeyPair,
    #[cfg(any(target_os = "linux", test))]
    pub(super) expires_at: u64,
}

/// Mint a grant for `target` that lasts no longer than the workspace grant.
pub(crate) fn mint_channel_grant(
    root_key: &KeyPair,
    child: &EncodedKey,
    workspace_chain: &DelegationChain,
    target: &ChannelTarget,
    now: u64,
) -> Result<Vec<u8>, SdkError> {
    let deployment = workspace_chain.hops()[0].body().deployment.clone();
    let (dependencies, exp) =
        extract_chain_dependencies(&[(workspace_chain.raw(), None)], &deployment)?;
    let scope = target
        .to_scope()
        .map_err(|_| SdkError::InvalidInput("connection destination does not fit a grant"))?;
    let params = GrantV2Params {
        namespace_id: NAMESPACE_OUTBOUND_CONNECTION,
        scope,
        excludes: Vec::new(),
        quotas: vec![QuotaLimit::new(0, 1, MAX_CONNECTIONS_PER_SESSION)?],
        mask: OPEN_MASK,
        can_delegate: false,
        not_before: now,
        exp,
    };
    mint_root_grant_v3(root_key, child, deployment, params, dependencies)
}

impl ChannelGrant {
    /// Refuse any chain that could outlive or exceed the session it belongs to.
    pub fn verify(
        chain_bytes: &[u8],
        leaf_key: KeyPair,
        workspace_chain: &DelegationChain,
        epoch: &ValidatedEpoch,
        now: u64,
    ) -> Result<Self, String> {
        let chain = DelegationChain::decode_exact(chain_bytes)
            .map_err(|e| format!("connection grant: {e}"))?;
        let verified = verify_chain(&chain, epoch, now)
            .map_err(|e| format!("connection grant rejected: {e}"))?;
        if verified.leaf_key != leaf_key.public_key() {
            return Err("connection grant belongs to a different key".into());
        }
        let leaf = chain.hops().last().ok_or("empty connection grant")?;
        if leaf.namespace_id() != NAMESPACE_OUTBOUND_CONNECTION
            || leaf.body().mask != OPEN_MASK
            || leaf.body().can_delegate
        {
            return Err("connection grant must allow opening connections and nothing else".into());
        }
        let target = ChannelTarget::from_scope(&leaf.body().scope)
            .map_err(|e| format!("connection grant: {e}"))?;
        let (required, workspace_exp) = extract_chain_dependencies(
            &[(workspace_chain.raw(), None)],
            &epoch.policy().deployment,
        )
        .map_err(|e| format!("workspace grant dependencies: {e}"))?;
        if !leaf.is_v3() || !required.iter().all(|d| leaf.dependencies().contains(d)) {
            return Err("connection grant must depend on the session's workspace grant".into());
        }
        let expires_at = chain.hops().iter().map(|h| h.body().exp).min().unwrap_or(0);
        if expires_at > workspace_exp {
            return Err("connection grant outlives the session's workspace grant".into());
        }
        Ok(Self {
            target,
            #[cfg(any(target_os = "linux", test))]
            chain,
            #[cfg(any(target_os = "linux", test))]
            leaf_key,
            #[cfg(any(target_os = "linux", test))]
            expires_at,
        })
    }

    pub fn target(&self) -> &ChannelTarget {
        &self.target
    }

    #[cfg(target_os = "linux")]
    pub fn chain_bytes(&self) -> &[u8] {
        self.chain.raw()
    }

    #[cfg(target_os = "linux")]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Every revocation that ends this grant, including one of the workspace grant.
    #[cfg(any(target_os = "linux", test))]
    pub fn revocation_keys(&self, epoch: &ValidatedEpoch) -> Result<Vec<TombstoneKey>, String> {
        let not_before = self.chain.hops().iter().map(|h| h.body().not_before).max();
        let verified = verify_chain(&self.chain, epoch, not_before.unwrap_or(0))
            .map_err(|e| format!("connection grant rejected: {e}"))?;
        Ok(verified.revocation_tombstones().to_vec())
    }
}
