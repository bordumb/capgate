//! Mount admission precedes any lookup in the snapshot. The gateway's
//! next-sequence query authenticates the chain but defers policy evaluation
//! until an actual action. A rejected child must disclose no index metadata.
use capgate_protocol::{DelegationChain, MatchMode, ReasonCode};
use capgate_sdk::read_input;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct SessionGrant(pub(super) DelegationChain);

impl SessionGrant {
    pub fn read(directory: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let chain = DelegationChain::decode_exact(&read_input(&directory.join("chain"))?)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        Self::prepare(chain, now)
            .map_err(|reason| format!("session grant denied: {reason:?}").into())
    }
    fn prepare(chain: DelegationChain, now: u64) -> Result<Self, ReasonCode> {
        let hops = chain.hops();
        let leaf = hops.last().ok_or(ReasonCode::Malformed)?.body();
        let required = match leaf.scope.match_mode() {
            MatchMode::Exact => 1,
            MatchMode::PrefixSubtree | MatchMode::WholeTree => 3,
            MatchMode::SegmentName | MatchMode::SegmentPrefix => {
                return Err(ReasonCode::Malformed);
            }
        };
        if leaf.can_delegate || leaf.mask != required {
            return Err(ReasonCode::CapDenied);
        }
        for edge in hops.windows(2) {
            let parent = edge[0].body();
            let child = edge[1].body();
            if !parent.can_delegate
                || !parent.scope.contains(&child.scope)
                || child.mask & !parent.mask != 0
                || child.not_before < parent.not_before
                || child.exp > parent.exp
            {
                return Err(ReasonCode::Escalation);
            }
        }
        let grant = Self(chain);
        grant.active(now)?;
        Ok(grant)
    }
    pub(super) fn active(&self, now: u64) -> Result<(), ReasonCode> {
        // Every edge was checked, so the leaf interval is the full intersection.
        let leaf = self.0.hops().last().ok_or(ReasonCode::Malformed)?.body();
        if now < leaf.not_before {
            return Err(ReasonCode::NotYetValid);
        }
        if now >= leaf.exp {
            return Err(ReasonCode::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_crypto::KeyPair;
    use capgate_protocol::{
        CanonicalName, Deployment, DomainId, HopBody, ObjectId, ResourceScope, SuiteId, Writer,
    };
    use capgate_sdk::{GrantParams, attenuate_grant, mint_root_grant};

    // Re-sign a structurally valid proposal to exercise the gap between
    // authenticated lineage and the policy decision on attenuation.
    fn signed(edit: impl FnOnce(&mut HopBody)) -> DelegationChain {
        let key = || KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let root = key();
        let parent = key();
        let deployment = Deployment {
            audience: CanonicalName::parse("test").unwrap(),
            workspace: ObjectId::from_bytes([1; 16]).unwrap(),
        };
        let grant = mint_root_grant(
            &root,
            &parent.public_key(),
            deployment,
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
                mask: 1,
                can_delegate: true,
                not_before: 10,
                exp: 100,
            },
        )
        .unwrap();
        let chain = attenuate_grant(
            &parent,
            &grant,
            &key().public_key(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
                mask: 1,
                can_delegate: false,
                not_before: 20,
                exp: 50,
            },
        )
        .unwrap();
        let chain = DelegationChain::decode_exact(&chain).unwrap();
        let mut child = chain.hops()[1].body().clone();
        edit(&mut child);
        let mut hop = Writer::new();
        let data = child.to_bytes();
        hop.write_blob(&data);
        hop.write_bytes(&parent.sign_domain(DomainId::DelegationHop, &data).unwrap());
        DelegationChain::decode_exact(
            &DelegationChain::encode_from_signed(&[
                chain.hops()[0].raw_signed().to_vec(),
                hop.into_bytes(),
            ])
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn wider_scope_is_rejected_before_projection() {
        let chain = signed(|child| {
            child.scope = ResourceScope::parse_fs(MatchMode::Exact, "src/private.rs").unwrap()
        });
        assert!(matches!(
            SessionGrant::prepare(chain, 25),
            Err(ReasonCode::Escalation)
        ));
    }
    #[test]
    fn child_cannot_introduce_listing_authority() {
        let chain = signed(|child| {
            child.scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
            child.mask = 3;
        });
        assert!(matches!(
            SessionGrant::prepare(chain, 25),
            Err(ReasonCode::Escalation)
        ));
    }
    #[test]
    fn edges_cannot_expand_either_time_boundary() {
        for chain in [
            signed(|child| child.not_before = 9),
            signed(|child| child.exp = 101),
        ] {
            assert!(matches!(
                SessionGrant::prepare(chain, 25),
                Err(ReasonCode::Escalation)
            ));
        }
    }
    #[test]
    fn grant_must_still_be_active_at_mount_time() {
        assert!(matches!(
            SessionGrant::prepare(signed(|_| {}), 19),
            Err(ReasonCode::NotYetValid)
        ));
        let grant = SessionGrant::prepare(signed(|_| {}), 20).unwrap();
        grant.active(49).unwrap();
        assert_eq!(grant.active(50), Err(ReasonCode::Expired));
    }
}
