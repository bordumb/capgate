//! Index all trusted epochs before reading any record. A later epoch can
//! revoke a signer retroactively, even outside the log's activation windows.
use super::*;

pub(super) struct ReplayHistory<'a> {
    policy_by_digest: BTreeMap<[u8; 64], &'a ValidatedEpoch>,
    role_by_kid: BTreeMap<[u8; 32], TrustRole>,
    cutoffs: BTreeMap<[u8; 32], u64>,
    component_owner: BTreeMap<Vec<u8>, [u8; 32]>,
    intervals: Option<&'a [EpochInterval]>,
}

impl<'a> ReplayHistory<'a> {
    pub(super) fn new(
        deployment: &Deployment,
        history: &'a BTreeMap<u64, ValidatedEpoch>,
        intervals: Option<&'a [EpochInterval]>,
    ) -> Result<Self, CryptoError> {
        let mut policy_by_digest: BTreeMap<[u8; 64], &ValidatedEpoch> = BTreeMap::new();
        let mut role_by_kid: BTreeMap<[u8; 32], TrustRole> = BTreeMap::new();
        let mut cutoffs = BTreeMap::<[u8; 32], u64>::new();
        let mut component_owner: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
        let mut prev_schema: Option<u16> = None;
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
            if let Some(prev) = prev_schema
                && epoch.policy().schema < prev
            {
                return Err(CryptoError::PolicyMismatch(
                    "policy schema cannot downgrade across epochs",
                ));
            }
            prev_schema = Some(epoch.policy().schema);
            if policy_by_digest
                .insert(*epoch.policy_digest().as_bytes(), epoch)
                .is_some()
            {
                return Err(CryptoError::PolicyMismatch(
                    "duplicate policy digest in history",
                ));
            }
            // Enforce one role per kid (including ThresholdV1 member custodians, P1-D) and global
            // base-key component ownership (P1-E, Spec 0018 §2) across all epochs.
            for entry in &epoch.trust().entries {
                let kid = key_id(&entry.key);
                for ekid in expand_key_kids(&entry.key) {
                    if let Some(&prev_role) = role_by_kid.get(&ekid) {
                        if prev_role != entry.role {
                            return Err(CryptoError::PolicyMismatch(
                                "key ID changed trust role across policy epochs",
                            ));
                        }
                    } else {
                        role_by_kid.insert(ekid, entry.role);
                    }
                }
                if entry.revoked_at != 0 {
                    cutoffs
                        .entry(kid)
                        .and_modify(|t| *t = (*t).min(entry.revoked_at))
                        .or_insert(entry.revoked_at);
                }
                claim_components(
                    &mut component_owner,
                    &entry.key,
                    "component public key reused under a different key ID across policy epochs (RFC 10073 §9.3)",
                )?;
            }
        }

        // Validate optional effective-interval activation schedule (§4.A.2).
        if let Some(intervals) = intervals {
            validate_schedule(history, intervals)?;
        }
        Ok(Self {
            policy_by_digest,
            role_by_kid,
            cutoffs,
            component_owner,
            intervals,
        })
    }

    pub(super) fn check_cutoff(&self, kid: &[u8; 32], at: u64) -> Result<(), CryptoError> {
        if self.cutoffs.get(kid).is_some_and(|cutoff| at >= *cutoff) {
            return Err(CryptoError::KeyRevoked { at });
        }
        Ok(())
    }

    pub(super) fn epoch_at(
        &self,
        common: &capgate_protocol::RecordCommon,
    ) -> Result<&'a ValidatedEpoch, CryptoError> {
        let expected_index = common.log_index;
        self.policy_by_digest
            .get(&common.policy_digest)
            .copied()
            .ok_or_else(|| {
                CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: unknown policy_digest (missing trust history)"
                ))
            })
    }

    pub(super) fn epoch_by_digest(&self, digest: &[u8; 64]) -> Option<&'a ValidatedEpoch> {
        self.policy_by_digest.get(digest).copied()
    }

    pub(super) fn merge_component_owners(
        &mut self,
        owners: &BTreeMap<Vec<u8>, [u8; 32]>,
    ) -> Result<(), CryptoError> {
        for (comp, &base_kid) in owners {
            if *self.component_owner.entry(comp.clone()).or_insert(base_kid) != base_kid {
                return Err(CryptoError::InvalidKeyEncoding(
                    "snapshot component public key disagrees with historical ownership (RFC 10073 §9.3)",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn check_window(
        &self,
        common: &capgate_protocol::RecordCommon,
        epoch: &ValidatedEpoch,
    ) -> Result<(), CryptoError> {
        let expected_index = common.log_index;
        if let Some(intervals) = self.intervals {
            let next = intervals.partition_point(|iv| iv.valid_until <= common.recorded_at);
            let active = intervals.get(next)
                .filter(|iv| iv.valid_from <= common.recorded_at)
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

        Ok(())
    }

    /// Enforce historical revocation cutoffs on the root key (and any ThresholdV1 root members)
    /// and EVERY delegated hop key (and any ThresholdV1 intermediate members), forbid any
    /// delegated key/member from reusing a historically trusted root or receipt key, and enforce
    /// global base-key component ownership across trusted epochs and delegated hops.
    pub(super) fn check_action(
        &mut self,
        verified: &VerifiedAction,
        epoch: &ValidatedEpoch,
    ) -> Result<(), CryptoError> {
        self.check_chain_at(
            verified.chain(),
            verified.submission().chain().hops(),
            epoch,
            verified.evaluated_at(),
        )
    }

    pub(super) fn check_chain_at(
        &mut self,
        chain: &VerifiedChain,
        hops: &[ParsedSignedHop],
        epoch: &ValidatedEpoch,
        at: u64,
    ) -> Result<(), CryptoError> {
        let root_entry = epoch.lookup_key(&chain.root_kid, TrustRole::Root, at)?;
        for rkid in expand_key_kids(&root_entry.key) {
            self.check_cutoff(&rkid, at)?;
        }
        for dep_tk in chain.dependency_tombstones() {
            let dep_root = epoch.lookup_key(&dep_tk.root_kid, TrustRole::Root, at)?;
            for rkid in expand_key_kids(&dep_root.key) {
                self.check_cutoff(&rkid, at)?;
            }
        }
        for hop in hops {
            for ekid in expand_key_kids(&hop.body().child) {
                if self.role_by_kid.contains_key(&ekid) {
                    return Err(CryptoError::InvalidDelegation(
                        "delegated key collides with historically trusted root or receipt key",
                    ));
                }
                self.check_cutoff(&ekid, at)?;
            }
            claim_components(
                &mut self.component_owner,
                &hop.body().child,
                "delegated component public key reused under a different key ID (RFC 10073 §9.3)",
            )?;
        }
        Ok(())
    }

    /// Check historical revocation cutoffs, role separation, and component ownership for a revocation
    /// submission (keeping root cancellation of an inactive/revoked target valid).
    pub(super) fn check_revoke(
        &mut self,
        verified: &VerifiedRevocation,
        epoch: &ValidatedEpoch,
        at: u64,
    ) -> Result<(), CryptoError> {
        let sub = verified.submission();
        let root_entry = epoch.lookup_key(verified.root_kid(), TrustRole::Root, at)?;
        for rkid in expand_key_kids(&root_entry.key) {
            self.check_cutoff(&rkid, at)?;
        }
        // Track global component ownership and role separation for ALL hops (including target hop).
        for hop in sub.target_chain().hops() {
            for ekid in expand_key_kids(&hop.body().child) {
                if self.role_by_kid.contains_key(&ekid) {
                    return Err(CryptoError::InvalidDelegation(
                        "revocation target-chain key collides with historically trusted root or receipt key",
                    ));
                }
            }
            claim_components(
                &mut self.component_owner,
                &hop.body().child,
                "revocation target-chain component reused under a different key ID (RFC 10073 §9.3)",
            )?;
        }
        if !verified.signed_by_root() {
            let issuer_kid = &sub.order().issuer_kid;
            if self.role_by_kid.contains_key(issuer_kid) {
                return Err(CryptoError::InvalidDelegation(
                    "revocation issuer collides with historically trusted root or receipt key",
                ));
            }
            self.check_cutoff(issuer_kid, at)?;
            let target_idx = sub.order().index as usize;
            self.check_revoke_prefix_cutoffs(&sub.target_chain().hops()[..target_idx], epoch, at)?;
        }
        Ok(())
    }

    fn check_revoke_prefix_cutoffs(
        &self,
        prefix_hops: &[ParsedSignedHop],
        epoch: &ValidatedEpoch,
        at: u64,
    ) -> Result<(), CryptoError> {
        for hop in prefix_hops {
            for ekid in expand_key_kids(&hop.body().child) {
                self.check_cutoff(&ekid, at)?;
            }
            for dep in hop.dependencies() {
                self.check_dep_root_cutoffs(epoch, dep.root_kid(), at)?;
            }
        }
        Ok(())
    }

    fn check_dep_root_cutoffs(
        &self,
        epoch: &ValidatedEpoch,
        dep_root_kid: &[u8; 32],
        at: u64,
    ) -> Result<(), CryptoError> {
        let dep_root = epoch.lookup_key(dep_root_kid, TrustRole::Root, at)?;
        for rkid in expand_key_kids(&dep_root.key) {
            self.check_cutoff(&rkid, at)?;
        }
        Ok(())
    }
}

// A repeated component is valid only for the original complete base key.
fn claim_components(
    owners: &mut BTreeMap<Vec<u8>, [u8; 32]>,
    key: &EncodedKey,
    conflict: &'static str,
) -> Result<(), CryptoError> {
    for (component, base_kid) in owned_base_components(key) {
        if *owners.entry(component).or_insert(base_kid) != base_kid {
            return Err(CryptoError::InvalidKeyEncoding(conflict));
        }
    }
    Ok(())
}

fn validate_schedule(
    history: &BTreeMap<u64, ValidatedEpoch>,
    intervals: &[EpochInterval],
) -> Result<(), CryptoError> {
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
    Ok(())
}
