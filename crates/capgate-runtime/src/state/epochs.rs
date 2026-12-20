//! Effective windows, historical trust and rotation.
use super::*;

impl StateStore {
    pub fn current_epoch(&self) -> Result<ValidatedEpoch, RuntimeError> {
        load_current_epoch(&self.conn)
    }

    /// Return the persisted `[valid_from, valid_until)` activation schedule for all stored epochs.
    pub fn epoch_intervals(&self) -> Result<Vec<EpochInterval>, RuntimeError> {
        let current = self.current_epoch()?;
        let history = load_all_epochs(&self.conn, &current.policy().deployment)?;
        load_verified_epoch_intervals(&self.conn, &history)
    }

    /// Install a strictly newer policy/trust epoch pinned to an explicit `expected_policy_digest`
    /// and half-open `[valid_from, valid_until)` effective window (§4.A.2, §4.D.2, P1-3d).
    /// Fails closed if:
    /// - `next.policy_digest()` does not match `expected_policy_digest`,
    /// - `valid_from >= valid_until` or exceeds signed 64-bit SQLite bounds,
    /// - current wall time `now` is outside `[valid_from, valid_until)` or behind `clock_hwm`,
    /// - the new start would erase the current window or leave a gap, or
    /// - any already-recorded log event has `recorded_at >= valid_from`.
    ///
    /// An early rotation shortens the current interval to end at the new start
    /// in the same transaction. Previously recorded events must remain covered.
    pub fn activate_epoch(
        &mut self,
        next: &ValidatedEpoch,
        expected_policy_digest: &[u8; 64],
        valid_from: u64,
        valid_until: u64,
    ) -> Result<(), RuntimeError> {
        validate_window_bounds(valid_from, valid_until)?;
        if next.policy_digest().as_bytes() != expected_policy_digest {
            return Err(RuntimeError::State(
                "new epoch policy_digest does not match pinned expected_policy_digest".into(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let current = load_current_epoch(&tx)?;
        if current.policy().deployment != next.policy().deployment {
            return Err(RuntimeError::State("epoch deployment mismatch".into()));
        }
        if current.policy().mode != next.policy().mode {
            return Err(RuntimeError::State(
                "enforcement mode cannot change after provisioning".into(),
            ));
        }
        if next.policy().epoch <= current.policy().epoch {
            return Err(RuntimeError::State(
                "new policy epoch must strictly increase".into(),
            ));
        }
        // Require persisted window on current epoch so partial epoch_windows can never occur.
        let (cur_from_i, cur_until_i): (i64, i64) = tx
            .query_row(
                "SELECT valid_from, valid_until FROM epoch_windows WHERE epoch = ?1",
                params![current.policy().epoch as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?
            .ok_or_else(|| {
                RuntimeError::State(
                    "current epoch has no persisted effective window; cannot activate rotation"
                        .into(),
                )
            })?;
        if cur_from_i < 0 || cur_until_i < 0 || cur_from_i >= cur_until_i {
            return Err(RuntimeError::State(
                "corrupt persisted effective window on current epoch".into(),
            ));
        }
        let cur_from = cur_from_i as u64;
        let cur_until = cur_until_i as u64;
        if valid_from <= cur_from {
            return Err(RuntimeError::Conflict(
                "new epoch effective window overlaps or invalidates current epoch",
            ));
        }
        if valid_from > cur_until {
            return Err(RuntimeError::Conflict(
                "new epoch effective window leaves a gap after current epoch",
            ));
        }

        // Enforce historical revocation cutoffs (§4.A.2), single role per kid (P1-D),
        // global component ownership across epochs AND recorded delegated hops (P1-E, P1-G),
        // and no collision with recorded delegated/target-chain keys (P1-C, P1-H).
        let (revs, role_by_kid, mut component_owner) = load_historical_trust_invariants(&tx)?;
        let (recorded_delegated_kids, recorded_comp_owner) =
            load_recorded_delegated_identities(&tx)?;
        ownership::merge(&mut component_owner, recorded_comp_owner)?;
        for entry in &next.trust().entries {
            let kid = capgate_crypto::key_id(&entry.key);
            if let Some(&prev_cut) = revs.get(&kid)
                && (entry.revoked_at == 0 || entry.revoked_at > prev_cut)
            {
                return Err(RuntimeError::State(
                    "new epoch cannot clear or relax historical key revocation cutoff".into(),
                ));
            }
            if let Some(&prev_role) = role_by_kid.get(&kid)
                && prev_role != entry.role
            {
                return Err(RuntimeError::State(
                    "new epoch cannot change trust role for an existing key ID".into(),
                ));
            }
            if recorded_delegated_kids.contains(&kid) {
                return Err(RuntimeError::State(
                    "new epoch cannot promote a previously delegated/leaf key into a trust role"
                        .into(),
                ));
            }
            for comp in capgate_crypto::component_keys(&entry.key) {
                if let Some(&owner_kid) = component_owner.get(&comp)
                    && owner_kid != kid
                {
                    return Err(RuntimeError::State(
                        "new epoch reuses a component public key under a different key ID (RFC 10073 §9.3)"
                            .into(),
                    ));
                }
            }
        }

        // Check live wall time against both persisted HWM and the new epoch's pinned window.
        let hwm = load_clock_hwm(&tx)?;
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RuntimeError::Clock("system clock before UNIX epoch"))?
            .as_secs();
        if now_s < hwm {
            return Err(RuntimeError::Clock(
                "system clock is behind persisted high-water mark",
            ));
        }
        if now_s < valid_from || now_s >= valid_until {
            return Err(RuntimeError::Conflict(
                "current time is outside the new epoch's pinned effective window",
            ));
        }

        // For a nonempty log, every prior record must strictly precede the new epoch's valid_from
        // (and live wall time must strictly exceed the prior recorded second) so the half-open
        // schedule remains gap-free and replay-consistent (P1-3a, P1-3d).
        let last_rec_raw: Option<Vec<u8>> = tx
            .query_row(
                "SELECT record_bytes FROM log ORDER BY log_index DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        if let Some(raw) = last_rec_raw {
            let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&raw)?;
            let common = capgate_protocol::ParsedRecord::peek_common(&body)?;
            if common.recorded_at >= valid_from {
                return Err(RuntimeError::Conflict(
                    "new epoch valid_from must be strictly greater than the last recorded event timestamp",
                ));
            }
            if now_s <= hwm || now_s <= common.recorded_at {
                return Err(RuntimeError::Conflict(
                    "new epoch cannot activate in the same second as a prior recorded event; wait for the next second",
                ));
            }
            tx.execute(
                "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
                params![now_s as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        }
        // Close current epoch cleanly at valid_from on an emergency early rotation so intervals
        // stay contiguous [cur_from, valid_from) | [valid_from, valid_until).
        if valid_from < cur_until {
            tx.execute(
                "UPDATE epoch_windows SET valid_until = ?1 WHERE epoch = ?2",
                params![valid_from as i64, current.policy().epoch as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        }
        tx.execute(
            "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (?1, ?2, ?3, ?4)",
            params![
                next.policy().epoch as i64,
                next.policy_bytes(),
                next.trust_bytes(),
                next.policy_digest().as_bytes().as_slice(),
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "INSERT INTO epoch_windows (epoch, valid_from, valid_until) VALUES (?1, ?2, ?3)",
            params![
                next.policy().epoch as i64,
                valid_from as i64,
                valid_until as i64,
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET current_epoch = ?1 WHERE id = 1",
            params![next.policy().epoch as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        ownership::record(&tx, next.trust().entries.iter().map(|entry| &entry.key))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(())
    }
}
pub(crate) fn load_current_epoch(conn: &Connection) -> Result<ValidatedEpoch, RuntimeError> {
    let (p_bytes, t_bytes): (Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT e.policy_bytes, e.trust_bytes FROM meta m JOIN epochs e ON e.epoch = m.current_epoch WHERE m.id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let p = PolicyRecord::decode_exact(&p_bytes)?;
    let t = TrustBundle::decode_exact(&t_bytes)?;
    Ok(ValidatedEpoch::validate(p, t)?)
}

pub(super) fn validate_window_bounds(
    valid_from: u64,
    valid_until: u64,
) -> Result<(), RuntimeError> {
    if valid_from >= valid_until {
        return Err(RuntimeError::State(
            "epoch effective window must satisfy valid_from < valid_until".into(),
        ));
    }
    if valid_from > i64::MAX as u64 || valid_until > i64::MAX as u64 {
        return Err(RuntimeError::State(
            "epoch effective window exceeds supported timestamp range".into(),
        ));
    }
    Ok(())
}

pub(super) fn default_epoch_window(epoch: &ValidatedEpoch) -> Result<(u64, u64), RuntimeError> {
    let min_vf = epoch
        .trust()
        .entries
        .iter()
        .map(|e| e.valid_from)
        .min()
        .ok_or_else(|| RuntimeError::State("trust bundle has no entries".into()))?;
    let max_vu = epoch
        .trust()
        .entries
        .iter()
        .map(|e| e.valid_until)
        .max()
        .ok_or_else(|| RuntimeError::State("trust bundle has no entries".into()))?;
    validate_window_bounds(min_vf, max_vu)?;
    Ok((min_vf, max_vu))
}

const MISSING_WINDOWS: &str = "missing epoch windows: use migrate-epoch-windows with independently pinned --effective-intervals";

pub(super) fn install_epoch_windows(
    tx: &rusqlite::Transaction<'_>,
    deployment: &Deployment,
    intervals: &[EpochInterval],
) -> Result<(), RuntimeError> {
    let history = load_all_epochs(tx, deployment)?;
    if intervals.is_empty() || intervals.len() != history.len() {
        return Err(RuntimeError::State(
            "migration requires exactly one interval per stored epoch".into(),
        ));
    }
    tx.execute_batch(CREATE_SCHEDULE_TABLES)
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let populated: bool = tx
        .query_row("SELECT EXISTS(SELECT 1 FROM epoch_windows)", [], |r| {
            r.get(0)
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if populated {
        return Err(RuntimeError::State(
            "refusing to replace existing epoch windows".into(),
        ));
    }
    for ((epoch, stored), iv) in history.iter().zip(intervals) {
        if *epoch != iv.epoch || stored.policy_digest().as_bytes() != &iv.policy_digest {
            return Err(RuntimeError::State(
                "pinned interval epoch or policy digest disagrees with stored history".into(),
            ));
        }
        validate_window_bounds(iv.valid_from, iv.valid_until)?;
        tx.execute(
            "INSERT INTO epoch_windows (epoch, valid_from, valid_until) VALUES (?1, ?2, ?3)",
            params![iv.epoch as i64, iv.valid_from as i64, iv.valid_until as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    }
    // The caller checks continuity and replays every record before committing.
    Ok(())
}

/// Enforce the active epoch's persisted half-open `[valid_from, valid_until)` window on live
/// transactions (§4.A.2, §4.D.2, P1-3d).
pub(crate) fn ensure_epoch_active_at(
    conn: &Connection,
    epoch: u64,
    now: u64,
) -> Result<(), RuntimeError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT valid_from, valid_until FROM epoch_windows WHERE epoch = ?1",
            params![epoch as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let (vf_i, vu_i) = row.ok_or_else(|| {
        RuntimeError::State("active epoch is missing persisted effective window".into())
    })?;
    if vf_i < 0 || vu_i < 0 || vf_i >= vu_i {
        return Err(RuntimeError::State(
            "corrupt persisted effective window on active epoch".into(),
        ));
    }
    let (vf, vu) = (vf_i as u64, vu_i as u64);
    if now < vf || now >= vu {
        return Err(RuntimeError::Conflict(
            "current time is outside the active epoch's pinned effective window",
        ));
    }
    Ok(())
}

/// Require one contiguous schedule covering every stored policy, including at genesis.
pub(super) fn load_verified_epoch_intervals(
    conn: &Connection,
    history: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<Vec<EpochInterval>, RuntimeError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'epoch_windows')",
        [], |row| row.get(0),
    ).map_err(|e| RuntimeError::State(e.to_string()))?;
    if !exists {
        return Err(RuntimeError::State(MISSING_WINDOWS.into()));
    }
    let mut stmt = conn
        .prepare("SELECT epoch, valid_from, valid_until FROM epoch_windows")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut windows: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for r in rows {
        let (ep_i, vf_i, vu_i) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        if vf_i < 0 || vu_i < 0 || vf_i >= vu_i {
            return Err(RuntimeError::State(
                "corrupt epoch_windows bounds (valid_from < valid_until required)".into(),
            ));
        }
        let ep_u = ep_i as u64;
        if windows.insert(ep_u, (vf_i as u64, vu_i as u64)).is_some() {
            return Err(RuntimeError::State(
                "duplicate epoch in epoch_windows".into(),
            ));
        }
    }
    if windows.is_empty() {
        return Err(RuntimeError::State(MISSING_WINDOWS.into()));
    }
    if windows.len() != history.len() {
        return Err(RuntimeError::State(
            "epoch_windows does not match stored policy epochs 1-to-1".into(),
        ));
    }
    let mut intervals = Vec::with_capacity(history.len());
    let mut prev_until: Option<u64> = None;
    for (&ep_num, ep) in history {
        let &(vf, vu) = windows.get(&ep_num).ok_or_else(|| {
            RuntimeError::State("stored epoch missing entry in epoch_windows".into())
        })?;
        if let Some(pu) = prev_until
            && vf != pu
        {
            return Err(RuntimeError::State(
                "persisted epoch_windows are not contiguous and non-overlapping".into(),
            ));
        }
        prev_until = Some(vu);
        intervals.push(EpochInterval {
            epoch: ep_num,
            policy_digest: *ep.policy_digest().as_bytes(),
            valid_from: vf,
            valid_until: vu,
        });
    }
    Ok(intervals)
}

/// Earliest nonzero `revoked_at` cutoff for every key ID across all stored epochs (§4.A.2).
pub(crate) fn load_historical_revocations(
    conn: &Connection,
) -> Result<BTreeMap<[u8; 32], u64>, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT trust_bytes FROM epochs")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut revs: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let trust = TrustBundle::decode_exact(&raw)?;
        for entry in &trust.entries {
            if entry.revoked_at != 0 {
                let kid = capgate_crypto::key_id(&entry.key);
                revs.entry(kid)
                    .and_modify(|cur| *cur = (*cur).min(entry.revoked_at))
                    .or_insert(entry.revoked_at);
            }
        }
    }
    Ok(revs)
}

/// Set of all root/receipt key IDs appearing in ANY stored epoch (for cross-epoch role separation).
pub(crate) fn load_historical_trusted_kids(
    conn: &Connection,
) -> Result<BTreeSet<[u8; 32]>, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT trust_bytes FROM epochs")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut kids = BTreeSet::new();
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let trust = TrustBundle::decode_exact(&raw)?;
        for entry in &trust.entries {
            kids.insert(capgate_crypto::key_id(&entry.key));
        }
    }
    Ok(kids)
}

pub(crate) fn ensure_delegated_kids_valid(
    revs: &BTreeMap<[u8; 32], u64>,
    trusted_kids: &BTreeSet<[u8; 32]>,
    hop_kids: &[[u8; 32]],
    at: u64,
) -> Result<(), RuntimeError> {
    for kid in hop_kids {
        if trusted_kids.contains(kid) {
            return Err(RuntimeError::Crypto(
                capgate_crypto::CryptoError::InvalidDelegation(
                    "delegated key collides with historically trusted root or receipt key",
                ),
            ));
        }
        ensure_not_retroactively_revoked(revs, kid, at)?;
    }
    Ok(())
}

pub(crate) fn ensure_not_retroactively_revoked(
    revs: &BTreeMap<[u8; 32], u64>,
    kid: &[u8; 32],
    at: u64,
) -> Result<(), RuntimeError> {
    if let Some(&cut) = revs.get(kid)
        && cut != 0
        && at >= cut
    {
        return Err(RuntimeError::Crypto(
            capgate_crypto::CryptoError::KeyRevoked { at },
        ));
    }
    Ok(())
}

type HistoricalTrustInvariants = (
    BTreeMap<[u8; 32], u64>,
    BTreeMap<[u8; 32], TrustRole>,
    BTreeMap<Vec<u8>, [u8; 32]>,
);

/// Load earliest `revoked_at` cutoffs, single-role-per-kid map, and component key ownership map
/// across all stored epochs (§4.A.1–2).
pub(super) fn load_historical_trust_invariants(
    conn: &Connection,
) -> Result<HistoricalTrustInvariants, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT trust_bytes FROM epochs")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut revs: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut role_by_kid: BTreeMap<[u8; 32], TrustRole> = BTreeMap::new();
    let mut component_owner: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let trust = TrustBundle::decode_exact(&raw)?;
        for entry in &trust.entries {
            let kid = capgate_crypto::key_id(&entry.key);
            if entry.revoked_at != 0 {
                revs.entry(kid)
                    .and_modify(|cur| *cur = (*cur).min(entry.revoked_at))
                    .or_insert(entry.revoked_at);
            }
            if let Some(&prev_role) = role_by_kid.get(&kid) {
                if prev_role != entry.role {
                    return Err(RuntimeError::State(
                        "existing epoch history changed trust role for a key ID".into(),
                    ));
                }
            } else {
                role_by_kid.insert(kid, entry.role);
            }
            for comp in capgate_crypto::component_keys(&entry.key) {
                if let Some(&owner_kid) = component_owner.get(&comp) {
                    if owner_kid != kid {
                        return Err(RuntimeError::State(
                            "existing epoch history reuses a component public key across key IDs"
                                .into(),
                        ));
                    }
                } else {
                    component_owner.insert(comp, kid);
                }
            }
        }
    }
    Ok((revs, role_by_kid, component_owner))
}

pub(crate) fn ensure_delegated_components_valid(
    component_owner: &BTreeMap<Vec<u8>, [u8; 32]>,
    hops: &[capgate_protocol::ParsedSignedHop],
) -> Result<(), RuntimeError> {
    for hop in hops {
        let kid = capgate_crypto::key_id(&hop.body().child);
        for comp in capgate_crypto::component_keys(&hop.body().child) {
            if let Some(&owner_kid) = component_owner.get(&comp)
                && owner_kid != kid
            {
                return Err(RuntimeError::Crypto(
                    capgate_crypto::CryptoError::InvalidKeyEncoding(
                        "delegated component public key reused under a different key ID (RFC 10073 §9.3)",
                    ),
                ));
            }
        }
    }
    Ok(())
}

type DelegatedIdentities = (BTreeSet<[u8; 32]>, BTreeMap<Vec<u8>, [u8; 32]>);

/// Collect EVERY delegated/leaf key ID AND component ownership across recorded `Action` chains
/// and ALL hops of `Revoke` target chains (including the target hop itself, P1-H).
pub(super) fn load_recorded_delegated_identities(
    conn: &Connection,
) -> Result<DelegatedIdentities, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT record_bytes FROM log WHERE domain = ?1")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map(params![RecordDomain::Auth as u8 as i64], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut kids = BTreeSet::new();
    let mut comp_owner: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
    let record_hop = |hop: &capgate_protocol::ParsedSignedHop,
                      kids: &mut BTreeSet<[u8; 32]>,
                      comp_owner: &mut BTreeMap<Vec<u8>, [u8; 32]>|
     -> Result<(), RuntimeError> {
        let hkid = capgate_crypto::key_id(&hop.body().child);
        kids.insert(hkid);
        for comp in capgate_crypto::component_keys(&hop.body().child) {
            if let Some(&prev) = comp_owner.get(&comp) {
                if prev != hkid {
                    return Err(RuntimeError::State(
                        "recorded delegated history reuses a component public key across key IDs"
                            .into(),
                    ));
                }
            } else {
                comp_owner.insert(comp, hkid);
            }
        }
        Ok(())
    };
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&raw)?;
        let auth = AuthRecordBody::decode_exact(&body)?;
        match auth.request_kind {
            RequestKind::Action => {
                let sub = ActionSubmission::decode_exact(&auth.evidence)?;
                for hop in sub.chain().hops() {
                    record_hop(hop, &mut kids, &mut comp_owner)?;
                }
            }
            RequestKind::Revoke => {
                let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
                // Include ALL target-chain hops (including the target hop itself, P1-H).
                for hop in sub.target_chain().hops() {
                    record_hop(hop, &mut kids, &mut comp_owner)?;
                }
                let root_kid = sub.target_chain().hops()[0].body().parent_kid;
                if sub.order().issuer_kid != root_kid {
                    kids.insert(sub.order().issuer_kid);
                }
            }
        }
    }
    Ok((kids, comp_owner))
}

pub(super) fn load_all_epochs(
    conn: &Connection,
    expected_deployment: &Deployment,
) -> Result<BTreeMap<u64, ValidatedEpoch>, RuntimeError> {
    let mut stmt = conn
        .prepare(
            "SELECT epoch, policy_bytes, trust_bytes, policy_digest FROM epochs ORDER BY epoch ASC",
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut map = BTreeMap::new();
    for r in rows {
        let (ep_num, p_b, t_b, db_digest) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let p = PolicyRecord::decode_exact(&p_b)?;
        let t = TrustBundle::decode_exact(&t_b)?;
        let ep = ValidatedEpoch::validate(p, t)?;
        if ep.policy().epoch != ep_num as u64 {
            return Err(RuntimeError::State(
                "epochs.epoch key disagrees with encoded policy epoch".into(),
            ));
        }
        if ep.policy().deployment != *expected_deployment {
            return Err(RuntimeError::State(
                "epochs row deployment disagrees with expected deployment".into(),
            ));
        }
        if db_digest.as_slice() != ep.policy_digest().as_bytes().as_slice() {
            return Err(RuntimeError::State(
                "cached epochs.policy_digest disagrees with policy bytes".into(),
            ));
        }
        map.insert(ep_num as u64, ep);
    }
    Ok(map)
}
