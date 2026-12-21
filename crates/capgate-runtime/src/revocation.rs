//! Issuer binding and durable grant revocation.
use super::*;
use capgate_crypto::ValidatedEpoch;

impl Gateway {
    /// Principal-bound revocation submission (§4.A.4:119, Spec 0018): requires the authenticated
    /// channel peer `peer_kid` to equal `Order.issuer_kid` (or to be an authenticated member key
    /// inside a `ThresholdV1` quorum issuer) BEFORE checking `order_ids` for exact retry lookup.
    pub fn submit_revoke_as(
        &mut self,
        peer_kid: &[u8; 32],
        revoke_bytes: &[u8],
    ) -> Result<ActionResult, RuntimeError> {
        let sub = ParsedRevoke::parse(revoke_bytes)?;
        if !self.peer_matches_revoke_issuer(peer_kid, &sub.submission)? {
            return Err(RuntimeError::WrongPrincipal);
        }
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_revoke(&sub)
    }

    fn peer_matches_revoke_issuer(
        &self,
        peer_kid: &[u8; 32],
        sub: &RevokeSubmission,
    ) -> Result<bool, RuntimeError> {
        let issuer_kid = &sub.order().issuer_kid;
        if issuer_kid == peer_kid {
            return Ok(true);
        }
        let hops = sub.target_chain().hops();
        let idx = sub.order().index as usize;
        let epoch = self.store.current_epoch()?;
        let candidate_key = if issuer_kid == &hops[0].body().parent_kid {
            epoch
                .entries()
                .iter()
                .find(|e| {
                    e.role == TrustRole::Root && &capgate_crypto::key_id(&e.key) == issuer_kid
                })
                .map(|e| &e.key)
        } else if idx > 0
            && idx < hops.len()
            && issuer_kid == &hops[idx].body().parent_kid
            && &capgate_crypto::key_id(&hops[idx - 1].body().child) == issuer_kid
        {
            Some(&hops[idx - 1].body().child)
        } else {
            None
        };
        if let Some(key) = candidate_key
            && key.suite == capgate_protocol::SuiteId::ThresholdV1
        {
            let tp = capgate_crypto::decode_canonical_threshold_key(key)?;
            return Ok(tp
                .members()
                .iter()
                .any(|m| &capgate_crypto::key_id(m) == peer_kid));
        }
        Ok(false)
    }

    /// Submit a signed `RevokeSubmission` in a single `BEGIN IMMEDIATE` transaction.
    pub fn submit_revoke(&mut self, revoke_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_revoke(&ParsedRevoke::parse(revoke_bytes)?)
    }

    fn submit_parsed_revoke(
        &mut self,
        input: &ParsedRevoke<'_>,
    ) -> Result<ActionResult, RuntimeError> {
        let sub = &input.submission;
        let revoke_bytes = input.original;
        let gw_kid = self.gateway_key.kid();

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let trust_state = trust::for_chain(&tx, gw_kid, &epoch, sub.target_chain())?;
        let now = self
            .clock
            .sample_checked(load_clock_hwm(&tx)?, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&trust_state.revoked, &gw_kid, now)?;

        let dep_bytes = epoch.policy().deployment.to_bytes();
        if let Some(replayed) = lookup_replayed_revoke(&tx, &dep_bytes, sub, revoke_bytes)? {
            return Ok(replayed);
        }

        let verified = verify_revoke_against_snapshot(&tx, sub, &epoch, &trust_state, now)?;
        crate::authorization::bind_or_verify_root_grant(
            &tx,
            &epoch.policy().deployment,
            verified.root_kid(),
            verified.chain_id(),
            sub.target_chain().hops()[0].raw_signed(),
            "conflicting root grant in revoke",
        )?;

        let tk = tombstone_db_key(verified.target_tombstone());
        let already_rev = tombstone_exists(&tx, &tk)?;
        let common = next_record_common(&tx, &epoch, gw_kid, now)?;
        let log_index = common.log_index;
        let auth_receipt_id = random_object_id()?;
        let start = Instant::now();
        let eval_req = verified.build_eval_envelope(already_rev)?;
        let job = AuthJob {
            backend: self.backend.clone(),
            signer: Arc::clone(&self.gateway_key),
            common,
            receipt_id: auth_receipt_id,
            request_kind: RequestKind::Revoke,
            evidence: revoke_bytes.to_vec(),
            eval_request: eval_req,
        };
        let (dec, rec_bytes, rec_hash) = run_auth_job(
            &mut self.inflight_worker,
            start,
            DEFAULT_AUTH_SIGN_DEADLINE,
            move || job.run(),
        )?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Auth,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;
        ownership::record_hops(&tx, sub.target_chain().hops())?;
        persist_revoke_state_rows(&tx, &dep_bytes, &tk, sub, revoke_bytes, &rec_bytes, now)?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;

        Ok(ActionResult {
            auth_receipt_id,
            decision: dec,
            replayed: false,
            outcome: None,
            output: None,
        })
    }
}

fn lookup_replayed_revoke(
    tx: &rusqlite::Transaction<'_>,
    dep_bytes: &[u8],
    sub: &RevokeSubmission,
    revoke_bytes: &[u8],
) -> Result<Option<ActionResult>, RuntimeError> {
    let existing_order: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT submission_bytes, auth_record FROM order_ids WHERE deployment = ?1 AND issuer_kid = ?2 AND order_id = ?3",
            params![
                dep_bytes,
                sub.order().issuer_kid.as_slice(),
                sub.order().order_id.as_bytes().as_slice(),
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let Some((orig_sub, orig_rec)) = existing_order else {
        return Ok(None);
    };
    if orig_sub != revoke_bytes {
        return Err(RuntimeError::OrderIdReuse);
    }
    let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&orig_rec)?;
    let auth = AuthRecordBody::decode_exact(&body)?;
    let (_, dp) = decode_envelope(&auth.decision)?;
    let dec = DecisionFrameV1::decode_exact(dp)?;
    Ok(Some(ActionResult {
        auth_receipt_id: auth.receipt_id,
        decision: dec,
        replayed: true,
        outcome: None,
        output: None,
    }))
}

fn verify_revoke_against_snapshot(
    tx: &rusqlite::Transaction<'_>,
    sub: &RevokeSubmission,
    epoch: &ValidatedEpoch,
    trust_state: &trust::Trust,
    now: u64,
) -> Result<capgate_crypto::VerifiedRevocation, RuntimeError> {
    let verified = verify_revoke_submission(sub, epoch, now)?;
    let rev_comp_owners = ownership::for_hops(tx, sub.target_chain().hops())?;
    ensure_delegated_components_valid(&rev_comp_owners, sub.target_chain().hops())?;
    // Check historical trust-role exclusion on ALL target hops (and any ThresholdV1 members)
    // before commit (P1-H2); keep time and revocation-cutoff checks scoped to the issuer prefix only.
    for hop in sub.target_chain().hops() {
        for ekid in capgate_crypto::expand_key_kids(&hop.body().child) {
            if trust_state.trusted.contains(&ekid) {
                return Err(RuntimeError::Crypto(
                    capgate_crypto::CryptoError::InvalidDelegation(
                        "revocation target-chain key collides with historically trusted root or receipt key",
                    ),
                ));
            }
        }
    }
    let root_entry = epoch.lookup_key(verified.root_kid(), TrustRole::Root, now)?;
    for rkid in capgate_crypto::expand_key_kids(&root_entry.key) {
        ensure_not_retroactively_revoked(&trust_state.revoked, &rkid, now)?;
    }
    if !verified.signed_by_root() {
        ensure_delegated_kids_valid(
            &trust_state.revoked,
            &trust_state.trusted,
            &[sub.order().issuer_kid],
            now,
        )?;
        let target_idx = sub.order().index as usize;
        let prefix_kids: Vec<[u8; 32]> = sub
            .target_chain()
            .hops()
            .iter()
            .take(target_idx)
            .flat_map(|h| capgate_crypto::expand_key_kids(&h.body().child))
            .collect();
        ensure_delegated_kids_valid(
            &trust_state.revoked,
            &trust_state.trusted,
            &prefix_kids,
            now,
        )?;
        for t in verified.issuer_prefix_tombstones() {
            if tombstone_exists(tx, &tombstone_db_key(t))? {
                return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: now }));
            }
        }
    }
    Ok(verified)
}

fn tombstone_exists(tx: &rusqlite::Transaction<'_>, tk: &[u8]) -> Result<bool, RuntimeError> {
    tx.query_row(
        "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
        params![tk],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .map(|opt| opt.is_some())
    .map_err(|e| RuntimeError::State(e.to_string()))
}

fn persist_revoke_state_rows(
    tx: &rusqlite::Transaction<'_>,
    dep_bytes: &[u8],
    tk: &[u8],
    sub: &RevokeSubmission,
    revoke_bytes: &[u8],
    rec_bytes: &[u8],
    now: u64,
) -> Result<(), RuntimeError> {
    tx.execute(
        "INSERT OR IGNORE INTO tombstones (tombstone_key) VALUES (?1)",
        params![tk],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    tx.execute(
        "INSERT INTO order_ids (deployment, issuer_kid, order_id, submission_bytes, auth_record) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            dep_bytes,
            sub.order().issuer_kid.as_slice(),
            sub.order().order_id.as_bytes().as_slice(),
            revoke_bytes,
            rec_bytes,
        ],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    tx.execute(
        "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
        params![now as i64],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok(())
}

struct ParsedRevoke<'a> {
    original: &'a [u8],
    submission: RevokeSubmission,
}

impl<'a> ParsedRevoke<'a> {
    fn parse(original: &'a [u8]) -> Result<Self, RuntimeError> {
        Ok(Self {
            original,
            submission: RevokeSubmission::decode_exact(original)?,
        })
    }
}
