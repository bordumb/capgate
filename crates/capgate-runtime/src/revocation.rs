//! Issuer binding and durable grant revocation.
use super::*;

impl Gateway {
    /// Principal-bound revocation submission (§4.A.4:119): requires the authenticated channel peer
    /// `peer_kid` to equal `Order.issuer_kid` BEFORE checking `order_ids` for exact retry lookup.
    pub fn submit_revoke_as(
        &mut self,
        peer_kid: &[u8; 32],
        revoke_bytes: &[u8],
    ) -> Result<ActionResult, RuntimeError> {
        let sub = ParsedRevoke::parse(revoke_bytes)?;
        if &sub.submission.order().issuer_kid != peer_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_revoke(&sub)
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
        let trust::Trust {
            revoked: revs,
            trusted: trusted_kids,
        } = trust::for_chain(&tx, gw_kid, sub.target_chain())?;
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

        let dep_bytes = epoch.policy().deployment.to_bytes();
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
        if let Some((orig_sub, orig_rec)) = existing_order {
            if orig_sub != revoke_bytes {
                return Err(RuntimeError::OrderIdReuse);
            }
            let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&orig_rec)?;
            let auth = AuthRecordBody::decode_exact(&body)?;
            let (_, dp) = decode_envelope(&auth.decision)?;
            let dec = DecisionFrameV1::decode_exact(dp)?;
            return Ok(ActionResult {
                auth_receipt_id: auth.receipt_id,
                decision: dec,
                replayed: true,
                outcome: None,
                output: None,
            });
        }

        let verified = verify_revoke_submission(sub, &epoch, now)?;
        let rev_comp_owners = ownership::for_hops(&tx, sub.target_chain().hops())?;
        ensure_delegated_components_valid(&rev_comp_owners, sub.target_chain().hops())?;
        // Check historical trust-role exclusion on ALL target hops before commit (P1-H2);
        // keep time and revocation-cutoff checks scoped to the issuer prefix only.
        for hop in sub.target_chain().hops() {
            let hkid = capgate_crypto::key_id(&hop.body().child);
            if trusted_kids.contains(&hkid) {
                return Err(RuntimeError::Crypto(
                    capgate_crypto::CryptoError::InvalidDelegation(
                        "revocation target-chain key collides with historically trusted root or receipt key",
                    ),
                ));
            }
        }
        ensure_not_retroactively_revoked(&revs, verified.root_kid(), now)?;
        if !verified.signed_by_root() {
            ensure_delegated_kids_valid(&revs, &trusted_kids, &[sub.order().issuer_kid], now)?;
            let target_idx = sub.order().index as usize;
            let prefix_kids: Vec<[u8; 32]> = sub
                .target_chain()
                .hops()
                .iter()
                .take(target_idx)
                .map(|h| capgate_crypto::key_id(&h.body().child))
                .collect();
            ensure_delegated_kids_valid(&revs, &trusted_kids, &prefix_kids, now)?;
        }
        if !verified.signed_by_root() {
            for t in verified.issuer_prefix_tombstones() {
                let tk = tombstone_db_key(t);
                let hit: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
                        params![tk],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| RuntimeError::State(e.to_string()))?;
                if hit.is_some() {
                    return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: now }));
                }
            }
        }

        let root_key = root_binding_key(
            &epoch.policy().deployment,
            verified.root_kid(),
            verified.chain_id(),
        );
        let hop0 = sub.target_chain().hops()[0].raw_signed();
        let existing_root: Option<Vec<u8>> = tx
            .query_row(
                "SELECT hop0_bytes FROM root_bindings WHERE root_key = ?1",
                params![root_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        match existing_root {
            Some(existing) if existing.as_slice() != hop0 => {
                return Err(RuntimeError::Conflict("conflicting root grant in revoke"));
            }
            None => {
                tx.execute(
                    "INSERT INTO root_bindings (root_key, hop0_bytes) VALUES (?1, ?2)",
                    params![root_key, hop0],
                )
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            }
            _ => {}
        }

        let tk = tombstone_db_key(verified.target_tombstone());
        let already_rev = tx
            .query_row(
                "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
                params![tk],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?
            .is_some();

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
