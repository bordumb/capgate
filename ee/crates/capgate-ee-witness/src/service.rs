//! PostgreSQL-backed zero-payload RFC 9162 Merkle witness service (`EE Spec 0005 §3.2`).

use crate::types::{
    EquivocationAlertParts, MissedCheckpointAlert, MissedCheckpointAlertParts, SealedWitnessEpoch,
    SealedWitnessEpochParts, WITNESS_SCHEMA_SQL, WitnessAlertsReport, WitnessEquivocationAlert,
    WitnessError, WitnessSubmitOutcome,
};
use capgate_crypto::witness::{
    build_rfc9162_merkle_tree, compute_witness_deployment_digest, compute_witness_leaf_hash,
    sign_witness_tree_head,
};
use capgate_crypto::{DomainSigner, digest_slot, key_id, verify_domain};
use capgate_ee_postgres::{PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::witness::{
    WitnessInclusionProof, WitnessInclusionProofInput, WitnessTreeHead,
};
use capgate_protocol::{
    CanonicalName, CheckpointRecordBody, Deployment, DomainId, EncodedKey, ParsedRecord, Reader,
    RecordCommon, RecordDomain, TrustBundle, TrustRole,
};
use capgate_runtime::{AnchoredClock, RuntimeError};
use postgres::{Client, Transaction};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) const MAX_WITNESS_CLOCK_SKEW_S: u64 = 60;

struct VerifiedIncomingCheckpoint {
    deployment_digest: [u8; 64],
    deployment: Deployment,
    log_index: u64,
    record_count: u64,
    recorded_at: u64,
    head_record_hash: [u8; 64],
    signature: Vec<u8>,
}

struct CommittedHeadRow {
    log_index: u64,
    recorded_at: u64,
    head_record_hash: [u8; 64],
    signed_checkpoint_bytes: Vec<u8>,
}

struct EpochLeafCandidate {
    deployment_digest: [u8; 64],
    deployment: Deployment,
    log_index: u64,
    head_record_hash: [u8; 64],
}

/// Multi-deployment zero-payload RFC 9162 Merkle witness service.
pub struct MerkleWitnessService {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    witness_id: CanonicalName,
    bearer_token: Zeroizing<String>,
    clock: AnchoredClock,
    epoch_signer: Option<Arc<dyn DomainSigner>>,
}

impl MerkleWitnessService {
    pub fn initialize(
        conn_str: &str,
        witness_id: CanonicalName,
        bearer_token: impl Into<String>,
    ) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(
            conn_str,
            PostgresTlsMode::DisableLoopbackOnly,
            witness_id,
            bearer_token,
        )
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
        witness_id: CanonicalName,
        bearer_token: impl Into<String>,
    ) -> Result<Self, RuntimeError> {
        let tok = validate_witness_token(bearer_token.into())?;
        let hwm = init_witness_schema_and_read_hwm(conn_str, &tls_mode)?;
        let clock = AnchoredClock::from_system_checked(hwm)?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            witness_id,
            bearer_token: tok,
            clock,
            epoch_signer: None,
        })
    }

    /// Attach a local or KMS [`DomainSigner`] so networked `/v1/witness/seal-epoch` can sign
    /// `WitnessTreeHead` envelopes.
    pub fn set_epoch_signer(&mut self, signer: Arc<dyn DomainSigner>) -> Result<(), RuntimeError> {
        if !signer.suite().is_base_suite() {
            return Err(RuntimeError::Conflict(
                "witness epoch signer must use a base cryptographic suite",
            ));
        }
        self.epoch_signer = Some(signer);
        Ok(())
    }

    pub fn witness_id(&self) -> &CanonicalName {
        &self.witness_id
    }
    pub(crate) fn bearer_token_str(&self) -> &str {
        self.bearer_token.as_str()
    }
    pub(crate) fn epoch_signer(&self) -> Option<&dyn DomainSigner> {
        self.epoch_signer.as_deref()
    }

    /// Sample monotonic server time anchored against durable witness PostgreSQL tables.
    pub fn sample_server_now(&self) -> Result<u64, RuntimeError> {
        let mut client = self.connect()?;
        let hwm = query_witness_clock_hwm(&mut client)?;
        self.clock.sample_checked(hwm, MAX_WITNESS_CLOCK_SKEW_S)
    }

    /// Register or refresh a deployment's pinned `TrustBundle` (`ReceiptSigner` keys) and
    /// `max_silence_s` SLA in `ee_witness_deployments`, locking existing state `FOR UPDATE` and
    /// enforcing monotonic `epoch` progression plus non-weakening `ReceiptSigner` revocation cutoffs.
    pub fn register_deployment(
        &self,
        deployment: &Deployment,
        trust: &TrustBundle,
        max_silence_s: u64,
        now: u64,
    ) -> Result<[u8; 64], RuntimeError> {
        if max_silence_s == 0 {
            return Err(RuntimeError::Conflict(
                "witness max_silence_s SLA must be > 0",
            ));
        }
        validate_witness_trust_bundle(trust)?;
        let dep_digest = compute_witness_deployment_digest(deployment);
        let dep_bytes = deployment.to_bytes();
        let trust_bytes = trust.to_bytes();
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("register witness deployment tx: {e}")))?;
        verify_and_lock_prior_deployment(&mut tx, &dep_digest, &dep_bytes, trust.epoch)?;
        upsert_witness_deployment_row(
            &mut tx,
            &dep_digest,
            &dep_bytes,
            &trust_bytes,
            max_silence_s,
            now,
        )?;
        reconcile_witness_signer_cutoffs(&mut tx, &dep_digest, trust)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit witness registration: {e}")))?;
        Ok(dep_digest)
    }

    /// Ingest a deployment's canonical signed `Checkpoint` record (`RecordDomain::Checkpoint = 8`).
    /// Rejects non-`Checkpoint` records fail-closed and durably commits an immutable
    /// [`WitnessEquivocationAlert`] before returning `Err(WitnessError::EquivocationDetected)` on
    /// any `log_index` rollback or split-view `head_record_hash` mismatch.
    pub fn submit_checkpoint(
        &self,
        signed_record_bytes: &[u8],
        now: u64,
    ) -> Result<WitnessSubmitOutcome, WitnessError> {
        let (domain, body, _) = ParsedRecord::peek_header(signed_record_bytes)?;
        if domain != RecordDomain::Checkpoint {
            return Err(RuntimeError::Conflict(
                "Merkle witness accepts strictly zero-payload signed Checkpoint records",
            )
            .into());
        }
        let common = ParsedRecord::peek_common(&body)?;
        let dep_digest = compute_witness_deployment_digest(&common.deployment);
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("witness submit tx: {e}")))?;
        let trust = lock_registered_trust(&mut tx, &dep_digest, &common.deployment.to_bytes())?;
        let cutoffs = load_witness_signer_cutoffs(&mut tx, &dep_digest)?;
        let verified = verify_incoming_checkpoint(
            signed_record_bytes,
            &common,
            &trust,
            &cutoffs,
            dep_digest,
            now,
        )?;
        if let Some(prev) = load_committed_head_for_update(&mut tx, &dep_digest)? {
            return finalize_existing_head_transition(
                tx,
                signed_record_bytes,
                &verified,
                prev,
                now,
            );
        }
        upsert_witness_head(&mut tx, signed_record_bytes, &verified, now)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit initial witness head: {e}")))?;
        Ok(WitnessSubmitOutcome::new(
            verified.deployment_digest,
            verified.log_index,
            verified.head_record_hash,
            false,
        ))
    }

    /// Seal a monotonic RFC 9162 witness epoch across all witnessed deployments in strictly
    /// ascending `deployment_digest` order, sign `WitnessTreeHead` via `signer`, persist per-leaf
    /// `WitnessInclusionProof` (`CPWP` v1) artifacts, and emit `MissedCheckpointAlert` records for
    /// deployments exceeding `max_silence_s`.
    pub fn seal_epoch<S: DomainSigner + ?Sized>(
        &self,
        signer: &S,
        now: u64,
    ) -> Result<SealedWitnessEpoch, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("witness seal-epoch tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572112)")
            .map_err(|e| RuntimeError::State(format!("witness seal lock: {e}")))?;
        let next_epoch = resolve_next_witness_epoch(&mut tx, now)?;
        let silence_alerts = evaluate_and_record_silence_alerts(&mut tx, next_epoch, now)?;
        let candidates = load_sorted_epoch_candidates(&mut tx)?;
        if candidates.is_empty() {
            return Err(RuntimeError::Conflict(
                "cannot seal witness epoch with zero witnessed deployment heads",
            ));
        }
        let sealed = build_sign_and_persist_epoch(
            &mut tx,
            &self.witness_id,
            signer,
            next_epoch,
            now,
            &candidates,
            silence_alerts,
        )?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit witness epoch: {e}")))?;
        Ok(sealed)
    }

    /// Load a deployment's canonical `WitnessInclusionProof` (`CPWP` v1) for `witness_epoch`
    /// (or the latest sealed epoch covering `deployment` when `None`).
    pub fn load_inclusion_proof(
        &self,
        deployment: &Deployment,
        witness_epoch: Option<u64>,
    ) -> Result<Vec<u8>, RuntimeError> {
        let mut client = self.connect()?;
        let dep_digest = compute_witness_deployment_digest(deployment);
        let row = match witness_epoch {
            Some(ep) => {
                let ep_i64 = to_i64(ep)?;
                client
                    .query_opt(
                        "SELECT proof_bytes FROM ee_witness_proofs \
                         WHERE witness_epoch = $1 AND deployment_digest = $2",
                        &[&ep_i64, &dep_digest.as_slice()],
                    )
                    .map_err(|e| RuntimeError::State(format!("query witness proof: {e}")))?
            }
            None => client
                .query_opt(
                    "SELECT proof_bytes FROM ee_witness_proofs \
                     WHERE deployment_digest = $1 ORDER BY witness_epoch DESC LIMIT 1",
                    &[&dep_digest.as_slice()],
                )
                .map_err(|e| RuntimeError::State(format!("query latest witness proof: {e}")))?,
        };
        let r = row.ok_or(RuntimeError::Conflict(
            "no witness inclusion proof found for deployment",
        ))?;
        Ok(r.get(0))
    }

    /// List immutable equivocation alerts and missed-checkpoint silence alerts (optionally scoped to
    /// one `Deployment`).
    pub fn list_alerts(
        &self,
        deployment_filter: Option<&Deployment>,
    ) -> Result<WitnessAlertsReport, RuntimeError> {
        let mut client = self.connect()?;
        let filter_digest = deployment_filter.map(compute_witness_deployment_digest);
        let equivs = query_equivocation_alerts(&mut client, filter_digest.as_ref())?;
        let silences = query_silence_alerts(&mut client, filter_digest.as_ref())?;
        Ok(WitnessAlertsReport::new(equivs, silences))
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

pub(crate) fn validate_witness_token(raw: String) -> Result<Zeroizing<String>, RuntimeError> {
    let tok = Zeroizing::new(raw);
    if tok.is_empty() || tok.len() > 512 || tok.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(RuntimeError::Conflict(
            "witness daemon token must be 1..=512 visible ASCII bytes",
        ));
    }
    Ok(tok)
}

fn init_witness_schema_and_read_hwm(
    conn_str: &str,
    tls_mode: &PostgresTlsMode,
) -> Result<u64, RuntimeError> {
    let mut client = connect_postgres_checked(conn_str, tls_mode)?;
    let mut tx = client
        .transaction()
        .map_err(|e| RuntimeError::State(format!("witness schema tx: {e}")))?;
    tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572111)")
        .map_err(|e| RuntimeError::State(format!("witness schema lock: {e}")))?;
    tx.batch_execute(WITNESS_SCHEMA_SQL)
        .map_err(|e| RuntimeError::State(format!("witness schema init: {e}")))?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("witness schema commit: {e}")))?;
    query_witness_clock_hwm(&mut client)
}

fn query_witness_clock_hwm(client: &mut Client) -> Result<u64, RuntimeError> {
    let row = client
        .query_one(
            "SELECT GREATEST( \
                COALESCE((SELECT MAX(issued_at) FROM ee_witness_epochs), 0), \
                COALESCE((SELECT MAX(updated_at) FROM ee_witness_heads), 0), \
                COALESCE((SELECT MAX(registered_at) FROM ee_witness_deployments), 0) \
             )",
            &[],
        )
        .map_err(|e| RuntimeError::State(format!("query witness clock hwm: {e}")))?;
    from_i64(row.get(0))
}

fn validate_witness_trust_bundle(trust: &TrustBundle) -> Result<(), RuntimeError> {
    let decoded = TrustBundle::decode_exact(&trust.to_bytes())?;
    let mut has_receipt_signer = false;
    for entry in &decoded.entries {
        if entry.role == TrustRole::ReceiptSigner {
            if !entry.key.suite.is_base_suite() {
                return Err(RuntimeError::Conflict(
                    "witness TrustBundle ReceiptSigner must use a base suite",
                ));
            }
            has_receipt_signer = true;
        }
    }
    if !has_receipt_signer {
        return Err(RuntimeError::Conflict(
            "witness TrustBundle contains zero ReceiptSigner entries",
        ));
    }
    Ok(())
}

fn verify_and_lock_prior_deployment(
    tx: &mut Transaction<'_>,
    dep_digest: &[u8; 64],
    dep_bytes: &[u8],
    new_epoch: u64,
) -> Result<(), RuntimeError> {
    let opt = tx
        .query_opt(
            "SELECT deployment_bytes, trust_bundle_bytes \
             FROM ee_witness_deployments WHERE deployment_digest = $1 FOR UPDATE",
            &[&dep_digest.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("lock witness deployment on register: {e}")))?;
    let Some(row) = opt else {
        return Ok(());
    };
    let stored_dep: &[u8] = row.get(0);
    if stored_dep != dep_bytes {
        return Err(RuntimeError::Conflict("deployment_digest collision check"));
    }
    let prev_trust = TrustBundle::decode_exact(row.get(1))?;
    if new_epoch < prev_trust.epoch {
        return Err(RuntimeError::Conflict(
            "witness TrustBundle epoch regression rejected",
        ));
    }
    Ok(())
}

fn upsert_witness_deployment_row(
    tx: &mut Transaction<'_>,
    dep_digest: &[u8; 64],
    dep_bytes: &[u8],
    trust_bytes: &[u8],
    max_silence_s: u64,
    now: u64,
) -> Result<(), RuntimeError> {
    let sil_i64 = to_i64(max_silence_s)?;
    let now_i64 = to_i64(now)?;
    tx.execute(
        "INSERT INTO ee_witness_deployments \
         (deployment_digest, deployment_bytes, trust_bundle_bytes, max_silence_s, registered_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (deployment_digest) DO UPDATE \
         SET trust_bundle_bytes = EXCLUDED.trust_bundle_bytes, \
             max_silence_s = EXCLUDED.max_silence_s, \
             registered_at = GREATEST(ee_witness_deployments.registered_at, EXCLUDED.registered_at)",
        &[
            &dep_digest.as_slice(),
            &dep_bytes,
            &trust_bytes,
            &sil_i64,
            &now_i64,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("upsert witness deployment: {e}")))?;
    Ok(())
}

fn reconcile_witness_signer_cutoffs(
    tx: &mut Transaction<'_>,
    dep_digest: &[u8; 64],
    trust: &TrustBundle,
) -> Result<(), RuntimeError> {
    let rows = tx
        .query(
            "SELECT kid, revoked_cutoff FROM ee_witness_signer_history \
             WHERE deployment_digest = $1 FOR UPDATE",
            &[&dep_digest.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("lock witness signer history: {e}")))?;
    let mut prev_cutoffs = BTreeMap::new();
    for r in rows {
        let kid: [u8; 32] = r
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt 32-byte witness signer kid".into()))?;
        prev_cutoffs.insert(kid, from_i64(r.get(1))?);
    }
    for entry in &trust.entries {
        if entry.role != TrustRole::ReceiptSigner {
            continue;
        }
        let kid = key_id(&entry.key);
        if let Some(&prev_cut) = prev_cutoffs.get(&kid)
            && prev_cut != 0
            && (entry.revoked_at == 0 || entry.revoked_at > prev_cut)
        {
            return Err(RuntimeError::Conflict(
                "witness TrustBundle weakens prior ReceiptSigner revocation cutoff",
            ));
        }
        let cut_i64 = to_i64(entry.revoked_at)?;
        tx.execute(
            "INSERT INTO ee_witness_signer_history (deployment_digest, kid, revoked_cutoff) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (deployment_digest, kid) DO UPDATE \
             SET revoked_cutoff = EXCLUDED.revoked_cutoff",
            &[&dep_digest.as_slice(), &kid.as_slice(), &cut_i64],
        )
        .map_err(|e| RuntimeError::State(format!("upsert witness signer history: {e}")))?;
    }
    Ok(())
}

fn load_witness_signer_cutoffs(
    tx: &mut Transaction<'_>,
    dep_digest: &[u8; 64],
) -> Result<BTreeMap<[u8; 32], u64>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT kid, revoked_cutoff FROM ee_witness_signer_history \
             WHERE deployment_digest = $1",
            &[&dep_digest.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("load witness signer cutoffs: {e}")))?;
    let mut out = BTreeMap::new();
    for r in rows {
        let kid: [u8; 32] = r
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt 32-byte witness signer kid".into()))?;
        out.insert(kid, from_i64(r.get(1))?);
    }
    Ok(out)
}

fn lock_registered_trust(
    tx: &mut Transaction<'_>,
    dep_digest: &[u8; 64],
    expected_dep_bytes: &[u8],
) -> Result<TrustBundle, RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT deployment_bytes, trust_bundle_bytes \
             FROM ee_witness_deployments WHERE deployment_digest = $1 FOR UPDATE",
            &[&dep_digest.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("lock witness deployment: {e}")))?
        .ok_or(RuntimeError::Conflict(
            "unregistered deployment submitted to Merkle witness",
        ))?;
    let stored_dep: &[u8] = row.get(0);
    if stored_dep != expected_dep_bytes {
        return Err(RuntimeError::Conflict("deployment_digest collision check"));
    }
    Ok(TrustBundle::decode_exact(row.get(1))?)
}

fn verify_incoming_checkpoint(
    raw: &[u8],
    common: &RecordCommon,
    trust: &TrustBundle,
    cutoffs: &BTreeMap<[u8; 32], u64>,
    dep_digest: [u8; 64],
    now: u64,
) -> Result<VerifiedIncomingCheckpoint, WitnessError> {
    if common.recorded_at > now.saturating_add(MAX_WITNESS_CLOCK_SKEW_S) {
        return Err(RuntimeError::Clock(
            "witness checkpoint recorded_at exceeds server clock skew allowance",
        )
        .into());
    }
    let signer_key =
        resolve_checkpoint_signer(trust, cutoffs, &common.signer_kid, common.recorded_at)?;
    let parsed = ParsedRecord::finish_with_suite(raw, signer_key.suite)?;
    verify_domain(
        &signer_key,
        DomainId::AuditCheckpoint,
        &parsed.body,
        &parsed.signature,
    )?;
    let cp = CheckpointRecordBody::decode_exact(&parsed.body)?;
    let head_record_hash = digest_slot(signer_key.suite, DomainId::RecordDigest, raw).into_bytes();
    Ok(VerifiedIncomingCheckpoint {
        deployment_digest: dep_digest,
        deployment: cp.common.deployment,
        log_index: cp.common.log_index,
        record_count: cp.record_count,
        recorded_at: cp.common.recorded_at,
        head_record_hash,
        signature: parsed.signature,
    })
}

fn resolve_checkpoint_signer(
    trust: &TrustBundle,
    cutoffs: &BTreeMap<[u8; 32], u64>,
    signer_kid: &[u8; 32],
    recorded_at: u64,
) -> Result<EncodedKey, RuntimeError> {
    let entry = trust
        .entries
        .iter()
        .find(|e| e.role == TrustRole::ReceiptSigner && &key_id(&e.key) == signer_kid)
        .ok_or(RuntimeError::WrongPrincipal)?;
    if !entry.key.suite.is_base_suite() {
        return Err(RuntimeError::WrongPrincipal);
    }
    if !entry.is_valid_at(recorded_at) {
        return Err(RuntimeError::Conflict(
            "checkpoint recorded_at outside pinned ReceiptSigner validity window or revoked",
        ));
    }
    if cutoffs
        .get(signer_kid)
        .is_some_and(|&cut| cut != 0 && recorded_at >= cut)
    {
        return Err(RuntimeError::Conflict(
            "checkpoint ReceiptSigner revoked by historical witness cutoff",
        ));
    }
    Ok(entry.key.clone())
}

fn load_committed_head_for_update(
    tx: &mut Transaction<'_>,
    dep_digest: &[u8; 64],
) -> Result<Option<CommittedHeadRow>, RuntimeError> {
    let opt = tx
        .query_opt(
            "SELECT log_index, recorded_at, head_record_hash, signed_checkpoint_bytes \
             FROM ee_witness_heads WHERE deployment_digest = $1 FOR UPDATE",
            &[&dep_digest.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("query witness head: {e}")))?;
    let Some(row) = opt else {
        return Ok(None);
    };
    Ok(Some(CommittedHeadRow {
        log_index: from_i64(row.get(0))?,
        recorded_at: from_i64(row.get(1))?,
        head_record_hash: slice_to_64(row.get(2))?,
        signed_checkpoint_bytes: row.get(3),
    }))
}

fn finalize_existing_head_transition(
    mut tx: Transaction<'_>,
    raw_checkpoint: &[u8],
    incoming: &VerifiedIncomingCheckpoint,
    prev: CommittedHeadRow,
    now: u64,
) -> Result<WitnessSubmitOutcome, WitnessError> {
    if incoming.log_index < prev.log_index
        || (incoming.log_index == prev.log_index
            && incoming.head_record_hash != prev.head_record_hash)
    {
        let alert = insert_equivocation_alert(&mut tx, raw_checkpoint, incoming, &prev, now)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit witness equivocation alert: {e}")))?;
        return Err(WitnessError::EquivocationDetected(Box::new(alert)));
    }
    if incoming.log_index == prev.log_index {
        touch_deployment_checkpoint_at(&mut tx, &incoming.deployment_digest, now)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit idempotent witness head: {e}")))?;
        return Ok(WitnessSubmitOutcome::new(
            incoming.deployment_digest,
            incoming.log_index,
            incoming.head_record_hash,
            true,
        ));
    }
    if incoming.recorded_at < prev.recorded_at {
        return Err(RuntimeError::Clock(
            "advancing witness checkpoint regresses recorded_at below prior head",
        )
        .into());
    }
    upsert_witness_head(&mut tx, raw_checkpoint, incoming, now)?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("commit advanced witness head: {e}")))?;
    Ok(WitnessSubmitOutcome::new(
        incoming.deployment_digest,
        incoming.log_index,
        incoming.head_record_hash,
        false,
    ))
}

fn insert_equivocation_alert(
    tx: &mut Transaction<'_>,
    raw_checkpoint: &[u8],
    incoming: &VerifiedIncomingCheckpoint,
    prev: &CommittedHeadRow,
    now: u64,
) -> Result<WitnessEquivocationAlert, RuntimeError> {
    let dep_bytes = incoming.deployment.to_bytes();
    let det_i64 = to_i64(now)?;
    let prev_idx_i64 = to_i64(prev.log_index)?;
    let new_idx_i64 = to_i64(incoming.log_index)?;
    let row = tx
        .query_one(
            "INSERT INTO ee_witness_equivocations \
             (deployment_digest, deployment_bytes, detected_at, committed_log_index, \
              committed_head_hash, committed_checkpoint_bytes, conflicting_log_index, \
              conflicting_head_hash, conflicting_checkpoint_bytes) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING alert_id",
            &[
                &incoming.deployment_digest.as_slice(),
                &dep_bytes.as_slice(),
                &det_i64,
                &prev_idx_i64,
                &prev.head_record_hash.as_slice(),
                &prev.signed_checkpoint_bytes.as_slice(),
                &new_idx_i64,
                &incoming.head_record_hash.as_slice(),
                &raw_checkpoint,
            ],
        )
        .map_err(|e| RuntimeError::State(format!("insert witness equivocation: {e}")))?;
    let alert_id = from_i64(row.get(0))?;
    Ok(WitnessEquivocationAlert::from_parts(
        EquivocationAlertParts {
            alert_id,
            deployment_digest: incoming.deployment_digest,
            deployment: incoming.deployment.clone(),
            detected_at: now,
            committed_log_index: prev.log_index,
            committed_head_hash: prev.head_record_hash,
            committed_checkpoint_bytes: prev.signed_checkpoint_bytes.clone(),
            conflicting_log_index: incoming.log_index,
            conflicting_head_hash: incoming.head_record_hash,
            conflicting_checkpoint_bytes: raw_checkpoint.to_vec(),
        },
    ))
}

fn upsert_witness_head(
    tx: &mut Transaction<'_>,
    raw_checkpoint: &[u8],
    incoming: &VerifiedIncomingCheckpoint,
    now: u64,
) -> Result<(), RuntimeError> {
    let dep_bytes = incoming.deployment.to_bytes();
    let idx_i64 = to_i64(incoming.log_index)?;
    let cnt_i64 = to_i64(incoming.record_count)?;
    let rec_i64 = to_i64(incoming.recorded_at)?;
    let now_i64 = to_i64(now)?;
    tx.execute(
        "INSERT INTO ee_witness_heads \
         (deployment_digest, deployment_bytes, log_index, record_count, recorded_at, \
          head_record_hash, checkpoint_sig, signed_checkpoint_bytes, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (deployment_digest) DO UPDATE \
         SET log_index = EXCLUDED.log_index, \
             record_count = EXCLUDED.record_count, \
             recorded_at = EXCLUDED.recorded_at, \
             head_record_hash = EXCLUDED.head_record_hash, \
             checkpoint_sig = EXCLUDED.checkpoint_sig, \
             signed_checkpoint_bytes = EXCLUDED.signed_checkpoint_bytes, \
             updated_at = EXCLUDED.updated_at",
        &[
            &incoming.deployment_digest.as_slice(),
            &dep_bytes.as_slice(),
            &idx_i64,
            &cnt_i64,
            &rec_i64,
            &incoming.head_record_hash.as_slice(),
            &incoming.signature.as_slice(),
            &raw_checkpoint,
            &now_i64,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("upsert witness head: {e}")))?;
    touch_deployment_checkpoint_at(tx, &incoming.deployment_digest, now)
}

fn touch_deployment_checkpoint_at(
    tx: &mut Transaction<'_>,
    dep_digest: &[u8; 64],
    now: u64,
) -> Result<(), RuntimeError> {
    let now_i64 = to_i64(now)?;
    tx.execute(
        "UPDATE ee_witness_deployments \
         SET last_checkpoint_at = GREATEST(COALESCE(last_checkpoint_at, 0), $2) \
         WHERE deployment_digest = $1",
        &[&dep_digest.as_slice(), &now_i64],
    )
    .map_err(|e| RuntimeError::State(format!("update last_checkpoint_at: {e}")))?;
    Ok(())
}

fn resolve_next_witness_epoch(tx: &mut Transaction<'_>, now: u64) -> Result<u64, RuntimeError> {
    let row = tx
        .query_one(
            "SELECT COALESCE(MAX(witness_epoch), 0), COALESCE(MAX(issued_at), 0) FROM ee_witness_epochs",
            &[],
        )
        .map_err(|e| RuntimeError::State(format!("query max witness epoch: {e}")))?;
    let prev_epoch = from_i64(row.get(0))?;
    let prev_issued = from_i64(row.get(1))?;
    if now < prev_issued {
        return Err(RuntimeError::Clock(
            "witness seal_epoch timestamp precedes prior sealed witness_epoch",
        ));
    }
    prev_epoch
        .checked_add(1)
        .ok_or(RuntimeError::Conflict("witness_epoch overflow"))
}

fn evaluate_and_record_silence_alerts(
    tx: &mut Transaction<'_>,
    witness_epoch: u64,
    now: u64,
) -> Result<Vec<MissedCheckpointAlert>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT deployment_digest, deployment_bytes, max_silence_s, registered_at, last_checkpoint_at \
             FROM ee_witness_deployments ORDER BY deployment_digest ASC",
            &[],
        )
        .map_err(|e| RuntimeError::State(format!("scan deployments for silence SLA: {e}")))?;
    let mut alerts = Vec::new();
    for r in rows {
        let dep_digest = slice_to_64(r.get(0))?;
        let dep_raw: &[u8] = r.get(1);
        let max_silence_s = from_i64(r.get(2))?;
        let reg_at = from_i64(r.get(3))?;
        let last_cp = match r.get::<_, Option<i64>>(4) {
            Some(v) => from_i64(v)?,
            None => reg_at,
        };
        let elapsed = now.saturating_sub(last_cp);
        if elapsed > max_silence_s {
            let alert = insert_silence_alert(
                tx,
                witness_epoch,
                dep_digest,
                dep_raw,
                (now, last_cp, elapsed, max_silence_s),
            )?;
            alerts.push(alert);
        }
    }
    Ok(alerts)
}

fn insert_silence_alert(
    tx: &mut Transaction<'_>,
    witness_epoch: u64,
    dep_digest: [u8; 64],
    dep_raw: &[u8],
    (now, last_cp, elapsed, max_silence_s): (u64, u64, u64, u64),
) -> Result<MissedCheckpointAlert, RuntimeError> {
    let deployment = decode_deployment_exact(dep_raw)?;
    let ep_i64 = to_i64(witness_epoch)?;
    let now_i64 = to_i64(now)?;
    let last_i64 = to_i64(last_cp)?;
    let el_i64 = to_i64(elapsed)?;
    let max_i64 = to_i64(max_silence_s)?;
    let row = tx
        .query_one(
            "INSERT INTO ee_witness_silence_alerts \
             (witness_epoch, deployment_digest, deployment_bytes, detected_at, \
              last_activity_at, silence_elapsed_s, max_silence_s) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING alert_id",
            &[
                &ep_i64,
                &dep_digest.as_slice(),
                &dep_raw,
                &now_i64,
                &last_i64,
                &el_i64,
                &max_i64,
            ],
        )
        .map_err(|e| RuntimeError::State(format!("insert witness silence alert: {e}")))?;
    Ok(MissedCheckpointAlert::from_parts(
        MissedCheckpointAlertParts {
            alert_id: from_i64(row.get(0))?,
            witness_epoch,
            deployment_digest: dep_digest,
            deployment,
            detected_at: now,
            last_activity_at: last_cp,
            silence_elapsed_s: elapsed,
            max_silence_s,
        },
    ))
}

fn load_sorted_epoch_candidates(
    tx: &mut Transaction<'_>,
) -> Result<Vec<EpochLeafCandidate>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT deployment_digest, deployment_bytes, log_index, head_record_hash \
             FROM ee_witness_heads ORDER BY deployment_digest ASC",
            &[],
        )
        .map_err(|e| RuntimeError::State(format!("load witness heads for epoch: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(EpochLeafCandidate {
            deployment_digest: slice_to_64(r.get(0))?,
            deployment: decode_deployment_exact(r.get(1))?,
            log_index: from_i64(r.get(2))?,
            head_record_hash: slice_to_64(r.get(3))?,
        });
    }
    Ok(out)
}

fn build_sign_and_persist_epoch<S: DomainSigner + ?Sized>(
    tx: &mut Transaction<'_>,
    witness_id: &CanonicalName,
    signer: &S,
    witness_epoch: u64,
    now: u64,
    candidates: &[EpochLeafCandidate],
    silence_alerts: Vec<MissedCheckpointAlert>,
) -> Result<SealedWitnessEpoch, RuntimeError> {
    let leaf_count = u32::try_from(candidates.len())
        .map_err(|_| RuntimeError::Conflict("witness leaf_count exceeds u32::MAX"))?;
    let leaves: Vec<[u8; 64]> = candidates
        .iter()
        .map(|c| compute_witness_leaf_hash(&c.deployment_digest, c.log_index, &c.head_record_hash))
        .collect();
    let built = build_rfc9162_merkle_tree(&leaves)?;
    let tree_head = WitnessTreeHead::new(
        witness_id.clone(),
        witness_epoch,
        now,
        leaf_count,
        *built.root_hash(),
    )?;
    let signed_head = sign_witness_tree_head(signer, &tree_head)?;
    persist_epoch_header(tx, &tree_head, &signed_head)?;
    let proofs = persist_epoch_proofs(
        tx,
        witness_epoch,
        &signed_head,
        candidates,
        built.audit_paths(),
    )?;
    Ok(SealedWitnessEpoch::from_parts(SealedWitnessEpochParts {
        witness_id: witness_id.clone(),
        witness_epoch,
        issued_at: now,
        leaf_count,
        root_hash: *built.root_hash(),
        signed_tree_head_bytes: signed_head,
        proofs_by_deployment_digest: proofs,
        silence_alerts,
    }))
}

fn persist_epoch_header(
    tx: &mut Transaction<'_>,
    head: &WitnessTreeHead,
    signed_head: &[u8],
) -> Result<(), RuntimeError> {
    let ep_i64 = to_i64(head.witness_epoch())?;
    let iss_i64 = to_i64(head.issued_at())?;
    let cnt_i64 = i64::from(head.leaf_count());
    tx.execute(
        "INSERT INTO ee_witness_epochs \
         (witness_epoch, witness_id, issued_at, leaf_count, root_hash, signed_tree_head_bytes) \
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            &ep_i64,
            &head.witness_id().as_str(),
            &iss_i64,
            &cnt_i64,
            &head.root_hash().as_slice(),
            &signed_head,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert ee_witness_epochs: {e}")))?;
    Ok(())
}

fn persist_epoch_proofs(
    tx: &mut Transaction<'_>,
    witness_epoch: u64,
    signed_head: &[u8],
    candidates: &[EpochLeafCandidate],
    audit_paths: &[Vec<[u8; 64]>],
) -> Result<BTreeMap<[u8; 64], Vec<u8>>, RuntimeError> {
    let ep_i64 = to_i64(witness_epoch)?;
    let mut map = BTreeMap::new();
    for (idx, (cand, path)) in candidates.iter().zip(audit_paths.iter()).enumerate() {
        let leaf_idx = idx as u32;
        let proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
            signed_tree_head_bytes: signed_head.to_vec(),
            deployment: cand.deployment.clone(),
            log_index: cand.log_index,
            head_record_hash: cand.head_record_hash,
            leaf_index: leaf_idx,
            audit_path: path.clone(),
        })?;
        let proof_bytes = proof.to_bytes();
        let dep_bytes = cand.deployment.to_bytes();
        let leaf_i64 = i64::from(leaf_idx);
        let log_i64 = to_i64(cand.log_index)?;
        tx.execute(
            "INSERT INTO ee_witness_proofs \
             (witness_epoch, deployment_digest, deployment_bytes, leaf_index, log_index, \
              head_record_hash, proof_bytes) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &ep_i64,
                &cand.deployment_digest.as_slice(),
                &dep_bytes.as_slice(),
                &leaf_i64,
                &log_i64,
                &cand.head_record_hash.as_slice(),
                &proof_bytes.as_slice(),
            ],
        )
        .map_err(|e| RuntimeError::State(format!("insert ee_witness_proofs: {e}")))?;
        map.insert(cand.deployment_digest, proof_bytes);
    }
    Ok(map)
}

fn query_equivocation_alerts(
    client: &mut Client,
    filter_digest: Option<&[u8; 64]>,
) -> Result<Vec<WitnessEquivocationAlert>, RuntimeError> {
    let rows = match filter_digest {
        Some(d) => client
            .query(
                "SELECT alert_id, deployment_digest, deployment_bytes, detected_at, \
                        committed_log_index, committed_head_hash, committed_checkpoint_bytes, \
                        conflicting_log_index, conflicting_head_hash, conflicting_checkpoint_bytes \
                 FROM ee_witness_equivocations WHERE deployment_digest = $1 ORDER BY alert_id ASC",
                &[&d.as_slice()],
            )
            .map_err(|e| RuntimeError::State(format!("query equivocation alerts: {e}")))?,
        None => client
            .query(
                "SELECT alert_id, deployment_digest, deployment_bytes, detected_at, \
                        committed_log_index, committed_head_hash, committed_checkpoint_bytes, \
                        conflicting_log_index, conflicting_head_hash, conflicting_checkpoint_bytes \
                 FROM ee_witness_equivocations ORDER BY alert_id ASC",
                &[],
            )
            .map_err(|e| RuntimeError::State(format!("query equivocation alerts: {e}")))?,
    };
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(WitnessEquivocationAlert::from_parts(
            EquivocationAlertParts {
                alert_id: from_i64(r.get(0))?,
                deployment_digest: slice_to_64(r.get(1))?,
                deployment: decode_deployment_exact(r.get(2))?,
                detected_at: from_i64(r.get(3))?,
                committed_log_index: from_i64(r.get(4))?,
                committed_head_hash: slice_to_64(r.get(5))?,
                committed_checkpoint_bytes: r.get(6),
                conflicting_log_index: from_i64(r.get(7))?,
                conflicting_head_hash: slice_to_64(r.get(8))?,
                conflicting_checkpoint_bytes: r.get(9),
            },
        ));
    }
    Ok(out)
}

fn query_silence_alerts(
    client: &mut Client,
    filter_digest: Option<&[u8; 64]>,
) -> Result<Vec<MissedCheckpointAlert>, RuntimeError> {
    let rows = match filter_digest {
        Some(d) => client
            .query(
                "SELECT alert_id, witness_epoch, deployment_digest, deployment_bytes, detected_at, \
                        last_activity_at, silence_elapsed_s, max_silence_s \
                 FROM ee_witness_silence_alerts WHERE deployment_digest = $1 ORDER BY alert_id ASC",
                &[&d.as_slice()],
            )
            .map_err(|e| RuntimeError::State(format!("query silence alerts: {e}")))?,
        None => client
            .query(
                "SELECT alert_id, witness_epoch, deployment_digest, deployment_bytes, detected_at, \
                        last_activity_at, silence_elapsed_s, max_silence_s \
                 FROM ee_witness_silence_alerts ORDER BY alert_id ASC",
                &[],
            )
            .map_err(|e| RuntimeError::State(format!("query silence alerts: {e}")))?,
    };
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(MissedCheckpointAlert::from_parts(
            MissedCheckpointAlertParts {
                alert_id: from_i64(r.get(0))?,
                witness_epoch: from_i64(r.get(1))?,
                deployment_digest: slice_to_64(r.get(2))?,
                deployment: decode_deployment_exact(r.get(3))?,
                detected_at: from_i64(r.get(4))?,
                last_activity_at: from_i64(r.get(5))?,
                silence_elapsed_s: from_i64(r.get(6))?,
                max_silence_s: from_i64(r.get(7))?,
            },
        ));
    }
    Ok(out)
}

fn decode_deployment_exact(raw: &[u8]) -> Result<Deployment, RuntimeError> {
    let mut r = Reader::new(raw);
    let dep = Deployment::decode(&mut r)?;
    r.finish()?;
    Ok(dep)
}

fn slice_to_64(raw: &[u8]) -> Result<[u8; 64], RuntimeError> {
    raw.try_into()
        .map_err(|_| RuntimeError::State("corrupt 64-byte digest in witness table".into()))
}

fn to_i64(val: u64) -> Result<i64, RuntimeError> {
    i64::try_from(val).map_err(|_| RuntimeError::Conflict("witness integer overflow"))
}

fn from_i64(val: i64) -> Result<u64, RuntimeError> {
    u64::try_from(val).map_err(|_| RuntimeError::State("negative integer in witness table".into()))
}
