//! Unclean-stop recovery for fast-mode pending observation journals (`Spec 0038 §3.5`).
//!
//! Before serving again after an unclean stop, scans the log for open fast observation
//! sessions, recovers the longest unbroken hash-chained run from each matching pending journal,
//! skips already-saved entries, saves gateway-signed `RECOVERED` (and final `CLOSED`) batches
//! within the 262,144-byte record limit, and preserves any mismatched journal intact for
//! operator inspection.

use super::pending_journal::{
    ParsedPendingJournal, PendingJournalEntry, PendingJournalHeader, list_pending_journals,
    parse_pending_journal, pending_observations_dir,
};
use super::{
    PendingRecoveryReport, derive_action_id_from_digest, stream_key_for_chain,
    verify_chain_against_snapshot,
};
use crate::*;
use capgate_crypto::{
    StreamKey, TombstoneKey, compute_observation_part_digest, sign_observations_record,
    terminal_hop_digest,
};
use capgate_protocol::{
    BackendId, DelegationChain, OBSERVATION_FLAG_CLOSED, OBSERVATION_FLAG_RECOVERED,
    ObservationBatch, ObservationBatchParams, ObservationOpening, ObservationsRecordBody,
    ObservationsRecordParams, ParsedRecord, RequestKind, RevokeSubmission,
    encode_observation_openings,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

const MAX_OBSERVATIONS_RECORD_BYTES: usize = 262_144;

struct ScannedRow {
    hash: [u8; 64],
    domain: RecordDomain,
    is_revoke: bool,
    obs_stream: Option<StreamKey>,
}

struct OpenSessionInfo {
    chain_bytes: Vec<u8>,
    last_seq: u64,
}

struct LogScan {
    head_index: u64,
    head_hash: [u8; 64],
    rows: BTreeMap<u64, ScannedRow>,
    open_sessions: BTreeMap<StreamKey, OpenSessionInfo>,
    stream_seqs: BTreeMap<StreamKey, u64>,
    tombstone_times: BTreeMap<TombstoneKey, u64>,
}

impl Default for LogScan {
    fn default() -> Self {
        Self {
            head_index: 0,
            head_hash: [0u8; 64],
            rows: BTreeMap::new(),
            open_sessions: BTreeMap::new(),
            stream_seqs: BTreeMap::new(),
            tombstone_times: BTreeMap::new(),
        }
    }
}

impl<S: StateBackend> Gateway<S> {
    /// Recover any pending fast observation journals and close any unclosed fast observation
    /// sessions before serving again (`Spec 0038 §3.5`).
    pub fn recover_pending_observations(&mut self) -> Result<PendingRecoveryReport, RuntimeError> {
        let Some(db_path) = self.store.local_db_path().map(Path::to_path_buf) else {
            return Ok(PendingRecoveryReport::default());
        };
        let journal_dir = pending_observations_dir(&db_path);
        let mut scan = scan_log_for_observations(&self.store)?;
        let journal_paths = list_pending_journals(&journal_dir)?;
        if journal_paths.is_empty() && scan.open_sessions.is_empty() {
            return Ok(PendingRecoveryReport::default());
        }
        let mut report = PendingRecoveryReport::default();
        let mut grouped: BTreeMap<
            StreamKey,
            (DelegationChain, Vec<PendingJournalEntry>, Vec<PathBuf>),
        > = BTreeMap::new();
        for path in journal_paths {
            self.collect_one_journal_file(&path, &scan, &mut grouped, &mut report)?;
        }
        for (stream_key, (chain, entries, paths)) in grouped {
            self.commit_grouped_stream_recovery(
                &stream_key,
                &chain,
                &entries,
                &paths,
                &mut scan,
                &mut report,
            )?;
        }
        let remaining: Vec<(StreamKey, OpenSessionInfo)> = std::mem::take(&mut scan.open_sessions)
            .into_iter()
            .collect();
        for (_, info) in remaining {
            let chain = DelegationChain::decode_exact(&info.chain_bytes)?;
            self.commit_recovered_chunks(&chain, &[], info.last_seq + 1, &mut scan)?;
            report.recovered_batches += 1;
            report.closed_empty_sessions += 1;
        }
        self.mismatched_observation_journals = report.mismatched_journals.clone();
        Ok(report)
    }

    /// Paths of pending observation journal files preserved intact because they did not follow
    /// from the last saved log record (`Spec 0038 §3.5`).
    pub fn mismatched_observation_journals(&self) -> &[PathBuf] {
        &self.mismatched_observation_journals
    }

    fn collect_one_journal_file(
        &self,
        path: &Path,
        scan: &LogScan,
        grouped: &mut BTreeMap<
            StreamKey,
            (DelegationChain, Vec<PendingJournalEntry>, Vec<PathBuf>),
        >,
        report: &mut PendingRecoveryReport,
    ) -> Result<(), RuntimeError> {
        let Some(parsed) = parse_pending_journal(path)? else {
            let _ = std::fs::remove_file(path);
            return Ok(());
        };
        let Ok(chain) = DelegationChain::decode_exact(parsed.header.chain_bytes()) else {
            report.mismatched_journals.push(path.to_path_buf());
            return Ok(());
        };
        let dep = self.store.current_epoch()?.policy().deployment.clone();
        let Ok(stream_key) = stream_key_from_raw(&dep, &chain, *parsed.header.leaf_kid()) else {
            report.mismatched_journals.push(path.to_path_buf());
            return Ok(());
        };
        if !journal_follows_log(scan, &parsed.header, &stream_key) {
            report.mismatched_journals.push(path.to_path_buf());
            return Ok(());
        }
        let prior_max = grouped
            .get(&stream_key)
            .and_then(|(_, es, _)| es.last().map(PendingJournalEntry::seq));
        let (surviving, skipped, _) =
            filter_recoverable_entries(&parsed, &chain, &dep, &stream_key, scan, prior_max)?;
        report.skipped_duplicate_entries += skipped;
        let Some(surviving) = surviving else {
            report.mismatched_journals.push(path.to_path_buf());
            return Ok(());
        };
        let entry = grouped
            .entry(stream_key)
            .or_insert_with(|| (chain, Vec::new(), Vec::new()));
        entry.1.extend(surviving);
        entry.2.push(path.to_path_buf());
        Ok(())
    }

    fn commit_grouped_stream_recovery(
        &mut self,
        stream_key: &StreamKey,
        chain: &DelegationChain,
        entries: &[PendingJournalEntry],
        paths: &[PathBuf],
        scan: &mut LogScan,
        report: &mut PendingRecoveryReport,
    ) -> Result<(), RuntimeError> {
        let expected_first = scan.stream_seqs.get(stream_key).copied().unwrap_or(0) + 1;
        if scan.open_sessions.remove(stream_key).is_some() {
            let count = entries.len() as u64;
            let batches = self.commit_recovered_chunks(chain, entries, expected_first, scan)?;
            report.recovered_batches += batches;
            report.recovered_entries += count;
            if count == 0 {
                report.closed_empty_sessions += 1;
            }
            for p in paths {
                let _ = std::fs::remove_file(p);
            }
        } else if entries.is_empty() {
            for p in paths {
                let _ = std::fs::remove_file(p);
            }
        } else {
            report.mismatched_journals.extend(paths.iter().cloned());
        }
        Ok(())
    }

    fn commit_recovered_chunks(
        &mut self,
        chain: &DelegationChain,
        entries: &[PendingJournalEntry],
        first_seq: u64,
        scan: &mut LogScan,
    ) -> Result<u64, RuntimeError> {
        let chunks = split_entries_into_record_chunks(chain, entries, self.gateway_key.suite());
        let total = chunks.len();
        let mut next_seq = first_seq;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let is_last = idx + 1 == total;
            let flags = if is_last {
                OBSERVATION_FLAG_RECOVERED | OBSERVATION_FLAG_CLOSED
            } else {
                OBSERVATION_FLAG_RECOVERED
            };
            let chunk_len = chunk.len() as u64;
            let (log_idx, rec_hash, checkpointed, stream_key) =
                self.commit_one_recovered_batch(chain, chunk, next_seq, flags)?;
            if checkpointed {
                self.checkpoint_required_for_admission = false;
            } else {
                self.persist_checkpoint_halt()?;
            }
            if chunk_len > 0 {
                next_seq += chunk_len;
                scan.stream_seqs.insert(stream_key.clone(), next_seq - 1);
            }
            scan.head_index = log_idx;
            scan.head_hash = rec_hash;
            scan.rows.insert(
                log_idx,
                ScannedRow {
                    hash: rec_hash,
                    domain: RecordDomain::Observations,
                    is_revoke: false,
                    obs_stream: Some(stream_key),
                },
            );
        }
        Ok(total as u64)
    }

    fn commit_one_recovered_batch(
        &mut self,
        chain: &DelegationChain,
        chunk: &[PendingJournalEntry],
        first_seq: u64,
        flags: u8,
    ) -> Result<(u64, [u8; 64], bool, StreamKey), RuntimeError> {
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let res = self.store.with_write_tx(TxCommitKind::Event, |tx| {
            commit_recovered_batch_tx(tx, gw_key.as_ref(), &clock, chain, chunk, first_seq, flags)
        })?;
        self.fast_observations.invalidate_write_caches();
        Ok(res)
    }
}

fn commit_recovered_batch_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &dyn DomainSigner,
    clock: &AnchoredClock,
    chain: &DelegationChain,
    chunk: &[PendingJournalEntry],
    first_seq: u64,
    flags: u8,
) -> Result<(u64, [u8; 64], bool, StreamKey), RuntimeError> {
    let gw_kid = gw_key.kid();
    let ctx = tx.head_context(gw_kid, Some(chain))?;
    let now = sample_and_verify_head(clock, &ctx, gw_kid)?;
    let chain_check_at = recovered_chain_check_time(chain, chunk);
    let verified = verify_chain_against_snapshot(
        chain,
        &ctx.epoch,
        &ctx.trust,
        &ctx.component_owners,
        chain_check_at,
    )?;
    let dep = &ctx.epoch.policy().deployment;
    let (state_seq, _) =
        tx.prepare_observation_stream(dep, &verified, chain.hops()[0].raw_signed())?;
    if first_seq != state_seq + 1 {
        return Err(RuntimeError::State(format!(
            "recovered batch first_seq {first_seq} disagrees with store seq {}",
            state_seq + 1
        )));
    }
    let common = next_record_common_from_head(&ctx, gw_kid, now)?;
    let log_index = common.log_index;
    let built = build_recovered_record(
        gw_key,
        &ctx.epoch,
        (chain, &verified),
        common,
        chunk,
        first_seq,
        flags,
    )?;
    let stream_key = stream_key_for_chain(dep, &verified);
    let final_seq = (!chunk.is_empty()).then_some(first_seq + chunk.len() as u64 - 1);
    let cp = persist_recovered_record_in_tx(
        tx,
        gw_key,
        &ctx,
        (&stream_key, chain.hops(), &built),
        (final_seq, flags, log_index, now),
    )?;
    Ok((log_index, built.rec_hash, cp, stream_key))
}

fn persist_recovered_record_in_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &dyn DomainSigner,
    ctx: &TxHeadContext,
    target: (
        &StreamKey,
        &[capgate_protocol::ParsedSignedHop],
        &SignedRecoveredBatch,
    ),
    meta: (Option<u64>, u8, u64, u64),
) -> Result<bool, RuntimeError> {
    let (stream_key, hops, built) = target;
    let (final_seq, flags, log_index, now) = meta;
    tx.commit_observations(ObservationsTxCommit {
        stream_key,
        hops,
        action_ids: &built.action_ids,
        final_seq,
        batch_flags: flags,
        log_index,
        record_bytes: &built.rec_bytes,
        record_hash: &built.rec_hash,
        now,
    })?;
    maybe_auto_checkpoint_in_tx(
        tx,
        gw_key,
        &ctx.epoch,
        ctx.non_checkpoint_since_last + 1,
        log_index,
        built.rec_hash,
        now,
    )
}

fn recovered_chain_check_time(chain: &DelegationChain, chunk: &[PendingJournalEntry]) -> u64 {
    chunk
        .first()
        .map(|e| e.opening().request().issued_at())
        .unwrap_or_else(|| {
            chain
                .hops()
                .iter()
                .map(|h| h.body().not_before)
                .max()
                .unwrap_or(0)
        })
}

struct SignedRecoveredBatch {
    rec_bytes: Vec<u8>,
    rec_hash: [u8; 64],
    action_ids: Vec<ObjectId>,
}

fn build_recovered_record(
    gw_key: &dyn DomainSigner,
    epoch: &capgate_crypto::ValidatedEpoch,
    chain_pair: (&DelegationChain, &capgate_crypto::VerifiedChain),
    common: RecordCommon,
    chunk: &[PendingJournalEntry],
    first_seq: u64,
    flags: u8,
) -> Result<SignedRecoveredBatch, RuntimeError> {
    let (chain, verified) = chain_pair;
    let leaf_suite = verified.leaf_key.suite;
    let mut req_digests = Vec::with_capacity(chunk.len());
    let mut res_digests = Vec::with_capacity(chunk.len());
    let mut action_ids = Vec::with_capacity(chunk.len());
    let mut openings: Vec<ObservationOpening> = Vec::with_capacity(chunk.len());
    for entry in chunk {
        let req_d =
            compute_observation_part_digest(leaf_suite, &entry.opening().request().to_bytes())
                .into_bytes();
        let res_d =
            compute_observation_part_digest(gw_key.suite(), &entry.opening().result().to_bytes())
                .into_bytes();
        action_ids.push(derive_action_id_from_digest(&req_d)?);
        req_digests.push(req_d);
        res_digests.push(res_d);
        openings.push(entry.opening().clone());
    }
    let batch = ObservationBatch::new(ObservationBatchParams {
        deployment: epoch.policy().deployment.clone(),
        policy_digest: *epoch.policy_digest().as_bytes(),
        chain_digest: *verified.chain_digest.as_bytes(),
        leaf_kid: verified.leaf_kid,
        batch_id: random_object_id()?,
        first_seq,
        flags,
        request_digests: req_digests,
    })?;
    let body = ObservationsRecordBody::new(ObservationsRecordParams {
        common,
        chain_bytes: chain.raw().to_vec(),
        batch_bytes: batch.to_bytes(),
        leaf_signature: Vec::new(),
        result_digests: res_digests,
        backend: BackendId::ReferenceRust,
    })?;
    let openings_bytes = encode_observation_openings(&openings);
    let (rec_bytes, rec_hash) = sign_observations_record(gw_key, &body, &openings_bytes)?;
    Ok(SignedRecoveredBatch {
        rec_bytes,
        rec_hash: rec_hash.into_bytes(),
        action_ids,
    })
}

fn scan_log_for_observations<S: StateBackend>(store: &S) -> Result<LogScan, RuntimeError> {
    let mut scan = LogScan::default();
    store.visit_log_records_after(0, &mut |idx, raw, hash| {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        let common = ParsedRecord::peek_common(&body)?;
        let mut is_revoke = false;
        let mut obs_stream = None;
        match domain {
            RecordDomain::Auth => {
                let auth = AuthRecordBody::decode_exact(&body)?;
                if auth.request_kind == RequestKind::Revoke {
                    is_revoke = true;
                    record_revoke_tombstone(&common, &auth.evidence, &mut scan.tombstone_times)?;
                }
            }
            RecordDomain::Observations => {
                let obs = ObservationsRecordBody::decode_exact(&body)?;
                let chain = DelegationChain::decode_exact(obs.chain_bytes())?;
                let sk = stream_key_from_raw(&common.deployment, &chain, *obs.batch().leaf_kid())?;
                update_scanned_obs_session(&mut scan, &sk, obs.chain_bytes(), obs.batch());
                obs_stream = Some(sk);
            }
            _ => {}
        }
        scan.head_index = idx;
        scan.head_hash = *hash;
        scan.rows.insert(
            idx,
            ScannedRow {
                hash: *hash,
                domain,
                is_revoke,
                obs_stream,
            },
        );
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    Ok(scan)
}

fn record_revoke_tombstone(
    common: &RecordCommon,
    evidence: &[u8],
    tombstones: &mut BTreeMap<TombstoneKey, u64>,
) -> Result<(), RuntimeError> {
    let rev = RevokeSubmission::decode_exact(evidence)?;
    let hops = rev.target_chain().hops();
    let idx = rev.order().index as usize;
    if let (Some(hop0), Some(target)) = (hops.first(), hops.get(idx)) {
        let tk = TombstoneKey::from_hop(&common.deployment, hop0.body().parent_kid, target.body());
        tombstones.entry(tk).or_insert(common.recorded_at);
    }
    Ok(())
}

fn update_scanned_obs_session(
    scan: &mut LogScan,
    sk: &StreamKey,
    chain_bytes: &[u8],
    batch: &ObservationBatch,
) {
    let count = batch.count() as u64;
    let last_seq = if count > 0 {
        let end = batch.first_seq() + count - 1;
        scan.stream_seqs.insert(sk.clone(), end);
        end
    } else {
        scan.stream_seqs.get(sk).copied().unwrap_or(0)
    };
    if batch.is_opened() && !batch.is_closed() {
        scan.open_sessions.insert(
            sk.clone(),
            OpenSessionInfo {
                chain_bytes: chain_bytes.to_vec(),
                last_seq,
            },
        );
    } else if batch.is_closed() {
        scan.open_sessions.remove(sk);
    } else if let Some(info) = scan.open_sessions.get_mut(sk) {
        info.last_seq = last_seq;
    }
}

fn stream_key_from_raw(
    dep: &Deployment,
    chain: &DelegationChain,
    leaf_kid: [u8; 32],
) -> Result<StreamKey, RuntimeError> {
    let hop0 = chain
        .hops()
        .first()
        .ok_or_else(|| RuntimeError::State("empty delegation chain in pending journal".into()))?;
    Ok(StreamKey {
        deployment_bytes: dep.to_bytes(),
        root_kid: hop0.body().parent_kid,
        chain_id: hop0.body().chain_id,
        terminal_hop_digest: terminal_hop_digest(chain),
        leaf_kid,
    })
}

fn journal_follows_log(
    scan: &LogScan,
    header: &PendingJournalHeader,
    stream_key: &StreamKey,
) -> bool {
    let anchor_idx = header.anchor_log_index();
    let anchor_hash = header.anchor_record_hash();
    if anchor_idx == scan.head_index && anchor_hash == &scan.head_hash {
        return true;
    }
    if anchor_idx >= scan.head_index {
        return false;
    }
    let anchor_ok = if anchor_idx == 0 {
        anchor_hash == &[0u8; 64]
    } else {
        scan.rows
            .get(&anchor_idx)
            .is_some_and(|r| &r.hash == anchor_hash)
    };
    if !anchor_ok {
        return false;
    }
    ((anchor_idx + 1)..=scan.head_index).all(|idx| {
        scan.rows.get(&idx).is_some_and(|row| {
            row.is_revoke
                || row.domain == RecordDomain::Checkpoint
                || (row.domain == RecordDomain::Observations
                    && row.obs_stream.as_ref() == Some(stream_key))
        })
    })
}

fn filter_recoverable_entries(
    parsed: &ParsedPendingJournal,
    chain: &DelegationChain,
    dep: &Deployment,
    stream_key: &StreamKey,
    scan: &LogScan,
    prior_max_seq: Option<u64>,
) -> Result<(Option<Vec<PendingJournalEntry>>, u64, u64), RuntimeError> {
    let committed_seq = scan.stream_seqs.get(stream_key).copied().unwrap_or(0);
    let watermark = prior_max_seq.map_or(committed_seq, |p| p.max(committed_seq));
    let earliest_rev = earliest_revocation_for_chain(chain, dep, &scan.tombstone_times);
    let mut skipped = 0u64;
    let mut surviving = Vec::new();
    for entry in &parsed.entries {
        if entry.seq() <= watermark {
            skipped += 1;
            continue;
        }
        if let Some(t_rev) = earliest_rev
            && entry.opening().result().decided_at() > t_rev
        {
            break;
        }
        surviving.push(entry.clone());
    }
    let expected_first = watermark + 1;
    if let Some(first) = surviving.first()
        && first.seq() != expected_first
    {
        return Ok((None, skipped, expected_first));
    }
    Ok((Some(surviving), skipped, expected_first))
}

fn earliest_revocation_for_chain(
    chain: &DelegationChain,
    dep: &Deployment,
    tombstone_times: &BTreeMap<TombstoneKey, u64>,
) -> Option<u64> {
    let hop0 = chain.hops().first()?;
    let root_kid = hop0.body().parent_kid;
    let mut earliest: Option<u64> = None;
    for hop in chain.hops() {
        let tk = TombstoneKey::from_hop(dep, root_kid, hop.body());
        if let Some(&t) = tombstone_times.get(&tk) {
            earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
        }
        for dep_ref in hop.dependencies() {
            let dtk = TombstoneKey::from_dependency(dep, dep_ref);
            if let Some(&t) = tombstone_times.get(&dtk) {
                earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
            }
        }
    }
    earliest
}

fn split_entries_into_record_chunks<'a>(
    chain: &DelegationChain,
    entries: &'a [PendingJournalEntry],
    gw_suite: capgate_protocol::SuiteId,
) -> Vec<&'a [PendingJournalEntry]> {
    if entries.is_empty() {
        return vec![&entries[0..0]];
    }
    let base_overhead = 1024 + chain.raw().len() + gw_suite.fixed_signature_len().unwrap_or(8192);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < entries.len() {
        let mut acc = base_overhead;
        let mut end = start;
        while end < entries.len() {
            let e = &entries[end];
            let entry_bytes = 128
                + 16
                + e.opening().request().to_bytes().len()
                + e.opening().result().to_bytes().len();
            if end > start && acc + entry_bytes > MAX_OBSERVATIONS_RECORD_BYTES {
                break;
            }
            acc += entry_bytes;
            end += 1;
        }
        chunks.push(&entries[start..end]);
        start = end;
    }
    chunks
}
