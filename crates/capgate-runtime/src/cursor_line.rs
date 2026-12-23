//! Payload-free hash-linked verifiable event cursor frame rendering (`Spec 0017 §3`).

use crate::classifier::json_str;
use crate::error::RuntimeError;
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, CheckpointRecordBody, DecisionFrameV1, DelegationChain,
    DispatchRecordBody, ExecRecordBody, ObservationsRecordBody, ParsedRecord, ReconcileRecordBody,
    RecordDomain, RequestKind, RevokeSubmission, SuiteId, decode_envelope,
    decode_observation_openings, to_hex,
};

/// Render one committed binary log record at `expected_idx` into a single LF-terminated
/// payload-free JSON cursor frame (`Spec 0017 §3`) verifiable by
/// `capgate_sdk::verify_event_stream_continuity`.
pub fn render_committed_log_cursor_line(
    expected_idx: u64,
    raw: &[u8],
    record_hash: &[u8; 64],
) -> Result<String, RuntimeError> {
    format_committed_log_event(expected_idx, raw, record_hash)
        .ok_or_else(|| RuntimeError::State(format!("corrupt log record at index {expected_idx}")))
}

pub(crate) fn format_committed_log_event(
    expected_idx: u64,
    raw: &[u8],
    record_hash: &[u8; 64],
) -> Option<String> {
    let (domain, body, _) = ParsedRecord::peek_header(raw).ok()?;
    let hash_hex = to_hex(record_hash);
    match domain {
        RecordDomain::Auth => render_auth_cursor_line(expected_idx, &body, &hash_hex),
        RecordDomain::Dispatch => render_dispatch_cursor_line(expected_idx, &body, &hash_hex),
        RecordDomain::Exec => render_exec_cursor_line(expected_idx, &body, &hash_hex),
        RecordDomain::Reconcile => render_reconcile_cursor_line(expected_idx, &body, &hash_hex),
        RecordDomain::Checkpoint => {
            render_checkpoint_cursor_line(expected_idx, raw, &body, &hash_hex)
        }
        RecordDomain::Observations => {
            render_observations_cursor_line(expected_idx, raw, &body, &hash_hex)
        }
    }
}

fn render_auth_cursor_line(expected_idx: u64, body: &[u8], hash_hex: &str) -> Option<String> {
    let auth = AuthRecordBody::decode_exact(body).ok()?;
    let c = &auth.common;
    if c.log_index != expected_idx {
        return None;
    }
    let prev_hex = to_hex(&c.previous_record_hash);
    let receipt_hex = to_hex(auth.receipt_id.as_bytes());
    let (_, dec_payload) = decode_envelope(&auth.decision).ok()?;
    let dec = DecisionFrameV1::decode_exact(dec_payload).ok()?;
    match auth.request_kind {
        RequestKind::Action => {
            let sub = ActionSubmission::decode_exact(&auth.evidence).ok()?;
            let act = sub.action();
            let term_hop = to_hex(&capgate_crypto::terminal_hop_digest(sub.chain()));
            Some(format!(
                "{{\"kind\":\"action\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"receipt_id\":\"{receipt_hex}\",\"decision\":\"{:?}\",\"reason\":\"{:?}\",\"operation\":{},\"path\":{},\"chain_id\":\"{}\",\"terminal_hop_digest\":\"{term_hop}\",\"leaf_kid\":\"{}\",\"seq\":{}}}\n",
                c.log_index,
                c.recorded_at,
                dec.decision,
                dec.reason,
                json_str(&act.call().operation_label()),
                json_str(act.call().resource().path_str()),
                to_hex(act.chain_id().as_bytes()),
                to_hex(act.leaf_kid()),
                act.seq(),
            ))
        }
        RequestKind::Revoke => {
            let rev = RevokeSubmission::decode_exact(&auth.evidence).ok()?;
            let ord = rev.order();
            Some(format!(
                "{{\"kind\":\"revoke\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"receipt_id\":\"{receipt_hex}\",\"decision\":\"{:?}\",\"reason\":\"{:?}\",\"chain_id\":\"{}\",\"hop_index\":{},\"issuer_kid\":\"{}\"}}\n",
                c.log_index,
                c.recorded_at,
                dec.decision,
                dec.reason,
                to_hex(ord.chain_id.as_bytes()),
                ord.index,
                to_hex(&ord.issuer_kid),
            ))
        }
    }
}

fn render_dispatch_cursor_line(expected_idx: u64, body: &[u8], hash_hex: &str) -> Option<String> {
    let disp = DispatchRecordBody::decode_exact(body).ok()?;
    let c = &disp.common;
    if c.log_index != expected_idx {
        return None;
    }
    let prev_hex = to_hex(&c.previous_record_hash);
    Some(format!(
        "{{\"kind\":\"dispatch\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"auth_receipt_id\":\"{}\",\"attempt_id\":\"{}\",\"executor_id\":{}}}\n",
        c.log_index,
        c.recorded_at,
        to_hex(disp.auth_receipt_id.as_bytes()),
        to_hex(disp.attempt_id.as_bytes()),
        json_str(disp.executor_id.as_str()),
    ))
}

fn render_exec_cursor_line(expected_idx: u64, body: &[u8], hash_hex: &str) -> Option<String> {
    let exec = ExecRecordBody::decode_exact(body).ok()?;
    let c = &exec.common;
    if c.log_index != expected_idx {
        return None;
    }
    let prev_hex = to_hex(&c.previous_record_hash);
    let eff_suffix = exec
        .effect_digest
        .map(|eff| format!(",\"effect_digest\":\"{}\"", to_hex(&eff)))
        .unwrap_or_default();
    Some(format!(
        "{{\"kind\":\"exec\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"auth_receipt_id\":\"{}\",\"attempt_id\":\"{}\",\"executor_id\":{},\"started_at\":{},\"outcome\":\"{:?}\",\"output_digest\":\"{}\"{eff_suffix}}}\n",
        c.log_index,
        c.recorded_at,
        to_hex(exec.auth_receipt_id.as_bytes()),
        to_hex(exec.attempt_id.as_bytes()),
        json_str(exec.executor_id.as_str()),
        exec.started_at,
        exec.outcome,
        to_hex(&exec.output_digest),
    ))
}

fn render_reconcile_cursor_line(expected_idx: u64, body: &[u8], hash_hex: &str) -> Option<String> {
    let rec = ReconcileRecordBody::decode_exact(body).ok()?;
    let c = rec.common();
    if c.log_index != expected_idx {
        return None;
    }
    let prev_hex = to_hex(&c.previous_record_hash);
    let eff_suffix = rec
        .effect_digest()
        .map(|eff| format!(",\"effect_digest\":\"{}\"", to_hex(eff)))
        .unwrap_or_default();
    Some(format!(
        "{{\"kind\":\"reconcile\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"auth_receipt_id\":\"{}\",\"attempt_id\":\"{}\",\"executor_id\":{},\"resolved_outcome\":\"{:?}\",\"output_digest\":\"{}\"{eff_suffix}}}\n",
        c.log_index,
        c.recorded_at,
        to_hex(rec.auth_receipt_id().as_bytes()),
        to_hex(rec.attempt_id().as_bytes()),
        json_str(rec.executor_id().as_str()),
        rec.resolved_outcome(),
        to_hex(rec.output_digest()),
    ))
}

fn render_checkpoint_cursor_line(
    expected_idx: u64,
    raw: &[u8],
    body: &[u8],
    hash_hex: &str,
) -> Option<String> {
    let cp = CheckpointRecordBody::decode_exact(body).ok()?;
    let c = &cp.common;
    if c.log_index != expected_idx {
        return None;
    }
    let prev_hex = to_hex(&c.previous_record_hash);
    let head_hex = to_hex(&cp.head_record_hash);
    let anchor_line = format!("{} {hash_hex}", c.log_index);
    Some(format!(
        "{{\"kind\":\"checkpoint\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"record_count\":{},\"head_record_hash\":\"{head_hex}\",\"anchor_line\":{},\"signed_record_hex\":\"{}\"}}\n",
        c.log_index,
        c.recorded_at,
        cp.record_count,
        json_str(&anchor_line),
        to_hex(raw),
    ))
}

fn render_observations_cursor_line(
    expected_idx: u64,
    raw: &[u8],
    body: &[u8],
    hash_hex: &str,
) -> Option<String> {
    let obs = ObservationsRecordBody::decode_exact(body).ok()?;
    let c = obs.common();
    if c.log_index != expected_idx {
        return None;
    }
    let batch = obs.batch();
    let chain = DelegationChain::decode_exact(obs.chain_bytes()).ok()?;
    let hop0 = chain.hops().first()?;
    let term_hop = to_hex(&capgate_crypto::terminal_hop_digest(&chain));
    let prev_hex = to_hex(&c.previous_record_hash);
    let openings = extract_committed_observation_openings(raw, batch.count())?;

    let mut entries_json = String::from("[");
    for (i, opening) in openings.iter().enumerate() {
        if i > 0 {
            entries_json.push(',');
        }
        let call = opening.request().call();
        let res = opening.result();
        entries_json.push_str(&format!(
            "{{\"seq\":{},\"operation\":{},\"path\":{},\"issued_at\":{},\"decided_at\":{},\"outcome\":\"{:?}\",\"output_digest\":\"{}\"}}",
            batch.first_seq() + i as u64,
            json_str(&call.operation_label()),
            json_str(call.resource().path_str()),
            opening.request().issued_at(),
            res.decided_at(),
            res.outcome(),
            to_hex(res.output_digest()),
        ));
    }
    entries_json.push(']');

    Some(format!(
        "{{\"kind\":\"observations\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"batch_id\":\"{}\",\"chain_id\":\"{}\",\"terminal_hop_digest\":\"{term_hop}\",\"leaf_kid\":\"{}\",\"first_seq\":{},\"flags\":{},\"count\":{},\"entries\":{entries_json}}}\n",
        c.log_index,
        c.recorded_at,
        to_hex(batch.batch_id().as_bytes()),
        to_hex(hop0.body().chain_id.as_bytes()),
        to_hex(batch.leaf_kid()),
        batch.first_seq(),
        batch.flags(),
        batch.count(),
    ))
}

fn extract_committed_observation_openings(
    raw: &[u8],
    count: usize,
) -> Option<Vec<capgate_protocol::ObservationOpening>> {
    const RECEIPT_SUITES: [SuiteId; 4] = [
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::Cnsa2MlDsa87,
        SuiteId::Ed25519Compat,
        SuiteId::SlhDsaShake256f,
    ];
    for suite in RECEIPT_SUITES {
        if let Ok(parsed) = ParsedRecord::finish_with_suite(raw, suite)
            && let Some(openings_bytes) = parsed.openings
            && let Ok(openings) = decode_observation_openings(&openings_bytes, count)
        {
            return Some(openings);
        }
    }
    None
}
