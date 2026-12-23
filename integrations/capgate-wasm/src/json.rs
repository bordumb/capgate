//! Zero-dependency deterministic RFC 8259 JSON serializer matching `capgate verify-receipt --json`.

use crate::inspect::InspectedChain;
use capgate_crypto::AuditVerificationReport;
use capgate_crypto::bundle::{BundleFingerprints, VerifiedBundleOutcome};
use capgate_protocol::{MatchMode, NAMESPACE_FILESYSTEM, ResourceScope, to_hex};
use core::fmt::Write as _;

pub(crate) struct JsonWriter {
    buf: String,
}

impl JsonWriter {
    pub(crate) fn new() -> Self {
        Self {
            buf: String::with_capacity(512),
        }
    }

    pub(crate) fn into_string(self) -> String {
        self.buf
    }

    fn push_raw(&mut self, s: &str) {
        self.buf.push_str(s);
    }

    fn push_str(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                '\u{0008}' => self.buf.push_str("\\b"),
                '\u{000c}' => self.buf.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    fn key(&mut self, first: &mut bool, name: &str) {
        if !*first {
            self.buf.push(',');
        }
        *first = false;
        self.push_str(name);
        self.buf.push(':');
    }

    fn kv_bool(&mut self, first: &mut bool, name: &str, v: bool) {
        self.key(first, name);
        self.push_raw(if v { "true" } else { "false" });
    }

    fn kv_u64(&mut self, first: &mut bool, name: &str, v: u64) {
        self.key(first, name);
        let _ = write!(self.buf, "{v}");
    }

    fn kv_str(&mut self, first: &mut bool, name: &str, v: &str) {
        self.key(first, name);
        self.push_str(v);
    }

    fn kv_opt_hex(&mut self, first: &mut bool, name: &str, v: Option<&[u8]>) {
        self.key(first, name);
        match v {
            Some(bytes) => self.push_str(&to_hex(bytes)),
            None => self.push_raw("null"),
        }
    }

    fn kv_u64_pair(&mut self, first: &mut bool, name: &str, pair: [u64; 2]) {
        self.key(first, name);
        let _ = write!(self.buf, "[{},{}]", pair[0], pair[1]);
    }

    fn kv_opt_u64_pair(&mut self, first: &mut bool, name: &str, pair: [Option<u64>; 2]) {
        self.key(first, name);
        self.push_raw("[");
        for (i, item) in pair.iter().enumerate() {
            if i > 0 {
                self.push_raw(",");
            }
            match item {
                Some(v) => {
                    let _ = write!(self.buf, "{v}");
                }
                None => self.push_raw("null"),
            }
        }
        self.push_raw("]");
    }
}

fn format_error_json(code: &str, message: &str, null_fields: &[&str]) -> String {
    let mut w = JsonWriter::new();
    let mut first = true;
    w.push_raw("{");
    w.kv_bool(&mut first, "ok", false);
    w.kv_str(&mut first, "error_code", code);
    w.kv_str(&mut first, "error", message);
    for &field in null_fields {
        w.key(&mut first, field);
        w.push_raw("null");
    }
    w.push_raw("}");
    w.into_string()
}

pub(crate) fn format_verify_error(code: &str, message: &str) -> String {
    format_error_json(code, message, &["report", "fingerprints"])
}

pub(crate) fn format_verify_ok(outcome: &VerifiedBundleOutcome) -> String {
    let mut w = JsonWriter::new();
    let mut first = true;
    w.push_raw("{");
    w.kv_bool(&mut first, "ok", true);
    w.key(&mut first, "error_code");
    w.push_raw("null");
    w.key(&mut first, "error");
    w.push_raw("null");
    w.key(&mut first, "report");
    write_report_json(&mut w, outcome);
    w.key(&mut first, "fingerprints");
    write_fingerprints_json(&mut w, outcome.fingerprints());
    w.push_raw("}");
    w.into_string()
}

fn write_report_json(w: &mut JsonWriter, outcome: &VerifiedBundleOutcome) {
    let r = outcome.report();
    let mut first = true;
    w.push_raw("{");
    w.kv_bool(&mut first, "verified", true);
    w.kv_bool(
        &mut first,
        "derived_redacted_report",
        outcome.redacted().is_some(),
    );
    w.kv_bool(
        &mut first,
        "executable_verified",
        outcome.executable_verified(),
    );
    write_report_counts(w, &mut first, r);
    w.kv_bool(
        &mut first,
        "quota_completeness_certified",
        outcome.quota_completeness_certified(),
    );
    w.key(&mut first, "host_assertions");
    write_host_assertions_json(w, outcome);
    w.key(&mut first, "backends");
    write_backends_json(w, r);
    w.kv_str(&mut first, "head", &to_hex(&r.head_hash));
    w.key(&mut first, "quota_pools");
    write_quota_pools_json(w, r);
    if let Some(meta) = outcome.redacted() {
        w.kv_u64(
            &mut first,
            "disclosed_actions_replayed",
            meta.disclosed_actions_replayed,
        );
        w.kv_u64(
            &mut first,
            "withheld_actions_commitment_checked",
            meta.withheld_actions_commitment_checked,
        );
        w.kv_u64(&mut first, "withheld_outputs", meta.withheld_outputs_count);
        w.key(&mut first, "withheld_verifications");
        write_str_array(w, &meta.withheld_verifications);
        w.kv_str(
            &mut first,
            "manifest_sha512",
            &to_hex(&meta.manifest_sha512),
        );
    }
    w.push_raw("}");
}

fn write_report_counts(w: &mut JsonWriter, first: &mut bool, r: &AuditVerificationReport) {
    w.kv_u64(first, "records", r.record_count);
    w.kv_u64(first, "allowed", r.allowed_count);
    w.kv_u64(first, "denied", r.denied_count);
    w.kv_u64(first, "revoked", r.revoked_count);
    w.kv_u64(first, "succeeded", r.succeeded_count);
    w.kv_u64(first, "failed", r.failed_count);
    w.kv_u64(first, "not_executed", r.not_executed_count);
    w.kv_u64(first, "unknown", r.unknown_count);
    w.kv_u64(first, "precondition_failed", r.precondition_failed_count);
    w.kv_u64(first, "reconciled", r.reconciled_count);
    w.kv_u64(first, "pending", r.pending_auth_ids.len() as u64);
    w.kv_u64(
        first,
        "verified_outputs",
        r.verified_output_ids.len() as u64,
    );
    w.kv_u64(
        first,
        "verified_effects",
        r.verified_effect_ids.len() as u64,
    );
    w.kv_u64(first, "checkpoints", r.checkpoints_verified);
    w.kv_bool(first, "anchored", r.anchored);
    w.kv_u64(first, "unanchored_suffix", r.unanchored_suffix_records);
    w.kv_u64(first, "strict_observations", r.strict_observations);
    w.kv_u64(first, "fast_observations", r.fast_observations);
    w.kv_u64(first, "recovered_observations", r.recovered_observations);
    w.kv_u64(
        first,
        "recovered_after_revocation_observations",
        r.recovered_after_revocation_observations,
    );
    w.kv_u64(
        first,
        "unclosed_observation_sessions",
        r.unclosed_observation_sessions,
    );
}

fn write_host_assertions_json(w: &mut JsonWriter, outcome: &VerifiedBundleOutcome) {
    let ha = outcome.host_assertions();
    let mut f = true;
    w.push_raw("{");
    w.kv_u64(
        &mut f,
        "exec_outcomes_host_asserted",
        ha.exec_outcomes_host_asserted,
    );
    w.kv_u64(
        &mut f,
        "reconciled_host_asserted",
        ha.reconciled_host_asserted,
    );
    w.kv_u64(
        &mut f,
        "outputs_verified_by_bytes",
        ha.outputs_verified_by_bytes as u64,
    );
    w.kv_u64(
        &mut f,
        "effects_verified_by_bytes",
        ha.effects_verified_by_bytes as u64,
    );
    w.kv_bool(
        &mut f,
        "host_confinement_unverified_offline",
        ha.host_confinement_unverified_offline,
    );
    w.push_raw("}");
}

fn write_backends_json(w: &mut JsonWriter, r: &AuditVerificationReport) {
    w.push_raw("[");
    for (i, b) in r.backends_seen.iter().enumerate() {
        if i > 0 {
            w.push_raw(",");
        }
        let _ = write!(w.buf, "{b}");
    }
    w.push_raw("]");
}

fn write_quota_pools_json(w: &mut JsonWriter, r: &AuditVerificationReport) {
    w.push_raw("[");
    for (i, (tk, meta)) in r.quota_meta.iter().enumerate() {
        if i > 0 {
            w.push_raw(",");
        }
        let units = if meta.namespace_id == NAMESPACE_FILESYSTEM {
            ["operations", "bytes"]
        } else {
            ["slot_0", "slot_1"]
        };
        let mut f = true;
        w.push_raw("{");
        w.kv_str(&mut f, "grant", &to_hex(&tk.grant_id()));
        w.kv_str(&mut f, "chain_id", &to_hex(tk.chain_id.as_bytes()));
        w.kv_u64(&mut f, "hop_index", u64::from(meta.hop_index));
        w.kv_u64(&mut f, "namespace_id", u64::from(meta.namespace_id));
        w.key(&mut f, "units");
        w.push_raw("[");
        w.push_str(units[0]);
        w.push_raw(",");
        w.push_str(units[1]);
        w.push_raw("]");
        w.kv_u64_pair(
            &mut f,
            "settled",
            r.quota_settled.get(tk).copied().unwrap_or([0; 2]),
        );
        w.kv_u64_pair(
            &mut f,
            "unresolved_reserved",
            r.quota_reserved.get(tk).copied().unwrap_or([0; 2]),
        );
        w.kv_u64_pair(
            &mut f,
            "released",
            r.quota_released.get(tk).copied().unwrap_or([0; 2]),
        );
        w.kv_opt_u64_pair(&mut f, "max_per_call", meta.max_per_call);
        w.kv_opt_u64_pair(&mut f, "ceiling", meta.ceiling);
        w.push_raw("}");
    }
    w.push_raw("]");
}

fn write_fingerprints_json(w: &mut JsonWriter, fp: &BundleFingerprints) {
    let mut f = true;
    w.push_raw("{");
    w.kv_str(&mut f, "deployment", &to_hex(&fp.deployment));
    w.kv_str(&mut f, "journal", &to_hex(&fp.journal));
    w.kv_str(&mut f, "sidecar", &to_hex(&fp.sidecar));
    w.kv_str(&mut f, "history", &to_hex(&fp.history));
    w.kv_str(&mut f, "windows", &to_hex(&fp.windows));
    w.kv_opt_hex(&mut f, "anchor", fp.anchor.as_ref().map(|a| a.as_slice()));
    w.kv_opt_hex(
        &mut f,
        "witness_proof",
        fp.witness_proof.as_ref().map(|a| a.as_slice()),
    );
    w.kv_opt_hex(
        &mut f,
        "witness_key",
        fp.witness_key.as_ref().map(|a| a.as_slice()),
    );
    w.kv_opt_hex(
        &mut f,
        "release_manifest",
        fp.release_manifest.as_ref().map(|a| a.as_slice()),
    );
    w.kv_opt_hex(
        &mut f,
        "publisher_key",
        fp.publisher_key.as_ref().map(|a| a.as_slice()),
    );
    w.kv_opt_hex(
        &mut f,
        "omission_manifest",
        fp.omission_manifest.as_ref().map(|a| a.as_slice()),
    );
    w.push_raw("}");
}

fn write_str_array(w: &mut JsonWriter, items: &[String]) {
    w.push_raw("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            w.push_raw(",");
        }
        w.push_str(item);
    }
    w.push_raw("]");
}

pub(crate) fn format_inspect_error(code: &str, message: &str) -> String {
    format_error_json(code, message, &["chain"])
}

pub(crate) fn format_inspect_ok(chain: &InspectedChain) -> String {
    let mut w = JsonWriter::new();
    let mut first = true;
    w.push_raw("{");
    w.kv_bool(&mut first, "ok", true);
    w.key(&mut first, "error_code");
    w.push_raw("null");
    w.key(&mut first, "error");
    w.push_raw("null");
    w.key(&mut first, "chain");
    write_inspected_chain_json(&mut w, chain);
    w.push_raw("}");
    w.into_string()
}

fn write_inspected_chain_json(w: &mut JsonWriter, c: &InspectedChain) {
    let mut f = true;
    w.push_raw("{");
    w.kv_u64(&mut f, "namespace_id", u64::from(c.namespace_id));
    w.key(&mut f, "scope");
    write_scope_json(w, &c.scope);
    w.key(&mut f, "excludes");
    w.push_raw("[");
    for (i, ex) in c.excludes.iter().enumerate() {
        if i > 0 {
            w.push_raw(",");
        }
        write_scope_json(w, ex);
    }
    w.push_raw("]");
    w.key(&mut f, "quotas");
    write_quotas_json(w, &c.quotas);
    w.kv_u64(&mut f, "mask", c.mask);
    w.kv_bool(&mut f, "can_delegate", c.can_delegate);
    w.kv_u64(&mut f, "not_before", c.not_before);
    w.kv_u64(&mut f, "exp", c.exp);
    w.kv_u64(&mut f, "hop_count", c.hop_count as u64);
    w.kv_str(&mut f, "leaf_kid", &to_hex(&c.leaf_kid));
    w.kv_str(&mut f, "root_kid", &to_hex(&c.root_kid));
    w.kv_str(&mut f, "chain_id", &to_hex(c.chain_id.as_bytes()));
    w.key(&mut f, "dependencies");
    write_deps_json(w, &c.dependencies);
    w.push_raw("}");
}

fn write_scope_json(w: &mut JsonWriter, scope: &ResourceScope) {
    let mut f = true;
    let mode = match scope.match_mode() {
        MatchMode::Exact => "exact",
        MatchMode::PrefixSubtree => "prefix",
        MatchMode::SegmentName => "segment_name",
        MatchMode::SegmentPrefix => "segment_prefix",
        MatchMode::WholeTree => "whole_tree",
    };
    w.push_raw("{");
    w.kv_str(&mut f, "match_mode", mode);
    w.kv_str(&mut f, "path", scope.path_str());
    w.push_raw("}");
}

fn write_quotas_json(w: &mut JsonWriter, quotas: &[capgate_protocol::QuotaLimit]) {
    w.push_raw("[");
    for (i, q) in quotas.iter().enumerate() {
        if i > 0 {
            w.push_raw(",");
        }
        let mut f = true;
        w.push_raw("{");
        w.kv_u64(&mut f, "slot_id", u64::from(q.slot_id()));
        w.kv_u64(&mut f, "max_per_call", q.max_per_call());
        w.kv_u64(&mut f, "max_total", q.max_total());
        w.push_raw("}");
    }
    w.push_raw("]");
}

fn write_deps_json(w: &mut JsonWriter, deps: &[capgate_crypto::TombstoneKey]) {
    w.push_raw("[");
    for (i, d) in deps.iter().enumerate() {
        if i > 0 {
            w.push_raw(",");
        }
        let mut f = true;
        w.push_raw("{");
        w.kv_str(&mut f, "root_kid", &to_hex(&d.root_kid));
        w.kv_str(&mut f, "chain_id", &to_hex(d.chain_id.as_bytes()));
        w.kv_str(&mut f, "parent_kid", &to_hex(&d.parent_kid));
        w.kv_str(&mut f, "previous", &to_hex(&d.previous));
        w.kv_str(&mut f, "revocation_id", &to_hex(d.revocation_id.as_bytes()));
        w.push_raw("}");
    }
    w.push_raw("]");
}
