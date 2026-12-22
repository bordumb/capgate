//! Policy-driven compliance & external-counsel redaction exporter (`EE Spec 0006 §3.2`).
//!
//! Composes directly on Apache-2.0 [`capgate_sdk::redact_bundle_with_policy`] so every emitted
//! per-deployment archive uses open `Spec 0027 §3.1` hash-linked stubs + `OmissionManifest` and
//! verifies offline without `ee/`.

use crate::redaction_policy::{RedactionPolicy, ScrubDetectorConfig};
use capgate_crypto::redaction::{JournalEntry, parse_journal_entries};
use capgate_crypto::{ValidatedEpoch, expand_key_kids};
use capgate_ee_broker::SecretlessVault;
use capgate_ee_postgres::{PostgresStateBackend, PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, Deployment, DomainId, ParsedRecord, PolicyRecord,
    RecordDomain, RequestKind, TrustBundle, TrustRole, parse_lower_hex, to_hex,
};
use capgate_runtime::{RuntimeError, random_object_id};
use capgate_sdk::{
    ActionRedactionContext, RedactSourcePaths, RedactionDecision, RedactionSummary, read_input,
    redact_bundle_with_policy,
};
use postgres::IsolationLevel;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Deterministic compliance secret & PII scrubber (`EE Spec 0006 §3.2.1`).
pub struct ComplianceScrubber<'a> {
    config: &'a ScrubDetectorConfig,
    vault: Option<&'a SecretlessVault>,
}

impl<'a> ComplianceScrubber<'a> {
    pub fn new(config: &'a ScrubDetectorConfig, vault: Option<&'a SecretlessVault>) -> Self {
        Self { config, vault }
    }

    /// Return the first triggered detector category for `bytes`, or `None` if clean.
    pub fn detect_first(&self, bytes: &[u8]) -> Option<&'static str> {
        self.detect_all(bytes).into_iter().next()
    }

    /// Return all triggered detector categories for `bytes` in deterministic order.
    pub fn detect_all(&self, bytes: &[u8]) -> Vec<&'static str> {
        let mut hits = Vec::new();
        if self.config.vault_secrets
            && self
                .vault
                .is_some_and(|v| v.contains_any_secret_encoding_bytes(bytes))
        {
            hits.push("vault_secret");
        }
        let lossy = String::from_utf8_lossy(bytes);
        if self.config.api_keys && contains_api_key_or_token(&lossy) {
            hits.push("api_key");
        }
        if self.config.pii_email && contains_email(&lossy) {
            hits.push("pii_email");
        }
        if self.config.pii_ssn && contains_ssn(&lossy) {
            hits.push("pii_ssn");
        }
        if self.config.pii_pan && contains_luhn_pan(&lossy) {
            hits.push("pii_pan");
        }
        if self
            .config
            .custom_literals
            .iter()
            .any(|lit| lossy.contains(lit.as_str()))
        {
            hits.push("custom_literal");
        }
        hits
    }
}

/// Evaluate a single `Action` record against `policy` and optional `SecretlessVault`.
///
/// Default-deny: any scope outside `policy.disclose_scopes`, any configured write/adapter body,
/// or any triggered secret/PII detector is withheld into `OmissionManifest` (never mutated in place).
pub fn evaluate_action_redaction(
    policy: &RedactionPolicy,
    vault: Option<&SecretlessVault>,
    ctx: &ActionRedactionContext<'_>,
) -> RedactionDecision {
    let call = ctx.submission.action().call();
    let ns_id = call.namespace_id();
    let scope_allowed = policy
        .disclose_scopes()
        .iter()
        .any(|rule| rule.matches(ns_id, call.resource()));
    if !scope_allowed {
        return RedactionDecision::Withhold {
            reason: "outside_disclose_scopes".into(),
        };
    }
    if policy.always_withhold_write_bodies() && call.write_bytes().is_some() {
        return RedactionDecision::Withhold {
            reason: "write_body_withheld".into(),
        };
    }
    if policy.always_withhold_adapter_bodies()
        && call
            .adapter_v2()
            .is_some_and(|a| !a.adapter_body().is_empty())
    {
        return RedactionDecision::Withhold {
            reason: "adapter_body_withheld".into(),
        };
    }
    let scrubber = ComplianceScrubber::new(policy.scrub_detectors(), vault);
    if let Some(hit) =
        collect_action_submission_hits(&scrubber, ctx.submission, ctx.raw_evidence_bytes)
            .into_iter()
            .next()
    {
        return RedactionDecision::Withhold {
            reason: format!("scrub_detector:{hit}"),
        };
    }
    RedactionDecision::Disclose
}

fn collect_action_submission_hits(
    scrubber: &ComplianceScrubber<'_>,
    submission: &ActionSubmission,
    raw_evidence_bytes: &[u8],
) -> Vec<&'static str> {
    let mut hits = Vec::new();
    let mut push_unique = |cat: &'static str| {
        if !hits.contains(&cat) {
            hits.push(cat);
        }
    };
    if scrubber.config.vault_secrets
        && scrubber
            .vault
            .is_some_and(|v| v.contains_any_secret_encoding_bytes(raw_evidence_bytes))
    {
        push_unique("vault_secret");
    }
    let call = submission.action().call();
    for cat in scrubber.detect_all(call.resource().path_str().as_bytes()) {
        push_unique(cat);
    }
    if let Some(wb) = call.write_bytes() {
        for cat in scrubber.detect_all(wb) {
            push_unique(cat);
        }
    }
    if let Some(ad) = call.adapter_v2() {
        for cat in scrubber.detect_all(ad.adapter_body()) {
            push_unique(cat);
        }
    }
    for hop in submission.chain().hops() {
        for cat in scrubber.detect_all(hop.body().scope.path_str().as_bytes()) {
            push_unique(cat);
        }
        for ex in hop.excludes() {
            for cat in scrubber.detect_all(ex.path_str().as_bytes()) {
                push_unique(cat);
            }
        }
    }
    hits
}

/// Input specification for one pre-exported deployment bundle.
#[derive(Debug, Clone)]
pub struct DeploymentBundleInput {
    pub deployment: Deployment,
    pub jsonl: PathBuf,
    pub sidecar: PathBuf,
    pub trusted_history: PathBuf,
    pub effective_intervals: PathBuf,
    pub anchor: Option<PathBuf>,
    pub witness_proof: Option<PathBuf>,
    pub require_final_anchor: bool,
}

/// Source selector for [`export_redacted_compliance_bundles`].
pub enum ComplianceExportSource {
    Postgres {
        conn_str: String,
        tls_mode: PostgresTlsMode,
        witness_proofs: Vec<(Deployment, PathBuf)>,
        require_final_anchor: bool,
    },
    BundleDirs(Vec<DeploymentBundleInput>),
}

/// Per-deployment inventory entry written to `redaction-summary.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentRedactionReport {
    pub audience: String,
    pub workspace: capgate_protocol::ObjectId,
    pub dir_name: String,
    pub record_count: u64,
    pub head_hash: [u8; 64],
    pub disclosed_actions: u64,
    pub withheld_actions: u64,
    pub manifest_sha512: [u8; 64],
    pub witness_proof_file: Option<String>,
    pub require_final_anchor: bool,
}

/// Top-level multi-deployment export summary (`redaction-summary.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceExportSummary {
    pub profile_name: String,
    pub policy_sha512: [u8; 64],
    pub deployments: Vec<DeploymentRedactionReport>,
}

impl ComplianceExportSummary {
    pub fn to_json_value(&self) -> Value {
        let entries: Vec<Value> = self
            .deployments
            .iter()
            .map(|d| {
                json!({
                    "audience": d.audience,
                    "workspace": to_hex(d.workspace.as_bytes()),
                    "dir": d.dir_name,
                    "record_count": d.record_count,
                    "head_hash": to_hex(&d.head_hash),
                    "disclosed_actions": d.disclosed_actions,
                    "withheld_actions": d.withheld_actions,
                    "manifest_sha512": to_hex(&d.manifest_sha512),
                    "witness_proof_file": d.witness_proof_file,
                    "require_final_anchor": d.require_final_anchor,
                })
            })
            .collect();
        json!({
            "schema_version": 1,
            "profile_name": self.profile_name,
            "policy_sha512": to_hex(&self.policy_sha512),
            "deployments": entries,
        })
    }
}

/// Export compliance-redacted `Spec 0027 §3.1` bundles for every matching deployment into `out_dir`
/// plus top-level `redaction-summary.json`.
pub fn export_redacted_compliance_bundles(
    source: &ComplianceExportSource,
    policy: &RedactionPolicy,
    vault: Option<&SecretlessVault>,
    out_dir: &Path,
) -> Result<ComplianceExportSummary, RuntimeError> {
    create_private_dir(out_dir)?;
    let reports = match source {
        ComplianceExportSource::Postgres {
            conn_str,
            tls_mode,
            witness_proofs,
            require_final_anchor,
        } => export_from_postgres(&PgExportContext {
            conn_str,
            tls_mode,
            witness_proofs,
            require_final_anchor: *require_final_anchor,
            policy,
            vault,
            out_dir,
        })?,
        ComplianceExportSource::BundleDirs(inputs) => {
            export_from_bundle_dirs(inputs, policy, vault, out_dir)?
        }
    };
    if reports.is_empty() {
        return Err(RuntimeError::Conflict(
            "no deployments matched RedactionPolicy.allowed_deployments",
        ));
    }
    let summary = ComplianceExportSummary {
        profile_name: policy.profile_name().as_str().to_owned(),
        policy_sha512: policy.policy_sha512(),
        deployments: reports,
    };
    let summary_bytes = serde_json::to_string_pretty(&summary.to_json_value())
        .map_err(|_| RuntimeError::State("failed to serialize redaction-summary.json".into()))?;
    write_private_file(
        &out_dir.join("redaction-summary.json"),
        summary_bytes.as_bytes(),
    )?;
    Ok(summary)
}

fn export_from_bundle_dirs(
    inputs: &[DeploymentBundleInput],
    policy: &RedactionPolicy,
    vault: Option<&SecretlessVault>,
    out_dir: &Path,
) -> Result<Vec<DeploymentRedactionReport>, RuntimeError> {
    let mut reports = Vec::new();
    for item in inputs {
        if !policy.allows_deployment(&item.deployment) {
            continue;
        }
        let dir_name = deployment_dir_name(&item.deployment);
        let dep_out = out_dir.join(&dir_name);
        let src = RedactSourcePaths {
            jsonl: &item.jsonl,
            sidecar: &item.sidecar,
            trusted_history: &item.trusted_history,
            effective_intervals: &item.effective_intervals,
            anchor: item.anchor.as_deref(),
            require_final_anchor: item.require_final_anchor,
        };
        let red = redact_bundle_with_policy(&src, &item.deployment, &dep_out, |ctx| {
            evaluate_action_redaction(policy, vault, ctx)
        })
        .map_err(|e| RuntimeError::State(format!("compliance redaction failed: {e}")))?;
        let witness_file = copy_optional_witness_proof(item.witness_proof.as_deref(), &dep_out)?;
        reports.push(build_deployment_report(
            &item.deployment,
            dir_name,
            &red,
            witness_file,
            item.require_final_anchor,
        ));
    }
    Ok(reports)
}

struct PgExportContext<'a> {
    conn_str: &'a str,
    tls_mode: &'a PostgresTlsMode,
    witness_proofs: &'a [(Deployment, PathBuf)],
    require_final_anchor: bool,
    policy: &'a RedactionPolicy,
    vault: Option<&'a SecretlessVault>,
    out_dir: &'a Path,
}

fn export_from_postgres(
    ctx: &PgExportContext<'_>,
) -> Result<Vec<DeploymentRedactionReport>, RuntimeError> {
    let deployments =
        PostgresStateBackend::list_provisioned_deployments_with_tls(ctx.conn_str, ctx.tls_mode)?;
    let mut reports = Vec::new();
    for dep in deployments {
        if !ctx.policy.allows_deployment(&dep) {
            continue;
        }
        reports.push(export_single_pg_deployment(ctx, &dep)?);
    }
    Ok(reports)
}

fn export_single_pg_deployment(
    ctx: &PgExportContext<'_>,
    dep: &Deployment,
) -> Result<DeploymentRedactionReport, RuntimeError> {
    let stage = TempStagingDir::create(ctx.out_dir)?;
    let backend = PostgresStateBackend::connect_replica_with_options(
        ctx.conn_str,
        dep.clone(),
        capgate_ee_postgres::PostgresBackendOptions::production()?
            .with_tls_mode(ctx.tls_mode.clone()),
    )?;
    let jsonl = stage.path().join("audit.jsonl");
    let sidecar = stage.path().join("sidecar.bin");
    let _ = backend.export_bundle(&jsonl, &sidecar)?;
    let iv_path = stage.path().join("effective-intervals.txt");
    write_intervals_file(&iv_path, &backend.epoch_intervals()?)?;
    let (epochs_by_digest, cutoffs) = load_pg_epochs_and_cutoffs(ctx.conn_str, ctx.tls_mode, dep)?;
    let anchor_path = write_optional_final_anchor(
        stage.path(),
        &jsonl,
        &epochs_by_digest,
        &cutoffs,
        ctx.require_final_anchor,
    )?;
    let dir_name = deployment_dir_name(dep);
    let dep_out = ctx.out_dir.join(&dir_name);
    let src = RedactSourcePaths {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &sidecar,
        effective_intervals: &iv_path,
        anchor: anchor_path.as_deref(),
        require_final_anchor: ctx.require_final_anchor,
    };
    let red = redact_bundle_with_policy(&src, dep, &dep_out, |act| {
        evaluate_action_redaction(ctx.policy, ctx.vault, act)
    })
    .map_err(|e| RuntimeError::State(format!("compliance redaction failed: {e}")))?;
    let witness_src = ctx
        .witness_proofs
        .iter()
        .find(|(d, _)| d == dep)
        .map(|(_, p)| p.as_path());
    let witness_file = copy_optional_witness_proof(witness_src, &dep_out)?;
    Ok(build_deployment_report(
        dep,
        dir_name,
        &red,
        witness_file,
        ctx.require_final_anchor,
    ))
}

fn build_deployment_report(
    dep: &Deployment,
    dir_name: String,
    red: &RedactionSummary,
    witness_proof_file: Option<String>,
    require_final_anchor: bool,
) -> DeploymentRedactionReport {
    DeploymentRedactionReport {
        audience: dep.audience.as_str().to_owned(),
        workspace: dep.workspace,
        dir_name,
        record_count: red.record_count,
        head_hash: red.head_hash,
        disclosed_actions: red.disclosed_actions_replayed,
        withheld_actions: red.withheld_actions_commitment_checked,
        manifest_sha512: red.manifest_sha512,
        witness_proof_file,
        require_final_anchor,
    }
}

fn deployment_dir_name(dep: &Deployment) -> String {
    format!(
        "{}-{}",
        dep.audience.as_str(),
        to_hex(dep.workspace.as_bytes())
    )
}

fn copy_optional_witness_proof(
    src: Option<&Path>,
    dep_out: &Path,
) -> Result<Option<String>, RuntimeError> {
    let Some(path) = src else {
        return Ok(None);
    };
    let bytes = read_input(path)
        .map_err(|e| RuntimeError::State(format!("read witness proof {}: {e}", path.display())))?;
    let name = "witness-proof.bin";
    write_private_file(&dep_out.join(name), &bytes)?;
    Ok(Some(name.to_owned()))
}

fn write_intervals_file(
    path: &Path,
    intervals: &[capgate_crypto::EpochInterval],
) -> Result<(), RuntimeError> {
    let mut text = String::new();
    for iv in intervals {
        text.push_str(&format!(
            "{} {} {} {}\n",
            iv.epoch,
            to_hex(&iv.policy_digest),
            iv.valid_from,
            iv.valid_until
        ));
    }
    write_private_file(path, text.as_bytes())
}

type PgEpochsAndCutoffs = (BTreeMap<[u8; 64], ValidatedEpoch>, BTreeMap<[u8; 32], u64>);

fn load_pg_epochs_and_cutoffs(
    conn_str: &str,
    tls_mode: &PostgresTlsMode,
    dep: &Deployment,
) -> Result<PgEpochsAndCutoffs, RuntimeError> {
    let mut client = connect_postgres_checked(conn_str, tls_mode)?;
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|e| RuntimeError::State(format!("redaction epoch snapshot tx: {e}")))?;
    let dep_bytes = dep.to_bytes();
    let ep_rows = tx
        .query(
            "SELECT policy_bytes, trust_bytes, policy_digest \
             FROM epochs WHERE deployment_bytes = $1 ORDER BY epoch ASC",
            &[&dep_bytes.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("load epochs for redaction: {e}")))?;
    let mut epochs = BTreeMap::new();
    let mut cutoffs = BTreeMap::new();
    for r in ep_rows {
        let validated = ValidatedEpoch::validate(
            PolicyRecord::decode_exact(r.get(0))?,
            TrustBundle::decode_exact(r.get(1))?,
        )?;
        let digest: [u8; 64] = r
            .get::<_, &[u8]>(2)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt policy_digest in epochs".into()))?;
        if &validated.policy().deployment != dep || validated.policy_digest().as_bytes() != &digest
        {
            return Err(RuntimeError::State("corrupt epoch row in postgres".into()));
        }
        merge_epoch_cutoffs(&validated, &mut cutoffs);
        epochs.insert(digest, validated);
    }
    load_pg_historical_cutoffs(&mut tx, &dep_bytes, &mut cutoffs)?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("commit redaction epoch snapshot: {e}")))?;
    Ok((epochs, cutoffs))
}

fn merge_epoch_cutoffs(epoch: &ValidatedEpoch, cutoffs: &mut BTreeMap<[u8; 32], u64>) {
    for entry in &epoch.trust().entries {
        if entry.revoked_at != 0 {
            for kid in expand_key_kids(&entry.key) {
                cutoffs
                    .entry(kid)
                    .and_modify(|c| *c = (*c).min(entry.revoked_at))
                    .or_insert(entry.revoked_at);
            }
        }
    }
}

fn load_pg_historical_cutoffs(
    tx: &mut postgres::Transaction<'_>,
    dep_bytes: &[u8],
    cutoffs: &mut BTreeMap<[u8; 32], u64>,
) -> Result<(), RuntimeError> {
    let rows = tx
        .query(
            "SELECT kid, cutoff FROM historical_trust WHERE deployment_bytes = $1",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("load historical_trust for redaction: {e}")))?;
    for r in rows {
        let kid: [u8; 32] = r
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt historical_trust.kid".into()))?;
        let raw_c: [u8; 8] = r
            .get::<_, &[u8]>(1)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt historical_trust.cutoff".into()))?;
        let c = u64::from_le_bytes(raw_c);
        if c != 0 {
            cutoffs
                .entry(kid)
                .and_modify(|cur| *cur = (*cur).min(c))
                .or_insert(c);
        }
    }
    Ok(())
}

fn write_optional_final_anchor(
    stage_dir: &Path,
    jsonl_path: &Path,
    epochs_by_digest: &BTreeMap<[u8; 64], ValidatedEpoch>,
    cutoffs: &BTreeMap<[u8; 32], u64>,
    require_final_anchor: bool,
) -> Result<Option<PathBuf>, RuntimeError> {
    let raw = read_input(jsonl_path)
        .map_err(|e| RuntimeError::State(format!("read exported jsonl: {e}")))?;
    let entries = parse_journal_entries(&raw, false)
        .map_err(|e| RuntimeError::State(format!("parse exported jsonl: {e}")))?;
    let Some(JournalEntry::Verbatim(last_bytes)) = entries.last() else {
        if require_final_anchor {
            return Err(RuntimeError::Conflict(
                "require_final_anchor set but deployment log is empty",
            ));
        }
        return Ok(None);
    };
    let (domain, body, _) = ParsedRecord::peek_header(last_bytes)?;
    if domain != RecordDomain::Checkpoint {
        if require_final_anchor {
            return Err(RuntimeError::Conflict(
                "require_final_anchor set but final deployment record is not a Checkpoint",
            ));
        }
        return Ok(None);
    }
    let common = ParsedRecord::peek_common(&body)?;
    let epoch = epochs_by_digest.get(&common.policy_digest).ok_or_else(|| {
        RuntimeError::State("final checkpoint references unknown policy_digest".into())
    })?;
    let signer = &epoch
        .lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )?
        .key;
    for kid in expand_key_kids(signer) {
        if cutoffs.get(&kid).is_some_and(|&c| common.recorded_at >= c) {
            return Err(RuntimeError::Conflict(
                "final checkpoint receipt signer was retroactively revoked at recorded_at",
            ));
        }
    }
    let hash = capgate_crypto::digest_slot(signer.suite, DomainId::RecordDigest, last_bytes);
    let anchor_path = stage_dir.join("checkpoint.anchor");
    let line = format!("{} {}\n", common.log_index, to_hex(hash.as_bytes()));
    write_private_file(&anchor_path, line.as_bytes())?;
    Ok(Some(anchor_path))
}

/// Finding emitted by [`scan_archive_for_disclosures`] whenever a forbidden substring or
/// secret/PII pattern is present anywhere in an exported compliance archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosureFinding {
    pub file: PathBuf,
    pub category: String,
}

/// Scan an exported compliance archive directory for any leaked tenant string, secret encoding,
/// API key, or PII pattern across both JSON metadata and decoded disclosed `ActionSubmission` rows.
pub fn scan_archive_for_disclosures(
    archive_dir: &Path,
    detectors: &ScrubDetectorConfig,
    vault: Option<&SecretlessVault>,
    forbidden_substrings: &[&str],
) -> Result<Vec<DisclosureFinding>, RuntimeError> {
    let scrubber = ComplianceScrubber::new(detectors, vault);
    let mut files = Vec::new();
    collect_files_sorted(archive_dir, &mut files)?;
    let mut findings = Vec::new();
    for file in files {
        let raw = fs::read(&file).map_err(|e| {
            RuntimeError::State(format!("read archive file {}: {e}", file.display()))
        })?;
        let is_jsonl = file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".jsonl"));
        if is_jsonl {
            scan_jsonl_file(&file, &raw, &scrubber, forbidden_substrings, &mut findings)?;
        } else {
            scan_generic_file(&file, &raw, &scrubber, forbidden_substrings, &mut findings);
        }
    }
    Ok(findings)
}

fn scan_jsonl_file(
    file: &Path,
    raw: &[u8],
    scrubber: &ComplianceScrubber<'_>,
    forbidden: &[&str],
    findings: &mut Vec<DisclosureFinding>,
) -> Result<(), RuntimeError> {
    let text = core::str::from_utf8(raw)
        .map_err(|_| RuntimeError::State("non-UTF8 records.jsonl in archive".into()))?;
    for line in text.lines() {
        check_forbidden_and_vault(file, line.as_bytes(), scrubber, forbidden, findings);
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(hex_str) = val.get("record").and_then(Value::as_str)
            && let Ok(rec_bytes) = parse_lower_hex(hex_str)
            && let Ok((RecordDomain::Auth, body, _)) = ParsedRecord::peek_header(&rec_bytes)
            && let Ok(auth) = AuthRecordBody::decode_exact(&body)
            && auth.request_kind == RequestKind::Action
            && let Ok(sub) = ActionSubmission::decode_exact(&auth.evidence)
        {
            for cat in collect_action_submission_hits(scrubber, &sub, &auth.evidence) {
                findings.push(DisclosureFinding {
                    file: file.to_path_buf(),
                    category: cat.to_owned(),
                });
            }
            check_action_forbidden_strings(file, &sub, forbidden, findings);
        } else {
            for cat in scrubber.detect_all(line.as_bytes()) {
                findings.push(DisclosureFinding {
                    file: file.to_path_buf(),
                    category: cat.to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn check_action_forbidden_strings(
    file: &Path,
    sub: &ActionSubmission,
    forbidden: &[&str],
    findings: &mut Vec<DisclosureFinding>,
) {
    let call = sub.action().call();
    let mut haystacks: Vec<&[u8]> = vec![call.resource().path_str().as_bytes()];
    if let Some(wb) = call.write_bytes() {
        haystacks.push(wb);
    }
    if let Some(ad) = call.adapter_v2() {
        haystacks.push(ad.adapter_body());
    }
    for hop in sub.chain().hops() {
        haystacks.push(hop.body().scope.path_str().as_bytes());
    }
    for needle in forbidden {
        if haystacks
            .iter()
            .any(|h| String::from_utf8_lossy(h).contains(needle))
        {
            findings.push(DisclosureFinding {
                file: file.to_path_buf(),
                category: format!("forbidden_substring:{needle}"),
            });
        }
    }
}

fn scan_generic_file(
    file: &Path,
    raw: &[u8],
    scrubber: &ComplianceScrubber<'_>,
    forbidden: &[&str],
    findings: &mut Vec<DisclosureFinding>,
) {
    check_forbidden_and_vault(file, raw, scrubber, forbidden, findings);
    let is_binary_custody = file
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".bin"));
    if !is_binary_custody && let Some(cat) = scrubber.detect_first(raw) {
        findings.push(DisclosureFinding {
            file: file.to_path_buf(),
            category: cat.to_owned(),
        });
    }
}

fn check_forbidden_and_vault(
    file: &Path,
    raw: &[u8],
    scrubber: &ComplianceScrubber<'_>,
    forbidden: &[&str],
    findings: &mut Vec<DisclosureFinding>,
) {
    if scrubber.config.vault_secrets
        && scrubber
            .vault
            .is_some_and(|v| v.contains_any_secret_encoding_bytes(raw))
    {
        findings.push(DisclosureFinding {
            file: file.to_path_buf(),
            category: "vault_secret".to_owned(),
        });
    }
    let lossy = String::from_utf8_lossy(raw);
    for needle in forbidden {
        if lossy.contains(needle) {
            findings.push(DisclosureFinding {
                file: file.to_path_buf(),
                category: format!("forbidden_substring:{needle}"),
            });
        }
    }
}

fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), RuntimeError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| RuntimeError::State(format!("read dir {}: {e}", dir.display())))?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_files_sorted(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn contains_api_key_or_token(s: &str) -> bool {
    if s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----") {
        return true;
    }
    if has_prefixed_token(s, "sk_", 8, is_token_char)
        || has_prefixed_token(s, "ghp_", 16, |b| b.is_ascii_alphanumeric())
        || has_prefixed_token(s, "AKIA", 16, |b| {
            b.is_ascii_uppercase() || b.is_ascii_digit()
        })
    {
        return true;
    }
    contains_jwt(s)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn has_prefixed_token(s: &str, prefix: &str, min_tail: usize, pred: impl Fn(u8) -> bool) -> bool {
    let bytes = s.as_bytes();
    let mut offset = 0;
    while let Some(pos) = s[offset..].find(prefix) {
        let start = offset + pos;
        let boundary_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let tail = &bytes[start + prefix.len()..];
        let run = tail.iter().take_while(|&&b| pred(b)).count();
        if boundary_ok && run >= min_tail {
            return true;
        }
        offset = start + prefix.len();
    }
    false
}

fn contains_jwt(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut offset = 0;
    while let Some(pos) = s[offset..].find("eyJ") {
        let start = offset + pos;
        let rest = &s[start..];
        let segs: Vec<&str> = rest
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .next()
            .unwrap_or("")
            .split('.')
            .collect();
        if segs.len() == 3 && segs[0].len() >= 8 && segs[1].len() >= 8 && segs[2].len() >= 8 {
            return true;
        }
        offset = start + 3;
        if offset >= bytes.len() {
            break;
        }
    }
    false
}

fn contains_email(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'@' || i == 0 || i + 4 >= bytes.len() {
            continue;
        }
        let local_len = bytes[..i]
            .iter()
            .rev()
            .take_while(|&&c| {
                c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-')
            })
            .count();
        let domain: Vec<u8> = bytes[i + 1..]
            .iter()
            .copied()
            .take_while(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
            .collect();
        if local_len >= 1 && is_valid_email_domain(&domain) {
            return true;
        }
    }
    false
}

fn is_valid_email_domain(domain: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(domain) else {
        return false;
    };
    let Some((host, tld)) = text.rsplit_once('.') else {
        return false;
    };
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && tld.len() >= 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn contains_ssn(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 11 {
        return false;
    }
    for i in 0..=b.len() - 11 {
        let left_ok = i == 0 || !b[i - 1].is_ascii_digit();
        let right_ok = i + 11 == b.len() || !b[i + 11].is_ascii_digit();
        if left_ok
            && right_ok
            && b[i..i + 3].iter().all(u8::is_ascii_digit)
            && b[i + 3] == b'-'
            && b[i + 4..i + 6].iter().all(u8::is_ascii_digit)
            && b[i + 6] == b'-'
            && b[i + 7..i + 11].iter().all(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}

fn contains_luhn_pan(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && b[i - 1].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let (digits, next_i) = collect_pan_digits(b, i);
        let right_ok = next_i == b.len() || !b[next_i].is_ascii_alphanumeric();
        if right_ok && (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
            return true;
        }
        i = next_i.max(i + 1);
    }
    false
}

fn collect_pan_digits(b: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut digits = Vec::new();
    let mut j = start;
    while j < b.len() && digits.len() <= 20 {
        if b[j].is_ascii_digit() {
            digits.push(b[j] - b'0');
            j += 1;
        } else if matches!(b[j], b'-' | b' ') && j + 1 < b.len() && b[j + 1].is_ascii_digit() {
            j += 1;
        } else {
            break;
        }
    }
    (digits, j)
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(d);
        if idx % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

struct TempStagingDir {
    path: PathBuf,
}

impl TempStagingDir {
    fn create(parent: &Path) -> Result<Self, RuntimeError> {
        let id = random_object_id()?;
        let path = parent.join(format!(".stage-{}", to_hex(id.as_bytes())));
        create_private_dir(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_private_dir(dir: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| RuntimeError::State(format!("create dir {}: {e}", dir.display())))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| RuntimeError::State(format!("chmod 0700 {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|e| RuntimeError::State(format!("create dir {}: {e}", dir.display())))?;
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), RuntimeError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| RuntimeError::State(format!("open {}: {e}", path.display())))?;
    f.write_all(bytes)
        .map_err(|e| RuntimeError::State(format!("write {}: {e}", path.display())))?;
    f.sync_all()
        .map_err(|e| RuntimeError::State(format!("sync {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_ee_broker::{SecretValue, SecretlessVault};
    use capgate_protocol::CanonicalName;

    #[test]
    fn scrubber_detects_url_encoded_vault_jwt_pem_luhn_pan_and_custom_literals() {
        let mut vault = SecretlessVault::new();
        vault
            .insert_secret(
                CanonicalName::parse("k1").expect("id"),
                SecretValue::new(b"my secret/key+99!".to_vec()).expect("val"),
            )
            .expect("ins");
        let cfg = ScrubDetectorConfig {
            custom_literals: vec!["TOP-SECRET-TAG".to_owned()],
            ..ScrubDetectorConfig::default()
        };
        let sc = ComplianceScrubber::new(&cfg, Some(&vault));
        assert_eq!(
            sc.detect_first(b"q=my%20secret%2Fkey%2B99%21"),
            Some("vault_secret")
        );
        assert_eq!(
            sc.detect_first(b"q=my+secret%2fkey%2b99%21"),
            Some("vault_secret")
        );
        assert_eq!(
            sc.detect_first(b"-----BEGIN PRIVATE KEY-----\nMIIB"),
            Some("api_key")
        );
        assert_eq!(
            sc.detect_first(b"eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1c2VyMSJ9.c2lnbmF0dXJlMTIz"),
            Some("api_key")
        );
        assert_eq!(
            sc.detect_first(b"card=4111-1111-1111-1111"),
            Some("pii_pan")
        );
        assert_eq!(sc.detect_first(b"not-a-pan=4111-1111-1111-1112"), None);
        assert_eq!(
            sc.detect_first(b"body has TOP-SECRET-TAG here"),
            Some("custom_literal")
        );
        assert_eq!(sc.detect_first(b"clean tenant acme readme text"), None);
    }
}
