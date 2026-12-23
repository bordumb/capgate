//! Offline investigation. No gateway, signing keys or workspace required.
use super::{
    CliResult,
    args::{ParsedArgs, parse_id},
};
use capgate_protocol::{
    CallOperation, CanonicalName, Deployment, ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM,
    ObjectId, ResourceScope, parse_lower_hex, to_hex,
};
use capgate_sdk::{
    ReceiptBundle, UnitCatalog, VerificationRequirements,
    audit::{Event, EventKind, Investigation, Progress, Query},
    read_input,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) struct SuppliedAuditMaps {
    pub outputs: BTreeMap<ObjectId, Vec<u8>>,
    pub inputs: BTreeMap<ObjectId, Vec<u8>>,
    pub effects: BTreeMap<ObjectId, Vec<u8>>,
}

pub(super) fn load(
    dir: &Path,
    trust: &Path,
    strict: bool,
    outputs: BTreeMap<ObjectId, Vec<u8>>,
) -> CliResult<Investigation> {
    load_with_inputs(dir, trust, strict, outputs, BTreeMap::new())
}

pub(super) fn load_with_inputs(
    dir: &Path,
    trust: &Path,
    strict: bool,
    outputs: BTreeMap<ObjectId, Vec<u8>>,
    inputs: BTreeMap<ObjectId, Vec<u8>>,
) -> CliResult<Investigation> {
    load_with_external_proofs(
        dir,
        trust,
        VerificationRequirements {
            require_final_anchor: strict,
            ..Default::default()
        },
        (None, None),
        SuppliedAuditMaps {
            outputs,
            inputs,
            effects: BTreeMap::new(),
        },
    )
}

pub(super) fn load_with_external_proofs(
    dir: &Path,
    trust: &Path,
    required: VerificationRequirements,
    external_proofs: capgate_sdk::audit::ExternalProofPaths<'_>,
    supplied: SuppliedAuditMaps,
) -> CliResult<Investigation> {
    let evidence_root = dir.canonicalize()?;
    let custody_root = trust.canonicalize()?;
    if evidence_root.starts_with(&custody_root) || custody_root.starts_with(&evidence_root) {
        return Err("supply disjoint independent custody inputs".into());
    }
    let (dir, trust) = (evidence_root.as_path(), custody_root.as_path());
    let (history, sidecar) = (trust.join("history.bin"), dir.join("sidecar.bin"));
    verify_independent_history_file(&history, &sidecar)?;
    let deployment = load_deployment_from_custody(trust)?;
    let jsonl = resolve_evidence_jsonl_path(dir)?;
    let intervals = resolve_custody_intervals_path(trust)?;
    let anchor = resolve_optional_anchor_path(trust)?;
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &history,
        effective_intervals: &intervals,
        anchor: anchor.as_deref(),
    };
    let manifest_path = dir.join("omission-manifest.json");
    if file_exists_checked(&manifest_path)? {
        return Ok(bundle.investigate_redacted_with_external_proofs(
            &manifest_path,
            &deployment,
            required,
            external_proofs,
            capgate_sdk::audit::SuppliedEvidenceBytes {
                outputs: supplied.outputs,
                inputs: supplied.inputs,
                effects: supplied.effects,
            },
        )?);
    }
    Ok(bundle.investigate_with_external_proofs(
        &deployment,
        required,
        external_proofs,
        supplied.outputs,
        supplied.inputs,
        supplied.effects,
    )?)
}

pub(super) fn resolve_evidence_jsonl_path(dir: &Path) -> CliResult<PathBuf> {
    resolve_paired_file_path(
        dir,
        "audit.jsonl",
        "records.jsonl",
        "evidence directory contains conflicting audit.jsonl and records.jsonl",
    )
}

pub(super) fn resolve_custody_intervals_path(trust: &Path) -> CliResult<PathBuf> {
    resolve_paired_file_path(
        trust,
        "intervals.txt",
        "effective-intervals.txt",
        "custody directory contains conflicting intervals.txt and effective-intervals.txt",
    )
}

pub(super) fn resolve_optional_anchor_path(trust: &Path) -> CliResult<Option<PathBuf>> {
    let legacy = trust.join("anchor");
    let canonical = trust.join("checkpoint.anchor");
    match (
        file_exists_checked(&legacy)?,
        file_exists_checked(&canonical)?,
    ) {
        (true, true) => {
            if read_input(&legacy)? != read_input(&canonical)? {
                return Err(
                    "custody directory contains conflicting anchor and checkpoint.anchor".into(),
                );
            }
            Ok(Some(canonical))
        }
        (false, true) => Ok(Some(canonical)),
        (true, false) => Ok(Some(legacy)),
        (false, false) => Ok(None),
    }
}

fn resolve_paired_file_path(
    dir: &Path,
    legacy_name: &str,
    canonical_name: &str,
    conflict_msg: &'static str,
) -> CliResult<PathBuf> {
    let legacy = dir.join(legacy_name);
    let canonical = dir.join(canonical_name);
    match (
        file_exists_checked(&legacy)?,
        file_exists_checked(&canonical)?,
    ) {
        (true, true) => {
            if read_input(&legacy)? != read_input(&canonical)? {
                return Err(conflict_msg.into());
            }
            Ok(canonical)
        }
        (false, true) => Ok(canonical),
        _ => Ok(legacy),
    }
}

fn file_exists_checked(path: &Path) -> CliResult<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn verify_independent_history_file(history: &Path, sidecar: &Path) -> CliResult<()> {
    if std::fs::symlink_metadata(history)?.is_symlink() {
        return Err("history.bin must be an independently retained regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let h = history.symlink_metadata()?;
        let s = sidecar.symlink_metadata()?;
        if (h.dev(), h.ino()) == (s.dev(), s.ino()) {
            return Err("history.bin must be retained independently of sidecar.bin".into());
        }
    }
    Ok(())
}

pub(super) fn load_deployment_from_custody(trust: &Path) -> CliResult<Deployment> {
    let deployment =
        read_input(&trust.join("deployment")).map_err(|e| format!("deployment: {e}"))?;
    let (audience, workspace) = std::str::from_utf8(&deployment)?
        .strip_suffix('\n')
        .and_then(|v| v.split_once(' '))
        .ok_or("expected deployment line with audience and workspace ID")?;
    Ok(Deployment {
        audience: CanonicalName::parse(audience)?,
        workspace: parse_id(workspace)?,
    })
}

fn id(x: ObjectId) -> String {
    to_hex(x.as_bytes())
}

pub(super) fn fingerprints(a: &Investigation) -> Value {
    let f = a.inputs();
    let mut val = json!({"deployment_canonical":to_hex(&f.deployment),"audit.jsonl":to_hex(&f.journal),
    "sidecar.bin":to_hex(&f.sidecar),"history.bin":to_hex(&f.history),"intervals.txt":to_hex(&f.windows),
    "anchor":f.anchor.map(|v|to_hex(&v)), "supplied_outputs":f.outputs.iter().map(|(k,v)| (id(*k),to_hex(v))).collect::<BTreeMap<_,_>>()});
    if let Some(wp) = f.witness_proof {
        val["witness_proof"] = json!(to_hex(&wp));
    }
    if let Some(wk) = f.witness_key {
        val["witness_key"] = json!(to_hex(&wk));
    }
    if let Some(rm) = f.release_manifest {
        val["release_manifest"] = json!(to_hex(&rm));
    }
    if let Some(pk) = f.publisher_key {
        val["publisher_key"] = json!(to_hex(&pk));
    }
    if let Some(om) = f.omission_manifest {
        val["omission-manifest.json"] = json!(to_hex(&om));
    }
    if !f.inputs.is_empty() {
        val["supplied_inputs"] = json!(
            f.inputs
                .iter()
                .map(|(k, v)| (id(*k), to_hex(v)))
                .collect::<BTreeMap<_, _>>()
        );
    }
    if !f.effects.is_empty() {
        val["supplied_effects"] = json!(
            f.effects
                .iter()
                .map(|(k, v)| (id(*k), to_hex(v)))
                .collect::<BTreeMap<_, _>>()
        );
    }
    val
}

fn event_row(a: &Investigation, e: &Event, paths: bool, units: &UnitCatalog) -> Value {
    let mut row = match &e.kind {
        EventKind::Checkpoint => json!({"kind":"checkpoint","summary":"Signed checkpoint"}),
        &EventKind::Authorization(receipt) => format_authorization_row(a, receipt, paths, units),
        &EventKind::RedactedAuthorization { receipt, .. } => {
            format_redacted_authorization_row(a, receipt)
        }
        &EventKind::Dispatch { receipt, attempt } => {
            json!({"kind":"dispatch","receipt":id(receipt),"attempt":id(attempt),
            "summary":format!("Dispatch claimed · attempt {} · receipt {}",id(attempt),id(receipt))})
        }
        &EventKind::Outcome {
            receipt,
            attempt,
            outcome,
            output_verified,
        } => format_outcome_row(a, receipt, attempt, outcome, output_verified),
        &EventKind::Reconcile {
            receipt,
            attempt,
            resolved_outcome,
            output_verified,
        } => format_reconcile_row(a, receipt, attempt, resolved_outcome, output_verified),
        &EventKind::Revocation {
            receipt,
            order,
            grant,
        } => {
            json!({"kind":"revocation","grant":to_hex(&grant),"receipt":id(receipt),"order":id(order),
            "summary":format!("Revocation applied · grant {} · receipt {}",to_hex(&grant),id(receipt))})
        }
        EventKind::Observation { .. } => format_observation_row(&e.kind, paths),
        &EventKind::ObservationSessionMarker {
            batch_id,
            chain,
            leaf,
            flags,
        } => format_observation_marker_row(batch_id, chain, leaf, flags),
    };
    row["index"] = json!(e.index);
    row["recorded_at"] = json!(e.recorded_at);
    row["covered"] = json!(e.covered);
    row["record_sha512"] = json!(to_hex(&e.record_sha512));
    row
}

fn format_observation_row(kind: &EventKind, paths: bool) -> Value {
    let EventKind::Observation {
        batch_id,
        entry_index,
        seq,
        chain,
        leaf,
        operation_label,
        resource,
        decided_at,
        outcome,
        recovered,
        withheld,
    } = kind
    else {
        unreachable!("format_observation_row requires EventKind::Observation");
    };
    let location = if *withheld {
        " [withheld]".to_owned()
    } else if paths {
        resource
            .as_ref()
            .map(|r| format!(" {}", r.path_str()))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let source_label = if *recovered {
        "recovered (gateway-only, unconfirmed by session)"
    } else {
        "signed"
    };
    let out_label = outcome
        .map(|o| format!("{o:?}"))
        .unwrap_or_else(|| "Withheld".to_owned());
    let summary = format!(
        "{operation_label}{location} Allow {out_label} · observation {source_label} · seq {seq} · batch {}[{entry_index}]",
        id(*batch_id)
    );
    json!({
        "kind":"observation",
        "summary":summary,
        "batch_id":id(*batch_id),
        "entry_index":entry_index,
        "seq":seq,
        "chain":id(*chain),
        "leaf":to_hex(leaf),
        "operation":operation_label,
        "path":paths.then(|| resource.as_ref().map(|r| r.path_str())).flatten(),
        "decided_at":decided_at,
        "outcome":out_label,
        "recovered":recovered,
        "withheld":withheld,
    })
}

fn format_observation_marker_row(
    batch_id: ObjectId,
    chain: ObjectId,
    leaf: [u8; 32],
    flags: u8,
) -> Value {
    let recovered = (flags & capgate_protocol::OBSERVATION_FLAG_RECOVERED) != 0;
    let closed = (flags & capgate_protocol::OBSERVATION_FLAG_CLOSED) != 0;
    let opened = (flags & capgate_protocol::OBSERVATION_FLAG_OPENED) != 0;
    let summary = if recovered && closed {
        format!(
            "Observation session recovered (unclean end) · batch {} · Up to 512 opens or 1 second may be missing here.",
            id(batch_id)
        )
    } else if opened && closed {
        format!(
            "Observation session opened and closed · batch {}",
            id(batch_id)
        )
    } else if opened {
        format!("Observation session opened · batch {}", id(batch_id))
    } else if closed {
        format!("Observation session closed · batch {}", id(batch_id))
    } else {
        format!("Observation session recovered · batch {}", id(batch_id))
    };
    json!({
        "kind":"observation_session",
        "summary":summary,
        "batch_id":id(batch_id),
        "chain":id(chain),
        "leaf":to_hex(&leaf),
        "flags":flags,
    })
}

fn format_authorization_row(
    a: &Investigation,
    receipt: ObjectId,
    paths: bool,
    units: &UnitCatalog,
) -> Value {
    let x = a.action(receipt).expect("verified action");
    let status = match x.progress {
        Progress::Denied(_) => "denied",
        Progress::Pending => "pending at supplied head, no dispatch recorded",
        Progress::Claimed { .. } => "claimed without outcome, reconcile before retry",
        Progress::Reported { .. } => "see reported outcome",
        Progress::Reconciled { .. } => "reconciled after uncertain execution",
    };
    let op = x.operation_label.as_str();
    let location = if paths {
        format!(" {}", x.resource().path_str())
    } else {
        String::new()
    };
    let cost = x.req_cost();
    let slot_units = units.slot_labels(x.namespace_id);
    let cost_note = if cost != [0; 2] {
        format!(
            " ({} {}, {} {})",
            cost[0], slot_units[0], cost[1], slot_units[1]
        )
    } else {
        String::new()
    };
    let summary = format!(
        "{op}{location} {:?} {:?}{cost_note} · {status} · receipt {}",
        x.decision,
        x.reason,
        id(receipt)
    );
    json!({
        "kind":"authorization",
        "summary":summary,
        "receipt":id(receipt),
        "operation_id":id(x.operation_id),
        "namespace_id":x.namespace_id,
        "operation":op,
        "requested_caps":x.requested_caps,
        "req_cost":cost,
        "quota_units":slot_units,
        "decision":format!("{:?}",x.decision),
        "reason":format!("{:?}",x.reason),
        "status":status,
        "path":paths.then(|| x.resource().path_str()),
        "grants":x.grants.iter().map(|g| to_hex(g)).collect::<Vec<_>>(),
        "policy":to_hex(&x.policy),
        "prior_sequence":x.prior_sequence(),
        "previously_revoked":x.previously_revoked(),
        "verified_supplied_input":x.input_verified,
    })
}

fn format_redacted_authorization_row(a: &Investigation, receipt: ObjectId) -> Value {
    let Some(r) = a.redacted_action(receipt) else {
        return json!({
            "kind":"authorization_redacted",
            "receipt":id(receipt),
            "summary":format!("Withheld action · receipt {}", id(receipt)),
        });
    };
    let status = match r.progress {
        Progress::Denied(_) => "denied",
        Progress::Pending => "pending at supplied head, no dispatch recorded",
        Progress::Claimed { .. } => "claimed without outcome, reconcile before retry",
        Progress::Reported { .. } => "see reported outcome",
        Progress::Reconciled { .. } => "reconciled after uncertain execution",
    };
    json!({
        "kind":"authorization_redacted",
        "summary":format!(
            "WITHHELD_ACTION {:?} {:?} (reason={}) · {status} · receipt {}",
            r.decision, r.reason, r.omitted_reason, id(receipt)
        ),
        "receipt":id(receipt),
        "decision":format!("{:?}", r.decision),
        "reason":format!("{:?}", r.reason),
        "omitted_reason":r.omitted_reason,
        "action_digest":to_hex(&r.action_digest),
        "chain_digest":to_hex(&r.chain_digest),
        "omitted_byte_len":r.omitted_byte_len,
        "status":status,
    })
}

fn format_outcome_row(
    a: &Investigation,
    receipt: ObjectId,
    attempt: ObjectId,
    outcome: ExecOutcome,
    output_verified: bool,
) -> Value {
    let (detail, effect_verified, effect_digest) = if let Some(act) = a.action(receipt) {
        (
            describe_outcome_detail(act, outcome, output_verified),
            act.effect_verified,
            act.effect_digest().copied(),
        )
    } else if let Some(ract) = a.redacted_action(receipt) {
        let d = match outcome {
            ExecOutcome::Unknown | ExecOutcome::TimedOut => "reconcile before retry",
            ExecOutcome::NotExecuted => "reported cancellation",
            ExecOutcome::PreconditionFailed => {
                "reported CAS precondition conflict, zero target mutation"
            }
            ExecOutcome::Failed => "reported confirmed zero effect / failure",
            ExecOutcome::Succeeded if output_verified => "supplied bytes match",
            ExecOutcome::Succeeded => "withheld action succeeded",
        };
        (d, ract.effect_verified, ract.effect_digest)
    } else {
        ("outcome recorded", false, None)
    };
    let mut out_val = json!({
        "kind":"outcome",
        "receipt":id(receipt),
        "attempt":id(attempt),
        "outcome":format!("{outcome:?}"),
        "verified_supplied_output":output_verified,
        "verified_supplied_effect":effect_verified,
        "summary":format!("Reported {outcome:?} · {detail} · attempt {}", id(attempt)),
    });
    if let Some(eff) = effect_digest {
        out_val["signed_host_effect_digest"] = json!(to_hex(&eff));
    }
    out_val
}

fn format_reconcile_row(
    a: &Investigation,
    receipt: ObjectId,
    attempt: ObjectId,
    resolved_outcome: ExecOutcome,
    output_verified: bool,
) -> Value {
    let (detail, effect_verified, effect_digest) = if let Some(act) = a.action(receipt) {
        (
            describe_outcome_detail(act, resolved_outcome, output_verified),
            act.effect_verified,
            act.effect_digest().copied(),
        )
    } else if let Some(ract) = a.redacted_action(receipt) {
        let d = if resolved_outcome == ExecOutcome::Succeeded {
            if output_verified {
                "supplied bytes match"
            } else {
                "withheld action reconciled succeeded"
            }
        } else {
            "reported confirmed zero effect / failure"
        };
        (d, ract.effect_verified, ract.effect_digest)
    } else {
        ("reconciled", false, None)
    };
    let mut out_val = json!({
        "kind":"reconcile",
        "receipt":id(receipt),
        "attempt":id(attempt),
        "resolved_outcome":format!("{resolved_outcome:?}"),
        "verified_supplied_output":output_verified,
        "verified_supplied_effect":effect_verified,
        "summary":format!("Reconciled {resolved_outcome:?} · {detail} · attempt {}", id(attempt)),
    });
    if let Some(eff) = effect_digest {
        out_val["signed_host_effect_digest"] = json!(to_hex(&eff));
    }
    out_val
}

fn describe_outcome_detail(
    act: &capgate_sdk::audit::Action,
    outcome: ExecOutcome,
    output_verified: bool,
) -> &'static str {
    match outcome {
        ExecOutcome::Unknown | ExecOutcome::TimedOut => "reconcile before retry",
        ExecOutcome::NotExecuted => "reported cancellation",
        ExecOutcome::PreconditionFailed => {
            "reported CAS precondition conflict, zero target mutation"
        }
        ExecOutcome::Failed => "reported confirmed zero effect / failure",
        ExecOutcome::Succeeded
            if act.namespace_id == NAMESPACE_FILESYSTEM
                && act.operation == Some(CallOperation::WriteFile) =>
        {
            if act.effect_verified {
                "empty write output, supplied post-write effect matches signed host assertion"
            } else if act.effect_digest.is_some() {
                "empty write output, host effect digest recorded (unverified)"
            } else {
                "empty write output, storage unverified"
            }
        }
        ExecOutcome::Succeeded if act.effect_verified => {
            "supplied post-mutation effect matches signed adapter assertion"
        }
        ExecOutcome::Succeeded if output_verified => "supplied bytes match",
        ExecOutcome::Succeeded if act.effect_digest.is_some() => {
            "adapter effect digest recorded (unverified)"
        }
        ExecOutcome::Succeeded => "output bytes unavailable",
    }
}

fn build_timeline_rows(
    a: &Investigation,
    q: &Query,
    events: &[&Event],
    paths: bool,
    units: &UnitCatalog,
) -> Vec<Value> {
    let mut revocations = BTreeMap::new();
    for e in events {
        if let EventKind::Revocation { grant, .. } = e.kind {
            revocations.entry(grant).or_insert(e.index);
        }
    }
    let mut timeline = Vec::with_capacity(events.len());
    for e in events {
        let mut row = event_row(a, e, paths, units);
        row["outside_time_filter"] = json!(
            q.since.is_some_and(|t| e.recorded_at < t)
                || q.until.is_some_and(|t| e.recorded_at >= t)
        );
        if let EventKind::Authorization(receipt) = e.kind {
            let links = a
                .action(receipt)
                .unwrap()
                .grants
                .iter()
                .filter_map(|g| revocations.get(g))
                .collect::<Vec<_>>();
            if !links.is_empty() {
                row["related_revocations"] = json!(links);
                let summary = row["summary"].as_str().unwrap();
                row["summary"] = json!(format!("{summary} · related revocation records {links:?}"));
            }
        }
        timeline.push(row);
    }
    timeline
}

fn explain(
    a: &Investigation,
    q: &Query,
    paths: bool,
    strict: bool,
    units: &UnitCatalog,
) -> CliResult<Value> {
    let r = a.report();
    let events = a.timeline(q)?;
    let timeline = build_timeline_rows(a, q, &events, paths, units);
    let local = a.latest_checkpoint();
    let mut omissions = vec![
        "identities",
        "session attribution",
        "payloads",
        "key material",
        "output contents",
    ];
    if !paths {
        omissions.push("paths");
    }
    let mut val = json!({"format":"capgate-audit-1","derived":true,"derived_redacted_report":a.redacted().is_some(),"version":env!("CARGO_PKG_VERSION"),
        "reviewed_at":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),"inputs_sha512":fingerprints(a),
        "options":{"path_filter":q.resource.is_some(),"path":q.resource.as_ref().filter(|_|paths).map(|s|s.path_str()),
            "operation_id":q.operation_id.map(id),"operation":q.operation.map(|o|o.tool_name()),"receipt":q.receipt.map(id),"grant":q.grant.map(|g|to_hex(&g)),
            "since":q.since,"until":q.until,"require_final_anchor":strict,"strict_verdict":a.executable_verified(),"show_paths":paths},
        "omissions":omissions,"coverage":{"verified_from_genesis":true,"records":r.record_count,
        "head":to_hex(&r.head_hash),"local_checkpoint":local,"independent_checkpoint":r.anchored.then_some(r.record_count-r.unanchored_suffix_records),
        "unanchored_suffix":r.unanchored_suffix_records,"signed_backend_ids":r.backends_seen,"host_verified":false,"executable_verified":a.executable_verified(),
        "pending":a.actions().filter(|x|x.progress==Progress::Pending).count(),
        "claimed_without_outcome":a.actions().filter(|x|matches!(x.progress,Progress::Claimed{..})).count(),
        "unknown":r.unknown_count,"reconciled":r.reconciled_count,"precondition_failed":r.precondition_failed_count,"timed_out":a.actions().filter(|x|matches!(x.progress,Progress::Reported{outcome:ExecOutcome::TimedOut,..})).count(),"outputs_verified":r.verified_output_ids.len(),"inputs_verified":a.verified_input_ids().len(),"effects_verified":a.verified_effect_ids().len(),
        "successful_reads_or_lists_without_output":a.actions().filter(|x|x.namespace_id==NAMESPACE_FILESYSTEM && x.operation!=Some(CallOperation::WriteFile) && matches!(x.progress,Progress::Reported{outcome:ExecOutcome::Succeeded,output_verified:false,..}|Progress::Reconciled{outcome:ExecOutcome::Succeeded,output_verified:false,..})).count(),
        "strict_observations":r.strict_observations,
        "fast_observations":r.fast_observations,
        "recovered_observations":r.recovered_observations,
        "recovered_after_revocation_observations":r.recovered_after_revocation_observations,
        "unclosed_observation_sessions":r.unclosed_observation_sessions},
        "limits":"An earlier dispatch may complete after revocation. Storage, delivery, identity and effects outside this log remain unverified. Empty results are inconclusive.",
        "timeline":timeline});
    if let Some(rm) = a.redacted() {
        val["disclosed_actions_replayed"] = json!(rm.disclosed_actions_replayed);
        val["withheld_actions_commitment_checked"] = json!(rm.withheld_actions_commitment_checked);
        val["withheld_outputs"] = json!(rm.withheld_outputs_count);
        val["withheld_verifications"] = json!(rm.withheld_verifications);
        val["omission_manifest_sha512"] = json!(to_hex(&rm.manifest_sha512));
    }
    Ok(val)
}

fn print_report(report: Value, machine: bool) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    if machine {
        writeln!(out, "{report}")?;
        return Ok(());
    }
    let c = &report["coverage"];
    let checkpoint = |value: &Value| {
        value
            .as_u64()
            .map_or_else(|| "absent".to_owned(), |index| format!("#{index}"))
    };
    let header = if report["derived_redacted_report"] == true {
        "DERIVED REDACTED REPORT"
    } else {
        "Derived report"
    };
    writeln!(
        out,
        "{header} · verified from genesis through #{} · latest local checkpoint {}",
        c["records"],
        checkpoint(&c["local_checkpoint"])
    )?;
    writeln!(
        out,
        "Independent checkpoint {} · {} later records without truncation coverage",
        checkpoint(&c["independent_checkpoint"]),
        c["unanchored_suffix"]
    )?;
    for row in report["timeline"].as_array().unwrap() {
        writeln!(
            out,
            "#{}  {}  {}{}",
            row["index"],
            row["recorded_at"],
            row["summary"].as_str().unwrap(),
            if row["covered"] == true {
                ""
            } else {
                " [unanchored]"
            }
        )?;
    }
    if c["unclosed_observation_sessions"].as_u64().unwrap_or(0) > 0 {
        writeln!(
            out,
            "Unclosed read log session(s): {}. Up to 512 opens or 1 second may be missing here.",
            c["unclosed_observation_sessions"]
        )?;
    }
    writeln!(
        out,
        "{}\nWithheld {} · use --json for source digests and full links",
        report["limits"].as_str().unwrap(),
        report["omissions"]
    )?;
    Ok(())
}

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    if let [cmd, tail @ ..] = rest
        && (cmd == "explain" || cmd == "merge-enclaves" || cmd == "redact")
        && let Some(mode) = super::help::detect_help_mode(tail)
    {
        let _ = super::help::render_command_help(&["audit", cmd.as_str()], mode)?;
        return Ok(());
    }
    if let [cmd, tail @ ..] = rest
        && cmd == "merge-enclaves"
    {
        return super::audit_merge::run_merge_enclaves(tail);
    }
    if let [cmd, tail @ ..] = rest
        && cmd == "redact"
    {
        return run_redact(tail);
    }
    let Some((cmd, tail)) = rest.split_first() else {
        return Err(
            "usage: audit <explain [--home DIR | INCIDENT --trust CUSTODY] | redact ... | merge-enclaves ...> [--json]".into(),
        );
    };
    if cmd != "explain" {
        return Err("expected audit explain, audit redact, or audit merge-enclaves".into());
    }
    let (explicit_dir, flags) = if tail.first().is_some_and(|a| !a.starts_with('-')) {
        (Some(PathBuf::from(&tail[0])), &tail[1..])
    } else {
        (None, tail)
    };
    let p = ParsedArgs::parse(
        flags,
        &[
            "--home",
            "--trust",
            "--path",
            "--operation",
            "--receipt",
            "--operation-id",
            "--grant",
            "--since",
            "--until",
            "--output-for",
            "--output",
            "--input-for",
            "--input",
            "--effect-for",
            "--effect",
            "--witness-proof",
            "--witness-key",
            "--release-manifest",
            "--publisher-key",
            "--unit-catalog",
        ],
        &[
            "--json",
            "--show-paths",
            "--require-final-anchor",
            "--strict-verdict",
        ],
    )?;
    let home = p
        .opt_path("--home")
        .map(super::home::DeploymentHome::open)
        .transpose()?;
    if home.is_some() && explicit_dir.is_some() {
        return Err("cannot supply both INCIDENT positional path and --home".into());
    }
    super::home::reject_home_conflicts(&p, &["--trust"])?;
    let (evidence_dir, trust_dir) = match (home.as_ref(), explicit_dir) {
        (Some(h), None) => (h.audit_dir(), h.custody_dir()),
        (None, Some(d)) => (d, p.path("--trust")?.to_path_buf()),
        _ => {
            return Err(
                "audit explain requires either --home DIR or INCIDENT --trust CUSTODY".into(),
            );
        }
    };
    let (resource, resource_alt) = match p.opt("--path") {
        Some(v) => {
            let mut scopes = parse_path_filter_scopes(v, MatchMode::Exact)?;
            let first = scopes.remove(0);
            let second = scopes.into_iter().next();
            (Some(first), second)
        }
        None => (None, None),
    };
    let query = Query {
        resource,
        resource_alt,
        operation: p
            .opt("--operation")
            .map(|v| CallOperation::from_tool_name(v).ok_or("unsupported operation"))
            .transpose()?,
        grant: p
            .opt("--grant")
            .map(|v| -> CliResult<_> {
                Ok(parse_lower_hex(v)?
                    .try_into()
                    .map_err(|_| "expected 64-byte grant digest")?)
            })
            .transpose()?,
        operation_id: p.opt("--operation-id").map(parse_id).transpose()?,
        receipt: p.opt("--receipt").map(parse_id).transpose()?,
        since: p.opt_number("--since")?,
        until: p.opt_number("--until")?,
    };
    let outputs = match (p.opt("--output-for"), p.opt_path("--output")) {
        (None, None) => BTreeMap::new(),
        (Some(r), Some(path)) => BTreeMap::from([(parse_id(r)?, read_input(path)?)]),
        _ => return Err("supply --output-for RECEIPT and --output FILE together".into()),
    };
    let inputs = match (p.opt("--input-for"), p.opt_path("--input")) {
        (None, None) => BTreeMap::new(),
        (Some(r), Some(path)) => BTreeMap::from([(parse_id(r)?, read_input(path)?)]),
        _ => return Err("supply --input-for RECEIPT and --input FILE together".into()),
    };
    let effects = match (p.opt("--effect-for"), p.opt_path("--effect")) {
        (None, None) => BTreeMap::new(),
        (Some(r), Some(path)) => BTreeMap::from([(parse_id(r)?, read_input(path)?)]),
        _ => return Err("supply --effect-for RECEIPT and --effect FILE together".into()),
    };
    let strict = p.has("--require-final-anchor");
    let strict_verdict = p.has("--strict-verdict");
    let witness_proof = match (p.opt_path("--witness-proof"), p.opt_path("--witness-key")) {
        (Some(wp), Some(wk)) => Some((wp, wk)),
        (None, None) => None,
        _ => return Err("supply --witness-proof and --witness-key together".into()),
    };
    let release_manifest = match (
        p.opt_path("--release-manifest"),
        p.opt_path("--publisher-key"),
    ) {
        (Some(m), Some(k)) => Some((m, k)),
        (None, None) => None,
        _ => return Err("supply --release-manifest and --publisher-key together".into()),
    };
    if !strict_verdict && release_manifest.is_some() {
        return Err("--release-manifest and --publisher-key require --strict-verdict".into());
    }
    let units = super::home::resolve_unit_catalog(p.opt_path("--unit-catalog"), home.as_ref())?;
    let a = load_with_external_proofs(
        &evidence_dir,
        &trust_dir,
        VerificationRequirements {
            strict_verdict,
            require_final_anchor: strict,
            ..Default::default()
        },
        (witness_proof, release_manifest),
        SuppliedAuditMaps {
            outputs,
            inputs,
            effects,
        },
    )?;
    print_report(
        explain(&a, &query, p.has("--show-paths"), strict, &units)?,
        p.has("--json"),
    )
}

fn run_redact(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        rest,
        &["--evidence", "--trust", "--out"],
        &["--keep-path", "--keep-receipt"],
        &[
            "--withhold-all-payloads",
            "--require-final-anchor",
            "--json",
        ],
    )?;
    let evidence_root = p.path("--evidence")?.canonicalize()?;
    let custody_root = p.path("--trust")?.canonicalize()?;
    if evidence_root.starts_with(&custody_root) || custody_root.starts_with(&evidence_root) {
        return Err("supply disjoint independent custody inputs".into());
    }
    let out_dir = p.path("--out")?;
    let (dir, trust) = (evidence_root.as_path(), custody_root.as_path());
    let (history, sidecar) = (trust.join("history.bin"), dir.join("sidecar.bin"));
    verify_independent_history_file(&history, &sidecar)?;
    let deployment = load_deployment_from_custody(trust)?;
    let jsonl = resolve_evidence_jsonl_path(dir)?;
    let intervals = resolve_custody_intervals_path(trust)?;
    let anchor = resolve_optional_anchor_path(trust)?;
    let filter = parse_redaction_filter(&p)?;
    let summary = capgate_sdk::redact_audit_bundle(
        &capgate_sdk::RedactSourcePaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
            trusted_history: &history,
            effective_intervals: &intervals,
            anchor: anchor.as_deref(),
            require_final_anchor: p.has("--require-final-anchor"),
        },
        &deployment,
        out_dir,
        &filter,
    )?;
    print_redact_summary(&summary, out_dir, p.has("--json"));
    Ok(())
}

fn parse_path_filter_scopes(raw: &str, mode: MatchMode) -> CliResult<Vec<ResourceScope>> {
    if let Some(rest) = raw.strip_prefix("fs:") {
        return Ok(vec![ResourceScope::parse_fs(mode, rest)?]);
    }
    if let Some(rest) = raw.strip_prefix("resource:") {
        return Ok(vec![ResourceScope::parse_resource(mode, rest)?]);
    }
    let mut out = Vec::new();
    let fs_res = ResourceScope::parse_fs(mode, raw);
    let res_res = ResourceScope::parse_resource(mode, raw);
    if let Ok(s) = fs_res {
        out.push(s);
    }
    if let Ok(s) = res_res {
        out.push(s);
    }
    if out.is_empty() {
        return Err(format!("invalid path filter '{raw}'").into());
    }
    Ok(out)
}

fn parse_redaction_filter(p: &ParsedArgs) -> CliResult<capgate_sdk::RedactionFilter> {
    let mut keep_paths = Vec::new();
    for raw in p.multi("--keep-path") {
        keep_paths.extend(parse_path_filter_scopes(raw, MatchMode::PrefixSubtree)?);
    }
    let mut keep_receipts = std::collections::BTreeSet::new();
    for raw in p.multi("--keep-receipt") {
        keep_receipts.insert(parse_id(raw)?);
    }
    Ok(capgate_sdk::RedactionFilter {
        keep_paths,
        keep_receipts,
        withhold_all_payloads: p.has("--withhold-all-payloads"),
    })
}

fn print_redact_summary(summary: &capgate_sdk::RedactionSummary, out_dir: &Path, as_json: bool) {
    if as_json {
        let out = json!({
            "derived_redacted_report": true,
            "out": out_dir.display().to_string(),
            "records": summary.record_count,
            "head": to_hex(&summary.head_hash),
            "disclosed_actions_replayed": summary.disclosed_actions_replayed,
            "withheld_actions_commitment_checked": summary.withheld_actions_commitment_checked,
            "manifest_sha512": to_hex(&summary.manifest_sha512),
        });
        println!("{out}");
    } else {
        println!(
            "REDACTED records={} disclosed_actions={} withheld_actions={} head={} manifest_sha512={} out={}",
            summary.record_count,
            summary.disclosed_actions_replayed,
            summary.withheld_actions_commitment_checked,
            to_hex(&summary.head_hash),
            to_hex(&summary.manifest_sha512),
            out_dir.display(),
        );
    }
}
