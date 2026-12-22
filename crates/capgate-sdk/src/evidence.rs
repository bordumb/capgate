//! File-based audit verification. The supplied sidecar is evidence, never a trust root.
use crate::{
    SdkError,
    verified_inputs::{ExternalProofPaths, Fingerprints, RedactedAuditMeta, VerifiedInputs},
};
type OptionalDigestPair = (Option<[u8; 64]>, Option<[u8; 64]>);
pub use capgate_crypto::AdapterCostVerifier;
use capgate_crypto::redaction::{JournalEntry, OmissionManifest, parse_journal_entries};
use capgate_crypto::{
    AuditVerificationReport, RedactedVerificationReport, ValidatedEpoch, VerifyOptions,
    replay_with_location, verify_redacted_log_from_genesis,
};
use capgate_protocol::{Deployment, PolicyRecord, TrustBundle, Writer, parse_lower_hex, to_hex};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use capgate_files::{MAX_INPUT_BYTES, open_regular, read_bounded};

/// Read a bounded chain, policy or signed submission without following symlinks or blocking on FIFOs.
pub fn read_input(path: &Path) -> Result<Vec<u8>, SdkError> {
    Ok(read_bounded(open_regular(path)?, MAX_INPUT_BYTES)?)
}

/// Parse independently pinned activation windows for migration or offline replay.
pub fn load_effective_intervals(
    path: &Path,
) -> Result<Vec<capgate_crypto::EpochInterval>, SdkError> {
    parse_effective_intervals(&read_input(path)?).map_err(SdkError::Evidence)
}

fn parse_effective_intervals(
    iv_bytes: &[u8],
) -> Result<Vec<capgate_crypto::EpochInterval>, String> {
    let iv_text =
        core::str::from_utf8(iv_bytes).map_err(|_| "effective intervals must be valid UTF-8")?;
    if iv_text.contains('\r') {
        return Err("CRLF forbidden in effective intervals (LF only)".into());
    }
    if iv_text.is_empty() || !iv_text.ends_with('\n') {
        return Err("effective intervals must be non-empty and end with a trailing LF".into());
    }
    let parse_strict_u64 = |s: &str, label: &str| -> Result<u64, String> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid {label}: expected unsigned decimal digits without sign"
            ));
        }
        s.parse::<u64>()
            .map_err(|_| format!("invalid {label}: integer overflow"))
    };
    let mut intervals = Vec::new();
    for (lineno, line) in iv_text[..iv_text.len() - 1].split('\n').enumerate() {
        if line.is_empty() {
            return Err(format!(
                "line {}: blank lines forbidden in effective intervals",
                lineno + 1
            ));
        }
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() != 4 {
            return Err(format!(
                "line {}: expected exactly 4 single-space-delimited fields (<epoch> <digest> <valid_from> <valid_until>)",
                lineno + 1
            ));
        }
        let epoch = parse_strict_u64(fields[0], "interval.epoch")?;
        let digest_raw = parse_lower_hex(fields[1]).map_err(|e| e.to_string())?;
        let policy_digest: [u8; 64] = digest_raw
            .try_into()
            .map_err(|_| format!("line {}: policy_digest must be 64 bytes", lineno + 1))?;
        let valid_from = parse_strict_u64(fields[2], "interval.valid_from")?;
        let valid_until = parse_strict_u64(fields[3], "interval.valid_until")?;
        intervals.push(capgate_crypto::EpochInterval {
            epoch,
            policy_digest,
            valid_from,
            valid_until,
        });
    }
    Ok(intervals)
}

fn read_blob(
    reader: &mut impl Read,
    max_len: usize,
    label: &'static str,
) -> Result<Vec<u8>, SdkError> {
    let mut len = [0; 4];
    reader
        .read_exact(&mut len)
        .map_err(|e| SdkError::EvidenceSource {
            label: "blob length",
            cause: Box::new(e.into()),
        })?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max_len {
        return Err(SdkError::Evidence(format!(
            "{label} exceeds {max_len}-byte limit"
        )));
    }
    let mut buf = vec![0; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| SdkError::EvidenceSource {
            label,
            cause: Box::new(e.into()),
        })?;
    Ok(buf)
}

/// Bound each epoch individually so large histories can be read incrementally.
pub(crate) fn parse_sidecar(file: impl Read) -> Result<BTreeMap<u64, ValidatedEpoch>, SdkError> {
    let mut r = BufReader::new(file);
    let mut history: BTreeMap<u64, ValidatedEpoch> = BTreeMap::new();
    while !r.fill_buf()?.is_empty() {
        let policy = PolicyRecord::decode_exact(&read_blob(&mut r, 4096, "sidecar.policy")?)?;
        let trust = TrustBundle::decode_exact(&read_blob(&mut r, 1_048_576, "sidecar.trust")?)?;
        let epoch = ValidatedEpoch::validate(policy, trust)?;
        let number = epoch.policy().epoch;
        if history
            .last_key_value()
            .is_some_and(|(&prev, _)| number <= prev)
        {
            return Err(SdkError::Evidence(
                "sidecar epochs must be strictly increasing".into(),
            ));
        }
        if history
            .last_key_value()
            .is_some_and(|(_, prev_ep)| epoch.policy().schema < prev_ep.policy().schema)
        {
            return Err(SdkError::Evidence(
                "sidecar policy schema cannot downgrade across epochs".into(),
            ));
        }
        history.insert(number, epoch);
    }
    if history.is_empty() {
        return Err(SdkError::Evidence("sidecar bundle is empty".into()));
    }
    Ok(history)
}

fn parse_canonical_jsonl(file: impl Read) -> Result<Vec<Vec<u8>>, SdkError> {
    const MAX_JSONL_LINE: usize = capgate_protocol::MAX_RECORD_BYTES * 2 + 32;

    let mut reader = BufReader::new(file);
    let mut records = Vec::new();
    loop {
        let mut raw_line = Vec::new();
        if reader
            .by_ref()
            .take(MAX_JSONL_LINE as u64 + 1)
            .read_until(b'\n', &mut raw_line)?
            == 0
        {
            break;
        }
        if raw_line.pop() != Some(b'\n') {
            return Err(SdkError::Evidence(
                "oversized or unterminated audit JSONL line".into(),
            ));
        }
        if raw_line.contains(&b'\r') {
            return Err(SdkError::Evidence(
                "CRLF forbidden in canonical JSONL (LF only)".into(),
            ));
        }
        let text = core::str::from_utf8(&raw_line)
            .map_err(|_| SdkError::Evidence("audit JSONL line not UTF-8".into()))?;
        let hex = text
            .strip_prefix("{\"record\":\"")
            .and_then(|s| s.strip_suffix("\"}"))
            .ok_or_else(|| SdkError::Evidence("invalid canonical JSONL line".into()))?;
        let rec = parse_lower_hex(hex).map_err(|e| {
            SdkError::Evidence(format!("audit JSONL line {}: {e}", records.len() + 1))
        })?;
        if rec.len() > capgate_protocol::MAX_RECORD_BYTES {
            return Err(SdkError::Evidence(
                "binary record exceeds MAX_RECORD_BYTES".into(),
            ));
        }
        records.push(rec);
    }
    if records.is_empty() {
        return Err(SdkError::Evidence("audit JSONL is empty".into()));
    }
    Ok(records)
}

/// Single epoch input for assembling an independent offline verification custody bundle.
pub struct CustodyEpochInput<'a> {
    pub policy_bytes: &'a [u8],
    pub trust_bytes: &'a [u8],
    pub valid_from: u64,
    pub valid_until: u64,
}

/// Validate one or more ordered epochs for `deployment` and return canonical `(history.bin, intervals.txt)`.
pub fn pack_trusted_history(
    deployment: &Deployment,
    epochs: &[CustodyEpochInput<'_>],
) -> Result<(Vec<u8>, String), SdkError> {
    if epochs.is_empty() {
        return Err(SdkError::InvalidInput(
            "custody history requires at least one epoch",
        ));
    }
    let mut writer = Writer::new();
    let mut intervals_txt = String::new();
    let mut prev: Option<(u64, u16, u64)> = None;
    for ep in epochs {
        let validated = validate_custody_epoch(deployment, ep, prev)?;
        let epoch_num = validated.policy().epoch;
        prev = Some((epoch_num, validated.policy().schema, ep.valid_until));
        writer.write_blob(validated.policy_bytes());
        writer.write_blob(validated.trust_bytes());
        intervals_txt.push_str(&format!(
            "{epoch_num} {} {} {}\n",
            to_hex(validated.policy_digest().as_bytes()),
            ep.valid_from,
            ep.valid_until
        ));
    }
    parse_effective_intervals(intervals_txt.as_bytes()).map_err(SdkError::Evidence)?;
    Ok((writer.into_bytes(), intervals_txt))
}

fn validate_custody_epoch(
    deployment: &Deployment,
    ep: &CustodyEpochInput<'_>,
    prev: Option<(u64, u16, u64)>,
) -> Result<ValidatedEpoch, SdkError> {
    if ep.valid_from >= ep.valid_until {
        return Err(SdkError::InvalidInput(
            "custody interval requires valid_from < valid_until",
        ));
    }
    let policy = PolicyRecord::decode_exact(ep.policy_bytes)?;
    if &policy.deployment != deployment {
        return Err(SdkError::InvalidInput(
            "policy deployment does not match custody deployment",
        ));
    }
    let trust = TrustBundle::decode_exact(ep.trust_bytes)?;
    let validated = ValidatedEpoch::validate(policy, trust)?;
    if let Some((prev_epoch, prev_schema, prev_until)) = prev {
        if validated.policy().epoch <= prev_epoch {
            return Err(SdkError::InvalidInput(
                "custody epochs must be strictly increasing",
            ));
        }
        if validated.policy().schema < prev_schema {
            return Err(SdkError::InvalidInput(
                "custody policy schema cannot downgrade across epochs",
            ));
        }
        if ep.valid_from < prev_until {
            return Err(SdkError::InvalidInput(
                "custody effective intervals must not overlap",
            ));
        }
    }
    Ok(validated)
}

/// Create a fresh, private (`0700`) custody directory containing `deployment`, `history.bin`,
/// `intervals.txt`, and an optional independently copied `anchor` (`nlink == 1`, `0600`) ready
/// for `verify-receipt`, `audit explain --trust`, and `policy suggest/simulate --trust`.
pub fn init_custody_dir(
    deployment: &Deployment,
    epochs: &[CustodyEpochInput<'_>],
    anchor_path: Option<&Path>,
    out_dir: &Path,
) -> Result<(), SdkError> {
    let (history_bytes, intervals_txt) = pack_trusted_history(deployment, epochs)?;
    let anchor_canonical = match anchor_path {
        Some(path) => {
            let file = open_regular(path)?;
            let raw = read_bounded(file, 256)?;
            let (idx, hash) = capgate_protocol::parse_checkpoint_anchor(&raw)?;
            Some(format!("{idx} {}\n", to_hex(&hash)).into_bytes())
        }
        None => None,
    };
    let deployment_txt = format!(
        "{} {}\n",
        deployment.audience.as_str(),
        to_hex(deployment.workspace.as_bytes())
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(out_dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(out_dir)?;
    }

    let write_all = || -> Result<(), SdkError> {
        write_private_custody_file(&out_dir.join("deployment"), deployment_txt.as_bytes())?;
        write_private_custody_file(&out_dir.join("history.bin"), &history_bytes)?;
        write_private_custody_file(&out_dir.join("intervals.txt"), intervals_txt.as_bytes())?;
        if let Some(ref anchor_bytes) = anchor_canonical {
            write_private_custody_file(&out_dir.join("anchor"), anchor_bytes)?;
        }
        #[cfg(unix)]
        if let Ok(dir_fd) = std::fs::File::open(out_dir) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    };

    if let Err(err) = write_all() {
        let _ = std::fs::remove_dir_all(out_dir);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn write_private_custody_file(path: &Path, bytes: &[u8]) -> Result<(), SdkError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

type ManifestHashes = (Option<[u8; 64]>, Option<[u8; 64]>);

fn load_strict_release_manifest(
    release_manifest: Option<(&Path, &Path)>,
) -> Result<
    (
        Option<capgate_crypto::VerifiedReleaseManifest>,
        ManifestHashes,
    ),
    SdkError,
> {
    let Some((manifest_path, publisher_key_path)) = release_manifest else {
        return Ok((None, (None, None)));
    };
    let manifest_bytes = read_input(manifest_path).map_err(|cause| SdkError::EvidenceSource {
        label: "release_manifest",
        cause: Box::new(cause),
    })?;
    let publisher_key_bytes =
        read_input(publisher_key_path).map_err(|cause| SdkError::EvidenceSource {
            label: "publisher_key",
            cause: Box::new(cause),
        })?;
    let publisher_key = decode_exact_public_key(&publisher_key_bytes)?;
    let verified = capgate_crypto::verify_release_manifest(&manifest_bytes, &publisher_key)?;
    Ok((
        Some(verified),
        (
            Some(Sha512::digest(&manifest_bytes).into()),
            Some(Sha512::digest(&publisher_key_bytes).into()),
        ),
    ))
}

fn decode_exact_public_key(bytes: &[u8]) -> Result<capgate_protocol::EncodedKey, SdkError> {
    let mut r = capgate_protocol::Reader::new(bytes);
    let key =
        capgate_protocol::EncodedKey::decode(&mut r).map_err(|e| SdkError::EvidenceSource {
            label: "publisher_key",
            cause: Box::new(SdkError::Protocol(e)),
        })?;
    r.finish().map_err(|e| SdkError::EvidenceSource {
        label: "publisher_key",
        cause: Box::new(SdkError::Protocol(e)),
    })?;
    Ok(key)
}

/// Untrusted records and sidecar, paired with separately supplied trust inputs.
pub struct ReceiptBundle<'a> {
    pub jsonl: &'a Path,
    pub sidecar: &'a Path,
    pub trusted_history: &'a Path,
    pub effective_intervals: &'a Path,
    pub anchor: Option<&'a Path>,
}

#[derive(Default, Clone, Copy)]
pub struct VerificationRequirements {
    pub strict_verdict: bool,
    pub require_anchor: bool,
    pub require_final_anchor: bool,
}

impl ReceiptBundle<'_> {
    pub fn verify(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
    ) -> Result<AuditVerificationReport, SdkError> {
        self.verify_with_cost_verifiers(deployment, requirements, BTreeMap::new())
    }

    /// Replay and verify the log while additionally enforcing deterministic domain-adapter cost
    /// schedules via [`AdapterCostVerifier`] callbacks for `namespace_id >= 2` (Spec 0019 §2.C).
    pub fn verify_with_cost_verifiers(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
    ) -> Result<AuditVerificationReport, SdkError> {
        self.verify_with_release_manifest(deployment, requirements, None, adapter_cost_verifiers)
    }

    /// Replay and verify the log while enforcing deterministic domain-adapter cost callbacks AND
    /// supplied post-state `effect_digest` payloads (`Spec 0019`, `Spec 0024 §3.2.5`).
    pub fn verify_with_effects_and_cost_verifiers(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        supplied_effects: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
        adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
    ) -> Result<AuditVerificationReport, SdkError> {
        let verified = self
            .verify_inputs_full(
                deployment,
                requirements,
                ExtraVerifyInputs {
                    witness_proof: None,
                    release_manifest: None,
                    supplied_outputs: BTreeMap::new(),
                    supplied_effects,
                    adapter_cost_verifiers,
                },
            )
            .map_err(|error| match error {
                SdkError::Replay { cause, .. } => SdkError::Crypto(cause),
                other => other,
            })?;
        Ok(verified.report)
    }

    /// Replay and verify the log with an optional `(release_manifest_path, publisher_key_path)` pair
    /// for `--strict-verdict` Rattle ELF qualification (`Spec 0020 §3.3`).
    pub fn verify_with_release_manifest(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        release_manifest: Option<(&Path, &Path)>,
        adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
    ) -> Result<AuditVerificationReport, SdkError> {
        self.verify_with_witness_and_release_manifest(
            deployment,
            requirements,
            None,
            release_manifest,
            adapter_cost_verifiers,
        )
    }

    /// Replay and verify the log with an optional RFC 9162 `(witness_proof_path, witness_key_path)`
    /// external checkpoint anchor and optional `(release_manifest_path, publisher_key_path)`.
    pub fn verify_with_witness_and_release_manifest(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        witness_proof: Option<(&Path, &Path)>,
        release_manifest: Option<(&Path, &Path)>,
        adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
    ) -> Result<AuditVerificationReport, SdkError> {
        Ok(self
            .verify_inputs_full(
                deployment,
                requirements,
                ExtraVerifyInputs {
                    witness_proof,
                    release_manifest,
                    supplied_outputs: BTreeMap::new(),
                    supplied_effects: BTreeMap::new(),
                    adapter_cost_verifiers,
                },
            )
            .map_err(|error| match error {
                SdkError::Replay { cause, .. } => SdkError::Crypto(cause),
                other => other,
            })?
            .report)
    }

    pub(crate) fn verify_inputs_with_release_manifest(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        release_manifest: Option<(&Path, &Path)>,
        supplied_outputs: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
        supplied_effects: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
    ) -> Result<VerifiedInputs, SdkError> {
        self.verify_inputs_full(
            deployment,
            requirements,
            ExtraVerifyInputs {
                witness_proof: None,
                release_manifest,
                supplied_outputs,
                supplied_effects,
                adapter_cost_verifiers: BTreeMap::new(),
            },
        )
    }

    pub(crate) fn verify_inputs_with_external_proofs(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        external_proofs: ExternalProofPaths<'_>,
        supplied_outputs: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
        supplied_effects: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
    ) -> Result<VerifiedInputs, SdkError> {
        self.verify_inputs_full(
            deployment,
            requirements,
            ExtraVerifyInputs {
                witness_proof: external_proofs.0,
                release_manifest: external_proofs.1,
                supplied_outputs,
                supplied_effects,
                adapter_cost_verifiers: BTreeMap::new(),
            },
        )
    }

    fn verify_inputs_full(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        extra: ExtraVerifyInputs<'_>,
    ) -> Result<VerifiedInputs, SdkError> {
        let core = self.read_core_sources()?;
        let outputs = hash_supplied_map(&extra.supplied_outputs);
        let effects = hash_supplied_map(&extra.supplied_effects);
        let (strict_manifest, manifest_hashes) =
            load_strict_release_manifest(extra.release_manifest)?;
        let executable_verified = requirements.strict_verdict && strict_manifest.is_some();
        let mut opts = VerifyOptions {
            strict_verdict: requirements.strict_verdict,
            strict_manifest,
            require_anchor: requirements.require_anchor,
            require_final_anchor: requirements.require_final_anchor,
            effective_intervals: Some(core.intervals),
            supplied_outputs: extra.supplied_outputs,
            supplied_effects: extra.supplied_effects,
            adapter_cost_verifiers: extra.adapter_cost_verifiers,
            ..Default::default()
        };
        let anchor = load_independent_anchor(self.anchor, &mut opts)?;
        let witness_hashes = load_witness_anchor(
            extra.witness_proof,
            deployment,
            &core.trusted_hist,
            &mut opts,
        )?;
        let report = replay_with_location(&core.records, deployment, &core.trusted_hist, &opts)
            .map_err(|failure| match failure.record {
                Some(record) => SdkError::Replay {
                    record,
                    cause: failure.cause,
                },
                None => SdkError::Crypto(failure.cause),
            })?;
        let fingerprints = build_verified_fingerprints(
            (core.journal, core.sidecar, core.history, anchor),
            witness_hashes,
            manifest_hashes,
            (outputs, effects),
            deployment,
            &core.windows,
        );
        Ok(VerifiedInputs {
            report,
            entries: core
                .records
                .into_iter()
                .map(JournalEntry::Verbatim)
                .collect(),
            fingerprints,
            executable_verified,
            redacted: None,
        })
    }

    /// Verify a redacted audit bundle (`Spec 0027 §3.1`) paired with an `omission-manifest.json`.
    pub fn verify_redacted_with_external_proofs(
        &self,
        omission_manifest: &Path,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        external_proofs: ExternalProofPaths<'_>,
        adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
    ) -> Result<RedactedVerificationReport, SdkError> {
        let verified = self.verify_redacted_inputs_full(
            omission_manifest,
            deployment,
            requirements,
            ExtraVerifyInputs {
                witness_proof: external_proofs.0,
                release_manifest: external_proofs.1,
                supplied_outputs: BTreeMap::new(),
                supplied_effects: BTreeMap::new(),
                adapter_cost_verifiers,
            },
        )?;
        let meta = verified.redacted.ok_or(SdkError::InvalidInput(
            "missing redacted verification metadata",
        ))?;
        Ok(RedactedVerificationReport {
            report: verified.report,
            derived_redacted_report: true,
            disclosed_actions_replayed: meta.disclosed_actions_replayed,
            withheld_actions_commitment_checked: meta.withheld_actions_commitment_checked,
            withheld_outputs_count: meta.withheld_outputs_count,
            withheld_verifications: meta.withheld_verifications,
            manifest_sha512: meta.manifest_sha512,
        })
    }

    pub(crate) fn verify_redacted_inputs_with_external_proofs(
        &self,
        omission_manifest: &Path,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        external_proofs: ExternalProofPaths<'_>,
        supplied_outputs: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
        supplied_effects: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
    ) -> Result<VerifiedInputs, SdkError> {
        self.verify_redacted_inputs_full(
            omission_manifest,
            deployment,
            requirements,
            ExtraVerifyInputs {
                witness_proof: external_proofs.0,
                release_manifest: external_proofs.1,
                supplied_outputs,
                supplied_effects,
                adapter_cost_verifiers: BTreeMap::new(),
            },
        )
    }

    fn verify_redacted_inputs_full(
        &self,
        omission_manifest: &Path,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        extra: ExtraVerifyInputs<'_>,
    ) -> Result<VerifiedInputs, SdkError> {
        let src = self.read_redacted_core_sources(omission_manifest)?;
        let outputs = hash_supplied_map(&extra.supplied_outputs);
        let effects = hash_supplied_map(&extra.supplied_effects);
        let (strict_manifest, manifest_hashes) =
            load_strict_release_manifest(extra.release_manifest)?;
        let executable_verified = requirements.strict_verdict && strict_manifest.is_some();
        let mut opts = VerifyOptions {
            strict_verdict: requirements.strict_verdict,
            strict_manifest,
            require_anchor: requirements.require_anchor,
            require_final_anchor: requirements.require_final_anchor,
            effective_intervals: Some(src.intervals),
            supplied_outputs: extra.supplied_outputs,
            supplied_effects: extra.supplied_effects,
            adapter_cost_verifiers: extra.adapter_cost_verifiers,
            ..Default::default()
        };
        let anchor = load_independent_anchor(self.anchor, &mut opts)?;
        let witness_hashes = load_witness_anchor(
            extra.witness_proof,
            deployment,
            &src.trusted_hist,
            &mut opts,
        )?;
        let redacted_report = verify_redacted_log_from_genesis(
            &src.entries,
            &src.manifest,
            deployment,
            &src.trusted_hist,
            &opts,
        )?;
        let mut fingerprints = build_verified_fingerprints(
            (src.journal, src.sidecar, src.history, anchor),
            witness_hashes,
            manifest_hashes,
            (outputs, effects),
            deployment,
            &src.windows,
        );
        fingerprints.omission_manifest = Some(src.manifest_hash);
        Ok(finish_redacted_verified_inputs(
            src.entries,
            src.manifest,
            redacted_report,
            fingerprints,
            executable_verified,
        ))
    }

    fn read_redacted_core_sources(
        &self,
        omission_manifest: &Path,
    ) -> Result<RedactedCoreSources, SdkError> {
        let jsonl_raw = read_input(self.jsonl).map_err(|cause| SdkError::EvidenceSource {
            label: "audit.jsonl",
            cause: Box::new(cause),
        })?;
        let journal: [u8; 64] = Sha512::digest(&jsonl_raw).into();
        let entries = parse_journal_entries(&jsonl_raw, true)?;
        let manifest_raw =
            read_input(omission_manifest).map_err(|cause| SdkError::EvidenceSource {
                label: "omission-manifest.json",
                cause: Box::new(cause),
            })?;
        let manifest_hash: [u8; 64] = Sha512::digest(&manifest_raw).into();
        let manifest = OmissionManifest::from_json_bytes(&manifest_raw)?;
        let (sidecar_hist, sidecar) =
            read_source("sidecar.bin", self.sidecar, |file| parse_sidecar(file))?;
        let (trusted_hist, history) = read_source("history.bin", self.trusted_history, |file| {
            parse_sidecar(file)
        })?;
        let windows =
            read_input(self.effective_intervals).map_err(|cause| SdkError::EvidenceSource {
                label: "intervals.txt",
                cause: Box::new(cause),
            })?;
        let intervals = parse_effective_intervals(&windows).map_err(SdkError::Evidence)?;
        verify_redacted_sidecar_against_trusted_history(&entries, &sidecar_hist, &trusted_hist)?;
        Ok(RedactedCoreSources {
            entries,
            manifest,
            manifest_hash,
            trusted_hist,
            windows,
            intervals,
            journal,
            sidecar,
            history,
        })
    }

    fn read_core_sources(&self) -> Result<CoreSources, SdkError> {
        let (records, journal) = read_source("audit.jsonl", self.jsonl, |file| {
            parse_canonical_jsonl(file)
        })?;
        let (sidecar_hist, sidecar) =
            read_source("sidecar.bin", self.sidecar, |file| parse_sidecar(file))?;
        let (trusted_hist, history) = read_source("history.bin", self.trusted_history, |file| {
            parse_sidecar(file)
        })?;
        let windows =
            read_input(self.effective_intervals).map_err(|cause| SdkError::EvidenceSource {
                label: "intervals.txt",
                cause: Box::new(cause),
            })?;
        let intervals = parse_effective_intervals(&windows).map_err(SdkError::Evidence)?;
        verify_sidecar_against_trusted_history(&records, &sidecar_hist, &trusted_hist)?;
        Ok(CoreSources {
            records,
            trusted_hist,
            windows,
            intervals,
            journal,
            sidecar,
            history,
        })
    }
}

struct ExtraVerifyInputs<'a> {
    witness_proof: Option<(&'a Path, &'a Path)>,
    release_manifest: Option<(&'a Path, &'a Path)>,
    supplied_outputs: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
    supplied_effects: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
    adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
}

struct CoreSources {
    records: Vec<Vec<u8>>,
    trusted_hist: BTreeMap<u64, ValidatedEpoch>,
    windows: Vec<u8>,
    intervals: Vec<capgate_crypto::EpochInterval>,
    journal: [u8; 64],
    sidecar: [u8; 64],
    history: [u8; 64],
}

struct RedactedCoreSources {
    entries: Vec<JournalEntry>,
    manifest: OmissionManifest,
    manifest_hash: [u8; 64],
    trusted_hist: BTreeMap<u64, ValidatedEpoch>,
    windows: Vec<u8>,
    intervals: Vec<capgate_crypto::EpochInterval>,
    journal: [u8; 64],
    sidecar: [u8; 64],
    history: [u8; 64],
}

fn finish_redacted_verified_inputs(
    entries: Vec<JournalEntry>,
    manifest: OmissionManifest,
    redacted_report: RedactedVerificationReport,
    fingerprints: Fingerprints,
    executable_verified: bool,
) -> VerifiedInputs {
    VerifiedInputs {
        report: redacted_report.report,
        entries,
        fingerprints,
        executable_verified,
        redacted: Some(RedactedAuditMeta {
            manifest,
            disclosed_actions_replayed: redacted_report.disclosed_actions_replayed,
            withheld_actions_commitment_checked: redacted_report
                .withheld_actions_commitment_checked,
            withheld_outputs_count: redacted_report.withheld_outputs_count,
            withheld_verifications: redacted_report.withheld_verifications,
            manifest_sha512: redacted_report.manifest_sha512,
        }),
    }
}

fn build_verified_fingerprints(
    sources: ([u8; 64], [u8; 64], [u8; 64], Option<[u8; 64]>),
    witness_hashes: (Option<[u8; 64]>, Option<[u8; 64]>),
    manifest_hashes: (Option<[u8; 64]>, Option<[u8; 64]>),
    supplied: (
        BTreeMap<capgate_protocol::ObjectId, [u8; 64]>,
        BTreeMap<capgate_protocol::ObjectId, [u8; 64]>,
    ),
    deployment: &Deployment,
    windows: &[u8],
) -> Fingerprints {
    Fingerprints {
        journal: sources.0,
        sidecar: sources.1,
        history: sources.2,
        anchor: sources.3,
        witness_proof: witness_hashes.0,
        witness_key: witness_hashes.1,
        release_manifest: manifest_hashes.0,
        publisher_key: manifest_hashes.1,
        omission_manifest: None,
        outputs: supplied.0,
        inputs: BTreeMap::new(),
        effects: supplied.1,
        deployment: Sha512::digest(deployment.to_bytes()).into(),
        windows: Sha512::digest(windows).into(),
    }
}

fn hash_supplied_map(
    supplied: &BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
) -> BTreeMap<capgate_protocol::ObjectId, [u8; 64]> {
    supplied
        .iter()
        .map(|(&k, v)| (k, Sha512::digest(v).into()))
        .collect()
}

fn verify_redacted_sidecar_against_trusted_history(
    entries: &[JournalEntry],
    sidecar_hist: &BTreeMap<u64, ValidatedEpoch>,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), SdkError> {
    let sidecar_digests: BTreeSet<[u8; 64]> = sidecar_hist
        .values()
        .map(|ep| *ep.policy_digest().as_bytes())
        .collect();
    for (i, entry) in entries.iter().enumerate() {
        let policy_digest = match entry {
            JournalEntry::Verbatim(raw) => capgate_protocol::ParsedRecord::peek_header(raw)
                .and_then(|(_, body, _)| capgate_protocol::ParsedRecord::peek_common(&body))
                .map(|c| c.policy_digest)
                .map_err(|e| SdkError::Evidence(format!("audit.jsonl record {}: {e}", i + 1)))?,
            JournalEntry::Redacted(stub) => *stub.policy_digest(),
        };
        if !sidecar_digests.contains(&policy_digest) {
            return Err(SdkError::Evidence(format!(
                "record {}: referenced policy digest missing from sidecar",
                i + 1
            )));
        }
    }
    for (ep_num, sc_ep) in sidecar_hist {
        let tr_ep = trusted_hist.get(ep_num).ok_or_else(|| {
            SdkError::Evidence(format!(
                "sidecar epoch {ep_num} missing from trusted history"
            ))
        })?;
        if sc_ep.policy_bytes() != tr_ep.policy_bytes()
            || sc_ep.trust_bytes() != tr_ep.trust_bytes()
        {
            return Err(SdkError::HistoryMismatch { epoch: *ep_num });
        }
    }
    Ok(())
}

fn verify_sidecar_against_trusted_history(
    records: &[Vec<u8>],
    sidecar_hist: &BTreeMap<u64, ValidatedEpoch>,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), SdkError> {
    let sidecar_digests: BTreeSet<[u8; 64]> = sidecar_hist
        .values()
        .map(|ep| *ep.policy_digest().as_bytes())
        .collect();
    for (i, raw) in records.iter().enumerate() {
        let common = capgate_protocol::ParsedRecord::peek_header(raw)
            .and_then(|(_, body, _)| capgate_protocol::ParsedRecord::peek_common(&body))
            .map_err(|e| SdkError::Evidence(format!("audit.jsonl record {}: {e}", i + 1)))?;
        if !sidecar_digests.contains(&common.policy_digest) {
            return Err(SdkError::Evidence(format!(
                "record {}: referenced policy digest missing from sidecar",
                i + 1
            )));
        }
    }
    for (ep_num, sc_ep) in sidecar_hist {
        let tr_ep = trusted_hist.get(ep_num).ok_or_else(|| {
            SdkError::Evidence(format!(
                "sidecar epoch {ep_num} missing from trusted history"
            ))
        })?;
        if sc_ep.policy_bytes() != tr_ep.policy_bytes()
            || sc_ep.trust_bytes() != tr_ep.trust_bytes()
        {
            return Err(SdkError::HistoryMismatch { epoch: *ep_num });
        }
    }
    Ok(())
}

fn load_independent_anchor(
    anchor_path: Option<&Path>,
    opts: &mut VerifyOptions,
) -> Result<Option<[u8; 64]>, SdkError> {
    let Some(path) = anchor_path else {
        return Ok(None);
    };
    let file = open_regular(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.nlink() != 1 {
            return Err(SdkError::InvalidInput(
                "anchor must be independently retained",
            ));
        }
    }
    let bytes = read_bounded(file, 256)?;
    let digest = Sha512::digest(&bytes).into();
    let (idx, hash) = capgate_protocol::parse_checkpoint_anchor(&bytes)?;
    opts.expected_checkpoint_index = Some(idx);
    opts.expected_checkpoint_hash = Some(hash);
    Ok(Some(digest))
}

fn load_witness_anchor(
    witness_proof: Option<(&Path, &Path)>,
    deployment: &Deployment,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
    opts: &mut VerifyOptions,
) -> Result<OptionalDigestPair, SdkError> {
    let Some((proof_path, key_path)) = witness_proof else {
        return Ok((None, None));
    };
    let proof_bytes = read_input(proof_path).map_err(|cause| SdkError::EvidenceSource {
        label: "witness_proof",
        cause: Box::new(cause),
    })?;
    let key_bytes = read_input(key_path).map_err(|cause| SdkError::EvidenceSource {
        label: "witness_key",
        cause: Box::new(cause),
    })?;
    let witness_key = decode_exact_public_key_labeled(&key_bytes, "witness_key")?;
    enforce_witness_suite_against_history(witness_key.suite, trusted_hist)?;
    let verified = capgate_crypto::witness::verify_witness_inclusion_proof(
        &proof_bytes,
        &witness_key,
        deployment,
    )?;
    if let (Some(exp_idx), Some(exp_hash)) = (
        opts.expected_checkpoint_index,
        opts.expected_checkpoint_hash,
    ) && (exp_idx != verified.log_index() || &exp_hash != verified.head_record_hash())
    {
        return Err(SdkError::Evidence(
            "supplied --anchor disagrees with verified --witness-proof checkpoint".into(),
        ));
    }
    opts.expected_checkpoint_index = Some(verified.log_index());
    opts.expected_checkpoint_hash = Some(*verified.head_record_hash());
    Ok((
        Some(Sha512::digest(&proof_bytes).into()),
        Some(Sha512::digest(&key_bytes).into()),
    ))
}

fn enforce_witness_suite_against_history(
    witness_suite: capgate_protocol::SuiteId,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), capgate_crypto::CryptoError> {
    use capgate_protocol::{ProfileId, SuiteId};
    for ep in trusted_hist.values() {
        match ep.policy().profile {
            ProfileId::Cnsa2 => {
                if witness_suite != SuiteId::Cnsa2MlDsa87 {
                    return Err(capgate_crypto::CryptoError::SuiteRejectedByProfile(
                        witness_suite,
                    ));
                }
            }
            ProfileId::Default | ProfileId::StatelessHash => {
                if witness_suite == SuiteId::Ed25519Compat {
                    return Err(capgate_crypto::CryptoError::SuiteRejectedByProfile(
                        witness_suite,
                    ));
                }
            }
            ProfileId::Ed25519Compat => {}
        }
    }
    Ok(())
}

fn decode_exact_public_key_labeled(
    bytes: &[u8],
    label: &'static str,
) -> Result<capgate_protocol::EncodedKey, SdkError> {
    let mut r = capgate_protocol::Reader::new(bytes);
    let key =
        capgate_protocol::EncodedKey::decode(&mut r).map_err(|e| SdkError::EvidenceSource {
            label,
            cause: Box::new(SdkError::Protocol(e)),
        })?;
    r.finish().map_err(|e| SdkError::EvidenceSource {
        label,
        cause: Box::new(SdkError::Protocol(e)),
    })?;
    Ok(key)
}

// Hash exactly the bytes consumed by the parser, including framing, on the
// same open descriptor. Both parsers require EOF before returning success.
fn read_source<T>(
    label: &'static str,
    path: &Path,
    parse: impl FnOnce(&mut dyn Read) -> Result<T, SdkError>,
) -> Result<(T, [u8; 64]), SdkError> {
    struct Source(std::fs::File, Sha512);
    impl Read for Source {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(out)?;
            self.1.update(&out[..n]);
            Ok(n)
        }
    }
    let failure = |cause| SdkError::EvidenceSource {
        label,
        cause: Box::new(cause),
    };
    let file = open_regular(path).map_err(|e| failure(e.into()))?;
    let mut source = Source(file, Sha512::new());
    let value = parse(&mut source).map_err(failure)?;
    Ok((value, source.1.finalize().into()))
}

/// Summary returned by [`verify_event_stream_continuity`] over a `--events-jsonl` cursor feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventStreamVerificationReport {
    pub first_log_index: u64,
    pub last_log_index: u64,
    pub events_verified: u64,
    pub checkpoints_verified: u64,
    pub head_record_hash: [u8; 64],
    pub anchored_by_final_checkpoint: bool,
}

/// Verify hash-chain continuity, contiguous `log_index` progression, and cryptographic
/// `ReceiptSigner` checkpoint signatures across an out-of-band `--events-jsonl` stream (Spec 0017 §3).
pub fn verify_event_stream_continuity(
    events_jsonl: &str,
    expected_deployment: &Deployment,
    receipt_signer_key: &capgate_protocol::EncodedKey,
) -> Result<EventStreamVerificationReport, SdkError> {
    if events_jsonl.contains('\r') {
        return Err(SdkError::Evidence(
            "CRLF forbidden in events-jsonl stream (LF only)".into(),
        ));
    }
    if events_jsonl.is_empty() || !events_jsonl.ends_with('\n') {
        return Err(SdkError::Evidence(
            "events-jsonl stream must be non-empty and end with LF".into(),
        ));
    }
    let expected_kid = capgate_crypto::key_id(receipt_signer_key);
    let mut first_idx: Option<u64> = None;
    let mut prev_idx: Option<u64> = None;
    let mut prev_hash: Option<[u8; 64]> = None;
    let mut prev_ts: u64 = 0;
    let mut events_verified: u64 = 0;
    let mut checkpoints_verified: u64 = 0;
    let mut last_was_checkpoint = false;

    for (idx, line) in events_jsonl[..events_jsonl.len() - 1]
        .split('\n')
        .enumerate()
    {
        let line_no = idx + 1;
        let fields = parse_flat_event_json(line)
            .map_err(|msg| SdkError::Evidence(format!("events line {line_no}: {msg}")))?;
        let kind = fields
            .get("kind")
            .and_then(FlatVal::as_str)
            .ok_or_else(|| SdkError::Evidence(format!("events line {line_no}: missing kind")))?;
        if !matches!(
            kind,
            "action" | "revoke" | "dispatch" | "exec" | "reconcile" | "checkpoint"
        ) {
            return Err(SdkError::Evidence(format!(
                "events line {line_no}: unknown kind {kind:?}"
            )));
        }
        let log_index = fields
            .get("log_index")
            .and_then(FlatVal::as_u64)
            .ok_or_else(|| {
                SdkError::Evidence(format!("events line {line_no}: missing log_index"))
            })?;
        let recorded_at = fields
            .get("recorded_at")
            .and_then(FlatVal::as_u64)
            .ok_or_else(|| {
                SdkError::Evidence(format!("events line {line_no}: missing recorded_at"))
            })?;
        let rec_hash = parse_hex64_field(&fields, "record_hash", line_no)?;
        let prev_rec_hash = parse_hex64_field(&fields, "previous_record_hash", line_no)?;
        if log_index == 0 {
            return Err(SdkError::Evidence(format!(
                "events line {line_no}: log_index must be >= 1"
            )));
        }
        if recorded_at < prev_ts {
            return Err(SdkError::Evidence(format!(
                "events line {line_no}: non-monotone recorded_at"
            )));
        }
        prev_ts = recorded_at;
        check_event_chain_link(
            line_no,
            log_index,
            &prev_rec_hash,
            &mut first_idx,
            prev_idx,
            prev_hash,
        )?;
        last_was_checkpoint = kind == "checkpoint";
        if last_was_checkpoint {
            verify_checkpoint_event_frame(
                &fields,
                line_no,
                log_index,
                recorded_at,
                &rec_hash,
                &prev_rec_hash,
                expected_deployment,
                receipt_signer_key,
                &expected_kid,
            )?;
            checkpoints_verified += 1;
        }
        prev_idx = Some(log_index);
        prev_hash = Some(rec_hash);
        events_verified += 1;
    }

    Ok(EventStreamVerificationReport {
        first_log_index: first_idx.unwrap_or(0),
        last_log_index: prev_idx.unwrap_or(0),
        events_verified,
        checkpoints_verified,
        head_record_hash: prev_hash.unwrap_or([0u8; 64]),
        anchored_by_final_checkpoint: last_was_checkpoint,
    })
}

fn check_event_chain_link(
    line_no: usize,
    log_index: u64,
    prev_rec_hash: &[u8; 64],
    first_idx: &mut Option<u64>,
    prev_idx: Option<u64>,
    prev_hash: Option<[u8; 64]>,
) -> Result<(), SdkError> {
    match (prev_idx, prev_hash) {
        (None, None) => {
            if log_index == 1 && prev_rec_hash != &[0u8; 64] {
                return Err(SdkError::Evidence(
                    "events line 1: log_index 1 must have zero previous_record_hash".into(),
                ));
            }
            *first_idx = Some(log_index);
        }
        (Some(pi), Some(ph)) => {
            let expected = pi
                .checked_add(1)
                .ok_or_else(|| SdkError::Evidence("events stream log_index overflow".into()))?;
            if log_index != expected {
                return Err(SdkError::Evidence(format!(
                    "events line {line_no}: log_index gap (expected {expected}, got {log_index})"
                )));
            }
            if prev_rec_hash != &ph {
                return Err(SdkError::Evidence(format!(
                    "events line {line_no}: previous_record_hash mismatch against prior record_hash"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_checkpoint_event_frame(
    fields: &BTreeMap<String, FlatVal>,
    line_no: usize,
    log_index: u64,
    recorded_at: u64,
    rec_hash: &[u8; 64],
    prev_rec_hash: &[u8; 64],
    expected_deployment: &Deployment,
    receipt_signer_key: &capgate_protocol::EncodedKey,
    expected_kid: &[u8; 32],
) -> Result<(), SdkError> {
    use capgate_crypto::{digest_slot, verify_domain};
    use capgate_protocol::{CheckpointRecordBody, DomainId, ParsedRecord, RecordDomain};

    let record_count = fields
        .get("record_count")
        .and_then(FlatVal::as_u64)
        .ok_or_else(|| {
            SdkError::Evidence(format!(
                "events line {line_no}: checkpoint missing record_count"
            ))
        })?;
    let head_hash = parse_hex64_field(fields, "head_record_hash", line_no)?;
    let signed_hex = fields
        .get("signed_record_hex")
        .and_then(FlatVal::as_str)
        .ok_or_else(|| {
            SdkError::Evidence(format!(
                "events line {line_no}: checkpoint missing signed_record_hex"
            ))
        })?;
    let raw = parse_lower_hex(signed_hex).map_err(|e| {
        SdkError::Evidence(format!(
            "events line {line_no}: invalid checkpoint signed_record_hex: {e}"
        ))
    })?;
    let (domain, _, _) = ParsedRecord::peek_header(&raw)?;
    if domain != RecordDomain::Checkpoint {
        return Err(SdkError::Evidence(format!(
            "events line {line_no}: checkpoint signed record has wrong domain {domain:?}"
        )));
    }
    let parsed = ParsedRecord::finish_with_suite(&raw, receipt_signer_key.suite)?;
    verify_domain(
        receipt_signer_key,
        DomainId::AuditCheckpoint,
        &parsed.body,
        &parsed.signature,
    )?;
    let computed_hash =
        digest_slot(receipt_signer_key.suite, DomainId::RecordDigest, &raw).into_bytes();
    if &computed_hash != rec_hash {
        return Err(SdkError::Evidence(format!(
            "events line {line_no}: checkpoint record_hash disagrees with signed record"
        )));
    }
    let cp = CheckpointRecordBody::decode_exact(&parsed.body)?;
    if &cp.common.deployment != expected_deployment {
        return Err(SdkError::Evidence(format!(
            "events line {line_no}: checkpoint deployment mismatch"
        )));
    }
    if &cp.common.signer_kid != expected_kid {
        return Err(SdkError::Evidence(format!(
            "events line {line_no}: checkpoint signer_kid mismatch"
        )));
    }
    if cp.common.log_index != log_index
        || cp.common.recorded_at != recorded_at
        || &cp.common.previous_record_hash != prev_rec_hash
        || cp.record_count != record_count
        || cp.head_record_hash != head_hash
        || cp.record_count + 1 != log_index
        || &cp.head_record_hash != prev_rec_hash
    {
        return Err(SdkError::Evidence(format!(
            "events line {line_no}: checkpoint fields disagree with signed CheckpointRecordBody"
        )));
    }
    Ok(())
}

enum FlatVal {
    Str(String),
    U64(u64),
    Bool,
}

impl FlatVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            _ => None,
        }
    }
}

fn parse_hex64_field(
    fields: &BTreeMap<String, FlatVal>,
    key: &str,
    line_no: usize,
) -> Result<[u8; 64], SdkError> {
    let hex_str = fields
        .get(key)
        .and_then(FlatVal::as_str)
        .ok_or_else(|| SdkError::Evidence(format!("events line {line_no}: missing {key}")))?;
    let bytes = parse_lower_hex(hex_str)
        .map_err(|e| SdkError::Evidence(format!("events line {line_no}: invalid {key}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| SdkError::Evidence(format!("events line {line_no}: {key} must be 64 bytes")))
}

/// Minimal strict flat JSON object parser (`{"k":"v","n":1,"b":false}`) avoiding third-party deps.
fn parse_flat_event_json(line: &str) -> Result<BTreeMap<String, FlatVal>, String> {
    let bytes = line.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'{' || bytes[bytes.len() - 1] != b'}' {
        return Err("expected JSON object".into());
    }
    let mut pos = 1usize;
    let end = bytes.len() - 1;
    let mut map = BTreeMap::new();
    if pos == end {
        return Ok(map);
    }
    loop {
        let key = parse_json_str_at(bytes, &mut pos, end)?;
        if pos >= end || bytes[pos] != b':' {
            return Err("expected ':'".into());
        }
        pos += 1;
        if pos >= end {
            return Err("unexpected end after ':'".into());
        }
        let val = match bytes[pos] {
            b'"' => FlatVal::Str(parse_json_str_at(bytes, &mut pos, end)?),
            b't' if bytes[pos..end].starts_with(b"true") => {
                pos += 4;
                FlatVal::Bool
            }
            b'f' if bytes[pos..end].starts_with(b"false") => {
                pos += 5;
                FlatVal::Bool
            }
            c if c.is_ascii_digit() => {
                let start = pos;
                while pos < end && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                let s = core::str::from_utf8(&bytes[start..pos]).map_err(|_| "invalid digits")?;
                FlatVal::U64(s.parse::<u64>().map_err(|_| "integer overflow")?)
            }
            _ => return Err("unsupported JSON value in flat event".into()),
        };
        if map.insert(key, val).is_some() {
            return Err("duplicate key in JSON event".into());
        }
        if pos == end {
            break;
        }
        if bytes[pos] != b',' {
            return Err("expected ',' or '}'".into());
        }
        pos += 1;
    }
    Ok(map)
}

fn parse_json_str_at(bytes: &[u8], pos: &mut usize, end: usize) -> Result<String, String> {
    if *pos >= end || bytes[*pos] != b'"' {
        return Err("expected '\"'".into());
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < end {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b == b'\\' {
            *pos += 1;
            out.push(parse_json_escape(bytes, pos, end)?);
            continue;
        }
        if b < 0x20 {
            return Err("unescaped control byte in event JSON".into());
        }
        let slice = core::str::from_utf8(&bytes[*pos..end])
            .map_err(|_| "invalid UTF-8 in event JSON string".to_owned())?;
        let ch = slice
            .chars()
            .next()
            .ok_or_else(|| "unexpected empty UTF-8 slice".to_owned())?;
        *pos += ch.len_utf8();
        out.push(ch);
    }
    Err("unterminated JSON string".into())
}

fn parse_json_escape(bytes: &[u8], pos: &mut usize, end: usize) -> Result<char, String> {
    if *pos >= end {
        return Err("unterminated escape".into());
    }
    let esc = bytes[*pos];
    *pos += 1;
    match esc {
        b'"' => Ok('"'),
        b'\\' => Ok('\\'),
        b'/' => Ok('/'),
        b'b' => Ok('\u{0008}'),
        b'f' => Ok('\u{000c}'),
        b'n' => Ok('\n'),
        b'r' => Ok('\r'),
        b't' => Ok('\t'),
        b'u' => parse_json_unicode_escape(bytes, pos, end),
        _ => Err("unsupported escape in event JSON".into()),
    }
}

fn parse_json_unicode_escape(bytes: &[u8], pos: &mut usize, end: usize) -> Result<char, String> {
    let u1 = read_hex4_u16(bytes, pos, end)?;
    if (0xd800..=0xdbff).contains(&u1) {
        if *pos + 2 > end || bytes[*pos] != b'\\' || bytes[*pos + 1] != b'u' {
            return Err("unpaired high UTF-16 surrogate in event JSON".into());
        }
        *pos += 2;
        let u2 = read_hex4_u16(bytes, pos, end)?;
        if !(0xdc00..=0xdfff).contains(&u2) {
            return Err("invalid low UTF-16 surrogate in event JSON".into());
        }
        let cp = 0x1_0000 + (((u1 - 0xd800) as u32) << 10) + ((u2 - 0xdc00) as u32);
        return char::from_u32(cp).ok_or_else(|| "invalid decoded surrogate scalar".to_owned());
    }
    if (0xdc00..=0xdfff).contains(&u1) {
        return Err("unpaired low UTF-16 surrogate in event JSON".into());
    }
    char::from_u32(u1 as u32).ok_or_else(|| "invalid \\uXXXX scalar".to_owned())
}

fn read_hex4_u16(bytes: &[u8], pos: &mut usize, end: usize) -> Result<u16, String> {
    if *pos + 4 > end {
        return Err("truncated \\uXXXX escape".into());
    }
    let hex_str = core::str::from_utf8(&bytes[*pos..*pos + 4])
        .map_err(|_| "non-ASCII \\uXXXX escape".to_owned())?;
    let val =
        u16::from_str_radix(hex_str, 16).map_err(|_| "invalid hex in \\uXXXX escape".to_owned())?;
    *pos += 4;
    Ok(val)
}
