//! File-based audit verification. The supplied sidecar is evidence, never a trust root.
use crate::{
    SdkError,
    audit::{Fingerprints, Investigation},
};
use capgate_crypto::{
    AuditVerificationReport, ValidatedEpoch, VerifyOptions, replay_with_location,
};
use capgate_protocol::{Deployment, PolicyRecord, TrustBundle, parse_lower_hex};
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

fn read_blob(reader: &mut impl Read, max_len: usize, label: &str) -> Result<Vec<u8>, SdkError> {
    let mut len = [0; 4];
    reader
        .read_exact(&mut len)
        .map_err(|e| SdkError::Evidence(format!("truncated {label} length: {e}")))?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max_len {
        return Err(SdkError::Evidence(format!(
            "{label} exceeds {max_len}-byte limit"
        )));
    }
    let mut buf = vec![0; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| SdkError::Evidence(format!("truncated {label}: {e}")))?;
    Ok(buf)
}

/// Bound each epoch individually so large histories can be read incrementally.
fn parse_sidecar(file: impl Read) -> Result<BTreeMap<u64, ValidatedEpoch>, SdkError> {
    let mut r = BufReader::new(file);
    let mut history = BTreeMap::new();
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
        Ok(self
            .verify_inputs(deployment, requirements, BTreeMap::new())
            .map_err(|error| match error {
                SdkError::Replay { cause, .. } => SdkError::Crypto(cause),
                other => other,
            })?
            .report)
    }

    /// Replay the complete log before building any index or applying a query.
    /// Output bytes are supplied independently and verified against signed digests.
    pub fn investigate(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        outputs: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
    ) -> Result<Investigation, SdkError> {
        let verified = self.verify_inputs(deployment, requirements, outputs)?;
        Investigation::from_verified(deployment, verified)
    }

    fn verify_inputs(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        supplied_outputs: BTreeMap<capgate_protocol::ObjectId, Vec<u8>>,
    ) -> Result<VerifiedInputs, SdkError> {
        let (records, journal) = read_source("audit.jsonl", self.jsonl, |file| {
            parse_canonical_jsonl(file)
        })?;
        let (sidecar_hist, sidecar) =
            read_source("sidecar.bin", self.sidecar, |file| parse_sidecar(file))?;
        let (trusted_hist, history) = read_source("history.bin", self.trusted_history, |file| {
            parse_sidecar(file)
        })?;
        let windows = read_input(self.effective_intervals)
            .map_err(|e| SdkError::Evidence(format!("intervals.txt: {e}")))?;
        let intervals = parse_effective_intervals(&windows).map_err(SdkError::Evidence)?;
        // Ensure every sidecar epoch matches the independently pinned trusted history byte-for-byte.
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
        for (ep_num, sc_ep) in &sidecar_hist {
            let tr_ep = trusted_hist.get(ep_num).ok_or_else(|| {
                SdkError::Evidence(format!(
                    "sidecar epoch {ep_num} missing from trusted history"
                ))
            })?;
            if sc_ep.policy_bytes() != tr_ep.policy_bytes()
                || sc_ep.trust_bytes() != tr_ep.trust_bytes()
            {
                return Err(SdkError::Evidence(format!(
                    "sidecar epoch {ep_num} differs from independently trusted history"
                )));
            }
        }

        let outputs = supplied_outputs
            .iter()
            .map(|(&k, v)| (k, Sha512::digest(v).into()))
            .collect();
        let mut opts = VerifyOptions {
            strict_verdict: requirements.strict_verdict,
            require_anchor: requirements.require_anchor,
            require_final_anchor: requirements.require_final_anchor,
            effective_intervals: Some(intervals),
            supplied_outputs,
            ..Default::default()
        };
        let mut anchor = None;
        if let Some(path) = self.anchor {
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
            anchor = Some(Sha512::digest(&bytes).into());
            let (idx, hash) = parse_anchor(&bytes).map_err(SdkError::Evidence)?;
            opts.expected_checkpoint_index = Some(idx);
            opts.expected_checkpoint_hash = Some(hash);
        }
        let report = replay_with_location(&records, deployment, &trusted_hist, &opts).map_err(
            |failure| match failure.record {
                Some(record) => SdkError::Replay {
                    record,
                    cause: failure.cause,
                },
                None => SdkError::Crypto(failure.cause),
            },
        )?;
        Ok(VerifiedInputs {
            report,
            records,
            fingerprints: Fingerprints {
                journal,
                sidecar,
                history,
                anchor,
                outputs,
                deployment: Sha512::digest(deployment.to_bytes()).into(),
                windows: Sha512::digest(&windows).into(),
            },
        })
    }
}

fn parse_anchor(raw: &[u8]) -> Result<(u64, [u8; 64]), String> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid UTF-8 in anchor")?;
    let mut parts = text.split_whitespace();
    let idx = parts
        .next()
        .ok_or("empty anchor")?
        .parse()
        .map_err(|_| "invalid anchor index")?;
    let hash_raw =
        parse_lower_hex(parts.next().ok_or("missing anchor hash")?).map_err(|e| e.to_string())?;
    let hash: [u8; 64] = hash_raw
        .try_into()
        .map_err(|_| "anchor hash must be 64 bytes".to_string())?;
    if parts.next().is_some() {
        return Err("trailing data in anchor file".into());
    }

    Ok((idx, hash))
}

pub(crate) struct VerifiedInputs {
    pub(crate) report: AuditVerificationReport,
    pub(crate) records: Vec<Vec<u8>>,
    pub(crate) fingerprints: Fingerprints,
}

// Hash exactly the bytes consumed by the parser, including framing, on the
// same open descriptor. Both parsers require EOF before returning success.
fn read_source<T>(
    label: &str,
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
    let mut source = Source(
        open_regular(path)
            .map_err(|e| SdkError::Evidence(format!("{label}: {}", SdkError::from(e))))?,
        Sha512::new(),
    );
    let value = parse(&mut source).map_err(|e| SdkError::Evidence(format!("{label}: {e}")))?;
    Ok((value, source.1.finalize().into()))
}
