//! Canonical length-delimited `CPWV` v1 wire framing for WASM requests (`Spec 0030 §3.2`).

use crate::MAX_WASM_ALLOC_BYTES;
use capgate_crypto::bundle::{BundleBytesInput, BundleRequirements};
use capgate_protocol::{CanonicalName, Deployment, ObjectId, Reader, Writer};

pub const CPWV_MAGIC: &[u8; 4] = b"CPWV";
pub const CPWV_VERSION: u16 = 1;
pub const KIND_VERIFY_BUNDLE: u8 = 1;
pub const KIND_INSPECT_CHAIN: u8 = 2;

pub const FLAG_REQUIRE_ANCHOR: u8 = 0x01;
pub const FLAG_REQUIRE_FINAL_ANCHOR: u8 = 0x02;
pub const FLAG_STRICT_VERDICT: u8 = 0x04;
pub const FLAG_REDACTED: u8 = 0x08;
pub const FLAG_REQUIRE_STRICT_READ_LOG: u8 = 0x10;
const KNOWN_VERIFY_FLAGS: u8 = FLAG_REQUIRE_ANCHOR
    | FLAG_REQUIRE_FINAL_ANCHOR
    | FLAG_STRICT_VERDICT
    | FLAG_REDACTED
    | FLAG_REQUIRE_STRICT_READ_LOG;

/// Decoded `CPWV` v1 bundle verification request.
pub struct DecodedVerifyRequest<'a> {
    pub deployment: Deployment,
    pub requirements: BundleRequirements,
    pub jsonl: &'a [u8],
    pub sidecar: &'a [u8],
    pub trusted_history: &'a [u8],
    pub effective_intervals: &'a [u8],
    pub anchor: Option<&'a [u8]>,
    pub witness_proof: Option<(&'a [u8], &'a [u8])>,
    pub release_manifest: Option<(&'a [u8], &'a [u8])>,
    pub omission_manifest: Option<&'a [u8]>,
}

impl<'a> DecodedVerifyRequest<'a> {
    pub fn as_bundle_input(&'a self) -> BundleBytesInput<'a> {
        BundleBytesInput {
            deployment: &self.deployment,
            jsonl: self.jsonl,
            sidecar: self.sidecar,
            trusted_history: self.trusted_history,
            effective_intervals: self.effective_intervals,
            anchor: self.anchor,
            witness_proof: self.witness_proof,
            release_manifest: self.release_manifest,
            omission_manifest: self.omission_manifest,
        }
    }
}

/// Decoded `CPWV` v1 delegation chain inspection request.
pub struct DecodedInspectChainRequest<'a> {
    pub now_unix_s: u64,
    pub chain_bytes: &'a [u8],
    pub policy_bytes: &'a [u8],
    pub trust_bytes: &'a [u8],
}

/// Structured framing rejection preserving a stable error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameError {
    pub code: &'static str,
    pub message: String,
}

impl FrameError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn read_header<'a>(bytes: &'a [u8], expected_kind: u8) -> Result<(Reader<'a>, u8), FrameError> {
    let mut r = Reader::new(bytes);
    let magic = r
        .read_exact(4)
        .map_err(|_| FrameError::new("invalid_frame", "truncated CPWV magic"))?;
    if magic != CPWV_MAGIC {
        return Err(FrameError::new("invalid_frame", "bad CPWV magic"));
    }
    let version = r
        .read_u16()
        .map_err(|_| FrameError::new("invalid_frame", "truncated CPWV version"))?;
    if version != CPWV_VERSION {
        return Err(FrameError::new(
            "unsupported_version",
            format!("unsupported CPWV version {version}"),
        ));
    }
    let kind = r
        .read_u8()
        .map_err(|_| FrameError::new("invalid_frame", "truncated CPWV kind"))?;
    if kind != expected_kind {
        return Err(FrameError::new(
            "invalid_frame",
            format!("unexpected CPWV kind {kind} (expected {expected_kind})"),
        ));
    }
    let flags = r
        .read_u8()
        .map_err(|_| FrameError::new("invalid_frame", "truncated CPWV flags"))?;
    Ok((r, flags))
}

fn read_opt_blob<'a>(
    r: &mut Reader<'a>,
    label: &'static str,
) -> Result<Option<&'a [u8]>, FrameError> {
    let tag = r
        .read_u8()
        .map_err(|_| FrameError::new("invalid_frame", format!("truncated {label} presence tag")))?;
    match tag {
        0 => Ok(None),
        1 => r
            .read_blob(MAX_WASM_ALLOC_BYTES, label)
            .map(Some)
            .map_err(|_| FrameError::new("invalid_frame", format!("truncated {label} blob"))),
        _ => Err(FrameError::new(
            "invalid_frame",
            format!("invalid {label} presence tag {tag}"),
        )),
    }
}

type OptBlobPair<'a> = Option<(&'a [u8], &'a [u8])>;

fn read_opt_pair<'a>(
    r: &mut Reader<'a>,
    label: &'static str,
) -> Result<OptBlobPair<'a>, FrameError> {
    let tag = r
        .read_u8()
        .map_err(|_| FrameError::new("invalid_frame", format!("truncated {label} presence tag")))?;
    match tag {
        0 => Ok(None),
        1 => {
            let a = r
                .read_blob(MAX_WASM_ALLOC_BYTES, label)
                .map_err(|_| FrameError::new("invalid_frame", format!("truncated {label}.0")))?;
            let b = r
                .read_blob(MAX_WASM_ALLOC_BYTES, label)
                .map_err(|_| FrameError::new("invalid_frame", format!("truncated {label}.1")))?;
            Ok(Some((a, b)))
        }
        _ => Err(FrameError::new(
            "invalid_frame",
            format!("invalid {label} presence tag {tag}"),
        )),
    }
}

fn read_bounded_blob<'a>(r: &mut Reader<'a>, label: &'static str) -> Result<&'a [u8], FrameError> {
    r.read_blob(MAX_WASM_ALLOC_BYTES, label)
        .map_err(|_| FrameError::new("invalid_frame", format!("truncated {label}")))
}

/// Decode a canonical `CPWV` v1 `VerifyBundle` frame, rejecting non-zero reserved bits or trailing bytes.
pub fn decode_verify_bundle_frame(bytes: &[u8]) -> Result<DecodedVerifyRequest<'_>, FrameError> {
    let (mut r, flags) = read_header(bytes, KIND_VERIFY_BUNDLE)?;
    if flags & !KNOWN_VERIFY_FLAGS != 0 {
        return Err(FrameError::new(
            "invalid_flags",
            format!("non-zero reserved CPWV verify flags: 0x{flags:02x}"),
        ));
    }
    let deployment = read_deployment(&mut r)?;
    let jsonl = read_bounded_blob(&mut r, "jsonl")?;
    let sidecar = read_bounded_blob(&mut r, "sidecar")?;
    let trusted_history = read_bounded_blob(&mut r, "trusted_history")?;
    let effective_intervals = read_bounded_blob(&mut r, "effective_intervals")?;
    let anchor = read_opt_blob(&mut r, "anchor")?;
    let witness_proof = read_opt_pair(&mut r, "witness_proof")?;
    let release_manifest = read_opt_pair(&mut r, "release_manifest")?;
    let omission_manifest = read_opt_blob(&mut r, "omission_manifest")?;
    r.finish()
        .map_err(|_| FrameError::new("invalid_frame", "trailing bytes in CPWV verify frame"))?;
    Ok(DecodedVerifyRequest {
        deployment,
        requirements: BundleRequirements {
            require_anchor: (flags & FLAG_REQUIRE_ANCHOR) != 0,
            require_final_anchor: (flags & FLAG_REQUIRE_FINAL_ANCHOR) != 0,
            strict_verdict: (flags & FLAG_STRICT_VERDICT) != 0,
            redacted: (flags & FLAG_REDACTED) != 0,
            require_strict_read_log: (flags & FLAG_REQUIRE_STRICT_READ_LOG) != 0,
        },
        jsonl,
        sidecar,
        trusted_history,
        effective_intervals,
        anchor,
        witness_proof,
        release_manifest,
        omission_manifest,
    })
}

fn read_deployment(r: &mut Reader<'_>) -> Result<Deployment, FrameError> {
    let aud_bytes = read_bounded_blob(r, "audience")?;
    let aud_str = core::str::from_utf8(aud_bytes)
        .map_err(|_| FrameError::new("invalid_frame", "audience not UTF-8"))?;
    let audience = CanonicalName::parse(aud_str)
        .map_err(|e| FrameError::new("invalid_frame", format!("invalid audience: {e}")))?;
    let ws_raw = r
        .read_array::<16>()
        .map_err(|_| FrameError::new("invalid_frame", "truncated workspace id"))?;
    let workspace = ObjectId::from_bytes(ws_raw)
        .map_err(|_| FrameError::new("invalid_frame", "workspace id must be non-zero"))?;
    Ok(Deployment {
        audience,
        workspace,
    })
}

/// Decode a canonical `CPWV` v1 `InspectChain` frame, rejecting non-zero reserved flags or trailing bytes.
pub fn decode_inspect_chain_frame(
    bytes: &[u8],
) -> Result<DecodedInspectChainRequest<'_>, FrameError> {
    let (mut r, flags) = read_header(bytes, KIND_INSPECT_CHAIN)?;
    if flags != 0 {
        return Err(FrameError::new(
            "invalid_flags",
            format!("non-zero reserved CPWV inspect flags: 0x{flags:02x}"),
        ));
    }
    let now_unix_s = r
        .read_u64()
        .map_err(|_| FrameError::new("invalid_frame", "truncated now_unix_s"))?;
    let chain_bytes = read_bounded_blob(&mut r, "chain_bytes")?;
    let policy_bytes = read_bounded_blob(&mut r, "policy_bytes")?;
    let trust_bytes = read_bounded_blob(&mut r, "trust_bytes")?;
    r.finish()
        .map_err(|_| FrameError::new("invalid_frame", "trailing bytes in CPWV inspect frame"))?;
    Ok(DecodedInspectChainRequest {
        now_unix_s,
        chain_bytes,
        policy_bytes,
        trust_bytes,
    })
}

/// Encode a `CPWV` v1 `VerifyBundle` frame (used by Rust callers and parity tests).
pub fn encode_verify_bundle_frame(input: &BundleBytesInput<'_>, flags: u8) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(CPWV_MAGIC);
    w.write_u16(CPWV_VERSION);
    w.write_u8(KIND_VERIFY_BUNDLE);
    w.write_u8(flags);
    w.write_blob(input.deployment.audience.as_str().as_bytes());
    w.write_bytes(input.deployment.workspace.as_bytes());
    w.write_blob(input.jsonl);
    w.write_blob(input.sidecar);
    w.write_blob(input.trusted_history);
    w.write_blob(input.effective_intervals);
    write_opt_blob(&mut w, input.anchor);
    write_opt_pair(&mut w, input.witness_proof);
    write_opt_pair(&mut w, input.release_manifest);
    write_opt_blob(&mut w, input.omission_manifest);
    w.into_bytes()
}

/// Encode a `CPWV` v1 `InspectChain` frame (used by Rust callers and parity tests).
pub fn encode_inspect_chain_frame(
    now_unix_s: u64,
    chain_bytes: &[u8],
    policy_bytes: &[u8],
    trust_bytes: &[u8],
    flags: u8,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(CPWV_MAGIC);
    w.write_u16(CPWV_VERSION);
    w.write_u8(KIND_INSPECT_CHAIN);
    w.write_u8(flags);
    w.write_u64(now_unix_s);
    w.write_blob(chain_bytes);
    w.write_blob(policy_bytes);
    w.write_blob(trust_bytes);
    w.into_bytes()
}

fn write_opt_blob(w: &mut Writer, opt: Option<&[u8]>) {
    match opt {
        Some(b) => {
            w.write_u8(1);
            w.write_blob(b);
        }
        None => w.write_u8(0),
    }
}

fn write_opt_pair(w: &mut Writer, opt: Option<(&[u8], &[u8])>) {
    match opt {
        Some((a, b)) => {
            w.write_u8(1);
            w.write_blob(a);
            w.write_blob(b);
        }
        None => w.write_u8(0),
    }
}
