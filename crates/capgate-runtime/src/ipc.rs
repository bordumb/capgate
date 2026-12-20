//! Evaluator backend dispatch: pure Rust reference core (v0.1) and one-shot CPGE
//! subprocess supervisor for the pinned verified Rattle ELF (v0.2, Spec 0001 §4.B.1, §4.D.4).

use crate::RuntimeError;
use capgate_protocol::{BackendId, evaluate_envelope, verify_decision_response};
#[cfg(target_os = "linux")]
use capgate_protocol::{
    DECISION_BYTES, ENVELOPE_HEADER_BYTES, EnvelopeHeader, HOST_FLAGS_ENFORCED_ALL,
};
use sha2::{Digest, Sha256, Sha512};
use std::io::Read;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

#[derive(Debug, Clone)]
pub enum EvaluatorBackend {
    ReferenceRust,
    VerifiedRattleElf {
        elf_path: PathBuf,
        expected_sha256: [u8; 32],
        expected_sha512: [u8; 64],
        timeout: Duration,
    },
}

#[derive(Debug, Clone)]
pub struct BackendEvalResult {
    pub response_env: Vec<u8>,
    pub backend_id: BackendId,
    pub elf_sha256: [u8; 32],
    pub elf_sha512: [u8; 64],
    pub host_flags: u8,
}

impl EvaluatorBackend {
    /// Evaluate one CPGE request envelope and strictly validate the reply.
    /// Never falls back across backends on failure.
    pub fn evaluate(&self, request_env: &[u8]) -> Result<BackendEvalResult, RuntimeError> {
        match self {
            Self::ReferenceRust => {
                let response_env = evaluate_envelope(request_env)?;
                let _ = verify_decision_response(request_env, &response_env)?;
                Ok(BackendEvalResult {
                    response_env,
                    backend_id: BackendId::ReferenceRust,
                    elf_sha256: [0u8; 32],
                    elf_sha512: [0u8; 64],
                    host_flags: 0,
                })
            }
            Self::VerifiedRattleElf {
                elf_path,
                expected_sha256,
                expected_sha512,
                timeout,
            } => {
                let mut file = std::fs::File::open(elf_path)
                    .map_err(|e| RuntimeError::Backend(format!("open ELF: {e}")))?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)
                    .map_err(|e| RuntimeError::Backend(format!("read ELF: {e}")))?;
                let mut sha256 = [0u8; 32];
                sha256.copy_from_slice(&Sha256::digest(&bytes));
                let mut sha512 = [0u8; 64];
                sha512.copy_from_slice(&Sha512::digest(&bytes));
                if sha256 != *expected_sha256 || sha512 != *expected_sha512 {
                    return Err(RuntimeError::Backend("ELF digest pin mismatch".into()));
                }

                #[cfg(not(target_os = "linux"))]
                {
                    let _ = timeout;
                    Err(RuntimeError::Backend(
                        "verified-rattle-elf requires Linux x86-64 fexecve containment".into(),
                    ))
                }

                #[cfg(target_os = "linux")]
                {
                    // Full one-shot CPGE exchange with EOF + exit-0 checks.
                    let mut child = Command::new(elf_path)
                        .env_clear()
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                        .map_err(|e| RuntimeError::Backend(format!("spawn ELF: {e}")))?;
                    let deadline = Instant::now() + *timeout;
                    if let Some(mut stdin) = child.stdin.take() {
                        write_all_checked(&mut stdin, request_env, deadline)?;
                    }
                    let mut stdout = child
                        .stdout
                        .take()
                        .ok_or_else(|| RuntimeError::Backend("missing stdout pipe".into()))?;
                    let expected_len = ENVELOPE_HEADER_BYTES + DECISION_BYTES;
                    let mut buf = vec![0u8; expected_len + 1];
                    let mut read_total = 0usize;
                    while read_total < buf.len() {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(RuntimeError::Backend("evaluator timeout".into()));
                        }
                        match stdout.read(&mut buf[read_total..]) {
                            Ok(0) => break,
                            Ok(n) => read_total += n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                let _ = child.kill();
                                let _ = child.wait();
                                return Err(RuntimeError::Backend(format!("read reply: {e}")));
                            }
                        }
                    }
                    if read_total != expected_len {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(RuntimeError::Backend(format!(
                            "expected {expected_len} reply bytes, got {read_total}"
                        )));
                    }
                    buf.truncate(expected_len);
                    let mut hdr = [0u8; ENVELOPE_HEADER_BYTES];
                    hdr.copy_from_slice(&buf[..ENVELOPE_HEADER_BYTES]);
                    let _ = EnvelopeHeader::decode(&hdr)?;
                    let status = child
                        .wait()
                        .map_err(|e| RuntimeError::Backend(format!("wait ELF: {e}")))?;
                    if !status.success() {
                        return Err(RuntimeError::Backend(format!(
                            "evaluator exited non-zero: {status}"
                        )));
                    }
                    let _ = verify_decision_response(request_env, &buf)?;
                    Ok(BackendEvalResult {
                        response_env: buf,
                        backend_id: BackendId::VerifiedRattleElf,
                        elf_sha256: sha256,
                        elf_sha512: sha512,
                        host_flags: HOST_FLAGS_ENFORCED_ALL,
                    })
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn write_all_checked(
    mut writer: impl Write,
    data: &[u8],
    deadline: Instant,
) -> Result<(), RuntimeError> {
    let mut written = 0usize;
    while written < data.len() {
        if Instant::now() >= deadline {
            return Err(RuntimeError::Backend("write deadline exceeded".into()));
        }
        match writer.write(&data[written..]) {
            Ok(0) => return Err(RuntimeError::Backend("zero-progress write".into())),
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(RuntimeError::Backend(format!("write request: {e}"))),
        }
    }
    Ok(())
}
