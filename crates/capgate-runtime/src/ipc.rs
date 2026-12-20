//! Evaluator backend dispatch: pure Rust reference core (v0.1).
//!
//! `VerifiedRattleElf` fails closed until Stage 1 `fexecve` + seccomp + Landlock + `TracerPid`
//! containment is implemented and verified on Linux x86-64 (Spec 0001 §4.D.4).

use crate::RuntimeError;
use capgate_protocol::{BackendId, evaluate_envelope, verify_decision_response};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum EvaluatorBackend {
    ReferenceRust,
    /// Reserved for Stage 1 (v0.2); currently disabled and always fails closed.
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
            Self::VerifiedRattleElf { .. } => Err(RuntimeError::Backend(
                "verified-rattle-elf backend is disabled until Stage 1 fexecve + seccomp + Landlock + TracerPid containment is implemented (Spec 0001 §4.D.4)"
                    .into(),
            )),
        }
    }
}
