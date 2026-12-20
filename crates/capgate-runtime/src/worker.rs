//! Bounded evaluation and evidence signing.
use super::*;
// No database or executor handles cross this boundary. A late result can only
// be discarded, never committed or dispatched by the worker.
pub(super) struct AuthJob {
    pub(super) backend: EvaluatorBackend,
    pub(super) signer: Arc<KeyPair>,
    pub(super) common: RecordCommon,
    pub(super) receipt_id: ObjectId,
    pub(super) request_kind: RequestKind,
    pub(super) evidence: Vec<u8>,
    pub(super) eval_request: Vec<u8>,
}

impl AuthJob {
    pub(super) fn run(
        self,
    ) -> Result<
        (
            DecisionFrameV1,
            Vec<u8>,
            capgate_protocol::CanonicalDigest64,
        ),
        RuntimeError,
    > {
        let result = self.backend.evaluate(&self.eval_request)?;
        let (_, dp) = decode_envelope(&result.response_env)?;
        let decision = DecisionFrameV1::decode_exact(dp)?;
        let body = AuthRecordBody {
            common: self.common,
            receipt_id: self.receipt_id,
            request_kind: self.request_kind,
            evidence: self.evidence,
            eval_request: self.eval_request,
            decision: result.response_env,
            backend: result.backend_id,
            elf_sha256: result.elf_sha256,
            elf_sha512: result.elf_sha512,
            host_flags: result.host_flags,
        }
        .to_bytes();
        let (record, hash) = sign_log_record(&self.signer, RecordDomain::Auth, &body)?;
        Ok((decision, record, hash))
    }
}

pub(super) fn run_auth_job<T: Send + 'static>(
    inflight: &mut Option<std::thread::JoinHandle<()>>,
    start: Instant,
    budget: Duration,
    job: impl FnOnce() -> Result<T, RuntimeError> + Send + 'static,
) -> Result<T, RuntimeError> {
    let timeout = || {
        RuntimeError::Backend("authorization evaluation/signing exceeded bounded deadline".into())
    };
    if start.elapsed() >= budget {
        return Err(timeout());
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    let handle = std::thread::Builder::new()
        .name("capgate-auth".into())
        .spawn(move || {
            let _ = sender.send(job());
        })
        .map_err(|e| RuntimeError::Backend(format!("start authorization worker: {e}")))?;
    match receiver.recv_timeout(budget.saturating_sub(start.elapsed())) {
        Ok(result) if start.elapsed() < budget => result,
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(RuntimeError::Backend(
            "authorization worker exited without a result".into(),
        )),
        _ => {
            *inflight = Some(handle);
            Err(timeout())
        }
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn late_auth_result_cannot_reach_the_transaction() {
        let mut inflight = None;
        let (release, blocked) = mpsc::channel();
        let result = run_auth_job(
            &mut inflight,
            Instant::now(),
            Duration::from_millis(50),
            move || {
                // A watchdog keeps a regression from hanging the test process.
                blocked.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(42)
            },
        );
        assert!(matches!(result, Err(RuntimeError::Backend(ref s)) if s.contains("deadline")));
        let worker = inflight.unwrap();
        assert!(!worker.is_finished());
        release.send(()).unwrap();
        worker.join().unwrap();
    }
}
