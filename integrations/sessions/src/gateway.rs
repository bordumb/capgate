//! Single-session credentials stay in the adapter, outside the client process.
mod grant;
use crate::view::{Fault, Source};
use capgate_crypto::KeyPair;
use capgate_protocol::{
    CallOperation, DecisionKind, DelegationChain, EnforcementMode, ExecOutcome, PolicyRecord,
    ReadSlice, ResourceScope, SCHEMA_VERSION_V2, TypedToolCall, decode_read_slice_output, to_hex,
};
use capgate_runtime::{GatewayClient, RuntimeError};
use capgate_sdk::{load_public_key, load_secret_key, read_input, sign_typed_action};
pub use grant::SessionGrant;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Adapter {
    leaf: KeyPair,
    chain: DelegationChain,
    endpoint: PathBuf,
    gateway: capgate_protocol::EncodedKey,
    policy: PolicyRecord,
    sequence: Sequence,
}

impl Adapter {
    pub fn open(
        directory: &Path,
        endpoint: PathBuf,
    ) -> Result<(Self, ResourceScope), Box<dyn std::error::Error>> {
        Self::connect(directory, endpoint, SessionGrant::read(directory)?)
    }
    pub fn connect(
        directory: &Path,
        endpoint: PathBuf,
        grant: SessionGrant,
    ) -> Result<(Self, ResourceScope), Box<dyn std::error::Error>> {
        let leaf = load_secret_key(&directory.join("leaf"))?;
        let last = grant.0.hops().last().ok_or("missing leaf")?.body();
        if leaf.public_key() != last.child {
            return Err("session signer mismatch".into());
        }
        let gateway = load_public_key(&directory.join("gateway.pub"))?;
        let expected = PolicyRecord::decode_exact(&read_input(&directory.join("policy"))?)?;
        let mut client = GatewayClient::connect(&endpoint, &gateway, &leaf)?;
        let next = client.next_seq(grant.0.raw())?;
        if expected.mode != EnforcementMode::Enforced
            || *client.policy() != expected
            || expected.deployment != last.deployment
        {
            return Err("session requires pinned enforced policy".into());
        }
        grant
            .active(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
            .map_err(|reason| format!("session grant denied: {reason:?}"))?;
        let scope = last.scope;
        Ok((
            Self {
                leaf,
                chain: grant.0,
                endpoint,
                gateway,
                policy: expected,
                sequence: Sequence::Ready(next),
            },
            scope,
        ))
    }
}

/// A sequence is only a proposal to the gateway. It never authorizes a read.
/// The adapter serializes actions, but another writer may win a number. In
/// that case DENY/Replay is final and the next call must resynchronize.
#[derive(Debug, PartialEq)]
enum Sequence {
    Ready(u64),
    Refresh,
    Stopped,
}

impl Sequence {
    fn begin(&mut self) -> Result<Option<u64>, Fault> {
        match *self {
            Self::Stopped => Err(Fault::Unavailable),
            Self::Refresh => Ok(None),
            Self::Ready(next) => {
                // Any error before submission leaves us needing a new query.
                *self = Self::Refresh;
                Ok(Some(next))
            }
        }
    }
    fn after(sent: u64, result: &Result<Vec<u8>, Fault>) -> Self {
        match result {
            Ok(_) => sent.checked_add(1).map_or(Self::Stopped, Self::Ready),
            Err(Fault::Uncertain) => Self::Stopped,
            Err(_) => Self::Refresh,
        }
    }
}

impl Adapter {
    fn submit_call(&mut self, call: TypedToolCall) -> Result<Vec<u8>, Fault> {
        let operation = call.operation_opt().ok_or(Fault::Denied)?;
        let next = self.sequence.begin()?;
        let mut client = GatewayClient::connect(&self.endpoint, &self.gateway, &self.leaf)
            .map_err(|_| Fault::Unavailable)?;
        let seq = match next {
            Some(next) => next,
            None => client
                .next_seq(self.chain.raw())
                .map_err(|_| Fault::Unavailable)?,
        };
        if client.policy() != &self.policy {
            return Err(Fault::Denied);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Fault::Unavailable)?
            .as_secs();
        let bytes = sign_typed_action(&self.chain, &self.leaf, &self.policy, seq, now, call)
            .map_err(|_| Fault::Denied)?;
        let report = client.submit_action_report(&bytes);
        let result = report.map_err(submission_error).and_then(|report| {
            let result = report.receipt;
            eprintln!(
                "gateway receipt={} decision={:?} reason={:?} outcome={:?} operation={operation:?} bytes={}",
                to_hex(result.auth_receipt_id.as_bytes()),
                result.decision.decision,
                result.decision.reason,
                result.outcome,
                result.output.as_ref().map_or(0, Vec::len)
            );
            if result.decision.decision == DecisionKind::Allow && result.decision.next_seq != seq {
                return Err(Fault::Uncertain);
            }
            // Even on publication failure, an uncertain outcome requires
            // reconciliation. Never deliver bytes from a failed publication.
            let output = delivery(
                result.replayed,
                result.decision.decision,
                result.outcome,
                result.output,
            )?;
            report.export.map_err(|_| Fault::Unavailable)?;
            Ok(output)
        });
        self.sequence = Sequence::after(seq, &result);
        result
    }
}

impl Source for Adapter {
    fn fetch(
        &mut self,
        operation: CallOperation,
        resource: ResourceScope,
    ) -> Result<Vec<u8>, Fault> {
        let call =
            TypedToolCall::new_with_schema(self.policy.call_schema(), operation, resource, None)
                .map_err(|_| Fault::Invalid)?;
        self.submit_call(call)
    }

    fn fetch_range(
        &mut self,
        resource: ResourceScope,
        slice: ReadSlice,
    ) -> Result<(u64, Vec<u8>), Fault> {
        if self.policy.schema >= SCHEMA_VERSION_V2 {
            let call =
                TypedToolCall::new_read_slice(resource, slice).map_err(|_| Fault::Invalid)?;
            let raw = self.submit_call(call)?;
            let (total_size, bytes) =
                decode_read_slice_output(&raw, slice, 16 << 20).map_err(|_| Fault::Invalid)?;
            return Ok((total_size, bytes.to_vec()));
        }
        let bytes = self.fetch(CallOperation::ReadFile, resource)?;
        if bytes.len() > (16 << 20) {
            return Err(Fault::Limit);
        }
        let total = bytes.len() as u64;
        let want = slice.expected_len(total);
        if want == 0 {
            return Ok((total, Vec::new()));
        }
        let start = slice.offset() as usize;
        Ok((total, bytes[start..start + want].to_vec()))
    }
}

fn submission_error(error: RuntimeError) -> Fault {
    // The report transport wraps all unconfirmed transmissions, including
    // authentication failures on the reply, with SubmissionUncertain.
    match error {
        RuntimeError::SubmissionUncertain(_) | RuntimeError::ExecutionUncertain { .. } => {
            Fault::Uncertain
        }
        _ => Fault::Unavailable,
    }
}

fn delivery(
    replayed: bool,
    decision: DecisionKind,
    outcome: Option<ExecOutcome>,
    output: Option<Vec<u8>>,
) -> Result<Vec<u8>, Fault> {
    if replayed {
        return Err(Fault::Uncertain);
    }
    match (decision, outcome, output) {
        (DecisionKind::Allow, Some(ExecOutcome::Succeeded), Some(bytes)) => Ok(bytes),
        (DecisionKind::Deny, None, None)
        | (DecisionKind::Allow, Some(ExecOutcome::NotExecuted), None) => Err(Fault::Denied),
        (DecisionKind::Allow, Some(ExecOutcome::Failed), None) => Err(Fault::ExecutionFailed),
        _ => Err(Fault::Uncertain),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sequence_hints_are_single_use_and_cannot_roll_over() {
        let mut hint = Sequence::after(7, &Ok(vec![]));
        assert_eq!(hint.begin(), Ok(Some(8)));
        assert_eq!(hint.begin(), Ok(None));
        for fault in [Fault::Denied, Fault::Unavailable, Fault::ExecutionFailed] {
            assert_eq!(Sequence::after(7, &Err(fault)).begin(), Ok(None));
        }
        for mut stopped in [
            Sequence::after(u64::MAX, &Ok(vec![])),
            Sequence::after(7, &Err(Fault::Uncertain)),
        ] {
            assert_eq!(stopped.begin(), Err(Fault::Unavailable));
            assert_eq!(stopped.begin(), Err(Fault::Unavailable));
        }
    }

    #[test]
    fn only_uncertain_submissions_require_reconciliation() {
        let failure = || RuntimeError::State("connection failed".into());
        assert_eq!(submission_error(failure()), Fault::Unavailable);
        assert_eq!(
            submission_error(RuntimeError::SubmissionUncertain(Box::new(failure()))),
            Fault::Uncertain
        );
        for outcome in [
            None,
            Some(ExecOutcome::Unknown),
            Some(ExecOutcome::TimedOut),
            Some(ExecOutcome::Succeeded),
        ] {
            assert_eq!(
                delivery(false, DecisionKind::Allow, outcome, None),
                Err(Fault::Uncertain)
            );
        }
        for (replayed, outcome) in [(true, ExecOutcome::Succeeded), (false, ExecOutcome::Failed)] {
            assert_eq!(
                delivery(replayed, DecisionKind::Allow, Some(outcome), Some(vec![1])),
                Err(Fault::Uncertain)
            );
        }
        assert_eq!(
            delivery(false, DecisionKind::Allow, Some(ExecOutcome::Failed), None),
            Err(Fault::ExecutionFailed)
        );
    }
}
