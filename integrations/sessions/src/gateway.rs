//! Single-session credentials stay in the adapter, outside the client process.
mod grant;
use crate::view::{Fault, Source};
use capgate_crypto::KeyPair;
use capgate_protocol::{
    CallOperation, DecisionKind, DelegationChain, EnforcementMode, ExecOutcome, PolicyRecord,
    ResourceScope, SCHEMA_VERSION, ToolCallRecord, to_hex,
};
use capgate_runtime::GatewayClient;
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
    stopped: bool,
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
        client.next_seq(grant.0.raw())?;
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
                stopped: false,
            },
            scope,
        ))
    }
}

impl Source for Adapter {
    fn fetch(
        &mut self,
        operation: CallOperation,
        resource: ResourceScope,
    ) -> Result<Vec<u8>, Fault> {
        if self.stopped {
            return Err(Fault::Unavailable);
        }
        // Any transport ambiguity disables this stream until operator reconciliation.
        self.stopped = true;
        let mut client = GatewayClient::connect(&self.endpoint, &self.gateway, &self.leaf)
            .map_err(|_| Fault::Unavailable)?;
        let seq = client
            .next_seq(self.chain.raw())
            .map_err(|_| Fault::Unavailable)?;
        if client.policy() != &self.policy {
            return Err(Fault::Denied);
        }
        let call = ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation,
            resource,
            content: Vec::new(),
        }
        .try_into()
        .map_err(|_| Fault::Invalid)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Fault::Unavailable)?
            .as_secs();
        let bytes = sign_typed_action(&self.chain, &self.leaf, &self.policy, seq, now, call)
            .map_err(|_| Fault::Denied)?;
        let result = client.submit_action(&bytes).map_err(|_| Fault::Uncertain)?;
        eprintln!(
            "gateway receipt={} decision={:?} outcome={:?} operation={operation:?} bytes={}",
            to_hex(result.auth_receipt_id.as_bytes()),
            result.decision.decision,
            result.outcome,
            result.output.as_ref().map_or(0, Vec::len)
        );
        if result.replayed {
            return Err(Fault::Uncertain);
        }
        match (result.decision.decision, result.outcome, result.output) {
            (DecisionKind::Allow, Some(ExecOutcome::Succeeded), Some(bytes)) => {
                self.stopped = false;
                Ok(bytes)
            }
            (DecisionKind::Deny, None, None) => {
                self.stopped = false;
                Err(Fault::Denied)
            }
            (DecisionKind::Allow, Some(ExecOutcome::NotExecuted), None) => {
                self.stopped = false;
                Err(Fault::Denied)
            }
            _ => Err(Fault::Uncertain),
        }
    }
}
