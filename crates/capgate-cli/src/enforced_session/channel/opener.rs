//! Opens each connection as one signed action, authorized and recorded by the gateway.

use super::connector::OutboundConnector;
use super::endpoint::{ConnectionOpener, unix_now};
use super::grant::{ChannelGrant, NAMESPACE_OUTBOUND_CONNECTION, OP_BIT_OPEN};
use super::lifecycle::Refusal;
use capgate_protocol::{
    DecisionKind, EncodedKey, ExecOutcome, PolicyRecord, ReasonCode, ResourceScope,
};
use capgate_runtime::{ActionResult, GatewayClient};
use capgate_sdk::{build_adapter_call_v2, sign_typed_action};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) struct GatewayOpener {
    grant: ChannelGrant,
    scope: ResourceScope,
    policy: PolicyRecord,
    gateway: (PathBuf, EncodedKey),
    connector: Arc<OutboundConnector>,
}

impl GatewayOpener {
    pub fn new(
        grant: ChannelGrant,
        policy: PolicyRecord,
        gateway: (PathBuf, EncodedKey),
        connector: Arc<OutboundConnector>,
    ) -> Result<Self, String> {
        let scope = grant.target.to_scope().map_err(|e| e.to_string())?;
        Ok(Self {
            grant,
            scope,
            policy,
            gateway,
            connector,
        })
    }

    /// Submit one new action. An uncertain result is reported and never retried.
    fn submit(&self) -> Result<Vec<u8>, Refusal> {
        let now = unix_now();
        if now >= self.grant.expires_at {
            return Err(Refusal::Expired);
        }
        let key = &self.grant.leaf_key;
        let unavailable = |_| Refusal::GatewayUnavailable;
        let mut client = GatewayClient::with_pinned_policy(
            &self.gateway.0,
            &self.gateway.1,
            key,
            self.policy.clone(),
        )
        .map_err(unavailable)?;
        let seq = client
            .next_seq(self.grant.chain.raw())
            .map_err(unavailable)?;
        let signed = build_adapter_call_v2(
            key.suite(),
            NAMESPACE_OUTBOUND_CONNECTION,
            OP_BIT_OPEN,
            self.scope,
            None,
            Vec::new(),
        )
        .and_then(|call| sign_typed_action(&self.grant.chain, key, &self.policy, seq, now, call))
        .map_err(|_| Refusal::GatewayUnavailable)?;
        let published = client.submit_action_report(&signed).map_err(unavailable)?;
        published.export.map_err(unavailable)?;
        ticket_from(published.receipt)
    }
}

impl ConnectionOpener for GatewayOpener {
    fn open(&mut self) -> Result<TcpStream, Refusal> {
        let submitted = self.submit();
        let stream = self
            .connector
            .claim(submitted.as_ref().ok().map(Vec::as_slice));
        submitted?;
        stream.ok_or(Refusal::GatewayUnavailable)
    }
}

fn ticket_from(receipt: ActionResult) -> Result<Vec<u8>, Refusal> {
    match (receipt.decision.decision, receipt.outcome, receipt.output) {
        (DecisionKind::Allow, Some(ExecOutcome::Succeeded), Some(ticket)) if !receipt.replayed => {
            Ok(ticket)
        }
        (DecisionKind::Allow, Some(ExecOutcome::NotExecuted | ExecOutcome::Failed), _) => {
            Err(Refusal::HostUnreachable)
        }
        (DecisionKind::Deny, _, _) => Err(match receipt.decision.reason {
            ReasonCode::Revoked => Refusal::Revoked,
            ReasonCode::Expired => Refusal::Expired,
            ReasonCode::QuotaExceeded => Refusal::LimitReached,
            ReasonCode::CapDenied | ReasonCode::ResourceDenied => Refusal::HostNotGranted,
            ReasonCode::Ok
            | ReasonCode::Malformed
            | ReasonCode::Replay
            | ReasonCode::NotYetValid
            | ReasonCode::Escalation
            | ReasonCode::RevocationApplied => Refusal::GatewayUnavailable,
        }),
        _ => Err(Refusal::GatewayUnavailable),
    }
}
