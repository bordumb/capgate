//! Thin (`<= 300`-LoC) streaming command and bearerless MCP PoP bridge (`Spec 0025 §3.2`).

use crate::adapter::{
    NAMESPACE_UI_ELEMENT_BROKER, UiCallPayload, parse_canonical_ui_path, validate_single_line_text,
};
use crate::fixture::{
    ElementRecord, FixtureApp, WireCommand, WireParseError, element_effect_digest, parse_wire_line,
};
use capgate_protocol::{
    DecisionKind, DelegationChain, EncodedKey, ExecOutcome, MatchMode, ObjectId, ProfileId,
    ReasonCode, ResourceScope, TypedToolCall,
};
use capgate_sdk::{
    CallerClient, IpcClientError, KeyPair, SdkError, build_adapter_call_v2, sign_typed_action,
};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedDisplayProof {
    boundary_kind: String,
    session_id: String,
}

impl IsolatedDisplayProof {
    pub fn new(boundary_kind: &str, session_id: &str) -> Result<Self, BridgeError> {
        if boundary_kind.trim().is_empty() || session_id.trim().is_empty() {
            return Err(BridgeError::InvalidIsolationProof);
        }
        Ok(Self {
            boundary_kind: boundary_kind.into(),
            session_id: session_id.into(),
        })
    }

    pub fn boundary_kind(&self) -> &str {
        &self.boundary_kind
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediationMode {
    Cooperative,
    Enforced(IsolatedDisplayProof),
}

impl MediationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cooperative => "cooperative",
            Self::Enforced(_) => "enforced",
        }
    }
}

#[derive(Debug)]
pub enum BridgeError {
    UnboundInputRefused(&'static str),
    BearerAuthForbidden,
    InvalidIsolationProof,
    Parse(WireParseError),
    MalformedCommand(String),
    UnknownElement(u32),
    Sdk(SdkError),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for BridgeError {}
impl From<SdkError> for BridgeError {
    fn from(err: SdkError) -> Self {
        Self::Sdk(err)
    }
}
impl From<WireParseError> for BridgeError {
    fn from(err: WireParseError) -> Self {
        Self::Parse(err)
    }
}

#[derive(Debug, Clone)]
pub struct McpToolCall {
    pub bearer_token: Option<String>,
    pub command_line: String,
}

#[derive(Debug, Clone)]
pub struct GateDispatchOutcome {
    pub mode: MediationMode,
    pub auth_receipt_id: ObjectId,
    pub decision: DecisionKind,
    pub reason: ReasonCode,
    pub outcome: Option<ExecOutcome>,
    pub output: Option<Vec<u8>>,
}

pub struct CapgateWireGate<'a> {
    mode: MediationMode,
    client: CallerClient<'a>,
    leaf_key: &'a KeyPair,
    chain_bytes: Vec<u8>,
    chain: DelegationChain,
    app_view: FixtureApp,
    next_seq: Option<u64>,
}

impl<'a> CapgateWireGate<'a> {
    pub fn connect(
        mode: MediationMode,
        socket_path: &Path,
        gateway_pub: &EncodedKey,
        leaf_key: &'a KeyPair,
        chain_bytes: Vec<u8>,
        app_view: FixtureApp,
    ) -> Result<Self, BridgeError> {
        let chain =
            DelegationChain::decode_exact(&chain_bytes).map_err(|e| bad_cmd(&e.to_string()))?;
        let client = CallerClient::connect(socket_path, gateway_pub, leaf_key)?;
        Ok(Self {
            mode,
            client,
            leaf_key,
            chain_bytes,
            chain,
            app_view,
            next_seq: None,
        })
    }

    pub fn mode(&self) -> &MediationMode {
        &self.mode
    }

    pub fn install_chain(&mut self, chain_bytes: Vec<u8>) -> Result<(), BridgeError> {
        self.chain =
            DelegationChain::decode_exact(&chain_bytes).map_err(|e| bad_cmd(&e.to_string()))?;
        self.chain_bytes = chain_bytes;
        self.next_seq = None;
        Ok(())
    }

    pub fn dispatch_mcp(
        &mut self,
        call: &McpToolCall,
        now: u64,
    ) -> Result<GateDispatchOutcome, BridgeError> {
        if call.bearer_token.is_some() {
            return Err(BridgeError::BearerAuthForbidden);
        }
        self.dispatch_line(&call.command_line, now)
    }

    pub fn dispatch_line(
        &mut self,
        line: &str,
        now: u64,
    ) -> Result<GateDispatchOutcome, BridgeError> {
        let cmd = parse_wire_line(line)?;
        let typed = self.translate(&cmd, self.client.policy().profile)?;
        let seq = match self.next_seq {
            Some(s) => s,
            None => self.client.next_seq(&self.chain_bytes)?,
        };
        let sub = sign_typed_action(
            &self.chain,
            self.leaf_key,
            self.client.policy(),
            seq,
            now,
            typed,
        )?;
        let receipt = match self.client.submit_action_report(&sub) {
            Ok(rep) => rep.receipt,
            Err(SdkError::Ipc(IpcClientError::ExecutionUncertain { receipt, .. })) => *receipt,
            Err(err) => {
                self.next_seq = None;
                return Err(BridgeError::Sdk(err));
            }
        };
        if receipt.decision.decision == DecisionKind::Allow {
            self.next_seq = Some(seq.saturating_add(1));
        }
        Ok(GateDispatchOutcome {
            mode: self.mode.clone(),
            auth_receipt_id: receipt.auth_receipt_id,
            decision: receipt.decision.decision,
            reason: receipt.decision.reason,
            outcome: receipt.outcome,
            output: receipt.output,
        })
    }

    pub fn stream_lines(
        &mut self,
        lines: &[&str],
        now: u64,
    ) -> Vec<Result<GateDispatchOutcome, BridgeError>> {
        let mut out = Vec::with_capacity(lines.len());
        for line in lines {
            let res = self.dispatch_line(line, now);
            let halt = matches!(
                &res,
                Ok(r) if r.reason == ReasonCode::Revoked
                    || r.outcome == Some(ExecOutcome::Unknown)
            );
            out.push(res);
            if halt {
                break;
            }
        }
        out
    }

    fn translate(
        &self,
        cmd: &WireCommand,
        profile: ProfileId,
    ) -> Result<TypedToolCall, BridgeError> {
        let (path, payload, pre) = self.build_payload(cmd, profile)?;
        let _ = parse_canonical_ui_path(&path).map_err(|e| bad_cmd(&e.to_string()))?;
        let scope = ResourceScope::parse_resource(MatchMode::Exact, &path)
            .map_err(|e| bad_cmd(&e.to_string()))?;
        build_adapter_call_v2(
            self.leaf_key.suite(),
            NAMESPACE_UI_ELEMENT_BROKER,
            payload.op_bit(),
            scope,
            pre,
            payload.encode(),
        )
        .map_err(BridgeError::Sdk)
    }

    fn build_payload(
        &self,
        cmd: &WireCommand,
        profile: ProfileId,
    ) -> Result<(String, UiCallPayload, Option<[u8; 64]>), BridgeError> {
        match cmd {
            WireCommand::RawDriveClick { .. } => {
                Err(BridgeError::UnboundInputRefused("raw pixel click"))
            }
            WireCommand::GlobalChord { .. } => {
                Err(BridgeError::UnboundInputRefused("global OS chord"))
            }
            WireCommand::UntargetedType { .. } => {
                Err(BridgeError::UnboundInputRefused("untargeted global type"))
            }
            WireCommand::ObserveFullDesktop => Ok((
                "desktop/unmasked/screen/primary".into(),
                UiCallPayload::Observe,
                None,
            )),
            WireCommand::Observe { app_id, origin } => Ok((
                format!("{app_id}/{origin}/window/surface"),
                UiCallPayload::Observe,
                None,
            )),
            WireCommand::Open { app_id, origin } => {
                let d = format!("{app_id}/{origin}/window/open");
                Ok((
                    d.clone(),
                    UiCallPayload::FocusOrNavigate { destination: d },
                    None,
                ))
            }
            WireCommand::Focus { element_id } => {
                let d = self.elem(*element_id)?.canonical_path();
                Ok((
                    d.clone(),
                    UiCallPayload::FocusOrNavigate { destination: d },
                    None,
                ))
            }
            WireCommand::TypeText { element_id, text } => {
                validate_single_line_text(text.as_bytes())
                    .map_err(|_| BridgeError::UnboundInputRefused("multiline/control"))?;
                self.build_mutating(*element_id, Some(text), profile)
            }
            WireCommand::PressElement { element_id } => {
                self.build_mutating(*element_id, None, profile)
            }
        }
    }

    fn build_mutating(
        &self,
        element_id: u32,
        text: Option<&str>,
        profile: ProfileId,
    ) -> Result<(String, UiCallPayload, Option<[u8; 64]>), BridgeError> {
        let elem = self.elem(element_id)?;
        let pre = element_effect_digest(profile, &elem);
        let payload = match text {
            Some(t) => UiCallPayload::InputText {
                element_id,
                text: t.to_owned(),
            },
            None => UiCallPayload::CommitAction {
                element_id,
                action: elem.slug.clone(),
            },
        };
        Ok((elem.canonical_path(), payload, Some(pre)))
    }

    fn elem(&self, id: u32) -> Result<ElementRecord, BridgeError> {
        self.app_view
            .element(id)
            .ok_or(BridgeError::UnknownElement(id))
    }
}

fn bad_cmd(msg: &str) -> BridgeError {
    BridgeError::MalformedCommand(msg.into())
}
