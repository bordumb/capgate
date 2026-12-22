//! `UiElementBrokerAdapter` (`namespace_id = 8`) implementing `capgate_runtime::ResourceAdapter`
//! with zero modifications to core protocol, evaluator, or state crates (`Spec 0025 §3.1`).

use crate::fixture::{CasActResult, ElementMutation, FixtureApp};
use capgate_protocol::{
    AdapterCallV2, MAX_QUOTA_SLOTS, MatchMode, ProfileId, Reader, ScopeKind, TypedToolCall, Writer,
};
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError};

pub const NAMESPACE_UI_ELEMENT_BROKER: u16 = 8;
pub const OP_BIT_OBSERVE: u8 = 0;
pub const OP_BIT_FOCUS_OR_NAVIGATE: u8 = 1;
pub const OP_BIT_INPUT_TEXT: u8 = 2;
pub const OP_BIT_COMMIT_ACTION: u8 = 3;

pub const MASK_OBSERVE: u64 = 1 << OP_BIT_OBSERVE;
pub const MASK_FOCUS_OR_NAVIGATE: u64 = 1 << OP_BIT_FOCUS_OR_NAVIGATE;
pub const MASK_INPUT_TEXT: u64 = 1 << OP_BIT_INPUT_TEXT;
pub const MASK_COMMIT_ACTION: u64 = 1 << OP_BIT_COMMIT_ACTION;
pub const MASK_ROUTINE_WORKER: u64 = MASK_OBSERVE | MASK_FOCUS_OR_NAVIGATE | MASK_INPUT_TEXT;

const UI_PAYLOAD_MAGIC: &[u8; 4] = b"CUI1";
const MAX_INPUT_TEXT_BYTES: usize = 4096;

/// Validated canonical `<app_id>/<origin_or_window>/<element_role>/<element_slug>` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUiPath {
    pub app_id: String,
    pub origin_or_window: String,
    pub role: String,
    pub slug: String,
}

/// Strictly parsed `AdapterCallV2` payload for `namespace_id = 8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiCallPayload {
    Observe,
    FocusOrNavigate { destination: String },
    InputText { element_id: u32, text: String },
    CommitAction { element_id: u32, action: String },
}

impl UiCallPayload {
    pub fn op_bit(&self) -> u8 {
        match self {
            Self::Observe => OP_BIT_OBSERVE,
            Self::FocusOrNavigate { .. } => OP_BIT_FOCUS_OR_NAVIGATE,
            Self::InputText { .. } => OP_BIT_INPUT_TEXT,
            Self::CommitAction { .. } => OP_BIT_COMMIT_ACTION,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(UI_PAYLOAD_MAGIC);
        w.write_u8(self.op_bit());
        match self {
            Self::Observe => {}
            Self::FocusOrNavigate { destination } => {
                w.write_blob(destination.as_bytes());
            }
            Self::InputText { element_id, text } => {
                w.write_u32(*element_id);
                w.write_blob(text.as_bytes());
            }
            Self::CommitAction { element_id, action } => {
                w.write_u32(*element_id);
                w.write_blob(action.as_bytes());
            }
        }
        w.into_bytes()
    }

    pub fn decode_exact(expected_op_bit: u8, bytes: &[u8]) -> Result<Self, RuntimeError> {
        let mut r = Reader::new(bytes);
        let magic = r.read_array::<4>().map_err(proto_err)?;
        if &magic != UI_PAYLOAD_MAGIC {
            return Err(RuntimeError::State("invalid UI payload magic".into()));
        }
        let tag = r.read_u8().map_err(proto_err)?;
        if tag != expected_op_bit {
            return Err(RuntimeError::State(
                "UI payload op_bit mismatches AdapterCallV2.op_bit".into(),
            ));
        }
        let parsed = match tag {
            OP_BIT_OBSERVE => Self::Observe,
            OP_BIT_FOCUS_OR_NAVIGATE => {
                let raw = r.read_blob(512, "destination").map_err(proto_err)?;
                let destination = parse_utf8_nonempty(raw, "destination")?;
                Self::FocusOrNavigate { destination }
            }
            OP_BIT_INPUT_TEXT => {
                let element_id = r.read_u32().map_err(proto_err)?;
                let raw = r
                    .read_blob(MAX_INPUT_TEXT_BYTES, "input_text")
                    .map_err(proto_err)?;
                let text = validate_single_line_text(raw)?;
                Self::InputText { element_id, text }
            }
            OP_BIT_COMMIT_ACTION => {
                let element_id = r.read_u32().map_err(proto_err)?;
                let raw = r.read_blob(128, "commit_action").map_err(proto_err)?;
                let action = parse_utf8_nonempty(raw, "commit action")?;
                Self::CommitAction { element_id, action }
            }
            _ => {
                return Err(RuntimeError::State(
                    "unsupported UI adapter op_bit (only 0..=3 permitted)".into(),
                ));
            }
        };
        r.finish().map_err(proto_err)?;
        Ok(parsed)
    }
}

/// Validate canonical `<app_id>/<origin_or_window>/<element_role>/<element_slug>` grammar.
pub fn parse_canonical_ui_path(raw: &str) -> Result<CanonicalUiPath, RuntimeError> {
    let parts: Vec<&str> = raw.split('/').collect();
    if parts.len() != 4 {
        return Err(RuntimeError::State(
            "UI resource path must have exactly 4 segments (<app>/<origin>/<role>/<slug>)".into(),
        ));
    }
    for seg in &parts {
        if !is_valid_segment(seg) {
            return Err(RuntimeError::State(
                "UI resource path segment must match [A-Za-z0-9._-]+ and not be . or ..".into(),
            ));
        }
    }
    Ok(CanonicalUiPath {
        app_id: parts[0].to_owned(),
        origin_or_window: parts[1].to_owned(),
        role: parts[2].to_owned(),
        slug: parts[3].to_owned(),
    })
}

/// Validate single-line plain text free of newlines and ASCII control bytes (`Spec 0025 §3.1.3`).
pub fn validate_single_line_text(raw: &[u8]) -> Result<String, RuntimeError> {
    if raw.is_empty() || raw.len() > MAX_INPUT_TEXT_BYTES {
        return Err(RuntimeError::State(
            "input_text payload length out of bounds".into(),
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| RuntimeError::State("input_text must be valid UTF-8".into()))?;
    if text
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(RuntimeError::State(
            "input_text forbids newlines and ASCII control characters".into(),
        ));
    }
    Ok(text.to_owned())
}

/// Domain-blind [`ResourceAdapter`] mediating structured Accessibility actions (`namespace_id = 8`).
pub struct UiElementBrokerAdapter {
    app: FixtureApp,
}

impl UiElementBrokerAdapter {
    pub fn new(app: FixtureApp) -> Self {
        Self { app }
    }

    fn decode_call<'a>(
        &self,
        call: &'a TypedToolCall,
    ) -> Result<(&'a AdapterCallV2, CanonicalUiPath, UiCallPayload), RuntimeError> {
        let adapter_call = call.adapter_v2().ok_or_else(|| {
            RuntimeError::State("UiElementBrokerAdapter requires AdapterCallV2".into())
        })?;
        if adapter_call.namespace_id() != NAMESPACE_UI_ELEMENT_BROKER {
            return Err(RuntimeError::State(
                "UiElementBrokerAdapter namespace mismatch".into(),
            ));
        }
        let scope = adapter_call.target();
        if scope.kind() != ScopeKind::ResourcePath || scope.match_mode() != MatchMode::Exact {
            return Err(RuntimeError::State(
                "UiElementBrokerAdapter requires Exact ScopeKind::ResourcePath".into(),
            ));
        }
        let ui_path = parse_canonical_ui_path(scope.path_str())?;
        let payload =
            UiCallPayload::decode_exact(adapter_call.op_bit(), adapter_call.adapter_body())?;
        validate_payload_matches_scope(adapter_call, scope.path_str(), &ui_path, &payload)?;
        Ok((adapter_call, ui_path, payload))
    }
}

impl ResourceAdapter for UiElementBrokerAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_UI_ELEMENT_BROKER
    }

    fn executor_id(&self) -> &str {
        "ui-element-broker-v1"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        let (_, _, payload) = self.decode_call(call)?;
        let typed_bytes = match payload {
            UiCallPayload::InputText { text, .. } => text.len() as u64,
            UiCallPayload::Observe
            | UiCallPayload::FocusOrNavigate { .. }
            | UiCallPayload::CommitAction { .. } => 0,
        };
        Ok([1, typed_bytes])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let (adapter_call, ui_path, payload) = match self.decode_call(call) {
            Ok(v) => v,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let target_path = adapter_call.target().path_str();
        match payload {
            UiCallPayload::Observe => {
                let table = self
                    .app
                    .observe_masked(&ui_path.app_id, &ui_path.origin_or_window);
                let bytes = serde_json::to_vec(&table).unwrap_or_else(|_| b"[]".to_vec());
                AdapterExecOutcome::Succeeded {
                    output: bytes,
                    effect_digest: None,
                }
            }
            UiCallPayload::FocusOrNavigate { .. } => {
                match self.app.record_focus_or_navigate(target_path) {
                    Ok(output) => AdapterExecOutcome::Succeeded {
                        output,
                        effect_digest: None,
                    },
                    Err(e) => AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::State(e)),
                }
            }
            UiCallPayload::InputText { element_id, text } => self.execute_mutating(
                idempotency_key,
                call,
                profile,
                element_id,
                target_path,
                ElementMutation::InputText(&text),
            ),
            UiCallPayload::CommitAction { element_id, .. } => self.execute_mutating(
                idempotency_key,
                call,
                profile,
                element_id,
                target_path,
                ElementMutation::CommitAction,
            ),
        }
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let _ = self.decode_call(call)?;
        match self.app.lookup_reconcile(idempotency_key) {
            Some(entry) => Ok(AdapterReconcileOutcome::Succeeded {
                output: Some(entry.descriptor),
                effect_digest: Some(entry.digest),
            }),
            None => Ok(AdapterReconcileOutcome::ConfirmedNoEffect),
        }
    }
}

impl UiElementBrokerAdapter {
    fn execute_mutating(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
        element_id: u32,
        target_path: &str,
        mutation: ElementMutation<'_>,
    ) -> AdapterExecOutcome {
        let Some(expected) = call.expected_pre_state() else {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::State(
                "mutating UI call requires expected_pre_state TOCTOU digest".into(),
            ));
        };
        match self.app.act_with_cas(
            idempotency_key,
            element_id,
            target_path,
            expected,
            profile,
            mutation,
        ) {
            CasActResult::Succeeded(entry) => AdapterExecOutcome::Succeeded {
                output: entry.descriptor,
                effect_digest: Some(entry.digest),
            },
            CasActResult::PreconditionFailed(observed) => AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest: observed,
            },
            CasActResult::DroppedAck => AdapterExecOutcome::Uncertain(RuntimeError::State(
                "accessibility client ack dropped after actuation; reconcile required".into(),
            )),
            CasActResult::Error(msg) => {
                AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::State(msg))
            }
        }
    }
}

fn validate_payload_matches_scope(
    adapter_call: &AdapterCallV2,
    target_path: &str,
    ui_path: &CanonicalUiPath,
    payload: &UiCallPayload,
) -> Result<(), RuntimeError> {
    match payload {
        UiCallPayload::Observe => Ok(()),
        UiCallPayload::FocusOrNavigate { destination } => {
            if destination != target_path {
                return Err(RuntimeError::State(
                    "FocusOrNavigate destination must exactly match authorized ResourceScope"
                        .into(),
                ));
            }
            Ok(())
        }
        UiCallPayload::InputText { .. } => {
            if adapter_call.expected_pre_state().is_none() {
                return Err(RuntimeError::State(
                    "mutating input_text call requires expected_pre_state TOCTOU digest".into(),
                ));
            }
            Ok(())
        }
        UiCallPayload::CommitAction { action, .. } => {
            if action != &ui_path.slug {
                return Err(RuntimeError::State(
                    "CommitAction action slug must exactly match authorized ResourceScope slug"
                        .into(),
                ));
            }
            if adapter_call.expected_pre_state().is_none() {
                return Err(RuntimeError::State(
                    "mutating commit_action call requires expected_pre_state TOCTOU digest".into(),
                ));
            }
            Ok(())
        }
    }
}

fn is_valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_utf8_nonempty(raw: &[u8], label: &str) -> Result<String, RuntimeError> {
    if raw.is_empty() {
        return Err(RuntimeError::State(format!("{label} must be non-empty")));
    }
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| RuntimeError::State(format!("{label} must be valid UTF-8")))
}

fn proto_err(err: capgate_protocol::ProtocolError) -> RuntimeError {
    RuntimeError::State(format!("UI adapter payload error: {err}"))
}
