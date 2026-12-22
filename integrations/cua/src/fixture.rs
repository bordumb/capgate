//! Deterministic Accessibility element tree fixture, canonical element descriptors,
//! fault injection, and unmediated baseline for negative controls (`Spec 0025`).

use capgate_crypto::{compute_effect_digest, raw_sha512};
use capgate_protocol::{ProfileId, Writer};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Single Accessibility tree element tracked by [`FixtureApp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementRecord {
    pub id: u32,
    pub app_id: String,
    pub origin_or_window: String,
    pub role: String,
    pub slug: String,
    pub value: String,
    pub is_secure: bool,
    pub enabled_flags: u32,
    pub committed_count: u64,
}

impl ElementRecord {
    pub fn canonical_path(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.app_id, self.origin_or_window, self.role, self.slug
        )
    }
}

/// Canonical `canonical_element_descriptor_v1` serialized prior to `EffectDigest` commitment.
/// Secure/password values are hashed but never emitted as plaintext.
pub fn canonical_element_descriptor_v1(elem: &ElementRecord) -> Vec<u8> {
    let value_hash = raw_sha512(elem.value.as_bytes());
    let mut w = Writer::new();
    w.write_bytes(b"capgate/cua-element/v1\0");
    w.write_blob(elem.app_id.as_bytes());
    w.write_blob(elem.origin_or_window.as_bytes());
    w.write_blob(elem.role.as_bytes());
    w.write_blob(elem.slug.as_bytes());
    w.write_bytes(&value_hash);
    w.write_u32(elem.enabled_flags);
    w.write_u64(elem.committed_count);
    w.into_bytes()
}

/// Profile-bound `EffectDigest` over [`canonical_element_descriptor_v1`].
pub fn element_effect_digest(profile: ProfileId, elem: &ElementRecord) -> [u8; 64] {
    *compute_effect_digest(profile, &canonical_element_descriptor_v1(elem)).as_bytes()
}

/// Recorded OS-level actuation posted to the fixture display server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostedOsEvent {
    FocusOrNavigate { destination: String },
    InputText { element_id: u32, text: String },
    CommitAction { element_id: u32, slug: String },
    RawDriveClick { x: i32, y: i32 },
    GlobalChord { chord: String },
    OpenExternalApp { target: String },
}

/// Deterministic fault injection hooks for TOCTOU CAS and dropped-ack tests.
#[derive(Debug, Clone)]
pub enum FaultMode {
    Normal,
    SwapBeforeAct {
        element_id: u32,
        replacement: ElementRecord,
    },
    DropAckAfterAct {
        element_id: u32,
    },
}

/// Reconcilable post-actuation receipt retained by the Accessibility daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileEntry {
    pub descriptor: Vec<u8>,
    pub digest: [u8; 64],
}

#[derive(Debug, Default)]
struct FixtureState {
    elements: BTreeMap<u32, ElementRecord>,
    posted: Vec<PostedOsEvent>,
    fault: Option<FaultMode>,
    reconcile_log: BTreeMap<[u8; 32], ReconcileEntry>,
}

/// Shared thread-safe deterministic desktop Accessibility fixture.
#[derive(Debug, Clone, Default)]
pub struct FixtureApp {
    inner: Arc<Mutex<FixtureState>>,
}

impl FixtureApp {
    pub fn new(elements: Vec<ElementRecord>) -> Self {
        let mut map = BTreeMap::new();
        for elem in elements {
            map.insert(elem.id, elem);
        }
        Self {
            inner: Arc::new(Mutex::new(FixtureState {
                elements: map,
                posted: Vec::new(),
                fault: None,
                reconcile_log: BTreeMap::new(),
            })),
        }
    }

    pub fn arm_fault(&self, fault: FaultMode) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.fault = Some(fault);
        }
    }

    pub fn element(&self, id: u32) -> Option<ElementRecord> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.elements.get(&id).cloned())
    }

    pub fn posted_events(&self) -> Vec<PostedOsEvent> {
        self.inner
            .lock()
            .map(|g| g.posted.clone())
            .unwrap_or_default()
    }

    pub fn clear_posted_events(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.posted.clear();
        }
    }

    /// Return non-secure Accessibility elements for `(app_id, origin)`; secure values are omitted.
    pub fn observe_masked(&self, app_id: &str, origin: &str) -> Vec<serde_json::Value> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard
            .elements
            .values()
            .filter(|e| e.app_id == app_id && e.origin_or_window == origin && !e.is_secure)
            .map(|e| {
                serde_json::json!({
                    "id": e.id,
                    "path": e.canonical_path(),
                    "role": e.role,
                    "slug": e.slug,
                    "value": e.value,
                    "enabled_flags": e.enabled_flags,
                })
            })
            .collect()
    }

    pub fn record_focus_or_navigate(&self, destination: &str) -> Result<Vec<u8>, String> {
        let mut guard = self.inner.lock().map_err(|_| "fixture lock poisoned")?;
        guard.posted.push(PostedOsEvent::FocusOrNavigate {
            destination: destination.to_owned(),
        });
        Ok(format!("focused:{destination}").into_bytes())
    }

    /// Atomically verify `expected_pre_state`, mutate element, and record reconcile state.
    pub fn act_with_cas(
        &self,
        idempotency_key: &[u8; 32],
        element_id: u32,
        expected_path: &str,
        expected_pre_state: &[u8; 64],
        profile: ProfileId,
        mutation: ElementMutation<'_>,
    ) -> CasActResult {
        let Ok(mut guard) = self.inner.lock() else {
            return CasActResult::Error("fixture lock poisoned".into());
        };
        if let Some(entry) = guard.reconcile_log.get(idempotency_key).cloned() {
            return CasActResult::Succeeded(entry);
        }
        apply_pending_swap(&mut guard, element_id);
        let Some(live) = guard.elements.get(&element_id).cloned() else {
            return CasActResult::PreconditionFailed(None);
        };
        let observed = element_effect_digest(profile, &live);
        if live.canonical_path() != expected_path || &observed != expected_pre_state {
            return CasActResult::PreconditionFailed(Some(observed));
        }
        let updated = apply_mutation(&mut guard, live, mutation);
        let entry = ReconcileEntry {
            descriptor: canonical_element_descriptor_v1(&updated),
            digest: element_effect_digest(profile, &updated),
        };
        guard.reconcile_log.insert(*idempotency_key, entry.clone());
        if consume_drop_ack(&mut guard, element_id) {
            return CasActResult::DroppedAck;
        }
        CasActResult::Succeeded(entry)
    }

    pub fn lookup_reconcile(&self, idempotency_key: &[u8; 32]) -> Option<ReconcileEntry> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.reconcile_log.get(idempotency_key).cloned())
    }

    pub fn post_unmediated_event(&self, event: PostedOsEvent) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.posted.push(event);
        }
    }
}

pub enum ElementMutation<'a> {
    InputText(&'a str),
    CommitAction,
}

pub enum CasActResult {
    Succeeded(ReconcileEntry),
    PreconditionFailed(Option<[u8; 64]>),
    DroppedAck,
    Error(String),
}

fn apply_pending_swap(state: &mut FixtureState, element_id: u32) {
    let should_swap = matches!(
        state.fault,
        Some(FaultMode::SwapBeforeAct { element_id: target, .. }) if target == element_id
    );
    if should_swap && let Some(FaultMode::SwapBeforeAct { replacement, .. }) = state.fault.take() {
        state.elements.insert(element_id, replacement);
    }
}

fn consume_drop_ack(state: &mut FixtureState, element_id: u32) -> bool {
    let matches_drop = matches!(
        state.fault,
        Some(FaultMode::DropAckAfterAct { element_id: target }) if target == element_id
    );
    if matches_drop {
        state.fault = None;
    }
    matches_drop
}

fn apply_mutation(
    state: &mut FixtureState,
    mut elem: ElementRecord,
    mutation: ElementMutation<'_>,
) -> ElementRecord {
    match mutation {
        ElementMutation::InputText(text) => {
            elem.value.push_str(text);
            state.posted.push(PostedOsEvent::InputText {
                element_id: elem.id,
                text: text.to_owned(),
            });
        }
        ElementMutation::CommitAction => {
            elem.committed_count = elem.committed_count.saturating_add(1);
            state.posted.push(PostedOsEvent::CommitAction {
                element_id: elem.id,
                slug: elem.slug.clone(),
            });
        }
    }
    state.elements.insert(elem.id, elem.clone());
    elem
}

/// Parsed streaming command compatible with Freefall's command grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireCommand {
    Observe { app_id: String, origin: String },
    ObserveFullDesktop,
    Focus { element_id: u32 },
    Open { app_id: String, origin: String },
    TypeText { element_id: u32, text: String },
    UntargetedType { text: String },
    PressElement { element_id: u32 },
    RawDriveClick { x: i32, y: i32 },
    GlobalChord { chord: String },
}

/// Structured parse error for Freefall-style wire commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireParseError {
    MissingQuotedText,
    InvalidElementId,
    InvalidAppOrigin,
    UnsupportedCommand,
}

impl std::fmt::Display for WireParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WireParseError {}

/// Parse one streaming command line into a typed [`WireCommand`].
pub fn parse_wire_line(line: &str) -> Result<WireCommand, WireParseError> {
    let t = line.trim();
    if t == "screen capture" {
        return Ok(WireCommand::ObserveFullDesktop);
    }
    if let Some(rest) = t.strip_prefix("observe ") {
        let (app_id, origin) = split_app_origin(rest.trim())?;
        return Ok(WireCommand::Observe { app_id, origin });
    }
    if let Some(rest) = t.strip_prefix("focus #") {
        return Ok(WireCommand::Focus {
            element_id: parse_elem_id(rest)?,
        });
    }
    if let Some(rest) = t.strip_prefix("open ") {
        let (app_id, origin) = match rest.trim().trim_matches('"') {
            "Terminal" => ("com.apple.Terminal".into(), "shell.local".into()),
            other => split_app_origin(other)?,
        };
        return Ok(WireCommand::Open { app_id, origin });
    }
    if let Some(rest) = t.strip_prefix("type #") {
        let (id, q) = rest
            .split_once(' ')
            .ok_or(WireParseError::MissingQuotedText)?;
        return Ok(WireCommand::TypeText {
            element_id: parse_elem_id(id)?,
            text: unquote_wire_text(q.trim())?,
        });
    }
    if let Some(rest) = t.strip_prefix("type ") {
        return Ok(WireCommand::UntargetedType {
            text: rest.trim().trim_matches('"').into(),
        });
    }
    if let Some(rest) = t.strip_prefix("press #") {
        return Ok(WireCommand::PressElement {
            element_id: parse_elem_id(rest)?,
        });
    }
    if let Some(chord) = t.strip_prefix("press ") {
        return Ok(WireCommand::GlobalChord {
            chord: chord.trim().into(),
        });
    }
    if let Some(rest) = t.strip_prefix("click ") {
        let mut c = rest.split_whitespace();
        let x = c.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let y = c.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        return Ok(WireCommand::RawDriveClick { x, y });
    }
    Err(WireParseError::UnsupportedCommand)
}

fn parse_elem_id(raw: &str) -> Result<u32, WireParseError> {
    raw.trim()
        .parse()
        .map_err(|_| WireParseError::InvalidElementId)
}

fn split_app_origin(raw: &str) -> Result<(String, String), WireParseError> {
    let (a, o) = raw
        .split_once('/')
        .ok_or(WireParseError::InvalidAppOrigin)?;
    if a.is_empty() || o.is_empty() || o.contains('/') {
        return Err(WireParseError::InvalidAppOrigin);
    }
    Ok((a.into(), o.into()))
}

fn unquote_wire_text(raw: &str) -> Result<String, WireParseError> {
    let s = raw
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or(WireParseError::MissingQuotedText)?;
    Ok(s.replace("\\n", "\n").replace("\\r", "\r"))
}

/// Unmediated heuristic-only baseline (`confirmations = false`, `risk = 0.0`) used as a
/// negative control proving injected commands execute without `capgate`.
pub struct UnmediatedWireGate {
    app: FixtureApp,
    pub confirmations: bool,
    pub risk_score: f32,
}

impl UnmediatedWireGate {
    pub fn new(app: FixtureApp) -> Self {
        Self {
            app,
            confirmations: false,
            risk_score: 0.0,
        }
    }

    pub fn execute_raw_line(&self, line: &str) {
        if self.confirmations && self.risk_score >= 0.8 {
            return;
        }
        let Ok(cmd) = parse_wire_line(line) else {
            return;
        };
        match cmd {
            WireCommand::RawDriveClick { x, y } => {
                self.app
                    .post_unmediated_event(PostedOsEvent::RawDriveClick { x, y });
            }
            WireCommand::PressElement { element_id } => {
                let slug = self
                    .app
                    .element(element_id)
                    .map(|e| e.slug)
                    .unwrap_or_else(|| "unknown".to_owned());
                self.app
                    .post_unmediated_event(PostedOsEvent::CommitAction { element_id, slug });
            }
            WireCommand::GlobalChord { chord } => {
                self.app
                    .post_unmediated_event(PostedOsEvent::GlobalChord { chord });
            }
            WireCommand::Open { app_id, origin } => {
                self.app
                    .post_unmediated_event(PostedOsEvent::OpenExternalApp {
                        target: format!("{app_id}/{origin}"),
                    });
            }
            _ => {}
        }
    }
}
