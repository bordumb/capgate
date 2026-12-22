//! Computer-use agent integration stress test (`Spec 0025`).
//!
//! Demonstrates domain-blind composition of `capgate-protocol`, `capgate-crypto`,
//! `capgate-sdk`, and `capgate-runtime` without modifying a single line of core
//! protocol, evaluator, or state schema code.

pub mod adapter;
pub mod bridge;
pub mod fixture;

pub const UNIT_CATALOG_TOML: &str = "\
[namespace.8]
slot_0 = \"ui_actions\"
slot_1 = \"typed_utf8_bytes\"
";

pub use adapter::{
    MASK_COMMIT_ACTION, MASK_FOCUS_OR_NAVIGATE, MASK_INPUT_TEXT, MASK_OBSERVE, MASK_ROUTINE_WORKER,
    NAMESPACE_UI_ELEMENT_BROKER, OP_BIT_COMMIT_ACTION, OP_BIT_FOCUS_OR_NAVIGATE, OP_BIT_INPUT_TEXT,
    OP_BIT_OBSERVE, UiCallPayload, UiElementBrokerAdapter, parse_canonical_ui_path,
};
pub use bridge::{
    BridgeError, CapgateWireGate, GateDispatchOutcome, IsolatedDisplayProof, McpToolCall,
    MediationMode,
};
pub use fixture::{
    ElementRecord, FaultMode, FixtureApp, PostedOsEvent, UnmediatedWireGate, WireCommand,
    WireParseError, canonical_element_descriptor_v1, element_effect_digest, parse_wire_line,
};
