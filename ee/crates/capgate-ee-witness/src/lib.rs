//! Zero-payload RFC 9162 Merkle checkpoint witness grid and SLA silence / equivocation monitor
//! (`EE Spec 0005 §3.2`).

pub mod http;
pub mod service;
pub mod types;

pub use http::{WitnessGridClient, WitnessGridEndpoint, encode_alerts_report_json};
pub use service::MerkleWitnessService;
pub use types::{
    EquivocationAlertParts, MissedCheckpointAlert, MissedCheckpointAlertParts, SealedWitnessEpoch,
    SealedWitnessEpochParts, WitnessAlertsReport, WitnessEquivocationAlert, WitnessError,
    WitnessSubmitOutcome,
};
