//! Durable hash-linked SIEM cursor shipper and multi-deployment fleet forensic aggregator
//! (`EE Spec 0005 §3.3`).

pub mod forensics;
pub mod redaction;
pub mod redaction_policy;
pub mod shipper;
pub mod types;

pub use forensics::generate_fleet_forensic_report;
pub use redaction::{
    ComplianceExportSource, ComplianceExportSummary, ComplianceScrubber, DeploymentBundleInput,
    DeploymentRedactionReport, DisclosureFinding, evaluate_action_redaction,
    export_redacted_compliance_bundles, scan_archive_for_disclosures,
};
pub use redaction_policy::{
    DeploymentSelector, DiscloseScopeRule, RedactionPolicy, ScrubDetectorConfig,
};
pub use shipper::SiemCursorShipper;
pub use types::{
    DeploymentForensicEntry, DeploymentForensicParts, FleetForensicReport, FleetQuotaPoolEntry,
    SiemLagEntry, SiemShipReport, SiemShipReportParts, SiemSinkConfig, SiemSinkTransport,
    SiemWireFormat,
};
