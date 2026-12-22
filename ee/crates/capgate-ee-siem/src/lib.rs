//! Durable hash-linked SIEM cursor shipper and multi-deployment fleet forensic aggregator
//! (`EE Spec 0005 §3.3`).

pub mod forensics;
pub mod shipper;
pub mod types;

pub use forensics::generate_fleet_forensic_report;
pub use shipper::SiemCursorShipper;
pub use types::{
    DeploymentForensicEntry, DeploymentForensicParts, FleetForensicReport, FleetQuotaPoolEntry,
    SiemLagEntry, SiemShipReport, SiemShipReportParts, SiemSinkConfig, SiemSinkTransport,
    SiemWireFormat,
};
