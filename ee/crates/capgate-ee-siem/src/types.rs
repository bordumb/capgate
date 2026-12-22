//! Domain models and PostgreSQL cursor schema for durable hash-linked SIEM cursor shipping and
//! multi-deployment fleet forensics (`EE Spec 0005 §3.3`).

use capgate_ee_postgres::parse_pem_or_der_certificates;
use capgate_protocol::{CanonicalName, Deployment, to_hex};
use capgate_runtime::RuntimeError;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub(crate) const SIEM_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_siem_cursors (
    deployment_bytes BYTEA NOT NULL,
    sink_id TEXT NOT NULL,
    last_acked_log_index BIGINT NOT NULL,
    last_record_hash BYTEA NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (deployment_bytes, sink_id)
);
"#;

/// Wire payload framing delivered to a downstream SIEM HTTP/HEC sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiemWireFormat {
    /// Raw LF-terminated `Spec 0017 §3` JSON cursor lines.
    Ndjson,
    /// HTTP Event Collector envelope (`{"event": <cursor_object>}\n`).
    SplunkHec,
}

/// Destination-pinned transport for [`SiemCursorShipper`].
#[derive(Clone)]
pub enum SiemSinkTransport {
    /// Loopback-pinned sidecar (`127.0.0.1:<port>` or `[::1]:<port>`).
    LoopbackHttp(SocketAddr),
    /// Verified TLS 1.3 connection pinned to an explicit CA root store and DNS `ServerName`.
    VerifiedTls {
        addr: SocketAddr,
        server_name: ServerName<'static>,
        tls_config: Arc<ClientConfig>,
    },
}

impl SiemSinkTransport {
    pub fn loopback_http(addr: SocketAddr) -> Result<Self, RuntimeError> {
        if addr.port() == 0 || !addr.ip().is_loopback() {
            return Err(RuntimeError::Conflict(
                "SiemSinkTransport::LoopbackHttp requires literal loopback SocketAddr",
            ));
        }
        Ok(Self::LoopbackHttp(addr))
    }

    pub fn verified_tls(
        addr: SocketAddr,
        server_name_dns: &str,
        ca_pem_or_der: &[u8],
    ) -> Result<Self, RuntimeError> {
        if addr.port() == 0 {
            return Err(RuntimeError::Conflict(
                "SIEM TLS sink port must be non-zero",
            ));
        }
        let server_name = ServerName::try_from(server_name_dns.to_owned())
            .map_err(|_| RuntimeError::Conflict("invalid SIEM TLS DNS server_name"))?;
        let certs = parse_pem_or_der_certificates(ca_pem_or_der)?;
        let mut roots = RootCertStore::empty();
        for cert in certs {
            roots
                .add(cert.into())
                .map_err(|_| RuntimeError::Conflict("invalid SIEM TLS CA certificate"))?;
        }
        if roots.is_empty() {
            return Err(RuntimeError::Conflict(
                "SIEM TLS sink requires at least one CA certificate",
            ));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| RuntimeError::Conflict("failed to configure TLS 1.3 SIEM client"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self::VerifiedTls {
            addr,
            server_name,
            tls_config: Arc::new(cfg),
        })
    }

    pub fn host_header_value(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::LoopbackHttp(_) => std::borrow::Cow::Borrowed("localhost"),
            Self::VerifiedTls { server_name, .. } => server_name.to_str(),
        }
    }
}

/// Validated destination configuration for [`crate::shipper::SiemCursorShipper`].
#[derive(Clone)]
pub struct SiemSinkConfig {
    sink_id: CanonicalName,
    transport: SiemSinkTransport,
    request_path: String,
    format: SiemWireFormat,
    auth_token: Option<Zeroizing<String>>,
    timeout: Duration,
}

impl SiemSinkConfig {
    pub fn new(
        sink_id: CanonicalName,
        transport: SiemSinkTransport,
        request_path: impl Into<String>,
        format: SiemWireFormat,
        auth_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        let path = request_path.into();
        if !path.starts_with('/')
            || path.len() > 256
            || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(RuntimeError::Conflict(
                "SIEM sink request_path must start with '/' and contain visible ASCII",
            ));
        }
        let tok = match auth_token {
            Some(raw) => {
                let z = Zeroizing::new(raw);
                if z.is_empty() || z.len() > 512 || z.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                    return Err(RuntimeError::Conflict("invalid SIEM sink auth token"));
                }
                Some(z)
            }
            None => None,
        };
        Ok(Self {
            sink_id,
            transport,
            request_path: path,
            format,
            auth_token: tok,
            timeout,
        })
    }

    pub fn sink_id(&self) -> &CanonicalName {
        &self.sink_id
    }
    pub fn transport(&self) -> &SiemSinkTransport {
        &self.transport
    }
    pub fn request_path(&self) -> &str {
        &self.request_path
    }
    pub const fn format(&self) -> SiemWireFormat {
        self.format
    }
    pub fn auth_token_str(&self) -> Option<&str> {
        self.auth_token.as_deref().map(String::as_str)
    }
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Summary returned after one crash-resumable `siem-ship` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiemShipReport {
    sink_id: CanonicalName,
    previous_acked_log_index: u64,
    new_acked_log_index: u64,
    records_shipped: u64,
    batches_shipped: u64,
    last_record_hash: [u8; 64],
}

pub struct SiemShipReportParts {
    pub sink_id: CanonicalName,
    pub previous_acked_log_index: u64,
    pub new_acked_log_index: u64,
    pub records_shipped: u64,
    pub batches_shipped: u64,
    pub last_record_hash: [u8; 64],
}

impl SiemShipReport {
    pub fn from_parts(p: SiemShipReportParts) -> Self {
        Self {
            sink_id: p.sink_id,
            previous_acked_log_index: p.previous_acked_log_index,
            new_acked_log_index: p.new_acked_log_index,
            records_shipped: p.records_shipped,
            batches_shipped: p.batches_shipped,
            last_record_hash: p.last_record_hash,
        }
    }

    pub fn sink_id(&self) -> &CanonicalName {
        &self.sink_id
    }
    pub const fn previous_acked_log_index(&self) -> u64 {
        self.previous_acked_log_index
    }
    pub const fn new_acked_log_index(&self) -> u64 {
        self.new_acked_log_index
    }
    pub const fn records_shipped(&self) -> u64 {
        self.records_shipped
    }
    pub const fn batches_shipped(&self) -> u64 {
        self.batches_shipped
    }
    pub const fn last_record_hash(&self) -> &[u8; 64] {
        &self.last_record_hash
    }
}

/// Quantitative quota pool utilization snapshot for one metered grant in `fleet-report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetQuotaPoolEntry {
    grant_id_hex: String,
    namespace_id: u16,
    settled: [u64; 2],
    unresolved_reserved: [u64; 2],
    released: [u64; 2],
    ceiling: [Option<u64>; 2],
}

impl FleetQuotaPoolEntry {
    pub fn new(
        grant_id_hex: String,
        namespace_id: u16,
        settled: [u64; 2],
        unresolved_reserved: [u64; 2],
        released: [u64; 2],
        ceiling: [Option<u64>; 2],
    ) -> Self {
        Self {
            grant_id_hex,
            namespace_id,
            settled,
            unresolved_reserved,
            released,
            ceiling,
        }
    }

    pub fn to_json_value(&self) -> Value {
        json!({
            "grant": self.grant_id_hex,
            "namespace_id": self.namespace_id,
            "settled": self.settled,
            "unresolved_reserved": self.unresolved_reserved,
            "released": self.released,
            "ceiling": self.ceiling,
        })
    }
}

/// SIEM sink lag entry for one `(deployment, sink_id)` cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiemLagEntry {
    sink_id: String,
    last_acked_log_index: u64,
    lag_records: u64,
}

impl SiemLagEntry {
    pub fn new(sink_id: String, last_acked_log_index: u64, lag_records: u64) -> Self {
        Self {
            sink_id,
            last_acked_log_index,
            lag_records,
        }
    }

    pub fn sink_id(&self) -> &str {
        &self.sink_id
    }
    pub const fn last_acked_log_index(&self) -> u64 {
        self.last_acked_log_index
    }
    pub const fn lag_records(&self) -> u64 {
        self.lag_records
    }

    pub fn to_json_value(&self) -> Value {
        json!({
            "sink_id": self.sink_id,
            "last_acked_log_index": self.last_acked_log_index,
            "lag_records": self.lag_records,
        })
    }
}

/// Per-deployment forensic health summary inside [`FleetForensicReport`].
#[derive(Debug, Clone)]
pub struct DeploymentForensicEntry {
    deployment: Deployment,
    verification_healthy: bool,
    verification_error: Option<String>,
    current_epoch: u64,
    epoch_versions: Vec<u64>,
    record_count: u64,
    head_record_hash: [u8; 64],
    checkpoint_required: bool,
    export_halted: bool,
    locked_unknown_attempts: u64,
    in_flight_attempts: u64,
    quota_pools: Vec<FleetQuotaPoolEntry>,
    latest_witness_epoch: Option<u64>,
    witnessed_log_index: Option<u64>,
    unwitnessed_lag_records: u64,
    equivocation_alerts: u64,
    silence_alerts: u64,
    siem_sinks: Vec<SiemLagEntry>,
}

pub struct DeploymentForensicParts {
    pub deployment: Deployment,
    pub verification_healthy: bool,
    pub verification_error: Option<String>,
    pub current_epoch: u64,
    pub epoch_versions: Vec<u64>,
    pub record_count: u64,
    pub head_record_hash: [u8; 64],
    pub checkpoint_required: bool,
    pub export_halted: bool,
    pub locked_unknown_attempts: u64,
    pub in_flight_attempts: u64,
    pub quota_pools: Vec<FleetQuotaPoolEntry>,
    pub latest_witness_epoch: Option<u64>,
    pub witnessed_log_index: Option<u64>,
    pub unwitnessed_lag_records: u64,
    pub equivocation_alerts: u64,
    pub silence_alerts: u64,
    pub siem_sinks: Vec<SiemLagEntry>,
}

impl DeploymentForensicEntry {
    pub fn from_parts(p: DeploymentForensicParts) -> Self {
        Self {
            deployment: p.deployment,
            verification_healthy: p.verification_healthy,
            verification_error: p.verification_error,
            current_epoch: p.current_epoch,
            epoch_versions: p.epoch_versions,
            record_count: p.record_count,
            head_record_hash: p.head_record_hash,
            checkpoint_required: p.checkpoint_required,
            export_halted: p.export_halted,
            locked_unknown_attempts: p.locked_unknown_attempts,
            in_flight_attempts: p.in_flight_attempts,
            quota_pools: p.quota_pools,
            latest_witness_epoch: p.latest_witness_epoch,
            witnessed_log_index: p.witnessed_log_index,
            unwitnessed_lag_records: p.unwitnessed_lag_records,
            equivocation_alerts: p.equivocation_alerts,
            silence_alerts: p.silence_alerts,
            siem_sinks: p.siem_sinks,
        }
    }

    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn verification_healthy(&self) -> bool {
        self.verification_healthy
    }
    pub const fn locked_unknown_attempts(&self) -> u64 {
        self.locked_unknown_attempts
    }
    pub const fn latest_witness_epoch(&self) -> Option<u64> {
        self.latest_witness_epoch
    }
    pub const fn unwitnessed_lag_records(&self) -> u64 {
        self.unwitnessed_lag_records
    }
    pub const fn equivocation_alerts(&self) -> u64 {
        self.equivocation_alerts
    }
    pub const fn silence_alerts(&self) -> u64 {
        self.silence_alerts
    }
    pub fn siem_sinks(&self) -> &[SiemLagEntry] {
        &self.siem_sinks
    }

    pub fn to_json_value(&self) -> Value {
        let pools: Vec<Value> = self.quota_pools.iter().map(|q| q.to_json_value()).collect();
        let sinks: Vec<Value> = self.siem_sinks.iter().map(|s| s.to_json_value()).collect();
        json!({
            "audience": self.deployment.audience.as_str(),
            "workspace": to_hex(self.deployment.workspace.as_bytes()),
            "verification_healthy": self.verification_healthy,
            "verification_error": self.verification_error,
            "current_epoch": self.current_epoch,
            "epoch_versions": self.epoch_versions,
            "record_count": self.record_count,
            "head_record_hash": to_hex(&self.head_record_hash),
            "checkpoint_required": self.checkpoint_required,
            "export_halted": self.export_halted,
            "locked_unknown_attempts": self.locked_unknown_attempts,
            "in_flight_attempts": self.in_flight_attempts,
            "quota_pools": pools,
            "latest_witness_epoch": self.latest_witness_epoch,
            "witnessed_log_index": self.witnessed_log_index,
            "unwitnessed_lag_records": self.unwitnessed_lag_records,
            "equivocation_alerts": self.equivocation_alerts,
            "silence_alerts": self.silence_alerts,
            "siem_sinks": sinks,
        })
    }
}

/// Multi-deployment fleet forensic report (`capgate-ee fleet-report`, `EE Spec 0005 §3.3.2`).
#[derive(Debug, Clone)]
pub struct FleetForensicReport {
    latest_global_witness_epoch: u64,
    total_equivocation_alerts: u64,
    total_silence_alerts: u64,
    deployments: Vec<DeploymentForensicEntry>,
}

impl FleetForensicReport {
    pub fn new(
        latest_global_witness_epoch: u64,
        total_equivocation_alerts: u64,
        total_silence_alerts: u64,
        deployments: Vec<DeploymentForensicEntry>,
    ) -> Self {
        Self {
            latest_global_witness_epoch,
            total_equivocation_alerts,
            total_silence_alerts,
            deployments,
        }
    }

    pub const fn latest_global_witness_epoch(&self) -> u64 {
        self.latest_global_witness_epoch
    }
    pub const fn total_equivocation_alerts(&self) -> u64 {
        self.total_equivocation_alerts
    }
    pub const fn total_silence_alerts(&self) -> u64 {
        self.total_silence_alerts
    }
    pub fn deployments(&self) -> &[DeploymentForensicEntry] {
        &self.deployments
    }

    pub fn all_deployments_healthy(&self) -> bool {
        self.deployments.iter().all(|d| d.verification_healthy)
    }

    pub fn to_json_value(&self) -> Value {
        let deps: Vec<Value> = self.deployments.iter().map(|d| d.to_json_value()).collect();
        json!({
            "deployment_count": self.deployments.len(),
            "all_deployments_healthy": self.all_deployments_healthy(),
            "latest_global_witness_epoch": self.latest_global_witness_epoch,
            "total_equivocation_alerts": self.total_equivocation_alerts,
            "total_silence_alerts": self.total_silence_alerts,
            "deployments": deps,
        })
    }

    pub fn render_human_summary(&self) -> String {
        let mut out = format!(
            "FLEET REPORT deployments={} healthy={} witness_epoch={} equivocations={} silence_alerts={}\n",
            self.deployments.len(),
            self.all_deployments_healthy(),
            self.latest_global_witness_epoch,
            self.total_equivocation_alerts,
            self.total_silence_alerts,
        );
        for d in &self.deployments {
            let max_siem_lag = d
                .siem_sinks
                .iter()
                .map(SiemLagEntry::lag_records)
                .max()
                .unwrap_or(d.record_count);
            out.push_str(&format!(
                "  {} ({}) healthy={} epoch={} records={} locked_unknown={} witness_epoch={:?} witness_lag={} siem_max_lag={}\n",
                d.deployment.audience.as_str(),
                to_hex(d.deployment.workspace.as_bytes()),
                d.verification_healthy,
                d.current_epoch,
                d.record_count,
                d.locked_unknown_attempts,
                d.latest_witness_epoch,
                d.unwitnessed_lag_records,
                max_siem_lag,
            ));
        }
        out
    }
}
