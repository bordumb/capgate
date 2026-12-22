//! Enterprise Edition secretless vault, production connectors, and networked threshold approval
//! coordinator (`EE Spec 0001 §4.1, §4.3`).

pub mod approval;
pub mod http_broker;
pub mod kms;
pub mod sealed_vault;
pub mod sql_warehouse;
pub mod vault;

pub use approval::{ApprovalState, ThresholdApprovalCoordinator};
pub use http_broker::{HttpBrokerRequest, NAMESPACE_HTTP_BROKER, SecretlessHttpBrokerAdapter};
pub use kms::{
    HermeticKmsEngine, KmsClientConfig, KmsCustodyClient, KmsCustodySigner, KmsMtlsIdentity,
    KmsTransport,
};
pub use sealed_vault::{
    InMemoryVaultKek, SealedVaultEnvelope, VaultKekProvider, build_sealed_vault_aad,
};
pub use sql_warehouse::{
    NAMESPACE_SQL_WAREHOUSE, RowMeteredSqlAdapter, SqlColumn, SqlWarehouseRequest,
};
pub use vault::{AuthInjectionScheme, PinnedServiceRoute, SecretValue, SecretlessVault};
