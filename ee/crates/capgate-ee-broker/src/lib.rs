//! Enterprise Edition secretless vault, production connectors, and networked threshold approval
//! coordinator (`EE Spec 0001 §4.1, §4.3`, `EE Spec 0003`, `EE Spec 0004`).

pub mod approval;
pub mod approval_daemon;
pub mod cluster_rollout;
pub mod http_broker;
pub mod kms;
pub mod routing_policy;
pub mod sealed_vault;
pub mod sql_warehouse;
pub mod treasury_credit;
pub mod vault;
pub mod webauthn;

pub use approval::{ApprovalState, ThresholdApprovalCoordinator};
pub use approval_daemon::{
    ApprovalDaemonClient, ApprovalDaemonEndpoint, ApprovalDaemonError, ApprovalDaemonService,
    RoutedRequestInspection, RoutedSubmitOutcome,
};
pub use cluster_rollout::{ClusterRolloutAdapter, ClusterRolloutOp, NAMESPACE_CLUSTER_ROLLOUT};
pub use http_broker::{
    HttpBrokerRequest, NAMESPACE_HTTP_BROKER, SecretlessHttpBrokerAdapter,
    execute_loopback_json_post, reconcile_loopback_by_idempotency,
};
pub use kms::{
    HermeticKmsEngine, KmsClientConfig, KmsCustodyClient, KmsCustodySigner, KmsMtlsIdentity,
    KmsTransport,
};
pub use routing_policy::{
    ApprovalRateLimits, EscalationRequestInput, OutboxNotificationEvent, OwnershipRoutingPolicy,
    OwnershipRoutingRule, OwnershipRuleSpec, RoutedEscalationRequest,
    escape_and_redact_untrusted_note,
};
pub use sealed_vault::{
    InMemoryVaultKek, SealedVaultEnvelope, VaultKekProvider, build_sealed_vault_aad,
};
pub use sql_warehouse::{
    NAMESPACE_SQL_WAREHOUSE, RowMeteredSqlAdapter, SqlColumn, SqlWarehouseRequest,
};
pub use treasury_credit::{
    NAMESPACE_TREASURY_CREDIT, TREASURY_ISSUE_CREDIT_OP_BIT, TreasuryCreditAdapter,
    TreasuryCreditCall,
};
pub use vault::{AuthInjectionScheme, PinnedServiceRoute, SecretValue, SecretlessVault};
pub use webauthn::{
    RegisteredWebAuthnCredential, WebAuthnAssertion, WebAuthnPublicKeyP256,
    compute_webauthn_approval_challenge, parse_json_no_duplicate_keys,
    verify_webauthn_step_up_assertion,
};
