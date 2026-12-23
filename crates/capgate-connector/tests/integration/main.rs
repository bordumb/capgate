//! End-to-end connector safety invariants and negative controls.
//!
//! Covers schema validation, 3-caller shared budgets with lost-reply hold, crash-recovery
//! at-most-once, lookup-absence budget hold, revocation before/after uncertainty, 8-encoding
//! credential scrubbing, injection containment, adversarial subprocess containment + concurrent
//! caller liveness, code-free offline cost auditing, core domain-blindness, and egress guards.

mod budgets;
mod containment;
mod definitions;
mod live_accounts;
mod live_refusals;
mod live_relay;
mod live_stripe;
mod logins;
mod mcp_proxy;
mod replies;
mod shipped_examples;

use base64ct::{Base64, Base64Url, Base64UrlUnpadded, Encoding};
use capgate_connector::{
    ConnectorAdapter, ConnectorError, ConnectorMcpTools, ConnectorSpec, CredentialStore, FakeFault,
    FakeTlsService, FieldValue, HttpRuntimePolicy, InstallConnectorOptions, LoadedConnector,
    NAMESPACE_CONNECTOR, ProgramRuntimePolicy, SecretValue, build_connector_call,
    encode_request_target, hash_program_dir, install_connector, load_single_installed,
    offline_cost_verifier, render_owner_summary,
};
use capgate_crypto::{KeyPair, raw_sha512};
use capgate_protocol::{
    ActionSubmission, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, ExecOutcome, MatchMode, ProfileId, QuotaLimit, ReasonCode, ResourceScope,
    SCHEMA_VERSION_V2, SuiteId, to_hex,
};
use capgate_runtime::{
    AdapterReconcileOutcome, AnchoredClock, EvaluatorBackend, Gateway, GatewayConfig, McpSession,
    McpToolProvider, ResourceAdapter, StateStore, WorkspaceExecutor,
};
use capgate_sdk::{
    CustodyEpochInput, GrantV2Params, Provisioning, ReceiptBundle, VerificationRequirements,
    attenuate_grant_v2, init_custody_dir, load_secret_key, mint_root_grant_v2, save_secret_key,
    sign_revoke_submission, sign_typed_action,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

const SECRET_RAW: &str = "cg_test_secret_alpha_9988776655";

const REFUND_TOML: &str = r#"
version = 1
name = "billing"

[http]
origin = "https://api.example.com"
credential = { name = "api_key", send = "bearer" }
timeout_ms = 600

[operation.refund]
id = 0
resource = "{charge}"
fields = { charge = "id", amount = "whole number", note = "text(128)" }
count = { field = "amount", unit = "usd_cents" }

[operation.refund.check]
get = "/v1/charges/{charge}"
require = { currency = "usd" }

[operation.refund.send]
post = "/v1/refunds"
header = { Idempotency-Key = "{key}" }
form = { charge = "{charge}", amount = "{amount}", note = "{note}", "metadata[capgate]" = "{key}" }
no_effect_status = [400, 402, 404, 422]

[operation.refund.find]
get = "/v1/refunds?charge={charge}&limit=100"
in = "data"
match = { amount = "{amount}", "metadata.capgate" = "{key}" }
"#;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = capgate_crypto::random_object_id().expect("random id");
        let h = &to_hex(&raw_sha512(id.as_bytes()))[..12];
        let path = std::env::temp_dir().join(format!("cg-conn-{label}-{}-{h}", std::process::id()));
        std::fs::create_dir_all(&path).expect("mkdir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn fresh_key() -> [u8; 32] {
    let id = capgate_crypto::random_object_id().expect("random id");
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw_sha512(id.as_bytes())[..32]);
    key
}

fn refund_fields(charge: &str, amount: u64, note: &str) -> BTreeMap<String, FieldValue> {
    BTreeMap::from([
        ("charge".into(), FieldValue::Id(charge.into())),
        ("amount".into(), FieldValue::WholeNumber(amount)),
        ("note".into(), FieldValue::Text(note.into())),
    ])
}

fn start_fake_billing(amount: u64) -> FakeTlsService {
    let spec = ConnectorSpec::parse_bytes(REFUND_TOML.as_bytes()).expect("parse");
    let capgate_connector::ConnectorBackend::Http { steps, .. } = spec.backend() else {
        panic!("expected http");
    };
    let find = &steps["refund"].find;
    FakeTlsService::start(
        json!({"id": "ch_1", "currency": "usd"}),
        json!({"id": "re_1", "amount": amount, "status": "succeeded"}),
        find.list_path.clone(),
        find.match_rules.clone(),
        refund_fields("ch_1", amount, "ok"),
    )
    .expect("fake tls")
}

struct MiniHarness {
    dir: TempDir,
    spec: ConnectorSpec,
    gw: Gateway,
    epoch: capgate_sdk::ValidatedEpoch,
    root: KeyPair,
    gw_key_bytes: Vec<u8>,
    dep: Deployment,
    now: u64,
}

impl MiniHarness {
    fn start(spec: ConnectorSpec, loaded: LoadedConnector) -> Self {
        let dir = TempDir::new("acc");
        let ws = dir.path.join("ws");
        std::fs::create_dir_all(&ws).expect("ws");
        let clock = AnchoredClock::from_system_checked(0).expect("clock");
        let now = clock.sample_checked(0, 30).expect("now");
        let dep = Deployment {
            audience: CanonicalName::parse("connector-invariants").expect("aud"),
            workspace: capgate_crypto::random_object_id().expect("ws id"),
        };
        let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("root");
        let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("gw");
        let gw_key_bytes = gw_key.to_secret_bytes();
        let epoch = Provisioning {
            deployment: dep.clone(),
            profile: ProfileId::Default,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 3600,
            skew: 30,
            root: root.public_key(),
            gateway: gw_key.public_key(),
            valid_from: now.saturating_sub(300),
            valid_until: now + 7200,
        }
        .build_with_schema(SCHEMA_VERSION_V2)
        .expect("epoch");
        let store = StateStore::provision_with_window(
            &dir.path.join("state.db"),
            &epoch,
            &ws,
            now.saturating_sub(300),
            now + 7200,
        )
        .expect("store");
        let exec =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").expect("exec");
        let mut gw =
            Gateway::new(store, EvaluatorBackend::ReferenceRust, gw_key, exec, clock).expect("gw");
        let mut adapter = ConnectorAdapter::new();
        adapter.register(loaded).expect("register");
        gw.register_adapter(Arc::new(adapter))
            .expect("register_adapter");
        Self {
            dir,
            spec,
            gw,
            epoch,
            root,
            gw_key_bytes,
            dep,
            now,
        }
    }

    fn mint_root(
        &self,
        leaf: &KeyPair,
        max_per_call: u64,
        ceiling: u64,
        can_delegate: bool,
    ) -> Vec<u8> {
        mint_root_grant_v2(
            &self.root,
            &leaf.public_key(),
            self.dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_CONNECTOR,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, self.spec.name())
                    .expect("scope"),
                excludes: vec![],
                quotas: vec![
                    QuotaLimit::new(0, 1, 100).expect("q0"),
                    QuotaLimit::new(1, max_per_call, ceiling).expect("q1"),
                ],
                mask: 0b11,
                can_delegate,
                not_before: self.now.saturating_sub(60),
                exp: self.now + 1800,
            },
        )
        .expect("mint root")
    }
}
