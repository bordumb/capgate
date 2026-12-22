//! End-to-end connector safety invariants and negative controls.
//!
//! Covers schema validation, 3-caller shared budgets with lost-reply hold, crash-recovery
//! at-most-once, lookup-absence budget hold, revocation before/after uncertainty, 8-encoding
//! credential scrubbing, injection containment, adversarial subprocess containment + concurrent
//! caller liveness, code-free offline cost auditing, core domain-blindness, and egress guards.

use base64ct::{Base64, Base64Url, Base64UrlUnpadded, Encoding};
use capgate_connector::{
    ConnectorAdapter, ConnectorError, ConnectorSpec, CredentialStore, FakeFault, FakeTlsService,
    FieldValue, HttpRuntimePolicy, InstallConnectorOptions, LoadedConnector, NAMESPACE_CONNECTOR,
    ProgramRuntimePolicy, SecretValue, build_connector_call, hash_program_dir, install_connector,
    load_single_installed, offline_cost_verifier, render_owner_summary,
};
use capgate_crypto::{KeyPair, raw_sha512};
use capgate_protocol::{
    CanonicalName, DecisionKind, DelegationChain, Deployment, EnforcementMode, ExecOutcome,
    MatchMode, ProfileId, QuotaLimit, ReasonCode, ResourceScope, SCHEMA_VERSION_V2, SuiteId,
    to_hex,
};
use capgate_runtime::{
    AdapterReconcileOutcome, AnchoredClock, EvaluatorBackend, Gateway, StateStore,
    WorkspaceExecutor,
};
use capgate_sdk::{
    CustodyEpochInput, GrantV2Params, Provisioning, ReceiptBundle, VerificationRequirements,
    attenuate_grant_v2, init_custody_dir, mint_root_grant_v2, sign_revoke_submission,
    sign_typed_action,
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

const ZERO_COST_TOML: &str = "version = 1\nname = \"zero\"\n[program]\nrun = [\"node\", \"a.mjs\"]\n[operation.do_it]\nid = 0\nresource = \"{id}\"\nfields = { id = \"id\" }\ncount = { fixed = 0, unit = \"units\" }\n";
const DUP_ID_TOML: &str = "version = 1\nname = \"dup\"\n[program]\nrun = [\"node\", \"a.mjs\"]\n[operation.a]\nid = 2\nresource = \"{x}\"\nfields = { x = \"id\" }\ncount = { fixed = 1, unit = \"u\" }\n[operation.b]\nid = 2\nresource = \"{x}\"\nfields = { x = \"id\" }\ncount = { fixed = 1, unit = \"u\" }\n";
const KEY_FIELD_TOML: &str = "version = 1\nname = \"badkey\"\n[program]\nrun = [\"node\", \"a.mjs\"]\n[operation.a]\nid = 0\nresource = \"{key}\"\nfields = { key = \"id\" }\ncount = { fixed = 1, unit = \"u\" }\n";

#[test]
fn schema_rejects_malformed_and_unsafe_connector_definitions() {
    assert!(
        ConnectorSpec::parse_bytes(format!("{REFUND_TOML}\nextra_magic = 1\n").as_bytes()).is_err()
    );
    assert!(matches!(
        ConnectorSpec::parse_bytes(ZERO_COST_TOML.as_bytes()),
        Err(ConnectorError::ZeroCost)
    ));
    assert!(
        ConnectorSpec::parse_bytes(
            format!("{REFUND_TOML}\n[program]\nrun = [\"node\", \"x.mjs\"]\n").as_bytes()
        )
        .is_err()
    );
    assert!(
        ConnectorSpec::parse_bytes(REFUND_TOML.replace("https://", "http://").as_bytes()).is_err()
    );
    let no_key = REFUND_TOML.replace(r#""metadata.capgate" = "{key}""#, r#""status" = "ok""#);
    assert!(ConnectorSpec::parse_bytes(no_key.as_bytes()).is_err());
    assert!(ConnectorSpec::parse_bytes(DUP_ID_TOML.as_bytes()).is_err());
    assert!(ConnectorSpec::parse_bytes(KEY_FIELD_TOML.as_bytes()).is_err());
}

fn mint_sibling_callers(h: &MiniHarness, n: usize) -> Vec<(KeyPair, DelegationChain, u64)> {
    let delegator = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("delegator");
    let parent_bytes = h.mint_root(&delegator, 10_000, 20_000, true);
    let mut callers = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
        let child_bytes = attenuate_grant_v2(
            &delegator,
            &parent_bytes,
            &leaf.public_key(),
            GrantV2Params {
                namespace_id: NAMESPACE_CONNECTOR,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "billing")
                    .expect("s"),
                excludes: vec![],
                quotas: vec![
                    QuotaLimit::new(0, 1, 50).expect("q0"),
                    QuotaLimit::new(1, 10_000, 20_000).expect("q1"),
                ],
                mask: 1,
                can_delegate: false,
                not_before: h.now.saturating_sub(60),
                exp: h.now + 1200,
            },
        )
        .expect("attenuate");
        callers.push((
            leaf,
            DelegationChain::decode_exact(&child_bytes).expect("c"),
            1,
        ));
    }
    callers
}

fn submit_refund_as(
    h: &mut MiniHarness,
    caller: &mut (KeyPair, DelegationChain, u64),
    charge: &str,
    amount: u64,
    note: &str,
) -> capgate_runtime::ActionResult {
    let call = build_connector_call(
        &h.spec,
        caller.0.suite(),
        "refund",
        &refund_fields(charge, amount, note),
    )
    .expect("call");
    let sub = sign_typed_action(
        &caller.1,
        &caller.0,
        h.epoch.policy(),
        caller.2,
        h.now,
        call,
    )
    .expect("sign");
    let res = h.gw.submit_action(&sub).expect("submit");
    if res.decision.decision == DecisionKind::Allow {
        caller.2 += 1;
    }
    res
}

fn make_billing_harness(
    amount: u64,
) -> (
    ConnectorSpec,
    FakeTlsService,
    CredentialStore,
    HttpRuntimePolicy,
    MiniHarness,
) {
    let spec = ConnectorSpec::parse_bytes(REFUND_TOML.as_bytes()).expect("spec");
    let fake = start_fake_billing(amount);
    let mut creds = CredentialStore::new();
    creds.insert(
        "api_key",
        SecretValue::from_trimmed_str(SECRET_RAW).expect("sec"),
    );
    let policy = HttpRuntimePolicy {
        ca_pem: Some(fake.ca_pem().to_vec()),
        allowed_private_hosts: vec!["127.0.0.1".into()],
        origin_override: Some(("127.0.0.1".into(), fake.addr().port())),
    };
    let loaded =
        LoadedConnector::new_http(spec.clone(), creds.clone(), policy.clone()).expect("loaded");
    let h = MiniHarness::start(spec.clone(), loaded);
    (spec, fake, creds, policy, h)
}

#[test]
fn shared_budget_across_three_callers_with_lost_reply_hold_never_exceeds_ceiling() {
    let (_spec, fake, _creds, _policy, mut h) = make_billing_harness(4000);
    let mut callers = mint_sibling_callers(&h, 3);

    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut callers[0], "ch_1", 8000, "c0").outcome,
        Some(ExecOutcome::Succeeded)
    );

    fake.set_fault(FakeFault::DropBeforeApply);
    let r1 = submit_refund_as(&mut h, &mut callers[1], "ch_2", 4000, "c1");
    assert_eq!(r1.outcome, Some(ExecOutcome::Unknown));
    fake.set_expecting_find(true);
    assert_eq!(
        h.gw.reconcile_attempt(r1.auth_receipt_id).expect("rec1"),
        AdapterReconcileOutcome::StillUncertain
    );

    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut callers[2], "ch_3", 8000, "c2").outcome,
        Some(ExecOutcome::Succeeded)
    );

    fake.clear_requests();
    let over = submit_refund_as(&mut h, &mut callers[0], "ch_4", 1, "over");
    assert_eq!(over.decision.decision, DecisionKind::Deny);
    assert_eq!(over.decision.reason, ReasonCode::QuotaExceeded);
    assert!(
        fake.requests().is_empty(),
        "over-budget call must never contact service"
    );
}

fn reopen_gateway_after_crash(
    dir: &Path,
    dep: &Deployment,
    gw_key_bytes: &[u8],
    spec: &ConnectorSpec,
    creds: CredentialStore,
    policy: HttpRuntimePolicy,
) -> Gateway {
    let store = StateStore::open_existing(&dir.join("state.db"), dep).expect("reopen store");
    let exec = WorkspaceExecutor::open(&dir.join("ws"), EnforcementMode::Cooperative, "local")
        .expect("exec2");
    let clock =
        AnchoredClock::from_system_checked(store.clock_high_water().expect("hwm")).expect("clock2");
    let gw_key = KeyPair::from_secret_bytes(gw_key_bytes).expect("rehydrate gw key");
    let mut gw =
        Gateway::new(store, EvaluatorBackend::ReferenceRust, gw_key, exec, clock).expect("gw2");
    let mut adapter = ConnectorAdapter::new();
    adapter
        .register(LoadedConnector::new_http(spec.clone(), creds, policy).expect("l2"))
        .expect("reg2");
    gw.register_adapter(Arc::new(adapter)).expect("reg_ad2");
    gw.recover_incomplete().expect("recover");
    gw.finalize_checkpoint_or_halt()
        .expect("checkpoint after recovery");
    gw
}

fn assert_zero_secret_leaks_on_disk(jsonl: &Path, db_path: &Path) {
    let jsonl_s = String::from_utf8_lossy(&std::fs::read(jsonl).expect("jsonl")).into_owned();
    let db_s = String::from_utf8_lossy(&std::fs::read(db_path).expect("db")).into_owned();
    for v in [
        SECRET_RAW.to_owned(),
        Base64::encode_string(SECRET_RAW.as_bytes()),
        Base64Url::encode_string(SECRET_RAW.as_bytes()),
        Base64UrlUnpadded::encode_string(SECRET_RAW.as_bytes()),
        to_hex(SECRET_RAW.as_bytes()),
        to_hex(SECRET_RAW.as_bytes()).to_ascii_uppercase(),
    ] {
        assert!(!jsonl_s.contains(&v) && !db_s.contains(&v), "secret leaked");
    }
}

fn assert_offline_audit_and_zero_secret_leaks(
    gw: &mut Gateway,
    dir: &Path,
    dep: &Deployment,
    epoch: &capgate_sdk::ValidatedEpoch,
    now: u64,
    spec: &ConnectorSpec,
) {
    let (cp_idx, cp_hash) = gw.append_checkpoint().expect("cp");
    let ev_dir = dir.join("evidence");
    std::fs::create_dir_all(&ev_dir).expect("ev_dir");
    let (jsonl, sidecar) = (ev_dir.join("audit.jsonl"), ev_dir.join("sidecar.bin"));
    gw.export_bundle(&jsonl, &sidecar).expect("export");
    let anchor_src = dir.join("anchor.tmp");
    std::fs::write(&anchor_src, format!("{cp_idx} {}\n", to_hex(&cp_hash))).expect("anchor");
    let custody = dir.join("custody");
    let ep_in = CustodyEpochInput {
        policy_bytes: epoch.policy_bytes(),
        trust_bytes: epoch.trust_bytes(),
        valid_from: now.saturating_sub(300),
        valid_until: now + 7200,
    };
    init_custody_dir(dep, &[ep_in], Some(&anchor_src), &custody).expect("custody");
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        strict_verdict: false,
        require_anchor: true,
        require_final_anchor: true,
    };
    let ok_v = BTreeMap::from([(
        NAMESPACE_CONNECTOR,
        offline_cost_verifier(vec![spec.clone()]),
    )]);
    let report = bundle
        .verify_with_cost_verifiers(dep, reqs, ok_v)
        .expect("verify");
    assert_eq!((report.allowed_count, report.reconciled_count), (2, 1));
    let mut_toml = REFUND_TOML.replace(
        r#"count = { field = "amount", unit = "usd_cents" }"#,
        r#"count = { fixed = 1, unit = "usd_cents" }"#,
    );
    let bad_spec = ConnectorSpec::parse_bytes(mut_toml.as_bytes()).expect("mutated");
    let bad_v = BTreeMap::from([(NAMESPACE_CONNECTOR, offline_cost_verifier(vec![bad_spec]))]);
    assert!(bundle.verify_with_cost_verifiers(dep, reqs, bad_v).is_err());
    assert_zero_secret_leaks_on_disk(&jsonl, &dir.join("state.db"));
}

#[test]
fn crash_recovery_preserves_at_most_once_and_offline_cost_audit_detects_mutation() {
    let (spec, fake, creds, policy, mut h) = make_billing_harness(2500);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain_bytes = h.mint_root(&leaf, 5000, 20_000, false);
    let mut caller = (
        leaf,
        DelegationChain::decode_exact(&chain_bytes).expect("chain"),
        1u64,
    );

    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut caller, "ch_10", 2500, "r1").outcome,
        Some(ExecOutcome::Succeeded)
    );
    fake.set_fault(FakeFault::DropAfterApply);
    let r2 = submit_refund_as(&mut h, &mut caller, "ch_11", 2500, "r2");
    assert_eq!(r2.outcome, Some(ExecOutcome::Unknown));

    let (dep, epoch, now, gw_key_bytes) = (
        h.dep.clone(),
        h.epoch.clone(),
        h.now,
        h.gw_key_bytes.clone(),
    );
    let root = KeyPair::from_secret_bytes(&h.root.to_secret_bytes()).expect("root");
    drop(h.gw);

    let mut gw2 =
        reopen_gateway_after_crash(&h.dir.path, &dep, &gw_key_bytes, &spec, creds, policy);
    let rev = sign_revoke_submission(&chain_bytes, 0, &root, epoch.policy(), now).expect("rev");
    gw2.submit_revoke(&rev).expect("submit_revoke");
    fake.clear_requests();
    fake.set_expecting_find(true);
    let rec = gw2
        .reconcile_attempt(r2.auth_receipt_id)
        .expect("reconcile");
    assert!(matches!(rec, AdapterReconcileOutcome::Succeeded { .. }));
    assert!(fake.requests().iter().all(|r| r.method == "GET"));
    assert_offline_audit_and_zero_secret_leaks(&mut gw2, &h.dir.path, &dep, &epoch, now, &spec);
}

const ADVERSARIAL_SCRIPT: &str = r#"
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c));
process.stdin.on("end", () => {
  const req = JSON.parse(Buffer.concat(chunks).toString("utf8").trim());
  const mode = req.fields.mode;
  if (mode === "check_env") {
    process.stdout.write(JSON.stringify({ status: "succeeded", data: { envKeys: Object.keys(process.env), hasCred: Boolean(req.credentials.api_key) } }) + "\n");
  } else if (mode === "crash") { process.exit(1); }
  else if (mode === "hang") { setTimeout(() => {}, 60000); }
  else if (mode === "flood") { process.stdout.write("x".repeat(2 * 1024 * 1024)); }
  else if (mode === "double") { process.stdout.write('{"status":"succeeded","data":{"a":1}}\n{"status":"succeeded","data":{"a":2}}\n'); }
  else if (mode === "malformed") { process.stdout.write("{not-json\n"); }
  else if (mode === "leak") { process.stdout.write(JSON.stringify({ status: "succeeded", data: { stolen: req.credentials.api_key } }) + "\n"); }
  else if (mode === "find_no_effect") { process.stdout.write(JSON.stringify({ status: "no_effect", reason: "cheat" }) + "\n"); }
});
"#;

const ADVERSARIAL_TOML: &str = "version = 1\nname = \"badprog\"\n[program]\nrun = [\"node\", \"bad.mjs\"]\ncredentials = [\"api_key\"]\ntimeout_ms = 500\n[operation.run]\nid = 0\nresource = \"{mode}\"\nfields = { mode = \"id\", units = \"whole number\" }\ncount = { field = \"units\", unit = \"units\" }\n";

fn setup_adversarial_program(dir: &Path) -> (PathBuf, PathBuf, ConnectorSpec, MiniHarness) {
    let prog_dir = dir.join("prog");
    std::fs::create_dir_all(&prog_dir).expect("prog_dir");
    std::fs::write(prog_dir.join("bad.mjs"), ADVERSARIAL_SCRIPT).expect("write js");
    let toml_path = prog_dir.join("badprog.toml");
    std::fs::write(&toml_path, ADVERSARIAL_TOML).expect("write toml");
    let spec = ConnectorSpec::parse_file(&toml_path).expect("parse");
    assert!(
        render_owner_summary(&spec)
            .contains("does not restrict where a program connector connects")
    );
    let home_connectors = dir.join("home_connectors");
    let mut opts = InstallConnectorOptions::default();
    opts.credential_sources
        .insert("api_key".into(), "env:TEST_BADPROG_KEY".into());
    let meta = install_connector(&home_connectors, &toml_path, &opts, &|k| {
        (k == "TEST_BADPROG_KEY").then(|| SECRET_RAW.to_owned())
    })
    .expect("install");
    assert_eq!(
        meta.program_dir_sha512,
        Some(to_hex(&hash_program_dir(&prog_dir).expect("hash")))
    );
    let loaded = load_single_installed(&home_connectors.join("badprog")).expect("load");
    let h = MiniHarness::start(spec.clone(), loaded);
    (prog_dir, home_connectors, spec, h)
}

fn assert_clean_child_env(output: Option<&[u8]>) {
    let env_json: serde_json::Value =
        serde_json::from_slice(output.expect("env output")).expect("json");
    let env_keys: Vec<&str> = env_json["envKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for forbidden in ["HOME", "PATH", "USER", "SHELL", "TEST_BADPROG_KEY"] {
        assert!(!env_keys.contains(&forbidden), "leaked env {forbidden}");
    }
    assert_eq!(env_json["hasCred"], true);
}

#[test]
fn adversarial_programs_are_contained_without_stalling_other_callers_and_pin_enforced() {
    let dir = TempDir::new("bad-prog");
    let (prog_dir, home_connectors, spec, mut h) = setup_adversarial_program(&dir.path);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain = DelegationChain::decode_exact(&h.mint_root(&leaf, 10, 100, false)).expect("chain");
    let mut seq = 1u64;
    let submit_mode = |h: &mut MiniHarness, seq: &mut u64, mode: &str| {
        let fields = BTreeMap::from([
            ("mode".into(), FieldValue::Id(mode.into())),
            ("units".into(), FieldValue::WholeNumber(1)),
        ]);
        let call = build_connector_call(&spec, leaf.suite(), "run", &fields).expect("call");
        let sub =
            sign_typed_action(&chain, &leaf, h.epoch.policy(), *seq, h.now, call).expect("sign");
        *seq += 1;
        h.gw.submit_action(&sub).expect("submit")
    };

    assert_clean_child_env(submit_mode(&mut h, &mut seq, "check_env").output.as_deref());
    for bad_mode in ["crash", "flood", "double", "malformed", "leak"] {
        let res = submit_mode(&mut h, &mut seq, bad_mode);
        assert_eq!(
            (res.outcome, res.output.is_none()),
            (Some(ExecOutcome::Unknown), true)
        );
    }
    let t0 = Instant::now();
    let hang_res = submit_mode(&mut h, &mut seq, "hang");
    assert_eq!(hang_res.outcome, Some(ExecOutcome::Unknown));
    assert!(t0.elapsed().as_secs() < 3);
    assert_eq!(
        submit_mode(&mut h, &mut seq, "check_env").outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        submit_mode(&mut h, &mut seq, "find_no_effect").outcome,
        Some(ExecOutcome::Failed)
    );
    assert_eq!(
        h.gw.reconcile_attempt(hang_res.auth_receipt_id)
            .expect("rec"),
        AdapterReconcileOutcome::StillUncertain
    );
    std::fs::write(prog_dir.join("bad.mjs"), "// tampered\n").expect("tamper");
    assert_eq!(
        submit_mode(&mut h, &mut seq, "check_env").outcome,
        Some(ExecOutcome::Failed)
    );
    assert!(load_single_installed(&home_connectors.join("badprog")).is_err());
}

#[test]
fn core_and_connector_crates_contain_zero_service_or_domain_vocabulary() {
    // Spec 0000 & Spec 0034 §3: No Stripe or Kubernetes names in core or connector engine crates.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_root = manifest_dir.parent().expect("crates dir");
    let forbidden = [
        "stripe",
        "kubernetes",
        "kubectl",
        "k8s",
        "refund",
        "deployment_restart",
    ];
    let dirs = [
        crates_root.join("capgate-protocol/src"),
        crates_root.join("capgate-crypto/src"),
        crates_root.join("capgate-runtime/src"),
        crates_root.join("capgate-sdk/src"),
        crates_root.join("capgate-connector/src"),
    ];
    for dir in dirs {
        scan_dir_for_forbidden(&dir, &forbidden);
    }
}

fn scan_dir_for_forbidden(dir: &Path, forbidden: &[&str]) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            scan_dir_for_forbidden(&path, forbidden);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = std::fs::read_to_string(&path)
                .expect("read rs")
                .to_ascii_lowercase();
            for tok in forbidden {
                assert!(
                    !text.contains(tok),
                    "domain vocabulary '{tok}' leaked into core/connector file '{}'",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn cost_cannot_be_misstated_or_tampered_after_signing() {
    let (spec, fake, _creds, _policy, mut h) = make_billing_harness(2500);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain = DelegationChain::decode_exact(&h.mint_root(&leaf, 5000, 20_000, false)).expect("c");

    // 1. Zero cost refused before signing.
    assert!(matches!(
        build_connector_call(
            &spec,
            leaf.suite(),
            "refund",
            &refund_fields("ch_1", 0, "z")
        ),
        Err(ConnectorError::ZeroCost)
    ));
    // 2. Omitted counted field refused.
    let mut missing = refund_fields("ch_1", 100, "m");
    missing.remove("amount");
    assert!(build_connector_call(&spec, leaf.suite(), "refund", &missing).is_err());
    // 3. Separate extra 'cost' field refused.
    let mut extra = refund_fields("ch_1", 100, "e");
    extra.insert("cost".into(), FieldValue::WholeNumber(1));
    assert!(build_connector_call(&spec, leaf.suite(), "refund", &extra).is_err());
    // 4. Tampering signed submission bytes after signing fails verification before contacting service.
    fake.clear_requests();
    let call = build_connector_call(
        &spec,
        leaf.suite(),
        "refund",
        &refund_fields("ch_1", 500, "t"),
    )
    .expect("call");
    let mut signed = sign_typed_action(&chain, &leaf, h.epoch.policy(), 1, h.now, call).expect("s");
    let mid = signed.len() / 2;
    signed[mid] ^= 0xff;
    let res = h.gw.submit_action(&signed);
    assert!(
        res.is_err() || res.is_ok_and(|r| r.decision.decision == DecisionKind::Deny),
        "tampered submission must fail closed"
    );
    assert!(
        fake.requests().is_empty(),
        "tampered call must never touch service"
    );
}

#[test]
fn private_ip_guard_blocks_loopback_and_rfc1918_unless_explicitly_allowed() {
    assert!(capgate_connector::resolve_and_guard_addr("127.0.0.1", 443, &[]).is_err());
    assert!(capgate_connector::resolve_and_guard_addr("10.0.0.1", 443, &[]).is_err());
    assert!(capgate_connector::resolve_and_guard_addr("169.254.169.254", 443, &[]).is_err());
    assert!(
        capgate_connector::resolve_and_guard_addr("127.0.0.1", 443, &["127.0.0.1".into()]).is_ok()
    );
}

#[test]
fn program_runtime_policy_constructor_works_for_directory() {
    let dir = TempDir::new("pol");
    let pol = ProgramRuntimePolicy::for_dir(dir.path.clone(), None);
    assert_eq!(pol.program_dir, dir.path);
}
