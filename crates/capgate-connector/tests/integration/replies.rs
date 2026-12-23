//! Services that answer "200 OK" and report the real result inside the reply.

use super::*;
use capgate_connector::{ConnectorBackend, ConnectorExamples, run_connector_test_suite};

const POST_TOML: &str = r#"
version = 1
name = "board"

[http]
origin = "https://api.example.com"
credential = { name = "api_key", send = "bearer" }
timeout_ms = 600

[operation.post]
id = 0
resource = "{room}"
fields = { room = "id", text = "text(64)" }
count = { fixed = 1, unit = "posts" }

[operation.post.send]
post = "/v1/posts"
json = { room = "{room}", text = "{text}", tag = "{key}" }
require = { ok = true }
no_effect_reply = { error = ["room_not_found", "room_closed"] }

[operation.post.find]
get = "/v1/posts?room={room}"
in = "items"
match = { tag = "{key}", text = "{text}" }
"#;

fn post_with_reply(reply: serde_json::Value) -> Option<ExecOutcome> {
    let spec = ConnectorSpec::parse_bytes(POST_TOML.as_bytes()).expect("parse");
    let ConnectorBackend::Http { steps, .. } = spec.backend() else {
        panic!("expected http");
    };
    let find = &steps["post"].find;
    let fields = BTreeMap::from([
        ("room".into(), FieldValue::Id("general".into())),
        ("text".into(), FieldValue::Text("hello".into())),
    ]);
    let fake = FakeTlsService::start(
        json!({}),
        reply,
        find.list_path.clone(),
        find.match_rules.clone(),
        fields.clone(),
    )
    .expect("fake tls");
    let mut creds = CredentialStore::new();
    creds.insert(
        "api_key",
        SecretValue::from_trimmed_str(SECRET_RAW).expect("secret"),
    );
    let policy = HttpRuntimePolicy {
        ca_pem: Some(fake.ca_pem().to_vec()),
        allowed_private_hosts: vec!["127.0.0.1".into()],
        origin_override: Some(("127.0.0.1".into(), fake.addr().port())),
    };
    let loaded = LoadedConnector::new_http(spec.clone(), creds, policy).expect("loaded");
    let mut h = MiniHarness::start(spec, loaded);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain = DelegationChain::decode_exact(&h.mint_root(&leaf, 1, 1, false)).expect("chain");
    let call = build_connector_call(&h.spec, leaf.suite(), "post", &fields).expect("call");
    let sub = sign_typed_action(&chain, &leaf, h.epoch.policy(), 1, h.now, call).expect("sign");
    h.gw.submit_action(&sub).expect("submit").outcome
}

#[test]
fn a_reply_with_the_required_value_succeeds() {
    let reply = json!({"ok": true, "id": "p_1"});
    assert_eq!(post_with_reply(reply), Some(ExecOutcome::Succeeded));
}

#[test]
fn a_listed_refusal_inside_a_200_reply_releases_the_budget() {
    let reply = json!({"ok": false, "error": "room_closed"});
    assert_eq!(post_with_reply(reply), Some(ExecOutcome::Failed));
}

#[test]
fn any_other_200_reply_keeps_the_budget_held() {
    for reply in [
        json!({"ok": false, "error": "internal_error"}),
        json!({"ok": false}),
        json!({"ok": "true"}),
        json!({}),
        json!([]),
        // Contradicts itself, so it proves neither result.
        json!({"ok": true, "error": "room_closed"}),
    ] {
        assert_eq!(
            post_with_reply(reply.clone()),
            Some(ExecOutcome::Unknown),
            "{reply}"
        );
    }
}

#[test]
fn unsafe_reply_rules_are_refused() {
    let refusal = r#"no_effect_reply = { error = ["room_not_found", "room_closed"] }"#;
    for (from, to) in [
        // A refusal list alone would treat every other 200 reply as success.
        ("require = { ok = true }\n", ""),
        ("require = { ok = true }", "require = {}"),
        (
            "require = { ok = true }",
            "require = { ok = \"{unknown}\" }",
        ),
        ("require = { ok = true }", "require = { ok = [true] }"),
        (refusal, "no_effect_reply = {}"),
        (refusal, "no_effect_reply = { error = [] }"),
        (refusal, "no_effect_reply = { error = \"room_closed\" }"),
        (refusal, "no_effect_reply = { error = [1] }"),
    ] {
        let toml = POST_TOML.replacen(from, to, 1);
        assert_ne!(toml, POST_TOML, "{from}");
        assert!(ConnectorSpec::parse_bytes(toml.as_bytes()).is_err(), "{to}");
    }
}

#[test]
fn the_test_command_checks_replies_that_report_failure_inside_a_200() {
    let spec = ConnectorSpec::parse_bytes(POST_TOML.as_bytes()).expect("parse");
    let report = run_connector_test_suite(&spec, None).expect("suite");
    assert!(report.all_passed, "{:?}", report.checks);
    let names: Vec<&str> = report.checks.iter().map(|c| c.check.as_str()).collect();
    assert!(names.contains(&"200 reply without the required value"));
    assert!(names.contains(&"200 reply that lists a refusal"));

    // Example replies must satisfy the file's own rule, or the author has one of them wrong.
    let wrong: ConnectorExamples = serde_json::from_value(json!({
        "operations": {"post": {"send_reply": {"id": "p_1"}}}
    }))
    .expect("examples");
    let report = run_connector_test_suite(&spec, Some(&wrong)).expect("suite");
    assert!(!report.all_passed);
}
