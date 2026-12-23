//! What the published example connectors allow, and what they never send.

use super::*;
use capgate_connector::{
    ConnectorBackend, ConnectorExamples, ConnectorTestReport, RecordedRequest, load_examples_for,
    run_connector_test_suite, run_connector_test_suite_in_dir,
};

const REVIEWED_COMMIT: &str = "aa218f56b14c9653891f9e74264a383fa43fefbd";

fn example_dir(dir: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/connectors")
        .join(dir)
}

fn load_example(dir: &str, file: &str) -> (ConnectorSpec, ConnectorExamples) {
    let path = example_dir(dir).join(format!("{file}.toml"));
    let spec = ConnectorSpec::parse_file(&path).expect("parse example");
    let examples = load_examples_for(&path)
        .expect("read examples")
        .expect("examples file present");
    (spec, examples)
}

fn assert_all_checks_pass(dir: &str, file: &str) {
    let (spec, examples) = load_example(dir, file);
    let report = run_connector_test_suite(&spec, Some(&examples)).expect("suite");
    assert!(report.all_passed, "{:?}", failed_checks(&report));
}

fn assert_program_checks_pass(name: &str) {
    let (spec, examples) = load_example(name, name);
    let dir = example_dir(name).canonicalize().expect("example folder");
    let report =
        run_connector_test_suite_in_dir(&spec, Some(&examples), Some(&dir)).expect("suite");
    assert!(report.all_passed, "{:?}", failed_checks(&report));
}

fn failed_checks(report: &ConnectorTestReport) -> Vec<String> {
    report
        .checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| c.check.clone())
        .collect()
}

#[test]
fn refund_example_passes_every_safety_check() {
    assert_all_checks_pass("stripe-refunds", "stripe-refunds");
}

#[test]
fn cluster_example_passes_every_safety_check() {
    assert_all_checks_pass("kubernetes-file", "kubernetes");
}

#[test]
fn draft_pull_request_example_passes_every_safety_check() {
    assert_all_checks_pass("github-pull-requests", "github-pull-requests");
}

#[test]
fn test_server_example_passes_every_safety_check() {
    assert_all_checks_pass("digitalocean-servers", "digitalocean-servers");
}

#[test]
fn shipping_label_example_passes_every_safety_check() {
    assert_all_checks_pass("shippo-labels", "shippo-labels");
}

#[test]
fn support_ticket_example_passes_every_safety_check() {
    assert_all_checks_pass("zendesk-tickets", "zendesk-tickets");
}

#[test]
fn content_draft_example_passes_every_safety_check() {
    assert_all_checks_pass("contentful-drafts", "contentful-drafts");
}

#[test]
fn dns_record_example_passes_every_safety_check() {
    assert_all_checks_pass("cloudflare-dns", "cloudflare-dns");
}

#[test]
fn incident_example_passes_every_safety_check() {
    assert_all_checks_pass("pagerduty-incidents", "pagerduty-incidents");
}

#[test]
fn table_row_example_passes_every_safety_check() {
    assert_all_checks_pass("airtable-rows", "airtable-rows");
}

#[test]
fn issue_example_passes_every_safety_check() {
    assert_all_checks_pass("jira-issues", "jira-issues");
}

#[test]
fn chat_message_example_passes_every_safety_check() {
    assert_all_checks_pass("slack-messages", "slack-messages");
}

#[test]
fn patient_task_example_passes_every_safety_check() {
    assert_all_checks_pass("medplum-tasks", "medplum-tasks");
}

#[test]
fn classroom_draft_example_passes_every_safety_check() {
    assert_all_checks_pass("google-classroom-drafts", "google-classroom-drafts");
}

#[test]
fn calendar_event_example_passes_every_safety_check() {
    assert_all_checks_pass("google-calendar-events", "google-calendar-events");
}

#[test]
fn saved_query_example_passes_every_safety_check() {
    assert_all_checks_pass("bigquery-reports", "bigquery-reports");
}

#[test]
fn sales_lead_example_passes_every_safety_check() {
    assert_all_checks_pass("salesforce-leads", "salesforce-leads");
}

#[test]
fn mailbox_event_example_passes_every_safety_check() {
    assert_all_checks_pass("microsoft-calendar-events", "microsoft-calendar-events");
}

#[test]
fn file_copy_example_passes_every_safety_check() {
    assert_program_checks_pass("aws-s3-copies");
}

#[test]
fn page_note_example_passes_every_safety_check() {
    assert_program_checks_pass("notion-notes");
}

/// A new example must not ship without a test above.
#[test]
fn every_example_folder_is_tested() {
    let source = include_str!("shipped_examples.rs");
    // Checked on a real cluster by scripts/verification/test_connectors_kind.py.
    let checked_elsewhere = ["kubernetes-sdk"];
    for entry in std::fs::read_dir(example_dir("")).expect("examples") {
        let name = entry
            .expect("entry")
            .file_name()
            .into_string()
            .expect("name");
        if !checked_elsewhere.contains(&name.as_str()) {
            assert!(
                source.contains(&format!("checks_pass(\"{name}\"")),
                "{name}"
            );
        }
    }
}

fn note_connector(count: &str, match_rules: &str) -> ConnectorSpec {
    let toml = format!(
        r#"
version = 1
name = "notes"

[http]
origin = "https://api.example.com"
credential = {{ name = "api_key", send = "bearer" }}

[operation.add]
id = 0
resource = "{{list}}"
fields = {{ list = "id", size = "whole number" }}
count = {count}

[operation.add.send]
post = "/v1/notes"
json = {{ list = "{{list}}", size = "{{size}}", tag = "{{key}}" }}
no_effect_status = [422]

[operation.add.find]
get = "/v1/notes?tag={{key}}"
in = "items"
match = {match_rules}
"#
    );
    ConnectorSpec::parse_bytes(toml.as_bytes()).expect("parse")
}

#[test]
fn fixed_count_connector_that_only_matches_the_key_is_reported_unsafe() {
    let spec = note_connector(r#"{ fixed = 1, unit = "notes" }"#, r#"{ tag = "{key}" }"#);
    let report = run_connector_test_suite(&spec, None).expect("suite");
    assert_eq!(failed_checks(&report), ["lookup request mismatch"]);
}

#[test]
fn counted_connector_that_never_matches_its_amount_is_reported_unsafe() {
    // Matching another field must not hide a missing amount check.
    let spec = note_connector(
        r#"{ field = "size", unit = "notes" }"#,
        r#"{ tag = "{key}", list = "{list}" }"#,
    );
    let report = run_connector_test_suite(&spec, None).expect("suite");
    assert_eq!(failed_checks(&report), ["lookup amount mismatch"]);
}

fn draft_fields(branch: &str) -> BTreeMap<String, FieldValue> {
    BTreeMap::from([
        ("owner".into(), FieldValue::Id("octo-org".into())),
        ("repo".into(), FieldValue::Id("payments".into())),
        ("branch".into(), FieldValue::Text(branch.into())),
        ("commit".into(), FieldValue::Id(REVIEWED_COMMIT.into())),
        ("base".into(), FieldValue::Id("main".into())),
        ("title".into(), FieldValue::Text("Fix login".into())),
        (
            "body".into(),
            FieldValue::Text(r#"ok", "draft": false, "x": ""#.into()),
        ),
    ])
}

/// Ask for one draft while the service reports `check_reply` for the branch.
fn open_draft(
    branch: &str,
    check_reply: serde_json::Value,
) -> (Option<ExecOutcome>, Vec<RecordedRequest>) {
    let (spec, _) = load_example("github-pull-requests", "github-pull-requests");
    let ConnectorBackend::Http { steps, .. } = spec.backend() else {
        panic!("expected http");
    };
    let find = &steps["open_draft"].find;
    let fields = draft_fields(branch);
    let fake = FakeTlsService::start(
        check_reply,
        json!({"number": 214, "draft": true}),
        find.list_path.clone(),
        find.match_rules.clone(),
        fields.clone(),
    )
    .expect("fake tls");
    let mut creds = CredentialStore::new();
    creds.insert(
        "github",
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
    let call = build_connector_call(&h.spec, leaf.suite(), "open_draft", &fields).expect("call");
    let sub = sign_typed_action(&chain, &leaf, h.epoch.policy(), 1, h.now, call).expect("sign");
    let res = h.gw.submit_action(&sub).expect("submit");
    (res.outcome, fake.requests())
}

fn sent(requests: &[RecordedRequest]) -> Vec<&RecordedRequest> {
    requests.iter().filter(|r| r.method != "GET").collect()
}

#[test]
fn pull_request_is_always_a_draft_from_the_same_repository() {
    let (outcome, requests) = open_draft(
        "fix/login",
        json!({"ref": "refs/heads/fix/login", "object": {"sha": REVIEWED_COMMIT}}),
    );
    assert_eq!(outcome, Some(ExecOutcome::Succeeded));
    let posts = sent(&requests);
    assert_eq!(posts.len(), 1);
    assert_eq!(
        (posts[0].method.as_str(), posts[0].target.as_str()),
        ("POST", "/repos/octo-org/payments/pulls")
    );
    let body: serde_json::Value = serde_json::from_str(&posts[0].body).expect("json body");
    assert_eq!(body["draft"], json!(true));
    assert_eq!(body["head"], json!("octo-org:fix/login"));
}

#[test]
fn pull_request_is_not_sent_when_the_branch_has_moved() {
    let (outcome, requests) = open_draft(
        "fix/login",
        json!({"ref": "refs/heads/fix/login", "object": {"sha": "b".repeat(40)}}),
    );
    assert_eq!(outcome, Some(ExecOutcome::Failed));
    assert!(sent(&requests).is_empty());
}

#[test]
fn pull_request_is_not_sent_for_a_branch_that_was_not_found() {
    let (outcome, requests) = open_draft(
        "someone-else:main",
        json!({"message": "Not Found", "status": "404"}),
    );
    assert_eq!(outcome, Some(ExecOutcome::Failed));
    assert!(sent(&requests).is_empty());
}
