//! What real services answer to a made-up secret (`Spec 0034 §7`).
//!
//! Needs the internet but no account. Each published example sends one real request with a secret
//! that cannot work. This proves the address, the certificate and the reply parsing, and that a
//! refusal releases the budget. It does not prove that an action succeeds.
//!
//! Run with `cargo test -p capgate-connector --test integration live_refusals -- --ignored`.

use super::*;
use capgate_connector::{ConnectorBackend, ConnectorExamples, parse_json_fields};
use capgate_runtime::AdapterExecOutcome;

const MADE_UP_SECRET: &str = "not-a-real-secret-0000000000000000";

/// Send one published example. `edit` changes its text first, as an owner would.
fn send_example(name: &str, edit: impl Fn(String) -> String) -> AdapterExecOutcome {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/connectors")
        .join(name)
        .canonicalize()
        .expect("example folder");
    let read = |file: String| edit(std::fs::read_to_string(dir.join(file)).expect("read example"));
    let spec = ConnectorSpec::parse_bytes(read(format!("{name}.toml")).as_bytes()).expect("parse");
    let examples: ConnectorExamples =
        serde_json::from_str(&read(format!("{name}.examples.json"))).expect("examples");

    let (op_name, example) = examples.operations.iter().next().expect("one operation");
    let fields = parse_json_fields(&spec.operations()[op_name], &example.fields).expect("fields");
    let call = build_connector_call(&spec, SuiteId::HybridEd25519MlDsa65, op_name, &fields)
        .expect("build call");
    let mut adapter = ConnectorAdapter::new();
    adapter
        .register(load_with_made_up_secrets(&spec, dir))
        .expect("register");
    adapter.execute(&fresh_key(), &call, ProfileId::Default)
}

/// Use no test overrides, so the request takes the same path as an installed connector.
fn load_with_made_up_secrets(spec: &ConnectorSpec, dir: PathBuf) -> LoadedConnector {
    let mut creds = CredentialStore::new();
    for credential in spec.declared_credentials() {
        let secret = SecretValue::from_trimmed_str(MADE_UP_SECRET).expect("secret");
        creds.insert(credential.to_owned(), secret);
    }
    match spec.backend() {
        ConnectorBackend::Http { .. } => {
            LoadedConnector::new_http(spec.clone(), creds, HttpRuntimePolicy::default())
        }
        ConnectorBackend::Program(_) => {
            let policy = ProgramRuntimePolicy::for_dir(dir, None);
            LoadedConnector::new_program(spec.clone(), creds, policy)
        }
    }
    .expect("load example")
}

/// `expected` names the reason, so a DNS or certificate failure cannot pass as a refusal.
fn assert_refused(name: &str, edit: impl Fn(String) -> String, expected: &str) {
    match send_example(name, edit) {
        AdapterExecOutcome::ConfirmedNoEffect(reason) => {
            let reason = reason.to_string();
            assert!(reason.contains(expected), "{name}: {reason}");
            assert!(!reason.contains(MADE_UP_SECRET), "{name} repeated a secret");
        }
        other => panic!("{name}: expected a refusal, got {other:?}"),
    }
}

macro_rules! live_refusal {
    ($test:ident, $example:literal, $expected:literal) => {
        #[test]
        #[ignore = "contacts a real service"]
        fn $test() {
            assert_refused($example, |text| text, $expected);
        }
    };
}

live_refusal!(airtable, "airtable-rows", "no-effect HTTP 401");
live_refusal!(cloudflare, "cloudflare-dns", "no-effect HTTP 40");
live_refusal!(contentful, "contentful-drafts", "no-effect HTTP 401");
live_refusal!(digitalocean, "digitalocean-servers", "no-effect HTTP 401");
live_refusal!(notion, "notion-notes", "HTTP 401");
live_refusal!(pagerduty, "pagerduty-incidents", "no-effect HTTP 401");
live_refusal!(slack, "slack-messages", "refused inside a 2xx reply");

// These read something first, so the action itself is never sent.
live_refusal!(github, "github-pull-requests", "nothing sent");
live_refusal!(shippo, "shippo-labels", "nothing sent");
live_refusal!(stripe, "stripe-refunds", "nothing sent");

// These log in first, so the action itself is never sent.
live_refusal!(bigquery, "bigquery-reports", "HTTP 40");
live_refusal!(google_calendar, "google-calendar-events", "HTTP 40");
live_refusal!(google_classroom, "google-classroom-drafts", "HTTP 40");
live_refusal!(medplum, "medplum-tasks", "HTTP 40");
live_refusal!(microsoft_calendar, "microsoft-calendar-events", "HTTP 40");

/// The bucket name is new each time, so the request never reaches a bucket someone owns.
#[test]
#[ignore = "contacts a real service"]
fn aws_s3() {
    let id = capgate_crypto::random_object_id().expect("random name");
    let bucket = format!("no-such-bucket-{}", &to_hex(id.as_bytes())[..24]);
    assert_refused(
        "aws-s3-copies",
        |text| text.replace("acme-files", &bucket),
        "HTTP 40",
    );
}
