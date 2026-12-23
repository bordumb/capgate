//! Short-lived logins: a fresh token per action, and no action without one.

use super::*;
use capgate_connector::{ConnectorBackend, RecordedRequest};

const LOGIN_TOML: &str = r#"
version = 1
name = "notes"

[http]
origin = "https://api.example.com"
timeout_ms = 600

[http.login]
post = "https://login.example.com/oauth2/token"
credentials = ["client_secret"]
form = { grant_type = "client_credentials", client_id = "app-1", client_secret = "{client_secret}" }

[operation.add]
id = 0
resource = "{list}"
fields = { list = "id", text = "text(64)" }
count = { fixed = 1, unit = "notes" }

[operation.add.send]
post = "/v1/notes"
json = { list = "{list}", text = "{text}", tag = "{key}" }
no_effect_status = [401, 422]

[operation.add.find]
get = "/v1/notes?tag={key}"
in = "items"
match = { tag = "{key}", text = "{text}" }
"#;

fn note_fields() -> BTreeMap<String, FieldValue> {
    BTreeMap::from([
        ("list".into(), FieldValue::Id("today".into())),
        ("text".into(), FieldValue::Text("call back".into())),
    ])
}

struct NoteService {
    fake: FakeTlsService,
    h: MiniHarness,
    chain: DelegationChain,
    leaf: KeyPair,
    seq: u64,
}

impl NoteService {
    fn start() -> Self {
        let spec = ConnectorSpec::parse_bytes(LOGIN_TOML.as_bytes()).expect("parse");
        let ConnectorBackend::Http { steps, origin } = spec.backend() else {
            panic!("expected http");
        };
        let find = &steps["add"].find;
        let fake = FakeTlsService::start(
            json!({}),
            json!({"id": "n_1"}),
            find.list_path.clone(),
            find.match_rules.clone(),
            note_fields(),
        )
        .expect("fake tls");
        fake.serve_login(&origin.login.as_ref().expect("login").path);
        let mut creds = CredentialStore::new();
        creds.insert(
            "client_secret",
            SecretValue::from_trimmed_str(SECRET_RAW).expect("secret"),
        );
        let policy = HttpRuntimePolicy {
            ca_pem: Some(fake.ca_pem().to_vec()),
            allowed_private_hosts: vec!["127.0.0.1".into()],
            origin_override: Some(("127.0.0.1".into(), fake.addr().port())),
        };
        let loaded = LoadedConnector::new_http(spec.clone(), creds, policy).expect("loaded");
        let h = MiniHarness::start(spec, loaded);
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
        let chain = DelegationChain::decode_exact(&h.mint_root(&leaf, 1, 5, false)).expect("chain");
        Self {
            fake,
            h,
            chain,
            leaf,
            seq: 1,
        }
    }

    fn add_note(&mut self) -> capgate_runtime::ActionResult {
        let call = build_connector_call(&self.h.spec, self.leaf.suite(), "add", &note_fields())
            .expect("call");
        let sub = sign_typed_action(
            &self.chain,
            &self.leaf,
            self.h.epoch.policy(),
            self.seq,
            self.h.now,
            call,
        )
        .expect("sign");
        self.seq += 1;
        self.h.gw.submit_action(&sub).expect("submit")
    }
}

fn header<'a>(req: &'a RecordedRequest, name: &str) -> &'a str {
    req.headers.get(name).map_or("", String::as_str)
}

#[test]
fn each_action_logs_in_again_and_sends_only_the_short_lived_token() {
    let mut svc = NoteService::start();
    assert_eq!(svc.add_note().outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(svc.add_note().outcome, Some(ExecOutcome::Succeeded));

    let logins = svc.fake.logins();
    assert_eq!(logins.len(), 2);
    assert_eq!(
        logins[0].body,
        format!("client_id=app-1&client_secret={SECRET_RAW}&grant_type=client_credentials")
    );
    assert_eq!(header(&logins[0], "authorization"), "");

    let sent = svc.fake.requests();
    assert_eq!(sent.len(), 2);
    for req in &sent {
        assert!(header(req, "authorization").starts_with("Bearer cg_test_login_token"));
        let whole = format!("{}{:?}{}", req.target, req.headers, req.body);
        assert!(!whole.contains(SECRET_RAW));
    }
}

#[test]
fn a_refused_login_sends_no_action_and_releases_the_budget() {
    let mut svc = NoteService::start();
    svc.fake.set_fault(FakeFault::LoginRefused);
    assert_eq!(svc.add_note().outcome, Some(ExecOutcome::Failed));
    assert!(svc.fake.requests().is_empty());

    svc.fake.set_fault(FakeFault::Normal);
    for _ in 0..5 {
        assert_eq!(svc.add_note().outcome, Some(ExecOutcome::Succeeded));
    }
}

#[test]
fn a_login_reply_that_is_not_a_bearer_token_sends_no_action() {
    for reply in [
        json!({}),
        json!({"access_token": ""}),
        json!({"access_token": 7}),
        json!({"access_token": "ok", "token_type": "mac"}),
        json!({"access_token": "ok\r\nX-Evil: 1", "token_type": "Bearer"}),
    ] {
        let mut svc = NoteService::start();
        svc.fake.set_login_reply(reply.clone());
        assert_eq!(svc.add_note().outcome, Some(ExecOutcome::Failed), "{reply}");
        assert!(svc.fake.requests().is_empty(), "{reply}");
    }
}

#[test]
fn a_refused_login_during_a_lookup_keeps_the_budget_held() {
    let mut svc = NoteService::start();
    svc.fake.set_fault(FakeFault::DropAfterApply);
    let lost = svc.add_note();
    assert_eq!(lost.outcome, Some(ExecOutcome::Unknown));

    svc.fake.set_fault(FakeFault::LoginRefused);
    svc.fake.set_expecting_find(true);
    let refused = svc.h.gw.reconcile_attempt(lost.auth_receipt_id);
    assert_eq!(
        refused.expect("lookup"),
        AdapterReconcileOutcome::StillUncertain
    );

    svc.fake.set_fault(FakeFault::Normal);
    svc.fake.set_expecting_find(true);
    let found = svc.h.gw.reconcile_attempt(lost.auth_receipt_id);
    assert!(matches!(
        found.expect("lookup"),
        AdapterReconcileOutcome::Succeeded { .. }
    ));
}

#[test]
fn a_reply_that_repeats_the_short_lived_token_is_withheld() {
    let mut svc = NoteService::start();
    svc.fake.set_fault(FakeFault::LeakLoginToken);
    let res = svc.add_note();
    assert_eq!(res.outcome, Some(ExecOutcome::Unknown));
    let shown = String::from_utf8_lossy(res.output.as_deref().unwrap_or_default()).into_owned();
    assert!(!shown.contains("cg_test_login_token"));
}

#[test]
fn the_owner_sees_both_addresses_before_adding_the_connector() {
    let spec = ConnectorSpec::parse_bytes(LOGIN_TOML.as_bytes()).expect("parse");
    let summary = render_owner_summary(&spec);
    assert!(summary.contains("can contact     api.example.com, login.example.com"));
    assert!(summary.contains("\"client_secret\""));
}

#[test]
fn unsafe_login_definitions_are_refused() {
    let login = "[http.login]";
    for (from, to) in [
        // Two ways to log in at once.
        (
            login,
            "[http.credential]\nname = \"k\"\nsend = \"bearer\"\n\n[http.login]",
        ),
        ("https://login.example.com/", "http://login.example.com/"),
        (
            "https://login.example.com/oauth2",
            "https://u@login.example.com/oauth2",
        ),
        ("/oauth2/token\"", "/oauth2/token?next={client_secret}\""),
        // A secret the form never sends, and one it was never given.
        ("[\"client_secret\"]", "[\"client_secret\", \"unused\"]"),
        ("client_id = \"app-1\"", "client_id = \"{client_id}\""),
        ("client_id = \"app-1\"", "client_id = \"{list}\""),
        ("credentials = [\"client_secret\"]", "credentials = []"),
        (
            "credentials = [\"client_secret\"]",
            "credential = \"client_secret\"",
        ),
    ] {
        let toml = LOGIN_TOML.replacen(from, to, 1);
        assert_ne!(toml, LOGIN_TOML, "{from}");
        assert!(ConnectorSpec::parse_bytes(toml.as_bytes()).is_err(), "{to}");
    }
}
