//! Real actions on real test accounts, including a lost reply (`Spec 0034 §7`).
//!
//! `scripts/verification/live_accounts.json` has one entry per connector. It names environment
//! variables and holds no secret. An entry is skipped until all its variables are set.
//!
//! - `${NAME}` becomes the value of that variable, and `{run}` becomes new text for each action.
//! - `replace` edits placeholders such as `your-domain` in the connector file.
//! - `lost_reply_fields` changes fields for the second action.
//! - `lookup_wait_seconds` allows for services that need time before a lookup finds a new record.
//!
//! Every entry performs two real actions and leaves the results behind. Use test accounts only.

use super::live_relay::{LoginAddress, LostReply, LostReplyRelay, RealHosts};
use super::*;
use capgate_connector::{ConnectorBackend, parse_json_fields};
use capgate_protocol::TypedToolCall;
use capgate_runtime::AdapterExecOutcome;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::time::Duration;

const REAL_MONEY_PREFIXES: [&str; 4] = ["sk_live_", "rk_live_", "pk_live_", "shippo_live_"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveAccount {
    operation: String,
    fields: Map<String, Value>,
    credentials: BTreeMap<String, String>,
    #[serde(default)]
    replace: BTreeMap<String, String>,
    #[serde(default)]
    lost_reply_fields: Map<String, Value>,
    #[serde(default)]
    lookup_wait_seconds: u64,
}

/// The variable that an entry needs and the owner has not set.
#[derive(Debug)]
struct MissingVariable(String);

/// One entry with its variables filled in.
struct LiveRun {
    operation: String,
    fields: Map<String, Value>,
    lost_reply_fields: Map<String, Value>,
    lookup_wait: Duration,
    spec: ConnectorSpec,
    creds: CredentialStore,
    program_dir: PathBuf,
}

impl LiveRun {
    fn open(
        name: &str,
        account: &LiveAccount,
        variable: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, MissingVariable> {
        let read = |wanted: &str| {
            variable(wanted)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| MissingVariable(wanted.to_owned()))
        };
        let program_dir = repo_root().join("examples/connectors").join(name);
        let mut text = std::fs::read_to_string(program_dir.join(format!("{name}.toml")))
            .expect("read connector");
        for (from, to) in &account.replace {
            assert!(text.contains(from), "{name} has no '{from}' to replace");
            text = text.replace(from, &fill_in(to, &read)?);
        }
        let mut creds = CredentialStore::new();
        for (credential, wanted) in &account.credentials {
            let secret = read(wanted)?;
            refuse_real_money(&secret, wanted);
            let secret = SecretValue::from_trimmed_str(&secret).expect("secret");
            creds.insert(credential.clone(), secret);
        }
        let fields = fill_in_fields(&account.fields, &read)?;
        let mut lost_reply_fields = fields.clone();
        lost_reply_fields.extend(fill_in_fields(&account.lost_reply_fields, &read)?);
        Ok(Self {
            operation: account.operation.clone(),
            fields,
            lost_reply_fields,
            lookup_wait: Duration::from_secs(account.lookup_wait_seconds),
            spec: ConnectorSpec::parse_bytes(text.as_bytes()).expect("parse connector"),
            creds,
            program_dir,
        })
    }

    fn call(&self, fields: &Map<String, Value>) -> TypedToolCall {
        let run = &to_hex(&fresh_key())[..12];
        let mut args = fields.clone();
        for value in args.values_mut() {
            if let Value::String(text) = value {
                *text = text.replace("{run}", run);
            }
        }
        let op = &self.spec.operations()[&self.operation];
        let fields = parse_json_fields(op, &args).expect("fields");
        build_connector_call(&self.spec, SuiteId::HybridEd25519MlDsa65, &op.name, &fields)
            .expect("build call")
    }

    /// Without a relay, requests take the same path as an installed connector.
    fn adapter(&self, relay: Option<&LostReplyRelay>) -> ConnectorAdapter {
        let (spec, creds) = (self.spec.clone(), self.creds.clone());
        let loaded = match self.spec.backend() {
            ConnectorBackend::Http { .. } => {
                let policy = relay.map(LostReplyRelay::http_policy).unwrap_or_default();
                LoadedConnector::new_http(spec, creds, policy)
            }
            ConnectorBackend::Program(_) => {
                let mut policy = ProgramRuntimePolicy::for_dir(self.program_dir.clone(), None);
                policy.test_transport = relay.map(LostReplyRelay::program_transport);
                LoadedConnector::new_program(spec, creds, policy)
            }
        };
        let mut adapter = ConnectorAdapter::new();
        adapter
            .register(loaded.expect("load connector"))
            .expect("register");
        adapter
    }

    fn real_hosts(&self) -> RealHosts {
        match self.spec.backend() {
            ConnectorBackend::Http { origin, .. } => RealHosts {
                actions: origin.host.clone(),
                login: origin.login.as_ref().map(|login| LoginAddress {
                    host: login.host.clone(),
                    path: login.path.clone(),
                }),
            },
            ConnectorBackend::Program(_) => RealHosts {
                actions: self.program_host(),
                login: None,
            },
        }
    }

    /// A program chooses its own host, so the relay must know it. S3 names the bucket in it.
    fn program_host(&self) -> String {
        let field = |name: &str| self.fields[name].as_str().expect("text field");
        match self.spec.name() {
            "aws-s3-copies" => format!("{}.s3.{}.amazonaws.com", field("bucket"), field("region")),
            "notion-notes" => "api.notion.com".to_owned(),
            other => panic!("add the real host of program '{other}' here"),
        }
    }

    fn assert_action_succeeds(&self) {
        let (key, call, adapter) = (fresh_key(), self.call(&self.fields), self.adapter(None));
        match adapter.execute(&key, &call, ProfileId::Default) {
            AdapterExecOutcome::Succeeded { .. } => {}
            other => panic!("the action did not succeed: {other:?}"),
        }
        self.assert_lookup_finds(&adapter, &key, &call);
    }

    fn assert_lost_reply_is_found(&self, relay: &LostReplyRelay) {
        relay.set_mode(LostReply::AfterTheServiceActed);
        let (key, call) = (fresh_key(), self.call(&self.lost_reply_fields));
        self.assert_uncertain(relay, &key, &call);
        self.assert_lookup_finds(&self.adapter(None), &key, &call);
    }

    fn assert_unsent_action_stays_uncertain(&self, relay: &LostReplyRelay) {
        relay.set_mode(LostReply::BeforeTheServiceHeard);
        let (key, call) = (fresh_key(), self.call(&self.lost_reply_fields));
        self.assert_uncertain(relay, &key, &call);
        let found = self
            .adapter(None)
            .reconcile(&key, &call, ProfileId::Default)
            .expect("look up");
        assert_eq!(found, AdapterReconcileOutcome::StillUncertain);
    }

    fn assert_uncertain(&self, relay: &LostReplyRelay, key: &[u8; 32], call: &TypedToolCall) {
        match self
            .adapter(Some(relay))
            .execute(key, call, ProfileId::Default)
        {
            AdapterExecOutcome::Uncertain(_) => {}
            other => panic!("a lost reply must stay uncertain: {other:?}"),
        }
    }

    fn assert_lookup_finds(
        &self,
        adapter: &ConnectorAdapter,
        key: &[u8; 32],
        call: &TypedToolCall,
    ) {
        let deadline = Instant::now() + self.lookup_wait;
        loop {
            let found = adapter
                .reconcile(key, call, ProfileId::Default)
                .expect("look up");
            match found {
                AdapterReconcileOutcome::Succeeded { .. } => return,
                AdapterReconcileOutcome::StillUncertain if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_secs(2));
                }
                other => panic!("the lookup did not find the action: {other:?}"),
            }
        }
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn listed_accounts() -> BTreeMap<String, LiveAccount> {
    let path = repo_root().join("scripts/verification/live_accounts.json");
    let raw = std::fs::read(path).expect("read accounts file");
    serde_json::from_slice(&raw).expect("accounts file")
}

type ReadVariable<'a> = &'a dyn Fn(&str) -> Result<String, MissingVariable>;

/// Replace each `${NAME}` with the value of that variable.
fn fill_in(template: &str, read: ReadVariable<'_>) -> Result<String, MissingVariable> {
    let mut parts = template.split("${");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (name, rest) = part.split_once('}').expect("closed ${NAME}");
        out.push_str(read(name)?.trim());
        out.push_str(rest);
    }
    Ok(out)
}

fn fill_in_fields(
    fields: &Map<String, Value>,
    read: ReadVariable<'_>,
) -> Result<Map<String, Value>, MissingVariable> {
    let filled = fields.iter().map(|(name, value)| {
        let value = match value {
            Value::String(text) => Value::String(fill_in(text, read)?),
            other => other.clone(),
        };
        Ok((name.clone(), value))
    });
    filled.collect()
}

fn refuse_real_money(secret: &str, variable: &str) {
    let is_live = REAL_MONEY_PREFIXES.iter().any(|p| secret.contains(p));
    assert!(!is_live, "REFUSED: {variable} holds a live payment key");
}

fn check_account(run: &LiveRun) {
    run.assert_action_succeeds();
    let relay = LostReplyRelay::start(run.real_hosts(), LostReply::AfterTheServiceActed);
    run.assert_lost_reply_is_found(&relay);
    run.assert_unsent_action_stays_uncertain(&relay);
}

#[test]
#[ignore = "performs real actions on the accounts in live_accounts.json"]
fn listed_accounts_accept_actions_and_explain_lost_replies() {
    let mut runs = Vec::new();
    for (name, account) in listed_accounts() {
        match LiveRun::open(&name, &account, &|wanted| std::env::var(wanted).ok()) {
            Ok(run) => runs.push((name, run)),
            Err(MissingVariable(wanted)) => println!("SKIP {name}: {wanted} is not set"),
        }
    }
    assert!(!runs.is_empty(), "no account is set up");

    let failed: Vec<&str> = std::thread::scope(|scope| {
        let threads: Vec<_> = runs
            .iter()
            .map(|(name, run)| (name.as_str(), scope.spawn(move || check_account(run))))
            .collect();
        let results = threads.into_iter().map(|(name, thread)| {
            let passed = thread.join().is_ok();
            println!("{} {name}", if passed { "PASS" } else { "FAIL" });
            (!passed).then_some(name)
        });
        results.flatten().collect()
    });
    assert!(failed.is_empty(), "failed: {}", failed.join(", "));
}

#[test]
fn every_listed_account_matches_its_connector() {
    for (name, account) in listed_accounts() {
        let run = LiveRun::open(&name, &account, &|_| Some("test1".into())).expect("all set");
        let adapter = run.adapter(None);
        for fields in [&run.fields, &run.lost_reply_fields] {
            adapter.derive_cost(&run.call(fields)).expect("valid call");
        }
        run.real_hosts();
    }
}

/// The Kubernetes examples have their own script, because they need a cluster.
#[test]
fn every_example_has_a_listed_account() {
    let folders = std::fs::read_dir(repo_root().join("examples/connectors")).expect("examples");
    let accounts = listed_accounts();
    for folder in folders {
        let name = folder.expect("folder").file_name().into_string();
        let name = name.expect("folder name");
        assert!(
            name.starts_with("kubernetes-") || accounts.contains_key(&name),
            "add {name} to live_accounts.json"
        );
    }
}

#[test]
fn an_account_without_all_its_variables_is_skipped() {
    let accounts = listed_accounts();
    let opened = LiveRun::open("slack-messages", &accounts["slack-messages"], &|wanted| {
        (wanted != "SLACK_CHANNEL").then(|| "test1".into())
    });
    assert!(matches!(opened, Err(MissingVariable(wanted)) if wanted == "SLACK_CHANNEL"));
}

/// Notion is reached by a program, and Google logs in at a second address.
#[test]
#[ignore = "contacts a real service"]
fn the_relay_passes_real_refusals_on() {
    for name in ["notion-notes", "google-calendar-events"] {
        let account = &listed_accounts()[name];
        let run = LiveRun::open(name, account, &|_| Some("test1".into())).expect("all set");
        let relay = LostReplyRelay::start(run.real_hosts(), LostReply::AfterTheServiceActed);
        let adapter = run.adapter(Some(&relay));
        match adapter.execute(&fresh_key(), &run.call(&run.fields), ProfileId::Default) {
            AdapterExecOutcome::ConfirmedNoEffect(reason) => {
                assert!(reason.to_string().contains("HTTP 40"), "{name}: {reason}");
            }
            other => panic!("{name}: expected a refusal, got {other:?}"),
        }
    }
}

#[test]
fn live_payment_keys_are_refused() {
    for secret in ["sk_live_example", "ShippoToken shippo_live_example"] {
        let refused = std::panic::catch_unwind(|| refuse_real_money(secret, "KEY"));
        assert!(refused.is_err(), "accepted a live key");
    }
    refuse_real_money("sk_test_example", "KEY");
}
