//! Whoever approves access must see where the session could send the file (`Spec 0031 §3.4`).

use capgate_protocol::{
    CanonicalName, DelegationChain, MatchMode, ObjectId, PolicyRecord, ResourceScope, SuiteId,
    TrustBundle, to_hex,
};
use capgate_runtime::{local_session::LocalSessionStore, random_object_id};
use capgate_sdk::{
    GrantV2Params, KeyPair, ValidatedEpoch, extract_chain_dependencies, load_secret_key,
    mint_root_grant_v3, read_input,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const WARNING: &str = "this session can send any file it may read to that host";

struct Project {
    dir: PathBuf,
}

impl Project {
    fn new() -> Self {
        let id = to_hex(random_object_id().unwrap().as_bytes());
        let project = Self {
            dir: std::env::temp_dir().join(format!("cg-s31-access-{}", &id[..12])),
        };
        fs::create_dir_all(project.path("ws/src")).unwrap();
        fs::write(project.path("ws/src/app.txt"), "v1\n").unwrap();
        fs::write(project.path("ws/notes.txt"), "private\n").unwrap();
        let (home, ws) = (project.arg("home"), project.arg("ws"));
        project.ok(&[
            "init",
            "--home",
            &home,
            "--workspace-dir",
            &ws,
            "--mode",
            "cooperative",
        ]);
        for name in ["a", "b"] {
            project.new_session_grant(name);
        }
        project
    }

    fn new_session_grant(&self, name: &str) {
        let key = self.arg(&format!("{name}.key"));
        let public = self.arg(&format!("{name}.pub"));
        self.ok(&[
            "keygen",
            "--suite",
            "hybrid",
            "--out-key",
            &key,
            "--out-pub",
            &public,
        ]);
        let (home, out) = (self.arg("home"), self.arg(&format!("{name}.cap")));
        self.ok(&[
            "grant",
            "--home",
            &home,
            "--child-pub",
            &public,
            "--match",
            "prefix",
            "--scope",
            "src",
            "--ops",
            "read_file,list_directory,write_file",
            "--ttl",
            "1h",
            "--out",
            &out,
        ]);
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn arg(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().to_owned()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_capgate"))
            .args(args)
            .env_remove("CAPGATE_SESSION_ID")
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {err}");
        out
    }

    fn chain(&self, name: &str) -> Vec<u8> {
        read_input(&self.path(&format!("{name}.cap"))).unwrap()
    }

    fn epoch(&self) -> ValidatedEpoch {
        let read = |name: &str| read_input(&self.path("home").join(name)).unwrap();
        let policy = PolicyRecord::decode_exact(&read("policy.bin")).unwrap();
        ValidatedEpoch::validate(
            policy,
            TrustBundle::decode_exact(&read("trust.bin")).unwrap(),
        )
        .unwrap()
    }

    /// Record a session that uses grant `name` and, if `running`, looks like one that is open.
    fn session_with_connection(&self, name: &str, host: &str, running: bool) -> ObjectId {
        let store = LocalSessionStore::open_or_init(&self.path("home/sessions")).unwrap();
        let workspace = CanonicalName::parse(&format!("ws-{name}")).unwrap();
        let epoch = self.epoch();
        if !store.workspace_exists(&workspace) {
            let profile = epoch.policy().profile;
            store
                .init_workspace(&workspace, &self.path("ws"), profile)
                .unwrap();
        }
        let raw = self.chain(name);
        let (view, _) = store
            .create_staged_review_session(&workspace, &raw, &epoch, None, now())
            .unwrap();
        let id = view.session_id();
        store
            .save_connection_grant(id, &self.connection_grant(&raw, host))
            .unwrap();
        if running {
            let socket = self.path("gw.sock");
            store.publish_session_gateway_socket(id, &socket).unwrap();
        }
        id
    }

    fn connection_grant(&self, workspace_grant: &[u8], host: &str) -> Vec<u8> {
        let root = load_secret_key(&self.path("home/keys/root.key")).unwrap();
        let suite = SuiteId::HybridEd25519MlDsa65;
        let chain = DelegationChain::decode_exact(workspace_grant).unwrap();
        let deployment = chain.hops()[0].body().deployment.clone();
        let (dependencies, exp) =
            extract_chain_dependencies(&[(workspace_grant, None)], &deployment).unwrap();
        let scope = format!("connect/{host}/443");
        let params = GrantV2Params {
            namespace_id: 9,
            scope: ResourceScope::parse_resource(MatchMode::Exact, &scope).unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 1,
            can_delegate: false,
            not_before: now(),
            exp,
        };
        let child = KeyPair::generate(suite).unwrap().public_key();
        mint_root_grant_v3(&root, &child, deployment, params, dependencies).unwrap()
    }

    fn request(&self, name: &str) -> String {
        let (home, chain) = (self.arg("home"), self.arg(&format!("{name}.cap")));
        let key = self.arg(&format!("{name}.key"));
        let out = self.ok(&[
            "access",
            "request",
            "--home",
            &home,
            "--session-chain",
            &chain,
            "--leaf-key",
            &key,
            "--ops",
            "read_file",
            "--scope",
            "notes.txt",
            "--duration",
            "5m",
            "--json",
        ]);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        report["request_id"].as_str().unwrap().to_owned()
    }

    fn inspect(&self, request: &str, extra: &[&str]) -> Output {
        let home = self.arg("home");
        let args = ["access", "inspect", "--home", &home, "--request", request];
        self.ok(&[&args, extra].concat())
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn sec3_4_inspecting_and_approving_name_every_open_connection() {
    let project = Project::new();
    let first = project.session_with_connection("a", "api.example.com", true);
    let second = project.session_with_connection("a", "pkg.example.com", true);
    // Neither a finished session nor somebody else's session belongs in the answer.
    project.session_with_connection("a", "old.example.com", false);
    project.session_with_connection("b", "other.example.com", true);
    let request = project.request("a");

    let shown = stdout(&project.inspect(&request, &[]));
    for (host, id) in [("api.example.com", first), ("pkg.example.com", second)] {
        let id = to_hex(id.as_bytes());
        let line = format!("connection={host}:443 session={}: {WARNING}", &id[..8]);
        assert!(shown.contains(&line), "missing {line:?} in {shown}");
    }
    assert!(!shown.contains("old.example.com") && !shown.contains("other.example.com"));
    let report: Value =
        serde_json::from_slice(&project.inspect(&request, &["--json"]).stdout).unwrap();
    assert_eq!(report["open_connections"].as_array().unwrap().len(), 2);

    // The approver is told on stderr before the grant exists, even when reading JSON.
    let (home, out) = (project.arg("home"), project.arg("extra.cap"));
    let approved = project.ok(&[
        "access",
        "approve",
        "--home",
        &home,
        "--request",
        &request,
        "--out",
        &out,
        "--json",
    ]);
    let warned = String::from_utf8(approved.stderr).unwrap();
    assert_eq!(warned.matches(WARNING).count(), 2, "{warned}");
    assert!(Path::new(&out).is_file());
}

#[test]
fn sec3_4_an_unreadable_connection_stops_the_approval() {
    let project = Project::new();
    let id = project.session_with_connection("a", "api.example.com", true);
    let request = project.request("a");
    let grant = project
        .path("home/sessions/sessions")
        .join(to_hex(id.as_bytes()))
        .join("connection.cap");
    fs::write(&grant, b"damaged").unwrap();
    let (home, out) = (project.arg("home"), project.arg("extra.cap"));
    let refused = project.run(&[
        "access",
        "approve",
        "--home",
        &home,
        "--request",
        &request,
        "--out",
        &out,
    ]);
    assert!(!refused.status.success());
    assert!(!Path::new(&out).exists());
}

#[test]
fn sec3_4_without_a_home_the_answer_is_unknown_not_none() {
    let project = Project::new();
    let request = project.request("b");
    let closed: Value =
        serde_json::from_slice(&project.inspect(&request, &["--json"]).stdout).unwrap();
    assert_eq!(closed["open_connections"], json!([]));

    let store = project.arg("home/access");
    let args = [
        "access",
        "inspect",
        "--store",
        &store,
        "--request",
        &request,
    ];
    let shown = stdout(&project.ok(&args));
    assert!(
        shown.contains("connection=unknown: add --home DIR"),
        "{shown}"
    );
    let report: Value =
        serde_json::from_slice(&project.ok(&[&args[..], &["--json"]].concat()).stdout).unwrap();
    assert_eq!(report["open_connections"], Value::Null);
}
