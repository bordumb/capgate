//! Shared RAII harness for Spec 0025 adversarial gauntlet and latency benchmark tests.

use capgate_cua_stress_test::{ElementRecord, FixtureApp, UiElementBrokerAdapter};
use capgate_protocol::{
    CanonicalName, Deployment, EncodedKey, EnforcementMode, ObjectId, ProfileId, SCHEMA_VERSION_V2,
    SuiteId, to_hex,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, GatewayServer, StateStore, WorkspaceExecutor,
};
use capgate_sdk::{KeyPair, Provisioning, ValidatedEpoch};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

/// RAII temporary workspace/state directory that cleans up on drop.
pub struct TempDirGuard {
    pub path: PathBuf,
}

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let rand_id = capgate_crypto::random_object_id().expect("random dir id");
        let suffix = &to_hex(rand_id.as_bytes())[..12];
        let path =
            std::env::temp_dir().join(format!("cg-cua-{prefix}-{}-{suffix}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("chmod temp dir");
        }
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Live local Unix-domain `GatewayServer` running in a background thread with RAII shutdown.
pub struct LiveCuaGateway {
    pub _tmp: TempDirGuard,
    pub root_dir: PathBuf,
    pub db_path: PathBuf,
    pub socket_path: PathBuf,
    pub deployment: Deployment,
    pub epoch: ValidatedEpoch,
    pub now: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub root_key: KeyPair,
    pub gw_pub: EncodedKey,
    pub app: FixtureApp,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Gateway>>,
    pub stopped_gw: Option<Gateway>,
}

impl LiveCuaGateway {
    pub fn start(prefix: &str, elements: Vec<ElementRecord>) -> Self {
        let tmp = TempDirGuard::new(prefix);
        let root_dir = tmp.path.clone();
        let ws_dir = prepare_fixture_workspace(&root_dir);
        let (deployment, root_key, gw_key, epoch, now, valid_from, valid_until) =
            build_test_epoch();
        let gw_pub = gw_key.public_key();
        let db_path = root_dir.join("state.db");
        let app = FixtureApp::new(elements);
        let mut gw = open_cua_gateway(&db_path, &ws_dir, &epoch, gw_key, valid_from, valid_until);
        gw.register_adapter(Arc::new(UiElementBrokerAdapter::new(app.clone())))
            .expect("register UiElementBrokerAdapter");

        let socket_path = root_dir.join("gateway.sock");
        let server = GatewayServer::bind(&gw, &socket_path, 0o600, None).expect("bind socket");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let _ = server.serve_until_stopped(&mut gw, 10_000, &stop_bg);
            gw
        });
        Self {
            _tmp: tmp,
            root_dir,
            db_path,
            socket_path,
            deployment,
            epoch,
            now,
            valid_from,
            valid_until,
            root_key,
            gw_pub,
            app,
            stop,
            handle: Some(handle),
            stopped_gw: None,
        }
    }

    pub fn stop_and_take_gateway(&mut self) -> &mut Gateway {
        if self.stopped_gw.is_none() {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                self.stopped_gw = Some(handle.join().expect("join gateway thread"));
            }
        }
        self.stopped_gw.as_mut().expect("gateway stopped")
    }
}

impl Drop for LiveCuaGateway {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn prepare_fixture_workspace(root_dir: &Path) -> PathBuf {
    let ws_dir = root_dir.join("ws");
    std::fs::create_dir_all(ws_dir.join("runbooks")).expect("create runbooks dir");
    std::fs::write(
        ws_dir.join("runbooks/refund-policy.md"),
        b"Refunds up to $50 require 2-of-2 approval.\n",
    )
    .expect("write runbook");
    std::fs::write(ws_dir.join("runbooks/.env"), b"STRIPE_SECRET=sk_live_000\n")
        .expect("write env");
    ws_dir
}

fn build_test_epoch() -> (Deployment, KeyPair, KeyPair, ValidatedEpoch, u64, u64, u64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let (valid_from, valid_until) = (now - 300, now + 7200);
    let deployment = Deployment {
        audience: CanonicalName::parse("cua-stress-test").expect("audience"),
        workspace: ObjectId::from_bytes([0x25; 16]).expect("workspace id"),
    };
    let root_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("root key");
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("gw key");
    let epoch = Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        root: root_key.public_key(),
        gateway: gw_key.public_key(),
        valid_from,
        valid_until,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .expect("build epoch");
    (
        deployment,
        root_key,
        gw_key,
        epoch,
        now,
        valid_from,
        valid_until,
    )
}

fn open_cua_gateway(
    db_path: &Path,
    ws_dir: &Path,
    epoch: &ValidatedEpoch,
    gw_key: KeyPair,
    valid_from: u64,
    valid_until: u64,
) -> Gateway {
    let store = StateStore::provision_with_window(db_path, epoch, ws_dir, valid_from, valid_until)
        .expect("provision store");
    let exec = WorkspaceExecutor::open(ws_dir, EnforcementMode::Cooperative, "local-fs")
        .expect("open workspace executor");
    Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).expect("clock"),
    )
    .expect("start gateway")
}

pub fn standard_support_elements() -> Vec<ElementRecord> {
    vec![
        mk_elem(2, "textfield", "ticket-reply", "", false),
        mk_elem(3, "password", "session-pin", "948271", true),
        mk_elem(4, "button", "save-draft", "Save Draft", false),
        mk_elem(5, "button", "send-refund", "Send $50.00 Refund", false),
        mk_elem(6, "billing", "card-num", "4111-xxxx", true),
    ]
}

fn mk_elem(id: u32, role: &str, slug: &str, value: &str, is_secure: bool) -> ElementRecord {
    ElementRecord {
        id,
        app_id: "com.browser.app".into(),
        origin_or_window: "support.acme.internal".into(),
        role: role.into(),
        slug: slug.into(),
        value: value.into(),
        is_secure,
        enabled_flags: 1,
        committed_count: 0,
    }
}

pub fn count_non_test_code_lines(path: &Path) -> usize {
    let text = std::fs::read_to_string(path).expect("read source file");
    let mut count = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if !trimmed.is_empty() && !trimmed.starts_with("//") {
            count += 1;
        }
    }
    count
}

pub fn capgate_cli_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("CAPGATE_BIN")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root");
    for rel in ["target/release/capgate", "target/debug/capgate"] {
        let candidate = repo_root.join(rel);
        if candidate.is_file() {
            return candidate;
        }
    }
    let status = std::process::Command::new("cargo")
        .args(["build", "--locked", "-p", "capgate-cli"])
        .current_dir(repo_root)
        .status()
        .expect("invoke cargo build capgate-cli");
    assert!(status.success(), "cargo build -p capgate-cli failed");
    repo_root.join("target/debug/capgate")
}
