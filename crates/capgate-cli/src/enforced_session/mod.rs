//! Single-user Linux `Enforced` FUSE session supervisor, portable VFS + `GatewayServer` IPC engine,
//! private `--changes review` overlay, and live `CapabilityKeyring` hot-reload (`Spec 0026`).

pub(crate) mod control;
#[cfg(target_os = "linux")]
mod fuse_bridge;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod ipc_source;
#[cfg(target_os = "linux")]
pub(crate) mod linux_sys;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod overlay;
#[cfg(test)]
mod tests;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod types;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod vfs;

#[cfg(target_os = "linux")]
use self::control::{ControlEndpointGuard, RunningControlServer};
#[cfg(target_os = "linux")]
use self::ipc_source::{KeyringGatewaySource, SourceConnectParams};
#[cfg(target_os = "linux")]
use self::types::OverlayBudgets;
#[cfg(target_os = "linux")]
use self::vfs::{EnforcedVfsEngine, VfsInitParams};
use capgate_protocol::{
    CanonicalName, DelegationChain, EncodedKey, EnforcementMode, ObjectId, to_hex,
};
#[cfg(target_os = "linux")]
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, GatewayServer, StateStore, WorkspaceExecutor,
    local_session::{PrepareEnforcedParams, WorkspaceTreeSnapshot},
    random_object_id,
};
use capgate_runtime::{
    HostContainmentCapabilities,
    local_session::{
        LocalSessionLifecycle, LocalSessionStore, LocalSessionView, ScrubbedEnvAllowlist,
        SessionChangesMode, verify_session_mode_with_supervisor,
    },
};
use capgate_sdk::{KeyPair, ValidatedEpoch};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Gateway IPC connection source for an `Enforced` session (`--socket` split custody or embedded `--state`).
pub(crate) enum EnforcedGatewayMode<'a> {
    ExternalSocket {
        socket_path: &'a Path,
        gateway_pub: EncodedKey,
    },
    EmbeddedState {
        state_path: &'a Path,
        gateway_key: Box<KeyPair>,
        gateway_key_path: &'a Path,
        workspace_dir: Option<&'a Path>,
        export_paths: Option<(&'a Path, &'a Path)>,
    },
}

pub(crate) struct EnforcedSessionRequest<'a> {
    pub store: &'a LocalSessionStore,
    pub workspace_name: CanonicalName,
    pub changes: SessionChangesMode,
    pub session_id: Option<ObjectId>,
    pub worker_chain_bytes: &'a [u8],
    pub leaf_key: KeyPair,
    pub epoch: &'a ValidatedEpoch,
    pub gateway_mode: EnforcedGatewayMode<'a>,
    pub host_feature_paths: Vec<PathBuf>,
    pub host_caps: &'a HostContainmentCapabilities,
    pub env_allowlist: &'a ScrubbedEnvAllowlist,
    pub now: u64,
    pub command: &'a [String],
}

/// Install a newly approved `.cap` chain into a live running `Enforced` session (`Spec 0026 §3.3.1`).
pub(crate) fn install_chain_into_live_session(
    session_store: &LocalSessionStore,
    session_id: ObjectId,
    chain_bytes: &[u8],
) -> Result<(), String> {
    let view = session_store
        .inspect_session(session_id)
        .map_err(|e| format!("inspect session {}: {e}", to_hex(session_id.as_bytes())))?;
    if view.mode() != EnforcementMode::Enforced {
        return Err("live keyring hot-reload requires an EnforcementMode::Enforced session".into());
    }
    if view.status() != LocalSessionLifecycle::Active {
        return Err(format!(
            "session {} is not active (status={})",
            to_hex(session_id.as_bytes()),
            view.status().as_str()
        ));
    }
    let sock = session_store
        .read_active_enforced_control_socket(session_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "enforced session has no active supervisor control socket".to_owned())?;
    control::send_control_install_chain(&sock, chain_bytes)
}

/// Notify a live running `Enforced` `--changes review` supervisor (if still mounted) to flip its
/// overlay generation to frozen and materialize `sessions/<id>/view/` before sealing `candidate.snap`.
pub(crate) fn notify_live_session_freeze_if_active(
    session_store: &LocalSessionStore,
    session_id: ObjectId,
) -> Result<bool, String> {
    let Some(sock) = session_store
        .read_active_enforced_control_socket(session_id)
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    control::send_control_freeze(&sock)?;
    Ok(true)
}

/// Execute `capgate run --mode enforced` (or `--mode auto` when `Policy.mode == Enforced`).
/// Fails closed before spawning the child or creating active session state whenever any Linux
/// kernel prerequisite or preflight check is missing (`Spec 0026 §2, §3.1`).
pub(crate) fn run_enforced_fuse_session(
    req: EnforcedSessionRequest<'_>,
) -> Result<LocalSessionView, String> {
    if req.command.is_empty() {
        return Err("capgate run requires a command after '--'".into());
    }
    let _ = verify_session_mode_with_supervisor(
        Some(EnforcementMode::Enforced),
        req.epoch.policy().mode,
        req.host_caps,
        cfg!(target_os = "linux"),
    )
    .map_err(|e| e.to_string())?;
    let primary_chain =
        DelegationChain::decode_exact(req.worker_chain_bytes).map_err(|e| e.to_string())?;
    let leaf_hop = primary_chain
        .hops()
        .last()
        .ok_or_else(|| "empty worker grant chain".to_owned())?;
    if leaf_hop.body().child != req.leaf_key.public_key() {
        return Err("--leaf-key does not match --grant terminal child public key".into());
    }
    validate_gateway_mode_inputs(&req.gateway_mode)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            &req.store,
            &req.workspace_name,
            req.changes,
            req.session_id,
            &req.host_feature_paths,
            req.env_allowlist,
            req.now,
        );
        Err(format!(
            "enforced FUSE session unavailable on host '{}' (missing: {}); refusing silent fallback to cooperative mode",
            req.host_caps.os(),
            req.host_caps.missing_enforced_prerequisites().join(", ")
        ))
    }

    #[cfg(target_os = "linux")]
    {
        run_enforced_on_linux(req, primary_chain)
    }
}

fn validate_gateway_mode_inputs(mode: &EnforcedGatewayMode<'_>) -> Result<(), String> {
    match mode {
        EnforcedGatewayMode::ExternalSocket {
            socket_path,
            gateway_pub,
        } => {
            if !gateway_pub.suite.is_base_suite() {
                return Err("--gateway-pub must use a base ReceiptSigner suite".into());
            }
            if !socket_path.exists() {
                return Err(format!(
                    "gateway socket '{}' does not exist",
                    socket_path.display()
                ));
            }
            Ok(())
        }
        EnforcedGatewayMode::EmbeddedState {
            state_path,
            gateway_key,
            gateway_key_path,
            workspace_dir,
            export_paths,
        } => {
            let _ = (gateway_key_path, workspace_dir, export_paths);
            if !gateway_key.suite().is_base_suite() {
                return Err("--gateway-key must use a base ReceiptSigner suite".into());
            }
            if !state_path.exists() {
                return Err(format!(
                    "gateway state database '{}' does not exist",
                    state_path.display()
                ));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn run_enforced_on_linux(
    req: EnforcedSessionRequest<'_>,
    primary_chain: DelegationChain,
) -> Result<LocalSessionView, String> {
    linux_sys::harden_supervisor_dumpable()?;
    linux_sys::validate_stdio_descriptors()?;
    let (ctl_guard, ctl_listener) = ControlEndpointGuard::bind_private()?;
    let (live_state_opt, bound_dep) = open_preflight_state(&req)?;
    let prepared = req
        .store
        .prepare_enforced_session(PrepareEnforcedParams {
            workspace_name: &req.workspace_name,
            changes: req.changes,
            session_id: req.session_id,
            worker_chain_bytes: req.worker_chain_bytes,
            epoch: req.epoch,
            live_state: live_state_opt.as_ref(),
            bound_state_deployment: bound_dep,
            control_socket_path: ctl_guard.socket_path(),
            now: req.now,
        })
        .map_err(|e| e.to_string())?;
    drop(live_state_opt);

    let (embedded_gw, gw_sock, gw_pub) =
        prepare_gateway_endpoint(&req, prepared.head.tree_path(), &prepared.base_snapshot)?;
    let (forbidden_dirs, forbidden_files) =
        collect_forbidden_host_paths(&req, &ctl_guard, embedded_gw.as_ref(), &gw_sock);
    let env_pairs = req.env_allowlist.scrubbed_env_pairs(
        prepared.session_id,
        Path::new("/scratch"),
        Path::new("/scratch/home"),
        Path::new("/scratch/tmp"),
    );

    // Fork the namespace child BEFORE spawning background threads in the supervisor process!
    let spawned = linux_sys::spawn_isolated_fuse_child(linux_sys::LinuxChildSpec {
        read_only_mount: req.changes == SessionChangesMode::ReadOnly,
        forbidden_dirs,
        forbidden_files,
        env_pairs,
        command: req.command.to_vec(),
    })?;
    run_enforced_supervisor_threads(
        req,
        primary_chain,
        prepared,
        (ctl_guard, ctl_listener),
        (embedded_gw, gw_sock, gw_pub),
        spawned,
    )
}

#[cfg(target_os = "linux")]
fn run_enforced_supervisor_threads(
    req: EnforcedSessionRequest<'_>,
    primary_chain: DelegationChain,
    prepared: capgate_runtime::local_session::PreparedEnforcedSession,
    (ctl_guard, ctl_listener): (ControlEndpointGuard, std::os::unix::net::UnixListener),
    (embedded_gw, gw_sock, gw_pub): (Option<PreparedEmbeddedGateway>, PathBuf, EncodedKey),
    spawned: linux_sys::SpawnedLinuxChild,
) -> Result<LocalSessionView, String> {
    let mut embedded_running = embedded_gw.map(PreparedEmbeddedGateway::spawn_serve_thread);
    let session_id = prepared.session_id;
    let engine = init_enforced_vfs_engine(
        req.leaf_key,
        primary_chain,
        req.epoch,
        (gw_pub, gw_sock, req.now),
        prepared,
        req.changes == SessionChangesMode::Review,
    )?;
    let mut ctl_srv = RunningControlServer::spawn(
        ctl_guard,
        ctl_listener,
        Arc::clone(&engine),
        req.store.clone(),
        session_id,
    );
    let (fuse_done, fuse_join) = spawn_fuse_worker(
        Arc::clone(&engine),
        spawned.fuse_file,
        spawned.host_uid,
        spawned.host_gid,
    );
    let (exit_code, child_detach) = linux_sys::supervise_child_until_exit(
        spawned.ready_writer,
        spawned.seccomp_sock,
        spawned.child_pid,
        spawned.blocked_dev,
        spawned.host_uid,
    )?;
    ctl_srv.shutdown();
    let degraded_detach = child_detach || !wait_for_fuse_drain(&fuse_done, fuse_join);
    if let Some(mut emb) = embedded_running.take() {
        emb.shutdown();
    }
    let final_overlay = engine
        .lock()
        .map_err(|_| "VFS mutex poisoned on teardown".to_owned())?
        .export_review_overlay()
        .map_err(|e| e.to_string())?;
    req.store
        .finish_enforced_session(
            session_id,
            final_overlay.as_ref(),
            exit_code,
            degraded_detach,
        )
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "linux")]
fn init_enforced_vfs_engine(
    leaf_key: KeyPair,
    primary_chain: DelegationChain,
    epoch: &ValidatedEpoch,
    (gateway_pub, gateway_socket, now): (EncodedKey, PathBuf, u64),
    prepared: capgate_runtime::local_session::PreparedEnforcedSession,
    review_overlay: bool,
) -> Result<Arc<std::sync::Mutex<EnforcedVfsEngine>>, String> {
    let source = KeyringGatewaySource::connect_primary(SourceConnectParams {
        leaf_key,
        primary_chain,
        epoch: epoch.clone(),
        gateway_pub,
        gateway_socket,
        now,
    })?;
    let engine = EnforcedVfsEngine::new(VfsInitParams {
        source,
        base_snapshot: prepared.base_snapshot,
        primary_include: prepared.primary_include,
        primary_excludes: prepared.primary_excludes,
        review_overlay,
        budgets: OverlayBudgets::default(),
    })?;
    Ok(Arc::new(std::sync::Mutex::new(engine)))
}

#[cfg(target_os = "linux")]
fn spawn_fuse_worker(
    engine: Arc<std::sync::Mutex<EnforcedVfsEngine>>,
    fuse_file: std::fs::File,
    uid: u32,
    gid: u32,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let fuse_done = Arc::new(AtomicBool::new(false));
    let fuse_done_flag = Arc::clone(&fuse_done);
    let join = std::thread::spawn(move || {
        let _ = fuse_bridge::LinuxFuseBridge::serve_fd(engine, fuse_file, uid, gid);
        fuse_done_flag.store(true, Ordering::SeqCst);
    });
    (fuse_done, join)
}

#[cfg(target_os = "linux")]
fn open_preflight_state(
    req: &EnforcedSessionRequest<'_>,
) -> Result<(Option<StateStore>, Option<capgate_protocol::Deployment>), String> {
    match req.gateway_mode {
        EnforcedGatewayMode::ExternalSocket { .. } => Ok((None, None)),
        EnforcedGatewayMode::EmbeddedState { state_path, .. } => {
            let dep = req.epoch.policy().deployment.clone();
            let st = StateStore::open_existing(state_path, &dep).map_err(|e| e.to_string())?;
            Ok((Some(st), Some(dep)))
        }
    }
}

#[cfg(target_os = "linux")]
fn prepare_gateway_endpoint(
    req: &EnforcedSessionRequest<'_>,
    backing_tree_dir: &Path,
    expected_snapshot: &WorkspaceTreeSnapshot,
) -> Result<(Option<PreparedEmbeddedGateway>, PathBuf, EncodedKey), String> {
    match &req.gateway_mode {
        EnforcedGatewayMode::ExternalSocket {
            socket_path,
            gateway_pub,
        } => Ok((None, socket_path.to_path_buf(), gateway_pub.clone())),
        EnforcedGatewayMode::EmbeddedState {
            state_path,
            gateway_key,
            workspace_dir,
            export_paths,
            ..
        } => {
            let ws_root = workspace_dir.unwrap_or(backing_tree_dir);
            let live_snap =
                WorkspaceTreeSnapshot::scan_dir(ws_root, false).map_err(|e| e.to_string())?;
            if &live_snap != expected_snapshot {
                return Err(
                    "provisioned --workspace-dir tree disagrees with managed workspace head snapshot"
                        .into(),
                );
            }
            let pub_key = gateway_key.public_key().clone();
            let gw_kp = KeyPair::from_secret_bytes(&gateway_key.to_secret_bytes())
                .map_err(|e| e.to_string())?;
            let prep = PreparedEmbeddedGateway::bind(
                state_path,
                &req.epoch.policy().deployment,
                ws_root,
                gw_kp,
                export_paths.map(|(j, s)| (j.to_path_buf(), s.to_path_buf())),
            )?;
            let sock = prep.socket_path().to_path_buf();
            Ok((Some(prep), sock, pub_key))
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_forbidden_host_paths(
    req: &EnforcedSessionRequest<'_>,
    ctl_guard: &ControlEndpointGuard,
    embedded: Option<&PreparedEmbeddedGateway>,
    gw_sock: &Path,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut dirs = vec![
        canonical_or_owned(req.store.root_path()),
        ctl_guard.dir_path().to_path_buf(),
    ];
    if let Some(emb) = embedded {
        dirs.push(emb.dir_path().to_path_buf());
    }
    if let EnforcedGatewayMode::EmbeddedState {
        workspace_dir: Some(ws),
        ..
    } = &req.gateway_mode
    {
        dirs.push(canonical_or_owned(ws));
    }

    let mut files = vec![gw_sock.to_path_buf()];
    for p in &req.host_feature_paths {
        files.push(canonical_or_owned(p));
    }
    if let EnforcedGatewayMode::EmbeddedState {
        state_path,
        gateway_key_path,
        ..
    } = &req.gateway_mode
    {
        let st_canon = canonical_or_owned(state_path);
        let base_s = st_canon.display().to_string();
        files.push(st_canon);
        for suffix in ["-wal", "-shm", ".lock"] {
            files.push(PathBuf::from(format!("{base_s}{suffix}")));
        }
        files.push(canonical_or_owned(gateway_key_path));
    }
    (dirs, files)
}

#[cfg(target_os = "linux")]
fn wait_for_fuse_drain(fuse_done: &AtomicBool, fuse_join: std::thread::JoinHandle<()>) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !fuse_done.load(Ordering::SeqCst) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = fuse_join.join();
    true
}

#[cfg(target_os = "linux")]
fn canonical_or_owned(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

#[cfg(target_os = "linux")]
struct PreparedEmbeddedGateway {
    dir: PathBuf,
    sock_path: PathBuf,
    server: GatewayServer,
    gateway: Gateway,
}

#[cfg(target_os = "linux")]
impl PreparedEmbeddedGateway {
    fn bind(
        state_path: &Path,
        expected_deployment: &capgate_protocol::Deployment,
        workspace_root: &Path,
        gateway_key: KeyPair,
        export_paths: Option<(PathBuf, PathBuf)>,
    ) -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        let nonce = random_object_id().map_err(|e| e.to_string())?;
        let short = &to_hex(nonce.as_bytes())[..16];
        let dir = std::env::temp_dir().join(format!("cg-egw-{short}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("create embedded gateway dir: {e}"))?;
        let sock_path = dir.join("gw.sock");
        let store = StateStore::open_existing(state_path, expected_deployment)
            .map_err(|e| e.to_string())?;
        let hwm = store.clock_high_water().map_err(|e| e.to_string())?;
        let clock = AnchoredClock::from_system_checked(hwm).map_err(|e| e.to_string())?;
        let exec = WorkspaceExecutor::open(
            workspace_root,
            EnforcementMode::Enforced,
            "enforced-session-exec",
        )
        .map_err(|e| e.to_string())?;
        let gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gateway_key,
            exec,
            clock,
        )
        .map_err(|e| e.to_string())?;
        let export_cfg =
            export_paths.map(
                |(jsonl_path, sidecar_path)| capgate_runtime::ServerExportConfig {
                    jsonl_path,
                    sidecar_path,
                },
            );
        let server = match GatewayServer::bind(&gw, &sock_path, 0o600, export_cfg) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!("bind embedded GatewayServer: {e}"));
            }
        };
        Ok(Self {
            dir,
            sock_path,
            server,
            gateway: gw,
        })
    }

    fn dir_path(&self) -> &Path {
        &self.dir
    }

    fn socket_path(&self) -> &Path {
        &self.sock_path
    }

    fn spawn_serve_thread(self) -> EmbeddedGatewayGuard {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let dir = self.dir;
        let sock_path = self.sock_path;
        let server = self.server;
        let mut gateway = self.gateway;
        let join = std::thread::spawn(move || {
            let _ = server.serve_until_stopped(&mut gateway, u64::MAX, &stop_flag);
        });
        EmbeddedGatewayGuard {
            dir,
            sock_path,
            stop,
            join: Some(join),
        }
    }
}

#[cfg(target_os = "linux")]
struct EmbeddedGatewayGuard {
    dir: PathBuf,
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl EmbeddedGatewayGuard {
    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&self.sock_path);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.sock_path);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "linux")]
impl Drop for EmbeddedGatewayGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}
