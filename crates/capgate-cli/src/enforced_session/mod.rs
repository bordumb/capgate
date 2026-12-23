//! Single-user Linux `Enforced` FUSE session supervisor, portable VFS + `GatewayServer` IPC engine,
//! private `--changes review` overlay, and live `CapabilityKeyring` hot-reload (`Spec 0026`).

pub(crate) mod channel;
pub(crate) mod control;
#[cfg(target_os = "linux")]
mod fuse_bridge;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod ipc_source;
#[cfg(test)]
mod ipc_source_tests;
#[cfg(target_os = "linux")]
pub(crate) mod linux_sys;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod overlay;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod revocation;
pub(crate) mod setup;
#[cfg(target_os = "linux")]
mod startup_check;
#[cfg(target_os = "linux")]
mod terminal;
#[cfg(test)]
mod tests;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod types;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod vfs;

use self::channel::{ChannelGrant, ChannelTarget, Traffic};
#[cfg(target_os = "linux")]
use self::channel::{
    GatewayOpener, Lifecycle, LivenessGuard, OutboundConnector, PublicDialer, RunningEndpoint,
};
#[cfg(target_os = "linux")]
use self::control::{ControlEndpointGuard, RunningControlServer};
#[cfg(target_os = "linux")]
use self::ipc_source::{KeyringGatewaySource, SourceConnectParams};
#[cfg(target_os = "linux")]
use self::revocation::SessionRevocationTracker;
use self::setup::SessionSetup;
#[cfg(target_os = "linux")]
use self::setup::passed_env::SealGuard;
#[cfg(target_os = "linux")]
use self::terminal::{TerminalRelay, owner_has_terminal};
#[cfg(target_os = "linux")]
use self::types::OverlayBudgets;
#[cfg(target_os = "linux")]
use self::vfs::{EnforcedVfsEngine, VfsInitParams};
use capgate_protocol::{
    CanonicalName, DelegationChain, EncodedKey, EnforcementMode, ObjectId, to_hex,
};
#[cfg(target_os = "linux")]
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, GatewayServer, RuntimeError, ServerExportConfig,
    StateStore, WorkspaceExecutor,
    in_process::{GatewayObserver, InProcessPort},
    local_session::{PrepareEnforcedParams, PreparedEnforcedSession, WorkspaceTreeSnapshot},
    operations::ExportPaths,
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

/// Directory tree an embedded gateway serves, and how much of it must equal the session snapshot
/// before the child starts.
#[derive(Clone, Copy)]
pub(crate) enum BackingTree<'a> {
    /// The session store's own managed workspace revision.
    ManagedHead,
    /// A provisioned directory whose whole tree must match (`--workspace-dir`).
    WholeDirectory(&'a Path),
    /// A provisioned directory of which only the granted subset must match. Files outside the
    /// grant are never scanned and stay denied by the gateway (`Spec 0029 §2.2`).
    GrantedSubset(&'a Path),
}

impl<'a> BackingTree<'a> {
    const fn provisioned_dir(self) -> Option<&'a Path> {
        match self {
            Self::ManagedHead => None,
            Self::WholeDirectory(dir) | Self::GrantedSubset(dir) => Some(dir),
        }
    }
}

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
        backing_tree: BackingTree<'a>,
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
    /// The one outside destination this session may reach, if any.
    pub channel: Option<ChannelGrant>,
    pub setup: SessionSetup,
    pub command: &'a [String],
}

/// What a finished enforced session leaves for the caller to report.
pub(crate) struct EnforcedSessionEnd {
    pub view: LocalSessionView,
    /// Present only when the session had a channel.
    pub traffic: Option<Traffic>,
    /// One line for each changed file that was not kept, because it contained a passed value.
    pub held_back: Vec<String>,
}

/// A connection that a running session was started with.
pub(crate) struct OpenConnection {
    pub session_id: ObjectId,
    pub target: ChannelTarget,
}

/// Connections of running sessions whose grant starts at `root_chain_id` (`Spec 0031 §3.4`).
/// One that was revoked by itself stays listed until its session ends.
pub(crate) fn list_open_connections(
    sessions_dir: &Path,
    root_chain_id: ObjectId,
) -> Result<Vec<OpenConnection>, String> {
    let store = LocalSessionStore::open_or_init(sessions_dir).map_err(|e| e.to_string())?;
    let grants = store
        .list_running_connection_grants(root_chain_id)
        .map_err(|e| e.to_string())?;
    grants
        .into_iter()
        .map(|(session_id, raw)| {
            let chain = DelegationChain::decode_exact(&raw).map_err(|e| e.to_string())?;
            let leaf = chain.hops().last().ok_or("empty connection grant")?;
            let target =
                ChannelTarget::from_scope(&leaf.body().scope).map_err(|e| e.to_string())?;
            Ok(OpenConnection { session_id, target })
        })
        .collect()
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
) -> Result<EnforcedSessionEnd, String> {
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
    if req.channel.is_some()
        && matches!(req.gateway_mode, EnforcedGatewayMode::ExternalSocket { .. })
    {
        return Err("an outside connection needs a session that runs its own gateway".into());
    }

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
            &req.channel,
            &req.setup.programs,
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
            backing_tree,
            export_paths,
        } => {
            let _ = (gateway_key_path, export_paths);
            if let Some(dir) = backing_tree.provisioned_dir()
                && !dir.is_dir()
            {
                return Err(format!(
                    "workspace directory '{}' does not exist",
                    dir.display()
                ));
            }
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
) -> Result<EnforcedSessionEnd, String> {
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

    let (embedded_gw, gw_sock, gw_pub) = prepare_gateway_endpoint(&req, &prepared)?;
    if embedded_gw.is_some() {
        req.store
            .publish_session_gateway_socket(prepared.session_id, &gw_sock)
            .map_err(|e| e.to_string())?;
    }
    if let Some(channel) = &req.channel {
        req.store
            .save_connection_grant(prepared.session_id, channel.chain_bytes())
            .map_err(|e| e.to_string())?;
    }
    let (forbidden_dirs, forbidden_files) =
        collect_forbidden_host_paths(&req, &ctl_guard, embedded_gw.as_ref(), &gw_sock);
    let mut env_pairs = req.env_allowlist.scrubbed_env_pairs(
        prepared.session_id,
        Path::new("/scratch"),
        Path::new("/scratch/home"),
        Path::new("/scratch/tmp"),
    );
    let git_in_grant =
        capgate_protocol::ResourceScope::parse_fs(capgate_protocol::MatchMode::Exact, ".git")
            .is_ok_and(|scope| {
                capgate_protocol::carve_out_rule_matches(
                    &prepared.primary_include,
                    &prepared.primary_excludes,
                    &scope,
                )
            });
    let git_in_snapshot = prepared
        .base_snapshot
        .entries()
        .keys()
        .any(|p| p == ".git" || p.starts_with(".git/"));
    let install_git_refusal_shim = !git_in_grant && !git_in_snapshot;
    if install_git_refusal_shim {
        if let Some((_, path_val)) = env_pairs.iter_mut().find(|(k, _)| *k == "PATH") {
            *path_val = format!("{}:{path_val}", linux_sys::GUEST_GIT_SHIM_DIR);
        } else {
            env_pairs.push((
                "PATH",
                format!("{}:/usr/bin:/bin", linux_sys::GUEST_GIT_SHIM_DIR),
            ));
        }
    }

    // Fork the namespace child BEFORE spawning background threads in the supervisor process!
    let spawned = linux_sys::spawn_isolated_fuse_child(linux_sys::LinuxChildSpec {
        read_only_mount: req.changes == SessionChangesMode::ReadOnly,
        forbidden_dirs,
        forbidden_files,
        env_pairs,
        with_endpoint: req.channel.is_some(),
        with_terminal: owner_has_terminal(),
        install_git_refusal_shim,
        programs: req.setup.programs.clone(),
        passed: req.setup.passed.clone(),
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
    mut req: EnforcedSessionRequest<'_>,
    primary_chain: DelegationChain,
    prepared: PreparedEnforcedSession,
    (ctl_guard, ctl_listener): (ControlEndpointGuard, std::os::unix::net::UnixListener),
    (embedded_gw, gw_sock, gw_pub): (Option<PreparedEmbeddedGateway>, PathBuf, EncodedKey),
    spawned: linux_sys::SpawnedLinuxChild,
) -> Result<EnforcedSessionEnd, String> {
    let _signals = linux_sys::SignalHandlerGuard::install()
        .map_err(|e| format!("install signal handlers: {e}"))?;
    let terminal = spawned
        .terminal
        .map(TerminalRelay::start)
        .transpose()
        .map_err(|e| format!("connect session terminal: {e}"))?;
    let channel = match (req.channel.take(), spawned.endpoint, embedded_gw.as_ref()) {
        (Some(grant), Some(listener), Some(gateway)) => {
            Some(gateway.start_channel(grant, listener, req.epoch, &gw_pub)?)
        }
        _ => None,
    };
    let (mut channel, liveness) = channel.unzip();
    let revocation_tracker = embedded_gw
        .as_ref()
        .map(|_| Arc::new(SessionRevocationTracker::default()));
    let in_process_port = match embedded_gw.as_ref() {
        Some(gateway) => {
            let obs: Option<GatewayObserver> = revocation_tracker.as_ref().map(|tracker| {
                let t = Arc::clone(tracker);
                Arc::new(move |gw: &Gateway| t.sync_from_gateway(gw)) as GatewayObserver
            });
            Some(gateway.open_in_process_port(&req.leaf_key, &primary_chain, obs)?)
        }
        None => None,
    };
    let mut embedded_running = embedded_gw.map(|gateway| {
        gateway.spawn_serve_thread(liveness, revocation_tracker.as_ref().map(Arc::clone))
    });
    let session_id = prepared.session_id;
    let seal = Arc::new(SealGuard::new(req.setup.passed.clone(), || {
        prepared
            .base_snapshot
            .project_authorized(&prepared.primary_include, &prepared.primary_excludes)
    }));
    let engine = init_enforced_vfs_engine(
        req.leaf_key,
        primary_chain,
        req.epoch,
        match in_process_port {
            Some(port) => VfsGatewayEndpoint::InProcess {
                port,
                revocation: revocation_tracker,
            },
            None => VfsGatewayEndpoint::ExternalSocket {
                gateway_pub: gw_pub,
                gateway_socket: gw_sock,
                revocation: revocation_tracker,
            },
        },
        prepared,
        req.changes == SessionChangesMode::Review,
        req.now,
    )?;
    // Keeps the session visible as running until its edits are saved or this process dies.
    let _running = ctl_listener
        .try_clone()
        .map_err(|e| format!("hold session control socket: {e}"))?;
    let mut ctl_srv = RunningControlServer::spawn(
        ctl_guard,
        ctl_listener,
        Arc::clone(&engine),
        req.store.clone(),
        session_id,
        Arc::clone(&seal),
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
    drop(terminal);
    ctl_srv.shutdown();
    let traffic = channel.as_mut().map(RunningEndpoint::shutdown);
    let traffic = traffic.map(Traffic::without_startup_check);
    let degraded_detach = child_detach || !wait_for_fuse_drain(&fuse_done, fuse_join);
    let obs_closed = engine
        .lock()
        .map_err(|_| "VFS mutex poisoned on teardown".to_owned())?
        .close_observations();
    let settled = match embedded_running.take() {
        Some(mut emb) => emb.shutdown(),
        None => Ok(()),
    };
    let settled = obs_closed.and(settled);
    let final_overlay = engine
        .lock()
        .map_err(|_| "VFS mutex poisoned on teardown".to_owned())?
        .export_review_overlay()
        .map_err(|e| e.to_string())?;
    let (final_overlay, held_back) = match final_overlay {
        Some(staged) => {
            let (kept, held_back) = seal.hold_back(staged).map_err(|e| e.to_string())?;
            (Some(kept), held_back)
        }
        None => (None, Vec::new()),
    };
    if !held_back.is_empty() {
        req.store
            .save_review_notices(session_id, &held_back)
            .map_err(|e| e.to_string())?;
    }
    let view = req
        .store
        .finish_enforced_session(
            session_id,
            final_overlay.as_ref(),
            exit_code,
            degraded_detach,
        )
        .map_err(|e| e.to_string())?;
    // Keep the child's staged edits even when the audit log could not be settled.
    settled?;
    Ok(EnforcedSessionEnd {
        view,
        traffic,
        held_back,
    })
}

#[cfg(target_os = "linux")]
enum VfsGatewayEndpoint {
    InProcess {
        port: InProcessPort,
        revocation: Option<Arc<SessionRevocationTracker>>,
    },
    ExternalSocket {
        gateway_pub: EncodedKey,
        gateway_socket: PathBuf,
        revocation: Option<Arc<SessionRevocationTracker>>,
    },
}

#[cfg(target_os = "linux")]
fn init_enforced_vfs_engine(
    leaf_key: KeyPair,
    primary_chain: DelegationChain,
    epoch: &ValidatedEpoch,
    endpoint: VfsGatewayEndpoint,
    prepared: PreparedEnforcedSession,
    review_overlay: bool,
    now: u64,
) -> Result<Arc<std::sync::Mutex<EnforcedVfsEngine>>, String> {
    let source = match endpoint {
        VfsGatewayEndpoint::InProcess { port, revocation } => {
            KeyringGatewaySource::connect_in_process(
                leaf_key,
                primary_chain,
                epoch.clone(),
                port,
                now,
                revocation,
            )?
        }
        VfsGatewayEndpoint::ExternalSocket {
            gateway_pub,
            gateway_socket,
            revocation,
        } => KeyringGatewaySource::connect_primary_with_revocation(
            SourceConnectParams {
                leaf_key,
                primary_chain,
                epoch: epoch.clone(),
                gateway_pub,
                gateway_socket,
                now,
            },
            revocation,
        )?,
    };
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
    prepared: &PreparedEnforcedSession,
) -> Result<(Option<PreparedEmbeddedGateway>, PathBuf, EncodedKey), String> {
    match &req.gateway_mode {
        EnforcedGatewayMode::ExternalSocket {
            socket_path,
            gateway_pub,
        } => Ok((None, socket_path.to_path_buf(), gateway_pub.clone())),
        EnforcedGatewayMode::EmbeddedState {
            state_path,
            gateway_key,
            backing_tree,
            export_paths,
            ..
        } => {
            let (bound_root, view_root) = verify_backing_tree(*backing_tree, prepared)?;
            let pub_key = gateway_key.public_key().clone();
            let gw_kp = KeyPair::from_secret_bytes(&gateway_key.to_secret_bytes())
                .map_err(|e| e.to_string())?;
            let prep = PreparedEmbeddedGateway::bind(
                state_path,
                &req.epoch.policy().deployment,
                bound_root,
                view_root,
                gw_kp,
                export_paths.map(|(j, s)| ServerExportConfig {
                    jsonl_path: j.to_path_buf(),
                    sidecar_path: s.to_path_buf(),
                }),
            )?;
            let sock = prep.socket_path().to_path_buf();
            Ok((Some(prep), sock, pub_key))
        }
    }
}

/// Resolve `(bound_root, materialized_view_root)` and require the live tree to equal the session
/// snapshot over the bound extent. Keeps `bound_root` pinned for `WorkspaceChanged` detection
/// while serving symlink-free regular files from `prepared.head.tree_path()`.
#[cfg(target_os = "linux")]
fn verify_backing_tree<'a>(
    tree: BackingTree<'a>,
    prepared: &'a PreparedEnforcedSession,
) -> Result<(&'a Path, &'a Path), String> {
    let head_root = prepared.head.tree_path();
    let (bound_root, live) = match tree {
        BackingTree::ManagedHead => (head_root, WorkspaceTreeSnapshot::scan_dir(head_root, false)),
        BackingTree::WholeDirectory(root) => (root, WorkspaceTreeSnapshot::scan_dir(root, false)),
        BackingTree::GrantedSubset(root) => (
            root,
            WorkspaceTreeSnapshot::scan_subset_dir(
                root,
                &prepared.primary_include,
                &prepared.primary_excludes,
            ),
        ),
    };
    if live.map_err(|e| e.to_string())? != prepared.base_snapshot {
        return Err(
            "provisioned workspace files disagree with the managed workspace head snapshot".into(),
        );
    }
    Ok((bound_root, head_root))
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
    if let EnforcedGatewayMode::EmbeddedState { backing_tree, .. } = &req.gateway_mode
        && let Some(ws) = backing_tree.provisioned_dir()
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
        dirs.push(capgate_runtime::pending_observations_dir(&st_canon));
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
    gateway: Arc<std::sync::Mutex<Gateway>>,
    connector: Arc<OutboundConnector>,
    exports: Option<ServerExportConfig>,
}

#[cfg(target_os = "linux")]
fn export_paths(cfg: Option<&ServerExportConfig>) -> Option<ExportPaths<'_>> {
    cfg.map(|c| ExportPaths {
        jsonl: &c.jsonl_path,
        sidecar: &c.sidecar_path,
    })
}

#[cfg(target_os = "linux")]
impl PreparedEmbeddedGateway {
    fn bind(
        state_path: &Path,
        expected_deployment: &capgate_protocol::Deployment,
        workspace_root: &Path,
        materialized_view_root: &Path,
        gateway_key: KeyPair,
        exports: Option<ServerExportConfig>,
    ) -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        let store = StateStore::open_existing(state_path, expected_deployment)
            .map_err(|e| e.to_string())?;
        let hwm = store.clock_high_water().map_err(|e| e.to_string())?;
        let clock = AnchoredClock::from_system_checked(hwm).map_err(|e| e.to_string())?;
        let exec = WorkspaceExecutor::open_with_materialized_view(
            workspace_root,
            materialized_view_root,
            EnforcementMode::Enforced,
            "enforced-session-exec",
        )
        .map_err(|e| e.to_string())?;
        let mut gateway = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gateway_key,
            exec,
            clock,
        )
        .map_err(|e| e.to_string())?;
        // Always registered: an earlier session on this state may have left a connection to settle.
        // Without a grant, no action can reach it.
        let connector = Arc::new(OutboundConnector::new(PublicDialer::default()));
        gateway
            .register_adapter(connector.clone())
            .map_err(|e| e.to_string())?;
        gateway
            .settle_before_serving(export_paths(exports.as_ref()))
            .map_err(|e| format!("settle embedded gateway state: {e}"))?;
        let nonce = random_object_id().map_err(|e| e.to_string())?;
        let short = &to_hex(nonce.as_bytes())[..16];
        let dir = std::env::temp_dir().join(format!("cg-egw-{short}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("create embedded gateway dir: {e}"))?;
        let sock_path = dir.join("gw.sock");
        let server = match GatewayServer::bind(&gateway, &sock_path, 0o600, exports.clone()) {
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
            gateway: Arc::new(std::sync::Mutex::new(gateway)),
            connector,
            exports,
        })
    }

    fn open_in_process_port(
        &self,
        leaf_key: &KeyPair,
        primary_chain: &DelegationChain,
        observer: Option<GatewayObserver>,
    ) -> Result<InProcessPort, String> {
        InProcessPort::open(
            Arc::clone(&self.gateway),
            self.exports.clone(),
            leaf_key,
            primary_chain,
            observer,
        )
        .map_err(|e| format!("open in-process gateway port: {e}"))
    }

    /// Serve the session's endpoint. The returned guard must move to the gateway thread, which
    /// closes the channel as soon as it commits a revocation.
    fn start_channel(
        &self,
        grant: ChannelGrant,
        listener: std::net::TcpListener,
        epoch: &ValidatedEpoch,
        gateway_pub: &EncodedKey,
    ) -> Result<(RunningEndpoint, LivenessGuard), String> {
        let lifecycle = Arc::new(Lifecycle::default());
        let liveness = LivenessGuard::new(Arc::clone(&lifecycle), grant.revocation_keys(epoch)?);
        let (target, expires_at) = (grant.target().clone(), grant.expires_at());
        let opener = GatewayOpener::new(
            grant,
            epoch.policy().clone(),
            (self.sock_path.clone(), gateway_pub.clone()),
            Arc::clone(&self.connector),
        )?;
        let endpoint = RunningEndpoint::start(listener, target, opener, lifecycle, expires_at)
            .map_err(|e| format!("start session endpoint: {e}"))?;
        Ok((endpoint, liveness))
    }

    fn dir_path(&self) -> &Path {
        &self.dir
    }

    fn socket_path(&self) -> &Path {
        &self.sock_path
    }

    fn spawn_serve_thread(
        self,
        mut liveness: Option<LivenessGuard>,
        revocation: Option<Arc<SessionRevocationTracker>>,
    ) -> EmbeddedGatewayGuard {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let Self {
            dir,
            sock_path,
            server,
            gateway,
            connector: _,
            exports,
        } = self;
        let join = std::thread::spawn(move || {
            let served = server.serve_shared_observed(
                Arc::clone(&gateway),
                u64::MAX,
                &stop_flag,
                |gateway| {
                    if let Some(guard) = &mut liveness {
                        guard.check(gateway.store());
                    }
                    if let Some(tracker) = &revocation {
                        tracker.sync_from_gateway(gateway);
                    }
                },
            );
            if let Some(tracker) = &revocation {
                tracker.mark_halted();
            }
            drop(liveness);
            let mut gw = gateway
                .lock()
                .map_err(|_| RuntimeError::State("embedded gateway mutex poisoned".into()))?;
            gw.settle_after_serving(export_paths(exports.as_ref()), served)
                .map(|_| ())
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
    join: Option<std::thread::JoinHandle<Result<(), RuntimeError>>>,
}

#[cfg(target_os = "linux")]
impl EmbeddedGatewayGuard {
    /// Stop serving, then report whether the final checkpoint and export succeeded.
    fn shutdown(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        let settled = match self.join.take() {
            Some(handle) => match handle.join() {
                Ok(result) => result.map_err(|e| format!("settle embedded gateway state: {e}")),
                Err(_) => Err("embedded gateway thread panicked".to_owned()),
            },
            None => Ok(()),
        };
        let _ = std::fs::remove_file(&self.sock_path);
        let _ = std::fs::remove_dir_all(&self.dir);
        settled
    }
}

#[cfg(target_os = "linux")]
impl Drop for EmbeddedGatewayGuard {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
