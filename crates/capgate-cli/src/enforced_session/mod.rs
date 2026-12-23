//! OS-independent `Enforced` session engine, typed [`port::SessionDeliveryPort`], host-guest
//! [`link`] adapter, private `--changes review` overlay, and live `CapabilityKeyring` hot-reload
//! (`Spec 0026`, `Spec 0033 §3.1`).
//!
//! Only the Linux kernel containment adapters (`fuse_bridge`, `linux_sys`, `startup_check`,
//! `terminal`) are `target_os = "linux"`. All authority checks, open-handle revocation cutoffs,
//! Spec 0038 read-log batching, keyring hot-reload, review staging, and outbound channel policy
//! compile and run identically on macOS and Linux.

pub(crate) mod channel;
pub(crate) mod control;
#[cfg(test)]
mod delivery_conformance_tests;
#[cfg(target_os = "linux")]
mod fuse_bridge;
pub(crate) mod ipc_source;
#[cfg(test)]
mod ipc_source_tests;
pub(crate) mod link;
#[cfg(target_os = "linux")]
pub(crate) mod linux_sys;
pub(crate) mod macos;
pub(crate) mod overlay;
pub(crate) mod port;
pub(crate) mod revocation;
pub(crate) mod setup;
#[cfg(target_os = "linux")]
mod startup_check;
#[cfg(target_os = "linux")]
mod terminal;
#[cfg(test)]
mod tests;
pub(crate) mod types;
pub(crate) mod vfs;

use self::channel::{
    ChannelGrant, ChannelTarget, GatewayOpener, Lifecycle, LivenessGuard, OutboundConnector,
    PublicDialer, RunningEndpoint, Traffic,
};
use self::control::{ControlEndpointGuard, RunningControlServer};
use self::ipc_source::{KeyringGatewaySource, SourceConnectParams};
#[cfg(any(target_os = "linux", test))]
use self::link::host::HostLinkOutcome;
#[cfg(any(target_os = "linux", test))]
use self::link::host::{SingleAcceptLinkServer, serve_host_link_with_shutdown};
use self::link::wire::GuestSessionStart;
#[cfg(any(target_os = "linux", test))]
use self::port::SessionDeliveryPort;
use self::revocation::SessionRevocationTracker;
use self::setup::{SessionSetup, passed_env::SealGuard};
#[cfg(target_os = "linux")]
use self::terminal::{TerminalRelay, owner_has_terminal};
use self::types::OverlayBudgets;
use self::vfs::{EnforcedVfsEngine, VfsInitParams};
use capgate_protocol::{
    CanonicalName, DelegationChain, EncodedKey, EnforcementMode, ObjectId, ProfileId, to_hex,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, GatewayServer, HostContainmentCapabilities,
    RuntimeError, ServerExportConfig, StateStore, WorkspaceExecutor,
    in_process::{GatewayObserver, InProcessPort},
    local_session::{
        BackingTreeReader, LocalSessionLifecycle, LocalSessionStore, LocalSessionView,
        PrepareEnforcedParams, PreparedEnforcedSession, ScrubbedEnvAllowlist, SessionChangesMode,
        WorkspaceTreeSnapshot, verify_session_mode_with_supervisor,
    },
    operations::ExportPaths,
    random_object_id,
};
use capgate_sdk::{KeyPair, ValidatedEpoch};
use std::io::IsTerminal;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
#[cfg(any(target_os = "linux", test))]
use std::time::Duration;

const GUEST_GIT_SHIM_PATH_DIR: &str = "/run/capgate/bin";
#[cfg(any(target_os = "linux", test))]
const LINK_ACCEPT_TIMEOUT: Duration = Duration::from_secs(20);

/// Directory tree an embedded gateway serves, and how much of it must equal the session snapshot
/// before the child starts.
#[derive(Clone)]
pub(crate) enum BackingTree<'a> {
    /// The session store's own managed workspace revision.
    ManagedHead,
    /// A provisioned directory whose whole tree must match (`--workspace-dir`).
    WholeDirectory(&'a Path),
    /// Lazy pinned host-tree reader indexed without reading untouched file bytes (`Spec 0037 §3.2`).
    LazyHostSubset {
        root: &'a Path,
        reader: Arc<dyn BackingTreeReader>,
    },
}

impl<'a> BackingTree<'a> {
    fn provisioned_dir(&self) -> Option<&'a Path> {
        match self {
            Self::ManagedHead => None,
            Self::WholeDirectory(dir) | Self::LazyHostSubset { root: dir, .. } => Some(dir),
        }
    }

    fn lazy_reader(&self) -> Option<Arc<dyn BackingTreeReader>> {
        match self {
            Self::LazyHostSubset { reader, .. } => Some(Arc::clone(reader)),
            Self::ManagedHead | Self::WholeDirectory(_) => None,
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
/// Fails closed before spawning the child or creating active session state whenever any host
/// prerequisite or preflight check is missing (`Spec 0026 §2, §3.1`, `Spec 0033 §3.1`).
pub(crate) fn run_enforced_fuse_session(
    req: EnforcedSessionRequest<'_>,
) -> Result<EnforcedSessionEnd, String> {
    if req.command.is_empty() {
        return Err("capgate run requires a command after '--'".into());
    }
    if req
        .host_feature_paths
        .iter()
        .any(|p| p.as_os_str().is_empty())
    {
        return Err("host feature probe path must not be empty".into());
    }
    let _ = verify_session_mode_with_supervisor(
        Some(EnforcementMode::Enforced),
        req.epoch.policy().mode,
        req.host_caps,
        cfg!(any(target_os = "linux", target_os = "macos")),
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

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("CAPGATE_ENFORCED_TRANSPORT").as_deref()
            == Some(std::ffi::OsStr::new("link"))
        {
            return run_enforced_linked_session(req, primary_chain, spawn_linux_guest_helper);
        }
        run_enforced_on_linux(req, primary_chain)
    }

    #[cfg(target_os = "macos")]
    {
        run_enforced_on_macos(req, primary_chain)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        // Preflight above always rejects unsupported hosts. Calling the OS-independent linked host
        // runner keeps the shared engine, delivery port, and link server compiled cleanly.
        run_enforced_linked_session(req, primary_chain, |_sock| {
            Err("no local guest containment adapter is attached on this host".into())
        })
    }
}

#[cfg(target_os = "macos")]
fn run_enforced_on_macos(
    req: EnforcedSessionRequest<'_>,
    primary_chain: DelegationChain,
) -> Result<EnforcedSessionEnd, String> {
    let store = req.store;
    let profile = req.epoch.policy().profile;
    let mut host = start_linked_host(req, primary_chain)?;
    let (exit_code, degraded_detach) = match macos::session::execute_macos_session(
        &host.engine,
        host.outbound_addr,
        &host.start_spec,
    ) {
        Ok(res) => res,
        Err(err) => {
            abort_host_services(
                &mut host.ctl_srv,
                host.channel.as_mut(),
                &host.engine,
                host.embedded_running.take(),
            );
            return Err(err);
        }
    };
    finalize_host_session(FinalizeSessionParams {
        store,
        session_id: host.session_id,
        profile,
        engine: &host.engine,
        seal: &host.seal,
        ctl_srv: &mut host.ctl_srv,
        channel: host.channel.as_mut(),
        embedded_running: host.embedded_running.take(),
        exit_code,
        degraded_detach,
        ran_startup_check: false,
    })
}

/// Shared, OS-independent host runtime for a two-process / linked enforced session
/// (`Spec 0033 §3.1, §3.5`).
///
/// Drives the exact same `PreparedEmbeddedGateway`, `EnforcedVfsEngine`, `SessionDeliveryPort`,
/// `RunningControlServer`, `SealGuard`, and `RunningEndpoint` as direct Linux FUSE sessions,
/// delegating only guest process attachment to `attach_guest`.
#[cfg(target_os = "linux")]
pub(crate) fn run_enforced_linked_session(
    req: EnforcedSessionRequest<'_>,
    primary_chain: DelegationChain,
    attach_guest: impl FnOnce(&Path) -> Result<LinkedGuestChild, String>,
) -> Result<EnforcedSessionEnd, String> {
    let store = req.store;
    #[cfg(target_os = "linux")]
    let _signals = linux_sys::SignalHandlerGuard::install()
        .map_err(|e| format!("install host session signals: {e}"))?;
    let profile = req.epoch.policy().profile;
    let mut host = start_linked_host(req, primary_chain)?;
    let outcome = run_link_exchange(
        attach_guest,
        &host.engine,
        host.outbound_addr,
        host.start_spec,
    );
    let HostLinkOutcome {
        exit_code,
        degraded_detach,
        ran_startup_check,
    } = match outcome {
        Ok(ok) => ok,
        Err(err) => {
            abort_host_services(
                &mut host.ctl_srv,
                host.channel.as_mut(),
                &host.engine,
                host.embedded_running.take(),
            );
            return Err(err);
        }
    };
    finalize_host_session(FinalizeSessionParams {
        store,
        session_id: host.session_id,
        profile,
        engine: &host.engine,
        seal: &host.seal,
        ctl_srv: &mut host.ctl_srv,
        channel: host.channel.as_mut(),
        embedded_running: host.embedded_running.take(),
        exit_code,
        degraded_detach,
        ran_startup_check,
    })
}

struct StartedLinkedHost {
    session_id: ObjectId,
    engine: Arc<Mutex<EnforcedVfsEngine>>,
    seal: Arc<SealGuard>,
    _running: std::os::unix::net::UnixListener,
    ctl_srv: RunningControlServer,
    channel: Option<RunningEndpoint>,
    outbound_addr: Option<std::net::SocketAddr>,
    embedded_running: Option<EmbeddedGatewayGuard>,
    start_spec: GuestSessionStart,
}

fn build_seal_guard(
    passed: setup::passed_env::PassedVariables,
    prepared: &PreparedEnforcedSession,
    delta_overlay: bool,
) -> Arc<SealGuard> {
    Arc::new(SealGuard::new(passed, || {
        if delta_overlay {
            WorkspaceTreeSnapshot::empty()
        } else {
            prepared
                .base_snapshot
                .project_authorized(&prepared.primary_include, &prepared.primary_excludes)
        }
    }))
}

fn lazy_reader_from_mode(mode: &EnforcedGatewayMode<'_>) -> Option<Arc<dyn BackingTreeReader>> {
    match mode {
        EnforcedGatewayMode::EmbeddedState { backing_tree, .. } => backing_tree.lazy_reader(),
        EnforcedGatewayMode::ExternalSocket { .. } => None,
    }
}

fn start_linked_host(
    mut req: EnforcedSessionRequest<'_>,
    primary_chain: DelegationChain,
) -> Result<StartedLinkedHost, String> {
    let (ctl_guard, ctl_listener) = ControlEndpointGuard::bind_private()?;
    let prepared = prepare_session_state(&req, ctl_guard.socket_path())?;
    let (embedded_gw, gw_sock, gw_pub) = prepare_gateway_endpoint(&req, &prepared)?;
    publish_session_metadata(&req, &prepared, embedded_gw.is_some(), &gw_sock)?;
    let (channel, liveness, outbound_addr) = unpack_started_channel(start_linked_channel(
        req.channel.take(),
        embedded_gw.as_ref(),
        req.epoch,
        &gw_pub,
    )?);
    let lazy_reader = lazy_reader_from_mode(&req.gateway_mode);
    let delta_overlay = lazy_reader.is_some();
    let start_spec = build_guest_start_spec(
        &req,
        &prepared,
        lazy_reader.as_deref(),
        outbound_addr.is_some(),
    );
    let seal = build_seal_guard(req.setup.passed.clone(), &prepared, delta_overlay);
    let (session_id, profile) = (prepared.session_id, req.epoch.policy().profile);
    let (engine, embedded_running) = start_host_engine(HostEngineParams {
        leaf_key: req.leaf_key,
        primary_chain,
        epoch: req.epoch,
        embedded_gw,
        gw_sock,
        gw_pub,
        liveness,
        prepared,
        lazy_reader,
        delta_overlay,
        review_overlay: req.changes == SessionChangesMode::Review,
        now: req.now,
    })?;
    let (running, ctl_srv) = spawn_linked_control(
        ctl_guard,
        ctl_listener,
        &engine,
        req.store,
        session_id,
        profile,
        &seal,
    )?;
    Ok(StartedLinkedHost {
        session_id,
        engine,
        seal,
        _running: running,
        ctl_srv,
        channel,
        outbound_addr,
        embedded_running,
        start_spec,
    })
}

fn unpack_started_channel(
    started: Option<StartedLinkedChannel>,
) -> (
    Option<RunningEndpoint>,
    Option<LivenessGuard>,
    Option<std::net::SocketAddr>,
) {
    match started {
        Some(ch) => (Some(ch.endpoint), Some(ch.liveness), Some(ch.addr)),
        None => (None, None, None),
    }
}

fn spawn_linked_control(
    ctl_guard: ControlEndpointGuard,
    ctl_listener: std::os::unix::net::UnixListener,
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    store: &LocalSessionStore,
    session_id: ObjectId,
    profile: ProfileId,
    seal: &Arc<SealGuard>,
) -> Result<(std::os::unix::net::UnixListener, RunningControlServer), String> {
    let running = ctl_listener
        .try_clone()
        .map_err(|e| format!("hold session control socket: {e}"))?;
    let ctl_srv = RunningControlServer::spawn(
        ctl_guard,
        ctl_listener,
        Arc::clone(engine),
        store.clone(),
        session_id,
        profile,
        Arc::clone(seal),
    );
    Ok((running, ctl_srv))
}

fn prepare_session_state(
    req: &EnforcedSessionRequest<'_>,
    control_socket_path: &Path,
) -> Result<PreparedEnforcedSession, String> {
    let (live_state_opt, bound_dep) = open_preflight_state(req)?;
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
            control_socket_path,
            now: req.now,
        })
        .map_err(|e| e.to_string())?;
    drop(live_state_opt);
    Ok(prepared)
}

struct StartedLinkedChannel {
    endpoint: RunningEndpoint,
    liveness: LivenessGuard,
    addr: std::net::SocketAddr,
}

fn start_linked_channel(
    channel: Option<ChannelGrant>,
    embedded_gw: Option<&PreparedEmbeddedGateway>,
    epoch: &ValidatedEpoch,
    gw_pub: &EncodedKey,
) -> Result<Option<StartedLinkedChannel>, String> {
    let (Some(grant), Some(gateway)) = (channel, embedded_gw) else {
        return Ok(None);
    };
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind host channel loopback listener: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("read host channel loopback addr: {e}"))?;
    let (endpoint, liveness) = gateway.start_channel(grant, listener, epoch, gw_pub)?;
    Ok(Some(StartedLinkedChannel {
        endpoint,
        liveness,
        addr,
    }))
}

fn build_guest_start_spec(
    req: &EnforcedSessionRequest<'_>,
    prepared: &PreparedEnforcedSession,
    lazy_reader: Option<&dyn BackingTreeReader>,
    with_endpoint: bool,
) -> GuestSessionStart {
    let (env_pairs, install_git_refusal_shim) = build_guest_env(req, prepared, lazy_reader);
    GuestSessionStart {
        read_only_mount: req.changes == SessionChangesMode::ReadOnly,
        with_endpoint,
        with_terminal: host_has_terminal(),
        install_git_refusal_shim,
        env_pairs: env_pairs
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
        passed_env: req
            .setup
            .passed
            .for_exec()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        program_dirs: req
            .setup
            .programs
            .iter()
            .map(|p| p.path().display().to_string())
            .collect(),
        command: req.command.to_vec(),
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn run_link_exchange(
    attach_guest: impl FnOnce(&Path) -> Result<LinkedGuestChild, String>,
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    outbound_addr: Option<std::net::SocketAddr>,
    start_spec: GuestSessionStart,
) -> Result<HostLinkOutcome, String> {
    let mut link_server = SingleAcceptLinkServer::bind_private()?;
    let mut guest = attach_guest(link_server.socket_path())?;
    let link_stream = match link_server.accept_one(LINK_ACCEPT_TIMEOUT, || guest.ensure_running()) {
        Ok(stream) => stream,
        Err(err) => {
            guest.kill_and_reap();
            return Err(err);
        }
    };
    let port = SessionDeliveryPort::new(Arc::clone(engine), outbound_addr);
    match serve_host_link_with_shutdown(link_stream, &port, start_spec, host_shutdown_requested) {
        Ok(outcome) => {
            let _ = guest.finish();
            Ok(outcome)
        }
        Err(err) => {
            guest.kill_and_reap();
            Err(format!(
                "linked guest session terminated fail-closed: {err}"
            ))
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn host_shutdown_requested() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_sys::has_termination_signal()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn host_has_terminal() -> bool {
    std::io::stdin().is_terminal()
        || std::io::stdout().is_terminal()
        || std::io::stderr().is_terminal()
}

fn abort_host_services(
    ctl_srv: &mut RunningControlServer,
    channel: Option<&mut RunningEndpoint>,
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    embedded_running: Option<EmbeddedGatewayGuard>,
) {
    ctl_srv.shutdown();
    let _ = channel.map(RunningEndpoint::shutdown);
    let _ = engine.lock().map(|e| e.close_observations());
    if let Some(mut emb) = embedded_running {
        let _ = emb.shutdown();
    }
}

/// Handle to an attached guest helper process or background link peer.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct LinkedGuestChild {
    child: Option<std::process::Child>,
}

#[cfg(any(target_os = "linux", test))]
impl LinkedGuestChild {
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn from_child(child: std::process::Child) -> Self {
        Self { child: Some(child) }
    }

    pub(crate) fn ensure_running(&mut self) -> Result<(), String> {
        let Some(child) = self.child.as_mut() else {
            return Err("guest process handle was already reaped".into());
        };
        match child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => {
                self.child.take();
                Err(format!(
                    "guest process exited before connecting to session link ({status})"
                ))
            }
            Err(err) => Err(format!("poll guest process status: {err}")),
        }
    }

    pub(crate) fn finish(&mut self) -> Result<(), String> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let _ = child.wait();
        Ok(())
    }

    pub(crate) fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for LinkedGuestChild {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

#[cfg(target_os = "linux")]
fn spawn_linux_guest_helper(link_sock: &Path) -> Result<LinkedGuestChild, String> {
    let exe = std::env::current_exe().map_err(|e| format!("locate capgate binary: {e}"))?;
    let child = std::process::Command::new(exe)
        .arg("internal-guest-helper")
        .arg("--link-unix")
        .arg(link_sock)
        .spawn()
        .map_err(|e| format!("spawn internal-guest-helper: {e}"))?;
    Ok(LinkedGuestChild::from_child(child))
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

fn publish_session_metadata(
    req: &EnforcedSessionRequest<'_>,
    prepared: &PreparedEnforcedSession,
    has_embedded: bool,
    gw_sock: &Path,
) -> Result<(), String> {
    if has_embedded {
        req.store
            .publish_session_gateway_socket(prepared.session_id, gw_sock)
            .map_err(|e| e.to_string())?;
    }
    if let Some(channel) = &req.channel {
        req.store
            .save_connection_grant(prepared.session_id, channel.chain_bytes())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn build_guest_env(
    req: &EnforcedSessionRequest<'_>,
    prepared: &PreparedEnforcedSession,
    lazy_reader: Option<&dyn BackingTreeReader>,
) -> (Vec<(&'static str, String)>, bool) {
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
    let git_in_snapshot = match lazy_reader {
        Some(reader) => reader
            .index()
            .keys()
            .any(|p| p == ".git" || p.starts_with(".git/")),
        None => prepared
            .base_snapshot
            .entries()
            .keys()
            .any(|p| p == ".git" || p.starts_with(".git/")),
    };
    let install_git_refusal_shim = !git_in_grant && !git_in_snapshot;
    if install_git_refusal_shim {
        if let Some((_, path_val)) = env_pairs.iter_mut().find(|(k, _)| *k == "PATH") {
            *path_val = format!("{GUEST_GIT_SHIM_PATH_DIR}:{path_val}");
        } else {
            env_pairs.push(("PATH", format!("{GUEST_GIT_SHIM_PATH_DIR}:/usr/bin:/bin")));
        }
    }
    (env_pairs, install_git_refusal_shim)
}

struct HostEngineParams<'a> {
    leaf_key: KeyPair,
    primary_chain: DelegationChain,
    epoch: &'a ValidatedEpoch,
    embedded_gw: Option<PreparedEmbeddedGateway>,
    gw_sock: PathBuf,
    gw_pub: EncodedKey,
    liveness: Option<LivenessGuard>,
    prepared: PreparedEnforcedSession,
    lazy_reader: Option<Arc<dyn BackingTreeReader>>,
    delta_overlay: bool,
    review_overlay: bool,
    now: u64,
}

fn start_host_engine(
    p: HostEngineParams<'_>,
) -> Result<(Arc<Mutex<EnforcedVfsEngine>>, Option<EmbeddedGatewayGuard>), String> {
    let revocation_tracker = p
        .embedded_gw
        .as_ref()
        .map(|_| Arc::new(SessionRevocationTracker::default()));
    let in_process_port = match p.embedded_gw.as_ref() {
        Some(gateway) => {
            let obs: Option<GatewayObserver> = revocation_tracker.as_ref().map(|tracker| {
                let t = Arc::clone(tracker);
                Arc::new(move |gw: &Gateway| t.sync_from_gateway(gw)) as GatewayObserver
            });
            Some(gateway.open_in_process_port(&p.leaf_key, &p.primary_chain, obs)?)
        }
        None => None,
    };
    let embedded_running = p.embedded_gw.map(|gateway| {
        gateway.spawn_serve_thread(p.liveness, revocation_tracker.as_ref().map(Arc::clone))
    });
    let engine = init_enforced_vfs_engine(InitVfsEngineParams {
        leaf_key: p.leaf_key,
        primary_chain: p.primary_chain,
        epoch: p.epoch,
        endpoint: match in_process_port {
            Some(port) => VfsGatewayEndpoint::InProcess {
                port,
                revocation: revocation_tracker,
            },
            None => VfsGatewayEndpoint::ExternalSocket {
                gateway_pub: p.gw_pub,
                gateway_socket: p.gw_sock,
                revocation: revocation_tracker,
            },
        },
        prepared: p.prepared,
        lazy_reader: p.lazy_reader,
        delta_overlay: p.delta_overlay,
        review_overlay: p.review_overlay,
        now: p.now,
    })?;
    Ok((engine, embedded_running))
}

struct FinalizeSessionParams<'a> {
    store: &'a LocalSessionStore,
    session_id: ObjectId,
    profile: ProfileId,
    engine: &'a Arc<Mutex<EnforcedVfsEngine>>,
    seal: &'a SealGuard,
    ctl_srv: &'a mut RunningControlServer,
    channel: Option<&'a mut RunningEndpoint>,
    embedded_running: Option<EmbeddedGatewayGuard>,
    exit_code: i32,
    degraded_detach: bool,
    ran_startup_check: bool,
}

fn finalize_host_session(mut p: FinalizeSessionParams<'_>) -> Result<EnforcedSessionEnd, String> {
    p.ctl_srv.shutdown();
    let traffic = p.channel.map(RunningEndpoint::shutdown);
    let traffic = if p.ran_startup_check {
        traffic.map(Traffic::without_startup_check)
    } else {
        traffic
    };
    let obs_closed = p
        .engine
        .lock()
        .map_err(|_| "VFS mutex poisoned on teardown".to_owned())?
        .close_observations();
    let settled = match p.embedded_running.take() {
        Some(mut emb) => emb.shutdown(),
        None => Ok(()),
    };
    let settled = obs_closed.and(settled);
    let final_export = p
        .engine
        .lock()
        .map_err(|_| "VFS mutex poisoned on teardown".to_owned())?
        .export_review_overlay()
        .map_err(|e| e.to_string())?;
    let seal = p.seal;
    let (final_overlay, delta_base, held_back) = match final_export {
        Some(exp) => {
            let (kept, held_back) = seal
                .hold_back_with_base(exp.candidate, exp.delta_base.as_ref())
                .map_err(|e| e.to_string())?;
            (Some(kept), exp.delta_base, held_back)
        }
        None => (None, None, Vec::new()),
    };
    if !held_back.is_empty() {
        p.store
            .save_review_notices(p.session_id, &held_back)
            .map_err(|e| e.to_string())?;
    }
    let view = p
        .store
        .finish_enforced_session_with_base(
            p.session_id,
            final_overlay.as_ref(),
            delta_base.as_ref().map(|b| (b, p.profile)),
            p.exit_code,
            p.degraded_detach,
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
    publish_session_metadata(&req, &prepared, embedded_gw.is_some(), &gw_sock)?;
    let (forbidden_dirs, forbidden_files) =
        collect_forbidden_host_paths(&req, &ctl_guard, embedded_gw.as_ref(), &gw_sock);
    let lazy_reader = match &req.gateway_mode {
        EnforcedGatewayMode::EmbeddedState { backing_tree, .. } => backing_tree.lazy_reader(),
        EnforcedGatewayMode::ExternalSocket { .. } => None,
    };
    let (env_pairs, install_git_refusal_shim) =
        build_guest_env(&req, &prepared, lazy_reader.as_deref());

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
    let session_id = prepared.session_id;
    let profile = req.epoch.policy().profile;
    let lazy_reader = match &req.gateway_mode {
        EnforcedGatewayMode::EmbeddedState { backing_tree, .. } => backing_tree.lazy_reader(),
        EnforcedGatewayMode::ExternalSocket { .. } => None,
    };
    let delta_overlay = lazy_reader.is_some();
    let seal = Arc::new(SealGuard::new(req.setup.passed.clone(), || {
        if delta_overlay {
            WorkspaceTreeSnapshot::empty()
        } else {
            prepared
                .base_snapshot
                .project_authorized(&prepared.primary_include, &prepared.primary_excludes)
        }
    }));
    let (engine, embedded_running) = start_host_engine(HostEngineParams {
        leaf_key: req.leaf_key,
        primary_chain,
        epoch: req.epoch,
        embedded_gw,
        gw_sock,
        gw_pub,
        liveness,
        prepared,
        lazy_reader,
        delta_overlay,
        review_overlay: req.changes == SessionChangesMode::Review,
        now: req.now,
    })?;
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
        profile,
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
    let degraded_detach = child_detach || !wait_for_fuse_drain(&fuse_done, fuse_join);
    finalize_host_session(FinalizeSessionParams {
        store: req.store,
        session_id,
        profile,
        engine: &engine,
        seal: &seal,
        ctl_srv: &mut ctl_srv,
        channel: channel.as_mut(),
        embedded_running,
        exit_code,
        degraded_detach,
        ran_startup_check: true,
    })
}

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

struct InitVfsEngineParams<'a> {
    leaf_key: KeyPair,
    primary_chain: DelegationChain,
    epoch: &'a ValidatedEpoch,
    endpoint: VfsGatewayEndpoint,
    prepared: PreparedEnforcedSession,
    lazy_reader: Option<Arc<dyn BackingTreeReader>>,
    delta_overlay: bool,
    review_overlay: bool,
    now: u64,
}

fn init_enforced_vfs_engine(
    p: InitVfsEngineParams<'_>,
) -> Result<Arc<Mutex<EnforcedVfsEngine>>, String> {
    let source = match p.endpoint {
        VfsGatewayEndpoint::InProcess { port, revocation } => {
            KeyringGatewaySource::connect_in_process(
                p.leaf_key,
                p.primary_chain,
                p.epoch.clone(),
                port,
                p.now,
                revocation,
            )?
        }
        VfsGatewayEndpoint::ExternalSocket {
            gateway_pub,
            gateway_socket,
            revocation,
        } => KeyringGatewaySource::connect_primary_with_revocation(
            SourceConnectParams {
                leaf_key: p.leaf_key,
                primary_chain: p.primary_chain,
                epoch: p.epoch.clone(),
                gateway_pub,
                gateway_socket,
                now: p.now,
            },
            revocation,
        )?,
    };
    let engine = EnforcedVfsEngine::new(VfsInitParams {
        source,
        base_snapshot: p.prepared.base_snapshot,
        backing: p.lazy_reader,
        delta_overlay: p.delta_overlay,
        primary_include: p.prepared.primary_include,
        primary_excludes: p.prepared.primary_excludes,
        review_overlay: p.review_overlay,
        budgets: OverlayBudgets::default(),
    })?;
    Ok(Arc::new(Mutex::new(engine)))
}

#[cfg(target_os = "linux")]
fn spawn_fuse_worker(
    engine: Arc<Mutex<EnforcedVfsEngine>>,
    fuse_file: std::fs::File,
    uid: u32,
    gid: u32,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let fuse_done = Arc::new(AtomicBool::new(false));
    let fuse_done_flag = Arc::clone(&fuse_done);
    let port = SessionDeliveryPort::new(engine, None);
    let join = std::thread::spawn(move || {
        let _ = fuse_bridge::LinuxFuseBridge::serve_fd(port, fuse_file, uid, gid);
        fuse_done_flag.store(true, Ordering::SeqCst);
    });
    (fuse_done, join)
}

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
            let pub_key = gateway_key.public_key().clone();
            let gw_kp = KeyPair::from_secret_bytes(&gateway_key.to_secret_bytes())
                .map_err(|e| e.to_string())?;
            let export_cfg = export_paths.map(|(j, s)| ServerExportConfig {
                jsonl_path: j.to_path_buf(),
                sidecar_path: s.to_path_buf(),
            });
            let prep = match backing_tree {
                BackingTree::LazyHostSubset { root, reader } => {
                    PreparedEmbeddedGateway::bind_with_backing(
                        state_path,
                        &req.epoch.policy().deployment,
                        root,
                        Arc::clone(reader),
                        gw_kp,
                        export_cfg,
                    )?
                }
                _ => {
                    let (bound_root, view_root) = verify_backing_tree(backing_tree, prepared)?;
                    PreparedEmbeddedGateway::bind(
                        state_path,
                        &req.epoch.policy().deployment,
                        bound_root,
                        view_root,
                        gw_kp,
                        export_cfg,
                    )?
                }
            };
            let sock = prep.socket_path().to_path_buf();
            Ok((Some(prep), sock, pub_key))
        }
    }
}

/// Resolve `(bound_root, materialized_view_root)` and require the live tree to equal the session
/// snapshot over the bound extent. Keeps `bound_root` pinned for `WorkspaceChanged` detection
/// while serving symlink-free regular files from `prepared.head.tree_path()`.
fn verify_backing_tree<'a>(
    tree: &BackingTree<'a>,
    prepared: &'a PreparedEnforcedSession,
) -> Result<(&'a Path, &'a Path), String> {
    let head_root = prepared.head.tree_path();
    let (bound_root, live) = match tree {
        BackingTree::ManagedHead => (head_root, WorkspaceTreeSnapshot::scan_dir(head_root, false)),
        BackingTree::WholeDirectory(root) => (*root, WorkspaceTreeSnapshot::scan_dir(root, false)),
        BackingTree::LazyHostSubset { root, .. } => {
            return Ok((*root, head_root));
        }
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
    let mut dirs = vec![canonical_or_owned(req.store.root_path())];
    if let Some(parent) = ctl_guard.socket_path().parent() {
        dirs.push(parent.to_path_buf());
    }
    if let Some(emb) = embedded
        && let Some(parent) = emb.socket_path().parent()
    {
        dirs.push(parent.to_path_buf());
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

struct PreparedEmbeddedGateway {
    dir: PathBuf,
    sock_path: PathBuf,
    server: GatewayServer,
    gateway: Arc<Mutex<Gateway>>,
    connector: Arc<OutboundConnector>,
    exports: Option<ServerExportConfig>,
}

fn export_paths(cfg: Option<&ServerExportConfig>) -> Option<ExportPaths<'_>> {
    cfg.map(|c| ExportPaths {
        jsonl: &c.jsonl_path,
        sidecar: &c.sidecar_path,
    })
}

impl PreparedEmbeddedGateway {
    fn bind(
        state_path: &Path,
        expected_deployment: &capgate_protocol::Deployment,
        workspace_root: &Path,
        materialized_view_root: &Path,
        gateway_key: KeyPair,
        exports: Option<ServerExportConfig>,
    ) -> Result<Self, String> {
        let exec = WorkspaceExecutor::open_with_materialized_view(
            workspace_root,
            materialized_view_root,
            EnforcementMode::Enforced,
            "enforced-session-exec",
        )
        .map_err(|e| e.to_string())?;
        Self::bind_with_executor(state_path, expected_deployment, exec, gateway_key, exports)
    }

    fn bind_with_backing(
        state_path: &Path,
        expected_deployment: &capgate_protocol::Deployment,
        workspace_root: &Path,
        backing: Arc<dyn BackingTreeReader>,
        gateway_key: KeyPair,
        exports: Option<ServerExportConfig>,
    ) -> Result<Self, String> {
        let exec = WorkspaceExecutor::open_with_backing_reader(
            workspace_root,
            backing,
            EnforcementMode::Enforced,
            "enforced-session-exec",
        )
        .map_err(|e| e.to_string())?;
        Self::bind_with_executor(state_path, expected_deployment, exec, gateway_key, exports)
    }

    fn bind_with_executor(
        state_path: &Path,
        expected_deployment: &capgate_protocol::Deployment,
        exec: WorkspaceExecutor,
        gateway_key: KeyPair,
        exports: Option<ServerExportConfig>,
    ) -> Result<Self, String> {
        let (gateway, connector) = open_embedded_gateway(
            state_path,
            expected_deployment,
            exec,
            gateway_key,
            exports.as_ref(),
        )?;
        let (dir, sock_path, server) = bind_embedded_socket(&gateway, exports.clone())?;
        Ok(Self {
            dir,
            sock_path,
            server,
            gateway: Arc::new(Mutex::new(gateway)),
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
        listener: TcpListener,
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

struct EmbeddedGatewayGuard {
    dir: PathBuf,
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<Result<(), RuntimeError>>>,
}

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

impl Drop for EmbeddedGatewayGuard {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn open_embedded_gateway(
    state_path: &Path,
    expected_deployment: &capgate_protocol::Deployment,
    exec: WorkspaceExecutor,
    gateway_key: KeyPair,
    exports: Option<&ServerExportConfig>,
) -> Result<(Gateway, Arc<OutboundConnector>), String> {
    let store =
        StateStore::open_existing(state_path, expected_deployment).map_err(|e| e.to_string())?;
    let hwm = store.clock_high_water().map_err(|e| e.to_string())?;
    let clock = AnchoredClock::from_system_checked(hwm).map_err(|e| e.to_string())?;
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
        .settle_before_serving(export_paths(exports))
        .map_err(|e| format!("settle embedded gateway state: {e}"))?;
    Ok((gateway, connector))
}

fn bind_embedded_socket(
    gateway: &Gateway,
    exports: Option<ServerExportConfig>,
) -> Result<(PathBuf, PathBuf, GatewayServer), String> {
    use std::os::unix::fs::DirBuilderExt;
    let nonce = random_object_id().map_err(|e| e.to_string())?;
    let short = &to_hex(nonce.as_bytes())[..16];
    let dir = std::env::temp_dir().join(format!("cg-egw-{short}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("create embedded gateway dir: {e}"))?;
    let sock_path = dir.join("gw.sock");
    let server = match GatewayServer::bind(gateway, &sock_path, 0o600, exports) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("bind embedded GatewayServer: {e}"));
        }
    };
    Ok((dir, sock_path, server))
}
