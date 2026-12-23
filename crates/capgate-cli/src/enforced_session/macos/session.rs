//! Native macOS 27+ FSKit v3 (`CapgateFS`) + Seatbelt (`sandbox-exec`) enforced session adapter
//! (`Spec 0033 §3.2, §3.4`).
//!
//! Drives the exact same OS-independent host session engine (`EnforcedVfsEngine`,
//! `SessionDeliveryPort`, `RunningControlServer`, `SealGuard`, and `RunningEndpoint`) via the
//! authenticated loopback `CGLK` link while confining the native macOS command under a default-deny
//! Seatbelt profile in its own process group.

use super::super::link::{
    host::{HostLinkOutcome, LinkStream, SingleAcceptLoopbackServer, serve_host_link_stream},
    wire::{GuestSessionStart, LinkError},
};
use super::super::port::SessionDeliveryPort;
use super::super::vfs::EnforcedVfsEngine;
use super::seatbelt::{SeatbeltProfileParams, build_seatbelt_profile};
use capgate_protocol::to_hex;
use capgate_runtime::random_object_id;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::Duration;

const FSKIT_MOUNT_TIMEOUT: Duration = Duration::from_secs(15);
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(15);
const SESSION_LOCK_NAME: &str = "session.lock";
const CHILD_PGID_NAME: &str = "child.pgid";
const MACOS_DEFAULT_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const MACOS_GIT_SHIM_SCRIPT: &[u8] = b"#!/bin/sh\n\
if [ -e .git ]; then\n\
    exec /usr/bin/git \"$@\"\n\
fi\n\
echo \"capgate: refusing 'git': .git is outside the allowed folder in this protected session.\" >&2\n\
echo \"next: inspect and apply staged changes from the host with 'capgate review'.\" >&2\n\
exit 126\n";

struct MacSessionPaths {
    root_dir: PathBuf,
    mount_dir: PathBuf,
    scratch_dir: PathBuf,
    profile_path: PathBuf,
    git_shim_dir: Option<PathBuf>,
    mounted: bool,
    child_pgid: u32,
    lock_file: Option<File>,
    reaper_keepalive: Option<UnixStream>,
    reaper_child: Option<Child>,
}

impl MacSessionPaths {
    fn create(install_git_shim: bool) -> Result<Self, String> {
        let nonce = random_object_id().map_err(|e| e.to_string())?;
        let short_hex = &to_hex(nonce.as_bytes())[..16];
        let base_tmp = macos_session_base_tmp();
        let root_dir = base_tmp.join(format!("cg-mac-{short_hex}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root_dir)
            .map_err(|e| format!("create private macOS session root: {e}"))?;
        let lock_file = acquire_session_lock(&root_dir)?;
        let mount_dir = root_dir.join("ws");
        let scratch_dir = root_dir.join("scratch");
        for sub in [
            &mount_dir,
            &scratch_dir,
            &scratch_dir.join("home"),
            &scratch_dir.join("tmp"),
            &scratch_dir.join("xdg"),
        ] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(sub)
                .map_err(|e| format!("create macOS session subdir '{}': {e}", sub.display()))?;
        }
        let git_shim_dir = if install_git_shim {
            Some(write_git_refusal_shim(&scratch_dir)?)
        } else {
            None
        };
        let (reaper_keepalive, reaper_child) = spawn_macos_reaper(&root_dir)?;
        let profile_path = root_dir.join("session.sb");
        Ok(Self {
            root_dir,
            mount_dir,
            scratch_dir,
            profile_path,
            git_shim_dir,
            mounted: false,
            child_pgid: 0,
            lock_file: Some(lock_file),
            reaper_keepalive: Some(reaper_keepalive),
            reaper_child: Some(reaper_child),
        })
    }

    fn record_child_pgid(&mut self, pgid: u32) -> Result<(), String> {
        self.child_pgid = pgid;
        let pgid_path = self.root_dir.join(CHILD_PGID_NAME);
        fs::write(&pgid_path, format!("{pgid}\n"))
            .map_err(|e| format!("record macOS child process group: {e}"))?;
        let _ = fs::set_permissions(&pgid_path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    fn unmount_if_mounted(&mut self) -> bool {
        if !self.mounted {
            return true;
        }
        let ok = unmount_fskit_volume(&self.mount_dir);
        if ok {
            self.mounted = false;
        }
        ok
    }
}

impl Drop for MacSessionPaths {
    fn drop(&mut self) {
        if self.child_pgid > 0 {
            kill_process_group(self.child_pgid);
            self.child_pgid = 0;
        }
        let _ = self.unmount_if_mounted();
        if !self.mounted {
            let _ = fs::remove_dir_all(&self.root_dir);
        }
        self.lock_file.take();
        self.reaper_keepalive.take();
        if let Some(mut reaper) = self.reaper_child.take() {
            let _ = reaper.wait();
        }
    }
}

struct MountedFskitLink {
    failed: Arc<AtomicBool>,
    thread: JoinHandle<Result<HostLinkOutcome, LinkError>>,
}

/// Mount a private per-session `CapgateFS` volume over authenticated loopback `CGLK`, run the
/// native macOS command under a default-deny Seatbelt profile in its own process group, tear down
/// all background descendants and the mount, and return `(exit_code, degraded_detach)`.
pub(crate) fn execute_macos_session(
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    outbound_addr: Option<SocketAddr>,
    start_spec: &GuestSessionStart,
) -> Result<(i32, bool), String> {
    reap_stale_macos_sessions();
    let mut paths = MacSessionPaths::create(start_spec.install_git_refusal_shim)?;
    let link = mount_capgate_fskit(engine, outbound_addr, start_spec, &mut paths)?;
    let program_dirs: Vec<PathBuf> = start_spec.program_dirs.iter().map(PathBuf::from).collect();
    let profile = build_seatbelt_profile(&SeatbeltProfileParams {
        mount_dir: &paths.mount_dir,
        scratch_dir: &paths.scratch_dir,
        read_only_mount: start_spec.read_only_mount,
        program_dirs: &program_dirs,
        outbound_loopback_port: outbound_addr.map(|a| a.port()),
    })?;
    fs::write(&paths.profile_path, &profile)
        .map_err(|e| format!("write macOS Seatbelt profile: {e}"))?;
    let _ = fs::set_permissions(&paths.profile_path, fs::Permissions::from_mode(0o600));

    let child = spawn_sandboxed_command(outbound_addr, start_spec, &paths)?;
    paths.record_child_pgid(child.id())?;
    let child_res = wait_for_sandboxed_child(child, &link.failed);
    paths.child_pgid = 0;
    let unmounted = paths.unmount_if_mounted();
    let link_outcome = join_link_thread(link.thread);

    match child_res {
        Ok(exit_code) => {
            if let Err(link_err) = link_outcome {
                return Err(format!("CapgateFS link terminated fail-closed: {link_err}"));
            }
            Ok((exit_code, !unmounted))
        }
        Err(err) => Err(err),
    }
}

/// Internal crash/signal watchdog invoked as `capgate internal-macos-reaper <root_dir>`.
///
/// Waits for stdin EOF (delivered immediately by the kernel if the supervisor exits normally or is
/// killed by `SIGINT`, `SIGTERM`, or `SIGKILL`), then terminates any surviving child process group,
/// unmounts the session's FSKit volume, and removes `<root_dir>` if normal teardown did not run.
pub(crate) fn run_macos_reaper(root_dir: &Path) -> Result<(), String> {
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    reap_session_root(root_dir, true);
    Ok(())
}

fn macos_session_base_tmp() -> PathBuf {
    std::env::temp_dir()
        .canonicalize()
        .unwrap_or_else(|_| std::env::temp_dir())
}

fn acquire_session_lock(root_dir: &Path) -> Result<File, String> {
    let lock_path = root_dir.join(SESSION_LOCK_NAME);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("create macOS session lock: {e}"))?;
    let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    file.try_lock()
        .map_err(|e| format!("lock macOS session root: {e}"))?;
    Ok(file)
}

fn spawn_macos_reaper(root_dir: &Path) -> Result<(UnixStream, Child), String> {
    let exe = std::env::current_exe().map_err(|e| format!("locate capgate binary: {e}"))?;
    let (reader, writer) =
        UnixStream::pair().map_err(|e| format!("create macOS reaper keepalive pair: {e}"))?;
    let child = Command::new(exe)
        .arg("internal-macos-reaper")
        .arg(root_dir)
        .stdin(Stdio::from(OwnedFd::from(reader)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("spawn macOS session reaper: {e}"))?;
    Ok((writer, child))
}

fn reap_stale_macos_sessions() {
    let Ok(entries) = fs::read_dir(macos_session_base_tmp()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("cg-mac-") {
            continue;
        }
        let path = entry.path();
        if path.join(SESSION_LOCK_NAME).exists() {
            reap_session_root(&path, false);
        }
    }
}

fn reap_session_root(root_dir: &Path, blocking_lock: bool) {
    if !root_dir.exists() {
        return;
    }
    let lock_path = root_dir.join(SESSION_LOCK_NAME);
    let Ok(lock_file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return;
    };
    let locked = if blocking_lock {
        lock_file.lock().is_ok()
    } else {
        lock_file.try_lock().is_ok()
    };
    if !locked {
        return;
    }
    if let Ok(raw) = fs::read_to_string(root_dir.join(CHILD_PGID_NAME))
        && let Ok(pgid) = raw.trim().parse::<u32>()
        && pgid > 0
    {
        kill_process_group(pgid);
    }
    let mount_dir = root_dir.join("ws");
    if is_mountpoint_active(root_dir, &mount_dir).unwrap_or(true) {
        let _ = unmount_fskit_volume(&mount_dir);
    }
    if !is_mountpoint_active(root_dir, &mount_dir).unwrap_or(false) {
        let _ = fs::remove_dir_all(root_dir);
    }
    drop(lock_file);
}

fn is_mountpoint_active(root_dir: &Path, mount_dir: &Path) -> Result<bool, String> {
    let root_meta =
        fs::symlink_metadata(root_dir).map_err(|e| format!("stat macOS session root: {e}"))?;
    let mount_meta =
        fs::symlink_metadata(mount_dir).map_err(|e| format!("stat macOS FSKit mountpoint: {e}"))?;
    Ok(mount_meta.is_dir() && mount_meta.dev() != root_meta.dev())
}

fn mount_capgate_fskit(
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    outbound_addr: Option<SocketAddr>,
    start_spec: &GuestSessionStart,
    paths: &mut MacSessionPaths,
) -> Result<MountedFskitLink, String> {
    let mut link_server = SingleAcceptLoopbackServer::bind_loopback()?;
    let url = format!(
        "capgate://session?port={}&token={}",
        link_server.port(),
        link_server.token_hex()
    );
    let mount_child = Command::new("/sbin/mount")
        .args(["-F", "-t", "capgate", &url])
        .arg(&paths.mount_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn macOS FSKit mount: {e}"))?;

    let (tcp, mount_child) = accept_fskit_mount_link(&mut link_server, mount_child)?;
    let link = spawn_fskit_link_thread(engine, outbound_addr, start_spec, tcp)?;
    finish_fskit_mount(mount_child, &paths.root_dir, &paths.mount_dir, &link)?;
    paths.mounted = true;
    Ok(link)
}

fn accept_fskit_mount_link(
    link_server: &mut SingleAcceptLoopbackServer,
    mut mount_child: Child,
) -> Result<(std::net::TcpStream, Child), String> {
    match link_server
        .accept_authenticated(FSKIT_MOUNT_TIMEOUT, || check_mount_child(&mut mount_child))
    {
        Ok(stream) => Ok((stream, mount_child)),
        Err(err) => {
            let _ = mount_child.kill();
            let detail = mount_child
                .wait_with_output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            Err(format!("mount CapgateFS failed: {err}{detail}"))
        }
    }
}

fn spawn_fskit_link_thread(
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    outbound_addr: Option<SocketAddr>,
    start_spec: &GuestSessionStart,
    tcp: std::net::TcpStream,
) -> Result<MountedFskitLink, String> {
    let failed = Arc::new(AtomicBool::new(false));
    let failed_flag = Arc::clone(&failed);
    let port = SessionDeliveryPort::new(Arc::clone(engine), outbound_addr);
    let spec = start_spec.clone();
    let thread = std::thread::Builder::new()
        .name("cg-mac-fskit-link".into())
        .spawn(move || {
            let res = serve_host_link_stream(LinkStream::Tcp(tcp), &port, spec, || false);
            if res.is_err() {
                failed_flag.store(true, Ordering::SeqCst);
            }
            res
        })
        .map_err(|e| format!("spawn CapgateFS link thread: {e}"))?;
    Ok(MountedFskitLink { failed, thread })
}

fn finish_fskit_mount(
    mount_child: Child,
    root_dir: &Path,
    mount_dir: &Path,
    link: &MountedFskitLink,
) -> Result<(), String> {
    let mount_out = mount_child
        .wait_with_output()
        .map_err(|e| format!("wait for macOS FSKit mount: {e}"))?;
    if !mount_out.status.success() {
        let stderr = String::from_utf8_lossy(&mount_out.stderr);
        let _ = unmount_fskit_volume(mount_dir);
        link.failed.store(true, Ordering::SeqCst);
        return Err(format!(
            "mount -F -t capgate exited with {}: {}",
            mount_out.status,
            stderr.trim()
        ));
    }
    if !is_mountpoint_active(root_dir, mount_dir)? {
        let _ = unmount_fskit_volume(mount_dir);
        link.failed.store(true, Ordering::SeqCst);
        return Err(
            "CapgateFS mountpoint device did not change from parent directory; refusing to launch session"
                .to_owned(),
        );
    }
    Ok(())
}

fn check_mount_child(mount_child: &mut Child) -> Result<(), String> {
    match mount_child.try_wait() {
        Ok(None) => Ok(()),
        Ok(Some(status)) => Err(format!(
            "mount -F -t capgate exited before connecting ({status}); verify CapgateFS is enabled in System Settings"
        )),
        Err(err) => Err(format!("poll mount -F process: {err}")),
    }
}

fn spawn_sandboxed_command(
    outbound_addr: Option<SocketAddr>,
    start_spec: &GuestSessionStart,
    paths: &MacSessionPaths,
) -> Result<Child, String> {
    let env_map = build_macos_child_env(outbound_addr, start_spec, paths);
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f")
        .arg(&paths.profile_path)
        .arg("--")
        .args(&start_spec.command)
        .current_dir(&paths.mount_dir)
        .env_clear()
        .envs(env_map)
        .process_group(0);
    cmd.spawn()
        .map_err(|e| format!("spawn macOS Seatbelt command: {e}"))
}

fn build_macos_child_env(
    outbound_addr: Option<SocketAddr>,
    start_spec: &GuestSessionStart,
    paths: &MacSessionPaths,
) -> Vec<(String, String)> {
    let mut envs: Vec<(String, String)> = Vec::new();
    let mut path_parts: Vec<String> = Vec::new();
    if let Some(shim_dir) = &paths.git_shim_dir {
        path_parts.push(shim_dir.display().to_string());
    }
    for prog in &start_spec.program_dirs {
        path_parts.push(prog.clone());
    }
    path_parts.push(MACOS_DEFAULT_PATH.to_owned());
    envs.push(("PATH".into(), path_parts.join(":")));
    envs.push((
        "HOME".into(),
        paths.scratch_dir.join("home").display().to_string(),
    ));
    envs.push((
        "TMPDIR".into(),
        paths.scratch_dir.join("tmp").display().to_string(),
    ));
    envs.push((
        "XDG_CACHE_HOME".into(),
        paths.scratch_dir.join("xdg").display().to_string(),
    ));
    for (k, v) in &start_spec.env_pairs {
        if matches!(k.as_str(), "PATH" | "HOME" | "TMPDIR" | "XDG_CACHE_HOME") {
            continue;
        }
        envs.push((k.clone(), v.clone()));
    }
    if let Some(addr) = outbound_addr {
        let proxy = format!("http://127.0.0.1:{}", addr.port());
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            envs.push((key.into(), proxy.clone()));
        }
        envs.push(("NO_PROXY".into(), String::new()));
        envs.push(("no_proxy".into(), String::new()));
    }
    for (k, v) in &start_spec.passed_env {
        envs.push((k.clone(), v.clone()));
    }
    envs
}

fn wait_for_sandboxed_child(mut child: Child, link_failed: &AtomicBool) -> Result<i32, String> {
    let pgid = child.id();
    loop {
        if link_failed.load(Ordering::SeqCst) {
            kill_process_group(pgid);
            let _ = child.kill();
            let _ = child.wait();
            break Err("CapgateFS session link failed while command was running".to_owned());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                kill_process_group(pgid);
                let code = status
                    .code()
                    .or_else(|| status.signal().map(|s| 128 + s))
                    .unwrap_or(1);
                break Ok(code);
            }
            Ok(None) => std::thread::sleep(CHILD_POLL_INTERVAL),
            Err(err) => {
                kill_process_group(pgid);
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("wait for macOS Seatbelt command: {err}"));
            }
        }
    }
}

fn kill_process_group(pgid: u32) {
    if pgid == 0 {
        return;
    }
    let _ = Command::new("/bin/kill")
        .args(["-9", &format!("-{pgid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn unmount_fskit_volume(mount_dir: &Path) -> bool {
    for attempt in 0..3 {
        let mut cmd = Command::new("/sbin/umount");
        if attempt > 0 {
            cmd.arg("-f");
        }
        let ok = cmd
            .arg(mount_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Command::new("/usr/sbin/diskutil")
        .args(["unmount", "force"])
        .arg(mount_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn join_link_thread(
    handle: JoinHandle<Result<HostLinkOutcome, LinkError>>,
) -> Result<HostLinkOutcome, String> {
    match handle.join() {
        Ok(Ok(outcome)) => Ok(outcome),
        Ok(Err(LinkError::UnexpectedEof)) => Ok(HostLinkOutcome {
            exit_code: 0,
            degraded_detach: false,
            ran_startup_check: false,
        }),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err("CapgateFS link thread panicked".to_owned()),
    }
}

fn write_git_refusal_shim(scratch_dir: &Path) -> Result<PathBuf, String> {
    let bin_dir = scratch_dir.join("bin");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&bin_dir)
        .map_err(|e| format!("create macOS git shim dir: {e}"))?;
    let git_path = bin_dir.join("git");
    fs::write(&git_path, MACOS_GIT_SHIM_SCRIPT)
        .map_err(|e| format!("write macOS git shim: {e}"))?;
    fs::set_permissions(&git_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod macOS git shim: {e}"))?;
    Ok(bin_dir)
}
