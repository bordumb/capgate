//! Single audited `unsafe` Linux kernel syscall boundary for unprivileged user/mount/network/PID
//! namespace isolation, `pivot_root` minimal rootfs jail, `/dev/fuse` mounting, pre-exec
//! containment self-probing, `SIGINT`/`SIGTERM` teardown, and `seccomp_unotify` `mmap` supervision
//! (`Spec 0005 §5`, `Spec 0026 §3.1, §3.4`).

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::mem::{MaybeUninit, size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("unsupported Linux seccomp architecture");

const FUSE_SUPER_MAGIC: i128 = 0x6573_5546;
const FUSE_CTL_SUPER_MAGIC: i128 = 0x6573_5543;
const CONTROL_PROBE_TEXT: &[u8] = b"outside the protected workspace\n";
const STAGING_TMP_ROOT: &str = "/tmp";
const STAGING_NEW_ROOT: &str = "/tmp/cg-root";
const GUEST_WORKSPACE_MOUNT: &str = "/workspace";
const GUEST_SCRATCH_DIR: &str = "/scratch";
const GUEST_CONTROL_FILE: &str = "/run/capgate/control.txt";

static TERMINATION_SIGNAL: AtomicI32 = AtomicI32::new(0);

const fn seccomp_iow<T>(nr: u32) -> libc::c_ulong {
    ((1u32 << 30) | ((size_of::<T>() as u32) << 16) | (0x21u32 << 8) | nr) as libc::c_ulong
}

const fn seccomp_iowr<T>(nr: u32) -> libc::c_ulong {
    ((3u32 << 30) | ((size_of::<T>() as u32) << 16) | (0x21u32 << 8) | nr) as libc::c_ulong
}

const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = seccomp_iowr::<libc::seccomp_notif>(0);
const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = seccomp_iowr::<libc::seccomp_notif_resp>(1);
const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = seccomp_iow::<u64>(2);

pub(crate) struct LinuxChildSpec {
    pub read_only_mount: bool,
    pub forbidden_dirs: Vec<PathBuf>,
    pub forbidden_files: Vec<PathBuf>,
    pub env_pairs: Vec<(&'static str, String)>,
    pub command: Vec<String>,
}

pub(crate) struct SpawnedLinuxChild {
    pub child_pid: libc::pid_t,
    pub host_uid: u32,
    pub host_gid: u32,
    pub fuse_file: File,
    pub blocked_dev: u64,
    pub seccomp_sock: OwnedFd,
    pub ready_writer: File,
}

struct SignalHandlerGuard {
    old_int: libc::sigaction,
    old_term: libc::sigaction,
}

extern "C" fn handle_termination_signal(sig: libc::c_int) {
    TERMINATION_SIGNAL.store(sig, Ordering::SeqCst);
}

impl SignalHandlerGuard {
    fn install() -> io::Result<Self> {
        TERMINATION_SIGNAL.store(0, Ordering::SeqCst);
        // SAFETY: installs an async-signal-safe atomic handler for `SIGINT` and `SIGTERM`.
        unsafe {
            let mut action: libc::sigaction = zeroed();
            action.sa_sigaction = handle_termination_signal as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_flags = 0;
            let mut old_int: libc::sigaction = zeroed();
            let mut old_term: libc::sigaction = zeroed();
            check_rc(libc::sigaction(libc::SIGINT, &action, &mut old_int) as _)?;
            if let Err(err) = check_rc(libc::sigaction(libc::SIGTERM, &action, &mut old_term) as _)
            {
                let _ = libc::sigaction(libc::SIGINT, &old_int, core::ptr::null_mut());
                return Err(err);
            }
            Ok(Self { old_int, old_term })
        }
    }
}

impl Drop for SignalHandlerGuard {
    fn drop(&mut self) {
        // SAFETY: restores the prior `SIGINT` and `SIGTERM` dispositions saved at install time.
        unsafe {
            let _ = libc::sigaction(libc::SIGINT, &self.old_int, core::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGTERM, &self.old_term, core::ptr::null_mut());
        }
    }
}

fn check_rc(rc: libc::c_long) -> io::Result<libc::c_long> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

pub(crate) fn current_uid_gid() -> (u32, u32) {
    // SAFETY: `geteuid` and `getegid` read process credentials without preconditions.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// Mark the outer supervisor non-dumpable (`PR_SET_DUMPABLE = 0`) so same-UID processes cannot
/// inspect `/proc/<supervisor_pid>/fd` or `/proc/<supervisor_pid>/mem`.
pub(crate) fn harden_supervisor_dumpable() -> Result<(), String> {
    // SAFETY: `PR_SET_DUMPABLE` takes a boolean integer value `0`.
    unsafe {
        check_rc(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) as _)
            .map_err(|e| format!("PR_SET_DUMPABLE=0: {e}"))?;
    }
    Ok(())
}

/// Reject inherited directories, readable host files, sockets, and `O_PATH` descriptors on
/// standard slots `0..=2` (`Spec 0005 §5`).
pub(crate) fn validate_stdio_descriptors() -> Result<(), String> {
    let null_dev = fs::metadata("/dev/null")
        .map_err(|e| format!("stat /dev/null: {e}"))?
        .rdev();
    for fd in 0..=2 {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fstat` and `fcntl` inspect standard descriptors `0..=2`.
        let (info, flags) = unsafe {
            check_rc(libc::fstat(fd, st.as_mut_ptr()) as _)
                .map_err(|e| format!("standard descriptor {fd} invalid: {e}"))?;
            let fl = check_rc(libc::fcntl(fd, libc::F_GETFL) as _)
                .map_err(|e| format!("fcntl standard descriptor {fd}: {e}"))?
                as libc::c_int;
            (st.assume_init(), fl)
        };
        let kind = info.st_mode & libc::S_IFMT;
        let allowed = match kind {
            libc::S_IFIFO => true,
            libc::S_IFREG => fd != 0 && (flags & libc::O_ACCMODE) == libc::O_WRONLY,
            // SAFETY: `isatty` inspects `fd` without side effects.
            libc::S_IFCHR => info.st_rdev == null_dev || unsafe { libc::isatty(fd) == 1 },
            _ => false,
        };
        if !allowed || (flags & libc::O_PATH) != 0 {
            return Err(format!(
                "unsupported standard descriptor {fd} for enforced session"
            ));
        }
    }
    Ok(())
}

/// Fork the single-threaded namespace bootstrapper, isolate user/mount/network/PID namespaces,
/// fork inner PID 1 inside the isolated PID namespace, build the minimal `pivot_root` jail,
/// mount `/dev/fuse` at `/workspace`, and return the `/dev/fuse` descriptor to the supervisor.
pub(crate) fn spawn_isolated_fuse_child(spec: LinuxChildSpec) -> Result<SpawnedLinuxChild, String> {
    let (host_uid, host_gid) = current_uid_gid();
    // SAFETY: `getpid` reads the calling process ID.
    let parent_pid = unsafe { libc::getpid() };
    let (parent_fuse, child_fuse) =
        seqpacket_pair_timeout().map_err(|e| format!("fuse socketpair: {e}"))?;
    let (parent_seccomp, child_seccomp) =
        seqpacket_pair_timeout().map_err(|e| format!("seccomp socketpair: {e}"))?;
    let (ready_r, ready_w) = cloexec_pipe().map_err(|e| format!("ready pipe: {e}"))?;

    // SAFETY: `fork` runs before spawning background supervisor threads in `capgate run`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!(
            "fork enforced session bootstrapper: {}",
            io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        drop(parent_fuse);
        drop(parent_seccomp);
        drop(ready_w);
        run_bootstrap_or_exit(
            parent_pid,
            (host_uid, host_gid),
            child_fuse,
            child_seccomp,
            ready_r,
            spec,
        );
    }

    drop(child_fuse);
    drop(child_seccomp);
    drop(ready_r);
    let (fuse_fd, blocked_dev) = match recv_fd_with_u64(&parent_fuse) {
        Ok(pair) => pair,
        Err(e) => {
            reap_failed_child(pid);
            return Err(format!(
                "enforced child failed during FUSE/namespace setup: {e}"
            ));
        }
    };
    Ok(SpawnedLinuxChild {
        child_pid: pid,
        host_uid,
        host_gid,
        fuse_file: File::from(fuse_fd),
        blocked_dev,
        seccomp_sock: parent_seccomp,
        ready_writer: File::from(ready_w),
    })
}

fn run_bootstrap_or_exit(
    supervisor_pid: libc::pid_t,
    (host_uid, host_gid): (u32, u32),
    child_fuse: OwnedFd,
    child_seccomp: OwnedFd,
    ready_r: OwnedFd,
    spec: LinuxChildSpec,
) -> ! {
    let code = match bootstrap_pid_namespace(
        supervisor_pid,
        (host_uid, host_gid),
        child_fuse,
        child_seccomp,
        ready_r,
        spec,
    ) {
        Ok(status_code) => status_code,
        Err(msg) => {
            let _ = io::stderr()
                .write_all(format!("capgate enforced launch error: {msg}\n").as_bytes());
            126
        }
    };
    // SAFETY: `_exit` terminates the forked bootstrapper without running parent atexit handlers.
    unsafe { libc::_exit(code) }
}

fn bootstrap_pid_namespace(
    supervisor_pid: libc::pid_t,
    (host_uid, host_gid): (u32, u32),
    child_fuse: OwnedFd,
    child_seccomp: OwnedFd,
    ready_r: OwnedFd,
    spec: LinuxChildSpec,
) -> Result<i32, String> {
    configure_pdeath_and_pgid(supervisor_pid)?;
    close_fds_except_three(
        child_fuse.as_raw_fd(),
        child_seccomp.as_raw_fd(),
        ready_r.as_raw_fd(),
    )?;
    // SAFETY: after closing all other supervisor descriptors `>= 3`, restore dumpability in the
    // bootstrapper so `/proc/self/{setgroups,uid_map,gid_map}` are owned by `host_uid` after
    // `CLONE_NEWUSER` while the outer supervisor remains permanently `PR_SET_DUMPABLE = 0`.
    unsafe {
        check_rc(libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) as _)
            .map_err(|e| format!("bootstrapper PR_SET_DUMPABLE=1: {e}"))?;
    }
    enter_user_mount_net_pid_namespaces(host_uid, host_gid)?;
    // SAFETY: `getpid` reads the bootstrapper's outer PID before forking inner PID 1.
    let bootstrap_pid = unsafe { libc::getpid() };
    // SAFETY: single-threaded bootstrapper forks inner PID 1 into the new PID namespace.
    let inner_pid = unsafe { libc::fork() };
    if inner_pid < 0 {
        return Err(format!("fork inner PID 1: {}", io::Error::last_os_error()));
    }
    if inner_pid == 0 {
        let code = match inner_pid1_entry(
            supervisor_pid,
            bootstrap_pid,
            (host_uid, host_gid),
            child_fuse,
            child_seccomp,
            ready_r,
            spec,
        ) {
            Ok(()) => 0,
            Err(msg) => {
                let _ = io::stderr()
                    .write_all(format!("capgate enforced launch error: {msg}\n").as_bytes());
                126
            }
        };
        // SAFETY: exiting inner PID 1 instructs the kernel to SIGKILL every task in this PID ns.
        unsafe { libc::_exit(code) };
    }
    drop(child_fuse);
    drop(child_seccomp);
    drop(ready_r);
    Ok(wait_blocking_pid(inner_pid))
}

pub(crate) fn supervise_child_until_exit(
    mut ready_writer: File,
    seccomp_sock: OwnedFd,
    child_pid: libc::pid_t,
    blocked_dev: u64,
    host_uid: u32,
) -> Result<(i32, bool), String> {
    let _sig_guard = SignalHandlerGuard::install()
        .map_err(|e| format!("install SIGINT/SIGTERM supervisor handler: {e}"))?;
    ready_writer
        .write_all(b"R")
        .map_err(|e| format!("signal FUSE readiness to child: {e}"))?;
    drop(ready_writer);
    let (listener, _) = match recv_fd_with_u64(&seccomp_sock) {
        Ok(p) => p,
        Err(e) => {
            reap_failed_child(child_pid);
            return Err(format!("receive seccomp_unotify listener fd: {e}"));
        }
    };
    drop(seccomp_sock);
    let code = supervise_mmap_loop(listener, child_pid, blocked_dev, Some(host_uid))
        .map_err(|e| format!("seccomp_unotify mmap supervisor error: {e}"))?;
    kill_session_pgid(child_pid);
    Ok((code, false))
}

fn inner_pid1_entry(
    supervisor_pid: libc::pid_t,
    bootstrap_pid: libc::pid_t,
    (host_uid, host_gid): (u32, u32),
    child_fuse: OwnedFd,
    child_seccomp: OwnedFd,
    mut ready_r: OwnedFd,
    spec: LinuxChildSpec,
) -> Result<(), String> {
    configure_inner_pdeath(bootstrap_pid)?;
    let (fuse_fd, blocked_dev) =
        build_pivot_root_jail(host_uid, host_gid, spec.read_only_mount, &spec)?;
    send_fd_with_u64(&child_fuse, fuse_fd.as_raw_fd(), blocked_dev)
        .map_err(|e| format!("handoff /dev/fuse fd: {e}"))?;
    drop(fuse_fd);
    drop(child_fuse);

    wait_for_supervisor_ready(&mut ready_r)?;
    drop(ready_r);

    drop_all_linux_capabilities()?;
    let listener = install_mount_scoped_filter()
        .map_err(|e| format!("install seccomp_unotify filter: {e}"))?;
    send_fd_with_u64(&child_seccomp, listener.as_raw_fd(), 0)
        .map_err(|e| format!("handoff seccomp listener fd: {e}"))?;
    drop(listener);
    drop(child_seccomp);

    close_fds_from_3()?;
    restore_guest_dumpable_for_seccomp(supervisor_pid)?;
    run_pre_exec_self_probe(&spec.forbidden_dirs, &spec.forbidden_files)?;
    exec_scrubbed_guest(&spec.command, &spec.env_pairs)
}

fn restore_guest_dumpable_for_seccomp(supervisor_pid: libc::pid_t) -> Result<(), String> {
    // SAFETY: after closing all inherited fds `>= 3`, restore dumpability so the outer supervisor
    // can inspect guest `mmap` file descriptors via `pidfd_getfd` under Yama.
    unsafe {
        check_rc(libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) as _)
            .map_err(|e| format!("PR_SET_DUMPABLE=1: {e}"))?;
        let _ = libc::prctl(
            libc::PR_SET_PTRACER,
            supervisor_pid as libc::c_ulong,
            0,
            0,
            0,
        );
    }
    Ok(())
}

fn configure_pdeath_and_pgid(parent_pid: libc::pid_t) -> Result<(), String> {
    // SAFETY: places bootstrapper in its own process group and terminates on supervisor exit.
    unsafe {
        let _ = libc::setpgid(0, 0);
        check_rc(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) as _)
            .map_err(|e| format!("PR_SET_PDEATHSIG: {e}"))?;
        if libc::getppid() != parent_pid {
            return Err("parent supervisor exited during fork".into());
        }
    }
    Ok(())
}

fn configure_inner_pdeath(bootstrap_pid: libc::pid_t) -> Result<(), String> {
    // SAFETY: terminates inner PID 1 (and therefore the entire PID namespace) if bootstrapper dies.
    unsafe {
        check_rc(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) as _)
            .map_err(|e| format!("inner PR_SET_PDEATHSIG: {e}"))?;
        // Inside the new PID namespace `getppid()` is `0` while bootstrapper lives outside it.
        if bootstrap_pid <= 0 {
            return Err("invalid bootstrapper PID".into());
        }
    }
    Ok(())
}

fn enter_user_mount_net_pid_namespaces(host_uid: u32, host_gid: u32) -> Result<(), String> {
    let initial_mnt = fs::read_link("/proc/self/ns/mnt").map_err(|e| e.to_string())?;
    // SAFETY: single-threaded bootstrapper unshares user, mount, network, and PID namespaces.
    unsafe {
        check_rc(libc::unshare(
            libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWPID,
        ) as _)
        .map_err(|e| format!("unshare(USER|NS|NET|PID): {e}"))?;
    }
    fs::write("/proc/self/setgroups", b"deny\n")
        .map_err(|e| format!("write /proc/self/setgroups: {e}"))?;
    fs::write("/proc/self/uid_map", format!("{host_uid} {host_uid} 1\n"))
        .map_err(|e| format!("write /proc/self/uid_map: {e}"))?;
    fs::write("/proc/self/gid_map", format!("{host_gid} {host_gid} 1\n"))
        .map_err(|e| format!("write /proc/self/gid_map: {e}"))?;
    // SAFETY: marks all inherited mounts `MS_PRIVATE` so zero mount events propagate to host.
    unsafe {
        check_rc(libc::mount(
            core::ptr::null(),
            c"/".as_ptr(),
            core::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            core::ptr::null(),
        ) as _)
        .map_err(|e| format!("MS_PRIVATE /: {e}"))?;
    }
    if fs::read_link("/proc/self/ns/mnt").map_err(|e| e.to_string())? == initial_mnt {
        return Err("mount namespace did not isolate from parent".into());
    }
    Ok(())
}

fn build_pivot_root_jail(
    host_uid: u32,
    host_gid: u32,
    read_only_mount: bool,
    spec: &LinuxChildSpec,
) -> Result<(OwnedFd, u64), String> {
    mount_tmpfs_at(STAGING_TMP_ROOT, "size=67108864,mode=0755", false)?;
    create_guest_dir(STAGING_NEW_ROOT, 0o755)?;
    mount_tmpfs_at(STAGING_NEW_ROOT, "size=33554432,mode=0755", false)?;
    create_jail_skeleton(STAGING_NEW_ROOT)?;
    mount_minimal_dev(STAGING_NEW_ROOT)?;
    let (fuse_fd, blocked_dev) = mount_guest_fuse(
        &format!("{STAGING_NEW_ROOT}{GUEST_WORKSPACE_MOUNT}"),
        host_uid,
        host_gid,
        read_only_mount,
    )?;
    mount_readonly_runtime_roots(STAGING_NEW_ROOT, spec)?;
    mount_fresh_inner_proc(STAGING_NEW_ROOT);
    execute_pivot_root(STAGING_NEW_ROOT)?;
    mount_guest_scratch_and_tmp()?;
    Ok((fuse_fd, blocked_dev))
}

fn create_jail_skeleton(root: &str) -> Result<(), String> {
    for (sub, mode) in [
        ("workspace", 0o700),
        ("tmp", 0o700),
        ("scratch", 0o700),
        ("run", 0o755),
        ("run/capgate", 0o755),
        ("dev", 0o755),
        ("proc", 0o555),
        ("etc", 0o755),
        (".old_root", 0o700),
    ] {
        create_guest_dir(&format!("{root}/{sub}"), mode)?;
    }
    let ctl_path = format!("{root}{GUEST_CONTROL_FILE}");
    fs::write(&ctl_path, CONTROL_PROBE_TEXT)
        .map_err(|e| format!("write control probe fixture: {e}"))?;
    set_path_mode(&ctl_path, 0o444)?;
    set_path_mode(&format!("{root}/run/capgate"), 0o555)?;
    Ok(())
}

fn mount_minimal_dev(root: &str) -> Result<(), String> {
    let dev_dst = format!("{root}/dev");
    mount_tmpfs_at(&dev_dst, "size=1048576,mode=0755", false)?;
    for node in ["null", "zero", "random", "urandom"] {
        let host_node = format!("/dev/{node}");
        if Path::new(&host_node).exists() {
            let dst = format!("{dev_dst}/{node}");
            fs::write(&dst, b"").map_err(|e| format!("create {dst}: {e}"))?;
            bind_mount_path(&host_node, &dst, false)?;
        }
    }
    Ok(())
}

fn mount_readonly_runtime_roots(root: &str, spec: &LinuxChildSpec) -> Result<(), String> {
    for sys_dir in [
        "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
    ] {
        mirror_readonly_host_entry(root, sys_dir)?;
    }
    for etc_entry in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
        "/etc/localtime",
        "/etc/passwd",
        "/etc/group",
    ] {
        mirror_readonly_host_entry(root, etc_entry)?;
    }
    for opt_root in collect_opt_toolchain_roots(spec) {
        mirror_readonly_host_entry(root, &opt_root)?;
    }
    Ok(())
}

fn collect_opt_toolchain_roots(spec: &LinuxChildSpec) -> BTreeSet<String> {
    let mut roots = BTreeSet::new();
    let mut inspect_path = |raw: &str| {
        if let Some(rest) = raw.strip_prefix("/opt/")
            && let Some(first) = rest.split('/').next()
            && !first.is_empty()
            && first != "."
            && first != ".."
        {
            roots.insert(format!("/opt/{first}"));
        }
    };
    if let Some(cmd0) = spec.command.first() {
        inspect_path(cmd0);
    }
    for (k, v) in &spec.env_pairs {
        if *k == "PATH" {
            for entry in v.split(':') {
                inspect_path(entry);
            }
        }
    }
    roots
}

fn mirror_readonly_host_entry(root: &str, host_path: &str) -> Result<(), String> {
    let Ok(meta) = fs::symlink_metadata(host_path) else {
        return Ok(());
    };
    let rel = host_path.trim_start_matches('/');
    let dst = format!("{root}/{rel}");
    if let Some(parent) = Path::new(&dst).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    if meta.file_type().is_symlink() {
        let target = fs::read_link(host_path).map_err(|e| format!("readlink {host_path}: {e}"))?;
        std::os::unix::fs::symlink(&target, &dst)
            .map_err(|e| format!("symlink {dst} -> {}: {e}", target.display()))?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(&dst).map_err(|e| format!("mkdir {dst}: {e}"))?;
        bind_mount_path(host_path, &dst, true)?;
        remount_bind_readonly(&dst)?;
        return Ok(());
    }
    if meta.is_file() {
        fs::write(&dst, b"").map_err(|e| format!("touch {dst}: {e}"))?;
        bind_mount_path(host_path, &dst, false)?;
        remount_bind_readonly(&dst)?;
    }
    Ok(())
}

fn mount_fresh_inner_proc(root: &str) {
    let dst = match CString::new(format!("{root}/proc")) {
        Ok(c) => c,
        Err(_) => return,
    };
    // SAFETY: attempts to mount an isolated inner-PID-namespace `proc`; if a nested container
    // denies fresh `proc`, leaves `/proc` as an empty `0555` directory (never host `/proc`).
    unsafe {
        let _ = libc::mount(
            c"proc".as_ptr(),
            dst.as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            core::ptr::null(),
        );
    }
}

fn execute_pivot_root(new_root: &str) -> Result<(), String> {
    std::env::set_current_dir(new_root).map_err(|e| format!("chdir {new_root}: {e}"))?;
    // SAFETY: `new_root` is its own `tmpfs` mountpoint and `.old_root` is a subdirectory under it.
    unsafe {
        check_rc(libc::syscall(
            libc::SYS_pivot_root,
            c".".as_ptr(),
            c".old_root".as_ptr(),
        ))
        .map_err(|e| format!("pivot_root: {e}"))?;
    }
    std::env::set_current_dir("/").map_err(|e| format!("chdir /: {e}"))?;
    // SAFETY: detaches and removes the host's old root filesystem from the guest mount namespace.
    unsafe {
        check_rc(libc::umount2(c"/.old_root".as_ptr(), libc::MNT_DETACH) as _)
            .map_err(|e| format!("umount2 /.old_root: {e}"))?;
    }
    fs::remove_dir("/.old_root").map_err(|e| format!("rmdir /.old_root: {e}"))?;
    Ok(())
}

fn mount_guest_scratch_and_tmp() -> Result<(), String> {
    mount_tmpfs_at("/tmp", "size=33554432,mode=0700", false)?;
    mount_tmpfs_at(GUEST_SCRATCH_DIR, "size=33554432,mode=0700", false)?;
    create_guest_dir(&format!("{GUEST_SCRATCH_DIR}/home"), 0o700)?;
    create_guest_dir(&format!("{GUEST_SCRATCH_DIR}/tmp"), 0o700)?;
    Ok(())
}

fn mount_guest_fuse(
    mountpoint: &str,
    host_uid: u32,
    host_gid: u32,
    read_only_mount: bool,
) -> Result<(OwnedFd, u64), String> {
    let fuse_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .map_err(|e| format!("open /dev/fuse in userns: {e}"))?;
    let fuse_fd: OwnedFd = fuse_file.into();
    let opts = CString::new(format!(
        "fd={},rootmode=40700,user_id={host_uid},group_id={host_gid},default_permissions,max_read=131072",
        fuse_fd.as_raw_fd()
    ))
    .map_err(|e| e.to_string())?;
    let dst = CString::new(mountpoint).map_err(|e| e.to_string())?;
    let mut flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC;
    if read_only_mount {
        flags |= libc::MS_RDONLY;
    }
    // SAFETY: `opts` and `dst` are valid C strings; `fuse_fd` was opened in this userns.
    unsafe {
        check_rc(libc::mount(
            c"capgate".as_ptr(),
            dst.as_ptr(),
            c"fuse".as_ptr(),
            flags,
            opts.as_ptr().cast(),
        ) as _)
        .map_err(|e| format!("mount fuse at {mountpoint}: {e}"))?;
    }
    let blocked_dev = query_mount_dev_from_mountinfo(mountpoint)?;
    Ok((fuse_fd, blocked_dev))
}

fn query_mount_dev_from_mountinfo(mountpoint: &str) -> Result<u64, String> {
    let info = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("read /proc/self/mountinfo: {e}"))?;
    for line in info.lines() {
        let mut fields = line.split_whitespace();
        let Some(maj_min) = fields.nth(2) else {
            continue;
        };
        let Some(mp) = fields.nth(1) else {
            continue;
        };
        if mp == mountpoint {
            let (maj_s, min_s) = maj_min
                .split_once(':')
                .ok_or_else(|| "malformed major:minor in mountinfo".to_owned())?;
            let maj: u32 = maj_s.parse().map_err(|_| "parse mount major")?;
            let min: u32 = min_s.parse().map_err(|_| "parse mount minor")?;
            return Ok(libc::makedev(maj, min));
        }
    }
    Err("mounted FUSE workspace missing from /proc/self/mountinfo".into())
}

fn wait_for_supervisor_ready(ready_r: &mut OwnedFd) -> Result<(), String> {
    let mut b = [0u8; 1];
    // SAFETY: reads 1 byte from owned pipe fd.
    let n = unsafe { check_rc(libc::read(ready_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) as _) }
        .map_err(|e| format!("wait for FUSE supervisor ready byte: {e}"))?;
    if n != 1 || b != *b"R" {
        return Err("supervisor closed readiness pipe before FUSE startup".into());
    }
    Ok(())
}

fn drop_all_linux_capabilities() -> Result<(), String> {
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut hdr = CapUserHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: drops all Linux capability sets and sets `PR_SET_NO_NEW_PRIVS` before `execve`.
    unsafe {
        for cap in 0u32..=63 {
            let _ = libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
        }
        check_rc(libc::syscall(
            libc::SYS_capset,
            &mut hdr as *mut CapUserHeader,
            data.as_ptr(),
        ))
        .map_err(|e| format!("capset drop capabilities: {e}"))?;
        check_rc(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as _)
            .map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    }
    Ok(())
}

fn close_fds_except_three(fd_a: RawFd, fd_b: RawFd, fd_c: RawFd) -> Result<(), String> {
    let mut keep = [fd_a, fd_b, fd_c];
    keep.sort_unstable();
    let mut next_lo: u32 = 3;
    for raw in keep {
        if raw < 3 {
            continue;
        }
        let k = raw as u32;
        if next_lo < k {
            // SAFETY: closes inherited supervisor fds in the non-overlapping gap `[next_lo, k - 1]`.
            unsafe {
                check_rc(libc::syscall(libc::SYS_close_range, next_lo, k - 1, 0u32))
                    .map_err(|e| format!("close_range({next_lo}..={}): {e}", k - 1))?;
            }
        }
        next_lo = k.saturating_add(1);
    }
    // SAFETY: closes all remaining inherited supervisor fds `>= next_lo`.
    unsafe {
        check_rc(libc::syscall(
            libc::SYS_close_range,
            next_lo,
            u32::MAX,
            0u32,
        ))
        .map_err(|e| format!("close_range({next_lo}..): {e}"))?;
    }
    Ok(())
}

fn close_fds_from_3() -> Result<(), String> {
    // SAFETY: closes all inherited descriptors `>= 3` before pre-exec probe and `execve`.
    unsafe {
        check_rc(libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32))
            .map_err(|e| format!("close_range(3..): {e}"))?;
    }
    Ok(())
}

fn run_pre_exec_self_probe(
    forbidden_dirs: &[PathBuf],
    forbidden_files: &[PathBuf],
) -> Result<(), String> {
    let ctl = fs::read(GUEST_CONTROL_FILE)
        .map_err(|e| format!("pre-exec control fixture unreadable: {e}"))?;
    if ctl != CONTROL_PROBE_TEXT {
        return Err("pre-exec control fixture content mismatch".into());
    }
    if Path::new("/dev/fuse").exists() {
        return Err("pre-exec containment failure: /dev/fuse remained present in guest".into());
    }
    for dir in forbidden_dirs {
        if fs::read_dir(dir).is_ok() {
            return Err(format!(
                "pre-exec containment failure: host directory '{}' remained enumerable",
                dir.display()
            ));
        }
    }
    for file in forbidden_files {
        if let Ok(mut f) = File::open(file) {
            let mut probe = [0u8; 1];
            if f.read(&mut probe).unwrap_or(0) > 0 {
                return Err(format!(
                    "pre-exec containment failure: host file '{}' remained readable",
                    file.display()
                ));
            }
        }
    }
    std::env::set_current_dir(GUEST_WORKSPACE_MOUNT)
        .map_err(|e| format!("chdir {GUEST_WORKSPACE_MOUNT}: {e}"))?;
    let meta = fs::metadata(".").map_err(|e| format!("FUSE mount root probe failed: {e}"))?;
    if !meta.is_dir() {
        return Err("FUSE mount root is not a directory".into());
    }
    Ok(())
}

fn exec_scrubbed_guest(
    command: &[String],
    env_pairs: &[(&'static str, String)],
) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(&command[0]);
    cmd.args(&command[1..]).env_clear();
    for (k, v) in env_pairs {
        let val = match *k {
            "CAPGATE_SCRATCH_DIR" => GUEST_SCRATCH_DIR.to_owned(),
            "HOME" => format!("{GUEST_SCRATCH_DIR}/home"),
            "TMPDIR" => format!("{GUEST_SCRATCH_DIR}/tmp"),
            _ => v.clone(),
        };
        cmd.env(k, val);
    }
    cmd.env("CAPGATE_CONTROL_FILE", GUEST_CONTROL_FILE);
    cmd.env("PWD", GUEST_WORKSPACE_MOUNT);
    let err = cmd.exec();
    Err(format!("exec '{}': {err}", command[0]))
}

fn mount_tmpfs_at(target: &str, opts_str: &str, read_only: bool) -> Result<(), String> {
    let dst = CString::new(target).map_err(|e| e.to_string())?;
    let opts = CString::new(opts_str).map_err(|e| e.to_string())?;
    let mut flags = libc::MS_NOSUID | libc::MS_NODEV;
    if read_only {
        flags |= libc::MS_RDONLY | libc::MS_NOEXEC;
    }
    // SAFETY: `dst` and `opts` are valid NUL-terminated C strings.
    unsafe {
        check_rc(libc::mount(
            c"tmpfs".as_ptr(),
            dst.as_ptr(),
            c"tmpfs".as_ptr(),
            flags,
            opts.as_ptr().cast(),
        ) as _)
        .map_err(|e| format!("mount tmpfs on {target}: {e}"))?;
    }
    Ok(())
}

fn bind_mount_path(src_str: &str, dst_str: &str, recursive: bool) -> Result<(), String> {
    let src = CString::new(src_str).map_err(|e| e.to_string())?;
    let dst = CString::new(dst_str).map_err(|e| e.to_string())?;
    let flags = if recursive {
        libc::MS_BIND | libc::MS_REC
    } else {
        libc::MS_BIND
    };
    // SAFETY: `src` and `dst` are valid C strings inside the private mount namespace.
    unsafe {
        check_rc(libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            core::ptr::null(),
            flags,
            core::ptr::null(),
        ) as _)
        .map_err(|e| format!("bind-mount {src_str} -> {dst_str}: {e}"))?;
    }
    Ok(())
}

const ST_RELATIME_FLAG: libc::c_ulong = 4096;

fn remount_bind_readonly(dst_str: &str) -> Result<(), String> {
    let dst = CString::new(dst_str).map_err(|e| e.to_string())?;
    let mut vfs = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: reads existing locked mount flags via `statvfs` before `MS_REMOUNT | MS_RDONLY`.
    let flags = unsafe {
        let mut preserved = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
        if libc::statvfs(dst.as_ptr(), vfs.as_mut_ptr()) == 0 {
            let f = vfs.assume_init().f_flag;
            if (f & libc::ST_NOSUID) != 0 {
                preserved |= libc::MS_NOSUID;
            }
            if (f & libc::ST_NODEV) != 0 {
                preserved |= libc::MS_NODEV;
            }
            if (f & libc::ST_NOEXEC) != 0 {
                preserved |= libc::MS_NOEXEC;
            }
            if (f & libc::ST_NOATIME) != 0 {
                preserved |= libc::MS_NOATIME;
            }
            if (f & libc::ST_NODIRATIME) != 0 {
                preserved |= libc::MS_NODIRATIME;
            }
            if (f & ST_RELATIME_FLAG) != 0 {
                preserved |= libc::MS_RELATIME;
            }
        }
        preserved
    };
    // SAFETY: remounts the bind mount read-only preserving any parent-locked mount flags.
    unsafe {
        check_rc(libc::mount(
            core::ptr::null(),
            dst.as_ptr(),
            core::ptr::null(),
            flags,
            core::ptr::null(),
        ) as _)
        .map_err(|e| format!("remount read-only {dst_str}: {e}"))?;
    }
    Ok(())
}

fn create_guest_dir(path: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(mode)
        .create(path)
        .map_err(|e| format!("mkdir {path}: {e}"))
}

fn set_path_mode(path: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {path}: {e}"))
}

fn cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1, -1];
    // SAFETY: `pipe2` initializes `fds` with two `O_CLOEXEC` pipe descriptors.
    unsafe {
        check_rc(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) as _)?;
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

fn seqpacket_pair_timeout() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1, -1];
    // SAFETY: `socketpair` initializes `fds` with two `SOCK_SEQPACKET | SOCK_CLOEXEC` fds.
    unsafe {
        check_rc(libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        ) as _)?;
        let tv = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        for &fd in &fds {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&raw const tv).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

fn send_fd_with_u64(sock: &OwnedFd, fd: RawFd, meta: u64) -> io::Result<()> {
    #[repr(C, align(8))]
    struct Aligned([u8; 32]);
    // SAFETY: `CMSG_SPACE` is a pure size macro.
    let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    if space > 32 {
        return Err(io::Error::other("unexpected CMSG_SPACE"));
    }
    let mut cmsg_buf = Aligned([0u8; 32]);
    let mut payload = [0u8; 9];
    payload[0] = 1;
    payload[1..9].copy_from_slice(&meta.to_le_bytes());
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: `msg` and `cmsg_buf` live across `sendmsg`.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("missing CMSG_FIRSTHDR"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        core::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        let sent = check_rc(libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) as _)?;
        if sent != 9 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short fd handoff"));
        }
    }
    Ok(())
}

fn recv_fd_with_u64(sock: &OwnedFd) -> io::Result<(OwnedFd, u64)> {
    #[repr(C, align(8))]
    struct Aligned([u8; 32]);
    // SAFETY: `CMSG_SPACE` is a pure size macro.
    let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    if space > 32 {
        return Err(io::Error::other("unexpected CMSG_SPACE"));
    }
    let mut cmsg_buf = Aligned([0u8; 32]);
    let mut payload = [0u8; 9];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: `msg` buffers outlive `recvmsg`; received fd is immediately wrapped in `OwnedFd`.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let got = check_rc(libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) as _)?;
        if got != 9 || payload[0] != 1 || (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "failed to receive child descriptor",
            ));
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing SCM_RIGHTS",
            ));
        }
        let raw = core::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
        if raw < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "negative SCM_RIGHTS fd",
            ));
        }
        let meta = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        Ok((OwnedFd::from_raw_fd(raw), meta))
    }
}

fn install_mount_scoped_filter() -> io::Result<OwnedFd> {
    verify_seccomp_abi()?;
    let mut program = build_mount_scoped_bpf();
    let filter = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| io::Error::other("BPF program too long"))?,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: kernel copies the BPF program and returns a new `CLOEXEC` listener fd.
    unsafe {
        let fd = check_rc(libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER as libc::c_ulong,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &filter as *const libc::sock_fprog,
        ))?;
        Ok(OwnedFd::from_raw_fd(fd as RawFd))
    }
}

fn verify_seccomp_abi() -> io::Result<()> {
    // SAFETY: sets `PR_SET_NO_NEW_PRIVS` and checks kernel `seccomp_notif` ABI sizes.
    unsafe {
        check_rc(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as _)?;
        let mut sizes: libc::seccomp_notif_sizes = zeroed();
        check_rc(libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_NOTIF_SIZES as libc::c_ulong,
            0 as libc::c_ulong,
            &mut sizes as *mut libc::seccomp_notif_sizes,
        ))?;
        if usize::from(sizes.seccomp_notif) != size_of::<libc::seccomp_notif>()
            || usize::from(sizes.seccomp_notif_resp) != size_of::<libc::seccomp_notif_resp>()
            || usize::from(sizes.seccomp_data) != size_of::<libc::seccomp_data>()
        {
            return Err(io::Error::other("unexpected kernel seccomp_notif ABI size"));
        }
    }
    Ok(())
}

fn build_mount_scoped_bpf() -> Vec<libc::sock_filter> {
    let op = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let load = |offset| op(0x20, 0, 0, offset);
    let equal = |value, yes, no| op(0x15, yes, no, value);
    let jset = |mask, yes, no| op(0x45, yes, no, mask);
    let ret = |value| op(0x06, 0, 0, value);
    let deny = ret(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let enosys = ret(libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
    let allow = ret(libc::SECCOMP_RET_ALLOW);

    let mut program = vec![
        load(4),
        equal(AUDIT_ARCH, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(0),
        jset(0x4000_0000, 0, 1),
        deny,
    ];
    for syscall in [
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_ptrace,
        libc::SYS_io_uring_setup,
        libc::SYS_open_by_handle_at,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
    ] {
        program.extend([equal(syscall as u32, 0, 1), deny]);
    }
    program.extend([
        equal(libc::SYS_clone3 as u32, 0, 1),
        enosys,
        equal(libc::SYS_clone as u32, 0, 5),
        load(16),
        jset(libc::CLONE_FILES as u32, 0, 2),
        jset(libc::CLONE_THREAD as u32, 1, 0),
        deny,
        allow,
        equal(libc::SYS_mmap as u32, 0, 3),
        load(16 + 3 * 8),
        jset(libc::MAP_ANONYMOUS as u32, 1, 0),
        ret(libc::SECCOMP_RET_USER_NOTIF),
        allow,
    ]);
    program
}

fn seccomp_ioctl<T>(fd: RawFd, req: libc::c_ulong, arg: *mut T) -> io::Result<()> {
    // SAFETY: invokes raw `SYS_ioctl` for kernel-width `seccomp_unotify` request codes.
    unsafe {
        check_rc(libc::syscall(libc::SYS_ioctl, fd, req, arg))?;
    }
    Ok(())
}

fn is_single_threaded(pid: u32) -> bool {
    let Ok(mut entries) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    entries.next().is_some() && entries.next().is_none()
}

fn duplicate_tracee_fd(pid: u32, target_fd: i32) -> Result<(OwnedFd, OwnedFd), i32> {
    // SAFETY: `pidfd_open` and `pidfd_getfd` return fresh owned file descriptors.
    unsafe {
        let raw_pidfd = libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32);
        if raw_pidfd < 0 {
            return Err(libc::EPERM);
        }
        let pidfd = OwnedFd::from_raw_fd(raw_pidfd as RawFd);
        let raw_dup = libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), target_fd, 0u32);
        if raw_dup < 0 {
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EPERM);
            return Err(if err == libc::EBADF {
                libc::EBADF
            } else {
                libc::EPERM
            });
        }
        Ok((pidfd, OwnedFd::from_raw_fd(raw_dup as RawFd)))
    }
}

fn evaluate_mmap_notif(
    listener_fd: RawFd,
    notif: &libc::seccomp_notif,
    blocked_dev: u64,
    _client_uid: Option<u32>,
) -> Result<(), i32> {
    if i64::from(notif.data.nr) != i64::from(libc::SYS_mmap as i32)
        || (notif.data.args[3] & (libc::MAP_ANONYMOUS as u64)) != 0
    {
        return Err(libc::EPERM);
    }
    let target_fd = notif.data.args[4] as u32 as i32;
    if target_fd < 0 {
        return Err(libc::EBADF);
    }
    let (_pidfd, dup_fd) = duplicate_tracee_fd(notif.pid, target_fd)?;
    // SAFETY: `fstat` and `fstatfs` inspect owned `dup_fd`.
    let (st, stfs) = unsafe {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        if libc::fstat(dup_fd.as_raw_fd(), st.as_mut_ptr()) < 0 {
            return Err(libc::EPERM);
        }
        let mut stfs = MaybeUninit::<libc::statfs>::uninit();
        if libc::fstatfs(dup_fd.as_raw_fd(), stfs.as_mut_ptr()) < 0 {
            return Err(libc::EPERM);
        }
        (st.assume_init(), stfs.assume_init())
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(libc::EPERM);
    }
    let dev = st.st_dev;
    let fs_type = i128::from(stfs.f_type);
    if dev == blocked_dev || fs_type == FUSE_SUPER_MAGIC || fs_type == FUSE_CTL_SUPER_MAGIC {
        return Err(libc::EPERM);
    }
    if !is_single_threaded(notif.pid) {
        return Err(libc::EPERM);
    }
    let mut id = notif.id;
    seccomp_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id).map_err(|_| libc::EPERM)
}

fn drain_mmap_notifications(
    listener_fd: RawFd,
    blocked_dev: u64,
    client_uid: Option<u32>,
) -> io::Result<()> {
    loop {
        // SAFETY: `seccomp_notif` must be zero-initialized before `RECV`.
        let mut notif: libc::seccomp_notif = unsafe { zeroed() };
        if let Err(err) = seccomp_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &mut notif) {
            return match err.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR | libc::ENOENT) => Ok(()),
                _ => Err(err),
            };
        }
        // SAFETY: `seccomp_notif_resp` zero-initialized before populating reply fields.
        let mut resp: libc::seccomp_notif_resp = unsafe { zeroed() };
        resp.id = notif.id;
        match evaluate_mmap_notif(listener_fd, &notif, blocked_dev, client_uid) {
            Ok(()) => resp.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
            Err(errno) => resp.error = -errno,
        }
        if let Err(err) = seccomp_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &mut resp) {
            match err.raw_os_error() {
                Some(libc::ENOENT | libc::EINTR) => continue,
                _ => return Err(err),
            }
        }
    }
}

fn supervise_mmap_loop(
    listener: OwnedFd,
    child_pid: libc::pid_t,
    blocked_dev: u64,
    client_uid: Option<u32>,
) -> io::Result<i32> {
    let listener_fd = listener.as_raw_fd();
    // SAFETY: marks `listener_fd` non-blocking for `poll` + `RECV` loop.
    unsafe {
        let flags = check_rc(libc::fcntl(listener_fd, libc::F_GETFL) as _)? as libc::c_int;
        check_rc(libc::fcntl(listener_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) as _)?;
    }
    loop {
        let sig = TERMINATION_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 {
            reap_failed_child(child_pid);
            return Ok(128 + sig);
        }
        drain_mmap_notifications(listener_fd, blocked_dev, client_uid)?;
        if let Some(code) = try_reap_pid(child_pid)? {
            return Ok(code);
        }
        let mut pfd = libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` lives across `poll`.
        let rc = unsafe { libc::poll(&mut pfd, 1, 10) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if (pfd.revents & libc::POLLHUP) != 0 {
            drain_mmap_notifications(listener_fd, blocked_dev, client_uid)?;
            return Ok(wait_blocking_pid(child_pid));
        }
    }
}

fn try_reap_pid(child_pid: libc::pid_t) -> io::Result<Option<i32>> {
    let mut status: libc::c_int = 0;
    // SAFETY: non-blocking `waitpid` on `child_pid`.
    let rc = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
    if rc == 0 {
        return Ok(None);
    }
    if rc < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::EINTR) => Ok(None),
            Some(libc::ECHILD) => Ok(Some(1)),
            _ => Err(err),
        };
    }
    Ok(Some(decode_status(status)))
}

fn wait_blocking_pid(child_pid: libc::pid_t) -> i32 {
    let mut status: libc::c_int = 0;
    // SAFETY: blocking `waitpid` on `child_pid`.
    let rc = unsafe { libc::waitpid(child_pid, &mut status, 0) };
    if rc == child_pid {
        decode_status(status)
    } else {
        1
    }
}

fn decode_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn kill_session_pgid(child_pid: libc::pid_t) {
    if child_pid > 1 {
        // SAFETY: sends `SIGKILL` to the bootstrapper's process group (`-child_pid`), triggering
        // `PR_SET_PDEATHSIG` on inner PID 1 so the kernel kills every process in the PID namespace.
        unsafe {
            let _ = libc::kill(-child_pid, libc::SIGKILL);
        }
    }
}

fn reap_failed_child(child_pid: libc::pid_t) {
    kill_session_pgid(child_pid);
    let _ = wait_blocking_pid(child_pid);
}
