//! Mount-scoped `seccomp_unotify` supervisor for non-anonymous `mmap` calls.
//!
//! `FOPEN_DIRECT_IO` forces `read(2)` / `pread64(2)` through FUSE on every request,
//! but `mmap(2)` (`MAP_PRIVATE` or `MAP_SHARED`) populates page-table mappings that
//! would bypass per-read revocation checks on the protected workspace mount.
//!
//! Blocking all file-backed `mmap(2)` globally breaks dynamically linked tools
//! (`ld-linux.so` shared library loading). Instead:
//! - In-kernel BPF allows `MAP_ANONYMOUS` `mmap(2)` directly (`0 ns`), blocks
//!   `unshare`, `setns`, `socket`, `ptrace`, `io_uring_setup`, `open_by_handle_at`,
//!   and `mount`, forces `clone3` fallback (`ENOSYS`), and forbids `clone(CLONE_FILES)`
//!   without `CLONE_THREAD` so no separate process can share a single-threaded
//!   caller's file descriptor table.
//! - Non-anonymous `mmap(2)` traps via `SECCOMP_RET_USER_NOTIF` to a trusted
//!   parent supervisor outside the chroot.
//! - The supervisor duplicates the target descriptor via `pidfd_open` + `pidfd_getfd`,
//!   verifies regular-file type, rejects the protected workspace device (`blocked_dev`),
//!   any FUSE superblock (`FUSE_SUPER_MAGIC` / `FUSE_CTL_SUPER_MAGIC`), and `PROT_EXEC`
//!   mappings owned by `client_uid`, verifies that the caller is single-threaded
//!   (`/proc/<pid>/task` count `== 1`) so no sibling thread can race `dup2` before
//!   kernel `fget`, and re-validates `SECCOMP_IOCTL_NOTIF_ID_VALID` before replying
//!   with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.

use std::fs;
use std::io;
use std::mem::{MaybeUninit, size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("unsupported seccomp architecture");

const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
const FUSE_CTL_SUPER_MAGIC: u64 = 0x6573_5543;

const fn seccomp_iow<T>(nr: u32) -> libc::c_ulong {
    ((1u32 << 30) | ((size_of::<T>() as u32) << 16) | (0x21u32 << 8) | nr) as libc::c_ulong
}

const fn seccomp_iowr<T>(nr: u32) -> libc::c_ulong {
    ((3u32 << 30) | ((size_of::<T>() as u32) << 16) | (0x21u32 << 8) | nr) as libc::c_ulong
}

const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = seccomp_iowr::<libc::seccomp_notif>(0);
const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = seccomp_iowr::<libc::seccomp_notif_resp>(1);
const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = seccomp_iow::<u64>(2);

fn check_rc(rc: libc::c_long) -> io::Result<libc::c_long> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn seccomp_ioctl<T>(fd: RawFd, req: libc::c_ulong, arg: *mut T) -> io::Result<()> {
    // SAFETY: invokes raw SYS_ioctl so request width matches the kernel ABI
    // across both glibc (c_ulong) and musl (c_int) libc wrappers.
    unsafe {
        check_rc(libc::syscall(libc::SYS_ioctl, fd, req, arg))?;
    }
    Ok(())
}

/// Create a `SOCK_SEQPACKET | SOCK_CLOEXEC` Unix socketpair for passing the
/// `seccomp_unotify` listener descriptor from the sandboxed child to its supervisor.
pub fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1, -1];
    // SAFETY: `fds` points to a 2-element integer array initialized by `socketpair`.
    unsafe {
        check_rc(libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        ) as libc::c_long)?;
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

/// Send one file descriptor over a `SOCK_SEQPACKET` Unix socket via `SCM_RIGHTS`.
pub fn send_fd(sock: &OwnedFd, fd: RawFd) -> io::Result<()> {
    #[repr(C, align(8))]
    struct AlignedBuf([u8; 32]);
    let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    if space > 32 {
        return Err(io::Error::other("unexpected CMSG_SPACE size"));
    }
    let mut cmsg_buf = AlignedBuf([0u8; 32]);
    let mut tag = [1u8];
    let mut iov = libc::iovec {
        iov_base: tag.as_mut_ptr().cast(),
        iov_len: tag.len(),
    };
    // SAFETY: zero-initializing `msghdr` avoids musl private padding fields.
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
        if sent != 1 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short listener fd handoff",
            ));
        }
    }
    Ok(())
}

/// Receive one `CLOEXEC` file descriptor over a `SOCK_SEQPACKET` Unix socket.
pub fn recv_fd(sock: &OwnedFd) -> io::Result<OwnedFd> {
    #[repr(C, align(8))]
    struct AlignedBuf([u8; 32]);
    let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    if space > 32 {
        return Err(io::Error::other("unexpected CMSG_SPACE size"));
    }
    let mut cmsg_buf = AlignedBuf([0u8; 32]);
    let mut tag = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: tag.as_mut_ptr().cast(),
        iov_len: tag.len(),
    };
    // SAFETY: `msg` buffers outlive `recvmsg`; received descriptors are wrapped immediately.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let got = check_rc(libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) as _)?;
        if got != 1 || tag != [1u8] || (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "failed to receive seccomp listener fd",
            ));
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing SCM_RIGHTS control message",
            ));
        }
        let raw = core::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
        if raw < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "negative listener fd",
            ));
        }
        Ok(OwnedFd::from_raw_fd(raw))
    }
}

/// Install the mount-scoped seccomp filter on the calling single-threaded process
/// and return the `CLOEXEC` `seccomp_unotify` listener descriptor.
///
/// The caller must transfer the returned descriptor to its trusted supervisor and
/// close its own copy before executing untrusted code.
pub fn install_mount_scoped_filter(supervisor_pid: Option<libc::pid_t>) -> io::Result<OwnedFd> {
    // SAFETY: sets irreversible no_new_privs and optional Yama ptracer authorization
    // on the calling thread, then queries kernel notification struct sizes.
    unsafe {
        check_rc(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as _)?;
        if let Some(pid) = supervisor_pid {
            // Under Yama ptrace_scope=1, authorize the supervisor for pidfd_getfd.
            // Kernels without Yama return EINVAL, which is benign.
            let _ = libc::prctl(libc::PR_SET_PTRACER, pid as libc::c_ulong, 0, 0, 0);
        }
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
        deny, // reject x32 ABI
    ];
    for syscall in [
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_socket,
        libc::SYS_ptrace,
        libc::SYS_io_uring_setup,
        libc::SYS_open_by_handle_at,
        libc::SYS_mount,
    ] {
        program.extend([equal(syscall as u32, 0, 1), deny]);
    }
    // Force clone3 -> clone fallback so clone_flags are always visible in args[0],
    // and forbid CLONE_FILES without CLONE_THREAD so every shared-fd context is a
    // thread observable under /proc/<pid>/task.
    program.extend([
        equal(libc::SYS_clone3 as u32, 0, 1),
        enosys,
        equal(libc::SYS_clone as u32, 0, 5),
        load(16),
        jset(libc::CLONE_FILES as u32, 0, 2),
        jset(libc::CLONE_THREAD as u32, 1, 0),
        deny,
        allow,
    ]);
    // Allow MAP_ANONYMOUS mmap in-kernel; trap file-backed mmap to supervisor.
    program.extend([
        equal(libc::SYS_mmap as u32, 0, 3),
        load(16 + 3 * 8),
        jset(libc::MAP_ANONYMOUS as u32, 1, 0),
        ret(libc::SECCOMP_RET_USER_NOTIF),
        allow,
    ]);

    let filter = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| io::Error::other("BPF program too long"))?,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: kernel copies the BPF program and returns a new CLOEXEC listener fd.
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

fn is_single_threaded(pid: u32) -> bool {
    let Ok(mut entries) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    entries.next().is_some() && entries.next().is_none()
}

fn evaluate_notification(
    listener_fd: RawFd,
    notif: &libc::seccomp_notif,
    blocked_dev: u64,
    client_uid: Option<u32>,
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
    let prot = notif.data.args[2] as u32 as i32;

    // SAFETY: pidfd_open and pidfd_getfd return fresh file descriptors owned by this process.
    let (_pidfd, dup_fd) = unsafe {
        let raw_pidfd = libc::syscall(libc::SYS_pidfd_open, notif.pid as libc::pid_t, 0u32);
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
        (pidfd, OwnedFd::from_raw_fd(raw_dup as RawFd))
    };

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
    #[allow(clippy::unnecessary_cast)]
    let dev = st.st_dev as u64;
    #[allow(clippy::unnecessary_cast)]
    let fs_type = stfs.f_type as u64;
    if dev == blocked_dev || fs_type == FUSE_SUPER_MAGIC || fs_type == FUSE_CTL_SUPER_MAGIC {
        return Err(libc::EPERM);
    }
    if (prot & libc::PROT_EXEC) != 0 && client_uid.is_some_and(|uid| st.st_uid == uid) {
        return Err(libc::EPERM);
    }
    // Single-threaded check + subsequent ID_VALID check eliminates any concurrent
    // dup2 race between pidfd_getfd and kernel fget(target_fd) on CONTINUE.
    if !is_single_threaded(notif.pid) {
        return Err(libc::EPERM);
    }
    let mut id = notif.id;
    seccomp_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id).map_err(|_| libc::EPERM)
}

fn handle_pending_notifications(
    listener_fd: RawFd,
    blocked_dev: u64,
    client_uid: Option<u32>,
) -> io::Result<()> {
    loop {
        // SAFETY: kernel requires zero-initialized `seccomp_notif` on RECV.
        let mut notif: libc::seccomp_notif = unsafe { zeroed() };
        if let Err(err) = seccomp_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &mut notif) {
            return match err.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR | libc::ENOENT) => Ok(()),
                _ => Err(err),
            };
        }
        let mut resp: libc::seccomp_notif_resp = unsafe { zeroed() };
        resp.id = notif.id;
        match evaluate_notification(listener_fd, &notif, blocked_dev, client_uid) {
            Ok(()) => {
                resp.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32;
            }
            Err(errno) => {
                resp.error = -errno;
            }
        }
        if let Err(err) = seccomp_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &mut resp) {
            match err.raw_os_error() {
                Some(libc::ENOENT | libc::EINTR) => continue,
                _ => return Err(err),
            }
        }
    }
}

fn decode_wait_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn try_reap_children(child_pid: libc::pid_t) -> io::Result<Option<i32>> {
    let mut exit_code = None;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: non-blocking waitpid reaps terminated direct children (and orphans if PID 1).
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid == 0 {
            return Ok(exit_code);
        }
        if pid < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ECHILD | libc::EINTR) => Ok(exit_code),
                _ => Err(err),
            };
        }
        if pid == child_pid {
            exit_code = Some(decode_wait_status(status));
        }
    }
}

/// Supervise non-anonymous `mmap` notifications until `child_pid` exits, returning
/// `child_pid`'s exit status (`0..=255`).
pub fn supervise_mmap_notifications(
    listener: OwnedFd,
    child_pid: libc::pid_t,
    blocked_dev: u64,
    client_uid: Option<u32>,
) -> io::Result<i32> {
    let listener_fd = listener.as_raw_fd();
    // SAFETY: mark listener non-blocking so RECV never blocks if a target dies after poll.
    unsafe {
        let flags = check_rc(libc::fcntl(listener_fd, libc::F_GETFL) as _)? as libc::c_int;
        check_rc(libc::fcntl(listener_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) as _)?;
    }

    loop {
        handle_pending_notifications(listener_fd, blocked_dev, client_uid)?;
        if let Some(code) = try_reap_children(child_pid)? {
            return Ok(code);
        }
        let mut pfd = libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` lives across `poll`. POLLHUP wakes immediately when all filtered tasks exit.
        let rc = unsafe { libc::poll(&mut pfd, 1, 10) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if (pfd.revents & libc::POLLHUP) != 0 {
            handle_pending_notifications(listener_fd, blocked_dev, client_uid)?;
            if let Some(code) = try_reap_children(child_pid)? {
                return Ok(code);
            }
            let mut status: libc::c_int = 0;
            let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            if waited == child_pid {
                return Ok(decode_wait_status(status));
            }
            return Ok(1);
        }
    }
}
