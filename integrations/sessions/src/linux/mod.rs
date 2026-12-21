//! Operator-only runner for a disposable VM. No system installation or setuid bit.
mod frozen_check;
mod handoff;
mod measure;
mod operator;
mod policy;
mod probe;
mod snapshot;

use capgate_session::{
    gateway::{Adapter, SessionGrant},
    mmap_guard,
    mount::{self, CLIENT, Reader},
    view::View,
};
use std::ffi::{CString, OsString};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::{env, fs, io, ptr};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SIGNER: u32 = 65534;

fn check(code: i32) -> io::Result<()> {
    if code < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn restrict(id: u32) -> io::Result<()> {
    // SAFETY: single-threaded bootstrap. Empty group list. No ambient capabilities.
    unsafe {
        check(libc::setgroups(0, ptr::null()))?;
        check(libc::setresgid(id, id, id))?;
        check(libc::setresuid(id, id, id))?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
    }
    Ok(())
}

fn private_mounts() -> Result<()> {
    let initial = fs::read_link("/proc/self/ns/mnt")?;
    // SAFETY: private mounts apply only to this launcher and its descendants.
    unsafe {
        check(libc::unshare(libc::CLONE_NEWNS))?;
        check(libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        ))?;
    }
    if fs::read_link("/proc/self/ns/mnt")? == initial {
        return Err("mount namespace isolation failed".into());
    }
    Ok(())
}

fn private(command: &OsString, args: &[OsString]) -> Result<ExitCode> {
    private_mounts()?;
    // SAFETY: the root fixture and its children run in fresh PID and network namespaces.
    unsafe {
        check(libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWPID))?;
    }
    let status = Command::new(command).args(args).status()?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

fn require_private() -> Result<()> {
    if env::current_dir()?.metadata()?.uid() != 0
        || !fs::read_to_string("/proc/self/status")?
            .lines()
            .any(|s| s.starts_with("NSpid:") && s.split_whitespace().count() >= 3)
    {
        return Err("private PID namespace required".into());
    }
    for ns in ["mnt", "net"] {
        if fs::read_link(format!("/proc/self/ns/{ns}"))?
            == fs::read_link(format!("/proc/1/ns/{ns}"))?
        {
            return Err("isolated namespace missing".into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Purpose {
    SignedRead,
    PrivateEdit,
}
impl Purpose {
    fn owner(self) -> u32 {
        match self {
            Self::SignedRead => SIGNER,
            Self::PrivateEdit => operator::REVIEWER,
        }
    }
    fn mode(self) -> (&'static str, libc::c_ulong) {
        match self {
            Self::SignedRead => ("ro", libc::MS_RDONLY),
            Self::PrivateEdit => ("rw", 0),
        }
    }
}
fn check_mountpoint() -> Result<()> {
    let target = Path::new("jail/workspace");
    let meta = target.symlink_metadata()?;
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o777 != 0
        || fs::read_dir(target)?.next().is_some()
    {
        return Err("insecure mountpoint".into());
    }
    Ok(())
}
fn open_fuse(purpose: Purpose) -> Result<fs::File> {
    let owner = purpose.owner();
    check_mountpoint()?;
    let fd = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")?;
    let opts = CString::new(format!(
        "fd={},rootmode=40000,user_id={owner},group_id={owner},allow_other,default_permissions,max_read=131072",
        fd.as_raw_fd()
    ))?;
    // SAFETY: all C strings live through mount, which borrows this /dev/fuse file.
    unsafe {
        check(libc::mount(
            c"capgate".as_ptr(),
            c"jail/workspace".as_ptr(),
            c"fuse".as_ptr(),
            purpose.mode().1 | libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
            opts.as_ptr().cast(),
        ))?;
    }
    restrict(owner)?;
    Ok(fd)
}
// Only the VM supervisor can replace entries in the jail root or
// assign these owners. Both mount creation and launch read this binding.
fn client_identity() -> Result<Reader> {
    let root = fs::symlink_metadata("jail")?;
    if !root.is_dir() || root.uid() != 0 || root.mode() & 0o022 != 0 {
        return Err("insecure session jail".into());
    }
    let home = fs::symlink_metadata("jail/home")?;
    let scratch = fs::symlink_metadata("jail/tmp")?;
    let reader = [Reader::Primary, Reader::Peer]
        .into_iter()
        .find(|id| *id as u32 == home.uid())
        .ok_or("unknown client identity")?;
    for entry in [home, scratch] {
        if !entry.is_dir()
            || entry.uid() != reader as u32
            || entry.gid() != reader as u32
            || entry.mode() & 0o777 != 0o700
        {
            return Err("insecure client scratch".into());
        }
    }
    Ok(reader)
}

fn attach() -> Result<()> {
    // Read and check the exact same grant used by the unprivileged signer.
    // Never use the backing index to distinguish an invalid grant's target.
    let grant = SessionGrant::read(Path::new("caller"))?;
    let entries = snapshot::index(Path::new("gw/ws"))?;
    let reader = client_identity()?;
    let fd = open_fuse(Purpose::SignedRead)?;
    if fs::read_dir("gw/ws").is_ok() {
        return Err("adapter can reach backing root".into());
    }
    let (adapter, scope) = Adapter::connect(Path::new("caller"), "ipc/sock".into(), grant)?;
    let view = View::new(adapter, &scope, entries).map_err(|e| format!("snapshot: {e:?}"))?;
    mount::serve(view, fd, reader)?;
    Ok(())
}

fn supervise(args: &[OsString]) -> Result<ExitCode> {
    // SAFETY: the child will be PID 1 in its own namespace. Once it exits,
    // the kernel retires all remaining descendants before we can launch a peer.
    unsafe {
        check(libc::unshare(libc::CLONE_NEWPID))?;
    }
    let status = Command::new(env::current_exe()?)
        .arg("child")
        .args(args)
        .status()?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

// close_range starts at 3. Even stdin can be a directory or a live socket
// when inherited from the operator. Allow only the fixture's I/O channels.
fn check_stdio() -> Result<()> {
    let null_device = fs::metadata("/dev/null")?.rdev();
    for fd in 0..=2 {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat initializes a complete stat on success. These calls
        // only inspect the launcher's own open standard descriptors.
        let (info, flags) = unsafe {
            check(libc::fstat(fd, stat.as_mut_ptr()))?;
            let flags = libc::fcntl(fd, libc::F_GETFL);
            check(flags)?;
            (stat.assume_init(), flags)
        };
        let allowed = match info.st_mode & libc::S_IFMT {
            libc::S_IFIFO => true,
            libc::S_IFREG => fd != 0 && flags & libc::O_ACCMODE == libc::O_WRONLY,
            // SAFETY: isatty only queries the supplied descriptor.
            libc::S_IFCHR => info.st_rdev == null_device || unsafe { libc::isatty(fd) == 1 },
            _ => false,
        };
        if !allowed || flags & libc::O_PATH != 0 {
            return Err(format!("unsupported standard descriptor {fd}").into());
        }
    }
    Ok(())
}

fn redirect_stdio_to_null() -> io::Result<()> {
    // SAFETY: replaces PID 1 supervisor stdin/stdout with /dev/null after fork so
    // PID 2 is the sole holder of any anonymous handoff/command pipes.
    unsafe {
        let null_fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        check(null_fd)?;
        let res = check(libc::dup2(null_fd, 0)).and_then(|()| check(libc::dup2(null_fd, 1)));
        if null_fd > 2 {
            let _ = libc::close(null_fd);
        }
        res
    }
}

fn launch(mode: &str, source: &str, command: &OsString, args: &[OsString]) -> Result<ExitCode> {
    // SAFETY: getpid reads the calling process's namespace-local PID.
    if unsafe { libc::getpid() } != 1 {
        return Err("isolated client namespace required".into());
    }
    private_mounts()?;
    // Mount a namespace-local /proc outside jail/ so PID 1 inspects inner-namespace
    // /proc/<pid>/task while chrooted PID 2 still has no /proc mount.
    unsafe {
        check(libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            ptr::null(),
        ))?;
    }
    let mountpoint = env::current_dir()?.join("jail/workspace");
    if !fs::read_to_string("/proc/self/mountinfo")?
        .lines()
        .any(|line| {
            let mut fields = line.split_whitespace();
            fields.nth(4) == mountpoint.to_str()
                && fields.next().is_some_and(|opts| {
                    [mode, "nodev", "nosuid", "noexec"]
                        .iter()
                        .all(|flag| opts.split(',').any(|f| f == *flag))
                })
                && line.contains(source)
        })
    {
        return Err("expected session mount".into());
    }
    let blocked_dev = fs::symlink_metadata(&mountpoint)?.dev();
    let reader = client_identity()?;
    check_stdio()?;
    // SAFETY: single-threaded launcher. Clear inherited descriptors before creating
    // the private supervisor handoff socketpair and forking PID 2.
    unsafe {
        check(libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) as i32)?;
    }
    let (parent_sock, child_sock) = mmap_guard::seqpacket_pair()?;
    let pid = unsafe { libc::fork() };
    check(pid)?;
    if pid == 0 {
        drop(parent_sock);
        let err = (|| -> Result<()> {
            unsafe {
                check(libc::chroot(c"jail".as_ptr()))?;
            }
            env::set_current_dir("/")?;
            restrict(reader as u32)?;
            let listener = policy::install_session_filter(1)?;
            mmap_guard::send_fd(&child_sock, listener.as_raw_fd())?;
            drop(listener);
            drop(child_sock);
            unsafe {
                check(libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) as i32)?;
            }
            env::set_current_dir("/workspace")?;
            if fs::read("/run/capgate/control.txt")? != b"outside the protected workspace\n"
                || !env::current_dir()?.is_dir()
            {
                return Err("session probe failed".into());
            }
            Err(Command::new(command)
                .args(args)
                .env_clear()
                .env("HOME", "/home")
                .env("PATH", "/bin")
                .env("TMPDIR", "/tmp")
                .exec()
                .into())
        })();
        if let Err(msg) = err {
            eprintln!("error: {msg}");
        }
        unsafe { libc::_exit(1) };
    }

    drop(child_sock);
    redirect_stdio_to_null()?;
    let listener = match mmap_guard::recv_fd(&parent_sock) {
        Ok(fd) => fd,
        Err(_) => {
            let mut status: libc::c_int = 0;
            unsafe {
                let _ = libc::waitpid(pid, &mut status, 0);
            }
            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                1
            };
            return Ok(ExitCode::from((code & 0xff) as u8));
        }
    };
    drop(parent_sock);
    let code =
        mmap_guard::supervise_mmap_notifications(listener, pid, blocked_dev, Some(reader as u32))?;
    Ok(ExitCode::from((code & 0xff) as u8))
}

pub fn run() -> Result<ExitCode> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [name] if name == "probe" => {
            probe::check()?;
            return Ok(ExitCode::SUCCESS);
        }
        [name] if name == "probe-large" => {
            probe::large()?;
            return Ok(ExitCode::SUCCESS);
        }
        [name] if name == "probe-writer" => {
            probe::private_writer()?;
            return Ok(ExitCode::SUCCESS);
        }
        [name, which] if name == "measure" => {
            measure::run(which.to_str().ok_or("invalid measurement")?)?;
            return Ok(ExitCode::SUCCESS);
        }
        [name] if name == "clock" => {
            let mut stamp = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: the timespec is writable and lives through the syscall.
            unsafe {
                check(libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp))?;
            }
            println!("{}", stamp.tv_sec * 1_000_000 + stamp.tv_nsec / 1000);
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }
    // SAFETY: reading process credentials has no preconditions.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err("requires disposable VM supervisor".into());
    }
    match args.as_slice() {
        [name, sep, program, rest @ ..] if name == "private" && sep == "--" => {
            return private(program, rest);
        }
        [name, file, sep, command @ ..]
            if name == "handoff" && sep == "--" && !command.is_empty() =>
        {
            require_private()?;
            handoff::run(Path::new(file), command)?;
        }
        [name] if name == "mount" => {
            require_private()?;
            attach()?;
        }
        [name, id] if name == "edit" => {
            require_private()?;
            let fd = open_fuse(Purpose::PrivateEdit)?;
            let editor = capgate_session::review::Store::open(Path::new(operator::STORE))?
                .editor(id.to_str().ok_or("invalid session id")?)?;
            mount::serve_private(editor, fd)?;
        }
        [name, args @ ..] if name == "review" => {
            require_private()?;
            operator::command(args)?;
        }
        [name, sep, _, ..] if (name == "client" || name == "edit-client") && sep == "--" => {
            require_private()?;
            return supervise(&args);
        }
        [child, name, sep, program, rest @ ..]
            if child == "child" && (name == "client" || name == "edit-client") && sep == "--" =>
        {
            require_private()?;
            let purpose = if name == "client" {
                Purpose::SignedRead
            } else {
                Purpose::PrivateEdit
            };
            return launch(purpose.mode().0, " - fuse capgate ", program, rest);
        }
        [child, name, sep, program, args @ ..]
            if child == "child" && name == "test-client" && sep == "--" =>
        {
            require_private()?;
            return launch("ro", " - tmpfs capgate-test ", program, args);
        }
        [name, id, review, sep, command @ ..] if name == "test" && sep == "--" => {
            require_private()?;
            return frozen_check::run(id, review, command);
        }
        [name, id, review, command @ ..] if name == "test-worker" => {
            require_private()?;
            frozen_check::worker(
                id.to_str().ok_or("invalid id")?,
                review.to_str().ok_or("invalid review")?,
                command,
            )?;
        }
        _ => return Err("usage: private -- command | mount | client -- command".into()),
    }
    Ok(ExitCode::SUCCESS)
}
