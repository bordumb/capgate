//! Operator-controlled test runner. The reviewer materializes only the frozen
//! subtree. A separate root supervisor remounts it read-only before launching
//! an unprivileged static command. The client never inherits the result pipe.
use super::{CLIENT, Result, check, check_mountpoint, operator, restrict};
use capgate_session::review::{CheckInput, Store};
use sha2::{Digest, Sha512};
use std::ffi::{CString, OsString};
use std::io::{self, Read, Write};
use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs, ptr, thread};

fn materialize(input: &CheckInput) -> io::Result<()> {
    let root = Path::new("jail/workspace");
    for (name, obj) in input.files() {
        let target = root.join(name);
        if obj.is_directory() {
            fs::create_dir(&target)?;
            fs::set_permissions(target, fs::Permissions::from_mode(0o755))?;
        } else {
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&target)?
                .write_all(obj.bytes())?;
            fs::set_permissions(target, fs::Permissions::from_mode(0o444))?;
        }
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o555))
}

pub(super) fn worker(session: &str, review: &str, command: &[OsString]) -> Result<()> {
    restrict(operator::REVIEWER)?;
    let mut plan = Sha512::new();
    plan.update(b"capgate/disposable-test/v1\0");
    plan.update(Sha512::digest(fs::read("jail/bin/busybox")?));
    for arg in command {
        plan.update((arg.len() as u64).to_le_bytes());
        plan.update(arg.as_bytes());
    }
    Store::open(Path::new(operator::STORE))?.check_frozen(
        session,
        review,
        &plan.finalize(),
        |input| {
            materialize(input)?;
            io::stdout().write_all(&[1])?;
            io::stdout().flush()?;
            let mut code = [0u8];
            io::stdin().read_exact(&mut code)?;
            Ok(code[0])
        },
    )?;
    Ok(())
}

const FLAGS: libc::c_ulong = libc::MS_NOEXEC | libc::MS_NODEV | libc::MS_NOSUID;

fn isolated_mounts() -> Result<()> {
    check_mountpoint()?;
    // SAFETY: the supervisor is single threaded. The new mounts die with its namespace.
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
    for (target, id) in [
        (c"jail/workspace", operator::REVIEWER),
        (c"jail/home", CLIENT),
        (c"jail/tmp", CLIENT),
    ] {
        let opts = CString::new(format!("size=16m,mode=0700,uid={id},gid={id}"))?;
        // SAFETY: all pointers are valid for this mount call.
        unsafe {
            check(libc::mount(
                c"capgate-test".as_ptr(),
                target.as_ptr(),
                c"tmpfs".as_ptr(),
                FLAGS,
                opts.as_ptr().cast(),
            ))?;
        }
    }
    Ok(())
}

fn execute(command: &[OsString]) -> Result<u8> {
    // SAFETY: the supervisor owns this private tmpfs and its next child is PID 1.
    unsafe {
        check(libc::mount(
            ptr::null(),
            c"jail/workspace".as_ptr(),
            ptr::null(),
            FLAGS | libc::MS_RDONLY | libc::MS_REMOUNT,
            ptr::null(),
        ))?;
        check(libc::unshare(libc::CLONE_NEWPID))?;
    }
    let mut child = Command::new(env::current_exe()?)
        .args(["child", "test-client", "--"])
        .args(command)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let limit = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait()? {
            return status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .ok_or_else(|| "interrupted test".into());
        }
        if Instant::now() >= limit {
            child.kill()?;
            child.wait()?;
            return Err("test deadline exceeded".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

pub(super) fn run(id: &OsString, review: &OsString, command: &[OsString]) -> Result<ExitCode> {
    if command.first().is_none_or(|exe| exe != "/bin/busybox") {
        return Err("test requires /bin/busybox".into());
    }
    isolated_mounts()?;
    let mut worker = Command::new(env::current_exe()?)
        .arg("test-worker")
        .arg(id)
        .arg(review)
        .args(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let outcome = (|| -> Result<u8> {
        let mut ready = [0u8];
        worker
            .stdout
            .take()
            .ok_or("missing status pipe")?
            .read_exact(&mut ready)?;
        if ready != [1] {
            return Err("invalid test preparation".into());
        }
        let exit = execute(command)?;
        worker
            .stdin
            .take()
            .ok_or("missing result pipe")?
            .write_all(&[exit])?;
        Ok(exit)
    })();
    drop(worker.stdin.take());
    // Reap the recorder even on failure. Closing its input without an exit
    // code produces a secondary EOF, which must not mask the test failure.
    let confirmation = worker.wait();
    let exit = outcome?;
    if !confirmation?.success() {
        return Err("test result unconfirmed".into());
    }
    println!("operator_test_exit={exit}");
    Ok(ExitCode::from(exit))
}
