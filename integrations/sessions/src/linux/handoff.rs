//! Single-use local handoff for a preselected operation. The supervisor owns the
//! task, both anonymous pipes and the pinned bytes. No client-selected path,
//! output or parameter crosses into the signer.
use super::{Result, check};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: usize = 4096;
const CHALLENGE: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(5);

fn expected(file: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 {
        return Err("expected a private operator file".into());
    }
    let mut bytes = Vec::new();
    file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err("invalid operator frame length".into());
    }
    Ok(bytes)
}

fn exchange(child: &mut Child, payload: &[u8]) -> Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    let mut nonce = [0; CHALLENGE];
    getrandom::fill(&mut nonce).map_err(|_| "challenge generation failed")?;
    // An empty, dedicated pipe can hold the entire challenge. Closing stdin
    // frames it without passing secrets via the environment or arguments.
    child
        .stdin
        .take()
        .ok_or("missing request pipe")?
        .write_all(&nonce)?;
    let mut pipe = child.stdout.take().ok_or("missing response pipe")?;
    // SAFETY: pipe owns this descriptor for the duration of both calls.
    unsafe {
        let flags = libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL);
        check(flags)?;
        check(libc::fcntl(
            pipe.as_raw_fd(),
            libc::F_SETFL,
            flags | libc::O_NONBLOCK,
        ))?;
    }
    // One extra byte detects trailing data. Require EOF and successful exit
    // even if the prefix matches. The PID namespace also scopes descendants.
    let mut frame = [0; CHALLENGE + LIMIT + 1];
    let mut count = 0;
    let mut eof = false;
    while Instant::now() < deadline {
        if !eof {
            match pipe.read(&mut frame[count..]) {
                Ok(0) => eof = true,
                Ok(n) => {
                    count += n;
                    if count > CHALLENGE + payload.len() {
                        return Err("overlong handoff".into());
                    }
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        if eof && let Some(status) = child.try_wait()? {
            if !status.success()
                || count != CHALLENGE + payload.len()
                || frame[..CHALLENGE] != nonce
                || &frame[CHALLENGE..count] != payload
            {
                return Err("handoff refused".into());
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Err("handoff timed out".into())
}

pub(super) fn run(file: &Path, command: &[OsString]) -> Result<()> {
    let payload = expected(file)?;
    // SAFETY: the trusted supervisor is single-threaded. The sole child is
    // PID 1. Its existing launcher checks the mount, drops identity, closes
    // unrelated FDs and enters the static client jail before exec.
    unsafe {
        check(libc::unshare(libc::CLONE_NEWPID))?;
    }
    let mut child = Command::new(std::env::current_exe()?)
        .args(["child", "client", "--"])
        .args(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = exchange(&mut child, &payload);
    if result.is_err() {
        let _ = child.kill();
    }
    child.wait()?;
    result
}
