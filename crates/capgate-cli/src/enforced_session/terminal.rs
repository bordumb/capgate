//! Carries keystrokes and output between the owner's terminal and the session's own terminal
//! (`Spec 0031 §3.5`). The session never holds the owner's terminal, so it cannot type into it.

use super::linux_sys::{
    TerminalMode, has_foreground, match_window_size, read_terminal_mode, set_raw_mode,
    set_terminal_mode, wait_readable,
};
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

const TICK: Duration = Duration::from_millis(100);

/// Whether any of the owner's standard streams is a terminal.
pub(super) fn owner_has_terminal() -> bool {
    io::stdin().is_terminal() || io::stdout().is_terminal() || io::stderr().is_terminal()
}

/// Running copy threads. Dropping this stops them and puts the owner's terminal back as it was.
pub(super) struct TerminalRelay {
    output: Copier,
    keys: Option<Copier>,
}

struct Copier {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Copier {
    fn start(copy: impl FnOnce(&AtomicBool) + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = Some(std::thread::spawn(move || copy(&stopped)));
        Self { stop, thread }
    }

    fn finish(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl TerminalRelay {
    /// `session` is the controlling side of the session's terminal.
    pub fn start(session: OwnedFd) -> io::Result<Self> {
        let screen = owner_screen()?;
        set_terminal_mode(&session, &read_terminal_mode(&screen)?)?;
        match_window_size(&screen, &session)?;
        let session = File::from(session);
        let keyboard = if io::stdin().is_terminal() {
            let keyboard = File::from(io::stdin().as_fd().try_clone_to_owned()?);
            Some((keyboard, session.try_clone()?))
        } else {
            None
        };
        Ok(Self {
            output: Copier::start(move |stop| copy_output(session, screen, stop)),
            keys: keyboard.map(|(keyboard, session)| {
                Copier::start(move |stop| {
                    let _ = copy_keys(keyboard, session, stop);
                })
            }),
        })
    }
}

impl Drop for TerminalRelay {
    fn drop(&mut self) {
        // The last output can make the owner's terminal type an answer, such as its cursor
        // position. Finish the output first, so that `copy_keys` still catches the answer.
        self.output.finish();
        if let Some(keys) = &mut self.keys {
            keys.finish();
        }
    }
}

fn owner_screen() -> io::Result<File> {
    let fd = if io::stdout().is_terminal() {
        io::stdout().as_fd().try_clone_to_owned()
    } else if io::stderr().is_terminal() {
        io::stderr().as_fd().try_clone_to_owned()
    } else {
        io::stdin().as_fd().try_clone_to_owned()
    };
    fd.map(File::from)
}

struct RawMode<'a> {
    keyboard: &'a File,
    before: TerminalMode,
}

impl<'a> RawMode<'a> {
    fn enter(keyboard: &'a File) -> io::Result<Self> {
        let before = read_terminal_mode(keyboard)?;
        set_raw_mode(keyboard, &before)?;
        Ok(Self { keyboard, before })
    }
}

impl Drop for RawMode<'_> {
    fn drop(&mut self) {
        let _ = set_terminal_mode(self.keyboard, &self.before);
    }
}

/// While Capgate is in the foreground, every key goes to the session, including Ctrl-C.
fn copy_keys(keyboard: File, mut session: File, stop: &AtomicBool) -> io::Result<()> {
    let mut raw = None;
    let mut keys = [0u8; 4096];
    loop {
        let stopping = stop.load(Ordering::SeqCst);
        if stopping && raw.is_none() {
            break;
        }
        if !has_foreground(&keyboard) {
            if stopping {
                break;
            }
            std::thread::sleep(TICK);
            continue;
        }
        if raw.is_none() {
            raw = Some(RawMode::enter(&keyboard)?);
        }
        if !wait_readable(&keyboard, TICK)? {
            if stopping {
                break;
            }
            continue;
        }
        match (&keyboard).read(&mut keys) {
            Ok(0) => break,
            // Once the session's side is closed, its keys go nowhere.
            Ok(count) => drop(session.write_all(&keys[..count])),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Copy until the session's side closes, or until nothing is left after `stop`.
fn copy_output(mut session: File, mut screen: File, stop: &AtomicBool) {
    let mut output = [0u8; 16 * 1024];
    loop {
        let _ = match_window_size(&screen, &session);
        match wait_readable(&session, TICK) {
            Ok(true) => {}
            Ok(false) if stop.load(Ordering::SeqCst) => return,
            Ok(false) => continue,
            Err(_) => return,
        }
        match session.read(&mut output) {
            Ok(0) => return,
            // Keep reading if the owner's terminal is gone, so the command is never blocked.
            Ok(count) => {
                let _ = screen.write_all(&output[..count]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            // The session's side closed.
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforced_session::linux_sys::open_session_terminal;

    #[test]
    fn keys_left_over_from_the_session_do_not_reach_the_owner() {
        let (owner_keys, terminal) = open_session_terminal().unwrap();
        let (mut owner_keys, terminal) = (File::from(owner_keys), File::from(terminal));
        let soon = Duration::from_secs(5);
        let raw = RawMode::enter(&terminal).unwrap();
        owner_keys.write_all(b"leftover\n").unwrap();
        assert!(wait_readable(&terminal, soon).unwrap());
        drop(raw);
        assert!(!wait_readable(&terminal, TICK).unwrap());
        // Later keys arrive as usual.
        owner_keys.write_all(b"next\n").unwrap();
        assert!(wait_readable(&terminal, soon).unwrap());
        let mut line = [0u8; 64];
        let count = (&terminal).read(&mut line).unwrap();
        assert_eq!(&line[..count], b"next\n");
    }
}
