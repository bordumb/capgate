//! One lock for every test here that starts a program or opens a gateway's state.
//!
//! Between fork and exec, a new process briefly holds copies of this process's open files. That
//! can keep another test's state file locked just as the test reopens it. Programs still run at
//! the same time, because only their start is exclusive.

use std::process::{Command, Output, Stdio};
use std::sync::{RwLock, RwLockReadGuard};

static STARTING: RwLock<()> = RwLock::new(());

/// Start the program and wait for it. The calling thread must not hold `opening`.
pub fn run(command: &mut Command) -> std::io::Result<Output> {
    let child = {
        let _alone = STARTING.write().unwrap_or_else(|err| err.into_inner());
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?
    };
    child.wait_with_output()
}

/// Hold this while opening a gateway's state, so that no program starts meanwhile.
pub fn opening() -> RwLockReadGuard<'static, ()> {
    STARTING.read().unwrap_or_else(|err| err.into_inner())
}

/// Open a gateway's state while no program starts.
pub fn open_state<T>(open: impl FnOnce() -> T) -> T {
    let _guard = opening();
    open()
}
