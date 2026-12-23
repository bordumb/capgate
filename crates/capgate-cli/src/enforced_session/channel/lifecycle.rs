//! Shared state of one channel: whether it may still carry data, and what it has carried.

use super::traffic::Traffic;
use capgate_runtime::StateStore;
use capgate_sdk::TombstoneKey;
use std::collections::BTreeMap;
use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Connections open at the same time. One client was seen to open eight in a short run.
pub(crate) const MAX_OPEN_CONNECTIONS: usize = 32;

/// Why a request was turned away. The client sees it in the status line and the owner in the
/// session summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    BadRequest,
    HostNotGranted,
    LimitReached,
    Revoked,
    Expired,
    HostUnreachable,
    NotEncryptedToHost,
    GatewayUnavailable,
    SessionEnded,
}

impl Refusal {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::BadRequest => "bad request",
            Self::HostNotGranted => "host not granted",
            Self::LimitReached => "limit reached",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::HostUnreachable => "host unreachable",
            Self::NotEncryptedToHost => "not encrypted to the granted host",
            Self::GatewayUnavailable => "gateway unavailable",
            Self::SessionEnded => "session ended",
        }
    }

    pub const fn status(self) -> u16 {
        match self {
            Self::HostUnreachable => 502,
            Self::GatewayUnavailable => 503,
            Self::BadRequest
            | Self::HostNotGranted
            | Self::LimitReached
            | Self::Revoked
            | Self::Expired
            | Self::NotEncryptedToHost
            | Self::SessionEnded => 403,
        }
    }
}

struct Sockets {
    client: TcpStream,
    server: Option<TcpStream>,
}

impl Sockets {
    fn close(&self) {
        for socket in std::iter::once(&self.client).chain(&self.server) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    /// Also drop bytes that still wait on this computer. Otherwise the system keeps sending them.
    fn abort(&self) {
        #[cfg(target_os = "linux")]
        if let Some(server) = &self.server {
            let _ = super::super::linux_sys::discard_unsent_on_close(server);
        }
        self.close();
    }
}

#[derive(Default)]
struct State {
    closed: Option<Refusal>,
    next_id: u64,
    sockets: BTreeMap<u64, Sockets>,
    refused: BTreeMap<&'static str, u64>,
    opened: u64,
}

#[derive(Default)]
pub(crate) struct Lifecycle {
    state: Mutex<State>,
    changed: Condvar,
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

/// One admitted connection. Dropping it closes every socket registered under it.
pub(crate) struct Admission {
    lifecycle: Arc<Lifecycle>,
    id: u64,
}

impl Lifecycle {
    fn state(&self) -> MutexGuard<'_, State> {
        // Every critical section leaves the state consistent, and closing must never be skipped.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stop the channel for good. Both sides of every connection close before this returns.
    /// Unless the session simply ended, data that has not left this computer is dropped.
    pub fn close(&self, reason: Refusal) {
        let mut state = self.state();
        state.closed.get_or_insert(reason);
        for sockets in state.sockets.values() {
            match reason {
                Refusal::SessionEnded => sockets.close(),
                _ => sockets.abort(),
            }
        }
        self.changed.notify_all();
    }

    pub fn closed(&self) -> Option<Refusal> {
        self.state().closed
    }

    /// Wait for the channel to close, returning `None` after `timeout`.
    pub fn wait_closed(&self, timeout: Duration) -> Option<Refusal> {
        let state = self.state();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |s| s.closed.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        state.closed
    }

    /// Wait until no connection is left, or `timeout` passes.
    pub fn wait_idle(&self, timeout: Duration) {
        let state = self.state();
        let _ = self
            .changed
            .wait_timeout_while(state, timeout, |s| !s.sockets.is_empty());
    }

    pub fn admit(self: &Arc<Self>, client: &TcpStream) -> io::Result<Result<Admission, Refusal>> {
        let client = client.try_clone()?;
        let mut state = self.state();
        if let Some(reason) = state.closed {
            return Ok(Err(reason));
        }
        if state.sockets.len() >= MAX_OPEN_CONNECTIONS {
            return Ok(Err(Refusal::LimitReached));
        }
        let id = state.next_id;
        state.next_id += 1;
        let server = None;
        state.sockets.insert(id, Sockets { client, server });
        Ok(Ok(Admission {
            lifecycle: Arc::clone(self),
            id,
        }))
    }

    pub fn record_refusal(&self, reason: Refusal) {
        *self.state().refused.entry(reason.reason()).or_default() += 1;
    }

    pub fn record_opened(&self) {
        self.state().opened += 1;
    }

    pub fn traffic(&self) -> Traffic {
        let state = self.state();
        Traffic {
            opened: state.opened,
            refused: state.refused.clone(),
            sent: self.sent.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
        }
    }
}

impl Admission {
    /// Tie `server` to this connection, unless the channel closed in the meantime.
    pub fn attach(&self, server: &TcpStream) -> io::Result<Result<(), Refusal>> {
        let server = server.try_clone()?;
        let mut state = self.lifecycle.state();
        if let Some(reason) = state.closed {
            return Ok(Err(reason));
        }
        if let Some(sockets) = state.sockets.get_mut(&self.id) {
            sockets.server = Some(server);
        }
        Ok(Ok(()))
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut state = self.lifecycle.state();
        if let Some(sockets) = state.sockets.remove(&self.id) {
            sockets.close();
        }
        self.lifecycle.changed.notify_all();
    }
}

/// Closes a channel soon after its grant, or the workspace grant it depends on, is revoked.
///
/// The gateway thread owns this and calls [`Self::check`] between requests. Dropping it closes
/// the channel, so connections never outlive the gateway that authorized them.
pub(crate) struct LivenessGuard {
    lifecycle: Arc<Lifecycle>,
    grants: Vec<TombstoneKey>,
    next_check: Instant,
}

impl LivenessGuard {
    const INTERVAL: Duration = Duration::from_millis(100);

    pub fn new(lifecycle: Arc<Lifecycle>, grants: Vec<TombstoneKey>) -> Self {
        Self {
            lifecycle,
            grants,
            next_check: Instant::now(),
        }
    }

    pub fn check(&mut self, state: &StateStore) {
        let now = Instant::now();
        if now < self.next_check {
            return;
        }
        self.next_check = now + Self::INTERVAL;
        match state.has_any_tombstone(&self.grants) {
            Ok(false) => {}
            Ok(true) => self.lifecycle.close(Refusal::Revoked),
            Err(_) => self.lifecycle.close(Refusal::GatewayUnavailable),
        }
    }
}

impl Drop for LivenessGuard {
    fn drop(&mut self) {
        self.lifecycle.close(Refusal::GatewayUnavailable);
    }
}
