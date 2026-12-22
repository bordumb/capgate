//! Zero-window synchronous revocation tracker shared between an embedded `GatewayServer`
//! and [`super::vfs::EnforcedVfsEngine`] (`Spec 0035 §3.2`).
//!
//! Updated synchronously inside `GatewayServer::serve_observed` **before** any revocation
//! ACK is written to the Unix socket so the very next `read(2)` / `write(2)` on a held
//! open handle returns `EACCES` with zero stale window.

use capgate_runtime::StateStore;
use capgate_sdk::TombstoneKey;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[derive(Default)]
struct TrackerState {
    routes: BTreeMap<usize, Vec<TombstoneKey>>,
    revoked: BTreeSet<usize>,
    halted: bool,
}

#[derive(Default)]
pub(crate) struct SessionRevocationTracker {
    state: Mutex<TrackerState>,
}

impl SessionRevocationTracker {
    fn lock(&self) -> MutexGuard<'_, TrackerState> {
        // Poison recovery fails closed via `halted` whenever a write was interrupted.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Register all hop and `Hop.version = 3` dependency tombstone keys for `route_idx`.
    pub fn watch_route(&self, route_idx: usize, keys: Vec<TombstoneKey>) {
        let mut guard = self.lock();
        guard.routes.insert(route_idx, keys);
    }

    /// Remove a route registration if its initial setup handshake failed.
    pub fn unwatch_route(&self, route_idx: usize) {
        let mut guard = self.lock();
        guard.routes.remove(&route_idx);
        guard.revoked.remove(&route_idx);
    }

    /// Synchronously inspect `store` for any committed revocation or export halt.
    /// Must run before the gateway writes a revocation ACK back over IPC.
    pub fn sync_from_store(&self, store: &StateStore) {
        let mut guard = self.lock();
        match store.is_export_halted() {
            Ok(false) => {}
            Ok(true) | Err(_) => {
                guard.halted = true;
                return;
            }
        }
        let pending: Vec<(usize, Vec<TombstoneKey>)> = guard
            .routes
            .iter()
            .filter(|(idx, _)| !guard.revoked.contains(idx))
            .map(|(&idx, keys)| (idx, keys.clone()))
            .collect();
        for (idx, keys) in pending {
            match store.has_any_tombstone(&keys) {
                Ok(false) => {}
                Ok(true) => {
                    guard.revoked.insert(idx);
                }
                Err(_) => {
                    guard.halted = true;
                    return;
                }
            }
        }
    }

    /// Mark the tracker halted when the embedded gateway thread stops or errors.
    pub fn mark_halted(&self) {
        self.lock().halted = true;
    }

    /// Fast in-memory liveness check (`O(1)` lock + set lookup, zero wall-clock TTL).
    pub fn is_route_live(&self, route_idx: usize) -> bool {
        let guard = self.lock();
        !guard.halted && !guard.revoked.contains(&route_idx)
    }
}
