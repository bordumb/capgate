//! Zero-window synchronous revocation tracker shared between an embedded `GatewayServer`
//! and [`super::vfs::EnforcedVfsEngine`] (`Spec 0035 §3.2`).
//!
//! Updated synchronously inside `GatewayServer::serve_observed` **before** any revocation
//! ACK is written to the Unix socket so the very next `read(2)` / `write(2)` / `lookup(2)`
//! returns `EACCES` with zero stale window.

#[cfg(any(target_os = "linux", test))]
use capgate_runtime::{Gateway, StateStore};
use capgate_sdk::TombstoneKey;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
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
    epoch: AtomicU64,
}

impl SessionRevocationTracker {
    fn lock(&self) -> MutexGuard<'_, TrackerState> {
        // Poison recovery fails closed via `halted` whenever a write was interrupted.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Monotonic generation bumped whenever any route is revoked or the gateway halts.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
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

    /// Synchronously inspect `gw` (including fast observation halt state) and its backing `store`
    /// for any committed revocation or export/observation halt.
    #[cfg(any(target_os = "linux", test))]
    pub fn sync_from_gateway(&self, gw: &Gateway) {
        if gw.is_observation_halted() {
            let mut guard = self.lock();
            if !guard.halted {
                guard.halted = true;
                self.epoch.fetch_add(1, Ordering::Release);
            }
            return;
        }
        self.sync_from_store(gw.store());
    }

    /// Synchronously inspect `store` for any committed revocation or export halt.
    /// Must run before the gateway writes a revocation ACK back over IPC.
    #[cfg(any(target_os = "linux", test))]
    pub fn sync_from_store(&self, store: &StateStore) {
        let mut guard = self.lock();
        let mut changed = false;
        match store.is_export_halted() {
            Ok(false) => {}
            Ok(true) | Err(_) => {
                if !guard.halted {
                    guard.halted = true;
                    self.epoch.fetch_add(1, Ordering::Release);
                }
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
                    if guard.revoked.insert(idx) {
                        changed = true;
                    }
                }
                Err(_) => {
                    if !guard.halted {
                        guard.halted = true;
                        changed = true;
                    }
                    break;
                }
            }
        }
        if changed {
            self.epoch.fetch_add(1, Ordering::Release);
        }
    }

    /// Mark the tracker halted when the embedded gateway thread stops or errors.
    #[cfg(any(target_os = "linux", test))]
    pub fn mark_halted(&self) {
        let mut guard = self.lock();
        if !guard.halted {
            guard.halted = true;
            self.epoch.fetch_add(1, Ordering::Release);
        }
    }

    /// Fast in-memory liveness check (`O(1)` lock + set lookup, zero wall-clock TTL).
    pub fn is_route_live(&self, route_idx: usize) -> bool {
        let guard = self.lock();
        !guard.halted && !guard.revoked.contains(&route_idx)
    }
}
