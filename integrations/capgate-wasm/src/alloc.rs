//! Tracked, bounded, zeroizing linear-memory allocator for the WASM C-ABI boundary (`Spec 0030 §3.2`).
//!
//! Every live `(ptr, len)` handed across the WASM boundary is recorded in an owned allocation
//! table so forged, stale, zero-length, or out-of-bounds `(ptr, len)` arguments fail closed with
//! zero UB and zero WASM traps, and every freed buffer is explicitly zeroized before release.

use std::collections::BTreeMap;
use std::sync::Mutex;
use zeroize::Zeroize;

/// Hard per-allocation and total live linear-memory ceiling (`32 MiB`, `Spec 0030 §3.2`).
pub const MAX_WASM_ALLOC_BYTES: usize = 32 * 1024 * 1024;

struct AllocationTable {
    entries: BTreeMap<usize, usize>,
    total_bytes: usize,
}

impl AllocationTable {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            total_bytes: 0,
        }
    }
}

static ALLOC_TABLE: Mutex<AllocationTable> = Mutex::new(AllocationTable::new());

fn lock_table() -> std::sync::MutexGuard<'static, AllocationTable> {
    ALLOC_TABLE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Allocate `len` zeroed bytes tracked in the live table, failing closed on `0` or ceiling overflow.
pub(crate) fn alloc_tracked(len: usize) -> Option<usize> {
    if len == 0 || len > MAX_WASM_ALLOC_BYTES {
        return None;
    }
    let mut table = lock_table();
    let next_total = table.total_bytes.checked_add(len)?;
    if next_total > MAX_WASM_ALLOC_BYTES {
        return None;
    }
    let mut buf: Vec<u8> = Vec::new();
    if buf.try_reserve_exact(len).is_err() {
        return None;
    }
    buf.resize(len, 0);
    let boxed: Box<[u8]> = buf.into_boxed_slice();
    let raw: *mut [u8] = Box::into_raw(boxed);
    let addr = (raw as *mut u8) as usize;
    if addr == 0 {
        // SAFETY: `raw` came directly from `Box::into_raw` above and has not been aliased.
        let _ = unsafe { Box::from_raw(raw) };
        return None;
    }
    table.entries.insert(addr, len);
    table.total_bytes = next_total;
    Some(addr)
}

/// Zeroize and free a tracked allocation matching exact `(addr, len)`. Unknown pairs are a safe no-op.
pub(crate) fn free_tracked(addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table();
        if table.entries.get(&addr) != Some(&len) {
            return;
        }
        table.entries.remove(&addr);
        table.total_bytes = table.total_bytes.saturating_sub(len);
        true
    };
    if removed {
        let raw = core::ptr::slice_from_raw_parts_mut(addr as *mut u8, len);
        // SAFETY: `(addr, len)` was verified present in `ALLOC_TABLE`, allocated by
        // `Box::into_raw` with exact length `len`, and removed atomically before reconstruction.
        let mut boxed = unsafe { Box::from_raw(raw) };
        boxed.zeroize();
        drop(boxed);
    }
}

/// Copy bytes out of an owned tracked allocation matching exact `(addr, len)`.
pub(crate) fn copy_tracked(addr: usize, len: usize) -> Option<Vec<u8>> {
    if addr == 0 || len == 0 {
        return None;
    }
    let table = lock_table();
    if table.entries.get(&addr) != Some(&len) {
        return None;
    }
    // SAFETY: `(addr, len)` is a live tracked allocation whose lock is held during the copy,
    // guaranteeing no concurrent free or mutation.
    let slice = unsafe { core::slice::from_raw_parts(addr as *const u8, len) };
    Some(slice.to_vec())
}

/// Write a little-endian `u32` into a live tracked allocation of at least 4 bytes.
pub(crate) fn write_tracked_u32(addr: usize, value: u32) -> bool {
    if addr == 0 {
        return false;
    }
    let table = lock_table();
    if table.entries.get(&addr).is_none_or(|&len| len < 4) {
        return false;
    }
    let bytes = value.to_le_bytes();
    // SAFETY: `addr` is verified live with length >= 4 while `ALLOC_TABLE` lock is held.
    let dst = unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, 4) };
    dst.copy_from_slice(&bytes);
    true
}

/// Allocate a tracked buffer initialized with `bytes`, returning `(addr, len)`.
pub(crate) fn alloc_from_slice(bytes: &[u8]) -> Option<(usize, usize)> {
    let addr = alloc_tracked(bytes.len())?;
    let table = lock_table();
    if table.entries.get(&addr) != Some(&bytes.len()) {
        return None;
    }
    // SAFETY: `addr` was just allocated with exact length `bytes.len()` and is held under lock.
    let dst = unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, bytes.len()) };
    dst.copy_from_slice(bytes);
    Some((addr, bytes.len()))
}

/// Return total currently live tracked bytes (used in tests to verify zero leaks).
pub fn live_allocated_bytes() -> usize {
    lock_table().total_bytes
}
