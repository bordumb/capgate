//! Standalone zero-import WebAssembly offline verifier and delegation chain inspector (`Spec 0030`).
//!
//! Delegates all bundle verification to the single pure-memory `capgate_crypto::bundle` owner so
//! native CLI, Rust SDK, and `wasm32-unknown-unknown` enforce identical cryptographic rules.

mod alloc;
pub mod frame;
pub mod inspect;
mod json;
pub mod wasm_check;

pub use alloc::{MAX_WASM_ALLOC_BYTES, live_allocated_bytes};
pub use wasm_check::parse_wasm_import_count;

use capgate_crypto::bundle::verify_bundle_bytes;

/// Process a `CPWV` v1 `VerifyBundle` frame and return deterministic UTF-8 JSON.
pub fn verify_bundle_frame(frame_bytes: &[u8]) -> String {
    let decoded = match frame::decode_verify_bundle_frame(frame_bytes) {
        Ok(req) => req,
        Err(err) => return json::format_verify_error(err.code, &err.message),
    };
    let input = decoded.as_bundle_input();
    match verify_bundle_bytes(&input, decoded.requirements) {
        Ok(outcome) => json::format_verify_ok(&outcome),
        Err(err) => json::format_verify_error(err.error_code(), &err.to_string()),
    }
}

/// Process a `CPWV` v1 `InspectChain` frame and return deterministic UTF-8 JSON.
pub fn inspect_chain_frame(frame_bytes: &[u8]) -> String {
    let decoded = match frame::decode_inspect_chain_frame(frame_bytes) {
        Ok(req) => req,
        Err(err) => return json::format_inspect_error(err.code, &err.message),
    };
    match inspect::inspect_chain_bytes(
        decoded.chain_bytes,
        decoded.policy_bytes,
        decoded.trust_bytes,
        decoded.now_unix_s,
    ) {
        Ok(chain) => json::format_inspect_ok(&chain),
        Err(err) => json::format_inspect_error(err.error_code(), &err.to_string()),
    }
}

fn dispatch_abi(req_ptr: u32, req_len: u32, out_len_ptr: u32, handler: fn(&[u8]) -> String) -> u32 {
    let Some(req_bytes) = alloc::copy_tracked(req_ptr as usize, req_len as usize) else {
        return 0;
    };
    let json_out = handler(&req_bytes);
    let out_bytes = json_out.as_bytes();
    let Ok(out_len_u32) = u32::try_from(out_bytes.len()) else {
        return 0;
    };
    let Some((out_addr, _)) = alloc::alloc_from_slice(out_bytes) else {
        return 0;
    };
    let Ok(out_ptr_u32) = u32::try_from(out_addr) else {
        alloc::free_tracked(out_addr, out_bytes.len());
        return 0;
    };
    if !alloc::write_tracked_u32(out_len_ptr as usize, out_len_u32) {
        alloc::free_tracked(out_addr, out_bytes.len());
        return 0;
    }
    out_ptr_u32
}

/// Allocate `len` zeroed linear-memory bytes (`1..=MAX_WASM_ALLOC_BYTES`), returning `0` fail-closed.
#[unsafe(no_mangle)]
pub extern "C" fn capgate_wasm_alloc(len: u32) -> u32 {
    let Some(addr) = alloc::alloc_tracked(len as usize) else {
        return 0;
    };
    match u32::try_from(addr) {
        Ok(ptr) => ptr,
        Err(_) => {
            alloc::free_tracked(addr, len as usize);
            0
        }
    }
}

/// Zeroize `[ptr .. ptr + len]` and release a tracked linear-memory allocation.
#[unsafe(no_mangle)]
pub extern "C" fn capgate_wasm_free(ptr: u32, len: u32) {
    alloc::free_tracked(ptr as usize, len as usize);
}

/// Verify an evidence bundle encoded in `CPWV` v1 at `(req_ptr, req_len)`, writing output JSON
/// byte length to `out_len_ptr` and returning the tracked output pointer (or `0` on ABI fault).
#[unsafe(no_mangle)]
pub extern "C" fn capgate_wasm_verify_bundle(req_ptr: u32, req_len: u32, out_len_ptr: u32) -> u32 {
    dispatch_abi(req_ptr, req_len, out_len_ptr, verify_bundle_frame)
}

/// Verify and inspect a `.cap` delegation chain encoded in `CPWV` v1 at `(req_ptr, req_len)`.
#[unsafe(no_mangle)]
pub extern "C" fn capgate_wasm_inspect_chain(req_ptr: u32, req_len: u32, out_len_ptr: u32) -> u32 {
    dispatch_abi(req_ptr, req_len, out_len_ptr, inspect_chain_frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_enforces_bounds_rejects_bogus_pointers_and_reclaims_memory() {
        assert!(alloc::alloc_tracked(0).is_none());
        assert!(alloc::alloc_tracked(MAX_WASM_ALLOC_BYTES + 1).is_none());
        let addr = alloc::alloc_tracked(64).expect("alloc 64");
        assert!(live_allocated_bytes() >= 64);
        assert!(alloc::copy_tracked(addr, 32).is_none());
        assert_eq!(alloc::copy_tracked(addr, 64).expect("copy").len(), 64);
        assert!(alloc::write_tracked_u32(addr, 0x0102_0304));
        assert_eq!(
            &alloc::copy_tracked(addr, 64).expect("copy")[..4],
            &[4, 3, 2, 1]
        );
        alloc::free_tracked(addr, 32);
        assert!(alloc::copy_tracked(addr, 64).is_some());
        alloc::free_tracked(addr, 64);
        assert!(alloc::copy_tracked(addr, 64).is_none());
        assert_eq!(live_allocated_bytes(), 0);
    }

    #[test]
    fn wasm_section_parser_counts_imports_and_rejects_malformed_headers() {
        assert!(parse_wasm_import_count(b"notwasm").is_err());
        let empty = b"\0asm\x01\x00\x00\x00";
        assert_eq!(parse_wasm_import_count(empty).unwrap(), 0);
        // Header + import section (id=2, len=2, count=1, dummy byte)
        let with_import = b"\0asm\x01\x00\x00\x00\x02\x02\x01\x00";
        assert_eq!(parse_wasm_import_count(with_import).unwrap(), 1);
    }
}
