//! Minimal deterministic WebAssembly binary section parser verifying zero host imports (`Spec 0030 §4`).

const WASM_HEADER: &[u8; 8] = b"\0asm\x01\x00\x00\x00";
const SECTION_IMPORT: u8 = 2;

/// Parse a compiled `.wasm` binary and return the exact number of host imports in section id `2`.
pub fn parse_wasm_import_count(bytes: &[u8]) -> Result<u32, String> {
    if bytes.len() < 8 || &bytes[..8] != WASM_HEADER {
        return Err("invalid WebAssembly magic or version header".into());
    }
    let mut pos = 8usize;
    let mut imports = 0u32;
    while pos < bytes.len() {
        let section_id = bytes[pos];
        pos += 1;
        let sec_len = read_leb128_u32(bytes, &mut pos)? as usize;
        let sec_end = pos
            .checked_add(sec_len)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| "truncated WebAssembly section".to_owned())?;
        if section_id == SECTION_IMPORT {
            let mut inner = pos;
            let count = read_leb128_u32(bytes, &mut inner)?;
            if inner > sec_end {
                return Err("truncated WebAssembly import section".into());
            }
            imports = imports
                .checked_add(count)
                .ok_or_else(|| "WebAssembly import count overflow".to_owned())?;
        }
        pos = sec_end;
    }
    Ok(imports)
}

fn read_leb128_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let Some(&b) = bytes.get(*pos) else {
            return Err("truncated LEB128 u32 in WebAssembly binary".into());
        };
        *pos += 1;
        result |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err("overlong LEB128 u32 in WebAssembly binary".into())
}
