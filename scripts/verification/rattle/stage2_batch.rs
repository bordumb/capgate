// SPDX-License-Identifier: Apache-2.0
// Batch Stage 2 differential driver linking the stripped pure-Rattle stage2.rt projection.
// Each stdin frame is `len:u32_le || cpge_envelope_bytes`.
// Each stdout reply is `reply_len:u32_le || obligations_v2_bytes` (0 indicates fail-closed exit 1).
use std::io::{Read, Write};

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> Option<bool> {
    let mut off = 0;
    while off < buf.len() {
        let n = r.read(&mut buf[off..]).ok()?;
        if n == 0 {
            return if off == 0 { Some(false) } else { None };
        }
        off += n;
    }
    Some(true)
}

fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut r = stdin.lock();
    let mut w = stdout.lock();
    let mut out = [0u8; 7450];

    loop {
        let mut len_buf = [0u8; 4];
        match read_exact_or_eof(&mut r, &mut len_buf) {
            Some(false) => break,
            Some(true) => {}
            None => std::process::exit(2),
        }
        let frame_len = u32::from_le_bytes(len_buf) as usize;
        let mut frame = vec![0u8; frame_len];
        if !frame.is_empty() && read_exact_or_eof(&mut r, &mut frame) != Some(true) {
            std::process::exit(2);
        }
        let reply_len = if frame.len() < 12 {
            0
        } else {
            let expected = stage2_lib::stage2::payload_size_stage2(&frame[..12]);
            if expected == 0 || 12 + expected != frame.len() {
                0
            } else {
                stage2_lib::stage2::evaluate_raw_chain_v2(&frame[12..], &mut out)
            }
        };
        w.write_all(&(reply_len as u32).to_le_bytes()).unwrap();
        if reply_len > 0 {
            w.write_all(&out[..reply_len]).unwrap();
        }
        w.flush().unwrap();
    }
}
