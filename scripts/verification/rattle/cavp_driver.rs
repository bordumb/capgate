// SPDX-License-Identifier: Apache-2.0
// Streaming CAVP / RFC 6234 test harness linking the stripped pure-Rattle sha512.rt projection.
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

    loop {
        let mut op = [0u8; 1];
        match read_exact_or_eof(&mut r, &mut op) {
            Some(false) => break,
            Some(true) => {}
            None => std::process::exit(2),
        }
        let mut len_buf = [0u8; 4];
        if read_exact_or_eof(&mut r, &mut len_buf) != Some(true) {
            std::process::exit(2);
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        match op[0] {
            1 => {
                let mut msg = vec![0u8; len];
                if !msg.is_empty() && read_exact_or_eof(&mut r, &mut msg) != Some(true) {
                    std::process::exit(2);
                }
                let out = stage2_lib::sha512::sha512_bytes(&msg);
                w.write_all(&out).unwrap();
            }
            2 => {
                let mut msg = vec![0u8; len];
                if !msg.is_empty() && read_exact_or_eof(&mut r, &mut msg) != Some(true) {
                    std::process::exit(2);
                }
                let out = stage2_lib::sha512::sha384_slot(&msg);
                w.write_all(&out).unwrap();
            }
            3 => {
                let mut meta = [0u8; 2];
                if read_exact_or_eof(&mut r, &mut meta) != Some(true) {
                    std::process::exit(2);
                }
                let mut msg = vec![0u8; len];
                if !msg.is_empty() && read_exact_or_eof(&mut r, &mut msg) != Some(true) {
                    std::process::exit(2);
                }
                let out = stage2_lib::sha512::transcript_digest_slot(meta[0], meta[1], &msg);
                w.write_all(&out).unwrap();
            }
            4 => {
                let mut suite = [0u8; 1];
                if read_exact_or_eof(&mut r, &mut suite) != Some(true) {
                    std::process::exit(2);
                }
                let mut key = vec![0u8; len];
                if !key.is_empty() && read_exact_or_eof(&mut r, &mut key) != Some(true) {
                    std::process::exit(2);
                }
                let out = stage2_lib::sha512::compute_key_id(&key, suite[0]);
                w.write_all(&out).unwrap();
            }
            _ => std::process::exit(2),
        }
        w.flush().unwrap();
    }
}
