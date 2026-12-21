// SPDX-License-Identifier: Apache-2.0
// Development transport for the Rust projection. The Rattle crate never links this.
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

static READS: AtomicUsize = AtomicUsize::new(0);
static WRITES: AtomicUsize = AtomicUsize::new(0);

mod linux {
    use super::*;

    pub fn read(fd: u32, room: &mut [u8]) -> isize {
        assert_eq!(fd, 0);
        assert!(!room.is_empty());
        let step = READS.fetch_add(1, Ordering::Relaxed);
        let schedule = std::env::var("CPGE_SCHEDULE").unwrap_or_default();
        let result = match (schedule.as_str(), step) {
            ("fragment", 0 | 2) => -4,
            ("read-error", 1) => -5,
            _ => {
                let n = match schedule.as_str() {
                    "fragment" => 1,
                    _ => room.len(),
                };
                std::io::stdin().read(&mut room[..n]).unwrap() as isize
            }
        };
        if !schedule.is_empty() {
            eprintln!("read {fd} {} {result}", room.len());
        }
        result
    }
}

mod io {
    use super::*;

    pub struct Errno(pub u16);

    pub fn write(fd: u32, offered: &[u8]) -> Result<usize, Errno> {
        assert_eq!(fd, 1);
        assert!(!offered.is_empty());
        let step = WRITES.fetch_add(1, Ordering::Relaxed);
        let schedule = std::env::var("CPGE_SCHEDULE").unwrap_or_default();
        let n = offered.len();
        let sent = match (schedule.as_str(), step) {
            ("fragment", 0 | 2) => -4,
            ("zero", 0) => 0,
            ("write-error", 1) => -5,
            ("fragment" | "write-error", _) => 1,
            _ => n as isize,
        };
        if !schedule.is_empty() {
            eprintln!("write {fd} {n} {sent}");
        }
        if sent < 0 {
            return Err(Errno((-sent) as u16));
        }
        std::io::stdout()
            .write_all(&offered[..sent as usize])
            .unwrap();
        Ok(sent as usize)
    }
}

fn main() {
    let code = exchange();
    std::io::stdout().flush().unwrap();
    std::process::exit(i32::from(code));
}
