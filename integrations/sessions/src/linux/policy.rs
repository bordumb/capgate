//! This preview runs static clients only. Direct I/O alone permits private mappings.
use super::check;
use std::io;

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc00000b7;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000003e;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("unsupported seccomp architecture");

pub fn static_programs_only() -> io::Result<()> {
    // struct seccomp_data: syscall number, audit architecture, PC, arguments.
    let op = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let load = |offset| op(0x20, 0, 0, offset);
    let equal = |value, yes, no| op(0x15, yes, no, value);
    let ret = |value| op(0x06, 0, 0, value);
    let deny = ret(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let mut program = vec![
        load(4),
        equal(AUDIT_ARCH, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(0),
        op(0x45, 0, 1, 0x4000_0000),
        deny, // reject x32
    ];
    for syscall in [
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_socket,
        libc::SYS_ptrace,
        libc::SYS_io_uring_setup,
        libc::SYS_open_by_handle_at,
        libc::SYS_mount,
    ] {
        program.extend([equal(syscall as u32, 0, 1), deny]);
    }
    program.extend([
        equal(libc::SYS_mmap as u32, 0, 3),
        load(16 + 3 * 8),
        op(0x45, 1, 0, libc::MAP_ANONYMOUS as u32),
        deny,
        ret(libc::SECCOMP_RET_ALLOW),
    ]);
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: kernel copies the validated BPF program before returning.
    unsafe {
        check(libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &filter,
        ))
    }
}
