//! Mount-scoped session filter: permits `ld-linux.so` and non-workspace file mappings
//! while blocking `/workspace` (`FUSE_SUPER_MAGIC` / `blocked_dev`) `mmap` bypasses.
use capgate_session::mmap_guard;
use std::io;
use std::os::fd::OwnedFd;

pub fn install_session_filter(supervisor_pid: libc::pid_t) -> io::Result<OwnedFd> {
    mmap_guard::install_mount_scoped_filter(Some(supervisor_pid))
}
