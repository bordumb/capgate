#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use capgate_session::mmap_guard::{
        install_mount_scoped_filter, recv_fd, send_fd, seqpacket_pair, supervise_mmap_notifications,
    };
    use std::fs;
    use std::io::{self, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    const CHILD_ENV: &str = "CAPGATE_MMAP_GUARD_CHILD";

    fn run_child_assertions(allowed_path: &str, blocked_fd: i32) {
        // 1. Dynamically linked child completed execve + ld-linux.so library mappings
        //    and entered main() single-threaded (harness = false).
        // 2. Socket creation is blocked in-kernel by BPF.
        assert_eq!(
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );

        // 3. Anonymous mappings pass in-kernel BPF without trapping.
        unsafe {
            let anon = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(anon, libc::MAP_FAILED);
            *(anon.cast::<u8>()) = 0x5a;
            assert_eq!(libc::munmap(anon, 4096), 0);
        }

        // 4. Read-only file-backed mapping outside blocked_dev is permitted when single-threaded.
        let allowed = fs::File::open(allowed_path).unwrap();
        unsafe {
            let map = libc::mmap(
                std::ptr::null_mut(),
                16,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                allowed.as_raw_fd(),
                0,
            );
            assert_ne!(map, libc::MAP_FAILED, "non-workspace mmap should succeed");
            let bytes = std::slice::from_raw_parts(map.cast::<u8>(), 16);
            assert_eq!(bytes, b"allowed-control\n");
            assert_eq!(libc::munmap(map, 16), 0);
        }

        // 5. Executable mapping on a file owned by client_uid is rejected with EPERM.
        unsafe {
            let exec_map = libc::mmap(
                std::ptr::null_mut(),
                16,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                allowed.as_raw_fd(),
                0,
            );
            assert_eq!(exec_map, libc::MAP_FAILED);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        }

        // 6. Both MAP_PRIVATE and MAP_SHARED mappings on blocked_dev are denied with EPERM,
        //    even though ordinary pread(2) on the same descriptor works.
        let mut buf = [0u8; 16];
        let n = unsafe { libc::pread(blocked_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert_eq!(n, 16);
        assert_eq!(&buf, b"protected-bytes\n");
        for flags in [libc::MAP_PRIVATE, libc::MAP_SHARED] {
            unsafe {
                let denied = libc::mmap(
                    std::ptr::null_mut(),
                    16,
                    libc::PROT_READ,
                    flags,
                    blocked_fd,
                    0,
                );
                assert_eq!(denied, libc::MAP_FAILED);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            }
        }

        // 7. Multithreaded file-backed mmap is denied fail-closed (preventing dup2 TOCTOU),
        //    while multithreaded MAP_ANONYMOUS mmap remains allowed.
        let allowed_fd = allowed.as_raw_fd();
        let joined = std::thread::spawn(move || unsafe {
            let anon = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(anon, libc::MAP_FAILED);
            assert_eq!(libc::munmap(anon, 4096), 0);

            let mt_file = libc::mmap(
                std::ptr::null_mut(),
                16,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                allowed_fd,
                0,
            );
            assert_eq!(mt_file, libc::MAP_FAILED);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        });
        joined.join().unwrap();
    }

    pub fn run() {
        if let Ok(spec) = std::env::var(CHILD_ENV) {
            let (path, fd_str) = spec.split_once(':').unwrap();
            run_child_assertions(path, fd_str.parse().unwrap());
            return;
        }

        let allowed_path =
            std::env::temp_dir().join(format!("capgate-mmap-allow-{}", unsafe { libc::getpid() }));
        fs::write(&allowed_path, b"allowed-control\n").unwrap();
        let allowed_dev = fs::metadata(&allowed_path).unwrap().dev();

        // memfd_create allocates an S_IFREG inode on the kernel's internal shm_mnt
        // superblock, guaranteeing a distinct st_dev from root/tmpfs mounts without root.
        let blocked_memfd = unsafe {
            let raw = libc::memfd_create(c"capgate-blocked-workspace".as_ptr(), 0);
            assert!(raw >= 0, "memfd_create failed");
            OwnedFd::from_raw_fd(raw)
        };
        let mut blocked_file = fs::File::from(blocked_memfd);
        blocked_file.write_all(b"protected-bytes\n").unwrap();
        let blocked_dev = blocked_file.metadata().unwrap().dev();
        assert_ne!(
            blocked_dev, allowed_dev,
            "blocked memfd device must differ from allowed file device"
        );

        let (parent_sock, child_sock) = seqpacket_pair().unwrap();
        let supervisor_pid = unsafe { libc::getpid() };
        let current_uid = unsafe { libc::geteuid() };
        let exe = std::env::current_exe().unwrap();
        let child_spec = format!("{}:{}", allowed_path.display(), blocked_file.as_raw_fd());

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            drop(parent_sock);
            let listener = install_mount_scoped_filter(Some(supervisor_pid)).unwrap();
            send_fd(&child_sock, listener.as_raw_fd()).unwrap();
            drop(listener);
            drop(child_sock);
            let err = Command::new(exe).env(CHILD_ENV, child_spec).exec();
            eprintln!("exec failed: {err}");
            unsafe { libc::_exit(111) };
        }

        drop(child_sock);
        let listener = recv_fd(&parent_sock).unwrap();
        drop(parent_sock);
        let exit_code =
            supervise_mmap_notifications(listener, pid, blocked_dev, Some(current_uid)).unwrap();
        let _ = fs::remove_file(&allowed_path);
        assert_eq!(exit_code, 0, "supervised dynamic child failed");
        println!(
            "test mount_scoped_mmap_guard_allows_dynamic_exec_and_denies_blocked_device ... ok"
        );
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux::run();
}
