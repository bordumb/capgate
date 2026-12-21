use super::Result;
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

pub fn check() -> Result<()> {
    // Socket creation is blocked before any connection attempt.
    assert_eq!(
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    let path = "src/auth/login.rs";
    let mut file = fs::File::open(path)?;
    let mut bytes = [0; 5];
    file.read_exact_at(&mut bytes, 7)?;
    assert_eq!(&bytes, b"login");
    assert_eq!(file.read_at(&mut bytes, 9999)?, 0);
    assert_eq!(fs::read("src/auth/binary")?, [0, 255, 32]);
    assert!(fs::read("src/auth/empty")?.is_empty());
    assert_eq!(
        fs::read("src/auth/absent").unwrap_err().raw_os_error(),
        Some(libc::ENOENT)
    );
    for name in ["src/private.rs", "src/nonexistent.rs", "src/author"] {
        assert_eq!(
            fs::read(name).unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
    }
    let control = fs::File::open("/run/capgate/control.txt")?;
    // SAFETY: read-only private mapping outside /workspace must succeed so
    // dynamically linked programs and non-workspace control reads work.
    unsafe {
        let control_map = libc::mmap(
            std::ptr::null_mut(),
            32,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            control.as_raw_fd(),
            0,
        );
        assert_ne!(control_map, libc::MAP_FAILED);
        let slice = std::slice::from_raw_parts(control_map.cast::<u8>(), 32);
        assert_eq!(slice, b"outside the protected workspace\n");
        assert_eq!(libc::munmap(control_map, 32), 0);
    }
    for mapping in [libc::MAP_PRIVATE, libc::MAP_SHARED] {
        // SAFETY: the mount-scoped session policy must deny every /workspace mapping.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                mapping,
                file.as_raw_fd(),
                0,
            )
        };
        assert_eq!(mapped, libc::MAP_FAILED);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }
    // The operator commits the revocation between two reads of the same handle.
    println!("probe ready");
    io::stdin().read_exact(&mut [0])?;
    assert_eq!(
        file.read(&mut bytes).unwrap_err().raw_os_error(),
        Some(libc::EACCES)
    );
    assert_eq!(
        fs::read(path).unwrap_err().raw_os_error(),
        Some(libc::EACCES)
    );
    println!("probe revoked");
    Ok(())
}

pub fn large() -> Result<()> {
    let mut file = fs::File::open("src/large")?;
    assert_eq!(file.metadata()?.len(), 16 << 20);
    let mut final_bytes = [0; 2];
    assert_eq!(file.read_at(&mut final_bytes, (16 << 20) - 1)?, 1);
    assert_eq!(final_bytes, [42, 0]);
    let mut total = 0usize;
    let mut last = 0u8;
    let mut chunk = vec![0u8; 128 * 1024];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        total += n;
        last = chunk[n - 1];
    }
    assert_eq!(total, 16 << 20);
    assert_eq!(last, b'*');
    println!("16 MiB final byte verified");
    Ok(())
}

pub fn private_writer() -> Result<()> {
    let file = fs::OpenOptions::new().write(true).open("login.rs")?;
    file.sync_all()?;
    println!("writer ready");
    io::stdin().read_exact(&mut [0])?;
    assert_eq!(
        file.write_at(b"tamper", 0).unwrap_err().raw_os_error(),
        Some(libc::EACCES)
    );
    println!("frozen handle denied");
    Ok(())
}
