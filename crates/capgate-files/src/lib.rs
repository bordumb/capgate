//! File primitives shared by the caller and gateway without linking either to the other.
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum InputError {
    Io(io::Error),
    Invalid(&'static str),
}

impl From<io::Error> for InputError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for InputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

/// Read-only evidence may be multiply linked. Writable destinations and keys
/// require a single name. Never follow the final symlink or block opening a FIFO on Unix.
pub fn open_regular(path: &Path) -> Result<File, InputError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(InputError::Invalid(
            "input must be an ordinary non-symlink regular file",
        ));
    }
    Ok(file)
}

/// Check the descriptor or a no-follow pathname snapshot before publication.
pub fn check_single_link(meta: &Metadata, private: bool) -> Result<(), &'static str> {
    if !meta.is_file() {
        return Err("must be a regular non-symlink file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err("must not have multiple hard links");
        }
        if private && meta.mode() & 0o777 != 0o600 {
            return Err("must have exact mode 0600");
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

/// Bound the read even if the file grows after the metadata check.
pub fn read_bounded(file: File, limit: u64) -> Result<Vec<u8>, InputError> {
    let too_large = InputError::Invalid("input exceeds size limit");
    if file.metadata()?.len() > limit {
        return Err(too_large);
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(too_large);
    }
    Ok(bytes)
}

/// Return `true` iff the calling process runs under an unprivileged effective UID (`euid != 0`).
pub fn is_unprivileged_euid() -> bool {
    #[cfg(unix)]
    {
        effective_uid() != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Return `true` iff `path` exists as a direct character-device node without following symlinks.
pub fn is_char_device_no_follow(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_char_device())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Open or create a private (`0600`, single-link, non-symlink) advisory lockfile and acquire an
/// exclusive OS `flock` (`LOCK_EX`), releasing the lock automatically when the returned `File` drops.
pub fn lock_private_file_exclusive(path: &Path) -> Result<File, InputError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    check_single_link(&file.metadata()?, true).map_err(InputError::Invalid)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        loop {
            // SAFETY: `file.as_raw_fd()` is a valid open descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(InputError::Io(err));
            }
        }
    }
    Ok(file)
}

/// Flush directory entry updates (`rename` / `create_new`) in `dir` to durable storage on Unix.
pub fn sync_dir(dir: &Path) -> Result<(), InputError> {
    #[cfg(unix)]
    {
        let dir_meta = std::fs::symlink_metadata(dir)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(InputError::Invalid("path must be a real directory"));
        }
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Flush directory entry updates (`rename` / `create_new`) to durable storage on Unix.
pub fn sync_parent_dir(path: &Path) -> Result<(), InputError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    sync_dir(parent)
}

/// Structured host OS containment preflight snapshot (`Spec 0005 §1–§3`, `Spec 0023 §3.1.1`).
///
/// Never silently downgrades `Enforced` containment to `Cooperative`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostContainmentCapabilities {
    os: &'static str,
    unprivileged_caller: bool,
    fuse_available: bool,
    openat2_resolve_beneath: bool,
    seccomp_unotify: bool,
    user_ns_mount_isolation: bool,
    macos_fskit_enabled: bool,
    macos_seatbelt_available: bool,
    enforced_ready: bool,
}

impl HostContainmentCapabilities {
    /// Probe the running host kernel and process credentials without modifying host state.
    pub fn probe() -> Self {
        let os = std::env::consts::OS;
        let unprivileged = is_unprivileged_euid();
        if os == "macos" {
            let fskit = probe_macos_fskit_extension();
            let seatbelt = Path::new("/usr/bin/sandbox-exec").is_file();
            return Self::from_macos_parts(unprivileged, fskit, seatbelt);
        }
        let fuse = os == "linux"
            && is_char_device_no_follow(Path::new("/dev/fuse"))
            && is_rw_accessible_cstr(c"/dev/fuse");
        let openat2 = probe_linux_openat2();
        let seccomp = probe_linux_seccomp_unotify();
        let user_ns = probe_linux_user_ns_mount_isolation();
        Self::from_parts(os, unprivileged, fuse, openat2, seccomp, user_ns)
    }

    /// Deterministic constructor for cross-platform preflight and negative-control tests.
    pub const fn from_parts(
        os: &'static str,
        unprivileged_caller: bool,
        fuse_available: bool,
        openat2_resolve_beneath: bool,
        seccomp_unotify: bool,
        user_ns_mount_isolation: bool,
    ) -> Self {
        let is_linux = matches!(os.as_bytes(), b"linux");
        let enforced_ready = is_linux
            && unprivileged_caller
            && fuse_available
            && openat2_resolve_beneath
            && seccomp_unotify
            && user_ns_mount_isolation;
        Self {
            os,
            unprivileged_caller,
            fuse_available,
            openat2_resolve_beneath,
            seccomp_unotify,
            user_ns_mount_isolation,
            macos_fskit_enabled: false,
            macos_seatbelt_available: false,
            enforced_ready,
        }
    }

    /// Deterministic constructor for macOS native FSKit v3 + Seatbelt preflight tests.
    pub const fn from_macos_parts(
        unprivileged_caller: bool,
        macos_fskit_enabled: bool,
        macos_seatbelt_available: bool,
    ) -> Self {
        let enforced_ready = unprivileged_caller && macos_fskit_enabled && macos_seatbelt_available;
        Self {
            os: "macos",
            unprivileged_caller,
            fuse_available: false,
            openat2_resolve_beneath: false,
            seccomp_unotify: false,
            user_ns_mount_isolation: false,
            macos_fskit_enabled,
            macos_seatbelt_available,
            enforced_ready,
        }
    }

    pub const fn os(&self) -> &'static str {
        self.os
    }
    pub const fn unprivileged_caller(&self) -> bool {
        self.unprivileged_caller
    }
    pub const fn fuse_available(&self) -> bool {
        self.fuse_available
    }
    pub const fn openat2_resolve_beneath(&self) -> bool {
        self.openat2_resolve_beneath
    }
    pub const fn seccomp_unotify(&self) -> bool {
        self.seccomp_unotify
    }
    pub const fn user_ns_mount_isolation(&self) -> bool {
        self.user_ns_mount_isolation
    }
    pub const fn macos_fskit_enabled(&self) -> bool {
        self.macos_fskit_enabled
    }
    pub const fn macos_seatbelt_available(&self) -> bool {
        self.macos_seatbelt_available
    }
    pub const fn enforced_ready(&self) -> bool {
        self.enforced_ready
    }

    /// Ordered list of missing prerequisites preventing `EnforcementMode::Enforced`.
    pub fn missing_enforced_prerequisites(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.os == "macos" {
            if !self.unprivileged_caller {
                missing.push("unprivileged_euid");
            }
            if !self.macos_fskit_enabled {
                missing.push("fskit_extension(dev.capgate.fs)");
            }
            if !self.macos_seatbelt_available {
                missing.push("seatbelt_sandbox_exec");
            }
            return missing;
        }
        if self.os != "linux" {
            missing.push("linux_kernel");
        }
        if !self.unprivileged_caller {
            missing.push("unprivileged_euid");
        }
        if !self.fuse_available {
            missing.push("fuse_device(/dev/fuse)");
        }
        if !self.openat2_resolve_beneath {
            missing.push("openat2_resolve_beneath");
        }
        if !self.seccomp_unotify {
            missing.push("seccomp_unotify");
        }
        if !self.user_ns_mount_isolation {
            missing.push("user_ns_mount_isolation");
        }
        missing
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_fskit_extension() -> bool {
    let mut candidates = Vec::new();
    if let Ok(home) = account_home_dir() {
        candidates.push(home.join("Applications/CapgateFS.app/Contents/MacOS/CapgateFS"));
    }
    candidates.push(std::path::PathBuf::from(
        "/Applications/CapgateFS.app/Contents/MacOS/CapgateFS",
    ));
    for bin in candidates {
        if !bin.is_file() {
            continue;
        }
        let Ok(output) = std::process::Command::new(&bin).arg("--check").output() else {
            continue;
        };
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.contains("installed=true enabled=true") {
                return true;
            }
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
const fn probe_macos_fskit_extension() -> bool {
    false
}

#[cfg(unix)]
fn is_rw_accessible_cstr(path: &core::ffi::CStr) -> bool {
    // SAFETY: `path` is a valid NUL-terminated C string; `access` inspects effective permissions.
    unsafe { libc::access(path.as_ptr(), libc::R_OK | libc::W_OK) == 0 }
}

#[cfg(not(unix))]
const fn is_rw_accessible_cstr(_path: &core::ffi::CStr) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn probe_linux_openat2() -> bool {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_BENEATH: u64 = 0x08;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH,
    };
    let dot = b".\0";
    // SAFETY: `SYS_openat2` reads `dot` (NUL-terminated) and `how` (exact 24-byte `open_how` ABI).
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            dot.as_ptr().cast::<libc::c_char>(),
            (&raw const how).cast::<libc::c_void>(),
            core::mem::size_of::<OpenHow>(),
        )
    };
    if fd >= 0 {
        // SAFETY: `fd` was just returned by `SYS_openat2` and is owned solely here.
        unsafe {
            let _ = libc::close(fd as libc::c_int);
        }
        true
    } else {
        false
    }
}

#[cfg(not(target_os = "linux"))]
const fn probe_linux_openat2() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn probe_linux_seccomp_unotify() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail")
        .map(|s| s.split_whitespace().any(|tok| tok == "user_notif"))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
const fn probe_linux_seccomp_unotify() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn probe_linux_user_ns_mount_isolation() -> bool {
    if std::fs::symlink_metadata("/proc/self/ns/user").is_err()
        || std::fs::symlink_metadata("/proc/self/ns/mnt").is_err()
    {
        return false;
    }
    if let Ok(clone_ctl) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        && clone_ctl.trim() == "0"
    {
        return false;
    }
    if let Ok(apparmor_ctl) =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        && apparmor_ctl.trim() != "0"
    {
        return false;
    }
    if let Ok(max_ns) = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        && max_ns.trim() == "0"
    {
        return false;
    }
    true
}

#[cfg(not(target_os = "linux"))]
const fn probe_linux_user_ns_mount_isolation() -> bool {
    false
}

/// Resolve the current user's account home directory strictly from the OS user database
/// (`getpwuid_r(geteuid())` on Unix), never consulting `$HOME` or any environment variable
/// (`Spec 0029 §3.1`).
pub fn account_home_dir() -> Result<std::path::PathBuf, InputError> {
    #[cfg(unix)]
    {
        unix_account_home_dir()
    }
    #[cfg(not(unix))]
    {
        Err(InputError::Invalid(
            "OS user-record home resolution requires Unix",
        ))
    }
}

/// Account that this process acts as.
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and reads the effective UID.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn unix_account_home_dir() -> Result<std::path::PathBuf, InputError> {
    let uid = effective_uid();
    let mut buf_len = 1024usize;
    loop {
        let mut buf = vec![0u8; buf_len];
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd`, `buf`, and `result` are valid writable buffers for `getpwuid_r`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < 65_536 {
            buf_len *= 2;
            continue;
        }
        if rc != 0 {
            return Err(InputError::Io(io::Error::from_raw_os_error(rc)));
        }
        return extract_passwd_home(result);
    }
}

#[cfg(unix)]
fn extract_passwd_home(result: *mut libc::passwd) -> Result<std::path::PathBuf, InputError> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    if result.is_null() {
        return Err(InputError::Invalid(
            "current user has no OS user database record",
        ));
    }
    // SAFETY: `getpwuid_r` succeeded with non-null `result`.
    let dir_ptr = unsafe { (*result).pw_dir };
    if dir_ptr.is_null() {
        return Err(InputError::Invalid(
            "OS user database record has empty home directory",
        ));
    }
    // SAFETY: `pw_dir` is a valid NUL-terminated C string stored in the caller's buffer.
    let bytes = unsafe { CStr::from_ptr(dir_ptr) }.to_bytes();
    let path = PathBuf::from(OsStr::from_bytes(bytes));
    if bytes.is_empty() || !path.is_absolute() {
        return Err(InputError::Invalid(
            "OS user database home directory must be an absolute path",
        ));
    }
    Ok(path)
}

/// Return `(dev, ino)` for `path` without following a final symlink (`Spec 0029 §3.1`).
pub fn path_dev_ino_nofollow(path: &Path) -> Result<(u64, u64), InputError> {
    let (dev, ino, _) = path_identity_nofollow(path)?;
    Ok((dev, ino))
}

/// Return `(dev, ino, btime_ns)` for `path` without following a final symlink so directory
/// replacement is detected even when the OS recycles a freed inode number (`Spec 0029 §3.1`).
pub fn path_identity_nofollow(path: &Path) -> Result<(u64, u64, Option<u128>), InputError> {
    let meta = std::fs::symlink_metadata(path)?;
    let btime_ns = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((meta.dev(), meta.ino(), btime_ns))
    }
    #[cfg(not(unix))]
    {
        let _ = btime_ns;
        Err(InputError::Invalid("device/inode identity requires Unix"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_input_accepts_exact_size_and_rejects_overflow_and_directories() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let contents = include_bytes!("../Cargo.toml");
        let len = contents.len() as u64;
        assert_eq!(
            read_bounded(open_regular(&path).unwrap(), len).unwrap(),
            contents
        );
        assert!(matches!(
            read_bounded(open_regular(&path).unwrap(), len - 1),
            Err(InputError::Invalid(_))
        ));
        assert!(open_regular(path.parent().unwrap()).is_err());
        assert!(!is_char_device_no_follow(&path));
        assert!(!is_char_device_no_follow(path.parent().unwrap()));
        #[cfg(unix)]
        {
            assert!(is_char_device_no_follow(Path::new("/dev/null")));
            let link = std::env::temp_dir().join(format!("cg-devnull-link-{}", std::process::id()));
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink("/dev/null", &link).unwrap();
            assert!(!is_char_device_no_follow(&link));
            let _ = std::fs::remove_file(&link);
        }
    }
}
