//! Immutable invocation binding and built-in filesystem executor (Spec 0001 §4.D.1).
//!
//! Enforced mode uses Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)`
//! with `O_NONBLOCK` before `fstat`, bounded reads, and checked `readdir` errno.
//! Non-Linux hosts must explicitly select cooperative mode.

use crate::RuntimeError;
use crate::adapter::{AdapterExecOutcome, ResourceAdapter, derive_idempotency_key};
use capgate_crypto::{compute_effect_digest, encode_directory_output};
use capgate_protocol::{
    CallOperation, Deployment, EnforcementMode, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, ObjectId,
    ProfileId, ReadSlice, SCHEMA_VERSION_V2, TypedToolCall, derive_filesystem_cost,
    encode_read_slice_output,
};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

/// Maximum bytes read from a single `read_file` or `list_directory` execution (16 MiB).
pub const MAX_EXEC_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum directory entries returned by a single `list_directory` execution.
pub const MAX_EXEC_DIR_ENTRIES: usize = 10_000;
/// Default wall-clock execution deadline for a single filesystem tool call.
pub const DEFAULT_EXEC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Private, non-cloneable invocation token owning validated call inputs and attempt binding.
/// Consumed by value on execution.
#[must_use = "AuthorizedInvocation must be consumed by execute()"]
pub struct AuthorizedInvocation {
    auth_receipt_id: ObjectId,
    attempt_id: ObjectId,
    deployment: Deployment,
    profile: ProfileId,
    emit_effect_digest: bool,
    call: TypedToolCall,
}

impl AuthorizedInvocation {
    pub(crate) fn new_for_epoch(
        auth_receipt_id: ObjectId,
        attempt_id: ObjectId,
        deployment: Deployment,
        profile: ProfileId,
        schema: u16,
        call: TypedToolCall,
    ) -> Self {
        Self {
            auth_receipt_id,
            attempt_id,
            deployment,
            profile,
            emit_effect_digest: schema >= SCHEMA_VERSION_V2,
            call,
        }
    }

    pub fn auth_receipt_id(&self) -> ObjectId {
        self.auth_receipt_id
    }

    pub fn attempt_id(&self) -> ObjectId {
        self.attempt_id
    }

    /// Consume the invocation and perform the exact validated filesystem operation.
    pub fn execute(self, executor: &WorkspaceExecutor) -> Result<Vec<u8>, RuntimeError> {
        executor.run_call(&self.call)
    }

    /// Consume the invocation and run it on a named worker thread with a wall-clock deadline.
    /// On timeout, returns the live `JoinHandle` so callers retain and bound unresolved workers.
    /// Handles spawn failure without panicking.
    pub fn execute_with_timeout(
        self,
        executor: &WorkspaceExecutor,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>, ExecutionTimeoutError> {
        self.execute_with_timeout_inner(executor, timeout, None)
    }

    pub(crate) fn execute_v2_with_timeout_leased(
        self,
        executor: &WorkspaceExecutor,
        adapters: &BTreeMap<u16, Arc<dyn ResourceAdapter>>,
        timeout: std::time::Duration,
        lock_lease: Arc<std::fs::File>,
    ) -> Result<AdapterExecOutcome, ExecutionTimeoutError> {
        let ns = self.call.namespace_id();
        let profile = self.profile;
        let emit_eff = self.emit_effect_digest;
        let call = self.call;
        if ns == NAMESPACE_FILESYSTEM {
            let exec_clone = executor
                .try_clone_handle()
                .map_err(ExecutionTimeoutError::Failed)?;
            let (tx, rx) = std::sync::mpsc::channel();
            let handle = std::thread::Builder::new()
                .name("capgate-exec".into())
                .spawn(move || {
                    let _lease = lock_lease;
                    let res = exec_clone.run_call_v2(&call, profile, emit_eff);
                    let _ = tx.send(res);
                })
                .map_err(|e| {
                    ExecutionTimeoutError::Failed(RuntimeError::Executor(format!(
                        "spawn executor worker: {e}"
                    )))
                })?;
            match rx.recv_timeout(timeout) {
                Ok(Ok(FilesystemExecOutcome::Succeeded {
                    output,
                    effect_digest,
                })) => {
                    let _ = handle.join();
                    Ok(AdapterExecOutcome::Succeeded {
                        output,
                        effect_digest,
                    })
                }
                Ok(Ok(FilesystemExecOutcome::PreconditionFailed {
                    observed_effect_digest,
                })) => {
                    let _ = handle.join();
                    Ok(AdapterExecOutcome::PreconditionFailed {
                        observed_effect_digest: Some(observed_effect_digest),
                    })
                }
                Ok(Err(e)) => {
                    let _ = handle.join();
                    Err(ExecutionTimeoutError::Failed(e))
                }
                Err(_) => Err(ExecutionTimeoutError::TimedOut(handle)),
            }
        } else {
            let adapter = Arc::clone(adapters.get(&ns).ok_or_else(|| {
                ExecutionTimeoutError::Failed(RuntimeError::Executor(format!(
                    "unregistered adapter namespace_id {ns}"
                )))
            })?);
            let idk =
                derive_idempotency_key(&self.deployment, self.auth_receipt_id, self.attempt_id);
            let (tx, rx) = std::sync::mpsc::channel();
            let handle = std::thread::Builder::new()
                .name("capgate-adapter".into())
                .spawn(move || {
                    let _lease = lock_lease;
                    let res = adapter.execute(&idk, &call, profile);
                    let _ = tx.send(res);
                })
                .map_err(|e| {
                    ExecutionTimeoutError::Failed(RuntimeError::Executor(format!(
                        "spawn adapter worker: {e}"
                    )))
                })?;
            match rx.recv_timeout(timeout) {
                Ok(outcome) => {
                    let _ = handle.join();
                    Ok(outcome)
                }
                Err(_) => Err(ExecutionTimeoutError::TimedOut(handle)),
            }
        }
    }

    fn execute_with_timeout_inner(
        self,
        executor: &WorkspaceExecutor,
        timeout: std::time::Duration,
        lock_lease: Option<std::sync::Arc<std::fs::File>>,
    ) -> Result<Vec<u8>, ExecutionTimeoutError> {
        let exec_clone = executor
            .try_clone_handle()
            .map_err(ExecutionTimeoutError::Failed)?;
        let call = self.call;
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("capgate-exec".into())
            .spawn(move || {
                // Keep the DB flock lease alive until this worker exits, even if Gateway drops.
                let _lease = lock_lease;
                let res = exec_clone.run_call(&call);
                let _ = tx.send(res);
            })
            .map_err(|e| {
                ExecutionTimeoutError::Failed(RuntimeError::Executor(format!(
                    "spawn executor worker: {e}"
                )))
            })?;
        match rx.recv_timeout(timeout) {
            Ok(Ok(bytes)) => {
                let _ = handle.join();
                Ok(bytes)
            }
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(ExecutionTimeoutError::Failed(e))
            }
            Err(_) => Err(ExecutionTimeoutError::TimedOut(handle)),
        }
    }
}

/// Outcome distinguishing a confirmed execution error from an uncertain deadline timeout.
#[derive(Debug)]
pub enum ExecutionTimeoutError {
    Failed(RuntimeError),
    TimedOut(std::thread::JoinHandle<()>),
}

#[derive(Debug)]
pub(crate) enum FilesystemExecOutcome {
    Succeeded {
        output: Vec<u8>,
        effect_digest: Option<[u8; 64]>,
    },
    PreconditionFailed {
        observed_effect_digest: [u8; 64],
    },
}

/// Pinned workspace root executor.
pub struct WorkspaceExecutor {
    root: std::path::PathBuf,
    mode: EnforcementMode,
    executor_id: String,
    #[cfg(target_os = "linux")]
    root_fd: std::os::fd::OwnedFd,
}

impl WorkspaceExecutor {
    pub fn open(
        root: &Path,
        mode: EnforcementMode,
        executor_id: &str,
    ) -> Result<Self, RuntimeError> {
        if !root.is_dir() {
            return Err(RuntimeError::Executor(
                "workspace root is not a directory".into(),
            ));
        }
        let canon = std::fs::canonicalize(root)
            .map_err(|e| RuntimeError::Executor(format!("canonicalize root: {e}")))?;
        #[cfg(not(target_os = "linux"))]
        {
            if mode == EnforcementMode::Enforced {
                return Err(RuntimeError::Executor(
                    "enforced mode requires Linux openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV); \
                     select cooperative mode explicitly on non-Linux hosts"
                        .into(),
                ));
            }
            Ok(Self {
                root: canon,
                mode,
                executor_id: executor_id.to_string(),
            })
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            let c_path = std::ffi::CString::new(root.as_os_str().as_bytes())
                .map_err(|_| RuntimeError::Executor("root path contains NUL".into()))?;
            let raw_fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if raw_fd < 0 {
                return Err(RuntimeError::Executor(format!(
                    "open root dir failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let root_fd =
                unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw_fd) };
            Ok(Self {
                root: canon,
                mode,
                executor_id: executor_id.to_string(),
                root_fd,
            })
        }
    }

    pub(crate) fn root_path(&self) -> &Path {
        &self.root
    }

    /// Compare the live configured root pathname against `expected_ws` on ALL Unix targets
    /// (on Linux, `fstat(root_fd)` stays pinned after rename, so live path stat catches renames).
    #[cfg(unix)]
    pub(crate) fn verify_live_root_path(
        &self,
        expected_ws: (u64, u64),
    ) -> Result<(), RuntimeError> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(&self.root).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RuntimeError::WorkspaceChanged
            } else {
                RuntimeError::Conflict("failed to stat bound workspace root directory")
            }
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(RuntimeError::WorkspaceChanged);
        }
        if (meta.dev(), meta.ino()) != expected_ws {
            return Err(RuntimeError::WorkspaceChanged);
        }
        Ok(())
    }

    pub fn mode(&self) -> EnforcementMode {
        self.mode
    }

    pub fn executor_id(&self) -> &str {
        &self.executor_id
    }

    /// Return `(dev, ino)` identity of the pinned workspace root directory.
    #[cfg(unix)]
    pub fn root_identity(&self) -> Result<(u64, u64), RuntimeError> {
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&self.root)
                .map_err(|e| RuntimeError::Executor(format!("stat root: {e}")))?;
            Ok((meta.dev(), meta.ino()))
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            if unsafe { libc::fstat(self.root_fd.as_raw_fd(), &mut st) } < 0 {
                return Err(RuntimeError::Executor(format!(
                    "fstat root: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok((st.st_dev as u64, st.st_ino))
        }
    }

    fn try_clone_handle(&self) -> Result<Self, RuntimeError> {
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {
                root: self.root.clone(),
                mode: self.mode,
                executor_id: self.executor_id.clone(),
            })
        }
        #[cfg(target_os = "linux")]
        {
            let cloned = self
                .root_fd
                .try_clone()
                .map_err(|e| RuntimeError::Executor(format!("clone root fd: {e}")))?;
            Ok(Self {
                root: self.root.clone(),
                mode: self.mode,
                executor_id: self.executor_id.clone(),
                root_fd: cloned,
            })
        }
    }

    fn run_call(&self, call: &TypedToolCall) -> Result<Vec<u8>, RuntimeError> {
        match self.run_call_v2(call, ProfileId::Default, false)? {
            FilesystemExecOutcome::Succeeded { output, .. } => Ok(output),
            FilesystemExecOutcome::PreconditionFailed { .. } => Err(RuntimeError::Executor(
                "expected_pre_state CAS precondition failed".into(),
            )),
        }
    }

    pub(crate) fn run_call_v2(
        &self,
        call: &TypedToolCall,
        profile: ProfileId,
        emit_effect_digest: bool,
    ) -> Result<FilesystemExecOutcome, RuntimeError> {
        if call.namespace_id() != NAMESPACE_FILESYSTEM {
            return Err(RuntimeError::Executor(
                "WorkspaceExecutor supports only namespace_id 1 (filesystem)".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            self.run_call_linux_openat2(call, profile, emit_effect_digest)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.run_call_cooperative(call, profile, emit_effect_digest)
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn run_call_cooperative(
        &self,
        call: &TypedToolCall,
        profile: ProfileId,
        emit_effect_digest: bool,
    ) -> Result<FilesystemExecOutcome, RuntimeError> {
        let mut current = self.root.clone();
        let components: Vec<&str> = call.resource().path_str().split('/').collect();
        for (i, comp) in components.iter().enumerate() {
            current.push(comp);
            let is_last = i + 1 == components.len();
            if is_last && call.operation() == CallOperation::WriteFile && !current.exists() {
                break;
            }
            let meta = std::fs::symlink_metadata(&current)
                .map_err(|e| RuntimeError::Executor(format!("stat {comp}: {e}")))?;
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::Executor("symlink rejected".into()));
            }
            if !is_last && !meta.is_dir() {
                return Err(RuntimeError::Executor(
                    "parent component not directory".into(),
                ));
            }
        }
        match call.operation() {
            CallOperation::ReadFile => {
                let meta = std::fs::symlink_metadata(&current)
                    .map_err(|e| RuntimeError::Executor(format!("stat: {e}")))?;
                if !meta.file_type().is_file() {
                    return Err(RuntimeError::Executor(
                        "target is not an ordinary file".into(),
                    ));
                }
                let f = std::fs::File::open(&current)
                    .map_err(|e| RuntimeError::Executor(format!("open read: {e}")))?;
                let output = if let Some(slice) = call.read_slice() {
                    read_slice_bounded(f, slice)?
                } else {
                    read_bounded(f)?
                };
                Ok(FilesystemExecOutcome::Succeeded {
                    output,
                    effect_digest: None,
                })
            }
            CallOperation::ListDirectory => {
                let meta = std::fs::symlink_metadata(&current)
                    .map_err(|e| RuntimeError::Executor(format!("stat: {e}")))?;
                if !meta.file_type().is_dir() {
                    return Err(RuntimeError::Executor("target is not a directory".into()));
                }
                let mut names = Vec::new();
                for entry in std::fs::read_dir(&current)
                    .map_err(|e| RuntimeError::Executor(format!("readdir: {e}")))?
                {
                    if names.len() >= MAX_EXEC_DIR_ENTRIES {
                        return Err(RuntimeError::Executor(
                            "directory entry count exceeds MAX_EXEC_DIR_ENTRIES".into(),
                        ));
                    }
                    let entry =
                        entry.map_err(|e| RuntimeError::Executor(format!("dirent: {e}")))?;
                    use std::os::unix::ffi::OsStrExt;
                    names.push(entry.file_name().as_bytes().to_vec());
                }
                let encoded = encode_directory_output(names)?;
                if encoded.len() as u64 > MAX_EXEC_READ_BYTES {
                    return Err(RuntimeError::Executor(
                        "directory listing exceeds MAX_EXEC_READ_BYTES".into(),
                    ));
                }
                Ok(FilesystemExecOutcome::Succeeded {
                    output: encoded,
                    effect_digest: None,
                })
            }
            CallOperation::WriteFile => {
                write_cooperative_file(&current, call, profile, emit_effect_digest)
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn run_call_linux_openat2(
        &self,
        call: &TypedToolCall,
        profile: ProfileId,
        emit_effect_digest: bool,
    ) -> Result<FilesystemExecOutcome, RuntimeError> {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_XDEV: u64 = 0x01;
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        const RESOLVE_BENEATH: u64 = 0x08;
        const RESOLVE_MASK: u64 = RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH;

        let c_rel = std::ffi::CString::new(call.resource().path_bytes())
            .map_err(|_| RuntimeError::Executor("path contains NUL".into()))?;
        let open_one = |flags: u64, mode: u64| -> std::io::Result<OwnedFd> {
            let how = OpenHow {
                flags: flags | (libc::O_CLOEXEC as u64) | (libc::O_NONBLOCK as u64),
                mode,
                resolve: RESOLVE_MASK,
            };
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    self.root_fd.as_raw_fd(),
                    c_rel.as_ptr(),
                    &how,
                    core::mem::size_of::<OpenHow>(),
                )
            };
            if fd < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
            }
        };
        let is_reg = |fd: &OwnedFd| -> Result<bool, RuntimeError> {
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
                return Err(RuntimeError::Executor(format!(
                    "fstat: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok((st.st_mode & libc::S_IFMT) == libc::S_IFREG)
        };

        match call.operation() {
            CallOperation::ReadFile => {
                let fd = open_one(libc::O_RDONLY as u64, 0)
                    .map_err(|e| RuntimeError::Executor(format!("openat2 read: {e}")))?;
                if !is_reg(&fd)? {
                    return Err(RuntimeError::Executor(
                        "target is not an ordinary file".into(),
                    ));
                }
                let f = std::fs::File::from(fd);
                let output = if let Some(slice) = call.read_slice() {
                    read_slice_bounded(f, slice)?
                } else {
                    read_bounded(f)?
                };
                Ok(FilesystemExecOutcome::Succeeded {
                    output,
                    effect_digest: None,
                })
            }
            CallOperation::ListDirectory => {
                let fd = open_one((libc::O_RDONLY | libc::O_DIRECTORY) as u64, 0)
                    .map_err(|e| RuntimeError::Executor(format!("openat2 dir: {e}")))?;
                let mut names = Vec::new();
                let dir_ptr = unsafe { libc::fdopendir(fd.as_raw_fd()) };
                if dir_ptr.is_null() {
                    return Err(RuntimeError::Executor("fdopendir failed".into()));
                }
                core::mem::forget(fd);
                let mut read_err = None;
                loop {
                    unsafe { *libc::__errno_location() = 0 };
                    let ent = unsafe { libc::readdir(dir_ptr) };
                    if ent.is_null() {
                        let errno = unsafe { *libc::__errno_location() };
                        if errno != 0 {
                            read_err = Some(std::io::Error::from_raw_os_error(errno));
                        }
                        break;
                    }
                    let name =
                        unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
                    if name == b"." || name == b".." {
                        continue;
                    }
                    if names.len() >= MAX_EXEC_DIR_ENTRIES {
                        read_err = Some(std::io::Error::other(
                            "directory entry count exceeds MAX_EXEC_DIR_ENTRIES",
                        ));
                        break;
                    }
                    names.push(name.to_vec());
                }
                unsafe { libc::closedir(dir_ptr) };
                if let Some(e) = read_err {
                    return Err(RuntimeError::Executor(format!("readdir failed: {e}")));
                }
                let encoded = encode_directory_output(names)?;
                if encoded.len() as u64 > MAX_EXEC_READ_BYTES {
                    return Err(RuntimeError::Executor(
                        "directory listing exceeds MAX_EXEC_READ_BYTES".into(),
                    ));
                }
                Ok(FilesystemExecOutcome::Succeeded {
                    output: encoded,
                    effect_digest: None,
                })
            }
            CallOperation::WriteFile => {
                let payload = call
                    .write_bytes()
                    .unwrap_or_else(|| call.content().as_bytes());
                let post_effect = || {
                    emit_effect_digest.then(|| compute_effect_digest(profile, payload).into_bytes())
                };
                if let Some(expected_pre) = call.expected_pre_state() {
                    if *expected_pre == [0u8; 64] {
                        match open_one(
                            (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL) as u64,
                            0o600,
                        ) {
                            Ok(fd) => {
                                let mut f = std::fs::File::from(fd);
                                f.write_all(payload)
                                    .and_then(|_| f.sync_all())
                                    .map_err(|e| RuntimeError::Executor(format!("write: {e}")))?;
                                return Ok(FilesystemExecOutcome::Succeeded {
                                    output: Vec::new(),
                                    effect_digest: post_effect(),
                                });
                            }
                            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                                let rfd = open_one(libc::O_RDONLY as u64, 0).map_err(|e2| {
                                    RuntimeError::Executor(format!("openat2 cas stat: {e2}"))
                                })?;
                                if !is_reg(&rfd)? {
                                    return Err(RuntimeError::Executor(
                                        "write target is not an ordinary file".into(),
                                    ));
                                }
                                let cur = read_bounded(std::fs::File::from(rfd))?;
                                let obs = compute_effect_digest(profile, &cur).into_bytes();
                                return Ok(FilesystemExecOutcome::PreconditionFailed {
                                    observed_effect_digest: obs,
                                });
                            }
                            Err(e) => {
                                return Err(RuntimeError::Executor(format!("openat2 create: {e}")));
                            }
                        }
                    }
                    match open_one(libc::O_RDWR as u64, 0) {
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                            return Ok(FilesystemExecOutcome::PreconditionFailed {
                                observed_effect_digest: [0u8; 64],
                            });
                        }
                        Err(e) => {
                            return Err(RuntimeError::Executor(format!("openat2 cas rdwr: {e}")));
                        }
                        Ok(fd) => {
                            if !is_reg(&fd)? {
                                return Err(RuntimeError::Executor(
                                    "write target is not an ordinary file".into(),
                                ));
                            }
                            let mut f = std::fs::File::from(fd);
                            let cur = read_bounded_ref(&f)?;
                            let obs = compute_effect_digest(profile, &cur).into_bytes();
                            if &obs != expected_pre {
                                return Ok(FilesystemExecOutcome::PreconditionFailed {
                                    observed_effect_digest: obs,
                                });
                            }
                            f.set_len(0)
                                .and_then(|()| f.seek(SeekFrom::Start(0)))
                                .and_then(|_| f.write_all(payload))
                                .and_then(|()| f.sync_all())
                                .map_err(|e| RuntimeError::Executor(format!("cas write: {e}")))?;
                            return Ok(FilesystemExecOutcome::Succeeded {
                                output: Vec::new(),
                                effect_digest: post_effect(),
                            });
                        }
                    }
                }
                let fd = match open_one(
                    (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL) as u64,
                    0o600,
                ) {
                    Ok(fd) => fd,
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                        let fd = open_one(libc::O_WRONLY as u64, 0)
                            .map_err(|e2| RuntimeError::Executor(format!("openat2 write: {e2}")))?;
                        if !is_reg(&fd)? {
                            return Err(RuntimeError::Executor(
                                "write target is not an ordinary file".into(),
                            ));
                        }
                        if unsafe { libc::ftruncate(fd.as_raw_fd(), 0) } < 0 {
                            return Err(RuntimeError::Executor(format!(
                                "ftruncate: {}",
                                std::io::Error::last_os_error()
                            )));
                        }
                        fd
                    }
                    Err(e) => return Err(RuntimeError::Executor(format!("openat2 create: {e}"))),
                };
                let mut f = std::fs::File::from(fd);
                f.write_all(payload)
                    .and_then(|_| f.sync_all())
                    .map_err(|e| RuntimeError::Executor(format!("write: {e}")))?;
                Ok(FilesystemExecOutcome::Succeeded {
                    output: Vec::new(),
                    effect_digest: post_effect(),
                })
            }
        }
    }
}

impl ResourceAdapter for WorkspaceExecutor {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_FILESYSTEM
    }

    fn executor_id(&self) -> &str {
        self.executor_id()
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        if call.namespace_id() != NAMESPACE_FILESYSTEM {
            return Err(RuntimeError::Executor(
                "WorkspaceExecutor supports only namespace_id 1".into(),
            ));
        }
        Ok(derive_filesystem_cost(call))
    }

    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let emit_eff = call.schema() >= SCHEMA_VERSION_V2;
        match self.run_call_v2(call, profile, emit_eff) {
            Ok(FilesystemExecOutcome::Succeeded {
                output,
                effect_digest,
            }) => AdapterExecOutcome::Succeeded {
                output,
                effect_digest,
            },
            Ok(FilesystemExecOutcome::PreconditionFailed {
                observed_effect_digest,
            }) => AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest: Some(observed_effect_digest),
            },
            Err(e) => AdapterExecOutcome::ConfirmedNoEffect(e),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn write_cooperative_file(
    current: &Path,
    call: &TypedToolCall,
    profile: ProfileId,
    emit_effect_digest: bool,
) -> Result<FilesystemExecOutcome, RuntimeError> {
    use std::io::Write;
    let payload = call
        .write_bytes()
        .unwrap_or_else(|| call.content().as_bytes());
    let post_effect =
        emit_effect_digest.then(|| compute_effect_digest(profile, payload).into_bytes());

    if let Some(expected_pre) = call.expected_pre_state() {
        return if *expected_pre == [0u8; 64] {
            cas_create_cooperative(current, payload, profile, post_effect)
        } else {
            cas_swap_cooperative(current, expected_pre, payload, profile, post_effect)
        };
    }

    if let Ok(meta) = std::fs::symlink_metadata(current) {
        if !meta.file_type().is_file() {
            return Err(RuntimeError::Executor(
                "write target is not an ordinary file".into(),
            ));
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(current)
            .map_err(|e| RuntimeError::Executor(format!("open write: {e}")))?;
        f.write_all(payload)
            .and_then(|_| f.sync_all())
            .map_err(|e| RuntimeError::Executor(format!("write: {e}")))?;
    } else {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(current)
            .map_err(|e| RuntimeError::Executor(format!("create_new: {e}")))?;
        f.write_all(payload)
            .and_then(|_| f.sync_all())
            .map_err(|e| RuntimeError::Executor(format!("write: {e}")))?;
    }
    Ok(FilesystemExecOutcome::Succeeded {
        output: Vec::new(),
        effect_digest: post_effect,
    })
}

#[cfg(not(target_os = "linux"))]
fn cas_create_cooperative(
    current: &Path,
    payload: &[u8],
    profile: ProfileId,
    post_effect: Option<[u8; 64]>,
) -> Result<FilesystemExecOutcome, RuntimeError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    match opts.open(current) {
        Ok(mut f) => {
            f.write_all(payload)
                .and_then(|()| f.sync_all())
                .map_err(|e| RuntimeError::Executor(format!("write: {e}")))?;
            Ok(FilesystemExecOutcome::Succeeded {
                output: Vec::new(),
                effect_digest: post_effect,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(current)
                .map_err(|e2| RuntimeError::Executor(format!("stat: {e2}")))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RuntimeError::Executor(
                    "write target is not an ordinary file".into(),
                ));
            }
            let rf = std::fs::File::open(current)
                .map_err(|e2| RuntimeError::Executor(format!("open cas read: {e2}")))?;
            let cur = read_bounded(rf)?;
            Ok(FilesystemExecOutcome::PreconditionFailed {
                observed_effect_digest: compute_effect_digest(profile, &cur).into_bytes(),
            })
        }
        Err(e) => Err(RuntimeError::Executor(format!("create_new: {e}"))),
    }
}

#[cfg(not(target_os = "linux"))]
fn cas_swap_cooperative(
    current: &Path,
    expected_pre: &[u8; 64],
    payload: &[u8],
    profile: ProfileId,
    post_effect: Option<[u8; 64]>,
) -> Result<FilesystemExecOutcome, RuntimeError> {
    use std::io::{Seek, SeekFrom, Write};
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = match opts.open(current) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FilesystemExecOutcome::PreconditionFailed {
                observed_effect_digest: [0u8; 64],
            });
        }
        Err(e) => return Err(RuntimeError::Executor(format!("open cas rdwr: {e}"))),
        Ok(f) => f,
    };
    let meta = f
        .metadata()
        .map_err(|e| RuntimeError::Executor(format!("fstat cas: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(RuntimeError::Executor(
            "write target is not an ordinary file".into(),
        ));
    }
    let cur = read_bounded_ref(&f)?;
    let obs = compute_effect_digest(profile, &cur).into_bytes();
    if &obs != expected_pre {
        return Ok(FilesystemExecOutcome::PreconditionFailed {
            observed_effect_digest: obs,
        });
    }
    f.set_len(0)
        .and_then(|()| f.seek(SeekFrom::Start(0)))
        .and_then(|_| f.write_all(payload))
        .and_then(|()| f.sync_all())
        .map_err(|e| RuntimeError::Executor(format!("cas write: {e}")))?;
    Ok(FilesystemExecOutcome::Succeeded {
        output: Vec::new(),
        effect_digest: post_effect,
    })
}

fn read_bounded(file: std::fs::File) -> Result<Vec<u8>, RuntimeError> {
    read_bounded_ref(&file)
}

fn read_bounded_ref(mut file: &std::fs::File) -> Result<Vec<u8>, RuntimeError> {
    let mut buf = Vec::new();
    (&mut file)
        .take(MAX_EXEC_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| RuntimeError::Executor(format!("read: {e}")))?;
    if buf.len() as u64 > MAX_EXEC_READ_BYTES {
        return Err(RuntimeError::Executor(
            "read output exceeds MAX_EXEC_READ_BYTES".into(),
        ));
    }
    Ok(buf)
}

fn read_slice_bounded(file: std::fs::File, slice: ReadSlice) -> Result<Vec<u8>, RuntimeError> {
    let meta = file
        .metadata()
        .map_err(|e| RuntimeError::Executor(format!("fstat read_slice: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(RuntimeError::Executor(
            "target is not an ordinary file".into(),
        ));
    }
    let total_size = meta.len();
    if total_size > MAX_EXEC_READ_BYTES {
        return Err(RuntimeError::Executor(
            "file size exceeds MAX_EXEC_READ_BYTES".into(),
        ));
    }
    let want = slice.expected_len(total_size);
    let mut buf = vec![0u8; want];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut filled = 0usize;
        while filled < want {
            let n = file
                .read_at(&mut buf[filled..], slice.offset() + filled as u64)
                .map_err(|e| RuntimeError::Executor(format!("pread: {e}")))?;
            if n == 0 {
                return Err(RuntimeError::Executor(
                    "concurrent truncation during slice read".into(),
                ));
            }
            filled += n;
        }
        if slice.offset().saturating_add(want as u64) >= total_size {
            let mut extra = [0u8; 1];
            let tail = file
                .read_at(&mut extra, total_size)
                .map_err(|e| RuntimeError::Executor(format!("pread eof check: {e}")))?;
            if tail != 0 {
                return Err(RuntimeError::Executor(
                    "concurrent file growth during slice read".into(),
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        use std::io::{Seek, SeekFrom};
        let mut file = file;
        if want > 0 {
            file.seek(SeekFrom::Start(slice.offset()))
                .map_err(|e| RuntimeError::Executor(format!("seek: {e}")))?;
            file.read_exact(&mut buf)
                .map_err(|e| RuntimeError::Executor(format!("read_exact: {e}")))?;
        }
    }
    Ok(encode_read_slice_output(total_size, &buf))
}
