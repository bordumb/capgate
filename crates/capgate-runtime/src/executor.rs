//! Immutable invocation binding and built-in filesystem executor (Spec 0001 §4.D.1).
//!
//! Enforced mode uses Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)`
//! with `O_NONBLOCK` before `fstat`, bounded reads, and checked `readdir` errno.
//! Non-Linux hosts must explicitly select cooperative mode.

use crate::RuntimeError;
use crate::adapter::{AdapterExecOutcome, ResourceAdapter, derive_idempotency_key};
use crate::local_session::{BackingReadError, BackingTreeReader, SnapshotEntryKind};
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

/// Maximum bytes read from a single whole-file `read_file` or `list_directory` execution (16 MiB).
pub const MAX_EXEC_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum target file size addressable via bounded `ReadSlice` reads (64 MiB, Spec 0036 §3.2).
pub const MAX_EXEC_SLICE_FILE_BYTES: u64 = 64 * 1024 * 1024;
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

    pub(crate) fn namespace_id(&self) -> u16 {
        self.call.namespace_id()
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

    /// Execute a claimed non-filesystem [`ResourceAdapter`] invocation outside the gateway
    /// state mutex on a leased worker thread (`Spec 0035 §3.3`).
    pub(crate) fn execute_adapter_with_timeout_leased(
        self,
        adapter: Arc<dyn ResourceAdapter>,
        timeout: std::time::Duration,
        lock_lease: Option<Arc<crate::state::DbInodeLock>>,
    ) -> Result<AdapterExecOutcome, ExecutionTimeoutError> {
        let profile = self.profile;
        let idk = derive_idempotency_key(&self.deployment, self.auth_receipt_id, self.attempt_id);
        let call = self.call;
        let (rx, handle) = spawn_leased_worker("capgate-adapter", lock_lease, move || {
            adapter.execute(&idk, &call, profile)
        })?;
        await_leased_worker(rx, handle, timeout)
    }

    pub(crate) fn execute_v2_with_timeout_leased(
        self,
        executor: &WorkspaceExecutor,
        adapters: &BTreeMap<u16, Arc<dyn ResourceAdapter>>,
        timeout: std::time::Duration,
        lock_lease: Option<Arc<crate::state::DbInodeLock>>,
    ) -> Result<AdapterExecOutcome, ExecutionTimeoutError> {
        let ns = self.call.namespace_id();
        let profile = self.profile;
        let emit_eff = self.emit_effect_digest;
        let idk = derive_idempotency_key(&self.deployment, self.auth_receipt_id, self.attempt_id);
        let call = self.call;
        let (rx, handle) = if ns == NAMESPACE_FILESYSTEM {
            let exec_clone = executor
                .try_clone_handle()
                .map_err(ExecutionTimeoutError::Failed)?;
            spawn_leased_worker("capgate-exec", lock_lease, move || {
                exec_clone.execute_filesystem_call(&call, profile, emit_eff)
            })?
        } else {
            let adapter = Arc::clone(adapters.get(&ns).ok_or_else(|| {
                ExecutionTimeoutError::Failed(RuntimeError::Executor(format!(
                    "unregistered adapter namespace_id {ns}"
                )))
            })?);
            spawn_leased_worker("capgate-adapter", lock_lease, move || {
                adapter.execute(&idk, &call, profile)
            })?
        };
        await_leased_worker(rx, handle, timeout)
    }

    fn execute_with_timeout_inner(
        self,
        executor: &WorkspaceExecutor,
        timeout: std::time::Duration,
        lock_lease: Option<std::sync::Arc<crate::state::DbInodeLock>>,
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

fn await_leased_worker(
    rx: std::sync::mpsc::Receiver<AdapterExecOutcome>,
    handle: std::thread::JoinHandle<()>,
    timeout: std::time::Duration,
) -> Result<AdapterExecOutcome, ExecutionTimeoutError> {
    match rx.recv_timeout(timeout) {
        Ok(outcome) => {
            let _ = handle.join();
            Ok(outcome)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
            Err(ExecutionTimeoutError::Failed(RuntimeError::Executor(
                "execution worker panicked or disconnected".into(),
            )))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(ExecutionTimeoutError::TimedOut(handle))
        }
    }
}

fn spawn_leased_worker<T: Send + 'static>(
    name: &str,
    lock_lease: Option<Arc<crate::state::DbInodeLock>>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<(std::sync::mpsc::Receiver<T>, std::thread::JoinHandle<()>), ExecutionTimeoutError> {
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _lease = lock_lease;
            let _ = tx.send(work());
        })
        .map_err(|e| {
            ExecutionTimeoutError::Failed(RuntimeError::Executor(format!("spawn {name}: {e}")))
        })?;
    Ok((rx, handle))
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

#[derive(Debug)]
pub(crate) enum FilesystemError {
    PreMutation(RuntimeError),
    PostMutation(RuntimeError),
}

impl FilesystemError {
    fn into_runtime(self) -> RuntimeError {
        match self {
            Self::PreMutation(e) | Self::PostMutation(e) => e,
        }
    }
}

impl From<capgate_protocol::ProtocolError> for FilesystemError {
    fn from(e: capgate_protocol::ProtocolError) -> Self {
        Self::PreMutation(RuntimeError::Protocol(e))
    }
}

/// Pinned workspace root executor.
pub struct WorkspaceExecutor {
    root: std::path::PathBuf,
    exec_root: std::path::PathBuf,
    backing_reader: Option<Arc<dyn BackingTreeReader>>,
    mode: EnforcementMode,
    executor_id: String,
    #[cfg(target_os = "linux")]
    root_fd: std::os::fd::OwnedFd,
    #[cfg(target_os = "linux")]
    exec_root_fd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
fn open_linux_dir_fd(path: &Path) -> Result<std::os::fd::OwnedFd, RuntimeError> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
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
    Ok(unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw_fd) })
}

impl WorkspaceExecutor {
    pub fn open(
        root: &Path,
        mode: EnforcementMode,
        executor_id: &str,
    ) -> Result<Self, RuntimeError> {
        Self::open_with_materialized_view(root, root, mode, executor_id)
    }

    /// Open an executor whose live identity binding stays pinned to `bound_root` while read-only
    /// session reads and listings execute against `materialized_view_root` (`Spec 0036 §3.2`).
    pub fn open_with_materialized_view(
        bound_root: &Path,
        materialized_view_root: &Path,
        mode: EnforcementMode,
        executor_id: &str,
    ) -> Result<Self, RuntimeError> {
        Self::open_inner(bound_root, materialized_view_root, None, mode, executor_id)
    }

    /// Open an executor whose live identity binding stays pinned to `bound_root` while read-only
    /// session reads and listings stream lazily through `backing` (`Spec 0037 §3.2`).
    pub fn open_with_backing_reader(
        bound_root: &Path,
        backing: Arc<dyn BackingTreeReader>,
        mode: EnforcementMode,
        executor_id: &str,
    ) -> Result<Self, RuntimeError> {
        Self::open_inner(bound_root, bound_root, Some(backing), mode, executor_id)
    }

    fn open_inner(
        bound_root: &Path,
        materialized_view_root: &Path,
        backing_reader: Option<Arc<dyn BackingTreeReader>>,
        mode: EnforcementMode,
        executor_id: &str,
    ) -> Result<Self, RuntimeError> {
        if !bound_root.is_dir() || !materialized_view_root.is_dir() {
            return Err(RuntimeError::Executor(
                "workspace root is not a directory".into(),
            ));
        }
        let canon = std::fs::canonicalize(bound_root)
            .map_err(|e| RuntimeError::Executor(format!("canonicalize root: {e}")))?;
        let exec_canon = std::fs::canonicalize(materialized_view_root)
            .map_err(|e| RuntimeError::Executor(format!("canonicalize view root: {e}")))?;
        #[cfg(not(target_os = "linux"))]
        {
            verify_non_linux_executor_mode(mode)?;
            Ok(Self {
                root: canon,
                exec_root: exec_canon,
                backing_reader,
                mode,
                executor_id: executor_id.to_string(),
            })
        }
        #[cfg(target_os = "linux")]
        {
            let root_fd = open_linux_dir_fd(bound_root)?;
            let exec_root_fd = open_linux_dir_fd(materialized_view_root)?;
            Ok(Self {
                root: canon,
                exec_root: exec_canon,
                backing_reader,
                mode,
                executor_id: executor_id.to_string(),
                root_fd,
                exec_root_fd,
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
                exec_root: self.exec_root.clone(),
                backing_reader: self.backing_reader.clone(),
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
            let exec_cloned = self
                .exec_root_fd
                .try_clone()
                .map_err(|e| RuntimeError::Executor(format!("clone view root fd: {e}")))?;
            Ok(Self {
                root: self.root.clone(),
                exec_root: self.exec_root.clone(),
                backing_reader: self.backing_reader.clone(),
                mode: self.mode,
                executor_id: self.executor_id.clone(),
                root_fd: cloned,
                exec_root_fd: exec_cloned,
            })
        }
    }

    fn run_call(&self, call: &TypedToolCall) -> Result<Vec<u8>, RuntimeError> {
        match self
            .run_call_v2(call, ProfileId::Default, false)
            .map_err(FilesystemError::into_runtime)?
        {
            FilesystemExecOutcome::Succeeded { output, .. } => Ok(output),
            FilesystemExecOutcome::PreconditionFailed { .. } => Err(RuntimeError::Executor(
                "expected_pre_state CAS precondition failed".into(),
            )),
        }
    }

    pub(crate) fn execute_filesystem_call(
        &self,
        call: &TypedToolCall,
        profile: ProfileId,
        emit_effect_digest: bool,
    ) -> AdapterExecOutcome {
        match self.run_call_v2(call, profile, emit_effect_digest) {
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
            Err(FilesystemError::PreMutation(e)) => AdapterExecOutcome::ConfirmedNoEffect(e),
            Err(FilesystemError::PostMutation(e)) => AdapterExecOutcome::Uncertain(e),
        }
    }

    pub(crate) fn run_call_v2(
        &self,
        call: &TypedToolCall,
        profile: ProfileId,
        emit_effect_digest: bool,
    ) -> Result<FilesystemExecOutcome, FilesystemError> {
        if call.namespace_id() != NAMESPACE_FILESYSTEM {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                "WorkspaceExecutor supports only namespace_id 1 (filesystem)".into(),
            )));
        }
        if let Some(ref reader) = self.backing_reader
            && let Some(op @ (CallOperation::ReadFile | CallOperation::ListDirectory)) =
                call.operation_opt()
        {
            return run_backing_read_call(reader.as_ref(), call, op);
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
    ) -> Result<FilesystemExecOutcome, FilesystemError> {
        let op = call.operation_opt().ok_or_else(|| {
            FilesystemError::PreMutation(RuntimeError::Executor(
                "WorkspaceExecutor requires a filesystem operation".into(),
            ))
        })?;
        let base_root = match op {
            CallOperation::ReadFile | CallOperation::ListDirectory => &self.exec_root,
            CallOperation::WriteFile => &self.root,
        };
        let current = resolve_cooperative_target(base_root, call.resource().path_str(), op)?;
        match op {
            CallOperation::ReadFile => read_cooperative_file(&current, call.read_slice()),
            CallOperation::ListDirectory => list_cooperative_dir(&current),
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
    ) -> Result<FilesystemExecOutcome, FilesystemError> {
        let op = call.operation_opt().ok_or_else(|| {
            FilesystemError::PreMutation(RuntimeError::Executor(
                "WorkspaceExecutor requires a filesystem operation".into(),
            ))
        })?;
        let c_rel = std::ffi::CString::new(call.resource().path_bytes()).map_err(|_| {
            FilesystemError::PreMutation(RuntimeError::Executor("path contains NUL".into()))
        })?;
        match op {
            CallOperation::ReadFile => {
                linux_read_file(&self.exec_root_fd, &c_rel, call.read_slice())
            }
            CallOperation::ListDirectory => linux_list_dir(&self.exec_root_fd, &c_rel),
            CallOperation::WriteFile => {
                linux_write_file(&self.root_fd, &c_rel, call, profile, emit_effect_digest)
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn verify_non_linux_executor_mode(mode: EnforcementMode) -> Result<(), RuntimeError> {
    if mode != EnforcementMode::Enforced {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let caps = capgate_files::HostContainmentCapabilities::probe();
        if !caps.enforced_ready() {
            return Err(RuntimeError::Executor(format!(
                "enforced mode on macOS requires CapgateFS and Seatbelt (missing: {})",
                caps.missing_enforced_prerequisites().join(", ")
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(RuntimeError::Executor(
            "enforced mode requires Linux openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV); \
             select cooperative mode explicitly on non-Linux hosts"
                .into(),
        ))
    }
}

fn run_backing_read_call(
    reader: &dyn BackingTreeReader,
    call: &TypedToolCall,
    op: CallOperation,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    let rel = call.resource().path_str();
    match op {
        CallOperation::ReadFile => read_backing_file(reader, rel, call.read_slice()),
        CallOperation::ListDirectory => list_backing_dir(reader, rel),
        CallOperation::WriteFile => Err(FilesystemError::PreMutation(RuntimeError::Executor(
            "read-only backing reader cannot execute WriteFile".into(),
        ))),
    }
}

fn read_backing_file(
    reader: &dyn BackingTreeReader,
    rel: &str,
    read_slice: Option<ReadSlice>,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    let total_size = reader.verify_pin(rel).map_err(backing_err_to_fs)?;
    let output = if let Some(slice) = read_slice {
        let want = slice.expected_len(total_size);
        let data = if want == 0 {
            Vec::new()
        } else {
            reader
                .read_at(rel, slice.offset(), want)
                .map_err(backing_err_to_fs)?
        };
        encode_read_slice_output(total_size, &data)
    } else {
        if total_size > MAX_EXEC_READ_BYTES {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                format!("file exceeds MAX_EXEC_READ_BYTES ({total_size} > {MAX_EXEC_READ_BYTES})"),
            )));
        }
        reader
            .read_full_bounded(rel, MAX_EXEC_READ_BYTES)
            .map_err(backing_err_to_fs)?
    };
    Ok(FilesystemExecOutcome::Succeeded {
        output,
        effect_digest: None,
    })
}

fn list_backing_dir(
    reader: &dyn BackingTreeReader,
    rel: &str,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    if !rel.is_empty() {
        let meta = reader.index().get(rel).ok_or_else(|| {
            FilesystemError::PreMutation(RuntimeError::Executor(
                "backing directory not found".into(),
            ))
        })?;
        if meta.kind != SnapshotEntryKind::Dir {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                "backing target is not a directory".into(),
            )));
        }
    }
    let names = reader.list_children(rel);
    if names.len() > MAX_EXEC_DIR_ENTRIES {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            format!("directory exceeds MAX_EXEC_DIR_ENTRIES ({MAX_EXEC_DIR_ENTRIES})"),
        )));
    }
    let raw_names: Vec<Vec<u8>> = names.into_iter().map(String::into_bytes).collect();
    Ok(FilesystemExecOutcome::Succeeded {
        output: encode_directory_output(raw_names)?,
        effect_digest: None,
    })
}

fn backing_err_to_fs(err: BackingReadError) -> FilesystemError {
    FilesystemError::PreMutation(RuntimeError::Executor(err.to_string()))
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
        self.execute_filesystem_call(call, profile, emit_eff)
    }
}

#[cfg(test)]
thread_local! {
    static FAIL_AFTER_MUTATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(unix)]
fn lock_file_exclusive(file: &std::fs::File) -> Result<(), RuntimeError> {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: `file` owns a live descriptor for the duration of this call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(RuntimeError::Executor(format!("flock write target: {err}")));
    }
}

#[cfg(not(unix))]
fn lock_file_exclusive(_file: &std::fs::File) -> Result<(), RuntimeError> {
    Ok(())
}

/// Write `payload` onto a freshly created (`O_CREAT | O_EXCL`) descriptor. Any failure after
/// `O_CREAT` has already mutated directory state on disk and MUST return `PostMutation`.
fn write_newly_created_fd(mut f: std::fs::File, payload: &[u8]) -> Result<(), FilesystemError> {
    use std::io::Write;
    lock_file_exclusive(&f).map_err(FilesystemError::PostMutation)?;
    #[cfg(test)]
    if FAIL_AFTER_MUTATION.replace(false) {
        return Err(FilesystemError::PostMutation(RuntimeError::Executor(
            "injected post-create I/O failure".into(),
        )));
    }
    f.write_all(payload)
        .and_then(|()| f.sync_all())
        .map_err(|e| FilesystemError::PostMutation(RuntimeError::Executor(format!("write: {e}"))))
}

/// Overwrite an already-validated, exclusively locked regular file descriptor from offset `0`
/// before adjusting length to `payload.len()`, so pre-write errors stay `PreMutation` while any
/// failure during or after `write_all` / `set_len` / `sync_all` returns `PostMutation`.
fn overwrite_locked_regular_fd(
    f: &mut std::fs::File,
    payload: &[u8],
) -> Result<(), FilesystemError> {
    use std::io::{Seek, SeekFrom, Write};
    f.seek(SeekFrom::Start(0))
        .map_err(|e| FilesystemError::PreMutation(RuntimeError::Executor(format!("seek: {e}"))))?;
    #[cfg(test)]
    if FAIL_AFTER_MUTATION.replace(false) {
        let _ = f.write_all(&payload[..payload.len().min(1)]);
        return Err(FilesystemError::PostMutation(RuntimeError::Executor(
            "injected mid-overwrite I/O failure".into(),
        )));
    }
    f.write_all(payload)
        .and_then(|()| f.set_len(payload.len() as u64))
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            FilesystemError::PostMutation(RuntimeError::Executor(format!("overwrite: {e}")))
        })
}

#[cfg(not(target_os = "linux"))]
fn resolve_cooperative_target(
    root: &Path,
    rel_path: &str,
    op: CallOperation,
) -> Result<std::path::PathBuf, FilesystemError> {
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(root)
            .map_err(|e| {
                FilesystemError::PreMutation(RuntimeError::Executor(format!("stat root: {e}")))
            })?
            .dev()
    };
    let mut current = root.to_path_buf();
    let components: Vec<&str> = rel_path.split('/').collect();
    for (i, comp) in components.iter().enumerate() {
        current.push(comp);
        let is_last = i + 1 == components.len();
        if is_last && op == CallOperation::WriteFile {
            // The final leaf is validated atomically on the open descriptor with O_NOFOLLOW.
            break;
        }
        let meta = std::fs::symlink_metadata(&current).map_err(|e| {
            FilesystemError::PreMutation(RuntimeError::Executor(format!("stat {comp}: {e}")))
        })?;
        if meta.file_type().is_symlink() {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                "symlink rejected".into(),
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() != root_dev {
                return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                    "cross-device mount traversal rejected".into(),
                )));
            }
        }
        if !is_last && !meta.is_dir() {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                "parent component not directory".into(),
            )));
        }
    }
    Ok(current)
}

#[cfg(not(target_os = "linux"))]
fn open_cooperative_nofollow(
    path: &Path,
    read: bool,
    write: bool,
) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(read).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path)
}

#[cfg(not(target_os = "linux"))]
fn open_cooperative_create_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

#[cfg(not(target_os = "linux"))]
fn read_cooperative_file(
    current: &Path,
    slice: Option<ReadSlice>,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    let f = open_cooperative_nofollow(current, true, false).map_err(|e| {
        FilesystemError::PreMutation(RuntimeError::Executor(format!("open read: {e}")))
    })?;
    let meta = f
        .metadata()
        .map_err(|e| FilesystemError::PreMutation(RuntimeError::Executor(format!("fstat: {e}"))))?;
    if !meta.file_type().is_file() {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            "target is not an ordinary file".into(),
        )));
    }
    let output = if let Some(s) = slice {
        read_slice_bounded(f, s).map_err(FilesystemError::PreMutation)?
    } else {
        read_bounded(f).map_err(FilesystemError::PreMutation)?
    };
    Ok(FilesystemExecOutcome::Succeeded {
        output,
        effect_digest: None,
    })
}

#[cfg(not(target_os = "linux"))]
fn list_cooperative_dir(current: &Path) -> Result<FilesystemExecOutcome, FilesystemError> {
    let meta = std::fs::symlink_metadata(current)
        .map_err(|e| FilesystemError::PreMutation(RuntimeError::Executor(format!("stat: {e}"))))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            "target is not a directory".into(),
        )));
    }
    let mut names = Vec::new();
    let entries = std::fs::read_dir(current).map_err(|e| {
        FilesystemError::PreMutation(RuntimeError::Executor(format!("readdir: {e}")))
    })?;
    for entry in entries {
        if names.len() >= MAX_EXEC_DIR_ENTRIES {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                "directory entry count exceeds MAX_EXEC_DIR_ENTRIES".into(),
            )));
        }
        let entry = entry.map_err(|e| {
            FilesystemError::PreMutation(RuntimeError::Executor(format!("dirent: {e}")))
        })?;
        use std::os::unix::ffi::OsStrExt;
        names.push(entry.file_name().as_bytes().to_vec());
    }
    let encoded = encode_directory_output(names)?;
    if encoded.len() as u64 > MAX_EXEC_READ_BYTES {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            "directory listing exceeds MAX_EXEC_READ_BYTES".into(),
        )));
    }
    Ok(FilesystemExecOutcome::Succeeded {
        output: encoded,
        effect_digest: None,
    })
}

#[cfg(not(target_os = "linux"))]
fn write_cooperative_file(
    current: &Path,
    call: &TypedToolCall,
    profile: ProfileId,
    emit_effect_digest: bool,
) -> Result<FilesystemExecOutcome, FilesystemError> {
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

    match open_cooperative_create_new(current) {
        Ok(f) => {
            write_newly_created_fd(f, payload)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut f = open_cooperative_nofollow(current, false, true).map_err(|e2| {
                FilesystemError::PreMutation(RuntimeError::Executor(format!("open write: {e2}")))
            })?;
            let meta = f.metadata().map_err(|e2| {
                FilesystemError::PreMutation(RuntimeError::Executor(format!("fstat write: {e2}")))
            })?;
            if !meta.file_type().is_file() {
                return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                    "write target is not an ordinary file".into(),
                )));
            }
            lock_file_exclusive(&f).map_err(FilesystemError::PreMutation)?;
            overwrite_locked_regular_fd(&mut f, payload)?;
        }
        Err(e) => {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                format!("create_new: {e}"),
            )));
        }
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
) -> Result<FilesystemExecOutcome, FilesystemError> {
    match open_cooperative_create_new(current) {
        Ok(f) => {
            write_newly_created_fd(f, payload)?;
            Ok(FilesystemExecOutcome::Succeeded {
                output: Vec::new(),
                effect_digest: post_effect,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let rf = open_cooperative_nofollow(current, true, false).map_err(|e2| {
                FilesystemError::PreMutation(RuntimeError::Executor(format!("open cas read: {e2}")))
            })?;
            let meta = rf.metadata().map_err(|e2| {
                FilesystemError::PreMutation(RuntimeError::Executor(format!("fstat cas: {e2}")))
            })?;
            if !meta.file_type().is_file() {
                return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                    "write target is not an ordinary file".into(),
                )));
            }
            let cur = read_bounded(rf).map_err(FilesystemError::PreMutation)?;
            Ok(FilesystemExecOutcome::PreconditionFailed {
                observed_effect_digest: compute_effect_digest(profile, &cur).into_bytes(),
            })
        }
        Err(e) => Err(FilesystemError::PreMutation(RuntimeError::Executor(
            format!("create_new: {e}"),
        ))),
    }
}

#[cfg(not(target_os = "linux"))]
fn cas_swap_cooperative(
    current: &Path,
    expected_pre: &[u8; 64],
    payload: &[u8],
    profile: ProfileId,
    post_effect: Option<[u8; 64]>,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    let mut f = match open_cooperative_nofollow(current, true, true) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FilesystemExecOutcome::PreconditionFailed {
                observed_effect_digest: [0u8; 64],
            });
        }
        Err(e) => {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                format!("open cas rdwr: {e}"),
            )));
        }
        Ok(f) => f,
    };
    let meta = f.metadata().map_err(|e| {
        FilesystemError::PreMutation(RuntimeError::Executor(format!("fstat cas: {e}")))
    })?;
    if !meta.file_type().is_file() {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            "write target is not an ordinary file".into(),
        )));
    }
    lock_file_exclusive(&f).map_err(FilesystemError::PreMutation)?;
    let cur = read_bounded_ref(&f).map_err(FilesystemError::PreMutation)?;
    let obs = compute_effect_digest(profile, &cur).into_bytes();
    if &obs != expected_pre {
        return Ok(FilesystemExecOutcome::PreconditionFailed {
            observed_effect_digest: obs,
        });
    }
    overwrite_locked_regular_fd(&mut f, payload)?;
    Ok(FilesystemExecOutcome::Succeeded {
        output: Vec::new(),
        effect_digest: post_effect,
    })
}

#[cfg(target_os = "linux")]
fn linux_openat2_one(
    root_fd: &std::os::fd::OwnedFd,
    c_rel: &std::ffi::CStr,
    flags: u64,
    mode: u64,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_MASK: u64 = 0x01 | 0x04 | 0x08;
    let how = OpenHow {
        flags: flags | (libc::O_CLOEXEC as u64) | (libc::O_NONBLOCK as u64),
        mode,
        resolve: RESOLVE_MASK,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd.as_raw_fd(),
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
}

#[cfg(target_os = "linux")]
fn linux_ensure_reg(fd: &std::os::fd::OwnedFd, msg: &'static str) -> Result<(), FilesystemError> {
    use std::os::fd::AsRawFd;
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            format!("fstat: {}", std::io::Error::last_os_error()),
        )));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            msg.into(),
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_read_file(
    root_fd: &std::os::fd::OwnedFd,
    c_rel: &std::ffi::CStr,
    slice: Option<ReadSlice>,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    let fd = linux_openat2_one(root_fd, c_rel, libc::O_RDONLY as u64, 0).map_err(|e| {
        FilesystemError::PreMutation(RuntimeError::Executor(format!("openat2 read: {e}")))
    })?;
    linux_ensure_reg(&fd, "target is not an ordinary file")?;
    let f = std::fs::File::from(fd);
    let output = if let Some(s) = slice {
        read_slice_bounded(f, s).map_err(FilesystemError::PreMutation)?
    } else {
        read_bounded(f).map_err(FilesystemError::PreMutation)?
    };
    Ok(FilesystemExecOutcome::Succeeded {
        output,
        effect_digest: None,
    })
}

#[cfg(target_os = "linux")]
fn linux_list_dir(
    root_fd: &std::os::fd::OwnedFd,
    c_rel: &std::ffi::CStr,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    use std::os::fd::AsRawFd;
    let fd = linux_openat2_one(
        root_fd,
        c_rel,
        (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
        0,
    )
    .map_err(|e| {
        FilesystemError::PreMutation(RuntimeError::Executor(format!("openat2 dir: {e}")))
    })?;
    let dir_ptr = unsafe { libc::fdopendir(fd.as_raw_fd()) };
    if dir_ptr.is_null() {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            "fdopendir failed".into(),
        )));
    }
    core::mem::forget(fd);
    let mut names = Vec::new();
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
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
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
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            format!("readdir failed: {e}"),
        )));
    }
    let encoded = encode_directory_output(names)?;
    if encoded.len() as u64 > MAX_EXEC_READ_BYTES {
        return Err(FilesystemError::PreMutation(RuntimeError::Executor(
            "directory listing exceeds MAX_EXEC_READ_BYTES".into(),
        )));
    }
    Ok(FilesystemExecOutcome::Succeeded {
        output: encoded,
        effect_digest: None,
    })
}

#[cfg(target_os = "linux")]
fn linux_write_file(
    root_fd: &std::os::fd::OwnedFd,
    c_rel: &std::ffi::CStr,
    call: &TypedToolCall,
    profile: ProfileId,
    emit_effect_digest: bool,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    let payload = call
        .write_bytes()
        .unwrap_or_else(|| call.content().as_bytes());
    let post_effect =
        emit_effect_digest.then(|| compute_effect_digest(profile, payload).into_bytes());
    if let Some(expected_pre) = call.expected_pre_state() {
        return if *expected_pre == [0u8; 64] {
            linux_cas_create(root_fd, c_rel, payload, profile, post_effect)
        } else {
            linux_cas_swap(root_fd, c_rel, expected_pre, payload, profile, post_effect)
        };
    }
    let create_flags = (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL) as u64;
    match linux_openat2_one(root_fd, c_rel, create_flags, 0o600) {
        Ok(fd) => {
            write_newly_created_fd(std::fs::File::from(fd), payload)?;
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let fd = linux_openat2_one(root_fd, c_rel, libc::O_WRONLY as u64, 0).map_err(|e2| {
                FilesystemError::PreMutation(RuntimeError::Executor(format!("openat2 write: {e2}")))
            })?;
            linux_ensure_reg(&fd, "write target is not an ordinary file")?;
            let mut f = std::fs::File::from(fd);
            lock_file_exclusive(&f).map_err(FilesystemError::PreMutation)?;
            overwrite_locked_regular_fd(&mut f, payload)?;
        }
        Err(e) => {
            return Err(FilesystemError::PreMutation(RuntimeError::Executor(
                format!("openat2 create: {e}"),
            )));
        }
    }
    Ok(FilesystemExecOutcome::Succeeded {
        output: Vec::new(),
        effect_digest: post_effect,
    })
}

#[cfg(target_os = "linux")]
fn linux_cas_create(
    root_fd: &std::os::fd::OwnedFd,
    c_rel: &std::ffi::CStr,
    payload: &[u8],
    profile: ProfileId,
    post_effect: Option<[u8; 64]>,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    let create_flags = (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL) as u64;
    match linux_openat2_one(root_fd, c_rel, create_flags, 0o600) {
        Ok(fd) => {
            write_newly_created_fd(std::fs::File::from(fd), payload)?;
            Ok(FilesystemExecOutcome::Succeeded {
                output: Vec::new(),
                effect_digest: post_effect,
            })
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let rfd =
                linux_openat2_one(root_fd, c_rel, libc::O_RDONLY as u64, 0).map_err(|e2| {
                    FilesystemError::PreMutation(RuntimeError::Executor(format!(
                        "openat2 cas stat: {e2}"
                    )))
                })?;
            linux_ensure_reg(&rfd, "write target is not an ordinary file")?;
            let cur =
                read_bounded(std::fs::File::from(rfd)).map_err(FilesystemError::PreMutation)?;
            Ok(FilesystemExecOutcome::PreconditionFailed {
                observed_effect_digest: compute_effect_digest(profile, &cur).into_bytes(),
            })
        }
        Err(e) => Err(FilesystemError::PreMutation(RuntimeError::Executor(
            format!("openat2 create: {e}"),
        ))),
    }
}

#[cfg(target_os = "linux")]
fn linux_cas_swap(
    root_fd: &std::os::fd::OwnedFd,
    c_rel: &std::ffi::CStr,
    expected_pre: &[u8; 64],
    payload: &[u8],
    profile: ProfileId,
    post_effect: Option<[u8; 64]>,
) -> Result<FilesystemExecOutcome, FilesystemError> {
    match linux_openat2_one(root_fd, c_rel, libc::O_RDWR as u64, 0) {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            Ok(FilesystemExecOutcome::PreconditionFailed {
                observed_effect_digest: [0u8; 64],
            })
        }
        Err(e) => Err(FilesystemError::PreMutation(RuntimeError::Executor(
            format!("openat2 cas rdwr: {e}"),
        ))),
        Ok(fd) => {
            linux_ensure_reg(&fd, "write target is not an ordinary file")?;
            let mut f = std::fs::File::from(fd);
            lock_file_exclusive(&f).map_err(FilesystemError::PreMutation)?;
            let cur = read_bounded_ref(&f).map_err(FilesystemError::PreMutation)?;
            let obs = compute_effect_digest(profile, &cur).into_bytes();
            if &obs != expected_pre {
                return Ok(FilesystemExecOutcome::PreconditionFailed {
                    observed_effect_digest: obs,
                });
            }
            overwrite_locked_regular_fd(&mut f, payload)?;
            Ok(FilesystemExecOutcome::Succeeded {
                output: Vec::new(),
                effect_digest: post_effect,
            })
        }
    }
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
    if total_size > MAX_EXEC_SLICE_FILE_BYTES {
        return Err(RuntimeError::Executor(
            "file size exceeds MAX_EXEC_SLICE_FILE_BYTES".into(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_protocol::{AdapterCallV2, MatchMode, ResourceScope};

    #[test]
    fn workspace_executor_separates_pre_mutation_zero_effect_from_post_mutation_uncertainty() {
        let mut rnd = [0u8; 6];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("cg-exec-{}", capgate_protocol::to_hex(&rnd)));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("sub"), dir.join("sym.txt")).unwrap();

        let exec = WorkspaceExecutor::open(&dir, EnforcementMode::Cooperative, "local").unwrap();

        // 1. Pre-mutation errors (missing read target, directory/symlink write target) -> ConfirmedNoEffect.
        let missing_read = TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "missing.txt").unwrap(),
            None,
        )
        .unwrap();
        assert!(matches!(
            exec.execute(&[1; 32], &missing_read, ProfileId::Default),
            AdapterExecOutcome::ConfirmedNoEffect(_)
        ));

        let dir_write = TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "sub").unwrap(),
            Some("nope".into()),
        )
        .unwrap();
        assert!(matches!(
            exec.execute(&[2; 32], &dir_write, ProfileId::Default),
            AdapterExecOutcome::ConfirmedNoEffect(_)
        ));

        #[cfg(unix)]
        {
            let sym_write = TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::WriteFile,
                ResourceScope::parse_fs(MatchMode::Exact, "sym.txt").unwrap(),
                Some("nope".into()),
            )
            .unwrap();
            assert!(matches!(
                exec.execute(&[3; 32], &sym_write, ProfileId::Default),
                AdapterExecOutcome::ConfirmedNoEffect(_)
            ));
        }

        // 2. Post-create failure (after O_CREAT created new.txt) -> Uncertain (never ConfirmedNoEffect!).
        FAIL_AFTER_MUTATION.set(true);
        let create_write = TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "new.txt").unwrap(),
            Some("payload".into()),
        )
        .unwrap();
        assert!(matches!(
            exec.execute(&[4; 32], &create_write, ProfileId::Default),
            AdapterExecOutcome::Uncertain(_)
        ));

        // 3. Mid-overwrite CAS failure -> Uncertain, while clean CAS overwrite truncates down to shorter payload.
        std::fs::write(dir.join("cas.txt"), b"longer-initial-bytes").unwrap();
        let pre = compute_effect_digest(ProfileId::Default, b"longer-initial-bytes").into_bytes();
        let ok_cas = TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NAMESPACE_FILESYSTEM,
                2,
                ResourceScope::parse_fs(MatchMode::Exact, "cas.txt").unwrap(),
                Some(pre),
                [0; 64],
                b"short".to_vec(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            exec.execute(&[5; 32], &ok_cas, ProfileId::Default),
            AdapterExecOutcome::Succeeded { .. }
        ));
        assert_eq!(std::fs::read(dir.join("cas.txt")).unwrap(), b"short");

        let pre2 = compute_effect_digest(ProfileId::Default, b"short").into_bytes();
        let fail_cas = TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NAMESPACE_FILESYSTEM,
                2,
                ResourceScope::parse_fs(MatchMode::Exact, "cas.txt").unwrap(),
                Some(pre2),
                [0; 64],
                b"updated".to_vec(),
            )
            .unwrap(),
        )
        .unwrap();
        FAIL_AFTER_MUTATION.set(true);
        assert!(matches!(
            exec.execute(&[6; 32], &fail_cas, ProfileId::Default),
            AdapterExecOutcome::Uncertain(_)
        ));

        std::fs::remove_dir_all(dir).unwrap();
    }
}
