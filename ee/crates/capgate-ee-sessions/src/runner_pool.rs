//! Multi-UID Linux runner pool validation, slot state machine, open-handle revocation gate,
//! and host isolation contract (`EE Spec 0006 §3.1`).

use crate::supervisor::{FleetSessionSupervisor, HostModeVerdict};
use capgate_files::{is_char_device_no_follow, is_unprivileged_euid};
use capgate_protocol::{EnforcementMode, ObjectId, to_hex};
use capgate_runtime::RuntimeError;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_RUNNER_POOL_SLOTS: u32 = 4096;

/// Configured exclusive unprivileged host UID range (`EE Spec 0006 §3.1.1`).
///
/// Forbids `uid == 0`, forbids inverted or oversized ranges, and forbids containing the
/// gateway/supervisor's own UID so an admitted session can never share process identity with
/// the supervisor or root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunnerUidPool {
    uid_min: u32,
    uid_max: u32,
    supervisor_uid: u32,
}

impl RunnerUidPool {
    pub fn new(uid_min: u32, uid_max: u32, supervisor_uid: u32) -> Result<Self, RuntimeError> {
        if supervisor_uid == 0 {
            return Err(RuntimeError::Conflict(
                "refusing to run multi-UID runner supervisor as root (UID 0)",
            ));
        }
        if uid_min == 0 || uid_min > uid_max {
            return Err(RuntimeError::Conflict(
                "RunnerUidPool requires 0 < uid_min <= uid_max",
            ));
        }
        let span = uid_max - uid_min;
        if span >= MAX_RUNNER_POOL_SLOTS {
            return Err(RuntimeError::Conflict(
                "RunnerUidPool exceeds maximum 4096 UID slots per runner host",
            ));
        }
        if supervisor_uid >= uid_min && supervisor_uid <= uid_max {
            return Err(RuntimeError::Conflict(
                "RunnerUidPool must not overlap the supervisor/gateway UID",
            ));
        }
        Ok(Self {
            uid_min,
            uid_max,
            supervisor_uid,
        })
    }

    pub const fn uid_min(&self) -> u32 {
        self.uid_min
    }

    pub const fn uid_max(&self) -> u32 {
        self.uid_max
    }

    pub const fn supervisor_uid(&self) -> u32 {
        self.supervisor_uid
    }

    pub const fn capacity(&self) -> u32 {
        (self.uid_max - self.uid_min) + 1
    }

    pub fn contains_uid(&self, uid: u32) -> bool {
        uid >= self.uid_min && uid <= self.uid_max
    }

    pub fn iter_uids(&self) -> core::ops::RangeInclusive<u32> {
        self.uid_min..=self.uid_max
    }
}

/// Quarantine-before-reuse UID slot lifecycle (`EE Spec 0006 §3.1.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UidSlotState {
    Available,
    Active {
        session_id: ObjectId,
    },
    Draining {
        session_id: ObjectId,
    },
    Quarantined {
        reason: String,
        last_session_id: Option<ObjectId>,
    },
}

impl UidSlotState {
    pub fn as_db_str(&self) -> &'static str {
        match self {
            Self::Available => "AVAILABLE",
            Self::Active { .. } => "ACTIVE",
            Self::Draining { .. } => "DRAINING",
            Self::Quarantined { .. } => "QUARANTINED",
        }
    }

    pub(crate) fn from_db(
        raw_state: &str,
        session_id: Option<ObjectId>,
        quarantine_reason: Option<String>,
    ) -> Result<Self, RuntimeError> {
        match raw_state {
            "AVAILABLE" => Ok(Self::Available),
            "ACTIVE" => Ok(Self::Active {
                session_id: session_id.ok_or_else(|| {
                    RuntimeError::State("ACTIVE UID slot missing session_id".into())
                })?,
            }),
            "DRAINING" => Ok(Self::Draining {
                session_id: session_id.ok_or_else(|| {
                    RuntimeError::State("DRAINING UID slot missing session_id".into())
                })?,
            }),
            "QUARANTINED" => Ok(Self::Quarantined {
                reason: quarantine_reason
                    .filter(|r| !r.is_empty())
                    .unwrap_or_else(|| "unspecified quarantine fault".into()),
                last_session_id: session_id,
            }),
            _ => Err(RuntimeError::State(
                "corrupt ee_runner_uid_slots.state in postgres".into(),
            )),
        }
    }
}

/// Snapshot of a single UID slot returned by `runner-status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidSlotEntry {
    pub uid: u32,
    pub state: UidSlotState,
    pub updated_at: u64,
}

/// Durable fleet kill-switch cursor entry for one deployment on this runner host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerCursorStatus {
    pub deployment_audience: String,
    pub deployment_workspace: ObjectId,
    pub last_checked_log_index: u64,
    pub last_record_hash: [u8; 64],
    pub updated_at: u64,
}

/// Structured operator status snapshot emitted by `capgate-ee runner-status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerStatusReport {
    pub runner_host: String,
    pub uid_min: u32,
    pub uid_max: u32,
    pub supervisor_uid: u32,
    pub slots: Vec<UidSlotEntry>,
    pub cursors: Vec<RunnerCursorStatus>,
}

impl RunnerStatusReport {
    pub fn available_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.state, UidSlotState::Available))
            .count()
    }

    pub fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.state, UidSlotState::Active { .. }))
            .count()
    }

    pub fn quarantined_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.state, UidSlotState::Quarantined { .. }))
            .count()
    }

    pub fn to_json_value(&self) -> Value {
        let slots: Vec<Value> = self.slots.iter().map(encode_slot_json).collect();
        let cursors: Vec<Value> = self.cursors.iter().map(encode_cursor_json).collect();
        json!({
            "runner_host": self.runner_host,
            "uid_min": self.uid_min,
            "uid_max": self.uid_max,
            "supervisor_uid": self.supervisor_uid,
            "available_count": self.available_count(),
            "active_count": self.active_count(),
            "quarantined_count": self.quarantined_count(),
            "slots": slots,
            "cursors": cursors,
        })
    }
}

fn encode_slot_json(entry: &UidSlotEntry) -> Value {
    match &entry.state {
        UidSlotState::Available => json!({
            "uid": entry.uid,
            "state": "AVAILABLE",
            "updated_at": entry.updated_at,
        }),
        UidSlotState::Active { session_id } => json!({
            "uid": entry.uid,
            "state": "ACTIVE",
            "session_id": to_hex(session_id.as_bytes()),
            "updated_at": entry.updated_at,
        }),
        UidSlotState::Draining { session_id } => json!({
            "uid": entry.uid,
            "state": "DRAINING",
            "session_id": to_hex(session_id.as_bytes()),
            "updated_at": entry.updated_at,
        }),
        UidSlotState::Quarantined {
            reason,
            last_session_id,
        } => json!({
            "uid": entry.uid,
            "state": "QUARANTINED",
            "reason": reason,
            "last_session_id": last_session_id.map(|id| to_hex(id.as_bytes())),
            "updated_at": entry.updated_at,
        }),
    }
}

fn encode_cursor_json(c: &RunnerCursorStatus) -> Value {
    json!({
        "audience": c.deployment_audience,
        "workspace": to_hex(c.deployment_workspace.as_bytes()),
        "last_checked_log_index": c.last_checked_log_index,
        "last_record_hash": to_hex(&c.last_record_hash),
        "updated_at": c.updated_at,
    })
}

/// Immediate open-descriptor revocation error (`EACCES`, POSIX errno 13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerHandleError {
    RevokedEacces { session_id: ObjectId, uid: u32 },
}

impl RunnerHandleError {
    pub const POSIX_EACCES: i32 = 13;

    pub const fn errno(&self) -> i32 {
        Self::POSIX_EACCES
    }
}

impl core::fmt::Display for RunnerHandleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RevokedEacces { session_id, uid } => write!(
                f,
                "EACCES (errno 13): open handle revoked for session {} (uid {uid})",
                to_hex(session_id.as_bytes())
            ),
        }
    }
}

impl std::error::Error for RunnerHandleError {}

/// Lock-free open-handle revocation gate shared between the runner supervisor and active FUSE
/// descriptors (`EE Spec 0006 §3.1.3`). Once revoked, every subsequent open-fd read/write fails
/// immediately with `EACCES`.
#[derive(Debug, Clone)]
pub struct RunnerHandleGate {
    session_id: ObjectId,
    leased_uid: u32,
    revoked: Arc<AtomicBool>,
}

impl RunnerHandleGate {
    pub fn new(session_id: ObjectId, leased_uid: u32) -> Self {
        Self {
            session_id,
            leased_uid,
            revoked: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn session_id(&self) -> ObjectId {
        self.session_id
    }

    pub fn leased_uid(&self) -> u32 {
        self.leased_uid
    }

    pub fn revoke_now(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    pub fn check_open_handle(&self) -> Result<(), RunnerHandleError> {
        if self.is_revoked() {
            return Err(RunnerHandleError::RevokedEacces {
                session_id: self.session_id,
                uid: self.leased_uid,
            });
        }
        Ok(())
    }
}

/// FUSE mount isolation contract attached to every admitted runner session (`EE Spec 0006 §3.1.1`).
///
/// `allow_other` is unrepresentably forbidden (`false`) so peer UIDs can never traverse a mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountContract {
    allow_other: bool,
    direct_io: bool,
    seccomp_unotify: bool,
    hidepid_required: bool,
    mode: EnforcementMode,
}

impl MountContract {
    pub fn from_verdict(verdict: &HostModeVerdict) -> Self {
        Self {
            allow_other: false,
            direct_io: true,
            seccomp_unotify: verdict.complete_os_mediation(),
            hidepid_required: true,
            mode: verdict.mode(),
        }
    }

    pub const fn allow_other(&self) -> bool {
        self.allow_other
    }
    pub const fn direct_io(&self) -> bool {
        self.direct_io
    }
    pub const fn seccomp_unotify(&self) -> bool {
        self.seccomp_unotify
    }
    pub const fn hidepid_required(&self) -> bool {
        self.hidepid_required
    }
    pub const fn mode(&self) -> EnforcementMode {
        self.mode
    }
}

/// Private `0700` per-session host directory paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDirPaths {
    pub mount_dir: PathBuf,
    pub scratch_dir: PathBuf,
}

/// Host OS isolation, mount verification, UID process sweep, and scratch cleanup boundary.
///
/// Production code uses [`RealHostRunnerOps`]; acceptance tests can inject deterministic fault
/// implementations to prove `Draining -> Quarantined` transitions without needing root privileges.
pub trait RunnerIsolationOps: Send + Sync {
    fn host_mode_verdict(&self, require_enforced: bool) -> Result<HostModeVerdict, RuntimeError>;

    fn prepare_session_dirs(
        &self,
        runtime_root: &Path,
        session_id: ObjectId,
        uid: u32,
    ) -> Result<SessionDirPaths, RuntimeError>;

    fn verify_unmount(&self, mount_dir: &Path, uid: u32) -> Result<(), String>;

    fn sweep_uid_processes(&self, uid: u32) -> Result<(), String>;

    fn wipe_scratch_dir(&self, scratch_dir: &Path) -> Result<(), String>;
}

/// Production host isolation operations backed by real filesystem permissions and OS process/mount checks.
#[derive(Debug, Clone)]
pub struct RealHostRunnerOps {
    os: &'static str,
    fuse_device_override: Option<bool>,
    unprivileged_override: Option<bool>,
}

impl Default for RealHostRunnerOps {
    fn default() -> Self {
        Self::new()
    }
}

impl RealHostRunnerOps {
    pub fn new() -> Self {
        Self {
            os: std::env::consts::OS,
            fuse_device_override: None,
            unprivileged_override: None,
        }
    }

    /// Construct with explicit host capability probe inputs for deterministic host-mode tests.
    pub fn with_probe(os: &'static str, fuse_device_present: bool, unprivileged: bool) -> Self {
        Self {
            os,
            fuse_device_override: Some(fuse_device_present),
            unprivileged_override: Some(unprivileged),
        }
    }
}

impl RunnerIsolationOps for RealHostRunnerOps {
    fn host_mode_verdict(&self, require_enforced: bool) -> Result<HostModeVerdict, RuntimeError> {
        let fuse_ok = self
            .fuse_device_override
            .unwrap_or_else(|| is_char_device_no_follow(Path::new("/dev/fuse")));
        let unpriv = self
            .unprivileged_override
            .unwrap_or_else(is_unprivileged_euid);
        let mode = if require_enforced {
            EnforcementMode::Enforced
        } else {
            EnforcementMode::Cooperative
        };
        FleetSessionSupervisor::check_host_mode_with_inputs(self.os, mode, fuse_ok, unpriv)
    }

    fn prepare_session_dirs(
        &self,
        runtime_root: &Path,
        session_id: ObjectId,
        uid: u32,
    ) -> Result<SessionDirPaths, RuntimeError> {
        create_private_dir(runtime_root)?;
        let base = runtime_root.join(format!("uid-{uid}-{}", to_hex(session_id.as_bytes())));
        let mount_dir = base.join("mnt");
        let scratch_dir = base.join("scratch");
        create_private_dir(&base)?;
        create_private_dir(&mount_dir)?;
        create_private_dir(&scratch_dir)?;
        Ok(SessionDirPaths {
            mount_dir,
            scratch_dir,
        })
    }

    fn verify_unmount(&self, mount_dir: &Path, _uid: u32) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            if is_linux_mount_active(mount_dir)? {
                return Err(format!(
                    "mount point still active after teardown: {}",
                    mount_dir.display()
                ));
            }
        }
        let _ = mount_dir;
        Ok(())
    }

    fn sweep_uid_processes(&self, uid: u32) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let alive = list_linux_uid_pids(uid)?;
            if !alive.is_empty() {
                return Err(format!("lingering processes still running for uid {uid}"));
            }
        }
        let _ = uid;
        Ok(())
    }

    fn wipe_scratch_dir(&self, scratch_dir: &Path) -> Result<(), String> {
        if scratch_dir.exists() {
            std::fs::remove_dir_all(scratch_dir)
                .map_err(|e| format!("failed to wipe scratch dir: {e}"))?;
        }
        create_private_dir(scratch_dir).map_err(|e| format!("failed to recreate scratch dir: {e}"))
    }
}

/// Detect the calling process UID safely (zero `unsafe`) by inspecting a `0700` directory created
/// under `runtime_root`.
pub fn detect_current_uid(runtime_root: &Path) -> Result<u32, RuntimeError> {
    create_private_dir(runtime_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(runtime_root)
            .map_err(|e| RuntimeError::State(format!("stat runtime_root: {e}")))?;
        Ok(meta.uid())
    }
    #[cfg(not(unix))]
    {
        Ok(1000)
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(|e| {
            RuntimeError::State(format!("create private dir {}: {e}", dir.display()))
        })?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| RuntimeError::State(format!("chmod 0700 {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| RuntimeError::State(format!("create dir {}: {e}", dir.display())))?;
    }
    Ok(())
}

/// Decode `/proc/self/mountinfo` octal escapes (`\040`, `\011`, `\012`, `\134`, etc.).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn decode_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let val = ((bytes[i + 1] - b'0') as u16) * 64
                + ((bytes[i + 2] - b'0') as u16) * 8
                + ((bytes[i + 3] - b'0') as u16);
            if val <= 255 {
                out.push(val as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn mountinfo_contains_target(mountinfo: &str, mount_dir: &Path) -> bool {
    let lexical = mount_dir.to_string_lossy();
    let canonical = std::fs::canonicalize(mount_dir).ok();
    for line in mountinfo.lines() {
        let mut cols = line.split_whitespace();
        if let Some(raw_mp) = cols.nth(4) {
            let decoded = decode_mountinfo_path(raw_mp);
            if decoded == lexical.as_ref()
                || canonical
                    .as_ref()
                    .is_some_and(|c| decoded == c.to_string_lossy().as_ref())
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn is_linux_mount_active(mount_dir: &Path) -> Result<bool, String> {
    let raw = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("read /proc/self/mountinfo: {e}"))?;
    Ok(mountinfo_contains_target(&raw, mount_dir))
}

#[cfg(target_os = "linux")]
fn list_linux_uid_pids(uid: u32) -> Result<Vec<u32>, String> {
    use std::os::unix::fs::MetadataExt;
    let mut pids = Vec::new();
    let entries = std::fs::read_dir("/proc").map_err(|e| format!("read /proc: {e}"))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(text) = name.to_str() else { continue };
        let Ok(pid) = text.parse::<u32>() else {
            continue;
        };
        if let Ok(meta) = std::fs::symlink_metadata(entry.path())
            && meta.uid() == uid
        {
            pids.push(pid);
        }
    }
    Ok(pids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_decoder_handles_octal_escapes_and_canonical_matching() {
        assert_eq!(
            decode_mountinfo_path(r"/var/run/capgate/my\040mount\134dir\011x"),
            "/var/run/capgate/my mount\\dir\tx"
        );
        let sample =
            "42 29 0:37 / /run/capgate/uid\\04061001/mnt rw,nosuid - fuse.capgate capgate rw\n";
        assert!(mountinfo_contains_target(
            sample,
            Path::new("/run/capgate/uid 61001/mnt")
        ));
        assert!(!mountinfo_contains_target(
            sample,
            Path::new("/run/capgate/uid 61002/mnt")
        ));
    }
}
