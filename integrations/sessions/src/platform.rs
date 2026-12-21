//! Honest fail-closed OS platform and containment prerequisite checks (`Spec 0005 §1–§3`).
//!
//! Never silently downgrades a requested `EnforcementMode::Enforced` session to `Cooperative`
//! or MCP mode when Linux kernel mount/namespace/FUSE prerequisites are absent.

use capgate_protocol::EnforcementMode;
use std::path::Path;

/// Structured readiness verdict for local session launch prerequisites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPlatformReport {
    os: &'static str,
    requested_mode: EnforcementMode,
    enforced_supported: bool,
    complete_os_mediation: bool,
    fuse_device_present: bool,
    unprivileged_caller: bool,
}

impl SessionPlatformReport {
    /// Probe the current host for `requested_mode` without silent fallback.
    pub fn probe(requested_mode: EnforcementMode) -> Result<Self, PlatformPrerequisiteError> {
        Self::probe_with_inputs(
            std::env::consts::OS,
            requested_mode,
            Path::new("/dev/fuse").exists(),
            is_unprivileged_euid(),
        )
    }

    /// Deterministic constructor used by cross-platform unit and negative-control tests.
    pub fn probe_with_inputs(
        os: &'static str,
        requested_mode: EnforcementMode,
        fuse_device_present: bool,
        unprivileged_caller: bool,
    ) -> Result<Self, PlatformPrerequisiteError> {
        if !unprivileged_caller {
            return Err(PlatformPrerequisiteError::RunningAsRoot);
        }
        let enforced_supported = os == "linux" && fuse_device_present;
        if requested_mode == EnforcementMode::Enforced {
            if os != "linux" {
                return Err(PlatformPrerequisiteError::UnsupportedOsForEnforced { os });
            }
            if !fuse_device_present {
                return Err(PlatformPrerequisiteError::MissingFuseDevice);
            }
        }
        Ok(Self {
            os,
            requested_mode,
            enforced_supported,
            complete_os_mediation: requested_mode == EnforcementMode::Enforced
                && enforced_supported,
            fuse_device_present,
            unprivileged_caller,
        })
    }

    pub fn os(&self) -> &'static str {
        self.os
    }
    pub fn requested_mode(&self) -> EnforcementMode {
        self.requested_mode
    }
    pub fn enforced_supported(&self) -> bool {
        self.enforced_supported
    }
    pub fn complete_os_mediation(&self) -> bool {
        self.complete_os_mediation
    }
    pub fn fuse_device_present(&self) -> bool {
        self.fuse_device_present
    }
    pub fn unprivileged_caller(&self) -> bool {
        self.unprivileged_caller
    }
}

/// Fail-closed prerequisite error naming the exact missing host capability (`Spec 0005 §1–§2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformPrerequisiteError {
    RunningAsRoot,
    UnsupportedOsForEnforced { os: &'static str },
    MissingFuseDevice,
}

impl core::fmt::Display for PlatformPrerequisiteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RunningAsRoot => {
                f.write_str("refusing to run agent session as root (UID 0); use an unprivileged user")
            }
            Self::UnsupportedOsForEnforced { os } => write!(
                f,
                "enforced transparent session isolation requires Linux FUSE + mount/user namespaces + openat2 (current OS: {os}); refusing silent fallback to cooperative or MCP mode"
            ),
            Self::MissingFuseDevice => f.write_str(
                "enforced transparent session isolation requires /dev/fuse on Linux; refusing silent fallback to cooperative or MCP mode",
            ),
        }
    }
}

impl std::error::Error for PlatformPrerequisiteError {}

fn is_unprivileged_euid() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` has no preconditions and reads the calling process effective UID.
        unsafe { libc::geteuid() != 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}
