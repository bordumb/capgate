//! Host-guest session link protocol, host link server, and Linux guest helper (`Spec 0033 §3.1`).
//!
//! `wire` and `host` have zero OS-specific branches and drive the exact same
//! [`super::port::SessionDeliveryPort`] used by direct Linux FUSE sessions.
//! Only `guest` is Linux-specific, running inside either a separate Linux helper process
//! (two-process mode) or the macOS Apple Silicon Linux VM.

#[cfg(target_os = "linux")]
pub(crate) mod guest;
pub(crate) mod host;
pub(crate) mod wire;
