//! Preview adapters. Gateway authorization stays in the signed protocol.
#[cfg(unix)]
pub mod gateway;
#[cfg(target_os = "linux")]
pub mod mmap_guard;
#[cfg(target_os = "linux")]
pub mod mount;
pub mod platform;
#[cfg(unix)]
pub mod review;
pub mod view;
