//! Preview adapters. Gateway authorization stays in the signed v1 protocol.
#[cfg(unix)]
pub mod gateway;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(unix)]
pub mod review;
pub mod view;
