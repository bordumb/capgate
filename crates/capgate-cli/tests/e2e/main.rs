//! Tests that run real protected sessions on Linux (FUSE) and macOS (FSKit v3 + Seatbelt).

mod everyday_commands;
mod file_access;
mod lazy_backing_and_exclusions;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "../support/linked_projects.rs"]
mod linked_projects;
mod outbound_connections;
mod read_logs;
