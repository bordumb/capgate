//! Tests that run real protected sessions. Most need Linux and are empty elsewhere.

mod everyday_commands;
mod file_access;
#[cfg(target_os = "linux")]
#[path = "../support/linked_projects.rs"]
mod linked_projects;
mod outbound_connections;
mod read_logs;
