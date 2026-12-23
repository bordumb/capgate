//! Tests that run the finished `capgate` command.

mod command_options;
mod connection_approval;
mod everyday_commands;
mod evidence;
mod fixtures;
mod gateway_commands;
#[path = "../support/linked_projects.rs"]
mod linked_projects;
mod mcp_proxy;
mod private_files;
mod quickstart;
mod read_log;

use fixtures::*;

use std::process::Command;
