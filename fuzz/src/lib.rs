//! The connection parsers, compiled from the files that ship, with the properties that ordinary
//! tests also check. See README.md.

// The rest of the program uses more of these files than the fuzzer does.
#![allow(dead_code)]

#[path = "../../crates/capgate-cli/src/enforced_session/channel/client_hello.rs"]
mod client_hello;
#[path = "../../crates/capgate-cli/src/enforced_session/channel/parser_properties.rs"]
mod parser_properties;
#[path = "../../crates/capgate-cli/src/enforced_session/channel/public_address.rs"]
mod public_address;
#[path = "../../crates/capgate-cli/src/enforced_session/channel/request.rs"]
mod request;
#[path = "../../crates/capgate-cli/src/enforced_session/channel/target.rs"]
mod target;

pub fn server_name(input: &[u8]) {
    parser_properties::check_server_name(input);
}

pub fn request(input: &[u8]) {
    parser_properties::check_request(input);
}

pub fn destination(input: &[u8]) {
    parser_properties::check_target(input);
}

pub fn address(input: &[u8]) {
    parser_properties::check_address(input);
}
