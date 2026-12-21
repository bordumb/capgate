// SPDX-License-Identifier: Apache-2.0
use capgate_protocol::{evaluate_envelope, verify_decision_response};
use std::io::{Read, Write};

fn main() {
    let mut request = Vec::new();
    std::io::stdin().read_to_end(&mut request).unwrap();
    let Ok(reply) = evaluate_envelope(&request) else {
        std::process::exit(1);
    };
    verify_decision_response(&request, &reply).unwrap();
    std::io::stdout().write_all(&reply).unwrap();
}
