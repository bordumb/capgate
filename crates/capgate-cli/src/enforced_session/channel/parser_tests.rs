//! Runs the shared properties without a fuzzer: on the committed inputs, on seeded changes to
//! them, and on every IPv4 network.

use super::client_hello::server_name;
use super::parser_properties::{check_address, check_request, check_server_name, check_target};
use super::request::parse_connect;
use super::target::ChannelTarget;
use std::path::{Path, PathBuf};

const MAX_CHANGES_PER_INPUT: usize = 3_000;

/// Fragments that matter to these formats, so changes reach further than single bytes.
const FRAGMENTS: [&[u8]; 12] = [
    b"\r\n",
    b"\r\n\r\n",
    b"CONNECT ",
    b" HTTP/1.1",
    b":443",
    b".",
    b"-",
    b"0",
    &[0, 0],
    &[22, 3, 1],
    &[0xff, 0xff],
    &[0x20, 0x01],
];

/// Small deterministic generator (xorshift64), so a failure repeats.
struct Changes(u64);

impl Changes {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit.max(1) as u64) as usize
    }

    fn apply(&mut self, input: &mut Vec<u8>) {
        let at = self.below(input.len() + 1);
        let end = (at + self.below(9)).min(input.len());
        match self.below(6) {
            0 if at < input.len() => input[at] ^= 1 << self.below(8),
            1 if at < input.len() => input[at] = self.below(256) as u8,
            2 => drop(input.drain(at..end)),
            3 => {
                let copied = input[at..end].to_vec();
                input.splice(at..at, copied);
            }
            4 => input.truncate(at),
            _ => {
                let fragment = FRAGMENTS[self.below(FRAGMENTS.len())];
                input.splice(at..at, fragment.iter().copied());
            }
        }
    }
}

fn committed_inputs(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target)
}

fn check_committed_inputs(target: &str, check: impl Fn(&[u8])) {
    let inputs = committed_inputs(target);
    let mut paths: Vec<_> = std::fs::read_dir(&inputs)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no inputs in {}", inputs.display());
    for path in paths {
        let original = std::fs::read(&path).unwrap();
        check(&original);
        // Long inputs take longer to check, so change them fewer times.
        let count = (300_000 / (original.len() + 100)).min(MAX_CHANGES_PER_INPUT);
        for seed in 1..=count as u64 {
            let (mut changes, mut input) = (Changes(seed), original.clone());
            for _ in 0..=changes.below(4) {
                changes.apply(&mut input);
            }
            check(&input);
        }
    }
}

/// Agreement would mean little if every input were refused.
#[test]
fn the_committed_inputs_include_accepted_ones() {
    let read =
        |target: &str, name: &str| std::fs::read(committed_inputs(target).join(name)).unwrap();
    for name in ["plain", "many_records", "other_extensions_first"] {
        let answer = server_name(&read("server_name", name));
        assert_eq!(answer, Ok(Some("api.example.com".into())), "{name}");
    }
    for name in ["plain", "old_version", "at_size_limit"] {
        assert!(
            matches!(parse_connect(&read("request", name)), Ok(Some(_))),
            "{name}"
        );
    }
    for name in ["plain", "upper", "digits", "longest"] {
        let raw = String::from_utf8(read("destination", name)).unwrap();
        assert!(ChannelTarget::parse_authority(&raw).is_ok(), "{name}");
    }
}

#[test]
fn server_names_match_a_second_reader() {
    check_committed_inputs("server_name", check_server_name);
}

#[test]
fn requests_match_a_second_reader() {
    check_committed_inputs("request", check_request);
}

#[test]
fn targets_match_a_second_reader() {
    check_committed_inputs("destination", check_target);
}

#[test]
fn addresses_match_the_registry() {
    check_committed_inputs("address", check_address);
}

/// The rule reads only the first three bytes, so this covers every IPv4 address.
#[test]
fn every_ipv4_network_matches_the_registry() {
    std::thread::scope(|scope| {
        for part in 0..4u32 {
            scope.spawn(move || {
                for network in part << 22..(part + 1) << 22 {
                    check_address(&(network << 8 | network & 0xff).to_be_bytes());
                }
            });
        }
    });
}

/// Every first group with the second groups where a range starts or ends, and every second group
/// under the first groups that contain an exception.
#[test]
fn every_ipv6_range_edge_matches_the_registry() {
    let check = |first: u16, second: u16| {
        let mut address = [0u8; 16];
        address[..2].copy_from_slice(&first.to_be_bytes());
        address[2..4].copy_from_slice(&second.to_be_bytes());
        check_address(&address);
        address[4..].fill(0xff);
        check_address(&address);
    };
    for any in 0..=u16::MAX {
        for edge in [
            0, 1, 0x1ff, 0x200, 0xdb7, 0xdb8, 0xdb9, 0xfff, 0x1000, 0xffff,
        ] {
            check(any, edge);
        }
        for special in [0x2001, 0x2002, 0x3fff] {
            check(special, any);
        }
    }
}
