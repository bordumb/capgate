//! What must hold for every input to the code that decides where a session may connect.
//!
//! The same checks run in ordinary tests and under the fuzzer in `fuzz/`. Each one compares the
//! shipped code with a second version, written here in a different style, that shares no code
//! with it. A check panics when its property does not hold.

use super::client_hello::server_name;
use super::public_address::is_public;
use super::request::{MAX_REQUEST_BYTES, parse_connect};
use super::target::ChannelTarget;
use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The accepted name is the one a second reader finds, however the bytes were split.
pub(crate) fn check_server_name(received: &[u8]) {
    let answer = server_name(received);
    assert_eq!(
        answer.clone().ok().flatten(),
        expected_server_name(received)
    );
    assert!(
        answer != Ok(None) || !announces_too_much(received),
        "a message over its size limit must be refused, not waited for"
    );
    assert_answer_never_changes(received, &answer, server_name);
}

/// The accepted destination is the one a second reader finds, however the bytes were split.
pub(crate) fn check_request(received: &[u8]) {
    let answer = parse_connect(received);
    let destination = answer.clone().ok().flatten().map(|t| t.to_string());
    assert_eq!(destination, expected_request(received));
    if received.len() >= MAX_REQUEST_BYTES {
        assert_ne!(
            answer,
            Ok(None),
            "no request may stay open past its size limit"
        );
    }
    // Bytes after a complete request are refused, so the decision is made at its end.
    let end = head_end(received).unwrap_or(received.len());
    let request = &received[..end];
    assert_answer_never_changes(request, &parse_connect(request), parse_connect);
}

/// Only the exact written name and port is accepted, and it is never an address.
pub(crate) fn check_target(raw: &[u8]) {
    let Ok(raw) = std::str::from_utf8(raw) else {
        return;
    };
    let accepted = ChannelTarget::parse_authority(raw).ok();
    assert_eq!(
        accepted.as_ref().map(ToString::to_string),
        expected_authority(raw)
    );
    let Some(target) = accepted else { return };
    let written = target.to_string();
    let (host, _) = written.split_once(':').unwrap();
    assert!(host.parse::<IpAddr>().is_err());
    let scope = target.to_scope().unwrap();
    assert_eq!(ChannelTarget::from_scope(&scope), Ok(target));
}

/// The rule agrees with the registry. The first 16 bytes are an IPv6 address, or 4 an IPv4 one.
pub(crate) fn check_address(raw: &[u8]) {
    let ip = if let Some((v6, _)) = raw.split_first_chunk::<16>() {
        IpAddr::V6(Ipv6Addr::from(*v6))
    } else if let Some((v4, _)) = raw.split_first_chunk::<4>() {
        IpAddr::V4(Ipv4Addr::from(*v4))
    } else {
        return;
    };
    assert_eq!(is_public(ip), expected_public(ip), "{ip}");
}

/// Once a reader has decided, bytes that arrive later cannot change the decision.
fn assert_answer_never_changes<T: PartialEq + Debug, E: PartialEq + Debug>(
    received: &[u8],
    answer: &Result<Option<T>, E>,
    read: impl Fn(&[u8]) -> Result<Option<T>, E>,
) {
    // Try every split of a short input and an even spread of a long one.
    for end in (0..received.len()).step_by(received.len() / 64 + 1) {
        let early = read(&received[..end]);
        assert!(
            early == Ok(None) || early == *answer,
            "{early:?} after {end} bytes became {answer:?}"
        );
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(*bytes.get(at)?) * 256 + usize::from(*bytes.get(at + 1)?))
}

/// The first record holds the message's own length, and it is over 16 KiB.
fn announces_too_much(received: &[u8]) -> bool {
    let whole = u16_at(received, 3).is_some_and(|record| record >= 4);
    matches!(received.get(5..9), Some([1, a, b, c]) if whole
        && 4 + usize::from(*a) * 65_536 + usize::from(*b) * 256 + usize::from(*c) > 16_384)
}

/// RFC 8446 §4.1.2 and RFC 6066 §3, read by offset.
fn expected_server_name(received: &[u8]) -> Option<String> {
    let (mut hello, mut at) = (Vec::new(), 0);
    let end = loop {
        if (*received.get(at)?, *received.get(at + 1)?) != (22, 3) {
            return None;
        }
        let size = u16_at(received, at + 3)?;
        if !(1..=16_384).contains(&size) {
            return None;
        }
        hello.extend_from_slice(received.get(at + 5..at + 5 + size)?);
        at += 5 + size;
        if hello.len() >= 4 {
            let end = 4 + usize::from(hello[1]) * 65_536 + u16_at(&hello, 2)?;
            if end > 16_384 || hello.len() > end {
                return None;
            }
            if hello.len() == end {
                break end;
            }
        }
    };
    if hello[0] != 1 {
        return None;
    }
    let ciphers = 39 + usize::from(*hello.get(38)?);
    let compression = ciphers + 2 + u16_at(&hello, ciphers)?;
    let extensions = compression + 1 + usize::from(*hello.get(compression)?);
    if extensions + 2 + u16_at(&hello, extensions)? != end {
        return None;
    }
    let (mut names, mut at) = (Vec::new(), extensions + 2);
    while at < end {
        let (kind, size) = (u16_at(&hello, at)?, u16_at(&hello, at + 2)?);
        let body = hello.get(at + 4..at + 4 + size)?;
        if kind == 0 {
            let exact =
                u16_at(body, 0)? == size - 2 && *body.get(2)? == 0 && u16_at(body, 3)? + 5 == size;
            names.push(exact.then(|| &body[5..])?);
        }
        at += 4 + size;
    }
    match names[..] {
        [name] if !name.is_empty() && name.iter().all(u8::is_ascii) => Some(
            name.iter()
                .map(|b| b.to_ascii_lowercase() as char)
                .collect(),
        ),
        _ => None,
    }
}

/// Length of the first complete request head, including the empty line that ends it.
fn head_end(received: &[u8]) -> Option<usize> {
    (4..=received.len()).find(|end| received[..*end].ends_with(b"\r\n\r\n"))
}

fn expected_request(received: &[u8]) -> Option<String> {
    if head_end(received)? != received.len() || received.len() > MAX_REQUEST_BYTES {
        return None;
    }
    let head = std::str::from_utf8(received)
        .ok()?
        .trim_end_matches("\r\n\r\n");
    let line = head.find("\r\n").map_or(head, |end| &head[..end]);
    let rest = line.strip_prefix("CONNECT ")?;
    let authority = rest
        .strip_suffix(" HTTP/1.1")
        .or_else(|| rest.strip_suffix(" HTTP/1.0"))?;
    expected_authority(authority)
}

fn expected_authority(raw: &str) -> Option<String> {
    let raw = raw.to_ascii_lowercase();
    let colon = raw.find(':')?;
    let (host, port) = (&raw.as_bytes()[..colon], &raw.as_bytes()[colon + 1..]);
    let mut value = 0u32;
    for digit in port {
        value = value * 10 + u32::from(digit.checked_sub(b'0').filter(|d| *d < 10)?);
        if value > 65_535 {
            return None;
        }
    }
    if port.first().is_none_or(|first| *first == b'0') {
        return None;
    }
    let (mut dots, mut label) = (0, 0usize);
    let mut previous = b'.';
    for (at, byte) in host.iter().enumerate() {
        let edge = previous == b'.' || host.get(at + 1).is_none_or(|next| *next == b'.');
        match byte {
            b'.' if label > 0 => (dots, label) = (dots + 1, 0),
            b'a'..=b'z' | b'0'..=b'9' => label += 1,
            b'-' if !edge => label += 1,
            _ => return None,
        }
        if label > 63 {
            return None;
        }
        previous = *byte;
    }
    let last_label = host.rsplit(|b| *b == b'.').next()?;
    let named = last_label.first().is_some_and(u8::is_ascii_lowercase);
    // A grant stores `connect/<host>/<port>` in at most 128 bytes.
    let fits = "connect/".len() + raw.len() <= 128;
    (dots > 0 && named && fits).then_some(raw)
}

/// Ranges that are not global unicast, from the IANA special-purpose address registries.
const NOT_PUBLIC_V4: [(Ipv4Addr, u32); 15] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];
/// Exceptions inside `2000::/3`. Everything outside it is refused.
const NOT_PUBLIC_V6: [(Ipv6Addr, u32); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

fn expected_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => NOT_PUBLIC_V4
            .iter()
            .all(|(base, bits)| (u32::from(ip) ^ u32::from(*base)) >> (32 - bits) != 0),
        IpAddr::V6(ip) => {
            let ip = u128::from(ip);
            ip >> 125 == 1
                && NOT_PUBLIC_V6
                    .iter()
                    .all(|(base, bits)| (ip ^ u128::from(*base)) >> (128 - bits) != 0)
        }
    }
}
