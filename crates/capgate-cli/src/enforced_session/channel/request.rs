//! The single request form the endpoint accepts: one bounded `CONNECT host:port`.

use super::target::{ChannelTarget, TargetError};

pub(crate) const MAX_REQUEST_BYTES: usize = 8_192;
const HEAD_END: &[u8] = b"\r\n\r\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RequestError {
    Malformed,
    Method,
    Destination(TargetError),
}

/// Return the destination once `received` holds a whole request head, or `None` when more bytes
/// are needed. A client must wait for the answer, so bytes after the head are refused.
pub(crate) fn parse_connect(received: &[u8]) -> Result<Option<ChannelTarget>, RequestError> {
    let Some(end) = received
        .windows(HEAD_END.len())
        .position(|window| window == HEAD_END)
    else {
        return if received.len() >= MAX_REQUEST_BYTES {
            Err(RequestError::Malformed)
        } else {
            Ok(None)
        };
    };
    if end + HEAD_END.len() != received.len() || received.len() > MAX_REQUEST_BYTES {
        return Err(RequestError::Malformed);
    }
    let head = std::str::from_utf8(&received[..end]).map_err(|_| RequestError::Malformed)?;
    let line = head.split("\r\n").next().unwrap_or_default();
    let mut words = line.split(' ');
    let (Some(method), Some(authority), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(RequestError::Malformed);
    };
    if method != "CONNECT" {
        return Err(RequestError::Method);
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(RequestError::Malformed);
    }
    ChannelTarget::parse_authority(authority)
        .map(Some)
        .map_err(RequestError::Destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_complete_connect_request_names_its_destination() {
        let raw = b"CONNECT API.example.com:443 HTTP/1.1\r\nHost: ignored\r\n\r\n";
        for end in 0..raw.len() {
            assert_eq!(parse_connect(&raw[..end]), Ok(None), "{end} bytes");
        }
        let target = parse_connect(raw).unwrap().unwrap();
        assert_eq!(target.to_string(), "api.example.com:443");
    }

    #[test]
    fn other_methods_and_shapes_are_refused() {
        for (raw, expected) in [
            ("GET http://api.example.com/ HTTP/1.1", RequestError::Method),
            ("connect api.example.com:443 HTTP/1.1", RequestError::Method),
            (
                "CONNECT api.example.com:443 HTTP/2",
                RequestError::Malformed,
            ),
            (
                "CONNECT  api.example.com:443 HTTP/1.1",
                RequestError::Malformed,
            ),
            ("CONNECT api.example.com:443", RequestError::Malformed),
            ("", RequestError::Malformed),
        ] {
            let got = parse_connect(format!("{raw}\r\n\r\n").as_bytes());
            assert_eq!(got, Err(expected), "{raw:?}");
        }
        for authority in [
            "1.2.3.4:443",
            "[::1]:443",
            "*.example.com:443",
            "api.example.com",
        ] {
            let raw = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            assert!(
                matches!(
                    parse_connect(raw.as_bytes()),
                    Err(RequestError::Destination(_))
                ),
                "{authority}"
            );
        }
    }

    #[test]
    fn size_is_bounded_and_early_data_is_refused() {
        let long = vec![b'a'; MAX_REQUEST_BYTES];
        assert_eq!(parse_connect(&long), Err(RequestError::Malformed));
        assert_eq!(
            parse_connect(b"CONNECT a.example.com:443 HTTP/1.1\r\n\r\n\x16"),
            Err(RequestError::Malformed)
        );
    }
}
