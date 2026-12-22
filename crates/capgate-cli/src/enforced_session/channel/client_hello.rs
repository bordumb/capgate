//! Read the server name from the first bytes of a TLS connection without decrypting anything.

const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXTENSION_SERVER_NAME: u16 = 0;
const NAME_TYPE_HOST: u8 = 0;
const RECORD_HEADER_BYTES: usize = 5;
const MAX_RECORD_BYTES: usize = 16_384;
/// Current clients send under 2 KiB. This also bounds what is buffered before any forwarding.
const MAX_CLIENT_HELLO_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HelloError {
    NotTls,
    Malformed,
    TooLarge,
    NoServerName,
}

/// Return the lowercase server name once `received` holds a whole ClientHello, or `None` when
/// more bytes are needed.
pub(crate) fn server_name(received: &[u8]) -> Result<Option<String>, HelloError> {
    let Some(message) = reassemble(received)? else {
        return Ok(None);
    };
    parse_client_hello(&message).map(Some)
}

/// Join handshake records until one complete ClientHello message is present.
fn reassemble(mut rest: &[u8]) -> Result<Option<Vec<u8>>, HelloError> {
    let mut message = Vec::new();
    loop {
        if rest.first().is_some_and(|kind| *kind != RECORD_HANDSHAKE)
            || rest.get(1).is_some_and(|major| *major != 3)
        {
            return Err(HelloError::NotTls);
        }
        let Some((header, body)) = rest.split_at_checked(RECORD_HEADER_BYTES) else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len == 0 || len > MAX_RECORD_BYTES {
            return Err(HelloError::Malformed);
        }
        let take = len.min(body.len());
        message.extend_from_slice(&body[..take]);
        if let Some(wanted) = message_len(&message)? {
            if message.len() > wanted {
                return Err(HelloError::Malformed);
            }
            if message.len() == wanted && take == len {
                return Ok(Some(message));
            }
        }
        if take < len {
            return Ok(None);
        }
        rest = &body[len..];
    }
}

fn message_len(message: &[u8]) -> Result<Option<usize>, HelloError> {
    match message {
        [kind, ..] if *kind != HANDSHAKE_CLIENT_HELLO => Err(HelloError::NotTls),
        [_, a, b, c, ..] => {
            let len = 4 + (usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c));
            if len > MAX_CLIENT_HELLO_BYTES {
                return Err(HelloError::TooLarge);
            }
            Ok(Some(len))
        }
        _ => Ok(None),
    }
}

fn parse_client_hello(message: &[u8]) -> Result<String, HelloError> {
    let mut hello = Fields(message);
    hello.take(4 + 2 + 32)?;
    hello.vec8()?;
    hello.vec16()?;
    hello.vec8()?;
    if hello.0.is_empty() {
        return Err(HelloError::NoServerName);
    }
    let mut extensions = Fields(hello.vec16()?);
    hello.finish()?;
    let mut name = None;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let body = extensions.vec16()?;
        if kind == EXTENSION_SERVER_NAME && name.replace(parse_server_name(body)?).is_some() {
            return Err(HelloError::Malformed);
        }
    }
    name.ok_or(HelloError::NoServerName)
}

/// Exactly one host name is allowed, so no reader can pick a different entry from ours.
fn parse_server_name(extension: &[u8]) -> Result<String, HelloError> {
    let mut outer = Fields(extension);
    let mut list = Fields(outer.vec16()?);
    outer.finish()?;
    if list.take(1)? != [NAME_TYPE_HOST] {
        return Err(HelloError::Malformed);
    }
    let name = list.vec16()?;
    list.finish()?;
    if name.is_empty() || !name.is_ascii() {
        return Err(HelloError::Malformed);
    }
    Ok(String::from_utf8_lossy(name).to_ascii_lowercase())
}

/// Big-endian, length-prefixed fields over one bounded message.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], HelloError> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(HelloError::Malformed)?;
        self.0 = tail;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, HelloError> {
        let raw = self.take(2)?;
        Ok(u16::from_be_bytes([raw[0], raw[1]]))
    }

    fn vec8(&mut self) -> Result<&'a [u8], HelloError> {
        let len = usize::from(self.take(1)?[0]);
        self.take(len)
    }

    fn vec16(&mut self) -> Result<&'a [u8], HelloError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn finish(&self) -> Result<(), HelloError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(HelloError::Malformed)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn vec16(body: &[u8]) -> Vec<u8> {
        [&(body.len() as u16).to_be_bytes()[..], body].concat()
    }

    fn sni(names: &[&str]) -> Vec<u8> {
        let list: Vec<u8> = names
            .iter()
            .flat_map(|n| [vec![0u8], vec16(n.as_bytes())].concat())
            .collect();
        [0u16.to_be_bytes().to_vec(), vec16(&vec16(&list))].concat()
    }

    fn message(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend(vec16(&[0x13, 0x01]));
        body.extend([1, 0]);
        body.extend(vec16(extensions));
        let len = (body.len() as u32).to_be_bytes();
        [&[1u8][..], &len[1..], &body].concat()
    }

    fn records(message: &[u8], size: usize) -> Vec<u8> {
        message
            .chunks(size)
            .flat_map(|part| [vec![22, 3, 1], vec16(part)].concat())
            .collect()
    }

    /// Minimal valid ClientHello for `host`, shared with the endpoint tests.
    pub(crate) fn hello_for(host: &str) -> Vec<u8> {
        records(&message(&sni(&[host])), MAX_RECORD_BYTES)
    }

    pub(crate) fn hello_without_name() -> Vec<u8> {
        records(&message(&[0x00, 0x2b, 0x00, 0x00]), MAX_RECORD_BYTES)
    }

    #[test]
    fn name_is_found_only_when_the_message_is_complete() {
        let whole = hello_for("API.example.com");
        for end in 0..whole.len() {
            assert_eq!(server_name(&whole[..end]), Ok(None), "{end} bytes");
        }
        let expected = Ok(Some("api.example.com".to_owned()));
        assert_eq!(server_name(&whole), expected);
        let split = records(&message(&sni(&["api.example.com"])), 9);
        assert_eq!(server_name(&split), expected);
    }

    #[test]
    fn plain_text_is_refused_from_its_first_byte() {
        assert_eq!(server_name(b"G"), Err(HelloError::NotTls));
        assert_eq!(server_name(&[22, 2]), Err(HelloError::NotTls));
        assert_eq!(server_name(&[22, 3, 1, 0, 1, 2]), Err(HelloError::NotTls));
        assert_eq!(server_name(&[22, 3, 1, 0, 0]), Err(HelloError::Malformed));
    }

    #[test]
    fn missing_repeated_or_multiple_names_are_refused() {
        assert_eq!(
            server_name(&hello_without_name()),
            Err(HelloError::NoServerName)
        );
        let repeated = [sni(&["a.example.com"]), sni(&["b.example.com"])].concat();
        for extensions in [
            repeated,
            sni(&["a.example.com", "b.example.com"]),
            sni(&[""]),
        ] {
            let raw = records(&message(&extensions), 4096);
            assert_eq!(server_name(&raw), Err(HelloError::Malformed));
        }
    }

    #[test]
    fn oversized_and_trailing_messages_are_refused() {
        assert_eq!(
            server_name(&[22, 3, 1, 0x40, 0, 1, 0, 0x40, 0]),
            Err(HelloError::TooLarge)
        );
        let mut extra = message(&sni(&["a.example.com"]));
        extra.push(0);
        assert_eq!(
            server_name(&records(&extra, 4096)),
            Err(HelloError::Malformed)
        );
    }

    #[test]
    fn every_wrong_inner_length_or_type_fails_closed() {
        let whole = message(&sni(&["a.example.com"]));
        // Session, cipher and compression lengths, then every length and type around the name.
        for at in [38, 39, 40, 43].into_iter().chain(45..56) {
            let mut bad = whole.clone();
            bad[at] ^= 0x80;
            let got = server_name(&records(&bad, 4096));
            assert_ne!(got, Ok(Some("a.example.com".to_owned())), "byte {at}");
        }
    }
}
