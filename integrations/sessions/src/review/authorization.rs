//! A signed choice over a frozen private-edit/v1 manifest. The manifest digest
//! commits to the workspace nonce, operator, base, generation, deadline, rights,
//! scope, both tree digests, and every changed object. It excludes test reports.
use super::*;
use capgate_crypto::{KeyPair, verify_broker_record};
use capgate_protocol::{EncodedKey, Reader};

const ROLE: &[u8] = b"private-edit/decision/v1";

pub struct DecisionIntent<'a> {
    pub(super) session: &'a str,
    pub(super) review: &'a str,
    pub(super) request: &'a str,
    pub(super) operation: Decision,
}

impl<'a> DecisionIntent<'a> {
    pub fn new(
        session: &'a str,
        review: &'a str,
        request: &'a str,
        operation: Decision,
    ) -> Result<Self> {
        fn hex(s: &str, len: usize) -> bool {
            s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        if !hex(session, 32)
            || !hex(review, 128)
            || request.is_empty()
            || request.len() > 64
            || !request
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            session,
            review,
            request,
            operation,
        })
    }

    fn message(&self) -> String {
        // All four fields exclude spaces and newlines by construction.
        format!(
            "{} {} {} {}\n",
            self.operation.label(),
            self.session,
            self.review,
            self.request
        )
    }

    pub fn sign(&self, reviewer: &KeyPair) -> Result<Vec<u8>> {
        reviewer
            .sign_broker_record(ROLE, self.message().as_bytes())
            .map_err(|_| Error::Denied)
    }

    /// Verify the choice independently of the operator database. This does
    /// not establish that the workspace head advanced.
    pub fn verify(&self, pinned: &EncodedKey, signature: &[u8]) -> Result<()> {
        verify_broker_record(pinned, ROLE, self.message().as_bytes(), signature)
            .map_err(|_| Error::Denied)
    }
}

pub(super) fn reviewer(tx: &Connection) -> Result<EncodedKey> {
    let bytes: Vec<u8> = tx.query_row("SELECT reviewer FROM workspace", [], |r| r.get(0))?;
    let mut reader = Reader::new(&bytes);
    let pinned = EncodedKey::decode(&mut reader).map_err(|_| Error::UnsafeStore)?;
    reader.finish().map_err(|_| Error::UnsafeStore)?;
    Ok(pinned)
}
