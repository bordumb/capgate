//! The pilot's persistent object identifiers use the pinned policy suite.
//! This namespace has no corresponding v1 domain or IPC signing context.
use super::{Error, Policy, Result, encode};
use capgate_crypto::{raw_sha384, raw_sha512};
use capgate_protocol::{CanonicalDigest64, HashAlgId, SuiteId, to_hex};
use serde::Serialize;

#[repr(u8)]
#[derive(Clone, Copy)]
pub(super) enum Tag {
    Policy = 1,
    Review = 2,
    Intent = 3,
    Effect = 4,
    Dispatch = 5,
    Receipt = 6,
    Attempt = 7,
    Journal = 8,
}

fn commitment(suite: SuiteId, tag: Tag, bytes: &[u8]) -> Result<String> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?;
    let mut frame = b"capgate/lab/broker/digest/1\0".to_vec();
    frame.extend_from_slice(&[suite.as_u8(), tag as u8]);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(bytes);
    let alg = suite.hash_alg();
    let slot = match alg {
        HashAlgId::Sha512 => raw_sha512(&frame),
        HashAlgId::Sha384 => {
            let mut digest = [0; 64];
            digest[..48].copy_from_slice(&raw_sha384(&frame));
            digest
        }
    };
    let digest = CanonicalDigest64::from_slot(alg, slot).ok_or(Error::Invalid)?;
    Ok(to_hex(digest.as_bytes()))
}

pub(super) fn policy_digest(suite: SuiteId, config: &super::Config) -> Result<String> {
    commitment(suite, Tag::Policy, &encode(config)?)
}
impl Policy {
    pub(super) fn digest_object(&self, tag: Tag, value: &impl Serialize) -> Result<String> {
        commitment(self.signer.suite, tag, &encode(value)?)
    }
    pub(super) fn journal_digest(&self, bytes: &[u8]) -> Result<String> {
        commitment(self.signer.suite, Tag::Journal, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_and_suites_bind_identical_bytes_and_padding_is_canonical() {
        let mut digests = std::collections::BTreeSet::new();
        for suite in [
            SuiteId::Ed25519Compat,
            SuiteId::HybridEd25519MlDsa65,
            SuiteId::Cnsa2MlDsa87,
        ] {
            for tag in [
                Tag::Policy,
                Tag::Review,
                Tag::Intent,
                Tag::Effect,
                Tag::Dispatch,
                Tag::Receipt,
                Tag::Attempt,
                Tag::Journal,
            ] {
                let value = commitment(suite, tag, b"{}").unwrap();
                assert_eq!(value.len(), 128);
                if suite == SuiteId::Cnsa2MlDsa87 {
                    assert_eq!(&value[96..], "0".repeat(32));
                }
                assert!(digests.insert(value));
            }
        }
    }
}
