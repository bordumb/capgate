//! Unit & negative-control tests for the vendor-blind [`DomainSigner`] seam and mandatory
//! post-sign [`verify_domain`] / [`verify_channel_auth`] guards.

use capgate_crypto::{
    CryptoError, DomainSigner, KeyPair, key_id, sign_channel_auth_verified, sign_domain_verified,
    sign_log_record,
};
use capgate_protocol::{
    CanonicalName, CheckpointRecordBody, Deployment, DomainId, EncodedKey, ObjectId, RecordCommon,
    RecordDomain, SuiteId,
};

struct FaultyBitFlipSigner {
    inner: KeyPair,
    wrong_kid: Option<[u8; 32]>,
}

impl DomainSigner for FaultyBitFlipSigner {
    fn public_key(&self) -> &EncodedKey {
        self.inner.public_key_ref()
    }

    fn kid(&self) -> [u8; 32] {
        self.wrong_kid.unwrap_or_else(|| key_id(self.public_key()))
    }

    fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sig = self.inner.sign_domain(domain, payload)?;
        sig[0] ^= 0x80;
        Ok(sig)
    }

    fn sign_channel_auth(&self, role_tag: &[u8], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sig = self.inner.sign_channel_auth(role_tag, payload)?;
        sig[0] ^= 0x80;
        Ok(sig)
    }
}

#[test]
fn domain_signer_post_sign_verification_rejects_corrupted_signatures_and_mismatched_kids() {
    let good = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let ok_sig = sign_domain_verified(&good, DomainId::RootGrant, b"hello").unwrap();
    assert!(!ok_sig.is_empty());

    let faulty = FaultyBitFlipSigner {
        inner: KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        wrong_kid: None,
    };
    assert_eq!(
        sign_domain_verified(&faulty, DomainId::RootGrant, b"hello"),
        Err(CryptoError::SignatureVerificationFailed)
    );
    assert_eq!(
        sign_channel_auth_verified(&faulty, b"server-hello", b"handshake"),
        Err(CryptoError::SignatureVerificationFailed)
    );

    let body = CheckpointRecordBody {
        common: RecordCommon {
            deployment: Deployment {
                audience: CanonicalName::parse("aud").unwrap(),
                workspace: ObjectId::from_bytes([1u8; 16]).unwrap(),
            },
            log_index: 1,
            recorded_at: 1_750_000_000,
            policy_digest: [0x22; 64],
            signer_kid: faulty.kid(),
            previous_record_hash: [0u8; 64],
        },
        record_count: 0,
        head_record_hash: [0u8; 64],
    }
    .to_bytes();
    assert_eq!(
        sign_log_record(&faulty, RecordDomain::Checkpoint, &body),
        Err(CryptoError::SignatureVerificationFailed)
    );

    let mismatched_kid = FaultyBitFlipSigner {
        inner: KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        wrong_kid: Some([0xff; 32]),
    };
    assert!(matches!(
        sign_domain_verified(&mismatched_kid, DomainId::RootGrant, b"hello"),
        Err(CryptoError::BindingMismatch(_))
    ));
}
