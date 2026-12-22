//! AEAD-sealed [`SecretlessVault`] envelopes at rest (`EE Spec 0003 §3.2`).
//!
//! Format (`SealedVaultEnvelope`):
//! `magic = b"EESV" (4B) || version = 1u16 LE (2B) || kek_id: blob(CanonicalName) ||`
//! `key_version: u32 LE (>= 1) || nonce: [u8; 12] || ciphertext_and_tag: blob`.
//!
//! Canonical Additional Authenticated Data (`AAD`) binds `(deployment, kek_id, vault_id, key_version)`
//! with explicit length delimiters so encrypted vault envelopes cannot be transplanted across
//! deployments, vault identifiers, KEKs, or rolled-back key versions.

use crate::vault::SecretlessVault;
use capgate_protocol::{CanonicalName, Deployment, ProtocolError, Reader, Writer};
use capgate_runtime::RuntimeError;
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const SEALED_VAULT_MAGIC: &[u8; 4] = b"EESV";
const SEALED_VAULT_VERSION: u16 = 1;
const SEALED_VAULT_AAD_PREFIX: &[u8] = b"capgate/ee/sealed-vault/v1\0";
const MAX_SEALED_CIPHERTEXT_BYTES: usize = 1024 * 1024;
const POLY1305_TAG_LEN: usize = 16;

/// Build length-delimited canonical AAD binding `(deployment, kek_id, vault_id, key_version)`:
/// `b"capgate/ee/sealed-vault/v1\0" || len_u32_le(deployment_bytes) || deployment_bytes ||`
/// `len_u32_le(kek_id) || kek_id || len_u32_le(vault_id) || vault_id || key_version_le`.
pub fn build_sealed_vault_aad(
    deployment: &Deployment,
    kek_id: &CanonicalName,
    vault_id: &CanonicalName,
    key_version: u32,
) -> Vec<u8> {
    let dep_bytes = deployment.to_bytes();
    let kek_bytes = kek_id.as_str().as_bytes();
    let vid_bytes = vault_id.as_str().as_bytes();
    let mut aad = Vec::with_capacity(
        SEALED_VAULT_AAD_PREFIX.len()
            + 4
            + dep_bytes.len()
            + 4
            + kek_bytes.len()
            + 4
            + vid_bytes.len()
            + 4,
    );
    aad.extend_from_slice(SEALED_VAULT_AAD_PREFIX);
    aad.extend_from_slice(&(dep_bytes.len() as u32).to_le_bytes());
    aad.extend_from_slice(&dep_bytes);
    aad.extend_from_slice(&(kek_bytes.len() as u32).to_le_bytes());
    aad.extend_from_slice(kek_bytes);
    aad.extend_from_slice(&(vid_bytes.len() as u32).to_le_bytes());
    aad.extend_from_slice(vid_bytes);
    aad.extend_from_slice(&key_version.to_le_bytes());
    aad
}

/// Derive a domain-separated 256-bit AEAD subkey from a 256-bit master KEK and canonical AAD so
/// distinct `(deployment, vault_id, key_version)` envelopes never share raw AEAD key material.
pub(crate) fn derive_vault_aead_subkey(master_kek: &[u8; 32], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha512::new();
    h.update(b"capgate/ee/sealed-vault-kdf/v1\0");
    h.update(master_kek);
    h.update((aad.len() as u64).to_le_bytes());
    h.update(aad);
    let full = Zeroizing::new(h.finalize());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&full[..32]);
    out
}

/// Provider resolving 256-bit AEAD keys for [`SealedVaultEnvelope`] seal/unseal operations (backed
/// either by an in-memory zeroizing KEK keyring or an out-of-process KMS daemon).
pub trait VaultKekProvider: Send + Sync {
    /// Resolve the 32-byte AEAD key for `(kek_id, key_version, aad)`, failing closed on unknown
    /// `kek_id` or unknown/retired `key_version`.
    fn resolve_aead_key(
        &self,
        kek_id: &CanonicalName,
        key_version: u32,
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RuntimeError>;
}

/// Zeroize-on-drop local KEK keyring supporting versioned key rotation and minimum version floors.
pub struct InMemoryVaultKek {
    kek_id: CanonicalName,
    min_version: u32,
    versions: BTreeMap<u32, Zeroizing<[u8; 32]>>,
}

impl InMemoryVaultKek {
    pub fn new(
        kek_id: CanonicalName,
        key_version: u32,
        raw_kek: [u8; 32],
    ) -> Result<Self, RuntimeError> {
        if key_version == 0 || raw_kek == [0u8; 32] {
            return Err(RuntimeError::Conflict(
                "vault KEK requires key_version >= 1 and non-zero 256-bit key material",
            ));
        }
        let mut versions = BTreeMap::new();
        versions.insert(key_version, Zeroizing::new(raw_kek));
        Ok(Self {
            kek_id,
            min_version: key_version,
            versions,
        })
    }

    pub fn insert_version(
        &mut self,
        key_version: u32,
        raw_kek: [u8; 32],
    ) -> Result<(), RuntimeError> {
        if key_version == 0 || raw_kek == [0u8; 32] {
            return Err(RuntimeError::Conflict(
                "vault KEK requires key_version >= 1 and non-zero 256-bit key material",
            ));
        }
        if self.versions.contains_key(&key_version) {
            return Err(RuntimeError::Conflict("duplicate KEK key_version"));
        }
        self.versions.insert(key_version, Zeroizing::new(raw_kek));
        Ok(())
    }

    pub fn set_min_version(&mut self, min_version: u32) -> Result<(), RuntimeError> {
        if min_version == 0 || !self.versions.keys().any(|&v| v >= min_version) {
            return Err(RuntimeError::Conflict(
                "min_version exceeds all configured KEK versions",
            ));
        }
        self.min_version = min_version;
        Ok(())
    }

    pub fn kek_id(&self) -> &CanonicalName {
        &self.kek_id
    }
}

impl VaultKekProvider for InMemoryVaultKek {
    fn resolve_aead_key(
        &self,
        kek_id: &CanonicalName,
        key_version: u32,
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RuntimeError> {
        if kek_id != &self.kek_id {
            return Err(RuntimeError::Conflict("sealed vault kek_id mismatch"));
        }
        if key_version < self.min_version {
            return Err(RuntimeError::Conflict(
                "sealed vault key_version is below active anti-rollback floor",
            ));
        }
        let master = self
            .versions
            .get(&key_version)
            .ok_or(RuntimeError::Conflict("unknown sealed vault key_version"))?;
        Ok(derive_vault_aead_subkey(master, aad))
    }
}

/// Canonical AEAD-sealed `SecretlessVault` envelope (`EE Spec 0003 §3.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct SealedVaultEnvelope {
    kek_id: CanonicalName,
    key_version: u32,
    nonce: [u8; 12],
    ciphertext_and_tag: Vec<u8>,
}

impl core::fmt::Debug for SealedVaultEnvelope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedVaultEnvelope")
            .field("kek_id", &self.kek_id)
            .field("key_version", &self.key_version)
            .field("ciphertext_len", &self.ciphertext_and_tag.len())
            .finish()
    }
}

impl SealedVaultEnvelope {
    /// Seal raw JSON vault configuration bytes under `(deployment, vault_id, kek_id, key_version)`.
    /// Validates `SecretlessVault::from_json_bytes` before sealing so malformed configs fail early.
    pub fn seal_vault_json<P: VaultKekProvider + ?Sized>(
        provider: &P,
        deployment: &Deployment,
        vault_id: &CanonicalName,
        kek_id: CanonicalName,
        key_version: u32,
        plaintext_json: &[u8],
    ) -> Result<Self, RuntimeError> {
        if key_version == 0 {
            return Err(RuntimeError::Conflict(
                "sealed vault key_version must be >= 1",
            ));
        }
        let _ = SecretlessVault::from_json_bytes(plaintext_json)?;
        let aad = build_sealed_vault_aad(deployment, &kek_id, vault_id, key_version);
        let aead_key = provider.resolve_aead_key(&kek_id, key_version, &aad)?;
        let mut nonce = [0u8; 12];
        let r32 = capgate_crypto::random_nonce_32()?;
        nonce.copy_from_slice(&r32[..12]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
        let ciphertext_and_tag = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext_json,
                    aad: &aad,
                },
            )
            .map_err(|_| RuntimeError::Conflict("AEAD encryption failed"))?;
        Ok(Self {
            kek_id,
            key_version,
            nonce,
            ciphertext_and_tag,
        })
    }

    pub fn kek_id(&self) -> &CanonicalName {
        &self.kek_id
    }

    pub fn key_version(&self) -> u32 {
        self.key_version
    }

    pub fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }

    pub fn ciphertext_and_tag(&self) -> &[u8] {
        &self.ciphertext_and_tag
    }

    /// Encode canonical binary `EESV` v1 wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(SEALED_VAULT_MAGIC);
        w.write_u16(SEALED_VAULT_VERSION);
        w.write_blob(self.kek_id.as_str().as_bytes());
        w.write_u32(self.key_version);
        w.write_bytes(&self.nonce);
        w.write_blob(&self.ciphertext_and_tag);
        w.into_bytes()
    }

    /// Parse canonical binary `EESV` v1 wire bytes, rejecting trailing bytes or invalid lengths.
    pub fn decode_exact(raw: &[u8]) -> Result<Self, RuntimeError> {
        let parse = || -> Result<Self, ProtocolError> {
            let mut r = Reader::new(raw);
            if &r.read_array::<4>()? != SEALED_VAULT_MAGIC {
                return Err(ProtocolError::InvalidMagic);
            }
            let ver = r.read_u16()?;
            if ver != SEALED_VAULT_VERSION {
                return Err(ProtocolError::UnsupportedVersion(ver));
            }
            let kek_id = CanonicalName::from_bytes(r.read_blob(64, "eesv.kek_id")?)?;
            let key_version = r.read_u32()?;
            if key_version == 0 {
                return Err(ProtocolError::InvalidPolicy(
                    "sealed vault key_version must be >= 1",
                ));
            }
            let nonce = r.read_array::<12>()?;
            let ct = r
                .read_blob(MAX_SEALED_CIPHERTEXT_BYTES, "eesv.ciphertext")?
                .to_vec();
            if ct.len() <= POLY1305_TAG_LEN {
                return Err(ProtocolError::Truncated);
            }
            r.finish()?;
            Ok(Self {
                kek_id,
                key_version,
                nonce,
                ciphertext_and_tag: ct,
            })
        };
        Ok(parse()?)
    }

    /// Unseal strictly in memory into a zeroized buffer and parse [`SecretlessVault`], failing
    /// closed on any ciphertext/tag tamper, AAD (`deployment`, `vault_id`, `key_version`) mismatch,
    /// or KEK mismatch.
    pub fn unseal_vault<P: VaultKekProvider + ?Sized>(
        &self,
        provider: &P,
        deployment: &Deployment,
        vault_id: &CanonicalName,
        min_key_version: u32,
    ) -> Result<SecretlessVault, RuntimeError> {
        if self.key_version < min_key_version.max(1) {
            return Err(RuntimeError::Conflict(
                "sealed vault key_version below required min_key_version",
            ));
        }
        let aad = build_sealed_vault_aad(deployment, &self.kek_id, vault_id, self.key_version);
        let aead_key = provider.resolve_aead_key(&self.kek_id, self.key_version, &aad)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&self.nonce),
                    Payload {
                        msg: &self.ciphertext_and_tag,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    RuntimeError::Conflict(
                        "sealed vault AEAD authentication failed (tampered ciphertext, AAD, or wrong KEK)",
                    )
                })?,
        );
        SecretlessVault::from_json_bytes(&plain)
    }
}
