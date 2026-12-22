//! RFC 9162 SHA-512 Merkle tree construction, signed `WitnessTreeHead` envelopes, and offline
//! `WitnessInclusionProof` verification (`DomainId::AuditCheckpoint = 8`).

use crate::CryptoError;
use crate::suite::{DomainSigner, sign_domain_verified, verify_domain};
use capgate_protocol::{
    CanonicalName, Deployment, DomainId, EncodedKey, ProtocolError, Reader, Writer,
    witness::{
        MAX_SIGNED_WITNESS_HEAD_BYTES, WITNESS_DEPLOYMENT_PREFIX, WitnessInclusionProof,
        WitnessTreeHead, rfc9162_expected_audit_path_directions,
    },
};
use sha2::{Digest, Sha512};

pub const WITNESS_LEAF_DOMAIN_TAG: u8 = 0x00;
pub const WITNESS_NODE_DOMAIN_TAG: u8 = 0x01;
pub const WITNESS_LEAF_PREIMAGE_BYTES: usize = 137;
pub const WITNESS_NODE_PREIMAGE_BYTES: usize = 129;

/// Verified external checkpoint anchor extracted from a [`WitnessInclusionProof`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWitnessAnchor {
    witness_id: CanonicalName,
    witness_epoch: u64,
    issued_at: u64,
    leaf_count: u32,
    leaf_index: u32,
    root_hash: [u8; 64],
    log_index: u64,
    head_record_hash: [u8; 64],
}

impl VerifiedWitnessAnchor {
    pub fn witness_id(&self) -> &CanonicalName {
        &self.witness_id
    }
    pub const fn witness_epoch(&self) -> u64 {
        self.witness_epoch
    }
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }
    pub const fn leaf_count(&self) -> u32 {
        self.leaf_count
    }
    pub const fn leaf_index(&self) -> u32 {
        self.leaf_index
    }
    pub const fn root_hash(&self) -> &[u8; 64] {
        &self.root_hash
    }
    pub const fn log_index(&self) -> u64 {
        self.log_index
    }
    pub const fn head_record_hash(&self) -> &[u8; 64] {
        &self.head_record_hash
    }
}

/// Compute `SHA-512("capgate/witness/deployment/v1\0" || deployment_bytes)`.
pub fn compute_witness_deployment_digest(deployment: &Deployment) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(WITNESS_DEPLOYMENT_PREFIX);
    h.update(deployment.to_bytes());
    h.finalize().into()
}

/// Compute RFC 9162 domain-separated leaf hash over the exact 137-byte zero-payload preimage:
/// `0x00 || deployment_digest(64B) || log_index(u64_le) || head_record_hash(64B)`.
pub fn compute_witness_leaf_hash(
    deployment_digest: &[u8; 64],
    log_index: u64,
    head_record_hash: &[u8; 64],
) -> [u8; 64] {
    let mut preimage = [0u8; WITNESS_LEAF_PREIMAGE_BYTES];
    preimage[0] = WITNESS_LEAF_DOMAIN_TAG;
    preimage[1..65].copy_from_slice(deployment_digest);
    preimage[65..73].copy_from_slice(&log_index.to_le_bytes());
    preimage[73..137].copy_from_slice(head_record_hash);
    Sha512::digest(preimage).into()
}

/// Compute RFC 9162 domain-separated internal node hash over the exact 129-byte preimage:
/// `0x01 || left_hash(64B) || right_hash(64B)`.
pub fn compute_witness_node_hash(left_hash: &[u8; 64], right_hash: &[u8; 64]) -> [u8; 64] {
    let mut preimage = [0u8; WITNESS_NODE_PREIMAGE_BYTES];
    preimage[0] = WITNESS_NODE_DOMAIN_TAG;
    preimage[1..65].copy_from_slice(left_hash);
    preimage[65..129].copy_from_slice(right_hash);
    Sha512::digest(preimage).into()
}

/// Output of [`build_rfc9162_merkle_tree`]: the RFC 9162 Merkle root and per-leaf audit paths
/// ordered leaf-to-root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltWitnessTree {
    root_hash: [u8; 64],
    audit_paths: Vec<Vec<[u8; 64]>>,
}

impl BuiltWitnessTree {
    pub const fn root_hash(&self) -> &[u8; 64] {
        &self.root_hash
    }

    pub fn audit_paths(&self) -> &[Vec<[u8; 64]>] {
        &self.audit_paths
    }
}

/// Build an RFC 9162 §2.1.1 left-complete binary Merkle tree over `1..=u32::MAX` pre-hashed leaves,
/// returning a [`BuiltWitnessTree`] where each leaf's audit path is ordered leaf-to-root.
pub fn build_rfc9162_merkle_tree(
    leaf_hashes: &[[u8; 64]],
) -> Result<BuiltWitnessTree, CryptoError> {
    if leaf_hashes.is_empty() || u32::try_from(leaf_hashes.len()).is_err() {
        return Err(CryptoError::Protocol(ProtocolError::InvalidPolicy(
            "RFC 9162 witness tree requires 1..=u32::MAX leaves",
        )));
    }
    let mut paths = vec![Vec::new(); leaf_hashes.len()];
    let root_hash = build_subtree_and_paths(leaf_hashes, 0, &mut paths);
    Ok(BuiltWitnessTree {
        root_hash,
        audit_paths: paths,
    })
}

fn build_subtree_and_paths(
    slice: &[[u8; 64]],
    base_idx: usize,
    paths: &mut [Vec<[u8; 64]>],
) -> [u8; 64] {
    if slice.len() == 1 {
        return slice[0];
    }
    let n = slice.len() as u32;
    let k = (1u32 << (31 - (n - 1).leading_zeros())) as usize;
    let left_hash = build_subtree_and_paths(&slice[..k], base_idx, paths);
    let right_hash = build_subtree_and_paths(&slice[k..], base_idx + k, paths);
    for path in &mut paths[base_idx..base_idx + k] {
        path.push(right_hash);
    }
    for path in &mut paths[base_idx + k..base_idx + slice.len()] {
        path.push(left_hash);
    }
    compute_witness_node_hash(&left_hash, &right_hash)
}

/// Sign `WitnessTreeHead` as `Signed(witness_suite, DomainId::AuditCheckpoint, WitnessTreeHead)`
/// (`blob(head_bytes) | signature`), enforcing base-suite `ReceiptSigner` role policy and mandatory
/// post-sign verification (`sign_domain_verified`).
pub fn sign_witness_tree_head<S: DomainSigner + ?Sized>(
    signer: &S,
    head: &WitnessTreeHead,
) -> Result<Vec<u8>, CryptoError> {
    if !signer.suite().is_base_suite() {
        return Err(CryptoError::KeyRoleMismatch);
    }
    let head_bytes = head.to_bytes();
    let sig = sign_domain_verified(signer, DomainId::AuditCheckpoint, &head_bytes)?;
    let mut w = Writer::with_capacity(4 + head_bytes.len() + sig.len());
    w.write_blob(&head_bytes);
    w.write_bytes(&sig);
    let out = w.into_bytes();
    if out.len() > MAX_SIGNED_WITNESS_HEAD_BYTES {
        return Err(CryptoError::Protocol(ProtocolError::LengthOutOfBounds {
            field: "witness.signed_tree_head",
            len: out.len(),
        }));
    }
    Ok(out)
}

/// Decode and cryptographically verify `SignedWitnessTreeHead` against a pinned `witness_key`
/// (deriving `SuiteId` strictly from `witness_key` and rejecting non-base suites).
pub fn decode_and_verify_signed_witness_tree_head(
    raw: &[u8],
    witness_key: &EncodedKey,
) -> Result<WitnessTreeHead, CryptoError> {
    if !witness_key.suite.is_base_suite() {
        return Err(CryptoError::KeyRoleMismatch);
    }
    if raw.len() > MAX_SIGNED_WITNESS_HEAD_BYTES {
        return Err(CryptoError::Protocol(ProtocolError::LengthOutOfBounds {
            field: "witness.signed_tree_head",
            len: raw.len(),
        }));
    }
    let mut r = Reader::new(raw);
    let head_bytes = r.read_blob(4096, "witness.tree_head")?;
    let sig = r
        .read_signature_for_suite(witness_key.suite)
        .map_err(|_| CryptoError::InvalidSignatureEncoding("witness tree head signature length"))?;
    r.finish()?;
    verify_domain(witness_key, DomainId::AuditCheckpoint, head_bytes, &sig)?;
    Ok(WitnessTreeHead::decode_exact(head_bytes)?)
}

/// Independently verify a canonical `WitnessInclusionProof` (`CPWP` v1) against an externally
/// pinned `witness_key` and `expected_deployment`.
pub fn verify_witness_inclusion_proof(
    proof_bytes: &[u8],
    witness_key: &EncodedKey,
    expected_deployment: &Deployment,
) -> Result<VerifiedWitnessAnchor, CryptoError> {
    let proof = WitnessInclusionProof::decode_exact(proof_bytes)?;
    if proof.deployment() != expected_deployment {
        return Err(CryptoError::BindingMismatch(
            "witness inclusion proof deployment mismatch",
        ));
    }
    let head =
        decode_and_verify_signed_witness_tree_head(proof.signed_tree_head_bytes(), witness_key)?;
    let directions = rfc9162_expected_audit_path_directions(proof.leaf_index(), head.leaf_count())?;
    if proof.audit_path().len() != directions.len() {
        return Err(CryptoError::LogVerificationFailed(
            "witness inclusion proof audit_path length disagrees with RFC 9162 tree geometry"
                .into(),
        ));
    }
    let dep_digest = compute_witness_deployment_digest(expected_deployment);
    let mut current =
        compute_witness_leaf_hash(&dep_digest, proof.log_index(), proof.head_record_hash());
    for (sibling, &is_right_child) in proof.audit_path().iter().zip(directions.iter().rev()) {
        current = if is_right_child {
            compute_witness_node_hash(sibling, &current)
        } else {
            compute_witness_node_hash(&current, sibling)
        };
    }
    let diff = current
        .iter()
        .zip(head.root_hash().iter())
        .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));
    if diff != 0 {
        return Err(CryptoError::LogVerificationFailed(
            "witness inclusion proof Merkle root mismatch".into(),
        ));
    }
    Ok(VerifiedWitnessAnchor {
        witness_id: head.witness_id().clone(),
        witness_epoch: head.witness_epoch(),
        issued_at: head.issued_at(),
        leaf_count: head.leaf_count(),
        leaf_index: proof.leaf_index(),
        root_hash: *head.root_hash(),
        log_index: proof.log_index(),
        head_record_hash: *proof.head_record_hash(),
    })
}
