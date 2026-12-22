//! Open canonical RFC 9162 Merkle witness tree-head and inclusion-proof wire formats
//! (`CPGW` v1 and `CPWP` v1), verifiable offline without any enterprise dependency.

use crate::{CanonicalName, Deployment, MAX_RECORD_BYTES, ProtocolError, Reader, Writer};

pub const WITNESS_DEPLOYMENT_PREFIX: &[u8] = b"capgate/witness/deployment/v1\0";
pub const WITNESS_TREE_HEAD_MAGIC: &[u8; 4] = b"CPGW";
pub const WITNESS_TREE_HEAD_VERSION: u16 = 1;
pub const WITNESS_PROOF_MAGIC: &[u8; 4] = b"CPWP";
pub const WITNESS_PROOF_VERSION: u16 = 1;
pub const MAX_WITNESS_AUDIT_PATH_LEN: usize = 32;
pub const MAX_SIGNED_WITNESS_HEAD_BYTES: usize = MAX_RECORD_BYTES;

/// Canonical unsigned Merkle witness epoch tree head (`CPGW` v1), signed under
/// `DomainId::AuditCheckpoint = 8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessTreeHead {
    witness_id: CanonicalName,
    witness_epoch: u64,
    issued_at: u64,
    leaf_count: u32,
    root_hash: [u8; 64],
}

impl WitnessTreeHead {
    pub fn new(
        witness_id: CanonicalName,
        witness_epoch: u64,
        issued_at: u64,
        leaf_count: u32,
        root_hash: [u8; 64],
    ) -> Result<Self, ProtocolError> {
        if witness_epoch == 0 || leaf_count == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "witness tree head requires witness_epoch >= 1 and leaf_count >= 1",
            ));
        }
        Ok(Self {
            witness_id,
            witness_epoch,
            issued_at,
            leaf_count,
            root_hash,
        })
    }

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
    pub const fn root_hash(&self) -> &[u8; 64] {
        &self.root_hash
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_bytes(WITNESS_TREE_HEAD_MAGIC);
        w.write_u16(WITNESS_TREE_HEAD_VERSION);
        self.witness_id.encode(w);
        w.write_u64(self.witness_epoch);
        w.write_u64(self.issued_at);
        w.write_u32(self.leaf_count);
        w.write_bytes(&self.root_hash);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(128);
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != WITNESS_TREE_HEAD_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        let ver = r.read_u16()?;
        if ver != WITNESS_TREE_HEAD_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let witness_id = CanonicalName::decode(&mut r)?;
        let witness_epoch = r.read_u64()?;
        let issued_at = r.read_u64()?;
        let leaf_count = r.read_u32()?;
        let root_hash = r.read_array::<64>()?;
        r.finish()?;
        Self::new(witness_id, witness_epoch, issued_at, leaf_count, root_hash)
    }
}

/// Canonical zero-payload RFC 9162 Merkle inclusion proof (`CPWP` v1) anchoring a deployment's
/// checkpoint `(log_index, head_record_hash)` into a `SignedWitnessTreeHead`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessInclusionProof {
    signed_tree_head_bytes: Vec<u8>,
    deployment: Deployment,
    log_index: u64,
    head_record_hash: [u8; 64],
    leaf_index: u32,
    audit_path: Vec<[u8; 64]>,
}

/// Inputs for constructing a validated [`WitnessInclusionProof`].
pub struct WitnessInclusionProofInput {
    pub signed_tree_head_bytes: Vec<u8>,
    pub deployment: Deployment,
    pub log_index: u64,
    pub head_record_hash: [u8; 64],
    pub leaf_index: u32,
    pub audit_path: Vec<[u8; 64]>,
}

impl WitnessInclusionProof {
    pub fn new(input: WitnessInclusionProofInput) -> Result<Self, ProtocolError> {
        if input.signed_tree_head_bytes.is_empty()
            || input.signed_tree_head_bytes.len() > MAX_SIGNED_WITNESS_HEAD_BYTES
        {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "witness_proof.signed_tree_head",
                len: input.signed_tree_head_bytes.len(),
            });
        }
        if input.log_index == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "witness inclusion proof requires log_index >= 1",
            ));
        }
        if input.audit_path.len() > MAX_WITNESS_AUDIT_PATH_LEN {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "witness_proof.audit_path",
                len: input.audit_path.len(),
            });
        }
        Ok(Self {
            signed_tree_head_bytes: input.signed_tree_head_bytes,
            deployment: input.deployment,
            log_index: input.log_index,
            head_record_hash: input.head_record_hash,
            leaf_index: input.leaf_index,
            audit_path: input.audit_path,
        })
    }

    pub fn signed_tree_head_bytes(&self) -> &[u8] {
        &self.signed_tree_head_bytes
    }
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn log_index(&self) -> u64 {
        self.log_index
    }
    pub const fn head_record_hash(&self) -> &[u8; 64] {
        &self.head_record_hash
    }
    pub const fn leaf_index(&self) -> u32 {
        self.leaf_index
    }
    pub fn audit_path(&self) -> &[[u8; 64]] {
        &self.audit_path
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_bytes(WITNESS_PROOF_MAGIC);
        w.write_u16(WITNESS_PROOF_VERSION);
        w.write_blob(&self.signed_tree_head_bytes);
        self.deployment.encode(w);
        w.write_u64(self.log_index);
        w.write_bytes(&self.head_record_hash);
        w.write_u32(self.leaf_index);
        w.write_u8(self.audit_path.len() as u8);
        for node in &self.audit_path {
            w.write_bytes(node);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(256 + self.signed_tree_head_bytes.len());
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != WITNESS_PROOF_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        let ver = r.read_u16()?;
        if ver != WITNESS_PROOF_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let signed_tree_head_bytes = r
            .read_blob(
                MAX_SIGNED_WITNESS_HEAD_BYTES,
                "witness_proof.signed_tree_head",
            )?
            .to_vec();
        let deployment = Deployment::decode(&mut r)?;
        let log_index = r.read_u64()?;
        let head_record_hash = r.read_array::<64>()?;
        let leaf_index = r.read_u32()?;
        let path_len = r.read_u8()? as usize;
        if path_len > MAX_WITNESS_AUDIT_PATH_LEN {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "witness_proof.audit_path",
                len: path_len,
            });
        }
        let mut audit_path = Vec::with_capacity(path_len);
        for _ in 0..path_len {
            audit_path.push(r.read_array::<64>()?);
        }
        r.finish()?;
        Self::new(WitnessInclusionProofInput {
            signed_tree_head_bytes,
            deployment,
            log_index,
            head_record_hash,
            leaf_index,
            audit_path,
        })
    }
}

/// Decompose `(leaf_index, leaf_count)` under RFC 9162 §2.1.1 left-complete binary tree splits
/// (`k` = largest power of two strictly less than `sub_n`). Returns top-down `is_right_child`
/// booleans; reversing the slice yields the exact leaf-to-root audit-path direction sequence.
pub fn rfc9162_expected_audit_path_directions(
    leaf_index: u32,
    leaf_count: u32,
) -> Result<Vec<bool>, ProtocolError> {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return Err(ProtocolError::InvalidPolicy(
            "witness leaf_index out of bounds for leaf_count",
        ));
    }
    let mut sub_m = leaf_index;
    let mut sub_n = leaf_count;
    let mut steps = Vec::with_capacity(32);
    while sub_n > 1 {
        let k = 1u32 << (31 - (sub_n - 1).leading_zeros());
        if sub_m < k {
            steps.push(false);
            sub_n = k;
        } else {
            steps.push(true);
            sub_m -= k;
            sub_n -= k;
        }
    }
    Ok(steps)
}
