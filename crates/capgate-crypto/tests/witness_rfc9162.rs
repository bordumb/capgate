//! Pure Apache-2.0 unit & negative-control tests for RFC 9162 `WitnessTreeHead` (`CPGW` v1) and
//! `WitnessInclusionProof` (`CPWP` v1) across tree sizes `M = 1..=9`, all 4 base suites, role
//! policy, and second-preimage / structural mutations.

use capgate_crypto::witness::{
    build_rfc9162_merkle_tree, compute_witness_deployment_digest, compute_witness_leaf_hash,
    compute_witness_node_hash, sign_witness_tree_head, verify_witness_inclusion_proof,
};
use capgate_crypto::{CryptoError, KeyPair, assemble_threshold_public_key, random_object_id};
use capgate_protocol::witness::{
    WitnessInclusionProof, WitnessInclusionProofInput, WitnessTreeHead,
};
use capgate_protocol::{CanonicalName, Deployment, SuiteId};

fn sample_deployment(idx: usize) -> Deployment {
    Deployment {
        audience: CanonicalName::parse(&format!("oss-witness-dep-{idx}")).unwrap(),
        workspace: random_object_id().unwrap(),
    }
}

#[test]
fn rfc9162_tree_topologies_all_base_suites_and_negative_controls() {
    for suite in [
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::Cnsa2MlDsa87,
        SuiteId::Ed25519Compat,
        SuiteId::SlhDsaShake256f,
    ] {
        let witness_kp = KeyPair::generate(suite).unwrap();
        let witness_pub = witness_kp.public_key();

        // Exercise all tree sizes M = 1..=9 (powers of two and left-complete odd/asymmetric sizes):
        for leaf_count in 1usize..=9 {
            let mut entries: Vec<([u8; 64], Deployment, u64, [u8; 64])> = (0..leaf_count)
                .map(|i| {
                    let dep = sample_deployment(i);
                    let digest = compute_witness_deployment_digest(&dep);
                    let log_idx = (i as u64 + 1) * 7;
                    let mut head_hash = [0u8; 64];
                    head_hash[0] = (i as u8) + 1;
                    head_hash[63] = 0xa5;
                    (digest, dep, log_idx, head_hash)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            let leaves: Vec<[u8; 64]> = entries
                .iter()
                .map(|(d, _, idx, h)| compute_witness_leaf_hash(d, *idx, h))
                .collect();
            let tree = build_rfc9162_merkle_tree(&leaves).unwrap();

            // Specifically check M = 5 RFC 9162 left-complete geometry:
            // leaves 0..=3 have depth 3 (`path_len == 3`), leaf 4 has depth 1 (`path_len == 1`).
            if leaf_count == 5 {
                for p in &tree.audit_paths()[0..4] {
                    assert_eq!(p.len(), 3);
                }
                assert_eq!(tree.audit_paths()[4].len(), 1);
            }

            let head = WitnessTreeHead::new(
                CanonicalName::parse("grid-alpha").unwrap(),
                42,
                1_700_000_000,
                leaf_count as u32,
                *tree.root_hash(),
            )
            .unwrap();
            let signed_head = sign_witness_tree_head(&witness_kp, &head).unwrap();

            for (leaf_idx, ((_, dep, log_idx, head_hash), path)) in
                entries.iter().zip(tree.audit_paths().iter()).enumerate()
            {
                let proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
                    signed_tree_head_bytes: signed_head.clone(),
                    deployment: dep.clone(),
                    log_index: *log_idx,
                    head_record_hash: *head_hash,
                    leaf_index: leaf_idx as u32,
                    audit_path: path.clone(),
                })
                .unwrap();
                let raw_proof = proof.to_bytes();
                let verified =
                    verify_witness_inclusion_proof(&raw_proof, &witness_pub, dep).unwrap();
                assert_eq!(verified.witness_epoch(), 42);
                assert_eq!(verified.leaf_count(), leaf_count as u32);
                assert_eq!(verified.leaf_index(), leaf_idx as u32);
                assert_eq!(verified.log_index(), *log_idx);
                assert_eq!(verified.head_record_hash(), head_hash);

                // Trailing byte must fail closed:
                let mut trailing = raw_proof.clone();
                trailing.push(0);
                assert!(verify_witness_inclusion_proof(&trailing, &witness_pub, dep).is_err());

                // Wrong deployment must fail closed:
                let wrong_dep = sample_deployment(999);
                assert!(
                    verify_witness_inclusion_proof(&raw_proof, &witness_pub, &wrong_dep).is_err()
                );

                // Extra sibling node (wrong RFC 9162 path_len for (leaf_index, leaf_count)) must fail closed:
                let mut longer_path = path.clone();
                longer_path.push([0x11; 64]);
                let bad_len_proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
                    signed_tree_head_bytes: signed_head.clone(),
                    deployment: dep.clone(),
                    log_index: *log_idx,
                    head_record_hash: *head_hash,
                    leaf_index: leaf_idx as u32,
                    audit_path: longer_path,
                })
                .unwrap();
                assert!(
                    verify_witness_inclusion_proof(&bad_len_proof.to_bytes(), &witness_pub, dep)
                        .is_err()
                );

                // Out-of-range leaf_index == leaf_count must fail closed:
                let oob_proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
                    signed_tree_head_bytes: signed_head.clone(),
                    deployment: dep.clone(),
                    log_index: *log_idx,
                    head_record_hash: *head_hash,
                    leaf_index: leaf_count as u32,
                    audit_path: path.clone(),
                })
                .unwrap();
                assert!(
                    verify_witness_inclusion_proof(&oob_proof.to_bytes(), &witness_pub, dep)
                        .is_err()
                );

                // 1-bit sibling mutation (when path non-empty) must fail closed:
                if !path.is_empty() {
                    let mut mutated_path = path.clone();
                    mutated_path[0][0] ^= 0x01;
                    let bad_sib_proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
                        signed_tree_head_bytes: signed_head.clone(),
                        deployment: dep.clone(),
                        log_index: *log_idx,
                        head_record_hash: *head_hash,
                        leaf_index: leaf_idx as u32,
                        audit_path: mutated_path,
                    })
                    .unwrap();
                    assert!(
                        verify_witness_inclusion_proof(
                            &bad_sib_proof.to_bytes(),
                            &witness_pub,
                            dep
                        )
                        .is_err()
                    );
                }
            }
        }
    }
}

#[test]
fn domain_tag_second_preimage_and_threshold_role_policy_rejected() {
    let witness_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = sample_deployment(1);
    let dep_digest = compute_witness_deployment_digest(&dep);

    // Second-preimage attack: sign a tree root equal to `0x01 || left || right` (internal node tag)
    // and attempt to verify it as a 1-leaf (`0x00` leaf tag) inclusion proof!
    let fake_root = compute_witness_node_hash(&dep_digest, &[0xaa; 64]);
    let head = WitnessTreeHead::new(
        CanonicalName::parse("sec-preimage").unwrap(),
        1,
        1_700_000_100,
        1,
        fake_root,
    )
    .unwrap();
    let signed_head = sign_witness_tree_head(&witness_kp, &head).unwrap();
    let forged_proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
        signed_tree_head_bytes: signed_head.clone(),
        deployment: dep.clone(),
        log_index: 1,
        head_record_hash: [0xaa; 64],
        leaf_index: 0,
        audit_path: Vec::new(),
    })
    .unwrap();
    assert!(
        verify_witness_inclusion_proof(&forged_proof.to_bytes(), &witness_kp.public_key(), &dep)
            .is_err()
    );

    // Role-specific SuitePolicy: ThresholdV1 public key MUST be rejected as `witness_key`!
    let m1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let m2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let thresh_pub =
        assemble_threshold_public_key(2, vec![m1.public_key(), m2.public_key()]).unwrap();
    assert_eq!(
        verify_witness_inclusion_proof(&forged_proof.to_bytes(), &thresh_pub, &dep),
        Err(CryptoError::KeyRoleMismatch)
    );

    // Zero leaf_count, zero witness_epoch, and zero log_index are unrepresentable at construction:
    assert!(
        WitnessTreeHead::new(
            CanonicalName::parse("zero-check").unwrap(),
            0,
            100,
            1,
            [0x11; 64]
        )
        .is_err()
    );
    assert!(
        WitnessTreeHead::new(
            CanonicalName::parse("zero-check").unwrap(),
            1,
            100,
            0,
            [0x11; 64]
        )
        .is_err()
    );
    assert!(
        WitnessInclusionProof::new(WitnessInclusionProofInput {
            signed_tree_head_bytes: signed_head,
            deployment: dep,
            log_index: 0,
            head_record_hash: [0x11; 64],
            leaf_index: 0,
            audit_path: Vec::new(),
        })
        .is_err()
    );
}
