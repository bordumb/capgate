//! Negative-control and fingerprint tests for `--witness-key` / `--witness-proof` post-quantum
//! `ProfileId` suite enforcement and `Fingerprints` preservation (`EE Spec 0005 §3.1`).

use capgate_crypto::witness::{
    build_rfc9162_merkle_tree, compute_witness_deployment_digest, compute_witness_leaf_hash,
    sign_witness_tree_head,
};
use capgate_crypto::{CryptoError, KeyPair, random_object_id, sign_log_record};
use capgate_protocol::witness::{
    WitnessInclusionProof, WitnessInclusionProofInput, WitnessTreeHead,
};
use capgate_protocol::{
    CanonicalName, CheckpointRecordBody, Deployment, EnforcementMode, ProfileId, RecordCommon,
    RecordDomain, SCHEMA_VERSION_V2, SuiteId, Writer, to_hex,
};
use capgate_sdk::{
    CustodyEpochInput, Provisioning, ReceiptBundle, SdkError, VerificationRequirements,
    pack_trusted_history, save_public_key,
};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("cg-sdk-wit-{prefix}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_single_checkpoint_bundle(
    dir: &std::path::Path,
    profile: ProfileId,
    deploy_suite: SuiteId,
) -> (
    Deployment,
    [u8; 64],
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
) {
    let dep = Deployment {
        audience: CanonicalName::parse("sdk-witness-profile-test").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let root_kp = KeyPair::generate(deploy_suite).unwrap();
    let gw_kp = KeyPair::generate(deploy_suite).unwrap();
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: 1_000,
        valid_until: 9_000,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();

    let cp = CheckpointRecordBody {
        common: RecordCommon {
            deployment: dep.clone(),
            log_index: 1,
            recorded_at: 2_000,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw_kp.kid(),
            previous_record_hash: [0u8; 64],
        },
        record_count: 0,
        head_record_hash: [0u8; 64],
    };
    let (raw_cp, cp_hash_d) =
        sign_log_record(&gw_kp, RecordDomain::Checkpoint, &cp.to_bytes()).unwrap();
    let cp_hash = cp_hash_d.into_bytes();

    let jsonl_path = dir.join("audit.jsonl");
    fs::write(
        &jsonl_path,
        format!("{{\"record\":\"{}\"}}\n", to_hex(&raw_cp)),
    )
    .unwrap();

    let mut sidecar_w = Writer::new();
    sidecar_w.write_blob(epoch.policy_bytes());
    sidecar_w.write_blob(epoch.trust_bytes());
    let sidecar_path = dir.join("sidecar.bin");
    fs::write(&sidecar_path, sidecar_w.into_bytes()).unwrap();

    let (hist_bytes, iv_txt) = pack_trusted_history(
        &dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: 1_000,
            valid_until: 9_000,
        }],
    )
    .unwrap();
    let hist_path = dir.join("history.bin");
    let iv_path = dir.join("intervals.txt");
    let anchor_path = dir.join("anchor.txt");
    fs::write(&hist_path, hist_bytes).unwrap();
    fs::write(&iv_path, iv_txt).unwrap();
    fs::write(&anchor_path, format!("1 {}\n", to_hex(&cp_hash))).unwrap();

    (
        dep,
        cp_hash,
        jsonl_path,
        sidecar_path,
        hist_path,
        iv_path,
        anchor_path,
    )
}

fn build_witness_proof_files(
    dir: &std::path::Path,
    tag: &str,
    witness_suite: SuiteId,
    dep: &Deployment,
    head_hash: [u8; 64],
) -> (PathBuf, PathBuf, [u8; 64], [u8; 64]) {
    let witness_kp = KeyPair::generate(witness_suite).unwrap();
    let dep_digest = compute_witness_deployment_digest(dep);
    let leaf = compute_witness_leaf_hash(&dep_digest, 1, &head_hash);
    let tree = build_rfc9162_merkle_tree(&[leaf]).unwrap();
    let head = WitnessTreeHead::new(
        CanonicalName::parse("sdk-witness").unwrap(),
        1,
        2_005,
        1,
        *tree.root_hash(),
    )
    .unwrap();
    let signed_head = sign_witness_tree_head(&witness_kp, &head).unwrap();
    let proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
        signed_tree_head_bytes: signed_head,
        deployment: dep.clone(),
        log_index: 1,
        head_record_hash: head_hash,
        leaf_index: 0,
        audit_path: Vec::new(),
    })
    .unwrap();
    let proof_bytes = proof.to_bytes();
    let proof_path = dir.join(format!("{tag}.proof"));
    let key_path = dir.join(format!("{tag}.pub"));
    fs::write(&proof_path, &proof_bytes).unwrap();
    save_public_key(&key_path, &witness_kp.public_key()).unwrap();
    let key_bytes = fs::read(&key_path).unwrap();
    (
        proof_path,
        key_path,
        Sha512::digest(&proof_bytes).into(),
        Sha512::digest(&key_bytes).into(),
    )
}

#[test]
fn post_quantum_profiles_reject_classical_or_weaker_witness_keys_and_preserve_fingerprints() {
    // 1. ProfileId::Default rejects classical Ed25519Compat witness keys (`SuiteRejectedByProfile`)
    //    while accepting HybridEd25519MlDsa65 and Cnsa2MlDsa87 witness roots!
    let tmp_def = TempDirGuard::new("default");
    let (dep_def, hash_def, jsonl_d, side_d, hist_d, iv_d, anchor_d) =
        write_single_checkpoint_bundle(
            &tmp_def.0,
            ProfileId::Default,
            SuiteId::HybridEd25519MlDsa65,
        );
    let (ed_proof, ed_pub, _, _) = build_witness_proof_files(
        &tmp_def.0,
        "ed25519",
        SuiteId::Ed25519Compat,
        &dep_def,
        hash_def,
    );
    let bundle_no_anchor = ReceiptBundle {
        jsonl: &jsonl_d,
        sidecar: &side_d,
        trusted_history: &hist_d,
        effective_intervals: &iv_d,
        anchor: None,
    };
    let req = VerificationRequirements {
        strict_verdict: false,
        require_anchor: true,
        require_final_anchor: true,
        require_strict_read_log: false,
    };
    assert!(matches!(
        bundle_no_anchor.verify_with_witness_and_release_manifest(
            &dep_def,
            req,
            Some((&ed_proof, &ed_pub)),
            None,
            BTreeMap::new(),
        ),
        Err(SdkError::Crypto(CryptoError::SuiteRejectedByProfile(
            SuiteId::Ed25519Compat
        )))
    ));

    let (cnsa_proof, cnsa_pub, exp_wp_sha, exp_wk_sha) = build_witness_proof_files(
        &tmp_def.0,
        "cnsa-on-def",
        SuiteId::Cnsa2MlDsa87,
        &dep_def,
        hash_def,
    );
    let rep_ok = bundle_no_anchor
        .verify_with_witness_and_release_manifest(
            &dep_def,
            req,
            Some((&cnsa_proof, &cnsa_pub)),
            None,
            BTreeMap::new(),
        )
        .unwrap();
    assert!(rep_ok.anchored);

    // Verify `Fingerprints` preserves BOTH `anchor` AND `witness_proof` + `witness_key` SHA-512
    // digests when both `--anchor` and `--witness-proof` are supplied!
    let bundle_both = ReceiptBundle {
        jsonl: &jsonl_d,
        sidecar: &side_d,
        trusted_history: &hist_d,
        effective_intervals: &iv_d,
        anchor: Some(&anchor_d),
    };
    let exp_anchor_sha: [u8; 64] = Sha512::digest(fs::read(&anchor_d).unwrap()).into();
    let inv = bundle_both
        .investigate_with_external_proofs(
            &dep_def,
            req,
            (Some((&cnsa_proof, &cnsa_pub)), None),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap();
    assert_eq!(inv.inputs().anchor, Some(exp_anchor_sha));
    assert_eq!(inv.inputs().witness_proof, Some(exp_wp_sha));
    assert_eq!(inv.inputs().witness_key, Some(exp_wk_sha));

    // 2. ProfileId::Cnsa2 rejects BOTH Ed25519Compat AND HybridEd25519MlDsa65 witness keys,
    //    accepting strictly Cnsa2MlDsa87!
    let tmp_cnsa = TempDirGuard::new("cnsa2");
    let (dep_c, hash_c, jsonl_c, side_c, hist_c, iv_c, _) =
        write_single_checkpoint_bundle(&tmp_cnsa.0, ProfileId::Cnsa2, SuiteId::Cnsa2MlDsa87);
    let bundle_cnsa = ReceiptBundle {
        jsonl: &jsonl_c,
        sidecar: &side_c,
        trusted_history: &hist_c,
        effective_intervals: &iv_c,
        anchor: None,
    };
    for rejected_suite in [
        SuiteId::Ed25519Compat,
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::SlhDsaShake256f,
    ] {
        let (p, k, _, _) = build_witness_proof_files(
            &tmp_cnsa.0,
            &format!("rej-{}", rejected_suite as u8),
            rejected_suite,
            &dep_c,
            hash_c,
        );
        assert!(matches!(
            bundle_cnsa.verify_with_witness_and_release_manifest(
                &dep_c,
                req,
                Some((&p, &k)),
                None,
                BTreeMap::new(),
            ),
            Err(SdkError::Crypto(CryptoError::SuiteRejectedByProfile(s))) if s == rejected_suite
        ));
    }
    let (ok_p, ok_k, _, _) = build_witness_proof_files(
        &tmp_cnsa.0,
        "ok-cnsa87",
        SuiteId::Cnsa2MlDsa87,
        &dep_c,
        hash_c,
    );
    assert!(
        bundle_cnsa
            .verify_with_witness_and_release_manifest(
                &dep_c,
                req,
                Some((&ok_p, &ok_k)),
                None,
                BTreeMap::new(),
            )
            .unwrap()
            .anchored
    );
}
