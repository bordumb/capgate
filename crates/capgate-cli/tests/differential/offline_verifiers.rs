//! Differential parity and single-instance negative-control suite for Spec 0030
//! (`docs/specs/0030_wasm_offline_verifier_and_portable_evidence_inspector.md`).

use capgate_crypto::bundle::{BundleBytesInput, BundleRequirements, verify_bundle_bytes};
use capgate_crypto::witness::{
    build_rfc9162_merkle_tree, compute_witness_deployment_digest, compute_witness_leaf_hash,
    sign_witness_tree_head,
};
use capgate_crypto::{
    KeyPair, ValidatedEpoch, compute_observation_part_digest, random_object_id, sign_log_record,
    sign_observation_batch, sign_observations_record, sign_release_manifest,
};
use capgate_protocol::stage2::{RattleReleaseManifestBody, ReleaseManifestParams};
use capgate_protocol::witness::{
    WitnessInclusionProof, WitnessInclusionProofInput, WitnessTreeHead,
};
use capgate_protocol::{
    AuthRecordBody, BackendId, CallOperation, CanonicalName, CheckpointRecordBody, DelegationChain,
    Deployment, DispatchRecordBody, DomainId, EnforcementMode, ExecOutcome, ExecRecordBody,
    HOST_FLAGS_ENFORCED_ALL, MatchMode, NAMESPACE_FILESYSTEM, OBSERVATION_FLAG_CLOSED,
    OBSERVATION_FLAG_OPENED, ObservationBatchParams, ObservationOpening, ObservationPolicy,
    ObservationRelease, ObservationRequest, ObservationResult, ObservationsRecordBody,
    ObservationsRecordParams, ProfileId, QuotaLimit, RecordCommon, RecordDomain, RequestKind,
    ResourceScope, SCHEMA_VERSION_V2, SuiteId, TombstoneDependency, TypedToolCall, Writer,
    encode_observation_openings, evaluate_envelope, to_hex,
};
use capgate_sdk::{
    CustodyEpochInput, GrantParams, GrantV2Params, Provisioning, RedactSourcePaths,
    RedactionFilter, assemble_threshold_intent, build_adapter_call_v2, build_threshold_public_key,
    mint_root_grant, mint_root_grant_v2, mint_root_grant_v3, pack_trusted_history,
    prepare_threshold_root_grant, redact_audit_bundle, save_public_key,
    sign_threshold_intent_share, sign_typed_action,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = random_object_id().expect("id");
        let dir =
            std::env::temp_dir().join(format!("cg-s30-{tag}-{}", &to_hex(id.as_bytes())[..12]));
        fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct BundleSpec {
    name: String,
    dir: PathBuf,
    dep: Deployment,
    require_anchor: bool,
    require_final_anchor: bool,
    strict_verdict: bool,
    redacted: bool,
    require_strict_read_log: bool,
    has_anchor: bool,
    has_witness: bool,
    has_manifest: bool,
    has_omission: bool,
}

impl BundleSpec {
    fn standard(name: &str, dir: PathBuf, dep: Deployment) -> Self {
        Self {
            name: name.to_owned(),
            dir,
            dep,
            require_anchor: true,
            require_final_anchor: true,
            strict_verdict: false,
            redacted: false,
            require_strict_read_log: false,
            has_anchor: true,
            has_witness: false,
            has_manifest: false,
            has_omission: false,
        }
    }

    fn jsonl_path(&self) -> PathBuf {
        self.dir.join(if self.redacted {
            "records.jsonl"
        } else {
            "audit.jsonl"
        })
    }
}

fn write_epoch_custody(dir: &Path, dep: &Deployment, epoch: &ValidatedEpoch, valid: (u64, u64)) {
    let mut sw = Writer::new();
    sw.write_blob(epoch.policy_bytes());
    sw.write_blob(epoch.trust_bytes());
    fs::write(dir.join("sidecar.bin"), sw.into_bytes()).unwrap();
    let item = CustodyEpochInput {
        policy_bytes: epoch.policy_bytes(),
        trust_bytes: epoch.trust_bytes(),
        valid_from: valid.0,
        valid_until: valid.1,
    };
    let (hist, iv) = pack_trusted_history(dep, &[item]).unwrap();
    fs::write(dir.join("history.bin"), hist).unwrap();
    fs::write(dir.join("intervals.txt"), iv).unwrap();
}

fn make_common(
    epoch: &ValidatedEpoch,
    gw_kp: &KeyPair,
    idx: u64,
    ts: u64,
    prev: [u8; 64],
) -> RecordCommon {
    RecordCommon {
        deployment: epoch.policy().deployment.clone(),
        log_index: idx,
        recorded_at: ts,
        policy_digest: *epoch.policy_digest().as_bytes(),
        signer_kid: gw_kp.kid(),
        previous_record_hash: prev,
    }
}

fn append_signed_log(
    epoch: &ValidatedEpoch,
    gw_kp: &KeyPair,
    chain_bytes: &[u8],
    leaf_kp: &KeyPair,
    call: TypedToolCall,
    strict_rattle: bool,
    now: u64,
) -> (Vec<Vec<u8>>, [u8; 64], u64) {
    let chain = DelegationChain::decode_exact(chain_bytes).unwrap();
    let sub_bytes = sign_typed_action(&chain, leaf_kp, epoch.policy(), 1, now, call).unwrap();
    let sub = capgate_protocol::ActionSubmission::decode_exact(&sub_bytes).unwrap();
    let verified = capgate_crypto::verify_action_submission(&sub, epoch, now).unwrap();
    let cost = if sub.action().call().namespace_id() == 1 {
        [1, 0]
    } else {
        [1, 10]
    };
    let req_env = if verified.requires_v2_eval() {
        verified
            .build_eval_envelope_v2(0, false, cost, [[0; 2]; 8])
            .unwrap()
    } else {
        verified.build_eval_envelope(0, false).unwrap()
    };
    let dec_env = evaluate_envelope(&req_env).unwrap();
    let dec = capgate_protocol::verify_decision_response(&req_env, &dec_env).unwrap();
    assert_eq!(dec.decision, capgate_protocol::DecisionKind::Allow);
    let receipt_id = random_object_id().unwrap();
    let auth_body = AuthRecordBody {
        common: make_common(epoch, gw_kp, 1, now, [0u8; 64]),
        receipt_id,
        request_kind: RequestKind::Action,
        evidence: sub_bytes,
        eval_request: req_env,
        decision: dec_env,
        backend: if strict_rattle {
            BackendId::VerifiedRattleElf
        } else {
            BackendId::ReferenceRust
        },
        elf_sha256: if strict_rattle { [0xa1; 32] } else { [0; 32] },
        elf_sha512: if strict_rattle { [0xa2; 64] } else { [0; 64] },
        host_flags: if strict_rattle {
            HOST_FLAGS_ENFORCED_ALL
        } else {
            0
        },
    };
    let (raw_auth, h1) = sign_log_record(gw_kp, RecordDomain::Auth, &auth_body.to_bytes()).unwrap();
    append_dispatch_exec_checkpoint(epoch, gw_kp, receipt_id, raw_auth, h1.into_bytes(), now)
}

fn append_dispatch_exec_checkpoint(
    epoch: &ValidatedEpoch,
    gw_kp: &KeyPair,
    receipt_id: capgate_protocol::ObjectId,
    raw_auth: Vec<u8>,
    h1: [u8; 64],
    now: u64,
) -> (Vec<Vec<u8>>, [u8; 64], u64) {
    let attempt_id = random_object_id().unwrap();
    let exec_name = CanonicalName::parse("spec30-exec").unwrap();
    let disp = DispatchRecordBody {
        common: make_common(epoch, gw_kp, 2, now + 1, h1),
        auth_receipt_id: receipt_id,
        attempt_id,
        executor_id: exec_name.clone(),
    };
    let (raw_disp, h2) = sign_log_record(gw_kp, RecordDomain::Dispatch, &disp.to_bytes()).unwrap();
    let exec = ExecRecordBody {
        common: make_common(epoch, gw_kp, 3, now + 2, h2.into_bytes()),
        auth_receipt_id: receipt_id,
        attempt_id,
        executor_id: exec_name,
        started_at: now + 1,
        outcome: ExecOutcome::Succeeded,
        output_digest: capgate_crypto::digest_slot(gw_kp.suite(), DomainId::Output, b"ok")
            .into_bytes(),
        effect_digest: None,
    };
    let (raw_exec, h3) = sign_log_record(gw_kp, RecordDomain::Exec, &exec.to_bytes()).unwrap();
    let h3_b = h3.into_bytes();
    let cp = CheckpointRecordBody {
        common: make_common(epoch, gw_kp, 4, now + 3, h3_b),
        record_count: 3,
        head_record_hash: h3_b,
    };
    let (raw_cp, cp_h) = sign_log_record(gw_kp, RecordDomain::Checkpoint, &cp.to_bytes()).unwrap();
    (
        vec![raw_auth, raw_disp, raw_exec, raw_cp],
        cp_h.into_bytes(),
        4,
    )
}

fn write_log_and_anchor(dir: &Path, recs: &[Vec<u8>], cp_idx: u64, cp_hash: [u8; 64]) {
    let mut txt = String::new();
    for raw in recs {
        txt.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(raw)));
    }
    fs::write(dir.join("audit.jsonl"), txt).unwrap();
    fs::write(
        dir.join("anchor.txt"),
        format!("{cp_idx} {}\n", to_hex(&cp_hash)),
    )
    .unwrap();
}

fn write_witness_proof(
    dir: &Path,
    witness_suite: SuiteId,
    dep: &Deployment,
    log_index: u64,
    head_hash: [u8; 64],
    now: u64,
) {
    let kp = KeyPair::generate(witness_suite).unwrap();
    let dd = compute_witness_deployment_digest(dep);
    let leaf = compute_witness_leaf_hash(&dd, log_index, &head_hash);
    let tree = build_rfc9162_merkle_tree(&[leaf]).unwrap();
    let head = WitnessTreeHead::new(
        CanonicalName::parse("spec30-witness").unwrap(),
        1,
        now + 5,
        1,
        *tree.root_hash(),
    )
    .unwrap();
    let signed = sign_witness_tree_head(&kp, &head).unwrap();
    let proof = WitnessInclusionProof::new(WitnessInclusionProofInput {
        signed_tree_head_bytes: signed,
        deployment: dep.clone(),
        log_index,
        head_record_hash: head_hash,
        leaf_index: 0,
        audit_path: Vec::new(),
    })
    .unwrap();
    fs::write(dir.join("witness.proof"), proof.to_bytes()).unwrap();
    save_public_key(&dir.join("witness.pub"), &kp.public_key()).unwrap();
}

fn build_epoch(
    name: &str,
    profile: ProfileId,
    root_pub: capgate_protocol::EncodedKey,
    gw_pub: capgate_protocol::EncodedKey,
    now: u64,
) -> (Deployment, ValidatedEpoch) {
    let dep = Deployment {
        audience: CanonicalName::parse(name).unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        root: root_pub,
        gateway: gw_pub,
        valid_from: now - 100,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    (dep, epoch)
}

fn write_release_manifest_files(dir: &Path, suite: SuiteId) {
    let pub_kp = KeyPair::generate(suite).unwrap();
    let body = RattleReleaseManifestBody::new(ReleaseManifestParams {
        target_triple: "x86_64-linux".into(),
        source_git_oid: [0x11; 20],
        rattle_git_oid: [0x22; 20],
        antt_git_oid: [0x33; 20],
        x86_model_git_oid: [0x44; 20],
        guarantee_claim_sha512: [0x55; 64],
        opt_elf_sha256: [0xa1; 32],
        opt_elf_sha512: [0xa2; 64],
        unopt_elf_sha256: [0xb1; 32],
        unopt_elf_sha512: [0xb2; 64],
        supported_cpge_kinds: vec![1, 2, 6],
        zero_axioms: true,
        full_executable_is_built_from: true,
        antt_core_both: true,
        require_guarantee_pin: true,
    })
    .unwrap();
    let signed = sign_release_manifest(&pub_kp, &body).unwrap();
    fs::write(dir.join("release-manifest.bin"), signed.to_bytes()).unwrap();
    save_public_key(&dir.join("publisher.pub"), &pub_kp.public_key()).unwrap();
}

fn read_lib_call() -> TypedToolCall {
    TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/lib.rs").unwrap(),
        None,
    )
    .unwrap()
}

fn mint_fs_v2_grant(
    root_kp: &KeyPair,
    leaf_pub: &capgate_protocol::EncodedKey,
    dep: Deployment,
    now: u64,
) -> Vec<u8> {
    mint_root_grant_v2(
        root_kp,
        leaf_pub,
        dep,
        GrantV2Params {
            namespace_id: 1,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: Vec::new(),
            quotas: vec![QuotaLimit::new(0, 10, 100).unwrap()],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 10,
            exp: now + 600,
        },
    )
    .unwrap()
}

fn build_suite_bundle(
    root_dir: &Path,
    name: &str,
    profile: ProfileId,
    suite: SuiteId,
    with_witness: bool,
    with_strict: bool,
) -> BundleSpec {
    let (dir, now) = (root_dir.join(name), 1_760_000_000u64);
    fs::create_dir_all(&dir).unwrap();
    let (root_kp, gw_kp, leaf_kp) = (
        KeyPair::generate(suite).unwrap(),
        KeyPair::generate(suite).unwrap(),
        KeyPair::generate(suite).unwrap(),
    );
    let (dep, epoch) = build_epoch(name, profile, root_kp.public_key(), gw_kp.public_key(), now);
    write_epoch_custody(&dir, &dep, &epoch, (now - 100, now + 3600));
    let chain = mint_fs_v2_grant(&root_kp, &leaf_kp.public_key(), dep.clone(), now);
    let (recs, cp_h, cp_i) = append_signed_log(
        &epoch,
        &gw_kp,
        &chain,
        &leaf_kp,
        read_lib_call(),
        with_strict,
        now,
    );
    write_log_and_anchor(&dir, &recs, cp_i, cp_h);
    if with_witness {
        write_witness_proof(&dir, suite, &dep, cp_i, cp_h, now);
    }
    if with_strict {
        write_release_manifest_files(&dir, suite);
    }
    let mut spec = BundleSpec::standard(name, dir, dep);
    spec.strict_verdict = with_strict;
    spec.has_witness = with_witness;
    spec.has_manifest = with_strict;
    spec
}

fn mint_threshold_chain(
    q_pub: &capgate_protocol::EncodedKey,
    m1: &KeyPair,
    m2: &KeyPair,
    leaf_pub: &capgate_protocol::EncodedKey,
    dep: Deployment,
    now: u64,
) -> Vec<u8> {
    let params = GrantParams {
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        mask: CallOperation::ReadFile.required_mask(),
        can_delegate: false,
        not_before: now - 10,
        exp: now + 600,
    };
    let intent = prepare_threshold_root_grant(q_pub, leaf_pub, dep, params).unwrap();
    let s1 = sign_threshold_intent_share(&intent, m1).unwrap();
    let s2 = sign_threshold_intent_share(&intent, m2).unwrap();
    assemble_threshold_intent(&intent, &[s1, s2]).unwrap()
}

fn build_threshold_bundle(root_dir: &Path) -> BundleSpec {
    let (name, now) = ("threshold-ed25519", 1_760_000_000u64);
    let dir = root_dir.join(name);
    fs::create_dir_all(&dir).unwrap();
    let (m1, m2, m3) = (
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
    );
    let q_pub =
        build_threshold_public_key(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
            .unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let (dep, epoch) = build_epoch(
        name,
        ProfileId::Ed25519Compat,
        q_pub.clone(),
        gw_kp.public_key(),
        now,
    );
    write_epoch_custody(&dir, &dep, &epoch, (now - 100, now + 3600));
    let chain = mint_threshold_chain(&q_pub, &m1, &m2, &leaf_kp.public_key(), dep.clone(), now);
    let (recs, cp_h, cp_i) = append_signed_log(
        &epoch,
        &gw_kp,
        &chain,
        &leaf_kp,
        read_lib_call(),
        false,
        now,
    );
    write_log_and_anchor(&dir, &recs, cp_i, cp_h);
    BundleSpec::standard(name, dir, dep)
}

fn mint_ns3_v3_chain(
    root_kp: &KeyPair,
    leaf_pub: &capgate_protocol::EncodedKey,
    dep: Deployment,
    now: u64,
) -> Vec<u8> {
    let tether = TombstoneDependency::new(
        root_kp.kid(),
        random_object_id().unwrap(),
        root_kp.kid(),
        [0u8; 64],
        random_object_id().unwrap(),
    )
    .unwrap();
    let params = GrantV2Params {
        namespace_id: 3,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "sql/analytics").unwrap(),
        excludes: vec![
            ResourceScope::parse_resource(MatchMode::Exact, "sql/analytics/pii").unwrap(),
        ],
        quotas: vec![
            QuotaLimit::new(0, 5, 25).unwrap(),
            QuotaLimit::new(1, 100, 1000).unwrap(),
        ],
        mask: 1,
        can_delegate: false,
        not_before: now - 10,
        exp: now + 600,
    };
    mint_root_grant_v3(root_kp, leaf_pub, dep, params, vec![tether]).unwrap()
}

fn build_multidomain_adapter_v3_bundle(root_dir: &Path) -> BundleSpec {
    let (name, now) = ("multidomain-v3-adapter", 1_760_000_000u64);
    let dir = root_dir.join(name);
    fs::create_dir_all(&dir).unwrap();
    let (root_kp, gw_kp, leaf_kp) = (
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
    );
    let (dep, epoch) = build_epoch(
        name,
        ProfileId::Ed25519Compat,
        root_kp.public_key(),
        gw_kp.public_key(),
        now,
    );
    write_epoch_custody(&dir, &dep, &epoch, (now - 100, now + 3600));
    let chain = mint_ns3_v3_chain(&root_kp, &leaf_kp.public_key(), dep.clone(), now);
    let call = build_adapter_call_v2(
        leaf_kp.suite(),
        3,
        0,
        ResourceScope::parse_resource(MatchMode::Exact, "sql/analytics/orders").unwrap(),
        None,
        b"SELECT count(*) FROM orders".to_vec(),
    )
    .unwrap();
    let (recs, cp_h, cp_i) = append_signed_log(&epoch, &gw_kp, &chain, &leaf_kp, call, false, now);
    write_log_and_anchor(&dir, &recs, cp_i, cp_h);
    BundleSpec::standard(name, dir, dep)
}

fn build_redacted_bundle(root_dir: &Path, src: &BundleSpec) -> BundleSpec {
    let dir = root_dir.join("spec0027-redacted");
    let anchor_path = src.dir.join("anchor.txt");
    let src_paths = RedactSourcePaths {
        jsonl: &src.dir.join("audit.jsonl"),
        sidecar: &src.dir.join("sidecar.bin"),
        trusted_history: &src.dir.join("history.bin"),
        effective_intervals: &src.dir.join("intervals.txt"),
        anchor: Some(&anchor_path),
        require_final_anchor: true,
    };
    let filter = RedactionFilter {
        withhold_all_payloads: true,
        ..Default::default()
    };
    redact_audit_bundle(&src_paths, &src.dep, &dir, &filter).unwrap();
    for f in ["history.bin", "intervals.txt", "anchor.txt"] {
        fs::copy(src.dir.join(f), dir.join(f)).unwrap();
    }
    let mut spec = BundleSpec::standard("spec0027-redacted", dir, src.dep.clone());
    spec.redacted = true;
    spec.has_omission = true;
    spec
}

fn push_opt_flag(args: &mut Vec<String>, cond: bool, flag: &str, path: PathBuf) {
    if cond {
        args.extend([flag.into(), path.display().to_string()]);
    }
}

fn push_optional_verify_flags(args: &mut Vec<String>, spec: &BundleSpec) {
    push_opt_flag(
        args,
        spec.has_anchor,
        "--anchor",
        spec.dir.join("anchor.txt"),
    );
    push_opt_flag(
        args,
        spec.has_witness,
        "--witness-proof",
        spec.dir.join("witness.proof"),
    );
    push_opt_flag(
        args,
        spec.has_witness,
        "--witness-key",
        spec.dir.join("witness.pub"),
    );
    push_opt_flag(
        args,
        spec.has_manifest,
        "--release-manifest",
        spec.dir.join("release-manifest.bin"),
    );
    push_opt_flag(
        args,
        spec.has_manifest,
        "--publisher-key",
        spec.dir.join("publisher.pub"),
    );
    push_opt_flag(
        args,
        spec.has_omission,
        "--omission-manifest",
        spec.dir.join("omission-manifest.json"),
    );
    for (cond, flag) in [
        (spec.require_anchor, "--require-anchor"),
        (spec.require_final_anchor, "--require-final-anchor"),
        (spec.strict_verdict, "--strict-verdict"),
        (spec.redacted, "--redacted"),
        (spec.require_strict_read_log, "--require-strict-read-log"),
    ] {
        if cond {
            args.push(flag.into());
        }
    }
}

fn build_verify_cli_args(spec: &BundleSpec) -> Vec<String> {
    let mut args = vec![
        "verify-receipt".into(),
        "--jsonl".into(),
        spec.jsonl_path().display().to_string(),
        "--sidecar".into(),
        spec.dir.join("sidecar.bin").display().to_string(),
        "--trusted-history".into(),
        spec.dir.join("history.bin").display().to_string(),
        "--effective-intervals".into(),
        spec.dir.join("intervals.txt").display().to_string(),
        "--audience".into(),
        spec.dep.audience.as_str().to_owned(),
        "--workspace".into(),
        to_hex(spec.dep.workspace.as_bytes()),
        "--json".into(),
    ];
    push_optional_verify_flags(&mut args, spec);
    args
}

fn run_native_verify_json(spec: &BundleSpec) -> Value {
    let out = Command::new(bin())
        .args(build_verify_cli_args(spec))
        .output()
        .expect("spawn");
    assert!(
        out.status.success(),
        "native verify-receipt failed for {}: {}",
        spec.name,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("native json")
}

fn read_opt_file(cond: bool, path: PathBuf) -> Option<Vec<u8>> {
    cond.then(|| fs::read(path).unwrap())
}

fn verify_in_pure_rust(spec: &BundleSpec, expected_native: &Value) {
    let jsonl = fs::read(spec.jsonl_path()).unwrap();
    let (sidecar, history, intervals) = (
        fs::read(spec.dir.join("sidecar.bin")).unwrap(),
        fs::read(spec.dir.join("history.bin")).unwrap(),
        fs::read(spec.dir.join("intervals.txt")).unwrap(),
    );
    let anchor = read_opt_file(spec.has_anchor, spec.dir.join("anchor.txt"));
    let wp = read_opt_file(spec.has_witness, spec.dir.join("witness.proof"));
    let wk = read_opt_file(spec.has_witness, spec.dir.join("witness.pub"));
    let rm = read_opt_file(spec.has_manifest, spec.dir.join("release-manifest.bin"));
    let pk = read_opt_file(spec.has_manifest, spec.dir.join("publisher.pub"));
    let om = read_opt_file(spec.has_omission, spec.dir.join("omission-manifest.json"));
    let input = BundleBytesInput {
        deployment: &spec.dep,
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &history,
        effective_intervals: &intervals,
        anchor: anchor.as_deref(),
        witness_proof: wp.as_deref().zip(wk.as_deref()),
        release_manifest: rm.as_deref().zip(pk.as_deref()),
        omission_manifest: om.as_deref(),
    };
    let reqs = BundleRequirements {
        strict_verdict: spec.strict_verdict,
        require_anchor: spec.require_anchor,
        require_final_anchor: spec.require_final_anchor,
        redacted: spec.redacted,
        require_strict_read_log: spec.require_strict_read_log,
    };
    let outcome = verify_bundle_bytes(&input, reqs).expect("pure rust verify_bundle_bytes");
    assert_eq!(
        to_hex(&outcome.report().head_hash),
        expected_native["head"].as_str().unwrap()
    );
    assert_eq!(
        outcome.executable_verified(),
        expected_native["executable_verified"].as_bool().unwrap()
    );
    assert_eq!(
        outcome.quota_completeness_certified(),
        expected_native["quota_completeness_certified"]
            .as_bool()
            .unwrap()
    );
}

fn bundle_manifest_entry(root: &Path, spec: &BundleSpec, expected_native: Option<Value>) -> Value {
    let rel = |p: PathBuf| p.strip_prefix(root).unwrap().display().to_string();
    json!({
        "name": spec.name,
        "audience": spec.dep.audience.as_str(),
        "workspace_hex": to_hex(spec.dep.workspace.as_bytes()),
        "jsonl": rel(spec.jsonl_path()),
        "sidecar": rel(spec.dir.join("sidecar.bin")),
        "trusted_history": rel(spec.dir.join("history.bin")),
        "effective_intervals": rel(spec.dir.join("intervals.txt")),
        "anchor": spec.has_anchor.then(|| rel(spec.dir.join("anchor.txt"))),
        "witness_proof": spec.has_witness.then(|| rel(spec.dir.join("witness.proof"))),
        "witness_key": spec.has_witness.then(|| rel(spec.dir.join("witness.pub"))),
        "release_manifest": spec.has_manifest.then(|| rel(spec.dir.join("release-manifest.bin"))),
        "publisher_key": spec.has_manifest.then(|| rel(spec.dir.join("publisher.pub"))),
        "omission_manifest": spec.has_omission.then(|| rel(spec.dir.join("omission-manifest.json"))),
        "require_anchor": spec.require_anchor,
        "require_final_anchor": spec.require_final_anchor,
        "strict_verdict": spec.strict_verdict,
        "redacted": spec.redacted,
        "require_strict_read_log": spec.require_strict_read_log,
        "expected_native_json": expected_native,
    })
}

fn mint_chain_v3_api(
    root_kp: &KeyPair,
    leaf_pub: &capgate_protocol::EncodedKey,
    dep: Deployment,
    now: u64,
) -> Vec<u8> {
    let dep_t = TombstoneDependency::new(
        root_kp.kid(),
        random_object_id().unwrap(),
        root_kp.kid(),
        [0; 64],
        random_object_id().unwrap(),
    )
    .unwrap();
    let params = GrantV2Params {
        namespace_id: 2,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "api/v1").unwrap(),
        excludes: vec![ResourceScope::parse_resource(MatchMode::Exact, "api/v1/admin").unwrap()],
        quotas: vec![QuotaLimit::new(0, 1, 10).unwrap()],
        mask: 3,
        can_delegate: false,
        not_before: now - 10,
        exp: now + 600,
    };
    mint_root_grant_v3(root_kp, leaf_pub, dep, params, vec![dep_t]).unwrap()
}

fn write_chain_fixture_files(dir: &Path, now: u64) {
    fs::create_dir_all(dir).unwrap();
    let (root_kp, gw_kp, leaf_kp) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let (dep, epoch) = build_epoch(
        "chain-inspect",
        ProfileId::Default,
        root_kp.public_key(),
        gw_kp.public_key(),
        now,
    );
    fs::write(dir.join("policy.bin"), epoch.policy_bytes()).unwrap();
    fs::write(dir.join("trust.bin"), epoch.trust_bytes()).unwrap();
    let v1 = mint_root_grant(
        &root_kp,
        &leaf_kp.public_key(),
        dep.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 1,
            can_delegate: false,
            not_before: now - 10,
            exp: now + 600,
        },
    )
    .unwrap();
    let v3 = mint_chain_v3_api(&root_kp, &leaf_kp.public_key(), dep, now);
    let mut tampered = v1.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    fs::write(dir.join("v1.cap"), &v1).unwrap();
    fs::write(dir.join("v3.cap"), &v3).unwrap();
    fs::write(dir.join("tampered.cap"), &tampered).unwrap();
}

fn build_chain_fixtures(root: &Path) -> Vec<Value> {
    let now = 1_760_000_000u64;
    write_chain_fixture_files(&root.join("chains"), now);
    vec![
        json!({"name": "hop-v1-ok", "now_unix_s": now, "chain": "chains/v1.cap", "policy": "chains/policy.bin", "trust": "chains/trust.bin", "expect_ok": true, "expected_namespace_id": 1, "expected_scope": "src", "expected_mask": 1, "expected_hop_count": 1, "expected_excludes": 0, "expected_quotas": 0, "expected_dependencies": 0}),
        json!({"name": "hop-v3-ok", "now_unix_s": now, "chain": "chains/v3.cap", "policy": "chains/policy.bin", "trust": "chains/trust.bin", "expect_ok": true, "expected_namespace_id": 2, "expected_scope": "api/v1", "expected_mask": 3, "expected_hop_count": 1, "expected_excludes": 1, "expected_quotas": 1, "expected_dependencies": 1}),
        json!({"name": "hop-v1-expired", "now_unix_s": now + 600, "chain": "chains/v1.cap", "policy": "chains/policy.bin", "trust": "chains/trust.bin", "expect_ok": false}),
        json!({"name": "hop-v1-tampered", "now_unix_s": now, "chain": "chains/tampered.cap", "policy": "chains/policy.bin", "trust": "chains/trust.bin", "expect_ok": false}),
    ]
}

fn copy_dir_files(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            fs::copy(&p, dst.join(p.file_name().unwrap())).unwrap();
        }
    }
}

fn neg_entry(root: &Path, mut spec: BundleSpec, name: &str, code: Option<&str>) -> Value {
    spec.name = name.into();
    let mut val = bundle_manifest_entry(root, &spec, None);
    if let Some(c) = code {
        val["expected_error_code"] = json!(c);
    }
    val
}

fn neg_tamper_and_trunc(root: &Path, default_b: &BundleSpec) -> Vec<Value> {
    let d_a = root.join("neg-a-tamper");
    copy_dir_files(&default_b.dir, &d_a);
    let mut j = fs::read_to_string(d_a.join("audit.jsonl")).unwrap();
    let idx = j.find("\"}").unwrap() - 10;
    let rep = if &j[idx..idx + 1] == "0" { "1" } else { "0" };
    j.replace_range(idx..idx + 1, rep);
    fs::write(d_a.join("audit.jsonl"), j).unwrap();
    let mut base = default_b.clone();
    (base.has_witness, base.has_manifest, base.strict_verdict) = (false, false, false);
    let e_a = neg_entry(
        root,
        BundleSpec {
            dir: d_a,
            ..base.clone()
        },
        "neg-a-1bit-forgery",
        Some("signature_failed"),
    );

    let d_b = root.join("neg-b-trunc");
    copy_dir_files(&default_b.dir, &d_b);
    let lines: Vec<String> = fs::read_to_string(d_b.join("audit.jsonl"))
        .unwrap()
        .lines()
        .take(3)
        .map(str::to_owned)
        .collect();
    fs::write(d_b.join("audit.jsonl"), format!("{}\n", lines.join("\n"))).unwrap();
    let e_b = neg_entry(
        root,
        BundleSpec { dir: d_b, ..base },
        "neg-b-truncated-anchor",
        Some("missing_anchor"),
    );
    vec![e_a, e_b]
}

fn neg_witness_downgrade(root: &Path, tag: &str, src: &BundleSpec) -> Value {
    let d_c = root.join(tag);
    copy_dir_files(&src.dir, &d_c);
    let _ = fs::remove_file(d_c.join("witness.pub"));
    let _ = fs::remove_file(d_c.join("witness.proof"));
    let anchor_txt = fs::read_to_string(d_c.join("anchor.txt")).unwrap();
    let parts: Vec<&str> = anchor_txt.trim().split(' ').collect();
    let cp_h: [u8; 64] = capgate_protocol::parse_lower_hex(parts[1])
        .unwrap()
        .try_into()
        .unwrap();
    write_witness_proof(
        &d_c,
        SuiteId::Ed25519Compat,
        &src.dep,
        parts[0].parse().unwrap(),
        cp_h,
        1_760_000_000,
    );
    let mut spec = src.clone();
    (
        spec.dir,
        spec.has_witness,
        spec.has_manifest,
        spec.strict_verdict,
    ) = (d_c, true, false, false);
    neg_entry(root, spec, tag, Some("suite_rejected"))
}

fn neg_omission_and_flags(
    root: &Path,
    default_b: &BundleSpec,
    redacted_b: &BundleSpec,
) -> Vec<Value> {
    let d_d = root.join("neg-d-mutated-omission");
    copy_dir_files(&redacted_b.dir, &d_d);
    let mtxt = fs::read_to_string(d_d.join("omission-manifest.json"))
        .unwrap()
        .replace("withhold_all_payloads", "tampered_reason");
    fs::write(d_d.join("omission-manifest.json"), mtxt).unwrap();
    let e_d = neg_entry(
        root,
        BundleSpec {
            dir: d_d,
            ..redacted_b.clone()
        },
        "neg-d-mutated-omission",
        None,
    );

    let d_d2 = root.join("neg-d-missing-sidecar");
    copy_dir_files(&redacted_b.dir, &d_d2);
    fs::write(d_d2.join("sidecar.bin"), b"").unwrap();
    let e_d2 = neg_entry(
        root,
        BundleSpec {
            dir: d_d2,
            ..redacted_b.clone()
        },
        "neg-d-missing-sidecar",
        None,
    );

    let mut flag_spec = default_b.clone();
    (
        flag_spec.has_witness,
        flag_spec.has_manifest,
        flag_spec.strict_verdict,
    ) = (false, false, false);
    let mut e_e = neg_entry(
        root,
        flag_spec,
        "neg-e-reserved-flags",
        Some("invalid_flags"),
    );
    e_e["raw_flags"] = json!(0x20);
    vec![e_d, e_d2, e_e]
}

fn build_schema3_fast_observation_bundle(root: &Path) -> BundleSpec {
    let dir = root.join("schema3-fast-obs");
    fs::create_dir_all(&dir).unwrap();
    let now = 1_760_000_000u64;
    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("schema3-fast-obs").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 100,
        valid_until: now + 3600,
    }
    .build_with_observation(ObservationPolicy::default_filesystem(
        ObservationRelease::Fast,
    ))
    .unwrap();
    write_epoch_custody(&dir, &dep, &epoch, (now - 100, now + 3600));
    let chain_raw = mint_root_grant_v2(
        &root_kp,
        &leaf_kp.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 10,
            exp: now + 600,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_raw).unwrap();
    let (obs_rec, cp_rec, cp_h) =
        build_schema3_obs_record_and_checkpoint(&dep, &epoch, &gw_kp, &leaf_kp, &chain, now);
    write_log_and_anchor(&dir, &[obs_rec, cp_rec], 2, cp_h);
    BundleSpec::standard("schema3-fast-obs", dir, dep)
}

fn build_schema3_obs_record_and_checkpoint(
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    gw_kp: &KeyPair,
    leaf_kp: &KeyPair,
    chain: &DelegationChain,
    now: u64,
) -> (Vec<u8>, Vec<u8>, [u8; 64]) {
    let verified = capgate_crypto::verify_chain(chain, epoch, now).unwrap();
    let call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/lib.rs").unwrap(),
        None,
    )
    .unwrap();
    let req = ObservationRequest::new([0x11; 32], now, call).unwrap();
    let res = ObservationResult::new([0x33; 32], now, ExecOutcome::Succeeded, [0x22; 64]).unwrap();
    let rd = compute_observation_part_digest(leaf_kp.suite(), &req.to_bytes()).into_bytes();
    let od = compute_observation_part_digest(gw_kp.suite(), &res.to_bytes()).into_bytes();
    let batch = capgate_protocol::ObservationBatch::new(ObservationBatchParams {
        deployment: dep.clone(),
        policy_digest: *epoch.policy_digest().as_bytes(),
        chain_digest: *verified.chain_digest.as_bytes(),
        leaf_kid: verified.leaf_kid,
        batch_id: random_object_id().unwrap(),
        first_seq: 1,
        flags: OBSERVATION_FLAG_OPENED | OBSERVATION_FLAG_CLOSED,
        request_digests: vec![rd],
    })
    .unwrap();
    let leaf_sig = sign_observation_batch(leaf_kp, &batch).unwrap();
    let body = ObservationsRecordBody::new(ObservationsRecordParams {
        common: make_common(epoch, gw_kp, 1, now, [0u8; 64]),
        chain_bytes: chain.raw().to_vec(),
        batch_bytes: batch.to_bytes(),
        leaf_signature: leaf_sig,
        result_digests: vec![od],
        backend: BackendId::ReferenceRust,
    })
    .unwrap();
    let openings = encode_observation_openings(&[ObservationOpening::new(req, res)]);
    let (obs_rec, obs_h) = sign_observations_record(gw_kp, &body, &openings).unwrap();
    let obs_h_bytes = obs_h.into_bytes();
    let cp_body = CheckpointRecordBody {
        common: make_common(epoch, gw_kp, 2, now + 1, obs_h_bytes),
        record_count: 1,
        head_record_hash: obs_h_bytes,
    };
    let (cp_rec, cp_h) =
        sign_log_record(gw_kp, RecordDomain::Checkpoint, &cp_body.to_bytes()).unwrap();
    (obs_rec, cp_rec, cp_h.into_bytes())
}

fn run_node_wasm_parity(manifest_path: &Path) {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let wasm_path = std::env::var_os("CAPGATE_WASM_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            repo_root.join(
                "integrations/capgate-wasm/target/wasm32-unknown-unknown/release/capgate_wasm.wasm",
            )
        });
    let parity_js = repo_root.join("packages/verifier-wasm/test/parity.mjs");
    if !wasm_path.is_file() || !parity_js.is_file() {
        assert!(
            std::env::var("CAPGATE_REQUIRE_WASM").as_deref() != Ok("1"),
            "missing WASM artifact or parity.mjs"
        );
        return;
    }
    let out = Command::new("node")
        .args([
            parity_js.to_str().unwrap(),
            wasm_path.to_str().unwrap(),
            manifest_path.to_str().unwrap(),
        ])
        .output()
        .expect("run node parity.mjs");
    assert!(
        out.status.success(),
        "WASM parity failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn spec0030_native_vs_pure_rust_and_zero_import_wasm_differential_parity() {
    let tmp = TempDirGuard::new("parity");
    let b_def = build_suite_bundle(
        tmp.path(),
        "hybrid-default-witness",
        ProfileId::Default,
        SuiteId::HybridEd25519MlDsa65,
        true,
        true,
    );
    let b_cnsa = build_suite_bundle(
        tmp.path(),
        "cnsa2-witness",
        ProfileId::Cnsa2,
        SuiteId::Cnsa2MlDsa87,
        true,
        false,
    );
    let b_slh = build_suite_bundle(
        tmp.path(),
        "slh-dsa-256f",
        ProfileId::StatelessHash,
        SuiteId::SlhDsaShake256f,
        false,
        false,
    );
    let b_thr = build_threshold_bundle(tmp.path());
    let b_mul = build_multidomain_adapter_v3_bundle(tmp.path());
    let b_red = build_redacted_bundle(tmp.path(), &b_mul);
    let b_obs = build_schema3_fast_observation_bundle(tmp.path());
    let b_seg = build_segment_carve_out_bundle(tmp.path());

    let mut entries = Vec::new();
    for spec in [
        &b_def, &b_cnsa, &b_slh, &b_thr, &b_mul, &b_red, &b_obs, &b_seg,
    ] {
        let native_json = run_native_verify_json(spec);
        verify_in_pure_rust(spec, &native_json);
        entries.push(bundle_manifest_entry(tmp.path(), spec, Some(native_json)));
    }
    let negs = build_all_negative_controls(tmp.path(), &b_def, &b_cnsa, &b_red, &b_obs);
    let manifest_path = tmp.path().join("manifest.json");
    let doc = json!({"bundles": entries, "chains": build_chain_fixtures(tmp.path()), "negative_controls": negs});
    fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    run_node_wasm_parity(&manifest_path);
}

fn submit_segment_probe(
    gw: &mut capgate_runtime::Gateway,
    chain: &DelegationChain,
    leaf_kp: &KeyPair,
    epoch: &ValidatedEpoch,
    (seq, now): (u64, u64),
    path: &str,
    expected: capgate_protocol::DecisionKind,
) {
    let call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
        None,
    )
    .unwrap();
    let sub = sign_typed_action(chain, leaf_kp, epoch.policy(), seq, now, call).unwrap();
    let res = gw.submit_action(&sub).unwrap();
    assert_eq!(
        res.decision.decision, expected,
        "unexpected verdict for {path}"
    );
}

fn seed_segment_carve_out_gateway(
    dir: &Path,
    dep: &Deployment,
    epoch: &ValidatedEpoch,
    gw_kp: KeyPair,
    now: u64,
) -> capgate_runtime::Gateway {
    use capgate_runtime::{
        AnchoredClock, EvaluatorBackend, Gateway, StateStore, WorkspaceExecutor,
    };
    fs::create_dir_all(dir.join("ws/src/api")).unwrap();
    fs::create_dir_all(dir.join("ws/src/private")).unwrap();
    fs::write(dir.join("ws/src/env.rs"), b"pub fn env_helper() {}\n").unwrap();
    fs::write(dir.join("ws/src/api/.env.local"), b"SECRET=1\n").unwrap();
    fs::write(dir.join("ws/src/private/key.pem"), b"PRIVATE=1\n").unwrap();
    write_epoch_custody(dir, dep, epoch, (now - 100, now + 3600));
    let state = StateStore::provision_with_window(
        &dir.join("state.db"),
        epoch,
        &dir.join("ws"),
        now - 100,
        now + 3600,
    )
    .unwrap();
    let exec = WorkspaceExecutor::open(
        &dir.join("ws"),
        EnforcementMode::Cooperative,
        "segment-parity-exec",
    )
    .unwrap();
    Gateway::new(
        state,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::fixed_for_test(now),
    )
    .unwrap()
}

fn mint_segment_carve_out_chain(
    root_kp: &KeyPair,
    leaf_kp: &KeyPair,
    dep: &Deployment,
    now: u64,
) -> DelegationChain {
    let raw = mint_root_grant_v2(
        root_kp,
        &leaf_kp.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::WholeTree, "").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::SegmentName, "private").unwrap(),
                ResourceScope::parse_fs(MatchMode::SegmentPrefix, ".env").unwrap(),
            ],
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 10,
            exp: now + 600,
        },
    )
    .unwrap();
    DelegationChain::decode_exact(&raw).unwrap()
}

fn build_segment_carve_out_bundle(root: &Path) -> BundleSpec {
    use capgate_protocol::DecisionKind;
    let dir = root.join("segment-carve-out");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("segment-carve-out").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 100,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let mut gw = seed_segment_carve_out_gateway(&dir, &dep, &epoch, gw_kp, now);
    let fs_chain = mint_segment_carve_out_chain(&root_kp, &leaf_kp, &dep, now);
    for (seq, path, expected) in [
        (1, "src/env.rs", DecisionKind::Allow),
        (2, "src/api/.env.local", DecisionKind::Deny),
        (2, "src/private/key.pem", DecisionKind::Deny),
    ] {
        submit_segment_probe(
            &mut gw,
            &fs_chain,
            &leaf_kp,
            &epoch,
            (seq, now),
            path,
            expected,
        );
    }
    let (cp_idx, cp_h) = gw.append_checkpoint().unwrap();
    let log_bytes = gw.store().load_log_records().unwrap();
    write_log_and_anchor(&dir, &log_bytes, cp_idx, cp_h);
    BundleSpec::standard("segment-carve-out", dir, dep)
}

fn build_all_negative_controls(
    root: &Path,
    b_def: &BundleSpec,
    b_cnsa: &BundleSpec,
    b_red: &BundleSpec,
    b_obs: &BundleSpec,
) -> Vec<Value> {
    let mut negs = neg_tamper_and_trunc(root, b_def);
    negs.push(neg_witness_downgrade(
        root,
        "neg-c-default-ed25519-witness",
        b_def,
    ));
    negs.push(neg_witness_downgrade(
        root,
        "neg-c-cnsa2-ed25519-witness",
        b_cnsa,
    ));
    negs.extend(neg_omission_and_flags(root, b_def, b_red));
    let mut strict_obs_neg = b_obs.clone();
    strict_obs_neg.require_strict_read_log = true;
    negs.push(neg_entry(
        root,
        strict_obs_neg,
        "neg-f-require-strict-read-log",
        None,
    ));
    negs
}
