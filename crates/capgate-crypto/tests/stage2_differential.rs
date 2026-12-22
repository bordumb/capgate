//! Spec 0028 Stage 2 differential parity (`>= 2,000` CPGE `kind = 4 -> 5` exchanges) and
//! NIST CAVP / RFC 6234 `SHA-512` & `SHA-384` parity against the compiled pure-Rattle
//! `sha512.rt` and `stage2.rt` projections.

use capgate_crypto::{
    KeyPair, ValidatedEpoch, assemble_threshold_public_key, assemble_threshold_signature,
    digest_slot, key_id, policy_digest, raw_sha384, raw_sha512, sign_domain_verified,
    sign_threshold_member_share,
    stage2::{derive_stage2_obligations, verify_stage2_obligations},
    trust_digest,
};
use capgate_protocol::{
    ActionBody, ActionSubmission, AdapterCallV2, CallOperation, CanonicalName, DelegationChain,
    Deployment, DomainId, EncodedKey, EnforcementMode, EnvelopeKind, HopBody, HopV2Ext, HopV3Ext,
    MAX_HOPS, MAX_QUOTA_SLOTS, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord, ProfileId,
    QuotaLimit, ReadSlice, ResourceScope, SCHEMA_VERSION, SCHEMA_VERSION_V2, SignedObject, SuiteId,
    TombstoneDependency, TrustBundle, TrustEntry, TrustRole, TypedToolCall, encode_envelope,
    stage2::{EvaluateRawChainV2, EvaluateRawChainV2Params},
};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "capgate-{prefix}-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(seed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct CompiledStage2Bins {
    _temp: Option<TempWorkspace>,
    cavp_bin: PathBuf,
    batch_bin: PathBuf,
    projection_bin: PathBuf,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn is_rattle_clause(line: &str) -> bool {
    let s = line.trim();
    if s == "#[total]" || (s.starts_with("#![") && s.ends_with(']')) {
        return true;
    }
    let prefixes = [
        "always io { ",
        "ensures io { ",
        "ensures { ",
        "requires { ",
        "requires bounds { ",
        "requires active { ",
        "requires valid { ",
        "requires inc_ok { ",
        "spec { ",
    ];
    prefixes
        .iter()
        .any(|p| s.starts_with(p) && s.ends_with(" }"))
}

fn strip_rt(src: &Path) -> String {
    std::fs::read_to_string(src)
        .unwrap()
        .lines()
        .filter(|line| !is_rattle_clause(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn compile_rustc(args: &[&str]) {
    let out = Command::new("rustc")
        .args(["--edition=2024", "-Dwarnings", "-Coverflow-checks=yes"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_stage2_rlib(eval_src: &Path, dir: &Path) -> PathBuf {
    for name in ["policy", "resource", "wire", "sha512", "stage2"] {
        let content = strip_rt(&eval_src.join(format!("{name}.rt")));
        std::fs::write(dir.join(format!("{name}.rs")), content).unwrap();
    }
    std::fs::write(
        dir.join("lib.rs"),
        "pub mod policy;\npub mod resource;\npub mod wire;\npub mod sha512;\npub mod stage2;\n",
    )
    .unwrap();
    let rlib = dir.join("libstage2_lib.rlib");
    compile_rustc(&[
        "--crate-type=rlib",
        "--crate-name=stage2_lib",
        dir.join("lib.rs").to_str().unwrap(),
        "-o",
        rlib.to_str().unwrap(),
    ]);
    rlib
}

fn build_stage2_projection_bin(
    eval_src: &Path,
    rattle_dir: &Path,
    dir: &Path,
    ext: &str,
) -> PathBuf {
    let mut main_lines: Vec<String> = strip_rt(&eval_src.join("stage2_main.rt"))
        .lines()
        .filter(|l| {
            !matches!(
                l.trim(),
                "use std::io;"
                    | "use std::os::linux;"
                    | "mod policy;"
                    | "mod resource;"
                    | "mod sha512;"
                    | "mod stage2;"
                    | "mod wire;"
            )
        })
        .map(|l| {
            if l == "fn main() -> u8" {
                "use stage2_lib::stage2;\nfn exchange() -> u8".to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    main_lines.push(std::fs::read_to_string(rattle_dir.join("io_projection.rs")).unwrap());
    let stage2_main_rs = dir.join("stage2_main.rs");
    std::fs::write(&stage2_main_rs, main_lines.join("\n")).unwrap();
    let projection_bin = dir.join("stage2_projection");
    compile_rustc(&[
        "--extern",
        ext,
        stage2_main_rs.to_str().unwrap(),
        "-o",
        projection_bin.to_str().unwrap(),
    ]);
    projection_bin
}

fn ensure_stage2_bins() -> CompiledStage2Bins {
    if let (Ok(cavp), Ok(batch), Ok(proj)) = (
        std::env::var("CAPGATE_STAGE2_CAVP"),
        std::env::var("CAPGATE_STAGE2_BATCH"),
        std::env::var("CAPGATE_STAGE2_PROJECTION"),
    ) {
        return CompiledStage2Bins {
            _temp: None,
            cavp_bin: PathBuf::from(cavp),
            batch_bin: PathBuf::from(batch),
            projection_bin: PathBuf::from(proj),
        };
    }
    let root = repo_root();
    let eval_src = root.join("core/evaluator/src");
    let rattle_dir = root.join("scripts/verification/rattle");
    let temp = TempWorkspace::new("stage2-diff");
    let dir = temp.path();

    let rlib = build_stage2_rlib(&eval_src, dir);
    let ext = format!("stage2_lib={}", rlib.display());
    let cavp_bin = dir.join("cavp_driver");
    compile_rustc(&[
        "--extern",
        &ext,
        rattle_dir.join("cavp_driver.rs").to_str().unwrap(),
        "-o",
        cavp_bin.to_str().unwrap(),
    ]);
    let batch_bin = dir.join("stage2_batch");
    compile_rustc(&[
        "--extern",
        &ext,
        rattle_dir.join("stage2_batch.rs").to_str().unwrap(),
        "-o",
        batch_bin.to_str().unwrap(),
    ]);
    let projection_bin = build_stage2_projection_bin(&eval_src, &rattle_dir, dir, &ext);
    CompiledStage2Bins {
        _temp: Some(temp),
        cavp_bin,
        batch_bin,
        projection_bin,
    }
}

struct BatchClient {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl BatchClient {
    fn spawn(bin: &Path) -> Self {
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn eval(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        self.stdin
            .write_all(&(frame.len() as u32).to_le_bytes())
            .unwrap();
        self.stdin.write_all(frame).unwrap();
        self.stdin.flush().unwrap();
        let mut len_buf = [0u8; 4];
        self.stdout.read_exact(&mut len_buf).unwrap();
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 {
            return None;
        }
        let mut resp = vec![0u8; len];
        self.stdout.read_exact(&mut resp).unwrap();
        Some(resp)
    }
}

impl Drop for BatchClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct CavpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl CavpClient {
    fn spawn(bin: &Path) -> Self {
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn query(&mut self, op: u8, meta: &[u8], msg: &[u8], out_len: usize) -> Vec<u8> {
        self.stdin.write_all(&[op]).unwrap();
        self.stdin
            .write_all(&(msg.len() as u32).to_le_bytes())
            .unwrap();
        self.stdin.write_all(meta).unwrap();
        self.stdin.write_all(msg).unwrap();
        self.stdin.flush().unwrap();
        let mut buf = vec![0u8; out_len];
        self.stdout.read_exact(&mut buf).unwrap();
        buf
    }
}

impl Drop for CavpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_one_shot(bin: &Path, input: &[u8]) -> (i32, Vec<u8>) {
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.stderr.is_empty(),
        "stage2_projection stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), out.stdout)
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn test_deployment() -> Deployment {
    Deployment {
        audience: CanonicalName::parse("stage2.parity.local").unwrap(),
        workspace: ObjectId::from_bytes([0x42; 16]).unwrap(),
    }
}

fn make_epoch(
    profile: ProfileId,
    schema: u16,
    root_key: EncodedKey,
    gw_key: EncodedKey,
) -> ValidatedEpoch {
    let dep = test_deployment();
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root_key,
            valid_from: 100,
            valid_until: 100_000,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_key,
            valid_from: 100,
            valid_until: 100_000,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let td = trust_digest(profile.commitment_suite(), &trust);
    let policy = PolicyRecord {
        deployment: dep,
        profile,
        mode: EnforcementMode::Enforced,
        epoch: 1,
        ttl_limit: 3600,
        skew: 10,
        schema,
        trust_digest: td,
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}

#[derive(Clone, Copy)]
struct ChainBuildSpec {
    profile: ProfileId,
    schema: u16,
    hop_count: usize,
    hop_version: u16,
    namespace_id: u16,
    with_excludes: bool,
    with_quotas: bool,
    base_nb: u64,
    base_exp: u64,
    mask_start: u64,
    narrow_mask: bool,
}

struct EvalStateParams {
    now: u64,
    issued_at: u64,
    leaf_seq: u64,
    action_seq: u64,
    revoked: bool,
    req_cost: [u64; MAX_QUOTA_SLOTS],
    hop_quota_used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    nonce_seed: u8,
}

enum RootSigner<'a> {
    Base(&'a KeyPair),
    Threshold(&'a EncodedKey, &'a [&'a KeyPair]),
}

impl<'a> RootSigner<'a> {
    fn public_key(&self) -> EncodedKey {
        match self {
            Self::Base(kp) => kp.public_key(),
            Self::Threshold(tk, _) => (*tk).clone(),
        }
    }

    fn sign(&self, domain: DomainId, body_bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Base(kp) => sign_domain_verified(*kp, domain, body_bytes).unwrap(),
            Self::Threshold(tk, members) => {
                let shares: Vec<_> = members
                    .iter()
                    .map(|m| sign_threshold_member_share(tk, *m, domain, body_bytes).unwrap())
                    .collect();
                assemble_threshold_signature(tk, domain, body_bytes, &shares).unwrap()
            }
        }
    }
}

fn make_scope_for_depth(ns: u16, depth: usize, exact: bool) -> ResourceScope {
    let mode = if exact {
        MatchMode::Exact
    } else {
        MatchMode::PrefixSubtree
    };
    let paths = [
        "root",
        "root/a",
        "root/a/b",
        "root/a/b/c",
        "root/a/b/c/d",
        "root/a/b/c/d/e",
        "root/a/b/c/d/e/f",
        "root/a/b/c/d/e/f/g",
        "root/a/b/c/d/e/f/g/leaf.txt",
    ];
    let p = paths[depth.min(paths.len() - 1)];
    if ns == NAMESPACE_FILESYSTEM {
        ResourceScope::parse_fs(mode, p).unwrap()
    } else {
        ResourceScope::parse_resource(mode, p).unwrap()
    }
}

fn make_excludes_for_hop(ns: u16, depth: usize) -> Vec<ResourceScope> {
    let base = make_scope_for_depth(ns, depth, false);
    let p1 = format!("{}/secret", base.path_str());
    let p2 = format!("{}/tmp", base.path_str());
    let mk = |p: &str| {
        if ns == NAMESPACE_FILESYSTEM {
            ResourceScope::parse_fs(MatchMode::PrefixSubtree, p).unwrap()
        } else {
            ResourceScope::parse_resource(MatchMode::PrefixSubtree, p).unwrap()
        }
    };
    vec![mk(&p1), mk(&p2)]
}

fn make_v3_deps(seed: u8, count: usize) -> Vec<TombstoneDependency> {
    let mut deps: Vec<TombstoneDependency> = (0..count)
        .map(|k| {
            let mut b0 = [0xA0u8.wrapping_add(seed).wrapping_add(k as u8); 32];
            b0[0] |= 1;
            let mut b1 = [0xB0u8.wrapping_add(seed).wrapping_add(k as u8); 16];
            b1[0] |= 1;
            TombstoneDependency::new(
                b0,
                ObjectId::from_bytes(b1).unwrap(),
                [0xC0u8.wrapping_add(k as u8); 32],
                [0xD0u8.wrapping_add(k as u8); 64],
                ObjectId::from_bytes([0xE0u8.wrapping_add(k as u8); 16]).unwrap(),
            )
            .unwrap()
        })
        .collect();
    deps.sort_by_key(|d| d.to_bytes());
    deps
}

fn encode_hop_body(
    body: &HopBody,
    spec: ChainBuildSpec,
    chain_id: ObjectId,
    i: usize,
    nonce_seed: u8,
) -> Vec<u8> {
    if spec.hop_version == 1 {
        return body.to_bytes();
    }
    let exs = if spec.with_excludes {
        make_excludes_for_hop(spec.namespace_id, i)
    } else {
        Vec::new()
    };
    let quotas = if spec.with_quotas {
        let dec = (i as u64) * 2;
        vec![
            QuotaLimit::new(0, 20 - dec, 100 - dec * 2).unwrap(),
            QuotaLimit::new(1, 4096 - dec * 16, 16384 - dec * 64).unwrap(),
        ]
    } else {
        Vec::new()
    };
    let v2 = HopV2Ext::new(&body.scope, spec.namespace_id, exs, quotas).unwrap();
    if spec.hop_version == 2 {
        body.to_v2_bytes(&v2).unwrap()
    } else {
        let v3 = HopV3Ext::new(chain_id, make_v3_deps(nonce_seed, (i / 2 + 1).min(4))).unwrap();
        body.to_v3_bytes(&v2, &v3).unwrap()
    }
}

fn build_signed_chain(
    root: &RootSigner<'_>,
    hop_keys: &[&KeyPair],
    spec: ChainBuildSpec,
    chain_id: ObjectId,
    nonce_seed: u8,
) -> Vec<u8> {
    let dep = test_deployment();
    let mut raw_hops = Vec::with_capacity(spec.hop_count);
    let mut prev_pub = root.public_key();
    let mut prev_kid = key_id(&prev_pub);
    let mut prev_digest = [0u8; 64];

    for (i, child_kp) in hop_keys.iter().take(spec.hop_count).enumerate() {
        let scope = make_scope_for_depth(spec.namespace_id, i, false);
        let mask = if spec.narrow_mask {
            (spec.mask_start >> i).max(1)
        } else {
            spec.mask_start
        };
        let body = HopBody {
            chain_id,
            index: i as u8,
            revocation_id: ObjectId::from_bytes([0x50 + (i as u8); 16]).unwrap(),
            parent_kid: prev_kid,
            parent_suite: prev_pub.suite,
            child: child_kp.public_key(),
            deployment: dep.clone(),
            scope,
            mask,
            can_delegate: i + 1 < spec.hop_count,
            not_before: spec.base_nb + (i as u64) * 5,
            exp: spec.base_exp - (i as u64) * 5,
            previous: prev_digest,
        };
        let body_bytes = encode_hop_body(&body, spec, chain_id, i, nonce_seed);
        let dom = if i == 0 {
            DomainId::RootGrant
        } else {
            DomainId::DelegationHop
        };
        let sig = if i == 0 {
            root.sign(dom, &body_bytes)
        } else {
            sign_domain_verified(hop_keys[i - 1], dom, &body_bytes).unwrap()
        };
        let signed = SignedObject {
            body: body_bytes,
            signature: sig,
        }
        .to_bytes();
        prev_digest = digest_slot(prev_pub.suite, DomainId::HopDigest, &signed).into_bytes();
        prev_pub = child_kp.public_key();
        prev_kid = key_id(&prev_pub);
        raw_hops.push(signed);
    }
    DelegationChain::encode_from_signed(&raw_hops).unwrap()
}

struct BuiltStage2Case {
    req_env: Vec<u8>,
    epoch: ValidatedEpoch,
}

fn build_signed_stage2_case(
    root: &RootSigner<'_>,
    gw_kp: &KeyPair,
    hop_keys: &[&KeyPair],
    spec: ChainBuildSpec,
    call: TypedToolCall,
    st: EvalStateParams,
) -> BuiltStage2Case {
    let root_pub = root.public_key();
    let epoch = make_epoch(
        spec.profile,
        spec.schema,
        root_pub.clone(),
        gw_kp.public_key(),
    );
    let mut cid = [0x11u8.wrapping_add(st.nonce_seed); 16];
    cid[0] |= 1;
    let chain_id = ObjectId::from_bytes(cid).unwrap();
    let chain_raw = build_signed_chain(root, hop_keys, spec, chain_id, st.nonce_seed);

    let leaf_kp = hop_keys[spec.hop_count - 1];
    let chain_digest = digest_slot(leaf_kp.suite(), DomainId::ChainDigest, &chain_raw);
    let pol_digest = policy_digest(epoch.policy());
    let mut aid = [0x99u8.wrapping_add(st.nonce_seed); 16];
    aid[0] |= 1;
    let action = ActionBody::from_typed(
        test_deployment(),
        *pol_digest.as_bytes(),
        chain_id,
        chain_digest,
        leaf_kp.kid(),
        st.action_seq,
        ObjectId::from_bytes(aid).unwrap(),
        st.issued_at,
        call,
    )
    .unwrap();
    let action_bytes = action.to_bytes();
    let action_sig = sign_domain_verified(leaf_kp, DomainId::ActionPoP, &action_bytes).unwrap();
    let mut sub_bytes = Vec::new();
    sub_bytes.extend_from_slice(&(chain_raw.len() as u32).to_le_bytes());
    sub_bytes.extend_from_slice(&chain_raw);
    sub_bytes.extend_from_slice(&(action_bytes.len() as u32).to_le_bytes());
    sub_bytes.extend_from_slice(&action_bytes);
    sub_bytes.extend_from_slice(&action_sig);
    let _ = ActionSubmission::decode_exact(&sub_bytes).unwrap();

    let mut nonce = [0u8; 32];
    nonce[0] = st.nonce_seed.max(1);
    nonce[31] = (spec.hop_count as u8) ^ 0x5A;
    let req = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce,
        policy_bytes: epoch.policy_bytes().to_vec(),
        anchor: root_pub,
        now: st.now,
        leaf_seq: st.leaf_seq,
        revoked: st.revoked,
        req_cost: st.req_cost,
        hop_quota_used: st.hop_quota_used,
        submission_bytes: sub_bytes,
    })
    .unwrap();
    BuiltStage2Case {
        req_env: req.encode_envelope().unwrap(),
        epoch,
    }
}

fn compare_stage2(batch: &mut BatchClient, label: &str, raw_req_env: &[u8]) -> Option<Vec<u8>> {
    let rust_res = derive_stage2_obligations(raw_req_env);
    let rattle_res = batch.eval(raw_req_env);
    match (rust_res, rattle_res) {
        (Ok(expected), Some(got)) => {
            assert_eq!(got, expected, "Stage 2 byte mismatch on `{label}`");
            Some(got)
        }
        (Err(_), None) => None,
        (Ok(expected), None) => panic!(
            "Stage 2 divergence on `{label}`: Rust accepted ({} B) but Rattle rejected",
            expected.len()
        ),
        (Err(e), Some(got)) => panic!(
            "Stage 2 divergence on `{label}`: Rust rejected ({e:?}) but Rattle accepted ({} B)",
            got.len()
        ),
    }
}

fn check_transcript_suite_domain_parity(client: &mut CavpClient, payload: &[u8]) {
    let suites = [
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::Cnsa2MlDsa87,
        SuiteId::Ed25519Compat,
        SuiteId::SlhDsaShake256f,
        SuiteId::ThresholdV1,
    ];
    let domains = [
        DomainId::KeyId,
        DomainId::RootGrant,
        DomainId::DelegationHop,
        DomainId::ActionPoP,
        DomainId::HopDigest,
        DomainId::ChainDigest,
        DomainId::PolicyDigest,
        DomainId::CallArgs,
    ];
    for suite in suites {
        for dom in domains {
            let expected = digest_slot(suite, dom, payload);
            let got = client.query(3, &[suite.as_u8(), dom as u8], payload, 64);
            assert_eq!(got.as_slice(), expected.as_bytes());
            if suite == SuiteId::Cnsa2MlDsa87 {
                assert_eq!(&got[48..64], &[0u8; 16]);
            }
        }
    }
}

#[test]
fn nist_cavp_rfc6234_sha512_sha384_and_transcript_parity() {
    let bins = ensure_stage2_bins();
    let mut client = CavpClient::spawn(&bins.cavp_bin);

    let cavp_vectors: [(&[u8], &str, &str); 3] = [
        (
            b"",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        ),
        (
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        ),
    ];
    for (msg, exp512, exp384) in cavp_vectors {
        let got512 = client.query(1, &[], msg, 64);
        assert_eq!(got512, hex_to_bytes(exp512));
        assert_eq!(got512.as_slice(), &raw_sha512(msg));
        let got384 = client.query(2, &[], msg, 64);
        let mut exp384_slot = hex_to_bytes(exp384);
        exp384_slot.extend_from_slice(&[0u8; 16]);
        assert_eq!(got384, exp384_slot);
        assert_eq!(&got384[..48], &raw_sha384(msg));
    }

    for len in 0usize..=260 {
        let msg: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        assert_eq!(client.query(1, &[], &msg, 64).as_slice(), &raw_sha512(&msg));
        let got384 = client.query(2, &[], &msg, 64);
        assert_eq!(&got384[..48], &raw_sha384(&msg));
        assert_eq!(&got384[48..64], &[0u8; 16]);
    }

    for sz in [0usize, 76, 77, 92, 93, 128, 4096, 16384, 50_000] {
        let payload: Vec<u8> = (0..sz).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
        check_transcript_suite_domain_parity(&mut client, &payload);
    }

    for suite in [
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::Cnsa2MlDsa87,
        SuiteId::Ed25519Compat,
        SuiteId::SlhDsaShake256f,
    ] {
        let kp = KeyPair::generate(suite).unwrap();
        let pk_bytes = kp.public_key().to_bytes();
        let got_kid = client.query(4, &[suite.as_u8()], &pk_bytes, 32);
        assert_eq!(got_kid.as_slice(), &key_id(&kp.public_key()));
    }
}

struct SuiteKeyPools {
    ed: Vec<KeyPair>,
    hyb: Vec<KeyPair>,
    cnsa: Vec<KeyPair>,
    slh_root: KeyPair,
    gw_ed: KeyPair,
    gw_hyb: KeyPair,
    gw_cnsa: KeyPair,
    th_ed: EncodedKey,
    th_hyb: EncodedKey,
}

impl SuiteKeyPools {
    fn generate() -> Self {
        let make_keys = |s, n| {
            (0..n)
                .map(|_| KeyPair::generate(s).unwrap())
                .collect::<Vec<_>>()
        };
        let ed = make_keys(SuiteId::Ed25519Compat, 12);
        let hyb = make_keys(SuiteId::HybridEd25519MlDsa65, 12);
        let cnsa = make_keys(SuiteId::Cnsa2MlDsa87, 10);
        let th_ed = assemble_threshold_public_key(
            2,
            vec![ed[9].public_key(), ed[10].public_key(), ed[11].public_key()],
        )
        .unwrap();
        let th_hyb =
            assemble_threshold_public_key(2, vec![hyb[9].public_key(), hyb[10].public_key()])
                .unwrap();
        Self {
            ed,
            hyb,
            cnsa,
            slh_root: KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap(),
            gw_ed: KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            gw_hyb: KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
            gw_cnsa: KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap(),
            th_ed,
            th_hyb,
        }
    }
}

fn run_v1_matrix(batch: &mut BatchClient, pools: &SuiteKeyPools) -> usize {
    let ed_hops: Vec<&KeyPair> = pools.ed[1..9].iter().collect();
    let root = RootSigner::Base(&pools.ed[0]);
    let mut count = 0;
    let states = [
        (1500u64, 1500u64, 0u64, 1u64, false, false),
        (1500, 1490, 5, 6, false, false),
        (1500, 1510, 5, 5, false, false),
        (999, 999, 0, 1, false, false),
        (2000, 2000, 0, 1, false, false),
        (1500, 1500, 0, 1, true, false),
        (1500, 1500, 0, 1, false, true),
    ];
    for depth in 1..=MAX_HOPS {
        let target_in = make_scope_for_depth(NAMESPACE_FILESYSTEM, depth, true);
        let target_out = ResourceScope::parse_fs(MatchMode::Exact, "other/denied.txt").unwrap();
        let calls = [
            TypedToolCall::new(CallOperation::ReadFile, target_in, None).unwrap(),
            TypedToolCall::new(CallOperation::ListDirectory, target_in, None).unwrap(),
            TypedToolCall::new(
                CallOperation::WriteFile,
                target_in,
                Some("hello utf8".into()),
            )
            .unwrap(),
            TypedToolCall::new(CallOperation::ReadFile, target_out, None).unwrap(),
        ];
        for (ci, call) in calls.iter().enumerate() {
            for (ti, &(now, issued_at, leaf_seq, action_seq, revoked, narrow_mask)) in
                states.iter().enumerate()
            {
                let spec = ChainBuildSpec {
                    profile: ProfileId::Ed25519Compat,
                    schema: SCHEMA_VERSION,
                    hop_count: depth,
                    hop_version: 1,
                    namespace_id: NAMESPACE_FILESYSTEM,
                    with_excludes: false,
                    with_quotas: false,
                    base_nb: 1000,
                    base_exp: 2000,
                    mask_start: 7,
                    narrow_mask,
                };
                let st = EvalStateParams {
                    now,
                    issued_at,
                    leaf_seq,
                    action_seq,
                    revoked,
                    req_cost: [0, 0],
                    hop_quota_used: [[0; 2]; 8],
                    nonce_seed: ((depth * 13 + ci * 3 + ti) & 0xff) as u8,
                };
                let built =
                    build_signed_stage2_case(&root, &pools.gw_ed, &ed_hops, spec, call.clone(), st);
                let resp = compare_stage2(batch, "v1-ed-matrix", &built.req_env).unwrap();
                if ci == 0 && ti == 0 {
                    let verified =
                        verify_stage2_obligations(&built.req_env, &resp, &built.epoch).unwrap();
                    assert_eq!(verified.obligations_verified(), depth + 1);
                }
                count += 1;
            }
        }
    }
    count
}

fn build_v2_calls(ns: u16, depth: usize) -> Vec<TypedToolCall> {
    let target_ok = make_scope_for_depth(ns, depth, true);
    let ex_path = format!(
        "{}/secret/key.txt",
        make_scope_for_depth(ns, depth - 1, false).path_str()
    );
    let target_ex = if ns == NAMESPACE_FILESYSTEM {
        ResourceScope::parse_fs(MatchMode::Exact, &ex_path).unwrap()
    } else {
        ResourceScope::parse_resource(MatchMode::Exact, &ex_path).unwrap()
    };
    let body = b"adapter-payload-v2".to_vec();
    let args_d = digest_slot(SuiteId::Ed25519Compat, DomainId::CallArgs, &body).into_bytes();
    let mut calls = vec![
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(ns, 2, target_ok, Some([0x33; 64]), args_d, body.clone()).unwrap(),
        )
        .unwrap(),
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(ns, 2, target_ex, None, args_d, body).unwrap(),
        )
        .unwrap(),
    ];
    if ns == NAMESPACE_FILESYSTEM {
        calls.push(
            TypedToolCall::new_read_slice(target_ok, ReadSlice::new(0, 256).unwrap()).unwrap(),
        );
    }
    calls
}

fn run_v2_v3_case_sweep(
    batch: &mut BatchClient,
    pools: &SuiteKeyPools,
    depth: usize,
    hver: u16,
    ns: u16,
) -> usize {
    let ed_hops: Vec<&KeyPair> = pools.ed[1..9].iter().collect();
    let root = RootSigner::Base(&pools.ed[0]);
    let calls = build_v2_calls(ns, depth);
    let quota_states = [
        (1u64, 64u64, 0u64, 0u64, false, 1u64),
        (1, 64, 80, 1000, false, 1),
        (50, 0, 0, 0, false, 1),
        (1, 64, 0, 0, true, 1),
        (1, 64, 0, 0, false, 2),
        (1, 64, u64::MAX, 0, false, 1),
    ];
    let mut count = 0;
    for (ci, call) in calls.iter().enumerate() {
        for &(cost0, cost1, used0, used1, revoked, action_seq) in &quota_states {
            let mut hqu = [[0u64; 2]; 8];
            for row in hqu.iter_mut().take(depth) {
                row[0] = used0;
                row[1] = used1;
            }
            let spec = ChainBuildSpec {
                profile: ProfileId::Ed25519Compat,
                schema: SCHEMA_VERSION_V2,
                hop_count: depth,
                hop_version: hver,
                namespace_id: ns,
                with_excludes: true,
                with_quotas: true,
                base_nb: 1000,
                base_exp: 3000,
                mask_start: 7,
                narrow_mask: false,
            };
            let st = EvalStateParams {
                now: 1500,
                issued_at: 1500,
                leaf_seq: 0,
                action_seq,
                revoked,
                req_cost: [cost0, cost1],
                hop_quota_used: hqu,
                nonce_seed: ((depth * 7 + ci * 5 + hver as usize) & 0xff) as u8,
            };
            let built =
                build_signed_stage2_case(&root, &pools.gw_ed, &ed_hops, spec, call.clone(), st);
            let resp = compare_stage2(batch, "v2-v3-matrix", &built.req_env).unwrap();
            if hver == 2
                && ci == 0
                && cost0 == 1
                && used0 == 0
                && !revoked
                && action_seq == 1
                && depth <= 3
            {
                let verified =
                    verify_stage2_obligations(&built.req_env, &resp, &built.epoch).unwrap();
                assert_eq!(verified.obligations_verified(), depth + 1);
            }
            count += 1;
        }
    }
    count
}

fn run_multisuite_matrix(
    batch: &mut BatchClient,
    pools: &SuiteKeyPools,
    one_shot_samples: &mut Vec<Vec<u8>>,
) -> usize {
    let ed_hops: Vec<&KeyPair> = pools.ed[1..9].iter().collect();
    let hyb_hops: Vec<&KeyPair> = pools.hyb[1..9].iter().collect();
    let cnsa_hops: Vec<&KeyPair> = pools.cnsa[1..9].iter().collect();
    let th_ed_signers: [&KeyPair; 2] = [&pools.ed[9], &pools.ed[10]];
    let th_hyb_signers: [&KeyPair; 2] = [&pools.hyb[9], &pools.hyb[10]];
    let mut count = 0;

    for depth in 1..=MAX_HOPS {
        let target = make_scope_for_depth(NAMESPACE_FILESYSTEM, depth, true);
        let v1_call = TypedToolCall::new(CallOperation::ReadFile, target, None).unwrap();
        let v2_call = TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::WriteFile,
            target,
            Some("pq-write".into()),
        )
        .unwrap();

        for hver in [1u16, 2u16] {
            let schema = if hver == 1 {
                SCHEMA_VERSION
            } else {
                SCHEMA_VERSION_V2
            };
            let hyb_spec = ChainBuildSpec {
                profile: ProfileId::Default,
                schema,
                hop_count: depth,
                hop_version: hver,
                namespace_id: NAMESPACE_FILESYSTEM,
                with_excludes: hver == 2,
                with_quotas: hver == 2,
                base_nb: 1000,
                base_exp: 3000,
                mask_start: 7,
                narrow_mask: false,
            };
            let hyb_case = build_signed_stage2_case(
                &RootSigner::Base(&pools.hyb[0]),
                &pools.gw_hyb,
                &hyb_hops,
                hyb_spec,
                if hver == 1 {
                    v1_call.clone()
                } else {
                    v2_call.clone()
                },
                EvalStateParams {
                    now: 1500,
                    issued_at: 1500,
                    leaf_seq: 0,
                    action_seq: 1,
                    revoked: false,
                    req_cost: if hver == 2 { [1, 8] } else { [0, 0] },
                    hop_quota_used: [[0; 2]; 8],
                    nonce_seed: (depth as u8) + 10,
                },
            );
            let resp = compare_stage2(batch, "hybrid-suite1", &hyb_case.req_env).unwrap();
            if depth <= 2 {
                verify_stage2_obligations(&hyb_case.req_env, &resp, &hyb_case.epoch).unwrap();
                one_shot_samples.push(hyb_case.req_env);
            }
            count += 1;

            let cnsa_call = make_cnsa_call(hver, target, &v1_call);
            let cnsa_spec = ChainBuildSpec {
                profile: ProfileId::Cnsa2,
                ..hyb_spec
            };
            let cnsa_case = build_signed_stage2_case(
                &RootSigner::Base(&pools.cnsa[0]),
                &pools.gw_cnsa,
                &cnsa_hops,
                cnsa_spec,
                cnsa_call,
                EvalStateParams {
                    now: 1500,
                    issued_at: 1500,
                    leaf_seq: 0,
                    action_seq: 1,
                    revoked: false,
                    req_cost: if hver == 2 { [1, 17] } else { [0, 0] },
                    hop_quota_used: [[0; 2]; 8],
                    nonce_seed: (depth as u8) + 40,
                },
            );
            let resp = compare_stage2(batch, "cnsa2-sha384", &cnsa_case.req_env).unwrap();
            if depth <= 2 {
                verify_stage2_obligations(&cnsa_case.req_env, &resp, &cnsa_case.epoch).unwrap();
                one_shot_samples.push(cnsa_case.req_env);
            }
            count += 1;
        }

        for is_hybrid in [false, true] {
            let root = if is_hybrid {
                RootSigner::Threshold(&pools.th_hyb, &th_hyb_signers)
            } else {
                RootSigner::Threshold(&pools.th_ed, &th_ed_signers)
            };
            let built = build_signed_stage2_case(
                &root,
                if is_hybrid {
                    &pools.gw_hyb
                } else {
                    &pools.gw_ed
                },
                if is_hybrid { &hyb_hops } else { &ed_hops },
                ChainBuildSpec {
                    profile: if is_hybrid {
                        ProfileId::Default
                    } else {
                        ProfileId::Ed25519Compat
                    },
                    schema: SCHEMA_VERSION_V2,
                    hop_count: depth,
                    hop_version: 2,
                    namespace_id: NAMESPACE_FILESYSTEM,
                    with_excludes: true,
                    with_quotas: true,
                    base_nb: 1000,
                    base_exp: 3000,
                    mask_start: 7,
                    narrow_mask: false,
                },
                v2_call.clone(),
                EvalStateParams {
                    now: 1500,
                    issued_at: 1500,
                    leaf_seq: 0,
                    action_seq: 1,
                    revoked: false,
                    req_cost: [1, 8],
                    hop_quota_used: [[0; 2]; 8],
                    nonce_seed: (depth as u8) + 80 + u8::from(is_hybrid),
                },
            );
            let resp = compare_stage2(batch, "threshold-v1", &built.req_env).unwrap();
            if depth == 2 {
                verify_stage2_obligations(&built.req_env, &resp, &built.epoch).unwrap();
                one_shot_samples.push(built.req_env);
            }
            count += 1;
        }
    }

    count += run_slh_dsa_cases(batch, pools, one_shot_samples);
    count
}

fn make_cnsa_call(hver: u16, target: ResourceScope, v1_call: &TypedToolCall) -> TypedToolCall {
    if hver == 1 {
        return v1_call.clone();
    }
    let body = b"cnsa2-sha384-args".to_vec();
    let args_d = digest_slot(SuiteId::Cnsa2MlDsa87, DomainId::CallArgs, &body).into_bytes();
    let mut pre = [0u8; 64];
    pre[..48].fill(0x55);
    TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(NAMESPACE_FILESYSTEM, 2, target, Some(pre), args_d, body).unwrap(),
    )
    .unwrap()
}

fn run_slh_dsa_cases(
    batch: &mut BatchClient,
    pools: &SuiteKeyPools,
    one_shot_samples: &mut Vec<Vec<u8>>,
) -> usize {
    let hyb_hops: Vec<&KeyPair> = pools.hyb[1..9].iter().collect();
    let root = RootSigner::Base(&pools.slh_root);
    let mut count = 0;
    for depth in 1..=3 {
        let target = make_scope_for_depth(NAMESPACE_FILESYSTEM, depth, true);
        let built = build_signed_stage2_case(
            &root,
            &pools.gw_hyb,
            &hyb_hops,
            ChainBuildSpec {
                profile: ProfileId::StatelessHash,
                schema: SCHEMA_VERSION_V2,
                hop_count: depth,
                hop_version: 2,
                namespace_id: NAMESPACE_FILESYSTEM,
                with_excludes: true,
                with_quotas: false,
                base_nb: 1000,
                base_exp: 3000,
                mask_start: 7,
                narrow_mask: false,
            },
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                target,
                None,
            )
            .unwrap(),
            EvalStateParams {
                now: 1500,
                issued_at: 1500,
                leaf_seq: 0,
                action_seq: 1,
                revoked: false,
                req_cost: [0, 0],
                hop_quota_used: [[0; 2]; 8],
                nonce_seed: (depth as u8) + 120,
            },
        );
        let resp = compare_stage2(batch, "slh-dsa-suite4", &built.req_env).unwrap();
        verify_stage2_obligations(&built.req_env, &resp, &built.epoch).unwrap();
        if depth == 1 {
            one_shot_samples.push(built.req_env);
        }
        count += 1;
    }
    count
}

fn sweep_frame_mutations(batch: &mut BatchClient, tag: &str, base: &[u8]) -> usize {
    let mut count = 0;
    let step = (base.len() / 160).max(1);
    let mut cut = 0;
    while cut < base.len() {
        compare_stage2(batch, &format!("{tag}-trunc-{cut}"), &base[..cut]);
        count += 1;
        cut += step;
    }
    let payload = &base[12..];
    let pstep = (payload.len() / 160).max(1);
    let mut pcut = 1;
    while pcut < payload.len() {
        let env = encode_envelope(EnvelopeKind::EvaluateRawChainV2, &payload[..pcut]).unwrap();
        compare_stage2(batch, &format!("{tag}-ptrunc-{pcut}"), &env);
        count += 1;
        pcut += pstep;
    }
    let mut ext_outside = base.to_vec();
    ext_outside.push(0);
    compare_stage2(batch, &format!("{tag}-trail-out"), &ext_outside);
    let mut ext_payload = payload.to_vec();
    ext_payload.push(0);
    let ext_env = encode_envelope(EnvelopeKind::EvaluateRawChainV2, &ext_payload).unwrap();
    compare_stage2(batch, &format!("{tag}-trail-in"), &ext_env);
    count += 2;

    let fstep = (base.len() / 220).max(1);
    let mut pos = 0;
    while pos < base.len() {
        let mut flipped = base.to_vec();
        flipped[pos] ^= 0x01;
        compare_stage2(batch, &format!("{tag}-flip-{pos}"), &flipped);
        count += 1;
        pos += fstep;
    }
    count
}

fn build_mutation_seeds(pools: &SuiteKeyPools) -> [Vec<u8>; 3] {
    let ed_hops: Vec<&KeyPair> = pools.ed[1..9].iter().collect();
    let cnsa_hops: Vec<&KeyPair> = pools.cnsa[1..9].iter().collect();
    let base_v1 = build_signed_stage2_case(
        &RootSigner::Base(&pools.ed[0]),
        &pools.gw_ed,
        &ed_hops,
        ChainBuildSpec {
            profile: ProfileId::Ed25519Compat,
            schema: SCHEMA_VERSION,
            hop_count: 3,
            hop_version: 1,
            namespace_id: NAMESPACE_FILESYSTEM,
            with_excludes: false,
            with_quotas: false,
            base_nb: 1000,
            base_exp: 3000,
            mask_start: 7,
            narrow_mask: false,
        },
        TypedToolCall::new(
            CallOperation::WriteFile,
            make_scope_for_depth(NAMESPACE_FILESYSTEM, 3, true),
            Some("mutation-seed".into()),
        )
        .unwrap(),
        EvalStateParams {
            now: 1500,
            issued_at: 1500,
            leaf_seq: 0,
            action_seq: 1,
            revoked: false,
            req_cost: [0, 0],
            hop_quota_used: [[0; 2]; 8],
            nonce_seed: 200,
        },
    )
    .req_env;

    let body = b"v3-mut-seed".to_vec();
    let args_d = digest_slot(SuiteId::Ed25519Compat, DomainId::CallArgs, &body).into_bytes();
    let v3_call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(
            9,
            2,
            make_scope_for_depth(9, 3, true),
            Some([0x77; 64]),
            args_d,
            body,
        )
        .unwrap(),
    )
    .unwrap();
    let base_v3 = build_signed_stage2_case(
        &RootSigner::Base(&pools.ed[0]),
        &pools.gw_ed,
        &ed_hops,
        ChainBuildSpec {
            profile: ProfileId::Ed25519Compat,
            schema: SCHEMA_VERSION_V2,
            hop_count: 3,
            hop_version: 3,
            namespace_id: 9,
            with_excludes: true,
            with_quotas: true,
            base_nb: 1000,
            base_exp: 3000,
            mask_start: 7,
            narrow_mask: false,
        },
        v3_call,
        EvalStateParams {
            now: 1500,
            issued_at: 1500,
            leaf_seq: 0,
            action_seq: 1,
            revoked: false,
            req_cost: [1, 11],
            hop_quota_used: [[0; 2]; 8],
            nonce_seed: 201,
        },
    )
    .req_env;

    let base_cnsa = build_signed_stage2_case(
        &RootSigner::Base(&pools.cnsa[0]),
        &pools.gw_cnsa,
        &cnsa_hops,
        ChainBuildSpec {
            profile: ProfileId::Cnsa2,
            schema: SCHEMA_VERSION_V2,
            hop_count: 2,
            hop_version: 2,
            namespace_id: NAMESPACE_FILESYSTEM,
            with_excludes: true,
            with_quotas: true,
            base_nb: 1000,
            base_exp: 3000,
            mask_start: 7,
            narrow_mask: false,
        },
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            make_scope_for_depth(NAMESPACE_FILESYSTEM, 2, true),
            None,
        )
        .unwrap(),
        EvalStateParams {
            now: 1500,
            issued_at: 1500,
            leaf_seq: 0,
            action_seq: 1,
            revoked: false,
            req_cost: [1, 0],
            hop_quota_used: [[0; 2]; 8],
            nonce_seed: 202,
        },
    )
    .req_env;
    [base_v1, base_v3, base_cnsa]
}

#[test]
fn stage2_differential_parity_over_2000_exchanges() {
    let bins = ensure_stage2_bins();
    let mut batch = BatchClient::spawn(&bins.batch_bin);
    let pools = SuiteKeyPools::generate();
    let mut total_exchanges = run_v1_matrix(&mut batch, &pools);

    for depth in 1..=MAX_HOPS {
        for hver in [2u16, 3u16] {
            for ns in [NAMESPACE_FILESYSTEM, 7u16] {
                total_exchanges += run_v2_v3_case_sweep(&mut batch, &pools, depth, hver, ns);
            }
        }
    }

    let mut one_shot_samples = Vec::new();
    total_exchanges += run_multisuite_matrix(&mut batch, &pools, &mut one_shot_samples);

    let [base_v1, base_v3, base_cnsa] = build_mutation_seeds(&pools);
    total_exchanges += sweep_frame_mutations(&mut batch, "v1", &base_v1);
    total_exchanges += sweep_frame_mutations(&mut batch, "v3", &base_v3);
    total_exchanges += sweep_frame_mutations(&mut batch, "cnsa", &base_cnsa);

    for (idx, sample) in one_shot_samples.iter().enumerate() {
        let expected = derive_stage2_obligations(sample).unwrap();
        let (code, stdout) = run_one_shot(&bins.projection_bin, sample);
        assert_eq!(code, 0, "one-shot valid sample {idx} failed");
        assert_eq!(stdout, expected, "one-shot valid sample {idx} diverged");
    }
    for bad in [
        &base_v1[..base_v1.len() - 1],
        &base_v3[..40],
        b"BADHEADER123",
    ] {
        let (code, stdout) = run_one_shot(&bins.projection_bin, bad);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
    }

    assert!(
        total_exchanges >= 2000,
        "expected >= 2000 Stage 2 differential exchanges, ran {total_exchanges}"
    );
    eprintln!(
        "Stage 2 differential parity passed across {total_exchanges} exchanges and {} one-shot pipe checks.",
        one_shot_samples.len()
    );
}
