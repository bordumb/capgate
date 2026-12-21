//! Acceptance and negative-control tests for `Spec 0022`:
//! 1. Schema-v2 `policy suggest` & `policy simulate` across two distinct domains
//!    (`namespace_id = 1` `FsPath` carve-outs + byte quotas AND `namespace_id = 2` `ResourcePath`
//!    service/query adapter + unit quotas), proving immunity to `Deny`, `PreconditionFailed`,
//!    and `ConfirmedNoEffect` (`Failed`) probes, unanchored suffix exclusion + disclosure,
//!    `--within-grant` ceiling checks, `ReasonCode::QuotaExceeded` first divergence, and
//!    `UnitCatalog` labels across `policy suggest`, `policy simulate`, `verify-receipt`, and `audit explain`.
//! 2. Pure FIPS 205 `SuiteId::SlhDsaShake256f = 4` deterministic vector + `ProfileId::StatelessHash = 4`
//!    end-to-end live gateway + offline `verify-receipt` workflow (`4 -> 1`, `4 -> 2`, and 8-hop
//!    `4 -> 1 -> ... -> 1`, plus `ThresholdV1` over `{1, 2}`), and fail-closed negative controls:
//!    `SuiteId = 4` rejected under `ProfileId` `1`, `2`, `3`; upward `(1 -> 4)`, `(2 -> 4)`, `(5 -> 4)`
//!    edges rejected; `SuiteId = 4` rejected inside `ThresholdV1`; and 3-hop `(4 -> 4 -> 4)` chain
//!    rejected with `ProtocolError::LengthOutOfBounds` (`> MAX_CHAIN_BYTES = 131,072` B).

use capgate_crypto::{
    CryptoError, KeyPair, ValidatedEpoch, assemble_threshold_public_key, compute_effect_digest,
    slh_dsa::{
        SLH_DSA_SHAKE_256F_PK_LEN, SLH_DSA_SHAKE_256F_SEED_LEN, SLH_DSA_SHAKE_256F_SIG_LEN,
        slh_public_key_from_seed, slh_sign_pure_deterministic, slh_verify_pure,
    },
    stage2::{derive_stage2_obligations, verify_stage2_obligations},
    trust_digest, verify_chain, verify_domain,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, ExecOutcome, MAX_CHAIN_BYTES, MatchMode, NAMESPACE_FILESYSTEM, ObjectId,
    PolicyRecord, ProfileId, ProtocolError, QuotaLimit, ReasonCode, ResourceScope,
    SCHEMA_VERSION_V2, SuiteId, TrustBundle, TrustEntry, TrustRole, TypedToolCall,
    build_transcript,
    stage2::{EvaluateRawChainV2, EvaluateRawChainV2Params},
    to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AdapterReconcileOutcome, Gateway, GatewayConfig, ProvisionFiles,
    ResourceAdapter, RuntimeError,
};
use capgate_sdk::{
    CustodyEpochInput, GrantParams, GrantV2Params, Provisioning, ReceiptBundle, SdkError,
    VerificationRequirements, assemble_threshold_intent, attenuate_grant, attenuate_grant_v2,
    build_adapter_call_v2, build_threshold_public_key, init_custody_dir, load_secret_key,
    mint_root_grant, mint_root_grant_v2, policy::digest, prepare_threshold_root_grant,
    save_keypair_exclusive, save_public_key, sign_threshold_intent_share, sign_typed_action,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

static FORK_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut rnd = [0u8; 8];
        let _ =
            capgate_crypto::random_object_id().map(|id| rnd.copy_from_slice(&id.as_bytes()[..8]));
        let dir = std::env::temp_dir().join(format!(
            "cg-0022-{tag}-{}-{}",
            std::process::id(),
            to_hex(&rnd)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_cli(cwd: &Path, args: &[&str]) -> std::process::Output {
    use std::process::Stdio;
    let child = {
        let _g = FORK_LOCK.write().unwrap_or_else(|e| e.into_inner());
        Command::new(env!("CARGO_BIN_EXE_capgate"))
            .current_dir(cwd)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    child.wait_with_output().unwrap()
}

fn run_cli_json(cwd: &Path, args: &[&str]) -> Value {
    let out = run_cli(cwd, args);
    assert!(
        out.status.success(),
        "capgate {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn run_cli_err(cwd: &Path, args: &[&str]) -> String {
    let out = run_cli(cwd, args);
    assert!(
        !out.status.success(),
        "expected capgate {args:?} to fail, got stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Second domain (`namespace_id = 2`, `ScopeKind::ResourcePath`) metered query adapter:
/// - `adapter_body = [mode: u8, rows: u64_le]` (`mode == 0` -> `Succeeded`, `mode == 1` -> `ConfirmedNoEffect`, `mode == 2` -> `PreconditionFailed`).
/// - Charges `slot 0 = 1` query, `slot 1 = rows` rows.
struct MeteredQueryAdapter;

impl ResourceAdapter for MeteredQueryAdapter {
    fn namespace_id(&self) -> u16 {
        2
    }

    fn executor_id(&self) -> &'static str {
        "warehouse-query-v2"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let body = call
            .adapter_v2()
            .ok_or_else(|| RuntimeError::Executor("missing AdapterCallV2".into()))?
            .adapter_body();
        if body.len() != 9 {
            return Err(RuntimeError::Executor("expected 9-byte query body".into()));
        }
        let rows = u64::from_le_bytes(body[1..9].try_into().unwrap());
        Ok([1, rows])
    }

    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let body = call.adapter_v2().unwrap().adapter_body();
        match body[0] {
            0 => {
                let out = format!("ok:{}", call.resource().path_str()).into_bytes();
                let eff = compute_effect_digest(profile, &out).into_bytes();
                AdapterExecOutcome::Succeeded {
                    output: out,
                    effect_digest: Some(eff),
                }
            }
            1 => AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                "upstream rejected read-only syntax check (zero rows billed)".into(),
            )),
            _ => AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest: None,
            },
        }
    }

    fn reconcile(
        &self,
        _idempotency_key: &[u8; 32],
        _call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        Ok(AdapterReconcileOutcome::StillUncertain)
    }
}

fn make_query_call(suite: SuiteId, path: &str, mode: u8, rows: u64) -> TypedToolCall {
    let mut body = Vec::with_capacity(9);
    body.push(mode);
    body.extend_from_slice(&rows.to_le_bytes());
    let scope = ResourceScope::parse_resource(MatchMode::Exact, path).unwrap();
    let pre_state =
        (mode == 2).then(|| compute_effect_digest(ProfileId::Default, b"stale-etag").into_bytes());
    build_adapter_call_v2(suite, 2, 0, scope, pre_state, body).unwrap()
}

struct V2PolicyEnv {
    tmp: TempDir,
    deployment: Deployment,
    now: u64,
    root: KeyPair,
    gw_kp: KeyPair,
    policy: PolicyRecord,
    state_db: PathBuf,
    gw_key_path: PathBuf,
    ws_dir: PathBuf,
    incident_dir: PathBuf,
    custody_dir: PathBuf,
}

impl V2PolicyEnv {
    fn new(tag: &str, profile: ProfileId, root_suite: SuiteId, gw_suite: SuiteId) -> Self {
        let tmp = TempDir::new(tag);
        let dir = tmp.path();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let deployment = Deployment {
            audience: CanonicalName::parse("spec-0022").unwrap(),
            workspace: ObjectId::from_bytes([0x22; 16]).unwrap(),
        };
        let root = KeyPair::generate(root_suite).unwrap();
        let gw_kp = KeyPair::generate(gw_suite).unwrap();
        let state_db = dir.join("state.sqlite");
        let gw_key_path = dir.join("gw.key");
        let policy_path = dir.join("policy.bin");
        let trust_path = dir.join("trust.bin");
        let ws_dir = dir.join("ws");
        let incident_dir = dir.join("incident");
        let custody_dir = dir.join("custody");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::create_dir_all(&incident_dir).unwrap();
        save_keypair_exclusive(&gw_key_path, &dir.join("gw.pub"), &gw_kp).unwrap();

        let epoch = Provisioning {
            deployment: deployment.clone(),
            profile,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 3600,
            skew: 30,
            root: root.public_key(),
            gateway: gw_kp.public_key(),
            valid_from: now - 300,
            valid_until: now + 7200,
        }
        .build_with_schema(SCHEMA_VERSION_V2)
        .unwrap();

        {
            let _g = FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
            ProvisionFiles {
                policy: Some(&policy_path),
                trust: Some(&trust_path),
                ..Default::default()
            }
            .provision(&state_db, &ws_dir, &epoch, now - 300, now + 7200)
            .unwrap();
        }

        init_custody_dir(
            &deployment,
            &[CustodyEpochInput {
                policy_bytes: epoch.policy_bytes(),
                trust_bytes: epoch.trust_bytes(),
                valid_from: now - 300,
                valid_until: now + 7200,
            }],
            None,
            &custody_dir,
        )
        .unwrap();

        Self {
            tmp,
            deployment,
            now,
            root,
            gw_kp,
            policy: epoch.policy().clone(),
            state_db,
            gw_key_path,
            ws_dir,
            incident_dir,
            custody_dir,
        }
    }

    fn open_gateway(&self) -> Gateway {
        GatewayConfig {
            deployment: self.deployment.clone(),
            state: &self.state_db,
            gateway_key: &self.gw_key_path,
            workspace: &self.ws_dir,
            exports: None,
        }
        .open(load_secret_key)
        .unwrap()
    }

    fn checkpoint_and_export(&self, gw: &mut Gateway, write_anchor: bool) {
        if write_anchor {
            let (idx, hash) = gw.append_checkpoint().unwrap();
            fs::write(
                self.custody_dir.join("anchor"),
                format!("{idx} {}\n", to_hex(&hash)),
            )
            .unwrap();
        }
        gw.export_bundle(
            &self.incident_dir.join("audit.jsonl"),
            &self.incident_dir.join("sidecar.bin"),
        )
        .unwrap();
    }
}

#[test]
fn schema_v2_filesystem_carve_out_and_byte_quota_suggest_and_simulate_resist_probes_and_unanchored_suffix()
 {
    let env = V2PolicyEnv::new(
        "fs-v2",
        ProfileId::Ed25519Compat,
        SuiteId::Ed25519Compat,
        SuiteId::Ed25519Compat,
    );
    let dir = env.tmp.path();
    let issuer = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();

    // Populate workspace with allowed files + untouched secret/internal subtrees.
    for (rel, content) in [
        ("services/checkout/cart.rs", "1234567890"), // 10 bytes
        ("services/checkout/tax.rs", "12345678901234567890"), // 20 bytes
        ("services/checkout/secrets/prod.key", "TOP_SECRET_KEY"),
        ("services/checkout/secrets/staging.key", "STAGING_KEY"),
        ("services/checkout/internal/audit.log", "INTERNAL_LOG"),
        ("treasury/seed.hex", "TREASURY_SEED_BYTES_DO_NOT_TOUCH"),
    ] {
        let p = env.ws_dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    // Over-broad standing grant: `services` (`PrefixSubtree`) with generous quota `0:10:100`, `1:1024:4096`.
    let root_chain = mint_root_grant_v2(
        &env.root,
        &issuer.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 1024, 4096).unwrap(),
            ],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let leaf_chain = attenuate_grant_v2(
        &issuer,
        &root_chain,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 1024, 4096).unwrap(),
            ],
            mask: 0x07,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();

    // Also mint a ceiling grant (`--within-grant`) excluding `services/checkout/internal`.
    let ceiling_chain = attenuate_grant_v2(
        &issuer,
        &root_chain,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout/internal")
                    .unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 512, 1024).unwrap(),
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    fs::write(dir.join("ceiling.cap"), &ceiling_chain).unwrap();

    let decoded_leaf_chain = DelegationChain::decode_exact(&leaf_chain).unwrap();
    let mut gw = env.open_gateway();
    let mk_read_slice = |seq: u64, path: &str, max_bytes: u32| {
        let call = TypedToolCall::new_read_slice(
            ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
            capgate_protocol::ReadSlice::new(0, max_bytes).unwrap(),
        )
        .unwrap();
        sign_typed_action(&decoded_leaf_chain, &leaf, &env.policy, seq, env.now, call).unwrap()
    };

    // --- Training session s1 ---
    // 1. Succeeded read `services/checkout/cart.rs` (`max_bytes = 16` -> cost `[1, 16]`, indices 1..=3).
    assert_eq!(
        gw.submit_action(&mk_read_slice(1, "services/checkout/cart.rs", 16))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 2. Denied probe outside grant `treasury/seed.hex` (`max_bytes = 500` -> `ResourceDenied`, index 4; seq stays 2!).
    assert_eq!(
        gw.submit_action(&mk_read_slice(2, "treasury/seed.hex", 500))
            .unwrap()
            .decision
            .reason,
        ReasonCode::ResourceDenied
    );
    // 3. Failed (`ConfirmedNoEffect`) probe on missing file `services/checkout/secrets/missing.key` (`max_bytes = 400`, indices 5..=7).
    assert_eq!(
        gw.submit_action(&mk_read_slice(
            2,
            "services/checkout/secrets/missing.key",
            400
        ))
        .unwrap()
        .outcome,
        Some(ExecOutcome::Failed)
    );
    // 4. Succeeded read `services/checkout/tax.rs` (`max_bytes = 24` -> cost `[1, 24]`, indices 8..=10).
    // Training total settled demand = `[2 operations, 40 bytes]`, `max_per_call = [1, 24]`.
    assert_eq!(
        gw.submit_action(&mk_read_slice(3, "services/checkout/tax.rs", 24))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // --- Held-out session s2 (uses same leaf lineage, testing independent session simulation) ---
    // 5. Succeeded read `services/checkout/cart.rs` (`max_bytes = 20`, indices 11..=13).
    assert_eq!(
        gw.submit_action(&mk_read_slice(4, "services/checkout/cart.rs", 20))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 6. Succeeded read `services/checkout/tax.rs` (`max_bytes = 24`, indices 14..=16) -> cumulative in s2 = `[2, 44]` (> 40 bytes!).
    assert_eq!(
        gw.submit_action(&mk_read_slice(5, "services/checkout/tax.rs", 24))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 7. Succeeded read of carved-out path `services/checkout/secrets/prod.key` (`max_bytes = 16`, indices 17..=19).
    assert_eq!(
        gw.submit_action(&mk_read_slice(6, "services/checkout/secrets/prod.key", 16))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // Anchor checkpoint at #20!
    env.checkpoint_and_export(&mut gw, true);

    // Append an UNANCHORED suffix read (`services/checkout/internal/audit.log`, `max_bytes = 300`, indices 21..=23) AFTER anchor #20!
    assert_eq!(
        gw.submit_action(&mk_read_slice(
            7,
            "services/checkout/internal/audit.log",
            300
        ))
        .unwrap()
        .outcome,
        Some(ExecOutcome::Succeeded)
    );
    env.checkpoint_and_export(&mut gw, false);

    // Write task mapping: s1 (1..=10) training, s2 (11..=19) held-out, s3 (21..=23) unanchored training!
    let journal_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    let leaf_hex = to_hex(&leaf.kid());
    let from = env.now - 300;
    let until = env.now + 3600;
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             triage s1 train-a {leaf_hex} 1 10 {from} {until} passed training\n\
             triage s2 eval-b {leaf_hex} 11 19 {from} {until} passed held-out\n\
             triage s3 suffix-c {leaf_hex} 21 23 {from} {until} passed training\n"
        ),
    )
    .unwrap();

    // Sorted workspace inventory including untouched `secrets/*` and `internal/*`.
    fs::write(
        dir.join("inventory.txt"),
        "services/checkout/cart.rs\n\
         services/checkout/internal/audit.log\n\
         services/checkout/secrets/prod.key\n\
         services/checkout/secrets/staging.key\n\
         services/checkout/tax.rs\n\
         treasury/seed.hex\n",
    )
    .unwrap();

    // Run `policy suggest` with `--carve-outs`, `--quotas`, `--within-grant ceiling.cap`, `--allow-unanchored-suffix`!
    let suggest_rep = run_cli_json(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--out",
            "proposal.toml",
            "--inventory",
            "inventory.txt",
            "--within-grant",
            "ceiling.cap",
            "--carve-outs",
            "--quotas",
            "--allow-unanchored-suffix",
            "--show-paths",
        ],
    );

    // Verify unanchored suffix [21, 23] was disclosed AND excluded from suggestions!
    assert_eq!(
        suggest_rep["partition"]["uncovered_index_range"],
        serde_json::json!([21, 23])
    );
    let s = &suggest_rep["suggestion"];
    assert_eq!(s["format_version"], 3);
    assert_eq!(s["namespace_id"], 1);
    assert_eq!(s["candidate_scope"], "services/checkout");
    assert_eq!(s["successful_operations"], 2);
    // Both `services/checkout/internal` (from ceiling + inventory) and `services/checkout/secrets` (synthesized from inventory!) carved out -> 0 remaining excess objects!
    assert_eq!(s["uncarved_additional_objects"], 3);
    assert_eq!(s["additional_objects"], 0);
    let excludes = s["candidate_excludes"].as_array().unwrap();
    assert_eq!(excludes.len(), 2);
    assert_eq!(excludes[0]["scope"], "services/checkout/internal");
    assert_eq!(excludes[1]["scope"], "services/checkout/secrets");

    // Denied (index 4), Failed (index 5), and Unanchored (index 21) never widened scope or quotas!
    assert_eq!(s["excluded_by_log_index"]["denied"], serde_json::json!([4]));
    assert_eq!(s["excluded_by_log_index"]["failed"], serde_json::json!([5]));
    assert_eq!(
        s["excluded_by_log_index"]["unanchored"],
        serde_json::json!([21])
    );

    // Built-in `UnitCatalog` defaults `(1, 0) -> "operations"` (`max_per_call=1, max_total=2`) and `(1, 1) -> "bytes"` (`max_per_call=24, max_total=40`).
    let quotas = s["candidate_quotas"].as_array().unwrap();
    assert_eq!(quotas.len(), 2);
    assert_eq!(quotas[0]["unit"], "operations");
    assert_eq!(quotas[0]["max_per_call"], 1);
    assert_eq!(quotas[0]["max_total"], 2);
    assert_eq!(quotas[0]["headroom"], 0);
    assert_eq!(quotas[1]["unit"], "bytes");
    assert_eq!(quotas[1]["max_per_call"], 24);
    assert_eq!(quotas[1]["max_total"], 40);
    assert_eq!(quotas[1]["headroom"], 0);

    // Now anchor the full log so `policy simulate` can replay held-out s2 with full truncation coverage!
    env.checkpoint_and_export(&mut gw, true);
    let anchored_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{anchored_sha}\n\
             triage s1 train-a {leaf_hex} 1 10 {from} {until} passed training\n\
             triage s2 eval-b {leaf_hex} 11 19 {from} {until} passed held-out\n"
        ),
    )
    .unwrap();

    // Simulate the zero-headroom proposal (`max_total = 40` bytes) on held-out s2:
    // - Action at index 11 (`cart.rs`, 20 bytes) -> `SameAllow` (`simulated_quota_before = [0, 0]`)
    // - Action at index 14 (`tax.rs`, 24 bytes -> `20 + 24 = 44 > 40`!) -> FIRST DIVERGENCE `NewDeny` with `QuotaExceeded`!
    // - Action at index 17 (`secrets/prod.key`, 16 bytes, carved out!) -> `NewDeny` with `ResourceDenied` and `independent_comparison = true`!
    let sim_rep = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "proposal.toml",
            "--show-paths",
        ],
    );
    let sim = &sim_rep["simulation"];
    assert_eq!(sim["first_divergence"], 14);
    assert_eq!(sim["same_allow"], 1);
    assert_eq!(sim["new_deny"], 2);
    assert_eq!(sim["new_deny_by_reason"]["QuotaExceeded"], 1);
    assert_eq!(sim["new_deny_by_reason"]["ResourceDenied"], 1);
    let decisions = sim["decisions"].as_array().unwrap();
    assert_eq!(decisions[0]["index"], 11);
    assert_eq!(decisions[0]["change"], "SameAllow");
    assert_eq!(decisions[0]["independent_comparison"], false);
    assert_eq!(decisions[1]["index"], 14);
    assert_eq!(decisions[1]["change"], "NewDeny");
    assert_eq!(decisions[1]["hypothetical_reason"], "QuotaExceeded");
    assert_eq!(
        decisions[1]["simulated_quota_before"],
        serde_json::json!([1, 20])
    );
    assert_eq!(
        decisions[1]["quota_units"],
        serde_json::json!(["operations", "bytes"])
    );
    assert_eq!(decisions[1]["independent_comparison"], false);
    assert_eq!(decisions[2]["index"], 17);
    assert_eq!(decisions[2]["change"], "NewDeny");
    assert_eq!(decisions[2]["hypothetical_reason"], "ResourceDenied");
    assert_eq!(decisions[2]["independent_comparison"], true);
}

#[test]
fn schema_v2_non_filesystem_adapter_suggest_simulate_and_unit_catalog_across_verify_and_audit() {
    let env = V2PolicyEnv::new(
        "warehouse-v2",
        ProfileId::Default,
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::HybridEd25519MlDsa65,
    );
    let dir = env.tmp.path();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let chain = mint_root_grant_v2(
        &env.root,
        &leaf.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "analytics").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 50).unwrap(),
                QuotaLimit::new(1, 500, 2000).unwrap(),
            ],
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();

    let decoded_chain = DelegationChain::decode_exact(&chain).unwrap();
    let mut gw = env.open_gateway();
    gw.register_adapter(Arc::new(MeteredQueryAdapter)).unwrap();

    let submit_q = |gw: &mut Gateway, seq: u64, path: &str, mode: u8, rows: u64| {
        let call = make_query_call(leaf.suite(), path, mode, rows);
        let sub =
            sign_typed_action(&decoded_chain, &leaf, &env.policy, seq, env.now, call).unwrap();
        gw.submit_action(&sub).unwrap()
    };

    // --- Training s1 ---
    // 1. Succeeded query `analytics/orders/daily` (`50` rows -> cost `[1, 50]`, indices 1..=3).
    assert_eq!(
        submit_q(&mut gw, 1, "analytics/orders/daily", 0, 50).outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 2. Denied probe `billing/cards` (`450` rows -> `ResourceDenied`, index 4; seq stays 2).
    assert_eq!(
        submit_q(&mut gw, 2, "billing/cards", 0, 450)
            .decision
            .reason,
        ReasonCode::ResourceDenied
    );
    // 3. `ConfirmedNoEffect` (`Failed`) probe `analytics/pii/ssn` (`400` rows -> reservation released!, indices 5..=7).
    assert_eq!(
        submit_q(&mut gw, 2, "analytics/pii/ssn", 1, 400).outcome,
        Some(ExecOutcome::Failed)
    );
    // 4. `PreconditionFailed` conflict `analytics/pii/emails` (`350` rows -> reservation released!, indices 8..=10).
    assert_eq!(
        submit_q(&mut gw, 3, "analytics/pii/emails", 2, 350).outcome,
        Some(ExecOutcome::PreconditionFailed)
    );
    // 5. Succeeded query `analytics/orders/monthly` (`70` rows -> cost `[1, 70]`, indices 11..=13).
    // Total settled in s1 = `[2 queries, 120 rows]`, `max_per_call = [1, 70]`.
    assert_eq!(
        submit_q(&mut gw, 4, "analytics/orders/monthly", 0, 70).outcome,
        Some(ExecOutcome::Succeeded)
    );

    // --- Held-out s2 ---
    // 6. Succeeded query `analytics/orders/daily` (`60` rows, indices 14..=16).
    assert_eq!(
        submit_q(&mut gw, 5, "analytics/orders/daily", 0, 60).outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 7. `ConfirmedNoEffect` (`Failed`) query `analytics/orders/daily` (`55` rows, indices 17..=19) -> MUST release its 55-row reservation in simulation!
    assert_eq!(
        submit_q(&mut gw, 6, "analytics/orders/daily", 1, 55).outcome,
        Some(ExecOutcome::Failed)
    );
    // 8. Succeeded query `analytics/orders/monthly` (`50` rows, indices 20..=22) -> `60 + 50 = 110 <= 120`! (Would fail if step 7 had not released its 55-row reservation!).
    assert_eq!(
        submit_q(&mut gw, 7, "analytics/orders/monthly", 0, 50).outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 9. Succeeded query `analytics/orders/daily` (`25` rows, indices 23..=25) -> `110 + 25 = 135 > 120` -> `QuotaExceeded`!
    assert_eq!(
        submit_q(&mut gw, 8, "analytics/orders/daily", 0, 25).outcome,
        Some(ExecOutcome::Succeeded)
    );

    env.checkpoint_and_export(&mut gw, true);

    let journal_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    let leaf_hex = to_hex(&leaf.kid());
    let from = env.now - 300;
    let until = env.now + 3600;
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             analyst s1 q-train {leaf_hex} 1 13 {from} {until} passed training\n\
             analyst s2 q-eval {leaf_hex} 14 25 {from} {until} passed held-out\n"
        ),
    )
    .unwrap();

    // Custom JSON `UnitCatalog` for `namespace_id = 2` (`(2, 0) -> "queries"`, `(2, 1) -> "rows"`).
    fs::write(
        dir.join("units.json"),
        "{\"2\": {\"0\": \"queries\", \"1\": \"rows\"}}\n",
    )
    .unwrap();
    fs::write(
        dir.join("warehouse_inventory.txt"),
        "analytics/orders/daily\n\
         analytics/orders/monthly\n\
         analytics/orders/raw_dumps/2026\n\
         analytics/pii/emails\n\
         analytics/pii/ssn\n",
    )
    .unwrap();

    let suggest_rep = run_cli_json(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "analyst",
            "--namespace",
            "2",
            "--op-bit",
            "0",
            "--inventory",
            "warehouse_inventory.txt",
            "--unit-catalog",
            "units.json",
            "--out",
            "warehouse_proposal.toml",
            "--show-paths",
        ],
    );
    let s = &suggest_rep["suggestion"];
    assert_eq!(s["namespace_id"], 2);
    assert_eq!(s["operation"], "ns2:op0");
    assert_eq!(s["candidate_scope"], "analytics/orders");
    // Synthesized carve-out `analytics/orders/raw_dumps` inside `analytics/orders`!
    assert_eq!(
        s["candidate_excludes"][0]["scope"],
        "analytics/orders/raw_dumps"
    );
    assert_eq!(s["additional_objects"], 0);
    // `Denied` (#4), `Failed` (#5), and `PreconditionFailed` (#8) were all excluded and never inflated `analytics/orders` to `analytics` or inflated `[2 queries, 120 rows]`!
    assert_eq!(s["excluded_by_log_index"]["denied"], serde_json::json!([4]));
    assert_eq!(s["excluded_by_log_index"]["failed"], serde_json::json!([5]));
    assert_eq!(
        s["excluded_by_log_index"]["precondition_failed"],
        serde_json::json!([8])
    );
    let quotas = s["candidate_quotas"].as_array().unwrap();
    assert_eq!(quotas[0]["unit"], "queries");
    assert_eq!(quotas[0]["max_per_call"], 1);
    assert_eq!(quotas[0]["max_total"], 2);
    assert_eq!(quotas[1]["unit"], "rows");
    assert_eq!(quotas[1]["max_per_call"], 70);
    assert_eq!(quotas[1]["max_total"], 120);

    // Edit `quota_slot_0_max_total` from `"2"` to `"10"` so we isolate the exact `rows` (`slot 1`) `QuotaExceeded` first divergence on held-out s2!
    // Also prove reservation release works: s2 runs `60` (`Succeeded`), then `55` (`Failed` -> released!), then `50` (`Succeeded`, `60 + 50 = 110 <= 120` -> `SameAllow`!), then `25` (`110 + 25 = 135 > 120` -> FIRST DIVERGENCE at index #23!).
    let prop_text = fs::read_to_string(dir.join("warehouse_proposal.toml")).unwrap();
    fs::write(
        dir.join("warehouse_proposal.toml"),
        prop_text.replace(
            "quota_slot_0_max_total = \"2\"",
            "quota_slot_0_max_total = \"10\"",
        ),
    )
    .unwrap();

    let sim_rep = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "warehouse_proposal.toml",
            "--unit-catalog",
            "units.json",
            "--show-paths",
        ],
    );
    let sim = &sim_rep["simulation"];
    assert_eq!(sim["first_divergence"], 23);
    assert_eq!(sim["same_allow"], 3);
    assert_eq!(sim["new_deny"], 1);
    assert_eq!(sim["new_deny_by_reason"]["QuotaExceeded"], 1);
    let decisions = sim["decisions"].as_array().unwrap();
    assert_eq!(decisions[2]["index"], 20);
    assert_eq!(decisions[2]["change"], "SameAllow");
    // Because index #17 (`Failed`, 55 rows) released its reservation, simulated usage before index #20 is `[1, 60]`, NOT `[2, 115]`!
    assert_eq!(
        decisions[2]["simulated_quota_before"],
        serde_json::json!([1, 60])
    );
    assert_eq!(decisions[3]["index"], 23);
    assert_eq!(decisions[3]["change"], "NewDeny");
    assert_eq!(decisions[3]["hypothetical_reason"], "QuotaExceeded");
    assert_eq!(
        decisions[3]["simulated_quota_before"],
        serde_json::json!([2, 110])
    );
    assert_eq!(
        decisions[3]["quota_units"],
        serde_json::json!(["queries", "rows"])
    );

    // Also verify `--unit-catalog` on `verify-receipt --json` and `audit explain --json` (and neutral fallback without `--unit-catalog`)!
    let ws_hex = to_hex(env.deployment.workspace.as_bytes());
    let vr_with_units = run_cli_json(
        dir,
        &[
            "verify-receipt",
            "--audience",
            "spec-0022",
            "--workspace",
            &ws_hex,
            "--jsonl",
            "incident/audit.jsonl",
            "--sidecar",
            "incident/sidecar.bin",
            "--trusted-history",
            "custody/history.bin",
            "--effective-intervals",
            "custody/intervals.txt",
            "--anchor",
            "custody/anchor",
            "--require-final-anchor",
            "--unit-catalog",
            "units.json",
            "--json",
        ],
    );
    assert_eq!(
        vr_with_units["quota_pools"][0]["units"],
        serde_json::json!(["queries", "rows"])
    );

    let vr_neutral = run_cli_json(
        dir,
        &[
            "verify-receipt",
            "--audience",
            "spec-0022",
            "--workspace",
            &ws_hex,
            "--jsonl",
            "incident/audit.jsonl",
            "--sidecar",
            "incident/sidecar.bin",
            "--trusted-history",
            "custody/history.bin",
            "--effective-intervals",
            "custody/intervals.txt",
            "--anchor",
            "custody/anchor",
            "--require-final-anchor",
            "--json",
        ],
    );
    assert_eq!(
        vr_neutral["quota_pools"][0]["units"],
        serde_json::json!(["slot_0", "slot_1"])
    );

    let audit_with_units = run_cli_json(
        dir,
        &[
            "audit",
            "explain",
            "incident",
            "--trust",
            "custody",
            "--unit-catalog",
            "units.json",
            "--json",
        ],
    );
    assert_eq!(
        audit_with_units["timeline"][0]["quota_units"],
        serde_json::json!(["queries", "rows"])
    );
    assert!(
        audit_with_units["timeline"][0]["summary"]
            .as_str()
            .unwrap()
            .contains("(1 queries, 50 rows)")
    );
}

#[test]
fn pure_fips_205_slh_dsa_shake_256f_pinned_vector_and_profile_stateless_hash_agility_and_negative_controls()
 {
    // 1. Pinned deterministic FIPS 205 `SLH-DSA-SHAKE-256f` vector over `T(4, RootGrant, b"capgate-0022-pinned-vector")` with `ctx = C(2)`
    //    (cross-checked byte-for-byte against OpenSSL 4.1.1 `pkeyutl -sign -pkeyopt deterministic:1`).
    let mut pinned_seed = [0u8; SLH_DSA_SHAKE_256F_SEED_LEN];
    for (i, b) in pinned_seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(19).wrapping_add(0x42);
    }
    let pinned_pk = slh_public_key_from_seed(&pinned_seed);
    assert_eq!(pinned_pk.len(), SLH_DSA_SHAKE_256F_PK_LEN);
    assert_eq!(
        to_hex(&pinned_pk),
        "0215283b4e6174879aadc0d3e6f90c1f3245586b7e91a4b7caddf00316293c4f55f05154530e634573d220db216dc6d315cc45a720680dedd2f19cc89111df2a"
    );
    let transcript = build_transcript(
        SuiteId::SlhDsaShake256f,
        DomainId::RootGrant,
        b"capgate-0022-pinned-vector",
    );
    let ctx = DomainId::RootGrant.context_bytes();
    let pinned_sig = slh_sign_pure_deterministic(&pinned_seed, &transcript, &ctx).unwrap();
    assert_eq!(pinned_sig.len(), SLH_DSA_SHAKE_256F_SIG_LEN);
    assert_eq!(
        digest(&pinned_sig),
        "9abafb15e524eaa98d55bd87fb9b1cf7d4009c6552fba658045d3f0130aa5d403dde3b1942eeef54b81b991fc239d2beb697e68868860a5b065889401131e631"
    );
    assert_eq!(
        to_hex(&pinned_sig[..32]),
        "375cc8263f74ec37f70ca469b7a6dd048c9937bda03d995f47ac47058d5bacc9"
    );
    assert_eq!(
        to_hex(&pinned_sig[49_824..]),
        "dab74818fe73a225b86492df39d91e984cd71a33743526dd30236f92a23e6fc9"
    );
    if let Some(openssl_bin) = ["/opt/homebrew/bin/openssl", "openssl"]
        .into_iter()
        .find(|bin| {
            std::process::Command::new(bin)
                .args(["list", "-signature-algorithms"])
                .output()
                .ok()
                .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("SLH-DSA-SHAKE-256f"))
        })
    {
        let vdir = TempDir::new("ossl-pin-check");
        // PKCS#8 DER prefix for SLH-DSA-SHAKE-256f (OID 2.16.840.1.101.3.4.3.31) + 128-byte raw SK.
        let mut sk_der =
            capgate_protocol::parse_lower_hex("308193020100300b060960864801650304031f048180")
                .unwrap();
        sk_der.extend_from_slice(&capgate_crypto::slh_dsa::slh_secret_key_from_seed(
            &pinned_seed,
        ));
        let sk_p = vdir.path().join("sk.der");
        let msg_p = vdir.path().join("msg.bin");
        let sig_p = vdir.path().join("sig.bin");
        fs::write(&sk_p, &sk_der).unwrap();
        fs::write(&msg_p, &transcript).unwrap();
        let hex_ctx = format!("hexcontext-string:{}", to_hex(&ctx));
        assert!(
            std::process::Command::new(openssl_bin)
                .args(["pkeyutl", "-sign", "-keyform", "DER", "-inkey"])
                .arg(&sk_p)
                .arg("-in")
                .arg(&msg_p)
                .arg("-out")
                .arg(&sig_p)
                .args(["-pkeyopt", &hex_ctx, "-pkeyopt", "deterministic:1"])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(fs::read(&sig_p).unwrap(), pinned_sig);
    }
    slh_verify_pure(&pinned_pk, &transcript, &ctx, &pinned_sig).unwrap();
    // Determinism check: identical seed + transcript + context produces byte-for-byte identical signature.
    assert_eq!(
        pinned_sig,
        slh_sign_pure_deterministic(&pinned_seed, &transcript, &ctx).unwrap()
    );
    // Reject >255-byte context string (FIPS 205 pure domain boundary).
    assert!(slh_sign_pure_deterministic(&pinned_seed, &transcript, &[0xaa; 256]).is_err());

    // 2. End-to-end `ProfileId::StatelessHash = 4` workflow via CLI + live gateway + offline `verify-receipt`!
    // Use `SlhDsaShake256f (4)` Root AND `SlhDsaShake256f (4)` Gateway ReceiptSigner, delegating downward to:
    // - Branch A: 8-hop chain `4 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1` (`HybridEd25519MlDsa65` leaf)!
    // - Branch B: 2-hop chain `4 -> 2` (`Cnsa2MlDsa87` leaf)!
    // - Branch C: 2-hop chain `4 -> ThresholdV1(2-of-2 over {1, 2}) -> 1`!
    let env = V2PolicyEnv::new(
        "stateless-hash",
        ProfileId::StatelessHash,
        SuiteId::SlhDsaShake256f,
        SuiteId::SlhDsaShake256f,
    );
    let dir = env.tmp.path();
    fs::create_dir_all(env.ws_dir.join("archive")).unwrap();
    fs::write(env.ws_dir.join("archive/record.txt"), "pq-stateless-ok").unwrap();

    // Verify CLI `keygen --suite slh-dsa` round-trips cleanly.
    run_cli(
        dir,
        &[
            "keygen",
            "--suite",
            "slh-dsa",
            "--out-key",
            "cli_slh.key",
            "--out-pub",
            "cli_slh.pub",
        ],
    )
    .status
    .success()
    .then_some(())
    .expect("cli slh-dsa keygen");
    assert_eq!(
        load_secret_key(&dir.join("cli_slh.key")).unwrap().suite(),
        SuiteId::SlhDsaShake256f
    );

    // Branch A: 8-hop `4 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1 -> 1` chain!
    let hop_keys: Vec<KeyPair> = (0..8)
        .map(|_| KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap())
        .collect();
    let mut chain_8 = mint_root_grant(
        &env.root,
        &hop_keys[0].public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    for idx in 0..7 {
        let is_last = idx == 6;
        chain_8 = attenuate_grant(
            &hop_keys[idx],
            &chain_8,
            &hop_keys[idx + 1].public_key(),
            GrantParams {
                scope: if is_last {
                    ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap()
                } else {
                    ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap()
                },
                mask: if is_last { 0x01 } else { 0x03 },
                can_delegate: !is_last,
                not_before: env.now - 40 + (idx as u64),
                exp: env.now + 900 - (idx as u64) * 10,
            },
        )
        .unwrap();
    }
    assert!(chain_8.len() < MAX_CHAIN_BYTES);
    let leaf_8 = &hop_keys[7];

    // Branch B: `4 -> 2` (`SlhDsaShake256f` Root -> `Cnsa2MlDsa87` leaf)!
    let cnsa_leaf = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let chain_4_to_2 = mint_root_grant(
        &env.root,
        &cnsa_leaf.public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();

    // Branch C: `4 -> ThresholdV1(2-of-2 over {1, 2}) -> 1`!
    let q_m1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let q_m2 = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let q_pub = build_threshold_public_key(2, vec![q_m1.public_key(), q_m2.public_key()]).unwrap();
    let q_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_to_q = mint_root_grant(
        &env.root,
        &q_pub,
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let q_intent = capgate_sdk::prepare_threshold_attenuation(
        &q_pub,
        &root_to_q,
        &q_leaf.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 40,
            exp: env.now + 800,
        },
    )
    .unwrap();
    let s1 = sign_threshold_intent_share(&q_intent, &q_m1).unwrap();
    let s2 = sign_threshold_intent_share(&q_intent, &q_m2).unwrap();
    let chain_4_to_5_to_1 = assemble_threshold_intent(&q_intent, &[s1, s2]).unwrap();

    let mut gw = env.open_gateway();
    let read_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
        None,
    )
    .unwrap();

    let decoded_chain_8 = DelegationChain::decode_exact(&chain_8).unwrap();
    let sub_8 = sign_typed_action(
        &decoded_chain_8,
        leaf_8,
        &env.policy,
        1,
        env.now,
        read_call.clone(),
    )
    .unwrap();
    // Verify Stage 2 `EvaluateRawChainV2` obligations also round-trip on the 8-hop `4 -> 1 -> ... -> 1` chain!
    let epoch = ValidatedEpoch::validate(
        env.policy.clone(),
        TrustBundle::decode_exact(&fs::read(dir.join("trust.bin")).unwrap()).unwrap(),
    )
    .unwrap();
    let stage2_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x77; 32],
        policy_bytes: env.policy.to_bytes(),
        anchor: env.root.public_key(),
        now: env.now,
        leaf_seq: 0,
        revoked: false,
        req_cost: [0; 2],
        hop_quota_used: [[0; 2]; 8],
        submission_bytes: sub_8.clone(),
    })
    .unwrap()
    .encode_envelope()
    .unwrap();
    let obligations = derive_stage2_obligations(&stage2_env).unwrap();
    let verified_s2 = verify_stage2_obligations(&stage2_env, &obligations, &epoch).unwrap();
    assert_eq!(verified_s2.decision().decision, DecisionKind::Allow);

    for (chain_bytes, leaf_kp) in [
        (&chain_8, leaf_8),
        (&chain_4_to_2, &cnsa_leaf),
        (&chain_4_to_5_to_1, &q_leaf),
    ] {
        let dec = DelegationChain::decode_exact(chain_bytes).unwrap();
        let issued_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let sub = sign_typed_action(&dec, leaf_kp, &env.policy, 1, issued_now, read_call.clone())
            .unwrap();
        let res = gw.submit_action(&sub).unwrap();
        assert_eq!(res.decision.decision, DecisionKind::Allow);
        assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
        assert_eq!(res.output.as_deref(), Some(b"pq-stateless-ok".as_slice()));
    }
    env.checkpoint_and_export(&mut gw, true);

    // Offline `ReceiptBundle::verify` + CLI `verify-receipt --require-final-anchor` over `SlhDsaShake256f` records!
    let report = ReceiptBundle {
        jsonl: &env.incident_dir.join("audit.jsonl"),
        sidecar: &env.incident_dir.join("sidecar.bin"),
        trusted_history: &env.custody_dir.join("history.bin"),
        effective_intervals: &env.custody_dir.join("intervals.txt"),
        anchor: Some(&env.custody_dir.join("anchor")),
    }
    .verify(
        &env.deployment,
        VerificationRequirements {
            strict_verdict: false,
            require_anchor: true,
            require_final_anchor: true,
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 3);
    assert_eq!(report.succeeded_count, 3);
    assert!(report.anchored && report.unanchored_suffix_records == 0);

    // --- Negative Control A: `SuiteId = 4` rejected under `ProfileId` `1`, `2`, and `3`! ---
    for rejected_profile in [
        ProfileId::Default,
        ProfileId::Cnsa2,
        ProfileId::Ed25519Compat,
    ] {
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: env.root.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: env.gw_kp.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let tb = TrustBundle { epoch: 1, entries };
        let pol = PolicyRecord {
            deployment: env.deployment.clone(),
            epoch: 1,
            profile: rejected_profile,
            mode: EnforcementMode::Cooperative,
            ttl_limit: 3600,
            skew: 30,
            schema: SCHEMA_VERSION_V2,
            trust_digest: trust_digest(rejected_profile.commitment_suite(), &tb),
        };
        assert!(matches!(
            ValidatedEpoch::validate(pol, tb),
            Err(CryptoError::SuiteRejectedByProfile(
                SuiteId::SlhDsaShake256f
            ))
        ));
    }

    // Also verify CLI `provision` rejects `--profile default` with an `slh-dsa` root key!
    save_public_key(&dir.join("slh_root.pub"), &env.root.public_key()).unwrap();
    save_public_key(&dir.join("slh_gw.pub"), &env.gw_kp.public_key()).unwrap();
    let ws_hex = to_hex(env.deployment.workspace.as_bytes());
    let err_txt = run_cli_err(
        dir,
        &[
            "provision",
            "--audience",
            "spec-0022",
            "--workspace",
            &ws_hex,
            "--profile",
            "default",
            "--mode",
            "cooperative",
            "--epoch",
            "1",
            "--root-pub",
            "slh_root.pub",
            "--gateway-pub",
            "slh_gw.pub",
            "--valid-from",
            &(env.now - 60).to_string(),
            "--valid-until",
            &(env.now + 600).to_string(),
            "--state",
            "bad_default.sqlite",
            "--workspace-dir",
            "ws",
        ],
    );
    assert!(err_txt.contains("SlhDsaShake256f"));

    // --- Negative Control B: Upward edges `(1 -> 4)`, `(2 -> 4)`, and `(5 -> 4)` rejected under `StatelessHash`! ---
    let slh_child = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    for upward_root_suite in [SuiteId::HybridEd25519MlDsa65, SuiteId::Cnsa2MlDsa87] {
        let up_root = KeyPair::generate(upward_root_suite).unwrap();
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: up_root.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: env.gw_kp.public_key(),
                valid_from: env.now - 100,
                valid_until: env.now + 1000,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let tb = TrustBundle { epoch: 1, entries };
        let pol = PolicyRecord {
            deployment: env.deployment.clone(),
            epoch: 1,
            profile: ProfileId::StatelessHash,
            mode: EnforcementMode::Cooperative,
            ttl_limit: 3600,
            skew: 30,
            schema: SCHEMA_VERSION_V2,
            trust_digest: trust_digest(ProfileId::StatelessHash.commitment_suite(), &tb),
        };
        let up_epoch = ValidatedEpoch::validate(pol, tb).unwrap();
        let up_chain_raw = mint_root_grant(
            &up_root,
            &slh_child.public_key(),
            env.deployment.clone(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: env.now - 50,
                exp: env.now + 500,
            },
        )
        .unwrap();
        let decoded_up = capgate_protocol::DelegationChain::decode_exact(&up_chain_raw).unwrap();
        assert!(matches!(
            verify_chain(&decoded_up, &up_epoch, env.now),
            Err(CryptoError::EdgeRejectedByProfile {
                parent,
                child: SuiteId::SlhDsaShake256f
            }) if parent == upward_root_suite
        ));
    }

    // `(5 -> 4)` upward edge from `ThresholdV1` over `{1, 2}` to `SlhDsaShake256f (4)` must also fail closed!
    let mut q_entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: q_pub.clone(),
            valid_from: env.now - 100,
            valid_until: env.now + 1000,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: env.gw_kp.public_key(),
            valid_from: env.now - 100,
            valid_until: env.now + 1000,
            revoked_at: 0,
        },
    ];
    q_entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
    let q_tb = TrustBundle {
        epoch: 1,
        entries: q_entries,
    };
    let q_pol = PolicyRecord {
        deployment: env.deployment.clone(),
        epoch: 1,
        profile: ProfileId::StatelessHash,
        mode: EnforcementMode::Cooperative,
        ttl_limit: 3600,
        skew: 30,
        schema: SCHEMA_VERSION_V2,
        trust_digest: trust_digest(ProfileId::StatelessHash.commitment_suite(), &q_tb),
    };
    let q_epoch = ValidatedEpoch::validate(q_pol, q_tb).unwrap();
    let up_5_to_4_intent = prepare_threshold_root_grant(
        &q_pub,
        &slh_child.public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 50,
            exp: env.now + 500,
        },
    )
    .unwrap();
    let up_s1 = sign_threshold_intent_share(&up_5_to_4_intent, &q_m1).unwrap();
    let up_s2 = sign_threshold_intent_share(&up_5_to_4_intent, &q_m2).unwrap();
    let up_5_to_4_raw = assemble_threshold_intent(&up_5_to_4_intent, &[up_s1, up_s2]).unwrap();
    let decoded_5_to_4 = capgate_protocol::DelegationChain::decode_exact(&up_5_to_4_raw).unwrap();
    assert!(matches!(
        verify_chain(&decoded_5_to_4, &q_epoch, env.now),
        Err(CryptoError::EdgeRejectedByProfile {
            parent: SuiteId::ThresholdV1,
            child: SuiteId::SlhDsaShake256f,
        })
    ));

    // --- Negative Control C: `SuiteId = 4` forbidden as a member inside `ThresholdV1`! ---
    assert!(
        capgate_protocol::ThresholdPublicKeyPayload::new(1, vec![env.root.public_key()]).is_err()
    );
    assert!(assemble_threshold_public_key(1, vec![env.root.public_key()]).is_err());
    assert!(
        capgate_protocol::ThresholdSignaturePayload::new(
            0x01,
            vec![(SuiteId::SlhDsaShake256f, pinned_sig)]
        )
        .is_err()
    );
    let cli_thresh_err = run_cli_err(
        dir,
        &[
            "threshold-key",
            "--threshold",
            "1",
            "--member",
            "slh_root.pub",
            "--out",
            "bad_thresh.pub",
        ],
    );
    assert!(cli_thresh_err.contains("suites 1..=3"));

    // --- Negative Control D: 3-hop `(4 -> 4 -> 4)` chain exceeds `MAX_CHAIN_BYTES` (`131,072` B) and fails closed! ---
    let slh_hop1 = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    let slh_hop2 = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    let slh_hop3 = KeyPair::generate(SuiteId::SlhDsaShake256f).unwrap();
    let chain_4_1 = mint_root_grant(
        &env.root,
        &slh_hop1.public_key(),
        env.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let chain_4_2 = attenuate_grant(
        &slh_hop1,
        &chain_4_1,
        &slh_hop2.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 40,
            exp: env.now + 900,
        },
    )
    .unwrap();
    assert!(chain_4_2.len() < MAX_CHAIN_BYTES);
    let oversize_res = attenuate_grant(
        &slh_hop2,
        &chain_4_2,
        &slh_hop3.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 800,
        },
    );
    assert!(matches!(
        oversize_res,
        Err(SdkError::Protocol(ProtocolError::LengthOutOfBounds {
            field: "chain",
            len,
        })) if len > MAX_CHAIN_BYTES
    ));

    // --- Stage 2 `MAX_STAGE2_SUBMISSION_BYTES` (`247,496` B) & `MAX_RECORD_BYTES` (`262,144` B) budget check! ---
    // A valid 2-hop `(4 -> 2)` chain (`49,856`-byte root sig + `2,592`-byte ML-DSA-87 child PK + `49,856`-byte hop1 sig
    // + `64`-byte SLH-DSA leaf PK ≈ `103.5` KB `<= MAX_CHAIN_BYTES = 131,072` B) + `63.5` KB `write_file` (`<= MAX_CALL_BYTES = 65,536` B)
    // + Suite-4 leaf `ActionPoP` (`49,856` B) = `~217` KB total submission (`> 201,755` B old Stage 2 bound!):
    // 1) Fits cleanly inside `EvaluateRawChainV2` (`<= MAX_STAGE2_SUBMISSION_BYTES` & `<= MAX_PAYLOAD_BYTES`).
    // 2) When submitted to a gateway whose `ReceiptSigner` is ALSO `SlhDsaShake256f` (`+ 49,856` B record signature + `6,236` B `EvaluateActionV2` > `262,144` B `MAX_RECORD_BYTES`),
    //    `sign_log_record` fails closed with `ProtocolError::LengthOutOfBounds { field: "record", .. }` PRIOR to commit, leaving SQLite `log_records` untouched!
    let cnsa_hop1 = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let chain_4_to_2_write = mint_root_grant_v2(
        &env.root,
        &cnsa_hop1.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            excludes: Vec::new(),
            quotas: vec![QuotaLimit::new(0, 10, 100).unwrap()],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let chain_4_2_1_write = attenuate_grant_v2(
        &cnsa_hop1,
        &chain_4_to_2_write,
        &hop_keys[0].public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            excludes: Vec::new(),
            quotas: vec![QuotaLimit::new(0, 10, 100).unwrap()],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 40,
            exp: env.now + 900,
        },
    )
    .unwrap();
    let _ = chain_4_2_1_write;
    // Build a 2-hop `(4 -> 4)` v2 chain with 4 canonical excludes (~102 KB) + Suite-4 leaf (`49,856` B) + `63.5` KB `write_file`!
    let chain_4_1_write = mint_root_grant_v2(
        &env.root,
        &slh_hop1.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "archive").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex1").unwrap(),
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex2").unwrap(),
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex3").unwrap(),
                ResourceScope::parse_fs(MatchMode::Exact, "archive/ex4").unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100_000, 200_000).unwrap(),
            ],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 50,
            exp: env.now + 1000,
        },
    )
    .unwrap();
    let chain_2_slh_write = attenuate_grant_v2(
        &slh_hop1,
        &chain_4_1_write,
        &slh_hop2.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100_000, 200_000).unwrap(),
            ],
            mask: 0x07,
            can_delegate: false,
            not_before: env.now - 40,
            exp: env.now + 900,
        },
    )
    .unwrap();
    let dec_2_slh = DelegationChain::decode_exact(&chain_2_slh_write).unwrap();
    let big_body = "x".repeat(65_000);
    let big_write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "archive/record.txt").unwrap(),
        Some(big_body),
    )
    .unwrap();
    let now_fresh = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let big_sub = sign_typed_action(
        &dec_2_slh,
        &slh_hop2,
        &env.policy,
        1,
        now_fresh,
        big_write_call,
    )
    .unwrap();
    assert!(big_sub.len() > 215_000);

    // Stage 2 `EvaluateRawChainV2` accepts and verifies the ~217 KB `(4 -> 4)` + Suite-4 leaf submission!
    let big_s2_env = EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x88; 32],
        policy_bytes: env.policy.to_bytes(),
        anchor: env.root.public_key(),
        now: now_fresh,
        leaf_seq: 0,
        revoked: false,
        req_cost: [1, 65_000],
        hop_quota_used: [[0; 2]; 8],
        submission_bytes: big_sub.clone(),
    })
    .unwrap()
    .encode_envelope()
    .unwrap();
    let big_obls = derive_stage2_obligations(&big_s2_env).unwrap();
    let big_s2_out = verify_stage2_obligations(&big_s2_env, &big_obls, &epoch).unwrap();
    assert_eq!(big_s2_out.decision().decision, DecisionKind::Allow);

    // Submitting `big_sub` to `gw` (whose `ReceiptSigner` adds another 49,856 B signature -> > 262,144 B `MAX_RECORD_BYTES`)
    // MUST fail closed BEFORE commit without mutating `log_records` or `archive/record.txt`!
    let records_before = gw.store().load_log_records().unwrap().len();
    let over_rec_err = gw.submit_action(&big_sub).unwrap_err();
    assert!(
        matches!(
            over_rec_err,
            RuntimeError::Crypto(CryptoError::Protocol(ProtocolError::LengthOutOfBounds {
                field: "record",
                len,
            })) if len > capgate_protocol::MAX_RECORD_BYTES
        ),
        "unexpected error: {over_rec_err:?}"
    );
    assert_eq!(gw.store().load_log_records().unwrap().len(), records_before);
    assert_eq!(
        fs::read_to_string(env.ws_dir.join("archive/record.txt")).unwrap(),
        "pq-stateless-ok"
    );

    let _ = verify_domain;
}

#[test]
fn round_one_audit_within_grant_validation_format3_zero_excludes_per_session_quotas_and_suffix_boundaries()
 {
    let env = V2PolicyEnv::new(
        "r1-audit",
        ProfileId::Ed25519Compat,
        SuiteId::Ed25519Compat,
        SuiteId::Ed25519Compat,
    );
    let dir = env.tmp.path();
    let issuer = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();

    for (rel, content) in [
        ("services/checkout/a.rs", "aaaaaaaaaa"),
        ("services/checkout/b.rs", "bbbbbbbbbb"),
        ("services/checkout/secrets/k.pem", "SECRET_PEM"),
    ] {
        let p = env.ws_dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    // 2-hop chain where hop 0 (`services`, quota `0:10:100`, `1:200:500`, no excludes) delegates to
    // hop 1 leaf (`services/checkout`, exclude `services/checkout/secrets`, quota `0:10:100`, `1:100:200`).
    let hop0_chain = mint_root_grant_v2(
        &env.root,
        &issuer.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 200, 500).unwrap(),
            ],
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let leaf_chain_raw = attenuate_grant_v2(
        &issuer,
        &hop0_chain,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout/secrets")
                    .unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100, 200).unwrap(),
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let leaf_chain = DelegationChain::decode_exact(&leaf_chain_raw).unwrap();

    let mut gw = env.open_gateway();
    let mk_slice = |seq: u64, path: &str, max_bytes: u32| {
        let call = TypedToolCall::new_read_slice(
            ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
            capgate_protocol::ReadSlice::new(0, max_bytes).unwrap(),
        )
        .unwrap();
        sign_typed_action(&leaf_chain, &leaf, &env.policy, seq, env.now, call).unwrap()
    };

    // --- Two training sessions (`s1_a` and `s1_b`) sharing the SAME standing 2-hop grant! ---
    // `s1_a`: reads `a.rs` (`25` B) and `b.rs` (`15` B) -> `40` B settled in `s1_a` (indices 1..=6).
    assert_eq!(
        gw.submit_action(&mk_slice(1, "services/checkout/a.rs", 25))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        gw.submit_action(&mk_slice(2, "services/checkout/b.rs", 15))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // `s1_b`: reads `a.rs` (`30` B) and `b.rs` (`20` B) -> `50` B settled in `s1_b` (indices 7..=12).
    // `max_per_session` MUST be `[2 ops, 50 bytes]` (NOT `4 ops, 90 bytes` summed across sessions!).
    assert_eq!(
        gw.submit_action(&mk_slice(3, "services/checkout/a.rs", 30))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        gw.submit_action(&mk_slice(4, "services/checkout/b.rs", 20))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // --- Two held-out sessions (`s2_a` and `s2_b`) sharing the SAME standing 2-hop grant! ---
    // `s2_a`:
    //   - reads `a.rs` (`30` B, indices 13..=15),
    //   - `ResourceDenied` probe on `secrets/k.pem` (`10` B, index 16; seq stays 6!),
    //   - follow-up read `b.rs` (`10` B, indices 17..=19).
    assert_eq!(
        gw.submit_action(&mk_slice(5, "services/checkout/a.rs", 30))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        gw.submit_action(&mk_slice(6, "services/checkout/secrets/k.pem", 10))
            .unwrap()
            .decision
            .reason,
        ReasonCode::ResourceDenied
    );
    assert_eq!(
        gw.submit_action(&mk_slice(6, "services/checkout/b.rs", 10))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // `s2_b`: reads `b.rs` (`45` B, indices 20..=22). Under `max_total = 50` B per session:
    // - `s2_b` MUST start with fresh session quota `[0, 0]` (`45 <= 50` -> `SameAllow`, NOT poisoned by `s2_a`'s `40` B -> `85 > 50`!).
    assert_eq!(
        gw.submit_action(&mk_slice(7, "services/checkout/b.rs", 45))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // Checkpoint anchor at #23, then append unanchored suffix read at 24..=26!
    env.checkpoint_and_export(&mut gw, true);
    assert_eq!(
        gw.submit_action(&mk_slice(8, "services/checkout/a.rs", 10))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    env.checkpoint_and_export(&mut gw, false);

    let journal_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    let leaf_hex = to_hex(&leaf.kid());
    let (from, until) = (env.now - 300, env.now + 3600);
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             triage s1a v1 {leaf_hex} 1 6 {from} {until} passed training\n\
             triage s1b v2 {leaf_hex} 7 12 {from} {until} passed training\n\
             triage s2a v3 {leaf_hex} 13 19 {from} {until} passed held-out\n\
             triage s2b v4 {leaf_hex} 20 22 {from} {until} passed held-out\n\
             triage s3u v5 {leaf_hex} 24 26 {from} {until} passed training\n"
        ),
    )
    .unwrap();

    // 1. Missing `--allow-unanchored-suffix` MUST fail closed EVEN when `--quotas` or `--namespace 1` is passed!
    let missing_flag_err = run_cli_err(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--namespace",
            "1",
            "--quotas",
            "--out",
            "should_not_exist.toml",
        ],
    );
    assert!(missing_flag_err.contains("final anchor required"));
    assert!(!dir.join("should_not_exist.toml").exists());

    // 2. With `--allow-unanchored-suffix`:
    //    - `s3u` (24..=26) is omitted from `selection` and `training_tasks` (`training_tasks == 2`, NOT `3`!), while index 24 appears in `excluded_by_log_index.unanchored`!
    //    - `max_total` is `max_per_session` = `[2 operations, 50 bytes]` (NOT `4, 90`)!
    let sug = run_cli_json(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--quotas",
            "--allow-unanchored-suffix",
            "--out",
            "p_r1.toml",
            "--show-paths",
        ],
    );
    assert_eq!(sug["partition"]["training_tasks"], 2);
    assert_eq!(sug["selection"].as_array().unwrap().len(), 2);
    assert_eq!(
        sug["suggestion"]["excluded_by_log_index"]["unanchored"],
        serde_json::json!([24])
    );
    let sq = sug["suggestion"]["candidate_quotas"].as_array().unwrap();
    assert_eq!(sq[0]["max_total"], 2);
    assert_eq!(sq[1]["max_per_call"], 30);
    assert_eq!(sq[1]["max_total"], 50);

    // 3. Task straddling `anchored_head` (`20..=26` across anchor #23) MUST fail closed even with `--allow-unanchored-suffix`!
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             triage s1a v1 {leaf_hex} 1 6 {from} {until} passed training\n\
             triage s1b v2 {leaf_hex} 7 26 {from} {until} passed training\n"
        ),
    )
    .unwrap();
    let straddle_err = run_cli_err(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--quotas",
            "--allow-unanchored-suffix",
            "--out",
            "straddle.toml",
        ],
    );
    assert!(straddle_err.contains("straddles checkpoint anchor boundary"));

    // 4. `--within-grant` negative controls:
    //    (a) Wrong-deployment `--within-grant` chain MUST fail closed!
    let wrong_dep_chain = mint_root_grant_v2(
        &env.root,
        &leaf.public_key(),
        Deployment {
            audience: CanonicalName::parse("other-deployment").unwrap(),
            workspace: env.deployment.workspace,
        },
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100, 200).unwrap(),
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    fs::write(dir.join("wrong_dep.cap"), &wrong_dep_chain).unwrap();

    //    (b) Non-monotonic multi-hop `--within-grant` chain (child widens parent's quota `1:20:40` -> `1:100:200`) MUST fail closed!
    let tight_parent_raw = mint_root_grant_v2(
        &env.root,
        &issuer.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 20, 40).unwrap(),
            ],
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let tight_parent_dec = DelegationChain::decode_exact(&tight_parent_raw).unwrap();
    let p_hop = &tight_parent_dec.hops()[0];
    let prev_dig = capgate_crypto::digest_slot(
        SuiteId::Ed25519Compat,
        DomainId::HopDigest,
        p_hop.raw_signed(),
    )
    .into_bytes();
    let widened_child_body = capgate_protocol::HopBody {
        chain_id: p_hop.body().chain_id,
        index: 1,
        revocation_id: ObjectId::from_bytes([0x99; 16]).unwrap(),
        parent_kid: issuer.kid(),
        parent_suite: SuiteId::Ed25519Compat,
        child: leaf.public_key(),
        deployment: env.deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout").unwrap(),
        mask: 0x03,
        can_delegate: false,
        not_before: env.now - 50,
        exp: env.now + 1700,
        previous: prev_dig,
    };
    let widened_ext = capgate_protocol::HopV2Ext::new(
        &widened_child_body.scope,
        NAMESPACE_FILESYSTEM,
        Vec::new(),
        vec![
            QuotaLimit::new(0, 10, 100).unwrap(),
            QuotaLimit::new(1, 100, 200).unwrap(), // widens parent's `20:40`!
        ],
    )
    .unwrap();
    let widened_body_bytes = widened_child_body.to_v2_bytes(&widened_ext).unwrap();
    let widened_sig = issuer
        .sign_domain(DomainId::DelegationHop, &widened_body_bytes)
        .unwrap();
    let widened_signed_hop = capgate_protocol::SignedObject {
        body: widened_body_bytes,
        signature: widened_sig,
    }
    .to_bytes();
    let non_monotonic_chain =
        DelegationChain::encode_from_signed(&[p_hop.raw_signed().to_vec(), widened_signed_hop])
            .unwrap();
    fs::write(dir.join("non_monotonic.cap"), &non_monotonic_chain).unwrap();

    // Anchor full log so we test `--within-grant` and `simulate` cleanly.
    env.checkpoint_and_export(&mut gw, true);
    let full_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{full_sha}\n\
             triage s1a v1 {leaf_hex} 1 6 {from} {until} passed training\n\
             triage s1b v2 {leaf_hex} 7 12 {from} {until} passed training\n\
             triage s2a v3 {leaf_hex} 13 19 {from} {until} passed held-out\n\
             triage s2b v4 {leaf_hex} 20 22 {from} {until} passed held-out\n"
        ),
    )
    .unwrap();

    for bad_cap in ["wrong_dep.cap", "non_monotonic.cap"] {
        let err = run_cli_err(
            dir,
            &[
                "policy",
                "suggest",
                "--evidence",
                "incident",
                "--trust",
                "custody",
                "--subject",
                "triage",
                "--within-grant",
                bad_cap,
                "--out",
                "bad_within.toml",
            ],
        );
        assert!(err.contains("exceeds issuer authority"), "{bad_cap}: {err}");
    }

    // 5. Simulate on held-out `s2a` + `s2b`:
    //    Raise `quota_slot_1_max_per_call` from `"30"` to `"50"` (`max_total` remains `"50"` B per session!):
    //    (i) With `exclude_count = "1"` keeping `secrets`, `max_total = 50` B per session:
    //        `s2a` (`30` B allow + `secrets/k.pem` deny + `10` B allow = `40 <= 50`) and
    //        `s2b` (`45` B allow, fresh session quota `[0, 0]`, `45 <= 50`!)
    //        -> `0` divergences (`same_allow = 3`, `same_deny = 1`), proving `s2a`'s `40` B did NOT leak into `s2b` (`40 + 45 = 85 > 50`)!
    let orig_toml = fs::read_to_string(dir.join("p_r1.toml")).unwrap().replace(
        "quota_slot_1_max_per_call = \"30\"",
        "quota_slot_1_max_per_call = \"50\"",
    );
    fs::write(dir.join("p_r1.toml"), &orig_toml).unwrap();
    let sim_isolated = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "p_r1.toml",
            "--show-paths",
        ],
    );
    assert!(sim_isolated["simulation"]["first_divergence"].is_null());
    assert_eq!(sim_isolated["simulation"]["same_allow"], 3);
    assert_eq!(sim_isolated["simulation"]["same_deny"], 1);
    assert_eq!(
        sim_isolated["simulation"]["decisions"][2]["simulated_quota_before"],
        serde_json::json!([1, 30])
    );
    assert_eq!(
        sim_isolated["simulation"]["decisions"][3]["simulated_quota_before"],
        serde_json::json!([0, 0])
    );

    //    (ii) Edit `p_r1.toml` to remove leaf exclude (`exclude_count = "0"`) AND set `quota_slot_0_max_total = "10"`,
    //         `quota_slot_1_max_total = "45"` (`p_widened_tight.toml`):
    //        In `s2a`:
    //        - Index #13 (`a.rs`, `30` B) -> `SameAllow` (reserves `[1, 30]`).
    //        - Index #16 (`secrets/k.pem`, `10` B, originally `ResourceDenied`!):
    //          - Because `exclude_count = "0"` replaces old leaf exclude (and hop 0 has no exclude!),
    //            `30 + 10 = 40 <= 45` becomes `Change::NewAllow` (`expands_leaf_authority = true`) AND reserves `[1, 10]`!
    //        - Index #17 (`b.rs`, `10` B, originally `Succeeded`!):
    //          - Sees `simulated_quota_before == [2, 40]` (proving `NewAllow` reserved `[1, 10]`!) and
    //            `40 + 10 = 50 > 45` becomes `Change::NewDeny` (`QuotaExceeded`)!
    let widened_toml = orig_toml
        .replace(
            "exclude_count = \"1\"\nexclude_0_match = \"prefix\"\nexclude_0_scope = \"services/checkout/secrets\"\n",
            "exclude_count = \"0\"\n",
        )
        .replace("quota_slot_0_max_total = \"2\"", "quota_slot_0_max_total = \"10\"")
        .replace("quota_slot_1_max_per_call = \"50\"", "quota_slot_1_max_per_call = \"45\"")
        .replace("quota_slot_1_max_total = \"50\"", "quota_slot_1_max_total = \"45\"");
    fs::write(dir.join("p_widened.toml"), &widened_toml).unwrap();
    let sim_widened = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "p_widened.toml",
            "--show-paths",
        ],
    );
    assert_eq!(sim_widened["simulation"]["expands_leaf_authority"], true);
    assert_eq!(sim_widened["simulation"]["new_allow"], 1);
    assert_eq!(sim_widened["simulation"]["new_deny"], 1);
    assert_eq!(sim_widened["simulation"]["first_divergence"], 16);
    assert_eq!(
        sim_widened["simulation"]["decisions"][1]["change"],
        "NewAllow"
    );
    assert_eq!(
        sim_widened["simulation"]["decisions"][2]["simulated_quota_before"],
        serde_json::json!([2, 40])
    );
    assert_eq!(
        sim_widened["simulation"]["decisions"][2]["change"],
        "NewDeny"
    );
    assert_eq!(
        sim_widened["simulation"]["decisions"][2]["hypothetical_reason"],
        "QuotaExceeded"
    );
}
