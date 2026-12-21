use capgate_crypto::{KeyPair, ValidatedEpoch, random_object_id, trust_digest};
use capgate_protocol::{
    CanonicalName, DelegationChain, Deployment, DomainId, EnforcementMode, ExecOutcome, HopBody,
    HopV2Ext, MAX_QUOTA_SLOTS, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord, ProfileId,
    QuotaLimit, ReadSlice, ResourceScope, SCHEMA_VERSION_V2, SignedObject, SuiteId, TrustBundle,
    TrustEntry, TrustRole, TypedToolCall, to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AnchoredClock, EvaluatorBackend, Gateway, HostContainmentCapabilities,
    ResourceAdapter, RuntimeError, StateStore, WorkspaceExecutor,
    local_session::{
        FrozenCandidateManifest, NAMESPACE_LOCAL_WORKSPACE_REVISION, WorkspaceTreeSnapshot,
        derive_local_workspace_revision_cost, verify_session_mode_preflight,
    },
};
use capgate_sdk::{
    CustodyEpochInput, EnclaveBundleInput, GrantV2Params, MergeVerificationError, MissionAuthority,
    ReceiptBundle, SdkError, VerificationRequirements, build_adapter_call_v2, init_custody_dir,
    mint_root_grant_v2, save_public_key, save_secret_key, sign_revoke_submission,
    sign_typed_action, verify_and_merge_enclaves,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nonce = to_hex(random_object_id().unwrap().as_bytes());
        let p = std::env::temp_dir().join(format!("cg-0023-{prefix}-{nonce}"));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        unlock_all(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn unlock_all(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(m) = fs::symlink_metadata(p) else {
        return;
    };
    if m.file_type().is_symlink() || !m.is_dir() {
        return;
    }
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    if let Ok(rd) = fs::read_dir(p) {
        for item in rd.flatten() {
            unlock_all(&item.path());
        }
    }
}

fn capgate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

fn run_cli_with_env(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(capgate_bin());
    cmd.args(args).current_dir(cwd);
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn capgate")
}

fn run_cli_json(cwd: &Path, args: &[&str]) -> Value {
    let out = run_cli_with_env(cwd, args, &[]);
    assert!(
        out.status.success(),
        "capgate {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON output")
}

fn run_cli_err(cwd: &Path, args: &[&str]) -> String {
    let out = run_cli_with_env(cwd, args, &[]);
    assert!(
        !out.status.success(),
        "expected capgate {args:?} to fail closed, but it succeeded:\nstdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn build_epoch(
    deployment: Deployment,
    epoch_num: u64,
    profile: ProfileId,
    mode: EnforcementMode,
    root_pub: capgate_protocol::EncodedKey,
    gw_pub: capgate_protocol::EncodedKey,
    (valid_from, valid_until): (u64, u64),
) -> ValidatedEpoch {
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root_pub,
            valid_from,
            valid_until,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_pub,
            valid_from,
            valid_until,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
    let trust = TrustBundle {
        epoch: epoch_num,
        entries,
    };
    let policy = PolicyRecord {
        deployment,
        epoch: epoch_num,
        profile,
        mode,
        ttl_limit: 3600,
        skew: 30,
        schema: SCHEMA_VERSION_V2,
        trust_digest: trust_digest(profile.commitment_suite(), &trust),
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}

struct MeteredTelemetryAdapter {
    force_unknown_on_mode_3: bool,
}

impl ResourceAdapter for MeteredTelemetryAdapter {
    fn namespace_id(&self) -> u16 {
        2
    }
    fn executor_id(&self) -> &str {
        "edge-telemetry-v2"
    }
    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        let body = call.adapter_v2().unwrap().adapter_body();
        let units = u64::from_le_bytes(body[1..9].try_into().unwrap());
        Ok([1, units])
    }
    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> AdapterExecOutcome {
        let mode = call.adapter_v2().unwrap().adapter_body()[0];
        if self.force_unknown_on_mode_3 && mode == 3 {
            return AdapterExecOutcome::Uncertain(RuntimeError::Filesystem(
                "radio link dropped mid-burst".into(),
            ));
        }
        AdapterExecOutcome::Succeeded {
            output: b"ack".to_vec(),
            effect_digest: None,
        }
    }
}

#[test]
fn honest_containment_preflight_zero_silent_downgrade_and_cooperative_projection_isolation() {
    let tmp = TempDir::new("preflight-and-run");
    let dir = tmp.path();

    // 1. Deterministic library preflight across every missing-prerequisite combination:
    let full_linux = HostContainmentCapabilities::from_parts("linux", true, true, true, true, true);
    assert!(full_linux.enforced_ready());
    assert_eq!(
        verify_session_mode_preflight(None, EnforcementMode::Enforced, &full_linux).unwrap(),
        EnforcementMode::Enforced
    );
    // Mode mismatch (`--mode cooperative` against `Policy.mode == Enforced` or vice versa) MUST fail closed!
    assert!(
        verify_session_mode_preflight(
            Some(EnforcementMode::Cooperative),
            EnforcementMode::Enforced,
            &full_linux
        )
        .is_err()
    );
    assert!(
        verify_session_mode_preflight(
            Some(EnforcementMode::Enforced),
            EnforcementMode::Cooperative,
            &full_linux
        )
        .is_err()
    );
    // Root UID 0 (`!unprivileged_caller`) fails closed even in Cooperative mode!
    let as_root = HostContainmentCapabilities::from_parts("linux", false, true, true, true, true);
    assert!(
        verify_session_mode_preflight(
            Some(EnforcementMode::Cooperative),
            EnforcementMode::Cooperative,
            &as_root
        )
        .is_err()
    );
    // Each missing Linux kernel prerequisite blocks `Enforced` with zero silent fallback!
    for bad_caps in [
        HostContainmentCapabilities::from_parts("macos", true, false, false, false, false),
        HostContainmentCapabilities::from_parts("linux", true, false, true, true, true),
        HostContainmentCapabilities::from_parts("linux", true, true, false, true, true),
        HostContainmentCapabilities::from_parts("linux", true, true, true, false, true),
        HostContainmentCapabilities::from_parts("linux", true, true, true, true, false),
    ] {
        assert!(!bad_caps.enforced_ready());
        assert!(
            verify_session_mode_preflight(
                Some(EnforcementMode::Enforced),
                EnforcementMode::Enforced,
                &bad_caps
            )
            .is_err()
        );
    }

    // 2. Live CLI `capgate session check --json` and `--require-enforced` behavior:
    let check_json = run_cli_json(dir, &["session", "check", "--json"]);
    let host_enforced_ready = check_json["enforced_ready"].as_bool().unwrap();
    assert_eq!(check_json["os"].as_str().unwrap(), std::env::consts::OS);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("spec-0023-local").unwrap(),
        workspace: random_object_id().unwrap(),
    };

    let enf_epoch = build_epoch(
        dep.clone(),
        1,
        ProfileId::Default,
        EnforcementMode::Enforced,
        root.public_key(),
        gw_kp.public_key(),
        (now - 300, now + 3600),
    );
    fs::write(dir.join("enf_policy.bin"), enf_epoch.policy_bytes()).unwrap();
    fs::write(dir.join("enf_trust.bin"), enf_epoch.trust_bytes()).unwrap();

    let worker_chain = mint_root_grant_v2(
        &root,
        &worker.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth/secrets").unwrap(),
            ],
            quotas: Vec::new(),
            mask: 0x03,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    fs::write(dir.join("worker_ro.cap"), &worker_chain).unwrap();

    if !host_enforced_ready {
        let req_err = run_cli_err(dir, &["session", "check", "--require-enforced"]);
        assert!(req_err.contains("enforced"));
        // `capgate run --demo --mode enforced` MUST fail closed BEFORE creating `enf_store`!
        let run_enf_err = run_cli_err(
            dir,
            &[
                "run",
                "--demo",
                "--session-store",
                "enf_store",
                "--grant",
                "worker_ro.cap",
                "--policy",
                "enf_policy.bin",
                "--trust",
                "enf_trust.bin",
                "--mode",
                "enforced",
                "--",
                "/bin/sh",
                "-c",
                "true",
            ],
        );
        assert!(run_enf_err.contains("refusing silent fallback"));
        assert!(!dir.join("enf_store").exists());
    }

    // 3. Cooperative `capgate session init-workspace` + `capgate run --mode cooperative`:
    let coop_epoch = build_epoch(
        dep,
        1,
        ProfileId::Default,
        EnforcementMode::Cooperative,
        root.public_key(),
        gw_kp.public_key(),
        (now - 300, now + 3600),
    );
    fs::write(dir.join("coop_policy.bin"), coop_epoch.policy_bytes()).unwrap();
    fs::write(dir.join("coop_trust.bin"), coop_epoch.trust_bytes()).unwrap();

    // Mutual exclusion of `--workspace` and `--demo`:
    let mutex_err = run_cli_err(
        dir,
        &[
            "run",
            "--workspace",
            "payments",
            "--demo",
            "--session-store",
            "sstore",
            "--grant",
            "worker_ro.cap",
            "--policy",
            "coop_policy.bin",
            "--trust",
            "coop_trust.bin",
            "--",
            "/bin/sh",
            "-c",
            "true",
        ],
    );
    assert!(mutex_err.contains("mutually exclusive"));

    // Seed source directory containing:
    // - allowed `src/auth/login.rs`
    // - carved-out `src/auth/secrets/prod.key`
    // - out-of-scope `src/private.rs`
    let src_dir = dir.join("source_checkout");
    fs::create_dir_all(src_dir.join("src/auth/secrets")).unwrap();
    fs::write(src_dir.join("src/auth/login.rs"), "pub fn login() {}\n").unwrap();
    fs::write(
        src_dir.join("src/auth/secrets/prod.key"),
        "SUPER_SECRET_PROD_KEY\n",
    )
    .unwrap();
    fs::write(src_dir.join("src/private.rs"), "PRIVATE_TREASURY\n").unwrap();

    let init_rep = run_cli_json(
        dir,
        &[
            "session",
            "init-workspace",
            "--session-store",
            "sstore",
            "--source-dir",
            "source_checkout",
            "--workspace-name",
            "payments",
            "--policy",
            "coop_policy.bin",
            "--json",
        ],
    );
    assert_eq!(init_rep["revision"], 1);

    // Run subprocess with injected ambient secrets (`AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`):
    // - Verify allowed `src/auth/login.rs` is readable,
    // - Verify `src/private.rs` and carved-out `src/auth/secrets/prod.key` are completely absent,
    // - Verify ambient secrets are scrubbed,
    // - Write a marker inside `$CAPGATE_SCRATCH_DIR` and record `$CAPGATE_SCRATCH_DIR`'s path to stdout
    //   via `$CAPGATE_SCRATCH_DIR` check, then verify `$CAPGATE_SCRATCH_DIR` is deleted on exit!
    let scratch_path_record = dir.join("observed_scratch.txt");
    let script = format!(
        "set -eu\n\
         grep -q 'pub fn login' src/auth/login.rs\n\
         test ! -e src/private.rs\n\
         test ! -e src/auth/secrets\n\
         test -z \"${{AWS_SECRET_ACCESS_KEY:-}}\"\n\
         test -z \"${{OPENAI_API_KEY:-}}\"\n\
         test \"$CARGO_NET_OFFLINE\" = \"true\"\n\
         echo cache > \"$CAPGATE_SCRATCH_DIR/cache.tmp\"\n\
         printf '%s' \"$CAPGATE_SCRATCH_DIR\" > '{}'\n",
        scratch_path_record.display()
    );
    let out = run_cli_with_env(
        dir,
        &[
            "run",
            "--workspace",
            "payments",
            "--session-store",
            "sstore",
            "--grant",
            "worker_ro.cap",
            "--policy",
            "coop_policy.bin",
            "--trust",
            "coop_trust.bin",
            "--mode",
            "cooperative",
            "--changes",
            "read-only",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            &script,
        ],
        &[
            ("AWS_SECRET_ACCESS_KEY", "AKIA_DO_NOT_LEAK"),
            ("OPENAI_API_KEY", "sk-do-not-leak"),
        ],
    );
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run_json["mode"], "cooperative");
    assert_eq!(run_json["changes"], "read-only");
    let scratch_used = PathBuf::from(fs::read_to_string(&scratch_path_record).unwrap());
    assert!(
        !scratch_used.exists(),
        "CAPGATE_SCRATCH_DIR must be deleted on session teardown"
    );
}

#[test]
fn staged_cow_review_diff_completeness_isolated_test_revocation_cas_conflict_and_offline_effect_verify()
 {
    let tmp = TempDir::new("staged-review-cas");
    let dir = tmp.path();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_rev = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let reviewer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    save_secret_key(&dir.join("root.key"), &root).unwrap();
    save_public_key(&dir.join("root.pub"), &root.public_key()).unwrap();
    save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();
    save_public_key(&dir.join("gw.pub"), &gw_kp.public_key()).unwrap();
    save_secret_key(&dir.join("worker_a.key"), &worker_a).unwrap();
    save_secret_key(&dir.join("reviewer.key"), &reviewer).unwrap();

    let ws_id = random_object_id().unwrap();
    let ws_hex = to_hex(ws_id.as_bytes());
    let gw_ws_dir = dir.join("gw_ws");
    fs::create_dir_all(&gw_ws_dir).unwrap();

    assert!(
        run_cli_with_env(
            dir,
            &[
                "provision",
                "--audience",
                "spec-0023-review",
                "--workspace",
                &ws_hex,
                "--profile",
                "default",
                "--mode",
                "cooperative",
                "--schema",
                "2",
                "--epoch",
                "1",
                "--root-pub",
                "root.pub",
                "--gateway-pub",
                "gw.pub",
                "--valid-from",
                &(now - 300).to_string(),
                "--valid-until",
                &(now + 3600).to_string(),
                "--state",
                "state.sqlite",
                "--workspace-dir",
                "gw_ws",
                "--out-policy",
                "policy.bin",
                "--out-trust",
                "trust.bin",
            ],
            &[]
        )
        .status
        .success()
    );

    let dep = Deployment {
        audience: CanonicalName::parse("spec-0023-review").unwrap(),
        workspace: ws_id,
    };

    // Mint worker grants (`namespace_id = 1`, `src/auth`, `R+L+W = 0x07`) and disjoint reviewer grant (`namespace_id = 4`, `workspaces/payments`, `apply|discard = 0x03`)!
    for (fname, kp) in [
        ("worker_a.cap", &worker_a),
        ("worker_b.cap", &worker_b),
        ("worker_rev.cap", &worker_rev),
    ] {
        let chain = mint_root_grant_v2(
            &root,
            &kp.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: 0x07,
                can_delegate: false,
                not_before: now - 60,
                exp: now + 1800,
            },
        )
        .unwrap();
        fs::write(dir.join(fname), chain).unwrap();
    }
    // Also mint a bogus `namespace_id = 4` grant to `worker_a` to prove anti-self-approval rejects `worker_a` even with a valid `namespace_id = 4` grant!
    let self_rev_chain = mint_root_grant_v2(
        &root,
        &worker_a.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x03,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    fs::write(dir.join("self_reviewer.cap"), self_rev_chain).unwrap();

    let reviewer_chain = mint_root_grant_v2(
        &root,
        &reviewer.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 50).unwrap(),
                QuotaLimit::new(1, 10_000, 100_000).unwrap(),
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    fs::write(dir.join("reviewer.cap"), reviewer_chain).unwrap();

    // Initialize managed workspace `payments` at `r1` (`login.rs`, `obsolete.rs`, and out-of-scope `private.rs`).
    let src_dir = dir.join("checkout");
    fs::create_dir_all(src_dir.join("src/auth")).unwrap();
    fs::write(
        src_dir.join("src/auth/login.rs"),
        "pub fn login() { old(); }\n",
    )
    .unwrap();
    fs::write(src_dir.join("src/auth/obsolete.rs"), "// delete me\n").unwrap();
    fs::write(src_dir.join("src/private.rs"), "UNCHANGED_SECRET\n").unwrap();

    let init_rep = run_cli_json(
        dir,
        &[
            "session",
            "init-workspace",
            "--session-store",
            "sstore",
            "--source-dir",
            "checkout",
            "--workspace-name",
            "payments",
            "--policy",
            "policy.bin",
            "--json",
        ],
    );
    assert_eq!(init_rep["revision"], 1);

    // Negative control: symlink inside directory is rejected by `WorkspaceTreeSnapshot::scan_dir`!
    #[cfg(unix)]
    {
        let bad_dir = dir.join("bad_symlink_ws");
        fs::create_dir_all(&bad_dir).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", bad_dir.join("evil_link")).unwrap();
        assert!(WorkspaceTreeSnapshot::scan_dir(&bad_dir, true).is_err());
    }

    // Launch Session A (`worker_a`), Session B (`worker_b`), and Session Rev (`worker_rev`) ALL against base `r1`!
    let s_a = run_cli_json(
        dir,
        &[
            "run",
            "--workspace",
            "payments",
            "--session-store",
            "sstore",
            "--grant",
            "worker_a.cap",
            "--policy",
            "policy.bin",
            "--trust",
            "trust.bin",
            "--state",
            "state.sqlite",
            "--mode",
            "cooperative",
            "--changes",
            "review",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "printf 'pub fn login() { fixed(); }\\n' > src/auth/login.rs && \
             printf '#[test] fn t() {}\\n' > src/auth/login_test.rs && \
             rm src/auth/obsolete.rs && \
             printf 'scratch-build-artifact' > \"$CAPGATE_SCRATCH_DIR/artifact.o\"",
        ],
    );
    let sid_a = s_a["session_id"].as_str().unwrap().to_owned();

    let s_b = run_cli_json(
        dir,
        &[
            "run",
            "--workspace",
            "payments",
            "--session-store",
            "sstore",
            "--grant",
            "worker_b.cap",
            "--policy",
            "policy.bin",
            "--trust",
            "trust.bin",
            "--state",
            "state.sqlite",
            "--mode",
            "cooperative",
            "--changes",
            "review",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "printf 'pub fn login() { competing(); }\\n' > src/auth/login.rs",
        ],
    );
    let sid_b = s_b["session_id"].as_str().unwrap().to_owned();

    let s_rev = run_cli_json(
        dir,
        &[
            "run",
            "--workspace",
            "payments",
            "--session-store",
            "sstore",
            "--grant",
            "worker_rev.cap",
            "--policy",
            "policy.bin",
            "--trust",
            "trust.bin",
            "--state",
            "state.sqlite",
            "--mode",
            "cooperative",
            "--changes",
            "review",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "printf 'pub fn login() { revoked_patch(); }\\n' > src/auth/login.rs",
        ],
    );
    let sid_rev = s_rev["session_id"].as_str().unwrap().to_owned();

    // Freeze & diff all three sessions while grants are still unrevoked:
    let diff_a = run_cli_json(
        dir,
        &[
            "session",
            "diff",
            "--session-store",
            "sstore",
            "--session",
            &sid_a,
            "--policy",
            "policy.bin",
            "--trust",
            "trust.bin",
            "--state",
            "state.sqlite",
            "--json",
        ],
    );
    assert_eq!(diff_a["status"], "frozen");
    assert_eq!(diff_a["changed_paths"], 3);
    let diff_txt = diff_a["diff"].as_str().unwrap();
    assert!(diff_txt.contains("M  src/auth/login.rs"));
    assert!(diff_txt.contains("A  src/auth/login_test.rs"));
    assert!(diff_txt.contains("D  src/auth/obsolete.rs"));
    assert!(!diff_txt.contains("artifact.o"));
    let review_a = diff_a["review_id"].as_str().unwrap().to_owned();
    let cand_sha_a = diff_a["candidate_sha512"].as_str().unwrap().to_owned();

    // Negative control on diff completeness verifier: dropping a summary line MUST fail closed!
    let manifest_a_bytes = fs::read(
        dir.join("sstore/sessions")
            .join(&sid_a)
            .join("manifest.bin"),
    )
    .unwrap();
    let manifest_a = FrozenCandidateManifest::decode_exact(&manifest_a_bytes).unwrap();
    manifest_a.verify_diff_completeness(diff_txt).unwrap();
    let truncated_diff = diff_txt.replace("D  src/auth/obsolete.rs\n", "");
    assert!(
        manifest_a
            .verify_diff_completeness(&truncated_diff)
            .is_err()
    );

    let diff_b = run_cli_json(
        dir,
        &[
            "session",
            "freeze",
            "--session-store",
            "sstore",
            "--session",
            &sid_b,
            "--policy",
            "policy.bin",
            "--trust",
            "trust.bin",
            "--json",
        ],
    );
    let review_b = diff_b["review_id"].as_str().unwrap().to_owned();

    let diff_rev = run_cli_json(
        dir,
        &[
            "session",
            "freeze",
            "--session-store",
            "sstore",
            "--session",
            &sid_rev,
            "--policy",
            "policy.bin",
            "--trust",
            "trust.bin",
            "--json",
        ],
    );
    let review_rev = diff_rev["review_id"].as_str().unwrap().to_owned();

    // Isolated `capgate session test` on `sid_a`:
    // Mutates `src/auth/login.rs` and creates `mutation.tmp` INSIDE the test runner clone;
    // verify `candidate_unchanged == true`, `candidate_sha512` unchanged, and status remains `frozen`!
    let test_out = run_cli_with_env(
        dir,
        &[
            "session",
            "test",
            "--session-store",
            "sstore",
            "--session",
            &sid_a,
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "grep -q 'fixed()' src/auth/login.rs && \
             test -f src/private.rs && \
             test -z \"${SECRET_TOKEN:-}\" && \
             printf 'CORRUPTED_BY_TEST' > src/auth/login.rs && \
             printf 'EXTRA' > src/auth/extra_from_test.rs",
        ],
        &[("SECRET_TOKEN", "do-not-pass-into-test")],
    );
    assert!(test_out.status.success());
    let test_json: Value = serde_json::from_slice(&test_out.stdout).unwrap();
    assert_eq!(test_json["candidate_unchanged"], true);
    assert_eq!(test_json["candidate_sha512"], cand_sha_a);
    assert_eq!(test_json["status"], "frozen");

    // Negative Control A: Self-approval by `worker_a` MUST fail closed!
    let self_err = run_cli_err(
        dir,
        &[
            "session",
            "apply",
            "--session-store",
            "sstore",
            "--session",
            &sid_a,
            "--review",
            &review_a,
            "--reviewer-chain",
            "self_reviewer.cap",
            "--reviewer-key",
            "worker_a.key",
            "--audience",
            "spec-0023-review",
            "--workspace",
            &ws_hex,
            "--state",
            "state.sqlite",
            "--gateway-key",
            "gw.key",
            "--workspace-dir",
            "gw_ws",
        ],
    );
    assert!(
        self_err.contains("self-approval forbidden"),
        "unexpected self_err: {self_err}"
    );

    // Negative Control B: Revoking `worker_rev`'s grant blocks `apply` of `sid_rev`!
    fs::create_dir_all(dir.join("incident")).unwrap();
    assert!(
        run_cli_with_env(
            dir,
            &[
                "revoke",
                "--issuer-key",
                "root.key",
                "--target-chain",
                "worker_rev.cap",
                "--index",
                "0",
                "--policy",
                "policy.bin",
                "--out",
                "rev_order.bin",
            ],
            &[]
        )
        .status
        .success()
    );
    assert!(
        run_cli_with_env(
            dir,
            &[
                "submit-revoke",
                "--audience",
                "spec-0023-review",
                "--workspace",
                &ws_hex,
                "--state",
                "state.sqlite",
                "--gateway-key",
                "gw.key",
                "--workspace-dir",
                "gw_ws",
                "--revocation",
                "rev_order.bin",
                "--export-jsonl",
                "incident/audit.jsonl",
                "--export-sidecar",
                "incident/sidecar.bin",
            ],
            &[]
        )
        .status
        .success()
    );
    let rev_apply_err = run_cli_err(
        dir,
        &[
            "session",
            "apply",
            "--session-store",
            "sstore",
            "--session",
            &sid_rev,
            "--review",
            &review_rev,
            "--reviewer-chain",
            "reviewer.cap",
            "--reviewer-key",
            "reviewer.key",
            "--audience",
            "spec-0023-review",
            "--workspace",
            &ws_hex,
            "--state",
            "state.sqlite",
            "--gateway-key",
            "gw.key",
            "--workspace-dir",
            "gw_ws",
            "--export-jsonl",
            "incident/audit.jsonl",
            "--export-sidecar",
            "incident/sidecar.bin",
        ],
    );
    assert!(rev_apply_err.contains("revoked"));

    // Positive CAS publication: disjoint reviewer applies `sid_a` (`r1 -> r2`)!
    let apply_a = run_cli_json(
        dir,
        &[
            "session",
            "apply",
            "--session-store",
            "sstore",
            "--session",
            &sid_a,
            "--review",
            &review_a,
            "--reviewer-chain",
            "reviewer.cap",
            "--reviewer-key",
            "reviewer.key",
            "--audience",
            "spec-0023-review",
            "--workspace",
            &ws_hex,
            "--state",
            "state.sqlite",
            "--gateway-key",
            "gw.key",
            "--workspace-dir",
            "gw_ws",
            "--export-jsonl",
            "incident/audit.jsonl",
            "--export-sidecar",
            "incident/sidecar.bin",
            "--json",
        ],
    );
    assert_eq!(apply_a["status"], "applied");
    assert_eq!(apply_a["base_revision"], 1);
    assert_eq!(apply_a["published_revision"], 2);
    let apply_receipt = apply_a["receipt_id"].as_str().unwrap().to_owned();
    let rev2_snap_path = dir.join(apply_a["snapshot_path"].as_str().unwrap());
    assert!(rev2_snap_path.is_file());
    // Original developer checkout stayed 100% untouched (`old()` and `obsolete.rs` still there)!
    assert_eq!(
        fs::read_to_string(src_dir.join("src/auth/login.rs")).unwrap(),
        "pub fn login() { old(); }\n"
    );
    assert!(src_dir.join("src/auth/obsolete.rs").is_file());
    // Published managed tree `r2` has `fixed()`, `login_test.rs`, deleted `obsolete.rs`, AND preserved out-of-scope `src/private.rs`!
    let rev2_tree = dir.join("sstore/workspaces/payments/revisions/rev_2_tree");
    assert_eq!(
        fs::read_to_string(rev2_tree.join("src/auth/login.rs")).unwrap(),
        "pub fn login() { fixed(); }\n"
    );
    assert!(rev2_tree.join("src/auth/login_test.rs").is_file());
    assert!(!rev2_tree.join("src/auth/obsolete.rs").exists());
    assert_eq!(
        fs::read_to_string(rev2_tree.join("src/private.rs")).unwrap(),
        "UNCHANGED_SECRET\n"
    );

    // Negative Control C: Competing `apply` on stale `sid_b` (based on `r1`, head is now `r2`!)
    // triggers `ExecOutcome::PreconditionFailed` with zero mutation to `r2`!
    let cas_err = run_cli_err(
        dir,
        &[
            "session",
            "apply",
            "--session-store",
            "sstore",
            "--session",
            &sid_b,
            "--review",
            &review_b,
            "--reviewer-chain",
            "reviewer.cap",
            "--reviewer-key",
            "reviewer.key",
            "--audience",
            "spec-0023-review",
            "--workspace",
            &ws_hex,
            "--state",
            "state.sqlite",
            "--gateway-key",
            "gw.key",
            "--workspace-dir",
            "gw_ws",
            "--export-jsonl",
            "incident/audit.jsonl",
            "--export-sidecar",
            "incident/sidecar.bin",
        ],
    );
    assert!(cas_err.contains("PreconditionFailed"));
    assert_eq!(
        fs::read_to_string(rev2_tree.join("src/auth/login.rs")).unwrap(),
        "pub fn login() { fixed(); }\n"
    );

    // Discard `sid_b`, then confirm a discarded review cannot be applied!
    let disc_b = run_cli_json(
        dir,
        &[
            "session",
            "discard",
            "--session-store",
            "sstore",
            "--session",
            &sid_b,
            "--review",
            &review_b,
            "--reviewer-chain",
            "reviewer.cap",
            "--reviewer-key",
            "reviewer.key",
            "--audience",
            "spec-0023-review",
            "--workspace",
            &ws_hex,
            "--state",
            "state.sqlite",
            "--gateway-key",
            "gw.key",
            "--workspace-dir",
            "gw_ws",
            "--export-jsonl",
            "incident/audit.jsonl",
            "--export-sidecar",
            "incident/sidecar.bin",
            "--json",
        ],
    );
    assert_eq!(disc_b["status"], "discarded");
    let reuse_disc_err = run_cli_err(
        dir,
        &[
            "session",
            "apply",
            "--session-store",
            "sstore",
            "--session",
            &sid_b,
            "--review",
            &review_b,
            "--reviewer-chain",
            "reviewer.cap",
            "--reviewer-key",
            "reviewer.key",
            "--audience",
            "spec-0023-review",
            "--workspace",
            &ws_hex,
            "--state",
            "state.sqlite",
            "--gateway-key",
            "gw.key",
            "--workspace-dir",
            "gw_ws",
        ],
    );
    assert!(reuse_disc_err.contains("Frozen"));

    // Checkpoint, initialize independent custody, and verify offline with `verify-receipt --require-final-anchor`
    // AND `audit explain --effect-for <APPLY_RECEIPT> --effect <rev_2.snap>` (plus `AdapterCostVerifier`)!
    assert!(
        run_cli_with_env(
            dir,
            &[
                "checkpoint",
                "--audience",
                "spec-0023-review",
                "--workspace",
                &ws_hex,
                "--state",
                "state.sqlite",
                "--gateway-key",
                "gw.key",
                "--workspace-dir",
                "gw_ws",
                "--export-jsonl",
                "incident/audit.jsonl",
                "--export-sidecar",
                "incident/sidecar.bin",
                "--out-anchor",
                "raw_anchor",
            ],
            &[]
        )
        .status
        .success()
    );
    assert!(
        run_cli_with_env(
            dir,
            &[
                "custody",
                "init",
                "--audience",
                "spec-0023-review",
                "--workspace",
                &ws_hex,
                "--policy",
                "policy.bin",
                "--trust",
                "trust.bin",
                "--valid-from",
                &(now - 300).to_string(),
                "--valid-until",
                &(now + 3600).to_string(),
                "--anchor",
                "raw_anchor",
                "--out",
                "custody",
            ],
            &[]
        )
        .status
        .success()
    );

    let vr_json = run_cli_json(
        dir,
        &[
            "verify-receipt",
            "--audience",
            "spec-0023-review",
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
    assert_eq!(vr_json["anchored"], true);
    assert_eq!(vr_json["unanchored_suffix"], 0);
    assert_eq!(vr_json["precondition_failed"], 1);
    assert_eq!(vr_json["revoked"], 1);
    assert_eq!(vr_json["succeeded"], 2);

    // Offline `ReceiptBundle::verify_with_cost_verifiers` also verifies `derive_local_workspace_revision_cost`!
    let mut verifiers: BTreeMap<u16, capgate_sdk::AdapterCostVerifier> = BTreeMap::new();
    verifiers.insert(
        NAMESPACE_LOCAL_WORKSPACE_REVISION,
        Arc::new(|c| derive_local_workspace_revision_cost(c).map_err(|e| e.to_string())),
    );
    let sdk_rep = ReceiptBundle {
        jsonl: &dir.join("incident/audit.jsonl"),
        sidecar: &dir.join("incident/sidecar.bin"),
        trusted_history: &dir.join("custody/history.bin"),
        effective_intervals: &dir.join("custody/intervals.txt"),
        anchor: Some(&dir.join("custody/anchor")),
    }
    .verify_with_cost_verifiers(
        &dep,
        VerificationRequirements {
            strict_verdict: false,
            require_anchor: true,
            require_final_anchor: true,
        },
        verifiers,
    )
    .unwrap();
    assert_eq!(sdk_rep.precondition_failed_count, 1);

    let explain_json = run_cli_json(
        dir,
        &[
            "audit",
            "explain",
            "incident",
            "--trust",
            "custody",
            "--effect-for",
            &apply_receipt,
            "--effect",
            rev2_snap_path.to_str().unwrap(),
            "--require-final-anchor",
            "--show-paths",
            "--json",
        ],
    );
    assert_eq!(explain_json["coverage"]["effects_verified"], 1);

    // Tampering 1 byte of `rev_2.snap` MUST fail `--effect-for` verification!
    let mut bad_snap = fs::read(&rev2_snap_path).unwrap();
    *bad_snap.last_mut().unwrap() ^= 0x01;
    fs::write(dir.join("tampered.snap"), bad_snap).unwrap();
    let eff_err = run_cli_err(
        dir,
        &[
            "audit",
            "explain",
            "incident",
            "--trust",
            "custody",
            "--effect-for",
            &apply_receipt,
            "--effect",
            "tampered.snap",
            "--require-final-anchor",
        ],
    );
    assert!(eff_err.contains("effect digest mismatch"));
}

#[test]
fn three_enclave_disconnected_merge_across_two_domains_and_fault_injected_negative_controls() {
    let tmp = TempDir::new("edge-merge");
    let dir = tmp.path();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mission_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    save_public_key(&dir.join("mission_root.pub"), &mission_root.public_key()).unwrap();

    // Signed mission parent `.cap` grant (`200`-byte ceiling on `namespace_id = 1`, `can_delegate = true`)!
    let mission_dep = Deployment {
        audience: CanonicalName::parse("tactical-mission-parent").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let mission_grant = mint_root_grant_v2(
        &mission_root,
        &KeyPair::generate(SuiteId::HybridEd25519MlDsa65)
            .unwrap()
            .public_key(),
        mission_dep,
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 50, 50).unwrap(),
                QuotaLimit::new(1, 100, 200).unwrap(),
            ],
            mask: 0x03,
            can_delegate: true,
            not_before: now - 120,
            exp: now + 3600,
        },
    )
    .unwrap();
    fs::write(dir.join("mission_fs.cap"), &mission_grant).unwrap();

    // Helper to build a real live enclave gateway, execute filesystem & telemetry actions,
    // optionally rotate epochs (`epoch 1 -> epoch 2`), and export independent evidence + custody dirs!
    let build_enclave = |name: &str,
                         deployment: Deployment,
                         root_kp: &KeyPair,
                         fs_quota_total: Option<u64>,
                         fs_reads: &[u32],
                         ns2_quota_total: u64,
                         ns2_calls: &[(u8, u64)],
                         rotate_epoch_2: bool,
                         anchor_final: bool,
                         forced_chain_id: Option<ObjectId>|
     -> (PathBuf, PathBuf, Deployment) {
        let enc_dir = dir.join(name);
        let ws_dir = enc_dir.join("ws");
        let ev_dir = enc_dir.join("evidence");
        let cu_dir = enc_dir.join("custody");
        fs::create_dir_all(ws_dir.join("intel")).unwrap();
        fs::write(ws_dir.join("intel/map.bin"), vec![b'M'; 128]).unwrap();
        fs::create_dir_all(&ev_dir).unwrap();

        let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_sec = gw_kp.to_secret_bytes();
        let ep1_from = now - 300;
        let ep1_until = if rotate_epoch_2 { now + 1 } else { now + 3600 };
        let ep1 = build_epoch(
            deployment.clone(),
            1,
            ProfileId::Default,
            EnforcementMode::Cooperative,
            root_kp.public_key(),
            gw_kp.public_key(),
            (ep1_from, ep1_until),
        );
        let store = StateStore::provision_with_window(
            &enc_dir.join("state.sqlite"),
            &ep1,
            &ws_dir,
            ep1_from,
            ep1_until,
        )
        .unwrap();
        let exec = WorkspaceExecutor::open(&ws_dir, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp,
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        gw.register_adapter(Arc::new(MeteredTelemetryAdapter {
            force_unknown_on_mode_3: true,
        }))
        .unwrap();

        let mut active_policy = ep1.policy().clone();
        let mut epoch_inputs = vec![(
            ep1.policy_bytes().to_vec(),
            ep1.trust_bytes().to_vec(),
            ep1_from,
            ep1_until,
        )];

        if rotate_epoch_2 {
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let gw_pub = KeyPair::from_secret_bytes(&gw_sec).unwrap().public_key();
            let ep2_from = ep1_until;
            let ep2_until = now + 7200;
            let ep2 = build_epoch(
                deployment.clone(),
                2,
                ProfileId::Default,
                EnforcementMode::Cooperative,
                root_kp.public_key(),
                gw_pub,
                (ep2_from, ep2_until),
            );
            gw.store_mut()
                .activate_epoch(&ep2, ep2.policy_digest().as_bytes(), ep2_from, ep2_until)
                .unwrap();
            active_policy = ep2.policy().clone();
            epoch_inputs.push((
                ep2.policy_bytes().to_vec(),
                ep2.trust_bytes().to_vec(),
                ep2_from,
                ep2_until,
            ));
        }

        let grant_nb = if rotate_epoch_2 { ep1_until } else { now - 60 };
        let grant_exp = grant_nb + 1800;
        let leaf_fs = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let fs_quotas = match fs_quota_total {
            Some(tot) => vec![
                QuotaLimit::new(0, 10, 15).unwrap(),
                QuotaLimit::new(1, tot.min(80), tot).unwrap(),
            ],
            None => Vec::new(),
        };
        let fs_chain_raw = if let Some(cid) = forced_chain_id {
            let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel").unwrap();
            let body = HopBody {
                chain_id: cid,
                index: 0,
                revocation_id: random_object_id().unwrap(),
                parent_kid: root_kp.kid(),
                parent_suite: root_kp.suite(),
                child: leaf_fs.public_key(),
                deployment: deployment.clone(),
                scope,
                mask: 0x03,
                can_delegate: false,
                not_before: grant_nb,
                exp: grant_exp,
                previous: [0u8; 64],
            };
            let ext = HopV2Ext::new(&scope, NAMESPACE_FILESYSTEM, Vec::new(), fs_quotas).unwrap();
            let b_bytes = body.to_v2_bytes(&ext).unwrap();
            let sig = root_kp.sign_domain(DomainId::RootGrant, &b_bytes).unwrap();
            DelegationChain::encode_from_signed(&[SignedObject {
                body: b_bytes,
                signature: sig,
            }
            .to_bytes()])
            .unwrap()
        } else {
            mint_root_grant_v2(
                root_kp,
                &leaf_fs.public_key(),
                deployment.clone(),
                GrantV2Params {
                    namespace_id: NAMESPACE_FILESYSTEM,
                    scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel").unwrap(),
                    excludes: Vec::new(),
                    quotas: fs_quotas,
                    mask: 0x03,
                    can_delegate: false,
                    not_before: grant_nb,
                    exp: grant_exp,
                },
            )
            .unwrap()
        };
        let fs_chain = DelegationChain::decode_exact(&fs_chain_raw).unwrap();
        let mut seq = 1u64;
        for &nbytes in fs_reads {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let call = TypedToolCall::new_read_slice(
                ResourceScope::parse_fs(MatchMode::Exact, "intel/map.bin").unwrap(),
                ReadSlice::new(0, nbytes).unwrap(),
            )
            .unwrap();
            let sub =
                sign_typed_action(&fs_chain, &leaf_fs, &active_policy, seq, ts, call).unwrap();
            assert_eq!(
                gw.submit_action(&sub).unwrap().outcome,
                Some(ExecOutcome::Succeeded)
            );
            seq += 1;
        }

        // Domain 2 (`namespace_id = 2`, `ResourcePath` metered telemetry):
        let leaf_ns2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let ns2_chain_raw = mint_root_grant_v2(
            root_kp,
            &leaf_ns2.public_key(),
            deployment.clone(),
            GrantV2Params {
                namespace_id: 2,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "uplink").unwrap(),
                excludes: Vec::new(),
                quotas: vec![
                    QuotaLimit::new(0, 10, 15).unwrap(),
                    QuotaLimit::new(1, ns2_quota_total.min(80), ns2_quota_total).unwrap(),
                ],
                mask: 0x01,
                can_delegate: false,
                not_before: grant_nb,
                exp: grant_exp,
            },
        )
        .unwrap();
        let ns2_chain = DelegationChain::decode_exact(&ns2_chain_raw).unwrap();
        let mut seq2 = 1u64;
        for &(mode, units) in ns2_calls {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut body = vec![mode];
            body.extend_from_slice(&units.to_le_bytes());
            let call = build_adapter_call_v2(
                leaf_ns2.suite(),
                2,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "uplink/burst").unwrap(),
                None,
                body,
            )
            .unwrap();
            let sub =
                sign_typed_action(&ns2_chain, &leaf_ns2, &active_policy, seq2, ts, call).unwrap();
            let _ = gw.submit_action(&sub).unwrap();
            seq2 += 1;
        }

        let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
        if !anchor_final {
            // Append one unanchored trailing record AFTER the anchor checkpoint!
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let call = TypedToolCall::new_read_slice(
                ResourceScope::parse_fs(MatchMode::Exact, "intel/map.bin").unwrap(),
                ReadSlice::new(0, 5).unwrap(),
            )
            .unwrap();
            let sub =
                sign_typed_action(&fs_chain, &leaf_fs, &active_policy, seq, ts, call).unwrap();
            let _ = gw.submit_action(&sub).unwrap();
        }
        gw.export_bundle(&ev_dir.join("audit.jsonl"), &ev_dir.join("sidecar.bin"))
            .unwrap();
        let raw_anchor = enc_dir.join("raw_anchor");
        fs::write(&raw_anchor, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
        let borrowed: Vec<CustodyEpochInput<'_>> = epoch_inputs
            .iter()
            .map(|(pb, tb, vf, vu)| CustodyEpochInput {
                policy_bytes: pb,
                trust_bytes: tb,
                valid_from: *vf,
                valid_until: *vu,
            })
            .collect();
        init_custody_dir(&deployment, &borrowed, Some(&raw_anchor), &cu_dir).unwrap();
        let _ = sign_revoke_submission;
        (ev_dir, cu_dir, deployment)
    };

    let dep1 = Deployment {
        audience: CanonicalName::parse("edge-unit-alpha").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep2 = Deployment {
        audience: CanonicalName::parse("edge-unit-bravo").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep3 = Deployment {
        audience: CanonicalName::parse("edge-unit-charlie").unwrap(),
        workspace: random_object_id().unwrap(),
    };

    // Enclave 1 (`80` units): settles `50` FS bytes, settles `60` NS2 units.
    let (ev1, cu1, _) = build_enclave(
        "e1",
        dep1.clone(),
        &mission_root,
        Some(80),
        &[30, 20],
        80,
        &[(0, 60)],
        false,
        true,
        None,
    );
    // Enclave 2 (`70` units): rotates `epoch 1 -> epoch 2`, settles `45` FS bytes, settles `50` NS2 units.
    let (ev2, cu2, _) = build_enclave(
        "e2",
        dep2.clone(),
        &mission_root,
        Some(70),
        &[45],
        70,
        &[(0, 50)],
        true,
        true,
        None,
    );
    // Enclave 3 (`50` units): settles `20` FS bytes; on NS2 settles `20` units + locks `15` units in `Unknown` (`mode = 3`)!
    let (ev3, cu3, _) = build_enclave(
        "e3",
        dep3.clone(),
        &mission_root,
        Some(50),
        &[20],
        50,
        &[(0, 20), (3, 15)],
        false,
        true,
        None,
    );

    // 1. Verify CLI `capgate audit merge-enclaves` on Domain 1 (`FsPath`, `namespace_id = 1`) using signed `--mission-grant` (`80 + 70 + 50 == 200` <= `200`)!
    let merge_fs = run_cli_json(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--label",
            "alpha",
            "--enclave",
            ev2.to_str().unwrap(),
            "--trust",
            cu2.to_str().unwrap(),
            "--label",
            "bravo",
            "--enclave",
            ev3.to_str().unwrap(),
            "--trust",
            cu3.to_str().unwrap(),
            "--label",
            "charlie",
            "--require-final-anchor",
            "--json",
        ],
    );
    assert_eq!(merge_fs["namespace_id"], 1);
    assert_eq!(merge_fs["allocated_ceiling_sum"][1], "200");
    assert_eq!(merge_fs["settled_sum"][1], "115");
    assert_eq!(merge_fs["active_sum"][1], "115");
    assert_eq!(merge_fs["cross_enclave_wall_clock_order"], false);
    assert_eq!(merge_fs["enclaves"][1]["highest_activated_epoch"], 2);

    // 2. Verify CLI `capgate audit merge-enclaves` on Domain 2 (`ResourcePath`, `namespace_id = 2`, including unresolved `Unknown` `15` reservation!) + `--unit-catalog`!
    fs::write(
        dir.join("edge_units.json"),
        "{\"2\": {\"0\": \"bursts\", \"1\": \"packets\"}}\n",
    )
    .unwrap();
    let merge_ns2 = run_cli_json(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--namespace",
            "2",
            "--mission-quota",
            "1:200",
            "--unit-catalog",
            "edge_units.json",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--enclave",
            ev2.to_str().unwrap(),
            "--trust",
            cu2.to_str().unwrap(),
            "--enclave",
            ev3.to_str().unwrap(),
            "--trust",
            cu3.to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ],
    );
    assert_eq!(merge_ns2["namespace_id"], 2);
    assert_eq!(
        merge_ns2["quota_units"],
        serde_json::json!(["bursts", "packets"])
    );
    assert_eq!(merge_ns2["allocated_ceiling_sum"][1], "200");
    assert_eq!(merge_ns2["settled_sum"][1], "130");
    assert_eq!(merge_ns2["reserved_sum"][1], "15");
    assert_eq!(merge_ns2["active_sum"][1], "145");

    // --- Negative Control 1: Over-allocated sub-grants (`80 + 70 + 51 = 201 > 200`) MUST fail closed! ---
    let dep3_over = Deployment {
        audience: CanonicalName::parse("edge-unit-charlie-over").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev3_over, cu3_over, _) = build_enclave(
        "e3_over",
        dep3_over,
        &mission_root,
        Some(51),
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let over_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--enclave",
            ev2.to_str().unwrap(),
            "--trust",
            cu2.to_str().unwrap(),
            "--enclave",
            ev3_over.to_str().unwrap(),
            "--trust",
            cu3_over.to_str().unwrap(),
            "--require-final-anchor",
        ],
    );
    assert!(over_err.contains("sum to 201, exceeding mission ceiling 200"));

    // --- Negative Control 2: Unbounded root grant (`fs_quota_total = None`) under bounded mission slot MUST fail closed! ---
    let dep_unb = Deployment {
        audience: CanonicalName::parse("edge-unit-unbounded").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev_unb, cu_unb, _) = build_enclave(
        "e_unb",
        dep_unb.clone(),
        &mission_root,
        None,
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let mission_auth =
        MissionAuthority::from_mission_grant(vec![mission_root.public_key()], &mission_grant)
            .unwrap();
    let unb_res = verify_and_merge_enclaves(
        &mission_auth,
        &[EnclaveBundleInput {
            label: CanonicalName::parse("unb").unwrap(),
            deployment: dep_unb,
            bundle: ReceiptBundle {
                jsonl: &ev_unb.join("audit.jsonl"),
                sidecar: &ev_unb.join("sidecar.bin"),
                trusted_history: &cu_unb.join("history.bin"),
                effective_intervals: &cu_unb.join("intervals.txt"),
                anchor: Some(&cu_unb.join("anchor")),
            },
        }],
        VerificationRequirements {
            strict_verdict: false,
            require_anchor: true,
            require_final_anchor: true,
        },
        Default::default(),
    );
    assert!(matches!(
        unb_res,
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::UnboundedSubGrantSlot { .. }
        ))
    ));

    // --- Negative Control 3: Duplicate `Deployment` across two enclaves MUST fail closed! ---
    let (ev1_dup, cu1_dup, _) = build_enclave(
        "e1_dup",
        dep1.clone(),
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let dup_dep_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev1.to_str().unwrap(),
            "--trust",
            cu1.to_str().unwrap(),
            "--enclave",
            ev1_dup.to_str().unwrap(),
            "--trust",
            cu1_dup.to_str().unwrap(),
        ],
    );
    assert!(dup_dep_err.contains("share deployment"));

    // --- Negative Control 4: Shared `StreamKey` / `chain_id` lineage across distinct deployments MUST fail closed! ---
    let shared_cid = random_object_id().unwrap();
    let dep_s1 = Deployment {
        audience: CanonicalName::parse("edge-fork-a").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let dep_s2 = Deployment {
        audience: CanonicalName::parse("edge-fork-b").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (evs1, cus1, _) = build_enclave(
        "es1",
        dep_s1,
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        Some(shared_cid),
    );
    let (evs2, cus2, _) = build_enclave(
        "es2",
        dep_s2,
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        Some(shared_cid),
    );
    let shared_stream_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            evs1.to_str().unwrap(),
            "--trust",
            cus1.to_str().unwrap(),
            "--enclave",
            evs2.to_str().unwrap(),
            "--trust",
            cus2.to_str().unwrap(),
        ],
    );
    assert!(shared_stream_err.contains("share stream/chain lineage"));

    // --- Negative Control 5: Untrusted rogue root key in an enclave MUST fail closed! ---
    let rogue_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep_rogue = Deployment {
        audience: CanonicalName::parse("edge-rogue").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev_rogue, cu_rogue, _) = build_enclave(
        "e_rogue",
        dep_rogue,
        &rogue_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        true,
        None,
    );
    let rogue_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev_rogue.to_str().unwrap(),
            "--trust",
            cu_rogue.to_str().unwrap(),
        ],
    );
    assert!(rogue_err.contains("not authorized by mission authority"));

    // --- Negative Control 6: Unanchored trailing suffix MUST fail closed under `--require-final-anchor`! ---
    let dep_trunc = Deployment {
        audience: CanonicalName::parse("edge-unanchored").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let (ev_trunc, cu_trunc, _) = build_enclave(
        "e_trunc",
        dep_trunc,
        &mission_root,
        Some(50),
        &[10],
        50,
        &[],
        false,
        false,
        None,
    );
    let trunc_err = run_cli_err(
        dir,
        &[
            "audit",
            "merge-enclaves",
            "--mission-trust",
            "mission_root.pub",
            "--mission-grant",
            "mission_fs.cap",
            "--enclave",
            ev_trunc.to_str().unwrap(),
            "--trust",
            cu_trunc.to_str().unwrap(),
            "--require-final-anchor",
        ],
    );
    assert!(trunc_err.contains("unanchored trailing record"));
}
