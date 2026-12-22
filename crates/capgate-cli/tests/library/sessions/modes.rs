//! What each protection mode promises, with no silent step down.

use super::*;

#[test]
fn honest_containment_preflight_zero_silent_downgrade_and_cooperative_projection_isolation() {
    let tmp = TempDir::new("preflight-and-run");
    let dir = tmp.path();

    // 1. Deterministic library preflight across every missing-prerequisite combination:
    let full_linux = HostContainmentCapabilities::from_parts("linux", true, true, true, true, true);
    assert!(full_linux.enforced_ready());
    // Without an attached kernel mount supervisor, `verify_session_mode_preflight` MUST fail closed
    // even on `enforced_ready == true` Linux rather than claiming `Enforced` on a projected directory!
    assert!(verify_session_mode_preflight(None, EnforcementMode::Enforced, &full_linux).is_err());
    assert_eq!(
        verify_session_mode_with_supervisor(None, EnforcementMode::Enforced, &full_linux, true)
            .unwrap(),
        EnforcementMode::Enforced
    );
    // Mode mismatch (`--mode cooperative` against `Policy.mode == Enforced` or vice versa) MUST fail closed!
    assert!(
        verify_session_mode_with_supervisor(
            Some(EnforcementMode::Cooperative),
            EnforcementMode::Enforced,
            &full_linux,
            true,
        )
        .is_err()
    );
    assert!(
        verify_session_mode_with_supervisor(
            Some(EnforcementMode::Enforced),
            EnforcementMode::Cooperative,
            &full_linux,
            true,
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
    }
    // `capgate run --demo --mode enforced` MUST fail closed BEFORE creating `enf_store` on EVERY host
    // whenever no kernel mount supervisor is attached (zero false `"mode": "enforced"` on projected views)!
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
    if host_enforced_ready {
        assert!(
            run_enf_err.contains("--demo") || run_enf_err.contains("--leaf-key"),
            "unexpected enforced-ready run_enf_err: {run_enf_err}"
        );
    } else {
        assert!(
            run_enf_err.contains("refusing silent fallback"),
            "unexpected run_enf_err: {run_enf_err}"
        );
    }
    assert!(!dir.join("enf_store").exists());

    // Direct library check with `full_linux` (`enforced_ready == true`): `run_bounded_subprocess_session`
    // MUST still fail closed for `Enforced` with zero session record created!
    let lib_store = LocalSessionStore::open_or_init(&dir.join("lib_enf_check")).unwrap();
    let demo_ws = capgate_runtime::local_session::ensure_demo_workspace_initialized(
        &lib_store,
        ProfileId::Default,
    )
    .unwrap();
    let forced_sid = random_object_id().unwrap();
    let allowlist = ScrubbedEnvAllowlist::default();
    let cmd_vec = vec!["/bin/sh".to_owned(), "-c".to_owned(), "true".to_owned()];
    assert!(
        run_bounded_subprocess_session(
            &lib_store,
            SessionRunParams {
                workspace_name: demo_ws,
                requested_mode: Some(EnforcementMode::Enforced),
                changes: SessionChangesMode::ReadOnly,
                session_id: Some(forced_sid),
                worker_chain_bytes: &worker_chain,
                epoch: &enf_epoch,
                live_state: None,
                host_caps: &full_linux,
                env_allowlist: &allowlist,
                now,
                command: &cmd_vec,
            },
        )
        .is_err()
    );
    assert!(lib_store.inspect_session(forced_sid).is_err());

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
