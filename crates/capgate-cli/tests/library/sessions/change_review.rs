//! Reviewing, applying and verifying the changes a session made.

use super::*;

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

    // Negative control on diff completeness verifier:
    // 1) Dropping a summary line fails closed;
    // 2) Smuggling `D  src/auth/obsolete.rs` inside a hunk body (`+D  src/auth/obsolete.rs`) while
    //    omitting it from the summary header fails closed;
    // 3) Mismatching summary op (`A` vs `modify`) or tampering `mode=` metadata fails closed!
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
    let smuggled_in_body = format!("{truncated_diff}+D  src/auth/obsolete.rs\n");
    assert!(
        manifest_a
            .verify_diff_completeness(&smuggled_in_body)
            .is_err()
    );
    let mismatched_op = diff_txt.replace("M  src/auth/login.rs\n", "A  src/auth/login.rs\n");
    assert!(manifest_a.verify_diff_completeness(&mismatched_op).is_err());
    let tampered_mode = diff_txt.replace("mode=0644->0644", "mode=0644->0755");
    assert!(manifest_a.verify_diff_completeness(&tampered_mode).is_err());

    // Negative Control (Defect 2c): `sid_b` was started with `--state state.sqlite`, so attempting to
    // `freeze` WITHOUT `--state` MUST fail closed!
    let missing_state_freeze_err = run_cli_err(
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
        ],
    );
    assert!(
        missing_state_freeze_err.contains("requires --state"),
        "unexpected missing_state_freeze_err: {missing_state_freeze_err}"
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
            "--state",
            "state.sqlite",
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
            "--state",
            "state.sqlite",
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

    // Negative Control A2 (Defect 2a): Sockpuppet delegation `root -> worker_a -> sockpuppet` MUST
    // ALSO fail closed (worker cannot attenuate a review grant to a fresh keypair to self-approve)!
    let sockpuppet = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    save_secret_key(&dir.join("sockpuppet.key"), &sockpuppet).unwrap();
    let delegable_worker_rev = mint_root_grant_v2(
        &root,
        &worker_a.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x03,
            can_delegate: true,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let sockpuppet_chain = attenuate_grant_v2(
        &worker_a,
        &delegable_worker_rev,
        &sockpuppet.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x01,
            can_delegate: false,
            not_before: now - 50,
            exp: now + 1700,
        },
    )
    .unwrap();
    fs::write(dir.join("sockpuppet.cap"), &sockpuppet_chain).unwrap();
    let sock_err = run_cli_err(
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
            "sockpuppet.cap",
            "--reviewer-key",
            "sockpuppet.key",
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
        sock_err.contains("self-approval forbidden"),
        "unexpected sock_err: {sock_err}"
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
            require_strict_read_log: false,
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
