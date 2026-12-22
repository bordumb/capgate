use super::*;

#[test]
fn help_and_version_accept_no_extra_arguments() {
    for (flag, expected) in [
        ("--help", "mcp-proxy"),
        ("--version", env!("CARGO_PKG_VERSION")),
    ] {
        let out = capgate().arg(flag).output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8(out.stdout).unwrap().contains(expected));
        assert!(
            !capgate()
                .args([flag, "--extra"])
                .output()
                .unwrap()
                .status
                .success()
        );
    }
}

#[test]
fn subcommand_help_prints_usage_and_rejects_extra_arguments() {
    let cases: &[(&[&str], &str)] = &[
        (&["keygen", "--help"], "--suite"),
        (&["keygen", "-h"], "--out-key"),
        (&["threshold-key", "--help"], "--threshold"),
        (&["cosign", "--help"], "prepare-grant"),
        (&["cosign", "prepare-grant", "--help"], "--threshold-pub"),
        (&["cosign", "prepare-attenuate", "--help"], "--parent-chain"),
        (&["cosign", "prepare-revoke", "--help"], "--target-chain"),
        (&["cosign", "sign-share", "--help"], "--signer-key"),
        (&["cosign", "assemble", "--help"], "--share"),
        (&["custody", "--help"], "custody init"),
        (&["custody", "init", "--help"], "--valid-from"),
        (
            &["provision", "--help"],
            "--policy", /* substring not needed; check --epoch */
        ),
        (
            &["migrate-epoch-windows", "--help"],
            "--effective-intervals",
        ),
        (&["grant", "--help"], "--root-key"),
        (&["attenuate", "--help"], "--parent-chain"),
        (&["revoke", "--help"], "--target-chain"),
        (&["serve", "--help"], "--socket"),
        (&["checkpoint", "--help"], "--out-anchor"),
        (&["mcp-proxy", "--help"], "--leaf-key"),
        (&["sign-action", "--help"], "--tool"),
        (&["submit", "--help"], "--submission"),
        (&["submit-revoke", "--help"], "--revocation"),
        (&["verify-receipt", "--help"], "--trusted-history"),
        (&["audit", "--help"], "audit explain"),
        (&["audit", "explain", "--help"], "--trust"),
        (&["policy", "--help"], "policy suggest"),
        (&["policy", "suggest", "--help"], "--subject"),
        (&["policy", "simulate", "--help"], "--candidate"),
    ];
    for &(args, expected) in cases {
        let expected = if args[0] == "provision" {
            "--epoch"
        } else {
            expected
        };
        let out = capgate().args(args).output().unwrap();
        assert!(out.status.success(), "failed for {args:?}: {:?}", out);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(expected), "missing {expected} in {text}");
        let mut with_extra = args.to_vec();
        with_extra.push("--extra");
        assert_eq!(
            capgate().args(&with_extra).status().unwrap().code(),
            Some(2),
            "expected fail-closed on {with_extra:?}"
        );
    }
    assert_eq!(
        capgate()
            .args(["unknown-cmd", "--help"])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn cli_fails_closed_on_missing_or_invalid_inputs() {
    // Bare `capgate` prints project status or welcome overview and exits 0 (Spec 0029 §3.5).
    assert_eq!(capgate().status().unwrap().code(), Some(0));
    assert_eq!(
        capgate()
            .args(["verify-receipt", "--jsonl", "/nonexistent"])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        capgate().arg("unknown-cmd").status().unwrap().code(),
        Some(2)
    );
}

#[test]
fn malformed_options_leave_no_artifacts() {
    let dir = temp_dir("flags");
    for extra in ["--unexpected", "--suite", "--out-pub"] {
        let result = capgate()
            .current_dir(&dir)
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                "secret",
                "--out-pub",
                "public",
                extra,
            ])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(dir.read_dir().unwrap().next().is_none());
    }
    let overflow = capgate()
        .current_dir(&dir)
        .args([
            "sign-action",
            "--seq",
            "18446744073709551616",
            "--out",
            "signed",
        ])
        .output()
        .unwrap();
    assert_eq!(overflow.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&overflow.stderr).contains("invalid integer for --seq"));
    assert!(dir.read_dir().unwrap().next().is_none());
}
#[test]
fn duplicate_suite_flag_fails() {
    let dir = temp_dir("keygen");
    assert_eq!(
        capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--suite",
                "hybrid",
                "--out-key",
                dir.join("x.key").to_str().unwrap(),
                "--out-pub",
                dir.join("x.pub").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

fn rejects_before_opening_inputs(args: &[&str], expected: &str) {
    let dir = temp_dir("invalid-flag");
    let result = capgate().current_dir(&dir).args(args).output().unwrap();
    assert_eq!(result.status.code(), Some(2));
    let message = String::from_utf8_lossy(&result.stderr);
    assert!(message.contains(expected), "{message}");
    assert!(result.stdout.is_empty());
    assert!(dir.read_dir().unwrap().next().is_none());
}

#[test]
fn revoke_rejects_truncated_index() {
    rejects_before_opening_inputs(
        &["revoke", "--index", "256", "--out", "bad_rev.bin"],
        "--index out of range",
    );
}

#[test]
fn tool_arguments_require_exact_content() {
    rejects_before_opening_inputs(
        &[
            "sign-action",
            "--seq",
            "1",
            "--tool",
            "write_file",
            "--path",
            "src/auth/login.rs",
            "--out",
            "bad_w.bin",
        ],
        "write content must be explicit",
    );
}

#[test]
fn read_file_rejects_content() {
    rejects_before_opening_inputs(
        &[
            "sign-action",
            "--seq",
            "1",
            "--tool",
            "read_file",
            "--path",
            "src/auth/login.rs",
            "--content",
            "nope",
            "--out",
            "bad_r.bin",
        ],
        "read/list content must be empty",
    );
}

#[cfg(unix)]
#[test]
fn socket_commands_reject_local_gateway_options_before_io() {
    for command in ["submit", "submit-revoke", "mcp-proxy"] {
        for flag in [
            "--audience",
            "--workspace",
            "--state",
            "--gateway-key",
            "--workspace-dir",
            "--export-jsonl",
            "--export-sidecar",
        ] {
            let mut args = vec![command, "--socket", "unused", flag, "unused"];
            if command == "mcp-proxy" {
                args.extend(["--chain", "unused", "--leaf-key", "unused"]);
            }
            rejects_before_opening_inputs(&args, &format!("{flag} is forbidden with --socket"));
        }
    }
}

#[test]
fn exports_require_a_pair() {
    for flag in ["--export-jsonl", "--export-sidecar"] {
        rejects_before_opening_inputs(
            &["checkpoint", flag, "unused"],
            "--export-jsonl and --export-sidecar must be supplied together",
        );
    }
}

#[test]
fn symbolic_ops_flag_mints_identical_masks_and_rejects_conflicts_or_unknowns() {
    assert_eq!(
        capgate_protocol::CallOperation::parse_ops_mask("read_file,write_file").unwrap(),
        5
    );
    assert_eq!(
        capgate_protocol::CallOperation::parse_ops_mask("read_file,list_directory,write_file")
            .unwrap(),
        7
    );
    for bad in [
        "",
        "read",
        "read_file,read_file",
        "read_file,",
        "read_file, write_file",
    ] {
        assert!(
            capgate_protocol::CallOperation::parse_ops_mask(bad).is_err(),
            "expected error for {bad:?}"
        );
    }

    rejects_before_opening_inputs(
        &[
            "grant",
            "--audience",
            "cli-demo",
            "--workspace",
            "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
            "--match",
            "prefix",
            "--scope",
            "src",
            "--mask",
            "5",
            "--ops",
            "read_file,write_file",
            "--not-before",
            "10",
            "--exp",
            "20",
            "--out",
            "unused.cap",
        ],
        "specify either --mask or --ops, not both",
    );
    rejects_before_opening_inputs(
        &[
            "attenuate",
            "--match",
            "prefix",
            "--scope",
            "src",
            "--ops",
            "exec_shell",
            "--not-before",
            "10",
            "--exp",
            "20",
            "--out",
            "unused.cap",
        ],
        "unknown operation name",
    );

    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ..
    } = provisioned();
    keypair(&dir, "ops_parent");
    keypair(&dir, "ops_child");
    let p_cap = dir.join("ops_parent.cap");
    let c_cap = dir.join("ops_child.cap");
    assert!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("ops_parent.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src",
                "--ops",
                "read_file,list_directory,write_file",
                "--can-delegate",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 300).to_string(),
                "--out",
                p_cap.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "attenuate",
                "--parent-key",
                dir.join("ops_parent.key").to_str().unwrap(),
                "--parent-chain",
                p_cap.to_str().unwrap(),
                "--child-pub",
                dir.join("ops_child.pub").to_str().unwrap(),
                "--match",
                "exact",
                "--scope",
                "src/auth/login.rs",
                "--ops",
                "read_file,write_file",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 120).to_string(),
                "--out",
                c_cap.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let decoded =
        capgate_protocol::DelegationChain::decode_exact(&std::fs::read(&c_cap).unwrap()).unwrap();
    assert_eq!(decoded.hops()[0].body().mask, 7);
    assert_eq!(decoded.hops()[1].body().mask, 5);
}

#[test]
fn cli_threshold_key_and_cosign_execute_2_of_3_break_glass_and_quorum_revocation() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ws,
        db,
        pol,
        ..
    } = provisioned();
    keypair(&dir, "cust_a");
    keypair(&dir, "cust_b");
    keypair(&dir, "cust_c");
    keypair(&dir, "worker_bg");

    let quorum_pub = dir.join("quorum23.pub");
    let tk_out = capgate()
        .args([
            "threshold-key",
            "--threshold",
            "2",
            "--member",
            dir.join("cust_a.pub").to_str().unwrap(),
            "--member",
            dir.join("cust_b.pub").to_str().unwrap(),
            "--member",
            dir.join("cust_c.pub").to_str().unwrap(),
            "--out",
            quorum_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(tk_out.status.success());
    assert!(
        String::from_utf8_lossy(&tk_out.stdout).contains("assembled ThresholdV1 key k=2 n=3 kid=")
    );

    // 1. Root delegates `src` (`can_delegate`) to the `2-of-3` break-glass quorum.
    let quorum_cap = dir.join("quorum_parent.cap");
    assert!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                quorum_pub.to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src",
                "--ops",
                "read_file,write_file",
                "--can-delegate",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 300).to_string(),
                "--out",
                quorum_cap.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // 2. Custodians A and C co-sign (`2-of-3`) a narrowed child hop to `worker_bg` from separate shares.
    let att_intent = dir.join("att.intent");
    let share_a = dir.join("att_a.share");
    let share_c = dir.join("att_c.share");
    let worker_cap = dir.join("worker_bg.cap");
    assert!(
        capgate()
            .args([
                "cosign",
                "prepare-attenuate",
                "--threshold-pub",
                quorum_pub.to_str().unwrap(),
                "--parent-chain",
                quorum_cap.to_str().unwrap(),
                "--child-pub",
                dir.join("worker_bg.pub").to_str().unwrap(),
                "--match",
                "exact",
                "--scope",
                "src/auth/login.rs",
                "--ops",
                "read_file",
                "--not-before",
                &(now - 20).to_string(),
                "--exp",
                &(now + 180).to_string(),
                "--out",
                att_intent.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    for (sk, out_share) in [("cust_a.key", &share_a), ("cust_c.key", &share_c)] {
        assert!(
            capgate()
                .args([
                    "cosign",
                    "sign-share",
                    "--intent",
                    att_intent.to_str().unwrap(),
                    "--signer-key",
                    dir.join(sk).to_str().unwrap(),
                    "--out",
                    out_share.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );
    }
    // 1 share alone fails closed!
    assert_eq!(
        capgate()
            .args([
                "cosign",
                "assemble",
                "--intent",
                att_intent.to_str().unwrap(),
                "--share",
                share_a.to_str().unwrap(),
                "--out",
                dir.join("bad_1of3.cap").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    // 2 shares (`cust_a` + `cust_c`) assemble cleanly into a valid `.cap`!
    assert!(
        capgate()
            .args([
                "cosign",
                "assemble",
                "--intent",
                att_intent.to_str().unwrap(),
                "--share",
                share_c.to_str().unwrap(),
                "--share",
                share_a.to_str().unwrap(),
                "--out",
                worker_cap.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // 3. `worker_bg` executes at normal 1-of-1 speed against the gateway!
    let act_sub = dir.join("bg_read.sub");
    assert!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                worker_cap.to_str().unwrap(),
                "--leaf-key",
                dir.join("worker_bg.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--issued-at",
                &now.to_string(),
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                act_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "submit",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--submission",
                act_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // 4. Custodians B and C co-sign (`2-of-3`) a quorum revocation of `worker_bg`'s hop (`index = 1`)!
    let rev_intent = dir.join("rev.intent");
    let rev_b = dir.join("rev_b.share");
    let rev_c = dir.join("rev_c.share");
    let rev_bin = dir.join("quorum_rev.bin");
    assert!(
        capgate()
            .args([
                "cosign",
                "prepare-revoke",
                "--threshold-pub",
                quorum_pub.to_str().unwrap(),
                "--target-chain",
                worker_cap.to_str().unwrap(),
                "--index",
                "1",
                "--policy",
                pol.to_str().unwrap(),
                "--issued-at",
                &now.to_string(),
                "--out",
                rev_intent.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    for (sk, out_share) in [("cust_b.key", &rev_b), ("cust_c.key", &rev_c)] {
        assert!(
            capgate()
                .args([
                    "cosign",
                    "sign-share",
                    "--intent",
                    rev_intent.to_str().unwrap(),
                    "--signer-key",
                    dir.join(sk).to_str().unwrap(),
                    "--out",
                    out_share.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        capgate()
            .args([
                "cosign",
                "assemble",
                "--intent",
                rev_intent.to_str().unwrap(),
                "--share",
                rev_b.to_str().unwrap(),
                "--share",
                rev_c.to_str().unwrap(),
                "--out",
                rev_bin.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "submit-revoke",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--state",
                db.to_str().unwrap(),
                "--gateway-key",
                dir.join("gw.key").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--revocation",
                rev_bin.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
}
