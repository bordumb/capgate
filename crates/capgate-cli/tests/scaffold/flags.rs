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
    assert_eq!(capgate().status().unwrap().code(), Some(2));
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
