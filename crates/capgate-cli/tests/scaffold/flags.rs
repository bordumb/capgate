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
fn revoke_rejects_truncated_index() {
    let CliScenario {
        dir, pol, child, ..
    } = granted();
    // revoke --index 256 must fail (no silent u64 -> u8 truncation to 0)
    assert_eq!(
        capgate()
            .args([
                "revoke",
                "--issuer-key",
                dir.join("issuer.key").to_str().unwrap(),
                "--target-chain",
                child.to_str().unwrap(),
                "--index",
                "256",
                "--policy",
                pol.to_str().unwrap(),
                "--out",
                dir.join("bad_rev.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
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

#[test]
fn tool_arguments_require_exact_content() {
    let CliScenario {
        dir, pol, child, ..
    } = granted();
    assert_eq!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--tool",
                "write_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                dir.join("bad_w.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!dir.join("bad_w.bin").exists());
}

#[test]
fn read_file_rejects_content() {
    let CliScenario {
        dir, pol, child, ..
    } = granted();
    assert_eq!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                dir.join("leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--content",
                "nope",
                "--out",
                dir.join("bad_r.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!dir.join("bad_r.bin").exists());
}
