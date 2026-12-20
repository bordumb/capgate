use super::*;

#[test]
fn full_cli_acceptance_workflow() {
    let CliScenario {
        aud,
        ws_hex,
        db,
        trusted_hist,
        jsonl,
        sidecar,
        anchor,
        intervals_file,
        ..
    } = audited();
    // The one-time migration cannot replace a provisioned schedule.
    let replacement = capgate()
        .args([
            "migrate-epoch-windows",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--state",
            db.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(replacement.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&replacement.stderr).contains("refusing to replace"));

    // Missing --effective-intervals must fail closed.
    assert!(
        !capgate()
            .args([
                "verify-receipt",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--jsonl",
                jsonl.to_str().unwrap(),
                "--sidecar",
                sidecar.to_str().unwrap(),
                "--trusted-history",
                trusted_hist.to_str().unwrap(),
                "--anchor",
                anchor.to_str().unwrap(),
                "--require-anchor",
                "--require-final-anchor",
            ])
            .status()
            .unwrap()
            .success()
    );

    let out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            trusted_hist.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
            "--anchor",
            anchor.to_str().unwrap(),
            "--require-anchor",
            "--require-final-anchor",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("VERIFIED "), "got: {stdout}");
    assert!(
        stdout.contains("allowed=1 denied=1 revoked=1"),
        "got: {stdout}"
    );
    assert!(stdout.contains("anchored=true"), "got: {stdout}");
    assert!(stdout.contains("unanchored_suffix=0"), "got: {stdout}");
    assert!(
        stdout.contains("effective_intervals=verified"),
        "got: {stdout}"
    );
}

#[test]
fn host_claim_requires_support() {
    let CliScenario {
        aud,
        ws_hex,
        jsonl,
        sidecar,
        intervals_file,
        ..
    } = audited();
    // --check-host-claim fails closed
    let hc_out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            sidecar.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
            "--check-host-claim",
        ])
        .output()
        .unwrap();
    assert_eq!(hc_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&hc_out.stderr).contains("--check-host-claim"));
}

#[test]
fn verification_rejects_noncanonical_records() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        jsonl,
        sidecar,
        intervals_file,
        ..
    } = audited();
    // CRLF or uppercase hex in JSONL rejected
    let crlf_jsonl = dir.join("crlf.jsonl");
    let orig_jsonl = std::fs::read_to_string(&jsonl).unwrap();
    std::fs::write(&crlf_jsonl, orig_jsonl.replace('\n', "\r\n")).unwrap();
    let crlf_out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            crlf_jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            sidecar.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(crlf_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&crlf_out.stderr).contains("CRLF"));
}
