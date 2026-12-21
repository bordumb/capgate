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

#[test]
fn custody_init_packs_independent_bundle_for_verify_and_audit() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        pol,
        jsonl,
        sidecar,
        anchor,
        ..
    } = audited();
    let trust_bin = dir.join("trust.bin");
    let custody_dir = temp_dir("custody-init").join("bundle");
    let incident_dir = temp_dir("incident-init");
    std::fs::copy(&jsonl, incident_dir.join("audit.jsonl")).unwrap();
    std::fs::copy(&sidecar, incident_dir.join("sidecar.bin")).unwrap();

    let valid_from = (now - 3600).to_string();
    let valid_until = (now + 86_400).to_string();

    let init_out = capgate()
        .args([
            "custody",
            "init",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--policy",
            pol.to_str().unwrap(),
            "--trust",
            trust_bin.to_str().unwrap(),
            "--valid-from",
            &valid_from,
            "--valid-until",
            &valid_until,
            "--anchor",
            anchor.to_str().unwrap(),
            "--out",
            custody_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "custody init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&init_out.stdout)
            .contains("initialized custody directory epochs=1 anchored=true")
    );

    // Re-running into an existing directory must fail closed without overwriting.
    assert_eq!(
        capgate()
            .args([
                "custody",
                "init",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--policy",
                pol.to_str().unwrap(),
                "--trust",
                trust_bin.to_str().unwrap(),
                "--valid-from",
                &valid_from,
                "--valid-until",
                &valid_until,
                "--out",
                custody_dir.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // Produced custody directory works directly with `verify-receipt` and `audit explain`.
    let verify_out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            incident_dir.join("audit.jsonl").to_str().unwrap(),
            "--sidecar",
            incident_dir.join("sidecar.bin").to_str().unwrap(),
            "--trusted-history",
            custody_dir.join("history.bin").to_str().unwrap(),
            "--effective-intervals",
            custody_dir.join("intervals.txt").to_str().unwrap(),
            "--anchor",
            custody_dir.join("anchor").to_str().unwrap(),
            "--require-final-anchor",
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    let audit_out = capgate()
        .args([
            "audit",
            "explain",
            incident_dir.to_str().unwrap(),
            "--trust",
            custody_dir.to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        audit_out.status.success(),
        "{}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    assert!(String::from_utf8_lossy(&audit_out.stdout).contains("\"verified_from_genesis\":true"));
}

#[test]
fn submit_allow_denied_receipt_distinguishes_committed_denial_from_errors() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ws,
        db,
        pol,
        child,
        ..
    } = granted();
    let denied_sub = dir.join("denied.sub");
    assert!(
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
                "--issued-at",
                &now.to_string(),
                "--tool",
                "read_file",
                "--path",
                "src/payments/k.rs",
                "--out",
                denied_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // Default submit returns exit 2 on Deny.
    let default_deny = capgate()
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
            denied_sub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(default_deny.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&default_deny.stdout).contains("decision=Deny"));

    // With --allow-denied-receipt (and --json), exact retry of committed Deny exits 0 cleanly.
    let opted_in = capgate()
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
            denied_sub.to_str().unwrap(),
            "--allow-denied-receipt",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        opted_in.status.success(),
        "expected exit 0 with --allow-denied-receipt: {}",
        String::from_utf8_lossy(&opted_in.stderr)
    );
    let out_json: serde_json::Value = serde_json::from_slice(&opted_in.stdout).unwrap();
    assert_eq!(out_json["decision"], "Deny");
    assert_eq!(out_json["reason"], "ResourceDenied");

    // Transport / missing-file errors still exit 2 even when --allow-denied-receipt is set,
    // and submit-revoke rejects --allow-denied-receipt fail-closed.
    assert_eq!(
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
                dir.join("missing.sub").to_str().unwrap(),
                "--allow-denied-receipt",
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        capgate()
            .args(["submit-revoke", "--allow-denied-receipt"])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}
