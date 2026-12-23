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

#[cfg(unix)]
#[test]
fn serve_events_jsonl_streams_live_metadata_without_leaking_write_payloads() {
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
    keypair(&dir, "ev_leaf");
    let ev_chain = dir.join("ev.cap");
    assert!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("ev_leaf.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src/auth",
                "--ops",
                "read_file,write_file",
                "--not-before",
                &(now - 30).to_string(),
                "--exp",
                &(now + 300).to_string(),
                "--out",
                ev_chain.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let sock = dir.join("live.sock");
    let events_path = dir.join("events.jsonl");

    // Reject events stream inside workspace!
    assert_eq!(
        capgate()
            .args([
                "serve",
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
                "--socket",
                sock.to_str().unwrap(),
                "--events-jsonl",
                ws.join("inside.jsonl").to_str().unwrap(),
                "--max-requests",
                "1",
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    let mut srv = capgate()
        .args([
            "serve",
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
            "--socket",
            sock.to_str().unwrap(),
            "--events-jsonl",
            events_path.to_str().unwrap(),
            "--max-requests",
            "3",
        ])
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(sock.exists(), "expected live.sock");

    let secret_payload = "TOP_SECRET_WRITE_CONTENT_9911";
    let write_sub = dir.join("ev_write.sub");
    let deny_sub = dir.join("ev_deny.sub");
    let rev_file = dir.join("ev_rev.bin");
    assert!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                ev_chain.to_str().unwrap(),
                "--leaf-key",
                dir.join("ev_leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "1",
                "--issued-at",
                &now.to_string(),
                "--tool",
                "write_file",
                "--path",
                "src/auth/note.txt",
                "--content",
                secret_payload,
                "--out",
                write_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                ev_chain.to_str().unwrap(),
                "--leaf-key",
                dir.join("ev_leaf.key").to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "2",
                "--issued-at",
                &now.to_string(),
                "--tool",
                "read_file",
                "--path",
                "src/payments/k.rs",
                "--out",
                deny_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "revoke",
                "--issuer-key",
                dir.join("root.key").to_str().unwrap(),
                "--target-chain",
                ev_chain.to_str().unwrap(),
                "--index",
                "0",
                "--policy",
                pol.to_str().unwrap(),
                "--out",
                rev_file.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    assert!(
        capgate()
            .args([
                "submit",
                "--socket",
                sock.to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--leaf-key",
                dir.join("ev_leaf.key").to_str().unwrap(),
                "--submission",
                write_sub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "submit",
                "--socket",
                sock.to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--leaf-key",
                dir.join("ev_leaf.key").to_str().unwrap(),
                "--submission",
                deny_sub.to_str().unwrap(),
                "--allow-denied-receipt",
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        capgate()
            .args([
                "submit-revoke",
                "--socket",
                sock.to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--issuer-key",
                dir.join("root.key").to_str().unwrap(),
                "--revocation",
                rev_file.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(srv.wait().unwrap().success());

    let raw_stream = std::fs::read_to_string(&events_path).unwrap();
    assert!(
        !raw_stream.contains(secret_payload),
        "live stream leaked write payload!"
    );
    let events: Vec<serde_json::Value> = raw_stream
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        events.len(),
        6,
        "expected Auth+Dispatch+Exec, Deny Auth, Revoke Auth, Shutdown Checkpoint"
    );
    assert_eq!(events[0]["kind"], "action");
    assert_eq!(events[0]["log_index"], 1);
    assert_eq!(events[0]["decision"], "Allow");
    assert_eq!(events[0]["path"], "src/auth/note.txt");
    assert!(events[0]["terminal_hop_digest"].as_str().unwrap().len() == 128);
    assert_eq!(events[1]["kind"], "dispatch");
    assert_eq!(events[1]["log_index"], 2);
    assert_eq!(events[1]["previous_record_hash"], events[0]["record_hash"]);
    assert_eq!(events[2]["kind"], "exec");
    assert_eq!(events[2]["log_index"], 3);
    assert_eq!(events[2]["outcome"], "Succeeded");
    assert_eq!(events[2]["previous_record_hash"], events[1]["record_hash"]);
    assert_eq!(events[3]["kind"], "action");
    assert_eq!(events[3]["log_index"], 4);
    assert_eq!(events[3]["decision"], "Deny");
    assert_eq!(events[3]["reason"], "ResourceDenied");
    assert_eq!(events[3]["previous_record_hash"], events[2]["record_hash"]);
    assert_eq!(events[4]["kind"], "revoke");
    assert_eq!(events[4]["log_index"], 5);
    assert_eq!(events[4]["decision"], "RevokedAck");
    assert_eq!(events[4]["previous_record_hash"], events[3]["record_hash"]);
    assert_eq!(events[5]["kind"], "checkpoint");
    assert_eq!(events[5]["log_index"], 6);
    assert_eq!(events[5]["record_count"], 5);
    assert_eq!(events[5]["head_record_hash"], events[4]["record_hash"]);

    // Verify out-of-band cryptographic checkpoint signature and hash-chain continuity.
    let gw_pub = capgate_sdk::load_public_key(&dir.join("gw.pub")).unwrap();
    let ws_bytes: [u8; 16] = capgate_protocol::parse_lower_hex(ws_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let dep = capgate_protocol::Deployment {
        audience: capgate_protocol::CanonicalName::parse(aud).unwrap(),
        workspace: capgate_protocol::ObjectId::from_bytes(ws_bytes).unwrap(),
    };
    let report = capgate_sdk::verify_event_stream_continuity(&raw_stream, &dep, &gw_pub).unwrap();
    assert_eq!(report.first_log_index, 1);
    assert_eq!(report.last_log_index, 6);
    assert_eq!(report.events_verified, 6);
    assert_eq!(report.checkpoints_verified, 1);
    assert!(report.anchored_by_final_checkpoint);

    // Dropping a middle event line must fail continuity verification immediately.
    let mut dropped: Vec<&str> = raw_stream.lines().collect();
    dropped.remove(2);
    let broken_stream = format!("{}\n", dropped.join("\n"));
    assert!(capgate_sdk::verify_event_stream_continuity(&broken_stream, &dep, &gw_pub).is_err());

    // Offline checkpoint while `serve` is stopped MUST be caught up losslessly on next `serve` reopen!
    assert!(
        capgate()
            .args([
                "checkpoint",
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
            ])
            .status()
            .unwrap()
            .success()
    );
    let sock2 = dir.join("live2.sock");
    let mut srv2 = capgate()
        .args([
            "serve",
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
            "--socket",
            sock2.to_str().unwrap(),
            "--events-jsonl",
            events_path.to_str().unwrap(),
            "--max-requests",
            "1",
        ])
        .spawn()
        .unwrap();
    for _ in 0..250 {
        if sock2.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(sock2.exists());
    // Replaying exact `deny_sub` satisfies `--max-requests 1` without failing, and clean shutdown exits.
    let sub2_out = capgate()
        .args([
            "submit",
            "--socket",
            sock2.to_str().unwrap(),
            "--gateway-pub",
            dir.join("gw.pub").to_str().unwrap(),
            "--leaf-key",
            dir.join("ev_leaf.key").to_str().unwrap(),
            "--submission",
            deny_sub.to_str().unwrap(),
            "--allow-denied-receipt",
        ])
        .output()
        .unwrap();
    assert!(
        sub2_out.status.success(),
        "submit to sock2 failed: status={:?}\nstdout={}\nstderr={}",
        sub2_out.status,
        String::from_utf8_lossy(&sub2_out.stdout),
        String::from_utf8_lossy(&sub2_out.stderr)
    );
    assert!(srv2.wait().unwrap().success());
    let caught_up_stream = std::fs::read_to_string(&events_path).unwrap();
    let report2 =
        capgate_sdk::verify_event_stream_continuity(&caught_up_stream, &dep, &gw_pub).unwrap();
    assert_eq!(report2.first_log_index, 1);
    assert_eq!(report2.last_log_index, 7);
    assert_eq!(report2.events_verified, 7);
    assert_eq!(report2.checkpoints_verified, 2);

    // Torn trailing line in `events.jsonl` MUST fail closed (`exit 2`) on `serve` reopen!
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&events_path)
            .unwrap();
        f.write_all(b"{\"kind\":\"action\",\"log_index\":99")
            .unwrap();
    }
    let sock3 = dir.join("live3.sock");
    assert_eq!(
        capgate()
            .args([
                "serve",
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
                "--socket",
                sock3.to_str().unwrap(),
                "--events-jsonl",
                events_path.to_str().unwrap(),
                "--max-requests",
                "1",
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn strict_verdict_cli_verifies_signed_release_manifest_and_fails_closed_on_faults() {
    use capgate_crypto::{sign_log_record, sign_release_manifest};
    use capgate_protocol::{
        AuthRecordBody, BackendId, CheckpointRecordBody, HOST_FLAGS_ENFORCED_ALL, ParsedRecord,
        RecordDomain, SuiteId, parse_lower_hex,
        stage2::{RattleReleaseManifestBody, ReleaseManifestParams},
        to_hex,
    };

    let CliScenario {
        aud,
        ws_hex,
        dir,
        jsonl,
        sidecar,
        intervals_file,
        ..
    } = audited();

    let publisher = capgate_crypto::KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let wrong_pub = capgate_crypto::KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let pub_path = dir.join("publisher.pub");
    let wrong_pub_path = dir.join("wrong_publisher.pub");
    capgate_sdk::save_public_key(&pub_path, &publisher.public_key()).unwrap();
    capgate_sdk::save_public_key(&wrong_pub_path, &wrong_pub.public_key()).unwrap();

    let make_manifest = |kinds: Vec<u8>, zero_axioms: bool| -> Vec<u8> {
        let body = RattleReleaseManifestBody::new(ReleaseManifestParams {
            target_triple: "x86_64-linux".into(),
            source_git_oid: [0x11; 20],
            rattle_git_oid: [0x22; 20],
            antt_git_oid: [0x33; 20],
            x86_model_git_oid: [0x44; 20],
            guarantee_claim_sha512: [0x55; 64],
            opt_elf_sha256: [0xc1; 32],
            opt_elf_sha512: [0xc2; 64],
            unopt_elf_sha256: [0xd1; 32],
            unopt_elf_sha512: [0xd2; 64],
            supported_cpge_kinds: kinds,
            zero_axioms,
            full_executable_is_built_from: true,
            antt_core_both: true,
            require_guarantee_pin: true,
        })
        .unwrap();
        sign_release_manifest(&publisher, &body).unwrap().to_bytes()
    };

    let manifest_path = dir.join("release.manifest");
    std::fs::write(&manifest_path, make_manifest(vec![1, 2, 6], true)).unwrap();

    // 1. ReferenceRust log MUST fail closed under --strict-verdict even with a valid signed manifest!
    let ref_out = capgate()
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
            "--strict-verdict",
            "--release-manifest",
            manifest_path.to_str().unwrap(),
            "--publisher-key",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ref_out.status.code(), Some(2));

    // Re-sign the scenario journal with BackendId::VerifiedRattleElf + matching opt_elf digests
    // using the gateway's receipt-signing key so every record hash link stays cryptographically valid.
    let gw_kp =
        capgate_crypto::KeyPair::from_secret_bytes(&std::fs::read(dir.join("gw.key")).unwrap())
            .unwrap();
    let orig_lines = std::fs::read_to_string(&jsonl).unwrap();
    let mut prev_hash = [0u8; 64];
    let mut rattle_jsonl = String::new();
    for line in orig_lines.lines() {
        let hex = line
            .strip_prefix("{\"record\":\"")
            .unwrap()
            .strip_suffix("\"}")
            .unwrap();
        let raw = parse_lower_hex(hex).unwrap();
        let (domain, body_bytes, _) = ParsedRecord::peek_header(&raw).unwrap();
        let new_body = match domain {
            RecordDomain::Auth => {
                let mut auth = AuthRecordBody::decode_exact(&body_bytes).unwrap();
                auth.common.previous_record_hash = prev_hash;
                auth.backend = BackendId::VerifiedRattleElf;
                auth.elf_sha256 = [0xc1; 32];
                auth.elf_sha512 = [0xc2; 64];
                auth.host_flags = HOST_FLAGS_ENFORCED_ALL;
                auth.to_bytes()
            }
            RecordDomain::Dispatch => {
                let mut d =
                    capgate_protocol::DispatchRecordBody::decode_exact(&body_bytes).unwrap();
                d.common.previous_record_hash = prev_hash;
                d.to_bytes()
            }
            RecordDomain::Exec => {
                let mut e = capgate_protocol::ExecRecordBody::decode_exact(&body_bytes).unwrap();
                e.common.previous_record_hash = prev_hash;
                e.to_bytes()
            }
            RecordDomain::Checkpoint => {
                let mut cp = CheckpointRecordBody::decode_exact(&body_bytes).unwrap();
                cp.common.previous_record_hash = prev_hash;
                cp.head_record_hash = prev_hash;
                cp.to_bytes()
            }
            RecordDomain::Reconcile | RecordDomain::Observations => unreachable!(),
        };
        let (signed_rec, rec_hash) = sign_log_record(&gw_kp, domain, &new_body).unwrap();
        prev_hash = rec_hash.into_bytes();
        rattle_jsonl.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(&signed_rec)));
    }
    let rattle_jsonl_path = dir.join("rattle_audit.jsonl");
    std::fs::write(&rattle_jsonl_path, &rattle_jsonl).unwrap();

    // 2. Positive: VerifiedRattleElf log + valid publisher-signed manifest succeeds!
    let ok_out = capgate()
        .args([
            "verify-receipt",
            "--audience",
            aud,
            "--workspace",
            ws_hex,
            "--jsonl",
            rattle_jsonl_path.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            sidecar.to_str().unwrap(),
            "--effective-intervals",
            intervals_file.to_str().unwrap(),
            "--strict-verdict",
            "--release-manifest",
            manifest_path.to_str().unwrap(),
            "--publisher-key",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "strict-verdict failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("backends={2}"));

    // 3. Wrong publisher key OR zero_axioms=false OR missing flags MUST fail closed (exit 2).
    assert_eq!(
        capgate()
            .args([
                "verify-receipt",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--jsonl",
                rattle_jsonl_path.to_str().unwrap(),
                "--sidecar",
                sidecar.to_str().unwrap(),
                "--trusted-history",
                sidecar.to_str().unwrap(),
                "--effective-intervals",
                intervals_file.to_str().unwrap(),
                "--strict-verdict",
                "--release-manifest",
                manifest_path.to_str().unwrap(),
                "--publisher-key",
                wrong_pub_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    let unproved_manifest = dir.join("unproved.manifest");
    std::fs::write(&unproved_manifest, make_manifest(vec![1, 2, 6], false)).unwrap();
    assert_eq!(
        capgate()
            .args([
                "verify-receipt",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--jsonl",
                rattle_jsonl_path.to_str().unwrap(),
                "--sidecar",
                sidecar.to_str().unwrap(),
                "--trusted-history",
                sidecar.to_str().unwrap(),
                "--effective-intervals",
                intervals_file.to_str().unwrap(),
                "--strict-verdict",
                "--release-manifest",
                unproved_manifest.to_str().unwrap(),
                "--publisher-key",
                pub_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // 3b. Non-canonical CPGE kinds ([2, 6]) are rejected fail-closed at manifest construction,
    //     and a raw tampered manifest file with mutated kind bytes fails closed at CLI verification (exit 2).
    assert!(
        RattleReleaseManifestBody::new(ReleaseManifestParams {
            target_triple: "x86_64-linux".into(),
            source_git_oid: [0x11; 20],
            rattle_git_oid: [0x22; 20],
            antt_git_oid: [0x33; 20],
            x86_model_git_oid: [0x44; 20],
            guarantee_claim_sha512: [0x55; 64],
            opt_elf_sha256: [0xc1; 32],
            opt_elf_sha512: [0xc2; 64],
            unopt_elf_sha256: [0xd1; 32],
            unopt_elf_sha512: [0xd2; 64],
            supported_cpge_kinds: vec![2, 6],
            zero_axioms: true,
            full_executable_is_built_from: true,
            antt_core_both: true,
            require_guarantee_pin: true,
        })
        .is_err()
    );
    let mut tampered_kinds = std::fs::read(&manifest_path).unwrap();
    let idx_k = tampered_kinds
        .windows(4)
        .position(|w| w == [3, 1, 2, 6])
        .expect("canonical [3, 1, 2, 6] kinds vector in manifest");
    tampered_kinds[idx_k + 1] = 2;
    let wrong_kinds_manifest = dir.join("wrong_kinds.manifest");
    std::fs::write(&wrong_kinds_manifest, tampered_kinds).unwrap();
    assert_eq!(
        capgate()
            .args([
                "verify-receipt",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--jsonl",
                rattle_jsonl_path.to_str().unwrap(),
                "--sidecar",
                sidecar.to_str().unwrap(),
                "--trusted-history",
                sidecar.to_str().unwrap(),
                "--effective-intervals",
                intervals_file.to_str().unwrap(),
                "--strict-verdict",
                "--release-manifest",
                wrong_kinds_manifest.to_str().unwrap(),
                "--publisher-key",
                pub_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // 3c. Forged ELF digest (manifest signed for a different opt_elf_sha512) MUST fail closed (exit 2).
    let forged_body = RattleReleaseManifestBody::new(ReleaseManifestParams {
        target_triple: "x86_64-linux".into(),
        source_git_oid: [0x11; 20],
        rattle_git_oid: [0x22; 20],
        antt_git_oid: [0x33; 20],
        x86_model_git_oid: [0x44; 20],
        guarantee_claim_sha512: [0x55; 64],
        opt_elf_sha256: [0xc1; 32],
        opt_elf_sha512: [0xc3; 64],
        unopt_elf_sha256: [0xd1; 32],
        unopt_elf_sha512: [0xd2; 64],
        supported_cpge_kinds: vec![1, 2, 6],
        zero_axioms: true,
        full_executable_is_built_from: true,
        antt_core_both: true,
        require_guarantee_pin: true,
    })
    .unwrap();
    let forged_manifest = dir.join("forged_elf.manifest");
    std::fs::write(
        &forged_manifest,
        sign_release_manifest(&publisher, &forged_body)
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        capgate()
            .args([
                "verify-receipt",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--jsonl",
                rattle_jsonl_path.to_str().unwrap(),
                "--sidecar",
                sidecar.to_str().unwrap(),
                "--trusted-history",
                sidecar.to_str().unwrap(),
                "--effective-intervals",
                intervals_file.to_str().unwrap(),
                "--strict-verdict",
                "--release-manifest",
                forged_manifest.to_str().unwrap(),
                "--publisher-key",
                pub_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // 4. Sibling forensic entrypoint `capgate audit explain`:
    //    - ReferenceRust incident fails closed under `--strict-verdict`.
    //    - VerifiedRattleElf incident without `--strict-verdict` reports `"executable_verified": false`.
    //    - VerifiedRattleElf incident with `--strict-verdict --release-manifest --publisher-key`
    //      reports `"executable_verified": true` and records `release_manifest` & `publisher_key` SHA-512!
    let ref_inc = dir.join("ref_incident");
    let rattle_inc = dir.join("rattle_incident");
    let custody_dir = dir.join("strict_custody");
    std::fs::create_dir_all(&ref_inc).unwrap();
    std::fs::create_dir_all(&rattle_inc).unwrap();
    std::fs::copy(&jsonl, ref_inc.join("audit.jsonl")).unwrap();
    std::fs::copy(&sidecar, ref_inc.join("sidecar.bin")).unwrap();
    std::fs::copy(&rattle_jsonl_path, rattle_inc.join("audit.jsonl")).unwrap();
    std::fs::copy(&sidecar, rattle_inc.join("sidecar.bin")).unwrap();

    let interval_line = std::fs::read_to_string(&intervals_file).unwrap();
    let interval_parts: Vec<&str> = interval_line.split_whitespace().collect();
    let (valid_from, valid_until) = (interval_parts[2], interval_parts[3]);

    assert!(
        capgate()
            .args([
                "custody",
                "init",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--policy",
                dir.join("policy.bin").to_str().unwrap(),
                "--trust",
                dir.join("trust.bin").to_str().unwrap(),
                "--valid-from",
                valid_from,
                "--valid-until",
                valid_until,
                "--out",
                custody_dir.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // 4a. ReferenceRust incident MUST fail closed under `audit explain --strict-verdict`!
    assert_eq!(
        capgate()
            .args([
                "audit",
                "explain",
                ref_inc.to_str().unwrap(),
                "--trust",
                custody_dir.to_str().unwrap(),
                "--strict-verdict",
                "--release-manifest",
                manifest_path.to_str().unwrap(),
                "--publisher-key",
                pub_path.to_str().unwrap(),
                "--json",
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );

    // 4b. Without `--strict-verdict`, `executable_verified` MUST remain `false`.
    let non_strict_explain = capgate()
        .args([
            "audit",
            "explain",
            rattle_inc.to_str().unwrap(),
            "--trust",
            custody_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(non_strict_explain.status.success());
    let non_strict_json: serde_json::Value =
        serde_json::from_slice(&non_strict_explain.stdout).unwrap();
    assert_eq!(non_strict_json["coverage"]["executable_verified"], false);
    assert!(non_strict_json["inputs_sha512"]["release_manifest"].is_null());

    // 4c. With `--strict-verdict --release-manifest --publisher-key`, `executable_verified` is `true`
    //     and `inputs_sha512` records 128-hex-char SHA-512 digests for both inputs!
    let strict_explain = capgate()
        .args([
            "audit",
            "explain",
            rattle_inc.to_str().unwrap(),
            "--trust",
            custody_dir.to_str().unwrap(),
            "--strict-verdict",
            "--release-manifest",
            manifest_path.to_str().unwrap(),
            "--publisher-key",
            pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        strict_explain.status.success(),
        "audit explain strict-verdict failed: {}",
        String::from_utf8_lossy(&strict_explain.stderr)
    );
    let strict_json: serde_json::Value = serde_json::from_slice(&strict_explain.stdout).unwrap();
    assert_eq!(strict_json["coverage"]["executable_verified"], true);
    assert_eq!(strict_json["options"]["strict_verdict"], true);
    assert_eq!(
        strict_json["inputs_sha512"]["release_manifest"]
            .as_str()
            .unwrap()
            .len(),
        128
    );
    assert_eq!(
        strict_json["inputs_sha512"]["publisher_key"]
            .as_str()
            .unwrap()
            .len(),
        128
    );
}
