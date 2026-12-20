use super::*;

#[test]
fn secret_key_rejects_group_access() {
    let CliScenario {
        dir, pol, child, ..
    } = granted();
    // Secret key with group/world-readable mode 0644 rejected
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_key = dir.join("loose.key");
        std::fs::copy(dir.join("issuer.key"), &loose_key).unwrap();
        std::fs::set_permissions(&loose_key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            capgate()
                .args([
                    "revoke",
                    "--issuer-key",
                    loose_key.to_str().unwrap(),
                    "--target-chain",
                    child.to_str().unwrap(),
                    "--index",
                    "1",
                    "--policy",
                    pol.to_str().unwrap(),
                    "--out",
                    dir.join("loose_rev.bin").to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
    }
}
#[cfg(unix)]
#[test]
fn exported_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let CliScenario { jsonl, sidecar, .. } = exported();
    {
        // Exported files created with owner-only permissions (0600)
        assert_eq!(
            std::fs::metadata(&jsonl).unwrap().permissions().mode() & 0o077,
            0
        );
        assert_eq!(
            std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}

#[test]
fn keygen_rejects_identical_paths() {
    let dir = temp_dir("keygen");
    // Identical keygen paths rejected before creating files
    let dup_k = dir.join("dup.key");
    assert_eq!(
        capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                dup_k.to_str().unwrap(),
                "--out-pub",
                dup_k.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!dup_k.exists());
}

#[test]
fn exports_require_a_pair() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        jsonl,
        ..
    } = provisioned();
    // Unpaired --export-jsonl rejected
    assert_eq!(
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
                "--export-jsonl",
                jsonl.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn keygen_rejects_aliased_paths() {
    let dir = temp_dir("keygen");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).unwrap();
    // Aliased keygen paths (new.key vs ws/../new.key) rejected without creating either.
    let alias_k = dir.join("alias.key");
    let alias_k2 = ws.join("..").join("alias.key");
    assert_eq!(
        capgate()
            .args([
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                alias_k.to_str().unwrap(),
                "--out-pub",
                alias_k2.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!alias_k.exists());
}

#[test]
fn anchor_cannot_alias_audit_log() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        jsonl,
        sidecar,
        ..
    } = exported();
    // checkpoint --out-anchor == --export-jsonl rejected before mutation.
    let before_jsonl = std::fs::read_to_string(&jsonl).unwrap();
    assert_eq!(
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
                "--export-jsonl",
                jsonl.to_str().unwrap(),
                "--export-sidecar",
                sidecar.to_str().unwrap(),
                "--out-anchor",
                jsonl.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(std::fs::read_to_string(&jsonl).unwrap(), before_jsonl);
}

#[cfg(unix)]
#[test]
fn private_artifacts_require_exact_modes() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = granted();
    signed_revocation(&fixture);
    let rev = fixture.rev;
    assert_eq!(
        std::fs::metadata(&rev).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn signing_rejects_executable_secret() {
    let CliScenario {
        dir, pol, child, ..
    } = granted();
    use std::os::unix::fs::PermissionsExt;
    let key_0700 = dir.join("k700.key");
    std::fs::copy(dir.join("leaf.key"), &key_0700).unwrap();
    std::fs::set_permissions(&key_0700, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        capgate()
            .args([
                "sign-action",
                "--chain",
                child.to_str().unwrap(),
                "--leaf-key",
                key_0700.to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--seq",
                "9",
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                dir.join("should_not_exist.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[cfg(unix)]
#[test]
fn checkpoint_preserves_world_readable_anchor() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = provisioned();
    use std::os::unix::fs::PermissionsExt;
    // Pre-existing 0644 export path rejected without overwriting.
    let unsafe_anchor = dir.join("unsafe_anchor.txt");
    std::fs::write(&unsafe_anchor, "keepme").unwrap();
    std::fs::set_permissions(&unsafe_anchor, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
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
                "--out-anchor",
                unsafe_anchor.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(std::fs::read_to_string(&unsafe_anchor).unwrap(), "keepme");
}

#[test]
fn signing_preserves_input_keys() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        dir,
        ..
    } = keyed();
    keypair(&dir, "issuer");
    let root_key_before = std::fs::read(dir.join("root.key")).unwrap();
    assert_eq!(
        capgate()
            .args([
                "grant",
                "--root-key",
                dir.join("root.key").to_str().unwrap(),
                "--child-pub",
                dir.join("issuer.pub").to_str().unwrap(),
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--match",
                "prefix",
                "--scope",
                "src",
                "--mask",
                "1",
                "--not-before",
                &(now - 60).to_string(),
                "--exp",
                &(now + 600).to_string(),
                "--out",
                dir.join("root.key").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        std::fs::read(dir.join("root.key")).unwrap(),
        root_key_before
    );
}

#[cfg(unix)]
#[test]
fn signing_rejects_leaf_key_alias() {
    let CliScenario {
        dir, pol, child, ..
    } = granted();
    let hl_leaf = dir.join("leaf_hl.key");
    std::fs::hard_link(dir.join("leaf.key"), &hl_leaf).unwrap();
    let leaf_before = std::fs::read(dir.join("leaf.key")).unwrap();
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
                "10",
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                hl_leaf.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(std::fs::read(dir.join("leaf.key")).unwrap(), leaf_before);
    std::fs::remove_file(&hl_leaf).unwrap();
}

#[test]
fn provision_rejects_unsafe_destinations() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = keyed();
    let rp_before = std::fs::read(dir.join("root.pub")).unwrap();
    assert_eq!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                dir.join("never.db").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--out-policy",
                dir.join("root.pub").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(std::fs::read(dir.join("root.pub")).unwrap(), rp_before);
}

#[test]
fn provision_refuses_state_inside_workspace() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = keyed();
    assert_eq!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                ws.join("src/inside.db").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn relative_workspace_with_external_state() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = keyed();
    // Valid --workspace-dir . with DB in parent dir succeeds.
    assert!(
        capgate()
            .current_dir(&ws)
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                "../dot_parent.db",
                "--workspace-dir",
                ".",
            ])
            .status()
            .unwrap()
            .success()
    );
}

fn folds_case(dir: &std::path::Path) -> bool {
    let probe_lower = dir.join("caseprobe");
    let probe_upper = dir.join("CASEPROBE");
    std::fs::write(&probe_lower, b"x").unwrap();
    let folded = probe_upper.exists();
    std::fs::remove_file(&probe_lower).unwrap();
    folded
}

#[test]
fn case_insensitive_path_collisions() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = keyed();
    if !folds_case(&dir) {
        return;
    }
    assert_eq!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                dir.join("case.db").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--out-policy",
                dir.join("CASE.db").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!dir.join("case.db").exists());
}

#[test]
fn checkpoint_rejects_case_folded_anchor() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = provisioned();
    if !folds_case(&dir) {
        return;
    }
    assert_eq!(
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
                "--export-jsonl",
                dir.join("fresh").to_str().unwrap(),
                "--export-sidecar",
                dir.join("fresh.sc").to_str().unwrap(),
                "--out-anchor",
                dir.join("FRESH").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert!(!dir.join("fresh").exists());
}

#[test]
fn checkpoint_rejects_nonprivate_anchor() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = provisioned();
    // Exact 0600 enforced on pre-existing anchor file (0700 rejected).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let anchor_0700 = dir.join("anchor_0700.txt");
        std::fs::write(&anchor_0700, "keep0700").unwrap();
        std::fs::set_permissions(&anchor_0700, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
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
                    "--out-anchor",
                    anchor_0700.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert_eq!(std::fs::read_to_string(&anchor_0700).unwrap(), "keep0700");
    }
}

#[test]
fn checkpoint_rejects_database_companion() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = provisioned();
    let db_wal = dir.join("capgate.db-wal");
    assert_eq!(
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
                "--out-anchor",
                db_wal.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn provision_rejects_database_companion() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = keyed();
    assert_eq!(
        capgate()
            .args([
                "provision",
                "--audience",
                aud,
                "--workspace",
                ws_hex,
                "--profile",
                "default",
                "--mode",
                mode,
                "--epoch",
                "1",
                "--root-pub",
                dir.join("root.pub").to_str().unwrap(),
                "--gateway-pub",
                dir.join("gw.pub").to_str().unwrap(),
                "--valid-from",
                &(now - 600).to_string(),
                "--valid-until",
                &(now + 86_400).to_string(),
                "--state",
                dir.join("comp_test.db").to_str().unwrap(),
                "--workspace-dir",
                ws.to_str().unwrap(),
                "--out-policy",
                dir.join("comp_test.db-wal").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[cfg(unix)]
#[test]
fn signing_rejects_root_key_alias() {
    let CliScenario {
        dir, pol, child, ..
    } = granted();
    let hl_root = dir.join("root_unrelated_hl.bin");
    std::fs::hard_link(dir.join("root.key"), &hl_root).unwrap();
    let root_before = std::fs::read(dir.join("root.key")).unwrap();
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
                "99",
                "--tool",
                "read_file",
                "--path",
                "src/auth/login.rs",
                "--out",
                hl_root.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(std::fs::read(dir.join("root.key")).unwrap(), root_before);
    std::fs::remove_file(&hl_root).unwrap();
}

#[cfg(unix)]
#[test]
fn checkpoint_rejects_linked_gateway_key() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = provisioned();
    // 11c. Gateway key hard-linked into ws/src is rejected (nlink != 1).
    let gw_ws_hl = ws.join("src/gw_hl.key");
    std::fs::hard_link(dir.join("gw.key"), &gw_ws_hl).unwrap();
    assert_eq!(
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
            .code(),
        Some(2)
    );
    std::fs::remove_file(&gw_ws_hl).unwrap();
}

#[test]
fn exports_reject_workspace_destinations() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = provisioned();
    assert_eq!(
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
                "--export-jsonl",
                ws.join("src/j.jsonl").to_str().unwrap(),
                "--export-sidecar",
                dir.join("sc_ok.bin").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn exports_reject_directory_sidecar() {
    let CliScenario {
        aud,
        ws_hex,
        dir,
        ws,
        db,
        ..
    } = provisioned();
    assert_eq!(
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
                "--export-jsonl",
                dir.join("j_ok.jsonl").to_str().unwrap(),
                "--export-sidecar",
                ws.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn unicode_database_alias_leaves_no_state() {
    let CliScenario {
        now,
        aud,
        ws_hex,
        mode,
        dir,
        ws,
        ..
    } = keyed();
    // APFS Unicode companion test: café.db + CAFÉ.db-wal leaves NO DB behind.
    let u_p1 = dir.join("caféprobe");
    let u_p2 = dir.join("CAFÉprobe");
    std::fs::write(&u_p1, b"x").unwrap();
    let u_ci = u_p2.exists();
    let _ = std::fs::remove_file(&u_p1);
    if u_ci {
        let cafe_db = dir.join("café.db");
        let cafe_wal_out = dir.join("CAFÉ.db-wal");
        assert_eq!(
            capgate()
                .args([
                    "provision",
                    "--audience",
                    aud,
                    "--workspace",
                    ws_hex,
                    "--profile",
                    "default",
                    "--mode",
                    mode,
                    "--epoch",
                    "1",
                    "--root-pub",
                    dir.join("root.pub").to_str().unwrap(),
                    "--gateway-pub",
                    dir.join("gw.pub").to_str().unwrap(),
                    "--valid-from",
                    &(now - 600).to_string(),
                    "--valid-until",
                    &(now + 86_400).to_string(),
                    "--state",
                    cafe_db.to_str().unwrap(),
                    "--workspace-dir",
                    ws.to_str().unwrap(),
                    "--out-policy",
                    cafe_wal_out.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        assert!(!cafe_db.exists());
        assert!(!cafe_wal_out.exists());
    }
}
