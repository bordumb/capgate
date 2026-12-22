//! CLI tests for `--read-log fast|strict`, `capgate read-log`, first-line `capgate run`
//! banner, one-time legacy upgrade hint, anti-downgrade controls, and offline reporting.

use crate::linked_projects::{REGISTRY_TEST_LOCK, TempDirGuard, run_capgate};
use capgate_protocol::{ObservationRelease, PolicyRecord, SCHEMA_VERSION_V3};
use std::fs;
use std::path::Path;

fn init_project_with(proj: &Path, extra: &[&str]) {
    let mut args = vec!["init", "--mode", "cooperative"];
    args.extend_from_slice(extra);
    let out = run_capgate(Some(proj), &args, &[]);
    assert!(
        out.status.success(),
        "capgate init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn init_read_log_flag_banner_and_anti_downgrade_controls() {
    let _lock = REGISTRY_TEST_LOCK.lock().unwrap();
    let tmp = TempDirGuard::new("cli-readlog-strict");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("src/a.txt"), "hi\n").unwrap();
    init_project_with(&proj, &["--read-log", "strict"]);

    // 1. `capgate run` rejects `--read-log` (cannot weaken mode from run flags).
    let bad_run = run_capgate(
        Some(&proj),
        &["run", "--allow", "src", "--read-log", "fast", "--", "true"],
        &[],
    );
    assert!(!bad_run.status.success(), "run must reject --read-log");

    // 2. `CAPGATE_READ_LOG=fast` env var is ignored; banner reports `read_log=strict` on line 1.
    let run_out = run_capgate(
        Some(&proj),
        &["run", "--allow", "src", "--read-only", "--", "true"],
        &[("CAPGATE_READ_LOG", "fast")],
    );
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    let first_line = stderr.lines().next().unwrap_or("");
    assert!(
        first_line.contains("read_log=strict"),
        "expected read_log=strict in first line, got: {first_line}"
    );

    // 3. `capgate read-log fast` fails closed inside an active session (`CAPGATE_SESSION_ID`).
    let inside = run_capgate(
        Some(&proj),
        &["read-log", "fast"],
        &[("CAPGATE_SESSION_ID", "0102030405060708090a0b0c0d0e0f10")],
    );
    assert!(
        !inside.status.success(),
        "read-log must refuse active session"
    );
}

#[test]
fn expert_home_read_log_rotation_updates_policy_and_custody() {
    let tmp = TempDirGuard::new("cli-readlog-rot");
    let (ws, home) = (tmp.path().join("ws"), tmp.path().join("home"));
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.txt"), "hello\n").unwrap();
    let (hs, wss) = (home.to_str().unwrap(), ws.to_str().unwrap());

    let init = run_capgate(
        None,
        &[
            "init",
            "--home",
            hs,
            "--workspace-dir",
            wss,
            "--mode",
            "cooperative",
            "--profile",
            "ed25519",
            "--read-log",
            "strict",
        ],
        &[],
    );
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let pol1 = PolicyRecord::decode_exact(&fs::read(home.join("policy.bin")).unwrap()).unwrap();
    assert_eq!(pol1.schema, SCHEMA_VERSION_V3);
    assert_eq!(
        pol1.observation.as_ref().unwrap().release(),
        ObservationRelease::Strict
    );

    // Rotate strict -> fast via `capgate read-log fast --home`.
    let rot = run_capgate(None, &["read-log", "fast", "--home", hs], &[]);
    assert!(
        rot.status.success(),
        "{}",
        String::from_utf8_lossy(&rot.stderr)
    );
    let pol2 = PolicyRecord::decode_exact(&fs::read(home.join("policy.bin")).unwrap()).unwrap();
    assert_eq!(pol2.epoch, 2);
    assert_eq!(
        pol2.observation.as_ref().unwrap().release(),
        ObservationRelease::Fast
    );
}

#[test]
fn legacy_project_prints_upgrade_hint_once_outside_project_folder() {
    let _lock = REGISTRY_TEST_LOCK.lock().unwrap();
    let tmp = TempDirGuard::new("cli-readlog-legacy");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("src/a.txt"), "hi\n").unwrap();
    // Initialize without --read-log (currently schema 2 legacy in Step 5).
    init_project_with(&proj, &[]);

    let entries_before: Vec<_> = fs::read_dir(&proj)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let run1 = run_capgate(
        Some(&proj),
        &["run", "--allow", "src", "--read-only", "--", "true"],
        &[],
    );
    assert!(
        run1.status.success(),
        "{}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let s1 = String::from_utf8_lossy(&run1.stderr);
    assert!(s1.lines().next().unwrap_or("").contains("read_log=legacy"));
    assert!(
        s1.contains("capgate read-log fast"),
        "first run should print hint: {s1}"
    );

    let run2 = run_capgate(
        Some(&proj),
        &["run", "--allow", "src", "--read-only", "--", "true"],
        &[],
    );
    assert!(run2.status.success());
    let s2 = String::from_utf8_lossy(&run2.stderr);
    assert!(
        !s2.contains("capgate read-log fast"),
        "second run must not repeat hint: {s2}"
    );

    // Project directory must remain untouched (no hint marker stored in project).
    let entries_after: Vec<_> = fs::read_dir(&proj)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries_before, entries_after);
}
