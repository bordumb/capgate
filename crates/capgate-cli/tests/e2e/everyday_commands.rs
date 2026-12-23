//! Everyday `run --allow` on a real enforced Linux or macOS host (`Spec 0029 §2.2`, `Spec 0033 §7`).
#![cfg(any(target_os = "linux", target_os = "macos"))]

use crate::linked_projects::*;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

fn enforced_ready() -> bool {
    let caps = capgate_files::HostContainmentCapabilities::probe();
    let required = std::env::var("CAPGATE_REQUIRE_LINUX_ENFORCED").as_deref() == Ok("1");
    assert!(
        caps.enforced_ready() || !required,
        "missing enforced prerequisites: {:?}",
        caps.missing_enforced_prerequisites()
    );
    caps.enforced_ready()
}

/// Project with a secret, a sibling folder and a symlink outside the allowed `src/auth`.
fn link_enforced_project(tmp: &Path) -> (PathBuf, LinkedProjectCleanup) {
    let (proj, mut cleanup) = setup_dirty_project(tmp);
    fs::write(proj.join(".env"), "PROD_KEY=do-not-leak\n").expect("env");
    fs::create_dir_all(proj.join("src/other")).expect("sibling");
    fs::write(proj.join("src/other/private.rs"), "TOP_SECRET\n").expect("private");
    let init = run_capgate(Some(&proj), &["init", "--mode", "enforced", "--json"], &[]);
    assert!(init.status.success(), "{}", stderr_of(&init));
    cleanup.track_home(PathBuf::from(json_out(&init)["home_dir"].as_str().unwrap()));
    (proj, cleanup)
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn run_sh(proj: &Path, script: &str) -> Output {
    run_capgate(
        Some(proj),
        &["run", "--allow", "src/auth", "--", "/bin/sh", "-c", script],
        &[],
    )
}

/// Run `script` successfully and return the short session id from the banner.
fn run_ok(proj: &Path, script: &str) -> (String, Output) {
    let out = run_sh(proj, script);
    let err = stderr_of(&out);
    assert!(out.status.success(), "{err}");
    let sid = err.split("session=").nth(1).expect("banner")[..8].to_owned();
    (sid, out)
}

fn apply(proj: &Path, sid: &str) -> Output {
    let review = json_err(&run_capgate(Some(proj), &["review", sid, "--json"], &[]));
    let rev = review["next_command"][4].as_str().expect("review id");
    run_capgate(Some(proj), &["review", sid, "--apply", rev, "--json"], &[])
}

#[test]
fn sec22_enforced_run_allow_starts_when_project_has_files_outside_allowed_folder() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-everyday");
    let (proj, _cleanup) = link_enforced_project(tmp.path());
    let (sid, out) = run_ok(
        &proj,
        &format!(
            "cat src/auth/login.rs; ls -A . src; \
             ! cat .env && ! cat src/other/private.rs && ! cat '{}/.env' && \
             echo '// ok' >> src/auth/login.rs",
            proj.display()
        ),
    );
    let seen = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(seen.contains("pub fn login()"), "{seen}");
    for hidden in ["do-not-leak", "TOP_SECRET", ".env", "other"] {
        assert!(!seen.contains(hidden), "leaked {hidden}: {seen}");
    }
    let applied = apply(&proj, &sid);
    assert!(applied.status.success(), "{}", stderr_of(&applied));
    assert_eq!(
        fs::read_to_string(proj.join("src/auth/login.rs")).unwrap(),
        "pub fn login() {}\n// ok\n"
    );
    assert_eq!(
        fs::read_to_string(proj.join(".env")).unwrap(),
        "PROD_KEY=do-not-leak\n"
    );
}

#[test]
fn sec22_owner_edit_during_enforced_run_is_a_conflict_at_apply() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-live-edit");
    let (proj, _cleanup) = link_enforced_project(tmp.path());
    let (sid, _) = run_ok(&proj, "echo '// agent' >> src/auth/login.rs");
    fs::write(proj.join("src/auth/login.rs"), "// owner\n").unwrap();
    let applied = apply(&proj, &sid);
    assert_eq!(
        json_err(&applied)["code"].as_str(),
        Some("writeback_conflict")
    );
    assert_eq!(
        fs::read_to_string(proj.join("src/auth/login.rs")).unwrap(),
        "// owner\n"
    );
}

/// Each session must leave the gateway state ready for the next one (`Spec 0029 §2.3`).
#[test]
fn sec23_enforced_runs_repeat_without_an_apply_in_between() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-repeat");
    let (proj, _cleanup) = link_enforced_project(tmp.path());
    for _ in 0..3 {
        let (_, out) = run_ok(&proj, "cat src/auth/login.rs");
        assert_eq!(out.stdout, b"pub fn login() {}\n");
    }
}

/// Start a long session and return it with its short id and piped stdout.
fn spawn_run(proj: &Path, script: &str) -> (Child, String, impl BufRead + use<>) {
    let mut run = Command::new(bin())
        .args(["run", "--allow", "src/auth", "--", "/bin/sh", "-c", script])
        .current_dir(proj)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");
    let mut stderr = BufReader::new(run.stderr.take().unwrap());
    let banner = next_line(&mut stderr);
    let sid = banner.split("session=").nth(1).expect("banner")[..8].to_owned();
    // Keep draining stderr so the session never sees a closed pipe.
    std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    let out = BufReader::new(run.stdout.take().unwrap());
    (run, sid, out)
}

fn next_line(out: &mut impl BufRead) -> String {
    let mut line = String::new();
    out.read_line(&mut line).expect("session output");
    line
}

/// The banner promises that another terminal can stop a running session (`§3.5`).
#[test]
fn sec35_revoke_ends_reads_in_a_running_enforced_session() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-revoke");
    let (proj, _cleanup) = link_enforced_project(tmp.path());
    let (mut run, sid, mut out) = spawn_run(
        &proj,
        "cat src/auth/login.rs; i=0; \
         while cat src/auth/login.rs >/dev/null 2>&1 && [ $i -lt 60 ]; do \
         i=$((i+1)); sleep 0.1; done; echo stopped=$i",
    );
    assert_eq!(next_line(&mut out), "pub fn login() {}\n");
    let revoked = run_capgate(Some(&proj), &["revoke", &sid, "--json"], &[]);
    let last = next_line(&mut out);
    let _ = run.wait();
    assert!(revoked.status.success(), "{}", stderr_of(&revoked));
    assert_ne!(last, "stopped=60\n", "reads continued after revoke");
    // The state is free again, and a new session has its own grant.
    let (_, next) = run_ok(&proj, "cat src/auth/login.rs");
    assert_eq!(next.stdout, b"pub fn login() {}\n");
}

#[test]
fn sec23_enforced_run_starts_after_the_previous_one_was_killed() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-killed");
    let (proj, _cleanup) = link_enforced_project(tmp.path());
    let (mut run, sid, mut out) = spawn_run(&proj, "cat src/auth/login.rs; exec sleep 30");
    assert_eq!(next_line(&mut out), "pub fn login() {}\n");
    run.kill().expect("kill supervisor");
    run.wait().expect("reap supervisor");
    // The dead session's published gateway is stale, so this must reach the state directly.
    let revoked = run_capgate(Some(&proj), &["revoke", &sid, "--json"], &[]);
    assert!(revoked.status.success(), "{}", stderr_of(&revoked));
    let (_, next) = run_ok(&proj, "cat src/auth/login.rs");
    assert_eq!(next.stdout, b"pub fn login() {}\n");
}

fn session_row(proj: &Path, sid: &str) -> (serde_json::Value, String) {
    let link = json_out(&run_capgate(Some(proj), &["init", "--json"], &[]));
    let home = link["home_dir"].as_str().expect("home").to_owned();
    let list = ["session", "list", "--home", &home];
    let text = run_capgate(Some(proj), &list, &[]);
    let rows = json_out(&run_capgate(
        Some(proj),
        &[&list[..], &["--json"]].concat(),
        &[],
    ));
    let mut rows = rows.as_array().expect("rows").iter();
    let row = rows.find(|r| r["session_id"].as_str().unwrap().starts_with(sid));
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    let line = text.lines().find(|l| l.starts_with(sid)).expect("line");
    (row.expect("row").clone(), line.to_owned())
}

/// A killed supervisor takes unsaved edits with it, and review must say so (`Spec 0039 §2.1`).
#[test]
fn sec21_changes_lost_when_capgate_is_killed_are_reported_and_never_reviewed() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-lost");
    let (proj, _cleanup) = link_enforced_project(tmp.path());
    let (mut run, sid, mut out) = spawn_run(
        &proj,
        "echo work > src/auth/b.txt; echo written; exec sleep 60",
    );
    assert_eq!(next_line(&mut out), "written\n");
    let early = json_err(&run_capgate(Some(&proj), &["review", &sid, "--json"], &[]));
    assert_eq!(early["code"].as_str(), Some("session_still_running"));
    assert_eq!(session_row(&proj, &sid).0["changes_lost"], false);

    run.kill().expect("kill supervisor");
    run.wait().expect("reap supervisor");
    // The output closes once the kernel has ended everything in the session.
    std::io::copy(&mut out, &mut std::io::sink()).expect("drain");
    for args in [
        &["review", "--json"][..],
        &["review", &sid, "--json"],
        &["review", &sid, "--discard", "--json"],
    ] {
        let refused = run_capgate(Some(&proj), args, &[]);
        assert_eq!(refused.status.code(), Some(2), "{args:?}");
        let error = json_err(&refused);
        assert_eq!(error["code"].as_str(), Some("session_changes_lost"));
        assert_eq!(
            error["message"].as_str(),
            Some("Capgate stopped before it could save this session's changes. They are lost.")
        );
    }
    let (row, line) = session_row(&proj, &sid);
    assert_eq!(row["changes_lost"], true);
    assert_eq!(row["status"], "active", "review froze a lost session");
    assert!(row["review_id"].is_null(), "{row}");
    assert!(line.contains(" lost "), "{line}");

    // A session that ended normally still says that nothing changed, and is found without an id.
    let (idle, _) = run_ok(&proj, "cat src/auth/login.rs");
    let review = run_capgate(Some(&proj), &["review"], &[]);
    let shown = String::from_utf8_lossy(&review.stdout).into_owned() + &stderr_of(&review);
    assert!(shown.contains("0 changed path(s)"), "{shown}");
    let (row, _) = session_row(&proj, &idle);
    assert_eq!(row["changes_lost"], false);
    assert_eq!(row["status"], "frozen");
}
