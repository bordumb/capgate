//! End-to-end Linux (FUSE + namespaces) and macOS (FSKit v3 + Seatbelt) conformance tests for
//! recursive scope exclusions, lazy backing-tree reads, mid-session host swap detection (`ESTALE`),
//! bounded descriptor pools (`RLIMIT_NOFILE`), mid-stream revocation, delta apply conflicts, and
//! large-tree bounded-memory startup (`Spec 0037 §7`).
#![cfg(any(target_os = "linux", target_os = "macos"))]

use crate::linked_projects::*;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Instant;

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

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn link_enforced(proj: &Path, cleanup: &mut LinkedProjectCleanup) -> (PathBuf, String, String) {
    let init = run_capgate(Some(proj), &["init", "--mode", "enforced", "--json"], &[]);
    assert!(init.status.success(), "{}", stderr_of(&init));
    let doc = json_out(&init);
    let home = PathBuf::from(doc["home_dir"].as_str().unwrap());
    let audience = doc["audience"].as_str().unwrap().to_owned();
    let workspace_id = doc["workspace_id"].as_str().unwrap().to_owned();
    cleanup.track_home(home.clone());
    (home, audience, workspace_id)
}

fn apply_session(proj: &Path, sid: &str) -> Output {
    let review = json_err(&run_capgate(Some(proj), &["review", sid, "--json"], &[]));
    let rev = review["next_command"][4].as_str().expect("review id");
    run_capgate(Some(proj), &["review", sid, "--apply", rev, "--json"], &[])
}

fn next_line(out: &mut impl BufRead) -> String {
    let mut line = String::new();
    out.read_line(&mut line).expect("session output");
    line
}

fn spawn_session(proj: &Path, args: &[&str]) -> (Child, String, impl BufRead + use<>) {
    let mut run = Command::new(bin())
        .args(args)
        .current_dir(proj)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn capgate run");
    let mut stderr = BufReader::new(run.stderr.take().unwrap());
    let banner = next_line(&mut stderr);
    let sid = banner
        .split("session=")
        .nth(1)
        .unwrap_or_else(|| panic!("expected session banner, got: {banner}"))[..8]
        .to_owned();
    std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    let out = BufReader::new(run.stdout.take().unwrap());
    (run, sid, out)
}

fn seed_exclusion_repo(proj: &Path) {
    fs::create_dir_all(proj.join("src/api/private")).unwrap();
    fs::create_dir_all(proj.join("src/billing/private")).unwrap();
    fs::create_dir_all(proj.join("apps/Messages")).unwrap();
    fs::create_dir_all(proj.join("apps/Mail")).unwrap();
    for (rel, body) in [
        (".env", "ROOT_SECRET=leak0\n"),
        (".env.local", "ROOT_LOCAL=leak1\n"),
        ("src/.env", "SRC_SECRET=leak2\n"),
        ("src/api/.env.local", "API_SECRET=leak3\n"),
        ("src/api/.env.swp", "SWP_SECRET=leak4\n"),
        ("src/billing/private/keys.pem", "PRIV_KEY=leak5\n"),
        ("src/api/private/token.txt", "PRIV_TOK=leak6\n"),
        ("apps/Messages/chat.db", "MSG_DB=leak7\n"),
        ("src/env.rs", "pub fn load_env() {}\n"),
        ("src/private_helpers.rs", "pub fn helper() {}\n"),
        ("apps/Mail/inbox.txt", "hello mail\n"),
    ] {
        fs::write(proj.join(rel), body).unwrap();
    }
}

fn assert_invalid_exclusion_cli_forms(proj: &Path) {
    let bare_dot = run_capgate(Some(proj), &["run", "--allow", ".", "--", "true"], &[]);
    assert_eq!(
        bare_dot.status.code(),
        Some(125),
        "{}",
        stderr_of(&bare_dot)
    );
    assert!(
        stderr_of(&bare_dot).contains("--except"),
        "{}",
        stderr_of(&bare_dot)
    );
    for bad_glob in ["*secret", "a*b", "foo?.env", "src/**/*.env", "src/*.env"] {
        let bad = run_capgate(
            Some(proj),
            &["run", "--allow", "src", "--except", bad_glob, "--", "true"],
            &[],
        );
        assert_eq!(
            bad.status.code(),
            Some(125),
            "{bad_glob}: {}",
            stderr_of(&bad)
        );
        assert!(
            stderr_of(&bad).contains("unsupported wildcard"),
            "{bad_glob}"
        );
    }
}

fn assert_src_exclusions_session(proj: &Path) {
    let script = "set -e; cat src/env.rs; cat src/private_helpers.rs; \
        echo LIST_SRC=$(ls -A src | tr '\\n' ','); \
        echo LIST_API=$(ls -A src/api | tr '\\n' ','); \
        ! cat src/.env 2>/dev/null; ! cat src/api/.env.local 2>/dev/null; \
        ! cat src/api/.env.swp 2>/dev/null; ! cat src/billing/private/keys.pem 2>/dev/null; \
        ! sh -c 'echo x > src/.env.local' 2>/dev/null; \
        echo tmp > src/tmp.txt; ! mv src/tmp.txt src/.env 2>/dev/null; \
        echo ENV_CHECK=${SECRET_FROM_DOTENV:-SCRUBBED}";
    let args = [
        "run", "--allow", "src", "--except", ".env*", "--except", "private", "--", "/bin/sh", "-c",
        script,
    ];
    let out = run_capgate(
        Some(proj),
        &args,
        &[("SECRET_FROM_DOTENV", "super-secret-value-999")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr={}\nstdout={stdout}",
        stderr_of(&out)
    );
    assert!(stdout.contains("pub fn load_env()") && stdout.contains("pub fn helper()"));
    assert!(stdout.contains("ENV_CHECK=SCRUBBED"), "{stdout}");
    for leaked in [
        "leak0",
        "leak2",
        "leak3",
        "leak4",
        "leak5",
        "super-secret-value-999",
        ".env",
        "private,",
    ] {
        assert!(!stdout.contains(leaked), "leaked '{leaked}' in:\n{stdout}");
    }
}

fn assert_whole_tree_exclusions_session(proj: &Path) {
    let script = "set -e; cat src/env.rs; cat apps/Mail/inbox.txt; \
        echo LIST_ROOT=$(ls -A . | tr '\\n' ','); \
        echo LIST_APPS=$(ls -A apps | tr '\\n' ','); \
        ! cat .env 2>/dev/null; ! cat .env.local 2>/dev/null; \
        ! cat src/api/.env.local 2>/dev/null; ! cat src/billing/private/keys.pem 2>/dev/null; \
        ! cat apps/Messages/chat.db 2>/dev/null; ! sh -c 'echo x > .env.new' 2>/dev/null; \
        echo ENV_CHECK=${SECRET_FROM_DOTENV:-SCRUBBED}";
    let args = [
        "run",
        "--allow",
        ".",
        "--except",
        ".env*",
        "--except",
        "private",
        "--except",
        "apps/Messages",
        "--",
        "/bin/sh",
        "-c",
        script,
    ];
    let out = run_capgate(
        Some(proj),
        &args,
        &[("SECRET_FROM_DOTENV", "super-secret-value-999")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr={}\nstdout={stdout}",
        stderr_of(&out)
    );
    assert!(stdout.contains("hello mail") && stdout.contains("ENV_CHECK=SCRUBBED"));
    for leaked in [".env", "Messages", "private,", "leak"] {
        assert!(!stdout.contains(leaked), "leaked '{leaked}' in:\n{stdout}");
    }
}

#[test]
fn enforced_recursive_exclusions_and_whole_tree_match_across_macos_and_linux() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-exclusions");
    let proj = tmp.path().join("repo");
    seed_exclusion_repo(&proj);
    let mut cleanup = LinkedProjectCleanup::new(&proj);
    let (home, audience, workspace_id) = link_enforced(&proj, &mut cleanup);

    assert_invalid_exclusion_cli_forms(&proj);
    assert_src_exclusions_session(&proj);
    assert_whole_tree_exclusions_session(&proj);

    let verify = run_capgate(
        Some(&proj),
        &[
            "verify-receipt",
            "--audience",
            &audience,
            "--workspace",
            &workspace_id,
            "--jsonl",
            home.join("audit/audit.jsonl").to_str().unwrap(),
            "--sidecar",
            home.join("audit/sidecar.bin").to_str().unwrap(),
            "--trusted-history",
            home.join("custody/history.bin").to_str().unwrap(),
            "--effective-intervals",
            home.join("custody/intervals.txt").to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(verify.status.success(), "{}", stderr_of(&verify));
    let report = json_out(&verify);
    assert!(report["denied"].as_u64().unwrap_or(0) >= 2, "{report}");
}

fn seed_symlink_bypass_repo(proj: &Path) {
    fs::create_dir_all(proj.join("src/sub")).unwrap();
    fs::create_dir_all(proj.join("src/private")).unwrap();
    fs::write(proj.join("src/.env"), "ENV_TOP_SECRET=do-not-read\n").unwrap();
    fs::write(
        proj.join("src/private/key.pem"),
        "PEM_TOP_SECRET=do-not-read\n",
    )
    .unwrap();
    fs::write(proj.join("src/ok.txt"), "safe content\n").unwrap();
    symlink(".env", proj.join("src/alias.txt")).unwrap();
    symlink("../private/key.pem", proj.join("src/sub/hop")).unwrap();
}

#[test]
fn enforced_symlink_and_hardlink_exclusion_bypasses_fail_closed() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-symlink-hardlink");
    let proj = tmp.path().join("repo");
    seed_symlink_bypass_repo(&proj);
    let mut cleanup = LinkedProjectCleanup::new(&proj);
    let _home = link_enforced(&proj, &mut cleanup);

    let bad_sym = run_capgate(
        Some(&proj),
        &[
            "run",
            "--allow",
            "src",
            "--except",
            ".env*",
            "--except",
            "private",
            "--",
            "/bin/sh",
            "-c",
            "cat src/alias.txt src/sub/hop",
        ],
        &[],
    );
    assert_eq!(bad_sym.status.code(), Some(125));
    assert!(!String::from_utf8_lossy(&bad_sym.stdout).contains("do-not-read"));
    assert!(stderr_of(&bad_sym).contains("symlink traverses excluded path"));

    fs::remove_file(proj.join("src/alias.txt")).unwrap();
    fs::remove_file(proj.join("src/sub/hop")).unwrap();
    assert_hardlink_and_excluded_rename_fail_closed(&proj);
}

fn assert_hardlink_and_excluded_rename_fail_closed(proj: &Path) {
    let script = format!(
        "set -e; cat src/ok.txt; ! ln '{}/src/.env' /tmp/escaped-env 2>/dev/null; \
         ! ln src/ok.txt src/ok_hardlink.txt 2>/dev/null; \
         echo ok > src/ok.txt; ! mv src/ok.txt src/.env.local 2>/dev/null",
        proj.display()
    );
    let out = run_capgate(
        Some(proj),
        &[
            "run", "--allow", "src", "--except", ".env*", "--except", "private", "--", "/bin/sh",
            "-c", &script,
        ],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr={}\nstdout={stdout}",
        stderr_of(&out)
    );
    assert!(stdout.contains("safe content") && !stdout.contains("do-not-read"));
    assert_eq!(
        fs::read_to_string(proj.join("src/.env")).unwrap(),
        "ENV_TOP_SECRET=do-not-read\n"
    );
}

#[test]
fn enforced_mid_session_host_swap_estale_and_low_nofile_descriptor_pool() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-estale-nofile");
    let proj = tmp.path().join("repo");
    fs::create_dir_all(proj.join("app/many")).unwrap();
    let outside = tmp.path().join("outside_secret.txt");
    fs::write(&outside, "OUTSIDE_SECRET_SWAP\n").unwrap();
    fs::write(proj.join("app/swap.txt"), "initial-bytes-12345\n").unwrap();
    fs::write(proj.join("app/inplace.txt"), "AAAA-original-data!\n").unwrap();
    for i in 0..600usize {
        fs::write(
            proj.join(format!("app/many/f{i:04}.txt")),
            format!("v{i}\n"),
        )
        .unwrap();
    }
    let mut cleanup = LinkedProjectCleanup::new(&proj);
    let _home = link_enforced(&proj, &mut cleanup);

    assert_mid_session_swap_and_overwrite_estale(&proj, &outside);
    fs::remove_file(proj.join("app/swap.txt")).unwrap();
    assert_low_nofile_reads_600_files(&proj);
}

fn assert_mid_session_swap_and_overwrite_estale(proj: &Path, outside: &Path) {
    let (mut run, _sid, mut out) = spawn_session(
        proj,
        &[
            "run",
            "--allow",
            "app",
            "--read-only",
            "--",
            "/bin/sh",
            "-c",
            "cat app/swap.txt; echo READY; sleep 1.2; \
             if cat app/swap.txt 2>/dev/null; then echo LEAK_SWAP; else echo BLOCKED_SWAP; fi; \
             if cat app/inplace.txt 2>/dev/null; then echo LEAK_INPLACE; else echo BLOCKED_INPLACE; fi",
        ],
    );
    assert_eq!(next_line(&mut out), "initial-bytes-12345\n");
    assert_eq!(next_line(&mut out), "READY\n");
    fs::remove_file(proj.join("app/swap.txt")).unwrap();
    symlink(outside, proj.join("app/swap.txt")).unwrap();
    fs::write(proj.join("app/inplace.txt"), "BBBB-mutated!-data!\n").unwrap();
    let _ = Command::new("touch")
        .args([
            "-t",
            "203001010000",
            proj.join("app/inplace.txt").to_str().unwrap(),
        ])
        .status();
    assert_eq!(next_line(&mut out), "BLOCKED_SWAP\n");
    assert_eq!(next_line(&mut out), "BLOCKED_INPLACE\n");
    assert!(run.wait().unwrap().success());
}

fn assert_low_nofile_reads_600_files(proj: &Path) {
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            "ulimit -n 256 && exec \"$0\" run --allow app --read-only -- /bin/sh -c 'count=0; for f in app/many/f*.txt; do cat \"$f\" >/dev/null || exit 1; count=$((count+1)); done; echo READ_COUNT=$count'",
            bin(),
        ])
        .current_dir(proj)
        .output()
        .expect("run capgate under ulimit -n 256");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout={stdout}\nstderr={}",
        stderr_of(&out)
    );
    assert!(stdout.contains("READ_COUNT=600"), "{stdout}");
}

fn create_sparse_large_file(
    path: &Path,
    total_bytes: u64,
    head_marker: &[u8],
    mid_offset: u64,
    mid_marker: &[u8],
) {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    f.set_len(total_bytes).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(head_marker).unwrap();
    f.seek(SeekFrom::Start(mid_offset)).unwrap();
    f.write_all(mid_marker).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn enforced_large_file_mid_stream_revocation_delta_apply_conflict_and_enospc() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-large-revoke-delta");
    let proj = tmp.path().join("repo");
    fs::create_dir_all(proj.join("app")).unwrap();
    create_sparse_large_file(
        &proj.join("app/fixture.bin"),
        512 * 1024 * 1024,
        b"HEAD_MARKER_512M",
        256 * 1024 * 1024,
        b"MID_SLICE_256MIB",
    );
    fs::write(proj.join("app/config.toml"), "port = 8080\n").unwrap();
    let mut cleanup = LinkedProjectCleanup::new(&proj);
    let _home = link_enforced(&proj, &mut cleanup);

    assert_mid_stream_512mib_revocation(&proj);
    assert_oversized_write_and_delta_apply(&proj);
    assert_delta_concurrent_host_conflict(&proj);
}

fn assert_mid_stream_512mib_revocation(proj: &Path) {
    let py_stream = r#"
import os, time
fd = os.open('app/fixture.bin', os.O_RDONLY)
assert os.pread(fd, 16, 0) == b'HEAD_MARKER_512M'
print('OPEN_OK', flush=True)
denied = False
for _ in range(100):
    try:
        assert os.pread(fd, 65536, 256 * 1024 * 1024)[:16] == b'MID_SLICE_256MIB'
        time.sleep(0.05)
    except OSError:
        denied = True
        break
os.close(fd)
print('MID_STREAM_REVOKED' if denied else 'STILL_READABLE', flush=True)
"#;
    let (mut run, sid, mut out) = spawn_session(
        proj,
        &[
            "run",
            "--allow",
            "app",
            "--read-only",
            "--",
            "/usr/bin/python3",
            "-c",
            py_stream,
        ],
    );
    assert_eq!(next_line(&mut out), "OPEN_OK\n");
    let rev = run_capgate(Some(proj), &["revoke", &sid, "--json"], &[]);
    assert!(rev.status.success(), "{}", stderr_of(&rev));
    assert_eq!(next_line(&mut out), "MID_STREAM_REVOKED\n");
    let _ = run.wait();
}

fn assert_oversized_write_and_delta_apply(proj: &Path) {
    let py_edit = r#"
import os
open('app/config.toml', 'w').write('port = 9090\n')
fd = os.open('app/too_big.bin', os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
try:
    trunc_err = False
    try:
        os.ftruncate(fd, 64 * 1024 * 1024 + 1)
    except OSError:
        trunc_err = True
    assert trunc_err
    pwrite_err = False
    try:
        os.pwrite(fd, b'x', 64 * 1024 * 1024)
    except OSError:
        pwrite_err = True
    assert pwrite_err
finally:
    os.close(fd)
os.unlink('app/too_big.bin')
assert open('app/config.toml').read() == 'port = 9090\n'
"#;
    let out = run_capgate(
        Some(proj),
        &[
            "run",
            "--allow",
            "app",
            "--",
            "/usr/bin/python3",
            "-c",
            py_edit,
        ],
        &[],
    );
    let err = stderr_of(&out);
    assert!(out.status.success(), "{err}");
    let sid = err.split("session=").nth(1).expect("banner")[..8].to_owned();
    let applied = apply_session(proj, &sid);
    assert!(applied.status.success(), "{}", stderr_of(&applied));
    assert_eq!(
        fs::read_to_string(proj.join("app/config.toml")).unwrap(),
        "port = 9090\n"
    );
}

fn assert_delta_concurrent_host_conflict(proj: &Path) {
    let out = run_capgate(
        Some(proj),
        &[
            "run",
            "--allow",
            "app",
            "--",
            "/bin/sh",
            "-c",
            "echo 'port = 7070' > app/config.toml",
        ],
        &[],
    );
    let err = stderr_of(&out);
    assert!(out.status.success(), "{err}");
    let sid = err.split("session=").nth(1).expect("banner")[..8].to_owned();
    fs::write(proj.join("app/config.toml"), "port = 9999\n").unwrap();
    let refused = apply_session(proj, &sid);
    assert_eq!(
        json_err(&refused)["code"].as_str(),
        Some("writeback_conflict")
    );
    assert_eq!(
        fs::read_to_string(proj.join("app/config.toml")).unwrap(),
        "port = 9999\n"
    );
}

fn populate_large_benchmark_tree(app: &Path) {
    fs::create_dir_all(app).unwrap();
    for i in 0..4usize {
        create_sparse_large_file(
            &app.join(format!("fixture_{i}.bin")),
            512 * 1024 * 1024,
            b"BIG_HEAD_MARKER!",
            256 * 1024 * 1024,
            b"BIG_MID_SLICE64K",
        );
    }
    for d in 0..200usize {
        let sub = app.join(format!("d{d:03}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..100usize {
            fs::write(sub.join(format!("f{f:03}.txt")), b"line1\nline2\n").unwrap();
        }
    }
    let priv_dir = app.join("private");
    for d in 0..100usize {
        let sub = priv_dir.join(format!("p{d:03}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..100usize {
            fs::write(sub.join(format!("s{f:03}.txt")), b"SECRET_PRUNED\n").unwrap();
        }
    }
}

const MEASURE_LARGE_TREE_PY: &str = r#"
import resource, subprocess, sys, time
bin_path = sys.argv[1]
t0 = time.time()
child_script = """
import os, time
print(f"CHILD_START={time.time():.6f}", flush=True)
fd = os.open("app/fixture_0.bin", os.O_RDONLY)
chunk = os.pread(fd, 65536, 256 * 1024 * 1024)
os.close(fd)
assert chunk[:16] == b"BIG_MID_SLICE64K", chunk[:16]
with open("app/d000/f000.txt", "w") as f:
    f.write("line1\\nline2_edited\\nline3_added\\n")
"""
proc = subprocess.run(
    [bin_path, "run", "--allow", "app", "--except", "private", "--", "/usr/bin/python3", "-c", child_script],
    capture_output=True, text=True,
)
t1 = time.time()
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
rss_bytes = ru.ru_maxrss if sys.platform == "darwin" else ru.ru_maxrss * 1024
startup_s = t1 - t0
for line in proc.stdout.splitlines():
    if line.startswith("CHILD_START="):
        startup_s = max(0.0, float(line.split("=", 1)[1]) - t0)
print(f"STARTUP_S={startup_s:.4f}")
print(f"RSS_MIB={rss_bytes / (1024 * 1024):.2f}")
for line in proc.stderr.splitlines():
    if "session=" in line:
        print(f"BANNER={line}")
if proc.returncode != 0:
    print(proc.stderr, file=sys.stderr)
    sys.exit(proc.returncode)
"#;

#[test]
fn enforced_large_tree_bounded_rss_and_fast_startup() {
    if !enforced_ready() {
        return;
    }
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("enforced-2gb-20k");
    let proj = tmp.path().join("repo");
    populate_large_benchmark_tree(&proj.join("app"));
    let mut cleanup = LinkedProjectCleanup::new(&proj);
    let _home = link_enforced(&proj, &mut cleanup);

    let wall0 = Instant::now();
    let out = Command::new("/usr/bin/python3")
        .args(["-c", MEASURE_LARGE_TREE_PY, bin()])
        .current_dir(&proj)
        .output()
        .expect("run 2GB/20k measurement");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "failed after {:?}:\n{stdout}\n{}",
        wall0.elapsed(),
        stderr_of(&out)
    );

    let parse_f64 = |prefix: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or_else(|| panic!("missing {prefix} in:\n{stdout}"))
    };
    let startup_s = parse_f64("STARTUP_S=");
    let rss_mib = parse_f64("RSS_MIB=");
    let banner = stdout
        .lines()
        .find_map(|l| l.strip_prefix("BANNER="))
        .unwrap();
    let sid = banner.split("session=").nth(1).expect("session id")[..8].to_owned();

    assert!(
        startup_s < 1.5,
        "startup took {startup_s:.3}s (limit 1.5s)\n{stdout}"
    );
    assert!(
        rss_mib < 96.0,
        "peak supervisor RSS {rss_mib:.2} MiB (limit 96 MiB)\n{stdout}"
    );
    let applied = apply_session(&proj, &sid);
    assert!(applied.status.success(), "{}", stderr_of(&applied));
    assert_eq!(
        fs::read_to_string(proj.join("app/d000/f000.txt")).unwrap(),
        "line1\nline2_edited\nline3_added\n"
    );
    eprintln!("2GB/20k benchmark passed: startup={startup_s:.3}s rss={rss_mib:.2} MiB");
}
