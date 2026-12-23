//! Linux and macOS enforced end-to-end tests for fast and strict read logs (`Spec 0038 §7`, `Spec 0033 §7`).

#![cfg(any(target_os = "linux", target_os = "macos"))]

use crate::linked_projects::{REGISTRY_TEST_LOCK, TempDirGuard, run_capgate};
use capgate_runtime::HostContainmentCapabilities;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn run_enforced_search(proj: &Path, count: usize) -> (std::process::Output, f64) {
    let files: Vec<String> = (0..count).map(|i| format!("src/f{i:04}.rs")).collect();
    let mut args: Vec<&str> = vec!["run", "--allow", "src", "--read-only", "--", "wc", "-l"];
    args.extend(files.iter().map(String::as_str));
    let t0 = Instant::now();
    let out = run_capgate(Some(proj), &args, &[]);
    (out, t0.elapsed().as_secs_f64() * 1000.0)
}

fn prepare_thousand_file_project(tmp: &TempDirGuard, name: &str, count: usize) -> PathBuf {
    let proj = tmp.path().join(name);
    fs::create_dir_all(proj.join("src")).unwrap();
    let body = vec![b'k'; 8192];
    for i in 0..count {
        fs::write(proj.join(format!("src/f{i:04}.rs")), &body).unwrap();
    }
    proj
}

fn init_enforced(proj: &Path, extra: &[&str]) -> PathBuf {
    let mut args = vec!["init", "--mode", "enforced", "--json"];
    args.extend_from_slice(extra);
    let out = run_capgate(Some(proj), &args, &[]);
    assert!(
        out.status.success(),
        "capgate init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    PathBuf::from(val["home_dir"].as_str().unwrap())
}

fn assert_explain_counts(home: &Path, field: &str, expected: u64, unclosed: u64) {
    let explain = run_capgate(
        None,
        &[
            "audit",
            "explain",
            "--home",
            home.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(explain.status.success());
    let j: serde_json::Value = serde_json::from_slice(&explain.stdout).unwrap();
    assert_eq!(j["coverage"][field].as_u64(), Some(expected));
    assert_eq!(
        j["coverage"]["unclosed_observation_sessions"].as_u64(),
        Some(unclosed)
    );
}

#[test]
fn enforced_fuse_thousand_file_fast_search_and_strict_verification() {
    let caps = HostContainmentCapabilities::probe();
    if !caps.enforced_ready() {
        assert!(
            std::env::var("CAPGATE_REQUIRE_LINUX_ENFORCED").as_deref() != Ok("1"),
            "CAPGATE_REQUIRE_LINUX_ENFORCED=1 set, but host lacks FUSE/containment: {caps:?}"
        );
        eprintln!("skipping Linux enforced FUSE read-log e2e test: host lacks FUSE/containment");
        return;
    }
    let _lock = REGISTRY_TEST_LOCK.lock().unwrap();
    let tmp = TempDirGuard::new("e2e-readlog");
    let proj_fast = prepare_thousand_file_project(&tmp, "proj-fast", 1000);
    let home_fast = init_enforced(&proj_fast, &[]);
    let (fast_out, fast_ms) = run_enforced_search(&proj_fast, 1000);
    assert!(
        fast_out.status.success(),
        "fast enforced search failed: {}",
        String::from_utf8_lossy(&fast_out.stderr)
    );
    let fast_jsonl = fs::metadata(home_fast.join("audit/audit.jsonl"))
        .unwrap()
        .len();
    let bytes_per_file = fast_jsonl as f64 / 1000.0;
    eprintln!(
        "E2E_FUSE_FAST: 1000x8KB total={fast_ms:.1}ms log_bytes={fast_jsonl} bytes_per_file={bytes_per_file:.1}"
    );
    assert!(
        bytes_per_file <= 2048.0,
        "fast log growth {bytes_per_file:.1} B/file > 2048 B/file"
    );
    assert_explain_counts(&home_fast, "fast_observations", 1000, 0);

    let proj_strict = prepare_thousand_file_project(&tmp, "proj-strict", 20);
    let home_strict = init_enforced(&proj_strict, &["--read-log", "strict"]);
    let (strict_out, strict_ms) = run_enforced_search(&proj_strict, 20);
    assert!(
        strict_out.status.success(),
        "strict enforced search failed: {}",
        String::from_utf8_lossy(&strict_out.stderr)
    );
    eprintln!(
        "E2E_FUSE_STRICT: 20x8KB total={strict_ms:.1}ms avg={:.2}ms/file",
        strict_ms / 20.0
    );
    assert_explain_counts(&home_strict, "strict_observations", 20, 0);
}
