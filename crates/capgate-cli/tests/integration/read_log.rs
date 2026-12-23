//! CLI tests for `--read-log fast|strict`, `capgate read-log`, first-line `capgate run`
//! banner, one-time legacy upgrade hint, anti-downgrade controls, and offline reporting.

use crate::linked_projects::{REGISTRY_TEST_LOCK, TempDirGuard, run_capgate};
use capgate_crypto::{KeyPair, ValidatedEpoch};
use capgate_protocol::{
    CallOperation, CanonicalName, DelegationChain, Deployment, EnforcementMode, MatchMode,
    NAMESPACE_FILESYSTEM, ObjectId, ObservationRelease, PolicyRecord, ResourceScope,
    SCHEMA_VERSION_V2, SCHEMA_VERSION_V3, SuiteId, TrustBundle, TypedToolCall, parse_lower_hex,
    to_hex,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, InProcessPort, ObservationOutcome, ProvisionFiles,
    ServerExportConfig, StateStore, WorkspaceExecutor,
};
use capgate_sdk::{GrantV2Params, load_secret_key, mint_root_grant_v2};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn init_project_with(proj: &Path, extra: &[&str]) -> std::process::Output {
    let mut args = vec!["init", "--mode", "cooperative"];
    args.extend_from_slice(extra);
    let out = run_capgate(Some(proj), &args, &[]);
    assert!(
        out.status.success(),
        "capgate init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn load_home_deployment(home: &Path) -> Deployment {
    let val: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("home-manifest.json")).unwrap()).unwrap();
    let audience = CanonicalName::parse(val["audience"].as_str().unwrap()).unwrap();
    let ws_bytes: [u8; 16] = parse_lower_hex(val["workspace_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    Deployment {
        audience,
        workspace: ObjectId::from_bytes(ws_bytes).unwrap(),
    }
}

fn mint_read_chain(
    root: &KeyPair,
    leaf: &KeyPair,
    dep: Deployment,
    scope: &str,
    now: u64,
) -> DelegationChain {
    let raw = mint_root_grant_v2(
        root,
        &leaf.public_key(),
        dep,
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, scope).unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::ListDirectory.required_mask(),
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3_600,
        },
    )
    .unwrap();
    DelegationChain::decode_exact(&raw).unwrap()
}

fn open_home_gateway(home: &Path, ws: &Path, dep: &Deployment) -> (Arc<Mutex<Gateway>>, u64) {
    let store = StateStore::open_existing(&home.join("state/gateway.sqlite"), dep).unwrap();
    let hwm = store.clock_high_water().unwrap();
    let last_from = store
        .epoch_intervals()
        .unwrap()
        .last()
        .map_or(0, |iv| iv.valid_from);
    let clock_s = now_s().max(hwm).max(last_from);
    let gw_kp = load_secret_key(&home.join("keys/gateway.key")).unwrap();
    let exec = WorkspaceExecutor::open(ws, EnforcementMode::Cooperative, "readlog-test").unwrap();
    let gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::fixed_for_test(clock_s),
    )
    .unwrap();
    (Arc::new(Mutex::new(gw)), clock_s)
}

#[test]
fn init_defaults_to_fast_read_log_and_prints_banner() {
    let _lock = REGISTRY_TEST_LOCK.lock().unwrap();
    let tmp = TempDirGuard::new("cli-readlog-default");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("src/a.txt"), "hi\n").unwrap();

    // 1. Everyday `capgate init` defaults to schema 3 fast read log.
    let init_out = init_project_with(&proj, &[]);
    let stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(
        stdout.contains("read log=fast"),
        "expected read log=fast in init output, got: {stdout}"
    );
    let run_out = run_capgate(
        Some(&proj),
        &["run", "--allow", "src", "--read-only", "--", "true"],
        &[],
    );
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let first_line = String::from_utf8_lossy(&run_out.stderr)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    assert!(
        first_line.contains("read_log=fast"),
        "expected read_log=fast on first line, got: {first_line}"
    );

    // 2. Expert `capgate init --home` also defaults to schema 3 fast read log.
    let home = tmp.path().join("expert-home");
    let exp_out = run_capgate(
        None,
        &[
            "init",
            "--home",
            home.to_str().unwrap(),
            "--workspace-dir",
            proj.to_str().unwrap(),
            "--mode",
            "cooperative",
            "--profile",
            "ed25519",
        ],
        &[],
    );
    assert!(
        exp_out.status.success(),
        "{}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&exp_out.stdout).contains("read_log=fast"),
        "expected read_log=fast in expert init output"
    );
    let pol = PolicyRecord::decode_exact(&fs::read(home.join("policy.bin")).unwrap()).unwrap();
    assert_eq!(pol.schema, SCHEMA_VERSION_V3);
    assert_eq!(
        pol.observation.as_ref().unwrap().release(),
        ObservationRelease::Fast
    );
}

#[test]
fn init_read_log_flag_banner_and_anti_downgrade_controls() {
    let _lock = REGISTRY_TEST_LOCK.lock().unwrap();
    let tmp = TempDirGuard::new("cli-readlog-strict");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("src/a.txt"), "hi\n").unwrap();
    let init_out = init_project_with(&proj, &["--read-log", "strict"]);
    assert!(
        String::from_utf8_lossy(&init_out.stdout).contains("read log=strict"),
        "expected read log=strict in init output"
    );

    // 1. `capgate run` rejects `--read-log` (cannot weaken mode from run flags).
    let bad_run = run_capgate(
        Some(&proj),
        &["run", "--allow", "src", "--read-log", "fast", "--", "true"],
        &[],
    );
    assert!(!bad_run.status.success(), "run must reject --read-log");

    // 2. `CAPGATE_READ_LOG=fast` env var and project-folder config files are ignored;
    // banner reports `read_log=strict` on line 1.
    fs::write(proj.join(".capgate"), "read_log = \"fast\"\n").unwrap();
    fs::write(proj.join("capgate.toml"), "read_log = \"fast\"\n").unwrap();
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
fn expert_home_read_log_rotation_strict_verifier_gate_and_audit_explain() {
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

    let dep = load_home_deployment(&home);
    let ws_hex = to_hex(dep.workspace.as_bytes());
    let root = load_secret_key(&home.join("keys/root.key")).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let export_cfg = ServerExportConfig {
        jsonl_path: home.join("audit/audit.jsonl"),
        sidecar_path: home.join("audit/sidecar.bin"),
    };

    // Submit one strict observation in epoch 1 and verify `--require-strict-read-log` passes.
    {
        let (gw, t1) = open_home_gateway(&home, &ws, &dep);
        let chain1 = mint_read_chain(&root, &leaf, dep.clone(), "src", t1);
        let port = InProcessPort::open(gw, Some(export_cfg.clone()), &leaf, &chain1, None).unwrap();
        let call = TypedToolCall::new(
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            None,
        )
        .unwrap();
        let out = port
            .submit_strict_observation(&leaf, &chain1, call)
            .unwrap();
        assert!(matches!(out, ObservationOutcome::Recorded { .. }));
    }
    let verify_strict_ok = run_capgate(
        None,
        &[
            "verify-receipt",
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--jsonl",
            home.join("audit/audit.jsonl").to_str().unwrap(),
            "--sidecar",
            home.join("audit/sidecar.bin").to_str().unwrap(),
            "--trusted-history",
            home.join("custody/history.bin").to_str().unwrap(),
            "--effective-intervals",
            home.join("custody/intervals.txt").to_str().unwrap(),
            "--require-strict-read-log",
        ],
        &[],
    );
    assert!(
        verify_strict_ok.status.success(),
        "strict epoch must pass --require-strict-read-log: {}",
        String::from_utf8_lossy(&verify_strict_ok.stderr)
    );
    assert!(
        String::from_utf8_lossy(&verify_strict_ok.stdout).contains("obs_strict=1"),
        "expected obs_strict=1 in verify-receipt output"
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

    // Record one closed fast observation and one unclosed fast session marker in epoch 2.
    {
        let (gw, t2) = open_home_gateway(&home, &ws, &dep);
        let chain_closed = mint_read_chain(&root, &leaf, dep.clone(), "src", t2);
        let chain_unclosed = mint_read_chain(&root, &leaf, dep.clone(), "src/a.txt", t2);
        let port = InProcessPort::open(gw, Some(export_cfg), &leaf, &chain_closed, None).unwrap();
        let call = TypedToolCall::new(
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            None,
        )
        .unwrap();
        let out = port.submit_fast_observation(&chain_closed, call).unwrap();
        assert!(matches!(out, ObservationOutcome::Recorded { .. }));
        port.close_observations().unwrap();
        port.open_fast_observation_marker(&leaf, &chain_unclosed)
            .unwrap();
    }

    // Plain `verify-receipt` succeeds and reports strict + fast + unclosed counts.
    let verify_ok = run_capgate(
        None,
        &[
            "verify-receipt",
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--jsonl",
            home.join("audit/audit.jsonl").to_str().unwrap(),
            "--sidecar",
            home.join("audit/sidecar.bin").to_str().unwrap(),
            "--trusted-history",
            home.join("custody/history.bin").to_str().unwrap(),
            "--effective-intervals",
            home.join("custody/intervals.txt").to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        verify_ok.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_ok.stdout);
    assert!(
        verify_stdout.contains("obs_strict=1")
            && verify_stdout.contains("obs_fast=1")
            && verify_stdout.contains("unclosed_sessions=1"),
        "unexpected verify-receipt summary: {verify_stdout}"
    );

    // `--require-strict-read-log` MUST fail closed after rotating strict -> fast!
    let verify_strict_fail = run_capgate(
        None,
        &[
            "verify-receipt",
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--jsonl",
            home.join("audit/audit.jsonl").to_str().unwrap(),
            "--sidecar",
            home.join("audit/sidecar.bin").to_str().unwrap(),
            "--trusted-history",
            home.join("custody/history.bin").to_str().unwrap(),
            "--effective-intervals",
            home.join("custody/intervals.txt").to_str().unwrap(),
            "--require-strict-read-log",
        ],
        &[],
    );
    assert!(
        !verify_strict_fail.status.success(),
        "verify-receipt --require-strict-read-log must fail after rotating strict -> fast"
    );

    // `audit explain` prints per-open lines and the unclosed-session gap disclosure.
    let explain = run_capgate(
        None,
        &["audit", "explain", "--home", hs, "--show-paths"],
        &[],
    );
    assert!(
        explain.status.success(),
        "audit explain failed: {}",
        String::from_utf8_lossy(&explain.stderr)
    );
    let explain_out = String::from_utf8_lossy(&explain.stdout);
    assert!(
        explain_out.contains("src/a.txt"),
        "expected per-open path in audit explain output: {explain_out}"
    );
    assert!(
        explain_out.contains("Up to 512 opens or 1 second may be missing here."),
        "expected unclosed-session gap wording in audit explain output: {explain_out}"
    );
}

#[test]
fn legacy_project_prints_upgrade_hint_once_outside_project_folder() {
    let _lock = REGISTRY_TEST_LOCK.lock().unwrap();
    let tmp = TempDirGuard::new("cli-readlog-legacy");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("src/a.txt"), "hi\n").unwrap();

    // Link project and convert its private home to an authentic schema 2 legacy epoch.
    let init = init_project_with(&proj, &["--json"]);
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    let home = PathBuf::from(init_json["home_dir"].as_str().unwrap());
    let mut pol = PolicyRecord::decode_exact(&fs::read(home.join("policy.bin")).unwrap()).unwrap();
    let trust = TrustBundle::decode_exact(&fs::read(home.join("trust.bin")).unwrap()).unwrap();
    pol.schema = SCHEMA_VERSION_V2;
    pol.observation = None;
    let legacy_epoch = ValidatedEpoch::validate(pol, trust).unwrap();
    let state_path = home.join("state/gateway.sqlite");
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{suffix}", state_path.display()));
    }
    let t = now_s();
    ProvisionFiles::default()
        .provision(&state_path, &proj, &legacy_epoch, t - 600, t + 86_400)
        .unwrap();
    fs::write(home.join("policy.bin"), legacy_epoch.policy_bytes()).unwrap();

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
