//! Acceptance, parity, and negative-control tests for Spec 0029
//! (`docs/specs/0029_ergonomic_cli_porcelain_and_deployment_homes.md`).

use capgate_crypto::{KeyPair, ValidatedEpoch, verify_chain_time_window};
use capgate_files::{account_home_dir, lock_private_file_exclusive};
use capgate_protocol::{
    CallOperation, CanonicalName, DelegationChain, Deployment, EnforcementMode, MatchMode,
    ObjectId, ProfileId, ResourceScope, SuiteId, resolve_hex_id_prefix, to_hex,
};
use capgate_sdk::{GrantParams, Provisioning, attenuate_grant, mint_root_grant};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

fn run_capgate(cwd: Option<&Path>, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("CAPGATE_SESSION_ID");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn capgate")
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("stdout json")
}

fn json_err(out: &Output) -> Value {
    serde_json::from_slice(&out.stderr).expect("stderr json")
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = capgate_runtime::random_object_id().expect("random id");
        let dir =
            std::env::temp_dir().join(format!("cg-s29-{tag}-{}", &to_hex(id.as_bytes())[..12]));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct LinkedProjectCleanup {
    project_path: PathBuf,
    home_dirs: Vec<PathBuf>,
}
impl LinkedProjectCleanup {
    fn new(project_path: &Path) -> Self {
        Self {
            project_path: project_path
                .canonicalize()
                .unwrap_or_else(|_| project_path.to_path_buf()),
            home_dirs: Vec::new(),
        }
    }
    fn track_home(&mut self, home: PathBuf) {
        self.home_dirs.push(home);
    }
}
impl Drop for LinkedProjectCleanup {
    fn drop(&mut self) {
        let Ok(acct) = account_home_dir() else { return };
        let reg_root = acct.join(".capgate");
        let _lock = lock_private_file_exclusive(&reg_root.join("projects.lock")).ok();
        let reg_path = reg_root.join("projects.json");
        if let Ok(raw) = fs::read(&reg_path)
            && let Ok(mut doc) = serde_json::from_slice::<Value>(&raw)
            && let Some(arr) = doc.get_mut("projects").and_then(Value::as_array_mut)
        {
            arr.retain(|item| {
                let matched = item
                    .get("project_path")
                    .and_then(Value::as_str)
                    .map(Path::new)
                    == Some(self.project_path.as_path());
                if matched && let Some(h) = item.get("home_dir").and_then(Value::as_str) {
                    let _ = fs::remove_dir_all(h);
                }
                !matched
            });
            if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
                let _ = fs::write(&reg_path, bytes);
            }
        }
        for dir in &self.home_dirs {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn setup_expert_home(tmp: &Path, catalog: Option<&Path>) -> (PathBuf, PathBuf, String) {
    let (ws, home) = (tmp.join("ws"), tmp.join("home"));
    fs::create_dir_all(ws.join("src")).expect("ws");
    fs::write(ws.join("src/app.txt"), "v1\n").expect("app");
    fs::write(ws.join("secret.txt"), "topsecret\n").expect("secret");
    let (hs, wss) = (home.to_str().unwrap(), ws.to_str().unwrap());
    let mut args = vec![
        "init",
        "--home",
        hs,
        "--workspace-dir",
        wss,
        "--mode",
        "cooperative",
        "--profile",
        "ed25519",
        "--json",
    ];
    if let Some(c) = catalog {
        args.extend(["--unit-catalog", c.to_str().unwrap()]);
    }
    let out = run_capgate(None, &args, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let aud = json_out(&out)["audience"].as_str().unwrap().to_owned();
    (ws, home, aud)
}

fn keygen_ed25519(dir: &Path, stem: &str) -> (PathBuf, PathBuf) {
    let (k, p) = (
        dir.join(format!("{stem}.key")),
        dir.join(format!("{stem}.pub")),
    );
    let out = run_capgate(
        None,
        &[
            "keygen",
            "--suite",
            "ed25519",
            "--out-key",
            k.to_str().unwrap(),
            "--out-pub",
            p.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success());
    (k, p)
}

fn mint_fs_grant(home: &Path, child_pub: &Path, out: &Path, ops: &str, ttl: &str) {
    let args = [
        "grant",
        "--home",
        home.to_str().unwrap(),
        "--child-pub",
        child_pub.to_str().unwrap(),
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        ops,
        "--ttl",
        ttl,
        "--out",
        out.to_str().unwrap(),
    ];
    let res = run_capgate(None, &args, &[]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
}

fn mint_reviewer_grant(home: &Path, aud: &str, out: &Path) {
    let rev_scope = format!("workspaces/{aud}");
    let rpub = home.join("keys/reviewer.pub");
    let args = [
        "grant",
        "--home",
        home.to_str().unwrap(),
        "--child-pub",
        rpub.to_str().unwrap(),
        "--namespace",
        "4",
        "--match",
        "exact",
        "--scope",
        &rev_scope,
        "--mask",
        "3",
        "--ttl",
        "10m",
        "--out",
        out.to_str().unwrap(),
    ];
    let res = run_capgate(None, &args, &[]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
}

fn call_read(
    home: &Path,
    sock: Option<&Path>,
    chain: &Path,
    key: &Path,
    path: &str,
    allow_deny: bool,
) -> Output {
    let mut args = vec![
        "call",
        "--home",
        home.to_str().unwrap(),
        "--chain",
        chain.to_str().unwrap(),
        "--leaf-key",
        key.to_str().unwrap(),
        "--tool",
        "read_file",
        "--path",
        path,
    ];
    if let Some(s) = sock {
        args.extend(["--socket", s.to_str().unwrap()]);
    }
    if allow_deny {
        args.push("--allow-denied-receipt");
    }
    run_capgate(None, &args, &[])
}

fn run_expert_session(home: &Path, grant: &Path, review: bool, sh_cmd: &str) -> String {
    let mut args = vec![
        "run",
        "--home",
        home.to_str().unwrap(),
        "--grant",
        grant.to_str().unwrap(),
        "--json",
    ];
    if review {
        args.extend(["--changes", "review"]);
    }
    args.extend(["--", "sh", "-c", sh_cmd]);
    let out = run_capgate(None, &args, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    json_out(&out)["session_id"].as_str().unwrap().to_owned()
}

fn apply_expert_session(
    home: &Path,
    sid_short: &str,
    rev_cap: &Path,
    write_project: bool,
) -> Output {
    let rkey = home.join("keys/reviewer.key");
    let mut args = vec![
        "session",
        "apply",
        "--home",
        home.to_str().unwrap(),
        "--session",
        sid_short,
        "--reviewer-chain",
        rev_cap.to_str().unwrap(),
        "--reviewer-key",
        rkey.to_str().unwrap(),
    ];
    if write_project {
        args.extend(["--write-project", "--json"]);
    }
    run_capgate(None, &args, &[])
}

fn setup_dirty_project(tmp: &Path) -> (PathBuf, LinkedProjectCleanup) {
    let proj = tmp.join("myproj");
    for sub in ["src/auth", ".git", "docs", "assets", ".capgate"] {
        fs::create_dir_all(proj.join(sub)).expect("dir");
    }
    fs::write(proj.join(".git/HEAD"), "ref: refs/heads/main\n").expect("git");
    fs::write(proj.join("src/auth/login.rs"), "pub fn login() {}\n").expect("login");
    fs::write(proj.join("assets/big.bin"), vec![0x42u8; 5 * 1024 * 1024]).expect("5mib");
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hosts", proj.join("docs/link")).expect("symlink");
    (proj.clone(), LinkedProjectCleanup::new(&proj))
}

fn spawn_home_server(home: &Path, sock: &Path) -> Child {
    let server = Command::new(bin())
        .args([
            "serve",
            "--home",
            home.to_str().unwrap(),
            "--socket",
            sock.to_str().unwrap(),
            "--max-requests",
            "25",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    for _ in 0..100 {
        if socket_ready(sock) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(socket_ready(sock), "socket did not reach mode 0600");
    server
}

fn socket_ready(sock: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(sock).is_ok_and(|m| (m.mode() & 0o077) == 0)
    }
    #[cfg(not(unix))]
    {
        sock.exists()
    }
}

fn lock_registry() -> std::sync::MutexGuard<'static, ()> {
    REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn run_capgate_with_stdin(cwd: Option<&Path>, args: &[&str], stdin_bytes: &[u8]) -> Output {
    use std::io::Write;
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("CAPGATE_SESSION_ID");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().expect("spawn capgate");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    child.wait_with_output().expect("wait capgate")
}

fn build_test_epoch(now: u64) -> (ValidatedEpoch, KeyPair) {
    let root = KeyPair::generate(SuiteId::Ed25519Compat).expect("root");
    let gw = KeyPair::generate(SuiteId::Ed25519Compat).expect("gw");
    let dep = Deployment {
        audience: CanonicalName::parse("spec29").expect("aud"),
        workspace: ObjectId::from_bytes([9; 16]).expect("ws"),
    };
    let ep = Provisioning {
        deployment: dep,
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 3600,
        valid_until: now + 86_400,
    }
    .build_with_schema(2)
    .expect("epoch");
    (ep, root)
}

#[test]
fn sec21_chain_time_window_boundaries_and_parent_hop_expiry() {
    let now = 1_750_000_000u64;
    let (epoch, root) = build_test_epoch(now);
    let mid = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let (nb, exp) = (now + 10, now + 100);
    let parent = mint_root_grant(
        &root,
        &mid.public_key(),
        epoch.policy().deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs_cli(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: true,
            not_before: nb,
            exp,
        },
    )
    .unwrap();
    let child = attenuate_grant(
        &mid,
        &parent,
        &leaf.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs_cli(MatchMode::Exact, "src/lib.rs").unwrap(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: nb + 5,
            exp: exp - 10,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&child).unwrap();
    assert!(matches!(
        verify_chain_time_window(&chain, nb + 4),
        Err(capgate_crypto::CryptoError::GrantNotYetValid { not_before, .. }) if not_before == nb + 5
    ));
    assert_eq!(
        verify_chain_time_window(&chain, nb + 5).unwrap(),
        (nb + 5, exp - 10)
    );
    assert_eq!(
        verify_chain_time_window(&chain, exp - 11).unwrap(),
        (nb + 5, exp - 10)
    );
    assert!(matches!(
        verify_chain_time_window(&chain, exp - 10),
        Err(capgate_crypto::CryptoError::GrantExpired { expired_at, .. }) if expired_at == exp - 10
    ));
}

fn run_timed_cmd(home: &Path, grant: &Path, ts: u64, review: bool, cmd: &str) -> Output {
    let ts_s = ts.to_string();
    let mut args = vec![
        "run",
        "--home",
        home.to_str().unwrap(),
        "--grant",
        grant.to_str().unwrap(),
        "--issued-at",
        &ts_s,
        "--json",
    ];
    if review {
        args.extend(["--changes", "review"]);
    }
    args.extend(["--", "sh", "-c", cmd]);
    run_capgate(None, &args, &[])
}

fn mint_grant_with_extra(home: &Path, child_pub: &Path, out: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "grant",
        "--home",
        home.to_str().unwrap(),
        "--child-pub",
        child_pub.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    run_capgate(None, &args, &[])
}

fn freeze_session(home: &Path, sid_short: &str, issued_at: Option<&str>) -> Output {
    let mut args = vec![
        "session",
        "freeze",
        "--home",
        home.to_str().unwrap(),
        "--session",
        sid_short,
    ];
    if let Some(ts) = issued_at {
        args.extend(["--issued-at", ts]);
    }
    run_capgate(None, &args, &[])
}

fn verify_crash_journal_resume(proj: &Path, home_dir: &Path, full_sid: &str, sid_s: &str) {
    let jpath = home_dir.join("writeback").join(format!("{full_sid}.json"));
    fs::write(proj.join("src/auth/login.rs"), "pub fn login() {}\n").unwrap();
    let mut jdoc: Value = serde_json::from_slice(&fs::read(&jpath).unwrap()).unwrap();
    jdoc["stage"] = Value::String("in_progress".into());
    fs::write(&jpath, serde_json::to_vec_pretty(&jdoc).unwrap()).unwrap();
    let res = run_capgate(Some(proj), &["review", sid_s, "--json"], &[]);
    assert_eq!(
        json_out(&res)["writeback_status"].as_str(),
        Some("resumed_written")
    );
    assert!(
        fs::read_to_string(proj.join("src/auth/login.rs"))
            .unwrap()
            .contains("// ok")
    );
}

#[test]
fn sec21_run_and_freeze_reject_expired_and_not_yet_valid_grants_before_child_exec() {
    let tmp = TempDirGuard::new("sec21-run");
    let (_, home, _) = setup_expert_home(tmp.path(), None);
    let (_, leaf_pub) = keygen_ed25519(tmp.path(), "leaf");
    let now = unix_now();
    let (nb_s, exp_s) = ((now + 100).to_string(), (now + 200).to_string());
    let grant = tmp.path().join("leaf.cap");
    let extra = [
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        "read_file,list_directory,write_file",
        "--not-before",
        &nb_s,
        "--exp",
        &exp_s,
    ];
    assert!(
        mint_grant_with_extra(&home, &leaf_pub, &grant, &extra)
            .status
            .success()
    );
    let sentinel = tmp.path().join("child-ran.flag");
    let touch = format!("touch {}", sentinel.display());
    for ts in [now + 99, now + 200] {
        assert!(
            !run_timed_cmd(&home, &grant, ts, false, &touch)
                .status
                .success()
        );
        assert!(!sentinel.exists());
    }
    let ok = run_timed_cmd(&home, &grant, now + 100, true, "echo m >> src/app.txt");
    assert!(ok.status.success());
    let sid = json_out(&ok)["session_id"].as_str().unwrap().to_owned();
    let frz = freeze_session(&home, &sid[..8], Some(&exp_s));
    assert!(!frz.status.success() && String::from_utf8_lossy(&frz.stderr).contains("expired"));
}

#[test]
fn sec3_everyday_init_ignores_home_env_and_detects_replaced_directory() {
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("everyday-init");
    let (proj, mut cleanup) = setup_dirty_project(tmp.path());
    let fake_home = tmp.path().join("attacker-home");
    let init = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--json"],
        &[("HOME", fake_home.to_str().unwrap())],
    );
    assert!(init.status.success());
    let v1 = json_out(&init);
    let home_dir = PathBuf::from(v1["home_dir"].as_str().unwrap());
    cleanup.track_home(home_dir.clone());
    assert!(
        !home_dir.starts_with(&fake_home)
            && home_dir.starts_with(account_home_dir().unwrap().join(".capgate"))
    );
    assert_eq!(v1["status"].as_str(), Some("created"));
    let init2 = run_capgate(Some(&proj), &["init", "--json"], &[]);
    assert_eq!(json_out(&init2)["status"].as_str(), Some("already_linked"));
    assert!(
        !run_capgate(
            Some(&proj),
            &["review"],
            &[("CAPGATE_SESSION_ID", "deadbeef")]
        )
        .status
        .success()
    );
    let repl = tmp.path().join("myproj-repl");
    fs::create_dir_all(repl.join("src")).unwrap();
    fs::remove_dir_all(&proj).unwrap();
    fs::rename(&repl, &proj).unwrap();
    let rep = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--json"],
        &[],
    );
    assert_eq!(json_err(&rep)["code"].as_str(), Some("directory_replaced"));
    let rel = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--relink", "--json"],
        &[],
    );
    let v_rel = json_out(&rel);
    cleanup.track_home(PathBuf::from(v_rel["home_dir"].as_str().unwrap()));
    assert_eq!(v_rel["status"].as_str(), Some("relinked"));
    assert_eq!(
        v_rel["previous_home_dir"].as_str(),
        Some(home_dir.to_str().unwrap())
    );
}

#[test]
fn sec3_everyday_run_negative_controls_and_exit_codes() {
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("everyday-neg");
    let (proj, mut cleanup) = setup_dirty_project(tmp.path());
    let init = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--json"],
        &[],
    );
    cleanup.track_home(PathBuf::from(json_out(&init)["home_dir"].as_str().unwrap()));
    assert_eq!(
        run_capgate(Some(&proj), &["run", "--allow", ".", "--", "true"], &[])
            .status
            .code(),
        Some(125)
    );
    let typo = run_capgate(
        Some(&proj),
        &["run", "--allow", "src/auh", "--", "true"],
        &[],
    );
    assert_eq!(typo.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&typo.stderr).contains("src/auth"));
    assert_eq!(
        run_capgate(
            Some(&proj),
            &["run", "--allow", "docs/link", "--", "true"],
            &[]
        )
        .status
        .code(),
        Some(125)
    );
    assert_eq!(
        run_capgate(
            Some(&proj),
            &[
                "run",
                "--allow",
                "src/auth",
                "--read-only",
                "--",
                "sh",
                "-c",
                "exit 42"
            ],
            &[]
        )
        .status
        .code(),
        Some(42)
    );
}

#[test]
fn sec3_everyday_run_review_writeback_conflict_and_crash_journal_resume() {
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("everyday-flow");
    let (proj, mut cleanup) = setup_dirty_project(tmp.path());
    let init = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--json"],
        &[],
    );
    let home_dir = PathBuf::from(json_out(&init)["home_dir"].as_str().unwrap());
    cleanup.track_home(home_dir.clone());
    let script = "echo '// ok' >> src/auth/login.rs; printf 'clean\\n'";
    let run_out = run_capgate(
        Some(&proj),
        &["run", "--allow", "src/auth", "--", "sh", "-c", script],
        &[],
    );
    assert!(run_out.status.success() && String::from_utf8_lossy(&run_out.stdout) == "clean\n");
    assert!(String::from_utf8_lossy(&run_out.stderr).contains("this computer cannot stop"));
    let err_j = json_err(&run_capgate(Some(&proj), &["review", "--json"], &[]));
    assert_eq!(err_j["code"].as_str(), Some("review_tty_required"));
    let next = err_j["next_command"].as_array().unwrap();
    let (sid_s, rev_id) = (next[2].as_str().unwrap(), next[4].as_str().unwrap());

    fs::write(
        proj.join("src/auth/login.rs"),
        "pub fn login() { /* edit */ }\n",
    )
    .unwrap();
    let conf = run_capgate(
        Some(&proj),
        &["review", sid_s, "--apply", rev_id, "--json"],
        &[],
    );
    assert_eq!(json_err(&conf)["code"].as_str(), Some("writeback_conflict"));
    fs::write(proj.join("src/auth/login.rs"), "pub fn login() {}\n").unwrap();
    let app = run_capgate(
        Some(&proj),
        &["review", sid_s, "--apply", rev_id, "--json"],
        &[],
    );
    let app_j = json_out(&app);
    assert!(app.status.success() && app_j["project_files_written"].as_bool() == Some(true));
    assert!(
        fs::read_to_string(proj.join("src/auth/login.rs"))
            .unwrap()
            .contains("// ok")
    );
    verify_crash_journal_resume(
        &proj,
        &home_dir,
        app_j["session_id"].as_str().unwrap(),
        sid_s,
    );
}

#[test]
fn sec36_37_help_completeness_quoting_nocolor_and_completions() {
    let tmp = TempDirGuard::new("help");
    let short = run_capgate(Some(tmp.path()), &["--help"], &[]);
    assert!(
        short.status.success()
            && String::from_utf8_lossy(&short.stdout).contains("--help --verbose")
    );
    let jval = json_out(&run_capgate(
        Some(tmp.path()),
        &["--help", "--verbose", "--json"],
        &[],
    ));
    assert_eq!(jval["format_version"].as_u64(), Some(1));
    let acct_str = account_home_dir().unwrap().display().to_string();
    let headings = [
        "WHEN TO USE",
        "WHEN NOT TO",
        "BEFORE YOU RUN",
        "CHANGES",
        "NEEDS A PERSON",
        "SAFE TO REPEAT",
        "OUTPUT",
        "ERRORS",
        "EXAMPLES",
    ];
    for c in jval["commands"].as_array().unwrap() {
        let mut argv: Vec<&str> = c["command"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        argv.extend(["--help", "--verbose"]);
        let out = run_capgate(Some(tmp.path()), &argv, &[]);
        assert!(out.status.success(), "help failed for {argv:?}");
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(!body.contains(&acct_str));
        let mut prev = 0;
        for h in headings {
            let pos = body
                .find(h)
                .unwrap_or_else(|| panic!("missing {h} in {argv:?}"));
            assert!(pos >= prev);
            prev = pos;
        }
    }
    let typo = run_capgate(Some(tmp.path()), &["rn"], &[("NO_COLOR", "1")]);
    let err = String::from_utf8_lossy(&typo.stderr);
    assert!(err.contains("did you mean 'run'?") && !err.contains('\x1b'));
    assert!(
        String::from_utf8_lossy(&run_capgate(Some(tmp.path()), &["foo\x1b[31m\nbar"], &[]).stderr)
            .contains("\\x1b")
    );
    for sh in ["bash", "zsh", "fish"] {
        let comp = run_capgate(Some(tmp.path()), &["completion", sh], &[]);
        assert!(comp.status.success() && String::from_utf8_lossy(&comp.stdout).contains("review"));
    }
}

const FS_QUOTA_GRANT_FLAGS: &[&str] = &[
    "--match",
    "prefix",
    "--scope",
    "src",
    "--ops",
    "read_file,list_directory,write_file",
    "--ttl",
    "30m",
    "--quota",
    "operations:1:10",
    "--quota",
    "bytes:1024:4096",
];

const NS2_QUOTA_GRANT_FLAGS: &[&str] = &[
    "--namespace",
    "2",
    "--match",
    "prefix",
    "--scope",
    "analytics",
    "--mask",
    "1",
    "--ttl",
    "15m",
    "--quota",
    "queries:1:5",
    "--quota",
    "rows:100:500",
];

const INVALID_GRANT_FLAG_CASES: &[&[&str]] = &[
    &[
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        "read_file",
        "--ttl",
        "0s",
    ],
    &[
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        "read_file",
        "--ttl",
        "1.5h",
    ],
    &[
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        "read_file",
        "--ttl",
        "1h",
        "--exp",
        "9999999999",
    ],
    &[
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        "read_file",
        "--ttl",
        "1h",
        "--quota",
        "widgets:1:5",
    ],
    &[
        "--audience",
        "conflict",
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        "read_file",
        "--ttl",
        "1h",
    ],
];

fn execute_denial_hint_and_check_pending(deny: &Output, home: &Path) {
    let deny_err = String::from_utf8_lossy(&deny.stderr);
    let hint_line = deny_err
        .lines()
        .find_map(|l| l.strip_prefix("hint: "))
        .expect("runnable hint line");
    assert!(deny.status.success() && hint_line.starts_with("capgate access request "));
    let hint_argv: Vec<&str> = hint_line.split_whitespace().skip(1).collect();
    assert!(run_capgate(None, &hint_argv, &[]).status.success());
    let hs = home.to_str().unwrap();
    let pend = run_capgate(
        None,
        &["access", "list", "--home", hs, "--status", "pending"],
        &[],
    );
    assert!(String::from_utf8_lossy(&pend.stdout).contains("secret.txt"));
}

#[test]
fn sec4_expert_home_ttl_named_quota_call_and_negative_controls() {
    let tmp = TempDirGuard::new("expert-call");
    let cat = tmp.path().join("units.toml");
    fs::write(
        &cat,
        "[namespace.2]\nslot_0 = \"queries\"\nslot_1 = \"rows\"\n",
    )
    .unwrap();
    let (ws, home, _) = setup_expert_home(tmp.path(), Some(&cat));
    let (leaf_k, leaf_p) = keygen_ed25519(tmp.path(), "leaf");
    let sub = ws.join("sub");
    let ov = [
        "init",
        "--home",
        sub.to_str().unwrap(),
        "--workspace-dir",
        ws.to_str().unwrap(),
        "--mode",
        "cooperative",
    ];
    assert!(!run_capgate(None, &ov, &[]).status.success());
    let (g_fs, g_ns2) = (tmp.path().join("fs.cap"), tmp.path().join("ns2.cap"));
    assert!(
        mint_grant_with_extra(&home, &leaf_p, &g_fs, FS_QUOTA_GRANT_FLAGS)
            .status
            .success()
    );
    assert!(
        mint_grant_with_extra(&home, &leaf_p, &g_ns2, NS2_QUOTA_GRANT_FLAGS)
            .status
            .success()
    );
    assert!(
        call_read(&home, None, &g_fs, &leaf_k, "src/app.txt", false)
            .status
            .success()
    );
    execute_denial_hint_and_check_pending(
        &call_read(&home, None, &g_fs, &leaf_k, "secret.txt", true),
        &home,
    );
    assert!(
        call_read(&home, None, &g_fs, &leaf_k, "src/app.txt", false)
            .status
            .success()
    );
    let hs = home.to_str().unwrap();
    assert!(
        run_capgate(None, &["checkpoint", "--home", hs], &[])
            .status
            .success()
    );
    assert!(
        run_capgate(None, &["audit", "explain", "--home", hs, "--json"], &[])
            .status
            .success()
    );
}

#[test]
fn sec4_negative_controls_for_ttl_quota_and_home_permissions() {
    let tmp = TempDirGuard::new("expert-neg");
    let (_, home, _) = setup_expert_home(tmp.path(), None);
    let (_, leaf_p) = keygen_ed25519(tmp.path(), "leaf");
    for (idx, extra) in INVALID_GRANT_FLAG_CASES.iter().enumerate() {
        let out = tmp.path().join(format!("bad-{idx}.cap"));
        assert!(
            !mint_grant_with_extra(&home, &leaf_p, &out, extra)
                .status
                .success(),
            "case {idx}"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        let bad = run_capgate(
            None,
            &["session", "list", "--home", home.to_str().unwrap()],
            &[],
        );
        assert!(!bad.status.success() && String::from_utf8_lossy(&bad.stderr).contains("0700"));
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn sec4_expert_session_apply_default_and_sibling_revoke() {
    let tmp = TempDirGuard::new("expert-sess");
    let (ws, home, aud) = setup_expert_home(tmp.path(), None);
    let (leaf_k, leaf_p) = keygen_ed25519(tmp.path(), "leaf");
    let (grant, rev_cap) = (tmp.path().join("fs.cap"), tmp.path().join("rev.cap"));
    mint_fs_grant(
        &home,
        &leaf_p,
        &grant,
        "read_file,list_directory,write_file",
        "30m",
    );
    mint_reviewer_grant(&home, &aud, &rev_cap);
    let hs = home.to_str().unwrap();

    let s1_id = run_expert_session(&home, &grant, true, "echo e1 >> src/app.txt");
    let list_out = run_capgate(None, &["session", "list", "--home", hs], &[]);
    assert!(String::from_utf8_lossy(&list_out.stdout).contains(&s1_id[..8]));
    assert!(freeze_session(&home, &s1_id[..8], None).status.success());
    let a1 = apply_expert_session(&home, &s1_id[..8], &rev_cap, false);
    assert!(
        a1.status.success()
            && String::from_utf8_lossy(&a1.stdout).contains("Project files: not written")
    );
    assert_eq!(fs::read_to_string(ws.join("src/app.txt")).unwrap(), "v1\n");
    let app_list = run_capgate(
        None,
        &["session", "list", "--home", hs, "--status", "applied"],
        &[],
    );
    assert!(String::from_utf8_lossy(&app_list.stdout).contains(&s1_id[..8]));

    let sid_a = run_expert_session(&home, &grant, false, "true");
    let sid_b = run_expert_session(&home, &grant, true, "echo b >> src/app.txt");
    assert!(freeze_session(&home, &sid_b[..8], None).status.success());
    let r_args = ["session", "revoke", "--home", hs, &sid_a[..8], "--json"];
    let srev_val = json_out(&run_capgate(None, &r_args, &[]));
    let also: Vec<&str> = srev_val["also_ended"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(also.contains(&sid_b.as_str()));
    assert!(
        String::from_utf8_lossy(
            &call_read(&home, None, &grant, &leaf_k, "src/app.txt", true).stdout
        )
        .contains("Revoked")
    );
}

fn verify_access_request_status_filters(hs: &str, grant: &Path, leaf_k: &Path) {
    let req_args = [
        "access",
        "request",
        "--home",
        hs,
        "--session-chain",
        grant.to_str().unwrap(),
        "--leaf-key",
        leaf_k.to_str().unwrap(),
        "--scope",
        "secret.txt",
        "--ops",
        "read_file",
        "--duration",
        "5m",
        "--json",
    ];
    let rid = json_out(&run_capgate(None, &req_args, &[]))["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pend = run_capgate(
        None,
        &["access", "list", "--home", hs, "--status", "pending"],
        &[],
    );
    let denied = run_capgate(
        None,
        &["access", "list", "--home", hs, "--status", "denied"],
        &[],
    );
    let insp = run_capgate(
        None,
        &["access", "inspect", "--home", hs, "--request", &rid[..8]],
        &[],
    );
    assert!(String::from_utf8_lossy(&pend.stdout).contains(&rid[..8]));
    assert!(!String::from_utf8_lossy(&denied.stdout).contains(&rid[..8]));
    assert!(String::from_utf8_lossy(&insp.stdout).contains(&rid));
}

#[test]
fn sec4_expert_apply_with_write_project_and_access_list_short_ids() {
    let tmp = TempDirGuard::new("expert-wb");
    let (ws, home, aud) = setup_expert_home(tmp.path(), None);
    let (leaf_k, leaf_p) = keygen_ed25519(tmp.path(), "leaf");
    let (grant, rev_cap) = (tmp.path().join("fs.cap"), tmp.path().join("rev.cap"));
    mint_fs_grant(
        &home,
        &leaf_p,
        &grant,
        "read_file,list_directory,write_file",
        "30m",
    );
    mint_reviewer_grant(&home, &aud, &rev_cap);
    let sid = run_expert_session(&home, &grant, true, "echo wb-ok >> src/app.txt");
    assert!(freeze_session(&home, &sid[..8], None).status.success());
    let app = apply_expert_session(&home, &sid[..8], &rev_cap, true);
    assert!(
        app.status.success() && json_out(&app)["project_files_written"].as_bool() == Some(true)
    );
    assert!(
        fs::read_to_string(ws.join("src/app.txt"))
            .unwrap()
            .contains("wb-ok")
    );
    verify_access_request_status_filters(home.to_str().unwrap(), &grant, &leaf_k);
}

#[cfg(unix)]
#[test]
fn sec45_46_live_socket_call_preserves_seq_across_deny_and_revoke_blocks_next_call() {
    let tmp = TempDirGuard::new("sock-call");
    let (_, home, _) = setup_expert_home(tmp.path(), None);
    let (leaf_k, leaf_p) = keygen_ed25519(tmp.path(), "leaf");
    let grant = tmp.path().join("fs.cap");
    mint_fs_grant(&home, &leaf_p, &grant, "read_file,list_directory", "30m");
    let sock = tmp.path().join("gw.sock");
    let mut server = spawn_home_server(&home, &sock);

    assert!(
        call_read(&home, Some(&sock), &grant, &leaf_k, "src/app.txt", false)
            .status
            .success()
    );
    let c2 = call_read(&home, Some(&sock), &grant, &leaf_k, "secret.txt", true);
    assert!(c2.status.success() && String::from_utf8_lossy(&c2.stderr).contains("hint:"));
    assert!(
        call_read(&home, Some(&sock), &grant, &leaf_k, "src/app.txt", false)
            .status
            .success()
    );
    let rev = run_capgate(
        None,
        &[
            "revoke",
            "--home",
            home.to_str().unwrap(),
            "--socket",
            sock.to_str().unwrap(),
            "--target-chain",
            grant.to_str().unwrap(),
            "--index",
            "0",
        ],
        &[],
    );
    assert!(
        rev.status.success() && String::from_utf8_lossy(&rev.stdout).contains("revoked receipt=")
    );
    let c4 = call_read(&home, Some(&sock), &grant, &leaf_k, "src/app.txt", true);
    assert!(c4.status.success() && String::from_utf8_lossy(&c4.stdout).contains("Revoked"));
    let _ = server.kill();
    let _ = server.wait();
}

#[test]
fn sec44_short_id_prefix_collision_fails_closed() {
    let a =
        ObjectId::from_bytes([0xab, 0xcd, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap();
    let b =
        ObjectId::from_bytes([0xab, 0xcd, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]).unwrap();
    assert!(matches!(
        resolve_hex_id_prefix("abc", &[a, b]),
        Err(capgate_protocol::IdPrefixError::InvalidFormat)
    ));
    assert!(
        matches!(resolve_hex_id_prefix("abcd", &[a, b]), Err(capgate_protocol::IdPrefixError::Ambiguous { matches, .. }) if matches.len() == 2)
    );
    assert_eq!(resolve_hex_id_prefix("abcd0001", &[a, b]).unwrap(), a);
}

fn decide_timed(sub: &str, home: &Path, sid_short: &str, rev_cap: &Path, ts: u64) -> Output {
    let ts_s = ts.to_string();
    let rkey = home.join("keys/reviewer.key");
    let args = [
        "session",
        sub,
        "--home",
        home.to_str().unwrap(),
        "--session",
        sid_short,
        "--reviewer-chain",
        rev_cap.to_str().unwrap(),
        "--reviewer-key",
        rkey.to_str().unwrap(),
        "--issued-at",
        &ts_s,
    ];
    run_capgate(None, &args, &[])
}

#[test]
fn sec21_apply_rejects_expired_worker_while_discard_remains_allowed() {
    let tmp = TempDirGuard::new("sec21-apply");
    let (_, home, aud) = setup_expert_home(tmp.path(), None);
    let (_, leaf_pub) = keygen_ed25519(tmp.path(), "leaf");
    let now = unix_now();
    let ts_start = now.to_string();
    let (grant, rev_cap) = (tmp.path().join("leaf.cap"), tmp.path().join("rev.cap"));
    let extra = [
        "--match",
        "prefix",
        "--scope",
        "src",
        "--ops",
        "read_file,list_directory,write_file",
        "--issued-at",
        &ts_start,
        "--ttl",
        "5s",
    ];
    assert!(
        mint_grant_with_extra(&home, &leaf_pub, &grant, &extra)
            .status
            .success()
    );
    mint_reviewer_grant(&home, &aud, &rev_cap);
    let ok = run_timed_cmd(&home, &grant, now, true, "echo m >> src/app.txt");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let sid = json_out(&ok)["session_id"].as_str().unwrap().to_owned();
    assert!(
        freeze_session(&home, &sid[..8], Some(&ts_start))
            .status
            .success()
    );
    let app = decide_timed("apply", &home, &sid[..8], &rev_cap, now + 10);
    assert!(!app.status.success() && String::from_utf8_lossy(&app.stderr).contains("expired"));
    let disc = decide_timed("discard", &home, &sid[..8], &rev_cap, now + 10);
    assert!(
        disc.status.success(),
        "{}",
        String::from_utf8_lossy(&disc.stderr)
    );
}

#[test]
fn sec3_non_tty_review_discard_fails_closed_without_review_id() {
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("non-tty-disc");
    let (proj, mut cleanup) = setup_dirty_project(tmp.path());
    let init = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--json"],
        &[],
    );
    cleanup.track_home(PathBuf::from(json_out(&init)["home_dir"].as_str().unwrap()));
    assert!(
        run_capgate(
            Some(&proj),
            &[
                "run",
                "--allow",
                "src/auth",
                "--",
                "sh",
                "-c",
                "echo d >> src/auth/login.rs"
            ],
            &[],
        )
        .status
        .success()
    );
    let denied = run_capgate_with_stdin(Some(&proj), &["review", "--discard", "--json"], b"yes\n");
    assert!(!denied.status.success());
    let err_j = json_err(&denied);
    assert_eq!(err_j["code"].as_str(), Some("review_tty_required"));
    let next = err_j["next_command"].as_array().unwrap();
    let (sid_s, rev_id) = (next[2].as_str().unwrap(), next[4].as_str().unwrap());
    let ok = run_capgate(
        Some(&proj),
        &["review", sid_s, "--discard", rev_id, "--json"],
        &[],
    );
    assert!(ok.status.success() && json_out(&ok)["status"].as_str() == Some("discarded"));
}

#[cfg(unix)]
fn inject_partial_writeback_fault(proj: &Path, home_dir: &Path, full_sid: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(proj.join("src/auth/sub/helper.rs"), "pub fn h() {}\n").unwrap();
    let jpath = home_dir.join("writeback").join(format!("{full_sid}.json"));
    let mut jdoc: Value = serde_json::from_slice(&fs::read(&jpath).unwrap()).unwrap();
    jdoc["stage"] = Value::String("in_progress".into());
    fs::write(&jpath, serde_json::to_vec_pretty(&jdoc).unwrap()).unwrap();
    fs::set_permissions(proj.join("src/auth/sub"), fs::Permissions::from_mode(0o500)).unwrap();
}

#[cfg(unix)]
#[test]
fn sec34_interrupted_two_file_writeback_reports_count_and_resumes() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("wb-2file");
    let (proj, mut cleanup) = setup_dirty_project(tmp.path());
    fs::create_dir_all(proj.join("src/auth/sub")).unwrap();
    fs::write(proj.join("src/auth/sub/helper.rs"), "pub fn h() {}\n").unwrap();
    let init = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--json"],
        &[],
    );
    let home_dir = PathBuf::from(json_out(&init)["home_dir"].as_str().unwrap());
    cleanup.track_home(home_dir.clone());
    let cmd = "echo '// a' >> src/auth/login.rs; echo '// b' >> src/auth/sub/helper.rs";
    assert!(
        run_capgate(
            Some(&proj),
            &["run", "--allow", "src/auth", "--", "sh", "-c", cmd],
            &[]
        )
        .status
        .success()
    );
    let next = json_err(&run_capgate(Some(&proj), &["review", "--json"], &[]))["next_command"]
        .as_array()
        .unwrap()
        .clone();
    let (sid_s, rev_id) = (next[2].as_str().unwrap(), next[4].as_str().unwrap());
    let app_j = json_out(&run_capgate(
        Some(&proj),
        &["review", sid_s, "--apply", rev_id, "--json"],
        &[],
    ));
    inject_partial_writeback_fault(&proj, &home_dir, app_j["session_id"].as_str().unwrap());
    let fail = run_capgate(Some(&proj), &["review", sid_s, "--json"], &[]);
    fs::set_permissions(proj.join("src/auth/sub"), fs::Permissions::from_mode(0o755)).unwrap();
    let fail_j = json_err(&fail);
    assert!(!fail.status.success() && fail_j["code"].as_str() == Some("writeback_incomplete"));
    assert_eq!(fail_j["receipt_approved"].as_bool(), Some(true));
    assert_eq!(fail_j["files_total"].as_u64(), Some(2));
    assert_eq!(fail_j["files_unwritten"].as_u64(), Some(1));
    assert!(
        fail_j["message"]
            .as_str()
            .unwrap()
            .contains("1 of 2 files are not written yet")
    );
    let res = run_capgate(Some(&proj), &["review", sid_s, "--json"], &[]);
    assert_eq!(
        json_out(&res)["writeback_status"].as_str(),
        Some("resumed_written")
    );
    assert!(
        fs::read_to_string(proj.join("src/auth/sub/helper.rs"))
            .unwrap()
            .contains("// b")
    );
}

/// Cooperative mode cannot limit the network, so `--connect` must not pretend to (`Spec 0031`).
#[test]
fn sec32_connect_is_refused_in_cooperative_mode_before_the_command_runs() {
    let _serial = lock_registry();
    let tmp = TempDirGuard::new("connect-cooperative");
    let (proj, mut cleanup) = setup_dirty_project(tmp.path());
    let init = run_capgate(
        Some(&proj),
        &["init", "--mode", "cooperative", "--json"],
        &[],
    );
    cleanup.track_home(PathBuf::from(json_out(&init)["home_dir"].as_str().unwrap()));
    let run = |extra: &[&str]| {
        let mut args = vec!["run", "--allow", "src/auth"];
        args.extend(extra);
        args.extend(["--", "/bin/sh", "-c", "echo RAN"]);
        run_capgate(Some(&proj), &args, &[])
    };
    let refused = run(&["--connect", "api.example.com"]);
    assert_eq!(refused.status.code(), Some(125));
    assert!(!String::from_utf8_lossy(&refused.stdout).contains("RAN"));
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(err.contains("--connect needs a protected session"), "{err}");
    assert!(run(&[]).status.success(), "the same run without --connect");
}

/// Everyday `run --allow` on a real enforced Linux host (`Spec 0029 §2.2`).
#[cfg(target_os = "linux")]
mod enforced_everyday {
    use super::*;
    use std::io::{BufRead, BufReader};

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
}
