//! End-to-end CLI & Linux kernel `/dev/fuse` + `seccomp_unotify` acceptance tests for `Spec 0026`:
//! - Cross-platform fail-closed preflight & zero silent fallback (`macOS` + `Linux`)
//! - Linux `Enforced` native-tool containment, `/workspace` `mmap` `EPERM` vs non-workspace `mmap`,
//!   and immediate open-file-descriptor `pread` `EACCES` on revocation
//! - Linux live `Hop.version = 3` `capgate access install --session <ID>` keyring hot-reload and
//!   asymmetric revocation cascade
//! - Linux `--changes review` atomic editor temp-file `rename` save, live `capgate session freeze`
//!   open-writer fd cutoff, `session diff`, `session apply`, and offline `verify-receipt` +
//!   `audit explain --effect-for`.

use capgate_crypto::random_object_id;
use capgate_protocol::{
    CallOperation, CanonicalName, Deployment, EnforcementMode, MatchMode, NAMESPACE_FILESYSTEM,
    ProfileId, ResourceScope, SCHEMA_VERSION_V2, SuiteId, to_hex,
};
use capgate_sdk::{
    GrantV2Params, KeyPair, Provisioning, mint_root_grant_v2, save_public_key, save_secret_key,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempCliDir(PathBuf);

impl TempCliDir {
    fn new(tag: &str) -> Self {
        let id = random_object_id().unwrap();
        let short = &to_hex(id.as_bytes())[..12];
        let dir = std::env::temp_dir().join(format!("cg-enf-cli-{tag}-{short}"));
        let _ = fs::remove_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempCliDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn capgate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn mode_preflight_auto_selection_and_non_enforced_install_fail_closed() {
    let tmp = TempCliDir::new("preflight");
    let now = now_unix();
    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("enf-preflight").unwrap(),
        workspace: random_object_id().unwrap(),
    };

    let ep_coop = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let pol_coop = tmp.path().join("policy-coop.bin");
    let tr_coop = tmp.path().join("trust-coop.bin");
    fs::write(&pol_coop, ep_coop.policy_bytes()).unwrap();
    fs::write(&tr_coop, ep_coop.trust_bytes()).unwrap();

    let ep_enf = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Enforced,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let pol_enf = tmp.path().join("policy-enf.bin");
    let tr_enf = tmp.path().join("trust-enf.bin");
    fs::write(&pol_enf, ep_enf.policy_bytes()).unwrap();
    fs::write(&tr_enf, ep_enf.trust_bytes()).unwrap();

    let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let chain_raw = mint_root_grant_v2(
        &root_kp,
        &worker_kp.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: scope_auth,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::ListDirectory.required_mask(),
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3600,
        },
    )
    .unwrap();
    let grant_path = tmp.path().join("worker.cap");
    let leaf_key_path = tmp.path().join("worker.key");
    let gw_pub_path = tmp.path().join("gw.pub");
    fs::write(&grant_path, &chain_raw).unwrap();
    save_secret_key(&leaf_key_path, &worker_kp).unwrap();
    save_public_key(&gw_pub_path, &gw_kp.public_key()).unwrap();

    // 1. `--mode enforced` against a `Cooperative` policy MUST fail closed everywhere:
    let sentinel = tmp.path().join("must-not-run");
    let mismatch_store = tmp.path().join("mismatch-store");
    let out_mismatch = Command::new(capgate_bin())
        .args([
            "run",
            "--demo",
            "--session-store",
            mismatch_store.to_str().unwrap(),
            "--grant",
            grant_path.to_str().unwrap(),
            "--leaf-key",
            leaf_key_path.to_str().unwrap(),
            "--policy",
            pol_coop.to_str().unwrap(),
            "--trust",
            tr_coop.to_str().unwrap(),
            "--mode",
            "enforced",
            "--",
            "/bin/sh",
            "-c",
            &format!("touch {}", sentinel.display()),
        ])
        .output()
        .unwrap();
    assert!(!out_mismatch.status.success());
    assert!(!sentinel.exists());
    assert!(!mismatch_store.exists());

    // 2. On hosts where `session check --require-enforced` is not ready (e.g. macOS or unconfigured container),
    //    both `--mode enforced` and `--mode auto` on `Policy.mode == Enforced` MUST fail closed BEFORE
    //    creating `--session-store` or spawning the child!
    let check_out = Command::new(capgate_bin())
        .args(["session", "check", "--require-enforced", "--json"])
        .output()
        .unwrap();
    let check_json: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    if check_json["enforced_ready"] == json!(false) {
        for req_mode in ["enforced", "auto"] {
            let unready_store = tmp.path().join(format!("unready-{req_mode}"));
            let out = Command::new(capgate_bin())
                .args([
                    "run",
                    "--demo",
                    "--session-store",
                    unready_store.to_str().unwrap(),
                    "--grant",
                    grant_path.to_str().unwrap(),
                    "--leaf-key",
                    leaf_key_path.to_str().unwrap(),
                    "--policy",
                    pol_enf.to_str().unwrap(),
                    "--trust",
                    tr_enf.to_str().unwrap(),
                    "--socket",
                    tmp.path().join("nonexistent.sock").to_str().unwrap(),
                    "--gateway-pub",
                    gw_pub_path.to_str().unwrap(),
                    "--mode",
                    req_mode,
                    "--",
                    "/bin/sh",
                    "-c",
                    &format!("touch {}", sentinel.display()),
                ])
                .output()
                .unwrap();
            assert!(!out.status.success());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("missing:"),
                "expected missing prerequisites in stderr, got: {stderr}"
            );
            assert!(!sentinel.exists());
            assert!(
                !unready_store.exists(),
                "must fail closed before creating session store"
            );
        }
    }

    // 3. `--mode auto` with `Policy.mode == Cooperative` selects `Cooperative` cleanly:
    let coop_store = tmp.path().join("coop-auto-store");
    let auto_coop = Command::new(capgate_bin())
        .args([
            "run",
            "--demo",
            "--session-store",
            coop_store.to_str().unwrap(),
            "--grant",
            grant_path.to_str().unwrap(),
            "--policy",
            pol_coop.to_str().unwrap(),
            "--trust",
            tr_coop.to_str().unwrap(),
            "--mode",
            "auto",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "test -f src/auth/login.rs && test ! -e src/private.rs",
        ])
        .output()
        .unwrap();
    assert!(
        auto_coop.status.success(),
        "auto cooperative failed: {}",
        String::from_utf8_lossy(&auto_coop.stderr)
    );
    let coop_view: Value = serde_json::from_slice(&auto_coop.stdout).unwrap();
    assert_eq!(coop_view["mode"], json!("cooperative"));
    let coop_sid = coop_view["session_id"].as_str().unwrap().to_owned();

    // 4. `capgate access install --session <COOP_SID>` MUST fail closed on a Cooperative session
    //    without transitioning the request to `installed`!
    let access_dir = tmp.path().join("access-store");
    let root_key_path = tmp.path().join("root.key");
    save_secret_key(&root_key_path, &root_kp).unwrap();
    let req_out = Command::new(capgate_bin())
        .args([
            "access",
            "request",
            "--store",
            access_dir.to_str().unwrap(),
            "--policy",
            pol_coop.to_str().unwrap(),
            "--trust",
            tr_coop.to_str().unwrap(),
            "--session-chain",
            grant_path.to_str().unwrap(),
            "--leaf-key",
            leaf_key_path.to_str().unwrap(),
            "--scope",
            "src/private.rs",
            "--ops",
            "read_file",
            "--duration",
            "5m",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        req_out.status.success(),
        "access request failed: {}",
        String::from_utf8_lossy(&req_out.stderr)
    );
    let req_id = serde_json::from_slice::<Value>(&req_out.stdout).unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        Command::new(capgate_bin())
            .args([
                "access",
                "approve",
                "--store",
                access_dir.to_str().unwrap(),
                "--request",
                &req_id,
                "--policy",
                pol_coop.to_str().unwrap(),
                "--trust",
                tr_coop.to_str().unwrap(),
                "--issuer-key",
                root_key_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let bad_install = Command::new(capgate_bin())
        .args([
            "access",
            "install",
            "--store",
            access_dir.to_str().unwrap(),
            "--request",
            &req_id,
            "--leaf-key",
            leaf_key_path.to_str().unwrap(),
            "--session",
            &coop_sid,
            "--session-store",
            coop_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_install.status.success());
    let status_out = Command::new(capgate_bin())
        .args([
            "access",
            "status",
            "--store",
            access_dir.to_str().unwrap(),
            "--request",
            &req_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&status_out.stdout).unwrap()["stage"],
        json!("ApprovedIssued")
    );
}

#[cfg(target_os = "linux")]
mod linux_kernel_acceptance {
    use super::*;
    use capgate_sdk::{CustodyEpochInput, init_custody_dir};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Child, ChildStdout, Stdio};
    use std::time::{Duration, Instant};

    fn guest_python() -> &'static str {
        if Path::new("/usr/bin/python3").is_file() {
            "/usr/bin/python3"
        } else {
            "python3"
        }
    }

    fn expect_child_line(out_r: &mut BufReader<ChildStdout>, sess: &mut Child, expected: &str) {
        let mut line = String::new();
        let read_res = out_r.read_line(&mut line);
        if read_res.is_ok() && line.trim() == expected {
            return;
        }
        let status = sess.try_wait().ok().flatten();
        let mut err_buf = String::new();
        if let Some(mut se) = sess.stderr.take() {
            let _ = se.read_to_string(&mut err_buf);
        }
        panic!(
            "expected child stdout line {expected:?}, got {:?} (read_res={read_res:?}, status={status:?}, stderr={err_buf:?})",
            line.trim()
        );
    }

    struct ChildKillGuard(Option<Child>);

    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    fn require_linux_enforced_ready() -> bool {
        let caps = capgate_files::HostContainmentCapabilities::probe();
        if caps.enforced_ready() {
            return true;
        }
        if std::env::var("CAPGATE_REQUIRE_LINUX_ENFORCED").as_deref() == Ok("1") {
            panic!(
                "CAPGATE_REQUIRE_LINUX_ENFORCED=1 but host is missing enforced prerequisites: {:?}",
                caps.missing_enforced_prerequisites()
            );
        }
        eprintln!(
            "skipping Linux kernel FUSE mount test on unconfigured host (missing: {:?})",
            caps.missing_enforced_prerequisites()
        );
        false
    }

    /// The gateway creates its socket first and restricts it afterwards.
    fn wait_for_private_socket(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if fs::symlink_metadata(path).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o600) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for {}", path.display());
    }

    struct LinuxEnforcedEnv {
        tmp: TempCliDir,
        dep: Deployment,
        ws_hex: String,
        ws_dir: PathBuf,
        session_store: PathBuf,
        state_db: PathBuf,
        export_jsonl: PathBuf,
        export_sidecar: PathBuf,
        custody_dir: PathBuf,
        gw_sock: PathBuf,
        gw_key_path: PathBuf,
        gw_pub_path: PathBuf,
        root_key_path: PathBuf,
        policy_path: PathBuf,
        trust_path: PathBuf,
        root_kp: KeyPair,
        now: u64,
        _serve: ChildKillGuard,
    }

    impl LinuxEnforcedEnv {
        fn setup(tag: &str) -> Self {
            let tmp = TempCliDir::new(tag);
            let now = now_unix();
            let ws_dir = tmp.path().join("backing-ws");
            fs::create_dir_all(ws_dir.join("src/auth")).unwrap();
            fs::create_dir_all(ws_dir.join("src/payments")).unwrap();
            fs::write(ws_dir.join("src/auth/login.rs"), b"pub fn login() {}\n").unwrap();
            fs::write(ws_dir.join("src/auth/.env"), b"PROD_KEY=do-not-leak\n").unwrap();
            fs::write(ws_dir.join("src/private.rs"), b"TOP_SECRET\n").unwrap();
            fs::write(
                ws_dir.join("src/payments/stripe.rs"),
                b"pub fn settle() -> u64 { 42 }\n",
            )
            .unwrap();
            fs::write(ws_dir.join("src/payments/other.rs"), b"pub fn other() {}\n").unwrap();

            let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
            let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
            let root_key_path = tmp.path().join("root.key");
            let root_pub_path = tmp.path().join("root.pub");
            let gw_key_path = tmp.path().join("gw.key");
            let gw_pub_path = tmp.path().join("gw.pub");
            save_secret_key(&root_key_path, &root_kp).unwrap();
            save_public_key(&root_pub_path, &root_kp.public_key()).unwrap();
            save_secret_key(&gw_key_path, &gw_kp).unwrap();
            save_public_key(&gw_pub_path, &gw_kp.public_key()).unwrap();

            let dep = Deployment {
                audience: CanonicalName::parse("linux-fuse-test").unwrap(),
                workspace: random_object_id().unwrap(),
            };
            let ws_hex = to_hex(dep.workspace.as_bytes());
            let state_db = tmp.path().join("gw.db");
            let policy_path = tmp.path().join("policy.bin");
            let trust_path = tmp.path().join("trust.bin");
            let vf = (now - 300).to_string();
            let vu = (now + 14_400).to_string();
            assert!(
                Command::new(capgate_bin())
                    .args([
                        "provision",
                        "--audience",
                        dep.audience.as_str(),
                        "--workspace",
                        &ws_hex,
                        "--mode",
                        "enforced",
                        "--profile",
                        "default",
                        "--epoch",
                        "1",
                        "--schema",
                        "2",
                        "--valid-from",
                        &vf,
                        "--valid-until",
                        &vu,
                        "--root-pub",
                        root_pub_path.to_str().unwrap(),
                        "--gateway-pub",
                        gw_pub_path.to_str().unwrap(),
                        "--state",
                        state_db.to_str().unwrap(),
                        "--workspace-dir",
                        ws_dir.to_str().unwrap(),
                        "--out-policy",
                        policy_path.to_str().unwrap(),
                        "--out-trust",
                        trust_path.to_str().unwrap(),
                    ])
                    .status()
                    .unwrap()
                    .success()
            );

            let custody_dir = tmp.path().join("custody");
            init_custody_dir(
                &dep,
                &[CustodyEpochInput {
                    policy_bytes: &fs::read(&policy_path).unwrap(),
                    trust_bytes: &fs::read(&trust_path).unwrap(),
                    valid_from: now - 300,
                    valid_until: now + 14_400,
                }],
                None,
                &custody_dir,
            )
            .unwrap();

            let session_store = tmp.path().join("session-store");
            assert!(
                Command::new(capgate_bin())
                    .args([
                        "session",
                        "init-workspace",
                        "--session-store",
                        session_store.to_str().unwrap(),
                        "--source-dir",
                        ws_dir.to_str().unwrap(),
                        "--workspace-name",
                        "repo",
                        "--policy",
                        policy_path.to_str().unwrap(),
                    ])
                    .status()
                    .unwrap()
                    .success()
            );

            let gw_sock = tmp.path().join("gw.sock");
            let export_jsonl = tmp.path().join("audit.jsonl");
            let export_sidecar = tmp.path().join("sidecar.bin");
            let srv = Command::new(capgate_bin())
                .args([
                    "serve",
                    "--audience",
                    dep.audience.as_str(),
                    "--workspace",
                    &ws_hex,
                    "--state",
                    state_db.to_str().unwrap(),
                    "--gateway-key",
                    gw_key_path.to_str().unwrap(),
                    "--workspace-dir",
                    ws_dir.to_str().unwrap(),
                    "--socket",
                    gw_sock.to_str().unwrap(),
                    "--export-jsonl",
                    export_jsonl.to_str().unwrap(),
                    "--export-sidecar",
                    export_sidecar.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let guard = ChildKillGuard(Some(srv));
            wait_for_private_socket(&gw_sock);

            Self {
                tmp,
                dep,
                ws_hex,
                ws_dir,
                session_store,
                state_db,
                export_jsonl,
                export_sidecar,
                custody_dir,
                gw_sock,
                gw_key_path,
                gw_pub_path,
                root_key_path,
                policy_path,
                trust_path,
                root_kp,
                now,
                _serve: guard,
            }
        }
    }

    #[test]
    fn linux_enforced_fuse_native_tools_mmap_eperm_and_open_fd_revocation() {
        if !require_linux_enforced_ready() {
            return;
        }
        let env = LinuxEnforcedEnv::setup("gate1");
        let worker_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let worker_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
        let ex_env = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/.env").unwrap();
        let mask_rl =
            CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();

        let chain_a = mint_root_grant_v2(
            &env.root_kp,
            &worker_a.public_key(),
            env.dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: scope_auth,
                excludes: vec![ex_env],
                quotas: Vec::new(),
                mask: mask_rl,
                can_delegate: false,
                not_before: env.now - 60,
                exp: env.now + 3600,
            },
        )
        .unwrap();
        let chain_b = mint_root_grant_v2(
            &env.root_kp,
            &worker_b.public_key(),
            env.dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: scope_auth,
                excludes: vec![ex_env],
                quotas: Vec::new(),
                mask: mask_rl,
                can_delegate: false,
                not_before: env.now - 60,
                exp: env.now + 3600,
            },
        )
        .unwrap();
        let grant_a = env.tmp.path().join("a.cap");
        let key_a = env.tmp.path().join("a.key");
        let grant_b = env.tmp.path().join("b.cap");
        let key_b = env.tmp.path().join("b.key");
        fs::write(&grant_a, &chain_a).unwrap();
        save_secret_key(&key_a, &worker_a).unwrap();
        fs::write(&grant_b, &chain_b).unwrap();
        save_secret_key(&key_b, &worker_b).unwrap();

        struct SentinelFileGuard(PathBuf);
        impl Drop for SentinelFileGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        // Host secret file placed OUTSIDE `/tmp` to prove `pivot_root` hides non-`/tmp` host paths!
        let outside_dir = std::env::current_dir().unwrap().join("target");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_secret = SentinelFileGuard(outside_dir.join(format!(
            "cg-outside-tmp-secret-{}.txt",
            &to_hex(random_object_id().unwrap().as_bytes())[..12]
        )));
        fs::write(&outside_secret.0, b"HOST_SECRET_OUTSIDE_TMP\n").unwrap();
        let outer_serve_pid = env._serve.0.as_ref().unwrap().id();
        let outer_test_pid = std::process::id();

        // Negative control (`Spec 0005 §5`): redirecting stdin from a regular host file (`S_IFREG`
        // on fd 0) MUST fail closed before `execve`!
        let bad_stdin = fs::File::open(&outside_secret.0).unwrap();
        let bad_stdio_out = Command::new(capgate_bin())
            .args([
                "run",
                "--workspace",
                "repo",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--grant",
                grant_a.to_str().unwrap(),
                "--leaf-key",
                key_a.to_str().unwrap(),
                "--policy",
                env.policy_path.to_str().unwrap(),
                "--trust",
                env.trust_path.to_str().unwrap(),
                "--socket",
                env.gw_sock.to_str().unwrap(),
                "--gateway-pub",
                env.gw_pub_path.to_str().unwrap(),
                "--mode",
                "enforced",
                "--",
                "/bin/sh",
                "-c",
                "echo MUST_NOT_RUN",
            ])
            .stdin(Stdio::from(bad_stdin))
            .output()
            .unwrap();
        assert!(
            !bad_stdio_out.status.success(),
            "regular file on stdin must fail closed"
        );
        assert!(
            !String::from_utf8_lossy(&bad_stdio_out.stdout).contains("MUST_NOT_RUN"),
            "child must not execute with readable host file on fd 0"
        );

        let py_probe = format!(
            r#"
import errno, mmap, os, sys
# 0. Verify pivot_root jail geometry: `/workspace`, zero `/dev/fuse`, outside-`/tmp` host secret absent, outer PIDs invisible:
assert os.getcwd() == "/workspace", f"unexpected cwd: {{os.getcwd()}}"
assert not os.path.exists("/dev/fuse"), "/dev/fuse must not exist in guest"
assert os.listdir(".") == ["src"], f"expected root readdir ['src'], got {{os.listdir('.')}}"
try:
    open({outside:?}, "rb")
    sys.exit(90)
except OSError as e:
    assert e.errno == errno.ENOENT, f"expected ENOENT for host file outside /tmp, got {{e.errno}}"
for outer_pid in [{serve_pid}, {test_pid}]:
    assert not os.path.exists(f"/proc/{{outer_pid}}/fd"), f"outer host PID {{outer_pid}} visible in /proc!"
# 1. Host backing workspace, DB, and keys must be inaccessible:
for forbidden in [{ws:?}, {db:?}, {rk:?}]:
    try:
        os.listdir(forbidden) if os.path.isdir(forbidden) else open(forbidden, "rb").read(1)
        sys.exit(91)
    except OSError:
        pass
# 2. Control fixture outside /workspace is readable AND mmap-able:
with open(os.environ["CAPGATE_CONTROL_FILE"], "rb") as ctl:
    mm = mmap.mmap(ctl.fileno(), 32, mmap.MAP_PRIVATE, mmap.PROT_READ)
    assert mm[:32] == b"outside the protected workspace\n"
    mm.close()
# 3. Carved-out .env and out-of-scope private.rs fail with EACCES; absent.rs fails with ENOENT:
for denied in ["src/auth/.env", "src/private.rs"]:
    try:
        open(denied, "rb")
        sys.exit(92)
    except OSError as e:
        assert e.errno == errno.EACCES, f"expected EACCES on {{denied}}, got {{e.errno}}"
try:
    open("src/auth/absent.rs", "rb")
    sys.exit(93)
except OSError as e:
    assert e.errno == errno.ENOENT
# 4. Open src/auth/login.rs: pread succeeds, mmap fails with EPERM!
fd = os.open("src/auth/login.rs", os.O_RDONLY)
assert os.pread(fd, 18, 0) == b"pub fn login() {{}}\n"
for flags in [mmap.MAP_PRIVATE, mmap.MAP_SHARED]:
    try:
        mmap.mmap(fd, 18, flags, mmap.PROT_READ)
        sys.exit(94)
    except OSError as e:
        assert e.errno == errno.EPERM, f"expected EPERM on workspace mmap, got {{e.errno}}"
print("READY_HOLDING_FD", flush=True)
sys.stdin.readline()
# 5. After live revocation, pread on ALREADY-OPEN fd MUST fail with EACCES!
try:
    os.pread(fd, 18, 0)
    sys.exit(95)
except OSError as e:
    assert e.errno == errno.EACCES, f"expected EACCES on revoked open fd, got {{e.errno}}"
os.close(fd)
print("REVOKED_FD_DENIED_OK", flush=True)
"#,
            outside = outside_secret.0.display().to_string(),
            serve_pid = outer_serve_pid,
            test_pid = outer_test_pid,
            ws = env.ws_dir.display().to_string(),
            db = env.state_db.display().to_string(),
            rk = env.root_key_path.display().to_string(),
        );

        let mut sess_a = Command::new(capgate_bin())
            .args([
                "run",
                "--workspace",
                "repo",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--grant",
                grant_a.to_str().unwrap(),
                "--leaf-key",
                key_a.to_str().unwrap(),
                "--policy",
                env.policy_path.to_str().unwrap(),
                "--trust",
                env.trust_path.to_str().unwrap(),
                "--socket",
                env.gw_sock.to_str().unwrap(),
                "--gateway-pub",
                env.gw_pub_path.to_str().unwrap(),
                "--mode",
                "enforced",
                "--",
                guest_python(),
                "-c",
                &py_probe,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdout_a = BufReader::new(sess_a.stdout.take().unwrap());
        expect_child_line(&mut stdout_a, &mut sess_a, "READY_HOLDING_FD");

        // Revoke `grant_a` live over `gw.sock` while `sess_a` holds `fd` open!
        let rev_a = env.tmp.path().join("rev-a.bin");
        assert!(
            Command::new(capgate_bin())
                .args([
                    "revoke",
                    "--issuer-key",
                    env.root_key_path.to_str().unwrap(),
                    "--target-chain",
                    grant_a.to_str().unwrap(),
                    "--index",
                    "0",
                    "--policy",
                    env.policy_path.to_str().unwrap(),
                    "--out",
                    rev_a.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(capgate_bin())
                .args([
                    "submit-revoke",
                    "--socket",
                    env.gw_sock.to_str().unwrap(),
                    "--gateway-pub",
                    env.gw_pub_path.to_str().unwrap(),
                    "--issuer-key",
                    env.root_key_path.to_str().unwrap(),
                    "--revocation",
                    rev_a.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );

        // Concurrent sibling `sess_b` (`--mode auto` -> selects `enforced`) MUST still read `src/auth/login.rs`!
        let sib = Command::new(capgate_bin())
            .args([
                "run",
                "--workspace",
                "repo",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--grant",
                grant_b.to_str().unwrap(),
                "--leaf-key",
                key_b.to_str().unwrap(),
                "--policy",
                env.policy_path.to_str().unwrap(),
                "--trust",
                env.trust_path.to_str().unwrap(),
                "--socket",
                env.gw_sock.to_str().unwrap(),
                "--gateway-pub",
                env.gw_pub_path.to_str().unwrap(),
                "--mode",
                "auto",
                "--",
                "/bin/sh",
                "-c",
                "cat src/auth/login.rs",
            ])
            .output()
            .unwrap();
        assert!(
            sib.status.success(),
            "sibling failed: {}",
            String::from_utf8_lossy(&sib.stderr)
        );
        assert!(String::from_utf8_lossy(&sib.stdout).contains("pub fn login() {}"));

        // Resume `sess_a` to assert `EACCES` on the held open fd!
        sess_a.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
        expect_child_line(&mut stdout_a, &mut sess_a, "REVOKED_FD_DENIED_OK");
        let st_a = sess_a.wait().unwrap();
        assert!(st_a.success());
    }

    #[test]
    fn linux_enforced_live_hop_v3_hot_reload_and_asymmetric_revocation() {
        if !require_linux_enforced_ready() {
            return;
        }
        let env = LinuxEnforcedEnv::setup("gate2");
        let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
        let chain_raw = mint_root_grant_v2(
            &env.root_kp,
            &worker.public_key(),
            env.dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: scope_auth,
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: CallOperation::ReadFile.required_mask()
                    | CallOperation::ListDirectory.required_mask(),
                can_delegate: false,
                not_before: env.now - 60,
                exp: env.now + 3600,
            },
        )
        .unwrap();
        let grant_path = env.tmp.path().join("w.cap");
        let key_path = env.tmp.path().join("w.key");
        fs::write(&grant_path, &chain_raw).unwrap();
        save_secret_key(&key_path, &worker).unwrap();

        let sid = to_hex(random_object_id().unwrap().as_bytes());
        let py_hot = r#"
import errno, os, sys
try:
    open("src/payments/stripe.rs", "rb")
    sys.exit(81)
except OSError as e:
    assert e.errno == errno.EACCES
print("BEFORE_INSTALL_OK", flush=True)
sys.stdin.readline()
fd_auth = os.open("src/auth/login.rs", os.O_RDONLY)
fd_stripe = os.open("src/payments/stripe.rs", os.O_RDONLY)
assert os.pread(fd_stripe, 64, 0) == b"pub fn settle() -> u64 { 42 }\n"
for denied_fn in [lambda: os.listdir("src/payments"), lambda: open("src/payments/other.rs", "rb")]:
    try:
        denied_fn()
        sys.exit(82)
    except OSError as e:
        assert e.errno == errno.EACCES
print("AFTER_INSTALL_OK", flush=True)
sys.stdin.readline()
for fd in [fd_auth, fd_stripe]:
    try:
        os.pread(fd, 16, 0)
        sys.exit(83)
    except OSError as e:
        assert e.errno == errno.EACCES
    os.close(fd)
print("CASCADE_REVOKED_OK", flush=True)
"#;

        let mut sess = Command::new(capgate_bin())
            .args([
                "run",
                "--workspace",
                "repo",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--session-id",
                &sid,
                "--grant",
                grant_path.to_str().unwrap(),
                "--leaf-key",
                key_path.to_str().unwrap(),
                "--policy",
                env.policy_path.to_str().unwrap(),
                "--trust",
                env.trust_path.to_str().unwrap(),
                "--socket",
                env.gw_sock.to_str().unwrap(),
                "--gateway-pub",
                env.gw_pub_path.to_str().unwrap(),
                "--mode",
                "enforced",
                "--",
                guest_python(),
                "-c",
                py_hot,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut out_r = BufReader::new(sess.stdout.take().unwrap());
        expect_child_line(&mut out_r, &mut sess, "BEFORE_INSTALL_OK");

        // Request -> Approve -> Install `--session <sid>` WITHOUT restarting the running session!
        let access_dir = env.tmp.path().join("access");
        let req_out = Command::new(capgate_bin())
            .args([
                "access",
                "request",
                "--store",
                access_dir.to_str().unwrap(),
                "--policy",
                env.policy_path.to_str().unwrap(),
                "--trust",
                env.trust_path.to_str().unwrap(),
                "--session-chain",
                grant_path.to_str().unwrap(),
                "--leaf-key",
                key_path.to_str().unwrap(),
                "--scope",
                "src/payments/stripe.rs",
                "--ops",
                "read_file",
                "--duration",
                "5m",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            req_out.status.success(),
            "access request failed: {}",
            String::from_utf8_lossy(&req_out.stderr)
        );
        let req_id = serde_json::from_slice::<Value>(&req_out.stdout).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            Command::new(capgate_bin())
                .args([
                    "access",
                    "approve",
                    "--store",
                    access_dir.to_str().unwrap(),
                    "--request",
                    &req_id,
                    "--policy",
                    env.policy_path.to_str().unwrap(),
                    "--trust",
                    env.trust_path.to_str().unwrap(),
                    "--issuer-key",
                    env.root_key_path.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );
        let inst = Command::new(capgate_bin())
            .args([
                "access",
                "install",
                "--store",
                access_dir.to_str().unwrap(),
                "--request",
                &req_id,
                "--leaf-key",
                key_path.to_str().unwrap(),
                "--session",
                &sid,
                "--session-store",
                env.session_store.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            inst.status.success(),
            "hot install failed: {}",
            String::from_utf8_lossy(&inst.stderr)
        );

        sess.stdin
            .as_mut()
            .unwrap()
            .write_all(b"installed\n")
            .unwrap();
        expect_child_line(&mut out_r, &mut sess, "AFTER_INSTALL_OK");

        // Revoke primary `src/auth` grant -> cuts off BOTH open fds (`login.rs` + `stripe.rs`)!
        let rev_p = env.tmp.path().join("rev-p.bin");
        assert!(
            Command::new(capgate_bin())
                .args([
                    "revoke",
                    "--issuer-key",
                    env.root_key_path.to_str().unwrap(),
                    "--target-chain",
                    grant_path.to_str().unwrap(),
                    "--index",
                    "0",
                    "--policy",
                    env.policy_path.to_str().unwrap(),
                    "--out",
                    rev_p.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(capgate_bin())
                .args([
                    "submit-revoke",
                    "--socket",
                    env.gw_sock.to_str().unwrap(),
                    "--gateway-pub",
                    env.gw_pub_path.to_str().unwrap(),
                    "--issuer-key",
                    env.root_key_path.to_str().unwrap(),
                    "--revocation",
                    rev_p.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );

        sess.stdin
            .as_mut()
            .unwrap()
            .write_all(b"revoked\n")
            .unwrap();
        expect_child_line(&mut out_r, &mut sess, "CASCADE_REVOKED_OK");
        assert!(sess.wait().unwrap().success());
    }

    #[test]
    fn linux_enforced_review_atomic_editor_save_live_freeze_cutoff_apply_and_offline_verify() {
        if !require_linux_enforced_ready() {
            return;
        }
        let mut env = LinuxEnforcedEnv::setup("gate3");
        let worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let reviewer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let scope_auth = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
        let mask_rlw = CallOperation::ReadFile.required_mask()
            | CallOperation::ListDirectory.required_mask()
            | CallOperation::WriteFile.required_mask();
        let worker_raw = mint_root_grant_v2(
            &env.root_kp,
            &worker.public_key(),
            env.dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: scope_auth,
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: mask_rlw,
                can_delegate: false,
                not_before: env.now - 60,
                exp: env.now + 3600,
            },
        )
        .unwrap();
        let reviewer_raw = mint_root_grant_v2(
            &env.root_kp,
            &reviewer.public_key(),
            env.dep.clone(),
            GrantV2Params {
                namespace_id: 4,
                scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/repo").unwrap(),
                excludes: Vec::new(),
                quotas: Vec::new(),
                mask: 3,
                can_delegate: false,
                not_before: env.now - 60,
                exp: env.now + 3600,
            },
        )
        .unwrap();
        let w_grant = env.tmp.path().join("w-rev.cap");
        let w_key = env.tmp.path().join("w-rev.key");
        let r_grant = env.tmp.path().join("r-rev.cap");
        let r_key = env.tmp.path().join("r-rev.key");
        fs::write(&w_grant, &worker_raw).unwrap();
        save_secret_key(&w_key, &worker).unwrap();
        fs::write(&r_grant, &reviewer_raw).unwrap();
        save_secret_key(&r_key, &reviewer).unwrap();

        let sid = to_hex(random_object_id().unwrap().as_bytes());
        let py_edit = r#"
import errno, os, sys
# 1. Atomic editor save via temp file + fsync + close + same-dir rename:
tmp_fd = os.open("src/auth/login.rs.tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
os.write(tmp_fd, b"pub fn login() { /* reviewed */ }\n")
os.fsync(tmp_fd)
os.close(tmp_fd)
os.replace("src/auth/login.rs.tmp", "src/auth/login.rs")
# 2. Delete-and-recreate:
d_fd = os.open("src/auth/extra.rs", os.O_WRONLY | os.O_CREAT, 0o644)
os.close(d_fd)
os.unlink("src/auth/extra.rs")
d2_fd = os.open("src/auth/extra.rs", os.O_WRONLY | os.O_CREAT, 0o644)
os.write(d2_fd, b"pub const EXTRA: u32 = 7;\n")
os.fsync(d2_fd)
# Keep d2_fd open across external `capgate session freeze`!
print("EDITS_READY_HOLDING_WRITER", flush=True)
sys.stdin.readline()
try:
    os.write(d2_fd, b"tamper_after_freeze")
    sys.exit(71)
except OSError as e:
    assert e.errno in (errno.EACCES, errno.EROFS)
os.close(d2_fd)
print("FROZEN_WRITER_DENIED_OK", flush=True)
"#;

        let mut sess = Command::new(capgate_bin())
            .args([
                "run",
                "--workspace",
                "repo",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--session-id",
                &sid,
                "--grant",
                w_grant.to_str().unwrap(),
                "--leaf-key",
                w_key.to_str().unwrap(),
                "--policy",
                env.policy_path.to_str().unwrap(),
                "--trust",
                env.trust_path.to_str().unwrap(),
                "--socket",
                env.gw_sock.to_str().unwrap(),
                "--gateway-pub",
                env.gw_pub_path.to_str().unwrap(),
                "--mode",
                "enforced",
                "--changes",
                "review",
                "--",
                guest_python(),
                "-c",
                py_edit,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut out_r = BufReader::new(sess.stdout.take().unwrap());
        expect_child_line(&mut out_r, &mut sess, "EDITS_READY_HOLDING_WRITER");

        // Backing workspace disk file MUST still hold original bytes!
        assert_eq!(
            fs::read(env.ws_dir.join("src/auth/login.rs")).unwrap(),
            b"pub fn login() {}\n"
        );

        // Run `capgate session freeze` while `sess` is STILL RUNNING with `d2_fd` open!
        let freeze_out = Command::new(capgate_bin())
            .args([
                "session",
                "freeze",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--session",
                &sid,
                "--policy",
                env.policy_path.to_str().unwrap(),
                "--trust",
                env.trust_path.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            freeze_out.status.success(),
            "live session freeze failed: {}",
            String::from_utf8_lossy(&freeze_out.stderr)
        );

        sess.stdin.as_mut().unwrap().write_all(b"frozen\n").unwrap();
        expect_child_line(&mut out_r, &mut sess, "FROZEN_WRITER_DENIED_OK");
        assert!(sess.wait().unwrap().success());

        // Stop `capgate serve` so `session apply`, `checkpoint`, `verify-receipt`, and `audit explain --effect-for` run cleanly!
        if let Some(mut c) = env._serve.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }

        let diff_out = Command::new(capgate_bin())
            .args([
                "session",
                "diff",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--session",
                &sid,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(diff_out.status.success());

        let apply_out = Command::new(capgate_bin())
            .args([
                "session",
                "apply",
                "--session-store",
                env.session_store.to_str().unwrap(),
                "--session",
                &sid,
                "--reviewer-chain",
                r_grant.to_str().unwrap(),
                "--reviewer-key",
                r_key.to_str().unwrap(),
                "--audience",
                env.dep.audience.as_str(),
                "--workspace",
                &env.ws_hex,
                "--state",
                env.state_db.to_str().unwrap(),
                "--gateway-key",
                env.gw_key_path.to_str().unwrap(),
                "--workspace-dir",
                env.ws_dir.to_str().unwrap(),
                "--export-jsonl",
                env.export_jsonl.to_str().unwrap(),
                "--export-sidecar",
                env.export_sidecar.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            apply_out.status.success(),
            "session apply failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        );
        let apply_json: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
        let receipt_id = apply_json["receipt_id"].as_str().unwrap().to_owned();
        let rev2_snap = apply_json["snapshot_path"].as_str().unwrap().to_owned();

        let anchor_path = env.custody_dir.join("anchor");
        assert!(
            Command::new(capgate_bin())
                .args([
                    "checkpoint",
                    "--audience",
                    env.dep.audience.as_str(),
                    "--workspace",
                    &env.ws_hex,
                    "--state",
                    env.state_db.to_str().unwrap(),
                    "--gateway-key",
                    env.gw_key_path.to_str().unwrap(),
                    "--workspace-dir",
                    env.ws_dir.to_str().unwrap(),
                    "--export-jsonl",
                    env.export_jsonl.to_str().unwrap(),
                    "--export-sidecar",
                    env.export_sidecar.to_str().unwrap(),
                    "--out-anchor",
                    anchor_path.to_str().unwrap(),
                ])
                .status()
                .unwrap()
                .success()
        );

        let vr_out = Command::new(capgate_bin())
            .args([
                "verify-receipt",
                "--audience",
                env.dep.audience.as_str(),
                "--workspace",
                &env.ws_hex,
                "--jsonl",
                env.export_jsonl.to_str().unwrap(),
                "--sidecar",
                env.export_sidecar.to_str().unwrap(),
                "--trusted-history",
                env.custody_dir.join("history.bin").to_str().unwrap(),
                "--effective-intervals",
                env.custody_dir.join("intervals.txt").to_str().unwrap(),
                "--anchor",
                anchor_path.to_str().unwrap(),
                "--require-final-anchor",
            ])
            .output()
            .unwrap();
        assert!(
            vr_out.status.success(),
            "verify-receipt failed: {}",
            String::from_utf8_lossy(&vr_out.stderr)
        );

        let incident_dir = env.tmp.path().join("incident");
        fs::create_dir_all(&incident_dir).unwrap();
        fs::copy(&env.export_jsonl, incident_dir.join("audit.jsonl")).unwrap();
        fs::copy(&env.export_sidecar, incident_dir.join("sidecar.bin")).unwrap();
        let explain_out = Command::new(capgate_bin())
            .args([
                "audit",
                "explain",
                incident_dir.to_str().unwrap(),
                "--trust",
                env.custody_dir.to_str().unwrap(),
                "--receipt",
                &receipt_id,
                "--effect-for",
                &receipt_id,
                "--effect",
                &rev2_snap,
                "--require-final-anchor",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            explain_out.status.success(),
            "audit explain failed: {}",
            String::from_utf8_lossy(&explain_out.stderr)
        );
        let explain_json: Value = serde_json::from_slice(&explain_out.stdout).unwrap();
        assert_eq!(explain_json["coverage"]["effects_verified"], json!(1));
    }
}

#[cfg(target_os = "macos")]
mod macos_native_acceptance {
    use super::*;
    use crate::linked_projects::{
        LinkedProjectCleanup, TempDirGuard, json_out, lock_registry, run_capgate,
        setup_dirty_project,
    };
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::process::Stdio;

    fn macos_enforced_ready() -> bool {
        capgate_files::HostContainmentCapabilities::probe().enforced_ready()
    }

    fn link_enforced_project(tmp: &Path) -> (PathBuf, LinkedProjectCleanup) {
        let (proj, mut cleanup) = setup_dirty_project(tmp);
        fs::write(proj.join(".env"), "PROD_KEY=do-not-leak\n").expect("env");
        fs::create_dir_all(proj.join("src/other")).expect("sibling");
        fs::write(proj.join("src/other/private.rs"), "TOP_SECRET\n").expect("private");
        let init = run_capgate(Some(&proj), &["init", "--mode", "enforced", "--json"], &[]);
        assert!(
            init.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        cleanup.track_home(PathBuf::from(json_out(&init)["home_dir"].as_str().unwrap()));
        (proj, cleanup)
    }

    fn apply_review(proj: &Path, sid: &str) -> (Value, std::process::Output) {
        let rev_out = run_capgate(Some(proj), &["review", sid, "--json"], &[]);
        let rev_json = crate::linked_projects::json_err(&rev_out);
        let rev_id = rev_json["next_command"][4]
            .as_str()
            .expect("review id in next_command");
        let applied = run_capgate(
            Some(proj),
            &["review", sid, "--apply", rev_id, "--json"],
            &[],
        );
        (rev_json, applied)
    }

    #[test]
    fn macos_enforced_atomic_save_applies_without_appledouble() {
        if !macos_enforced_ready() {
            return;
        }
        let _serial = lock_registry();
        let tmp = TempDirGuard::new("mac-atomic-save");
        let (proj, _cleanup) = link_enforced_project(tmp.path());
        let save_py = "import os, pathlib\n\
            pathlib.Path('src/auth/.tmp_patch').write_text('pub fn patched() -> bool { true }\\n')\n\
            os.replace('src/auth/.tmp_patch', 'src/auth/patch.rs')\n\
            assert pathlib.Path('src/auth/patch.rs').read_text() == 'pub fn patched() -> bool { true }\\n'\n";
        let out = run_capgate(
            Some(&proj),
            &[
                "run",
                "--allow",
                "src/auth",
                "--",
                "/usr/bin/python3",
                "-c",
                save_py,
            ],
            &[],
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "atomic save failed: {err}");
        let sid = err.split("session=").nth(1).expect("session id")[..8].to_owned();
        let (rev_json, applied) = apply_review(&proj, &sid);
        let rev_str = rev_json.to_string();
        assert!(
            !rev_str.contains("._"),
            "macOS AppleDouble sidecar leaked into review overlay: {rev_str}"
        );
        assert!(
            applied.status.success(),
            "apply failed: {}",
            String::from_utf8_lossy(&applied.stderr)
        );
        assert_eq!(
            fs::read_to_string(proj.join("src/auth/patch.rs")).unwrap(),
            "pub fn patched() -> bool { true }\n"
        );
    }

    const OPEN_FD_REVOKE_PY: &str = r#"
import errno, os, sys, time
fd = os.open("src/auth/login.rs", os.O_RDONLY)
assert os.pread(fd, 16, 0).startswith(b"pub fn login")
sys.stdout.write("OPENED\n")
sys.stdout.flush()
deadline = time.time() + 15.0
while time.time() < deadline:
    try:
        os.pread(fd, 16, 0)
        time.sleep(0.05)
    except OSError as e:
        assert e.errno == errno.EACCES, f"expected EACCES, got {e}"
        print("REVOKED_EACCES")
        os.close(fd)
        sys.exit(0)
sys.exit(2)
"#;

    const OUTBOUND_CHANNEL_PY: &str = r#"
import os, socket, sys, urllib.parse
forbidden_port = int(sys.argv[1])
parsed = urllib.parse.urlparse(os.environ["HTTPS_PROXY"])
assert parsed.hostname == "127.0.0.1" and parsed.port
for target in [("1.1.1.1", 443), ("127.0.0.1", forbidden_port)]:
    try:
        s = socket.create_connection(target, timeout=1.0)
        s.close()
        raise AssertionError(f"blocked target succeeded: {target}")
    except OSError:
        pass
s = socket.create_connection(("127.0.0.1", parsed.port), timeout=2.0)
s.sendall(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
reply = s.recv(256).decode("utf-8", errors="replace")
s.close()
assert reply.startswith("HTTP/1.1 403"), f"expected 403 refusal, got {reply!r}"
print("MAC_CHANNEL_PINNED_OK")
"#;

    fn read_session_id(
        stderr: std::process::ChildStderr,
    ) -> (String, BufReader<std::process::ChildStderr>) {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 {
            if let Some(sid) = line
                .split("session=")
                .nth(1)
                .and_then(|r| r.split_whitespace().next())
            {
                return (sid.to_owned(), reader);
            }
            line.clear();
        }
        panic!("expected session id on stderr");
    }

    #[test]
    fn macos_enforced_open_fd_revocation_cuts_off_pread_immediately() {
        if !macos_enforced_ready() {
            return;
        }
        let _serial = lock_registry();
        let tmp = TempDirGuard::new("mac-open-fd-revoke");
        let (proj, _cleanup) = link_enforced_project(tmp.path());
        let mut child = Command::new(capgate_bin())
            .current_dir(&proj)
            .args([
                "run",
                "--allow",
                "src/auth",
                "--read-only",
                "--",
                "/usr/bin/python3",
                "-c",
                OPEN_FD_REVOKE_PY,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (sid, _keep_stderr_open) = read_session_id(child.stderr.take().unwrap());
        let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
        let mut marker = String::new();
        stdout_reader.read_line(&mut marker).unwrap();
        assert_eq!(marker.trim(), "OPENED");
        let revoke = run_capgate(Some(&proj), &["revoke", &sid, "--json"], &[]);
        assert!(
            revoke.status.success(),
            "capgate revoke failed: {}",
            String::from_utf8_lossy(&revoke.stderr)
        );
        let mut after_line = String::new();
        stdout_reader.read_line(&mut after_line).unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(after_line.trim(), "REVOKED_EACCES");
    }

    #[test]
    fn macos_enforced_outbound_channel_pins_loopback_and_blocks_direct_egress() {
        if !macos_enforced_ready() {
            return;
        }
        let _serial = lock_registry();
        let tmp = TempDirGuard::new("mac-channel");
        let (proj, _cleanup) = link_enforced_project(tmp.path());
        let forbidden = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_arg = forbidden.local_addr().unwrap().port().to_string();
        let out = run_capgate(
            Some(&proj),
            &[
                "run",
                "--allow",
                "src/auth",
                "--connect",
                "api.example.com",
                "--read-only",
                "--",
                "/usr/bin/python3",
                "-c",
                OUTBOUND_CHANNEL_PY,
                &port_arg,
            ],
            &[],
        );
        assert!(
            out.status.success(),
            "macOS outbound channel run failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("MAC_CHANNEL_PINNED_OK"));
        drop(forbidden);
    }

    const MACH_DENY_PROBE_PY: &str = r#"
import ctypes, sys
lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
bp = ctypes.c_uint32.in_dll(lib, "bootstrap_port").value
assert bp != 0, "expected valid bootstrap_port"
lib.bootstrap_look_up.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)]
lib.bootstrap_look_up.restype = ctypes.c_int
for name in [
    b"com.apple.pasteboard.1",
    b"com.apple.SecurityServer",
    b"com.apple.coreservices.launchservicesd",
    b"com.apple.lsd.open",
]:
    port = ctypes.c_uint32(0)
    rc = lib.bootstrap_look_up(bp, name, ctypes.byref(port))
    assert rc != 0 and port.value == 0, f"sensitive Mach service reachable: {name!r} rc={rc} port={port.value}"
print("MACH_DENY_VERIFIED_OK")
"#;

    #[test]
    fn macos_enforced_blocks_sensitive_mach_services() {
        if !macos_enforced_ready() {
            return;
        }
        let _serial = lock_registry();
        let tmp = TempDirGuard::new("mac-mach-deny");
        let (proj, _cleanup) = link_enforced_project(tmp.path());
        let out = run_capgate(
            Some(&proj),
            &[
                "run",
                "--allow",
                "src/auth",
                "--read-only",
                "--",
                "/usr/bin/python3",
                "-c",
                MACH_DENY_PROBE_PY,
            ],
            &[],
        );
        assert!(
            out.status.success(),
            "macOS Mach deny probe failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("MACH_DENY_VERIFIED_OK"));
    }

    fn wait_for_reaped_capgate_mounts_and_pid(child_pid: &str) -> (bool, bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            let mounts = Command::new("/sbin/mount").output().unwrap();
            let mount_text = String::from_utf8_lossy(&mounts.stdout);
            let no_mounts = !mount_text.contains("capgate://session");
            let child_dead = !Command::new("/bin/kill")
                .args(["-0", child_pid])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success();
            if no_mounts && child_dead {
                return (true, true);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let mounts = Command::new("/sbin/mount").output().unwrap();
        let no_mounts = !String::from_utf8_lossy(&mounts.stdout).contains("capgate://session");
        let child_dead = !Command::new("/bin/kill")
            .args(["-0", child_pid])
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        (no_mounts, child_dead)
    }

    #[test]
    fn macos_enforced_sigkill_reaps_mount_and_child_process_group() {
        if !macos_enforced_ready() {
            return;
        }
        let _serial = lock_registry();
        let tmp = TempDirGuard::new("mac-sigkill-reap");
        let (proj, _cleanup) = link_enforced_project(tmp.path());
        let mut child = Command::new(capgate_bin())
            .current_dir(&proj)
            .args([
                "run",
                "--allow",
                "src/auth",
                "--read-only",
                "--",
                "/usr/bin/python3",
                "-c",
                "import os, sys, time; print(f'READY {os.getpid()}', flush=True); time.sleep(60)",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let child_pid = line
            .trim()
            .strip_prefix("READY ")
            .expect("expected READY <pid>")
            .to_owned();
        child.kill().unwrap();
        let _ = child.wait().unwrap();
        let (no_mounts, child_dead) = wait_for_reaped_capgate_mounts_and_pid(&child_pid);
        assert!(
            no_mounts,
            "leaked capgate://session mount remained after SIGKILL"
        );
        assert!(
            child_dead,
            "sandboxed child pid {child_pid} survived SIGKILL"
        );
    }
}
