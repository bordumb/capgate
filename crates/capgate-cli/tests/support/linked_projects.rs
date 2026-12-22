//! Throwaway projects linked to a Capgate home, and running `capgate` inside them.

use capgate_files::{account_home_dir, lock_private_file_exclusive};
use capgate_protocol::to_hex;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

pub static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

pub fn run_capgate(cwd: Option<&Path>, args: &[&str], envs: &[(&str, &str)]) -> Output {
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

pub fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("stdout json")
}

pub fn json_err(out: &Output) -> Value {
    serde_json::from_slice(&out.stderr).expect("stderr json")
}

pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(tag: &str) -> Self {
        let id = capgate_runtime::random_object_id().expect("random id");
        let dir =
            std::env::temp_dir().join(format!("cg-s29-{tag}-{}", &to_hex(id.as_bytes())[..12]));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct LinkedProjectCleanup {
    pub project_path: PathBuf,
    pub home_dirs: Vec<PathBuf>,
}

impl LinkedProjectCleanup {
    pub fn new(project_path: &Path) -> Self {
        Self {
            project_path: project_path
                .canonicalize()
                .unwrap_or_else(|_| project_path.to_path_buf()),
            home_dirs: Vec::new(),
        }
    }
    pub fn track_home(&mut self, home: PathBuf) {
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

pub fn setup_dirty_project(tmp: &Path) -> (PathBuf, LinkedProjectCleanup) {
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

pub fn lock_registry() -> std::sync::MutexGuard<'static, ()> {
    REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
