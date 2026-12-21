//! Zero-TCP ephemeral local PostgreSQL server launcher for isolated multi-replica testing.

use capgate_runtime::RuntimeError;
use postgres::{Client, NoTls};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Ephemeral PostgreSQL instance listening strictly on a private (`0700`) Unix domain socket
/// directory (`listen_addresses = ''`), cleaned up automatically on `Drop`.
pub struct EphemeralPostgresCluster {
    base_dir: PathBuf,
    conn_str: String,
    pg_ctl_bin: Option<PathBuf>,
    child: Option<Child>,
}

impl EphemeralPostgresCluster {
    /// Start an isolated local Unix-socket PostgreSQL cluster, or connect to an isolated schema
    /// when `CAPGATE_TEST_POSTGRES_URL` is configured.
    pub fn start() -> Result<Self, RuntimeError> {
        let nonce = capgate_runtime::random_object_id()?;
        let base_dir = std::env::temp_dir().join(format!(
            "cg-ee-pg-{}",
            &capgate_protocol::to_hex(nonce.as_bytes())[..12]
        ));
        create_private_dir(&base_dir)?;
        if let Ok(url) = std::env::var("CAPGATE_TEST_POSTGRES_URL")
            && !url.trim().is_empty()
        {
            return Ok(Self {
                base_dir,
                conn_str: url,
                pg_ctl_bin: None,
                child: None,
            });
        }
        let (initdb_bin, postgres_bin, pg_ctl_bin) = locate_postgres_binaries()?;
        let data_dir = base_dir.join("data");
        let sock_dir = base_dir.join("sock");
        create_private_dir(&sock_dir)?;
        run_initdb(&initdb_bin, &data_dir)?;
        let child = spawn_postgres(&postgres_bin, &data_dir, &sock_dir)?;
        let conn_str = format!("host={} user=postgres dbname=postgres", sock_dir.display());
        let mut cluster = Self {
            base_dir,
            conn_str,
            pg_ctl_bin,
            child: Some(child),
        };
        cluster.wait_until_ready(Duration::from_secs(10))?;
        Ok(cluster)
    }

    pub fn connection_string(&self) -> &str {
        &self.conn_str
    }

    pub fn connect_client(&self) -> Result<Client, RuntimeError> {
        Client::connect(&self.conn_str, NoTls)
            .map_err(|e| RuntimeError::State(format!("postgres connect failed: {e}")))
    }

    fn wait_until_ready(&mut self, timeout: Duration) -> Result<(), RuntimeError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(mut client) = Client::connect(&self.conn_str, NoTls)
                && client.simple_query("SELECT 1").is_ok()
            {
                return Ok(());
            }
            if let Some(child) = &mut self.child
                && let Ok(Some(status)) = child.try_wait()
            {
                return Err(RuntimeError::State(format!(
                    "ephemeral postgres exited prematurely: {status}"
                )));
            }
            if Instant::now() >= deadline {
                return Err(RuntimeError::State(
                    "timed out waiting for ephemeral postgres readiness".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

impl Drop for EphemeralPostgresCluster {
    fn drop(&mut self) {
        if let Some(pg_ctl) = &self.pg_ctl_bin {
            // Use `pg_ctl stop -m fast` so PostgreSQL unlinks its System V shared memory interlock
            // (`shmctl(IPC_RMID)`) cleanly instead of leaking macOS `SHMMNI` slots on `SIGKILL`.
            let _ = Command::new(pg_ctl)
                .args(["stop", "-m", "fast", "-s", "-w", "-t", "5", "-D"])
                .arg(self.base_dir.join("data"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(mut child) = self.child.take() {
            if let Ok(None) = child.try_wait() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.base_dir);
    }
}

fn create_private_dir(path: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| RuntimeError::Filesystem(format!("mkdir {}: {e}", path.display())))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
            .map_err(|e| RuntimeError::Filesystem(format!("mkdir {}: {e}", path.display())))
    }
}

type PgBinaries = (PathBuf, PathBuf, Option<PathBuf>);

fn locate_postgres_binaries() -> Result<PgBinaries, RuntimeError> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.push(PathBuf::from("/opt/homebrew/bin"));
    dirs.push(PathBuf::from("/usr/local/bin"));
    if let Ok(entries) = std::fs::read_dir("/usr/lib/postgresql") {
        let mut pg_vers: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|d| d.path().join("bin")))
            .collect();
        pg_vers.sort();
        pg_vers.reverse();
        dirs.extend(pg_vers);
    }
    for dir in dirs {
        let initdb = dir.join("initdb");
        let pg = dir.join("postgres");
        let pg_ctl = dir.join("pg_ctl");
        if initdb.is_file() && pg.is_file() {
            return Ok((initdb, pg, pg_ctl.is_file().then_some(pg_ctl)));
        }
    }
    Err(RuntimeError::State(
        "postgres/initdb binaries not found and CAPGATE_TEST_POSTGRES_URL unset".into(),
    ))
}

fn run_initdb(initdb_bin: &Path, data_dir: &Path) -> Result<(), RuntimeError> {
    let out = Command::new(initdb_bin)
        .args([
            "--no-sync",
            "--auth=trust",
            "--username=postgres",
            "--encoding=UTF8",
            "--locale=C",
        ])
        .arg("-D")
        .arg(data_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| RuntimeError::State(format!("spawn initdb: {e}")))?;
    if !out.status.success() {
        return Err(RuntimeError::State(format!(
            "initdb failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

fn spawn_postgres(
    postgres_bin: &Path,
    data_dir: &Path,
    sock_dir: &Path,
) -> Result<Child, RuntimeError> {
    Command::new(postgres_bin)
        .arg("-F")
        .arg("-D")
        .arg(data_dir)
        .arg("-k")
        .arg(sock_dir)
        .arg("-h")
        .arg("")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| RuntimeError::State(format!("spawn postgres: {e}")))
}
