//! Deterministic cost checks over the same small, flat fixture in all three paths.
use super::Result;
use capgate_protocol::{CallOperation, MatchMode, Reader, ResourceScope};
use capgate_session::{gateway::Adapter, view::Source};
use std::{fs, path::Path, time::Instant};

const FILE: &str = "src/auth/login.rs";
const DIRECTORY: &str = "src/auth";
const STUB: &[u8] = b"pub fn login() {}\n";
const REPEATS: usize = 10;

enum Access {
    Files(&'static Path),
    Direct(Box<Adapter>),
}

impl Access {
    fn get(&mut self, path: &str) -> Result<Vec<u8>> {
        match self {
            Self::Files(root) => Ok(fs::read(root.join(path))?),
            Self::Direct(adapter) => adapter
                .fetch(
                    CallOperation::ReadFile,
                    ResourceScope::parse_fs(MatchMode::Exact, path)?,
                )
                .map_err(|e| format!("{e:?}").into()),
        }
    }
    fn list(&mut self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        match self {
            Self::Files(root) => {
                for entry in fs::read_dir(root.join(DIRECTORY))? {
                    names.push(
                        entry?
                            .file_name()
                            .into_string()
                            .map_err(|_| "invalid name")?,
                    );
                }
            }
            Self::Direct(adapter) => {
                let bytes = adapter
                    .fetch(
                        CallOperation::ListDirectory,
                        ResourceScope::parse_fs(MatchMode::Exact, DIRECTORY)?,
                    )
                    .map_err(|e| format!("{e:?}"))?;
                let mut r = Reader::new(&bytes);
                for _ in 0..r.read_u32()? {
                    names.push(String::from_utf8(r.read_blob(128, "entry")?.to_vec())?);
                }
                r.finish()?;
            }
        }
        names.sort();
        if names != [".hidden", "binary", "empty", "login.rs"] {
            return Err("incomplete listing".into());
        }
        Ok(names)
    }
}

pub fn run(which: &str) -> Result<()> {
    let mut route = match which {
        "native" => Access::Files(Path::new("gw/ws")),
        "gateway" => Access::Direct(Box::new(
            Adapter::open(Path::new("caller"), "ipc/sock".into())?.0,
        )),
        "mount" => Access::Files(Path::new(".")),
        _ => return Err("unknown measurement".into()),
    };
    for task in ["read", "list", "search"] {
        let mut times = [0u128; REPEATS];
        for slot in &mut times {
            let start = Instant::now();
            match task {
                "read" => assert_eq!(route.get(FILE)?, STUB),
                "list" => {
                    route.list()?;
                }
                _ => {
                    let mut matches = Vec::new();
                    for name in route.list()? {
                        let bytes = route.get(&format!("{DIRECTORY}/{name}"))?;
                        if bytes.windows(5).any(|w| w == b"login") {
                            matches.push(name);
                        }
                    }
                    assert_eq!(matches, ["login.rs"]);
                }
            }
            *slot = start.elapsed().as_micros();
        }
        let first = times[0];
        times.sort();
        let percentile = |p: usize| times[(times.len() * p).div_ceil(100) - 1];
        println!(
            "cost path={which} task={task} n={REPEATS} first_us={first} p50_us={} p95_us={} p99_us={}",
            percentile(50),
            percentile(95),
            percentile(99)
        );
    }
    Ok(())
}
