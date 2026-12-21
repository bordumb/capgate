//! Private, bounded editing for one managed workspace. This operator-local contract
//! is independent of the v1 filesystem permissions and signed action ledger.
mod accepted;
mod authorization;
pub use authorization::DecisionIntent;
mod check;
mod edit;
mod publish;
mod snapshot;
mod store;

pub use accepted::AcceptedHead;
pub use check::{CheckInput, TestRun};
pub use edit::{Edit, Editor, Entry};
pub use publish::{Decision, Review};
pub use store::{History, Store};

use capgate_protocol::{MatchMode, ResourceScope};
use rusqlite::{Connection, params};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_ENTRIES: usize = 1024;
pub const MAX_FILE: usize = 1 << 20;
pub const MAX_TOTAL: usize = 8 << 20;
/// Includes same-size rewrites and truncations. Cleanup and decisions stay available.
pub const MAX_EDIT_EVENTS: i64 = 4096;

#[derive(Debug)]
pub enum Error {
    Storage(rusqlite::Error),
    Io(std::io::Error),
    UnsafeStore,
    Invalid,
    Limit,
    Missing,
    Exists,
    NonEmpty,
    IsDirectory,
    Stale,
    StaleBase { expected: i64, current: i64 },
    Denied,
    Expired,
    Revoked,
    Frozen,
    Binary,
    Changed,
    Conflict,
    Empty,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "review: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Permissions of the local private-edit/v1 contract. No combination authorizes publication.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Right {
    CreateFile = 1,
    ModifyFile = 2,
    RemoveFile = 4,
    RenameFile = 8,
    CreateDir = 16,
    RemoveDir = 32,
}
#[derive(Clone, Copy)]
pub struct Rights(u8);
impl Rights {
    pub const EDIT: Self = Self(63);
    pub fn only(rights: &[Right]) -> Self {
        Self(rights.iter().fold(0, |bits, r| bits | *r as u8))
    }
    fn require(self, right: Right) -> Result<()> {
        if self.0 & right as u8 == 0 {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    directory: bool,
    mode: u32,
    data: Vec<u8>,
}
impl Object {
    pub fn file(mode: u32, data: Vec<u8>) -> Result<Self> {
        if data.len() > MAX_FILE {
            return Err(Error::Limit);
        }
        Self::new(false, mode, data)
    }
    pub fn directory(mode: u32) -> Result<Self> {
        Self::new(true, mode, vec![])
    }
    fn new(directory: bool, mode: u32, data: Vec<u8>) -> Result<Self> {
        if mode & !0o777 != 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            directory,
            mode,
            data,
        })
    }
    pub fn is_directory(&self) -> bool {
        self.directory
    }
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
    pub fn mode(&self) -> u32 {
        self.mode
    }
    fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            directory: row.get(1)?,
            mode: row.get(2)?,
            data: row.get(3)?,
        })
    }
}

struct Session {
    id: String,
    base: i64,
    scope: String,
    rights: Rights,
    expires: i64,
    revoked: bool,
    review: Option<String>,
    terminal: Option<String>,
}
impl Session {
    fn read(tx: &Connection, id: &str) -> Result<Self> {
        let session = tx.query_row(
            "SELECT base,scope,rights,expires,revoked,review,terminal FROM session WHERE id=?",
            [id],
            |r| {
                Ok(Self {
                    id: id.into(),
                    base: r.get(0)?,
                    scope: r.get(1)?,
                    rights: Rights(r.get(2)?),
                    expires: r.get(3)?,
                    revoked: r.get(4)?,
                    review: r.get(5)?,
                    terminal: r.get(6)?,
                })
            },
        )?;
        Ok(session)
    }
    fn load(tx: &Connection, id: &str) -> Result<Self> {
        let session = Self::read(tx, id)?;
        if session.terminal.is_some() {
            return Err(Error::Conflict);
        }
        Ok(session)
    }
    fn live(&self, now: i64) -> Result<()> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        if now >= self.expires {
            return Err(Error::Expired);
        }
        Ok(())
    }
    fn record_edit(&self, tx: &Connection, now: i64, event: &str, target: &str) -> Result<()> {
        // Reserve and log in the editor's transaction so a failed reservation
        // rolls back every private entry change, including replacement deletes.
        if tx.execute(
            "UPDATE session SET edit_count=edit_count+1 WHERE id=?1 AND edit_count<?2",
            params![self.id, MAX_EDIT_EVENTS],
        )? != 1
        {
            return Err(Error::Limit);
        }
        self.record(tx, now, EDITOR, event, target)
    }
    fn record(
        &self,
        tx: &Connection,
        now: i64,
        actor: u32,
        event: &str,
        target: &str,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO history(session,stamp,actor,event,target) VALUES (?,?,?,?,?)",
            params![self.id, now, actor, event, target],
        )?;
        Ok(())
    }
}
fn path(name: &str) -> Result<ResourceScope> {
    ResourceScope::parse_fs(MatchMode::PrefixSubtree, name).map_err(|_| Error::Invalid)
}
fn tick(tx: &Connection) -> Result<i64> {
    let now: i64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Denied)?
        .as_secs()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    if tx.execute("UPDATE workspace SET clock=?1 WHERE clock<=?1", [now])? != 1 {
        return Err(Error::Denied);
    }
    Ok(now)
}
fn nonce() -> Result<String> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Denied)?;
    Ok(capgate_protocol::to_hex(&id))
}
/// UID reserved for the unprivileged client in the disposable VM.
pub const EDITOR: u32 = 24001;
