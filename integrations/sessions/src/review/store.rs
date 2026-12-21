use super::*;
use rusqlite::{OpenFlags, TransactionBehavior};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{fs, path::Path};

fn has_edit_counter(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('session') WHERE name='edit_count')",
        [],
        |r| r.get(0),
    )
}

// Upgrade only older local preview stores. Recheck under the writer lock in
// case a concurrent opener migrated first. Never reset an existing budget.
fn migrate_edit_budget(db: &mut Connection) -> Result<()> {
    if !has_edit_counter(db)? {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !has_edit_counter(&tx)? {
            tx.execute_batch(
                "ALTER TABLE session ADD COLUMN edit_count INTEGER NOT NULL DEFAULT 0 CHECK(edit_count >= 0);
                 CREATE INDEX IF NOT EXISTS history_by_session ON history(session);
                 UPDATE session SET edit_count=(
                    SELECT count(*) FROM history WHERE history.session=session.id
                    AND event IN ('write','truncate','create','remove','rename')
                 );",
            )?;
        }
        tx.commit()?;
    }
    Ok(())
}

pub struct Store {
    pub(super) db: Connection,
    pub(super) owner: u32,
}

#[derive(Debug)]
pub struct History {
    pub time: i64,
    pub actor: u32,
    pub event: String,
    pub target: String,
}

impl Store {
    /// The trusted operator owns a private directory. Clients never receive its path or descriptor.
    fn connect(directory: &Path, create: bool) -> Result<Self> {
        // SAFETY: geteuid reads this process's effective Unix identity.
        let owner = unsafe { libc::geteuid() };
        let meta = directory.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o7777 != 0o700 {
            return Err(Error::UnsafeStore);
        }
        let resolved = directory.canonicalize()?;
        let live = resolved.symlink_metadata()?;
        if (live.dev(), live.ino()) != (meta.dev(), meta.ino()) {
            return Err(Error::UnsafeStore);
        }
        let file = resolved.join("workspace.sqlite");
        if create {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file)?;
        }
        let meta = file.symlink_metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != owner
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(Error::UnsafeStore);
        }
        let db = Connection::open_with_flags(
            file,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.execute_batch("PRAGMA foreign_keys=ON;PRAGMA trusted_schema=OFF;PRAGMA synchronous=FULL;PRAGMA secure_delete=ON;")?;
        Ok(Self { db, owner })
    }
    pub fn create(
        directory: &Path,
        objects: BTreeMap<String, Object>,
        reviewer: &capgate_protocol::EncodedKey,
    ) -> Result<Self> {
        if objects.len() > MAX_ENTRIES
            || objects.values().map(|o| o.data.len()).sum::<usize>() > MAX_TOTAL
        {
            return Err(Error::Limit);
        }
        for name in objects.keys() {
            path(name)?;
            if let Some((parent, _)) = name.rsplit_once('/')
                && !objects.get(parent).is_some_and(|o| o.directory)
            {
                return Err(Error::Invalid);
            }
        }
        let mut store = Self::connect(directory, true)?;
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("schema.sql"))?;
        tx.execute(
            "INSERT INTO workspace VALUES (?,1,0,?,?)",
            params![nonce()?, store.owner, reviewer.to_bytes()],
        )?;
        for (name, obj) in objects {
            tx.execute(
                "INSERT INTO published VALUES (1,?,?,?,?)",
                params![name, obj.directory, obj.mode, obj.data],
            )?;
        }
        authorization::reviewer(&tx)?;
        tick(&tx)?;
        tx.commit()?;
        Ok(store)
    }
    pub fn open(directory: &Path) -> Result<Self> {
        let mut store = Self::connect(directory, false)?;
        let owner: u32 = store
            .db
            .query_row("SELECT owner FROM workspace", [], |r| r.get(0))?;
        if store.owner != owner {
            return Err(Error::UnsafeStore);
        }
        // Never silently assign a reviewer to an older unsigned workspace.
        authorization::reviewer(&store.db)?;
        migrate_edit_budget(&mut store.db)?;
        Ok(store)
    }
    pub fn head(&self) -> Result<i64> {
        Ok(self
            .db
            .query_row("SELECT head FROM workspace", [], |r| r.get(0))?)
    }
    pub fn published(&self, revision: i64, name: &str) -> Result<Object> {
        path(name)?;
        Ok(self.db.query_row(
            "SELECT path,directory,mode,data FROM published WHERE revision=? AND path=?",
            params![revision, name],
            Object::row,
        )?)
    }
    pub fn start(&mut self, scope: &str, rights: Rights, duration: i64) -> Result<String> {
        path(scope)?;
        if !(1..=86400).contains(&duration) {
            return Err(Error::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = tick(&tx)?;
        let id = nonce()?;
        let base: i64 = tx.query_row("SELECT head FROM workspace", [], |r| r.get(0))?;
        let dir: bool = tx.query_row(
            "SELECT directory FROM published WHERE revision=? AND path=?",
            params![base, scope],
            |r| r.get(0),
        )?;
        if !dir {
            return Err(Error::Invalid);
        }
        tx.execute(
            "INSERT INTO session(id,base,scope,rights,expires) VALUES (?,?,?,?,?)",
            params![id, base, scope, rights.0, now + duration],
        )?;
        tx.execute("INSERT INTO private_entry(session,path,directory,mode,data)
            SELECT ?1,path,directory,mode,data FROM published WHERE revision=?2 AND (path=?3 OR instr(path,?3||'/')=1) ORDER BY path",params![id,base,scope])?;
        Session::load(&tx, &id)?.record(&tx, now, self.owner, "start", scope)?;
        tx.commit()?;
        Ok(id)
    }
    pub fn revoke(&mut self, id: &str) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = tick(&tx)?;
        let session = Session::load(&tx, id)?;
        if !session.revoked {
            tx.execute("UPDATE session SET revoked=1 WHERE id=?", [id])?;
            session.record(&tx, now, self.owner, "revoke", "")?;
        }
        tx.commit()?;
        Ok(())
    }
    pub fn history(&self, id: &str) -> Result<Vec<History>> {
        let mut query = self
            .db
            .prepare("SELECT stamp,actor,event,target FROM history WHERE session=? ORDER BY id")?;
        Ok(query
            .query_map([id], |r| {
                Ok(History {
                    time: r.get(0)?,
                    actor: r.get(1)?,
                    event: r.get(2)?,
                    target: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }
    pub fn editor(self, id: &str) -> Result<Editor> {
        Editor::new(self.db, id)
    }
}
