use super::*;
use rusqlite::{OptionalExtension, TransactionBehavior};

/// Intentional private protocol. A v1 action or write bit cannot construct an Editor.
pub struct Editor {
    db: Connection,
    session: String,
    root: i64,
}
pub enum Edit<'a> {
    Write { offset: u64, bytes: &'a [u8] },
    Truncate(u64),
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub inode: i64,
    pub name: String,
    pub directory: bool,
    pub size: i64,
}

fn item(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        inode: row.get(0)?,
        name: row.get(1)?,
        directory: row.get(2)?,
        size: row.get(3)?,
    })
}
fn get(db: &Connection, s: &Session, inode: i64) -> Result<Entry> {
    db.query_row(
        "SELECT inode,path,directory,length(data) FROM private_entry WHERE session=? AND inode=?",
        params![s.id, inode],
        item,
    )
    .optional()?
    .ok_or(Error::Stale)
}
fn named(db: &Connection, s: &Session, name: &str) -> Result<Option<Entry>> {
    Ok(db.query_row("SELECT inode,path,directory,length(data) FROM private_entry WHERE session=? AND path=?",params![s.id,name],item).optional()?)
}
fn child(db: &Connection, s: &Session, parent: i64, name: &str) -> Result<String> {
    let dir = get(db, s, parent)?;
    if !dir.directory || name.contains('/') {
        return Err(Error::Invalid);
    }
    let name = format!("{}/{name}", dir.name);
    if !path(&s.scope)?.contains(&path(&name)?) {
        return Err(Error::Denied);
    }
    Ok(name)
}
fn original_mode(db: &Connection, s: &Session, name: &str, directory: bool) -> Result<u32> {
    let original: Option<(bool, u32)> = db
        .query_row(
            "SELECT directory,mode FROM published WHERE revision=? AND path=?",
            params![s.base, name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((old, mode)) = original {
        if old != directory {
            return Err(Error::Invalid);
        }
        if !directory {
            s.rights.require(Right::ModifyFile)?;
        }
        Ok(mode)
    } else {
        Ok(if directory { 0o755 } else { 0o644 })
    }
}

// Initialize the projection from canonical rows at editor open, never per
// write. Concurrent editors compare it under the same writer reservation.
// The independent staged snapshot still checks the bounds at freeze/apply.
fn open_usage(db: &Connection, s: &Session) -> Result<()> {
    db.execute_batch(include_str!("usage.sql"))?;
    let (entries,total):(i64,i64)=db.query_row(
        "SELECT count(*),coalesce(sum(bytes),0) FROM (
             SELECT length(data) AS bytes FROM private_entry WHERE session=?1
             UNION ALL SELECT length(data) FROM published WHERE revision=?2 AND path<>?3 AND instr(path,?3||'/')<>1)",
        params![s.id,s.base,s.scope],|r|Ok((r.get(0)?,r.get(1)?)))?;
    db.execute(
        "INSERT INTO edit_usage VALUES (?1,?2,?3) ON CONFLICT(session) DO NOTHING",
        params![s.id, entries, total],
    )?;
    let stored: (i64, i64) = db.query_row(
        "SELECT entries,bytes FROM edit_usage WHERE session=?",
        [&s.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if stored != (entries, total) {
        return Err(Error::Changed);
    }
    adjust_usage(db, s, 0, 0)
}

fn adjust_usage(db: &Connection, s: &Session, entries: i64, bytes: i64) -> Result<()> {
    let changed = db.execute(
        "UPDATE edit_usage SET entries=entries+?2,bytes=bytes+?3 WHERE session=?1
          AND entries+?2 BETWEEN 0 AND ?4 AND bytes+?3 BETWEEN 0 AND ?5",
        params![s.id, entries, bytes, MAX_ENTRIES as i64, MAX_TOTAL as i64],
    )?;
    if changed != 1 {
        return Err(Error::Limit);
    }
    Ok(())
}

impl Editor {
    pub(super) fn new(db: Connection, id: &str) -> Result<Self> {
        let session = Session::load(&db, id)?;
        let root = named(&db, &session, &session.scope)?
            .ok_or(Error::Missing)?
            .inode;
        let mut editor = Self {
            db,
            session: id.into(),
            root,
        };
        editor.access(|tx, s, _| open_usage(tx, s))?;
        Ok(editor)
    }
    pub fn root(&self) -> i64 {
        self.root
    }
    fn access<T>(&mut self, f: impl FnOnce(&Connection, &Session, i64) -> Result<T>) -> Result<T> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let session = Session::load(&tx, &self.session)?;
        let now = tick(&tx)?;
        session.live(now)?;
        if session.review.is_some() {
            return Err(Error::Frozen);
        }
        let result = f(&tx, &session, now)?;
        session.live(tick(&tx)?)?;
        tx.commit()?;
        Ok(result)
    }
    pub fn stat(&mut self, inode: i64) -> Result<Entry> {
        self.access(|tx, s, _| get(tx, s, inode))
    }
    pub fn lookup(&mut self, parent: i64, name: &str) -> Result<Entry> {
        self.access(|tx, s, _| named(tx, s, &child(tx, s, parent, name)?)?.ok_or(Error::Missing))
    }
    pub fn list(&mut self, inode: i64) -> Result<Vec<Entry>> {
        self.access(|tx, s, _| {
            let dir = get(tx, s, inode)?;
            if !dir.directory {
                return Err(Error::Invalid);
            }
            let mut query = tx.prepare(
                "SELECT inode,substr(path,length(?2)+2),directory,length(data)
               FROM private_entry WHERE session=?1 AND instr(path,?2||'/')=1
               AND instr(substr(path,length(?2)+2),'/')=0 ORDER BY path",
            )?;
            Ok(query
                .query_map(params![s.id, dir.name], item)?
                .collect::<rusqlite::Result<_>>()?)
        })
    }
    pub fn read(&mut self, inode: i64) -> Result<Vec<u8>> {
        self.access(|tx, s, _| {
            if get(tx, s, inode)?.directory {
                return Err(Error::Invalid);
            }
            Ok(tx.query_row(
                "SELECT data FROM private_entry WHERE inode=?",
                [inode],
                |r| r.get(0),
            )?)
        })
    }
    pub fn create(&mut self, parent: i64, name: &str, directory: bool) -> Result<Entry> {
        self.access(|tx, s, now| {
            s.rights.require(if directory {
                Right::CreateDir
            } else {
                Right::CreateFile
            })?;
            let target = child(tx, s, parent, name)?;
            if named(tx, s, &target)?.is_some() {
                return Err(Error::Exists);
            }
            let mode = original_mode(tx, s, &target, directory)?;
            tx.execute(
                "INSERT INTO private_entry(session,path,directory,mode,data) VALUES (?,?,?,?,x'')",
                params![s.id, target, directory, mode],
            )?;
            let inode = tx.last_insert_rowid();
            adjust_usage(tx, s, 1, 0)?;
            s.record_edit(tx, now, "create", &target)?;
            get(tx, s, inode)
        })
    }
    pub fn edit(&mut self, inode: i64, action: Edit<'_>) -> Result<Entry> {
        self.access(|tx, s, now| {
            s.rights.require(Right::ModifyFile)?;
            let entry = get(tx, s, inode)?;
            if entry.directory {
                return Err(Error::Invalid);
            }
            let mut data: Vec<u8> = tx.query_row(
                "SELECT data FROM private_entry WHERE inode=?",
                [inode],
                |r| r.get(0),
            )?;
            let checked = |len: u64| {
                if len > MAX_FILE as u64 {
                    Err(Error::Limit)
                } else {
                    Ok(len as usize)
                }
            };
            let event = match action {
                Edit::Truncate(n) => {
                    data.resize(checked(n)?, 0);
                    "truncate"
                }
                Edit::Write { offset, bytes } => {
                    let end = checked(offset.checked_add(bytes.len() as u64).ok_or(Error::Limit)?)?;
                    if !bytes.is_empty() {
                        if end > data.len() {
                            data.resize(end, 0);
                        }
                        data[offset as usize..end].copy_from_slice(bytes);
                    }
                    "write"
                }
            };
            tx.execute(
                "UPDATE private_entry SET data=? WHERE inode=?",
                params![data, inode],
            )?;
            adjust_usage(tx, s, 0, data.len() as i64 - entry.size)?;
            s.record_edit(tx, now, event, &entry.name)?;
            get(tx, s, inode)
        })
    }
    pub fn remove(&mut self, parent: i64, name: &str, directory: bool) -> Result<()> {
        self.access(|tx,s,now|{
            s.rights.require(if directory{Right::RemoveDir}else{Right::RemoveFile})?;
            let target=child(tx,s,parent,name)?;
            let entry=named(tx,s,&target)?.ok_or(Error::Missing)?;
            if entry.directory!=directory{return Err(Error::Invalid);}
            if directory && tx.query_row("SELECT EXISTS(SELECT 1 FROM private_entry WHERE session=? AND instr(path,?||'/')=1)",params![s.id,target],|r|r.get::<_,bool>(0))?{return Err(Error::NonEmpty);}
            tx.execute("DELETE FROM private_entry WHERE inode=?",[entry.inode])?;
            adjust_usage(tx,s,-1,-entry.size)?;
            s.record_edit(tx,now,"remove",&target)
        })
    }
    pub fn rename(&mut self, parent: i64, from: &str, to: &str, exclusive: bool) -> Result<()> {
        self.access(|tx, s, now| {
            s.rights.require(Right::RenameFile)?;
            let source = child(tx, s, parent, from)?;
            let target = child(tx, s, parent, to)?;
            let original = named(tx, s, &source)?.ok_or(Error::Missing)?;
            if original.directory {
                return Err(Error::Invalid);
            }
            if source == target {
                return if exclusive {
                    Err(Error::Exists)
                } else {
                    Ok(())
                };
            }
            s.rights.require(Right::RemoveFile)?;
            let destination = named(tx, s, &target)?;
            if let Some(existing) = &destination {
                if exclusive {
                    return Err(Error::Exists);
                }
                if existing.directory {
                    return Err(Error::IsDirectory);
                }
                s.rights.require(Right::ModifyFile)?;
            } else {
                s.rights.require(Right::CreateFile)?;
            }
            let mode = original_mode(tx, s, &target, false)?;
            if let Some(existing) = destination {
                tx.execute("DELETE FROM private_entry WHERE inode=?", [existing.inode])?;
                adjust_usage(tx, s, -1, -existing.size)?;
            }
            tx.execute(
                "UPDATE private_entry SET path=?,mode=? WHERE inode=?",
                params![target, mode, original.inode],
            )?;
            s.record_edit(tx, now, "rename", &format!("{source} -> {target}"))
        })
    }
}
