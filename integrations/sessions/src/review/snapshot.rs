//! Canonical identities cover the complete managed revision, including unchanged
//! entries outside the edit scope. No backing paths are embedded in a proof.
use super::*;
use capgate_protocol::to_hex;
use rusqlite::Params;
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;

pub(super) struct Snapshot(pub(super) BTreeMap<String, Object>);
impl Snapshot {
    fn load(tx: &Connection, sql: &str, bindings: impl Params) -> Result<Self> {
        let mut stmt = tx.prepare(sql)?;
        let mut rows = stmt.query(bindings)?;
        let mut objects = BTreeMap::new();
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let obj = Object::row(row)?;
            path(&name)?;
            bytes += obj.data.len();
            if objects.len() >= MAX_ENTRIES || bytes > MAX_TOTAL || obj.data.len() > MAX_FILE {
                return Err(Error::Limit);
            }
            if obj.mode & !0o777 != 0 || (obj.directory && !obj.data.is_empty()) {
                return Err(Error::Changed);
            }
            if let Some((parent, _)) = name.rsplit_once('/')
                && !objects.get(parent).is_some_and(|o: &Object| o.directory)
            {
                return Err(Error::Changed);
            }
            if objects.insert(name, obj).is_some() {
                return Err(Error::Changed);
            }
        }
        Ok(Self(objects))
    }

    pub(super) fn published(tx: &Connection, revision: i64) -> Result<Self> {
        Self::load(
            tx,
            "SELECT path,directory,mode,data FROM published WHERE revision=? ORDER BY path",
            [revision],
        )
    }

    pub(super) fn staged(tx: &Connection, s: &Session) -> Result<Self> {
        Self::load(
            tx,
            "SELECT path,directory,mode,data FROM private_entry WHERE session=?1
            UNION ALL SELECT path,directory,mode,data FROM published
            WHERE revision=?2 AND path<>?3 AND instr(path,?3||'/')<>1 ORDER BY path",
            params![s.id, s.base, s.scope],
        )
    }

    pub(super) fn digest(&self) -> String {
        let mut h = Sha512::new();
        h.update(b"capgate/managed-revision/v1\0");
        h.update((self.0.len() as u32).to_le_bytes());
        for (name, obj) in &self.0 {
            h.update((name.len() as u32).to_le_bytes());
            h.update(name);
            h.update([u8::from(obj.directory)]);
            h.update(obj.mode.to_le_bytes());
            h.update((obj.data.len() as u64).to_le_bytes());
            h.update(&obj.data);
        }
        to_hex(&h.finalize())
    }
}
