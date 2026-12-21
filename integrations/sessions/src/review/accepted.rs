use super::{publish::compare_snapshot, snapshot::Snapshot, *};
use rusqlite::{OptionalExtension, TransactionBehavior};

/// Borrowed only while a current, explicitly accepted managed revision is pinned.
pub struct AcceptedHead {
    workspace: String,
    revision: i64,
    review: String,
    request: String,
    session: String,
    digest: String,
}
impl AcceptedHead {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn review(&self) -> &str {
        &self.review
    }
    pub fn request(&self) -> &str {
        &self.request
    }
    pub fn session(&self) -> &str {
        &self.session
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

impl Store {
    /// Keep the write reservation until the callback returns. No second writer may
    /// change head during the callback. External effects retain their own outcomes.
    pub fn with_accepted_head<T>(
        &mut self,
        request: &str,
        f: impl FnOnce(&AcceptedHead) -> T,
    ) -> Result<T> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (workspace, head, id, review, signature) = tx
            .query_row(
                "SELECT w.id,w.head,s.id,s.review,d.signature FROM decision d
             JOIN session s ON s.id=d.session JOIN workspace w ON w.owner=d.actor
             WHERE d.request=?1 AND w.owner=?2 AND d.operation='apply' AND s.terminal='apply'
             AND d.review=s.review AND d.result=s.result AND s.revoked=0
             AND d.result=w.head AND s.base+1=w.head",
                params![request, self.owner],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::Conflict)?;
        DecisionIntent::new(&id, &review, request, Decision::Apply)?
            .verify(&authorization::reviewer(&tx)?, &signature)?;
        let session = Session::read(&tx, &id)?;
        let checked = compare_snapshot(&tx, &session, &Snapshot::published(&tx, head)?)?;
        if checked.id() != review {
            return Err(Error::Changed);
        }
        let accepted = AcceptedHead {
            workspace,
            revision: head,
            review,
            request: request.to_owned(),
            session: id,
            digest: checked.snapshot_digest().to_owned(),
        };
        // Sample under the write reservation immediately before external use.
        tick(&tx)?;
        let value = f(&accepted);
        tx.commit()?;
        Ok(value)
    }
}
