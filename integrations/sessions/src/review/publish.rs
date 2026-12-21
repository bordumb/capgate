//! The reviewer sees escaped, complete before/after bytes from the same objects
//! whose identities are bound into the review. No patch is applied to a checkout.
mod verify;

use super::snapshot::Snapshot;
use super::*;
use capgate_protocol::to_hex;
use rusqlite::{OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha512};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
pub enum Decision {
    Apply,
    Discard,
}
impl Decision {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Discard => "discard",
        }
    }
}

struct Change {
    name: String,
    old: Option<Object>,
    new: Option<Object>,
}
impl Change {
    fn operation(&self) -> char {
        if self.old.is_none() {
            'A'
        } else if self.new.is_none() {
            'D'
        } else {
            'M'
        }
    }
    fn identity(object: &Option<Object>) -> String {
        match object {
            None => "-".into(),
            Some(o) => format!(
                "{} {:04o} {} {}",
                if o.directory { "directory" } else { "file" },
                o.mode,
                o.data.len(),
                to_hex(&Sha512::digest(&o.data))
            ),
        }
    }
    fn render(&self) -> String {
        let mut out = format!("{} {}\n", self.operation(), self.name);
        for (tag, obj) in [("before", &self.old), ("after", &self.new)] {
            out.push_str(&format!("  {tag} {}\n", Self::identity(obj)));
            if let Some(o) = obj
                && !o.directory
            {
                out.push_str("    ");
                for b in &o.data {
                    for ch in std::ascii::escape_default(*b) {
                        out.push(char::from(ch));
                    }
                }
                out.push('\n');
            }
        }
        out
    }
}

pub struct Review {
    reports: Vec<TestRun>,
    snapshot_digest: String,
    id: String,
    manifest: String,
    header: String,
    changes: Vec<Change>,
}
impl Review {
    pub fn tests(&self) -> &[TestRun] {
        &self.reports
    }
    pub fn snapshot_digest(&self) -> &str {
        &self.snapshot_digest
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn manifest(&self) -> &str {
        &self.manifest
    }
    pub fn render(&self) -> String {
        let mut report = self.header.clone();
        for change in &self.changes {
            report.push_str(&change.render());
        }
        for run in &self.reports {
            report.push_str(&run.line());
        }
        report.push_str(&format!(
            "review={} changed={} agent_reports=unverified\n",
            self.id,
            self.changes.len()
        ));
        report
    }
    pub fn bytes(&self, name: &str, after: bool) -> Option<&[u8]> {
        let change = self.changes.iter().find(|c| c.name == name)?;
        let object = if after {
            change.new.as_ref()
        } else {
            change.old.as_ref()
        }?;
        (!object.directory).then_some(object.bytes())
    }
}

fn compare(tx: &Connection, s: &Session) -> Result<Review> {
    compare_snapshot(tx, s, &Snapshot::staged(tx, s)?)
}
pub(super) fn compare_snapshot(
    tx: &Connection,
    s: &Session,
    snapshot: &Snapshot,
) -> Result<Review> {
    let base = Snapshot::published(tx, s.base)?;
    let base_digest = base.digest();
    let snapshot_digest = snapshot.digest();
    let mut old = base.0;
    let new = &snapshot.0;
    let names = old
        .keys()
        .chain(new.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let (workspace, owner): (String, u32) =
        tx.query_row("SELECT id,owner FROM workspace", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let reviewer = to_hex(&capgate_crypto::key_id(&authorization::reviewer(tx)?));
    let header = format!(
        "private-edit/v1 workspace={workspace} operator={owner} reviewer={reviewer} session={} base={} scope={} rights={} deadline={} base_digest={base_digest} snapshot_digest={snapshot_digest}\n",
        s.id, s.base, s.scope, s.rights.0, s.expires
    );
    let mut manifest = header.clone();
    let mut changes = Vec::new();
    for name in names {
        let prior = old.remove(&name);
        let candidate = new.get(&name);
        if prior.as_ref() == candidate {
            continue;
        }
        if name == s.scope || !path(&s.scope)?.contains(&path(&name)?) {
            return Err(Error::Changed);
        }
        for obj in prior.iter().chain(candidate) {
            if obj.data.contains(&0) || std::str::from_utf8(&obj.data).is_err() {
                return Err(Error::Binary);
            }
        }
        let change = Change {
            name,
            old: prior,
            new: candidate.cloned(),
        };
        manifest.push_str(&format!(
            "{} {} {} | {}\n",
            change.operation(),
            change.name,
            Change::identity(&change.old),
            Change::identity(&change.new)
        ));
        changes.push(change);
    }
    if changes.is_empty() {
        return Err(Error::Empty);
    }
    let id = to_hex(&Sha512::digest(manifest.as_bytes()));
    if let Some(ref frozen) = s.review {
        let committed: String =
            tx.query_row("SELECT manifest FROM session WHERE id=?", [&s.id], |r| {
                r.get(0)
            })?;
        if frozen != &id || committed != manifest {
            return Err(Error::Changed);
        }
    }
    Ok(Review {
        reports: Vec::new(),
        snapshot_digest,
        id,
        manifest,
        header,
        changes,
    })
}

impl Store {
    pub fn freeze(&mut self, id: &str) -> Result<Review> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = tick(&tx)?;
        let session = Session::load(&tx, id)?;
        session.live(now)?;
        let mut review = compare(&tx, &session)?;
        review.reports = check::reports(&tx, &session, &review)?;
        if session.review.is_none() {
            tx.execute(
                "UPDATE session SET review=?,manifest=? WHERE id=?",
                params![review.id, review.manifest, id],
            )?;
            session.record(&tx, now, self.owner, "frozen", &review.id)?;
        }
        tx.commit()?;
        Ok(review)
    }
    /// Explicit cleanup for an unreviewable generation (empty, revoked, binary or interrupted).
    pub fn abandon(&mut self, id: &str) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = tick(&tx)?;
        let session = Session::load(&tx, id)?;
        if session.review.is_some() {
            return Err(Error::Frozen);
        }
        tx.execute("UPDATE session SET terminal='abandoned' WHERE id=?", [id])?;
        tx.execute("DELETE FROM private_entry WHERE session=?", [id])?;
        session.record(&tx, now, self.owner, "abandoned", "")?;
        tx.commit()?;
        Ok(())
    }
    pub fn commit_decision(
        &mut self,
        intent: &DecisionIntent<'_>,
        signature: &[u8],
    ) -> Result<i64> {
        let DecisionIntent {
            session: id,
            review,
            request,
            operation,
        } = *intent;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pinned = authorization::reviewer(&tx)?;
        intent.verify(&pinned, signature)?;
        let label = operation.label();
        let prior = tx
            .query_row(
                "SELECT session=?2 AND actor=?3 AND review=?4 AND operation=?5, result, signature
             FROM decision WHERE request=?1",
                params![request, id, self.owner, review, label],
                |r| {
                    Ok((
                        r.get::<_, bool>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?;
        if let Some((matches, head, stored)) = prior {
            return if matches {
                intent.verify(&pinned, &stored)?;
                Ok(head)
            } else {
                Err(Error::Conflict)
            };
        }
        let now = tick(&tx)?;
        let session = Session::load(&tx, id)?;
        if session.review.as_deref() != Some(review) {
            return Err(Error::Changed);
        }
        let mut head: i64 = tx.query_row(
            "SELECT head FROM workspace WHERE owner=?",
            [self.owner],
            |r| r.get(0),
        )?;
        if let Decision::Apply = operation {
            session.live(now)?;
            if session.base != head {
                return Err(Error::StaleBase {
                    expected: session.base,
                    current: head,
                });
            }
            if compare(&tx, &session)?.id != review {
                return Err(Error::Changed);
            }
            session.record(&tx, now, self.owner, "approved", review)?;
            head = head.checked_add(1).ok_or(Error::Limit)?;
            tx.execute(
                "INSERT INTO published SELECT ?1,path,directory,mode,data FROM published
                WHERE revision=?2 AND path<>?3 AND instr(path,?3||'/')<>1",
                params![head, session.base, session.scope],
            )?;
            tx.execute("INSERT INTO published SELECT ?,path,directory,mode,data FROM private_entry WHERE session=?",params![head,id])?;
            if tx.execute(
                "UPDATE workspace SET head=? WHERE head=?",
                params![head, session.base],
            )? != 1
            {
                return Err(Error::Changed);
            }
        }
        tx.execute(
            "INSERT INTO decision VALUES (?,?,?,?,?,?,?)",
            params![request, id, self.owner, review, label, head, signature],
        )?;
        tx.execute(
            "UPDATE session SET terminal=?,result=? WHERE id=?",
            params![label, head, id],
        )?;
        tx.execute("DELETE FROM private_entry WHERE session=?", [id])?;
        session.record(
            &tx,
            now,
            self.owner,
            label,
            &format!("request={request} head={head}"),
        )?;
        if let Decision::Apply = operation {
            session.live(tick(&tx)?)?;
        }
        tx.commit()?;
        Ok(head)
    }
}
