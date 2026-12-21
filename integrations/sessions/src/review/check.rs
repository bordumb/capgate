//! Trusted operator tests. A caller-supplied result is never treated as a
//! property of the current candidate without checking the exact frozen bytes.
use super::{publish::compare_snapshot, snapshot::Snapshot, *};
use capgate_protocol::to_hex;
use rusqlite::TransactionBehavior;
use sha2::{Digest, Sha512};

/// An isolated runner sees only the scoped subtree. Paths are relative to its root.
pub struct CheckInput {
    snapshot: Snapshot,
    prefix: String,
}
impl CheckInput {
    pub fn files(&self) -> impl Iterator<Item = (&str, &Object)> {
        self.snapshot
            .0
            .iter()
            .filter_map(|(path, object)| path.strip_prefix(&self.prefix).map(|name| (name, object)))
    }
}

#[derive(Debug)]
pub struct TestRun {
    pub run: String,
    pub plan: String,
    pub exit_code: Option<u8>,
}
impl TestRun {
    pub(super) fn line(&self) -> String {
        let result = match self.exit_code {
            Some(0) => "passed exit=0".to_owned(),
            Some(n) => format!("failed exit={n}"),
            None => "unconfirmed".to_owned(),
        };
        format!("operator_test={} plan={} {result}\n", self.run, self.plan)
    }
}
pub(super) fn reports(tx: &Connection, s: &Session, review: &Review) -> Result<Vec<TestRun>> {
    let mut query = tx.prepare(
        "SELECT run,plan,exit_code,review,digest FROM test_run WHERE session=? ORDER BY rowid",
    )?;
    let mut rows = query.query([&s.id])?;
    let mut reports = Vec::new();
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(3)? != review.id()
            || row.get::<_, String>(4)? != review.snapshot_digest()
        {
            return Err(Error::Changed);
        }
        reports.push(TestRun {
            run: row.get(0)?,
            plan: row.get(1)?,
            exit_code: row.get(2)?,
        });
    }
    Ok(reports)
}

fn current(
    tx: &Connection,
    id: &str,
    review: &str,
    now: i64,
) -> Result<(Session, Review, Snapshot)> {
    let s = Session::load(tx, id)?;
    s.live(now)?;
    if s.review.as_deref() != Some(review) {
        return Err(Error::Changed);
    }
    let head: i64 = tx.query_row("SELECT head FROM workspace", [], |r| r.get(0))?;
    if s.base != head {
        return Err(Error::StaleBase {
            expected: s.base,
            current: head,
        });
    }
    let snapshot = Snapshot::staged(tx, &s)?;
    let candidate = compare_snapshot(tx, &s, &snapshot)?;
    if candidate.id() != review {
        return Err(Error::Changed);
    }
    Ok((s, candidate, snapshot))
}
impl Store {
    /// Run the trusted host callback outside any transaction. A crash leaves a
    /// visible unconfirmed attempt. Neither a pass nor a failure decides publication.
    pub fn check_frozen(
        &mut self,
        id: &str,
        review: &str,
        plan: &[u8],
        run: impl FnOnce(&CheckInput) -> Result<u8>,
    ) -> Result<TestRun> {
        if plan.is_empty() || plan.len() > 64 * 1024 {
            return Err(Error::Invalid);
        }
        let mut h = Sha512::new();
        h.update(b"capgate/managed-test/v1\0");
        h.update((plan.len() as u32).to_le_bytes());
        h.update(plan);
        let mut report = TestRun {
            run: nonce()?,
            plan: to_hex(&h.finalize()),
            exit_code: None,
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = tick(&tx)?;
        let (s, candidate, snapshot) = current(&tx, id, review, now)?;
        if reports(&tx, &s, &candidate)?.len() >= 64 {
            return Err(Error::Limit);
        }
        let input = CheckInput {
            snapshot,
            prefix: format!("{}/", s.scope),
        };
        tx.execute(
            "INSERT INTO test_run(run,session,review,digest,plan,actor) VALUES (?,?,?,?,?,?)",
            params![
                report.run,
                id,
                review,
                candidate.snapshot_digest(),
                report.plan,
                self.owner
            ],
        )?;
        s.record(
            &tx,
            now,
            self.owner,
            "test-started",
            &format!("run={} review={} plan={}", report.run, review, report.plan),
        )?;
        s.live(tick(&tx)?)?;
        tx.commit()?;
        drop(candidate);
        let exit = run(&input)?;
        drop(input);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = tick(&tx)?;
        let (s, checked, _) = current(&tx, id, review, now)?;
        if tx.execute(
            "UPDATE test_run SET exit_code=?1 WHERE run=?2 AND session=?3 AND review=?4
            AND digest=?5 AND plan=?6 AND actor=?7 AND exit_code IS NULL",
            params![
                exit,
                report.run,
                id,
                review,
                checked.snapshot_digest(),
                report.plan,
                self.owner
            ],
        )? != 1
        {
            return Err(Error::Changed);
        }
        s.record(
            &tx,
            now,
            self.owner,
            "test-finished",
            &format!("run={} exit={exit}", report.run),
        )?;
        s.live(tick(&tx)?)?;
        tx.commit()?;
        report.exit_code = Some(exit);
        Ok(report)
    }
}
