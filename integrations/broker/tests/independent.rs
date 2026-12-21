// These adapters share neither a call enum nor a provider store. Only the
// policy setup and the broker workflow are common to both tests.
mod common;
use capgate_broker_lab::*;
use common::Lab;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::num::NonZeroU16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticPage {
    limit: NonZeroU16,
}
impl Call for DiagnosticPage {
    fn meter(&self) -> Result<Terms> {
        Ok(Terms {
            operation: "query".into(),
            resource: "dataset/triage".into(),
            unit: Some("row".into()),
            cost: u64::from(self.limit.get()),
            inspection: true,
            disclosure: false,
        })
    }
}

struct Pages(Connection);
impl Adapter<DiagnosticPage> for Pages {
    fn ready(&self, _: &DiagnosticPage) -> bool {
        self.0.is_autocommit()
    }
    fn execute(&mut self, call: &DiagnosticPage, key: &str) -> Outcome {
        // Materialize and record the page in the same SQLite statement.
        let inserted = self
            .0
            .execute(
                "INSERT OR IGNORE INTO pages SELECT ?1, ?2, group_concat(value)
             FROM (SELECT value FROM diagnostic ORDER BY value LIMIT ?2)",
                (key, call.limit.get()),
            )
            .unwrap();
        if inserted == 1 {
            Outcome::Uncertain // simulate losing the first reply
        } else {
            self.reconcile(call, key)
        }
    }
    fn reconcile(&self, call: &DiagnosticPage, key: &str) -> Outcome {
        match self
            .0
            .query_row("SELECT requested FROM pages WHERE id=?1", [key], |r| {
                r.get::<_, u16>(0)
            }) {
            Ok(limit) if limit == call.limit.get() => Outcome::Succeeded,
            Ok(_) => Outcome::ProviderConflict,
            Err(_) => Outcome::Uncertain,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollout {
    first: u8,
    last: u8,
}
impl Call for Rollout {
    fn meter(&self) -> Result<Terms> {
        let count = self.last.checked_sub(self.first).ok_or(Error::Invalid)?;
        Ok(Terms {
            operation: "restart".into(),
            resource: "workload/prod/checkout".into(),
            unit: Some("pod_restart".into()),
            cost: u64::from(count) + 1,
            inspection: false,
            disclosure: false,
        })
    }
}

#[derive(Default)]
struct Scheduler {
    history: BTreeMap<String, (u8, u8)>,
    generations: BTreeMap<u8, u64>,
}
impl Adapter<Rollout> for Scheduler {
    fn ready(&self, call: &Rollout) -> bool {
        call.last < 8
    }
    fn execute(&mut self, call: &Rollout, key: &str) -> Outcome {
        if self.history.contains_key(key) {
            return self.reconcile(call, key);
        }
        for index in call.first..=call.last {
            *self.generations.entry(index).or_default() += 1;
        }
        self.history.insert(key.into(), (call.first, call.last));
        Outcome::Uncertain
    }
    fn reconcile(&self, call: &Rollout, key: &str) -> Outcome {
        match self.history.get(key) {
            Some(range) if *range == (call.first, call.last) => Outcome::Succeeded,
            Some(_) => Outcome::ProviderConflict,
            None => Outcome::Uncertain,
        }
    }
}

fn exercise<C: Call>(session: &str, pool: &str, cost: u64, call: C, adapter: &mut impl Adapter<C>) {
    let lab = Lab::new();
    let mut b = Broker::<C>::open(
        &lab.root.0.join("broker.db"),
        Policy::new(lab.config()).unwrap(),
        lab.keys.copy("host").unwrap(),
        || 1000,
        true,
    )
    .unwrap();
    let i = b.policy().intent(session, 1500, &call).unwrap();
    assert_eq!(
        b.submit(lab.sign(&i, "direct", 1, None), adapter)
            .unwrap()
            .status,
        Status::Denied(Error::PerCallLimitExceeded)
    );
    let req = i
        .clone()
        .request("q", "Review", lab.keys.key("alice"))
        .unwrap();
    let id = b.request(req.clone()).unwrap();
    for (role, expected) in [
        ("owner", ReviewStatus::Pending),
        ("lead", ReviewStatus::Approved),
    ] {
        let vote = req
            .decide(role, lab.keys.key(role), Decision::Approve)
            .unwrap();
        assert_eq!(b.decide(vote).unwrap(), expected);
    }
    assert_eq!(b.advance(&id).unwrap(), ReviewStatus::Issuing);
    assert_eq!(
        b.issue(&id, lab.keys.key(b.policy().issuer(session).unwrap()))
            .unwrap(),
        ReviewStatus::Issued
    );
    assert_eq!(b.advance(&id).unwrap(), ReviewStatus::Active);
    let submission = lab.sign(&i, "dispatch", 1, Some(&id));
    let held = b.submit(submission.clone(), adapter).unwrap();
    assert_eq!(held.status, Status::Unknown);
    assert_eq!(held.status.rpc_code(), Some(-32006));
    assert_eq!(b.submit(submission, adapter).unwrap(), held);
    let verify = |b: &Broker<C>| {
        audit::<C>(
            b.policy(),
            &b.evidence().unwrap(),
            Some(&b.anchor().unwrap()),
            true,
        )
        .unwrap()
    };
    assert_eq!(verify(&b).totals.unwrap()[pool].unresolved(), cost);
    assert_eq!(
        b.reconcile("dispatch", adapter).unwrap().status,
        Status::Succeeded
    );
    let final_report = verify(&b);
    assert!(final_report.unresolved.is_empty());
    assert_eq!(final_report.totals.unwrap()[pool].settled(), cost);
}

#[test]
fn standalone_diagnostic_query() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE pages(id TEXT PRIMARY KEY, requested INTEGER, body TEXT);
        CREATE TABLE diagnostic(value INTEGER);
        WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<300)
        INSERT INTO diagnostic SELECT i FROM n;",
    )
    .unwrap();
    let mut pages = Pages(db);
    exercise(
        "analytics",
        "extra",
        201,
        DiagnosticPage {
            limit: NonZeroU16::new(201).unwrap(),
        },
        &mut pages,
    );
    let stored: String = pages
        .0
        .query_row("SELECT body FROM pages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored.split(',').count(), 201);
}

#[test]
fn standalone_rollout() {
    let mut scheduler = Scheduler::default();
    exercise(
        "cluster",
        "emergency",
        6,
        Rollout { first: 1, last: 6 },
        &mut scheduler,
    );
    assert_eq!(scheduler.generations, (1..=6).map(|i| (i, 1)).collect());
    assert_eq!(scheduler.history.len(), 1);
}
