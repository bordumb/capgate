mod common;
use capgate_broker_lab::{
    adapters::{Fixture, TypedCall},
    pilot::*,
    *,
};
use common::*;
use std::{cell::Cell, rc::Rc};

#[test]
fn one_writer_and_immutable_pinned_policy() {
    let lab = Lab::new();
    let b = lab.open(true);
    assert!(matches!(lab.with(lab.config(), false), Err(Error::Busy)));
    drop(b);
    let mut future = lab.config();
    future.revision += 1;
    assert!(matches!(lab.with(future, false), Err(Error::Evidence)));
    assert_eq!(replay(&lab.open(false)).records, 1);
}

#[test]
fn dispatch_checks_persisted_authorization_before_invoking_provider() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let call = lab.direct(&b, "analytics", "op", 1, query(50));
    assert_eq!(b.authorize(call).unwrap().status, Status::Pending);
    let copy = rusqlite::Connection::open(lab.root.0.join("broker.db")).unwrap();
    copy.execute(
        "UPDATE journal SET bytes=(SELECT bytes FROM journal WHERE i=1) WHERE i=2",
        [],
    )
    .unwrap();
    assert_eq!(b.dispatch("op", &mut service), Err(Error::Evidence));
    assert_eq!(service.confirmed_count().unwrap(), 0);
    drop(b);
    drop(copy);
    assert!(matches!(
        lab.with(lab.config(), false),
        Err(Error::Evidence)
    ));
}

struct ClockFailure<'a> {
    service: &'a mut Fixture,
    clock: Rc<Cell<u64>>,
}
impl Adapter<TypedCall> for ClockFailure<'_> {
    fn ready(&self, c: &TypedCall) -> bool {
        self.service.ready(c)
    }
    fn execute(&mut self, c: &TypedCall, key: &str) -> Outcome {
        let result = self.service.execute(c, key);
        self.clock.set(999);
        result
    }
    fn reconcile(&self, c: &TypedCall, key: &str) -> Outcome {
        self.service.reconcile(c, key)
    }
}

#[test]
fn failed_outcome_transaction_holds_the_reservation_on_reopen() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let call = lab.direct(&b, "analytics", "op", 1, query(150));
    let mut adapter = ClockFailure {
        service: &mut service,
        clock: lab.at.clone(),
    };
    let unknown = b.submit(call.clone(), &mut adapter).unwrap();
    assert_eq!(unknown.status, Status::Unknown);
    assert_eq!(service.confirmed_count().unwrap(), 1);
    assert_eq!(b.anchor(), Err(Error::Storage));
    drop(b);
    lab.at.set(1001);
    let mut b = lab.open(false);
    assert_eq!(b.submit(call, &mut service).unwrap(), unknown);
    assert_eq!(replay(&b).totals.unwrap()["rows"].unresolved(), 150);
    assert_eq!(
        b.reconcile("op", &service).unwrap().status,
        Status::Succeeded
    );
    assert_eq!(replay(&b).totals.unwrap()["rows"].settled(), 150);
    assert_eq!(service.confirmed_count().unwrap(), 1);
}

#[test]
fn duplicate_active_routes_refused_until_cancelled_or_revoked() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let call = read("src/payments/stripe.rs");
    lab.approve(&mut b, "s17", "first", &call);
    lab.request(&mut b, "s17", "second", &call);
    b.decide(lab.vote(&b, "second", "owner", Decision::Approve))
        .unwrap();
    b.advance("second").unwrap();
    b.issue("second", lab.keys.key("issuer")).unwrap();
    assert_eq!(b.advance("second"), Err(Error::Conflict));
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.status("second").unwrap(), ReviewStatus::Issued);
    b.revoke(lab.order(&b, Revocation::Approval("s17:first".into())))
        .unwrap();
    assert_eq!(b.advance("second").unwrap(), ReviewStatus::Active);
    let report = replay(&b);
    assert_eq!(
        report.reviews_at_log_end["s17:first"],
        ReviewStatus::Revoked
    );
    assert_eq!(
        report.reviews_at_log_end["s17:second"],
        ReviewStatus::Active
    );
}

#[test]
fn each_review_transition_uses_one_clock_sample_including_retries() {
    let lab = Lab::new();
    let tick = lab.at.clone();
    let mut b = Pilot::open(
        &lab.root.0.join("broker.db"),
        Policy::new(lab.config()).unwrap(),
        lab.keys.copy("host").unwrap(),
        move || tick.replace(tick.get() + 1),
        true,
    )
    .unwrap();
    let req = b
        .policy()
        .intent("s17", 1008, &read("src/payments/stripe.rs"))
        .unwrap()
        .request("r", "Review", lab.keys.key("alice"))
        .unwrap();
    for _ in 0..2 {
        assert_eq!(b.request(req.clone()).unwrap(), "s17:r");
    }
    assert_eq!(lab.at.get(), 1003);
    let vote = lab.vote(&b, "r", "owner", Decision::Approve);
    for _ in 0..2 {
        assert_eq!(b.decide(vote.clone()).unwrap(), ReviewStatus::Approved);
    }
    assert_eq!(lab.at.get(), 1005);
    lab.install(&mut b, "r");
    assert_eq!(lab.at.get(), 1008);
    assert_eq!(replay(&b).reviews_at_log_end["s17:r"], ReviewStatus::Active);
    assert_eq!(b.status("r").unwrap(), ReviewStatus::Expired);
}
