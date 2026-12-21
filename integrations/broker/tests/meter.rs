mod common;
use capgate_broker_lab::{
    adapters::{Transport, TypedCall},
    pilot::*,
    *,
};
use common::*;

#[test]
fn child_cannot_omit_switch_or_expand_meter() {
    let lab = Lab::new();
    for bound in [
        None,
        Some(MeterBound::new("pod_restart", 1, 2).unwrap()),
        Some(MeterBound::new("row", 201, 300).unwrap()),
        Some(MeterBound::new("row", 150, 201).unwrap()),
    ] {
        let mut c = lab.config();
        c.grants.get_mut("qa").unwrap().meter = bound;
        assert!(matches!(Policy::new(c), Err(Error::Scope)));
    }
    let mut c = lab.config();
    c.grants.get_mut("rows").unwrap().meter = None;
    assert!(Policy::new(c).is_ok());
}

#[test]
fn precedence_and_checked_overflow() {
    let a = MeterBound::new("row", 1, 1).unwrap();
    let b = MeterBound::new("row", u64::MAX, u64::MAX).unwrap();
    assert_eq!(
        admit(&[(&a, 1)], Some("pod_restart"), 2),
        Err(Error::UnitMismatch)
    );
    assert_eq!(
        admit(&[(&a, 1)], Some("row"), 2),
        Err(Error::PerCallLimitExceeded)
    );
    assert_eq!(
        admit(&[(&b, u64::MAX)], Some("row"), 1),
        Err(Error::QuotaExceeded)
    );
    assert_eq!(admit(&[(&b, u64::MAX - 1)], Some("row"), 1), Ok(()));
    assert_eq!(admit(&[], Some("row"), 1), Err(Error::UnitMismatch));
}

#[test]
fn adapters_reject_supplied_cost_or_non_integer_quantities() {
    for raw in [
        r#"{"Query":{"dataset":"triage","limit":10,"cost":1}}"#,
        r#"{"Query":{"dataset":"triage","limit":-1}}"#,
        r#"{"Query":{"dataset":"triage","limit":1.0}}"#,
        r#"{"Query":{"dataset":"triage","limit":0}}"#,
        r#"{"Query":{"dataset":"triage","limit":18446744073709551616}}"#,
        r#"{"Restart":{"namespace":"prod","workload":"checkout","targets":["a","a"]}}"#,
        r#"{"Read":{"snapshot":"p42","path":"src/../payments"}}"#,
    ] {
        assert_eq!(TypedCall::parse(raw.as_bytes()), Err(Error::Invalid));
    }
}

#[test]
fn sibling_pool_does_not_multiply() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut f = lab.service();
    let first = lab.direct(&b, "analytics", "a", 1, query(120));
    let second = lab.direct(&b, "secondary", "b", 1, query(100));
    assert_eq!(
        b.submit(first.clone(), &mut f).unwrap().status,
        Status::Succeeded
    );
    assert_eq!(b.submit(first, &mut f).unwrap().status, Status::Succeeded);
    assert_eq!(
        b.submit(second, &mut f).unwrap().status,
        Status::Denied(Error::QuotaExceeded)
    );
    assert_eq!(f.confirmed_count().unwrap(), 1);
    let totals = replay(&b).totals.unwrap();
    assert_eq!(totals["rows"].settled(), 120);
    assert_eq!(totals["qa"].remaining().unwrap(), 30);
    assert_eq!(totals["qb"].remaining().unwrap(), 150);
}

#[test]
fn unknown_holds_all_hops_until_reconciliation() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut f = lab.service();
    f.transport = Transport::DropReply;
    let first = lab.direct(&b, "analytics", "a", 1, query(150));
    let second = lab.direct(&b, "secondary", "b", 1, query(100));
    let unknown = b.submit(first.clone(), &mut f).unwrap();
    assert_eq!(unknown.status.rpc_code(), Some(-32006));
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.submit(first, &mut f).unwrap(), unknown);
    assert_eq!(
        b.submit(second, &mut f).unwrap().status,
        Status::Denied(Error::QuotaExceeded)
    );
    let report = replay(&b);
    assert_eq!(report.unresolved, ["analytics:a"]);
    let totals = report.totals.unwrap();
    for id in ["rows", "qa"] {
        assert_eq!(totals[id].unresolved(), 150);
    }
    f.transport = Transport::Disconnected;
    assert_eq!(b.reconcile("a", &f).unwrap().status, Status::Unknown);
    f.transport = Transport::Normal;
    assert_eq!(b.reconcile("a", &f).unwrap().status, Status::Succeeded);
    let anchor = b.anchor().unwrap();
    assert_eq!(b.reconcile("a", &f).unwrap().status, Status::Succeeded);
    assert_eq!(anchor, b.anchor().unwrap());
    assert_eq!(f.confirmed_count().unwrap(), 1);
    assert_eq!(replay(&b).totals.unwrap()["rows"].remaining().unwrap(), 50);
}

#[test]
fn both_domains_use_the_same_threshold_and_reservation_engine() {
    for (session, call, pool, cost) in [
        ("cluster", restart(6), "emergency", 6),
        ("analytics", query(200), "extra", 200),
    ] {
        let lab = Lab::new();
        let mut b = lab.open(true);
        let mut f = lab.service();
        let denied = lab.direct(&b, session, "original", 1, call.clone());
        assert_eq!(
            b.submit(denied, &mut f).unwrap().status,
            Status::Denied(Error::PerCallLimitExceeded)
        );
        let i = lab.request(&mut b, session, "q", &call);
        let owner = lab.vote(&b, "q", "owner", Decision::Approve);
        for _ in 0..2 {
            assert_eq!(b.decide(owner.clone()).unwrap(), ReviewStatus::Pending);
        }
        let bad = lab.vote(&b, "q", "alice", Decision::Approve);
        assert_eq!(b.decide(bad), Err(Error::Identity));
        assert_eq!(
            b.authorize(lab.sign(&i, "tooearly", 1, Some("q")))
                .unwrap()
                .status,
            Status::Denied(Error::ApprovalRequired)
        );
        assert_eq!(
            b.decide(lab.vote(&b, "q", "lead", Decision::Approve))
                .unwrap(),
            ReviewStatus::Approved
        );
        lab.install(&mut b, "q");
        let mut edited = call;
        match &mut edited {
            TypedCall::Query { limit, .. } => *limit += 1,
            TypedCall::Restart { targets, .. } => {
                targets.last_mut().unwrap().replace_range(7..8, "7")
            }
            _ => panic!(),
        }
        let altered = b.policy().intent(session, 1500, &edited).unwrap();
        let changed = lab.sign(&altered, "changed", 1, Some("q"));
        assert_eq!(
            b.submit(changed, &mut f).unwrap().status,
            Status::Denied(Error::ApprovalInvalid)
        );
        assert_eq!(f.confirmed_count().unwrap(), 0);
        let exact = lab.sign(&i, "allowed", 1, Some("q"));
        assert_eq!(b.submit(exact, &mut f).unwrap().status, Status::Succeeded);
        assert_eq!(
            b.submit(lab.sign(&i, "twice", 2, Some("q")), &mut f)
                .unwrap()
                .status,
            Status::Denied(Error::ApprovalConsumed)
        );
        assert_eq!(f.confirmed_count().unwrap(), 1);
        let t = replay(&b).totals.unwrap();
        assert_eq!(t[pool].settled(), cost);
        assert_eq!(t["restart"].settled(), 0);
        assert_eq!(t["rows"].settled(), 0);
        if pool == "extra" {
            assert_eq!(t["exception"].settled(), cost);
        }
    }
}

#[test]
fn revoked_origin_reviewer_or_pool_releases_before_dispatch() {
    for revocation in [
        Revocation::Session("cluster".into()),
        Revocation::Grant("restart".into()),
        Revocation::Grant("emergency".into()),
        Revocation::Key("owner".into()),
    ] {
        let lab = Lab::new();
        let mut b = lab.open(true);
        let mut f = lab.service();
        let i = lab.approve(&mut b, "cluster", "q", &restart(6));
        assert_eq!(
            b.authorize(lab.sign(&i, "a", 1, Some("q"))).unwrap().status,
            Status::Pending
        );
        assert_eq!(replay(&b).totals.unwrap()["emergency"].unresolved(), 6);
        b.revoke(lab.order(&b, revocation)).unwrap();
        assert_eq!(b.dispatch("a", &mut f).unwrap().status, Status::NotExecuted);
        assert_eq!(f.confirmed_count().unwrap(), 0);
        assert_eq!(replay(&b).totals.unwrap()["emergency"].released(), 6);
    }
}

#[test]
fn pending_recovery_is_not_a_claim() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut f = lab.service();
    let first = lab.direct(&b, "analytics", "a", 1, query(120));
    b.authorize(first).unwrap();
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.reply("a").unwrap().status, Status::NotExecuted);
    assert_eq!(replay(&b).totals.unwrap()["rows"].released(), 120);
    let second = lab.direct(&b, "secondary", "b", 1, query(100));
    assert_eq!(b.submit(second, &mut f).unwrap().status, Status::Succeeded);
}

#[test]
fn offline_totals_require_external_final_head() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut f = lab.service();
    let earlier = b.anchor().unwrap();
    let cut = b.evidence().unwrap();
    let signed = lab.direct(&b, "analytics", "a", 1, query(120));
    b.submit(signed, &mut f).unwrap();
    let head = b.anchor().unwrap();
    let evidence = b.evidence().unwrap();
    for pin in [None, Some(&earlier), Some(&head)] {
        let report = audit::<TypedCall>(b.policy(), &evidence, pin, false).unwrap();
        assert!(report.totals.is_none());
    }
    assert_eq!(
        audit::<TypedCall>(b.policy(), &evidence, None, true).unwrap_err(),
        Error::MissingAnchor
    );
    assert_eq!(
        audit::<TypedCall>(b.policy(), &evidence, Some(&earlier), true).unwrap_err(),
        Error::WrongAnchor
    );
    assert_eq!(
        audit::<TypedCall>(b.policy(), &cut, Some(&head), true).unwrap_err(),
        Error::WrongAnchor
    );
    let mut tampered = String::from_utf8(evidence).unwrap();
    assert!(tampered.contains("\"cost\":120"));
    tampered = tampered.replace("\"cost\":120", "\"cost\":1");
    assert!(audit::<TypedCall>(b.policy(), tampered.as_bytes(), None, false).is_err());
}

#[test]
fn invalid_meter_cannot_enter_through_constructor_or_policy_codec() {
    for (unit, per, total) in [("ROW", 1, 1), ("row", 0, 1), ("row", 5, 4), ("row", 1, 0)] {
        assert_eq!(MeterBound::new(unit, per, total), Err(Error::Invalid));
        let json = serde_json::json!({"unit":unit,"max_per_call":per,"max_total":total});
        assert!(serde_json::from_value::<MeterBound>(json).is_err());
    }
}

#[test]
fn threshold_counts_only_affirmative_votes_and_dependencies() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let i = lab.request(&mut b, "cluster", "q", &restart(6));
    let refusal = lab.vote(&b, "q", "owner", Decision::Deny);
    for _ in 0..2 {
        assert_eq!(b.decide(refusal.clone()), Ok(ReviewStatus::Pending));
    }
    assert_eq!(
        b.decide(lab.vote(&b, "q", "owner", Decision::Approve)),
        Err(Error::Conflict)
    );
    assert_eq!(
        b.decide(lab.vote(&b, "q", "lead", Decision::Approve)),
        Ok(ReviewStatus::Pending)
    );
    b.revoke(lab.order(&b, Revocation::Key("owner".into())))
        .unwrap();
    assert_eq!(
        b.decide(lab.vote(&b, "q", "backup", Decision::Approve)),
        Ok(ReviewStatus::Approved)
    );
    lab.install(&mut b, "q");
    let mut f = lab.service();
    let reply = b.submit(lab.sign(&i, "ok", 1, Some("q")), &mut f).unwrap();
    assert_eq!(reply.status, Status::Succeeded);
    assert_eq!(replay(&b).totals.unwrap()["emergency"].settled(), 6);
}

#[test]
fn threshold_denial_becomes_final_when_quorum_is_impossible() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    lab.request(&mut b, "cluster", "q", &restart(6));
    assert_eq!(
        b.decide(lab.vote(&b, "q", "owner", Decision::Deny)),
        Ok(ReviewStatus::Pending)
    );
    assert_eq!(
        b.decide(lab.vote(&b, "q", "lead", Decision::Deny)),
        Ok(ReviewStatus::Denied)
    );
    assert_eq!(
        b.decide(lab.vote(&b, "q", "backup", Decision::Approve)),
        Err(Error::Conflict)
    );
    assert_eq!(
        replay(&b).reviews_at_log_end["cluster:q"],
        ReviewStatus::Denied
    );
}

#[test]
fn query_limit_reaches_sqlite_without_wrapping_or_losing_the_bound() {
    let lab = Lab::new();
    let mut provider = lab.service();
    for invalid in [10_001, u64::MAX] {
        let bytes = serde_json::to_vec(&query(invalid)).unwrap();
        assert!(matches!(TypedCall::parse(&bytes), Err(Error::Invalid)));
    }
    for (limit, expected) in [(1, 1), (10_000, 250)] {
        let call = TypedCall::parse(&serde_json::to_vec(&query(limit)).unwrap()).unwrap();
        assert_eq!(
            provider.execute(&call, &format!("query-{limit}")),
            Outcome::Succeeded
        );
        let rows: Vec<String> = serde_json::from_slice(&provider.take_output().unwrap()).unwrap();
        assert_eq!(rows.len(), expected);
    }
}
