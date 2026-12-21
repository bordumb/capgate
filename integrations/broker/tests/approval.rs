mod common;
use capgate_broker_lab::{adapters::TypedCall, pilot::*, *};
use common::*;

const EXTRA: &str = "src/payments/stripe.rs";

#[test]
fn exact_read_never_replays_denial_or_expands_scope() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut f = lab.service();
    let first = lab.direct(&b, "s17", "first", 1, read(EXTRA));
    assert_eq!(
        b.submit(first.clone(), &mut f).unwrap().status,
        Status::Denied(Error::Scope)
    );
    assert!(replay(&b).reviews_at_log_end.is_empty());
    let i = lab.approve(&mut b, "s17", "r82", &read(EXTRA));
    assert_eq!(
        b.submit(first, &mut f).unwrap().status,
        Status::Denied(Error::Scope)
    );
    assert_eq!(f.confirmed_count().unwrap(), 0);
    let unused = replay(&b);
    assert_eq!(unused.reviews_at_log_end["s17:r82"], ReviewStatus::Active);
    assert!(
        !unused
            .timeline
            .iter()
            .any(|entry| matches!(entry.event, Fact::Dispatch { .. }))
    );
    for (op, session, call) in [
        ("sibling", "s17", read("src/payments/private.rs")),
        ("parent", "s17", read("src/payments")),
        ("another", "s18", read(EXTRA)),
        (
            "changed",
            "s17",
            TypedCall::Read {
                snapshot: "p43".into(),
                path: EXTRA.into(),
            },
        ),
    ] {
        let changed = b.policy().intent(session, 1500, &call).unwrap();
        let modified = lab.sign(&changed, op, 1, Some("r82"));
        assert_eq!(
            b.submit(modified, &mut f).unwrap().status,
            Status::Denied(Error::ApprovalInvalid)
        );
    }
    assert!(TypedCall::parse(br#"{"List":{"snapshot":"p42","path":"src/payments"}}"#).is_err());
    for (op, seq) in [("open", 1), ("read", 2)] {
        let fresh = lab.sign(&i, op, seq, Some("r82"));
        assert_eq!(b.submit(fresh, &mut f).unwrap().status, Status::Succeeded);
        assert_eq!(f.take_output().unwrap(), b"pub fn callback() {}");
    }
    lab.at.set(1500);
    assert_eq!(b.status("r82").unwrap(), ReviewStatus::Expired);
    let late = lab.sign(&i, "expired", 3, Some("r82"));
    assert_eq!(
        b.submit(late, &mut f).unwrap().status,
        Status::Denied(Error::Expired)
    );
    assert_eq!(f.confirmed_count().unwrap(), 2);
    let report = replay(&b);
    assert!(matches!(
        report.timeline[1].event,
        Fact::Authorization {
            decision: Status::Denied(Error::Scope),
            ..
        }
    ));
    assert_eq!(report.reviews_at_log_end["s17:r82"], ReviewStatus::Expired);
}

#[test]
fn revoked_origin_prevents_queued_and_new_reads_even_after_restart() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut f = lab.service();
    let i = lab.approve(&mut b, "s17", "r82", &read(EXTRA));
    let success = lab.sign(&i, "before", 1, Some("r82"));
    assert_eq!(b.submit(success, &mut f).unwrap().status, Status::Succeeded);
    let queued = lab.sign(&i, "queued", 2, Some("r82"));
    assert_eq!(b.authorize(queued).unwrap().status, Status::Pending);
    b.revoke(lab.order(&b, Revocation::Grant("login".into())))
        .unwrap();
    assert_eq!(
        b.dispatch("queued", &mut f).unwrap().status,
        Status::NotExecuted
    );
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.status("r82").unwrap(), ReviewStatus::Revoked);
    let after = lab.sign(&i, "after", 3, Some("r82"));
    assert_eq!(
        b.submit(after, &mut f).unwrap().status,
        Status::Denied(Error::Revoked)
    );
    assert_eq!(f.confirmed_count().unwrap(), 1);
    assert_eq!(
        replay(&b).reviews_at_log_end["s17:r82"],
        ReviewStatus::Revoked
    );
}

#[test]
fn supplemental_revocation_leaves_original_authority_unchanged() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut f = lab.service();
    let i = lab.approve(&mut b, "s17", "r82", &read(EXTRA));
    b.revoke(lab.order(&b, Revocation::Approval("s17:r82".into())))
        .unwrap();
    assert_eq!(
        b.submit(lab.sign(&i, "after", 1, Some("r82")), &mut f)
            .unwrap()
            .status,
        Status::Denied(Error::Revoked)
    );
    let login = lab.direct(&b, "s17", "login", 1, read("src/auth/login.rs"));
    assert_eq!(b.submit(login, &mut f).unwrap().status, Status::Succeeded);
    assert_eq!(f.take_output().unwrap(), b"pub fn login() {}");
}

#[test]
fn pending_coalescing_vote_retries_and_cancellation_are_durable() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let intent = lab.request(&mut b, "s17", "q", &read(EXTRA));
    let again = intent
        .request("another", "Repeated click", lab.keys.key("alice"))
        .unwrap();
    assert_eq!(b.request(again).unwrap(), "s17:q");
    let deny = lab.vote(&b, "q", "owner", Decision::Deny);
    let allow = lab.vote(&b, "q", "owner", Decision::Approve);
    assert_eq!(b.decide(deny.clone()).unwrap(), ReviewStatus::Denied);
    let anchor = b.anchor().unwrap();
    assert_eq!(b.decide(deny).unwrap(), ReviewStatus::Denied);
    assert_eq!(b.decide(allow), Err(Error::Conflict));
    assert_eq!(b.anchor().unwrap(), anchor);
    lab.request(&mut b, "s17", "c", &read(EXTRA));
    let approve = lab.vote(&b, "c", "owner", Decision::Approve);
    let cancel = lab.vote(&b, "c", "alice", Decision::Cancel);
    assert_eq!(b.decide(cancel).unwrap(), ReviewStatus::Cancelled);
    assert_eq!(b.decide(approve), Err(Error::Conflict));
    drop(b);
    let b = lab.open(false);
    assert_eq!(b.status("q").unwrap(), ReviewStatus::Denied);
    assert_eq!(b.status("c").unwrap(), ReviewStatus::Cancelled);
}

#[test]
fn interrupted_activation_needs_distinct_issuer_and_preserves_each_phase() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    lab.request(&mut b, "s17", "q", &read(EXTRA));
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.status("q").unwrap(), ReviewStatus::Pending);
    b.decide(lab.vote(&b, "q", "owner", Decision::Approve))
        .unwrap();
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.status("q").unwrap(), ReviewStatus::Approved);
    assert_eq!(b.advance("q").unwrap(), ReviewStatus::Issuing);
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.advance("q").unwrap(), ReviewStatus::Issuing);
    for role in ["owner", "host", "alice"] {
        assert_eq!(b.issue("q", lab.keys.key(role)), Err(Error::Identity));
    }
    assert_eq!(
        b.issue("q", lab.keys.key("issuer")).unwrap(),
        ReviewStatus::Issued
    );
    let anchor = b.anchor().unwrap();
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(
        b.issue("q", lab.keys.key("issuer")).unwrap(),
        ReviewStatus::Issued
    );
    assert_eq!(b.anchor().unwrap(), anchor);
    assert_eq!(b.advance("q").unwrap(), ReviewStatus::Active);
    drop(b);
    let b = lab.open(false);
    let report = replay(&b);
    assert_eq!(report.reviews_at_log_end["s17:q"], ReviewStatus::Active);
    assert_eq!(
        report
            .timeline
            .iter()
            .filter(|e| matches!(
                e.event,
                Fact::Transition {
                    phase: ReviewStatus::Issued,
                    ..
                }
            ))
            .count(),
        1
    );
    assert!(
        !report
            .timeline
            .iter()
            .any(|e| matches!(e.event, Fact::Authorization { .. }))
    );
}

#[test]
fn delayed_install_and_changed_reviewer_never_activate() {
    for expired in [true, false] {
        let lab = Lab::new();
        let mut b = lab.open(true);
        lab.request(&mut b, "s17", "q", &read(EXTRA));
        b.decide(lab.vote(&b, "q", "owner", Decision::Approve))
            .unwrap();
        b.advance("q").unwrap();
        b.issue("q", lab.keys.key("issuer")).unwrap();
        if expired {
            lab.at.set(1500)
        } else {
            b.revoke(lab.order(&b, Revocation::Key("owner".into())))
                .unwrap();
        }
        assert_eq!(
            b.advance("q").unwrap(),
            if expired {
                ReviewStatus::Expired
            } else {
                ReviewStatus::Revoked
            }
        );
        drop(b);
        let mut changed = lab.config();
        changed
            .sessions
            .get_mut("s17")
            .unwrap()
            .route
            .as_mut()
            .unwrap()
            .reviewers = ["backup".to_owned()].into();
        assert!(matches!(lab.with(changed, false), Err(Error::Evidence)));
    }
}

#[test]
fn requester_key_and_approvers_are_disjoint() {
    let lab = Lab::new();
    for role in ["alice", "issuer"] {
        let mut c = lab.config();
        c.sessions
            .get_mut("s17")
            .unwrap()
            .route
            .as_mut()
            .unwrap()
            .reviewers = [role.to_owned()].into();
        assert!(matches!(Policy::new(c), Err(Error::Identity)));
    }
    let mut c = lab.config();
    c.keys.insert("backup".into(), c.keys["lead"].clone());
    assert!(matches!(Policy::new(c), Err(Error::Identity)));
    let mut b = lab.open(true);
    let i = b.policy().intent("s17", 1500, &read(EXTRA)).unwrap();
    for role in ["host", "issuer", "owner", "bob"] {
        let wrong = i.clone().request("q", "", lab.keys.key(role)).unwrap();
        assert_eq!(b.request(wrong), Err(Error::Identity));
    }
    assert!(replay(&b).reviews_at_log_end.is_empty());
}

#[test]
fn bounded_requests_and_clock_rollback() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    for n in 0..9 {
        let i = b.policy().intent("s17", 1500 + n, &read(EXTRA)).unwrap();
        let r = i
            .request(&format!("q{n}"), "", lab.keys.key("alice"))
            .unwrap();
        if n < 8 {
            b.request(r).unwrap();
        } else {
            assert_eq!(b.request(r), Err(Error::RateLimited));
        }
    }
    lab.at.set(999);
    assert_eq!(b.status("q0"), Err(Error::Clock));
    assert_eq!(
        b.revoke(lab.order(&b, Revocation::Session("s17".into()))),
        Err(Error::Clock)
    );
    lab.at.set(1060);
    let i = b.policy().intent("s17", 1700, &read(EXTRA)).unwrap();
    b.request(i.request("late", "", lab.keys.key("alice")).unwrap())
        .unwrap();
}

#[test]
fn future_leaf_is_distinct_from_expiry_and_revoked_ancestor_precedes_both() {
    let lab = Lab::new();
    let mut cfg = lab.config();
    cfg.grants.get_mut("qa").unwrap().start = 1100;
    let mut b = lab.with(cfg, true).unwrap();
    let submit = |b: &mut Pilot, id: &str| {
        let signed = lab.direct(b, "analytics", id, 1, query(1));
        b.authorize(signed).unwrap().status
    };
    assert_eq!(submit(&mut b, "early"), Status::Denied(Error::NotYetValid));
    b.revoke(lab.order(&b, Revocation::Grant("rows".into())))
        .unwrap();
    assert_eq!(submit(&mut b, "revoked"), Status::Denied(Error::Revoked));
    lab.at.set(1500);
    assert_eq!(submit(&mut b, "late"), Status::Denied(Error::Revoked));
    assert_eq!(replay(&b).records, 5);
}

#[test]
fn review_revocation_precedes_the_same_calls_expired_deadline() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let intent = lab.approve(&mut b, "analytics", "r", &query(201));
    b.revoke(lab.order(&b, Revocation::Grant("exception".into())))
        .unwrap();
    lab.at.set(1500);
    assert_eq!(b.status("r"), Ok(ReviewStatus::Revoked));
    assert_eq!(
        b.authorize(lab.sign(&intent, "op", 1, Some("r")))
            .unwrap()
            .status,
        Status::Denied(Error::Revoked)
    );
    assert_eq!(
        replay(&b).reviews_at_log_end["analytics:r"],
        ReviewStatus::Revoked
    );
}

#[test]
fn signed_deadline_limits_delivery_and_dispatch_across_reopen() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let intent = lab.request(&mut b, "s17", "short", &read(EXTRA));
    assert!(matches!(
        b.inspect("short").unwrap().decide(
            "owner",
            lab.keys.key("owner"),
            Decision::ApproveUntil(1501)
        ),
        Err(Error::Invalid)
    ));
    let vote = lab.vote(&b, "short", "owner", Decision::ApproveUntil(1100));
    let edited = String::from_utf8(vote.encode().unwrap())
        .unwrap()
        .replace("Until\":1100", "Until\":1150");
    assert_eq!(
        b.decide(Vote::decode(edited.as_bytes()).unwrap()),
        Err(Error::Identity)
    );
    assert_eq!(b.decide(vote.clone()).unwrap(), ReviewStatus::Approved);
    assert_eq!(b.decide(vote).unwrap(), ReviewStatus::Approved);
    lab.install(&mut b, "short");
    let mut service = lab.service();
    assert_eq!(
        b.submit(
            lab.sign(&intent, "read-now", 1, Some("short")),
            &mut service
        )
        .unwrap()
        .status,
        Status::Succeeded
    );
    drop(b);
    let mut b = lab.open(false);
    let queued = lab.sign(&intent, "queued", 2, Some("short"));
    assert_eq!(b.authorize(queued).unwrap().status, Status::Pending);
    lab.at.set(1100);
    assert_eq!(
        b.dispatch("queued", &mut service).unwrap().status,
        Status::NotExecuted
    );
    assert_eq!(service.confirmed_count().unwrap(), 1);
    assert_eq!(b.status("short").unwrap(), ReviewStatus::Expired);
    assert_eq!(
        replay(&b).reviews_at_log_end["s17:short"],
        ReviewStatus::Expired
    );
    lab.request(&mut b, "s17", "late", &read(EXTRA));
    let late = lab.vote(&b, "late", "owner", Decision::ApproveUntil(1200));
    lab.at.set(1200);
    assert_eq!(b.decide(late), Err(Error::Expired));
    assert_eq!(b.status("late").unwrap(), ReviewStatus::Pending);
}

#[test]
fn requested_and_approved_deadlines_remain_distinct_in_the_cli() {
    let t = Temp::new();
    let run = |args: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_capgate-broker-lab"))
            .current_dir(&t.0)
            .args(args)
            .env_clear()
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        output.stdout
    };
    run(&["init", "lab"]);
    let raw = run(&[
        "request",
        "lab",
        "s17",
        "narrow",
        "lab/payments.json",
        "Review",
    ]);
    let request: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let requested = request["deadline_unix_s"].as_u64().unwrap();
    let approved = requested - 180;
    run(&[
        "vote",
        "lab",
        "narrow",
        "owner",
        &format!("approve-until={approved}"),
        request["review_digest"].as_str().unwrap(),
    ]);
    let after: serde_json::Value =
        serde_json::from_slice(&run(&["inspect", "lab", "narrow"])).unwrap();
    assert_eq!(after["deadline_unix_s"], requested);
    assert_eq!(after["effective_deadline_unix_s"], approved);
    assert_eq!(after["status"], "Approved");
}
