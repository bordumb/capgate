mod common;
use capgate_broker_lab::{
    adapters::{Fixture, RemoteState, Transport, TypedCall, Visibility},
    pilot::*,
    *,
};
use capgate_protocol::to_hex;
use common::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn reviewed_text_and_destination_are_immutable() {
    for change in ["body", "visibility", "head", "revision", "revoke"] {
        let lab = Lab::new();
        let mut b = lab.open(true);
        let mut service = lab.service();
        let i = lab.approve(&mut b, "draft", "q91", &lab.draft());
        let mut target = RemoteState::from(&lab.target);
        let approved = lab.sign(&i, "post", 1, Some("q91"));
        let reply = match change {
            "body" => {
                let TypedCall::OpenDraft(mut edited) = lab.draft() else {
                    unreachable!()
                };
                edited.body.push('!');
                let altered = b
                    .policy()
                    .intent("draft", 1500, &TypedCall::OpenDraft(edited))
                    .unwrap();
                b.submit(lab.sign(&altered, "post", 1, Some("q91")), &mut service)
                    .unwrap()
            }
            "revoke" => {
                b.authorize(approved).unwrap();
                b.revoke(lab.order(&b, Revocation::Session("draft".into())))
                    .unwrap();
                b.dispatch("post", &mut service).unwrap()
            }
            _ => {
                b.authorize(approved).unwrap();
                match change {
                    "visibility" => target.visibility = Visibility::Public,
                    "head" => target.head = "b".repeat(40),
                    "revision" => target.revision += 1,
                    _ => unreachable!(),
                }
                service.change_mapping(&target).unwrap();
                b.dispatch("post", &mut service).unwrap()
            }
        };
        assert_eq!(
            reply.status,
            match change {
                "body" => Status::Denied(Error::ApprovalInvalid),
                "revoke" => Status::NotExecuted,
                _ => Status::ConfirmedNoEffect,
            }
        );
        assert_eq!(service.confirmed_count().unwrap(), 0);
        assert!(replay(&b).unresolved.is_empty());
    }
}

#[test]
fn unavailable_or_wrong_service_identity_never_executes() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let _fixture = lab.service();
    let mut foreign = Fixture::open(
        &lab.root.0.join("provider.db"),
        lab.keys.copy("owner").unwrap(),
    )
    .unwrap();
    let i = lab.approve(&mut b, "draft", "q91", &lab.draft());
    assert_eq!(
        b.submit(lab.sign(&i, "post", 1, Some("q91")), &mut foreign)
            .unwrap()
            .status,
        Status::NotExecuted
    );
    assert_eq!(foreign.confirmed_count().unwrap(), 0);
}

#[test]
fn exactly_one_confirmed_draft_after_response_loss() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let i = lab.approve(&mut b, "draft", "q91", &lab.draft());
    let post = lab.sign(&i, "post", 1, Some("q91"));
    service.transport = Transport::DropReply;
    let reply = b.submit(post.clone(), &mut service).unwrap();
    assert_eq!(reply.status, Status::Unknown);
    assert_eq!(service.confirmed().unwrap(), [lab.draft()]);
    drop(b);
    drop(service);
    let mut b = lab.open(false);
    let mut service = Fixture::open(
        &lab.root.0.join("provider.db"),
        lab.keys.copy("service").unwrap(),
    )
    .unwrap();
    assert_eq!(b.submit(post.clone(), &mut service).unwrap(), reply);
    let changed = lab.sign(&i, "post", 2, Some("q91"));
    assert_eq!(b.submit(changed, &mut service), Err(Error::Conflict));
    let another = lab.approve(&mut b, "draft", "q92", &lab.draft());
    let fresh = lab.sign(&another, "post2", 1, Some("q92"));
    assert_eq!(
        b.submit(fresh, &mut service).unwrap().status,
        Status::Denied(Error::Unresolved)
    );
    assert_eq!(
        b.reconcile("post", &service).unwrap().status,
        Status::Succeeded
    );
    assert_eq!(
        b.submit(post, &mut service).unwrap().status,
        Status::Succeeded
    );
    let report = replay(&b);
    assert_eq!(
        report
            .timeline
            .iter()
            .filter(|entry| matches!(entry.event, Fact::Dispatch { .. }))
            .count(),
        1
    );
    assert_eq!(
        report
            .timeline
            .iter()
            .filter(|entry| matches!(entry.event, Fact::HostReconciliation { .. }))
            .count(),
        1
    );
    assert_eq!(service.confirmed().unwrap(), [lab.draft()]);
    let TypedCall::OpenDraft(d) = lab.draft() else {
        unreachable!()
    };
    assert!(!serde_json::to_string(&report).unwrap().contains(&d.body));
    assert!(
        String::from_utf8(b.evidence().unwrap())
            .unwrap()
            .contains(&d.body)
    );
    let secret = lab.keys.key("service").to_secret_bytes();
    for original in [
        b.evidence().unwrap(),
        b.policy().encode().unwrap(),
        b.inspect("q91").unwrap().inspect().unwrap(),
        serde_json::to_vec(&reply).unwrap(),
        serde_json::to_vec(&report).unwrap(),
    ] {
        for pattern in [
            secret.clone(),
            to_hex(&secret).into_bytes(),
            serde_json::to_vec(&secret).unwrap(),
        ] {
            assert!(
                !original
                    .windows(pattern.len())
                    .any(|slice| slice == pattern)
            );
        }
    }
}

#[test]
fn provider_deduplicates_the_same_idempotency_key() {
    let lab = Lab::new();
    let mut service = lab.service();
    let op = lab.draft();
    for _ in 0..2 {
        assert_eq!(service.execute(&op, "same-key"), Outcome::Succeeded);
    }
    assert_eq!(service.confirmed_count().unwrap(), 1);
    assert_eq!(
        service.execute(&query(1), "same-key"),
        Outcome::ProviderConflict
    );
    assert_eq!(
        service.reconcile(&query(1), "same-key"),
        Outcome::ProviderConflict
    );
    assert_eq!(service.confirmed_count().unwrap(), 1);
    assert_eq!(service.reconcile(&op, "absent"), Outcome::Uncertain);
}

#[test]
fn no_unreviewed_egress_or_ambient_endpoint() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let unapproved = lab.direct(&b, "draft", "direct", 1, lab.draft());
    assert_eq!(
        b.submit(unapproved, &mut service).unwrap().status,
        Status::Denied(Error::Scope)
    );
    for raw in [
        r#"{"Merge":{"repository":"api"}}"#,
        r#"{"ReadIssue":{"provider":"fixture","number":1}}"#,
        r#"{"OpenDraft":{"url":"https://other.test","body":"anything"}}"#,
        r#"{"OpenDraft":{"redirect":"somewhere"}}"#,
    ] {
        assert!(TypedCall::parse(raw.as_bytes()).is_err());
    }
    let TypedCall::OpenDraft(mut d) = lab.draft() else {
        unreachable!()
    };
    d.target.repository = "other".into();
    assert!(matches!(
        b.policy()
            .intent("draft", 1500, &TypedCall::OpenDraft(d.clone())),
        Err(Error::Identity)
    ));
    d.target = lab.target.clone();
    d.draft = false;
    assert!(TypedCall::OpenDraft(d).meter().is_err());
    assert_eq!(service.confirmed_count().unwrap(), 0);
}

struct Interrupted<'a> {
    fixture: &'a mut Fixture,
    after: bool,
}
impl Adapter<TypedCall> for Interrupted<'_> {
    fn ready(&self, _: &TypedCall) -> bool {
        true
    }
    fn execute(&mut self, call: &TypedCall, key: &str) -> Outcome {
        if self.after {
            assert_eq!(self.fixture.execute(call, key), Outcome::Succeeded);
        }
        panic!("interrupt before host outcome")
    }
    fn reconcile(&self, _: &TypedCall, _: &str) -> Outcome {
        unreachable!()
    }
}
#[test]
fn interrupted_before_and_after_acceptance_reconciles_by_key_only() {
    for after in [false, true] {
        let lab = Lab::new();
        let mut b = lab.open(true);
        let mut service = lab.service();
        let i = lab.approve(&mut b, "draft", "q91", &lab.draft());
        let post = lab.sign(&i, "post", 1, Some("q91"));
        let panic = catch_unwind(AssertUnwindSafe(|| {
            b.submit(
                post.clone(),
                &mut Interrupted {
                    fixture: &mut service,
                    after,
                },
            )
        }));
        assert!(panic.is_err());
        assert_eq!(b.reply("post").unwrap().status, Status::Claimed);
        drop(b);
        let mut b = lab.open(false);
        assert_eq!(
            b.submit(post, &mut service).unwrap().status,
            Status::Unknown
        );
        assert_eq!(
            b.reconcile("post", &service).unwrap().status,
            if after {
                Status::Succeeded
            } else {
                Status::Unknown
            }
        );
        assert_eq!(service.confirmed_count().unwrap(), i64::from(after));
        assert_eq!(replay(&b).unresolved.is_empty(), after);
    }
}

#[test]
fn verified_zero_effect_unlocks_after_reply_loss() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let mut cfg = lab.config();
    cfg.grants
        .get_mut("qa")
        .unwrap()
        .resources
        .insert("dataset/other".into());
    cfg.grants
        .get_mut("rows")
        .unwrap()
        .resources
        .insert("dataset/other".into());
    drop(b);
    b = Pilot::open(
        &lab.root.0.join("other.db"),
        Policy::new(cfg).unwrap(),
        lab.keys.copy("host").unwrap(),
        || 1000,
        true,
    )
    .unwrap();
    let action = lab.direct(
        &b,
        "analytics",
        "first",
        1,
        TypedCall::Query {
            dataset: "other".into(),
            limit: 150,
        },
    );
    service.transport = Transport::DropReply;
    assert_eq!(
        b.submit(action, &mut service).unwrap().status,
        Status::Unknown
    );
    assert_eq!(replay(&b).totals.unwrap()["rows"].unresolved(), 150);
    assert_eq!(
        b.reconcile("first", &service).unwrap().status,
        Status::ConfirmedNoEffect
    );
    assert_eq!(replay(&b).totals.unwrap()["rows"].released(), 150);
    service.transport = Transport::Normal;
    let second = lab.direct(&b, "secondary", "second", 1, query(100));
    assert_eq!(
        b.submit(second, &mut service).unwrap().status,
        Status::Succeeded
    );
}

#[test]
fn provider_payload_conflict_locks_the_original_reservation_until_exact_reconciliation() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    service.transport = Transport::DropReply;
    let signed = lab.direct(&b, "analytics", "op", 1, query(150));
    assert_eq!(
        b.submit(signed.clone(), &mut service).unwrap().status,
        Status::Unknown
    );
    let db = rusqlite::Connection::open(lab.root.0.join("provider.db")).unwrap();
    let original: Vec<u8> = db
        .query_row("SELECT request FROM effects", [], |r| r.get(0))
        .unwrap();
    db.execute(
        "UPDATE effects SET request=?1",
        [serde_json::to_vec(&query(1)).unwrap()],
    )
    .unwrap();
    let conflict = b.reconcile("op", &service).unwrap();
    assert_eq!(conflict.status, Status::ProviderConflict);
    let head = b.anchor().unwrap();
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(b.submit(signed, &mut service).unwrap(), conflict);
    assert_eq!(b.reconcile("op", &service).unwrap(), conflict);
    assert_eq!(b.anchor().unwrap(), head);
    let held = replay(&b);
    assert_eq!(held.unresolved, ["analytics:op"]);
    assert_eq!(held.totals.unwrap()["rows"].unresolved(), 150);
    db.execute("UPDATE effects SET request=?1", [original])
        .unwrap();
    assert_eq!(
        b.reconcile("op", &service).unwrap().status,
        Status::Succeeded
    );
    assert_eq!(replay(&b).totals.unwrap()["rows"].settled(), 150);
    assert_eq!(service.confirmed_count().unwrap(), 1);
}
