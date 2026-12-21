mod common;
use capgate_broker_lab::{adapters::Transport, pilot::*, *};
use common::*;

#[test]
fn unknown_read_or_query_only_blocks_its_requesting_session() {
    for (a, b, call) in [
        ("s17", "s18", read("src/auth/login.rs")),
        ("analytics", "secondary", query(20)),
    ] {
        let lab = Lab::new();
        let mut broker = lab.open(true);
        let mut fixture = lab.service();
        fixture.transport = Transport::DropReply;
        let first = lab.direct(&broker, a, "first", 1, call.clone());
        assert_eq!(
            broker.submit(first, &mut fixture).unwrap().status,
            Status::Unknown
        );
        drop(broker);
        let mut broker = lab.open(false);
        fixture.transport = Transport::Normal;
        let duplicate = lab.direct(&broker, a, "repeat", 2, call.clone());
        assert_eq!(
            broker.submit(duplicate, &mut fixture).unwrap().status,
            Status::Denied(Error::Unresolved)
        );
        let peer = lab.direct(&broker, b, "other", 1, call);
        assert_eq!(
            broker.submit(peer, &mut fixture).unwrap().status,
            Status::Succeeded
        );
        assert_eq!(fixture.confirmed_count().unwrap(), 2);
        assert_eq!(replay(&broker).unresolved.len(), 1);
    }
}

#[test]
fn uncertain_mutation_still_blocks_a_new_session() {
    let lab = Lab::new();
    let mut cfg = lab.config();
    let mut grant = cfg.grants["restart"].clone();
    grant.holder = "bob".into();
    cfg.grants.insert("independent".into(), grant);
    cfg.sessions.insert(
        "peer".into(),
        Session {
            origin: "independent".into(),
            route: None,
        },
    );
    let mut b = lab.with(cfg, true).unwrap();
    let mut fixture = lab.service();
    fixture.transport = Transport::DropReply;
    let first = lab.direct(&b, "cluster", "first", 1, restart(1));
    assert_eq!(
        b.submit(first, &mut fixture).unwrap().status,
        Status::Unknown
    );
    let second = lab.direct(&b, "peer", "second", 1, restart(1));
    assert_eq!(
        b.submit(second, &mut fixture).unwrap().status,
        Status::Denied(Error::Unresolved)
    );
    assert_eq!(fixture.confirmed_count().unwrap(), 1);
    assert_eq!(replay(&b).unresolved.len(), 1);
}

#[test]
fn same_local_operation_and_approval_names_remain_independent_after_restart() {
    let lab = Lab::new();
    let mut cfg = lab.config();
    cfg.sessions.get_mut("s18").unwrap().route = cfg.sessions["s17"].route.clone();
    let mut b = lab.with(cfg.clone(), true).unwrap();
    let mut fixture = lab.service();
    let call = read("src/payments/stripe.rs");
    let a = lab.approve(&mut b, "s17", "q", &call);
    let peer = lab.request(&mut b, "s18", "q", &call);
    assert_eq!(b.status("q"), Err(Error::Conflict));
    b.decide(lab.vote(&b, "s18:q", "owner", Decision::Approve))
        .unwrap();
    lab.install(&mut b, "s18:q");
    let left = lab.sign(&a, "op", 1, Some("q"));
    let right = lab.sign(&peer, "op", 1, Some("q"));
    let l = b.submit(left.clone(), &mut fixture).unwrap();
    let r = b.submit(right.clone(), &mut fixture).unwrap();
    assert_eq!((l.status, r.status), (Status::Succeeded, Status::Succeeded));
    assert_ne!(l.receipt, r.receipt);
    assert_eq!(b.reply("op"), Err(Error::Conflict));
    assert_eq!(b.dispatch("op", &mut fixture), Err(Error::Conflict));
    drop(b);
    let mut b = lab.with(cfg, false).unwrap();
    assert_eq!(b.reply("s17:op").unwrap(), l);
    assert_eq!(b.reply("s18:op").unwrap(), r);
    assert_eq!(b.submit(left, &mut fixture).unwrap(), l);
    assert_eq!(b.submit(right, &mut fixture).unwrap(), r);
    assert_eq!(fixture.confirmed_count().unwrap(), 2);
    assert!(matches!(
        peer.submit("op", 2, Some("s17:q"), lab.keys.key("alice")),
        Err(Error::Scope)
    ));
    b.revoke(lab.order(&b, Revocation::Approval("s17:q".into())))
        .unwrap();
    let report = replay(&b);
    assert_eq!(report.reviews_at_log_end["s17:q"], ReviewStatus::Revoked);
    assert_eq!(report.reviews_at_log_end["s18:q"], ReviewStatus::Active);
}
