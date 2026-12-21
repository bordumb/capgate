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
