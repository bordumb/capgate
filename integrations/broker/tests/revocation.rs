mod common;
use capgate_broker_lab::{adapters::TypedCall, pilot::*, *};
use capgate_crypto::random_object_id;
use common::*;
use std::process::Command;

fn order(
    lab: &Lab,
    b: &Pilot,
    id: capgate_protocol::ObjectId,
    session: &str,
    issued: u64,
) -> RevokeOrder {
    RevokeOrder::sign(
        b.policy(),
        lab.keys.key("revoker"),
        Revocation::Session(session.to_owned()),
        id,
        issued,
    )
    .unwrap()
}

#[test]
fn receipt_signer_caller_and_issuer_cannot_replace_the_revoker() {
    let lab = Lab::new();
    let b = lab.open(true);
    for who in ["host", "issuer", "owner", "alice", "publisher"] {
        let k = lab.keys.key(who);
        assert!(matches!(
            RevokeOrder::sign(
                b.policy(),
                k,
                Revocation::Grant("login".into()),
                random_object_id().unwrap(),
                1000
            ),
            Err(Error::Identity)
        ));
        let mut cfg = lab.config();
        cfg.revocation_issuer = k.public_key().to_bytes();
        assert!(matches!(Policy::new(cfg), Err(Error::Identity)));
    }
}

#[test]
fn policy_and_exact_target_bind_each_order() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let signed = order(&lab, &b, random_object_id().unwrap(), "s17", 1000);
    let bytes = String::from_utf8(signed.encode().unwrap()).unwrap();
    let before = b.anchor().unwrap();
    for altered in [
        bytes.replace("s17", "s18"),
        bytes.replace("Session", "Grant"),
        bytes.replace("pilot", "other"),
    ] {
        assert_ne!(altered, bytes);
        assert_eq!(
            b.revoke(RevokeOrder::decode(altered.as_bytes()).unwrap()),
            Err(Error::Identity)
        );
    }
    let mut cfg = lab.config();
    cfg.revision += 1;
    let other = RevokeOrder::sign(
        &Policy::new(cfg).unwrap(),
        lab.keys.key("revoker"),
        Revocation::Session("s17".into()),
        random_object_id().unwrap(),
        1000,
    )
    .unwrap();
    assert_eq!(b.revoke(other), Err(Error::Identity));
    for issued in [969, 1031] {
        assert_eq!(
            b.revoke(order(&lab, &b, random_object_id().unwrap(), "s17", issued)),
            Err(Error::Expired)
        );
    }
    assert_eq!(b.anchor().unwrap(), before);
    let mut service = lab.service();
    let permitted = lab.direct(&b, "s17", "valid", 1, read("src/auth/login.rs"));
    assert_eq!(
        b.submit(permitted, &mut service).unwrap().status,
        Status::Succeeded
    );
}

#[test]
fn exact_retry_returns_first_receipt_across_restart_and_fresh_duplicate_is_an_ack() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let id = random_object_id().unwrap();
    let initial = order(&lab, &b, id, "s17", 970);
    let receipt = b.revoke(initial.clone()).unwrap();
    assert!(receipt.newly_revoked);
    assert_eq!(receipt.record, 2);
    let head = b.anchor().unwrap();
    drop(b);
    lab.at.set(1500);
    let mut b = lab.open(false);
    assert_eq!(b.revoke(initial).unwrap(), receipt);
    assert_eq!(
        b.revoke(order(&lab, &b, id, "s18", 1500)),
        Err(Error::Conflict)
    );
    assert_eq!(b.anchor().unwrap(), head);
    let ack = b
        .revoke(order(&lab, &b, random_object_id().unwrap(), "s17", 1500))
        .unwrap();
    assert!(!ack.newly_revoked);
    assert_eq!(ack.record, 3);
    let report = audit::<TypedCall>(
        b.policy(),
        &b.evidence().unwrap(),
        Some(&b.anchor().unwrap()),
        true,
    )
    .unwrap();
    assert!(
        matches!(&report.timeline[1].event,Fact::Revoked{target:Revocation::Session(id),issuer_kid,order_id} if id=="s17" && issuer_kid.len()==64 && order_id.len()==32)
    );
}

#[test]
fn issuer_can_sign_outside_the_host() {
    let dir = Temp::new();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_capgate-broker-lab"))
            .current_dir(&dir.0)
            .env_clear()
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["init", "lab"]).status.success());
    std::fs::rename(dir.0.join("lab/roles/revoker"), dir.0.join("authority")).unwrap();
    assert!(!run(&["revoke", "lab", "s17"]).status.success());
    assert!(
        !run(&[
            "client",
            "sign-revoke",
            "lab/policy.json",
            "lab/roles/host",
            "session",
            "s17",
            "wrong"
        ])
        .status
        .success()
    );
    assert!(
        run(&[
            "client",
            "sign-revoke",
            "lab/policy.json",
            "authority",
            "session",
            "s17",
            "order"
        ])
        .status
        .success()
    );
    let args = ["receive", "lab", "revocation", "order"];
    let first = run(&args);
    assert!(first.status.success());
    assert_eq!(first.stdout, run(&args).stdout);
    let denied = run(&["submit", "lab", "s17", "new", "1", "lab/login.json"]);
    assert!(!denied.status.success());
    assert!(
        String::from_utf8(denied.stdout)
            .unwrap()
            .contains("Revoked")
    );
}
