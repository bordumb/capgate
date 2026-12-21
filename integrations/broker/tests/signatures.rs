mod common;
use capgate_broker_lab::{adapters::TypedCall, pilot::read, *};
use capgate_crypto::{KeyPair, verify_broker_record, verify_channel_auth};
use capgate_protocol::SuiteId;
use common::*;
use std::collections::BTreeMap;

#[test]
fn hybrid_request_and_issuance_use_durable_roles_only() {
    let lab = Lab::new();
    let hybrid = || KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let mut cfg = lab.config();
    let host = hybrid();
    cfg.signer = host.public_key().to_bytes();
    cfg.revocation_issuer = hybrid().public_key().to_bytes();
    let mut actors = BTreeMap::new();
    for (role, pubkey) in &mut cfg.keys {
        let pair = hybrid();
        *pubkey = pair.public_key().to_bytes();
        actors.insert(role.clone(), pair);
    }
    let mut b = Pilot::open(
        &lab.root.0.join("hybrid.db"),
        Policy::new(cfg).unwrap(),
        host,
        || 1000,
        true,
    )
    .unwrap();
    let intent = b
        .policy()
        .intent("s17", 1200, &read("src/payments/stripe.rs"))
        .unwrap();
    let alice = &actors["alice"];
    let id = "s17:req";
    let role = b"capgate/lab/broker/1/request";
    let body = serde_json::to_vec(&(id, &intent, "review")).unwrap();
    let request = intent.request(id, "review", alice).unwrap();
    let mut encoded = String::from_utf8(request.encode().unwrap()).unwrap();
    let obj: serde_json::Value = serde_json::from_str(&encoded).unwrap();
    let signature: Vec<u8> = serde_json::from_value(obj["signature"].clone()).unwrap();
    verify_broker_record(&alice.public_key(), role, &body, &signature).unwrap();
    assert!(verify_channel_auth(&alice.public_key(), role, &body, &signature).is_err());
    assert!(
        verify_broker_record(
            &alice.public_key(),
            b"capgate/lab/broker/1/action",
            &body,
            &signature
        )
        .is_err()
    );
    let ipc = alice.sign_channel_auth(role, &body).unwrap();
    encoded = encoded.replace(
        &serde_json::to_string(&signature).unwrap(),
        &serde_json::to_string(&ipc).unwrap(),
    );
    assert!(matches!(
        Request::decode::<TypedCall>(b.policy(), encoded.as_bytes()),
        Err(Error::Identity)
    ));
    b.request(request.clone()).unwrap();
    let vote = request
        .decide("owner", &actors["owner"], Decision::Approve)
        .unwrap();
    b.decide(vote.clone()).unwrap();
    b.advance(id).unwrap();
    b.issue(id, &actors["issuer"]).unwrap();
    let evidence = b.evidence().unwrap();
    let mut lines = evidence.split(|b| *b == b'\n');
    let genesis: serde_json::Value = serde_json::from_slice(lines.next().unwrap()).unwrap();
    let issued: serde_json::Value = serde_json::from_slice(lines.nth(3).unwrap()).unwrap();
    let proof: Vec<u8> =
        serde_json::from_value(issued["event"]["Issue"]["signature"].clone()).unwrap();
    let payload = serde_json::to_vec(&(
        &genesis["previous"],
        "login",
        "payments",
        &request,
        BTreeMap::from([("owner", vote)]),
    ))
    .unwrap();
    let issuer = actors["issuer"].public_key();
    let tag = b"capgate/lab/broker/1/supplement";
    verify_broker_record(&issuer, tag, &payload, &proof).unwrap();
    assert!(verify_channel_auth(&issuer, tag, &payload, &proof).is_err());
    assert_eq!(replay(&b).reviews_at_log_end[id], ReviewStatus::Issued);
}

#[test]
fn publisher_must_match_policy_suite_and_cannot_share_hybrid_components() {
    let lab = Lab::new();
    let hybrid = || KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let mut cfg = lab.config();
    cfg.keys
        .insert("publisher".into(), hybrid().public_key().to_bytes());
    assert!(matches!(Policy::new(cfg.clone()), Err(Error::Identity)));
    cfg.signer = hybrid().public_key().to_bytes();
    cfg.revocation_issuer = hybrid().public_key().to_bytes();
    for actor in cfg.keys.values_mut() {
        *actor = hybrid().public_key().to_bytes();
    }
    assert!(Policy::new(cfg.clone()).is_ok());
    let issuer = hybrid().to_secret_bytes();
    cfg.keys.insert(
        "issuer".into(),
        KeyPair::from_secret_bytes(&issuer)
            .unwrap()
            .public_key()
            .to_bytes(),
    );
    for range in [1..33, 33..65] {
        let mut mixed = hybrid().to_secret_bytes();
        mixed[range.clone()].copy_from_slice(&issuer[range]);
        cfg.keys.insert(
            "publisher".into(),
            KeyPair::from_secret_bytes(&mixed)
                .unwrap()
                .public_key()
                .to_bytes(),
        );
        assert!(matches!(Policy::new(cfg.clone()), Err(Error::Identity)));
    }
}
