mod common;

use capgate_broker_lab::{
    adapters::{Publication, Transport, TypedCall},
    pilot::*,
    *,
};
use capgate_session::review::{Decision as ReviewDecision, DecisionIntent, Edit, Rights, Store};
use common::*;
use rusqlite::Connection;
use std::{
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn freeze(directory: &Path) -> (String, String) {
    let mut store = Store::open(directory).unwrap();
    let session = store.start("src", Rights::EDIT, 600).unwrap();
    let mut editor = Store::open(directory).unwrap().editor(&session).unwrap();
    let f = editor.lookup(editor.root(), "login.rs").unwrap();
    editor
        .edit(
            f.inode,
            Edit::Write {
                offset: 0,
                bytes: b"// changed",
            },
        )
        .unwrap();
    drop(editor);
    let reviewed = store.freeze(&session).unwrap();
    (session, reviewed.id().to_owned())
}

fn advance(directory: &Path, reviewer: &capgate_crypto::KeyPair) {
    let (session, id) = freeze(directory);
    let mut store = Store::open(directory).unwrap();
    let choice = DecisionIntent::new(&session, &id, "newer", ReviewDecision::Apply).unwrap();
    assert_eq!(
        store
            .commit_decision(&choice, &choice.sign(reviewer).unwrap())
            .unwrap(),
        3
    );
}

#[test]
fn existing_accepted_head_maps_to_one_pinned_provider_commit() {
    let lab = Lab::new();
    let directory = lab.root.0.join("managed");
    let new = lab.root.0.join("adopted");
    let head = "d".repeat(40);
    let result = Command::new(env!("CARGO_BIN_EXE_capgate-broker-lab"))
        .current_dir(&lab.root.0)
        .env_clear()
        .args(["init-managed", "adopted", "managed", DEMO_APPLY, &head])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let typed = TypedCall::parse(&load(&new.join("draft.json")).unwrap()).unwrap();
    let TypedCall::OpenDraft(d) = &typed else {
        panic!()
    };
    assert_eq!(d.target.head, head);
    assert_eq!(d.target.expected_revision, 2);
    let mut store = Store::open(&directory).unwrap();
    store
        .with_accepted_head(DEMO_APPLY, |accepted| {
            assert!(d.target.matches(accepted));
            assert_eq!(d.target.origin.snapshot_digest(), accepted.digest());
            assert_eq!(d.target.origin.review(), accepted.review());
            assert_eq!(d.target.origin.workspace(), accepted.workspace());
        })
        .unwrap();
    let db = Connection::open(new.join("provider.db")).unwrap();
    let mapping: Vec<u8> = db
        .query_row("SELECT mapping FROM publication", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mapping, serde_json::to_vec(&d.target).unwrap());
    assert_eq!(store.head().unwrap(), 2);
}

#[test]
fn frozen_or_discarded_change_cannot_receive_a_mapping() {
    let lab = Lab::new();
    let directory = lab.root.0.join("managed");
    let (session, id) = freeze(&directory);
    let mut store = Store::open(&directory).unwrap();
    let service = lab.service();
    let invalid = |request: &str| {
        assert_eq!(
            Publication::bind(&directory, request, DEMO_HEAD, lab.keys.key("publisher")),
            Err(Error::ApprovalInvalid)
        );
        let dir = lab.root.0.join("adopted");
        assert_eq!(
            initialize_managed(&dir, &directory, request, DEMO_HEAD, || 1000),
            Err(Error::ApprovalInvalid)
        );
        assert!(!dir.exists());
    };
    invalid(&id);
    invalid("not-applied");
    let choice = DecisionIntent::new(&session, &id, "discard", ReviewDecision::Discard).unwrap();
    store
        .commit_decision(&choice, &choice.sign(&lab.reviewer).unwrap())
        .unwrap();
    invalid("discard");
    assert_eq!(store.head().unwrap(), 2);
    assert_eq!(service.confirmed_count().unwrap(), 0);
}

#[test]
fn stale_accepted_revision_is_rejected_at_provider_commit() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let i = lab.approve(&mut b, "draft", "q", &lab.draft());
    let use_once = lab.sign(&i, "publish", 1, Some("q"));
    assert_eq!(b.authorize(use_once).unwrap().status, Status::Pending);
    advance(&lab.root.0.join("managed"), &lab.reviewer);
    assert_eq!(
        b.dispatch("publish", &mut service).unwrap().status,
        Status::ConfirmedNoEffect
    );
    assert_eq!(service.confirmed_count().unwrap(), 0);
    assert!(replay(&b).unresolved.is_empty());
}

#[test]
fn provider_rechecks_workspace_identity_decision_and_snapshot_bytes() {
    for change in ["workspace", "decision", "signature", "content", "mode"] {
        let lab = Lab::new();
        let mut b = lab.open(true);
        let mut service = lab.service();
        let i = lab.approve(&mut b, "draft", "q", &lab.draft());
        let directory = lab.root.0.join("managed");
        if change == "workspace" {
            std::fs::rename(&directory, lab.root.0.join("different")).unwrap();
            create_demo_workspace(&directory, &lab.reviewer).unwrap();
        } else {
            let db = Connection::open(directory.join("workspace.sqlite")).unwrap();
            let mutation = match change {
                "signature" => "UPDATE decision SET signature=zeroblob(length(signature))",
                "decision" => "UPDATE decision SET operation='discard' WHERE operation='apply'",
                "content" => {
                    "UPDATE published SET data=X'6162' WHERE revision=2 AND path='src/login.rs'"
                }
                "mode" => "UPDATE published SET mode=384 WHERE revision=2 AND path='src/login.rs'",
                _ => unreachable!(),
            };
            assert_eq!(db.execute(mutation, []).unwrap(), 1);
        }
        let result = b
            .submit(lab.sign(&i, "post", 1, Some("q")), &mut service)
            .unwrap();
        assert_eq!(result.status, Status::ConfirmedNoEffect, "{change}");
        assert_eq!(service.confirmed_count().unwrap(), 0);
    }
}

#[test]
fn signed_mapping_rejects_changed_provenance_or_untrusted_publisher() {
    let lab = Lab::new();
    let b = lab.open(true);
    let service = lab.service();
    let trusted = lab.draft();
    let mut edited = trusted.clone();
    let TypedCall::OpenDraft(ref mut draft_call) = edited else {
        panic!()
    };
    draft_call.target.expected_revision += 1;
    assert_eq!(edited.verify_bindings(b.policy()), Err(Error::Identity));
    let contents = String::from_utf8(serde_json::to_vec(&trusted).unwrap()).unwrap();
    let changed = contents.replace(lab.target.origin.snapshot_digest(), &"0".repeat(128));
    assert_ne!(contents, changed);
    assert_eq!(
        TypedCall::parse(changed.as_bytes())
            .unwrap()
            .verify_bindings(b.policy()),
        Err(Error::Identity)
    );
    let wrong = Publication::bind(
        &lab.root.0.join("managed"),
        DEMO_APPLY,
        DEMO_HEAD,
        lab.keys.key("alice"),
    )
    .unwrap();
    assert!(matches!(
        lab.keys.config(1000, &wrong),
        Err(Error::Identity)
    ));
    // Even a resource string that matches a self-signed mapping cannot
    // override the publisher key in the independently pinned policy.
    let mut cfg = lab.config();
    for role in ["mapped", "publish"] {
        cfg.grants.get_mut(role).unwrap().resources = [wrong.destination().unwrap()].into();
    }
    let changed = Policy::new(cfg).unwrap();
    assert!(matches!(
        changed.intent("draft", 1500, &draft(&wrong)),
        Err(Error::Identity)
    ));
    assert!(matches!(
        b.policy().intent("draft", 1500, &draft(&wrong)),
        Err(Error::Identity)
    ));
    assert_eq!(service.confirmed_count().unwrap(), 0);
}

#[test]
fn accepted_result_remains_reconcilable_when_local_head_advances() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let i = lab.approve(&mut b, "draft", "q", &lab.draft());
    service.transport = Transport::DropReply;
    assert_eq!(
        b.submit(lab.sign(&i, "post", 1, Some("q")), &mut service)
            .unwrap()
            .status,
        Status::Unknown
    );
    advance(&lab.root.0.join("managed"), &lab.reviewer);
    drop(b);
    let mut b = lab.open(false);
    assert_eq!(
        b.reconcile("post", &service).unwrap().status,
        Status::Succeeded
    );
    assert_eq!(service.confirmed().unwrap(), [lab.draft()]);
    assert!(replay(&b).unresolved.is_empty());
}

#[test]
fn provider_commit_holds_the_managed_head_reservation() {
    let lab = Lab::new();
    let mut fixture = lab.service();
    let call = lab.draft();
    // Stop the provider at its writer boundary. The managed store must
    // already be pinned there and remain pinned until the effect commits.
    let provider = Connection::open(lab.root.0.join("provider.db")).unwrap();
    provider.execute_batch("BEGIN IMMEDIATE").unwrap();
    let managed = Connection::open(lab.root.0.join("managed/workspace.sqlite")).unwrap();
    managed.busy_timeout(Duration::ZERO).unwrap();
    let worker = std::thread::spawn(move || fixture.execute(&call, "ordered"));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(Instant::now() < deadline, "workspace never became pinned");
        match managed.execute_batch("BEGIN IMMEDIATE") {
            Ok(()) => managed.execute_batch("ROLLBACK").unwrap(),
            Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => break,
            Err(e) => panic!("{e}"),
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!worker.is_finished());
    provider.execute_batch("ROLLBACK").unwrap();
    assert_eq!(worker.join().unwrap(), Outcome::Succeeded);
    managed.execute_batch("BEGIN IMMEDIATE;ROLLBACK").unwrap();
}

#[test]
fn publisher_revocation_blocks_queued_disclosure() {
    let lab = Lab::new();
    let mut b = lab.open(true);
    let mut service = lab.service();
    let i = lab.approve(&mut b, "draft", "q", &lab.draft());
    assert_eq!(
        b.authorize(lab.sign(&i, "post", 1, Some("q")))
            .unwrap()
            .status,
        Status::Pending
    );
    b.revoke(lab.order(&b, Revocation::Key("publisher".into())))
        .unwrap();
    assert_eq!(
        b.dispatch("post", &mut service).unwrap().status,
        Status::NotExecuted
    );
    assert_eq!(service.confirmed_count().unwrap(), 0);
    assert!(replay(&b).unresolved.is_empty());
}
