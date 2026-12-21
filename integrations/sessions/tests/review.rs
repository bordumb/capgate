#![cfg(unix)]

use capgate_session::review::{
    Decision, Edit, Editor, Error, MAX_FILE, Object, Right, Rights, Store,
};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Barrier;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut suffix = [0; 12];
        getrandom::fill(&mut suffix).unwrap();
        let path =
            std::env::temp_dir().join(format!("review-{}", capgate_protocol::to_hex(&suffix)));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let base = BTreeMap::from([
            ("src".into(), Object::directory(0o755).unwrap()),
            (
                "src/login".into(),
                Object::file(0o755, b"before".to_vec()).unwrap(),
            ),
            ("src/drop".into(), Object::file(0o644, vec![]).unwrap()),
            (
                "src2".into(),
                Object::file(0o600, b"private".to_vec()).unwrap(),
            ),
        ]);
        Store::create(&path, base).unwrap();
        Fixture(path)
    }
    fn store(&self) -> Store {
        Store::open(&self.0).unwrap()
    }
    fn start(&self) -> (String, Editor) {
        let id = self.store().start("src", Rights::EDIT, 600).unwrap();
        let e = self.store().editor(&id).unwrap();
        (id, e)
    }
    fn login(&self, rev: i64) -> Object {
        self.store().published(rev, "src/login").unwrap()
    }
    fn frozen(&self) -> (String, String) {
        let (id, mut e) = self.start();
        e.remove(e.root(), "drop", false).unwrap();
        let review = self.store().freeze(&id).unwrap();
        (id, review.id().into())
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.0.join("workspace.sqlite")).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn editor_replacement_is_scoped_and_review_covers_all_changed_bytes() {
    let fixture = Fixture::new();
    let (id, mut e) = fixture.start();
    let (_, mut peer) = fixture.start();
    let root = e.root();
    let old = e.lookup(root, "login").unwrap();
    let temp = e.create(root, "temp", false).unwrap();
    e.edit(
        temp.inode,
        Edit::Write {
            offset: 0,
            bytes: b"after\x1b\n",
        },
    )
    .unwrap();
    e.rename(root, "temp", "login", false).unwrap();
    assert!(matches!(e.read(old.inode), Err(Error::Stale)));
    e.remove(root, "drop", false).unwrap();
    e.create(root, ".ignored", false).unwrap();
    e.create(root, "dir", true).unwrap();
    assert!(matches!(e.lookup(root, "../src2"), Err(Error::Invalid)));
    assert!(matches!(peer.read(temp.inode), Err(Error::Stale)));
    let read = peer.lookup(peer.root(), "login").unwrap();
    assert_eq!(peer.read(read.inode).unwrap(), b"before");
    let review = fixture.store().freeze(&id).unwrap();
    let report = review.render();
    review.check_rendered(&report).unwrap();
    assert!(report.contains("after\\x1b\\n"));
    assert!(!report.contains("private\n"));
    assert_eq!(review.bytes("src/.ignored", true), Some(&[][..]));
    assert_eq!(review.bytes("src/drop", true), None);
    assert_eq!(review.bytes("src/drop", false), Some(&[][..]));
    assert!(review.manifest().contains("M src/login file 0755"));
    assert!(report.contains("changed=4"));
    assert_eq!(report.matches("M src/login").count(), 1);
    let first = report.find("D src/drop").unwrap();
    let last = report.find("M src/login").unwrap();
    let mut omitted = report.clone();
    omitted.replace_range(first..last, "");
    assert!(matches!(
        review.check_rendered(&omitted),
        Err(Error::Changed)
    ));
    assert!(matches!(
        e.edit(temp.inode, Edit::Truncate(0)),
        Err(Error::Frozen)
    ));
    assert!(matches!(
        fixture
            .store()
            .decide(&id, "different", "r1", Decision::Apply),
        Err(Error::Changed)
    ));
    assert_eq!(fixture.login(1).bytes(), b"before");
    assert_eq!(
        fixture
            .store()
            .decide(&id, review.id(), "r1", Decision::Apply)
            .unwrap(),
        2
    );
    assert_eq!(fixture.login(2).mode(), 0o755);
    assert_eq!(
        fixture.login(2).bytes(),
        review.bytes("src/login", true).unwrap()
    );
    assert_eq!(
        fixture.store().published(2, "src2").unwrap().bytes(),
        b"private"
    );
    assert_eq!(
        fixture.store().published(2, "src/.ignored").unwrap().mode(),
        0o644
    );
    assert_eq!(peer.read(read.inode).unwrap(), b"before");
}

#[test]
fn interrupted_publication_rolls_back_each_transition_and_retries_once() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    for stage in [
        "INSERT ON history WHEN NEW.event='approved'",
        "INSERT ON published",
        "UPDATE OF head ON workspace",
        "INSERT ON decision",
        "UPDATE OF terminal ON session",
        "DELETE ON private_entry",
        "INSERT ON history WHEN NEW.event='apply'",
    ] {
        fixture.db().execute_batch(&format!("CREATE TRIGGER inject BEFORE {stage} BEGIN SELECT RAISE(ABORT,'injected interruption'); END;")).unwrap();
        let result = fixture
            .store()
            .decide(&id, &review, "retry", Decision::Apply);
        assert!(
            matches!(result, Err(Error::Storage(_))),
            "{stage} {result:?}"
        );
        fixture.db().execute_batch("DROP TRIGGER inject").unwrap();
        assert_eq!(fixture.store().head().unwrap(), 1);
        assert!(fixture.store().published(2, "src/login").is_err());
        assert_eq!(fixture.store().freeze(&id).unwrap().id(), review);
    }
    for _ in 0..2 {
        assert_eq!(
            fixture
                .store()
                .decide(&id, &review, "retry", Decision::Apply)
                .unwrap(),
            2
        );
    }
    assert_eq!(
        fixture
            .store()
            .history(&id)
            .unwrap()
            .iter()
            .filter(|e| e.event == "approved")
            .count(),
        1
    );
    assert!(matches!(
        fixture
            .store()
            .decide(&id, &review, "retry", Decision::Discard),
        Err(Error::Conflict)
    ));
}

#[test]
fn concurrent_decisions_produce_one_complete_result() {
    for race in [Decision::Discard, Decision::Apply] {
        let fixture = Fixture::new();
        let (id, review) = fixture.frozen();
        let barrier = Barrier::new(2);
        let run = |request: &str, op| {
            let mut store = fixture.store();
            barrier.wait();
            store.decide(&id, &review, request, op)
        };
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| run("a", Decision::Apply));
            let b = scope.spawn(|| run("b", race));
            (a.join().unwrap(), b.join().unwrap())
        });
        match (a, b) {
            (Ok(head), Err(Error::Conflict)) | (Err(Error::Conflict), Ok(head)) => {
                assert_eq!(fixture.store().head().unwrap(), head);
                assert_eq!(
                    fixture.store().published(head, "src/drop").is_ok(),
                    head == 1
                );
            }
            other => panic!("unexpected decisions {other:?}"),
        }
    }
}

#[test]
fn concurrent_editors_serialize_nonoverlapping_writes_then_freeze() {
    let fixture = Fixture::new();
    let (id, mut e) = fixture.start();
    let file = e.lookup(e.root(), "login").unwrap();
    let barrier = Barrier::new(2);
    let run = |offset: u64, bytes: &[u8]| {
        let mut editor = fixture.store().editor(&id).unwrap();
        barrier.wait();
        editor
            .edit(file.inode, Edit::Write { offset, bytes })
            .unwrap();
    };
    std::thread::scope(|scope| {
        scope.spawn(|| run(0, b"ABC"));
        scope.spawn(|| run(3, b"DEF"));
    });
    assert_eq!(
        fixture
            .store()
            .freeze(&id)
            .unwrap()
            .bytes("src/login", true)
            .unwrap(),
        b"ABCDEF"
    );
}

#[test]
fn revoke_blocks_live_handles_and_previously_frozen_reviews() {
    let fixture = Fixture::new();
    let (id, mut e) = fixture.start();
    let file = e.lookup(e.root(), "login").unwrap();
    fixture.store().revoke(&id).unwrap();
    assert!(matches!(e.read(file.inode), Err(Error::Revoked)));
    assert!(matches!(
        e.edit(file.inode, Edit::Truncate(0)),
        Err(Error::Revoked)
    ));
    fixture.store().abandon(&id).unwrap();
    let (id, review) = fixture.frozen();
    fixture.store().revoke(&id).unwrap();
    assert!(matches!(
        fixture.store().decide(&id, &review, "op", Decision::Apply),
        Err(Error::Revoked)
    ));
    fixture
        .store()
        .decide(&id, &review, "cleanup", Decision::Discard)
        .unwrap();
    assert!(matches!(
        fixture.store().decide(&id, &review, "op", Decision::Apply),
        Err(Error::Conflict)
    ));
}

#[test]
fn delete_recreate_does_not_upgrade_permissions_or_mode() {
    let fixture = Fixture::new();
    let id = fixture
        .store()
        .start(
            "src",
            Rights::only(&[Right::CreateFile, Right::RemoveFile]),
            600,
        )
        .unwrap();
    let mut e = fixture.store().editor(&id).unwrap();
    e.remove(e.root(), "login", false).unwrap();
    assert!(matches!(
        e.create(e.root(), "login", false),
        Err(Error::Denied)
    ));
    e.create(e.root(), "new", false).unwrap();
    assert!(matches!(
        e.rename(e.root(), "new", "login", false),
        Err(Error::Denied)
    ));
    assert!(matches!(
        e.create(e.root(), "dir", true),
        Err(Error::Denied)
    ));
    let (id, mut e) = fixture.start();
    e.remove(e.root(), "login", false).unwrap();
    e.create(e.root(), "login", false).unwrap();
    let r = fixture.store().freeze(&id).unwrap();
    assert_eq!(r.manifest().matches("file 0755").count(), 2);
}

#[test]
fn failed_write_preserves_prior_data_and_binary_blocks_freeze() {
    let fixture = Fixture::new();
    let (id, mut e) = fixture.start();
    let file = e.lookup(e.root(), "login").unwrap();
    for n in [MAX_FILE as u64, u64::MAX] {
        assert!(matches!(
            e.edit(
                file.inode,
                Edit::Write {
                    offset: n,
                    bytes: b"a"
                }
            ),
            Err(Error::Limit)
        ));
    }
    assert_eq!(e.read(file.inode).unwrap(), b"before");
    e.edit(
        file.inode,
        Edit::Write {
            offset: 2,
            bytes: b"\0",
        },
    )
    .unwrap();
    assert!(matches!(fixture.store().freeze(&id), Err(Error::Binary)));
    fixture.store().abandon(&id).unwrap();
    assert_eq!(fixture.store().head().unwrap(), 1);
}

#[test]
fn tampered_candidate_and_expired_session_cannot_publish() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    fixture
        .db()
        .execute(
            "UPDATE private_entry SET data=x'78' WHERE path='src/login'",
            [],
        )
        .unwrap();
    assert!(matches!(
        fixture.store().decide(&id, &review, "a", Decision::Apply),
        Err(Error::Changed)
    ));
    fixture
        .db()
        .execute("UPDATE session SET expires=1", [])
        .unwrap();
    assert!(matches!(
        fixture.store().decide(&id, &review, "a", Decision::Apply),
        Err(Error::Expired)
    ));
    assert_eq!(fixture.store().head().unwrap(), 1);
}
