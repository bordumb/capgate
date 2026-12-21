#![cfg(unix)]

use capgate_session::review::{
    Decision, Edit, Editor, Error, MAX_FILE, Object, Right, Rights, Store,
};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Barrier;

use capgate_crypto::KeyPair;
use capgate_session::review::{DecisionIntent, Result};

fn reviewer() -> &'static KeyPair {
    static KEY: std::sync::OnceLock<KeyPair> = std::sync::OnceLock::new();
    KEY.get_or_init(|| KeyPair::generate(capgate_protocol::SuiteId::Ed25519Compat).unwrap())
}

// Run every existing transactional scenario with an authenticated decision.
trait TestReviewer {
    fn decide(&mut self, session: &str, review: &str, request: &str, op: Decision) -> Result<i64>;
}
impl TestReviewer for Store {
    fn decide(&mut self, session: &str, review: &str, request: &str, op: Decision) -> Result<i64> {
        let choice = DecisionIntent::new(session, review, request, op)?;
        self.commit_decision(&choice, &choice.sign(reviewer())?)
    }
}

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
        Store::create(&path, base, &reviewer().public_key()).unwrap();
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
            .decide(&id, &"0".repeat(128), "r1", Decision::Apply),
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

#[test]
fn accepted_head_reserves_revision_through_callback_and_rejects_stale_publication() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    let mut store = fixture.store();
    assert!(matches!(
        store.with_accepted_head("one", |_| panic!()),
        Err(Error::Conflict)
    ));
    let digest = store.freeze(&id).unwrap().snapshot_digest().to_owned();
    store.decide(&id, &review, "one", Decision::Apply).unwrap();
    let returned = store
        .with_accepted_head("one", |accepted| {
            assert_eq!(accepted.review(), review);
            assert_eq!(accepted.request(), "one");
            assert_eq!(accepted.session(), id);
            assert_eq!(accepted.digest(), digest);
            assert_eq!(accepted.workspace().len(), 32);
            let db = fixture.db();
            db.busy_timeout(std::time::Duration::ZERO).unwrap();
            assert_eq!(
                db.execute_batch("BEGIN IMMEDIATE")
                    .unwrap_err()
                    .sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            accepted.revision()
        })
        .unwrap();
    assert_eq!(returned, 2);
    let (other, mut editor) = fixture.start();
    editor.create(editor.root(), "new", false).unwrap();
    let second = store.freeze(&other).unwrap();
    store
        .decide(&other, second.id(), "two", Decision::Apply)
        .unwrap();
    assert!(matches!(
        store.with_accepted_head("one", |_| panic!()),
        Err(Error::Conflict)
    ));
    assert_eq!(
        store
            .with_accepted_head("two", |head| head.revision())
            .unwrap(),
        3
    );
}

#[test]
fn accepted_head_recomputes_base_and_complete_revision_including_unchanged_paths() {
    for change in [
        "UPDATE published SET mode=384 WHERE revision=1 AND path='src/login'",
        "UPDATE published SET data=x'78' WHERE revision=2 AND path='src2'",
        "UPDATE published SET data=x'78' WHERE path='src2'",
        "UPDATE session SET manifest='missing'",
        "DELETE FROM published WHERE revision=2 AND path='src/login'",
    ] {
        let fixture = Fixture::new();
        let (id, review) = fixture.frozen();
        let mut store = fixture.store();
        store.decide(&id, &review, "one", Decision::Apply).unwrap();
        fixture.db().execute_batch(change).unwrap();
        assert!(store.with_accepted_head("one", |_| panic!()).is_err());
    }
}

#[test]
fn declined_decision_is_never_a_publication() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    fixture
        .store()
        .decide(&id, &review, "one", Decision::Discard)
        .unwrap();
    assert!(matches!(
        fixture.store().with_accepted_head("one", |_| panic!()),
        Err(Error::Conflict)
    ));
}

#[test]
fn operator_results_preserve_failures_and_unknowns_and_never_auto_publish() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    let mut store = fixture.store();
    let pass = store
        .check_frozen(&id, &review, b"inspect", |input| {
            let observed: Vec<_> = input
                .files()
                .map(|(path, obj)| (path, obj.bytes()))
                .collect();
            assert_eq!(observed, vec![("login", &b"before"[..])]);
            Ok(0)
        })
        .unwrap();
    let fail = store
        .check_frozen(&id, &review, b"exercise failure", |_| Ok(17))
        .unwrap();
    assert_ne!(pass.plan, fail.plan);
    assert_eq!(pass.exit_code, Some(0));
    assert_eq!(fail.exit_code, Some(17));
    assert!(
        store
            .check_frozen(&id, &review, b"interrupted", |_| Err(Error::Denied))
            .is_err()
    );
    let report = store.freeze(&id).unwrap();
    assert_eq!(report.id(), review);
    let rendered = report.render();
    report.check_rendered(&rendered).unwrap();
    assert!(rendered.contains("failed exit=17"));
    assert!(rendered.contains("unconfirmed"));
    assert!(rendered.contains("agent_reports=unverified"));
    assert!(
        report
            .check_rendered(&rendered.replace("failed exit=17", "passed exit=0"))
            .is_err()
    );
    assert_eq!(store.head().unwrap(), 1);
}

#[test]
fn result_is_rejected_when_head_advances_or_authority_is_revoked_while_running() {
    for revoke in [false, true] {
        let fixture = Fixture::new();
        let mut store = fixture.store();
        let (id, review) = fixture.frozen();
        let (other, other_review) = fixture.frozen();
        assert!(matches!(
            store.check_frozen(&id, &other_review, b"cross-session", |_| panic!()),
            Err(Error::Changed)
        ));
        let result = store.check_frozen(&id, &review, b"long", |_| {
            let mut peer = fixture.store();
            if revoke {
                peer.revoke(&id)?;
            } else {
                peer.decide(&other, &other_review, "other", Decision::Apply)?;
            }
            Ok(0)
        });
        if revoke {
            assert!(matches!(result, Err(Error::Revoked)));
        } else {
            assert!(matches!(
                result,
                Err(Error::StaleBase {
                    expected: 1,
                    current: 2
                })
            ));
        }
        let history = store.history(&id).unwrap();
        assert!(history.iter().any(|e| e.event == "test-started"));
        assert!(!history.iter().any(|e| e.event == "test-finished"));
        assert!(
            store
                .check_frozen(&id, &review, b"late", |_| panic!())
                .is_err()
        );
    }
}

#[test]
fn mutation_during_test_invalidates_pass_and_publication() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    let mut store = fixture.store();
    let result = store.check_frozen(&id, &review, b"inspect", |input| {
        fixture
            .db()
            .execute(
                "UPDATE private_entry SET data=x'78' WHERE path='src/login'",
                [],
            )
            .unwrap();
        assert_eq!(input.files().next().unwrap().1.bytes(), b"before");
        Ok(0)
    });
    assert!(matches!(result, Err(Error::Changed)));
    assert!(matches!(
        store.decide(&id, &review, "op", Decision::Apply),
        Err(Error::Changed)
    ));
    assert_eq!(store.head().unwrap(), 1);
}

#[test]
fn accepted_head_refuses_clock_rollback_before_invoking_the_callback() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    let mut store = fixture.store();
    store.decide(&id, &review, "one", Decision::Apply).unwrap();
    let db = fixture.db();
    db.execute("UPDATE workspace SET clock=0", []).unwrap();
    assert_eq!(
        store
            .with_accepted_head("one", |head| head.revision())
            .unwrap(),
        2
    );
    let watermark: i64 = db
        .query_row("SELECT clock FROM workspace", [], |r| r.get(0))
        .unwrap();
    assert!(watermark > 0);
    db.execute("UPDATE workspace SET clock=?", [i64::MAX])
        .unwrap();
    assert!(matches!(
        store.with_accepted_head("one", |_| panic!("callback ran after rollback")),
        Err(Error::Denied)
    ));
    assert_eq!(store.head().unwrap(), 2);
}

#[test]
fn private_edit_history_survives_reopen_and_limits_same_size_rewrites() {
    use capgate_session::review::MAX_EDIT_EVENTS;
    let fixture = Fixture::new();
    let (id, mut editor) = fixture.start();
    let file = editor.lookup(editor.root(), "login").unwrap();
    let byte = |value| Edit::Write {
        offset: 0,
        bytes: value,
    };
    editor.edit(file.inode, byte(b"x")).unwrap();
    drop(editor);
    // Simulate an older store without an edit counter. Fill its audit log
    // in one transaction instead of issuing thousands of synchronous writes.
    let db = fixture.db();
    db.execute_batch("ALTER TABLE session DROP COLUMN edit_count; DROP INDEX history_by_session;")
        .unwrap();
    db.execute(
        "WITH RECURSIVE rows(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM rows WHERE i<?2)
         INSERT INTO history(session,stamp,actor,event,target)
         SELECT ?1,1,24001,'write','src/login' FROM rows",
        rusqlite::params![id, MAX_EDIT_EVENTS - 2],
    )
    .unwrap();
    let mut editor = fixture.store().editor(&id).unwrap();
    editor.edit(file.inode, byte(b"y")).unwrap();
    drop(editor);
    let mut editor = fixture.store().editor(&id).unwrap();
    assert!(matches!(
        editor.edit(file.inode, byte(b"z")),
        Err(Error::Limit)
    ));
    assert!(matches!(
        editor.remove(editor.root(), "login", false),
        Err(Error::Limit)
    ));
    assert!(matches!(
        editor.create(editor.root(), "extra", false),
        Err(Error::Limit)
    ));
    assert!(matches!(
        editor.rename(editor.root(), "login", "drop", false),
        Err(Error::Limit)
    ));
    assert_eq!(editor.read(file.inode).unwrap(), b"yefore");
    assert_eq!(editor.lookup(editor.root(), "drop").unwrap().size, 0);
    assert_eq!(
        fixture.store().history(&id).unwrap().len() as i64,
        1 + MAX_EDIT_EVENTS
    );
    let frozen = fixture.store().freeze(&id).unwrap();
    fixture
        .store()
        .decide(&id, frozen.id(), "discard", Decision::Discard)
        .unwrap();
    let (_, mut other) = fixture.start();
    other.create(other.root(), "fresh", false).unwrap();
}

#[test]
fn same_file_rename_is_a_checked_noop_and_directories_are_never_replaced() {
    let fixture = Fixture::new();
    let (id, mut editor) = fixture.start();
    let root = editor.root();
    let inode = editor.lookup(root, "login").unwrap().inode;
    let directory = editor.create(root, "folder", true).unwrap();
    let events = fixture.store().history(&id).unwrap().len();
    editor.rename(root, "login", "login", false).unwrap();
    assert!(matches!(
        editor.rename(root, "login", "login", true),
        Err(Error::Exists)
    ));
    assert!(matches!(
        editor.rename(root, "missing", "missing", false),
        Err(Error::Missing)
    ));
    assert!(matches!(
        editor.rename(root, "login", "folder", false),
        Err(Error::IsDirectory)
    ));
    assert_eq!(editor.read(inode).unwrap(), b"before");
    assert!(editor.stat(directory.inode).unwrap().directory);
    assert_eq!(fixture.store().history(&id).unwrap().len(), events);
    fixture.store().revoke(&id).unwrap();
    assert!(matches!(
        editor.rename(root, "login", "login", false),
        Err(Error::Revoked)
    ));
}

#[test]
fn preview_verifier_checks_object_bytes_escapes_metadata_and_line_boundaries() {
    let fixture = Fixture::new();
    let (id, mut editor) = fixture.start();
    let inode = editor.lookup(editor.root(), "login").unwrap().inode;
    let bytes = "new\t\n\r\u{1b}\u{7f}\\'\"é".as_bytes();
    editor
        .edit(inode, Edit::Write { offset: 0, bytes })
        .unwrap();
    let review = fixture.store().freeze(&id).unwrap();
    let report = review.render();
    review.check_rendered(&report).unwrap();
    for (old, new) in [
        ("    before", "    after!"),
        ("    new", "    bad"),
        ("file 0755", "file 0644"),
        ("M src/login", "D src/login"),
        ("\\x1b", "\u{1b}"),
        ("\\x1b", "\\x1B"),
        ("\\n", "\\x0a"),
        ("\\xc3", "\\x00"),
        ("    new", "    new\n    new"),
        ("changed=1", "changed=0"),
    ] {
        assert!(report.contains(old));
        assert!(matches!(
            review.check_rendered(&report.replacen(old, new, 1)),
            Err(Error::Changed)
        ));
    }
    assert!(matches!(
        review.check_rendered(report.trim_end()),
        Err(Error::Changed)
    ));
}

#[test]
fn staged_byte_budget_is_shared_and_rolled_back_across_editors() {
    use capgate_session::review::MAX_TOTAL;
    let fixture = Fixture::new();
    let (id, mut writer) = fixture.start();
    let mut peer = fixture.store().editor(&id).unwrap();
    let root = writer.root();
    let mut files = Vec::new();
    // The candidate includes "before" in scope and "private" outside it.
    for index in 0..MAX_TOTAL / MAX_FILE {
        let file = writer
            .create(root, &format!("large{index}"), false)
            .unwrap();
        files.push(file.inode);
        let size = if index + 1 == MAX_TOTAL / MAX_FILE {
            MAX_FILE - 13
        } else {
            MAX_FILE
        };
        writer
            .edit(file.inode, Edit::Truncate(size as u64))
            .unwrap();
    }
    let empty = peer.lookup(root, "drop").unwrap();
    assert!(matches!(
        peer.edit(empty.inode, Edit::Truncate(1)),
        Err(Error::Limit)
    ));
    assert_eq!(writer.stat(empty.inode).unwrap().size, 0);
    writer.edit(files[0], Edit::Truncate(0)).unwrap();
    peer.edit(empty.inode, Edit::Truncate(MAX_FILE as u64))
        .unwrap();
    writer.rename(root, "large0", "drop", false).unwrap();
    peer.edit(files[0], Edit::Truncate(MAX_FILE as u64))
        .unwrap();
    peer.remove(root, "drop", false).unwrap();
    let mut reopened = fixture.store().editor(&id).unwrap();
    assert!(matches!(reopened.lookup(root, "drop"), Err(Error::Missing)));
    let db = rusqlite::Connection::open(fixture.0.join("workspace.sqlite")).unwrap();
    db.execute("UPDATE edit_usage SET bytes=0", []).unwrap();
    assert!(matches!(fixture.store().editor(&id), Err(Error::Changed)));
}

#[test]
fn detached_choice_is_bound_to_the_frozen_review_and_rechecked_after_restart() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    let apply = DecisionIntent::new(&id, &review, "one", Decision::Apply).unwrap();
    let other = KeyPair::generate(capgate_protocol::SuiteId::Ed25519Compat).unwrap();
    let signature = apply.sign(reviewer()).unwrap();
    let key = reviewer().public_key();
    apply.verify(&key, &signature).unwrap();
    assert!(apply.verify(&other.public_key(), &signature).is_err());
    let mut store = fixture.store();
    for bad in [
        vec![],
        apply.sign(&other).unwrap(),
        reviewer()
            .sign_channel_auth(b"private-edit/decision/v1", b"apply")
            .unwrap(),
    ] {
        assert!(matches!(
            store.commit_decision(&apply, &bad),
            Err(Error::Denied)
        ));
    }
    let wrong_session = "0".repeat(32);
    let wrong_review = "0".repeat(128);
    for changed in [
        DecisionIntent::new(&id, &review, "one", Decision::Discard),
        DecisionIntent::new(&id, &review, "two", Decision::Apply),
        DecisionIntent::new(&wrong_session, &review, "one", Decision::Apply),
        DecisionIntent::new(&id, &wrong_review, "one", Decision::Apply),
    ] {
        assert!(matches!(
            store.commit_decision(&changed.unwrap(), &signature),
            Err(Error::Denied)
        ));
    }
    assert_eq!(store.head().unwrap(), 1);
    assert!(DecisionIntent::new(&id, &review, "one\ntwo", Decision::Apply).is_err());
    assert_eq!(store.commit_decision(&apply, &signature).unwrap(), 2);
    drop(store);
    let mut store = fixture.store();
    assert_eq!(store.commit_decision(&apply, &signature).unwrap(), 2);
    assert!(matches!(
        store.commit_decision(&apply, &[]),
        Err(Error::Denied)
    ));
    fixture
        .db()
        .execute(
            "UPDATE decision SET signature=zeroblob(length(signature))",
            [],
        )
        .unwrap();
    assert!(matches!(
        store.commit_decision(&apply, &signature),
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.with_accepted_head("one", |_| panic!("unverified approval")),
        Err(Error::Denied)
    ));
}

#[test]
fn replacing_the_reviewer_invalidates_a_frozen_manifest() {
    let fixture = Fixture::new();
    let (id, review) = fixture.frozen();
    let other = KeyPair::generate(capgate_protocol::SuiteId::Ed25519Compat).unwrap();
    let choice = DecisionIntent::new(&id, &review, "apply", Decision::Apply).unwrap();
    fixture
        .db()
        .execute(
            "UPDATE workspace SET reviewer=?",
            [other.public_key().to_bytes()],
        )
        .unwrap();
    assert!(matches!(
        fixture
            .store()
            .commit_decision(&choice, &choice.sign(&other).unwrap()),
        Err(Error::Changed)
    ));
    assert_eq!(fixture.store().head().unwrap(), 1);
}
