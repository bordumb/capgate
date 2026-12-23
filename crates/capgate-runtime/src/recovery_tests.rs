//! Process-level recovery tests. No fault injection is compiled into gateway binaries.
pub(crate) mod publication;
use super::*;
use crate::common::{build_action_submission, build_signed_hop};
use capgate_crypto::{ValidatedEpoch, VerifyOptions, trust_digest, verify_log_from_genesis};
use capgate_protocol::{
    CallOperation, DelegationChain, DomainId, EnforcementMode, HopBody, MatchMode, PolicyRecord,
    ProfileId, ResourceScope, SCHEMA_VERSION, SuiteId, ToolCallRecord, TrustBundle, TrustEntry,
};
use rusqlite::params;
use std::{
    cell::Cell,
    fs,
    process::Command,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

// A concurrently spawned child can hold another test's flock until exec,
// even with CLOEXEC. Keep child creation out of the expiry test's two
// close/reopen transitions. The production lock must still fail immediately.
pub(super) static SPAWN_OR_REOPEN: Mutex<()> = Mutex::new(());

thread_local! {
    static EVENT: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn boundary(edge: &str) {
    if let Ok(stop) = std::env::var("CAPGATE_TEST_STOP") {
        EVENT.with(|event| {
            if edge == "before" {
                event.set(event.get() + 1);
            }
            if stop == format!("{}-{edge}", event.get()) {
                // Exit without Rust destructors, including Transaction::drop.
                std::process::exit(73);
            }
        });
    }
}

fn deployment() -> Deployment {
    Deployment {
        audience: CanonicalName::parse("recovery").unwrap(),
        workspace: ObjectId::from_bytes([1; 16]).unwrap(),
    }
}

pub(super) fn setup(dir: &Path, lifetime: u64) -> (ValidatedEpoch, Vec<u8>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = || KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let (root, signer, leaf) = (key(), key(), key());
    let trust = TrustBundle {
        epoch: 1,
        entries: [
            (TrustRole::Root, &root),
            (TrustRole::ReceiptSigner, &signer),
        ]
        .into_iter()
        .map(|(role, k)| TrustEntry {
            role,
            key: k.public_key(),
            valid_from: now - 60,
            valid_until: now + 600,
            revoked_at: 0,
        })
        .collect(),
    };
    let profile = ProfileId::Ed25519Compat;
    let policy = PolicyRecord {
        deployment: deployment(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(profile.commitment_suite(), &trust),
        observation: None,
    };
    let epoch = ValidatedEpoch::validate(policy, trust).unwrap();
    let chain_id = ObjectId::from_bytes([2; 16]).unwrap();
    let resource = ResourceScope::parse_fs(MatchMode::Exact, "output").unwrap();
    let hop = build_signed_hop(
        &root,
        DomainId::RootGrant,
        &HopBody {
            chain_id,
            index: 0,
            revocation_id: ObjectId::from_bytes([3; 16]).unwrap(),
            parent_kid: root.kid(),
            parent_suite: root.suite(),
            child: leaf.public_key(),
            deployment: deployment(),
            scope: resource,
            mask: 4,
            can_delegate: false,
            not_before: now - 30,
            exp: now + lifetime,
            previous: [0; 64],
        },
    );
    let raw = DelegationChain::encode_from_signed(&[hop]).unwrap();
    let sub = build_action_submission(
        &raw,
        &DelegationChain::decode_exact(&raw).unwrap(),
        &leaf,
        &deployment(),
        *epoch.policy_digest().as_bytes(),
        chain_id,
        1,
        ObjectId::from_bytes([4; 16]).unwrap(),
        now,
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::WriteFile,
            resource,
            content: b"effect".to_vec(),
        },
    );
    fs::create_dir(dir.join("ws")).unwrap();
    fs::write(dir.join("issuer"), root.to_secret_bytes()).unwrap();
    fs::write(dir.join("leaf"), leaf.to_secret_bytes()).unwrap();
    fs::write(dir.join("chain"), &raw).unwrap();
    fs::write(dir.join("key"), signer.to_secret_bytes()).unwrap();
    fs::write(dir.join("request"), &sub).unwrap();
    let revoke = crate::common::build_revoke_submission(
        &raw,
        &root,
        &deployment(),
        *epoch.policy_digest().as_bytes(),
        chain_id,
        0,
        ObjectId::from_bytes([3; 16]).unwrap(),
        ObjectId::from_bytes([5; 16]).unwrap(),
        now,
    );
    fs::write(dir.join("revoke"), revoke).unwrap();
    StateStore::provision_with_root(&dir.join("db"), &epoch, &dir.join("ws")).unwrap();
    (epoch, sub)
}

pub(super) fn open(dir: &Path) -> Gateway {
    let store = StateStore::open_existing(&dir.join("db"), &deployment()).unwrap();
    let clock = AnchoredClock::from_system_checked(store.clock_high_water().unwrap()).unwrap();
    Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&fs::read(dir.join("key")).unwrap()).unwrap(),
        WorkspaceExecutor::open(&dir.join("ws"), EnforcementMode::Cooperative, "local").unwrap(),
        clock,
    )
    .unwrap()
}

#[test]
fn process_exit_at_commit_and_export_boundaries() {
    if let Some(dir) = std::env::var_os("CAPGATE_TEST_CHILD_DIR") {
        let dir = Path::new(&dir);
        let mut gw = open(dir);
        gw.submit_action(&fs::read(dir.join("request")).unwrap())
            .unwrap();
        gw.submit_revoke(&fs::read(dir.join("revoke")).unwrap())
            .unwrap();
        gw.append_checkpoint().unwrap();
        gw.export_bundle(&dir.join("log"), &dir.join("side"))
            .unwrap();
        panic!("missed the requested exit point");
    }
    // Committed record count, filesystem effect, expected recovered cancellations and unknowns.
    for (stop, count, written, recovered) in [
        ("1-before", 0, false, (0, 0)),
        ("1-after", 1, false, (1, 0)),
        ("2-before", 1, false, (1, 0)),
        ("2-after", 2, false, (0, 1)),
        ("3-before", 2, true, (0, 1)),
        ("3-after", 3, true, (0, 0)),
        ("4-before", 3, true, (0, 0)),
        ("4-after", 4, true, (0, 0)),
        ("4-checkpoint", 4, true, (0, 0)),
        ("4-checkpointed", 5, true, (0, 0)),
        ("4-jsonl", 5, true, (0, 0)),
        ("4-sidecar", 5, true, (0, 0)),
    ] {
        let dir = private_dir();
        let (epoch, sub) = setup(&dir, 300);
        let guard = SPAWN_OR_REOPEN.lock().unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "recovery_tests::process_exit_at_commit_and_export_boundaries",
            ])
            .env("CAPGATE_TEST_STOP", stop)
            .env("CAPGATE_TEST_CHILD_DIR", &dir)
            .output()
            .unwrap();
        drop(guard);
        assert_eq!(
            child.status.code(),
            Some(73),
            "{stop}: {}",
            String::from_utf8_lossy(&child.stderr)
        );
        let path = dir.join("ws/output");
        assert_eq!(path.exists(), written, "{stop}");
        if written {
            assert_eq!(fs::read(&path).unwrap(), b"effect");
        }
        // A second write would clobber this value, even if the original bytes were identical.
        fs::write(&path, b"sentinel").unwrap();
        let mut gw = open(&dir);
        assert_eq!(
            gw.store().load_log_records().unwrap().len(),
            count,
            "{stop}"
        );
        let parsed = ActionSubmission::decode_exact(&sub).unwrap();
        let owners = ownership::for_hops(gw.store.conn_mut(), parsed.chain().hops()).unwrap();
        assert_eq!(owners.is_empty(), count == 0, "{stop}");
        let active = gw.store().incomplete_attempts().unwrap();
        match recovered {
            (1, 0) => assert!(matches!(
                active.as_slice(),
                [IncompleteAttempt {
                    phase: AttemptPhase::Pending,
                    ..
                }]
            )),
            (0, 1) => assert!(
                matches!(active.as_slice(),[IncompleteAttempt{phase:AttemptPhase::Claimed{executor,started_at},..}] if executor.as_str()=="local" && *started_at>0)
            ),
            _ => assert!(active.is_empty()),
        }
        assert_eq!(gw.recover_incomplete().unwrap(), recovered, "{stop}");
        assert_eq!(gw.recover_incomplete().unwrap(), (0, 0));
        gw.finalize_checkpoint_or_halt().unwrap();
        let retry = gw.submit_action(&sub).unwrap();
        assert_eq!(retry.replayed, count != 0);
        let expected = match recovered {
            (1, 0) => ExecOutcome::NotExecuted,
            (0, 1) => ExecOutcome::Unknown,
            _ => ExecOutcome::Succeeded,
        };
        assert_eq!(retry.outcome, Some(expected), "{stop}");
        assert_eq!(
            fs::read(&path).unwrap(),
            if count == 0 {
                b"effect".as_slice()
            } else {
                b"sentinel".as_slice()
            },
            "{stop}"
        );
        let rev = gw
            .submit_revoke(&fs::read(dir.join("revoke")).unwrap())
            .unwrap();
        assert_eq!(rev.replayed, count >= 4);
        let (index, hash) = gw.append_checkpoint().unwrap();
        let (log, side) = (dir.join("log"), dir.join("side"));
        gw.export_bundle(&log, &side).unwrap();
        let records = gw.store().load_log_records().unwrap();
        assert_eq!(
            fs::read_to_string(log).unwrap().lines().count(),
            records.len()
        );
        assert_eq!(
            fs::read(side).unwrap(),
            gw.store().load_sidecar_bytes().unwrap()
        );
        let report = verify_log_from_genesis(
            &records,
            &deployment(),
            &[(1, epoch)].into(),
            &VerifyOptions {
                effective_intervals: Some(gw.store().epoch_intervals().unwrap()),
                expected_checkpoint_index: Some(index),
                expected_checkpoint_hash: Some(hash),
                require_final_anchor: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!((report.not_executed_count, report.unknown_count), recovered);
        assert_eq!(report.allowed_count, 1);
        assert_eq!(report.revoked_count, 1);
        assert_eq!(report.succeeded_count, 1 - recovered.0 - recovered.1);
        assert!(report.pending_auth_ids.is_empty());
        drop(gw);
        fs::remove_dir_all(dir).unwrap();
    }
}

pub(super) fn private_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cg-{}",
        capgate_protocol::to_hex(random_object_id().unwrap().as_bytes())
    ));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
}

#[test]
fn grant_expires_between_authorization_and_claim() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap();
    let dir = private_dir();
    let (epoch, sub) = setup(&dir, 10);
    let mut gw = open(&dir);
    let (receipt, decision, replayed) = gw.authorize_action_tx(&sub).unwrap();
    assert_eq!(decision.decision, DecisionKind::Allow);
    assert!(!replayed);
    let parsed = ParsedAction::parse(&sub).unwrap();
    // Move only the test clock to the exclusive expiry, within allowed skew.
    gw.clock = AnchoredClock::fixed_for_test(parsed.submission.chain().hops()[0].body().exp);
    assert!(gw.claim_dispatch_tx(receipt, &parsed).unwrap().is_none());
    assert!(!dir.join("ws/output").exists());
    assert!(!gw.store().has_incomplete_attempts().unwrap());
    let report = verify_log_from_genesis(
        &gw.store().load_log_records().unwrap(),
        &deployment(),
        &[(1, epoch)].into(),
        &VerifyOptions {
            effective_intervals: Some(gw.store().epoch_intervals().unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        (
            report.allowed_count,
            report.not_executed_count,
            report.succeeded_count
        ),
        (1, 1, 0)
    );
    drop(gw);
    // The real wall reading cannot reopen a store with a later high-water mark.
    let store = StateStore::open_existing(&dir.join("db"), &deployment()).unwrap();
    assert!(matches!(
        AnchoredClock::from_system_checked(store.clock_high_water().unwrap()),
        Err(RuntimeError::Clock(_))
    ));
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_attempt_shapes_stop_recovery_before_it_appends_evidence() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap();
    let dir = private_dir();
    let (_, bytes) = setup(&dir, 300);
    let mut gw = open(&dir);
    gw.authorize_action_tx(&bytes).unwrap();
    for (status, executor, started) in [
        ("PENDING", Some("local"), None),
        ("PENDING", None, Some(1)),
        ("CLAIMED", None, Some(1)),
        ("CLAIMED", Some("local"), None),
        ("CLAIMED", Some("local"), Some(-1)),
        ("CLAIMED", Some("Invalid"), Some(1)),
    ] {
        gw.store
            .conn_mut()
            .execute(
                "UPDATE attempts SET status=?1, executor_id=?2, started_at=?3",
                params![status, executor, started],
            )
            .unwrap();
        assert!(gw.store().list_incomplete_attempts().is_err());
        assert!(gw.recover_incomplete().is_err());
        assert_eq!(gw.store().load_log_records().unwrap().len(), 1);
        assert!(!dir.join("ws/output").exists());
    }
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn upgrade_indexes_pending_attempts_before_admission() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap();
    let dir = private_dir();
    let (_, bytes) = setup(&dir, 300);
    let mut gw = open(&dir);
    gw.authorize_action_tx(&bytes).unwrap();
    gw.store
        .conn_mut()
        .execute_batch("DROP INDEX IF EXISTS capgate_incomplete_attempts")
        .unwrap();
    drop(gw);

    let mut gw = open(&dir);
    assert!(gw.store().has_incomplete_attempts().unwrap());
    assert!(gw.submit_action(&bytes).is_err());
    let count: i64 = gw
        .store
        .conn_mut()
        .query_row(
            "SELECT COUNT(*) FROM attempts INDEXED BY capgate_incomplete_attempts
         WHERE status IN ('PENDING','CLAIMED')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(gw.recover_incomplete().unwrap(), (1, 0));
    assert!(!gw.store().has_incomplete_attempts().unwrap());
    assert!(!dir.join("ws/output").exists());
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checkpoint_debt_failure_keeps_both_causes() {
    let _guard = SPAWN_OR_REOPEN.lock().unwrap();
    let dir = private_dir();
    let (_, sub) = setup(&dir, 300);
    let mut gw = open(&dir);
    gw.submit_action(&sub).unwrap();
    gw.store
        .conn_mut()
        .execute_batch("DROP TABLE checkpoint_debt")
        .unwrap();
    gw.clock = AnchoredClock::fixed_for_test(0);
    let err = gw.finalize_checkpoint_or_halt().unwrap_err();
    assert!(std::error::Error::source(&err).is_some());
    let RuntimeError::CheckpointDebt { source, debt } = err else {
        panic!("{err:?}")
    };
    assert_eq!(source.code(), ErrorCode::Clock);
    assert_eq!(debt.code(), ErrorCode::State);
    drop(gw);
    fs::remove_dir_all(dir).unwrap();
}
