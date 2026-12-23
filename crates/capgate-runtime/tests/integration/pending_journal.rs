//! Pending observation journal permissions, hash-chain truncation, duplicate skipping,
//! empty-session closing, and mismatched-anchor preservation tests (`Spec 0038 §3.5`).

use super::*;
use capgate_crypto::{EpochInterval, compute_output_digest};
use capgate_protocol::{
    ExecOutcome, ObservationOpening, ObservationPolicy, ObservationRelease, ObservationRequest,
    ObservationResult, SCHEMA_VERSION_V2, SCHEMA_VERSION_V3, TypedToolCall, Writer,
};
use capgate_runtime::in_process::InProcessPort;
use capgate_runtime::pending_journal::{
    PendingJournalEntry, PendingJournalHeader, PendingJournalWriter, parse_pending_journal,
    pending_observations_dir,
};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

struct JournalDirGuard(std::path::PathBuf);
impl JournalDirGuard {
    fn new(prefix: &str) -> Self {
        Self(temp_dir(prefix))
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for JournalDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct FastRecoveryHarness {
    _dir: JournalDirGuard,
    db: std::path::PathBuf,
    dep: Deployment,
    gw_suite: SuiteId,
    leaf: KeyPair,
    chain: DelegationChain,
    epoch: ValidatedEpoch,
    now: u64,
    shared: Arc<Mutex<Gateway>>,
}

impl FastRecoveryHarness {
    fn new() -> Self {
        let dir = JournalDirGuard::new("obs-rec");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/a.rs"), b"alpha").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let dep = Deployment {
            audience: CanonicalName::parse("obs-rec-test").unwrap(),
            workspace: ObjectId::from_bytes([0x71; 16]).unwrap(),
        };
        let epoch = make_fast_epoch(&dep, &root, &gw_kp, now);
        let db = dir.path().join("gw.sqlite");
        let store = StateStore::provision_with_root(&db, &epoch, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "rec-exec").unwrap();
        let gw_suite = gw_kp.suite();
        let gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp,
            exec,
            AnchoredClock::fixed_for_test(now),
        )
        .unwrap();
        let chain = mint_chain(&root, &leaf, &dep, now);
        Self {
            _dir: dir,
            db,
            dep,
            gw_suite,
            leaf,
            chain,
            epoch,
            now,
            shared: Arc::new(Mutex::new(gw)),
        }
    }

    fn open_marker(&self) -> (u64, [u8; 64], u64) {
        let port = InProcessPort::open(
            Arc::clone(&self.shared),
            None,
            &self.leaf,
            &self.chain,
            None,
        )
        .unwrap();
        port.open_fast_observation_marker(&self.leaf, &self.chain)
            .unwrap()
    }

    fn make_entry(&self, seq: u64, path: &str, out: &[u8]) -> PendingJournalEntry {
        let call = TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
            None,
        )
        .unwrap();
        let salt_a = [(seq as u8).max(1); 32];
        let salt_b = [seq.wrapping_add(50) as u8 | 1; 32];
        let req = ObservationRequest::new(salt_a, self.now, call).unwrap();
        let dig = compute_output_digest(self.gw_suite, out).into_bytes();
        let res = ObservationResult::new(salt_b, self.now, ExecOutcome::Succeeded, dig).unwrap();
        PendingJournalEntry::new(seq, ObservationOpening::new(req, res)).unwrap()
    }

    fn header(&self, idx: u64, hash: [u8; 64], first_seq: u64) -> PendingJournalHeader {
        PendingJournalHeader::new(
            idx,
            hash,
            self.chain.raw().to_vec(),
            self.leaf.kid(),
            first_seq,
        )
        .unwrap()
    }

    fn verify_log(&self) -> capgate_crypto::AuditVerificationReport {
        let records = self
            .shared
            .lock()
            .unwrap()
            .store()
            .load_log_records()
            .unwrap();
        let mut history = BTreeMap::new();
        history.insert(1, self.epoch.clone());
        let opts = VerifyOptions {
            effective_intervals: Some(vec![EpochInterval {
                epoch: 1,
                policy_digest: *self.epoch.policy_digest().as_bytes(),
                valid_from: self.now - 3600,
                valid_until: self.now + 86_400,
            }]),
            ..Default::default()
        };
        verify_log_from_genesis(&records, &self.dep, &history, &opts).unwrap()
    }
}

fn make_fast_epoch(dep: &Deployment, root: &KeyPair, gw: &KeyPair, now: u64) -> ValidatedEpoch {
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let profile = ProfileId::Ed25519Compat;
    let policy = PolicyRecord {
        deployment: dep.clone(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION_V3,
        trust_digest: trust_digest(profile.commitment_suite(), &trust),
        observation: Some(ObservationPolicy::default_filesystem(
            ObservationRelease::Fast,
        )),
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}

fn mint_chain(root: &KeyPair, leaf: &KeyPair, dep: &Deployment, now: u64) -> DelegationChain {
    let hop = HopBody {
        chain_id: ObjectId::from_bytes([0x72; 16]).unwrap(),
        index: 0,
        revocation_id: ObjectId::from_bytes([0x73; 16]).unwrap(),
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: leaf.public_key(),
        deployment: dep.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        mask: 0x03,
        can_delegate: false,
        not_before: now - 60,
        exp: now + 3600,
        previous: [0; 64],
    };
    let body = hop.to_bytes();
    let sig = root.sign_domain(DomainId::RootGrant, &body).unwrap();
    let mut w = Writer::new();
    w.write_u16(capgate_protocol::PROTOCOL_VERSION);
    w.write_u8(1);
    w.write_blob(&body);
    w.write_bytes(&sig);
    DelegationChain::decode_exact(&w.into_bytes()).unwrap()
}

#[test]
fn pending_journal_enforces_owner_only_permissions_and_recovers_torn_tail() {
    let fx = FastRecoveryHarness::new();
    let (idx, hash, first_seq) = fx.open_marker();
    let dir = pending_observations_dir(&fx.db);
    let hdr = fx.header(idx, hash, first_seq);
    let mut writer = PendingJournalWriter::create(&dir, "batch1.obs.journal", &hdr).unwrap();
    writer
        .append(&fx.make_entry(1, "src/a.rs", b"alpha"))
        .unwrap();
    writer
        .append(&fx.make_entry(2, "src/b.rs", b"beta"))
        .unwrap();
    let jpath = writer.path().to_path_buf();
    drop(writer);
    #[cfg(unix)]
    assert_owner_only_modes(&dir, &jpath);

    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&jpath)
        .unwrap();
    f.write_all(b"E deadbeef truncated_without_newline")
        .unwrap();
    drop(f);
    let parsed = parse_pending_journal(&jpath).unwrap().unwrap();
    assert_eq!(
        (parsed.entries.len(), parsed.dropped_trailing_data),
        (2, true)
    );

    let rec = fx
        .shared
        .lock()
        .unwrap()
        .recover_pending_observations()
        .unwrap();
    assert_eq!((rec.recovered_batches, rec.recovered_entries), (1, 2));
    assert!(rec.mismatched_journals.is_empty() && !jpath.exists());
    let rep = fx.verify_log();
    assert_eq!(
        (
            rep.recovered_observations,
            rep.unclosed_observation_sessions
        ),
        (2, 1)
    );
}

#[cfg(unix)]
fn assert_owner_only_modes(dir: &std::path::Path, file: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn recovery_closes_empty_unclosed_session_when_journal_was_lost() {
    let fx = FastRecoveryHarness::new();
    let _ = fx.open_marker();
    // Simulate power loss wiping unsynced journal file: no file exists on disk.
    let rec = fx
        .shared
        .lock()
        .unwrap()
        .recover_pending_observations()
        .unwrap();
    assert_eq!(
        (
            rec.recovered_batches,
            rec.recovered_entries,
            rec.closed_empty_sessions
        ),
        (1, 0, 1)
    );
    let rep = fx.verify_log();
    assert_eq!(
        (
            rep.recovered_observations,
            rep.unclosed_observation_sessions
        ),
        (0, 1)
    );
}

#[test]
fn recovery_preserves_mismatched_anchor_journal_without_importing_entries() {
    let fx = FastRecoveryHarness::new();
    let (idx, mut bad_hash, first_seq) = fx.open_marker();
    bad_hash[0] ^= 0xff;
    let dir = pending_observations_dir(&fx.db);
    let hdr = fx.header(idx, bad_hash, first_seq);
    let mut writer = PendingJournalWriter::create(&dir, "foreign.obs.journal", &hdr).unwrap();
    writer
        .append(&fx.make_entry(1, "src/a.rs", b"alpha"))
        .unwrap();
    let jpath = writer.path().to_path_buf();
    drop(writer);

    let rec = fx
        .shared
        .lock()
        .unwrap()
        .recover_pending_observations()
        .unwrap();
    assert_eq!(rec.recovered_entries, 0);
    assert_eq!(rec.mismatched_journals.len(), 1);
    assert_eq!(
        rec.mismatched_journals[0].canonicalize().unwrap(),
        jpath.canonicalize().unwrap()
    );
    assert_eq!(rec.closed_empty_sessions, 1);
    assert!(
        jpath.exists(),
        "mismatched journal must be preserved intact for inspection"
    );
    let rep = fx.verify_log();
    assert_eq!(
        (
            rep.recovered_observations,
            rep.unclosed_observation_sessions
        ),
        (0, 1)
    );
}

#[test]
fn recovery_skips_entries_already_saved_and_truncates_mid_chain_corruption() {
    let fx = FastRecoveryHarness::new();
    let (idx, hash, first_seq) = fx.open_marker();
    let dir = pending_observations_dir(&fx.db);
    let hdr = fx.header(idx, hash, first_seq);
    let mut w = PendingJournalWriter::create(&dir, "corrupt.obs.journal", &hdr).unwrap();
    w.append(&fx.make_entry(1, "src/a.rs", b"one")).unwrap();
    w.append(&fx.make_entry(2, "src/b.rs", b"two")).unwrap();
    let jpath = w.path().to_path_buf();
    drop(w);

    // Corrupt line 2's chain hash while appending a valid-looking line 3 after it.
    let raw = std::fs::read_to_string(&jpath).unwrap();
    let mut lines: Vec<String> = raw.lines().map(str::to_owned).collect();
    let last = lines[2].pop().unwrap();
    lines[2].push(if last == '0' { '1' } else { '0' });
    std::fs::write(&jpath, format!("{}\n", lines.join("\n"))).unwrap();

    let rec = fx
        .shared
        .lock()
        .unwrap()
        .recover_pending_observations()
        .unwrap();
    assert_eq!(
        rec.recovered_entries, 1,
        "only unbroken prefix before corrupt line survives"
    );
    let rep = fx.verify_log();
    assert_eq!(
        (
            rep.recovered_observations,
            rep.unclosed_observation_sessions
        ),
        (1, 1)
    );

    // Re-planting the same journal after recovery skips already-saved seq 1 and cleans up.
    let mut w2 = PendingJournalWriter::create(&dir, "dup.obs.journal", &hdr).unwrap();
    w2.append(&fx.make_entry(1, "src/a.rs", b"one")).unwrap();
    let dup_path = w2.path().to_path_buf();
    drop(w2);
    let rec2 = fx
        .shared
        .lock()
        .unwrap()
        .recover_pending_observations()
        .unwrap();
    assert_eq!(rec2.skipped_duplicate_entries, 1);
    assert_eq!(rec2.recovered_entries, 0);
    assert!(!dup_path.exists());
}
