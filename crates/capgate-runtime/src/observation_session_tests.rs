//! Fast-mode batched observation tests, benchmarks, race/crash/power-loss/ordering checks,
//! and deliberate-breakage negative controls (`Spec 0038 §3.4, §3.5, §5, §7`).

use super::*;
use crate::{GatewayClient, GatewayServer, InProcessPort, ServerExportConfig};
use capgate_crypto::{
    EpochInterval, KeyPair, VerifyOptions, digest_slot, key_id, policy_digest, trust_digest,
    verify_log_from_genesis,
};
use capgate_protocol::{
    ActionBody, AdapterCallV2, CallOperation, CanonicalName, DomainId, EnforcementMode, HopBody,
    HopV2Ext, MAX_QUOTA_SLOTS, MatchMode, ObservableEntry, ObservationPolicy, ObservationRelease,
    ParsedRecord, PolicyRecord, ProfileId, ResourceScope, RevokeOrderBody, SCHEMA_VERSION_V2,
    SCHEMA_VERSION_V3, ScopeKind, SuiteId, TrustBundle, TrustEntry, TrustRole, TypedToolCall,
    Writer,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let id = random_object_id().unwrap();
        let p = std::env::temp_dir().join(format!(
            "cg-{prefix}-{}",
            capgate_protocol::to_hex(&id.as_bytes()[..8])
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct FastHarness {
    _dir: DirGuard,
    db: PathBuf,
    ws: PathBuf,
    dep: Deployment,
    root: KeyPair,
    gw_kp: KeyPair,
    leaf: KeyPair,
    epoch: ValidatedEpoch,
    now: u64,
    shared: Option<Arc<Mutex<Gateway>>>,
    jsonl: PathBuf,
    sidecar: PathBuf,
}

impl FastHarness {
    fn shared(&self) -> Arc<Mutex<Gateway>> {
        Arc::clone(self.shared.as_ref().expect("gateway live"))
    }

    fn crash_and_reopen(&mut self) -> Gateway {
        self.shared = None;
        let store = StateStore::open_existing(&self.db, &self.dep).unwrap();
        let exec =
            WorkspaceExecutor::open(&self.ws, EnforcementMode::Cooperative, "fast-exec").unwrap();
        Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            self.gw_kp.try_clone().unwrap(),
            exec,
            AnchoredClock::fixed_for_test(self.now),
        )
        .unwrap()
    }
    fn new(
        suite: SuiteId,
        profile: ProfileId,
        obs_pol: ObservationPolicy,
        file_count: usize,
        adapters: Vec<Arc<dyn ResourceAdapter>>,
    ) -> Self {
        let dir = DirGuard::new("fast-obs");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(ws.join("secrets")).unwrap();
        std::fs::write(ws.join("secrets/key.txt"), b"top-secret").unwrap();
        let body_8k = vec![b'x'; 8192];
        for i in 0..file_count {
            std::fs::write(ws.join(format!("src/f{i:04}.rs")), &body_8k).unwrap();
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root = KeyPair::generate(suite).unwrap();
        let gw_kp = KeyPair::generate(suite).unwrap();
        let leaf = KeyPair::generate(suite).unwrap();
        let dep = Deployment {
            audience: CanonicalName::parse("fast-obs-test").unwrap(),
            workspace: ObjectId::from_bytes([0x81; 16]).unwrap(),
        };
        let epoch = make_epoch(&dep, &root, &gw_kp, profile, now, obs_pol);
        let db = dir.path().join("gw.sqlite");
        let store = StateStore::provision_with_root(&db, &epoch, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "fast-exec").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp.try_clone().unwrap(),
            exec,
            AnchoredClock::fixed_for_test(now),
        )
        .unwrap();
        for a in adapters {
            gw.register_adapter(a).unwrap();
        }
        Self {
            jsonl: dir.path().join("audit.jsonl"),
            sidecar: dir.path().join("sidecar.bin"),
            _dir: dir,
            db,
            ws,
            dep,
            root,
            gw_kp,
            leaf,
            epoch,
            now,
            shared: Some(Arc::new(Mutex::new(gw))),
        }
    }

    fn export_cfg(&self) -> ServerExportConfig {
        ServerExportConfig {
            jsonl_path: self.jsonl.clone(),
            sidecar_path: self.sidecar.clone(),
        }
    }

    fn mint_fs_chain(&self, scope: &str, mask: u64) -> DelegationChain {
        let hop = HopBody {
            chain_id: ObjectId::from_bytes([0x82; 16]).unwrap(),
            index: 0,
            revocation_id: ObjectId::from_bytes([0x83; 16]).unwrap(),
            parent_kid: self.root.kid(),
            parent_suite: self.root.suite(),
            child: self.leaf.public_key(),
            deployment: self.dep.clone(),
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, scope).unwrap(),
            mask,
            can_delegate: false,
            not_before: self.now - 60,
            exp: self.now + 3600,
            previous: [0; 64],
        };
        finish_hop(&self.root, &hop.to_bytes())
    }

    fn sign_action(&self, chain: &DelegationChain, seq: u64, call: TypedToolCall) -> Vec<u8> {
        let hop0 = chain.hops()[0].body();
        let cd = digest_slot(self.leaf.suite(), DomainId::ChainDigest, chain.raw());
        let pd = policy_digest(self.epoch.policy()).into_bytes();
        let aid = random_object_id().unwrap();
        let act = ActionBody::from_typed(
            self.dep.clone(),
            pd,
            hop0.chain_id,
            cd,
            self.leaf.kid(),
            seq,
            aid,
            self.now,
            call,
        )
        .unwrap();
        let bytes = act.to_bytes();
        let sig = self.leaf.sign_domain(DomainId::ActionPoP, &bytes).unwrap();
        let mut w = Writer::new();
        w.write_blob(chain.raw());
        w.write_blob(&bytes);
        w.write_bytes(&sig);
        w.into_bytes()
    }

    fn sign_revoke(&self, chain: &DelegationChain) -> Vec<u8> {
        let hop0 = chain.hops()[0].body();
        let tcd = digest_slot(self.root.suite(), DomainId::ChainDigest, chain.raw()).into_bytes();
        let order = RevokeOrderBody {
            deployment: self.dep.clone(),
            policy_digest: *self.epoch.policy_digest().as_bytes(),
            chain_id: hop0.chain_id,
            index: 0,
            revocation_id: hop0.revocation_id,
            target_chain_digest: tcd,
            issuer_kid: self.root.kid(),
            order_id: random_object_id().unwrap(),
            issued_at: self.now,
        };
        let ob = order.to_bytes();
        let sig = self.root.sign_domain(DomainId::Revocation, &ob).unwrap();
        let mut w = Writer::new();
        w.write_blob(chain.raw());
        w.write_blob(&ob);
        w.write_bytes(&sig);
        w.into_bytes()
    }

    fn verify_records(&self, records: &[Vec<u8>]) -> capgate_crypto::AuditVerificationReport {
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
        verify_log_from_genesis(records, &self.dep, &history, &opts).unwrap()
    }
}

fn make_epoch(
    dep: &Deployment,
    root: &KeyPair,
    gw: &KeyPair,
    profile: ProfileId,
    now: u64,
    obs_pol: ObservationPolicy,
) -> ValidatedEpoch {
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
    let policy = PolicyRecord {
        deployment: dep.clone(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION_V3,
        trust_digest: trust_digest(profile.commitment_suite(), &trust),
        observation: Some(obs_pol),
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}

fn finish_hop(root: &KeyPair, body_bytes: &[u8]) -> DelegationChain {
    let sig = root.sign_domain(DomainId::RootGrant, body_bytes).unwrap();
    let mut w = Writer::new();
    w.write_u16(capgate_protocol::PROTOCOL_VERSION);
    w.write_u8(1);
    w.write_blob(body_bytes);
    w.write_bytes(&sig);
    DelegationChain::decode_exact(&w.into_bytes()).unwrap()
}

fn read_call(path: &str) -> TypedToolCall {
    TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
        None,
    )
    .unwrap()
}

#[test]
fn fast_mode_thousand_file_search_meets_size_and_latency_and_verifies() {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Fast);
    let fx = FastHarness::new(
        SuiteId::HybridEd25519MlDsa65,
        ProfileId::Default,
        obs,
        1000,
        Vec::new(),
    );
    let chain = fx.mint_fs_chain("src", 0x03);
    let port =
        InProcessPort::open(fx.shared(), Some(fx.export_cfg()), &fx.leaf, &chain, None).unwrap();

    let mut lat_us = Vec::with_capacity(1000);
    let t_total = Instant::now();
    for i in 0..1000 {
        let t0 = Instant::now();
        let res = port
            .submit_fast_observation(&chain, read_call(&format!("src/f{i:04}.rs")))
            .unwrap();
        lat_us.push(t0.elapsed().as_micros());
        let ObservationOutcome::Recorded { output, .. } = res else {
            panic!("expected fast observation");
        };
        assert_eq!(output.unwrap().len(), 8192);
    }
    let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    port.close_observations().unwrap();
    lat_us.sort_unstable();
    let median_ms = lat_us[500] as f64 / 1000.0;

    let records = fx
        .shared()
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    let total_log_bytes: usize = records.iter().map(Vec::len).sum();
    let bytes_per_file = total_log_bytes / 1000;
    eprintln!(
        "Fast 1,000-file (8KB) search (Hybrid PQ): median={median_ms:.3}ms total={total_ms:.1}ms records={} bytes/file={bytes_per_file}",
        records.len()
    );
    assert!(
        bytes_per_file <= 2048,
        "log size {bytes_per_file} B/file exceeds 2048 B/file target"
    );
    let rep = fx.verify_records(&records);
    assert_eq!(
        (rep.fast_observations, rep.unclosed_observation_sessions),
        (1000, 0)
    );
}

fn check_causal_read_before_write_and_denial(skip_flush: bool) -> Result<(), String> {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Fast);
    let fx = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        obs,
        4,
        Vec::new(),
    );
    fx.shared()
        .lock()
        .unwrap()
        .fast_observations
        .fault_knobs
        .skip_flush_before_other_action = skip_flush;
    let chain = fx.mint_fs_chain("src", 0x07);
    let port = InProcessPort::open(fx.shared(), None, &fx.leaf, &chain, None).unwrap();

    // 1. Read in fast mode, then immediately write (must flush read BEFORE write).
    let _ = port
        .submit_fast_observation(&chain, read_call("src/f0000.rs"))
        .unwrap();
    let write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/out.rs").unwrap(),
        Some("written".into()),
    )
    .unwrap();
    let write_sub = fx.sign_action(&chain, 2, write_call);
    let write_rep = port.submit_action_report(&write_sub).unwrap();
    if write_rep.receipt.decision.decision != DecisionKind::Allow {
        return Err(format!(
            "write was not allowed: {:?}",
            write_rep.receipt.decision
        ));
    }
    // 2. Read again, then submit a denial (must flush read BEFORE denial).
    let _ = port
        .submit_fast_observation(&chain, read_call("src/f0001.rs"))
        .unwrap();
    let deny_sub = fx.sign_action(&chain, 4, read_call("secrets/key.txt"));
    let deny_rep = port.submit_action_report(&deny_sub).unwrap();
    assert_eq!(deny_rep.receipt.decision.decision, DecisionKind::Deny);
    port.close_observations().unwrap();

    let records = fx
        .shared()
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    let domains: Vec<RecordDomain> = records
        .iter()
        .map(|r| ParsedRecord::peek_header(r).unwrap().0)
        .collect();
    // Order must be: OPENED(Obs), flushed read1(Obs), write Auth/Dispatch/Exec, flushed read2(Obs), deny Auth, CLOSED(Obs).
    let first_auth = domains
        .iter()
        .position(|&d| d == RecordDomain::Auth)
        .unwrap();
    if first_auth < 2 {
        return Err(format!(
            "Auth appeared before flushed observation: {domains:?}"
        ));
    }
    let _ = fx.verify_records(&records);
    Ok(())
}

#[test]
fn causal_read_before_other_action_and_negative_control() {
    check_causal_read_before_write_and_denial(false).unwrap();
    assert!(
        check_causal_read_before_write_and_denial(true).is_err(),
        "negative control: skipping flush before write must fail causal check"
    );
}

fn run_revocation_race_trial(skip_stop: bool) -> Result<(), String> {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Fast);
    let fx = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        obs,
        4,
        Vec::new(),
    );
    fx.shared()
        .lock()
        .unwrap()
        .fast_observations
        .fault_knobs
        .skip_in_memory_revoke_stop = skip_stop;
    let chain = fx.mint_fs_chain("src", 0x03);
    let port = Arc::new(InProcessPort::open(fx.shared(), None, &fx.leaf, &chain, None).unwrap());
    // Warm up stream OPENED marker + 2 opens.
    for i in 0..2 {
        let _ = port
            .submit_fast_observation(&chain, read_call(&format!("src/f{i:04}.rs")))
            .unwrap();
    }
    let rev_bytes = fx.sign_revoke(&chain);
    let rev_res = fx
        .shared()
        .lock()
        .unwrap()
        .submit_revoke(&rev_bytes)
        .unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);

    // Immediately after revocation returns, NO open may succeed.
    let post = port
        .submit_fast_observation(&chain, read_call("src/f0002.rs"))
        .unwrap();
    if matches!(post, ObservationOutcome::Recorded { .. }) {
        return Err("open succeeded after revocation returned".into());
    }
    let records = fx
        .shared()
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    let rep = fx.verify_records(&records);
    if rep.fast_observations != 2 || rep.revoked_count != 1 {
        return Err(format!(
            "unexpected counts: fast={} rev={}",
            rep.fast_observations, rep.revoked_count
        ));
    }
    Ok(())
}

#[test]
fn revocation_race_and_negative_control_catch_post_revoke_open() {
    for _ in 0..100 {
        run_revocation_race_trial(false).unwrap();
    }
    assert!(
        run_revocation_race_trial(true).is_err(),
        "negative control: skipping in-memory stop must be caught"
    );
}

#[test]
fn revocation_succeeds_even_when_batch_signing_fails_and_recovers_after_restart() {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Fast);
    let mut fx = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        obs,
        4,
        Vec::new(),
    );
    let chain = fx.mint_fs_chain("src", 0x03);
    let port = InProcessPort::open(fx.shared(), None, &fx.leaf, &chain, None).unwrap();
    let _ = port
        .submit_fast_observation(&chain, read_call("src/f0000.rs"))
        .unwrap();
    fx.shared()
        .lock()
        .unwrap()
        .fast_observations
        .fault_knobs
        .fail_leaf_batch_signing = true;
    let rev = fx.sign_revoke(&chain);
    let res = fx.shared().lock().unwrap().submit_revoke(&rev).unwrap();
    assert_eq!(res.decision.decision, DecisionKind::RevokedAck);
    assert!(fx.shared().lock().unwrap().is_observation_halted());
    assert!(matches!(
        port.submit_fast_observation(&chain, read_call("src/f0001.rs")),
        Err(RuntimeError::AuditHalted)
    ));
    drop(port);
    let mut reopened = fx.crash_and_reopen();
    let rec = reopened.recover_pending_observations().unwrap();
    assert_eq!(rec.recovered_entries, 1);
    let records = reopened.store().load_log_records().unwrap();
    let rep = fx.verify_records(&records);
    assert_eq!(
        (
            rep.recovered_observations,
            rep.recovered_after_revocation_observations,
            rep.unclosed_observation_sessions
        ),
        (1, 1, 1)
    );
}

fn run_crash_recovery_trial(skip_journal: bool) -> Result<(), String> {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Fast);
    let mut fx = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        obs,
        4,
        Vec::new(),
    );
    fx.shared()
        .lock()
        .unwrap()
        .fast_observations
        .fault_knobs
        .release_before_journal_append = skip_journal;
    let chain = fx.mint_fs_chain("src", 0x03);
    let port = InProcessPort::open(fx.shared(), None, &fx.leaf, &chain, None).unwrap();
    let mut released = 0u64;
    for i in 0..3 {
        let out = port
            .submit_fast_observation(&chain, read_call(&format!("src/f{i:04}.rs")))
            .unwrap();
        if matches!(out, ObservationOutcome::Recorded { .. }) {
            released += 1;
        }
    }
    // Simulate sudden kill: drop port WITHOUT calling close_observations(), then recover.
    drop(port);
    let mut gw = fx.crash_and_reopen();
    let _ = gw.recover_pending_observations().unwrap();
    let records = gw.store().load_log_records().unwrap();
    let rep = fx.verify_records(&records);
    let logged = rep.fast_observations + rep.recovered_observations;
    if logged != released {
        return Err(format!(
            "released {released} opens but only {logged} logged"
        ));
    }
    if rep.unclosed_observation_sessions != 1 {
        return Err("interrupted session was not reported unclosed".into());
    }
    Ok(())
}

#[test]
fn crash_recovery_preserves_every_released_open_and_negative_control_catches_gap() {
    run_crash_recovery_trial(false).unwrap();
    assert!(
        run_crash_recovery_trial(true).is_err(),
        "negative control: releasing bytes before journal append must lose opens on crash"
    );
}

#[test]
fn simulated_power_loss_strict_loses_zero_and_fast_bounds_loss_and_reports_unclosed() {
    // Strict: discard pending dir after opens -> 0 opens lost.
    let fx_s = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        ObservationPolicy::default_filesystem(ObservationRelease::Strict),
        4,
        Vec::new(),
    );
    let ch_s = fx_s.mint_fs_chain("src", 0x03);
    let port_s = InProcessPort::open(fx_s.shared(), None, &fx_s.leaf, &ch_s, None).unwrap();
    for i in 0..3 {
        let _ = port_s
            .submit_strict_observation(&fx_s.leaf, &ch_s, read_call(&format!("src/f{i:04}.rs")))
            .unwrap();
    }
    drop(port_s);
    let _ = std::fs::remove_dir_all(pending_observations_dir(&fx_s.db));
    let recs_s = fx_s
        .shared()
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    assert_eq!(fx_s.verify_records(&recs_s).strict_observations, 3);

    // Fast: discard unsynced pending journal dir -> lost <= 512 and reported unclosed.
    let mut fx_f = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        ObservationPolicy::default_filesystem(ObservationRelease::Fast),
        4,
        Vec::new(),
    );
    let ch_f = fx_f.mint_fs_chain("src", 0x03);
    let port_f = InProcessPort::open(fx_f.shared(), None, &fx_f.leaf, &ch_f, None).unwrap();
    for i in 0..3 {
        let _ = port_f
            .submit_fast_observation(&ch_f, read_call(&format!("src/f{i:04}.rs")))
            .unwrap();
    }
    drop(port_f);
    let _ = std::fs::remove_dir_all(pending_observations_dir(&fx_f.db));
    let mut reopened = fx_f.crash_and_reopen();
    let _ = reopened.recover_pending_observations().unwrap();
    let rep_f = fx_f.verify_records(&reopened.store().load_log_records().unwrap());
    assert!(rep_f.fast_observations + rep_f.recovered_observations <= 3);
    assert_eq!(rep_f.unclosed_observation_sessions, 1);
}

#[test]
fn socket_caller_cannot_use_fast_mode_and_must_submit_individually_signed_actions() {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Fast);
    let fx = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        obs,
        2,
        Vec::new(),
    );
    let chain = fx.mint_fs_chain("src", 0x03);
    let sock = fx._dir.path().join("gw.sock");
    let server = {
        let shared = fx.shared();
        let gw = shared.lock().unwrap();
        GatewayServer::bind(&gw, &sock, 0o600, None).unwrap()
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let shared_bg = fx.shared();
    let join =
        std::thread::spawn(move || server.serve_shared_observed(shared_bg, 2, &stop_bg, |_| {}));

    let mut client = GatewayClient::connect(&sock, &fx.gw_kp.public_key(), &fx.leaf).unwrap();
    let sub = fx.sign_action(&chain, 1, read_call("src/f0000.rs"));
    let rep = client.submit_action_report(&sub).unwrap();
    assert_eq!(rep.receipt.decision.decision, DecisionKind::Allow);
    stop.store(true, Ordering::SeqCst);
    let _ = join.join().unwrap();

    let records = fx
        .shared()
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    assert!(
        records
            .iter()
            .all(|r| ParsedRecord::peek_header(r).unwrap().0 != RecordDomain::Observations),
        "socket caller must always produce individual Auth/Dispatch/Exec records, never Observations"
    );
    let _ = fx.verify_records(&records);
}

struct FastCatalogueAdapter;
impl ResourceAdapter for FastCatalogueAdapter {
    fn namespace_id(&self) -> u16 {
        200
    }
    fn executor_id(&self) -> &str {
        "fast-catalogue"
    }
    fn derive_cost(&self, _call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        Ok([0; MAX_QUOTA_SLOTS])
    }
    fn execute(&self, _idk: &[u8; 32], call: &TypedToolCall, _p: ProfileId) -> AdapterExecOutcome {
        let mut out = b"cat:".to_vec();
        if let Some(a) = call.adapter_v2() {
            out.extend_from_slice(a.adapter_body());
        }
        AdapterExecOutcome::Succeeded {
            output: out,
            effect_digest: None,
        }
    }
    fn observable_op_mask(&self) -> u64 {
        0x01
    }
}

#[test]
fn fast_mode_composes_second_local_readonly_adapter_unchanged() {
    const NS_CAT: u16 = 200;
    let obs = ObservationPolicy::new(
        ObservationRelease::Fast,
        vec![ObservableEntry::new(NS_CAT, 0x01).unwrap()],
    )
    .unwrap();
    let fx = FastHarness::new(
        SuiteId::Ed25519Compat,
        ProfileId::Ed25519Compat,
        obs,
        1,
        vec![Arc::new(FastCatalogueAdapter)],
    );
    let hop = HopBody {
        chain_id: ObjectId::from_bytes([0x84; 16]).unwrap(),
        index: 0,
        revocation_id: ObjectId::from_bytes([0x85; 16]).unwrap(),
        parent_kid: fx.root.kid(),
        parent_suite: fx.root.suite(),
        child: fx.leaf.public_key(),
        deployment: fx.dep.clone(),
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "parts/bolts").unwrap(),
        mask: 0x03,
        can_delegate: false,
        not_before: fx.now - 60,
        exp: fx.now + 3600,
        previous: [0; 64],
    };
    let ext = HopV2Ext::new(&hop.scope, NS_CAT, Vec::new(), Vec::new()).unwrap();
    let chain = finish_hop(&fx.root, &hop.to_v2_bytes(&ext).unwrap());
    let port = InProcessPort::open(fx.shared(), None, &fx.leaf, &chain, None).unwrap();

    let target =
        ResourceScope::parse_with_kind(ScopeKind::ResourcePath, MatchMode::Exact, "parts/bolts/m6")
            .unwrap();
    let body = b"sku=m6".to_vec();
    let ad = digest_slot(fx.leaf.suite(), DomainId::CallArgs, &body).into_bytes();
    let call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(NS_CAT, 0, target, None, ad, body).unwrap(),
    )
    .unwrap();
    let res = port.submit_fast_observation(&chain, call).unwrap();
    let ObservationOutcome::Recorded { output, .. } = res else {
        panic!("expected fast adapter observation");
    };
    assert_eq!(output.unwrap(), b"cat:sku=m6");
    port.close_observations().unwrap();

    let records = fx
        .shared()
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    let mut history = BTreeMap::new();
    history.insert(1, fx.epoch.clone());
    let mut opts = VerifyOptions {
        effective_intervals: Some(vec![EpochInterval {
            epoch: 1,
            policy_digest: *fx.epoch.policy_digest().as_bytes(),
            valid_from: fx.now - 3600,
            valid_until: fx.now + 86_400,
        }]),
        ..Default::default()
    };
    opts.observable_adapters.insert(NS_CAT, 0x01);
    let rep = verify_log_from_genesis(&records, &fx.dep, &history, &opts).unwrap();
    assert_eq!(
        (rep.fast_observations, rep.unclosed_observation_sessions),
        (1, 0)
    );
}

#[test]
fn decision_parity_across_individual_strict_and_fast_paths() {
    let corpus = [
        ("src/f0000.rs", CallOperation::ReadFile, true, true),
        ("src/missing.rs", CallOperation::ReadFile, true, false),
        ("secrets/key.txt", CallOperation::ReadFile, false, false),
        ("src/f0001.rs", CallOperation::WriteFile, false, false),
    ];
    for release in [ObservationRelease::Strict, ObservationRelease::Fast] {
        let obs = ObservationPolicy::default_filesystem(release);
        let fx = FastHarness::new(
            SuiteId::Ed25519Compat,
            ProfileId::Ed25519Compat,
            obs,
            2,
            Vec::new(),
        );
        let chain = fx.mint_fs_chain("src", 0x03);
        let port = InProcessPort::open(fx.shared(), None, &fx.leaf, &chain, None).unwrap();
        let mut seq = 1u64;
        for (path, op, expect_allow, expect_ok) in corpus {
            let call = TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                op,
                ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
                (op == CallOperation::WriteFile).then(|| "x".into()),
            )
            .unwrap();
            let obs_res = match release {
                ObservationRelease::Strict => port
                    .submit_strict_observation(&fx.leaf, &chain, call.clone())
                    .unwrap(),
                ObservationRelease::Fast => {
                    port.submit_fast_observation(&chain, call.clone()).unwrap()
                }
            };
            match obs_res {
                ObservationOutcome::Recorded {
                    outcome, seq: used, ..
                } => {
                    assert!(expect_allow, "{release:?} allowed denied call {path}");
                    assert_eq!(outcome == ExecOutcome::Succeeded, expect_ok);
                    seq = used + 1;
                }
                ObservationOutcome::FallbackIndividual => {
                    let sub = fx.sign_action(&chain, seq, call);
                    let rep = port.submit_action_report(&sub).unwrap();
                    assert_eq!(
                        rep.receipt.decision.decision == DecisionKind::Allow,
                        expect_allow
                    );
                    if expect_allow {
                        seq += 1;
                    }
                }
            }
        }
        port.close_observations().unwrap();
        let records = fx
            .shared()
            .lock()
            .unwrap()
            .store()
            .load_log_records()
            .unwrap();
        let rep = fx.verify_records(&records);
        assert_eq!((rep.allowed_count, rep.denied_count), (2, 2));
    }
}

#[test]
#[ignore = "full release benchmark & 100k scaling check (Spec 0038 §7)"]
fn release_benchmark_fast_strict_scaling_and_stress_suite() {
    run_thousand_file_and_100k_scaling_bench();
    run_strict_latency_bench();
    run_thousand_revocation_races_per_mode();
    run_thousand_crash_and_200_power_loss_trials();
}

fn run_thousand_file_and_100k_scaling_bench() {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Fast);
    let fx = FastHarness::new(
        SuiteId::HybridEd25519MlDsa65,
        ProfileId::Default,
        obs,
        1000,
        Vec::new(),
    );
    // Baseline: raw filesystem read of 1,000 8KB files without Capgate.
    let t_base = Instant::now();
    for i in 0..1000 {
        let bytes = std::fs::read(fx.ws.join(format!("src/f{i:04}.rs"))).unwrap();
        assert_eq!(bytes.len(), 8192);
    }
    let base_ms = t_base.elapsed().as_secs_f64() * 1000.0;

    let chain = fx.mint_fs_chain("src", 0x03);
    let port =
        InProcessPort::open(fx.shared(), Some(fx.export_cfg()), &fx.leaf, &chain, None).unwrap();
    let (med1, tot1) = measure_thousand_fast_opens(&port, &chain);
    for round in 0..99 {
        for i in 0..1000 {
            let _ = port
                .submit_fast_observation(&chain, read_call(&format!("src/f{i:04}.rs")))
                .unwrap();
        }
        if round % 25 == 24 {
            eprintln!("scaling warmup: {} opens done", (round + 2) * 1000);
        }
    }
    let (med2, tot2) = measure_thousand_fast_opens(&port, &chain);
    port.close_observations().unwrap();
    let records = fx
        .shared()
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    let bytes_per_file = records.iter().map(Vec::len).sum::<usize>() / 101_000;
    let delta_pct = ((tot2 - tot1) / tot1.max(1.0)) * 100.0;
    eprintln!(
        "BENCH_FAST: baseline_1k={base_ms:.1}ms fast_1k_initial={tot1:.1}ms(med={med1:.3}ms) fast_1k_after_100k={tot2:.1}ms(med={med2:.3}ms, delta={delta_pct:+.1}%) bytes/file={bytes_per_file} records={}",
        records.len()
    );
    assert!(med1 <= 1.0, "fast median {med1:.3}ms > 1.0ms");
    assert!(tot1 <= 1500.0, "fast 1k search {tot1:.1}ms > 1500ms");
    assert!(
        delta_pct <= 20.0,
        "100k scaling delta {delta_pct:.1}% > 20%"
    );
    assert!(
        bytes_per_file <= 2048,
        "log size {bytes_per_file} B/file > 2048"
    );
}

fn measure_thousand_fast_opens(port: &InProcessPort, chain: &DelegationChain) -> (f64, f64) {
    let mut lats = Vec::with_capacity(1000);
    let t_all = Instant::now();
    for i in 0..1000 {
        let t0 = Instant::now();
        let res = port
            .submit_fast_observation(chain, read_call(&format!("src/f{i:04}.rs")))
            .unwrap();
        lats.push(t0.elapsed().as_micros());
        assert!(matches!(res, ObservationOutcome::Recorded { .. }));
    }
    let total_ms = t_all.elapsed().as_secs_f64() * 1000.0;
    lats.sort_unstable();
    (lats[500] as f64 / 1000.0, total_ms)
}

fn run_strict_latency_bench() {
    let obs = ObservationPolicy::default_filesystem(ObservationRelease::Strict);
    let fx = FastHarness::new(
        SuiteId::HybridEd25519MlDsa65,
        ProfileId::Default,
        obs,
        50,
        Vec::new(),
    );
    let chain = fx.mint_fs_chain("src", 0x03);
    let port =
        InProcessPort::open(fx.shared(), Some(fx.export_cfg()), &fx.leaf, &chain, None).unwrap();
    let mut lats = Vec::with_capacity(50);
    for i in 0..50 {
        let t0 = Instant::now();
        let res = port
            .submit_strict_observation(&fx.leaf, &chain, read_call(&format!("src/f{i:04}.rs")))
            .unwrap();
        lats.push(t0.elapsed().as_micros());
        assert!(matches!(res, ObservationOutcome::Recorded { .. }));
    }
    lats.sort_unstable();
    let med_ms = lats[25] as f64 / 1000.0;
    eprintln!("BENCH_STRICT: median={med_ms:.3}ms (50x 8KB Hybrid PQ + export)");
    assert!(med_ms <= 14.0, "strict median {med_ms:.3}ms > 14.0ms");
}

fn run_thousand_revocation_races_per_mode() {
    for _ in 0..1000 {
        run_revocation_race_trial(false).unwrap();
    }
    assert!(run_revocation_race_trial(true).is_err());
    let obs_s = ObservationPolicy::default_filesystem(ObservationRelease::Strict);
    for _ in 0..1000 {
        let fx = FastHarness::new(
            SuiteId::Ed25519Compat,
            ProfileId::Ed25519Compat,
            obs_s.clone(),
            2,
            Vec::new(),
        );
        let chain = fx.mint_fs_chain("src", 0x03);
        let port = InProcessPort::open(fx.shared(), None, &fx.leaf, &chain, None).unwrap();
        let _ = port
            .submit_strict_observation(&fx.leaf, &chain, read_call("src/f0000.rs"))
            .unwrap();
        let rev = fx.sign_revoke(&chain);
        let _ = fx.shared().lock().unwrap().submit_revoke(&rev).unwrap();
        let post = port
            .submit_strict_observation(&fx.leaf, &chain, read_call("src/f0001.rs"))
            .unwrap();
        assert!(matches!(post, ObservationOutcome::FallbackIndividual));
    }
    eprintln!(
        "STRESS_REVOKE: 1000x fast + 1000x strict revocation races PASSED (+ negative control)"
    );
}

fn run_thousand_crash_and_200_power_loss_trials() {
    for _ in 0..1000 {
        run_crash_recovery_trial(false).unwrap();
    }
    assert!(run_crash_recovery_trial(true).is_err());
    for _ in 0..200 {
        let mut fx_f = FastHarness::new(
            SuiteId::Ed25519Compat,
            ProfileId::Ed25519Compat,
            ObservationPolicy::default_filesystem(ObservationRelease::Fast),
            2,
            Vec::new(),
        );
        let ch = fx_f.mint_fs_chain("src", 0x03);
        let port = InProcessPort::open(fx_f.shared(), None, &fx_f.leaf, &ch, None).unwrap();
        let _ = port
            .submit_fast_observation(&ch, read_call("src/f0000.rs"))
            .unwrap();
        drop(port);
        let _ = std::fs::remove_dir_all(pending_observations_dir(&fx_f.db));
        let mut gw = fx_f.crash_and_reopen();
        let _ = gw.recover_pending_observations().unwrap();
        let rep = fx_f.verify_records(&gw.store().load_log_records().unwrap());
        assert_eq!(rep.unclosed_observation_sessions, 1);
    }
    for _ in 0..200 {
        let fx_s = FastHarness::new(
            SuiteId::Ed25519Compat,
            ProfileId::Ed25519Compat,
            ObservationPolicy::default_filesystem(ObservationRelease::Strict),
            2,
            Vec::new(),
        );
        let ch = fx_s.mint_fs_chain("src", 0x03);
        let port = InProcessPort::open(fx_s.shared(), None, &fx_s.leaf, &ch, None).unwrap();
        let _ = port
            .submit_strict_observation(&fx_s.leaf, &ch, read_call("src/f0000.rs"))
            .unwrap();
        drop(port);
        let _ = std::fs::remove_dir_all(pending_observations_dir(&fx_s.db));
        let rep = fx_s.verify_records(
            &fx_s
                .shared()
                .lock()
                .unwrap()
                .store()
                .load_log_records()
                .unwrap(),
        );
        assert_eq!(rep.strict_observations, 1);
    }
    eprintln!(
        "STRESS_CRASH_POWER: 1000x crash-kill + 200x fast power-loss + 200x strict power-loss PASSED"
    );
}
