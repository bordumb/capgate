//! End-to-end strict-mode observation tests: single-record read/list durability, export
//! fail-closed, decision parity fallback, second-domain local read-only adapter composition,
//! and strict latency measurement.

use super::*;
use capgate_crypto::EpochInterval;
use capgate_protocol::{
    AdapterCallV2, ExecOutcome, HopV2Ext, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, ObservableEntry,
    ObservationPolicy, ObservationRelease, QuotaLimit, SCHEMA_VERSION_V2, SCHEMA_VERSION_V3,
    ScopeKind, TypedToolCall, Writer,
};
use capgate_runtime::{
    AdapterExecOutcome, ObservationOutcome, ResourceAdapter, RuntimeError, ServerExportConfig,
    in_process::InProcessPort,
};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct DirGuard(std::path::PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        Self(temp_dir(prefix))
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StrictObsHarness {
    _dir: DirGuard,
    ws: std::path::PathBuf,
    dep: Deployment,
    root: KeyPair,
    leaf: KeyPair,
    epoch: ValidatedEpoch,
    now: u64,
    shared: Arc<Mutex<Gateway>>,
    jsonl: std::path::PathBuf,
    sidecar: std::path::PathBuf,
}

fn build_strict_epoch(
    dep: &Deployment,
    root: &KeyPair,
    gw: &KeyPair,
    now: u64,
    obs_policy: ObservationPolicy,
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
    let profile = ProfileId::Default;
    let policy = PolicyRecord {
        deployment: dep.clone(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION_V3,
        trust_digest: trust_digest(profile.commitment_suite(), &trust),
        observation: Some(obs_policy),
    };
    ValidatedEpoch::validate_with_observable_adapters(policy, trust).unwrap()
}

impl StrictObsHarness {
    fn new(obs_policy: ObservationPolicy, adapters: Vec<Arc<dyn ResourceAdapter>>) -> Self {
        let dir = DirGuard::new("strict-obs");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/a.rs"), vec![b'a'; 8192]).unwrap();
        std::fs::write(ws.join("src/b.rs"), b"hello world").unwrap();
        std::fs::create_dir_all(ws.join("secrets")).unwrap();
        std::fs::write(ws.join("secrets/key.txt"), b"top-secret").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let dep = Deployment {
            audience: CanonicalName::parse("strict-obs-test").unwrap(),
            workspace: ObjectId::from_bytes([0x44; 16]).unwrap(),
        };
        let epoch = build_strict_epoch(&dep, &root, &gw_kp, now, obs_policy);
        let db = dir.path().join("gw.sqlite");
        let store = StateStore::provision_with_root(&db, &epoch, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "obs-exec").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_kp,
            exec,
            AnchoredClock::fixed_for_test(now),
        )
        .unwrap();
        for adapter in adapters {
            gw.register_adapter(adapter).unwrap();
        }
        Self {
            jsonl: dir.path().join("audit.jsonl"),
            sidecar: dir.path().join("sidecar.bin"),
            _dir: dir,
            ws,
            dep,
            root,
            leaf,
            epoch,
            now,
            shared: Arc::new(Mutex::new(gw)),
        }
    }

    fn export_cfg(&self) -> ServerExportConfig {
        ServerExportConfig {
            jsonl_path: self.jsonl.clone(),
            sidecar_path: self.sidecar.clone(),
        }
    }

    fn mint_fs_chain(&self, scope: &str, mask: u64, quotas: Vec<QuotaLimit>) -> DelegationChain {
        let hop_body = HopBody {
            chain_id: ObjectId::from_bytes([0x51; 16]).unwrap(),
            index: 0,
            revocation_id: ObjectId::from_bytes([0x61; 16]).unwrap(),
            parent_kid: self.root.kid(),
            parent_suite: self.root.suite(),
            child: self.leaf.public_key(),
            deployment: self.dep.clone(),
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, scope).unwrap(),
            mask,
            can_delegate: false,
            not_before: self.now - 60,
            exp: self.now + 3600,
            previous: [0u8; 64],
        };
        let body_bytes = if quotas.is_empty() {
            hop_body.to_bytes()
        } else {
            let ext =
                HopV2Ext::new(&hop_body.scope, NAMESPACE_FILESYSTEM, Vec::new(), quotas).unwrap();
            hop_body.to_v2_bytes(&ext).unwrap()
        };
        self.finish_chain(&body_bytes)
    }

    fn mint_adapter_chain(&self, ns: u16, scope: &str, mask: u64) -> DelegationChain {
        let hop_body = HopBody {
            chain_id: ObjectId::from_bytes([0x52; 16]).unwrap(),
            index: 0,
            revocation_id: ObjectId::from_bytes([0x62; 16]).unwrap(),
            parent_kid: self.root.kid(),
            parent_suite: self.root.suite(),
            child: self.leaf.public_key(),
            deployment: self.dep.clone(),
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, scope).unwrap(),
            mask,
            can_delegate: false,
            not_before: self.now - 60,
            exp: self.now + 3600,
            previous: [0u8; 64],
        };
        let ext = HopV2Ext::new(&hop_body.scope, ns, Vec::new(), Vec::new()).unwrap();
        self.finish_chain(&hop_body.to_v2_bytes(&ext).unwrap())
    }

    fn finish_chain(&self, body_bytes: &[u8]) -> DelegationChain {
        let sig = self
            .root
            .sign_domain(DomainId::RootGrant, body_bytes)
            .unwrap();
        let mut w = Writer::new();
        w.write_u16(capgate_protocol::PROTOCOL_VERSION);
        w.write_u8(1);
        w.write_blob(body_bytes);
        w.write_bytes(&sig);
        DelegationChain::decode_exact(&w.into_bytes()).unwrap()
    }

    fn verify_opts(&self) -> (BTreeMap<u64, ValidatedEpoch>, VerifyOptions) {
        let mut history = BTreeMap::new();
        history.insert(1, self.epoch.clone());
        let opts = VerifyOptions {
            require_strict_read_log: true,
            effective_intervals: Some(vec![EpochInterval {
                epoch: 1,
                policy_digest: *self.epoch.policy_digest().as_bytes(),
                valid_from: self.now - 3600,
                valid_until: self.now + 86_400,
            }]),
            ..Default::default()
        };
        (history, opts)
    }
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
fn strict_mode_saves_single_record_per_open_and_verifies_offline() {
    let pol = ObservationPolicy::default_filesystem(ObservationRelease::Strict);
    let fx = StrictObsHarness::new(pol, Vec::new());
    let chain = fx.mint_fs_chain("src", 0x07, Vec::new());
    let port = InProcessPort::open(
        Arc::clone(&fx.shared),
        Some(fx.export_cfg()),
        &fx.leaf,
        &chain,
        None,
    )
    .unwrap();
    let t0 = Instant::now();
    for _ in 0..5 {
        let out = port
            .submit_strict_observation(&fx.leaf, &chain, read_call("src/a.rs"))
            .unwrap();
        let ObservationOutcome::Recorded {
            outcome, output, ..
        } = out
        else {
            panic!("expected strict observation");
        };
        assert_eq!(
            (outcome, output.unwrap().len()),
            (ExecOutcome::Succeeded, 8192)
        );
    }
    eprintln!(
        "Step 3 measurement (5x 8KB strict read, Hybrid PQ): {:.2}ms/open",
        t0.elapsed().as_secs_f64() * 1000.0 / 5.0
    );
    let records = fx
        .shared
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    assert_eq!(records.len(), 5);
    let (history, opts) = fx.verify_opts();
    let rep = verify_log_from_genesis(&records, &fx.dep, &history, &opts).unwrap();
    assert_eq!((rep.strict_observations, rep.succeeded_count), (5, 5));
}

#[test]
fn strict_mode_falls_back_for_denied_writes_and_metered_grants() {
    let pol = ObservationPolicy::default_filesystem(ObservationRelease::Strict);
    let fx = StrictObsHarness::new(pol, Vec::new());
    let chain = fx.mint_fs_chain("src", 0x07, Vec::new());
    let port = InProcessPort::open(Arc::clone(&fx.shared), None, &fx.leaf, &chain, None).unwrap();
    let denied = port
        .submit_strict_observation(&fx.leaf, &chain, read_call("secrets/key.txt"))
        .unwrap();
    assert!(matches!(denied, ObservationOutcome::FallbackIndividual));
    let w_scope = ResourceScope::parse_fs(MatchMode::Exact, "src/new.rs").unwrap();
    let write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        w_scope,
        Some("data".into()),
    )
    .unwrap();
    assert!(matches!(
        port.submit_strict_observation(&fx.leaf, &chain, write_call)
            .unwrap(),
        ObservationOutcome::FallbackIndividual
    ));
    let metered = fx.mint_fs_chain("src", 0x03, vec![QuotaLimit::new(0, 1, 10).unwrap()]);
    assert!(matches!(
        port.submit_strict_observation(&fx.leaf, &metered, read_call("src/a.rs"))
            .unwrap(),
        ObservationOutcome::FallbackIndividual
    ));
    assert!(
        fx.shared
            .lock()
            .unwrap()
            .store()
            .load_log_records()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn strict_mode_fails_closed_without_releasing_bytes_when_export_fails() {
    let fx = StrictObsHarness::new(
        ObservationPolicy::default_filesystem(ObservationRelease::Strict),
        Vec::new(),
    );
    let chain = fx.mint_fs_chain("src", 0x03, Vec::new());
    // Point export jsonl at a directory path so export preflight/publication fails closed.
    let mut bad_cfg = fx.export_cfg();
    bad_cfg.jsonl_path = fx.ws.join("src");
    let port = InProcessPort::open(
        Arc::clone(&fx.shared),
        Some(bad_cfg),
        &fx.leaf,
        &chain,
        None,
    )
    .unwrap();
    let err = port.submit_strict_observation(&fx.leaf, &chain, read_call("src/b.rs"));
    assert!(err.is_err(), "export failure must prevent releasing bytes");
}

struct LocalCatalogueAdapter;

impl ResourceAdapter for LocalCatalogueAdapter {
    fn namespace_id(&self) -> u16 {
        200
    }
    fn executor_id(&self) -> &str {
        "local-catalogue"
    }
    fn derive_cost(&self, _call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        Ok([0; MAX_QUOTA_SLOTS])
    }
    fn execute(
        &self,
        _idk: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> AdapterExecOutcome {
        let body = call.adapter_v2().map(|a| a.adapter_body()).unwrap_or(&[]);
        let mut out = b"item:".to_vec();
        out.extend_from_slice(body);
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
fn strict_mode_composes_second_local_readonly_adapter_unchanged() {
    const NS_CAT: u16 = 200;
    let obs_pol = ObservationPolicy::new(
        ObservationRelease::Strict,
        vec![ObservableEntry::new(NS_CAT, 0x01).unwrap()],
    )
    .unwrap();
    let fx = StrictObsHarness::new(obs_pol, vec![Arc::new(LocalCatalogueAdapter)]);
    let chain = fx.mint_adapter_chain(NS_CAT, "parts/bolts", 0x03);
    let port = InProcessPort::open(Arc::clone(&fx.shared), None, &fx.leaf, &chain, None).unwrap();

    let target =
        ResourceScope::parse_with_kind(ScopeKind::ResourcePath, MatchMode::Exact, "parts/bolts/m6")
            .unwrap();
    let body = b"sku=m6".to_vec();
    let args_digest = digest_slot(fx.leaf.suite(), DomainId::CallArgs, &body).into_bytes();
    let lookup = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(NS_CAT, 0, target, None, args_digest, body.clone()).unwrap(),
    )
    .unwrap();
    let res = port
        .submit_strict_observation(&fx.leaf, &chain, lookup)
        .unwrap();
    match res {
        ObservationOutcome::Recorded { output, .. } => assert_eq!(output.unwrap(), b"item:sku=m6"),
        ObservationOutcome::FallbackIndividual => panic!("expected strict adapter observation"),
    }

    // Non-observable op bit (1 = order) falls back cleanly.
    let order = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(NS_CAT, 1, target, None, args_digest, body).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        port.submit_strict_observation(&fx.leaf, &chain, order)
            .unwrap(),
        ObservationOutcome::FallbackIndividual
    ));

    let records = fx
        .shared
        .lock()
        .unwrap()
        .store()
        .load_log_records()
        .unwrap();
    let (history, mut opts) = fx.verify_opts();
    opts.observable_adapters.insert(NS_CAT, 0x01);
    let rep = verify_log_from_genesis(&records, &fx.dep, &history, &opts).unwrap();
    assert_eq!((rep.strict_observations, rep.succeeded_count), (1, 1));
}
