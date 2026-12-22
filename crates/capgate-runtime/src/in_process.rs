//! Direct in-process port for an embedded session running inside the gateway's own process
//! (`Spec 0038 §3.1`).
//!
//! Only code that starts an embedded session—holding the shared `Arc<Mutex<Gateway>>`, the
//! session's verified primary `DelegationChain`, and its matching `KeyPair`—can construct an
//! [`InProcessPort`]. Socket parsers and `--socket` clients can neither create nor reach it.
//! Every call takes the exact same gateway lock and runs the exact same admission, trust,
//! clock, grant, policy, and export checks as an authenticated Unix-socket submission.

use crate::{
    Gateway, ObservationOutcome, PublishedSubmission, RuntimeError, ServerExportConfig,
    observation_session::{FastStreamHandle, spawn_fast_batch_worker},
    operations::{ExportPaths, export, preflight, submit_and_publish},
};
use capgate_crypto::{DomainSigner, KeyPair, verify_chain};
use capgate_protocol::{DelegationChain, PolicyRecord, TypedToolCall};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Observer callback invoked synchronously under the gateway lock after a committed call.
pub type GatewayObserver = Arc<dyn Fn(&Gateway) + Send + Sync>;

struct ActiveFastWorker {
    handle: Arc<FastStreamHandle>,
    join: Option<std::thread::JoinHandle<()>>,
}

/// Embedded-only in-process gateway handle bound strictly to one verified session leaf key.
pub struct InProcessPort {
    gateway: Arc<Mutex<Gateway>>,
    export: Option<ServerExportConfig>,
    leaf_kid: [u8; 32],
    leaf_signer: Arc<dyn DomainSigner>,
    observer: Option<GatewayObserver>,
    fast_workers: Mutex<BTreeMap<Vec<u8>, ActiveFastWorker>>,
}

impl InProcessPort {
    /// Construct an in-process port for an embedded session after verifying `primary_chain`
    /// against the gateway's active epoch and confirming `leaf_key` matches its terminal leaf.
    pub fn open(
        gateway: Arc<Mutex<Gateway>>,
        export: Option<ServerExportConfig>,
        leaf_key: &KeyPair,
        primary_chain: &DelegationChain,
        observer: Option<GatewayObserver>,
    ) -> Result<Self, RuntimeError> {
        let verified = {
            let gw = gateway
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            let (epoch, now) = gw.verify_channel_epoch()?;
            verify_chain(primary_chain, &epoch, now)?
        };
        if verified.leaf_key != leaf_key.public_key() {
            return Err(RuntimeError::WrongPrincipal);
        }
        let cloned_signer: Arc<dyn DomainSigner> = Arc::new(leaf_key.try_clone()?);
        Ok(Self {
            gateway,
            export,
            leaf_kid: verified.leaf_kid,
            leaf_signer: cloned_signer,
            observer,
            fast_workers: Mutex::new(BTreeMap::new()),
        })
    }

    /// Principal key ID bound to this port at construction time.
    pub const fn leaf_kid(&self) -> &[u8; 32] {
        &self.leaf_kid
    }

    /// Read the gateway's active pinned [`PolicyRecord`] under the shared gateway lock.
    pub fn policy(&self) -> Result<PolicyRecord, RuntimeError> {
        let gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        let (epoch, _) = gw.verify_channel_epoch()?;
        Ok(epoch.policy().clone())
    }

    /// Query the next unused sequence number for `chain_raw`, enforcing the exact same epoch,
    /// chain, and principal binding checks as `METHOD_NEXT_SEQ` on the Unix socket.
    pub fn next_seq(&self, chain_raw: &[u8]) -> Result<u64, RuntimeError> {
        let chain = DelegationChain::decode_exact(chain_raw)?;
        let gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        let (epoch, now) = gw.verify_channel_epoch()?;
        let verified = verify_chain(&chain, &epoch, now)?;
        if verified.leaf_kid != self.leaf_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        gw.store().next_seq_for_stream(chain.raw(), &self.leaf_kid)
    }

    /// Submit a signed `ActionSubmission` directly under the shared gateway lock, enforcing
    /// identical principal binding, admission, policy, execution, and export publication rules.
    pub fn submit_action_report(
        &self,
        submission_bytes: &[u8],
    ) -> Result<PublishedSubmission, RuntimeError> {
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        let mut gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        let result = submit_and_publish(&mut gw, paths, |gw| {
            gw.submit_action_as(&self.leaf_kid, submission_bytes)
        });
        if let Some(observer) = &self.observer {
            observer(&gw);
        }
        result
    }

    /// Execute and durably save a single strict-mode schema 3 observation (`Spec 0038 §3.4`).
    ///
    /// Never releases output bytes unless BOTH the SQLite transaction AND any configured audit
    /// export succeed. Returns [`ObservationOutcome::FallbackIndividual`] when the call is denied
    /// or ineligible so callers fall back to a normal individual signed submission.
    pub fn submit_strict_observation(
        &self,
        leaf_signer: &dyn DomainSigner,
        chain: &DelegationChain,
        call: TypedToolCall,
    ) -> Result<ObservationOutcome, RuntimeError> {
        if leaf_signer.kid() != self.leaf_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        let mut gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        preflight(&mut gw, paths)?;
        let outcome = gw.submit_strict_observation(&self.leaf_kid, leaf_signer, chain, call)?;
        if matches!(outcome, ObservationOutcome::Recorded { .. }) {
            // Strict mode: never release bytes if audit export fails.
            let _ = export(&mut gw, paths)?;
            if let Some(observer) = &self.observer {
                observer(&gw);
            }
        }
        Ok(outcome)
    }

    /// Save a leaf-signed `OPENED` batch marker for a fast-mode embedded session (`Spec 0038 §3.4`),
    /// returning `(log_index, record_hash, first_seq)`.
    pub fn open_fast_observation_marker(
        &self,
        leaf_signer: &dyn DomainSigner,
        chain: &DelegationChain,
    ) -> Result<(u64, [u8; 64], u64), RuntimeError> {
        if leaf_signer.kid() != self.leaf_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        let mut gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        preflight(&mut gw, paths)?;
        let res = gw.commit_fast_opened_marker(&self.leaf_kid, leaf_signer, chain)?;
        let _ = export(&mut gw, paths)?;
        if let Some(observer) = &self.observer {
            observer(&gw);
        }
        Ok(res)
    }

    /// Execute one fast-mode observation open (`Policy.schema == 3`, `release == Fast`),
    /// enforcing backpressure (`512` unsaved entries / `1 s` age), full live admission checks,
    /// OS-buffered pending journal append before byte release, and background batch signing
    /// (`Spec 0038 §3.4`).
    pub fn submit_fast_observation(
        &self,
        chain: &DelegationChain,
        call: TypedToolCall,
    ) -> Result<ObservationOutcome, RuntimeError> {
        let handle = self.ensure_fast_worker(chain)?;
        if !handle.wait_backpressure()? {
            return Ok(ObservationOutcome::FallbackIndividual);
        }
        let mut gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        gw.execute_fast_open(&handle, call)
    }

    /// Flush all pending fast observations synchronously before a review freeze or external
    /// checkpoint boundary (`Spec 0038 §3.4`).
    pub fn flush_observations(&self) -> Result<(), RuntimeError> {
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        let mut gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        let flushed = gw.flush_pending_observations()?;
        if flushed > 0 {
            let _ = export(&mut gw, paths)?;
            if let Some(observer) = &self.observer {
                observer(&gw);
            }
        }
        Ok(())
    }

    /// Cleanly close every fast observation stream owned by this port, stopping background
    /// workers and saving a final leaf-signed `CLOSED` batch (`Spec 0038 §3.4 item 6`).
    pub fn close_observations(&self) -> Result<(), RuntimeError> {
        let workers: Vec<ActiveFastWorker> = {
            let mut map = self
                .fast_workers
                .lock()
                .map_err(|_| RuntimeError::State("fast worker map poisoned".into()))?;
            std::mem::take(&mut *map).into_values().collect()
        };
        if workers.is_empty() {
            return Ok(());
        }
        for w in &workers {
            w.handle.stop_new_opens();
        }
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        let mut close_err: Option<RuntimeError> = None;
        {
            let mut gw = self
                .gateway
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            for w in &workers {
                if let Err(e) = gw.close_fast_stream(&w.handle)
                    && close_err.is_none()
                {
                    close_err = Some(e);
                }
            }
            if close_err.is_none()
                && let Err(e) = export(&mut gw, paths)
            {
                close_err = Some(e);
            }
            if let Some(observer) = &self.observer {
                observer(&gw);
            }
        }
        for mut w in workers {
            if let Some(join) = w.join.take() {
                let _ = join.join();
            }
        }
        if let Some(err) = close_err {
            return Err(err);
        }
        Ok(())
    }

    fn ensure_fast_worker(
        &self,
        chain: &DelegationChain,
    ) -> Result<Arc<FastStreamHandle>, RuntimeError> {
        {
            let map = self
                .fast_workers
                .lock()
                .map_err(|_| RuntimeError::State("fast worker map poisoned".into()))?;
            if let Some(existing) = map.get(chain.raw()) {
                return Ok(Arc::clone(&existing.handle));
            }
        }
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        let handle = {
            let mut gw = self
                .gateway
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            preflight(&mut gw, paths)?;
            let handle =
                gw.ensure_fast_stream(&self.leaf_kid, Arc::clone(&self.leaf_signer), chain)?;
            let _ = export(&mut gw, paths)?;
            handle
        };
        let mut map = self
            .fast_workers
            .lock()
            .map_err(|_| RuntimeError::State("fast worker map poisoned".into()))?;
        if let Some(existing) = map.get(chain.raw()) {
            return Ok(Arc::clone(&existing.handle));
        }
        let join = spawn_fast_batch_worker(
            Arc::clone(&self.gateway),
            self.export.clone(),
            self.observer.clone(),
            Arc::clone(&handle),
        )?;
        map.insert(
            chain.raw().to_vec(),
            ActiveFastWorker {
                handle: Arc::clone(&handle),
                join: Some(join),
            },
        );
        Ok(handle)
    }
}

impl Drop for InProcessPort {
    fn drop(&mut self) {
        if let Ok(mut map) = self.fast_workers.lock() {
            let workers: Vec<ActiveFastWorker> = std::mem::take(&mut *map).into_values().collect();
            drop(map);
            for mut w in workers {
                w.handle.stop_worker();
                if let Some(join) = w.join.take() {
                    let _ = join.join();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AnchoredClock, EvaluatorBackend, Gateway, GatewayClient, GatewayServer, StateStore,
        WorkspaceExecutor,
    };
    use capgate_crypto::{KeyPair, ValidatedEpoch, digest_slot, policy_digest, trust_digest};
    use capgate_protocol::{
        ActionBody, CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment,
        DomainId, EnforcementMode, ExecOutcome, HopBody, MatchMode, ObjectId, PolicyRecord,
        ProfileId, ResourceScope, SCHEMA_VERSION_V2, SuiteId, TrustBundle, TrustEntry, TrustRole,
        TypedToolCall, Writer,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    fn mint_root_chain(
        root: &KeyPair,
        leaf: &KeyPair,
        deployment: Deployment,
        scope: ResourceScope,
        mask: u64,
        now: u64,
    ) -> DelegationChain {
        let hop_body = HopBody {
            chain_id: ObjectId::from_bytes([0x11; 16]).unwrap(),
            index: 0,
            revocation_id: ObjectId::from_bytes([0x22; 16]).unwrap(),
            parent_kid: root.kid(),
            parent_suite: root.suite(),
            child: leaf.public_key(),
            deployment,
            scope,
            mask,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3600,
            previous: [0u8; 64],
        };
        let body_bytes = hop_body.to_bytes();
        let sig = root.sign_domain(DomainId::RootGrant, &body_bytes).unwrap();
        let mut w = Writer::new();
        w.write_u16(capgate_protocol::PROTOCOL_VERSION);
        w.write_u8(1);
        w.write_blob(&body_bytes);
        w.write_bytes(&sig);
        DelegationChain::decode_exact(&w.into_bytes()).unwrap()
    }

    fn sign_action(
        chain: &DelegationChain,
        leaf: &KeyPair,
        policy: &PolicyRecord,
        seq: u64,
        now: u64,
        call: TypedToolCall,
    ) -> Vec<u8> {
        let hop0 = chain.hops()[0].body();
        let chain_digest = digest_slot(leaf.suite(), DomainId::ChainDigest, chain.raw());
        let pol_digest = policy_digest(policy).into_bytes();
        let action_id = crate::random_object_id().unwrap();
        let action = ActionBody::from_typed(
            policy.deployment.clone(),
            pol_digest,
            hop0.chain_id,
            chain_digest,
            leaf.kid(),
            seq,
            action_id,
            now,
            call,
        )
        .unwrap();
        let action_bytes = action.to_bytes();
        let sig = leaf
            .sign_domain(DomainId::ActionPoP, &action_bytes)
            .unwrap();
        let mut w = Writer::new();
        w.write_blob(chain.raw());
        w.write_blob(&action_bytes);
        w.write_bytes(&sig);
        w.into_bytes()
    }

    struct TempTestDir(std::path::PathBuf);
    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let id = crate::random_object_id().unwrap();
            let path = std::env::temp_dir().join(format!(
                "cg-{prefix}-{}",
                capgate_protocol::to_hex(&id.as_bytes()[..8])
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn in_process_port_enforces_principal_binding_shares_lock_and_outperforms_socket() {
        let dir = TempTestDir::new("inproc");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/a.txt"), vec![b'x'; 8192]).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let wrong_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let dep = Deployment {
            audience: CanonicalName::parse("inproc-test").unwrap(),
            workspace: ObjectId::from_bytes([0x33; 16]).unwrap(),
        };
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
                key: gw_kp.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let trust = TrustBundle { epoch: 1, entries };
        let profile = ProfileId::Default;
        let policy = PolicyRecord {
            deployment: dep.clone(),
            profile,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION_V2,
            trust_digest: trust_digest(profile.commitment_suite(), &trust),
            observation: None,
        };
        let epoch = ValidatedEpoch::validate(policy.clone(), trust).unwrap();
        let state_path = dir.path().join("gw.sqlite");
        let store = StateStore::provision_with_root(&state_path, &epoch, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "test-exec").unwrap();
        let clock = AnchoredClock::fixed_for_test(now);
        let gw_pub = gw_kp.public_key();
        let gw = Gateway::new(store, EvaluatorBackend::ReferenceRust, gw_kp, exec, clock).unwrap();
        let sock = dir.path().join("gw.sock");
        let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
        let shared = Arc::new(Mutex::new(gw));

        let chain = mint_root_chain(
            &root,
            &leaf,
            dep.clone(),
            ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            CallOperation::ReadFile.required_mask(),
            now,
        );

        // Wrong leaf key cannot open an InProcessPort.
        let wrong_open = InProcessPort::open(Arc::clone(&shared), None, &wrong_leaf, &chain, None);
        assert!(
            matches!(wrong_open, Err(RuntimeError::WrongPrincipal)),
            "expected WrongPrincipal, got {}",
            wrong_open.err().map(|e| e.to_string()).unwrap_or_default()
        );

        let port = InProcessPort::open(Arc::clone(&shared), None, &leaf, &chain, None).unwrap();
        assert_eq!(port.policy().unwrap(), policy);
        assert_eq!(port.next_seq(chain.raw()).unwrap(), 1);

        // Serve socket concurrently on the exact same Arc<Mutex<Gateway>>.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let shared_bg = Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            server.serve_shared_observed(shared_bg, u64::MAX, &stop_bg, |_| {})
        });

        let scope = ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap();
        let call =
            TypedToolCall::new_with_schema(SCHEMA_VERSION_V2, CallOperation::ReadFile, scope, None)
                .unwrap();

        // Measure 5 socket calls vs 5 in-process calls.
        let t_sock = Instant::now();
        let mut seq = 1u64;
        for _ in 0..5 {
            let mut client = GatewayClient::connect(&sock, &gw_pub, &leaf).unwrap();
            let sub = sign_action(&chain, &leaf, &policy, seq, now, call.clone());
            let rep = client.submit_action_report(&sub).unwrap();
            assert_eq!(rep.receipt.decision.decision, DecisionKind::Allow);
            assert_eq!(rep.receipt.outcome, Some(ExecOutcome::Succeeded));
            seq += 1;
        }
        let sock_ms = t_sock.elapsed().as_secs_f64() * 1000.0 / 5.0;

        let t_inproc = Instant::now();
        for _ in 0..5 {
            let sub = sign_action(&chain, &leaf, &policy, seq, now, call.clone());
            let rep = port.submit_action_report(&sub).unwrap();
            assert_eq!(rep.receipt.decision.decision, DecisionKind::Allow);
            assert_eq!(rep.receipt.outcome, Some(ExecOutcome::Succeeded));
            seq += 1;
        }
        let inproc_ms = t_inproc.elapsed().as_secs_f64() * 1000.0 / 5.0;
        eprintln!(
            "Step 1 measurement (5x 8KB read, Hybrid PQ): socket={sock_ms:.2}ms/call, in_process={inproc_ms:.2}ms/call"
        );
        assert_eq!(port.next_seq(chain.raw()).unwrap(), seq);

        // Wrong-principal action submitted through port is rejected fail-closed.
        let other_chain = mint_root_chain(
            &root,
            &wrong_leaf,
            dep,
            ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            CallOperation::ReadFile.required_mask(),
            now,
        );
        let foreign_sub = sign_action(&other_chain, &wrong_leaf, &policy, 1, now, call);
        assert!(matches!(
            port.submit_action_report(&foreign_sub),
            Err(RuntimeError::WrongPrincipal)
        ));

        stop.store(true, Ordering::SeqCst);
        let _ = handle.join().unwrap().unwrap();
    }
}
