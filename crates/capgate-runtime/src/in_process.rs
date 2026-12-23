//! Direct in-process port for an embedded session running inside the gateway's own process
//! (`Spec 0038 §3.1`).
//!
//! Only code that starts an embedded session—holding the shared `Arc<Mutex<Gateway>>`, the
//! session's verified primary `DelegationChain`, and its matching `KeyPair`—can construct an
//! [`InProcessPort`]. Socket parsers and `--socket` clients can neither create nor reach it.
//! Every call takes the exact same gateway lock and runs the exact same admission, trust,
//! clock, grant, policy, and export checks as an authenticated Unix-socket submission.

use crate::{
    Gateway, ObservationOutcome, RuntimeError,
    observations::session::{FastStreamHandle, spawn_fast_batch_worker},
    operations::{
        ExportPaths, PublishedSubmission, ServerExportConfig, export, preflight, submit_and_publish,
    },
};
use capgate_crypto::{DomainSigner, KeyPair, verify_chain};
use capgate_protocol::{DelegationChain, PolicyRecord, TypedToolCall};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub use crate::observations::session::GatewayObserver;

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

    /// Check whether the gateway's active pinned policy digest still matches `expected_digest`
    /// (`Spec 0038 §3.2 item 5`: running sessions stop opening files after an epoch rotation).
    pub fn active_policy_matches(&self, expected_digest: &[u8; 64]) -> Result<bool, RuntimeError> {
        let mut gw = self
            .gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        let (epoch, _) = gw.cached_or_load_epoch_window()?;
        Ok(epoch.policy_digest().as_bytes() == expected_digest)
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
        gw.next_seq_for_stream(chain.raw(), &self.leaf_kid)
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

    /// Single-lock variant of [`Self::submit_fast_observation`] that also verifies the gateway's
    /// active policy digest still matches `expected_policy_digest` before executing (`Spec 0038
    /// §3.2 item 5`). Returns `Err(RuntimeError::Conflict(...))` if the policy has rotated.
    pub fn submit_fast_observation_for_policy(
        &self,
        expected_policy_digest: &[u8; 64],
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
        let (epoch, _) = gw.cached_or_load_epoch_window()?;
        if epoch.policy_digest().as_bytes() != expected_policy_digest {
            return Err(RuntimeError::Conflict(
                "gateway policy rotated; running session must stop opening files",
            ));
        }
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
