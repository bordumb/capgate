//! File-backed gateway lifecycle. All paths are checked before opening state for recovery.
pub use crate::files::{Artifact, write_artifact};
use crate::files::{
    MAX_INPUT_BYTES, ReservedOutputs, check_state_paths, ensure_outside_workspace,
    parse_existing_anchor_pair, read_bounded_regular_file,
};
use crate::{
    ActionResult, AnchoredClock, EvaluatorBackend, Gateway, ResourceAdapter, RuntimeError,
    StateStore, WorkspaceExecutor,
};
use RuntimeError::Filesystem;
use capgate_crypto::{EpochInterval, KeyPair, ValidatedEpoch};
use capgate_protocol::{Deployment, RequestKind, to_hex};
use std::{fmt::Display, path::Path, sync::Arc};

/// Optional input paths protect the source public keys against output aliasing.
/// Omit them when the keys were supplied in memory.
#[derive(Default)]
pub struct ProvisionFiles<'a> {
    pub root_public: Option<&'a Path>,
    pub gateway_public: Option<&'a Path>,
    pub policy: Option<&'a Path>,
    pub trust: Option<&'a Path>,
}

impl ProvisionFiles<'_> {
    pub fn provision(
        &self,
        state: &Path,
        workspace: &Path,
        epoch: &ValidatedEpoch,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<(), RuntimeError> {
        let mut paths = Vec::new();
        if let Some(p) = self.root_public {
            paths.push(("root public key", p));
        }
        if let Some(p) = self.gateway_public {
            paths.push(("gateway public key", p));
        }
        let mut inputs = paths.clone();
        inputs.push(("workspace", workspace));
        let outputs = [
            ("policy", self.policy, epoch.policy_bytes()),
            ("trust", self.trust, epoch.trust_bytes()),
        ];
        ensure_outside_workspace("state", state, workspace).map_err(Filesystem)?;
        for (name, path, _) in outputs {
            if let Some(path) = path {
                paths.push((name, path));
                ensure_outside_workspace(name, path, workspace).map_err(Filesystem)?;
            }
        }
        check_state_paths(state, &paths).map_err(Filesystem)?;
        let mut reserved = ReservedOutputs::new(&inputs).map_err(Filesystem)?;
        for (name, path, _) in outputs {
            if let Some(path) = path {
                reserved
                    .reserve(name, path, false, false)
                    .map_err(Filesystem)?;
            }
        }
        reserved
            .verify_not_db_companion(state)
            .map_err(Filesystem)?;
        let _store =
            StateStore::provision_with_window(state, epoch, workspace, valid_from, valid_until)?;
        for (name, path, data) in outputs {
            if path.is_some() {
                reserved.write_to(name, data).map_err(Filesystem)?;
                reserved.verify_still_linked(name).map_err(Filesystem)?;
            }
        }
        reserved.commit();
        Ok(())
    }
}

pub fn migrate_epoch_windows<E: Display>(
    state: &Path,
    deployment: &Deployment,
    pins: &Path,
    load: impl FnOnce(&Path) -> Result<Vec<EpochInterval>, E>,
) -> Result<usize, RuntimeError> {
    check_state_paths(state, &[("effective intervals", pins)]).map_err(Filesystem)?;
    let intervals = load(pins).map_err(|e| Filesystem(e.to_string()))?;
    StateStore::migrate_epoch_windows(state, deployment, &intervals)?;
    Ok(intervals.len())
}

#[derive(Clone, Copy)]
pub struct ExportPaths<'a> {
    pub jsonl: &'a Path,
    pub sidecar: &'a Path,
}

/// Owned JSONL/sidecar export destination shared by `GatewayServer` and `InProcessPort`.
#[derive(Debug, Clone)]
pub struct ServerExportConfig {
    pub jsonl_path: std::path::PathBuf,
    pub sidecar_path: std::path::PathBuf,
}

/// A long-lived gateway publishes after submission and checkpoints independently.
#[derive(Debug)]
#[must_use]
pub struct PublishedSubmission {
    pub receipt: ActionResult,
    /// None means no export was requested.
    pub export: Result<Option<u64>, RuntimeError>,
}

impl PublishedSubmission {
    pub fn into_receipt(self) -> Result<ActionResult, RuntimeError> {
        match self.export {
            Ok(_) => Ok(self.receipt),
            Err(source) => Err(RuntimeError::CommittedExport {
                receipt: Box::new(self.receipt),
                source: Box::new(source),
            }),
        }
    }
}

pub(crate) fn submit_and_publish(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
    submit: impl FnOnce(&mut Gateway) -> Result<ActionResult, RuntimeError>,
) -> Result<PublishedSubmission, RuntimeError> {
    let (report, ()) = publish_submission(gw, paths, submit, |_, _| ())?;
    Ok(report)
}

fn publish_submission<T>(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
    submit: impl FnOnce(&mut Gateway) -> Result<ActionResult, RuntimeError>,
    after_commit: impl FnOnce(&mut Gateway, &ActionResult) -> T,
) -> Result<(PublishedSubmission, T), RuntimeError> {
    preflight(gw, paths)?;
    let receipt = submit(gw)?;
    let finalization = after_commit(gw, &receipt);
    let export = export(gw, paths);
    Ok((PublishedSubmission { receipt, export }, finalization))
}

/// Never retry an effect based on a post-commit publication error.
#[derive(Debug)]
#[must_use]
pub struct SubmissionReport {
    pub receipt: ActionResult,
    pub checkpoint: Result<(), RuntimeError>,
    /// None means no export was requested.
    pub export: Result<Option<u64>, RuntimeError>,
}

#[derive(Debug)]
pub struct Checkpoint {
    pub index: u64,
    pub hash: [u8; 64],
}

pub struct GatewayConfig<'a> {
    pub state: &'a Path,
    pub workspace: &'a Path,
    pub deployment: Deployment,
    pub gateway_key: &'a Path,
    pub exports: Option<ExportPaths<'a>>,
}

/// Options for serving requests over a Unix domain socket via [`GatewayConfig::serve_with_adapters`].
#[cfg(unix)]
pub struct ServeOptions<'a> {
    pub socket: &'a Path,
    pub mode: u32,
    pub max_requests: Option<u64>,
    pub events_jsonl: Option<&'a Path>,
    pub verify_from_genesis: bool,
}

pub(crate) enum Startup {
    Caller,
    #[cfg(unix)]
    Listener,
}

/// Attempt both independent duties even when serving or checkpointing failed.
/// A failed publication at the end of an MCP request has already halted the
/// writer. Keep its committed receipt and leave destination repair to recovery.
pub(crate) fn finish_session<T>(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
    operation: Result<T, RuntimeError>,
) -> Result<T, RuntimeError> {
    let checkpoint = gw
        .check_worker_idle()
        .and_then(|()| gw.finalize_checkpoint_or_halt());
    let publication = if matches!(operation, Err(RuntimeError::CommittedExport { .. })) {
        Ok(None)
    } else {
        export_full(gw, paths)
    };
    match (operation, checkpoint, publication) {
        (Ok(value), Ok(()), Ok(_)) => Ok(value),
        (Err(error), Ok(()), Ok(_)) | (Ok(_), Err(error), Ok(_)) | (Ok(_), Ok(()), Err(error)) => {
            Err(error)
        }
        (operation, checkpoint, export) => Err(RuntimeError::Session {
            operation: operation.err().map(Box::new),
            checkpoint: checkpoint.err().map(Box::new),
            export: export.err().map(Box::new),
        }),
    }
}

fn admit_requests(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
    startup: Startup,
) -> Result<(), RuntimeError> {
    // A listener must also publish before binding an idle, clean store.
    let publish = match startup {
        Startup::Caller => gw.checkpoint_required_for_admission || gw.export_failed,
        #[cfg(unix)]
        Startup::Listener => true,
    };
    if publish {
        finish_session(gw, paths, Ok(()))?;
    }
    gw.ensure_admitting()
}

/// Lifecycle for a caller that embeds its own [`crate::GatewayServer`] instead of using
/// [`GatewayConfig::serve`]. Skipping either step leaves a store that admits nothing until the
/// next checkpoint.
#[cfg(unix)]
impl Gateway {
    /// Recover interrupted attempts, checkpoint and publish. Call before binding the listener.
    pub fn settle_before_serving(
        &mut self,
        paths: Option<ExportPaths<'_>>,
    ) -> Result<(), RuntimeError> {
        preflight_full(self, paths)?;
        self.recover_incomplete()?;
        let _ = self.recover_pending_observations()?;
        admit_requests(self, paths, Startup::Listener)
    }

    /// Checkpoint and publish after the listener stops, preserving any serving error.
    pub fn settle_after_serving<T>(
        &mut self,
        paths: Option<ExportPaths<'_>>,
        served: Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        finish_session(self, paths, served)
    }
}

impl GatewayConfig<'_> {
    pub(crate) fn check_paths(&self, extra: &[(&str, &Path)]) -> Result<(), RuntimeError> {
        let mut paths = vec![("gateway key", self.gateway_key)];
        ensure_outside_workspace("state", self.state, self.workspace).map_err(Filesystem)?;
        ensure_outside_workspace("gateway key", self.gateway_key, self.workspace)
            .map_err(Filesystem)?;
        paths.extend_from_slice(extra);
        check_state_paths(self.state, &paths).map_err(Filesystem)?;
        if let Some(exports) = self.exports {
            let rejected = |msg| RuntimeError::ExportPreflight(Box::new(Filesystem(msg)));
            for (name, path) in [
                ("export jsonl", exports.jsonl),
                ("export sidecar", exports.sidecar),
            ] {
                ensure_outside_workspace(name, path, self.workspace).map_err(rejected)?;
                paths.push((name, path));
            }
            check_state_paths(self.state, &paths).map_err(rejected)?;
        }
        Ok(())
    }

    /// Supply the SDK key loader so secrets are read only after path checks.
    pub fn open<E: Display>(
        &self,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<Gateway, RuntimeError> {
        self.open_with_genesis_check(false, load_key)
    }

    /// Open the gateway, optionally forcing full `#1..=head` genesis verification (`--verify-from-genesis`)
    /// even when a signed checkpoint snapshot exists (`Spec 0027 §3.3`).
    pub fn open_with_genesis_check<E: Display>(
        &self,
        verify_from_genesis: bool,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<Gateway, RuntimeError> {
        self.open_with_adapters_and_genesis_check(verify_from_genesis, Vec::new(), load_key)
    }

    /// Open the gateway and register domain-blind [`ResourceAdapter`] instances before recovery.
    pub fn open_with_adapters_and_genesis_check<E: Display>(
        &self,
        verify_from_genesis: bool,
        adapters: Vec<Arc<dyn ResourceAdapter>>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<Gateway, RuntimeError> {
        self.check_paths(&[])?;
        let key = load_key(self.gateway_key).map_err(|e| Filesystem(e.to_string()))?;
        let store = if verify_from_genesis {
            StateStore::open_full_genesis(self.state, &self.deployment)?
        } else {
            StateStore::open_existing(self.state, &self.deployment)?
        };
        let epoch = store.current_epoch()?;
        let executor = WorkspaceExecutor::open(self.workspace, epoch.policy().mode, "local")?;
        let clock = AnchoredClock::from_system_checked(store.clock_high_water()?)?;
        let mut gateway =
            Gateway::new(store, EvaluatorBackend::ReferenceRust, key, executor, clock)?;
        for adapter in adapters {
            gateway.register_adapter(adapter)?;
        }
        // A bad destination must never trigger recovery that mutates the log.
        preflight_full(&mut gateway, self.exports)?;
        gateway.recover_incomplete()?;
        let _ = gateway.recover_pending_observations()?;
        Ok(gateway)
    }

    /// Low-level open and explicit checkpoint commands leave the checkpoint
    /// decision to their caller. Every request adapter settles recovery first.
    pub(crate) fn open_for_requests<E: Display>(
        &self,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
        startup: Startup,
    ) -> Result<Gateway, RuntimeError> {
        self.open_for_requests_with_adapters(false, Vec::new(), load_key, startup)
    }

    pub(crate) fn open_for_requests_with_adapters<E: Display>(
        &self,
        verify_from_genesis: bool,
        adapters: Vec<Arc<dyn ResourceAdapter>>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
        startup: Startup,
    ) -> Result<Gateway, RuntimeError> {
        let mut gw =
            self.open_with_adapters_and_genesis_check(verify_from_genesis, adapters, load_key)?;
        admit_requests(&mut gw, self.exports, startup)?;
        Ok(gw)
    }

    /// Read before acquiring the gateway lock. Notify the caller after commit, before
    /// export. The observer should retain any presentation error and return normally.
    pub fn submit_file<E: Display>(
        &self,
        kind: RequestKind,
        input: &Path,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
        committed: impl FnOnce(&ActionResult),
    ) -> Result<SubmissionReport, RuntimeError> {
        self.submit_file_with_adapters(false, kind, input, Vec::new(), load_key, committed)
    }

    pub fn submit_file_with_genesis_check<E: Display>(
        &self,
        verify_from_genesis: bool,
        kind: RequestKind,
        input: &Path,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
        committed: impl FnOnce(&ActionResult),
    ) -> Result<SubmissionReport, RuntimeError> {
        self.submit_file_with_adapters(
            verify_from_genesis,
            kind,
            input,
            Vec::new(),
            load_key,
            committed,
        )
    }

    /// Submit a signed request file with additional domain-blind [`ResourceAdapter`]s registered.
    pub fn submit_file_with_adapters<E: Display>(
        &self,
        verify_from_genesis: bool,
        kind: RequestKind,
        input: &Path,
        adapters: Vec<Arc<dyn ResourceAdapter>>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
        committed: impl FnOnce(&ActionResult),
    ) -> Result<SubmissionReport, RuntimeError> {
        self.check_paths(&[("submission", input)])?;
        let bytes =
            read_bounded_regular_file(input, MAX_INPUT_BYTES, "submission").map_err(Filesystem)?;
        let mut gw = self.open_for_requests_with_adapters(
            verify_from_genesis,
            adapters,
            load_key,
            Startup::Caller,
        )?;
        let (PublishedSubmission { receipt, export }, checkpoint) = publish_submission(
            &mut gw,
            self.exports,
            |gw| match kind {
                RequestKind::Action => gw.submit_action(&bytes),
                RequestKind::Revoke => gw.submit_revoke(&bytes),
            },
            |gw, receipt| {
                let checkpoint = gw.finalize_checkpoint_or_halt();
                committed(receipt);
                checkpoint
            },
        )?;
        Ok(SubmissionReport {
            receipt,
            checkpoint,
            export,
        })
    }

    pub fn execute_session_decision<E: Display>(
        &self,
        session_store: &crate::local_session::LocalSessionStore,
        params: crate::local_session::SessionDecisionParams<'_>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<(crate::local_session::LocalSessionView, SubmissionReport), RuntimeError> {
        ensure_outside_workspace("session store", session_store.root_path(), self.workspace)
            .map_err(Filesystem)?;
        ensure_outside_workspace("state", self.state, session_store.root_path())
            .map_err(Filesystem)?;
        self.check_paths(&[])?;
        let mut gw = self.open_for_requests(load_key, Startup::Caller)?;
        gw.register_adapter(std::sync::Arc::new(
            crate::local_session::LocalWorkspaceRevisionAdapter::with_sqlite_state(
                session_store.clone(),
                self.state.to_path_buf(),
            ),
        ))?;
        let mut view_slot = None;
        let (PublishedSubmission { receipt, export }, checkpoint) = publish_submission(
            &mut gw,
            self.exports,
            |gw| {
                let (view, res) = crate::local_session::submit_reviewed_session_decision(
                    session_store,
                    gw,
                    params,
                )?;
                view_slot = Some(view);
                Ok(res)
            },
            |gw, _| gw.finalize_checkpoint_or_halt(),
        )?;
        let view = view_slot.ok_or(RuntimeError::Conflict("missing session view"))?;
        Ok((
            view,
            SubmissionReport {
                receipt,
                checkpoint,
                export,
            },
        ))
    }

    #[cfg(unix)]
    pub fn serve<E: Display>(
        &self,
        socket: &Path,
        mode: u32,
        max_requests: Option<u64>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<u64, RuntimeError> {
        self.serve_with_events(socket, mode, max_requests, None, load_key)
    }

    #[cfg(unix)]
    pub fn serve_with_events<E: Display>(
        &self,
        socket: &Path,
        mode: u32,
        max_requests: Option<u64>,
        events_jsonl: Option<&Path>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<u64, RuntimeError> {
        self.serve_with_options(socket, mode, max_requests, events_jsonl, false, load_key)
    }

    #[cfg(unix)]
    pub fn serve_with_options<E: Display>(
        &self,
        socket: &Path,
        mode: u32,
        max_requests: Option<u64>,
        events_jsonl: Option<&Path>,
        verify_from_genesis: bool,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<u64, RuntimeError> {
        self.serve_with_adapters(
            ServeOptions {
                socket,
                mode,
                max_requests,
                events_jsonl,
                verify_from_genesis,
            },
            Vec::new(),
            load_key,
        )
    }

    /// Serve gateway IPC requests with domain-blind [`ResourceAdapter`]s registered before recovery.
    #[cfg(unix)]
    pub fn serve_with_adapters<E: Display>(
        &self,
        opts: ServeOptions<'_>,
        adapters: Vec<Arc<dyn ResourceAdapter>>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<u64, RuntimeError> {
        let mut checks = vec![("socket", opts.socket)];
        if let Some(ev) = opts.events_jsonl {
            ensure_outside_workspace("events jsonl", ev, self.workspace).map_err(Filesystem)?;
            checks.push(("events jsonl", ev));
        }
        self.check_paths(&checks)?;
        ensure_outside_workspace("socket", opts.socket, self.workspace).map_err(Filesystem)?;
        let mut gw = self.open_for_requests_with_adapters(
            opts.verify_from_genesis,
            adapters,
            load_key,
            Startup::Listener,
        )?;
        let exports = self.exports.map(|p| crate::ServerExportConfig {
            jsonl_path: p.jsonl.to_owned(),
            sidecar_path: p.sidecar.to_owned(),
        });
        let server = crate::GatewayServer::bind_with_events(
            &gw,
            opts.socket,
            opts.mode,
            exports,
            opts.events_jsonl,
        )?;
        let served = server.serve(&mut gw, opts.max_requests);
        match finish_session(&mut gw, self.exports, served) {
            Ok(count) => {
                server.flush_pending_events_checked(&gw)?;
                Ok(count)
            }
            Err(err) => {
                let _ = server.flush_pending_events_checked(&gw);
                Err(err)
            }
        }
    }

    pub fn checkpoint<E: Display>(
        &self,
        anchor: Option<&Path>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<Checkpoint, RuntimeError> {
        self.checkpoint_with_genesis_check(false, anchor, load_key)
    }

    pub fn checkpoint_with_genesis_check<E: Display>(
        &self,
        verify_from_genesis: bool,
        anchor: Option<&Path>,
        load_key: impl FnOnce(&Path) -> Result<KeyPair, E>,
    ) -> Result<Checkpoint, RuntimeError> {
        if let Some(a) = anchor {
            ensure_outside_workspace("anchor", a, self.workspace).map_err(Filesystem)?;
            self.check_paths(&[("anchor", a)])?;
        } else {
            self.check_paths(&[])?;
        }
        let mut reserved =
            ReservedOutputs::new(&[("state", self.state), ("gateway key", self.gateway_key)])
                .map_err(Filesystem)?;
        if let Some(paths) = self.exports {
            reserved
                .reserve("export jsonl", paths.jsonl, true, true)
                .map_err(Filesystem)?;
            reserved
                .reserve("export sidecar", paths.sidecar, true, true)
                .map_err(Filesystem)?;
        }
        if let Some(path) = anchor {
            parse_existing_anchor_pair(path).map_err(Filesystem)?;
            reserved
                .reserve("anchor", path, true, true)
                .map_err(Filesystem)?;
        }
        reserved
            .verify_not_db_companion(self.state)
            .map_err(Filesystem)?;
        let mut gw = self.open_with_genesis_check(verify_from_genesis, load_key)?;
        if let Some(path) = anchor
            && let Some((idx, hash)) = parse_existing_anchor_pair(path).map_err(Filesystem)?
        {
            gw.store().verify_anchor_matches_log(idx, &hash)?;
        }
        publish_checkpoint_and_anchor(&mut gw, self.exports, anchor, reserved, |_| Ok(()))
    }
}

pub(crate) fn preflight(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
) -> Result<(), RuntimeError> {
    if let Some(paths) = paths {
        gw.preflight_exports_or_halt(paths.jsonl, paths.sidecar)
            .map_err(|e| RuntimeError::ExportPreflight(Box::new(e)))?;
    }
    Ok(())
}

pub(crate) fn preflight_full(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
) -> Result<(), RuntimeError> {
    if let Some(paths) = paths {
        gw.preflight_exports_full_or_halt(paths.jsonl, paths.sidecar)
            .map_err(|e| RuntimeError::ExportPreflight(Box::new(e)))?;
    }
    Ok(())
}

pub(crate) fn export(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
) -> Result<Option<u64>, RuntimeError> {
    paths
        .map(|p| gw.export_bundle(p.jsonl, p.sidecar))
        .transpose()
}

pub(crate) fn export_full(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
) -> Result<Option<u64>, RuntimeError> {
    paths
        .map(|p| gw.export_bundle_full(p.jsonl, p.sidecar))
        .transpose()
}

fn publish_checkpoint_and_anchor(
    gw: &mut Gateway,
    paths: Option<ExportPaths<'_>>,
    anchor: Option<&Path>,
    mut reserved: ReservedOutputs,
    before_anchor: impl FnOnce(&ReservedOutputs) -> Result<(), RuntimeError>,
) -> Result<Checkpoint, RuntimeError> {
    let (idx, hash) = gw.append_checkpoint()?;
    let failed = |exports_published, source| RuntimeError::Publication {
        index: idx,
        hash: Box::new(hash),
        exports_published,
        source: Box::new(source),
    };
    export_full(gw, paths).map_err(|e| failed(false, e))?;
    // Never unlink a committed export if a later anchor publication fails.
    reserved.release_cleanup("export jsonl");
    reserved.release_cleanup("export sidecar");
    if let Some(path) = anchor {
        before_anchor(&reserved)
            .and_then(|()| publish_anchor(&mut reserved, path, idx, &hash))
            .map_err(|source| failed(paths.is_some(), source))?;
    }
    reserved.commit();
    Ok(Checkpoint { index: idx, hash })
}

fn publish_anchor(
    reserved: &mut ReservedOutputs,
    anchor_path: &Path,
    idx: u64,
    hash: &[u8; 64],
) -> Result<(), RuntimeError> {
    let anchor_str = format!("{idx} {}\n", to_hex(hash));
    // Verify existing anchor descriptor hasn't drifted (mode/nlink/inode), then publish
    // atomically via temp file + sync_all + rename + parent fsync so EFBIG or write errors
    // never truncate or corrupt the prior valid anchor (P1-6).
    reserved.verify_still_linked("anchor").map_err(Filesystem)?;
    crate::files::publish_atomic("anchor", anchor_path, anchor_str.as_bytes(), || {
        reserved.verify_still_linked("anchor").map_err(Filesystem)
    })?;
    reserved.release_cleanup("anchor");

    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    use capgate_protocol::{EnforcementMode, ObjectId, SuiteId};

    #[cfg(unix)]
    #[test]
    fn checkpoint_preserves_published_exports_on_anchor_failure_and_cleans_unpublished() {
        use capgate_crypto::trust_digest;
        use capgate_protocol::{
            PolicyRecord, ProfileId, SCHEMA_VERSION, TrustBundle, TrustEntry, TrustRole,
        };
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "capgate-runtime-reserved-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let db = dir.join("cp.db");

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw_secret = gw_key.to_secret_bytes();
        let deployment = Deployment {
            audience: capgate_protocol::CanonicalName::parse("svc.example").unwrap(),
            workspace: ObjectId::from_bytes([0x44; 16]).unwrap(),
        };
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root_key.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw_key.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let trust = TrustBundle { epoch: 1, entries };
        let policy = PolicyRecord {
            deployment: deployment.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
            observation: None,
        };
        let epoch1 = ValidatedEpoch::validate(policy, trust).unwrap();
        let store = StateStore::provision_with_root(&db, &epoch1, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret).unwrap(),
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();

        let j = dir.join("audit.jsonl");
        let s = dir.join("sidecar.bin");
        let a = dir.join("anchor.txt");
        let unpub = dir.join("unpublished.txt");

        let paths = ExportPaths {
            jsonl: &j,
            sidecar: &s,
        };
        let mut reserved = ReservedOutputs::new(&[]).unwrap();
        reserved.reserve("export jsonl", &j, true, true).unwrap();
        reserved.reserve("export sidecar", &s, true, true).unwrap();
        reserved.reserve("anchor", &a, true, true).unwrap();
        reserved.reserve("unpublished", &unpub, true, true).unwrap();

        let log_len_before = gw.store().load_log_records().unwrap().len();

        // Exercise the exact production checkpoint publication function, injecting anchor chmod
        // failure AFTER export and BEFORE anchor write. Moving or removing EITHER
        // release_cleanup call causes this test to fail immediately.
        let res = publish_checkpoint_and_anchor(&mut gw, Some(paths), Some(&a), reserved, |r| {
            assert!(
                !r.owns_cleanup("export jsonl"),
                "JSONL cleanup must be released before anchor write"
            );
            assert!(
                !r.owns_cleanup("export sidecar"),
                "sidecar cleanup must be released before anchor write"
            );
            assert!(
                r.owns_cleanup("anchor"),
                "anchor cleanup must remain active until commit"
            );
            std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| Filesystem(e.to_string()))
        });
        let err = res.expect_err("expected anchor 0644 drift to fail checkpoint");
        assert!(
            matches!(
                err,
                RuntimeError::Publication {
                    exports_published: true,
                    ..
                }
            ) && matches!(&err,RuntimeError::Publication{source,..} if matches!(source.as_ref(),RuntimeError::Filesystem(_))),
            "expected anchor mode 0600 error, got: {err}"
        );
        let records = gw.store().load_log_records().unwrap();
        assert_eq!(
            records.len(),
            log_len_before + 1,
            "checkpoint must append exactly one record"
        );
        let (last_domain, _, _) =
            capgate_protocol::ParsedRecord::peek_header(records.last().unwrap()).unwrap();
        assert_eq!(last_domain, capgate_protocol::RecordDomain::Checkpoint);

        // Published JSONL/sidecar remain intact and match SQLite byte-for-byte; anchor and
        // unpublished reservations are removed on Drop.
        assert!(
            !a.exists(),
            "failed anchor reservation should be cleaned up"
        );
        assert!(
            !unpub.exists(),
            "unpublished reservation should be cleaned up"
        );
        assert!(!gw.store().is_export_halted().unwrap());
        let ref_j = dir.join("ref.jsonl");
        let ref_s = dir.join("ref.bin");
        gw.export_bundle(&ref_j, &ref_s).unwrap();
        assert_eq!(std::fs::read(&j).unwrap(), std::fs::read(&ref_j).unwrap());
        assert_eq!(std::fs::read(&s).unwrap(), std::fs::read(&ref_s).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
