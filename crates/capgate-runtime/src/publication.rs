//! Path validation, durable export pins and publication of the audit pair.
use super::*;
use std::path::PathBuf;

/// Canonical destinations that passed the workspace, store, pin and alias
/// checks. The filesystem can still change, so check identity again at each
/// publication boundary.
struct ExportBundle {
    jsonl: PathBuf,
    sidecar: PathBuf,
}

use crate::state::ExportVerifyMode;

impl ExportBundle {
    fn publish(&self, store: &mut StateStore, mode: ExportVerifyMode) -> Result<u64, RuntimeError> {
        let count = store.sync_jsonl_export(&self.jsonl, mode)?;
        // Creating JSONL can reveal an alias on a case-insensitive filesystem.
        ensure_distinct_export_files(&self.jsonl, &self.sidecar)?;
        store.validate_existing_sidecar_for_deployment(&self.sidecar)?;
        #[cfg(test)]
        recovery_tests::boundary("jsonl");
        let sidecar = store.sidecar_for_export()?;
        let skip_sidecar_rewrite = mode == ExportVerifyMode::Incremental
            && store.sidecar_matches_published(&self.sidecar, &sidecar)?;
        if skip_sidecar_rewrite {
            #[cfg(test)]
            recovery_tests::boundary("sidecar");
        } else {
            crate::files::publish_atomic("sidecar", &self.sidecar, &sidecar, || {
                #[cfg(test)]
                recovery_tests::boundary("sidecar");
                Ok(())
            })?;
            store.record_published_sidecar(&self.sidecar, &sidecar);
            let jsonl_parent = self.jsonl.parent().unwrap_or_else(|| Path::new("."));
            if Some(jsonl_parent) != self.sidecar.parent() {
                sync_dir_fsync(jsonl_parent)
                    .map_err(|e| RuntimeError::State(format!("sync JSONL directory: {e}")))?;
            }
        }
        ensure_distinct_export_files(&self.jsonl, &self.sidecar)?;
        Ok(count)
    }
}

// Preserve recoverable destinations across retries, including one whose parent
// has yet to be created. Never introduce a new pin for a changed leaf.
fn recovery_pin<'a>(error: &CanonError, normalized: &'a [u8]) -> Option<&'a [u8]> {
    match error {
        CanonError::MissingDir(_) | CanonError::Transient(_) => Some(normalized),
        CanonError::ChangedLeaf(_) | CanonError::Unusable(_) => None,
    }
}

fn other_destination_pin<'a>(path: &Path, normalized: &'a [u8]) -> Option<&'a [u8]> {
    match canonical_export_path_classified(path) {
        Ok(_) => Some(normalized),
        Err(err) => recovery_pin(&err, normalized),
    }
}

impl Gateway {
    fn export_pair(
        &self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<(std::path::PathBuf, std::path::PathBuf), RuntimeError> {
        self.store.ensure_not_store_path(jsonl_path)?;
        self.store.ensure_not_store_path(sidecar_path)?;
        self.ensure_workspace_unmoved_and_outside(&[jsonl_path, sidecar_path])?;
        let canon_j = canonical_export_path(jsonl_path)?;
        let canon_s = canonical_export_path(sidecar_path)?;
        self.store.ensure_not_store_path(&canon_j)?;
        self.store.ensure_not_store_path(&canon_s)?;
        self.ensure_workspace_unmoved_and_outside(&[&canon_j, &canon_s])?;
        ensure_distinct_export_files(&canon_j, &canon_s)?;
        Ok((canon_j, canon_s))
    }

    fn check_export_pins(&self, jsonl: &Path, sidecar: Option<&Path>) -> Result<(), RuntimeError> {
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, pin_s) = self.store.pinned_export_paths()?;
            if let Some(pj) = pin_j
                && !matches_pinned_path(&pj, jsonl)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
            if let (Some(ps), Some(path)) = (pin_s, sidecar)
                && !matches_pinned_path(&ps, path)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned sidecar path".into(),
                ));
            }
        }
        Ok(())
    }

    /// Reconcile stored export pins on a halted store before accepting recovery:
    /// - Verifies every pinned path stays outside the store and bound workspace BEFORE probing
    ///   (preserving original pins on redirection).
    /// - Preserves pins and propagates errors on transient I/O failures (e.g., `EACCES`).
    /// - Handles both paired pins `(Some, Some)` and lone pins `(Some, None)` / `(None, Some)`.
    /// - Clears ONLY the offending slot for confirmed impossible pairs (`PairAlias`) or
    ///   definitively unusable paths (`ENAMETOOLONG`, `ENOTDIR`, companion alias), keeping
    ///   `export_halted = true`.
    pub fn reconcile_stored_alias_pins(&mut self) -> Result<(), RuntimeError> {
        if !self.store.is_export_halted()? {
            return Ok(());
        }
        let (pin_j, pin_s) = self.store.pinned_export_paths()?;
        let reserved = self.store.reserved_companion_paths();
        match (pin_j, pin_s) {
            (None, None) => Ok(()),
            (Some(pin), None) | (None, Some(pin)) => {
                let path = bytes_to_path(&pin);
                self.store.ensure_not_store_path(&path)?;
                self.ensure_workspace_unmoved_and_outside(&[&path])?;
                ensure_no_parent_symlink_or_nondir(&path)?;
                ensure_single_link_if_exists(&path)?;
                match canonical_export_path_classified(&path) {
                    Ok(canonical) => {
                        self.store.ensure_not_store_path(&canonical)?;
                        self.ensure_workspace_unmoved_and_outside(&[&canonical])?;
                        match probe_single_not_companion(&canonical, &reserved) {
                            Ok(()) => Ok(()),
                            Err(SingleProbeError::Unusable(_)) => {
                                self.store.set_export_halted(true, None, None)
                            }
                            Err(SingleProbeError::Transient(e)) => Err(e),
                        }
                    }
                    Err(CanonError::MissingDir(_)) => Ok(()),
                    Err(CanonError::ChangedLeaf(_)) => Err(RuntimeError::Conflict(
                        "pinned export path changed to a symlink, directory, or non-regular file",
                    )),
                    Err(CanonError::Unusable(_)) => self.store.set_export_halted(true, None, None),
                    Err(CanonError::Transient(e)) => Err(e),
                }
            }
            (Some(pj), Some(ps)) => {
                let jp = bytes_to_path(&pj);
                let sp = bytes_to_path(&ps);
                self.store.ensure_not_store_path(&jp)?;
                self.store.ensure_not_store_path(&sp)?;
                self.ensure_workspace_unmoved_and_outside(&[&jp, &sp])?;
                ensure_no_parent_symlink_or_nondir(&jp)?;
                ensure_no_parent_symlink_or_nondir(&sp)?;
                ensure_single_link_if_exists(&jp)?;
                ensure_single_link_if_exists(&sp)?;
                let res_j = canonical_export_path_classified(&jp);
                let res_s = canonical_export_path_classified(&sp);
                if let Ok(ref cj) = res_j {
                    self.store.ensure_not_store_path(cj)?;
                    self.ensure_workspace_unmoved_and_outside(&[cj.as_path()])?;
                }
                if let Ok(ref cs) = res_s {
                    self.store.ensure_not_store_path(cs)?;
                    self.ensure_workspace_unmoved_and_outside(&[cs.as_path()])?;
                }
                match (res_j, res_s) {
                    (Err(CanonError::ChangedLeaf(_)), _) | (_, Err(CanonError::ChangedLeaf(_))) => {
                        Err(RuntimeError::Conflict(
                            "pinned export path changed to a symlink, directory, or non-regular file",
                        ))
                    }
                    (Err(CanonError::Transient(e)), _) | (_, Err(CanonError::Transient(e))) => {
                        Err(e)
                    }
                    (Ok(cj), Ok(cs)) => match probe_distinct_export_files(&cj, &cs, &reserved) {
                        Ok(()) => Ok(()),
                        Err(ProbeError::PairAlias(_)) => {
                            // Preserve the original JSONL pin bytes when clearing the impossible sidecar pin.
                            self.store.set_export_halted(true, Some(&pj), None)
                        }
                        Err(ProbeError::UnusableJsonl(_)) => {
                            self.store.set_export_halted(true, None, Some(&ps))
                        }
                        Err(ProbeError::UnusableSidecar(_)) => {
                            self.store.set_export_halted(true, Some(&pj), None)
                        }
                        Err(ProbeError::Transient(e)) => Err(e),
                    },
                    (j_r, s_r) => {
                        let next_j = match j_r {
                            Err(CanonError::Unusable(_)) => None,
                            _ => Some(pj.as_slice()),
                        };
                        let next_s = match s_r {
                            Err(CanonError::Unusable(_)) => None,
                            _ => Some(ps.as_slice()),
                        };
                        if next_j.is_none() || next_s.is_none() {
                            self.store.set_export_halted(true, next_j, next_s)?;
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    /// Validate export targets before recovery/dispatch (no writes or halts performed).
    pub fn validate_export_targets(
        &self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<(), RuntimeError> {
        let (canon_j, canon_s) = self.export_pair(jsonl_path, sidecar_path)?;
        self.store
            .preflight_jsonl_export(&canon_j, ExportVerifyMode::Full)
            .map_err(ExportPreflightError::into_runtime)?;
        self.validate_sidecar_pair(&canon_j, &canon_s)
    }

    fn validate_sidecar_pair(&self, canon_j: &Path, canon_s: &Path) -> Result<(), RuntimeError> {
        self.store
            .validate_existing_sidecar_for_deployment(canon_s)?;
        let s_parent = canon_s.parent().unwrap_or_else(|| Path::new("."));
        let sp_meta = std::fs::symlink_metadata(s_parent)
            .map_err(|e| RuntimeError::State(format!("stat sidecar parent: {e}")))?;
        if !sp_meta.file_type().is_dir() {
            return Err(RuntimeError::State(
                "sidecar parent path is not a directory".into(),
            ));
        }
        // Kernel create_new probe catches Unicode case-folding / NFC-NFD aliases (élog/Élog,
        // café0.db/CAFÉ0.DB-journal) and path errors (ENAMETOOLONG) before dispatch.
        probe_distinct_export_files(canon_j, canon_s, &self.store.reserved_companion_paths())
            .map_err(ProbeError::into_runtime)?;
        self.check_export_pins(canon_j, Some(canon_s))?;
        Ok(())
    }

    /// Validate export targets before recovery/dispatch, and if an existing JSONL export has a
    /// confirmed prefix/content conflict, durably halt admissions and pin the destination pair
    /// until reconciled (§4.D.2). Uses incremental anchor+tail verification between full scans.
    pub fn preflight_exports_or_halt(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<(), RuntimeError> {
        self.preflight_exports_with_mode(jsonl_path, sidecar_path, ExportVerifyMode::Incremental)
    }

    /// Full byte-0 variant of [`Self::preflight_exports_or_halt`] used at gateway/session start.
    pub fn preflight_exports_full_or_halt(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<(), RuntimeError> {
        self.preflight_exports_with_mode(jsonl_path, sidecar_path, ExportVerifyMode::Full)
    }

    fn preflight_exports_with_mode(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
        mode: ExportVerifyMode,
    ) -> Result<(), RuntimeError> {
        let (canon_j, canon_s) = self.export_pair(jsonl_path, sidecar_path)?;
        if let Err(err) = self.store.preflight_jsonl_export(&canon_j, mode) {
            match err {
                ExportPreflightError::PrefixConflict(e) => {
                    // Check existing pins FIRST before halting so a failed preflight(B, other)
                    // on a JSONL-only halt for A never fills an empty sidecar slot!
                    self.check_export_pins(&canon_j, Some(&canon_s))?;
                    let cj_b = path_to_bytes(&canon_j);
                    let cs_b = path_to_bytes(&canon_s);
                    let sidecar_pin = if self
                        .store
                        .validate_existing_sidecar_for_deployment(&canon_s)
                        .is_ok()
                    {
                        Some(cs_b.as_slice())
                    } else {
                        None
                    };
                    self.halt_with_error(Some(&cj_b), sidecar_pin)?;
                    return Err(e);
                }
                ExportPreflightError::InvalidTarget(e) => return Err(e),
            }
        }
        self.validate_sidecar_pair(&canon_j, &canon_s)
    }

    pub fn sync_jsonl_export(&mut self, export_path: &Path) -> Result<u64, RuntimeError> {
        self.store.ensure_not_store_path(export_path)?;
        // Reject paths inside the workspace (including missing descendants) BEFORE pinning.
        self.ensure_workspace_unmoved_and_outside(&[export_path])?;
        let norm_j = normalize_export_path_lossless(export_path)?;
        let norm_j_b = path_to_bytes(&norm_j);
        // Check existing pins BEFORE halting or updating any pin.
        self.check_export_pins(&norm_j, None)?;
        // Classify the ORIGINAL path first so final symlinks are never followed by normalization.
        let canon = match canonical_export_path_classified(export_path) {
            Ok(p) => p,
            Err(err) => {
                self.halt_with_error(recovery_pin(&err, &norm_j_b), None)?;
                return Err(err.into_runtime());
            }
        };
        self.store.ensure_not_store_path(&canon)?;
        ensure_outside_workspace_dir(&canon, self.executor.root_path())?;
        let canon_b = path_to_bytes(&canon);
        if let Err(probe_err) =
            probe_single_not_companion(&canon, &self.store.reserved_companion_paths())
        {
            match probe_err {
                SingleProbeError::Unusable(e) => {
                    // Keep admission halted without pinning an unusable target (e.g. companion alias or ENAMETOOLONG).
                    self.halt_with_error(None, None)?;
                    return Err(e);
                }
                SingleProbeError::Transient(e) => {
                    // Preserve existing pins (or pin intended path if unset) on transient I/O errors.
                    self.halt_with_error(Some(&canon_b), None)?;
                    return Err(e);
                }
            }
        }
        self.check_export_pins(&canon, None)?;
        match self
            .store
            .sync_jsonl_export(&canon, ExportVerifyMode::Incremental)
        {
            Ok(count) => Ok(count),
            Err(e) => {
                self.halt_with_error(Some(&canon_b), None)?;
                Err(e)
            }
        }
    }

    fn halt_with_error(
        &mut self,
        jsonl_pin: Option<&[u8]>,
        sidecar_pin: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
        self.export_failed = true;
        let (existing_j, existing_s) = self.store.pinned_export_paths()?;
        // Never replace an existing pin with a different path until the first conflict is reconciled.
        let jp = existing_j.as_deref().or(jsonl_pin);
        let sp = existing_s.as_deref().or(sidecar_pin);
        self.store.set_export_halted(true, jp, sp)
    }

    /// Export audit JSONL and sidecar bundle using incremental verification between full scans
    /// (`Spec 0035 §3.1`); rejects symlinks/aliases before writing, requires halted recovery to
    /// reconcile pinned destination(s), writes sidecar atomically (`0600`), and clears halt ONLY
    /// once both succeed.
    pub fn export_bundle(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<u64, RuntimeError> {
        self.export_bundle_with_mode(jsonl_path, sidecar_path, ExportVerifyMode::Incremental)
    }

    /// Full byte-0 verification variant of [`Self::export_bundle`] used at session end and
    /// explicit checkpoints (`Spec 0035 §3.1`).
    pub fn export_bundle_full(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<u64, RuntimeError> {
        self.export_bundle_with_mode(jsonl_path, sidecar_path, ExportVerifyMode::Full)
    }

    fn export_bundle_with_mode(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
        mode: ExportVerifyMode,
    ) -> Result<u64, RuntimeError> {
        #[cfg(test)]
        if recovery_tests::publication::BREAK_EXPORT.replace(false) {
            std::fs::create_dir(sidecar_path)
                .map_err(|e| RuntimeError::State(format!("inject break export: {e}")))?;
        }

        let bundle = self.prepare_bundle(jsonl_path, sidecar_path)?;
        // Once writing starts, every publication failure has the same recovery
        // contract. Keep both destinations pinned until both are durable.
        match bundle.publish(&mut self.store, mode) {
            Ok(count) => {
                if self.export_failed
                    || self.store.is_export_halted()?
                    || self.store.pinned_export_paths()? != (None, None)
                {
                    self.store.set_export_halted(false, None, None)?;
                }
                self.export_failed = false;
                Ok(count)
            }
            Err(error) => {
                self.halt_with_error(
                    Some(&path_to_bytes(&bundle.jsonl)),
                    Some(&path_to_bytes(&bundle.sidecar)),
                )?;
                Err(error)
            }
        }
    }

    fn prepare_bundle(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<ExportBundle, RuntimeError> {
        self.store.ensure_not_store_path(jsonl_path)?;
        self.store.ensure_not_store_path(sidecar_path)?;
        // Reject paths inside the workspace (including missing descendants) BEFORE pinning.
        self.ensure_workspace_unmoved_and_outside(&[jsonl_path, sidecar_path])?;
        self.reconcile_stored_alias_pins()?;
        let norm_j = normalize_export_path_lossless(jsonl_path)?;
        let norm_s = normalize_export_path_lossless(sidecar_path)?;
        let norm_j_b = path_to_bytes(&norm_j);
        let norm_s_b = path_to_bytes(&norm_s);
        // Check existing pins FIRST before ANY alias check or pin mutation so an unrelated
        // export_bundle(B, B) cannot populate an empty sidecar slot after a JSONL-only halt!
        self.check_export_pins(&norm_j, Some(&norm_s))?;
        // When JSONL and sidecar alias each other (e.g. export_bundle(A, A) or casebundle/CASEBUNDLE),
        // validate A before pinning: pin ONLY the JSONL path if A is usable (or recoverable missing dir /
        // transient I/O) so admission stays halted while allowing recovery with (A, A.sidecar).
        if let Err(e) = ensure_distinct_export_files(&norm_j, &norm_s) {
            let pin_bytes: Option<Vec<u8>> = match canonical_export_path_classified(jsonl_path) {
                Ok(cj) => {
                    match probe_single_not_companion(&cj, &self.store.reserved_companion_paths()) {
                        Ok(()) | Err(SingleProbeError::Transient(_)) => Some(path_to_bytes(&cj)),
                        Err(SingleProbeError::Unusable(_)) => None,
                    }
                }
                Err(err) => recovery_pin(&err, &norm_j_b).map(<[u8]>::to_vec),
            };
            self.halt_with_error(pin_bytes.as_deref(), None)?;
            return Err(e);
        }
        // Classify the ORIGINAL paths first so final symlinks are never followed by normalization.
        let canon_jsonl = match canonical_export_path_classified(jsonl_path) {
            Ok(p) => p,
            Err(err) => {
                self.halt_with_error(
                    recovery_pin(&err, &norm_j_b),
                    other_destination_pin(sidecar_path, &norm_s_b),
                )?;
                return Err(err.into_runtime());
            }
        };
        let canon_sidecar = match canonical_export_path_classified(sidecar_path) {
            Ok(p) => p,
            Err(err) => {
                let cj_b = path_to_bytes(&canon_jsonl);
                self.halt_with_error(
                    other_destination_pin(&canon_jsonl, &cj_b),
                    recovery_pin(&err, &norm_s_b),
                )?;
                return Err(err.into_runtime());
            }
        };
        self.store.ensure_not_store_path(&canon_jsonl)?;
        self.store.ensure_not_store_path(&canon_sidecar)?;
        ensure_outside_workspace_dir(&canon_jsonl, self.executor.root_path())?;
        ensure_outside_workspace_dir(&canon_sidecar, self.executor.root_path())?;
        let cj_b = path_to_bytes(&canon_jsonl);
        let cs_b = path_to_bytes(&canon_sidecar);
        if let Err(probe_err) = probe_distinct_export_files(
            &canon_jsonl,
            &canon_sidecar,
            &self.store.reserved_companion_paths(),
        ) {
            self.halt_after_probe(&probe_err, &cj_b, &cs_b)?;
            return Err(probe_err.into_runtime());
        }
        if let Err(e) = ensure_distinct_export_files(&canon_jsonl, &canon_sidecar) {
            self.halt_with_error(Some(&cj_b), None)?;
            return Err(e);
        }

        self.check_export_pins(&canon_jsonl, Some(&canon_sidecar))?;

        Ok(ExportBundle {
            jsonl: canon_jsonl,
            sidecar: canon_sidecar,
        })
    }

    /// A failed probe happens before writing. Preserve original pins on
    /// transient failures and only discard a proven unusable destination.
    fn halt_after_probe(
        &mut self,
        err: &ProbeError,
        jsonl: &[u8],
        sidecar: &[u8],
    ) -> Result<(), RuntimeError> {
        self.export_failed = true;
        let (pin_j, pin_s) = self.store.pinned_export_paths()?;
        let (j, s) = (pin_j.as_deref(), pin_s.as_deref());
        let pins = match err {
            ProbeError::PairAlias(_) if j == Some(jsonl) && s == Some(sidecar) => (j, None),
            ProbeError::PairAlias(_) => (j.or(Some(jsonl)), s),
            ProbeError::UnusableJsonl(_) => (j.filter(|p| *p != jsonl), s),
            ProbeError::UnusableSidecar(_) => (j, s.filter(|p| *p != sidecar)),
            ProbeError::Transient(_) => (j.or(Some(jsonl)), s.or(Some(sidecar))),
        };
        self.store.set_export_halted(true, pins.0, pins.1)
    }
}
