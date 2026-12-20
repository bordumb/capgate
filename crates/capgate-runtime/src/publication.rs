//! Path validation, durable export pins and publication of the audit pair.
use super::*;

impl Gateway {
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
            (Some(pj), None) => {
                let jp = bytes_to_path(&pj);
                self.store.ensure_not_store_path(&jp)?;
                self.ensure_workspace_unmoved_and_outside(&[&jp])?;
                ensure_no_parent_symlink_or_nondir(&jp)?;
                ensure_single_link_if_exists(&jp)?;
                match canonical_export_path_classified(&jp) {
                    Ok(cj) => {
                        self.store.ensure_not_store_path(&cj)?;
                        self.ensure_workspace_unmoved_and_outside(&[&cj])?;
                        match probe_single_not_companion(&cj, &reserved) {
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
            (None, Some(ps)) => {
                let sp = bytes_to_path(&ps);
                self.store.ensure_not_store_path(&sp)?;
                self.ensure_workspace_unmoved_and_outside(&[&sp])?;
                ensure_no_parent_symlink_or_nondir(&sp)?;
                ensure_single_link_if_exists(&sp)?;
                match canonical_export_path_classified(&sp) {
                    Ok(cs) => {
                        self.store.ensure_not_store_path(&cs)?;
                        self.ensure_workspace_unmoved_and_outside(&[&cs])?;
                        match probe_single_not_companion(&cs, &reserved) {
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
        self.store.ensure_not_store_path(jsonl_path)?;
        self.store.ensure_not_store_path(sidecar_path)?;
        self.ensure_workspace_unmoved_and_outside(&[jsonl_path, sidecar_path])?;
        let canon_j = canonical_export_path(jsonl_path)?;
        let canon_s = canonical_export_path(sidecar_path)?;
        self.store.ensure_not_store_path(&canon_j)?;
        self.store.ensure_not_store_path(&canon_s)?;
        self.ensure_workspace_unmoved_and_outside(&[&canon_j, &canon_s])?;
        ensure_distinct_export_files(&canon_j, &canon_s)?;
        self.store
            .preflight_jsonl_export(&canon_j)
            .map_err(ExportPreflightError::into_runtime)?;
        self.store
            .validate_existing_sidecar_for_deployment(&canon_s)?;
        let s_parent = canon_s.parent().unwrap_or_else(|| Path::new("."));
        let sp_meta = std::fs::symlink_metadata(s_parent)
            .map_err(|e| RuntimeError::State(format!("stat sidecar parent: {e}")))?;
        if !sp_meta.file_type().is_dir() {
            return Err(RuntimeError::State(
                "sidecar parent path is not a directory".into(),
            ));
        }
        match std::fs::symlink_metadata(&canon_s) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.file_type().is_file() {
                    return Err(RuntimeError::State(
                        "sidecar destination must be an ordinary non-symlink file".into(),
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if m.nlink() != 1 {
                        return Err(RuntimeError::State(
                            "sidecar destination must not have multiple hard links".into(),
                        ));
                    }
                    if (m.permissions().mode() & 0o777) != 0o600 {
                        return Err(RuntimeError::State(
                            "sidecar destination must have exact mode 0600".into(),
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(RuntimeError::State(format!("stat sidecar: {e}"))),
        }
        // Kernel create_new probe catches Unicode case-folding / NFC-NFD aliases (élog/Élog,
        // café0.db/CAFÉ0.DB-journal) and path errors (ENAMETOOLONG) before dispatch.
        probe_distinct_export_files(&canon_j, &canon_s, &self.store.reserved_companion_paths())
            .map_err(ProbeError::into_runtime)?;
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, pin_s) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &canon_j)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
            if let Some(ref ps) = pin_s
                && !matches_pinned_path(ps, &canon_s)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned sidecar path".into(),
                ));
            }
        }
        Ok(())
    }

    /// Validate export targets before recovery/dispatch, and if an existing JSONL export has a
    /// confirmed prefix/content conflict, durably halt admissions and pin the destination pair
    /// until reconciled (§4.D.2).
    pub fn preflight_exports_or_halt(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<(), RuntimeError> {
        self.store.ensure_not_store_path(jsonl_path)?;
        self.store.ensure_not_store_path(sidecar_path)?;
        self.ensure_workspace_unmoved_and_outside(&[jsonl_path, sidecar_path])?;
        let canon_j = canonical_export_path(jsonl_path)?;
        let canon_s = canonical_export_path(sidecar_path)?;
        self.store.ensure_not_store_path(&canon_j)?;
        self.store.ensure_not_store_path(&canon_s)?;
        self.ensure_workspace_unmoved_and_outside(&[&canon_j, &canon_s])?;
        ensure_distinct_export_files(&canon_j, &canon_s)?;
        if let Err(err) = self.store.preflight_jsonl_export(&canon_j) {
            match err {
                ExportPreflightError::PrefixConflict(e) => {
                    // Check existing pins FIRST before halting so a failed preflight(B, other)
                    // on a JSONL-only halt for A never fills an empty sidecar slot!
                    if self.export_failed || self.store.is_export_halted()? {
                        let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                        if let Some(ref pj) = pin_j
                            && !matches_pinned_path(pj, &canon_j)
                        {
                            return Err(RuntimeError::State(
                                "halted export recovery must reconcile the original pinned JSONL path".into(),
                            ));
                        }
                        if let Some(ref ps) = pin_s
                            && !matches_pinned_path(ps, &canon_s)
                        {
                            return Err(RuntimeError::State(
                                "halted export recovery must reconcile the original pinned sidecar path".into(),
                            ));
                        }
                    }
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
        self.validate_export_targets(jsonl_path, sidecar_path)
    }

    pub fn sync_jsonl_export(&mut self, export_path: &Path) -> Result<u64, RuntimeError> {
        self.store.ensure_not_store_path(export_path)?;
        // Reject paths inside the workspace (including missing descendants) BEFORE pinning.
        self.ensure_workspace_unmoved_and_outside(&[export_path])?;
        let norm_j = normalize_export_path_lossless(export_path)?;
        let norm_j_b = path_to_bytes(&norm_j);
        // Check existing pins BEFORE halting or updating any pin.
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, _) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &norm_j)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
        }
        // Classify the ORIGINAL path first so final symlinks are never followed by normalization.
        let canon = match canonical_export_path_classified(export_path) {
            Ok(p) => p,
            Err(err) => {
                let pin = match err {
                    CanonError::MissingDir(_) | CanonError::Transient(_) => {
                        Some(norm_j_b.as_slice())
                    }
                    CanonError::ChangedLeaf(_) | CanonError::Unusable(_) => None,
                };
                self.halt_with_error(pin, None)?;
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
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, _) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &canon)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
        }
        match self.store.sync_jsonl_export(&canon) {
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

    /// Export audit JSONL and sidecar bundle; rejects symlinks/aliases before writing,
    /// requires halted recovery to reconcile pinned destination(s), persists halt errors without
    /// swallowing them, writes sidecar atomically (`0600`), and clears halt ONLY once both succeed.
    pub fn export_bundle(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<u64, RuntimeError> {
        #[cfg(test)]
        if recovery_tests::publication::BREAK_EXPORT.replace(false) {
            std::fs::create_dir(sidecar_path).unwrap();
        }

        use std::io::Write;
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
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, pin_s) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &norm_j)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
            if let Some(ref ps) = pin_s
                && !matches_pinned_path(ps, &norm_s)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned sidecar path".into(),
                ));
            }
        }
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
                Err(CanonError::MissingDir(_)) | Err(CanonError::Transient(_)) => {
                    Some(norm_j_b.clone())
                }
                Err(CanonError::ChangedLeaf(_)) | Err(CanonError::Unusable(_)) => None,
            };
            self.halt_with_error(pin_bytes.as_deref(), None)?;
            return Err(e);
        }
        // Classify the ORIGINAL paths first so final symlinks are never followed by normalization.
        let canon_jsonl = match canonical_export_path_classified(jsonl_path) {
            Ok(p) => p,
            Err(err) => {
                let pj = match err {
                    CanonError::MissingDir(_) | CanonError::Transient(_) => {
                        Some(norm_j_b.as_slice())
                    }
                    CanonError::ChangedLeaf(_) | CanonError::Unusable(_) => None,
                };
                let ps = if !matches!(
                    canonical_export_path_classified(sidecar_path),
                    Err(CanonError::ChangedLeaf(_) | CanonError::Unusable(_))
                ) {
                    Some(norm_s_b.as_slice())
                } else {
                    None
                };
                self.halt_with_error(pj, ps)?;
                return Err(err.into_runtime());
            }
        };
        let canon_sidecar = match canonical_export_path_classified(sidecar_path) {
            Ok(p) => p,
            Err(err) => {
                let cj_b = path_to_bytes(&canon_jsonl);
                let pj = if !matches!(
                    canonical_export_path_classified(&canon_jsonl),
                    Err(CanonError::ChangedLeaf(_) | CanonError::Unusable(_))
                ) {
                    Some(cj_b.as_slice())
                } else {
                    None
                };
                let ps = match err {
                    CanonError::MissingDir(_) | CanonError::Transient(_) => {
                        Some(norm_s_b.as_slice())
                    }
                    CanonError::ChangedLeaf(_) | CanonError::Unusable(_) => None,
                };
                self.halt_with_error(pj, ps)?;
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
            match &probe_err {
                ProbeError::PairAlias(_) => {
                    let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                    self.export_failed = true;
                    // If an impossible missing-dir pair (élog/Élog) was pinned, clear ONLY sidecar_pin.
                    if pin_j.as_deref() == Some(cj_b.as_slice())
                        && pin_s.as_deref() == Some(cs_b.as_slice())
                    {
                        self.store.set_export_halted(true, Some(&cj_b), None)?;
                    } else {
                        self.halt_with_error(Some(&cj_b), None)?;
                    }
                }
                ProbeError::UnusableJsonl(_) => {
                    let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                    self.export_failed = true;
                    // Clear ONLY if this exact unusable path was provisionally pinned; keep any valid sidecar_pin!
                    let next_j = if pin_j.as_deref() == Some(cj_b.as_slice()) {
                        None
                    } else {
                        pin_j.as_deref()
                    };
                    self.store
                        .set_export_halted(true, next_j, pin_s.as_deref())?;
                }
                ProbeError::UnusableSidecar(_) => {
                    let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                    self.export_failed = true;
                    let next_s = if pin_s.as_deref() == Some(cs_b.as_slice()) {
                        None
                    } else {
                        pin_s.as_deref()
                    };
                    self.store
                        .set_export_halted(true, pin_j.as_deref(), next_s)?;
                }
                ProbeError::Transient(_) => {
                    // Never erase existing pins on transient I/O errors (e.g., EACCES on 0500 dir).
                    self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                }
            }
            return Err(probe_err.into_runtime());
        }
        if let Err(e) = ensure_distinct_export_files(&canon_jsonl, &canon_sidecar) {
            self.halt_with_error(Some(&cj_b), None)?;
            return Err(e);
        }

        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, pin_s) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &canon_jsonl)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
            if let Some(ref ps) = pin_s
                && !matches_pinned_path(ps, &canon_sidecar)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned sidecar path".into(),
                ));
            }
        }

        let count = match self.store.sync_jsonl_export(&canon_jsonl) {
            Ok(c) => c,
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(e);
            }
        };
        // Re-check distinctness now that canon_jsonl exists on disk: on case-insensitive APFS,
        // sidecar "CASEBUNDLE" will now stat the same inode as "casebundle" BEFORE rename.
        if let Err(e) = ensure_distinct_export_files(&canon_jsonl, &canon_sidecar) {
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(e);
        }
        // Check existing sidecar destination mode/type/nlink before renaming over it; halt on failure!
        match std::fs::symlink_metadata(&canon_sidecar) {
            Ok(m) => {
                let bad = if m.file_type().is_symlink() || !m.file_type().is_file() {
                    Some("sidecar destination must be an ordinary non-symlink file")
                } else {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if m.nlink() != 1 {
                            Some("sidecar destination must not have multiple hard links")
                        } else if (m.permissions().mode() & 0o777) != 0o600 {
                            Some("sidecar destination must have exact mode 0600")
                        } else {
                            None
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        None
                    }
                };
                if let Some(msg) = bad {
                    self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                    return Err(RuntimeError::State(msg.into()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(RuntimeError::State(format!("stat sidecar: {e}")));
            }
        }
        if let Err(e) = self
            .store
            .validate_existing_sidecar_for_deployment(&canon_sidecar)
        {
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(e);
        }
        #[cfg(test)]
        recovery_tests::boundary("jsonl");
        let sidecar = match self.store.load_sidecar_bytes() {
            Ok(b) => b,
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(e);
            }
        };

        let sidecar_parent = canon_sidecar.parent().unwrap_or_else(|| Path::new("."));
        let jsonl_parent = canon_jsonl.parent().unwrap_or_else(|| Path::new("."));
        let (tmp_path, mut tmp_file) = match create_unique_sidecar_temp(sidecar_parent) {
            Ok(pair) => pair,
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(e);
            }
        };
        // Only unlink tmp_path now that create_new succeeded for THIS invocation.
        let res = tmp_file
            .write_all(&sidecar)
            .and_then(|()| tmp_file.sync_all())
            .and_then(|()| {
                drop(tmp_file);
                #[cfg(test)]
                recovery_tests::boundary("sidecar");
                std::fs::rename(&tmp_path, &canon_sidecar)
            })
            .and_then(|()| sync_dir_fsync(sidecar_parent))
            .and_then(|()| {
                if jsonl_parent != sidecar_parent {
                    sync_dir_fsync(jsonl_parent)
                } else {
                    Ok(())
                }
            });
        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp_path);
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(RuntimeError::State(format!("write sidecar: {e}")));
        }
        if let Err(e) = ensure_distinct_export_files(&canon_jsonl, &canon_sidecar) {
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(e);
        }
        self.store.set_export_halted(false, None, None)?;
        self.export_failed = false;
        Ok(count)
    }
}
fn create_unique_sidecar_temp(
    parent: &Path,
) -> Result<(std::path::PathBuf, std::fs::File), RuntimeError> {
    for _ in 0..16 {
        let id_hex: String = random_object_id()?
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let tmp_path = parent.join(format!(
            ".capgate-sidecar-{}-{id_hex}.tmp",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&tmp_path) {
            Ok(f) => return Ok((tmp_path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(RuntimeError::State(format!("create sidecar temp: {e}"))),
        }
    }
    Err(RuntimeError::State(
        "exhausted retries creating unique sidecar temp file".into(),
    ))
}
