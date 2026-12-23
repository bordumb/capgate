//! Live per-operation `GatewayServer` Unix-domain IPC client with dynamic `CapabilityKeyring`
//! routing, `Policy.schema = 2` `ReadSlice` support, automatic expiry/revocation route eviction,
//! and `Hop.version = 3` `TombstoneDependency` tethering checks (`Spec 0026 §3.2–3.3.1`).

use super::revocation::SessionRevocationTracker;
use super::types::{MAX_VFS_READ_FILE_BYTES, VfsFault};
use capgate_protocol::{
    CallOperation, DecisionKind, DelegationChain, EncodedKey, ExecOutcome, MAX_READ_SLICE_BYTES,
    MatchMode, NAMESPACE_FILESYSTEM, ObservationRelease, PolicyRecord, ReadSlice, Reader,
    ReasonCode, ResourceScope, SCHEMA_VERSION_V2, SCHEMA_VERSION_V3, TombstoneDependency,
    TypedToolCall, decode_read_slice_output,
};
use capgate_runtime::{
    GatewayClient, ObservationOutcome, PublishedSubmission, RuntimeError, in_process::InProcessPort,
};
use capgate_sdk::{
    KeyPair, MAX_KEYRING_CHAINS, ValidatedEpoch, extract_chain_dependencies,
    select_unambiguous_chain_at, sign_typed_action, terminal_hop_digest, verify_chain,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Maximum open-time cached prefix per read handle (`Spec 0037 §3.3.1`).
const MAX_OPEN_PREFIX_CACHE_BYTES: u32 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SequenceHint {
    Ready(u64),
    Refresh,
    Stopped,
}

impl SequenceHint {
    fn begin(&mut self) -> Result<Option<u64>, VfsFault> {
        match *self {
            Self::Stopped => Err(VfsFault::Unavailable),
            Self::Refresh => Ok(None),
            Self::Ready(next) => {
                *self = Self::Refresh;
                Ok(Some(next))
            }
        }
    }

    fn after(sent: u64, result: &Result<Vec<u8>, VfsFault>) -> Self {
        match result {
            Ok(_) => sent.checked_add(1).map_or(Self::Stopped, Self::Ready),
            Err(VfsFault::Uncertain) => Self::Stopped,
            Err(_) => Self::Refresh,
        }
    }
}

struct KeyringRoute {
    chain: DelegationChain,
    hop_digest: [u8; 64],
    min_exp: u64,
    has_quotas: bool,
    sequence: SequenceHint,
    evicted: bool,
}

/// Result of authorizing a file open once over the gateway (`Spec 0035 §3.2`).
pub(crate) struct AuthorizedFileOpen {
    pub route_idx: usize,
    pub total_size: u64,
    pub cached_prefix: Option<Arc<[u8]>>,
    pub tree_changed: bool,
}

enum GatewayTransport {
    ExternalSocket {
        gateway_pub: EncodedKey,
        gateway_socket: PathBuf,
    },
    InProcess(InProcessPort),
}

impl GatewayTransport {
    fn query_initial_seq(
        &self,
        leaf_key: &KeyPair,
        expected_policy: &PolicyRecord,
        chain_raw: &[u8],
    ) -> Result<u64, String> {
        match self {
            Self::ExternalSocket {
                gateway_pub,
                gateway_socket,
            } => connect_and_query_seq(
                gateway_socket,
                gateway_pub,
                leaf_key,
                expected_policy,
                chain_raw,
            ),
            Self::InProcess(port) => {
                let live_policy = port
                    .policy()
                    .map_err(|e| format!("in-process gateway policy check failed: {e}"))?;
                if &live_policy != expected_policy {
                    return Err("gateway server policy disagrees with session policy".into());
                }
                port.next_seq(chain_raw)
                    .map_err(|e| format!("in-process gateway next_seq failed: {e}"))
            }
        }
    }

    fn next_seq(
        &self,
        leaf_key: &KeyPair,
        expected_policy: &PolicyRecord,
        chain_raw: &[u8],
    ) -> Result<u64, RuntimeError> {
        match self {
            Self::ExternalSocket {
                gateway_pub,
                gateway_socket,
            } => {
                let mut client = GatewayClient::with_pinned_policy(
                    gateway_socket,
                    gateway_pub,
                    leaf_key,
                    expected_policy.clone(),
                )?;
                client.next_seq(chain_raw)
            }
            Self::InProcess(port) => {
                let live_policy = port.policy()?;
                if &live_policy != expected_policy {
                    return Err(RuntimeError::Conflict(
                        "gateway server policy disagrees with pinned session policy",
                    ));
                }
                port.next_seq(chain_raw)
            }
        }
    }

    fn submit_action_report(
        &self,
        leaf_key: &KeyPair,
        expected_policy: &PolicyRecord,
        signed: &[u8],
    ) -> Result<PublishedSubmission, RuntimeError> {
        match self {
            Self::ExternalSocket {
                gateway_pub,
                gateway_socket,
            } => {
                let mut client = GatewayClient::with_pinned_policy(
                    gateway_socket,
                    gateway_pub,
                    leaf_key,
                    expected_policy.clone(),
                )?;
                client.submit_action_report(signed)
            }
            Self::InProcess(port) => {
                let live_policy = port.policy()?;
                if &live_policy != expected_policy {
                    return Err(RuntimeError::Conflict(
                        "gateway server policy disagrees with pinned session policy",
                    ));
                }
                port.submit_action_report(signed)
            }
        }
    }
}

/// Out-of-namespace caller adapter mediating every non-synthetic VFS operation through either
/// an embedded [`InProcessPort`] (`Spec 0038 §3.1`) or an authenticated `GatewayServer` Unix
/// socket, and supporting live `CapabilityKeyring` route hot-reload.
pub(crate) struct KeyringGatewaySource {
    leaf_key: KeyPair,
    epoch: ValidatedEpoch,
    transport: GatewayTransport,
    primary_required_deps: Vec<TombstoneDependency>,
    primary_min_exp: u64,
    routes: Vec<KeyringRoute>,
    revocation: Option<Arc<SessionRevocationTracker>>,
}

pub(crate) struct SourceConnectParams {
    pub leaf_key: KeyPair,
    pub primary_chain: DelegationChain,
    pub epoch: ValidatedEpoch,
    pub gateway_pub: EncodedKey,
    pub gateway_socket: PathBuf,
    pub now: u64,
}

impl KeyringGatewaySource {
    #[cfg(test)]
    pub fn connect_primary(p: SourceConnectParams) -> Result<Self, String> {
        Self::connect_primary_with_revocation(p, None)
    }

    pub fn connect_primary_with_revocation(
        p: SourceConnectParams,
        revocation: Option<Arc<SessionRevocationTracker>>,
    ) -> Result<Self, String> {
        Self::connect_with_transport(
            p.leaf_key,
            p.primary_chain,
            p.epoch,
            GatewayTransport::ExternalSocket {
                gateway_pub: p.gateway_pub,
                gateway_socket: p.gateway_socket,
            },
            p.now,
            revocation,
        )
    }

    /// Connect an embedded session directly via its verified [`InProcessPort`] (`Spec 0038 §3.1`).
    pub fn connect_in_process(
        leaf_key: KeyPair,
        primary_chain: DelegationChain,
        epoch: ValidatedEpoch,
        port: InProcessPort,
        now: u64,
        revocation: Option<Arc<SessionRevocationTracker>>,
    ) -> Result<Self, String> {
        Self::connect_with_transport(
            leaf_key,
            primary_chain,
            epoch,
            GatewayTransport::InProcess(port),
            now,
            revocation,
        )
    }

    fn connect_with_transport(
        leaf_key: KeyPair,
        primary_chain: DelegationChain,
        epoch: ValidatedEpoch,
        transport: GatewayTransport,
        now: u64,
        revocation: Option<Arc<SessionRevocationTracker>>,
    ) -> Result<Self, String> {
        let verified = verify_chain(&primary_chain, &epoch, now)
            .map_err(|e| format!("primary session grant rejected: {e}"))?;
        if verified.leaf_key != leaf_key.public_key() {
            return Err("supplied --leaf-key does not match primary session grant leaf".into());
        }
        let primary_tombstones = verified.revocation_tombstones().to_vec();
        let (req_deps, min_exp) =
            extract_chain_dependencies(&[(primary_chain.raw(), None)], &epoch.policy().deployment)
                .map_err(|e| format!("extract primary dependencies: {e}"))?;
        if let Some(ref tracker) = revocation {
            tracker.watch_route(0, primary_tombstones);
        }
        let next_seq =
            match transport.query_initial_seq(&leaf_key, epoch.policy(), primary_chain.raw()) {
                Ok(seq) => seq,
                Err(err) => {
                    if let Some(ref tracker) = revocation {
                        tracker.unwatch_route(0);
                    }
                    return Err(err);
                }
            };
        let primary_has_quotas = chain_has_quotas(&primary_chain);
        let primary_route = KeyringRoute {
            hop_digest: terminal_hop_digest(&primary_chain),
            chain: primary_chain,
            min_exp,
            has_quotas: primary_has_quotas,
            sequence: SequenceHint::Ready(next_seq),
            evicted: false,
        };
        Ok(Self {
            leaf_key,
            epoch,
            transport,
            primary_required_deps: req_deps,
            primary_min_exp: min_exp,
            routes: vec![primary_route],
            revocation,
        })
    }

    pub fn has_live_tracker(&self) -> bool {
        self.revocation.is_some()
    }

    pub fn revocation_epoch(&self) -> u64 {
        self.revocation.as_ref().map_or(0, |t| t.epoch())
    }

    pub fn route_has_quotas(&self, route_idx: usize) -> bool {
        self.routes.get(route_idx).is_none_or(|r| r.has_quotas)
    }

    /// Synchronize revoked routes from the embedded tracker. Returns `Err(VfsFault::Denied)`
    /// immediately if the primary route is revoked or the gateway halted; otherwise evicts any
    /// revoked supplemental routes and returns `Ok(tree_changed)`.
    pub fn sync_revoked_routes(&mut self) -> Result<bool, VfsFault> {
        let Some(ref tracker) = self.revocation else {
            return Ok(false);
        };
        if !tracker.is_route_live(0) {
            return Err(VfsFault::Denied);
        }
        let mut changed = false;
        for (idx, route) in self.routes.iter_mut().enumerate().skip(1) {
            if !route.evicted && !tracker.is_route_live(idx) {
                route.evicted = true;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Synchronous zero-window liveness check for an embedded unmetered session route.
    /// Returns `None` on external `--socket` sessions or metered routes so the gateway
    /// enforces split-custody liveness and exact operation/byte quotas synchronously.
    pub fn check_route_live_fast(
        &mut self,
        route_idx: usize,
        now: u64,
    ) -> Option<Result<bool, VfsFault>> {
        let tracker = self.revocation.as_ref()?;
        let route = self.routes.get_mut(route_idx)?;
        if route.has_quotas {
            return None;
        }
        if route.evicted || now >= route.min_exp || !tracker.is_route_live(route_idx) {
            if route_idx > 0 && !route.evicted {
                route.evicted = true;
            }
            return Some(Err(VfsFault::Denied));
        }
        Some(Ok(false))
    }

    /// Resolve the authorizing active route for `(op, target)` and check zero-window liveness.
    /// Returns `None` on external sockets or metered routes so synchronous IPC enforces quotas.
    pub fn check_path_live_fast(
        &mut self,
        op: CallOperation,
        target: &ResourceScope,
        now: u64,
    ) -> Option<Result<(usize, bool), VfsFault>> {
        let tracker = self.revocation.as_ref()?.clone();
        let tree_changed = self.evict_expired(now);
        let route_idx = self.select_active_route(op, target, now)?;
        let route = &mut self.routes[route_idx];
        if route.has_quotas {
            return None;
        }
        if route.evicted || now >= route.min_exp || !tracker.is_route_live(route_idx) {
            if route_idx > 0 && !route.evicted {
                route.evicted = true;
            }
            return Some(Err(VfsFault::Denied));
        }
        Some(Ok((route_idx, tree_changed)))
    }

    fn select_active_route(
        &self,
        op: CallOperation,
        target: &ResourceScope,
        now: u64,
    ) -> Option<usize> {
        if self.routes.len() == 1 {
            let r = &self.routes[0];
            if r.evicted {
                return None;
            }
            return select_unambiguous_chain_at(
                std::slice::from_ref(&r.chain),
                &[],
                NAMESPACE_FILESYSTEM,
                op.required_mask(),
                target,
                Some(now),
            )
            .ok()
            .map(|_| 0);
        }
        let active_indices: Vec<usize> = self
            .routes
            .iter()
            .enumerate()
            .filter_map(|(i, r)| (!r.evicted).then_some(i))
            .collect();
        let active_chains: Vec<DelegationChain> = active_indices
            .iter()
            .map(|&i| self.routes[i].chain.clone())
            .collect();
        select_unambiguous_chain_at(
            &active_chains,
            &[],
            NAMESPACE_FILESYSTEM,
            op.required_mask(),
            target,
            Some(now),
        )
        .ok()
        .map(|pos| active_indices[pos])
    }

    /// Evict expired supplemental routes (`route_idx > 0`); returns `true` if the active set changed.
    pub fn evict_expired(&mut self, now: u64) -> bool {
        let mut changed = false;
        for route in self.routes.iter_mut().skip(1) {
            if !route.evicted && now >= route.min_exp {
                route.evicted = true;
                changed = true;
            }
        }
        changed
    }

    pub fn active_chains(&self) -> Vec<DelegationChain> {
        self.routes
            .iter()
            .filter(|r| !r.evicted)
            .map(|r| r.chain.clone())
            .collect()
    }

    pub fn is_covered_for_op(&self, target: &ResourceScope, op: CallOperation, now: u64) -> bool {
        self.select_active_route(op, target, now).is_some()
    }

    /// Verify and hot-install a `Hop.version = 3` supplemental `.cap` chain tethered to the
    /// primary session grant (`Spec 0026 §3.3.1`).
    pub fn install_supplemental_chain(
        &mut self,
        chain_bytes: &[u8],
        now: u64,
    ) -> Result<usize, String> {
        self.evict_expired(now);
        let active_count = self.routes.iter().filter(|r| !r.evicted).count();
        if active_count >= MAX_KEYRING_CHAINS {
            return Err("session capability keyring has reached 64-chain limit".into());
        }
        let chain = DelegationChain::decode_exact(chain_bytes)
            .map_err(|e| format!("invalid supplemental chain encoding: {e}"))?;
        let supp_tombstones = validate_supplemental_tether(self, &chain, now)?;
        let digest = terminal_hop_digest(&chain);
        if self
            .routes
            .iter()
            .any(|r| !r.evicted && r.hop_digest == digest)
        {
            return Err("duplicate supplemental grant already installed in session keyring".into());
        }
        verify_no_route_ambiguity_on_install(self, &chain, now)?;
        let route_idx = self.routes.len();
        if let Some(ref tracker) = self.revocation {
            tracker.watch_route(route_idx, supp_tombstones);
        }
        let start_seq =
            match self
                .transport
                .query_initial_seq(&self.leaf_key, self.epoch.policy(), chain.raw())
            {
                Ok(seq) => seq,
                Err(err) => {
                    if let Some(ref tracker) = self.revocation {
                        tracker.unwatch_route(route_idx);
                    }
                    return Err(err);
                }
            };
        let min_exp = chain_min_exp(&chain);
        let has_quotas = chain_has_quotas(&chain);
        self.routes.push(KeyringRoute {
            chain,
            hop_digest: digest,
            min_exp,
            has_quotas,
            sequence: SequenceHint::Ready(start_seq),
            evicted: false,
        });
        Ok(route_idx)
    }

    pub fn fetch_dir_listing(
        &mut self,
        dir_scope: ResourceScope,
        now: u64,
    ) -> Result<(Vec<String>, bool), VfsFault> {
        let tree_changed = self.evict_expired(now);
        let route_idx =
            self.select_route_or_primary(CallOperation::ListDirectory, &dir_scope, now)?;
        let call = TypedToolCall::new_with_schema(
            self.epoch.policy().call_schema(),
            CallOperation::ListDirectory,
            dir_scope,
            None,
        )
        .map_err(|_| VfsFault::Invalid)?;
        let (res, evicted_now) = self.submit_on_route(route_idx, call, now);
        let raw = res?;
        let names = decode_dir_listing_blob(&raw)?;
        Ok((names, tree_changed || evicted_now))
    }

    /// Authorize a file open once over `GatewayServer` IPC, returning the authorizing route and
    /// initial verified file bytes (`<= MAX_READ_SLICE_BYTES`) so subsequent `read` calls on an
    /// embedded session need only check zero-window revocation/expiry (`Spec 0035 §3.2`).
    pub fn authorize_file_open(
        &mut self,
        file_scope: ResourceScope,
        expected_size: u64,
        now: u64,
    ) -> Result<AuthorizedFileOpen, VfsFault> {
        let tree_changed = self.evict_expired(now);
        let route_idx = self.select_route_or_primary(CallOperation::ReadFile, &file_scope, now)?;
        let metered = self.route_has_quotas(route_idx);
        let want = if metered {
            0
        } else {
            expected_size
                .min(u64::from(MAX_OPEN_PREFIX_CACHE_BYTES))
                .min(u64::from(MAX_READ_SLICE_BYTES))
                .try_into()
                .unwrap_or(MAX_OPEN_PREFIX_CACHE_BYTES)
        };
        let slice = ReadSlice::new(0, want).map_err(|_| VfsFault::Invalid)?;
        let (total_size, bytes, evicted_now) =
            self.fetch_range_on_route(route_idx, file_scope, slice, now)?;
        let cached_prefix = (!metered && self.has_live_tracker()).then(|| bytes.into());
        Ok(AuthorizedFileOpen {
            route_idx,
            total_size,
            cached_prefix,
            tree_changed: tree_changed || evicted_now,
        })
    }

    pub fn fetch_file_range(
        &mut self,
        file_scope: ResourceScope,
        slice: ReadSlice,
        now: u64,
    ) -> Result<(u64, Vec<u8>, bool), VfsFault> {
        let tree_changed = self.evict_expired(now);
        let route_idx = self.select_route_or_primary(CallOperation::ReadFile, &file_scope, now)?;
        let (total, out, evicted_now) =
            self.fetch_range_on_route(route_idx, file_scope, slice, now)?;
        Ok((total, out, tree_changed || evicted_now))
    }

    fn fetch_range_on_route(
        &mut self,
        route_idx: usize,
        file_scope: ResourceScope,
        slice: ReadSlice,
        now: u64,
    ) -> Result<(u64, Vec<u8>, bool), VfsFault> {
        if self.epoch.policy().schema >= SCHEMA_VERSION_V2 {
            let call =
                TypedToolCall::new_read_slice(file_scope, slice).map_err(|_| VfsFault::Invalid)?;
            let (res, evicted_now) = self.submit_on_route(route_idx, call, now);
            let raw = res?;
            let (total_size, bytes) =
                decode_read_slice_output(&raw, slice, u64::MAX).map_err(|_| VfsFault::Invalid)?;
            return Ok((total_size, bytes.to_vec(), evicted_now));
        }
        let call = TypedToolCall::new_with_schema(
            self.epoch.policy().call_schema(),
            CallOperation::ReadFile,
            file_scope,
            None,
        )
        .map_err(|_| VfsFault::Invalid)?;
        let (res, evicted_now) = self.submit_on_route(route_idx, call, now);
        let bytes = res?;
        if bytes.len() as u64 > MAX_VFS_READ_FILE_BYTES {
            return Err(VfsFault::Limit);
        }
        let total = bytes.len() as u64;
        let want = slice.expected_len(total);
        let out = if want == 0 {
            Vec::new()
        } else {
            let start = slice.offset() as usize;
            bytes[start..start + want].to_vec()
        };
        Ok((total, out, evicted_now))
    }

    /// Re-verify primary grant liveness over `GatewayServer` IPC before private-overlay or
    /// virtual-root operations. When `allow_absent_exec_fail` is true (synthetic probe on an
    /// initially empty subtree), `(Allow, ExecOutcome::Failed)` proves authorization & tombstones
    /// passed while `Deny` (`Revoked`/`Expired`) returns `VfsFault::Denied`.
    pub fn probe_primary_liveness(
        &mut self,
        op: CallOperation,
        scope: ResourceScope,
        allow_absent_exec_fail: bool,
        now: u64,
    ) -> Result<(), VfsFault> {
        let call = match op {
            CallOperation::ReadFile if self.epoch.policy().schema >= SCHEMA_VERSION_V2 => {
                let probe = ReadSlice::new(0, 0).map_err(|_| VfsFault::Invalid)?;
                TypedToolCall::new_read_slice(scope, probe).map_err(|_| VfsFault::Invalid)?
            }
            other => TypedToolCall::new_with_schema(
                self.epoch.policy().call_schema(),
                other,
                scope,
                None,
            )
            .map_err(|_| VfsFault::Invalid)?,
        };
        let (res, _) = self.submit_on_route(0, call, now);
        match res {
            Ok(_) => Ok(()),
            Err(VfsFault::ExecutionFailed) if allow_absent_exec_fail => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn select_route_or_primary(
        &self,
        op: CallOperation,
        target: &ResourceScope,
        now: u64,
    ) -> Result<usize, VfsFault> {
        // Fall back to primary route 0 so out-of-scope / carved-out probes record a signed
        // gateway `Deny` receipt and return `EACCES`.
        Ok(self.select_active_route(op, target, now).unwrap_or(0))
    }

    fn submit_on_route(
        &mut self,
        route_idx: usize,
        call: TypedToolCall,
        now: u64,
    ) -> (Result<Vec<u8>, VfsFault>, bool) {
        if let Some(obs_res) = self.try_observation(route_idx, &call) {
            return (obs_res, false);
        }
        let mut evicted_supplemental = false;
        let next_hint = match self.routes[route_idx].sequence.begin() {
            Ok(h) => h,
            Err(f) => return (Err(f), false),
        };
        let seq = match next_hint {
            Some(s) => s,
            None => match self.transport.next_seq(
                &self.leaf_key,
                self.epoch.policy(),
                self.routes[route_idx].chain.raw(),
            ) {
                Ok(s) => s,
                Err(err) => return (Err(fault_from_gateway_error(&err)), false),
            },
        };
        let signed = match sign_typed_action(
            &self.routes[route_idx].chain,
            &self.leaf_key,
            self.epoch.policy(),
            seq,
            now,
            call,
        ) {
            Ok(b) => b,
            Err(_) => return (Err(VfsFault::Denied), false),
        };
        let report =
            self.transport
                .submit_action_report(&self.leaf_key, self.epoch.policy(), &signed);
        let outcome = evaluate_gateway_report(report, seq, &mut evicted_supplemental, route_idx);
        if evicted_supplemental && route_idx > 0 {
            self.routes[route_idx].evicted = true;
        }
        self.routes[route_idx].sequence = SequenceHint::after(seq, &outcome);
        (outcome, evicted_supplemental)
    }

    /// Flush pending fast observations before freezing a review overlay (`Spec 0038 §3.4`).
    pub fn flush_observations(&self) -> Result<(), String> {
        if let GatewayTransport::InProcess(port) = &self.transport {
            port.flush_observations()
                .map_err(|e| format!("flush pending observations: {e}"))?;
        }
        Ok(())
    }

    /// Cleanly close any fast observation stream on session shutdown (`Spec 0038 §3.4 item 6`).
    pub fn close_observations(&self) -> Result<(), String> {
        if let GatewayTransport::InProcess(port) = &self.transport {
            port.close_observations()
                .map_err(|e| format!("close observation log: {e}"))?;
        }
        Ok(())
    }

    fn try_observation(
        &mut self,
        route_idx: usize,
        call: &TypedToolCall,
    ) -> Option<Result<Vec<u8>, VfsFault>> {
        let GatewayTransport::InProcess(port) = &self.transport else {
            return None;
        };
        let policy = self.epoch.policy();
        let obs = policy.observation.as_ref()?;
        if policy.schema < SCHEMA_VERSION_V3
            || self.routes[route_idx].has_quotas
            || !policy.is_observable(call.namespace_id(), call.requested_caps())
        {
            return None;
        }
        let expected_digest = *self.epoch.policy_digest().as_bytes();
        let attempt = dispatch_observation_attempt(
            port,
            obs.release(),
            &expected_digest,
            &self.leaf_key,
            &self.routes[route_idx].chain,
            call,
        );
        self.apply_observation_attempt(route_idx, attempt)
    }

    fn apply_observation_attempt(
        &mut self,
        route_idx: usize,
        attempt: Result<ObservationOutcome, RuntimeError>,
    ) -> Option<Result<Vec<u8>, VfsFault>> {
        match attempt {
            Ok(ObservationOutcome::Recorded {
                seq,
                outcome,
                output,
                ..
            }) => {
                self.routes[route_idx].sequence = seq
                    .checked_add(1)
                    .map_or(SequenceHint::Stopped, SequenceHint::Ready);
                match outcome {
                    ExecOutcome::Succeeded => Some(output.ok_or(VfsFault::ExecutionFailed)),
                    ExecOutcome::Failed
                    | ExecOutcome::NotExecuted
                    | ExecOutcome::Unknown
                    | ExecOutcome::TimedOut
                    | ExecOutcome::PreconditionFailed => Some(Err(VfsFault::ExecutionFailed)),
                }
            }
            Ok(ObservationOutcome::FallbackIndividual) => None,
            Err(RuntimeError::Conflict(_)) => {
                self.routes[route_idx].sequence = SequenceHint::Stopped;
                Some(Err(VfsFault::Denied))
            }
            Err(err) => {
                self.routes[route_idx].sequence = SequenceHint::Refresh;
                Some(Err(fault_from_gateway_error(&err)))
            }
        }
    }
}

fn dispatch_observation_attempt(
    port: &InProcessPort,
    release: ObservationRelease,
    expected_digest: &[u8; 64],
    leaf_key: &KeyPair,
    chain: &DelegationChain,
    call: &TypedToolCall,
) -> Result<ObservationOutcome, RuntimeError> {
    match release {
        ObservationRelease::Strict => {
            if !port.active_policy_matches(expected_digest)? {
                return Err(RuntimeError::Conflict(
                    "active gateway policy disagrees with session policy",
                ));
            }
            port.submit_strict_observation(leaf_key, chain, call.clone())
        }
        ObservationRelease::Fast => {
            port.submit_fast_observation_for_policy(expected_digest, chain, call.clone())
        }
    }
}

fn validate_supplemental_tether(
    src: &KeyringGatewaySource,
    chain: &DelegationChain,
    now: u64,
) -> Result<Vec<capgate_sdk::TombstoneKey>, String> {
    let verified = verify_chain(chain, &src.epoch, now)
        .map_err(|e| format!("supplemental chain verification failed: {e}"))?;
    if verified.leaf_key != src.leaf_key.public_key() {
        return Err("supplemental chain leaf key disagrees with session leaf key".into());
    }
    let tombstones = verified.revocation_tombstones().to_vec();
    let leaf = chain
        .hops()
        .last()
        .ok_or_else(|| "empty supplemental chain".to_owned())?;
    if leaf.namespace_id() != NAMESPACE_FILESYSTEM {
        return Err("supplemental FUSE chain must target filesystem namespace_id = 1".into());
    }
    if leaf.body().scope.match_mode() != MatchMode::Exact {
        return Err("supplemental FUSE chain must use MatchMode::Exact scope".into());
    }
    if leaf.body().can_delegate {
        return Err("supplemental FUSE chain must not set can_delegate".into());
    }
    if (leaf.body().mask & CallOperation::WriteFile.required_mask()) != 0 {
        return Err("supplemental FUSE chain must be read-only (WriteFile disallowed)".into());
    }
    if (leaf.body().mask & CallOperation::ReadFile.required_mask()) == 0 {
        return Err("supplemental FUSE chain must grant at least ReadFile".into());
    }
    if !leaf.is_v3() || leaf.dependencies().is_empty() {
        return Err(
            "supplemental session chain must use Hop.version = 3 with TombstoneDependency tethering"
                .into(),
        );
    }
    let tethered = src
        .primary_required_deps
        .iter()
        .all(|req| leaf.dependencies().contains(req));
    if !tethered {
        return Err(
            "supplemental Hop.version = 3 chain is missing TombstoneDependency tethering to primary session grant"
                .into(),
        );
    }
    if chain_min_exp(chain) > src.primary_min_exp {
        return Err("supplemental chain expiry exceeds primary session grant expiry".into());
    }
    Ok(tombstones)
}

fn verify_no_route_ambiguity_on_install(
    src: &KeyringGatewaySource,
    candidate: &DelegationChain,
    now: u64,
) -> Result<(), String> {
    let Some(leaf) = candidate.hops().last() else {
        return Err("empty candidate chain".into());
    };
    let mut chains = src.active_chains();
    chains.push(candidate.clone());
    select_unambiguous_chain_at(
        &chains,
        &[],
        NAMESPACE_FILESYSTEM,
        CallOperation::ReadFile.required_mask(),
        &leaf.body().scope,
        Some(now),
    )
    .map(|_| ())
    .map_err(|e| format!("supplemental route rejected by keyring selector: {e}"))
}

fn chain_min_exp(chain: &DelegationChain) -> u64 {
    chain.hops().iter().map(|h| h.body().exp).min().unwrap_or(0)
}

fn connect_and_query_seq(
    socket: &Path,
    gateway_pub: &EncodedKey,
    leaf_key: &KeyPair,
    expected_policy: &PolicyRecord,
    chain_raw: &[u8],
) -> Result<u64, String> {
    let mut client = GatewayClient::connect(socket, gateway_pub, leaf_key)
        .map_err(|e| format!("gateway IPC connect failed: {e}"))?;
    if client.policy() != expected_policy {
        return Err("gateway server policy disagrees with session policy".into());
    }
    client
        .next_seq(chain_raw)
        .map_err(|e| format!("gateway next_seq failed: {e}"))
}

/// A pinned client reports a changed policy as a conflict, before it sends anything.
const fn fault_from_gateway_error(err: &RuntimeError) -> VfsFault {
    match err {
        RuntimeError::SubmissionUncertain(_) | RuntimeError::ExecutionUncertain { .. } => {
            VfsFault::Uncertain
        }
        RuntimeError::Conflict(_) => VfsFault::Denied,
        _ => VfsFault::Unavailable,
    }
}

fn evaluate_gateway_report(
    report: Result<PublishedSubmission, RuntimeError>,
    sent_seq: u64,
    evicted_supplemental: &mut bool,
    route_idx: usize,
) -> Result<Vec<u8>, VfsFault> {
    let committed = report.map_err(|err| fault_from_gateway_error(&err))?;
    let receipt = committed.receipt;
    if route_idx > 0
        && receipt.decision.decision == DecisionKind::Deny
        && matches!(
            receipt.decision.reason,
            ReasonCode::Revoked | ReasonCode::Expired
        )
    {
        *evicted_supplemental = true;
    }
    if receipt.decision.decision == DecisionKind::Allow && receipt.decision.next_seq != sent_seq {
        return Err(VfsFault::Uncertain);
    }
    if receipt.replayed {
        return Err(VfsFault::Uncertain);
    }
    let bytes = match (receipt.decision.decision, receipt.outcome, receipt.output) {
        (DecisionKind::Allow, Some(ExecOutcome::Succeeded), Some(out)) => out,
        (DecisionKind::Deny, None, None)
        | (DecisionKind::Allow, Some(ExecOutcome::NotExecuted), None) => {
            return Err(VfsFault::Denied);
        }
        (DecisionKind::Allow, Some(ExecOutcome::Failed), None) => {
            return Err(VfsFault::ExecutionFailed);
        }
        _ => return Err(VfsFault::Uncertain),
    };
    committed.export.map_err(|_| VfsFault::Unavailable)?;
    Ok(bytes)
}

fn decode_dir_listing_blob(raw: &[u8]) -> Result<Vec<String>, VfsFault> {
    if raw.len() as u64 > MAX_VFS_READ_FILE_BYTES {
        return Err(VfsFault::Limit);
    }
    let mut r = Reader::new(raw);
    let count = r.read_u32().map_err(|_| VfsFault::Invalid)? as usize;
    let mut names = Vec::with_capacity(count.min(10_000));
    for _ in 0..count {
        let entry = r
            .read_blob(255, "dir_entry")
            .map_err(|_| VfsFault::Invalid)?;
        let s = core::str::from_utf8(entry).map_err(|_| VfsFault::Invalid)?;
        names.push(s.to_owned());
    }
    r.finish().map_err(|_| VfsFault::Invalid)?;
    Ok(names)
}

fn chain_has_quotas(chain: &DelegationChain) -> bool {
    chain.hops().iter().any(|h| !h.quotas().is_empty())
}
