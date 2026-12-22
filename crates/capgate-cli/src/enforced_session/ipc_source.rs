//! Live per-operation `GatewayServer` Unix-domain IPC client with dynamic `CapabilityKeyring`
//! routing, `Policy.schema = 2` `ReadSlice` support, automatic expiry/revocation route eviction,
//! and `Hop.version = 3` `TombstoneDependency` tethering checks (`Spec 0026 §3.2–3.3.1`).

use super::types::{MAX_VFS_READ_FILE_BYTES, VfsFault};
use capgate_protocol::{
    CallOperation, DecisionKind, DelegationChain, EncodedKey, ExecOutcome, MatchMode,
    NAMESPACE_FILESYSTEM, PolicyRecord, ReadSlice, Reader, ReasonCode, ResourceScope,
    SCHEMA_VERSION_V2, TombstoneDependency, TypedToolCall, decode_read_slice_output,
};
use capgate_runtime::{GatewayClient, PublishedSubmission, RuntimeError};
use capgate_sdk::{
    KeyPair, MAX_KEYRING_CHAINS, ValidatedEpoch, extract_chain_dependencies,
    select_unambiguous_chain_at, sign_typed_action, terminal_hop_digest, verify_chain,
};
use std::path::{Path, PathBuf};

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
    sequence: SequenceHint,
    evicted: bool,
}

/// Out-of-namespace caller IPC adapter mediating every non-synthetic VFS operation through
/// `GatewayServer` and supporting live `CapabilityKeyring` route hot-reload.
pub(crate) struct KeyringGatewaySource {
    leaf_key: KeyPair,
    epoch: ValidatedEpoch,
    gateway_pub: EncodedKey,
    gateway_socket: PathBuf,
    primary_required_deps: Vec<TombstoneDependency>,
    primary_min_exp: u64,
    routes: Vec<KeyringRoute>,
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
    pub fn connect_primary(p: SourceConnectParams) -> Result<Self, String> {
        let verified = verify_chain(&p.primary_chain, &p.epoch, p.now)
            .map_err(|e| format!("primary session grant rejected: {e}"))?;
        if verified.leaf_key != p.leaf_key.public_key() {
            return Err("supplied --leaf-key does not match primary session grant leaf".into());
        }
        let (req_deps, min_exp) = extract_chain_dependencies(
            &[(p.primary_chain.raw(), None)],
            &p.epoch.policy().deployment,
        )
        .map_err(|e| format!("extract primary dependencies: {e}"))?;
        let next_seq = connect_and_query_seq(
            &p.gateway_socket,
            &p.gateway_pub,
            &p.leaf_key,
            p.epoch.policy(),
            p.primary_chain.raw(),
        )?;
        let primary_route = KeyringRoute {
            hop_digest: terminal_hop_digest(&p.primary_chain),
            chain: p.primary_chain,
            min_exp,
            sequence: SequenceHint::Ready(next_seq),
            evicted: false,
        };
        Ok(Self {
            leaf_key: p.leaf_key,
            epoch: p.epoch,
            gateway_pub: p.gateway_pub,
            gateway_socket: p.gateway_socket,
            primary_required_deps: req_deps,
            primary_min_exp: min_exp,
            routes: vec![primary_route],
        })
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
        let chains = self.active_chains();
        select_unambiguous_chain_at(
            &chains,
            &[],
            NAMESPACE_FILESYSTEM,
            op.required_mask(),
            target,
            Some(now),
        )
        .is_ok()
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
        validate_supplemental_tether(self, &chain, now)?;
        let digest = terminal_hop_digest(&chain);
        if self
            .routes
            .iter()
            .any(|r| !r.evicted && r.hop_digest == digest)
        {
            return Err("duplicate supplemental grant already installed in session keyring".into());
        }
        verify_no_route_ambiguity_on_install(self, &chain, now)?;
        let start_seq = connect_and_query_seq(
            &self.gateway_socket,
            &self.gateway_pub,
            &self.leaf_key,
            self.epoch.policy(),
            chain.raw(),
        )?;
        let min_exp = chain_min_exp(&chain);
        self.routes.push(KeyringRoute {
            chain,
            hop_digest: digest,
            min_exp,
            sequence: SequenceHint::Ready(start_seq),
            evicted: false,
        });
        Ok(self.routes.len() - 1)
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
            self.epoch.policy().schema,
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

    pub fn fetch_file_range(
        &mut self,
        file_scope: ResourceScope,
        slice: ReadSlice,
        now: u64,
    ) -> Result<(u64, Vec<u8>, bool), VfsFault> {
        let tree_changed = self.evict_expired(now);
        let route_idx = self.select_route_or_primary(CallOperation::ReadFile, &file_scope, now)?;
        if self.epoch.policy().schema == SCHEMA_VERSION_V2 {
            let call =
                TypedToolCall::new_read_slice(file_scope, slice).map_err(|_| VfsFault::Invalid)?;
            let (res, evicted_now) = self.submit_on_route(route_idx, call, now);
            let raw = res?;
            let (total_size, bytes) =
                decode_read_slice_output(&raw, slice, MAX_VFS_READ_FILE_BYTES)
                    .map_err(|_| VfsFault::Invalid)?;
            return Ok((total_size, bytes.to_vec(), tree_changed || evicted_now));
        }
        let call = TypedToolCall::new_with_schema(
            self.epoch.policy().schema,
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
        Ok((total, out, tree_changed || evicted_now))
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
            CallOperation::ReadFile if self.epoch.policy().schema == SCHEMA_VERSION_V2 => {
                let probe = ReadSlice::new(0, 0).map_err(|_| VfsFault::Invalid)?;
                TypedToolCall::new_read_slice(scope, probe).map_err(|_| VfsFault::Invalid)?
            }
            other => TypedToolCall::new_with_schema(self.epoch.policy().schema, other, scope, None)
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
        match select_unambiguous_chain_at(
            &active_chains,
            &[],
            NAMESPACE_FILESYSTEM,
            op.required_mask(),
            target,
            Some(now),
        ) {
            Ok(pos) => Ok(active_indices[pos]),
            // Fall back to primary route 0 so out-of-scope / carved-out probes record a signed
            // gateway `Deny` receipt and return `EACCES`.
            Err(_) => Ok(0),
        }
    }

    fn submit_on_route(
        &mut self,
        route_idx: usize,
        call: TypedToolCall,
        now: u64,
    ) -> (Result<Vec<u8>, VfsFault>, bool) {
        let mut evicted_supplemental = false;
        let next_hint = match self.routes[route_idx].sequence.begin() {
            Ok(h) => h,
            Err(f) => return (Err(f), false),
        };
        let mut client = match GatewayClient::with_pinned_policy(
            &self.gateway_socket,
            &self.gateway_pub,
            &self.leaf_key,
            self.epoch.policy().clone(),
        ) {
            Ok(c) => c,
            Err(_) => return (Err(VfsFault::Unavailable), false),
        };
        let seq = match next_hint {
            Some(s) => s,
            None => match client.next_seq(self.routes[route_idx].chain.raw()) {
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
        let report = client.submit_action_report(&signed);
        let outcome = evaluate_gateway_report(report, seq, &mut evicted_supplemental, route_idx);
        if evicted_supplemental && route_idx > 0 {
            self.routes[route_idx].evicted = true;
        }
        self.routes[route_idx].sequence = SequenceHint::after(seq, &outcome);
        (outcome, evicted_supplemental)
    }
}

fn validate_supplemental_tether(
    src: &KeyringGatewaySource,
    chain: &DelegationChain,
    now: u64,
) -> Result<(), String> {
    let verified = verify_chain(chain, &src.epoch, now)
        .map_err(|e| format!("supplemental chain verification failed: {e}"))?;
    if verified.leaf_key != src.leaf_key.public_key() {
        return Err("supplemental chain leaf key disagrees with session leaf key".into());
    }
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
    Ok(())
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
