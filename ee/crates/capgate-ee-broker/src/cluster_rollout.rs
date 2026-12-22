//! Production cluster rollout & target restart connector (`namespace_id = 6`, `EE Spec 0004 §3.2.2`).
//!
//! Enforces canonical `clusters/<cluster>/<k8s_namespace>/<workload>` `ResourcePath` addressing,
//! strictly sorted non-empty deduplicated target lists (`op_bit = 0`, `1..=64` targets) or positive
//! bounded replica scaling (`op_bit = 1`, `1..=1024` units), deterministic `[1, affected_unit_count]`
//! cost derivation directly from the validated payload (never caller-supplied), mandatory workload
//! generation `expected_pre_state` CAS, and deterministic `Idempotency-Key` reconciliation.

use crate::http_broker::{execute_loopback_json_post, reconcile_loopback_by_idempotency};
use crate::vault::SecretlessVault;
use capgate_crypto::AdapterCostVerifier;
use capgate_protocol::{
    CanonicalName, MatchMode, ProfileId, ProtocolError, Reader, ScopeKind, TypedToolCall, Writer,
};
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

pub const NAMESPACE_CLUSTER_ROLLOUT: u16 = 6;
const EECL_MAGIC: &[u8; 4] = b"EECL";
const EECL_VERSION: u16 = 1;
const MAX_RESTART_TARGETS: usize = 64;
const MAX_SCALE_REPLICAS: u32 = 1024;

/// Typed cluster rollout operation carried inside `AdapterCallV2.adapter_body()` (`EECL` v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterRolloutOp {
    /// `op_bit = 0`: restart a strictly sorted, deduplicated non-empty list of `1..=64` targets.
    RestartTargets(Vec<CanonicalName>),
    /// `op_bit = 1`: scale workload to a positive bounded target replica count (`1..=1024`).
    ScaleReplicas { target_replicas: u32 },
}

impl ClusterRolloutOp {
    pub fn restart_targets(mut targets: Vec<CanonicalName>) -> Result<Self, ProtocolError> {
        targets.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        targets.dedup();
        if targets.is_empty() || targets.len() > MAX_RESTART_TARGETS {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "eecl.targets",
                len: targets.len(),
            });
        }
        Ok(Self::RestartTargets(targets))
    }

    pub fn scale_replicas(target_replicas: u32) -> Result<Self, ProtocolError> {
        if target_replicas == 0 || target_replicas > MAX_SCALE_REPLICAS {
            return Err(ProtocolError::InvalidPolicy(
                "cluster scale target_replicas must fall within 1..=1024",
            ));
        }
        Ok(Self::ScaleReplicas { target_replicas })
    }

    pub const fn op_bit(&self) -> u8 {
        match self {
            Self::RestartTargets(_) => 0,
            Self::ScaleReplicas { .. } => 1,
        }
    }

    pub const fn mask(&self) -> u64 {
        1u64 << self.op_bit()
    }

    pub fn affected_unit_count(&self) -> u64 {
        match self {
            Self::RestartTargets(targets) => targets.len() as u64,
            Self::ScaleReplicas { target_replicas } => u64::from(*target_replicas),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(EECL_MAGIC);
        w.write_u16(EECL_VERSION);
        w.write_u8(self.op_bit());
        match self {
            Self::RestartTargets(targets) => {
                w.write_u16(targets.len() as u16);
                for t in targets {
                    w.write_blob(t.as_str().as_bytes());
                }
            }
            Self::ScaleReplicas { target_replicas } => {
                w.write_u32(*target_replicas);
            }
        }
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != EECL_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        let ver = r.read_u16()?;
        if ver != EECL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let op = match r.read_u8()? {
            0 => decode_sorted_unique_targets(&mut r)?,
            1 => {
                let count = r.read_u32()?;
                Self::scale_replicas(count)?
            }
            other => {
                return Err(ProtocolError::InvalidEnum {
                    field: "eecl.op",
                    value: other,
                });
            }
        };
        r.finish()?;
        Ok(op)
    }
}

fn decode_sorted_unique_targets(r: &mut Reader<'_>) -> Result<ClusterRolloutOp, ProtocolError> {
    let cnt = r.read_u16()? as usize;
    if cnt == 0 || cnt > MAX_RESTART_TARGETS {
        return Err(ProtocolError::LengthOutOfBounds {
            field: "eecl.targets",
            len: cnt,
        });
    }
    let mut targets: Vec<CanonicalName> = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let name = CanonicalName::from_bytes(r.read_blob(63, "eecl.target")?)?;
        if let Some(prev) = targets.last()
            && prev.as_str() >= name.as_str()
        {
            return Err(ProtocolError::InvalidPolicy(
                "EECL restart target list must be strictly sorted and deduplicated",
            ));
        }
        targets.push(name);
    }
    Ok(ClusterRolloutOp::RestartTargets(targets))
}

/// Production `ResourceAdapter` mediating bounded cluster target restarts and workload scaling.
pub struct ClusterRolloutAdapter {
    vault: Arc<SecretlessVault>,
    timeout: Duration,
}

impl ClusterRolloutAdapter {
    pub fn new(vault: Arc<SecretlessVault>, timeout: Duration) -> Self {
        Self { vault, timeout }
    }

    /// Pure, vendor-independent cost schedule callback for offline `ReceiptBundle::verify_with_cost_verifiers`.
    pub fn cost_verifier() -> AdapterCostVerifier {
        Arc::new(|call| {
            let parsed = parse_cluster_rollout_call(call).map_err(|e| e.to_string())?;
            Ok([1, parsed.affected_unit_count()])
        })
    }
}

impl ResourceAdapter for ClusterRolloutAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_CLUSTER_ROLLOUT
    }

    fn executor_id(&self) -> &str {
        "ee-cluster-rollout"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let parsed = parse_cluster_rollout_call(call)?;
        Ok([1, parsed.affected_unit_count()])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let parsed = match parse_cluster_rollout_call(call) {
            Ok(p) => p,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        if let ClusterRolloutOp::RestartTargets(targets) = &parsed
            && targets
                .iter()
                .any(|t| self.vault.contains_any_secret_encoding(t.as_str()))
        {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "outbound cluster rollout target contains encoded vault secret",
            ));
        }
        let payload = match build_cluster_controller_json(&parsed) {
            Ok(b) => b,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        execute_loopback_json_post(
            &self.vault,
            NAMESPACE_CLUSTER_ROLLOUT,
            idempotency_key,
            call,
            &payload,
            (self.timeout, profile),
        )
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let _ = parse_cluster_rollout_call(call)?;
        reconcile_loopback_by_idempotency(
            &self.vault,
            NAMESPACE_CLUSTER_ROLLOUT,
            idempotency_key,
            call,
            true,
            (self.timeout, profile),
        )
    }
}

fn parse_cluster_rollout_call(call: &TypedToolCall) -> Result<ClusterRolloutOp, RuntimeError> {
    let ad = call.adapter_v2().ok_or_else(|| {
        RuntimeError::Executor("expected AdapterCallV2 for cluster rollout".into())
    })?;
    if ad.namespace_id() != NAMESPACE_CLUSTER_ROLLOUT {
        return Err(RuntimeError::Executor(
            "wrong namespace_id for cluster rollout".into(),
        ));
    }
    if call.expected_pre_state().is_none() {
        return Err(RuntimeError::Executor(
            "cluster rollout requires workload generation expected_pre_state CAS".into(),
        ));
    }
    validate_cluster_resource_path(
        call.resource().kind(),
        call.resource().match_mode(),
        call.resource().path_str(),
    )?;
    let parsed = ClusterRolloutOp::decode_exact(ad.adapter_body())?;
    if ad.op_bit() != parsed.op_bit() {
        return Err(RuntimeError::Executor(
            "AdapterCallV2 op_bit disagrees with EECL payload op".into(),
        ));
    }
    Ok(parsed)
}

fn validate_cluster_resource_path(
    kind: ScopeKind,
    mode: MatchMode,
    path: &str,
) -> Result<(), RuntimeError> {
    if kind != ScopeKind::ResourcePath || mode != MatchMode::Exact {
        return Err(RuntimeError::Executor(
            "cluster rollout requires Exact ResourcePath target".into(),
        ));
    }
    let segs: Vec<&str> = path.split('/').collect();
    if segs.len() != 4 || segs[0] != "clusters" {
        return Err(RuntimeError::Executor(
            "cluster rollout path must match clusters/<cluster>/<k8s_namespace>/<workload>".into(),
        ));
    }
    for seg in &segs[1..] {
        let _ = CanonicalName::parse(seg)?;
    }
    Ok(())
}

fn build_cluster_controller_json(op: &ClusterRolloutOp) -> Result<Vec<u8>, RuntimeError> {
    let doc = match op {
        ClusterRolloutOp::RestartTargets(targets) => {
            let names: Vec<&str> = targets.iter().map(CanonicalName::as_str).collect();
            json!({ "op": "restart_targets", "targets": names })
        }
        ClusterRolloutOp::ScaleReplicas { target_replicas } => {
            json!({ "op": "scale_replicas", "target_replicas": target_replicas })
        }
    };
    serde_json::to_vec(&doc)
        .map_err(|_| RuntimeError::Executor("failed to serialize cluster rollout body".into()))
}
