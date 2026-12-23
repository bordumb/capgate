//! Tests that open a gateway and its store through the public library.

mod checkpoints;
mod common;
mod concurrent_callers;
mod epochs;
mod exports;
mod fixtures;
mod gateway_workflow;
#[cfg(unix)]
mod in_process;
mod ipc;
mod mcp;
mod observations;
mod pending_journal;
mod pins;
mod replay;
mod roles;
mod storage;
mod unicode;

use fixtures::*;

use capgate_crypto::{
    KeyPair, ValidatedEpoch, VerifyOptions, digest_slot, key_id, policy_digest, trust_digest,
    verify_log_from_genesis,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, HopBody, MatchMode, ObjectId, PolicyRecord, ProfileId, ReasonCode,
    ResourceScope, SCHEMA_VERSION, SuiteId, ToolCallRecord, TrustBundle, TrustEntry, TrustRole,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, McpMessage, StateStore, WorkspaceExecutor,
    classify_mcp_message, reconstruct_tools_call_json,
};
use common::{build_action_submission, build_revoke_submission, build_signed_hop};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
