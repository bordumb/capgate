//! Caller-side signing adapter and key-management helpers for `capgate` v1 (Spec 0001 §3–§4).

pub mod audit;
mod evidence;
#[cfg(unix)]
pub mod ipc;
pub mod keyring;
pub mod policy;
mod provisioning;
pub mod threshold;
mod verified_inputs;

pub use evidence::{
    CustodyEpochInput, EventStreamVerificationReport, ReceiptBundle, VerificationRequirements,
    init_custody_dir, load_effective_intervals, pack_trusted_history, read_input,
    verify_event_stream_continuity,
};
#[cfg(unix)]
pub use ipc::{CallerActionResult, CallerClient, CallerPublicationReport, IpcClientError};
pub use keyring::{
    CapabilityKeyring, KeyringError, MAX_KEYRING_CHAINS, evaluate_chain_fit,
    select_unambiguous_chain,
};
pub use provisioning::Provisioning;
pub use threshold::{
    ThresholdIntentKind, assemble_threshold_intent, build_threshold_public_key,
    prepare_threshold_attenuation, prepare_threshold_revocation, prepare_threshold_root_grant,
    public_key_id, sign_threshold_intent_share,
};

use capgate_crypto::{CryptoError, KeyPair, digest_slot, random_object_id};
use capgate_protocol::{
    ActionBody, DecisionFrameV1, DecisionKind, DelegationChain, Deployment, DomainId, EncodedKey,
    HopBody, PolicyRecord, ProtocolError, ResourceScope, RevokeOrderBody, ToolCallRecord,
    TypedToolCall, Writer,
};
use std::path::Path;

#[derive(Debug)]
pub enum SdkError {
    Protocol(ProtocolError),
    Crypto(CryptoError),
    Replay {
        record: u64,
        cause: CryptoError,
    },
    Evidence(String),
    EvidenceSource {
        label: &'static str,
        cause: Box<SdkError>,
    },
    HistoryMismatch {
        epoch: u64,
    },
    InvalidTimeRange,
    ProposalExceedsAuthority,
    BaselineChanged,
    UnmappedPrincipal {
        record: u64,
    },
    EmptyTaskPartition {
        partition: &'static str,
        other_partition_tasks: usize,
    },
    NoTaskEvidence,
    #[cfg(unix)]
    Ipc(IpcClientError),
    Io(std::io::Error),
    InvalidInput(&'static str),
}

impl From<capgate_files::InputError> for SdkError {
    fn from(error: capgate_files::InputError) -> Self {
        match error {
            capgate_files::InputError::Io(error) => Self::Io(error),
            capgate_files::InputError::Invalid(reason) => Self::InvalidInput(reason),
        }
    }
}

impl From<ProtocolError> for SdkError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}
impl From<CryptoError> for SdkError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<std::io::Error> for SdkError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl core::fmt::Display for SdkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "{e}"),
            Self::Replay { record, cause } => write!(f, "audit.jsonl record {record}: {cause}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::EvidenceSource { label, cause } => write!(f, "{label}: {cause}"),
            Self::HistoryMismatch { epoch } => write!(
                f,
                "sidecar epoch {epoch} differs from independently trusted history"
            ),
            Self::InvalidTimeRange => f.write_str("empty time range"),
            Self::ProposalExceedsAuthority => f.write_str("proposal exceeds issuer authority"),
            Self::BaselineChanged => f.write_str("baseline changed, repeat comparison"),
            Self::UnmappedPrincipal { record } => write!(
                f,
                "record {record}: unmapped or retired principal in selected task"
            ),
            Self::EmptyTaskPartition {
                partition,
                other_partition_tasks,
            } => write!(
                f,
                "no {partition} tasks mapped for subject ({other_partition_tasks} tasks in opposite partition)"
            ),
            Self::NoTaskEvidence => f.write_str("task selection lacks evidence"),
            #[cfg(unix)]
            Self::Ipc(e) => write!(f, "{e}"),
            Self::Evidence(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
        }
    }
}

impl std::error::Error for SdkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Replay { cause, .. } | Self::Crypto(cause) => Some(cause),
            Self::Io(e) => Some(e),
            Self::EvidenceSource { cause, .. } => Some(cause.as_ref()),
            #[cfg(unix)]
            Self::Ipc(e) => Some(e),
            Self::Protocol(e) => Some(e),
            _ => None,
        }
    }
}

/// Parameters for minting a root or attenuated delegation hop.
#[derive(Debug, Clone)]
pub struct GrantParams {
    pub scope: ResourceScope,
    pub mask: u64,
    pub can_delegate: bool,
    pub not_before: u64,
    pub exp: u64,
}

/// Write secret key material with owner-only `0600` permissions on Unix (never overwriting).
pub fn save_secret_key(path: &Path, kp: &KeyPair) -> Result<(), SdkError> {
    let bytes = kp.to_secret_bytes();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, &bytes)?;
        Ok(())
    }
}

/// Generate and persist a keypair, returning only the public key ID.
pub fn generate_keypair(
    suite: capgate_protocol::SuiteId,
    secret_path: &Path,
    public_path: &Path,
) -> Result<[u8; 32], SdkError> {
    let pair = KeyPair::generate(suite)?;
    save_keypair_exclusive(secret_path, public_path, &pair)?;
    Ok(pair.kid())
}

/// Atomically reserve BOTH key output paths with exclusive creation before writing either file.
/// Cleans up only the file(s) created by this call on failure.
pub fn save_keypair_exclusive(
    secret_path: &Path,
    pub_path: &Path,
    kp: &KeyPair,
) -> Result<(), SdkError> {
    if secret_path == pub_path {
        return Err(SdkError::InvalidInput("key outputs must be distinct paths"));
    }
    let secret_bytes = kp.to_secret_bytes();
    let pub_bytes = kp.public_key().to_bytes();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut sec_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(secret_path)?;
        let mut pub_file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(pub_path)
        {
            Ok(f) => f,
            Err(e) => {
                drop(sec_file);
                let _ = std::fs::remove_file(secret_path);
                return Err(e.into());
            }
        };
        let write_res = sec_file
            .write_all(&secret_bytes)
            .and_then(|()| sec_file.sync_all())
            .and_then(|()| pub_file.write_all(&pub_bytes))
            .and_then(|()| pub_file.sync_all());
        if let Err(e) = write_res {
            drop(sec_file);
            drop(pub_file);
            let _ = std::fs::remove_file(secret_path);
            let _ = std::fs::remove_file(pub_path);
            return Err(e.into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut sec_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(secret_path)?;
        let mut pub_file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(pub_path)
        {
            Ok(f) => f,
            Err(e) => {
                drop(sec_file);
                let _ = std::fs::remove_file(secret_path);
                return Err(e.into());
            }
        };
        use std::io::Write;
        if let Err(e) = sec_file
            .write_all(&secret_bytes)
            .and_then(|()| pub_file.write_all(&pub_bytes))
        {
            drop(sec_file);
            drop(pub_file);
            let _ = std::fs::remove_file(secret_path);
            let _ = std::fs::remove_file(pub_path);
            return Err(e.into());
        }
        Ok(())
    }
}

/// Load a secret key from a single non-blocking descriptor, rejecting symlinks, special files
/// (such as FIFOs without a writer), and any mode other than exact `0600` on Unix.
pub fn load_secret_key(path: &Path) -> Result<KeyPair, SdkError> {
    let file = capgate_files::open_regular(path)?;
    capgate_files::check_single_link(&file.metadata()?, true).map_err(SdkError::InvalidInput)?;
    let bytes = capgate_files::read_bounded(file, 128)?;
    Ok(KeyPair::from_secret_bytes(&bytes)?)
}

pub fn save_public_key(path: &Path, key: &EncodedKey) -> Result<(), SdkError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    f.write_all(&key.to_bytes())?;
    f.sync_all()?;
    Ok(())
}

pub fn load_public_key(path: &Path) -> Result<EncodedKey, SdkError> {
    let bytes = read_input(path)?;
    let mut r = capgate_protocol::Reader::new(&bytes);
    let key = EncodedKey::decode(&mut r)?;
    r.finish()?;
    Ok(key)
}

/// Mint a new single-hop root grant (`index = 0`).
pub fn mint_root_grant(
    root: &KeyPair,
    child: &EncodedKey,
    deployment: Deployment,
    params: GrantParams,
) -> Result<Vec<u8>, SdkError> {
    if child.suite == capgate_protocol::SuiteId::ThresholdV1 && !params.can_delegate {
        return Err(SdkError::InvalidInput(
            "ThresholdV1 child hop requires --can-delegate (leaf ActionPoP requires a base suite)",
        ));
    }
    let chain_id = random_object_id()?;
    let revocation_id = random_object_id()?;
    let body = HopBody {
        chain_id,
        index: 0,
        revocation_id,
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: child.clone(),
        deployment,
        scope: params.scope,
        mask: params.mask,
        can_delegate: params.can_delegate,
        not_before: params.not_before,
        exp: params.exp,
        previous: [0u8; 64],
    };
    let body_bytes = body.to_bytes();
    let sig = root.sign_domain(DomainId::RootGrant, &body_bytes)?;
    let mut w = Writer::new();
    w.write_blob(&body_bytes);
    w.write_bytes(&sig);
    let chain_bytes = DelegationChain::encode_from_signed(&[w.into_bytes()])?;
    let _ = DelegationChain::decode_exact(&chain_bytes)?;
    Ok(chain_bytes)
}

/// Attenuate an existing delegation chain by appending one child hop signed by its leaf key.
pub fn attenuate_grant(
    parent_key: &KeyPair,
    parent_chain_bytes: &[u8],
    child: &EncodedKey,
    params: GrantParams,
) -> Result<Vec<u8>, SdkError> {
    if child.suite == capgate_protocol::SuiteId::ThresholdV1 && !params.can_delegate {
        return Err(SdkError::InvalidInput(
            "ThresholdV1 child hop requires --can-delegate (leaf ActionPoP requires a base suite)",
        ));
    }
    let parent_chain = DelegationChain::decode_exact(parent_chain_bytes)?;
    let last = parent_chain
        .hops()
        .last()
        .ok_or(SdkError::InvalidInput("empty parent chain"))?;
    let last_body = last.body();
    if !last_body.can_delegate {
        return Err(SdkError::InvalidInput("parent hop lacks can_delegate"));
    }
    if parent_key.kid() != capgate_crypto::key_id(&last_body.child) {
        return Err(SdkError::InvalidInput(
            "parent key does not match chain leaf",
        ));
    }
    if (params.mask & !last_body.mask) != 0
        || params.not_before < last_body.not_before
        || params.exp > last_body.exp
        || !last_body.scope.contains(&params.scope)
    {
        return Err(SdkError::InvalidInput(
            "child grant must strictly narrow parent mask, window, and scope",
        ));
    }
    let next_index = last_body
        .index
        .checked_add(1)
        .ok_or(SdkError::InvalidInput("hop index overflow"))?;
    // Per Spec 0001 §4.A.3: `previous = D(previous_issuer_suite, 9, previous_signed_hop)`.
    let prev_digest = digest_slot(
        last_body.parent_suite,
        DomainId::HopDigest,
        last.raw_signed(),
    )
    .into_bytes();
    let revocation_id = random_object_id()?;
    let body = HopBody {
        chain_id: last_body.chain_id,
        index: next_index,
        revocation_id,
        parent_kid: parent_key.kid(),
        parent_suite: parent_key.suite(),
        child: child.clone(),
        deployment: last_body.deployment.clone(),
        scope: params.scope,
        mask: params.mask,
        can_delegate: params.can_delegate,
        not_before: params.not_before,
        exp: params.exp,
        previous: prev_digest,
    };
    let body_bytes = body.to_bytes();
    let sig = parent_key.sign_domain(DomainId::DelegationHop, &body_bytes)?;
    let mut w = Writer::new();
    w.write_blob(&body_bytes);
    w.write_bytes(&sig);
    let mut raw_hops: Vec<Vec<u8>> = parent_chain
        .hops()
        .iter()
        .map(|h| h.raw_signed().to_vec())
        .collect();
    raw_hops.push(w.into_bytes());
    let chain_bytes = DelegationChain::encode_from_signed(&raw_hops)?;
    let _ = DelegationChain::decode_exact(&chain_bytes)?;
    Ok(chain_bytes)
}

/// Sign an `ActionSubmission` with the caller's leaf key.
///
/// # Sequence progression (Spec 0001 §4.C.1, §4.D.2)
/// - Fresh `(deployment, root_kid, chain_id, leaf_kid)` streams begin at gateway `state_seq = 0`,
///   so the first call must use `seq = 1`.
/// - **Only a committed `DecisionKind::Allow` advances `state_seq`** (to `decision.next_seq`, so
///   the next call uses `decision.next_seq + 1`).
/// - **A committed `DecisionKind::Deny` does NOT advance `state_seq`.** The next fresh action on
///   that stream must reuse the **same `seq`** with a fresh `action_id` (generated automatically
///   on each call). Use [`ActionStream`] to track `seq` automatically across `Allow` and `Deny`.
pub fn sign_action_submission(
    chain_bytes: &[u8],
    leaf: &KeyPair,
    policy: &PolicyRecord,
    seq: u64,
    issued_at: u64,
    call: ToolCallRecord,
) -> Result<Vec<u8>, SdkError> {
    let chain = DelegationChain::decode_exact(chain_bytes)?;
    sign_typed_action(&chain, leaf, policy, seq, issued_at, call.try_into()?)
}

/// Sign for a long-lived caller session using its already parsed delegation.
///
/// # Sequence progression (Spec 0001 §4.C.1, §4.D.2)
/// - Only `DecisionKind::Allow` increments the gateway stream sequence (`next_seq = seq`).
/// - `DecisionKind::Deny` preserves `state_seq`, so the next fresh call after a `Deny` must pass
///   the **same `seq`** again (never `seq + 1`, which would be rejected with `ReasonCode::Replay`).
/// - Prefer [`ActionStream`] in multi-step callers so `Allow` vs `Deny` sequence progression is
///   enforced automatically.
pub fn sign_typed_action(
    chain: &DelegationChain,
    leaf: &KeyPair,
    policy: &PolicyRecord,
    seq: u64,
    issued_at: u64,
    call: TypedToolCall,
) -> Result<Vec<u8>, SdkError> {
    let last = chain
        .hops()
        .last()
        .ok_or(SdkError::InvalidInput("empty chain"))?;
    let last_body = last.body();
    if last_body.deployment != policy.deployment {
        return Err(SdkError::InvalidInput(
            "chain deployment does not match policy",
        ));
    }
    if leaf.suite() != last_body.child.suite
        || leaf.kid() != capgate_crypto::key_id(&last_body.child)
    {
        return Err(SdkError::InvalidInput(
            "signing key does not match chain leaf",
        ));
    }
    let chain_digest = digest_slot(leaf.suite(), DomainId::ChainDigest, chain.raw());
    let pol_digest = capgate_crypto::policy_digest(policy).into_bytes();
    let action_id = random_object_id()?;
    let action = ActionBody::from_typed(
        policy.deployment.clone(),
        pol_digest,
        last.body().chain_id,
        chain_digest,
        leaf.kid(),
        seq,
        action_id,
        issued_at,
        call,
    )?;
    let action_bytes = action.to_bytes();
    let sig = leaf.sign_domain(DomainId::ActionPoP, &action_bytes)?;
    let mut w = Writer::new();
    w.write_blob(chain.raw());
    w.write_blob(&action_bytes);
    w.write_bytes(&sig);
    Ok(w.into_bytes())
}

/// Stateful per-stream Proof-of-Possession signer enforcing Spec 0001 sequence progression:
/// `next_seq` advances **only** after observing `DecisionKind::Allow` and stays unchanged after
/// `DecisionKind::Deny`.
pub struct ActionStream<'a> {
    chain: DelegationChain,
    leaf: &'a KeyPair,
    next_seq: Option<u64>,
}

impl<'a> ActionStream<'a> {
    /// Construct a stream tracker starting at `initial_next_seq` (`1` for a fresh grant stream, or
    /// the value returned by `next_seq` on resume).
    pub fn new(
        chain: DelegationChain,
        leaf: &'a KeyPair,
        initial_next_seq: u64,
    ) -> Result<Self, SdkError> {
        if initial_next_seq == 0 {
            return Err(SdkError::InvalidInput(
                "initial action sequence must be >= 1",
            ));
        }
        let last = chain
            .hops()
            .last()
            .ok_or(SdkError::InvalidInput("empty chain"))?;
        if leaf.suite() != last.body().child.suite
            || leaf.kid() != capgate_crypto::key_id(&last.body().child)
        {
            return Err(SdkError::InvalidInput(
                "signing key does not match chain leaf",
            ));
        }
        Ok(Self {
            chain,
            leaf,
            next_seq: Some(initial_next_seq),
        })
    }

    pub fn chain(&self) -> &DelegationChain {
        &self.chain
    }

    pub fn next_seq(&self) -> Option<u64> {
        self.next_seq
    }

    /// Sign `call` at the current `next_seq` without advancing the counter until the gateway's
    /// committed decision is passed to [`Self::observe_decision`].
    pub fn sign_next(
        &self,
        policy: &PolicyRecord,
        issued_at: u64,
        call: TypedToolCall,
    ) -> Result<Vec<u8>, SdkError> {
        let seq = self.next_seq.ok_or(SdkError::InvalidInput(
            "stream sequence exhausted; use a fresh leaf key",
        ))?;
        sign_typed_action(&self.chain, self.leaf, policy, seq, issued_at, call)
    }

    /// Update `next_seq` from a committed gateway `DecisionFrameV1`: advances on `Allow` and
    /// preserves the current `next_seq` on `Deny`.
    pub fn observe_decision(&mut self, decision: &DecisionFrameV1) {
        if decision.decision == DecisionKind::Allow {
            self.next_seq = decision.next_seq.checked_add(1);
        }
    }
}

/// Sign a `RevokeSubmission` targeting hop `index` (using the immediate issuer or root key).
pub fn sign_revoke_submission(
    full_chain_bytes: &[u8],
    index: u8,
    issuer: &KeyPair,
    policy: &PolicyRecord,
    issued_at: u64,
) -> Result<Vec<u8>, SdkError> {
    let full = DelegationChain::decode_exact(full_chain_bytes)?;
    let idx = index as usize;
    if idx >= full.hops().len() {
        return Err(SdkError::InvalidInput("revoke index out of range"));
    }
    let prefix_hops: Vec<Vec<u8>> = full.hops()[..=idx]
        .iter()
        .map(|h| h.raw_signed().to_vec())
        .collect();
    let target_chain_bytes = DelegationChain::encode_from_signed(&prefix_hops)?;
    let target_hop = full.hops()[idx].body();
    let root_hop = full.hops()[0].body();
    if target_hop.deployment != policy.deployment {
        return Err(SdkError::InvalidInput(
            "chain deployment does not match policy",
        ));
    }
    let issuer_kid = issuer.kid();
    let authorized = (issuer_kid == root_hop.parent_kid && issuer.suite() == root_hop.parent_suite)
        || (issuer_kid == target_hop.parent_kid && issuer.suite() == target_hop.parent_suite);
    if !authorized {
        return Err(SdkError::InvalidInput(
            "revoke signer is neither chain root nor target immediate issuer",
        ));
    }
    let tcd = digest_slot(issuer.suite(), DomainId::ChainDigest, &target_chain_bytes).into_bytes();
    let pol_digest = capgate_crypto::policy_digest(policy).into_bytes();
    let order_id = random_object_id()?;
    let order = RevokeOrderBody {
        deployment: policy.deployment.clone(),
        policy_digest: pol_digest,
        chain_id: target_hop.chain_id,
        index,
        revocation_id: target_hop.revocation_id,
        target_chain_digest: tcd,
        issuer_kid: issuer.kid(),
        order_id,
        issued_at,
    };
    let ob = order.to_bytes();
    let sig = issuer.sign_domain(DomainId::Revocation, &ob)?;
    let mut w = Writer::new();
    w.write_blob(&target_chain_bytes);
    w.write_blob(&ob);
    w.write_bytes(&sig);
    Ok(w.into_bytes())
}
