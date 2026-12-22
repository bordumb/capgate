//! Networked multi-party approval daemon, ownership-routed `Hop.version = 3` escalation intents,
//! duplicate coalescing, sliding-window rate limits, WebAuthn `ES256` step-up enforcement, and
//! transactional redacted notification outbox (`EE Spec 0004 §3.1`).

use crate::approval::{
    APPROVAL_SCHEMA_SQL, ApprovalState, collect_forbidden_principals, encode_forbidden_principals,
    ensure_member_in_quorum, ensure_not_self_approver, evaluate_quorum_progress,
    insert_member_vote, load_locked_request, principal_overlaps, resolve_terminal_state,
};
use crate::routing_policy::{
    OutboxNotificationEvent, OwnershipRoutingPolicy, OwnershipRoutingRule, RoutedEscalationRequest,
    escape_and_redact_untrusted_note,
};
use crate::vault::SecretlessVault;
use crate::webauthn::{
    RegisteredWebAuthnCredential, WebAuthnAssertion, WebAuthnPublicKeyP256,
    parse_json_no_duplicate_keys, verify_webauthn_step_up_assertion,
};
use capgate_crypto::{decode_canonical_threshold_key, key_id};
use capgate_ee_postgres::{PostgresStateBackend, PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    DelegationChain, Deployment, EncodedKey, ObjectId, QuotaLimit, parse_lower_hex, to_hex,
};
use capgate_runtime::{AnchoredClock, RuntimeError, random_object_id};
use capgate_sdk::{
    GrantV2Params, extract_chain_dependencies, prepare_threshold_attenuation_v3,
    verify_threshold_intent_share,
};
use postgres::{Client, Transaction};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const COALESCE_DOMAIN: &[u8] = b"capgate/ee/approval-coalesce/v1\0";
const PRINCIPAL_LOCK_DOMAIN: &[u8] = b"capgate/ee/approval-principal-lock/v1\0";
const MAX_DAEMON_HTTP_BYTES: usize = 512 * 1024;
const MAX_SUBMIT_CLOCK_SKEW_S: u64 = 60;
const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);

const DAEMON_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_routed_approvals (
    request_id BYTEA PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL,
    coalesce_key BYTEA NOT NULL,
    requester_leaf_kid BYTEA NOT NULL,
    rule_id TEXT NOT NULL,
    require_webauthn BOOLEAN NOT NULL,
    namespace_id INTEGER NOT NULL,
    target_path TEXT NOT NULL,
    op_mask BIGINT NOT NULL,
    derived_cost_slot0 BIGINT NOT NULL,
    derived_cost_slot1 BIGINT NOT NULL,
    untrusted_reason_escaped TEXT NOT NULL,
    submitted_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ee_routed_coalesce
    ON ee_routed_approvals (deployment_bytes, coalesce_key);
CREATE INDEX IF NOT EXISTS idx_ee_routed_requester
    ON ee_routed_approvals (deployment_bytes, requester_leaf_kid);

CREATE TABLE IF NOT EXISTS ee_approval_rate_events (
    event_seq BIGSERIAL PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL,
    requester_leaf_kid BYTEA NOT NULL,
    submitted_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ee_rate_events_lookup
    ON ee_approval_rate_events (deployment_bytes, requester_leaf_kid, submitted_at);

CREATE TABLE IF NOT EXISTS ee_approval_outbox (
    cursor_id BIGSERIAL PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL,
    request_id BYTEA NOT NULL,
    event_state TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    acked_at BIGINT
);

CREATE TABLE IF NOT EXISTS ee_custodian_webauthn_keys (
    deployment_bytes BYTEA NOT NULL,
    member_kid BYTEA NOT NULL,
    credential_id BYTEA NOT NULL,
    rp_id_hash BYTEA NOT NULL,
    expected_origin TEXT NOT NULL,
    public_key_sec1 BYTEA NOT NULL,
    last_sign_count BIGINT NOT NULL,
    PRIMARY KEY (deployment_bytes, member_kid, credential_id)
);
"#;

/// Structured errors returned by [`ApprovalDaemonService`] so callers distinguish rate-limiting
/// (`HTTP 429`) from authorization/state conflicts without parsing error strings.
#[derive(Debug)]
pub enum ApprovalDaemonError {
    RateLimited(&'static str),
    Runtime(RuntimeError),
}

impl From<RuntimeError> for ApprovalDaemonError {
    fn from(e: RuntimeError) -> Self {
        Self::Runtime(e)
    }
}

impl From<capgate_protocol::ProtocolError> for ApprovalDaemonError {
    fn from(e: capgate_protocol::ProtocolError) -> Self {
        Self::Runtime(RuntimeError::Protocol(e))
    }
}

impl core::fmt::Display for ApprovalDaemonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RateLimited(msg) => write!(f, "rate limited: {msg}"),
            Self::Runtime(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ApprovalDaemonError {}

/// Outcome returned when submitting an escalation request to [`ApprovalDaemonService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedSubmitOutcome {
    request_id: ObjectId,
    coalesced: bool,
    rule_id: String,
    expires_at: u64,
    require_webauthn: bool,
}

impl RoutedSubmitOutcome {
    pub fn request_id(&self) -> ObjectId {
        self.request_id
    }
    pub fn coalesced(&self) -> bool {
        self.coalesced
    }
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn require_webauthn(&self) -> bool {
        self.require_webauthn
    }
}

/// Inspection snapshot of a routed approval request (including `intent_bytes` for custodian signing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedRequestInspection {
    request_id: ObjectId,
    rule_id: String,
    require_webauthn: bool,
    expires_at: u64,
    intent_bytes: Vec<u8>,
    state: ApprovalState,
}

impl RoutedRequestInspection {
    pub fn request_id(&self) -> ObjectId {
        self.request_id
    }
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }
    pub fn require_webauthn(&self) -> bool {
        self.require_webauthn
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn intent_bytes(&self) -> &[u8] {
        &self.intent_bytes
    }
    pub fn state(&self) -> &ApprovalState {
        &self.state
    }
}

struct RoutedRowMeta {
    dep_bytes: Vec<u8>,
    requester_kid: [u8; 32],
    rule_id: String,
    require_webauthn: bool,
    namespace_id: u16,
    target_path: String,
    op_mask: u64,
    derived_cost: [u64; 2],
    escaped_note: String,
    expires_at: u64,
}

/// Networked multi-party approval service enforcing server-pinned [`OwnershipRoutingPolicy`],
/// `Hop.version = 3` tethering, coalescing, rate limits, WebAuthn step-up, and redacted outbox.
pub struct ApprovalDaemonService {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    policy: OwnershipRoutingPolicy,
    vault: Option<Arc<SecretlessVault>>,
    bearer_token: Zeroizing<String>,
    outbox_bearer_token: Option<Zeroizing<String>>,
    clock: AnchoredClock,
}

impl ApprovalDaemonService {
    pub fn initialize(
        conn_str: &str,
        policy: OwnershipRoutingPolicy,
        vault: Option<Arc<SecretlessVault>>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(
            conn_str,
            PostgresTlsMode::DisableLoopbackOnly,
            policy,
            vault,
            bearer_token,
        )
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
        policy: OwnershipRoutingPolicy,
        vault: Option<Arc<SecretlessVault>>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, RuntimeError> {
        let tok = validate_daemon_token(bearer_token.into())?;
        init_approval_daemon_schema(conn_str, &tls_mode)?;
        let hwm = PostgresStateBackend::read_deployment_clock_hwm_with_tls(
            conn_str,
            &tls_mode,
            policy.deployment(),
        )?;
        let clock = AnchoredClock::from_system_checked(hwm)?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            policy,
            vault,
            bearer_token: tok,
            outbox_bearer_token: None,
            clock,
        })
    }

    /// Configure a distinct bearer token strictly for notification-shipper `/v1/approvals/outbox-{poll,ack}`
    /// endpoints so requesters holding `--token` cannot acknowledge or suppress alerts.
    pub fn set_outbox_bearer_token(
        &mut self,
        token: impl Into<String>,
    ) -> Result<(), RuntimeError> {
        let tok = validate_daemon_token(token.into())?;
        if tok
            .as_bytes()
            .ct_eq(self.bearer_token.as_bytes())
            .unwrap_u8()
            == 1
        {
            return Err(RuntimeError::Conflict(
                "approval daemon --outbox-token must differ from requester --token",
            ));
        }
        self.outbox_bearer_token = Some(tok);
        Ok(())
    }

    pub fn deployment(&self) -> &Deployment {
        self.policy.deployment()
    }

    /// Pin a custodian's FIDO2/WebAuthn hardware `ES256` credential in `ee_custodian_webauthn_keys`.
    pub fn register_custodian_webauthn_key(
        &self,
        cred: &RegisteredWebAuthnCredential,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let dep = self.policy.deployment().to_bytes();
        let sc_i64 = i64::from(cred.last_sign_count());
        client
            .execute(
                "INSERT INTO ee_custodian_webauthn_keys \
                 (deployment_bytes, member_kid, credential_id, rp_id_hash, expected_origin, \
                  public_key_sec1, last_sign_count) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (deployment_bytes, member_kid, credential_id) DO UPDATE \
                 SET rp_id_hash = EXCLUDED.rp_id_hash, \
                     expected_origin = EXCLUDED.expected_origin, \
                     public_key_sec1 = EXCLUDED.public_key_sec1, \
                     last_sign_count = GREATEST(ee_custodian_webauthn_keys.last_sign_count, EXCLUDED.last_sign_count)",
                &[
                    &dep.as_slice(),
                    &cred.member_kid().as_slice(),
                    &cred.credential_id(),
                    &cred.rp_id_hash().as_slice(),
                    &cred.expected_origin(),
                    &cred.public_key().as_sec1_bytes().as_slice(),
                    &sc_i64,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("register WebAuthn key: {e}")))?;
        Ok(())
    }

    /// Authenticate requester PoP, resolve server-pinned ownership rule, coalesce duplicates,
    /// enforce rate limits, build a `Hop.version = 3` tethered `ThresholdIntent`, and queue a
    /// redacted `"Pending"` notification in `ee_approval_outbox`.
    pub fn submit_routed_escalation(
        &self,
        req: &RoutedEscalationRequest,
        now: u64,
    ) -> Result<RoutedSubmitOutcome, ApprovalDaemonError> {
        let (orig_chain, requester_pub) = req.verify_leaf_pop()?;
        if &orig_chain.hops()[0].body().deployment != self.policy.deployment() {
            return Err(RuntimeError::Conflict("originating chain deployment mismatch").into());
        }
        if now.abs_diff(req.issued_at()) > MAX_SUBMIT_CLOCK_SKEW_S {
            return Err(
                RuntimeError::Conflict("escalation PoP issued_at outside skew window").into(),
            );
        }
        let rule = self.resolve_and_check_rule_bounds(req)?;
        let requester_kid = key_id(&requester_pub);
        let coalesce_key = compute_coalesce_key(self.policy.deployment(), &requester_kid, req);

        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("submit escalation tx: {e}")))?;
        lock_principal_and_verify_chains(
            &mut tx,
            self.policy.deployment(),
            &requester_kid,
            &orig_chain,
            rule,
            now,
        )?;
        expire_overdue_principal_requests(&mut tx, self.policy.deployment(), &requester_kid, now)?;
        if let Some(existing) =
            find_coalesced_pending(&mut tx, self.policy.deployment(), &coalesce_key, now)?
        {
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit coalesced escalation: {e}")))?;
            return Ok(existing);
        }
        enforce_rate_limits_in_tx(&mut tx, &self.policy, &requester_kid, now)?;
        let outcome = self.insert_new_routed_escalation(
            &mut tx,
            req,
            (&orig_chain, &requester_pub, &requester_kid),
            rule,
            &coalesce_key,
            now,
        )?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit new escalation: {e}")))?;
        Ok(outcome)
    }

    fn resolve_and_check_rule_bounds(
        &self,
        req: &RoutedEscalationRequest,
    ) -> Result<&OwnershipRoutingRule, RuntimeError> {
        let rule = self.policy.resolve_narrowest_rule(
            req.namespace_id(),
            req.target_scope(),
            req.op_mask(),
        )?;
        if !rule.quotas_within_ceiling(req.requested_quotas()) {
            return Err(RuntimeError::Conflict(
                "requested escalation quotas exceed server-pinned OwnershipRoutingRule max_quota",
            ));
        }
        Ok(rule)
    }

    fn insert_new_routed_escalation(
        &self,
        tx: &mut Transaction<'_>,
        req: &RoutedEscalationRequest,
        orig: (&DelegationChain, &EncodedKey, &[u8; 32]),
        rule: &OwnershipRoutingRule,
        coalesce_key: &[u8; 64],
        now: u64,
    ) -> Result<RoutedSubmitOutcome, RuntimeError> {
        let (orig_chain, requester_pub, requester_kid) = orig;
        let parent_chain = DelegationChain::decode_exact(rule.issuing_parent_chain_bytes())?;
        let clamped_exp = compute_clamped_expiration(
            orig_chain,
            &parent_chain,
            req.requested_duration_s(),
            rule.max_duration_s(),
            now,
        )?;
        let intent_bytes = build_tethered_v3_intent(
            self.policy.deployment(),
            req,
            (orig_chain, requester_pub),
            rule,
            (now, clamped_exp),
        )?;
        let forbidden_blob = build_routed_forbidden_blob(
            &parent_chain,
            orig_chain,
            requester_pub,
            rule.required_threshold_key(),
        )?;
        let tp = decode_canonical_threshold_key(rule.required_threshold_key())?;
        let req_id = random_object_id()?;
        let meta = self.build_routed_row_meta(req, rule, *requester_kid, clamped_exp);
        let quorum = (
            rule.required_threshold_key(),
            tp.threshold(),
            tp.members().len() as u8,
        );
        let blobs = (
            intent_bytes.as_slice(),
            forbidden_blob.as_slice(),
            req.call_digest(),
            coalesce_key,
        );
        persist_routed_request_and_outbox(tx, req_id, quorum, blobs, &meta, now)?;
        Ok(RoutedSubmitOutcome {
            request_id: req_id,
            coalesced: false,
            rule_id: meta.rule_id,
            expires_at: clamped_exp,
            require_webauthn: meta.require_webauthn,
        })
    }

    fn build_routed_row_meta(
        &self,
        req: &RoutedEscalationRequest,
        rule: &OwnershipRoutingRule,
        requester_kid: [u8; 32],
        expires_at: u64,
    ) -> RoutedRowMeta {
        RoutedRowMeta {
            dep_bytes: self.policy.deployment().to_bytes(),
            requester_kid,
            rule_id: rule.rule_id().as_str().to_owned(),
            require_webauthn: rule.require_webauthn_step_up(),
            namespace_id: req.namespace_id(),
            target_path: req.target_scope().path_str().to_owned(),
            op_mask: req.op_mask(),
            derived_cost: summarize_requested_cost(req.requested_quotas()),
            escaped_note: escape_and_redact_untrusted_note(
                req.untrusted_note(),
                self.vault.as_deref(),
            ),
            expires_at,
        }
    }

    /// Inspect current status, quorum progress, `intent_bytes`, and `assembled_chain` (when approved).
    pub fn inspect_routed_request(
        &self,
        request_id: ObjectId,
        now: u64,
    ) -> Result<RoutedRequestInspection, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("inspect approval tx: {e}")))?;
        let locked = load_locked_request(&mut tx, request_id, now)?;
        let meta =
            load_routed_meta_for_update(&mut tx, request_id, &self.policy.deployment().to_bytes())?;
        let was_pending = locked.status == "PENDING";
        let state = match resolve_terminal_state(&mut tx, request_id, &locked, now)? {
            Some(term) => {
                if was_pending && term == ApprovalState::Expired && locked.hwm >= locked.exp {
                    append_outbox_event(&mut tx, request_id, &meta, "Expired")?;
                }
                term
            }
            None => load_pending_vote_counts(&mut tx, request_id, locked.k)?,
        };
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit inspect approval: {e}")))?;
        Ok(RoutedRequestInspection {
            request_id,
            rule_id: meta.rule_id,
            require_webauthn: meta.require_webauthn,
            expires_at: meta.expires_at,
            intent_bytes: locked.intent_bytes,
            state,
        })
    }

    /// Record a custodian's detached `ThresholdShare` approval vote (requiring a valid P-256
    /// WebAuthn `UP+UV` assertion bound to `(request_id, Sha512(share_bytes))` whenever the
    /// matched rule has `require_webauthn_step_up == true`).
    pub fn approve_routed_request(
        &self,
        request_id: ObjectId,
        threshold_share_bytes: &[u8],
        webauthn_assertion: Option<&WebAuthnAssertion>,
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("routed approve tx: {e}")))?;
        let locked = load_locked_request(&mut tx, request_id, now)?;
        let meta =
            load_routed_meta_for_update(&mut tx, request_id, &self.policy.deployment().to_bytes())?;
        let member_pub = verify_threshold_intent_share(&locked.intent_bytes, threshold_share_bytes)
            .map_err(|_| RuntimeError::WrongPrincipal)?;
        let member_kid = key_id(&member_pub);
        ensure_member_in_quorum(&locked.threshold_pub, &member_kid)?;
        ensure_not_self_approver(&locked.forbidden_principals, &member_pub)?;
        let was_pending = locked.status == "PENDING";
        if let Some(term) = resolve_terminal_state(&mut tx, request_id, &locked, now)? {
            if was_pending && term == ApprovalState::Expired && locked.hwm >= locked.exp {
                append_outbox_event(&mut tx, request_id, &meta, "Expired")?;
            }
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit terminal approve: {e}")))?;
            return Ok(term);
        }
        enforce_optional_webauthn_step_up(
            &mut tx,
            &meta,
            &member_kid,
            request_id,
            threshold_share_bytes,
            webauthn_assertion,
        )?;
        insert_member_vote(
            &mut tx,
            request_id,
            &member_kid,
            true,
            Some(threshold_share_bytes),
            now,
        )?;
        let state = evaluate_quorum_progress(&mut tx, request_id, &locked)?;
        self.finalize_assembled_approval(&mut tx, request_id, &meta, &state, was_pending, now)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit routed approve: {e}")))?;
        Ok(state)
    }

    fn finalize_assembled_approval(
        &self,
        tx: &mut Transaction<'_>,
        request_id: ObjectId,
        meta: &RoutedRowMeta,
        state: &ApprovalState,
        was_pending: bool,
        now: u64,
    ) -> Result<(), RuntimeError> {
        if was_pending && let ApprovalState::Approved { chain_bytes } = state {
            let assembled = DelegationChain::decode_exact(chain_bytes)?;
            let _ = PostgresStateBackend::verify_active_delegation_chain_in_tx(
                tx,
                self.policy.deployment(),
                &assembled,
                now,
            )?;
            append_outbox_event(tx, request_id, meta, "Assembled")?;
        }
        Ok(())
    }

    /// Record a custodian's authenticated rejection proof over `intent_bytes`.
    pub fn reject_routed_request(
        &self,
        request_id: ObjectId,
        threshold_share_bytes: &[u8],
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("routed reject tx: {e}")))?;
        let locked = load_locked_request(&mut tx, request_id, now)?;
        let meta =
            load_routed_meta_for_update(&mut tx, request_id, &self.policy.deployment().to_bytes())?;
        let member_pub = verify_threshold_intent_share(&locked.intent_bytes, threshold_share_bytes)
            .map_err(|_| RuntimeError::WrongPrincipal)?;
        let member_kid = key_id(&member_pub);
        ensure_member_in_quorum(&locked.threshold_pub, &member_kid)?;
        let was_pending = locked.status == "PENDING";
        if let Some(term) = resolve_terminal_state(&mut tx, request_id, &locked, now)? {
            if was_pending && term == ApprovalState::Expired && locked.hwm >= locked.exp {
                append_outbox_event(&mut tx, request_id, &meta, "Expired")?;
            }
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit terminal reject: {e}")))?;
            return Ok(term);
        }
        insert_member_vote(&mut tx, request_id, &member_kid, false, None, now)?;
        let state = evaluate_quorum_progress(&mut tx, request_id, &locked)?;
        if was_pending && matches!(state, ApprovalState::FinalDenied { .. }) {
            append_outbox_event(&mut tx, request_id, &meta, "FinalDenied")?;
        }
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit routed reject: {e}")))?;
        Ok(state)
    }

    /// Poll unacknowledged redacted notification events from `ee_approval_outbox` after `after_cursor`.
    pub fn poll_outbox(
        &self,
        after_cursor: u64,
        limit: usize,
    ) -> Result<Vec<OutboxNotificationEvent>, RuntimeError> {
        let mut client = self.connect()?;
        let dep = self.policy.deployment().to_bytes();
        let after_i64 =
            i64::try_from(after_cursor).map_err(|_| RuntimeError::Conflict("cursor overflow"))?;
        let lim_i64 = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let rows = client
            .query(
                "SELECT cursor_id, request_id, event_state, payload_json \
                 FROM ee_approval_outbox \
                 WHERE deployment_bytes = $1 AND acked_at IS NULL AND cursor_id > $2 \
                 ORDER BY cursor_id ASC LIMIT $3",
                &[&dep.as_slice(), &after_i64, &lim_i64],
            )
            .map_err(|e| RuntimeError::State(format!("poll approval outbox: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let cid = u64::try_from(r.get::<_, i64>(0))
                .map_err(|_| RuntimeError::State("negative outbox cursor_id".into()))?;
            let rid_arr: [u8; 16] = r
                .get::<_, &[u8]>(1)
                .try_into()
                .map_err(|_| RuntimeError::State("corrupt outbox request_id".into()))?;
            out.push(OutboxNotificationEvent::new(
                cid,
                ObjectId::from_bytes(rid_arr)?,
                r.get(2),
                r.get(3),
            ));
        }
        Ok(out)
    }

    /// Acknowledge delivery of redacted outbox events up to and including `up_to_cursor`.
    pub fn ack_outbox(&self, up_to_cursor: u64, now: u64) -> Result<u64, RuntimeError> {
        let mut client = self.connect()?;
        let dep = self.policy.deployment().to_bytes();
        let cur_i64 =
            i64::try_from(up_to_cursor).map_err(|_| RuntimeError::Conflict("cursor overflow"))?;
        let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("now overflow"))?;
        client
            .execute(
                "UPDATE ee_approval_outbox SET acked_at = $3 \
                 WHERE deployment_bytes = $1 AND acked_at IS NULL AND cursor_id <= $2",
                &[&dep.as_slice(), &cur_i64, &now_i64],
            )
            .map_err(|e| RuntimeError::State(format!("ack approval outbox: {e}")))
    }

    #[cfg(unix)]
    pub fn serve_unix_until_shutdown(
        &self,
        socket_path: &Path,
        max_requests: Option<usize>,
    ) -> Result<(), RuntimeError> {
        let _ = std::fs::remove_file(socket_path);
        let listener = UnixListener::bind(socket_path)
            .map_err(|e| RuntimeError::Filesystem(format!("bind approval socket: {e}")))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| RuntimeError::Filesystem(format!("chmod approval socket: {e}")))?;
        }
        for (served, incoming) in listener.incoming().enumerate() {
            let mut stream =
                incoming.map_err(|e| RuntimeError::Executor(format!("approval accept: {e}")))?;
            stream.set_read_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            stream.set_write_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            let _ = self.handle_http_stream(&mut stream);
            if max_requests.is_some_and(|lim| served + 1 >= lim) {
                break;
            }
        }
        let _ = std::fs::remove_file(socket_path);
        Ok(())
    }

    pub fn serve_tcp_until_shutdown(
        &self,
        listener: TcpListener,
        max_requests: Option<usize>,
    ) -> Result<(), RuntimeError> {
        for (served, incoming) in listener.incoming().enumerate() {
            let mut stream = incoming
                .map_err(|e| RuntimeError::Executor(format!("approval TCP accept: {e}")))?;
            stream.set_read_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            stream.set_write_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            let _ = self.handle_http_stream(&mut stream);
            if max_requests.is_some_and(|lim| served + 1 >= lim) {
                break;
            }
        }
        Ok(())
    }

    pub fn handle_http_stream(&self, stream: &mut (impl Read + Write)) -> Result<(), RuntimeError> {
        let (path, auth_hdr, req_json) = read_daemon_http_request(stream)?;
        if !self.is_authorized_for_route(&path, &auth_hdr) {
            return write_daemon_http_response(stream, 401, &json!({ "error": "unauthorized" }));
        }
        match self.dispatch_http_route(&path, &req_json) {
            Ok(val) => write_daemon_http_response(stream, 200, &val),
            Err(ApprovalDaemonError::RateLimited(msg)) => write_daemon_http_response(
                stream,
                429,
                &json!({ "error": "rate_limited", "detail": msg }),
            ),
            Err(ApprovalDaemonError::Runtime(err)) => write_daemon_http_response(
                stream,
                400,
                &json!({ "error": "rejected", "detail": err.to_string() }),
            ),
        }
    }

    fn is_authorized_for_route(&self, path: &str, auth_hdr: &str) -> bool {
        let required_tok = match path {
            "/v1/approvals/outbox-poll" | "/v1/approvals/outbox-ack" => {
                let Some(tok) = self.outbox_bearer_token.as_ref() else {
                    return false;
                };
                tok.as_str()
            }
            _ => self.bearer_token.as_str(),
        };
        let expected = Zeroizing::new(format!("Bearer {required_tok}"));
        auth_hdr.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() == 1
    }

    fn dispatch_http_route(&self, path: &str, req: &Value) -> Result<Value, ApprovalDaemonError> {
        match path {
            "/v1/approvals/submit" => self.http_submit(req),
            "/v1/approvals/inspect" => Ok(self.http_inspect(req)?),
            "/v1/approvals/approve" => Ok(self.http_approve(req)?),
            "/v1/approvals/reject" => Ok(self.http_reject(req)?),
            "/v1/approvals/outbox-poll" => Ok(self.http_outbox_poll(req)?),
            "/v1/approvals/outbox-ack" => Ok(self.http_outbox_ack(req)?),
            _ => Err(RuntimeError::Conflict("unknown approval daemon endpoint").into()),
        }
    }

    fn http_submit(&self, req: &Value) -> Result<Value, ApprovalDaemonError> {
        ensure_exact_json_keys(req, &["request_hex"])?;
        let raw = parse_lower_hex(req_json_str(req, "request_hex")?)?;
        let parsed = RoutedEscalationRequest::decode_exact(&raw)?;
        let now = self.sample_server_now()?;
        let out = self.submit_routed_escalation(&parsed, now)?;
        Ok(json!({
            "request_id": to_hex(out.request_id().as_bytes()),
            "coalesced": out.coalesced(),
            "rule_id": out.rule_id(),
            "expires_at": out.expires_at(),
            "require_webauthn": out.require_webauthn(),
        }))
    }

    fn http_inspect(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_json_keys(req, &["request_id"])?;
        let rid = parse_obj_id_hex(req_json_str(req, "request_id")?)?;
        let now = self.sample_server_now()?;
        let info = self.inspect_routed_request(rid, now)?;
        let mut resp = encode_approval_state_json(info.state());
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("request_id".into(), json!(to_hex(rid.as_bytes())));
            obj.insert("rule_id".into(), json!(info.rule_id()));
            obj.insert("require_webauthn".into(), json!(info.require_webauthn()));
            obj.insert("expires_at".into(), json!(info.expires_at()));
            obj.insert("intent_hex".into(), json!(to_hex(info.intent_bytes())));
        }
        Ok(resp)
    }

    fn http_approve(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_json_keys(req, &["request_id", "share_hex", "webauthn_assertion"])?;
        let rid = parse_obj_id_hex(req_json_str(req, "request_id")?)?;
        let share = parse_lower_hex(req_json_str(req, "share_hex")?)?;
        let now = self.sample_server_now()?;
        let webauthn = match req.get("webauthn_assertion") {
            None | Some(Value::Null) => None,
            Some(v) => Some(WebAuthnAssertion::from_json_value(v)?),
        };
        let state = self.approve_routed_request(rid, &share, webauthn.as_ref(), now)?;
        Ok(encode_approval_state_json(&state))
    }

    fn http_reject(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_json_keys(req, &["request_id", "share_hex"])?;
        let rid = parse_obj_id_hex(req_json_str(req, "request_id")?)?;
        let share = parse_lower_hex(req_json_str(req, "share_hex")?)?;
        let now = self.sample_server_now()?;
        let state = self.reject_routed_request(rid, &share, now)?;
        Ok(encode_approval_state_json(&state))
    }

    fn http_outbox_poll(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_json_keys(req, &["after_cursor", "limit"])?;
        let after = req_json_u64(req, "after_cursor")?;
        let lim = usize::try_from(req_json_u64(req, "limit")?).unwrap_or(50);
        let events = self.poll_outbox(after, lim)?;
        let items: Vec<Value> = events
            .iter()
            .map(|e| {
                json!({
                    "cursor_id": e.cursor_id(),
                    "request_id": to_hex(e.request_id().as_bytes()),
                    "event_state": e.event_state(),
                    "payload_json": e.payload_json(),
                })
            })
            .collect();
        Ok(json!({ "events": items }))
    }

    fn http_outbox_ack(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_json_keys(req, &["up_to_cursor"])?;
        let cur = req_json_u64(req, "up_to_cursor")?;
        let now = self.sample_server_now()?;
        let acked = self.ack_outbox(cur, now)?;
        Ok(json!({ "acked_count": acked }))
    }

    fn sample_server_now(&self) -> Result<u64, RuntimeError> {
        let hwm = PostgresStateBackend::read_deployment_clock_hwm_with_tls(
            &self.conn_str,
            &self.tls_mode,
            self.policy.deployment(),
        )?;
        self.clock.sample_checked(hwm, MAX_SUBMIT_CLOCK_SKEW_S)
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

fn init_approval_daemon_schema(
    conn_str: &str,
    tls_mode: &PostgresTlsMode,
) -> Result<(), RuntimeError> {
    let mut client = connect_postgres_checked(conn_str, tls_mode)?;
    let mut tx = client
        .transaction()
        .map_err(|e| RuntimeError::State(format!("approval daemon schema tx: {e}")))?;
    tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572110)")
        .map_err(|e| RuntimeError::State(format!("approval daemon schema lock: {e}")))?;
    tx.batch_execute(APPROVAL_SCHEMA_SQL)
        .map_err(|e| RuntimeError::State(format!("approval core schema init: {e}")))?;
    tx.batch_execute(DAEMON_SCHEMA_SQL)
        .map_err(|e| RuntimeError::State(format!("approval daemon schema init: {e}")))?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("approval daemon schema commit: {e}")))
}

/// Loopback / Unix-socket RPC client for `capgate-ee approval-{submit,inspect,approve,reject}`.
#[derive(Clone)]
pub enum ApprovalDaemonEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    LoopbackHttp(SocketAddr),
}

pub struct ApprovalDaemonClient {
    endpoint: ApprovalDaemonEndpoint,
    bearer_token: Zeroizing<String>,
    timeout: Duration,
}

impl ApprovalDaemonClient {
    pub fn new(
        endpoint: ApprovalDaemonEndpoint,
        bearer_token: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        if let ApprovalDaemonEndpoint::LoopbackHttp(addr) = &endpoint
            && (addr.port() == 0 || !addr.ip().is_loopback())
        {
            return Err(RuntimeError::Conflict(
                "ApprovalDaemonClient LoopbackHttp requires literal loopback SocketAddr",
            ));
        }
        let tok = validate_daemon_token(bearer_token.into())?;
        Ok(Self {
            endpoint,
            bearer_token: tok,
            timeout,
        })
    }

    pub fn post_json(&self, path: &str, body: &Value) -> Result<Value, ApprovalDaemonError> {
        let payload = serde_json::to_vec(body)
            .map_err(|_| RuntimeError::Conflict("failed to serialize approval RPC"))?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.bearer_token.as_str(),
            payload.len(),
        );
        let raw = self.exchange(req.as_bytes(), &payload)?;
        parse_daemon_http_response(&raw)
    }

    fn exchange(&self, head: &[u8], body: &[u8]) -> Result<Vec<u8>, RuntimeError> {
        match &self.endpoint {
            #[cfg(unix)]
            ApprovalDaemonEndpoint::UnixSocket(path) => {
                let mut stream = UnixStream::connect(path)
                    .map_err(|e| RuntimeError::Executor(format!("approval unix connect: {e}")))?;
                stream.set_read_timeout(Some(self.timeout)).ok();
                stream.set_write_timeout(Some(self.timeout)).ok();
                write_and_read_rpc(&mut stream, head, body)
            }
            ApprovalDaemonEndpoint::LoopbackHttp(addr) => {
                let mut stream = TcpStream::connect_timeout(addr, self.timeout)
                    .map_err(|e| RuntimeError::Executor(format!("approval tcp connect: {e}")))?;
                stream.set_read_timeout(Some(self.timeout)).ok();
                stream.set_write_timeout(Some(self.timeout)).ok();
                write_and_read_rpc(&mut stream, head, body)
            }
        }
    }
}

fn validate_daemon_token(raw: String) -> Result<Zeroizing<String>, RuntimeError> {
    let tok = Zeroizing::new(raw);
    if tok.is_empty() || tok.len() > 512 || tok.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(RuntimeError::Conflict(
            "approval daemon token must be 1..=512 visible ASCII bytes",
        ));
    }
    Ok(tok)
}

fn compute_coalesce_key(
    dep: &Deployment,
    requester_kid: &[u8; 32],
    req: &RoutedEscalationRequest,
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(COALESCE_DOMAIN);
    h.update(dep.to_bytes());
    h.update(requester_kid);
    h.update(Sha512::digest(req.originating_chain_bytes()));
    h.update(req.namespace_id().to_le_bytes());
    let mut w = capgate_protocol::Writer::new();
    req.target_scope().encode(&mut w);
    w.write_u64(req.op_mask());
    w.write_u16(req.requested_quotas().len() as u16);
    for q in req.requested_quotas() {
        w.write_u8(q.slot_id());
        w.write_u64(q.max_per_call());
        w.write_u64(q.max_total());
    }
    w.write_u64(req.requested_duration_s());
    h.update(w.into_bytes());
    h.update(req.call_digest());
    h.finalize().into()
}

fn lock_principal_and_verify_chains(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    requester_kid: &[u8; 32],
    orig_chain: &DelegationChain,
    rule: &OwnershipRoutingRule,
    now: u64,
) -> Result<(), RuntimeError> {
    let dep = deployment.to_bytes();
    let mut lock_hasher = Sha512::new();
    lock_hasher.update(PRINCIPAL_LOCK_DOMAIN);
    lock_hasher.update(&dep);
    lock_hasher.update(requester_kid);
    let lock_digest = lock_hasher.finalize();
    let mut lock_bytes = [0u8; 8];
    lock_bytes.copy_from_slice(&lock_digest[..8]);
    let lock_id = i64::from_le_bytes(lock_bytes);
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock_id])
        .map_err(|e| RuntimeError::State(format!("lock requester principal: {e}")))?;
    let _ = tx
        .query_opt(
            "SELECT clock_hwm FROM deployment_heads WHERE deployment_bytes = $1 FOR SHARE",
            &[&dep.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("lock deployment_heads: {e}")))?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment".into()))?;
    let _ = PostgresStateBackend::verify_active_delegation_chain_in_tx(
        tx, deployment, orig_chain, now,
    )?;
    let parent_chain = DelegationChain::decode_exact(rule.issuing_parent_chain_bytes())?;
    let _ = PostgresStateBackend::verify_active_delegation_chain_in_tx(
        tx,
        deployment,
        &parent_chain,
        now,
    )?;
    Ok(())
}

fn expire_overdue_principal_requests(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    requester_kid: &[u8; 32],
    now: u64,
) -> Result<(), RuntimeError> {
    let dep = deployment.to_bytes();
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("now overflow"))?;
    let rows = tx
        .query(
            "SELECT r.request_id FROM ee_routed_approvals r \
             JOIN ee_approval_requests a ON a.request_id = r.request_id \
             WHERE r.deployment_bytes = $1 AND r.requester_leaf_kid = $2 \
               AND a.status = 'PENDING' AND r.expires_at <= $3 FOR UPDATE",
            &[&dep.as_slice(), &requester_kid.as_slice(), &now_i64],
        )
        .map_err(|e| RuntimeError::State(format!("scan overdue requests: {e}")))?;
    for row in rows {
        let rid_arr: [u8; 16] = row
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt request_id".into()))?;
        let rid = ObjectId::from_bytes(rid_arr)?;
        let meta = load_routed_meta_for_update(tx, rid, &dep)?;
        tx.execute(
            "UPDATE ee_approval_requests SET status = 'EXPIRED' WHERE request_id = $1",
            &[&rid.as_bytes().as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("expire overdue approval: {e}")))?;
        append_outbox_event(tx, rid, &meta, "Expired")?;
    }
    Ok(())
}

fn find_coalesced_pending(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    coalesce_key: &[u8; 64],
    now: u64,
) -> Result<Option<RoutedSubmitOutcome>, RuntimeError> {
    let dep = deployment.to_bytes();
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("now overflow"))?;
    let opt = tx
        .query_opt(
            "SELECT r.request_id, r.rule_id, r.expires_at, r.require_webauthn \
             FROM ee_routed_approvals r \
             JOIN ee_approval_requests a ON a.request_id = r.request_id \
             WHERE r.deployment_bytes = $1 AND r.coalesce_key = $2 \
               AND a.status = 'PENDING' AND r.expires_at > $3 \
             ORDER BY r.submitted_at ASC LIMIT 1",
            &[&dep.as_slice(), &coalesce_key.as_slice(), &now_i64],
        )
        .map_err(|e| RuntimeError::State(format!("query coalesced approval: {e}")))?;
    let Some(r) = opt else {
        return Ok(None);
    };
    let rid_arr: [u8; 16] = r
        .get::<_, &[u8]>(0)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt coalesced request_id".into()))?;
    let exp = u64::try_from(r.get::<_, i64>(2))
        .map_err(|_| RuntimeError::State("negative coalesced expires_at".into()))?;
    Ok(Some(RoutedSubmitOutcome {
        request_id: ObjectId::from_bytes(rid_arr)?,
        coalesced: true,
        rule_id: r.get(1),
        expires_at: exp,
        require_webauthn: r.get(3),
    }))
}

fn enforce_rate_limits_in_tx(
    tx: &mut Transaction<'_>,
    policy: &OwnershipRoutingPolicy,
    requester_kid: &[u8; 32],
    now: u64,
) -> Result<(), ApprovalDaemonError> {
    let dep = policy.deployment().to_bytes();
    let limits = policy.rate_limits();
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("now overflow"))?;
    let pending_cnt: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM ee_routed_approvals r \
             JOIN ee_approval_requests a ON a.request_id = r.request_id \
             WHERE r.deployment_bytes = $1 AND r.requester_leaf_kid = $2 \
               AND a.status = 'PENDING' AND r.expires_at > $3",
            &[&dep.as_slice(), &requester_kid.as_slice(), &now_i64],
        )
        .map_err(|e| RuntimeError::State(format!("count pending requests: {e}")))?
        .get(0);
    if pending_cnt >= limits.max_pending_per_principal() as i64 {
        return Err(ApprovalDaemonError::RateLimited(
            "max_pending_per_principal exceeded",
        ));
    }
    let cutoff = now.saturating_sub(limits.window_s());
    let cutoff_i64 = i64::try_from(cutoff).unwrap_or(0);
    let win_cnt: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM ee_approval_rate_events \
             WHERE deployment_bytes = $1 AND requester_leaf_kid = $2 AND submitted_at > $3",
            &[&dep.as_slice(), &requester_kid.as_slice(), &cutoff_i64],
        )
        .map_err(|e| RuntimeError::State(format!("count sliding-window requests: {e}")))?
        .get(0);
    if win_cnt >= limits.max_requests_per_window() as i64 {
        return Err(ApprovalDaemonError::RateLimited(
            "max_requests_per_window sliding-window limit exceeded",
        ));
    }
    Ok(())
}

fn compute_clamped_expiration(
    orig_chain: &DelegationChain,
    parent_chain: &DelegationChain,
    requested_dur: u64,
    rule_max_dur: u64,
    now: u64,
) -> Result<u64, RuntimeError> {
    let orig_exp = orig_chain
        .hops()
        .iter()
        .map(|h| h.body().exp)
        .min()
        .ok_or(RuntimeError::Conflict("empty originating chain"))?;
    let parent_exp = parent_chain
        .hops()
        .iter()
        .map(|h| h.body().exp)
        .min()
        .ok_or(RuntimeError::Conflict("empty parent chain"))?;
    let dur = requested_dur.min(rule_max_dur);
    let clamped = now.saturating_add(dur).min(orig_exp).min(parent_exp);
    if clamped <= now {
        return Err(RuntimeError::Conflict(
            "clamped escalation expiration does not exceed current timestamp",
        ));
    }
    Ok(clamped)
}

fn build_tethered_v3_intent(
    deployment: &Deployment,
    req: &RoutedEscalationRequest,
    (orig_chain, requester_pub): (&DelegationChain, &EncodedKey),
    rule: &OwnershipRoutingRule,
    (now, clamped_exp): (u64, u64),
) -> Result<Vec<u8>, RuntimeError> {
    let (origin_deps, _) = extract_chain_dependencies(&[(orig_chain.raw(), None)], deployment)
        .map_err(|_| RuntimeError::Conflict("failed to extract originating Hop v3 dependencies"))?;
    let grant_params = GrantV2Params {
        namespace_id: req.namespace_id(),
        scope: *req.target_scope(),
        excludes: Vec::new(),
        quotas: req.requested_quotas().to_vec(),
        mask: req.op_mask(),
        can_delegate: false,
        not_before: now,
        exp: clamped_exp,
    };
    prepare_threshold_attenuation_v3(
        rule.required_threshold_key(),
        rule.issuing_parent_chain_bytes(),
        requester_pub,
        grant_params,
        origin_deps,
    )
    .map_err(|_| {
        RuntimeError::Conflict("escalation violates parent narrowing or Hop v3 dependency bound")
    })
}

fn build_routed_forbidden_blob(
    parent_chain: &DelegationChain,
    orig_chain: &DelegationChain,
    requester_pub: &EncodedKey,
    threshold_pub: &EncodedKey,
) -> Result<Vec<u8>, RuntimeError> {
    let tp = decode_canonical_threshold_key(threshold_pub)?;
    let req_only = collect_forbidden_principals(parent_chain, requester_pub, &[]);
    if tp
        .members()
        .iter()
        .any(|m| principal_overlaps(&req_only, m))
    {
        return Err(RuntimeError::Conflict(
            "requester leaf key overlaps ThresholdV1 quorum or parent chain; use a distinct session leaf key",
        ));
    }
    let extra: Vec<EncodedKey> = orig_chain
        .hops()
        .iter()
        .map(|h| h.body().child.clone())
        .collect();
    let mut forbidden = collect_forbidden_principals(parent_chain, requester_pub, &extra);
    for h in orig_chain.hops() {
        forbidden.kids.insert(h.body().parent_kid);
    }
    let eligible = tp
        .members()
        .iter()
        .filter(|m| !principal_overlaps(&forbidden, m))
        .count();
    if eligible < tp.threshold() as usize {
        return Err(RuntimeError::WrongPrincipal);
    }
    Ok(encode_forbidden_principals(&forbidden))
}

fn summarize_requested_cost(quotas: &[QuotaLimit]) -> [u64; 2] {
    let mut out = [1u64, 0u64];
    for q in quotas {
        if q.slot_id() == 0 {
            out[0] = q.max_total();
        } else if q.slot_id() == 1 {
            out[1] = q.max_total();
        }
    }
    out
}

fn persist_routed_request_and_outbox(
    tx: &mut Transaction<'_>,
    req_id: ObjectId,
    quorum: (&EncodedKey, u8, u8),
    blobs: (&[u8], &[u8], &[u8; 64], &[u8; 64]),
    meta: &RoutedRowMeta,
    now: u64,
) -> Result<(), RuntimeError> {
    let (tpub, k, n) = quorum;
    let (intent_bytes, forbidden_blob, call_digest, coalesce_key) = blobs;
    let rid = req_id.as_bytes().as_slice();
    let tpub_bytes = tpub.to_bytes();
    let (k_i16, n_i16) = (i16::from(k), i16::from(n));
    let exp_i64 = i64::try_from(meta.expires_at)
        .map_err(|_| RuntimeError::Conflict("expires_at overflow"))?;
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("now overflow"))?;
    tx.execute(
        "INSERT INTO ee_approval_requests \
         (request_id, deployment_bytes, threshold_pub_bytes, intent_bytes, forbidden_principals, \
          justification_sha512, quorum_k, member_count, expires_at, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'PENDING')",
        &[
            &rid,
            &meta.dep_bytes.as_slice(),
            &tpub_bytes.as_slice(),
            &intent_bytes,
            &forbidden_blob,
            &call_digest.as_slice(),
            &k_i16,
            &n_i16,
            &exp_i64,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert ee_approval_requests: {e}")))?;
    insert_routed_and_rate_rows(tx, rid, coalesce_key, meta, (now_i64, exp_i64))?;
    append_outbox_event(tx, req_id, meta, "Pending")
}

fn insert_routed_and_rate_rows(
    tx: &mut Transaction<'_>,
    rid: &[u8],
    coalesce_key: &[u8; 64],
    meta: &RoutedRowMeta,
    (now_i64, exp_i64): (i64, i64),
) -> Result<(), RuntimeError> {
    let ns_i32 = i32::from(meta.namespace_id);
    let c0_i64 = i64::try_from(meta.derived_cost[0]).unwrap_or(i64::MAX);
    let c1_i64 = i64::try_from(meta.derived_cost[1]).unwrap_or(i64::MAX);
    let mask_i64 = i64::try_from(meta.op_mask).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT INTO ee_routed_approvals \
         (request_id, deployment_bytes, coalesce_key, requester_leaf_kid, rule_id, require_webauthn, \
          namespace_id, target_path, op_mask, derived_cost_slot0, derived_cost_slot1, \
          untrusted_reason_escaped, submitted_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        &[
            &rid,
            &meta.dep_bytes.as_slice(),
            &coalesce_key.as_slice(),
            &meta.requester_kid.as_slice(),
            &meta.rule_id.as_str(),
            &meta.require_webauthn,
            &ns_i32,
            &meta.target_path.as_str(),
            &mask_i64,
            &c0_i64,
            &c1_i64,
            &meta.escaped_note.as_str(),
            &now_i64,
            &exp_i64,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert ee_routed_approvals: {e}")))?;
    tx.execute(
        "INSERT INTO ee_approval_rate_events (deployment_bytes, requester_leaf_kid, submitted_at) \
         VALUES ($1, $2, $3)",
        &[
            &meta.dep_bytes.as_slice(),
            &meta.requester_kid.as_slice(),
            &now_i64,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert ee_approval_rate_events: {e}")))?;
    Ok(())
}

fn append_outbox_event(
    tx: &mut Transaction<'_>,
    request_id: ObjectId,
    meta: &RoutedRowMeta,
    state_label: &str,
) -> Result<(), RuntimeError> {
    let payload = json!({
        "request_id": to_hex(request_id.as_bytes()),
        "deployment": to_hex(&meta.dep_bytes),
        "requester_kid": to_hex(&meta.requester_kid),
        "rule_id": meta.rule_id,
        "namespace_id": meta.namespace_id,
        "target_path": meta.target_path,
        "derived_cost": meta.derived_cost,
        "expires_at": meta.expires_at,
        "state": state_label,
        "untrusted_reason_escaped": meta.escaped_note,
    })
    .to_string();
    tx.execute(
        "INSERT INTO ee_approval_outbox (deployment_bytes, request_id, event_state, payload_json) \
         VALUES ($1, $2, $3, $4)",
        &[
            &meta.dep_bytes.as_slice(),
            &request_id.as_bytes().as_slice(),
            &state_label,
            &payload.as_str(),
        ],
    )
    .map_err(|e| RuntimeError::State(format!("append ee_approval_outbox: {e}")))?;
    Ok(())
}

fn load_routed_meta_for_update(
    tx: &mut Transaction<'_>,
    request_id: ObjectId,
    expected_dep: &[u8],
) -> Result<RoutedRowMeta, RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT deployment_bytes, requester_leaf_kid, rule_id, require_webauthn, namespace_id, \
                    target_path, op_mask, derived_cost_slot0, derived_cost_slot1, \
                    untrusted_reason_escaped, expires_at \
             FROM ee_routed_approvals WHERE request_id = $1 FOR UPDATE",
            &[&request_id.as_bytes().as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("load ee_routed_approvals: {e}")))?
        .ok_or(RuntimeError::Conflict("unknown routed approval request_id"))?;
    let dep_bytes: Vec<u8> = row.get(0);
    if dep_bytes.as_slice() != expected_dep {
        return Err(RuntimeError::Conflict(
            "routed approval deployment mismatch",
        ));
    }
    let req_kid: [u8; 32] = row
        .get::<_, &[u8]>(1)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt requester_leaf_kid".into()))?;
    let ns = u16::try_from(row.get::<_, i32>(4))
        .map_err(|_| RuntimeError::State("corrupt namespace_id".into()))?;
    let op_mask = u64::try_from(row.get::<_, i64>(6)).unwrap_or(0);
    let c0 = u64::try_from(row.get::<_, i64>(7)).unwrap_or(0);
    let c1 = u64::try_from(row.get::<_, i64>(8)).unwrap_or(0);
    let exp = u64::try_from(row.get::<_, i64>(10))
        .map_err(|_| RuntimeError::State("negative expires_at".into()))?;
    Ok(RoutedRowMeta {
        dep_bytes,
        requester_kid: req_kid,
        rule_id: row.get(2),
        require_webauthn: row.get(3),
        namespace_id: ns,
        target_path: row.get(5),
        op_mask,
        derived_cost: [c0, c1],
        escaped_note: row.get(9),
        expires_at: exp,
    })
}

fn load_pending_vote_counts(
    tx: &mut Transaction<'_>,
    request_id: ObjectId,
    required_k: u8,
) -> Result<ApprovalState, RuntimeError> {
    let rid = request_id.as_bytes().as_slice();
    let rows = tx
        .query(
            "SELECT approved FROM ee_approval_votes WHERE request_id = $1",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("load vote counts: {e}")))?;
    let mut approvals = 0usize;
    let mut rejections = 0usize;
    for r in rows {
        if r.get::<_, bool>(0) {
            approvals += 1;
        } else {
            rejections += 1;
        }
    }
    Ok(ApprovalState::Pending {
        approvals,
        rejections,
        required_k,
    })
}

fn enforce_optional_webauthn_step_up(
    tx: &mut Transaction<'_>,
    meta: &RoutedRowMeta,
    member_kid: &[u8; 32],
    request_id: ObjectId,
    share_bytes: &[u8],
    webauthn_assertion: Option<&WebAuthnAssertion>,
) -> Result<(), RuntimeError> {
    if !meta.require_webauthn {
        return Ok(());
    }
    let assertion = webauthn_assertion.ok_or(RuntimeError::Conflict(
        "Matched OwnershipRoutingRule requires FIDO2/WebAuthn step-up assertion",
    ))?;
    verify_and_advance_custodian_webauthn(
        tx,
        &meta.dep_bytes,
        member_kid,
        request_id,
        share_bytes,
        assertion,
    )
}

fn verify_and_advance_custodian_webauthn(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    member_kid: &[u8; 32],
    request_id: ObjectId,
    share_bytes: &[u8],
    assertion: &WebAuthnAssertion,
) -> Result<(), RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT rp_id_hash, expected_origin, public_key_sec1, last_sign_count \
             FROM ee_custodian_webauthn_keys \
             WHERE deployment_bytes = $1 AND member_kid = $2 AND credential_id = $3 FOR UPDATE",
            &[
                &dep_bytes,
                &member_kid.as_slice(),
                &assertion.credential_id(),
            ],
        )
        .map_err(|e| RuntimeError::State(format!("query custodian WebAuthn key: {e}")))?
        .ok_or(RuntimeError::WrongPrincipal)?;
    let rp_hash: [u8; 32] = row
        .get::<_, &[u8]>(0)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt rp_id_hash".into()))?;
    let origin: String = row.get(1);
    let pk = WebAuthnPublicKeyP256::from_cose_or_sec1_bytes(row.get(2))?;
    let last_cnt = u32::try_from(row.get::<_, i64>(3))
        .map_err(|_| RuntimeError::State("corrupt WebAuthn last_sign_count".into()))?;
    let cred = RegisteredWebAuthnCredential::from_pinned_rp_hash(
        *member_kid,
        assertion.credential_id().to_vec(),
        rp_hash,
        origin,
        pk,
        last_cnt,
    )?;
    let new_cnt = verify_webauthn_step_up_assertion(&cred, request_id, share_bytes, assertion)?;
    let new_i64 = i64::from(new_cnt);
    tx.execute(
        "UPDATE ee_custodian_webauthn_keys SET last_sign_count = $4 \
         WHERE deployment_bytes = $1 AND member_kid = $2 AND credential_id = $3",
        &[
            &dep_bytes,
            &member_kid.as_slice(),
            &assertion.credential_id(),
            &new_i64,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("update WebAuthn sign_count: {e}")))?;
    Ok(())
}

fn encode_approval_state_json(state: &ApprovalState) -> Value {
    match state {
        ApprovalState::Pending {
            approvals,
            rejections,
            required_k,
        } => json!({
            "status": "Pending",
            "approvals": approvals,
            "rejections": rejections,
            "required_k": required_k,
        }),
        ApprovalState::Approved { chain_bytes } => json!({
            "status": "Approved",
            "chain_hex": to_hex(chain_bytes),
        }),
        ApprovalState::FinalDenied { rejections } => json!({
            "status": "FinalDenied",
            "rejections": rejections,
        }),
        ApprovalState::Expired => json!({ "status": "Expired" }),
    }
}

fn ensure_exact_json_keys(val: &Value, allowed: &[&str]) -> Result<(), RuntimeError> {
    let obj = val
        .as_object()
        .ok_or(RuntimeError::Conflict("expected JSON object"))?;
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(RuntimeError::Conflict(
                "unknown or forbidden JSON field in approval RPC",
            ));
        }
    }
    Ok(())
}

fn req_json_str<'a>(val: &'a Value, key: &'static str) -> Result<&'a str, RuntimeError> {
    val.get(key)
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict(
            "missing string field in approval RPC",
        ))
}

fn req_json_u64(val: &Value, key: &'static str) -> Result<u64, RuntimeError> {
    val.get(key)
        .and_then(Value::as_u64)
        .ok_or(RuntimeError::Conflict("missing u64 field in approval RPC"))
}

fn parse_obj_id_hex(hex_str: &str) -> Result<ObjectId, RuntimeError> {
    let raw = parse_lower_hex(hex_str)?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| RuntimeError::Conflict("request_id must be 32 lowercase hex chars"))?;
    Ok(ObjectId::from_bytes(arr)?)
}

fn read_daemon_http_request(
    stream: &mut impl Read,
) -> Result<(String, String, Value), RuntimeError> {
    let mut head_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        if head_buf.len() >= 16 * 1024 {
            return Err(RuntimeError::Conflict("approval HTTP header too large"));
        }
        let n = stream
            .read(&mut byte)
            .map_err(|e| RuntimeError::Executor(format!("approval header read: {e}")))?;
        if n == 0 {
            return Err(RuntimeError::Executor(
                "approval client closed early".into(),
            ));
        }
        head_buf.push(byte[0]);
    }
    let head_str = core::str::from_utf8(&head_buf[..head_buf.len() - 4])
        .map_err(|_| RuntimeError::Conflict("non-UTF8 approval HTTP headers"))?;
    let (path, auth, body_len) = parse_daemon_req_headers(head_str)?;
    if body_len > MAX_DAEMON_HTTP_BYTES {
        return Err(RuntimeError::Conflict("approval HTTP body too large"));
    }
    let mut body = vec![0u8; body_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| RuntimeError::Executor(format!("approval body read: {e}")))?;
    let json_val = parse_json_no_duplicate_keys(&body)
        .map_err(|_| RuntimeError::Conflict("invalid JSON in approval HTTP request"))?;
    Ok((path, auth, json_val))
}

fn parse_daemon_req_headers(head_str: &str) -> Result<(String, String, usize), RuntimeError> {
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    if parts.next() != Some("POST") {
        return Err(RuntimeError::Conflict("approval daemon requires HTTP POST"));
    }
    let path = parts
        .next()
        .ok_or(RuntimeError::Conflict("missing approval HTTP path"))?
        .to_owned();
    let mut auth = String::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_daemon_header(line, &mut auth, &mut content_len)?;
    }
    let len = content_len.ok_or(RuntimeError::Conflict("missing Content-Length"))?;
    Ok((path, auth, len))
}

fn apply_daemon_header(
    line: &str,
    auth: &mut String,
    content_len: &mut Option<usize>,
) -> Result<(), RuntimeError> {
    let Some((k, v)) = line.split_once(':') else {
        return Ok(());
    };
    if k.eq_ignore_ascii_case("authorization") {
        *auth = v.trim().to_owned();
        return Ok(());
    }
    if k.eq_ignore_ascii_case("transfer-encoding") {
        return Err(RuntimeError::Conflict("Transfer-Encoding forbidden"));
    }
    if !k.eq_ignore_ascii_case("content-length") {
        return Ok(());
    }
    if content_len.is_some() {
        return Err(RuntimeError::Conflict("duplicate Content-Length"));
    }
    *content_len = Some(
        v.trim()
            .parse::<usize>()
            .map_err(|_| RuntimeError::Conflict("invalid Content-Length"))?,
    );
    Ok(())
}

fn write_daemon_http_response(
    stream: &mut impl Write,
    status: u16,
    body: &Value,
) -> Result<(), RuntimeError> {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        429 => "Too Many Requests",
        _ => "Bad Request",
    };
    let payload = serde_json::to_vec(body)
        .map_err(|_| RuntimeError::Conflict("serialize approval response"))?;
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("approval response write: {e}")))
}

fn write_and_read_rpc(
    stream: &mut (impl Read + Write),
    head: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, RuntimeError> {
    stream
        .write_all(head)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("approval client write: {e}")))?;
    let mut buf = Vec::new();
    stream
        .take((MAX_DAEMON_HTTP_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| RuntimeError::Executor(format!("approval client read: {e}")))?;
    if buf.len() > MAX_DAEMON_HTTP_BYTES {
        return Err(RuntimeError::Conflict(
            "approval response exceeds size bound",
        ));
    }
    Ok(buf)
}

fn parse_daemon_http_response(raw: &[u8]) -> Result<Value, ApprovalDaemonError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RuntimeError::Executor("malformed approval HTTP response".into()))?;
    let head_str = core::str::from_utf8(&raw[..sep])
        .map_err(|_| RuntimeError::Executor("non-UTF8 approval response headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let code = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RuntimeError::Executor("invalid approval HTTP status".into()))?;
    let mut unused_auth = String::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_daemon_header(line, &mut unused_auth, &mut content_len)?;
    }
    let body = &raw[sep + 4..];
    if content_len != Some(body.len()) {
        return Err(RuntimeError::Conflict("approval response Content-Length mismatch").into());
    }
    if code == 429 {
        return Err(ApprovalDaemonError::RateLimited(
            "approval daemon rejected request due to rate limit",
        ));
    }
    let val: Value = serde_json::from_slice(body)
        .map_err(|_| RuntimeError::Executor("invalid JSON in approval response".into()))?;
    if code != 200 {
        let detail = val
            .get("detail")
            .or_else(|| val.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        return Err(RuntimeError::Executor(format!(
            "approval daemon rejected request (HTTP {code}): {detail}"
        ))
        .into());
    }
    Ok(val)
}
