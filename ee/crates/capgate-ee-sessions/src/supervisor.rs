//! PostgreSQL-backed multi-user fleet session registry, honest OS mode enforcement, principal
//! proof-of-possession, and fleet-wide teardown (`EE Spec 0002 §3.2`).

use crate::manifest::{load_published_tree, snapshot_sha512};
use crate::oidc::{OidcIssuerPolicy, OidcPrincipalVerifier};
use capgate_crypto::{KeyPair, key_id, terminal_hop_digest, verify_broker_record};
use capgate_ee_postgres::{PostgresStateBackend, PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    CallOperation, CanonicalName, DelegationChain, Deployment, EncodedKey, EnforcementMode,
    MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ParsedSignedHop, ResourceScope, ScopeKind, Writer,
    carve_out_rule_contains, carve_out_rule_matches,
};
use capgate_runtime::{EpochError, RuntimeError, random_object_id};
use postgres::{Client, Transaction};

const SESSION_POP_ROLE: &[u8] = b"capgate/ee/session-pop/v1";
const SESSION_OPERATOR_ROLE: &[u8] = b"capgate/ee/session-operator/v1";

pub(crate) const SESSION_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_fleet_sessions (
    session_id BYTEA PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL,
    workspace_name TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    leaf_kid BYTEA NOT NULL,
    leaf_pub_bytes BYTEA NOT NULL,
    chain_bytes BYTEA NOT NULL,
    terminal_hop_digest BYTEA NOT NULL,
    edit_scope TEXT,
    edit_rights_v1 BIGINT NOT NULL DEFAULT 0,
    base_revision BIGINT NOT NULL,
    base_manifest_digest BYTEA NOT NULL,
    session_mode TEXT NOT NULL,
    lease_expires_at BIGINT NOT NULL,
    edit_count BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    frozen_review_digest BYTEA,
    oidc_iss TEXT,
    oidc_sub TEXT,
    oidc_roles_json TEXT,
    terminal_at BIGINT,
    leased_uid BIGINT,
    runner_host TEXT,
    terminated_by_revocation BOOLEAN NOT NULL DEFAULT FALSE
);
ALTER TABLE ee_fleet_sessions ADD COLUMN IF NOT EXISTS oidc_iss TEXT;
ALTER TABLE ee_fleet_sessions ADD COLUMN IF NOT EXISTS oidc_sub TEXT;
ALTER TABLE ee_fleet_sessions ADD COLUMN IF NOT EXISTS oidc_roles_json TEXT;
ALTER TABLE ee_fleet_sessions ADD COLUMN IF NOT EXISTS terminal_at BIGINT;
ALTER TABLE ee_fleet_sessions ADD COLUMN IF NOT EXISTS leased_uid BIGINT;
ALTER TABLE ee_fleet_sessions ADD COLUMN IF NOT EXISTS runner_host TEXT;
ALTER TABLE ee_fleet_sessions ADD COLUMN IF NOT EXISTS terminated_by_revocation BOOLEAN NOT NULL DEFAULT FALSE;
"#;

/// Versioned v1 private staged editing permissions (`Spec 0007 §3`, `EE Spec 0002 §3.2`).
/// Never confers publication (`Apply` / `Discard`) authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedEditRights(u32);

impl StagedEditRights {
    pub const VERSION: u16 = 1;
    pub const CREATE_FILE: Self = Self(1 << 0);
    pub const MODIFY_FILE: Self = Self(1 << 1);
    pub const REMOVE_FILE: Self = Self(1 << 2);
    pub const CREATE_DIR: Self = Self(1 << 3);
    pub const REMOVE_DIR: Self = Self(1 << 4);
    pub const ALL_V1: Self = Self(0x1f);

    pub fn from_bits(bits: u32) -> Result<Self, RuntimeError> {
        if bits == 0 || (bits & !Self::ALL_V1.0) != 0 {
            return Err(RuntimeError::Conflict(
                "invalid or zero StagedEditRights v1 bitmask",
            ));
        }
        Ok(Self(bits))
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

/// Session access contract (`ReadOnly` transparent view vs. `StagedReview` private overlay).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    ReadOnly,
    StagedReview,
}

impl SessionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ_ONLY",
            Self::StagedReview => "STAGED_REVIEW",
        }
    }

    pub(crate) fn parse_db(raw: &str) -> Result<Self, RuntimeError> {
        match raw {
            "READ_ONLY" => Ok(Self::ReadOnly),
            "STAGED_REVIEW" => Ok(Self::StagedReview),
            _ => Err(RuntimeError::State(
                "corrupt session_mode in postgres".into(),
            )),
        }
    }
}

/// Lifecycle state of an enterprise fleet session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    Active,
    Frozen,
    Applied,
    Discarded,
    Revoked,
    Expired,
}

impl SessionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Frozen => "FROZEN",
            Self::Applied => "APPLIED",
            Self::Discarded => "DISCARDED",
            Self::Revoked => "REVOKED",
            Self::Expired => "EXPIRED",
        }
    }

    pub(crate) fn parse_db(raw: &str) -> Result<Self, RuntimeError> {
        match raw {
            "ACTIVE" => Ok(Self::Active),
            "FROZEN" => Ok(Self::Frozen),
            "APPLIED" => Ok(Self::Applied),
            "DISCARDED" => Ok(Self::Discarded),
            "REVOKED" => Ok(Self::Revoked),
            "EXPIRED" => Ok(Self::Expired),
            _ => Err(RuntimeError::State(
                "corrupt session status in postgres".into(),
            )),
        }
    }
}

/// Honest OS containment prerequisite verdict (`Spec 0005 §1–§3`, `EE Spec 0002 §3.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostModeVerdict {
    os: &'static str,
    mode: EnforcementMode,
    complete_os_mediation: bool,
}

impl HostModeVerdict {
    pub fn os(&self) -> &'static str {
        self.os
    }
    pub fn mode(&self) -> EnforcementMode {
        self.mode
    }
    pub fn complete_os_mediation(&self) -> bool {
        self.complete_os_mediation
    }
}

/// Validated parameters for registering an enterprise fleet session.
pub struct SessionRegisterParams<'a> {
    deployment: &'a Deployment,
    workspace_name: CanonicalName,
    principal_id: CanonicalName,
    chain_bytes: &'a [u8],
    edit_scope: Option<ResourceScope>,
    edit_rights: Option<StagedEditRights>,
    base_revision: u64,
    base_manifest_digest: [u8; 64],
    mode: SessionMode,
    lease_expires_at: u64,
    oidc_assertion: Option<&'a str>,
}

impl<'a> SessionRegisterParams<'a> {
    fn validate_and_build(
        deployment: &'a Deployment,
        names: (CanonicalName, CanonicalName),
        chain_bytes: &'a [u8],
        edit: Option<(ResourceScope, StagedEditRights)>,
        base: (u64, [u8; 64]),
        mode: SessionMode,
        lease_expires_at: u64,
    ) -> Result<Self, RuntimeError> {
        let (workspace_name, principal_id) = names;
        if workspace_name.as_str().len() > 32 {
            return Err(RuntimeError::Conflict(
                "managed workspace_name must be <= 32 bytes",
            ));
        }
        let (edit_scope, edit_rights) = match (mode, edit) {
            (SessionMode::ReadOnly, None) => (None, None),
            (SessionMode::StagedReview, Some((sc, rights))) => {
                if sc.kind() != ScopeKind::FsPath || sc.match_mode() != MatchMode::PrefixSubtree {
                    return Err(RuntimeError::Conflict(
                        "StagedReview edit_scope must be a canonical FsPath PrefixSubtree",
                    ));
                }
                (Some(sc), Some(rights))
            }
            _ => {
                return Err(RuntimeError::Conflict(
                    "StagedReview requires edit_scope + StagedEditRights; ReadOnly forbids them",
                ));
            }
        };
        Ok(Self {
            deployment,
            workspace_name,
            principal_id,
            chain_bytes,
            edit_scope,
            edit_rights,
            base_revision: base.0,
            base_manifest_digest: base.1,
            mode,
            lease_expires_at,
            oidc_assertion: None,
        })
    }

    /// Attach a signed enterprise OIDC PoP identity assertion (`cnf.kid == leaf_kid`) required when
    /// [`FleetSessionSupervisor`] has an active [`OidcIssuerPolicy`] (`EE Spec 0003 §3.3`).
    pub fn with_oidc_assertion(mut self, assertion: &'a str) -> Self {
        self.oidc_assertion = Some(assertion);
        self
    }

    pub fn read_only(
        deployment: &'a Deployment,
        workspace_name: CanonicalName,
        principal_id: CanonicalName,
        chain_bytes: &'a [u8],
        base: (u64, [u8; 64]),
        lease_expires_at: u64,
    ) -> Result<Self, RuntimeError> {
        Self::validate_and_build(
            deployment,
            (workspace_name, principal_id),
            chain_bytes,
            None,
            base,
            SessionMode::ReadOnly,
            lease_expires_at,
        )
    }

    pub fn staged_review(
        deployment: &'a Deployment,
        workspace_name: CanonicalName,
        principal_id: CanonicalName,
        chain_bytes: &'a [u8],
        edit_scope: ResourceScope,
        base: (u64, [u8; 64]),
        lease_expires_at: u64,
    ) -> Result<Self, RuntimeError> {
        Self::staged_review_with_rights(
            deployment,
            (workspace_name, principal_id),
            chain_bytes,
            (edit_scope, StagedEditRights::ALL_V1),
            base,
            lease_expires_at,
        )
    }

    pub fn staged_review_with_rights(
        deployment: &'a Deployment,
        names: (CanonicalName, CanonicalName),
        chain_bytes: &'a [u8],
        edit: (ResourceScope, StagedEditRights),
        base: (u64, [u8; 64]),
        lease_expires_at: u64,
    ) -> Result<Self, RuntimeError> {
        Self::validate_and_build(
            deployment,
            names,
            chain_bytes,
            Some(edit),
            base,
            SessionMode::StagedReview,
            lease_expires_at,
        )
    }
}

/// Newly registered session summary returned to the trusted session launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredSession {
    session_id: ObjectId,
    principal_id: CanonicalName,
    workspace_name: CanonicalName,
    leaf_kid: [u8; 32],
    base_revision: u64,
    mode: SessionMode,
    lease_expires_at: u64,
    verified_roles: Vec<CanonicalName>,
}

impl RegisteredSession {
    pub fn session_id(&self) -> ObjectId {
        self.session_id
    }
    pub fn principal_id(&self) -> &CanonicalName {
        &self.principal_id
    }
    pub fn workspace_name(&self) -> &CanonicalName {
        &self.workspace_name
    }
    pub fn leaf_kid(&self) -> &[u8; 32] {
        &self.leaf_kid
    }
    pub fn base_revision(&self) -> u64 {
        self.base_revision
    }
    pub fn mode(&self) -> SessionMode {
        self.mode
    }
    pub fn lease_expires_at(&self) -> u64 {
        self.lease_expires_at
    }
    pub fn verified_roles(&self) -> &[CanonicalName] {
        &self.verified_roles
    }
}

/// Operator inspection record for an active or retired fleet session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInspection {
    session_id: ObjectId,
    workspace_name: CanonicalName,
    principal_id: CanonicalName,
    leaf_kid: [u8; 32],
    edit_scope: Option<String>,
    base_revision: u64,
    mode: SessionMode,
    status: SessionStatus,
    lease_expires_at: u64,
    edit_count: u64,
    frozen_review_digest: Option<[u8; 64]>,
    oidc_issuer: Option<String>,
    oidc_subject: Option<String>,
    verified_roles: Vec<CanonicalName>,
    terminal_at: Option<u64>,
    leased_uid: Option<u32>,
    runner_host: Option<String>,
    terminated_by_revocation: bool,
}

impl SessionInspection {
    pub fn session_id(&self) -> ObjectId {
        self.session_id
    }
    pub fn workspace_name(&self) -> &CanonicalName {
        &self.workspace_name
    }
    pub fn principal_id(&self) -> &CanonicalName {
        &self.principal_id
    }
    pub fn leaf_kid(&self) -> &[u8; 32] {
        &self.leaf_kid
    }
    pub fn edit_scope(&self) -> Option<&str> {
        self.edit_scope.as_deref()
    }
    pub fn base_revision(&self) -> u64 {
        self.base_revision
    }
    pub fn mode(&self) -> SessionMode {
        self.mode
    }
    pub fn status(&self) -> SessionStatus {
        self.status
    }
    pub fn lease_expires_at(&self) -> u64 {
        self.lease_expires_at
    }
    pub fn edit_count(&self) -> u64 {
        self.edit_count
    }
    pub fn frozen_review_digest(&self) -> Option<&[u8; 64]> {
        self.frozen_review_digest.as_ref()
    }
    pub fn oidc_issuer(&self) -> Option<&str> {
        self.oidc_issuer.as_deref()
    }
    pub fn oidc_subject(&self) -> Option<&str> {
        self.oidc_subject.as_deref()
    }
    pub fn verified_roles(&self) -> &[CanonicalName] {
        &self.verified_roles
    }
    pub fn terminal_at(&self) -> Option<u64> {
        self.terminal_at
    }
    pub fn leased_uid(&self) -> Option<u32> {
        self.leased_uid
    }
    pub fn runner_host(&self) -> Option<&str> {
        self.runner_host.as_deref()
    }
    pub fn terminated_by_revocation(&self) -> bool {
        self.terminated_by_revocation
    }
}

/// Multi-user fleet session lifecycle supervisor backed by PostgreSQL.
pub struct FleetSessionSupervisor {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    oidc_policy: Option<OidcIssuerPolicy>,
}

struct VerifiedOidcSessionRow {
    issuer: String,
    subject: String,
    roles: Vec<CanonicalName>,
    roles_json: String,
}

impl FleetSessionSupervisor {
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(conn_str, PostgresTlsMode::DisableLoopbackOnly)
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("session schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572111)")
            .map_err(|e| RuntimeError::State(format!("session schema lock: {e}")))?;
        tx.batch_execute(SESSION_SCHEMA_SQL)
            .map_err(|e| RuntimeError::State(format!("session schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("session schema commit: {e}")))?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            oidc_policy: None,
        })
    }

    /// Require cryptographic OIDC PoP identity verification on every [`Self::register_session`] call.
    pub fn with_oidc_policy(mut self, policy: OidcIssuerPolicy) -> Self {
        self.oidc_policy = Some(policy);
        self
    }

    pub fn tls_mode(&self) -> &PostgresTlsMode {
        &self.tls_mode
    }

    pub fn connection_string(&self) -> &str {
        &self.conn_str
    }

    /// Fail-closed host OS and mode check (`Spec 0005 §1–§3`): refuses root execution and refuses
    /// `EnforcementMode::Enforced` unless Linux `/dev/fuse` prerequisites are present. Never falls
    /// back silently to cooperative or MCP mode.
    pub fn check_host_mode_with_inputs(
        os: &'static str,
        mode: EnforcementMode,
        fuse_device_present: bool,
        unprivileged_caller: bool,
    ) -> Result<HostModeVerdict, RuntimeError> {
        if !unprivileged_caller {
            return Err(RuntimeError::Conflict(
                "refusing to run agent session as root (UID 0)",
            ));
        }
        let enforced_ok = os == "linux" && fuse_device_present;
        if mode == EnforcementMode::Enforced && !enforced_ok {
            return Err(RuntimeError::Conflict(
                "enforced transparent session isolation requires Linux FUSE + mount/user namespaces + openat2; refusing silent fallback to cooperative mode",
            ));
        }
        Ok(HostModeVerdict {
            os,
            mode,
            complete_os_mediation: mode == EnforcementMode::Enforced && enforced_ok,
        })
    }

    /// Register a new isolated fleet session bound to a cryptographically verified, non-delegating
    /// leaf `DelegationChain` inside a single atomic `REPEATABLE READ` PostgreSQL transaction.
    pub fn register_session(
        &self,
        params: SessionRegisterParams<'_>,
        now: u64,
    ) -> Result<RegisteredSession, RuntimeError> {
        let chain = DelegationChain::decode_exact(params.chain_bytes)?;
        let last = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty session delegation chain"))?;
        validate_leaf_grant_for_session(last, params.mode, params.edit_scope.as_ref())?;
        if params.lease_expires_at <= now || params.lease_expires_at > last.body().exp {
            return Err(RuntimeError::Conflict(
                "session lease_expires_at must fall within (now, leaf_grant.exp]",
            ));
        }
        let leaf_pub = last.body().child.clone();
        let leaf_kid = key_id(&leaf_pub);
        let session_id = random_object_id()?;
        let mut client = self.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .start()
            .map_err(|e| RuntimeError::State(format!("register_session tx: {e}")))?;
        lock_deployment_head_for_share(&mut tx, params.deployment)?;
        let hwm = PostgresStateBackend::verify_active_delegation_chain_in_tx(
            &mut tx,
            params.deployment,
            &chain,
            now,
        )?;
        let oidc_meta =
            self.verify_optional_oidc_admission(&params, &chain, &leaf_kid, (now, hwm))?;
        verify_pinned_base_revision_in_tx(&mut tx, &params)?;
        insert_session_row_in_tx(
            &mut tx,
            session_id,
            &params,
            &chain,
            &leaf_pub,
            &leaf_kid,
            oidc_meta.as_ref(),
        )?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit register_session: {e}")))?;
        let verified_roles = oidc_meta
            .as_ref()
            .map_or_else(Vec::new, |m| m.roles.clone());
        Ok(RegisteredSession {
            session_id,
            principal_id: params.principal_id,
            workspace_name: params.workspace_name,
            leaf_kid,
            base_revision: params.base_revision,
            mode: params.mode,
            lease_expires_at: params.lease_expires_at,
            verified_roles,
        })
    }

    fn verify_optional_oidc_admission(
        &self,
        params: &SessionRegisterParams<'_>,
        chain: &DelegationChain,
        leaf_kid: &[u8; 32],
        (now, hwm): (u64, u64),
    ) -> Result<Option<VerifiedOidcSessionRow>, RuntimeError> {
        let Some(policy) = &self.oidc_policy else {
            return Ok(None);
        };
        let token = params.oidc_assertion.ok_or(RuntimeError::Conflict(
            "OIDC identity policy is active; signed OIDC PoP assertion required (unverified --principal forbidden)",
        ))?;
        let verified = OidcPrincipalVerifier::verify_session_admission(
            policy,
            token,
            params.deployment,
            chain,
            leaf_kid,
            params.lease_expires_at,
            (now, hwm),
        )?;
        if &params.principal_id != verified.subject() {
            return Err(RuntimeError::WrongPrincipal);
        }
        let roles_strs: Vec<&str> = verified
            .verified_roles()
            .iter()
            .map(CanonicalName::as_str)
            .collect();
        let roles_json = serde_json::to_string(&roles_strs)
            .map_err(|_| RuntimeError::Conflict("failed to serialize verified OIDC roles"))?;
        Ok(Some(VerifiedOidcSessionRow {
            issuer: verified.issuer().to_owned(),
            subject: verified.subject().as_str().to_owned(),
            roles: verified.verified_roles().to_vec(),
            roles_json,
        }))
    }

    /// Inspect a session under authenticated root or delegating-issuer authority (`Spec 0005 §1`:
    /// possession of `session_id` alone confers zero inspection authority). Never persists
    /// `'EXPIRED'` when `clock_hwm < lease_expires_at`, preventing premature expiry poisoning.
    pub fn inspect_session(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        operator_key: &KeyPair,
        now: u64,
    ) -> Result<SessionInspection, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("inspect tx: {e}")))?;
        let hwm = verify_clock_and_epoch_bounds(&mut tx, deployment, now)?;
        let row = load_session_row_for_update(&mut tx, deployment, session_id)?;
        verify_operator_or_principal_pop(
            deployment,
            session_id,
            &row.chain_bytes,
            &row.leaf_pub,
            operator_key,
            now,
        )?;
        let db_status =
            refresh_expiry_if_needed(&mut tx, session_id, row.status, row.lease_expires_at, hwm)?;
        let reported = if matches!(db_status, SessionStatus::Active | SessionStatus::Frozen)
            && now >= row.lease_expires_at
        {
            SessionStatus::Expired
        } else {
            db_status
        };
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit inspect: {e}")))?;
        Ok(row.into_inspection(reported))
    }

    /// Tear down / retire a fleet session across all replicas under authenticated issuer/root authority.
    pub fn teardown_session(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        operator_key: &KeyPair,
        now: u64,
    ) -> Result<SessionInspection, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("teardown tx: {e}")))?;
        let _ = verify_clock_and_epoch_bounds(&mut tx, deployment, now)?;
        let row = load_session_row_for_update(&mut tx, deployment, session_id)?;
        verify_issuer_or_root_pop(deployment, session_id, &row.chain_bytes, operator_key, now)?;
        let (next_status, term_ts) = match row.status {
            SessionStatus::Applied | SessionStatus::Discarded => (row.status, row.terminal_at),
            SessionStatus::Revoked => (SessionStatus::Revoked, row.terminal_at.or(Some(now))),
            _ => {
                let now_i64 =
                    i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
                tx.execute(
                    "UPDATE ee_fleet_sessions \
                     SET status = 'REVOKED', terminal_at = COALESCE(terminal_at, $2) \
                     WHERE session_id = $1",
                    &[&session_id.as_bytes().as_slice(), &now_i64],
                )
                .map_err(|e| RuntimeError::State(format!("teardown update: {e}")))?;
                (SessionStatus::Revoked, Some(now))
            }
        };
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit teardown: {e}")))?;
        let mut insp = row;
        insp.terminal_at = term_ts;
        Ok(insp.into_inspection(next_status))
    }

    pub(crate) fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

pub(crate) struct LoadedSessionRow {
    pub session_id: ObjectId,
    pub workspace_name: CanonicalName,
    pub principal_id: CanonicalName,
    pub leaf_kid: [u8; 32],
    pub leaf_pub: EncodedKey,
    pub chain_bytes: Vec<u8>,
    pub terminal_hop_digest: [u8; 64],
    pub edit_scope: Option<String>,
    pub edit_rights: Option<StagedEditRights>,
    pub base_revision: u64,
    pub base_manifest_digest: [u8; 64],
    pub mode: SessionMode,
    pub lease_expires_at: u64,
    pub edit_count: u64,
    pub status: SessionStatus,
    pub frozen_review_digest: Option<[u8; 64]>,
    pub oidc_issuer: Option<String>,
    pub oidc_subject: Option<String>,
    pub verified_roles: Vec<CanonicalName>,
    pub terminal_at: Option<u64>,
    pub leased_uid: Option<u32>,
    pub runner_host: Option<String>,
    pub terminated_by_revocation: bool,
}

impl LoadedSessionRow {
    fn into_inspection(self, status: SessionStatus) -> SessionInspection {
        let term = if status == SessionStatus::Expired {
            self.terminal_at.or(Some(self.lease_expires_at))
        } else {
            self.terminal_at
        };
        SessionInspection {
            session_id: self.session_id,
            workspace_name: self.workspace_name,
            principal_id: self.principal_id,
            leaf_kid: self.leaf_kid,
            edit_scope: self.edit_scope,
            base_revision: self.base_revision,
            mode: self.mode,
            status,
            lease_expires_at: self.lease_expires_at,
            edit_count: self.edit_count,
            frozen_review_digest: self.frozen_review_digest,
            oidc_issuer: self.oidc_issuer,
            oidc_subject: self.oidc_subject,
            verified_roles: self.verified_roles,
            terminal_at: term,
            leased_uid: self.leased_uid,
            runner_host: self.runner_host,
            terminated_by_revocation: self.terminated_by_revocation,
        }
    }
}

pub(crate) fn load_session_row_for_update(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    session_id: ObjectId,
) -> Result<LoadedSessionRow, RuntimeError> {
    let dep = deployment.to_bytes();
    let r = tx
        .query_opt(
            "SELECT workspace_name, principal_id, leaf_kid, leaf_pub_bytes, chain_bytes, \
                    terminal_hop_digest, edit_scope, base_revision, base_manifest_digest, \
                    session_mode, lease_expires_at, edit_count, status, frozen_review_digest, \
                    edit_rights_v1, oidc_iss, oidc_sub, oidc_roles_json, terminal_at, \
                    leased_uid, runner_host, terminated_by_revocation \
             FROM ee_fleet_sessions \
             WHERE session_id = $1 AND deployment_bytes = $2 FOR UPDATE",
            &[&session_id.as_bytes().as_slice(), &dep.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("load fleet session: {e}")))?
        .ok_or(RuntimeError::Conflict("unknown fleet session_id"))?;
    decode_loaded_session(session_id, &r)
}

fn decode_loaded_session(
    session_id: ObjectId,
    r: &postgres::Row,
) -> Result<LoadedSessionRow, RuntimeError> {
    let mut pr = capgate_protocol::Reader::new(r.get(3));
    let leaf_pub = EncodedKey::decode(&mut pr)?;
    pr.finish()?;
    let (leaf_kid, term_hop, base_dig, frozen_opt) = decode_fixed_session_digests(r)?;
    let mode = SessionMode::parse_db(r.get(9))?;
    let raw_rights = u32::try_from(r.get::<_, i64>(14))
        .map_err(|_| RuntimeError::State("corrupt session edit_rights_v1".into()))?;
    let edit_rights = match mode {
        SessionMode::ReadOnly => None,
        SessionMode::StagedReview => Some(StagedEditRights::from_bits(raw_rights)?),
    };
    let verified_roles = decode_verified_roles(r.get::<_, Option<String>>(17))?;
    let terminal_at = r
        .get::<_, Option<i64>>(18)
        .map(|v| u64::try_from(v).map_err(|_| RuntimeError::State("negative terminal_at".into())))
        .transpose()?;
    let leased_uid = r
        .get::<_, Option<i64>>(19)
        .map(|v| u32::try_from(v).map_err(|_| RuntimeError::State("corrupt leased_uid".into())))
        .transpose()?;
    Ok(LoadedSessionRow {
        session_id,
        workspace_name: CanonicalName::parse(r.get(0))?,
        principal_id: CanonicalName::parse(r.get(1))?,
        leaf_kid,
        leaf_pub,
        chain_bytes: r.get(4),
        terminal_hop_digest: term_hop,
        edit_scope: r.get(6),
        edit_rights,
        base_revision: r.get::<_, i64>(7) as u64,
        base_manifest_digest: base_dig,
        mode,
        lease_expires_at: r.get::<_, i64>(10) as u64,
        edit_count: r.get::<_, i64>(11) as u64,
        status: SessionStatus::parse_db(r.get(12))?,
        frozen_review_digest: frozen_opt,
        oidc_issuer: r.get(15),
        oidc_subject: r.get(16),
        verified_roles,
        terminal_at,
        leased_uid,
        runner_host: r.get(20),
        terminated_by_revocation: r.get(21),
    })
}

type SessionFixedDigests = ([u8; 32], [u8; 64], [u8; 64], Option<[u8; 64]>);

fn decode_fixed_session_digests(r: &postgres::Row) -> Result<SessionFixedDigests, RuntimeError> {
    let leaf_kid: [u8; 32] = r
        .get::<_, &[u8]>(2)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt session leaf_kid".into()))?;
    let term_hop: [u8; 64] = r
        .get::<_, &[u8]>(5)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt session terminal_hop_digest".into()))?;
    let base_dig: [u8; 64] = r
        .get::<_, &[u8]>(8)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt session base_manifest_digest".into()))?;
    let frozen_opt = match r.get::<_, Option<Vec<u8>>>(13) {
        Some(v) => Some(
            v.try_into()
                .map_err(|_| RuntimeError::State("corrupt frozen_review_digest".into()))?,
        ),
        None => None,
    };
    Ok((leaf_kid, term_hop, base_dig, frozen_opt))
}

fn decode_verified_roles(raw_opt: Option<String>) -> Result<Vec<CanonicalName>, RuntimeError> {
    let Some(raw) = raw_opt else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = serde_json::from_str(&raw)
        .map_err(|_| RuntimeError::State("corrupt oidc_roles_json in postgres".into()))?;
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        out.push(CanonicalName::parse(&n)?);
    }
    Ok(out)
}

pub(crate) fn verify_clock_and_epoch_bounds(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    now: u64,
) -> Result<u64, RuntimeError> {
    let dep = deployment.to_bytes();
    let row = tx
        .query_opt(
            "SELECT dh.clock_hwm, ep.valid_from, ep.valid_until \
             FROM deployment_heads dh \
             JOIN epochs ep ON ep.deployment_bytes = dh.deployment_bytes AND ep.epoch = dh.current_epoch \
             WHERE dh.deployment_bytes = $1",
            &[&dep.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("query deployment clock/epoch bounds: {e}")))?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    let dec = |col: usize| -> Result<u64, RuntimeError> {
        let arr: [u8; 8] = row
            .get::<_, &[u8]>(col)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt u64 timestamp in postgres".into()))?;
        Ok(u64::from_le_bytes(arr))
    };
    let hwm = dec(0)?;
    if now < hwm {
        return Err(RuntimeError::Clock(
            "clock rollback below deployment clock_hwm",
        ));
    }
    if now < dec(1)? || now >= dec(2)? {
        return Err(RuntimeError::Epoch(EpochError::InactiveCurrent));
    }
    Ok(hwm)
}

pub(crate) fn authenticate_live_session_owner(
    conn_str: &str,
    tls_mode: &PostgresTlsMode,
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    session_id: ObjectId,
    caller_key: &KeyPair,
    now: u64,
) -> Result<LoadedSessionRow, RuntimeError> {
    let _ = verify_clock_and_epoch_bounds(tx, deployment, now)?;
    let row = load_session_row_for_update(tx, deployment, session_id)?;
    if caller_key.kid() != row.leaf_kid {
        return Err(RuntimeError::WrongPrincipal);
    }
    let payload = build_session_pop_payload(deployment, session_id, now);
    let sig = caller_key.sign_broker_record(SESSION_POP_ROLE, &payload)?;
    verify_broker_record(&row.leaf_pub, SESSION_POP_ROLE, &payload, &sig)?;
    let status = refresh_expiry_if_needed(tx, session_id, row.status, row.lease_expires_at, now)?;
    if status == SessionStatus::Expired {
        return Err(RuntimeError::Conflict("fleet session lease has expired"));
    }
    if status == SessionStatus::Revoked {
        return Err(RuntimeError::Conflict("fleet session has been torn down"));
    }
    let chain = DelegationChain::decode_exact(&row.chain_bytes)?;
    PostgresStateBackend::verify_active_delegation_chain_with_tls(
        conn_str, tls_mode, deployment, &chain, now,
    )?;
    Ok(row)
}

fn refresh_expiry_if_needed(
    tx: &mut Transaction<'_>,
    session_id: ObjectId,
    current: SessionStatus,
    lease_expires_at: u64,
    now: u64,
) -> Result<SessionStatus, RuntimeError> {
    if matches!(current, SessionStatus::Active | SessionStatus::Frozen) && now >= lease_expires_at {
        tx.execute(
            "UPDATE ee_fleet_sessions \
             SET status = 'EXPIRED', terminal_at = COALESCE(terminal_at, lease_expires_at) \
             WHERE session_id = $1",
            &[&session_id.as_bytes().as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("expire fleet session: {e}")))?;
        return Ok(SessionStatus::Expired);
    }
    Ok(current)
}

pub(crate) fn validate_leaf_grant_for_session(
    hop: &ParsedSignedHop,
    mode: SessionMode,
    edit_scope: Option<&ResourceScope>,
) -> Result<(), RuntimeError> {
    let leaf = hop.body();
    if leaf.can_delegate || !leaf.child.suite.is_base_suite() {
        return Err(RuntimeError::Conflict(
            "fleet session leaf must be a non-delegating base-suite key",
        ));
    }
    if hop.namespace_id() != NAMESPACE_FILESYSTEM || leaf.scope.kind() != ScopeKind::FsPath {
        return Err(RuntimeError::Conflict(
            "fleet session leaf grant must authorize NAMESPACE_FILESYSTEM FsPath scope",
        ));
    }
    let read_or_list =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    match mode {
        SessionMode::ReadOnly => {
            if (leaf.mask & read_or_list) == 0 {
                return Err(RuntimeError::Conflict(
                    "ReadOnly session leaf grant requires read_file or list_directory authority",
                ));
            }
        }
        SessionMode::StagedReview => {
            let Some(sc) = edit_scope else {
                return Err(RuntimeError::Conflict("missing StagedReview edit_scope"));
            };
            if (leaf.mask & CallOperation::WriteFile.required_mask()) == 0 {
                return Err(RuntimeError::Conflict(
                    "StagedReview session leaf grant requires write_file authority",
                ));
            }
            if !carve_out_rule_contains(&leaf.scope, hop.excludes(), sc, &[]) {
                return Err(RuntimeError::Conflict(
                    "StagedReview edit_scope exceeds session leaf grant scope or overlaps an exclude",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_chain_allows_fs_path(
    chain_bytes: &[u8],
    path: &str,
    required_op: CallOperation,
) -> Result<(), RuntimeError> {
    let target = ResourceScope::parse_fs(MatchMode::Exact, path)?;
    let chain = DelegationChain::decode_exact(chain_bytes)?;
    let hop = chain
        .hops()
        .last()
        .ok_or(RuntimeError::Conflict("empty session chain"))?;
    let leaf = hop.body();
    if hop.namespace_id() != NAMESPACE_FILESYSTEM
        || (leaf.mask & required_op.required_mask()) == 0
        || !carve_out_rule_matches(&leaf.scope, hop.excludes(), &target)
    {
        return Err(RuntimeError::Conflict(
            "session leaf grant denies requested filesystem operation or path",
        ));
    }
    Ok(())
}

pub(crate) fn verify_issuer_or_root_pop(
    deployment: &Deployment,
    session_id: ObjectId,
    chain_bytes: &[u8],
    operator_key: &KeyPair,
    now: u64,
) -> Result<(), RuntimeError> {
    let chain = DelegationChain::decode_exact(chain_bytes)?;
    let op_kid = operator_key.kid();
    let authorized = chain.hops()[0].body().parent_kid == op_kid
        || chain
            .hops()
            .iter()
            .take(chain.hops().len().saturating_sub(1))
            .any(|h| key_id(&h.body().child) == op_kid);
    if !authorized {
        return Err(RuntimeError::WrongPrincipal);
    }
    let payload = build_session_pop_payload(deployment, session_id, now);
    let sig = operator_key.sign_broker_record(SESSION_OPERATOR_ROLE, &payload)?;
    verify_broker_record(
        &operator_key.public_key(),
        SESSION_OPERATOR_ROLE,
        &payload,
        &sig,
    )?;
    Ok(())
}

fn verify_operator_or_principal_pop(
    deployment: &Deployment,
    session_id: ObjectId,
    chain_bytes: &[u8],
    leaf_pub: &EncodedKey,
    caller_key: &KeyPair,
    now: u64,
) -> Result<(), RuntimeError> {
    if caller_key.kid() == key_id(leaf_pub) {
        let payload = build_session_pop_payload(deployment, session_id, now);
        let sig = caller_key.sign_broker_record(SESSION_POP_ROLE, &payload)?;
        verify_broker_record(leaf_pub, SESSION_POP_ROLE, &payload, &sig)?;
        return Ok(());
    }
    verify_issuer_or_root_pop(deployment, session_id, chain_bytes, caller_key, now)
}

fn build_session_pop_payload(deployment: &Deployment, session_id: ObjectId, now: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_blob(&deployment.to_bytes());
    w.write_bytes(session_id.as_bytes());
    w.write_u64(now);
    w.into_bytes()
}

pub(crate) fn lock_deployment_head_for_share(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
) -> Result<(), RuntimeError> {
    let dep = deployment.to_bytes();
    let _ = tx
        .query_opt(
            "SELECT clock_hwm FROM deployment_heads WHERE deployment_bytes = $1 FOR SHARE",
            &[&dep.as_slice()],
        )
        .map_err(|e| {
            RuntimeError::State(format!("lock deployment_heads for session admission: {e}"))
        })?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    Ok(())
}

fn verify_pinned_base_revision_in_tx(
    tx: &mut Transaction<'_>,
    params: &SessionRegisterParams<'_>,
) -> Result<(), RuntimeError> {
    let dep = params.deployment.to_bytes();
    let row = tx
        .query_opt(
            "SELECT head_revision FROM ee_managed_workspaces \
             WHERE deployment_bytes = $1 AND workspace_name = $2 FOR SHARE",
            &[&dep.as_slice(), &params.workspace_name.as_str()],
        )
        .map_err(|e| RuntimeError::State(format!("query managed workspace: {e}")))?
        .ok_or(RuntimeError::Conflict("unknown managed workspace"))?;
    let head_rev = u64::try_from(row.get::<_, i64>(0))
        .map_err(|_| RuntimeError::State("negative head_revision in postgres".into()))?;
    if params.base_revision == 0 || params.base_revision > head_rev {
        return Err(RuntimeError::Conflict("session base_revision out of range"));
    }
    let tree = load_published_tree(
        tx,
        &dep,
        params.workspace_name.as_str(),
        params.base_revision,
    )?;
    if snapshot_sha512(&tree) != params.base_manifest_digest {
        return Err(RuntimeError::Conflict(
            "session base_manifest_digest disagrees with published workspace revision",
        ));
    }
    Ok(())
}

fn insert_session_row_in_tx(
    tx: &mut Transaction<'_>,
    session_id: ObjectId,
    params: &SessionRegisterParams<'_>,
    chain: &DelegationChain,
    leaf_pub: &EncodedKey,
    leaf_kid: &[u8; 32],
    oidc_meta: Option<&VerifiedOidcSessionRow>,
) -> Result<(), RuntimeError> {
    let dep = params.deployment.to_bytes();
    let pub_bytes = leaf_pub.to_bytes();
    let term_hop = terminal_hop_digest(chain);
    let scope_txt = params.edit_scope.map(|s| s.path_str().to_owned());
    let rights_i64 = i64::from(params.edit_rights.map_or(0, StagedEditRights::bits));
    let base_i64 = i64::try_from(params.base_revision)
        .map_err(|_| RuntimeError::Conflict("base_revision overflow"))?;
    let exp_i64 = i64::try_from(params.lease_expires_at)
        .map_err(|_| RuntimeError::Conflict("lease_expires_at overflow"))?;
    let oidc_iss = oidc_meta.map(|m| m.issuer.as_str());
    let oidc_sub = oidc_meta.map(|m| m.subject.as_str());
    let oidc_roles = oidc_meta.map(|m| m.roles_json.as_str());
    tx.execute(
        "INSERT INTO ee_fleet_sessions \
         (session_id, deployment_bytes, workspace_name, principal_id, leaf_kid, \
          leaf_pub_bytes, chain_bytes, terminal_hop_digest, edit_scope, edit_rights_v1, \
          base_revision, base_manifest_digest, session_mode, lease_expires_at, edit_count, \
          status, oidc_iss, oidc_sub, oidc_roles_json) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 0, 'ACTIVE', $15, $16, $17)",
        &[
            &session_id.as_bytes().as_slice(),
            &dep.as_slice(),
            &params.workspace_name.as_str(),
            &params.principal_id.as_str(),
            &leaf_kid.as_slice(),
            &pub_bytes.as_slice(),
            &params.chain_bytes,
            &term_hop.as_slice(),
            &scope_txt,
            &rights_i64,
            &base_i64,
            &params.base_manifest_digest.as_slice(),
            &params.mode.as_str(),
            &exp_i64,
            &oidc_iss,
            &oidc_sub,
            &oidc_roles,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert fleet session: {e}")))?;
    Ok(())
}
