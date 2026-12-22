//! Production Git-forge draft pull-request connector (`namespace_id = 5`, `EE Spec 0004 §3.2.1`).
//!
//! Defines **only** `op_bit = 0` (`open_draft_pr` with `"draft": true` hardcoded by the adapter;
//! merge, branch push, workflow dispatch, and repository settings mutations have no opcode and fail
//! closed at decode), wraps execution in [`AcceptedHeadGuardAdapter`] (`expected_pre_state` MUST
//! equal the current accepted workspace `effect_digest`), verifies an immutable
//! `(workspace_name, revision, effect_digest) -> head_commit_oid` binding in
//! `ee_workspace_commit_bindings`, scans both `title` and `body` for raw, hex, Base64, and
//! Base64url encodings of every credential in [`SecretlessVault`] (failing closed with
//! `ConfirmedNoEffect` before network I/O on any match), and reconciles `Unknown` timeouts by
//! deterministic `Idempotency-Key`.

use crate::governance::AcceptedHeadGuardAdapter;
use crate::manifest::{encode_canonical_snapshot, load_published_tree};
use capgate_crypto::{AdapterCostVerifier, compute_effect_digest};
use capgate_ee_broker::{
    SecretlessVault, execute_loopback_json_post, reconcile_loopback_by_idempotency,
};
use capgate_ee_postgres::{PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    CanonicalName, Deployment, MatchMode, ProfileId, ProtocolError, Reader, ScopeKind,
    TypedToolCall, Writer,
};
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

pub const NAMESPACE_GIT_FORGE_DRAFT: u16 = 5;
pub const GIT_FORGE_OPEN_DRAFT_PR_OP_BIT: u8 = 0;
const EEGF_MAGIC: &[u8; 4] = b"EEGF";
const EEGF_VERSION: u16 = 1;
const COMMIT_OID_HEX_LEN: usize = 40;
const MAX_BRANCH_LEN: usize = 128;
const MAX_PR_TITLE_BYTES: usize = 256;
const MAX_PR_BODY_BYTES: usize = 32_768;

const COMMIT_BINDING_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_workspace_commit_bindings (
    deployment_bytes BYTEA NOT NULL,
    workspace_name TEXT NOT NULL,
    revision BIGINT NOT NULL,
    effect_digest BYTEA NOT NULL,
    head_commit_oid TEXT NOT NULL,
    PRIMARY KEY (deployment_bytes, workspace_name, revision)
);
"#;

/// Canonical wire payload carried inside `AdapterCallV2.adapter_body()` for `NAMESPACE_GIT_FORGE_DRAFT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitForgeDraftCall {
    workspace_name: CanonicalName,
    expected_revision: u64,
    head_commit_oid: String,
    base_branch: String,
    head_branch: String,
    title: String,
    body: String,
}

/// Validated branch and PR text fields passed into [`GitForgeDraftCall::new`].
pub struct GitForgeDraftParams {
    pub workspace_name: CanonicalName,
    pub expected_revision: u64,
    pub head_commit_oid: String,
    pub base_branch: String,
    pub head_branch: String,
    pub title: String,
    pub body: String,
}

impl GitForgeDraftCall {
    pub fn new(params: GitForgeDraftParams) -> Result<Self, ProtocolError> {
        if params.workspace_name.as_str().len() > 32 || params.expected_revision == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "EEGF requires valid workspace_name (<= 32B) and expected_revision > 0",
            ));
        }
        validate_commit_oid_hex(&params.head_commit_oid)?;
        validate_git_branch_ref(&params.base_branch)?;
        validate_git_branch_ref(&params.head_branch)?;
        if params.base_branch == params.head_branch {
            return Err(ProtocolError::InvalidPolicy(
                "EEGF head_branch must differ from base_branch",
            ));
        }
        validate_pr_title_and_body(&params.title, &params.body)?;
        Ok(Self {
            workspace_name: params.workspace_name,
            expected_revision: params.expected_revision,
            head_commit_oid: params.head_commit_oid,
            base_branch: params.base_branch,
            head_branch: params.head_branch,
            title: params.title,
            body: params.body,
        })
    }

    pub fn workspace_name(&self) -> &CanonicalName {
        &self.workspace_name
    }
    pub fn expected_revision(&self) -> u64 {
        self.expected_revision
    }
    pub fn head_commit_oid(&self) -> &str {
        &self.head_commit_oid
    }
    pub fn base_branch(&self) -> &str {
        &self.base_branch
    }
    pub fn head_branch(&self) -> &str {
        &self.head_branch
    }
    pub fn title(&self) -> &str {
        &self.title
    }
    pub fn body(&self) -> &str {
        &self.body
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(EEGF_MAGIC);
        w.write_u16(EEGF_VERSION);
        w.write_blob(self.workspace_name.as_str().as_bytes());
        w.write_u64(self.expected_revision);
        w.write_bytes(self.head_commit_oid.as_bytes());
        w.write_blob(self.base_branch.as_bytes());
        w.write_blob(self.head_branch.as_bytes());
        w.write_blob(self.title.as_bytes());
        w.write_blob(self.body.as_bytes());
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != EEGF_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        let ver = r.read_u16()?;
        if ver != EEGF_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let workspace_name = CanonicalName::from_bytes(r.read_blob(32, "eegf.workspace")?)?;
        let expected_revision = r.read_u64()?;
        let oid_bytes = r.read_array::<COMMIT_OID_HEX_LEN>()?;
        let head_commit_oid = core::str::from_utf8(&oid_bytes)
            .map_err(|_| ProtocolError::InvalidPolicy("non-UTF8 eegf.head_commit_oid"))?
            .to_owned();
        let base_branch = read_utf8_blob(&mut r, MAX_BRANCH_LEN, "eegf.base_branch")?;
        let head_branch = read_utf8_blob(&mut r, MAX_BRANCH_LEN, "eegf.head_branch")?;
        let title = read_utf8_blob(&mut r, MAX_PR_TITLE_BYTES, "eegf.title")?;
        let body = read_utf8_blob(&mut r, MAX_PR_BODY_BYTES, "eegf.body")?;
        r.finish()?;
        Self::new(GitForgeDraftParams {
            workspace_name,
            expected_revision,
            head_commit_oid,
            base_branch,
            head_branch,
            title,
            body,
        })
    }
}

fn read_utf8_blob(
    r: &mut Reader<'_>,
    max_len: usize,
    field: &'static str,
) -> Result<String, ProtocolError> {
    let bytes = r.read_blob(max_len, field)?;
    Ok(core::str::from_utf8(bytes)
        .map_err(|_| ProtocolError::InvalidPolicy("non-UTF8 string in EEGF payload"))?
        .to_owned())
}

fn validate_commit_oid_hex(oid: &str) -> Result<(), ProtocolError> {
    if oid.len() != COMMIT_OID_HEX_LEN
        || !oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProtocolError::InvalidPolicy(
            "EEGF head_commit_oid must be exactly 40 lowercase hex ASCII bytes",
        ));
    }
    Ok(())
}

fn validate_git_branch_ref(branch: &str) -> Result<(), ProtocolError> {
    if branch.is_empty()
        || branch.len() > MAX_BRANCH_LEN
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.starts_with('-')
        || branch.contains("..")
        || branch.contains("//")
        || branch.ends_with(".lock")
        || !branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(ProtocolError::InvalidPolicy(
            "invalid Git branch reference in EEGF payload",
        ));
    }
    Ok(())
}

fn validate_pr_title_and_body(title: &str, body: &str) -> Result<(), ProtocolError> {
    if title.trim().is_empty()
        || title.len() > MAX_PR_TITLE_BYTES
        || title.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ProtocolError::InvalidPolicy(
            "EEGF PR title must be 1..=256 single-line printable UTF-8 bytes",
        ));
    }
    if body.len() > MAX_PR_BODY_BYTES || body.bytes().any(|b| b == 0) {
        return Err(ProtocolError::InvalidPolicy(
            "EEGF PR body must be <= 32768 UTF-8 bytes without NUL",
        ));
    }
    Ok(())
}

/// Production `ResourceAdapter` mediating draft-only PR creation bound to accepted workspace heads.
pub struct GitForgeDraftAdapter {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    deployment: Deployment,
    vault: Arc<SecretlessVault>,
    timeout: Duration,
}

impl GitForgeDraftAdapter {
    pub fn initialize(
        conn_str: &str,
        deployment: Deployment,
        vault: Arc<SecretlessVault>,
        timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(
            conn_str,
            PostgresTlsMode::DisableLoopbackOnly,
            deployment,
            vault,
            timeout,
        )
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
        deployment: Deployment,
        vault: Arc<SecretlessVault>,
        timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("git forge schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572115)")
            .map_err(|e| RuntimeError::State(format!("git forge schema lock: {e}")))?;
        tx.batch_execute(COMMIT_BINDING_SCHEMA_SQL)
            .map_err(|e| RuntimeError::State(format!("git forge schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("git forge schema commit: {e}")))?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            deployment,
            vault,
            timeout,
        })
    }

    /// Record an immutable `(workspace_name, revision, effect_digest) -> head_commit_oid` binding
    /// in `ee_workspace_commit_bindings` after exporting an accepted workspace revision to Git.
    pub fn bind_workspace_commit(
        &self,
        workspace_name: &CanonicalName,
        revision: u64,
        head_commit_oid: &str,
        profile: ProfileId,
    ) -> Result<[u8; 64], RuntimeError> {
        validate_commit_oid_hex(head_commit_oid)?;
        let mut client = connect_postgres_checked(&self.conn_str, &self.tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("bind commit tx: {e}")))?;
        let dep = self.deployment.to_bytes();
        let tree = load_published_tree(&mut tx, &dep, workspace_name.as_str(), revision)?;
        if tree.is_empty() {
            return Err(RuntimeError::Conflict(
                "cannot bind commit OID to unknown or empty published workspace revision",
            ));
        }
        let eff = compute_effect_digest(profile, &encode_canonical_snapshot(&tree)).into_bytes();
        upsert_immutable_commit_binding(
            &mut tx,
            &dep,
            workspace_name.as_str(),
            revision,
            &eff,
            head_commit_oid,
        )?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit workspace binding: {e}")))?;
        Ok(eff)
    }

    /// Pure, vendor-independent cost schedule callback for offline `ReceiptBundle::verify_with_cost_verifiers`.
    pub fn cost_verifier() -> AdapterCostVerifier {
        Arc::new(|call| {
            let parsed = parse_git_forge_call(call, true).map_err(|e| e.to_string())?;
            Ok([1, parsed.body().len() as u64])
        })
    }
}

fn upsert_immutable_commit_binding(
    tx: &mut postgres::Transaction<'_>,
    dep: &[u8],
    workspace_name: &str,
    revision: u64,
    eff: &[u8; 64],
    head_commit_oid: &str,
) -> Result<(), RuntimeError> {
    let rev_i64 =
        i64::try_from(revision).map_err(|_| RuntimeError::Conflict("revision overflow"))?;
    if let Some(row) = tx
        .query_opt(
            "SELECT effect_digest, head_commit_oid FROM ee_workspace_commit_bindings \
             WHERE deployment_bytes = $1 AND workspace_name = $2 AND revision = $3 FOR UPDATE",
            &[&dep, &workspace_name, &rev_i64],
        )
        .map_err(|e| RuntimeError::State(format!("query commit binding: {e}")))?
    {
        let existing_eff: &[u8] = row.get(0);
        let existing_oid: &str = row.get(1);
        if existing_eff != eff.as_slice() || existing_oid != head_commit_oid {
            return Err(RuntimeError::Conflict(
                "immutable workspace commit binding conflict for revision",
            ));
        }
        return Ok(());
    }
    tx.execute(
        "INSERT INTO ee_workspace_commit_bindings \
         (deployment_bytes, workspace_name, revision, effect_digest, head_commit_oid) \
         VALUES ($1, $2, $3, $4, $5)",
        &[
            &dep,
            &workspace_name,
            &rev_i64,
            &eff.as_slice(),
            &head_commit_oid,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert commit binding: {e}")))?;
    Ok(())
}

impl ResourceAdapter for GitForgeDraftAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_GIT_FORGE_DRAFT
    }

    fn executor_id(&self) -> &str {
        "ee-git-forge-draft"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let parsed = parse_git_forge_call(call, true)?;
        Ok([1, parsed.body().len() as u64])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let parsed = match parse_git_forge_call(call, true) {
            Ok(p) => p,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let Some(expected_eff) = call.expected_pre_state().copied() else {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                "GitForgeDraftAdapter requires accepted workspace expected_pre_state".into(),
            ));
        };
        let guarded = AcceptedHeadGuardAdapter::new_with_tls(
            &self.conn_str,
            self.tls_mode.clone(),
            self.deployment.clone(),
            parsed.workspace_name().clone(),
            RawGitForgeEgressAdapter {
                conn_str: self.conn_str.clone(),
                tls_mode: self.tls_mode.clone(),
                deployment: self.deployment.clone(),
                expected_eff,
                vault: Arc::clone(&self.vault),
                timeout: self.timeout,
            },
        );
        guarded.execute(idempotency_key, call, profile)
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let parsed = parse_git_forge_call(call, true)?;
        let Some(expected_eff) = call.expected_pre_state().copied() else {
            return Err(RuntimeError::Executor(
                "GitForgeDraftAdapter requires accepted workspace expected_pre_state".into(),
            ));
        };
        let guarded = AcceptedHeadGuardAdapter::new_with_tls(
            &self.conn_str,
            self.tls_mode.clone(),
            self.deployment.clone(),
            parsed.workspace_name().clone(),
            RawGitForgeEgressAdapter {
                conn_str: self.conn_str.clone(),
                tls_mode: self.tls_mode.clone(),
                deployment: self.deployment.clone(),
                expected_eff,
                vault: Arc::clone(&self.vault),
                timeout: self.timeout,
            },
        );
        guarded.reconcile(idempotency_key, call, profile)
    }
}

struct RawGitForgeEgressAdapter {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    deployment: Deployment,
    expected_eff: [u8; 64],
    vault: Arc<SecretlessVault>,
    timeout: Duration,
}

impl ResourceAdapter for RawGitForgeEgressAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_GIT_FORGE_DRAFT
    }

    fn executor_id(&self) -> &str {
        "ee-git-forge-draft"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let parsed = parse_git_forge_call(call, false)?;
        Ok([1, parsed.body().len() as u64])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let parsed = match parse_git_forge_call(call, false) {
            Ok(p) => p,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        if let Err(e) = self.verify_commit_binding(&parsed) {
            return AdapterExecOutcome::ConfirmedNoEffect(e);
        }
        if [
            parsed.base_branch(),
            parsed.head_branch(),
            parsed.title(),
            parsed.body(),
            call.resource().path_str(),
        ]
        .into_iter()
        .any(|field| self.vault.contains_any_secret_encoding(field))
        {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "outbound draft PR branch, title, body, or path contains encoded vault secret",
            ));
        }
        let body = match serde_json::to_vec(&json!({
            "workspace": parsed.workspace_name().as_str(),
            "workspace_revision": parsed.expected_revision(),
            "head_commit_oid": parsed.head_commit_oid(),
            "base": parsed.base_branch(),
            "head": parsed.head_branch(),
            "title": parsed.title(),
            "body": parsed.body(),
            "draft": true,
        })) {
            Ok(b) => b,
            Err(_) => {
                return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                    "failed to serialize draft PR payload".into(),
                ));
            }
        };
        execute_loopback_json_post(
            &self.vault,
            NAMESPACE_GIT_FORGE_DRAFT,
            idempotency_key,
            call,
            &body,
            (self.timeout, profile),
        )
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let _ = parse_git_forge_call(call, false)?;
        reconcile_loopback_by_idempotency(
            &self.vault,
            NAMESPACE_GIT_FORGE_DRAFT,
            idempotency_key,
            call,
            true,
            (self.timeout, profile),
        )
    }
}

impl RawGitForgeEgressAdapter {
    fn verify_commit_binding(&self, parsed: &GitForgeDraftCall) -> Result<(), RuntimeError> {
        let mut client = connect_postgres_checked(&self.conn_str, &self.tls_mode)?;
        let dep = self.deployment.to_bytes();
        let rev_i64 = i64::try_from(parsed.expected_revision())
            .map_err(|_| RuntimeError::Conflict("revision overflow"))?;
        let head_row = client
            .query_opt(
                "SELECT head_revision FROM ee_managed_workspaces \
                 WHERE deployment_bytes = $1 AND workspace_name = $2",
                &[&dep.as_slice(), &parsed.workspace_name().as_str()],
            )
            .map_err(|e| RuntimeError::State(format!("query managed workspace: {e}")))?
            .ok_or(RuntimeError::Conflict("unknown managed workspace"))?;
        let cur_rev = u64::try_from(head_row.get::<_, i64>(0))
            .map_err(|_| RuntimeError::State("negative head_revision".into()))?;
        if cur_rev != parsed.expected_revision() {
            return Err(RuntimeError::Conflict(
                "expected_revision disagrees with accepted workspace head_revision",
            ));
        }
        let bind_row = client
            .query_opt(
                "SELECT effect_digest, head_commit_oid FROM ee_workspace_commit_bindings \
                 WHERE deployment_bytes = $1 AND workspace_name = $2 AND revision = $3",
                &[&dep.as_slice(), &parsed.workspace_name().as_str(), &rev_i64],
            )
            .map_err(|e| RuntimeError::State(format!("query commit binding: {e}")))?
            .ok_or(RuntimeError::Conflict(
                "missing trusted ee_workspace_commit_bindings entry for workspace revision",
            ))?;
        let bound_eff: &[u8] = bind_row.get(0);
        let bound_oid: &str = bind_row.get(1);
        if bound_eff != self.expected_eff.as_slice() || bound_oid != parsed.head_commit_oid() {
            return Err(RuntimeError::Conflict(
                "head_commit_oid or effect_digest disagrees with trusted workspace commit binding",
            ));
        }
        Ok(())
    }
}

fn parse_git_forge_call(
    call: &TypedToolCall,
    require_pre_state: bool,
) -> Result<GitForgeDraftCall, RuntimeError> {
    let ad = call.adapter_v2().ok_or_else(|| {
        RuntimeError::Executor("expected AdapterCallV2 for git forge draft PR".into())
    })?;
    if ad.namespace_id() != NAMESPACE_GIT_FORGE_DRAFT {
        return Err(RuntimeError::Executor(
            "wrong namespace_id for git forge draft PR".into(),
        ));
    }
    if ad.op_bit() != GIT_FORGE_OPEN_DRAFT_PR_OP_BIT {
        return Err(RuntimeError::Executor(
            "unsupported op_bit for git forge adapter (only op_bit = 0 open_draft_pr exists)"
                .into(),
        ));
    }
    if require_pre_state && call.expected_pre_state().is_none() {
        return Err(RuntimeError::Executor(
            "git forge draft PR requires accepted workspace expected_pre_state CAS".into(),
        ));
    }
    validate_git_forge_resource_path(
        call.resource().kind(),
        call.resource().match_mode(),
        call.resource().path_str(),
    )?;
    Ok(GitForgeDraftCall::decode_exact(ad.adapter_body())?)
}

fn validate_git_forge_resource_path(
    kind: ScopeKind,
    mode: MatchMode,
    path: &str,
) -> Result<(), RuntimeError> {
    if kind != ScopeKind::ResourcePath || mode != MatchMode::Exact {
        return Err(RuntimeError::Executor(
            "git forge draft PR requires Exact ResourcePath target".into(),
        ));
    }
    let segs: Vec<&str> = path.split('/').collect();
    if segs.len() != 6 || segs[0] != "forges" || segs[4] != "pulls" || segs[5] != "draft" {
        return Err(RuntimeError::Executor(
            "git forge resource path must match forges/<provider>/<org>/<repo>/pulls/draft".into(),
        ));
    }
    for seg in &segs[1..4] {
        let _ = CanonicalName::parse(seg)?;
    }
    Ok(())
}
