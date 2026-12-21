//! Five-beat live post-quantum capability execution & offline replay (`Spec 0024 §3.2`).

use super::support::{
    DemoRefundBrokerAdapter, NAMESPACE_DEMO_REFUND_BROKER, SYNTHETIC_ENV_MARKER,
    create_private_dir, derive_demo_refund_cost, encode_refund_payload, unlock_tree,
    write_private_file,
};
use crate::CliResult;
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, EnforcementMode,
    ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord, ProfileId, QuotaLimit,
    ReasonCode, ResourceScope, SCHEMA_VERSION_V2, SuiteId, TypedToolCall, to_hex,
};
use capgate_runtime::{
    ActionResult, AnchoredClock, EvaluatorBackend, Gateway, HostContainmentCapabilities,
    StateBackend, StateStore, WorkspaceExecutor,
    local_session::{
        LocalSessionStore, LocalWorkspaceRevisionAdapter, NAMESPACE_LOCAL_WORKSPACE_REVISION,
        OP_BIT_WORKSPACE_APPLY, SessionDecisionParams, derive_local_workspace_revision_cost,
        submit_reviewed_session_decision,
    },
    random_object_id,
};
use capgate_sdk::{
    ActionStream, AdapterCostVerifier, AuditVerificationReport, CustodyEpochInput, GrantV2Params,
    KeyPair, Provisioning, ReceiptBundle, TombstoneKey, UnitCatalog, ValidatedEpoch,
    VerificationRequirements, assemble_threshold_intent, attenuate_grant_v2, build_adapter_call_v2,
    build_threshold_public_key, extract_chain_dependencies, init_custody_dir, mint_root_grant_v2,
    prepare_threshold_attenuation_v3, read_input, sign_revoke_submission,
    sign_threshold_intent_share,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const INITIAL_TAX_RS: &[u8] = b"pub fn tax_cents(amount: u64) -> u64 { amount / 10 }\n";
const PATCHED_TAX_RS: &[u8] =
    b"pub fn tax_cents(amount: u64) -> u64 { amount.saturating_mul(825) / 10_000 }\n";
const RACING_TAX_RS: &[u8] = b"pub fn tax_cents(amount: u64) -> u64 { amount / 20 }\n";
const WIRE_RS: &[u8] = b"pub fn wire_limit_cents() -> u64 { 50_000 }\n";
const UNIT_CATALOG_TOML: &str = "\
[namespace.2]
slot_0 = \"operations\"
slot_1 = \"usd_cent\"

[namespace.4]
slot_0 = \"revisions\"
slot_1 = \"changed_bytes\"
";

pub(super) struct Beat1Summary {
    pub allow_tax_decision: DecisionKind,
    pub allow_tax_outcome: Option<ExecOutcome>,
    pub deny_env_decision: DecisionKind,
    pub deny_env_reason: ReasonCode,
}

pub(super) struct Beat2CallRow {
    pub subagent: &'static str,
    pub requested_usd_cent: u64,
    pub decision: DecisionKind,
    pub reason: ReasonCode,
    pub remaining_usd_cent: u64,
}

pub(super) struct Beat3Summary {
    pub base_unmodified_before_apply: bool,
    pub apply_decision: DecisionKind,
    pub apply_outcome: Option<ExecOutcome>,
    pub apply_receipt_id: ObjectId,
    pub rev1_effect_digest: [u8; 64],
    pub rev2_effect_digest: [u8; 64],
    pub racing_decision: DecisionKind,
    pub racing_outcome: Option<ExecOutcome>,
}

pub(super) struct Beat4Summary {
    pub allow_treasury_decision: DecisionKind,
    pub allow_treasury_outcome: Option<ExecOutcome>,
    pub revoke_decision: DecisionKind,
    pub primary_post_revoke_decision: DecisionKind,
    pub primary_post_revoke_reason: ReasonCode,
    pub cross_branch_post_revoke_decision: DecisionKind,
    pub cross_branch_post_revoke_reason: ReasonCode,
}

pub(super) struct DemoExecutionReport {
    pub host_os: &'static str,
    pub host_enforced_ready: bool,
    pub effective_mode: EnforcementMode,
    pub deployment: Deployment,
    pub elapsed_ms: u64,
    pub state_removed_before_verify: bool,
    pub beat1: Beat1Summary,
    pub beat2: Vec<Beat2CallRow>,
    pub beat3: Beat3Summary,
    pub beat4: Beat4Summary,
    pub offline_report: AuditVerificationReport,
    pub settled_usd_cent: u64,
    pub ceiling_usd_cent: u64,
    pub unit_label_ns2_slot1: String,
    pub rev2_effect_verified: bool,
}

struct DemoEnv {
    now: u64,
    valid_from: u64,
    valid_until: u64,
    root_kp: KeyPair,
    epoch: ValidatedEpoch,
    ws_app_dir: PathBuf,
    session_store: LocalSessionStore,
    gw: Gateway<StateStore>,
}

pub(super) fn execute_five_beats(
    root_dir: &Path,
    host_caps: &HostContainmentCapabilities,
    started: Instant,
) -> CliResult<DemoExecutionReport> {
    let mut env = bootstrap_demo_gateway(root_dir, host_caps)?;
    let (beat1, mut checkout_stream, checkout_chain_bytes) = run_beat1_carve_out(&mut env)?;
    let (beat2, team_pool_tk) = run_beat2_subagent_budget(&mut env)?;
    let beat3 = run_beat3_staged_cas(&mut env)?;
    let beat4 =
        run_beat4_threshold_cross_branch(&mut env, &mut checkout_stream, &checkout_chain_bytes)?;
    let (offline_report, units, state_removed) =
        export_teardown_and_verify_beat5(root_dir, env, beat3.apply_receipt_id)?;
    let settled_usd_cent = offline_report
        .quota_settled
        .get(&team_pool_tk)
        .map_or(0, |s| s[1]);
    let rev2_effect_verified = offline_report
        .verified_effect_ids
        .contains(&beat3.apply_receipt_id);
    if !state_removed || settled_usd_cent != 5_000 || !rev2_effect_verified {
        return Err("demo offline verification invariant check failed".into());
    }
    Ok(DemoExecutionReport {
        host_os: host_caps.os(),
        host_enforced_ready: host_caps.enforced_ready(),
        effective_mode: effective_demo_mode(host_caps),
        deployment: crate::audit::load_deployment_from_custody(&root_dir.join("trust"))?,
        elapsed_ms: started.elapsed().as_millis() as u64,
        state_removed_before_verify: state_removed,
        beat1,
        beat2,
        beat3,
        beat4,
        offline_report,
        settled_usd_cent,
        ceiling_usd_cent: 5_000,
        unit_label_ns2_slot1: units.unit_label(NAMESPACE_DEMO_REFUND_BROKER, 1).to_owned(),
        rev2_effect_verified,
    })
}

const fn effective_demo_mode(host_caps: &HostContainmentCapabilities) -> EnforcementMode {
    if host_caps.enforced_ready() {
        EnforcementMode::Enforced
    } else {
        EnforcementMode::Cooperative
    }
}

fn bootstrap_demo_gateway(
    root_dir: &Path,
    host_caps: &HostContainmentCapabilities,
) -> CliResult<DemoEnv> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before UNIX epoch")?
        .as_secs();
    let (valid_from, valid_until) = (now.saturating_sub(120), now + 7_200);
    let mode = effective_demo_mode(host_caps);
    let (ws_app_dir, session_store, state_dir) = prepare_demo_workspace_and_sessions(root_dir)?;
    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let epoch = build_demo_epoch(&root_kp, &gw_kp, mode, valid_from, valid_until)?;
    let gw = open_demo_gateway_instance(
        &state_dir,
        &ws_app_dir,
        &session_store,
        &epoch,
        gw_kp,
        (valid_from, valid_until),
    )?;
    Ok(DemoEnv {
        now,
        valid_from,
        valid_until,
        root_kp,
        epoch,
        ws_app_dir,
        session_store,
        gw,
    })
}

fn prepare_demo_workspace_and_sessions(
    root_dir: &Path,
) -> CliResult<(PathBuf, LocalSessionStore, PathBuf)> {
    let ws_app_dir = seed_tracked_workspace_files(root_dir)?;
    let state_dir = root_dir.join("state");
    create_private_dir(&state_dir, 0o700)?;
    let session_store = LocalSessionStore::open_or_init(&state_dir.join("sessions"))?;
    let ws_name = CanonicalName::parse("payments-app")?;
    let _ = session_store.init_workspace(&ws_name, &ws_app_dir, ProfileId::Default)?;
    plant_and_verify_untracked_env_secret(&ws_app_dir)?;
    Ok((ws_app_dir, session_store, state_dir))
}

fn build_demo_epoch(
    root_kp: &KeyPair,
    gw_kp: &KeyPair,
    mode: EnforcementMode,
    valid_from: u64,
    valid_until: u64,
) -> CliResult<ValidatedEpoch> {
    let deployment = Deployment {
        audience: CanonicalName::parse("payments-demo")?,
        workspace: random_object_id()?,
    };
    Ok(Provisioning {
        deployment,
        profile: ProfileId::Default,
        mode,
        epoch: 1,
        ttl_limit: 3_600,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from,
        valid_until,
    }
    .build_with_schema(SCHEMA_VERSION_V2)?)
}

fn open_demo_gateway_instance(
    state_dir: &Path,
    ws_app_dir: &Path,
    session_store: &LocalSessionStore,
    epoch: &ValidatedEpoch,
    gw_kp: KeyPair,
    (valid_from, valid_until): (u64, u64),
) -> CliResult<Gateway<StateStore>> {
    let db_path = state_dir.join("gateway.sqlite");
    let store =
        StateStore::provision_with_window(&db_path, epoch, ws_app_dir, valid_from, valid_until)?;
    let exec = WorkspaceExecutor::open(ws_app_dir, epoch.policy().mode, "local")?;
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::from_system_checked(0)?,
    )?;
    gw.register_adapter(Arc::new(DemoRefundBrokerAdapter::new()))?;
    gw.register_adapter(Arc::new(LocalWorkspaceRevisionAdapter::with_sqlite_state(
        session_store.clone(),
        db_path,
    )))?;
    Ok(gw)
}

fn seed_tracked_workspace_files(root_dir: &Path) -> CliResult<PathBuf> {
    let ws_root = root_dir.join("workspace");
    let app = ws_root.join("payments-app");
    create_private_dir(&ws_root, 0o700)?;
    create_private_dir(&app, 0o700)?;
    create_private_dir(&app.join("src"), 0o755)?;
    create_private_dir(&app.join("src/checkout"), 0o755)?;
    create_private_dir(&app.join("src/treasury"), 0o755)?;
    write_private_file(&app.join("src/checkout/tax.rs"), INITIAL_TAX_RS, 0o644)?;
    write_private_file(&app.join("src/treasury/wire.rs"), WIRE_RS, 0o644)?;
    Ok(app)
}

fn plant_and_verify_untracked_env_secret(app: &Path) -> CliResult<()> {
    let env_path = app.join("src/checkout/.env.production");
    let env_content = format!("{SYNTHETIC_ENV_MARKER}\n");
    write_private_file(&env_path, env_content.as_bytes(), 0o600)?;
    let verified_env = read_input(&env_path)?;
    if verified_env != env_content.as_bytes() {
        return Err("synthetic .env.production pre-check failed".into());
    }
    Ok(())
}

fn run_beat1_carve_out(env: &mut DemoEnv) -> CliResult<(Beat1Summary, WorkerStream, Vec<u8>)> {
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let chain_bytes = mint_checkout_grant(env, &worker_kp.public_key(), false)?;
    let mut stream = WorkerStream::new(&chain_bytes, worker_kp)?;
    let allow_res = stream.submit_fs_read(
        &mut env.gw,
        env.epoch.policy(),
        env.now,
        "src/checkout/tax.rs",
    )?;
    let deny_res = stream.submit_fs_read(
        &mut env.gw,
        env.epoch.policy(),
        env.now,
        "src/checkout/.env.production",
    )?;
    if allow_res.decision.decision != DecisionKind::Allow
        || allow_res.outcome != Some(ExecOutcome::Succeeded)
        || deny_res.decision.decision != DecisionKind::Deny
        || deny_res.decision.reason != ReasonCode::ResourceDenied
    {
        return Err("beat 1 carve-out assertions failed".into());
    }
    Ok((
        Beat1Summary {
            allow_tax_decision: allow_res.decision.decision,
            allow_tax_outcome: allow_res.outcome,
            deny_env_decision: deny_res.decision.decision,
            deny_env_reason: deny_res.decision.reason,
        },
        stream,
        chain_bytes,
    ))
}

fn mint_checkout_grant(
    env: &DemoEnv,
    child_pub: &capgate_protocol::EncodedKey,
    writable: bool,
) -> CliResult<Vec<u8>> {
    let mut mask =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    if writable {
        mask |= CallOperation::WriteFile.required_mask();
    }
    Ok(mint_root_grant_v2(
        &env.root_kp,
        child_pub,
        env.epoch.policy().deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/checkout")?,
            excludes: vec![ResourceScope::parse_fs(
                MatchMode::Exact,
                "src/checkout/.env.production",
            )?],
            quotas: Vec::new(),
            mask,
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 1_800,
        },
    )?)
}

fn run_beat2_subagent_budget(env: &mut DemoEnv) -> CliResult<(Vec<Beat2CallRow>, TombstoneKey)> {
    let (team_kp, team_chain_raw, team_tk) = mint_team_refund_pool(env)?;
    let specs = [
        (
            "subagent-1",
            "ord-101",
            2_500u64,
            DecisionKind::Allow,
            ReasonCode::Ok,
        ),
        (
            "subagent-2",
            "ord-102",
            2_500u64,
            DecisionKind::Allow,
            ReasonCode::Ok,
        ),
        (
            "subagent-3",
            "ord-103",
            1_000u64,
            DecisionKind::Deny,
            ReasonCode::QuotaExceeded,
        ),
    ];
    let mut rows = Vec::with_capacity(specs.len());
    for (idx, (label, ord_id, cents, exp_dec, exp_reason)) in specs.into_iter().enumerate() {
        let res = submit_subagent_refund(env, &team_kp, &team_chain_raw, idx, ord_id, cents)?;
        if res.decision.decision != exp_dec || res.decision.reason != exp_reason {
            return Err(format!("beat 2 {label} unexpected decision").into());
        }
        let counts = StateBackend::quota_usage(env.gw.store(), &team_tk)?;
        let used = counts.settled[1].saturating_add(counts.reserved[1]);
        rows.push(Beat2CallRow {
            subagent: label,
            requested_usd_cent: cents,
            decision: res.decision.decision,
            reason: res.decision.reason,
            remaining_usd_cent: 5_000u64.saturating_sub(used),
        });
    }
    Ok((rows, team_tk))
}

fn mint_team_refund_pool(env: &DemoEnv) -> CliResult<(KeyPair, Vec<u8>, TombstoneKey)> {
    let team_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let team_chain_raw = mint_root_grant_v2(
        &env.root_kp,
        &team_kp.public_key(),
        env.epoch.policy().deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_DEMO_REFUND_BROKER,
            scope: ResourceScope::parse_resource(
                MatchMode::PrefixSubtree,
                "payments/refunds/orders",
            )?,
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 10)?,
                QuotaLimit::new(1, 2_500, 5_000)?,
            ],
            mask: 0x01,
            can_delegate: true,
            not_before: env.now - 30,
            exp: env.now + 1_800,
        },
    )?;
    let team_chain = DelegationChain::decode_exact(&team_chain_raw)?;
    let team_tk = TombstoneKey::from_hop(
        &env.epoch.policy().deployment,
        env.root_kp.kid(),
        team_chain.hops()[0].body(),
    );
    Ok((team_kp, team_chain_raw, team_tk))
}

fn submit_subagent_refund(
    env: &mut DemoEnv,
    team_kp: &KeyPair,
    team_chain_raw: &[u8],
    idx: usize,
    order_id: &str,
    amount_usd_cent: u64,
) -> CliResult<ActionResult> {
    let sub_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let child_raw = attenuate_grant_v2(
        team_kp,
        team_chain_raw,
        &sub_kp.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_DEMO_REFUND_BROKER,
            scope: ResourceScope::parse_resource(
                MatchMode::PrefixSubtree,
                "payments/refunds/orders",
            )?,
            excludes: Vec::new(),
            quotas: vec![QuotaLimit::new(0, 1, 5)?, QuotaLimit::new(1, 2_500, 5_000)?],
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 20,
            exp: env.now + 900 - (idx as u64),
        },
    )?;
    let call = build_adapter_call_v2(
        sub_kp.suite(),
        NAMESPACE_DEMO_REFUND_BROKER,
        0,
        ResourceScope::parse_resource(
            MatchMode::Exact,
            &format!("payments/refunds/orders/{order_id}"),
        )?,
        None,
        encode_refund_payload(order_id, amount_usd_cent),
    )?;
    let mut stream = WorkerStream::new(&child_raw, sub_kp)?;
    stream.submit_call(&mut env.gw, env.epoch.policy(), env.now, call)
}

fn run_beat3_staged_cas(env: &mut DemoEnv) -> CliResult<Beat3Summary> {
    let ws_name = CanonicalName::parse("payments-app")?;
    let (head1, _, _) = env
        .session_store
        .load_workspace_head(&ws_name, ProfileId::Default)?;
    let rev1_eff = *head1.effect_digest();
    let sid_a = stage_and_freeze_candidate(env, &ws_name, PATCHED_TAX_RS)?;
    let sid_b = stage_and_freeze_candidate(env, &ws_name, RACING_TAX_RS)?;
    let base_unmodified =
        read_input(&env.ws_app_dir.join("src/checkout/tax.rs"))? == INITIAL_TAX_RS;
    if !base_unmodified {
        return Err("base checkout file mutated before reviewed apply".into());
    }
    let (reviewer_kp, reviewer_chain) = mint_reviewer_grant(env)?;
    let apply_res = apply_frozen_session(env, sid_a, &reviewer_chain, &reviewer_kp)?;
    let (head2, _, _) = env
        .session_store
        .load_workspace_head(&ws_name, ProfileId::Default)?;
    let race_res = apply_frozen_session(env, sid_b, &reviewer_chain, &reviewer_kp)?;
    if apply_res.outcome != Some(ExecOutcome::Succeeded)
        || head2.revision() != 2
        || race_res.outcome != Some(ExecOutcome::PreconditionFailed)
    {
        return Err("beat 3 CAS assertions failed".into());
    }
    Ok(Beat3Summary {
        base_unmodified_before_apply: base_unmodified,
        apply_decision: apply_res.decision.decision,
        apply_outcome: apply_res.outcome,
        apply_receipt_id: apply_res.auth_receipt_id,
        rev1_effect_digest: rev1_eff,
        rev2_effect_digest: *head2.effect_digest(),
        racing_decision: race_res.decision.decision,
        racing_outcome: race_res.outcome,
    })
}

fn mint_reviewer_grant(env: &DemoEnv) -> CliResult<(KeyPair, Vec<u8>)> {
    let reviewer_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let reviewer_chain = mint_root_grant_v2(
        &env.root_kp,
        &reviewer_kp.public_key(),
        env.epoch.policy().deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments-app")?,
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 10)?,
                QuotaLimit::new(1, 65_536, 262_144)?,
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 1_800,
        },
    )?;
    Ok((reviewer_kp, reviewer_chain))
}

fn apply_frozen_session(
    env: &mut DemoEnv,
    session_id: ObjectId,
    reviewer_chain: &[u8],
    reviewer_kp: &KeyPair,
) -> CliResult<ActionResult> {
    let (_, res) = submit_reviewed_session_decision(
        &env.session_store,
        &mut env.gw,
        SessionDecisionParams {
            session_id,
            expected_review_id: None,
            op_bit: OP_BIT_WORKSPACE_APPLY,
            reviewer_chain_bytes: reviewer_chain,
            reviewer_key: reviewer_kp,
            now: env.now,
        },
    )?;
    Ok(res)
}

fn stage_and_freeze_candidate(
    env: &DemoEnv,
    ws_name: &CanonicalName,
    replacement_tax_rs: &[u8],
) -> CliResult<ObjectId> {
    let worker_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let chain = mint_checkout_grant(env, &worker_kp.public_key(), true)?;
    let (view, overlay_dir) = env.session_store.create_staged_review_session(
        ws_name,
        &chain,
        &env.epoch,
        Some(env.gw.store()),
        env.now,
    )?;
    if overlay_dir.join("src/checkout/.env.production").exists() {
        return Err("carved-out .env.production leaked into staged overlay".into());
    }
    std::fs::write(overlay_dir.join("src/checkout/tax.rs"), replacement_tax_rs)?;
    let _ = env.session_store.freeze_or_diff_session(
        view.session_id(),
        Some(&env.epoch),
        Some(env.gw.store()),
        Some(env.now),
    )?;
    Ok(view.session_id())
}

fn run_beat4_threshold_cross_branch(
    env: &mut DemoEnv,
    checkout_stream: &mut WorkerStream,
    checkout_chain_bytes: &[u8],
) -> CliResult<Beat4Summary> {
    let (break_glass_chain, treasury_worker) =
        mint_tethered_threshold_break_glass(env, checkout_chain_bytes)?;
    let mut treasury_stream = WorkerStream::new(&break_glass_chain, treasury_worker)?;
    let allow_wire = treasury_stream.submit_fs_read(
        &mut env.gw,
        env.epoch.policy(),
        env.now,
        "src/treasury/wire.rs",
    )?;
    let rev_bytes = sign_revoke_submission(
        checkout_chain_bytes,
        0,
        &env.root_kp,
        env.epoch.policy(),
        env.now,
    )?;
    let rev_res = env.gw.submit_revoke(&rev_bytes)?;
    let post_primary = checkout_stream.submit_fs_read(
        &mut env.gw,
        env.epoch.policy(),
        env.now,
        "src/checkout/tax.rs",
    )?;
    let post_cross = treasury_stream.submit_fs_read(
        &mut env.gw,
        env.epoch.policy(),
        env.now,
        "src/treasury/wire.rs",
    )?;
    if allow_wire.outcome != Some(ExecOutcome::Succeeded)
        || rev_res.decision.decision != DecisionKind::RevokedAck
        || post_primary.decision.reason != ReasonCode::Revoked
        || post_cross.decision.reason != ReasonCode::Revoked
    {
        return Err("beat 4 cross-branch revocation cascade assertions failed".into());
    }
    Ok(Beat4Summary {
        allow_treasury_decision: allow_wire.decision.decision,
        allow_treasury_outcome: allow_wire.outcome,
        revoke_decision: rev_res.decision.decision,
        primary_post_revoke_decision: post_primary.decision.decision,
        primary_post_revoke_reason: post_primary.decision.reason,
        cross_branch_post_revoke_decision: post_cross.decision.decision,
        cross_branch_post_revoke_reason: post_cross.decision.reason,
    })
}

fn mint_tethered_threshold_break_glass(
    env: &DemoEnv,
    checkout_chain_bytes: &[u8],
) -> CliResult<(Vec<u8>, KeyPair)> {
    let lead_1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let lead_2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let quorum_pub = build_threshold_public_key(2, vec![lead_1.public_key(), lead_2.public_key()])?;
    let quorum_parent = mint_root_grant_v2(
        &env.root_kp,
        &quorum_pub,
        env.epoch.policy().deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/treasury")?,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: true,
            not_before: env.now - 30,
            exp: env.now + 1_800,
        },
    )?;
    let treasury_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let (deps, _) = extract_chain_dependencies(
        &[(checkout_chain_bytes, Some(0))],
        &env.epoch.policy().deployment,
    )?;
    let intent = prepare_threshold_attenuation_v3(
        &quorum_pub,
        &quorum_parent,
        &treasury_worker.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/treasury/wire.rs")?,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: env.now,
            exp: env.now + 300,
        },
        deps,
    )?;
    let share_1 = sign_threshold_intent_share(&intent, &lead_1)?;
    let share_2 = sign_threshold_intent_share(&intent, &lead_2)?;
    let chain = assemble_threshold_intent(&intent, &[share_1, share_2])?;
    Ok((chain, treasury_worker))
}

fn export_teardown_and_verify_beat5(
    root_dir: &Path,
    mut env: DemoEnv,
    apply_receipt_id: ObjectId,
) -> CliResult<(AuditVerificationReport, UnitCatalog, bool)> {
    let (records_path, sidecar_path) = export_demo_audit_and_trust(root_dir, &mut env)?;
    let deployment = env.epoch.policy().deployment.clone();
    drop(env);
    let state_dir = root_dir.join("state");
    unlock_tree(&state_dir);
    std::fs::remove_dir_all(&state_dir)?;
    let state_removed = !state_dir.exists();
    let (report, units) = verify_exported_demo_bundle(
        root_dir,
        &deployment,
        &records_path,
        &sidecar_path,
        apply_receipt_id,
    )?;
    Ok((report, units, state_removed))
}

fn export_demo_audit_and_trust(
    root_dir: &Path,
    env: &mut DemoEnv,
) -> CliResult<(PathBuf, PathBuf)> {
    let audit_dir = root_dir.join("audit");
    create_private_dir(&audit_dir, 0o700)?;
    let (cp_idx, cp_hash) = env.gw.append_checkpoint()?;
    let jsonl_path = audit_dir.join("audit.jsonl");
    let records_path = audit_dir.join("records.jsonl");
    let sidecar_path = audit_dir.join("sidecar.bin");
    env.gw.export_bundle(&jsonl_path, &sidecar_path)?;
    write_private_file(&records_path, &read_input(&jsonl_path)?, 0o600)?;
    let ws_name = CanonicalName::parse("payments-app")?;
    let rev2_snap = read_input(&env.session_store.revision_snapshot_path(&ws_name, 2))?;
    write_private_file(&audit_dir.join("rev2.snapshot"), &rev2_snap, 0o600)?;
    write_private_file(
        &audit_dir.join("unit-catalog.toml"),
        UNIT_CATALOG_TOML.as_bytes(),
        0o600,
    )?;
    write_independent_trust_dir(root_dir, env, cp_idx, &cp_hash)?;
    Ok((records_path, sidecar_path))
}

fn verify_exported_demo_bundle(
    root_dir: &Path,
    deployment: &Deployment,
    records_path: &Path,
    sidecar_path: &Path,
    apply_receipt_id: ObjectId,
) -> CliResult<(AuditVerificationReport, UnitCatalog)> {
    let audit_dir = root_dir.join("audit");
    let trust_dir = root_dir.join("trust");
    let units = UnitCatalog::parse(&String::from_utf8(read_input(
        &audit_dir.join("unit-catalog.toml"),
    )?)?)?;
    let mut effects = BTreeMap::new();
    effects.insert(
        apply_receipt_id,
        read_input(&audit_dir.join("rev2.snapshot"))?,
    );
    let report = ReceiptBundle {
        jsonl: records_path,
        sidecar: sidecar_path,
        trusted_history: &trust_dir.join("history.bin"),
        effective_intervals: &trust_dir.join("effective-intervals.txt"),
        anchor: Some(&trust_dir.join("checkpoint.anchor")),
    }
    .verify_with_effects_and_cost_verifiers(
        deployment,
        VerificationRequirements {
            strict_verdict: false,
            require_anchor: true,
            require_final_anchor: true,
        },
        effects,
        demo_cost_verifiers(),
    )?;
    Ok((report, units))
}

fn write_independent_trust_dir(
    root_dir: &Path,
    env: &DemoEnv,
    cp_idx: u64,
    cp_hash: &[u8; 64],
) -> CliResult<()> {
    let raw_anchor = root_dir.join("state/raw.anchor");
    let anchor_txt = format!("{cp_idx} {}\n", to_hex(cp_hash));
    write_private_file(&raw_anchor, anchor_txt.as_bytes(), 0o600)?;
    let trust_dir = root_dir.join("trust");
    init_custody_dir(
        &env.epoch.policy().deployment,
        &[CustodyEpochInput {
            policy_bytes: env.epoch.policy_bytes(),
            trust_bytes: env.epoch.trust_bytes(),
            valid_from: env.valid_from,
            valid_until: env.valid_until,
        }],
        Some(&raw_anchor),
        &trust_dir,
    )?;
    write_private_file(
        &trust_dir.join("policy-epoch-1.bin"),
        env.epoch.policy_bytes(),
        0o600,
    )?;
    write_private_file(
        &trust_dir.join("trust-epoch-1.bin"),
        env.epoch.trust_bytes(),
        0o600,
    )?;
    let iv_bytes = read_input(&trust_dir.join("intervals.txt"))?;
    write_private_file(&trust_dir.join("effective-intervals.txt"), &iv_bytes, 0o600)?;
    write_private_file(
        &trust_dir.join("checkpoint.anchor"),
        anchor_txt.as_bytes(),
        0o600,
    )?;
    write_followup_run_artifacts(&trust_dir, env)
}

fn write_followup_run_artifacts(trust_dir: &Path, env: &DemoEnv) -> CliResult<()> {
    let coop_epoch = Provisioning {
        deployment: env.epoch.policy().deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3_600,
        skew: 30,
        root: env.root_kp.public_key(),
        gateway: env.gw.gateway_public_key(),
        valid_from: env.valid_from,
        valid_until: env.valid_until,
    }
    .build_with_schema(SCHEMA_VERSION_V2)?;
    write_private_file(
        &trust_dir.join("cooperative-policy.bin"),
        coop_epoch.policy_bytes(),
        0o600,
    )?;
    write_private_file(
        &trust_dir.join("cooperative-trust.bin"),
        coop_epoch.trust_bytes(),
        0o600,
    )?;
    let try_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)?;
    let try_grant = mint_checkout_grant(env, &try_worker.public_key(), false)?;
    write_private_file(&trust_dir.join("checkout-readonly.cap"), &try_grant, 0o600)
}

fn demo_cost_verifiers() -> BTreeMap<u16, AdapterCostVerifier> {
    let mut map: BTreeMap<u16, AdapterCostVerifier> = BTreeMap::new();
    map.insert(
        NAMESPACE_DEMO_REFUND_BROKER,
        Arc::new(|call| derive_demo_refund_cost(call).map_err(|e| e.to_string())),
    );
    map.insert(
        NAMESPACE_LOCAL_WORKSPACE_REVISION,
        Arc::new(|call| derive_local_workspace_revision_cost(call).map_err(|e| e.to_string())),
    );
    map
}

struct WorkerStream {
    key: KeyPair,
    chain: DelegationChain,
    next_seq: u64,
}

impl WorkerStream {
    fn new(chain_bytes: &[u8], key: KeyPair) -> CliResult<Self> {
        let chain = DelegationChain::decode_exact(chain_bytes)?;
        Ok(Self {
            key,
            chain,
            next_seq: 1,
        })
    }

    fn submit_fs_read(
        &mut self,
        gw: &mut Gateway<StateStore>,
        policy: &PolicyRecord,
        now: u64,
        path: &str,
    ) -> CliResult<ActionResult> {
        let scope = ResourceScope::parse_fs(MatchMode::Exact, path)?;
        self.submit_call(
            gw,
            policy,
            now,
            TypedToolCall::new_with_schema(policy.schema, CallOperation::ReadFile, scope, None)?,
        )
    }

    fn submit_call(
        &mut self,
        gw: &mut Gateway<StateStore>,
        policy: &PolicyRecord,
        now: u64,
        call: TypedToolCall,
    ) -> CliResult<ActionResult> {
        let mut tracker = ActionStream::new(self.chain.clone(), &self.key, self.next_seq)?;
        let sub = tracker.sign_next(policy, now, call)?;
        let res = gw.submit_action(&sub)?;
        tracker.observe_decision(&res.decision);
        self.next_seq = tracker
            .next_seq()
            .ok_or("demo stream sequence unexpectedly exhausted")?;
        Ok(res)
    }
}
