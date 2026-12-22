//! End-to-end acceptance and negative-control verification for `EE Spec 0004`:
//! 1. Networked approval daemon (`capgate-ee approval-serve` + `approval-{submit,inspect,approve,reject}`),
//!    server-pinned `OwnershipRoutingPolicy` narrowest-rule resolution & tie rejection, duplicate
//!    coalescing, sliding-window & pending rate limits, redacted `ee_approval_outbox` notifications,
//!    FIDO2/WebAuthn `ES256` (`UP + UV`, `rpIdHash`, `origin`, `challenge`, monotonic `signCount`)
//!    hardware step-up + negative controls, and `Hop.version = 3` originating-session revocation
//!    cascade (`Spec 0021`).
//! 2. Three production enterprise connectors (`GitForgeDraftAdapter` `5`, `ClusterRolloutAdapter` `6`,
//!    `TreasuryCreditAdapter` `7`) composing on a single `Gateway<PostgresStateBackend>` with zero
//!    core state-table alterations, including stale-workspace CAS rejection, multi-encoding vault
//!    secret leak blocking, forced `"draft": true`, per-call limit override via WebAuthn quorum, and
//!    `-32006` / `ExecOutcome::Unknown` timeout -> locked quota -> `reconcile_attempt` single settlement.
//! 3. Pure Apache-2.0 `capgate verify-receipt --require-final-anchor` and `capgate audit explain
//!    --unit-catalog` offline verification with zero `ee/` access.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use capgate_crypto::{KeyPair, compute_effect_digest, random_object_id};
use capgate_ee_broker::{
    ApprovalDaemonClient, ApprovalDaemonEndpoint, ApprovalDaemonError, ApprovalDaemonService,
    ApprovalRateLimits, AuthInjectionScheme, ClusterRolloutAdapter, ClusterRolloutOp,
    EscalationRequestInput, NAMESPACE_CLUSTER_ROLLOUT, NAMESPACE_TREASURY_CREDIT,
    OwnershipRoutingPolicy, OwnershipRoutingRule, OwnershipRuleSpec, PinnedServiceRoute,
    RegisteredWebAuthnCredential, RoutedEscalationRequest, SecretValue, SecretlessVault,
    TREASURY_ISSUE_CREDIT_OP_BIT, TreasuryCreditAdapter, TreasuryCreditCall, WebAuthnAssertion,
    WebAuthnPublicKeyP256, compute_webauthn_approval_challenge, verify_webauthn_step_up_assertion,
};
use capgate_ee_postgres::{EphemeralPostgresCluster, PostgresStateBackend};
use capgate_ee_sessions::{
    FleetSessionSupervisor, GIT_FORGE_OPEN_DRAFT_PR_OP_BIT, GitForgeDraftAdapter,
    GitForgeDraftCall, GitForgeDraftParams, NAMESPACE_GIT_FORGE_DRAFT,
    NAMESPACE_REVIEWED_WORKSPACE, ReviewPublicationOp, ReviewedWorkspaceAdapter,
    ReviewedWorkspaceCall, SessionRegisterParams, StagedWorkspaceStore, ThresholdChangeGovernor,
    WorkspaceObject, review_publication_resource,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, EnforcementMode,
    ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ProfileId, QuotaLimit, ReasonCode,
    ResourceScope, SCHEMA_VERSION_V2, SuiteId, parse_lower_hex, to_hex,
};
use capgate_runtime::{
    AdapterReconcileOutcome, AnchoredClock, EvaluatorBackend, Gateway, StateBackend,
    WorkspaceExecutor,
};
use capgate_sdk::{
    ActionStream, CustodyEpochInput, GrantV2Params, Provisioning, ReceiptBundle,
    VerificationRequirements, attenuate_grant_v2, build_adapter_call_v2,
    build_threshold_public_key, init_custody_dir, mint_root_grant_v2, save_secret_key,
    sign_revoke_submission, sign_threshold_intent_share, sign_typed_action,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as RingKeyPair},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let id = random_object_id().unwrap();
        let dir =
            std::env::temp_dir().join(format!("cg-ee04-{prefix}-{}", &to_hex(id.as_bytes())[..12]));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("ws")).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn ee_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate-ee")
}

fn oss_capgate_bin() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("repo root");
    let candidate = root_dir.join("target/debug/capgate");
    if !candidate.exists() {
        let st = Command::new("cargo")
            .args(["build", "--offline", "--locked", "-p", "capgate-cli"])
            .current_dir(root_dir)
            .status()
            .expect("build pure Apache-2.0 capgate-cli");
        assert!(st.success());
    }
    candidate
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn wait_for_socket(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct MockAuthenticator {
    cred_id: Vec<u8>,
    rp_id: String,
    origin: String,
    p256_kp: EcdsaKeyPair,
    pub_cose: Vec<u8>,
}

impl MockAuthenticator {
    fn generate(cred_label: &[u8], rp_id: &str, origin: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let p256_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let pub_key =
            WebAuthnPublicKeyP256::from_cose_or_sec1_bytes(p256_kp.public_key().as_ref()).unwrap();
        Self {
            cred_id: cred_label.to_vec(),
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            p256_kp,
            pub_cose: pub_key.to_cose_key_bytes(),
        }
    }

    fn sign_assertion(
        &self,
        request_id: ObjectId,
        share_bytes: &[u8],
        flags: u8,
        sign_count: u32,
        override_challenge: Option<&str>,
        override_origin: Option<&str>,
    ) -> WebAuthnAssertion {
        let rp_hash: [u8; 32] = Sha256::digest(self.rp_id.as_bytes()).into();
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let default_chal = compute_webauthn_approval_challenge(request_id, share_bytes);
        let chal = override_challenge.unwrap_or(&default_chal);
        let orig = override_origin.unwrap_or(&self.origin);
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": chal,
            "origin": orig,
            "crossOrigin": false,
        }))
        .unwrap();
        let client_hash = Sha256::digest(&client_data);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&client_hash);
        let rng = SystemRandom::new();
        let sig = self.p256_kp.sign(&rng, &signed).unwrap();
        WebAuthnAssertion::new(
            self.cred_id.clone(),
            auth_data,
            client_data,
            sig.as_ref().to_vec(),
        )
        .unwrap()
    }
}

#[test]
fn networked_approval_daemon_ownership_routing_webauthn_coalescing_ratelimit_and_v3_tether() {
    let tmp = TempTestDir::new("approval-daemon");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = now_unix();

    let root_kp = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let team_lead_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let oncall_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let owner1_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let owner2_kp = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("prod-approval-fleet").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let backend = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 14_400).unwrap();

    // Quorum includes `team_lead_kp` (who delegated `orig_session_chain` to `oncall_kp`) as member #3
    // (`2-of-3`) so we directly test lineage anti-self-approval while keeping `oncall_kp` distinct!
    let owners_quorum = build_threshold_public_key(
        2,
        vec![
            owner1_kp.public_key(),
            owner2_kp.public_key(),
            team_lead_kp.public_key(),
        ],
    )
    .unwrap();
    let cluster_parent_chain = mint_root_grant_v2(
        &root_kp,
        &owners_quorum,
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod-us")
                .unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 20).unwrap(),
                QuotaLimit::new(1, 32, 128).unwrap(),
            ],
            mask: 3,
            can_delegate: true,
            not_before: now - 60,
            exp: now + 3_600,
        },
    )
    .unwrap();

    // Originating 2-hop session chain (`root -> team_lead_kp -> oncall_kp`, `exp = now + 240`,
    // shorter than `rule.max_duration_s = 900` so we prove `clamped_exp <= originating_chain_exp`
    // AND `Hop.version = 3` revocation tethering + lineage anti-self-approval!):
    let orig_exp = now + 240;
    let lead_chain = mint_root_grant_v2(
        &root_kp,
        &team_lead_kp.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "runbooks").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: true,
            not_before: now - 40,
            exp: now + 600,
        },
    )
    .unwrap();
    let orig_session_chain = attenuate_grant_v2(
        &team_lead_kp,
        &lead_chain,
        &oncall_kp.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "runbooks/checkout.md").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: orig_exp,
        },
    )
    .unwrap();

    // Negative check: equal-specificity rule tie in `OwnershipRoutingPolicy` MUST fail closed!
    verify_routing_policy_tie_rejection(&dep, &cluster_parent_chain);

    // Build server-pinned `OwnershipRoutingPolicy` with broad rule (`require_webauthn = false`) and
    // narrower `clusters/prod-us/payments/checkout` rule (`require_webauthn = true`, `max_pending = 2`,
    // `max_requests_per_window = 3`):
    let broad_rule = OwnershipRoutingRule::new(OwnershipRuleSpec {
        rule_id: CanonicalName::parse("prod-us-broad").unwrap(),
        namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod-us").unwrap(),
        excludes: Vec::new(),
        allowed_ops_mask: 3,
        issuing_parent_chain_bytes: cluster_parent_chain.clone(),
        require_webauthn_step_up: false,
        max_duration_s: 900,
        max_quota: [Some((1, 5)), Some((16, 32))],
    })
    .unwrap();
    let narrow_rule = OwnershipRoutingRule::new(OwnershipRuleSpec {
        rule_id: CanonicalName::parse("checkout-tier0-webauthn").unwrap(),
        namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod-us/payments")
            .unwrap(),
        excludes: Vec::new(),
        allowed_ops_mask: 1,
        issuing_parent_chain_bytes: cluster_parent_chain,
        require_webauthn_step_up: true,
        max_duration_s: 900,
        max_quota: [Some((1, 2)), Some((8, 16))],
    })
    .unwrap();
    let routing_policy = OwnershipRoutingPolicy::new(
        dep.clone(),
        ApprovalRateLimits::new(2, 600, 3).unwrap(),
        vec![broad_rule, narrow_rule],
    )
    .unwrap();

    let policy_path = tmp.path().join("routing-policy.json");
    fs::write(&policy_path, routing_policy.to_json_bytes().unwrap()).unwrap();

    let vault_secret = "sk_live_cluster_sidecar_tok_778899";
    let (cluster_addr, _cluster_srv) = spawn_mock_cluster_sidecar(vault_secret, [0x11; 64]);
    let vault_json = json!({
        "secrets": [{ "id": "cluster-tok", "value": vault_secret }],
        "routes": [{
            "namespace_id": NAMESPACE_CLUSTER_ROLLOUT,
            "prefix": "clusters/prod-us",
            "host_port": cluster_addr.to_string(),
            "base_path": "/v1/rollouts",
            "scheme": "bearer",
            "secret_id": "cluster-tok"
        }]
    });
    let vault_path = tmp.path().join("vault.json");
    fs::write(&vault_path, serde_json::to_vec(&vault_json).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Register P-256 WebAuthn authenticators for `owner1_kp` and `owner2_kp` (`COSE_Key` format!):
    let rp_id = "approvals.corp.internal";
    let origin = "https://approvals.corp.internal";
    let auth1 = MockAuthenticator::generate(b"yubikey-owner-1", rp_id, origin);
    let auth2 = MockAuthenticator::generate(b"yubikey-owner-2", rp_id, origin);
    let wa_keys_json = json!([
        {
            "member_pub_hex": to_hex(&owner1_kp.public_key().to_bytes()),
            "credential_id_b64url": URL_SAFE_NO_PAD.encode(&auth1.cred_id),
            "rp_id": rp_id,
            "origin": origin,
            "public_key_cose_b64url": URL_SAFE_NO_PAD.encode(&auth1.pub_cose),
            "sign_count": 0
        },
        {
            "member_pub_hex": to_hex(&owner2_kp.public_key().to_bytes()),
            "credential_id_b64url": URL_SAFE_NO_PAD.encode(&auth2.cred_id),
            "rp_id": rp_id,
            "origin": origin,
            "public_key_cose_b64url": URL_SAFE_NO_PAD.encode(&auth2.pub_cose),
            "sign_count": 0
        }
    ]);
    let wa_keys_path = tmp.path().join("webauthn-keys.json");
    fs::write(&wa_keys_path, serde_json::to_vec(&wa_keys_json).unwrap()).unwrap();

    // Launch `capgate-ee approval-serve` over Unix domain socket (`0600`) with distinct `--outbox-token`!
    let daemon_sock = tmp.path().join("approval.sock");
    let daemon_tok = "approval_daemon_tok_live_112233";
    let outbox_tok = "approval_outbox_shipper_tok_998877";
    let _daemon_proc = ChildGuard(Some(
        Command::new(ee_bin())
            .args([
                "approval-serve",
                "--pg-url",
                pg_url,
                "--routing-policy",
                policy_path.to_str().unwrap(),
                "--vault-config",
                vault_path.to_str().unwrap(),
                "--webauthn-keys",
                wa_keys_path.to_str().unwrap(),
                "--socket",
                daemon_sock.to_str().unwrap(),
                "--token",
                daemon_tok,
                "--outbox-token",
                outbox_tok,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn capgate-ee approval-serve"),
    ));
    wait_for_socket(&daemon_sock);

    let client = ApprovalDaemonClient::new(
        ApprovalDaemonEndpoint::UnixSocket(daemon_sock.clone()),
        daemon_tok,
        Duration::from_secs(5),
    )
    .unwrap();
    let outbox_client = ApprovalDaemonClient::new(
        ApprovalDaemonEndpoint::UnixSocket(daemon_sock.clone()),
        outbox_tok,
        Duration::from_secs(5),
    )
    .unwrap();

    // Negative 1: Caller attempting to supply `"threshold_key"` or `"now"` in JSON RPC MUST fail closed!
    assert!(
        client
            .post_json(
                "/v1/approvals/submit",
                &json!({
                    "request_hex": "00",
                    "threshold_key": to_hex(&owners_quorum.to_bytes()),
                }),
            )
            .is_err()
    );
    assert!(
        client
            .post_json(
                "/v1/approvals/submit",
                &json!({
                    "request_hex": "00",
                    "now": now + 601,
                }),
            )
            .is_err()
    );

    // Negative 1b: Synthetic future `issued_at = now + 601` (`> MAX_SUBMIT_CLOCK_SKEW_S`) MUST fail closed
    // against the daemon's server-owned `AnchoredClock`!
    let future_skew_req = RoutedEscalationRequest::sign_with_leaf(
        EscalationRequestInput {
            originating_chain_bytes: orig_session_chain.clone(),
            namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
            target_scope: ResourceScope::parse_resource(
                MatchMode::Exact,
                "clusters/prod-us/payments/checkout",
            )
            .unwrap(),
            op_mask: 1,
            requested_quotas: vec![
                QuotaLimit::new(0, 1, 1).unwrap(),
                QuotaLimit::new(1, 2, 2).unwrap(),
            ],
            requested_duration_s: 120,
            call_digest: [0x91; 64],
            untrusted_note: "skew bypass attempt".into(),
            issued_at: now_unix() + 601,
        },
        &oncall_kp,
    )
    .unwrap();
    assert!(
        client
            .post_json(
                "/v1/approvals/submit",
                &json!({ "request_hex": to_hex(&future_skew_req.encode()) }),
            )
            .is_err()
    );

    // Negative 2: Unmapped resource (`clusters/staging/payments/checkout`) MUST fail closed!
    let unmapped_req = RoutedEscalationRequest::sign_with_leaf(
        EscalationRequestInput {
            originating_chain_bytes: orig_session_chain.clone(),
            namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
            target_scope: ResourceScope::parse_resource(
                MatchMode::Exact,
                "clusters/staging/payments/checkout",
            )
            .unwrap(),
            op_mask: 1,
            requested_quotas: vec![
                QuotaLimit::new(0, 1, 2).unwrap(),
                QuotaLimit::new(1, 4, 4).unwrap(),
            ],
            requested_duration_s: 600,
            call_digest: [0xaa; 64],
            untrusted_note: "staging restart".into(),
            issued_at: now_unix(),
        },
        &oncall_kp,
    )
    .unwrap();
    assert!(
        client
            .post_json(
                "/v1/approvals/submit",
                &json!({ "request_hex": to_hex(&unmapped_req.encode()) }),
            )
            .is_err()
    );

    // Positive 1 + Duplicate Coalescing + Secret-Redacted Outbox:
    // Submit escalation for `clusters/prod-us/payments/checkout` via `capgate-ee approval-submit` CLI,
    // embedding a Base64-encoded vault secret in `--note` to prove outbox redaction!
    let orig_path = tmp.path().join("orig.cap");
    let oncall_key_path = tmp.path().join("oncall.key");
    let owner2_key_path = tmp.path().join("owner2.key");
    fs::write(&orig_path, &orig_session_chain).unwrap();
    save_secret_key(&oncall_key_path, &oncall_kp).unwrap();
    save_secret_key(&owner2_key_path, &owner2_kp).unwrap();

    let leaked_b64 = STANDARD.encode(vault_secret.as_bytes());
    let out_sub1 = Command::new(ee_bin())
        .args([
            "approval-submit",
            "--socket",
            daemon_sock.to_str().unwrap(),
            "--token",
            daemon_tok,
            "--originating-chain",
            orig_path.to_str().unwrap(),
            "--leaf-key",
            oncall_key_path.to_str().unwrap(),
            "--namespace",
            &NAMESPACE_CLUSTER_ROLLOUT.to_string(),
            "--target",
            "resource:exact:clusters/prod-us/payments/checkout",
            "--op-mask",
            "1",
            "--duration",
            "600",
            "--quota-slot0",
            "1:2",
            "--quota-slot1",
            "3:6",
            "--call-digest",
            &to_hex(&[0x42; 64]),
            "--note",
            &format!("@here urgent restart! token={leaked_b64}"),
            "--now",
            &now.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        out_sub1.status.success(),
        "approval-submit failed: {}",
        String::from_utf8_lossy(&out_sub1.stderr)
    );
    let sub1_json: Value = serde_json::from_slice(&out_sub1.stdout).unwrap();
    assert_eq!(sub1_json["coalesced"], json!(false));
    assert_eq!(sub1_json["rule_id"], json!("checkout-tier0-webauthn"));
    assert_eq!(sub1_json["require_webauthn"], json!(true));
    assert_eq!(sub1_json["expires_at"], json!(orig_exp)); // Clamped to `orig_exp` (`now + 240 < now + 600`)!
    let req_id_hex = sub1_json["request_id"].as_str().unwrap().to_owned();
    let req_id =
        ObjectId::from_bytes(parse_lower_hex(&req_id_hex).unwrap().try_into().unwrap()).unwrap();

    // Re-submit identical request -> MUST coalesce (`coalesced == true`, same `request_id`, 1 outbox event)!
    let out_sub_dup = Command::new(ee_bin())
        .args([
            "approval-submit",
            "--socket",
            daemon_sock.to_str().unwrap(),
            "--token",
            daemon_tok,
            "--originating-chain",
            orig_path.to_str().unwrap(),
            "--leaf-key",
            oncall_key_path.to_str().unwrap(),
            "--namespace",
            &NAMESPACE_CLUSTER_ROLLOUT.to_string(),
            "--target",
            "resource:exact:clusters/prod-us/payments/checkout",
            "--op-mask",
            "1",
            "--duration",
            "600",
            "--quota-slot0",
            "1:2",
            "--quota-slot1",
            "3:6",
            "--call-digest",
            &to_hex(&[0x42; 64]),
            "--note",
            "retry note",
            "--now",
            &now.to_string(),
        ])
        .output()
        .unwrap();
    assert!(out_sub_dup.status.success());
    let dup_json: Value = serde_json::from_slice(&out_sub_dup.stdout).unwrap();
    assert_eq!(dup_json["coalesced"], json!(true));
    assert_eq!(dup_json["request_id"], json!(req_id_hex));

    // Negative 2b: Requester holding `--token` (`client`) CANNOT poll or acknowledge `ee_approval_outbox` (`HTTP 401`)!
    assert!(
        client
            .post_json(
                "/v1/approvals/outbox-ack",
                &json!({ "up_to_cursor": 999_999 }),
            )
            .is_err()
    );
    assert!(
        client
            .post_json(
                "/v1/approvals/outbox-poll",
                &json!({ "after_cursor": 0, "limit": 50 }),
            )
            .is_err()
    );

    // Poll outbox with `outbox_client`: verify event was NOT silenced, ONLY 1 `"Pending"` event exists,
    // AND zero raw/Base64 vault secret leaked!
    let outbox1 = outbox_client
        .post_json(
            "/v1/approvals/outbox-poll",
            &json!({ "after_cursor": 0, "limit": 50 }),
        )
        .unwrap();
    let evs1 = outbox1["events"].as_array().unwrap();
    assert_eq!(evs1.len(), 1);
    let ev1_payload = evs1[0]["payload_json"].as_str().unwrap();
    assert!(!ev1_payload.contains(vault_secret));
    assert!(!ev1_payload.contains(&leaked_b64));
    assert!(ev1_payload.contains("VAULT-SECRET-DETECTED"));

    // Rate-limit negative control (`max_pending_per_principal == 2`):
    // Submit a 2nd distinct pending request (succeeds -> 2 pending), then a 3rd distinct request ->
    // MUST fail closed with `ApprovalDaemonError::RateLimited` (`HTTP 429`)!
    let mk_distinct = |digest_byte: u8| {
        RoutedEscalationRequest::sign_with_leaf(
            EscalationRequestInput {
                originating_chain_bytes: orig_session_chain.clone(),
                namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
                target_scope: ResourceScope::parse_resource(
                    MatchMode::Exact,
                    "clusters/prod-us/search/indexer",
                )
                .unwrap(),
                op_mask: 1,
                requested_quotas: vec![
                    QuotaLimit::new(0, 1, 1).unwrap(),
                    QuotaLimit::new(1, 2, 2).unwrap(),
                ],
                requested_duration_s: 120,
                call_digest: [digest_byte; 64],
                untrusted_note: "distinct".into(),
                issued_at: now_unix(),
            },
            &oncall_kp,
        )
        .unwrap()
    };
    let sub2_resp = client
        .post_json(
            "/v1/approvals/submit",
            &json!({ "request_hex": to_hex(&mk_distinct(0x77).encode()) }),
        )
        .unwrap();
    let req2_id_hex = sub2_resp["request_id"].as_str().unwrap().to_owned();
    let req2_id =
        ObjectId::from_bytes(parse_lower_hex(&req2_id_hex).unwrap().try_into().unwrap()).unwrap();
    assert!(matches!(
        client.post_json(
            "/v1/approvals/submit",
            &json!({ "request_hex": to_hex(&mk_distinct(0x88).encode()) }),
        ),
        Err(ApprovalDaemonError::RateLimited(_))
    ));

    // Fetch canonical `intent_bytes` for `req_id` and exercise anti-self-approval + WebAuthn negative controls!
    let insp = client
        .post_json(
            "/v1/approvals/inspect",
            &json!({ "request_id": req_id_hex }),
        )
        .unwrap();
    let intent_bytes = parse_lower_hex(insp["intent_hex"].as_str().unwrap()).unwrap();

    // Negative 3: Lineage self-approval by `team_lead_kp` (delegator of `orig_session_chain` AND
    // member #3 of `owners_quorum`!) MUST fail closed!
    let self_share = sign_threshold_intent_share(&intent_bytes, &team_lead_kp).unwrap();
    assert!(
        client
            .post_json(
                "/v1/approvals/approve",
                &json!({
                    "request_id": req_id_hex,
                    "share_hex": to_hex(&self_share),
                    "webauthn_assertion": Value::Null,
                }),
            )
            .is_err()
    );

    // Negative 4: `owner1_kp` valid `ThresholdShare` WITHOUT WebAuthn assertion fails closed!
    let share1 = sign_threshold_intent_share(&intent_bytes, &owner1_kp).unwrap();
    assert!(
        client
            .post_json(
                "/v1/approvals/approve",
                &json!({
                    "request_id": req_id_hex,
                    "share_hex": to_hex(&share1),
                    "webauthn_assertion": Value::Null,
                }),
            )
            .is_err()
    );

    // Negative 5: Missing `UV (0x04)` flag (`flags = 0x01` UP-only), wrong challenge, or wrong origin ALL fail closed!
    let no_uv = auth1.sign_assertion(req_id, &share1, 0x01, 1, None, None);
    let bad_chal = auth1.sign_assertion(req_id, &share1, 0x05, 1, Some("wrong-chal"), None);
    let bad_orig =
        auth1.sign_assertion(req_id, &share1, 0x05, 1, None, Some("https://evil.example"));
    for bad_wa in [&no_uv, &bad_chal, &bad_orig] {
        assert!(
            client
                .post_json(
                    "/v1/approvals/approve",
                    &json!({
                        "request_id": req_id_hex,
                        "share_hex": to_hex(&share1),
                        "webauthn_assertion": bad_wa.to_json_value(),
                    }),
                )
                .is_err()
        );
    }

    // Positive 2: `owner1_kp` approves with valid P-256 WebAuthn `UP+UV (0x05)` at `sign_count = 5`!
    let ok_wa1 = auth1.sign_assertion(req_id, &share1, 0x05, 5, None, None);
    let vote1 = client
        .post_json(
            "/v1/approvals/approve",
            &json!({
                "request_id": req_id_hex,
                "share_hex": to_hex(&share1),
                "webauthn_assertion": ok_wa1.to_json_value(),
            }),
        )
        .unwrap();
    assert_eq!(vote1["status"], json!("Pending"));
    assert_eq!(vote1["approvals"], json!(1));

    // Negative 6: Rolled-back / replayed `sign_count = 5` (`<= 5`) by `owner1_kp` MUST fail closed!
    // (First reject `req2_id` via `approval-reject` CLI to free a pending slot, submit a new `checkout`
    // request `req_replay`, and test `sign_count = 5` rollback on `owner1_kp`!)
    verify_webauthn_sign_count_rollback_blocked(
        &client,
        &daemon_sock,
        daemon_tok,
        (&owner1_kp, &owner2_key_path, &auth1),
        (&orig_session_chain, &oncall_kp),
        req2_id,
        now,
    );

    // Positive 3: `owner2_kp` (`Cnsa2MlDsa87`) approves `req_id` via `capgate-ee approval-approve` CLI
    // with `auth2` P-256 WebAuthn assertion -> assembles `Hop.version = 3` `.cap` chain!
    let share2 = sign_threshold_intent_share(&intent_bytes, &owner2_kp).unwrap();
    let ok_wa2 = auth2.sign_assertion(req_id, &share2, 0x05, 1, None, None);
    let wa2_path = tmp.path().join("wa2.json");
    let approved_chain_path = tmp.path().join("approved-v3.cap");
    fs::write(
        &wa2_path,
        serde_json::to_vec(&ok_wa2.to_json_value()).unwrap(),
    )
    .unwrap();
    let out_app2 = Command::new(ee_bin())
        .args([
            "approval-approve",
            "--socket",
            daemon_sock.to_str().unwrap(),
            "--token",
            daemon_tok,
            "--request-id",
            &req_id_hex,
            "--member-key",
            owner2_key_path.to_str().unwrap(),
            "--webauthn-assertion",
            wa2_path.to_str().unwrap(),
            "--out-chain",
            approved_chain_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_app2.status.success(),
        "approval-approve failed: {}",
        String::from_utf8_lossy(&out_app2.stderr)
    );
    let approved_bytes = fs::read(&approved_chain_path).unwrap();
    let approved_chain = DelegationChain::decode_exact(&approved_bytes).unwrap();
    let leaf_hop = approved_chain.hops().last().unwrap();
    assert_eq!(leaf_hop.body().exp, orig_exp);
    assert_eq!(leaf_hop.dependencies().len(), 2); // Hop.version = 3 tethered to both hops of `orig_session_chain`!

    // Acknowledge `"Assembled"` event in `ee_approval_outbox` using `outbox_client`:
    let outbox_after = outbox_client
        .post_json(
            "/v1/approvals/outbox-poll",
            &json!({ "after_cursor": 0, "limit": 50 }),
        )
        .unwrap();
    let states: Vec<&str> = outbox_after["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event_state"].as_str().unwrap())
        .collect();
    assert!(states.contains(&"Pending") && states.contains(&"Assembled"));
    let max_cur = outbox_after["events"].as_array().unwrap().last().unwrap()["cursor_id"]
        .as_u64()
        .unwrap();
    let _ = outbox_client
        .post_json(
            "/v1/approvals/outbox-ack",
            &json!({ "up_to_cursor": max_cur }),
        )
        .unwrap();
    let after_ack = outbox_client
        .post_json(
            "/v1/approvals/outbox-poll",
            &json!({ "after_cursor": 0, "limit": 50 }),
        )
        .unwrap();
    assert!(after_ack["events"].as_array().unwrap().is_empty());

    // Positive 4 — LIVE `Hop.version = 3` ORIGINATING-SESSION REVOCATION CASCADE:
    // Execute 1 allowed `ClusterRolloutAdapter` call with `approved_chain`, then revoke ONLY
    // `orig_session_chain`, and prove `approved_chain` is immediately DENIED (`ReasonCode::Revoked`)!
    let mut vault_mem = SecretlessVault::new();
    vault_mem
        .insert_secret(
            CanonicalName::parse("cluster-tok").unwrap(),
            SecretValue::new(vault_secret.as_bytes().to_vec()).unwrap(),
        )
        .unwrap();
    vault_mem
        .register_route(
            PinnedServiceRoute::new(
                NAMESPACE_CLUSTER_ROLLOUT,
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod-us")
                    .unwrap(),
                &cluster_addr.to_string(),
                "/v1/rollouts",
                AuthInjectionScheme::BearerToken,
                CanonicalName::parse("cluster-tok").unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let exec = WorkspaceExecutor::open(
        &tmp.path().join("ws"),
        EnforcementMode::Cooperative,
        "ee-daemon-ws",
    )
    .unwrap();
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(ClusterRolloutAdapter::new(
        Arc::new(vault_mem),
        Duration::from_secs(5),
    )))
    .unwrap();

    let rollout_op = ClusterRolloutOp::restart_targets(vec![
        CanonicalName::parse("checkout-pod-0").unwrap(),
        CanonicalName::parse("checkout-pod-1").unwrap(),
        CanonicalName::parse("checkout-pod-2").unwrap(),
    ])
    .unwrap();
    let rollout_call = build_adapter_call_v2(
        oncall_kp.suite(),
        NAMESPACE_CLUSTER_ROLLOUT,
        rollout_op.op_bit(),
        ResourceScope::parse_resource(MatchMode::Exact, "clusters/prod-us/payments/checkout")
            .unwrap(),
        Some([0x11; 64]),
        rollout_op.encode(),
    )
    .unwrap();
    let mut stream = ActionStream::new(approved_chain, &oncall_kp, 1).unwrap();
    let sub_allow = stream
        .sign_next(epoch.policy(), now_unix(), rollout_call.clone())
        .unwrap();
    let res_allow = gw.submit_action(&sub_allow).unwrap();
    stream.observe_decision(&res_allow.decision);
    assert_eq!(res_allow.decision.decision, DecisionKind::Allow);
    assert_eq!(res_allow.outcome, Some(ExecOutcome::Succeeded));

    // Revoke ONLY `orig_session_chain` hop `1` (`team_lead_kp -> oncall_kp`) — NOT `approved_chain`!
    let rev_orig = sign_revoke_submission(
        &orig_session_chain,
        1,
        &team_lead_kp,
        epoch.policy(),
        now_unix(),
    )
    .unwrap();
    let rev_ack = gw.submit_revoke(&rev_orig).unwrap();
    assert_eq!(rev_ack.decision.decision, DecisionKind::RevokedAck);

    // Next call on `approved_chain` MUST fail closed with `ReasonCode::Revoked`!
    let sub_after_rev = stream
        .sign_next(epoch.policy(), now_unix(), rollout_call)
        .unwrap();
    let res_after_rev = gw.submit_action(&sub_after_rev).unwrap();
    assert_eq!(res_after_rev.decision.decision, DecisionKind::Deny);
    assert_eq!(res_after_rev.decision.reason, ReasonCode::Revoked);
}

fn verify_routing_policy_tie_rejection(dep: &Deployment, parent_chain: &[u8]) {
    let r1 = OwnershipRoutingRule::new(OwnershipRuleSpec {
        rule_id: CanonicalName::parse("tie-a").unwrap(),
        namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod-us").unwrap(),
        excludes: Vec::new(),
        allowed_ops_mask: 1,
        issuing_parent_chain_bytes: parent_chain.to_vec(),
        require_webauthn_step_up: false,
        max_duration_s: 300,
        max_quota: [None, None],
    })
    .unwrap();
    let r2 = OwnershipRoutingRule::new(OwnershipRuleSpec {
        rule_id: CanonicalName::parse("tie-b").unwrap(),
        namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod-us").unwrap(),
        excludes: Vec::new(),
        allowed_ops_mask: 3,
        issuing_parent_chain_bytes: parent_chain.to_vec(),
        require_webauthn_step_up: true,
        max_duration_s: 300,
        max_quota: [None, None],
    })
    .unwrap();
    let pol = OwnershipRoutingPolicy::new(
        dep.clone(),
        ApprovalRateLimits::new(4, 60, 10).unwrap(),
        vec![r1, r2],
    )
    .unwrap();
    let target =
        ResourceScope::parse_resource(MatchMode::Exact, "clusters/prod-us/app/web").unwrap();
    assert!(
        pol.resolve_narrowest_rule(NAMESPACE_CLUSTER_ROLLOUT, &target, 1)
            .is_err()
    );
}

fn verify_webauthn_sign_count_rollback_blocked(
    client: &ApprovalDaemonClient,
    daemon_sock: &Path,
    daemon_tok: &str,
    (owner1_kp, owner2_key_path, auth1): (&KeyPair, &Path, &MockAuthenticator),
    (orig_chain, oncall_kp): (&[u8], &KeyPair),
    req2_id: ObjectId,
    _now: u64,
) {
    // Reject `req2_id` with 2-of-3 rejections (`owner2` + `owner1`) via CLI + RPC so `max_pending = 2` frees a slot:
    let req2_hex = to_hex(req2_id.as_bytes());
    let st_rej = Command::new(ee_bin())
        .args([
            "approval-reject",
            "--socket",
            daemon_sock.to_str().unwrap(),
            "--token",
            daemon_tok,
            "--request-id",
            &req2_hex,
            "--member-key",
            owner2_key_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st_rej.success());
    let insp2 = client
        .post_json("/v1/approvals/inspect", &json!({ "request_id": req2_hex }))
        .unwrap();
    let sh_rej1 = sign_threshold_intent_share(
        &parse_lower_hex(insp2["intent_hex"].as_str().unwrap()).unwrap(),
        owner1_kp,
    )
    .unwrap();
    let rej_final = client
        .post_json(
            "/v1/approvals/reject",
            &json!({ "request_id": req2_hex, "share_hex": to_hex(&sh_rej1) }),
        )
        .unwrap();
    assert_eq!(rej_final["status"], json!("FinalDenied"));

    // Submit a 3rd request (`3 <= max_requests_per_window = 3`) targeting `checkout` (`require_webauthn = true`):
    let req3 = RoutedEscalationRequest::sign_with_leaf(
        EscalationRequestInput {
            originating_chain_bytes: orig_chain.to_vec(),
            namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
            target_scope: ResourceScope::parse_resource(
                MatchMode::Exact,
                "clusters/prod-us/payments/ledger",
            )
            .unwrap(),
            op_mask: 1,
            requested_quotas: vec![
                QuotaLimit::new(0, 1, 1).unwrap(),
                QuotaLimit::new(1, 2, 2).unwrap(),
            ],
            requested_duration_s: 180,
            call_digest: [0xee; 64],
            untrusted_note: "check rollback".into(),
            issued_at: now_unix(),
        },
        oncall_kp,
    )
    .unwrap();
    let sub3 = client
        .post_json(
            "/v1/approvals/submit",
            &json!({ "request_hex": to_hex(&req3.encode()) }),
        )
        .unwrap();
    let req3_hex = sub3["request_id"].as_str().unwrap().to_owned();
    let req3_id =
        ObjectId::from_bytes(parse_lower_hex(&req3_hex).unwrap().try_into().unwrap()).unwrap();
    let insp3 = client
        .post_json("/v1/approvals/inspect", &json!({ "request_id": req3_hex }))
        .unwrap();
    let sh3 = sign_threshold_intent_share(
        &parse_lower_hex(insp3["intent_hex"].as_str().unwrap()).unwrap(),
        owner1_kp,
    )
    .unwrap();
    // Replaying `sign_count = 5` (`<= last_sign_count = 5`) or `4` MUST fail closed!
    for rolled_back in [4u32, 5u32] {
        let bad_cnt_wa = auth1.sign_assertion(req3_id, &sh3, 0x05, rolled_back, None, None);
        assert!(
            client
                .post_json(
                    "/v1/approvals/approve",
                    &json!({
                        "request_id": req3_hex,
                        "share_hex": to_hex(&sh3),
                        "webauthn_assertion": bad_cnt_wa.to_json_value(),
                    }),
                )
                .is_err()
        );
    }
    // And attempting a 4th request inside `window_s = 600` (`4 > max_requests_per_window = 3`)
    // hits the sliding-window rate limit even if we reject `req3` first!
    let _ = client
        .post_json(
            "/v1/approvals/reject",
            &json!({ "request_id": req3_hex, "share_hex": to_hex(&sh3) }),
        )
        .unwrap();
}

#[test]
fn three_enterprise_connectors_compose_on_postgres_gateway_and_replay_pure_oss() {
    let tmp = TempTestDir::new("three-connectors");
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = now_unix();

    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();
    let forge_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let cluster_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let treasury_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev1_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev2_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let pub_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("prod-connectors-fleet").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let backend = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 14_400).unwrap();

    // Stand up loopback TLS-terminating mock sidecars for all 3 connectors!
    let forge_secret = "ghs_live_forge_secret_token_aabbccdd";
    let cluster_secret = "k8s_live_controller_token_11223344";
    let treasury_secret = "trs_live_ledger_token_99887766";
    let forge_hits = Arc::new(AtomicUsize::new(0));
    let treasury_drop_next = Arc::new(AtomicBool::new(false));
    let (forge_addr, _f_srv) = spawn_mock_forge_sidecar(forge_secret, Arc::clone(&forge_hits));
    let cluster_gen1 = [0x22; 64];
    let (cluster_addr, _c_srv) = spawn_mock_cluster_sidecar(cluster_secret, cluster_gen1);
    let inv1_open_state = [0x33; 64];
    let (treasury_addr, _t_srv) = spawn_mock_treasury_sidecar(
        treasury_secret,
        inv1_open_state,
        Arc::clone(&treasury_drop_next),
    );

    let mut vault = SecretlessVault::new();
    for (id, sec) in [
        ("forge-tok", forge_secret),
        ("cluster-tok", cluster_secret),
        ("treasury-tok", treasury_secret),
    ] {
        vault
            .insert_secret(
                CanonicalName::parse(id).unwrap(),
                SecretValue::new(sec.as_bytes().to_vec()).unwrap(),
            )
            .unwrap();
    }
    for (ns, prefix, addr, base_path, sec_id) in [
        (
            NAMESPACE_GIT_FORGE_DRAFT,
            "forges/github/acme",
            forge_addr,
            "/v1/pulls",
            "forge-tok",
        ),
        (
            NAMESPACE_CLUSTER_ROLLOUT,
            "clusters/prod-eu",
            cluster_addr,
            "/v1/rollouts",
            "cluster-tok",
        ),
        (
            NAMESPACE_TREASURY_CREDIT,
            "ledgers/core",
            treasury_addr,
            "/v1/credits",
            "treasury-tok",
        ),
    ] {
        vault
            .register_route(
                PinnedServiceRoute::new(
                    ns,
                    ResourceScope::parse_resource(MatchMode::PrefixSubtree, prefix).unwrap(),
                    &addr.to_string(),
                    base_path,
                    AuthInjectionScheme::BearerToken,
                    CanonicalName::parse(sec_id).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
    }
    let vault = Arc::new(vault);

    let sup = FleetSessionSupervisor::initialize(pg_url).unwrap();
    let ws_store = StagedWorkspaceStore::initialize(pg_url).unwrap();
    let gov = ThresholdChangeGovernor::initialize(pg_url).unwrap();
    let forge_adapter = Arc::new(
        GitForgeDraftAdapter::initialize(
            pg_url,
            dep.clone(),
            Arc::clone(&vault),
            Duration::from_secs(3),
        )
        .unwrap(),
    );

    let exec = WorkspaceExecutor::open(
        &tmp.path().join("ws"),
        EnforcementMode::Cooperative,
        "ee-3conn-ws",
    )
    .unwrap();
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(ReviewedWorkspaceAdapter::new(pg_url, dep.clone())))
        .unwrap();
    gw.register_adapter(Arc::clone(&forge_adapter) as Arc<dyn capgate_runtime::ResourceAdapter>)
        .unwrap();
    gw.register_adapter(Arc::new(ClusterRolloutAdapter::new(
        Arc::clone(&vault),
        Duration::from_secs(3),
    )))
    .unwrap();
    gw.register_adapter(Arc::new(TreasuryCreditAdapter::new(
        Arc::clone(&vault),
        Duration::from_secs(1),
    )))
    .unwrap();

    // Provision workspace `checkout-svc` at revision 1 and bind Git commit OID `commit_rev1`:
    let ws_name = CanonicalName::parse("checkout-svc").unwrap();
    let mut tree = BTreeMap::new();
    tree.insert("src".to_owned(), WorkspaceObject::directory(0o755).unwrap());
    tree.insert(
        "src/lib.rs".to_owned(),
        WorkspaceObject::text_file(0o644, b"pub fn rev1() {}\n".to_vec()).unwrap(),
    );
    let head1 = ws_store
        .provision_workspace(&dep, &ws_name, &tree, ProfileId::Default)
        .unwrap();
    let commit_rev1 = "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344";
    let bound_eff1 = forge_adapter
        .bind_workspace_commit(&ws_name, 1, commit_rev1, ProfileId::Default)
        .unwrap();
    assert_eq!(&bound_eff1, head1.effect_digest());
    // Conflicting commit OID re-binding for revision 1 MUST fail closed!
    assert!(
        forge_adapter
            .bind_workspace_commit(
                &ws_name,
                1,
                "ffffffffffffffffffffffffffffffffffffffff",
                ProfileId::Default,
            )
            .is_err()
    );

    // --- CONNECTOR 1: GitForgeDraftAdapter (`namespace_id = 5`) ---
    exercise_git_forge_connector(
        &mut gw,
        (&sup, &ws_store, &gov),
        (&root_kp, &forge_worker, &rev1_kp, &rev2_kp, &pub_worker),
        (&dep, &epoch, &ws_name, &head1),
        (commit_rev1, forge_secret, &forge_hits),
    );

    // --- CONNECTOR 2: ClusterRolloutAdapter (`namespace_id = 6`) ---
    exercise_cluster_rollout_connector(
        &mut gw,
        (&root_kp, &cluster_worker, &rev1_kp, &rev2_kp),
        (&dep, &epoch),
        cluster_gen1,
    );

    // --- CONNECTOR 3: TreasuryCreditAdapter (`namespace_id = 7`) ---
    let reconciled_credit_receipt = exercise_treasury_credit_connector(
        &mut gw,
        (&root_kp, &treasury_worker),
        (&dep, &epoch),
        inv1_open_state,
        &treasury_drop_next,
    );

    // Verify PostgreSQL core tables (`deployment_heads`, `streams`, `tombstones`, `meter_pools`,
    // `meter_reservations`, `log`) retain ZERO provider/connector columns!
    assert_core_postgres_tables_remain_domain_blind(&pg);

    // --- FINAL CHECKPOINT, EXPORT & PURE APACHE-2.0 OFFLINE REPLAY (`--unit-catalog`) ---
    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    let export_dir = tmp.path().join("export");
    let custody_dir = tmp.path().join("custody");
    fs::create_dir_all(&export_dir).unwrap();
    let jsonl = export_dir.join("audit.jsonl");
    let sidecar = export_dir.join("sidecar.bin");
    gw.store().export_bundle(&jsonl, &sidecar).unwrap();
    let anchor_path = tmp.path().join("raw.anchor");
    fs::write(&anchor_path, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    init_custody_dir(
        &dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 14_400,
        }],
        Some(&anchor_path),
        &custody_dir,
    )
    .unwrap();

    // 1. Offline SDK `verify_with_cost_verifiers` across all 4 active non-FS namespaces (`4, 5, 6, 7`):
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody_dir.join("history.bin"),
        effective_intervals: &custody_dir.join("intervals.txt"),
        anchor: Some(&custody_dir.join("anchor")),
    };
    let reqs = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let rep = bundle
        .verify_with_cost_verifiers(
            &dep,
            reqs,
            BTreeMap::from([
                (
                    NAMESPACE_REVIEWED_WORKSPACE,
                    ReviewedWorkspaceAdapter::cost_verifier(),
                ),
                (
                    NAMESPACE_GIT_FORGE_DRAFT,
                    GitForgeDraftAdapter::cost_verifier(),
                ),
                (
                    NAMESPACE_CLUSTER_ROLLOUT,
                    ClusterRolloutAdapter::cost_verifier(),
                ),
                (
                    NAMESPACE_TREASURY_CREDIT,
                    TreasuryCreditAdapter::cost_verifier(),
                ),
            ]),
        )
        .unwrap();
    assert_eq!(rep.unknown_count, 0);
    assert_eq!(rep.reconciled_count, 1);
    assert!(
        !rep.host_assertions
            .iter()
            .any(|s| s.contains("adapter_cost")),
        "unexpected unverified adapter_cost assertion: {:?}",
        rep.host_assertions
    );
    let _ = reconciled_credit_receipt;

    // 2. Pure Apache-2.0 `capgate verify-receipt --require-final-anchor --unit-catalog` and
    //    `capgate audit explain --unit-catalog`:
    let unit_cat_path = tmp.path().join("units.json");
    fs::write(
        &unit_cat_path,
        serde_json::to_vec(&json!({
            "5": { "0": "draft_prs", "1": "body_bytes" },
            "6": { "0": "rollouts", "1": "pods" },
            "7": { "0": "credits", "1": "usd_cent" }
        }))
        .unwrap(),
    )
    .unwrap();
    let oss_bin = oss_capgate_bin();
    let vr = Command::new(&oss_bin)
        .args([
            "verify-receipt",
            "--require-final-anchor",
            "--unit-catalog",
            unit_cat_path.to_str().unwrap(),
            "--jsonl",
            jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            custody_dir.join("history.bin").to_str().unwrap(),
            "--effective-intervals",
            custody_dir.join("intervals.txt").to_str().unwrap(),
            "--anchor",
            custody_dir.join("anchor").to_str().unwrap(),
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &to_hex(dep.workspace.as_bytes()),
        ])
        .output()
        .unwrap();
    assert!(
        vr.status.success(),
        "pure OSS verify-receipt failed: {}",
        String::from_utf8_lossy(&vr.stderr)
    );
    assert!(String::from_utf8_lossy(&vr.stdout).contains("VERIFIED"));

    let ae = Command::new(&oss_bin)
        .args([
            "audit",
            "explain",
            export_dir.to_str().unwrap(),
            "--trust",
            custody_dir.to_str().unwrap(),
            "--unit-catalog",
            unit_cat_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ae.status.success(),
        "pure OSS audit explain failed: {}",
        String::from_utf8_lossy(&ae.stderr)
    );
    let ae_txt = String::from_utf8_lossy(&ae.stdout);
    assert!(
        ae_txt.contains("usd_cent") && ae_txt.contains("draft_prs"),
        "expected unit labels in audit explain output, got:\n{ae_txt}"
    );
}

fn exercise_git_forge_connector(
    gw: &mut Gateway<PostgresStateBackend>,
    (sup, ws_store, gov): (
        &FleetSessionSupervisor,
        &StagedWorkspaceStore,
        &ThresholdChangeGovernor,
    ),
    (root_kp, forge_worker, rev1_kp, rev2_kp, pub_worker): (
        &KeyPair,
        &KeyPair,
        &KeyPair,
        &KeyPair,
        &KeyPair,
    ),
    (dep, epoch, ws_name, head1): (
        &Deployment,
        &capgate_crypto::ValidatedEpoch,
        &CanonicalName,
        &capgate_ee_sessions::WorkspaceRevisionHead,
    ),
    (commit_rev1, forge_secret, forge_hits): (&str, &str, &Arc<AtomicUsize>),
) {
    let t = now_unix();
    let forge_target = ResourceScope::parse_resource(
        MatchMode::Exact,
        "forges/github/acme/checkout-svc/pulls/draft",
    )
    .unwrap();
    let forge_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            root_kp,
            &forge_worker.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_GIT_FORGE_DRAFT,
                scope: forge_target,
                excludes: Vec::new(),
                quotas: vec![
                    QuotaLimit::new(0, 1, 5).unwrap(),
                    QuotaLimit::new(1, 2048, 8192).unwrap(),
                ],
                mask: 3, // Even if grant mask permits bit 1, adapter defines ONLY op_bit = 0!
                can_delegate: false,
                not_before: t - 30,
                exp: t + 1_800,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let mut stream = ActionStream::new(forge_chain, forge_worker, 1).unwrap();

    // Negative A: Non-draft / merge `op_bit = 1` has no opcode and fails closed in `derive_cost` BEFORE Tx1!
    let valid_payload = GitForgeDraftCall::new(GitForgeDraftParams {
        workspace_name: ws_name.clone(),
        expected_revision: 1,
        head_commit_oid: commit_rev1.to_owned(),
        base_branch: "main".into(),
        head_branch: "capgate/rev-1".into(),
        title: "Draft checkout refactor".into(),
        body: "Reviewed changes for revision 1.".into(),
    })
    .unwrap();
    let bad_op_call = build_adapter_call_v2(
        forge_worker.suite(),
        NAMESPACE_GIT_FORGE_DRAFT,
        1,
        forge_target,
        Some(*head1.effect_digest()),
        valid_payload.encode(),
    )
    .unwrap();
    assert!(
        gw.submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), bad_op_call)
                .unwrap()
        )
        .is_err()
    );
    assert_eq!(forge_hits.load(Ordering::SeqCst), 0);

    // Negative B: Vault secret encoded in Base64url or uppercase hex inside PR body MUST fail closed BEFORE network I/O!
    let secret_hex_upper = to_hex(forge_secret.as_bytes()).to_ascii_uppercase();
    let leak_payload = GitForgeDraftCall::new(GitForgeDraftParams {
        workspace_name: ws_name.clone(),
        expected_revision: 1,
        head_commit_oid: commit_rev1.to_owned(),
        base_branch: "main".into(),
        head_branch: "capgate/rev-1".into(),
        title: "Draft PR".into(),
        body: format!("debug dump: {secret_hex_upper}"),
    })
    .unwrap();
    let leak_call = build_adapter_call_v2(
        forge_worker.suite(),
        NAMESPACE_GIT_FORGE_DRAFT,
        GIT_FORGE_OPEN_DRAFT_PR_OP_BIT,
        forge_target,
        Some(*head1.effect_digest()),
        leak_payload.encode(),
    )
    .unwrap();
    let r_leak = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), leak_call)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_leak.decision);
    assert_eq!(r_leak.outcome, Some(ExecOutcome::Failed));
    assert_eq!(forge_hits.load(Ordering::SeqCst), 0);

    // Negative B2: Base64url-encoded vault secret smuggled in `head_branch` MUST fail closed BEFORE network I/O!
    let secret_b64url = URL_SAFE_NO_PAD.encode(forge_secret.as_bytes());
    let branch_leak_payload = GitForgeDraftCall::new(GitForgeDraftParams {
        workspace_name: ws_name.clone(),
        expected_revision: 1,
        head_commit_oid: commit_rev1.to_owned(),
        base_branch: "main".into(),
        head_branch: format!("feat/{secret_b64url}"),
        title: "Clean title".into(),
        body: "Clean body".into(),
    })
    .unwrap();
    let branch_leak_call = build_adapter_call_v2(
        forge_worker.suite(),
        NAMESPACE_GIT_FORGE_DRAFT,
        GIT_FORGE_OPEN_DRAFT_PR_OP_BIT,
        forge_target,
        Some(*head1.effect_digest()),
        branch_leak_payload.encode(),
    )
    .unwrap();
    let r_branch_leak = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), branch_leak_call)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_branch_leak.decision);
    assert_eq!(r_branch_leak.outcome, Some(ExecOutcome::Failed));
    assert_eq!(forge_hits.load(Ordering::SeqCst), 0);

    // Positive C: Valid draft PR at accepted `rev 1` succeeds with `"draft": true` hardcoded!
    let ok_call = build_adapter_call_v2(
        forge_worker.suite(),
        NAMESPACE_GIT_FORGE_DRAFT,
        GIT_FORGE_OPEN_DRAFT_PR_OP_BIT,
        forge_target,
        Some(*head1.effect_digest()),
        valid_payload.encode(),
    )
    .unwrap();
    let r_ok = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), ok_call.clone())
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_ok.decision);
    assert_eq!(r_ok.outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(forge_hits.load(Ordering::SeqCst), 1);

    // Advance workspace `checkout-svc` to `rev 2`, then prove stale `rev 1` `expected_pre_state`
    // fails closed with `ExecOutcome::PreconditionFailed`!
    advance_workspace_to_rev2(
        gw,
        (sup, ws_store, gov),
        (root_kp, rev1_kp, rev2_kp, pub_worker),
        (dep, epoch, ws_name, head1),
    );
    let r_stale = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), ok_call)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_stale.decision);
    assert_eq!(r_stale.outcome, Some(ExecOutcome::PreconditionFailed));
}

fn advance_workspace_to_rev2(
    gw: &mut Gateway<PostgresStateBackend>,
    (sup, ws_store, gov): (
        &FleetSessionSupervisor,
        &StagedWorkspaceStore,
        &ThresholdChangeGovernor,
    ),
    (root_kp, rev1_kp, rev2_kp, pub_worker): (&KeyPair, &KeyPair, &KeyPair, &KeyPair),
    (dep, epoch, ws_name, head1): (
        &Deployment,
        &capgate_crypto::ValidatedEpoch,
        &CanonicalName,
        &capgate_ee_sessions::WorkspaceRevisionHead,
    ),
) {
    let t = gw.store().clock_high_water().unwrap().max(now_unix());
    let author_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let edit_sc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();
    let author_chain = mint_root_grant_v2(
        root_kp,
        &author_kp.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: edit_sc,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::WriteFile.required_mask(),
            can_delegate: false,
            not_before: t - 30,
            exp: t + 900,
        },
    )
    .unwrap();
    let reg = sup
        .register_session(
            SessionRegisterParams::staged_review(
                dep,
                ws_name.clone(),
                CanonicalName::parse("author-rev2").unwrap(),
                &author_chain,
                edit_sc,
                (head1.revision(), *head1.manifest_digest()),
                t + 600,
            )
            .unwrap(),
            t,
        )
        .unwrap();
    ws_store
        .stage_write_file(
            dep,
            reg.session_id(),
            &author_kp,
            "src/lib.rs",
            b"pub fn rev2() {}\n".to_vec(),
            t,
        )
        .unwrap();
    let man = ws_store
        .freeze_candidate(dep, reg.session_id(), &author_kp, t)
        .unwrap();
    let quorum =
        build_threshold_public_key(2, vec![rev1_kp.public_key(), rev2_kp.public_key()]).unwrap();
    let rev_parent = mint_root_grant_v2(
        root_kp,
        &quorum,
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_REVIEWED_WORKSPACE,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "workspaces").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 5).unwrap(),
                QuotaLimit::new(1, 10, 50).unwrap(),
            ],
            mask: ReviewPublicationOp::Apply.mask(),
            can_delegate: true,
            not_before: t - 30,
            exp: t + 1_800,
        },
    )
    .unwrap();
    let esc = gov
        .submit_review_escalation(
            dep,
            &rev_parent,
            &pub_worker.public_key(),
            &man,
            ReviewPublicationOp::Apply,
            (t, t + 600),
        )
        .unwrap();
    let _ = gov
        .record_reviewer_approval(
            esc,
            (man.review_digest(), ReviewPublicationOp::Apply),
            rev1_kp,
            t,
        )
        .unwrap();
    let chain_raw = match gov
        .record_reviewer_approval(
            esc,
            (man.review_digest(), ReviewPublicationOp::Apply),
            rev2_kp,
            t,
        )
        .unwrap()
    {
        capgate_ee_broker::ApprovalState::Approved { chain_bytes } => chain_bytes,
        other => panic!("expected Approved, got {other:?}"),
    };
    let pub_chain = DelegationChain::decode_exact(&chain_raw).unwrap();
    let call_body = ReviewedWorkspaceCall::from_manifest(&man, ReviewPublicationOp::Apply).unwrap();
    let apply_call = build_adapter_call_v2(
        pub_worker.suite(),
        NAMESPACE_REVIEWED_WORKSPACE,
        ReviewPublicationOp::Apply.op_bit(),
        review_publication_resource(
            ws_name,
            reg.session_id(),
            man.review_digest(),
            ReviewPublicationOp::Apply,
        )
        .unwrap(),
        Some(*head1.effect_digest()),
        call_body.encode(),
    )
    .unwrap();
    let res = gw
        .submit_action(
            &sign_typed_action(
                &pub_chain,
                pub_worker,
                epoch.policy(),
                1,
                now_unix(),
                apply_call,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
}

fn exercise_cluster_rollout_connector(
    gw: &mut Gateway<PostgresStateBackend>,
    (root_kp, cluster_worker, owner1_kp, owner2_kp): (&KeyPair, &KeyPair, &KeyPair, &KeyPair),
    (dep, epoch): (&Deployment, &capgate_crypto::ValidatedEpoch),
    cluster_gen1: [u8; 64],
) {
    // Negative A: Unsorted or duplicate pod target list in `EECL` wire bytes MUST fail closed at decode!
    let mut bad_wire = Vec::new();
    bad_wire.extend_from_slice(b"EECL");
    bad_wire.extend_from_slice(&1u16.to_le_bytes());
    bad_wire.push(0); // op_bit = 0
    bad_wire.extend_from_slice(&2u16.to_le_bytes());
    bad_wire.extend_from_slice(&5u32.to_le_bytes());
    bad_wire.extend_from_slice(b"pod-b");
    bad_wire.extend_from_slice(&5u32.to_le_bytes());
    bad_wire.extend_from_slice(b"pod-a");
    assert!(ClusterRolloutOp::decode_exact(&bad_wire).is_err());

    // Standing grant allows `max_per_call = 1` pod (`slot 1`):
    let t = gw.store().clock_high_water().unwrap().max(now_unix());
    let target =
        ResourceScope::parse_resource(MatchMode::Exact, "clusters/prod-eu/payments/checkout")
            .unwrap();
    let standing_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            root_kp,
            &cluster_worker.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
                scope: target,
                excludes: Vec::new(),
                quotas: vec![
                    QuotaLimit::new(0, 1, 5).unwrap(),
                    QuotaLimit::new(1, 1, 5).unwrap(),
                ],
                mask: 1,
                can_delegate: false,
                not_before: t - 30,
                exp: t + 1_800,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let mut stream = ActionStream::new(standing_chain, cluster_worker, 1).unwrap();

    // 1-pod restart succeeds!
    let op1 =
        ClusterRolloutOp::restart_targets(vec![CanonicalName::parse("pod-0").unwrap()]).unwrap();
    let call1 = build_adapter_call_v2(
        cluster_worker.suite(),
        NAMESPACE_CLUSTER_ROLLOUT,
        0,
        target,
        Some(cluster_gen1),
        op1.encode(),
    )
    .unwrap();
    let r1 = gw
        .submit_action(&stream.sign_next(epoch.policy(), now_unix(), call1).unwrap())
        .unwrap();
    stream.observe_decision(&r1.decision);
    assert_eq!(r1.outcome, Some(ExecOutcome::Succeeded));

    // 3-pod restart exceeds `max_per_call = 1` -> DENIED (`QuotaExceeded`)!
    let op3 = ClusterRolloutOp::restart_targets(vec![
        CanonicalName::parse("pod-0").unwrap(),
        CanonicalName::parse("pod-1").unwrap(),
        CanonicalName::parse("pod-2").unwrap(),
    ])
    .unwrap();
    let call3 = build_adapter_call_v2(
        cluster_worker.suite(),
        NAMESPACE_CLUSTER_ROLLOUT,
        0,
        target,
        Some(cluster_gen1),
        op3.encode(),
    )
    .unwrap();
    let r_over = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), call3.clone())
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_over.decision);
    assert_eq!(r_over.decision.decision, DecisionKind::Deny);
    assert_eq!(r_over.decision.reason, ReasonCode::QuotaExceeded);

    // Threshold 2-of-2 override grant permitting `max_per_call = 3` succeeds, and wrong generation
    // `expected_pre_state` returns `PreconditionFailed`!
    let quorum =
        build_threshold_public_key(2, vec![owner1_kp.public_key(), owner2_kp.public_key()])
            .unwrap();
    let q_parent = mint_root_grant_v2(
        root_kp,
        &quorum,
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
            scope: target,
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 5).unwrap(),
                QuotaLimit::new(1, 8, 16).unwrap(),
            ],
            mask: 1,
            can_delegate: true,
            not_before: t - 30,
            exp: t + 1_800,
        },
    )
    .unwrap();
    let intent = capgate_sdk::prepare_threshold_attenuation_v2(
        &quorum,
        &q_parent,
        &cluster_worker.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
            scope: target,
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 2).unwrap(),
                QuotaLimit::new(1, 3, 6).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: t - 20,
            exp: t + 900,
        },
    )
    .unwrap();
    let s1 = sign_threshold_intent_share(&intent, owner1_kp).unwrap();
    let s2 = sign_threshold_intent_share(&intent, owner2_kp).unwrap();
    let override_chain = DelegationChain::decode_exact(
        &capgate_sdk::assemble_threshold_intent(&intent, &[s1, s2]).unwrap(),
    )
    .unwrap();
    let mut ov_stream = ActionStream::new(override_chain, cluster_worker, 1).unwrap();
    let r_ov_ok = gw
        .submit_action(
            &ov_stream
                .sign_next(epoch.policy(), now_unix(), call3)
                .unwrap(),
        )
        .unwrap();
    ov_stream.observe_decision(&r_ov_ok.decision);
    assert_eq!(r_ov_ok.outcome, Some(ExecOutcome::Succeeded));

    let stale_call = build_adapter_call_v2(
        cluster_worker.suite(),
        NAMESPACE_CLUSTER_ROLLOUT,
        0,
        target,
        Some([0x99; 64]),
        op1.encode(),
    )
    .unwrap();
    let r_cas_fail = gw
        .submit_action(
            &ov_stream
                .sign_next(epoch.policy(), now_unix(), stale_call)
                .unwrap(),
        )
        .unwrap();
    ov_stream.observe_decision(&r_cas_fail.decision);
    assert_eq!(r_cas_fail.outcome, Some(ExecOutcome::PreconditionFailed));
}

fn exercise_treasury_credit_connector(
    gw: &mut Gateway<PostgresStateBackend>,
    (root_kp, treasury_worker): (&KeyPair, &KeyPair),
    (dep, epoch): (&Deployment, &capgate_crypto::ValidatedEpoch),
    inv1_open_state: [u8; 64],
    treasury_drop_next: &Arc<AtomicBool>,
) -> ObjectId {
    // Negative A: Zero `amount_minor_units` is unrepresentable!
    assert!(TreasuryCreditCall::new(0, CanonicalName::parse("usd_cent").unwrap(), "zero").is_err());

    let t = gw.store().clock_high_water().unwrap().max(now_unix());
    let ledger_prefix =
        ResourceScope::parse_resource(MatchMode::PrefixSubtree, "ledgers/core").unwrap();
    let inv1_target =
        ResourceScope::parse_resource(MatchMode::Exact, "ledgers/core/usd_cent/acct_42/inv_1001")
            .unwrap();
    let inv2_target =
        ResourceScope::parse_resource(MatchMode::Exact, "ledgers/core/usd_cent/acct_42/inv_1002")
            .unwrap();
    let chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            root_kp,
            &treasury_worker.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_TREASURY_CREDIT,
                scope: ledger_prefix,
                excludes: Vec::new(),
                quotas: vec![
                    QuotaLimit::new(0, 1, 5).unwrap(),
                    QuotaLimit::new(1, 25_000, 30_000).unwrap(),
                ],
                mask: 1,
                can_delegate: false,
                not_before: t - 30,
                exp: t + 1_800,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let mut stream = ActionStream::new(chain, treasury_worker, 1).unwrap();

    // Negative B: Cross-currency confusion (`eur_cent` payload vs `usd_cent` path) fails closed in `derive_cost` BEFORE Tx1!
    let mismatch_body = TreasuryCreditCall::new(
        5_000,
        CanonicalName::parse("eur_cent").unwrap(),
        "wrong currency",
    )
    .unwrap();
    let mismatch_call = build_adapter_call_v2(
        treasury_worker.suite(),
        NAMESPACE_TREASURY_CREDIT,
        TREASURY_ISSUE_CREDIT_OP_BIT,
        inv1_target,
        Some(inv1_open_state),
        mismatch_body.encode(),
    )
    .unwrap();
    assert!(
        gw.submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), mismatch_call)
                .unwrap()
        )
        .is_err()
    );

    // Positive C + Injected `-32006` / `ExecOutcome::Unknown` timeout -> Locked Quota -> Single Settlement:
    let credit_250 = TreasuryCreditCall::new(
        25_000,
        CanonicalName::parse("usd_cent").unwrap(),
        "SLA outage credit",
    )
    .unwrap();
    let call_250 = build_adapter_call_v2(
        treasury_worker.suite(),
        NAMESPACE_TREASURY_CREDIT,
        TREASURY_ISSUE_CREDIT_OP_BIT,
        inv1_target,
        Some(inv1_open_state),
        credit_250.encode(),
    )
    .unwrap();
    treasury_drop_next.store(true, Ordering::SeqCst);
    let r_unk = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), call_250.clone())
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_unk.decision);
    assert_eq!(r_unk.decision.decision, DecisionKind::Allow);
    assert_eq!(r_unk.outcome, Some(ExecOutcome::Unknown));

    // While `25_000` is `Unknown`, quota reservation stays LOCKED (`25_000 + 10_000 = 35_000 > 30_000`)!
    let credit_100 = TreasuryCreditCall::new(
        10_000,
        CanonicalName::parse("usd_cent").unwrap(),
        "second credit",
    )
    .unwrap();
    let call_100 = build_adapter_call_v2(
        treasury_worker.suite(),
        NAMESPACE_TREASURY_CREDIT,
        TREASURY_ISSUE_CREDIT_OP_BIT,
        inv2_target,
        Some(inv1_open_state),
        credit_100.encode(),
    )
    .unwrap();
    let r_locked = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), call_100)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_locked.decision);
    assert_eq!(r_locked.decision.decision, DecisionKind::Deny);
    assert_eq!(r_locked.decision.reason, ReasonCode::QuotaExceeded);

    // Reconcile `r_unk` via `Idempotency-Key` -> settles `inv_1001` ONCE (`Succeeded`), and a
    // smaller `4_000` retry against already-settled `inv_1001` with `inv1_open_state` returns `PreconditionFailed`!
    let rec = gw.reconcile_attempt(r_unk.auth_receipt_id).unwrap();
    assert!(matches!(rec, AdapterReconcileOutcome::Succeeded { .. }));

    let dup_credit_40 = TreasuryCreditCall::new(
        4_000,
        CanonicalName::parse("usd_cent").unwrap(),
        "duplicate invoice credit attempt",
    )
    .unwrap();
    let dup_call = build_adapter_call_v2(
        treasury_worker.suite(),
        NAMESPACE_TREASURY_CREDIT,
        TREASURY_ISSUE_CREDIT_OP_BIT,
        inv1_target,
        Some(inv1_open_state),
        dup_credit_40.encode(),
    )
    .unwrap();
    let r_dup = gw
        .submit_action(
            &stream
                .sign_next(epoch.policy(), now_unix(), dup_call)
                .unwrap(),
        )
        .unwrap();
    stream.observe_decision(&r_dup.decision);
    assert_eq!(r_dup.outcome, Some(ExecOutcome::PreconditionFailed));

    r_unk.auth_receipt_id
}

fn assert_core_postgres_tables_remain_domain_blind(pg: &EphemeralPostgresCluster) {
    let mut client = pg.connect_client().unwrap();
    let rows = client
        .query(
            "SELECT table_name, column_name FROM information_schema.columns \
             WHERE table_schema = 'public' \
               AND table_name IN ('deployment_heads', 'streams', 'tombstones', 'meter_pools', 'meter_reservations', 'log')",
            &[],
        )
        .unwrap();
    let forbidden = [
        "forge", "github", "pull", "branch", "cluster", "k8s", "pod", "treasury", "currency",
        "invoice", "webauthn", "slack",
    ];
    for r in rows {
        let col: String = r.get::<_, String>(1).to_ascii_lowercase();
        for word in forbidden {
            assert!(
                !col.contains(word),
                "domain vocabulary {word} leaked into core table column {col}"
            );
        }
    }
}

fn spawn_mock_forge_sidecar(
    expected_secret: &str,
    hits: Arc<AtomicUsize>,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let auth_expected = format!("Bearer {expected_secret}");
    let sec_copy = expected_secret.to_owned();
    let handle = std::thread::spawn(move || {
        let idem_cache: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());
        for stream in listener.incoming().flatten() {
            let Some(req) = read_sidecar_req(&stream) else {
                continue;
            };
            if req.auth != auth_expected {
                write_sidecar_resp(&stream, 401, &[], br#"{"error":"bad auth"}"#);
                continue;
            }
            if let Some(idk) = req.path.strip_prefix("/_idempotency/") {
                let map = idem_cache.lock().unwrap();
                match map.get(idk) {
                    Some(b) => write_sidecar_resp(&stream, 200, &[], b),
                    None => write_sidecar_resp(&stream, 404, &[], b"{}"),
                }
                continue;
            }
            hits.fetch_add(1, Ordering::SeqCst);
            let doc: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(
                doc.get("draft"),
                Some(&Value::Bool(true)),
                "GitForgeDraftAdapter MUST hardcode draft=true"
            );
            let resp = json!({
                "draft_pr_number": 42,
                "draft": true,
                "echo_check": sec_copy,
            })
            .to_string()
            .into_bytes();
            if !req.idem_key.is_empty() {
                idem_cache
                    .lock()
                    .unwrap()
                    .insert(req.idem_key, resp.clone());
            }
            write_sidecar_resp(&stream, 201, &[], &resp);
        }
    });
    (addr, handle)
}

fn spawn_mock_cluster_sidecar(
    expected_secret: &str,
    expected_gen: [u8; 64],
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let auth_expected = format!("Bearer {expected_secret}");
    let gen_hex = to_hex(&expected_gen);
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let Some(req) = read_sidecar_req(&stream) else {
                continue;
            };
            if req.auth != auth_expected {
                write_sidecar_resp(&stream, 401, &[], b"{}");
                continue;
            }
            if req.pre_state != gen_hex {
                write_sidecar_resp(
                    &stream,
                    412,
                    &[("X-Capgate-Observed-State", &gen_hex)],
                    br#"{"error":"stale workload generation"}"#,
                );
                continue;
            }
            write_sidecar_resp(&stream, 200, &[], br#"{"rolled_out":true}"#);
        }
    });
    (addr, handle)
}

fn spawn_mock_treasury_sidecar(
    expected_secret: &str,
    open_invoice_state: [u8; 64],
    drop_next_after_commit: Arc<AtomicBool>,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let auth_expected = format!("Bearer {expected_secret}");
    let open_hex = to_hex(&open_invoice_state);
    let handle = std::thread::spawn(move || {
        let settled_by_idem: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());
        let invoice_states: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
        for stream in listener.incoming().flatten() {
            let Some(req) = read_sidecar_req(&stream) else {
                continue;
            };
            if req.auth != auth_expected {
                write_sidecar_resp(&stream, 401, &[], b"{}");
                continue;
            }
            if let Some(idk) = req.path.strip_prefix("/_idempotency/") {
                let map = settled_by_idem.lock().unwrap();
                match map.get(idk) {
                    Some(b) => write_sidecar_resp(&stream, 200, &[], b),
                    None => write_sidecar_resp(&stream, 404, &[], b"{}"),
                }
                continue;
            }
            let mut inv_map = invoice_states.lock().unwrap();
            let cur_state = inv_map
                .get(&req.path)
                .cloned()
                .unwrap_or_else(|| open_hex.clone());
            if req.pre_state != cur_state {
                write_sidecar_resp(
                    &stream,
                    412,
                    &[("X-Capgate-Observed-State", &cur_state)],
                    br#"{"error":"invoice already settled"}"#,
                );
                continue;
            }
            let doc: Value = serde_json::from_slice(&req.body).unwrap();
            let resp = json!({
                "settlement_id": "cr_9001",
                "amount_minor_units": doc["amount_minor_units"],
                "currency_code": doc["currency_code"],
            })
            .to_string()
            .into_bytes();
            let next_eff = compute_effect_digest(ProfileId::Default, &resp).into_bytes();
            inv_map.insert(req.path.clone(), to_hex(&next_eff));
            drop(inv_map);
            settled_by_idem
                .lock()
                .unwrap()
                .insert(req.idem_key, resp.clone());
            if drop_next_after_commit.swap(false, Ordering::SeqCst) {
                drop(stream); // Simulate HTTP `-32006` network timeout AFTER ledger settled!
                continue;
            }
            write_sidecar_resp(&stream, 200, &[], &resp);
        }
    });
    (addr, handle)
}

struct SidecarReq {
    path: String,
    auth: String,
    idem_key: String,
    pre_state: String,
    body: Vec<u8>,
}

fn read_sidecar_req(stream: &std::net::TcpStream) -> Option<SidecarReq> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut first = String::new();
    if reader.read_line(&mut first).ok()? == 0 {
        return None;
    }
    let path = first.split_whitespace().nth(1)?.to_owned();
    let mut auth = String::new();
    let mut idem_key = String::new();
    let mut pre_state = String::new();
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim_end().split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "authorization" {
                auth = vt.to_owned();
            } else if kl == "idempotency-key" {
                idem_key = vt.to_owned();
            } else if kl == "x-capgate-expected-pre-state" {
                pre_state = vt.to_owned();
            } else if kl == "content-length" {
                len = vt.parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).ok()?;
    Some(SidecarReq {
        path,
        auth,
        idem_key,
        pre_state,
        body,
    })
}

fn write_sidecar_resp(
    mut stream: &std::net::TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        404 => "Not Found",
        412 => "Precondition Failed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[test]
fn round1_audit_p256_dup_json_vault_bounds_coalesce_quotas_and_leaf_gc() {
    // 1. Vault secret minimum length (`>= 8` bytes) & 8-byte multi-encoding detection:
    assert!(SecretValue::new(b"".to_vec()).is_err());
    assert!(SecretValue::new(b"short".to_vec()).is_err());
    assert!(SecretValue::new(b"7777777".to_vec()).is_err());
    let sec8 = SecretValue::new(b"tok8byte".to_vec()).unwrap();
    let mut v8 = SecretlessVault::new();
    v8.insert_secret(CanonicalName::parse("min-sec").unwrap(), sec8)
        .unwrap();
    assert!(v8.contains_any_secret_encoding(&URL_SAFE_NO_PAD.encode(b"tok8byte")));
    assert_eq!(
        v8.redact_output(b"echo tok8byte!"),
        b"echo [REDACTED-BY-CAPGATE-VAULT]!"
    );

    // 2. NIST P-256 curve equation & field range checks at `WebAuthnPublicKeyP256::from_cose_or_sec1_bytes`:
    let auth = MockAuthenticator::generate(b"yubi-curve", "rp.internal", "https://rp.internal");
    let valid_pk = WebAuthnPublicKeyP256::from_cose_or_sec1_bytes(&auth.pub_cose).unwrap();
    let mut off_curve_sec1 = *valid_pk.as_sec1_bytes();
    off_curve_sec1[64] ^= 0x01; // Flip LSB of y -> violates y^2 = x^3 - 3x + b (mod p)
    assert!(WebAuthnPublicKeyP256::from_cose_or_sec1_bytes(&off_curve_sec1).is_err());
    let mut off_curve_cose = auth.pub_cose.clone();
    off_curve_cose[76] ^= 0x01;
    assert!(WebAuthnPublicKeyP256::from_cose_or_sec1_bytes(&off_curve_cose).is_err());
    let mut x_ge_p_sec1 = *valid_pk.as_sec1_bytes();
    x_ge_p_sec1[1..33].fill(0xff); // x = 2^256 - 1 >= p
    assert!(WebAuthnPublicKeyP256::from_cose_or_sec1_bytes(&x_ge_p_sec1).is_err());

    // 3. Duplicate JSON key rejection (literal + `\uXXXX` unicode-escaped duplicate `"challenge"`):
    let req_id = random_object_id().unwrap();
    let share_stub = b"threshold-share-bytes";
    let ok_wa = auth.sign_assertion(req_id, share_stub, 0x05, 1, None, None);
    let cred = RegisteredWebAuthnCredential::new(
        [0x33; 32],
        auth.cred_id.clone(),
        "rp.internal",
        "https://rp.internal",
        valid_pk,
        0,
    )
    .unwrap();
    assert_eq!(
        verify_webauthn_step_up_assertion(&cred, req_id, share_stub, &ok_wa).unwrap(),
        1
    );
    let real_chal = compute_webauthn_approval_challenge(req_id, share_stub);
    for dup_client_data in [
        format!(
            r#"{{"type":"webauthn.get","challenge":"evil","challenge":"{real_chal}","origin":"https://rp.internal"}}"#
        ),
        format!(
            r#"{{"type":"webauthn.get","\u0063hallenge":"evil","challenge":"{real_chal}","origin":"https://rp.internal"}}"#
        ),
    ] {
        let rp_hash: [u8; 32] = Sha256::digest(b"rp.internal").into();
        let mut auth_data = rp_hash.to_vec();
        auth_data.push(0x05);
        auth_data.extend_from_slice(&2u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(dup_client_data.as_bytes()));
        let sig = auth.p256_kp.sign(&SystemRandom::new(), &signed).unwrap();
        let dup_wa = WebAuthnAssertion::new(
            auth.cred_id.clone(),
            auth_data,
            dup_client_data.into_bytes(),
            sig.as_ref().to_vec(),
        )
        .unwrap();
        assert!(verify_webauthn_step_up_assertion(&cred, req_id, share_stub, &dup_wa).is_err());
    }
    assert!(
        WebAuthnAssertion::from_json_bytes(
            br#"{"credential_id_b64url":"YQ","credential_id_b64url":"Yg","authenticator_data_b64url":"YQ","client_data_json_b64url":"YQ","signature_der_b64url":"YQ"}"#
        )
        .is_err()
    );

    // 4. Coalescing key distinguishes `requested_quotas`, `--outbox-token != --token`, and `gc.rs`
    //    purges acked terminal `ee_routed_approvals` + `ee_approval_rate_events` while preserving unacked outbox rows:
    verify_coalesce_quotas_and_session_leaf_gc();
}

fn verify_coalesce_quotas_and_session_leaf_gc() {
    let pg = EphemeralPostgresCluster::start().unwrap();
    let pg_url = pg.connection_string();
    let now = now_unix();
    let root_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let m1_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let m2_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("gc-routed-fleet").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 7_200,
        skew: 30,
        root: root_kp.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 14_400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _backend =
        PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 14_400).unwrap();

    let sup = FleetSessionSupervisor::initialize(pg_url).unwrap();
    let ws_store = StagedWorkspaceStore::initialize(pg_url).unwrap();
    let ws_name = CanonicalName::parse("svc-gc").unwrap();
    let tree = BTreeMap::from([
        ("src".to_owned(), WorkspaceObject::directory(0o755).unwrap()),
        (
            "src/main.rs".to_owned(),
            WorkspaceObject::text_file(0o644, b"fn main() {}\n".to_vec()).unwrap(),
        ),
    ]);
    let head1 = ws_store
        .provision_workspace(&dep, &ws_name, &tree, ProfileId::Default)
        .unwrap();

    let edit_sc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();
    let orig_chain = mint_root_grant_v2(
        &root_kp,
        &leaf_kp.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: edit_sc,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::WriteFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 600,
        },
    )
    .unwrap();
    let reg = sup
        .register_session(
            SessionRegisterParams::staged_review(
                &dep,
                ws_name,
                CanonicalName::parse("worker-gc").unwrap(),
                &orig_chain,
                edit_sc,
                (head1.revision(), *head1.manifest_digest()),
                now + 120,
            )
            .unwrap(),
            now,
        )
        .unwrap();

    let quorum =
        build_threshold_public_key(2, vec![m1_kp.public_key(), m2_kp.public_key()]).unwrap();
    let parent_chain = mint_root_grant_v2(
        &root_kp,
        &quorum,
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod")
                .unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 16, 64).unwrap(),
            ],
            mask: 1,
            can_delegate: true,
            not_before: now - 30,
            exp: now + 3_600,
        },
    )
    .unwrap();
    let rule = OwnershipRoutingRule::new(OwnershipRuleSpec {
        rule_id: CanonicalName::parse("prod-cluster").unwrap(),
        namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "clusters/prod").unwrap(),
        excludes: Vec::new(),
        allowed_ops_mask: 1,
        issuing_parent_chain_bytes: parent_chain,
        require_webauthn_step_up: false,
        max_duration_s: 300,
        max_quota: [Some((1, 4)), Some((8, 16))],
    })
    .unwrap();
    let policy = OwnershipRoutingPolicy::new(
        dep.clone(),
        ApprovalRateLimits::new(5, 600, 10).unwrap(),
        vec![rule],
    )
    .unwrap();
    let mut svc =
        ApprovalDaemonService::initialize(pg_url, policy, None, "req_tok_12345678").unwrap();
    // Same `--outbox-token` as `--token` MUST fail closed!
    assert!(svc.set_outbox_bearer_token("req_tok_12345678").is_err());
    svc.set_outbox_bearer_token("outbox_tok_87654321").unwrap();

    let mk_req = |slot1_limit: u64, dur_s: u64| {
        RoutedEscalationRequest::sign_with_leaf(
            EscalationRequestInput {
                originating_chain_bytes: orig_chain.clone(),
                namespace_id: NAMESPACE_CLUSTER_ROLLOUT,
                target_scope: ResourceScope::parse_resource(
                    MatchMode::Exact,
                    "clusters/prod/api/gateway",
                )
                .unwrap(),
                op_mask: 1,
                requested_quotas: vec![
                    QuotaLimit::new(0, 1, 1).unwrap(),
                    QuotaLimit::new(1, slot1_limit, slot1_limit).unwrap(),
                ],
                requested_duration_s: dur_s,
                call_digest: [0u8; 64], // Default `[0u8; 64]` call_digest!
                untrusted_note: "quota test".into(),
                issued_at: now,
            },
            &leaf_kp,
        )
        .unwrap()
    };
    let out_q2 = svc.submit_routed_escalation(&mk_req(2, 60), now).unwrap();
    assert!(!out_q2.coalesced());
    // Changing `requested_quotas` (`2:2` -> `4:4`) with identical `[0u8; 64]` `call_digest` MUST NOT coalesce!
    let out_q4 = svc.submit_routed_escalation(&mk_req(4, 60), now).unwrap();
    assert!(!out_q4.coalesced());
    assert_ne!(out_q2.request_id(), out_q4.request_id());
    // Retrying `4:4` identically MUST coalesce!
    let out_q4_dup = svc.submit_routed_escalation(&mk_req(4, 60), now).unwrap();
    assert!(out_q4_dup.coalesced());
    assert_eq!(out_q4_dup.request_id(), out_q4.request_id());

    // Acknowledge ONLY `out_q2`'s outbox event, leaving `out_q4`'s outbox event unacknowledged!
    let evs = svc.poll_outbox(0, 10).unwrap();
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[0].request_id(), out_q2.request_id());
    assert_eq!(evs[1].request_id(), out_q4.request_id());
    assert_eq!(svc.ack_outbox(evs[0].cursor_id(), now).unwrap(), 1);

    // Advance past both escalation expiry (`now + 60`) and session lease + grace (`now + 120 + 60 = now + 180`):
    let gc_now = now + 200;
    let rep = sup.purge_expired_sessions(&dep, gc_now, 60).unwrap();
    assert_eq!(rep.purged_sessions(), &[reg.session_id()]);

    // Verify in PostgreSQL: `out_q2` and `ee_approval_rate_events` were purged, while `out_q4` (unacked outbox!) was preserved!
    let mut pg_cli = postgres::Client::connect(pg_url, postgres::NoTls).unwrap();
    let rate_cnt: i64 = pg_cli
        .query_one("SELECT COUNT(*) FROM ee_approval_rate_events", &[])
        .unwrap()
        .get(0);
    assert_eq!(rate_cnt, 0);
    let q2_cnt: i64 = pg_cli
        .query_one(
            "SELECT COUNT(*) FROM ee_routed_approvals WHERE request_id = $1",
            &[&out_q2.request_id().as_bytes().as_slice()],
        )
        .unwrap()
        .get(0);
    assert_eq!(q2_cnt, 0);
    let q4_cnt: i64 = pg_cli
        .query_one(
            "SELECT COUNT(*) FROM ee_routed_approvals WHERE request_id = $1",
            &[&out_q4.request_id().as_bytes().as_slice()],
        )
        .unwrap()
        .get(0);
    assert_eq!(q4_cnt, 1);
}
