//! End-to-end multi-replica PostgreSQL fleet state, secretless HTTP & SQL warehouse connectors,
//! networked `ThresholdV1` approval coordinator, contention/no-double-spend negative controls,
//! and pure Apache-2.0 vendor-independent offline verification (`EE Spec 0001 §5`).

use capgate_crypto::{KeyPair, TombstoneKey, random_object_id};
use capgate_ee_broker::{
    ApprovalState, AuthInjectionScheme, HttpBrokerRequest, NAMESPACE_HTTP_BROKER,
    NAMESPACE_SQL_WAREHOUSE, PinnedServiceRoute, RowMeteredSqlAdapter, SecretValue,
    SecretlessHttpBrokerAdapter, SecretlessVault, SqlColumn, SqlWarehouseRequest,
    ThresholdApprovalCoordinator,
};
use capgate_ee_postgres::{EphemeralPostgresCluster, PostgresBackendOptions, PostgresStateBackend};
use capgate_protocol::{
    CanonicalName, DecisionKind, DelegationChain, Deployment, EnforcementMode, ExecOutcome,
    MatchMode, ObjectId, ProfileId, QuotaLimit, ReasonCode, ResourceScope, SCHEMA_VERSION_V2,
    SuiteId, to_hex,
};
use capgate_runtime::{
    AdapterReconcileOutcome, AnchoredClock, EvaluatorBackend, Gateway, GatewayServer, StateBackend,
    WorkspaceExecutor,
};
use capgate_sdk::{
    CallerClient, CustodyEpochInput, GrantV2Params, Provisioning, ReceiptBundle,
    VerificationRequirements, assemble_threshold_intent, attenuate_grant_v2, build_adapter_call_v2,
    build_threshold_public_key, init_custody_dir, mint_root_grant_v2,
    prepare_threshold_root_grant_v2, sign_revoke_submission, sign_threshold_intent_share,
    sign_typed_action, verify_event_stream_continuity,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const UPSTREAM_BEARER_SECRET: &str = "ghs_live_super_secret_enterprise_token_998877";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let id = random_object_id().unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", &to_hex(id.as_bytes())[..12]));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws")).unwrap();
    dir
}

fn open_pg_gateway(
    pg_url: &str,
    deployment: Deployment,
    options: PostgresBackendOptions,
    gw_kp: &KeyPair,
    ws_dir: &Path,
) -> Gateway<PostgresStateBackend> {
    let backend =
        PostgresStateBackend::connect_replica_with_options(pg_url, deployment, options).unwrap();
    let epoch = backend.current_epoch().unwrap();
    let hwm = backend.clock_high_water().unwrap();
    let clock = AnchoredClock::from_system_checked(hwm).unwrap();
    let gw_copy = KeyPair::from_secret_bytes(&gw_kp.to_secret_bytes()).unwrap();
    let exec = WorkspaceExecutor::open(ws_dir, epoch.policy().mode, "ee-ws").unwrap();
    Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_copy,
        exec,
        clock,
    )
    .unwrap()
}

#[test]
fn postgres_tables_contain_zero_provider_specific_columns() {
    let cluster = EphemeralPostgresCluster::start().unwrap();
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("ee.schema.audit").unwrap(),
        workspace: ObjectId::from_bytes([0x11; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep,
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _pg =
        PostgresStateBackend::provision(cluster.connection_string(), &epoch, now - 300, now + 3600)
            .unwrap();

    let mut client = cluster.connect_client().unwrap();
    let rows = client
        .query(
            "SELECT table_name, column_name FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name IN \
             ('deployment_heads','streams','tombstones','meter_pools','meter_reservations','log')",
            &[],
        )
        .unwrap();
    assert!(!rows.is_empty());
    let forbidden = [
        "http", "github", "stripe", "sql", "url", "header", "secret", "token", "table", "row",
    ];
    for r in rows {
        let col: String = r.get(1);
        for word in forbidden {
            assert!(
                !col.contains(word),
                "provider noun {word:?} leaked into core fleet state column {col:?}"
            );
        }
    }
}

#[test]
fn multi_replica_contention_no_double_spend_and_negative_fault_control() {
    let cluster = EphemeralPostgresCluster::start().unwrap();
    let dir = temp_test_dir("cg-ee-race");
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let lead = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let worker_a = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let worker_b = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();

    // 1. POSITIVE MULTI-REPLICA CONTENTION GATE (SELECT ... FOR UPDATE enabled):
    let dep = Deployment {
        audience: CanonicalName::parse("ee.fleet.race").unwrap(),
        workspace: ObjectId::from_bytes([0x22; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _ =
        PostgresStateBackend::provision(cluster.connection_string(), &epoch, now - 300, now + 3600)
            .unwrap();
    let _ = RowMeteredSqlAdapter::initialize(cluster.connection_string()).unwrap();

    let (lead_chain, chain_a, chain_b, lead_tk) =
        mint_shared_200_unit_tree(&dep, &root, &lead, &worker_a, &worker_b, now);
    let sub_a = build_150_unit_sql_sub(&chain_a, &worker_a, epoch.policy(), 1, now, "row_a");
    let sub_b = build_150_unit_sql_sub(&chain_b, &worker_b, epoch.policy(), 1, now, "row_b");
    let rev_lead = sign_revoke_submission(&lead_chain, 0, &root, epoch.policy(), now).unwrap();

    let barrier = Arc::new(Barrier::new(3));
    let pg_url = cluster.connection_string().to_owned();
    let ws = dir.join("ws");
    let mut gw_a = open_pg_gateway(
        &pg_url,
        dep.clone(),
        PostgresBackendOptions::production().unwrap(),
        &gw_kp,
        &ws,
    );
    gw_a.register_adapter(Arc::new(RowMeteredSqlAdapter::connect(&pg_url)))
        .unwrap();
    let mut gw_b = open_pg_gateway(
        &pg_url,
        dep.clone(),
        PostgresBackendOptions::production().unwrap(),
        &gw_kp,
        &ws,
    );
    gw_b.register_adapter(Arc::new(RowMeteredSqlAdapter::connect(&pg_url)))
        .unwrap();
    let mut gw_rev = open_pg_gateway(
        &pg_url,
        dep.clone(),
        PostgresBackendOptions::production().unwrap(),
        &gw_kp,
        &ws,
    );

    let b_a = Arc::clone(&barrier);
    let t_a = std::thread::spawn(move || {
        b_a.wait();
        gw_a.submit_action(&sub_a).unwrap()
    });
    let b_b = Arc::clone(&barrier);
    let t_b = std::thread::spawn(move || {
        b_b.wait();
        gw_b.submit_action(&sub_b).unwrap()
    });
    let b_rev = Arc::clone(&barrier);
    let t_rev = std::thread::spawn(move || {
        b_rev.wait();
        gw_rev.submit_revoke(&rev_lead).unwrap()
    });

    let res_a = t_a.join().unwrap();
    let res_b = t_b.join().unwrap();
    let res_rev = t_rev.join().unwrap();
    assert_eq!(res_rev.decision.decision, DecisionKind::RevokedAck);

    let allows = [res_a.decision.decision, res_b.decision.decision]
        .into_iter()
        .filter(|&d| d == DecisionKind::Allow)
        .count();
    assert!(
        allows <= 1,
        "two concurrent 150-unit calls must NEVER both allow against a 200-unit ancestor pool"
    );

    let inspector = PostgresStateBackend::connect_replica(&pg_url, dep.clone()).unwrap();
    let counts = inspector.quota_usage(&lead_tk).unwrap();
    assert!(counts.settled[1] + counts.reserved[1] <= 200);

    // 2. FAULT-INJECTED NEGATIVE CONTROL (omitting `deployment_heads ... FOR UPDATE`):
    let fault_broken = exercise_unlocked_head_fault_control(
        &pg_url,
        (&root, &gw_kp, &lead, &worker_a, &worker_b),
        &dir.join("ws"),
        now,
    );
    assert!(
        fault_broken,
        "omitting deployment_heads FOR UPDATE MUST fail under multi-replica contention"
    );
    let _ = fs::remove_dir_all(&dir);
}

fn exercise_unlocked_head_fault_control(
    pg_url: &str,
    keys: (&KeyPair, &KeyPair, &KeyPair, &KeyPair, &KeyPair),
    ws_dir: &Path,
    now: u64,
) -> bool {
    let (root, gw_kp, lead, worker_a, worker_b) = keys;
    for round in 0..8u8 {
        let dep = Deployment {
            audience: CanonicalName::parse(&format!("ee.fault.r{round}")).unwrap(),
            workspace: ObjectId::from_bytes([0x30 + round; 16]).unwrap(),
        };
        let epoch = Provisioning {
            deployment: dep.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 86_400,
            skew: 30,
            root: root.public_key(),
            gateway: gw_kp.public_key(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }
        .build_with_schema(SCHEMA_VERSION_V2)
        .unwrap();
        let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 3600).unwrap();
        let (_, chain_a, chain_b, lead_tk) =
            mint_shared_200_unit_tree(&dep, root, lead, worker_a, worker_b, now);
        let sub_a = build_150_unit_sql_sub(&chain_a, worker_a, epoch.policy(), 1, now, "fa");
        let sub_b = build_150_unit_sql_sub(&chain_b, worker_b, epoch.policy(), 1, now, "fb");
        let mut gw_ua = open_pg_gateway(
            pg_url,
            dep.clone(),
            PostgresBackendOptions::without_head_lock_for_fault_test(
                ObjectId::from_bytes([0xa1; 16]).unwrap(),
            ),
            gw_kp,
            ws_dir,
        );
        gw_ua
            .register_adapter(Arc::new(RowMeteredSqlAdapter::connect(pg_url)))
            .unwrap();
        let mut gw_ub = open_pg_gateway(
            pg_url,
            dep.clone(),
            PostgresBackendOptions::without_head_lock_for_fault_test(
                ObjectId::from_bytes([0xb2; 16]).unwrap(),
            ),
            gw_kp,
            ws_dir,
        );
        gw_ub
            .register_adapter(Arc::new(RowMeteredSqlAdapter::connect(pg_url)))
            .unwrap();
        let bar = Arc::new(Barrier::new(2));
        let bar_a = Arc::clone(&bar);
        let ha = std::thread::spawn(move || {
            bar_a.wait();
            gw_ua.submit_action(&sub_a)
        });
        let bar_b = Arc::clone(&bar);
        let hb = std::thread::spawn(move || {
            bar_b.wait();
            gw_ub.submit_action(&sub_b)
        });
        let ra = ha.join().unwrap();
        let rb = hb.join().unwrap();
        if ra.is_err() || rb.is_err() {
            return true;
        }
        if let Ok(insp) = PostgresStateBackend::connect_replica(pg_url, dep)
            && let Ok(q) = insp.quota_usage(&lead_tk)
            && q.settled[1] + q.reserved[1] > 200
        {
            return true;
        }
    }
    false
}

fn mint_shared_200_unit_tree(
    dep: &Deployment,
    root: &KeyPair,
    lead: &KeyPair,
    worker_a: &KeyPair,
    worker_b: &KeyPair,
    now: u64,
) -> (Vec<u8>, DelegationChain, DelegationChain, TombstoneKey) {
    let scope = ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/race").unwrap();
    let lead_raw = mint_root_grant_v2(
        root,
        &lead.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_SQL_WAREHOUSE,
            scope,
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 150, 200).unwrap(),
            ],
            mask: 3,
            can_delegate: true,
            not_before: now - 60,
            exp: now + 600,
        },
    )
    .unwrap();
    let lead_parsed = DelegationChain::decode_exact(&lead_raw).unwrap();
    let lead_tk = TombstoneKey::from_hop(dep, root.kid(), lead_parsed.hops()[0].body());
    let mk_leaf = |worker: &KeyPair| {
        let raw = attenuate_grant_v2(
            lead,
            &lead_raw,
            &worker.public_key(),
            GrantV2Params {
                namespace_id: NAMESPACE_SQL_WAREHOUSE,
                scope,
                excludes: vec![],
                quotas: vec![
                    QuotaLimit::new(0, 1, 5).unwrap(),
                    QuotaLimit::new(1, 150, 150).unwrap(),
                ],
                mask: 3,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 300,
            },
        )
        .unwrap();
        DelegationChain::decode_exact(&raw).unwrap()
    };
    (
        lead_raw.clone(),
        mk_leaf(worker_a),
        mk_leaf(worker_b),
        lead_tk,
    )
}

fn build_150_unit_sql_sub(
    chain: &DelegationChain,
    leaf: &KeyPair,
    policy: &capgate_protocol::PolicyRecord,
    seq: u64,
    now: u64,
    row_key: &str,
) -> Vec<u8> {
    let req = SqlWarehouseRequest::UpsertRow {
        row_key: row_key.to_owned(),
        fields: vec![(SqlColumn::parse("amount").unwrap(), "150".to_owned())],
        metered_units: 150,
    };
    let call = build_adapter_call_v2(
        leaf.suite(),
        NAMESPACE_SQL_WAREHOUSE,
        1,
        ResourceScope::parse_resource(MatchMode::Exact, "warehouses/race/ledger").unwrap(),
        None,
        req.encode().unwrap(),
    )
    .unwrap();
    sign_typed_action(chain, leaf, policy, seq, now, call).unwrap()
}

#[test]
fn multi_replica_two_connectors_threshold_approval_reconcile_and_pure_oss_offline_verify() {
    let cluster = EphemeralPostgresCluster::start().unwrap();
    let dir = temp_test_dir("cg-ee-e2e");
    let now = now_unix();
    let (http_addr, _upstream_handle) = spawn_mock_upstream_http_service();

    let root_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_q =
        build_threshold_public_key(2, vec![root_a.public_key(), root_b.public_key()]).unwrap();
    // Use `SuiteId::Cnsa2MlDsa87` (SHA-384) as `ReceiptSigner` under `ProfileId::Default` (SHA-512
    // commitment_suite) to prove `reconcile_attempt` hashes `output_digest` with `gateway_key.suite()`!
    let gw_kp = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();

    let owner_1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let owner_2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let owner_3 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let owners_q = build_threshold_public_key(
        2,
        vec![
            owner_1.public_key(),
            owner_2.public_key(),
            owner_3.public_key(),
        ],
    )
    .unwrap();

    let http_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let sql_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("ee.prod.fleet").unwrap(),
        workspace: ObjectId::from_bytes([0x55; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root_q.clone(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let pg_url = cluster.connection_string();
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 3600).unwrap();

    // Mint two root v2 grants signed by 2-of-2 `ThresholdV1` root to 2-of-3 `ThresholdV1` owners:
    //   1) HTTP service broker (`ns = 2`, ceiling = 120 units)
    //   2) SQL warehouse (`ns = 3`, ceiling = 100 rows/units)
    let http_parent_raw = mint_threshold_root_v2(
        &root_q,
        (&root_a, &root_b),
        &owners_q,
        &dep,
        (
            NAMESPACE_HTTP_BROKER,
            "services/forge/acme",
            "services/forge/acme/secrets",
            [80, 120],
        ),
        now,
    );
    let sql_parent_raw = mint_threshold_root_v2(
        &root_q,
        (&root_a, &root_b),
        &owners_q,
        &dep,
        (
            NAMESPACE_SQL_WAREHOUSE,
            "warehouses/analytics/core",
            "warehouses/analytics/core/pii",
            [50, 100],
        ),
        now,
    );

    // Networked `ThresholdApprovalCoordinator`:
    //   - First verify early `FinalDenied` when 2 of 3 members reject!
    //   - Then approve `http_worker` and `sql_worker` via 2-of-3 detached co-signing!
    let coord = ThresholdApprovalCoordinator::initialize(pg_url).unwrap();
    let rejected_req = coord
        .submit_escalation(
            &dep,
            &http_parent_raw,
            &http_worker.public_key(),
            GrantV2Params {
                namespace_id: NAMESPACE_HTTP_BROKER,
                scope: ResourceScope::parse_resource(
                    MatchMode::PrefixSubtree,
                    "services/forge/acme/issues",
                )
                .unwrap(),
                excludes: vec![],
                quotas: vec![
                    QuotaLimit::new(0, 1, 5).unwrap(),
                    QuotaLimit::new(1, 60, 100).unwrap(),
                ],
                mask: 3,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 300,
            },
            [0xaa; 64],
            (now, now + 120),
        )
        .unwrap();
    assert!(matches!(
        coord.record_rejection(rejected_req, &owner_1, now).unwrap(),
        ApprovalState::Pending { rejections: 1, .. }
    ));
    assert_eq!(
        coord.record_rejection(rejected_req, &owner_2, now).unwrap(),
        ApprovalState::FinalDenied { rejections: 2 }
    );

    let http_chain = approve_worker_escalation(
        &coord,
        &dep,
        &http_parent_raw,
        &http_worker.public_key(),
        (&owner_1, &owner_3),
        (
            NAMESPACE_HTTP_BROKER,
            "services/forge/acme/issues",
            [60, 100],
        ),
        now,
    );
    let sql_chain = approve_worker_escalation(
        &coord,
        &dep,
        &sql_parent_raw,
        &sql_worker.public_key(),
        (&owner_2, &owner_3),
        (
            NAMESPACE_SQL_WAREHOUSE,
            "warehouses/analytics/core",
            [50, 90],
        ),
        now,
    );

    // Configure SecretlessVault + two distinct active-active gateway replicas (`gw1` and `gw2`):
    let mut vault = SecretlessVault::new();
    let sec_id = CanonicalName::parse("forge-prod-token").unwrap();
    vault
        .insert_secret(
            sec_id.clone(),
            SecretValue::new(UPSTREAM_BEARER_SECRET.as_bytes().to_vec()).unwrap(),
        )
        .unwrap();
    vault
        .register_route(
            PinnedServiceRoute::new(
                NAMESPACE_HTTP_BROKER,
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "services/forge/acme")
                    .unwrap(),
                &http_addr,
                "/api/acme",
                AuthInjectionScheme::BearerToken,
                sec_id,
            )
            .unwrap(),
        )
        .unwrap();
    let vault = Arc::new(vault);
    let sql_adapter_1 = Arc::new(RowMeteredSqlAdapter::initialize(pg_url).unwrap());
    let sql_adapter_2 = Arc::new(RowMeteredSqlAdapter::initialize(pg_url).unwrap());

    let mut gw1 = open_pg_gateway(
        pg_url,
        dep.clone(),
        PostgresBackendOptions::production().unwrap(),
        &gw_kp,
        &dir.join("ws"),
    );
    gw1.register_adapter(Arc::new(SecretlessHttpBrokerAdapter::new(
        Arc::clone(&vault),
        Duration::from_secs(3),
    )))
    .unwrap();
    gw1.register_adapter(sql_adapter_1.clone()).unwrap();

    let mut gw2 = open_pg_gateway(
        pg_url,
        dep.clone(),
        PostgresBackendOptions::production().unwrap(),
        &gw_kp,
        &dir.join("ws"),
    );
    gw2.register_adapter(Arc::new(SecretlessHttpBrokerAdapter::new(
        Arc::clone(&vault),
        Duration::from_secs(3),
    )))
    .unwrap();
    gw2.register_adapter(sql_adapter_2.clone()).unwrap();

    // 1. Replica 1 executes secretless HTTP POST (60 units) -> secret injected, echoed secret REDACTED!
    let http_req = HttpBrokerRequest::new(60, br#"{"title":"release-v0.2"}"#.to_vec()).unwrap();
    let http_call = build_adapter_call_v2(
        http_worker.suite(),
        NAMESPACE_HTTP_BROKER,
        1,
        ResourceScope::parse_resource(MatchMode::Exact, "services/forge/acme/issues/create")
            .unwrap(),
        None,
        http_req.encode(),
    )
    .unwrap();
    let r_http = gw1
        .submit_action(
            &sign_typed_action(&http_chain, &http_worker, epoch.policy(), 1, now, http_call)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(r_http.decision.decision, DecisionKind::Allow);
    assert_eq!(r_http.outcome, Some(ExecOutcome::Succeeded));
    let out_txt = String::from_utf8(r_http.output.unwrap()).unwrap();
    assert!(out_txt.contains("\"created\":true"));
    assert!(out_txt.contains("[REDACTED-BY-CAPGATE-VAULT]"));
    assert!(!out_txt.contains(UPSTREAM_BEARER_SECRET));

    // 2. Replica 1 executes SQL Warehouse UpsertRow (30 units, create-only CAS `[0; 64]`) -> Succeeded!
    let orders_tbl =
        ResourceScope::parse_resource(MatchMode::Exact, "warehouses/analytics/core/orders")
            .unwrap();
    let upsert_1 = SqlWarehouseRequest::UpsertRow {
        row_key: "ord_01".to_owned(),
        fields: vec![(SqlColumn::parse("status").unwrap(), "paid".to_owned())],
        metered_units: 30,
    };
    let c_sql1 = build_adapter_call_v2(
        sql_worker.suite(),
        NAMESPACE_SQL_WAREHOUSE,
        1,
        orders_tbl,
        Some([0u8; 64]),
        upsert_1.encode().unwrap(),
    )
    .unwrap();
    let r_sql1 = gw1
        .submit_action(
            &sign_typed_action(&sql_chain, &sql_worker, epoch.policy(), 1, now, c_sql1).unwrap(),
        )
        .unwrap();
    assert_eq!(r_sql1.outcome, Some(ExecOutcome::Succeeded));

    // 3. Replica 2 executes SQL Warehouse UpsertRow (40 units) with injected post-commit reply drop
    //    -> `ExecOutcome::Unknown` locks 40 units (`30 + 40 = 70 / 90`), blocking a 30-unit call!
    sql_adapter_2.inject_post_commit_drop_once();
    let upsert_2 = SqlWarehouseRequest::UpsertRow {
        row_key: "ord_02".to_owned(),
        fields: vec![(SqlColumn::parse("status").unwrap(), "shipped".to_owned())],
        metered_units: 40,
    };
    let c_sql2 = build_adapter_call_v2(
        sql_worker.suite(),
        NAMESPACE_SQL_WAREHOUSE,
        1,
        orders_tbl,
        None,
        upsert_2.encode().unwrap(),
    )
    .unwrap();
    let r_sql2 = gw2
        .submit_action(
            &sign_typed_action(&sql_chain, &sql_worker, epoch.policy(), 2, now, c_sql2).unwrap(),
        )
        .unwrap();
    assert_eq!(r_sql2.outcome, Some(ExecOutcome::Unknown));

    // Replica 1 reconciles `r_sql2.auth_receipt_id` by `idempotency_key` -> settles the 40 units!
    let rec_out = gw1.reconcile_attempt(r_sql2.auth_receipt_id).unwrap();
    assert!(matches!(rec_out, AdapterReconcileOutcome::Succeeded { .. }));

    // 4. Replica 2 bounded `SelectBounded` (20 rows) reads back both committed rows!
    let sel = SqlWarehouseRequest::SelectBounded {
        columns: vec![SqlColumn::parse("status").unwrap()],
        filter_key_prefix: Some("ord_".to_owned()),
        max_rows: 20,
    };
    let c_sel = build_adapter_call_v2(
        sql_worker.suite(),
        NAMESPACE_SQL_WAREHOUSE,
        0,
        orders_tbl,
        None,
        sel.encode().unwrap(),
    )
    .unwrap();
    let r_sel = gw2
        .submit_action(
            &sign_typed_action(&sql_chain, &sql_worker, epoch.policy(), 3, now, c_sel).unwrap(),
        )
        .unwrap();
    assert_eq!(r_sel.outcome, Some(ExecOutcome::Succeeded));
    let rows_txt = String::from_utf8(r_sel.output.unwrap()).unwrap();
    assert!(rows_txt.contains("ord_01") && rows_txt.contains("ord_02"));

    // 5. Threshold owners revoke `http_worker`'s attenuated hop on Replica 2 -> Replica 1 denies!
    let rev_intent = capgate_sdk::prepare_threshold_revocation(
        &owners_q,
        http_chain.raw(),
        1,
        epoch.policy(),
        now,
    )
    .unwrap();
    let rev_s1 = sign_threshold_intent_share(&rev_intent, &owner_1).unwrap();
    let rev_s2 = sign_threshold_intent_share(&rev_intent, &owner_2).unwrap();
    let rev_bytes = assemble_threshold_intent(&rev_intent, &[rev_s1, rev_s2]).unwrap();
    let r_rev = gw2.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(r_rev.decision.decision, DecisionKind::RevokedAck);

    let denied_call = build_adapter_call_v2(
        http_worker.suite(),
        NAMESPACE_HTTP_BROKER,
        0,
        ResourceScope::parse_resource(MatchMode::Exact, "services/forge/acme/issues/list").unwrap(),
        None,
        HttpBrokerRequest::new(5, vec![]).unwrap().encode(),
    )
    .unwrap();
    let r_denied = gw1
        .submit_action(
            &sign_typed_action(
                &http_chain,
                &http_worker,
                epoch.policy(),
                2,
                now,
                denied_call,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(r_denied.decision.decision, DecisionKind::Deny);
    assert_eq!(r_denied.decision.reason, ReasonCode::Revoked);

    // 6. Final checkpoint + canonical open export + PURE APACHE-2.0 CLI OFFLINE VERIFICATION!
    let (cp_idx, cp_hash) = gw1.append_checkpoint().unwrap();
    let incident = dir.join("incident");
    fs::create_dir_all(&incident).unwrap();
    let jsonl = incident.join("audit.jsonl");
    let sidecar = incident.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    fs::write(&anchor, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw2.store().export_bundle(&jsonl, &sidecar).unwrap();

    let custody = dir.join("custody");
    init_custody_dir(
        &dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();

    // SDK deterministic cost-verifier + mixed-suite reconciled `investigate` check (zero `ee/` DB access):
    let reconciled_out_path = dir.join("reconciled_ord_02.out");
    let reconciled_out_bytes = b"{\"upserted\":\"ord_02\"}\n".to_vec();
    fs::write(&reconciled_out_path, &reconciled_out_bytes).unwrap();
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let inv = bundle
        .investigate(
            &dep,
            reqs,
            BTreeMap::from([(r_sql2.auth_receipt_id, reconciled_out_bytes)]),
        )
        .unwrap();
    assert!(
        inv.report()
            .verified_output_ids
            .contains(&r_sql2.auth_receipt_id)
    );
    let rep = bundle
        .verify_with_cost_verifiers(
            &dep,
            reqs,
            BTreeMap::from([
                (
                    NAMESPACE_HTTP_BROKER,
                    SecretlessHttpBrokerAdapter::cost_verifier(),
                ),
                (
                    NAMESPACE_SQL_WAREHOUSE,
                    RowMeteredSqlAdapter::cost_verifier(),
                ),
            ]),
        )
        .unwrap();
    assert_eq!(rep.allowed_count, 4);
    assert_eq!(rep.denied_count, 1);
    assert_eq!(rep.revoked_count, 1);
    assert_eq!(rep.reconciled_count, 1);
    assert_eq!(rep.succeeded_count, 4);
    assert_eq!(rep.unknown_count, 0);
    assert!(
        !rep.host_assertions
            .iter()
            .any(|s| s.contains("adapter_cost"))
    );

    // Pure Apache-2.0 `capgate` binary invocation (built from root workspace, zero `ee/` code!):
    verify_bundle_with_pure_oss_capgate_cli(
        &dep,
        &incident,
        &custody,
        (r_sql2.auth_receipt_id, &reconciled_out_path),
    );

    // Tamper with `meter_pools` directly in PostgreSQL -> `connect_replica` & `export_bundle` MUST fail closed!
    let mut pg_tamper = cluster.connect_client().unwrap();
    let dep_b = dep.to_bytes();
    pg_tamper
        .execute(
            "DELETE FROM meter_pools WHERE deployment_bytes = $1",
            &[&dep_b.as_slice()],
        )
        .unwrap();
    assert!(PostgresStateBackend::connect_replica(pg_url, dep.clone()).is_err());
    assert!(
        gw2.store()
            .export_bundle(&dir.join("tampered.jsonl"), &dir.join("tampered.sidecar"))
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_replica_unix_socket_event_stream_and_crash_recovery() {
    use std::os::unix::fs::PermissionsExt;
    let cluster = EphemeralPostgresCluster::start().unwrap();
    let dir = temp_test_dir("cg-ee-sock");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("ee.sock.events").unwrap(),
        workspace: ObjectId::from_bytes([0x77; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let pg_url = cluster.connection_string().to_owned();
    let _ = PostgresStateBackend::provision(&pg_url, &epoch, now - 300, now + 3600).unwrap();
    let _ = RowMeteredSqlAdapter::initialize(&pg_url).unwrap();

    let chain_raw = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_SQL_WAREHOUSE,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/race")
                .unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 150, 200).unwrap(),
            ],
            mask: 3,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_raw).unwrap();

    let sock_path = dir.join("ee.sock");
    let events_path = dir.join("events.jsonl");
    let gw_pub = gw_kp.public_key();
    let rep_a_id = ObjectId::from_bytes([0x99; 16]).unwrap();

    let mut gw = open_pg_gateway(
        &pg_url,
        dep.clone(),
        PostgresBackendOptions::for_replica(rep_a_id),
        &gw_kp,
        &dir.join("ws"),
    );
    let sql_ad = Arc::new(RowMeteredSqlAdapter::connect(&pg_url));
    sql_ad.inject_post_commit_drop_once();
    gw.register_adapter(sql_ad).unwrap();
    let server = GatewayServer::bind_backend(&gw, &sock_path, 0o600)
        .unwrap()
        .with_event_stream_backend(&gw, &events_path)
        .unwrap();

    let sock_c = sock_path.clone();
    let policy_c = epoch.policy().clone();
    let dep_c = dep.clone();
    let handle = std::thread::spawn(move || {
        server.serve_backend(&mut gw, Some(2)).unwrap();
        let rec_id = {
            let mut c = cluster_receipt_id(&pg_url, &dep_c);
            c.pop().unwrap()
        };
        let out = gw.reconcile_attempt(rec_id).unwrap();
        assert!(matches!(out, AdapterReconcileOutcome::Succeeded { .. }));
        gw.append_checkpoint().unwrap();
        server.flush_pending_events_checked(&gw).unwrap();
    });

    let mut client = CallerClient::connect(&sock_c, &gw_pub, &leaf).unwrap();
    let next = client.next_seq(&chain_raw).unwrap();
    assert_eq!(next, 1);
    let sub1 = build_150_unit_sql_sub(&chain, &leaf, &policy_c, 1, now, "ev_row_1");
    let rep1 = client.submit_action(&sub1).unwrap();
    assert_eq!(rep1.outcome, Some(ExecOutcome::Unknown));

    cluster.join_handle(handle);
    let events_raw = fs::read_to_string(&events_path).unwrap();
    assert!(events_raw.contains("\"kind\":\"reconcile\""));
    assert!(events_raw.contains("\"kind\":\"checkpoint\""));
    let ev_summary = verify_event_stream_continuity(&events_raw, &dep, &gw_pub).unwrap();
    assert!(ev_summary.anchored_by_final_checkpoint);
    assert_eq!(ev_summary.checkpoints_verified, 1);
    assert_eq!(ev_summary.events_verified, 5);

    // Crashed-replica `recover_incomplete` isolation: simulate a crashed `CLAIMED` attempt owned
    // by `rep_a_id`, prove sibling Replica B remains unblocked (`has_incomplete_attempts == false`),
    // and prove reconnecting as `rep_a_id` recovers the crashed attempt to `Unknown`!
    inject_crashed_claimed_attempt(
        cluster.connection_string(),
        &dep,
        rep_a_id,
        &chain,
        &leaf,
        epoch.policy(),
        now,
    );
    let mut live_sib_gw = open_pg_gateway(
        cluster.connection_string(),
        dep.clone(),
        PostgresBackendOptions::for_replica(ObjectId::from_bytes([0x88; 16]).unwrap()),
        &gw_kp,
        &dir.join("ws"),
    );
    live_sib_gw
        .register_adapter(Arc::new(RowMeteredSqlAdapter::connect(
            cluster.connection_string(),
        )))
        .unwrap();
    assert!(
        !live_sib_gw
            .store()
            .admission_state()
            .unwrap()
            .has_incomplete_attempts
    );

    let mut crashed_gw = open_pg_gateway(
        cluster.connection_string(),
        dep.clone(),
        PostgresBackendOptions::for_replica(rep_a_id),
        &gw_kp,
        &dir.join("ws"),
    );
    assert!(
        crashed_gw
            .store()
            .admission_state()
            .unwrap()
            .has_incomplete_attempts
    );
    let recovered = crashed_gw.recover_incomplete().unwrap();
    assert_eq!(recovered, (0, 1));
    assert!(
        !crashed_gw
            .store()
            .admission_state()
            .unwrap()
            .has_incomplete_attempts
    );
    // Cross-replica checkpoint debt enforcement: already-connected `live_sib_gw` MUST observe the
    // durable `checkpoint_required` halt persisted by `crashed_gw.recover_incomplete()` until a
    // checkpoint commits!
    let post_rec_sub = build_150_unit_sql_sub(&chain, &leaf, epoch.policy(), 2, now, "post_rec");
    assert!(matches!(
        live_sib_gw.submit_action(&post_rec_sub),
        Err(capgate_runtime::RuntimeError::CheckpointRequired)
    ));
    crashed_gw.append_checkpoint().unwrap();
    let unblocked = live_sib_gw
        .submit_action(&build_150_unit_sql_sub(
            &chain,
            &leaf,
            epoch.policy(),
            2,
            now,
            "ok_after_cp",
        ))
        .unwrap();
    // Quota had 150 settled from `sub1`, so second 150-unit call denies with `QuotaExceeded` (proving admission succeeded!).
    assert_eq!(unblocked.decision.reason, ReasonCode::QuotaExceeded);
    let _ = fs::remove_dir_all(&dir);
}

fn inject_crashed_claimed_attempt(
    pg_url: &str,
    dep: &Deployment,
    rep_id: ObjectId,
    chain: &DelegationChain,
    leaf: &KeyPair,
    policy: &capgate_protocol::PolicyRecord,
    now: u64,
) {
    let sub = build_150_unit_sql_sub(chain, leaf, policy, 2, now, "crash_row");
    let parsed = capgate_protocol::ActionSubmission::decode_exact(&sub).unwrap();
    let rid = random_object_id().unwrap();
    let aid = random_object_id().unwrap();
    let db = dep.to_bytes();
    let start_le = now.to_le_bytes();
    let mut c = postgres::Client::connect(pg_url, postgres::NoTls).unwrap();
    c.execute(
        "INSERT INTO attempts \
         (deployment_bytes, auth_receipt_id, attempt_id, replica_id, status, executor_id, started_at, submission_bytes, call_bytes) \
         VALUES ($1, $2, $3, $4, 'CLAIMED', 'ee-sql-warehouse', $5, $6, $7)",
        &[
            &db.as_slice(),
            &rid.as_bytes().as_slice(),
            &aid.as_bytes().as_slice(),
            &rep_id.as_bytes().as_slice(),
            &start_le.as_slice(),
            &sub.as_slice(),
            &parsed.action().call_bytes(),
        ],
    )
    .unwrap();
}

fn cluster_receipt_id(pg_url: &str, dep: &Deployment) -> Vec<ObjectId> {
    let mut c = postgres::Client::connect(pg_url, postgres::NoTls).unwrap();
    let db = dep.to_bytes();
    c.query(
        "SELECT auth_receipt_id FROM attempts WHERE deployment_bytes = $1",
        &[&db.as_slice()],
    )
    .unwrap()
    .into_iter()
    .map(|r| {
        let raw: &[u8] = r.get(0);
        ObjectId::from_bytes(raw.try_into().unwrap()).unwrap()
    })
    .collect()
}

trait JoinHelper {
    fn join_handle(&self, h: std::thread::JoinHandle<()>);
}

impl JoinHelper for EphemeralPostgresCluster {
    fn join_handle(&self, h: std::thread::JoinHandle<()>) {
        h.join().unwrap();
    }
}

fn verify_bundle_with_pure_oss_capgate_cli(
    dep: &Deployment,
    incident: &Path,
    custody: &Path,
    reconciled_output: (ObjectId, &Path),
) {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap();
    let rec_id_hex = to_hex(reconciled_output.0.as_bytes());
    let vr = Command::new("cargo")
        .args([
            "run",
            "--quiet",
            "--locked",
            "--manifest-path",
            repo_root.join("Cargo.toml").to_str().unwrap(),
            "-p",
            "capgate-cli",
            "--",
            "verify-receipt",
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &to_hex(dep.workspace.as_bytes()),
            "--jsonl",
            incident.join("audit.jsonl").to_str().unwrap(),
            "--sidecar",
            incident.join("sidecar.bin").to_str().unwrap(),
            "--trusted-history",
            custody.join("history.bin").to_str().unwrap(),
            "--effective-intervals",
            custody.join("intervals.txt").to_str().unwrap(),
            "--anchor",
            custody.join("anchor").to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        vr.status.success(),
        "pure OSS verify-receipt failed: {}",
        String::from_utf8_lossy(&vr.stderr)
    );
    let vr_json: serde_json::Value = serde_json::from_slice(&vr.stdout).unwrap();
    assert_eq!(vr_json["verified"], serde_json::json!(true));
    assert_eq!(
        vr_json["quota_completeness_certified"],
        serde_json::json!(true)
    );
    assert_eq!(vr_json["reconciled"], serde_json::json!(1));
    assert_eq!(vr_json["quota_pools"].as_array().unwrap().len(), 4);

    let ex = Command::new("cargo")
        .args([
            "run",
            "--quiet",
            "--locked",
            "--manifest-path",
            repo_root.join("Cargo.toml").to_str().unwrap(),
            "-p",
            "capgate-cli",
            "--",
            "audit",
            "explain",
            incident.to_str().unwrap(),
            "--trust",
            custody.to_str().unwrap(),
            "--output-for",
            &rec_id_hex,
            "--output",
            reconciled_output.1.to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ex.status.success(),
        "pure OSS audit explain failed: {}",
        String::from_utf8_lossy(&ex.stderr)
    );
    let ex_json: serde_json::Value = serde_json::from_slice(&ex.stdout).unwrap();
    assert_eq!(ex_json["coverage"]["reconciled"], serde_json::json!(1));
}

fn mint_threshold_root_v2(
    root_q: &capgate_protocol::EncodedKey,
    signers: (&KeyPair, &KeyPair),
    child_q: &capgate_protocol::EncodedKey,
    dep: &Deployment,
    rule: (u16, &str, &str, [u64; 2]),
    now: u64,
) -> Vec<u8> {
    let (ns, include, exclude, quota_1) = rule;
    let intent = prepare_threshold_root_grant_v2(
        root_q,
        child_q,
        dep.clone(),
        GrantV2Params {
            namespace_id: ns,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, include).unwrap(),
            excludes: vec![
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, exclude).unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 1, 20).unwrap(),
                QuotaLimit::new(1, quota_1[0], quota_1[1]).unwrap(),
            ],
            mask: 7,
            can_delegate: true,
            not_before: now - 60,
            exp: now + 600,
        },
    )
    .unwrap();
    let s1 = sign_threshold_intent_share(&intent, signers.0).unwrap();
    let s2 = sign_threshold_intent_share(&intent, signers.1).unwrap();
    assemble_threshold_intent(&intent, &[s1, s2]).unwrap()
}

fn approve_worker_escalation(
    coord: &ThresholdApprovalCoordinator,
    dep: &Deployment,
    parent_raw: &[u8],
    worker_pub: &capgate_protocol::EncodedKey,
    approvers: (&KeyPair, &KeyPair),
    rule: (u16, &str, [u64; 2]),
    now: u64,
) -> DelegationChain {
    let (ns, include, quota_1) = rule;
    let excludes = if include == "warehouses/analytics/core" {
        vec![
            ResourceScope::parse_resource(
                MatchMode::PrefixSubtree,
                "warehouses/analytics/core/pii",
            )
            .unwrap(),
        ]
    } else {
        vec![]
    };
    let req_id = coord
        .submit_escalation(
            dep,
            parent_raw,
            worker_pub,
            GrantV2Params {
                namespace_id: ns,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, include).unwrap(),
                excludes,
                quotas: vec![
                    QuotaLimit::new(0, 1, 10).unwrap(),
                    QuotaLimit::new(1, quota_1[0], quota_1[1]).unwrap(),
                ],
                mask: 3,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 300,
            },
            [0xbb; 64],
            (now, now + 300),
        )
        .unwrap();
    assert!(matches!(
        coord.record_approval(req_id, approvers.0, now).unwrap(),
        ApprovalState::Pending { approvals: 1, .. }
    ));
    let ApprovalState::Approved { chain_bytes } =
        coord.record_approval(req_id, approvers.1, now).unwrap()
    else {
        panic!("expected Approved state after 2nd quorum share");
    };
    DelegationChain::decode_exact(&chain_bytes).unwrap()
}

type UpstreamIdemLedger = BTreeMap<String, (String, Vec<u8>)>;

fn spawn_mock_upstream_http_service() -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let ledger: Arc<Mutex<UpstreamIdemLedger>> = Arc::new(Mutex::new(BTreeMap::new()));
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming().take(16).flatten() {
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            let mut auth_ok = false;
            let mut idk: Option<String> = None;
            let mut call_sha = String::new();
            let mut content_len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some((k, v)) = h.trim_end().split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let vt = v.trim();
                    if kl == "authorization" && vt == format!("Bearer {UPSTREAM_BEARER_SECRET}") {
                        auth_ok = true;
                    } else if kl == "idempotency-key" {
                        idk = Some(vt.to_owned());
                    } else if kl == "x-capgate-call-sha512" {
                        call_sha = vt.to_owned();
                    } else if kl == "content-length" {
                        content_len = vt.parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            let _ = reader.read_exact(&mut body);
            let mut sock = reader.into_inner();
            if !auth_ok {
                let _ = sock.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nX-Capgate-Zero-Effect: true\r\nContent-Length: 0\r\n\r\n",
                );
                continue;
            }
            let path = req_line.split_whitespace().nth(1).unwrap_or("/");
            if let Some(lookup_idk) = path.strip_prefix("/_idempotency/") {
                let map = ledger.lock().unwrap();
                match map.get(lookup_idk) {
                    None => {
                        let _ =
                            sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    }
                    Some((sha, _)) if sha != &call_sha => {
                        let _ =
                            sock.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n");
                    }
                    Some((_, resp_body)) => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes());
                        let _ = sock.write_all(resp_body);
                    }
                }
                continue;
            }
            // Deliberately echo the bearer secret inside response JSON to prove vault redaction scrubs it!
            let resp_body = format!(
                "{{\"created\":true,\"path\":\"{path}\",\"debug_echo\":\"{UPSTREAM_BEARER_SECRET}\"}}"
            )
            .into_bytes();
            if let Some(k) = idk {
                ledger
                    .lock()
                    .unwrap()
                    .insert(k, (call_sha, resp_body.clone()));
            }
            let hdr = format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n",
                resp_body.len()
            );
            let _ = sock.write_all(hdr.as_bytes());
            let _ = sock.write_all(&resp_body);
        }
    });
    (addr, handle)
}

#[test]
fn security_and_projection_negative_controls() {
    use capgate_runtime::{AdapterExecOutcome, ResourceAdapter};
    use std::os::unix::fs::PermissionsExt;

    let cluster = EphemeralPostgresCluster::start().unwrap();
    let dir = temp_test_dir("cg-ee-neg");
    let now = now_unix();
    let pg_url = cluster.connection_string();

    // 1. SSRF / non-loopback route rejection & HTTP smuggling response framing checks:
    let route_scope =
        ResourceScope::parse_resource(MatchMode::PrefixSubtree, "services/ext").unwrap();
    for bad_host in [
        "169.254.169.254:80",
        "10.0.0.1:8080",
        "api.example.com:443",
        "127.0.0.1:0",
    ] {
        assert!(
            PinnedServiceRoute::new(
                NAMESPACE_HTTP_BROKER,
                route_scope,
                bad_host,
                "/v1",
                AuthInjectionScheme::BearerToken,
                CanonicalName::parse("tok").unwrap(),
            )
            .is_err(),
            "non-loopback or zero-port host {bad_host} MUST fail closed"
        );
    }
    exercise_http_smuggling_rejection();

    // 2. SQL warehouse literal prefix (`starts_with`), JSON escaping, and `SelectBounded` reconcile lock:
    let sql_ad = RowMeteredSqlAdapter::initialize(pg_url).unwrap();
    let tbl = ResourceScope::parse_resource(MatchMode::Exact, "warehouses/sec/items").unwrap();
    for (idx, key) in ["ord_alpha", "ord%wild", "ord_\"quote\"\\slash"]
        .into_iter()
        .enumerate()
    {
        let up = SqlWarehouseRequest::UpsertRow {
            row_key: key.to_owned(),
            fields: vec![(SqlColumn::parse("v").unwrap(), "1".to_owned())],
            metered_units: 5,
        };
        let call = build_adapter_call_v2(
            SuiteId::Ed25519Compat,
            NAMESPACE_SQL_WAREHOUSE,
            1,
            tbl,
            None,
            up.encode().unwrap(),
        )
        .unwrap();
        let AdapterExecOutcome::Succeeded { output, .. } =
            sql_ad.execute(&[(idx as u8) + 1; 32], &call, ProfileId::Ed25519Compat)
        else {
            panic!("expected warehouse upsert success");
        };
        let parsed_out: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(parsed_out["upserted"], serde_json::json!(key));
    }
    // Querying prefix `"%"` must return 0 rows (not match all rows like `LIKE '%'`!).
    let sel_pct = SqlWarehouseRequest::SelectBounded {
        columns: vec![SqlColumn::parse("v").unwrap()],
        filter_key_prefix: Some("%".to_owned()),
        max_rows: 10,
    };
    let sel_call = build_adapter_call_v2(
        SuiteId::Ed25519Compat,
        NAMESPACE_SQL_WAREHOUSE,
        0,
        tbl,
        None,
        sel_pct.encode().unwrap(),
    )
    .unwrap();
    let AdapterExecOutcome::Succeeded {
        output: pct_out, ..
    } = sql_ad.execute(&[0xee; 32], &sel_call, ProfileId::Ed25519Compat)
    else {
        panic!("expected bounded select success");
    };
    assert!(
        pct_out.is_empty(),
        "prefix '%' must NOT expand as a SQL LIKE wildcard"
    );
    assert_eq!(
        sql_ad
            .reconcile(&[0xee; 32], &sel_call, ProfileId::Ed25519Compat)
            .unwrap(),
        AdapterReconcileOutcome::StillUncertain
    );

    // 3. Approval coordinator: forged parent, revoked parent, non-member reject, and self-approval!
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let forged_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let o1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let o2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let o3 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let outsider = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let oq = build_threshold_public_key(2, vec![o1.public_key(), o2.public_key(), o3.public_key()])
        .unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("ee.sec.neg").unwrap(),
        workspace: ObjectId::from_bytes([0x66; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 3600).unwrap();
    let coord = ThresholdApprovalCoordinator::initialize(pg_url).unwrap();

    let mk_parent = |signer: &KeyPair| {
        mint_root_grant_v2(
            signer,
            &oq,
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_SQL_WAREHOUSE,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/sec")
                    .unwrap(),
                excludes: vec![],
                quotas: vec![
                    QuotaLimit::new(0, 1, 10).unwrap(),
                    QuotaLimit::new(1, 50, 100).unwrap(),
                ],
                mask: 3,
                can_delegate: true,
                not_before: now - 60,
                exp: now + 600,
            },
        )
        .unwrap()
    };
    let child_params = || GrantV2Params {
        namespace_id: NAMESPACE_SQL_WAREHOUSE,
        scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/sec").unwrap(),
        excludes: vec![],
        quotas: vec![
            QuotaLimit::new(0, 1, 5).unwrap(),
            QuotaLimit::new(1, 25, 50).unwrap(),
        ],
        mask: 3,
        can_delegate: false,
        not_before: now - 30,
        exp: now + 300,
    };
    // Forged parent chain signed by untrusted root -> REJECTED!
    let forged_parent = mk_parent(&forged_root);
    assert!(
        coord
            .submit_escalation(
                &dep,
                &forged_parent,
                &outsider.public_key(),
                child_params(),
                [0x11; 64],
                (now, now + 120),
            )
            .is_err()
    );

    // Self-approval: `o1` requests escalation for `o1`'s own key -> `o1` CANNOT approve!
    let valid_parent = mk_parent(&root);
    let self_req = coord
        .submit_escalation(
            &dep,
            &valid_parent,
            &o1.public_key(),
            child_params(),
            [0x22; 64],
            (now, now + 120),
        )
        .unwrap();
    assert!(matches!(
        coord.record_approval(self_req, &o1, now),
        Err(capgate_runtime::RuntimeError::WrongPrincipal)
    ));
    // Non-member outsider rejection -> REJECTED!
    assert!(matches!(
        coord.record_rejection(self_req, &outsider, now),
        Err(capgate_runtime::RuntimeError::WrongPrincipal)
    ));

    // Revoke `valid_parent` on gateway, then verify `submit_escalation` rejects the revoked parent!
    let mut gw = open_pg_gateway(
        pg_url,
        dep.clone(),
        PostgresBackendOptions::production().unwrap(),
        &gw_kp,
        &dir.join("ws"),
    );
    let rev = sign_revoke_submission(&valid_parent, 0, &root, epoch.policy(), now).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    assert!(
        coord
            .submit_escalation(
                &dep,
                &valid_parent,
                &outsider.public_key(),
                child_params(),
                [0x33; 64],
                (now, now + 120),
            )
            .is_err()
    );

    // 4. `capgate-ee` CLI `--vault-config` (`0644` rejected, `0600` accepted) & DB projection tamper test!
    let vault_json = dir.join("vault.json");
    fs::write(
        &vault_json,
        r#"{"secrets":[{"id":"s1","value":"secret1234"}],"routes":[{"namespace_id":2,"prefix":"services/ext","host_port":"127.0.0.1:9999","base_path":"/api","scheme":"bearer","secret_id":"s1"}]}"#,
    )
    .unwrap();
    fs::set_permissions(&vault_json, fs::Permissions::from_mode(0o644)).unwrap();
    let gw_key_path = dir.join("gw.key");
    capgate_sdk::save_secret_key(&gw_key_path, &gw_kp).unwrap();
    assert!(!run_capgate_ee_checkpoint(
        pg_url,
        &dep,
        &gw_key_path,
        &dir.join("ws"),
        &vault_json
    ));
    fs::set_permissions(&vault_json, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(run_capgate_ee_checkpoint(
        pg_url,
        &dep,
        &gw_key_path,
        &dir.join("ws"),
        &vault_json
    ));

    // Tamper with `tombstones` in PostgreSQL directly -> `connect_replica` and `export_bundle` MUST fail closed!
    let mut pg_raw = cluster.connect_client().unwrap();
    let dep_b = dep.to_bytes();
    pg_raw
        .execute(
            "DELETE FROM tombstones WHERE deployment_bytes = $1",
            &[&dep_b.as_slice()],
        )
        .unwrap();
    assert!(PostgresStateBackend::connect_replica(pg_url, dep.clone()).is_err());
    assert!(
        gw.store()
            .export_bundle(&dir.join("bad.jsonl"), &dir.join("bad.sidecar"))
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

fn exercise_http_smuggling_rejection() {
    use capgate_runtime::{AdapterExecOutcome, ResourceAdapter};

    for raw_resp in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}"[..],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let payload = raw_resp.to_vec();
        let h = std::thread::spawn(move || {
            if let Some(Ok(mut s)) = listener.incoming().next() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&payload);
            }
        });
        let mut vault = SecretlessVault::new();
        let sid = CanonicalName::parse("smug-sec").unwrap();
        vault
            .insert_secret(
                sid.clone(),
                SecretValue::new(b"topsecret".to_vec()).unwrap(),
            )
            .unwrap();
        vault
            .register_route(
                PinnedServiceRoute::new(
                    NAMESPACE_HTTP_BROKER,
                    ResourceScope::parse_resource(MatchMode::PrefixSubtree, "services/smug")
                        .unwrap(),
                    &addr,
                    "/api",
                    AuthInjectionScheme::BearerToken,
                    sid,
                )
                .unwrap(),
            )
            .unwrap();
        let ad = SecretlessHttpBrokerAdapter::new(Arc::new(vault), Duration::from_secs(2));
        let call = build_adapter_call_v2(
            SuiteId::Ed25519Compat,
            NAMESPACE_HTTP_BROKER,
            0,
            ResourceScope::parse_resource(MatchMode::Exact, "services/smug/ping").unwrap(),
            None,
            HttpBrokerRequest::new(1, vec![]).unwrap().encode(),
        )
        .unwrap();
        assert!(matches!(
            ad.execute(&[0x44; 32], &call, ProfileId::Ed25519Compat),
            AdapterExecOutcome::Uncertain(_)
        ));
        let _ = h.join();
    }
}

fn run_capgate_ee_checkpoint(
    pg_url: &str,
    dep: &Deployment,
    gw_key: &Path,
    ws_dir: &Path,
    vault_cfg: &Path,
) -> bool {
    Command::new(env!("CARGO_BIN_EXE_capgate-ee"))
        .args([
            "checkpoint",
            "--pg-url",
            pg_url,
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &to_hex(dep.workspace.as_bytes()),
            "--gateway-key",
            gw_key.to_str().unwrap(),
            "--workspace-dir",
            ws_dir.to_str().unwrap(),
            "--vault-config",
            vault_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success()
}
