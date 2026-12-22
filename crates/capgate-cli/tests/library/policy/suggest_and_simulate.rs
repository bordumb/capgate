//! Policies suggested from past actions, and trial runs of a candidate.

use super::*;

fn run_cli_json(cwd: &Path, args: &[&str]) -> Value {
    let out = run_cli(cwd, args);
    assert!(
        out.status.success(),
        "capgate {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Second domain (`namespace_id = 2`, `ScopeKind::ResourcePath`) metered query adapter:
/// - `adapter_body = [mode: u8, rows: u64_le]` (`mode == 0` -> `Succeeded`, `mode == 1` -> `ConfirmedNoEffect`, `mode == 2` -> `PreconditionFailed`).
/// - Charges `slot 0 = 1` query, `slot 1 = rows` rows.
struct MeteredQueryAdapter;

impl ResourceAdapter for MeteredQueryAdapter {
    fn namespace_id(&self) -> u16 {
        2
    }

    fn executor_id(&self) -> &'static str {
        "warehouse-query-v2"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let body = call
            .adapter_v2()
            .ok_or_else(|| RuntimeError::Executor("missing AdapterCallV2".into()))?
            .adapter_body();
        if body.len() != 9 {
            return Err(RuntimeError::Executor("expected 9-byte query body".into()));
        }
        let rows = u64::from_le_bytes(body[1..9].try_into().unwrap());
        Ok([1, rows])
    }

    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let body = call.adapter_v2().unwrap().adapter_body();
        match body[0] {
            0 => {
                let out = format!("ok:{}", call.resource().path_str()).into_bytes();
                let eff = compute_effect_digest(profile, &out).into_bytes();
                AdapterExecOutcome::Succeeded {
                    output: out,
                    effect_digest: Some(eff),
                }
            }
            1 => AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                "upstream rejected read-only syntax check (zero rows billed)".into(),
            )),
            _ => AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest: None,
            },
        }
    }

    fn reconcile(
        &self,
        _idempotency_key: &[u8; 32],
        _call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        Ok(AdapterReconcileOutcome::StillUncertain)
    }
}

fn make_query_call(suite: SuiteId, path: &str, mode: u8, rows: u64) -> TypedToolCall {
    let mut body = Vec::with_capacity(9);
    body.push(mode);
    body.extend_from_slice(&rows.to_le_bytes());
    let scope = ResourceScope::parse_resource(MatchMode::Exact, path).unwrap();
    let pre_state =
        (mode == 2).then(|| compute_effect_digest(ProfileId::Default, b"stale-etag").into_bytes());
    build_adapter_call_v2(suite, 2, 0, scope, pre_state, body).unwrap()
}

#[test]
fn schema_v2_filesystem_carve_out_and_byte_quota_suggest_and_simulate_resist_probes_and_unanchored_suffix()
 {
    let env = V2PolicyEnv::new(
        "fs-v2",
        ProfileId::Ed25519Compat,
        SuiteId::Ed25519Compat,
        SuiteId::Ed25519Compat,
    );
    let dir = env.tmp.path();
    let issuer = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();

    // Populate workspace with allowed files + untouched secret/internal subtrees.
    for (rel, content) in [
        ("services/checkout/cart.rs", "1234567890"), // 10 bytes
        ("services/checkout/tax.rs", "12345678901234567890"), // 20 bytes
        ("services/checkout/secrets/prod.key", "TOP_SECRET_KEY"),
        ("services/checkout/secrets/staging.key", "STAGING_KEY"),
        ("services/checkout/internal/audit.log", "INTERNAL_LOG"),
        ("treasury/seed.hex", "TREASURY_SEED_BYTES_DO_NOT_TOUCH"),
    ] {
        let p = env.ws_dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    // Over-broad standing grant: `services` (`PrefixSubtree`) with generous quota `0:10:100`, `1:1024:4096`.
    let root_chain = mint_root_grant_v2(
        &env.root,
        &issuer.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 1024, 4096).unwrap(),
            ],
            mask: 0x07,
            can_delegate: true,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let leaf_chain = attenuate_grant_v2(
        &issuer,
        &root_chain,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 1024, 4096).unwrap(),
            ],
            mask: 0x07,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();

    // Also mint a ceiling grant (`--within-grant`) excluding `services/checkout/internal`.
    let ceiling_chain = attenuate_grant_v2(
        &issuer,
        &root_chain,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout/internal")
                    .unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 512, 1024).unwrap(),
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    fs::write(dir.join("ceiling.cap"), &ceiling_chain).unwrap();

    let decoded_leaf_chain = DelegationChain::decode_exact(&leaf_chain).unwrap();
    let mut gw = env.open_gateway();
    let mk_read_slice = |seq: u64, path: &str, max_bytes: u32| {
        let call = TypedToolCall::new_read_slice(
            ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
            capgate_protocol::ReadSlice::new(0, max_bytes).unwrap(),
        )
        .unwrap();
        sign_typed_action(&decoded_leaf_chain, &leaf, &env.policy, seq, env.now, call).unwrap()
    };

    // --- Training session s1 ---
    // 1. Succeeded read `services/checkout/cart.rs` (`max_bytes = 16` -> cost `[1, 16]`, indices 1..=3).
    assert_eq!(
        gw.submit_action(&mk_read_slice(1, "services/checkout/cart.rs", 16))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 2. Denied probe outside grant `treasury/seed.hex` (`max_bytes = 500` -> `ResourceDenied`, index 4; seq stays 2!).
    assert_eq!(
        gw.submit_action(&mk_read_slice(2, "treasury/seed.hex", 500))
            .unwrap()
            .decision
            .reason,
        ReasonCode::ResourceDenied
    );
    // 3. Failed (`ConfirmedNoEffect`) probe on missing file `services/checkout/secrets/missing.key` (`max_bytes = 400`, indices 5..=7).
    assert_eq!(
        gw.submit_action(&mk_read_slice(
            2,
            "services/checkout/secrets/missing.key",
            400
        ))
        .unwrap()
        .outcome,
        Some(ExecOutcome::Failed)
    );
    // 4. Succeeded read `services/checkout/tax.rs` (`max_bytes = 24` -> cost `[1, 24]`, indices 8..=10).
    // Training total settled demand = `[2 operations, 40 bytes]`, `max_per_call = [1, 24]`.
    assert_eq!(
        gw.submit_action(&mk_read_slice(3, "services/checkout/tax.rs", 24))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // --- Held-out session s2 (uses same leaf lineage, testing independent session simulation) ---
    // 5. Succeeded read `services/checkout/cart.rs` (`max_bytes = 20`, indices 11..=13).
    assert_eq!(
        gw.submit_action(&mk_read_slice(4, "services/checkout/cart.rs", 20))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 6. Succeeded read `services/checkout/tax.rs` (`max_bytes = 24`, indices 14..=16) -> cumulative in s2 = `[2, 44]` (> 40 bytes!).
    assert_eq!(
        gw.submit_action(&mk_read_slice(5, "services/checkout/tax.rs", 24))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 7. Succeeded read of carved-out path `services/checkout/secrets/prod.key` (`max_bytes = 16`, indices 17..=19).
    assert_eq!(
        gw.submit_action(&mk_read_slice(6, "services/checkout/secrets/prod.key", 16))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // Anchor checkpoint at #20!
    env.checkpoint_and_export(&mut gw, true);

    // Append an UNANCHORED suffix read (`services/checkout/internal/audit.log`, `max_bytes = 300`, indices 21..=23) AFTER anchor #20!
    assert_eq!(
        gw.submit_action(&mk_read_slice(
            7,
            "services/checkout/internal/audit.log",
            300
        ))
        .unwrap()
        .outcome,
        Some(ExecOutcome::Succeeded)
    );
    env.checkpoint_and_export(&mut gw, false);

    // Write task mapping: s1 (1..=10) training, s2 (11..=19) held-out, s3 (21..=23) unanchored training!
    let journal_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    let leaf_hex = to_hex(&leaf.kid());
    let from = env.now - 300;
    let until = env.now + 3600;
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             triage s1 train-a {leaf_hex} 1 10 {from} {until} passed training\n\
             triage s2 eval-b {leaf_hex} 11 19 {from} {until} passed held-out\n\
             triage s3 suffix-c {leaf_hex} 21 23 {from} {until} passed training\n"
        ),
    )
    .unwrap();

    // Sorted workspace inventory including untouched `secrets/*` and `internal/*`.
    fs::write(
        dir.join("inventory.txt"),
        "services/checkout/cart.rs\n\
         services/checkout/internal/audit.log\n\
         services/checkout/secrets/prod.key\n\
         services/checkout/secrets/staging.key\n\
         services/checkout/tax.rs\n\
         treasury/seed.hex\n",
    )
    .unwrap();

    // Run `policy suggest` with `--carve-outs`, `--quotas`, `--within-grant ceiling.cap`, `--allow-unanchored-suffix`!
    let suggest_rep = run_cli_json(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--out",
            "proposal.toml",
            "--inventory",
            "inventory.txt",
            "--within-grant",
            "ceiling.cap",
            "--carve-outs",
            "--quotas",
            "--allow-unanchored-suffix",
            "--show-paths",
        ],
    );

    // Verify unanchored suffix [21, 23] was disclosed AND excluded from suggestions!
    assert_eq!(
        suggest_rep["partition"]["uncovered_index_range"],
        serde_json::json!([21, 23])
    );
    let s = &suggest_rep["suggestion"];
    assert_eq!(s["format_version"], 3);
    assert_eq!(s["namespace_id"], 1);
    assert_eq!(s["candidate_scope"], "services/checkout");
    assert_eq!(s["successful_operations"], 2);
    // Both `services/checkout/internal` (from ceiling + inventory) and `services/checkout/secrets` (synthesized from inventory!) carved out -> 0 remaining excess objects!
    assert_eq!(s["uncarved_additional_objects"], 3);
    assert_eq!(s["additional_objects"], 0);
    let excludes = s["candidate_excludes"].as_array().unwrap();
    assert_eq!(excludes.len(), 2);
    assert_eq!(excludes[0]["scope"], "services/checkout/internal");
    assert_eq!(excludes[1]["scope"], "services/checkout/secrets");

    // Denied (index 4), Failed (index 5), and Unanchored (index 21) never widened scope or quotas!
    assert_eq!(s["excluded_by_log_index"]["denied"], serde_json::json!([4]));
    assert_eq!(s["excluded_by_log_index"]["failed"], serde_json::json!([5]));
    assert_eq!(
        s["excluded_by_log_index"]["unanchored"],
        serde_json::json!([21])
    );

    // Built-in `UnitCatalog` defaults `(1, 0) -> "operations"` (`max_per_call=1, max_total=2`) and `(1, 1) -> "bytes"` (`max_per_call=24, max_total=40`).
    let quotas = s["candidate_quotas"].as_array().unwrap();
    assert_eq!(quotas.len(), 2);
    assert_eq!(quotas[0]["unit"], "operations");
    assert_eq!(quotas[0]["max_per_call"], 1);
    assert_eq!(quotas[0]["max_total"], 2);
    assert_eq!(quotas[0]["headroom"], 0);
    assert_eq!(quotas[1]["unit"], "bytes");
    assert_eq!(quotas[1]["max_per_call"], 24);
    assert_eq!(quotas[1]["max_total"], 40);
    assert_eq!(quotas[1]["headroom"], 0);

    // Now anchor the full log so `policy simulate` can replay held-out s2 with full truncation coverage!
    env.checkpoint_and_export(&mut gw, true);
    let anchored_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{anchored_sha}\n\
             triage s1 train-a {leaf_hex} 1 10 {from} {until} passed training\n\
             triage s2 eval-b {leaf_hex} 11 19 {from} {until} passed held-out\n"
        ),
    )
    .unwrap();

    // Simulate the zero-headroom proposal (`max_total = 40` bytes) on held-out s2:
    // - Action at index 11 (`cart.rs`, 20 bytes) -> `SameAllow` (`simulated_quota_before = [0, 0]`)
    // - Action at index 14 (`tax.rs`, 24 bytes -> `20 + 24 = 44 > 40`!) -> FIRST DIVERGENCE `NewDeny` with `QuotaExceeded`!
    // - Action at index 17 (`secrets/prod.key`, 16 bytes, carved out!) -> `NewDeny` with `ResourceDenied` and `independent_comparison = true`!
    let sim_rep = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "proposal.toml",
            "--show-paths",
        ],
    );
    let sim = &sim_rep["simulation"];
    assert_eq!(sim["first_divergence"], 14);
    assert_eq!(sim["same_allow"], 1);
    assert_eq!(sim["new_deny"], 2);
    assert_eq!(sim["new_deny_by_reason"]["QuotaExceeded"], 1);
    assert_eq!(sim["new_deny_by_reason"]["ResourceDenied"], 1);
    let decisions = sim["decisions"].as_array().unwrap();
    assert_eq!(decisions[0]["index"], 11);
    assert_eq!(decisions[0]["change"], "SameAllow");
    assert_eq!(decisions[0]["independent_comparison"], false);
    assert_eq!(decisions[1]["index"], 14);
    assert_eq!(decisions[1]["change"], "NewDeny");
    assert_eq!(decisions[1]["hypothetical_reason"], "QuotaExceeded");
    assert_eq!(
        decisions[1]["simulated_quota_before"],
        serde_json::json!([1, 20])
    );
    assert_eq!(
        decisions[1]["quota_units"],
        serde_json::json!(["operations", "bytes"])
    );
    assert_eq!(decisions[1]["independent_comparison"], false);
    assert_eq!(decisions[2]["index"], 17);
    assert_eq!(decisions[2]["change"], "NewDeny");
    assert_eq!(decisions[2]["hypothetical_reason"], "ResourceDenied");
    assert_eq!(decisions[2]["independent_comparison"], true);
}

#[test]
fn schema_v2_non_filesystem_adapter_suggest_simulate_and_unit_catalog_across_verify_and_audit() {
    let env = V2PolicyEnv::new(
        "warehouse-v2",
        ProfileId::Default,
        SuiteId::HybridEd25519MlDsa65,
        SuiteId::HybridEd25519MlDsa65,
    );
    let dir = env.tmp.path();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let chain = mint_root_grant_v2(
        &env.root,
        &leaf.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "analytics").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 50).unwrap(),
                QuotaLimit::new(1, 500, 2000).unwrap(),
            ],
            mask: 0x01,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();

    let decoded_chain = DelegationChain::decode_exact(&chain).unwrap();
    let mut gw = env.open_gateway();
    gw.register_adapter(Arc::new(MeteredQueryAdapter)).unwrap();

    let submit_q = |gw: &mut Gateway, seq: u64, path: &str, mode: u8, rows: u64| {
        let call = make_query_call(leaf.suite(), path, mode, rows);
        let sub =
            sign_typed_action(&decoded_chain, &leaf, &env.policy, seq, env.now, call).unwrap();
        gw.submit_action(&sub).unwrap()
    };

    // --- Training s1 ---
    // 1. Succeeded query `analytics/orders/daily` (`50` rows -> cost `[1, 50]`, indices 1..=3).
    assert_eq!(
        submit_q(&mut gw, 1, "analytics/orders/daily", 0, 50).outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 2. Denied probe `billing/cards` (`450` rows -> `ResourceDenied`, index 4; seq stays 2).
    assert_eq!(
        submit_q(&mut gw, 2, "billing/cards", 0, 450)
            .decision
            .reason,
        ReasonCode::ResourceDenied
    );
    // 3. `ConfirmedNoEffect` (`Failed`) probe `analytics/pii/ssn` (`400` rows -> reservation released!, indices 5..=7).
    assert_eq!(
        submit_q(&mut gw, 2, "analytics/pii/ssn", 1, 400).outcome,
        Some(ExecOutcome::Failed)
    );
    // 4. `PreconditionFailed` conflict `analytics/pii/emails` (`350` rows -> reservation released!, indices 8..=10).
    assert_eq!(
        submit_q(&mut gw, 3, "analytics/pii/emails", 2, 350).outcome,
        Some(ExecOutcome::PreconditionFailed)
    );
    // 5. Succeeded query `analytics/orders/monthly` (`70` rows -> cost `[1, 70]`, indices 11..=13).
    // Total settled in s1 = `[2 queries, 120 rows]`, `max_per_call = [1, 70]`.
    assert_eq!(
        submit_q(&mut gw, 4, "analytics/orders/monthly", 0, 70).outcome,
        Some(ExecOutcome::Succeeded)
    );

    // --- Held-out s2 ---
    // 6. Succeeded query `analytics/orders/daily` (`60` rows, indices 14..=16).
    assert_eq!(
        submit_q(&mut gw, 5, "analytics/orders/daily", 0, 60).outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 7. `ConfirmedNoEffect` (`Failed`) query `analytics/orders/daily` (`55` rows, indices 17..=19) -> MUST release its 55-row reservation in simulation!
    assert_eq!(
        submit_q(&mut gw, 6, "analytics/orders/daily", 1, 55).outcome,
        Some(ExecOutcome::Failed)
    );
    // 8. Succeeded query `analytics/orders/monthly` (`50` rows, indices 20..=22) -> `60 + 50 = 110 <= 120`! (Would fail if step 7 had not released its 55-row reservation!).
    assert_eq!(
        submit_q(&mut gw, 7, "analytics/orders/monthly", 0, 50).outcome,
        Some(ExecOutcome::Succeeded)
    );
    // 9. Succeeded query `analytics/orders/daily` (`25` rows, indices 23..=25) -> `110 + 25 = 135 > 120` -> `QuotaExceeded`!
    assert_eq!(
        submit_q(&mut gw, 8, "analytics/orders/daily", 0, 25).outcome,
        Some(ExecOutcome::Succeeded)
    );

    env.checkpoint_and_export(&mut gw, true);

    let journal_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    let leaf_hex = to_hex(&leaf.kid());
    let from = env.now - 300;
    let until = env.now + 3600;
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             analyst s1 q-train {leaf_hex} 1 13 {from} {until} passed training\n\
             analyst s2 q-eval {leaf_hex} 14 25 {from} {until} passed held-out\n"
        ),
    )
    .unwrap();

    // Custom JSON `UnitCatalog` for `namespace_id = 2` (`(2, 0) -> "queries"`, `(2, 1) -> "rows"`).
    fs::write(
        dir.join("units.json"),
        "{\"2\": {\"0\": \"queries\", \"1\": \"rows\"}}\n",
    )
    .unwrap();
    fs::write(
        dir.join("warehouse_inventory.txt"),
        "analytics/orders/daily\n\
         analytics/orders/monthly\n\
         analytics/orders/raw_dumps/2026\n\
         analytics/pii/emails\n\
         analytics/pii/ssn\n",
    )
    .unwrap();

    let suggest_rep = run_cli_json(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "analyst",
            "--namespace",
            "2",
            "--op-bit",
            "0",
            "--inventory",
            "warehouse_inventory.txt",
            "--unit-catalog",
            "units.json",
            "--out",
            "warehouse_proposal.toml",
            "--show-paths",
        ],
    );
    let s = &suggest_rep["suggestion"];
    assert_eq!(s["namespace_id"], 2);
    assert_eq!(s["operation"], "ns2:op0");
    assert_eq!(s["candidate_scope"], "analytics/orders");
    // Synthesized carve-out `analytics/orders/raw_dumps` inside `analytics/orders`!
    assert_eq!(
        s["candidate_excludes"][0]["scope"],
        "analytics/orders/raw_dumps"
    );
    assert_eq!(s["additional_objects"], 0);
    // `Denied` (#4), `Failed` (#5), and `PreconditionFailed` (#8) were all excluded and never inflated `analytics/orders` to `analytics` or inflated `[2 queries, 120 rows]`!
    assert_eq!(s["excluded_by_log_index"]["denied"], serde_json::json!([4]));
    assert_eq!(s["excluded_by_log_index"]["failed"], serde_json::json!([5]));
    assert_eq!(
        s["excluded_by_log_index"]["precondition_failed"],
        serde_json::json!([8])
    );
    let quotas = s["candidate_quotas"].as_array().unwrap();
    assert_eq!(quotas[0]["unit"], "queries");
    assert_eq!(quotas[0]["max_per_call"], 1);
    assert_eq!(quotas[0]["max_total"], 2);
    assert_eq!(quotas[1]["unit"], "rows");
    assert_eq!(quotas[1]["max_per_call"], 70);
    assert_eq!(quotas[1]["max_total"], 120);

    // Edit `quota_slot_0_max_total` from `"2"` to `"10"` so we isolate the exact `rows` (`slot 1`) `QuotaExceeded` first divergence on held-out s2!
    // Also prove reservation release works: s2 runs `60` (`Succeeded`), then `55` (`Failed` -> released!), then `50` (`Succeeded`, `60 + 50 = 110 <= 120` -> `SameAllow`!), then `25` (`110 + 25 = 135 > 120` -> FIRST DIVERGENCE at index #23!).
    let prop_text = fs::read_to_string(dir.join("warehouse_proposal.toml")).unwrap();
    fs::write(
        dir.join("warehouse_proposal.toml"),
        prop_text.replace(
            "quota_slot_0_max_total = \"2\"",
            "quota_slot_0_max_total = \"10\"",
        ),
    )
    .unwrap();

    let sim_rep = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "warehouse_proposal.toml",
            "--unit-catalog",
            "units.json",
            "--show-paths",
        ],
    );
    let sim = &sim_rep["simulation"];
    assert_eq!(sim["first_divergence"], 23);
    assert_eq!(sim["same_allow"], 3);
    assert_eq!(sim["new_deny"], 1);
    assert_eq!(sim["new_deny_by_reason"]["QuotaExceeded"], 1);
    let decisions = sim["decisions"].as_array().unwrap();
    assert_eq!(decisions[2]["index"], 20);
    assert_eq!(decisions[2]["change"], "SameAllow");
    // Because index #17 (`Failed`, 55 rows) released its reservation, simulated usage before index #20 is `[1, 60]`, NOT `[2, 115]`!
    assert_eq!(
        decisions[2]["simulated_quota_before"],
        serde_json::json!([1, 60])
    );
    assert_eq!(decisions[3]["index"], 23);
    assert_eq!(decisions[3]["change"], "NewDeny");
    assert_eq!(decisions[3]["hypothetical_reason"], "QuotaExceeded");
    assert_eq!(
        decisions[3]["simulated_quota_before"],
        serde_json::json!([2, 110])
    );
    assert_eq!(
        decisions[3]["quota_units"],
        serde_json::json!(["queries", "rows"])
    );

    // Also verify `--unit-catalog` on `verify-receipt --json` and `audit explain --json` (and neutral fallback without `--unit-catalog`)!
    let ws_hex = to_hex(env.deployment.workspace.as_bytes());
    let vr_with_units = run_cli_json(
        dir,
        &[
            "verify-receipt",
            "--audience",
            "spec-0022",
            "--workspace",
            &ws_hex,
            "--jsonl",
            "incident/audit.jsonl",
            "--sidecar",
            "incident/sidecar.bin",
            "--trusted-history",
            "custody/history.bin",
            "--effective-intervals",
            "custody/intervals.txt",
            "--anchor",
            "custody/anchor",
            "--require-final-anchor",
            "--unit-catalog",
            "units.json",
            "--json",
        ],
    );
    assert_eq!(
        vr_with_units["quota_pools"][0]["units"],
        serde_json::json!(["queries", "rows"])
    );

    let vr_neutral = run_cli_json(
        dir,
        &[
            "verify-receipt",
            "--audience",
            "spec-0022",
            "--workspace",
            &ws_hex,
            "--jsonl",
            "incident/audit.jsonl",
            "--sidecar",
            "incident/sidecar.bin",
            "--trusted-history",
            "custody/history.bin",
            "--effective-intervals",
            "custody/intervals.txt",
            "--anchor",
            "custody/anchor",
            "--require-final-anchor",
            "--json",
        ],
    );
    assert_eq!(
        vr_neutral["quota_pools"][0]["units"],
        serde_json::json!(["slot_0", "slot_1"])
    );

    let audit_with_units = run_cli_json(
        dir,
        &[
            "audit",
            "explain",
            "incident",
            "--trust",
            "custody",
            "--unit-catalog",
            "units.json",
            "--json",
        ],
    );
    assert_eq!(
        audit_with_units["timeline"][0]["quota_units"],
        serde_json::json!(["queries", "rows"])
    );
    assert!(
        audit_with_units["timeline"][0]["summary"]
            .as_str()
            .unwrap()
            .contains("(1 queries, 50 rows)")
    );
}

#[test]
fn round_one_audit_within_grant_validation_format3_zero_excludes_per_session_quotas_and_suffix_boundaries()
 {
    let env = V2PolicyEnv::new(
        "r1-audit",
        ProfileId::Ed25519Compat,
        SuiteId::Ed25519Compat,
        SuiteId::Ed25519Compat,
    );
    let dir = env.tmp.path();
    let issuer = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();

    for (rel, content) in [
        ("services/checkout/a.rs", "aaaaaaaaaa"),
        ("services/checkout/b.rs", "bbbbbbbbbb"),
        ("services/checkout/secrets/k.pem", "SECRET_PEM"),
    ] {
        let p = env.ws_dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    // 2-hop chain where hop 0 (`services`, quota `0:10:100`, `1:200:500`, no excludes) delegates to
    // hop 1 leaf (`services/checkout`, exclude `services/checkout/secrets`, quota `0:10:100`, `1:100:200`).
    let hop0_chain = mint_root_grant_v2(
        &env.root,
        &issuer.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 200, 500).unwrap(),
            ],
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let leaf_chain_raw = attenuate_grant_v2(
        &issuer,
        &hop0_chain,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout/secrets")
                    .unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100, 200).unwrap(),
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let leaf_chain = DelegationChain::decode_exact(&leaf_chain_raw).unwrap();

    let mut gw = env.open_gateway();
    let mk_slice = |seq: u64, path: &str, max_bytes: u32| {
        let call = TypedToolCall::new_read_slice(
            ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
            capgate_protocol::ReadSlice::new(0, max_bytes).unwrap(),
        )
        .unwrap();
        sign_typed_action(&leaf_chain, &leaf, &env.policy, seq, env.now, call).unwrap()
    };

    // --- Two training sessions (`s1_a` and `s1_b`) sharing the SAME standing 2-hop grant! ---
    // `s1_a`: reads `a.rs` (`25` B) and `b.rs` (`15` B) -> `40` B settled in `s1_a` (indices 1..=6).
    assert_eq!(
        gw.submit_action(&mk_slice(1, "services/checkout/a.rs", 25))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        gw.submit_action(&mk_slice(2, "services/checkout/b.rs", 15))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // `s1_b`: reads `a.rs` (`30` B) and `b.rs` (`20` B) -> `50` B settled in `s1_b` (indices 7..=12).
    // `max_per_session` MUST be `[2 ops, 50 bytes]` (NOT `4 ops, 90 bytes` summed across sessions!).
    assert_eq!(
        gw.submit_action(&mk_slice(3, "services/checkout/a.rs", 30))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        gw.submit_action(&mk_slice(4, "services/checkout/b.rs", 20))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // --- Two held-out sessions (`s2_a` and `s2_b`) sharing the SAME standing 2-hop grant! ---
    // `s2_a`:
    //   - reads `a.rs` (`30` B, indices 13..=15),
    //   - `ResourceDenied` probe on `secrets/k.pem` (`10` B, index 16; seq stays 6!),
    //   - follow-up read `b.rs` (`10` B, indices 17..=19).
    assert_eq!(
        gw.submit_action(&mk_slice(5, "services/checkout/a.rs", 30))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        gw.submit_action(&mk_slice(6, "services/checkout/secrets/k.pem", 10))
            .unwrap()
            .decision
            .reason,
        ReasonCode::ResourceDenied
    );
    assert_eq!(
        gw.submit_action(&mk_slice(6, "services/checkout/b.rs", 10))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    // `s2_b`: reads `b.rs` (`45` B, indices 20..=22). Under `max_total = 50` B per session:
    // - `s2_b` MUST start with fresh session quota `[0, 0]` (`45 <= 50` -> `SameAllow`, NOT poisoned by `s2_a`'s `40` B -> `85 > 50`!).
    assert_eq!(
        gw.submit_action(&mk_slice(7, "services/checkout/b.rs", 45))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );

    // Checkpoint anchor at #23, then append unanchored suffix read at 24..=26!
    env.checkpoint_and_export(&mut gw, true);
    assert_eq!(
        gw.submit_action(&mk_slice(8, "services/checkout/a.rs", 10))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    env.checkpoint_and_export(&mut gw, false);

    let journal_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    let leaf_hex = to_hex(&leaf.kid());
    let (from, until) = (env.now - 300, env.now + 3600);
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             triage s1a v1 {leaf_hex} 1 6 {from} {until} passed training\n\
             triage s1b v2 {leaf_hex} 7 12 {from} {until} passed training\n\
             triage s2a v3 {leaf_hex} 13 19 {from} {until} passed held-out\n\
             triage s2b v4 {leaf_hex} 20 22 {from} {until} passed held-out\n\
             triage s3u v5 {leaf_hex} 24 26 {from} {until} passed training\n"
        ),
    )
    .unwrap();

    // 1. Missing `--allow-unanchored-suffix` MUST fail closed EVEN when `--quotas` or `--namespace 1` is passed!
    let missing_flag_err = run_cli_err(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--namespace",
            "1",
            "--quotas",
            "--out",
            "should_not_exist.toml",
        ],
    );
    assert!(missing_flag_err.contains("final anchor required"));
    assert!(!dir.join("should_not_exist.toml").exists());

    // 2. With `--allow-unanchored-suffix`:
    //    - `s3u` (24..=26) is omitted from `selection` and `training_tasks` (`training_tasks == 2`, NOT `3`!), while index 24 appears in `excluded_by_log_index.unanchored`!
    //    - `max_total` is `max_per_session` = `[2 operations, 50 bytes]` (NOT `4, 90`)!
    let sug = run_cli_json(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--quotas",
            "--allow-unanchored-suffix",
            "--out",
            "p_r1.toml",
            "--show-paths",
        ],
    );
    assert_eq!(sug["partition"]["training_tasks"], 2);
    assert_eq!(sug["selection"].as_array().unwrap().len(), 2);
    assert_eq!(
        sug["suggestion"]["excluded_by_log_index"]["unanchored"],
        serde_json::json!([24])
    );
    let sq = sug["suggestion"]["candidate_quotas"].as_array().unwrap();
    assert_eq!(sq[0]["max_total"], 2);
    assert_eq!(sq[1]["max_per_call"], 30);
    assert_eq!(sq[1]["max_total"], 50);

    // 3. Task straddling `anchored_head` (`20..=26` across anchor #23) MUST fail closed even with `--allow-unanchored-suffix`!
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             triage s1a v1 {leaf_hex} 1 6 {from} {until} passed training\n\
             triage s1b v2 {leaf_hex} 7 26 {from} {until} passed training\n"
        ),
    )
    .unwrap();
    let straddle_err = run_cli_err(
        dir,
        &[
            "policy",
            "suggest",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--subject",
            "triage",
            "--quotas",
            "--allow-unanchored-suffix",
            "--out",
            "straddle.toml",
        ],
    );
    assert!(straddle_err.contains("straddles checkpoint anchor boundary"));

    // 4. `--within-grant` negative controls:
    //    (a) Wrong-deployment `--within-grant` chain MUST fail closed!
    let wrong_dep_chain = mint_root_grant_v2(
        &env.root,
        &leaf.public_key(),
        Deployment {
            audience: CanonicalName::parse("other-deployment").unwrap(),
            workspace: env.deployment.workspace,
        },
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 100, 200).unwrap(),
            ],
            mask: 0x03,
            can_delegate: false,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    fs::write(dir.join("wrong_dep.cap"), &wrong_dep_chain).unwrap();

    //    (b) Non-monotonic multi-hop `--within-grant` chain (child widens parent's quota `1:20:40` -> `1:100:200`) MUST fail closed!
    let tight_parent_raw = mint_root_grant_v2(
        &env.root,
        &issuer.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services").unwrap(),
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 10, 100).unwrap(),
                QuotaLimit::new(1, 20, 40).unwrap(),
            ],
            mask: 0x03,
            can_delegate: true,
            not_before: env.now - 60,
            exp: env.now + 1800,
        },
    )
    .unwrap();
    let tight_parent_dec = DelegationChain::decode_exact(&tight_parent_raw).unwrap();
    let p_hop = &tight_parent_dec.hops()[0];
    let prev_dig = capgate_crypto::digest_slot(
        SuiteId::Ed25519Compat,
        DomainId::HopDigest,
        p_hop.raw_signed(),
    )
    .into_bytes();
    let widened_child_body = capgate_protocol::HopBody {
        chain_id: p_hop.body().chain_id,
        index: 1,
        revocation_id: ObjectId::from_bytes([0x99; 16]).unwrap(),
        parent_kid: issuer.kid(),
        parent_suite: SuiteId::Ed25519Compat,
        child: leaf.public_key(),
        deployment: env.deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "services/checkout").unwrap(),
        mask: 0x03,
        can_delegate: false,
        not_before: env.now - 50,
        exp: env.now + 1700,
        previous: prev_dig,
    };
    let widened_ext = capgate_protocol::HopV2Ext::new(
        &widened_child_body.scope,
        NAMESPACE_FILESYSTEM,
        Vec::new(),
        vec![
            QuotaLimit::new(0, 10, 100).unwrap(),
            QuotaLimit::new(1, 100, 200).unwrap(), // widens parent's `20:40`!
        ],
    )
    .unwrap();
    let widened_body_bytes = widened_child_body.to_v2_bytes(&widened_ext).unwrap();
    let widened_sig = issuer
        .sign_domain(DomainId::DelegationHop, &widened_body_bytes)
        .unwrap();
    let widened_signed_hop = capgate_protocol::SignedObject {
        body: widened_body_bytes,
        signature: widened_sig,
    }
    .to_bytes();
    let non_monotonic_chain =
        DelegationChain::encode_from_signed(&[p_hop.raw_signed().to_vec(), widened_signed_hop])
            .unwrap();
    fs::write(dir.join("non_monotonic.cap"), &non_monotonic_chain).unwrap();

    // Anchor full log so we test `--within-grant` and `simulate` cleanly.
    env.checkpoint_and_export(&mut gw, true);
    let full_sha = digest(&fs::read(env.incident_dir.join("audit.jsonl")).unwrap());
    fs::write(
        env.custody_dir.join("tasks.txt"),
        format!(
            "{full_sha}\n\
             triage s1a v1 {leaf_hex} 1 6 {from} {until} passed training\n\
             triage s1b v2 {leaf_hex} 7 12 {from} {until} passed training\n\
             triage s2a v3 {leaf_hex} 13 19 {from} {until} passed held-out\n\
             triage s2b v4 {leaf_hex} 20 22 {from} {until} passed held-out\n"
        ),
    )
    .unwrap();

    for bad_cap in ["wrong_dep.cap", "non_monotonic.cap"] {
        let err = run_cli_err(
            dir,
            &[
                "policy",
                "suggest",
                "--evidence",
                "incident",
                "--trust",
                "custody",
                "--subject",
                "triage",
                "--within-grant",
                bad_cap,
                "--out",
                "bad_within.toml",
            ],
        );
        assert!(err.contains("exceeds issuer authority"), "{bad_cap}: {err}");
    }

    // 5. Simulate on held-out `s2a` + `s2b`:
    //    Raise `quota_slot_1_max_per_call` from `"30"` to `"50"` (`max_total` remains `"50"` B per session!):
    //    (i) With `exclude_count = "1"` keeping `secrets`, `max_total = 50` B per session:
    //        `s2a` (`30` B allow + `secrets/k.pem` deny + `10` B allow = `40 <= 50`) and
    //        `s2b` (`45` B allow, fresh session quota `[0, 0]`, `45 <= 50`!)
    //        -> `0` divergences (`same_allow = 3`, `same_deny = 1`), proving `s2a`'s `40` B did NOT leak into `s2b` (`40 + 45 = 85 > 50`)!
    let orig_toml = fs::read_to_string(dir.join("p_r1.toml")).unwrap().replace(
        "quota_slot_1_max_per_call = \"30\"",
        "quota_slot_1_max_per_call = \"50\"",
    );
    fs::write(dir.join("p_r1.toml"), &orig_toml).unwrap();
    let sim_isolated = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "p_r1.toml",
            "--show-paths",
        ],
    );
    assert!(sim_isolated["simulation"]["first_divergence"].is_null());
    assert_eq!(sim_isolated["simulation"]["same_allow"], 3);
    assert_eq!(sim_isolated["simulation"]["same_deny"], 1);
    assert_eq!(
        sim_isolated["simulation"]["decisions"][2]["simulated_quota_before"],
        serde_json::json!([1, 30])
    );
    assert_eq!(
        sim_isolated["simulation"]["decisions"][3]["simulated_quota_before"],
        serde_json::json!([0, 0])
    );

    //    (ii) Edit `p_r1.toml` to remove leaf exclude (`exclude_count = "0"`) AND set `quota_slot_0_max_total = "10"`,
    //         `quota_slot_1_max_total = "45"` (`p_widened_tight.toml`):
    //        In `s2a`:
    //        - Index #13 (`a.rs`, `30` B) -> `SameAllow` (reserves `[1, 30]`).
    //        - Index #16 (`secrets/k.pem`, `10` B, originally `ResourceDenied`!):
    //          - Because `exclude_count = "0"` replaces old leaf exclude (and hop 0 has no exclude!),
    //            `30 + 10 = 40 <= 45` becomes `Change::NewAllow` (`expands_leaf_authority = true`) AND reserves `[1, 10]`!
    //        - Index #17 (`b.rs`, `10` B, originally `Succeeded`!):
    //          - Sees `simulated_quota_before == [2, 40]` (proving `NewAllow` reserved `[1, 10]`!) and
    //            `40 + 10 = 50 > 45` becomes `Change::NewDeny` (`QuotaExceeded`)!
    let widened_toml = orig_toml
        .replace(
            "exclude_count = \"1\"\nexclude_0_match = \"prefix\"\nexclude_0_scope = \"services/checkout/secrets\"\n",
            "exclude_count = \"0\"\n",
        )
        .replace("quota_slot_0_max_total = \"2\"", "quota_slot_0_max_total = \"10\"")
        .replace("quota_slot_1_max_per_call = \"50\"", "quota_slot_1_max_per_call = \"45\"")
        .replace("quota_slot_1_max_total = \"50\"", "quota_slot_1_max_total = \"45\"");
    fs::write(dir.join("p_widened.toml"), &widened_toml).unwrap();
    let sim_widened = run_cli_json(
        dir,
        &[
            "policy",
            "simulate",
            "--evidence",
            "incident",
            "--trust",
            "custody",
            "--candidate",
            "p_widened.toml",
            "--show-paths",
        ],
    );
    assert_eq!(sim_widened["simulation"]["expands_leaf_authority"], true);
    assert_eq!(sim_widened["simulation"]["new_allow"], 1);
    assert_eq!(sim_widened["simulation"]["new_deny"], 1);
    assert_eq!(sim_widened["simulation"]["first_divergence"], 16);
    assert_eq!(
        sim_widened["simulation"]["decisions"][1]["change"],
        "NewAllow"
    );
    assert_eq!(
        sim_widened["simulation"]["decisions"][2]["simulated_quota_before"],
        serde_json::json!([2, 40])
    );
    assert_eq!(
        sim_widened["simulation"]["decisions"][2]["change"],
        "NewDeny"
    );
    assert_eq!(
        sim_widened["simulation"]["decisions"][2]["hypothetical_reason"],
        "QuotaExceeded"
    );
}
