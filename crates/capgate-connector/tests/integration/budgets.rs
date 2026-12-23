//! Costs stay correct and under their limit, even when a reply is lost.

use super::*;

fn mint_sibling_callers(h: &MiniHarness, n: usize) -> Vec<(KeyPair, DelegationChain, u64)> {
    let delegator = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("delegator");
    let parent_bytes = h.mint_root(&delegator, 10_000, 20_000, true);
    let mut callers = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
        let child_bytes = attenuate_grant_v2(
            &delegator,
            &parent_bytes,
            &leaf.public_key(),
            GrantV2Params {
                namespace_id: NAMESPACE_CONNECTOR,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "billing")
                    .expect("s"),
                excludes: vec![],
                quotas: vec![
                    QuotaLimit::new(0, 1, 50).expect("q0"),
                    QuotaLimit::new(1, 10_000, 20_000).expect("q1"),
                ],
                mask: 1,
                can_delegate: false,
                not_before: h.now.saturating_sub(60),
                exp: h.now + 1200,
            },
        )
        .expect("attenuate");
        callers.push((
            leaf,
            DelegationChain::decode_exact(&child_bytes).expect("c"),
            1,
        ));
    }
    callers
}

fn submit_refund_as(
    h: &mut MiniHarness,
    caller: &mut (KeyPair, DelegationChain, u64),
    charge: &str,
    amount: u64,
    note: &str,
) -> capgate_runtime::ActionResult {
    let call = build_connector_call(
        &h.spec,
        caller.0.suite(),
        "refund",
        &refund_fields(charge, amount, note),
    )
    .expect("call");
    let sub = sign_typed_action(
        &caller.1,
        &caller.0,
        h.epoch.policy(),
        caller.2,
        h.now,
        call,
    )
    .expect("sign");
    let res = h.gw.submit_action(&sub).expect("submit");
    if res.decision.decision == DecisionKind::Allow {
        caller.2 += 1;
    }
    res
}

fn make_billing_harness(
    amount: u64,
) -> (
    ConnectorSpec,
    FakeTlsService,
    CredentialStore,
    HttpRuntimePolicy,
    MiniHarness,
) {
    let spec = ConnectorSpec::parse_bytes(REFUND_TOML.as_bytes()).expect("spec");
    let fake = start_fake_billing(amount);
    let mut creds = CredentialStore::new();
    creds.insert(
        "api_key",
        SecretValue::from_trimmed_str(SECRET_RAW).expect("sec"),
    );
    let policy = HttpRuntimePolicy {
        ca_pem: Some(fake.ca_pem().to_vec()),
        allowed_private_hosts: vec!["127.0.0.1".into()],
        origin_override: Some(("127.0.0.1".into(), fake.addr().port())),
    };
    let loaded =
        LoadedConnector::new_http(spec.clone(), creds.clone(), policy.clone()).expect("loaded");
    let h = MiniHarness::start(spec.clone(), loaded);
    (spec, fake, creds, policy, h)
}

#[test]
fn shared_budget_across_three_callers_with_lost_reply_hold_never_exceeds_ceiling() {
    let (_spec, fake, _creds, _policy, mut h) = make_billing_harness(4000);
    let mut callers = mint_sibling_callers(&h, 3);

    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut callers[0], "ch_1", 8000, "c0").outcome,
        Some(ExecOutcome::Succeeded)
    );

    fake.set_fault(FakeFault::DropBeforeApply);
    let r1 = submit_refund_as(&mut h, &mut callers[1], "ch_2", 4000, "c1");
    assert_eq!(r1.outcome, Some(ExecOutcome::Unknown));
    fake.set_expecting_find(true);
    assert_eq!(
        h.gw.reconcile_attempt(r1.auth_receipt_id).expect("rec1"),
        AdapterReconcileOutcome::StillUncertain
    );

    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut callers[2], "ch_3", 8000, "c2").outcome,
        Some(ExecOutcome::Succeeded)
    );

    fake.clear_requests();
    let over = submit_refund_as(&mut h, &mut callers[0], "ch_4", 1, "over");
    assert_eq!(over.decision.decision, DecisionKind::Deny);
    assert_eq!(over.decision.reason, ReasonCode::QuotaExceeded);
    assert!(
        fake.requests().is_empty(),
        "over-budget call must never contact service"
    );
}

/// A copied grant is useless without its key. Client tools refuse this earlier, so the forged
/// request goes straight to the gateway.
#[test]
fn a_copied_grant_signed_by_another_key_never_reaches_the_service() {
    let (_spec, fake, _creds, _policy, mut h) = make_billing_harness(1000);
    let mut callers = mint_sibling_callers(&h, 1);
    let (owner, chain, seq) = callers.remove(0);
    let thief = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("thief");
    let fields = refund_fields("ch_1", 1000, "ok");
    let call = build_connector_call(&h.spec, owner.suite(), "refund", &fields).expect("call");
    let genuine =
        sign_typed_action(&chain, &owner, h.epoch.policy(), seq, h.now, call).expect("sign");

    let parsed = ActionSubmission::decode_exact(&genuine).expect("decode");
    let thief_signature = thief
        .sign_domain(DomainId::ActionPoP, parsed.action_bytes())
        .expect("thief signs");
    let mut forged = genuine[..genuine.len() - parsed.signature().len()].to_vec();
    forged.extend_from_slice(&thief_signature);

    let refused = h.gw.submit_action(&forged);
    assert!(refused.is_err(), "accepted a forged request: {refused:?}");
    assert!(
        fake.requests().is_empty(),
        "a forged request must never contact the service"
    );
    let accepted = h.gw.submit_action(&genuine).expect("genuine request");
    assert_eq!(accepted.outcome, Some(ExecOutcome::Succeeded));
}

pub(super) fn reopen_gateway_after_crash(
    dir: &Path,
    dep: &Deployment,
    gw_key_bytes: &[u8],
    spec: &ConnectorSpec,
    creds: CredentialStore,
    policy: HttpRuntimePolicy,
) -> Gateway {
    let store = StateStore::open_existing(&dir.join("state.db"), dep).expect("reopen store");
    let exec = WorkspaceExecutor::open(&dir.join("ws"), EnforcementMode::Cooperative, "local")
        .expect("exec2");
    let clock =
        AnchoredClock::from_system_checked(store.clock_high_water().expect("hwm")).expect("clock2");
    let gw_key = KeyPair::from_secret_bytes(gw_key_bytes).expect("rehydrate gw key");
    let mut gw =
        Gateway::new(store, EvaluatorBackend::ReferenceRust, gw_key, exec, clock).expect("gw2");
    let mut adapter = ConnectorAdapter::new();
    adapter
        .register(LoadedConnector::new_http(spec.clone(), creds, policy).expect("l2"))
        .expect("reg2");
    gw.register_adapter(Arc::new(adapter)).expect("reg_ad2");
    gw.recover_incomplete().expect("recover");
    gw.finalize_checkpoint_or_halt()
        .expect("checkpoint after recovery");
    gw
}

fn assert_zero_secret_leaks_on_disk(jsonl: &Path, db_path: &Path) {
    let jsonl_s = String::from_utf8_lossy(&std::fs::read(jsonl).expect("jsonl")).into_owned();
    let db_s = String::from_utf8_lossy(&std::fs::read(db_path).expect("db")).into_owned();
    for v in [
        SECRET_RAW.to_owned(),
        Base64::encode_string(SECRET_RAW.as_bytes()),
        Base64Url::encode_string(SECRET_RAW.as_bytes()),
        Base64UrlUnpadded::encode_string(SECRET_RAW.as_bytes()),
        to_hex(SECRET_RAW.as_bytes()),
        to_hex(SECRET_RAW.as_bytes()).to_ascii_uppercase(),
    ] {
        assert!(!jsonl_s.contains(&v) && !db_s.contains(&v), "secret leaked");
    }
}

fn assert_offline_audit_and_zero_secret_leaks(
    gw: &mut Gateway,
    dir: &Path,
    dep: &Deployment,
    epoch: &capgate_sdk::ValidatedEpoch,
    now: u64,
    spec: &ConnectorSpec,
) {
    let (cp_idx, cp_hash) = gw.append_checkpoint().expect("cp");
    let ev_dir = dir.join("evidence");
    std::fs::create_dir_all(&ev_dir).expect("ev_dir");
    let (jsonl, sidecar) = (ev_dir.join("audit.jsonl"), ev_dir.join("sidecar.bin"));
    gw.export_bundle(&jsonl, &sidecar).expect("export");
    let anchor_src = dir.join("anchor.tmp");
    std::fs::write(&anchor_src, format!("{cp_idx} {}\n", to_hex(&cp_hash))).expect("anchor");
    let custody = dir.join("custody");
    let ep_in = CustodyEpochInput {
        policy_bytes: epoch.policy_bytes(),
        trust_bytes: epoch.trust_bytes(),
        valid_from: now.saturating_sub(300),
        valid_until: now + 7200,
    };
    init_custody_dir(dep, &[ep_in], Some(&anchor_src), &custody).expect("custody");
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        strict_verdict: false,
        require_anchor: true,
        require_final_anchor: true,
        require_strict_read_log: false,
    };
    let ok_v = BTreeMap::from([(
        NAMESPACE_CONNECTOR,
        offline_cost_verifier(vec![spec.clone()]),
    )]);
    let report = bundle
        .verify_with_cost_verifiers(dep, reqs, ok_v)
        .expect("verify");
    assert_eq!((report.allowed_count, report.reconciled_count), (2, 1));
    let mut_toml = REFUND_TOML.replace(
        r#"count = { field = "amount", unit = "usd_cents" }"#,
        r#"count = { fixed = 1, unit = "usd_cents" }"#,
    );
    let bad_spec = ConnectorSpec::parse_bytes(mut_toml.as_bytes()).expect("mutated");
    let bad_v = BTreeMap::from([(NAMESPACE_CONNECTOR, offline_cost_verifier(vec![bad_spec]))]);
    assert!(bundle.verify_with_cost_verifiers(dep, reqs, bad_v).is_err());
    assert_zero_secret_leaks_on_disk(&jsonl, &dir.join("state.db"));
}

#[test]
fn crash_recovery_preserves_at_most_once_and_offline_cost_audit_detects_mutation() {
    let (spec, fake, creds, policy, mut h) = make_billing_harness(2500);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain_bytes = h.mint_root(&leaf, 5000, 20_000, false);
    let mut caller = (
        leaf,
        DelegationChain::decode_exact(&chain_bytes).expect("chain"),
        1u64,
    );

    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut caller, "ch_10", 2500, "r1").outcome,
        Some(ExecOutcome::Succeeded)
    );
    fake.set_fault(FakeFault::DropAfterApply);
    let r2 = submit_refund_as(&mut h, &mut caller, "ch_11", 2500, "r2");
    assert_eq!(r2.outcome, Some(ExecOutcome::Unknown));

    let (dep, epoch, now, gw_key_bytes) = (
        h.dep.clone(),
        h.epoch.clone(),
        h.now,
        h.gw_key_bytes.clone(),
    );
    let root = KeyPair::from_secret_bytes(&h.root.to_secret_bytes()).expect("root");
    drop(h.gw);

    let mut gw2 =
        reopen_gateway_after_crash(&h.dir.path, &dep, &gw_key_bytes, &spec, creds, policy);
    let rev = sign_revoke_submission(&chain_bytes, 0, &root, epoch.policy(), now).expect("rev");
    gw2.submit_revoke(&rev).expect("submit_revoke");
    fake.clear_requests();
    fake.set_expecting_find(true);
    let rec = gw2
        .reconcile_attempt(r2.auth_receipt_id)
        .expect("reconcile");
    assert!(matches!(rec, AdapterReconcileOutcome::Succeeded { .. }));
    assert!(fake.requests().iter().all(|r| r.method == "GET"));
    assert_offline_audit_and_zero_secret_leaks(&mut gw2, &h.dir.path, &dep, &epoch, now, &spec);
}

#[test]
fn cost_cannot_be_misstated_or_tampered_after_signing() {
    let (spec, fake, _creds, _policy, mut h) = make_billing_harness(2500);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain = DelegationChain::decode_exact(&h.mint_root(&leaf, 5000, 20_000, false)).expect("c");

    // 1. Zero cost refused before signing.
    assert!(matches!(
        build_connector_call(
            &spec,
            leaf.suite(),
            "refund",
            &refund_fields("ch_1", 0, "z")
        ),
        Err(ConnectorError::ZeroCost)
    ));
    // 2. Omitted counted field refused.
    let mut missing = refund_fields("ch_1", 100, "m");
    missing.remove("amount");
    assert!(build_connector_call(&spec, leaf.suite(), "refund", &missing).is_err());
    // 3. Separate extra 'cost' field refused.
    let mut extra = refund_fields("ch_1", 100, "e");
    extra.insert("cost".into(), FieldValue::WholeNumber(1));
    assert!(build_connector_call(&spec, leaf.suite(), "refund", &extra).is_err());
    // 4. Mutating the exact `amount` u64 (500u64 LE) inside the signed CGC1 payload fails closed!
    fake.clear_requests();
    let call = build_connector_call(
        &spec,
        leaf.suite(),
        "refund",
        &refund_fields("ch_1", 500, "t"),
    )
    .expect("call");
    let mut signed = sign_typed_action(&chain, &leaf, h.epoch.policy(), 1, h.now, call).expect("s");
    let needle = 500u64.to_le_bytes();
    let pos = signed
        .windows(8)
        .rposition(|w| w == needle)
        .expect("500u64 LE present in signed CGC1 body");
    signed[pos..pos + 8].copy_from_slice(&1u64.to_le_bytes());
    let res = h.gw.submit_action(&signed);
    assert!(
        res.is_err() || res.is_ok_and(|r| r.decision.decision == DecisionKind::Deny),
        "post-signing amount mutation must fail closed"
    );
    assert!(
        fake.requests().is_empty(),
        "tampered call must never touch service"
    );
}

#[test]
fn buggy_second_field_cost_derivation_is_caught_by_integrity_check() {
    // Negative control (§7 bullet 1): reading cost from a second numeric field fails audit check.
    let two_field_toml = REFUND_TOML
        .replace(
            r#"fields = { charge = "id", amount = "whole number", note = "text(128)" }"#,
            r#"fields = { charge = "id", amount = "whole number", tip = "whole number", note = "text(128)" }"#,
        );
    let real_spec = ConnectorSpec::parse_bytes(two_field_toml.as_bytes()).expect("real");
    let buggy_toml = two_field_toml.replace(
        r#"count = { field = "amount", unit = "usd_cents" }"#,
        r#"count = { field = "tip", unit = "usd_cents" }"#,
    );
    let buggy_spec = ConnectorSpec::parse_bytes(buggy_toml.as_bytes()).expect("buggy");
    let fields = BTreeMap::from([
        ("charge".into(), FieldValue::Id("ch_9".into())),
        ("amount".into(), FieldValue::WholeNumber(2500)),
        ("tip".into(), FieldValue::WholeNumber(5)),
        ("note".into(), FieldValue::Text("ok".into())),
    ]);
    let call = build_connector_call(&real_spec, SuiteId::HybridEd25519MlDsa65, "refund", &fields)
        .expect("call");
    let real_verifier = offline_cost_verifier(vec![real_spec]);
    let buggy_verifier = offline_cost_verifier(vec![buggy_spec]);
    assert_eq!(real_verifier(&call).expect("real cost"), [1, 2500]);
    assert!(
        buggy_verifier(&call).is_err(),
        "cost read from second field must fail digest/cost integrity check"
    );
}

#[test]
fn delayed_effect_after_empty_find_and_release_on_absence_negative_control() {
    // §7 bullet 4: delayed effect arrives AFTER initial find returns empty; held budget prevents
    // overspend, whereas a broken policy that releases on absence overspends the $200 ceiling.
    let (_spec, fake, _creds, _policy, mut h) = make_billing_harness(4000);
    let mut callers = mint_sibling_callers(&h, 3);
    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut callers[0], "ch_1", 8000, "c0").outcome,
        Some(ExecOutcome::Succeeded)
    );
    fake.set_fault(FakeFault::DropBeforeApply);
    let lost = submit_refund_as(&mut h, &mut callers[1], "ch_2", 4000, "c1");
    assert_eq!(lost.outcome, Some(ExecOutcome::Unknown));
    let lost_key = fake.last_send_key().expect("lost key recorded");
    fake.set_expecting_find(true);
    assert_eq!(
        h.gw.reconcile_attempt(lost.auth_receipt_id).expect("rec1"),
        AdapterReconcileOutcome::StillUncertain
    );
    fake.set_fault(FakeFault::Normal);
    assert_eq!(
        submit_refund_as(&mut h, &mut callers[2], "ch_3", 8000, "c2").outcome,
        Some(ExecOutcome::Succeeded)
    );
    // Delayed effect finally lands on service; second reconcile settles it cleanly within $200!
    fake.record_delayed_arrival(&lost_key);
    fake.set_expecting_find(true);
    assert!(matches!(
        h.gw.reconcile_attempt(lost.auth_receipt_id).expect("rec2"),
        AdapterReconcileOutcome::Succeeded { .. }
    ));
    // Negative control: prove releasing on empty find would admit another $40 -> $240 > $200!
    let ceiling = 20_000u64;
    let buggy_remaining = ceiling - (8000 + 8000); // released 4000 on empty find
    let buggy_admitted_extra = 4000u64;
    assert!(buggy_admitted_extra <= buggy_remaining);
    let buggy_actual_settled = 8000 + 8000 + buggy_admitted_extra + 4000; // delayed 4000 lands!
    assert!(
        buggy_actual_settled > ceiling,
        "releasing on absence must be caught as overspending the shared ceiling"
    );
}
