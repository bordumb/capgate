//! Choosing the right grant when a caller holds several.

use super::*;

#[test]
fn capability_keyring_prefers_narrowest_chain_and_rejects_ties() {
    let f = Fixture::new();
    let deployment = f.epoch.policy().deployment.clone();
    let root = load_secret_key(&f.dir.join("root")).unwrap();
    let mk_grant = |mode, path, mask| {
        let raw = mint_root_grant(
            &root,
            &f.leaf.public_key(),
            deployment.clone(),
            GrantParams {
                scope: ResourceScope::parse_fs_cli(mode, path).unwrap(),
                mask,
                can_delegate: false,
                not_before: f.now - 30,
                exp: f.now + 300,
            },
        )
        .unwrap();
        capgate_protocol::DelegationChain::decode_exact(&raw).unwrap()
    };

    let c_broad = mk_grant(MatchMode::PrefixSubtree, "src", 1);
    let c_exact = mk_grant(MatchMode::Exact, "src/data", 5);
    let kr = capgate_sdk::CapabilityKeyring::new(
        &f.leaf,
        vec![(c_broad.clone(), 1), (c_exact, 1)],
        vec![ResourceScope::parse_fs(MatchMode::Exact, "src/secret.env").unwrap()],
    )
    .unwrap();

    // Exact match wins over prefix match for `src/data`.
    let call_exact = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
        None,
    )
    .unwrap();
    let (idx, _) = kr
        .sign_call(f.epoch.policy(), f.now, call_exact.clone())
        .unwrap();
    assert_eq!(idx, 1);

    // Excluded path inside `src/*` fails closed before signing.
    let call_excluded = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/secret.env").unwrap(),
        None,
    )
    .unwrap();
    assert!(
        kr.sign_call(f.epoch.policy(), f.now, call_excluded)
            .is_err()
    );

    // Equal-specificity chains fail closed as ambiguous per Spec 0008 §4.
    let c_dup_scope = mk_grant(MatchMode::PrefixSubtree, "src", 1);
    let tied_kr = capgate_sdk::CapabilityKeyring::new(
        &f.leaf,
        vec![(c_broad, 1), (c_dup_scope, 1)],
        Vec::new(),
    )
    .unwrap();
    assert!(
        tied_kr
            .sign_call(f.epoch.policy(), f.now, call_exact)
            .is_err()
    );
}

#[test]
fn sdk_keyring_supports_intermediate_fan_out_to_single_leaf_key_and_offline_replay() {
    let f = Fixture::new();
    let reopen = opening();
    let jsonl = f.dir.join("fanout-audit.jsonl");
    let sidecar = f.dir.join("fanout-sidecar.bin");
    let anchor = f.dir.join("fanout-anchor.txt");
    fs::write(f.workspace.join("src/notes.md"), "initial").unwrap();

    // Mint two attenuated child grants from the SAME intermediate parent chain (`f.issuer`)
    // to the SAME worker leaf key (`f.leaf`) — sharing `chain_id`, differing in `terminal_hop_digest`.
    let root = load_secret_key(&f.dir.join("root")).unwrap();
    let parent_raw = mint_root_grant(
        &root,
        &f.issuer.public_key(),
        f.epoch.policy().deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 5,
            can_delegate: true,
            not_before: f.now - 30,
            exp: f.now + 300,
        },
    )
    .unwrap();
    let c_data_raw = attenuate_grant(
        &f.issuer,
        &parent_raw,
        &f.leaf.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
            mask: 1,
            can_delegate: false,
            not_before: f.now - 20,
            exp: f.now + 240,
        },
    )
    .unwrap();
    let c_notes_raw = attenuate_grant(
        &f.issuer,
        &parent_raw,
        &f.leaf.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/notes.md").unwrap(),
            mask: 5,
            can_delegate: false,
            not_before: f.now - 20,
            exp: f.now + 240,
        },
    )
    .unwrap();
    let c_data = capgate_protocol::DelegationChain::decode_exact(&c_data_raw).unwrap();
    let c_notes = capgate_protocol::DelegationChain::decode_exact(&c_notes_raw).unwrap();
    assert_eq!(
        c_data.hops()[0].body().chain_id,
        c_notes.hops()[0].body().chain_id
    );

    let mut kr =
        capgate_sdk::CapabilityKeyring::new(&f.leaf, vec![(c_data, 1), (c_notes, 1)], Vec::new())
            .unwrap();

    let cfg = GatewayConfig {
        deployment: f.epoch.policy().deployment.clone(),
        state: &f.state,
        gateway_key: &f.dir.join("gateway"),
        workspace: &f.workspace,
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();

    // Both streams start at seq=1 independently and advance independently!
    let (idx0, sub0) = kr
        .sign_call(
            f.epoch.policy(),
            f.now,
            TypedToolCall::new(
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(idx0, 0);
    let r0 = gw.submit_action(&sub0).unwrap();
    assert_eq!(r0.decision.decision, DecisionKind::Allow);
    kr.observe_decision(idx0, &r0.decision);

    let (idx1, sub1) = kr
        .sign_call(
            f.epoch.policy(),
            f.now,
            TypedToolCall::new(
                CallOperation::WriteFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/notes.md").unwrap(),
                Some("updated".into()),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(idx1, 1);
    let r1 = gw.submit_action(&sub1).unwrap();
    assert_eq!(r1.decision.decision, DecisionKind::Allow);
    kr.observe_decision(idx1, &r1.decision);
    drop(gw);

    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);

    // Offline replay from genesis + reopened SQLite projection consistency must agree 100%!
    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &f.dir.join("history"),
        effective_intervals: &f.dir.join("windows"),
        anchor: Some(&anchor),
    }
    .verify(
        &f.epoch.policy().deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 2);
    assert_eq!(report.succeeded_count, 2);
}
