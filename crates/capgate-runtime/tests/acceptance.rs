//! Spec 0001 §7. Exercise one deployment with two sibling issuing principals.
mod common;
use capgate_crypto::{
    KeyPair, ValidatedEpoch, VerifyOptions, digest_slot, trust_digest, verify_log_from_genesis,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, HopBody, MatchMode, ObjectId, PolicyRecord, ProfileId, ReasonCode,
    ResourceScope, SCHEMA_VERSION, SuiteId, ToolCallRecord, TrustBundle, TrustEntry, TrustRole,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, GatewayClient, GatewayServer, RuntimeError,
    StateStore, WorkspaceExecutor, classify_mcp_message,
};
use common::{build_action_submission, build_revoke_submission, build_signed_hop};
use std::{
    fs,
    sync::Barrier,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn client_metadata_is_strict_and_never_changes_the_call() {
    for version in ["2025-03-26", "2025-06-18", "2025-11-25", "unknown"] {
        let init=r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"VERSION","clientInfo":{"name":"demo","title":"client","description":"test","version":"1","websiteUrl":"example"},"capabilities":{}}}"#.replace("VERSION",version);
        assert_eq!(
            classify_mcp_message(init.as_bytes()).is_ok(),
            version != "unknown"
        );
    }
    let call = |extra: &str| {
        let msg=r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/a"}EXTRA}}"#.replace("EXTRA",extra);
        classify_mcp_message(msg.as_bytes())
    };
    let plain = call("").unwrap();
    for meta in [
        r#","_meta":{"threadId":"test","progressToken":0}"#,
        r#","_meta":{"claudecode/toolUseId":"abc","progressToken":1}"#,
        r#","_meta":{"callId":"c","itemId":"i","sessionId":"s","threadId":"t","windowId":"w:0",
            "x-codex-turn-metadata":{"turn_id":"t","sandbox_mode":"read-only",
              "user_input_requested_during_turn":true,"turn_started_at_unix_ms":1234567890123}}"#,
    ] {
        assert_eq!(call(meta).unwrap(), plain);
    }
    for bad in [
        r#","_meta":{"path":"elsewhere"}"#,
        r#","_meta":{"threadId":1}"#,
        r#","_meta":{"callId":""}"#,
        r#","_meta":{"itemId":true}"#,
        r#","_meta":{"x-codex-turn-metadata":"plain"}"#,
        r#","_meta":{"x-codex-turn-metadata":{"turn_id":"a","turn_id":"b"}}"#,
        r#","_meta":{"x-codex-turn-metadata":{"turn_started_at_unix_ms":9007199254740992}}"#,
        r#","_meta":{"x-codex-turn-metadata":{"auto_review_enabled":"yes"}}"#,
        r#","_meta":{"x-codex-turn-metadata":{"path":"elsewhere"}}"#,
        r#","_meta":{"progressToken":0,"progressToken":1}"#,
        r#","_meta":{"progressToken":-1}"#,
        r#","_meta":false"#,
        r#","mask":4"#,
    ] {
        assert!(call(bad).is_err(), "{bad}");
    }
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"progressToken":0}}}"#).is_ok());
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"threadId":"t"}}}"#).is_err());
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"x-codex-turn-metadata":{}}}}"#).is_err());
    assert!(call(&format!(r#","_meta":{{"windowId":"{}"}}"#, "x".repeat(129))).is_err());
}

#[test]
fn concurrent_siblings_isolate_ids_denials_and_revocation_across_restart() {
    let id = |x| ObjectId::from_bytes([x; 16]).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deployment = Deployment {
        audience: CanonicalName::parse("siblings").unwrap(),
        workspace: id(1),
    };
    let key = || KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let (root, signer, intermediate) = (key(), key(), key());
    let pubkey = signer.public_key();
    let trust = TrustBundle {
        epoch: 1,
        entries: [
            (TrustRole::Root, root.public_key()),
            (TrustRole::ReceiptSigner, pubkey.clone()),
        ]
        .into_iter()
        .map(|(role, key)| TrustEntry {
            role,
            key,
            valid_from: now - 60,
            valid_until: now + 600,
            revoked_at: 0,
        })
        .collect(),
    };
    let epoch = ValidatedEpoch::validate(
        PolicyRecord {
            deployment: deployment.clone(),
            profile: ProfileId::Default,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 86400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(root.suite(), &trust),
        },
        trust,
    )
    .unwrap();
    let digest = *epoch.policy_digest().as_bytes();
    let chain_id = id(2);
    let base = HopBody {
        chain_id,
        index: 0,
        revocation_id: id(3),
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: intermediate.public_key(),
        deployment: deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        mask: 1,
        can_delegate: true,
        not_before: now - 30,
        exp: now + 300,
        previous: [0; 64],
    };
    let first = build_signed_hop(&root, DomainId::RootGrant, &base);
    let previous = |raw: &[u8]| digest_slot(root.suite(), DomainId::HopDigest, raw).into_bytes();
    let branch = |rev: u8| {
        let (issuer, leaf) = (key(), key());
        let second = build_signed_hop(
            &intermediate,
            DomainId::DelegationHop,
            &HopBody {
                index: 1,
                revocation_id: id(rev),
                parent_kid: intermediate.kid(),
                child: issuer.public_key(),
                previous: previous(&first),
                ..base.clone()
            },
        );
        // Both issuers independently choose the same revocation ID.
        let third = build_signed_hop(
            &issuer,
            DomainId::DelegationHop,
            &HopBody {
                index: 2,
                revocation_id: id(6),
                parent_kid: issuer.kid(),
                child: leaf.public_key(),
                previous: previous(&second),
                can_delegate: false,
                ..base.clone()
            },
        );
        let raw = DelegationChain::encode_from_signed(&[first.clone(), second, third]).unwrap();
        (issuer, leaf, DelegationChain::decode_exact(&raw).unwrap())
    };
    let (ia, la, a) = branch(4);
    let (ib, lb, b) = branch(5);
    let action = |chain: &DelegationChain, leaf: &KeyPair, seq, n, path: &str| {
        build_action_submission(
            chain.raw(),
            chain,
            leaf,
            &deployment,
            digest,
            chain_id,
            seq,
            id(n),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
                content: vec![],
            },
        )
    };
    let order = |chain: &DelegationChain, issuer: &KeyPair, n| {
        build_revoke_submission(
            chain.raw(),
            issuer,
            &deployment,
            digest,
            chain_id,
            2,
            id(6),
            id(n),
            now,
        )
    };
    // A short pathname also fits Darwin's sockaddr_un.
    let dir = std::path::Path::new("/tmp").join(format!(
        "capgate-{}",
        capgate_protocol::to_hex(capgate_crypto::random_object_id().unwrap().as_bytes())
    ));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/data"), b"hello").unwrap();
    let db = dir.join("db");
    let gateway = |store, clock| {
        Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&signer.to_secret_bytes()).unwrap(),
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap(),
            clock,
        )
        .unwrap()
    };
    let store = StateStore::provision_with_root(&db, &epoch, &ws).unwrap();
    let mut gw = gateway(store, AnchoredClock::from_system_checked(0).unwrap());
    let sock = dir.join("sock");
    let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
    let barrier = Barrier::new(2);
    let read = |chain: &DelegationChain, leaf: &KeyPair, seq, action_id| {
        let mut client = GatewayClient::connect(&sock, &pubkey, leaf).unwrap();
        barrier.wait();
        client
            .submit_action(&action(chain, leaf, seq, action_id, "src/data"))
            .unwrap()
    };
    std::thread::scope(|s| {
        let handler = s.spawn(|| server.serve(&mut gw, Some(2)).unwrap());
        let r1 = s.spawn(|| read(&a, &la, 1, 7));
        let r2 = s.spawn(|| read(&b, &lb, 1, 7));
        for reply in [r1.join().unwrap(), r2.join().unwrap()] {
            assert_eq!(reply.output.as_deref(), Some(b"hello".as_slice()));
        }
        assert_eq!(handler.join().unwrap(), 2);
    });
    let deny = action(&a, &la, 2, 8, "other");
    let receipt = gw.submit_action(&deny).unwrap();
    assert_eq!(receipt.decision.reason, ReasonCode::ResourceDenied);
    let before = gw.store().load_log_records().unwrap();
    assert!(matches!(
        gw.submit_action(&action(&a, &la, 2, 8, "src/data")),
        Err(RuntimeError::Conflict(_))
    ));
    assert!(gw.submit_revoke(&order(&a, &ib, 9)).is_err());
    // A signed request from a different branch cannot be substituted.
    assert!(
        gw.submit_action(&action(&b, &la, 2, 10, "src/data"))
            .is_err()
    );
    assert_eq!(gw.store().load_log_records().unwrap(), before);
    let rev = order(&a, &ia, 11);
    assert_eq!(
        gw.submit_revoke(&rev).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    assert!(gw.submit_revoke(&rev).unwrap().replayed);
    let changed_order = build_revoke_submission(
        a.raw(),
        &ia,
        &deployment,
        digest,
        chain_id,
        2,
        id(6),
        id(11),
        now - 1,
    );
    assert!(matches!(
        gw.submit_revoke(&changed_order),
        Err(RuntimeError::Conflict(
            "order_id reused with different signed bytes"
        ))
    ));
    assert_eq!(
        gw.submit_revoke(&order(&a, &ia, 12))
            .unwrap()
            .decision
            .decision,
        DecisionKind::RevokedAck
    );
    gw.append_checkpoint().unwrap();
    drop(gw);
    let store = StateStore::open_existing(&db, &deployment).unwrap();
    // Simulate a wall clock that has fallen behind the stored high-water mark.
    let high = store.clock_high_water().unwrap();
    let mut stale = gateway(store, AnchoredClock::fixed_for_test(high - 10));
    assert!(matches!(
        stale.submit_action(&deny),
        Err(RuntimeError::Clock(_))
    ));
    drop(stale);
    let mut gw = gateway(
        StateStore::open_existing(&db, &deployment).unwrap(),
        AnchoredClock::from_system_checked(high).unwrap(),
    );
    let retry = gw.submit_action(&deny).unwrap();
    assert!(retry.replayed);
    assert_eq!(retry.auth_receipt_id, receipt.auth_receipt_id);
    assert_eq!(retry.decision, receipt.decision);
    assert!(retry.outcome.is_none());
    assert_eq!(
        gw.submit_action(&action(&a, &la, 2, 13, "src/data"))
            .unwrap()
            .decision
            .reason,
        ReasonCode::Revoked
    );
    assert_eq!(
        gw.submit_action(&action(&b, &lb, 2, 13, "src/data"))
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );
    assert_eq!(
        gw.submit_action(&action(&b, &lb, 2, 14, "src/data"))
            .unwrap()
            .decision
            .reason,
        ReasonCode::Replay
    );
    // Two clients compete for the same next slot on one active stream.
    std::thread::scope(|s| {
        let handler = s.spawn(|| server.serve(&mut gw, Some(2)).unwrap());
        let x = s.spawn(|| read(&b, &lb, 3, 15));
        let y = s.spawn(|| read(&b, &lb, 3, 16));
        let replies = [x.join().unwrap(), y.join().unwrap()];
        assert_eq!(
            replies
                .iter()
                .filter(|r| r.decision.decision == DecisionKind::Allow && r.output.is_some())
                .count(),
            1
        );
        assert_eq!(
            replies
                .iter()
                .filter(|r| r.decision.reason == ReasonCode::Replay && r.outcome.is_none())
                .count(),
            1
        );
        assert_eq!(handler.join().unwrap(), 2);
    });
    // Order IDs, too, are scoped to the issuing key.
    assert_eq!(
        gw.submit_revoke(&order(&b, &ib, 11))
            .unwrap()
            .decision
            .decision,
        DecisionKind::RevokedAck
    );
    let (index, hash) = gw.append_checkpoint().unwrap();
    let report = verify_log_from_genesis(
        &gw.store().load_log_records().unwrap(),
        &deployment,
        &[(1, epoch)].into(),
        &VerifyOptions {
            expected_checkpoint_index: Some(index),
            expected_checkpoint_hash: Some(hash),
            require_final_anchor: true,
            effective_intervals: Some(gw.store().epoch_intervals().unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        (
            report.allowed_count,
            report.denied_count,
            report.revoked_count
        ),
        (4, 4, 3)
    );
    drop(gw);
    drop(server);
    fs::remove_dir_all(dir).unwrap();
}
