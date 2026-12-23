use super::*;

#[cfg(unix)]
#[test]
fn principal_bound_ipc_separates_principals_and_blocks_captured_replay() {
    use capgate_runtime::{GatewayClient, GatewayServer};
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("ipc");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src/auth")).unwrap();
    // A successful read may exceed the request frame limit, up to the executor bound.
    let contents = vec![0xa5; capgate_runtime::MAX_EXEC_READ_BYTES as usize];
    std::fs::write(ws.join("src/auth/login.rs"), &contents).unwrap();
    std::fs::write(ws.join(".env"), "SECRET=nope\n").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rogue_gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("ipc-split").unwrap(),
        workspace: ObjectId::from_bytes([0x55; 16]).unwrap(),
    };
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: now - 600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_key.public_key(),
            valid_from: now - 600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let policy = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
        observation: None,
    };
    let epoch = ValidatedEpoch::validate(policy, trust).unwrap();
    let pol_digest = *epoch.policy_digest().as_bytes();

    let db = dir.join("gw.db");
    let store =
        StateStore::provision_with_window(&db, &epoch, &ws, now - 600, now + 86_400).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let gw_pub = gw_key.public_key();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();

    // Socket safety guards: reject world-accessible mode, inside-workspace path, and DB companion.
    let sock = dir.join("gateway.sock");
    assert!(GatewayServer::bind(&gw, &sock, 0o666, None).is_err());
    assert!(GatewayServer::bind(&gw, &ws.join("inside.sock"), 0o600, None).is_err());
    assert!(GatewayServer::bind(&gw, &dir.join("gw.db-wal"), 0o600, None).is_err());

    let shared = dir.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(GatewayServer::bind(&gw, &shared.join("s"), 0o600, None).is_err());
    let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
    let smode = std::fs::symlink_metadata(&sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(smode, 0o600);

    let chain_id = ObjectId::from_bytes([0x61; 16]).unwrap();
    let rev_id = ObjectId::from_bytes([0x62; 16]).unwrap();
    let hop0 = build_signed_hop(
        &root,
        DomainId::RootGrant,
        &HopBody {
            chain_id,
            index: 0,
            revocation_id: rev_id,
            parent_kid: root.kid(),
            parent_suite: root.suite(),
            child: leaf_a.public_key(),
            deployment: deployment.clone(),
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
            previous: [0u8; 64],
        },
    );
    let chain_bytes = DelegationChain::encode_from_signed(&[hop0]).unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();

    // Serve 8 authenticated requests total across multiple clients, then cleanly shut down.
    let server_thread = std::thread::spawn(move || {
        let handled = server.serve(&mut gw, Some(8)).unwrap();
        assert_eq!(handled, 8);
        let recs = gw.store().load_log_records().unwrap();
        let ivs = gw.store().epoch_intervals().unwrap();
        gw.shutdown().unwrap();
        (recs, ivs)
    });

    // 1. Client with wrong pinned gateway public key MUST fail handshake before sending auth.
    assert!(
        GatewayClient::connect(&sock, &rogue_gw.public_key(), &leaf_a).is_err(),
        "wrong pinned gateway pubkey must fail handshake"
    );

    // 2. Principal A authenticates, queries next_seq (req #1), and submits ALLOW read (req #2).
    let mut client_a = GatewayClient::connect(&sock, &gw_pub, &leaf_a).unwrap();
    assert_eq!(client_a.next_seq(&chain_bytes).unwrap(), 1);
    let sub_allow = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf_a,
        &deployment,
        pol_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0x71; 16]).unwrap(),
        now,
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
            content: Vec::new(),
        },
    );
    let res_a = client_a.submit_action(&sub_allow).unwrap();
    assert_eq!(res_a.decision.decision, DecisionKind::Allow);
    assert_eq!(
        res_a.outcome,
        Some(capgate_protocol::ExecOutcome::Succeeded)
    );
    assert!(res_a.output.as_deref() == Some(contents.as_slice()));
    // Keep this caller alive while other principals make requests, including revocation.

    // 3. Principal B (distinct leaf) connects and attempts to query A's seq (req #3) or replay
    //    A's captured signed ActionSubmission (req #4) — BOTH MUST FAIL CLOSED with zero output!
    let mut client_b = GatewayClient::connect(&sock, &gw_pub, &leaf_b).unwrap();
    assert!(
        client_b.next_seq(&chain_bytes).is_err(),
        "principal B must not query principal A's stream sequence"
    );
    assert!(
        client_b.submit_action(&sub_allow).is_err(),
        "principal B must not retrieve principal A's captured action receipt or output"
    );
    drop(client_b);

    // 4. Root connects and revokes A's grant (req #5).
    let rev_bytes = build_revoke_submission(
        &chain_bytes,
        &root,
        &deployment,
        pol_digest,
        chain_id,
        0,
        rev_id,
        ObjectId::from_bytes([0x72; 16]).unwrap(),
        now,
    );

    let mut client_root = GatewayClient::connect(&sock, &gw_pub, &root).unwrap();
    let rev_res = client_root.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);
    assert!(!rev_res.replayed);
    // Exact retry by authenticated original issuer (Root) returns replayed=true (req #6).
    let rev_retry = client_root.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_retry.decision.decision, DecisionKind::RevokedAck);
    assert!(rev_retry.replayed);
    assert_eq!(rev_retry.auth_receipt_id, rev_res.auth_receipt_id);
    drop(client_root);

    // 5. Principal B presenting Root's captured RevokeSubmission MUST FAIL CLOSED (req #7)!
    let mut client_b2 = GatewayClient::connect(&sock, &gw_pub, &leaf_b).unwrap();
    assert!(
        client_b2.submit_revoke(&rev_bytes).is_err(),
        "principal B must not retrieve Root's captured revoke order receipt"
    );
    drop(client_b2);

    // 6. Principal A submits a fresh signed action after revocation -> DENY Revoked (req #8).

    let sub_after_rev = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf_a,
        &deployment,
        pol_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0x73; 16]).unwrap(),
        now,
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
            content: Vec::new(),
        },
    );
    let after_res = client_a.submit_action(&sub_after_rev).unwrap();
    assert_eq!(after_res.decision.decision, DecisionKind::Deny);
    assert_eq!(after_res.decision.reason, ReasonCode::Revoked);
    drop(client_a);

    let (recs, ivs) = server_thread.join().unwrap();
    assert!(
        !sock.exists(),
        "GatewayServer Drop must remove its owned socket"
    );
    let mut hist = BTreeMap::new();
    hist.insert(1, epoch);
    let rep = capgate_crypto::verify_log_from_genesis(
        &recs,
        &deployment,
        &hist,
        &capgate_crypto::VerifyOptions {
            effective_intervals: Some(ivs),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.allowed_count, 1);
    assert_eq!(rep.succeeded_count, 1);
    assert_eq!(rep.revoked_count, 1);
    assert_eq!(rep.denied_count, 1);
}
