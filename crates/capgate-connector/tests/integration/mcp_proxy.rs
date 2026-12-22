//! Connector operations offered to a client over MCP.

use super::*;

fn mint_mcp_billing_chain(
    root: &KeyPair,
    leaf: &KeyPair,
    dep: Deployment,
    now: u64,
    out_path: &Path,
) {
    let chain = mint_root_grant_v2(
        root,
        &leaf.public_key(),
        dep,
        GrantV2Params {
            namespace_id: NAMESPACE_CONNECTOR,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "billing").expect("s"),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 20).expect("q0"),
                QuotaLimit::new(1, 5000, 10_000).expect("q1"),
            ],
            mask: 1,
            can_delegate: false,
            not_before: now.saturating_sub(60),
            exp: now + 1800,
        },
    )
    .expect("mint");
    std::fs::write(out_path, chain).expect("chain");
}

fn build_billing_adapter(fake: &FakeTlsService, spec: &ConnectorSpec) -> Arc<dyn ResourceAdapter> {
    let mut creds = CredentialStore::new();
    creds.insert(
        "api_key",
        SecretValue::from_trimmed_str(SECRET_RAW).expect("s"),
    );
    let policy = HttpRuntimePolicy {
        ca_pem: Some(fake.ca_pem().to_vec()),
        allowed_private_hosts: vec!["127.0.0.1".into()],
        origin_override: Some(("127.0.0.1".into(), fake.addr().port())),
    };
    let mut adapter = ConnectorAdapter::new();
    adapter
        .register(LoadedConnector::new_http(spec.clone(), creds, policy).expect("l"))
        .expect("reg");
    Arc::new(adapter)
}

fn setup_mcp_billing_env(
    dir: &Path,
    fake: &FakeTlsService,
    spec: &ConnectorSpec,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    Deployment,
    Arc<dyn ResourceAdapter>,
) {
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");
    let now = AnchoredClock::from_system_checked(0)
        .expect("c")
        .sample_checked(0, 30)
        .expect("now");
    let dep = Deployment {
        audience: CanonicalName::parse("mcp-conn-test").expect("aud"),
        workspace: capgate_crypto::random_object_id().expect("id"),
    };
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("r");
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("g");
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("l");
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        root: root.public_key(),
        gateway: gw_key.public_key(),
        valid_from: now.saturating_sub(300),
        valid_until: now + 7200,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .expect("ep");
    let state = dir.join("state.db");
    StateStore::provision_with_window(&state, &epoch, &ws, now.saturating_sub(300), now + 7200)
        .expect("store");
    let (gw_key_p, leaf_p) = (dir.join("gw.key"), dir.join("leaf.key"));
    save_secret_key(&gw_key_p, &gw_key).expect("save gw");
    save_secret_key(&leaf_p, &leaf).expect("save leaf");
    mint_mcp_billing_chain(&root, &leaf, dep.clone(), now, &dir.join("leaf.cap"));
    (
        state,
        ws,
        gw_key_p,
        leaf_p,
        dep,
        build_billing_adapter(fake, spec),
    )
}

const MCP_BILLING_SESSION_INPUT: &str = concat!(
    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
    "\n",
    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    "\n",
    r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    "\n",
    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"refund","arguments":{"charge":"ch_1","amount":2500,"note":"ok"}}}"#,
    "\n",
    r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"refund","arguments":{"charge":"ch_2","amount":50000,"note":"over"}}}"#,
    "\n",
);

#[test]
fn mcp_proxy_exposes_connector_schema_executes_and_enforces_budget() {
    let dir = TempDir::new("mcp-e2e");
    let spec = ConnectorSpec::parse_bytes(REFUND_TOML.as_bytes()).expect("spec");
    let fake = start_fake_billing(2500);
    let (state, ws, gw_key_p, leaf_p, dep, adapter) =
        setup_mcp_billing_env(&dir.path, &fake, &spec);
    let cfg = GatewayConfig {
        state: &state,
        workspace: &ws,
        deployment: dep,
        gateway_key: &gw_key_p,
        exports: None,
    };
    let tools = Arc::new(ConnectorMcpTools::new(vec![spec]).expect("tools"));
    let chain_p = dir.path.join("leaf.cap");
    let session = McpSession::local_keyring_with_adapters(
        &cfg,
        &[chain_p.as_path()],
        &leaf_p,
        None,
        Vec::new(),
        vec![adapter],
        load_secret_key,
    )
    .expect("session")
    .with_tool_provider(tools);

    let mut out = Vec::new();
    session
        .run(
            MCP_BILLING_SESSION_INPUT.as_bytes(),
            &mut out,
            sign_typed_action,
        )
        .expect("run");
    let lines: Vec<serde_json::Value> = String::from_utf8(out)
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(lines.len(), 4);
    let refund = lines[1]["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|t| t["name"] == "refund")
        .expect("bare refund tool");
    assert_eq!(refund["inputSchema"]["additionalProperties"], false);
    assert_eq!(refund["inputSchema"]["properties"]["amount"]["minimum"], 1);
    assert!(
        lines[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("re_1")
    );
    assert_eq!(lines[3]["error"]["code"], -32001);
    assert_eq!(lines[3]["error"]["data"]["reason"], "QuotaExceeded");
    assert_eq!(fake.requests().len(), 2);
}

#[test]
fn mcp_proxy_requires_qualified_names_when_connector_operations_collide() {
    let spec1 = ConnectorSpec::parse_bytes(REFUND_TOML.as_bytes()).expect("spec1");
    let spec2 = ConnectorSpec::parse_bytes(
        REFUND_TOML
            .replace(r#"name = "billing""#, r#"name = "billing2""#)
            .as_bytes(),
    )
    .expect("spec2");
    let multi = ConnectorMcpTools::new(vec![spec1, spec2]).expect("multi");
    let entries = multi.tool_list_json_entries(false);
    assert!(
        entries
            .iter()
            .any(|e| e.contains(r#""name":"billing__refund""#))
    );
    assert!(
        entries
            .iter()
            .any(|e| e.contains(r#""name":"billing2__refund""#))
    );
    assert!(
        multi
            .classify_call(SuiteId::HybridEd25519MlDsa65, "refund", &[])
            .is_err()
    );
}
