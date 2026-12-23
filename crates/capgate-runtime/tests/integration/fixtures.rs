use super::*;

static COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("capgate-rt-{prefix}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(super) struct Workspace {
    pub(super) dir: std::path::PathBuf,
    pub(super) ws: std::path::PathBuf,
    pub(super) now: u64,
    pub(super) root: KeyPair,
    pub(super) deployment: Deployment,
    pub(super) root_pub: capgate_protocol::EncodedKey,
    pub(super) gw_pub: capgate_protocol::EncodedKey,
    pub(super) gw_key: KeyPair,
    pub(super) epoch1: ValidatedEpoch,
    pub(super) gw_secret_bytes: Vec<u8>,
}

pub(super) struct Scenario {
    pub(super) base: Workspace,
    pub(super) leaf: KeyPair,
    pub(super) epoch2: ValidatedEpoch,
    pub(super) pol1_digest: [u8; 64],
    pub(super) chain_id: ObjectId,
    pub(super) chain_bytes: Vec<u8>,
    pub(super) chain: DelegationChain,
    pub(super) sub: Vec<u8>,
    pub(super) rev: Vec<u8>,
}

pub(super) fn make_epoch(
    ep: u64,
    root_pub: &capgate_protocol::EncodedKey,
    gw_pub: &capgate_protocol::EncodedKey,
    deployment: &Deployment,
    now: u64,
) -> ValidatedEpoch {
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root_pub.clone(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_pub.clone(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: ep, entries };
    let policy = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: ep,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
        observation: None,
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}

pub(super) fn workspace() -> Workspace {
    workspace_at(temp_dir("gateway"))
}

fn workspace_at(dir: std::path::PathBuf) -> Workspace {
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.txt"), "hello").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("rt-d26").unwrap(),
        workspace: ObjectId::from_bytes([0x88; 16]).unwrap(),
    };
    let root_pub = root.public_key();
    let gw_pub = gw_key.public_key();

    let epoch1 = make_epoch(1, &root_pub, &gw_pub, &deployment, now);
    let gw_secret_bytes = gw_key.to_secret_bytes();
    Workspace {
        dir,
        ws,
        now,
        root,
        deployment,
        root_pub,
        gw_pub,
        gw_key,
        epoch1,
        gw_secret_bytes,
    }
}
pub(super) fn scenario() -> Scenario {
    let base = workspace();
    let Workspace {
        ref root,
        ref root_pub,
        ref gw_pub,
        ref deployment,
        ref epoch1,
        now,
        ..
    } = base;
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let epoch2 = make_epoch(2, root_pub, gw_pub, deployment, now);
    let pol1_digest = policy_digest(epoch1.policy()).into_bytes();
    let chain_id = ObjectId::from_bytes([0x11; 16]).unwrap();
    let hop0_body = HopBody {
        chain_id,
        index: 0,
        revocation_id: ObjectId::from_bytes([0x12; 16]).unwrap(),
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: leaf.public_key(),
        deployment: deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        mask: 0x01,
        can_delegate: false,
        not_before: now - 60,
        exp: now + 600,
        previous: [0u8; 64],
    };
    let hop0 = build_signed_hop(root, DomainId::RootGrant, &hop0_body);
    let chain_bytes = DelegationChain::encode_from_signed(&[hop0]).unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let read_call = ToolCallRecord {
        schema: SCHEMA_VERSION,
        operation: CallOperation::ReadFile,
        resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
        content: Vec::new(),
    };
    let sub = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0x13; 16]).unwrap(),
        now,
        read_call,
    );
    let rev = build_revoke_submission(
        &chain_bytes,
        root,
        deployment,
        pol1_digest,
        chain_id,
        0,
        ObjectId::from_bytes([0x12; 16]).unwrap(),
        ObjectId::from_bytes([0x14; 16]).unwrap(),
        now,
    );
    Scenario {
        base,
        leaf,
        epoch2,
        pol1_digest,
        chain_id,
        chain_bytes,
        chain,
        sub,
        rev,
    }
}
pub(super) static CWD: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) struct CwdGuard(pub(super) std::path::PathBuf);
impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

pub(super) fn export_gateway(dir: &std::path::Path, name: &str) -> Gateway {
    let Workspace {
        ws, epoch1, gw_key, ..
    } = workspace_at(dir.to_owned());
    let store = StateStore::provision_with_root(&dir.join(name), &epoch1, &ws).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap()
}
