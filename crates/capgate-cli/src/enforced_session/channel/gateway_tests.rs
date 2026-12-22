//! Opens connections through a live gateway, so grants, limits and revocation are the real ones.

use super::connector::{Dialer, OutboundConnector};
use super::endpoint::ConnectionOpener;
use super::grant::{ChannelGrant, NAMESPACE_OUTBOUND_CONNECTION, mint_channel_grant};
use super::lifecycle::{Lifecycle, LivenessGuard, Refusal};
use super::opener::GatewayOpener;
use super::target::ChannelTarget;
use crate::enforced_session::tests::LiveGatewayFixture;
use capgate_protocol::{
    CallOperation, DelegationChain, MatchMode, NAMESPACE_FILESYSTEM, QuotaLimit, ResourceScope,
    SCHEMA_VERSION_V2, SuiteId,
};
use capgate_sdk::{
    GrantV2Params, KeyPair, extract_chain_dependencies, mint_root_grant_v2, mint_root_grant_v3,
};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SUITE: SuiteId = SuiteId::HybridEd25519MlDsa65;

type Alteration = Box<dyn FnOnce(&mut GrantV2Params)>;

struct LocalDialer {
    address: SocketAddr,
    reachable: Arc<AtomicBool>,
}

impl Dialer for LocalDialer {
    fn dial(&self, target: &ChannelTarget, _deadline: Instant) -> io::Result<TcpStream> {
        assert_eq!(target.to_string(), "api.example.com:443");
        if !self.reachable.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        TcpStream::connect(self.address)
    }
}

fn workspace_grant(gateway: &LiveGatewayFixture) -> DelegationChain {
    let worker = KeyPair::generate(SUITE).unwrap();
    let raw = mint_root_grant_v2(
        &gateway.root_kp,
        &worker.public_key(),
        gateway.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: gateway.now - 60,
            exp: gateway.now + 600,
        },
    )
    .unwrap();
    DelegationChain::decode_exact(&raw).unwrap()
}

struct Rig {
    gateway: LiveGatewayFixture,
    connector: Arc<OutboundConnector>,
    server: TcpListener,
    reachable: Arc<AtomicBool>,
    watched: Arc<Mutex<Option<LivenessGuard>>>,
    workspace: DelegationChain,
}

impl Rig {
    fn new(tag: &str) -> Self {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let reachable = Arc::new(AtomicBool::new(true));
        let connector = Arc::new(OutboundConnector::new(LocalDialer {
            address: server.local_addr().unwrap(),
            reachable: Arc::clone(&reachable),
        }));
        let watched: Arc<Mutex<Option<LivenessGuard>>> = Arc::default();
        let (adapter, observed) = (connector.clone(), Arc::clone(&watched));
        let gateway = LiveGatewayFixture::start_observed(
            tag,
            SCHEMA_VERSION_V2,
            |gw| gw.register_adapter(adapter).unwrap(),
            move |gw| {
                if let Some(guard) = observed.lock().unwrap().as_mut() {
                    guard.check(gw.store());
                }
            },
        );
        let workspace = workspace_grant(&gateway);
        Self {
            gateway,
            connector,
            server,
            reachable,
            watched,
            workspace,
        }
    }

    fn verify(&self, raw: &[u8], leaf: KeyPair) -> Result<ChannelGrant, String> {
        let gw = &self.gateway;
        ChannelGrant::verify(raw, leaf, &self.workspace, &gw.epoch, gw.now)
    }

    fn grant(&self) -> ChannelGrant {
        let leaf = KeyPair::generate(SUITE).unwrap();
        let target = ChannelTarget::parse_owner_input("api.example.com").unwrap();
        let gw = &self.gateway;
        let raw = mint_channel_grant(
            &gw.root_kp,
            &leaf.public_key(),
            &self.workspace,
            &target,
            gw.now,
        )
        .unwrap();
        self.verify(&raw, leaf).unwrap()
    }

    /// Mint a tethered grant, changed by `alter` before signing.
    fn altered(&self, alter: impl FnOnce(&mut GrantV2Params)) -> (Vec<u8>, KeyPair) {
        let leaf = KeyPair::generate(SUITE).unwrap();
        let gw = &self.gateway;
        let mut params = GrantV2Params {
            namespace_id: NAMESPACE_OUTBOUND_CONNECTION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "connect/api.example.com/443")
                .unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 1,
            can_delegate: false,
            not_before: gw.now,
            exp: gw.now + 600,
        };
        alter(&mut params);
        let (deps, _) =
            extract_chain_dependencies(&[(self.workspace.raw(), None)], &gw.deployment).unwrap();
        let child = leaf.public_key();
        let deployment = gw.deployment.clone();
        let raw = mint_root_grant_v3(&gw.root_kp, &child, deployment, params, deps).unwrap();
        (raw, leaf)
    }

    fn opener(&self, grant: ChannelGrant) -> GatewayOpener {
        let gw = &self.gateway;
        GatewayOpener::new(
            grant,
            gw.epoch.policy().clone(),
            (gw.sock_path.clone(), gw.gw_pub.clone()),
            Arc::clone(&self.connector),
        )
        .unwrap()
    }

    fn connections(&self) -> usize {
        std::iter::from_fn(|| self.server.accept().ok()).count()
    }
}

#[test]
fn each_open_is_one_authorized_action_and_one_connection() {
    let rig = Rig::new("chan-open");
    let mut opener = rig.opener(rig.grant());
    for _ in 0..3 {
        opener.open().unwrap();
    }
    assert_eq!(rig.connections(), 3);
    // An unreachable host is a definite outcome, so the next open is unaffected.
    rig.reachable.store(false, Ordering::SeqCst);
    assert_eq!(opener.open().unwrap_err(), Refusal::HostUnreachable);
    rig.reachable.store(true, Ordering::SeqCst);
    opener.open().unwrap();
    assert_eq!(rig.connections(), 1);
}

#[test]
fn the_grants_limit_counts_connections() {
    let rig = Rig::new("chan-quota");
    let (raw, leaf) = rig.altered(|p| p.quotas = vec![QuotaLimit::new(0, 1, 2).unwrap()]);
    let mut opener = rig.opener(rig.verify(&raw, leaf).unwrap());
    opener.open().unwrap();
    opener.open().unwrap();
    assert_eq!(opener.open().unwrap_err(), Refusal::LimitReached);
    assert_eq!(rig.connections(), 2);
}

#[test]
fn revoking_either_grant_closes_the_channel_within_a_second() {
    for revoke_workspace in [false, true] {
        let rig = Rig::new("chan-revoke");
        let grant = rig.grant();
        let target = if revoke_workspace {
            rig.workspace.clone()
        } else {
            grant.chain.clone()
        };
        let lifecycle = Arc::new(Lifecycle::default());
        let keys = grant.revocation_keys(&rig.gateway.epoch).unwrap();
        *rig.watched.lock().unwrap() = Some(LivenessGuard::new(Arc::clone(&lifecycle), keys));
        let mut opener = rig.opener(grant);
        opener.open().unwrap();
        assert_eq!(lifecycle.wait_closed(Duration::from_millis(300)), None);
        rig.gateway.revoke_chain_hop(&target, 0);
        assert_eq!(
            lifecycle.wait_closed(Duration::from_secs(1)),
            Some(Refusal::Revoked)
        );
        // The gateway refuses by itself, even without the closed channel in front of it.
        assert_eq!(opener.open().unwrap_err(), Refusal::Revoked);
        assert_eq!(rig.connections(), 1);
    }
}

#[test]
fn the_channel_closes_when_its_gateway_stops() {
    let rig = Rig::new("chan-stop");
    let lifecycle = Arc::new(Lifecycle::default());
    let keys = rig.grant().revocation_keys(&rig.gateway.epoch).unwrap();
    *rig.watched.lock().unwrap() = Some(LivenessGuard::new(Arc::clone(&lifecycle), keys));
    drop(rig);
    assert_eq!(lifecycle.closed(), Some(Refusal::GatewayUnavailable));
}

#[test]
fn a_grant_that_exceeds_its_session_is_refused() {
    let rig = Rig::new("chan-verify");
    let (raw, leaf) = rig.altered(|_| {});
    assert!(rig.verify(&raw, leaf).is_ok());

    let (raw, _) = rig.altered(|_| {});
    let other = KeyPair::generate(SUITE).unwrap();
    assert!(rig.verify(&raw, other).is_err(), "someone else's key");

    let exp = rig.gateway.now + 601;
    let subtree = ResourceScope::parse_resource(MatchMode::PrefixSubtree, "connect").unwrap();
    let alterations: [(&str, Alteration); 5] = [
        (
            "outlives the workspace grant",
            Box::new(move |p| p.exp = exp),
        ),
        ("extra operation", Box::new(|p| p.mask = 3)),
        ("may delegate", Box::new(|p| p.can_delegate = true)),
        ("other resource type", Box::new(|p| p.namespace_id = 8)),
        ("more than one host", Box::new(move |p| p.scope = subtree)),
    ];
    for (why, alter) in alterations {
        let (raw, leaf) = rig.altered(alter);
        assert!(rig.verify(&raw, leaf).is_err(), "{why}");
    }
}

#[test]
fn a_grant_without_the_workspace_dependency_is_refused() {
    let rig = Rig::new("chan-tether");
    let gw = &rig.gateway;
    let other_session = workspace_grant(gw);
    let leaf = KeyPair::generate(SUITE).unwrap();
    let params = GrantV2Params {
        namespace_id: NAMESPACE_OUTBOUND_CONNECTION,
        scope: ResourceScope::parse_resource(MatchMode::Exact, "connect/api.example.com/443")
            .unwrap(),
        excludes: Vec::new(),
        quotas: Vec::new(),
        mask: 1,
        can_delegate: false,
        not_before: gw.now,
        exp: gw.now + 600,
    };
    let untethered = mint_root_grant_v2(
        &gw.root_kp,
        &leaf.public_key(),
        gw.deployment.clone(),
        params.clone(),
    )
    .unwrap();
    let copy = || KeyPair::from_secret_bytes(&leaf.to_secret_bytes()).unwrap();
    assert!(rig.verify(&untethered, copy()).is_err());
    let (wrong, _) =
        extract_chain_dependencies(&[(other_session.raw(), None)], &gw.deployment).unwrap();
    let elsewhere = mint_root_grant_v3(
        &gw.root_kp,
        &leaf.public_key(),
        gw.deployment.clone(),
        params,
        wrong,
    )
    .unwrap();
    let err = rig.verify(&elsewhere, copy()).err().unwrap();
    assert!(
        err.contains("depend on the session's workspace grant"),
        "{err}"
    );
}
