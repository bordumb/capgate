//! How a session's file checks use the gateway: one connection each, under one pinned policy.

use super::ipc_source::{KeyringGatewaySource, SourceConnectParams};
use super::tests::LiveGatewayFixture;
use super::types::VfsFault;
use capgate_protocol::{
    CallOperation, DelegationChain, MatchMode, ReadSlice, ResourceScope, SCHEMA_VERSION_V2, SuiteId,
};
use capgate_runtime::{GatewayClient, RuntimeError};
use capgate_sdk::{GrantParams, KeyPair, mint_root_grant};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::{
    fs::PermissionsExt,
    net::{UnixListener, UnixStream},
};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn read_grant(fx: &LiveGatewayFixture, leaf: &KeyPair) -> DelegationChain {
    let raw = mint_root_grant(
        &fx.root_kp,
        &leaf.public_key(),
        fx.deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: fx.now - 60,
            exp: fx.now + 3600,
        },
    )
    .unwrap();
    DelegationChain::decode_exact(&raw).unwrap()
}

fn source_through(fx: &LiveGatewayFixture, socket: PathBuf) -> KeyringGatewaySource {
    let leaf_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    KeyringGatewaySource::connect_primary(SourceConnectParams {
        primary_chain: read_grant(fx, &leaf_key),
        leaf_key,
        epoch: fx.epoch.clone(),
        gateway_pub: fx.gw_pub.clone(),
        gateway_socket: socket,
        now: fx.now,
    })
    .unwrap()
}

fn read_login(source: &mut KeyringGatewaySource, now: u64) -> Result<Vec<u8>, VfsFault> {
    let file = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap();
    source
        .fetch_file_range(file, ReadSlice::new(0, 64).unwrap(), now)
        .map(|(_, bytes, _)| bytes)
}

/// Forward connections to `gateway` and count them.
fn counting_relay(gateway: &Path) -> (PathBuf, Arc<AtomicUsize>) {
    let socket = gateway.with_file_name("relay.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let (seen, gateway) = (Arc::clone(&count), gateway.to_owned());
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let (client, Ok(server)) = (client.unwrap(), UnixStream::connect(&gateway)) else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let (from, to) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            std::thread::spawn(move || copy(from, to));
            copy(server, client);
        }
    });
    (socket, count)
}

fn copy(mut from: UnixStream, mut to: UnixStream) {
    let mut buf = [0u8; 8192];
    while let Ok(n @ 1..) = from.read(&mut buf) {
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

#[test]
fn each_file_read_opens_one_gateway_connection() {
    let fx = LiveGatewayFixture::start_observed("one-conn", SCHEMA_VERSION_V2, |_| {}, |_| {});
    let (socket, connections) = counting_relay(&fx.sock_path);
    let mut source = source_through(&fx, socket);
    let after_setup = connections.load(Ordering::SeqCst);
    for _ in 0..3 {
        assert!(
            read_login(&mut source, fx.now)
                .unwrap()
                .starts_with(b"pub fn login")
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst) - after_setup, 3);
}

#[test]
fn a_pinned_client_refuses_any_other_policy_before_sending() {
    let fx = LiveGatewayFixture::start_observed("pinned", SCHEMA_VERSION_V2, |_| {}, |_| {});
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let chain = read_grant(&fx, &leaf);
    let client = |policy| {
        GatewayClient::with_pinned_policy(&fx.sock_path, &fx.gw_pub, &leaf, policy).unwrap()
    };

    let mut changed = fx.epoch.policy().clone();
    changed.ttl_limit += 1;
    let mut older = fx.epoch.policy().clone();
    older.epoch = 0;
    for wrong in [changed, older] {
        // Not `SubmissionUncertain`: the client knows that nothing was sent.
        assert!(matches!(
            client(wrong.clone()).next_seq(chain.raw()),
            Err(RuntimeError::Conflict(_))
        ));
        assert!(matches!(
            client(wrong).submit_action_report(b"never sent"),
            Err(RuntimeError::Conflict(_))
        ));
    }
    assert_eq!(
        client(fx.epoch.policy().clone())
            .next_seq(chain.raw())
            .unwrap(),
        1
    );
}

#[test]
fn a_pinned_client_refuses_a_gateway_with_another_key() {
    let fx = LiveGatewayFixture::start_observed("pinned-key", SCHEMA_VERSION_V2, |_| {}, |_| {});
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let other = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let chain = read_grant(&fx, &leaf);
    let mut client = GatewayClient::with_pinned_policy(
        &fx.sock_path,
        &other.public_key(),
        &leaf,
        fx.epoch.policy().clone(),
    )
    .unwrap();
    assert!(matches!(
        client.next_seq(chain.raw()),
        Err(RuntimeError::Crypto(_))
    ));
}

#[test]
fn in_process_source_skips_socket_handshakes_and_honors_socket_revocation() {
    use super::revocation::SessionRevocationTracker;
    use capgate_runtime::{
        Gateway,
        in_process::{GatewayObserver, InProcessPort},
    };
    use capgate_sdk::sign_revoke_submission;

    let tracker = Arc::new(SessionRevocationTracker::default());
    let tracker_srv = Arc::clone(&tracker);
    let fx = LiveGatewayFixture::start_observed(
        "inproc-src",
        SCHEMA_VERSION_V2,
        |_| {},
        move |gw| tracker_srv.sync_from_gateway(gw),
    );
    let (_relay_sock, connections) = counting_relay(&fx.sock_path);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let chain = read_grant(&fx, &leaf);
    let tracker_obs = Arc::clone(&tracker);
    let obs: GatewayObserver = Arc::new(move |gw: &Gateway| tracker_obs.sync_from_gateway(gw));
    let port = InProcessPort::open(
        Arc::clone(&fx.shared_gateway),
        None,
        &leaf,
        &chain,
        Some(obs),
    )
    .unwrap();
    let mut source = KeyringGatewaySource::connect_in_process(
        leaf,
        chain.clone(),
        fx.epoch.clone(),
        port,
        fx.now,
        Some(Arc::clone(&tracker)),
    )
    .unwrap();
    for _ in 0..3 {
        assert!(
            read_login(&mut source, fx.now)
                .unwrap()
                .starts_with(b"pub fn login")
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst), 0);

    // Revoke over the authenticated Unix socket and verify the in-process source fails closed.
    let revoke_bytes =
        sign_revoke_submission(chain.raw(), 0, &fx.root_kp, fx.epoch.policy(), fx.now).unwrap();
    let mut rev_client = GatewayClient::connect(&fx.sock_path, &fx.gw_pub, &fx.root_kp).unwrap();
    let rev_res = rev_client.submit_revoke(&revoke_bytes).unwrap();
    assert_eq!(
        rev_res.decision.decision,
        capgate_protocol::DecisionKind::RevokedAck
    );
    assert!(matches!(
        read_login(&mut source, fx.now),
        Err(VfsFault::Denied)
    ));
    source.close_observations().unwrap();
}
