//! Shared behavioral conformance tests for the OS-independent session engine,
//! [`SessionDeliveryPort`], and hostile-guest `CGLK` link adapter (`Spec 0033 §3.1, §7`).
//!
//! Runs the exact same session scenarios across both the direct in-memory [`SessionDeliveryPort`]
//! and the serialized `CGLK` host-guest IPC link (`serve_host_link`) on both macOS and Linux.

use super::channel::{ChannelTarget, ConnectionOpener, Lifecycle, Refusal, RunningEndpoint};
use super::control::{
    ControlEndpointGuard, RunningControlServer, send_control_freeze, send_control_install_chain,
};
use super::ipc_source::{KeyringGatewaySource, SourceConnectParams};
use super::link::{
    host::{HostLinkOutcome, SingleAcceptLinkServer, serve_host_link},
    wire::{
        GuestSessionStart, LINK_MAGIC, LINK_PROTOCOL_VERSION, LinkError, LinkFrame,
        MAX_LINK_FRAME_BYTES, read_frame, write_frame,
    },
};
use super::port::{FileMutation, FileOpReply, FileOpRequest, FileOpTransport, SessionDeliveryPort};
use super::revocation::SessionRevocationTracker;
use super::setup::passed_env::{PassedVariables, SealGuard};
use super::tests::{LiveGatewayFixture, TempHarnessDir, start_review_session};
use super::types::{INO_ROOT, OverlayBudgets, VfsFault};
use super::vfs::{EnforcedVfsEngine, VfsInitParams};
use capgate_protocol::{
    CallOperation, DelegationChain, MatchMode, NAMESPACE_FILESYSTEM, ProfileId, ResourceScope,
    SCHEMA_VERSION_V2, SuiteId,
};
use capgate_runtime::local_session::LocalSessionStore;
use capgate_sdk::{
    GrantV2Params, KeyPair, extract_chain_dependencies, mint_root_grant_v2, mint_root_grant_v3,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

fn sample_start_spec(with_endpoint: bool) -> GuestSessionStart {
    GuestSessionStart {
        read_only_mount: false,
        with_endpoint,
        with_terminal: false,
        install_git_refusal_shim: false,
        env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
        passed_env: Vec::new(),
        program_dirs: Vec::new(),
        command: vec!["/bin/true".into()],
    }
}

/// Client driver speaking raw `CGLK` frames over a `UnixStream` to [`serve_host_link`].
struct LinkTestClient {
    stream: Mutex<UnixStream>,
    next_id: Mutex<u64>,
    server: Option<JoinHandle<Result<HostLinkOutcome, LinkError>>>,
}

impl LinkTestClient {
    fn connect(port: SessionDeliveryPort, with_endpoint: bool) -> Self {
        let (host_end, mut guest_end) = UnixStream::pair().unwrap();
        let start = sample_start_spec(with_endpoint);
        let server = std::thread::spawn(move || serve_host_link(host_end, &port, start));
        write_frame(
            &mut guest_end,
            0,
            &LinkFrame::GuestReady {
                protocol_version: LINK_PROTOCOL_VERSION,
                helper_uid: 1000,
                helper_gid: 1000,
            },
        )
        .unwrap();
        let (_, frame) = read_frame(&mut guest_end).unwrap();
        assert!(matches!(frame, LinkFrame::SessionStart(_)));
        Self {
            stream: Mutex::new(guest_end),
            next_id: Mutex::new(1),
            server: Some(server),
        }
    }

    fn finish_clean(mut self, exit_code: i32) -> HostLinkOutcome {
        {
            let mut stream = self.stream.lock().unwrap();
            write_frame(
                &mut *stream,
                0,
                &LinkFrame::GuestExited {
                    exit_code,
                    degraded_detach: false,
                },
            )
            .unwrap();
        }
        self.server.take().unwrap().join().unwrap().unwrap()
    }
}

impl FileOpTransport for LinkTestClient {
    fn execute_file_op(&self, req: FileOpRequest) -> Result<FileOpReply, VfsFault> {
        let req_id = {
            let mut id = self.next_id.lock().unwrap();
            let cur = *id;
            *id += 1;
            cur
        };
        let mut stream = self.stream.lock().unwrap();
        write_frame(&mut *stream, req_id, &LinkFrame::FileRequest(req)).unwrap();
        let (got_id, frame) = read_frame(&mut *stream).unwrap();
        assert_eq!(got_id, req_id);
        match frame {
            LinkFrame::FileReply(res) => res,
            other => panic!("unexpected link reply frame: {other:?}"),
        }
    }
}

impl Drop for LinkTestClient {
    fn drop(&mut self) {
        if let Some(handle) = self.server.take() {
            if let Ok(mut stream) = self.stream.lock() {
                let _ = write_frame(
                    &mut *stream,
                    0,
                    &LinkFrame::GuestExited {
                        exit_code: 0,
                        degraded_detach: false,
                    },
                );
            }
            let _ = handle.join();
        }
    }
}

struct HarnessSession {
    fix: LiveGatewayFixture,
    leaf_kp: KeyPair,
    primary_chain: capgate_protocol::DelegationChain,
    engine: Arc<Mutex<EnforcedVfsEngine>>,
}

impl HarnessSession {
    fn start(tag: &str, review_overlay: bool) -> Self {
        let tracker = Arc::new(SessionRevocationTracker::default());
        let observer_tracker = Arc::clone(&tracker);
        let fix = LiveGatewayFixture::start_observed(
            tag,
            SCHEMA_VERSION_V2,
            |_| {},
            move |gw| observer_tracker.sync_from_gateway(gw),
        );
        let leaf_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let include = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
        let exclude = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/.env").unwrap();
        let mask = CallOperation::ReadFile.required_mask()
            | CallOperation::ListDirectory.required_mask()
            | CallOperation::WriteFile.required_mask();
        let primary_raw = mint_root_grant_v2(
            &fix.root_kp,
            &leaf_kp.public_key(),
            fix.deployment.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                mask,
                scope: include,
                excludes: vec![exclude],
                quotas: Vec::new(),
                not_before: fix.now - 30,
                exp: fix.now + 600,
                can_delegate: false,
            },
        )
        .unwrap();
        let primary_chain = DelegationChain::decode_exact(&primary_raw).unwrap();
        let source = KeyringGatewaySource::connect_primary_with_revocation(
            SourceConnectParams {
                leaf_key: KeyPair::from_secret_bytes(&leaf_kp.to_secret_bytes()).unwrap(),
                primary_chain: primary_chain.clone(),
                epoch: fix.epoch.clone(),
                gateway_pub: fix.gw_pub.clone(),
                gateway_socket: fix.sock_path.clone(),
                now: fix.now,
            },
            Some(tracker),
        )
        .unwrap();
        let engine = EnforcedVfsEngine::new(VfsInitParams {
            source,
            base_snapshot: fix.base_snapshot.clone(),
            primary_include: include,
            primary_excludes: vec![exclude],
            review_overlay,
            budgets: OverlayBudgets::default(),
        })
        .unwrap();
        Self {
            fix,
            leaf_kp,
            primary_chain,
            engine: Arc::new(Mutex::new(engine)),
        }
    }

    fn revoke_primary(&self) {
        self.fix.revoke_chain_hop(&self.primary_chain, 0);
    }
}

/// Shared behavioral suite executed identically across direct `SessionDeliveryPort` and
/// the serialized `CGLK` host-guest link adapter.
fn run_shared_conformance_scenarios(session: &HarnessSession, transport: &dyn FileOpTransport) {
    // 1. Lookup + open + read granted file.
    let src_ino = match transport
        .execute_file_op(FileOpRequest::Lookup {
            parent_ino: INO_ROOT,
            name: "src".into(),
        })
        .unwrap()
    {
        FileOpReply::Entry { attr, .. } => attr.ino,
        other => panic!("expected Entry for src, got {other:?}"),
    };
    let auth_ino = match transport
        .execute_file_op(FileOpRequest::Lookup {
            parent_ino: src_ino,
            name: "auth".into(),
        })
        .unwrap()
    {
        FileOpReply::Entry { attr, .. } => attr.ino,
        other => panic!("expected Entry for src/auth, got {other:?}"),
    };
    let login_ino = match transport
        .execute_file_op(FileOpRequest::Lookup {
            parent_ino: auth_ino,
            name: "login.rs".into(),
        })
        .unwrap()
    {
        FileOpReply::Entry { attr, .. } => attr.ino,
        other => panic!("expected Entry for login.rs, got {other:?}"),
    };
    let login_fh = match transport
        .execute_file_op(FileOpRequest::Open {
            ino: login_ino,
            writable: false,
            truncate: false,
            append: false,
        })
        .unwrap()
    {
        FileOpReply::Opened { fh } => fh,
        other => panic!("expected Opened, got {other:?}"),
    };
    let bytes = match transport
        .execute_file_op(FileOpRequest::Read {
            ino: login_ino,
            fh: login_fh,
            offset: 0,
            size: 64,
        })
        .unwrap()
    {
        FileOpReply::Data { bytes } => bytes,
        other => panic!("expected Data, got {other:?}"),
    };
    assert_eq!(bytes, b"pub fn login() -> bool { true }\n");

    // 2. Carved-out secret and out-of-scope sibling are denied fail-closed.
    assert_eq!(
        transport.execute_file_op(FileOpRequest::Lookup {
            parent_ino: auth_ino,
            name: ".env".into(),
        }),
        Err(VfsFault::Denied)
    );
    assert_eq!(
        transport.execute_file_op(FileOpRequest::Lookup {
            parent_ino: src_ino,
            name: "private.rs".into(),
        }),
        Err(VfsFault::Denied)
    );

    // 3. Review overlay write + readback + live control socket hot-reload + freeze.
    let (created_ino, created_fh) = match transport
        .execute_file_op(FileOpRequest::Mutate(FileMutation::Create {
            parent_ino: auth_ino,
            name: "patch.rs".into(),
            mode: 0o644,
            append: false,
        }))
        .unwrap()
    {
        FileOpReply::Created { attr, fh, .. } => (attr.ino, fh),
        other => panic!("expected Created, got {other:?}"),
    };
    assert_eq!(
        transport
            .execute_file_op(FileOpRequest::Mutate(FileMutation::Write {
                ino: created_ino,
                fh: created_fh,
                offset: 0,
                data: b"pub fn patch() {}\n".to_vec(),
            }))
            .unwrap(),
        FileOpReply::Written { count: 18 }
    );
    assert_eq!(
        transport
            .execute_file_op(FileOpRequest::Fsync {
                ino: created_ino,
                fh: created_fh,
            })
            .unwrap(),
        FileOpReply::Empty
    );

    // Hot-install supplemental exact-file chain via RunningControlServer.
    let (deps, _) = extract_chain_dependencies(
        &[(session.primary_chain.raw(), None)],
        &session.fix.deployment,
    )
    .unwrap();
    let supp_raw = mint_root_grant_v3(
        &session.fix.root_kp,
        &session.leaf_kp.public_key(),
        session.fix.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            mask: CallOperation::ReadFile.required_mask(),
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            not_before: session.fix.now - 30,
            exp: session.fix.now + 600,
            can_delegate: false,
        },
        deps,
    )
    .unwrap();

    let store_dir = TempHarnessDir::new("conformance-store");
    let store = LocalSessionStore::open_or_init(store_dir.path()).unwrap();
    let (ctl_guard, ctl_listener) = ControlEndpointGuard::bind_private().unwrap();
    let ctl_sock = ctl_guard.socket_path().to_path_buf();
    let base_ws = session
        .engine
        .lock()
        .unwrap()
        .export_review_overlay()
        .unwrap()
        .unwrap();
    let ws_name = capgate_protocol::CanonicalName::parse("conf-ws").unwrap();
    store
        .init_workspace(&ws_name, &session.fix.ws_dir, ProfileId::Default)
        .unwrap();
    let session_id = start_review_session(
        &store,
        &session.fix,
        &ws_name,
        session.primary_chain.raw(),
        &ctl_sock,
    );
    let seal = Arc::new(SealGuard::new(PassedVariables::default(), || base_ws));
    let mut ctl_srv = RunningControlServer::spawn(
        ctl_guard,
        ctl_listener,
        Arc::clone(&session.engine),
        store,
        session_id,
        seal,
    );
    send_control_install_chain(&ctl_sock, &supp_raw).unwrap();

    let pay_ino = match transport
        .execute_file_op(FileOpRequest::Lookup {
            parent_ino: src_ino,
            name: "payments".into(),
        })
        .unwrap()
    {
        FileOpReply::Entry { attr, .. } => attr.ino,
        other => panic!("expected payments dir after hot-reload, got {other:?}"),
    };
    let stripe_ino = match transport
        .execute_file_op(FileOpRequest::Lookup {
            parent_ino: pay_ino,
            name: "stripe.rs".into(),
        })
        .unwrap()
    {
        FileOpReply::Entry { attr, .. } => attr.ino,
        other => panic!("expected stripe.rs after hot-reload, got {other:?}"),
    };
    let stripe_fh = match transport
        .execute_file_op(FileOpRequest::Open {
            ino: stripe_ino,
            writable: false,
            truncate: false,
            append: false,
        })
        .unwrap()
    {
        FileOpReply::Opened { fh } => fh,
        other => panic!("expected Opened for stripe.rs, got {other:?}"),
    };
    let stripe_bytes = match transport
        .execute_file_op(FileOpRequest::Read {
            ino: stripe_ino,
            fh: stripe_fh,
            offset: 0,
            size: 64,
        })
        .unwrap()
    {
        FileOpReply::Data { bytes } => bytes,
        other => panic!("expected Data for stripe.rs, got {other:?}"),
    };
    assert_eq!(stripe_bytes, b"pub fn charge_cents() -> u64 { 500 }\n");

    // 4. Freeze overlay atomically -> subsequent write on open handle fails with Frozen.
    send_control_freeze(&ctl_sock).unwrap();
    assert_eq!(
        transport.execute_file_op(FileOpRequest::Mutate(FileMutation::Write {
            ino: created_ino,
            fh: created_fh,
            offset: 0,
            data: b"post-freeze".to_vec(),
        })),
        Err(VfsFault::Frozen)
    );
    ctl_srv.shutdown();

    // 5. Post-sleep wall-clock expiry cutoff on already-open handle.
    session
        .engine
        .lock()
        .unwrap()
        .set_clock_override(Some(session.fix.now + 700));
    assert_eq!(
        transport.execute_file_op(FileOpRequest::Read {
            ino: login_ino,
            fh: login_fh,
            offset: 0,
            size: 16,
        }),
        Err(VfsFault::Denied)
    );
    // Restore clock before testing live revocation cutoff on the same open handle.
    session.engine.lock().unwrap().set_clock_override(None);

    // 6. Live revocation cuts off the already-open file handle immediately.
    session.revoke_primary();
    assert_eq!(
        transport.execute_file_op(FileOpRequest::Read {
            ino: login_ino,
            fh: login_fh,
            offset: 0,
            size: 16,
        }),
        Err(VfsFault::Denied)
    );
    // Release always succeeds even after revocation.
    assert_eq!(
        transport
            .execute_file_op(FileOpRequest::Release {
                ino: login_ino,
                fh: login_fh,
            })
            .unwrap(),
        FileOpReply::Empty
    );
}

#[test]
fn shared_conformance_passes_through_direct_port() {
    let session = HarnessSession::start("direct-port", true);
    let port = SessionDeliveryPort::new(Arc::clone(&session.engine), None);
    run_shared_conformance_scenarios(&session, &port);
}

#[test]
fn shared_conformance_passes_through_ipc_link() {
    let session = HarnessSession::start("ipc-link", true);
    let port = SessionDeliveryPort::new(Arc::clone(&session.engine), None);
    let client = LinkTestClient::connect(port, false);
    run_shared_conformance_scenarios(&session, &client);
    let outcome = client.finish_clean(0);
    assert_eq!(
        outcome,
        HostLinkOutcome {
            exit_code: 0,
            degraded_detach: false,
        }
    );
}

struct LoopbackOpener {
    upstream: std::net::SocketAddr,
}

impl ConnectionOpener for LoopbackOpener {
    fn open(&mut self) -> Result<TcpStream, Refusal> {
        TcpStream::connect(self.upstream).map_err(|_| Refusal::HostUnreachable)
    }
}

#[test]
fn outbound_channel_over_link_enforces_host_policy_and_live_revocation() {
    let session = HarnessSession::start("link-channel", false);
    // Dummy upstream listener simulating the approved TLS destination.
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_thread = std::thread::spawn(move || {
        let Ok((mut peer, _)) = upstream.accept() else {
            return;
        };
        let mut buf = [0u8; 512];
        let _ = peer.read(&mut buf);
        let _ = peer.write_all(b"UPSTREAM_TLS_REPLY");
        let _ = peer.read(&mut buf);
    });

    let endpoint_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint_addr = endpoint_listener.local_addr().unwrap();
    let lifecycle = Arc::new(Lifecycle::default());
    let target = ChannelTarget::parse_owner_input("api.example.com").unwrap();
    let mut endpoint = RunningEndpoint::start(
        endpoint_listener,
        target,
        LoopbackOpener {
            upstream: upstream_addr,
        },
        Arc::clone(&lifecycle),
        session.fix.now + 600,
    )
    .unwrap();

    let port = SessionDeliveryPort::new(Arc::clone(&session.engine), Some(endpoint_addr));
    let (host_end, mut guest_end) = UnixStream::pair().unwrap();
    let server =
        std::thread::spawn(move || serve_host_link(host_end, &port, sample_start_spec(true)));

    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::GuestReady {
            protocol_version: LINK_PROTOCOL_VERSION,
            helper_uid: 1000,
            helper_gid: 1000,
        },
    )
    .unwrap();
    assert!(matches!(
        read_frame(&mut guest_end).unwrap().1,
        LinkFrame::SessionStart(_)
    ));

    // 1. Disallowed host over StreamOpen gets HTTP 403 from host RunningEndpoint.
    write_frame(&mut guest_end, 1, &LinkFrame::StreamOpen { stream_id: 1 }).unwrap();
    assert_eq!(
        read_frame(&mut guest_end).unwrap().1,
        LinkFrame::StreamOpened { stream_id: 1 }
    );
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::StreamData {
            stream_id: 1,
            data: b"CONNECT evil.example.com:443 HTTP/1.1\r\n\r\n".to_vec(),
        },
    )
    .unwrap();
    let reply_data = match read_frame(&mut guest_end).unwrap().1 {
        LinkFrame::StreamData { stream_id, data } => {
            assert_eq!(stream_id, 1);
            String::from_utf8(data).unwrap()
        }
        other => panic!("expected StreamData 403, got {other:?}"),
    };
    assert!(
        reply_data.starts_with("HTTP/1.1 403"),
        "expected 403 refusal, got {reply_data:?}"
    );
    write_frame(&mut guest_end, 0, &LinkFrame::StreamReset { stream_id: 1 }).unwrap();

    // 2. Approved host with matching TLS SNI succeeds, then live revocation closes the stream.
    write_frame(&mut guest_end, 2, &LinkFrame::StreamOpen { stream_id: 2 }).unwrap();
    loop {
        match read_frame(&mut guest_end).unwrap().1 {
            LinkFrame::StreamOpened { stream_id: 2 } => break,
            LinkFrame::StreamHalfClose { stream_id: 1 }
            | LinkFrame::StreamReset { stream_id: 1 } => continue,
            other => panic!("unexpected frame waiting for StreamOpened(2): {other:?}"),
        }
    }
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::StreamData {
            stream_id: 2,
            data: b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n".to_vec(),
        },
    )
    .unwrap();
    let established = match read_frame(&mut guest_end).unwrap().1 {
        LinkFrame::StreamData { stream_id: 2, data } => String::from_utf8(data).unwrap(),
        other => panic!("expected 200 Connection established, got {other:?}"),
    };
    assert!(established.starts_with("HTTP/1.1 200"));

    // Send a minimal valid TLS ClientHello carrying SNI `api.example.com`.
    let hello = build_minimal_client_hello("api.example.com");
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::StreamData {
            stream_id: 2,
            data: hello,
        },
    )
    .unwrap();
    let payload = match read_frame(&mut guest_end).unwrap().1 {
        LinkFrame::StreamData { stream_id: 2, data } => data,
        other => panic!("expected upstream payload, got {other:?}"),
    };
    assert_eq!(payload, b"UPSTREAM_TLS_REPLY");

    // Live revocation immediately tears down the active outbound stream.
    lifecycle.close(Refusal::Revoked);
    let closed_frame = read_frame(&mut guest_end).unwrap().1;
    assert!(matches!(
        closed_frame,
        LinkFrame::StreamHalfClose { stream_id: 2 } | LinkFrame::StreamReset { stream_id: 2 }
    ));

    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::GuestExited {
            exit_code: 0,
            degraded_detach: false,
        },
    )
    .unwrap();
    let outcome = server.join().unwrap().unwrap();
    assert_eq!(outcome.exit_code, 0);
    let _ = endpoint.shutdown();
    let _ = upstream_thread.join();
}

#[test]
fn hostile_guest_frames_and_second_connection_fail_closed() {
    let session = HarnessSession::start("hostile-guest", false);
    let port = SessionDeliveryPort::new(Arc::clone(&session.engine), None);

    // 1. SingleAcceptLinkServer accepts exactly one connection and rejects any second connect.
    let mut single = SingleAcceptLinkServer::bind_private().unwrap();
    let sock = single.socket_path().to_path_buf();
    let connector = std::thread::spawn(move || UnixStream::connect(&sock).unwrap());
    let _accepted = single.accept_one(Duration::from_secs(2)).unwrap();
    let _first = connector.join().unwrap();
    let second_err = UnixStream::connect(single.socket_path()).unwrap_err();
    assert!(
        matches!(
            second_err.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
        ),
        "second link connect must fail closed, got {second_err:?}"
    );

    // 2. Bad magic closes link with InvalidMagic.
    let err = drive_hostile_raw(&port, |w| {
        w.write_all(b"NOPE\x00\x01\0\0\0\0\0\0\0\0\0\0\0\0")
    });
    assert!(matches!(err, LinkError::InvalidMagic), "got {err:?}");

    // 3. Oversized payload length header closes link BEFORE allocating.
    let mut big_hdr = [0u8; 18];
    big_hdr[..5].copy_from_slice(LINK_MAGIC);
    big_hdr[5] = 0x01;
    big_hdr[14..18].copy_from_slice(&((MAX_LINK_FRAME_BYTES as u32) + 1).to_le_bytes());
    let err = drive_hostile_raw(&port, |w| w.write_all(&big_hdr));
    assert!(matches!(err, LinkError::FrameTooLarge(_)), "got {err:?}");

    // 4. Unknown frame tag fails closed with UnknownTag.
    let mut bad_tag = [0u8; 18];
    bad_tag[..5].copy_from_slice(LINK_MAGIC);
    bad_tag[5] = 0xFE;
    let err = drive_hostile_raw(&port, |w| w.write_all(&bad_tag));
    assert!(matches!(err, LinkError::UnknownTag(0xFE)), "got {err:?}");

    // 5. Out-of-order FileRequest before GuestReady fails closed.
    let err = drive_hostile_raw(&port, |w| {
        write_frame(
            w,
            1,
            &LinkFrame::FileRequest(FileOpRequest::OpenDir { ino: INO_ROOT }),
        )
        .map_err(|e| std::io::Error::other(e.to_string()))
    });
    assert!(
        matches!(err, LinkError::ProtocolViolation(_)),
        "got {err:?}"
    );

    // 6. Wrong protocol version in GuestReady fails closed.
    let err = drive_hostile_raw(&port, |w| {
        write_frame(
            w,
            0,
            &LinkFrame::GuestReady {
                protocol_version: 99,
                helper_uid: 1000,
                helper_gid: 1000,
            },
        )
        .map_err(|e| std::io::Error::other(e.to_string()))
    });
    assert!(
        matches!(err, LinkError::ProtocolViolation(_)),
        "got {err:?}"
    );

    // 7. StreamOpen when no outbound channel is configured fails closed.
    let (host_end, mut guest_end) = UnixStream::pair().unwrap();
    let p_clone = port.clone();
    let handle =
        std::thread::spawn(move || serve_host_link(host_end, &p_clone, sample_start_spec(false)));
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::GuestReady {
            protocol_version: LINK_PROTOCOL_VERSION,
            helper_uid: 1000,
            helper_gid: 1000,
        },
    )
    .unwrap();
    assert!(matches!(
        read_frame(&mut guest_end).unwrap().1,
        LinkFrame::SessionStart(_)
    ));
    write_frame(&mut guest_end, 7, &LinkFrame::StreamOpen { stream_id: 1 }).unwrap();
    let err = handle.join().unwrap().unwrap_err();
    assert!(
        matches!(err, LinkError::ProtocolViolation(_)),
        "unexpected error for unauthorized StreamOpen: {err:?}"
    );

    // 8. Trailing bytes inside a frame payload fail closed with TrailingBytes.
    let mut trailing = Vec::new();
    trailing.extend_from_slice(LINK_MAGIC);
    trailing.push(0x41); // HostShutdown takes 0 bytes
    trailing.extend_from_slice(&0u64.to_le_bytes());
    trailing.extend_from_slice(&1u32.to_le_bytes());
    trailing.push(0xAA);
    let err = read_frame(&mut &trailing[..]).unwrap_err();
    assert!(matches!(err, LinkError::TrailingBytes), "got {err:?}");
}

fn drive_hostile_raw(
    port: &SessionDeliveryPort,
    send: impl FnOnce(&mut UnixStream) -> std::io::Result<()>,
) -> LinkError {
    let (host_end, mut guest_end) = UnixStream::pair().unwrap();
    let p_clone = port.clone();
    let handle =
        std::thread::spawn(move || serve_host_link(host_end, &p_clone, sample_start_spec(false)));
    let _ = send(&mut guest_end);
    drop(guest_end);
    handle.join().unwrap().unwrap_err()
}

fn build_minimal_client_hello(host: &str) -> Vec<u8> {
    let host_bytes = host.as_bytes();
    let sni_entry_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + sni_entry_len;
    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes()); // server_name extension type
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    exts.push(0); // host_name
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0u8; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1); // compression methods len
    body.push(0); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut handshake = Vec::new();
    handshake.push(0x01); // ClientHello
    let hs_len = body.len();
    handshake.extend_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16); // Handshake record
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}
