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
    host::{
        HostLinkOutcome, LinkStream, SingleAcceptLinkServer, SingleAcceptLoopbackServer,
        serve_host_link, serve_host_link_stream,
    },
    wire::{
        GuestSessionStart, LINK_MAGIC, LINK_PROTOCOL_VERSION, LinkError, LinkFrame,
        MAX_ACTIVE_STREAMS, MAX_LINK_FILE_IO_BYTES, MAX_LINK_FRAME_BYTES, read_frame, write_frame,
    },
};
use super::port::{FileMutation, FileOpReply, FileOpRequest, FileOpTransport, SessionDeliveryPort};
use super::revocation::SessionRevocationTracker;
use super::setup::passed_env::{PassedVariables, SealGuard};
use super::tests::{LiveGatewayFixture, TempHarnessDir, start_review_session};
use super::types::{INO_ROOT, OverlayBudgets, VfsFault};
use super::vfs::{EnforcedVfsEngine, VfsInitParams};
use super::{LinkedGuestChild, run_link_exchange};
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
use std::time::{Duration, Instant};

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
                    ran_startup_check: false,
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
                        ran_startup_check: false,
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
            backing: None,
            delta_overlay: false,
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
        .unwrap()
        .candidate;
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
        ProfileId::Default,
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
            ran_startup_check: false,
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
            ran_startup_check: false,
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
    let _accepted = single
        .accept_one(Duration::from_secs(2), || Ok(()))
        .unwrap();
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
    // Keep `guest_end` open until `serve_host_link` returns so we prove immediate fail-closed
    // rejection (without waiting for EOF) and avoid racing peer close against SO_RCVTIMEO on macOS.
    let err = handle.join().unwrap().unwrap_err();
    drop(guest_end);
    err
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

fn spawn_echo_endpoint(count: usize) -> (std::net::SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        for _ in 0..count {
            let Ok((mut peer, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 16];
            let _ = peer.read(&mut buf);
            let _ = peer.write_all(b"ok");
            let _ = peer.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, handle)
}

fn complete_one_echo_stream(guest: &mut UnixStream, id: u32) {
    write_frame(
        guest,
        u64::from(id),
        &LinkFrame::StreamOpen { stream_id: id },
    )
    .unwrap();
    assert_eq!(
        read_frame(guest).unwrap().1,
        LinkFrame::StreamOpened { stream_id: id }
    );
    write_frame(
        guest,
        0,
        &LinkFrame::StreamData {
            stream_id: id,
            data: b"hi".to_vec(),
        },
    )
    .unwrap();
    write_frame(guest, 0, &LinkFrame::StreamHalfClose { stream_id: id }).unwrap();
    let mut got_data = false;
    let mut got_half_close = false;
    while !(got_data && got_half_close) {
        match read_frame(guest).unwrap().1 {
            LinkFrame::StreamData { stream_id, data } if stream_id == id => {
                assert_eq!(data, b"ok");
                got_data = true;
            }
            LinkFrame::StreamHalfClose { stream_id } if stream_id == id => {
                got_half_close = true;
            }
            other => panic!("unexpected frame during stream {id}: {other:?}"),
        }
    }
}

#[test]
fn outbound_streams_reap_past_limit_and_tolerate_close_race() {
    let total = MAX_ACTIVE_STREAMS + 8;
    let (echo_addr, echo_thread) = spawn_echo_endpoint(total);
    let session = HarnessSession::start("stream-reap", false);
    let port = SessionDeliveryPort::new(Arc::clone(&session.engine), Some(echo_addr));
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

    for id in 1..=(total as u32) {
        complete_one_echo_stream(&mut guest_end, id);
    }

    // Late in-flight frames for a validly-opened recently closed stream must not kill the session.
    let closed_id = total as u32;
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::StreamData {
            stream_id: closed_id,
            data: b"late".to_vec(),
        },
    )
    .unwrap();
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::StreamHalfClose {
            stream_id: closed_id,
        },
    )
    .unwrap();
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::StreamReset {
            stream_id: closed_id,
        },
    )
    .unwrap();
    write_frame(
        &mut guest_end,
        777,
        &LinkFrame::FileRequest(FileOpRequest::GetAttr {
            ino: INO_ROOT,
            fh: None,
        }),
    )
    .unwrap();
    let (reply_id, reply_frame) = read_frame(&mut guest_end).unwrap();
    assert_eq!(reply_id, 777);
    assert!(matches!(
        reply_frame,
        LinkFrame::FileReply(Ok(FileOpReply::Attr { .. }))
    ));

    // Negative control: a never-opened stream ID must still fail closed with ProtocolViolation.
    write_frame(
        &mut guest_end,
        0,
        &LinkFrame::StreamData {
            stream_id: 9_999,
            data: b"forged".to_vec(),
        },
    )
    .unwrap();
    let err = server.join().unwrap().unwrap_err();
    assert!(
        matches!(err, LinkError::ProtocolViolation(_)),
        "expected ProtocolViolation for unknown stream_id, got {err:?}"
    );
    let _ = echo_thread.join();
}

fn lookup_ino(transport: &dyn FileOpTransport, parent_ino: u64, name: &str) -> u64 {
    match transport
        .execute_file_op(FileOpRequest::Lookup {
            parent_ino,
            name: name.into(),
        })
        .unwrap()
    {
        FileOpReply::Entry { attr, .. } => attr.ino,
        other => panic!("expected Entry for {name}, got {other:?}"),
    }
}

#[test]
fn large_file_write_and_clamped_read_over_ipc_link() {
    let session = HarnessSession::start("large-io", true);
    let port = SessionDeliveryPort::new(Arc::clone(&session.engine), None);
    let client = LinkTestClient::connect(port, false);
    let src_ino = lookup_ino(&client, INO_ROOT, "src");
    let auth_ino = lookup_ino(&client, src_ino, "auth");
    let (ino, fh) = match client
        .execute_file_op(FileOpRequest::Mutate(FileMutation::Create {
            parent_ino: auth_ino,
            name: "big.bin".into(),
            mode: 0o644,
            append: false,
        }))
        .unwrap()
    {
        FileOpReply::Created { attr, fh, .. } => (attr.ino, fh),
        other => panic!("expected Created, got {other:?}"),
    };

    let payload: Vec<u8> = (0usize..(600 * 1024))
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + MAX_LINK_FILE_IO_BYTES).min(payload.len());
        let chunk = payload[offset..end].to_vec();
        let reply = client
            .execute_file_op(FileOpRequest::Mutate(FileMutation::Write {
                ino,
                fh,
                offset: offset as u64,
                data: chunk,
            }))
            .unwrap();
        assert_eq!(
            reply,
            FileOpReply::Written {
                count: (end - offset) as u32
            }
        );
        offset = end;
    }

    // Requesting > MAX_LINK_FILE_IO_BYTES must return a valid POSIX short read clamped to the wire cap.
    let mut read_back = Vec::with_capacity(payload.len());
    let first = match client
        .execute_file_op(FileOpRequest::Read {
            ino,
            fh,
            offset: 0,
            size: (MAX_LINK_FILE_IO_BYTES + 65_536) as u32,
        })
        .unwrap()
    {
        FileOpReply::Data { bytes } => bytes,
        other => panic!("expected clamped Data, got {other:?}"),
    };
    assert_eq!(first.len(), MAX_LINK_FILE_IO_BYTES);
    read_back.extend_from_slice(&first);

    while read_back.len() < payload.len() {
        let chunk = match client
            .execute_file_op(FileOpRequest::Read {
                ino,
                fh,
                offset: read_back.len() as u64,
                size: MAX_LINK_FILE_IO_BYTES as u32,
            })
            .unwrap()
        {
            FileOpReply::Data { bytes } => bytes,
            other => panic!("expected Data, got {other:?}"),
        };
        assert!(!chunk.is_empty(), "unexpected EOF at {}", read_back.len());
        read_back.extend_from_slice(&chunk);
    }
    assert_eq!(read_back, payload);
    assert_eq!(client.finish_clean(0).exit_code, 0);
}

#[test]
fn shared_fate_kills_hung_hostile_guest_and_fails_fast_on_early_exit() {
    let session = HarnessSession::start("shared-fate", false);

    // 1. A non-exiting guest that sends a malformed frame must be killed and reaped immediately.
    let started = Instant::now();
    let rogue_sender: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let rogue_slot = Arc::clone(&rogue_sender);
    let err = run_link_exchange(
        move |sock| {
            let child = std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .expect("spawn sleep child");
            let sock_path = sock.to_path_buf();
            let handle = std::thread::spawn(move || {
                let mut conn = UnixStream::connect(&sock_path).expect("connect rogue peer");
                let _ = conn.write_all(b"NOPE\x00\x01\0\0\0\0\0\0\0\0\0\0\0\0");
            });
            *rogue_slot.lock().unwrap() = Some(handle);
            Ok(LinkedGuestChild::from_child(child))
        },
        &session.engine,
        None,
        sample_start_spec(false),
    )
    .unwrap_err();
    if let Some(handle) = rogue_sender.lock().unwrap().take() {
        let _ = handle.join();
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "hung hostile guest was not killed immediately (elapsed={:?})",
        started.elapsed()
    );
    assert!(
        err.contains("linked guest session terminated fail-closed"),
        "unexpected shared-fate error: {err}"
    );

    // 2. A guest that exits before connecting must fail fast instead of waiting 20s.
    let started_early = Instant::now();
    let early_err = run_link_exchange(
        |_sock| {
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 42"])
                .spawn()
                .expect("spawn early-exit child");
            Ok(LinkedGuestChild::from_child(child))
        },
        &session.engine,
        None,
        sample_start_spec(false),
    )
    .unwrap_err();
    assert!(
        started_early.elapsed() < Duration::from_secs(5),
        "early guest exit stalled accept loop (elapsed={:?})",
        started_early.elapsed()
    );
    assert!(
        early_err.contains("guest process exited before connecting"),
        "unexpected early-exit error: {early_err}"
    );
}

fn decode_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn loopback_link_server_enforces_token_auth_and_single_accept() {
    // 1. Wrong 32-byte auth token fails closed and closes the listener immediately.
    let mut bad_srv = SingleAcceptLoopbackServer::bind_loopback().unwrap();
    let bad_port = bad_srv.port();
    let bad_client = std::thread::spawn(move || {
        let mut s = TcpStream::connect(("127.0.0.1", bad_port)).unwrap();
        let _ = s.write_all(&[0xAAu8; 32]);
    });
    let err = bad_srv
        .accept_authenticated(Duration::from_secs(2), || Ok(()))
        .unwrap_err();
    assert!(
        err.contains("token mismatch"),
        "expected auth token mismatch error, got {err}"
    );
    let _ = bad_client.join();
    let second_err = TcpStream::connect(("127.0.0.1", bad_port)).unwrap_err();
    assert!(
        matches!(
            second_err.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
        ),
        "second connection after failed auth must be refused, got {second_err:?}"
    );

    // 2. Valid 32-byte token authenticates and runs a live CGLK file operation over TCP loopback.
    let session = HarnessSession::start("loopback-tcp-link", false);
    let port = SessionDeliveryPort::new(Arc::clone(&session.engine), None);
    let mut ok_srv = SingleAcceptLoopbackServer::bind_loopback().unwrap();
    let ok_port = ok_srv.port();
    let token = decode_hex_32(&ok_srv.token_hex());
    let peer = std::thread::spawn(move || {
        let mut s = TcpStream::connect(("127.0.0.1", ok_port)).unwrap();
        s.write_all(&token).unwrap();
        write_frame(
            &mut s,
            0,
            &LinkFrame::GuestReady {
                protocol_version: LINK_PROTOCOL_VERSION,
                helper_uid: 501,
                helper_gid: 20,
            },
        )
        .unwrap();
        assert!(matches!(
            read_frame(&mut s).unwrap().1,
            LinkFrame::SessionStart(_)
        ));
        write_frame(
            &mut s,
            1,
            &LinkFrame::FileRequest(FileOpRequest::GetAttr {
                ino: INO_ROOT,
                fh: None,
            }),
        )
        .unwrap();
        assert!(matches!(
            read_frame(&mut s).unwrap().1,
            LinkFrame::FileReply(Ok(FileOpReply::Attr { .. }))
        ));
        write_frame(
            &mut s,
            0,
            &LinkFrame::GuestExited {
                exit_code: 0,
                degraded_detach: false,
                ran_startup_check: false,
            },
        )
        .unwrap();
    });
    let accepted = ok_srv
        .accept_authenticated(Duration::from_secs(2), || Ok(()))
        .unwrap();
    let outcome = serve_host_link_stream(
        LinkStream::Tcp(accepted),
        &port,
        sample_start_spec(false),
        || false,
    )
    .unwrap();
    assert_eq!(outcome.exit_code, 0);
    peer.join().unwrap();
}
