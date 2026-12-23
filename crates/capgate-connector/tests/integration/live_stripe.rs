//! Live Stripe test-mode fault-injection and lost-reply reconciliation verification (`Spec 0034 §7.10`).
//!
//! Gated behind `#[ignore]` and `CAPGATE_STRIPE_TEST_KEY` (`sk_test_...` / `rk_test_...`).
//! Strictly refuses live keys (`sk_live_`, `rk_live_`, `pk_live_`) before opening any socket.

use super::budgets::reopen_gateway_after_crash;
use super::*;
use capgate_connector::{build_client_config, generate_local_test_tls};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

const STRIPE_HOST: &str = "api.stripe.com";

#[derive(Clone, Copy)]
enum RelayDropMode {
    AfterUpstreamApply,
    BeforeUpstreamPost,
}

struct StripeDropRelay {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    mode: Arc<Mutex<RelayDropMode>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl StripeDropRelay {
    fn start(initial_mode: RelayDropMode) -> Self {
        let local_tls = generate_local_test_tls().expect("local tls");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("relay addr");
        let mode = Arc::new(Mutex::new(initial_mode));
        let stop = Arc::new(AtomicBool::new(false));
        let server_cfg = local_tls.server_config;
        let mode_bg = Arc::clone(&mode);
        let stop_bg = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            relay_accept_loop(listener, server_cfg, mode_bg, stop_bg);
        });
        Self {
            addr,
            ca_pem: local_tls.ca_pem,
            mode,
            stop,
            worker: Some(worker),
        }
    }

    fn set_mode(&self, next: RelayDropMode) {
        *self.mode.lock().expect("relay mode lock") = next;
    }

    fn runtime_policy(&self) -> HttpRuntimePolicy {
        HttpRuntimePolicy {
            ca_pem: Some(self.ca_pem.clone()),
            allowed_private_hosts: vec!["127.0.0.1".into()],
            origin_override: Some(("127.0.0.1".into(), self.addr.port())),
        }
    }
}

impl Drop for StripeDropRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn relay_accept_loop(
    listener: TcpListener,
    server_cfg: Arc<ServerConfig>,
    mode: Arc<Mutex<RelayDropMode>>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let current_mode = *mode.lock().expect("mode");
                handle_relay_client(stream, Arc::clone(&server_cfg), current_mode);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

fn handle_relay_client(tcp: TcpStream, server_cfg: Arc<ServerConfig>, mode: RelayDropMode) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
    let Ok(srv_conn) = ServerConnection::new(server_cfg) else {
        return;
    };
    let mut inbound = StreamOwned::new(srv_conn, tcp);
    let Some(req_bytes) = read_http1_request(&mut inbound) else {
        return;
    };
    let is_post = req_bytes.starts_with(b"POST ");
    if is_post && matches!(mode, RelayDropMode::BeforeUpstreamPost) {
        return;
    }
    let rewritten = rewrite_host_header(&req_bytes);
    let resp_bytes = forward_to_real_stripe(&rewritten);
    if is_post && matches!(mode, RelayDropMode::AfterUpstreamApply) {
        assert!(
            resp_bytes.starts_with(b"HTTP/1.1 200"),
            "expected real Stripe 200 OK before dropping reply"
        );
        return;
    }
    let _ = inbound.write_all(&resp_bytes);
    let _ = inbound.flush();
}

fn read_http1_request(stream: &mut impl Read) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let content_len = parse_content_length(head);
    let total_needed = header_end + 4 + content_len;
    while buf.len() < total_needed {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(buf)
}

fn parse_content_length(head: &str) -> usize {
    for line in head.split("\r\n") {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            return v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    0
}

fn rewrite_host_header(raw: &[u8]) -> Vec<u8> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head = std::str::from_utf8(&raw[..split]).expect("utf8 headers");
    let mut out = String::new();
    for (idx, line) in head.split("\r\n").enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        if line.to_ascii_lowercase().starts_with("host:") {
            out.push_str("Host: api.stripe.com");
        } else {
            out.push_str(line);
        }
    }
    out.push_str("\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&raw[split + 4..]);
    bytes
}

fn forward_to_real_stripe(req_bytes: &[u8]) -> Vec<u8> {
    let addr = (STRIPE_HOST, 443u16)
        .to_socket_addrs()
        .expect("resolve api.stripe.com")
        .next()
        .expect("stripe addr");
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(15)).expect("connect stripe");
    tcp.set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");
    tcp.set_write_timeout(Some(Duration::from_secs(15)))
        .expect("write timeout");
    let tls_cfg = build_client_config(None).expect("native tls roots");
    let sni = ServerName::try_from(STRIPE_HOST.to_owned()).expect("sni");
    let conn = ClientConnection::new(tls_cfg, sni).expect("tls conn");
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(req_bytes).expect("write upstream");
    tls.flush().expect("flush upstream");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    assert!(!resp.is_empty(), "empty response from api.stripe.com");
    resp
}

fn load_validated_stripe_test_key() -> String {
    let raw = std::env::var("CAPGATE_STRIPE_TEST_KEY").expect("CAPGATE_STRIPE_TEST_KEY required");
    let trimmed = raw.trim().to_owned();
    assert!(
        !trimmed.starts_with("sk_live_")
            && !trimmed.starts_with("rk_live_")
            && !trimmed.starts_with("pk_live_"),
        "REFUSED: live Stripe key forbidden in test suite"
    );
    assert!(
        trimmed.starts_with("sk_test_") || trimmed.starts_with("rk_test_"),
        "REFUSED: expected sk_test_ or rk_test_ prefix"
    );
    trimmed
}

fn stripe_fields(charge: &str, amount: u64, reason: &str) -> BTreeMap<String, FieldValue> {
    BTreeMap::from([
        ("charge".into(), FieldValue::Id(charge.into())),
        ("amount".into(), FieldValue::WholeNumber(amount)),
        ("reason".into(), FieldValue::Choice(reason.into())),
    ])
}

fn submit_stripe_call(
    gw: &mut Gateway,
    spec: &ConnectorSpec,
    policy: &capgate_protocol::PolicyRecord,
    now: u64,
    caller: &mut (KeyPair, DelegationChain, u64),
    fields: BTreeMap<String, FieldValue>,
) -> capgate_runtime::ActionResult {
    let call = build_connector_call(spec, caller.0.suite(), "refund", &fields).expect("build call");
    let sub =
        sign_typed_action(&caller.1, &caller.0, policy, caller.2, now, call).expect("sign action");
    let res = gw.submit_action(&sub).expect("submit");
    if res.decision.decision == DecisionKind::Allow {
        caller.2 += 1;
    }
    res
}

fn assert_live_key_absent_from_artifacts(secret: &str, paths: &[&Path]) {
    let encodings = [
        secret.to_owned(),
        Base64::encode_string(secret.as_bytes()),
        Base64Url::encode_string(secret.as_bytes()),
        Base64UrlUnpadded::encode_string(secret.as_bytes()),
        to_hex(secret.as_bytes()),
        to_hex(secret.as_bytes()).to_ascii_uppercase(),
    ];
    for path in paths {
        let content =
            String::from_utf8_lossy(&std::fs::read(path).expect("read artifact")).into_owned();
        for enc in &encodings {
            assert!(
                !content.contains(enc),
                "Stripe test credential leaked into {}",
                path.display()
            );
        }
    }
}

fn verify_live_stripe_offline_bundle(
    gw: &mut Gateway,
    dir: &Path,
    dep: &Deployment,
    epoch: &capgate_sdk::ValidatedEpoch,
    now: u64,
    spec: &ConnectorSpec,
    secret: &str,
) {
    let (cp_idx, cp_hash) = gw.append_checkpoint().expect("checkpoint");
    let (jsonl, sidecar) = (dir.join("audit.jsonl"), dir.join("sidecar.bin"));
    gw.export_bundle(&jsonl, &sidecar).expect("export bundle");
    let anchor_src = dir.join("anchor.tmp");
    std::fs::write(&anchor_src, format!("{cp_idx} {}\n", to_hex(&cp_hash))).expect("write anchor");
    let custody = dir.join("custody");
    let ep_in = CustodyEpochInput {
        policy_bytes: epoch.policy_bytes(),
        trust_bytes: epoch.trust_bytes(),
        valid_from: now.saturating_sub(300),
        valid_until: now + 7200,
    };
    init_custody_dir(dep, &[ep_in], Some(&anchor_src), &custody).expect("init custody");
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
    let verifiers = BTreeMap::from([(
        NAMESPACE_CONNECTOR,
        offline_cost_verifier(vec![spec.clone()]),
    )]);
    let report = bundle
        .verify_with_cost_verifiers(dep, reqs, verifiers)
        .expect("offline verify");
    assert_eq!(report.allowed_count, 3);
    assert_eq!(report.reconciled_count, 1);
    assert_eq!(report.unknown_count, 1);
    assert_live_key_absent_from_artifacts(secret, &[&jsonl, &sidecar, &dir.join("state.db")]);
}

struct LiveSessionCtx {
    dir: TempDir,
    dep: Deployment,
    epoch: capgate_sdk::ValidatedEpoch,
    gw_key_bytes: Vec<u8>,
    now: u64,
}

impl LiveSessionCtx {
    fn reopen(
        &self,
        spec: &ConnectorSpec,
        creds: &CredentialStore,
        policy: HttpRuntimePolicy,
    ) -> Gateway {
        reopen_gateway_after_crash(
            &self.dir.path,
            &self.dep,
            &self.gw_key_bytes,
            spec,
            creds.clone(),
            policy,
        )
    }
}

#[test]
#[ignore = "requires CAPGATE_STRIPE_TEST_KEY and CAPGATE_STRIPE_TEST_CHARGE"]
fn live_stripe_test_mode_lost_reply_and_multi_refund_reconciliation() {
    let api_key = load_validated_stripe_test_key();
    let charge_id =
        std::env::var("CAPGATE_STRIPE_TEST_CHARGE").expect("CAPGATE_STRIPE_TEST_CHARGE required");
    let toml_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/connectors/stripe-refunds/stripe-refunds.toml");
    let spec = ConnectorSpec::parse_file(&toml_path).expect("parse stripe-refunds.toml");
    let mut creds = CredentialStore::new();
    creds.insert(
        "stripe",
        SecretValue::from_trimmed_str(&api_key).expect("secret"),
    );
    let loaded =
        LoadedConnector::new_http(spec.clone(), creds.clone(), HttpRuntimePolicy::default())
            .expect("load stripe connector");
    let h = MiniHarness::start(spec.clone(), loaded);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain_bytes = h.mint_root(&leaf, 2000, 2500, false);
    let mut caller = (
        leaf,
        DelegationChain::decode_exact(&chain_bytes).expect("decode chain"),
        1u64,
    );
    let MiniHarness {
        dir,
        mut gw,
        epoch,
        gw_key_bytes,
        dep,
        now,
        ..
    } = h;
    let r1 = submit_stripe_call(
        &mut gw,
        &spec,
        epoch.policy(),
        now,
        &mut caller,
        stripe_fields(&charge_id, 700, "duplicate"),
    );
    assert_eq!(r1.outcome, Some(ExecOutcome::Succeeded));
    drop(gw);
    let ctx = LiveSessionCtx {
        dir,
        dep,
        epoch,
        gw_key_bytes,
        now,
    };
    run_live_stripe_reconciliation_flow(&ctx, &spec, &creds, &api_key, &charge_id, &mut caller);
}

fn run_live_stripe_reconciliation_flow(
    ctx: &LiveSessionCtx,
    spec: &ConnectorSpec,
    creds: &CredentialStore,
    api_key: &str,
    charge_id: &str,
    caller: &mut (KeyPair, DelegationChain, u64),
) {
    let relay = StripeDropRelay::start(RelayDropMode::AfterUpstreamApply);
    let mut gw_drop = ctx.reopen(spec, creds, relay.runtime_policy());
    let lost_after = submit_stripe_call(
        &mut gw_drop,
        spec,
        ctx.epoch.policy(),
        ctx.now,
        caller,
        stripe_fields(charge_id, 1200, "requested_by_customer"),
    );
    assert_eq!(lost_after.outcome, Some(ExecOutcome::Unknown));
    let held_over = submit_stripe_call(
        &mut gw_drop,
        spec,
        ctx.epoch.policy(),
        ctx.now,
        caller,
        stripe_fields(charge_id, 700, "duplicate"),
    );
    assert_eq!(held_over.decision.reason, ReasonCode::QuotaExceeded);
    drop(gw_drop);

    let mut gw_direct = ctx.reopen(spec, creds, HttpRuntimePolicy::default());
    assert!(matches!(
        gw_direct
            .reconcile_attempt(lost_after.auth_receipt_id)
            .expect("reconcile applied"),
        AdapterReconcileOutcome::Succeeded { .. }
    ));
    drop(gw_direct);
    finish_absent_loss_and_audit(ctx, spec, creds, api_key, charge_id, caller, &relay);
}

fn finish_absent_loss_and_audit(
    ctx: &LiveSessionCtx,
    spec: &ConnectorSpec,
    creds: &CredentialStore,
    api_key: &str,
    charge_id: &str,
    caller: &mut (KeyPair, DelegationChain, u64),
    relay: &StripeDropRelay,
) {
    relay.set_mode(RelayDropMode::BeforeUpstreamPost);
    let mut gw_drop2 = ctx.reopen(spec, creds, relay.runtime_policy());
    let lost_before = submit_stripe_call(
        &mut gw_drop2,
        spec,
        ctx.epoch.policy(),
        ctx.now,
        caller,
        stripe_fields(charge_id, 600, "fraudulent"),
    );
    assert_eq!(lost_before.outcome, Some(ExecOutcome::Unknown));
    drop(gw_drop2);

    let mut gw_final = ctx.reopen(spec, creds, HttpRuntimePolicy::default());
    assert_eq!(
        gw_final
            .reconcile_attempt(lost_before.auth_receipt_id)
            .expect("reconcile absent"),
        AdapterReconcileOutcome::StillUncertain
    );
    let blocked = submit_stripe_call(
        &mut gw_final,
        spec,
        ctx.epoch.policy(),
        ctx.now,
        caller,
        stripe_fields(charge_id, 100, "duplicate"),
    );
    assert_eq!(blocked.decision.reason, ReasonCode::QuotaExceeded);
    verify_live_stripe_offline_bundle(
        &mut gw_final,
        &ctx.dir.path,
        &ctx.dep,
        &ctx.epoch,
        ctx.now,
        spec,
        api_key,
    );
}
