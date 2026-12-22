//! CLI subcommands for `EE Spec 0005`:
//! - `witness-{serve,register,submit,seal-epoch,alerts}`
//! - `siem-ship`
//! - `fleet-report`

use crate::kms_cli::resolve_tls_mode;
use crate::{EeCliResult, Flags, write_exclusive_binary};
use capgate_crypto::DomainSigner;
use capgate_ee_broker::{
    KmsClientConfig, KmsCustodyClient, KmsCustodySigner, KmsMtlsIdentity, KmsTransport,
};
use capgate_ee_postgres::{parse_pem_or_der_certificates, parse_pem_or_der_pkcs8_private_key};
use capgate_ee_siem::{
    SiemCursorShipper, SiemSinkConfig, SiemSinkTransport, SiemWireFormat,
    generate_fleet_forensic_report,
};
use capgate_ee_witness::{
    MerkleWitnessService, WitnessGridClient, WitnessGridEndpoint, encode_alerts_report_json,
};
use capgate_protocol::{CanonicalName, TrustBundle, parse_lower_hex, to_hex};
use capgate_sdk::{load_public_key, load_secret_key, read_input};
use serde_json::json;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn cmd_witness_serve(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--witness-id",
            "--token",
            "--witness-key",
            "--witness-pub",
            "--witness-kms-uri",
            "--witness-kms-socket",
            "--witness-kms-addr",
            "--witness-kms-token",
            "--witness-kms-tls-ca",
            "--witness-kms-tls-server-name",
            "--witness-kms-mtls-cert",
            "--witness-kms-mtls-key",
            "--socket",
            "--addr",
            "--max-requests",
        ],
    )?;
    if f.opt("--socket").is_some() == f.opt("--addr").is_some() {
        return Err("specify exactly one of --socket or --addr for witness-serve".into());
    }
    let tls_mode = resolve_tls_mode(&f)?;
    let witness_id = CanonicalName::parse(f.req("--witness-id")?)?;
    let mut svc = MerkleWitnessService::initialize_with_tls(
        f.req("--pg-url")?,
        tls_mode,
        witness_id,
        f.req("--token")?,
    )?;
    if let Some(signer) = resolve_optional_witness_signer(&f)? {
        svc.set_epoch_signer(signer)?;
    }
    let max_reqs = match f.opt("--max-requests") {
        Some(raw) => Some(raw.parse::<usize>()?),
        None => None,
    };
    #[cfg(unix)]
    if let Some(sock) = f.opt("--socket") {
        svc.serve_unix_until_shutdown(Path::new(sock), max_reqs)?;
        return Ok(());
    }
    let addr: SocketAddr = f.req("--addr")?.parse()?;
    if addr.port() == 0 || !addr.ip().is_loopback() {
        return Err("witness-serve --addr requires a literal loopback SocketAddr".into());
    }
    let listener = TcpListener::bind(addr)?;
    svc.serve_tcp_until_shutdown(listener, max_reqs)?;
    Ok(())
}

pub(crate) fn cmd_witness_register(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--witness-id",
            "--audience",
            "--workspace",
            "--trust",
            "--max-silence",
        ],
    )?;
    let trust_raw = read_input(Path::new(f.req("--trust")?))?;
    let max_silence = f.u64("--max-silence")?;
    if f.opt("--socket").is_some() || f.opt("--addr").is_some() {
        let client = build_witness_cli_client(&f)?;
        let (code, resp) = client.post_json(
            "/v1/witness/register",
            &json!({
                "audience": f.req("--audience")?,
                "workspace": f.req("--workspace")?,
                "trust_hex": to_hex(&trust_raw),
                "max_silence_s": max_silence,
            }),
        )?;
        if code != 200 {
            return Err(format!("witness-register rejected ({code}): {resp}").into());
        }
        println!("{resp}");
        return Ok(());
    }
    let dep = f.deployment()?;
    let trust = TrustBundle::decode_exact(&trust_raw)?;
    let svc = open_direct_witness(&f)?;
    let digest = svc.register_deployment(&dep, &trust, max_silence, now_unix()?)?;
    println!(
        "{}",
        json!({ "registered": true, "deployment_digest": to_hex(&digest) })
    );
    Ok(())
}

pub(crate) fn cmd_witness_submit(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--witness-id",
            "--checkpoint",
        ],
    )?;
    let cp_bytes = read_input(Path::new(f.req("--checkpoint")?))?;
    if f.opt("--socket").is_some() || f.opt("--addr").is_some() {
        let client = build_witness_cli_client(&f)?;
        let (code, resp) = client.post_json(
            "/v1/witness/submit",
            &json!({ "checkpoint_hex": to_hex(&cp_bytes) }),
        )?;
        if code != 200 {
            return Err(format!("witness-submit rejected ({code}): {resp}").into());
        }
        println!("{resp}");
        return Ok(());
    }
    let svc = open_direct_witness(&f)?;
    let out = svc.submit_checkpoint(&cp_bytes, now_unix()?)?;
    println!(
        "{}",
        json!({
            "deployment_digest": to_hex(out.deployment_digest()),
            "log_index": out.log_index(),
            "head_record_hash": to_hex(out.head_record_hash()),
            "idempotent": out.idempotent(),
        })
    );
    Ok(())
}

pub(crate) fn cmd_witness_seal_epoch(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--witness-id",
            "--witness-key",
            "--witness-pub",
            "--witness-kms-uri",
            "--witness-kms-socket",
            "--witness-kms-addr",
            "--witness-kms-token",
            "--witness-kms-tls-ca",
            "--witness-kms-tls-server-name",
            "--witness-kms-mtls-cert",
            "--witness-kms-mtls-key",
            "--out-proof",
            "--audience",
            "--workspace",
            "--now",
        ],
    )?;
    if f.opt("--socket").is_some() || f.opt("--addr").is_some() {
        return seal_epoch_over_rpc(&f);
    }
    let svc = open_direct_witness(&f)?;
    let signer = resolve_optional_witness_signer(&f)?.ok_or(
        "missing witness signer: supply --witness-key or --witness-kms-uri with --witness-pub",
    )?;
    let now = match f.opt("--now") {
        Some(raw) => raw.parse::<u64>()?,
        None => now_unix()?,
    };
    let sealed = svc.seal_epoch(signer.as_ref(), now)?;
    if let Some(out_path) = f.opt("--out-proof") {
        let dep = f.deployment()?;
        let proof = svc.load_inclusion_proof(&dep, Some(sealed.witness_epoch()))?;
        write_exclusive_binary(Path::new(out_path), &proof)?;
    }
    println!(
        "{}",
        json!({
            "witness_id": sealed.witness_id().as_str(),
            "witness_epoch": sealed.witness_epoch(),
            "issued_at": sealed.issued_at(),
            "leaf_count": sealed.leaf_count(),
            "root_hash": to_hex(sealed.root_hash()),
            "silence_alerts_emitted": sealed.silence_alerts().len(),
        })
    );
    Ok(())
}

fn seal_epoch_over_rpc(f: &Flags<'_>) -> EeCliResult<()> {
    let client = build_witness_cli_client(f)?;
    let (code, resp) = client.post_json("/v1/witness/seal-epoch", &json!({}))?;
    if code != 200 {
        return Err(format!("witness-seal-epoch rejected ({code}): {resp}").into());
    }
    if let Some(out_path) = f.opt("--out-proof") {
        let epoch = resp["witness_epoch"]
            .as_u64()
            .ok_or("missing witness_epoch in seal-epoch response")?;
        let (pcode, presp) = client.post_json(
            "/v1/witness/proof",
            &json!({
                "audience": f.req("--audience")?,
                "workspace": f.req("--workspace")?,
                "witness_epoch": epoch,
            }),
        )?;
        if pcode != 200 {
            return Err(format!("witness proof fetch failed ({pcode}): {presp}").into());
        }
        let hex_str = presp["proof_hex"]
            .as_str()
            .ok_or("missing proof_hex in witness response")?;
        write_exclusive_binary(Path::new(out_path), &parse_lower_hex(hex_str)?)?;
    }
    println!("{resp}");
    Ok(())
}

pub(crate) fn cmd_witness_alerts(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--socket",
            "--addr",
            "--token",
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--witness-id",
            "--audience",
            "--workspace",
        ],
    )?;
    if f.opt("--socket").is_some() || f.opt("--addr").is_some() {
        let client = build_witness_cli_client(&f)?;
        let body = match (f.opt("--audience"), f.opt("--workspace")) {
            (Some(aud), Some(ws)) => json!({ "audience": aud, "workspace": ws }),
            (None, None) => {
                json!({ "audience": serde_json::Value::Null, "workspace": serde_json::Value::Null })
            }
            _ => return Err("--audience and --workspace must be supplied together".into()),
        };
        let (code, resp) = client.post_json("/v1/witness/alerts", &body)?;
        if code != 200 {
            return Err(format!("witness-alerts rejected ({code}): {resp}").into());
        }
        println!("{resp}");
        return Ok(());
    }
    let svc = open_direct_witness(&f)?;
    let filter = match (f.opt("--audience"), f.opt("--workspace")) {
        (Some(_), Some(_)) => Some(f.deployment()?),
        (None, None) => None,
        _ => return Err("--audience and --workspace must be supplied together".into()),
    };
    let rep = svc.list_alerts(filter.as_ref())?;
    println!("{}", encode_alerts_report_json(&rep));
    Ok(())
}

pub(crate) fn cmd_siem_ship(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--audience",
            "--workspace",
            "--sink-id",
            "--sink-addr",
            "--sink-path",
            "--format",
            "--sink-token",
            "--sink-tls-ca",
            "--sink-tls-server-name",
            "--batch-size",
        ],
    )?;
    let tls_mode = resolve_tls_mode(&f)?;
    let dep = f.deployment()?;
    let sink = build_siem_sink_from_flags(&f)?;
    let batch_size = match f.opt("--batch-size") {
        Some(raw) => raw.parse::<usize>()?,
        None => 128,
    };
    let shipper = SiemCursorShipper::initialize_with_tls(f.req("--pg-url")?, tls_mode)?;
    let rep = shipper.ship_until_caught_up(&dep, &sink, batch_size, now_unix()?)?;
    println!(
        "{}",
        json!({
            "sink_id": rep.sink_id().as_str(),
            "previous_acked_log_index": rep.previous_acked_log_index(),
            "new_acked_log_index": rep.new_acked_log_index(),
            "records_shipped": rep.records_shipped(),
            "batches_shipped": rep.batches_shipped(),
            "last_record_hash": to_hex(rep.last_record_hash()),
        })
    );
    Ok(())
}

fn build_siem_sink_from_flags(f: &Flags<'_>) -> EeCliResult<SiemSinkConfig> {
    let sink_id = CanonicalName::parse(f.req("--sink-id")?)?;
    let addr: SocketAddr = f.req("--sink-addr")?.parse()?;
    let transport = match f.opt("--sink-tls-ca") {
        Some(ca_path) => {
            let sname = f.opt("--sink-tls-server-name").unwrap_or("localhost");
            let ca_raw = read_input(Path::new(ca_path))?;
            SiemSinkTransport::verified_tls(addr, sname, &ca_raw)?
        }
        None => SiemSinkTransport::loopback_http(addr)?,
    };
    let format = match f.opt("--format").unwrap_or("ndjson") {
        "ndjson" => SiemWireFormat::Ndjson,
        "hec" => SiemWireFormat::SplunkHec,
        other => {
            return Err(format!("unsupported --format {other} (expected ndjson or hec)").into());
        }
    };
    Ok(SiemSinkConfig::new(
        sink_id,
        transport,
        f.opt("--sink-path").unwrap_or("/v1/siem/events"),
        format,
        f.opt("--sink-token").map(str::to_owned),
        Duration::from_secs(5),
    )?)
}

pub(crate) fn cmd_fleet_report(rest: &[String]) -> EeCliResult<()> {
    let mut json_out = false;
    let mut filtered = Vec::with_capacity(rest.len());
    for arg in rest {
        if arg == "--json" {
            json_out = true;
        } else {
            filtered.push(arg.clone());
        }
    }
    let f = Flags::parse(&filtered, &["--pg-url", "--pg-tls", "--pg-tls-ca"])?;
    let tls_mode = resolve_tls_mode(&f)?;
    let rep = generate_fleet_forensic_report(f.req("--pg-url")?, &tls_mode)?;
    if json_out {
        println!("{}", rep.to_json_value());
    } else {
        print!("{}", rep.render_human_summary());
    }
    Ok(())
}

fn build_witness_cli_client(f: &Flags<'_>) -> EeCliResult<WitnessGridClient> {
    if f.opt("--socket").is_some() == f.opt("--addr").is_some() {
        return Err("specify exactly one of --socket or --addr".into());
    }
    let endpoint = match f.opt("--socket") {
        #[cfg(unix)]
        Some(s) => WitnessGridEndpoint::UnixSocket(Path::new(s).to_path_buf()),
        #[cfg(not(unix))]
        Some(_) => return Err("--socket requires unix".into()),
        None => WitnessGridEndpoint::LoopbackHttp(f.req("--addr")?.parse()?),
    };
    Ok(WitnessGridClient::new(
        endpoint,
        f.req("--token")?,
        Duration::from_secs(5),
    )?)
}

fn open_direct_witness(f: &Flags<'_>) -> EeCliResult<MerkleWitnessService> {
    let tls_mode = resolve_tls_mode(f)?;
    let wid = CanonicalName::parse(f.opt("--witness-id").unwrap_or("local-witness"))?;
    Ok(MerkleWitnessService::initialize_with_tls(
        f.req("--pg-url")?,
        tls_mode,
        wid,
        "direct-cli-session-token",
    )?)
}

fn now_unix() -> EeCliResult<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn resolve_optional_witness_signer(f: &Flags<'_>) -> EeCliResult<Option<Arc<dyn DomainSigner>>> {
    match (f.opt("--witness-key"), f.opt("--witness-kms-uri")) {
        (Some(key_path), None) => {
            if f.opt("--witness-pub").is_some() {
                return Err("--witness-pub applies only to --witness-kms-uri".into());
            }
            let kp = load_secret_key(Path::new(key_path))?;
            Ok(Some(Arc::new(kp)))
        }
        (None, Some(uri_raw)) => {
            let expected_pub = load_public_key(Path::new(f.req("--witness-pub")?))?;
            let transport = build_witness_kms_transport(f)?;
            let cfg = KmsClientConfig::new(
                transport,
                f.req("--witness-kms-token")?,
                Duration::from_secs(5),
            )?;
            let client = Arc::new(KmsCustodyClient::new(cfg));
            let signer = KmsCustodySigner::connect_pinned(
                client,
                CanonicalName::parse(uri_raw)?,
                expected_pub,
            )?;
            Ok(Some(Arc::new(signer)))
        }
        (Some(_), Some(_)) => {
            Err("specify either --witness-key or --witness-kms-uri, not both".into())
        }
        (None, None) => Ok(None),
    }
}

fn build_witness_kms_transport(f: &Flags<'_>) -> EeCliResult<KmsTransport> {
    if f.opt("--witness-kms-socket").is_some() == f.opt("--witness-kms-addr").is_some() {
        return Err("specify exactly one of --witness-kms-socket or --witness-kms-addr".into());
    }
    #[cfg(unix)]
    if let Some(sock) = f.opt("--witness-kms-socket") {
        if f.opt("--witness-kms-tls-ca").is_some()
            || f.opt("--witness-kms-tls-server-name").is_some()
            || f.opt("--witness-kms-mtls-cert").is_some()
            || f.opt("--witness-kms-mtls-key").is_some()
        {
            return Err(
                "--witness-kms-tls-* and --witness-kms-mtls-* require --witness-kms-addr".into(),
            );
        }
        return Ok(KmsTransport::UnixSocket(Path::new(sock).to_path_buf()));
    }
    let addr: SocketAddr = f.req("--witness-kms-addr")?.parse()?;
    let Some(ca_path) = f.opt("--witness-kms-tls-ca") else {
        if f.opt("--witness-kms-tls-server-name").is_some()
            || f.opt("--witness-kms-mtls-cert").is_some()
            || f.opt("--witness-kms-mtls-key").is_some()
        {
            return Err("witness KMS TLS/mTLS flags require --witness-kms-tls-ca".into());
        }
        return Ok(KmsTransport::LoopbackHttp(addr));
    };
    let pinned_ca_der = parse_pem_or_der_certificates(&read_input(Path::new(ca_path))?)?;
    let server_name = f
        .opt("--witness-kms-tls-server-name")
        .unwrap_or("localhost")
        .to_owned();
    let client_identity = match (
        f.opt("--witness-kms-mtls-cert"),
        f.opt("--witness-kms-mtls-key"),
    ) {
        (Some(c), Some(k)) => Some(KmsMtlsIdentity::new(
            parse_pem_or_der_certificates(&read_input(Path::new(c))?)?,
            parse_pem_or_der_pkcs8_private_key(&read_input(Path::new(k))?)?,
        )?),
        (None, None) => None,
        _ => {
            return Err(
                "witness mTLS requires both --witness-kms-mtls-cert and --witness-kms-mtls-key"
                    .into(),
            );
        }
    };
    Ok(KmsTransport::LoopbackTls {
        addr,
        server_name,
        pinned_ca_der,
        client_identity,
    })
}
