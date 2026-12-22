//! CLI subcommands and signer/vault/TLS resolvers for `EE Spec 0003` (`kms-serve-fixture`,
//! `session-gc`, KMS-backed `GatewaySigner`, `SealedVaultEnvelope`, and `PostgresTlsMode`).

use crate::{EeCliResult, Flags, load_private_vault_config, resolve_operator_now};
use capgate_crypto::ValidatedEpoch;
use capgate_ee_broker::{
    HermeticKmsEngine, InMemoryVaultKek, KmsClientConfig, KmsCustodyClient, KmsCustodySigner,
    KmsMtlsIdentity, KmsTransport, SealedVaultEnvelope, SecretlessVault,
};
use capgate_ee_postgres::{
    PostgresTlsMode, parse_pem_or_der_certificates, parse_pem_or_der_pkcs8_private_key,
};
use capgate_ee_sessions::FleetSessionSupervisor;
use capgate_files::{check_single_link, open_regular, read_bounded};
use capgate_protocol::{CanonicalName, Deployment, EncodedKey, TrustRole, parse_lower_hex, to_hex};
use capgate_runtime::GatewaySigner;
use capgate_sdk::{load_public_key, load_secret_key, read_input};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_SEALED_VAULT_BYTES: u64 = 2 * 1024 * 1024;
const KMS_TRANSPORT_FLAGS: &[&str] = &[
    "--gateway-kms-socket",
    "--gateway-kms-addr",
    "--gateway-kms-token",
    "--gateway-kms-tls-ca",
    "--gateway-kms-tls-server-name",
    "--gateway-kms-mtls-cert",
    "--gateway-kms-mtls-key",
];

pub(crate) fn resolve_tls_mode(f: &Flags<'_>) -> EeCliResult<PostgresTlsMode> {
    match f.opt("--pg-tls") {
        None | Some("disable-loopback") => {
            if f.opt("--pg-tls-ca").is_some() {
                return Err("--pg-tls-ca requires --pg-tls require".into());
            }
            Ok(PostgresTlsMode::DisableLoopbackOnly)
        }
        Some("require") => match f.opt("--pg-tls-ca") {
            Some(ca_path) => {
                let raw = read_input(Path::new(ca_path))?;
                let certs = parse_pem_or_der_certificates(&raw)?;
                Ok(PostgresTlsMode::require_pinned_roots(certs)?)
            }
            None => Ok(PostgresTlsMode::require_system_roots()),
        },
        Some(other) => {
            Err(format!("invalid --pg-tls {other} (expected disable-loopback|require)").into())
        }
    }
}

pub(crate) fn resolve_gateway_signer(
    f: &Flags<'_>,
    epoch: &ValidatedEpoch,
) -> EeCliResult<(GatewaySigner, Option<Arc<KmsCustodyClient>>)> {
    match (f.opt("--gateway-key"), f.opt("--gateway-kms-uri")) {
        (Some(key_path), None) => {
            if f.opt("--gateway-pub").is_some() {
                return Err("--gateway-pub applies only to --gateway-kms-uri".into());
            }
            let kms_for_sealed_vault =
                f.opt("--sealed-vault").is_some() && f.opt("--vault-kek-hex").is_none();
            if has_any_kms_transport_flag(f) && !kms_for_sealed_vault {
                return Err(
                    "--gateway-kms-* flags cannot be combined with --gateway-key unless KMS-unsealing --sealed-vault"
                        .into(),
                );
            }
            let kp = load_secret_key(Path::new(key_path))?;
            Ok((GatewaySigner::from(kp), None))
        }
        (None, Some(uri_raw)) => {
            let expected_pub = resolve_local_pinned_receipt_signer(f, epoch)?;
            let kms_client = Arc::new(build_cli_kms_client(f)?);
            let uri = CanonicalName::parse(uri_raw)?;
            let signer =
                KmsCustodySigner::connect_pinned(Arc::clone(&kms_client), uri, expected_pub)?;
            Ok((GatewaySigner::new(Arc::new(signer)), Some(kms_client)))
        }
        (Some(_), Some(_)) => {
            Err("specify either --gateway-key or --gateway-kms-uri, not both".into())
        }
        (None, None) => {
            Err("missing gateway signer: supply --gateway-key or --gateway-kms-uri".into())
        }
    }
}

fn has_any_kms_transport_flag(f: &Flags<'_>) -> bool {
    KMS_TRANSPORT_FLAGS.iter().any(|name| f.opt(name).is_some())
}

fn build_cli_kms_client(f: &Flags<'_>) -> EeCliResult<KmsCustodyClient> {
    let token = f.req("--gateway-kms-token")?;
    let transport = resolve_cli_kms_transport(f)?;
    let cfg = KmsClientConfig::new(transport, token, Duration::from_secs(5))?;
    Ok(KmsCustodyClient::new(cfg))
}

fn resolve_cli_kms_transport(f: &Flags<'_>) -> EeCliResult<KmsTransport> {
    let sock_opt = f.opt("--gateway-kms-socket");
    let addr_opt = f.opt("--gateway-kms-addr");
    if sock_opt.is_some() && addr_opt.is_some() {
        return Err("specify either --gateway-kms-socket or --gateway-kms-addr, not both".into());
    }
    #[cfg(unix)]
    if let Some(sock) = sock_opt {
        if f.opt("--gateway-kms-tls-ca").is_some()
            || f.opt("--gateway-kms-tls-server-name").is_some()
            || f.opt("--gateway-kms-mtls-cert").is_some()
            || f.opt("--gateway-kms-mtls-key").is_some()
        {
            return Err(
                "--gateway-kms-tls-* and --gateway-kms-mtls-* require --gateway-kms-addr".into(),
            );
        }
        return Ok(KmsTransport::UnixSocket(Path::new(sock).to_path_buf()));
    }
    let addr: std::net::SocketAddr = f.req("--gateway-kms-addr")?.parse()?;
    build_tcp_or_tls_kms_transport(f, addr)
}

fn build_tcp_or_tls_kms_transport(
    f: &Flags<'_>,
    addr: std::net::SocketAddr,
) -> EeCliResult<KmsTransport> {
    let Some(ca_path) = f.opt("--gateway-kms-tls-ca") else {
        if f.opt("--gateway-kms-tls-server-name").is_some()
            || f.opt("--gateway-kms-mtls-cert").is_some()
            || f.opt("--gateway-kms-mtls-key").is_some()
        {
            return Err("KMS TLS/mTLS flags require --gateway-kms-tls-ca".into());
        }
        return Ok(KmsTransport::LoopbackHttp(addr));
    };
    let pinned_ca_der = parse_pem_or_der_certificates(&read_input(Path::new(ca_path))?)?;
    let server_name = f
        .opt("--gateway-kms-tls-server-name")
        .unwrap_or("localhost")
        .to_owned();
    let client_identity = match (
        f.opt("--gateway-kms-mtls-cert"),
        f.opt("--gateway-kms-mtls-key"),
    ) {
        (Some(cert_p), Some(key_p)) => {
            let certs = parse_pem_or_der_certificates(&read_input(Path::new(cert_p))?)?;
            let key_der = parse_pem_or_der_pkcs8_private_key(&read_input(Path::new(key_p))?)?;
            Some(KmsMtlsIdentity::new(certs, key_der)?)
        }
        (None, None) => None,
        _ => {
            return Err(
                "mTLS requires both --gateway-kms-mtls-cert and --gateway-kms-mtls-key".into(),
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

fn resolve_local_pinned_receipt_signer(
    f: &Flags<'_>,
    epoch: &ValidatedEpoch,
) -> EeCliResult<EncodedKey> {
    let active_signers: Vec<&EncodedKey> = epoch
        .trust()
        .entries
        .iter()
        .filter(|e| e.role == TrustRole::ReceiptSigner && e.revoked_at == 0)
        .map(|e| &e.key)
        .collect();
    if let Some(pub_path) = f.opt("--gateway-pub") {
        let pinned = load_public_key(Path::new(pub_path))?;
        if !active_signers.contains(&&pinned) {
            return Err(
                "--gateway-pub is not an active (unrevoked) ReceiptSigner in TrustBundle".into(),
            );
        }
        return Ok(pinned);
    }
    match active_signers.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err("TrustBundle contains zero active ReceiptSigner keys".into()),
        _ => Err(
            "TrustBundle contains multiple active ReceiptSigners; pass --gateway-pub to pin exact gateway key"
                .into(),
        ),
    }
}

pub(crate) fn resolve_replica_vault(
    f: &Flags<'_>,
    deployment: &Deployment,
    kms_client: Option<&Arc<KmsCustodyClient>>,
) -> EeCliResult<SecretlessVault> {
    match (f.opt("--vault-config"), f.opt("--sealed-vault")) {
        (Some(_), Some(_)) => {
            Err("specify either --vault-config or --sealed-vault, not both".into())
        }
        (Some(path), None) => {
            reject_sealed_only_flags(f)?;
            load_private_vault_config(Path::new(path))
        }
        (None, Some(sealed_path)) => {
            unseal_cli_vault(f, Path::new(sealed_path), deployment, kms_client)
        }
        (None, None) => {
            reject_sealed_only_flags(f)?;
            Ok(SecretlessVault::new())
        }
    }
}

fn reject_sealed_only_flags(f: &Flags<'_>) -> EeCliResult<()> {
    if f.opt("--vault-id").is_some()
        || f.opt("--vault-kek-hex").is_some()
        || f.opt("--vault-min-version").is_some()
    {
        return Err(
            "--vault-id, --vault-kek-hex, and --vault-min-version require --sealed-vault".into(),
        );
    }
    Ok(())
}

fn unseal_cli_vault(
    f: &Flags<'_>,
    sealed_path: &Path,
    deployment: &Deployment,
    kms_client: Option<&Arc<KmsCustodyClient>>,
) -> EeCliResult<SecretlessVault> {
    let min_ver = match f.opt("--vault-min-version") {
        Some(raw) => {
            let v = raw.parse::<u32>()?;
            if v == 0 {
                return Err("--vault-min-version must be >= 1".into());
            }
            v
        }
        None => 1,
    };
    let file = open_regular(sealed_path)?;
    check_single_link(&file.metadata()?, true)?;
    let raw = read_bounded(file, MAX_SEALED_VAULT_BYTES)?;
    let env = SealedVaultEnvelope::decode_exact(&raw)?;
    let vault_id = CanonicalName::parse(f.req("--vault-id")?)?;
    if let Some(kek_hex) = f.opt("--vault-kek-hex") {
        let kek_vec = Zeroizing::new(parse_lower_hex(kek_hex)?);
        let kek_arr: [u8; 32] = kek_vec
            .as_slice()
            .try_into()
            .map_err(|_| "--vault-kek-hex must decode to 32 bytes")?;
        let provider = InMemoryVaultKek::new(env.kek_id().clone(), env.key_version(), kek_arr)?;
        return Ok(env.unseal_vault(&provider, deployment, &vault_id, min_ver)?);
    }
    let client = match kms_client {
        Some(c) => Arc::clone(c),
        None => Arc::new(build_cli_kms_client(f)?),
    };
    Ok(env.unseal_vault(client.as_ref(), deployment, &vault_id, min_ver)?)
}

pub(crate) fn cmd_session_gc(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--audience",
            "--workspace",
            "--retention-grace",
            "--now",
        ],
    )?;
    let pg_url = f.req("--pg-url")?;
    let tls_mode = resolve_tls_mode(&f)?;
    let dep = f.deployment()?;
    let now = resolve_operator_now(pg_url, &tls_mode, &dep, f.opt("--now"))?;
    let grace = f.u64("--retention-grace")?;
    let sup = FleetSessionSupervisor::initialize_with_tls(pg_url, tls_mode)?;
    let rep = sup.purge_expired_sessions(&dep, now, grace)?;
    let fmt_ids = |ids: &[capgate_protocol::ObjectId]| -> Vec<String> {
        ids.iter().map(|id| to_hex(id.as_bytes())).collect()
    };
    println!(
        "{}",
        serde_json::json!({
            "purged_sessions": fmt_ids(rep.purged_sessions()),
            "purged_staged_entries": rep.purged_staged_entries(),
            "retained_within_grace": fmt_ids(rep.retained_within_grace()),
            "retained_due_to_unresolved_attempt": fmt_ids(rep.retained_due_to_unresolved_attempt()),
            "retained_active_or_applied": rep.retained_active_or_applied(),
        })
    );
    Ok(())
}

#[cfg(unix)]
pub(crate) fn cmd_kms_serve_fixture(rest: &[String]) -> EeCliResult<()> {
    let mut socket_opt: Option<&str> = None;
    let mut token_opt: Option<&str> = None;
    let mut max_reqs: Option<usize> = None;
    let mut corrupt = false;
    let mut key_specs: Vec<&str> = Vec::new();
    let mut kek_specs: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--fault-corrupt-signatures" => {
                corrupt = true;
                i += 1;
            }
            flag @ ("--socket" | "--token" | "--max-requests" | "--key" | "--kek") => {
                if i + 1 >= rest.len() {
                    return Err(format!("missing value for {flag}").into());
                }
                let val = rest[i + 1].as_str();
                match flag {
                    "--socket" => socket_opt = Some(val),
                    "--token" => token_opt = Some(val),
                    "--max-requests" => max_reqs = Some(val.parse::<usize>()?),
                    "--key" => key_specs.push(val),
                    "--kek" => kek_specs.push(val),
                    _ => {}
                }
                i += 2;
            }
            other => return Err(format!("unknown kms-serve-fixture flag: {other}").into()),
        }
    }
    let socket = Path::new(socket_opt.ok_or("missing --socket")?);
    let mut engine = HermeticKmsEngine::new(token_opt.ok_or("missing --token")?)?;
    for spec in key_specs {
        let (uri_raw, path_raw) = spec
            .split_once('=')
            .ok_or("--key expects <key_uri>=<secret_key_path>")?;
        engine.register_signing_key(
            CanonicalName::parse(uri_raw)?,
            load_secret_key(Path::new(path_raw))?,
        )?;
    }
    for spec in kek_specs {
        register_cli_kek(&mut engine, spec)?;
    }
    engine.set_corrupt_signatures(corrupt);
    engine.serve_unix_until_shutdown(socket, max_reqs)?;
    Ok(())
}

#[cfg(unix)]
fn register_cli_kek(engine: &mut HermeticKmsEngine, spec: &str) -> EeCliResult<()> {
    let (lhs, hex_raw) = spec
        .split_once('=')
        .ok_or("--kek expects <kek_id>:<version>=<hex32>")?;
    let (id_raw, ver_raw) = lhs
        .split_once(':')
        .ok_or("--kek expects <kek_id>:<version>=<hex32>")?;
    let raw_vec = Zeroizing::new(parse_lower_hex(hex_raw)?);
    let raw_arr: [u8; 32] = raw_vec
        .as_slice()
        .try_into()
        .map_err(|_| "--kek hex must decode to 32 bytes")?;
    engine.register_vault_kek(
        CanonicalName::parse(id_raw)?,
        ver_raw.parse::<u32>()?,
        raw_arr,
    )?;
    Ok(())
}
