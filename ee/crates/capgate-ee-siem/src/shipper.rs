//! Crash-resumable hash-linked SIEM cursor shipper (`EE Spec 0005 §3.3.1`).
//!
//! Reads committed log records after `ee_siem_cursors.last_acked_log_index`, renders payload-free
//! `Spec 0017 §3` JSON cursor frames, verifies `previous_record_hash == cursor.last_record_hash`
//! AND `capgate_sdk::verify_event_stream_continuity` BEFORE any network I/O, ships batches to
//! loopback-HTTP or verified TLS 1.3 sinks, and advances `ee_siem_cursors` strictly after HTTP `2xx`.

use crate::types::{
    SIEM_SCHEMA_SQL, SiemShipReport, SiemShipReportParts, SiemSinkConfig, SiemSinkTransport,
    SiemWireFormat,
};
use capgate_crypto::{digest_slot, key_id};
use capgate_ee_broker::parse_json_no_duplicate_keys;
use capgate_ee_postgres::{PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    CanonicalName, Deployment, DomainId, EncodedKey, ParsedRecord, TrustBundle, TrustRole, to_hex,
};
use capgate_runtime::RuntimeError;
use capgate_runtime::cursor_line::render_committed_log_cursor_line;
use capgate_sdk::verify_event_stream_continuity;
use postgres::{Client, IsolationLevel, Transaction};
use rustls::{ClientConnection, StreamOwned};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;

const MAX_SIEM_RESP_BYTES: usize = 64 * 1024;

struct RawLogRow {
    log_index: u64,
    record_bytes: Vec<u8>,
    record_hash: [u8; 64],
}

struct VerifiedCursorBatch {
    from_index: u64,
    to_index: u64,
    final_hash: [u8; 64],
    ndjson_lines: Vec<String>,
}

/// Durable PostgreSQL-backed SIEM cursor shipper.
pub struct SiemCursorShipper {
    conn_str: String,
    tls_mode: PostgresTlsMode,
}

impl SiemCursorShipper {
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(conn_str, PostgresTlsMode::DisableLoopbackOnly)
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("SIEM schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572113)")
            .map_err(|e| RuntimeError::State(format!("SIEM schema lock: {e}")))?;
        tx.batch_execute(SIEM_SCHEMA_SQL)
            .map_err(|e| RuntimeError::State(format!("SIEM schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("SIEM schema commit: {e}")))?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
        })
    }

    /// Read the durable `(last_acked_log_index, last_record_hash)` cursor for `(deployment, sink_id)`.
    pub fn read_cursor(
        &self,
        deployment: &Deployment,
        sink_id: &CanonicalName,
    ) -> Result<(u64, [u8; 64]), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(|e| RuntimeError::State(format!("read SIEM cursor tx: {e}")))?;
        let cursor = load_cursor_in_tx(&mut tx, &deployment.to_bytes(), sink_id.as_str())?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit read SIEM cursor: {e}")))?;
        Ok(cursor)
    }

    /// Ship all unacknowledged committed log records for `(deployment, sink)` in ordered batches of
    /// `batch_size` (`1..=512`), advancing `ee_siem_cursors` only after each batch's `2xx` ack.
    pub fn ship_until_caught_up(
        &self,
        deployment: &Deployment,
        sink: &SiemSinkConfig,
        batch_size: usize,
        now: u64,
    ) -> Result<SiemShipReport, RuntimeError> {
        let limit = batch_size.clamp(1, 512);
        let mut client = self.connect()?;
        let dep_bytes = deployment.to_bytes();
        let (initial_idx, initial_hash) =
            read_cursor_snapshot(&mut client, &dep_bytes, sink.sink_id().as_str())?;
        let mut cur_idx = initial_idx;
        let mut cur_hash = initial_hash;
        let mut records_shipped = 0u64;
        let mut batches_shipped = 0u64;
        loop {
            let Some(batch) = load_and_verify_next_batch(
                &mut client,
                deployment,
                &dep_bytes,
                sink.sink_id().as_str(),
                (cur_idx, cur_hash),
                limit,
            )?
            else {
                break;
            };
            deliver_batch_to_sink(sink, deployment, &batch)?;
            advance_cursor_cas(
                &mut client,
                &dep_bytes,
                sink.sink_id().as_str(),
                cur_idx,
                batch.to_index,
                &batch.final_hash,
                now,
            )?;
            records_shipped += batch.ndjson_lines.len() as u64;
            batches_shipped += 1;
            cur_idx = batch.to_index;
            cur_hash = batch.final_hash;
        }
        Ok(SiemShipReport::from_parts(SiemShipReportParts {
            sink_id: sink.sink_id().clone(),
            previous_acked_log_index: initial_idx,
            new_acked_log_index: cur_idx,
            records_shipped,
            batches_shipped,
            last_record_hash: cur_hash,
        }))
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

fn read_cursor_snapshot(
    client: &mut Client,
    dep_bytes: &[u8],
    sink_id: &str,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|e| RuntimeError::State(format!("SIEM snapshot tx: {e}")))?;
    let cur = load_cursor_in_tx(&mut tx, dep_bytes, sink_id)?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("SIEM snapshot commit: {e}")))?;
    Ok(cur)
}

fn load_cursor_in_tx(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    sink_id: &str,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let opt = tx
        .query_opt(
            "SELECT last_acked_log_index, last_record_hash \
             FROM ee_siem_cursors WHERE deployment_bytes = $1 AND sink_id = $2",
            &[&dep_bytes, &sink_id],
        )
        .map_err(|e| RuntimeError::State(format!("query ee_siem_cursors: {e}")))?;
    let Some(row) = opt else {
        return Ok((0, [0u8; 64]));
    };
    let idx = u64::try_from(row.get::<_, i64>(0))
        .map_err(|_| RuntimeError::State("negative last_acked_log_index".into()))?;
    let hash: [u8; 64] = row
        .get::<_, &[u8]>(1)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt 64-byte last_record_hash".into()))?;
    if idx == 0 && hash != [0u8; 64] {
        return Err(RuntimeError::State(
            "corrupt genesis cursor in ee_siem_cursors".into(),
        ));
    }
    Ok((idx, hash))
}

fn load_and_verify_next_batch(
    client: &mut Client,
    deployment: &Deployment,
    dep_bytes: &[u8],
    sink_id: &str,
    (expected_cur_idx, expected_cur_hash): (u64, [u8; 64]),
    limit: usize,
) -> Result<Option<VerifiedCursorBatch>, RuntimeError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|e| RuntimeError::State(format!("SIEM batch read tx: {e}")))?;
    let (db_idx, db_hash) = load_cursor_in_tx(&mut tx, dep_bytes, sink_id)?;
    if db_idx != expected_cur_idx || db_hash != expected_cur_hash {
        return Err(RuntimeError::Conflict(
            "concurrent SIEM cursor modification detected during shipping",
        ));
    }
    let signers = load_deployment_receipt_signers(&mut tx, dep_bytes)?;
    let rows = load_log_rows_after(&mut tx, dep_bytes, expected_cur_idx, limit)?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("commit SIEM batch snapshot: {e}")))?;
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(render_and_verify_cursor_batch(
        deployment,
        &signers,
        (expected_cur_idx, expected_cur_hash),
        &rows,
    )?))
}

fn load_deployment_receipt_signers(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
) -> Result<BTreeMap<[u8; 32], EncodedKey>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT trust_bytes FROM epochs WHERE deployment_bytes = $1 ORDER BY epoch ASC",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("load epochs for SIEM: {e}")))?;
    if rows.is_empty() {
        return Err(RuntimeError::State(
            "unprovisioned deployment for SIEM shipping".into(),
        ));
    }
    let mut signers = BTreeMap::new();
    for r in rows {
        let trust = TrustBundle::decode_exact(r.get(0))?;
        for entry in trust.entries {
            if entry.role == TrustRole::ReceiptSigner && entry.key.suite.is_base_suite() {
                signers.insert(key_id(&entry.key), entry.key);
            }
        }
    }
    Ok(signers)
}

fn load_log_rows_after(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    after_idx: u64,
    limit: usize,
) -> Result<Vec<RawLogRow>, RuntimeError> {
    let after_i64 =
        i64::try_from(after_idx).map_err(|_| RuntimeError::Conflict("log_index overflow"))?;
    let lim_i64 = i64::try_from(limit).unwrap_or(512);
    let rows = tx
        .query(
            "SELECT log_index, record_bytes, record_hash FROM log \
             WHERE deployment_bytes = $1 AND log_index > $2 \
             ORDER BY log_index ASC LIMIT $3",
            &[&dep_bytes, &after_i64, &lim_i64],
        )
        .map_err(|e| RuntimeError::State(format!("load log batch for SIEM: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let log_index = u64::try_from(r.get::<_, i64>(0))
            .map_err(|_| RuntimeError::State("negative log_index in log".into()))?;
        let record_hash: [u8; 64] = r
            .get::<_, &[u8]>(2)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt 64-byte record_hash in log".into()))?;
        out.push(RawLogRow {
            log_index,
            record_bytes: r.get(1),
            record_hash,
        });
    }
    Ok(out)
}

fn render_and_verify_cursor_batch(
    deployment: &Deployment,
    signers: &BTreeMap<[u8; 32], EncodedKey>,
    (prev_acked_idx, prev_acked_hash): (u64, [u8; 64]),
    rows: &[RawLogRow],
) -> Result<VerifiedCursorBatch, RuntimeError> {
    let mut expected_idx = prev_acked_idx
        .checked_add(1)
        .ok_or(RuntimeError::Conflict("log_index overflow"))?;
    let from_index = expected_idx;
    let mut expected_prev = prev_acked_hash;
    let mut lines = Vec::with_capacity(rows.len());
    let mut segments: Vec<(EncodedKey, String)> = Vec::new();
    for row in rows {
        if row.log_index != expected_idx {
            return Err(RuntimeError::State(format!(
                "SIEM log gap: expected log_index {expected_idx}, found {}",
                row.log_index
            )));
        }
        let signer = verify_row_linkage_and_hash(row, deployment, signers, &expected_prev)?;
        let line =
            render_committed_log_cursor_line(expected_idx, &row.record_bytes, &row.record_hash)?;
        append_signer_segment(&mut segments, signer, &line);
        lines.push(line);
        expected_prev = row.record_hash;
        expected_idx += 1;
    }
    for (signer_pub, seg_ndjson) in &segments {
        verify_event_stream_continuity(seg_ndjson, deployment, signer_pub).map_err(|e| {
            RuntimeError::State(format!("SIEM batch failed continuity self-check: {e}"))
        })?;
    }
    Ok(VerifiedCursorBatch {
        from_index,
        to_index: expected_idx - 1,
        final_hash: expected_prev,
        ndjson_lines: lines,
    })
}

fn verify_row_linkage_and_hash<'a>(
    row: &RawLogRow,
    deployment: &Deployment,
    signers: &'a BTreeMap<[u8; 32], EncodedKey>,
    expected_prev: &[u8; 64],
) -> Result<&'a EncodedKey, RuntimeError> {
    let (_, body, _) = ParsedRecord::peek_header(&row.record_bytes)?;
    let common = ParsedRecord::peek_common(&body)?;
    if &common.deployment != deployment || common.log_index != row.log_index {
        return Err(RuntimeError::State(
            "SIEM log record deployment or log_index mismatch".into(),
        ));
    }
    if &common.previous_record_hash != expected_prev {
        return Err(RuntimeError::State(format!(
            "SIEM log hash-chain break at log_index {}: previous_record_hash disagrees with cursor",
            row.log_index
        )));
    }
    let signer = signers
        .get(&common.signer_kid)
        .ok_or_else(|| RuntimeError::State("unknown ReceiptSigner kid in log".into()))?;
    let computed = digest_slot(signer.suite, DomainId::RecordDigest, &row.record_bytes);
    if computed.as_bytes() != &row.record_hash {
        return Err(RuntimeError::State(format!(
            "SIEM log record_hash mismatch at log_index {}",
            row.log_index
        )));
    }
    Ok(signer)
}

fn append_signer_segment(
    segments: &mut Vec<(EncodedKey, String)>,
    signer: &EncodedKey,
    line: &str,
) {
    if let Some((last_key, buf)) = segments.last_mut()
        && last_key == signer
    {
        buf.push_str(line);
        return;
    }
    segments.push((signer.clone(), line.to_owned()));
}

fn deliver_batch_to_sink(
    sink: &SiemSinkConfig,
    deployment: &Deployment,
    batch: &VerifiedCursorBatch,
) -> Result<(), RuntimeError> {
    let (content_type, body) = encode_wire_batch(sink.format(), &batch.ndjson_lines)?;
    let auth_line = match (sink.format(), sink.auth_token_str()) {
        (SiemWireFormat::SplunkHec, Some(tok)) => format!("Authorization: Splunk {tok}\r\n"),
        (SiemWireFormat::Ndjson, Some(tok)) => format!("Authorization: Bearer {tok}\r\n"),
        (_, None) => String::new(),
    };
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: localhost\r\n{auth_line}Content-Type: {content_type}\r\nContent-Length: {}\r\nX-Capgate-Sink-Id: {}\r\nX-Capgate-Audience: {}\r\nX-Capgate-Workspace: {}\r\nX-Capgate-From-Index: {}\r\nX-Capgate-To-Index: {}\r\nConnection: close\r\n\r\n",
        sink.request_path(),
        body.len(),
        sink.sink_id().as_str(),
        deployment.audience.as_str(),
        to_hex(deployment.workspace.as_bytes()),
        batch.from_index,
        batch.to_index,
    );
    send_and_verify_sink_2xx(sink, head.as_bytes(), &body)
}

fn encode_wire_batch(
    format: SiemWireFormat,
    lines: &[String],
) -> Result<(&'static str, Vec<u8>), RuntimeError> {
    match format {
        SiemWireFormat::Ndjson => {
            let mut out = String::new();
            for line in lines {
                out.push_str(line);
            }
            Ok(("application/x-ndjson", out.into_bytes()))
        }
        SiemWireFormat::SplunkHec => {
            let mut out = Vec::new();
            for line in lines {
                let parsed = parse_json_no_duplicate_keys(line.trim_end().as_bytes())?;
                let wrapped = serde_json::to_vec(&json!({ "event": parsed }))
                    .map_err(|_| RuntimeError::Conflict("serialize Splunk HEC frame"))?;
                out.extend_from_slice(&wrapped);
                out.push(b'\n');
            }
            Ok(("application/json", out))
        }
    }
}

fn send_and_verify_sink_2xx(
    sink: &SiemSinkConfig,
    head: &[u8],
    body: &[u8],
) -> Result<(), RuntimeError> {
    match sink.transport() {
        SiemSinkTransport::LoopbackHttp(addr) => {
            let mut tcp = TcpStream::connect_timeout(addr, sink.timeout())
                .map_err(|e| RuntimeError::Executor(format!("SIEM sink connect: {e}")))?;
            tcp.set_read_timeout(Some(sink.timeout())).ok();
            tcp.set_write_timeout(Some(sink.timeout())).ok();
            exchange_framed_http_2xx(&mut tcp, head, body)
        }
        SiemSinkTransport::VerifiedTls {
            addr,
            server_name,
            tls_config,
        } => {
            let tcp = TcpStream::connect_timeout(addr, sink.timeout())
                .map_err(|e| RuntimeError::Executor(format!("SIEM TLS sink connect: {e}")))?;
            tcp.set_read_timeout(Some(sink.timeout())).ok();
            tcp.set_write_timeout(Some(sink.timeout())).ok();
            let conn = ClientConnection::new(tls_config.clone(), server_name.clone())
                .map_err(|e| RuntimeError::Executor(format!("SIEM TLS handshake init: {e}")))?;
            let mut tls_stream = StreamOwned::new(conn, tcp);
            exchange_framed_http_2xx(&mut tls_stream, head, body)
        }
    }
}

fn exchange_framed_http_2xx(
    stream: &mut (impl Read + Write),
    head: &[u8],
    body: &[u8],
) -> Result<(), RuntimeError> {
    stream
        .write_all(head)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("SIEM sink write: {e}")))?;
    let mut head_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        if head_buf.len() >= 16 * 1024 {
            return Err(RuntimeError::Conflict("SIEM response headers too large"));
        }
        let n = stream
            .read(&mut byte)
            .map_err(|e| RuntimeError::Executor(format!("SIEM sink header read: {e}")))?;
        if n == 0 {
            return Err(RuntimeError::Executor(
                "SIEM sink closed before HTTP headers".into(),
            ));
        }
        head_buf.push(byte[0]);
    }
    let (code, body_len) = parse_siem_resp_headers(&head_buf[..head_buf.len() - 4])?;
    if body_len > MAX_SIEM_RESP_BYTES {
        return Err(RuntimeError::Conflict("SIEM sink response body too large"));
    }
    let mut resp_body = vec![0u8; body_len];
    stream
        .read_exact(&mut resp_body)
        .map_err(|e| RuntimeError::Executor(format!("SIEM sink body read: {e}")))?;
    if !(200..=299).contains(&code) {
        return Err(RuntimeError::Executor(format!(
            "SIEM sink rejected batch with HTTP {code}; cursor preserved"
        )));
    }
    Ok(())
}

fn parse_siem_resp_headers(raw_head: &[u8]) -> Result<(u16, usize), RuntimeError> {
    let head_str = core::str::from_utf8(raw_head)
        .map_err(|_| RuntimeError::Executor("non-UTF8 SIEM response headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let code = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RuntimeError::Executor("invalid SIEM HTTP status line".into()))?;
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_siem_resp_header(line, &mut content_len)?;
    }
    let len = content_len.ok_or(RuntimeError::Conflict(
        "SIEM response missing Content-Length",
    ))?;
    Ok((code, len))
}

fn apply_siem_resp_header(line: &str, content_len: &mut Option<usize>) -> Result<(), RuntimeError> {
    let Some((k, v)) = line.split_once(':') else {
        return Ok(());
    };
    if k.eq_ignore_ascii_case("transfer-encoding") {
        return Err(RuntimeError::Conflict(
            "Transfer-Encoding forbidden in SIEM response",
        ));
    }
    if !k.eq_ignore_ascii_case("content-length") {
        return Ok(());
    }
    if content_len.is_some() {
        return Err(RuntimeError::Conflict(
            "duplicate Content-Length in SIEM response",
        ));
    }
    *content_len = Some(
        v.trim()
            .parse::<usize>()
            .map_err(|_| RuntimeError::Conflict("invalid SIEM Content-Length"))?,
    );
    Ok(())
}

fn advance_cursor_cas(
    client: &mut Client,
    dep_bytes: &[u8],
    sink_id: &str,
    expected_prev_idx: u64,
    new_idx: u64,
    new_hash: &[u8; 64],
    now: u64,
) -> Result<(), RuntimeError> {
    let prev_i64 =
        i64::try_from(expected_prev_idx).map_err(|_| RuntimeError::Conflict("cursor overflow"))?;
    let new_i64 = i64::try_from(new_idx).map_err(|_| RuntimeError::Conflict("cursor overflow"))?;
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
    let updated = if expected_prev_idx == 0 {
        client
            .execute(
                "INSERT INTO ee_siem_cursors \
                 (deployment_bytes, sink_id, last_acked_log_index, last_record_hash, updated_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                &[
                    &dep_bytes,
                    &sink_id,
                    &new_i64,
                    &new_hash.as_slice(),
                    &now_i64,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("insert ee_siem_cursors: {e}")))?
    } else {
        client
            .execute(
                "UPDATE ee_siem_cursors \
                 SET last_acked_log_index = $3, last_record_hash = $4, updated_at = $5 \
                 WHERE deployment_bytes = $1 AND sink_id = $2 AND last_acked_log_index = $6",
                &[
                    &dep_bytes,
                    &sink_id,
                    &new_i64,
                    &new_hash.as_slice(),
                    &now_i64,
                    &prev_i64,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("update ee_siem_cursors: {e}")))?
    };
    if updated != 1 {
        return Err(RuntimeError::Conflict(
            "SIEM cursor CAS conflict during cursor advance",
        ));
    }
    Ok(())
}
