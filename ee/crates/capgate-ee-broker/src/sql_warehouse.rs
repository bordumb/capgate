//! Parameterized row-metered SQL warehouse `ResourceAdapter` (`namespace_id = 3`, `Spec 0016`,
//! `Spec 0019`, `EE Spec 0001 §4.3`). Enforces bounded row budgets at the SQL query boundary and
//! transactional idempotency-key reconciliation with zero raw SQL passthrough.

use capgate_crypto::{AdapterCostVerifier, compute_effect_digest};
use capgate_protocol::{
    CanonicalName, ProfileId, ProtocolError, Reader, ResourceScope, TypedToolCall, Writer,
};
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError};
use postgres::Client;
use serde_json::{Map, Value};
use sha2::{Digest, Sha512};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const NAMESPACE_SQL_WAREHOUSE: u16 = 3;
const EESQ_MAGIC: &[u8; 4] = b"EESQ";
const EESQ_VERSION: u16 = 1;
const MAX_ROW_BUDGET: u64 = 5_000;
const MAX_COLUMNS: usize = 16;

const WAREHOUSE_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_warehouse_rows (
    table_path TEXT NOT NULL,
    row_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (table_path, row_key)
);

CREATE TABLE IF NOT EXISTS ee_warehouse_idempotency (
    idempotency_key BYTEA PRIMARY KEY,
    call_sha512 BYTEA NOT NULL,
    output_bytes BYTEA NOT NULL,
    effect_digest BYTEA NOT NULL
);
"#;

/// Validated SQL column identifier (`[a-z0-9_]+`) preventing identifier injection by construction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SqlColumn(CanonicalName);

impl SqlColumn {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let name = CanonicalName::parse(raw)?;
        if !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(ProtocolError::InvalidName);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Typed, parameterized warehouse operation carried in `AdapterCallV2.adapter_body()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlWarehouseRequest {
    SelectBounded {
        columns: Vec<SqlColumn>,
        filter_key_prefix: Option<String>,
        max_rows: u64,
    },
    UpsertRow {
        row_key: String,
        fields: Vec<(SqlColumn, String)>,
        metered_units: u64,
    },
}

impl SqlWarehouseRequest {
    pub fn metered_units(&self) -> u64 {
        match self {
            Self::SelectBounded { max_rows, .. } => *max_rows,
            Self::UpsertRow { metered_units, .. } => *metered_units,
        }
    }

    pub fn expected_op_bit(&self) -> u8 {
        match self {
            Self::SelectBounded { .. } => 0,
            Self::UpsertRow { .. } => 1,
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::SelectBounded {
                columns,
                filter_key_prefix,
                max_rows,
            } => {
                if columns.is_empty() || columns.len() > MAX_COLUMNS {
                    return Err(ProtocolError::LengthOutOfBounds {
                        field: "sql.columns",
                        len: columns.len(),
                    });
                }
                if *max_rows == 0 || *max_rows > MAX_ROW_BUDGET {
                    return Err(ProtocolError::InvalidPolicy("sql.max_rows out of bounds"));
                }
                if let Some(p) = filter_key_prefix
                    && (p.is_empty() || p.len() > 128 || has_ascii_control(p))
                {
                    return Err(ProtocolError::InvalidName);
                }
                Ok(())
            }
            Self::UpsertRow {
                row_key,
                fields,
                metered_units,
            } => {
                if row_key.is_empty() || row_key.len() > 128 || has_ascii_control(row_key) {
                    return Err(ProtocolError::InvalidName);
                }
                if fields.is_empty() || fields.len() > MAX_COLUMNS {
                    return Err(ProtocolError::LengthOutOfBounds {
                        field: "sql.fields",
                        len: fields.len(),
                    });
                }
                if *metered_units == 0 || *metered_units > MAX_ROW_BUDGET {
                    return Err(ProtocolError::InvalidPolicy(
                        "sql.metered_units out of bounds",
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let mut w = Writer::new();
        w.write_bytes(EESQ_MAGIC);
        w.write_u16(EESQ_VERSION);
        match self {
            Self::SelectBounded {
                columns,
                filter_key_prefix,
                max_rows,
            } => {
                w.write_u8(0);
                w.write_u64(*max_rows);
                w.write_u8(columns.len() as u8);
                for c in columns {
                    w.write_blob(c.as_str().as_bytes());
                }
                match filter_key_prefix {
                    Some(p) => {
                        w.write_bool(true);
                        w.write_blob(p.as_bytes());
                    }
                    None => w.write_bool(false),
                }
            }
            Self::UpsertRow {
                row_key,
                fields,
                metered_units,
            } => {
                w.write_u8(1);
                w.write_u64(*metered_units);
                w.write_blob(row_key.as_bytes());
                w.write_u8(fields.len() as u8);
                for (col, val) in fields {
                    w.write_blob(col.as_str().as_bytes());
                    w.write_blob(val.as_bytes());
                }
            }
        }
        Ok(w.into_bytes())
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != EESQ_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        if r.read_u16()? != EESQ_VERSION {
            return Err(ProtocolError::UnsupportedVersion(0));
        }
        let kind = r.read_u8()?;
        let req = match kind {
            0 => decode_select_req(&mut r)?,
            1 => decode_upsert_req(&mut r)?,
            other => {
                return Err(ProtocolError::InvalidEnum {
                    field: "sql.kind",
                    value: other,
                });
            }
        };
        r.finish()?;
        req.validate()?;
        Ok(req)
    }
}

fn decode_select_req(r: &mut Reader<'_>) -> Result<SqlWarehouseRequest, ProtocolError> {
    let max_rows = r.read_u64()?;
    let col_cnt = r.read_u8()? as usize;
    if col_cnt == 0 || col_cnt > MAX_COLUMNS {
        return Err(ProtocolError::LengthOutOfBounds {
            field: "sql.columns",
            len: col_cnt,
        });
    }
    let mut columns = Vec::with_capacity(col_cnt);
    for _ in 0..col_cnt {
        let raw_col = core::str::from_utf8(r.read_blob(64, "sql.col")?)
            .map_err(|_| ProtocolError::InvalidName)?;
        columns.push(SqlColumn::parse(raw_col)?);
    }
    let filter_key_prefix = if r.read_bool()? {
        Some(
            core::str::from_utf8(r.read_blob(128, "sql.prefix")?)
                .map_err(|_| ProtocolError::InvalidName)?
                .to_owned(),
        )
    } else {
        None
    };
    Ok(SqlWarehouseRequest::SelectBounded {
        columns,
        filter_key_prefix,
        max_rows,
    })
}

fn decode_upsert_req(r: &mut Reader<'_>) -> Result<SqlWarehouseRequest, ProtocolError> {
    let metered_units = r.read_u64()?;
    let row_key = core::str::from_utf8(r.read_blob(128, "sql.row_key")?)
        .map_err(|_| ProtocolError::InvalidName)?
        .to_owned();
    let f_cnt = r.read_u8()? as usize;
    if f_cnt == 0 || f_cnt > MAX_COLUMNS {
        return Err(ProtocolError::LengthOutOfBounds {
            field: "sql.fields",
            len: f_cnt,
        });
    }
    let mut fields = Vec::with_capacity(f_cnt);
    for _ in 0..f_cnt {
        let col_str = core::str::from_utf8(r.read_blob(64, "sql.field_col")?)
            .map_err(|_| ProtocolError::InvalidName)?;
        let val_str = core::str::from_utf8(r.read_blob(4096, "sql.field_val")?)
            .map_err(|_| ProtocolError::InvalidName)?
            .to_owned();
        fields.push((SqlColumn::parse(col_str)?, val_str));
    }
    Ok(SqlWarehouseRequest::UpsertRow {
        row_key,
        fields,
        metered_units,
    })
}

/// Production row-metered SQL warehouse `ResourceAdapter` (`namespace_id = 3`).
pub struct RowMeteredSqlAdapter {
    conn_str: String,
    tls_mode: capgate_ee_postgres::PostgresTlsMode,
    drop_after_commit_once: AtomicBool,
}

impl RowMeteredSqlAdapter {
    /// Initialize warehouse DDL tables safely under a transaction-scoped advisory lock and return
    /// an adapter handle connected to `conn_str`.
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(
            conn_str,
            capgate_ee_postgres::PostgresTlsMode::DisableLoopbackOnly,
        )
    }

    /// Initialize warehouse DDL tables under an explicit [`capgate_ee_postgres::PostgresTlsMode`].
    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: capgate_ee_postgres::PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        let mut client = capgate_ee_postgres::connect_postgres_checked(conn_str, &tls_mode)
            .map_err(|e| RuntimeError::Executor(format!("warehouse connect: {e}")))?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::Executor(format!("warehouse schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572109)")
            .map_err(|e| RuntimeError::Executor(format!("warehouse schema lock: {e}")))?;
        tx.batch_execute(WAREHOUSE_SCHEMA_SQL)
            .map_err(|e| RuntimeError::Executor(format!("warehouse schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::Executor(format!("warehouse schema commit: {e}")))?;
        Ok(Self::connect_with_tls(conn_str, tls_mode))
    }

    /// Construct a stateless adapter handle pointing at an already-initialized warehouse database.
    pub fn connect(conn_str: &str) -> Self {
        Self::connect_with_tls(
            conn_str,
            capgate_ee_postgres::PostgresTlsMode::DisableLoopbackOnly,
        )
    }

    /// Construct a stateless adapter handle with an explicit [`capgate_ee_postgres::PostgresTlsMode`].
    pub fn connect_with_tls(
        conn_str: &str,
        tls_mode: capgate_ee_postgres::PostgresTlsMode,
    ) -> Self {
        Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            drop_after_commit_once: AtomicBool::new(false),
        }
    }

    /// Inject a one-shot simulated network drop AFTER the warehouse mutation commits, proving
    /// `ExecOutcome::Unknown` locks quota until `Gateway::reconcile_attempt` resolves it!
    pub fn inject_post_commit_drop_once(&self) {
        self.drop_after_commit_once.store(true, Ordering::SeqCst);
    }

    /// Pure offline cost verifier callback for `ReceiptBundle::verify_with_cost_verifiers`.
    pub fn cost_verifier() -> AdapterCostVerifier {
        Arc::new(|call| {
            let req = parse_sql_call(call).map_err(|e| e.to_string())?;
            Ok([1, req.metered_units()])
        })
    }
}

impl ResourceAdapter for RowMeteredSqlAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_SQL_WAREHOUSE
    }

    fn executor_id(&self) -> &str {
        "ee-sql-warehouse"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let req = parse_sql_call(call)?;
        Ok([1, req.metered_units()])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let req = match parse_sql_call(call) {
            Ok(r) => r,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let mut client =
            match capgate_ee_postgres::connect_postgres_checked(&self.conn_str, &self.tls_mode) {
                Ok(c) => c,
                Err(e) => {
                    return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(format!(
                        "warehouse connect failed before query: {e}"
                    )));
                }
            };
        match req {
            SqlWarehouseRequest::SelectBounded {
                columns,
                filter_key_prefix,
                max_rows,
            } => execute_bounded_select(
                &mut client,
                call.resource(),
                &columns,
                filter_key_prefix.as_deref(),
                max_rows,
            ),
            SqlWarehouseRequest::UpsertRow {
                row_key, fields, ..
            } => {
                let call_sha: [u8; 64] = Sha512::digest(call.to_bytes()).into();
                let res = execute_idempotent_upsert(
                    &mut client,
                    idempotency_key,
                    &call_sha,
                    call.resource(),
                    call.expected_pre_state(),
                    (&row_key, &fields),
                    profile,
                );
                if matches!(res, AdapterExecOutcome::Succeeded { .. })
                    && self.drop_after_commit_once.swap(false, Ordering::SeqCst)
                {
                    return AdapterExecOutcome::Uncertain(RuntimeError::Executor(
                        "simulated reply drop after warehouse commit".into(),
                    ));
                }
                res
            }
        }
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let req = parse_sql_call(call)?;
        if matches!(req, SqlWarehouseRequest::SelectBounded { .. }) {
            // Bounded reads leave no idempotency row; keep row quota locked when uncertain (`Spec 0000 §3`).
            return Ok(AdapterReconcileOutcome::StillUncertain);
        }
        let Ok(mut client) =
            capgate_ee_postgres::connect_postgres_checked(&self.conn_str, &self.tls_mode)
        else {
            return Ok(AdapterReconcileOutcome::StillUncertain);
        };
        let idk_slice = idempotency_key.as_slice();
        let Ok(opt) = client.query_opt(
            "SELECT call_sha512, output_bytes, effect_digest \
             FROM ee_warehouse_idempotency WHERE idempotency_key = $1",
            &[&idk_slice],
        ) else {
            return Ok(AdapterReconcileOutcome::StillUncertain);
        };
        let Some(row) = opt else {
            return Ok(AdapterReconcileOutcome::ConfirmedNoEffect);
        };
        let stored_sha: &[u8] = row.get(0);
        let expected_sha: [u8; 64] = Sha512::digest(call.to_bytes()).into();
        if stored_sha != expected_sha.as_slice() {
            return Ok(AdapterReconcileOutcome::ProviderConflict);
        }
        let out_bytes: &[u8] = row.get(1);
        let eff_raw: &[u8] = row.get(2);
        let eff_arr: [u8; 64] = eff_raw
            .try_into()
            .map_err(|_| RuntimeError::Executor("corrupt warehouse effect_digest".into()))?;
        Ok(AdapterReconcileOutcome::Succeeded {
            output: Some(out_bytes.to_vec()),
            effect_digest: Some(eff_arr),
        })
    }
}

fn parse_sql_call(call: &TypedToolCall) -> Result<SqlWarehouseRequest, RuntimeError> {
    let ad = call
        .adapter_v2()
        .ok_or_else(|| RuntimeError::Executor("expected AdapterCallV2 for SQL warehouse".into()))?;
    if ad.namespace_id() != NAMESPACE_SQL_WAREHOUSE {
        return Err(RuntimeError::Executor(
            "wrong namespace_id for SQL warehouse".into(),
        ));
    }
    let req = SqlWarehouseRequest::decode_exact(ad.adapter_body())?;
    if ad.op_bit() != req.expected_op_bit() {
        return Err(RuntimeError::Executor(
            "SQL warehouse op_bit disagrees with payload kind".into(),
        ));
    }
    if matches!(req, SqlWarehouseRequest::SelectBounded { .. })
        && call.expected_pre_state().is_some()
    {
        return Err(RuntimeError::Executor(
            "SelectBounded forbids expected_pre_state".into(),
        ));
    }
    Ok(req)
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn execute_bounded_select(
    client: &mut Client,
    table: &ResourceScope,
    columns: &[SqlColumn],
    prefix: Option<&str>,
    max_rows: u64,
) -> AdapterExecOutcome {
    let limit_i64 = max_rows as i64;
    let tpath = table.path_str();
    let query_res = match prefix {
        Some(lit_prefix) => client.query(
            "SELECT row_key, payload_json FROM ee_warehouse_rows \
             WHERE table_path = $1 AND starts_with(row_key, $2) ORDER BY row_key ASC LIMIT $3",
            &[&tpath, &lit_prefix, &limit_i64],
        ),
        None => client.query(
            "SELECT row_key, payload_json FROM ee_warehouse_rows \
             WHERE table_path = $1 ORDER BY row_key ASC LIMIT $2",
            &[&tpath, &limit_i64],
        ),
    };
    let rows = match query_res {
        Ok(r) => r,
        Err(e) => {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(format!(
                "select query failed: {e}"
            )));
        }
    };
    let mut out = String::new();
    for row in rows {
        let key: &str = row.get(0);
        let raw_json: &str = row.get(1);
        let parsed: Map<String, Value> = serde_json::from_str(raw_json).unwrap_or_default();
        let mut projected = Map::new();
        projected.insert("_key".to_owned(), Value::String(key.to_owned()));
        for col in columns {
            if let Some(v) = parsed.get(col.as_str()) {
                projected.insert(col.as_str().to_owned(), v.clone());
            }
        }
        out.push_str(&Value::Object(projected).to_string());
        out.push('\n');
    }
    AdapterExecOutcome::Succeeded {
        output: out.into_bytes(),
        effect_digest: None,
    }
}

fn execute_idempotent_upsert(
    client: &mut Client,
    idempotency_key: &[u8; 32],
    call_sha: &[u8; 64],
    table: &ResourceScope,
    expected_pre_state: Option<&[u8; 64]>,
    mutation: (&str, &[(SqlColumn, String)]),
    profile: ProfileId,
) -> AdapterExecOutcome {
    let Ok(mut tx) = client.transaction() else {
        return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
            "failed to open warehouse transaction".into(),
        ));
    };
    let idk_slice = idempotency_key.as_slice();
    if let Ok(Some(existing)) = tx.query_opt(
        "SELECT call_sha512, output_bytes, effect_digest \
         FROM ee_warehouse_idempotency WHERE idempotency_key = $1",
        &[&idk_slice],
    ) {
        return replay_existing_idempotent_row(&existing, call_sha);
    }
    if let Some(conflict) = check_upsert_pre_state(
        &mut tx,
        table.path_str(),
        mutation.0,
        expected_pre_state,
        profile,
    ) {
        return conflict;
    }
    let payload_json = encode_upsert_json(mutation.1);
    let eff = compute_effect_digest(profile, payload_json.as_bytes()).into_bytes();
    let mut out_bytes = serde_json::json!({ "upserted": mutation.0 })
        .to_string()
        .into_bytes();
    out_bytes.push(b'\n');
    if let Err(e) = persist_warehouse_upsert(
        &mut tx,
        (table.path_str(), mutation.0, &payload_json),
        (idk_slice, call_sha.as_slice(), &out_bytes, eff.as_slice()),
    ) {
        return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(format!(
            "warehouse upsert rolled back: {e}"
        )));
    }
    match tx.commit() {
        Ok(()) => AdapterExecOutcome::Succeeded {
            output: out_bytes,
            effect_digest: Some(eff),
        },
        Err(e) => AdapterExecOutcome::Uncertain(RuntimeError::Executor(format!(
            "warehouse commit uncertain: {e}"
        ))),
    }
}

fn encode_upsert_json(fields: &[(SqlColumn, String)]) -> String {
    let mut obj = Map::new();
    for (col, val) in fields {
        obj.insert(col.as_str().to_owned(), Value::String(val.clone()));
    }
    Value::Object(obj).to_string()
}

fn persist_warehouse_upsert(
    tx: &mut postgres::Transaction<'_>,
    row: (&str, &str, &str),
    idem: (&[u8], &[u8], &[u8], &[u8]),
) -> Result<(), postgres::Error> {
    tx.execute(
        "INSERT INTO ee_warehouse_rows (table_path, row_key, payload_json) VALUES ($1, $2, $3) \
         ON CONFLICT (table_path, row_key) DO UPDATE SET payload_json = EXCLUDED.payload_json",
        &[&row.0, &row.1, &row.2],
    )?;
    tx.execute(
        "INSERT INTO ee_warehouse_idempotency \
         (idempotency_key, call_sha512, output_bytes, effect_digest) \
         VALUES ($1, $2, $3, $4)",
        &[&idem.0, &idem.1, &idem.2, &idem.3],
    )?;
    Ok(())
}

fn replay_existing_idempotent_row(
    existing: &postgres::Row,
    call_sha: &[u8; 64],
) -> AdapterExecOutcome {
    let stored_sha: &[u8] = existing.get(0);
    if stored_sha != call_sha.as_slice() {
        return AdapterExecOutcome::Uncertain(RuntimeError::Executor(
            "warehouse idempotency key payload conflict".into(),
        ));
    }
    let out: Vec<u8> = existing.get(1);
    let eff_raw: &[u8] = existing.get(2);
    let eff: Option<[u8; 64]> = eff_raw.try_into().ok();
    AdapterExecOutcome::Succeeded {
        output: out,
        effect_digest: eff,
    }
}

fn check_upsert_pre_state(
    tx: &mut postgres::Transaction<'_>,
    table_path: &str,
    row_key: &str,
    expected_pre_state: Option<&[u8; 64]>,
    profile: ProfileId,
) -> Option<AdapterExecOutcome> {
    let exp = expected_pre_state?;
    let cur = match tx.query_opt(
        "SELECT payload_json FROM ee_warehouse_rows \
         WHERE table_path = $1 AND row_key = $2 FOR UPDATE",
        &[&table_path, &row_key],
    ) {
        Ok(opt) => opt,
        Err(e) => {
            return Some(AdapterExecOutcome::ConfirmedNoEffect(
                RuntimeError::Executor(format!("pre-state read failed: {e}")),
            ));
        }
    };
    let observed = match cur {
        None => [0u8; 64],
        Some(row) => {
            let txt: &str = row.get(0);
            compute_effect_digest(profile, txt.as_bytes()).into_bytes()
        }
    };
    if &observed != exp {
        return Some(AdapterExecOutcome::PreconditionFailed {
            observed_effect_digest: Some(observed),
        });
    }
    None
}
