//! Production integer-minor-unit treasury credit connector (`namespace_id = 7`, `EE Spec 0004 §3.2.3`).
//!
//! Enforces canonical `ledgers/<ledger>/<currency_code>/<account>/<invoice_id>` `ResourcePath`
//! addressing, strictly positive `u64` integer minor units (`floats` impossible), byte-for-byte
//! equality between payload `currency_code` and the resource path's `<currency_code>` segment (so
//! cross-currency confusion is unrepresentable), outbound vault-secret leak scanning on `memo`,
//! atomic invoice `expected_pre_state` CAS, and crash-safe `Idempotency-Key` single-settlement
//! reconciliation on `-32006` / `ExecOutcome::Unknown` timeouts.

use crate::http_broker::{execute_loopback_json_post, reconcile_loopback_by_idempotency};
use crate::vault::SecretlessVault;
use capgate_crypto::AdapterCostVerifier;
use capgate_protocol::{
    CanonicalName, MatchMode, ProfileId, ProtocolError, Reader, ScopeKind, TypedToolCall, Writer,
};
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

pub const NAMESPACE_TREASURY_CREDIT: u16 = 7;
pub const TREASURY_ISSUE_CREDIT_OP_BIT: u8 = 0;
const EETR_MAGIC: &[u8; 4] = b"EETR";
const EETR_VERSION: u16 = 1;
const MAX_MEMO_BYTES: usize = 256;

/// Canonical wire payload carried inside `AdapterCallV2.adapter_body()` for `NAMESPACE_TREASURY_CREDIT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreasuryCreditCall {
    amount_minor_units: u64,
    currency_code: CanonicalName,
    memo: String,
}

impl TreasuryCreditCall {
    pub fn new(
        amount_minor_units: u64,
        currency_code: CanonicalName,
        memo: impl Into<String>,
    ) -> Result<Self, ProtocolError> {
        if amount_minor_units == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "treasury credit amount_minor_units must be > 0",
            ));
        }
        let code_str = currency_code.as_str();
        if code_str.len() < 3
            || code_str.len() > 16
            || !code_str
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(ProtocolError::InvalidPolicy(
                "treasury currency_code must be 3..=16 lowercase ASCII [a-z0-9_] bytes",
            ));
        }
        let memo_str = memo.into();
        if memo_str.len() > MAX_MEMO_BYTES || memo_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ProtocolError::InvalidPolicy(
                "treasury credit memo must be <= 256 printable UTF-8 bytes without control characters",
            ));
        }
        Ok(Self {
            amount_minor_units,
            currency_code,
            memo: memo_str,
        })
    }

    pub fn amount_minor_units(&self) -> u64 {
        self.amount_minor_units
    }
    pub fn currency_code(&self) -> &CanonicalName {
        &self.currency_code
    }
    pub fn memo(&self) -> &str {
        &self.memo
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(EETR_MAGIC);
        w.write_u16(EETR_VERSION);
        w.write_u64(self.amount_minor_units);
        w.write_blob(self.currency_code.as_str().as_bytes());
        w.write_blob(self.memo.as_bytes());
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != EETR_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        let ver = r.read_u16()?;
        if ver != EETR_VERSION {
            return Err(ProtocolError::UnsupportedVersion(ver));
        }
        let amount = r.read_u64()?;
        let currency = CanonicalName::from_bytes(r.read_blob(16, "eetr.currency_code")?)?;
        let memo_raw = r.read_blob(MAX_MEMO_BYTES, "eetr.memo")?;
        let memo = core::str::from_utf8(memo_raw)
            .map_err(|_| ProtocolError::InvalidPolicy("non-UTF8 eetr.memo"))?
            .to_owned();
        r.finish()?;
        Self::new(amount, currency, memo)
    }
}

/// Production `ResourceAdapter` mediating bounded integer-minor-unit treasury credits.
pub struct TreasuryCreditAdapter {
    vault: Arc<SecretlessVault>,
    timeout: Duration,
}

impl TreasuryCreditAdapter {
    pub fn new(vault: Arc<SecretlessVault>, timeout: Duration) -> Self {
        Self { vault, timeout }
    }

    /// Pure, vendor-independent cost schedule callback for offline `ReceiptBundle::verify_with_cost_verifiers`.
    pub fn cost_verifier() -> AdapterCostVerifier {
        Arc::new(|call| {
            let parsed = parse_treasury_credit_call(call).map_err(|e| e.to_string())?;
            Ok([1, parsed.amount_minor_units()])
        })
    }
}

impl ResourceAdapter for TreasuryCreditAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_TREASURY_CREDIT
    }

    fn executor_id(&self) -> &str {
        "ee-treasury-credit"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let parsed = parse_treasury_credit_call(call)?;
        Ok([1, parsed.amount_minor_units()])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let parsed = match parse_treasury_credit_call(call) {
            Ok(p) => p,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        if self.vault.contains_any_secret_encoding(parsed.memo()) {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "outbound treasury credit memo contains encoded vault secret",
            ));
        }
        let body = match serde_json::to_vec(&json!({
            "amount_minor_units": parsed.amount_minor_units(),
            "currency_code": parsed.currency_code().as_str(),
            "memo": parsed.memo(),
        })) {
            Ok(b) => b,
            Err(_) => {
                return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                    "failed to serialize treasury credit body".into(),
                ));
            }
        };
        execute_loopback_json_post(
            &self.vault,
            NAMESPACE_TREASURY_CREDIT,
            idempotency_key,
            call,
            &body,
            (self.timeout, profile),
        )
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let _ = parse_treasury_credit_call(call)?;
        reconcile_loopback_by_idempotency(
            &self.vault,
            NAMESPACE_TREASURY_CREDIT,
            idempotency_key,
            call,
            true,
            (self.timeout, profile),
        )
    }
}

fn parse_treasury_credit_call(call: &TypedToolCall) -> Result<TreasuryCreditCall, RuntimeError> {
    let ad = call.adapter_v2().ok_or_else(|| {
        RuntimeError::Executor("expected AdapterCallV2 for treasury credit".into())
    })?;
    if ad.namespace_id() != NAMESPACE_TREASURY_CREDIT {
        return Err(RuntimeError::Executor(
            "wrong namespace_id for treasury credit".into(),
        ));
    }
    if ad.op_bit() != TREASURY_ISSUE_CREDIT_OP_BIT {
        return Err(RuntimeError::Executor(
            "unsupported op_bit for treasury credit (only op_bit = 0 issue_credit exists)".into(),
        ));
    }
    if call.expected_pre_state().is_none() {
        return Err(RuntimeError::Executor(
            "treasury credit requires invoice expected_pre_state CAS".into(),
        ));
    }
    let path_currency = extract_and_validate_ledger_currency(
        call.resource().kind(),
        call.resource().match_mode(),
        call.resource().path_str(),
    )?;
    let parsed = TreasuryCreditCall::decode_exact(ad.adapter_body())?;
    if parsed.currency_code().as_str() != path_currency {
        return Err(RuntimeError::Executor(
            "treasury payload currency_code disagrees with ledgers/<ledger>/<currency_code>/... path".into(),
        ));
    }
    Ok(parsed)
}

fn extract_and_validate_ledger_currency(
    kind: ScopeKind,
    mode: MatchMode,
    path: &str,
) -> Result<&str, RuntimeError> {
    if kind != ScopeKind::ResourcePath || mode != MatchMode::Exact {
        return Err(RuntimeError::Executor(
            "treasury credit requires Exact ResourcePath target".into(),
        ));
    }
    let segs: Vec<&str> = path.split('/').collect();
    if segs.len() != 5 || segs[0] != "ledgers" {
        return Err(RuntimeError::Executor(
            "treasury credit path must match ledgers/<ledger>/<currency_code>/<account>/<invoice_id>".into(),
        ));
    }
    for seg in &segs[1..] {
        let _ = CanonicalName::parse(seg)?;
    }
    Ok(segs[2])
}
