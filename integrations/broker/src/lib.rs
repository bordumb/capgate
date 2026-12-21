//! Cooperative, versioned reference broker. Never accepts v1 grants or signs v1 records.
pub mod adapters;
mod authority;
mod journal;
mod ledger;
mod names;
mod revocation;
mod state;

pub use authority::*;
use capgate_crypto::{KeyPair, key_id, raw_sha512, verify_broker_record};
use capgate_protocol::{CanonicalName, EncodedKey, to_hex};
pub use journal::*;
pub use ledger::*;
pub use revocation::{Revocation, RevocationReceipt, RevokeOrder};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
pub use state::{Decision, ReviewStatus, Status, Vote};
use std::collections::{BTreeMap, BTreeSet};

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    Invalid,
    Clock,
    NotYetValid,
    Expired,
    Scope,
    Identity,
    Revoked,
    Evidence,
    Conflict,
    Storage,
    Busy,
    ApprovalRequired,
    ApprovalConsumed,
    ApprovalInvalid,
    RateLimited,
    Sequence,
    UnitMismatch,
    PerCallLimitExceeded,
    QuotaExceeded,
    Unavailable,
    Unresolved,
    MissingAnchor,
    WrongAnchor,
    NotFound,
    Interrupted,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
fn require(ok: bool, error: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn name(raw: &str) -> Result<()> {
    CanonicalName::parse(raw)
        .map(|_| ())
        .map_err(|_| Error::Invalid)
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Invalid)
}
fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let decoded: T = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    require(encode(&decoded)? == bytes, Error::Invalid)?;
    Ok(decoded)
}
fn digest(value: &impl Serialize) -> Result<String> {
    Ok(to_hex(&raw_sha512(&encode(value)?)))
}
const ACTION: &[u8] = b"capgate/lab/broker/1/action";
const REQUEST: &[u8] = b"capgate/lab/broker/1/request";
const DECISION: &[u8] = b"capgate/lab/broker/1/decision";
const ISSUE: &[u8] = b"capgate/lab/broker/1/supplement";
const RECEIPT: &[u8] = b"capgate/lab/broker/1/receipt";

fn sign(k: &KeyPair, domain: &[u8], body: &impl Serialize) -> Result<Vec<u8>> {
    k.sign_broker_record(domain, &encode(body)?)
        .map_err(|_| Error::Identity)
}
fn check(k: &EncodedKey, domain: &[u8], body: &impl Serialize, sig: &[u8]) -> Result<()> {
    verify_broker_record(k, domain, &encode(body)?, sig).map_err(|_| Error::Identity)
}
pub mod pilot;

/// Resolve directory aliases such as /var on macOS, keeping the final
/// component untouched for O_NOFOLLOW and SQLITE_OPEN_NOFOLLOW.
fn private_db(path: &std::path::Path) -> Result<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let parent = std::fs::canonicalize(parent).map_err(|_| Error::Storage)?;
    let meta = parent.metadata().map_err(|_| Error::Storage)?;
    require(meta.is_dir() && meta.mode() & 0o077 == 0, Error::Storage)?;
    let name = path.file_name().ok_or(Error::Storage)?;
    require(
        !name.as_encoded_bytes().starts_with(b".pilot-"),
        Error::Storage,
    )?;
    Ok(parent.join(name))
}
