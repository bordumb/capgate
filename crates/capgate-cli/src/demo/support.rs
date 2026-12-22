//! Leaf directory guards, private file writers, and `DemoRefundBrokerAdapter` (`Spec 0024`).

use crate::CliResult;
use capgate_protocol::{
    MAX_QUOTA_SLOTS, MatchMode, ProtocolError, Reader, TypedToolCall, Writer, to_hex,
};
use capgate_runtime::{AdapterExecOutcome, ResourceAdapter, RuntimeError, random_object_id};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) const NAMESPACE_DEMO_REFUND_BROKER: u16 = 2;
pub(super) const SYNTHETIC_ENV_MARKER: &str = "DEMO_STRIPE_SECRET=sk_demo_never_disclose_9f8a7b";
const REFUND_CALL_MAGIC: &[u8; 5] = b"CGRF\x01";

pub(super) struct DemoDirGuard {
    path: PathBuf,
    cleanup_on_drop: bool,
}

impl DemoDirGuard {
    pub(super) fn prepare(keep_dir: Option<&Path>) -> CliResult<Self> {
        match keep_dir {
            Some(dir) => {
                prepare_keep_directory(dir)?;
                Ok(Self {
                    path: dir.to_path_buf(),
                    cleanup_on_drop: false,
                })
            }
            None => {
                let id = random_object_id()?;
                let path =
                    std::env::temp_dir().join(format!("capgate-demo-{}", to_hex(id.as_bytes())));
                create_private_dir(&path, 0o700)?;
                Ok(Self {
                    path,
                    cleanup_on_drop: true,
                })
            }
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DemoDirGuard {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            unlock_tree(&self.path);
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn prepare_keep_directory(dir: &Path) -> CliResult<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("--keep path must be a non-symlink directory".into());
            }
            if std::fs::read_dir(dir)?.next().is_some() {
                return Err(
                    "--keep directory already exists and is non-empty; refusing to overwrite existing files"
                        .into(),
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
                && !parent.exists()
            {
                std::fs::create_dir_all(parent)?;
            }
            create_private_dir(dir, 0o700)
        }
        Err(e) => Err(e.into()),
    }
}

pub(super) fn create_private_dir(path: &Path, mode: u32) -> CliResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(mode).create(path)?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::DirBuilder::new().create(path)?;
    }
    Ok(())
}

pub(super) fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> CliResult<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

pub(super) fn unlock_tree(root: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::symlink_metadata(root) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
        let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700));
        if let Ok(rd) = std::fs::read_dir(root) {
            for item in rd.flatten() {
                unlock_tree(&item.path());
            }
        }
    }
    #[cfg(not(unix))]
    let _ = root;
}

pub(super) fn encode_refund_payload(order_id: &str, amount_usd_cent: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(REFUND_CALL_MAGIC);
    w.write_u64(amount_usd_cent);
    w.write_blob(order_id.as_bytes());
    w.into_bytes()
}

pub(super) fn decode_refund_payload(raw: &[u8]) -> Result<(u64, String), ProtocolError> {
    let mut r = Reader::new(raw);
    if r.read_exact(5)? != REFUND_CALL_MAGIC {
        return Err(ProtocolError::InvalidMagic);
    }
    let amount = r.read_u64()?;
    if amount == 0 {
        return Err(ProtocolError::InvalidPolicy(
            "refund amount_usd_cent must be > 0",
        ));
    }
    let ord_raw = r.read_blob(64, "demo_refund.order_id")?;
    let ord = core::str::from_utf8(ord_raw)
        .map_err(|_| ProtocolError::InvalidPolicy("non-UTF-8 order_id"))?
        .to_owned();
    r.finish()?;
    Ok((amount, ord))
}

pub(super) fn derive_demo_refund_cost(
    call: &TypedToolCall,
) -> Result<[u64; MAX_QUOTA_SLOTS], ProtocolError> {
    if call.namespace_id() != NAMESPACE_DEMO_REFUND_BROKER {
        return Err(ProtocolError::InvalidPolicy(
            "unexpected namespace_id for DemoRefundBrokerAdapter",
        ));
    }
    let adapter = call
        .adapter_v2()
        .ok_or(ProtocolError::InvalidPolicy("missing AdapterCallV2"))?;
    if adapter.op_bit() != 0
        || call.resource().match_mode() != MatchMode::Exact
        || !call
            .resource()
            .path_str()
            .starts_with("payments/refunds/orders/")
    {
        return Err(ProtocolError::InvalidScope(
            "refund call must target Exact payments/refunds/orders/<id> with op_bit = 0",
        ));
    }
    let (amount_usd_cent, _) = decode_refund_payload(adapter.adapter_body())?;
    Ok([1, amount_usd_cent])
}

/// Secretless in-process demo refund broker (`namespace_id = 2`, `Spec 0024 §3.2.2`).
/// Its vaulted credential never enters caller grants, tool payloads, stdout, or audit logs.
pub(super) struct DemoRefundBrokerAdapter {
    vault_handle_active: bool,
    _vaulted_token: String,
}

impl DemoRefundBrokerAdapter {
    pub(super) fn new() -> Self {
        Self {
            vault_handle_active: true,
            _vaulted_token: "vault_internal_refund_broker_token_do_not_export".to_owned(),
        }
    }
}

impl ResourceAdapter for DemoRefundBrokerAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_DEMO_REFUND_BROKER
    }

    fn executor_id(&self) -> &str {
        "secretless-refund-broker"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        Ok(derive_demo_refund_cost(call)?)
    }

    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: capgate_protocol::ProfileId,
    ) -> AdapterExecOutcome {
        if !self.vault_handle_active {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "vault credential handle inactive",
            ));
        }
        let Some(adapter) = call.adapter_v2() else {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "missing AdapterCallV2",
            ));
        };
        let (amount, order_id) = match decode_refund_payload(adapter.adapter_body()) {
            Ok(v) => v,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Protocol(e)),
        };
        let receipt = format!("refund_settled order={order_id} amount_usd_cent={amount}\n");
        AdapterExecOutcome::Succeeded {
            output: receipt.into_bytes(),
            effect_digest: None,
        }
    }
}
