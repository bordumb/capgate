//! Subprocess `[program]` SDK connector execution & reconciliation engine (`Spec 0034 §4.2`).
//!
//! Spawns the connector program in an isolated child process with a cleared environment, exchanges
//! one bounded newline-delimited JSON request/reply (`capgate-connector-sdk/v1`) over stdin/stdout,
//! re-verifies the pinned program folder digest before every start, enforces strict timeouts, byte
//! ceilings, single-reply semantics, and multi-encoding credential scrubbing, and kills/reaps
//! misbehaving children without stalling concurrent callers.

use crate::call::{FieldValue, VerifiedConnectorCall};
use crate::error::{ConnectorError, MAX_REPLY_BYTES};
use crate::pin::{ProgramRuntimePolicy, hash_program_dir};
use crate::schema::ProgramSpec;
use crate::scrub::CredentialStore;
use capgate_protocol::to_hex;
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, RuntimeError};
use serde_json::{Map, Value, json};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Public wire protocol tag exchanged over stdin/stdout (`Spec 0034 §4.2`).
pub const SDK_PROTOCOL_V1: &str = "capgate-connector-sdk/v1";

/// Execute a `[program]` connector's `send` action in an isolated subprocess.
pub fn execute_program_call(
    prog: &ProgramSpec,
    call: &VerifiedConnectorCall,
    idempotency_key: &[u8; 32],
    creds: &CredentialStore,
    policy: &ProgramRuntimePolicy,
) -> AdapterExecOutcome {
    if let Err(e) = verify_pinned_program_dir(policy) {
        return AdapterExecOutcome::ConfirmedNoEffect(e.into());
    }
    let req_line = match build_sdk_request("send", prog, call, idempotency_key, creds, policy) {
        Ok(line) => line,
        Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
    };
    let raw_reply = match invoke_subprocess(prog, policy, &req_line) {
        Ok(bytes) => bytes,
        Err(e) => return AdapterExecOutcome::Uncertain(e.into()),
    };
    classify_send_reply(&raw_reply, creds)
}

/// Reconcile an uncertain `[program]` execution via `find` (never re-runs `send`).
pub fn reconcile_program_call(
    prog: &ProgramSpec,
    call: &VerifiedConnectorCall,
    idempotency_key: &[u8; 32],
    creds: &CredentialStore,
    policy: &ProgramRuntimePolicy,
) -> Result<AdapterReconcileOutcome, RuntimeError> {
    verify_pinned_program_dir(policy)?;
    let req_line = build_sdk_request("find", prog, call, idempotency_key, creds, policy)?;
    let raw_reply = match invoke_subprocess(prog, policy, &req_line) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(AdapterReconcileOutcome::StillUncertain),
    };
    Ok(classify_find_reply(&raw_reply, creds))
}

fn verify_pinned_program_dir(policy: &ProgramRuntimePolicy) -> Result<(), ConnectorError> {
    let Some(expected) = policy.expected_dir_sha512.as_deref() else {
        return Ok(());
    };
    let actual = to_hex(&hash_program_dir(&policy.program_dir)?);
    if actual != expected {
        return Err(ConnectorError::PinMismatch(format!(
            "program folder '{}' changed since 'connector add' (re-add to authorize)",
            policy.program_dir.display()
        )));
    }
    Ok(())
}

fn build_sdk_request(
    action: &str,
    prog: &ProgramSpec,
    call: &VerifiedConnectorCall,
    idempotency_key: &[u8; 32],
    creds: &CredentialStore,
    policy: &ProgramRuntimePolicy,
) -> Result<Vec<u8>, ConnectorError> {
    let declared: Vec<&str> = prog.credentials.iter().map(String::as_str).collect();
    let mut cred_map = Map::new();
    for cname in &prog.credentials {
        let sec = creds.get_declared(&declared, cname)?;
        cred_map.insert(cname.clone(), Value::String(sec.as_utf8()?.to_owned()));
    }
    let mut field_map = Map::new();
    for (k, v) in &call.fields {
        let jv = match v {
            FieldValue::WholeNumber(n) => json!(*n),
            FieldValue::Id(s) | FieldValue::Text(s) | FieldValue::Choice(s) => json!(s),
        };
        field_map.insert(k.clone(), jv);
    }
    let mut root = json!({
        "protocol": SDK_PROTOCOL_V1,
        "action": action,
        "connector": call.connector_name,
        "operation": call.operation_name,
        "resource": call.resource_path,
        "key": to_hex(idempotency_key),
        "fields": field_map,
        "credentials": cred_map,
        "timeout_ms": prog.timeout_ms,
    });
    if let Some(tt) = &policy.test_transport {
        root["test_transport"] = json!({
            "origin": tt.origin,
            "ca_pem": tt.ca_pem,
        });
    }
    let mut bytes = serde_json::to_vec(&root)
        .map_err(|e| ConnectorError::ProgramFault(format!("encode SDK request: {e}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn resolve_executable(cmd: &str, search_paths: &[PathBuf]) -> Result<PathBuf, ConnectorError> {
    let p = Path::new(cmd);
    if p.is_absolute() || cmd.contains('/') {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(ConnectorError::ProgramFault(format!(
            "program executable '{cmd}' not found"
        )));
    }
    for dir in search_paths {
        let cand = dir.join(cmd);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(ConnectorError::ProgramFault(format!(
        "program executable '{cmd}' not found in trusted search paths"
    )))
}

fn invoke_subprocess(
    prog: &ProgramSpec,
    policy: &ProgramRuntimePolicy,
    req_line: &[u8],
) -> Result<Vec<u8>, ConnectorError> {
    let exe = resolve_executable(&prog.run[0], &policy.search_paths)?;
    let mut child = Command::new(&exe)
        .args(&prog.run[1..])
        .current_dir(&policy.program_dir)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ConnectorError::ProgramFault(format!("spawn '{}': {e}", exe.display())))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(req_line);
        let _ = stdin.flush();
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ConnectorError::ProgramFault("missing child stdout pipe".into()))?;
    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut drain = stderr.take(4096);
            let mut sink = Vec::new();
            let _ = drain.read_to_end(&mut sink);
        });
    }
    collect_bounded_stdout(child, stdout, Duration::from_millis(prog.timeout_ms))
}

fn collect_bounded_stdout(
    mut child: Child,
    stdout: std::process::ChildStdout,
    timeout: Duration,
) -> Result<Vec<u8>, ConnectorError> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = read_bounded_pipe(stdout, MAX_REPLY_BYTES);
        let _ = tx.send(res);
    });
    let deadline = Instant::now() + timeout;
    let rem = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_millis(1));
    let out = match rx.recv_timeout(rem) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            kill_and_reap(&mut child);
            return Err(e);
        }
        Err(_) => {
            kill_and_reap(&mut child);
            return Err(ConnectorError::Timeout(
                "connector program timed out".into(),
            ));
        }
    };
    wait_exit_bounded(&mut child, deadline)?;
    Ok(out)
}

fn read_bounded_pipe(mut reader: impl Read, max_bytes: usize) -> Result<Vec<u8>, ConnectorError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| ConnectorError::ProgramFault(format!("read child stdout: {e}")))?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(ConnectorError::ProgramFault(format!(
                "connector program stdout exceeded {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn wait_exit_bounded(child: &mut Child, deadline: Instant) -> Result<(), ConnectorError> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(ConnectorError::ProgramFault(format!(
                    "connector program exited with {status}"
                )));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_and_reap(child);
                    return Err(ConnectorError::Timeout(
                        "connector program hung after writing reply".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                kill_and_reap(child);
                return Err(ConnectorError::ProgramFault(format!("wait child: {e}")));
            }
        }
    }
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn parse_single_json_line(raw: &[u8]) -> Result<Value, ConnectorError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| ConnectorError::ProgramFault("connector output is not valid UTF-8".into()))?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 {
        return Err(ConnectorError::ProgramFault(format!(
            "connector program must emit exactly one JSON line (got {})",
            lines.len()
        )));
    }
    serde_json::from_str(lines[0])
        .map_err(|e| ConnectorError::ProgramFault(format!("malformed connector JSON reply: {e}")))
}

fn classify_send_reply(raw: &[u8], creds: &CredentialStore) -> AdapterExecOutcome {
    if let Err(leak) = creds.check_no_leak(raw) {
        return AdapterExecOutcome::Uncertain(leak.into());
    }
    let val = match parse_single_json_line(raw) {
        Ok(v) => v,
        Err(e) => return AdapterExecOutcome::Uncertain(e.into()),
    };
    let status = val.get("status").and_then(Value::as_str).unwrap_or("");
    match status {
        "succeeded" => {
            let data = val.get("data").cloned().unwrap_or_else(|| json!({}));
            let bytes = serde_json::to_vec(&data).unwrap_or_else(|_| b"{}".to_vec());
            if let Err(leak) = creds.check_no_leak(&bytes) {
                return AdapterExecOutcome::Uncertain(leak.into());
            }
            AdapterExecOutcome::Succeeded {
                output: bytes,
                effect_digest: None,
            }
        }
        "no_effect" => {
            let reason = val
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("connector reported no effect");
            AdapterExecOutcome::ConfirmedNoEffect(
                ConnectorError::ProgramFault(reason.to_owned()).into(),
            )
        }
        "uncertain" => {
            let reason = val
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("connector reported uncertain");
            AdapterExecOutcome::Uncertain(ConnectorError::ProgramFault(reason.to_owned()).into())
        }
        _ => AdapterExecOutcome::Uncertain(
            ConnectorError::ProgramFault(format!("unexpected SDK send status '{status}'")).into(),
        ),
    }
}

fn classify_find_reply(raw: &[u8], creds: &CredentialStore) -> AdapterReconcileOutcome {
    if creds.check_no_leak(raw).is_err() {
        return AdapterReconcileOutcome::StillUncertain;
    }
    let Ok(val) = parse_single_json_line(raw) else {
        return AdapterReconcileOutcome::StillUncertain;
    };
    match val.get("status").and_then(Value::as_str).unwrap_or("") {
        "succeeded" => {
            let data = val.get("data").cloned().unwrap_or_else(|| json!({}));
            let bytes = serde_json::to_vec(&data).unwrap_or_else(|_| b"{}".to_vec());
            if creds.check_no_leak(&bytes).is_err() {
                return AdapterReconcileOutcome::StillUncertain;
            }
            AdapterReconcileOutcome::Succeeded {
                output: Some(bytes),
                effect_digest: None,
            }
        }
        "conflict" => AdapterReconcileOutcome::ProviderConflict,
        _ => AdapterReconcileOutcome::StillUncertain,
    }
}
