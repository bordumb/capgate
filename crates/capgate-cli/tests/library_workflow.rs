//! An external Rust consumer of the public APIs and the CLI.
#[path = "library_workflow/offline.rs"]
mod offline;
use capgate_crypto::{KeyPair, ValidatedEpoch, random_object_id};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, Deployment, EnforcementMode, ExecOutcome,
    MatchMode, ObjectId, ProfileId, ReadSlice, ReasonCode, RequestKind, ResourceScope,
    SCHEMA_VERSION, SCHEMA_VERSION_V2, SuiteId, ToolCallRecord, TypedToolCall, Writer,
    decode_read_slice_output, encode_read_slice_output, to_hex,
};
use capgate_runtime::{
    Artifact, ExportPaths, GatewayConfig, McpSession, ProvisionFiles, StateStore, write_artifact,
};
use capgate_sdk::{
    GrantParams, Provisioning, ReceiptBundle, VerificationRequirements, attenuate_grant,
    load_secret_key, mint_root_grant, save_keypair_exclusive, sign_action_submission,
    sign_revoke_submission, sign_typed_action,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

// A concurrent fork can retain another test's flock until exec closes
// CLOEXEC descriptors. Keep the fork/exec window out of provision and
// close/reopen sequences. CLI processes still execute concurrently.
static FORK_BOUNDARY: std::sync::RwLock<()> = std::sync::RwLock::new(());

fn launch_cli(cmd: &mut std::process::Command) -> std::process::Output {
    use std::process::Stdio;
    let child = {
        let _fork = FORK_BOUNDARY.write().unwrap_or_else(|err| err.into_inner());
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    child.wait_with_output().unwrap()
}

fn reopening() -> std::sync::RwLockReadGuard<'static, ()> {
    FORK_BOUNDARY.read().unwrap_or_else(|err| err.into_inner())
}

struct Fixture {
    dir: PathBuf,
    workspace: PathBuf,
    state: PathBuf,
    gateway: PathBuf,
    epoch: ValidatedEpoch,
    issuer: KeyPair,
    leaf: KeyPair,
    chain: Vec<u8>,
    now: u64,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new() -> Self {
        Self::scoped(MatchMode::Exact, "src/data", 1)
    }

    fn scoped(mode: MatchMode, path: &str, mask: u64) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "capgate-api-{}",
            to_hex(random_object_id().unwrap().as_bytes())
        ));
        let workspace = dir.join("workspace");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(workspace.join("src/data"), "hello").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let deployment = Deployment {
            audience: CanonicalName::parse("consumer").unwrap(),
            workspace: ObjectId::from_bytes([0x41; 16]).unwrap(),
        };
        let key = || KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let (root, gw, issuer, leaf) = (key(), key(), key(), key());
        for (name, k) in [("root", &root), ("gateway", &gw), ("leaf", &leaf)] {
            save_keypair_exclusive(&dir.join(name), &dir.join(format!("{name}.pub")), k).unwrap();
        }
        let epoch = Provisioning {
            deployment: deployment.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 86400,
            skew: 30,
            root: root.public_key(),
            gateway: gw.public_key(),
            valid_from: now - 600,
            valid_until: now + 86400,
        }
        .build()
        .unwrap();
        let state = dir.join("state.db");
        let gateway = dir.join("gateway");
        let _provision = reopening();
        ProvisionFiles {
            policy: Some(&dir.join("policy")),
            trust: Some(&dir.join("trust")),
            ..Default::default()
        }
        .provision(&state, &workspace, &epoch, now - 600, now + 86400)
        .unwrap();
        // Pin the original provisioning inputs independently of the gateway's export.
        let mut history = Writer::new();
        history.write_blob(epoch.policy_bytes());
        history.write_blob(epoch.trust_bytes());
        fs::write(dir.join("history"), history.into_bytes()).unwrap();
        fs::write(
            dir.join("windows"),
            format!(
                "1 {} {} {}\n",
                to_hex(epoch.policy_digest().as_bytes()),
                now - 600,
                now + 86400
            ),
        )
        .unwrap();
        let grant = GrantParams {
            scope: ResourceScope::parse_fs_cli(MatchMode::PrefixSubtree, "src").unwrap(),
            mask,
            can_delegate: true,
            not_before: now - 60,
            exp: now + 600,
        };
        let parent =
            mint_root_grant(&root, &issuer.public_key(), deployment, grant.clone()).unwrap();
        let chain = attenuate_grant(
            &issuer,
            &parent,
            &leaf.public_key(),
            GrantParams {
                scope: ResourceScope::parse_fs_cli(mode, path).unwrap(),
                can_delegate: false,
                ..grant
            },
        )
        .unwrap();
        write_artifact(&dir.join("chain"), Artifact::Grant(&chain), &[]).unwrap();
        Self {
            dir,
            workspace,
            state,
            gateway,
            epoch,
            issuer,
            leaf,
            chain,
            now,
        }
    }

    fn config(&self) -> GatewayConfig<'_> {
        GatewayConfig {
            state: &self.state,
            workspace: &self.workspace,
            gateway_key: &self.gateway,
            deployment: self.epoch.policy().deployment.clone(),
            exports: None,
        }
    }

    fn action(&self, seq: u64, path: &str) -> Vec<u8> {
        let call = ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs_cli(MatchMode::Exact, path).unwrap(),
            content: Vec::new(),
        };
        sign_action_submission(
            &self.chain,
            &self.leaf,
            self.epoch.policy(),
            seq,
            self.now,
            call,
        )
        .unwrap()
    }

    fn revoke(&self) -> Vec<u8> {
        sign_revoke_submission(&self.chain, 1, &self.issuer, self.epoch.policy(), self.now).unwrap()
    }
}

#[test]
fn public_workflow_and_independent_replay() {
    let f = Fixture::new();
    let reopen = reopening();
    let mut config = f.config();
    let jsonl = f.dir.join("audit");
    let sidecar = f.dir.join("sidecar");
    let anchor = f.dir.join("anchor");
    config.exports = Some(ExportPaths {
        jsonl: &jsonl,
        sidecar: &sidecar,
    });
    let submit = |kind, bytes: Vec<u8>| {
        let input = f.dir.join("request");
        write_artifact(&input, Artifact::Submission(&bytes), &[]).unwrap();
        let report = config
            .submit_file(kind, &input, load_secret_key, |_| {})
            .unwrap();
        report.checkpoint.unwrap();
        assert!(report.export.unwrap().is_some());
        report.receipt
    };
    let allowed = submit(RequestKind::Action, f.action(1, "src/data"));
    assert_eq!(allowed.decision.decision, DecisionKind::Allow);
    assert_eq!(allowed.outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(allowed.output.unwrap(), b"hello");
    let denied = submit(RequestKind::Action, f.action(2, "src/other"));
    assert_eq!(denied.decision.reason, ReasonCode::ResourceDenied);
    assert_eq!(denied.outcome, None);
    assert_eq!(
        submit(RequestKind::Revoke, f.revoke()).decision.decision,
        DecisionKind::RevokedAck
    );
    assert_eq!(
        submit(RequestKind::Action, f.action(2, "src/data"))
            .decision
            .reason,
        ReasonCode::Revoked
    );

    let cp = config.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);
    assert_eq!(
        fs::read_to_string(&anchor).unwrap(),
        format!("{} {}\n", cp.index, to_hex(&cp.hash))
    );
    let history = f.dir.join("history");
    let windows = f.dir.join("windows");
    let mut bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &history,
        effective_intervals: &windows,
        anchor: Some(&anchor),
    };
    let requirements = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let report = bundle.verify(&config.deployment, requirements).unwrap();
    assert!(report.anchored);
    assert_eq!(report.head_hash, cp.hash);
    assert_eq!(
        (
            report.allowed_count,
            report.denied_count,
            report.revoked_count,
            report.succeeded_count
        ),
        (1, 2, 1, 1)
    );
    bundle.anchor = None;
    assert!(bundle.verify(&config.deployment, requirements).is_err());
    bundle.anchor = Some(&anchor);
    let absent = f.dir.join("absent");
    bundle.trusted_history = &absent;
    let err = bundle.verify(&config.deployment, requirements).unwrap_err();
    use std::error::Error as _;
    assert!(matches!(
        &err,
        capgate_sdk::SdkError::EvidenceSource {
            label: "history.bin",
            ..
        }
    ));
    assert_eq!(
        err.source()
            .unwrap()
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    bundle.trusted_history = &history;
    bundle.effective_intervals = &absent;
    assert!(bundle.verify(&config.deployment, requirements).is_err());
    bundle.effective_intervals = &windows;
    // A valid sidecar from a different deployment authority is not an independent pin.
    let other = Fixture::new();
    let other_history = other.dir.join("history");
    bundle.trusted_history = &other_history;
    let err = bundle.verify(&config.deployment, requirements).unwrap_err();
    assert!(matches!(
        err,
        capgate_sdk::SdkError::HistoryMismatch { epoch: 1 }
    ));
    bundle.trusted_history = &history;
    let audit = fs::read(&jsonl).unwrap();
    fs::write(&jsonl, &audit[..audit.len() - 1]).unwrap();
    assert!(bundle.verify(&config.deployment, requirements).is_err());
    fs::write(&jsonl, audit).unwrap();
    fs::write(&sidecar, [1, 0, 0]).unwrap();
    assert!(bundle.verify(&config.deployment, requirements).is_err());
}

#[test]
fn failed_export_retains_the_committed_action_and_outcome() {
    let f = Fixture::new();
    let _reopen = reopening();
    let mut config = f.config();
    let jsonl = f.dir.join("audit");
    let sidecar = f.dir.join("sidecar");
    config.exports = Some(ExportPaths {
        jsonl: &jsonl,
        sidecar: &sidecar,
    });
    let input = f.dir.join("signed");
    let bytes = f.action(1, "src/data");
    write_artifact(&input, Artifact::Submission(&bytes), &[]).unwrap();
    let mut observed = None;
    let report = config
        .submit_file(RequestKind::Action, &input, load_secret_key, |receipt| {
            observed = Some(receipt.auth_receipt_id);
            // Invalidate a destination after preflight and commit, before publication.
            fs::create_dir(&sidecar).unwrap();
        })
        .unwrap();
    assert_eq!(observed, Some(report.receipt.auth_receipt_id));
    assert_eq!(report.receipt.decision.decision, DecisionKind::Allow);
    assert_eq!(report.receipt.outcome, Some(ExecOutcome::Succeeded));
    report.checkpoint.unwrap();
    assert!(report.export.is_err());
}

#[test]
fn invalid_exports_cannot_trigger_recovery() {
    let f = Fixture::new();
    let _reopen = reopening();
    let mut config = f.config();
    let bytes = f.action(1, "src/data");
    {
        let mut gw = config.open(load_secret_key).unwrap();
        assert_eq!(
            gw.authorize_action_tx(&bytes).unwrap().1.decision,
            DecisionKind::Allow
        );
        // Simulate interruption between authorization and claiming the attempt.
    }
    let bad = f.dir.join("invalid");
    write_artifact(&bad, Artifact::Submission(b"unrelated data"), &[]).unwrap();
    let jsonl = f.dir.join("audit");
    config.exports = Some(ExportPaths {
        jsonl: &jsonl,
        sidecar: &bad,
    });
    assert!(config.open(load_secret_key).is_err());
    {
        let store = StateStore::open_existing(&f.state, &config.deployment).unwrap();
        assert!(store.has_incomplete_attempts().unwrap());
        assert_eq!(store.load_log_records().unwrap().len(), 1);
    }
    assert_eq!(fs::read(&bad).unwrap(), b"unrelated data");
    config.exports = None;
    let mut gw = config.open(load_secret_key).unwrap();
    assert!(!gw.store().has_incomplete_attempts().unwrap());
    assert_eq!(gw.store().load_log_records().unwrap().len(), 2);
    gw.finalize_checkpoint_or_halt().unwrap();
    assert!(gw.submit_action(&bytes).unwrap().replayed);
}

#[test]
fn mcp_session_uses_caller_signing_and_resumes_the_stream() {
    let f = Fixture::new();
    let _reopen = reopening();
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/data"}}}"#,
        "\n",
    );
    for _ in 0..2 {
        let session = McpSession::local(
            &f.config(),
            &f.dir.join("chain"),
            &f.dir.join("leaf"),
            None,
            load_secret_key,
        )
        .unwrap();
        let mut output = Vec::new();
        session
            .run(input.as_bytes(), &mut output, sign_typed_action)
            .unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("-32002"));
        assert!(lines[2].contains("hello"), "{output}");
    }
}

#[test]
fn same_signed_requests_match_cli_on_equivalent_state() {
    use std::process::Command;
    let f = Fixture::new();
    let run = |command: &str, args: &[&str]| {
        launch_cli(
            Command::new(env!("CARGO_BIN_EXE_capgate"))
                .current_dir(&f.dir)
                .args([
                    command,
                    "--audience",
                    "consumer",
                    "--workspace",
                    &"41".repeat(16),
                    "--state",
                    "cli.db",
                    "--workspace-dir",
                    "workspace",
                ])
                .args(args),
        )
    };
    let provision = run(
        "provision",
        &[
            "--profile",
            "ed25519",
            "--mode",
            "cooperative",
            "--epoch",
            "1",
            "--root-pub",
            "root.pub",
            "--gateway-pub",
            "gateway.pub",
            "--valid-from",
            &(f.now - 600).to_string(),
            "--valid-until",
            &(f.now + 86400).to_string(),
            "--out-policy",
            "cli.policy",
            "--out-trust",
            "cli.trust",
        ],
    );
    assert!(provision.status.success(), "{:?}", provision.stderr);
    for name in ["policy", "trust"] {
        assert_eq!(
            fs::read(f.dir.join(name)).unwrap(),
            fs::read(f.dir.join(format!("cli.{name}"))).unwrap()
        );
    }
    let config = f.config();
    let input = f.dir.join("signed");
    for (kind, bytes) in [
        (RequestKind::Action, f.action(1, "src/data")),
        (RequestKind::Action, f.action(2, "src/other")),
        (RequestKind::Revoke, f.revoke()),
        (RequestKind::Action, f.action(2, "src/data")),
    ] {
        write_artifact(&input, Artifact::Submission(&bytes), &[]).unwrap();
        let report = {
            let _reopen = reopening();
            config
                .submit_file(kind, &input, load_secret_key, |_| {})
                .unwrap()
        };
        report.checkpoint.unwrap();
        report.export.unwrap();
        let receipt = report.receipt;
        let (cmd, flag) = match kind {
            RequestKind::Action => ("submit", "--submission"),
            RequestKind::Revoke => ("submit-revoke", "--revocation"),
        };
        let cli = run(cmd, &["--gateway-key", "gateway", flag, "signed"]);
        assert_eq!(
            cli.status.success(),
            receipt.decision.decision != DecisionKind::Deny
        );
        let stdout = String::from_utf8(cli.stdout).unwrap();
        let (line, id) = stdout.trim_end().split_once(" receipt_id=").unwrap();
        let mut expected = format!(
            "decision={:?} reason={:?} replayed={}",
            receipt.decision.decision, receipt.decision.reason, receipt.replayed
        );
        if kind == RequestKind::Action {
            expected.push_str(&format!(" outcome={:?}", receipt.outcome));
        }
        assert_eq!(line, expected);
        assert_eq!(capgate_protocol::parse_lower_hex(id).unwrap().len(), 16);
    }
}

#[test]
fn schema_v2_range_reads_enforce_schema_match_and_verify_offline() {
    let dir = std::env::temp_dir().join(format!(
        "capgate-v2-{}",
        to_hex(random_object_id().unwrap().as_bytes())
    ));
    let workspace = dir.join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::write(workspace.join("src/data"), b"0123456789abcdef").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deployment = Deployment {
        audience: CanonicalName::parse("consumer").unwrap(),
        workspace: ObjectId::from_bytes([0x42; 16]).unwrap(),
    };
    let key = || KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let (root, gw, leaf) = (key(), key(), key());
    for (name, k) in [("root", &root), ("gateway", &gw), ("leaf", &leaf)] {
        save_keypair_exclusive(&dir.join(name), &dir.join(format!("{name}.pub")), k).unwrap();
    }
    let epoch = Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86400,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 600,
        valid_until: now + 86400,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let state = dir.join("state.db");
    let gateway_key = dir.join("gateway");
    let reopen = reopening();
    ProvisionFiles {
        policy: Some(&dir.join("policy")),
        trust: Some(&dir.join("trust")),
        ..Default::default()
    }
    .provision(&state, &workspace, &epoch, now - 600, now + 86400)
    .unwrap();
    let mut history = Writer::new();
    history.write_blob(epoch.policy_bytes());
    history.write_blob(epoch.trust_bytes());
    let history_path = dir.join("history");
    let windows_path = dir.join("windows");
    fs::write(&history_path, history.into_bytes()).unwrap();
    fs::write(
        &windows_path,
        format!(
            "1 {} {} {}\n",
            to_hex(epoch.policy_digest().as_bytes()),
            now - 600,
            now + 86400
        ),
    )
    .unwrap();
    let scope = ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap();
    let chain_bytes = mint_root_grant(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantParams {
            scope,
            mask: 1,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 900,
        },
    )
    .unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_bytes).unwrap();
    let jsonl = dir.join("audit");
    let sidecar = dir.join("sidecar");
    let anchor = dir.join("anchor");
    let config = GatewayConfig {
        state: &state,
        workspace: &workspace,
        gateway_key: &gateway_key,
        deployment: deployment.clone(),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };

    // A schema-1 call signed against the schema-2 policy digest must be rejected before commit.
    let wrong_schema_call =
        TypedToolCall::new_with_schema(SCHEMA_VERSION, CallOperation::ReadFile, scope, None)
            .unwrap();
    let wrong_sub =
        sign_typed_action(&chain, &leaf, epoch.policy(), 1, now, wrong_schema_call).unwrap();
    {
        let mut gw_inst = config.open(load_secret_key).unwrap();
        assert!(gw_inst.submit_action(&wrong_sub).is_err());
    }

    let submit_slice = |seq: u64, slice: ReadSlice| {
        let call = TypedToolCall::new_read_slice(scope, slice).unwrap();
        let sub = sign_typed_action(&chain, &leaf, epoch.policy(), seq, now, call).unwrap();
        let input = dir.join("req");
        write_artifact(&input, Artifact::Submission(&sub), &[]).unwrap();
        let report = config
            .submit_file(RequestKind::Action, &input, load_secret_key, |_| {})
            .unwrap();
        report.checkpoint.unwrap();
        assert!(report.export.unwrap().is_some());
        report.receipt
    };

    // Zero-byte stat probe, mid-file slice, and past-EOF clamped slice.
    let stat_slice = ReadSlice::new(0, 0).unwrap();
    let stat_res = submit_slice(1, stat_slice);
    assert_eq!(stat_res.decision.decision, DecisionKind::Allow);
    let stat_out = stat_res.output.unwrap();
    assert_eq!(
        decode_read_slice_output(&stat_out, stat_slice, 16 << 20).unwrap(),
        (16, &[][..])
    );

    let mid_slice = ReadSlice::new(4, 6).unwrap();
    let mid_res = submit_slice(2, mid_slice);
    let mid_out = mid_res.output.unwrap();
    assert_eq!(
        decode_read_slice_output(&mid_out, mid_slice, 16 << 20).unwrap(),
        (16, &b"456789"[..])
    );

    let tail_slice = ReadSlice::new(12, 32).unwrap();
    let tail_res = submit_slice(3, tail_slice);
    let tail_out = tail_res.output.unwrap();
    assert_eq!(
        decode_read_slice_output(&tail_out, tail_slice, 16 << 20).unwrap(),
        (16, &b"cdef"[..])
    );

    let _cp = config.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);

    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &history_path,
        effective_intervals: &windows_path,
        anchor: Some(&anchor),
    };
    let requirements = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let report = bundle.verify(&deployment, requirements).unwrap();
    assert_eq!(report.succeeded_count, 3);

    let mut supplied = std::collections::BTreeMap::new();
    supplied.insert(stat_res.auth_receipt_id, stat_out);
    supplied.insert(mid_res.auth_receipt_id, mid_out);
    supplied.insert(tail_res.auth_receipt_id, tail_out);
    assert!(
        bundle
            .investigate(&deployment, requirements, supplied.clone())
            .is_ok()
    );

    // Tampered slice payload length must fail independent replay even before digest check.
    supplied.insert(
        mid_res.auth_receipt_id,
        encode_read_slice_output(16, b"45678"),
    );
    assert!(
        bundle
            .investigate(&deployment, requirements, supplied)
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn action_stream_preserves_sequence_across_denials_and_advances_on_allows() {
    let f = Fixture::new();
    let reopen = reopening();
    let config = GatewayConfig {
        deployment: f.epoch.policy().deployment.clone(),
        state: &f.state,
        gateway_key: &f.dir.join("gateway"),
        workspace: &f.workspace,
        exports: None,
    };
    let mut gw = config.open(load_secret_key).unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&f.chain).unwrap();
    let mut stream = capgate_sdk::ActionStream::new(chain, &f.leaf, 1).unwrap();
    assert_eq!(stream.next_seq(), Some(1));

    // 1. Allowed read at seq=1 advances next_seq -> 2.
    let ok_call = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
        None,
    )
    .unwrap();
    let sub1 = stream
        .sign_next(f.epoch.policy(), f.now, ok_call.clone())
        .unwrap();
    let res1 = gw.submit_action(&sub1).unwrap();
    assert_eq!(res1.decision.decision, DecisionKind::Allow);
    stream.observe_decision(&res1.decision);
    assert_eq!(stream.next_seq(), Some(2));

    // 2. Denied read at seq=2 keeps next_seq == 2.
    let bad_call = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/other").unwrap(),
        None,
    )
    .unwrap();
    let sub2_deny = stream.sign_next(f.epoch.policy(), f.now, bad_call).unwrap();
    let res2_deny = gw.submit_action(&sub2_deny).unwrap();
    assert_eq!(res2_deny.decision.decision, DecisionKind::Deny);
    assert_eq!(res2_deny.decision.reason, ReasonCode::ResourceDenied);
    stream.observe_decision(&res2_deny.decision);
    assert_eq!(stream.next_seq(), Some(2));

    // 3. Subsequent allowed read automatically reuses seq=2 with a fresh action_id and succeeds!
    let sub2_allow = stream.sign_next(f.epoch.policy(), f.now, ok_call).unwrap();
    let res2_allow = gw.submit_action(&sub2_allow).unwrap();
    assert_eq!(res2_allow.decision.decision, DecisionKind::Allow);
    stream.observe_decision(&res2_allow.decision);
    assert_eq!(stream.next_seq(), Some(3));
    drop(reopen);
}

#[test]
fn capability_keyring_prefers_narrowest_chain_and_rejects_ties() {
    let f = Fixture::new();
    let deployment = f.epoch.policy().deployment.clone();
    let root = load_secret_key(&f.dir.join("root")).unwrap();
    let mk_grant = |mode, path, mask| {
        let raw = mint_root_grant(
            &root,
            &f.leaf.public_key(),
            deployment.clone(),
            GrantParams {
                scope: ResourceScope::parse_fs_cli(mode, path).unwrap(),
                mask,
                can_delegate: false,
                not_before: f.now - 30,
                exp: f.now + 300,
            },
        )
        .unwrap();
        capgate_protocol::DelegationChain::decode_exact(&raw).unwrap()
    };

    let c_broad = mk_grant(MatchMode::PrefixSubtree, "src", 1);
    let c_exact = mk_grant(MatchMode::Exact, "src/data", 5);
    let kr = capgate_sdk::CapabilityKeyring::new(
        &f.leaf,
        vec![(c_broad.clone(), 1), (c_exact, 1)],
        vec![ResourceScope::parse_fs(MatchMode::Exact, "src/secret.env").unwrap()],
    )
    .unwrap();

    // Exact match wins over prefix match for `src/data`.
    let call_exact = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
        None,
    )
    .unwrap();
    let (idx, _) = kr
        .sign_call(f.epoch.policy(), f.now, call_exact.clone())
        .unwrap();
    assert_eq!(idx, 1);

    // Excluded path inside `src/*` fails closed before signing.
    let call_excluded = TypedToolCall::new(
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/secret.env").unwrap(),
        None,
    )
    .unwrap();
    assert!(
        kr.sign_call(f.epoch.policy(), f.now, call_excluded)
            .is_err()
    );

    // Equal-specificity chains fail closed as ambiguous per Spec 0008 §4.
    let c_dup_scope = mk_grant(MatchMode::PrefixSubtree, "src", 1);
    let tied_kr = capgate_sdk::CapabilityKeyring::new(
        &f.leaf,
        vec![(c_broad, 1), (c_dup_scope, 1)],
        Vec::new(),
    )
    .unwrap();
    assert!(
        tied_kr
            .sign_call(f.epoch.policy(), f.now, call_exact)
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn sdk_caller_client_and_audit_submission_metadata_work_without_cli_subprocesses() {
    let f = Fixture::scoped(MatchMode::Exact, "src/data", 5);
    let sock_dir = PathBuf::from(format!(
        "/tmp/cg-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&sock_dir)
            .unwrap();
    }
    let sock = sock_dir.join("s.sock");
    let jsonl = f.dir.join("sdk-audit.jsonl");
    let sidecar = f.dir.join("sdk-sidecar.bin");
    let anchor = f.dir.join("sdk-anchor.txt");

    let mut gw = {
        let _guard = reopening();
        let cfg = GatewayConfig {
            deployment: f.epoch.policy().deployment.clone(),
            state: &f.state,
            gateway_key: &f.dir.join("gateway"),
            workspace: &f.workspace,
            exports: None,
        };
        cfg.open(load_secret_key).unwrap()
    };
    let server = capgate_runtime::GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
    let srv_thread = std::thread::spawn(move || {
        let count = server.serve(&mut gw, Some(3)).unwrap();
        drop(server);
        drop(gw);
        count
    });

    let gw_pub = capgate_sdk::load_public_key(&f.dir.join("gateway.pub")).unwrap();
    let mut client = capgate_sdk::CallerClient::connect(&sock, &gw_pub, &f.leaf).unwrap();
    let start_seq = client.next_seq(&f.chain).unwrap();
    assert_eq!(start_seq, 1);

    let chain = capgate_protocol::DelegationChain::decode_exact(&f.chain).unwrap();
    let mut stream = capgate_sdk::ActionStream::new(chain, &f.leaf, start_seq).unwrap();
    let payload_str = "pure-rust-sdk-write-v1";
    let write_call = TypedToolCall::new(
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
        Some(payload_str.into()),
    )
    .unwrap();
    let signed_sub = stream
        .sign_next(client.policy(), f.now, write_call)
        .unwrap();
    let res = client.submit_action(&signed_sub).unwrap();
    assert_eq!(res.decision.decision, DecisionKind::Allow);
    assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
    stream.observe_decision(&res.decision);
    assert_eq!(stream.next_seq(), Some(2));

    let rev_bytes = sign_revoke_submission(&f.chain, 1, &f.issuer, client.policy(), f.now).unwrap();
    let mut issuer_client = capgate_sdk::CallerClient::connect(&sock, &gw_pub, &f.issuer).unwrap();
    let rev_res = issuer_client.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);
    assert_eq!(srv_thread.join().unwrap(), 3);

    let reopen = reopening();
    let cfg = GatewayConfig {
        deployment: f.epoch.policy().deployment.clone(),
        state: &f.state,
        gateway_key: &f.dir.join("gateway"),
        workspace: &f.workspace,
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);

    let inv = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &f.dir.join("history"),
        effective_intervals: &f.dir.join("windows"),
        anchor: Some(&anchor),
    }
    .investigate(
        &f.epoch.policy().deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
        Default::default(),
    )
    .unwrap();

    let act = inv.action(res.auth_receipt_id).unwrap();
    assert_eq!(act.action_seq(), 1);
    assert_eq!(act.issued_at(), f.now);
    assert_eq!(act.pop_signature_len(), 64);
    assert_eq!(
        act.submission_sha512(),
        &capgate_crypto::raw_sha512(&signed_sub)
    );
    assert_eq!(
        act.write_content_sha512(),
        Some(&capgate_crypto::raw_sha512(payload_str.as_bytes()))
    );
    assert_eq!(
        inv.verified_action_submission(res.auth_receipt_id),
        Some(signed_sub.as_slice())
    );
    let _ = fs::remove_dir_all(&sock_dir);
}

#[test]
fn sdk_keyring_supports_intermediate_fan_out_to_single_leaf_key_and_offline_replay() {
    let f = Fixture::new();
    let reopen = reopening();
    let jsonl = f.dir.join("fanout-audit.jsonl");
    let sidecar = f.dir.join("fanout-sidecar.bin");
    let anchor = f.dir.join("fanout-anchor.txt");
    fs::write(f.workspace.join("src/notes.md"), "initial").unwrap();

    // Mint two attenuated child grants from the SAME intermediate parent chain (`f.issuer`)
    // to the SAME worker leaf key (`f.leaf`) — sharing `chain_id`, differing in `terminal_hop_digest`.
    let root = load_secret_key(&f.dir.join("root")).unwrap();
    let parent_raw = mint_root_grant(
        &root,
        &f.issuer.public_key(),
        f.epoch.policy().deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 5,
            can_delegate: true,
            not_before: f.now - 30,
            exp: f.now + 300,
        },
    )
    .unwrap();
    let c_data_raw = attenuate_grant(
        &f.issuer,
        &parent_raw,
        &f.leaf.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
            mask: 1,
            can_delegate: false,
            not_before: f.now - 20,
            exp: f.now + 240,
        },
    )
    .unwrap();
    let c_notes_raw = attenuate_grant(
        &f.issuer,
        &parent_raw,
        &f.leaf.public_key(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/notes.md").unwrap(),
            mask: 5,
            can_delegate: false,
            not_before: f.now - 20,
            exp: f.now + 240,
        },
    )
    .unwrap();
    let c_data = capgate_protocol::DelegationChain::decode_exact(&c_data_raw).unwrap();
    let c_notes = capgate_protocol::DelegationChain::decode_exact(&c_notes_raw).unwrap();
    assert_eq!(
        c_data.hops()[0].body().chain_id,
        c_notes.hops()[0].body().chain_id
    );

    let mut kr =
        capgate_sdk::CapabilityKeyring::new(&f.leaf, vec![(c_data, 1), (c_notes, 1)], Vec::new())
            .unwrap();

    let cfg = GatewayConfig {
        deployment: f.epoch.policy().deployment.clone(),
        state: &f.state,
        gateway_key: &f.dir.join("gateway"),
        workspace: &f.workspace,
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();

    // Both streams start at seq=1 independently and advance independently!
    let (idx0, sub0) = kr
        .sign_call(
            f.epoch.policy(),
            f.now,
            TypedToolCall::new(
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(idx0, 0);
    let r0 = gw.submit_action(&sub0).unwrap();
    assert_eq!(r0.decision.decision, DecisionKind::Allow);
    kr.observe_decision(idx0, &r0.decision);

    let (idx1, sub1) = kr
        .sign_call(
            f.epoch.policy(),
            f.now,
            TypedToolCall::new(
                CallOperation::WriteFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/notes.md").unwrap(),
                Some("updated".into()),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(idx1, 1);
    let r1 = gw.submit_action(&sub1).unwrap();
    assert_eq!(r1.decision.decision, DecisionKind::Allow);
    kr.observe_decision(idx1, &r1.decision);
    drop(gw);

    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(reopen);

    // Offline replay from genesis + reopened SQLite projection consistency must agree 100%!
    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &f.dir.join("history"),
        effective_intervals: &f.dir.join("windows"),
        anchor: Some(&anchor),
    }
    .verify(
        &f.epoch.policy().deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 2);
    assert_eq!(report.succeeded_count, 2);
}

#[cfg(unix)]
#[test]
fn sdk_threshold_root_and_socket_quorum_revocation_verify_offline_from_genesis() {
    let dir = std::env::temp_dir().join(format!(
        "cg-th-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws/src")).unwrap();
    fs::write(dir.join("ws/src/data"), "quorum-protected").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let r1 = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let r2 = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let r3 = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let outsider = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    // Provision a deployment whose Root Trust Anchor IS a 2-of-3 ThresholdV1 public key!
    let threshold_root = capgate_sdk::build_threshold_public_key(
        2,
        vec![r1.public_key(), r2.public_key(), r3.public_key()],
    )
    .unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("quorum.root").unwrap(),
        workspace: ObjectId::from_bytes([0x5a; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: threshold_root.clone(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build()
    .unwrap();

    let state = dir.join("state.db");
    let pol_path = dir.join("policy.bin");
    let trust_path = dir.join("trust.bin");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");
    let sock = PathBuf::from(format!(
        "/tmp/cgq-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..10]
    ));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&sock)
            .unwrap();
    }
    let sock_file = sock.join("s.sock");

    {
        let _guard = reopening();
        capgate_runtime::ProvisionFiles {
            policy: Some(&pol_path),
            trust: Some(&trust_path),
            ..Default::default()
        }
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();
    }

    // Co-sign root grant with `r1` and `r3`.
    let grant_intent = capgate_sdk::prepare_threshold_root_grant(
        &threshold_root,
        &leaf.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
            mask: 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let gs1 = capgate_sdk::sign_threshold_intent_share(&grant_intent, &r1).unwrap();
    let gs3 = capgate_sdk::sign_threshold_intent_share(&grant_intent, &r3).unwrap();
    let chain_bytes = capgate_sdk::assemble_threshold_intent(&grant_intent, &[gs1, gs3]).unwrap();

    // Co-sign root revocation order with `r2` and `r3`.
    let rev_intent = capgate_sdk::prepare_threshold_revocation(
        &threshold_root,
        &chain_bytes,
        0,
        epoch.policy(),
        now,
    )
    .unwrap();
    let rs2 = capgate_sdk::sign_threshold_intent_share(&rev_intent, &r2).unwrap();
    let rs3 = capgate_sdk::sign_threshold_intent_share(&rev_intent, &r3).unwrap();
    let rev_bytes = capgate_sdk::assemble_threshold_intent(&rev_intent, &[rs2, rs3]).unwrap();

    let mut gw = {
        let _guard = reopening();
        GatewayConfig {
            deployment: deployment.clone(),
            state: &state,
            gateway_key: &dir.join("gw.key"),
            workspace: &dir.join("ws"),
            exports: None,
        }
        .open(load_secret_key)
        .unwrap()
    };
    let server = capgate_runtime::GatewayServer::bind(&gw, &sock_file, 0o600, None).unwrap();
    let srv_thread = std::thread::spawn(move || server.serve(&mut gw, Some(3)).unwrap());

    let gw_pub = gw_kp.public_key();
    let mut leaf_client = capgate_sdk::CallerClient::connect(&sock_file, &gw_pub, &leaf).unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_bytes).unwrap();
    let sub = sign_typed_action(
        &chain,
        &leaf,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new(
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let act_res = leaf_client.submit_action(&sub).unwrap();
    assert_eq!(act_res.decision.decision, DecisionKind::Allow);
    assert_eq!(act_res.output.as_deref(), Some(&b"quorum-protected"[..]));

    // An outsider NOT in the 2-of-3 quorum is rejected with WrongPrincipal when attempting to
    // deliver the quorum revocation over IPC!
    let mut outsider_client =
        capgate_sdk::CallerClient::connect(&sock_file, &gw_pub, &outsider).unwrap();
    assert!(outsider_client.submit_revoke(&rev_bytes).is_err());

    // Any genuine quorum member (even `r1`, who didn't sign `rs2`/`rs3`!) can deliver the
    // assembled `2-of-3` revocation over IPC!
    let mut r1_client = capgate_sdk::CallerClient::connect(&sock_file, &gw_pub, &r1).unwrap();
    let rev_res = r1_client.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);
    assert_eq!(srv_thread.join().unwrap(), 3);

    {
        let _guard = reopening();
        GatewayConfig {
            deployment: deployment.clone(),
            state: &state,
            gateway_key: &dir.join("gw.key"),
            workspace: &dir.join("ws"),
            exports: Some(ExportPaths {
                jsonl: &jsonl,
                sidecar: &sidecar,
            }),
        }
        .checkpoint(Some(&anchor), load_secret_key)
        .unwrap();
    }
    let pol_bytes = fs::read(&pol_path).unwrap();
    let trust_bytes = fs::read(&trust_path).unwrap();
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: &pol_bytes,
            trust_bytes: &trust_bytes,
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();

    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    }
    .verify(
        &deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 1);
    assert_eq!(report.revoked_count, 1);
    let _ = fs::remove_dir_all(&sock);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn threshold_root_rotation_and_shared_intermediate_cosigner_verify_across_epochs() {
    let dir = std::env::temp_dir().join(format!(
        "cg-th-rot-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws/src/auth")).unwrap();
    fs::create_dir_all(dir.join("ws/src/pay")).unwrap();
    fs::write(dir.join("ws/src/auth/token.txt"), "auth-ok").unwrap();
    fs::write(dir.join("ws/src/pay/ledger.txt"), "pay-ok").unwrap();

    let t0 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Hybrid PQ composite custodians (`SuiteId::HybridEd25519MlDsa65`) to prove RFC 10073 §9.3
    // component ownership tracks `kid(base_member_key)` across epochs and sibling quorums!
    let root_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_c = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_d = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let analyzer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let auth_lead = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let pay_lead = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_auth = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_pay = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    // Epoch 1: 2-of-3 root quorum (A, B, C).
    let root_q1 = capgate_sdk::build_threshold_public_key(
        2,
        vec![
            root_a.public_key(),
            root_b.public_key(),
            root_c.public_key(),
        ],
    )
    .unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("quorum.rotate").unwrap(),
        workspace: ObjectId::from_bytes([0x6b; 16]).unwrap(),
    };
    let epoch1 = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root_q1.clone(),
        gateway: gw_kp.public_key(),
        valid_from: t0 - 300,
        valid_until: t0 + 3600,
    }
    .build()
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = reopening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch1, t0 - 300, t0 + 3600)
        .unwrap();

    // Negative check: smuggling root custodian `root_a` into a delegated intermediate quorum MUST fail!
    let bad_intermediate = capgate_sdk::build_threshold_public_key(
        2,
        vec![root_a.public_key(), auth_lead.public_key()],
    )
    .unwrap();
    let bad_root_intent = capgate_sdk::prepare_threshold_root_grant(
        &root_q1,
        &bad_intermediate,
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 1,
            can_delegate: true,
            not_before: t0 - 20,
            exp: t0 + 300,
        },
    )
    .unwrap();
    let b1 = capgate_sdk::sign_threshold_intent_share(&bad_root_intent, &root_a).unwrap();
    let b2 = capgate_sdk::sign_threshold_intent_share(&bad_root_intent, &root_c).unwrap();
    let bad_chain_raw =
        capgate_sdk::assemble_threshold_intent(&bad_root_intent, &[b1, b2]).unwrap();
    let bad_chain = capgate_protocol::DelegationChain::decode_exact(&bad_chain_raw).unwrap();
    assert!(capgate_crypto::verify_chain(&bad_chain, &epoch1, t0).is_err());

    // Execute an action under Epoch 1 rooted at (A, B, C).
    let ep1_intent = capgate_sdk::prepare_threshold_root_grant(
        &root_q1,
        &worker_auth.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/token.txt").unwrap(),
            mask: 1,
            can_delegate: false,
            not_before: t0 - 20,
            exp: t0 + 300,
        },
    )
    .unwrap();
    let e1_s1 = capgate_sdk::sign_threshold_intent_share(&ep1_intent, &root_a).unwrap();
    let e1_s2 = capgate_sdk::sign_threshold_intent_share(&ep1_intent, &root_c).unwrap();
    let ep1_chain_raw =
        capgate_sdk::assemble_threshold_intent(&ep1_intent, &[e1_s1, e1_s2]).unwrap();
    let ep1_chain = capgate_protocol::DelegationChain::decode_exact(&ep1_chain_raw).unwrap();

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    {
        let mut gw = cfg.open(load_secret_key).unwrap();
        let sub1 = sign_typed_action(
            &ep1_chain,
            &worker_auth,
            epoch1.policy(),
            1,
            t0,
            TypedToolCall::new(
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/auth/token.txt").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let res1 = gw.submit_action(&sub1).unwrap();
        assert_eq!(res1.decision.decision, DecisionKind::Allow);
        gw.finalize_checkpoint_or_halt().unwrap();
    }

    // Advance wall clock by >= 1s so Epoch 2's half-open `[t_rot, t_rot + 3600)` strictly follows Epoch 1's event.
    let prev_hwm = StateStore::open_existing(&state, &deployment)
        .unwrap()
        .clock_high_water()
        .unwrap();
    let t_rot = loop {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if now_s > prev_hwm {
            break now_s;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };

    // Rotate to Epoch 2: 2-of-3 root quorum (A, B, D), retiring C while retaining A and B!
    let root_q2 = capgate_sdk::build_threshold_public_key(
        2,
        vec![
            root_a.public_key(),
            root_b.public_key(),
            root_d.public_key(),
        ],
    )
    .unwrap();
    let epoch2 = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 2,
        ttl_limit: 86_400,
        skew: 30,
        root: root_q2.clone(),
        gateway: gw_kp.public_key(),
        valid_from: t_rot - 60,
        valid_until: t_rot + 3600,
    }
    .build()
    .unwrap();
    {
        let mut store = StateStore::open_existing(&state, &deployment).unwrap();
        store
            .activate_epoch(
                &epoch2,
                epoch2.policy_digest().as_bytes(),
                t_rot,
                t_rot + 3600,
            )
            .unwrap();
    }

    // Under Epoch 2, create TWO sibling 2-of-2 intermediate quorums sharing `analyzer`:
    //   Branch 1: (A, B, D) -> (analyzer, auth_lead) -> worker_auth
    //   Branch 2: (A, B, D) -> (analyzer, pay_lead)  -> worker_pay
    let q_auth = capgate_sdk::build_threshold_public_key(
        2,
        vec![analyzer.public_key(), auth_lead.public_key()],
    )
    .unwrap();
    let q_pay = capgate_sdk::build_threshold_public_key(
        2,
        vec![analyzer.public_key(), pay_lead.public_key()],
    )
    .unwrap();

    let mint_branch = |inter_q: &capgate_protocol::EncodedKey,
                       lead: &KeyPair,
                       worker: &KeyPair,
                       subtree: &str,
                       file: &str| {
        let r_int = capgate_sdk::prepare_threshold_root_grant(
            &root_q2,
            inter_q,
            deployment.clone(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, subtree).unwrap(),
                mask: 1,
                can_delegate: true,
                not_before: t_rot - 10,
                exp: t_rot + 600,
            },
        )
        .unwrap();
        let rs_a = capgate_sdk::sign_threshold_intent_share(&r_int, &root_a).unwrap();
        let rs_d = capgate_sdk::sign_threshold_intent_share(&r_int, &root_d).unwrap();
        let hop0_chain = capgate_sdk::assemble_threshold_intent(&r_int, &[rs_a, rs_d]).unwrap();

        let a_int = capgate_sdk::prepare_threshold_attenuation(
            inter_q,
            &hop0_chain,
            &worker.public_key(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::Exact, file).unwrap(),
                mask: 1,
                can_delegate: false,
                not_before: t_rot - 5,
                exp: t_rot + 300,
            },
        )
        .unwrap();
        let as_an = capgate_sdk::sign_threshold_intent_share(&a_int, &analyzer).unwrap();
        let as_ld = capgate_sdk::sign_threshold_intent_share(&a_int, lead).unwrap();
        let full_raw = capgate_sdk::assemble_threshold_intent(&a_int, &[as_an, as_ld]).unwrap();
        capgate_protocol::DelegationChain::decode_exact(&full_raw).unwrap()
    };

    let auth_chain = mint_branch(
        &q_auth,
        &auth_lead,
        &worker_auth,
        "src/auth",
        "src/auth/token.txt",
    );
    let pay_chain = mint_branch(
        &q_pay,
        &pay_lead,
        &worker_pay,
        "src/pay",
        "src/pay/ledger.txt",
    );

    {
        let mut gw = cfg.open(load_secret_key).unwrap();
        for (chain, worker, path) in [
            (&auth_chain, &worker_auth, "src/auth/token.txt"),
            (&pay_chain, &worker_pay, "src/pay/ledger.txt"),
        ] {
            let sub = sign_typed_action(
                chain,
                worker,
                epoch2.policy(),
                1,
                t_rot,
                TypedToolCall::new(
                    CallOperation::ReadFile,
                    ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
                    None,
                )
                .unwrap(),
            )
            .unwrap();
            let res = gw.submit_action(&sub).unwrap();
            assert_eq!(res.decision.decision, DecisionKind::Allow);
            assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
        }
    }

    // Reopen SQLite (running full `verify_log_consistency` + `ownership::rebuild`) and checkpoint!
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    let intervals = StateStore::open_existing(&state, &deployment)
        .unwrap()
        .epoch_intervals()
        .unwrap();
    assert_eq!(intervals.len(), 2);
    drop(guard);

    // Offline verification from genesis across both epochs MUST succeed!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[
            capgate_sdk::CustodyEpochInput {
                policy_bytes: epoch1.policy_bytes(),
                trust_bytes: epoch1.trust_bytes(),
                valid_from: intervals[0].valid_from,
                valid_until: intervals[0].valid_until,
            },
            capgate_sdk::CustodyEpochInput {
                policy_bytes: epoch2.policy_bytes(),
                trust_bytes: epoch2.trust_bytes(),
                valid_from: intervals[1].valid_from,
                valid_until: intervals[1].valid_until,
            },
        ],
        Some(&anchor),
        &custody,
    )
    .unwrap();

    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    }
    .verify(
        &deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 3);
    assert_eq!(report.succeeded_count, 3);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schema_v2_carve_outs_subtree_quotas_cas_and_effect_commitments() {
    use capgate_protocol::{NAMESPACE_FILESYSTEM, QuotaLimit};
    use capgate_runtime::StateBackend;
    use capgate_sdk::{
        GrantV2Params, attenuate_grant_v2, build_adapter_call_v2, compute_effect_digest,
        mint_root_grant_v2,
    };

    let dir = std::env::temp_dir().join(format!(
        "cg-v2-core-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws/packages/parser/src")).unwrap();
    fs::create_dir_all(dir.join("ws/packages/parser/secrets")).unwrap();
    fs::write(dir.join("ws/packages/parser/.env"), "API_KEY=topsecret\n").unwrap();
    fs::write(
        dir.join("ws/packages/parser/secrets/prod.key"),
        "PRIVATE_KEY\n",
    )
    .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let orch = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let worker_a = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let worker_b = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("v2.composable").unwrap(),
        workspace: ObjectId::from_bytes([0x7c; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = reopening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();

    let ex_env = ResourceScope::parse_fs(MatchMode::Exact, "packages/parser/.env").unwrap();
    let ex_sec =
        ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser/secrets").unwrap();
    let orch_chain_raw = mint_root_grant_v2(
        &root,
        &orch.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser").unwrap(),
            excludes: vec![ex_sec, ex_env],
            quotas: vec![
                QuotaLimit::new(0, 1, 5).unwrap(),
                QuotaLimit::new(1, 64, 100).unwrap(),
            ],
            mask: 5, // read_file (1) + write_file (4)
            can_delegate: true,
            not_before: now - 60,
            exp: now + 900,
        },
    )
    .unwrap();

    // Negative attenuation check: dropping `.env` carve-out or omitting quota slot 1 fails closed!
    assert!(
        attenuate_grant_v2(
            &orch,
            &orch_chain_raw,
            &worker_a.public_key(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser")
                    .unwrap(),
                excludes: vec![ex_sec],
                quotas: vec![
                    QuotaLimit::new(0, 1, 4).unwrap(),
                    QuotaLimit::new(1, 64, 80).unwrap(),
                ],
                mask: 5,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 300,
            },
        )
        .is_err()
    );

    // Sibling A: `packages/parser` preserving both carve-outs, `80`-byte leaf quota.
    let chain_a_raw = attenuate_grant_v2(
        &orch,
        &orch_chain_raw,
        &worker_a.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser").unwrap(),
            excludes: vec![ex_env, ex_sec],
            quotas: vec![
                QuotaLimit::new(0, 1, 4).unwrap(),
                QuotaLimit::new(1, 64, 80).unwrap(),
            ],
            mask: 5,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    // Sibling B: write-only (`mask = 4`, zero read access!) on `packages/parser/src` (disjoint from
    // `.env` and `secrets/*`, so `excludes = []` is sound!), sharing Orchestrator's `100`-byte pool.
    let chain_b_raw = attenuate_grant_v2(
        &orch,
        &orch_chain_raw,
        &worker_b.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "packages/parser/src")
                .unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 4).unwrap(),
                QuotaLimit::new(1, 64, 80).unwrap(),
            ],
            mask: 4,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let chain_a = capgate_protocol::DelegationChain::decode_exact(&chain_a_raw).unwrap();
    let chain_b = capgate_protocol::DelegationChain::decode_exact(&chain_b_raw).unwrap();
    let orch_tk =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root.kid(), chain_a.hops()[0].body());

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();

    // 1. Worker A attempts to read carved-out `.env` -> `Deny(ResourceDenied)` and consumes 0 quota.
    let deny_sub = sign_typed_action(
        &chain_a,
        &worker_a,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(SCHEMA_VERSION_V2, CallOperation::ReadFile, ex_env, None)
            .unwrap(),
    )
    .unwrap();
    let deny_res = gw.submit_action(&deny_sub).unwrap();
    assert_eq!(deny_res.decision.decision, DecisionKind::Deny);
    assert_eq!(deny_res.decision.reason, ReasonCode::ResourceDenied);
    assert_eq!(gw.store().quota_usage(&orch_tk).unwrap().settled, [0, 0]);

    // 2. Worker A performs create-only CAS (`expected_pre_state = [0; 64]`) writing 40 binary bytes.
    let ast_scope =
        ResourceScope::parse_fs(MatchMode::Exact, "packages/parser/src/ast.bin").unwrap();
    let v1_bytes = vec![0xffu8; 40];
    let cas_create = build_adapter_call_v2(
        worker_a.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        Some([0u8; 64]),
        v1_bytes.clone(),
    )
    .unwrap();
    let sub_a1 =
        sign_typed_action(&chain_a, &worker_a, epoch.policy(), 1, now, cas_create).unwrap();
    let res_a1 = gw.submit_action(&sub_a1).unwrap();
    assert_eq!(res_a1.decision.decision, DecisionKind::Allow);
    assert_eq!(res_a1.outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(
        fs::read(dir.join("ws/packages/parser/src/ast.bin")).unwrap(),
        v1_bytes
    );

    // 3. Worker B races with stale create-only CAS (`[0; 64]`, 50 bytes) -> `PreconditionFailed`,
    //    zero file mutation, AND 50-byte reservation is released!
    let stale_bytes = vec![0xaau8; 50];
    let cas_conflict = build_adapter_call_v2(
        worker_b.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        Some([0u8; 64]),
        stale_bytes,
    )
    .unwrap();
    let sub_b1 =
        sign_typed_action(&chain_b, &worker_b, epoch.policy(), 1, now, cas_conflict).unwrap();
    let res_b1 = gw.submit_action(&sub_b1).unwrap();
    assert_eq!(res_b1.decision.decision, DecisionKind::Allow);
    assert_eq!(res_b1.outcome, Some(ExecOutcome::PreconditionFailed));
    assert_eq!(
        fs::read(dir.join("ws/packages/parser/src/ast.bin")).unwrap(),
        v1_bytes
    );
    let counts_after_conflict = StateBackend::quota_usage(gw.store(), &orch_tk).unwrap();
    assert_eq!(counts_after_conflict.settled, [1, 40]);
    assert_eq!(counts_after_conflict.reserved, [0, 0]);
    assert_eq!(counts_after_conflict.released, [1, 50]);

    // 4. Worker B retries with matching `expected_pre_state = D(EffectDigest, v1_bytes)` (45 bytes) -> `Succeeded`!
    let v1_eff = compute_effect_digest(ProfileId::Ed25519Compat, &v1_bytes).into_bytes();
    let v2_bytes = vec![0x42u8; 45];
    let cas_swap = build_adapter_call_v2(
        worker_b.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        Some(v1_eff),
        v2_bytes.clone(),
    )
    .unwrap();
    let sub_b2 = sign_typed_action(&chain_b, &worker_b, epoch.policy(), 2, now, cas_swap).unwrap();
    let res_b2 = gw.submit_action(&sub_b2).unwrap();
    assert_eq!(res_b2.decision.decision, DecisionKind::Allow);
    assert_eq!(res_b2.outcome, Some(ExecOutcome::Succeeded));

    // 5. Shared ancestor pool enforcement: Orchestrator has `85 / 100` bytes settled. Even though
    //    Worker A still has `40 / 80` bytes left locally, a `20`-byte write (`85 + 20 = 105 > 100`)
    //    is denied with `ReasonCode::QuotaExceeded`!
    let over_pool = build_adapter_call_v2(
        worker_a.suite(),
        NAMESPACE_FILESYSTEM,
        2,
        ast_scope,
        None,
        vec![0x11u8; 20],
    )
    .unwrap();
    let sub_a2 = sign_typed_action(&chain_a, &worker_a, epoch.policy(), 2, now, over_pool).unwrap();
    let res_a2 = gw.submit_action(&sub_a2).unwrap();
    assert_eq!(res_a2.decision.decision, DecisionKind::Deny);
    assert_eq!(res_a2.decision.reason, ReasonCode::QuotaExceeded);
    drop(gw);

    // Reopen SQLite (running full log consistency + `quotas::rebuild`) and commit final checkpoint.
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    let reopened = StateStore::open_existing(&state, &deployment).unwrap();
    let final_counts = reopened.quota_usage(&orch_tk).unwrap();
    assert_eq!(final_counts.settled, [2, 85]);
    assert_eq!(final_counts.reserved, [0, 0]);
    assert_eq!(final_counts.released, [1, 50]);
    drop(reopened);
    drop(guard);

    // 6. Offline audit verifies write-only Worker B's committed `effect_digest` against `v2_bytes`
    //    and rejects a 1-byte tampered candidate file!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let inv = bundle
        .investigate_with_effects(
            &deployment,
            reqs,
            Default::default(),
            Default::default(),
            std::collections::BTreeMap::from([(res_b2.auth_receipt_id, v2_bytes.clone())]),
        )
        .unwrap();
    assert_eq!(inv.report().precondition_failed_count, 1);
    assert!(inv.verified_effect_ids().contains(&res_b2.auth_receipt_id));
    assert_eq!(
        inv.report().quota_settled.get(&orch_tk).copied(),
        Some([2, 85])
    );
    assert_eq!(
        inv.report().quota_released.get(&orch_tk).copied(),
        Some([1, 50])
    );

    let mut tampered = v2_bytes;
    tampered[0] ^= 0xff;
    assert!(
        bundle
            .investigate_with_effects(
                &deployment,
                reqs,
                Default::default(),
                Default::default(),
                std::collections::BTreeMap::from([(res_b2.auth_receipt_id, tampered)]),
            )
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schema_v2_two_domain_resource_adapter_composition_and_unknown_quota_lock() {
    use capgate_protocol::QuotaLimit;
    use capgate_runtime::{AdapterExecOutcome, ResourceAdapter, RuntimeError};
    use capgate_sdk::{GrantV2Params, build_adapter_call_v2, mint_root_grant_v2};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockWarehouseAdapter {
        inject_uncertain: AtomicBool,
    }

    impl ResourceAdapter for MockWarehouseAdapter {
        fn namespace_id(&self) -> u16 {
            2
        }

        fn executor_id(&self) -> &str {
            "mock-sql-warehouse"
        }

        fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
            let body = call
                .adapter_v2()
                .ok_or(RuntimeError::Executor("expected AdapterCallV2".into()))?
                .adapter_body();
            let raw: [u8; 8] = body
                .try_into()
                .map_err(|_| RuntimeError::Executor("expected 8-byte row limit".into()))?;
            Ok([1, u64::from_le_bytes(raw)])
        }

        fn execute(
            &self,
            idempotency_key: &[u8; 32],
            call: &TypedToolCall,
            profile: ProfileId,
        ) -> AdapterExecOutcome {
            if self.inject_uncertain.load(Ordering::SeqCst) {
                return AdapterExecOutcome::Uncertain(RuntimeError::Executor(
                    "simulated upstream connection drop".into(),
                ));
            }
            let out = format!(
                "rows_ok:idk={}:target={}",
                &to_hex(idempotency_key)[..16],
                call.resource().path_str()
            )
            .into_bytes();
            let eff = capgate_crypto::compute_effect_digest(profile, &out).into_bytes();
            AdapterExecOutcome::Succeeded {
                output: out,
                effect_digest: Some(eff),
            }
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "cg-v2-ns2-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws")).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("v2.warehouse").unwrap(),
        workspace: ObjectId::from_bytes([0x8d; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = reopening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();

    // Grant `warehouses/analytics` minus `warehouses/analytics/pii`, capped at `100` rows total!
    let chain_raw = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/analytics")
                .unwrap(),
            excludes: vec![
                ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouses/analytics/pii")
                    .unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 1, 5).unwrap(),
                QuotaLimit::new(1, 60, 100).unwrap(),
            ],
            mask: 1 << 3,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_raw).unwrap();
    let root_tk =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root.kid(), chain.hops()[0].body());

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();
    let adapter = Arc::new(MockWarehouseAdapter {
        inject_uncertain: AtomicBool::new(false),
    });
    gw.register_adapter(adapter.clone()).unwrap();

    let orders_target =
        ResourceScope::parse_resource(MatchMode::Exact, "warehouses/analytics/orders").unwrap();

    // 1. 30-row query succeeds (`settled = [1, 30]`).
    let q1 = build_adapter_call_v2(
        leaf.suite(),
        2,
        3,
        orders_target,
        None,
        30u64.to_le_bytes().to_vec(),
    )
    .unwrap();
    let r1 = gw
        .submit_action(&sign_typed_action(&chain, &leaf, epoch.policy(), 1, now, q1).unwrap())
        .unwrap();
    assert_eq!(r1.decision.decision, DecisionKind::Allow);
    assert_eq!(r1.outcome, Some(ExecOutcome::Succeeded));

    // 2. 50-row query drops upstream -> `ExecOutcome::Unknown` holds the `50`-row reservation!
    adapter.inject_uncertain.store(true, Ordering::SeqCst);
    let q2 = build_adapter_call_v2(
        leaf.suite(),
        2,
        3,
        orders_target,
        None,
        50u64.to_le_bytes().to_vec(),
    )
    .unwrap();
    let r2 = gw
        .submit_action(&sign_typed_action(&chain, &leaf, epoch.policy(), 2, now, q2).unwrap())
        .unwrap();
    assert_eq!(r2.decision.decision, DecisionKind::Allow);
    assert_eq!(r2.outcome, Some(ExecOutcome::Unknown));

    // 3. Follow-up 25-row query (`30 settled + 50 locked + 25 = 105 > 100`) -> `Deny(QuotaExceeded)`!
    adapter.inject_uncertain.store(false, Ordering::SeqCst);
    let q3 = build_adapter_call_v2(
        leaf.suite(),
        2,
        3,
        orders_target,
        None,
        25u64.to_le_bytes().to_vec(),
    )
    .unwrap();
    let r3 = gw
        .submit_action(&sign_typed_action(&chain, &leaf, epoch.policy(), 3, now, q3).unwrap())
        .unwrap();
    assert_eq!(r3.decision.decision, DecisionKind::Deny);
    assert_eq!(r3.decision.reason, ReasonCode::QuotaExceeded);
    drop(gw);

    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    drop(guard);

    // 4. Vendor-independent offline verifier (with ZERO `MockWarehouseAdapter` registered!)
    //    verifies the entire log from genesis and reproduces exact settled + locked reservations!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();
    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    }
    .verify(
        &deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 2);
    assert_eq!(report.denied_count, 1);
    assert_eq!(report.unknown_count, 1);
    assert_eq!(report.quota_settled.get(&root_tk).copied(), Some([1, 30]));
    assert_eq!(report.quota_reserved.get(&root_tk).copied(), Some([1, 50]));
    assert!(
        report
            .host_assertions
            .iter()
            .any(|s| s.contains("adapter_cost ns=2 cost=[1, 30]"))
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schema_v2_reconcile_attempt_panic_lock_and_cost_verifier_audit() {
    use capgate_protocol::QuotaLimit;
    use capgate_runtime::{
        AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError, StateBackend,
    };
    use capgate_sdk::{
        AdapterCostVerifier, GrantV2Params, audit::EventKind, build_adapter_call_v2,
        compute_effect_digest, mint_root_grant_v2,
    };
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum FaultMode {
        PreFlightReject,
        WorkerPanic,
        UncertainDrop,
        Normal,
    }

    struct ReconcilableBrokerAdapter {
        exec_mode: Mutex<FaultMode>,
        reconcile_reply: Mutex<AdapterReconcileOutcome>,
    }

    impl ResourceAdapter for ReconcilableBrokerAdapter {
        fn namespace_id(&self) -> u16 {
            2
        }

        fn executor_id(&self) -> &str {
            "mock-reconcilable-broker"
        }

        fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
            let body = call
                .adapter_v2()
                .ok_or(RuntimeError::Executor("expected AdapterCallV2".into()))?
                .adapter_body();
            let raw: [u8; 8] = body
                .try_into()
                .map_err(|_| RuntimeError::Executor("expected 8-byte units".into()))?;
            Ok([1, u64::from_le_bytes(raw)])
        }

        fn execute(
            &self,
            _idempotency_key: &[u8; 32],
            _call: &TypedToolCall,
            profile: ProfileId,
        ) -> AdapterExecOutcome {
            let mode = *self.exec_mode.lock().unwrap();
            match mode {
                FaultMode::PreFlightReject => AdapterExecOutcome::ConfirmedNoEffect(
                    RuntimeError::Executor("pre-dispatch validation rejected zero-effect".into()),
                ),
                FaultMode::WorkerPanic => panic!("simulated adapter worker panic mid-flight"),
                FaultMode::UncertainDrop => AdapterExecOutcome::Uncertain(RuntimeError::Executor(
                    "upstream reply lost".into(),
                )),
                FaultMode::Normal => {
                    let out = b"normal-ok".to_vec();
                    let eff = compute_effect_digest(profile, &out).into_bytes();
                    AdapterExecOutcome::Succeeded {
                        output: out,
                        effect_digest: Some(eff),
                    }
                }
            }
        }

        fn reconcile(
            &self,
            _idempotency_key: &[u8; 32],
            _call: &TypedToolCall,
            _profile: ProfileId,
        ) -> Result<AdapterReconcileOutcome, RuntimeError> {
            Ok(self.reconcile_reply.lock().unwrap().clone())
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "cg-v2-rec-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws")).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("v2.reconcile").unwrap(),
        workspace: ObjectId::from_bytes([0x9e; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = reopening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();

    let chain_raw = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "payments/payouts")
                .unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 80, 100).unwrap(),
            ],
            mask: 1 << 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_raw).unwrap();
    let root_tk =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root.kid(), chain.hops()[0].body());

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    let mut gw = cfg.open(load_secret_key).unwrap();
    let adapter = Arc::new(ReconcilableBrokerAdapter {
        exec_mode: Mutex::new(FaultMode::PreFlightReject),
        reconcile_reply: Mutex::new(AdapterReconcileOutcome::StillUncertain),
    });
    gw.register_adapter(adapter.clone()).unwrap();
    let target =
        ResourceScope::parse_resource(MatchMode::Exact, "payments/payouts/transfer").unwrap();
    let mk_sub = |seq: u64, units: u64| {
        let call = build_adapter_call_v2(
            leaf.suite(),
            2,
            1,
            target,
            None,
            units.to_le_bytes().to_vec(),
        )
        .unwrap();
        sign_typed_action(&chain, &leaf, epoch.policy(), seq, now, call).unwrap()
    };

    // 1. Pre-flight ConfirmedNoEffect (`ExecOutcome::Failed`) RELEASES its 60-unit reservation!
    let r1 = gw.submit_action(&mk_sub(1, 60)).unwrap();
    assert_eq!(r1.outcome, Some(ExecOutcome::Failed));
    let c1 = StateBackend::quota_usage(gw.store(), &root_tk).unwrap();
    assert_eq!(c1.settled, [0, 0]);
    assert_eq!(c1.reserved, [0, 0]);
    assert_eq!(c1.released, [1, 60]);

    // 2. Worker panic maps to `ExecOutcome::Unknown` and LOCKS its 60-unit reservation!
    *adapter.exec_mode.lock().unwrap() = FaultMode::WorkerPanic;
    let r2 = gw.submit_action(&mk_sub(2, 60)).unwrap();
    assert_eq!(r2.outcome, Some(ExecOutcome::Unknown));
    let c2 = StateBackend::quota_usage(gw.store(), &root_tk).unwrap();
    assert_eq!(c2.reserved, [1, 60]);

    // 2a. `ProviderConflict` keeps `r2`'s 60-unit reservation locked; a 50-unit call is still denied (`60 + 50 > 100`).
    *adapter.reconcile_reply.lock().unwrap() = AdapterReconcileOutcome::ProviderConflict;
    assert_eq!(
        gw.reconcile_attempt(r2.auth_receipt_id).unwrap(),
        AdapterReconcileOutcome::ProviderConflict
    );
    *adapter.exec_mode.lock().unwrap() = FaultMode::Normal;
    let r_blocked = gw.submit_action(&mk_sub(3, 50)).unwrap();
    assert_eq!(r_blocked.decision.decision, DecisionKind::Deny);
    assert_eq!(r_blocked.decision.reason, ReasonCode::QuotaExceeded);

    // 2b. Reconciling `r2` as `ConfirmedNoEffect` appends `RecordDomain::Reconcile(Failed)` and RELEASES the 60 units!
    *adapter.reconcile_reply.lock().unwrap() = AdapterReconcileOutcome::ConfirmedNoEffect;
    assert_eq!(
        gw.reconcile_attempt(r2.auth_receipt_id).unwrap(),
        AdapterReconcileOutcome::ConfirmedNoEffect
    );
    assert!(gw.reconcile_attempt(r2.auth_receipt_id).is_err());
    let c2_rel = StateBackend::quota_usage(gw.store(), &root_tk).unwrap();
    assert_eq!(c2_rel.reserved, [0, 0]);
    assert_eq!(c2_rel.released, [2, 120]);

    // 3. Now an uncertain 70-unit call (`seq = 3`, since `r_blocked` was denied and didn't advance seq!)
    //    locks 70 units, and reconciling as `Succeeded` SETTLES those 70 units with output + effect digests!
    *adapter.exec_mode.lock().unwrap() = FaultMode::UncertainDrop;
    let r3 = gw.submit_action(&mk_sub(3, 70)).unwrap();
    assert_eq!(r3.outcome, Some(ExecOutcome::Unknown));
    let rec_out = b"settled-transfer-70".to_vec();
    let rec_out_dig = capgate_crypto::compute_output_digest(gw_kp.suite(), &rec_out).into_bytes();
    let rec_eff_bytes = b"ledger-post-state-70".to_vec();
    let rec_eff_dig = compute_effect_digest(ProfileId::Ed25519Compat, &rec_eff_bytes).into_bytes();
    *adapter.reconcile_reply.lock().unwrap() = AdapterReconcileOutcome::Succeeded {
        output_digest: rec_out_dig,
        effect_digest: Some(rec_eff_dig),
    };
    let rec_res = gw.reconcile_attempt(r3.auth_receipt_id).unwrap();
    assert!(matches!(rec_res, AdapterReconcileOutcome::Succeeded { .. }));
    drop(gw);

    // Reopen SQLite (running full `verify_log_consistency` + `quotas::rebuild` over `Reconcile` records) and checkpoint!
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    let reopened = StateStore::open_existing(&state, &deployment).unwrap();
    let final_q = reopened.quota_usage(&root_tk).unwrap();
    assert_eq!(final_q.settled, [1, 70]);
    assert_eq!(final_q.reserved, [0, 0]);
    assert_eq!(final_q.released, [2, 120]);
    drop(reopened);
    drop(guard);

    // 4. Offline verification with deterministic `AdapterCostVerifier`: matching verifier passes, tampered verifier fails!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();
    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let exact_verifier: AdapterCostVerifier = Arc::new(|call| {
        let raw: [u8; 8] = call
            .adapter_v2()
            .ok_or("missing AdapterCallV2")?
            .adapter_body()
            .try_into()
            .map_err(|_| "bad body len")?;
        Ok([1, u64::from_le_bytes(raw)])
    });
    let rep = bundle
        .verify_with_cost_verifiers(&deployment, reqs, BTreeMap::from([(2u16, exact_verifier)]))
        .unwrap();
    assert_eq!(rep.reconciled_count, 2);
    assert_eq!(rep.succeeded_count, 1);
    assert_eq!(rep.failed_count, 2);
    assert_eq!(rep.unknown_count, 0);
    assert!(
        !rep.host_assertions
            .iter()
            .any(|s| s.contains("adapter_cost"))
    );
    assert_eq!(rep.quota_settled.get(&root_tk).copied(), Some([1, 70]));
    assert_eq!(rep.quota_reserved.get(&root_tk).copied(), Some([0, 0]));
    assert_eq!(rep.quota_released.get(&root_tk).copied(), Some([2, 120]));

    let wrong_verifier: AdapterCostVerifier = Arc::new(|_| Ok([1, 999]));
    assert!(
        bundle
            .verify_with_cost_verifiers(&deployment, reqs, BTreeMap::from([(2u16, wrong_verifier)]))
            .is_err()
    );

    let inv = bundle
        .investigate_with_effects(
            &deployment,
            reqs,
            BTreeMap::from([(r3.auth_receipt_id, rec_out)]),
            BTreeMap::new(),
            BTreeMap::from([(r3.auth_receipt_id, rec_eff_bytes)]),
        )
        .unwrap();
    assert!(inv.verified_effect_ids().contains(&r3.auth_receipt_id));
    let tl = inv.timeline(&Default::default()).unwrap();
    assert_eq!(
        tl.iter()
            .filter(|e| matches!(e.kind, EventKind::Reconcile { .. }))
            .count(),
        2
    );
    let _ = fs::remove_dir_all(&dir);
}
