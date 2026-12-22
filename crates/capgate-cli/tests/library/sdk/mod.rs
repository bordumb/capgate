//! An external Rust consumer of the public APIs and the CLI.

mod keyrings;
mod limits_and_resources;
mod offline_review;
mod threshold_keys;
mod workflow;

use crate::process::opening;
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
        let _provision = opening();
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
