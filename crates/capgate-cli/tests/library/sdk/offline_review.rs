use super::*;
use crate::process::{open_state, run};
use capgate_protocol::{
    AuthRecordBody, ExecRecordBody, ParsedRecord, RecordDomain, parse_lower_hex,
};
use capgate_runtime::Gateway;
use serde_json::Value;
use std::process::{Command, Output};

impl Fixture {
    fn custody(&self) -> PathBuf {
        self.dir.join("custody")
    }
    fn incident(&self) -> PathBuf {
        self.dir.join("incident")
    }
    fn journal(&self) -> PathBuf {
        self.incident().join("audit.jsonl")
    }
    fn anchor(&self) -> PathBuf {
        self.custody().join("anchor")
    }
    fn prepare(&self) -> Gateway {
        fs::create_dir(self.incident()).unwrap();
        fs::create_dir(self.custody()).unwrap();
        fs::copy(self.dir.join("history"), self.custody().join("history.bin")).unwrap();
        fs::copy(
            self.dir.join("windows"),
            self.custody().join("intervals.txt"),
        )
        .unwrap();
        fs::write(
            self.custody().join("deployment"),
            format!("consumer {}\n", "41".repeat(16)),
        )
        .unwrap();
        open_state(|| self.config().open(load_secret_key)).unwrap()
    }
    fn capture(&self, g: &mut Gateway, anchor: bool) {
        if anchor {
            let (index, hash) = g.append_checkpoint().unwrap();
            fs::write(self.anchor(), format!("{index} {}\n", to_hex(&hash))).unwrap();
        }
        g.export_bundle(&self.journal(), &self.incident().join("sidecar.bin"))
            .unwrap();
    }
    fn invoke(&self, mode: &str, options: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_capgate"));
        cmd.current_dir(&self.dir);
        if mode == "audit" {
            cmd.args(["audit", "explain", "incident", "--json"]);
        } else {
            cmd.args(["policy", mode, "--evidence", "incident"]);
        }
        run(cmd.args(["--trust", "custody"]).args(options)).unwrap()
    }
    fn report(&self, mode: &str, options: &[&str]) -> Value {
        let output = self.invoke(mode, options);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn reject(&self, mode: &str, options: &[&str]) {
        let output = self.invoke(mode, options);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SENSITIVE_PAYLOAD"));
    }
    fn other_call(
        &self,
        seq: u64,
        operation: CallOperation,
        path: &str,
        content: &[u8],
    ) -> Vec<u8> {
        sign_action_submission(
            &self.chain,
            &self.leaf,
            self.epoch.policy(),
            seq,
            self.now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation,
                resource: ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
                content: content.to_vec(),
            },
        )
        .unwrap()
    }
}

#[test]
#[cfg(unix)]
fn custody_requires_disjoint_directories_and_independent_anchor() {
    let f = Fixture::new();
    let mut g = f.prepare();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    f.capture(&mut g, true);
    fs::hard_link(f.anchor(), f.incident().join("anchor")).unwrap();
    f.reject("audit", &[]);
    fs::remove_file(f.incident().join("anchor")).unwrap();
    f.report("audit", &[]);
    for (parent, child) in [(f.custody(), f.incident()), (f.incident(), f.custody())] {
        let nested = parent.join("nested");
        fs::rename(&child, &nested).unwrap();
        std::os::unix::fs::symlink(&nested, &child).unwrap();
        f.reject("audit", &[]);
        fs::remove_file(&child).unwrap();
        fs::rename(&nested, &child).unwrap();
    }
}

#[test]
fn human_checkpoint_status_distinguishes_absence_from_a_signed_index() {
    let f = Fixture::new();
    let mut g = f.prepare();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    for (anchor, status) in [(false, "absent"), (true, "#4")] {
        f.capture(&mut g, anchor);
        let output = run(Command::new(env!("CARGO_BIN_EXE_capgate"))
            .current_dir(&f.dir)
            .args(["audit", "explain", "incident", "--trust", "custody"]))
        .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(&format!("latest local checkpoint {status}")));
        assert!(text.contains(&format!("Independent checkpoint {status}")));
    }
}

#[test]
fn only_canonical_checkpoint_text_is_accepted() {
    let f = Fixture::new();
    let mut g = f.prepare();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    f.capture(&mut g, true);
    let anchor = fs::read_to_string(f.anchor()).unwrap();
    f.report("audit", &["--require-final-anchor"]);
    for invalid in [
        format!("+{anchor}"),
        format!("0{anchor}"),
        anchor.replace(' ', "\t"),
        anchor.replace('\n', "\r\n"),
        anchor.trim_end().to_owned(),
    ] {
        fs::write(f.anchor(), invalid).unwrap();
        f.reject("audit", &["--require-final-anchor"]);
    }
}

#[test]
fn absence_truncation_and_conflict_are_different() {
    let f = Fixture::new();
    let mut g = f.prepare();
    let receipt = g.submit_action(&f.action(1, "src/data")).unwrap();
    f.capture(&mut g, true);
    let prefix = fs::read_to_string(f.journal()).unwrap();
    let id = to_hex(receipt.auth_receipt_id.as_bytes());
    let report = f.report("audit", &["--require-final-anchor"]);
    assert_eq!(
        report["coverage"]["successful_reads_or_lists_without_output"],
        1
    );
    assert!(report["timeline"][0]["path"].is_null());
    let visible = f.report("audit", &["--show-paths"]);
    assert_eq!(visible["timeline"][0]["path"], "src/data");
    let again = f.report("audit", &["--receipt", &id]);
    assert_eq!(report["inputs_sha512"], again["inputs_sha512"]);
    assert_eq!(
        report["timeline"].as_array().unwrap()[..3],
        *again["timeline"].as_array().unwrap()
    );
    let args = ["--output-for", &id, "--output", "out"];
    fs::write(f.dir.join("out"), "hello").unwrap();
    assert_eq!(f.report("audit", &args)["coverage"]["outputs_verified"], 1);
    fs::write(f.dir.join("out"), "wrong").unwrap();
    f.reject("audit", &args);
    g.submit_revoke(&f.revoke()).unwrap();
    g.submit_action(&f.action(2, "src/data")).unwrap();
    f.capture(&mut g, false);
    let full = fs::read_to_string(f.journal()).unwrap();
    let detail = f.report("audit", &["--path", "src/data"]);
    assert_eq!(detail["coverage"]["unanchored_suffix"], 2);
    assert_eq!(
        detail["timeline"][3]["grant"],
        detail["timeline"][4]["grants"][1]
    );
    assert_eq!(detail["timeline"][4]["reason"], "Revoked");
    f.reject("audit", &["--require-final-anchor"]);
    fs::write(
        f.journal(),
        full.lines().take(5).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();
    assert_eq!(f.report("audit", &[])["coverage"]["unanchored_suffix"], 1);
    let lines: Vec<_> = prefix.split_inclusive('\n').collect();
    fs::write(f.journal(), [lines[0], lines[2], lines[3]].concat()).unwrap();
    f.reject("audit", &["--path", "src/unrelated"]);
    fs::write(f.journal(), lines[..3].concat()).unwrap();
    f.reject("audit", &[]);
    fs::write(f.journal(), prefix).unwrap();
    fs::write(f.anchor(), format!("4 {}\n", "11".repeat(64))).unwrap();
    f.reject("audit", &[]);
    fs::remove_file(f.anchor()).unwrap();
    assert_eq!(f.report("audit", &[])["coverage"]["unanchored_suffix"], 4);
    f.reject("audit", &["--require-final-anchor"]);
}

#[test]
fn allowed_write_is_neither_dispatch_nor_storage_proof() {
    let f = Fixture::scoped(MatchMode::Exact, "src/data", 4);
    let mut g = f.prepare();
    let submit = f.other_call(
        1,
        CallOperation::WriteFile,
        "src/data",
        b"SENSITIVE_PAYLOAD",
    );
    g.submit_action(&submit).unwrap();
    f.capture(&mut g, false);
    let report = f.report("audit", &[]);
    assert_eq!(report["coverage"]["outputs_verified"], 0);
    assert_eq!(report["timeline"][2]["verified_supplied_output"], false);
    let id = report["timeline"][0]["receipt"].as_str().unwrap();
    for bytes in ["", "SENSITIVE_PAYLOAD"] {
        fs::write(f.dir.join("out"), bytes).unwrap();
        f.reject("audit", &["--output-for", id, "--output", "out"]);
    }
    assert!(!report.to_string().contains("SENSITIVE_PAYLOAD"));
    assert!(!report.to_string().contains("src/data"));
    assert!(
        report["timeline"][2]["summary"]
            .as_str()
            .unwrap()
            .contains("storage unverified")
    );
    let log = fs::read_to_string(f.journal()).unwrap();
    for (n, key) in [(1, "pending"), (2, "claimed_without_outcome")] {
        fs::write(
            f.journal(),
            log.split_inclusive('\n').take(n).collect::<String>(),
        )
        .unwrap();
        assert_eq!(f.report("audit", &[])["coverage"][key], 1);
    }
    fs::write(f.journal(), log + "SENSITIVE_PAYLOAD\n").unwrap();
    f.reject("audit", &[]);
}

#[test]
fn claimed_write_can_be_uncertain_after_revocation() {
    let f = Fixture::scoped(MatchMode::Exact, "src/data", 4);
    let mut g = f.prepare();
    let write = |seq| {
        f.other_call(
            seq,
            CallOperation::WriteFile,
            "src/data",
            b"SENSITIVE_PAYLOAD",
        )
    };
    g.submit_action(&write(1)).unwrap();
    g.submit_revoke(&f.revoke()).unwrap();
    g.submit_action(&write(2)).unwrap();
    f.capture(&mut g, false);
    // Construct a synthetic, signed race. Move the revocation between
    // dispatch and outcome, then record an uncertain terminal state.
    let key = load_secret_key(&f.gateway).unwrap();
    let lines = fs::read_to_string(f.journal()).unwrap();
    let rows: Vec<_> = lines.split_inclusive('\n').collect();
    let body = |i: usize| {
        let raw = parse_lower_hex(rows[i].split('"').nth(3).unwrap()).unwrap();
        ParsedRecord::peek_header(&raw).unwrap().1
    };
    let mut execution = ExecRecordBody::decode_exact(&body(2)).unwrap();
    let mut revoke = AuthRecordBody::decode_exact(&body(3)).unwrap();
    let mut deny = AuthRecordBody::decode_exact(&body(4)).unwrap();
    let mut log = rows[..2].concat();
    let mut append = |domain, body: &[u8]| {
        let (raw, h) = capgate_crypto::sign_log_record(&key, domain, body).unwrap();
        log.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(&raw)));
        h.into_bytes()
    };
    revoke.common.log_index = 3;
    revoke.common.previous_record_hash = execution.common.previous_record_hash;
    execution.common.previous_record_hash = append(RecordDomain::Auth, &revoke.to_bytes());
    execution.common.log_index = 4;
    execution.common.recorded_at = revoke.common.recorded_at;
    execution.outcome = ExecOutcome::Unknown;
    execution.output_digest = [0; 64];
    deny.common.previous_record_hash = append(RecordDomain::Exec, &execution.to_bytes());
    append(RecordDomain::Auth, &deny.to_bytes());
    fs::write(f.journal(), log).unwrap();
    let report = f.report("audit", &["--path", "src/data"]);
    assert_eq!(report["timeline"][1]["kind"], "dispatch");
    assert_eq!(report["timeline"][2]["kind"], "revocation");
    assert_eq!(report["timeline"][3]["outcome"], "Unknown");
    assert!(
        report["timeline"][3]["summary"]
            .as_str()
            .unwrap()
            .contains("reconcile")
    );
    assert_eq!(report["timeline"][4]["reason"], "Revoked");
    assert_eq!(report["coverage"]["unknown"], 1);
}

const SUGGEST: &[&str] = &["--subject", "reviewer", "--out", "proposal.toml"];
const SIMULATE: &[&str] = &["--candidate", "proposal.toml", "--show-paths"];

impl Fixture {
    fn tasks(&self, training_end: u64, end: u64) {
        let journal = capgate_sdk::policy::digest(&fs::read(self.journal()).unwrap());
        let leaf = to_hex(&self.leaf.kid());
        let start = training_end + 1;
        let from = self.now - 600;
        let until = self.now + 86400;
        fs::write(self.custody().join("tasks.txt"),format!("{journal}\nreviewer s1 login {leaf} 1 {training_end} {from} {until} passed training\nreviewer s2 recovery {leaf} {start} {end} {from} {until} passed held-out\n")).unwrap();
    }
}

#[test]
fn held_out_recovery_matches_live_trial_and_does_not_change_the_source() {
    let f = Fixture::scoped(MatchMode::PrefixSubtree, "src", 3);
    let mut g = f.prepare();
    for path in ["src/auth/a", "src/auth/b", "src/authz/cookie"] {
        let path = f.workspace.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "ok").unwrap();
    }
    let read = f.action(1, "src/auth/a");
    g.submit_action(&read).unwrap();
    assert!(g.submit_action(&read).unwrap().replayed);
    g.submit_action(&f.action(2, "src/auth/b")).unwrap();
    let list = f.other_call(3, CallOperation::ListDirectory, "src", &[]);
    assert_eq!(
        g.submit_action(&list).unwrap().outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        g.submit_action(&f.action(4, "private"))
            .unwrap()
            .decision
            .reason,
        ReasonCode::ResourceDenied
    );
    assert_eq!(
        g.submit_action(&f.action(4, "src/authz/cookie"))
            .unwrap()
            .outcome,
        Some(ExecOutcome::Succeeded)
    );
    f.capture(&mut g, true);
    f.tasks(10, 13);
    let originals = g.store().load_log_records().unwrap();
    let journal = fs::read(f.journal()).unwrap();
    let chain = fs::read(f.dir.join("chain")).unwrap();
    let mut paths = String::from("dir src/auth\nsrc/auth/a\nsrc/auth/b\n");
    for n in 0..9 {
        paths.push_str(&format!("src/auth/c{n}\n"));
    }
    paths.push_str("src/authz/cookie\n");
    fs::write(f.dir.join("inventory"), paths).unwrap();
    let report = f.report(
        "suggest",
        &[SUGGEST, &["--inventory", "inventory", "--show-paths"]].concat(),
    );
    let suggested = &report["suggestion"];
    assert_eq!(suggested["candidate_scope"], "src/auth");
    assert_eq!(suggested["successful_operations"], 2);
    assert_eq!(suggested["additional_objects"], 9);
    assert_eq!(suggested["excluded_by_log_index"]["denied"][0], 10);
    assert_eq!(
        suggested["excluded_by_log_index"]["different_operation"][0],
        7
    );
    f.reject("suggest", SUGGEST);
    let simulation = f.report("simulate", SIMULATE);
    let result = &simulation["simulation"];
    assert_eq!(result["first_divergence"], 11);
    assert_eq!(result["new_deny"], 1);
    assert_eq!(result["decisions"][0]["path"], "src/authz/cookie");
    assert_eq!(result["task_completion"], "unknown");
    assert_eq!(g.store().load_log_records().unwrap(), originals);
    assert_eq!(fs::read(f.journal()).unwrap(), journal);
    assert_eq!(fs::read(f.dir.join("chain")).unwrap(), chain);
    assert_eq!(
        g.submit_action(&f.action(5, "src/auth/a"))
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );
    // Fresh operator-issued candidate. Bring the sequence to the same
    // value with three permitted operations before the uncommon read.
    let trial = Fixture::scoped(MatchMode::PrefixSubtree, "src/auth", 3);
    fs::create_dir_all(trial.workspace.join("src/auth")).unwrap();
    fs::create_dir_all(trial.workspace.join("src/authz")).unwrap();
    fs::write(trial.workspace.join("src/auth/a"), "ok").unwrap();
    fs::write(trial.workspace.join("src/authz/cookie"), "ok").unwrap();
    let mut live = trial.prepare();
    for i in 1..=3 {
        assert_eq!(
            live.submit_action(&trial.action(i, "src/auth/a"))
                .unwrap()
                .outcome,
            Some(ExecOutcome::Succeeded)
        );
    }
    let denial = live
        .submit_action(&trial.action(4, "src/authz/cookie"))
        .unwrap();
    assert_eq!(
        format!("{:?}", denial.decision.reason),
        result["decisions"][0]["hypothetical_reason"]
    );
    assert_eq!(denial.output, None);
}

#[test]
fn training_accepts_renewed_keys_only_under_the_same_standing_constraints() {
    for (mask, same_shape) in [(1, true), (3, false)] {
        let mut f = Fixture::new();
        let mut g = f.prepare();
        g.submit_action(&f.action(1, "src/data")).unwrap();
        let previous = to_hex(&f.leaf.kid());
        let root = load_secret_key(&f.dir.join("root")).unwrap();
        let terms = GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask,
            can_delegate: true,
            not_before: f.now - 10,
            exp: f.now + 500,
        };
        let parent = mint_root_grant(
            &root,
            &f.issuer.public_key(),
            f.epoch.policy().deployment.clone(),
            terms.clone(),
        )
        .unwrap();
        f.leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        f.chain = attenuate_grant(
            &f.issuer,
            &parent,
            &f.leaf.public_key(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
                can_delegate: false,
                ..terms
            },
        )
        .unwrap();
        g.submit_action(&f.action(1, "src/data")).unwrap();
        f.capture(&mut g, true);
        f.tasks(3, 6);
        let mapping = f.custody().join("tasks.txt");
        let both = fs::read_to_string(&mapping)
            .unwrap()
            .replace("held-out", "training");
        fs::write(&mapping, &both).unwrap();
        f.reject("suggest", SUGGEST);
        fs::write(
            &mapping,
            both.replacen(&to_hex(&f.leaf.kid()), &previous, 1),
        )
        .unwrap();
        if same_shape {
            assert_eq!(
                f.report("suggest", SUGGEST)["suggestion"]["successful_operations"],
                2
            );
        } else {
            f.reject("suggest", SUGGEST);
        }
    }
}

#[test]
fn simulated_scope_change_preserves_listing_unless_explicitly_removed() {
    let f = Fixture::scoped(MatchMode::PrefixSubtree, "src", 3);
    let mut g = f.prepare();
    fs::write(f.workspace.join("src/other"), "another").unwrap();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    g.submit_action(&f.action(2, "src/other")).unwrap();
    g.submit_action(&f.other_call(3, CallOperation::ListDirectory, "src", &[]))
        .unwrap();
    f.capture(&mut g, true);
    f.tasks(6, 9);
    assert_eq!(
        f.report("suggest", SUGGEST)["suggestion"]["candidate_leaf_mask"],
        3
    );
    assert_eq!(
        f.report("simulate", SIMULATE)["simulation"]["same_allow"],
        1
    );
    let path = f.dir.join("proposal.toml");
    let original = fs::read_to_string(&path).unwrap();
    assert!(original.contains("kind = \"1\""));
    fs::write(&path, original.replace("kind = \"1\"", "kind = \"2\"")).unwrap();
    f.reject("simulate", SIMULATE);
    let edit = |mask: u64| {
        fs::write(
            &path,
            original.replace("leaf_mask = \"3\"", &format!("leaf_mask = \"{mask}\"")),
        )
        .unwrap()
    };
    edit(1);
    assert_eq!(f.report("simulate", SIMULATE)["simulation"]["new_deny"], 1);
    for invalid in [0, 2, 4, 5, 8] {
        edit(invalid);
        f.reject("simulate", SIMULATE);
    }
}

#[test]
fn inventory_distinguishes_directories_from_files_and_infers_parents() {
    let f = Fixture::scoped(MatchMode::PrefixSubtree, "src", 3);
    let mut g = f.prepare();
    g.submit_action(&f.other_call(1, CallOperation::ListDirectory, "src", &[]))
        .unwrap();
    g.submit_action(&f.action(2, "src/data")).unwrap();
    f.capture(&mut g, true);
    f.tasks(3, 6);
    fs::write(
        f.dir.join("inventory"),
        "dir src\nsrc/data\nsrc/subtree/a\nsrc/subtree/b\n",
    )
    .unwrap();
    let args = [
        SUGGEST,
        &["--operation", "list_directory", "--inventory", "inventory"],
    ]
    .concat();
    let result = f.report("suggest", &args);
    assert_eq!(result["suggestion"]["additional_objects"], 0);
    fs::remove_file(f.dir.join("proposal.toml")).unwrap();
    fs::write(f.dir.join("inventory"), "src\nsrc/data\n").unwrap();
    f.reject("suggest", &args);
}

#[test]
fn subject_selection_does_not_hide_overlapping_tasks_in_other_roles() {
    let f = Fixture::new();
    let mut g = f.prepare();
    for seq in 1..=2 {
        g.submit_action(&f.action(seq, "src/data")).unwrap();
    }
    f.capture(&mut g, true);
    f.tasks(3, 6);
    let path = f.custody().join("tasks.txt");
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace("reviewer s2", "maintainer s2");
    fs::write(&path, text.replace(" 4 6 ", " 3 6 ")).unwrap();
    f.reject("suggest", SUGGEST);
    fs::write(&path, text).unwrap();
    let result = f.report("suggest", SUGGEST);
    assert_eq!(result["suggestion"]["successful_operations"], 1);
    assert_eq!(result["partition"]["selected"], "training");
    assert_eq!(result["partition"]["training_tasks"], 1);
    assert_eq!(result["partition"]["held_out_tasks"], 0);
    let sim_missing = f.invoke("simulate", SIMULATE);
    assert!(!sim_missing.status.success());
    assert!(
        String::from_utf8_lossy(&sim_missing.stderr)
            .contains("no held-out tasks mapped for subject (1 tasks in opposite partition)")
    );
}

#[test]
fn wider_candidate_retirement_and_missing_anchor_are_visible() {
    let f = Fixture::new();
    let mut g = f.prepare();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    g.submit_action(&f.action(2, "src/other")).unwrap();
    g.submit_revoke(&f.revoke()).unwrap();
    g.submit_action(&f.action(2, "src/other")).unwrap();
    f.capture(&mut g, true);
    f.tasks(3, 6);
    let suggested = f.report("suggest", SUGGEST);
    assert!(suggested["suggestion"]["additional_objects"].is_null());
    let path = f.dir.join("proposal.toml");
    let wider = fs::read_to_string(&path)
        .unwrap()
        .replace("exact", "prefix")
        .replace("src/data", "src");
    fs::write(&path, &wider).unwrap();
    let report = f.report("simulate", SIMULATE);
    let result = &report["simulation"];
    assert_eq!(result["expands_leaf_authority"], true);
    assert_eq!(result["new_allow"], 1);
    assert_eq!(result["decisions"][1]["independent_comparison"], true);
    assert_eq!(result["decisions"][1]["hypothetical_reason"], "Revoked");
    fs::write(&path, wider.replace("\"src\"", "\"outside\"")).unwrap();
    f.reject("simulate", SIMULATE);
    fs::write(&path, &wider).unwrap();
    let mapping = f.custody().join("tasks.txt");
    let original = fs::read_to_string(&mapping).unwrap();
    fs::write(
        &mapping,
        original.replace(&(f.now + 86400).to_string(), &(f.now - 1).to_string()),
    )
    .unwrap();
    f.reject("simulate", SIMULATE);
    fs::write(&mapping, original).unwrap();
    fs::remove_file(f.anchor()).unwrap();
    f.reject("simulate", SIMULATE);
}

#[test]
#[ignore = "runs a thousand signed submissions and full replay in the release acceptance suite"]
fn thousand_denials_do_not_expand_the_candidate() {
    let f = Fixture::new();
    let mut g = f.prepare();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    for _ in 0..1000 {
        assert_eq!(
            g.submit_action(&f.action(2, "src/other"))
                .unwrap()
                .decision
                .reason,
            ReasonCode::ResourceDenied
        );
    }
    g.submit_action(&f.action(2, "src/data")).unwrap();
    f.capture(&mut g, true);
    f.tasks(1003, 1006);
    let report = f.report("suggest", &[SUGGEST, &["--show-paths"]].concat());
    assert_eq!(report["suggestion"]["candidate_scope"], "src/data");
    assert_eq!(
        report["suggestion"]["excluded_by_log_index"]["denied"]
            .as_array()
            .unwrap()
            .len(),
        1000
    );
}

#[test]
fn denial_after_time_filter_retains_the_earlier_revocation() {
    let f = Fixture::new();
    let mut g = f.prepare();
    g.submit_revoke(&f.revoke()).unwrap();
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 1;
    std::thread::sleep(std::time::Duration::from_secs(1));
    let denied = g.submit_action(&f.action(1, "src/data")).unwrap();
    assert_eq!(denied.decision.reason, ReasonCode::Revoked);
    f.capture(&mut g, true);
    let r = f.report(
        "audit",
        &["--since", &start.to_string(), "--operation", "read_file"],
    );
    let rows = r["timeline"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0]["recorded_at"].as_u64().unwrap() < start);
    assert_eq!(rows[0]["grant"], rows[1]["grants"][1]);
    assert_eq!(rows[1]["previously_revoked"], true);
    assert_eq!(rows[0]["outside_time_filter"], true);
    assert_eq!(rows[1]["related_revocations"][0], 1);
    let op = rows[1]["operation_id"].as_str().unwrap();
    assert_eq!(
        f.report("audit", &["--operation-id", op])["timeline"][1]["reason"],
        "Revoked"
    );
    let grant = rows[0]["grant"].as_str().unwrap();
    assert_eq!(
        f.report("audit", &["--grant", grant, "--since", &start.to_string()])["timeline"],
        r["timeline"]
    );
    assert_eq!(
        f.report("audit", &["--path", "src/other"])["timeline"],
        serde_json::json!([])
    );
}

#[test]
fn invalid_signature_reports_its_source_even_outside_the_query() {
    let f = Fixture::new();
    let mut g = f.prepare();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    f.capture(&mut g, true);
    let mut log = fs::read(f.journal()).unwrap();
    let last_digit = log.iter().position(|&b| b == b'\n').unwrap() - 3;
    log[last_digit] = if log[last_digit] == b'0' { b'1' } else { b'0' };
    fs::write(f.journal(), log).unwrap();
    let result = f.invoke("audit", &["--path", "src/other"]);
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("audit.jsonl record 1")
    );
}

#[test]
fn unknown_outcome_does_not_count_as_demand() {
    use capgate_protocol::CheckpointRecordBody;
    let f = Fixture::scoped(MatchMode::PrefixSubtree, "src", 1);
    let mut g = f.prepare();
    fs::write(f.workspace.join("src/second"), "other").unwrap();
    g.submit_action(&f.action(1, "src/data")).unwrap();
    g.submit_action(&f.action(2, "src/second")).unwrap();
    f.capture(&mut g, true);
    let key = load_secret_key(&f.gateway).unwrap();
    let mut records = g.store().load_log_records().unwrap();
    let body = |i: usize| ParsedRecord::peek_header(&records[i]).unwrap().1;
    let mut exec = ExecRecordBody::decode_exact(&body(5)).unwrap();
    let mut cp = CheckpointRecordBody::decode_exact(&body(6)).unwrap();
    exec.outcome = ExecOutcome::Unknown;
    exec.output_digest = [0; 64];
    let (raw, hash) =
        capgate_crypto::sign_log_record(&key, RecordDomain::Exec, &exec.to_bytes()).unwrap();
    records[5] = raw;
    cp.head_record_hash = hash.into_bytes();
    cp.common.previous_record_hash = cp.head_record_hash;
    let (raw, hash) =
        capgate_crypto::sign_log_record(&key, RecordDomain::Checkpoint, &cp.to_bytes()).unwrap();
    records[6] = raw;
    let log: String = records
        .iter()
        .map(|raw| format!("{{\"record\":\"{}\"}}\n", to_hex(raw)))
        .collect();
    fs::write(f.anchor(), format!("7 {}\n", to_hex(hash.as_bytes()))).unwrap();
    fs::write(f.journal(), &log).unwrap();
    fs::write(
        f.custody().join("tasks.txt"),
        format!(
            "{}\nreviewer s1 login {} 1 6 {} {} passed training\n",
            capgate_sdk::policy::digest(log.as_bytes()),
            to_hex(&f.leaf.kid()),
            f.now - 60,
            f.now + 3600
        ),
    )
    .unwrap();
    let report = f.report("suggest", &[SUGGEST, &["--show-paths"]].concat());
    assert_eq!(report["suggestion"]["candidate_scope"], "src/data");
    assert_eq!(
        report["suggestion"]["excluded_by_log_index"]["unknown"][0],
        4
    );
}

#[test]
fn simulation_matches_the_live_candidate_on_identical_inputs() {
    // A baseline that is already minimal lets us compare with the *same*
    // authenticated decision (same keys, scope, clock, sequence and tombstones).
    let f = Fixture::scoped(MatchMode::PrefixSubtree, "src/auth", 1);
    let mut g = f.prepare();
    for path in ["src/auth/a", "src/auth/b", "src/authz/cookie"] {
        let file = f.workspace.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "fixture").unwrap();
    }
    for (seq, path) in [(1, "src/auth/a"), (2, "src/auth/b")] {
        assert_eq!(
            g.submit_action(&f.action(seq, path)).unwrap().outcome,
            Some(ExecOutcome::Succeeded)
        );
    }
    let sibling = g.submit_action(&f.action(3, "src/authz/cookie")).unwrap();
    assert_eq!(sibling.decision.reason, ReasonCode::ResourceDenied);
    let allowed = g.submit_action(&f.action(3, "src/auth/a")).unwrap();
    assert_eq!(allowed.decision.decision, DecisionKind::Allow);
    f.capture(&mut g, true);
    f.tasks(6, 10);
    drop(g);
    let inventory = || {
        fn walk(root: &std::path::Path, files: &mut std::collections::BTreeMap<PathBuf, String>) {
            for entry in fs::read_dir(root).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, files);
                } else {
                    files.insert(
                        path.clone(),
                        capgate_sdk::policy::digest(&fs::read(path).unwrap()),
                    );
                }
            }
        }
        let mut files = std::collections::BTreeMap::new();
        walk(&f.dir, &mut files);
        files
    };
    let before = inventory();
    let suggested = f.report("suggest", &[SUGGEST, &["--show-paths"]].concat());
    assert_eq!(suggested["suggestion"]["candidate_scope"], "src/auth");
    let result = f.report("simulate", SIMULATE);
    let sim = &result["simulation"];
    assert_eq!(sim["same_allow"], 1);
    assert_eq!(sim["same_deny"], 1);
    assert_eq!(sim["first_divergence"], Value::Null);
    let first = &sim["decisions"][0];
    assert_eq!(first["receipt"], to_hex(sibling.auth_receipt_id.as_bytes()));
    assert_eq!(first["hypothetical_reason"], first["recorded_reason"]);
    let mut after = inventory();
    assert!(after.remove(&f.dir.join("proposal.toml")).is_some());
    assert_eq!(before, after);
}

#[test]
fn verified_write_inputs_and_opt_in_write_policy_review_preserve_redaction() {
    let f = Fixture::scoped(MatchMode::PrefixSubtree, "src", 5);
    let mut g = f.prepare();
    fs::create_dir_all(f.workspace.join("src/sub")).unwrap();
    let payload = b"SENSITIVE_PAYLOAD_WRITE_V1";
    let w1 = g
        .submit_action(&f.other_call(1, CallOperation::WriteFile, "src/sub/a.txt", payload))
        .unwrap();
    let _w2 = g
        .submit_action(&f.other_call(2, CallOperation::WriteFile, "src/sub/b.txt", payload))
        .unwrap();
    // Held-out task writes outside `src/sub/*` (`src/root.txt`) to trigger a simulated new_deny!
    let _w3 = g
        .submit_action(&f.other_call(3, CallOperation::WriteFile, "src/root.txt", payload))
        .unwrap();
    f.capture(&mut g, true);

    let receipt_hex = to_hex(w1.auth_receipt_id.as_bytes());
    let candidate = f.dir.join("candidate_input.txt");
    fs::write(&candidate, payload).unwrap();
    let verified = f.report(
        "audit",
        &[
            "--input-for",
            &receipt_hex,
            "--input",
            "candidate_input.txt",
        ],
    );
    assert_eq!(verified["coverage"]["inputs_verified"], 1);
    assert_eq!(verified["coverage"]["outputs_verified"], 0);
    assert_eq!(verified["timeline"][0]["verified_supplied_input"], true);
    assert!(!verified.to_string().contains("SENSITIVE_PAYLOAD"));

    // Mismatched input bytes must fail closed without leaking the secret payload!
    fs::write(&candidate, b"WRONG_BYTES").unwrap();
    f.reject(
        "audit",
        &[
            "--input-for",
            &receipt_hex,
            "--input",
            "candidate_input.txt",
        ],
    );

    // Default policy suggest rejects write_file; --include-writes narrows `src` -> `src/sub`
    // and simulates the held-out write divergence on `src/root.txt`.
    f.tasks(6, 9);
    f.reject(
        "suggest",
        &[SUGGEST, &["--operation", "write_file"]].concat(),
    );
    let sug = f.report(
        "suggest",
        &[
            SUGGEST,
            &[
                "--operation",
                "write_file",
                "--include-writes",
                "--show-paths",
            ],
        ]
        .concat(),
    );
    assert_eq!(sug["suggestion"]["write_effects_included"], true);
    assert_eq!(sug["suggestion"]["candidate_scope"], "src/sub");
    assert_eq!(sug["suggestion"]["candidate_leaf_mask"], 5);

    // Simulating a write proposal without --include-writes fails closed.
    f.reject("simulate", SIMULATE);
    let sim = f.report("simulate", &[SIMULATE, &["--include-writes"]].concat());
    assert_eq!(sim["simulation"]["write_effects_included"], true);
    assert_eq!(sim["simulation"]["new_deny"], 1);
}
