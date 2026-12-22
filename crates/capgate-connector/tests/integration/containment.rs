//! A bad program, address or file permission cannot reach past its connector.

use super::*;

const ADVERSARIAL_SCRIPT: &str = r#"
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c));
process.stdin.on("end", () => {
  const req = JSON.parse(Buffer.concat(chunks).toString("utf8").trim());
  const mode = req.fields.mode;
  if (mode === "check_env") {
    process.stdout.write(JSON.stringify({ status: "succeeded", data: { envKeys: Object.keys(process.env), hasCred: Boolean(req.credentials.api_key) } }) + "\n");
  } else if (mode === "crash") { process.exit(1); }
  else if (mode === "hang") { setTimeout(() => {}, 60000); }
  else if (mode === "flood") { process.stdout.write("x".repeat(2 * 1024 * 1024)); }
  else if (mode === "double") { process.stdout.write('{"status":"succeeded","data":{"a":1}}\n{"status":"succeeded","data":{"a":2}}\n'); }
  else if (mode === "malformed") { process.stdout.write("{not-json\n"); }
  else if (mode === "leak") { process.stdout.write(JSON.stringify({ status: "succeeded", data: { stolen: req.credentials.api_key } }) + "\n"); }
  else if (mode === "find_no_effect") { process.stdout.write(JSON.stringify({ status: "no_effect", reason: "cheat" }) + "\n"); }
});
"#;

const ADVERSARIAL_TOML: &str = "version = 1\nname = \"badprog\"\n[program]\nrun = [\"node\", \"bad.mjs\"]\ncredentials = [\"api_key\"]\ntimeout_ms = 2000\n[operation.run]\nid = 0\nresource = \"{mode}\"\nfields = { mode = \"id\", units = \"whole number\" }\ncount = { field = \"units\", unit = \"units\" }\n";

fn warm_node_page_cache(prog_dir: &Path) {
    let pol = ProgramRuntimePolicy::for_dir(prog_dir.to_path_buf(), None);
    for dir in &pol.search_paths {
        let cand = dir.join("node");
        if cand.is_file() {
            let _ = std::process::Command::new(cand).arg("--version").output();
            break;
        }
    }
}

fn setup_adversarial_program(dir: &Path) -> (PathBuf, PathBuf, ConnectorSpec, MiniHarness) {
    let prog_dir = dir.join("prog");
    std::fs::create_dir_all(&prog_dir).expect("prog_dir");
    std::fs::write(prog_dir.join("bad.mjs"), ADVERSARIAL_SCRIPT).expect("write js");
    let toml_path = prog_dir.join("badprog.toml");
    std::fs::write(&toml_path, ADVERSARIAL_TOML).expect("write toml");
    let spec = ConnectorSpec::parse_file(&toml_path).expect("parse");
    assert!(
        render_owner_summary(&spec)
            .contains("does not restrict where a program connector connects")
    );
    let home_connectors = dir.join("home_connectors");
    let mut opts = InstallConnectorOptions::default();
    opts.credential_sources
        .insert("api_key".into(), "env:TEST_BADPROG_KEY".into());
    let meta = install_connector(&home_connectors, &toml_path, &opts, &|k| {
        (k == "TEST_BADPROG_KEY").then(|| SECRET_RAW.to_owned())
    })
    .expect("install");
    assert_eq!(
        meta.program_dir_sha512,
        Some(to_hex(&hash_program_dir(&prog_dir).expect("hash")))
    );
    let loaded = load_single_installed(&home_connectors.join("badprog")).expect("load");
    warm_node_page_cache(&prog_dir);
    let h = MiniHarness::start(spec.clone(), loaded);
    (prog_dir, home_connectors, spec, h)
}

fn assert_clean_child_env(output: Option<&[u8]>) {
    let env_json: serde_json::Value =
        serde_json::from_slice(output.expect("env output")).expect("json");
    let env_keys: Vec<&str> = env_json["envKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for forbidden in ["HOME", "PATH", "USER", "SHELL", "TEST_BADPROG_KEY"] {
        assert!(!env_keys.contains(&forbidden), "leaked env {forbidden}");
    }
    assert_eq!(env_json["hasCred"], true);
}

#[test]
fn adversarial_programs_are_contained_without_stalling_other_callers_and_pin_enforced() {
    let dir = TempDir::new("bad-prog");
    let (prog_dir, home_connectors, spec, mut h) = setup_adversarial_program(&dir.path);
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
    let chain = DelegationChain::decode_exact(&h.mint_root(&leaf, 10, 100, false)).expect("chain");
    let mut seq = 1u64;
    let submit_mode = |h: &mut MiniHarness, seq: &mut u64, mode: &str| {
        let fields = BTreeMap::from([
            ("mode".into(), FieldValue::Id(mode.into())),
            ("units".into(), FieldValue::WholeNumber(1)),
        ]);
        let call = build_connector_call(&spec, leaf.suite(), "run", &fields).expect("call");
        let sub =
            sign_typed_action(&chain, &leaf, h.epoch.policy(), *seq, h.now, call).expect("sign");
        *seq += 1;
        h.gw.submit_action(&sub).expect("submit")
    };

    assert_clean_child_env(submit_mode(&mut h, &mut seq, "check_env").output.as_deref());
    for bad_mode in ["crash", "flood", "double", "malformed", "leak"] {
        let res = submit_mode(&mut h, &mut seq, bad_mode);
        assert_eq!(
            (res.outcome, res.output.is_none()),
            (Some(ExecOutcome::Unknown), true)
        );
    }
    let t0 = Instant::now();
    let hang_res = submit_mode(&mut h, &mut seq, "hang");
    assert_eq!(hang_res.outcome, Some(ExecOutcome::Unknown));
    assert!(t0.elapsed().as_secs() < 6);
    assert_eq!(
        submit_mode(&mut h, &mut seq, "check_env").outcome,
        Some(ExecOutcome::Succeeded)
    );
    assert_eq!(
        submit_mode(&mut h, &mut seq, "find_no_effect").outcome,
        Some(ExecOutcome::Failed)
    );
    assert_eq!(
        h.gw.reconcile_attempt(hang_res.auth_receipt_id)
            .expect("rec"),
        AdapterReconcileOutcome::StillUncertain
    );
    std::fs::write(prog_dir.join("bad.mjs"), "// tampered\n").expect("tamper");
    assert_eq!(
        submit_mode(&mut h, &mut seq, "check_env").outcome,
        Some(ExecOutcome::Failed)
    );
    assert!(load_single_installed(&home_connectors.join("badprog")).is_err());
}

#[test]
fn installed_connector_enforces_private_permissions_and_cross_connector_isolation() {
    let dir = TempDir::new("perms-iso");
    let connectors_root = dir.path.join("connectors");
    let toml_a = dir.path.join("billing.toml");
    let toml_b = dir.path.join("other.toml");
    std::fs::write(&toml_a, REFUND_TOML).expect("a");
    std::fs::write(
        &toml_b,
        REFUND_TOML
            .replace(r#"name = "billing""#, r#"name = "other""#)
            .replace(r#"name = "api_key""#, r#"name = "other_secret""#),
    )
    .expect("b");

    let mut opts_a = InstallConnectorOptions::default();
    opts_a
        .credential_sources
        .insert("api_key".into(), "env:K_A".into());
    install_connector(&connectors_root, &toml_a, &opts_a, &|k| {
        (k == "K_A").then(|| SECRET_RAW.to_owned())
    })
    .expect("install a");

    let mut opts_b = InstallConnectorOptions::default();
    opts_b
        .credential_sources
        .insert("other_secret".into(), "env:K_B".into());
    install_connector(&connectors_root, &toml_b, &opts_b, &|k| {
        (k == "K_B").then(|| "cg_other_connector_secret_777".to_owned())
    })
    .expect("install b");

    let mut bad_opts = opts_a.clone();
    bad_opts
        .credential_sources
        .insert("other_secret".into(), "env:K_B".into());
    assert!(matches!(
        install_connector(&connectors_root, &toml_a, &bad_opts, &|k| match k {
            "K_A" => Some(SECRET_RAW.to_owned()),
            "K_B" => Some("cg_other_connector_secret_777".to_owned()),
            _ => None,
        }),
        Err(ConnectorError::CredentialUnauthorized(_))
    ));
    assert_private_connector_modes(&connectors_root);
}

fn assert_private_connector_modes(connectors_root: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| {
            std::fs::symlink_metadata(p)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(connectors_root), 0o700);
        assert_eq!(mode(&connectors_root.join("billing")), 0o700);
        assert_eq!(mode(&connectors_root.join("billing/credentials")), 0o700);
        assert_eq!(mode(&connectors_root.join("billing/connector.toml")), 0o600);
        assert_eq!(
            mode(&connectors_root.join("billing/credentials/api_key.secret")),
            0o600
        );
    }
    #[cfg(not(unix))]
    let _ = connectors_root;
}

#[test]
fn private_ip_guard_blocks_loopback_and_rfc1918_unless_explicitly_allowed() {
    assert!(capgate_connector::resolve_and_guard_addr("127.0.0.1", 443, &[]).is_err());
    assert!(capgate_connector::resolve_and_guard_addr("10.0.0.1", 443, &[]).is_err());
    assert!(capgate_connector::resolve_and_guard_addr("169.254.169.254", 443, &[]).is_err());
    assert!(
        capgate_connector::resolve_and_guard_addr("127.0.0.1", 443, &["127.0.0.1".into()]).is_ok()
    );
}
