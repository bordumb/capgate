//! What a connector file may say.

use super::*;

const ZERO_COST_TOML: &str = "version = 1\nname = \"zero\"\n[program]\nrun = [\"node\", \"a.mjs\"]\n[operation.do_it]\nid = 0\nresource = \"{id}\"\nfields = { id = \"id\" }\ncount = { fixed = 0, unit = \"units\" }\n";
const DUP_ID_TOML: &str = "version = 1\nname = \"dup\"\n[program]\nrun = [\"node\", \"a.mjs\"]\n[operation.a]\nid = 2\nresource = \"{x}\"\nfields = { x = \"id\" }\ncount = { fixed = 1, unit = \"u\" }\n[operation.b]\nid = 2\nresource = \"{x}\"\nfields = { x = \"id\" }\ncount = { fixed = 1, unit = \"u\" }\n";
const KEY_FIELD_TOML: &str = "version = 1\nname = \"badkey\"\n[program]\nrun = [\"node\", \"a.mjs\"]\n[operation.a]\nid = 0\nresource = \"{key}\"\nfields = { key = \"id\" }\ncount = { fixed = 1, unit = \"u\" }\n";

#[test]
fn schema_rejects_malformed_and_unsafe_connector_definitions() {
    assert!(
        ConnectorSpec::parse_bytes(format!("{REFUND_TOML}\nextra_magic = 1\n").as_bytes()).is_err()
    );
    assert!(matches!(
        ConnectorSpec::parse_bytes(ZERO_COST_TOML.as_bytes()),
        Err(ConnectorError::ZeroCost)
    ));
    assert!(
        ConnectorSpec::parse_bytes(
            format!("{REFUND_TOML}\n[program]\nrun = [\"node\", \"x.mjs\"]\n").as_bytes()
        )
        .is_err()
    );
    assert!(
        ConnectorSpec::parse_bytes(REFUND_TOML.replace("https://", "http://").as_bytes()).is_err()
    );
    let no_key = REFUND_TOML.replace(r#""metadata.capgate" = "{key}""#, r#""status" = "ok""#);
    assert!(ConnectorSpec::parse_bytes(no_key.as_bytes()).is_err());
    assert!(ConnectorSpec::parse_bytes(DUP_ID_TOML.as_bytes()).is_err());
    assert!(ConnectorSpec::parse_bytes(KEY_FIELD_TOML.as_bytes()).is_err());
}

#[test]
fn core_and_connector_crates_contain_zero_service_or_domain_vocabulary() {
    // Spec 0000 & Spec 0034 §3: No Stripe or Kubernetes names in core or connector engine crates.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_root = manifest_dir.parent().expect("crates dir");
    let forbidden = [
        "stripe",
        "kubernetes",
        "kubectl",
        "k8s",
        "refund",
        "deployment_restart",
    ];
    let dirs = [
        crates_root.join("capgate-protocol/src"),
        crates_root.join("capgate-crypto/src"),
        crates_root.join("capgate-runtime/src"),
        crates_root.join("capgate-sdk/src"),
        crates_root.join("capgate-connector/src"),
    ];
    for dir in dirs {
        scan_dir_for_forbidden(&dir, &forbidden);
    }
}

fn scan_dir_for_forbidden(dir: &Path, forbidden: &[&str]) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            scan_dir_for_forbidden(&path, forbidden);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = std::fs::read_to_string(&path)
                .expect("read rs")
                .to_ascii_lowercase();
            for tok in forbidden {
                assert!(
                    !text.contains(tok),
                    "domain vocabulary '{tok}' leaked into core/connector file '{}'",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn url_path_placeholders_neutralize_dot_segment_traversal() {
    let f_dot = BTreeMap::from([("label".into(), FieldValue::Text(".".into()))]);
    let f_dotdot = BTreeMap::from([("label".into(), FieldValue::Text("..".into()))]);
    assert_eq!(
        encode_request_target("/v1/items/{label}/archive", &f_dot, None).expect("dot"),
        "/v1/items/%2E/archive"
    );
    assert_eq!(
        encode_request_target("/v1/items/{label}/archive", &f_dotdot, None).expect("dotdot"),
        "/v1/items/%2E%2E/archive"
    );
    assert_eq!(
        encode_request_target("/v1/items/.{label}/archive", &f_dot, None).expect("combo"),
        "/v1/items/%2E%2E/archive"
    );
}

#[test]
fn program_runtime_policy_constructor_works_for_directory() {
    let dir = TempDir::new("pol");
    let pol = ProgramRuntimePolicy::for_dir(dir.path.clone(), None);
    assert_eq!(pol.program_dir, dir.path);
}
