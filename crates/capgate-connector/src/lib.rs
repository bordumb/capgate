//! Domain-blind declarative HTTP and subprocess SDK connector engine (`Spec 0034`).

pub mod call;
pub mod error;
pub mod http_engine;
mod http_transport;
mod login;
pub mod mcp_tools;
pub mod pin;
pub mod program_engine;
pub mod registry;
pub mod scaffold;
pub mod schema;
pub mod scrub;
pub mod store;
pub mod test_harness;
pub mod tls;
pub mod toml_parse;

pub use call::{
    FieldValue, VerifiedConnectorCall, build_connector_call, decode_and_verify_call,
    offline_cost_verifier, parse_json_fields, peek_connector_name, render_resource_path,
    substitute_single_pass, validate_fields_and_cost,
};
pub use error::{
    ConnectorError, MAX_CONNECTOR_FILE_BYTES, MAX_HTTP_REQUEST_BYTES, MAX_REPLY_BYTES,
    MAX_RESOURCE_PATH_BYTES, NAMESPACE_CONNECTOR,
};
pub use http_engine::{encode_form_body, encode_request_target};
pub use http_transport::HttpResponse;
pub use mcp_tools::ConnectorMcpTools;
pub use pin::{ProgramRuntimePolicy, ProgramTestTransport, hash_program_dir};
pub use program_engine::{SDK_PROTOCOL_V1, execute_program_call, reconcile_program_call};
pub use registry::{ConnectorAdapter, LoadedConnector};
pub use scaffold::{
    render_http_template, render_owner_summary, render_sdk_script_template, render_sdk_template,
};
pub use schema::{
    ConnectorBackend, ConnectorSpec, CountRule, FieldType, HttpCheckSpec, HttpCredentialPlacement,
    HttpCredentialSpec, HttpFindSpec, HttpLoginSpec, HttpMethod, HttpOperationSteps,
    HttpOriginSpec, HttpSendBody, HttpSendSpec, OperationSpec, ProgramSpec,
};
pub use scrub::{CredentialStore, SCRUBBED_ENCODINGS, SecretValue, check_secret_absent};
pub use store::{
    InstallConnectorOptions, InstalledConnectorMeta, install_connector, load_installed_connectors,
    load_single_installed,
};
pub use test_harness::{
    ConnectorCheckRow, ConnectorExamples, ConnectorTestReport, FakeFault, FakeTlsService,
    OperationExample, RecordedRequest, load_examples_for, run_connector_test_suite,
    run_connector_test_suite_in_dir,
};
pub use tls::{
    EphemeralLocalTls, HttpRuntimePolicy, build_client_config, generate_local_test_tls,
    is_disallowed_ip, resolve_and_guard_addr,
};
pub use toml_parse::{TomlValue, parse_toml};
