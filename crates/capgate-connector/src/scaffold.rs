//! Connector file scaffolding (`capgate connector new`) and owner approval summaries (`Spec 0034 §1, §4.2`).

use crate::error::ConnectorError;
use crate::schema::{ConnectorBackend, ConnectorSpec, CountRule};
use crate::scrub::SCRUBBED_ENCODINGS;

/// Render a starter declarative `[http]` connector TOML file (`capgate connector new <name>`).
pub fn render_http_template(name: &str) -> Result<String, ConnectorError> {
    let probe = format!(
        "version = 1\nname = \"{name}\"\n\n\
[http]\norigin = \"https://api.example.com\"\ncredential = {{ name = \"api_key\", send = \"bearer\" }}\n\n\
[operation.action]\nid = 0\nresource = \"{{target}}\"\n\
fields = {{ target = \"id\", units = \"whole number\" }}\n\
count = {{ field = \"units\", unit = \"units\" }}\n\n\
[operation.action.send]\npost = \"/v1/actions\"\n\
header = {{ Idempotency-Key = \"{{key}}\" }}\n\
json = {{ target = \"{{target}}\", units = \"{{units}}\", capgate_key = \"{{key}}\" }}\n\
no_effect_status = [400, 404, 422]\n\n\
[operation.action.find]\nget = \"/v1/actions?target={{target}}\"\n\
in = \"items\"\n\
match = {{ units = \"{{units}}\", capgate_key = \"{{key}}\" }}\n"
    );
    let _ = ConnectorSpec::parse_bytes(probe.as_bytes())?;
    Ok(probe)
}

/// Render a starter subprocess `[program]` SDK connector TOML file (`capgate connector new <name> --sdk`).
pub fn render_sdk_template(name: &str) -> Result<String, ConnectorError> {
    let probe = format!(
        "version = 1\nname = \"{name}\"\n\n\
[program]\nrun = [\"node\", \"{name}.mjs\"]\ncredentials = [\"api_key\"]\n\n\
[operation.action]\nid = 0\nresource = \"{{target}}\"\n\
fields = {{ target = \"id\", units = \"whole number\" }}\n\
count = {{ field = \"units\", unit = \"units\" }}\n"
    );
    let _ = ConnectorSpec::parse_bytes(probe.as_bytes())?;
    Ok(probe)
}

/// Render a starter JavaScript `@capgate/sdk` script paired with `render_sdk_template`.
pub fn render_sdk_script_template(name: &str) -> String {
    format!(
        "import {{ connector }} from \"@capgate/sdk\";\n\n\
export default connector(\"{name}\", {{\n\
  async run({{ operation, fields, idempotencyKey, credentials }}) {{\n\
    // Perform the action using `idempotencyKey` and `credentials.api_key`.\n\
    return {{ status: \"succeeded\", data: {{ operation, target: fields.target, key: idempotencyKey }} }};\n\
  }},\n\
  async find({{ operation, fields, idempotencyKey, credentials }}) {{\n\
    // Read-only lookup for an uncertain previous attempt.\n\
    return {{ status: \"uncertain\" }};\n\
  }},\n\
}});\n"
    )
}

/// Render a plain-English owner review summary shown before `capgate connector add` (`§1, §4.2.6`).
pub fn render_owner_summary(spec: &ConnectorSpec) -> String {
    let mut lines = Vec::new();
    lines.push(spec.name().to_owned());
    match spec.backend() {
        ConnectorBackend::Http { origin, .. } => {
            lines.push(format!("  can contact     {}", origin.host));
        }
        ConnectorBackend::Program(prog) => {
            lines.push(format!("  runs program    {}", prog.run.join(" ")));
            lines.push(
                "  network note    this version does not restrict where a program connector connects"
                    .to_owned(),
            );
        }
    }
    let op_names: Vec<&str> = spec.operations().keys().map(String::as_str).collect();
    lines.push(format!("  can do          {}", op_names.join(", ")));
    let counts: Vec<String> = spec
        .operations()
        .values()
        .map(|op| match &op.count {
            CountRule::Field { field, unit } => format!("{field}, in {unit}"),
            CountRule::Fixed { amount, unit } => format!("{amount} {unit} per call"),
        })
        .collect();
    lines.push(format!("  counts          {}", counts.join("; ")));
    let creds = spec.declared_credentials();
    if creds.is_empty() {
        lines.push("  uses            no credentials".to_owned());
    } else {
        let joined = creds
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "  uses            credential {joined}, never shown to the agent (scrubbed in {})",
            SCRUBBED_ENCODINGS.join("/")
        ));
    }
    lines.join("\n")
}
