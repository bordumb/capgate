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
pub fn render_sdk_script_template(_name: &str) -> String {
    "import { conflict, connector, noEffect, succeeded, uncertain } from \"@capgate/sdk\";\n\n\
const ORIGIN = \"https://api.example.com\";\n\
const NO_EFFECT_STATUSES = new Set([400, 404, 422]);\n\n\
connector({\n\
  action: {\n\
    async send({ fields, key, credentials, http, timeoutMs }) {\n\
      const res = await http.requestJson({\n\
        origin: ORIGIN,\n\
        method: \"POST\",\n\
        path: \"/v1/actions\",\n\
        headers: {\n\
          Authorization: `Bearer ${credentials.api_key}`,\n\
          \"Idempotency-Key\": key,\n\
        },\n\
        body: { target: fields.target, units: fields.units, capgate_key: key },\n\
        timeoutMs,\n\
      });\n\
      if (res.status >= 200 && res.status <= 299) return succeeded(res.json ?? {});\n\
      if (NO_EFFECT_STATUSES.has(res.status)) return noEffect(`HTTP ${res.status}`);\n\
      return uncertain(`HTTP ${res.status}`);\n\
    },\n\
    async find({ fields, key, credentials, http, timeoutMs }) {\n\
      const res = await http.requestJson({\n\
        origin: ORIGIN,\n\
        method: \"GET\",\n\
        path: `/v1/actions?target=${encodeURIComponent(String(fields.target))}`,\n\
        headers: { Authorization: `Bearer ${credentials.api_key}` },\n\
        timeoutMs,\n\
      });\n\
      if (res.status < 200 || res.status > 299 || !res.json) return uncertain(`HTTP ${res.status}`);\n\
      const items = Array.isArray(res.json) ? res.json : (res.json.items ?? []);\n\
      const hits = items.filter((item) => item?.capgate_key === key);\n\
      if (hits.length === 0) return uncertain(\"not found\");\n\
      if (hits.length > 1) return conflict(\"multiple matches\");\n\
      if (hits[0].units !== fields.units) return conflict(\"amount mismatch\");\n\
      return succeeded(hits[0]);\n\
    },\n\
  },\n\
});\n"
        .to_owned()
}

/// Render a plain-English owner review summary shown before `capgate connector add` (`§1, §4.2.6`).
pub fn render_owner_summary(spec: &ConnectorSpec) -> String {
    let mut lines = Vec::new();
    lines.push(spec.name().to_owned());
    match spec.backend() {
        ConnectorBackend::Http { origin, .. } => {
            let mut hosts = vec![origin.host.as_str()];
            if let Some(login) = &origin.login
                && login.host != origin.host
            {
                hosts.push(&login.host);
            }
            lines.push(format!("  can contact     {}", hosts.join(", ")));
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
