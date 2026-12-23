//! Short-lived logins for declarative connectors (`Spec 0034 §3.3`).
//!
//! Exchanges the owner's long-lived secret for an access token (RFC 6749 §5.1) before each
//! operation. The token is held for that operation only and is never stored.

use crate::call::substitute_single_pass;
use crate::error::ConnectorError;
use crate::http_transport::{HttpTransport, pct_encode_rfc3986, validate_header_value};
use crate::schema::{HttpLoginSpec, HttpMethod};
use crate::scrub::{CredentialStore, SecretValue};
use serde_json::Value;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Log in and return a new access token. Errors never repeat the reply, which may hold secrets.
pub(crate) fn fetch_access_token(
    login: &HttpLoginSpec,
    creds: &CredentialStore,
    transport: &HttpTransport<'_>,
) -> Result<SecretValue, ConnectorError> {
    let body = encode_login_form(login, creds)?;
    let headers = BTreeMap::from([
        ("Accept".to_owned(), "application/json".to_owned()),
        (
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
    ]);
    let resp = transport.send(
        (login.host.as_str(), login.port),
        HttpMethod::Post,
        &login.path,
        &headers,
        Some(body.as_bytes()),
    )?;
    let reply = Zeroizing::new(resp.body);
    if !(200..=299).contains(&resp.status) {
        return Err(ConnectorError::LoginRefused(format!(
            "HTTP {}",
            resp.status
        )));
    }
    parse_token_reply(&reply)
}

fn encode_login_form(
    login: &HttpLoginSpec,
    creds: &CredentialStore,
) -> Result<Zeroizing<String>, ConnectorError> {
    let declared: Vec<&str> = login.credentials.iter().map(String::as_str).collect();
    let mut body = Zeroizing::new(String::new());
    for (name, template) in &login.form {
        let value = Zeroizing::new(substitute_single_pass(template, |cred| {
            let secret = creds.get_declared(&declared, cred).ok()?;
            secret.as_utf8().ok().map(str::to_owned)
        })?);
        if !body.is_empty() {
            body.push('&');
        }
        body.push_str(&pct_encode_rfc3986(name));
        body.push('=');
        body.push_str(&Zeroizing::new(pct_encode_rfc3986(&value)));
    }
    Ok(body)
}

fn parse_token_reply(reply: &[u8]) -> Result<SecretValue, ConnectorError> {
    let unusable = |why: &str| ConnectorError::LoginRefused(why.to_owned());
    let json: Value =
        serde_json::from_slice(reply).map_err(|_| unusable("the reply is not valid JSON"))?;
    // The token type is required by RFC 6749, but some services leave it out.
    if let Some(kind) = json.get("token_type")
        && !kind
            .as_str()
            .is_some_and(|k| k.eq_ignore_ascii_case("bearer"))
    {
        return Err(unusable("the reply holds another kind of token"));
    }
    let token = json
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| unusable("the reply holds no access token"))?;
    validate_header_value("Authorization", token)?;
    SecretValue::new(token.as_bytes().to_vec())
}
