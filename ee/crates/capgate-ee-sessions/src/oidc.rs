//! Cryptographic OIDC / signed identity-assertion admission with pinned offline trust,
//! `cnf.kid == leaf_kid` Proof-of-Possession, monotonic `clock_hwm` bounds, and server-pinned
//! [`RoleCeiling`] enforcement (`EE Spec 0003 §3.3`).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use capgate_crypto::{KeyPair, verify_broker_record};
use capgate_protocol::{
    CanonicalName, DelegationChain, Deployment, EncodedKey, MAX_QUOTA_SLOTS, MatchMode,
    ParsedSignedHop, QuotaLimit, Reader, ResourceScope, SuiteId, carve_out_rule_contains,
    parse_lower_hex, to_hex,
};
use capgate_runtime::RuntimeError;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const OIDC_ASSERTION_ROLE: &[u8] = b"capgate/ee/oidc-assertion/v1";
const MAX_ASSERTION_BYTES: usize = 128 * 1024;
const MAX_TOKEN_LIFETIME_CEILING_S: u64 = 86_400;
const FORBIDDEN_JWS_HEADERS: &[&str] = &["jku", "jwk", "x5u", "x5c", "crit"];
const POLICY_ROOT_KEYS: &[&str] = &[
    "issuer",
    "required_audience",
    "max_token_lifetime_s",
    "issuer_keys",
    "role_ceilings",
];
const ROLE_CEILING_KEYS: &[&str] = &[
    "allowed_namespaces",
    "allowed_scopes",
    "allowed_ops_mask",
    "max_ttl_s",
    "quota_ceilings",
];
const SCOPE_OBJ_KEYS: &[&str] = &["kind", "match_mode", "path"];
const QUOTA_OBJ_KEYS: &[&str] = &["slot", "max_per_call", "max_total"];

/// Server-pinned authority ceiling for an enterprise OIDC group or role (`EE Spec 0003 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleCeiling {
    allowed_namespaces: BTreeSet<u16>,
    allowed_scopes: Vec<ResourceScope>,
    allowed_ops_mask: u64,
    max_ttl_s: u64,
    quota_ceilings: [Option<(u64, u64)>; MAX_QUOTA_SLOTS],
}

impl RoleCeiling {
    pub fn new(
        allowed_namespaces: BTreeSet<u16>,
        allowed_scopes: Vec<ResourceScope>,
        allowed_ops_mask: u64,
        max_ttl_s: u64,
        quota_ceilings: [Option<(u64, u64)>; MAX_QUOTA_SLOTS],
    ) -> Result<Self, RuntimeError> {
        if allowed_namespaces.is_empty()
            || allowed_scopes.is_empty()
            || allowed_ops_mask == 0
            || max_ttl_s == 0
        {
            return Err(RuntimeError::Conflict(
                "RoleCeiling requires non-empty namespaces, scopes, ops mask, and max_ttl_s > 0",
            ));
        }
        for slot in quota_ceilings.into_iter().flatten() {
            if slot.0 == 0 || slot.1 == 0 || slot.0 > slot.1 {
                return Err(RuntimeError::Conflict(
                    "RoleCeiling quota bound requires 0 < max_per_call <= max_total",
                ));
            }
        }
        Ok(Self {
            allowed_namespaces,
            allowed_scopes,
            allowed_ops_mask,
            max_ttl_s,
            quota_ceilings,
        })
    }

    pub fn allows_chain_and_lease(
        &self,
        chain: &DelegationChain,
        effective_now: u64,
        lease_expires_at: u64,
    ) -> bool {
        if verify_chain_monotonic_and_lease_bounds(chain, effective_now, lease_expires_at).is_err()
        {
            return false;
        }
        let Some(last) = chain.hops().last() else {
            return false;
        };
        let leaf = last.body();
        if !self.allowed_namespaces.contains(&last.namespace_id()) {
            return false;
        }
        if (leaf.mask & !self.allowed_ops_mask) != 0 {
            return false;
        }
        let scope_ok = self
            .allowed_scopes
            .iter()
            .any(|ceil_sc| carve_out_rule_contains(ceil_sc, &[], &leaf.scope, last.excludes()));
        if !scope_ok {
            return false;
        }
        if (leaf.exp - leaf.not_before) > self.max_ttl_s
            || (lease_expires_at - effective_now) > self.max_ttl_s
        {
            return false;
        }
        self.quotas_cover_chain(chain.hops())
    }

    fn quotas_cover_chain(&self, hops: &[ParsedSignedHop]) -> bool {
        let eff = effective_chain_quotas(hops);
        for (slot, ceil_opt) in self.quota_ceilings.iter().enumerate() {
            if let Some((ceil_per_call, ceil_total)) = ceil_opt {
                let Some((chain_per_call, chain_total)) = eff[slot] else {
                    return false;
                };
                if chain_per_call > *ceil_per_call || chain_total > *ceil_total {
                    return false;
                }
            }
        }
        true
    }
}

fn verify_chain_monotonic_and_lease_bounds(
    chain: &DelegationChain,
    effective_now: u64,
    lease_expires_at: u64,
) -> Result<(), RuntimeError> {
    let hops = chain.hops();
    let Some(first) = hops.first() else {
        return Err(RuntimeError::Conflict("empty delegation chain"));
    };
    let root_ns = first.namespace_id();
    let fb = first.body();
    if fb.mask == 0 || fb.not_before >= fb.exp {
        return Err(RuntimeError::Conflict(
            "invalid root hop mask or temporal window",
        ));
    }
    let mut eff_caps = fb.mask;
    let (mut max_nb, mut min_exp) = (fb.not_before, fb.exp);
    let (mut parent_inc, mut parent_ex, mut parent_q) =
        (fb.scope, first.excludes(), first.quotas());
    let mut parent_can_del = fb.can_delegate;
    for hop in &hops[1..] {
        let b = hop.body();
        if !parent_can_del
            || hop.namespace_id() != root_ns
            || b.mask == 0
            || (b.mask & !eff_caps) != 0
            || b.not_before >= b.exp
            || b.not_before < max_nb
            || b.exp > min_exp
            || !carve_out_rule_contains(&parent_inc, parent_ex, &b.scope, hop.excludes())
            || !quotas_narrow_parent(parent_q, hop.quotas())
        {
            return Err(RuntimeError::Conflict(
                "delegation chain violates monotonic hop-by-hop attenuation",
            ));
        }
        eff_caps &= b.mask;
        max_nb = b.not_before;
        min_exp = b.exp;
        parent_inc = b.scope;
        parent_ex = hop.excludes();
        parent_q = hop.quotas();
        parent_can_del = b.can_delegate;
    }
    if effective_now < max_nb
        || effective_now >= min_exp
        || lease_expires_at <= effective_now
        || lease_expires_at > min_exp
    {
        return Err(RuntimeError::Conflict(
            "chain or session lease_expires_at invalid at effective_now",
        ));
    }
    Ok(())
}

fn quotas_narrow_parent(parent_quotas: &[QuotaLimit], child_quotas: &[QuotaLimit]) -> bool {
    parent_quotas.iter().all(|pq| {
        child_quotas.iter().any(|cq| {
            cq.slot_id() == pq.slot_id()
                && cq.max_per_call() <= pq.max_per_call()
                && cq.max_total() <= pq.max_total()
        })
    })
}

fn effective_chain_quotas(hops: &[ParsedSignedHop]) -> [Option<(u64, u64)>; MAX_QUOTA_SLOTS] {
    let mut eff: [Option<(u64, u64)>; MAX_QUOTA_SLOTS] = [None; MAX_QUOTA_SLOTS];
    for hop in hops {
        for q in hop.quotas() {
            let slot = &mut eff[q.slot_id() as usize];
            *slot = match *slot {
                Some((pc, tot)) => Some((pc.min(q.max_per_call()), tot.min(q.max_total()))),
                None => Some((q.max_per_call(), q.max_total())),
            };
        }
    }
    eff
}

/// Offline-pinned enterprise identity issuer configuration (`EE Spec 0003 §3.3`).
/// Performs zero network I/O during admission.
#[derive(Debug, Clone)]
pub struct OidcIssuerPolicy {
    issuer: String,
    required_audience: CanonicalName,
    max_token_lifetime_s: u64,
    issuer_keys: BTreeMap<CanonicalName, EncodedKey>,
    role_ceilings: BTreeMap<CanonicalName, RoleCeiling>,
}

impl OidcIssuerPolicy {
    pub fn new(
        issuer: impl Into<String>,
        required_audience: CanonicalName,
        max_token_lifetime_s: u64,
        issuer_keys: BTreeMap<CanonicalName, EncodedKey>,
        role_ceilings: BTreeMap<CanonicalName, RoleCeiling>,
    ) -> Result<Self, RuntimeError> {
        let iss = issuer.into();
        if iss.trim().is_empty() || iss.len() > 256 || iss.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(RuntimeError::Conflict(
                "OidcIssuerPolicy issuer must be 1..=256 printable UTF-8 bytes",
            ));
        }
        if max_token_lifetime_s == 0 || max_token_lifetime_s > MAX_TOKEN_LIFETIME_CEILING_S {
            return Err(RuntimeError::Conflict(
                "OidcIssuerPolicy max_token_lifetime_s must fall within 1..=86400",
            ));
        }
        if issuer_keys.is_empty() || issuer_keys.values().any(|k| !k.suite.is_base_suite()) {
            return Err(RuntimeError::Conflict(
                "OidcIssuerPolicy requires >= 1 base-suite pinned issuer verification key",
            ));
        }
        if role_ceilings.is_empty() {
            return Err(RuntimeError::Conflict(
                "OidcIssuerPolicy requires >= 1 configured RoleCeiling",
            ));
        }
        Ok(Self {
            issuer: iss,
            required_audience,
            max_token_lifetime_s,
            issuer_keys,
            role_ceilings,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn required_audience(&self) -> &CanonicalName {
        &self.required_audience
    }

    /// Load a pinned [`OidcIssuerPolicy`] from JSON configuration bytes (zero network fetches),
    /// rejecting unknown JSON fields at every object level fail-closed.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, RuntimeError> {
        let doc: Value = serde_json::from_slice(raw)
            .map_err(|_| RuntimeError::Conflict("invalid JSON in OIDC issuer policy"))?;
        let root_obj = require_allowed_object(&doc, POLICY_ROOT_KEYS)?;
        let _ = root_obj;
        let iss = req_json_str(&doc, "issuer")?;
        let aud = CanonicalName::parse(req_json_str(&doc, "required_audience")?)?;
        let max_ttl = req_json_u64(&doc, "max_token_lifetime_s")?;
        let keys = parse_policy_issuer_keys(&doc)?;
        let roles = parse_policy_role_ceilings(&doc)?;
        Self::new(iss, aud, max_ttl, keys, roles)
    }
}

fn require_allowed_object<'a>(
    val: &'a Value,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, RuntimeError> {
    let obj = val.as_object().ok_or(RuntimeError::Conflict(
        "expected JSON object in OIDC policy",
    ))?;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(RuntimeError::Conflict(
                "unknown or unrecognized JSON field in OIDC policy",
            ));
        }
    }
    Ok(obj)
}

fn parse_policy_issuer_keys(
    doc: &Value,
) -> Result<BTreeMap<CanonicalName, EncodedKey>, RuntimeError> {
    let obj = doc
        .get("issuer_keys")
        .and_then(Value::as_object)
        .ok_or(RuntimeError::Conflict(
            "OIDC policy missing issuer_keys object",
        ))?;
    let mut out = BTreeMap::new();
    for (kid_raw, hex_val) in obj {
        let kid = CanonicalName::parse(kid_raw)?;
        let pk_hex = hex_val
            .as_str()
            .ok_or(RuntimeError::Conflict("OIDC issuer key must be hex string"))?;
        let pk_bytes = parse_lower_hex(pk_hex)?;
        let mut r = Reader::new(&pk_bytes);
        let pk = EncodedKey::decode(&mut r)?;
        r.finish()?;
        out.insert(kid, pk);
    }
    Ok(out)
}

fn parse_policy_role_ceilings(
    doc: &Value,
) -> Result<BTreeMap<CanonicalName, RoleCeiling>, RuntimeError> {
    let obj = doc
        .get("role_ceilings")
        .and_then(Value::as_object)
        .ok_or(RuntimeError::Conflict(
            "OIDC policy missing role_ceilings object",
        ))?;
    let mut out = BTreeMap::new();
    for (role_raw, val) in obj {
        let role = CanonicalName::parse(role_raw)?;
        out.insert(role, parse_single_role_ceiling(val)?);
    }
    Ok(out)
}

fn parse_single_role_ceiling(val: &Value) -> Result<RoleCeiling, RuntimeError> {
    let _ = require_allowed_object(val, ROLE_CEILING_KEYS)?;
    let ns_set = parse_json_namespaces(val)?;
    let sc_arr =
        val.get("allowed_scopes")
            .and_then(Value::as_array)
            .ok_or(RuntimeError::Conflict(
                "role ceiling missing allowed_scopes",
            ))?;
    let mut scopes = Vec::with_capacity(sc_arr.len());
    for s in sc_arr {
        scopes.push(parse_json_role_scope(s)?);
    }
    let ops = req_json_u64(val, "allowed_ops_mask")?;
    let max_ttl = req_json_u64(val, "max_ttl_s")?;
    let quotas = parse_json_quota_ceilings(val.get("quota_ceilings"))?;
    RoleCeiling::new(ns_set, scopes, ops, max_ttl, quotas)
}

fn parse_json_namespaces(val: &Value) -> Result<BTreeSet<u16>, RuntimeError> {
    let ns_arr = val
        .get("allowed_namespaces")
        .and_then(Value::as_array)
        .ok_or(RuntimeError::Conflict(
            "role ceiling missing allowed_namespaces",
        ))?;
    let mut ns_set = BTreeSet::new();
    for n in ns_arr {
        let v = n
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .ok_or(RuntimeError::Conflict(
                "invalid namespace_id in role ceiling",
            ))?;
        ns_set.insert(v);
    }
    Ok(ns_set)
}

fn parse_json_role_scope(val: &Value) -> Result<ResourceScope, RuntimeError> {
    match val {
        Value::String(spec) => parse_prefixed_scope_str(spec),
        Value::Object(_) => {
            let _ = require_allowed_object(val, SCOPE_OBJ_KEYS)?;
            let kind = req_json_str(val, "kind")?;
            let mode = match val.get("match_mode") {
                None => MatchMode::PrefixSubtree,
                Some(m) => parse_match_mode_str(
                    m.as_str()
                        .ok_or(RuntimeError::Conflict("match_mode must be string"))?,
                )?,
            };
            build_typed_scope(kind, mode, req_json_str(val, "path")?)
        }
        _ => Err(RuntimeError::Conflict(
            "role ceiling scope must be prefixed string or structured object",
        )),
    }
}

fn parse_prefixed_scope_str(spec: &str) -> Result<ResourceScope, RuntimeError> {
    if let Some(rest) = spec.strip_prefix("fs:exact:") {
        return Ok(ResourceScope::parse_fs(MatchMode::Exact, rest)?);
    }
    if let Some(rest) = spec.strip_prefix("fs:prefix:") {
        return Ok(ResourceScope::parse_fs(MatchMode::PrefixSubtree, rest)?);
    }
    if let Some(rest) = spec.strip_prefix("fs:") {
        return Ok(ResourceScope::parse_fs(MatchMode::PrefixSubtree, rest)?);
    }
    if let Some(rest) = spec.strip_prefix("resource:exact:") {
        return Ok(ResourceScope::parse_resource(MatchMode::Exact, rest)?);
    }
    if let Some(rest) = spec.strip_prefix("resource:prefix:") {
        return Ok(ResourceScope::parse_resource(
            MatchMode::PrefixSubtree,
            rest,
        )?);
    }
    if let Some(rest) = spec.strip_prefix("resource:") {
        return Ok(ResourceScope::parse_resource(
            MatchMode::PrefixSubtree,
            rest,
        )?);
    }
    Err(RuntimeError::Conflict(
        "scope string must specify explicit kind prefix (fs:<path> or resource:<path>)",
    ))
}

fn parse_match_mode_str(raw: &str) -> Result<MatchMode, RuntimeError> {
    match raw {
        "prefix" => Ok(MatchMode::PrefixSubtree),
        "exact" => Ok(MatchMode::Exact),
        _ => Err(RuntimeError::Conflict(
            "invalid scope match_mode (expected prefix|exact)",
        )),
    }
}

fn build_typed_scope(
    kind: &str,
    mode: MatchMode,
    path: &str,
) -> Result<ResourceScope, RuntimeError> {
    match kind {
        "fs" => Ok(ResourceScope::parse_fs(mode, path)?),
        "resource" => Ok(ResourceScope::parse_resource(mode, path)?),
        _ => Err(RuntimeError::Conflict(
            "invalid scope kind (expected fs|resource)",
        )),
    }
}

fn parse_json_quota_ceilings(
    opt_val: Option<&Value>,
) -> Result<[Option<(u64, u64)>; MAX_QUOTA_SLOTS], RuntimeError> {
    let mut out: [Option<(u64, u64)>; MAX_QUOTA_SLOTS] = [None; MAX_QUOTA_SLOTS];
    let Some(val) = opt_val else {
        return Ok(out);
    };
    let arr = val.as_array().ok_or(RuntimeError::Conflict(
        "quota_ceilings must be a JSON array",
    ))?;
    for entry in arr {
        let _ = require_allowed_object(entry, QUOTA_OBJ_KEYS)?;
        let slot_u64 = req_json_u64(entry, "slot")?;
        let slot = usize::try_from(slot_u64)
            .ok()
            .filter(|&idx| idx < MAX_QUOTA_SLOTS)
            .ok_or(RuntimeError::Conflict("quota_ceilings slot out of range"))?;
        if out[slot].is_some() {
            return Err(RuntimeError::Conflict(
                "duplicate slot in role ceiling quota_ceilings",
            ));
        }
        let max_pc = req_json_u64(entry, "max_per_call")?;
        let max_tot = req_json_u64(entry, "max_total")?;
        out[slot] = Some((max_pc, max_tot));
    }
    Ok(out)
}

/// Verified principal identity and role bindings extracted from a valid OIDC PoP assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcIdentity {
    issuer: String,
    subject: CanonicalName,
    verified_roles: Vec<CanonicalName>,
    bound_leaf_kid: [u8; 32],
    not_before: u64,
    expires_at: u64,
}

impl VerifiedOidcIdentity {
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn subject(&self) -> &CanonicalName {
        &self.subject
    }
    pub fn verified_roles(&self) -> &[CanonicalName] {
        &self.verified_roles
    }
    pub fn bound_leaf_kid(&self) -> &[u8; 32] {
        &self.bound_leaf_kid
    }
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Stateless cryptographic verifier for offline-pinned enterprise OIDC PoP assertions.
pub struct OidcPrincipalVerifier;

impl OidcPrincipalVerifier {
    /// Verify a compact signed OIDC assertion (`<header_b64url>.<claims_b64url>.<sig_b64url>`)
    /// against `policy`, `deployment`, monotonic `(now, clock_hwm)`, `expected_leaf_kid` (`cnf.kid`),
    /// and the presented `chain`'s hop-by-hop attenuation, scope/ops/TTL, and quota bounds.
    pub fn verify_session_admission(
        policy: &OidcIssuerPolicy,
        token: &str,
        deployment: &Deployment,
        chain: &DelegationChain,
        expected_leaf_kid: &[u8; 32],
        lease_expires_at: u64,
        (now, clock_hwm): (u64, u64),
    ) -> Result<VerifiedOidcIdentity, RuntimeError> {
        if now < clock_hwm {
            return Err(RuntimeError::Clock(
                "OIDC admission clock rollback below deployment clock_hwm",
            ));
        }
        if policy.required_audience != deployment.audience {
            return Err(RuntimeError::Conflict(
                "OIDC policy required_audience disagrees with deployment.audience",
            ));
        }
        let effective_now = now.max(clock_hwm);
        verify_chain_monotonic_and_lease_bounds(chain, effective_now, lease_expires_at)?;
        let (signing_input, header, claims, sig) = parse_compact_jws(token)?;
        verify_header_and_signature(policy, &header, signing_input, &sig)?;
        let (sub, nbf, exp) = verify_core_claims(
            policy,
            &claims,
            deployment,
            expected_leaf_kid,
            effective_now,
        )?;
        let verified_roles = verify_roles_and_chain_ceiling(
            policy,
            &claims,
            chain,
            effective_now,
            lease_expires_at,
        )?;
        Ok(VerifiedOidcIdentity {
            issuer: policy.issuer.clone(),
            subject: sub,
            verified_roles,
            bound_leaf_kid: *expected_leaf_kid,
            not_before: nbf,
            expires_at: exp,
        })
    }
}

/// Parameters for minting a canonical PoP-bound OIDC identity assertion in offline tests and CLIs.
pub struct OidcAssertionClaims<'a> {
    pub issuer_key_id: &'a CanonicalName,
    pub issuer: &'a str,
    pub subject: &'a CanonicalName,
    pub audience: &'a str,
    pub leaf_kid: &'a [u8; 32],
    pub roles: &'a [CanonicalName],
    pub issued_at: u64,
    pub not_before: u64,
    pub expires_at: u64,
}

/// Mint a signed compact OIDC PoP assertion (`at+jwt`) under `issuer_key` (`CAPGATE-BROKER-RECORD-V1\0`
/// domain-separated role `b"capgate/ee/oidc-assertion/v1"`).
pub fn mint_signed_oidc_assertion(
    issuer_key: &KeyPair,
    claims: &OidcAssertionClaims<'_>,
) -> Result<String, RuntimeError> {
    let header = json!({
        "typ": "at+jwt",
        "alg": suite_jws_alg_label(issuer_key.suite()),
        "kid": claims.issuer_key_id.as_str(),
    });
    let role_strs: Vec<&str> = claims.roles.iter().map(CanonicalName::as_str).collect();
    let payload = json!({
        "iss": claims.issuer,
        "sub": claims.subject.as_str(),
        "aud": claims.audience,
        "iat": claims.issued_at,
        "nbf": claims.not_before,
        "exp": claims.expires_at,
        "cnf": { "kid": to_hex(claims.leaf_kid) },
        "roles": role_strs,
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header).map_err(|_| RuntimeError::Conflict("OIDC header encode"))?,
    );
    let p_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&payload).map_err(|_| RuntimeError::Conflict("OIDC claims encode"))?,
    );
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = issuer_key.sign_broker_record(OIDC_ASSERTION_ROLE, signing_input.as_bytes())?;
    let s_b64 = URL_SAFE_NO_PAD.encode(&sig);
    Ok(format!("{signing_input}.{s_b64}"))
}

const fn suite_jws_alg_label(suite: SuiteId) -> &'static str {
    match suite {
        SuiteId::HybridEd25519MlDsa65 => "MLDSA65-Ed25519",
        SuiteId::Cnsa2MlDsa87 => "ML-DSA-87",
        SuiteId::Ed25519Compat => "EdDSA",
        SuiteId::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
        SuiteId::ThresholdV1 => "THRESHOLD-INVALID",
    }
}

fn parse_compact_jws(token: &str) -> Result<(&str, Value, Value, Vec<u8>), RuntimeError> {
    if token.is_empty() || token.len() > MAX_ASSERTION_BYTES {
        return Err(RuntimeError::Conflict(
            "OIDC assertion length out of bounds",
        ));
    }
    let (signing_input, sig_b64) = token
        .rsplit_once('.')
        .ok_or(RuntimeError::Conflict("malformed OIDC compact JWS"))?;
    let (hdr_b64, claims_b64) = signing_input.split_once('.').ok_or(RuntimeError::Conflict(
        "malformed OIDC compact JWS header.claims",
    ))?;
    if claims_b64.contains('.') || hdr_b64.is_empty() || claims_b64.is_empty() || sig_b64.is_empty()
    {
        return Err(RuntimeError::Conflict(
            "OIDC compact JWS must contain exactly 3 non-empty segments",
        ));
    }
    let hdr_raw = URL_SAFE_NO_PAD
        .decode(hdr_b64.as_bytes())
        .map_err(|_| RuntimeError::Conflict("invalid base64url in OIDC header"))?;
    let claims_raw = URL_SAFE_NO_PAD
        .decode(claims_b64.as_bytes())
        .map_err(|_| RuntimeError::Conflict("invalid base64url in OIDC claims"))?;
    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| RuntimeError::Conflict("invalid base64url in OIDC signature"))?;
    let header: Value = serde_json::from_slice(&hdr_raw)
        .map_err(|_| RuntimeError::Conflict("invalid JSON in OIDC header"))?;
    let claims: Value = serde_json::from_slice(&claims_raw)
        .map_err(|_| RuntimeError::Conflict("invalid JSON in OIDC claims"))?;
    Ok((signing_input, header, claims, sig))
}

fn verify_header_and_signature(
    policy: &OidcIssuerPolicy,
    header: &Value,
    signing_input: &str,
    sig: &[u8],
) -> Result<(), RuntimeError> {
    let obj = header
        .as_object()
        .ok_or(RuntimeError::Conflict("OIDC header must be a JSON object"))?;
    for &forbidden in FORBIDDEN_JWS_HEADERS {
        if obj.contains_key(forbidden) {
            return Err(RuntimeError::Conflict(
                "OIDC header contains forbidden dynamic key-injection parameter",
            ));
        }
    }
    match req_json_str(header, "typ")? {
        "at+jwt" | "capgate-oidc+jwt" => {}
        _ => return Err(RuntimeError::Conflict("unsupported OIDC token typ header")),
    }
    let kid = CanonicalName::parse(req_json_str(header, "kid")?)?;
    let pinned_key = policy
        .issuer_keys
        .get(&kid)
        .ok_or(RuntimeError::WrongPrincipal)?;
    let alg = req_json_str(header, "alg")?;
    if alg.eq_ignore_ascii_case("none") || alg != suite_jws_alg_label(pinned_key.suite) {
        return Err(RuntimeError::Conflict(
            "OIDC header alg disagrees with pinned issuer public key suite",
        ));
    }
    verify_broker_record(
        pinned_key,
        OIDC_ASSERTION_ROLE,
        signing_input.as_bytes(),
        sig,
    )?;
    Ok(())
}

fn verify_core_claims(
    policy: &OidcIssuerPolicy,
    claims: &Value,
    deployment: &Deployment,
    expected_leaf_kid: &[u8; 32],
    effective_now: u64,
) -> Result<(CanonicalName, u64, u64), RuntimeError> {
    if req_json_str(claims, "iss")? != policy.issuer {
        return Err(RuntimeError::Conflict("OIDC iss mismatch"));
    }
    if !audience_claim_matches(claims.get("aud"), deployment.audience.as_str()) {
        return Err(RuntimeError::Conflict(
            "OIDC aud does not match deployment.audience",
        ));
    }
    let sub = CanonicalName::parse(req_json_str(claims, "sub")?)?;
    let iat = req_json_u64(claims, "iat")?;
    let nbf = req_json_u64(claims, "nbf")?;
    let exp = req_json_u64(claims, "exp")?;
    if nbf >= exp
        || iat > effective_now
        || effective_now < nbf
        || effective_now >= exp
        || (exp - nbf) > policy.max_token_lifetime_s
    {
        return Err(RuntimeError::Conflict(
            "OIDC assertion temporal window [nbf, exp) invalid or expired at monotonic clock_hwm",
        ));
    }
    let cnf_kid = claims
        .get("cnf")
        .and_then(|c| c.get("kid"))
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict(
            "OIDC assertion missing cnf.kid PoP claim",
        ))?;
    if cnf_kid != to_hex(expected_leaf_kid) {
        return Err(RuntimeError::WrongPrincipal);
    }
    Ok((sub, nbf, exp))
}

fn verify_roles_and_chain_ceiling(
    policy: &OidcIssuerPolicy,
    claims: &Value,
    chain: &DelegationChain,
    effective_now: u64,
    lease_expires_at: u64,
) -> Result<Vec<CanonicalName>, RuntimeError> {
    let arr = claims
        .get("roles")
        .and_then(Value::as_array)
        .ok_or(RuntimeError::Conflict("OIDC assertion missing roles array"))?;
    let mut matched_roles = Vec::new();
    let mut ceiling_satisfied = false;
    for item in arr {
        let raw = item
            .as_str()
            .ok_or(RuntimeError::Conflict("OIDC role claim must be string"))?;
        let role = CanonicalName::parse(raw)?;
        if let Some(ceil) = policy.role_ceilings.get(&role) {
            if ceil.allows_chain_and_lease(chain, effective_now, lease_expires_at) {
                ceiling_satisfied = true;
            }
            if !matched_roles.contains(&role) {
                matched_roles.push(role);
            }
        }
    }
    if matched_roles.is_empty() || !ceiling_satisfied {
        return Err(RuntimeError::Conflict(
            "presented capability grant exceeds all verified OIDC RoleCeilings for principal",
        ));
    }
    Ok(matched_roles)
}

fn audience_claim_matches(aud_val: Option<&Value>, required: &str) -> bool {
    match aud_val {
        Some(Value::String(s)) => s == required,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(required)),
        _ => false,
    }
}

fn req_json_str<'a>(doc: &'a Value, key: &'static str) -> Result<&'a str, RuntimeError> {
    doc.get(key)
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("missing or non-string OIDC field"))
}

fn req_json_u64(doc: &Value, key: &'static str) -> Result<u64, RuntimeError> {
    doc.get(key)
        .and_then(Value::as_u64)
        .ok_or(RuntimeError::Conflict(
            "missing or non-u64 OIDC numeric field",
        ))
}
