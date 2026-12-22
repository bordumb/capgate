//! Pure total policy evaluator matching Spec 0001 §4.C.1 bit-for-bit.
//!
//! Only structurally validated [`EvaluateActionRequestV1`] and [`RevokeRequestV1`] values
//! can be passed here, eliminating out-of-bounds panics and malformed-field bypasses.

use crate::{
    DecisionFrameV1, EnvelopeKind, EvaluateActionRequestV1, EvaluateActionRequestV2,
    MAX_QUOTA_SLOTS, ProtocolError, ReasonCode, ResourceScope, RevokeRequestV1,
    carve_out_rule_contains, carve_out_rule_matches, decode_envelope,
};

/// Evaluate a validated `EvaluateActionRequestV1` using the exact precedence order in §4.C.1.
pub fn evaluate_action(req: &EvaluateActionRequestV1) -> DecisionFrameV1 {
    // 1. Revoked
    if req.state_revoked() {
        return DecisionFrameV1::deny(ReasonCode::Revoked, req.state_seq(), true);
    }

    // 2. Sequence exhaustion or non-consecutive action_seq
    let expected_next = match req.state_seq().checked_add(1) {
        Some(n) => n,
        None => return DecisionFrameV1::deny(ReasonCode::Replay, req.state_seq(), false),
    };
    if req.action_seq() != expected_next {
        return DecisionFrameV1::deny(ReasonCode::Replay, req.state_seq(), false);
    }

    // 3. Monotonic narrowing across every hop edge (caps, not_before, exp, scope)
    let active = req.hop_count() as usize;
    let hop_caps = req.hop_caps();
    let hop_nb = req.hop_not_before();
    let hop_exp = req.hop_exp_s();
    let hop_scopes = req.hop_scopes();

    let mut eff_caps = hop_caps[0];
    let mut max_nb = hop_nb[0];
    let mut min_exp = hop_exp[0];
    let mut parent_scope = match hop_scopes[0] {
        Some(s) => s,
        None => return DecisionFrameV1::malformed(),
    };

    for i in 1..active {
        let child_caps = hop_caps[i];
        let child_nb = hop_nb[i];
        let child_exp = hop_exp[i];
        let child_scope = match hop_scopes[i] {
            Some(s) => s,
            None => return DecisionFrameV1::malformed(),
        };
        if (child_caps & !eff_caps) != 0
            || child_nb < max_nb
            || child_exp > min_exp
            || !parent_scope.contains(&child_scope)
        {
            return DecisionFrameV1::deny(ReasonCode::Escalation, req.state_seq(), false);
        }
        eff_caps &= child_caps;
        max_nb = child_nb;
        min_exp = child_exp;
        parent_scope = child_scope;
    }

    // 4. Not yet valid (now < max active not_before)
    if req.now_unix_s() < max_nb {
        return DecisionFrameV1::deny(ReasonCode::NotYetValid, req.state_seq(), false);
    }

    // 5. Expired (now >= min active exp)
    if req.now_unix_s() >= min_exp {
        return DecisionFrameV1::deny(ReasonCode::Expired, req.state_seq(), false);
    }

    // 6. Requested capability bits outside active intersection
    if (req.requested_caps() & !eff_caps) != 0 {
        return DecisionFrameV1::deny(ReasonCode::CapDenied, req.state_seq(), false);
    }

    // 7. Leaf scope does not contain exact requested resource
    if !parent_scope.contains(req.req_resource()) {
        return DecisionFrameV1::deny(ReasonCode::ResourceDenied, req.state_seq(), false);
    }

    // 8. Allow
    DecisionFrameV1::allow(req.action_seq(), eff_caps, req.action_digest().into_bytes())
}

/// Evaluate a validated `EvaluateActionRequestV2` (`Policy.schema = 2`, Spec 0019 §2).
pub fn evaluate_action_v2(req: &EvaluateActionRequestV2) -> DecisionFrameV1 {
    if req.state_revoked() {
        return DecisionFrameV1::deny(ReasonCode::Revoked, req.state_seq(), true);
    }
    let Some(expected_next) = req.state_seq().checked_add(1) else {
        return DecisionFrameV1::deny(ReasonCode::Replay, req.state_seq(), false);
    };
    if req.action_seq() != expected_next {
        return DecisionFrameV1::deny(ReasonCode::Replay, req.state_seq(), false);
    }

    let active = req.hop_count() as usize;
    let Some((eff_caps, max_nb, min_exp, leaf_ns, leaf_inc, leaf_ex)) =
        narrow_v2_chain(req, active)
    else {
        return DecisionFrameV1::deny(ReasonCode::Escalation, req.state_seq(), false);
    };

    if req.now_unix_s() < max_nb {
        return DecisionFrameV1::deny(ReasonCode::NotYetValid, req.state_seq(), false);
    }
    if req.now_unix_s() >= min_exp {
        return DecisionFrameV1::deny(ReasonCode::Expired, req.state_seq(), false);
    }
    if (req.requested_caps() & !eff_caps) != 0 {
        return DecisionFrameV1::deny(ReasonCode::CapDenied, req.state_seq(), false);
    }
    if req.req_namespace_id() != leaf_ns
        || !carve_out_rule_matches(&leaf_inc, &leaf_ex, req.req_resource())
    {
        return DecisionFrameV1::deny(ReasonCode::ResourceDenied, req.state_seq(), false);
    }
    if !check_v2_quotas(req, active) {
        return DecisionFrameV1::deny(ReasonCode::QuotaExceeded, req.state_seq(), false);
    }
    DecisionFrameV1::allow(req.action_seq(), eff_caps, req.action_digest().into_bytes())
}

fn collect_hop_excludes(req: &EvaluateActionRequestV2, hop_idx: usize) -> Vec<ResourceScope> {
    let cnt = req.hop_exclude_counts()[hop_idx] as usize;
    req.hop_excludes()[hop_idx][..cnt]
        .iter()
        .filter_map(|x| *x)
        .collect()
}

fn narrow_v2_chain(
    req: &EvaluateActionRequestV2,
    active: usize,
) -> Option<(u64, u64, u64, u16, ResourceScope, Vec<ResourceScope>)> {
    let mut eff_caps = req.hop_caps()[0];
    let mut max_nb = req.hop_not_before()[0];
    let mut min_exp = req.hop_exp_s()[0];
    let parent_ns = req.hop_namespaces()[0];
    let mut parent_inc = req.hop_includes()[0]?;
    let mut parent_ex = collect_hop_excludes(req, 0);

    for i in 1..active {
        if req.hop_namespaces()[i] != parent_ns {
            return None;
        }
        let child_caps = req.hop_caps()[i];
        let child_nb = req.hop_not_before()[i];
        let child_exp = req.hop_exp_s()[i];
        let child_inc = req.hop_includes()[i]?;
        let child_ex = collect_hop_excludes(req, i);
        if (child_caps & !eff_caps) != 0
            || child_nb < max_nb
            || child_exp > min_exp
            || !carve_out_rule_contains(&parent_inc, &parent_ex, &child_inc, &child_ex)
        {
            return None;
        }
        for s in 0..MAX_QUOTA_SLOTS {
            if req.hop_quota_active()[i - 1][s]
                && (!req.hop_quota_active()[i][s]
                    || req.hop_quota_per_call()[i][s] > req.hop_quota_per_call()[i - 1][s]
                    || req.hop_quota_total()[i][s] > req.hop_quota_total()[i - 1][s])
            {
                return None;
            }
        }
        eff_caps &= child_caps;
        max_nb = child_nb;
        min_exp = child_exp;
        parent_inc = child_inc;
        parent_ex = child_ex;
    }
    Some((eff_caps, max_nb, min_exp, parent_ns, parent_inc, parent_ex))
}

fn check_v2_quotas(req: &EvaluateActionRequestV2, active: usize) -> bool {
    let cost = req.req_cost();
    for i in 0..active {
        for (s, &c) in cost.iter().enumerate() {
            if !req.hop_quota_active()[i][s] {
                continue;
            }
            if c > req.hop_quota_per_call()[i][s] {
                return false;
            }
            let Some(after) = req.hop_quota_used()[i][s].checked_add(c) else {
                return false;
            };
            if after > req.hop_quota_total()[i][s] {
                return false;
            }
        }
    }
    true
}

/// Evaluate a validated `RevokeRequestV1` (per-target 0→1 latch, never returns `Allow`).
pub fn evaluate_revoke(req: &RevokeRequestV1) -> DecisionFrameV1 {
    DecisionFrameV1::revoked_ack(req.target_digest().into_bytes())
}

/// Evaluate a framed CPGE request envelope.
///
/// Transport/envelope framing errors return `Err` (never a fabricated decision).
/// Structurally invalid payloads inside a well-framed request return `DENY/MALFORMED`
/// with every byte after payload offset 7 zero.
pub fn evaluate_envelope(bytes: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let (kind, payload) = decode_envelope(bytes)?;
    let decision = match kind {
        EnvelopeKind::EvaluateActionV1 => match EvaluateActionRequestV1::decode_exact(payload) {
            Ok(req) => evaluate_action(&req),
            Err(_) => DecisionFrameV1::malformed(),
        },
        EnvelopeKind::EvaluateActionV2 => match EvaluateActionRequestV2::decode_exact(payload) {
            Ok(req) => evaluate_action_v2(&req),
            Err(_) => DecisionFrameV1::malformed(),
        },
        EnvelopeKind::RevokeV1 => match RevokeRequestV1::decode_exact(payload) {
            Ok(req) => evaluate_revoke(&req),
            Err(_) => DecisionFrameV1::malformed(),
        },
        EnvelopeKind::DecisionV1
        | EnvelopeKind::EvaluateRawChainV2
        | EnvelopeKind::ObligationsV2 => {
            return Err(ProtocolError::InvalidEnvelope(
                "non-Stage-1 request envelope kind",
            ));
        }
    };
    Ok(decision.encode_envelope())
}

/// Verify that a response CPGE envelope matches the exact deterministic evaluation of `request_env`.
pub fn verify_decision_response(
    request_env: &[u8],
    response_env: &[u8],
) -> Result<DecisionFrameV1, ProtocolError> {
    let expected = evaluate_envelope(request_env)?;
    let (resp_kind, resp_payload) = decode_envelope(response_env)?;
    if resp_kind != EnvelopeKind::DecisionV1 {
        return Err(ProtocolError::DecisionMismatch(
            "expected DecisionV1 envelope",
        ));
    }
    let frame = DecisionFrameV1::decode_exact(resp_payload)?;
    if response_env != expected.as_slice() {
        return Err(ProtocolError::DecisionMismatch(
            "response envelope bytes differ from expected evaluation",
        ));
    }
    Ok(frame)
}
