//! Detached stateless `k`-of-`n` co-signing workflows for `SuiteId::ThresholdV1` (Spec 0018).

use crate::{ChildHopSpec, GrantParams, GrantV2Params, SdkError, check_parent_to_child_narrowing};
use capgate_crypto::{
    DomainSigner, assemble_threshold_public_key, assemble_threshold_signature,
    decode_canonical_threshold_key, digest_slot, key_id, policy_digest, random_object_id,
    raw_sha512, sign_threshold_member_share, verify_threshold_member_share,
};
use capgate_protocol::{
    DelegationChain, Deployment, DomainId, EncodedKey, HopBody, HopV2Ext, HopV3Ext,
    MAX_CHAIN_BYTES, MAX_HOPS, NAMESPACE_FILESYSTEM, PolicyRecord, ProtocolError, Reader,
    RevokeOrderBody, RevokeSubmission, SuiteId, TombstoneDependency, Writer,
};

const INTENT_MAGIC: &[u8; 4] = b"CGTH";
const SHARE_MAGIC: &[u8; 4] = b"CGTS";
const WIRE_VERSION: u16 = 1;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdIntentKind {
    RootGrant = 1,
    Attenuation = 2,
    Revocation = 3,
}

impl ThresholdIntentKind {
    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::RootGrant),
            2 => Some(Self::Attenuation),
            3 => Some(Self::Revocation),
            _ => None,
        }
    }

    const fn domain_id(self) -> DomainId {
        match self {
            Self::RootGrant => DomainId::RootGrant,
            Self::Attenuation => DomainId::DelegationHop,
            Self::Revocation => DomainId::Revocation,
        }
    }
}

struct ParsedThresholdIntent {
    kind: ThresholdIntentKind,
    threshold_key: EncodedKey,
    context_bytes: Vec<u8>,
    body_bytes: Vec<u8>,
}

impl ParsedThresholdIntent {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(INTENT_MAGIC);
        w.write_u16(WIRE_VERSION);
        w.write_u8(self.kind as u8);
        self.threshold_key.encode(&mut w);
        w.write_blob(&self.context_bytes);
        w.write_blob(&self.body_bytes);
        w.into_bytes()
    }

    fn decode_exact(bytes: &[u8]) -> Result<Self, SdkError> {
        let mut r = Reader::new(bytes);
        if r.read_array::<4>()? != *INTENT_MAGIC {
            return Err(SdkError::Protocol(ProtocolError::InvalidMagic));
        }
        let v = r.read_u16()?;
        if v != WIRE_VERSION {
            return Err(SdkError::Protocol(ProtocolError::UnsupportedVersion(v)));
        }
        let kind_raw = r.read_u8()?;
        let kind = ThresholdIntentKind::from_u8(kind_raw).ok_or(ProtocolError::InvalidEnum {
            field: "threshold_intent.kind",
            value: kind_raw,
        })?;
        let threshold_key = EncodedKey::decode(&mut r)?;
        let _ = decode_canonical_threshold_key(&threshold_key)?;
        let context_bytes = r
            .read_blob(MAX_CHAIN_BYTES, "threshold_intent.context")?
            .to_vec();
        let body_bytes = r
            .read_blob(MAX_CHAIN_BYTES, "threshold_intent.body")?
            .to_vec();
        r.finish()?;
        Ok(Self {
            kind,
            threshold_key,
            context_bytes,
            body_bytes,
        })
    }
}

/// Compute `kid(key)` via `capgate-crypto` for public library consumers (`capgate-cli`).
pub fn public_key_id(key: &EncodedKey) -> [u8; 32] {
    key_id(key)
}

/// Decode and validate a prepared `ThresholdIntentKind::Attenuation` intent so a human or automated
/// reviewer can inspect the exact `threshold_key`, `parent_chain`, `HopBody`, and optional
/// `HopV2Ext` **before** signing a detached `ThresholdShare` (`Spec 0018`, `EE Spec 0002 §3.4`).
pub fn decode_threshold_attenuation_hop(
    intent_bytes: &[u8],
) -> Result<(EncodedKey, DelegationChain, HopBody, Option<HopV2Ext>), SdkError> {
    let parsed = ParsedThresholdIntent::decode_exact(intent_bytes)?;
    if parsed.kind != ThresholdIntentKind::Attenuation {
        return Err(SdkError::InvalidInput(
            "expected ThresholdIntentKind::Attenuation intent",
        ));
    }
    let parent_chain = DelegationChain::decode_exact(&parsed.context_bytes)?;
    let (body, ext) = HopBody::decode_any_exact(&parsed.body_bytes)?;
    Ok((parsed.threshold_key, parent_chain, body, ext))
}

/// Assemble a canonical `SuiteId::ThresholdV1` public key (`1 <= threshold <= members.len() <= 4`),
/// sorting members strictly by `kid` and checking RFC 10073 §9.3 component separation.
pub fn build_threshold_public_key(
    threshold: u8,
    members: Vec<EncodedKey>,
) -> Result<EncodedKey, SdkError> {
    Ok(assemble_threshold_public_key(threshold, members)?)
}

/// Prepare an unsigned root-grant intent for a `ThresholdV1` root authority.
pub fn prepare_threshold_root_grant(
    threshold_root_pub: &EncodedKey,
    child: &EncodedKey,
    deployment: Deployment,
    params: GrantParams,
) -> Result<Vec<u8>, SdkError> {
    if child.suite == SuiteId::ThresholdV1 && !params.can_delegate {
        return Err(SdkError::InvalidInput(
            "ThresholdV1 child hop requires --can-delegate (leaf ActionPoP requires a base suite)",
        ));
    }
    let _ = decode_canonical_threshold_key(threshold_root_pub)?;
    let body = HopBody {
        chain_id: random_object_id()?,
        index: 0,
        revocation_id: random_object_id()?,
        parent_kid: key_id(threshold_root_pub),
        parent_suite: SuiteId::ThresholdV1,
        child: child.clone(),
        deployment,
        scope: params.scope,
        mask: params.mask,
        can_delegate: params.can_delegate,
        not_before: params.not_before,
        exp: params.exp,
        previous: [0u8; 64],
    };
    let body_bytes = body.to_bytes();
    let _ = HopBody::decode_exact(&body_bytes)?;
    Ok(ParsedThresholdIntent {
        kind: ThresholdIntentKind::RootGrant,
        threshold_key: threshold_root_pub.clone(),
        context_bytes: Vec::new(),
        body_bytes,
    }
    .encode())
}

/// Prepare an unsigned child-attenuation intent for a chain whose current leaf is `threshold_parent_pub`.
pub fn prepare_threshold_attenuation(
    threshold_parent_pub: &EncodedKey,
    parent_chain_bytes: &[u8],
    child: &EncodedKey,
    params: GrantParams,
) -> Result<Vec<u8>, SdkError> {
    if child.suite == SuiteId::ThresholdV1 && !params.can_delegate {
        return Err(SdkError::InvalidInput(
            "ThresholdV1 child hop requires --can-delegate (leaf ActionPoP requires a base suite)",
        ));
    }
    let _ = decode_canonical_threshold_key(threshold_parent_pub)?;
    let parent_chain = DelegationChain::decode_exact(parent_chain_bytes)?;
    let last = parent_chain
        .hops()
        .last()
        .ok_or(SdkError::InvalidInput("empty parent chain"))?;
    let last_body = last.body();
    if !last_body.can_delegate {
        return Err(SdkError::InvalidInput("parent hop lacks can_delegate"));
    }
    if &last_body.child != threshold_parent_pub {
        return Err(SdkError::InvalidInput(
            "threshold parent public key does not match parent chain leaf",
        ));
    }
    if !last.dependencies().is_empty() {
        return Err(SdkError::InvalidInput(
            "parent hop carries v3 cross-branch dependencies; use prepare_threshold_attenuation_v3",
        ));
    }
    check_parent_to_child_narrowing(
        parent_chain.hops(),
        &ChildHopSpec {
            namespace_id: NAMESPACE_FILESYSTEM,
            mask: params.mask,
            not_before: params.not_before,
            exp: params.exp,
            scope: &params.scope,
            excludes: &[],
            quotas: &[],
        },
    )?;
    let next_index = last_body
        .index
        .checked_add(1)
        .ok_or(SdkError::InvalidInput("hop index overflow"))?;
    if next_index as usize >= MAX_HOPS {
        return Err(SdkError::InvalidInput("delegation chain exceeds 8 hops"));
    }
    let prev_digest = digest_slot(
        last_body.parent_suite,
        DomainId::HopDigest,
        last.raw_signed(),
    )
    .into_bytes();
    let body = HopBody {
        chain_id: last_body.chain_id,
        index: next_index,
        revocation_id: random_object_id()?,
        parent_kid: key_id(threshold_parent_pub),
        parent_suite: SuiteId::ThresholdV1,
        child: child.clone(),
        deployment: last_body.deployment.clone(),
        scope: params.scope,
        mask: params.mask,
        can_delegate: params.can_delegate,
        not_before: params.not_before,
        exp: params.exp,
        previous: prev_digest,
    };
    let body_bytes = body.to_bytes();
    let _ = HopBody::decode_exact(&body_bytes)?;
    Ok(ParsedThresholdIntent {
        kind: ThresholdIntentKind::Attenuation,
        threshold_key: threshold_parent_pub.clone(),
        context_bytes: parent_chain.raw().to_vec(),
        body_bytes,
    }
    .encode())
}

/// Prepare an unsigned schema-v2 (`Hop.version = 2`) root-grant intent for a `ThresholdV1` root authority.
pub fn prepare_threshold_root_grant_v2(
    threshold_root_pub: &EncodedKey,
    child: &EncodedKey,
    deployment: Deployment,
    params: GrantV2Params,
) -> Result<Vec<u8>, SdkError> {
    if child.suite == SuiteId::ThresholdV1 && !params.can_delegate {
        return Err(SdkError::InvalidInput(
            "ThresholdV1 child hop requires --can-delegate (leaf ActionPoP requires a base suite)",
        ));
    }
    let _ = decode_canonical_threshold_key(threshold_root_pub)?;
    let ext = params.canonical_v2_ext()?;
    let body = HopBody {
        chain_id: random_object_id()?,
        index: 0,
        revocation_id: random_object_id()?,
        parent_kid: key_id(threshold_root_pub),
        parent_suite: SuiteId::ThresholdV1,
        child: child.clone(),
        deployment,
        scope: params.scope,
        mask: params.mask,
        can_delegate: params.can_delegate,
        not_before: params.not_before,
        exp: params.exp,
        previous: [0u8; 64],
    };
    let body_bytes = body.to_v2_bytes(&ext)?;
    let _ = HopBody::decode_any_exact(&body_bytes)?;
    Ok(ParsedThresholdIntent {
        kind: ThresholdIntentKind::RootGrant,
        threshold_key: threshold_root_pub.clone(),
        context_bytes: Vec::new(),
        body_bytes,
    }
    .encode())
}

/// Prepare an unsigned schema-v2 (`Hop.version = 2`) child-attenuation intent for a `ThresholdV1` parent.
pub fn prepare_threshold_attenuation_v2(
    threshold_parent_pub: &EncodedKey,
    parent_chain_bytes: &[u8],
    child: &EncodedKey,
    params: GrantV2Params,
) -> Result<Vec<u8>, SdkError> {
    let _ = decode_canonical_threshold_key(threshold_parent_pub)?;
    let parent_chain = DelegationChain::decode_exact(parent_chain_bytes)?;
    let last = parent_chain
        .hops()
        .last()
        .ok_or(SdkError::InvalidInput("empty parent chain"))?;
    if &last.body().child != threshold_parent_pub {
        return Err(SdkError::InvalidInput(
            "threshold parent public key does not match parent chain leaf",
        ));
    }
    let body_bytes = crate::build_attenuated_v2_hop_bytes(
        &parent_chain,
        key_id(threshold_parent_pub),
        SuiteId::ThresholdV1,
        child,
        params,
    )?;
    Ok(ParsedThresholdIntent {
        kind: ThresholdIntentKind::Attenuation,
        threshold_key: threshold_parent_pub.clone(),
        context_bytes: parent_chain.raw().to_vec(),
        body_bytes,
    }
    .encode())
}

/// Prepare an unsigned `Hop.version = 3` root-grant intent for a `ThresholdV1` root authority (`Spec 0021`).
pub fn prepare_threshold_root_grant_v3(
    threshold_root_pub: &EncodedKey,
    child: &EncodedKey,
    deployment: Deployment,
    params: GrantV2Params,
    mut dependencies: Vec<TombstoneDependency>,
) -> Result<Vec<u8>, SdkError> {
    if child.suite == SuiteId::ThresholdV1 && !params.can_delegate {
        return Err(SdkError::InvalidInput(
            "ThresholdV1 child hop requires --can-delegate (leaf ActionPoP requires a base suite)",
        ));
    }
    let _ = decode_canonical_threshold_key(threshold_root_pub)?;
    let v2_ext = params.canonical_v2_ext()?;
    let chain_id = random_object_id()?;
    dependencies.sort_by_key(TombstoneDependency::to_bytes);
    dependencies.dedup();
    let v3_ext = HopV3Ext::new(chain_id, dependencies)?;
    let body = HopBody {
        chain_id,
        index: 0,
        revocation_id: random_object_id()?,
        parent_kid: key_id(threshold_root_pub),
        parent_suite: SuiteId::ThresholdV1,
        child: child.clone(),
        deployment,
        scope: params.scope,
        mask: params.mask,
        can_delegate: params.can_delegate,
        not_before: params.not_before,
        exp: params.exp,
        previous: [0u8; 64],
    };
    let body_bytes = body.to_v3_bytes(&v2_ext, &v3_ext)?;
    Ok(ParsedThresholdIntent {
        kind: ThresholdIntentKind::RootGrant,
        threshold_key: threshold_root_pub.clone(),
        context_bytes: Vec::new(),
        body_bytes,
    }
    .encode())
}

/// Prepare an unsigned `Hop.version = 3` child-attenuation intent for a `ThresholdV1` parent (`Spec 0021`).
pub fn prepare_threshold_attenuation_v3(
    threshold_parent_pub: &EncodedKey,
    parent_chain_bytes: &[u8],
    child: &EncodedKey,
    params: GrantV2Params,
    extra_dependencies: Vec<TombstoneDependency>,
) -> Result<Vec<u8>, SdkError> {
    let _ = decode_canonical_threshold_key(threshold_parent_pub)?;
    let parent_chain = DelegationChain::decode_exact(parent_chain_bytes)?;
    let last = parent_chain
        .hops()
        .last()
        .ok_or(SdkError::InvalidInput("empty parent chain"))?;
    if &last.body().child != threshold_parent_pub {
        return Err(SdkError::InvalidInput(
            "threshold parent public key does not match parent chain leaf",
        ));
    }
    let body_bytes = crate::build_attenuated_v3_hop_bytes(
        &parent_chain,
        key_id(threshold_parent_pub),
        SuiteId::ThresholdV1,
        child,
        params,
        extra_dependencies,
    )?;
    Ok(ParsedThresholdIntent {
        kind: ThresholdIntentKind::Attenuation,
        threshold_key: threshold_parent_pub.clone(),
        context_bytes: parent_chain.raw().to_vec(),
        body_bytes,
    }
    .encode())
}

/// Prepare an unsigned revocation order intent for a `ThresholdV1` root or immediate parent issuer.
pub fn prepare_threshold_revocation(
    threshold_issuer_pub: &EncodedKey,
    target_chain_bytes: &[u8],
    index: u8,
    policy: &PolicyRecord,
    issued_at: u64,
) -> Result<Vec<u8>, SdkError> {
    let _ = decode_canonical_threshold_key(threshold_issuer_pub)?;
    let full_chain = DelegationChain::decode_exact(target_chain_bytes)?;
    let idx = index as usize;
    if idx >= full_chain.hops().len() {
        return Err(SdkError::InvalidInput(
            "revocation target hop index out of range",
        ));
    }
    let prefix_hops: Vec<Vec<u8>> = full_chain.hops()[..=idx]
        .iter()
        .map(|h| h.raw_signed().to_vec())
        .collect();
    let prefix_bytes = DelegationChain::encode_from_signed(&prefix_hops)?;
    let prefix_chain = DelegationChain::decode_exact(&prefix_bytes)?;
    let issuer_kid = key_id(threshold_issuer_pub);
    let target_body = prefix_chain.hops()[idx].body();
    let root_body = prefix_chain.hops()[0].body();
    let authorized = (issuer_kid == target_body.parent_kid
        && target_body.parent_suite == SuiteId::ThresholdV1)
        || (issuer_kid == root_body.parent_kid && root_body.parent_suite == SuiteId::ThresholdV1);
    if !authorized {
        return Err(SdkError::InvalidInput(
            "threshold issuer key is neither target hop issuer nor root authority",
        ));
    }
    let target_chain_digest =
        digest_slot(SuiteId::ThresholdV1, DomainId::ChainDigest, &prefix_bytes).into_bytes();
    let order = RevokeOrderBody {
        deployment: policy.deployment.clone(),
        policy_digest: *policy_digest(policy).as_bytes(),
        chain_id: root_body.chain_id,
        index,
        revocation_id: target_body.revocation_id,
        target_chain_digest,
        issuer_kid,
        order_id: random_object_id()?,
        issued_at,
    };
    let body_bytes = order.to_bytes();
    let _ = RevokeOrderBody::decode_exact(&body_bytes)?;
    Ok(ParsedThresholdIntent {
        kind: ThresholdIntentKind::Revocation,
        threshold_key: threshold_issuer_pub.clone(),
        context_bytes: prefix_bytes,
        body_bytes,
    }
    .encode())
}

/// Sign a detached member share over `intent_bytes` using any [`DomainSigner`] (local [`crate::KeyPair`]
/// or external signer) with post-sign verification (`Spec 0018 §2`).
pub fn sign_threshold_intent_share<S: DomainSigner + ?Sized>(
    intent_bytes: &[u8],
    member_signer: &S,
) -> Result<Vec<u8>, SdkError> {
    let intent = ParsedThresholdIntent::decode_exact(intent_bytes)?;
    let intent_hash = raw_sha512(intent_bytes);
    let (slot, sig) = sign_threshold_member_share(
        &intent.threshold_key,
        member_signer,
        intent.kind.domain_id(),
        &intent.body_bytes,
    )?;
    let mut w = Writer::new();
    w.write_bytes(SHARE_MAGIC);
    w.write_u16(WIRE_VERSION);
    w.write_bytes(&intent_hash);
    w.write_u8(slot);
    w.write_blob(&sig);
    Ok(w.into_bytes())
}

/// Verify a single detached member `share_blob` against `intent_bytes` and return the
/// authenticated quorum member [`EncodedKey`] (`Spec 0018 §2`).
pub fn verify_threshold_intent_share(
    intent_bytes: &[u8],
    share_blob: &[u8],
) -> Result<EncodedKey, SdkError> {
    let intent = ParsedThresholdIntent::decode_exact(intent_bytes)?;
    let expected_hash = raw_sha512(intent_bytes);
    let mut r = Reader::new(share_blob);
    if r.read_array::<4>()? != *SHARE_MAGIC {
        return Err(SdkError::Protocol(ProtocolError::InvalidMagic));
    }
    let v = r.read_u16()?;
    if v != WIRE_VERSION {
        return Err(SdkError::Protocol(ProtocolError::UnsupportedVersion(v)));
    }
    if r.read_array::<64>()? != expected_hash {
        return Err(SdkError::InvalidInput(
            "threshold signature share belongs to a different intent",
        ));
    }
    let slot = r.read_u8()?;
    let sig = r.read_blob(16 * 1024, "threshold_share.sig")?;
    r.finish()?;
    Ok(verify_threshold_member_share(
        &intent.threshold_key,
        intent.kind.domain_id(),
        &intent.body_bytes,
        slot,
        sig,
    )?)
}

/// Assemble `k` detached member share blobs for `intent_bytes` into a canonical `.cap`
/// `DelegationChain` or `.rev` `RevokeSubmission`.
pub fn assemble_threshold_intent(
    intent_bytes: &[u8],
    share_blobs: &[Vec<u8>],
) -> Result<Vec<u8>, SdkError> {
    let intent = ParsedThresholdIntent::decode_exact(intent_bytes)?;
    let expected_hash = raw_sha512(intent_bytes);
    let mut shares = Vec::with_capacity(share_blobs.len());
    for blob in share_blobs {
        let mut r = Reader::new(blob);
        if r.read_array::<4>()? != *SHARE_MAGIC {
            return Err(SdkError::Protocol(ProtocolError::InvalidMagic));
        }
        let v = r.read_u16()?;
        if v != WIRE_VERSION {
            return Err(SdkError::Protocol(ProtocolError::UnsupportedVersion(v)));
        }
        let share_hash = r.read_array::<64>()?;
        if share_hash != expected_hash {
            return Err(SdkError::InvalidInput(
                "threshold signature share belongs to a different intent",
            ));
        }
        let slot = r.read_u8()?;
        let sig = r.read_blob(16 * 1024, "threshold_share.sig")?.to_vec();
        r.finish()?;
        shares.push((slot, sig));
    }
    let assembled_sig = assemble_threshold_signature(
        &intent.threshold_key,
        intent.kind.domain_id(),
        &intent.body_bytes,
        &shares,
    )?;
    match intent.kind {
        ThresholdIntentKind::RootGrant => {
            if !intent.context_bytes.is_empty() {
                return Err(SdkError::InvalidInput(
                    "root grant intent must have empty parent context",
                ));
            }
            let mut hop_w = Writer::new();
            hop_w.write_blob(&intent.body_bytes);
            hop_w.write_bytes(&assembled_sig);
            let out = DelegationChain::encode_from_signed(&[hop_w.into_bytes()])?;
            let _ = DelegationChain::decode_exact(&out)?;
            Ok(out)
        }
        ThresholdIntentKind::Attenuation => {
            let parent = DelegationChain::decode_exact(&intent.context_bytes)?;
            let mut raw_hops: Vec<Vec<u8>> = parent
                .hops()
                .iter()
                .map(|h| h.raw_signed().to_vec())
                .collect();
            let mut hop_w = Writer::new();
            hop_w.write_blob(&intent.body_bytes);
            hop_w.write_bytes(&assembled_sig);
            raw_hops.push(hop_w.into_bytes());
            let out = DelegationChain::encode_from_signed(&raw_hops)?;
            let _ = DelegationChain::decode_exact(&out)?;
            Ok(out)
        }
        ThresholdIntentKind::Revocation => {
            let mut w = Writer::new();
            w.write_blob(&intent.context_bytes);
            w.write_blob(&intent.body_bytes);
            w.write_bytes(&assembled_sig);
            let out = w.into_bytes();
            let _ = RevokeSubmission::decode_exact(&out)?;
            Ok(out)
        }
    }
}
