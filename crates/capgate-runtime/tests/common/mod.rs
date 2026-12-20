use capgate_crypto::{KeyPair, digest_slot};
use capgate_protocol::{
    ActionBody, DelegationChain, Deployment, DomainId, HopBody, ObjectId, RevokeOrderBody,
    ToolCallRecord, Writer,
};

pub fn build_signed_hop(parent: &KeyPair, domain: DomainId, body: &HopBody) -> Vec<u8> {
    let b = body.to_bytes();
    let sig = parent.sign_domain(domain, &b).unwrap();
    let mut w = Writer::new();
    w.write_blob(&b);
    w.write_bytes(&sig);
    w.into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn build_action_submission(
    chain_bytes: &[u8],
    chain: &DelegationChain,
    leaf: &KeyPair,
    deployment: &Deployment,
    policy_digest: [u8; 64],
    chain_id: ObjectId,
    seq: u64,
    action_id: ObjectId,
    issued_at: u64,
    call: ToolCallRecord,
) -> Vec<u8> {
    let chain_digest = digest_slot(leaf.suite(), DomainId::ChainDigest, chain.raw());
    let action = ActionBody::new(
        deployment.clone(),
        policy_digest,
        chain_id,
        chain_digest,
        leaf.kid(),
        seq,
        action_id,
        issued_at,
        call,
    )
    .unwrap();
    let action_bytes = action.to_bytes();
    let sig = leaf
        .sign_domain(DomainId::ActionPoP, &action_bytes)
        .unwrap();
    let mut w = Writer::new();
    w.write_blob(chain_bytes);
    w.write_blob(&action_bytes);
    w.write_bytes(&sig);
    w.into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn build_revoke_submission(
    target_chain_bytes: &[u8],
    issuer: &KeyPair,
    deployment: &Deployment,
    policy_digest: [u8; 64],
    chain_id: ObjectId,
    index: u8,
    revocation_id: ObjectId,
    order_id: ObjectId,
    issued_at: u64,
) -> Vec<u8> {
    let tcd = digest_slot(issuer.suite(), DomainId::ChainDigest, target_chain_bytes).into_bytes();
    let order = RevokeOrderBody {
        deployment: deployment.clone(),
        policy_digest,
        chain_id,
        index,
        revocation_id,
        target_chain_digest: tcd,
        issuer_kid: issuer.kid(),
        order_id,
        issued_at,
    };
    let ob = order.to_bytes();
    let sig = issuer.sign_domain(DomainId::Revocation, &ob).unwrap();
    let mut w = Writer::new();
    w.write_blob(target_chain_bytes);
    w.write_blob(&ob);
    w.write_bytes(&sig);
    w.into_bytes()
}
