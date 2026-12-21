//! A receipt proves the host recorded an order. Only the independently
//! pinned revocation issuer can authorize a permanent withdrawal.
use super::*;
use capgate_protocol::ObjectId;
use state::State;

const REVOKE: &[u8] = b"capgate/lab/broker/2/revoke";
const ORDER_SKEW_SECONDS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub enum Revocation {
    Grant(String),
    Session(String),
    Approval(String),
    Key(String),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    deployment: String,
    policy: String,
    issuer_kid: [u8; 32],
    order_id: [u8; 16],
    issued_at: u64,
    target: Revocation,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeOrder {
    body: Body,
    signature: Vec<u8>,
}

impl RevokeOrder {
    pub fn sign(
        policy: &Policy,
        issuer: &KeyPair,
        target: Revocation,
        id: ObjectId,
        issued_at: u64,
    ) -> Result<Self> {
        require(
            issuer.public_key() == policy.revocation_issuer,
            Error::Identity,
        )?;
        let body = Body {
            deployment: policy.cfg.deployment.clone(),
            policy: policy.digest.clone(),
            issuer_kid: key_id(&policy.revocation_issuer),
            order_id: *id.as_bytes(),
            issued_at,
            target,
        };
        let signature = sign(issuer, REVOKE, &body)?;
        Ok(Self { body, signature })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode(bytes)
    }
    pub fn id(&self) -> [u8; 16] {
        self.body.order_id
    }
    pub fn issuer_kid(&self) -> [u8; 32] {
        self.body.issuer_kid
    }
    pub fn target(&self) -> &Revocation {
        &self.body.target
    }

    fn verify(&self, p: &Policy, at: u64) -> Result<()> {
        let body = &self.body;
        require(
            body.deployment == p.cfg.deployment
                && body.policy == p.digest
                && body.issuer_kid == key_id(&p.revocation_issuer),
            Error::Identity,
        )?;
        ObjectId::from_bytes(body.order_id).map_err(|_| Error::Invalid)?;
        check(&p.revocation_issuer, REVOKE, body, &self.signature)?;
        require(
            at.abs_diff(body.issued_at) <= ORDER_SKEW_SECONDS,
            Error::Expired,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RevocationReceipt {
    pub order_id: [u8; 16],
    pub record: u64,
    pub newly_revoked: bool,
}

#[derive(Default)]
pub(crate) struct Revocations {
    tombstones: BTreeSet<Revocation>,
    // One pinned deployment and one revocation issuer per journal.
    orders: BTreeMap<[u8; 16], (RevokeOrder, RevocationReceipt)>,
}

impl Revocations {
    pub(crate) fn contains(&self, target: &Revocation) -> bool {
        self.tombstones.contains(target)
    }
    pub(crate) fn retry(&self, order: &RevokeOrder) -> Result<Option<RevocationReceipt>> {
        let Some((prior, receipt)) = self.orders.get(&order.id()) else {
            return Ok(None);
        };
        require(prior == order, Error::Conflict)?;
        Ok(Some(*receipt))
    }
}

impl State {
    /// Applied identically on live append, restart, and offline replay. A
    /// repeated order gets the first receipt at ingress, never another row.
    pub(crate) fn apply_revocation(
        &mut self,
        p: &Policy,
        at: u64,
        order: RevokeOrder,
    ) -> Result<()> {
        order.verify(p, at)?;
        require(
            !self.revoked.orders.contains_key(&order.id()),
            Error::Conflict,
        )?;
        match order.target() {
            Revocation::Grant(id) => {
                p.grant(id)?;
            }
            Revocation::Session(id) => {
                p.session(id)?;
            }
            Revocation::Approval(id) => require(self.approvals.contains_key(id), Error::NotFound)?,
            Revocation::Key(id) => require(p.keys.contains_key(id), Error::NotFound)?,
        }
        let receipt = RevocationReceipt {
            order_id: order.id(),
            record: self.index + 1,
            newly_revoked: self.revoked.tombstones.insert(order.target().clone()),
        };
        self.revoked.orders.insert(order.id(), (order, receipt));
        Ok(())
    }
}
