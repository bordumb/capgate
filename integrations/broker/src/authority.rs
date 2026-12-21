use super::*;
use capgate_crypto::component_keys;
use capgate_protocol::{Reader, SuiteId};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "MeterFields")]
pub struct MeterBound {
    unit: String,
    max_per_call: u64,
    max_total: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MeterFields {
    unit: String,
    max_per_call: u64,
    max_total: u64,
}
impl TryFrom<MeterFields> for MeterBound {
    type Error = Error;
    fn try_from(m: MeterFields) -> Result<Self> {
        Self::new(&m.unit, m.max_per_call, m.max_total)
    }
}

impl MeterBound {
    pub fn new(unit: &str, max_per_call: u64, max_total: u64) -> Result<Self> {
        name(unit)?;
        require(
            max_per_call > 0 && max_per_call <= max_total,
            Error::Invalid,
        )?;
        Ok(Self {
            unit: unit.to_owned(),
            max_per_call,
            max_total,
        })
    }
    pub fn unit(&self) -> &str {
        &self.unit
    }
    pub fn max_per_call(&self) -> u64 {
        self.max_per_call
    }
    pub fn max_total(&self) -> u64 {
        self.max_total
    }
}

/// A pinned branch. Identifiers name immutable nodes, including shared
/// ancestors. Every descendant of a node charges that same node's meter.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub parent: Option<String>,
    pub holder: String,
    pub resources: BTreeSet<String>,
    pub operations: BTreeSet<String>,
    pub start: u64,
    pub until: u64,
    pub meter: Option<MeterBound>,
}

impl Grant {
    pub fn attenuates(&self, parent: &Grant) -> bool {
        self.validate().is_ok()
            && parent.validate().is_ok()
            && self.start >= parent.start
            && self.until <= parent.until
            && self.operations.is_subset(&parent.operations)
            && self.resources.is_subset(&parent.resources)
            && match (&parent.meter, &self.meter) {
                (None, _) => true,
                (Some(p), Some(c)) => {
                    p.unit == c.unit
                        && c.max_per_call <= p.max_per_call
                        && c.max_total <= p.max_total
                }
                _ => false,
            }
    }
    fn validate(&self) -> Result<()> {
        name(&self.holder)?;
        require(
            self.start < self.until && !self.operations.is_empty() && !self.resources.is_empty(),
            Error::Invalid,
        )?;
        for op in &self.operations {
            name(op)?;
        }
        for resource in &self.resources {
            resource_id(resource)?;
        }
        Ok(())
    }
}

fn resource_id(s: &str) -> Result<()> {
    require(
        !s.is_empty() && s.len() <= 256 && s.is_ascii() && !s.bytes().any(|b| b.is_ascii_control()),
        Error::Invalid,
    )
}

/// Owner lookup and supplemental pool are chosen by the independently
/// supplied policy. The session caller never supplies a pool or approvers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub pool: String,
    pub reviewers: BTreeSet<String>,
    pub threshold: u8,
    pub max_duration: u64,
    pub reusable_inspection: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub origin: String,
    pub route: Option<Route>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub deployment: String,
    pub revision: u64,
    pub signer: Vec<u8>,
    pub revocation_issuer: Vec<u8>,
    pub keys: BTreeMap<String, Vec<u8>>,
    pub grants: BTreeMap<String, Grant>,
    pub sessions: BTreeMap<String, Session>,
}

pub struct Policy {
    pub(crate) cfg: Config,
    pub(crate) signer: EncodedKey,
    pub(crate) revocation_issuer: EncodedKey,
    pub(crate) keys: BTreeMap<String, EncodedKey>,
    pub(crate) digest: String,
}

fn parse_key(bytes: &[u8]) -> Result<EncodedKey> {
    let mut reader = Reader::new(bytes);
    let key = EncodedKey::decode(&mut reader).map_err(|_| Error::Identity)?;
    reader.finish().map_err(|_| Error::Identity)?;
    Ok(key)
}

impl Policy {
    pub fn new(cfg: Config) -> Result<Self> {
        name(&cfg.deployment)?;
        let signer = parse_key(&cfg.signer)?;
        let mut owners: BTreeSet<Vec<u8>> = component_keys(&signer).into_iter().collect();
        let revocation_issuer = parse_key(&cfg.revocation_issuer)?;
        require(revocation_issuer.suite == signer.suite, Error::Identity)?;
        for part in component_keys(&revocation_issuer) {
            require(owners.insert(part), Error::Identity)?;
        }
        let mut keys = BTreeMap::new();
        for (who, bytes) in &cfg.keys {
            name(who)?;
            let k = parse_key(bytes)?;
            // The pinned gateway suite establishes the floor for this pilot.
            require(k.suite == signer.suite, Error::Identity)?;
            for part in component_keys(&k) {
                require(owners.insert(part), Error::Identity)?;
            }
            keys.insert(who.clone(), k);
        }
        let digest = commitment::policy_digest(signer.suite, &cfg)?;
        let policy = Self {
            cfg,
            keys,
            digest,
            signer,
            revocation_issuer,
        };
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<()> {
        for (id, g) in &self.cfg.grants {
            name(id)?;
            g.validate()?;
            require(self.keys.contains_key(&g.holder), Error::Identity)?;
            if let Some(parent) = &g.parent {
                require(g.attenuates(self.grant(parent)?), Error::Scope)?;
            }
            self.chain(id)?;
        }
        let mut origins = BTreeSet::new();
        for (id, s) in &self.cfg.sessions {
            name(id)?;
            require(origins.insert(&s.origin), Error::Conflict)?;
            let origin = self.chain(&s.origin)?;
            if let Some(r) = &s.route {
                let pool = self.chain(&r.pool)?;
                require(
                    pool.len() < 8
                        && r.max_duration > 0
                        && r.threshold > 0
                        && usize::from(r.threshold) <= r.reviewers.len(),
                    Error::Invalid,
                )?;
                for who in &r.reviewers {
                    require(
                        self.keys.contains_key(who)
                            && !origin.iter().chain(pool.iter()).any(|g| &g.1.holder == who),
                        Error::Identity,
                    )?;
                }
                require(
                    !pool.iter().any(|g| {
                        origin
                            .iter()
                            .any(|o| g.0 == o.0 || g.1.holder == o.1.holder)
                    }),
                    Error::Identity,
                )?;
            }
        }
        require(!self.cfg.sessions.is_empty(), Error::Invalid)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.cfg)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::new(decode(bytes)?)
    }
    pub fn suite(&self) -> SuiteId {
        self.signer.suite
    }

    pub(crate) fn grant(&self, id: &str) -> Result<&Grant> {
        self.cfg.grants.get(id).ok_or(Error::Scope)
    }
    pub(crate) fn session(&self, id: &str) -> Result<&Session> {
        self.cfg.sessions.get(id).ok_or(Error::Scope)
    }
    pub(crate) fn route(&self, id: &str) -> Result<&Route> {
        self.session(id)?.route.as_ref().ok_or(Error::Scope)
    }
    pub(crate) fn chain(&self, id: &str) -> Result<Vec<(&str, &Grant)>> {
        let mut result = Vec::new();
        let mut current = Some(id);
        while let Some(node) = current {
            require(result.len() < 8, Error::Invalid)?;
            let (label, g) = self.cfg.grants.get_key_value(node).ok_or(Error::Scope)?;
            require(
                !result
                    .iter()
                    .any(|(_, prev): &(&str, &Grant)| prev.holder == g.holder),
                Error::Identity,
            )?;
            result.push((label.as_str(), g));
            current = g.parent.as_deref();
        }
        Ok(result)
    }
    pub(crate) fn caller(&self, session: &str) -> Result<&EncodedKey> {
        let origin = &self.session(session)?.origin;
        self.keys
            .get(&self.grant(origin)?.holder)
            .ok_or(Error::Identity)
    }
    pub fn origin_deadline(&self, session: &str) -> Result<u64> {
        Ok(self.grant(&self.session(session)?.origin)?.until)
    }
    pub fn issuer(&self, session: &str) -> Result<&str> {
        Ok(&self.grant(&self.route(session)?.pool)?.holder)
    }
    pub fn requester(&self, session: &str) -> Result<&str> {
        Ok(&self.grant(&self.session(session)?.origin)?.holder)
    }
    pub fn intent<C: Call>(&self, session: &str, deadline: u64, call: &C) -> Result<Intent> {
        let payload = String::from_utf8(encode(call)?).map_err(|_| Error::Invalid)?;
        require(payload.len() <= 64 * 1024, Error::Invalid)?;
        call.verify_bindings(self)?;
        let terms = call.meter()?;
        terms.validate()?;
        Ok(Intent {
            policy: self.digest.clone(),
            session: session.to_owned(),
            recipient: key_id(self.caller(session)?),
            deadline,
            terms,
            payload,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub operation: String,
    pub resource: String,
    pub unit: Option<String>,
    pub cost: u64,
    pub inspection: bool,
    pub disclosure: bool,
}
impl Terms {
    fn validate(&self) -> Result<()> {
        name(&self.operation)?;
        resource_id(&self.resource)?;
        if let Some(unit) = &self.unit {
            name(unit)?;
        }
        require(
            (self.cost > 0 && self.unit.is_some())
                || (self.cost == 0 && self.unit.is_none() && (self.inspection || self.disclosure)),
            Error::Invalid,
        )
    }
}

pub trait Call: Serialize + DeserializeOwned {
    /// Verify any external attestations against pinned policy on live use
    /// and replay. Adapters without external bindings need no proof.
    fn verify_bindings(&self, _: &Policy) -> Result<()> {
        Ok(())
    }
    /// Recomputed from the parsed typed operation on submit and independent replay.
    fn meter(&self) -> Result<Terms>;
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub(crate) policy: String,
    pub(crate) session: String,
    pub(crate) recipient: [u8; 32],
    pub(crate) deadline: u64,
    pub(crate) terms: Terms,
    pub(crate) payload: String,
}
impl Intent {
    pub(crate) fn checked<C: Call>(&self, p: &Policy) -> Result<C> {
        require(self.payload.len() <= 64 * 1024, Error::Invalid)?;
        let call: C = decode(self.payload.as_bytes())?;
        require(
            *self == p.intent(&self.session, self.deadline, &call)?,
            Error::Invalid,
        )?;
        Ok(call)
    }
    pub fn inspect(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    pub fn session(&self) -> &str {
        &self.session
    }
    pub fn deadline(&self) -> u64 {
        self.deadline
    }
    pub fn operation<C: Call>(&self, p: &Policy) -> Result<C> {
        self.checked::<C>(p)
    }
    pub fn terms(&self) -> &Terms {
        &self.terms
    }
    pub fn request(self, id: &str, note: &str, caller: &KeyPair) -> Result<Request> {
        let id = names::qualify(&self.session, id)?;
        note_text(note)?;
        let signature = sign(caller, REQUEST, &(&id, &self, note))?;
        Ok(Request {
            id,
            intent: self,
            note: note.to_owned(),
            signature,
        })
    }
    pub fn submit(
        self,
        id: &str,
        sequence: u64,
        approval: Option<&str>,
        caller: &KeyPair,
    ) -> Result<Submission> {
        let id = names::qualify(&self.session, id)?;
        let approval = approval
            .map(|a| names::qualify(&self.session, a))
            .transpose()?;
        let signature = sign(caller, ACTION, &(&id, sequence, &self, &approval))?;
        Ok(Submission {
            id,
            sequence,
            intent: self,
            approval,
            signature,
        })
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub(crate) id: String,
    pub(crate) intent: Intent,
    pub(crate) note: String,
    signature: Vec<u8>,
}
impl Request {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
    pub fn inspect(&self) -> Result<Vec<u8>> {
        encode(&(&self.id, &self.intent, &self.note))
    }
    pub fn note(&self) -> &str {
        &self.note
    }
    pub fn commitment(&self, policy: &Policy) -> Result<String> {
        require(self.intent.policy == policy.digest, Error::Identity)?;
        policy.digest_object(Tag::Review, self)
    }
    pub(crate) fn check<C: Call>(&self, p: &Policy) -> Result<()> {
        names::check_qualified(&self.intent.session, &self.id)?;
        note_text(&self.note)?;
        check(
            p.caller(&self.intent.session)?,
            REQUEST,
            &(&self.id, &self.intent, &self.note),
            &self.signature,
        )?;
        self.intent.checked::<C>(p)?;
        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub(crate) id: String,
    pub(crate) sequence: u64,
    pub(crate) intent: Intent,
    pub(crate) approval: Option<String>,
    signature: Vec<u8>,
}
impl Submission {
    pub(crate) fn check<C: Call>(&self, p: &Policy) -> Result<C> {
        names::check_qualified(&self.intent.session, &self.id)?;
        if let Some(id) = &self.approval {
            names::check_qualified(&self.intent.session, id)?;
        }
        check(
            p.caller(&self.intent.session)?,
            ACTION,
            &(&self.id, self.sequence, &self.intent, &self.approval),
            &self.signature,
        )?;
        self.intent.checked::<C>(p)
    }
}

fn note_text(s: &str) -> Result<()> {
    require(
        s.len() <= 512 && s.bytes().all(|b| matches!(b, 32..=126)),
        Error::Invalid,
    )
}

impl Request {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    pub fn decode<C: Call>(p: &Policy, bytes: &[u8]) -> Result<Self> {
        let r: Self = decode(bytes)?;
        r.check::<C>(p)?;
        Ok(r)
    }
}

impl Submission {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    pub fn decode<C: Call>(p: &Policy, bytes: &[u8]) -> Result<Self> {
        let s: Self = decode(bytes)?;
        s.check::<C>(p)?;
        Ok(s)
    }
}
