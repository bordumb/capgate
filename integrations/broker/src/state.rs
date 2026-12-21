use super::*;
use std::collections::VecDeque;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub enum Revocation {
    Grant(String),
    Session(String),
    Approval(String),
    Key(String),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum Decision {
    Approve,
    Deny,
    Cancel,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum ReviewStatus {
    Pending,
    Denied,
    Cancelled,
    Approved,
    Issuing,
    Issued,
    Active,
    Expired,
    Revoked,
    Used,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum Status {
    Denied(Error),
    Pending,
    Claimed,
    NotExecuted,
    Succeeded,
    ConfirmedNoEffect,
    Unknown,
}
impl Status {
    pub fn rpc_code(self) -> Option<i32> {
        match self {
            Self::Unknown | Self::Claimed => Some(-32006),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    pub(crate) request: String,
    pub(crate) voter: String,
    pub(crate) decision: Decision,
    signature: Vec<u8>,
}
impl Vote {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode(bytes)
    }
}
impl Request {
    /// A decision signs the complete immutable request, including the displayed
    /// note. It cannot change the reviewed operation or extend the deadline.
    pub fn decide(&self, voter: &str, key: &KeyPair, decision: Decision) -> Result<Vote> {
        let signature = sign(key, DECISION, &(self, voter, decision))?;
        Ok(Vote {
            request: self.id.clone(),
            voter: voter.to_owned(),
            decision,
            signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Event {
    Initial,
    Request(Request),
    Vote(Vote),
    Advance {
        request: String,
        phase: ReviewStatus,
    },
    Issue {
        request: String,
        signature: Vec<u8>,
    },
    Revoke(Revocation),
    Authorize {
        submission: Submission,
        decision: Status,
        receipt: String,
        attempt: String,
    },
    Dispatch {
        operation: String,
        key: String,
    },
    Exec {
        operation: String,
        outcome: Status,
    },
    Reconcile {
        operation: String,
        outcome: Status,
    },
}

pub(crate) struct Approval {
    pub request: Request,
    state: ReviewStatus,
    votes: BTreeMap<String, Vote>,
}
pub(crate) struct Attempt {
    pub sub: Submission,
    pub status: Status,
    pub receipt: String,
    pub attempt: String,
    pub idempotency: Option<String>,
    pub auth_index: u64,
    branch: Option<String>,
}

pub(crate) struct State {
    pub approvals: BTreeMap<String, Approval>,
    pub operations: BTreeMap<String, Attempt>,
    // At most one pending record per identical intent and one reusable
    // route per session/operation/resource. Status is checked at lookup.
    pending: BTreeMap<String, String>,
    active: BTreeMap<(String, String, String), String>,
    recent: BTreeMap<[u8; 32], VecDeque<u64>>,
    revoked: BTreeSet<Revocation>,
    pub ledger: Ledger,
    sequences: BTreeMap<(String, Option<String>), u64>,
    unresolved: BTreeMap<String, String>,
    pub last_time: u64,
    pub index: u64,
    pub head: String,
}

impl State {
    pub fn new(p: &Policy) -> Self {
        Self {
            ledger: Ledger::new(p),
            approvals: BTreeMap::new(),
            operations: BTreeMap::new(),
            pending: BTreeMap::new(),
            active: BTreeMap::new(),
            recent: BTreeMap::new(),
            revoked: BTreeSet::new(),
            sequences: BTreeMap::new(),
            unresolved: BTreeMap::new(),
            last_time: 0,
            index: 0,
            head: p.digest.clone(),
        }
    }
    pub fn operation(&self, id: &str) -> Result<&Attempt> {
        self.operations.get(id).ok_or(Error::NotFound)
    }

    fn live(&self, scope: Revocation) -> Result<()> {
        require(!self.revoked.contains(&scope), Error::Revoked)
    }
    fn check_chain(&self, p: &Policy, id: &str, now: u64, deadline: u64) -> Result<()> {
        for (node, grant) in p.chain(id)? {
            self.live(Revocation::Grant(node.to_owned()))?;
            self.live(Revocation::Key(grant.holder.clone()))?;
            require(
                grant.start <= now && now < deadline && deadline <= grant.until,
                Error::Expired,
            )?;
        }
        Ok(())
    }
    fn origin<'a>(&self, p: &'a Policy, intent: &Intent, now: u64) -> Result<&'a str> {
        self.live(Revocation::Session(intent.session.clone()))?;
        let session = p.session(&intent.session)?;
        self.check_chain(p, &session.origin, now, intent.deadline)?;
        Ok(&session.origin)
    }
    fn allows(g: &Grant, t: &Terms) -> bool {
        g.operations.contains(&t.operation) && g.resources.contains(&t.resource)
    }
    fn check_review(&self, p: &Policy, r: &Request, now: u64) -> Result<()> {
        let origin = self.origin(p, &r.intent, now)?;
        self.live(Revocation::Approval(r.id.clone()))?;
        let route = p.route(&r.intent.session)?;
        self.check_chain(p, &route.pool, now, r.intent.deadline)?;
        require(
            Self::allows(p.grant(&route.pool)?, &r.intent.terms),
            Error::Scope,
        )?;
        if route.reusable_inspection {
            require(
                r.intent.terms.inspection
                    && !r.intent.terms.disclosure
                    && r.intent.terms.cost == 0
                    && !Self::allows(p.grant(origin)?, &r.intent.terms),
                Error::Scope,
            )?;
        }
        Ok(())
    }
    fn review_authority(&self, p: &Policy, a: &Approval, now: u64) -> Result<()> {
        self.check_review(p, &a.request, now)?;
        for voter in a.votes.keys() {
            self.live(Revocation::Key(voter.clone()))?;
        }
        Ok(())
    }
    pub fn review_status(&self, p: &Policy, id: &str, now: u64) -> Result<ReviewStatus> {
        require(now >= self.last_time, Error::Clock)?;
        let a = self.approvals.get(id).ok_or(Error::NotFound)?;
        if matches!(
            a.state,
            ReviewStatus::Used | ReviewStatus::Denied | ReviewStatus::Cancelled
        ) {
            return Ok(a.state);
        }
        match self.review_authority(p, a, now) {
            Ok(()) => Ok(a.state),
            Err(Error::Expired) => Ok(ReviewStatus::Expired),
            Err(Error::Revoked) => Ok(ReviewStatus::Revoked),
            Err(e) => Err(e),
        }
    }
    pub fn duplicate(&self, p: &Policy, r: &Request, now: u64) -> Result<Option<String>> {
        if let Some(a) = self.approvals.get(&r.id) {
            require(a.request == *r, Error::Conflict)?;
            return Ok(Some(r.id.clone()));
        }
        if let Some(id) = self.pending.get(&digest(&r.intent)?)
            && self.review_status(p, id, now)? == ReviewStatus::Pending
        {
            return Ok(Some(id.clone()));
        }
        Ok(None)
    }
    fn queue<C: Call>(&mut self, p: &Policy, r: Request, at: u64) -> Result<()> {
        r.check::<C>(p)?;
        self.check_review(p, &r, at)?;
        require(self.duplicate(p, &r, at)?.is_none(), Error::Conflict)?;
        require(
            r.intent.deadline - at <= p.route(&r.intent.session)?.max_duration,
            Error::Expired,
        )?;
        let fingerprint = digest(&r.intent)?;
        // Session -> recipient is immutable. This identity-wide bound
        // also covers all requests in each of its sessions.
        let recent = self.recent.entry(r.intent.recipient).or_default();
        while recent.front().is_some_and(|t| at - *t >= 60) {
            recent.pop_front();
        }
        require(recent.len() < 8, Error::RateLimited)?;
        recent.push_back(at);
        self.pending.insert(fingerprint, r.id.clone());
        self.approvals.insert(
            r.id.clone(),
            Approval {
                request: r,
                state: ReviewStatus::Pending,
                votes: BTreeMap::new(),
            },
        );
        Ok(())
    }
    pub fn repeated_vote(&self, v: &Vote) -> bool {
        self.approvals
            .get(&v.request)
            .and_then(|a| a.votes.get(&v.voter))
            == Some(v)
    }
    fn vote(&mut self, p: &Policy, v: Vote, at: u64) -> Result<()> {
        let a = self.approvals.get(&v.request).ok_or(Error::NotFound)?;
        self.review_authority(p, a, at)?;
        let session = &a.request.intent.session;
        let route = p.route(session)?;
        self.live(Revocation::Key(v.voter.clone()))?;
        let key = p.keys.get(&v.voter).ok_or(Error::Identity)?;
        check(
            key,
            DECISION,
            &(&a.request, &v.voter, v.decision),
            &v.signature,
        )?;
        let next = match v.decision {
            Decision::Cancel => {
                require(
                    key_id(key) == a.request.intent.recipient
                        && matches!(
                            a.state,
                            ReviewStatus::Pending
                                | ReviewStatus::Approved
                                | ReviewStatus::Issuing
                                | ReviewStatus::Issued
                                | ReviewStatus::Active
                        ),
                    Error::Conflict,
                )?;
                ReviewStatus::Cancelled
            }
            d => {
                require(
                    a.state == ReviewStatus::Pending && !a.votes.contains_key(&v.voter),
                    Error::Conflict,
                )?;
                require(route.reviewers.contains(&v.voter), Error::Identity)?;
                if d == Decision::Deny {
                    ReviewStatus::Denied
                } else if a.votes.len() + 1 == route.threshold as usize {
                    ReviewStatus::Approved
                } else {
                    ReviewStatus::Pending
                }
            }
        };
        let entry = self.approvals.get_mut(&v.request).ok_or(Error::NotFound)?;
        entry.state = next;
        entry.votes.insert(v.voter.clone(), v);
        Ok(())
    }
    pub fn issue_body(&self, p: &Policy, id: &str) -> Result<Vec<u8>> {
        let a = self.approvals.get(id).ok_or(Error::NotFound)?;
        let session = &a.request.intent.session;
        let route = p.route(session)?;
        // The pinned policy fixes the origin, issuing branch, session and
        // recipient. The request fixes the exact call and absolute deadline.
        encode(&(
            &p.digest,
            &p.session(session)?.origin,
            &route.pool,
            &a.request,
            &a.votes,
        ))
    }
    fn issue(&mut self, p: &Policy, id: &str, signature: &[u8], at: u64) -> Result<()> {
        let a = self.approvals.get(id).ok_or(Error::NotFound)?;
        self.review_authority(p, a, at)?;
        require(a.state == ReviewStatus::Issuing, Error::Conflict)?;
        let issuer = p.issuer(&a.request.intent.session)?;
        let key = p.keys.get(issuer).ok_or(Error::Identity)?;
        verify_channel_auth(key, ISSUE, &self.issue_body(p, id)?, signature)
            .map_err(|_| Error::Identity)?;
        self.approvals.get_mut(id).ok_or(Error::NotFound)?.state = ReviewStatus::Issued;
        Ok(())
    }
    fn advance(&mut self, p: &Policy, id: &str, next: ReviewStatus, at: u64) -> Result<()> {
        let a = self.approvals.get(id).ok_or(Error::NotFound)?;
        self.review_authority(p, a, at)?;
        require(
            matches!(
                (a.state, next),
                (ReviewStatus::Approved, ReviewStatus::Issuing)
                    | (ReviewStatus::Issued, ReviewStatus::Active)
            ),
            Error::Conflict,
        )?;
        if next == ReviewStatus::Active && p.route(&a.request.intent.session)?.reusable_inspection {
            let i = &a.request.intent;
            let key = (
                i.session.clone(),
                i.terms.operation.clone(),
                i.terms.resource.clone(),
            );
            if let Some(other) = self.active.get(&key)
                && self.review_status(p, other, at)? == ReviewStatus::Active
            {
                return Err(Error::Conflict);
            }
            self.active.insert(key, id.to_owned());
        }
        self.approvals.get_mut(id).ok_or(Error::NotFound)?.state = next;
        Ok(())
    }

    fn authority(&self, p: &Policy, s: &Submission, at: u64, claiming: bool) -> Result<String> {
        let t = &s.intent.terms;
        let origin = self.origin(p, &s.intent, at)?;
        if let Some(id) = &s.approval {
            let a = self.approvals.get(id).ok_or(Error::ApprovalInvalid)?;
            require(s.intent == a.request.intent, Error::ApprovalInvalid)?;
            self.review_authority(p, a, at)?;
            let route = p.route(&s.intent.session)?;
            let need = if claiming && !route.reusable_inspection {
                ReviewStatus::Used
            } else {
                ReviewStatus::Active
            };
            if a.state == ReviewStatus::Used && !claiming {
                return Err(Error::ApprovalConsumed);
            }
            require(a.state == need, Error::ApprovalRequired)?;
            Ok(route.pool.clone())
        } else {
            require(Self::allows(p.grant(origin)?, t), Error::Scope)?;
            require(!t.disclosure, Error::ApprovalRequired)?;
            Ok(origin.to_owned())
        }
    }
    pub fn next_sequence(&self, session: &str, approval: Option<&str>) -> Result<u64> {
        self.sequences
            .get(&(session.to_owned(), approval.map(String::from)))
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(Error::Sequence)
    }
    fn effect(intent: &Intent) -> Result<String> {
        digest(&("effect/1", &intent.policy, &intent.terms, &intent.payload))
    }
    pub fn authorize(&self, p: &Policy, s: &Submission, at: u64) -> Result<String> {
        let id = self.authority(p, s, at, false)?;
        require(
            s.sequence == self.next_sequence(&s.intent.session, s.approval.as_deref())?,
            Error::Sequence,
        )?;
        require(
            !self.unresolved.contains_key(&Self::effect(&s.intent)?),
            Error::Unresolved,
        )?;
        self.ledger.check(p, &id, &s.intent.terms)?;
        Ok(id)
    }
    pub fn can_claim(&self, p: &Policy, id: &str, at: u64) -> Result<()> {
        let a = self.operation(id)?;
        require(a.status == Status::Pending, Error::Conflict)?;
        let branch = self.authority(p, &a.sub, at, true)?;
        require(a.branch.as_ref() == Some(&branch), Error::Evidence)
    }
    fn accept(
        &mut self,
        p: &Policy,
        s: Submission,
        at: u64,
        decision: Status,
        receipt: String,
        attempt: String,
    ) -> Result<()> {
        require(!self.operations.contains_key(&s.id), Error::Conflict)?;
        let evaluated = self.authorize(p, &s, at);
        let branch = match evaluated {
            Ok(leaf) => {
                require(decision == Status::Pending, Error::Evidence)?;
                let effect = Self::effect(&s.intent)?;
                self.ledger.reserve(p, &leaf, &s.intent.terms)?;
                self.unresolved.insert(effect, s.id.clone());
                self.sequences
                    .insert((s.intent.session.clone(), s.approval.clone()), s.sequence);
                if let Some(r) = &s.approval
                    && !p.route(&s.intent.session)?.reusable_inspection
                {
                    self.approvals
                        .get_mut(r)
                        .ok_or(Error::ApprovalInvalid)?
                        .state = ReviewStatus::Used;
                }
                Some(leaf)
            }
            Err(err) => {
                require(decision == Status::Denied(err), Error::Evidence)?;
                None
            }
        };
        self.operations.insert(
            s.id.clone(),
            Attempt {
                sub: s,
                status: decision,
                receipt,
                attempt,
                idempotency: None,
                auth_index: self.index + 1,
                branch,
            },
        );
        Ok(())
    }
    pub fn dispatch_key(&self, p: &Policy, id: &str) -> Result<String> {
        let a = self.operation(id)?;
        digest(&("dispatch/1", &p.cfg.deployment, &a.receipt, &a.attempt))
    }
    fn settle(&mut self, p: &Policy, id: &str, outcome: Status, reconciling: bool) -> Result<()> {
        let a = self.operation(id)?;
        let legal = matches!(
            (a.status, reconciling, outcome),
            (Status::Pending, false, Status::NotExecuted)
                | (
                    Status::Claimed,
                    false,
                    Status::Unknown | Status::Succeeded | Status::ConfirmedNoEffect
                )
                | (
                    Status::Unknown,
                    true,
                    Status::ConfirmedNoEffect | Status::Succeeded
                )
        );
        require(legal, Error::Evidence)?;
        if outcome != Status::Unknown {
            let key = Self::effect(&a.sub.intent)?;
            let branch = a.branch.clone().ok_or(Error::Evidence)?;
            let cost = a.sub.intent.terms.cost;
            self.ledger
                .close(p, &branch, cost, outcome == Status::Succeeded)?;
            self.unresolved.remove(&key);
        }
        self.operations.get_mut(id).ok_or(Error::NotFound)?.status = outcome;
        Ok(())
    }

    pub fn apply<C: Call>(&mut self, p: &Policy, at: u64, event: Event) -> Result<()> {
        require(at >= self.last_time, Error::Clock)?;
        match event {
            Event::Initial => require(self.index == 0, Error::Evidence)?,
            Event::Request(r) => self.queue::<C>(p, r, at)?,
            Event::Vote(v) => self.vote(p, v, at)?,
            Event::Issue { request, signature } => self.issue(p, &request, &signature, at)?,
            Event::Advance { request, phase } => self.advance(p, &request, phase, at)?,
            Event::Revoke(r) => {
                match &r {
                    Revocation::Grant(id) => {
                        p.grant(id)?;
                    }
                    Revocation::Session(id) => {
                        p.session(id)?;
                    }
                    Revocation::Approval(id) => {
                        require(self.approvals.contains_key(id), Error::NotFound)?
                    }
                    Revocation::Key(id) => require(p.keys.contains_key(id), Error::NotFound)?,
                }
                require(self.revoked.insert(r), Error::Conflict)?;
            }
            Event::Authorize {
                submission,
                decision,
                receipt,
                attempt,
            } => {
                submission.check::<C>(p)?;
                let expected = ids(p, &submission)?;
                require(
                    (receipt.clone(), attempt.clone()) == expected,
                    Error::Evidence,
                )?;
                self.accept(p, submission, at, decision, receipt, attempt)?;
            }
            Event::Dispatch { operation, key } => {
                self.can_claim(p, &operation, at)?;
                require(self.dispatch_key(p, &operation)? == key, Error::Evidence)?;
                let item = self.operations.get_mut(&operation).ok_or(Error::NotFound)?;
                item.status = Status::Claimed;
                item.idempotency = Some(key);
            }
            Event::Exec { operation, outcome } => self.settle(p, &operation, outcome, false)?,
            Event::Reconcile { operation, outcome } => self.settle(p, &operation, outcome, true)?,
        }
        self.last_time = at;
        Ok(())
    }
}

pub(crate) fn ids(p: &Policy, s: &Submission) -> Result<(String, String)> {
    let receipt = digest(&(
        "receipt/1",
        &p.digest,
        &s.id,
        &s.intent,
        s.sequence,
        &s.approval,
    ))?;
    let attempt = digest(&("attempt/1", &receipt))?;
    Ok((receipt, attempt))
}
