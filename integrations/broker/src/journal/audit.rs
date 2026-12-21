//! Independent, read-only replay from canonical evidence and out-of-band
//! trust inputs. No SQLite, caller secrets, service access or wall clock.
use super::*;

#[derive(Debug, Serialize)]
pub struct Report {
    pub records: u64,
    pub anchored_through: u64,
    pub reviews_at_log_end: BTreeMap<String, ReviewStatus>,
    pub unresolved: Vec<String>,
    pub totals: Option<BTreeMap<String, Totals>>,
    pub timeline: Vec<Entry>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub index: u64,
    pub host_time: u64,
    pub event: Fact,
}

#[derive(Debug, Serialize)]
pub enum Fact {
    Initial,
    Requested {
        request: String,
        session: String,
        commitment: String,
        deadline: u64,
    },
    Reviewed {
        request: String,
        voter: String,
        decision: Decision,
    },
    Transition {
        request: String,
        phase: ReviewStatus,
    },
    Revoked {
        target: Revocation,
        issuer_kid: String,
        order_id: String,
    },
    Authorization {
        operation: String,
        session: String,
        request: Option<String>,
        commitment: String,
        unit: Option<String>,
        cost: u64,
        decision: Status,
        receipt: String,
        attempt: String,
    },
    Dispatch {
        operation: String,
        key: String,
    },
    HostOutcome {
        operation: String,
        outcome: Status,
    },
    HostReconciliation {
        operation: String,
        outcome: Status,
    },
}

impl Fact {
    fn redact(policy: &Policy, e: &Event) -> Result<Self> {
        Ok(match e {
            Event::Initial => Self::Initial,
            Event::Request(r) => Self::Requested {
                request: r.id.clone(),
                session: r.intent.session.clone(),
                commitment: policy.digest_object(Tag::Intent, &r.intent)?,
                deadline: r.intent.deadline,
            },
            Event::Vote(v) => Self::Reviewed {
                request: v.request.clone(),
                voter: v.voter.clone(),
                decision: v.decision,
            },
            Event::Issue { request, .. } => Self::Transition {
                request: request.clone(),
                phase: ReviewStatus::Issued,
            },
            Event::Advance { request, phase } => Self::Transition {
                request: request.clone(),
                phase: *phase,
            },
            Event::Revoke(r) => Self::Revoked {
                target: r.target().clone(),
                issuer_kid: to_hex(&r.issuer_kid()),
                order_id: to_hex(&r.id()),
            },
            Event::Authorize {
                submission: s,
                decision,
                receipt,
                attempt,
            } => Self::Authorization {
                operation: s.id.clone(),
                session: s.intent.session.clone(),
                request: s.approval.clone(),
                commitment: policy.digest_object(Tag::Intent, &s.intent)?,
                unit: s.intent.terms.unit.clone(),
                cost: s.intent.terms.cost,
                decision: *decision,
                receipt: receipt.clone(),
                attempt: attempt.clone(),
            },
            Event::Dispatch { operation, key } => Self::Dispatch {
                operation: operation.clone(),
                key: key.clone(),
            },
            Event::Exec { operation, outcome } => Self::HostOutcome {
                operation: operation.clone(),
                outcome: *outcome,
            },
            Event::Reconcile { operation, outcome } => Self::HostReconciliation {
                operation: operation.clone(),
                outcome: *outcome,
            },
        })
    }
}

/// Independent accounting fold. Walk direct parent links, without using the
/// live projection's chain iterator, reserve, settle or remaining functions.
#[derive(Default, Copy, Clone)]
struct RecordedTotals {
    settled: u64,
    unresolved: u64,
    released: u128,
}
#[derive(Default)]
struct Accounting {
    pending: BTreeMap<String, (String, u64)>,
    totals: BTreeMap<String, RecordedTotals>,
}
impl Accounting {
    fn observe(&mut self, p: &Policy, e: &Event) -> Result<()> {
        let (mut node, cost, outcome) = match e {
            Event::Authorize {
                submission: s,
                decision: Status::Pending,
                ..
            } => {
                let leaf = if s.approval.is_some() {
                    &p.route(&s.intent.session)?.pool
                } else {
                    &p.session(&s.intent.session)?.origin
                };
                let cost = s.intent.terms.cost;
                require(
                    self.pending
                        .insert(s.id.clone(), (leaf.clone(), cost))
                        .is_none(),
                    Error::Evidence,
                )?;
                (leaf.clone(), cost, None)
            }
            Event::Exec { operation, outcome } | Event::Reconcile { operation, outcome }
                if !matches!(outcome, Status::Unknown | Status::ProviderConflict) =>
            {
                let (leaf, cost) = self.pending.remove(operation).ok_or(Error::Evidence)?;
                (leaf, cost, Some(*outcome))
            }
            _ => return Ok(()),
        };
        loop {
            let g = p.grant(&node)?;
            if let Some(m) = &g.meter {
                let t = self.totals.entry(node).or_default();
                if let Some(status) = outcome {
                    t.unresolved = t.unresolved.checked_sub(cost).ok_or(Error::Evidence)?;
                    if status == Status::Succeeded {
                        t.settled = t.settled.checked_add(cost).ok_or(Error::Evidence)?;
                    } else {
                        t.released = t
                            .released
                            .checked_add(u128::from(cost))
                            .ok_or(Error::Evidence)?;
                    }
                } else {
                    t.unresolved = t.unresolved.checked_add(cost).ok_or(Error::Evidence)?;
                }
                require(
                    u128::from(t.settled) + u128::from(t.unresolved) <= u128::from(m.max_total()),
                    Error::Evidence,
                )?;
            }
            let Some(parent) = &g.parent else { break };
            node = parent.clone();
        }
        Ok(())
    }
}

pub fn audit<C: Call>(
    policy: &Policy,
    bytes: &[u8],
    anchor: Option<&Anchor>,
    require_final: bool,
) -> Result<Report> {
    require(!bytes.is_empty() && bytes.ends_with(b"\n"), Error::Evidence)?;
    if require_final {
        require(anchor.is_some(), Error::MissingAnchor)?;
    }
    let mut state = State::new(policy);
    let mut independent = Accounting::default();
    let mut timeline = Vec::new();
    let mut anchored_through = 0;
    for line in bytes[..bytes.len() - 1].split(|b| *b == b'\n') {
        let mut fact = None;
        replay::<C>(policy, &mut state, line, |event| {
            independent.observe(policy, event)?;
            fact = Some(Fact::redact(policy, event)?);
            Ok(())
        })?;
        timeline.push(Entry {
            index: state.index,
            host_time: state.last_time,
            event: fact.ok_or(Error::Evidence)?,
        });
        if let Some(a) = anchor
            && a.count == state.index
        {
            require(
                a.policy == policy.digest && a.head == state.head,
                Error::WrongAnchor,
            )?;
            anchored_through = state.index;
        }
    }
    require(anchor.is_none() || anchored_through > 0, Error::WrongAnchor)?;
    require(
        !require_final || anchored_through == state.index,
        Error::WrongAnchor,
    )?;
    for (id, grant) in &policy.cfg.grants {
        if let Some(m) = &grant.meter {
            let expected = independent.totals.get(id).copied().unwrap_or_default();
            let t = state.ledger.balance(id, m)?;
            require(
                t.settled() == expected.settled
                    && t.unresolved() == expected.unresolved
                    && t.released() == expected.released,
                Error::Evidence,
            )?;
        }
    }
    let reviews_at_log_end = state
        .approvals
        .keys()
        .map(|id| {
            Ok((
                id.clone(),
                state.review_status(policy, id, state.last_time)?,
            ))
        })
        .collect::<Result<_>>()?;
    Ok(Report {
        records: state.index,
        anchored_through,
        reviews_at_log_end,
        unresolved: independent.pending.into_keys().collect(),
        totals: require_final.then(|| state.ledger.into_totals()),
        timeline,
    })
}
