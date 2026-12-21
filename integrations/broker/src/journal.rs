//! Single-writer signed journal. All authority changes share one ordered log.
//! Balances exist only in the journal projection rebuilt on open.
use super::*;
mod audit;
mod inspection;
pub use audit::*;
pub use inspection::Inspection;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use state::{Event, State, ids};
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{File, OpenOptions},
    marker::PhantomData,
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    number: u64,
    at: u64,
    previous: String,
    event: Event,
    signature: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    policy: String,
    count: u64,
    head: String,
}
impl Anchor {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode(bytes)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Outcome {
    Succeeded,
    ConfirmedNoEffect,
    Uncertain,
    /// Provider returned a different request for this dispatch key.
    ProviderConflict,
}

impl Outcome {
    fn status(self) -> Status {
        match self {
            Self::Succeeded => Status::Succeeded,
            Self::ConfirmedNoEffect => Status::ConfirmedNoEffect,
            Self::Uncertain => Status::Unknown,
            Self::ProviderConflict => Status::ProviderConflict,
        }
    }
}

pub trait Adapter<C: Call> {
    /// Check target health. Mutable preconditions must also be checked atomically by execute.
    fn ready(&self, call: &C) -> bool;
    fn execute(&mut self, call: &C, key: &str) -> Outcome;
    /// Absence alone is never authoritative for releasing a reservation.
    fn reconcile(&self, call: &C, key: &str) -> Outcome;
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Reply {
    pub receipt: String,
    pub attempt: String,
    pub status: Status,
}

pub struct Broker<C> {
    db: Connection,
    policy: Policy,
    signer: KeyPair,
    state: State,
    _lock: File,
    poisoned: bool,
    clock: Box<dyn Fn() -> u64>,
    _call: PhantomData<C>,
}

const MAX_RECORD: usize = 1024 * 1024;

fn head(db: &Connection) -> Result<String> {
    db.query_row(
        "SELECT digest FROM journal ORDER BY i DESC LIMIT 1",
        [],
        |r| r.get(0),
    )
    .map_err(Into::into)
}

fn visit(
    policy: &Policy,
    db: &Connection,
    mut process: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut stmt = db.prepare("SELECT i,bytes,digest FROM journal ORDER BY i")?;
    let mut rows = stmt.query([])?;
    let mut count = 0u64;
    while let Some(row) = rows.next()? {
        count += 1;
        let bytes = row.get_ref(1)?.as_blob().map_err(|_| Error::Evidence)?;
        require(
            row.get::<_, i64>(0)? == count as i64
                && bytes.len() <= MAX_RECORD
                && row.get::<_, String>(2)? == policy.journal_digest(bytes)?,
            Error::Evidence,
        )?;
        process(bytes)?;
    }
    require(count > 0, Error::Evidence)
}

fn replay<C: Call>(
    p: &Policy,
    state: &mut State,
    bytes: &[u8],
    inspect: impl FnOnce(&Event) -> Result<()>,
) -> Result<()> {
    require(bytes.len() <= MAX_RECORD, Error::Evidence)?;
    let r: Record = decode(bytes)?;
    require(
        r.number == state.index + 1
            && r.previous == state.head
            && (r.number != 1 || matches!(r.event, Event::Initial)),
        Error::Evidence,
    )?;
    check(
        &p.signer,
        RECEIPT,
        &(r.number, r.at, &r.previous, &r.event),
        &r.signature,
    )?;
    inspect(&r.event)?;
    state.apply::<C>(p, r.at, r.event)?;
    state.index = r.number;
    state.head = p.journal_digest(bytes)?;
    Ok(())
}

impl<C: Call> Broker<C> {
    /// The caller supplies a trusted, private, stable operator directory and clock.
    /// Provision is exclusive. Reopen will never create a new store.
    pub fn open(
        path: &Path,
        policy: Policy,
        signer: KeyPair,
        clock: impl Fn() -> u64 + 'static,
        provision: bool,
    ) -> Result<Self> {
        require(signer.public_key() == policy.signer, Error::Identity)?;
        use std::os::unix::fs::MetadataExt;
        let path = private_db(path)?;
        let database = OpenOptions::new()
            .read(true)
            .write(true)
            .mode(0o600)
            .create_new(provision)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| Error::Storage)?;
        let meta = database.metadata().map_err(|_| Error::Storage)?;
        capgate_files::check_single_link(&meta, true).map_err(|_| Error::Storage)?;
        drop(database);
        // BSD locks on the SQLite descriptor conflict with SQLite itself
        // on macOS. Keep the lease on an inode-specific sibling.
        let lock_path = path.with_file_name(format!(".pilot-{}-{}", meta.dev(), meta.ino()));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .mode(0o600)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(lock_path)
            .map_err(|_| Error::Storage)?;
        capgate_files::check_single_link(&lock.metadata().map_err(|_| Error::Storage)?, true)
            .map_err(|_| Error::Storage)?;
        lock.try_lock().map_err(|_| Error::Busy)?;
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut state = State::new(&policy);
        if !provision {
            visit(&policy, &db, |bytes| {
                replay::<C>(&policy, &mut state, bytes, |_| Ok(()))
            })?;
        }
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;",
        )?;
        require(
            db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))? == "wal"
                && db.query_row("PRAGMA synchronous", [], |r| r.get::<_, u32>(0))? == 2,
            Error::Storage,
        )?;
        if provision {
            db.execute_batch("CREATE TABLE journal(i INTEGER PRIMARY KEY, bytes BLOB NOT NULL, digest TEXT NOT NULL) STRICT;")?;
        }
        let mut broker = Self {
            db,
            policy,
            signer,
            state,
            _lock: lock,
            clock: Box::new(clock),
            poisoned: false,
            _call: PhantomData,
        };
        if provision {
            broker.append(Event::Initial)?;
        } else {
            broker.recover()?;
        }
        Ok(broker)
    }

    fn recover(&mut self) -> Result<()> {
        let incomplete: Vec<_> = self
            .state
            .operations
            .iter()
            .filter_map(|(op, a)| match a.status {
                Status::Claimed => Some((op.clone(), Status::Unknown)),
                Status::Pending => Some((op.clone(), Status::NotExecuted)),
                _ => None,
            })
            .collect();
        for (operation, outcome) in incomplete {
            self.append(Event::Exec { operation, outcome })?;
        }
        Ok(())
    }

    fn append(&mut self, event: Event) -> Result<()> {
        self.transact(|_, _, _| Ok(event))
    }

    fn transact(
        &mut self,
        build: impl FnOnce(&State, &Policy, u64) -> Result<Event>,
    ) -> Result<()> {
        self.transition(|state, policy, at| Ok((Some(build(state, policy, at)?), ())))
    }

    // Even coalescing and phase selection use the transaction's one time
    // sample. A no-op returns its result without writing a new record.
    fn transition<T>(
        &mut self,
        build: impl FnOnce(&State, &Policy, u64) -> Result<(Option<Event>, T)>,
    ) -> Result<T> {
        require(!self.poisoned, Error::Storage)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let at = (self.clock)();
        let s = &mut self.state;
        require(at >= s.last_time, Error::Clock)?;
        if s.index > 0 {
            require(head(&tx)? == s.head, Error::Conflict)?;
        }
        let (event, result) = build(s, &self.policy, at)?;
        let Some(event) = event else {
            return Ok(result);
        };
        let number = s.index.checked_add(1).ok_or(Error::Storage)?;
        if let Event::Dispatch { operation, .. } = &event {
            let a = s.operation(operation)?;
            let bytes: Vec<u8> = tx.query_row(
                "SELECT bytes FROM journal WHERE i=?1",
                [i64::try_from(a.auth_index).map_err(|_| Error::Storage)?],
                |r| r.get(0),
            )?;
            require(bytes.len() <= MAX_RECORD, Error::Evidence)?;
            let prior: Record = decode(&bytes)?;
            check(
                &self.policy.signer,
                RECEIPT,
                &(prior.number, prior.at, &prior.previous, &prior.event),
                &prior.signature,
            )?;
            require(
                prior.number == a.auth_index
                    && matches!(prior.event,Event::Authorize{submission,receipt,attempt,decision:Status::Pending} if submission==a.sub && receipt==a.receipt && attempt==a.attempt),
                Error::Evidence,
            )?;
        }
        let signature = sign(&self.signer, RECEIPT, &(number, at, &s.head, &event))?;
        let record = Record {
            number,
            at,
            previous: s.head.clone(),
            event,
            signature,
        };
        let bytes = encode(&record)?;
        require(bytes.len() <= MAX_RECORD, Error::Invalid)?;
        let digest = self.policy.journal_digest(&bytes)?;
        tx.execute(
            "INSERT INTO journal(i,bytes,digest) VALUES (?1,?2,?3)",
            rusqlite::params![
                i64::try_from(number).map_err(|_| Error::Storage)?,
                bytes,
                digest
            ],
        )?;
        // Semantic rejection rolls back the insert. The reducer validates
        // before changing a projection. A failed commit requires a fresh open.
        s.apply::<C>(&self.policy, at, record.event)?;
        self.poisoned = true;
        tx.commit()?;
        s.index = number;
        s.head = digest;
        self.poisoned = false;
        Ok(result)
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn request(&mut self, r: Request) -> Result<String> {
        r.check::<C>(&self.policy)?;
        self.transition(|state, policy, at| {
            if let Some(id) = state.duplicate(policy, &r, at)? {
                return Ok((None, id));
            }
            let id = r.id.clone();
            Ok((Some(Event::Request(r)), id))
        })
    }
    pub fn inspect(&self, id: &str) -> Result<&Request> {
        let id = self.state.approval_names.resolve(id)?;
        Ok(&self.state.approvals.get(id).ok_or(Error::NotFound)?.request)
    }
    pub fn status(&self, id: &str) -> Result<ReviewStatus> {
        require(!self.poisoned, Error::Storage)?;
        self.state.review_status(
            &self.policy,
            self.state.approval_names.resolve(id)?,
            (self.clock)(),
        )
    }
    pub fn decide(&mut self, vote: Vote) -> Result<ReviewStatus> {
        let id = vote.request.clone();
        let at = self.transition(|state, _, at| {
            let event = (!state.repeated_vote(&vote)).then_some(Event::Vote(vote));
            Ok((event, at))
        })?;
        self.state.review_status(&self.policy, &id, at)
    }
    /// Persist one issuance/install transition, allowing an operator to resume
    /// an interrupted activation without creating another supplemental route.
    pub fn advance(&mut self, id: &str) -> Result<ReviewStatus> {
        self.transition(|state, policy, at| {
            let request = state.approval_names.resolve(id)?;
            let phase = match state.review_status(policy, request, at)? {
                ReviewStatus::Approved => ReviewStatus::Issuing,
                ReviewStatus::Issued => ReviewStatus::Active,
                other => return Ok((None, other)),
            };
            Ok((
                Some(Event::Advance {
                    request: request.to_owned(),
                    phase,
                }),
                phase,
            ))
        })
    }
    pub fn issue(&mut self, id: &str, issuer: &KeyPair) -> Result<ReviewStatus> {
        self.transition(|state, policy, at| {
            let request = state.approval_names.resolve(id)?;
            let phase = state.review_status(policy, request, at)?;
            if phase != ReviewStatus::Issuing {
                return Ok((None, phase));
            }
            let body = state.issue_body(policy, request)?;
            let signature = issuer
                .sign_broker_record(ISSUE, &body)
                .map_err(|_| Error::Identity)?;
            Ok((
                Some(Event::Issue {
                    request: request.to_owned(),
                    signature,
                }),
                ReviewStatus::Issued,
            ))
        })
    }
    pub fn revoke(&mut self, order: RevokeOrder) -> Result<RevocationReceipt> {
        require(!self.poisoned, Error::Storage)?;
        if let Some(receipt) = self.state.revoked.retry(&order)? {
            return Ok(receipt);
        }
        self.append(Event::Revoke(order.clone()))?;
        self.state.revoked.retry(&order)?.ok_or(Error::Evidence)
    }
    pub fn next_sequence(&self, session: &str, approval: Option<&str>) -> Result<u64> {
        let qualified = approval.map(|id| names::qualify(session, id)).transpose()?;
        self.state.next_sequence(session, qualified.as_deref())
    }
    pub fn reply(&self, id: &str) -> Result<Reply> {
        require(!self.poisoned, Error::Storage)?;
        self.state.reply(id)
    }

    pub fn authorize(&mut self, s: Submission) -> Result<Reply> {
        s.check::<C>(&self.policy)?;
        let id = s.id.clone();
        if let Some(previous) = self.state.operations.get(&id) {
            require(previous.sub == s, Error::Conflict)?;
            return self.reply(&id);
        }
        self.transact(|state, p, at| {
            let decision = state
                .authorize(p, &s, at)
                .map_or_else(Status::Denied, |_| Status::Pending);
            let (receipt, attempt) = ids(p, &s)?;
            Ok(Event::Authorize {
                submission: s,
                decision,
                receipt,
                attempt,
            })
        })?;
        self.reply(&id)
    }
    /// A direct submission never dispatches a retry, including an old pending
    /// operation whose owner may be interrupted.
    pub fn submit(&mut self, s: Submission, adapter: &mut impl Adapter<C>) -> Result<Reply> {
        let id = s.id.clone();
        let retry = self.state.operations.contains_key(&id);
        let reply = self.authorize(s)?;
        if retry || reply.status != Status::Pending {
            return Ok(reply);
        }
        self.dispatch(&id, adapter)
    }

    pub fn dispatch(&mut self, id: &str, adapter: &mut impl Adapter<C>) -> Result<Reply> {
        let qualified = self.state.operation_names.resolve(id)?.to_owned();
        let id = qualified.as_str();
        let mut claimed = None;
        self.transact(|state, p, at| {
            let a = state.operation(id)?;
            require(a.status == Status::Pending, Error::Conflict)?;
            let call = a.sub.check::<C>(p)?;
            let operation = id.to_owned();
            if state.can_claim(p, id, at).is_err() || !adapter.ready(&call) {
                return Ok(Event::Exec {
                    operation,
                    outcome: Status::NotExecuted,
                });
            }
            let key = state.dispatch_key(p, id)?;
            claimed = Some((call, key.clone()));
            Ok(Event::Dispatch { operation, key })
        })?;
        if let Some((call, key)) = claimed {
            let outcome = adapter.execute(&call, &key).status();
            if self
                .append(Event::Exec {
                    operation: id.to_owned(),
                    outcome,
                })
                .is_err()
            {
                // A claimed operation might have completed. No automatic retry.
                self.poisoned = true;
                let a = self.state.operation(id)?;
                return Ok(Reply {
                    receipt: a.receipt.clone(),
                    attempt: a.attempt.clone(),
                    status: Status::Unknown,
                });
            }
        }
        self.reply(id)
    }
    pub fn reconcile(&mut self, id: &str, adapter: &impl Adapter<C>) -> Result<Reply> {
        let qualified = self.state.operation_names.resolve(id)?.to_owned();
        let id = qualified.as_str();
        let a = self.state.operation(id)?;
        if matches!(a.status, Status::Unknown | Status::ProviderConflict) {
            let call = a.sub.check::<C>(&self.policy)?;
            let key = a.idempotency.as_ref().ok_or(Error::Evidence)?;
            let outcome = adapter.reconcile(&call, key).status();
            if outcome != Status::Unknown && outcome != a.status {
                self.append(Event::Reconcile {
                    operation: id.to_owned(),
                    outcome,
                })?;
            }
        }
        self.reply(id)
    }
    pub fn anchor(&self) -> Result<Anchor> {
        require(
            !self.poisoned && head(&self.db)? == self.state.head,
            Error::Storage,
        )?;
        Ok(Anchor {
            policy: self.policy.digest.clone(),
            count: self.state.index,
            head: self.state.head.clone(),
        })
    }
    /// Original evidence contains sensitive arguments. Keep this separate
    /// from the redacted, derived report and the independently held anchor.
    pub fn evidence(&self) -> Result<Vec<u8>> {
        self.anchor()?;
        let mut out = Vec::new();
        visit(&self.policy, &self.db, |r| {
            out.extend_from_slice(r);
            out.push(b'\n');
            Ok(())
        })?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adapters::TypedCall;
    use pilot::*;

    #[test]
    fn valid_receipt_signature_cannot_replace_the_order_signature() {
        let id = capgate_crypto::random_object_id().unwrap();
        let dir = std::env::temp_dir().join(to_hex(id.as_bytes()));
        initialize(&dir, || 1000).unwrap();
        let policy = Policy::decode(&load(&dir.join("policy.json")).unwrap()).unwrap();
        let host = load_key(&dir, "host").unwrap();
        let b = Broker::<TypedCall>::open(
            &dir.join("broker.db"),
            policy,
            load_key(&dir, "host").unwrap(),
            || 1000,
            false,
        )
        .unwrap();
        let first = b.evidence().unwrap();
        let policy = b.policy();
        let order = RevokeOrder::sign(
            policy,
            &load_key(&dir, "revoker").unwrap(),
            Revocation::Session("s17".into()),
            id,
            1000,
        )
        .unwrap();
        let mut state = State::new(policy);
        let mut journal = first.clone();
        replay::<TypedCall>(policy, &mut state, &first[..first.len() - 1], |_| Ok(())).unwrap();
        let append = |state: &State, order: RevokeOrder| {
            let number = state.index + 1;
            let event = Event::Revoke(order);
            let at = 1000u64;
            let signature = sign(&host, RECEIPT, &(number, at, &state.head, &event)).unwrap();
            encode(&Record {
                number,
                at,
                previous: state.head.clone(),
                event,
                signature,
            })
            .unwrap()
        };
        // Keep the entire outer record valid while substituting a target
        // the pinned issuer never authorized.
        let edited = String::from_utf8(order.encode().unwrap())
            .unwrap()
            .replace("s17", "s18");
        let invalid = append(&state, RevokeOrder::decode(edited.as_bytes()).unwrap());
        journal.extend_from_slice(&invalid);
        journal.push(b'\n');
        assert_eq!(
            audit::<TypedCall>(policy, &journal, None, false).unwrap_err(),
            Error::Identity
        );
        journal = first;
        let valid = append(&state, order.clone());
        replay::<TypedCall>(policy, &mut state, &valid, |_| Ok(())).unwrap();
        journal.extend_from_slice(&valid);
        journal.push(b'\n');
        assert_eq!(
            audit::<TypedCall>(policy, &journal, None, false)
                .unwrap()
                .records,
            2
        );
        journal.extend_from_slice(&append(&state, order));
        journal.push(b'\n');
        assert_eq!(
            audit::<TypedCall>(policy, &journal, None, false).unwrap_err(),
            Error::Conflict
        );
        drop(b);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
