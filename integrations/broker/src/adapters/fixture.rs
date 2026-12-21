//! Independent local provider with durable idempotency and a synthetic
//! service principal. No network, environment credential or ambient filesystem.
use super::*;
use capgate_session::review::{AcceptedHead, Store};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::os::unix::fs::OpenOptionsExt;
use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    #[default]
    Normal,
    DropReply,
    Disconnected,
}

/// The account is fixed at provisioning. Only its public key is retained in
/// provider state. The session and approval interfaces receive neither key.
pub struct Fixture {
    db: Connection,
    service: KeyPair,
    pub transport: Transport,
    last_output: Option<Vec<u8>>,
}

const SERVICE: &[u8] = b"capgate/lab/broker/1/fixture";
impl Fixture {
    pub fn provision(
        path: &Path,
        service: KeyPair,
        target: &Publication,
        workspace: &Path,
        policy: &Policy,
    ) -> Result<Self> {
        target.destination()?;
        target.verify_publisher(policy)?;
        let mut store = Store::open(workspace).map_err(|_| Error::Storage)?;
        let workspace = workspace.canonicalize().map_err(|_| Error::Storage)?;
        let matches = store
            .with_accepted_head(target.origin.request(), |current| target.matches(current))
            .map_err(|_| Error::ApprovalInvalid)?;
        require(matches, Error::ApprovalInvalid)?;
        let path = private_db(path)?;
        std::fs::OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(&path)
            .map_err(|_| Error::Storage)?;
        let mut fixture = Self::open(&path, service)?;
        let tx = fixture
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE publication(id INTEGER PRIMARY KEY CHECK(id=1), identity BLOB, mapping BLOB, observed BLOB, workspace BLOB) STRICT;
          CREATE TABLE effects(id TEXT PRIMARY KEY, request BLOB, accepted INTEGER, output BLOB) STRICT;
          CREATE TABLE restarts(target TEXT PRIMARY KEY, count INTEGER) STRICT;
          CREATE TABLE snapshot(path TEXT PRIMARY KEY, body TEXT) STRICT;
          INSERT INTO snapshot VALUES ('src/auth/login.rs','pub fn login() {}'),('src/payments/stripe.rs','pub fn callback() {}'),('src/payments/private.rs','never shared');
          CREATE TABLE diagnostic(row_id INTEGER PRIMARY KEY, value TEXT) STRICT;
          WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 250)
          INSERT INTO diagnostic SELECT i, printf('diagnostic-%d',i) FROM n;")?;
        tx.execute(
            "INSERT INTO publication VALUES(1,?1,?2,?3,?4)",
            params![
                fixture.service.public_key().to_bytes(),
                encode(target)?,
                encode(&RemoteState::from(target))?,
                workspace.as_os_str().as_bytes()
            ],
        )?;
        tx.commit()?;
        Ok(fixture)
    }
    pub fn open(path: &Path, service: KeyPair) -> Result<Self> {
        let path = private_db(path)?;
        capgate_files::check_single_link(
            &path.symlink_metadata().map_err(|_| Error::Storage)?,
            true,
        )
        .map_err(|_| Error::Storage)?;
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let db = Connection::open_with_flags(path, flags)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
        Ok(Self {
            db,
            service,
            transport: Transport::Normal,
            last_output: None,
        })
    }
    /// Operator-only update. A previously reviewed payload must now fail.
    pub fn change_mapping(&self, target: &RemoteState) -> Result<()> {
        target.validate()?;
        self.db.execute(
            "UPDATE publication SET observed=?1 WHERE id=1",
            [encode(target)?],
        )?;
        Ok(())
    }
    pub fn confirmed_count(&self) -> Result<i64> {
        self.db
            .query_row("SELECT count(*) FROM effects WHERE accepted=1", [], |r| {
                r.get(0)
            })
            .map_err(Into::into)
    }
    /// Independent provider view, unavailable to session callers.
    pub fn confirmed(&self) -> Result<Vec<TypedCall>> {
        self.db
            .prepare("SELECT request FROM effects WHERE accepted=1 ORDER BY rowid")?
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .map(|bytes| TypedCall::parse(&bytes?))
            .collect()
    }
    pub fn take_output(&mut self) -> Option<Vec<u8>> {
        self.last_output.take()
    }
    fn output(&self, key: &str) -> Result<Vec<u8>> {
        self.db
            .query_row(
                "SELECT output FROM effects WHERE id=?1 AND accepted=1",
                [key],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::NotFound)
    }

    fn lookup(db: &Connection, key: &str, request: &[u8]) -> Result<Option<Outcome>> {
        let result = db
            .query_row(
                "SELECT request,accepted FROM effects WHERE id=?1",
                [key],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()?;
        Ok(result.map(|(old, ok)| {
            if old != request {
                Outcome::ProviderConflict
            } else if ok {
                Outcome::Succeeded
            } else {
                Outcome::ConfirmedNoEffect
            }
        }))
    }
    fn run(&mut self, call: &TypedCall, key: &str) -> Result<Outcome> {
        let TypedCall::OpenDraft(d) = call else {
            return self.run_transaction(call, key, None);
        };
        // This path is local operator configuration, never a field in a call.
        let raw: Vec<u8> =
            self.db
                .query_row("SELECT workspace FROM publication WHERE id=1", [], |r| {
                    r.get(0)
                })?;
        let mut store =
            Store::open(Path::new(OsStr::from_bytes(&raw))).map_err(|_| Error::Storage)?;
        let mut entered = false;
        let result = store.with_accepted_head(d.target.origin.request(), |current| {
            entered = true;
            // Keep the managed revision pinned until after provider commit.
            self.run_transaction(call, key, Some(current))
        });
        match result {
            Ok(outcome) => outcome,
            Err(_) if !entered => self.run_transaction(call, key, None),
            // The provider may already have committed. A lost reply from
            // the workspace transaction must never trigger a second action.
            Err(_) => Err(Error::Storage),
        }
    }

    fn run_transaction(
        &mut self,
        call: &TypedCall,
        key: &str,
        current: Option<&AcceptedHead>,
    ) -> Result<Outcome> {
        let terms = call.meter()?;
        let request = encode(call)?;
        let proof = sign(&self.service, SERVICE, &(key, &request))?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (identity, mapping, observed) = tx.query_row(
            "SELECT identity,mapping,observed FROM publication WHERE id=1",
            [],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )?;
        let pk = self.service.public_key();
        require(pk.to_bytes() == identity, Error::Identity)?;
        check(&pk, SERVICE, &(key, &request), &proof)?;
        if let Some(prior) = Self::lookup(&tx, key, &request)? {
            return Ok(prior);
        }
        let output = match call {
            TypedCall::OpenDraft(d)
                if current.is_some_and(|accepted| d.target.matches(accepted))
                    && encode(&d.target)? == mapping
                    && encode(&RemoteState::from(&d.target))? == observed =>
            {
                Some(encode(&("opened", &d.target.head))?)
            }
            TypedCall::Read { snapshot, path } if snapshot == "p42" => tx
                .query_row("SELECT body FROM snapshot WHERE path=?1", [path], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?
                .map(String::into_bytes),
            TypedCall::Restart {
                namespace,
                workload,
                targets,
            } if namespace == "prod" && workload == "checkout" => {
                for id in targets {
                    tx.execute("INSERT INTO restarts VALUES (?1,1) ON CONFLICT(target) DO UPDATE SET count=count+1",[id])?;
                }
                Some(encode(&targets.len())?)
            }
            TypedCall::Query { dataset, .. } if dataset == "triage" => {
                let mut query =
                    tx.prepare("SELECT value FROM diagnostic ORDER BY row_id LIMIT ?1")?;
                // A negative SQLite LIMIT means unlimited. Keep this boundary
                // checked even if the adapter's current 10,000 row cap changes.
                let limit = i64::try_from(terms.cost).map_err(|_| Error::Invalid)?;
                let rows = query
                    .query_map([limit], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Some(encode(&rows)?)
            }
            _ => None,
        };
        // A rejected mapping gets an immutable provider tombstone. An
        // absent row never proves zero effect after an ambiguous dispatch.
        let ok = output.is_some();
        tx.execute(
            "INSERT INTO effects VALUES(?1,?2,?3,?4)",
            params![key, request, ok, output],
        )?;
        tx.commit()?;
        Ok(if ok {
            Outcome::Succeeded
        } else {
            Outcome::ConfirmedNoEffect
        })
    }
}

impl Adapter<TypedCall> for Fixture {
    fn ready(&self, _: &TypedCall) -> bool {
        self.transport != Transport::Disconnected
            && self
                .db
                .query_row("SELECT identity FROM publication WHERE id=1", [], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .is_ok_and(|pk| pk == self.service.public_key().to_bytes())
    }
    fn execute(&mut self, call: &TypedCall, key: &str) -> Outcome {
        self.last_output = None;
        if self.transport == Transport::Disconnected {
            return Outcome::Uncertain;
        }
        let result = self.run(call, key).unwrap_or(Outcome::Uncertain);
        if self.transport == Transport::DropReply {
            return Outcome::Uncertain;
        }
        if result == Outcome::Succeeded {
            self.last_output = self.output(key).ok();
        }
        result
    }
    fn reconcile(&self, call: &TypedCall, key: &str) -> Outcome {
        if !self.ready(call) {
            return Outcome::Uncertain;
        }
        encode(call)
            .and_then(|v| Self::lookup(&self.db, key, &v))
            .ok()
            .flatten()
            .unwrap_or(Outcome::Uncertain)
    }
}
