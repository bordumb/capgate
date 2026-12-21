//! Synthetic laboratory provisioning. Each role receives a distinct key.
//! The test operator controls all role directories in this local demonstration.
use super::*;
use adapters::{Draft, Fixture, Publication, TypedCall};
use capgate_protocol::SuiteId;
use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt, path::Path};

pub const DEMO_APPLY: &str = "accepted-login";
pub const DEMO_HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Exercise the session store's edit, freeze, review and apply path. This is
/// an automated decision on a known fixture, never a user's pending change.
pub fn create_demo_workspace(directory: &Path, reviewer: &KeyPair) -> Result<()> {
    use capgate_session::review::{Decision as ApplyDecision, Edit, Object, Rights, Store};
    new_directory(directory)?;
    let base = BTreeMap::from([
        (
            "src".to_owned(),
            Object::directory(0o755).map_err(|_| Error::Invalid)?,
        ),
        (
            "src/login.rs".to_owned(),
            Object::file(0o644, b"pub fn login() {}".to_vec()).map_err(|_| Error::Invalid)?,
        ),
    ]);
    let mut store =
        Store::create(directory, base, &reviewer.public_key()).map_err(|_| Error::Storage)?;
    let session = store
        .start("src", Rights::EDIT, 600)
        .map_err(|_| Error::Storage)?;
    let mut editor = Store::open(directory)
        .and_then(|s| s.editor(&session))
        .map_err(|_| Error::Storage)?;
    let file = editor
        .lookup(editor.root(), "login.rs")
        .map_err(|_| Error::Storage)?;
    let fixed = b"pub fn login() { callback(); }";
    editor
        .edit(
            file.inode,
            Edit::Write {
                offset: 0,
                bytes: fixed,
            },
        )
        .map_err(|_| Error::Storage)?;
    drop(editor);
    let review = store.freeze(&session).map_err(|_| Error::Storage)?;
    require(
        review.bytes("src/login.rs", true) == Some(fixed.as_slice()),
        Error::Evidence,
    )?;
    let choice = capgate_session::review::DecisionIntent::new(
        &session,
        review.id(),
        DEMO_APPLY,
        ApplyDecision::Apply,
    )
    .map_err(|_| Error::ApprovalInvalid)?;
    let sig = choice.sign(reviewer).map_err(|_| Error::ApprovalInvalid)?;
    store
        .commit_decision(&choice, &sig)
        .map_err(|_| Error::Storage)?;
    Ok(())
}

pub fn draft(target: &Publication) -> TypedCall {
    TypedCall::OpenDraft(Box::new(Draft {
        target: target.clone(),
        draft: true,
        title: "Fix login".into(),
        body: "Compare the callback with the login flow.".into(),
    }))
}

pub fn read(path: &str) -> TypedCall {
    TypedCall::Read {
        snapshot: "p42".into(),
        path: path.into(),
    }
}
pub fn restart(n: usize) -> TypedCall {
    TypedCall::Restart {
        namespace: "prod".into(),
        workload: "checkout".into(),
        targets: (1..=n).map(|i| format!("web-{i:04}")).collect(),
    }
}
pub fn query(limit: u64) -> TypedCall {
    TypedCall::Query {
        dataset: "triage".into(),
        limit,
    }
}
const ROLES: [&str; 13] = [
    "revoker",
    "publisher",
    "host",
    "service",
    "alice",
    "bob",
    "issuer",
    "team",
    "pool",
    "owner",
    "lead",
    "backup",
    "scheduler",
];
pub struct Keys(BTreeMap<String, KeyPair>);
impl Keys {
    pub fn generate() -> Result<Self> {
        let mut keys = BTreeMap::new();
        for role in ROLES {
            keys.insert(
                role.to_owned(),
                KeyPair::generate(SuiteId::Ed25519Compat).map_err(|_| Error::Identity)?,
            );
        }
        Ok(Self(keys))
    }
    pub fn key(&self, role: &str) -> &KeyPair {
        &self.0[role]
    }
    pub fn copy(&self, role: &str) -> Result<KeyPair> {
        KeyPair::from_secret_bytes(&self.key(role).to_secret_bytes()).map_err(|_| Error::Identity)
    }

    pub fn config(&self, start: u64, target: &Publication) -> Result<Config> {
        target.verify_signature(&self.key("publisher").public_key())?;
        let until = start.checked_add(86400).ok_or(Error::Clock)?;
        let mut cfg = Config {
            deployment: "pilot".into(),
            revision: 1,
            signer: self.key("host").public_key().to_bytes(),
            revocation_issuer: self.key("revoker").public_key().to_bytes(),
            keys: self
                .0
                .iter()
                .filter(|(role, _)| !matches!(role.as_str(), "host" | "service" | "revoker"))
                .map(|(role, k)| (role.clone(), k.public_key().to_bytes()))
                .collect(),
            grants: BTreeMap::new(),
            sessions: BTreeMap::new(),
        };
        let mut grant = |id: &str,
                         holder: &str,
                         parent: Option<&str>,
                         call: TypedCall,
                         meter: Option<MeterBound>|
         -> Result<()> {
            let t = call.meter()?;
            cfg.grants.insert(
                id.into(),
                Grant {
                    parent: parent.map(String::from),
                    holder: holder.into(),
                    resources: BTreeSet::from([t.resource]),
                    operations: BTreeSet::from([t.operation]),
                    start,
                    until,
                    meter,
                },
            );
            Ok(())
        };
        for id in ["login", "other", "local"] {
            grant(id, "alice", None, read("src/auth/login.rs"), None)?;
        }
        grant(
            "payments",
            "issuer",
            None,
            read("src/payments/stripe.rs"),
            None,
        )?;
        // Publisher revocation cuts off this issuing branch at both
        // authorization and dispatch using ordinary ancestor semantics.
        grant("mapped", "publisher", None, draft(target), None)?;
        grant("publish", "issuer", Some("mapped"), draft(target), None)?;
        grant(
            "restart",
            "alice",
            None,
            restart(1),
            Some(MeterBound::new("pod_restart", 1, 2)?),
        )?;
        grant(
            "emergency",
            "pool",
            None,
            restart(1),
            Some(MeterBound::new("pod_restart", 6, 12)?),
        )?;
        grant(
            "rows",
            "team",
            None,
            query(1),
            Some(MeterBound::new("row", 200, 200)?),
        )?;
        grant(
            "qa",
            "alice",
            Some("rows"),
            query(1),
            Some(MeterBound::new("row", 150, 150)?),
        )?;
        grant(
            "qb",
            "bob",
            Some("rows"),
            query(1),
            Some(MeterBound::new("row", 150, 150)?),
        )?;
        grant(
            "exception",
            "scheduler",
            None,
            query(1),
            Some(MeterBound::new("row", 400, 400)?),
        )?;
        grant(
            "extra",
            "pool",
            Some("exception"),
            query(1),
            Some(MeterBound::new("row", 300, 300)?),
        )?;
        let mut session = |id: &str,
                           origin: &str,
                           pool: Option<&str>,
                           threshold: u8,
                           reusable_inspection: bool| {
            let route = pool.map(|pool| Route {
                pool: pool.into(),
                reviewers: if threshold == 1 {
                    BTreeSet::from(["owner".into()])
                } else {
                    BTreeSet::from(["owner".into(), "lead".into(), "backup".into()])
                },
                threshold,
                max_duration: 900,
                reusable_inspection,
            });
            cfg.sessions.insert(
                id.into(),
                Session {
                    origin: origin.into(),
                    route,
                },
            );
        };
        session("s17", "login", Some("payments"), 1, true);
        session("s18", "other", None, 0, false);
        session("draft", "local", Some("publish"), 1, false);
        session("cluster", "restart", Some("emergency"), 2, false);
        session("analytics", "qa", Some("extra"), 2, false);
        session("secondary", "qb", None, 0, false);
        Ok(cfg)
    }
}

pub fn new_directory(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| Error::Storage)
}

pub fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| Error::Storage)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)
}

pub fn load(path: &Path) -> Result<Vec<u8>> {
    let file = capgate_files::open_regular(path).map_err(|_| Error::Storage)?;
    capgate_files::read_bounded(file, 64 * 1024 * 1024).map_err(|_| Error::Storage)
}

pub fn load_key(path: &Path, role: &str) -> Result<KeyPair> {
    require(ROLES.contains(&role), Error::Identity)?;
    capgate_sdk::load_secret_key(&path.join("roles").join(role)).map_err(|_| Error::Identity)
}

pub fn initialize(path: &Path, clock: impl Fn() -> u64 + 'static) -> Result<()> {
    new_directory(path)?;
    let workspace = path.join("managed");
    let reviewer = KeyPair::generate(SuiteId::Ed25519Compat).map_err(|_| Error::Identity)?;
    create_demo_workspace(&workspace, &reviewer)?;
    let keys = Keys::generate()?;
    let target = Publication::bind(&workspace, DEMO_APPLY, DEMO_HEAD, keys.key("publisher"))?;
    configure(path, clock, keys, target, &workspace)
}

/// The operator maps one independently accepted decision to a controlled
/// provider head. This never starts, freezes or applies an editing session.
pub fn initialize_managed(
    path: &Path,
    workspace: &Path,
    request: &str,
    head: &str,
    clock: impl Fn() -> u64 + 'static,
) -> Result<()> {
    let keys = Keys::generate()?;
    let target = Publication::bind(workspace, request, head, keys.key("publisher"))?;
    new_directory(path)?;
    configure(path, clock, keys, target, workspace)
}

fn configure(
    path: &Path,
    clock: impl Fn() -> u64 + 'static,
    keys: Keys,
    target: Publication,
    workspace: &Path,
) -> Result<()> {
    let policy = Policy::new(keys.config(clock(), &target)?)?;
    let roles = path.join("roles");
    new_directory(&roles)?;
    for role in ROLES {
        capgate_sdk::save_secret_key(&roles.join(role), keys.key(role))
            .map_err(|_| Error::Storage)?;
    }
    save(&path.join("policy.json"), &policy.encode()?)?;
    for (file, call) in [
        ("draft.json", draft(&target)),
        ("login.json", read("src/auth/login.rs")),
        ("payments.json", read("src/payments/stripe.rs")),
        ("restart.json", restart(6)),
        ("query.json", query(150)),
    ] {
        save(&path.join(file), &encode(&call)?)?;
    }
    Fixture::provision(
        &path.join("provider.db"),
        keys.copy("service")?,
        &target,
        workspace,
        &policy,
    )?;
    Broker::<TypedCall>::open(
        &path.join("broker.db"),
        policy,
        keys.copy("host")?,
        clock,
        true,
    )?;
    Ok(())
}
