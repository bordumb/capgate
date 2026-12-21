//! The publisher attests an association between an accepted editing generation
//! and a preconfigured remote head. It never receives authority to open drafts.
use super::*;
use capgate_protocol::{Reader, parse_lower_hex};
use capgate_session::review::{AcceptedHead, Store};
use std::path::Path;

const MAPPING: &[u8] = b"capgate/lab/forge/1/accepted-publication";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    workspace: String,
    session: String,
    request: String,
    review: String,
    snapshot_digest: String,
}

impl Origin {
    fn from_head(head: &AcceptedHead) -> Self {
        Self {
            workspace: head.workspace().into(),
            session: head.session().into(),
            request: head.request().into(),
            review: head.review().into(),
            snapshot_digest: head.digest().into(),
        }
    }

    pub fn request(&self) -> &str {
        &self.request
    }
    pub fn workspace(&self) -> &str {
        &self.workspace
    }
    pub fn review(&self) -> &str {
        &self.review
    }
    pub fn snapshot_digest(&self) -> &str {
        &self.snapshot_digest
    }

    fn validate(&self) -> Result<()> {
        hex(&self.workspace, 16)?;
        hex(&self.session, 16)?;
        hex(&self.review, 64)?;
        hex(&self.snapshot_digest, 64)?;
        require(
            !self.request.is_empty()
                && self.request.len() <= 64
                && self
                    .request
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            Error::Invalid,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub provider: String,
    pub tenant: String,
    pub repository: String,
    pub principal: String,
    pub visibility: Visibility,
    pub expected_revision: i64,
    pub head: String,
    pub base: String,
    pub origin: Origin,
    publisher: String,
    signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Visibility {
    Private,
    Public,
}

fn commit(s: &str) -> Result<()> {
    hex(s, 20)?;
    require(s.bytes().any(|b| b != b'0'), Error::Invalid)
}

fn hex(s: &str, len: usize) -> Result<()> {
    require(
        s.len() == 2 * len && parse_lower_hex(s).is_ok(),
        Error::Invalid,
    )
}

impl Publication {
    /// Only the trusted operator chooses the store, accepted decision and
    /// mapping. The signed request never carries a path into operator storage.
    pub fn bind(workspace: &Path, decision: &str, head: &str, publisher: &KeyPair) -> Result<Self> {
        commit(head)?;
        let mut store = Store::open(workspace).map_err(|_| Error::Storage)?;
        store
            .with_accepted_head(decision, |accepted| {
                let mut target = Self {
                    provider: "fixture".into(),
                    tenant: "payments".into(),
                    repository: "api".into(),
                    principal: "payments-review".into(),
                    visibility: Visibility::Private,
                    expected_revision: accepted.revision(),
                    head: head.into(),
                    base: "main".into(),
                    origin: Origin::from_head(accepted),
                    publisher: to_hex(&publisher.public_key().to_bytes()),
                    signature: String::new(),
                };
                let proof = sign(publisher, MAPPING, &target.statement())?;
                target.signature = to_hex(&proof);
                target.destination()?;
                Ok(target)
            })
            .map_err(|_| Error::ApprovalInvalid)?
    }

    fn statement(&self) -> impl Serialize + '_ {
        (
            &self.origin,
            self.expected_revision,
            &self.provider,
            &self.tenant,
            &self.repository,
            &self.principal,
            &self.visibility,
            &self.head,
            &self.base,
        )
    }

    pub fn matches(&self, accepted: &AcceptedHead) -> bool {
        self.expected_revision == accepted.revision() && self.origin == Origin::from_head(accepted)
    }

    /// The resource pins both the workspace and publisher key ID in policy.
    /// A self-signed statement for another publisher names another resource.
    pub fn destination(&self) -> Result<String> {
        for s in [
            &self.provider,
            &self.tenant,
            &self.repository,
            &self.principal,
            &self.base,
        ] {
            name(s)?;
        }
        self.origin.validate()?;
        require(self.expected_revision > 1, Error::Invalid)?;
        commit(&self.head)?;
        let bytes = parse_lower_hex(&self.publisher).map_err(|_| Error::Identity)?;
        let mut reader = Reader::new(&bytes);
        let pk = EncodedKey::decode(&mut reader).map_err(|_| Error::Identity)?;
        reader.finish().map_err(|_| Error::Identity)?;
        let signature = parse_lower_hex(&self.signature).map_err(|_| Error::Identity)?;
        check(&pk, MAPPING, &self.statement(), &signature)?;
        Ok(format!(
            "forge/{}/{}/{}/{}/{}/{}",
            self.provider,
            self.tenant,
            self.repository,
            self.principal,
            self.origin.workspace,
            to_hex(&key_id(&pk))
        ))
    }

    pub(crate) fn issued_by(&self, publisher: &KeyPair) -> bool {
        self.publisher == to_hex(&publisher.public_key().to_bytes())
    }
}

/// Remote fields observed at the instant of publication, independent of the
/// signed association and the local accepted head.
#[derive(Clone, Serialize)]
pub struct RemoteState {
    pub visibility: Visibility,
    pub head: String,
    pub revision: i64,
}

impl From<&Publication> for RemoteState {
    fn from(target: &Publication) -> Self {
        Self {
            visibility: target.visibility.clone(),
            head: target.head.clone(),
            revision: target.expected_revision,
        }
    }
}

impl RemoteState {
    pub(crate) fn validate(&self) -> Result<()> {
        commit(&self.head)?;
        require(self.revision > 0, Error::Invalid)
    }
}
