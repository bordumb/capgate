//! These four typed operations are the entire surface of the local pilot.
//! The authority engine imports none of these types.
use super::*;
use capgate_protocol::{MatchMode, ResourceScope};

mod fixture;
pub use fixture::{Fixture, Transport};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub provider: String,
    pub tenant: String,
    pub repository: String,
    pub principal: String,
    pub visibility: Visibility,
    pub expected_revision: String,
    pub head: String,
    pub base: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Visibility {
    Private,
    Public,
}

impl Publication {
    pub fn destination(&self) -> Result<String> {
        for s in [
            &self.provider,
            &self.tenant,
            &self.repository,
            &self.principal,
            &self.expected_revision,
            &self.base,
        ] {
            name(s)?;
        }
        require(
            self.head.len() == 40
                && self
                    .head
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            Error::Invalid,
        )?;
        Ok(format!(
            "forge/{}/{}/{}/{}",
            self.provider, self.tenant, self.repository, self.principal
        ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub target: Publication,
    pub draft: bool,
    pub title: String,
    pub body: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TypedCall {
    OpenDraft(Draft),
    Read {
        snapshot: String,
        path: String,
    },
    Query {
        dataset: String,
        limit: u64,
    },
    Restart {
        namespace: String,
        workload: String,
        targets: Vec<String>,
    },
}

impl TypedCall {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        require(bytes.len() <= 64 * 1024, Error::Invalid)?;
        let parsed: Self = decode(bytes)?;
        parsed.meter()?;
        Ok(parsed)
    }
}

impl Call for TypedCall {
    fn meter(&self) -> Result<Terms> {
        match self {
            Self::OpenDraft(d) => {
                // Bound the exact outbound text and exclude control characters
                // and bidi overrides from this terminal-review fixture.
                require(
                    d.draft
                        && !d.title.trim().is_empty()
                        && d.title.len() <= 200
                        && d.title.bytes().all(|b| matches!(b, 32..=126))
                        && d.body.len() <= 16384
                        && d.body.bytes().all(|b| matches!(b, 32..=126 | b'\n')),
                    Error::Invalid,
                )?;
                Ok(Terms {
                    operation: "open-draft".into(),
                    resource: d.target.destination()?,
                    unit: None,
                    cost: 0,
                    inspection: false,
                    disclosure: true,
                })
            }
            Self::Read { snapshot, path } => {
                name(snapshot)?;
                ResourceScope::parse_fs(MatchMode::Exact, path).map_err(|_| Error::Invalid)?;
                Ok(Terms {
                    operation: "read".into(),
                    resource: format!("snapshot/{snapshot}/{path}"),
                    unit: None,
                    cost: 0,
                    inspection: true,
                    disclosure: false,
                })
            }
            Self::Query { dataset, limit } => {
                name(dataset)?;
                require(*limit > 0 && *limit <= 10000, Error::Invalid)?;
                Ok(Terms {
                    operation: "query".into(),
                    resource: format!("dataset/{dataset}"),
                    unit: Some("row".into()),
                    cost: *limit,
                    inspection: false,
                    disclosure: false,
                })
            }
            Self::Restart {
                namespace,
                workload,
                targets,
            } => {
                name(namespace)?;
                name(workload)?;
                require(
                    !targets.is_empty()
                        && targets.len() <= 1024
                        && targets.windows(2).all(|w| w[0] < w[1]),
                    Error::Invalid,
                )?;
                for id in targets {
                    name(id)?;
                }
                Ok(Terms {
                    operation: "restart".into(),
                    resource: format!("workload/{namespace}/{workload}"),
                    unit: Some("pod_restart".into()),
                    cost: targets.len() as u64,
                    inspection: false,
                    disclosure: false,
                })
            }
        }
    }
}
