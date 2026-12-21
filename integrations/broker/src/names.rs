//! Signed references always include a session. Operator shortcuts may
//! resolve a local name only if it has exactly one owner in this journal.
use super::*;

pub(crate) fn qualify(session: &str, id: &str) -> Result<String> {
    let local = match id.split_once(':') {
        Some((owner, name)) => {
            require(owner == session, Error::Scope)?;
            name
        }
        None => id,
    };
    name(local)?;
    Ok(format!("{session}:{local}"))
}

pub(crate) fn check_qualified(session: &str, id: &str) -> Result<()> {
    require(id.contains(':'), Error::Invalid)?;
    require(qualify(session, id)? == id, Error::Invalid)
}

#[derive(Default)]
pub(crate) struct LocalNames(BTreeMap<String, Option<String>>);
impl LocalNames {
    pub(crate) fn record(&mut self, qualified: &str) {
        if let Some((_, local)) = qualified.split_once(':') {
            self.0
                .entry(local.into())
                .and_modify(|v| *v = None)
                .or_insert_with(|| Some(qualified.into()));
        }
    }
    pub(crate) fn resolve<'a>(&'a self, id: &'a str) -> Result<&'a str> {
        if id.contains(':') {
            return Ok(id);
        }
        self.0
            .get(id)
            .ok_or(Error::NotFound)?
            .as_deref()
            .ok_or(Error::Conflict)
    }
}
