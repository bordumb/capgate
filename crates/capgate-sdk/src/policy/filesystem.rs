//! V1 scope geometry and the optional operator-provided inventory.
use crate::SdkError;
use capgate_protocol::{MatchMode, ResourceScope};
use std::collections::BTreeSet;

pub(super) fn cover(distinct: &BTreeSet<String>) -> Result<ResourceScope, SdkError> {
    let first = distinct.first().ok_or(SdkError::InvalidInput(
        "no completed successful demand for this operation",
    ))?;
    if distinct.len() == 1 {
        return Ok(ResourceScope::parse_fs(MatchMode::Exact, first)?);
    }
    // A sibling such as auth-extra may sort between auth and auth/x.
    let objects = distinct
        .iter()
        .map(|path| ResourceScope::parse_fs(MatchMode::Exact, path))
        .collect::<Result<Vec<_>, _>>()?;
    let mut path = first.as_str();
    loop {
        let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, path)?;
        if objects.iter().all(|obj| scope.contains(obj)) {
            return Ok(scope);
        }
        path = path
            .rsplit_once('/')
            .ok_or(SdkError::InvalidInput("no common v1 scope"))?
            .0;
    }
}

pub fn extras(
    scope: &ResourceScope,
    requested: &BTreeSet<String>,
    inventory: &str,
) -> Result<Vec<String>, SdkError> {
    let mut previous = None;
    let mut extra = Vec::new();
    let mut found = 0;
    for path in inventory.split_terminator('\n') {
        if previous.is_some_and(|p| p >= path) {
            return Err(SdkError::InvalidInput("expected sorted distinct inventory"));
        }
        previous = Some(path);
        let object = ResourceScope::parse_fs(MatchMode::Exact, path)?;
        if requested.contains(path) {
            found += 1;
        } else if scope.contains(&object) {
            extra.push(path.to_owned());
        }
    }
    if found != requested.len() {
        return Err(SdkError::InvalidInput("inventory missing observed objects"));
    }
    Ok(extra)
}
