//! V1 scope geometry and the optional operator-provided inventory.
use crate::SdkError;
use capgate_protocol::{CallOperation, MatchMode, ResourceScope};
use std::collections::{BTreeSet, HashSet};

pub(super) fn cover(distinct: &HashSet<ResourceScope>) -> Result<ResourceScope, SdkError> {
    let first = distinct
        .iter()
        .min_by_key(|obj| obj.path_str())
        .ok_or(SdkError::InvalidInput(
            "no completed successful demand for this operation",
        ))?;
    if distinct.len() == 1 {
        return Ok(*first);
    }
    // A sibling such as auth-extra may sort between auth and auth/x.
    let mut path = first.path_str();
    loop {
        let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, path)?;
        if distinct.iter().all(|obj| scope.contains(obj)) {
            return Ok(scope);
        }
        path = path
            .rsplit_once('/')
            .ok_or(SdkError::InvalidInput("no common v1 scope"))?
            .0;
    }
}

pub fn extras(
    operation: CallOperation,
    scope: &ResourceScope,
    requested: &HashSet<ResourceScope>,
    inventory: &str,
) -> Result<Vec<String>, SdkError> {
    let mut previous = None;
    let mut files = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    for row in inventory.split_terminator('\n') {
        let directory = row.strip_prefix("dir ");
        let path = directory.unwrap_or(row);
        if previous.is_some_and(|p| p >= path) {
            return Err(SdkError::InvalidInput("expected sorted distinct inventory"));
        }
        previous = Some(path);
        ResourceScope::parse_fs(MatchMode::Exact, path)?;
        if directory.is_some() {
            dirs.insert(path);
        } else {
            files.insert(path);
        }
        // Every listed object implies its parent directories. Stop on a
        // previously visited parent whose ancestors are already accounted for.
        let mut current = path;
        while let Some((parent, _)) = current.rsplit_once('/') {
            if files.contains(parent) {
                return Err(SdkError::InvalidInput(
                    "file cannot contain inventory entries",
                ));
            }
            if !dirs.insert(parent) {
                break;
            }
            current = parent;
        }
    }
    let objects = match operation {
        CallOperation::ListDirectory => dirs,
        CallOperation::ReadFile => files,
        CallOperation::WriteFile => {
            return Err(SdkError::InvalidInput("unsupported inventory operation"));
        }
    };
    if !requested.iter().all(|obj| objects.contains(obj.path_str())) {
        return Err(SdkError::InvalidInput("inventory missing observed objects"));
    }
    let mut extra = Vec::new();
    for path in objects {
        let object = ResourceScope::parse_fs(MatchMode::Exact, path)?;
        if !requested.contains(&object) && scope.contains(&object) {
            extra.push(path.to_owned());
        }
    }
    Ok(extra)
}
