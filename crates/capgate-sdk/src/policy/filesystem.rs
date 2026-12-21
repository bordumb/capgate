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
    let listing = match operation {
        CallOperation::ListDirectory => true,
        CallOperation::ReadFile => false,
        CallOperation::WriteFile => {
            return Err(SdkError::InvalidInput("unsupported inventory operation"));
        }
    };
    let mut found = 0;
    let mut extra = Vec::new();
    let mut observe = |object: ResourceScope| {
        if requested.contains(&object) {
            found += 1;
        } else if scope.contains(&object) {
            extra.push(object.path_str().to_owned());
        }
    };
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
        let object = ResourceScope::parse_fs(MatchMode::Exact, path)?;
        if directory.is_some() {
            dirs.insert(path);
        } else {
            files.insert(path);
        }
        if listing == directory.is_some() {
            observe(object);
        }
        // Parents precede descendants in the canonical ordering. An explicit
        // directory, or one implied by a sibling, has already been counted.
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
            if listing {
                observe(ResourceScope::parse_fs(MatchMode::Exact, parent)?);
            }
            current = parent;
        }
    }
    if found != requested.len() {
        return Err(SdkError::InvalidInput("inventory missing observed objects"));
    }
    extra.sort_unstable();
    Ok(extra)
}
