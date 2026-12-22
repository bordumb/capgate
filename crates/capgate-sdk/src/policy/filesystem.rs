//! Scope geometry (`FsPath` and `ResourcePath`), operator inventory parsing, and
//! deterministic `Include \ {Excludes}` carve-out synthesis (`Spec 0008`, `Spec 0022 §3.1.2`).
use crate::SdkError;
use capgate_protocol::{
    CallOperation, MAX_HOP_EXCLUDES, MatchMode, ResourceScope, carve_out_rule_contains,
    validate_canonical_excludes,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(super) fn cover(distinct: &HashSet<ResourceScope>) -> Result<ResourceScope, SdkError> {
    let first = distinct
        .iter()
        .min_by_key(|obj| obj.path_str())
        .ok_or(SdkError::InvalidInput(
            "no completed successful demand for this operation",
        ))?;
    let kind = first.kind();
    if distinct.iter().any(|obj| obj.kind() != kind) {
        return Err(SdkError::InvalidInput(
            "mixed ScopeKind in distinct demand set",
        ));
    }
    if distinct.len() == 1 {
        return Ok(*first);
    }
    // A sibling such as auth-extra may sort between auth and auth/x.
    let mut path = first.path_str();
    loop {
        let scope = ResourceScope::parse_with_kind(kind, MatchMode::PrefixSubtree, path)?;
        if distinct.iter().all(|obj| scope.contains(obj)) {
            return Ok(scope);
        }
        path = path
            .rsplit_once('/')
            .ok_or(SdkError::InvalidInput("no common v1 scope"))?
            .0;
    }
}

/// Inventory observation result pairing untouched exposed objects with up to `MAX_HOP_EXCLUDES = 4`
/// synthesized canonical exclusions (`Spec 0022 §3.1.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryCarveOut {
    /// Untouched objects inside `include` before applying `excludes`.
    pub uncarved_additional: Vec<String>,
    /// Synthesized canonical sorted non-redundant exclusions (`<= 4`).
    pub excludes: Vec<ResourceScope>,
    /// Remaining untouched objects inside `include \ excludes`.
    pub remaining_additional: Vec<String>,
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
    collect_extra_objects(scope, requested, inventory, Some(listing))
}

/// Synthesize up to `MAX_HOP_EXCLUDES = 4` canonical sorted non-redundant exclusions for `include`
/// from an operator inventory, inheriting any mandatory exclusions from `ceiling_excludes` (`Spec 0022 §3.1.2`).
pub fn synthesize_carve_outs(
    include: &ResourceScope,
    requested: &HashSet<ResourceScope>,
    inventory: &str,
    listing_mode: Option<bool>,
    ceiling_excludes: &[ResourceScope],
) -> Result<InventoryCarveOut, SdkError> {
    let all_extra_strs = collect_extra_objects(include, requested, inventory, listing_mode)?;
    if include.match_mode() == MatchMode::Exact {
        return Ok(InventoryCarveOut {
            uncarved_additional: all_extra_strs,
            excludes: Vec::new(),
            remaining_additional: Vec::new(),
        });
    }
    let kind = include.kind();
    let mut mandatory = Vec::new();
    for cex in ceiling_excludes {
        if requested.iter().any(|req| cex.contains(req)) {
            return Err(SdkError::ProposalExceedsAuthority);
        }
        if include.contains(cex) && include != cex {
            mandatory.push(*cex);
        } else if cex.contains(include) {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    mandatory = canonicalize_exclude_set(include, mandatory)?;

    let extra_scopes: Vec<ResourceScope> = all_extra_strs
        .iter()
        .map(|p| ResourceScope::parse_with_kind(kind, MatchMode::Exact, p))
        .collect::<Result<Vec<_>, _>>()?;

    let chosen = greedy_select_excludes(include, requested, &extra_scopes, mandatory)?;
    let remaining_additional: Vec<String> = extra_scopes
        .iter()
        .filter(|obj| carve_out_rule_contains(include, &chosen, obj, &[]))
        .map(|obj| obj.path_str().to_owned())
        .collect();

    Ok(InventoryCarveOut {
        uncarved_additional: all_extra_strs,
        excludes: chosen,
        remaining_additional,
    })
}

fn collect_extra_objects(
    scope: &ResourceScope,
    requested: &HashSet<ResourceScope>,
    inventory: &str,
    listing_opt: Option<bool>,
) -> Result<Vec<String>, SdkError> {
    let kind = scope.kind();
    let listing = listing_opt.unwrap_or(false);
    let mut found = 0;
    let mut extra = Vec::new();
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
        let object = ResourceScope::parse_with_kind(kind, MatchMode::Exact, path)?;
        if directory.is_some() {
            dirs.insert(path);
        } else {
            files.insert(path);
        }
        if listing == directory.is_some() {
            observe_inventory_object(object, scope, requested, &mut found, &mut extra);
        }
        infer_inventory_parents(
            path, kind, listing, scope, requested, &files, &mut dirs, &mut found, &mut extra,
        )?;
    }
    if found != requested.len() {
        return Err(SdkError::InvalidInput("inventory missing observed objects"));
    }
    extra.sort_unstable();
    Ok(extra)
}

fn observe_inventory_object(
    object: ResourceScope,
    scope: &ResourceScope,
    requested: &HashSet<ResourceScope>,
    found: &mut usize,
    extra: &mut Vec<String>,
) {
    if requested.contains(&object) {
        *found += 1;
    } else if scope.contains(&object) {
        extra.push(object.path_str().to_owned());
    }
}

#[allow(clippy::too_many_arguments)]
fn infer_inventory_parents<'a>(
    mut current: &'a str,
    kind: capgate_protocol::ScopeKind,
    listing: bool,
    scope: &ResourceScope,
    requested: &HashSet<ResourceScope>,
    files: &BTreeSet<&'a str>,
    dirs: &mut BTreeSet<&'a str>,
    found: &mut usize,
    extra: &mut Vec<String>,
) -> Result<(), SdkError> {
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
            let parent_obj = ResourceScope::parse_with_kind(kind, MatchMode::Exact, parent)?;
            observe_inventory_object(parent_obj, scope, requested, found, extra);
        }
        current = parent;
    }
    Ok(())
}

fn greedy_select_excludes(
    include: &ResourceScope,
    requested: &HashSet<ResourceScope>,
    extra_scopes: &[ResourceScope],
    mut selected: Vec<ResourceScope>,
) -> Result<Vec<ResourceScope>, SdkError> {
    if selected.len() > MAX_HOP_EXCLUDES {
        return Err(SdkError::ProposalExceedsAuthority);
    }
    let candidates = build_candidate_excludes(include, requested, extra_scopes)?;
    while selected.len() < MAX_HOP_EXCLUDES {
        let uncovered: Vec<&ResourceScope> = extra_scopes
            .iter()
            .filter(|obj| !selected.iter().any(|ex| ex.contains(obj)))
            .collect();
        if uncovered.is_empty() {
            break;
        }
        let mut best: Option<(usize, ResourceScope)> = None;
        for &cand in &candidates {
            if selected.iter().any(|ex| ex.contains(&cand)) {
                continue;
            }
            let gain = uncovered.iter().filter(|obj| cand.contains(obj)).count();
            if gain == 0 {
                continue;
            }
            let replace = match &best {
                None => true,
                Some((best_gain, best_cand)) => {
                    gain > *best_gain
                        || (gain == *best_gain
                            && (cand.path_bytes(), cand.match_mode() as u8)
                                < (best_cand.path_bytes(), best_cand.match_mode() as u8))
                }
            };
            if replace {
                best = Some((gain, cand));
            }
        }
        let Some((_, chosen)) = best else {
            break;
        };
        selected.retain(|existing| !chosen.contains(existing));
        selected.push(chosen);
    }
    canonicalize_exclude_set(include, selected)
}

fn build_candidate_excludes(
    include: &ResourceScope,
    requested: &HashSet<ResourceScope>,
    extra_scopes: &[ResourceScope],
) -> Result<Vec<ResourceScope>, SdkError> {
    let kind = include.kind();
    let inc_path = include.path_str();
    let mut map: BTreeMap<(&str, u8), ResourceScope> = BTreeMap::new();
    for obj in extra_scopes {
        let p = obj.path_str();
        // Exact candidate for this untouched object.
        if !requested.contains(obj) && include.contains(obj) && include != obj {
            map.insert((p, MatchMode::Exact as u8), *obj);
        }
        // PrefixSubtree candidates for every ancestor strictly inside `include` that contains zero requested objects.
        let mut cur = p;
        loop {
            if cur == inc_path {
                break;
            }
            let pref = ResourceScope::parse_with_kind(kind, MatchMode::PrefixSubtree, cur)?;
            if include.contains(&pref)
                && include != &pref
                && !requested.iter().any(|req| pref.contains(req))
            {
                map.insert((cur, MatchMode::PrefixSubtree as u8), pref);
            }
            let Some((parent, _)) = cur.rsplit_once('/') else {
                break;
            };
            cur = parent;
        }
    }
    Ok(map.into_values().collect())
}

pub(super) fn canonicalize_exclude_set(
    include: &ResourceScope,
    mut raw: Vec<ResourceScope>,
) -> Result<Vec<ResourceScope>, SdkError> {
    raw.sort_by(|a, b| {
        (a.path_bytes(), a.match_mode() as u8).cmp(&(b.path_bytes(), b.match_mode() as u8))
    });
    let mut deduped: Vec<ResourceScope> = Vec::with_capacity(raw.len());
    for cand in raw {
        if deduped.iter().any(|prev| prev.contains(&cand)) {
            continue;
        }
        deduped.retain(|prev| !cand.contains(prev));
        deduped.push(cand);
    }
    validate_canonical_excludes(include, &deduped)
        .map_err(|_| SdkError::ProposalExceedsAuthority)?;
    Ok(deduped)
}
