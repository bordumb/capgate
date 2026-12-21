//! Ordered comparisons on a recorded state. No resource names, authority
//! merging, retry semantics or adapter operations belong in this engine.
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Change {
    SameAllow,
    SameDeny,
    NewAllow,
    NewDeny,
    Incomparable,
}

#[derive(Default)]
pub struct Comparison {
    pub first_divergence: Option<u64>,
    pub same_allow: usize,
    pub same_deny: usize,
    pub new_allow: usize,
    pub new_deny: usize,
    pub incomparable: usize,
}

impl Comparison {
    pub(super) fn observe(
        &mut self,
        index: u64,
        actual: bool,
        hypothetical: Option<bool>,
    ) -> Change {
        let (counter, change) = match (actual, hypothetical) {
            (_, None) => (&mut self.incomparable, Change::Incomparable),
            (true, Some(true)) => (&mut self.same_allow, Change::SameAllow),
            (false, Some(false)) => (&mut self.same_deny, Change::SameDeny),
            (false, Some(true)) => (&mut self.new_allow, Change::NewAllow),
            (true, Some(false)) => (&mut self.new_deny, Change::NewDeny),
        };
        *counter += 1;
        if matches!(change, Change::NewAllow | Change::NewDeny) {
            self.first_divergence.get_or_insert(index);
        }
        change
    }
}

pub(super) struct Demand<I, T> {
    ids: BTreeSet<I>,
    pub distinct: HashSet<T>,
}

impl<I: Ord, T: Eq + std::hash::Hash> Demand<I, T> {
    pub fn new() -> Self {
        Self {
            ids: BTreeSet::new(),
            distinct: HashSet::new(),
        }
    }
    pub fn record(&mut self, id: I, resource: T) -> bool {
        if self.ids.insert(id) {
            self.distinct.insert(resource);
            true
        } else {
            false
        }
    }
    pub fn operations(&self) -> usize {
        self.ids.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metered_operations_deduplicate_before_counting_and_keep_first_difference() {
        let mut d = Demand::new();
        assert!(d.record(8, 400));
        assert!(!d.record(8, 400));
        assert_eq!(d.operations(), 1);
        let mut c = Comparison::default();
        for (i, units) in [3, 5, 7].into_iter().enumerate() {
            c.observe(i as u64, units <= 8, Some(units <= 4));
        }
        assert_eq!((c.first_divergence, c.new_deny), (Some(1), 2));
    }
}
