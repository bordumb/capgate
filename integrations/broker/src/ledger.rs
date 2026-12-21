//! Pure admission checks operate on at most eight grant nodes.
use super::*;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize)]
pub struct Totals {
    settled: u64,
    unresolved: u64,
    released: u128,
    ceiling: u64,
}

impl Totals {
    fn empty(bound: &MeterBound) -> Self {
        Self {
            settled: 0,
            unresolved: 0,
            released: 0,
            ceiling: bound.max_total(),
        }
    }
    pub fn settled(&self) -> u64 {
        self.settled
    }
    pub fn unresolved(&self) -> u64 {
        self.unresolved
    }
    pub fn released(&self) -> u128 {
        self.released
    }
    pub fn ceiling(&self) -> u64 {
        self.ceiling
    }
    fn used(&self) -> Result<u64> {
        self.settled
            .checked_add(self.unresolved)
            .filter(|n| *n <= self.ceiling)
            .ok_or(Error::Evidence)
    }
    pub fn remaining(&self) -> Result<u64> {
        self.ceiling
            .checked_sub(self.used()?)
            .ok_or(Error::Evidence)
    }
}

pub(crate) struct Ledger(BTreeMap<String, Totals>);

/// An inspection must have no effect and require no units. Every priced
/// call needs a compatible metered leaf, including unmetered-parent grants.
pub fn admit(meters: &[(&MeterBound, u64)], unit: Option<&str>, cost: u64) -> Result<()> {
    if cost == 0 {
        return require(unit.is_none(), Error::UnitMismatch);
    }
    require(
        !meters.is_empty()
            && meters.len() <= 8
            && meters.iter().all(|(m, _)| Some(m.unit()) == unit),
        Error::UnitMismatch,
    )?;
    require(
        meters.iter().all(|(m, _)| cost <= m.max_per_call()),
        Error::PerCallLimitExceeded,
    )?;
    require(
        meters
            .iter()
            .all(|(m, used)| used.checked_add(cost).is_some_and(|v| v <= m.max_total())),
        Error::QuotaExceeded,
    )
}
impl Ledger {
    pub(crate) fn new(p: &Policy) -> Self {
        Self(
            p.cfg
                .grants
                .iter()
                .filter_map(|(id, g)| g.meter.as_ref().map(|m| (id.clone(), Totals::empty(m))))
                .collect(),
        )
    }
    pub(crate) fn into_totals(self) -> BTreeMap<String, Totals> {
        self.0
    }
    pub(crate) fn balance(&self, id: &str, m: &MeterBound) -> Result<Totals> {
        self.0
            .get(id)
            .copied()
            .filter(|t| t.ceiling == m.max_total())
            .ok_or(Error::Evidence)
    }
    pub(crate) fn check(&self, p: &Policy, leaf: &str, terms: &Terms) -> Result<()> {
        let mut meters = Vec::new();
        for (id, g) in p.chain(leaf)? {
            if let Some(m) = &g.meter {
                meters.push((m, self.balance(id, m)?.used()?));
            }
        }
        admit(&meters, terms.unit.as_deref(), terms.cost)
    }
    // Fail closed before publishing any changes if one projection is
    // inconsistent. Each call touches at most eight immutable grant nodes.
    fn update(
        &mut self,
        p: &Policy,
        leaf: &str,
        mut change: impl FnMut(&mut Totals) -> Result<()>,
    ) -> Result<()> {
        let mut updates = Vec::new();
        for (id, grant) in p.chain(leaf)? {
            let Some(m) = &grant.meter else { continue };
            let mut next = self.balance(id, m)?;
            next.used()?;
            change(&mut next)?;
            next.used()?;
            updates.push((id.to_owned(), next));
        }
        self.0.extend(updates);
        Ok(())
    }
    pub(crate) fn reserve(&mut self, p: &Policy, leaf: &str, terms: &Terms) -> Result<()> {
        self.check(p, leaf, terms)?;
        self.update(p, leaf, |t| {
            t.unresolved = t
                .unresolved
                .checked_add(terms.cost)
                .ok_or(Error::Evidence)?;
            Ok(())
        })
    }
    pub(crate) fn close(&mut self, p: &Policy, leaf: &str, cost: u64, success: bool) -> Result<()> {
        self.update(p, leaf, |t| {
            t.unresolved = t.unresolved.checked_sub(cost).ok_or(Error::Evidence)?;
            if success {
                t.settled = t.settled.checked_add(cost).ok_or(Error::Evidence)?;
            } else {
                t.released = t
                    .released
                    .checked_add(u128::from(cost))
                    .ok_or(Error::Evidence)?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_projection_never_wraps_or_creates_capacity() {
        let mut t = Totals::empty(&MeterBound::new("row", 1, u64::MAX).unwrap());
        t.settled = u64::MAX;
        assert_eq!(t.remaining(), Ok(0));
        t.unresolved = 1;
        assert_eq!(t.remaining(), Err(Error::Evidence));
        t.ceiling = 1;
        t.settled = 1;
        assert_eq!(t.remaining(), Err(Error::Evidence));
        let empty = Ledger(BTreeMap::new());
        assert_eq!(
            empty.balance("missing", &MeterBound::new("row", 1, 1).unwrap()),
            Err(Error::Evidence)
        );
    }
}
