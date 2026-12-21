//! Pure admission checks operate on at most eight grant nodes.
use super::*;

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub settled: u64,
    pub unresolved: u64,
    pub released: u128,
    pub ceiling: u64,
}

impl Totals {
    pub fn remaining(&self) -> u64 {
        self.ceiling - self.unresolved - self.settled
    }
}

#[derive(Default)]
pub(crate) struct Ledger(pub BTreeMap<String, Totals>);

/// An inspection must have no effect and require no units. Every priced
/// call needs a compatible metered leaf, including unmetered-parent grants.
pub fn admit(meters: &[(&MeterBound, u64)], unit: Option<&str>, cost: u64) -> Result<()> {
    if cost == 0 {
        return require(unit.is_none(), Error::UnitMismatch);
    }
    require(
        !meters.is_empty()
            && meters.len() <= 8
            && meters.iter().all(|(m, _)| Some(m.unit.as_str()) == unit),
        Error::UnitMismatch,
    )?;
    require(
        meters.iter().all(|(m, _)| cost <= m.max_per_call),
        Error::PerCallLimitExceeded,
    )?;
    require(
        meters
            .iter()
            .all(|(m, used)| used.checked_add(cost).is_some_and(|v| v <= m.max_total)),
        Error::QuotaExceeded,
    )
}
impl Ledger {
    pub(crate) fn new(p: &Policy) -> Self {
        Self(
            p.cfg
                .grants
                .iter()
                .filter_map(|(id, g)| {
                    g.meter.as_ref().map(|m| {
                        (
                            id.clone(),
                            Totals {
                                ceiling: m.max_total,
                                ..Default::default()
                            },
                        )
                    })
                })
                .collect(),
        )
    }
    pub(crate) fn check(&self, p: &Policy, leaf: &str, terms: &Terms) -> Result<()> {
        let chain = p.chain(leaf)?;
        let meters: Vec<_> = chain
            .iter()
            .filter_map(|(id, g)| {
                g.meter.as_ref().map(|m| {
                    let balance = self.0[*id];
                    (m, balance.settled + balance.unresolved)
                })
            })
            .collect();
        admit(&meters, terms.unit.as_deref(), terms.cost)
    }
    pub(crate) fn reserve(&mut self, p: &Policy, leaf: &str, terms: &Terms) -> Result<()> {
        self.check(p, leaf, terms)?;
        for (id, _) in p.chain(leaf)? {
            if let Some(t) = self.0.get_mut(id) {
                t.unresolved += terms.cost;
            }
        }
        Ok(())
    }
    pub(crate) fn close(&mut self, p: &Policy, leaf: &str, cost: u64, success: bool) -> Result<()> {
        for (id, _) in p.chain(leaf)? {
            if let Some(t) = self.0.get_mut(id) {
                t.unresolved = t.unresolved.checked_sub(cost).ok_or(Error::Evidence)?;
                if success {
                    t.settled += cost;
                } else {
                    t.released += cost as u128;
                }
            }
        }
        Ok(())
    }
}
