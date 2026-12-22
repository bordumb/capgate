//! What a finished channel reports to the session's owner.

use std::collections::BTreeMap;

/// Counts taken by this computer. They are not signed evidence (`Spec 0031 §3.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Traffic {
    pub opened: u64,
    pub sent: u64,
    pub received: u64,
    /// Requests turned away, by the reason given to the client.
    pub refused: BTreeMap<&'static str, u64>,
}

#[cfg(target_os = "linux")]
impl Traffic {
    /// Leave out the one refusal that Capgate's own startup check causes.
    pub fn without_startup_check(mut self) -> Self {
        let reason = super::lifecycle::Refusal::HostNotGranted.reason();
        if let Some(count) = self.refused.get_mut(reason) {
            *count -= 1;
            if *count == 0 {
                self.refused.remove(reason);
            }
        }
        self
    }
}
