//! What an enforced session's programs can see besides the workspace (`Spec 0031 §3.5, §3.6`).
//!
//! Nothing here knows about hosts or connections.

pub(crate) mod passed_env;
pub(crate) mod program;

use self::{passed_env::PassedVariables, program::ProgramDir};

/// Extra directories and variables the owner chose for one session.
#[derive(Default)]
pub(crate) struct SessionSetup {
    pub programs: Vec<ProgramDir>,
    pub passed: PassedVariables,
}
