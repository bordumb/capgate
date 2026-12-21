//! A point-in-time verified projection. This reader never opens a signing
//! key, takes a writer lease, configures the database or recovers attempts.
use super::*;

pub struct Inspection {
    policy: Policy,
    state: State,
    at: u64,
}

impl Inspection {
    pub fn open<C: Call>(path: &Path, policy: Policy, clock: impl FnOnce() -> u64) -> Result<Self> {
        let path = private_db(path)?;
        capgate_files::check_single_link(
            &path.symlink_metadata().map_err(|_| Error::Storage)?,
            true,
        )
        .map_err(|_| Error::Storage)?;
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        let mut state = State::new(&policy);
        visit(&policy, &db, |bytes| {
            replay::<C>(&policy, &mut state, bytes, |_| Ok(()))
        })?;
        let at = clock();
        require(at >= state.last_time, Error::Clock)?;
        Ok(Self { policy, state, at })
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn inspect(&self, id: &str) -> Result<(&Request, ReviewStatus)> {
        let id = self.state.approval_names.resolve(id)?;
        let status = self.state.review_status(&self.policy, id, self.at)?;
        let request = &self.state.approvals.get(id).ok_or(Error::NotFound)?.request;
        Ok((request, status))
    }
    pub fn effective_deadline(&self, id: &str) -> Result<u64> {
        let id = self.state.approval_names.resolve(id)?;
        Ok(self
            .state
            .approvals
            .get(id)
            .ok_or(Error::NotFound)?
            .deadline())
    }
    pub fn reply(&self, id: &str) -> Result<Reply> {
        self.state.reply(id)
    }
}
impl State {
    pub(super) fn reply(&self, id: &str) -> Result<Reply> {
        let a = self.operation(self.operation_names.resolve(id)?)?;
        Ok(Reply {
            receipt: a.receipt.clone(),
            attempt: a.attempt.clone(),
            status: a.status,
        })
    }
}
