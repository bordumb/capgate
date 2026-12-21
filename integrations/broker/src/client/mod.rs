//! Offline client commands operate on an independently pinned policy, caller
//! or reviewer key and signed files. They never open the host or provider DB.
use super::*;
use capgate_crypto::KeyPair;

fn key(file: &str) -> Result<KeyPair> {
    capgate_sdk::load_secret_key(Path::new(file)).map_err(|_| Error::Identity)
}
fn pinned(path: &str) -> Result<Policy> {
    Policy::decode(&load(Path::new(path))?)
}
fn request(p: &Policy, file: &str) -> Result<Request> {
    Request::decode::<TypedCall>(p, &load(Path::new(file))?)
}

pub(super) fn revocation(
    policy: &Policy,
    issuer: &KeyPair,
    target: Revocation,
) -> Result<RevokeOrder> {
    let id = capgate_crypto::random_object_id().map_err(|_| Error::Unavailable)?;
    RevokeOrder::sign(policy, issuer, target, id, clock())
}

pub fn offline_client(args: &[String]) -> Result<()> {
    let [cmd, args @ ..] = args else {
        return Err(Error::Invalid);
    };
    match (cmd.as_str(), args) {
        ("sign-revoke", [policy, issuer, kind, id, out]) => {
            let target = match kind.as_str() {
                "session" => Revocation::Session(id.clone()),
                "grant" => Revocation::Grant(id.clone()),
                "key" => Revocation::Key(id.clone()),
                "approval" => Revocation::Approval(id.clone()),
                _ => return Err(Error::Invalid),
            };
            let order = revocation(&pinned(policy)?, &key(issuer)?, target)?;
            save(Path::new(out), &order.encode()?)
        }
        ("propose", [policy, session, caller, id, call, note, out]) => {
            let policy = pinned(policy)?;
            let typed = TypedCall::parse(&load(Path::new(call))?)?;
            let intent = policy.intent(session, clock() + 600, &typed)?;
            let r = intent.request(id, note, &key(caller)?)?;
            let bytes = r.encode()?;
            Request::decode::<TypedCall>(&policy, &bytes)?;
            save(Path::new(out), &bytes)
        }
        ("review", [policy, proposal]) => {
            let policy = pinned(policy)?;
            let r = request(&policy, proposal)?;
            display(&policy, &r, None)
        }
        ("decide", [policy, proposal, role, reviewer, choice, digest, out]) => {
            let policy = pinned(policy)?;
            let r = request(&policy, proposal)?;
            if r.commitment(&policy)? != *digest {
                return Err(Error::Conflict);
            }
            let vote = r.decide(role, &key(reviewer)?, decision(choice)?)?;
            save(Path::new(out), &vote.encode()?)
        }
        ("sign-use", [policy, proposal, caller, id, seq, out]) => {
            let policy = pinned(policy)?;
            let r = request(&policy, proposal)?;
            let s = r.intent().clone().submit(
                id,
                seq.parse().map_err(|_| Error::Sequence)?,
                Some(r.id()),
                &key(caller)?,
            )?;
            let bytes = s.encode()?;
            Submission::decode::<TypedCall>(&policy, &bytes)?;
            save(Path::new(out), &bytes)
        }
        _ => Err(Error::Invalid),
    }
}
