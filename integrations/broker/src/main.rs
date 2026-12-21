//! Human-operated local laboratory. All provisioned accounts are synthetic.
use capgate_broker_lab::{
    adapters::{Fixture, Transport, TypedCall},
    pilot::*,
    *,
};
use std::{
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

mod client;

type Pilot = Broker<TypedCall>;

fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn open(dir: &Path) -> Result<Pilot> {
    Pilot::open(
        &dir.join("broker.db"),
        Policy::decode(&load(&dir.join("policy.json"))?)?,
        load_key(dir, "host")?,
        clock,
        false,
    )
}

fn provider(dir: &Path) -> Result<Fixture> {
    Fixture::open(&dir.join("provider.db"), load_key(dir, "service")?)
}

fn export(b: &Pilot, dir: &Path) -> Result<()> {
    save(&dir.join("evidence.jsonl"), &b.evidence()?)?;
    save(&dir.join("anchor.json"), &b.anchor()?.encode()?)
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut output, value).map_err(|_| Error::Storage)?;
    output
        .write_all(b"\n")
        .and_then(|_| output.flush())
        .map_err(|_| Error::Storage)
}

fn activate(dir: &Path, b: &mut Pilot, id: &str) -> Result<()> {
    for _ in 0..3 {
        match b.advance(id)? {
            ReviewStatus::Active => return Ok(()),
            ReviewStatus::Issuing => {
                let role = b.policy().issuer(b.inspect(id)?.intent().session())?;
                if b.issue(id, &load_key(dir, role)?)? != ReviewStatus::Issued {
                    return Err(Error::ApprovalRequired);
                }
            }
            _ => return Err(Error::ApprovalRequired),
        }
    }
    Err(Error::Interrupted)
}

fn revoke_session(dir: &Path, b: &mut Pilot, id: &str) -> Result<RevocationReceipt> {
    let issuer = load_key(dir, "revoker")?;
    let order = client::revocation(b.policy(), &issuer, Revocation::Session(id.into()))?;
    b.revoke(order)
}

fn demo(dir: &Path) -> Result<()> {
    initialize(dir, clock)?;
    let mut b = open(dir)?;
    let mut service = provider(dir)?;
    let caller = load_key(dir, "alice")?;
    let owner = load_key(dir, "owner")?;
    let deadline = clock() + 600;
    let inspect = b
        .policy()
        .intent("s17", deadline, &read("src/payments/stripe.rs"))?;
    let denial = b.submit(
        inspect.clone().submit("first", 1, None, &caller)?,
        &mut service,
    )?;
    if denial.status != Status::Denied(Error::Scope) {
        return Err(Error::Evidence);
    }
    b.request(
        inspect
            .clone()
            .request("r82", "Compare callbacks", &caller)?,
    )?;
    b.decide(
        b.inspect("r82")?
            .decide("owner", &owner, Decision::Approve)?,
    )?;
    activate(dir, &mut b, "r82")?;
    let allowed = b.submit(
        inspect.submit("second", 1, Some("r82"), &caller)?,
        &mut service,
    )?;
    if allowed.status != Status::Succeeded
        || service.take_output().as_deref() != Some(b"pub fn callback() {}")
    {
        return Err(Error::Evidence);
    }
    revoke_session(dir, &mut b, "s17")?;
    let draft = TypedCall::parse(&load(&dir.join("draft.json"))?)?;
    let publication = b.policy().intent("draft", deadline, &draft)?;
    b.request(
        publication
            .clone()
            .request("q91", "Open the reviewed draft", &caller)?,
    )?;
    b.decide(
        b.inspect("q91")?
            .decide("owner", &owner, Decision::Approve)?,
    )?;
    activate(dir, &mut b, "q91")?;
    let submission = publication.submit("publish", 1, Some("q91"), &caller)?;
    service.transport = Transport::DropReply;
    if b.submit(submission.clone(), &mut service)?.status != Status::Unknown {
        return Err(Error::Evidence);
    }
    drop(b);
    drop(service);
    let mut b = open(dir)?;
    let mut service = provider(dir)?;
    if b.submit(submission, &mut service)?.status != Status::Unknown
        || b.reconcile("publish", &service)?.status != Status::Succeeded
    {
        return Err(Error::Evidence);
    }
    let roll = b.policy().intent("cluster", deadline, &restart(6))?;
    b.request(
        roll.clone()
            .request("q38", "Roll back bad config", &caller)?,
    )?;
    for role in ["owner", "lead"] {
        b.decide(
            b.inspect("q38")?
                .decide(role, &load_key(dir, role)?, Decision::Approve)?,
        )?;
    }
    activate(dir, &mut b, "q38")?;
    let restart = b.submit(roll.submit("roll", 1, Some("q38"), &caller)?, &mut service)?;
    if restart.status != Status::Succeeded {
        return Err(Error::Evidence);
    }
    let query = b.policy().intent("analytics", deadline, &query(150))?;
    service.transport = Transport::DropReply;
    let pending = b.submit(query.submit("unresolved", 1, None, &caller)?, &mut service)?;
    if pending.status != Status::Unknown
        || service.confirmed_count()? != 4
        || service.confirmed()?[1] != draft
    {
        return Err(Error::Evidence);
    }
    export(&b, dir)?;
    print_json(
        &serde_json::json!({"first_read":denial.status,"fresh_read":allowed.status,
      "draft_after_recovery":b.reply("publish")?.status,"two_signer_restart":restart.status,"query":pending.status,"unresolved_rows":150}),
    )
}

fn offline(args: &[String]) -> Result<()> {
    let [evidence, policy, tail @ ..] = args else {
        return Err(Error::Invalid);
    };
    let (anchor, require_final) = match tail {
        [] => (None, false),
        [path] if path != "--require-final-anchor" => (Some(path), false),
        [path, flag] if flag == "--require-final-anchor" => (Some(path), true),
        _ => return Err(Error::Invalid),
    };
    let policy = Policy::decode(&load(Path::new(policy))?)?;
    let anchor = anchor
        .map(|path| Anchor::decode(&load(Path::new(path))?))
        .transpose()?;
    print_json(&audit::<TypedCall>(
        &policy,
        &load(Path::new(evidence))?,
        anchor.as_ref(),
        require_final,
    )?)
}

fn send(
    dir: &Path,
    b: &mut Pilot,
    intent: Intent,
    approval: Option<&str>,
    id: &str,
    seq: &str,
    loss: &[String],
) -> Result<()> {
    let mut service = provider(dir)?;
    match loss {
        [] => {}
        [flag] if flag == "--drop-reply" => service.transport = Transport::DropReply,
        _ => return Err(Error::Invalid),
    }
    let caller = load_key(dir, b.policy().requester(intent.session())?)?;
    let signed = intent.submit(
        id,
        seq.parse().map_err(|_| Error::Sequence)?,
        approval,
        &caller,
    )?;
    deliver(b, signed, &mut service)
}

fn deliver(b: &mut Pilot, signed: Submission, service: &mut Fixture) -> Result<()> {
    let reply = b.submit(signed, service)?;
    let output = if reply.status == Status::Succeeded {
        service
            .take_output()
            .and_then(|v| String::from_utf8(v).ok())
    } else {
        None
    };
    print_json(&serde_json::json!({"reply":reply,"code":reply.status.rpc_code(),"output":output}))?;
    match reply.status {
        Status::Succeeded => Ok(()),
        Status::Denied(e) => Err(e),
        Status::ProviderConflict => Err(Error::Conflict),
        Status::Unknown | Status::Claimed | Status::Pending => Err(Error::Unresolved),
        _ => Err(Error::Unavailable),
    }
}

fn decision(choice: &str) -> Result<Decision> {
    match choice {
        "approve" => Ok(Decision::Approve),
        value if value.starts_with("approve-until=") => {
            let raw = value.strip_prefix("approve-until=").ok_or(Error::Invalid)?;
            let end = raw.parse::<u64>().map_err(|_| Error::Invalid)?;
            if end == 0 || end.to_string() != raw {
                return Err(Error::Invalid);
            }
            Ok(Decision::ApproveUntil(end))
        }
        "deny" => Ok(Decision::Deny),
        "cancel" => Ok(Decision::Cancel),
        _ => Err(Error::Invalid),
    }
}

fn display(policy: &Policy, req: &Request, review: Option<(ReviewStatus, u64)>) -> Result<()> {
    let intent = req.intent();
    print_json(&serde_json::json!({
        "status":review.map(|(status,_)|status),
        "effective_deadline_unix_s":review.map(|(_,end)|end),
        "request_id":req.id(),
        "session":intent.session(),
        "requester":policy.requester(intent.session())?,
        "issuer":policy.issuer(intent.session())?,
        "operation":intent.operation::<TypedCall>(policy)?,
        "terms":intent.terms(),
        "deadline_unix_s":intent.deadline(),
        "untrusted_note":req.note(),
        "review_digest":req.commitment(policy)?,
        "warning":if intent.terms().disclosure {Some("May notify collaborators and run automation. Review the entire outgoing payload.")} else {None}
    }))
}

fn operator(cmd: &str, dir: &Path, args: &[String]) -> Result<()> {
    if matches!(cmd, "inspect" | "status") {
        let [id] = args else {
            return Err(Error::Invalid);
        };
        let policy = Policy::decode(&load(&dir.join("policy.json"))?)?;
        let view = Inspection::open::<TypedCall>(&dir.join("broker.db"), policy, clock)?;
        if cmd == "status" {
            return print_json(&view.reply(id)?);
        }
        let (request, status) = view.inspect(id)?;
        return display(
            view.policy(),
            request,
            Some((status, view.effective_deadline(id)?)),
        );
    }
    let mut b = open(dir)?;
    match (cmd, args) {
        ("request", [session, id, file, note]) => {
            let typed = TypedCall::parse(&load(Path::new(file))?)?;
            let intent = b.policy().intent(session, clock() + 600, &typed)?;
            let caller = load_key(dir, b.policy().requester(session)?)?;
            let id = b.request(intent.request(id, note, &caller)?)?;
            display(b.policy(), b.inspect(&id)?, None)
        }

        ("receive", [kind, path]) => {
            let bytes = load(Path::new(path))?;
            match kind.as_str() {
                "request" => {
                    let id = b.request(Request::decode::<TypedCall>(b.policy(), &bytes)?)?;
                    display(b.policy(), b.inspect(&id)?, None)
                }
                "decision" => print_json(&b.decide(Vote::decode(&bytes)?)?),
                "revocation" => print_json(&b.revoke(RevokeOrder::decode(&bytes)?)?),
                "action" => {
                    let signed = Submission::decode::<TypedCall>(b.policy(), &bytes)?;
                    deliver(&mut b, signed, &mut provider(dir)?)
                }
                _ => Err(Error::Invalid),
            }
        }
        ("vote", [id, role, choice, commitment]) => {
            let request = b.inspect(id)?;
            if request.commitment(b.policy())? != *commitment {
                return Err(Error::Conflict);
            }
            let decision = decision(choice)?;
            let vote = request.decide(role, &load_key(dir, role)?, decision)?;
            print_json(&b.decide(vote)?)
        }
        ("install", [id]) => {
            activate(dir, &mut b, id)?;
            print_json(&ReviewStatus::Active)
        }
        ("use", [request, id, seq, flags @ ..]) => {
            let intent = b.inspect(request)?.intent().clone();
            send(dir, &mut b, intent, Some(request), id, seq, flags)
        }
        ("submit", [session, id, seq, file, flags @ ..]) => {
            let typed = TypedCall::parse(&load(Path::new(file))?)?;
            let intent =
                b.policy()
                    .intent(session, b.policy().origin_deadline(session)?, &typed)?;
            send(dir, &mut b, intent, None, id, seq, flags)
        }
        ("revoke", [id]) => print_json(&revoke_session(dir, &mut b, id)?),

        ("reconcile", [id]) => {
            let reply = b.reconcile(id, &provider(dir)?)?;
            print_json(&reply)?;
            match reply.status {
                Status::ProviderConflict => Err(Error::Conflict),
                Status::Unknown | Status::Claimed | Status::Pending => Err(Error::Unresolved),
                _ => Ok(()),
            }
        }
        ("export", [destination]) => {
            let path = Path::new(destination);
            new_directory(path)?;
            save(&path.join("policy.json"), &b.policy().encode()?)?;
            export(&b, path)
        }
        _ => Err(Error::Invalid),
    }
}

fn run(args: &[String]) -> Result<()> {
    let [cmd, rest @ ..] = args else {
        return Err(Error::Invalid);
    };
    if cmd == "client" {
        return client::offline_client(rest);
    }
    if cmd == "audit" {
        return offline(rest);
    }
    let [dir, tail @ ..] = rest else {
        return Err(Error::Invalid);
    };
    let path = Path::new(dir);
    match cmd.as_str() {
        "init-managed" => match tail {
            [workspace, request, head] => {
                initialize_managed(path, Path::new(workspace), request, head, clock)
            }
            _ => Err(Error::Invalid),
        },
        "demo" if tail.is_empty() => demo(path),
        "init" if tail.is_empty() => initialize(path, clock),
        "receive" | "request" | "inspect" | "vote" | "install" | "use" | "submit" | "revoke"
        | "status" | "reconcile" | "export" => operator(cmd, path, tail),
        _ => Err(Error::Invalid),
    }
}

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
