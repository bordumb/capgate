//! Opens an authorized connection between the gateway's dispatch and outcome records.

use super::grant::{NAMESPACE_OUTBOUND_CONNECTION, OP_BIT_OPEN};
use super::public_address::is_public;
use super::target::ChannelTarget;
use capgate_protocol::{MAX_QUOTA_SLOTS, ObjectId, ProfileId, TypedToolCall};
use capgate_runtime::{AdapterExecOutcome, ResourceAdapter, RuntimeError, random_object_id};
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

/// The gateway serves one request at a time, so this also bounds how long an unreachable host can
/// delay a file read or a revocation. It must stay below the 5 second IPC handshake limit.
const DIAL_BUDGET: Duration = Duration::from_secs(3);

/// Resolves and connects outside the session. Tests supply one that reaches a local server.
pub(crate) trait Dialer: Send + Sync {
    fn dial(&self, target: &ChannelTarget, deadline: Instant) -> io::Result<TcpStream>;
}

/// `ResourceAdapter` whose effect is one established connection, claimed once by its ticket.
pub(crate) struct OutboundConnector {
    dialer: Box<dyn Dialer>,
    opened: Mutex<Option<(ObjectId, TcpStream)>>,
}

impl OutboundConnector {
    pub fn new(dialer: impl Dialer + 'static) -> Self {
        Self {
            dialer: Box::new(dialer),
            opened: Mutex::new(None),
        }
    }

    /// Empty the handoff slot, returning its connection only if `ticket` names it. A caller whose
    /// action did not succeed passes `None`, which closes anything left behind.
    pub fn claim(&self, ticket: Option<&[u8]>) -> Option<TcpStream> {
        let (id, stream) = self.opened.lock().ok()?.take()?;
        (Some(id.as_bytes().as_slice()) == ticket).then_some(stream)
    }

    fn open(&self, call: &TypedToolCall) -> Result<Vec<u8>, RuntimeError> {
        let target = decode_call(call)?;
        let ticket = random_object_id()?;
        let stream = self
            .dialer
            .dial(&target, Instant::now() + DIAL_BUDGET)
            .map_err(|e| RuntimeError::Executor(format!("connect {target}: {e}")))?;
        let mut slot = self
            .opened
            .lock()
            .map_err(|_| RuntimeError::Executor("connection handoff poisoned".into()))?;
        *slot = Some((ticket, stream));
        Ok(ticket.as_bytes().to_vec())
    }
}

impl ResourceAdapter for OutboundConnector {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_OUTBOUND_CONNECTION
    }

    fn executor_id(&self) -> &str {
        "outbound-connection"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        decode_call(call)?;
        let mut cost = [0; MAX_QUOTA_SLOTS];
        cost[0] = 1;
        Ok(cost)
    }

    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> AdapterExecOutcome {
        match self.open(call) {
            Ok(output) => AdapterExecOutcome::Succeeded {
                output,
                effect_digest: None,
            },
            Err(err) => AdapterExecOutcome::ConfirmedNoEffect(err),
        }
    }
}

fn decode_call(call: &TypedToolCall) -> Result<ChannelTarget, RuntimeError> {
    let refused = |why: &str| RuntimeError::Executor(format!("outbound connection: {why}"));
    let open = call
        .adapter_v2()
        .filter(|c| c.namespace_id() == NAMESPACE_OUTBOUND_CONNECTION)
        .ok_or_else(|| refused("wrong resource type"))?;
    if open.op_bit() != OP_BIT_OPEN {
        return Err(refused("unknown operation"));
    }
    if !open.adapter_body().is_empty() || call.expected_pre_state().is_some() {
        return Err(refused("opening takes no body or precondition"));
    }
    ChannelTarget::from_scope(open.target()).map_err(|e| refused(&e.to_string()))
}

/// Connects only to a public address, and to the same address that was checked.
#[derive(Default)]
pub(crate) struct PublicDialer {
    /// A lookup cannot be cancelled. Refuse new ones while an overdue one is still running.
    overdue_lookup: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Dialer for PublicDialer {
    fn dial(&self, target: &ChannelTarget, deadline: Instant) -> io::Result<TcpStream> {
        connect_public(&self.lookup(target, deadline)?, deadline)
    }
}

/// Connect to the first address that is public and answers.
fn connect_public(found: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let public: Vec<_> = found.iter().filter(|a| is_public(a.ip())).collect();
    first_that_answers(&public, deadline, |addr, budget| {
        TcpStream::connect_timeout(addr, budget)
    })
}

/// Each address gets an equal share of the time left, so a silent one cannot use it all.
fn first_that_answers<T>(
    addresses: &[&SocketAddr],
    deadline: Instant,
    connect: impl Fn(&SocketAddr, Duration) -> io::Result<T>,
) -> io::Result<T> {
    let mut last = io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the name has no public address",
    );
    for (addr, untried) in addresses.iter().zip((1..=addresses.len() as u32).rev()) {
        match connect(addr, remaining(deadline)? / untried) {
            Ok(connected) => return Ok(connected),
            Err(err) => last = err,
        }
    }
    Err(last)
}

impl PublicDialer {
    fn lookup(&self, target: &ChannelTarget, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
        let mut overdue = self
            .overdue_lookup
            .lock()
            .map_err(|_| io::Error::other("name lookup state poisoned"))?;
        if overdue.as_ref().is_some_and(|h| !h.is_finished()) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        *overdue = None;
        let (sender, receiver) = mpsc::sync_channel(1);
        let name = (target.host().to_owned(), target.port());
        let handle = std::thread::Builder::new()
            .name("capgate-lookup".into())
            .spawn(move || {
                let found = name.to_socket_addrs().map(Iterator::collect);
                let _ = sender.send(found);
            })?;
        match receiver.recv_timeout(remaining(deadline)?) {
            Ok(found) => found,
            Err(_) => {
                *overdue = Some(handle);
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_protocol::{MatchMode, ResourceScope, SuiteId};
    use capgate_sdk::build_adapter_call_v2;

    #[test]
    fn a_name_that_leads_inside_is_never_contacted() {
        let inside = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        inside.set_nonblocking(true).unwrap();
        let found = [inside.local_addr().unwrap()];
        let err = connect_public(&found, Instant::now() + DIAL_BUDGET).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            inside.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn a_silent_address_leaves_time_for_the_next_one() {
        let [silent, good]: [SocketAddr; 2] =
            ["[2600::1]:443", "11.22.33.44:443"].map(|addr| addr.parse().unwrap());
        let connect = |addr: &SocketAddr, budget: Duration| {
            if *addr == good {
                return Ok(*addr);
            }
            std::thread::sleep(budget);
            Err(io::ErrorKind::TimedOut.into())
        };
        let soon = || Instant::now() + Duration::from_millis(400);
        let answered = first_that_answers(&[&silent, &good], soon(), connect);
        assert_eq!(answered.unwrap(), good);
        let err = first_that_answers(&[&silent, &silent], soon(), connect).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_spent_budget_never_connects() {
        let dialer = PublicDialer::default();
        let target = ChannelTarget::parse_owner_input("missing.invalid").unwrap();
        let err = dialer.dial(&target, Instant::now()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    fn call(ns: u16, op: u8, body: Vec<u8>, path: &str) -> TypedToolCall {
        let scope = ResourceScope::parse_resource(MatchMode::Exact, path).unwrap();
        build_adapter_call_v2(SuiteId::Ed25519Compat, ns, op, scope, None, body).unwrap()
    }

    struct NeverDial;
    impl Dialer for NeverDial {
        fn dial(&self, _: &ChannelTarget, _: Instant) -> io::Result<TcpStream> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    #[test]
    fn one_open_costs_one_connection_and_other_calls_are_refused() {
        let connector = OutboundConnector::new(NeverDial);
        let good = "connect/api.example.com/443";
        assert_eq!(
            connector.derive_cost(&call(9, 0, vec![], good)).unwrap(),
            [1, 0]
        );
        for bad in [
            call(8, 0, vec![], good),
            call(9, 1, vec![], good),
            call(9, 0, vec![1], good),
            call(9, 0, vec![], "connect/api.example.com"),
        ] {
            assert!(matches!(
                connector.derive_cost(&bad),
                Err(RuntimeError::Executor(_))
            ));
            assert!(matches!(
                connector.execute(&[0; 32], &bad, ProfileId::Default),
                AdapterExecOutcome::ConfirmedNoEffect(_)
            ));
        }
        assert!(connector.claim(Some(&[0; 16])).is_none());
    }
}
