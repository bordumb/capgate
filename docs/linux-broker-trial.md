# One signed disclosure from an isolated filesystem session

A static shell reads the login stub through the read-only mount. It asks
for a draft against a controlled local provider, then requests one use of
the exact reviewed operation. **All signing keys stay outside the jail.**
The supervisor holds the synthetic caller key in its private witness
directory. The service, issuer, reviewer and host identities remain separate.

## Required broker gate

Follow the [disposable Linux VM setup](../integrations/sessions/README.md#reproduce).
Build the additional pilot on the matching builder.

~~~sh
cargo build --locked --release --target aarch64-unknown-linux-musl \
  --manifest-path integrations/broker/Cargo.toml
~~~

Copy the resulting `capgate-broker-lab` to the guest root. Place
[test_linux_broker.sh](../scripts/sessions/test_linux_broker.sh),
[test_linux_view.sh](../scripts/sessions/test_linux_view.sh) and
[check_broker_boundary.sh](../scripts/sessions/check_broker_boundary.sh)
alongside it. Use this entry point to check the broker. The standalone
filesystem run skips the broker when `BROKER_BIN` is absent.

~~~sh
BROKER_BIN=/capgate-broker-lab BUSYBOX_STATIC=/busybox.static \
  SESSION_BIN=/capgate-session CAPGATE_BIN=/capgate sh /test_linux_broker.sh
~~~

## What crosses the boundary

The [supervisor](../integrations/sessions/src/linux/handoff.rs) creates
dedicated anonymous stdin and stdout pipes for a new PID namespace. The
launcher checks the mount, closes unrelated descriptors, enters the jail,
drops to the session UID and applies the static-client restrictions.
Possession of the child pipe endpoints identifies this invocation and its
descendants to the supervisor. This identifies a local session process
tree, without authenticating a human or a particular executable.

Every exchange requires a fresh 32-byte challenge followed by exactly
the prescribed bytes, EOF and a successful exit within five seconds.
The operator pins at most 4 KiB in a private regular file before launch.
The first frame binds the proposal ID, operation and exact draft.
After approval and installation the second frame binds the request,
action ID, sequence and review digest. The isolated client sees only
read-only copies of these two frames. No signing input is taken from
client-writable storage.

The host signs the proposal from its own typed fixture. It signs the action
from that same verified request only after the second exchange succeeds.
The synthetic reviewer is automated. The broker independently verifies
the signed request, approval and action. A matching pipe reply alone
cannot issue a grant or dispatch an operation.

## Evidence and limitations

On Alpine Linux ARM64 6.18.60 the fixture rejected a truncated response,
changed bytes, trailing data, a nonzero child exit, a stale challenge, an
expired exchange and a proposal replayed at the use step. The static caller
read the mediated file and confirmed the caller key was absent. The
controlled provider reported success and withheld duplicate output on
exact retry. The broker journal passed final-anchor replay. The
[file API probe](../integrations/sessions/src/linux/probe.rs) also
confirmed socket creation returned EPERM. The v1 filesystem log verified
separately with four revocations, one intentional execution failure and
zero pending or unknown effects.

The trusted VM harness selects one synthetic operation. It provides no
general client messaging service, live provider connection or human review.
Both logs need independent custody outside a test. Cross-log ordering and
shared revocation between the two protocols remain unqualified.
