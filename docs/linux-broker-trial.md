# One signed disclosure from an isolated filesystem session

A static caller reads the login stub through the read-only mount, requests
a draft against a controlled provider and signs one use after review. The
operator provisions a synthetic caller key and a pinned public policy inside
the client jail. The operator keeps the service, reviewer, issuer and host
keys outside. The caller has neither the provider database nor a live
network. The reviewer is automated for this fixed example.

Use the [disposable Linux VM setup](../integrations/sessions/README.md#reproduce).
Build the additional static pilot on the matching builder.

~~~sh
cargo build --locked --release --target aarch64-unknown-linux-musl \
  --manifest-path integrations/broker/Cargo.toml
~~~

Copy the resulting `capgate-broker-lab` to the guest root and the two
[shell scripts](../scripts/sessions/) `test_linux_view.sh` and
`check_broker_boundary.sh` alongside each other. Run this inside the
disposable guest, with the two session binaries and static BusyBox installed
as described in the setup.

~~~sh
BROKER_BIN=/capgate-broker-lab BUSYBOX_STATIC=/busybox.static \
  SESSION_BIN=/capgate-session CAPGATE_BIN=/capgate sh /test_linux_view.sh
~~~

On Alpine Linux ARM64 6.18.60, the [caller](../scripts/sessions/check_broker_boundary.sh)
read the mediated file and created signed request and action files. The
separate operator accepted the matching review and issued the grant.
The controlled provider reported success and withheld duplicate output on
exact retry. The broker journal passed final-anchor replay. The [file API
probe](../integrations/sessions/src/linux/probe.rs) also confirmed socket
creation returned EPERM. The v1 filesystem log verified separately with
three revocations and zero pending or unknown effects.

The test harness transfers signed files at fixed locations after each
caller process exits. It uses a fixed synthetic body and an operator-owned
SQLite provider. It does not provide a messaging service, live provider
connection, general-purpose client support or evidence of human review.
Both logs need independent custody outside a test. Cross-log ordering and
shared revocation between the two protocols remain unqualified.
