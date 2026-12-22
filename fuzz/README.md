# Fuzzing the connection parsers

A protected session's program controls these bytes, so the code that reads them must hold up
against any input. [Spec 0031 §3.1 to §3.3](../docs/specs/0031_outbound_channels_for_enforced_sessions.md#31-the-endpoint)
defines what it may accept.

| Target | Reads |
|---|---|
| `server_name` | The host name in the first encrypted message |
| `request` | The `CONNECT host:port` request |
| `destination` | The host and port |
| `address` | The address that a name leads to |

Each target checks that the shipped code:

1. never panics;
2. refuses input over its size limit instead of waiting for more;
3. accepts only what a second reader, written separately, also accepts;
4. gives the same answer however the bytes are split;
5. never treats an internal or embedded internal address as public.

The checks are in
[parser_properties.rs](../crates/capgate-cli/src/enforced_session/channel/parser_properties.rs).
`cargo test` runs them on the inputs in `corpus/` and on seeded changes to those inputs, without a
fuzzer. This folder is a separate workspace, so the main build does not need one either.

To fuzz one target for a minute, install `cargo-fuzz` 0.13.1 and a nightly toolchain, then run:

```bash
cargo +nightly fuzz run server_name -- -max_total_time=60 -max_len=20000
```

New inputs go to `corpus/`. Commit one only if it covers something the others do not, and give it a
name that says what. A failing input goes to `artifacts/`. Add it to `corpus/` with the fix.
