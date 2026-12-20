# Candidate v1 byte fixtures

[Spec 0001 §4](../specs/0001_initial_spec.md#4-normative-contracts) defines the bytes. [v1.json](v1.json) is a test container. Every binary value uses lowercase hex. Decode it before comparison. The container itself is never signed or sent over CPGE.

Run `node scripts/check-vectors.mjs` with Node 22 or newer to regenerate the data in memory and compare every byte. Use `--write` only when deliberately updating the protocol and review the resulting differences. This generator uses Node’s built-in Ed25519 implementation with **public test seeds**. Never trust those keys in a deployment. The root, intermediate, leaf and gateway seeds respectively repeat byte 01, 02, 03 or 04 for 32 bytes.

## What to check

- `trust` and `policy` are external inputs for this example only. Pin epoch 1 throughout the test, profile 3, workspace 0a repeated 16 times, audience `demo`. The policy permits 30 seconds of clock skew.
- `chain` delegates from `src` to `src/auth`. `submission` includes a signed read of `src/auth/login.rs`, with `call` and `actionTranscript` supplied for comparison. `request` and `allow` include their full 12-byte CPGE headers. `revocation` targets hop 1, with `revoke` and `ack` its CPGE exchange.
- `records` contains six signed binary records in order. Expect ALLOW, Dispatch, Succeeded with output bytes `hello`, REVOKED_ACK, DENY/REVOKED for the next signed action and a checkpoint. The checkpoint covers the first five records. `head` commits all six. An external verifier must obtain its own trusted checkpoint.
- `substitutedAuth` is a standalone negative case at index 1. The gateway signature verifies and policy allows the supplied frame. Reject it when reconstructing the path from the signed call. The frame ends in `login.rS` while the signed path ends in `login.rs`.
- For each `failures` case start with a fresh `request`. Set the byte at `12 + offset` to `value`. For `combined` apply each `[offset, value]` pair to the same fresh request. Offsets are zero-based within the payload. Compare the full response against `reply`. These are isolated policy cases without a corresponding signed submission.
- `framing` covers context, transcript and digest slots for the three assigned suites over domain 13 and ASCII `hello`. It exercises SHA-384 padding and suite separation.

The generator checks framing, lengths, deterministic signatures and a wrong-domain rejection. It does not run a gateway, policy implementation, verifier or Rattle proof. Before enabling a profile, add independent signature interoperability and rejection tests for each enabled suite, including RFC 10073 component ordering, contexts and both failure branches, pure ML-DSA-87 and mixed-suite delegation where applicable.
