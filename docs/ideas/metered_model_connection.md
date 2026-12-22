# Idea: a metered model connection for teams

**Status** Idea. Not an approved spec. Do not implement from this page.

[Spec 0031](../specs/0031_outbound_channels_for_enforced_sessions.md) lets a
session connect to one host without Capgate reading the traffic. That suits one
developer using their own plan. It cannot limit requests, block a different
account or keep the credential out of the session.

This idea covers teams that need those three things. Capgate would receive each
request, check it, attach an API key that the session never sees, and send it on.
It would be a paid feature, built after Spec 0031 passes. It works only with API
keys. Never use it with a subscription sign-in, because it reads the traffic.

The text below comes from an earlier draft of Spec 0031. Nothing here has been
built or tested. It would reuse Spec 0031's endpoint, grant and revocation rules.

## What the session gains and gives up

| | Spec 0031 | This idea |
|---|---|---|
| Credential | Inside the session | Never enters the session |
| What Capgate sees | Encrypted data | Every request and reply |
| Limits | Connections | Calls, and the most output a call allows |
| Another person's account | Not prevented | Refused |
| Provider features that fetch pages or call remote tools | Not prevented | Refused |
| Client updates | Keep working | May stop working until the adapter supports them |

## A call, from request to reply

1. The channel hands each connection to the adapter with fixed size and time
   limits. The adapter reads one request, parses it strictly and rebuilds the
   outgoing request from the parsed value. It never forwards the original bytes
   or headers.
2. The supervisor holds the request body and signs a small `AdapterCallV2` that
   commits to it:

   ```text
   ChannelCall = version:u16(=1) | channel_digest:b64 | body_digest:b64
               | body_len:u64 | limit_units:u64
   ```

   `channel_digest` covers the channel's configuration, including its
   destination and excluding the credential. `body_digest` and `body_len` cover the
   exact outgoing body. The adapter derives `limit_units` from that body.
3. Before dispatch, the adapter recomputes every field from the held body and
   its live configuration. Any difference is `ConfirmedNoEffect`.
4. The gateway commits authorization and dispatch **before the first byte
   leaves**. The adapter then attaches the owner's API key, checks
   the server's identity, refuses redirects and sends the request once.
5. The adapter relays the reply as it arrives and hashes it. It records
   `Succeeded` with that digest only after a complete, well-formed reply.
   A lost connection, an incomplete reply or a client that disconnects midway
   is `Uncertain`.
6. The adapter never retries. If the client retries, that is a new call with
   its own authorization and allowance.

Keep request and reply contents out of the log. The digest lets an owner who
kept a copy prove that it matches. Without that copy, `limit_units` is a signed
statement by the host, not something an auditor can recompute. Report it that
way.

## Slow effects must not hold the gateway

An effect may take minutes. While it runs, the gateway must still authorize
reads, accept revocations and serve other channels.

1. Split execution at the boundary the state machine already has. Commit the
   dispatch claim, release the gateway, run the effect, then return to commit
   the outcome. Keep each transaction serialized.
2. Let a registered adapter declare a longer deadline, up to a fixed maximum.
   Keep 30 seconds as the default. Bound effects in flight per session, and
   refuse further calls rather than queueing them without limit.
3. On revocation, expiry or session exit, stop relaying within one second,
   close both connections and record the outcome that the evidence supports.
   Being revoked mid-reply is not proof that nothing happened.
4. After a crash, a claimed call without an outcome recovers as `Unknown`
   under the existing rules.

This is a general runtime change. A database export or a cluster rollout needs
it as much as a model reply does.

## Limits that can be checked

[Spec 0016](../specs/0016_bounded_service_budgets.md) requires the cost to follow from the
call itself. The number of tokens a model will write is unknown at that point,
so do not pretend otherwise.

- Slot 0 counts calls.
- Slot 1 counts the **maximum output the request allows**. Refuse a request
  that states no maximum. The full maximum is debited even if the reply is
  short.
- A call with an unknown outcome keeps its allowance unless the provider offers
  an authoritative lookup.

Show these as calls and output allowance. Never show them as money or as actual
use. Settling for less than was reserved would make tighter budgets possible. It
changes the evidence contract for every adapter, so it needs its own spec.

## First adapter: `model.generate`

Support one operation against one provider and a configured list of models. The
resource path is `models/<channel>/<model>`. Assign an unused `namespace_id`.

**Reaching the model's address is not the same as reaching only the model.**
A provider may fetch web pages, call remote tools, run code or store files when
a request asks it to. A caller could also bring its own account's key and send
data there. So the adapter must:

1. Send only the API key fixed at session start. Refuse any other credential.
2. Accept only the generation operation. Refuse file, batch, administration and
   stored-conversation operations.
3. Accept only tools that the client runs itself. Refuse tools that the provider
   runs, remote tool servers, and content given as a URL or stored file ID.
4. Refuse unknown fields, content types and feature headers, and name the one
   refused. Never strip them silently.

Rule 4 has a cost. Client vendors advise gateways to
[pass new fields through](https://code.claude.com/docs/en/llm-gateway-protocol),
so a client update can stop working until the adapter supports it. Accept that:
an unknown field may be the next way to make the provider fetch something. Keep
the accepted set in one versioned table, record its version in
`channel_digest`, and test it against pinned client versions.

A client's built-in web search will fail when the provider runs it.

## Try a second, unrelated service

Put a read-only diagnostic database behind the same call contract. The paths,
limits and protocol differ, but `ChannelCall`, the supervisor and the state store
must not change. After a lost reply, a model call keeps its allowance held. A
database read has no effect, so its adapter defines when release is safe.

## Checks to carry into a spec

- **The provider cannot be used as a relay.** Send a caller-supplied key, a
  provider-run tool, a remote tool server, content by URL and an unknown field.
  Require a named refusal for each and zero requests at a fake provider.
- **The API key stays out.** Search the session's environment, files, output, errors
  and exported evidence for a synthetic key, in raw and encoded forms. State which
  encodings were searched.
- **Slow effects do not block.** During a five-minute effect, require reads and a
  revocation to finish within limits set from a baseline run.
- **Records match what left.** Kill the supervisor before dispatch, after dispatch
  and mid-reply. Compare recovered outcomes and allowances with the provider's
  own request count.

## What would make this a spec

- Spec 0031 is complete.
- Two teams say which of the three gaps stops them from using Spec 0031.
- Someone has measured how long real replies take, so the maximum deadline and the
  number of effects in flight are not guesses.
