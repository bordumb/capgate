# Idea: three honest agents, one $200 budget

**Status** Idea. Not an approved spec. Do not implement from this page. See
[what would make this a spec](#what-would-make-this-a-spec).

A public web page where a visitor gives a team of real AI agents one shared
spending limit, watches it hold when things go wrong, and then checks what
happened for themselves. Nobody in the main story has to misbehave.

## The scene

> I run support for an online shop. I'd like a few agents to handle small refunds.
> I trust each of them to be sensible. I don't trust three of them to keep one
> total straight, especially when a payment reply goes missing.

The visitor opens the page. Nothing to install, no account.

1. **Set the limit.** Their browser creates a key and signs one grant: refund these
   five orders, $200 in total, for the next 15 minutes. A coordinator passes a
   narrower grant to each of three agents, A, B and C.
2. **Watch them work.** Each agent answers its own customers. None of them knows
   what the others have spent.
3. **Lose a reply.** The visitor cuts the connection just after the payment provider
   accepts a refund. Nobody can tell yet whether it went through.
4. **Revoke access.** The next request fails, even though money is left.
5. **Check the record.** Their browser verifies the signed log and lines it up
   with the provider's list of refunds.

An illustrative run:

| Request | Result | Spent | On hold | Left |
|---|---|---|---|---|
| A refunds $80, order 101 | Done | $80 | $0 | $120 |
| B refunds $40, order 102, reply lost | Unknown | $80 | $40 | $80 |
| B asks again for $40, order 102 | Refused, the first refund is unresolved | $80 | $40 | $80 |
| C refunds $90, order 103 | Refused, the team has $80 left | $80 | $40 | $80 |
| Look up order 102 | Found, it did go through | $120 | $0 | $80 |
| A refunds $30, order 104 | Done | $150 | $0 | $50 |
| B refunds $20, order 105, after revoking | Refused, access revoked | $150 | $0 | $50 |

Every request here is reasonable on its own. If all of them had been paid, the
team would have spent $300.

### Then let the visitor attack it

The visitor takes the place of one agent and sends any refund request they like.
They can also write a customer email meant to trick an agent.

**The result must not depend on fooling the model.** A well-behaved model may ignore
the email. Taking the agent's place tests the limit whatever the model does.

### Refusing everything is not a pass

A guard that says no to every request looks safe and is useless. The page also
counts **valid refunds that were refused**, and the target is zero. A refund is
valid when its order is in the grant, access is live, the money is available and no
earlier refund for that order is unresolved. Every refusal shows its reason.

## Why this demo

Models may keep getting better at following rules. Three problems remain even when
they do:

- **Separate agents cannot see a shared total.** Each can be careful and the team
  can still overspend.
- **A lost reply leaves a real question.** Forgetting the refund or sending it again
  can both be wrong.
- **Good behaviour is not proof.** Someone else may need to check what happened.

Many sandboxes control where a program can connect. Some also filter by request
method and path, and add credentials the program never sees. Allowing refunds is a
yes or no question for them. A total across several agents needs something that
keeps count.

The same agents run beside it in the same sandbox, without Capgate. That side gets
the strictest rules the sandbox offers and faces the same lost reply. It may still
do well. Report what happens, and do not tune it to fail.

**The toughest objection: "I could write a small proxy with a counter."** For one
agent and one limit, that may be enough. This demo has to show what the proxy would
still lack: money held after a lost reply, narrower grants for helper agents,
revocation by the person who granted access, and a log that others can check. If a
developer finds the proxy good enough, that is a finding about Capgate. Write it
down.

## How it fits together

```text
visitor's browser             sandbox from another vendor
  root key                      coordinator and agents A, B, C
  signs grant and revocation    one key each
  verifies the log                |
        |                         | the only way to request a refund
        +--------> Capgate gateway <--------+
                     provider password
                          |
                     payment provider, test mode
```

- The sandbox can reach the gateway and the agents' model, and nothing else.
- The gateway holds the provider password. The agents never see it.
- The three agents share a limit because their grants come from the same parent.
  Three separate grants from the browser would give three separate limits.
- Each visitor gets a separate deployment that trusts only their key.
- Every payment uses the provider's test mode. No real money moves.

## What a visitor can conclude

| Claim | Holds because | Does not cover |
|---|---|---|
| The agents together could not spend past the limit. | The gateway checks every request and holds the provider password. | Someone who controls the gateway or that password. |
| Nobody could raise the limit under my key. | The key never leaves the browser. | A dishonest page. We serve the code that creates the key. |
| The log is genuine and in order. | The browser verifies it against the policy and keys fixed at the start. | Recent entries left off the end, unless a separately trusted checkpoint covers them. |
| The log matches the refunds. | It is compared with the provider's list. | A false list. The visitor sees it through our server. |

The page must show these limits next to the results. It must never say the agents
were "secure".

## What exists and what is missing

**Exists**
- Limits that hold money after a lost reply, and lookups that settle it later
  ([Spec 0016](../specs/0016_bounded_service_budgets.md),
  [Spec 0019](../specs/0019_schema_v2_composable_protocol.md)).
- Grants that can be narrowed for a helper agent, and revocation
  ([Spec 0001](../specs/0001_initial_spec.md)).
- A signed log that can be verified offline. Spec 0030 drafts a
  [browser verifier](../specs/0030_wasm_offline_verifier_and_portable_evidence_inspector.md).

**Missing**
1. **A connector to a real payment provider.** Only stand-in providers have been
   tried for this scene.
2. **A way for a remote sandbox to reach the gateway.** The gateway listens on a
   local Unix socket today, so a sandbox on another machine cannot connect.
3. **Signing in the browser.** A throwaway prototype compiled the existing Rust code
   to WebAssembly. It created keys, signed a file-reading grant and an action,
   decided, and rejected a tampered request. It ran in Node, not in a browser. It
   did not cover spending limits or signed revocations.
4. **Safe public hosting.** Separate deployments per visitor, cleanup, and caps on
   model, sandbox and provider use.

Keep signing apart from the verifier in Spec 0030. A verifier that cannot sign
anything is easier to trust.

### What the connector must get right

- Work out the amount from the refund request itself. Never accept a cost supplied
  by the agent.
- Attach the operation's key to the refund, so a later lookup can find it.
- Refuse a new refund for an order while an earlier one is unresolved. Capgate
  returns the original result when the same signed request is sent again. It treats
  a newly signed request as new, so a repeat could go through if money is left.
- Treat "not found" as **still unknown** while the first request could still
  complete. Releasing the money too early allows an overspend.
- Expect the provider to forget keys. Stripe may remove an API v1 key once it is
  [at least 24 hours old](https://docs.stripe.com/api/idempotent_requests), and then
  treats a repeat as a new request.

Use partial refunds in the demo. Stripe already
[refuses to refund more than is left on a charge](https://docs.stripe.com/api/refunds/create),
so repeating a full refund would fail without Capgate.

## Keep the core general

Refunds are only the example. Orders, dollars and payment providers belong in the
connector and on the page. They must not appear in grants, decisions, stored state
or the log format.

Test that with a second, unrelated connector, such as limiting how many servers an
agent can restart. If the core has to change to support it, the boundary is in the
wrong place ([Spec 0000 §5](../specs/0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once)).

## Smallest useful first step

Run the table above from a script that plays all three agents, on one machine,
against a real provider's test mode. No web page, no AI model and no remote sandbox.

It passes when the log and the provider's refund list agree, and no valid refund was
refused, after:

- the reply is lost after the provider accepts the refund;
- the connection fails before the provider receives it;
- the gateway is killed while a refund is in progress;
- all three agents race for the last $50;
- one agent sends a repeat refund for an unresolved order.

Then break each protection on purpose, one at a time: the shared limit, the hold and
the repeat check. Confirm the test notices every time. If this step fails,
the web page would only hide the problem.

After that, in order: browser signing, a remote sandbox, then the AI agents
and the public page.

## Open questions

1. **Who is it for?** A developer deciding whether to try Capgate, or a security
   lead deciding whether to buy it? The page can lead with only one.
2. **Which provider and which sandbox?** Check that their terms and test limits
   allow a public demo.
3. **Can a visitor check refunds without trusting us?** A test account that they
   can claim might work, but would add a sign-up.
4. **Is the connector open source?** The demo is easier to believe if visitors can
   read and run all of it.
5. **What does it cost per visitor, and who watches it?** Public AI agents
   will attract abuse.

## What would make this a spec

- The first step passes against a real provider.
- Three people who might use it have seen the scene, and at least two describe a
  limit they need in their own work.
- Open questions 1, 2 and 4 have answers.

If nobody recognizes the problem, drop the demo. The connector tests would still be
useful.
