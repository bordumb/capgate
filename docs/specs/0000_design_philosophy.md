# Spec 0000 — Design philosophy

**Status** Established. These principles guide every spec and design review.

**Evidence** The [native tool acceptance checks](0004_release_readiness.md#required-v01-gate-for-native-tools)
show how an ordinary file read became a test of the actual client boundary.

**Start with the work someone wants to do. Design backwards from the moment
they can do it safely.**

Capgate exists to make people comfortable delegating work they would
otherwise keep to themselves. Our measure of progress is a task someone
can now entrust to another person, an agent or a program, with confidence
about the limits of that authority.

The person doing the work should find the safe path natural. The person
granting access should understand what they are giving away and how to
withdraw it. The person investigating an incident should be able to check
our claims independently. We design for all three.

## 1. Write the last scene first

Before drawing an architecture diagram, write down what the user will
actually do. Use their words. Include the command they would reach for,
the result they expect and the moment something goes wrong.

> I want a second pair of eyes on the login code. I want to use my usual
> tools. I want the rest of the project to stay private. If I change my
> mind, I want to withdraw access while the review is still running.

Now work backwards. What must happen on the next read after revocation?
What if the file is already open? Who can revoke this session without
interrupting a colleague? How would either person know it worked?

Those questions give us requirements for file handles, identity, state
and evidence. They also expose product decisions early enough to change
them. If the only way to explain a feature is to teach the user how our
internals work, revisit the design.

## 2. Treat friction as a clue

In an early demo, a developer asked a coding agent to read two files.
The agent ran `cat`. Both reads failed because the files were absent from
its working directory. The agent had done exactly what a developer might do.
Our demo had answered none of the developer's questions about access.

We could teach the agent which tool to call. That left a deeper question.
**Why should a program need to know about Capgate to respect a grant?**

That question led to [the transparent filesystem proposal](0005_transparent_filesystem.md).
If ordinary file access can carry the same guarantees, the design becomes
useful to editors, build jobs and scripts as well as coding agents.

When users keep needing the same workaround, ask which assumption made
it necessary. Look for a design that removes the step for a whole class
of users while preserving the guarantee. Then try it with someone whose
work was actually blocked.

## 3. Make the smallest honest promise

When a deadline puts pressure on quality, **reduce scope and keep the
quality bar fixed**. If the smallest useful version cannot meet its
guarantees, move the release date. A release label, a warning in the
documentation or a passing test cannot make an unsafe default safe.

A read-only workspace can be a complete product for a code reviewer.
Writable workspaces introduce partial writes, atomic saves and recovery
after interruption. We can ship the review workflow first, say exactly
what it supports and refuse writes predictably. We owe the reviewer the
same care on day one that we owe a developer editing files later.

Apply that discipline to failures too. A user deciding whether to retry
needs to know whether an action was denied, failed before execution or
may already have happened. Preserve uncertainty when the evidence runs
out. Give the operator a way to reconcile it. Never silently weaken a
guarantee to keep a workflow moving.

## 4. Make every check earn our trust

Ask **“How could this check pass while the user still fails?”** The
[client acceptance tests](0004_release_readiness.md#required-v01-gate-for-native-tools)
illustrate why this matters.

| A reassuring result | What it missed | Stronger evidence |
|---|---|---|
| The protected read failed. | The file could be missing or the shell broken. | Establish that the file exists, read a control and check the precise denial. |
| A direct MCP call succeeded. | The interactive client's approval policy blocked the same call. | Exercise the client's actual approval path and verify the gateway result. |
| The verifier accepted the log. | An operation outside the gateway could leave no record. | Test isolation separately and state which events the log covers. |

In a test build, deliberately break the guarantee and confirm the check
catches it. If a user can reproduce a failure while every release check passes,
reproduce it at the boundary they used. Fix the cause and keep a test at
that boundary, even if a faster unit test covers the same bug.

The same standard applies to [formal methods](0002_rattle_migration.md#3-cutover-procedure).
State the property independently of the implementation. Explain what the
proof covers, which executable it applies to and what still depends on
the host. A difficult proof is a reason
to investigate the design. Weakening the claim requires an explicit review
of what users would lose.

## 5. Put complexity where it can be solved once

An organization should be able to change an employee's access without
editing every client integration. A developer should be able to choose a
different program without waiting for us to recognize its command name.

Express authority in terms of the resource, operation and delegated limits.
Keep policy decisions consistent across clients. Give each resource adapter
responsibility for the details that make its operations safe. A filesystem
write and a remote API update have different failure and recovery semantics.
Preserve those differences behind small, explicit interfaces.

Start from one concrete user scene (§1) to uncover real failure modes, then
strip the first example's provider, command and unit nouns out of the core
mechanism before freezing the contract. If a payment rail, Git forge or
cluster tool appears inside core grant fields, evaluator rules, state tables
or audit schemas, the boundary is in the wrong place. Keep core attenuation,
state linearization, cross-branch dependency and replay domain-blind; let thin
adapters translate typed calls, enforce domain preconditions and reconcile
target state. Separate mechanisms that change for different reasons—such as
secretless outbound disclosure and standing quantitative quotas—so adapters
can compose one without inheriting the other.

Measure the cost we move out of the user's way. A transparent read that
makes a repository search unusably slow still fails the original goal.
Measure the whole search, including authorization, I/O and evidence, before
choosing an optimization.

## 6. Come back to the user

End a design review with two checks:

1. **Return to the opening scene.** Give someone who didn't build the feature
   a clean environment and the original task. Let them choose their usual
   tools. Watch where they hesitate, ask for help, grant more access than
   intended or lose track of what happened.
2. **Try a second, unrelated domain.** Pair the finished mechanism with a
   different resource adapter or workflow. If supporting that second case
   requires renaming core types, adding provider branches to the evaluator or
   state store, or carrying unused domain fields in grants and evidence,
   refactor the boundary before shipping.

Write down what surprised us. Feed it back into the product, the spec and
the tests. The best outcome is that the user can do something they once
considered too risky, and can explain why they trust it now.
