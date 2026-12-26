# ADR-0007 — Agents run in a strict sandbox, set up by the machine's owner

**Status:** Proposed (2026-12-26)
**Related:** ADR-0005 (consent-gated dispatch), ADR-0006 (`saorsa-sandbox`)

## Context

The shell runner starts whatever command a `WORKFLOW.md` names. That suits a
command the operator wrote. It does not suit a coding agent: the agent runs code
of its own choosing, needs a sign-in to reach its model, and may leave processes
behind. The workflow file itself may come from somebody else.

## Decision

1. **A second runner, `runner.kind: agent`.** It never falls back to the shell
   runner.
2. **The owner defines agents, the workflow names one.** Programs, folders,
   hosts, models and sign-ins come from `agents.yaml` in the data folder, merged
   over recipes that ship as data. A workflow can only tighten limits.
3. **Deny by default.** `saorsa_sandbox::StrictPolicy` starts from nothing. Where
   it is not available, agents do not start.
4. **The agent never holds the sign-in.** A gateway outside the sandbox adds it
   to listed requests. Every model goes through the gateway, local ones too.
5. **Stop is checked, not assumed.** The runner reports whether everything the
   agent started is gone, and says when it cannot tell.
6. **Checks get the same limits.** `Runner::run_check` lets a runner run
   validation commands and `git diff` itself. The agent runner does so in the
   sandbox. Hooks run outside it, so they need the owner's consent.
7. **Two protocols.** The Agent Client Protocol for agents that speak it, and
   one command per turn for the rest.
8. **Limits are per job, not per session.** Time, model calls and tokens are
   counted outside the sandbox, over all attempts, and written down before they
   are used. At a limit the job waits for its owner; it is not tried again.
9. **Only plain files come back.** No git object that an agent made leaves its
   copy. The daemon saves the changed files, and builds the branch itself with
   git in the owner's project: from the commit the job started from, without
   hooks or filters, and only after the owner has seen exactly that.

## Consequences

- Adding an agent that speaks either protocol takes configuration, not code.
- Only macOS is supported until the Linux and Windows backends can give the same
  guarantees.
- `TurnStatus` gains `LimitReached`. The issue is blocked as `awaiting_approval`,
  the one reason that task lists can reopen and older members can read.
- `RunnerEventKind` gains `Activity` and `Stopped`. Proof folders gain
  `activity.jsonl` when a runner reports them.
- Seatbelt is run through `sandbox-exec`, which Apple has deprecated. ADR-0006
  covers that risk.
- The daemon starts itself again to take secrets out of its starting
  environment, which other programs of the same user can read.
- An attempt whose stop is not confirmed has failed, whatever the agent said.
- A lent model over x0x will be one more kind of gateway upstream.
