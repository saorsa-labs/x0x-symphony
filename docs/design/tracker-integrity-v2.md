# Tracker Integrity v2 — Fold Specification (design r2)

Status: WP-0 + WP-A + WP-B + WP-B2 implemented
(`crates/x0x-symphony-tracker-x0x-crdt/src/v2/`).
Tracks x0x-symphony issue #10. Incorporates the Codex design review of r1
(verdict: UNSOUND as specified; findings C1–C8, all resolved below).
Companion x0x work: WP-X `AccessPolicy::AppendOnly` (x0x v0.33.0, branch
`feat/kv-append-only-policy`).

This document is the **normative spec** for the pure fold implemented by
`v2::fold::fold_v2`. The implementation must not deviate from it; deviations
are bugs in one or the other and must be reconciled loudly.

## 1. Model

A v2 task list is a set of **per-author, append-only event stores**:

- Topic: `symphony2-ev-<list-uuid>-<author-agent-id>` — one store per author
  (C4: unique topic per store keeps x0xd's topic-keyed REST surface as-is).
- Store policy: x0x `AccessPolicy::AppendOnly` (C1) — existing keys are
  immutable in local ops **and** `merge_delta`; the keyset is add-only.
  - REST: created with `POST /stores {"policy": "append_only"}`; PUT to an
    existing key → 409; DELETE → 409.
  - Interim gate: until x0x ≥ 0.33.0 is the deployed baseline, the
    `v2_store_policy = "signed"` config falls back to mutable `signed`
    stores (`StorePolicyMode::SignedFallback`, loud TODO in
    `v2/store.rs`). In that mode the C1 deletion residual is NOT closed.
    The default mode requires `append_only` and **fails loudly**
    (`V2StoreError::PolicyNotHonored`) when the daemon does not honor it.
    Because older daemons silently drop unknown JSON fields — and because a
    store may pre-exist from an earlier run or an older daemon as mutable
    `signed` — the effective policy is re-verified from `GET /stores` on
    **every** `ensure_own_store()` open, creation and reuse alike; a missing
    policy field, a missing listing, or any value other than `append_only`
    is refused. Silence is not acceptance.
- Readers join peer stores via `POST /stores/<topic>/join
  {"expected_owner": <author-id>}` and read keys. Store ids are never
  computed client-side; topics are the addressing.
- List reference: `symphony2:<list-uuid>:<creator-agent-id>`
  (`V2ListRef`). The `symphony2:` prefix is a disjoint namespace: old
  daemons do not recognize it, and v1 lists never resolve into it.

Records inside an author's store:

| Key | Content | Signed context |
|---|---|---|
| `card-self` | raw ML-DSA-65 public key bytes (first key written) | — (self-certifying by hash) |
| `genesis` (creator only) | `GenesisManifestV2` envelope | `x0x-symphony-genesis-v2` |
| `roster-<epoch:010>-<hash>` (creator only) | `RosterEventV2` envelope | `x0x-symphony-roster-v2` |
| `ev-<issue-id>-<event-hash>` | `TransitionEventV2` envelope | `x0x-symphony-transition-v2` |

WP-B adds two more per-key, per-author record types, both participating in
the SAME per-author hash chain (shared `author_seq` numbering with
transitions, so approval/consume history is equivocation-evident too):

| Key | Content | Signed context |
|---|---|---|
| `ap-<issue-id>-<event-hash>` | `ApprovalEventV2` (kind `dispatch_approval`) | `x0x-symphony-approval-v2` |
| `cs-<issue-id>-<event-hash>` | `ConsumeEventV2` (kind `consume`) | `x0x-symphony-consume-v2` |

WP-B2 adds one more chained record type (same per-author hash chain and
`author_seq` numbering):

| Key | Content | Signed context |
|---|---|---|
| `ho-<issue-id>-<event-hash>` | `HandoffEventV2` (kind `handoff`) | `x0x-symphony-handoff-v2` |

`HandoffEventV2` carries the v1 handoff payload's semantic fields (`summary`,
`files_changed`, `validation` command/status/exit-code triples, `follow_up`,
`proofs_dir`) plus the full C8 binding set (schema, list, genesis, epoch,
issue) and the claim fence it was produced under (`claim_nonce`,
`claimed_event_hash`). A handoff never changes issue status — the `complete`
transition does; the handoff is the work artifact attached to it.

`ApprovalEventV2` binds (C8): schema, list, genesis, epoch, issue,
`open_event_hash` (the issue's exact content — v2 analogue of v1's
`content_hash`), verdict (approve/deny), entropy, `approved_at` (gate TTL
input ONLY). `ConsumeEventV2` additionally binds the consumed approval's
event hash + payload hash + approver, and the consumer's winning
`claim_nonce` + claim event hash. The requeue-justification approval of WP-A
(kind `"approval"`) shares the `x0x-symphony-approval-v2` context; the
signed `kind` field discriminates, and every consumer checks it.

Heartbeats are v1-style **mutable** liveness keys (`hb-<issue-id>`) and are
**never fold inputs**. Because the event store is append-only they cannot
live there; they live in a mutable companion store
`symphony2-hb-<list-uuid>-<author-agent-id>` (policy `signed`). This is the
one deliberate refinement over the r2 sketch ("hb-<issue> in own store"),
forced by C1's append-only resolution; semantics are unchanged
(non-authoritative, never affect folded state).

Numbers are claimed before they are used. Each author has a second
`append_only` store, `symphony2-sl-<list-uuid>-<author-agent-id>`, with one key
per number: `slot-<genesis-hash>-<author_seq:020>`. Its value is the whole
signed envelope of the record that has the number. Peers do not join it, and it
is **never a fold input**.

- An append writes the slot, and after that is acknowledged the record. A PUT
  whose writer has died or given up can still arrive later. A late slot PUT is
  refused by the slot that is there, and a late record PUT carries the bytes
  that its slot holds. So no `author_seq` is given to two records.
- An append that finds its slot taken writes the record that the slot holds, if
  it is missing, and fails with `SeqTaken`: read again. This is so even for the
  same content, because two processes may be about to act on one consume.
- Once `ensure_surfaces` has opened the author's stores, every view of the
  tracker, for a read or an append, first looks at the slot of the author's next
  number. If it is taken, that append was cut short: its record is written and
  the list is folded again. So after a restart, a claim that was cut short is
  seen before old claims are given back. While x0xd is not ready for this, the
  view fails. A consume that is finished in this way spends the approval without
  executing, as after any crash between the two. The record keeps its lamport: while x0xd or the process is away, a
  peer's claim can win and later lose against it, as after a partition.
- An append whose slot is written but not its record fails with `Unfinished`,
  which counts as "x0xd is away": it may take effect. `SeqTaken` allows a new try
  too, except for a claim, which was then not made and must not be given back.
  The appends of one tracker take turns, which only saves tries that would lose.
- An append is refused with `NotAdmitted` while a valid record of the author is
  in the store but not in the chain (`FoldOutput::held_back`). This includes a
  record whose roster epoch has not arrived here yet. An append is also refused
  when the author is not on the current roster.
- Bytes in a slot that are no record stop the chain with an error. x0xd never
  stores half a value.

This holds for all processes that use one x0xd. It does not hold for one agent
key on two daemons, or while a version without slots still writes for the same
author: stop that one before starting this one. In the interim `signed` mode a
PUT overwrites, so there a late slot PUT can still give a number out twice.

### 1.1 Envelope and hashing

Every signed record is stored as an `EventEnvelope` JSON document carrying
the **exact signed payload bytes** (`payload_b64`), the detached ML-DSA-65
signature, the signing public key, and the claimed signer id. Readers parse
payloads from those exact bytes, so there is no canonical-serialization
ambiguity. Definitions:

- `event_hash = SHA-256(payload bytes)`, lowercase hex. The same value is
  embedded in the record's key (`ev-<issue>-<hash>`): records are
  content-addressed, and a key/content mismatch is inadmissible.
- Signatures cover x0x's external DST
  `[0xF0] || "x0x.external-agent-sign.v1" || len(context):u32BE || context || payload`
  — byte-identical to `/agent/sign` (x0x issue #133). Signing goes through
  the daemon; verification is **local and pure**
  (`v2::identity::verify_external_signature`, saorsa-pqc), which is what
  lets the fold be a pure function.
- `derive_agent_id(pk) = SHA-256("AUTONOMI_PEER_ID_V2:" || pk)`, hex —
  identical to ant-quic's peer-id derivation. Agent ids ARE key hashes;
  author resolution is therefore self-certifying (C5): no TOFU.

### 1.2 Signed-payload bindings (C8)

Every `TransitionEventV2` payload binds: `schema (=2)`, `list_uuid`,
`genesis_manifest_hash`, `roster_epoch`, `issue_id`, the kind and its claim
bindings (`claim_nonce`, plus `claimed_event_hash` for post-claim
transitions), `actor`, `lamport`, `author_seq`, `prev_own_event_hash`.
An event is admissible only in the exact list+genesis+epoch it names; a
byte-identical replay anywhere else fails admission.

**Open-event content bindings (WP-B2).** `Open` additionally carries
`title_sha256` and `spec_sha256` — the same title/description digests v1's
issue-creation provenance signed — verified at admission
(`title_sha256 == SHA-256(title)`, `spec_sha256 == SHA-256(spec)`, lowercase
hex). They are redundant with the signed payload itself; they exist so v1
provenance records and v2 open events stay cross-checkable digest-for-digest
without re-serializing either side's payload.

## 2. The fold

```
fold_v2 : FoldInput -> Result<FoldOutput, ListRefusal>
```

`FoldInput = { list_uuid, creator, streams: [AuthorStream] }` where
`AuthorStream = { owner, card_self?, records: [(key, value bytes)] }` is the
verbatim content of one author's store as anchored by the local x0xd.

**Purity contract**: no I/O, no clocks, no trust lookups, no randomness.
Trust (`required_trust` vs local contacts) and approval TTL are dispatch-time
local policy ONLY (C2/C3): they may refuse to dispatch or display, they never
change folded state. Two independent folds of the same event set agree; input
order (streams and records) is canonicalized away. Canonicalization includes
`card-self` conflicts: when duplicate streams claim one owner with MORE THAN
ONE distinct self-card (explicit field or `card-self` record), that owner is
rejected outright with per-record rejections — any pick-one rule would make
fold output depend on arrival order. A conflicted CREATOR refuses the whole
list.

### 2.1 Genesis resolution — the refusal gate (downgrade defense, Q5)

1. The creator's stream must be present, its `card-self` must derive to the
   creator id, and `genesis` must exist.
2. The genesis envelope must verify under `x0x-symphony-genesis-v2`, be
   signed with the creator's card-self key by the creator id, and its payload
   must name `schema=2`, `kind="genesis"`, the addressed `list_uuid`, the
   addressed `creator`, and a non-empty roster.
3. **Any failure ⇒ the entire list is refused** (`ListRefusal`). No partial
   state, no v1 fallback, ever. A v2-prefixed list reference that fails to
   parse is likewise refused upstream.

`genesis_manifest_hash = SHA-256(genesis payload bytes)` anchors everything.

### 2.2 Roster chain

- Epoch 0 = the genesis roster.
- `RosterEventV2` records (creator's store only; creator-signed only in
  v0.2.0) each bind `list_uuid`, `genesis_manifest_hash`, `roster_epoch ≥ 1`,
  `prev_roster_hash`, the complete new roster, `actor = creator`.
- The chain is walked from epoch 1: exactly one verified event whose
  `prev_roster_hash` equals the previous accepted hash (genesis hash for
  epoch 1) extends the chain. Zero candidates end the chain; two or more
  distinct linked candidates are a **creator roster fork**: fork evidence is
  surfaced and the chain ends *before* the forked epoch (self-harm only).
- Events naming an epoch beyond the verified chain are inadmissible
  ("unknown roster epoch").

Membership rule: an event is admissible only if its `actor` is in the roster
**at the event's named epoch**. (Residual, documented: a member removed at
epoch N+1 can still author events naming epoch ≤ N — retroactive fencing of
departed members is a dispatch-time trust decision, not a fold decision.
WP-B's consume fencing narrows the practical impact.)

### 2.3 Phase 1 — admission (per event)

An `ev-*` record is admissible iff ALL of:

1. **Envelope**: schema 2, algorithm `x0x.agent-sign.v2.ml-dsa-65`, context
   `x0x-symphony-transition-v2`, valid base64, non-empty payload, ML-DSA-65
   signature verifies over the external DST.
2. **Four-way author binding (C5)**:
   `derive_agent_id(envelope.public_key) == envelope.signer_agent_id ==
   stream.owner == payload.actor`, and `envelope.public_key ==` the stream's
   verified `card-self` key.
3. **C8 bindings**: payload `schema == 2`, `list_uuid` and
   `genesis_manifest_hash` match this list's.
4. **Content address**: record key == `ev-<payload.issue_id>-<event_hash>`.
5. **Roster**: `actor` ∈ roster at `roster_epoch` (§2.2).
6. **Requeue justification (C6)**, when kind = `requeue`:
   - the embedded approval envelope verifies under
     `x0x-symphony-approval-v2` with its own self-certifying signer binding;
   - `SHA-256(approval payload) == justification.approval_event_hash ==
     justification.approval_payload_sha256` (in v2 the event hash IS the
     payload hash; both fields are kept for WP-B evolution);
   - approval payload binds `schema=2`, `kind="approval"`, this
     `list_uuid` + `genesis_manifest_hash`, the requeue's `issue_id`,
     `block_event_hash == justification.block_event_hash`,
     `claim_nonce == justification.claim_nonce`,
     `approver == justification.approver == approval signer`;
   - the approver is a roster member at the requeue's named epoch.
7. **Per-author hash chain (C7)**: for each author, `author_seq` must run
   strictly 1, 2, 3, … and `prev_own_event_hash` must equal the previous
   event's hash (the genesis manifest hash anchors seq 1). Admission is
   **prefix-only**: the first gap, link break, or fork makes that author's
   remaining events inadmissible. A fork (two signature-valid events with the
   same seq) additionally surfaces `ForkEvidence {author, seq, hashes}` —
   two signed events with one seq are self-authenticating proof of
   equivocation. An honest author cannot fork by a late write (§1, slots).
8. **Lamport cap (C7)**: evaluated to a **fixpoint** over the surviving
   candidate set so that only events admitted in the FINAL set contribute to
   the horizon — a rejected or truncated event contributes nothing. Each
   pass walks the surviving candidates in ascending
   `(lamport, author, event_hash)` order with `running_max` starting at 0:
   an event with `lamport > running_max + 64` is marked rejected (and marks
   its author's chain truncated from that `author_seq` — prefix-only
   admission); admitted events raise `running_max`. Marked events are then
   removed and the pass repeats on the smaller set until a pass removes
   nothing; the final pass is therefore a clean walk in which every
   survivor is admitted against a horizon built only from survivors. Each
   pass is a pure function of the surviving set and the set only shrinks,
   so the fixpoint is reached in ≤ n passes and is independent of input
   order. Withheld-event semantics are unchanged from r2: a withheld event
   can re-order a winner only within the documented partition window;
   chains make silent rewriting of one's own history detectable.

Every rejection is surfaced in `FoldOutput.rejections` (phase, author, key,
reason) — hostile input is visible, never silently dropped. Rejections and
fork evidence are canonically sorted so diagnostics are order-independent
too.

### 2.4 Phase 2 — state machine and approval ledger

Admitted events are applied in ascending `(lamport, author, event_hash)`
order — a total order, so concurrent claims resolve identically everywhere.

Per issue:

| Kind | Precondition | Effect |
|---|---|---|
| `open` | issue does not exist | create, status **Open** |
| `claim` | status Open | **Claimed**{actor, nonce, claim event hash} |
| `release` | fence(actor, nonce, claim hash) | **Open** |
| `block` | fence(actor, nonce, claim hash) | **Blocked**{…, block hash, reason} |
| `complete` | fence(actor, nonce, claim hash) | **Done** (terminal) |
| `requeue` | status Blocked **with reason `awaiting_approval`**, justification names the *current* block hash and parked nonce | **Open** |

`fence(actor, nonce, hash)`: status is Claimed AND `actor == claimant` AND
`nonce == claim_nonce` AND `hash == claim_event_hash`. A losing claimant's
release/block/complete is therefore ineffective — it cannot touch the
winner's claim.

**No block reason other than `awaiting_approval` is ever requeue-able, by
any author** (C6). Admin repair of a stuck issue = a new issue, not
mutation.

Ineffective events are recorded as phase-2 rejections and change nothing.
`FoldOutput` exposes per-issue `applied` event-hash logs, `max_admitted_lamport`
(callers stamp their next event with `max+1`), per-author chain tips,
rejections, and fork evidence.

**Approval ledger (WP-B).** Admitted approvals are collected in a
PRE-PASS over the full admitted set — they are an order-independent set, so
a consume is never misdiagnosed merely because its approval carries a later
fold position (e.g. an approver's lamport running ahead). The ordered walk
then maintains:

- `approvals`: admitted `ApprovalEventV2`s (the pre-collected set).
- `effective_consumes`: at most ONE effective consume per approval, ever.
  A consume is effective at its fold position iff (1) its approval is
  admitted, names the same issue and approver, carries an `approve` verdict
  and binds the issue's current `Open` content; (2) the consumer holds the
  fold-winning claim (actor + `claim_nonce` + claim event hash all fence —
  a non-winner's consume is never effective); and (3) no earlier
  fold-ordered consume already took the approval.
- `losing_consumes`: every non-effective consume attempt, surfaced with its
  reason (duplicate, unfenced, unknown approval) — losers are diagnostics,
  never silent.

`FoldOutput::unconsumed_approvals(issue)` = admitted approve-verdict
approvals for the issue's current content, minus effective consumes, minus
everything when an admitted denial covers that content (denials terminal,
v1 parity). TTL is NOT applied there (C3).

**Handoff ledger (WP-B2).** `ho-*` records pass the same phase-1 admission
as every chained record (envelope under `x0x-symphony-handoff-v2`, four-way
author binding, C8 bindings, content-addressed key, roster-at-epoch, chain,
lamport cap). In the ordered phase-2 walk a handoff is **recorded** for its
issue iff it is fenced by the fold-winning claim at its fold position
(`actor == claimant`, `claim_nonce` and `claimed_event_hash` both match) —
identical fencing to release/block/complete. A non-fencing handoff is a
phase-2 rejection and attaches to nothing. Recorded handoffs accumulate in
`FoldOutput.handoffs[issue_id]` in fold order; they never change issue
status.

### 2.5 The dispatch gate (WP-B, `v2::gate`)

Consume-then-execute, failing toward zero executions:

1. Fold; require the local agent to hold the fold-winning claim.
2. An admitted denial for the current content ⇒ `Denied`.
3. Candidates = `unconsumed_approvals`, filtered by the gate-time TTL
   (`approved_at + ttl >= now`, caller-supplied clock — C3). None ⇒
   `PendingApproval`.
4. Durably append a `ConsumeEventV2` (chained, lamport `max+1`) — BEFORE any
   execution.
5. Settle re-read (config `settle`, default 2s — an optimization narrowing
   the live-partition window, NOT a safety bound), then re-fold: our consume
   must be THE effective consume for the approval; a competing winner ⇒
   `AbortCompetingConsume` (no execution), ineffective ⇒ `AbortIneffective`.
6. Crash anywhere after step 4 spends the approval with zero executions;
   recovery = re-approval. Trust (`required_trust`) is deliberately NOT
   checked in the gate — it stays the caller's dispatch-time policy (C2),
   exactly as in the v1 orchestrator flow (checked before the gate).

## 2.6 The v2 Tracker surface (WP-B2)

`v2::tracker::V2Tracker` maps the `x0x_symphony_core::Tracker` trait — the
exact surface the orchestrator consumes — onto the v2 model. Two invariants
govern every method: **every mutation is a signed chained event appended to
the local author's own append-only store** (no new mutable KV keys; the sole
mutable companion remains the existing `symphony2-hb-*` heartbeat store),
and **every read is fold output** (no blob reads, no cached state).

Routing: `X0xCrdtTracker` detects a `symphony2:` `list_id` at build time and
delegates every trait method to an internal `V2Tracker` engine; v1 lists are
untouched. This replaces the interim bin-boundary refusal. A v2 list
requires a configured signing client (`signing.policy = "required"`) —
building a v2 tracker without one fails loudly. Worker cards remain v1
gossip records (out of WP-B2 scope, unchanged).

| Trait method | v2 mapping |
|---|---|
| `create_issue(draft)` | `Open` transition (title/spec + `title_sha256`/`spec_sha256`), issue id = fresh uuid. Also creates the display TaskList item (§2.7). |
| `list_issues` / `fetch_by_ids` / `fetch_candidates` / `fetch_claimed` | fold → `Issue` projection (below). Candidate filtering/sorting matches v1 (active states, terminal blockers — v2 issues have no blockers — priority then id). |
| `claim(id, agent)` | requires `agent` == the local author; fold → require `Open` → append `Claim` (nonce from `derive_claim_nonce`) → confirming re-fold: if the fold winner is not our claim, the claim FAILED (deterministic loser, surfaced as an error). The post-confirmation initial heartbeat write is BEST-EFFORT: heartbeats are non-authoritative, so its failure logs a warning and never un-wins the durable claim. |
| `heartbeat(claim)` | fold-fence check (we hold the winning claim), then `hb-<issue>` write in the mutable heartbeat companion store. Never a fold input. |
| `release(claim, reason)` | fold-fence → append `Release`. The v1 release `reason` is local diagnostics only (logged), NOT a fold input — except that the orchestrator's `block()` carries it (next row). |
| `block(claim, reason)` | fold-fence → append `Block` with `reason = AwaitingApproval` when the v1 code is `awaiting_approval`, else `Other{detail}` (never requeue-able, C6). |
| `handoff(claim, handoff)` | fold-fence → append `HandoffEventV2` (chained) then `Complete` (chained, next seq). Crash between the two leaves a fenced handoff on a still-claimed issue; re-delivery first finishes a `Complete` whose number is claimed, and else appends a fresh pair (handoffs are append-only artifacts, `Complete` is idempotent-by-fence). |
| `requeue_blocked(id, reason)` | fold → require `Blocked{AwaitingApproval}` → the LOCAL agent signs an `ApprovalPayloadV2` (kind `"approval"`) binding the current block hash + parked nonce, embeds it as the C6 justification, appends `Requeue`. Any other block reason is refused (v1 parity, and the fold would reject it anyway). |
| `load_approval_state(id)` | fold ledger read: admitted approvals for the issue → v1 `ApprovalEvent`s, effective consumes → v1 `ApprovalConsumed`s, via the v1-interop carrier (below). |
| `store_approval(event)` | requires `event.approver_agent_id` == the local author (v2 records are author-signed; a foreign approver's record cannot be minted into our store — that is the point). Appends an `ApprovalEventV2` binding the issue's current `open_event_hash`, carrying the verbatim v1 event in the carrier field. |
| `store_consumed(event)` | consume-then-confirm through the SAME path as the WP-B gate: fold → require the local fold-winning claim → pick the first unconsumed approval in fold order → append `ConsumeEventV2` (carrying the verbatim v1 record) → re-fold → if our consume is not THE effective consume, return an ERROR (fail closed: the orchestrator does not dispatch). |

**Issue projection.** `IssueStateV2` → `Issue`: `id`/`identifier` =
issue id, `title`, `description` = spec, states `Open→todo`,
`Claimed→in_progress`, `Blocked→blocked`, `Done→review` when a recorded
handoff exists else `done` (v1 parity: a completed issue with a handoff
reads as `review`). An active claim projects to a v1 `Claim`
(`by` = claimant, `shard_role = manual_m1`, times from the claimant's
heartbeat companion key when readable, else the Unix epoch — heartbeat
times are non-authoritative liveness hints). `signature_provenance` is
`Verified{opened_by}`: the fold admitted the `Open` event only after full
ML-DSA verification, so provenance is real, not asserted. The latest
recorded handoff projects to `Issue.handoff`. Timestamps on the projection
(`created_at`/`updated_at`) are derived from heartbeat data when present
and are display metadata only — folded state never depends on them.

**v1-interop carrier.** `ApprovalEventV2` and `ConsumeEventV2` carry an
optional opaque field `v1_record_json` (empty = absent; excluded from
serialization when empty). The fold ignores it entirely — it is NOT a fold
input; it rides inside the signed v2 payload so it is integrity-covered by
the author's signature. `load_approval_state` round-trips it so the
orchestrator's existing v1 signature verification (approval events signed
under the v1 context, consumption records with mandatory envelopes) keeps
working unmodified over v2 storage. A v2 record without a carrier (e.g. a
consume minted by the WP-B gate directly) projects to nothing on the v1
surface; the v2 fold, not the v1 projection, is the authority on whether an
approval is spent — `store_consumed`'s consume-then-confirm makes the v1
flow inherit that authority.

**Reads (join fixpoint + daemon anchors + budgets).** Every fold joins
roster members' stores to a FIXPOINT: after each fold the current-epoch
roster is diffed against the joined set, new members (including those
admitted by roster UPDATES) are joined, and the list is re-read and
re-folded until no new member appears. The fixpoint loop is bounded, and
exhausting the bound is FAIL-CLOSED: the partial view is refused, never
served. Every EVENT store the manager touches — own, joined, and read
paths alike — is verified against the DAEMON-REPORTED anchor: reported
owner must equal the expected author and, in append-only mode, the
reported policy must be `append_only`. Error classification: a member
store with NO listing at all is ABSENT — normal replication lag, skipped
with a per-member notice and retried next fold; a listing that is PRESENT
but reports a wrong owner or policy is an integrity violation and FAILS
the whole read. Heartbeat companion stores are EXCLUDED from the anchor
guarantee (mutable, non-authoritative, never fold inputs; reads are
best-effort). The four-way binding is anchored in what the daemon
reports, never in caller inputs. Resource budgets (`FoldLimits`:
max roster members, max records per stream, max record bytes — default
256 / 4096 / 256 KiB, overridable via `V2StoreManager::with_limits` /
`X0xCrdtTrackerBuilder::v2_fold_limits`) are enforced on both the read
path and the pure fold, on the RAW input before any merge/dedup work;
every violation is `BudgetExceeded` refusal (fail-closed, never partial
processing). The roster-member budget applies to the CUMULATIVE union of
members across all accepted epochs — identically in the read path and the
fold — because that union is what bounds reader resource use; each
individual genesis/update roster is additionally capped as a payload
validity rule. Fork evidence is logged
at error level on every fold and attached as `ForkEvidence` verification
notices to issues whose opener or current claimant equivocated.

**Bootstrap (`ensure_surfaces`).** Bind the local author store (WP-X policy
gate applies). When the local agent IS the list creator and no genesis
exists, publish a genesis with roster `[self]` (multi-member rosters are
published via `V2StoreManager::publish_genesis`/`publish_roster_update` by
the operator/harness; a config surface for initial rosters is deliberately
deferred). Join every roster peer's event store. Ensure the display
TaskList (§2.7).

## 2.7 TaskItem display projection (WP-B2, non-authoritative)

Each v2 list keeps a v1-style x0xd TaskList (topic
`symphony2-display-<list-uuid>`) purely as a human-visible mirror:

- `create_issue` adds a task item (best effort, after the `Open` event is
  durably appended — the event store is the source of truth).
- Only the **fold-winning claimant** reconciles the checkbox: `claim` →
  x0xd `claim` action; `handoff` → `complete` action, each attempted only
  after the corresponding chained event is durable and confirmed.
- Display writes that fail are logged and NEVER fail the tracker
  operation; a disagreement between the TaskList and the fold **always
  resolves toward fold state** — no reader may treat the TaskList as
  authoritative for v2 lists.

## 3. What is deliberately NOT in the fold

- **Trust** (C2): canonical membership is the signed roster; local trust may
  refuse dispatch/display only.
- **TTL** (C3): approval expiry is checked at the dispatch gate against the
  local clock; folded state never depends on clocks.
- **Compaction**: none in v0.2.0; future compaction must Merkle-commit
  history.
- **Shard-primary consume** (Q6): recorded as a future liveness knob; not in
  v0.2.0.

## 4. Residual windows (honest accounting, unchanged from r2)

- Live-partition double-execution: narrowed, deterministic and detectable
  after heal; runners must stay idempotent (fully addressed only by WP-B
  fencing + the documented partition window).
- Withheld events: an author can withhold its own suffix; chains make later
  publication detectable, and lamport capping bounds future-dating.
- Epoch-pinned membership: removed members can author into old epochs until
  dispatch-time policy or WP-B fencing intervenes (§2.2).
- `SignedFallback` mode: mutable stores — C1 deletion residual open. Interim
  only; see the WP-X gate in `v2/store.rs`.

## 5. Test map

`crates/x0x-symphony-tracker-x0x-crdt/tests/v2_fold.rs` exercises every rule
above with real ML-DSA-65-signed events: per-binding admission rejections
(wrong signer key, wrong store, actor mismatch, missing/mismatched
card-self, non-roster author, unknown epoch), chain gap/fork (+evidence),
lamport boundary (+64 accepted, beyond rejected), cross-list and
cross-genesis byte-identical replay, wrong-key content addressing, C6
requeue violations one element at a time, deterministic concurrent-claim
winners under both orders, stale-claimant fencing, full happy path, release/
reclaim, 10-seed shuffle determinism, and genesis refusals. Identity vectors
in `src/v2/identity.rs` are computed independently of the implementation;
`tests/v2_live_x0xd.rs` cross-checks a live `/agent/sign` response against
the local verifier when `X0XD_URL` is set.

WP-B: `tests/v2_fold.rs` adds approval/consume fold coverage (approval
admission bindings each violated; TTL explicitly NOT a fold input; denial
masking; non-winner consume losing + winner effective; duplicate consumes →
deterministic first-in-fold-order winner with the loser flagged, shuffled
order agreeing; consume of an unknown approval losing).
WP-B2: `tests/v2_tracker.rs` drives the REAL `Tracker` trait over an
in-memory double implementing both API surfaces — v2 happy path
(open→claim→handoff→complete), block/requeue C6 gating, deterministic
claim-race loser errors, the v1 approval-bridge round-trip, and
consume-then-confirm failing closed under a staged divergent-claim heal —
plus parity scenarios written once against `&dyn Tracker` and executed on
BOTH the v1 and v2 trackers.

WP-C: `tests/v2_two_daemon_race.rs` is the LIVE harness — GENUINE
two-daemon runs: two isolated loopback x0xd daemons (`X0XD_TEST_BINARY`
or PATH, MUTUAL config `bootstrap_peers`, rolling start, per-daemon
`identity_dir`, `--no-hard-coded-bootstrap`, `[update] enabled=false`,
ephemeral ports) with real cross-daemon KV replication
(subscribe-before-write discipline: stores are created and cross-joined
BEFORE the first key is written). Scenarios: (ii) the v1-lethal
approve/consume interleave, genuinely concurrent across daemons, loses
nothing — both independent replica folds agree, exactly-once effective
consume, duplicate surfaced in `losing_consumes` on both; (iii) hostile
un-park (fence-violating release, C6-violating requeue) rejected on both
replicas while the issue stays blocked; (iv) a REAL partition (daemon
SIGKILL window) with a guaranteed divergent claim heals to one
deterministic winner on both replicas, and author equivocation surfaces
`ForkEvidence` everywhere; (v) SIGKILL-after-consume, restart on the same
data dir: the approval stays spent (x0x ≥ 0.33.0 KV persistence), replay
folds as a loser on both replicas, re-approval recovers exactly once per
approval. Single-daemon SMOKE scenarios: (i) the v1 RMW blob loses
records under the concurrent interleave (the documented defect) and
(vi) genesis-less v2 lists refused with no v1 fallback plus the
`append_only` policy gate refusing loudly (arm chosen by probed daemon
capability). `X0X_V2_APPEND_ONLY=1` switches the harness from the interim
`SignedFallback` mode to the full `AppendOnly` matrix (adds the WP-X REST
contract assertions: reported policy + PUT-to-existing refusal); run via
`just test-v2-race` (serial — daemon restarts are timing-sensitive under
parallel pairs).

`tests/v2_gate.rs` drives `V2ApprovalGate` over an in-memory daemon double
that honors the append-only contract and can release "concurrently
arriving" peer records after the local consume write: happy path exactly
once (second evaluation pends, one durable `cs-` record), partition-heal
competing consume → `AbortCompetingConsume` with zero local executions,
crash-after-consume → zero executions until re-approval then exactly once
per approval, expired-at-gate approval still folding, denial blocking, and
non-claim-winner refusal. For each chained record type and each of the two
writes of an append, it also covers a crash whose PUT arrives, never arrives,
or arrives after the restarted process has appended.
