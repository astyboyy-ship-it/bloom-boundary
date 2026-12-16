# Authority: leases, witnesses and the clearing decision

The black-box chain (an intent from Bloom Scout, a boundary locked to it, a Bloom Gate attestation of the final
tree) records, under signatures, what happened inside. This layer adds three things on top, without changing any
artifact of the chain:

- **Leases.** Authority handed down from a lock, only ever narrower.
- **Witnesses.** What the outside world observed (a payment, a tool call, an independent check), each signed by
  its issuer's key, pinned for its kind, in an append-only ledger.
- **The clearing decision.** Whether to pay: the chain, the lease and the witnesses, checked together by one
  deterministic rule. The output is a JSON decision for machines and a short memo for people.

Nothing here reads a prompt, a transcript or model output. Every input is a hashed file (all but the intent also
signed), a ledger, a key you pin, or the clock you pass (`--now`).

```sh
B="node bloom-boundary/bin/boundary.mjs"
$B lease issue --parent lock/boundary-proof.json --trust "$PUB" --request lease-request.json --key op.pem \
   --ledger ledger.jsonl --out lease.json --now 2026-12-09T12:00:00Z
$B witness add rail-callback.json receipt-1.json --ledger ledger.jsonl --witness-trust "$RAIL" --intent qualified-intent.json
$B clear --intent qualified-intent.json --boundary recheck/boundary-proof.json --trust "$PUB" \
   --attestation gate-attestation.json --gate-trust "$PUB" --lease lease.json --ledger ledger.jsonl \
   --witness-trust "$RAIL" --require settlement --now 2026-12-09T12:45:00Z --key op.pem
```

## Hashes, signatures and the idempotency rule

Every digest is SHA-256 of the canonical JSON (sorted keys, no whitespace) that every Bloom artifact uses. Each
signature is Ed25519 over a domain, a newline and the digest:
- **`BLOOM-BOUNDARY-LEASE-v1`** for leases;
- **`BLOOM-WITNESS-v1`** for witness statements;
- **`BLOOM-CLEARING-DECISION-v1`** for decisions.

A signature for one kind of artifact never verifies as another.

An idempotency key is the hash of a namespace and an event's identity, never of its payload: `H({ns, ...identity})`.

| Event | Namespace | Identity |
|---|---|---|
| Witness statement | `bloom-witness/1` | issuer key, kind, ref |
| Lease | `bloom-boundary-lease/1` | parent digest, lease id |
| Clearing decision | `bloom-clearing-decision/1` | every input's hash, the trust keys, `--require`, `--now` |

The identity leaves out the amount and the anchor on purpose. The same payment reference with another amount, or
used for a second deal, collides and is a conflict. Test vector: `{ns: "bloom-witness/1", issuer:
"FIA2XyB-Ftc2hEAu57kkCE1IAIJYVVto28CcTYhENqk", kind: "settlement", ref: "pay_001"}` hashes to
`91ddabebe9355e2467a03ec887354ac3bd187ded0cd0c6d58895b77cf7d74636` in Bloom Scout, this kit and Bloom Gate.

## Leases

A lease request (`bloom-boundary-lease-request/1`) names an id and what is asked:

```json
{ "schema": "bloom-boundary-lease-request/1", "lease_id": "task-42", "tools": ["quote", "run_inference"],
  "allowed_scopes": ["inference:run", "quote:read"], "max_spend_usd": 0.05,
  "not_before": "2026-12-09T12:00:00Z", "not_after": "2026-12-09T13:00:00Z", "epoch": 0 }
```

**The parent.** It is a boundary proof locked to an intent (`packet --intent`) that passed, or another lease. A
lease may only keep or narrow what its parent grants:
- **Tools:** a subset of the parent's, carrying the parent's pinned digests.
- **Scopes and spend:** scopes a subset; the spend cap no higher.
- **Window:** inside the parent's window. A lock has no window, so a lease's window is its own.
- **Epoch:** the parent's.

Every violation is reported, and nothing is signed or written:
- a newer epoch, or anything wider, is `SCOPE_ESCALATION`;
- an older epoch is `STALE_EPOCH`;
- a window that has already ended at `--now`, or a parent lease past its window, is `LEASE_EXPIRED`; a parent lease
  not yet in force is `LEASE_NOT_YET_VALID`;
- a BLOCKED parent is `BOUNDARY_BLOCKED`, and a parent whose digest, signature or signer fails is `CHAIN_BROKEN`.

**Issuance is deterministic.** No clock is read but `--now`, and Ed25519 signatures are deterministic. So the same
request under the same parent and key gives the same bytes, and asking again is `DUPLICATE_IGNORED`. The same id
with other terms is `IDEMPOTENCY_CONFLICT`: refused, never replaced.

**Epochs.**
- **Setting:** a lock's epoch is `--epoch` on `packet --intent`. Absent, it is 0.
- **Re-checks keep it:** a re-check (`--baseline`) keeps its lock's epoch, and an `--epoch` that differs is refused.
  Every lease is compared against one lock.
- **Revoking:** to revoke every lease under a lock, lock the same intent again without `--baseline`, at a higher
  epoch. A lease from the older epoch is then `STALE_EPOCH`, in `clear` and in `lease verify --parent <new lock>`.
- **Keep epochs increasing.** The kit cannot know a lock it was never shown. A lease newer than the lock in force,
  or from another lock, is `CHAIN_BROKEN`.

`lease verify <lease> --trust <key> [--parent <file>] [--now <time>]` checks a lease offline: its integrity, its
narrowing against the parent named, and its window.

**Budget conservation (`--conserve-budget`, opt-in).** Narrowing caps each lease against its parent alone, so by
default many small siblings may together hold more than the parent: six $0.05 leases under a $0.06 lock all issue.
With `--conserve-budget`, `lease issue` counts every lease recorded in `--ledger` under the same parent, and refuses
one that would take their caps past the parent's cap (`BUDGET_EXCEEDED`; nothing written). The count and the append
happen under the ledger's one writer lock, so concurrent issuers cannot both fit the same room.
- **Siblings:** under a lease, the leases naming it as parent; under a boundary proof, every lease under the same
  lock, whether the lock itself or one of its re-checks was named, so alternating between them opens no second budget.
- **What counts:** each distinct lease id once, expired or not (its cap was handed out, and a settlement under it
  may still arrive). A lock with no cap has nothing to conserve. Sums are in micro-USD.
- **One ledger per tree:** siblings are counted in the ledger given. `clear --conserve-budget --ledger <file>` walks
  from the lease up to the lock, checks each level the same way, and says `LEASE_UNRECORDED` for a lease (or a lease
  above it) that is not in that ledger, since its siblings could not be counted.

## The ledger

`bloom-boundary-ledger/1`: one JSON object per line, each with `seq`, `prev` (the hash of the line before),
`kind` (`lease` or `witness`), `idempotency_key`, `outcome`, `conflicts_with`, `recorded_at`, the signed `payload`
and its own `hash`.

**Reading checks everything again:** the chain, each payload's digest and its Ed25519 signature (under its own
domain and its signer's or issuer's key), each key recomputed from its payload, and that a conflict points at an
earlier, different payload. An edited, reordered or removed line fails the whole ledger as `CHAIN_BROKEN` unless
the hashes from that line on are recomputed, which needs no key; an edited or forged payload fails even then, at its
digest or its signature. Lines dropped from the end are not detected.

**Appending is atomic.** It writes a temporary file and renames it, so a crash leaves the old ledger or the new one,
never a torn line.

`ledger verify <file>` runs the same checks.

One ledger can hold many deals. That is what catches one payment reference used for two of them.

## Witnesses

A statement (`bloom-witness/1`) is signed by its issuer's key:

```json
{ "schema": "bloom-witness/1", "kind": "settlement", "ref": "pay_001",
  "anchor": { "kind": "intent", "hash": "<the intent hash>" }, "observed_at": "2026-12-09T12:40:00Z",
  "facts": { "amount_usd": 0.05, "payee_key": "<the counterparty's key>" },
  "issuer": { "public_key": "<the rail's key>" }, "digest": "…", "signature": "…" }
```

| Kind | Facts | May anchor to | Trusted issuer |
|---|---|---|---|
| `settlement` | `amount_usd`, `payee_key` | intent, lease, attestation | a key in `--witness-trust` (a payment rail), never the counterparty's |
| `tool-receipt` | `tool`, `tool_digest`, `scopes` | lock, lease | the counterparty's own intent key (`--intent`) |
| `check` | `name`, `result` (`pass` or `fail`) | attestation | a key in `--witness-trust` (an independent verifier), never the counterparty's |

`witness sign` makes one from a facts file and a key. `witness add` authenticates before it deduplicates, with the
same trust rule as `clear`. A statement is refused, and never claims an idempotency key, when:
- its signature fails;
- its issuer is not trusted for its kind (the table above);
- it is a settlement or a check that the counterparty signed itself (with `--intent`): a payee cannot witness its
  own payment.

A forged first delivery therefore cannot turn the real one into a conflict, and a statement `witness add` records
with `--intent` is never one `clear` would call untrusted for the same keys.

| Outcome | Meaning |
|---|---|
| `RECORDED` | authenticated and appended |
| `DUPLICATE_IGNORED` | the same statement was already recorded: nothing appended, nothing counted twice |
| `IDEMPOTENCY_CONFLICT` | another statement with this key was recorded first: appended as a flagged record, never as a replacement |
| `WITNESS_UNTRUSTED` | the signature does not verify, or the issuer is not pinned: refused, nothing appended |
| `MALFORMED` | not a `bloom-witness/1` statement (unknown fields are refused): refused, nothing appended |

Amounts are compared and summed in integer micro-USD: no float ever decides money. An amount with more than 6
decimals is refused.

## The clearing decision

`clear` checks each artifact's integrity itself:
- **The intent:** its hash is recomputed.
- **The boundary proof:** checked with this kit's own verifier, with its signer pinned.
- **The Gate attestation:** its digest, its Ed25519 signature under `BLOOM-GATE-ATTESTATION-v1`, its pinned signer,
  and its black-box chain, which must name this intent and this boundary.
- **The lease:** issued under the lock now in force, inside its bounds, and in force at `--now`.
- **The ledger:** its whole chain. Lines dropped from the end, or dropped with the later hashes recomputed, still
  pass, so dropping a conflicting delivery, a failed check or a settlement that takes the total over the cap can turn
  UNPROVEN into CLEARED.

**Correlating the witnesses.** Each statement anchored to this chain is checked by the first rule that fails:
its signature, its anchor kind, its issuer's trust, the lease window at `observed_at`, then the rule for its kind.
A settlement or a check signed by the counterparty itself is `WITNESS_UNTRUSTED` even if its key was pinned: a payee
cannot witness its own payment.
- a payment to another key, an edited tool, or a failed check is `WITNESS_MISMATCH`;
- a tool or scope outside the lease is `SCOPE_ESCALATION`.

**What is counted.** Settled amounts are summed over distinct idempotency keys. A key delivered with two payloads
blocks every record that carries it, whichever came first, and on any deal. A statement anchored to another chain is
not about this deal and is not counted: if a settlement is required, it is then `WITNESS_MISSING`.

**Gate's verdict is not recomputed.** `clear` checks it as a signed record; `gate verify <attestation> --worktree`
recomputes it from the recorded runs and says `STALE_PROOF` if a file changed after the proof. Run both before
paying.

**Claims as conditions of payment (opt-in, library only).** `decide()` takes `claimConditions`: requirements in
bloom-claim/1 form, the claims offered, a checker registry, the checkers' context and the pinned claim issuers. Each
claim is verified with the vendored kernel (`vendor/bloom-claim`), which re-runs its checker and rejects a claim
whose recorded verdict the re-run does not reach; then the admitted claims must meet every requirement. Two
conditions this was built for: an Exchange settlement certificate (`deal.within_mandates`) and a Gate PROVEN
attestation (`tests.pass`). A requirement's `subject_sha256` may name this chain's own artifacts as `$attestation`,
`$intent`, `$lock`, `$boundary` or `$lease`, so a genuine claim about some other change does not count.
- a claim the kernel rejects (edited, unpinned issuer, unregistered checker, a verdict the re-run does not reach) is
  `CLAIM_REJECTED`; no pinned issuer means every claim is rejected;
- a requirement no admitted claim meets (absent, HELD, below its tier, about another subject, or malformed) is
  `CLAIM_MISSING`.

The decision then records what was required and which claims were used, and its key covers them. Without
`claimConditions` the decision and its key are exactly as before. There is no `clear` flag for this yet. The tests
use stub checkers built from synthetic fixtures (`test/claim-stubs.ts`): this is built and tested against fixtures,
not verified against the live Exchange or Gate checkers, whose code this repo does not import.

| Status | Meaning |
|---|---|
| `CLEARED` | every precondition holds and every required witness is verified for this chain |
| `UNPROVEN` | the artifacts are intact, but a precondition fails: see the blockers |
| `INVALID` | an artifact failed its integrity check (`CHAIN_BROKEN`): nothing in it can be relied on |

| Settlement | Meaning |
|---|---|
| `CORRELATED_SETTLED` | a trusted rail settled, to the counterparty, within the cap and the lease window |
| `WITNESS_MISSING` | settlement is required and no statement about it has arrived for this chain |
| `WITNESS_MISMATCH` | a settlement statement for this chain did not verify, or the total settled exceeds the cap |
| `NOT_REQUIRED` | settlement was not required, and none was recorded |
| `UNVERIFIABLE` | an artifact or the ledger failed its integrity check (`CHAIN_BROKEN`), so no settlement can be judged |

| Blocker | Meaning |
|---|---|
| `CHAIN_BROKEN` | an artifact fails its own integrity check: edited after signing, signed by a key not pinned, or a ledger whose chain breaks |
| `INTENT_MISMATCH` | the boundary proof or the attestation is about another intent than the one given |
| `BOUNDARY_BLOCKED` | the bloom-boundary proof recorded BLOCKED |
| `ATTESTATION_UNPROVEN` | the Bloom Gate attestation's signed verdict is UNPROVEN |
| `WITNESS_MISSING` | a required kind of witness has no verified statement for this chain |
| `WITNESS_MISMATCH` | a trusted statement contradicts the chain: another payee, an anchor of the wrong kind, an edited tool, a failed check, or more settled than the cap |
| `WITNESS_UNTRUSTED` | a statement's signature does not verify, or its issuer is not pinned for its kind |
| `SCOPE_ESCALATION` | a lease, or a call it covered, reaches past its parent: a tool, scope, spend cap, window or epoch it was not granted |
| `LEASE_EXPIRED` | the lease, or an event it should cover, is at or after its not_after |
| `LEASE_NOT_YET_VALID` | the lease, or an event it should cover, is before its not_before |
| `STALE_EPOCH` | the lease was issued under an earlier epoch of the same lock |
| `IDEMPOTENCY_CONFLICT` | two deliveries share an idempotency key but not a payload |
| `BUDGET_EXCEEDED` | with --conserve-budget: the leases issued under one parent would together hold more than the parent's spend cap |
| `LEASE_UNRECORDED` | with --conserve-budget: the lease, or a lease above it, is not in the ledger given, so its siblings cannot be counted |
| `CLAIM_MISSING` | with claim conditions: a required claim has no ADMITTED claim at the tier and value asked, bound to this chain where the requirement says so |
| `CLAIM_REJECTED` | with claim conditions: a claim given failed the kernel: bad seal, untrusted issuer, unregistered checker or code, or the re-run checker disagrees |

**Outputs.** `clear` always writes `clearing-decision.json` (`bloom-clearing-decision/1`) and
`CLEARING_DECISION.md` to `--out`, including when the answer is no: a refusal is evidence too.
- **The decision holds:** the status, the settlement, every blocker with its subject and detail, the anchors, the
  authority left (cap, settled, remaining, window, epoch), each witness's outcome and the decision key.
- **The memo says:** the same in thirty seconds, with what to do about each blocker.
- **Signing:** with `--key` the decision is signed under `BLOOM-CLEARING-DECISION-v1`.
- **Exit codes:** 0 only for CLEARED, 1 otherwise, 2 for a usage error, and 4 when the leak firewall stops a write.

## Limits

- **The witness format is Bloom's own.** A real payment rail (a webhook signed with HMAC, an x402 payment) needs a
  bridge that checks the rail's own proof and signs a `bloom-witness/1` statement with a key you pin. Bloom Exchange
  relay receipts are not read directly yet.
- **A witness is as good as its issuer's key.** Pin rail and verifier keys you control the provenance of; a tool
  receipt is only the counterparty's own claim about its own call.
- **The decision checks Gate's attestation as signed;** it does not re-run Gate (see above).
- **Calls are not checked one by one.** A lease is checked when it is issued, when `clear` runs, and against the tool
  receipts the counterparty signs; a call with no receipt is not seen. Blocking each call as it happens is a
  runtime's job (Bloom Harness), and is not built here.
- **The ledger detects some tampering and prevents none.** An edited or forged payload fails its own digest or
  signature, and the decision is INVALID. Lines dropped from the end, or dropped with the later hashes recomputed,
  are not detected. Keep a copy where the agent cannot write.
- **Writers take turns.** A lock directory beside the ledger (`<ledger>.lock`) serializes appends, so concurrent
  `witness add` runs never lose one another's records. A lock left by a process that died is broken after 30 seconds.
  A writer that waits more than 10 seconds gives up and says `LEDGER_BUSY`, not `CHAIN_BROKEN`: nothing was misread,
  and nothing was written.
- **`--now` is trusted.** The clock is an input you choose; a decision states which one it used.
