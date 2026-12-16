/**
 * Every code the authority layer (lease, witness, ledger, clear) emits, with what it means. docs/authority.md lists
 * exactly these, and test/authority.test.ts checks both directions.
 */
export const BLOCKERS = {
  CHAIN_BROKEN: "an artifact fails its own integrity check: edited after signing, signed by a key not pinned, or a ledger whose chain breaks",
  INTENT_MISMATCH: "the boundary proof or the attestation is about another intent than the one given",
  BOUNDARY_BLOCKED: "the bloom-boundary proof recorded BLOCKED",
  ATTESTATION_UNPROVEN: "the Bloom Gate attestation's signed verdict is UNPROVEN",
  WITNESS_MISSING: "a required kind of witness has no verified statement for this chain",
  WITNESS_MISMATCH: "a trusted statement contradicts the chain: another payee, an anchor of the wrong kind, an edited tool, a failed check, or more settled than the cap",
  WITNESS_UNTRUSTED: "a statement's signature does not verify, or its issuer is not pinned for its kind",
  SCOPE_ESCALATION: "a lease, or a call it covered, reaches past its parent: a tool, scope, spend cap, window or epoch it was not granted",
  LEASE_EXPIRED: "the lease, or an event it should cover, is at or after its not_after",
  LEASE_NOT_YET_VALID: "the lease, or an event it should cover, is before its not_before",
  STALE_EPOCH: "the lease was issued under an earlier epoch of the same lock",
  IDEMPOTENCY_CONFLICT: "two deliveries share an idempotency key but not a payload",
  BUDGET_EXCEEDED: "with --conserve-budget: the leases issued under one parent would together hold more than the parent's spend cap",
  LEASE_UNRECORDED: "with --conserve-budget: the lease, or a lease above it, is not in the ledger given, so its siblings cannot be counted",
  CLAIM_MISSING: "with claim conditions: a required claim has no ADMITTED claim at the tier and value asked, bound to this chain where the requirement says so",
  CLAIM_REJECTED: "with claim conditions: a claim given failed the kernel: bad seal, untrusted issuer, unregistered checker or code, or the re-run checker disagrees",
} as const;
export type BlockerCode = keyof typeof BLOCKERS;

/** What `witness add` says for each statement. */
export const INGEST = {
  RECORDED: "authenticated and appended",
  DUPLICATE_IGNORED: "the same statement was already recorded: nothing appended, nothing counted twice",
  IDEMPOTENCY_CONFLICT: "another statement with this idempotency key was recorded first: appended as a flagged record, never as a replacement",
  WITNESS_UNTRUSTED: "the signature does not verify or the issuer is not pinned: refused, nothing appended",
  MALFORMED: "not a bloom-witness/1 statement: refused, nothing appended",
} as const;

/** The verdict of a clearing decision. */
export const STATUS = {
  CLEARED: "every precondition holds and every required witness is verified for this chain",
  UNPROVEN: "the artifacts are intact, but a precondition fails: see the blockers",
  INVALID: "an artifact failed its integrity check (CHAIN_BROKEN): nothing in it can be relied on",
} as const;

/** How the settlement correlated. */
export const SETTLEMENT = {
  CORRELATED_SETTLED: "a trusted rail settled, to the counterparty, within the cap and the lease window",
  WITNESS_MISSING: "settlement is required and no statement about it has arrived for this chain",
  WITNESS_MISMATCH: "a settlement statement for this chain did not verify, or the total settled exceeds the cap",
  NOT_REQUIRED: "settlement was not required, and none was recorded",
  UNVERIFIABLE: "an artifact or the ledger failed its integrity check (CHAIN_BROKEN), so no settlement can be judged",
} as const;

export type Problem = { code: BlockerCode; subject: string; detail: string };
