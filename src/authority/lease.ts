import type { IntentTool, Proof } from "../posture/model.ts";
import { agilityProblems, algFields, checkerOf, cosign, pinText, type Pin } from "../agility.ts";
import { HEX64, hashOf, isPublicKey, isSignature, verifySignature, type KeySigner } from "../posture/proof.ts";
import type { Problem } from "./codes.ts";
import { LEASE_DOMAIN, leaseKey } from "./ledger.ts";

export { LEASE_DOMAIN };

/**
 * Leases: authority handed down, only ever narrower. A lease names its parent (an intent-locked boundary proof, or
 * another lease) and may keep or shrink, never widen, what the parent granted:
 * - **tools:** a subset of the parent's, with the very digests the parent pinned;
 * - **scopes and spend:** scopes a subset, and the spend cap at most the parent's;
 * - **window:** not_before..not_after inside the parent's window;
 * - **epoch:** equal to the parent's.
 * Every violation is reported (SCOPE_ESCALATION, STALE_EPOCH, LEASE_EXPIRED) and nothing is signed.
 *
 * A lease is deterministic: no clock is read, and Ed25519 signatures are deterministic, so the same request under the
 * same parent and key gives the same bytes. Times are explicit inputs, compared as instants.
 */
export const LEASE_SCHEMA = "bloom-boundary-lease/1";
export const LEASE_REQUEST_SCHEMA = "bloom-boundary-lease-request/1";

export type Lock = { digest: string; intent_hash: string; epoch: number };
export type Lease = {
  schema: typeof LEASE_SCHEMA;
  lease_id: string;
  idempotency_key: string;
  parent: { schema: string; digest: string };
  lock: Lock;
  epoch: number;
  not_before: string;
  not_after: string;
  tools: IntentTool[];
  allowed_scopes: string[];
  max_spend_usd: number;
  signer: { kind: "key-file"; label: string; public_key: string };
  /** Crypto-agility (../agility.ts): absent on leases issued before it, which verify as Ed25519 alone. */
  algs?: string[];
  cosigner_keys?: string[];
  checker?: { name: string; version: string; sha256: string };
  digest: string;
  signature: string;
  cosignatures?: string[];
};
export type LeaseRequest = { schema: typeof LEASE_REQUEST_SCHEMA; lease_id: string; tools: string[]; allowed_scopes: string[]; max_spend_usd: number; not_before: string; not_after: string; epoch: number };
/** What a parent grants, whichever kind of parent it is. A lock has no window and may state no cap. */
export type Bounds = { tools: IntentTool[]; allowed_scopes: string[]; max_spend_usd: number | null; not_before: string | null; not_after: string | null; epoch: number; lock: Lock };

export class RequestError extends Error {
  readonly problems: string[];
  constructor(problems: string[]) {
    super(`the lease request has ${problems.length} problem${problems.length > 1 ? "s" : ""}`);
    this.problems = problems;
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
/** An instant in milliseconds, or NaN. */
export const instant = (s: unknown): number => (typeof s === "string" && ISO.test(s) ? Date.parse(s) : Number.NaN);
const iso = (ms: number) => new Date(ms).toISOString();
const sorted = (xs: string[]) => [...new Set(xs)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
/** Money as an integer of micro-USD, so caps and sums never meet a float rounding. More than 6 decimals is refused. */
export const micro = (usd: number): number | null => {
  const m = Math.round(usd * 1_000_000);
  return Number.isFinite(usd) && usd >= 0 && Math.abs(usd * 1_000_000 - m) < 1e-6 ? m : null;
};
/** A limit in micro-USD. A cap stated with more decimals is rounded, never dropped: an unreadable cap must still cap. */
export const capMicro = (usd: number): number => Math.round(usd * 1_000_000);
export const usd = (n: number | null) => (n === null ? "no cap" : `$${n}`);

export function parseLeaseRequest(v: unknown): LeaseRequest {
  if (!isObj(v)) throw new RequestError(["$: expected a JSON object"]);
  const p: string[] = [];
  const known = ["schema", "lease_id", "tools", "allowed_scopes", "max_spend_usd", "not_before", "not_after", "epoch"];
  for (const k of Object.keys(v)) if (!known.includes(k)) p.push(`$.${k}: unknown field`);
  if (v.schema !== LEASE_REQUEST_SCHEMA) p.push(`$.schema: expected "${LEASE_REQUEST_SCHEMA}"`);
  if (typeof v.lease_id !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(v.lease_id)) p.push("$.lease_id: 1 to 64 letters, digits, dots, dashes or underscores");
  for (const k of ["tools", "allowed_scopes"]) if (!Array.isArray(v[k]) || (v[k] as unknown[]).some((x) => typeof x !== "string" || !x)) p.push(`$.${k}: a list of non-empty strings`);
  if (typeof v.max_spend_usd !== "number" || micro(v.max_spend_usd) === null) p.push("$.max_spend_usd: a number of USD, 0 or more, with at most 6 decimals");
  for (const k of ["not_before", "not_after"]) if (Number.isNaN(instant(v[k]))) p.push(`$.${k}: an ISO time in UTC, such as 2026-12-09T12:00:00Z`);
  if (instant(v.not_after) <= instant(v.not_before)) p.push("$.not_after: must be after not_before");
  if (!Number.isInteger(v.epoch) || (v.epoch as number) < 0) p.push("$.epoch: a whole number, 0 or more");
  if (p.length) throw new RequestError(p);
  return { schema: LEASE_REQUEST_SCHEMA, lease_id: v.lease_id as string, tools: sorted(v.tools as string[]), allowed_scopes: sorted(v.allowed_scopes as string[]), max_spend_usd: v.max_spend_usd as number, not_before: iso(instant(v.not_before)), not_after: iso(instant(v.not_after)), epoch: v.epoch as number };
}

/** A boundary proof's lock: the lock itself, or the lock a re-check names as its baseline. */
export const lockDigestOf = (proof: Proof): string => proof.drift?.baseline_digest ?? proof.digest;

export function boundsOfProof(proof: Proof): Bounds {
  const i = proof.intent;
  if (!i) throw new Error("the boundary proof is not locked to an intent");
  const epoch = proof.epoch ?? 0;
  return { tools: i.tools, allowed_scopes: i.constraints.allowed_scopes, max_spend_usd: i.constraints.max_spend_usd, not_before: null, not_after: null, epoch, lock: { digest: lockDigestOf(proof), intent_hash: i.hash, epoch } };
}
export const boundsOfLease = (l: Lease): Bounds => ({ tools: l.tools, allowed_scopes: l.allowed_scopes, max_spend_usd: l.max_spend_usd, not_before: l.not_before, not_after: l.not_after, epoch: l.epoch, lock: l.lock });

/** Whether an instant is inside a window; the problem when it is not. */
export function windowProblem(subject: string, b: { not_before: string | null; not_after: string | null }, at: number): Problem | null {
  if (b.not_before !== null && at < instant(b.not_before)) return { code: "LEASE_NOT_YET_VALID", subject, detail: `${iso(at)} is before not_before ${b.not_before}` };
  if (b.not_after !== null && at >= instant(b.not_after)) return { code: "LEASE_EXPIRED", subject, detail: `${iso(at)} is at or after not_after ${b.not_after}` };
  return null;
}

type Child = { tools: string[] | IntentTool[]; allowed_scopes: string[]; max_spend_usd: number; not_before: string; not_after: string; epoch: number };

/** Every way a child reaches past its parent. Tools given by name are looked up in the parent; pinned tools must match its digests. */
export function narrowing(parent: Bounds, child: Child): Problem[] {
  const out: Problem[] = [];
  const esc = (subject: string, detail: string) => out.push({ code: "SCOPE_ESCALATION", subject, detail });
  if (child.epoch < parent.epoch) out.push({ code: "STALE_EPOCH", subject: "epoch", detail: `epoch ${child.epoch} is older than the parent's epoch ${parent.epoch}` });
  if (child.epoch > parent.epoch) esc("epoch", `epoch ${child.epoch} is newer than the parent's epoch ${parent.epoch}`);
  const granted = new Map(parent.tools.map((t) => [t.name, t]));
  for (const t of child.tools) {
    const name = typeof t === "string" ? t : t.name;
    const g = granted.get(name);
    if (!g) esc(`tool:${name}`, `${name} is not granted by the parent (${[...granted.keys()].join(", ") || "none"})`);
    else if (typeof t !== "string" && t.digest !== g.digest) esc(`tool:${name}`, `${name} is pinned with another digest than the parent's`);
  }
  for (const s of child.allowed_scopes) if (!parent.allowed_scopes.includes(s)) esc(`scope:${s}`, `${s} is not among the parent's scopes (${parent.allowed_scopes.join(", ") || "none"})`);
  if (parent.max_spend_usd !== null && capMicro(child.max_spend_usd) > capMicro(parent.max_spend_usd)) esc("max_spend_usd", `${usd(child.max_spend_usd)} is over the parent's cap of ${usd(parent.max_spend_usd)}`);
  if (parent.not_before !== null && instant(child.not_before) < instant(parent.not_before)) esc("not_before", `${child.not_before} starts before the parent's ${parent.not_before}`);
  if (parent.not_after !== null && instant(child.not_after) > instant(parent.not_after)) esc("not_after", `${child.not_after} ends after the parent's ${parent.not_after}`);
  return out;
}

/** What blocks issuing this request under this parent at this instant; empty when it may be signed. */
export function issueProblems(parent: Bounds, parentIsLease: boolean, req: LeaseRequest, now: number): Problem[] {
  const out = narrowing(parent, req);
  if (parentIsLease) {
    const w = windowProblem("parent", parent, now);
    if (w) out.push(w);
  }
  if (now >= instant(req.not_after)) out.push({ code: "LEASE_EXPIRED", subject: "lease", detail: `the lease would already have expired at ${iso(now)}` });
  return out;
}

export function issueLease(parent: { schema: string; digest: string; bounds: Bounds }, req: LeaseRequest, signer: KeySigner): Lease {
  const body: Omit<Lease, "digest" | "signature" | "cosignatures"> = {
    schema: LEASE_SCHEMA,
    lease_id: req.lease_id,
    idempotency_key: leaseKey(parent.digest, req.lease_id),
    parent: { schema: parent.schema, digest: parent.digest },
    lock: parent.bounds.lock,
    epoch: req.epoch,
    not_before: req.not_before,
    not_after: req.not_after,
    tools: parent.bounds.tools.filter((t) => req.tools.includes(t.name)).sort((a, b) => (a.name < b.name ? -1 : 1)),
    allowed_scopes: req.allowed_scopes,
    max_spend_usd: req.max_spend_usd,
    signer: { kind: "key-file", label: "Ed25519 key file (--key)", public_key: signer.publicKey },
    ...algFields(signer),
    checker: checkerOf(),
  };
  const digest = hashOf(body);
  const lease: Lease = { ...body, digest, signature: signer.sign(digest), ...cosign(signer, LEASE_DOMAIN, digest) };
  if (!verifySignature(lease.signer.public_key, digest, lease.signature, LEASE_DOMAIN) || agilityProblems(lease as unknown as Record<string, unknown>, LEASE_DOMAIN, digest).length) throw new Error("the lease signature does not verify under the key it was made with; nothing was written");
  return lease;
}

/**
 * A lease's integrity: shape, digest, signature under the lease domain, its idempotency key, and a pinned signer.
 * pins: the post-quantum key pinned for a trusted key (--trust-pq). inherited: the pin its parent (a lock or lease
 * signed by the same Ed25519 key) published in its own signed body. Under either, a lease signed with Ed25519 alone,
 * or with another post-quantum key, is refused as a downgrade.
 */
export function leaseIntegrity(doc: unknown, trust: string[], pins: ReadonlyMap<string, Pin> = new Map(), inherited: Pin | null = null): Problem[] {
  const broken = (detail: string): Problem[] => [{ code: "CHAIN_BROKEN", subject: "lease", detail }];
  const l = doc as Lease;
  if (!isObj(l) || l.schema !== LEASE_SCHEMA) return broken(`not a ${LEASE_SCHEMA} file`);
  const toolsOk = Array.isArray(l.tools) && l.tools.every((t) => isObj(t) && typeof t.name === "string" && HEX64.test(String(t.digest)) && Array.isArray(t.scopes));
  const lockOk = isObj(l.lock) && HEX64.test(String(l.lock.digest)) && HEX64.test(String(l.lock.intent_hash)) && Number.isInteger(l.lock.epoch);
  if (!toolsOk || !lockOk || !isObj(l.parent) || !HEX64.test(String(l.parent.digest)) || !Number.isInteger(l.epoch) || typeof l.max_spend_usd !== "number" || Number.isNaN(instant(l.not_before)) || Number.isNaN(instant(l.not_after)) || !Array.isArray(l.allowed_scopes))
    return broken("the lease is malformed");
  const { digest, signature, cosignatures: _cosignatures, ...body } = l;
  if (!HEX64.test(String(digest)) || hashOf(body) !== digest) return broken("its content does not match its digest: edited after signing");
  if (!isPublicKey(l.signer?.public_key) || !isSignature(signature) || !verifySignature(l.signer.public_key, digest, signature, LEASE_DOMAIN)) return broken("its signature does not verify under its signer key and the lease domain");
  const own = pins.get(l.signer.public_key) ?? null;
  const agility = agilityProblems(l as unknown as Record<string, unknown>, LEASE_DOMAIN, digest, "optional", own);
  if (inherited && (!own || pinText(own) !== pinText(inherited)))
    for (const p of agilityProblems(l as unknown as Record<string, unknown>, LEASE_DOMAIN, digest, "optional", inherited)) if (!agility.includes(p)) agility.push(`${p} (pinned by its parent)`);
  if (agility.length) return broken(`its signatures do not hold: ${agility.join("; ")}`);
  if (l.idempotency_key !== leaseKey(l.parent.digest, l.lease_id)) return broken("its idempotency key does not follow from its parent and id");
  if (l.epoch !== l.lock.epoch) return broken("its epoch differs from its lock's epoch");
  if (!trust.length) return broken("its signer is not pinned: pass --trust <public key>");
  if (!trust.includes(l.signer.public_key)) return broken("signed by a key that is not in --trust");
  return [];
}

/** A lease against the lock now in force: issued under it (or STALE_EPOCH, or CHAIN_BROKEN), and still inside its bounds. */
export function againstLock(lease: Lease, lock: Bounds): Problem[] {
  if (lease.lock.digest !== lock.lock.digest) {
    if (lease.lock.intent_hash === lock.lock.intent_hash && lease.lock.epoch < lock.lock.epoch)
      return [{ code: "STALE_EPOCH", subject: `lease:${lease.lease_id}`, detail: `issued under epoch ${lease.lock.epoch}; the lock in force is epoch ${lock.lock.epoch}` }];
    return [{ code: "CHAIN_BROKEN", subject: `lease:${lease.lease_id}`, detail: `issued under lock ${lease.lock.digest.slice(0, 12)}, not the lock in force ${lock.lock.digest.slice(0, 12)}` }];
  }
  return narrowing(lock, lease).map((p) => ({ ...p, subject: `lease:${lease.lease_id} ${p.subject}` }));
}

/**
 * Budget conservation across sibling leases (opt-in, `--conserve-budget`). Without it, each lease is capped only by
 * its own parent's cap, so a holder could issue many small siblings that together hold far more than the parent. With
 * it, every lease recorded under one parent counts against that parent's cap: the caps of its distinct lease ids,
 * this request's included, may sum to at most the parent's cap. Sums are in micro-USD, never floats.
 *
 * Who is a sibling: under a lease, every lease naming that lease as parent. Under a boundary proof, every lease under
 * the same lock, whichever proof of it (the lock itself or a re-check) was named as parent: otherwise alternating
 * between the lock and its re-checks would split one budget into several.
 *
 * A sibling counts for as long as it is recorded, expired or not: its cap was handed out, and settlements under it can
 * still arrive. A parent with no cap (a lock whose intent states none) has nothing to conserve. Siblings are counted
 * in one ledger: issue every lease of a tree into the same ledger, and clear with that ledger.
 */
export const budgetKeyOf = (l: Pick<Lease, "parent" | "lock">): string => (l.parent?.schema === LEASE_SCHEMA ? `lease:${l.parent.digest}` : `lock:${l.lock?.digest}`);
/** The budget key a parent hands down: a lease's own digest, or the lock a proof is (or re-checks). */
export const parentBudgetKey = (parent: { schema: string; digest: string; bounds: Bounds }): string => (parent.schema === LEASE_SCHEMA ? `lease:${parent.digest}` : `lock:${parent.bounds.lock.digest}`);

export function siblingBudgetProblems(parent: { key: string; max_spend_usd: number | null }, recorded: Lease[], child: { lease_id: string; max_spend_usd: number }, subject = "budget"): Problem[] {
  if (parent.max_spend_usd === null) return [];
  const caps = new Map<string, number>();
  for (const l of recorded) if (budgetKeyOf(l) === parent.key) caps.set(l.lease_id, capMicro(l.max_spend_usd));
  caps.set(child.lease_id, capMicro(child.max_spend_usd));
  const total = [...caps.values()].reduce((a, b) => a + b, 0);
  if (total <= capMicro(parent.max_spend_usd)) return [];
  return [{ code: "BUDGET_EXCEEDED", subject, detail: `${caps.size} lease${caps.size > 1 ? "s" : ""} under ${parent.key.replace(/^(\w+:)([0-9a-f]{12})[0-9a-f]*$/, "$1$2")} would hold $${total / 1e6} together, over the parent's cap of ${usd(parent.max_spend_usd)}` }];
}
