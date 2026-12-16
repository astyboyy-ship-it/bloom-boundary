import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { agilityProblems } from "../agility.ts";
import { hashOf, verifySignature } from "../posture/proof.ts";

/**
 * The boundary ledger: one hash-chained JSON Lines file of authority events, the leases issued and the witness
 * statements received. It is append-only:
 * - **A repeat of an event appends nothing:** same idempotency key, same payload (DUPLICATE_IGNORED).
 * - **A conflicting repeat never overwrites:** same key, another payload. It is appended as a flagged
 *   IDEMPOTENCY_CONFLICT record that points at the first one, or refused when the caller says so (an operator's
 *   own lease request).
 * - **Some tampering is detected:** each record hashes the one before it, and its own payload and key are recomputed
 *   on every read. An edited, reordered or removed line fails the whole ledger (CHAIN_BROKEN) unless the hashes from
 *   it on are recomputed, which needs no key; an edited or forged payload fails even then, at its digest or
 *   signature. Lines dropped from the end are not detected.
 * - **Writes are all or nothing:** every write goes through a temporary file and a rename, so a crash leaves the old
 *   ledger or the new one, never a torn line.
 */
export const LEDGER_SCHEMA = "bloom-boundary-ledger/1";
export const GENESIS = "0".repeat(64);

export type LedgerKind = "lease" | "witness";
export type Payload = Record<string, unknown> & { digest: string };
export type LedgerRecord = {
  schema: typeof LEDGER_SCHEMA;
  seq: number;
  prev: string;
  kind: LedgerKind;
  idempotency_key: string;
  outcome: "RECORDED" | "IDEMPOTENCY_CONFLICT";
  conflicts_with: string | null;
  recorded_at: string;
  payload: Payload;
  hash: string;
};

/** The signing domains of the two payloads a ledger holds (lease.ts and witness.ts re-export them). */
export const LEASE_DOMAIN = "BLOOM-BOUNDARY-LEASE-v1";
export const WITNESS_DOMAIN = "BLOOM-WITNESS-v1";

export class LedgerError extends Error {}
/** Another writer held the lock longer than this one waits. Nothing was misread and nothing was written: not tampering. */
export class LedgerBusy extends Error {}

/** The one idempotency rule: the hash of a namespace and an event's identity. Never its payload, so a changed payload collides. */
export const idempotencyKey = (ns: string, identity: Record<string, unknown>): string => hashOf({ ns, ...identity });
export const leaseKey = (parentDigest: string, leaseId: string): string => idempotencyKey("bloom-boundary-lease/1", { parent: parentDigest, lease_id: leaseId });
export const witnessKey = (issuer: string, kind: string, ref: string): string => idempotencyKey("bloom-witness/1", { issuer, kind, ref });

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Recomputed from the payload itself, so an edited key is caught as surely as an edited payload. */
function keyOf(kind: unknown, p: Record<string, unknown>): string | null {
  if (kind === "lease") return isObj(p.parent) && typeof p.parent.digest === "string" && typeof p.lease_id === "string" ? leaseKey(p.parent.digest, p.lease_id) : null;
  if (kind === "witness") return isObj(p.issuer) && typeof p.issuer.public_key === "string" && typeof p.kind === "string" && typeof p.ref === "string" ? witnessKey(p.issuer.public_key, p.kind, p.ref) : null;
  return null;
}

/** The payload's own digest: the hash of everything but `digest`, `signature` and any `cosignatures`, as every Bloom artifact. */
export const payloadDigest = (p: Record<string, unknown>): string => {
  const { digest: _d, signature: _s, cosignatures: _c, ...body } = p;
  return hashOf(body);
};

/** Reads and checks every line; any failure is a LedgerError naming the line. */
export function readLedger(text: string): { records: LedgerRecord[]; head: string | null } {
  const lines = text.split("\n").filter((l) => l.trim() !== "");
  const records: LedgerRecord[] = [];
  const first = new Map<string, LedgerRecord>();
  let prev = GENESIS;
  for (const [n, line] of lines.entries()) {
    const at = `line ${n + 1}`;
    let r: LedgerRecord;
    try {
      r = JSON.parse(line) as LedgerRecord;
    } catch {
      throw new LedgerError(`${at} is not JSON`);
    }
    if (!isObj(r)) throw new LedgerError(`${at} is not a record`);
    const { hash, ...body } = r;
    if (r.schema !== LEDGER_SCHEMA || r.seq !== n || r.prev !== prev || typeof hash !== "string" || hashOf(body) !== hash) throw new LedgerError(`the chain breaks at ${at}: it was edited, reordered, or a line before it was removed`);
    if (r.kind !== "lease" && r.kind !== "witness") throw new LedgerError(`${at}: unknown kind ${JSON.stringify(r.kind)}`);
    if (!isObj(r.payload) || typeof r.payload.digest !== "string" || payloadDigest(r.payload) !== r.payload.digest) throw new LedgerError(`${at}: its payload does not match the payload's digest`);
    // Each payload's own signature, under its own domain: a statement forged and re-hashed fails here, not only at clear.
    const p = r.payload as Payload & { signer?: unknown; issuer?: unknown; signature?: unknown };
    const who = r.kind === "lease" ? (isObj(p.signer) ? p.signer.public_key : null) : isObj(p.issuer) ? p.issuer.public_key : null;
    if (!verifySignature(who, p.digest, p.signature, r.kind === "lease" ? LEASE_DOMAIN : WITNESS_DOMAIN) || agilityProblems(r.payload, r.kind === "lease" ? LEASE_DOMAIN : WITNESS_DOMAIN, p.digest).length)
      throw new LedgerError(`${at}: the recorded ${r.kind === "lease" ? "lease" : "statement"}'s signature no longer verifies: the ledger was rewritten`);
    if (keyOf(r.kind, r.payload) !== r.idempotency_key) throw new LedgerError(`${at}: its idempotency key does not follow from its payload`);
    const f = first.get(r.idempotency_key);
    if (r.outcome === "RECORDED") {
      if (f) throw new LedgerError(`${at}: a second RECORDED record for one idempotency key`);
      first.set(r.idempotency_key, r);
    } else if (r.outcome === "IDEMPOTENCY_CONFLICT") {
      if (!f || r.conflicts_with !== f.hash || f.payload.digest === r.payload.digest) throw new LedgerError(`${at}: a conflict record that does not point at an earlier, different payload`);
    } else throw new LedgerError(`${at}: unknown outcome ${JSON.stringify(r.outcome)}`);
    records.push(r);
    prev = hash;
  }
  return { records, head: records.length ? prev : null };
}

export function readLedgerFile(file: string): { records: LedgerRecord[]; head: string | null; text: string } {
  const text = existsSync(file) ? readFileSync(file, "utf8") : "";
  return { ...readLedger(text), text };
}

export type Event = { kind: LedgerKind; payload: Payload; onConflict: "record" | "refuse" };
export type EventResult = { outcome: "RECORDED" | "DUPLICATE_IGNORED" | "IDEMPOTENCY_CONFLICT"; key: string; record: LedgerRecord | null; first: LedgerRecord | null };

const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/**
 * Windows refuses to rename over a file another process holds open for a moment (a reader such as `clear`, a virus
 * scanner, an indexer). Those errors, and only those, are retried; anything else, or one that lasts, is thrown.
 */
function renameRetrying(from: string, to: string): void {
  for (let i = 0; ; i++) {
    try {
      return renameSync(from, to);
    } catch (e) {
      if (i >= 40 || !["EPERM", "EBUSY", "EACCES"].includes((e as NodeJS.ErrnoException).code ?? "")) throw e;
      pause(Math.min(10 + i * 5, 100));
    }
  }
}

/** Writes a file through a temporary file and a rename: the old content or the new, never a part. */
export function atomicWrite(file: string, content: string): void {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = join(dirname(file), `.${basename(file)}.${process.pid}.${Date.now()}.tmp`);
  try {
    writeFileSync(tmp, content);
    renameRetrying(tmp, file);
  } finally {
    rmSync(tmp, { force: true });
  }
}

/**
 * One writer at a time: a lock directory beside the ledger, created exclusively. Without it, two processes that read the
 * same ledger would each rename their version over the other's and one append would be lost. A lock older than 30
 * seconds was left by a process that died mid-write and is broken.
 */
export function withLock<T>(file: string, fn: () => T, waitMs = 10_000): T {
  const lock = `${file}.lock`;
  mkdirSync(dirname(file), { recursive: true });
  const until = Date.now() + waitMs;
  for (;;) {
    try {
      mkdirSync(lock);
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      try {
        if (Date.now() - statSync(lock).mtimeMs > 30_000) {
          rmSync(lock, { recursive: true, force: true });
          continue;
        }
      } catch {
        continue; // released between the two calls
      }
      if (Date.now() > until) throw new LedgerBusy(`another writer has held ${basename(lock)} for more than ${waitMs / 1000} s`);
      pause(20);
    }
  }
  try {
    return fn();
  } finally {
    rmSync(lock, { recursive: true, force: true });
  }
}

/** Decides every event against the ledger as it stands (and the events before it), then writes the new records at once. */
export function appendEvents(file: string, events: Event[], recordedAt: string): EventResult[] {
  return withLock(file, () => appendLocked(file, events, recordedAt));
}

/**
 * Like appendEvents, but `guard` sees the ledger as it stands, under the same writer lock, and may refuse: a check
 * that reads the ledger and then writes it must not let two writers both pass on the same old state.
 */
export function appendEventsGuarded<T>(file: string, events: Event[], recordedAt: string, guard: (records: LedgerRecord[]) => T[]): { refused: T[]; results: EventResult[] } {
  return withLock(file, () => {
    const refused = guard(readLedgerFile(file).records);
    return refused.length ? { refused, results: [] } : { refused, results: appendLocked(file, events, recordedAt) };
  });
}

function appendLocked(file: string, events: Event[], recordedAt: string): EventResult[] {
  const { records, head, text } = readLedgerFile(file);
  const all = [...records];
  const added: LedgerRecord[] = [];
  let prev = head ?? GENESIS;
  const results = events.map((e): EventResult => {
    const key = keyOf(e.kind, e.payload);
    if (!key) throw new LedgerError("an event without the fields its idempotency key is derived from");
    const same = all.filter((r) => r.idempotency_key === key);
    const f = same.find((r) => r.outcome === "RECORDED") ?? null;
    if (f && f.payload.digest === e.payload.digest) return { outcome: "DUPLICATE_IGNORED", key, record: null, first: f };
    if (f && (e.onConflict === "refuse" || same.some((r) => r.payload.digest === e.payload.digest))) return { outcome: "IDEMPOTENCY_CONFLICT", key, record: null, first: f };
    const body: Omit<LedgerRecord, "hash"> = { schema: LEDGER_SCHEMA, seq: all.length, prev, kind: e.kind, idempotency_key: key, outcome: f ? "IDEMPOTENCY_CONFLICT" : "RECORDED", conflicts_with: f ? f.hash : null, recorded_at: recordedAt, payload: e.payload };
    const record: LedgerRecord = { ...body, hash: hashOf(body) };
    all.push(record);
    added.push(record);
    prev = record.hash;
    return { outcome: record.outcome, key, record, first: f };
  });
  if (added.length) atomicWrite(file, `${text}${text === "" || text.endsWith("\n") ? "" : "\n"}${added.map((r) => `${JSON.stringify(r)}\n`).join("")}`);
  return results;
}
