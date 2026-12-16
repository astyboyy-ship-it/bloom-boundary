import { createHash } from "node:crypto";
import { readIntent } from "../posture/intent.ts";
import type { IntentLock, Proof } from "../posture/model.ts";
import { agilityProblems, pinOf, type Pin } from "../agility.ts";
import { HEX64, hashOf, isPublicKey, verifySignature } from "../posture/proof.ts";
import { verifyProof } from "../posture/verify.ts";
import type { BlockerCode, Problem, SETTLEMENT, STATUS } from "./codes.ts";
import { LEASE_SCHEMA, againstLock, boundsOfProof, budgetKeyOf, capMicro, instant, leaseIntegrity, lockDigestOf, micro, siblingBudgetProblems, windowProblem, type Lease } from "./lease.ts";
import { judgeConditions, type ClaimConditions, type ClaimsOutcome } from "./conditions.ts";
import { idempotencyKey, readLedger, type LedgerRecord } from "./ledger.ts";
import { correlate, keyOfStatement, parseStatement, type ChainFacts, type Kind, type Outcome } from "./witness.ts";

/**
 * The clearing decision: may this deal be paid? A pure function of the artifacts, the trust sets, the ledger and the
 * clock given, so the same inputs give the same decision, byte for byte, under the same decision key.
 *
 * It verifies each artifact's integrity itself: the intent's hash, the boundary proof (with bloom-boundary's own
 * verifier), the Gate attestation's digest and Ed25519 signature under Gate's domain, the lease, the ledger's chain.
 * It does not recompute Gate's verdict from its runs: `gate verify --worktree` does that, and also says STALE_PROOF.
 */
export const DECISION_SCHEMA = "bloom-clearing-decision/1";
export const DECISION_DOMAIN = "BLOOM-CLEARING-DECISION-v1";
const GATE_SCHEMA = "bloom-gate-attestation/1";
const GATE_DOMAIN = "BLOOM-GATE-ATTESTATION-v1";

export type Witness = { kind: Kind; ref: string; idempotency_key: string; issuer: string; observed_at: string; amount_usd: number | null; outcome: Exclude<Outcome, "NOT_THIS_CHAIN">; detail: string };
export type Decision = {
  schema: typeof DECISION_SCHEMA;
  decision_key: string;
  status: keyof typeof STATUS;
  settlement: keyof typeof SETTLEMENT;
  blockers: Problem[];
  counterparty: { agent_id: string; public_key: string } | null;
  anchors: { intent_hash: string | null; lock_digest: string | null; boundary_digest: string | null; lease_digest: string | null; attestation_digest: string | null; final_tree: string | null; ledger_head: string | null };
  authority: { lease_id: string | null; epoch: number | null; not_before: string | null; not_after: string | null; max_spend_usd: number | null; settled_usd: number; remaining_usd: number | null };
  witnesses: Witness[];
  require: Kind[];
  now: string;
  inspection: { mode: "zero-thought-deterministic"; inputs: string[] };
  /** Only when claim conditions were given: what was required, each claim's kernel status, and the claims used. */
  claims?: ClaimsOutcome;
  signer?: { kind: "key-file"; label: string; public_key: string };
  /** Crypto-agility (../agility.ts), on a signed decision. */
  algs?: string[];
  cosigner_keys?: string[];
  checker?: { name: string; version: string; sha256: string };
  digest?: string;
  signature?: string;
  cosignatures?: string[];
};
export type ClearInputs = {
  intentText: string;
  boundary: unknown;
  readBoundaryArtifact: (name: string) => Buffer | null;
  attestation: unknown;
  lease: unknown | null;
  ledgerText: string | null;
  trust: string[];
  gateTrust: string[];
  witnessTrust: string[];
  /** Post-quantum pins (--trust-pq, --gate-trust-pq, --witness-trust-pq), keyed by the Ed25519 key they belong to. */
  trustPins?: ReadonlyMap<string, Pin>;
  gatePins?: ReadonlyMap<string, Pin>;
  witnessPins?: ReadonlyMap<string, Pin>;
  require: Kind[];
  now: string;
  /** Opt-in: the lease and every lease above it must be in the ledger, and no parent's leases may together pass its cap. */
  conserveBudget?: boolean;
  /** Opt-in: bloom-claim/1 claims this payment requires, verified with the vendored kernel (./conditions.ts). */
  claimConditions?: ClaimConditions;
};

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const docKey = (v: unknown): string | null => {
  try {
    return v === null || v === undefined ? null : hashOf(v);
  } catch {
    return null;
  }
};

/** A Gate attestation, checked as a signed record: integrity, a pinned signer, and the black-box chain it carries. */
function attestationFacts(doc: unknown, trust: string[], pins: ReadonlyMap<string, Pin>): { problem: string } | { digest: string; signer: string; verdict: string; reasons: string[]; intent_hash: string; boundary_digest: string; final_tree: string } {
  if (!isObj(doc) || doc.schema !== GATE_SCHEMA) return { problem: `not a ${GATE_SCHEMA} file` };
  const { digest, signature, cosignatures: _cosignatures, ...body } = doc;
  if (typeof digest !== "string" || !HEX64.test(digest) || hashOf(body) !== digest) return { problem: "its content does not match its digest: edited after signing" };
  const signer = isObj(doc.signer) ? doc.signer.public_key : null;
  if (!isPublicKey(signer) || !verifySignature(signer, digest, signature, GATE_DOMAIN)) return { problem: "its signature does not verify under its signer key and Gate's domain" };
  // A Gate signer whose post-quantum key is pinned (--gate-trust-pq) must cosign with exactly that key.
  const agility = agilityProblems(doc, GATE_DOMAIN, digest, "optional", pins.get(signer) ?? null);
  if (agility.length) return { problem: `its signatures do not hold: ${agility.join("; ")}` };
  if (!trust.includes(signer)) return { problem: trust.length ? "signed by a key that is not in --gate-trust" : "its signer is not pinned: pass --gate-trust <public key>" };
  const c = doc.chain;
  if (!isObj(c) || !HEX64.test(String(c.intent_hash)) || !isObj(c.boundary) || !HEX64.test(String(c.boundary.digest))) return { problem: "it carries no black-box chain (gate attest --black-box)" };
  return { digest, signer, verdict: String(doc.verdict), reasons: Array.isArray(doc.reasons) ? doc.reasons.map(String) : [], intent_hash: String(c.intent_hash), boundary_digest: String(c.boundary.digest), final_tree: String(c.final_tree) };
}

export function decide(x: ClearInputs): Omit<Decision, "signer" | "digest" | "signature"> {
  const blockers: Problem[] = [];
  const add = (code: BlockerCode, subject: string, detail: string) => blockers.push({ code, subject, detail });

  let intent: IntentLock | null = null;
  try {
    intent = readIntent(x.intentText);
  } catch (e) {
    add("CHAIN_BROKEN", "intent", e instanceof Error ? e.message : String(e));
  }

  const v = verifyProof(x.boundary, x.trust, x.readBoundaryArtifact, x.trustPins);
  const proof = v.ok ? (x.boundary as Proof) : null;
  if (!proof) add("CHAIN_BROKEN", "boundary", v.problems.join("; "));
  else if (!proof.intent) add("CHAIN_BROKEN", "boundary", "the boundary proof is not locked to an intent (bloom-boundary packet --intent)");
  else {
    if (intent && proof.intent.hash !== intent.hash) add("INTENT_MISMATCH", "boundary", `the boundary is locked to intent ${proof.intent.hash.slice(0, 12)}, not ${intent.hash.slice(0, 12)}`);
    if (proof.gate.result !== "PASS") add("BOUNDARY_BLOCKED", "boundary", `the boundary recorded BLOCKED: ${proof.gate.blocking.join(", ")}`);
  }

  const att = attestationFacts(x.attestation, x.gateTrust, x.gatePins ?? new Map());
  if ("problem" in att) add("CHAIN_BROKEN", "attestation", att.problem);
  else {
    if (intent && att.intent_hash !== intent.hash) add("INTENT_MISMATCH", "attestation", `the attestation chains intent ${att.intent_hash.slice(0, 12)}, not ${intent.hash.slice(0, 12)}`);
    if (proof && att.boundary_digest !== proof.digest) add("CHAIN_BROKEN", "attestation", `it chains boundary ${att.boundary_digest.slice(0, 12)}, not the boundary given ${proof.digest.slice(0, 12)}`);
    if (att.verdict !== "PROVEN") add("ATTESTATION_UNPROVEN", "attestation", `Gate's signed verdict is ${att.verdict}${att.reasons.length ? `: ${att.reasons.join(", ")}` : ""}`);
  }

  let lease: Lease | null = null;
  if (x.lease !== null) {
    // A lease signed by the lock's own signer must carry the post-quantum key the lock published for it.
    const signer = isObj(x.lease) && isObj(x.lease.signer) ? x.lease.signer.public_key : null;
    const p = leaseIntegrity(x.lease, x.trust, x.trustPins, proof && signer === proof.signer.public_key ? pinOf(proof) : null);
    if (p.length) blockers.push(...p);
    else lease = x.lease as Lease;
  }
  const lock = proof?.intent ? boundsOfProof(proof) : null;
  if (lease && lock) {
    blockers.push(...againstLock(lease, lock));
    const w = windowProblem(`lease:${lease.lease_id}`, lease, instant(x.now));
    if (w) blockers.push(w);
  }

  let records: LedgerRecord[] = [];
  let head: string | null = null;
  if (x.ledgerText !== null) {
    try {
      ({ records, head } = readLedger(x.ledgerText));
    } catch (e) {
      add("CHAIN_BROKEN", "ledger", e instanceof Error ? e.message : String(e));
    }
  }

  if (x.conserveBudget && lease && lock) {
    // Walk up from the lease to the lock: at each level, the siblings recorded under that parent must fit its cap.
    if (x.ledgerText === null) add("LEASE_UNRECORDED", `lease:${lease.lease_id}`, "--conserve-budget needs the --ledger the leases were issued into");
    else if (!blockers.some((b) => b.subject === "ledger")) {
      const leases = records.filter((r) => r.kind === "lease" && r.outcome === "RECORDED").map((r) => r.payload as unknown as Lease);
      let cur: Lease = lease;
      for (let depth = 0; depth < 64; depth++) {
        if (!leases.some((l) => l.digest === cur.digest)) {
          add("LEASE_UNRECORDED", `lease:${cur.lease_id}`, "it is not recorded in the ledger given, so its siblings cannot be counted");
          break;
        }
        if (cur.parent.schema !== LEASE_SCHEMA) {
          blockers.push(...siblingBudgetProblems({ key: budgetKeyOf(cur), max_spend_usd: lock.max_spend_usd }, leases, cur, `lease:${cur.lease_id}`));
          break;
        }
        const up = leases.find((l) => l.digest === cur.parent.digest);
        if (!up) {
          add("LEASE_UNRECORDED", `lease:${cur.lease_id} parent`, `its parent lease ${cur.parent.digest.slice(0, 12)} is not recorded in the ledger given`);
          break;
        }
        blockers.push(...siblingBudgetProblems({ key: budgetKeyOf(cur), max_spend_usd: up.max_spend_usd }, leases, cur, `lease:${cur.lease_id}`));
        cur = up;
      }
    }
  }

  const witnesses: Witness[] = [];
  const authority = lease ?? (lock ? { tools: lock.tools, allowed_scopes: lock.allowed_scopes, not_before: null, not_after: null } : null);
  // Witnesses are judged against a chain; with no intent, boundary or authority to judge them against, the blockers
  // above already say why, and "missing" would only blur them.
  const evaluable = !!(intent && proof && authority);
  if (intent && proof && authority) {
    const chain: ChainFacts = { anchors: { intent: intent.hash, lock: lockDigestOf(proof), lease: lease?.digest ?? null, attestation: "problem" in att ? null : att.digest }, counterpartyKey: intent.public_key, counterpartyPin: intent.pq_pin ?? null, witnessTrust: x.witnessTrust, witnessPins: x.witnessPins, authority };
    for (const r of records.filter((y) => y.kind === "witness")) {
      let st;
      try {
        st = parseStatement(r.payload);
      } catch {
        add("CHAIN_BROKEN", `ledger:${r.seq}`, "a recorded statement is malformed: only a rewritten ledger holds one");
        continue;
      }
      const c = correlate(st, chain);
      if (c.outcome === "NOT_THIS_CHAIN") continue;
      // A key with two payloads anywhere in the ledger, this chain's or another's, blocks every record that carries it.
      const conflicted = records.some((o) => o.idempotency_key === r.idempotency_key && o.payload.digest !== r.payload.digest);
      const outcome = conflicted && c.outcome !== "CHAIN_BROKEN" ? "IDEMPOTENCY_CONFLICT" : c.outcome;
      const detail = outcome === "IDEMPOTENCY_CONFLICT" ? `the key ${r.idempotency_key.slice(0, 12)} was delivered with two payloads` : c.detail;
      const amount = st.kind === "settlement" ? (st.facts as { amount_usd: number }).amount_usd : null;
      witnesses.push({ kind: st.kind, ref: st.ref, idempotency_key: keyOfStatement(st), issuer: st.issuer.public_key, observed_at: st.observed_at, amount_usd: amount, outcome: outcome as Witness["outcome"], detail });
      if (outcome !== "WITNESS_VERIFIED") add(outcome as BlockerCode, `${st.kind}:${st.ref}`, detail);
    }
  }

  const settlements = witnesses.filter((w) => w.kind === "settlement");
  const verified = settlements.filter((w) => w.outcome === "WITNESS_VERIFIED");
  const settledMicro = verified.reduce((s, w) => s + (micro(w.amount_usd ?? 0) ?? 0), 0);
  const cap = lease ? lease.max_spend_usd : (intent?.constraints.max_spend_usd ?? null);
  const over = cap !== null && settledMicro > capMicro(cap);
  if (over) add("WITNESS_MISMATCH", "settlement total", `$${settledMicro / 1e6} settled, over the cap of $${cap}`);
  // A required witness is "missing" only from a chain whose integrity holds: once anything is CHAIN_BROKEN, the
  // decision is INVALID and "missing" would only blur why.
  const intact = evaluable && !blockers.some((b) => b.code === "CHAIN_BROKEN");
  for (const k of [...new Set(x.require)].sort())
    if (intact && !witnesses.some((w) => w.kind === k && w.outcome === "WITNESS_VERIFIED")) add("WITNESS_MISSING", k, `no verified ${k} anchors to this chain`);
  const settlement: Decision["settlement"] = !intact ? "UNVERIFIABLE" : settlements.length > verified.length || over ? "WITNESS_MISMATCH" : verified.length ? "CORRELATED_SETTLED" : x.require.includes("settlement") ? "WITNESS_MISSING" : "NOT_REQUIRED";

  let claims: ClaimsOutcome | undefined;
  if (x.claimConditions) {
    const anchors = { attestation: "problem" in att ? null : att.digest, intent: intent?.hash ?? null, lock: proof ? lockDigestOf(proof) : null, boundary: proof?.digest ?? null, lease: lease?.digest ?? null };
    const j = judgeConditions(x.claimConditions, anchors, x.now);
    for (const p of j.problems) add(p.code === "CLAIM_REJECTED" ? "CLAIM_REJECTED" : "CLAIM_MISSING", p.subject, p.detail);
    claims = j.outcome;
  }

  const uniq = [...new Map(blockers.map((b) => [`${b.code} ${b.subject}`, b])).values()].sort((a, b) => (a.code < b.code ? -1 : a.code > b.code ? 1 : a.subject < b.subject ? -1 : a.subject > b.subject ? 1 : 0));
  const status: Decision["status"] = uniq.some((b) => b.code === "CHAIN_BROKEN") ? "INVALID" : uniq.length ? "UNPROVEN" : "CLEARED";
  const require = [...new Set(x.require)].sort();
  const inputs = { intent: docKey(safeJson(x.intentText)), boundary: docKey(x.boundary), attestation: docKey(x.attestation), lease: docKey(x.lease), ledger: x.ledgerText === null ? null : sha(x.ledgerText), trust: [...x.trust].sort(), gate_trust: [...x.gateTrust].sort(), witness_trust: [...x.witnessTrust].sort(), ...pinInputs(x), require, now: x.now, ...(x.conserveBudget && { conserve_budget: true }), ...(x.claimConditions && { claims: { requirements: x.claimConditions.requirements, claims: (Array.isArray(x.claimConditions.claims) ? x.claimConditions.claims : []).map(docKey), checkers: [...x.claimConditions.checkers.values()].map((e) => `${e.name}@${e.version}:${e.sha256}`).sort(), trusted: [...(x.claimConditions.trustedIssuers ?? [])].sort() } }) };
  return {
    schema: DECISION_SCHEMA,
    decision_key: idempotencyKey(DECISION_SCHEMA, inputs),
    status,
    settlement,
    blockers: uniq,
    counterparty: intent ? { agent_id: intent.agent_id, public_key: intent.public_key } : null,
    anchors: { intent_hash: intent?.hash ?? null, lock_digest: proof ? lockDigestOf(proof) : null, boundary_digest: proof?.digest ?? null, lease_digest: lease?.digest ?? null, attestation_digest: "problem" in att ? null : att.digest, final_tree: "problem" in att ? null : att.final_tree, ledger_head: head },
    authority: { lease_id: lease?.lease_id ?? null, epoch: lease ? lease.epoch : lock ? lock.epoch : null, not_before: lease?.not_before ?? null, not_after: lease?.not_after ?? null, max_spend_usd: cap, settled_usd: settledMicro / 1e6, remaining_usd: cap === null ? null : Math.max(0, capMicro(cap) - settledMicro) / 1e6 },
    witnesses: witnesses.sort((a, b) => {
      const ka = [a.kind, a.ref, a.idempotency_key, a.outcome, a.observed_at, a.detail].join("\u0000");
      const kb = [b.kind, b.ref, b.idempotency_key, b.outcome, b.observed_at, b.detail].join("\u0000");
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    }),
    require,
    now: x.now,
    inspection: { mode: "zero-thought-deterministic", inputs: ["intent", "boundary-proof", "gate-attestation", "lease", "witness-ledger", "clock (--now)", ...(claims ? ["bloom-claims"] : [])] },
    ...(claims && { claims }),
  };
}

/** The pins a decision was made under, part of its key only when given, so a decision without pins keeps its key. */
function pinInputs(x: ClearInputs): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [name, m] of [["trust_pq", x.trustPins], ["gate_trust_pq", x.gatePins], ["witness_trust_pq", x.witnessPins]] as const)
    if (m && m.size) out[name] = [...m].map(([k, p]) => `${k}=${p.alg}:${p.publicKey}`).sort();
  return out;
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return { unparsed_sha256: sha(text) };
  }
}
