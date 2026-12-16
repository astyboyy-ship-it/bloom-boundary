import type { IntentTool } from "../posture/model.ts";
import { AGILITY_BODY_FIELDS, AGILITY_SEAL_FIELDS, agilityProblems, algFields, cosign, parsePin, type Pin } from "../agility.ts";
import { HEX64, hashOf, isPublicKey, isSignature, verifySignature, type KeySigner } from "../posture/proof.ts";
import type { BlockerCode } from "./codes.ts";
import { instant, micro, usd, windowProblem } from "./lease.ts";
import { WITNESS_DOMAIN, witnessKey } from "./ledger.ts";

export { WITNESS_DOMAIN };

/**
 * Witness statements: what an external party observed about one anchor of a sealed chain, signed with Ed25519 under
 * the domain BLOOM-WITNESS-v1. A statement never changes the chain; it points at it. Three kinds:
 * - **settlement:** a payment rail's callback that `amount_usd` reached `payee_key`;
 * - **tool-receipt:** the counterparty's receipt for one call of one of its tools;
 * - **check:** an independent verifier's pass or fail on an attestation.
 * The format is Bloom's own. A real rail joins by a bridge that checks the rail's own signature (a webhook HMAC, say)
 * and signs the statement.
 */
export const WITNESS_SCHEMA = "bloom-witness/1";
export const KINDS = ["settlement", "tool-receipt", "check"] as const;
export type Kind = (typeof KINDS)[number];
export const ANCHORS = ["intent", "lock", "lease", "attestation"] as const;
export type AnchorKind = (typeof ANCHORS)[number];
/** Which artifacts each kind may point at. */
export const MAY_ANCHOR: Record<Kind, AnchorKind[]> = { settlement: ["intent", "lease", "attestation"], "tool-receipt": ["lock", "lease"], check: ["attestation"] };

export type Facts = { amount_usd: number; payee_key: string } | { tool: string; tool_digest: string; scopes: string[] } | { name: string; result: "pass" | "fail" };
export type Statement = { schema: typeof WITNESS_SCHEMA; kind: Kind; ref: string; anchor: { kind: AnchorKind; hash: string }; observed_at: string; facts: Facts; issuer: { public_key: string }; algs?: string[]; cosigner_keys?: string[]; checker?: { name: string; version: string; sha256: string }; digest: string; signature: string; cosignatures?: string[] };

export class MalformedError extends Error {}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const only = (o: Record<string, unknown>, keys: string[], at: string) => {
  const extra = Object.keys(o).filter((k) => !keys.includes(k));
  if (extra.length) throw new MalformedError(`${at}: unknown field ${extra[0]}`);
};

/** Strict: every field typed, no field unknown, so a statement means one thing. Signature not checked here. */
export function parseStatement(v: unknown): Statement {
  if (!isObj(v) || v.schema !== WITNESS_SCHEMA) throw new MalformedError(`not a ${WITNESS_SCHEMA} statement`);
  only(v, ["schema", "kind", "ref", "anchor", "observed_at", "facts", "issuer", "digest", "signature", ...AGILITY_BODY_FIELDS, ...AGILITY_SEAL_FIELDS], "$");
  if (!KINDS.includes(v.kind as Kind)) throw new MalformedError(`$.kind: one of ${KINDS.join(", ")}`);
  if (typeof v.ref !== "string" || !/^[\x21-\x7e]{1,200}$/.test(v.ref)) throw new MalformedError("$.ref: 1 to 200 printable characters, no spaces");
  const a = v.anchor;
  if (!isObj(a) || !ANCHORS.includes(a.kind as AnchorKind) || !HEX64.test(String(a.hash))) throw new MalformedError(`$.anchor: { kind: ${ANCHORS.join(" | ")}, hash: 64 hex characters }`);
  only(a, ["kind", "hash"], "$.anchor");
  if (Number.isNaN(instant(v.observed_at))) throw new MalformedError("$.observed_at: an ISO time in UTC");
  if (!isObj(v.issuer) || !isPublicKey(v.issuer.public_key)) throw new MalformedError("$.issuer.public_key: an Ed25519 public key (43 base64url characters)");
  only(v.issuer, ["public_key"], "$.issuer");
  const f = v.facts;
  if (!isObj(f)) throw new MalformedError("$.facts: an object");
  if (v.kind === "settlement") {
    only(f, ["amount_usd", "payee_key"], "$.facts");
    if (typeof f.amount_usd !== "number" || !(f.amount_usd > 0) || micro(f.amount_usd) === null) throw new MalformedError("$.facts.amount_usd: more than 0 USD, at most 6 decimals");
    if (!isPublicKey(f.payee_key)) throw new MalformedError("$.facts.payee_key: an Ed25519 public key");
  } else if (v.kind === "tool-receipt") {
    only(f, ["tool", "tool_digest", "scopes"], "$.facts");
    if (typeof f.tool !== "string" || !f.tool || !HEX64.test(String(f.tool_digest)) || !Array.isArray(f.scopes) || f.scopes.some((s) => typeof s !== "string")) throw new MalformedError("$.facts: { tool, tool_digest: 64 hex, scopes: [string] }");
  } else {
    only(f, ["name", "result"], "$.facts");
    if (typeof f.name !== "string" || !f.name || (f.result !== "pass" && f.result !== "fail")) throw new MalformedError('$.facts: { name, result: "pass" | "fail" }');
  }
  if (!HEX64.test(String(v.digest)) || !isSignature(v.signature)) throw new MalformedError("$.digest and $.signature: a 64-hex digest and an Ed25519 signature");
  return v as unknown as Statement;
}

/**
 * The digest matches the content, the signature verifies under the issuer's own key, and any second (post-quantum)
 * signature its algs list names verifies too; an unknown algorithm fails. Who the issuer is, is trust's question.
 */
export function authentic(st: Statement): boolean {
  const { digest, signature, cosignatures: _cosignatures, ...body } = st;
  return hashOf(body) === digest && verifySignature(st.issuer.public_key, digest, signature, WITNESS_DOMAIN) && agilityProblems(st as unknown as Record<string, unknown>, WITNESS_DOMAIN, digest).length === 0;
}

/**
 * What fails when the issuer's post-quantum key is pinned (the counterparty's by its intent, another issuer's by
 * --witness-trust-pq): the statement must name exactly that key in algs and cosigner_keys and cosign with it. An
 * Ed25519-only statement from a pinned issuer is refused as a downgrade. Empty when no pin applies.
 */
export const pinProblems = (st: Statement, pin: Pin | null): string[] => (pin ? agilityProblems(st as unknown as Record<string, unknown>, WITNESS_DOMAIN, st.digest, "optional", pin) : []);

/** The pin for this statement's issuer: the counterparty's from its intent (pq_pin), any other from the pins given. */
export function issuerPin(st: Statement, witnessPins: ReadonlyMap<string, Pin>, counterparty: { key: string | null; pq_pin?: string | null }): Pin | null {
  if (counterparty.key !== null && st.issuer.public_key === counterparty.key) return counterparty.pq_pin ? parsePin(counterparty.pq_pin) : null;
  return witnessPins.get(st.issuer.public_key) ?? null;
}

export const keyOfStatement = (st: Statement): string => witnessKey(st.issuer.public_key, st.kind, st.ref);

export function signStatement(body: Omit<Statement, "schema" | "issuer" | "digest" | "signature" | "algs" | "cosigner_keys" | "checker" | "cosignatures">, signer: KeySigner): Statement {
  const b = { schema: WITNESS_SCHEMA, ...body, issuer: { public_key: signer.publicKey }, ...algFields(signer) };
  const digest = hashOf(b);
  const st = { ...b, digest, signature: signer.sign(digest), ...cosign(signer, WITNESS_DOMAIN, digest) } as Statement;
  parseStatement(st);
  if (!authentic(st)) throw new Error("the statement's signature does not verify under the key it was made with; nothing was written");
  return st;
}

export type TrustProblem = "needs-intent" | "not-counterparty" | "self-witness" | "unpinned";
/**
 * Who may witness what: one rule, applied by `witness add` and by `clear`, so a statement is never RECORDED by one and
 * WITNESS_UNTRUSTED by the other for the same keys. A tool receipt only from the counterparty itself (its key, from
 * the intent); a settlement or a check only from a pinned issuer that is not the counterparty, since a payee cannot
 * witness its own payment.
 */
export function trustProblem(st: Statement, witnessTrust: string[], counterpartyKey: string | null): TrustProblem | null {
  const issuer = st.issuer.public_key;
  if (st.kind === "tool-receipt") return counterpartyKey === null ? "needs-intent" : issuer === counterpartyKey ? null : "not-counterparty";
  if (counterpartyKey !== null && issuer === counterpartyKey) return "self-witness";
  return witnessTrust.includes(issuer) ? null : "unpinned";
}

/** What one chain looks like to its witnesses. authority: the lease if one governs, else the lock. */
export type ChainFacts = {
  anchors: Record<AnchorKind, string | null>;
  counterpartyKey: string;
  /** The counterparty's post-quantum pin from its intent (pq_pin), when it states one. */
  counterpartyPin?: string | null;
  witnessTrust: string[];
  /** --witness-trust-pq: the post-quantum key pinned for a witness issuer. */
  witnessPins?: ReadonlyMap<string, Pin>;
  authority: { tools: IntentTool[]; allowed_scopes: string[]; not_before: string | null; not_after: string | null };
};
export type Outcome = "WITNESS_VERIFIED" | "NOT_THIS_CHAIN" | BlockerCode;
export type Correlation = { outcome: Outcome; detail: string };

/**
 * One statement against one chain, pure and order-free. The first failing rule decides: signature, anchor, trust,
 * window, then the rule of its kind. A statement anchored to no artifact of this chain is about another chain.
 */
export function correlate(st: Statement, c: ChainFacts): Correlation {
  if (!authentic(st)) return { outcome: "CHAIN_BROKEN", detail: "the recorded statement's signature no longer verifies: the ledger was rewritten" };
  const role = (Object.entries(c.anchors) as [AnchorKind, string | null][]).find(([, h]) => h === st.anchor.hash)?.[0];
  if (!role) return { outcome: "NOT_THIS_CHAIN", detail: `anchored to ${st.anchor.hash.slice(0, 12)}, no artifact of this chain` };
  if (role !== st.anchor.kind) return { outcome: "WITNESS_MISMATCH", detail: `its anchor says ${st.anchor.kind} but the hash is this chain's ${role}` };
  if (!MAY_ANCHOR[st.kind].includes(role)) return { outcome: "WITNESS_MISMATCH", detail: `a ${st.kind} cannot anchor to the ${role} (only ${MAY_ANCHOR[st.kind].join(", ")})` };
  const t = trustProblem(st, c.witnessTrust, c.counterpartyKey);
  if (t === "self-witness") return { outcome: "WITNESS_UNTRUSTED", detail: `the counterparty signed this ${st.kind} itself: a ${st.kind} must come from an independent issuer` };
  if (t) return { outcome: "WITNESS_UNTRUSTED", detail: st.kind === "tool-receipt" ? "a tool receipt must be signed by the counterparty's own key" : "its issuer is not in --witness-trust" };
  const pinned = pinProblems(st, issuerPin(st, c.witnessPins ?? new Map(), { key: c.counterpartyKey, pq_pin: c.counterpartyPin ?? null }));
  if (pinned.length) return { outcome: "WITNESS_UNTRUSTED", detail: pinned.join("; ") };
  const w = windowProblem("event", c.authority, instant(st.observed_at));
  if (w) return { outcome: w.code, detail: `observed ${st.observed_at}: ${w.detail}` };
  if (st.kind === "settlement") {
    const f = st.facts as { amount_usd: number; payee_key: string };
    if (f.payee_key !== c.counterpartyKey) return { outcome: "WITNESS_MISMATCH", detail: `${usd(f.amount_usd)} went to ${f.payee_key.slice(0, 12)}…, not to the counterparty ${c.counterpartyKey.slice(0, 12)}…` };
  } else if (st.kind === "tool-receipt") {
    const f = st.facts as { tool: string; tool_digest: string; scopes: string[] };
    const pinned = c.authority.tools.find((t) => t.name === f.tool);
    if (!pinned) return { outcome: "SCOPE_ESCALATION", detail: `${f.tool} is not among the tools the ${c.anchors.lease ? "lease" : "lock"} grants (${c.authority.tools.map((t) => t.name).join(", ")})` };
    if (pinned.digest !== f.tool_digest) return { outcome: "WITNESS_MISMATCH", detail: `${f.tool} ran with definition ${f.tool_digest.slice(0, 12)}, not the pinned ${pinned.digest.slice(0, 12)}` };
    const extra = f.scopes.filter((s) => !c.authority.allowed_scopes.includes(s));
    if (extra.length) return { outcome: "SCOPE_ESCALATION", detail: `${f.tool} used ${extra.join(", ")}, outside ${c.authority.allowed_scopes.join(", ") || "no scopes"}` };
  } else if ((st.facts as { result: string }).result !== "pass") return { outcome: "WITNESS_MISMATCH", detail: `the check ${(st.facts as { name: string }).name} failed` };
  return { outcome: "WITNESS_VERIFIED", detail: "" };
}
