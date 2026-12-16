import { canonicalize, meetsRequirements, requirementProblems, verifyClaim, type CheckerEntry, type Requirement, type Status } from "../../vendor/bloom-claim/src/bloom-claim.js";

/**
 * Claims as payment conditions. A clearing decision may require bloom-claim/1 claims (an Exchange settlement inside
 * both mandates, a Gate PROVEN attestation as `tests.pass`, a contract fact from Bloom Ledger, a Boundary posture
 * claim) before it clears. Each claim given is verified with the vendored kernel, which re-runs the registered checker
 * offline; then the kernel's meetsRequirements decides whether every requirement is met by an ADMITTED claim at the
 * tier asked. Nothing here trusts a claim's own verdict.
 *
 * Which checkers are registered is the caller's choice, and it is the trust decision: a claim whose checker is not
 * registered, or whose code hash differs from the registered code, is REJECTED. bloom-boundary does not import other
 * products' code, so their checkers are registered by whoever runs the decision (the library API), not by this repo.
 *
 * Binding to the chain: a requirement's subject_sha256 may name an anchor of this decision instead of a hash,
 * "$attestation", "$intent", "$lock", "$boundary" or "$lease", so a claim about some other deal cannot satisfy it.
 */
export type ClaimConditions = {
  requirements: unknown[];
  claims: unknown[];
  checkers: Map<string, CheckerEntry>;
  context?: Record<string, unknown>;
  /** Pinned claim issuers. Absent or empty: refused, since an unpinned issuer proves only that someone signed. */
  trustedIssuers: string[];
};
export type Anchors = { attestation: string | null; intent: string | null; lock: string | null; boundary: string | null; lease: string | null };
export type ClaimProblem = { code: "CLAIM_MISSING" | "CLAIM_REJECTED"; subject: string; detail: string };
export type ClaimsOutcome = {
  required: unknown[];
  results: { hash: string | null; predicate: string | null; status: Status; verdict: string | null; problems: string[] }[];
  used: string[];
};

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const ANCHOR = /^\$(attestation|intent|lock|boundary|lease)$/;

export function judgeConditions(c: ClaimConditions, anchors: Anchors, now: string): { problems: ClaimProblem[]; outcome: ClaimsOutcome } {
  const problems: ClaimProblem[] = [];
  const trusted = Array.isArray(c.trustedIssuers) ? c.trustedIssuers : [];
  const results = (Array.isArray(c.claims) ? c.claims : []).map((claim) => {
    const r = trusted.length ? verifyClaim(claim, { checkers: c.checkers, context: c.context ?? {}, trustedIssuers: trusted }) : { status: "REJECTED" as Status, problems: ["no claim issuer is pinned: pass the issuers you trust"] };
    const o = isObj(claim) ? claim : {};
    const hash = typeof o.hash === "string" ? o.hash : null;
    const predicate = typeof o.predicate === "string" ? o.predicate : null;
    if (r.status === "REJECTED") problems.push({ code: "CLAIM_REJECTED", subject: `claim:${predicate ?? "?"}:${(hash ?? "").slice(0, 12)}`, detail: r.problems.join("; ") });
    return { claim, hash, predicate, status: r.status, verdict: r.status === "REJECTED" ? null : (typeof o.verdict === "string" ? o.verdict : null), problems: r.problems };
  });

  const required: unknown[] = [];
  const usable: Requirement[] = [];
  for (const [i, req] of (Array.isArray(c.requirements) ? c.requirements : [c.requirements]).entries()) {
    let bound: unknown = req;
    if (isObj(req) && typeof req.subject_sha256 === "string" && req.subject_sha256.startsWith("$")) {
      const m = req.subject_sha256.match(ANCHOR);
      const value = m ? anchors[m[1] as keyof Anchors] : null;
      if (!value) {
        problems.push({ code: "CLAIM_MISSING", subject: `claim:${String(req.predicate)}`, detail: m ? `it is bound to ${req.subject_sha256}, which this chain does not have` : `${req.subject_sha256} is not an anchor ($attestation, $intent, $lock, $boundary, $lease)` });
        required.push(req);
        continue;
      }
      bound = { ...req, subject_sha256: value };
    }
    required.push(bound);
    const bad = requirementProblems(bound);
    if (bad.length) problems.push({ code: "CLAIM_MISSING", subject: `requirement[${i}]`, detail: `not a valid requirement: ${bad.join("; ")}` });
    else usable.push(bound as Requirement);
  }
  const met = meetsRequirements(usable, results.filter((r) => r.hash !== null).map((r) => ({ claim: r.claim as never, status: r.status })), { now });
  for (const m of met.missing) problems.push({ code: "CLAIM_MISSING", subject: `claim:${m.requirement.predicate}`, detail: `${canonicalize(m.requirement)}: ${m.reason}` });
  return { problems, outcome: { required, results: results.map(({ claim: _c, ...r }) => r), used: met.used } };
}
