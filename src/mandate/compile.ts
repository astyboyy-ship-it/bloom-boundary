import { canonicalize, requirementProblems, type Requirement } from "../../vendor/bloom-claim/src/bloom-claim.js";
import { checkerOf } from "../agility.ts";
import { LEASE_REQUEST_SCHEMA, capMicro, instant, issueProblems, micro, type Bounds, type LeaseRequest } from "../authority/lease.ts";
import { hashOf, isPublicKey, sha256Hex } from "../posture/proof.ts";
import { termOf, type Drafter } from "./drafter.ts";
import { ANSWERS_SCHEMA, MANDATE_SCHEMA, PERS, TERMS, isTermId, type Answers, type Draft, type Mandate, type MandateProblem, type Per, type Term } from "./model.ts";
import { renderPlayback } from "./playback.ts";

/**
 * The compiler. Pure: the same answers, text, claims, parent and clock give the same mandate, byte for byte.
 *
 * Who decides what:
 * - **The answers are authoritative.** The walk-away price, the must-keep terms and the signers come from the owner.
 * - **A draft only fills gaps.** It may name the counterparty, the opening price, the band, the tools, the window
 *   and extra claims or terms; where it touches an answer it must agree with it (else DRAFT_CONFLICT). A sentence
 *   it could not read is refused (UNREAD_INTENT), never dropped.
 * - **Code validates the result.** `mandateProblems` checks every limit and every rule, here and again whenever a
 *   signed mandate is verified, so a hand-edited mandate fails even if someone re-signs it.
 */
export class CompileError extends Error {
  readonly problems: MandateProblem[];
  constructor(problems: MandateProblem[]) {
    super(`the mandate was not compiled: ${problems.map((p) => p.code).filter((c, i, xs) => xs.indexOf(c) === i).join(", ")}`);
    this.problems = problems;
  }
}

export type CompileInput = {
  answers: unknown;
  intentText?: string | null;
  requiredClaims?: unknown[];
  /** The lock or lease the mandate's lease must narrow; its integrity is the caller's to check (see mandate/cli.ts). */
  parent?: { schema: string; digest: string; bounds: Bounds; isLease: boolean } | null;
  /** The clock: the window starts here unless the text says otherwise. An ISO time in UTC. */
  now: string;
};

const DEFAULT_WINDOW_DAYS = 30;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const uniqSorted = (xs: string[]) => [...new Set(xs)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
const iso = (ms: number) => new Date(ms).toISOString();
const sameUsd = (a: number, b: number) => capMicro(a) === capMicro(b);
const usdOk = (v: unknown, min = 0): v is number => typeof v === "number" && micro(v) !== null && v >= min;
/** A counterparty is a lower-case host-like name in plain ASCII: what a look-alike spelling cannot be. */
const HOST = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const NAME = /^[A-Za-z0-9_.:-]{1,64}$/;

/** The answers' own shape; any problem is MALFORMED_ANSWERS, BAD_VALUE or UNKNOWN_TERM. */
function readAnswers(v: unknown): { answers: Answers; terms: Term[]; problems: MandateProblem[] } {
  const problems: MandateProblem[] = [];
  const bad = (subject: string, detail: string, code = "MALFORMED_ANSWERS") => problems.push({ code, subject, detail });
  if (!isObj(v) || v.schema !== ANSWERS_SCHEMA) {
    bad("answers", `expected a ${ANSWERS_SCHEMA} record`);
    return { answers: v as Answers, terms: [], problems };
  }
  for (const k of Object.keys(v)) if (!["schema", "walk_away", "must_keep", "signers", "signers_required"].includes(k)) bad(`answers.${k}`, "unknown field");
  const w = v.walk_away;
  if (!isObj(w) || !usdOk(w.amount_usd) || (w.amount_usd as number) <= 0) bad("answers.walk_away", "the walk-away price: { amount_usd: a number of USD above 0 with at most 6 decimals, per }");
  if (!isObj(w) || !PERS.includes(w.per as Per)) bad("answers.walk_away.per", `one of ${PERS.join(", ")}`);
  const terms: Term[] = [];
  if (!Array.isArray(v.must_keep)) bad("answers.must_keep", "a list of terms (an empty list says nothing must be kept)");
  else
    for (const [i, t] of v.must_keep.entries()) {
      if (typeof t === "string") {
        const got = termOf(t);
        if (got) terms.push(got);
        else bad(`answers.must_keep[${i}]`, `"${t}" is not a term the compiler knows (${Object.keys(TERMS).join(", ")})`, "UNKNOWN_TERM");
      } else if (isObj(t) && typeof t.term === "string") {
        if (!isTermId(t.term)) bad(`answers.must_keep[${i}]`, `"${t.term}" is not a term the compiler knows (${Object.keys(TERMS).join(", ")})`, "UNKNOWN_TERM");
        else if (t.value === undefined || t.value === null || (typeof t.value === "number" && Number.isFinite(t.value))) terms.push({ term: t.term, value: (t.value as number | null | undefined) ?? null });
        else bad(`answers.must_keep[${i}]`, `the value of ${t.term} must be a number`, "BAD_VALUE");
      } else bad(`answers.must_keep[${i}]`, "a term id, a phrase, or { term, value }");
    }
  if (!Array.isArray(v.signers) || v.signers.some((s) => !isObj(s) || typeof s.name !== "string" || typeof s.public_key !== "string")) bad("answers.signers", "a list of { name, public_key }");
  if (v.signers_required !== undefined && !Number.isInteger(v.signers_required)) bad("answers.signers_required", "a whole number", "BAD_VALUE");
  return { answers: v as Answers, terms, problems };
}

/** A drafter's output is untrusted input like any other: each field it sets must have the right shape. */
function proposalProblems(p: unknown): MandateProblem[] {
  if (!isObj(p)) return [{ code: "BAD_VALUE", subject: "draft.proposal", detail: "the draft is not an object" }];
  const out: MandateProblem[] = [];
  const bad = (k: string, what: string) => out.push({ code: "BAD_VALUE", subject: `draft.${k}`, detail: `the draft's ${k} must be ${what}` });
  const strs = (v: unknown) => Array.isArray(v) && v.every((x) => typeof x === "string");
  const num = (v: unknown) => typeof v === "number" && Number.isFinite(v);
  const known = ["subject", "cap_usd", "per", "floor_usd", "auto_close", "must_keep", "counterparty_allow", "counterparty_deny", "tools", "scopes", "not_after", "required_claims", "signer_names"];
  for (const k of Object.keys(p)) if (!known.includes(k)) bad(k, "absent: a draft may not set fields the compiler does not know");
  if (p.subject !== undefined && (typeof p.subject !== "string" || p.subject.length > 200)) bad("subject", "a short string");
  for (const k of ["cap_usd", "floor_usd"]) if (p[k] !== undefined && !num(p[k])) bad(k, "a finite number");
  if (p.per !== undefined && !PERS.includes(p.per as Per)) bad("per", PERS.join(", "));
  if (p.auto_close !== undefined && p.auto_close !== null && !(isObj(p.auto_close) && num(p.auto_close.max_usd) && (p.auto_close.min_usd === null || num(p.auto_close.min_usd)))) bad("auto_close", "null or { min_usd, max_usd }");
  if (p.must_keep !== undefined && !(Array.isArray(p.must_keep) && p.must_keep.every((t) => isObj(t) && typeof t.term === "string" && (t.value === null || num(t.value))))) bad("must_keep", "a list of { term, value }");
  for (const k of ["counterparty_allow", "counterparty_deny", "tools", "scopes", "signer_names"]) if (p[k] !== undefined && !strs(p[k])) bad(k, "a list of strings");
  if (p.not_after !== undefined && typeof p.not_after !== "string") bad("not_after", "an ISO time");
  if (p.required_claims !== undefined && !Array.isArray(p.required_claims)) bad("required_claims", "a list of requirements");
  return out;
}

/** Merges a term list: the same term twice with two values is TERM_CONFLICT; the same twice is kept once. */
function mergeTerms(lists: { from: string; terms: Term[] }[], problems: MandateProblem[], code = "TERM_CONFLICT"): Term[] {
  const out = new Map<string, Term & { from: string }>();
  for (const { from, terms } of lists)
    for (const t of terms) {
      const had = out.get(t.term);
      if (had && had.value !== t.value) problems.push({ code, subject: `term:${t.term}`, detail: `${had.from} says ${had.value ?? "(no value)"}, ${from} says ${t.value ?? "(no value)"}` });
      else if (!had) out.set(t.term, { ...t, from });
    }
  return [...out.values()].map(({ term, value }) => ({ term, value })).sort((a, b) => (a.term < b.term ? -1 : 1));
}

const sortRequirements = (rs: Requirement[]): Requirement[] => {
  const seen = new Map<string, Requirement>();
  for (const r of rs) seen.set(canonicalize(r), r);
  return [...seen.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, r]) => r);
};

/** The lease a mandate implies: its tools, scopes and window, with the walk-away price as its spend cap. */
export function leaseOf(m: Pick<Mandate, "price" | "tools" | "allowed_scopes" | "window" | "auto_close" | "counterparty" | "must_keep" | "required_claims" | "signers">, epoch: number): LeaseRequest {
  const id = hashOf({ price: m.price, tools: m.tools, scopes: m.allowed_scopes, window: m.window, band: m.auto_close, cp: m.counterparty, keep: m.must_keep, claims: m.required_claims, signers: m.signers }).slice(0, 16);
  return { schema: LEASE_REQUEST_SCHEMA, lease_id: `mandate-${id}`, tools: m.tools, allowed_scopes: m.allowed_scopes, max_spend_usd: m.price.cap_usd, not_before: m.window.not_before, not_after: m.window.not_after, epoch };
}

/**
 * Every problem with a compiled mandate's limits and rules, from the mandate alone. Run at compile time and again by
 * verifyMandate, so the checks cannot be skipped by editing the file.
 */
export function mandateProblems(m: Mandate, opts: { lease: boolean } = { lease: true }): MandateProblem[] {
  const out: MandateProblem[] = [];
  const add = (code: string, subject: string, detail: string) => out.push({ code, subject, detail });
  const { price, auto_close: band } = m;
  if (!isObj(price) || !PERS.includes(price.per) || price.currency !== "USD") add("BAD_VALUE", "price", "a USD price per year, month or once");
  else {
    if (!usdOk(price.cap_usd) || price.cap_usd <= 0) add("BAD_VALUE", "price.cap_usd", "the walk-away price must be above $0, with at most 6 decimals");
    if (!usdOk(price.floor_usd)) add("BAD_VALUE", "price.floor_usd", "the opening price must be $0 or more, with at most 6 decimals");
    if (usdOk(price.cap_usd) && usdOk(price.floor_usd) && capMicro(price.cap_usd) < capMicro(price.floor_usd))
      add("CAP_BELOW_FLOOR", "price", `the walk-away price $${price.cap_usd} is below the opening price $${price.floor_usd}`);
    if (band !== null) {
      if (!isObj(band) || !usdOk(band.min_usd) || !usdOk(band.max_usd)) add("BAD_VALUE", "auto_close", "the auto-close band: { min_usd, max_usd } in USD");
      else {
        if (capMicro(band.max_usd) > capMicro(price.cap_usd)) add("BAND_OUTSIDE_LIMITS", "auto_close.max_usd", `the band reaches $${band.max_usd}, above the walk-away price $${price.cap_usd}`);
        if (capMicro(band.min_usd) < capMicro(price.floor_usd)) add("BAND_OUTSIDE_LIMITS", "auto_close.min_usd", `the band starts at $${band.min_usd}, below the opening price $${price.floor_usd}`);
        if (capMicro(band.max_usd) < capMicro(price.floor_usd)) add("BAND_OUTSIDE_LIMITS", "auto_close.max_usd", `the band ends at $${band.max_usd}, below the opening price $${price.floor_usd}: it could never apply`);
        if (capMicro(band.min_usd) > capMicro(band.max_usd)) add("BAND_INVERTED", "auto_close", `the band runs from $${band.min_usd} down to $${band.max_usd}`);
      }
    }
  }
  if (!Array.isArray(m.must_keep)) add("BAD_VALUE", "must_keep", "a list of terms");
  else
    for (const [i, t] of m.must_keep.entries()) {
      if (m.must_keep.findIndex((x) => x.term === t.term) !== i) add("TERM_CONFLICT", `term:${String(t.term)}`, "the same term is listed twice");
      if (!isTermId(t.term)) {
        add("UNKNOWN_TERM", `term:${String(t.term)}`, "not a term the compiler knows");
        continue;
      }
      const spec = TERMS[t.term].value;
      if (spec === null && t.value !== null) add("BAD_VALUE", `term:${t.term}`, "this term takes no value");
      if (spec !== null && (typeof t.value !== "number" || !Number.isFinite(t.value) || t.value < spec.min || t.value > spec.max || (spec.whole && !Number.isInteger(t.value))))
        add("BAD_VALUE", `term:${t.term}`, `needs ${spec.whole ? "a whole number" : "a number"} from ${spec.min} to ${spec.max}, not ${String(t.value)}`);
    }
  const cp = m.counterparty;
  if (!isObj(cp) || !Array.isArray(cp.allow) || !Array.isArray(cp.deny)) add("BAD_VALUE", "counterparty", "{ allow: [...], deny: [...] }");
  else {
    if (!cp.allow.length) add("NO_COUNTERPARTY", "counterparty.allow", 'name the vendor, e.g. "Renew Acme CRM with acme.example."');
    for (const n of [...cp.allow, ...cp.deny]) {
      if (typeof n !== "string") add("BAD_VALUE", "counterparty", "names are strings");
      else if (/[^\x00-\x7f]/.test(n)) add("LOOKALIKE_NAME", `counterparty:${n}`, `"${n}" holds a character outside plain ASCII (${[...n].filter((c) => c.charCodeAt(0) > 127).map((c) => `U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")}`).join(", ")})`);
      else if (!HOST.test(n)) add("BAD_VALUE", `counterparty:${n}`, "a lower-case domain-like name, such as acme.example");
    }
    for (const n of cp.allow) if (cp.deny.includes(n)) add("COUNTERPARTY_CONFLICT", `counterparty:${n}`, "it is both allowed and denied");
  }
  for (const [k, xs] of [["tools", m.tools], ["allowed_scopes", m.allowed_scopes]] as const)
    if (!Array.isArray(xs) || xs.some((x) => typeof x !== "string" || !NAME.test(x))) add("BAD_VALUE", k, "names of 1 to 64 letters, digits, dots, dashes, colons or underscores");
  if (!Array.isArray(m.required_claims)) add("BAD_REQUIREMENT", "required_claims", "a list of requirements");
  else
    for (const [i, r] of m.required_claims.entries()) {
      const p = requirementProblems(r);
      if (p.length) add("BAD_REQUIREMENT", `required_claims[${i}]`, p.join("; "));
    }
  if (!Array.isArray(m.signers) || !m.signers.length) add("NO_SIGNER", "signers", "name at least one person who signs, with their Ed25519 public key");
  else {
    const keys = new Set<string>();
    for (const s of m.signers) {
      if (typeof s?.name !== "string" || !s.name.trim() || s.name.length > 128) add("BAD_VALUE", "signers", "every signer has a name");
      if (!isPublicKey(s?.public_key)) add("BAD_SIGNER_KEY", `signer:${String(s?.name)}`, "not an Ed25519 public key (43 base64url characters)");
      else if (keys.has(s.public_key)) add("BAD_SIGNER_KEY", `signer:${s.name}`, "this key is listed twice: one person cannot count as two signers");
      else keys.add(s.public_key);
    }
    if (!Number.isInteger(m.signers_required) || m.signers_required < 1) add("BAD_VALUE", "signers_required", "a whole number, 1 or more");
    else if (m.signers_required > m.signers.length) add("THRESHOLD_TOO_HIGH", "signers_required", `${m.signers_required} must sign, but only ${m.signers.length} ${m.signers.length === 1 ? "is" : "are"} named`);
  }
  const w = m.window;
  if (!isObj(w) || Number.isNaN(instant(w.not_before)) || Number.isNaN(instant(w.not_after)) || instant(w.not_after) <= instant(w.not_before))
    add("WINDOW_INVALID", "window", "two ISO times in UTC, the end after the start");
  // The lease must be exactly what the limits imply: a hand-widened lease inside an honest mandate is refused.
  if (opts.lease && !out.length && (!isObj(m.lease) || canonicalize(m.lease) !== canonicalize(leaseOf(m, Number.isInteger(m.lease.epoch) ? m.lease.epoch : -1)))) add("LEASE_MISMATCH", "lease", "the lease is not the one the mandate's limits imply (cap, tools, scopes, window)");
  return out;
}

/** The hash of everything but the digest: what the owner signs over, playback hash included. */
export const mandateDigest = (m: Omit<Mandate, "digest"> | Mandate): string => {
  const { digest: _d, ...body } = m as Mandate;
  return hashOf(body);
};
/** The playback hash covers the text the owner reads, generated from the mandate's limits alone. */
export const playbackHash = (m: Mandate | Omit<Mandate, "digest" | "playback_sha256">): string => sha256Hex(renderPlayback(m));

/** Compiles answers plus an optional draft into a mandate, or throws CompileError with every problem. */
export function compileMandate(input: CompileInput, draft: Draft | null = null): Mandate {
  const problems: MandateProblem[] = [];
  const now = instant(input.now);
  if (Number.isNaN(now)) throw new CompileError([{ code: "WINDOW_INVALID", subject: "now", detail: "the clock must be an ISO time in UTC" }]);
  const { answers, terms, problems: answerProblems } = readAnswers(input.answers);
  problems.push(...answerProblems);
  if (answerProblems.some((p) => p.code === "MALFORMED_ANSWERS")) throw new CompileError(problems);

  const p = draft?.proposal ?? {};
  problems.push(...proposalProblems(p));
  if (!Array.isArray(input.requiredClaims ?? [])) problems.push({ code: "BAD_REQUIREMENT", subject: "required_claims", detail: "a list of requirements" });
  if (problems.some((x) => x.code === "BAD_VALUE" && x.subject.startsWith("draft.")) || problems.some((x) => x.subject === "required_claims")) throw new CompileError(problems);
  for (const s of draft?.unread ?? []) problems.push({ code: "UNREAD_INTENT", subject: "intent", detail: `could not read: "${s}" (rephrase it, or move it into the answers)` });
  const conflict = (subject: string, detail: string) => problems.push({ code: "DRAFT_CONFLICT", subject, detail });
  const cap = answers.walk_away.amount_usd;
  const per = answers.walk_away.per;
  if (p.cap_usd !== undefined && !sameUsd(p.cap_usd, cap)) conflict("price.cap_usd", `the text says $${p.cap_usd}, the answer says $${cap}`);
  if (p.per !== undefined && p.per !== per) conflict("price.per", `the text says per ${p.per}, the answer says per ${per}`);
  const names = answers.signers.map((s) => s.name.trim().toLowerCase());
  for (const n of p.signer_names ?? []) if (!names.includes(n.trim().toLowerCase())) conflict(`signer:${n}`, `the text says ${n} signs, but ${n} is not among the answered signers (${answers.signers.map((s) => s.name).join(", ") || "none"})`);
  const fromDraft: string[] = [];
  const take = <T>(field: string, v: T | undefined, fallback: T): T => (v === undefined ? fallback : (fromDraft.push(field), v));

  const floor = take("price.floor_usd", p.floor_usd, 0);
  const band = p.auto_close === undefined ? null : p.auto_close === null ? (fromDraft.push("auto_close"), null) : (fromDraft.push("auto_close"), { min_usd: p.auto_close.min_usd ?? floor, max_usd: p.auto_close.max_usd });
  const mustKeep = mergeTerms([{ from: "the answers", terms }], problems);
  const keep = mergeTerms([{ from: "the answers", terms: mustKeep }, { from: "the text", terms: p.must_keep ?? [] }], problems, "DRAFT_CONFLICT");
  if ((p.must_keep ?? []).some((t) => !mustKeep.some((k) => k.term === t.term))) fromDraft.push("must_keep");
  const claims = [...(input.requiredClaims ?? [])] as Requirement[];
  if (p.required_claims?.length) fromDraft.push("required_claims");
  const parentTools = input.parent?.bounds.tools ?? [];
  const tools = uniqSorted(take("tools", p.tools, []));
  // Scopes: as drafted, else exactly the scopes the chosen tools were pinned with under the parent.
  const scopes = uniqSorted(take("allowed_scopes", p.scopes, parentTools.filter((t) => tools.includes(t.name)).flatMap((t) => t.scopes)));
  const notAfter = take("window.not_after", p.not_after, iso(now + DEFAULT_WINDOW_DAYS * 86_400_000));

  const core = {
    schema: MANDATE_SCHEMA,
    subject: take("subject", p.subject, null as string | null),
    price: { currency: "USD" as const, per, floor_usd: floor, cap_usd: cap },
    auto_close: band,
    must_keep: keep,
    counterparty: { allow: uniqSorted(take("counterparty.allow", p.counterparty_allow, [])), deny: uniqSorted(take("counterparty.deny", p.counterparty_deny, [])) },
    tools,
    allowed_scopes: scopes,
    required_claims: sortRequirements([...claims, ...(p.required_claims ?? [])]),
    signers: [...answers.signers].map((s) => ({ name: s.name.trim(), public_key: s.public_key })).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.public_key < b.public_key ? -1 : 1)),
    signers_required: answers.signers_required ?? 1,
    window: { not_before: iso(now), not_after: notAfter },
  };
  // Validate before anything is hashed or signed: a bad value is a refusal with its reason, never a crash.
  const placeholder = { ...core, lease: null as unknown as LeaseRequest, parent: null, provenance: null, compiler: null, playback_sha256: "", digest: "" } as unknown as Mandate;
  problems.push(...mandateProblems(placeholder, { lease: false }));
  const refuse = () => {
    const unique = [...new Map(problems.map((x) => [`${x.code} ${x.subject} ${x.detail}`, x])).values()];
    if (unique.length) throw new CompileError(unique);
  };
  refuse();
  const body = {
    ...core,
    lease: leaseOf(core, input.parent?.bounds.epoch ?? 0),
    parent: input.parent ? { schema: input.parent.schema, digest: input.parent.digest } : null,
    provenance: { drafter: draft?.drafter ?? null, from_draft: uniqSorted(fromDraft), answers_sha256: hashOf(input.answers), intent_text_sha256: input.intentText ? sha256Hex(input.intentText) : null },
    compiler: checkerOf(),
  };
  // The narrowing lease: under a parent, it must keep or shrink every grant (authority/lease.ts decides).
  if (input.parent) for (const x of issueProblems(input.parent.bounds, input.parent.isLease, body.lease, now)) problems.push({ code: x.code, subject: `lease ${x.subject}`, detail: x.detail });
  refuse();
  const withPlayback = { ...body, playback_sha256: playbackHash(body as unknown as Mandate) };
  return { ...withPlayback, digest: mandateDigest(withPlayback as Mandate) } as Mandate;
}

/** Drafts with `drafter` (when there is text) and compiles. The only async step is the drafter's. */
export async function draftAndCompile(input: CompileInput, drafter: Drafter | null): Promise<Mandate> {
  const text = input.intentText?.trim() ? input.intentText : null;
  const draft = text && drafter ? await drafter.draft(text) : null;
  return compileMandate(input, draft);
}
