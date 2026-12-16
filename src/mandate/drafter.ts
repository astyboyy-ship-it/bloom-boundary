import type { Requirement } from "../../vendor/bloom-claim/src/bloom-claim.js";
import { TERMS, isTermId, type Draft, type Per, type Proposal, type Term, type TermId } from "./model.ts";

/**
 * Drafters turn the owner's plain-English intent into a proposal. A drafter only proposes: compile.ts merges the
 * proposal under the owner's answers and validates everything, so a drafter that misreads, or a model that invents a
 * higher price, can at worst get the mandate refused, never signed wider than the owner meant.
 *
 * Shipped here: `ruleDrafter`, deterministic, sentence by sentence, which refuses (UNREAD_INTENT) any sentence it
 * cannot read instead of dropping it; and `stubDrafter`, which returns a fixed proposal and stands in for a model in
 * tests. No model drafter ships, and nothing here calls a model or the network. A model drafter would implement the
 * same interface and be held to the same compiler.
 */
export type Drafter = { readonly id: string; draft(text: string): Draft | Promise<Draft> };

const MONEY = String.raw`\$\s?((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?)\s?(k)?`;
const PER = String.raw`(?:\s+(?:a|per|each)\s+(year|month)|\s+(annually|monthly|once))?`;
const money = (n: string, k: string | undefined): number => Number(n.replace(/,/g, "")) * (k ? 1000 : 1);
const perOf = (a: string | undefined, b: string | undefined): Per | undefined => {
  const w = (a ?? b ?? "").toLowerCase();
  return w === "year" || w === "annually" ? "year" : w === "month" || w === "monthly" ? "month" : w === "once" ? "once" : undefined;
};
/** A list written in prose: "a, b and c", "a and b". */
const listOf = (s: string): string[] =>
  s
    .split(/\s*,\s*(?:and\s+)?|\s+and\s+/i)
    .map((x) => x.trim())
    .filter(Boolean);
const TIER = String.raw`(?:\s+at\s+(?:tier\s+)?(consistent|reconciled|human[ _]reviewed|dual[ _]human)(?:\s+or\s+(?:above|higher))?)?`;

/** The phrases a must-keep term may be written as. Each maps to a term id and reads its value, if it has one. */
const TERM_PHRASES: { re: RegExp; term: TermId; value?: (m: RegExpMatchArray) => number }[] = [
  { re: /^(?:the right to )?terminat(?:e|ion) for convenience$/i, term: "termination_for_convenience" },
  { re: /^(?:a |full )?data export(?: on exit| when (?:the contract|it) ends)?$/i, term: "data_export_on_exit" },
  { re: /^no auto-?renew(?:al)?$/i, term: "no_auto_renewal" },
  { re: /^(?:payment )?net (\d+)(?: days)?(?: or (?:longer|more))?$/i, term: "payment_net_days", value: (m) => Number(m[1]) },
  { re: /^price increases (?:capped )?at (?:most )?(\d+(?:\.\d+)?)%(?: a year)?$/i, term: "price_increase_cap_pct", value: (m) => Number(m[1]) },
  { re: /^(?:an? )?uptime (?:sla |commitment )?of (?:at least )?(\d+(?:\.\d+)?)%$/i, term: "uptime_sla_pct", value: (m) => Number(m[1]) },
  { re: /^(\d+(?:\.\d+)?)% uptime$/i, term: "uptime_sla_pct", value: (m) => Number(m[1]) },
  { re: /^a (?:contract )?term of at most (\d+) months$/i, term: "term_months_max", value: (m) => Number(m[1]) },
];

/** A must-keep phrase or term id as a term, or null when it is neither. */
export function termOf(phrase: string): Term | null {
  const p = phrase.trim();
  if (isTermId(p)) return { term: p, value: null };
  for (const t of TERM_PHRASES) {
    const m = p.match(t.re);
    if (m) return { term: t.term, value: t.value ? t.value(m) : null };
  }
  return null;
}

/** The claims a sentence may require, by phrase. Predicates are the ones Bloom's products issue. */
const CLAIM_PHRASES: { re: RegExp; req: (m: RegExpMatchArray) => Requirement }[] = [
  { re: /^notice period of at most (\d+) days$/i, req: (m) => ({ predicate: "contract.notice_period", value: { lte: Number(m[1]) } }) },
  { re: /^(?:renewal|expiration) date$/i, req: () => ({ predicate: "contract.expiration_date", value: { not_null: true } }) },
  { re: /^auto-?renew(?:al)?(?: clause)?$/i, req: () => ({ predicate: "contract.auto_renew", value: { not_null: true } }) },
  { re: /^(?:passing tests|tests? pass(?:ing)?)$/i, req: () => ({ predicate: "tests.pass", value: { eq: true } }) },
  { re: /^settlement (?:inside|within) both mandates$/i, req: () => ({ predicate: "deal.within_mandates", value: { eq: true } }) },
  { re: /^(?:matching|locked) (?:boundary )?posture$/i, req: () => ({ predicate: "boundary.posture", value: { eq: true } }) },
];

type Rule = (s: string, p: Proposal) => boolean;
const RULES: Rule[] = [
  (s, p) => {
    const m = s.match(/^(?:renew|buy|subscribe to|extend)\s+(.+?)\s+(?:with|from)\s+(\S+)$/i);
    if (!m) return false;
    p.subject = m[1];
    p.counterparty_allow = [...(p.counterparty_allow ?? []), m[2].toLowerCase()];
    return true;
  },
  (s, p) => {
    const m = s.match(new RegExp(String.raw`^(?:walk away (?:above|over)|(?:pay|spend) (?:no more than|at most))\s+${MONEY}${PER}$`, "i"));
    if (!m) return false;
    p.cap_usd = money(m[1], m[2]);
    const per = perOf(m[3], m[4]);
    if (per) p.per = per;
    return true;
  },
  (s, p) => {
    const m = s.match(new RegExp(String.raw`^(?:open|start|aim)\s+(?:at|with)\s+${MONEY}${PER}$`, "i"));
    if (!m) return false;
    p.floor_usd = money(m[1], m[2]);
    return true;
  },
  (s, p) => {
    if (/^(?:never close on its own|nothing closes on its own|always ask (?:a|the) signer)$/i.test(s)) return (p.auto_close = null), true;
    const between = s.match(new RegExp(String.raw`^close on its own between\s+${MONEY}${PER}\s+and\s+${MONEY}${PER}$`, "i"));
    if (between) return (p.auto_close = { min_usd: money(between[1], between[2]), max_usd: money(between[5], between[6]) }), true;
    const upTo = s.match(new RegExp(String.raw`^close on its own (?:up to|at or below)\s+${MONEY}${PER}$`, "i"));
    if (upTo) return (p.auto_close = { min_usd: null, max_usd: money(upTo[1], upTo[2]) }), true;
    return false;
  },
  (s, p) => {
    const m = s.match(/^(?:we )?(?:must )?keep\s+(.+)$/i);
    if (!m) return false;
    const terms = listOf(m[1]).map(termOf);
    if (terms.some((t) => t === null)) return false;
    p.must_keep = [...(p.must_keep ?? []), ...(terms as Term[])];
    return true;
  },
  (s, p) => {
    const m = s.match(/^(?:the agent may )?(?:only )?use (?:only )?(?:the )?tools?\s+(.+)$/i);
    if (!m) return false;
    p.tools = [...(p.tools ?? []), ...listOf(m[1])];
    return true;
  },
  (s, p) => {
    const m = s.match(/^never deal with\s+(.+)$/i);
    if (!m) return false;
    p.counterparty_deny = [...(p.counterparty_deny ?? []), ...listOf(m[1]).map((x) => x.toLowerCase())];
    return true;
  },
  (s, p) => {
    // "by 2027-01-31" includes that whole day: the window ends at the next midnight UTC.
    const m = s.match(/^(?:finish|close|be done|done|settle) by (\d{4}-\d{2}-\d{2})$/i);
    if (!m) return false;
    const t = Date.parse(`${m[1]}T00:00:00Z`);
    if (Number.isNaN(t)) return false;
    p.not_after = new Date(t + 86_400_000).toISOString();
    return true;
  },
  (s, p) => {
    const m = s.match(new RegExp(String.raw`^require (?:a )?verified\s+(.+?)${TIER}$`, "i"));
    if (!m) return false;
    const hit = CLAIM_PHRASES.map((c) => ({ c, mm: m[1].match(c.re) })).find((x) => x.mm);
    if (!hit || !hit.mm) return false;
    const req = hit.c.req(hit.mm);
    if (m[2]) req.min_tier = m[2].toLowerCase().replace(" ", "_") as Requirement["min_tier"];
    p.required_claims = [...(p.required_claims ?? []), req];
    return true;
  },
  (s, p) => {
    const m = s.match(/^(.+?)\s+(?:signs|sign|must sign|approves)$/i);
    if (!m) return false;
    p.signer_names = [...(p.signer_names ?? []), ...listOf(m[1])];
    return true;
  },
];

/** Sentences: split at . ; ! or a new line followed by space, so "$40.50" and "acme.example" stay whole. */
export const sentencesOf = (text: string): string[] =>
  text
    .split(/(?<=[.;!])\s+|\n+/)
    .map((s) => s.trim().replace(/[.;!]+$/, "").replace(/\s+/g, " "))
    .filter(Boolean);

export const ruleDrafter: Drafter = {
  id: "rules/1",
  draft(text: string): Draft {
    const proposal: Proposal = {};
    const unread: string[] = [];
    for (const s of sentencesOf(text)) if (!RULES.some((r) => r(s, proposal))) unread.push(s);
    return { drafter: "rules/1", proposal, unread };
  },
};

/**
 * A drafter that returns the same proposal whatever the text: a stand-in for a model drafter in tests, labelled as a
 * stub. Use it to show that what a model proposes is held to the same compiler as the rules.
 */
export function stubDrafter(proposal: Proposal, id = "stub/1"): Drafter {
  return { id, draft: () => ({ drafter: id, proposal: structuredClone(proposal), unread: [] }) };
}

export const TERM_IDS = Object.keys(TERMS) as TermId[];
