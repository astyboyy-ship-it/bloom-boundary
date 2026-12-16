import type { Requirement } from "../../vendor/bloom-claim/src/bloom-claim.js";
import { TERMS, isTermId, type Mandate, type Term } from "./model.ts";

/**
 * The plain-English playback the owner reads before signing. It is generated from the compiled mandate's own fields,
 * never from the intent text, so what the owner reads is what the agent is held to: if the compiler had read the
 * text differently, the playback would say so. Every limit appears: the price range, the band, the window, the
 * lease's cap, tools and scopes, the counterparties, every term, every claim and every signer.
 *
 * Deterministic: no clock, no locale. Its SHA-256 is sealed in the mandate (playback_sha256) and re-checked on verify.
 */
type Playable = Pick<Mandate, "subject" | "price" | "auto_close" | "must_keep" | "counterparty" | "tools" | "allowed_scopes" | "required_claims" | "signers" | "signers_required" | "window" | "lease" | "parent">;

/** $48,000 or $48,000.5 written out: thousands separated, no rounding of what was sealed. */
export function dollars(n: number): string {
  const [whole, frac] = String(n).split(".");
  return `$${whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",")}${frac ? `.${frac}` : ""}`;
}
const perWord = (per: Mandate["price"]["per"]) => (per === "once" ? " (one payment)" : ` a ${per}`);
const join = (xs: string[]) => (xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`);
const tierWord = (t: string) => t.replace("_", " ");
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

export function sayTerm(t: Term): string {
  if (!isTermId(t.term)) return `an unknown term "${String(t.term)}"`;
  const spec = TERMS[t.term];
  return spec.value === null ? (spec.say as () => string)() : (spec.say as (v: number) => string)(t.value as number);
}

export function sayRequirement(r: Requirement): string {
  const v = r.value as Record<string, unknown> | undefined;
  const test = !v
    ? "is present"
    : "eq" in v
      ? `is ${JSON.stringify(v.eq)}`
      : "in" in v
        ? `is one of ${JSON.stringify(v.in)}`
        : "lte" in v
          ? `is at most ${String(v.lte)}${r.predicate.endsWith("_period") ? " days" : ""}`
          : "gte" in v
            ? `is at least ${String(v.gte)}${r.predicate.endsWith("_period") ? " days" : ""}`
            : "after" in v
              ? `is after ${String(v.after)}`
              : "before" in v
                ? `is before ${String(v.before)}`
                : "is stated (not null)";
  return `a claim that ${r.predicate} ${test}${r.subject_sha256 ? ` for subject ${r.subject_sha256.slice(0, 12)}` : ""}, admitted at tier ${tierWord(r.min_tier ?? "consistent")} or above`;
}

export function renderPlayback(m: Playable): string {
  const p = m.price;
  const lines: string[] = [];
  lines.push(`Mandate${m.subject ? ` for: ${m.subject}` : ""}`);
  lines.push("");
  lines.push(`1. Price. The agent offers no less than ${dollars(p.floor_usd)}${perWord(p.per)} to open, and never agrees to more than ${dollars(p.cap_usd)}${perWord(p.per)} (the walk-away price).`);
  lines.push(
    m.auto_close
      ? `2. Closing on its own. A deal from ${dollars(m.auto_close.min_usd)} to ${dollars(m.auto_close.max_usd)}${perWord(p.per)} closes without a person, but only if every term in 4 is kept and every claim in 5 is verified. Anything else waits for the signers in 8.`
      : "2. Closing on its own. Nothing closes on its own: every deal waits for the signers in 8.",
  );
  lines.push(`3. Who the agent deals with. Only ${join(m.counterparty.allow)}.${m.counterparty.deny.length ? ` Never ${join(m.counterparty.deny)}.` : ""}`);
  lines.push(m.must_keep.length ? `4. Terms that must be kept. ${m.must_keep.map((t) => `${cap(sayTerm(t))}.`).join(" ")}` : "4. Terms that must be kept. None were named.");
  lines.push(m.required_claims.length ? `5. Verified claims required before paying. ${m.required_claims.map((r) => `${cap(sayRequirement(r))}.`).join(" ")}` : "5. Verified claims required before paying. None.");
  lines.push(`6. What the agent may use. ${m.tools.length ? `Tools: ${join(m.tools)}.` : "No tools."} ${m.allowed_scopes.length ? `Scopes: ${join(m.allowed_scopes)}.` : "No scopes."}`);
  lines.push(
    `7. Authority. A lease (${m.lease.lease_id}) of at most ${dollars(m.lease.max_spend_usd)} in total, from ${m.window.not_before} up to (not including) ${m.window.not_after}, epoch ${m.lease.epoch}${m.parent ? `, narrowing ${m.parent.schema === "bloom-boundary-lease/1" ? "lease" : "lock"} ${m.parent.digest.slice(0, 16)}` : ", not yet issued under a lock"}.`,
  );
  lines.push(`8. Who signs. ${m.signers.map((s) => `${s.name} (key ${s.public_key})`).join("; ")}. ${m.signers_required} of ${m.signers.length} must confirm any deal outside 2. Agents never sign.`);
  lines.push("");
  lines.push("This text was generated from the compiled mandate, not from what was typed. Sign only if it says what you meant.");
  return `${lines.join("\n")}\n`;
}
