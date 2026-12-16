import { BLOCKERS, type BlockerCode } from "./codes.ts";
import type { Decision } from "./clear.ts";

/**
 * CLEARING_DECISION.md: the same decision for a person, in thirty seconds. Every sentence is derived from the
 * decision's fields; nothing is in it that the JSON does not hold.
 */
const NEXT: Record<BlockerCode, string> = {
  CHAIN_BROKEN: "Do not rely on these files. Find out who changed them, and issue them again from their source.",
  INTENT_MISMATCH: "Qualify the counterparty again and lock a new boundary to the intent you mean to pay.",
  BOUNDARY_BLOCKED: "Resolve or approve the boundary findings, re-check, and attest again.",
  ATTESTATION_UNPROVEN: "The work did not prove out; the attestation's reasons say why. Nothing is owed for it yet.",
  WITNESS_MISSING: "Nothing to pay yet. Add the witness to the ledger when it arrives, then decide again.",
  WITNESS_MISMATCH: "Stop: a trusted party reports something the chain did not authorize. Investigate before any payment.",
  WITNESS_UNTRUSTED: "Pin the issuer's key with --witness-trust only if it is genuinely the rail or verifier you use; otherwise discard it.",
  SCOPE_ESCALATION: "Something reached past its grant. Do not pay; review the call or the lease.",
  LEASE_EXPIRED: "The authority ran out. Issue a new lease if the work should continue.",
  LEASE_NOT_YET_VALID: "Too early. Decide again inside the lease's window.",
  STALE_EPOCH: "A newer lock epoch revoked this lease. Issue a lease under the lock in force.",
  IDEMPOTENCY_CONFLICT: "One reference, two payloads: a rail error or a double charge. Resolve it with the rail before paying.",
  BUDGET_EXCEEDED: "More authority was handed out under one parent than it holds. Do not pay; revoke the extra leases (a new lock epoch) and issue within the cap.",
  LEASE_UNRECORDED: "Give the ledger the leases were issued into, or issue the lease into it, then decide again.",
  CLAIM_MISSING: "A condition of payment is not proven yet. Get the claim from the product that issues it, at the tier asked, then decide again.",
  CLAIM_REJECTED: "A claim did not survive verification. Do not rely on it; ask its issuer for a fresh one, checked by code you have registered.",
};

const s12 = (h: string | null) => (h ? `\`${h.slice(0, 12)}\`` : "-");
const money = (n: number | null) => (n === null ? "no cap" : `$${n}`);
const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function renderMemo(d: Decision): string {
  const who = d.counterparty ? `\`${d.counterparty.agent_id}\`` : "The counterparty";
  const a = d.authority;
  const headline =
    d.status === "CLEARED"
      ? `${who} may be paid: the work is PROVEN, the boundary held, and ${d.settlement === "CORRELATED_SETTLED" ? `a trusted rail confirmed $${a.settled_usd} of the ${money(a.max_spend_usd)} allowed` : "no settlement was required"}.`
      : d.status === "INVALID"
        ? "Do not pay: an artifact failed its integrity check, so nothing in this chain can be relied on."
        : `Do not pay yet: ${d.blockers.map((b) => b.code).filter((c, i, xs) => xs.indexOf(c) === i).join(", ")}.`;
  const count = (k: string) => d.witnesses.filter((w) => w.kind === k);
  const verified = (k: string) => count(k).filter((w) => w.outcome === "WITNESS_VERIFIED").length;
  const has = (subject: string) => d.blockers.filter((b) => b.subject === subject || b.subject.startsWith(`${subject}:`) || b.subject.startsWith(`${subject} `));
  const state = (subject: string, ok: string) => (has(subject).length ? has(subject).map((b) => b.code).join(", ") : ok);
  const L = [
    `# Clearing decision: ${d.status}`,
    "",
    headline,
    "",
    "| Check | Result | Evidence |",
    "|---|---|---|",
    `| Intent | ${state("intent", "intact")} | ${s12(d.anchors.intent_hash)}${d.counterparty ? ` ${d.counterparty.agent_id}` : ""} |`,
    `| Boundary | ${state("boundary", "PASS, locked to the intent")} | ${s12(d.anchors.boundary_digest)}, lock ${s12(d.anchors.lock_digest)}, epoch ${a.epoch ?? "-"} |`,
    `| Attestation | ${state("attestation", "PROVEN")} | ${s12(d.anchors.attestation_digest)}, final tree ${d.anchors.final_tree ? `\`${d.anchors.final_tree.slice(0, 10)}\`` : "-"} |`,
    `| Lease | ${a.lease_id ? state(`lease:${a.lease_id}`, `${a.lease_id}, valid at ${d.now}`) : "none (the lock governs)"} | ${a.lease_id ? `${s12(d.anchors.lease_digest)}, until ${a.not_after}` : "-"} |`,
    `| Settlement | ${d.settlement} | $${a.settled_usd} of ${money(a.max_spend_usd)}, ${count("settlement").length} statement(s) |`,
    `| Tool receipts | ${verified("tool-receipt")} of ${count("tool-receipt").length} verified | inside ${a.lease_id ? "the lease" : "the lock"} |`,
    `| Checks | ${verified("check")} of ${count("check").length} passed | independent verifiers |`,
    `| Ledger | ${state("ledger", "intact")} | head ${s12(d.anchors.ledger_head)} |`,
    "",
    "## Blockers",
    "",
  ];
  if (!d.blockers.length) L.push("None.");
  for (const b of d.blockers) L.push(`- **${b.code}** (${cell(b.subject)}): ${cell(b.detail)} ${NEXT[b.code]}`);
  L.push(
    "",
    "## Authority for what comes next",
    "",
    a.lease_id
      ? `Lease \`${a.lease_id}\` allows ${a.remaining_usd === null ? "spending without a cap" : `$${a.remaining_usd} more`} until ${a.not_after} (epoch ${a.epoch}). Anything past it needs a new lease from the lock's holder.`
      : `No lease: the lock's own limits govern (${money(a.max_spend_usd)}${a.remaining_usd === null ? "" : `, $${a.remaining_usd} left`}).`,
    "",
    "## How this was decided",
    "",
    `From hashes, Ed25519 signatures, the witness ledger and the clock given (${d.now}): ${d.inspection.inputs.join(", ")}. No prompt, transcript or model output is an input. The same inputs give the same decision, key \`${d.decision_key}\`.`,
    "",
    "This decision checks the Gate attestation as a signed record. `gate verify <attestation> --worktree` recomputes its verdict and says STALE_PROOF if a file changed since.",
    "",
    `Codes: ${d.blockers.length ? d.blockers.map((b) => `${b.code}: ${BLOCKERS[b.code]}`).filter((c, i, xs) => xs.indexOf(c) === i).join("; ") : "none"}.`,
    "",
  );
  return L.join("\n");
}
