import { makeFinding } from "./analyze.ts";
import { GATING_ORDER, PROOF_SCHEMA, STATUS_ORDER, type Change, type Control, type Drift, type Entity, type Finding, type Proof } from "./model.ts";
import { agilityProblems, type Pin } from "../agility.ts";
import { HEX64, hashOf, PROOF_DOMAIN, proofDigest, verifySignature } from "./proof.ts";

/**
 * Drift against a baseline: an earlier `boundary-proof.json`. The baseline is checked before it is trusted: a
 * baseline whose digest or signature does not hold is refused, since editing the baseline is the easiest way to
 * hide drift. With --trust, its signer must also be one of those keys.
 */
export class BaselineError extends Error {}

export function readBaseline(text: string, trust: string[], pins: ReadonlyMap<string, Pin> = new Map()): { proof: Proof; notes: string[] } {
  let doc: Proof;
  try {
    doc = JSON.parse(text) as Proof;
  } catch {
    throw new BaselineError("the baseline is not JSON");
  }
  if (!doc || doc.schema !== PROOF_SCHEMA) throw new BaselineError(`the baseline is not a ${PROOF_SCHEMA} file (write one with bloom-boundary packet)`);
  if (typeof doc.digest !== "string" || !HEX64.test(doc.digest) || proofDigest(doc as unknown as Record<string, unknown>) !== doc.digest) throw new BaselineError("the baseline was altered: its content does not match its digest");
  if (!verifySignature(doc.signer?.public_key, doc.digest, doc.signature)) throw new BaselineError("the baseline's signature does not verify");
  const agility = agilityProblems(doc as unknown as Record<string, unknown>, PROOF_DOMAIN, doc.digest, "optional", pins.get(doc.signer.public_key) ?? null);
  if (agility.length) throw new BaselineError(`the baseline's signatures do not hold: ${agility.join("; ")}`);
  if (!Array.isArray(doc.inventory) || !Array.isArray(doc.controls) || !Array.isArray(doc.findings)) throw new BaselineError("the baseline has no inventory, controls or findings");
  const notes: string[] = [];
  if (trust.length && !trust.includes(doc.signer.public_key)) throw new BaselineError("the baseline was signed by a key that is not in --trust");
  if (!trust.length) notes.push("the baseline's signature holds, but its signer is not pinned (pass --trust <public key>)");
  return { proof: doc, notes };
}

const caps = (e: Entity) => new Set(e.capabilities);

export function diffAgainst(base: Proof, inventory: Entity[], controls: Control[]): Drift {
  const changes: Change[] = [];
  const before = new Map(base.inventory.map((e) => [e.id, e]));
  const now = new Map(inventory.map((e) => [e.id, e]));
  for (const e of inventory) {
    const b = before.get(e.id);
    if (!b) {
      changes.push({ change: "added", subject: e.id, after: { capabilities: e.capabilities, gating: e.gating, digest: e.digest } });
      continue;
    }
    const widened = [...caps(e)].filter((c) => !caps(b).has(c));
    if (widened.length) changes.push({ change: "widened", subject: e.id, before: b.capabilities, after: e.capabilities });
    if (GATING_ORDER[e.gating] < GATING_ORDER[b.gating]) changes.push({ change: "gating_weakened", subject: e.id, before: b.gating, after: e.gating });
    const origin = (x: Entity) => `${x.program ?? ""} ${x.package ?? ""}`;
    if ((b.endpoint_host ?? null) !== (e.endpoint_host ?? null)) changes.push({ change: "endpoint_changed", subject: e.id, before: b.endpoint_host ?? null, after: e.endpoint_host ?? null });
    else if (origin(b) !== origin(e)) changes.push({ change: "package_changed", subject: e.id, before: origin(b).trim(), after: origin(e).trim() });
    else if (b.digest !== e.digest && !widened.length && GATING_ORDER[e.gating] >= GATING_ORDER[b.gating]) changes.push({ change: "changed", subject: e.id, before: b.digest, after: e.digest });
  }
  for (const b of base.inventory) if (!now.has(b.id)) changes.push({ change: "removed", subject: b.id, before: { capabilities: b.capabilities, gating: b.gating } });
  const ctl = new Map(base.controls.map((c) => [`${c.client}:${c.id}`, c]));
  for (const c of controls) {
    const b = ctl.get(`${c.client}:${c.id}`);
    if (b && STATUS_ORDER[c.status] < STATUS_ORDER[b.status]) changes.push({ change: "control_weakened", subject: `control:${c.client}:${c.id}`, before: b.status, after: c.status });
  }
  return { baseline_digest: base.digest, baseline_issued_at: base.issued_at, changes, digest: hashOf(changes) };
}

const DRIFT: Record<Change["change"], { code: string; severity: Finding["severity"]; say: (c: Change) => string; fix: string }> = {
  added: { code: "DRIFT_ADDED", severity: "high", say: (c) => `${c.subject} is new since the baseline.`, fix: "Review it, then approve the finding or remove it." },
  removed: { code: "DRIFT_REMOVED", severity: "info", say: (c) => `${c.subject} was removed since the baseline.`, fix: "-" },
  widened: { code: "DRIFT_WIDENED", severity: "high", say: (c) => `${c.subject} can now do more: ${JSON.stringify(c.before)} became ${JSON.stringify(c.after)}.`, fix: "Review the new capabilities, then approve the finding or narrow them." },
  gating_weakened: { code: "DRIFT_GATING_WEAKENED", severity: "high", say: (c) => `${c.subject} needs less approval than before: ${String(c.before)} became ${String(c.after)}.`, fix: "Restore the gating, or approve the finding." },
  endpoint_changed: { code: "DRIFT_ENDPOINT_CHANGED", severity: "high", say: (c) => `${c.subject} now talks to ${String(c.after)} instead of ${String(c.before)}.`, fix: "Confirm the new endpoint's operator, then approve the finding." },
  package_changed: { code: "DRIFT_PACKAGE_CHANGED", severity: "high", say: (c) => `${c.subject} keeps its name but now runs ${String(c.after)} instead of ${String(c.before)}.`, fix: "Confirm the new package or program is the one you meant, then approve the finding." },
  changed: { code: "DRIFT_CHANGED", severity: "medium", say: (c) => `${c.subject}'s definition changed (command, arguments, environment or matcher).`, fix: "Review the change, then approve the finding." },
  control_weakened: { code: "DRIFT_CONTROL_WEAKENED", severity: "high", say: (c) => `${c.subject} went from ${String(c.before)} to ${String(c.after)}.`, fix: "Restore the control, or approve the finding." },
};

export const driftFinding = (c: Change): Finding => makeFinding(DRIFT[c.change].code, DRIFT[c.change].severity, c.subject, DRIFT[c.change].say(c), DRIFT[c.change].fix, c);
export const driftFindings = (d: Drift): Finding[] => d.changes.map(driftFinding);

/** Marks the findings the baseline did not have. */
export const markNew = (findings: Finding[], base: Proof): Finding[] => {
  const had = new Set(base.findings.map((f) => `${f.code} ${f.subject}`));
  return findings.map((f) => ({ ...f, new: !had.has(`${f.code} ${f.subject}`) }));
};
