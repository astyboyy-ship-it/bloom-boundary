import { makeFinding } from "./analyze.ts";
import { driftFinding } from "./drift.ts";
import type { Change, Finding, IntentLock } from "./model.ts";
import { HEX64, hashOf, isPublicKey } from "./proof.ts";
import { isPinText } from "../agility.ts";

/**
 * The intent lock. `--intent <qualified-intent.json>` binds the boundary to one counterparty, as Bloom Scout
 * qualified it (a bloom-agent-intent/1 record): its intent hash, its Ed25519 key, its endpoint, its constraints, and
 * the MCP tools it pinned, each by the SHA-256 of its definition. The lock is a block inside the signed proof, not a
 * new artifact, so the proof's digest is the boundary hash Bloom Gate chains.
 *
 * Re-checked against the counterparty's current intent (`diff --baseline <locked proof> --intent <current intent>`):
 * - a tool that was not pinned is DRIFT_ADDED, and a pinned tool asking for more scopes is DRIFT_WIDENED (both high,
 *   so they block at the drift threshold);
 * - a pinned tool whose definition changed in any other way is INTENT_TOOL_CHANGED (critical): a description or schema
 *   edit is how a tool is turned against the caller after review;
 * - a different key, endpoint, agent, source or constraint is INTENT_MISMATCH (critical): not the counterparty that
 *   qualified, or not read from where it qualified.
 * Any lock also checks INTENT_SCOPE_VIOLATION (critical): a tool asking for a scope its own card does not allow.
 *
 * An intent may also state the counterparty's post-quantum key (`postQuantumPin`, ALG:key). The lock then carries it as
 * `pq_pin`, and a tool receipt signed by the counterparty must cosign with that key; another pin is INTENT_MISMATCH.
 *
 * The intent's hash is recomputed here with the same canonical JSON as every Bloom digest, so a hand-edited intent
 * is refused before anything is compared. Anyone can recompute a hash, so what binds is the signed lock: an intent
 * edited and re-hashed no longer matches the hash the lock signed.
 */
export const INTENT_SCHEMA = "bloom-agent-intent/1";
export class IntentError extends Error {}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");
const numOrNull = (v: unknown) => v === null || (typeof v === "number" && Number.isFinite(v) && v >= 0);

export function readIntent(text: string): IntentLock {
  let doc: unknown;
  try {
    doc = JSON.parse(text.replace(/^﻿/, ""));
  } catch {
    throw new IntentError("the intent is not JSON");
  }
  if (!isObj(doc) || doc.schema !== INTENT_SCHEMA) throw new IntentError(`the intent is not a ${INTENT_SCHEMA} record (scout-match discover writes one)`);
  const { intentHash, ...body } = doc;
  if (typeof intentHash !== "string" || !HEX64.test(intentHash) || hashOf(body) !== intentHash) throw new IntentError("the intent was altered: its content does not match its intentHash");
  const c = isObj(doc.constraints) ? doc.constraints : {};
  const tools = Array.isArray(doc.tools) ? doc.tools : [];
  const toolsOk = Array.isArray(doc.tools) && tools.every((t) => isObj(t) && typeof t.name === "string" && typeof t.digest === "string" && HEX64.test(t.digest) && strings(t.scopes));
  const unique = new Set(tools.map((t) => (isObj(t) ? t.name : ""))).size === tools.length;
  if (typeof doc.agentId !== "string" || typeof doc.sourceUri !== "string" || !(doc.endpoint === null || typeof doc.endpoint === "string") || !numOrNull(c.maxSpendUsd) || !numOrNull(c.maxLatencyMs) || !strings(c.allowedScopes) || !toolsOk || !unique)
    throw new IntentError("the intent is malformed (agentId, sourceUri, endpoint, constraints or tools)");
  if (!isPublicKey(doc.ed25519PublicKey)) throw new IntentError("the intent names no Ed25519 key: a boundary locks only to a counterparty whose signed card verified");
  if (doc.postQuantumPin !== undefined && !isPinText(doc.postQuantumPin)) throw new IntentError("the intent's postQuantumPin is not a post-quantum pin (ALG:public-key)");
  return {
    hash: intentHash,
    agent_id: doc.agentId,
    source_uri: doc.sourceUri,
    public_key: doc.ed25519PublicKey,
    endpoint: doc.endpoint as string | null,
    constraints: { max_spend_usd: c.maxSpendUsd as number | null, max_latency_ms: c.maxLatencyMs as number | null, allowed_scopes: [...(c.allowedScopes as string[])] },
    tools: (tools as { name: string; digest: string; scopes: string[] }[]).map((t) => ({ name: t.name, digest: t.digest, scopes: [...t.scopes] })),
    ...(doc.postQuantumPin === undefined ? {} : { pq_pin: doc.postQuantumPin as string }),
  };
}

const subjectOf = (lock: IntentLock, tool?: string) => `intent:${lock.agent_id}${tool === undefined ? "" : `/tool:${tool}`}`;

/** What any lock checks on its own: every pinned tool stays inside the scopes its counterparty declared. */
export function intentFindings(lock: IntentLock): Finding[] {
  const allowed = new Set(lock.constraints.allowed_scopes);
  return lock.tools
    .filter((t) => t.scopes.some((s) => !allowed.has(s)))
    .map((t) =>
      makeFinding("INTENT_SCOPE_VIOLATION", "critical", subjectOf(lock, t.name), `${t.name} asks for ${t.scopes.filter((s) => !allowed.has(s)).join(", ")}, outside the scopes its counterparty declared (${[...allowed].join(", ") || "none"}).`, "Do not call it. Qualify the counterparty again (scout-match discover) and lock a new boundary.", { tool: t, allowed: lock.constraints.allowed_scopes }),
    );
}

/** The locked counterparty against its current intent: the tool changes (recorded as drift) and their findings. */
export function intentDrift(locked: IntentLock, now: IntentLock): { changes: Change[]; findings: Finding[] } {
  const changes: Change[] = [];
  const findings: Finding[] = [];
  // The source is part of the intent hash, so a counterparty read from somewhere else is not the intent that was locked.
  const differs: string[] = (["agent_id", "public_key", "pq_pin", "endpoint", "source_uri"] as const).filter((k) => locked[k] !== now[k]);
  if (hashOf(locked.constraints) !== hashOf(now.constraints)) differs.push("constraints");
  if (differs.length)
    findings.push(makeFinding("INTENT_MISMATCH", "critical", subjectOf(locked), `This is not the counterparty the boundary was locked to: its ${differs.join(", ")} changed (intent ${now.hash.slice(0, 12)}, locked ${locked.hash.slice(0, 12)}).`, "Stop the session. Qualify the counterparty again and lock a new boundary to it.", { locked: locked.hash, now: now.hash, differs }));
  const before = new Map(locked.tools.map((t) => [t.name, t]));
  const after = new Set(now.tools.map((t) => t.name));
  for (const t of now.tools) {
    const b = before.get(t.name);
    const subject = subjectOf(locked, t.name);
    let c: Change | null = null;
    if (!b) c = { change: "added", subject, after: { scopes: t.scopes, digest: t.digest } };
    else if (t.scopes.some((s) => !b.scopes.includes(s))) c = { change: "widened", subject, before: b.scopes, after: t.scopes };
    else if (t.digest !== b.digest) {
      changes.push({ change: "changed", subject, before: b.digest, after: t.digest });
      findings.push(makeFinding("INTENT_TOOL_CHANGED", "critical", subject, `${t.name} is pinned, but its definition changed (digest ${t.digest.slice(0, 12)}, pinned ${b.digest.slice(0, 12)}): its description, schema or annotations are not what was reviewed.`, "Do not call it. Review the new definition, then qualify and lock again.", { before: b.digest, after: t.digest }));
    }
    if (c) {
      changes.push(c);
      findings.push(driftFinding(c));
    }
  }
  for (const b of locked.tools)
    if (!after.has(b.name)) {
      const c: Change = { change: "removed", subject: subjectOf(locked, b.name), before: { scopes: b.scopes } };
      changes.push(c);
      findings.push(driftFinding(c));
    }
  return { changes, findings };
}
