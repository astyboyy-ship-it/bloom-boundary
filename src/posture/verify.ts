import { createHash } from "node:crypto";
import { PROOF_SCHEMA, SEVERITIES, blocks, type Proof } from "./model.ts";
import { agilityProblems, isPinText, type Pin } from "../agility.ts";
import { HEX64, hashOf, isPublicKey, isSignature, PROOF_DOMAIN, proofDigest, verifySignature } from "./proof.ts";

/**
 * `bloom-boundary verify <proof>`: offline, no repository, no network. It checks the shape, that the content still
 * matches the digest, that the signature over the digest holds, that the signer is a pinned key, that every bound
 * artifact beside the proof has the hash the proof names, and that the recorded gate result follows from the
 * recorded findings. A signed PASS with an unapproved blocking finding does not verify.
 *
 * Exit 0 only when all of that holds and the signer is in --trust. Without --trust the integrity checks still run
 * and are reported, but a proof signed by an unpinned key proves only that someone with that key signed it.
 */
export type VerifyResult = { ok: boolean; trusted: boolean; problems: string[]; notes: string[]; signer: string | null; gate: string | null };

/** pins: the post-quantum key pinned for a trusted Ed25519 key (--trust-pq); a pinned signer's proof must carry it and cosign with it. */
export function verifyProof(doc: unknown, trust: string[], readArtifact: (name: string) => Buffer | null, pins: ReadonlyMap<string, Pin> = new Map()): VerifyResult {
  try {
    return check(doc, trust, readArtifact, pins);
  } catch (e) {
    return { ok: false, trusted: false, problems: [`the proof is malformed (${e instanceof Error ? e.message : String(e)})`], notes: [], signer: null, gate: null };
  }
}

function check(doc: unknown, trust: string[], readArtifact: (name: string) => Buffer | null, pins: ReadonlyMap<string, Pin>): VerifyResult {
  const problems: string[] = [];
  const notes: string[] = [];
  const d = doc as Proof;
  if (!d || typeof d !== "object" || d.schema !== PROOF_SCHEMA) return { ok: false, trusted: false, problems: [`not a ${PROOF_SCHEMA} file`], notes, signer: null, gate: null };
  const signer = isPublicKey(d.signer?.public_key) ? d.signer.public_key : null;
  if (!signer) problems.push("signer.public_key is missing or not an Ed25519 public key");
  if (typeof d.digest !== "string" || !HEX64.test(d.digest)) problems.push("digest is missing or malformed");
  else if (proofDigest(d as unknown as Record<string, unknown>) !== d.digest) problems.push("the content does not match the digest: the proof was altered after it was signed");
  if (!isSignature(d.signature)) problems.push("signature is missing or malformed");
  else if (signer && typeof d.digest === "string" && !verifySignature(signer, d.digest, d.signature)) problems.push("the signature does not verify under the signer key");
  else if (typeof d.digest === "string") problems.push(...agilityProblems(d as unknown as Record<string, unknown>, PROOF_DOMAIN, d.digest, "optional", (signer && pins.get(signer)) || null));

  if (!Array.isArray(d.inventory) || hashOf(d.inventory) !== d.inventory_digest) problems.push("inventory_digest does not match the inventory");
  if (d.drift && hashOf(d.drift.changes) !== d.drift.digest) problems.push("drift.digest does not match the recorded changes");
  if (d.epoch !== undefined && !(Number.isInteger(d.epoch) && d.epoch >= 0)) problems.push("the epoch is not a whole number, 0 or more");
  if (d.intent !== undefined && !(d.intent && HEX64.test(d.intent.hash) && isPublicKey(d.intent.public_key) && Array.isArray(d.intent.tools) && d.intent.tools.every((t) => HEX64.test(t?.digest)) && (d.intent.pq_pin === undefined || isPinText(d.intent.pq_pin))))
    problems.push("the intent lock is malformed: it needs the intent hash, the counterparty's Ed25519 key and each pinned tool's digest");

  const threshold = d.gate?.threshold;
  const driftThreshold = d.gate?.drift_threshold ?? null;
  if (!Array.isArray(d.findings) || !SEVERITIES.includes(threshold) || (driftThreshold !== null && !SEVERITIES.includes(driftThreshold))) problems.push("findings or gate thresholds missing");
  else {
    if (!d.drift && driftThreshold !== null) problems.push("a drift threshold is recorded without a baseline");
    const blocking = d.findings.filter((f) => blocks(f, threshold, driftThreshold)).map((f) => `${f.code} ${f.subject}`);
    const result = blocking.length ? "BLOCKED" : "PASS";
    if (d.gate.result !== result) problems.push(`the gate result does not follow from the findings: recorded ${d.gate.result}, the findings give ${result}`);
    if (JSON.stringify([...d.gate.blocking].sort()) !== JSON.stringify(blocking.sort())) problems.push("the recorded blocking list does not match the findings");
    if (d.findings.some((f) => f.blocking !== blocks(f, threshold, driftThreshold))) problems.push("a finding's blocking flag does not match its severity and approval");
  }

  for (const a of Array.isArray(d.artifacts) ? d.artifacts : []) {
    if (typeof a.path !== "string" || !/^[A-Za-z0-9._-]+$/.test(a.path) || a.path.startsWith(".")) {
      problems.push(`artifact path ${JSON.stringify(a.path)} is not a plain file name`);
      continue;
    }
    const bytes = readArtifact(a.path);
    if (!bytes) problems.push(`${a.path} is missing beside the proof`);
    else if (createHash("sha256").update(bytes).digest("hex") !== a.sha256) problems.push(`${a.path} was changed: its sha256 does not match the proof`);
  }

  let trusted = false;
  if (signer && trust.length) {
    trusted = trust.includes(signer);
    if (!trusted) problems.push("signed by a key that is not in --trust");
  } else if (signer) problems.push("the signer is not pinned: pass --trust <public key> (a valid signature from an unknown key proves only that someone with that key signed it)");
  if (d.network?.calls !== 0) notes.push(`the run recorded ${String(d.network?.calls)} blocked network attempts`);
  return { ok: problems.length === 0, trusted, problems, notes, signer, gate: d.gate?.result ?? null };
}
