import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as K from "../../vendor/bloom-claim/src/bloom-claim.js";
import { hashOf, HEX64, isPublicKey, isSignature, signerFromPem, verifySignature } from "./proof.ts";
import type { Proof } from "./model.ts";
import { verifyProof } from "./verify.ts";

/**
 * Boundary's checker for bloom-claim/1: "this workspace's agent tool posture still matches the signed lock, and the
 * readers (models) and checkers (code) that produced the deal's claims are the versions the owner locked".
 *
 * Two signed records go in. The lock is a boundary proof made with `packet` (its inventory, controls and intent).
 * The version lock (below) is a small record the same operator signs beside it, pinning which readers and which
 * checkers may be used under that lock. A claim made by a new model, or judged by changed checker code, is then
 * HELD as drift instead of quietly passing: a model upgrade is a decision someone signs, not a side effect.
 *
 * What it cannot see: which model really ran. A reader's id is what the claim that names it says, and a checker's
 * hash is what the claim records; the kernel re-runs registered checkers, so a checker hash that is not the code
 * the verifier registered is REJECTED there, but a reader id is only as honest as the claim's issuer.
 */
export const VERSION_LOCK_SCHEMA = "bloom-boundary-version-lock/1";
export const VERSION_LOCK_DOMAIN = "BLOOM-BOUNDARY-VERSION-LOCK-v1";
export const POSTURE_PREDICATE = "boundary.posture";

export type ReaderPin = { id: string; family: string };
export type CheckerPin = { name: string; version: string; sha256: string };
export type VersionLock = {
  schema: typeof VERSION_LOCK_SCHEMA;
  lock: { digest: string; signer: string };
  readers: ReaderPin[];
  checkers: CheckerPin[];
  issued_at: string;
  signer: { kind: "key-file"; public_key: string };
  digest: string;
  signature: string;
};

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const sameChecker = (a: CheckerPin, b: unknown) => isObj(b) && a.name === b.name && a.version === b.version && a.sha256 === b.sha256;
const sameReader = (a: ReaderPin, b: unknown) => isObj(b) && a.id === b.id && a.family === b.family;
const pinKey = (c: CheckerPin) => `${c.name}@${c.version}:${c.sha256}`;

/** Signs a version lock over a boundary lock proof. The signer is the operator who signed the lock. */
export function makeVersionLock(lock: Proof, pins: { readers: ReaderPin[]; checkers: CheckerPin[] }, pem: string, issuedAt: string): VersionLock {
  const signer = signerFromPem(pem, VERSION_LOCK_DOMAIN);
  // Sorted and de-duplicated, so the same pins always give the same digest.
  const readers = [...new Map(pins.readers.map((r) => [`${r.family}\0${r.id}`, { id: r.id, family: r.family }])).values()].sort((a, b) => `${a.family}\0${a.id}`.localeCompare(`${b.family}\0${b.id}`));
  const checkers = [...new Map(pins.checkers.map((c) => [pinKey(c), { name: c.name, version: c.version, sha256: c.sha256 }])).values()].sort((a, b) => pinKey(a).localeCompare(pinKey(b)));
  const body = { schema: VERSION_LOCK_SCHEMA as typeof VERSION_LOCK_SCHEMA, lock: { digest: lock.digest, signer: lock.signer.public_key }, readers, checkers, issued_at: issuedAt, signer: { kind: "key-file" as const, public_key: signer.publicKey } };
  const digest = hashOf(body);
  return { ...body, digest, signature: signer.sign(digest) };
}

/** Every reason a version lock cannot be relied on, against the operator keys pinned for the posture. */
export function versionLockProblems(doc: unknown, trust: string[]): string[] {
  if (!isObj(doc) || doc.schema !== VERSION_LOCK_SCHEMA) return [`not a ${VERSION_LOCK_SCHEMA} record`];
  const { digest, signature, ...body } = doc;
  const p: string[] = [];
  const signer = isObj(doc.signer) ? doc.signer.public_key : null;
  if (typeof digest !== "string" || !HEX64.test(digest) || hashOf(body) !== digest) p.push("the version lock was altered: its content does not match its digest");
  else if (!isPublicKey(signer) || !isSignature(signature) || !verifySignature(signer, digest, signature, VERSION_LOCK_DOMAIN)) p.push("the version lock's signature does not verify");
  else if (!trust.includes(signer)) p.push("the version lock was signed by a key that is not pinned");
  if (!Array.isArray(doc.readers) || !doc.readers.every((r) => isObj(r) && typeof r.id === "string" && typeof r.family === "string")) p.push("readers must be [{ id, family }]");
  if (!Array.isArray(doc.checkers) || !doc.checkers.every((c) => isObj(c) && typeof c.name === "string" && typeof c.version === "string" && HEX64.test(String(c.sha256)))) p.push("checkers must be [{ name, version, sha256 }]");
  if (!isObj(doc.lock) || !HEX64.test(String(doc.lock.digest))) p.push("the version lock names no boundary lock");
  return p;
}

/**
 * A proof's own integrity and trust, as `verify` checks it. The human-readable packet beside a proof is not part of a
 * claim (a claim carries JSON, not files), so only its absence is set aside: everything the gate result rests on
 * (inventory, controls, findings, intent) is inside the signed digest and still checked.
 */
function proofHolds(doc: unknown, trust: string[]): boolean {
  if (!isObj(doc) || !trust.length) return false;
  const r = verifyProof(doc, trust, () => null);
  const missing = (Array.isArray(doc.artifacts) ? doc.artifacts : []).map((a) => `${String((a as { path?: unknown }).path)} is missing beside the proof`);
  return r.trusted && r.gate === "PASS" && r.problems.every((q) => missing.includes(q));
}

/** The claims a posture claim vouches for: each must be sealed (hash and signature hold), or the check fails. */
const claimsOf = (inputs: Record<string, unknown>): unknown[] => (Array.isArray(inputs.claims) ? inputs.claims : []);

/** What was used: the checker and readers named by each claim, plus any declared in `in_use`, plus the proof's own checker. */
function inUse(inputs: Record<string, unknown>, proof: Record<string, unknown>): { readers: unknown[]; checkers: unknown[] } {
  const declared = isObj(inputs.in_use) ? inputs.in_use : {};
  const readers = [...(Array.isArray(declared.readers) ? declared.readers : [])];
  const checkers = [...(Array.isArray(declared.checkers) ? declared.checkers : [])];
  for (const c of claimsOf(inputs)) {
    if (!isObj(c)) continue;
    checkers.push(c.checker);
    for (const r of Array.isArray(c.readers) ? c.readers : []) readers.push(r);
  }
  // A proof without a recorded checker cannot say which code judged it: that is drift, not a pass.
  checkers.push(proof.checker ?? null);
  return { readers, checkers };
}

// The code that judges, named by a hash over this file and the files it relies on to judge. A verifier registers
// this entry; a claim judged by any other version of this code is REJECTED by the kernel, not trusted by name.
const here = dirname(fileURLToPath(import.meta.url));
const JUDGING = ["posture/claim.ts", "posture/verify.ts", "posture/proof.ts", "posture/model.ts", "agility.ts"];
const sourceHash = K.sha256Hex(JUDGING.map((f) => `${f}\0${K.sha256Hex(readFileSync(join(here, "..", f)))}\n`).join(""));

export const postureChecker: K.CheckerEntry = {
  name: "bloom.boundary.posture",
  version: "1.0.0",
  sha256: sourceHash,
  predicates: [POSTURE_PREDICATE],
  run(claim, context) {
    const trust = Array.isArray(context.postureTrust) ? (context.postureTrust as string[]) : [];
    const inputs = isObj(claim.inputs) ? claim.inputs : {};
    const proof = isObj(inputs.proof) ? inputs.proof : {};
    const lock = isObj(inputs.lock) ? inputs.lock : {};
    const vlock = isObj(inputs.version_lock) ? inputs.version_lock : {};
    const binds = claim.subject?.kind === "boundary-proof" && claim.subject?.sha256 === proof.digest && claim.value === true;
    const sealed = claimsOf(inputs).every((c) => K.sealProblems(c as K.Claim).length === 0);
    const signed = versionLockProblems(vlock, trust).length === 0 && isObj(vlock.lock) && vlock.lock.digest === lock.digest;
    const intent = (d: Record<string, unknown>) => (isObj(d.intent) ? d.intent.hash : null);
    const same = proof.inventory_digest === lock.inventory_digest && hashOf(proof.controls ?? null) === hashOf(lock.controls ?? null) && intent(proof) === intent(lock);
    const used = inUse(inputs, proof);
    const pinnedCheckers = Array.isArray(vlock.checkers) ? (vlock.checkers as CheckerPin[]) : [];
    const pinnedReaders = Array.isArray(vlock.readers) ? (vlock.readers as ReaderPin[]) : [];
    return {
      checks: [
        { id: "lock_verifies", ok: proofHolds(lock, trust) },
        { id: "proof_verifies", ok: proofHolds(proof, trust) },
        { id: "binds_proof", ok: binds },
        { id: "claims_sealed", ok: sealed },
        { id: "versions_signed", ok: signed },
        { id: "posture_drift", ok: same },
        { id: "checker_drift", ok: used.checkers.every((c) => pinnedCheckers.some((p) => sameChecker(p, c))) },
        { id: "reader_drift", ok: used.readers.every((r) => pinnedReaders.some((p) => sameReader(p, r))) },
      ],
    };
  },
};

export type PostureClaimInput = { proof: Proof; lock: Proof; versionLock: VersionLock; claims?: K.Claim[]; inUse?: { readers?: ReaderPin[]; checkers?: CheckerPin[] } };

/** The candidate a posture claim is made from: subject, value, evidence and the inputs the checker replays. */
export function postureCandidate(i: PostureClaimInput): Partial<K.ClaimBody> {
  // Only a reader's id and family are kept: what it proposed belongs to its own claim, not to this one.
  const inUse = i.inUse ? { readers: (i.inUse.readers ?? []).map((r) => ({ id: r.id, family: r.family })), checkers: i.inUse.checkers ?? [] } : undefined;
  return {
    subject: { kind: "boundary-proof", sha256: i.proof.digest },
    predicate: POSTURE_PREDICATE,
    value: true,
    evidence: [{ sha256: i.proof.digest }, { sha256: i.lock.digest }, { sha256: i.versionLock.digest }],
    inputs: JSON.parse(JSON.stringify({ proof: i.proof, lock: i.lock, version_lock: i.versionLock, ...(i.claims?.length && { claims: i.claims }), ...(inUse && { in_use: inUse }) })),
  };
}

/** Judges and seals a posture claim. The checker decides the verdict; the issuer only signs what it decided. */
export function postureClaim(i: PostureClaimInput, trust: string[], issuer: K.Signer, at: string, prev?: string): K.Claim {
  const candidate = postureCandidate(i);
  return K.signClaim({ ...candidate, ...K.judge(postureChecker, candidate, { postureTrust: trust }) } as K.ClaimFields, issuer, { at, ...(prev && { prev }) });
}
