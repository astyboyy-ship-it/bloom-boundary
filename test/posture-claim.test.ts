import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import * as K from "../vendor/bloom-claim/src/bloom-claim.js";
import { contractChecker } from "../vendor/bloom-claim/src/contract-checks.js";
import { checkerOf } from "../src/agility.ts";
import { decide } from "../src/authority/clear.ts";
import type { Proof } from "../src/posture/model.ts";
import { hashOf, newKeyPem, PROOF_DOMAIN, proofDigest, signerFromPem } from "../src/posture/proof.ts";
import { makeVersionLock, postureCandidate, postureChecker, postureClaim, versionLockProblems, type PostureClaimInput } from "../src/posture/claim.ts";

/**
 * B4: the posture claim. A boundary lock plus a signed version lock (which readers and which checkers may be used
 * under it); a claim made by a new model or judged by changed code is HELD as drift. Proofs are real `packet`
 * output; the deal's other claims are the vendored kernel's own conformance vectors (synthetic contract text).
 */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
const V = JSON.parse(readFileSync(join(KIT, "vendor", "bloom-claim", "vectors", "vectors.json"), "utf8"));
const vector = (name: string): K.Claim => V.vectors.find((v: { name: string }) => v.name === name).claim;
const AGREED = vector("notice period, two families agree"); // readers rules/rules and model-a/family-a
const NEW_MODEL = vector("a third family disagrees"); // adds model-b/family-b
const AT = "2026-12-09T12:50:00.000Z";

const op = newKeyPem();
const cp = newKeyPem();
const def = (name: string, scopes: string[]) => ({ name, description: `${name} does one thing.`, inputSchema: { type: "object" }, _meta: { "ai.bloom/scopes": scopes } });
const TOOLS = [def("quote", ["quote:read"])];
const intentOf = (maxSpendUsd: number) => {
  const body = { schema: "bloom-agent-intent/1", agentId: "vendor.sellers.example", name: "vendor", sourceUri: "file:cards/vendor.agent-card.json", sourceKind: "a2a-card", endpoint: "https://vendor.sellers.example/a2a", capabilities: ["quote"], tools: TOOLS.map((d) => ({ name: d.name, digest: hashOf(d), scopes: d._meta["ai.bloom/scopes"] })), constraints: { maxSpendUsd, maxLatencyMs: 800, allowedScopes: ["quote:read"] }, ed25519PublicKey: cp.publicKey };
  return { ...body, intentHash: hashOf(body) };
};
const INTENT = intentOf(0.06);

const home = mkdtempSync(join(tmpdir(), "bb-posture-claim-"));
mkdirSync(join(home, "ws"));
writeFileSync(join(home, "op.pem"), op.pem);
writeFileSync(join(home, "q.json"), JSON.stringify(INTENT));
writeFileSync(join(home, "q2.json"), JSON.stringify(intentOf(0.5)));
const run = (args: string[]) => spawnSync(process.execPath, [BIN, ...args], { cwd: home, env: { ...process.env, BLOOM_BOUNDARY_HOME: home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
assert.equal(run(["packet", "--intent", "q.json", "--key", "op.pem", "--out", "lock", "--now", "2026-12-09T12:00:00Z"]).status, 0);
assert.equal(run(["packet", "--baseline", "lock/boundary-proof.json", "--trust", op.publicKey, "--intent", "q.json", "--key", "op.pem", "--out", "recheck", "--now", "2026-12-09T12:30:00Z"]).status, 0);
assert.equal(run(["packet", "--intent", "q2.json", "--key", "op.pem", "--out", "other", "--now", "2026-12-09T12:31:00Z"]).status, 0);
const proofIn = (dir: string): Proof => JSON.parse(readFileSync(join(home, dir, "boundary-proof.json"), "utf8"));
const LOCK = proofIn("lock");
const RECHECK = proofIn("recheck");
const OTHER = proofIn("other");

const PINS = { readers: [{ id: "rules", family: "rules" }, { id: "model-a", family: "family-a" }], checkers: [checkerOf(), V.checker] };
const VLOCK = makeVersionLock(LOCK, PINS, op.pem, "2026-12-09T12:01:00Z");
const issuer = K.signerFromPem(op.pem);
const TRUST = [op.publicKey];
const base = (over: Partial<PostureClaimInput> = {}): PostureClaimInput => ({ proof: RECHECK, lock: LOCK, versionLock: VLOCK, claims: [AGREED], ...over });
const verdictOf = (over: Partial<PostureClaimInput> = {}, trust = TRUST) => postureClaim(base(over), trust, issuer, AT).verdict;
const verify = (c: K.Claim, trust = TRUST) => K.verifyClaim(c, { checkers: K.registry(postureChecker), context: { postureTrust: trust }, trustedIssuers: TRUST });

test("posture matching the lock, with the locked readers and checkers: ADMITTED, and the kernel re-runs it to the same verdict", () => {
  assert.equal(K.verifyClaim(AGREED, { checkers: K.registry(contractChecker), context: { sources: Object.fromEntries(Object.entries(V.sources).map(([k, pages]) => [k, { pages }])) } }).status, "ADMITTED", "the vector claim itself is sound");
  assert.deepEqual(versionLockProblems(VLOCK, TRUST), []);
  const c = postureClaim(base(), TRUST, issuer, AT);
  assert.equal(c.verdict, "ADMITTED", JSON.stringify(c.checks));
  assert.equal(c.subject.sha256, RECHECK.digest);
  assert.equal(verify(c).status, "ADMITTED");
  assert.equal(postureClaim(base({ proof: LOCK }), TRUST, issuer, AT).verdict, "ADMITTED", "the lock matches itself");
});

test("a changed model is drift: a claim read by a reader the version lock does not pin is HELD:reader_drift", () => {
  assert.equal(verdictOf({ claims: [AGREED, NEW_MODEL] }), "HELD:reader_drift");
  // The same model id under another family, or one declared as in use without a claim, is drift too.
  const renamed = { ...PINS, readers: [{ id: "rules", family: "rules" }, { id: "model-a", family: "family-b" }] };
  assert.equal(verdictOf({ versionLock: makeVersionLock(LOCK, renamed, op.pem, "2026-12-09T12:02:00Z") }), "HELD:reader_drift");
  assert.equal(verdictOf({ inUse: { readers: [{ id: "model-a-2027-01", family: "family-a" }] } }), "HELD:reader_drift");
  // Signing the new model into a new version lock is how an upgrade is accepted.
  const upgraded = makeVersionLock(LOCK, { ...PINS, readers: [...PINS.readers, { id: "model-b", family: "family-b" }] }, op.pem, "2026-12-09T12:03:00Z");
  assert.equal(verdictOf({ claims: [AGREED, NEW_MODEL], versionLock: upgraded }), "ADMITTED");
});

test("a changed checker version is drift: other code, another version or a changed Boundary build is HELD:checker_drift", () => {
  assert.equal(verdictOf({ inUse: { checkers: [{ ...V.checker, version: "1.0.1" }] } }), "HELD:checker_drift");
  assert.equal(verdictOf({ inUse: { checkers: [{ ...V.checker, sha256: "f".repeat(64) }] } }), "HELD:checker_drift");
  // The version lock pinned an older Boundary build than the one that made the proof.
  const older = makeVersionLock(LOCK, { ...PINS, checkers: [{ ...checkerOf(), sha256: "0".repeat(64) }, V.checker] }, op.pem, "2026-12-09T12:04:00Z");
  assert.equal(verdictOf({ versionLock: older }), "HELD:checker_drift");
  // A proof that records no checker cannot say which code judged it: drift, not a pass.
  const { checker: _c, digest: _d, signature: _s, ...rest } = RECHECK as Proof & Record<string, unknown>;
  const digest = proofDigest(rest as Record<string, unknown>);
  const bare = { ...rest, digest, signature: signerFromPem(op.pem, PROOF_DOMAIN).sign(digest) } as unknown as Proof;
  assert.equal(verdictOf({ proof: bare }), "HELD:checker_drift");
});

test("a posture that is not the locked one is HELD:posture_drift, even when it is signed and its own gate passed", () => {
  assert.equal(OTHER.gate.result, "PASS");
  assert.equal(verdictOf({ proof: OTHER }), "HELD:posture_drift");
});

test("the version lock must be the operator's, over this lock, and unedited: otherwise HELD:versions_signed", () => {
  const stranger = newKeyPem();
  assert.equal(verdictOf({ versionLock: makeVersionLock(LOCK, PINS, stranger.pem, "2026-12-09T12:05:00Z") }), "HELD:versions_signed");
  assert.equal(verdictOf({ versionLock: makeVersionLock(OTHER, PINS, op.pem, "2026-12-09T12:05:00Z") }), "HELD:versions_signed");
  const widened = { ...VLOCK, readers: [...VLOCK.readers, { id: "model-b", family: "family-b" }] };
  assert.match(versionLockProblems(widened, TRUST).join(), /altered/);
  assert.equal(verdictOf({ claims: [AGREED, NEW_MODEL], versionLock: widened }), "HELD:versions_signed", "adding a model without signing does not accept it");
});

test("the proofs must verify under the pinned operator key, the claim must be about this proof, and the claims it vouches for must be sealed", () => {
  assert.equal(verdictOf({}, [newKeyPem().publicKey]), "HELD:lock_verifies");
  assert.equal(verdictOf({}, []), "HELD:lock_verifies", "no pinned operator: nothing verifies");
  const edited = { ...RECHECK, epoch: 7 } as Proof;
  assert.equal(verdictOf({ proof: edited }), "HELD:proof_verifies");
  const about = postureCandidate(base());
  const other = { ...about, subject: { kind: "boundary-proof", sha256: OTHER.digest } };
  assert.equal(K.judge(postureChecker, other, { postureTrust: TRUST }).verdict, "HELD:binds_proof");
  // A vouched-for claim whose readers were edited after sealing: the edit is caught, not judged.
  const forged = { ...NEW_MODEL, readers: AGREED.readers };
  assert.equal(verdictOf({ claims: [forged] }), "HELD:claims_sealed");
});

test("an issuer that seals ADMITTED over drift is REJECTED by the kernel, and a changed checker hash is not this code", () => {
  const candidate = postureCandidate(base({ claims: [AGREED, NEW_MODEL] }));
  const checks = ["lock_verifies", "proof_verifies", "binds_proof", "claims_sealed", "versions_signed", "posture_drift", "checker_drift", "reader_drift"].map((id) => ({ id, ok: true }));
  const pin = { name: postureChecker.name, version: postureChecker.version, sha256: postureChecker.sha256 };
  const lie = K.signClaim({ ...candidate, checker: pin, checks, verdict: "ADMITTED", tier: "consistent" } as K.ClaimFields, issuer, { at: AT });
  const r = verify(lie);
  assert.equal(r.status, "REJECTED");
  assert.match(r.problems.join(), /re-run verdict HELD:reader_drift/);
  const elsewhere = K.signClaim({ ...postureClaim(base(), TRUST, issuer, AT), checker: { ...pin, sha256: "a".repeat(64) } } as unknown as K.ClaimFields, issuer, { at: AT });
  assert.equal(verify(elsewhere).status, "REJECTED");
});

test("as a condition of payment: clear requires boundary.posture on this chain's own boundary, and a changed model stops payment", () => {
  const ATT_BODY = { schema: "bloom-gate-attestation/1", subject: { base: { ref: "main", tree: "b".repeat(40), commit: null }, target: { ref: "working tree", tree: "a".repeat(40), commit: null }, run_tree: "c".repeat(40) }, chain: { intent_hash: INTENT.intentHash, boundary: { digest: RECHECK.digest, signer: op.publicKey, gate: "PASS", intent_hash: INTENT.intentHash, baseline_digest: "d".repeat(64) }, final_tree: "a".repeat(40) }, inspection: { mode: "zero-thought-deterministic", reasoning_tokens_inspected: 0, inputs: ["git-trees"] }, verdict: "PROVEN", reasons: [], signer: { kind: "key-file", label: "key file held by the operator", public_key: op.publicKey } };
  const att = { ...ATT_BODY, digest: hashOf(ATT_BODY), signature: signerFromPem(op.pem, "BLOOM-GATE-ATTESTATION-v1").sign(hashOf(ATT_BODY)) };
  const reader = (name: string) => {
    try {
      return readFileSync(join(home, "recheck", name));
    } catch {
      return null;
    }
  };
  const clear = (claims: K.Claim[]) =>
    decide({ intentText: JSON.stringify(INTENT), boundary: RECHECK, readBoundaryArtifact: reader, attestation: att, lease: null, ledgerText: null, trust: TRUST, gateTrust: TRUST, witnessTrust: [], require: [], now: "2026-12-09T12:55:00Z", claimConditions: { requirements: [{ predicate: "boundary.posture", subject_sha256: "$boundary", value: { eq: true } }], claims, checkers: K.registry(postureChecker), context: { postureTrust: TRUST }, trustedIssuers: TRUST } });
  assert.equal(clear([postureClaim(base(), TRUST, issuer, AT)]).status, "CLEARED");
  const drifted = clear([postureClaim(base({ claims: [AGREED, NEW_MODEL] }), TRUST, issuer, AT)]);
  assert.equal(drifted.status, "UNPROVEN");
  assert.deepEqual([...new Set(drifted.blockers.map((b) => b.code))], ["CLAIM_MISSING"]);
  assert.equal(drifted.claims?.results[0].verdict, "HELD:reader_drift");
  // A sound posture claim about some other boundary does not count for this chain.
  assert.equal(clear([postureClaim(base({ proof: LOCK }), TRUST, issuer, AT)]).status, "UNPROVEN");
});
