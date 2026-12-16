import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as K from "../../vendor/bloom-claim/src/bloom-claim.js";
import { PROOF_SCHEMA, type Proof } from "../posture/model.ts";
import { hashOf, PROOF_DOMAIN, proofDigest, sha256Hex, signerFromPem } from "../posture/proof.ts";
import { makeVersionLock, postureCandidate, postureChecker, postureClaim, type CheckerPin, type PostureClaimInput, type VersionLock } from "../posture/claim.ts";

/**
 * Boundary's own conformance vectors for its claim adapter (`bloom.boundary.posture`), in the kernel's vector format,
 * so another implementation of the checker can be held to the same answers.
 *
 * Everything here is synthetic: the keys come from fixed, published seeds (they protect nothing), the proofs are
 * built by hand with an empty inventory, and the deal's other claims are the kernel's own vectors. The proofs record
 * a fixed stand-in checker, not this build's hash, so editing unrelated code does not change the file; editing the
 * code that judges (the posture checker's own files) does, and then the file must be made again and the diff read.
 */
export const VECTORS_SCHEMA = "bloom-boundary-vectors/1";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const BOUNDARY_VECTORS = join(ROOT, "vectors", "boundary-vectors.json");
export const KERNEL_VECTORS = join(ROOT, "vendor", "bloom-claim", "vectors", "vectors.json");

export type Vector = { name: string; claim: K.Claim; expect: string };
export type RequirementVector = { name: string; requirement: Record<string, unknown>; expect: boolean };
export type BoundaryVectors = { schema: typeof VECTORS_SCHEMA; kernel_version: string; note: string; checker: CheckerPin; context: { postureTrust: string[] }; trusted_issuers: string[]; vectors: Vector[]; requirements: RequirementVector[] };

/** An Ed25519 PKCS#8 PEM from a 32-byte seed: the fixed DER prefix, then the seed. */
const pemFromSeed = (seedHex: string) => `-----BEGIN PRIVATE KEY-----\n${Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seedHex, "hex")]).toString("base64")}\n-----END PRIVATE KEY-----\n`;
const seed = (label: string) => sha256Hex(`bloom-boundary conformance vectors, published test key: ${label}`);

/** Whether a claim reaches `expect` under the given registry: the kernel status, or the HELD verdict. */
export function outcome(claim: unknown, checkers: Map<string, K.CheckerEntry>, context: Record<string, unknown>, trustedIssuers: string[]): { got: string; problems: string[] } {
  const r = K.verifyClaim(claim, { checkers, context, trustedIssuers });
  return { got: r.status === "HELD" ? String((claim as K.Claim).verdict) : r.status, problems: r.problems };
}

export function buildBoundaryVectors(): BoundaryVectors {
  const kernel = JSON.parse(readFileSync(KERNEL_VECTORS, "utf8")) as { checker: CheckerPin; vectors: Vector[] };
  const kv = (name: string) => kernel.vectors.find((v) => v.name === name)!.claim;
  const AGREED = kv("notice period, two families agree");
  const NEW_MODEL = kv("a third family disagrees");

  const opPem = pemFromSeed(seed("operator"));
  const strangerPem = pemFromSeed(seed("stranger"));
  const cpKey = signerFromPem(pemFromSeed(seed("counterparty"))).publicKey;
  const op = signerFromPem(opPem).publicKey;
  const issuer = K.signerFromPem(opPem);
  const BUILD: CheckerPin = { name: "bloom-boundary", version: "vectors", sha256: sha256Hex("stand-in for the Boundary build that signed these synthetic proofs") };

  const proof = (maxSpendUsd: number, issuedAt: string, pem = opPem, checker: CheckerPin = BUILD): Proof => {
    const tools = [{ name: "quote", digest: sha256Hex("synthetic tool definition: quote"), scopes: ["quote:read"] }];
    const signer = signerFromPem(pem, PROOF_DOMAIN);
    const body = {
      schema: PROOF_SCHEMA,
      tool: { name: "bloom-boundary", version: "vectors" },
      issued_at: issuedAt,
      workspace: { root: "<REPO_ROOT>", git: null },
      scope: { user_configs: false, sources: [] },
      policy: { path: null, sha256: null, block_at: "high", strict: false },
      inventory: [],
      inventory_digest: hashOf([]),
      controls: [],
      combos: [],
      findings: [],
      drift: null,
      intent: { hash: sha256Hex(`synthetic intent, cap ${maxSpendUsd}`), agent_id: "vendor.sellers.example", source_uri: "file:cards/vendor.agent-card.json", public_key: cpKey, endpoint: "https://vendor.sellers.example/a2a", constraints: { max_spend_usd: maxSpendUsd, max_latency_ms: 800, allowed_scopes: ["quote:read"] }, tools },
      gate: { result: "PASS", threshold: "high", drift_threshold: null, blocking: [] },
      network: { guard: "armed", calls: 0 },
      artifacts: [],
      signer: { kind: "key-file", label: "published test key (synthetic vectors)", public_key: signer.publicKey },
      checker,
    };
    const digest = proofDigest(body);
    return { ...body, digest, signature: signer.sign(digest) } as unknown as Proof;
  };
  const LOCK = proof(0.06, "2026-12-01T09:00:00Z");
  const RECHECK = proof(0.06, "2026-12-01T10:00:00Z");
  const OTHER = proof(0.5, "2026-12-01T10:05:00Z");
  const PINS = { readers: [{ id: "rules", family: "rules" }, { id: "model-a", family: "family-a" }], checkers: [BUILD, kernel.checker] };
  const VLOCK = makeVersionLock(LOCK, PINS, opPem, "2026-12-01T09:05:00Z");
  const trust = [op];
  const at = (i: number) => `2026-12-01T11:${String(i).padStart(2, "0")}:00.000Z`;
  const base = (over: Partial<PostureClaimInput> = {}): PostureClaimInput => ({ proof: RECHECK, lock: LOCK, versionLock: VLOCK, claims: [AGREED], ...over });
  const make = (i: number, over: Partial<PostureClaimInput> = {}) => postureClaim(base(over), trust, issuer, at(i));
  const pin = { name: postureChecker.name, version: postureChecker.version, sha256: postureChecker.sha256 };
  const ok = make(0);
  const edited: VersionLock = { ...VLOCK, readers: [...VLOCK.readers, { id: "model-b", family: "family-b" }] };
  const allOk = ["lock_verifies", "proof_verifies", "binds_proof", "claims_sealed", "versions_signed", "posture_drift", "checker_drift", "reader_drift"].map((id) => ({ id, ok: true }));

  const vectors: Vector[] = [
    { name: "posture matches the lock, with the locked readers and checkers", claim: ok, expect: "ADMITTED" },
    { name: "the lock judged against itself", claim: make(1, { proof: LOCK }), expect: "ADMITTED" },
    { name: "a claim read by a model the version lock does not pin", claim: make(2, { claims: [AGREED, NEW_MODEL] }), expect: "HELD:reader_drift" },
    { name: "a model declared in use without a claim", claim: make(3, { inUse: { readers: [{ id: "model-a-next", family: "family-a" }] } }), expect: "HELD:reader_drift" },
    { name: "another version of a pinned checker", claim: make(4, { inUse: { checkers: [{ ...kernel.checker, version: "1.0.1" }] } }), expect: "HELD:checker_drift" },
    { name: "the proof was signed by a Boundary build the version lock does not pin", claim: make(5, { proof: proof(0.06, "2026-12-01T10:00:00Z", opPem, { ...BUILD, version: "vectors-next" }) }), expect: "HELD:checker_drift" },
    { name: "a posture other than the locked one, signed and passing its own gate", claim: make(6, { proof: OTHER }), expect: "HELD:posture_drift" },
    { name: "a version lock signed by a key that is not pinned", claim: make(7, { versionLock: makeVersionLock(LOCK, PINS, strangerPem, "2026-12-01T09:05:00Z") }), expect: "HELD:versions_signed" },
    { name: "a version lock edited to add a model without re-signing", claim: make(8, { claims: [AGREED, NEW_MODEL], versionLock: edited }), expect: "HELD:versions_signed" },
    { name: "a vouched-for claim edited after sealing", claim: make(9, { claims: [{ ...NEW_MODEL, readers: AGREED.readers }] }), expect: "HELD:claims_sealed" },
    { name: "a proof signed by a key that is not pinned", claim: make(10, { proof: proof(0.06, "2026-12-01T10:00:00Z", strangerPem) }), expect: "HELD:proof_verifies" },
    { name: "ADMITTED sealed over reader drift, skipping the checker", claim: K.signClaim({ ...postureCandidate(base({ claims: [AGREED, NEW_MODEL] })), checker: pin, checks: allOk, verdict: "ADMITTED", tier: "consistent" } as K.ClaimFields, issuer, { at: at(11) }), expect: "REJECTED" },
    { name: "value changed after signing", claim: { ...ok, value: false }, expect: "REJECTED" },
    { name: "checker hash is not the registered code", claim: K.signClaim({ ...K.bodyOf(ok), checker: { ...pin, sha256: "a".repeat(64) } } as unknown as K.ClaimFields, issuer, { at: at(13) }), expect: "REJECTED" },
  ];
  const requirements: RequirementVector[] = [
    { name: "boundary.posture holds for the recheck proof", requirement: { predicate: "boundary.posture", subject_sha256: RECHECK.digest, value: { eq: true } }, expect: true },
    { name: "boundary.posture for the other posture is only held, never met", requirement: { predicate: "boundary.posture", subject_sha256: OTHER.digest, value: { eq: true } }, expect: false },
    { name: "a posture claim is consistent, not reconciled", requirement: { predicate: "boundary.posture", subject_sha256: RECHECK.digest, min_tier: "reconciled" }, expect: false },
  ];

  // The file is only written if every vector already reaches what it says: a wrong expectation never gets committed.
  const checkers = K.registry(postureChecker);
  for (const v of vectors) {
    const { got, problems } = outcome(v.claim, checkers, { postureTrust: trust }, trust);
    if (got !== v.expect) throw new Error(`vector "${v.name}" reaches ${got}, not ${v.expect} (${problems.join("; ")})`);
  }
  return {
    schema: VECTORS_SCHEMA,
    kernel_version: K.KERNEL_VERSION,
    note: "Synthetic: keys from published seeds, hand-built proofs with an empty inventory, and the kernel's own vector claims. Nothing here is a real workspace, model run or contract.",
    checker: pin,
    context: { postureTrust: trust },
    trusted_issuers: trust,
    vectors,
    requirements,
  };
}
