import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import * as K from "../vendor/bloom-claim/src/bloom-claim.js";
import { decide, type ClearInputs } from "../src/authority/clear.ts";
import type { ClaimConditions } from "../src/authority/conditions.ts";
import { renderMemo } from "../src/authority/memo.ts";
import { hashOf, newKeyPem, signerFromPem } from "../src/posture/proof.ts";
import { exchangeSettlementStub, gateCandidate, gateProvenStub, issue, settlementCandidate, stubCertificate } from "./claim-stubs.ts";

/**
 * Claims as payment conditions: clear accepts an Exchange settlement claim (deal.within_mandates) and a Gate PROVEN
 * claim (tests.pass) as conditions, verified with the vendored kernel. The checkers are STUBS built from synthetic
 * fixtures (test/claim-stubs.ts), not Exchange's or Gate's code: this tests the clearing side, not their adapters.
 */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
const T0 = "2026-12-09T12:00:00Z";
const NOW = "2026-12-09T12:45:00Z";
const op = newKeyPem();
const cp = newKeyPem();
const xch = newKeyPem();
const def = (name: string, scopes: string[]) => ({ name, description: `${name} does one thing.`, inputSchema: { type: "object" }, _meta: { "ai.bloom/scopes": scopes } });
const TOOLS = [def("quote", ["quote:read"])];
const body = { schema: "bloom-agent-intent/1", agentId: "vendor.sellers.example", name: "vendor", sourceUri: "file:cards/vendor.agent-card.json", sourceKind: "a2a-card", endpoint: "https://vendor.sellers.example/a2a", capabilities: ["quote"], tools: TOOLS.map((d) => ({ name: d.name, digest: hashOf(d), scopes: d._meta["ai.bloom/scopes"] })), constraints: { maxSpendUsd: 0.06, maxLatencyMs: 800, allowedScopes: ["quote:read"] }, ed25519PublicKey: cp.publicKey };
const INTENT = { ...body, intentHash: hashOf(body) };

const home = mkdtempSync(join(tmpdir(), "bb-claims-"));
mkdirSync(join(home, "ws"));
writeFileSync(join(home, "op.pem"), op.pem);
writeFileSync(join(home, "q.json"), JSON.stringify(INTENT));
const run = (args: string[]) => spawnSync(process.execPath, [BIN, ...args], { cwd: home, env: { ...process.env, BLOOM_BOUNDARY_HOME: home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
assert.equal(run(["packet", "--intent", "q.json", "--key", "op.pem", "--out", "lock", "--now", T0]).status, 0);
assert.equal(run(["packet", "--baseline", "lock/boundary-proof.json", "--trust", op.publicKey, "--intent", "q.json", "--key", "op.pem", "--out", "recheck", "--now", "2026-12-09T12:30:00Z"]).status, 0);
const RECHECK = JSON.parse(readFileSync(join(home, "recheck", "boundary-proof.json"), "utf8"));

function attestation(boundaryDigest: string, verdict = "PROVEN") {
  const b = { schema: "bloom-gate-attestation/1", subject: { base: { ref: "main", tree: "b".repeat(40), commit: null }, target: { ref: "working tree", tree: "a".repeat(40), commit: null }, run_tree: "c".repeat(40) }, chain: { intent_hash: INTENT.intentHash, boundary: { digest: boundaryDigest, signer: op.publicKey, gate: "PASS", intent_hash: INTENT.intentHash, baseline_digest: "d".repeat(64) }, final_tree: "a".repeat(40) }, inspection: { mode: "zero-thought-deterministic", reasoning_tokens_inspected: 0, inputs: ["git-trees"] }, verdict, reasons: verdict === "PROVEN" ? [] : ["PROOF_FAILED"], signer: { kind: "key-file", label: "key file held by the operator", public_key: op.publicKey } };
  return { ...b, digest: hashOf(b), signature: signerFromPem(op.pem, "BLOOM-GATE-ATTESTATION-v1").sign(hashOf(b)) };
}
const ATT = attestation(RECHECK.digest);
const reader = (name: string) => {
  try {
    return readFileSync(join(home, "recheck", name));
  } catch {
    return null;
  }
};

const issuer = K.newSigner(); // the claims' issuer: in production, Exchange's and Gate's adapters
const CONTEXT = { exchangeKeys: [xch.publicKey], gateKeys: [op.publicKey] };
const CERT = stubCertificate(xch);
const SETTLED = issue(exchangeSettlementStub, settlementCandidate(CERT), CONTEXT, issuer);
const PROVEN = issue(gateProvenStub, gateCandidate(ATT), CONTEXT, issuer);
const REQUIRE = [
  { predicate: "deal.within_mandates", value: { eq: true } },
  { predicate: "tests.pass", subject_sha256: "$attestation", value: { eq: true } },
];
const conditions = (over: Partial<ClaimConditions> = {}): ClaimConditions => ({ requirements: REQUIRE, claims: [SETTLED, PROVEN], checkers: K.registry(exchangeSettlementStub, gateProvenStub), context: CONTEXT, trustedIssuers: [issuer.publicKey], ...over });
const clear = (over: Partial<ClearInputs> = {}) => decide({ intentText: JSON.stringify(INTENT), boundary: RECHECK, readBoundaryArtifact: reader, attestation: ATT, lease: null, ledgerText: null, trust: [op.publicKey], gateTrust: [op.publicKey], witnessTrust: [], require: [], now: NOW, ...over });
const codes = (d: { blockers: { code: string }[] }) => [...new Set(d.blockers.map((b) => b.code))].sort();

test("both claims admitted and every requirement met: CLEARED, and the decision records what was required and used", () => {
  assert.equal(K.verifyClaim(SETTLED, { checkers: K.registry(exchangeSettlementStub), context: CONTEXT }).status, "ADMITTED");
  const d = clear({ claimConditions: conditions() });
  assert.equal(d.status, "CLEARED", JSON.stringify(d.blockers));
  assert.deepEqual(d.claims?.used.sort(), [SETTLED.hash, PROVEN.hash].sort());
  assert.deepEqual(d.claims?.results.map((r) => r.status), ["ADMITTED", "ADMITTED"]);
  assert.equal((d.claims?.required[1] as { subject_sha256: string }).subject_sha256, ATT.digest, "$attestation was bound to this chain's attestation");
  assert.ok(d.inspection.inputs.includes("bloom-claims"));
});

test("without claim conditions the decision is exactly as before: no claims field, the same key", () => {
  const plain = clear();
  assert.equal(plain.status, "CLEARED");
  assert.equal("claims" in plain, false);
  assert.ok(!plain.inspection.inputs.includes("bloom-claims"));
  assert.notEqual(plain.decision_key, clear({ claimConditions: conditions() }).decision_key);
});

test("a required claim that is absent, held, below its tier or about another deal is CLAIM_MISSING: nothing is paid", () => {
  assert.deepEqual(codes(clear({ claimConditions: conditions({ claims: [PROVEN] }) })), ["CLAIM_MISSING"]);
  // The provider's executive pushed the deal past its mandate: the checker holds it, and a held claim pays nothing.
  const override = stubCertificate(xch, { compliance: { initiator: "within_mandate", counterparty: "executive_override" } });
  const held = issue(exchangeSettlementStub, settlementCandidate(override), CONTEXT, issuer);
  assert.equal(held.verdict, "HELD:within_mandates");
  const d = clear({ claimConditions: conditions({ claims: [held, PROVEN] }) });
  assert.deepEqual(codes(d), ["CLAIM_MISSING"]);
  assert.equal(d.status, "UNPROVEN");
  assert.deepEqual(d.claims?.results.map((r) => r.status), ["HELD", "ADMITTED"]);
  const tiered = clear({ claimConditions: conditions({ requirements: [{ ...REQUIRE[0], min_tier: "reconciled" }, REQUIRE[1]] }) });
  assert.deepEqual(codes(tiered), ["CLAIM_MISSING"]);
  assert.match(tiered.blockers[0].detail, /below tier reconciled/);
  // A PROVEN attestation of some other change: genuine, admitted, and not about this chain.
  const elsewhere = issue(gateProvenStub, gateCandidate(attestation("e".repeat(64))), CONTEXT, issuer);
  assert.equal(K.verifyClaim(elsewhere, { checkers: K.registry(gateProvenStub), context: CONTEXT }).status, "ADMITTED");
  const other = clear({ claimConditions: conditions({ claims: [SETTLED, elsewhere] }) });
  assert.deepEqual(codes(other), ["CLAIM_MISSING"]);
  assert.match(other.blockers[0].subject, /tests\.pass/);
  // And an UNPROVEN attestation makes a held tests.pass claim, which pays nothing either.
  const failed = issue(gateProvenStub, gateCandidate(attestation(RECHECK.digest, "UNPROVEN")), CONTEXT, issuer);
  assert.equal(failed.verdict, "HELD:verdict_proven");
});

test("a claim that fails the kernel is CLAIM_REJECTED: edited, an untrusted issuer, an unregistered checker, or a verdict the re-run does not reach", () => {
  const edited = { ...SETTLED, value: false };
  assert.deepEqual(codes(clear({ claimConditions: conditions({ claims: [edited, PROVEN] }) })), ["CLAIM_MISSING", "CLAIM_REJECTED"]);
  assert.deepEqual(codes(clear({ claimConditions: conditions({ trustedIssuers: [K.newSigner().publicKey] }) })), ["CLAIM_MISSING", "CLAIM_REJECTED"]);
  assert.deepEqual(codes(clear({ claimConditions: conditions({ trustedIssuers: [] }) })), ["CLAIM_MISSING", "CLAIM_REJECTED"], "no pinned issuer: nothing is trusted");
  assert.deepEqual(codes(clear({ claimConditions: conditions({ checkers: K.registry(gateProvenStub) }) })), ["CLAIM_MISSING", "CLAIM_REJECTED"]);
  // The issuer seals ADMITTED over an overridden deal, skipping its own checker: the kernel re-runs it and rejects.
  const override = stubCertificate(xch, { compliance: { initiator: "within_mandate", counterparty: "executive_override" } });
  const lie = K.signClaim({ ...settlementCandidate(override), checker: { name: exchangeSettlementStub.name, version: exchangeSettlementStub.version, sha256: exchangeSettlementStub.sha256 }, checks: [{ id: "certificate_valid", ok: true }, { id: "binds_certificate", ok: true }, { id: "within_mandates", ok: true }], verdict: "ADMITTED", tier: "consistent" } as K.ClaimFields, issuer, { at: "2026-12-09T12:41:00.000Z" });
  const d = clear({ claimConditions: conditions({ claims: [lie, PROVEN] }) });
  assert.deepEqual(codes(d), ["CLAIM_MISSING", "CLAIM_REJECTED"]);
  assert.match(d.blockers.find((b) => b.code === "CLAIM_REJECTED")?.detail ?? "", /re-run verdict HELD:within_mandates differs/);
  // The checker is told which Exchange it trusts: a certificate signed by another key does not verify.
  assert.deepEqual(codes(clear({ claimConditions: conditions({ context: { ...CONTEXT, exchangeKeys: [newKeyPem().publicKey] } }) })), ["CLAIM_MISSING", "CLAIM_REJECTED"]);
});

test("requirements are checked too: a malformed one or an unknown anchor is CLAIM_MISSING, and the memo says what to do", () => {
  assert.deepEqual(codes(clear({ claimConditions: conditions({ requirements: [{ predicate: "Not Dotted" }] }) })), ["CLAIM_MISSING"]);
  const d = clear({ claimConditions: conditions({ requirements: [{ predicate: "tests.pass", subject_sha256: "$receipt" }] }) });
  assert.deepEqual(codes(d), ["CLAIM_MISSING"]);
  assert.match(d.blockers[0].detail, /\$receipt is not an anchor/);
  assert.deepEqual(codes(clear({ claimConditions: conditions({ requirements: [{ predicate: "tests.pass", subject_sha256: "$lease" }] }) })), ["CLAIM_MISSING"], "no lease in this chain: nothing to bind to");
  assert.match(renderMemo(d as never), /A condition of payment is not proven yet/);
});
