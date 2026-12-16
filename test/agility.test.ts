import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { agilityProblems, checkerOf, cosign, cosignerMismatch, newCosigner, pinOf, pinText, pinsFromFlags, runtimeSupports, type Cosigner, type Pin } from "../src/agility.ts";
import { decide } from "../src/authority/clear.ts";
import { LEASE_DOMAIN, leaseIntegrity, type Lease } from "../src/authority/lease.ts";
import { leaseKey } from "../src/authority/ledger.ts";
import { WITNESS_DOMAIN, authentic, issuerPin, parseStatement, pinProblems, signStatement, type Statement } from "../src/authority/witness.ts";
import { readBaseline, BaselineError } from "../src/posture/drift.ts";
import { readIntent } from "../src/posture/intent.ts";
import { PROOF_DOMAIN, hashOf, newKeyPem, proofDigest, signerFromPem, withCosigner, type KeySigner } from "../src/posture/proof.ts";
import { verifyProof } from "../src/posture/verify.ts";

/** Crypto-agility: algorithm list, optional post-quantum cosignature, checker hash; older objects still verify. */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
const NOW = "2026-12-07T10:00:00Z";

/** One signed packet through the real CLI; returns the proof, its folder and the signing key. */
function packet() {
  const home = mkdtempSync(join(tmpdir(), "bb-agility-"));
  const root = join(home, "ws");
  mkdirSync(join(root, ".claude"), { recursive: true });
  writeFileSync(join(root, ".mcp.json"), JSON.stringify({ mcpServers: { time: { command: "uvx", args: ["mcp-server-time==2025.4.7"] } } }));
  writeFileSync(join(root, ".claude", "settings.json"), JSON.stringify({ permissions: { deny: ["Read(**/.env*)", "WebFetch", "WebSearch"] } }));
  const key = newKeyPem();
  mkdirSync(join(home, "keys"));
  writeFileSync(join(home, "keys", "k.pem"), key.pem);
  const out = join(home, "packet");
  const r = spawnSync(process.execPath, [BIN, "packet", "--key", join(home, "keys", "k.pem"), "--out", out, "--now", NOW], { cwd: root, env: { ...process.env, BLOOM_BOUNDARY_HOME: home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const proof = JSON.parse(readFileSync(join(out, "boundary-proof.json"), "utf8")) as Record<string, unknown>;
  const read = (name: string) => {
    try {
      return readFileSync(join(out, name));
    } catch {
      return null;
    }
  };
  return { proof, read, key, signer: signerFromPem(key.pem) };
}

/** Re-signs a proof body with Ed25519 alone (and the cosigner, if given), as a key holder could. */
function resign(proof: Record<string, unknown>, signer: KeySigner, patch: Record<string, unknown>, drop: string[] = []): Record<string, unknown> {
  const body: Record<string, unknown> = { ...proof, ...patch };
  for (const k of ["digest", "signature", "cosignatures", ...drop]) delete body[k];
  const digest = proofDigest(body);
  return { ...body, digest, signature: signer.sign(digest), ...cosign(signer, PROOF_DOMAIN, digest) };
}

const P = packet();
const trust = [P.signer.publicKey];

test("a new boundary proof names its algorithm and the checker that judged it, and verifies", () => {
  assert.deepEqual(P.proof.algs, ["Ed25519"]);
  assert.deepEqual(P.proof.checker, checkerOf());
  assert.equal(checkerOf().name, "bloom-boundary");
  assert.equal(Object.hasOwn(P.proof, "cosignatures"), false);
  const v = verifyProof(P.proof, trust, P.read);
  assert.deepEqual(v.problems, []);
  assert.equal(v.ok, true);
});

test("an older proof, signed before these fields existed, still verifies as Ed25519 alone", () => {
  const legacy = resign(P.proof, P.signer, {}, ["algs", "checker"]);
  assert.equal(Object.hasOwn(legacy, "algs"), false);
  assert.deepEqual(verifyProof(legacy, trust, P.read).problems, []);
});

test("an unknown algorithm is refused, not skipped, though the Ed25519 signature is good", () => {
  const v = verifyProof(resign(P.proof, P.signer, { algs: ["Ed25519", "FALCON-512"], cosigner_keys: ["AAAA"] }), trust, P.read);
  assert.equal(v.ok, false);
  assert.ok(v.problems.some((x) => /unknown signature algorithm "FALCON-512"/.test(x)), v.problems.join("; "));
});

test("a listed second algorithm with its cosignature stripped is refused; dropping it from algs breaks the digest", () => {
  const two = resign(P.proof, P.signer, { algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: ["AAAA"] });
  const v = verifyProof(two, trust, P.read);
  assert.ok(v.problems.some((x) => /cosignatures: expected 1/.test(x)), v.problems.join("; "));
  const downgraded: Record<string, unknown> = { ...two, algs: ["Ed25519"] };
  delete downgraded.cosigner_keys;
  assert.ok(verifyProof(downgraded, trust, P.read).problems.some((x) => /does not match the digest/.test(x)));
  const smuggled = { ...resign(P.proof, P.signer, {}, ["algs"]), cosignatures: ["AAAA"] };
  assert.ok(verifyProof(smuggled, trust, P.read).problems.some((x) => /cosignatures without an algs list/.test(x)));
});

test("witness statements: new ones carry algs, older ones still verify, an unknown algorithm fails", () => {
  const rail = signerFromPem(newKeyPem().pem, WITNESS_DOMAIN);
  const st = signStatement({ kind: "settlement", ref: "pay-1", anchor: { kind: "lease", hash: "a".repeat(64) }, observed_at: NOW, facts: { amount_usd: 0.05, payee_key: rail.publicKey } }, rail);
  assert.deepEqual(st.algs, ["Ed25519"]);
  assert.equal(authentic(parseStatement(st)), true);
  const reseal = (patch: Record<string, unknown>, drop: string[] = []): Statement => {
    const b: Record<string, unknown> = { ...st, ...patch };
    for (const k of ["digest", "signature", "cosignatures", ...drop]) delete b[k];
    const digest = hashOf(b);
    return { ...b, digest, signature: rail.sign(digest) } as Statement;
  };
  assert.equal(authentic(parseStatement(reseal({}, ["algs"]))), true, "a statement without algs verifies as before");
  assert.equal(authentic(reseal({ algs: ["Ed25519", "RSA-PSS"], cosigner_keys: ["AAAA"] })), false);
});

if (runtimeSupports("ML-DSA-65")) {
  test("ML-DSA-65 (FIPS 204) cosignature: carried, checked, and a wrong one is refused", () => {
    const { cosigner } = newCosigner("ML-DSA-65");
    const two = resign(P.proof, withCosigner(P.signer, cosigner), { algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: [cosigner.publicKey] });
    assert.equal((two.cosignatures as string[]).length, 1);
    assert.deepEqual(verifyProof(two, trust, P.read).problems, []);
    const other = newCosigner("ML-DSA-65").cosigner;
    const swapped = { ...two, cosignatures: [other.sign(`${PROOF_DOMAIN}\n${two.digest as string}`)] };
    assert.ok(verifyProof(swapped, trust, P.read).problems.some((x) => /ML-DSA-65 signature does not verify/.test(x)));
    const rail = withCosigner(signerFromPem(newKeyPem().pem, WITNESS_DOMAIN), cosigner);
    const st = signStatement({ kind: "check", ref: "ci-1", anchor: { kind: "lease", hash: "b".repeat(64) }, observed_at: NOW, facts: { name: "ci", result: "pass" } }, rail);
    assert.deepEqual(st.algs, ["Ed25519", "ML-DSA-65"]);
    assert.equal(authentic(parseStatement(st)), true);
  });
} else {
  test("on a runtime that cannot check ML-DSA, a proof carrying an ML-DSA cosignature is refused (fail closed)", () => {
    const fake: Cosigner = { alg: "ML-DSA-65", publicKey: Buffer.from("not an ML-DSA key").toString("base64url"), sign: () => Buffer.from("sig").toString("base64url") };
    const two = resign(P.proof, withCosigner(P.signer, fake), { algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: [fake.publicKey] });
    assert.equal((two.cosignatures as string[]).length, 1, "the second signature is carried");
    const v = verifyProof(two, trust, P.read);
    assert.equal(v.ok, false);
    assert.ok(v.problems.some((x) => /cannot check ML-DSA-65/.test(x)), v.problems.join("; "));
    assert.throws(() => newCosigner("ML-DSA-65"), /cannot make ML-DSA-65 keys/);
    assert.deepEqual(agilityProblems({ algs: ["Ed25519"] }, PROOF_DOMAIN, "0".repeat(64)), []);
  });
}

// Round 2: the post-quantum key is tied to its signer (a pin), so stripping the second signature is a downgrade.

/** A pin for a key that cannot exist: enough to test refusals on any runtime. */
const FAKE_PIN: Pin = { alg: "ML-DSA-65", publicKey: Buffer.from("not a real ML-DSA-65 public key, only a pin").toString("base64url") };
const pinned = (key: string, pin: Pin = FAKE_PIN) => new Map([[key, pin]]);

/** The real CLI in a fresh folder. */
function cli() {
  const home = mkdtempSync(join(tmpdir(), "bb-agility-pq-"));
  const run = (args: string[]) => {
    const r = spawnSync(process.execPath, [BIN, ...args], { cwd: home, env: { ...process.env, BLOOM_BOUNDARY_HOME: home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
    return { status: r.status, out: `${r.stdout}${r.stderr}` };
  };
  const put = (name: string, v: unknown) => (mkdirSync(dirname(join(home, name)), { recursive: true }), writeFileSync(join(home, name), typeof v === "string" ? v : JSON.stringify(v, null, 2)), name);
  const json = (name: string) => JSON.parse(readFileSync(join(home, name), "utf8"));
  return { home, run, put, json };
}

/** A minimal counterparty intent, optionally stating its post-quantum pin. */
const cpKey = newKeyPem();
function intentOf(over: Record<string, unknown> = {}): Record<string, unknown> {
  const tool = { name: "quote", description: "quote does one thing.", inputSchema: { type: "object" }, _meta: { "ai.bloom/scopes": ["quote:read"] } };
  const body = { schema: "bloom-agent-intent/1", agentId: "seller.example", name: "seller", sourceUri: "file:cards/seller.json", sourceKind: "a2a-card", endpoint: "https://seller.example/a2a", capabilities: ["quote"], tools: [{ name: "quote", digest: hashOf(tool), scopes: ["quote:read"] }], constraints: { maxSpendUsd: 0.06, maxLatencyMs: 800, allowedScopes: ["quote:read"] }, ed25519PublicKey: cpKey.publicKey, ...over };
  return { ...body, intentHash: hashOf(body) };
}

test("pins: ALG:key with one --trust key, <ed25519>=ALG:key with several; anything else is refused", () => {
  const [a, b] = [newKeyPem().publicKey, newKeyPem().publicKey];
  assert.deepEqual(pinsFromFlags([pinText(FAKE_PIN)], [a]).get(a), FAKE_PIN);
  assert.deepEqual(pinsFromFlags([`${b}=${pinText(FAKE_PIN)}`], [a, b]).get(b), FAKE_PIN);
  assert.throws(() => pinsFromFlags([pinText(FAKE_PIN)], [a, b]), /more than one --trust key/);
  assert.throws(() => pinsFromFlags([`${b}=${pinText(FAKE_PIN)}`], [a]), /not in --trust/);
  assert.throws(() => pinsFromFlags(["RSA:AAAA"], [a]), /known algorithm/);
});

test("a pinned signer's Ed25519-only proof is refused as a downgrade; with no pin it verifies exactly as before", () => {
  assert.deepEqual(verifyProof(P.proof, trust, P.read, new Map()).problems, []);
  const v = verifyProof(P.proof, trust, P.read, pinned(P.signer.publicKey));
  assert.equal(v.ok, false);
  assert.ok(v.problems.some((x) => /pinned.*refused as a downgrade/.test(x)), v.problems.join("; "));
  // The same proof as a baseline: refused under the pin, read as before without one.
  assert.doesNotThrow(() => readBaseline(JSON.stringify(P.proof), trust));
  assert.throws(() => readBaseline(JSON.stringify(P.proof), trust, pinned(P.signer.publicKey)), (e: unknown) => e instanceof BaselineError && /downgrade/.test(e.message));
  // A pin for another key changes nothing for this signer.
  assert.deepEqual(verifyProof(P.proof, trust, P.read, pinned(newKeyPem().publicKey)).problems, []);
});

test("the verify and diff commands take --trust-pq; a malformed or unowned pin is a usage error", () => {
  const c = cli();
  c.put("proof/boundary-proof.json", P.proof);
  for (const [name, body] of [["VENDOR_SECURITY_PACKET.md", P.read("VENDOR_SECURITY_PACKET.md")]] as const) c.put(`proof/${name}`, String(body));
  assert.equal(c.run(["verify", "proof/boundary-proof.json", "--trust", P.signer.publicKey]).status, 0);
  const r = c.run(["verify", "proof/boundary-proof.json", "--trust", P.signer.publicKey, "--trust-pq", pinText(FAKE_PIN)]);
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /NOT VERIFIED[\s\S]*downgrade/);
  assert.equal(c.run(["verify", "proof/boundary-proof.json", "--trust", P.signer.publicKey, "--trust-pq", "ML-DSA-65"]).status, 2);
  assert.equal(c.run(["verify", "proof/boundary-proof.json", "--trust", P.signer.publicKey, "--trust", newKeyPem().publicKey, "--trust-pq", pinText(FAKE_PIN)]).status, 2);
  const d = c.run(["diff", "--baseline", "proof/boundary-proof.json", "--trust", P.signer.publicKey, "--trust-pq", pinText(FAKE_PIN)]);
  assert.equal(d.status, 2, d.out);
  assert.match(d.out, /downgrade/);
});

test("a signer whose own post-quantum key is pinned refuses to sign without it (packet; lease issue under Node 24 below)", () => {
  const c = cli();
  const k = newKeyPem();
  c.put("k.pem", k.pem);
  const r = c.run(["packet", "--key", "k.pem", "--out", "pkt", "--trust", k.publicKey, "--trust-pq", pinText(FAKE_PIN), "--now", NOW]);
  assert.equal(r.status, 2, r.out);
  assert.match(r.out, /pinned.*--pq-key.*nothing was written/);
  assert.equal(existsSync(join(c.home, "pkt", "boundary-proof.json")), false);
  assert.match(String(cosignerMismatch({}, FAKE_PIN)), /pass --pq-key/);
  assert.equal(cosignerMismatch({}, null), null);
});

test("a parent's pin binds the leases its own signer issues: an Ed25519-only lease from that key is refused", () => {
  const op = signerFromPem(newKeyPem().pem, LEASE_DOMAIN);
  const body = { schema: "bloom-boundary-lease/1", lease_id: "t-1", idempotency_key: "", parent: { schema: "bloom-boundary-proof/1", digest: "a".repeat(64) }, lock: { digest: "a".repeat(64), intent_hash: "b".repeat(64), epoch: 0 }, epoch: 0, not_before: NOW, not_after: "2026-12-07T11:00:00Z", tools: [], allowed_scopes: [], max_spend_usd: 0.01, signer: { kind: "key-file", label: "k", public_key: op.publicKey }, algs: ["Ed25519"] };
  body.idempotency_key = leaseKey(body.parent.digest, body.lease_id);
  const digest = hashOf(body);
  const lease = { ...body, digest, signature: op.sign(digest) } as unknown as Lease;
  assert.deepEqual(leaseIntegrity(lease, [op.publicKey]), [], "with no pin it is read as before");
  const p = leaseIntegrity(lease, [op.publicKey], new Map(), FAKE_PIN);
  assert.ok(p.some((x) => /downgrade.*pinned by its parent/.test(x.detail)), JSON.stringify(p));
  assert.ok(leaseIntegrity(lease, [op.publicKey], pinned(op.publicKey)).some((x) => /downgrade/.test(x.detail)));
  assert.equal(pinOf({ algs: ["Ed25519"] }), null);
  assert.deepEqual(pinOf({ algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: [FAKE_PIN.publicKey] }), FAKE_PIN);
});

test("witnesses: the counterparty's intent pin and --witness-trust-pq bind statements; Ed25519-only ones are refused", () => {
  const lock = readIntent(JSON.stringify(intentOf({ postQuantumPin: pinText(FAKE_PIN) })));
  assert.equal(lock.pq_pin, pinText(FAKE_PIN));
  assert.equal(Object.hasOwn(readIntent(JSON.stringify(intentOf())), "pq_pin"), false, "an intent without a pin locks as before");
  assert.throws(() => readIntent(JSON.stringify(intentOf({ postQuantumPin: "not a pin" }))), /postQuantumPin/);
  const cp = signerFromPem(cpKey.pem, WITNESS_DOMAIN);
  const receipt = signStatement({ kind: "tool-receipt", ref: "call-1", anchor: { kind: "lock", hash: "c".repeat(64) }, observed_at: NOW, facts: { tool: "quote", tool_digest: "d".repeat(64), scopes: ["quote:read"] } }, cp);
  assert.equal(authentic(receipt), true);
  const pin = issuerPin(receipt, new Map(), { key: cpKey.publicKey, pq_pin: lock.pq_pin });
  assert.deepEqual(pin, FAKE_PIN);
  assert.ok(pinProblems(receipt, pin).some((x) => /downgrade/.test(x)));
  assert.deepEqual(pinProblems(receipt, issuerPin(receipt, new Map(), { key: cpKey.publicKey, pq_pin: null })), []);
  const rail = signerFromPem(newKeyPem().pem, WITNESS_DOMAIN);
  const settled = signStatement({ kind: "settlement", ref: "pay-9", anchor: { kind: "intent", hash: "e".repeat(64) }, observed_at: NOW, facts: { amount_usd: 0.01, payee_key: cpKey.publicKey } }, rail);
  assert.ok(pinProblems(settled, issuerPin(settled, pinned(rail.publicKey), { key: cpKey.publicKey })).some((x) => /downgrade/.test(x)));
});

test("clear: a Gate attestation from a signer pinned by --gate-trust-pq must cosign; without the pin it is read as before", () => {
  const gate = newKeyPem();
  const body = { schema: "bloom-gate-attestation/1", chain: { intent_hash: "1".repeat(64), boundary: { digest: String(P.proof.digest) }, final_tree: "3".repeat(40) }, verdict: "PROVEN", reasons: [], signer: { kind: "key-file", label: "gate", public_key: gate.publicKey }, algs: ["Ed25519"] };
  const digest = hashOf(body);
  const attestation = { ...body, digest, signature: signerFromPem(gate.pem, "BLOOM-GATE-ATTESTATION-v1").sign(digest) };
  const inputs = { intentText: "{}", boundary: P.proof, readBoundaryArtifact: P.read, attestation, lease: null, ledgerText: null, trust, gateTrust: [gate.publicKey], witnessTrust: [], require: [], now: NOW };
  const att = (d: ReturnType<typeof decide>) => d.blockers.filter((b) => b.subject === "attestation");
  assert.deepEqual(att(decide(inputs)), []);
  const blocked = att(decide({ ...inputs, gatePins: pinned(gate.publicKey) }));
  assert.ok(blocked.some((b) => b.code === "CHAIN_BROKEN" && /downgrade/.test(b.detail)), JSON.stringify(blocked));
  assert.notEqual(decide(inputs).decision_key, decide({ ...inputs, gatePins: pinned(gate.publicKey) }).decision_key, "the pins are part of the decision key");
});

if (runtimeSupports("ML-DSA-65")) {
  test("a pinned signer with the right post-quantum key passes; a wrong key is refused", () => {
    const { cosigner } = newCosigner("ML-DSA-65");
    const pin = { alg: cosigner.alg, publicKey: cosigner.publicKey };
    const two = resign(P.proof, withCosigner(P.signer, cosigner), { algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: [cosigner.publicKey] });
    assert.deepEqual(verifyProof(two, trust, P.read, pinned(P.signer.publicKey, pin)).problems, []);
    const other = newCosigner("ML-DSA-65").cosigner;
    const wrong = resign(P.proof, withCosigner(P.signer, other), { algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: [other.publicKey] });
    assert.deepEqual(verifyProof(wrong, trust, P.read).problems, [], "a good cosignature from another key is fine when nothing is pinned");
    assert.ok(verifyProof(wrong, trust, P.read, pinned(P.signer.publicKey, pin)).problems.some((x) => /not the ML-DSA-65 key pinned/.test(x)));
    assert.match(String(cosignerMismatch({ cosigner: other }, pin)), /not the ML-DSA-65 key pinned/);
    assert.equal(cosignerMismatch({ cosigner }, pin), null);
  });

  test("CLI round trip: keygen --pq, packet and lease issue with --pq-key, verify with --trust-pq", () => {
    const c = cli();
    const k = c.run(["keygen", "--out", "keys/op.pem", "--pq", "ML-DSA-65"]);
    assert.equal(k.status, 0, k.out);
    const pinLine = k.out.trim().split("\n").at(-1) as string;
    assert.match(pinLine, /^ML-DSA-65:[A-Za-z0-9_-]+$/);
    const edKey = (k.out.match(/\n([A-Za-z0-9_-]{43})\n/) as RegExpMatchArray)[1] as string;
    assert.equal(statSync(join(c.home, "keys", "op.pem.pq.pem")).mode & 0o777, 0o600);
    assert.notEqual(c.run(["keygen", "--out", "keys/op.pem", "--pq", "ML-DSA-65"]).status, 0, "never overwrites");
    c.put("q.json", intentOf());
    const p = c.run(["packet", "--intent", "q.json", "--key", "keys/op.pem", "--pq-key", "keys/op.pem.pq.pem", "--out", "lock", "--now", NOW]);
    assert.equal(p.status, 0, p.out);
    const lock = c.json("lock/boundary-proof.json");
    assert.deepEqual(lock.algs, ["Ed25519", "ML-DSA-65"]);
    assert.equal(c.run(["verify", "lock/boundary-proof.json", "--trust", edKey, "--trust-pq", pinLine]).status, 0);
    const other = newCosigner("ML-DSA-65").cosigner;
    assert.equal(c.run(["verify", "lock/boundary-proof.json", "--trust", edKey, "--trust-pq", pinText(other)]).status, 1);
    // A re-check by the same key must keep cosigning: its baseline published the key.
    const re = c.run(["packet", "--baseline", "lock/boundary-proof.json", "--trust", edKey, "--intent", "q.json", "--key", "keys/op.pem", "--out", "recheck", "--now", NOW]);
    assert.equal(re.status, 2, re.out);
    assert.match(re.out, /pinned/);
    // Leases under the lock: the lock's pin binds its own signer.
    c.put("req.json", { schema: "bloom-boundary-lease-request/1", lease_id: "t-1", tools: ["quote"], allowed_scopes: ["quote:read"], max_spend_usd: 0.05, not_before: NOW, not_after: "2026-12-07T11:00:00Z", epoch: 0 });
    const bare = c.run(["lease", "issue", "--parent", "lock/boundary-proof.json", "--trust", edKey, "--request", "req.json", "--key", "keys/op.pem", "--ledger", "l.jsonl", "--out", "lease.json", "--now", NOW]);
    assert.equal(bare.status, 2, bare.out);
    assert.match(bare.out, /pinned/);
    const issued = c.run(["lease", "issue", "--parent", "lock/boundary-proof.json", "--trust", edKey, "--trust-pq", pinLine, "--request", "req.json", "--key", "keys/op.pem", "--pq-key", "keys/op.pem.pq.pem", "--ledger", "l.jsonl", "--out", "lease.json", "--now", NOW]);
    assert.equal(issued.status, 0, issued.out);
    assert.deepEqual(c.json("lease.json").algs, ["Ed25519", "ML-DSA-65"]);
    const v = c.run(["lease", "verify", "lease.json", "--trust", edKey, "--trust-pq", pinLine, "--parent", "lock/boundary-proof.json", "--now", NOW]);
    assert.equal(v.status, 0, v.out);
    // An Ed25519-only lease by the same key, checked against its parent, is a downgrade.
    const lease = c.json("lease.json") as Record<string, unknown>;
    const b: Record<string, unknown> = { ...lease, algs: ["Ed25519"] };
    for (const f of ["cosigner_keys", "digest", "signature", "cosignatures"]) delete b[f];
    const d = hashOf(b);
    c.put("bare-lease.json", { ...b, digest: d, signature: signerFromPem(readFileSync(join(c.home, "keys", "op.pem"), "utf8"), LEASE_DOMAIN).sign(d) });
    assert.equal(c.run(["lease", "verify", "bare-lease.json", "--trust", edKey, "--now", NOW]).status, 0, "without its parent nothing pins it");
    const dg = c.run(["lease", "verify", "bare-lease.json", "--trust", edKey, "--parent", "lock/boundary-proof.json", "--now", NOW]);
    assert.equal(dg.status, 1, dg.out);
    assert.match(dg.out, /downgrade/);
    // witness sign takes --pq-key too.
    c.put("facts.json", { name: "ci", result: "pass" });
    const w = c.run(["witness", "sign", "--kind", "check", "--ref", "ci-1", "--anchor", `lock:${lock.digest}`, "--facts", "facts.json", "--observed-at", NOW, "--key", "keys/op.pem", "--pq-key", "keys/op.pem.pq.pem", "--out", "st.json"]);
    assert.equal(w.status, 0, w.out);
    assert.deepEqual(c.json("st.json").algs, ["Ed25519", "ML-DSA-65"]);
  });
} else {
  test("keygen --pq on a runtime that cannot make the key: a clear error, a non-zero exit, nothing written", () => {
    const c = cli();
    const r = c.run(["keygen", "--out", "keys/op.pem", "--pq", "ML-DSA-65"]);
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /cannot make ML-DSA-65 keys.*nothing was written/);
    assert.equal(existsSync(join(c.home, "keys", "op.pem")), false);
    assert.equal(existsSync(join(c.home, "keys", "op.pem.pq.pem")), false);
    assert.equal(c.run(["keygen", "--out", "keys/op.pem", "--pq", "RSA"]).status, 2);
  });
}
