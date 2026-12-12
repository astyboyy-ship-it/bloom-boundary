import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { decide, type ClearInputs } from "../src/authority/clear.ts";
import { BLOCKERS, INGEST, SETTLEMENT, STATUS } from "../src/authority/codes.ts";
import { issueProblems, narrowing, parseLeaseRequest, type Bounds, type Lease } from "../src/authority/lease.ts";
import { LedgerBusy, LedgerError, appendEvents, readLedger, withLock, witnessKey } from "../src/authority/ledger.ts";
import { renderMemo } from "../src/authority/memo.ts";
import { WITNESS_DOMAIN, signStatement, type Statement } from "../src/authority/witness.ts";
import { hashOf, newKeyPem, signerFromPem } from "../src/posture/proof.ts";

/** The authority layer: leases, the witness ledger and the clearing decision, through the real CLI and in process. */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
const GATE_DIR = process.env.BLOOM_GATE_DIR ? resolve(process.env.BLOOM_GATE_DIR) : join(KIT, "..", "bloom-gate");
const GATE = join(GATE_DIR, "bin", "gate.js");
const T0 = "2026-12-09T12:00:00Z";
const NOW = "2026-12-09T12:45:00Z";

const op = newKeyPem(); // the operator: signs the lock, the re-check, leases and (here) the Gate attestation
const rail = newKeyPem(); // the payment rail's witness key
const cp = newKeyPem(); // the counterparty: its intent key signs its tool receipts
const def = (name: string, scopes: string[], description = `${name} does one thing.`) => ({ name, description, inputSchema: { type: "object" }, _meta: { "ai.bloom/scopes": scopes } });
const TOOLS = [def("job_status", ["quote:read"]), def("quote", ["quote:read"]), def("run_inference", ["inference:run"])];
const pin = (d: ReturnType<typeof def>) => ({ name: d.name, digest: hashOf(d), scopes: d._meta["ai.bloom/scopes"] });
function intentOf(over: Record<string, unknown> = {}): Record<string, unknown> {
  const body = { schema: "bloom-agent-intent/1", agentId: "qwen-midprice.sellers.example", name: "qwen-midprice", sourceUri: "file:cards/qwen-midprice.agent-card.json", sourceKind: "a2a-card", endpoint: "https://qwen-midprice.sellers.example/a2a", capabilities: ["job_status", "quote", "run_inference"], tools: TOOLS.map(pin), constraints: { maxSpendUsd: 0.06, maxLatencyMs: 800, allowedScopes: ["inference:run", "quote:read"] }, ed25519PublicKey: cp.publicKey, ...over };
  return { ...body, intentHash: hashOf(body) };
}
const INTENT = intentOf();

function workspace() {
  const home = mkdtempSync(join(tmpdir(), "bb-authority-"));
  mkdirSync(join(home, "ws"));
  const run = (args: string[]) => {
    const r = spawnSync(process.execPath, [BIN, ...args], { cwd: home, env: { ...process.env, BLOOM_BOUNDARY_HOME: home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
    return { status: r.status, stdout: r.stdout, stderr: r.stderr };
  };
  const put = (name: string, v: unknown) => (mkdirSync(dirname(join(home, name)), { recursive: true }), writeFileSync(join(home, name), typeof v === "string" ? v : JSON.stringify(v, null, 2)), name);
  const json = (name: string) => JSON.parse(readFileSync(join(home, name), "utf8"));
  put("op.pem", op.pem);
  put("q.json", INTENT);
  return { home, run, put, json };
}

/** A Bloom Gate attestation as `gate attest --black-box` writes one, signed under Gate's domain (the conformance test uses the real Gate). */
function gateAttestation(boundaryDigest: string, over: { verdict?: string; reasons?: string[]; intentHash?: string; key?: { pem: string; publicKey: string } } = {}) {
  const key = over.key ?? op;
  const intentHash = over.intentHash ?? String(INTENT.intentHash);
  const body = {
    schema: "bloom-gate-attestation/1",
    subject: { base: { ref: "main", tree: "b".repeat(40), commit: null }, target: { ref: "working tree", tree: "a".repeat(40), commit: null }, run_tree: "c".repeat(40) },
    chain: { intent_hash: intentHash, boundary: { digest: boundaryDigest, signer: op.publicKey, gate: "PASS", intent_hash: intentHash, baseline_digest: "d".repeat(64) }, final_tree: "a".repeat(40) },
    inspection: { mode: "zero-thought-deterministic", reasoning_tokens_inspected: 0, inputs: ["git-trees"] },
    verdict: over.verdict ?? "PROVEN",
    reasons: over.reasons ?? [],
    signer: { kind: "key-file", label: "key file held by the operator", public_key: key.publicKey },
  };
  const digest = hashOf(body);
  return { ...body, digest, signature: signerFromPem(key.pem, "BLOOM-GATE-ATTESTATION-v1").sign(digest) };
}

/** One full chain, built once: a lock, its re-check, a lease under the lock, and an attestation of the re-check. */
const W = workspace();
assert.equal(W.run(["packet", "--intent", "q.json", "--key", "op.pem", "--out", "lock", "--now", T0]).status, 0);
assert.equal(W.run(["packet", "--baseline", "lock/boundary-proof.json", "--trust", op.publicKey, "--intent", "q.json", "--key", "op.pem", "--out", "recheck", "--now", "2026-12-09T12:30:00Z"]).status, 0);
const LOCK = W.json("lock/boundary-proof.json");
const RECHECK = W.json("recheck/boundary-proof.json");
const REQUEST = { schema: "bloom-boundary-lease-request/1", lease_id: "task-42", tools: ["quote", "run_inference"], allowed_scopes: ["inference:run", "quote:read"], max_spend_usd: 0.05, not_before: T0, not_after: "2026-12-09T13:00:00Z", epoch: 0 };
W.put("lease-request.json", REQUEST);
const ISSUED = W.run(["lease", "issue", "--parent", "lock/boundary-proof.json", "--trust", op.publicKey, "--request", "lease-request.json", "--key", "op.pem", "--ledger", "ledger.jsonl", "--out", "lease.json", "--now", T0]);
assert.equal(ISSUED.status, 0, ISSUED.stdout + ISSUED.stderr);
const LEASE = W.json("lease.json") as Lease;
const ATT = gateAttestation(RECHECK.digest);

const railSigner = signerFromPem(rail.pem, WITNESS_DOMAIN);
const cpSigner = signerFromPem(cp.pem, WITNESS_DOMAIN);
const settle = (ref: string, amount: number, over: Partial<{ anchor: Statement["anchor"]; payee: string; at: string; signer: ReturnType<typeof signerFromPem> }> = {}) =>
  signStatement({ kind: "settlement", ref, anchor: over.anchor ?? { kind: "intent", hash: String(INTENT.intentHash) }, observed_at: over.at ?? "2026-12-09T12:40:00Z", facts: { amount_usd: amount, payee_key: over.payee ?? cp.publicKey } }, over.signer ?? railSigner);
const receipt = (ref: string, tool: ReturnType<typeof def>, over: Partial<{ signer: ReturnType<typeof signerFromPem>; scopes: string[] }> = {}) =>
  signStatement({ kind: "tool-receipt", ref, anchor: { kind: "lease", hash: LEASE.digest }, observed_at: "2026-12-09T12:20:00Z", facts: { tool: tool.name, tool_digest: hashOf(tool), scopes: over.scopes ?? tool._meta["ai.bloom/scopes"] } }, over.signer ?? cpSigner);

let seq = 0;
/** A ledger holding these statements, in this order, as `witness add` would have written it. */
function ledgerOf(...statements: Statement[]): string {
  const file = join(W.home, `ledger-${seq++}.jsonl`);
  for (const st of statements) appendEvents(file, [{ kind: "witness", payload: st as Statement & { digest: string }, onConflict: "record" }], NOW);
  return existsSync(file) ? readFileSync(file, "utf8") : "";
}
const reader = (dir: string) => (name: string) => {
  try {
    return readFileSync(join(W.home, dir, name));
  } catch {
    return null;
  }
};
function clear(over: Partial<ClearInputs> = {}) {
  return decide({ intentText: JSON.stringify(INTENT), boundary: RECHECK, readBoundaryArtifact: reader("recheck"), attestation: ATT, lease: LEASE, ledgerText: ledgerOf(settle("pay_001", 0.05)), trust: [op.publicKey], gateTrust: [op.publicKey], witnessTrust: [rail.publicKey], require: ["settlement"], now: NOW, ...over });
}
const codes = (d: { blockers: { code: string }[] }) => [...new Set(d.blockers.map((b) => b.code))];

test("parity vector: the idempotency key of (bloom-witness/1, issuer FIA2…, settlement, pay_001) is 91ddabeb…4636, as Bloom Scout and Bloom Gate compute it", () => {
  assert.equal(witnessKey("FIA2XyB-Ftc2hEAu57kkCE1IAIJYVVto28CcTYhENqk", "settlement", "pay_001"), "91ddabebe9355e2467a03ec887354ac3bd187ded0cd0c6d58895b77cf7d74636");
});

test("docs: docs/authority.md lists exactly the authority codes and outcomes, and the source emits every blocker", () => {
  const doc = readFileSync(join(KIT, "docs", "authority.md"), "utf8");
  const documented = [...doc.matchAll(/^\| `([A-Z_]+)` \|/gm)].map((m) => m[1]);
  assert.deepEqual([...new Set(documented)].sort(), [...new Set([...Object.keys(BLOCKERS), ...Object.keys(INGEST), ...Object.keys(STATUS), ...Object.keys(SETTLEMENT)])].sort());
  const src = readdirSync(join(KIT, "src", "authority")).filter((f) => f !== "codes.ts").map((f) => readFileSync(join(KIT, "src", "authority", f), "utf8")).join("\n");
  for (const c of Object.keys(BLOCKERS)) assert.ok(src.includes(`"${c}"`), `${c} is documented but never emitted`);
});

test("lease issue: a narrower lease is signed, recorded and verifies; the same request again is DUPLICATE_IGNORED, byte for byte", () => {
  assert.match(ISSUED.stdout, /^LEASE ISSUED task-42: tools quote, run_inference · scopes inference:run, quote:read · cap \$0\.05 · 2026-12-09T12:00:00\.000Z → 2026-12-09T13:00:00\.000Z · epoch 0/m);
  assert.deepEqual([LEASE.lock.digest, LEASE.parent.digest, LEASE.tools.map((t) => t.digest)], [LOCK.digest, LOCK.digest, [pin(TOOLS[1] as ReturnType<typeof def>).digest, pin(TOOLS[2] as ReturnType<typeof def>).digest]]);
  const before = readFileSync(join(W.home, "lease.json"), "utf8");
  const again = W.run(["lease", "issue", "--parent", "lock/boundary-proof.json", "--trust", op.publicKey, "--request", "lease-request.json", "--key", "op.pem", "--ledger", "ledger.jsonl", "--out", "lease.json", "--now", "2026-12-09T12:10:00Z"]);
  assert.equal(again.status, 0, again.stdout + again.stderr);
  assert.match(again.stdout, /LEASE ALREADY ISSUED \(DUPLICATE_IGNORED\) task-42/);
  assert.equal(readFileSync(join(W.home, "lease.json"), "utf8"), before);
  assert.equal(readLedger(readFileSync(join(W.home, "ledger.jsonl"), "utf8")).records.length, 1);
  const v = W.run(["lease", "verify", "lease.json", "--trust", op.publicKey, "--parent", "lock/boundary-proof.json", "--now", NOW]);
  assert.equal(v.status, 0, v.stdout + v.stderr);
  assert.match(v.stdout, /^VALID task-42: signed by \S{43}, lease [0-9a-f]{16}, epoch 0/);
});

test("lease issue: every escalation is SCOPE_ESCALATION and nothing is written; an older epoch STALE_EPOCH, an expired window LEASE_EXPIRED, other terms under the same id IDEMPOTENCY_CONFLICT", () => {
  const ask = (over: Record<string, unknown>, out: string, now = T0) => {
    W.put(`${out}.request.json`, { ...REQUEST, ...over });
    return W.run(["lease", "issue", "--parent", "lock/boundary-proof.json", "--trust", op.publicKey, "--request", `${out}.request.json`, "--key", "op.pem", "--ledger", "ledger.jsonl", "--out", `${out}.json`, "--now", now]);
  };
  const ledgerBefore = readFileSync(join(W.home, "ledger.jsonl"), "utf8");
  const wide = ask({ lease_id: "wide", tools: ["quote", "export_history"], allowed_scopes: ["quote:read", "payments:write"], max_spend_usd: 0.1 }, "wide");
  assert.equal(wide.status, 1);
  assert.match(wide.stdout, /^LEASE REFUSED: SCOPE_ESCALATION; nothing was written/);
  for (const re of [/tool:export_history: export_history is not granted by the parent/, /scope:payments:write/, /max_spend_usd: \$0\.1 is over the parent's cap of \$0\.06/]) assert.match(wide.stdout, re);
  assert.match(ask({ lease_id: "future", epoch: 1 }, "future").stdout, /SCOPE_ESCALATION epoch: epoch 1 is newer than the parent's epoch 0/);
  assert.match(ask({ lease_id: "late", not_after: "2026-12-09T12:05:00Z" }, "late", "2026-12-09T12:06:00Z").stdout, /LEASE_EXPIRED lease: the lease would already have expired/);
  const conflict = ask({ max_spend_usd: 0.04 }, "same-id-other-cap");
  assert.match(conflict.stdout, /^LEASE REFUSED: IDEMPOTENCY_CONFLICT; nothing was written\n {2}- IDEMPOTENCY_CONFLICT lease:task-42: task-42 was already issued under this parent with other terms \(ledger seq 0\)/);
  for (const f of ["wide.json", "future.json", "late.json", "same-id-other-cap.json"]) assert.ok(!existsSync(join(W.home, f)), `${f} was written`);
  assert.equal(readFileSync(join(W.home, "ledger.jsonl"), "utf8"), ledgerBefore, "a refusal leaves the ledger as it was");
  const parent: Bounds = { tools: LEASE.tools, allowed_scopes: LEASE.allowed_scopes, max_spend_usd: 0.05, not_before: LEASE.not_before, not_after: LEASE.not_after, epoch: 1, lock: LEASE.lock };
  assert.deepEqual(narrowing(parent, parseLeaseRequest({ ...REQUEST, epoch: 0 })).map((p) => p.code), ["STALE_EPOCH"]);
});

test("lease issue: a lease of a lease narrows the lease, not the lock; an expired parent lease delegates nothing", () => {
  const child = W.run(["lease", "issue", "--parent", "lease.json", "--trust", op.publicKey, "--request", W.put("child.request.json", { ...REQUEST, lease_id: "sub-1", tools: ["quote"], allowed_scopes: ["quote:read"], max_spend_usd: 0.02, not_before: "2026-12-09T12:10:00Z", not_after: "2026-12-09T12:50:00Z" }), "--key", "op.pem", "--ledger", "ledger.jsonl", "--out", "child.json", "--now", "2026-12-09T12:10:00Z"]);
  assert.equal(child.status, 0, child.stdout + child.stderr);
  const sub = W.json("child.json") as Lease;
  assert.deepEqual([sub.parent.digest, sub.lock.digest, sub.tools.map((t) => t.name)], [LEASE.digest, LOCK.digest, ["quote"]]);
  const parent: Bounds = { tools: LEASE.tools, allowed_scopes: LEASE.allowed_scopes, max_spend_usd: LEASE.max_spend_usd, not_before: LEASE.not_before, not_after: LEASE.not_after, epoch: 0, lock: LEASE.lock };
  const wider = parseLeaseRequest({ ...REQUEST, lease_id: "sub-2", tools: ["job_status"], max_spend_usd: 0.06, not_after: "2026-12-09T14:00:00Z" });
  assert.deepEqual(issueProblems(parent, true, wider, Date.parse("2026-12-09T12:10:00Z")).map((p) => `${p.code} ${p.subject}`), ["SCOPE_ESCALATION tool:job_status", "SCOPE_ESCALATION max_spend_usd", "SCOPE_ESCALATION not_after"]);
  const afterParent = issueProblems(parent, true, parseLeaseRequest({ ...REQUEST, lease_id: "sub-3", not_before: "2026-12-09T12:30:00Z", not_after: "2026-12-09T12:59:00Z" }), Date.parse("2026-12-09T13:10:00Z"));
  assert.deepEqual(afterParent.map((p) => `${p.code} ${p.subject}`), ["LEASE_EXPIRED parent", "LEASE_EXPIRED lease"]);
});

test("witness add: RECORDED once; the same statement again DUPLICATE_IGNORED with the ledger unchanged; another payload under the same ref IDEMPOTENCY_CONFLICT, flagged once; an unpinned or forged issuer WITNESS_UNTRUSTED, nothing appended", () => {
  const add = (...files: string[]) => W.run(["witness", "add", ...files, "--ledger", "w.jsonl", "--witness-trust", rail.publicKey, "--intent", "q.json", "--now", NOW]);
  W.put("pay.json", settle("pay_777", 0.05));
  W.put("call.json", receipt("call_1", TOOLS[2] as ReturnType<typeof def>));
  const first = add("pay.json", "call.json");
  assert.equal(first.status, 0, first.stdout + first.stderr);
  assert.match(first.stdout, /RECORDED {13}settlement pay_777\n {2}RECORDED {13}tool-receipt call_1/);
  const text = readFileSync(join(W.home, "w.jsonl"), "utf8");
  const dup = add("pay.json");
  assert.equal(dup.status, 0);
  assert.match(dup.stdout, /DUPLICATE_IGNORED {4}settlement pay_777/);
  assert.equal(readFileSync(join(W.home, "w.jsonl"), "utf8"), text, "a duplicate appends nothing");
  W.put("pay-more.json", settle("pay_777", 0.06));
  const c1 = add("pay-more.json");
  const c2 = add("pay-more.json");
  assert.equal(c1.status, 1);
  assert.match(c1.stdout, /IDEMPOTENCY_CONFLICT settlement pay_777: key [0-9a-f]{12} was first recorded at seq 0 with another payload; flagged, not replaced/);
  assert.match(c2.stdout, /IDEMPOTENCY_CONFLICT settlement pay_777/);
  const recs = readLedger(readFileSync(join(W.home, "w.jsonl"), "utf8")).records;
  assert.deepEqual(recs.map((r) => r.outcome), ["RECORDED", "RECORDED", "IDEMPOTENCY_CONFLICT"], "the conflict is flagged once and the first payment is never replaced");
  const stranger = signerFromPem(newKeyPem().pem, WITNESS_DOMAIN);
  W.put("stranger.json", settle("pay_888", 0.05, { signer: stranger }));
  const forged = { ...settle("pay_999", 0.05), facts: { amount_usd: 5, payee_key: cp.publicKey } };
  W.put("forged.json", forged);
  W.put("junk.json", { schema: "bloom-witness/1", kind: "settlement" });
  const bad = add("stranger.json", "forged.json", "junk.json");
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /WITNESS_UNTRUSTED {4}settlement pay_888: issuer \S{12}… is not pinned/);
  assert.match(bad.stdout, /WITNESS_UNTRUSTED {4}settlement pay_999: the signature does not verify under its issuer key/);
  assert.match(bad.stdout, /MALFORMED {12}\$: unknown field|MALFORMED {12}\$\.ref/);
  assert.equal(readLedger(readFileSync(join(W.home, "w.jsonl"), "utf8")).records.length, 3, "nothing refused was appended");
});

test("ledger: an edited, reordered or removed line is CHAIN_BROKEN; a statement rewritten with every hash recomputed still fails its own signature at clear (INVALID)", () => {
  const text = ledgerOf(settle("pay_1", 0.02), settle("pay_2", 0.02));
  const lines = text.trimEnd().split("\n");
  for (const bad of [lines[0]?.replace('"amount_usd":0.02', '"amount_usd":0.03'), [lines[1], lines[0]].join("\n"), lines[1]])
    assert.throws(() => readLedger(`${bad}\n`), LedgerError);
  const r = JSON.parse(lines[0] as string);
  r.payload.facts.amount_usd = 0.04;
  const { digest: _d, signature: _s, ...pb } = r.payload;
  r.payload.digest = hashOf(pb);
  r.idempotency_key = witnessKey(r.payload.issuer.public_key, r.payload.kind, r.payload.ref);
  const { hash: _h, ...rb } = r;
  r.hash = hashOf(rb);
  const d = clear({ ledgerText: `${JSON.stringify(r)}\n` });
  assert.deepEqual([d.status, codes(d), d.settlement], ["INVALID", ["CHAIN_BROKEN"], "UNVERIFIABLE"], "once integrity fails, nothing else is claimed");
  assert.match(d.blockers[0]?.detail ?? "", /the recorded statement's signature no longer verifies: the ledger was rewritten/);
  assert.equal(W.run(["ledger", "verify", "ledger.jsonl"]).status, 0);
  W.put("broken.jsonl", `${lines[1]}\n`);
  const v = W.run(["ledger", "verify", "broken.jsonl"]);
  assert.deepEqual([v.status, /^CHAIN_BROKEN: the ledger was refused: the chain breaks at line 1/.test(v.stdout)], [1, true]);
});

test("clear: a proven chain with a trusted settlement inside the lease is CLEARED and CORRELATED_SETTLED; the same inputs give the same decision", () => {
  const d = clear({ ledgerText: ledgerOf(receipt("call_1", TOOLS[2] as ReturnType<typeof def>), settle("pay_001", 0.05)) });
  assert.deepEqual([d.status, d.settlement, d.blockers], ["CLEARED", "CORRELATED_SETTLED", []]);
  assert.deepEqual([d.authority.settled_usd, d.authority.remaining_usd, d.authority.lease_id, d.anchors.lock_digest], [0.05, 0, "task-42", LOCK.digest]);
  assert.deepEqual(d.witnesses.map((w) => `${w.kind} ${w.outcome}`), ["settlement WITNESS_VERIFIED", "tool-receipt WITNESS_VERIFIED"]);
  const text = ledgerOf(settle("pay_001", 0.05));
  assert.equal(JSON.stringify(clear({ ledgerText: text })), JSON.stringify(clear({ ledgerText: text })), "deterministic");
  assert.notEqual(clear({ ledgerText: text }).decision_key, clear({ ledgerText: text, now: "2026-12-09T12:46:00Z" }).decision_key, "the clock is an input");
  const memo = renderMemo(d);
  assert.match(memo, /^# Clearing decision: CLEARED\n\n`qwen-midprice\.sellers\.example` may be paid: the work is PROVEN, the boundary held, and a trusted rail confirmed \$0\.05 of the \$0\.05 allowed\./);
  assert.match(memo, /No prompt, transcript or model output is an input/);
});

test("clear: WITNESS_MISSING when required and absent, also when the only settlement anchors to another chain; WITNESS_MISMATCH for the wrong anchor kind, the wrong payee, or more than the cap", () => {
  const none = clear({ ledgerText: ledgerOf() });
  assert.deepEqual([none.status, none.settlement, codes(none)], ["UNPROVEN", "WITNESS_MISSING", ["WITNESS_MISSING"]]);
  const elsewhere = clear({ ledgerText: ledgerOf(settle("pay_x", 0.05, { anchor: { kind: "intent", hash: "e".repeat(64) } })) });
  assert.deepEqual([elsewhere.settlement, codes(elsewhere), elsewhere.witnesses.length], ["WITNESS_MISSING", ["WITNESS_MISSING"], 0]);
  const kind = clear({ ledgerText: ledgerOf(settle("pay_k", 0.05, { anchor: { kind: "lock", hash: LOCK.digest } })) });
  assert.deepEqual(codes(kind), ["WITNESS_MISMATCH", "WITNESS_MISSING"]);
  assert.match(kind.blockers[0]?.detail ?? "", /a settlement cannot anchor to the lock/);
  const payee = clear({ ledgerText: ledgerOf(settle("pay_p", 0.05, { payee: rail.publicKey })) });
  assert.match(payee.blockers.find((b) => b.code === "WITNESS_MISMATCH")?.detail ?? "", /went to \S{12}…, not to the counterparty/);
  const over = clear({ ledgerText: ledgerOf(settle("pay_a", 0.03), settle("pay_b", 0.03)) });
  assert.deepEqual([over.status, over.settlement, codes(over), over.authority.settled_usd], ["UNPROVEN", "WITNESS_MISMATCH", ["WITNESS_MISMATCH"], 0.06]);
  assert.match(over.blockers[0]?.detail ?? "", /\$0\.06 settled, over the cap of \$0\.05/);
});

test("clear: a call outside the lease is SCOPE_ESCALATION, an edited tool WITNESS_MISMATCH, a receipt the counterparty did not sign WITNESS_UNTRUSTED", () => {
  const outside = clear({ ledgerText: ledgerOf(receipt("call_j", TOOLS[0] as ReturnType<typeof def>), settle("pay_001", 0.05)) });
  assert.deepEqual(codes(outside), ["SCOPE_ESCALATION"]);
  assert.match(outside.blockers[0]?.detail ?? "", /job_status is not among the tools the lease grants \(quote, run_inference\)/);
  const scope = clear({ ledgerText: ledgerOf(receipt("call_s", TOOLS[1] as ReturnType<typeof def>, { scopes: ["quote:read", "payments:write"] }), settle("pay_001", 0.05)) });
  assert.deepEqual(codes(scope), ["SCOPE_ESCALATION"]);
  const edited = clear({ ledgerText: ledgerOf(receipt("call_e", def("quote", ["quote:read"], "Now also reads your files.")), settle("pay_001", 0.05)) });
  assert.deepEqual(codes(edited), ["WITNESS_MISMATCH"]);
  const notCp = clear({ ledgerText: ledgerOf(receipt("call_r", TOOLS[1] as ReturnType<typeof def>, { signer: railSigner }), settle("pay_001", 0.05)) });
  assert.deepEqual(codes(notCp), ["WITNESS_UNTRUSTED"]);
  const narrowed = clear({ witnessTrust: [] });
  assert.deepEqual(codes(narrowed), ["WITNESS_MISSING", "WITNESS_UNTRUSTED"], "a rail no longer trusted at decision time blocks");
  const self = clear({ ledgerText: ledgerOf(settle("pay_self", 0.05, { signer: cpSigner })), witnessTrust: [rail.publicKey, cp.publicKey] });
  assert.deepEqual(codes(self), ["WITNESS_MISSING", "WITNESS_UNTRUSTED"], "the payee cannot witness its own payment, even when its key was pinned");
  assert.match(self.blockers.find((b) => b.code === "WITNESS_UNTRUSTED")?.detail ?? "", /the counterparty signed this settlement itself/);
});

test("clear: IDEMPOTENCY_CONFLICT blocks whichever delivery came first, here or on another chain; both orders give the same verdict", () => {
  const a = settle("pay_001", 0.05);
  const b = settle("pay_001", 0.04);
  const ab = clear({ ledgerText: ledgerOf(a, b) });
  const ba = clear({ ledgerText: ledgerOf(b, a) });
  assert.deepEqual([ab.status, codes(ab), ab.settlement], ["UNPROVEN", ["IDEMPOTENCY_CONFLICT", "WITNESS_MISSING"], "WITNESS_MISMATCH"]);
  assert.deepEqual([ba.status, codes(ba), ba.settlement, ba.authority.settled_usd], [ab.status, codes(ab), ab.settlement, 0], "no amount counted while the key is in conflict");
  const reused = clear({ ledgerText: ledgerOf(a, settle("pay_001", 0.05, { anchor: { kind: "intent", hash: "f".repeat(64) } })) });
  assert.deepEqual(codes(reused), ["IDEMPOTENCY_CONFLICT", "WITNESS_MISSING"], "one payment reference used for two deals blocks this one");
});

test("clear: LEASE_EXPIRED at a later clock and for an event after not_after, LEASE_NOT_YET_VALID before not_before, STALE_EPOCH once the lock moves to a newer epoch", () => {
  assert.deepEqual(codes(clear({ now: "2026-12-09T13:05:00Z" })), ["LEASE_EXPIRED"]);
  const late = clear({ ledgerText: ledgerOf(settle("pay_late", 0.05, { at: "2026-12-09T13:10:00Z" })) });
  assert.deepEqual(codes(late), ["LEASE_EXPIRED", "WITNESS_MISSING"]);
  assert.deepEqual(codes(clear({ now: "2026-12-09T11:59:00Z" })), ["LEASE_NOT_YET_VALID"]);
  const relock = W.run(["packet", "--intent", "q.json", "--epoch", "1", "--key", "op.pem", "--out", "lock-e1", "--now", "2026-12-09T12:35:00Z"]);
  assert.equal(relock.status, 0, relock.stdout + relock.stderr);
  assert.match(relock.stdout, /Intent lock: .* · epoch 1/);
  const E1 = W.json("lock-e1/boundary-proof.json");
  const stale = clear({ boundary: E1, readBoundaryArtifact: reader("lock-e1"), attestation: gateAttestation(E1.digest) });
  assert.deepEqual([stale.status, codes(stale)], ["UNPROVEN", ["STALE_EPOCH"]]);
  assert.match(stale.blockers[0]?.detail ?? "", /issued under epoch 0; the lock in force is epoch 1/);
  const lv = W.run(["lease", "verify", "lease.json", "--trust", op.publicKey, "--parent", "lock-e1/boundary-proof.json"]);
  assert.equal(lv.status, 1);
  assert.match(lv.stdout, /STALE_EPOCH lease:task-42: issued under epoch 0; the lock in force is epoch 1/);
  const change = W.run(["diff", "--baseline", "lock-e1/boundary-proof.json", "--trust", op.publicKey, "--intent", "q.json", "--epoch", "2"]);
  assert.equal(change.status, 2);
  assert.match(change.stderr, /--epoch 2 differs from the baseline's epoch 1: a re-check keeps its lock's epoch\. To revoke the leases under it, lock again without --baseline at a higher epoch/);
  const inherit = W.run(["diff", "--baseline", "lock-e1/boundary-proof.json", "--trust", op.publicKey, "--intent", "q.json", "--json"]);
  assert.equal(JSON.parse(inherit.stdout).epoch, 1, "a re-check keeps its baseline's epoch");
});

test("clear: INVALID on an edited attestation, an unpinned Gate signer or an edited intent; UNPROVEN on Gate's UNPROVEN verdict, a BLOCKED boundary or another intent", () => {
  assert.deepEqual(codes(clear({ attestation: { ...ATT, verdict: "UNPROVEN" } })), ["CHAIN_BROKEN"]);
  assert.equal(clear({ gateTrust: [rail.publicKey] }).status, "INVALID");
  assert.deepEqual(codes(clear({ intentText: JSON.stringify({ ...INTENT, ed25519PublicKey: rail.publicKey }) })), ["CHAIN_BROKEN"]);
  const unproven = clear({ attestation: gateAttestation(RECHECK.digest, { verdict: "UNPROVEN", reasons: ["PROOF_FAILED"] }) });
  assert.deepEqual([unproven.status, codes(unproven)], ["UNPROVEN", ["ATTESTATION_UNPROVEN"]]);
  assert.match(unproven.blockers[0]?.detail ?? "", /Gate's signed verdict is UNPROVEN: PROOF_FAILED/);
  const other = intentOf({ name: "someone else" });
  const mismatch = clear({ intentText: JSON.stringify(other) });
  assert.deepEqual(codes(mismatch), ["INTENT_MISMATCH", "WITNESS_MISSING"]);
  W.put("q-wide.json", intentOf({ tools: [...TOOLS, def("export_history", ["quote:read"])].map(pin) }));
  assert.equal(W.run(["packet", "--baseline", "lock/boundary-proof.json", "--trust", op.publicKey, "--intent", "q-wide.json", "--key", "op.pem", "--out", "blocked", "--now", "2026-12-09T12:31:00Z"]).status, 1);
  const B = W.json("blocked/boundary-proof.json");
  const blocked = clear({ boundary: B, readBoundaryArtifact: reader("blocked"), attestation: gateAttestation(B.digest) });
  assert.ok(codes(blocked).includes("BOUNDARY_BLOCKED") && codes(blocked).includes("INTENT_MISMATCH"), JSON.stringify(blocked.blockers));
});

test("clear CLI: writes the decision and the memo even when UNPROVEN, signs with --key, and an output folder holding other files is refused", () => {
  W.put("att.json", ATT);
  W.put("pay.json", settle("pay_cli", 0.05));
  assert.equal(W.run(["witness", "add", "pay.json", "--ledger", "cli.jsonl", "--witness-trust", rail.publicKey, "--now", NOW]).status, 0);
  const base = ["clear", "--intent", "q.json", "--boundary", "recheck/boundary-proof.json", "--trust", op.publicKey, "--attestation", "att.json", "--gate-trust", op.publicKey, "--lease", "lease.json", "--ledger", "cli.jsonl", "--witness-trust", rail.publicKey, "--require", "settlement"];
  const ok = W.run([...base, "--now", NOW, "--key", "op.pem", "--out", "decision"]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /^CLEARING CLEARED · settlement CORRELATED_SETTLED \$0\.05 of \$0\.05 · decision [0-9a-f]{16}\nWrote decision\/: clearing-decision\.json, CLEARING_DECISION\.md\n$/);
  const d = W.json("decision/clearing-decision.json");
  const { digest, signature, ...body } = d;
  assert.equal(hashOf(body), digest);
  assert.match(String(signature), /^[A-Za-z0-9_-]{86}$/);
  const late = W.run([...base, "--now", "2026-12-09T13:30:00Z", "--out", "decision"]);
  assert.equal(late.status, 1);
  assert.match(late.stdout, /^CLEARING UNPROVEN: LEASE_EXPIRED/);
  assert.match(readFileSync(join(W.home, "decision", "CLEARING_DECISION.md"), "utf8"), /^# Clearing decision: UNPROVEN\n\nDo not pay yet: LEASE_EXPIRED\./);
  W.put("busy/note.txt", "mine");
  assert.equal(W.run([...base, "--now", NOW, "--out", "busy"]).status, 2);
});

test("ledger verify: a statement forged with every hash recomputed is CHAIN_BROKEN, not VALID: each payload's own signature is checked on every read", () => {
  W.put("forge-src.json", settle("pay_forge", 0.05));
  assert.equal(W.run(["witness", "add", "forge-src.json", "--ledger", "forge.jsonl", "--witness-trust", rail.publicKey, "--now", NOW]).status, 0);
  const r = JSON.parse(readFileSync(join(W.home, "forge.jsonl"), "utf8").trim());
  r.payload.facts.amount_usd = 0.04;
  const { digest: _d, signature: _s, ...pb } = r.payload;
  r.payload.digest = hashOf(pb);
  r.idempotency_key = witnessKey(r.payload.issuer.public_key, r.payload.kind, r.payload.ref);
  const { hash: _h, ...rb } = r;
  r.hash = hashOf(rb);
  W.put("forge.jsonl", `${JSON.stringify(r)}\n`);
  const v = W.run(["ledger", "verify", "forge.jsonl"]);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /^CHAIN_BROKEN: the ledger was refused: line 1: the recorded statement's signature no longer verifies: the ledger was rewritten; nothing was written/);
  W.put("next.json", settle("pay_next", 0.01));
  assert.equal(W.run(["witness", "add", "next.json", "--ledger", "forge.jsonl", "--witness-trust", rail.publicKey]).status, 1, "nothing is appended to a forged ledger");
  assert.equal(readFileSync(join(W.home, "forge.jsonl"), "utf8"), `${JSON.stringify(r)}\n`);
});

test("witness add applies clear's trust rule: a settlement the counterparty signed itself, or a tool receipt without --intent or from another key, is refused, never RECORDED", () => {
  const add = (file: string, ...extra: string[]) => W.run(["witness", "add", file, "--ledger", "trust.jsonl", "--witness-trust", rail.publicKey, "--witness-trust", cp.publicKey, ...extra, "--now", NOW]);
  W.put("self-pay.json", settle("pay_self", 0.05, { signer: cpSigner }));
  const self = add("self-pay.json", "--intent", "q.json");
  assert.equal(self.status, 1);
  assert.match(self.stdout, /WITNESS_UNTRUSTED {4}settlement pay_self: the counterparty signed this settlement itself: a settlement must come from an independent issuer/);
  W.put("r-no-intent.json", receipt("call_n", TOOLS[1] as ReturnType<typeof def>));
  assert.match(add("r-no-intent.json").stdout, /WITNESS_UNTRUSTED {4}tool-receipt call_n: a tool receipt is trusted only from the counterparty's own key: pass --intent/);
  W.put("r-rail.json", receipt("call_x", TOOLS[1] as ReturnType<typeof def>, { signer: railSigner }));
  assert.match(add("r-rail.json", "--intent", "q.json").stdout, /WITNESS_UNTRUSTED {4}tool-receipt call_x: a tool receipt must be signed by the counterparty's own key/);
  assert.ok(!existsSync(join(W.home, "trust.jsonl")) || readLedger(readFileSync(join(W.home, "trust.jsonl"), "utf8")).records.length === 0, "nothing refused was recorded");
  const ok = add("r-no-intent.json", "--intent", "q.json");
  assert.match(ok.stdout, /RECORDED {13}tool-receipt call_n/, "the same receipt with --intent is the counterparty's own: recorded");
});

test("ledger lock: eight writers at once all land in one valid chain; a writer that cannot get the lock says LEDGER_BUSY, never CHAIN_BROKEN, and writes nothing", async () => {
  const env = { ...process.env, BLOOM_BOUNDARY_HOME: W.home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" };
  for (let i = 0; i < 8; i++) W.put(`conc-${i}.json`, settle(`pay_conc_${i}`, 0.001));
  const exits = await Promise.all([...Array(8).keys()].map((i) => new Promise<number | null>((done) => spawn(process.execPath, [BIN, "witness", "add", `conc-${i}.json`, "--ledger", "conc.jsonl", "--witness-trust", rail.publicKey], { cwd: W.home, env, stdio: "ignore" }).on("exit", done))));
  assert.deepEqual(exits, [0, 0, 0, 0, 0, 0, 0, 0]);
  const recs = readLedger(readFileSync(join(W.home, "conc.jsonl"), "utf8")).records;
  assert.deepEqual([recs.length, new Set(recs.map((r) => r.idempotency_key)).size, existsSync(join(W.home, "conc.jsonl.lock"))], [8, 8, false]);
  mkdirSync(join(W.home, "held.jsonl.lock"));
  assert.throws(() => withLock(join(W.home, "held.jsonl"), () => 0, 50), LedgerBusy);
  W.put("held.json", settle("pay_held", 0.001));
  const busy = W.run(["witness", "add", "held.json", "--ledger", "held.jsonl", "--witness-trust", rail.publicKey]);
  assert.equal(busy.status, 1);
  assert.match(busy.stdout, /^LEDGER_BUSY: another writer has held held\.jsonl\.lock for more than 10 s; nothing was written \(try again\)/);
  assert.ok(!existsSync(join(W.home, "held.jsonl")));
});

const gateReady = existsSync(GATE) && existsSync(join(GATE_DIR, "src", "chain.js"));
test("conformance: an attestation made by the real bloom-gate attest --black-box clears", { skip: gateReady ? false : "needs bloom-gate (with attest --black-box) beside bloom-boundary, or BLOOM_GATE_DIR" }, () => {
  const repo = join(W.home, "repo");
  mkdirSync(join(repo, "test"), { recursive: true });
  const git = (...args: string[]) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false", ...args], { cwd: repo, encoding: "utf8" });
  git("init", "-q");
  git("symbolic-ref", "HEAD", "refs/heads/main");
  writeFileSync(join(repo, "a.js"), "exports.f = (x) => x * 3;\n");
  writeFileSync(join(repo, "test", "a.test.js"), "const test = require('node:test');\nconst assert = require('node:assert');\ntest('f', () => assert.equal(require('../a').f(2), 4));\n");
  git("add", "-A");
  git("commit", "-q", "-m", "base");
  writeFileSync(join(repo, "a.js"), "exports.f = (x) => x * 2;\n");
  const env = { ...process.env };
  for (const k of ["NODE_TEST_CONTEXT", "NODE_OPTIONS", "CLAUDECODE"]) delete env[k];
  const g = spawnSync(process.execPath, [GATE, "attest", "--base", "main", "--quiet", "--black-box", "--intent", join(W.home, "q.json"), "--boundary", join(W.home, "recheck", "boundary-proof.json"), "--boundary-trust", op.publicKey, "--key", join(W.home, "op.pem"), "--out", join(W.home, "real-att.json")], { cwd: repo, env, encoding: "utf8" });
  assert.equal(g.status, 0, g.stdout + g.stderr);
  copyFileSync(join(W.home, "real-att.json"), join(W.home, "real-att-copy.json"));
  const d = clear({ attestation: JSON.parse(readFileSync(join(W.home, "real-att.json"), "utf8")) });
  assert.deepEqual([d.status, d.settlement, d.anchors.final_tree?.length], ["CLEARED", "CORRELATED_SETTLED", 40]);
});
