import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { decide, type ClearInputs } from "../src/authority/clear.ts";
import { siblingBudgetProblems, type Lease } from "../src/authority/lease.ts";
import { readLedger } from "../src/authority/ledger.ts";
import { hashOf, newKeyPem, signerFromPem } from "../src/posture/proof.ts";

/**
 * Budget conservation across sibling leases (--conserve-budget): the attack is many small siblings, each inside the
 * parent's cap, that together hold far more than it. Through the real CLI, with and without the rule.
 */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
const T0 = "2026-12-09T12:00:00Z";
const NOW = "2026-12-09T12:45:00Z";
const op = newKeyPem();
const cp = newKeyPem();
const def = (name: string, scopes: string[]) => ({ name, description: `${name} does one thing.`, inputSchema: { type: "object" }, _meta: { "ai.bloom/scopes": scopes } });
const TOOLS = [def("quote", ["quote:read"]), def("run_inference", ["inference:run"])];
const body = { schema: "bloom-agent-intent/1", agentId: "qwen-midprice.sellers.example", name: "qwen-midprice", sourceUri: "file:cards/qwen.agent-card.json", sourceKind: "a2a-card", endpoint: "https://qwen-midprice.sellers.example/a2a", capabilities: ["quote", "run_inference"], tools: TOOLS.map((d) => ({ name: d.name, digest: hashOf(d), scopes: d._meta["ai.bloom/scopes"] })), constraints: { maxSpendUsd: 0.06, maxLatencyMs: 800, allowedScopes: ["inference:run", "quote:read"] }, ed25519PublicKey: cp.publicKey };
const INTENT = { ...body, intentHash: hashOf(body) };

const home = mkdtempSync(join(tmpdir(), "bb-budget-"));
mkdirSync(join(home, "ws"));
const put = (name: string, v: unknown) => (writeFileSync(join(home, name), typeof v === "string" ? v : JSON.stringify(v, null, 2)), name);
const json = (name: string) => JSON.parse(readFileSync(join(home, name), "utf8"));
const ENV = { ...process.env, BLOOM_BOUNDARY_HOME: home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" };
const run = (args: string[]) => spawnSync(process.execPath, [BIN, ...args], { cwd: home, env: ENV, encoding: "utf8" });
const runAsync = (args: string[]) =>
  new Promise<{ status: number | null; stdout: string }>((res) => {
    const c = spawn(process.execPath, [BIN, ...args], { cwd: home, env: ENV });
    let stdout = "";
    c.stdout.on("data", (d) => (stdout += d));
    c.on("close", (status) => res({ status, stdout }));
  });
put("op.pem", op.pem);
put("q.json", INTENT);
assert.equal(run(["packet", "--intent", "q.json", "--key", "op.pem", "--out", "lock", "--now", T0]).status, 0);
assert.equal(run(["packet", "--baseline", "lock/boundary-proof.json", "--trust", op.publicKey, "--intent", "q.json", "--key", "op.pem", "--out", "recheck", "--now", "2026-12-09T12:30:00Z"]).status, 0);
const LOCK = json("lock/boundary-proof.json");
const RECHECK = json("recheck/boundary-proof.json");

let n = 0;
/** Issues one lease of `cap` under `parent` into `ledger`; returns the CLI's answer. */
function issue(ledger: string, cap: number, opts: { parent?: string; conserve?: boolean; id?: string; tools?: string[] } = {}) {
  const id = opts.id ?? `task-${n++}`;
  put(`${id}.request.json`, { schema: "bloom-boundary-lease-request/1", lease_id: id, tools: opts.tools ?? ["quote"], allowed_scopes: ["quote:read"], max_spend_usd: cap, not_before: T0, not_after: "2026-12-09T13:00:00Z", epoch: 0 });
  const r = run(["lease", "issue", "--parent", opts.parent ?? "lock/boundary-proof.json", "--trust", op.publicKey, "--request", `${id}.request.json`, "--key", "op.pem", "--ledger", ledger, "--out", `${id}.json`, "--now", T0, ...(opts.conserve ? ["--conserve-budget"] : [])]);
  return { ...r, id };
}
const recorded = (ledger: string) => readLedger(readFileSync(join(home, ledger), "utf8")).records.filter((r) => r.kind === "lease");

test("the attack: without --conserve-budget, many small siblings together hold far more than the lock's cap (each alone is inside it)", () => {
  for (let i = 0; i < 6; i++) assert.equal(issue("open.jsonl", 0.05).status, 0);
  const total = recorded("open.jsonl").reduce((s, r) => s + (r.payload as unknown as Lease).max_spend_usd, 0);
  assert.ok(total > 0.06 * 4, `six leases of $0.05 hold $${total} under a $0.06 lock: the gap --conserve-budget closes`);
});

test("--conserve-budget: siblings fill the lock's cap exactly, and the next one is BUDGET_EXCEEDED with nothing written", () => {
  for (const cap of [0.02, 0.02, 0.01, 0.01]) assert.equal(issue("conserve.jsonl", cap, { conserve: true }).status, 0);
  const before = readFileSync(join(home, "conserve.jsonl"), "utf8");
  const over = issue("conserve.jsonl", 0.000001, { conserve: true });
  assert.equal(over.status, 1, over.stdout + over.stderr);
  assert.match(over.stdout, /^LEASE REFUSED: BUDGET_EXCEEDED; nothing was written\n {2}- BUDGET_EXCEEDED lease:task-\d+: 5 leases under lock:[0-9a-f]{12} would hold \$0\.060001 together, over the parent's cap of \$0\.06/);
  assert.equal(readFileSync(join(home, "conserve.jsonl"), "utf8"), before, "the ledger is unchanged");
  assert.throws(() => readFileSync(join(home, `${over.id}.json`)), "no lease file is written");
  // Issuing the same lease again is DUPLICATE_IGNORED, not a second share of the budget.
  const first = recorded("conserve.jsonl")[0].payload as unknown as Lease;
  const again = issue("conserve.jsonl", first.max_spend_usd, { conserve: true, id: first.lease_id });
  assert.equal(again.status, 0, again.stdout);
  assert.match(again.stdout, /DUPLICATE_IGNORED/);
});

test("--conserve-budget: naming a re-check of the lock as parent does not open a second budget", () => {
  assert.equal(issue("alt.jsonl", 0.04, { conserve: true }).status, 0);
  const viaRecheck = issue("alt.jsonl", 0.04, { conserve: true, parent: "recheck/boundary-proof.json" });
  assert.equal(viaRecheck.status, 1, viaRecheck.stdout);
  assert.match(viaRecheck.stdout, /BUDGET_EXCEEDED/);
  assert.equal(issue("alt.jsonl", 0.02, { conserve: true, parent: "recheck/boundary-proof.json" }).status, 0, "what is left of the one budget can still be used");
});

test("--conserve-budget: under a lease, its children share that lease's cap, level by level", () => {
  const parent = issue("nested.jsonl", 0.04, { conserve: true });
  assert.equal(parent.status, 0);
  const kids = [0.02, 0.02].map((cap) => issue("nested.jsonl", cap, { conserve: true, parent: `${parent.id}.json` }));
  for (const k of kids) assert.equal(k.status, 0, k.stdout);
  const third = issue("nested.jsonl", 0.01, { conserve: true, parent: `${parent.id}.json` });
  assert.equal(third.status, 1);
  assert.match(third.stdout, /BUDGET_EXCEEDED lease:task-\d+: 3 leases under lease:[0-9a-f]{12} would hold \$0\.05 together, over the parent's cap of \$0\.04/);
  // The lock's own budget still has $0.02 left beside the $0.04 lease.
  assert.equal(issue("nested.jsonl", 0.02, { conserve: true }).status, 0);
  assert.equal(issue("nested.jsonl", 0.01, { conserve: true }).status, 1);
});

test("--conserve-budget holds under concurrency: eight issuers racing for a $0.06 lock get exactly three $0.02 leases", async () => {
  const ids = Array.from({ length: 8 }, (_, i) => `race-${i}`);
  for (const id of ids) put(`${id}.request.json`, { schema: "bloom-boundary-lease-request/1", lease_id: id, tools: ["quote"], allowed_scopes: ["quote:read"], max_spend_usd: 0.02, not_before: T0, not_after: "2026-12-09T13:00:00Z", epoch: 0 });
  const results = await Promise.all(ids.map((id) => runAsync(["lease", "issue", "--parent", "lock/boundary-proof.json", "--trust", op.publicKey, "--request", `${id}.request.json`, "--key", "op.pem", "--ledger", "race.jsonl", "--out", `${id}.json`, "--now", T0, "--conserve-budget"])));
  assert.equal(results.filter((r) => r.status === 0).length, 3, results.map((r) => r.stdout).join("\n"));
  assert.equal(results.filter((r) => /BUDGET_EXCEEDED/.test(r.stdout)).length, 5);
  assert.equal(recorded("race.jsonl").length, 3);
});

test("the rule in isolation: a parent with no cap has nothing to conserve; micro-USD sums never meet a float rounding", () => {
  const lease = (id: string, cap: number) => ({ lease_id: id, max_spend_usd: cap, parent: { schema: "bloom-boundary-lease/1", digest: "p".repeat(64) }, lock: { digest: "l".repeat(64), intent_hash: "i".repeat(64), epoch: 0 } }) as unknown as Lease;
  const tenths = Array.from({ length: 5 }, (_, i) => lease(`t${i}`, 0.1));
  assert.deepEqual(siblingBudgetProblems({ key: `lease:${"p".repeat(64)}`, max_spend_usd: 0.6 }, tenths, { lease_id: "t5", max_spend_usd: 0.1 }), [], "0.1 six times is exactly 0.6");
  assert.equal(siblingBudgetProblems({ key: `lease:${"p".repeat(64)}`, max_spend_usd: 0.6 }, tenths, { lease_id: "t5", max_spend_usd: 0.100001 })[0]?.code, "BUDGET_EXCEEDED");
  assert.deepEqual(siblingBudgetProblems({ key: `lease:${"p".repeat(64)}`, max_spend_usd: null }, tenths, { lease_id: "t5", max_spend_usd: 99 }), []);
});

test("clear --conserve-budget: an over-issued ledger is BUDGET_EXCEEDED, a lease missing from it LEASE_UNRECORDED; without the flag, the decision is as before", () => {
  // Gate's attestation, as `gate attest --black-box` writes one (authority.test.ts checks the real Gate path).
  const attBody = { schema: "bloom-gate-attestation/1", subject: { base: { ref: "main", tree: "b".repeat(40), commit: null }, target: { ref: "working tree", tree: "a".repeat(40), commit: null }, run_tree: "c".repeat(40) }, chain: { intent_hash: INTENT.intentHash, boundary: { digest: RECHECK.digest, signer: op.publicKey, gate: "PASS", intent_hash: INTENT.intentHash, baseline_digest: LOCK.digest }, final_tree: "a".repeat(40) }, inspection: { mode: "zero-thought-deterministic", reasoning_tokens_inspected: 0, inputs: ["git-trees"] }, verdict: "PROVEN", reasons: [], signer: { kind: "key-file", label: "key file held by the operator", public_key: op.publicKey } };
  const att = { ...attBody, digest: hashOf(attBody), signature: signerFromPem(op.pem, "BLOOM-GATE-ATTESTATION-v1").sign(hashOf(attBody)) };
  const reader = (name: string) => {
    try {
      return readFileSync(join(home, "recheck", name));
    } catch {
      return null;
    }
  };
  const lease = json(`${recorded("open.jsonl")[0].payload.lease_id}.json`) as Lease;
  const base = (over: Partial<ClearInputs>) => decide({ intentText: JSON.stringify(INTENT), boundary: RECHECK, readBoundaryArtifact: reader, attestation: att, lease, ledgerText: readFileSync(join(home, "open.jsonl"), "utf8"), trust: [op.publicKey], gateTrust: [op.publicKey], witnessTrust: [], require: [], now: NOW, ...over });
  const codes = (d: { blockers: { code: string }[] }) => [...new Set(d.blockers.map((b) => b.code))];
  assert.equal(base({}).status, "CLEARED", "without the flag, nothing changes");
  const over = base({ conserveBudget: true });
  assert.equal(over.status, "UNPROVEN");
  assert.deepEqual(codes(over), ["BUDGET_EXCEEDED"]);
  assert.notEqual(over.decision_key, base({}).decision_key, "the flag is part of what was decided");
  const fits = json(`${recorded("conserve.jsonl")[0].payload.lease_id}.json`) as Lease;
  assert.equal(base({ conserveBudget: true, lease: fits, ledgerText: readFileSync(join(home, "conserve.jsonl"), "utf8") }).status, "CLEARED");
  assert.deepEqual(codes(base({ conserveBudget: true, lease: fits, ledgerText: readFileSync(join(home, "open.jsonl"), "utf8") })), ["LEASE_UNRECORDED"]);
  assert.deepEqual(codes(base({ conserveBudget: true, lease: fits, ledgerText: null })), ["LEASE_UNRECORDED"]);
  // A child lease whose own parent lease is in the ledger: each level is checked.
  const nested = recorded("nested.jsonl").map((r) => r.payload as unknown as Lease);
  const child = nested.find((l) => l.parent.schema === "bloom-boundary-lease/1") as Lease;
  assert.equal(base({ conserveBudget: true, lease: child, ledgerText: readFileSync(join(home, "nested.jsonl"), "utf8") }).status, "CLEARED");
});
