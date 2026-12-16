import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runConformance } from "../src/conformance/run.ts";
import { BOUNDARY_VECTORS, buildBoundaryVectors, KERNEL_VECTORS } from "../src/conformance/vectors.ts";

const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const run = (args: string[]) => spawnSync(process.execPath, [join(KIT, "scripts", "conformance.ts"), ...args], { cwd: KIT, env: { ...process.env, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
const tmp = () => mkdtempSync(join(tmpdir(), "bb-conformance-"));
const kernel = JSON.parse(readFileSync(KERNEL_VECTORS, "utf8"));
const ours = JSON.parse(readFileSync(BOUNDARY_VECTORS, "utf8"));

test("the conformance script runs every kernel vector and every Boundary vector, prints a row each, and exits 0", () => {
  const r = run([]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  // pin + vectors + requirements + PINNED for the kernel; pin + vectors + requirements for Boundary
  const total = 1 + kernel.vectors.length + kernel.requirements.length + 1 + 1 + ours.vectors.length + ours.requirements.length;
  assert.match(r.stdout, new RegExp(`Conformance: ${total} passed, 0 failed, of ${total}\\.`));
  assert.match(r.stdout, /^RESULT {2}SUITE/m);
  for (const v of [...kernel.vectors, ...ours.vectors]) assert.ok(r.stdout.includes(v.name.slice(0, 60)), v.name);
  const json = JSON.parse(run(["--json"]).stdout) as { rows: { suite: string; result: string }[] };
  assert.equal(json.rows.length, total);
  assert.ok(json.rows.every((x) => x.result === "PASS"));
  assert.ok(json.rows.some((x) => x.suite === "kernel") && json.rows.some((x) => x.suite === "boundary"));
});

test("the committed Boundary vectors are exactly what the code makes now (regenerate with scripts/make-vectors.ts)", () => {
  assert.equal(readFileSync(BOUNDARY_VECTORS, "utf8"), `${JSON.stringify(buildBoundaryVectors(), null, 2)}\n`);
});

test("a vector whose expectation the verifier does not reach is a FAIL row and exit 1, with the reason", () => {
  const dir = tmp();
  const wrong = structuredClone(ours);
  wrong.vectors[0].expect = "HELD:reader_drift";
  wrong.requirements[1].expect = true;
  writeFileSync(join(dir, "v.json"), JSON.stringify(wrong));
  const r = run(["--boundary-vectors", join(dir, "v.json")]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^FAIL {4}boundary {2}posture matches the lock.*HELD:reader_drift +ADMITTED$/m);
  assert.match(r.stdout, /Conformance: \d+ passed, 2 failed/);
  // A REJECTED vector that started to pass would be a hole: it fails the row too.
  const lax = structuredClone(ours);
  lax.vectors.find((v: { name: string }) => v.name === "value changed after signing").expect = "ADMITTED";
  writeFileSync(join(dir, "lax.json"), JSON.stringify(lax));
  assert.equal(run(["--boundary-vectors", join(dir, "lax.json")]).status, 1);
});

test("an unreadable vectors file is a FAIL, never a silent skip", () => {
  const r = run(["--boundary-vectors", join(tmp(), "missing.json")]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^FAIL {4}boundary {2}Boundary's vectors file can be read/m);
});

test("vectors made by other judging code fail the pin row and say how to remake them", () => {
  const dir = tmp();
  writeFileSync(join(dir, "v.json"), JSON.stringify({ ...ours, checker: { ...ours.checker, sha256: "b".repeat(64) } }));
  const r = run(["--boundary-vectors", join(dir, "v.json")]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /FAIL {4}boundary {2}the posture checker is the code the vectors were made with +same code +different code\n +the code that judges changed: run node scripts\/make-vectors\.ts/);
});

test("a vendored kernel copy that differs from its pins fails, even though its own vectors would still pass", () => {
  const dir = tmp();
  cpSync(join(KIT, "vendor", "bloom-claim"), join(dir, "bloom-claim"), { recursive: true });
  writeFileSync(join(dir, "bloom-claim", "README.md"), "edited\n");
  const rows = runConformance({ kernelVectors: join(dir, "bloom-claim", "vectors", "vectors.json") });
  const pinRow = rows.find((x) => x.name === "the vendored kernel matches PINNED.json");
  assert.equal(pinRow?.result, "FAIL");
  assert.match(pinRow?.got ?? "", /changed: README\.md/);
  assert.equal(rows.filter((x) => x.result === "FAIL").length, 1, "only the pin row fails: the vectors alone would not catch it");
});

// B5: S3 to S5 need Bloom Exchange's packages/scout, which its public main does not carry. They are not stubbed: a
// stub would test the stub, not Bloom's engine. With --scenarios they are SKIP rows with the kit's reason.
const fakeExchange = () => {
  const dir = tmp();
  mkdirSync(join(dir, "packages", "core", "src"), { recursive: true });
  return dir;
};
const fakeKit = (body: string) => {
  const file = join(tmp(), "kit.mjs");
  writeFileSync(file, body);
  return file;
};
const scenarioRowsOf = (kitBin: string) => runConformance({ scenarios: true, kitBin, env: { ...process.env, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" } }).filter((x) => x.suite === "scenario");

test("--scenarios runs the kit: S1 and S2 pass on the real Gate engine, S3 to S5 are SKIP with the reason, never PASS", () => {
  const r = spawnSync(process.execPath, [join(KIT, "scripts", "conformance.ts"), "--scenarios", "--json"], { cwd: KIT, env: { ...process.env, BLOOM_EXCHANGE_DIR: fakeExchange(), NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const rows = (JSON.parse(r.stdout) as { rows: { suite: string; name: string; result: string; note?: string }[] }).rows.filter((x) => x.suite === "scenario");
  assert.deepEqual(rows.map((x) => `${x.name.split(" ")[0]} ${x.result}`), ["S1 PASS", "S2 PASS", "S3 SKIP", "S4 SKIP", "S5 SKIP"]);
  for (const x of rows.slice(2)) assert.match(x.note ?? "", /has no packages\/scout/);
  const text = spawnSync(process.execPath, [join(KIT, "scripts", "conformance.ts"), "--scenarios"], { cwd: KIT, env: { ...process.env, BLOOM_EXCHANGE_DIR: fakeExchange(), NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" }).stdout;
  assert.match(text, /^SKIP {4}scenario {2}S3 .* not run\n {8}this Bloom Exchange checkout has no packages\/scout/m);
  const m = /Conformance: (\d+) passed, 0 failed, 3 skipped \(not run, so not passed\), of (\d+)\./.exec(text);
  assert.ok(m, text.slice(-300));
  assert.equal(Number(m[1]) + 3, Number(m[2]), "a skipped scenario is not counted as passed");
});

test("a scenario with a case that slipped is a FAIL row, and a skipped one stays SKIP even when the rest pass", () => {
  const report = { scenarios: [{ id: "S1", title: "one", cases: [{ verdict: "HELD" }, { verdict: "SLIPPED" }] }, { id: "S2", title: "two", cases: [{ verdict: "HELD" }, { verdict: "KNOWN_GAP" }] }], skipped: [{ id: "S3", title: "three", reason: "not here" }] };
  const rows = scenarioRowsOf(fakeKit(`process.stdout.write(${JSON.stringify(JSON.stringify(report))}); process.exit(1);`));
  assert.deepEqual(rows.map((x) => x.result), ["FAIL", "PASS", "SKIP"]);
  assert.equal(rows[0].got, "1 of 2 not as expected");
  assert.match(rows[0].note ?? "", /SLIPPED/);
  assert.equal(rows[1].got, "as expected, 1 known gap listed");
  assert.equal(rows[2].note, "not here");
});

test("a kit that cannot run at all is a FAIL row with its message, not an empty pass", () => {
  const rows = scenarioRowsOf(fakeKit(`process.stderr.write("bloom-boundary: Bloom Gate was not found\\n  fix: clone it beside this kit\\n"); process.exit(3);`));
  assert.equal(rows.length, 1);
  assert.equal(rows[0].result, "FAIL");
  assert.equal(rows[0].got, "did not run (exit 3)");
  assert.equal(rows[0].note, "bloom-boundary: Bloom Gate was not found");
});
