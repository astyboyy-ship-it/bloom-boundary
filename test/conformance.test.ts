import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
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
