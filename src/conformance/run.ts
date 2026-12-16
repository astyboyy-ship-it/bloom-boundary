import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import * as K from "../../vendor/bloom-claim/src/bloom-claim.js";
import { contractChecker } from "../../vendor/bloom-claim/src/contract-checks.js";
import { postureChecker } from "../posture/claim.ts";
import { BOUNDARY_VECTORS, KERNEL_VECTORS, outcome, type BoundaryVectors } from "./vectors.ts";

/**
 * `npm run conformance`: every shared bloom-claim/1 vector the vendored kernel ships, then Boundary's own adapter
 * vectors, each checked offline and printed as one row. A row passes only when the verifier reaches exactly the
 * expected status; a vectors file that cannot be read is a failed row, never a silent skip. Exit 0 only when no
 * row failed.
 */
export type Row = { suite: string; name: string; expect: string; got: string; result: "PASS" | "FAIL" | "SKIP"; note?: string };

const row = (suite: string, name: string, expect: unknown, got: unknown, note?: string): Row => ({ suite, name, expect: String(expect), got: String(got), result: String(expect) === String(got) ? "PASS" : "FAIL", ...(note && String(expect) !== String(got) && { note }) });

function kernelRows(file: string): Row[] {
  const S = "kernel";
  let V: { checker: unknown; reviewers: string[]; sources: Record<string, unknown>; vectors: { name: string; claim: K.Claim; expect: string }[]; requirements: { name: string; requirement: K.Requirement; expect: boolean }[] };
  try {
    V = JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    return [{ suite: S, name: "the kernel's vectors file can be read", expect: "readable", got: "unreadable", result: "FAIL", note: e instanceof Error ? e.message : String(e) }];
  }
  const rows: Row[] = [];
  const pin = { name: contractChecker.name, version: contractChecker.version, sha256: contractChecker.sha256 };
  rows.push(row(S, "the contract checker is the code the vectors were made with", "same code", K.canonicalize(pin) === K.canonicalize(V.checker) ? "same code" : "different code"));
  const checkers = K.registry(contractChecker, K.reviewChecker(V.reviewers));
  const sources = Object.fromEntries(Object.entries(V.sources).map(([k, pages]) => [k, { pages }]));
  for (const v of V.vectors) {
    const r = K.verifyClaim(v.claim, { checkers, context: { sources, siblings: V.vectors.map((x) => x.claim) } });
    rows.push(row(S, v.name, v.expect, r.status === "HELD" ? v.claim.verdict : r.status, r.problems.join("; ")));
  }
  const verified = V.vectors.map(({ claim }) => ({ claim, status: K.verifyClaim(claim, { checkers, context: { sources } }).status }));
  for (const q of V.requirements) rows.push(row(S, `requirement: ${q.name}`, q.expect ? "met" : "not met", K.meetsRequirements([q.requirement], verified).ok ? "met" : "not met"));
  // The vendored copy must be byte-identical to its pins: a kernel edited here would pass its own vectors trivially.
  const root = dirname(dirname(file));
  try {
    const pins = JSON.parse(readFileSync(join(root, "PINNED.json"), "utf8")) as { files: Record<string, string> };
    const changed = Object.entries(pins.files).filter(([f, sha]) => {
      try {
        return K.sha256Hex(readFileSync(join(root, f))) !== sha;
      } catch {
        return true;
      }
    });
    rows.push(row(S, "the vendored kernel matches PINNED.json", "identical", changed.length ? `changed: ${changed.map(([f]) => f).join(", ")}` : "identical"));
  } catch {
    rows.push({ suite: S, name: "the vendored kernel matches PINNED.json", expect: "identical", got: "no PINNED.json", result: "FAIL" });
  }
  return rows;
}

function boundaryRows(file: string): Row[] {
  const S = "boundary";
  let V: BoundaryVectors;
  try {
    V = JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    return [{ suite: S, name: "Boundary's vectors file can be read", expect: "readable", got: "unreadable", result: "FAIL", note: e instanceof Error ? e.message : String(e) }];
  }
  const pin = { name: postureChecker.name, version: postureChecker.version, sha256: postureChecker.sha256 };
  const same = K.canonicalize(pin) === K.canonicalize(V.checker);
  const rows: Row[] = [row(S, "the posture checker is the code the vectors were made with", "same code", same ? "same code" : "different code", "the code that judges changed: run node scripts/make-vectors.ts and read the diff before committing it")];
  const checkers = K.registry(postureChecker);
  for (const v of V.vectors) {
    const { got, problems } = outcome(v.claim, checkers, V.context, V.trusted_issuers);
    rows.push(row(S, v.name, v.expect, got, problems.join("; ")));
  }
  const verified = V.vectors.map(({ claim }) => ({ claim, status: K.verifyClaim(claim, { checkers, context: V.context, trustedIssuers: V.trusted_issuers }).status }));
  for (const q of V.requirements) rows.push(row(S, `requirement: ${q.name}`, q.expect ? "met" : "not met", K.meetsRequirements([q.requirement as K.Requirement], verified).ok ? "met" : "not met"));
  return rows;
}

export function runConformance(opts: { kernelVectors?: string; boundaryVectors?: string } = {}): Row[] {
  return [...kernelRows(opts.kernelVectors ?? KERNEL_VECTORS), ...boundaryRows(opts.boundaryVectors ?? BOUNDARY_VECTORS)];
}

export function renderTable(rows: Row[]): string {
  const w = (k: keyof Row, cap: number) => Math.min(cap, Math.max(k.length, ...rows.map((r) => String(r[k] ?? "").length)));
  const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}~` : s.padEnd(n));
  const widths = { result: 6, suite: w("suite", 8), name: w("name", 72), expect: w("expect", 22), got: w("got", 22) };
  const line = (r: { result: string; suite: string; name: string; expect: string; got: string }) => `${cut(r.result, widths.result)}  ${cut(r.suite, widths.suite)}  ${cut(r.name, widths.name)}  ${cut(r.expect, widths.expect)}  ${cut(r.got, widths.got)}`.trimEnd();
  const L = [line({ result: "RESULT", suite: "SUITE", name: "CASE", expect: "EXPECTED", got: "GOT" })];
  for (const r of rows) {
    L.push(line(r));
    if (r.result !== "PASS" && r.note) L.push(`        ${r.note}`);
  }
  const n = (x: Row["result"]) => rows.filter((r) => r.result === x).length;
  L.push("", `Conformance: ${n("PASS")} passed, ${n("FAIL")} failed${n("SKIP") ? `, ${n("SKIP")} skipped (not run, so not passed)` : ""}, of ${rows.length}.`);
  return `${L.join("\n")}\n`;
}
