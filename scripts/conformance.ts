// Runs the vendored kernel's shared vectors and Boundary's own adapter vectors, offline, and prints one row each.
// Usage: node scripts/conformance.ts [--json] [--boundary-vectors <file>]. Exit 0 only when no row failed.
import { renderTable, runConformance } from "../src/conformance/run.ts";

const arg = (name: string) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const rows = runConformance({ boundaryVectors: arg("--boundary-vectors") });
process.stdout.write(process.argv.includes("--json") ? `${JSON.stringify({ schema: "bloom-boundary-conformance/1", rows }, null, 2)}\n` : renderTable(rows));
process.exit(rows.some((r) => r.result === "FAIL") ? 1 : 0);
