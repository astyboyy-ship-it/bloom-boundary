// Writes vectors/boundary-vectors.json, Boundary's own conformance vectors for its claim adapter. Deterministic:
// the same code gives the same bytes. Run it only when the code that judges changed, and read the diff.
// Usage: node scripts/make-vectors.ts [--out <file>]
import { writeFileSync } from "node:fs";
import { BOUNDARY_VECTORS, buildBoundaryVectors } from "../src/conformance/vectors.ts";

const i = process.argv.indexOf("--out");
const out = i > 0 ? process.argv[i + 1] : BOUNDARY_VECTORS;
writeFileSync(out, `${JSON.stringify(buildBoundaryVectors(), null, 2)}\n`);
process.stdout.write(`wrote ${out}\n`);
