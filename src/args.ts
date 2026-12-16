/** Command-line arguments. Unknown flags and missing values are errors, never guesses. */

export const USAGE = `Bloom Boundary: what an ungated pipeline lets through, and what the real Bloom engines stop.

Usage: node bin/boundary.mjs [options]          (or: npm run boundary -- [options])

Runs the built-in adversarial scenarios against Bloom Gate (../bloom-gate) and Bloom Exchange
(../bloom-exchange), locally: no network, no API keys, no data leaves this machine.

  S1  False completion: "done" or PROVEN claimed while the proof fails          Bloom Gate
  S2  Runner and test-harness tampering forcing a green result                Bloom Gate
  S3  Receipt and mandate spoofing, clamping and fractional cents             Bloom Exchange (Scout evidence)
  S4  Obfuscated instructions and look-alike vendor names                     Bloom Exchange (Shield, clamps)
  S5  Authority ceiling and knowledge or policy gaps halting into a brief      Bloom Exchange (Scout deal room)
  S6  Your own sanitized scenario files (--scenario), through the same rules

S3-S6 need Bloom Exchange's renewal-brief engine (packages/scout), which bloom-exchange's public main does not
carry yet. Without it, a plain run does S1 and S2 and lists S3-S5 as skipped, with the reason.

Options:
  --scenario <file>     Add a custom scenario file (JSON, schema bloom-boundary-scenario/1). Repeatable.
                        See examples/sanitized-case.json.
  --only <ids>          Run only these scenarios, comma-separated: S1,S4 (S6 runs when --scenario is given).
  --out <folder>        Write report.json, report.md and artifacts/ here (default: ./boundary-report).
  --json                Print the report as JSON instead of the terminal summary.
  --list                List the built-in cases and exit.
  --gate <path>         Bloom Gate checkout (default: $BLOOM_GATE_DIR, else ../bloom-gate beside this kit).
  --exchange <path>     Bloom Exchange checkout (default: $BLOOM_EXCHANGE_DIR, else ../bloom-exchange).
  --now <ISO time>      Clock for envelopes and receipts (default: 2026-01-15T12:00:00Z, for repeatable runs).
  --keep-temp           Keep the throwaway git repositories the Gate scenarios create (for inspection).
  --allow-unsanitized   Run a scenario file even if it looks like it holds real e-mail addresses, phone or
                        card numbers, or credentials. The run is still local; the report may then hold them.
  -h, --help            Show this help.

Exit codes: 0 every boundary behaved as expected (known gaps are listed), 1 a boundary slipped, honest work
was blocked, a custom case's expected codes were missing, or a case (or the kit) failed to run, 2 a usage or
scenario-file error, 3 the environment is not ready.

The agent tool boundary of a workspace (no engine needed): node bin/boundary.mjs check | diff | packet | verify |
keygen. Run node bin/boundary.mjs check --help, or see docs/posture.md.
Leases, witnesses and whether to pay (no engine needed): node bin/boundary.mjs lease | witness | ledger | clear.
Run node bin/boundary.mjs clear --help, or see docs/authority.md.
A mandate from the owner's three answers, read back in plain English and signed by them (no engine needed):
node bin/boundary.mjs mandate compile | show | sign | verify. See docs/mandate.md.
`;

export type Args = {
  scenarios: string[];
  only: string[] | null;
  out: string;
  json: boolean;
  list: boolean;
  gate?: string;
  exchange?: string;
  now?: string;
  keepTemp: boolean;
  allowUnsanitized: boolean;
  help: boolean;
};

export class UsageError extends Error {}

const SCENARIO_IDS = ["S1", "S2", "S3", "S4", "S5", "S6"];

export function parseArgs(argv: string[]): Args {
  const a: Args = { scenarios: [], only: null, out: "boundary-report", json: false, list: false, keepTemp: false, allowUnsanitized: false, help: false };
  // Same rule as the posture commands: a value may begin with "--" unless it reads like an option name.
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1];
    if (v === undefined || /^--(?:[a-z][a-z-]*)?$/.test(v)) throw new UsageError(`${flag} needs a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t === "-h" || t === "--help") a.help = true;
    else if (t === "--json") a.json = true;
    else if (t === "--list") a.list = true;
    else if (t === "--keep-temp") a.keepTemp = true;
    else if (t === "--allow-unsanitized") a.allowUnsanitized = true;
    else if (t === "--scenario") a.scenarios.push(value(i++, t));
    else if (t === "--out") a.out = value(i++, t);
    else if (t === "--gate") a.gate = value(i++, t);
    else if (t === "--exchange") a.exchange = value(i++, t);
    else if (t === "--now") a.now = value(i++, t);
    else if (t === "--only") a.only = parseOnly(value(i++, t));
    else throw new UsageError(t.startsWith("-") ? `unknown option ${t}` : `unexpected argument "${t}": scenario files go after --scenario`);
  }
  if (a.now !== undefined && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/.test(a.now)) throw new UsageError(`--now must be an ISO time in UTC, such as 2026-01-15T12:00:00Z (got "${a.now}")`);
  return a;
}

function parseOnly(v: string): string[] {
  const ids = v.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
  const bad = ids.filter((id) => !SCENARIO_IDS.includes(id));
  if (!ids.length || bad.length) throw new UsageError(`--only takes scenario ids from ${SCENARIO_IDS.join(", ")} (got "${v}")`);
  return [...new Set(ids)];
}
