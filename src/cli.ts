import { relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { USAGE, UsageError, parseArgs } from "./args.ts";
import { EnvError, checkNode } from "./env.ts";
import { AUTHORITY_COMMANDS, authorityMain } from "./authority/cli.ts";
import { MANDATE_COMMANDS, mandateMain } from "./mandate/cli.ts";
import { POSTURE_COMMANDS, postureMain } from "./posture/cli.ts";
import { checkOut, failed, renderTerminal, writeReport } from "./report.ts";
import { BUILT_IN, runKit } from "./run.ts";
import { SCENARIO_SCHEMA, ScenarioFileError } from "./scenarios/s6-custom.ts";

export type CliIo = { stdout: (s: string) => void; stderr: (s: string) => void; env: Record<string, string | undefined>; cwd: string };

function listText(): string {
  const rows = BUILT_IN.map((b) => `  ${b.id}  ${b.engine.padEnd(15)} ${b.title}`);
  rows.push(`  S6  custom          Your --scenario files (schema ${SCENARIO_SCHEMA}), through the same rules`);
  return `Built-in scenarios (all run by default; choose with --only):\n${rows.join("\n")}\n`;
}

/** Runs the kit. Returns the exit code: 0 as expected, 1 a boundary misbehaved, 2 bad input, 3 environment. */
export async function main(argv: string[], io: CliIo): Promise<number> {
  // The posture commands (check, diff, packet, verify, keygen) need no engine checkout; see src/posture/.
  // Nor do the authority commands (lease, witness, ledger, clear); see src/authority/.
  // And the mandate compiler (mandate compile, show, sign, verify); see src/mandate/.
  const authority = (AUTHORITY_COMMANDS as readonly string[]).includes(argv[0] ?? "");
  const mandate = (MANDATE_COMMANDS as readonly string[]).includes(argv[0] ?? "");
  if (authority || mandate || (POSTURE_COMMANDS as readonly string[]).includes(argv[0] ?? "")) {
    try {
      checkNode();
    } catch (e) {
      if (!(e instanceof EnvError)) throw e;
      io.stderr(`bloom-boundary: environment not ready: ${e.message}\n  fix: ${e.fix}\n`);
      return 3;
    }
    return authority ? authorityMain(argv, io) : mandate ? mandateMain(argv, io) : postureMain(argv, io);
  }
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    if (!(e instanceof UsageError)) throw e;
    io.stderr(`bloom-boundary: ${e.message}\nRun with --help for the options.\n`);
    return 2;
  }
  if (args.help) {
    io.stdout(USAGE);
    return 0;
  }
  if (args.list) {
    io.stdout(listText());
    return 0;
  }
  try {
    checkNode();
    const out = resolve(io.cwd, args.out);
    checkOut(out); // a folder that cannot be used fails now, not after the whole run
    const { report, artifacts, redactor } = await runKit({ args, env: io.env, cwd: io.cwd });
    writeReport(out, report, artifacts, redactor);
    const shown = relative(io.cwd, out).replace(/\\/g, "/") || ".";
    io.stdout(args.json ? `${JSON.stringify(redactor.deep(report), null, 2)}\n` : redactor.text(renderTerminal(report, shown)));
    return failed(report) ? 1 : 0;
  } catch (e) {
    if (e instanceof EnvError) {
      io.stderr(`bloom-boundary: environment not ready: ${e.message}\n  fix: ${e.fix}\n`);
      return 3;
    }
    if (e instanceof ScenarioFileError) {
      io.stderr(`bloom-boundary: scenario file ${e.file} was not run:\n${e.problems.map((p) => `  - ${p}`).join("\n")}\n  ${e.hint}\n`);
      return 2;
    }
    if (e instanceof UsageError) {
      io.stderr(`bloom-boundary: ${e.message}\n`);
      return 2;
    }
    io.stderr(`bloom-boundary: the kit failed before it could report; this is not a boundary result:\n${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main(process.argv.slice(2), { stdout: (s) => process.stdout.write(s), stderr: (s) => process.stderr.write(s), env: process.env, cwd: process.cwd() });
}
