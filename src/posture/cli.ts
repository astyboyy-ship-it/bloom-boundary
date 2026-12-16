import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { KIT_VERSION } from "../env.ts";
import { armNetGuard } from "../net-guard.ts";
import { Redactor } from "../privacy.ts";
import { ConfigRefused, analyze } from "./analyze.ts";
import { fsReader, isEnvFile, parseJsonc } from "./discover.ts";
import { BaselineError, diffAgainst, driftFindings, markNew, readBaseline } from "./drift.ts";
import { LeakBlocked, assertClean } from "./firewall.ts";
import { IntentError, intentDrift, intentFindings, readIntent } from "./intent.ts";
import { POSTURE_SCHEMA, PROOF_SCHEMA, type Posture, type Proof } from "./model.ts";
import { PolicyError, applyApprovals, parsePolicy, thresholdOf, type Policy } from "./policy.ts";
import { agilityProblems, algFields, checkerOf, cosign, cosignerFromPem, cosignerMismatch, newCosigner, pinOf, pinText, pinsFromFlags, runtimeSupports, SECOND_ALGS, type Pin } from "../agility.ts";
import { canonicalize, hashOf, isPublicKey, newKeyPem, PROOF_DOMAIN, proofDigest, sha256Hex, signerFromPem, verifySignature, withCosigner } from "./proof.ts";
import { renderPacket, renderTerminal } from "./render.ts";
import { verifyProof } from "./verify.ts";

/**
 * bloom-boundary check | diff | packet | verify | keygen.
 * Exit codes: 0 pass (or verified), 1 the gate blocked (or verification failed), 2 a usage, policy or baseline
 * error, 4 the leak firewall stopped a write (nothing was written).
 */
export const POSTURE_COMMANDS = ["check", "diff", "packet", "verify", "keygen"] as const;
type Command = (typeof POSTURE_COMMANDS)[number];
type Io = { stdout: (s: string) => void; stderr: (s: string) => void; env: Record<string, string | undefined>; cwd: string };

export const POSTURE_USAGE = `bloom-boundary: the agent tool boundary of a workspace, gated, diffed, signed and verified offline.

  bloom-boundary check  [options]                    map tools, capabilities, toxic combinations and controls; gate
  bloom-boundary diff   --baseline <proof> [options]  the same, plus drift against a signed earlier proof
  bloom-boundary packet --key <pem> [--pq-key <pem>] [options]
                                                     the same, then write VENDOR_SECURITY_PACKET.md and a signed
                                                     boundary-proof.json to --out (default ./bloom-security-packet)
  bloom-boundary verify <proof> --trust <key> [--trust-pq <pin>]
                                                     offline: digest, signature, pinned signer, artifacts, verdict
  bloom-boundary keygen --out <file.pem> [--pq <ALG>]
                                                     a new Ed25519 signing key (PKCS#8 PEM); prints its public key.
                                                     --pq ML-DSA-65 (or another post-quantum algorithm) also writes
                                                     <file.pem>.pq.pem and prints its pin (needs Node 24.7+)

Options for check, diff and packet:
  --root <dir>          the workspace (default: the current folder)
  --config <file>       another MCP, Claude Code settings or Cursor hooks file to read (repeatable)
  --policy <file>       bloom-boundary-policy/1 JSON (default: <root>/bloom.policy.json when present)
  --include-user        also read user-level configs (~/.claude, ~/.claude.json, Claude Desktop, Cursor, Windsurf)
  --strict              block at high severity and above (default: critical, or the policy's block_at)
  --baseline <proof>    compare with an earlier boundary-proof.json (its digest and signature must hold)
  --trust <key>         Ed25519 public key (base64url) the baseline or proof must be signed by (repeatable)
  --trust-pq <pin>      the post-quantum key pinned for that signer, as ALG:key (with more than one --trust key,
                        <ed25519 key>=ALG:key; repeatable). A pinned signer's baseline or proof must carry and
                        cosign with that key; one signed with Ed25519 alone is refused as a downgrade
  --pq-key <file.pem>   packet: also cosign with this post-quantum key (bloom-boundary keygen --pq); its algorithm is
                        read from the key
  --intent <file>       lock the boundary to one counterparty: a bloom-agent-intent/1 record (scout-match discover
                        writes qualified-intent.json). With a locked --baseline, pass its current intent: an unpinned
                        tool is DRIFT_ADDED, another key or constraint INTENT_MISMATCH, an edited tool INTENT_TOOL_CHANGED
  --epoch <n>           the lock's authority epoch (a re-check keeps its baseline's). A new lock of the same intent at a
                        higher epoch revokes the leases under the old one: they are STALE_EPOCH (bloom-boundary lease, clear)
  --json                print the posture as JSON
  --now <ISO time>      the clock for issued_at and approval expiry (default: now)

Nothing is fetched and no MCP server is started. .env files are never opened. Every output passes the leak
firewall before it is printed or written.
Exit codes: 0 pass or verified, 1 blocked or not verified, 2 usage, policy or baseline error, 4 leak firewall.
`;

type Args = { cmd: Command; root: string; configs: string[]; policy?: string; includeUser: boolean; strict: boolean; baseline?: string; trust: string[]; trustPq: string[]; pins: Map<string, Pin>; json: boolean; now?: string; out?: string; key?: string; pqKey?: string; pq?: string; file?: string; intent?: string; epoch?: number };

class UsageError extends Error {}
class HelpRequested extends Error {}

function parse(argv: string[]): Args {
  const cmd = argv[0] as Command;
  const a: Args = { cmd, root: ".", configs: [], includeUser: false, strict: false, trust: [], trustPq: [], pins: new Map(), json: false };
  // A value may begin with "--": one Ed25519 public key in about 4,096 does. Only a word that reads like an option
  // name (lowercase words and hyphens) or a bare "--" ends a flag.
  const value = (i: number, flag: string) => {
    const v = argv[i + 1];
    if (v === undefined || /^--(?:[a-z][a-z-]*)?$/.test(v)) throw new UsageError(`${flag} needs a value`);
    return v;
  };
  for (let i = 1; i < argv.length; i++) {
    const t = argv[i];
    if (t === "-h" || t === "--help") throw new HelpRequested();
    if (t === "--root") a.root = value(i++, t);
    else if (t === "--config") a.configs.push(value(i++, t));
    else if (t === "--policy") a.policy = value(i++, t);
    else if (t === "--include-user") a.includeUser = true;
    else if (t === "--strict") a.strict = true;
    else if (t === "--baseline") a.baseline = value(i++, t);
    else if (t === "--trust") a.trust.push(...value(i++, t).split(",").filter(Boolean));
    else if (t === "--json") a.json = true;
    else if (t === "--now") a.now = value(i++, t);
    else if (t === "--out") a.out = value(i++, t);
    else if (t === "--key") a.key = value(i++, t);
    else if (t === "--trust-pq") a.trustPq.push(value(i++, t));
    else if (t === "--pq-key") a.pqKey = value(i++, t);
    else if (t === "--pq") a.pq = value(i++, t);
    else if (t === "--intent") a.intent = value(i++, t);
    else if (t === "--epoch") {
      const v = value(i++, t);
      if (!/^\d{1,9}$/.test(v)) throw new UsageError(`--epoch takes a whole number, 0 or more, not "${v}"`);
      a.epoch = Number(v);
    } else if (!t.startsWith("-") && cmd === "verify" && !a.file) a.file = t;
    else throw new UsageError(t.startsWith("-") ? `unknown option ${t}` : `unexpected argument "${t}"`);
  }
  for (const k of a.trust) if (!isPublicKey(k)) throw new UsageError(`--trust takes an Ed25519 public key (43 base64url characters), not "${k}"`);
  try {
    a.pins = pinsFromFlags(a.trustPq, a.trust);
  } catch (e) {
    throw new UsageError(e instanceof Error ? e.message : String(e));
  }
  if (a.trustPq.length && !["diff", "packet", "verify"].includes(cmd)) throw new UsageError("--trust-pq applies to diff, packet and verify");
  if (a.pqKey && cmd !== "packet") throw new UsageError("--pq-key applies to packet, the command that signs");
  if (a.pq !== undefined && cmd !== "keygen") throw new UsageError("--pq applies to keygen");
  if (a.pq !== undefined && !SECOND_ALGS[a.pq]) throw new UsageError(`--pq takes a post-quantum algorithm: ${Object.keys(SECOND_ALGS).join(", ")}`);
  if (a.now !== undefined && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/.test(a.now)) throw new UsageError(`--now must be an ISO time in UTC, such as 2026-01-15T12:00:00Z`);
  if (cmd === "diff" && !a.baseline) throw new UsageError("diff needs --baseline <boundary-proof.json>");
  if (cmd === "packet" && !a.key) throw new UsageError("packet needs --key <file.pem> to sign the proof (bloom-boundary keygen --out <file.pem> makes one)");
  if (cmd === "verify" && !a.file) throw new UsageError("verify needs the proof file: bloom-boundary verify <boundary-proof.json> --trust <key>");
  if (cmd === "keygen" && !a.out) throw new UsageError("keygen needs --out <file.pem>");
  return a;
}

const MARKER = ".bloom-security-packet";

/**
 * A path in its real, long form (Windows 8.3 short names such as `USERNA~1` expanded), resolved through its nearest
 * existing ancestor. Redaction matches real paths; a short form would slip past it (the firewall would then stop it).
 */
function real(p: string): string {
  let head = resolve(p);
  const rest: string[] = [];
  for (;;) {
    try {
      return join(realpathSync.native(head), ...rest);
    } catch {
      const up = dirname(head);
      if (up === head) return resolve(p);
      rest.unshift(basename(head));
      head = up;
    }
  }
}

/**
 * Local git only: read-only queries in the workspace, never a fetch. `core.fsmonitor` is forced off because a
 * repository's own .git/config can name a command for it that `git status` would run: a scanned checkout must
 * never execute anything.
 */
function git(root: string, args: string[]): string | null {
  const r = spawnSync("git", ["--no-optional-locks", "-c", "core.fsmonitor=false", "-C", root, ...args], { encoding: "utf8", windowsHide: true });
  return r.status === 0 ? r.stdout : null;
}

export async function postureMain(argv: string[], io: Io): Promise<number> {
  let a: Args;
  try {
    a = parse(argv);
  } catch (e) {
    if (e instanceof HelpRequested) {
      io.stdout(POSTURE_USAGE);
      return 0;
    }
    if (!(e instanceof UsageError)) throw e;
    io.stderr(`bloom-boundary: ${e.message}\n\n${POSTURE_USAGE}`);
    return 2;
  }
  if (a.cmd === "keygen") return keygen(a, io);
  if (a.cmd === "verify") return verify(a, io);

  const guard = armNetGuard();
  const home = real(io.env.BLOOM_BOUNDARY_HOME ? resolve(io.env.BLOOM_BOUNDARY_HOME) : homedir());
  const root = real(resolve(io.cwd, a.root));
  const realHome = real(homedir());
  const red = new Redactor([
    [realHome, "<HOME>"],
    [home, "<HOME>"],
  ]);
  red.add(root, "<REPO_ROOT>");
  const firewallPaths = [...new Set([realHome, home, root])];
  const show = (p: string) => red.text(p).replace(/\\/g, "/");
  try {
    if (!existsSync(root) || !statSync(root).isDirectory()) throw new UsageError(`--root ${show(root)} is not a folder`);
    const now = a.now ?? new Date().toISOString();

    // The policy: data the analysis needs (declared capabilities, trusted hosts), so it is read first.
    let policy: Policy | null = null;
    const policyPath: string | null = a.policy ? real(resolve(io.cwd, a.policy)) :existsSync(join(root, "bloom.policy.json")) ? join(root, "bloom.policy.json") : null;
    let policyText: string | null = null;
    if (policyPath) {
      if (isEnvFile(policyPath)) throw new UsageError("--policy cannot be a .env file");
      try {
        policyText = readFileSync(policyPath, "utf8");
      } catch {
        throw new UsageError(`--policy ${show(policyPath)} cannot be read`);
      }
      let raw: unknown;
      try {
        raw = parseJsonc(policyText);
      } catch {
        throw new PolicyError(["$: not valid JSON"]);
      }
      policy = parsePolicy(raw);
    }

    let baseline: ReturnType<typeof readBaseline> | null = null;
    if (a.baseline) {
      const p = resolve(io.cwd, a.baseline);
      let text: string;
      try {
        text = readFileSync(p, "utf8");
      } catch {
        throw new BaselineError(`${show(p)} cannot be read`);
      }
      baseline = readBaseline(text, a.trust, a.pins);
    }

    // The counterparty lock: read and re-hashed before anything is compared. A locked baseline demands it.
    let intent: ReturnType<typeof readIntent> | null = null;
    if (a.intent) {
      const p = resolve(io.cwd, a.intent);
      if (isEnvFile(p)) throw new UsageError("--intent cannot be a .env file");
      let text: string;
      try {
        text = readFileSync(p, "utf8");
      } catch {
        throw new IntentError(`${show(p)} cannot be read`);
      }
      intent = readIntent(text);
    }
    if (baseline?.proof.intent && !intent) throw new UsageError(`the baseline is locked to the intent ${baseline.proof.intent.hash.slice(0, 16)}… of ${baseline.proof.intent.agent_id}: pass the counterparty's current intent with --intent`);
    // A re-check keeps its lock's epoch, so leases compare against one lock. Revoking leases is a new lock: no baseline, a higher epoch.
    const baseEpoch = baseline?.proof.epoch ?? 0;
    if (a.epoch !== undefined && baseline && a.epoch !== baseEpoch)
      throw new UsageError(`--epoch ${a.epoch} differs from the baseline's epoch ${baseEpoch}: a re-check keeps its lock's epoch. To revoke the leases under it, lock again without --baseline at a higher epoch (packet --intent <intent> --epoch ${baseEpoch + 1})`);
    const epoch = a.epoch ?? (baseline?.proof.epoch !== undefined ? baseEpoch : undefined);

    const isGit = git(root, ["rev-parse", "--is-inside-work-tree"])?.trim() === "true";
    const tracked = isGit ? (git(root, ["ls-files", "-z", "--", ".env", ".envrc", ":(glob).env.*", ":(glob)*.env"]) ?? "").split("\0").filter((n) => n && isEnvFile(n)) : [];
    const head = isGit ? git(root, ["rev-parse", "--short", "HEAD"])?.trim() : null;
    const dirty = isGit ? (git(root, ["status", "--porcelain"]) ?? "").trim().length > 0 : false;

    const an = analyze({
      where: { root, home, appData: io.env.APPDATA, platform: process.platform, includeUser: a.includeUser },
      configs: a.configs.map((c) => real(resolve(io.cwd, c))),
      policy,
      read: fsReader,
      red,
      trackedEnvFiles: tracked,
    });

    let findings = [...an.findings, ...(intent ? intentFindings(intent) : [])];
    let drift = null;
    if (baseline) {
      const base = diffAgainst(baseline.proof, an.inventory, an.controls);
      const ix = intent && baseline.proof.intent ? intentDrift(baseline.proof.intent, intent) : null;
      drift = ix ? { ...base, changes: [...base.changes, ...ix.changes], digest: hashOf([...base.changes, ...ix.changes]) } : base;
      findings = markNew([...findings, ...driftFindings(base), ...(ix?.findings ?? [])], baseline.proof);
    }
    const threshold = thresholdOf(policy, a.strict);
    const driftThreshold = baseline ? "high" : null;
    findings = applyApprovals(findings, policy, threshold, driftThreshold, now.slice(0, 10));
    const blocking = findings.filter((f) => f.blocking).map((f) => `${f.code} ${f.subject}`);
    guard.disarm();

    const posture: Posture = red.deep({
      schema: POSTURE_SCHEMA,
      tool: { name: "bloom-boundary", version: KIT_VERSION },
      issued_at: new Date(now).toISOString(),
      workspace: { root: "<REPO_ROOT>" as const, git: isGit ? { commit: head ?? "(no commits)", dirty } : null },
      scope: { user_configs: a.includeUser, sources: an.sources },
      policy: { path: policyPath ? show(policyPath) : null, sha256: policy ? sha256Hex(canonicalize(policy)) : null, block_at: threshold, strict: a.strict },
      inventory: an.inventory,
      inventory_digest: hashOf(an.inventory),
      controls: an.controls,
      combos: an.combos,
      findings,
      drift,
      intent: intent ?? undefined,
      epoch,
      gate: { result: blocking.length ? "BLOCKED" : "PASS", threshold, drift_threshold: driftThreshold, blocking },
      network: { guard: "armed" as const, calls: guard.calls.length },
    });
    posture.inventory_digest = hashOf(posture.inventory);
    const fw = { canaries: an.canaries, paths: firewallPaths };
    const notes = (baseline?.notes ?? []).map((n) => `note: ${n}\n`).join("");
    const exit = posture.gate.result === "BLOCKED" ? 1 : 0;

    if (a.cmd !== "packet") {
      const text = a.json ? `${JSON.stringify(posture, null, 2)}\n` : renderTerminal(posture, a.cmd);
      assertClean([{ path: "(console output)", content: text }], fw);
      io.stdout(text);
      if (notes) io.stderr(notes);
      return exit;
    }

    // packet: render, bind, sign, self-check, firewall everything, then write.
    const keyPath = real(resolve(io.cwd, a.key as string));
    const out = real(resolve(io.cwd, a.out ?? "bloom-security-packet"));
    if (keyPath.startsWith(out + sep)) throw new UsageError("--key is inside the --out folder: keep the signing key out of what you hand over");
    let pem: string;
    try {
      pem = readFileSync(keyPath, "utf8");
    } catch {
      throw new UsageError(`--key ${show(keyPath)} cannot be read`);
    }
    let signer = signerFromPem(pem);
    if (a.pqKey) {
      const pqPath = real(resolve(io.cwd, a.pqKey));
      if (pqPath.startsWith(out + sep)) throw new UsageError("--pq-key is inside the --out folder: keep the signing key out of what you hand over");
      let pqPem: string;
      try {
        pqPem = readFileSync(pqPath, "utf8");
      } catch {
        throw new UsageError(`--pq-key ${show(pqPath)} cannot be read`);
      }
      try {
        signer = withCosigner(signer, cosignerFromPem(null, pqPem));
      } catch (e) {
        throw new UsageError(`--pq-key: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    // A signer whose post-quantum key is already pinned (by --trust-pq, or by its own signed baseline) never signs without it.
    const ownPin = a.pins.get(signer.publicKey) ?? (baseline && baseline.proof.signer.public_key === signer.publicKey ? pinOf(baseline.proof) : null);
    const mismatch = cosignerMismatch(signer, ownPin);
    if (mismatch) throw new UsageError(`${mismatch}; nothing was written`);
    const md = renderPacket(posture, signer.publicKey);
    const body: Omit<Proof, "digest" | "signature"> = {
      ...posture,
      schema: PROOF_SCHEMA,
      artifacts: [{ path: "VENDOR_SECURITY_PACKET.md", sha256: createHash("sha256").update(md, "utf8").digest("hex") }],
      signer: { kind: "key-file", label: "Ed25519 key file (--key)", public_key: signer.publicKey },
      ...algFields(signer),
      checker: checkerOf(),
    };
    const digest = proofDigest(body as Record<string, unknown>);
    const proof: Proof = { ...body, digest, signature: signer.sign(digest), ...cosign(signer, PROOF_DOMAIN, digest) };
    if (!verifySignature(proof.signer.public_key, digest, proof.signature) || agilityProblems(proof as unknown as Record<string, unknown>, PROOF_DOMAIN, digest).length)
      throw new Error("the signature does not verify under the key it was made with; nothing was written");
    const proofText = `${JSON.stringify(proof, null, 2)}\n`;
    const summary = a.json ? proofText : `${renderTerminal(posture, "packet")}Packet: ${show(out)}/VENDOR_SECURITY_PACKET.md and boundary-proof.json, signed by ${signer.publicKey}\nVerify: bloom-boundary verify ${show(out)}/boundary-proof.json --trust ${signer.publicKey}\n`;
    assertClean(
      [
        { path: "VENDOR_SECURITY_PACKET.md", content: md },
        { path: "boundary-proof.json", content: proofText },
        { path: "(console output)", content: summary },
      ],
      fw,
    );
    checkOut(out, show);
    mkdirSync(out, { recursive: true });
    writeFileSync(join(out, MARKER), "This folder is written by bloom-boundary packet and is replaced on every run.\n");
    writeFileSync(join(out, "VENDOR_SECURITY_PACKET.md"), md);
    writeFileSync(join(out, "boundary-proof.json"), proofText);
    io.stdout(summary);
    if (notes) io.stderr(notes);
    return exit;
  } catch (e) {
    guard.disarm();
    if (e instanceof LeakBlocked) {
      io.stderr(`bloom-boundary: ${e.message}; nothing was written.\n${e.leaks.map((l) => `  - ${l.artifact} line ${l.line}: ${l.kind}`).join("\n")}\n  Rename what carries it (a server name, a host), or remove the secret from the config, then run again.\n`);
      return 4;
    }
    if (e instanceof PolicyError) {
      io.stderr(`bloom-boundary: the policy was not used: ${e.message}:\n${e.problems.map((p) => `  - ${p}`).join("\n")}\n`);
      return 2;
    }
    if (e instanceof BaselineError) {
      io.stderr(`bloom-boundary: the baseline was refused: ${e.message}\n`);
      return 2;
    }
    if (e instanceof IntentError) {
      io.stderr(`bloom-boundary: the intent was refused: ${red.text(e.message)}\n`);
      return 2;
    }
    if (e instanceof UsageError || e instanceof ConfigRefused) {
      io.stderr(`bloom-boundary: ${red.text(e.message)}\n`);
      return 2;
    }
    const msg = e instanceof Error ? e.message : String(e);
    io.stderr(`bloom-boundary: the check failed and gives no verdict: ${red.text(msg)}\n`);
    return 1;
  }
}

/** The packet folder must be new, empty, or one this command wrote. */
function checkOut(dir: string, show: (p: string) => string): void {
  if (!existsSync(dir)) return;
  if (!statSync(dir).isDirectory()) throw new UsageError(`--out ${show(dir)} is a file`);
  const entries = readdirSync(dir);
  if (entries.length && !entries.includes(MARKER)) throw new UsageError(`--out ${show(dir)} already holds other files: choose a new or empty folder`);
}

function verify(a: Args, io: Io): number {
  const file = resolve(io.cwd, a.file as string);
  let doc: unknown;
  try {
    doc = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    io.stderr(`bloom-boundary: ${a.file} is not a readable JSON file\n`);
    return 2;
  }
  const dir = dirname(file);
  const r = verifyProof(
    doc,
    a.trust,
    (name) => {
      try {
        return readFileSync(join(dir, name));
      } catch {
        return null;
      }
    },
    a.pins,
  );
  if (a.json) io.stdout(`${JSON.stringify(r, null, 2)}\n`);
  else {
    const L = [`bloom-boundary verify ${basename(file)}`];
    L.push(r.ok ? `VERIFIED: intact, signed by a trusted key (${r.signer}); recorded gate result ${r.gate}.` : "NOT VERIFIED:");
    for (const p of r.problems) L.push(`  - ${p}`);
    for (const n of r.notes) L.push(`  note: ${n}`);
    io.stdout(`${L.join("\n")}\n`);
  }
  return r.ok ? 0 : 1;
}

function keygen(a: Args, io: Io): number {
  const out = resolve(io.cwd, a.out as string);
  const pqOut = `${out}.pq.pem`;
  // The post-quantum key is made first: on a runtime that cannot make it, nothing is written.
  let pq: ReturnType<typeof newCosigner> | null = null;
  if (a.pq !== undefined) {
    if (!runtimeSupports(a.pq)) {
      io.stderr(`bloom-boundary: this Node runtime (${process.version}) cannot make ${a.pq} keys (ML-DSA and SLH-DSA need Node 24.7+ on OpenSSL 3.5); nothing was written\n`);
      return 2;
    }
    pq = newCosigner(a.pq);
    if (existsSync(pqOut)) {
      io.stderr("bloom-boundary: the post-quantum key file already exists; nothing was overwritten\n");
      return 2;
    }
  }
  const { pem, publicKey } = newKeyPem();
  try {
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, pem, { mode: 0o600, flag: "wx" });
  } catch (e) {
    io.stderr(`bloom-boundary: ${(e as NodeJS.ErrnoException).code === "EEXIST" ? "the key file already exists; nothing was overwritten" : "the key file could not be written"}\n`);
    return 2;
  }
  if (pq) {
    try {
      writeFileSync(pqOut, pq.pem, { mode: 0o600, flag: "wx" });
    } catch {
      io.stderr(`bloom-boundary: the post-quantum key file could not be written; the Ed25519 key was written to ${out}\n`);
      return 2;
    }
  }
  io.stdout(`Wrote an Ed25519 signing key (PKCS#8 PEM). Keep it out of version control and out of any packet folder.\nPublic key (give this to whoever verifies, through a separate channel):\n${publicKey}\n`);
  if (pq) io.stdout(`Wrote an ${pq.cosigner.alg} signing key (PKCS#8 PEM) to ${a.out}.pq.pem; sign with --key ${a.out} --pq-key ${a.out}.pq.pem.\nPost-quantum pin (verifiers pass it as --trust-pq):\n${pinText(pq.cosigner)}\n`);
  return 0;
}
