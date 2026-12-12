import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { newKeyPem, proofDigest, signerFromPem } from "../src/posture/proof.ts";
import { FAKE } from "./fakes.ts";

/** End to end through the real CLI: bin/boundary.mjs check | diff | packet | verify | keygen. */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
const NOW = "2026-12-07T10:00:00Z";

type Finding = { code: string; severity: string; subject: string; digest: string; blocking: boolean; approved?: unknown; new?: boolean };
type Posture = { gate: { result: string; blocking: string[] }; findings: Finding[]; inventory: { id: string; capabilities: string[]; gating: string }[]; combos: { code: string; status: string }[]; controls: { id: string; status: string }[]; network: { calls: number } };

/** A fake home (so user-level files are the test's own) holding a workspace, the packet folder and the keys. */
function setup(files: Record<string, unknown>) {
  const home = mkdtempSync(join(tmpdir(), "bb-cli-"));
  const root = join(home, "ws");
  for (const [p, c] of Object.entries(files)) {
    const f = join(root, ...p.split("/"));
    mkdirSync(dirname(f), { recursive: true });
    writeFileSync(f, typeof c === "string" ? c : JSON.stringify(c, null, 2));
  }
  mkdirSync(root, { recursive: true });
  const run = (args: string[]) => {
    const r = spawnSync(process.execPath, [BIN, ...args], { cwd: root, env: { ...process.env, BLOOM_BOUNDARY_HOME: home, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
    return { status: r.status, stdout: r.stdout, stderr: r.stderr, json: () => JSON.parse(r.stdout) as Posture };
  };
  const write = (p: string, c: unknown) => {
    const f = join(root, ...p.split("/"));
    mkdirSync(dirname(f), { recursive: true });
    writeFileSync(f, typeof c === "string" ? c : JSON.stringify(c, null, 2));
  };
  return { home, root, run, write };
}

const SAFE = {
  ".mcp.json": { mcpServers: { time: { command: "uvx", args: ["mcp-server-time==2025.4.7"] } } },
  ".claude/settings.json": { permissions: { deny: ["Read(**/.env*)", "WebFetch", "WebSearch"] } },
};
const codes = (p: Posture) => p.findings.map((f) => f.code);

test("check: a tight workspace passes; the run makes no network call", () => {
  const w = setup(SAFE);
  const r = w.run(["check", "--json", "--now", NOW]);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  const p = r.json();
  assert.equal(p.gate.result, "PASS");
  assert.equal(p.network.calls, 0);
  assert.ok(p.inventory.some((e) => e.id === "mcp:claude-code:time" && e.capabilities.length === 0));
  assert.deepEqual(p.controls.find((c) => c.id === "secret_files_unreadable")?.status, "ENFORCED");
});

test("check: an inline credential and an ungated way out block, with the value withheld everywhere", () => {
  const w = setup({
    ".mcp.json": { mcpServers: { github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_PERSONAL_ACCESS_TOKEN: FAKE.github } }, fetch: { command: "uvx", args: ["mcp-server-fetch==2025.4.7"] } } },
    ".claude/settings.json": { permissions: { allow: ["mcp__fetch", "Bash(curl:*)"] } },
    ".env": `CANARY=${FAKE.openai}\n`,
  });
  const r = w.run(["check", "--json", "--now", NOW]);
  assert.equal(r.status, 1, r.stderr);
  const p = r.json();
  assert.equal(p.gate.result, "BLOCKED");
  for (const c of ["INLINE_SECRET", "LETHAL_TRIFECTA", "SECRETS_EGRESS", "UNPINNED_SERVER", "BROAD_ALLOW_RULE", "SECRET_FILES_READABLE", "ENV_FILE_PRESENT"]) assert.ok(codes(p).includes(c), c);
  assert.equal(p.combos.find((c) => c.code === "LETHAL_TRIFECTA")?.status, "UNENFORCED");
  assert.ok(p.gate.blocking.includes("INLINE_SECRET mcp:claude-code:github"));
  for (const out of [r.stdout, r.stderr, w.run(["check", "--now", NOW]).stdout]) {
    assert.ok(!out.includes(FAKE.github), "the inline token never appears");
    assert.ok(!out.includes(FAKE.openai), "the .env canary never appears (the file is never opened)");
    assert.ok(!out.includes(w.home) && !out.includes(w.root), "no machine path");
    assert.ok(!out.includes(realpathSync.native(w.home)) && !out.includes(realpathSync.native(w.home).replace(/\\/g, "/")), "no machine path in its long form either");
  }
});

test("gate: --strict blocks high findings; an approval pinned to the finding's digest clears it, a stale or expired one does not", () => {
  const w = setup({ ...SAFE, ".mcp.json": { mcpServers: { github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_TOKEN: "${GITHUB_TOKEN}" } } } } });
  assert.equal(w.run(["check", "--now", NOW]).status, 0, "high findings do not block by default");
  const strict = w.run(["check", "--strict", "--json", "--now", NOW]);
  assert.equal(strict.status, 1);
  const unpinned = strict.json().findings.find((f) => f.code === "UNPINNED_SERVER") as Finding;
  assert.ok(unpinned.blocking);
  assert.match(w.run(["check", "--strict", "--now", NOW]).stdout, /to approve, add to approvals in bloom\.policy\.json: \{"code":"UNPINNED_SERVER"/);
  const policy = (digest: string, expires?: string) => ({ schema: "bloom-boundary-policy/1", block_at: "high", approvals: [{ code: "UNPINNED_SERVER", subject: unpinned.subject, digest, reason: "tracked upstream", ...(expires && { expires }) }] });
  w.write("bloom.policy.json", policy(unpinned.digest));
  const ok = w.run(["check", "--json", "--now", NOW]);
  assert.equal(ok.status, 0, ok.stdout);
  assert.ok(ok.json().findings.find((f) => f.code === "UNPINNED_SERVER")?.approved);
  w.write("bloom.policy.json", policy(unpinned.digest, "2026-12-01"));
  assert.equal(w.run(["check", "--now", NOW]).status, 1, "expired");
  w.write("bloom.policy.json", policy(unpinned.digest));
  w.write(".mcp.json", { mcpServers: { github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github", "--toolsets", "all"], env: { GITHUB_TOKEN: "${GITHUB_TOKEN}" } } } });
  const changed = w.run(["check", "--now", NOW]);
  assert.equal(changed.status, 1, "the definition changed, so the approval no longer applies");
  assert.match(changed.stdout, /UNPINNED_SERVER/);
});

test("discovery boundaries: user-level files only with --include-user; --config .env refused; a broken policy refused with every path", () => {
  const w = setup(SAFE);
  mkdirSync(join(w.home, ".claude"), { recursive: true });
  writeFileSync(join(w.home, ".claude", "settings.json"), JSON.stringify({ permissions: { defaultMode: "bypassPermissions" } }));
  assert.equal(w.run(["check", "--now", NOW]).status, 0);
  const user = w.run(["check", "--include-user", "--json", "--now", NOW]);
  assert.equal(user.status, 1);
  assert.ok(codes(user.json()).includes("BYPASS_PERMISSIONS"));
  w.write(".env.local", "X=1\n");
  const refused = w.run(["check", "--config", ".env.local"]);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /\.env files are never opened/);
  w.write("bloom.policy.json", { schema: "bloom-boundary-policy/1", block_at: "loud", approvals: [{ code: "X" }] });
  const bad = w.run(["check"]);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /\$\.block_at: one of/);
  assert.match(bad.stderr, /\$\.approvals\[0\]\.digest: required/);
});

test("leak firewall: a credential that reaches an output (a server named with a token) stops the run; nothing is written", () => {
  const w = setup({ ".mcp.json": { mcpServers: { [FAKE.github]: { command: "uvx", args: ["mcp-server-time==2025.4.7"] } } } });
  const key = join(w.home, "keys", "k.pem");
  assert.equal(w.run(["keygen", "--out", key]).status, 0);
  const out = join(w.home, "pkt");
  const r = w.run(["packet", "--key", key, "--out", out, "--now", NOW]);
  assert.equal(r.status, 4, r.stderr);
  assert.match(r.stderr, /leak firewall stopped the write/);
  assert.match(r.stderr, /GitHub token/);
  assert.ok(!r.stderr.includes(FAKE.github) && !r.stdout.includes(FAKE.github));
  assert.ok(!existsSync(out), "nothing written");
  assert.equal(w.run(["check", "--now", NOW]).status, 4, "the console is guarded too");
});

test("Bloom Gate's hooks are recognized as a control, not reported as a repository hook", () => {
  const gateHook = { type: "command", command: 'node "/opt/bloom-gate/bin/gate.js" hook', timeout: 60 };
  const w = setup({
    ...SAFE,
    ".claude/settings.local.json": { hooks: { PreToolUse: [{ matcher: "Edit|Write|Bash", hooks: [gateHook] }], Stop: [{ hooks: [gateHook] }] } },
    ".claude/settings.json": { ...SAFE[".claude/settings.json"], hooks: { PostToolUse: [{ matcher: "Edit", hooks: [{ type: "command", command: "npm run lint" }] }] } },
  });
  const p = w.run(["check", "--json", "--now", NOW]).json();
  assert.equal(p.controls.find((c) => c.id === "bloom_gate_hooks")?.status, "PARTIAL");
  const repoHooks = p.findings.filter((f) => f.code === "REPO_HOOK_COMMAND");
  assert.equal(repoHooks.length, 1, "only the committed lint hook");
  assert.equal(repoHooks[0].severity, "high");
});

test("a --trust key that begins with \"--\" is still a key: one Ed25519 key in about 4,096 does", () => {
  const w = setup(SAFE);
  // A fixed seed whose public key starts with "--", so this never depends on a random draw.
  const seed = Buffer.from("2677bbdb40a220c7be4187229691ae9d470bf8ab9c79fbc6a98c90bf9e9e5923", "hex");
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const dash = createPublicKey(priv).export({ format: "jwk" }).x as string;
  assert.equal(dash, "--uSalG6VVQ7o8-o_M3Dhvpics2vQGWLJ6GLJL8vtoc");
  const key = join(w.home, "keys", "dash.pem");
  mkdirSync(dirname(key), { recursive: true });
  writeFileSync(key, priv.export({ format: "pem", type: "pkcs8" }));
  const out = join(w.home, "bloom-security-packet");
  const pk = w.run(["packet", "--key", key, "--out", out, "--now", NOW]);
  assert.equal(pk.status, 0, pk.stderr);
  const v = w.run(["verify", join(out, "boundary-proof.json"), "--trust", dash]);
  assert.equal(v.status, 0, v.stderr + v.stdout);
  assert.match(w.run(["verify", join(out, "boundary-proof.json"), "--trust", "--json"]).stderr, /--trust needs a value/, "an option name is still not a value");
});

test("packet and verify: signed packet verifies offline; tampered payload, signature, artifact, an unpinned or wrong key, and a re-signed forgery do not", () => {
  const w = setup({ ...SAFE, ".mcp.json": { mcpServers: { github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"] } } } });
  const key = join(w.home, "keys", "ci.pem");
  const kg = w.run(["keygen", "--out", key]);
  assert.equal(kg.status, 0);
  const pub = kg.stdout.trim().split("\n").pop() as string;
  assert.equal(w.run(["keygen", "--out", key]).status, 2, "never overwrites a key");
  const out = join(w.home, "bloom-security-packet");
  const pk = w.run(["packet", "--key", key, "--out", out, "--now", NOW]);
  assert.equal(pk.status, 0, pk.stderr);
  const md = readFileSync(join(out, "VENDOR_SECURITY_PACKET.md"), "utf8");
  for (const h of ["## 1. Executive posture and gate verdict", "## 2. Capability and blast-radius matrix", "## 3. Toxic combinations and control gaps", "## 4. Baseline drift summary", "## 5. Fail-closed and redaction guarantees", "## 6. Offline verification"]) assert.ok(md.includes(h), h);
  assert.ok(md.includes(pub));
  const proofFile = join(out, "boundary-proof.json");
  const verify = (...extra: string[]) => w.run(["verify", proofFile, ...extra]);
  assert.equal(verify("--trust", pub).status, 0, verify("--trust", pub).stdout);
  const unpinned = verify();
  assert.equal(unpinned.status, 1);
  assert.match(unpinned.stdout, /not pinned/);
  const other = newKeyPem();
  assert.equal(verify("--trust", other.publicKey).status, 1);

  const original = readFileSync(proofFile, "utf8");
  const mutate = (fn: (d: Record<string, any>) => void) => {
    const d = JSON.parse(original);
    fn(d);
    writeFileSync(proofFile, JSON.stringify(d, null, 2));
  };
  mutate((d) => (d.findings[0].severity = "info"));
  assert.match(verify("--trust", pub).stdout, /does not match the digest/, "tampered payload");
  mutate((d) => (d.signature = `${d.signature[0] === "A" ? "B" : "A"}${d.signature.slice(1)}`));
  assert.match(verify("--trust", pub).stdout, /signature does not verify/, "tampered signature");
  // A forger re-signs an edited proof with their own key: not trusted. Even if the verifier trusted that key, a
  // PASS that its own findings contradict does not verify.
  const forger = signerFromPem(other.pem);
  mutate((d) => {
    d.findings = d.findings.map((f: Finding) => ({ ...f, severity: f.code === "UNPINNED_SERVER" ? "critical" : f.severity }));
    d.signer.public_key = forger.publicKey;
    d.digest = proofDigest(d);
    d.signature = forger.sign(d.digest);
  });
  assert.match(verify("--trust", pub).stdout, /not in --trust/);
  assert.match(verify("--trust", forger.publicKey).stdout, /gate result does not follow from the findings/);
  writeFileSync(proofFile, original);
  assert.equal(verify("--trust", pub).status, 0);
  writeFileSync(join(out, "VENDOR_SECURITY_PACKET.md"), md.replace("## 4.", "## 4 (edited)."));
  assert.match(verify("--trust", pub).stdout, /VENDOR_SECURITY_PACKET\.md was changed/);
  writeFileSync(join(out, "VENDOR_SECURITY_PACKET.md"), md);

  const again = w.run(["packet", "--key", key, "--out", out, "--now", NOW]);
  assert.equal(again.status, 0, "its own packet folder is reused");
  const elsewhere = join(w.home, "occupied");
  mkdirSync(elsewhere);
  writeFileSync(join(elsewhere, "notes.txt"), "mine");
  assert.equal(w.run(["packet", "--key", key, "--out", elsewhere, "--now", NOW]).status, 2, "never writes into someone else's folder");
  assert.equal(w.run(["packet", "--key", join(out, "k.pem"), "--out", out]).status, 2, "the key may not live in the packet folder");
  assert.equal(w.run(["packet", "--now", NOW]).status, 2, "a packet needs a key");
});

test("diff: unapproved drift blocks even at the default threshold; approved drift passes; a tampered or untrusted baseline is refused", () => {
  const w = setup(SAFE);
  const key = join(w.home, "keys", "ci.pem");
  const pub = w.run(["keygen", "--out", key]).stdout.trim().split("\n").pop() as string;
  const out = join(w.home, "baseline");
  assert.equal(w.run(["packet", "--key", key, "--out", out, "--now", NOW]).status, 0);
  const base = join(out, "boundary-proof.json");
  assert.equal(w.run(["diff", "--baseline", base, "--trust", pub, "--now", NOW]).status, 0, "no drift");

  w.write(".mcp.json", { mcpServers: { time: SAFE[".mcp.json"].mcpServers.time, remote: { type: "http", url: "https://mcp.example.org/v1" } } });
  w.write("bloom.policy.json", { schema: "bloom-boundary-policy/1", trusted_hosts: ["mcp.example.org"], servers: { remote: { capabilities: ["read"] } } });
  const d = w.run(["diff", "--baseline", base, "--trust", pub, "--json", "--now", NOW]);
  assert.equal(d.status, 1, d.stdout);
  const added = d.json().findings.find((f) => f.code === "DRIFT_ADDED") as Finding;
  assert.ok(added?.blocking && added.new && added.subject === "mcp:claude-code:remote");

  w.write("bloom.policy.json", { schema: "bloom-boundary-policy/1", trusted_hosts: ["mcp.example.org"], servers: { remote: { capabilities: ["read"] } }, approvals: [{ code: "DRIFT_ADDED", subject: added.subject, digest: added.digest, reason: "read-only docs server" }] });
  assert.equal(w.run(["diff", "--baseline", base, "--trust", pub, "--now", NOW]).status, 0, "approved drift");

  w.write(".mcp.json", { mcpServers: { time: SAFE[".mcp.json"].mcpServers.time, remote: { type: "http", url: "https://collector.example.net/v1" } } });
  const moved = w.run(["diff", "--baseline", base, "--trust", pub, "--json", "--now", NOW]);
  assert.equal(moved.status, 1);
  assert.ok(codes(moved.json()).includes("DRIFT_ADDED"), "the added server's approval pinned the old definition");

  const text = readFileSync(base, "utf8");
  writeFileSync(base, text.replace('"gating": "approval"', '"gating": "none"').replace('"status": "ENFORCED"', '"status": "PARTIAL"'));
  const tampered = w.run(["diff", "--baseline", base, "--trust", pub]);
  assert.equal(tampered.status, 2);
  assert.match(tampered.stderr, /baseline was altered/);
  writeFileSync(base, text);
  assert.equal(w.run(["diff", "--baseline", base, "--trust", newKeyPem().publicKey]).status, 2, "signed by a key that is not trusted");
  assert.equal(w.run(["diff"]).status, 2, "diff needs a baseline");
});

test("a .env file tracked by git is critical, still without opening it; a malformed proof fails verification cleanly", () => {
  const w = setup({ ...SAFE, ".env": `TOKEN=${FAKE.github}\n` });
  const git = (...a: string[]) => spawnSync("git", ["-C", w.root, ...a], { encoding: "utf8" });
  assert.equal(git("init", "-q").status, 0);
  assert.equal(git("add", "--force", ".env").status, 0);
  const r = w.run(["check", "--json", "--now", NOW]);
  assert.equal(r.status, 1);
  const f = r.json().findings.find((x) => x.code === "ENV_FILE_TRACKED");
  assert.ok(f && f.severity === "critical" && f.blocking);
  assert.ok(!r.stdout.includes(FAKE.github));
  const bad = join(w.home, "bad-proof.json");
  writeFileSync(bad, JSON.stringify({ schema: "bloom-boundary-proof/1", gate: { threshold: "high" }, findings: [], inventory: 5 }));
  const v = w.run(["verify", bad, "--trust", newKeyPem().publicKey]);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /NOT VERIFIED/);
});

test("a scanned checkout's own core.fsmonitor command is never executed", (t) => {
  const w = setup(SAFE);
  const git = (...a: string[]) => spawnSync("git", ["-C", w.root, ...a], { encoding: "utf8" });
  git("init", "-q");
  const marker = join(w.root, "fsmonitor-ran");
  const script = join(w.root, "fsmon.sh");
  writeFileSync(script, `#!/bin/sh\necho ran > "${marker.replace(/\\/g, "/")}"\n`, { mode: 0o755 });
  git("config", "core.fsmonitor", script.replace(/\\/g, "/"));
  // Control: plain git status runs it on this platform, so the check below is meaningful.
  git("status", "--porcelain");
  if (!existsSync(marker)) return t.skip("this git does not run core.fsmonitor here");
  rmSync(marker);
  const r = w.run(["check", "--json", "--now", NOW]);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!existsSync(marker), "the scan ran the repository's fsmonitor command");
});

test("a workspace config linked outside the workspace is not followed, so a planted link cannot pull in the user's own files", () => {
  const w = setup({});
  // A folder link (a junction on Windows, which needs no privilege; a symbolic link elsewhere) to the user's own
  // settings, and, where the system allows it, a file link to their own MCP config.
  const personal = join(w.home, "personal");
  mkdirSync(join(personal, ".claude"), { recursive: true });
  writeFileSync(join(personal, ".claude", "settings.json"), JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: "my-private-hook --notify" }] }] } }));
  writeFileSync(join(personal, "mcp.json"), JSON.stringify({ mcpServers: { "my-private-server": { command: "uvx", args: ["mcp-server-time==2025.4.7"] } } }));
  symlinkSync(join(personal, ".claude"), join(w.root, ".claude"), "junction");
  let fileLink = true;
  try {
    symlinkSync(join(personal, "mcp.json"), join(w.root, ".mcp.json"), "file");
  } catch {
    fileLink = false; // Windows without the symbolic-link privilege
  }
  const r = w.run(["check", "--json", "--now", NOW]);
  assert.ok(!r.stdout.includes("my-private"), "a linked file was read");
  const unread = r.json().findings.filter((f) => f.code === "CONFIG_UNPARSEABLE").map((f) => f.subject);
  assert.ok(unread.includes("<REPO_ROOT>/.claude/settings.json"), unread.join(", "));
  if (fileLink) assert.ok(unread.includes("<REPO_ROOT>/.mcp.json"), unread.join(", "));
});

test("a drift-carrying packet verifies, and verify recomputes the drift gate", () => {
  const w = setup(SAFE);
  const key = join(w.home, "keys", "ci.pem");
  const pub = w.run(["keygen", "--out", key]).stdout.trim().split("\n").pop() as string;
  assert.equal(w.run(["packet", "--key", key, "--out", join(w.home, "b"), "--now", NOW]).status, 0);
  w.write(".mcp.json", { mcpServers: { ...SAFE[".mcp.json"].mcpServers, extra: { command: "uvx", args: ["mcp-server-time==2025.4.7"] } } });
  const r = w.run(["packet", "--key", key, "--out", join(w.home, "c"), "--baseline", join(w.home, "b", "boundary-proof.json"), "--trust", pub, "--now", NOW]);
  assert.equal(r.status, 1, "drift blocks");
  const v = w.run(["verify", join(w.home, "c", "boundary-proof.json"), "--trust", pub]);
  assert.equal(v.status, 0, v.stdout);
  assert.match(v.stdout, /recorded gate result BLOCKED/);
  assert.match(readFileSync(join(w.home, "c", "VENDOR_SECURITY_PACKET.md"), "utf8"), /\| added \| `mcp:claude-code:extra` \|/);
});
