import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { issueLease, leaseIntegrity, type Bounds } from "../src/authority/lease.ts";
import { CompileError, compileMandate, draftAndCompile, mandateDigest, playbackHash, type CompileInput } from "../src/mandate/compile.ts";
import { ruleDrafter, stubDrafter } from "../src/mandate/drafter.ts";
import { MANDATE_CODES, MANDATE_DOMAIN, type Mandate, type Proposal } from "../src/mandate/model.ts";
import { dollars, renderPlayback, sayRequirement, sayTerm } from "../src/mandate/playback.ts";
import { signMandate, verifySignedMandate } from "../src/mandate/sign.ts";
import { hashOf, newKeyPem, signerFromPem } from "../src/posture/proof.ts";

/** The mandate compiler: answers plus intent in, a validated mandate and its plain-English playback out, signed separately. */
const KIT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(KIT, "bin", "boundary.mjs");
const NOW = "2026-12-16T12:00:00Z";
const dana = newKeyPem();
const lee = newKeyPem();
const stranger = newKeyPem();
const answers = (over: Record<string, unknown> = {}) => ({
  schema: "bloom-boundary-mandate-answers/1",
  walk_away: { amount_usd: 48000, per: "year" },
  must_keep: ["termination_for_convenience"],
  signers: [{ name: "Dana Reyes", public_key: dana.publicKey }],
  ...over,
});
const compile = (text: string | null, over: Partial<CompileInput> = {}, ans: Record<string, unknown> = answers()) =>
  draftAndCompile({ answers: ans, intentText: text, now: NOW, ...over }, ruleDrafter);
async function refused(p: Promise<unknown>): Promise<string[]> {
  try {
    await p;
  } catch (e) {
    if (e instanceof CompileError) return [...new Set(e.problems.map((x) => x.code))].sort();
    throw e;
  }
  assert.fail("expected the compile to be refused");
}

/** Five plain-English renewal intents, what each must compile to, and what its playback must say. */
const INTENTS: { name: string; text: string; answers?: Record<string, unknown>; claims?: unknown[]; expect: (m: Mandate) => void; says: string[] }[] = [
  {
    name: "the full renewal",
    text: "Renew Acme CRM with acme.example. Walk away above $48,000 a year. Open at $40,000. Close on its own up to $44,000. Keep data export and price increases capped at 5%. Use tools quote and job_status. Require a verified notice period of at most 60 days at reconciled or above. Done by 2027-01-31. Dana Reyes signs.",
    answers: answers({ must_keep: ["termination_for_convenience", { term: "payment_net_days", value: 45 }] }),
    expect: (m) => {
      assert.deepEqual(m.price, { currency: "USD", per: "year", floor_usd: 40000, cap_usd: 48000 });
      assert.deepEqual(m.auto_close, { min_usd: 40000, max_usd: 44000 });
      assert.deepEqual(m.must_keep, [{ term: "data_export_on_exit", value: null }, { term: "payment_net_days", value: 45 }, { term: "price_increase_cap_pct", value: 5 }, { term: "termination_for_convenience", value: null }]);
      assert.deepEqual(m.counterparty, { allow: ["acme.example"], deny: [] });
      assert.deepEqual(m.tools, ["job_status", "quote"]);
      assert.deepEqual(m.required_claims, [{ predicate: "contract.notice_period", value: { lte: 60 }, min_tier: "reconciled" }]);
      assert.deepEqual(m.window, { not_before: "2026-12-16T12:00:00.000Z", not_after: "2027-02-01T00:00:00.000Z" });
      assert.equal(m.lease.max_spend_usd, 48000);
    },
    says: ["Mandate for: Acme CRM", "no less than $40,000 a year to open", "never agrees to more than $48,000 a year", "from $40,000 to $44,000 a year closes without a person", "Only acme.example.", "Payment terms of net 45 days or longer.", "Price increases capped at 5% a year.", "contract.notice_period is at most 60 days, admitted at tier reconciled or above", "Tools: job_status and quote.", "up to (not including) 2027-02-01T00:00:00.000Z", "Dana Reyes"],
  },
  {
    name: "the minimal renewal: answers and a vendor, nothing else",
    text: "Renew Zeta Analytics with zeta.example.",
    expect: (m) => {
      assert.deepEqual(m.price, { currency: "USD", per: "year", floor_usd: 0, cap_usd: 48000 });
      assert.equal(m.auto_close, null, "nothing closes on its own unless the owner says so");
      assert.deepEqual(m.tools, []);
      assert.deepEqual(m.required_claims, []);
      assert.equal(m.window.not_after, "2027-01-15T12:00:00.000Z", "the default window is 30 days");
    },
    says: ["Nothing closes on its own: every deal waits for the signers in 8.", "Only zeta.example.", "The right to terminate for convenience.", "No tools.", "Verified claims required before paying. None."],
  },
  {
    name: "a monthly price with an uptime term and Gate's tests",
    text: "Renew Pager Lite with pagerlite.example. Pay no more than $1,200 a month. Close on its own up to $1,000 a month. Keep 99.9% uptime and net 30. Require verified passing tests.",
    answers: answers({ walk_away: { amount_usd: 1200, per: "month" }, must_keep: [] }),
    expect: (m) => {
      assert.deepEqual(m.price, { currency: "USD", per: "month", floor_usd: 0, cap_usd: 1200 });
      assert.deepEqual(m.auto_close, { min_usd: 0, max_usd: 1000 });
      assert.deepEqual(m.must_keep, [{ term: "payment_net_days", value: 30 }, { term: "uptime_sla_pct", value: 99.9 }]);
      assert.deepEqual(m.required_claims, [{ predicate: "tests.pass", value: { eq: true } }]);
    },
    says: ["never agrees to more than $1,200 a month", "from $0 to $1,000 a month", "An uptime commitment of at least 99.9%.", "A claim that tests.pass is true"],
  },
  {
    name: "a narrow band, a denied reseller, two claims and two signers",
    text: "Renew Northwind Storage with northwind.example. Open at $20k. Close on its own between $20.5k and $22k. Require a verified settlement inside both mandates. Never deal with northwind-resellers.example. Done by 2027-01-31.",
    answers: answers({ walk_away: { amount_usd: 23000, per: "year" }, signers: [{ name: "Dana Reyes", public_key: dana.publicKey }, { name: "Lee Park", public_key: lee.publicKey }], signers_required: 2 }),
    claims: [{ predicate: "contract.expiration_date", value: { not_null: true }, min_tier: "human_reviewed" }],
    expect: (m) => {
      assert.deepEqual(m.price, { currency: "USD", per: "year", floor_usd: 20000, cap_usd: 23000 });
      assert.deepEqual(m.auto_close, { min_usd: 20500, max_usd: 22000 });
      assert.deepEqual(m.counterparty, { allow: ["northwind.example"], deny: ["northwind-resellers.example"] });
      assert.deepEqual(m.required_claims.map((r) => r.predicate), ["contract.expiration_date", "deal.within_mandates"]);
      assert.equal(m.signers_required, 2);
    },
    says: ["from $20,500 to $22,000 a year", "Never northwind-resellers.example.", "claim that contract.expiration_date is stated (not null), admitted at tier human reviewed", "deal.within_mandates is true", "Dana Reyes", "Lee Park", "2 of 2 must confirm"],
  },
  {
    name: "a one-time purchase with tools, terms and no auto-renewal",
    text: "Buy Orbit Chat seats from orbitchat.example. Walk away above $9,000 once. The agent may only use tools quote and run_inference. Keep no auto-renewal and a term of at most 12 months. Require a verified matching posture.",
    answers: answers({ walk_away: { amount_usd: 9000, per: "once" }, must_keep: [] }),
    expect: (m) => {
      assert.deepEqual(m.price, { currency: "USD", per: "once", floor_usd: 0, cap_usd: 9000 });
      assert.equal(m.subject, "Orbit Chat seats");
      assert.deepEqual(m.must_keep, [{ term: "no_auto_renewal", value: null }, { term: "term_months_max", value: 12 }]);
      assert.deepEqual(m.tools, ["quote", "run_inference"]);
      assert.deepEqual(m.required_claims, [{ predicate: "boundary.posture", value: { eq: true } }]);
    },
    says: ["$9,000 (one payment)", "No automatic renewal.", "A contract term of at most 12 months.", "Tools: quote and run_inference."],
  },
];

/** Every limit in a mandate, written as the playback must write it. */
function limitsOf(m: Mandate): string[] {
  return [
    dollars(m.price.floor_usd),
    dollars(m.price.cap_usd),
    ...(m.auto_close ? [dollars(m.auto_close.min_usd), dollars(m.auto_close.max_usd)] : ["Nothing closes on its own"]),
    ...m.counterparty.allow,
    ...m.counterparty.deny,
    ...m.must_keep.map((t) => sayTerm(t).slice(1)),
    ...m.required_claims.map((r) => sayRequirement(r).slice(1)),
    ...m.tools,
    ...m.allowed_scopes,
    m.window.not_before,
    m.window.not_after,
    m.lease.lease_id,
    `at most ${dollars(m.lease.max_spend_usd)} in total`,
    `epoch ${m.lease.epoch}`,
    ...m.signers.flatMap((s) => [s.name, s.public_key]),
    `${m.signers_required} of ${m.signers.length} must confirm`,
  ];
}

test("docs: docs/mandate.md lists exactly the mandate codes, and the source emits every one", () => {
  const doc = readFileSync(join(KIT, "docs", "mandate.md"), "utf8");
  const documented = [...doc.slice(doc.indexOf("## Codes")).matchAll(/^\| `([A-Z_]+)` \|/gm)].map((m) => m[1]);
  assert.deepEqual([...documented].sort(), Object.keys(MANDATE_CODES).sort());
  const src = readdirSync(join(KIT, "src", "mandate")).filter((f) => f !== "model.ts").map((f) => readFileSync(join(KIT, "src", "mandate", f), "utf8")).join("\n");
  for (const c of Object.keys(MANDATE_CODES)) assert.ok(src.includes(`"${c}"`), `${c} is documented but never emitted`);
});

test("five plain-English intents compile to the mandate meant, and each playback says so", async () => {
  for (const it of INTENTS) {
    const m = await compile(it.text, { requiredClaims: it.claims ?? [] }, it.answers ?? answers());
    it.expect(m);
    assert.equal(m.digest, mandateDigest(m), it.name);
    assert.equal(m.playback_sha256, playbackHash(m), it.name);
    assert.equal(m.provenance.drafter, "rules/1");
    const text = renderPlayback(m);
    for (const s of it.says) assert.ok(text.includes(s), `${it.name}: the playback should say "${s}":\n${text}`);
    assert.ok(text.includes("Agents never sign."));
  }
});

test("the playback mentions every limit, and changes when any limit changes", async () => {
  for (const it of INTENTS) {
    const m = await compile(it.text, { requiredClaims: it.claims ?? [] }, it.answers ?? answers());
    const text = renderPlayback(m);
    for (const l of limitsOf(m)) assert.ok(text.includes(l), `${it.name}: the playback omits the limit "${l}"`);
  }
  // Faithful, not just complete: each limit moves the text. A playback that ignored a field would read the same.
  const m = await compile(INTENTS[0].text, {}, INTENTS[0].answers);
  const base = renderPlayback(m);
  const edits: [string, (x: Mandate) => void][] = [
    ["cap", (x) => (x.price.cap_usd = 47000)],
    ["floor", (x) => (x.price.floor_usd = 39000)],
    ["per", (x) => (x.price.per = "month")],
    ["band", (x) => (x.auto_close = { min_usd: 40000, max_usd: 43000 })],
    ["no band", (x) => (x.auto_close = null)],
    ["term value", (x) => (x.must_keep = x.must_keep.map((t) => (t.term === "payment_net_days" ? { ...t, value: 60 } : t)))],
    ["term dropped", (x) => (x.must_keep = x.must_keep.slice(1))],
    ["counterparty", (x) => (x.counterparty.allow = ["acme-billing.example"])],
    ["deny", (x) => (x.counterparty.deny = ["x.example"])],
    ["claim tier", (x) => (x.required_claims = [{ ...x.required_claims[0], min_tier: "dual_human" }])],
    ["tools", (x) => (x.tools = ["quote"])],
    ["scopes", (x) => (x.allowed_scopes = ["quote:read"])],
    ["window", (x) => (x.window.not_after = "2027-03-01T00:00:00.000Z")],
    ["lease cap", (x) => (x.lease.max_spend_usd = 1)],
    ["epoch", (x) => (x.lease.epoch = 3)],
    ["signer key", (x) => (x.signers = [{ name: "Dana Reyes", public_key: lee.publicKey }])],
    ["threshold", (x) => (x.signers_required = 2)],
    ["subject", (x) => (x.subject = "Acme CRM and Billing")],
  ];
  for (const [what, edit] of edits) {
    const x = structuredClone(m);
    edit(x);
    assert.notEqual(renderPlayback(x), base, `the playback does not change when the ${what} changes`);
  }
});

test("the playback comes from the compiled mandate, not the words: two phrasings of one intent read back identically", async () => {
  const a = await compile("Renew Acme CRM with acme.example. Walk away above $48,000 a year. Open at $40,000. Close on its own up to $44,000.");
  const b = await compile("Renew Acme CRM with acme.example. Pay no more than $48k a year. Start at $40k. Close on its own at or below $44,000.");
  assert.equal(renderPlayback(a), renderPlayback(b));
  assert.equal(a.playback_sha256, b.playback_sha256);
  assert.notEqual(a.provenance.intent_text_sha256, b.provenance.intent_text_sha256, "the provenance still records which text it was");
});

test("contradictions are refused, each with its own code, and nothing is compiled", async () => {
  const cases: [string, Promise<unknown>, string[]][] = [
    ["a cap below the floor", compile("Renew A with a.example. Open at $50,000."), ["CAP_BELOW_FLOOR"]],
    ["a band above the walk-away price", compile("Renew A with a.example. Close on its own up to $50,000."), ["BAND_OUTSIDE_LIMITS"]],
    ["a band below the opening price", compile("Renew A with a.example. Open at $40,000. Close on its own between $30,000 and $35,000."), ["BAND_OUTSIDE_LIMITS"]],
    ["a band that runs downward", compile("Renew A with a.example. Close on its own between $44,000 and $41,000."), ["BAND_INVERTED"]],
    ["the text raises the walk-away price", compile("Renew A with a.example. Walk away above $50,000 a year."), ["DRAFT_CONFLICT"]],
    ["the text changes the period", compile("Renew A with a.example. Walk away above $48,000 a month."), ["DRAFT_CONFLICT"]],
    ["the text changes a term's value", compile("Renew A with a.example. Keep net 30.", {}, answers({ must_keep: [{ term: "payment_net_days", value: 45 }] })), ["DRAFT_CONFLICT"]],
    ["the text names a signer who did not answer", compile("Renew A with a.example. Pat Quinn signs."), ["DRAFT_CONFLICT"]],
    ["a sentence nobody could read", compile("Renew A with a.example. Be generous with them."), ["UNREAD_INTENT"]],
    ["a term phrase nobody could read", compile("Renew A with a.example. Keep the good vibes."), ["UNREAD_INTENT"]],
    ["no counterparty at all", compile(null), ["NO_COUNTERPARTY"]],
    ["a look-alike vendor (Cyrillic с)", compile("Renew Orbit Chat with orbitсhat.example."), ["LOOKALIKE_NAME"]],
    ["one vendor allowed and denied", compile("Renew A with a.example. Never deal with a.example."), ["COUNTERPARTY_CONFLICT"]],
    ["two signers required, one named", compile("Renew A with a.example.", {}, answers({ signers_required: 2 })), ["THRESHOLD_TOO_HIGH"]],
    ["no signer", compile("Renew A with a.example.", {}, answers({ signers: [] })), ["NO_SIGNER"]],
    ["a signer key that is not a key", compile("Renew A with a.example.", {}, answers({ signers: [{ name: "Dana", public_key: "not-a-key" }] })), ["BAD_SIGNER_KEY"]],
    ["one key counted as two signers", compile("Renew A with a.example.", {}, answers({ signers: [{ name: "Dana", public_key: dana.publicKey }, { name: "Also Dana", public_key: dana.publicKey }], signers_required: 2 })), ["BAD_SIGNER_KEY"]],
    ["an unknown term", compile("Renew A with a.example.", {}, answers({ must_keep: ["free_lunch"] })), ["UNKNOWN_TERM"]],
    ["one term twice with two values", compile("Renew A with a.example.", {}, answers({ must_keep: [{ term: "payment_net_days", value: 30 }, { term: "payment_net_days", value: 60 }] })), ["TERM_CONFLICT"]],
    ["a term value out of range", compile("Renew A with a.example.", {}, answers({ must_keep: [{ term: "uptime_sla_pct", value: 120 }] })), ["BAD_VALUE"]],
    ["a malformed required claim", compile("Renew A with a.example.", { requiredClaims: [{ predicate: "Not A Predicate", value: { lte: 1, gte: 0 } }] }), ["BAD_REQUIREMENT"]],
    ["a window that ended before it began", compile("Renew A with a.example. Done by 2026-01-01."), ["WINDOW_INVALID"]],
    ["answers that are not answers", compile("Renew A with a.example.", {}, { schema: "something-else" }), ["MALFORMED_ANSWERS"]],
  ];
  for (const [name, p, codes] of cases) assert.deepEqual(await refused(p), codes, name);
});

test("a model may draft, but only proposes: a stub drafter's raised price, wide band, unknown field or look-alike vendor is refused", async () => {
  const ok: Proposal = { subject: "Acme CRM", counterparty_allow: ["acme.example"], floor_usd: 40000, auto_close: { min_usd: null, max_usd: 44000 }, tools: ["quote"] };
  const m = await draftAndCompile({ answers: answers(), intentText: "renew acme, keep it cheap", now: NOW }, stubDrafter(ok));
  assert.equal(m.provenance.drafter, "stub/1");
  assert.deepEqual(m.provenance.from_draft, ["auto_close", "counterparty.allow", "price.floor_usd", "subject", "tools"]);
  const bad = (p: Proposal | Record<string, unknown>) => refused(draftAndCompile({ answers: answers(), intentText: "anything", now: NOW }, stubDrafter(p as Proposal)));
  assert.deepEqual(await bad({ ...ok, cap_usd: 60000 }), ["DRAFT_CONFLICT"]);
  assert.deepEqual(await bad({ ...ok, auto_close: { min_usd: null, max_usd: 60000 } }), ["BAND_OUTSIDE_LIMITS"]);
  assert.deepEqual(await bad({ ...ok, counterparty_allow: ["acmе.example"] }), ["LOOKALIKE_NAME"]);
  assert.deepEqual(await bad({ ...ok, signers: [{ name: "Mallory", public_key: stranger.publicKey }] }), ["BAD_VALUE"]);
  assert.deepEqual(await bad({ ...ok, floor_usd: Number.NaN }), ["BAD_VALUE"]);
  // A draft may add to what the owner asked for (here, a stricter term), and the playback then says so.
  const added = await draftAndCompile({ answers: answers(), intentText: "anything", now: NOW }, stubDrafter({ ...ok, must_keep: [{ term: "payment_net_days", value: 10 }] }));
  assert.ok(added.provenance.from_draft.includes("must_keep"));
  assert.match(renderPlayback(added), /Payment terms of net 10 days or longer\./);
});

test("the lease narrows its parent: scopes come from the parent's pinned tools, and a cap or tool the parent never granted is SCOPE_ESCALATION", async () => {
  const tool = (name: string, scopes: string[]) => ({ name, digest: hashOf({ name }), scopes });
  const lock = (cap: number | null): Bounds => ({ tools: [tool("job_status", ["quote:read"]), tool("quote", ["quote:read"]), tool("run_inference", ["inference:run"])], allowed_scopes: ["inference:run", "quote:read"], max_spend_usd: cap, not_before: null, not_after: null, epoch: 2, lock: { digest: "d".repeat(64), intent_hash: "e".repeat(64), epoch: 2 } });
  const parent = (cap: number | null) => ({ schema: "bloom-boundary-proof/1", digest: "d".repeat(64), bounds: lock(cap), isLease: false });
  const text = "Renew Acme CRM with acme.example. Use tools quote and job_status.";
  const m = await compile(text, { parent: parent(50000) });
  assert.deepEqual([m.lease.tools, m.lease.allowed_scopes, m.lease.max_spend_usd, m.lease.epoch], [["job_status", "quote"], ["quote:read"], 48000, 2]);
  assert.deepEqual(m.parent, { schema: "bloom-boundary-proof/1", digest: "d".repeat(64) });
  assert.match(renderPlayback(m), /narrowing lock dddddddddddddddd/);
  // The compiled lease request is the one `lease issue` signs: it issues under the parent and verifies.
  const signer = signerFromPem(dana.pem, "BLOOM-BOUNDARY-LEASE-v1");
  const lease = issueLease({ schema: "bloom-boundary-proof/1", digest: "d".repeat(64), bounds: lock(50000) }, m.lease, signer);
  assert.deepEqual(leaseIntegrity(lease, [dana.publicKey]), []);
  assert.deepEqual(await refused(compile(text, { parent: parent(40000) })), ["SCOPE_ESCALATION"]);
  assert.deepEqual(await refused(compile("Renew Acme CRM with acme.example. Use tools quote and export_history.", { parent: parent(50000) })), ["SCOPE_ESCALATION"]);
  // Without the rule, the unbound mandate would happily carry the wider lease: this is what the parent check adds.
  assert.equal((await compile("Renew Acme CRM with acme.example. Use tools quote and export_history.")).lease.tools.length, 2);
});

test("signing is the owner's separate step: compile never signs, only a named signer may, and verify re-runs every check", async () => {
  const m = await compile(INTENTS[0].text, {}, INTENTS[0].answers);
  assert.equal((m as Record<string, unknown>).signature, undefined, "compile never signs");
  const ownerSigner = signerFromPem(dana.pem, MANDATE_DOMAIN);
  assert.throws(() => signMandate(m, signerFromPem(stranger.pem, MANDATE_DOMAIN), NOW), (e: Error & { problems?: { code: string }[] }) => e.problems?.[0]?.code === "NOT_A_SIGNER");
  const signed = signMandate(m, ownerSigner, "2026-12-16T12:05:00Z");
  assert.deepEqual(verifySignedMandate(signed, [dana.publicKey]), []);
  assert.deepEqual(verifySignedMandate(signed, [lee.publicKey]).map((p) => p.code), ["SIGNATURE_INVALID"]);
  assert.deepEqual(verifySignedMandate(signed, []).map((p) => p.code), ["SIGNATURE_INVALID"]);
  const codes = (doc: unknown) => verifySignedMandate(doc, [dana.publicKey]).map((p) => p.code);
  // Edited after compiling: the mandate's own digest fails.
  const raised = structuredClone(signed);
  raised.mandate.price.cap_usd = 60000;
  assert.deepEqual(codes(raised), ["DIGEST_MISMATCH"]);
  // Re-digested: the lease no longer follows from the raised cap.
  raised.mandate.digest = mandateDigest(raised.mandate);
  assert.deepEqual(codes(raised), ["LEASE_MISMATCH"]);
  // Re-digested, limits intact, but the playback the owner read is not this mandate's.
  const renamed = structuredClone(signed);
  renamed.mandate.subject = "Acme CRM and Billing";
  renamed.mandate.digest = mandateDigest(renamed.mandate);
  assert.deepEqual(codes(renamed), ["PLAYBACK_MISMATCH"]);
  // A contradiction made consistent and re-signed by the owner's own key still fails: verify re-runs the compiler's checks.
  const reSign = (edit: (x: Mandate) => void) => {
    const x = structuredClone(m);
    edit(x);
    x.playback_sha256 = playbackHash(x);
    x.digest = mandateDigest(x);
    const body = { ...signed, mandate: x };
    const { digest: _d, signature: _s, ...rest } = body;
    const digest = hashOf(rest);
    return { ...rest, digest, signature: ownerSigner.sign(digest) };
  };
  assert.deepEqual(codes(reSign((x) => (x.price.cap_usd = 30000))).sort(), ["BAND_OUTSIDE_LIMITS", "CAP_BELOW_FLOOR"]);
  assert.deepEqual(codes(reSign((x) => (x.lease.max_spend_usd = 1_000_000))), ["LEASE_MISMATCH"]);
  assert.deepEqual(codes(reSign((x) => (x.counterparty.allow = ["acmе.example"]))), ["LOOKALIKE_NAME"]);
  // A signer edited into the list after compiling cannot sign their way in.
  const added = reSign((x) => x.signers.push({ name: "Mallory", public_key: stranger.publicKey }));
  assert.deepEqual(codes(added), ["LEASE_MISMATCH"], "the lease id binds the signers, so adding one changes what the lease must be");
});

test("CLI: mandate compile prints the playback and never signs; sign and verify; a contradiction exits 1 with its code", () => {
  const home = mkdtempSync(join(tmpdir(), "bb-mandate-"));
  const run = (args: string[]) => spawnSync(process.execPath, [BIN, ...args], { cwd: home, env: { ...process.env, NODE_TEST_CONTEXT: "", NODE_OPTIONS: "" }, encoding: "utf8" });
  writeFileSync(join(home, "answers.json"), JSON.stringify(INTENTS[0].answers));
  writeFileSync(join(home, "intent.txt"), INTENTS[0].text);
  writeFileSync(join(home, "dana.pem"), dana.pem);
  writeFileSync(join(home, "stranger.pem"), stranger.pem);
  const c = run(["mandate", "compile", "--answers", "answers.json", "--intent-text", "intent.txt", "--out", "mandate.json", "--now", NOW]);
  assert.equal(c.status, 0, c.stdout + c.stderr);
  assert.match(c.stdout, /^Mandate for: Acme CRM/);
  assert.match(c.stdout, /COMPILED mandate [0-9a-f]{16} \(not signed\); written to mandate\.json/);
  const mandate = JSON.parse(readFileSync(join(home, "mandate.json"), "utf8"));
  assert.equal(mandate.signature, undefined);
  const show = run(["mandate", "show", "mandate.json"]);
  assert.equal(show.status, 0);
  assert.equal(show.stdout, renderPlayback(mandate));
  const wrong = run(["mandate", "sign", "mandate.json", "--key", "stranger.pem", "--out", "signed.json", "--now", NOW]);
  assert.equal(wrong.status, 1);
  assert.match(wrong.stdout, /^NOT SIGNED: NOT_A_SIGNER; nothing was written/);
  const s = run(["mandate", "sign", "mandate.json", "--key", "dana.pem", "--out", "signed.json", "--now", NOW]);
  assert.equal(s.status, 0, s.stdout + s.stderr);
  assert.match(s.stdout, /^SIGNED mandate [0-9a-f]{16} by Dana Reyes/);
  const v = run(["mandate", "verify", "signed.json", "--trust", dana.publicKey]);
  assert.equal(v.status, 0, v.stdout + v.stderr);
  assert.match(v.stdout, /^VALID mandate [0-9a-f]{16}: signed by Dana Reyes/);
  writeFileSync(join(home, "bad.txt"), "Renew Acme CRM with acme.example. Open at $50,000.");
  const bad = run(["mandate", "compile", "--answers", "answers.json", "--intent-text", "bad.txt", "--out", "bad.json", "--now", NOW]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /^MANDATE REFUSED: CAP_BELOW_FLOOR; nothing was written\n {2}- CAP_BELOW_FLOOR price: the walk-away price \$48000 is below the opening price \$50000/);
  assert.equal(run(["mandate", "compile", "--answers", "answers.json"]).status, 2, "--out is required");
});
