import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { UsageError, parse } from "../authority/args.ts";
import { LEASE_SCHEMA, boundsOfLease, boundsOfProof, leaseIntegrity, type Bounds, type Lease } from "../authority/lease.ts";
import { atomicWrite } from "../authority/ledger.ts";
import { PROOF_SCHEMA, type Proof } from "../posture/model.ts";
import { signerFromPem } from "../posture/proof.ts";
import { verifyProof } from "../posture/verify.ts";
import { CompileError, draftAndCompile } from "./compile.ts";
import { ruleDrafter } from "./drafter.ts";
import { MANDATE_DOMAIN, MANDATE_SCHEMA, SIGNED_MANDATE_SCHEMA, type Mandate, type MandateProblem, type SignedMandate } from "./model.ts";
import { renderPlayback } from "./playback.ts";
import { SignError, compiledProblems, signMandate, verifySignedMandate } from "./sign.ts";

/** bloom-boundary mandate compile | show | sign | verify. Exit codes: 0 done, 1 refused or not verified, 2 usage or input. */
export const MANDATE_COMMANDS = ["mandate"] as const;
type Io = { stdout: (s: string) => void; stderr: (s: string) => void; env: Record<string, string | undefined>; cwd: string };

export const MANDATE_USAGE = `bloom-boundary mandate: the owner's answers and intent, compiled into a mandate they read back and sign.

  bloom-boundary mandate compile --answers <answers.json> [--intent-text <intent.txt>] [--claims <requirements.json>]
                                 [--parent <proof|lease> --trust <key>] --out <mandate.json>
  bloom-boundary mandate show <mandate.json|signed.json>
  bloom-boundary mandate sign <mandate.json> --key <owner.pem> --out <signed.json>
  bloom-boundary mandate verify <signed.json> --trust <owner key>

compile reads the intent text with the deterministic rule drafter (no model, no network) and prints the playback;
it never signs. sign is the owner's separate step: their key must be one of the named signers.
Every command also takes --now <ISO time>, the only clock it reads.
Exit codes: 0 done, 1 refused or not verified, 2 usage or input error. See docs/mandate.md.
`;

export async function mandateMain(argv: string[], io: Io): Promise<number> {
  const [, sub, ...rest] = argv;
  const say = (s: string) => io.stdout(`${s}\n`);
  const at = (p: string) => resolve(io.cwd, p);
  const shown = (p: string) => relative(io.cwd, at(p)).split("\\").join("/") || ".";
  const readText = (p: string, what: string): string => {
    try {
      return readFileSync(at(p), "utf8").replace(/^\uFEFF/, "");
    } catch {
      throw new UsageError(`${what} is not a readable file: ${p}`);
    }
  };
  const readJson = (p: string, what: string): unknown => {
    try {
      return JSON.parse(readText(p, what));
    } catch (e) {
      throw e instanceof UsageError ? e : new UsageError(`${what} is not JSON: ${p}`);
    }
  };
  const writeOwn = (p: string, text: string) => {
    if (existsSync(at(p)) && readFileSync(at(p), "utf8") !== text) throw new UsageError(`${p} already holds another file: choose a new path`);
    if (!existsSync(at(p))) atomicWrite(at(p), text);
  };
  const refuse = (verb: string, problems: MandateProblem[], wrote = "; nothing was written") => {
    say(`${verb}: ${[...new Set(problems.map((p) => p.code))].join(", ")}${wrote}`);
    for (const p of problems) say(`  - ${p.code} ${p.subject}: ${p.detail}`);
    return 1;
  };
  try {
    if (!sub || sub === "--help" || sub === "-h") return say(MANDATE_USAGE.trimEnd()), sub ? 0 : 2;
    const f = parse(rest);

    if (sub === "compile") {
      const out = f.need("out");
      let parent: { schema: string; digest: string; bounds: Bounds; isLease: boolean } | null = null;
      if (f.one("parent")) {
        const trust = f.keys("trust");
        if (!trust.length) throw new UsageError("--trust <key> is required with --parent: the parent's signer must be pinned");
        const p = f.need("parent");
        const doc = readJson(p, "--parent") as Record<string, unknown>;
        if (doc?.schema === LEASE_SCHEMA) {
          const problems = leaseIntegrity(doc, trust);
          if (problems.length) return refuse("MANDATE REFUSED", problems.map((x) => ({ ...x, subject: "parent" })));
          parent = { schema: LEASE_SCHEMA, digest: String(doc.digest), bounds: boundsOfLease(doc as unknown as Lease), isLease: true };
        } else if (doc?.schema === PROOF_SCHEMA) {
          const v = verifyProof(doc, trust, (name) => {
            try {
              return readFileSync(join(dirname(at(p)), name));
            } catch {
              return null;
            }
          });
          const proof = doc as unknown as Proof;
          if (!v.ok) return refuse("MANDATE REFUSED", [{ code: "CHAIN_BROKEN", subject: "parent", detail: v.problems.join("; ") }]);
          if (!proof.intent) return refuse("MANDATE REFUSED", [{ code: "CHAIN_BROKEN", subject: "parent", detail: "the proof is not locked to an intent (bloom-boundary packet --intent)" }]);
          if (proof.gate.result !== "PASS") return refuse("MANDATE REFUSED", [{ code: "BOUNDARY_BLOCKED", subject: "parent", detail: `a BLOCKED boundary delegates nothing: ${proof.gate.blocking.join(", ")}` }]);
          parent = { schema: PROOF_SCHEMA, digest: proof.digest, bounds: boundsOfProof(proof), isLease: false };
        } else throw new UsageError("--parent must be a bloom-boundary proof (packet --intent) or a lease");
      }
      const claims = f.one("claims") ? readJson(f.need("claims"), "--claims") : [];
      if (!Array.isArray(claims)) throw new UsageError("--claims must hold a JSON list of requirements");
      let mandate: Mandate;
      try {
        mandate = await draftAndCompile({ answers: readJson(f.need("answers"), "--answers"), intentText: f.one("intent-text") ? readText(f.need("intent-text"), "--intent-text") : null, requiredClaims: claims, parent, now: f.now }, ruleDrafter);
      } catch (e) {
        if (e instanceof CompileError) return refuse("MANDATE REFUSED", e.problems);
        throw e;
      }
      writeOwn(out, `${JSON.stringify(mandate, null, 2)}\n`);
      io.stdout(renderPlayback(mandate));
      say(`\nCOMPILED mandate ${mandate.digest.slice(0, 16)} (not signed); written to ${shown(out)}. Read the text above; if it says what you meant: bloom-boundary mandate sign ${shown(out)} --key <your key>`);
      return 0;
    }

    if (sub === "show") {
      const file = f.pos[0] ?? (() => { throw new UsageError("mandate show needs the mandate file"); })();
      const doc = readJson(file, "the mandate") as Record<string, unknown>;
      const m = (doc?.schema === SIGNED_MANDATE_SCHEMA ? doc.mandate : doc) as Mandate;
      const problems = compiledProblems(m);
      if (problems.length) return refuse("NOT SHOWN", problems);
      io.stdout(renderPlayback(m));
      return 0;
    }

    if (sub === "sign") {
      const file = f.pos[0] ?? (() => { throw new UsageError("mandate sign needs the mandate file"); })();
      const doc = readJson(file, "the mandate") as Mandate;
      if ((doc as { schema?: unknown })?.schema !== MANDATE_SCHEMA) throw new UsageError(`${file} is not a ${MANDATE_SCHEMA} file (mandate compile writes one)`);
      let signed: SignedMandate;
      try {
        signed = signMandate(doc, signerFromPem(readText(f.need("key"), "--key"), MANDATE_DOMAIN), f.now);
      } catch (e) {
        if (e instanceof SignError) return refuse("NOT SIGNED", e.problems);
        throw e;
      }
      writeOwn(f.need("out"), `${JSON.stringify(signed, null, 2)}\n`);
      say(`SIGNED mandate ${doc.digest.slice(0, 16)} by ${signed.owner.name} (${signed.owner.public_key}); written to ${shown(f.need("out"))}`);
      return 0;
    }

    if (sub === "verify") {
      const file = f.pos[0] ?? (() => { throw new UsageError("mandate verify needs the signed mandate file"); })();
      const doc = readJson(file, "the signed mandate");
      const problems = verifySignedMandate(doc, f.keys("trust"));
      if (problems.length) return refuse("NOT VERIFIED", problems, "");
      const s = doc as SignedMandate;
      say(`VALID mandate ${s.mandate.digest.slice(0, 16)}: signed by ${s.owner.name} (${s.owner.public_key}) at ${s.signed_at}; walk-away $${s.mandate.price.cap_usd} per ${s.mandate.price.per}; lease ${s.mandate.lease.lease_id}`);
      return 0;
    }
    throw new UsageError(`unknown mandate command "${sub}": compile, show, sign or verify`);
  } catch (e) {
    if (e instanceof UsageError || (e instanceof Error && /key file/.test(e.message))) {
      io.stderr(`bloom-boundary: ${e.message}\n`);
      return 2;
    }
    throw e;
  }
}
