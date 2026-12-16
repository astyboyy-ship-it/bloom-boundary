import { agilityProblems, algFields, cosign } from "../agility.ts";
import { instant } from "../authority/lease.ts";
import { HEX64, hashOf, isSignature, verifySignature, type KeySigner } from "../posture/proof.ts";
import { mandateDigest, mandateProblems, playbackHash } from "./compile.ts";
import { MANDATE_DOMAIN, MANDATE_SCHEMA, SIGNED_MANDATE_SCHEMA, type Mandate, type MandateProblem, type SignedMandate } from "./model.ts";

/**
 * Signing is the owner's own, separate step: compile never signs. The owner's key must be one of the mandate's
 * named signers, and the mandate must still be the one whose playback they read (its digest and its playback hash
 * are recomputed before anything is signed). The signature covers `BLOOM-BOUNDARY-MANDATE-v1\n<digest>`, a domain
 * no other Bloom artifact uses, so a signed mandate can never pass as a lease, a proof or a claim.
 */
export class SignError extends Error {
  readonly problems: MandateProblem[];
  constructor(problems: MandateProblem[]) {
    super(`the mandate was not signed: ${problems.map((p) => p.code).join(", ")}`);
    this.problems = problems;
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** The compiled mandate's own integrity: schema, digest, playback hash, and every limit re-validated. */
export function compiledProblems(doc: unknown): MandateProblem[] {
  if (!isObj(doc) || doc.schema !== MANDATE_SCHEMA) return [{ code: "DIGEST_MISMATCH", subject: "mandate", detail: `not a ${MANDATE_SCHEMA} file` }];
  const m = doc as unknown as Mandate;
  let digest: string;
  try {
    digest = mandateDigest(m);
  } catch (e) {
    return [{ code: "DIGEST_MISMATCH", subject: "mandate", detail: `not canonical JSON (${e instanceof Error ? e.message : String(e)})` }];
  }
  if (typeof m.digest !== "string" || !HEX64.test(m.digest) || digest !== m.digest) return [{ code: "DIGEST_MISMATCH", subject: "mandate", detail: "its content does not match its digest: edited after it was compiled" }];
  const limits = mandateProblems(m);
  if (limits.length) return limits;
  if (playbackHash(m) !== m.playback_sha256) return [{ code: "PLAYBACK_MISMATCH", subject: "playback", detail: "the sealed playback hash is not the hash of this mandate's playback" }];
  return [];
}

export function signMandate(mandate: Mandate, signer: KeySigner, signedAt: string): SignedMandate {
  const problems = compiledProblems(mandate);
  if (Number.isNaN(instant(signedAt))) problems.push({ code: "WINDOW_INVALID", subject: "signed_at", detail: "an ISO time in UTC" });
  const owner = Array.isArray(mandate.signers) ? mandate.signers.find((s) => s.public_key === signer.publicKey) : undefined;
  if (!owner) problems.push({ code: "NOT_A_SIGNER", subject: "owner", detail: `key ${signer.publicKey} is not one of the named signers` });
  if (problems.length) throw new SignError(problems);
  const body = { schema: SIGNED_MANDATE_SCHEMA, mandate, owner: { name: (owner as { name: string }).name, public_key: signer.publicKey }, signed_at: new Date(instant(signedAt)).toISOString(), ...algFields(signer) };
  const digest = hashOf(body);
  const signed = { ...body, digest, signature: signer.sign(digest), ...cosign(signer, MANDATE_DOMAIN, digest) } as SignedMandate;
  if (verifySignedMandate(signed, [signer.publicKey]).length) throw new Error("the mandate signature does not verify under the key it was made with; nothing was written");
  return signed;
}

/** Every problem with a signed mandate; empty when it holds and its owner is pinned in `trust`. */
export function verifySignedMandate(doc: unknown, trust: string[]): MandateProblem[] {
  if (!isObj(doc) || doc.schema !== SIGNED_MANDATE_SCHEMA) return [{ code: "SIGNATURE_INVALID", subject: "signed mandate", detail: `not a ${SIGNED_MANDATE_SCHEMA} file` }];
  const s = doc as unknown as SignedMandate;
  const inner = compiledProblems(s.mandate);
  if (inner.length) return inner;
  const { digest, signature, cosignatures: _c, ...body } = s;
  if (typeof digest !== "string" || hashOf(body) !== digest) return [{ code: "DIGEST_MISMATCH", subject: "signed mandate", detail: "its content does not match its digest: edited after signing" }];
  const key = isObj(s.owner) ? s.owner.public_key : null;
  if (!isSignature(signature) || !verifySignature(key, digest, signature, MANDATE_DOMAIN)) return [{ code: "SIGNATURE_INVALID", subject: "owner", detail: "the signature does not verify under the owner key and the mandate domain" }];
  const agility = agilityProblems(s as unknown as Record<string, unknown>, MANDATE_DOMAIN, digest);
  if (agility.length) return [{ code: "SIGNATURE_INVALID", subject: "owner", detail: agility.join("; ") }];
  if (!s.mandate.signers.some((x) => x.public_key === key && x.name === s.owner.name)) return [{ code: "NOT_A_SIGNER", subject: "owner", detail: "the key that signed is not one of the mandate's named signers" }];
  if (!trust.length) return [{ code: "SIGNATURE_INVALID", subject: "owner", detail: "the owner is not pinned: pass --trust <public key>" }];
  if (!trust.includes(key as string)) return [{ code: "SIGNATURE_INVALID", subject: "owner", detail: "signed by a key that is not in --trust" }];
  return [];
}
