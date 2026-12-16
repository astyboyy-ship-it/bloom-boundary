import * as K from "../vendor/bloom-claim/src/bloom-claim.js";
import { hashOf, newKeyPem, signerFromPem, verifySignature } from "../src/posture/proof.ts";

/**
 * STUB checker entries for the tests, built from synthetic fixtures. They stand in for the real checkers of Bloom
 * Exchange (`bloom.exchange.settlement`, packages/clearing/src/settlement-claim.ts) and Bloom Gate, whose code
 * bloom-boundary does not import. They mirror the real checks' ids and what each re-checks, but their sha256 is the
 * hash of a label, not of the products' sources, so a claim made by the real Exchange or Gate is REJECTED against
 * them, as it should be: a verifier trusts only the code it registered. Nothing here proves the real checkers work.
 */
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const STUB_XCH_DOMAIN = "STUB-BLOOM-XCH-CERTIFICATE-v1";
const GATE_DOMAIN = "BLOOM-GATE-ATTESTATION-v1";

export const exchangeSettlementStub: K.CheckerEntry = {
  name: "bloom.exchange.settlement",
  version: "1.0.0",
  sha256: K.sha256Hex("STUB of bloom.exchange.settlement for bloom-boundary tests; not Bloom Exchange's code"),
  predicates: ["deal.within_mandates"],
  run(claim, context) {
    const cert = isObj(claim.inputs) && isObj(claim.inputs.certificate) ? claim.inputs.certificate : null;
    const keys = Array.isArray(context.exchangeKeys) ? (context.exchangeKeys as string[]) : [];
    let valid = false;
    let binds = false;
    let within = false;
    if (cert) {
      const { digest, signature, ...body } = cert;
      valid = typeof digest === "string" && hashOf(body) === digest && keys.some((k) => verifySignature(k, digest, signature, STUB_XCH_DOMAIN));
      binds = claim.subject?.kind === "settlement-certificate" && claim.subject?.sha256 === digest && claim.value === true;
      const c = isObj(cert.compliance) ? cert.compliance : {};
      within = c.initiator === "within_mandate" && c.counterparty === "within_mandate";
    }
    return { checks: [{ id: "certificate_valid", ok: valid }, { id: "binds_certificate", ok: binds }, { id: "within_mandates", ok: within }] };
  },
};

export const gateProvenStub: K.CheckerEntry = {
  name: "bloom.gate.attestation",
  version: "1.0.0",
  sha256: K.sha256Hex("STUB of a Bloom Gate attestation checker for bloom-boundary tests; not Bloom Gate's code"),
  predicates: ["tests.pass"],
  run(claim, context) {
    const att = isObj(claim.inputs) && isObj(claim.inputs.attestation) ? claim.inputs.attestation : null;
    const keys = Array.isArray(context.gateKeys) ? (context.gateKeys as string[]) : [];
    let valid = false;
    let proven = false;
    let binds = false;
    if (att) {
      const { digest, signature, ...body } = att;
      const signer = isObj(att.signer) ? att.signer.public_key : null;
      valid = typeof digest === "string" && hashOf(body) === digest && keys.includes(String(signer)) && verifySignature(signer, digest, signature, GATE_DOMAIN);
      proven = att.verdict === "PROVEN";
      binds = claim.subject?.kind === "gate-attestation" && claim.subject?.sha256 === digest && claim.value === true;
    }
    return { checks: [{ id: "attestation_valid", ok: valid }, { id: "verdict_proven", ok: proven }, { id: "binds_attestation", ok: binds }] };
  },
};

/** A synthetic settlement certificate, signed by a stub Exchange key. */
export function stubCertificate(xch: { pem: string }, over: Record<string, unknown> = {}) {
  const body = { certificateId: "XCH-STUB-0001", terms: { priceUsd: 0.05, netDays: 30, slaTier: "standard" }, compliance: { initiator: "within_mandate", counterparty: "within_mandate" }, ...over };
  const digest = hashOf(body);
  return { ...body, digest, signature: signerFromPem(xch.pem, STUB_XCH_DOMAIN).sign(digest) };
}

/** A claim the way an adapter makes one: the checker decides, the issuer only seals. */
export function issue(entry: K.CheckerEntry, candidate: Record<string, unknown>, context: Record<string, unknown>, signer: K.Signer, at = "2026-12-09T12:41:00.000Z"): K.Claim {
  return K.signClaim({ ...(candidate as object), ...K.judge(entry, candidate as Partial<K.ClaimBody>, context) } as K.ClaimFields, signer, { at });
}

export const settlementCandidate = (cert: { digest: string; certificateId: string }) => ({ subject: { kind: "settlement-certificate", sha256: cert.digest, label: cert.certificateId }, predicate: "deal.within_mandates", value: true, evidence: [{ sha256: cert.digest }], inputs: { certificate: cert } });
export const gateCandidate = (att: { digest: string }) => ({ subject: { kind: "gate-attestation", sha256: att.digest }, predicate: "tests.pass", value: true, evidence: [{ sha256: att.digest }], inputs: { attestation: att } });
export { newKeyPem };
