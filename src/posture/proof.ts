import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import type { Cosigner } from "../agility.ts";

/**
 * Canonical JSON, digests and Ed25519 signatures, in the form the other Bloom artifacts already use: bloom-exchange
 * core's canonical JSON (sorted keys, no whitespace), and a signature over `domain + "\n" + sha256 hex` in base64url
 * with the signer's raw public key in base64url (the JWK `x`). bloom-exchange certificates and Bloom Harness
 * receipts sign the same way under their own domains; this domain is Boundary's own, so a proof can never pass as
 * one of theirs, nor theirs as a proof.
 */
export const PROOF_DOMAIN = "BLOOM-BOUNDARY-PROOF-v1";

export function canonicalize(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("canonical JSON: non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? "null" : canonicalize(v))).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
  }
  throw new Error(`canonical JSON: ${typeof value} is not JSON`);
}

export const sha256Hex = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");
export const hashOf = (value: unknown): string => sha256Hex(canonicalize(value));
/** A short, non-reversible label for correlating a redacted value across runs. Never used on a secret. */
export const shortDigest = (s: string): string => `sha256:${sha256Hex(s).slice(0, 12)}`;

export const HEX64 = /^[0-9a-f]{64}$/;
const PUBLIC_KEY = /^[A-Za-z0-9_-]{43}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const canonicalB64 = (s: string, bytes: number, shape: RegExp): boolean => shape.test(s) && Buffer.from(s, "base64url").length === bytes && Buffer.from(s, "base64url").toString("base64url") === s;
export const isPublicKey = (s: unknown): s is string => typeof s === "string" && canonicalB64(s, 32, PUBLIC_KEY);
export const isSignature = (s: unknown): s is string => typeof s === "string" && canonicalB64(s, 64, SIGNATURE);

/** Every signature covers `domain + "\n" + digest`; each artifact type has its own domain (default: the proof's). */
export const signingMessage = (digest: string, domain: string = PROOF_DOMAIN): string => `${domain}\n${digest}`;

/** An Ed25519 signer bound to one domain, with an optional post-quantum cosigner (../agility.ts) beside it. */
export type KeySigner = { publicKey: string; sign(digest: string): string; readonly cosigner?: Cosigner };

/** The same Ed25519 signer, plus a cosigner whose signature every object it seals will also carry. */
export const withCosigner = (signer: KeySigner, cosigner: Cosigner): KeySigner => ({ publicKey: signer.publicKey, sign: (d) => signer.sign(d), cosigner });

const publicOf = (key: KeyObject): string => (createPublicKey(key).export({ format: "jwk" }) as { x: string }).x;

/** An Ed25519 signer from a PKCS#8 PEM file, as `bloom-boundary keygen` writes it. */
export function signerFromPem(pem: string, domain: string = PROOF_DOMAIN): KeySigner {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error("the key file is not a PEM private key");
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`the key file holds a ${key.asymmetricKeyType} key; an Ed25519 key is needed (bloom-boundary keygen makes one)`);
  return { publicKey: publicOf(key), sign: (digest) => sign(null, Buffer.from(signingMessage(digest, domain), "utf8"), key).toString("base64url") };
}

export function newKeyPem(): { pem: string; publicKey: string } {
  const { privateKey } = generateKeyPairSync("ed25519");
  return { pem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(), publicKey: publicOf(privateKey) };
}

export function verifySignature(publicKey: unknown, digest: string, signature: unknown, domain: string = PROOF_DOMAIN): boolean {
  if (!isPublicKey(publicKey) || !isSignature(signature)) return false;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey }, format: "jwk" });
    return verify(null, Buffer.from(signingMessage(digest, domain), "utf8"), key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

/** The digest a proof signs: everything but `digest`, `signature` and any `cosignatures`. */
export const proofDigest = (doc: Record<string, unknown>): string => {
  const { digest: _d, signature: _s, cosignatures: _c, ...body } = doc;
  return hashOf(body);
};
