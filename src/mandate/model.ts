import type { Requirement } from "../../vendor/bloom-claim/src/bloom-claim.js";
import type { LeaseRequest } from "../authority/lease.ts";

/**
 * The mandate compiler's contract: what the owner answers, what a drafter may propose, and what the compiler seals.
 *
 * The owner answers three questions (the walk-away price, the terms that must be kept, who signs). They may add
 * plain-English intent text and the claims a deal must carry. A drafter (rules, a stub, or one day a model) turns the
 * text into a proposal; the proposal is untrusted. Deterministic code merges it under the answers, refuses every
 * contradiction, and compiles the mandate: limits, tools, counterparty rules, required claims, the auto-close band and
 * a narrowing lease. The plain-English playback is generated from the compiled mandate, never from what was typed,
 * and the owner signs the mandate in a separate step.
 */
export const ANSWERS_SCHEMA = "bloom-boundary-mandate-answers/1";
export const MANDATE_SCHEMA = "bloom-boundary-mandate/1";
export const SIGNED_MANDATE_SCHEMA = "bloom-boundary-signed-mandate/1";
export const MANDATE_DOMAIN = "BLOOM-BOUNDARY-MANDATE-v1";

export type Per = "year" | "month" | "once";
export const PERS: readonly Per[] = ["year", "month", "once"];

/** One term the deal must keep. `value` is the number the term needs (days, percent, months), or null. */
export type Term = { term: TermId; value: number | null };

/** The vocabulary of terms the compiler knows. A term outside it is refused, never passed through as free text. */
export const TERMS = {
  termination_for_convenience: { value: null, say: () => "the right to terminate for convenience" },
  data_export_on_exit: { value: null, say: () => "a full data export when the contract ends" },
  no_auto_renewal: { value: null, say: () => "no automatic renewal" },
  payment_net_days: { value: { min: 1, max: 180, whole: true }, say: (v: number) => `payment terms of net ${v} days or longer` },
  price_increase_cap_pct: { value: { min: 0, max: 100, whole: false }, say: (v: number) => `price increases capped at ${v}% a year` },
  uptime_sla_pct: { value: { min: 90, max: 100, whole: false }, say: (v: number) => `an uptime commitment of at least ${v}%` },
  term_months_max: { value: { min: 1, max: 120, whole: true }, say: (v: number) => `a contract term of at most ${v} months` },
} as const;
export type TermId = keyof typeof TERMS;
export const isTermId = (s: unknown): s is TermId => typeof s === "string" && Object.hasOwn(TERMS, s);

export type Signer = { name: string; public_key: string };

/** The three answers. `must_keep` takes term ids, `{ term, value }`, or the plain phrases the rule drafter reads. */
export type Answers = {
  schema: typeof ANSWERS_SCHEMA;
  walk_away: { amount_usd: number; per: Per };
  must_keep: (string | { term: string; value?: number | null })[];
  signers: Signer[];
  /** How many of the signers must confirm a deal outside the auto-close band. Default 1. */
  signers_required?: number;
};

/** What a drafter may propose from the intent text. Every field is optional and untrusted. */
export type Proposal = {
  subject?: string;
  cap_usd?: number;
  per?: Per;
  floor_usd?: number;
  /** null: the text says nothing closes on its own. */
  auto_close?: { min_usd: number | null; max_usd: number } | null;
  must_keep?: Term[];
  counterparty_allow?: string[];
  counterparty_deny?: string[];
  tools?: string[];
  scopes?: string[];
  not_after?: string;
  required_claims?: Requirement[];
  /** Names the text says sign; each must be one of the answered signers. */
  signer_names?: string[];
};
/** A drafter's whole answer: what it proposes, and every part of the text it could not read. */
export type Draft = { drafter: string; proposal: Proposal; unread: string[] };

/** The compiled mandate, before the owner signs it. */
export type Mandate = {
  schema: typeof MANDATE_SCHEMA;
  subject: string | null;
  price: { currency: "USD"; per: Per; floor_usd: number; cap_usd: number };
  auto_close: { min_usd: number; max_usd: number } | null;
  must_keep: Term[];
  counterparty: { allow: string[]; deny: string[] };
  tools: string[];
  allowed_scopes: string[];
  required_claims: Requirement[];
  signers: Signer[];
  signers_required: number;
  window: { not_before: string; not_after: string };
  lease: LeaseRequest;
  /** The lock or lease the lease narrows, when one was given at compile time. */
  parent: { schema: string; digest: string } | null;
  provenance: { drafter: string | null; from_draft: string[]; answers_sha256: string; intent_text_sha256: string | null };
  compiler: { name: string; version: string; sha256: string };
  playback_sha256: string;
  digest: string;
};

export type SignedMandate = {
  schema: typeof SIGNED_MANDATE_SCHEMA;
  mandate: Mandate;
  owner: Signer;
  signed_at: string;
  algs?: string[];
  cosigner_keys?: string[];
  digest: string;
  signature: string;
  cosignatures?: string[];
};

/**
 * Every code the mandate compiler and verifier emit. docs/mandate.md lists exactly these, and test/mandate.test.ts
 * checks both directions. Lease codes from the authority layer (SCOPE_ESCALATION, STALE_EPOCH, LEASE_EXPIRED,
 * LEASE_NOT_YET_VALID) pass through unchanged when a parent is given.
 */
export const MANDATE_CODES = {
  MALFORMED_ANSWERS: "the answers are not a bloom-boundary-mandate-answers/1 record with a walk-away price, must-keep terms and signers",
  CAP_BELOW_FLOOR: "the walk-away price is below the opening price: no deal could ever satisfy both",
  BAND_OUTSIDE_LIMITS: "the auto-close band reaches below the opening price or above the walk-away price",
  BAND_INVERTED: "the auto-close band's lower end is above its upper end",
  UNKNOWN_TERM: "a must-keep term is not in the compiler's vocabulary",
  TERM_CONFLICT: "one term is required twice with two different values",
  BAD_VALUE: "a value is missing, out of range or of the wrong kind",
  NO_COUNTERPARTY: "no counterparty is named: a mandate never lets an agent deal with anyone at all",
  COUNTERPARTY_CONFLICT: "one counterparty is both allowed and denied",
  LOOKALIKE_NAME: "a counterparty name holds characters outside plain lower-case ASCII, the way look-alike vendors are spelled",
  BAD_REQUIREMENT: "a required claim is not a valid bloom-claim requirement (requirementProblems)",
  NO_SIGNER: "nobody is named to sign",
  BAD_SIGNER_KEY: "a signer's key is not an Ed25519 public key, or one key is listed twice",
  THRESHOLD_TOO_HIGH: "more signers are required than are named",
  WINDOW_INVALID: "the mandate's window is not two UTC times with the end after the start",
  DRAFT_CONFLICT: "the drafted intent contradicts an answer: a draft may fill gaps, never change what the owner answered",
  UNREAD_INTENT: "part of the intent text could not be read: it is refused, never silently dropped",
  LEASE_MISMATCH: "the mandate's lease does not follow from its own limits",
  PLAYBACK_MISMATCH: "the playback the owner signed is not the playback of this mandate",
  DIGEST_MISMATCH: "the mandate's content does not match its digest: edited after it was compiled or signed",
  NOT_A_SIGNER: "the key that signed (or is about to sign) the mandate is not one of its named signers",
  SIGNATURE_INVALID: "the owner's signature does not verify, or its signer is not pinned",
} as const;
export type MandateCode = keyof typeof MANDATE_CODES;
export type MandateProblem = { code: string; subject: string; detail: string };
