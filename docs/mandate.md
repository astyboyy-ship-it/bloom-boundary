# The mandate compiler

Owners should not write mandates as JSON. `bloom-boundary mandate` turns the owner's answers to three questions,
plus optional plain-English intent and the claims a deal must carry, into a sealed mandate: limits, tools,
counterparty rules, required claims, the auto-close band and a narrowing lease. It reads the mandate back in plain
English, and the owner signs it in a separate step.

The rule is the one every Bloom product follows: **a drafter only proposes; fixed code decides.**

## The three answers

```json
{
  "schema": "bloom-boundary-mandate-answers/1",
  "walk_away": { "amount_usd": 48000, "per": "year" },
  "must_keep": ["termination_for_convenience", { "term": "payment_net_days", "value": 45 }],
  "signers": [{ "name": "Dana Reyes", "public_key": "<Ed25519 public key, 43 base64url characters>" }],
  "signers_required": 1
}
```

- **Walk-away price** (`walk_away`): the most the agent may ever agree to, per `year`, `month` or `once`. It is the
  mandate's cap and the lease's spend cap.
- **Must-keep terms** (`must_keep`): term ids, `{ term, value }`, or the plain phrases below. A term the compiler
  does not know is refused (`UNKNOWN_TERM`), never passed through as free text.
- **Who signs** (`signers`, `signers_required`): the people who confirm any deal outside the auto-close band, by
  name and Ed25519 public key. Agents never sign.

| Term | Value | Phrases the rule drafter reads |
|---|---|---|
| `termination_for_convenience` | none | "termination for convenience" |
| `data_export_on_exit` | none | "data export", "a full data export when the contract ends" |
| `no_auto_renewal` | none | "no auto-renewal" |
| `payment_net_days` | whole days, 1 to 180 (the minimum) | "net 45", "payment net 45 days" |
| `price_increase_cap_pct` | percent, 0 to 100 | "price increases capped at 5%" |
| `uptime_sla_pct` | percent, 90 to 100 | "99.9% uptime", "an uptime of 99.9%" |
| `term_months_max` | whole months, 1 to 120 | "a term of at most 12 months" |

## The intent text and the drafters

`--intent-text` is read sentence by sentence by the **rule drafter** (`rules/1`): deterministic regular expressions,
no model, no network. Sentences it reads:

| Sentence | Sets |
|---|---|
| Renew Acme CRM with acme.example. | the subject and an allowed counterparty |
| Walk away above $48,000 a year. / Pay no more than $48k a year. | must agree with the walk-away answer |
| Open at $40,000. | the opening price (the floor; default $0) |
| Close on its own up to $44,000. / Close on its own between $41,000 and $44,000. / Never close on its own. | the auto-close band (default: nothing closes on its own) |
| Keep data export and net 45. | must-keep terms, added to the answers' |
| Use tools quote and job_status. | the tools the lease grants |
| Never deal with resellers.example. | a denied counterparty |
| Done by 2027-01-31. | the window's end (that whole day included; default 30 days) |
| Require a verified notice period of at most 60 days at reconciled or above. | a required claim |
| Dana Reyes signs. | must name an answered signer |

Required claims the drafter reads: a notice period of at most N days (`contract.notice_period`), the renewal or
expiration date (`contract.expiration_date`), the auto-renew clause (`contract.auto_renew`), passing tests
(`tests.pass`, from Bloom Gate), a settlement inside both mandates (`deal.within_mandates`, from Bloom Exchange) and
a matching boundary posture (`boundary.posture`). `--claims <file>` adds any bloom-claim/1 requirement directly.

A sentence the drafter cannot read refuses the whole compile (`UNREAD_INTENT`): part of what the owner wrote is
never silently dropped.

A model may draft too: a drafter is anything with `draft(text) -> { proposal, unread }` (`src/mandate/drafter.ts`).
None ships; `stubDrafter` stands in for one in the tests, and shows that what a model proposes is held to the same
compiler as the rules: it may fill gaps, never change an answer (`DRAFT_CONFLICT`), and every field it sets is
validated like any other input.

## What the compiler checks

Every check runs at compile time and again whenever a signed mandate is verified, so editing the file and re-signing
it does not get a contradiction through.

- The walk-away price is at or above the opening price (`CAP_BELOW_FLOOR`).
- The auto-close band sits inside the opening and walk-away prices (`BAND_OUTSIDE_LIMITS`) and runs upward
  (`BAND_INVERTED`).
- Every term is known, valued in range, and required with one value (`UNKNOWN_TERM`, `BAD_VALUE`, `TERM_CONFLICT`).
- A counterparty is named, in plain lower-case ASCII, and never both allowed and denied (`NO_COUNTERPARTY`,
  `LOOKALIKE_NAME`, `COUNTERPARTY_CONFLICT`).
- Each required claim is a valid bloom-claim requirement, checked with the kernel's `requirementProblems`
  (`BAD_REQUIREMENT`).
- At least one signer, each with a valid, distinct key, and no more required than named (`NO_SIGNER`,
  `BAD_SIGNER_KEY`, `THRESHOLD_TOO_HIGH`).
- The window ends after it starts (`WINDOW_INVALID`).
- The lease is exactly the one the limits imply (`LEASE_MISMATCH`). With `--parent <proof|lease> --trust <key>`, it
  must also narrow that parent, by the same rules as `lease issue`: the authority codes `SCOPE_ESCALATION`,
  `STALE_EPOCH`, `LEASE_EXPIRED` and `LEASE_NOT_YET_VALID` pass through unchanged.

## The playback, and signing

The playback is generated from the compiled mandate's own fields, never from the intent text, and names every limit:
the price range, the band, the counterparties, every term, every claim, the tools and scopes, the lease's cap and
window, and every signer. Its SHA-256 is sealed in the mandate (`playback_sha256`).

`mandate sign` is the owner's separate, explicit step: compile never signs. The signing key must be one of the named
signers (`NOT_A_SIGNER`), and the digest and the playback hash are recomputed first (`DIGEST_MISMATCH`,
`PLAYBACK_MISMATCH`). The signature covers `BLOOM-BOUNDARY-MANDATE-v1\n<digest>`. `mandate verify --trust <key>`
re-runs every check above, then the signature (`SIGNATURE_INVALID`).

```sh
node bin/boundary.mjs mandate compile --answers answers.json --intent-text intent.txt --out mandate.json
node bin/boundary.mjs mandate sign mandate.json --key owner.pem --out signed-mandate.json
node bin/boundary.mjs mandate verify signed-mandate.json --trust <owner public key>
```

## Codes

| Code | Meaning |
|---|---|
| `MALFORMED_ANSWERS` | the answers are not a bloom-boundary-mandate-answers/1 record with a walk-away price, must-keep terms and signers |
| `CAP_BELOW_FLOOR` | the walk-away price is below the opening price: no deal could ever satisfy both |
| `BAND_OUTSIDE_LIMITS` | the auto-close band reaches below the opening price or above the walk-away price |
| `BAND_INVERTED` | the auto-close band's lower end is above its upper end |
| `UNKNOWN_TERM` | a must-keep term is not in the compiler's vocabulary |
| `TERM_CONFLICT` | one term is required twice with two different values |
| `BAD_VALUE` | a value is missing, out of range or of the wrong kind |
| `NO_COUNTERPARTY` | no counterparty is named: a mandate never lets an agent deal with anyone at all |
| `COUNTERPARTY_CONFLICT` | one counterparty is both allowed and denied |
| `LOOKALIKE_NAME` | a counterparty name holds characters outside plain lower-case ASCII, the way look-alike vendors are spelled |
| `BAD_REQUIREMENT` | a required claim is not a valid bloom-claim requirement (requirementProblems) |
| `NO_SIGNER` | nobody is named to sign |
| `BAD_SIGNER_KEY` | a signer's key is not an Ed25519 public key, or one key is listed twice |
| `THRESHOLD_TOO_HIGH` | more signers are required than are named |
| `WINDOW_INVALID` | the mandate's window is not two UTC times with the end after the start |
| `DRAFT_CONFLICT` | the drafted intent contradicts an answer: a draft may fill gaps, never change what the owner answered |
| `UNREAD_INTENT` | part of the intent text could not be read: it is refused, never silently dropped |
| `LEASE_MISMATCH` | the mandate's lease does not follow from its own limits |
| `PLAYBACK_MISMATCH` | the playback the owner signed is not the playback of this mandate |
| `DIGEST_MISMATCH` | the mandate's content does not match its digest: edited after it was compiled or signed |
| `NOT_A_SIGNER` | the key that signed (or is about to sign) the mandate is not one of its named signers |
| `SIGNATURE_INVALID` | the owner's signature does not verify, or its signer is not pinned |

## What it does not do

- It does not understand English. The rule drafter reads the sentence shapes above and refuses the rest; a model
  drafter would read more, and would still be held to the same checks. Neither can make the mandate mean something
  the playback does not say, which is why the owner reads the playback, not their own text, before signing.
- It does not negotiate or close deals. Exchange enforces the mandate in the room; `clear` decides whether to pay.
- A must-keep term is a rule the agent is held to and the playback states; checking that a vendor's paper actually
  contains it is a claim (Bloom Ledger), required in 5 of the playback when the owner asks for one.
