# The posture claim (`boundary.posture`)

Boundary's checker for the shared claim format, bloom-claim/1 (the kernel is vendored, unchanged, in
`vendor/bloom-claim`). It says: this workspace's agent tool posture still matches the signed lock, and the readers
(models) and checkers (code) behind the deal's claims are the versions the owner locked. A changed model or a changed
checker is drift, held like any other drift, not a quiet pass.

Library only for now (`src/posture/claim.ts`); there is no command yet.

## The version lock

`makeVersionLock(lock, { readers, checkers }, pem, issuedAt)` signs a `bloom-boundary-version-lock/1` record under
`BLOOM-BOUNDARY-VERSION-LOCK-v1`. It names the boundary lock it belongs to (its digest and signer) and pins:
- **readers:** `{ id, family }` of each model or rule set allowed to propose a claim's value;
- **checkers:** `{ name, version, sha256 }` of each checker allowed to judge, including the Boundary build that
  signs proofs (`checkerOf()`, recorded in every proof).

Accepting a new model is signing a new version lock. Editing one without re-signing breaks its digest.

## The checker

`postureChecker` is a kernel registry entry: `bloom.boundary.posture` 1.0.0, predicate `boundary.posture`, value
`true`, subject `{ kind: "boundary-proof", sha256: <proof digest> }`. Its sha256 is a hash over the files that judge
(`posture/claim.ts`, `posture/verify.ts`, `posture/proof.ts`, `posture/model.ts`, `agility.ts`), so a claim judged
by other code is REJECTED by the kernel. Context: `{ postureTrust: [operator public keys] }`.

Inputs: `proof` (the current boundary proof), `lock`, `version_lock`, and optionally `claims` (the deal's other
claims, whose `checker` and `readers` are compared) and `in_use` (readers and checkers declared without a claim).

The checks, in order; the first that fails names the hold:

| Check | Fails when |
|---|---|
| `lock_verifies` | the lock does not verify, is not signed by a pinned operator key, or its gate did not PASS |
| `proof_verifies` | the same, for the current proof |
| `binds_proof` | the claim is not about this proof, or its value is not `true` |
| `claims_sealed` | a vouched-for claim's hash or signature does not hold |
| `versions_signed` | the version lock is altered, unsigned by a pinned key, or belongs to another lock |
| `posture_drift` | the proof's inventory, controls or intent differ from the lock's |
| `checker_drift` | a checker in use (a claim's, a declared one, or the proof's own Boundary build) is not pinned, or the proof records none |
| `reader_drift` | a reader in use is not pinned (by id and family) |

The packet beside a proof (`VENDOR_SECURITY_PACKET.md`) is not part of a claim; everything the gate result rests on
is inside the proof's signed digest and is checked.

## What it cannot see

Which model really ran. A reader's id is what the claim that names it says: it is only as honest as that claim's
issuer. A checker's hash is stronger, because the kernel re-runs registered checkers and rejects other code.

Built and tested against `packet` proofs made in the tests and the kernel's own synthetic vectors; not yet run
against Ledger, Exchange or Gate claims from the live products.
