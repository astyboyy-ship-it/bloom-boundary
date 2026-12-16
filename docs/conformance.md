# Conformance (`npm run conformance`)

One command, offline, no dependencies: `node scripts/conformance.ts` (or `npm run conformance`). It prints one row
per case and exits 0 only when no row failed. `--json` prints the rows as JSON.

## What it runs

**kernel:** every shared bloom-claim/1 vector the vendored kernel ships (`vendor/bloom-claim/vectors/vectors.json`):
- that the contract checker is the exact code the vectors were made with;
- each claim vector, verified with the contract checker and the reviewer checker, must reach its expected status
  (ADMITTED, the exact HELD verdict, or REJECTED);
- each requirement vector, met or not met;
- that the vendored copy is byte-identical to `PINNED.json`. An edited kernel could pass its own vectors, so this
  row is what catches it.

**boundary:** Boundary's own vectors for its claim adapter, `bloom.boundary.posture`
([posture-claim.md](posture-claim.md)), in the same format (`vectors/boundary-vectors.json`):
- that the posture checker is the code the vectors were made with;
- fourteen claim vectors: two admitted, nine held (reader drift, checker drift, posture drift, an unsigned or edited
  version lock, an edited vouched-for claim, an unpinned proof signer) and three rejected (ADMITTED sealed over drift,
  a value edited after signing, a checker hash that is not the registered code);
- three requirement vectors.

A row passes only when the verifier reaches exactly what the vector expects, so a vector that used to be REJECTED
and starts to pass is a failure. A vectors file that cannot be read is a failed row, never a skip.

## Remaking Boundary's vectors

`node scripts/make-vectors.ts` writes `vectors/boundary-vectors.json`. It is deterministic, and it refuses to write
a file in which any vector does not already reach its expectation. The proofs in it record a fixed stand-in for the
Boundary build, so only a change to the code that judges (the posture checker's own files) makes the file stale: the
pin row then fails and says to remake it. Remake it, and read the diff before committing.

Everything in the vectors is synthetic: keys from published seeds (they protect nothing), hand-built proofs with an
empty inventory, and the kernel's own vector claims. Nothing in them is a real workspace, model run or contract.

## The scenarios (`--scenarios`, opt-in)

`--scenarios` also runs the adversarial kit's plain run (`node bin/boundary.mjs`, S1 to S5 on the real engines) and
adds one row per scenario. A scenario passes when none of its cases slipped, falsely blocked, mismatched or errored;
a known gap is listed in the row, as the kit lists it. A kit that could not run at all (no Bloom Gate, say) is a
FAIL row with its message: the scenarios were asked for.

**S3 to S5 are skipped, not stubbed.** They run on Bloom Exchange's renewal-brief engine (`packages/scout`), which
bloom-exchange's public `main` does not carry. Without it they are `SKIP` rows with the kit's reason, and the summary
counts them as skipped, not passed. There is no stand-in for the engine: a stub would test the stub, not Bloom's
engine, and its pass would mean nothing. With a checkout that has `packages/scout`, the same command runs them.

## What it does not show

That another implementation of the Bloom Clearing Protocol is correct: it shows that this verifier reaches the same
answers on these cases.
