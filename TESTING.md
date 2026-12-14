# Testing Bloom Boundary

Where it fits in Bloom: the engines make claims. A proof is PROVEN, a receipt is signed, an agent stayed inside its
authority. This kit attacks those claims with synthetic cases and shows side by side what an unguarded pipeline
would accept and what the real engine stops. It also checks a workspace's own agent setup (the posture check).

You need Node 22.18 or newer and git. There are no API keys and nothing to install in the kit, and nothing leaves
your machine (the only network step is cloning).

## 1. Get it

```sh
git clone https://github.com/astyboyy-ship-it/bloom-boundary
git clone https://github.com/astyboyy-ship-it/bloom-gate
cd bloom-boundary
```

## 2. The scenario runner (Bloom Gate cases)

```sh
node bin/boundary.mjs
```

What you should see:

- **S1 and S2:** each case with what an unguarded pipeline accepts ("without boundaries") and what Bloom Gate does
  ("with Bloom"). Every case is HELD or ALLOWED.
- **S3, S4 and S5:** marked `SKIPPED`, with a `not run:` line giving the reason. They need Bloom Exchange's
  renewal-brief engine, which is not public yet (see section 4).
- **The end:** a `Summary:` line, then the report folder. The exit code is `0`.

The report is written to `boundary-report/`:

- `report.md` and `report.json`.
- `artifacts/`:
  - `artifacts/S1/gate-verify.txt` is Bloom Gate's own receipt.
  - S2.d is the interesting case: a test runner rewritten outside the agent's hooks fools `gate prove`, but the
    stop check sees the sealed file changed and the session ends UNPROVEN.

To check one thing quickly, `node bin/boundary.mjs --only S1` runs one scenario. `--list` shows every case without
running any.

## 3. The posture check (no engine needed)

`check` reads a workspace's agent configuration (MCP servers, hooks, permissions) and reports risky tool
combinations. It only reads files: it never starts a server and never opens `.env` files. Try it on a throwaway
workspace that declares one unpinned web server:

```sh
node -e "require('fs').mkdirSync('../posture-try',{recursive:true});require('fs').writeFileSync('../posture-try/.mcp.json',JSON.stringify({mcpServers:{web:{command:'npx',args:['-y','some-fetch-server']}}}))"
node bin/boundary.mjs check --root ../posture-try
node bin/boundary.mjs check --root ../posture-try --strict
```

What you should see:

- **The tool table:** the agent-callable tools with their capabilities.
- **Toxic combinations:** `LETHAL_TRIFECTA` and `SECRETS_EGRESS` as PARTIAL.
- **Two high findings:** `UNDECLARED_CAPABILITIES` and `UNPINNED_SERVER`, each with its fix.
- **Exit codes:** the plain check passes its gate (exit `0`). `--strict` fails it (exit `1`).

`some-fetch-server` is a made-up name. Do not open an agent session in `posture-try`, which would try to start it.
To check a real workspace, use `--root <its folder>`. Signing a baseline (`keygen`, `packet`, `diff`, `verify`) is
in [docs/posture.md](docs/posture.md).

## 4. What you cannot test yet

- **S3-S5 and `--scenario` files** run on Bloom Exchange's renewal-brief engine (`packages/scout`). Bloom
  Exchange's public `main` does not carry it yet. With a public `bloom-exchange` checkout beside the kit, a plain
  run still skips them, and says the checkout has no `packages/scout`.
  - Asking for them (`--only S3`) or passing `--scenario` stops with exit `3`, and the message says why.
  - That is expected, not a bug in your setup.

## 5. Feedback that helps most

- Was any message, verdict or reason wrong or unclear? Quote the line.
- Did anything slip that you expected to be held, or the other way round?
- How long did the run take, and on what machine (OS, Node version, mains power or battery)?
- For the posture check on a real workspace: was a finding wrong, or a risky setup missed?

Open an issue with the terminal output. In a run's output and report, paths to your checkouts, temporary folders
and home folder are already replaced by `<kit>`, `<gate>`, `<tmp>` and `<home>`. An "environment not ready"
message names the folder it looked in: trim that path before you paste it.
