# Posture: the agent tool boundary of a workspace

`bloom-boundary check | diff | packet | verify | keygen` read a workspace's agent, MCP, hook and permission
configuration. They show what each tool can do and what the client requires before a call runs, then gate on it.
They can compare the result with a signed baseline, and they write a signed packet that a buyer can verify offline.
They need no engine checkout. Nothing is fetched and no MCP server is started.

```sh
node bin/boundary.mjs check                                 # map and gate (exit 1 when blocked)
node bin/boundary.mjs check --strict                        # block at high, for a pre-release gate
node bin/boundary.mjs keygen --out ~/keys/boundary.pem      # once; prints the public key
node bin/boundary.mjs packet --key ~/keys/boundary.pem      # ./bloom-security-packet/
node bin/boundary.mjs diff --baseline old/boundary-proof.json --trust <public key>
node bin/boundary.mjs verify bloom-security-packet/boundary-proof.json --trust <public key>
```

| Exit | Meaning |
|---|---|
| 0 | The gate passed, or the proof verified. |
| 1 | The gate blocked, or the proof did not verify. A packet is still written when the gate blocks. |
| 2 | A usage, policy or baseline error. A baseline whose digest or signature does not hold is refused here. |
| 4 | The leak firewall found a secret or a machine path in an output. Nothing was written. |

## What is read

The workspace (`--root`, default the current folder) is searched for these files:
- `.mcp.json`, `.claude/settings.json` and `.claude/settings.local.json` (Claude Code);
- `.cursor/mcp.json` and `.cursor/hooks.json`;
- `.vscode/mcp.json` and a root `mcp.json`;
- `bloom.policy.json`;
- environment templates such as `.env.example`.

`--config <file>` adds any other MCP, settings or hooks file. `--include-user` adds the user-level files:
- `~/.claude/settings.json`;
- from `~/.claude.json`, its `mcpServers` and this workspace's entry under `projects` (nothing else);
- the Claude Desktop, Cursor and Windsurf user configs;
- Claude Code's managed settings file.

User-level files are opt-in because a packet for someone else should not describe the developer's own setup.

`.env`, `.env.*` (other than templates), `*.env` and `.envrc` are never opened. Their presence is reported by name,
and `--config .env` is refused. Values in the files that are read are classified in memory as a reference
(`${NAME}`), a placeholder or a literal credential. No value, and no hash of a secret value, is printed or
written. The process environment is never read; the source test holds the code to two named variables
(`APPDATA` for the Claude Desktop path on Windows, and `BLOOM_BOUNDARY_HOME`, which tests use to stand in a home
folder).

## The model

**Capabilities**:
- `read`;
- `write`;
- `egress` (data leaves the machine);
- `exec` (a shell or code runner, which reaches every other class);
- `secrets` (the agent can read secret material);
- `spend`;
- `untrusted_input` (content an attacker can write reaches the model).

A server's capabilities come, in order, from the policy's `servers` declaration, a table of well-known servers
(`src/posture/capabilities.ts`) or its transport. A remote server is `egress` and `untrusted_input` by
definition. A server that matches none of these is assumed able to do everything, and is reported until it is
declared. Listing a server's tools would mean running it, so the matrix is per server, never per tool.

**Gating** is what the client requires before a call: `none`, `approval` (a person approves each call), `sandboxed`
or `denied`. Claude Code's rules follow its documentation as read on 2026-12-07:
- deny is checked first, then ask, then allow;
- reads inside the workspace need no approval;
- Bash, edits, WebFetch, WebSearch and MCP tools ask;
- `bypassPermissions` and `auto` set in project files do not take effect;
- `dontAsk` refuses what is not pre-approved;
- the sandbox covers Bash, and native Windows runs commands unsandboxed.

An allow rule for a network command with any arguments (`Bash(curl:*)`) is its own ungated path: it reads local
files, sends them and brings untrusted content back. An allow rule for an interpreter or a shell makes Bash
ungated. Other clients are assumed to ask before each MCP call unless `autoApprove`/`alwaysAllow` says otherwise.

**Toxic combinations** are evaluated across one client's whole session, because they arise from composition:
- `LETHAL_TRIFECTA`: private data or secrets, untrusted input, and egress;
- `SECRETS_EGRESS`: secrets and egress.

A combination's status comes from the weakest path in each leg:
- UNENFORCED: every leg has a path that runs without asking. Severity critical.
- PARTIAL: breaking the chain relies on a person approving a call. Severity medium.
- ENFORCED: one leg is closed by a sandbox or a deny rule. Reported, not a finding.

**Controls** (configured, not observed):
- `egress_gated` and `exec_gated`, per client;
- `secret_files_unreadable`, `bypass_mode_disabled`, `project_mcp_approval`, `sandbox` and `bloom_gate_hooks`, for
  Claude Code;
- `servers_pinned` and `endpoints_trusted`, for the workspace.

Each is `ENFORCED`, `PARTIAL` or `UNENFORCED`, with its evidence.

## The gate

A finding blocks when it is not approved and its severity is at or above the threshold:
- **Threshold:** `critical` by default, the policy's `block_at`, or at most `high` with `--strict`.
- **Drift:** with a baseline, drift findings block from `high` whatever the threshold is.
- **Approval:** the policy's `approvals` must name the finding's code, its subject and its digest.

The digest covers the evidence the finding was raised on. A changed command, argument, endpoint, gating or
combination path changes the digest, so the old approval stops applying and the change must be approved again.
An approval may also carry `expires`. `check` prints the exact approval stanza for every blocking finding.

| Code | Severity | Meaning |
|---|---|---|
| `INLINE_SECRET` | critical | A config value (env, header, argument, URL, hook or helper command, settings `env`) holds a literal credential. |
| `SECRET_IN_TEMPLATE` | critical | An environment template holds what looks like a real credential. |
| `ENV_FILE_TRACKED` | critical | A `.env` file is tracked by git. |
| `ENV_FILE_PRESENT` | info | A `.env` file exists; it was not opened. |
| `CONFIG_UNPARSEABLE` | high | A config file could not be read or parsed, or is a link to outside the workspace, so it was not assessed. |
| `INSECURE_TRANSPORT` | critical | A remote server over plain `http` to a non-loopback host. |
| `UNTRUSTED_ENDPOINT` | high | A remote server's host is not in `trusted_hosts`. |
| `UNPINNED_SERVER` | high, medium | A server fetched without an exact version or digest (medium: a mutable image tag). |
| `UNDECLARED_CAPABILITIES` | high | A server neither declared nor known: assumed to do everything. |
| `SHELL_WRAPPED_SERVER` | medium | A server started through a shell string. |
| `BROAD_ENV_PASSTHROUGH` | high | `envFile` or `--env-file` hands a server a whole environment file. |
| `STATIC_CREDENTIAL_REF` | medium | A server is handed a credential from the environment. |
| `AUTO_APPROVED_TOOLS` | high | `autoApprove`/`alwaysAllow` lets tools run without asking. |
| `AUTO_APPROVE_PROJECT_MCP` | high | `enableAllProjectMcpServers` approves every `.mcp.json` server, including one a pull request adds. |
| `BYPASS_PERMISSIONS` | critical, medium | `bypassPermissions` in user or managed settings (medium: in project settings, where it is ignored). |
| `BROAD_ALLOW_RULE` | high | An allow rule pre-approves a whole tool, arbitrary code or a network command with any arguments. |
| `SECRET_FILES_READABLE` | medium, low | No deny rule covers the agent's reads of `.env` files (low: some are covered). |
| `REPO_HOOK_COMMAND` | high, low | A committed hook runs a command on every collaborator's machine (low: a personal one). |
| `HTTP_HOOK` | high, medium | A hook posts event payloads to a URL. |
| `HELPER_COMMAND` | medium, low | A settings key (`apiKeyHelper`, `statusLine`, ...) makes the client run a command. |
| `UNGATED_HIGH_IMPACT` | critical, high | A tool that runs code or spends money (high: changes external state) with nothing asking first. |
| `LETHAL_TRIFECTA` | critical, medium | Private data, untrusted input and egress reachable in one session. |
| `SECRETS_EGRESS` | critical, medium | Secrets and egress reachable in one session. |
| `POLICY_FORBIDDEN_CAPABILITY` | critical | A tool has a capability the policy's `deny_capabilities` forbids. |
| `POLICY_REQUIRED_CONTROL` | critical | A control the policy's `require_controls` names is not ENFORCED. |
| `NO_AGENT_CONFIG` | info | Nothing to gate. |
| `DRIFT_ADDED` | high | A tool, hook or helper that the baseline did not have. |
| `DRIFT_WIDENED` | high | A tool can do more than in the baseline. |
| `DRIFT_GATING_WEAKENED` | high | A tool needs less approval than in the baseline. |
| `DRIFT_ENDPOINT_CHANGED` | high | A remote server's host changed. |
| `DRIFT_PACKAGE_CHANGED` | high | A server keeps its name but runs another program or package. |
| `DRIFT_CONTROL_WEAKENED` | high | A control's status dropped. |
| `DRIFT_CHANGED` | medium | A definition changed in another way (arguments, environment, matcher). |
| `DRIFT_REMOVED` | info | Something in the baseline is gone. |
| `INTENT_SCOPE_VIOLATION` | critical | A counterparty tool asks for a scope its own card does not allow (`--intent`). |
| `INTENT_MISMATCH` | critical | The counterparty's key, endpoint, agent, source or constraints differ from the locked intent. |
| `INTENT_TOOL_CHANGED` | critical | A pinned counterparty tool's definition changed (description, schema or annotations). |

### The intent lock (`--intent`)

`--intent <qualified-intent.json>` locks the boundary to one counterparty agent, as `scout-match discover` (Bloom
Scout) qualified it: a `bloom-agent-intent/1` record with its intent hash, Ed25519 key, endpoint,
constraints and the MCP tools it pins, each by the SHA-256 of its definition. The kit recomputes the intent hash
(the same canonical JSON as every Bloom digest) and refuses an intent that was edited, malformed or has no key
(exit 2). The lock goes into the posture and the signed proof as `intent`; a proof made without `--intent` has no
such field and is byte-for-byte what it was.

```sh
bloom-boundary packet --intent qualified-intent.json --key ci.pem --out lock          # sign the lock
bloom-boundary diff --baseline lock/boundary-proof.json --trust "$PUB" --intent now.json  # before each run
```

Against a locked baseline, `--intent` is required, and the counterparty's current intent is compared with the
locked one. A tool that was not pinned is `DRIFT_ADDED`, a pinned tool asking for more scopes is `DRIFT_WIDENED`
(both block at the drift threshold), a pinned tool whose definition changed otherwise is `INTENT_TOOL_CHANGED`, and
another key, endpoint, source or constraint is `INTENT_MISMATCH`. The source is part of the intent hash: re-read the
counterparty from where it qualified. Tool changes are recorded in `drift.changes` with the
subject `intent:<agent>/tool:<name>`. What this is not: the lock is checked when `check`, `diff` or `packet` runs,
not on every call; a runtime that calls the counterparty between two checks is not seen by it.

`--epoch <n>` gives a lock an authority epoch (absent means 0). A re-check keeps its baseline's epoch; an `--epoch`
that differs is refused. Leases are handed down from a lock and revoked by locking the same intent again at a higher
epoch; see [authority.md](authority.md) for leases, witnesses and the clearing decision.

## The policy (`bloom.policy.json`)

Schema `bloom-boundary-policy/1`; see [examples/bloom-policy.example.json](../examples/bloom-policy.example.json).
Unknown fields are errors, every problem is listed with its JSON path, and the run exits 2 without using it.

| Field | Use |
|---|---|
| `block_at` | The gate's threshold (`info` to `critical`). |
| `trusted_hosts` | Remote hosts reviewed and trusted; `*.example.com` matches subdomains. |
| `servers` | `{ "<name>": { "capabilities": [...], "reason": "..." } }`: declared capabilities. |
| `deny_capabilities` | Capabilities no agent-callable tool may have. |
| `require_controls` | Controls that must be ENFORCED. |
| `approvals` | `{ code, subject, digest, reason, expires? }`, one per accepted finding. |

## The packet and the proof

`packet` writes `VENDOR_SECURITY_PACKET.md` and `boundary-proof.json` into a new or empty folder, or one it wrote
before. The packet has six sections:
1. the executive posture and the gate verdict;
2. the capability and blast-radius matrix;
3. toxic combinations, controls and findings;
4. the baseline drift summary;
5. the fail-closed and redaction guarantees;
6. offline verification.

The proof (`bloom-boundary-proof/1`) is the redacted posture plus three more parts:
- `artifacts`: the packet's SHA-256;
- `signer`: the raw Ed25519 public key, in base64url;
- `digest` and `signature`.

The digest is SHA-256 of the canonical JSON (sorted keys, no whitespace) of everything but `digest` and
`signature`. The signature is Ed25519 over `BLOOM-BOUNDARY-PROOF-v1`, a newline and the digest. This is the form
bloom-exchange certificates and Bloom Harness receipts use, each under its own domain, so a signature made for one
can never pass as another. A test checks the canonical bytes against bloom-exchange core when it is checked out
alongside.

`verify` needs only the proof, the files beside it and `--trust`. It checks the following:
- the content matches the digest;
- the signature holds;
- the signer is pinned;
- each bound file is unchanged;
- the inventory and drift digests hold;
- the recorded gate result follows from the recorded findings.

A signed PASS whose findings say BLOCKED does not verify. Without `--trust` it exits 1: a valid signature from a
key you did not pin proves only that someone with that key signed it.

`diff` and `--baseline` take an earlier proof and refuse it if its digest or signature does not hold. With
`--trust`, they also refuse it if its signer is not pinned.

## Guarantees and limits

- **No egress:** network traps are armed for the whole run, and the proof records the count of attempts.
  `git` runs locally for the commit, a dirty flag and tracked `.env` files.
- **No MCP server, hook or helper is started.** `git` runs with `core.fsmonitor` forced off, but `git status` can
  still run a filter command that the repository's own `.git/config` names. A workspace config file that links
  outside the workspace is not followed.
- **Redaction:** machine paths become `<HOME>` and `<REPO_ROOT>`, after Windows short names are expanded.
  Remote servers appear by host, commands by program name, and definitions by digest.
- **Leak firewall:** every output is scanned before it is printed or written. The scan covers credential shapes,
  the literal secrets this run saw, and machine paths in Windows, MSYS, macOS and Linux forms. One hit aborts the
  run, and nothing is written.
- **Configured, not observed:** this reads files. It does not see settings passed on the command line, MDM or
  registry policy, or what a session did. Bloom Gate's receipts are the runtime evidence.
- **Client semantics:** they come from Claude Code's documentation as read on 2026-12-07, not from a live session.
  The known-server table is a snapshot.
- **Hooks fail open:** a hook that crashes or times out does not block the call. A hook is therefore never
  counted as gating a tool.

## With Bloom Gate

The two divide the work:
- **Boundary:** before and around sessions. It judges what the agent's toolset can do.
- **Gate:** inside sessions, through Claude Code hooks. It judges whether a change was proven.

Neither re-checks the other:
- Boundary does not judge tests or proofs.
- Gate does not judge MCP servers, egress or credentials.
- Boundary recognizes Gate's own hook command and reports it as the `bloom_gate_hooks` control. It is PARTIAL,
  because Gate gates edits, Bash and stops; reads, WebFetch and MCP tools are outside its matcher, and a crashed
  hook does not block. It is never reported as a repository hook.

Run `bloom-boundary diff --baseline` in CI on every change, as well as Gate in the session. It catches what a
gated session can still change: Gate's built-in forbidden paths are `.claude/` and `.git/`, so an agent inside a
locked session can add a server to `.mcp.json`.
