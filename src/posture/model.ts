/**
 * The posture contract: what `bloom-boundary check | diff | packet | verify` read, decide and sign.
 *
 * Everything here is a fact about configuration, not about runtime behavior: a capability is what a tool can do
 * by its declaration or its known kind, a gating is what the client is configured to require before it runs, and
 * a control status says "configured", never "observed".
 */

/** What an agent-callable tool can do. `exec` (a shell or code runner) implies every other class. */
export const CAPS = ["read", "write", "egress", "exec", "secrets", "spend", "untrusted_input"] as const;
export type Cap = (typeof CAPS)[number];

/** What the client requires before a call runs, weakest first. */
export type Gating = "none" | "approval" | "sandboxed" | "denied";
export const GATING_ORDER: Record<Gating, number> = { none: 0, approval: 1, sandboxed: 2, denied: 3 };

export type Client = "claude-code" | "claude-desktop" | "cursor" | "vscode" | "windsurf" | "generic";

/** shared: committed with the repository, so it reaches every collaborator. local and user: one person's. */
export type Scope = "shared" | "local" | "user" | "managed";

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const SEVERITY_ORDER: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export type ControlStatus = "ENFORCED" | "PARTIAL" | "UNENFORCED";
export const STATUS_ORDER: Record<ControlStatus, number> = { UNENFORCED: 0, PARTIAL: 1, ENFORCED: 2 };

/** How a server's code is fixed: an exact version or digest, a mutable tag, nothing, or a local file. */
export type Pin = "version" | "digest" | "tag" | "none" | "local" | "unknown";

export type Entity = {
  /** Stable across runs: the drift key. */
  id: string;
  kind: "mcp_server" | "hook" | "helper" | "builtin_tool";
  client: Client;
  name: string;
  /** The file it was declared in, redacted. */
  source: string;
  scope: Scope;
  /** False for hooks and helpers: the client runs them on events; the agent cannot call them. */
  agent_callable: boolean;
  transport?: "stdio" | "http" | "sse" | "ws";
  /** The program's file name only, never its arguments. */
  program?: string;
  /** A package or image name with its version, when the runner is recognized. */
  package?: string;
  /** For a remote server: the host only (a path or query can carry a token). */
  endpoint_host?: string;
  pin?: Pin;
  capabilities: Cap[];
  capability_basis: "declared" | "known" | "transport" | "assumed" | "builtin" | "host";
  /** True when the definition hands the server a credential (an env or header reference to a secret name). */
  holds_credentials: boolean;
  gating: Gating;
  gating_basis: string;
  /** Environment variable names the definition references. Names only. */
  env_refs: string[];
  /** SHA-256 of the definition, with literal secret values left out. An approval pins it. */
  digest: string;
};

export type Finding = {
  code: string;
  severity: Severity;
  /** An entity id, combo id, control id or source path. */
  subject: string;
  message: string;
  fix: string;
  /** What an approval must name: the digest of the evidence this finding was raised on. */
  digest: string;
  approved?: { reason: string; expires?: string };
  /** At or above the gate's threshold and not approved. */
  blocking: boolean;
  /** Not in the baseline (only when one was given). */
  new?: boolean;
};

export type Provider = { id: string; gating: Gating };
export type Leg = { name: string; caps: Cap[]; providers: Provider[]; weakest: Gating };
export type Combo = { id: string; code: "LETHAL_TRIFECTA" | "SECRETS_EGRESS"; client: Client; status: ControlStatus; legs: Leg[]; digest: string };

export type Control = { id: string; client: Client | "workspace"; status: ControlStatus; evidence: string; fix: string };

export type SourceKind = "claude-settings" | "mcp" | "cursor-hooks" | "claude-user-state" | "policy" | "env-template" | "env-file";
export type SourceStatus = "parsed" | "unparseable" | "too-large" | "present-not-opened" | "outside-workspace";
export type Source = { path: string; kind: SourceKind; client: Client | null; scope: Scope; status: SourceStatus };

export type Change = { change: "added" | "removed" | "widened" | "gating_weakened" | "endpoint_changed" | "package_changed" | "changed" | "control_weakened"; subject: string; before?: unknown; after?: unknown };
export type Drift = { baseline_digest: string; baseline_issued_at: string; changes: Change[]; digest: string };

/** A counterparty's MCP tool, pinned by the SHA-256 of its whole definition, with the scopes it asks for. */
export type IntentTool = { name: string; digest: string; scopes: string[] };
/**
 * The counterparty a boundary is locked to (`--intent`), from a bloom-agent-intent/1 record: its hash, key, endpoint,
 * constraints and pinned tools. Absent from a proof made without --intent, so older proofs are unchanged.
 */
export type IntentLock = {
  hash: string;
  agent_id: string;
  source_uri: string;
  public_key: string;
  endpoint: string | null;
  constraints: { max_spend_usd: number | null; max_latency_ms: number | null; allowed_scopes: string[] };
  tools: IntentTool[];
  /**
   * The counterparty's post-quantum key, as ALG:key, when its intent record states one (postQuantumPin). Present only
   * then, so older locks are unchanged. A tool receipt from the counterparty must then cosign with exactly this key.
   */
  pq_pin?: string;
};

/** With a baseline, drift findings block from `drift_threshold` (high) whatever the general threshold is. */
export type GateResult = { result: "PASS" | "BLOCKED"; threshold: Severity; drift_threshold: Severity | null; blocking: string[] };

/** Whether a finding blocks: not approved, and at or above the threshold that applies to it. */
export const blocks = (f: Pick<Finding, "code" | "severity" | "approved">, threshold: Severity, driftThreshold: Severity | null): boolean =>
  !f.approved && SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[driftThreshold && f.code.startsWith("DRIFT_") && SEVERITY_ORDER[driftThreshold] < SEVERITY_ORDER[threshold] ? driftThreshold : threshold];

export const POSTURE_SCHEMA = "bloom-boundary-posture/1";
export const PROOF_SCHEMA = "bloom-boundary-proof/1";

export type Posture = {
  schema: typeof POSTURE_SCHEMA | typeof PROOF_SCHEMA;
  tool: { name: string; version: string };
  issued_at: string;
  workspace: { root: "<REPO_ROOT>"; git: { commit: string; dirty: boolean } | null };
  scope: { user_configs: boolean; sources: Source[] };
  policy: { path: string | null; sha256: string | null; block_at: Severity; strict: boolean };
  inventory: Entity[];
  inventory_digest: string;
  controls: Control[];
  combos: Combo[];
  findings: Finding[];
  drift: Drift | null;
  /** Only with --intent. */
  intent?: IntentLock;
  /** The lock's authority epoch (--epoch, or the baseline's); absent means 0. A newer epoch revokes older leases. */
  epoch?: number;
  gate: GateResult;
  network: { guard: "armed"; calls: number };
};

export type Signer = { kind: "key-file"; label: string; public_key: string };
/** Crypto-agility (../agility.ts): absent on proofs made before it, which verify as Ed25519 alone. */
export type Agility = { algs?: string[]; cosigner_keys?: string[]; checker?: { name: string; version: string; sha256: string } };
export type Proof = Posture & Agility & { artifacts: { path: string; sha256: string }[]; signer: Signer; digest: string; signature: string; cosignatures?: string[] };
