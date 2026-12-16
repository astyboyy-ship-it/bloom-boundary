import { isPublicKey } from "../posture/proof.ts";
import { instant } from "./lease.ts";

/**
 * The flags of the authority commands. A value may begin with "--" (one Ed25519 key in about 4,096 does): only a word
 * that reads like an option name ends a flag. Lists (keys, --require) may repeat or be comma-separated; paths never split.
 */
export class UsageError extends Error {}
const VALUED = ["parent", "trust", "request", "key", "ledger", "out", "now", "kind", "ref", "anchor", "facts", "observed-at", "witness-trust", "intent", "boundary", "attestation", "gate-trust", "lease", "require", "trust-pq", "gate-trust-pq", "witness-trust-pq", "pq-key", "answers", "intent-text", "claims"];
const LISTS = ["trust", "witness-trust", "gate-trust", "require"];
const OPTION = /^--(?:[a-z][a-z-]*)?$/;

export function parse(argv: string[]) {
  const flags = new Map<string, string[]>();
  const pos: string[] = [];
  let json = false;
  let conserveBudget = false;
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i] as string;
    if (t === "--json") json = true;
    else if (t === "--conserve-budget") conserveBudget = true;
    else if (t.startsWith("--") && VALUED.includes(t.slice(2))) {
      const v = argv[++i];
      if (v === undefined || OPTION.test(v)) throw new UsageError(`${t} needs a value`);
      flags.set(t.slice(2), [...(flags.get(t.slice(2)) ?? []), ...(LISTS.includes(t.slice(2)) ? v.split(",").filter(Boolean) : [v])]);
    } else if (t.startsWith("--")) throw new UsageError(`unknown option ${t}`);
    else pos.push(t);
  }
  const all = (k: string) => flags.get(k) ?? [];
  const one = (k: string) => all(k).at(-1);
  const need = (k: string) =>
    one(k) ??
    (() => {
      throw new UsageError(`--${k} is required`);
    })();
  const keys = (k: string) => {
    for (const key of all(k)) if (!isPublicKey(key)) throw new UsageError(`--${k} takes an Ed25519 public key (43 base64url characters), not "${key}"`);
    return all(k);
  };
  const now = one("now") ?? new Date().toISOString();
  if (Number.isNaN(instant(now))) throw new UsageError("--now must be an ISO time in UTC, such as 2026-12-09T12:00:00Z");
  return { pos, json, conserveBudget, all, one, need, keys, now: new Date(instant(now)).toISOString() };
}
