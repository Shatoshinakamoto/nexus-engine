/**
 * File: claude-ui/src/shared/canonical.ts
 * Purpose: Canonical JSON (sorted object keys, no whitespace) used to compute approval digests and audit-log hash
 *          links identically in claude-electron (Node crypto) and claude-rust (serde_json + sha2).
 * Inputs: any JSON-compatible value. Outputs: a deterministic string.
 * Security: deterministic serialisation means an approval for one request cannot be replayed for a different one
 *          that only reorders keys (CWE-347-style binding of consent to content). Depth is bounded (CWE-674).
 * Dependencies: none.
 */

const MAX_DEPTH = 32;

/**
 * Serialises `value` with object keys sorted by UTF-16 code unit order.
 * @throws Error on cycles deeper than MAX_DEPTH, non-finite numbers, or unsupported types.
 */
export function canonicalJson(value: unknown, depth = 0): string {
  if (depth > MAX_DEPTH) throw new Error("Value nests too deeply");
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number");
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v, depth + 1)).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v, depth + 1)}`).join(",")}}`;
  }
  throw new Error(`Unsupported type ${typeof value}`);
}

/** The text an audit entry's hash covers: all of its fields, `prev` included, as canonical JSON. */
export function auditEntryText(entry: {
  seq: number;
  ts: number;
  action: string;
  target: string;
  decision: string;
  detail: string;
  digest: string;
  prev: string;
}): string {
  return canonicalJson(entry);
}

export const GENESIS_HASH = "0".repeat(64);
