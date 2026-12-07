/**
 * File: claude-ui/src/lib/diagnostics.ts
 * Purpose: Pure helpers for Runtime → Diagnostics (DIAG-5, docs/features/local-diagnostics.md): checking the shape of
 *          the runtime's diagnostics records, summarising them for the page, and naming an export file.
 * Inputs: JSON from `diagnosticsGet` / `diagnosticsExport` (runtime data, treated as untrusted).
 * Outputs: typed records (malformed ones dropped), summary numbers, a file name built only from a date.
 * Security:
 *  - CWE-20: every record is shape-checked (numbers finite and non-negative, 16-hex model pseudonym, allow-listed
 *    finish) before the page shows it; anything else is dropped.
 *  - CWE-79: the page renders these values as React text only.
 *  - CWE-22: the export file name is fixed text plus digits; nothing from the runtime goes into it.
 * Dependencies: none.
 */

/** One record of the local diagnostics log (runtime `DiagRecord`, schema 1). */
export interface DiagRecord {
  schema: number;
  ts: number;
  model: string;
  prompt_tokens: number;
  generated_tokens: number;
  ttft_ms: number;
  total_ms: number;
  tokens_per_sec: number;
  active_param_ratio: number;
  kv_cache_bytes: number;
  ssm_state_bytes: number;
  peak_process_bytes: number;
  finish: "stop" | "length" | "cancelled" | "other";
}

/** `GET /v1/nexus/diagnostics`. */
export interface DiagnosticsState {
  enabled: boolean;
  switch: string;
  max_records: number;
  records: DiagRecord[];
}

/** The Safeguards switch that turns the log on. */
export const DIAGNOSTICS_SWITCH = "diagnostics_local_log";

const NUMBER_KEYS = [
  "ts",
  "prompt_tokens",
  "generated_tokens",
  "ttft_ms",
  "total_ms",
  "tokens_per_sec",
  "active_param_ratio",
  "kv_cache_bytes",
  "ssm_state_bytes",
  "peak_process_bytes",
] as const;

/** True when `v` is a well-formed record (CWE-20). */
export function isDiagRecord(v: unknown): v is DiagRecord {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  if (r.schema !== 1) return false;
  if (typeof r.model !== "string" || !/^[0-9a-f]{16}$/.test(r.model)) return false;
  if (!["stop", "length", "cancelled", "other"].includes(r.finish as string)) return false;
  return NUMBER_KEYS.every((k) => typeof r[k] === "number" && Number.isFinite(r[k]) && (r[k] as number) >= 0);
}

/** Reads a `diagnosticsGet` answer, keeping only well-formed records (newest first, at most `limit`). */
export function readDiagnostics(v: unknown, limit = 50): DiagnosticsState {
  const o = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
  const all = Array.isArray(o.records) ? o.records.filter(isDiagRecord) : [];
  return {
    enabled: o.enabled === true,
    switch: DIAGNOSTICS_SWITCH,
    max_records: typeof o.max_records === "number" && Number.isFinite(o.max_records) ? o.max_records : 0,
    records: all.slice(-Math.max(0, limit)).reverse(),
  };
}

function median(xs: number[]): number {
  if (xs.length === 0) return 0;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

/** Summary numbers for the page. */
export function summarize(records: DiagRecord[]): { count: number; medianTtftMs: number; medianTokensPerSec: number; tokensOut: number } {
  return {
    count: records.length,
    medianTtftMs: median(records.map((r) => r.ttft_ms)),
    medianTokensPerSec: median(records.map((r) => r.tokens_per_sec)),
    tokensOut: records.reduce((a, r) => a + r.generated_tokens, 0),
  };
}

/** File name for a saved bundle: `nexus-diagnostics-YYYY-MM-DD.json` (fixed text and digits only, CWE-22). */
export function exportFileName(now: Date): string {
  const d = now.toISOString().slice(0, 10).replace(/[^0-9-]/g, "");
  return `nexus-diagnostics-${d}.json`;
}
