/**
 * File: claude-ui/src/lib/sessions.ts
 * Purpose: Shapes and parsing for the Runtime → Sessions tab (RCR-13, docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md):
 *          turns a reply in the shape of the native runtime's `/api/ps` into per-model serving rows: requests
 *          running now and at most, KV cache pages in use, fragmentation, injections and preemptions.
 * Inputs: the JSON body of `ps` (untrusted: the proxy's `/api/ps` also lists Ollama's models, which have no
 *         `nexus_serving`; a buggy upstream could return anything).
 * Outputs: `SessionRow[]` with finite, non-negative numbers only; models without serving data are left out.
 * Security: every value is type-checked and clamped, unknown keys are ignored (CWE-20, CWE-915); names are kept as
 *           plain text for React to escape (CWE-79). No network here.
 * Dependencies: none.
 */

/** One loaded model's serving counters. */
export interface SessionRow {
  model: string;
  /** False when continuous batching is off (requests then run one by one). */
  batching: boolean;
  running: number;
  maxRunning: number;
  peakRunning: number;
  finished: number;
  preempted: number;
  refused: number;
  injected: number;
  injectionsReplayed: number;
  kvPagesUsed: number;
  kvPagesPeak: number;
  kvPagesTotal: number;
  kvTokensHeld: number;
  /** Average share of reserved KV capacity holding no token, 0..1. */
  kvFragmentation: number;
  kvPageTokens: number;
  matvecThreads: number;
}

/** A finite, non-negative number, else 0 (CWE-20). */
function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0;
}

function obj(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/** Most models shown (a loaded-model list is small; this only bounds a broken reply). */
export const MAX_SESSION_ROWS = 64;

/** Parses a `ps` reply into rows; returns [] when no model reports native serving counters. */
export function parseServing(reply: unknown): SessionRow[] {
  const models = obj(reply)?.models;
  if (!Array.isArray(models)) return [];
  const rows: SessionRow[] = [];
  for (const m of models.slice(0, MAX_SESSION_ROWS)) {
    const mo = obj(m);
    const serving = obj(mo?.nexus_serving);
    if (!mo || !serving) continue;
    const name = typeof mo.name === "string" ? mo.name.slice(0, 200) : "";
    if (!name) continue;
    const b = obj(serving.batching);
    rows.push({
      model: name,
      batching: b !== null,
      running: num(b?.running),
      maxRunning: num(b?.max_running),
      peakRunning: num(b?.peak_running),
      finished: num(b?.finished),
      preempted: num(b?.preempted),
      refused: num(b?.refused),
      injected: num(b?.injected),
      injectionsReplayed: num(b?.injections_replayed),
      kvPagesUsed: num(b?.kv_pages_used),
      kvPagesPeak: num(b?.kv_pages_peak),
      kvPagesTotal: num(b?.kv_pages_total),
      kvTokensHeld: num(b?.kv_tokens_held),
      kvFragmentation: Math.min(1, num(b?.kv_fragmentation_avg_permille) / 1000),
      kvPageTokens: num(serving.kv_page_tokens),
      matvecThreads: num(serving.matvec_threads),
    });
  }
  return rows;
}

/** Share 0..1 of `part` in `whole` (0 when `whole` is 0). */
export function share(part: number, whole: number): number {
  return whole > 0 ? Math.min(1, part / whole) : 0;
}
