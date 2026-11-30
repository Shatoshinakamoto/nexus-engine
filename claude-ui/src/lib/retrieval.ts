/**
 * File: claude-ui/src/lib/retrieval.ts
 * Purpose: Shapes and form helpers for sweep modes and retrieval settings (owner 2026-11-30). Converts the
 *          Runtime → Retrieval form to the runtime's exact `RetrievalProfile` JSON and back, validates it with
 *          the runtime's own ranges (crates/nexus-runtime/src/sweep_exec.rs `SweepOptions::validate`), and
 *          builds `sweepRun` bodies.
 * Inputs: form text from the person; profiles and reports from nexus-runtime.
 * Outputs: profile objects with only known keys; readable error strings.
 * Security: allow-listed keys and enums only (CWE-20, CWE-915); the runtime validates again. No network here.
 * Dependencies: none.
 */

export const SWEEP_MODES = [
  { value: "until_answered", label: "Sweep till answered", hint: "Stops as soon as an answer quotes a passage found word for word in the slices shown." },
  { value: "cycles", label: "Sweep N cycles", hint: "Runs exactly N cycles, then reports the best grounded answer." },
  { value: "incremental", label: "Incremental", hint: "One cycle per run; continue later from the saved state." },
  { value: "full", label: "Full audit sweep", hint: "Visits every slice; never stops early (the traditional one-shot behaviour)." },
] as const;
export const SLICE_ORDERS = [
  { value: "ranked", label: "Most relevant first (BM25)" },
  { value: "sequential", label: "In order" },
  { value: "stratified", label: "Spread across the document" },
] as const;
export const SCHEDULES = [
  { value: "fixed", label: "Same number of slices each cycle" },
  { value: "doubling", label: "Doubling: 1, 2, 4 … slices" },
] as const;

export type SweepMode = (typeof SWEEP_MODES)[number]["value"];
export type SliceOrder = (typeof SLICE_ORDERS)[number]["value"];
export type Schedule = (typeof SCHEDULES)[number]["value"];

/** Partial options; a missing key falls through to the next level (request > runtime > model > built-in). */
export interface RetrievalProfile {
  mode?: SweepMode;
  order?: SliceOrder;
  schedule?: Schedule;
  slices_per_cycle?: number;
  cycles?: number;
  max_cycles?: number;
  max_new_tokens?: number;
  confirm?: boolean;
  carry_notes?: boolean;
  max_prompt_tokens?: number;
}

export interface RuntimeRetrievalSettings {
  profile: RetrievalProfile;
  allow_model_defaults: boolean;
}

/** Form state: "" means "not set at this level". */
export type RetrievalForm = Record<"mode" | "order" | "schedule" | "slices_per_cycle" | "cycles" | "max_cycles" | "max_new_tokens" | "max_prompt_tokens" | "confirm" | "carry_notes", string>;

const RANGES: Record<"slices_per_cycle" | "cycles" | "max_cycles" | "max_new_tokens" | "max_prompt_tokens", [number, number, string]> = {
  slices_per_cycle: [1, 64, "Slices per cycle"],
  cycles: [1, 256, "Cycles"],
  max_cycles: [1, 256, "Most cycles"],
  max_new_tokens: [16, 1024, "Reply tokens per cycle"],
  max_prompt_tokens: [256, 1_048_576, "Prompt tokens per cycle"],
};

export function emptyForm(): RetrievalForm {
  return { mode: "", order: "", schedule: "", slices_per_cycle: "", cycles: "", max_cycles: "", max_new_tokens: "", max_prompt_tokens: "", confirm: "", carry_notes: "" };
}

export function toForm(p: RetrievalProfile): RetrievalForm {
  const f = emptyForm();
  for (const k of Object.keys(f) as (keyof RetrievalForm)[]) {
    const v = (p as Record<string, unknown>)[k];
    if (v !== undefined && v !== null) f[k] = String(v);
  }
  return f;
}

/** Form → profile, or a readable error. Only known keys and allowed values pass. */
export function fromForm(f: RetrievalForm): { profile: RetrievalProfile } | { error: string } {
  const p: RetrievalProfile = {};
  if (f.mode) {
    if (!SWEEP_MODES.some((m) => m.value === f.mode)) return { error: "Unknown sweep mode." };
    p.mode = f.mode as SweepMode;
  }
  if (f.order) {
    if (!SLICE_ORDERS.some((m) => m.value === f.order)) return { error: "Unknown slice order." };
    p.order = f.order as SliceOrder;
  }
  if (f.schedule) {
    if (!SCHEDULES.some((m) => m.value === f.schedule)) return { error: "Unknown schedule." };
    p.schedule = f.schedule as Schedule;
  }
  for (const k of Object.keys(RANGES) as (keyof typeof RANGES)[]) {
    const raw = f[k].trim();
    if (!raw) continue;
    const [lo, hi, name] = RANGES[k];
    const n = Number(raw);
    if (!Number.isInteger(n) || n < lo || n > hi) return { error: `${name} must be a whole number from ${lo} to ${hi}.` };
    p[k] = n;
  }
  for (const k of ["confirm", "carry_notes"] as const) {
    if (f[k] === "true") p[k] = true;
    else if (f[k] === "false") p[k] = false;
    else if (f[k]) return { error: `Unknown value for ${k}.` };
  }
  return { profile: p };
}

/** Body of `sweepRun` for pasted text (the runtime cuts it into slices). */
export function sweepBody(model: string, question: string, text: string, sliceChars: number, options: RetrievalProfile, state?: unknown): Record<string, unknown> | { error: string } {
  // Same rule as the runtime's validate_model_name: no separators, no "..", no ":" (CWE-22).
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(model) || model.includes("..")) return { error: "Choose a runtime model." };
  if (!question.trim() || question.length > 4096) return { error: "Ask a question of up to 4,096 characters." };
  if (!text.trim()) return { error: "Paste the text to sweep." };
  if (text.length > 8 * 1024 * 1024) return { error: "The text is larger than 8 MiB." };
  if (!Number.isInteger(sliceChars) || sliceChars < 200 || sliceChars > 16000) return { error: "Slice size must be 200 to 16,000 characters." };
  if (options.mode === "cycles" && options.cycles === undefined) return { error: "Say how many cycles to run." };
  const body: Record<string, unknown> = { model, question: question.trim(), text, slice_chars: sliceChars, options };
  if (state) body.state = state;
  return body;
}

/** Human label for a level that set an option. */
export function sourceLabel(s: string): string {
  return ({ request: "this run", runtime: "runtime settings", model: "model file", default: "built-in" } as Record<string, string>)[s] ?? s;
}

export interface SweepCycle {
  cycle: number;
  slice_ids: string[];
  outcome: "grounded" | "ungrounded" | "confirm_failed" | "not_found" | "unparsed";
  answer?: string;
  prompt_tokens: number;
  generated_tokens: number;
  ms: number;
  raw: string;
}
export interface SweepReport {
  status: "in_progress" | "answered" | "exhausted" | "cycle_limit";
  answer: { text: string; evidence: string; slice_id: string; cycle: number; confirmed: boolean; votes: number } | null;
  unverified_candidate: string | null;
  cycles: SweepCycle[];
  slices_total: number;
  slices_visited: number;
  coverage: number;
  prompt_tokens_total: number;
  generated_tokens_total: number;
  total_ms: number;
  state: unknown;
}

export function statusLabel(s: SweepReport["status"]): string {
  return { in_progress: "More to sweep", answered: "Answered", exhausted: "Every slice read, no grounded answer", cycle_limit: "Cycle limit reached" }[s];
}
