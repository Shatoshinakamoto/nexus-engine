/**
 * File: claude-ui/src/lib/retrieval.ts
 * Purpose: Shapes and form helpers for sweep modes and retrieval settings (owner 2026-11-30; DR-16). Converts the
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
  // SWP-18: the governor's random policies on real sweeps (seeded, so the same request gives the same order).
  { value: "random", label: "Shuffled (seeded)" },
  { value: "hotspot", label: "Relevant-weighted shuffle" },
  { value: "antithetic", label: "Ends first: first, last, second, …" },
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
  /** Keep the model's memory of earlier slices between cycles (SWP-R5). */
  carry_state?: boolean;
  max_prompt_tokens?: number;
}

export interface RuntimeRetrievalSettings {
  profile: RetrievalProfile;
  allow_model_defaults: boolean;
}

/** Form state: "" means "not set at this level". */
export type RetrievalForm = Record<"mode" | "order" | "schedule" | "slices_per_cycle" | "cycles" | "max_cycles" | "max_new_tokens" | "max_prompt_tokens" | "confirm" | "carry_notes" | "carry_state", string>;

const RANGES: Record<"slices_per_cycle" | "cycles" | "max_cycles" | "max_new_tokens" | "max_prompt_tokens", [number, number, string]> = {
  slices_per_cycle: [1, 64, "Slices per cycle"],
  cycles: [1, 256, "Cycles"],
  max_cycles: [1, 256, "Most cycles"],
  max_new_tokens: [16, 1024, "Reply tokens per cycle"],
  max_prompt_tokens: [256, 1_048_576, "Prompt tokens per cycle"],
};

export function emptyForm(): RetrievalForm {
  return { mode: "", order: "", schedule: "", slices_per_cycle: "", cycles: "", max_cycles: "", max_new_tokens: "", max_prompt_tokens: "", confirm: "", carry_notes: "", carry_state: "" };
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
  for (const k of ["confirm", "carry_notes", "carry_state"] as const) {
    if (f[k] === "true") p[k] = true;
    else if (f[k] === "false") p[k] = false;
    else if (f[k]) return { error: `Unknown value for ${k}.` };
  }
  return { profile: p };
}

/** Governor slice policies a sweep can run with (SWP-18; `fourth_mode.rs` SliceExecutionPolicy). */
export const GOVERNOR_POLICIES = [
  { value: "exhaustive_sweep", label: "Full audit sweep" },
  { value: "incremental_round_robin", label: "Incremental round-robin" },
  { value: "random_uniform", label: "Random uniform" },
  { value: "random_weighted_hotspot", label: "Random weighted hotspot" },
  { value: "random_stratified_bucket", label: "Random stratified band" },
  { value: "random_paired_antithetic", label: "Random paired antithetic" },
  { value: "adaptive_hybrid", label: "Adaptive hybrid (rule router)" },
] as const;

/** Opt-in sweep extras (`sweep_plus.rs`); every field off unless set. */
export interface SweepExtras {
  policy?: (typeof GOVERNOR_POLICIES)[number]["value"];
  auto?: boolean;
  expand?: "hyde";
  two_level?: { group: number };
  votes?: { k: number; temperature: number };
  min_confidence?: number;
  parallel?: { shards: number };
}

/** Form for the extras: "" / false means off. */
export interface ExtrasForm {
  router: "" | "auto" | (typeof GOVERNOR_POLICIES)[number]["value"];
  ranking: "" | "hyde" | "two_level";
  group: string;
  votes: string;
  minConfidence: string;
  shards: string;
}

export function emptyExtras(): ExtrasForm {
  return { router: "", ranking: "", group: "8", votes: "", minConfidence: "", shards: "" };
}

/** Extras form → `extras` block with the runtime's ranges, or a readable error (CWE-20). */
export function extrasFromForm(f: ExtrasForm): { extras: SweepExtras } | { error: string } {
  const x: SweepExtras = {};
  if (f.router === "auto") x.auto = true;
  else if (f.router) {
    if (!GOVERNOR_POLICIES.some((p) => p.value === f.router)) return { error: "Unknown policy." };
    x.policy = f.router;
  }
  const whole = (raw: string, lo: number, hi: number, name: string): number | { error: string } => {
    const n = Number(raw.trim());
    return Number.isInteger(n) && n >= lo && n <= hi ? n : { error: `${name} must be a whole number from ${lo} to ${hi}.` };
  };
  if (f.ranking === "hyde") x.expand = "hyde";
  else if (f.ranking === "two_level") {
    const g = whole(f.group, 2, 32, "Group size");
    if (typeof g !== "number") return g;
    x.two_level = { group: g };
  } else if (f.ranking) return { error: "Unknown ranking." };
  if (f.votes.trim()) {
    const k = whole(f.votes, 2, 7, "Votes");
    if (typeof k !== "number") return k;
    x.votes = { k, temperature: 0.7 };
  }
  if (f.minConfidence.trim()) {
    const c = Number(f.minConfidence.trim());
    if (!Number.isFinite(c) || c < 0 || c > 1) return { error: "Confidence floor must be from 0 to 1." };
    x.min_confidence = c;
  }
  if (f.shards.trim()) {
    const n = whole(f.shards, 2, 8, "Parallel shards");
    if (typeof n !== "number") return n;
    x.parallel = { shards: n };
  }
  return { extras: x };
}

/** Body of `retrievalModelDefaultsSet` (SWP-C6): a new model file with these defaults, or `null` to clear them. */
export function modelDefaultsBody(model: string, out: string, retrieval: RetrievalProfile | null): Record<string, unknown> | { error: string } {
  const ok = (n: string) => /^[A-Za-z0-9._-]{1,128}$/.test(n) && !n.includes("..");
  const src = model.replace(/\.nexus$/, "");
  // The runtime refuses anything but a .nexus file; names without an extension resolve to one.
  if (!ok(src) || /\.(nxm|gguf|safetensors)$/i.test(src)) return { error: "Choose a .nexus model." };
  const name = out.trim().replace(/\.nexus$/, "");
  if (!ok(name)) return { error: "Name the new model with letters, digits, dot, dash or underscore." };
  if (name === src) return { error: "The new model needs a different name." };
  if (retrieval && retrieval.mode === "cycles" && retrieval.cycles === undefined) return { error: "Say how many cycles to run." };
  return { model: src, out: name, retrieval };
}

/** Largest text of a sweep: the runtime takes 8 MiB of text, and the app sends at most about 8 MiB per request. */
export const MAX_SWEEP_TEXT_BYTES = 8 * 1024 * 1024;
/** Most slices one sweep takes (the runtime's `MAX_SLICES`). */
export const MAX_SWEEP_SLICES = 4096;

/**
 * True when `text` is too long for one sweep. It is measured as the request writes it, in UTF-8 and with line breaks and
 * quotes as two characters, because that is what the app and the runtime limit (CWE-400).
 */
export function sweepTextTooLong(text: string): boolean {
  return text.length > MAX_SWEEP_TEXT_BYTES || new TextEncoder().encode(JSON.stringify(text)).length > MAX_SWEEP_TEXT_BYTES;
}

/** Body of `sweepRun` for pasted text (the runtime cuts it into slices). */
export function sweepBody(model: string, question: string, text: string, sliceChars: number, options: RetrievalProfile, state?: unknown, extras?: SweepExtras): Record<string, unknown> | { error: string } {
  // Same rule as the runtime's validate_model_name: no separators, no "..", no ":" (CWE-22).
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(model) || model.includes("..")) return { error: "Choose a runtime model." };
  if (!question.trim() || question.length > 4096) return { error: "Ask a question of up to 4,096 characters." };
  if (!text.trim()) return { error: "Paste the text to sweep." };
  if (sweepTextTooLong(text)) return { error: "The text is too large. At most 8 MiB fit, and line breaks and quotes count twice." };
  if (!Number.isInteger(sliceChars) || sliceChars < 200 || sliceChars > 16000) return { error: "Slice size must be 200 to 16,000 characters." };
  if (options.mode === "cycles" && options.cycles === undefined) return { error: "Say how many cycles to run." };
  const body: Record<string, unknown> = { model, question: question.trim(), text, slice_chars: sliceChars, options };
  if (state) body.state = state;
  if (extras && Object.keys(extras).length) {
    if (extras.parallel && state) return { error: "A parallel sweep cannot continue a saved state." };
    body.extras = extras;
  }
  return body;
}

/** One shard of a parallel (map-merge) sweep. */
export interface MapMergeReport {
  answer: SweepReport["answer"];
  agreeing_shards: number;
  answered_shards: number;
  shards: { shard: number; slices: number; report: SweepReport; answer_rank: number | null }[];
  prompt_tokens_total: number;
  generated_tokens_total: number;
  total_ms: number;
  serial_ms: number;
}

/** What the extras did (`ExtrasReport`). */
export interface ExtrasReport {
  order_source: string;
  reasons?: string[];
  hypothesis?: string;
  prep_prompt_tokens: number;
  prep_generated_tokens: number;
  vote_splits: number;
  low_confidence: number;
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
  /** Set when the sweep used up its cycles before it read every slice: the runtime's sentence with the counts. */
  stopped_early?: string;
  prompt_tokens_total: number;
  generated_tokens_total: number;
  total_ms: number;
  state: unknown;
}

export function statusLabel(s: SweepReport["status"]): string {
  return { in_progress: "More to sweep", answered: "Answered", exhausted: "Every slice read, no grounded answer", cycle_limit: "Cycle limit reached" }[s];
}
