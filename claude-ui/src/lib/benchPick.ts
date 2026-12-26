/**
 * File: claude-ui/src/lib/benchPick.ts
 * Purpose: pure helpers for the desktop "Score on this computer" card (network benchmark scoring plan row NBS-47,
 *          docs/features/network-benchmark-scoring.md): check what the person typed before the runtime's
 *          `/v1/nexus/bench/pick` route is called, shape-check its answer, and turn its fixed reason codes into
 *          plain sentences.
 * Inputs: the person's form values (UNTRUSTED) and the runtime's answer (local, still shape-checked).
 * Outputs: plain objects and strings for React to render as text.
 * Security:
 *  - Form values follow the runtime's own allow-lists before a call (benchmark id pattern, number ranges; CWE-20),
 *    so a bad value never becomes part of a request path.
 *  - Every string from the answer passes cleanText (control and direction-override characters removed, CWE-150)
 *    and is length-capped (CWE-400); numbers must be safe integers; lists are capped at 1,000 entries.
 *  - Unknown reason and error codes are shown as cleaned text, never interpreted.
 * Dependencies: ./sharePreview (cleanText).
 */

import { cleanText } from "./sharePreview";

/** A benchmark id as the registry writes it. */
export const BENCH_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;

/** Benchmarks offered in the card's list (registry ids with a 0..1 score). */
export const PICK_BENCHMARKS: { value: string; label: string }[] = [
  { value: "gsm8k", label: "GSM8K (school maths)" },
  { value: "math-500", label: "MATH-500 (harder maths)" },
  { value: "bbh", label: "BBH (reasoning)" },
  { value: "ifeval", label: "IFEval (following instructions)" },
  { value: "mmlu-pro", label: "MMLU-Pro (knowledge)" },
];

/** What the person typed. */
export interface PickForm {
  benchmark: string;
  /** Minimum score in percent, as typed (for example "75"). */
  percent: string;
  /** Fewest questions a result must have, as typed. */
  minItems: string;
  confident: boolean;
}

/** The request body for the `benchPick` bridge action. */
export interface PickRequest {
  benchmark: string;
  min: string;
  min_items: number;
  confident: boolean;
}

/**
 * Checks the form. Returns the request, or a sentence saying what to fix.
 * SECURITY: the same limits as the runtime (CWE-20); `min` is sent as fixed-point text so no exponent form
 * (1e-7) can reach the query string.
 */
export function pickRequest(f: PickForm): { ok: true; request: PickRequest } | { ok: false; problem: string } {
  if (!BENCH_ID.test(f.benchmark)) return { ok: false, problem: "Pick a benchmark." };
  const pct = f.percent.trim();
  if (!/^\d{1,3}(\.\d{1,4})?$/.test(pct) || Number(pct) > 100) return { ok: false, problem: "The minimum score is a percentage from 0 to 100." };
  const items = f.minItems.trim();
  if (!/^\d{1,8}$/.test(items) || Number(items) < 1 || Number(items) > 10_000_000) {
    return { ok: false, problem: "The fewest questions must be a whole number from 1 to 10,000,000." };
  }
  return { ok: true, request: { benchmark: f.benchmark, min: (Number(pct) / 100).toFixed(6), min_items: Number(items), confident: f.confident } };
}

/** The model the runtime picked. */
export interface Picked {
  name: string;
  modelCid: string;
  bytes: number;
  /** Score in percent with one decimal, for example "51.0". */
  percent: string;
  items: number;
  hardware: string;
}

/** The checked answer of the pick route. */
export interface PickAnswer {
  benchmark: string;
  pick: Picked | null;
  refused: { name: string; reason: string }[];
  models: number;
  skippedFiles: number;
}

function rec(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function int(v: unknown): number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0;
}

function text(v: unknown, max: number): string {
  return cleanText(v, max) ?? "";
}

const REASONS: Record<string, string> = {
  no_result: "no result from this computer for this benchmark",
  below_minimum: "its score here is below the minimum",
  no_interval: "its result does not allow a sure-to-reach check",
  too_few_items: "its result has too few questions",
  result_too_old: "its result is too old",
};

/** A fixed reason code as a plain sentence part; unknown codes are shown cleaned. */
export function reasonText(code: string): string {
  return REASONS[code] ?? (cleanText(code, 60) || "not accepted");
}

/** Checks the route's answer; null when it is not a pick answer. */
export function parsePick(v: unknown): PickAnswer | null {
  const o = rec(v);
  if (o.ok !== true || typeof o.benchmark !== "string") return null;
  let pick: Picked | null = null;
  const p = rec(o.pick);
  const met = rec(p.met);
  if (typeof p.name === "string" && typeof met.value_micro === "number" && Number.isSafeInteger(met.value_micro)) {
    pick = {
      name: text(p.name, 200),
      modelCid: text(p.model_cid, 120),
      bytes: int(p.bytes),
      percent: (met.value_micro / 10_000).toFixed(1),
      items: int(met.n_items),
      hardware: text(met.hardware, 120),
    };
  }
  const refused = (Array.isArray(o.refused) ? o.refused : [])
    .slice(0, 1000)
    .map((r) => rec(r))
    .filter((r) => typeof r.name === "string" && typeof r.reason === "string")
    .map((r) => ({ name: text(r.name, 200), reason: reasonText(r.reason as string) }));
  return { benchmark: text(o.benchmark, 64), pick, refused, models: int(o.models), skippedFiles: int(o.skipped_files) };
}

const ERRORS: [RegExp, string][] = [
  [/not_configured/, "Scoring on this computer is not set up. Enter your public benchmark key and the folder with your signed results in Settings › Services › NEXUS Runtime, then restart the runtime."],
  [/half_configured/, "Only the public benchmark key or only the results folder is set. Set both in Settings › Services › NEXUS Runtime, then restart the runtime."],
  [/bad_key/, "The public benchmark key in Settings › Services › NEXUS Runtime is not one: it needs 64 characters, 0 to 9 and a to f."],
  [/bad_results_dir/, "The results folder in Settings › Services › NEXUS Runtime is not a full path."],
  [/unknown_benchmark/, "This runtime does not know that benchmark."],
  [/bad_args/, "The runtime refused these values."],
  [/404|not found/i, "This runtime is older and cannot pick a model by score yet."],
];

/** Why the route refused, in plain words. The text may come from the runtime, so unknown text is cleaned. */
export function pickRefusal(error: string | undefined): string {
  const t = cleanText(error ?? "", 300) || "Unknown reason";
  return ERRORS.find(([re]) => re.test(t))?.[1] ?? t;
}
