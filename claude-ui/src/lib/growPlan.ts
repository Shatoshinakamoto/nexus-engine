/**
 * File: claude-ui/src/lib/growPlan.ts
 * Purpose: Builds and checks the grow plan the Model Workshop's "Grow" step sends to the runtime
 *          (`growStart` -> `POST /v1/nexus/jobs/grow`). The plan is the same JSON as `nexus-runtime grow --plan`
 *          (docs/commands/grow.md): depth up-scaling (layer ranges), FFN widening (weighted sources) or MoE
 *          up-cycling (experts). Owner request 2026-11-30: every model capability in the desktop app.
 * Inputs: form values the person typed or picked (untrusted). Outputs: a plan object or a plain-English problem.
 * Security: allow-list checks mirror the runtime's `GrowPlan::validate` (counts, ranges, absolute paths, names) so a
 *           bad plan is explained before the confirmation dialog (CWE-20). The runtime re-validates everything,
 *           checks every file (no "..", no link, GGUF only) and applies the growth limits (CWE-22, CWE-400).
 * Dependencies: none.
 */

/** The three ways to grow a model. */
export type GrowMethod = "depth" | "widen" | "moe";

/** One depth segment: layers [from, to) of `model`. */
export interface GrowSegment {
  model: string;
  from: number;
  to: number;
}

/** One FFN widening source with its mixing weight (0 < w <= 4). */
export interface GrowFfnSource {
  model: string;
  weight: number;
}

/** The plan sent to the runtime (field names as in `grow_native::GrowPlan`). */
export interface GrowPlan {
  method: GrowMethod;
  base: string;
  segments?: GrowSegment[];
  ffn_sources?: GrowFfnSource[];
  experts?: string[];
  experts_per_token?: number;
  seed?: number;
  name?: string;
}

/** Form state of the Grow step. */
export interface GrowForm {
  method: GrowMethod;
  base: string;
  segments: GrowSegment[];
  sources: GrowFfnSource[];
  experts: string[];
  expertsPerToken: number;
  name: string;
}

/** Limits shared with the runtime (`grow_native.rs`). */
export const GROW_LIMITS = { segments: 64, layers: 1024, widenSources: 32, experts: 256, perToken: 16, models: 64 } as const;

const absolute = (p: string): boolean => /^(\/|[A-Za-z]:[\\/])/.test(p.trim()) && !/(^|[\\/])\.\.([\\/]|$)/.test(p);

/**
 * Explains the first problem with a grow form, or returns null when it can be sent.
 * @param f the form. Security: mirrors the runtime's range checks (CWE-20); paths must be absolute without "..".
 */
export function growProblem(f: GrowForm): string | null {
  if (!absolute(f.base)) return "Choose the base model (a GGUF file).";
  if (f.name.trim() && (f.name.trim().length > 96 || /[\u0000-\u001f\u007f]/.test(f.name))) return "Model name: at most 96 printable characters.";
  const paths = new Set<string>([f.base.trim()]);
  if (f.method === "depth") {
    if (f.segments.length < 1 || f.segments.length > GROW_LIMITS.segments) return "Depth needs 1 to 64 layer ranges.";
    let total = 0;
    for (const s of f.segments) {
      if (!absolute(s.model)) return "Every layer range needs a model.";
      if (!Number.isInteger(s.from) || !Number.isInteger(s.to) || s.from < 0 || s.from >= s.to) return "Each layer range needs whole numbers with From below To.";
      total += s.to - s.from;
      paths.add(s.model.trim());
    }
    if (total > GROW_LIMITS.layers) return "The grown model would have more than 1,024 layers.";
  } else if (f.method === "widen") {
    if (f.sources.length < 2 || f.sources.length > GROW_LIMITS.widenSources) return "Widening needs 2 to 32 FFN sources.";
    for (const s of f.sources) {
      if (!absolute(s.model)) return "Every FFN source needs a model.";
      if (!(Number.isFinite(s.weight) && s.weight > 0 && s.weight <= 4)) return "FFN weights must be above 0 and at most 4.";
      paths.add(s.model.trim());
    }
  } else {
    if (f.experts.length < 2 || f.experts.length > GROW_LIMITS.experts) return "MoE needs 2 to 256 experts.";
    if (f.experts.some((e) => !absolute(e))) return "Every expert needs a model.";
    if (!Number.isInteger(f.expertsPerToken) || f.expertsPerToken < 1 || f.expertsPerToken > Math.min(GROW_LIMITS.perToken, f.experts.length)) {
      return "Experts per token: 1 to 16, and at most the number of experts.";
    }
    f.experts.forEach((e) => paths.add(e.trim()));
  }
  if (paths.size > GROW_LIMITS.models) return "A grow can read at most 64 different models.";
  return null;
}

/**
 * Builds the runtime plan from a valid form (call `growProblem` first).
 * Only the fields of the chosen method are sent: the runtime refuses the others (`deny_unknown_fields` / "takes only").
 */
export function growPlan(f: GrowForm): GrowPlan {
  const plan: GrowPlan = { method: f.method, base: f.base.trim() };
  if (f.name.trim()) plan.name = f.name.trim();
  if (f.method === "depth") plan.segments = f.segments.map((s) => ({ model: s.model.trim(), from: s.from, to: s.to }));
  else if (f.method === "widen") plan.ffn_sources = f.sources.map((s) => ({ model: s.model.trim(), weight: s.weight }));
  else {
    plan.experts = f.experts.map((e) => e.trim());
    plan.experts_per_token = f.expertsPerToken;
  }
  return plan;
}

/**
 * The classic depth up-scaling recipe (SOLAR-style): the base's first `keep` layers, then its last `keep` layers,
 * so the middle is repeated. With `layers` = 24 and `keep` = 18 the result has 36 layers.
 * @returns two segments, or an empty list when the numbers do not fit.
 */
export function depthUpscale(model: string, layers: number, keep: number): GrowSegment[] {
  if (!Number.isInteger(layers) || !Number.isInteger(keep) || layers < 2 || keep < 1 || keep >= layers) return [];
  return [
    { model, from: 0, to: keep },
    { model, from: layers - keep, to: layers },
  ];
}

/** Output layer count of a depth form (for the summary line). */
export function depthLayers(segments: readonly GrowSegment[]): number {
  return segments.reduce((n, s) => n + Math.max(0, s.to - s.from), 0);
}
