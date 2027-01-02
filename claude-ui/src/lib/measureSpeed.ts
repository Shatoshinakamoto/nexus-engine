/**
 * File: claude-ui/src/lib/measureSpeed.ts
 * Purpose: pure helpers of Runtime > Device tuner > Measure (UIX-17): the request for the runtime's paired trials
 *          (CAP-552, `POST /v1/nexus/tuner/profile`) and its answer in plain words.
 * Security: the answer is checked by shape and capped before it is drawn (CWE-20, CWE-400).
 */

/** Text that the drafting ways are called on screen. */
const DRAFTING: Readonly<Record<string, string>> = {
  off: "No drafting",
  prompt_lookup: "Drafting from repeated text",
  early_exit: "Drafting with the first layers",
};

/** One measured setting. */
export interface Trial {
  threads: number;
  drafting: string;
  /** The question is read at once, or in small parts so that other chats wait less. */
  reading: string;
  speed: number;
  firstWordMs: number;
  /** Part of the answer that is the same as without any of these settings, 0 to 1. */
  same: number;
  usable: boolean;
  why: string;
}

export interface Measured {
  trials: Trial[];
  best: Trial | null;
  reached: boolean;
  /** Fastest that the memory of this computer allows for this model, in tokens per second; null when the runtime names none. */
  limit: number | null;
}

const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0);

function trial(v: unknown): Trial | null {
  const o = (v ?? {}) as Record<string, unknown>;
  const c = (o.config ?? {}) as Record<string, unknown>;
  if (typeof c.speculation !== "string" || !Object.hasOwn(DRAFTING, c.speculation)) return null;
  const note = typeof o.note === "string" ? o.note : "";
  return {
    threads: num(c.matvec_threads),
    drafting: DRAFTING[c.speculation],
    reading: num(c.prefill_chunk) > 1_000_000 ? "at once" : `in parts of ${num(c.prefill_chunk)}`,
    speed: num(o.median_tok_per_sec),
    firstWordMs: num(o.ttft_ms),
    same: Math.min(1, num(o.quality)),
    usable: o.eligible === true,
    why: o.eligible === true ? "" : note.startsWith("refused") ? "This model cannot do it" : note.includes("RAM") ? "Needs too much memory" : "Changes the answer",
  };
}

/** Checks the answer of the runtime; null when it has another shape. */
export function parseMeasured(v: unknown): Measured | null {
  const o = (v ?? {}) as Record<string, unknown>;
  if (!Array.isArray(o.trials) || o.trials.length > 64) return null;
  const trials = o.trials.map(trial).filter((t): t is Trial => t !== null).sort((a, b) => b.speed - a.speed);
  if (trials.length === 0) return null;
  const limit = num((o.evidence as Record<string, unknown> | undefined)?.bandwidth_bound_tok_per_sec);
  return { trials, best: trials.find((t) => t.usable) ?? null, reached: o.feasible === true, limit: limit > 0 ? limit : null };
}

/** The request; a sentence when the wanted speed is no number. Two rounds, so one slow moment does not decide. */
export function measureBody(model: string, wanted: string): Record<string, unknown> | string {
  if (!model) return "Choose a model first.";
  const t = Number(wanted);
  if (wanted.trim() === "" || !Number.isFinite(t) || t <= 0 || t > 1_000_000) return "The speed must be a number above 0.";
  return { model, target_tok_per_sec: t, max_tokens: 16, repeats: 2 };
}
