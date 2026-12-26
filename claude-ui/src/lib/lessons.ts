/**
 * File: claude-ui/src/lib/lessons.ts
 * Security summary: CWE-20, CWE-79, CWE-400, CWE-915, NIST AC-6 (details below).
 * Purpose: Pure helpers for the desktop card "Lessons between your models" (plan row DST-7): the answer shape of
 *          `GET /v1/nexus/training/lessons`, the two bodies the card can send, and plain words for every outcome.
 * Inputs: runtime answers (untrusted JSON that already passed the shell's size caps) and the person's choice.
 * Outputs: bodies for `lessonsSet` and display text. No I/O.
 * Security:
 *  - A body holds a known level or `run: true`, never both and never anything else (CWE-20, CWE-915).
 *  - Unknown codes are shown shortened, lists are cut (CWE-400); the card renders everything as React text (CWE-79).
 * Dependencies: none.
 */

export type LessonLevel = "off" | "suggest" | "local";

/** The levels in the order of the menu. */
export const LESSON_LEVELS: readonly { value: LessonLevel; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "suggest", label: "Only suggest" },
  { value: "local", label: "Teach on this computer" },
];

/** A benchmark run that would let more pairs be judged. `model` is a content id. */
export interface LessonMissing {
  model: string;
  benchmark: string;
  reason: string;
}

/** One finished step (`lessons.rs`, `view`). */
export interface LessonOutcome {
  at: number;
  state: string;
  reason?: string;
  teacher?: string;
  student?: string;
  skill?: string;
  /** Lead of the teacher over the student in the signed scores, millionths. */
  lead_micro?: number;
  loss_micro?: [number, number];
  minutes?: number;
  answers?: string | null;
  missing?: LessonMissing[];
  refused_records?: number;
  /** `used`, or `unusable`: the skills were ordered without the gateway's numbers. */
  demand_file?: string | null;
  generation?: { model: string; update_id: string };
  not_stored?: string;
}

/** Training records shared with other computers (DST-9). */
export interface SharingView {
  records: number;
  signers: number;
  last: {
    at: number;
    round: { peers: number; quiet: number; bad: number; added: number; skipped: number; dropped: number };
    moved: { offered: number; taken: number; refused: number };
    waiting?: string | null;
  } | null;
}

/** The whole answer of the route. */
export interface LessonsView {
  ok: boolean;
  error?: string;
  configured: boolean;
  level: LessonLevel;
  loop_enabled: boolean;
  running: { phase: string; step: number; of: number; waiting: boolean } | null;
  idle_seconds?: number;
  on_ac_power?: boolean | null;
  idle_minutes?: number;
  require_ac_power?: boolean;
  max_minutes_per_day?: number;
  models?: { cid: string; name: string }[];
  skills?: string[];
  recent: LessonOutcome[];
  /** Null while training records are not shared; absent on older runtimes. */
  sharing?: SharingView | null;
}

/** The body for a new level, or null for anything that is not a level. */
export function levelBody(level: string): { level: LessonLevel } | null {
  const known = LESSON_LEVELS.find((l) => l.value === level);
  return known ? { level: known.value } : null;
}

const STATES: Record<string, string> = {
  off: "Lessons are off.",
  on_battery: "The computer runs on battery, so nothing was trained.",
  power_unknown: "The computer does not say whether it is on mains power, so nothing was trained.",
  daily_budget_spent: "The minutes for today are used up.",
  nothing_to_do: "No model is clearly better than another one at a skill that still needs a lesson.",
};

const REASONS: Record<string, string> = {
  loss_gain_too_small: "it did not learn enough",
  norm_too_large: "the change to the model was too large",
  answers_got_worse: "its answers got worse",
  switched_off: "lessons were switched off",
  ledger_in_use: "another program is using the lessons folder; the runtime tries again in a quarter of an hour",
  growth_limits_invalid: "the growth limits cannot be read",
  lesson_failed: "the lesson failed; the runtime's log says why",
  not_served: "the runtime does not list this model in its models folder",
};

/** Plain words for a code; an unknown one is shown shortened, without underscores. */
export function reasonText(code: string | undefined | null): string {
  if (!code) return "no reason given";
  return Object.hasOwn(REASONS, code) ? REASONS[code] : code.replaceAll("_", " ").slice(0, 160);
}

const pct = (part: number, whole: number) => ((part / whole) * 100).toFixed(1);

/** One outcome in a few sentences. */
export function outcomeText(o: LessonOutcome): string {
  return resultText(o) + (o.demand_file === "unusable" ? " The file with the gateway's most wanted skills has no usable numbers, so it was left out." : "");
}

function resultText(o: LessonOutcome): string {
  if (Object.hasOwn(STATES, o.state)) return STATES[o.state];
  const lead = typeof o.lead_micro === "number" ? `, ${pct(o.lead_micro, 1_000_000)} points ahead` : "";
  const pair = o.teacher && o.student ? `${o.teacher} teaches ${o.student} (${o.skill ?? "?"}${lead})` : "A lesson";
  if (o.state === "suggested") return `Suggested: ${pair}.`;
  if (o.state === "failed") return `Stopped: ${reasonText(o.reason)}.`;
  const loss = o.loss_micro && o.loss_micro[0] > 0 ? ` The error on unseen examples changed by ${pct(o.loss_micro[1] - o.loss_micro[0], o.loss_micro[0])} %.` : "";
  if (o.state === "dropped") return `${pair}: not kept, because ${reasonText(o.reason)}.${loss}`;
  if (o.state !== "kept") return `${pair}: ${reasonText(o.state)}.`;
  // A kept lesson is not proven better: only the answer check can say so.
  const proof = o.answers === "better" ? " More answers are right than before, clearly more than chance." : " Better answers are not shown yet.";
  const where = o.generation ? ` Stored for ${o.generation.model}, off until you enable it below.` : ` The adapter is in your adapters folder, not in the list below: ${reasonText(o.not_stored)}.`;
  return `${pair}: kept.${loss}${proof}${where}`;
}

const PHASES: Record<string, string> = { "": "Choosing a pair and checking files", teacher: "The teacher writes answers:", train: "Training step", answers: "Comparing answers without and with the lesson:" };

/** What a running lesson does now. */
export function runningText(r: NonNullable<LessonsView["running"]>): string {
  const phase = Object.hasOwn(PHASES, r.phase) ? PHASES[r.phase] : r.phase.replaceAll("_", " ").slice(0, 60);
  const count = r.of > 0 ? ` ${r.step} of ${r.of}` : "";
  return `${phase}${count}${r.waiting ? " (waiting: the runtime is answering requests)" : ""}`;
}

/** What the sharing of training records with other computers does now. */
export function sharingText(s: SharingView): string {
  const held = `Training records are shared with other computers: ${s.records} held, from ${s.signers} ${s.signers === 1 ? "signer" : "signers"} you believe or are.`;
  if (!s.last) return `${held} The first round starts within a minute.`;
  const { round, moved, waiting } = s.last;
  const met = round.peers === 0 ? "No other computer was reached in the last round." : `Last round: ${round.peers} reached, ${moved.taken} new for this computer, ${moved.offered} newly offered.`;
  const wait = waiting === "ledger_in_use" ? " A lesson is using the lessons folder; the records follow after it." : waiting ? ` Not finished: ${reasonText(waiting)}.` : "";
  const bad = round.bad > 0 ? ` Of these, ${round.bad} sent records that are not genuine; nothing of that was kept.` : "";
  return `${held} ${met}${wait}${bad}`;
}

/** The benchmark runs that would help, with model names instead of ids; at most eight. */
export function missingRuns(v: LessonsView): string[] {
  const names = new Map((v.models ?? []).map((m) => [m.cid, m.name]));
  const last = v.recent.find((o) => o.missing?.length);
  const all = (last?.missing ?? []).map((m) => `${names.get(m.model) ?? m.model.slice(0, 16)}: ${m.benchmark}`);
  return [...new Set(all)].slice(0, 8);
}
