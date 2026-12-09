/**
 * File: claude-ui/src/lib/embodb.ts
 * Purpose: Pure helpers for the "Embodied memory" card (components/EmbodiedMemory.tsx, EMB-13b in
 *          docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md): the exact `embodbConfigSet` body, labels for the
 *          competence advice, and a plain summary of `GET /v1/nexus/embodb/status`.
 * Inputs: the runtime's status JSON (untrusted shape: every field is checked before use).
 * Outputs: request bodies and display strings; no I/O.
 * Security:
 *  - The switch body holds exactly two booleans (same rule as `embodbConfigSet` in shared/endpoints.ts and the
 *    runtime's deny_unknown_fields config, CWE-20, CWE-915). Allowing writes without turning the feature on is
 *    impossible from here (writes imply on), so a half-set state cannot be sent.
 *  - Text from the runtime is returned as plain strings for React text nodes, never HTML (CWE-79).
 * Dependencies: none.
 */

/** The status the runtime returns (fields optional: the shape is checked, not trusted). */
export interface EmbodbStatus {
  enabled: boolean;
  allow_write: boolean;
  files: Record<string, boolean>;
  detail?: {
    atlas?: { apps?: number; states?: number; edges?: number; labelled?: number };
    tasks?: { checklist?: string; progress?: { pending?: number; running?: number; done?: number; failed?: number; blocked?: number } };
    skills?: number;
    competence?: { domains?: CompetenceRow[] };
  };
}

/** One competence domain as `competence_report` returns it. */
export interface CompetenceRow {
  domain: string;
  successes: number;
  total: number;
  rate: number;
  lower: number;
  advice: string;
}

/**
 * Body for `embodbConfigSet`.
 * @param enabled - turn the feature on.
 * @param allowWrite - let agents write; forced false when `enabled` is false (deny by default).
 * @returns `{ enabled, allow_write }`, both booleans.
 */
export function configBody(enabled: boolean, allowWrite: boolean): { enabled: boolean; allow_write: boolean } {
  return { enabled: enabled === true, allow_write: enabled === true && allowWrite === true };
}

/** Plain label and badge tone for a competence advice value; unknown values show as "unknown". */
export function adviceLabel(advice: string): { label: string; tone: "ok" | "warn" | "danger" | "neutral" } {
  switch (advice) {
    case "act":
      return { label: "Can do it alone", tone: "ok" };
    case "act_with_checks":
      return { label: "Do it, then check", tone: "warn" };
    case "ask_person":
      return { label: "Ask you first", tone: "danger" };
    default:
      return { label: "Unknown", tone: "neutral" };
  }
}

const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);

/**
 * One-line plain summary of the stored records, e.g. "12 screens in 2 apps, 3 skills, 4 of 9 tasks done".
 * @param s - status from the runtime; missing parts count as zero.
 */
export function summary(s: EmbodbStatus): string {
  const d = s.detail ?? {};
  const states = num(d.atlas?.states);
  const apps = num(d.atlas?.apps);
  const skills = num(d.skills);
  const p = d.tasks?.progress ?? {};
  const total = num(p.pending) + num(p.running) + num(p.done) + num(p.failed) + num(p.blocked);
  const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
  return `${plural(states, "screen")} in ${plural(apps, "app")}, ${plural(skills, "skill")}, ${num(p.done)} of ${plural(total, "task")} done`;
}

/** Competence rows from the status, weakest first as the runtime sends them, at most `max`, shape-checked. */
export function competenceRows(s: EmbodbStatus, max = 20): CompetenceRow[] {
  const rows = s.detail?.competence?.domains;
  if (!Array.isArray(rows)) return [];
  return rows
    .filter((r): r is CompetenceRow => !!r && typeof r.domain === "string" && typeof r.lower === "number" && typeof r.advice === "string")
    .slice(0, Math.max(0, max));
}
