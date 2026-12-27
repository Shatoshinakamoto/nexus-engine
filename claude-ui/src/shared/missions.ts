/**
 * File: claude-ui/src/shared/missions.ts
 * Purpose: Missions (desktop plan P24, phase 9): a goal in plain words, a saved workflow that works toward it,
 *          and acceptance checks that decide from the run's results whether the goal was met. This file holds
 *          the mission shape, its validation and the check evaluation; views/Workflows.tsx runs the workflow.
 * Inputs: missions from the encrypted "workflows" vault slot (written by this app, still re-checked on load) and
 *         the tool results of a run (untrusted text from tools).
 * Outputs: checked missions; a pass/fail result per check.
 * Security:
 *  - Checks compare plain text (case-insensitive substring), never a pattern the person or a tool supplied, so a
 *    check cannot hang the window on a crafted summary (CWE-1333 ReDoS).
 *  - Bounded: at most MAX_MISSIONS missions, MAX_CHECKS checks each, texts capped (CWE-400, CWE-770).
 *  - A mission only names a saved workflow; running it still goes through bridge.proxy.call("workflowsExecute"),
 *    which the shell confirms natively and the proxy checks against its own policy (CWE-862).
 *  - A check that cannot be evaluated (a missing step) fails; a mission passes only when every check passes and
 *    it has at least one (fail closed).
 *  - Read-only runs (PRC-67): a run that asked the proxy for its sandbox rule and did not get it confirmed never
 *    passes, and its result names that as a failed line (fail closed, CWE-636; no pass shown for a run the person
 *    wrongly believes was confined, CWE-451).
 * Dependencies: none.
 */

export const MAX_MISSIONS = 50;
export const MAX_CHECKS = 12;
export const MAX_GOAL_CHARS = 500;
export const MAX_CHECK_TEXT = 200;

export type CheckKind = "completed" | "allSucceeded" | "stepSucceeded" | "contains" | "notContains";

export interface AcceptanceCheck {
  kind: CheckKind;
  /** 1-based step number for stepSucceeded / contains / notContains; 0 means "any step" for contains / notContains. */
  step: number;
  /** Text for contains / notContains. */
  text: string;
}

export interface MissionResult {
  ts: number;
  passed: boolean;
  runId: string;
  checks: { label: string; ok: boolean }[];
}

export interface Mission {
  id: string;
  goal: string;
  workflowId: string;
  checks: AcceptanceCheck[];
  last: MissionResult | null;
  updatedAt: number;
}

/** The parts of a workflow run a check reads. */
export interface RunForChecks {
  id: string;
  status: string;
  completed: number;
  total: number;
  pausedAt: number | null;
  steps: { success: boolean | null; summary: string; error: string | null }[];
  /**
   * Sandbox confinement of the run (PRC-67, set by executeWorkflow in views/Workflows.tsx from the proxy's answer):
   * "confirmed" when the proxy said it ran the steps under its sandbox rule, "unconfirmed" when the run asked for
   * the sandbox and the proxy's answer did not confirm it. Left out when the run did not ask for the sandbox.
   */
  sandbox?: "confirmed" | "unconfirmed";
}

/** The failed result line of a run that asked for the sandbox and did not get it (see evaluateChecks). */
export const SANDBOX_CHECK_LABEL = "The proxy confirmed read-only tools for this run";

const KINDS: readonly CheckKind[] = ["completed", "allSucceeded", "stepSucceeded", "contains", "notContains"];

/** Plain words for a check, as shown in the list and the result. */
export function checkLabel(c: AcceptanceCheck): string {
  const where = c.step > 0 ? `step ${c.step}` : "any step";
  switch (c.kind) {
    case "completed":
      return "The run finished without pausing";
    case "allSucceeded":
      return "Every step succeeded";
    case "stepSucceeded":
      return `Step ${c.step} succeeded`;
    case "contains":
      return `The output of ${where} contains “${c.text}”`;
    case "notContains":
      return `The output of ${where} does not contain “${c.text}”`;
  }
}

/** Checks one acceptance check from storage or the editor; returns null when it is not valid. */
export function cleanCheck(v: unknown): AcceptanceCheck | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const kind = KINDS.find((k) => k === o.kind);
  if (!kind) return null;
  const step = typeof o.step === "number" && Number.isInteger(o.step) && o.step >= 0 && o.step <= 32 ? o.step : 0;
  // SECURITY: control characters dropped and length capped before the text is stored or shown (CWE-20, CWE-400).
  const text = typeof o.text === "string" ? o.text.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, MAX_CHECK_TEXT) : "";
  if (kind === "stepSucceeded" && step < 1) return null;
  if ((kind === "contains" || kind === "notContains") && text === "") return null;
  return { kind, step, text: kind === "contains" || kind === "notContains" ? text : "" };
}

/** Checks a stored mission; returns null when it is not valid, so a damaged entry is dropped, not trusted. */
export function cleanMission(v: unknown): Mission | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (typeof o.id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(o.id)) return null;
  if (typeof o.workflowId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(o.workflowId)) return null;
  const goal = typeof o.goal === "string" ? o.goal.trim().slice(0, MAX_GOAL_CHARS) : "";
  if (!goal) return null;
  const checks = (Array.isArray(o.checks) ? o.checks : []).map(cleanCheck).filter((c): c is AcceptanceCheck => c !== null).slice(0, MAX_CHECKS);
  const lastRaw = o.last as Record<string, unknown> | null | undefined;
  const last: MissionResult | null =
    lastRaw && typeof lastRaw === "object" && typeof lastRaw.passed === "boolean" && Array.isArray(lastRaw.checks)
      ? {
          ts: typeof lastRaw.ts === "number" ? lastRaw.ts : 0,
          passed: lastRaw.passed,
          runId: typeof lastRaw.runId === "string" ? lastRaw.runId.slice(0, 64) : "",
          checks: (lastRaw.checks as unknown[])
            .filter((c): c is { label: string; ok: boolean } => !!c && typeof (c as { label?: unknown }).label === "string" && typeof (c as { ok?: unknown }).ok === "boolean")
            // One line more than the checks: a result can start with the sandbox line (SANDBOX_CHECK_LABEL).
            .slice(0, MAX_CHECKS + 1)
            .map((c) => ({ label: c.label.slice(0, 300), ok: c.ok })),
        }
      : null;
  return { id: o.id, goal, workflowId: o.workflowId, checks, last, updatedAt: typeof o.updatedAt === "number" ? o.updatedAt : 0 };
}

/** The text a contains / notContains check looks at: a step's summary and error. */
function stepText(s: RunForChecks["steps"][number] | undefined): string | null {
  if (!s) return null;
  return `${s.summary}\n${s.error ?? ""}`.toLowerCase();
}

/**
 * Evaluates every check against one run.
 * @param run the run's results; `run.sandbox` says whether the proxy confirmed a sandbox the run asked for.
 * @param checks the mission's acceptance checks.
 * @param now time recorded on the result (milliseconds since 1970).
 * @returns the per-check outcome and whether the mission passed (every check passed and there is at least one). A
 *          run whose sandbox was not confirmed gets the failed line SANDBOX_CHECK_LABEL first and never passes.
 * Security: plain substring comparison only (CWE-1333); a missing step fails its check (fail closed); an
 *           unconfirmed sandbox fails the mission (fail closed, CWE-636).
 */
export function evaluateChecks(run: RunForChecks, checks: readonly AcceptanceCheck[], now = Date.now()): MissionResult {
  const results = checks.map((c) => {
    let ok = false;
    const needle = c.text.toLowerCase();
    switch (c.kind) {
      case "completed":
        ok = run.pausedAt === null && run.completed === run.total && run.total > 0;
        break;
      case "allSucceeded":
        ok = run.steps.length > 0 && run.steps.every((s) => s.success === true);
        break;
      case "stepSucceeded":
        ok = run.steps[c.step - 1]?.success === true;
        break;
      case "contains":
      case "notContains": {
        const texts = c.step > 0 ? [stepText(run.steps[c.step - 1])] : run.steps.map(stepText);
        if (texts.some((t) => t === null) || texts.length === 0) {
          ok = false;
          break;
        }
        const found = texts.some((t) => (t as string).includes(needle));
        ok = c.kind === "contains" ? found : !found;
        break;
      }
    }
    return { label: checkLabel(c), ok };
  });
  // SECURITY: fail closed (CWE-636). The person asked for a confined run and the proxy did not confirm it, so the
  // steps ran without the sandbox rule. Such a run must not show as passed whatever its checks say; the extra line
  // comes first so the reason stays visible in the mission's list (CWE-451).
  const lines = run.sandbox === "unconfirmed" ? [{ label: SANDBOX_CHECK_LABEL, ok: false }, ...results] : results;
  return { ts: now, runId: run.id, passed: results.length > 0 && lines.every((r) => r.ok), checks: lines };
}
