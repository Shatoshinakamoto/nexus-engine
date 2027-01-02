/**
 * File: claude-ui/src/shared/waitDagPhysics.ts
 * Purpose: Pure TypeScript state model for `WaitDagPhysicsStudioCard.tsx`:
 *   - Non-interrupting parallel `WaitDAG` timers (`1..=900 s`, max `32` active)
 *   - `Black-Hole v7.1` `M/G/1` utilization (`rho < 0.8`), 4-bucket KV accounting,
 *     and `FLM-05` `1 GiB` free OS RAM floor
 *   - `NTI-69` raw-action-first approval card check
 * Security: zero DOM/network/shell usage (`CCR-1`, `CCR-5`, `CWE-79`).
 */

export const MAX_WAIT_TIMER_SECS = 900;
export const MAX_PARALLEL_TIMERS = 32;
export const RHO_LOAD_SHED_THRESHOLD = 0.8;
export const MIN_FREE_OS_RAM_MIB = 1024;
export const NVME_MIN_BUFFER_GIB = 16;

export interface WaitTimerLane {
  timerId: string;
  label: string;
  durationSecs: number;
  remainingSecs: number;
  wakeOn: string[];
  active: boolean;
}

export interface WaitSubtaskLane {
  subtaskId: string;
  kind: "dag_route" | "p2p_map_merge";
  priority: number;
  blockedByTimers: string[];
  interruptsForeground: boolean;
  completed: boolean;
}

export interface FourBucketKv {
  weights: number;
  ssm: number;
  hotKv: number;
  coldSsd: number;
}

export function validateNewWaitTimer(
  existing: WaitTimerLane[],
  durationSecs: number,
  label: string,
): { ok: true } | { ok: false; error: string } {
  if (!label.trim()) return { ok: false, error: "label_required" };
  if (!Number.isFinite(durationSecs) || durationSecs < 1) {
    return { ok: false, error: "duration_must_be_positive" };
  }
  if (durationSecs > MAX_WAIT_TIMER_SECS) {
    return { ok: false, error: "duration_exceeds_max_900s" };
  }
  const activeCount = existing.filter((t) => t.active).length;
  if (activeCount >= MAX_PARALLEL_TIMERS) {
    return { ok: false, error: "parallel_timer_limit_exceeded_32" };
  }
  return { ok: true };
}

export function selectNonInterruptingSubtask(
  timers: WaitTimerLane[],
  subtasks: WaitSubtaskLane[],
): { selectedId: string | null; skippedInterrupting: number } {
  const activeIds = new Set(timers.filter((t) => t.active).map((t) => t.timerId));
  let skippedInterrupting = 0;
  let best: WaitSubtaskLane | null = null;
  for (const s of subtasks) {
    if (s.completed) continue;
    if (s.blockedByTimers.some((tid) => activeIds.has(tid))) continue;
    if (s.interruptsForeground) {
      skippedInterrupting += 1;
      continue;
    }
    if (
      !best ||
      s.priority > best.priority ||
      (s.priority === best.priority && s.subtaskId < best.subtaskId)
    ) {
      best = s;
    }
  }
  return { selectedId: best ? best.subtaskId : null, skippedInterrupting };
}

export function fireWakeEvent(timers: WaitTimerLane[], eventId: string): WaitTimerLane[] {
  const trimmed = eventId.trim();
  if (!trimmed) return timers;
  return timers.map((t) =>
    t.active && t.wakeOn.includes(trimmed) ? { ...t, active: false, remainingSecs: 0 } : t,
  );
}

export function evaluateSquareGateHud(input: {
  rho: number;
  cs2: number;
  freeRamMib: number;
  nvmeFreeGib: number;
  kv: FourBucketKv;
  loopCounts: number[];
}) {
  const totalKvBytes = input.kv.weights + input.kv.ssm + input.kv.hotKv + input.kv.coldSsd;
  const loadShed429 = input.rho >= RHO_LOAD_SHED_THRESHOLD;
  const flm05Paused = input.freeRamMib < MIN_FREE_OS_RAM_MIB;
  const nvmeThrottle = input.nvmeFreeGib < NVME_MIN_BUFFER_GIB;
  const kPoolHomogeneous =
    input.loopCounts.length === 0 || input.loopCounts.every((k) => k === input.loopCounts[0]);
  const waitMultiplier =
    input.rho >= 0 && input.rho < 1 ? 0.5 * (1 + input.cs2) * (input.rho / (1 - input.rho)) : Infinity;
  return {
    totalKvBytes,
    loadShed429,
    flm05Paused,
    nvmeThrottle,
    kPoolHomogeneous,
    waitMultiplier,
  };
}

export function validateNti69Preview(card: {
  rawAction: string;
  rawActionFirst: boolean;
  modelSummaryLabel: string;
  expiresAtEpochS: number;
  nowEpochS: number;
}): { ok: true } | { ok: false; error: string } {
  if (!card.rawActionFirst) return { ok: false, error: "raw_action_must_be_displayed_first" };
  if (card.modelSummaryLabel !== "untrusted_model_summary") {
    return { ok: false, error: "model_summary_must_be_labeled_untrusted" };
  }
  if (!card.rawAction.trim()) return { ok: false, error: "empty_raw_action" };
  if (card.nowEpochS >= card.expiresAtEpochS) return { ok: false, error: "approval_expired" };
  return { ok: true };
}

/** What the runtime answers to `nexus_wait_dag_step`, reduced to the values the card shows. */
export interface LiveWaitDagView {
  activeTimers: number;
  nextSubtaskId: string | null;
  skippedInterrupting: number;
}

/**
 * Reads the answer of `POST /v1/nexus/waits/mcp-call`: `{ok, result: {dispatch: {...}}}`.
 *
 * @param body the parsed answer, untrusted shape.
 * @returns the values, or null when any of them is missing or of the wrong type.
 *
 * Security: a field that is not there must not be shown as zero or "idle" (CWE-754, NIST SI-10).
 */
export function readWaitDagDispatch(body: unknown): LiveWaitDagView | null {
  const dispatch = (body as { result?: { dispatch?: Record<string, unknown> } } | null)?.result?.dispatch;
  if (!dispatch) return null;
  const { active_timer_ids: ids, selected_subtask_id: next, skipped_interrupting: skipped } = dispatch;
  if (!Array.isArray(ids) || typeof skipped !== "number") return null;
  if (next !== null && typeof next !== "string") return null;
  return { activeTimers: ids.length, nextSubtaskId: next, skippedInterrupting: skipped };
}
