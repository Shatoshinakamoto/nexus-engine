/**
 * File: claude-ui/src/bridge/guards-types.ts
 * Purpose: TypeScript shapes of the guard rails in Develop › Coordinator (plan SHP-1, SHP-14 in
 *          docs/roadmap/SHEPRD-CONCEPTS-PLAN.md) as `guards.get` / `guards.act` return them
 *          (claude-rust core/src/guards_bridge.rs).
 * Security: types only; the shell validates every field, and an unlock and more budget need a yes in the app's
 *           own dialog.
 */

/** One held path. Times are Unix milliseconds. An empty path is the whole folder. */
export interface PathLease {
  id: string;
  path: string;
  /** `person`, `th_…` (a Develop thread) or `run_…` (one nexus run). */
  holder: string;
  note: string;
  since: number;
  until: number;
}

/** One place in the queue. */
export interface PathWaiter {
  holder: string;
  note: string;
  paths: string[];
  since: number;
  position: number;
  /** Who holds it back, in words. */
  why: string;
}

/** The lock table of one project folder; `error` when it cannot be read (then nothing is written there). */
export interface FolderLocks {
  folder: string;
  leases: PathLease[];
  waiters: PathWaiter[];
  error?: string;
}

/** Turns (model calls), tokens and seconds of model time; an absent one is not limited. */
export interface BudgetLimits {
  turns?: number;
  tokens?: number;
  seconds?: number;
}

/** One budget. Everything that a budgeted run starts spends from the same one. */
export interface TaskBudget {
  id: string;
  label: string;
  projectId: string | null;
  state: "active" | "paused" | "closed";
  limits: BudgetLimits;
  /** `estimated` is the part of `tokens` that no server reported. */
  used: { turns: number; tokens: number; estimated: number; seconds: number };
  /** Calls that are running now. */
  inFlight: number;
  spenders: { by: string; turns: number; tokens: number }[];
  /** Why it gives no more calls, or null. */
  stopped: string | null;
  created: number;
  updated: number;
}

export interface GuardsView {
  ok: true;
  locks: FolderLocks[];
  budgets: TaskBudget[];
  /** Set when the ledger cannot be read; then budgeted runs do not start. */
  budgetsError?: string;
}

export type GuardsAction = "unlock" | "budgetPause" | "budgetResume" | "budgetExtend";
/** `declined` is set when the person said no in the dialog. */
export type GuardsFail = { ok: false; error: string; code?: string; declined?: boolean };
export type GuardsActResult = { ok: true } | GuardsFail;
