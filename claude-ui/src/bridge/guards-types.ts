/**
 * File: claude-ui/src/bridge/guards-types.ts
 * Purpose: TypeScript shapes of the guard rails in Develop › Coordinator (plan SHP-1 in
 *          docs/roadmap/SHEPRD-CONCEPTS-PLAN.md) as `guards.get` / `guards.act` return them
 *          (claude-rust core/src/guards_bridge.rs).
 * Security: types only; the shell validates every field, and an unlock needs a yes in the app's own dialog.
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

export interface GuardsView {
  ok: true;
  locks: FolderLocks[];
}

export type GuardsAction = "unlock";
/** `declined` is set when the person said no in the dialog. */
export type GuardsFail = { ok: false; error: string; code?: string; declined?: boolean };
export type GuardsActResult = { ok: true } | GuardsFail;
