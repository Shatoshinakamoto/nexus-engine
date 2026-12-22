/**
 * File: claude-ui/src/bridge/browse-types.ts
 * Purpose: types of the browser agent bridge methods (plan NTI-78): `browse.start`, `browse.status`, `browse.stop`.
 *          The core (claude-rust/core/src/browse_bridge.rs) starts `nexus-browse --approval-pipe` only after the
 *          person's "Start" in a native dialog, and shows every risky action in its own native dialog.
 * Inputs/outputs: type declarations only.
 * Security: the report's text (actions, URLs, the answer) comes from web pages and the model, so it is untrusted
 *           and must render as React text only (CWE-79, CWE-601). The window has no method that approves anything.
 * Dependencies: none.
 */

/** A private-address exception for one listed site (a dev server on this computer or the home network). */
export interface BrowsePrivate {
  host: string;
  address: string;
}

/** What `browse.start` sends; the core checks every field again. */
export interface BrowseStartRequest {
  task: string;
  hosts: string[];
  startUrl?: string;
  allowHttp?: boolean;
  private?: BrowsePrivate[];
  model?: string;
  maxSteps?: number;
  /** NTI-134: false turns off the agent's own reading of the site's menu pages before its first step. */
  readMenus?: boolean;
}

/** One step of the agent's report (nexus-proxy browser_agent::StepLog). `approval` is [kind, allowed]. */
export interface BrowseStep {
  n: number;
  action: string;
  outcome: string;
  approval: [string, boolean] | null;
  url: string;
  blocked_writes: string[];
}

/** The agent's run report (nexus-proxy browser_agent::RunReport). It never repeats the task, which may hold a password. */
export interface BrowseReport {
  answer: string | null;
  stop: string;
  steps: BrowseStep[];
  seconds: number;
  approvals_asked: number;
  approvals_granted: number;
  writes_passed: string[];
  popups_closed: number;
  downloads: [string, number, string][];
  /** NTI-134: the pages the agent read by itself before its first step, as paths (absent from older programs). */
  scouted?: string[];
  /** NTI-134: whether a site map was shown to the model. */
  scout_map?: boolean;
  /** NTI-134: the page the agent pointed the model to, when one page matched the task clearly. */
  scout_best?: string | null;
  /** NTI-134: what those pages tried to send by themselves; the browser refused every one. */
  scout_blocked_writes?: string[];
}

/** Run states: the start dialog is open, the agent works, or the run ended. */
export type BrowseState = "asking" | "running" | "done" | "failed" | "stopped" | "declined";

/** The current or last run, as the core keeps it. */
export interface BrowseRun {
  id: string;
  state: BrowseState;
  task: string;
  hosts: string[];
  model: string;
  startedAt: number;
  approvalsAsked: number;
  approvalsAllowed: number;
  report: BrowseReport | null;
  error: string | null;
}

export interface BrowseFail {
  ok: false;
  error: string;
  code?: string;
  declined?: boolean;
}

export type BrowseStartResult = { ok: true; run: BrowseRun } | BrowseFail;
export type BrowseStatusResult = { ok: true; run: BrowseRun | null } | BrowseFail;
export type BrowseStopResult = { ok: true } | BrowseFail;
