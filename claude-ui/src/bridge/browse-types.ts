/**
 * File: claude-ui/src/bridge/browse-types.ts
 * Purpose: types of the browser agent bridge methods (plan NTI-78): `browse.start`, `browse.status`, `browse.stop`,
 *          and (NTI-110) `browse.requests` and `browse.decline` for the runs that an agent asks for.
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
  /** Most minutes of the run, 1 to 60 (15 when left out). */
  maxMinutes?: number;
  /** NTI-134: false turns off the agent's own reading of the site's menu pages before its first step. */
  readMenus?: boolean;
}

/**
 * NTI-110: `browse.start` for a run that an agent asked for. Only the request's id and the person's options travel: the
 * core reads the task and the page from the agent's request, and refuses this form when it carries any of them.
 */
export interface BrowseRequestStart {
  requestId: string;
  model?: string;
  maxSteps?: number;
  maxMinutes?: number;
  readMenus?: boolean;
}

/** NTI-110: one request of an agent that waits for the person (its texts are the agent's words: untrusted). */
export interface BrowseAgentRequest {
  id: string;
  task: string;
  startUrl: string;
  /** Milliseconds since 1970; the request is dropped then. */
  expiresAt: number;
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
  /**
   * NTI-156: true when the run did not finish and `answer` is what the model made of the pages opened until then
   * (absent from older programs).
   */
  late_answer?: boolean;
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
  /** NTI-110: true when an agent asked for this run (absent from older cores). */
  byAgent?: boolean;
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
/** `enabled` is the setting "Agents may ask for browser runs". */
export type BrowseRequestsResult = { ok: true; enabled: boolean; requests: BrowseAgentRequest[] } | BrowseFail;
export type BrowseDeclineResult = { ok: true } | BrowseFail;
