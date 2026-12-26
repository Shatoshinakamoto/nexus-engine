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

/** The agent's run report (nexus-proxy browser_agent::RunReport). */
export interface BrowseReport {
  task: string;
  answer: string | null;
  stop: string;
  steps: BrowseStep[];
  seconds: number;
  approvals_asked: number;
  approvals_granted: number;
  writes_passed: string[];
  popups_closed: number;
  downloads: [string, number, string][];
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

/**
 * `browse.pick` (SHP-7): one step of pointing at a web page. The core asks in a native dialog before `start` opens a page
 * and cleans all page text; nothing here clicks or types on the page.
 */
export type PagePickRequest =
  | { op: "start" | "open"; url: string }
  | { op: "view" | "stop" }
  | { op: "scroll"; dy: number }
  | { op: "point"; x: number; y: number }
  | { op: "region"; x: number; y: number; w: number; h: number }
  | { op: "prompt"; items: { id: number; note: string }[] };

/** The page as a picture (JPEG, base64). `result`: what a page of this computer offers the agent. */
export interface PageView {
  url: string;
  title: string;
  image: string;
  width: number;
  height: number;
  scrollY: number;
  pageHeight: number;
  result: { id: number; summary: string; data: string } | null;
}

/** A picked element. `crop`: its picture (PNG, base64). All text comes from the page. */
export interface PagePick {
  id: number;
  url: string;
  selector: string;
  tag: string;
  role: string;
  name: string;
  text: string;
  html: string;
  rect: { x: number; y: number; w: number; h: number };
  crop: string;
}

export type PagePickResult = { ok: true; view?: PageView; pick?: PagePick; prompt?: string } | BrowseFail;
