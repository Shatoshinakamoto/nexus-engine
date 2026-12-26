/**
 * File: claude-ui/src/bridge/needs-you-types.ts
 * Purpose: the answer of `develop.act needsYou` (SHP-19, core/src/needs_you.rs).
 * Security: types only. Titles and details may come from models: show them as text (CWE-79).
 */

export interface NeedsRow {
  /** `<kind>:<id>`. */
  key: string;
  /** The computer it comes from; "" = this one. */
  machine: string;
  state: "waiting" | "running" | "done";
  kind: "decision" | "question" | "blocker" | "rule" | "memory" | "held" | "automation" | "thread" | "tests";
  projectId: string;
  threadId: string;
  title: string;
  detail: string;
  at: number;
  options: string[];
  recommended: number | null;
  asks: boolean;
  snoozed: boolean;
}

export interface NeedsYouList {
  rows: NeedsRow[];
  /** How many rows wait and are not snoozed. */
  waiting: number;
  snoozed: number;
  /** Parts that could not be read, so that an empty list hides nothing. */
  unread: string[];
  /** What a notification may say: a number only. */
  notice: string;
}
