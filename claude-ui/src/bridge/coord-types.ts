/**
 * File: claude-ui/src/bridge/coord-types.ts
 * Purpose: TypeScript shapes of the coordinator store (claude-rust core/src/coord.rs) as `coord.get` / `coord.act`
 *          return them. Coordinator workflows, owner request 2026-12-07, plan CWF-9 in
 *          docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md.
 * Security: types only; the shell validates every field and the window always acts as the person.
 */

export type CoordRole = "coordinator" | "worker";
export type CoordStatus = "working" | "waiting" | "blocked" | "review" | "done";
export type CoordTrust = "person" | "model" | "system";

/** Queue priority, highest first (SHP-17). */
export type CoordClass = "human" | "agent" | "automation";

export interface CoordRoleRec {
  threadId: string;
  projectId: string;
  role: CoordRole;
  title: string;
  /** "remote agent" when the title came over MCP. */
  titleOrigin?: string;
  status: CoordStatus;
  waitingOn: string;
  progress: { text: string; state: "todo" | "doing" | "done" }[];
  updatedAt: number;
}

export interface CoordMessage {
  id: string;
  projectId: string;
  from: string;
  to: string;
  kind: "note" | "relay" | "turn" | "handoff" | "directive" | "decision" | "lease-expired" | "moved-aside" | "stopped" | "progress" | "result" | "blocker" | "question";
  trust: CoordTrust;
  text: string;
  cites: { messageId: string; text: string; at: number }[];
  relayedBy?: string | null;
  origin?: string | null;
  at: number;
  deliveredAt?: number | null;
}

export interface CoordResource {
  id: string;
  projectId: string;
  name: string;
  capacity: number;
  leaseSecs: number;
  order: "fifo" | "fair" | "manual";
  backfill: boolean;
  /** Opt-in: when the person joins and does not fit, agents and automation make room at once (SHP-17). */
  takeover?: boolean;
  /** True after "Stop everyone" until the person resumes. */
  paused?: boolean;
  /** How often each thread was moved aside by the person. */
  movedAside?: [string, number][];
  /** `threadId` is "person" for the person; a missing `class` is an agent (files from before SHP-17). */
  holders: { id?: string; threadId: string; class?: CoordClass; units: number; note: string; since: number; until: number }[];
  queue: { threadId: string; class?: CoordClass; front?: boolean; units: number; note: string; joinedAt: number; skipped: number }[];
  heldMs: [string, number][];
  createdAt: number;
}

export interface CoordRule {
  id: string;
  projectId: string;
  text: string;
  quote: string;
  saidAt: number;
  status: "active" | "suggested" | "retired";
  addedBy: string;
  /** "remote agent" when the suggestion came over MCP. */
  origin?: string;
}

export interface CoordDecision {
  id: string;
  projectId: string;
  threadId: string;
  question: string;
  options: { label: string; consequence: string }[];
  recommended: number;
  reason: string;
  reversible: boolean;
  status: "open" | "answered" | "auto" | "withdrawn";
  chosen?: number | null;
  at: number;
  answeredAt?: number | null;
}

export interface CoordMemoryDoc {
  projectId: string;
  name: string;
  description: string;
  body: string;
  updatedAt: number;
  updatedBy: string;
}

export interface CoordSettings {
  projectId: string;
  autoDecide: boolean;
  copyCoordinator: boolean;
  /** CWF-12: progress replies a thread may send the person before it writes again (0 = off, default 2). */
  replyBudget?: number;
}

export interface CoordView {
  version: number;
  rev: number;
  roles: CoordRoleRec[];
  messages: CoordMessage[];
  resources: CoordResource[];
  rules: CoordRule[];
  decisions: CoordDecision[];
  memory: CoordMemoryDoc[];
  /** Notes that an outside agent sent. No model sees them before `memoryAccept`, which needs the `hash` (FQK-7). */
  proposedMemory?: (CoordMemoryDoc & { hash: string })[];
  settings: CoordSettings[];
  log: { at: number; who: string; text: string }[];
  /** CWF-8: undelivered messages per thread of the project (counts only). */
  unread?: Record<string, number>;
}

/** CWF-8: what `inbox` returns: the messages, the trust-labelled text for the model, and how many are left. */
export interface CoordInbox {
  messages: CoordMessage[];
  rendered: string;
  more: number;
}

export type CoordAction =
  | "roleSet"
  | "statusSet"
  | "send"
  | "relay"
  | "personSay"
  | "inbox"
  | "resourceCreate"
  | "resourceRemove"
  | "resourceSet"
  | "resourceStop"
  | "resourceResume"
  | "queueJoin"
  | "queueLeave"
  | "queueOrder"
  | "release"
  | "renew"
  | "ruleAdd"
  | "ruleSuggest"
  | "ruleAccept"
  | "ruleRetire"
  | "decisionAsk"
  | "decisionAnswer"
  | "decisionWithdraw"
  | "directivePost"
  | "settingsSet"
  | "memoryWrite"
  | "memoryRemove"
  | "memoryAccept"
  | "memoryDecline";

export type CoordFail = { ok: false; error: string; code?: string };
export type CoordActResult = { ok: true; value?: unknown; rev?: number } | CoordFail;
