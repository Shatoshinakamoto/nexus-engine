/**
 * File: claude-ui/src/bridge/a2a-types.ts
 * Purpose: types of the A2A desktop entries (Develop › Agents & swarm › Outside agents): bridge methods `a2a.list`,
 *          `a2a.agent`, `a2a.directory`, `a2a.task`. Shapes mirror claude-rust core/src/a2a_bridge.rs.
 * Security (NIST SI-10, SC-7): card names, member names and addresses and all task text come from outside agents: the core cleans them
 *           and marks them untrusted; the UI renders them as React text only (CWE-79, OWASP LLM01). Token values never
 *           appear here, only the names of NEXUS_A2A_TOKEN_* variables (CWE-522).
 */

export interface A2AFail {
  ok: false;
  error: string;
  code: string;
}

export interface A2AAgentView {
  name: string;
  cardUrl: string;
  /** First 16 hex digits of the pinned Ed25519 card key. */
  keyStart: string;
  tokenEnv: string | null;
}

export interface A2AList {
  ok: true;
  enabled: boolean;
  switch: string;
  agents: A2AAgentView[];
  max: number;
}

export interface A2AAgentsResult {
  ok: true;
  agents: A2AAgentView[];
  /** Untrusted: the added card's own name. */
  cardName?: string;
}

export interface A2AMember {
  id: string;
  /** Untrusted. */
  name: string;
  /** Untrusted. */
  cardUrl: string;
  /** The listed Ed25519 key, 64 hex digits. */
  key: string;
}

export interface A2ADirectory {
  ok: true;
  hub: string;
  members: A2AMember[];
}

export interface A2AQuestion {
  approvalId: string;
  tool: string;
  access: string;
  arguments: string;
  argumentsSha256: string;
  expiresAt: string;
}

export interface A2ATaskView {
  id: string;
  state: string;
  /** Untrusted remote text, cleaned of control characters. */
  text: string;
  question: A2AQuestion | null;
  untrusted: true;
  agent: string;
}

export type A2AAgentAction =
  | { action: "add"; name: string; cardUrl: string; key: string; tokenEnv?: string }
  | { action: "remove"; name: string }
  | { action: "adopt"; hub: string; memberId: string; name: string; tokenEnv?: string };

export type A2ATaskAction =
  | { action: "send"; agent: string; text: string }
  | { action: "get" | "cancel"; agent: string; taskId: string }
  | { action: "approve" | "reject"; agent: string; taskId: string; approvalId: string; argumentsSha256: string };
