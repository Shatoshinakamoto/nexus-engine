/**
 * File: claude-ui/src/bridge/roster-types.ts
 * Purpose: types of the Agents library bridge method `roster.get` (plan NTI-56, docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
 *          Shapes mirror claude-rust core/src/roster_bridge.rs.
 * Security: every string comes from an imported third-party roster (already cleaned of control characters by the core);
 *           the UI renders them as React text only (CWE-79). `toolsRequested` is display-only: it is never granted.
 */

export interface RosterDivision {
  label: string;
  icon: string;
  color: string;
  count: number;
}

export interface RosterAgent {
  slug: string;
  division: string;
  name: string;
  description: string;
  emoji: string;
  flagged: boolean;
}

export interface RosterList {
  ok: true;
  upstream: string;
  divisions: Record<string, RosterDivision>;
  agents: RosterAgent[];
}

export interface RosterProfile {
  slug: string;
  division: string;
  group: string;
  name: string;
  description: string;
  vibe: string;
  emoji: string;
  source: string;
  sha256: string;
  flags: string[];
  toolsRequested: string[];
  adviceNote: boolean;
  persona: string;
  /** The persona exactly as `nexus --agent SLUG` sends it: labelled reference text that cannot grant anything. */
  wrapped: string;
  command: string;
}

export interface RosterProfileView {
  ok: true;
  profile: RosterProfile;
}

export interface RosterFail {
  ok: false;
  error: string;
  code: string;
}
