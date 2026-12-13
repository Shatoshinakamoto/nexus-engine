/**
 * File: claude-ui/src/bridge/audit-types.ts
 * Purpose: types of the auditor bridge method `quality.plan` (plan QAH-4, docs/roadmap/QUALITY-HUB-PLAN.md). Shapes
 *          mirror claude-rust core/src/audit_kit.rs (schema nexus-audit-plan/1).
 * Security: folder names come from an untrusted folder (cleaned by the core); commands and links are catalog
 *           constants. The UI renders everything as React text (CWE-79) and opens only allow-listed hosts.
 */

export type AuditKind = "security" | "optimize" | "latency";
export const AUDIT_KINDS: readonly AuditKind[] = ["security", "optimize", "latency"];

export interface AuditStack {
  id: string;
  name: string;
  /** Relative folders holding a marker ("" = the root). */
  dirs: string[];
  markers: string[];
}

export interface AuditTool {
  id: string;
  kind: AuditKind;
  stack: string;
  name: string;
  /** Develop check name: `Audit · <Kind> · <name>`. */
  checkName: string;
  argv: string[];
  workdir: string;
  purpose: string;
  homepage: string;
  needsNetwork: boolean;
  /** A file with the program's name is on PATH (it was not run). */
  installed: boolean;
  /** SARIF report file the command writes in its work folder, or "" (plan QAH-9). */
  report: string;
}

export interface SarifFinding {
  level: "error" | "warning" | "note" | "none";
  rule: string;
  /** For example "CWE-78". */
  cwe: string[];
  file: string;
  line: number;
  message: string;
}

export interface ToolFindings {
  checkName: string;
  tool: string;
  report: string;
  present: boolean;
  modifiedMs: number;
  findings: SarifFinding[];
  truncated: boolean;
  error: string;
}

export interface AuditFindings {
  ok: true;
  schema: "nexus-audit-findings/1";
  total: number;
  reports: ToolFindings[];
}

export interface AuditRef {
  kind: AuditKind;
  stack: string;
  title: string;
  url: string;
}

export interface AuditKindPlan {
  label: string;
  tools: AuditTool[];
  references: AuditRef[];
  prompt: string;
}

export interface AuditPlan {
  ok: true;
  schema: "nexus-audit-plan/1";
  folder: string;
  detection: { stacks: AuditStack[]; languages: Record<string, number>; files: number; truncated: boolean };
  kinds: Record<AuditKind, AuditKindPlan>;
}

/** `quality.head` (plan QAH-15/16): current commit (null when not a plain git checkout) and the .gitignore state. */
export interface AuditHead {
  ok: true;
  head: string | null;
  /** NTI-38: the branch name from `.git/HEAD` (null when detached or not a plain checkout); shown in the chat footer. */
  branch?: string | null;
  gitignored: boolean;
}

/** `quality.gitignore` (plan QAH-16): `added` false means the line was already there. */
export interface AuditGitignore {
  ok: true;
  added: boolean;
}

export interface AuditFail {
  ok: false;
  error: string;
  code: string;
}
