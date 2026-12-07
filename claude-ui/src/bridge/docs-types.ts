/**
 * File: claude-ui/src/bridge/docs-types.ts
 * Purpose: types of the documenter bridge methods `docs.get` / `docs.act` (plan DOC-10,
 *          docs/roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md). Shapes mirror claude-rust core/src/docs_kit.rs.
 * Security: every string here comes from an untrusted project folder (already cleaned of control/bidi characters by
 *           the core); the UI renders them as React text only (CWE-79).
 */

export type DocsAction = "settingsSet" | "scaffold" | "index" | "changesPreview" | "changesWrite" | "memoryVerify";

export interface DocsFinding {
  id: string;
  severity: "error" | "warn" | "info";
  path: string;
  line: number;
  message: string;
}

export interface DocsRoadmapRow {
  id: string;
  state: "done" | "partial" | "open" | "deferred" | "unmarked";
  source: string;
  line: number;
  text: string;
}

export interface DocsSettings {
  schema: "nexus-docs-settings/1";
  enabled: boolean;
  docsDir: string;
  historyDir: string;
  privacy: "public" | "private";
  autoDraft: boolean;
  summaryDays: number;
}

export interface DocsChangelogSection {
  date: string | null;
  title: string;
  items: Record<string, number>;
  evidenceLinks: number;
}

export interface DocsSummary {
  title: string;
  about: string;
  date: string;
  windowDays: number;
  since: string;
  coverage: Record<string, number | boolean>;
  changelog: { present: boolean; sectionsInWindow?: number; sections?: DocsChangelogSection[] };
  runs: DocsRuns;
  security: { present: boolean; entries?: number; acceptedRisks?: number; drafts?: number; latest?: string | null };
  roadmap: { sources: number; totals: Record<string, number>; donePercent: number; goals: number; ids: number };
  findings: Record<string, number>;
}

export interface DocsRuns {
  present: boolean;
  runs?: number;
  first?: string;
  last?: string;
  verdicts?: Record<string, number>;
  topAreas?: { area: string; runs: number }[];
  latestFailedOrPartial?: { run: string; date: string; verdict: string; summary: string }[];
}

export interface DocsView {
  ok: true;
  summary: DocsSummary;
  summaryMarkdown: string;
  /** DOC-12: prompt for an optional model-written overview (summary fenced as data); sent only on the person's click. */
  modelPrompt: string;
  findings: DocsFinding[];
  findingCount: number;
  roadmap: {
    index: string | null;
    totals: Record<string, number>;
    donePercent: number;
    ids: DocsRoadmapRow[];
    goals: DocsRoadmapRow[];
    sources: { source: string; category: string; entries: number }[];
    problems: string[];
  };
  runs: DocsRuns;
  settings: DocsSettings;
}

export interface DocsFail {
  ok: false;
  error: string;
  code?: string;
}

export type DocsActResult = { ok: true; value: Record<string, unknown> } | DocsFail;
