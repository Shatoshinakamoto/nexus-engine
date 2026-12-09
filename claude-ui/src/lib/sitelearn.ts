/**
 * File: claude-ui/src/lib/sitelearn.ts
 * Purpose: Pure helpers for the "Learned sites" card (components/LearnedSites.tsx, SL-1 in
 *          docs/features/site-learning.md): the exact `sitesOp` / `sitesSettingsSet` request bodies, the same
 *          requester and refresh rules the runtime applies, and readable labels for site states and times, so the
 *          window refuses bad input before a request is built and tests can check bodies without a runtime.
 * Inputs: text the person typed. Outputs: request bodies or a readable problem; display strings.
 * Security: allow-lists mirror crates/nexus-sitelearn (requester `[A-Za-z0-9_.@-]{1,64}`, refresh 1..=365 days,
 *           https/http links only, no credentials in links; CWE-20, CWE-522). The window never opens a link; the
 *           runtime checks everything again, including the SSRF rules (CWE-918). Settings bodies carry only the
 *           window-safe keys (CWE-915); the bridge drops anything else too.
 * Dependencies: lib/catdb.ts (database name and category rules).
 */

import { dbNameProblem, normalizeCategory } from "./catdb";

const REQUESTER = /^[A-Za-z0-9_.@-]{1,64}$/;
const LINK = /^https?:\/\/[^\s@/]+(\/[^\s]*)?$/i;

/** A learned-site row as `GET /v1/nexus/catdb/sites` returns it. */
export interface SiteRow {
  id: number;
  seed_url: string;
  scope: string;
  catdb: string;
  category: string;
  requested_by: string;
  last_completed_at: number | null;
  refresh_days: number;
  next_refresh_at: number | null;
  auto_refresh: boolean;
  status: string;
  max_pages: number;
  generation: number;
  pages_learned: number;
  queued: number;
  last_error: string | null;
  origin?: string | null;
}

/** `learn` body, or a problem. */
export function learnBody(
  url: string,
  catdb: string,
  requestedBy: string,
  opts: { category?: string; wholeHost?: boolean; refreshDays?: number; maxPages?: number } = {},
): { body: Record<string, unknown> } | { problem: string } {
  const u = url.trim();
  if (!LINK.test(u) || u.length > 2048) return { problem: "Use an https link (no user name or password in it)." };
  if (dbNameProblem(catdb)) return { problem: "Choose a category database first." };
  const by = requestedBy.trim() || "desktop";
  if (!REQUESTER.test(by)) return { problem: "Requester: 1-64 letters, digits, _ . @ or -." };
  const learn: Record<string, unknown> = { url: u, requested_by: by, catdb };
  if (opts.category && opts.category.trim()) {
    const c = normalizeCategory(opts.category);
    if (!c) return { problem: "Category: up to 6 levels like web/docs, each 1-48 lowercase letters, digits, _ or -." };
    learn.category = c;
  }
  if (opts.wholeHost) learn.whole_host = true;
  if (opts.refreshDays !== undefined) {
    const p = refreshProblem(opts.refreshDays);
    if (p) return { problem: p };
    learn.refresh_days = opts.refreshDays;
  }
  if (opts.maxPages !== undefined) {
    if (!Number.isInteger(opts.maxPages) || opts.maxPages < 1 || opts.maxPages > 20000) return { problem: "Pages: 1 to 20,000." };
    learn.max_pages = opts.maxPages;
  }
  return { body: { op: "learn", learn } };
}

/** A readable problem with a refresh window, or null. */
export function refreshProblem(days: number): string | null {
  return Number.isInteger(days) && days >= 1 && days <= 365 ? null : "Refresh window: 1 to 365 days.";
}

/** `set_refresh` body, or a problem. */
export function setRefreshBody(siteId: number, days: number, autoRefresh: boolean): { body: Record<string, unknown> } | { problem: string } {
  const p = refreshProblem(days);
  if (p) return { problem: p };
  if (!Number.isInteger(siteId) || siteId < 1) return { problem: "Unknown site." };
  return { body: { op: "set_refresh", site_id: siteId, refresh_days: days, auto_refresh: autoRefresh } };
}

/** Window-safe settings body (only these keys exist on the runtime's merge route). */
export function settingsBody(s: { enabled?: boolean; refresh_days?: number; auto_refresh?: boolean; use_sitemaps?: boolean }): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (typeof s.enabled === "boolean") out.enabled = s.enabled;
  if (s.refresh_days !== undefined && refreshProblem(s.refresh_days) === null) out.refresh_days = s.refresh_days;
  if (typeof s.auto_refresh === "boolean") out.auto_refresh = s.auto_refresh;
  if (typeof s.use_sitemaps === "boolean") out.use_sitemaps = s.use_sitemaps;
  return out;
}

/** Plain-words label and badge tone for a site state. */
export function statusLabel(status: string): { label: string; tone: "ok" | "warn" | "danger" | "neutral" | "accent" } {
  switch (status) {
    case "crawling":
      return { label: "Learning", tone: "accent" };
    case "idle":
      return { label: "Learned", tone: "ok" };
    case "failed":
      return { label: "Learned nothing (will retry)", tone: "danger" };
    case "paused":
      return { label: "Paused", tone: "warn" };
    case "blocked":
      return { label: "Blocked by the site", tone: "danger" };
    default:
      return { label: status, tone: "neutral" };
  }
}

/** "in 3 days" / "2 hours ago" / "now" for a ms timestamp, relative to `now`. */
export function relTime(ms: number | null | undefined, now = Date.now()): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "never";
  const d = ms - now;
  const a = Math.abs(d);
  const unit = a >= 86_400_000 ? ["day", 86_400_000] : a >= 3_600_000 ? ["hour", 3_600_000] : a >= 60_000 ? ["minute", 60_000] : null;
  if (!unit) return "now";
  const n = Math.round(a / (unit[1] as number));
  const txt = `${n} ${unit[0]}${n === 1 ? "" : "s"}`;
  return d > 0 ? `in ${txt}` : `${txt} ago`;
}
