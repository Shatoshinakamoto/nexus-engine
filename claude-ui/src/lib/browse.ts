/**
 * File: claude-ui/src/lib/browse.ts
 * Purpose: pure helpers of the Tools › Browser agent panel (plan NTI-78): turn the person's typing (task, sites, start
 *          page, private addresses) into a `browse.start` request, and turn a run report into rows to show; for a run
 *          that an agent asks for (NTI-110), the start request with the person's options only.
 * Inputs: form text typed by the person; run reports from the core (page- and model-derived text, untrusted).
 * Outputs: a checked request or a plain-words problem; view rows.
 * Security:
 *   - The same allow-list rules as the core (claude-rust/core/src/browse_bridge.rs check_start), checked here only to
 *     give early, friendly errors; the core checks again and is the only enforcement (CWE-20, ASVS V5.1).
 *   - Sites are host names only (no IP literals, no ports, no schemes), so a typed entry cannot open an address range
 *     (CWE-918). Private addresses belong to an exact listed site.
 *   - No RegExp is built from input (CWE-1333); every text is length-capped before it is parsed (CWE-400).
 *   - Rows keep report text as plain strings; the panel renders them as React text, never as HTML or links (CWE-79).
 * Dependencies: bridge/browse-types.ts.
 */

import type { BrowseReport, BrowseRequestStart, BrowseStartRequest, BrowseState } from "../bridge/browse-types";

/** The same limit as in the shell, the `nexus-browse` program and the proxy's tool route. */
export const MAX_TASK_CHARS = 4000;
export const MAX_SITES = 8;
export const MAX_PRIVATE = 4;

/**
 * What the panel says before anything is typed where the browser agent cannot run; null where it can. The core refuses
 * the start there too (claude-rust/core/src/browse_bridge.rs).
 * @param platform `platform` of `app.info` ("win32", "linux", "darwin"; empty while it is not known yet).
 */
export function notHere(platform: string): string | null {
  return /^win/i.test(platform)
    ? "The browser agent runs on Linux and macOS for now. On this Windows computer, use the nexus-browse command inside WSL."
    : null;
}

/** A site name as the core accepts it: lower-case DNS name, optional leading `*.`, no port, no address. */
export function validSite(h: string): boolean {
  const name = h.startsWith("*.") ? h.slice(2) : h;
  if (!name || name.length > 253 || !(name.includes(".") || name === "localhost")) return false;
  // An IPv4 literal is all digits and dots; an IPv6 literal has a colon (refused below by the character rule).
  if (name.split(".").every((p) => p !== "" && [...p].every((c) => c >= "0" && c <= "9"))) return false;
  return name.split(".").every(
    (l) =>
      l.length > 0 &&
      l.length <= 63 &&
      !l.startsWith("-") &&
      !l.endsWith("-") &&
      [...l].every((c) => (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c === "-"),
  );
}

/** Splits the sites box (commas, spaces or new lines) into lower-case names, without repeats. */
export function parseSites(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.slice(0, 4000).split(/[\s,]+/)) {
    const h = raw.trim().toLowerCase();
    if (h && !out.includes(h)) out.push(h);
  }
  return out;
}

/** Whether a host is covered by a listed site (exact, or `*.suffix` for the suffix and its sub-domains). */
export function siteCovers(sites: string[], host: string): boolean {
  return sites.some((s) => (s.startsWith("*.") ? host === s.slice(2) || host.endsWith(`.${s.slice(2)}`) : host === s));
}

/** The form as typed. */
export interface BrowseForm {
  task: string;
  sites: string;
  startUrl: string;
  allowHttp: boolean;
  /** One `host=ip:port` per line. */
  privateLines: string;
  model: string;
  maxSteps: number;
  maxMinutes: number;
  /** NTI-134: let the agent read the site's menu pages itself first (finds pages behind menus). */
  readMenus: boolean;
}

/** Builds the `browse.start` request, or says what to fix. */
export function startRequest(f: BrowseForm): { ok: true; req: BrowseStartRequest } | { ok: false; error: string } {
  const task = f.task.trim();
  if (!task || task.length > MAX_TASK_CHARS) return { ok: false, error: "Describe the task in 1 to 4,000 characters." };
  const hosts = parseSites(f.sites);
  if (hosts.length === 0 || hosts.length > MAX_SITES) return { ok: false, error: "List 1 to 8 sites the agent may visit." };
  const badSite = hosts.find((h) => !validSite(h));
  if (badSite) return { ok: false, error: `"${badSite.slice(0, 80)}" is not a site name. Use names like example.com or *.example.com.` };
  const req: BrowseStartRequest = { task, hosts };
  const start = f.startUrl.trim().slice(0, 2048);
  if (start) {
    let u: URL;
    try {
      u = new URL(start);
    } catch {
      return { ok: false, error: "The start page must be a full address (https://...)." };
    }
    const schemeOk = u.protocol === "https:" || (f.allowHttp && u.protocol === "http:");
    if (!schemeOk || u.username || u.password) {
      return { ok: false, error: "The start page must be an https:// address (http:// only with plain http allowed)." };
    }
    if (!siteCovers(hosts, u.hostname.toLowerCase())) return { ok: false, error: "The start page must be on one of the listed sites." };
    req.startUrl = start;
  }
  if (f.allowHttp) req.allowHttp = true;
  const lines = f.privateLines.slice(0, 2000).split("\n").map((l) => l.trim()).filter(Boolean);
  if (lines.length > MAX_PRIVATE) return { ok: false, error: "At most 4 private addresses." };
  if (lines.length) {
    req.private = [];
    for (const l of lines) {
      const eq = l.indexOf("=");
      const host = (eq > 0 ? l.slice(0, eq) : "").trim().toLowerCase();
      const address = (eq > 0 ? l.slice(eq + 1) : "").trim();
      if (!host || !address || host.startsWith("*.") || !hosts.includes(host)) {
        return { ok: false, error: "Write a private address as site=IP:port, for a site on the list (exact name)." };
      }
      req.private.push({ host, address });
    }
  }
  const model = f.model.trim();
  if (model) req.model = model.slice(0, 128);
  if (!Number.isInteger(f.maxSteps) || f.maxSteps < 1 || f.maxSteps > 50) return { ok: false, error: "Steps must be from 1 to 50." };
  req.maxSteps = f.maxSteps;
  if (!Number.isInteger(f.maxMinutes) || f.maxMinutes < 1 || f.maxMinutes > 60) return { ok: false, error: "Minutes must be from 1 to 60." };
  req.maxMinutes = f.maxMinutes;
  // NTI-134: on is the default, so only "off" is sent.
  if (!f.readMenus) req.readMenus = false;
  return { ok: true, req };
}

/** The form's options that also apply to a run an agent asked for (NTI-110). */
export type BrowseOptions = Pick<BrowseForm, "model" | "maxSteps" | "maxMinutes" | "readMenus">;

/**
 * NTI-110: the `browse.start` request for an agent's request: its id and the person's options, never a task or a site
 * (the core reads those from the agent's request, CWE-345). Steps or minutes the form would refuse are left out, so
 * the core's default applies.
 */
export function requestStart(id: string, o: BrowseOptions): BrowseRequestStart {
  const req: BrowseRequestStart = { requestId: id };
  const model = o.model.trim();
  if (model) req.model = model.slice(0, 128);
  if (Number.isInteger(o.maxSteps) && o.maxSteps >= 1 && o.maxSteps <= 50) req.maxSteps = o.maxSteps;
  if (Number.isInteger(o.maxMinutes) && o.maxMinutes >= 1 && o.maxMinutes <= 60) req.maxMinutes = o.maxMinutes;
  if (!o.readMenus) req.readMenus = false;
  return req;
}

/** NTI-110: how long a request still waits, in plain words. */
export function waitsFor(expiresAt: number, now: number): string {
  const min = Math.ceil((expiresAt - now) / 60_000);
  if (!Number.isFinite(min) || min <= 0) return "It has run out.";
  return min === 1 ? "Less than a minute more" : `About ${min} more minutes`;
}

/** Plain-words label and tone of a run state. */
export function stateLabel(s: BrowseState): { label: string; tone: "ok" | "warn" | "danger" | "neutral" } {
  switch (s) {
    case "asking":
      return { label: "Waiting for your Start", tone: "warn" };
    case "running":
      return { label: "Working", tone: "warn" };
    case "done":
      return { label: "Finished", tone: "ok" };
    case "stopped":
      return { label: "Stopped", tone: "neutral" };
    case "declined":
      return { label: "Not started", tone: "neutral" };
    default:
      return { label: "Failed", tone: "danger" };
  }
}

/** Why the agent stopped, in plain words. */
export function stopLabel(stop: string): string {
  const known: Record<string, string> = {
    done: "It finished the task.",
    step_budget: "It used all its steps.",
    time_budget: "It ran out of time.",
    failures: "Too many steps failed in a row.",
    model_error: "The model did not answer.",
    browser_error: "The browser failed.",
  };
  return known[stop] ?? "It stopped.";
}

/**
 * What the last-run card says about the answer: its tone, its title and its text. NTI-156: an answer of a run that did
 * not finish is not presented as a finished task: the title says why it stopped, and a note says where the answer
 * comes from.
 */
export function answerCard(r: BrowseReport): { tone: "ok" | "warn"; title: string; answer: string; note: string | null } {
  const finished = r.stop === "done";
  const answer = typeof r.answer === "string" && r.answer.trim() !== "" ? r.answer : null;
  return {
    tone: finished ? "ok" : "warn",
    title: stopLabel(r.stop),
    answer: answer ?? "No answer.",
    note:
      !finished && answer
        ? "The task was not finished. The model gave this answer from the pages it had opened until then, so check it before you rely on it."
        : null,
  };
}

/** One row of the steps table. */
export interface StepRow {
  n: number;
  action: string;
  outcome: string;
  approval: string;
  blocked: string;
}

/** Report text as a capped plain string; anything that is not a string becomes "" (CWE-400, CWE-20). */
function cap(s: unknown, n: number): string {
  return typeof s === "string" ? (s.length > n ? `${s.slice(0, n)}…` : s) : "";
}

/** NTI-134: what the agent read by itself before its first step, as capped plain text for the panel. */
export interface ScoutNote {
  /** How many pages it read. */
  count: number;
  /** Their paths, comma-separated (the first 60). */
  pages: string;
  /** The page it pointed the model to, or "". */
  best: string;
  /** What those pages tried to send by themselves (all refused), or "". */
  blocked: string;
}

/**
 * NTI-134: the agent's own page reading of a run, or null when it read nothing (switched off, no start page, or
 * a program from before NTI-134).
 * Security: paths and URLs come from websites, so they stay plain capped strings for React text (CWE-79, CWE-400).
 */
export function scoutNote(r: BrowseReport | null): ScoutNote | null {
  if (!r || !Array.isArray(r.scouted)) return null;
  const paths = r.scouted.filter((p): p is string => typeof p === "string" && p !== "");
  if (paths.length === 0) return null;
  const more = paths.length > 60 ? ` … (${paths.length - 60} more)` : "";
  const writes = Array.isArray(r.scout_blocked_writes) ? r.scout_blocked_writes.filter((w): w is string => typeof w === "string") : [];
  return {
    count: paths.length,
    pages: paths.slice(0, 60).map((p) => cap(p, 120)).join(", ") + more,
    best: cap(r.scout_best, 120),
    blocked: writes.slice(0, 10).map((w) => cap(w, 120)).join("; ") + (writes.length > 10 ? ` … (${writes.length - 10} more)` : ""),
  };
}

/** The report's steps as rows (text capped so one long page string cannot stretch the panel, CWE-400). */
export function stepRows(r: BrowseReport | null): StepRow[] {
  if (!r || !Array.isArray(r.steps)) return [];
  return r.steps.slice(0, 200).map((s) => ({
    n: typeof s.n === "number" ? s.n : 0,
    action: cap(s.action, 300),
    outcome: cap(s.outcome, 200),
    approval: Array.isArray(s.approval) ? `${cap(s.approval[0], 40).replace(/_/g, " ")}: ${s.approval[1] ? "allowed" : "refused"}` : "",
    blocked: Array.isArray(s.blocked_writes) ? s.blocked_writes.slice(0, 5).map((w) => cap(w, 120)).join("; ") : "",
  }));
}
