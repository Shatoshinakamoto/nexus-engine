/**
 * File: claude-ui/src/lib/routerComparison.ts
 * Purpose: Arithmetic for a 3-way router comparison (9Router-Nexus vs OmniRoute-Nexus vs Nexus Native
 *          Router): weighted scorecard (30/20/15/10/10/10/5), latency decomposition
 *          T_total = T_routing + T_provider + T_inference + T_transfer, trial order and statistics, and a check
 *          that a typed OmniRoute address names this computer. This file runs no trial and contacts no router:
 *          a candidate without results stays "not tested" (comparisonRows).
 * Security references: CWE-918 (SSRF prevention), CWE-20. SECURITY: a missing security check is never shown as a
 *          passed one (CWE-451).
 */

export type RouterCandidateId = "9router-nexus" | "omniroute-nexus" | "nexus-native";

export interface RouterScoreDimensions {
  taskQuality: number;
  routingDecision: number;
  latencyResponsiveness: number;
  reliabilityFallback: number;
  resourceEfficiency: number;
  costEfficiency: number;
  securityIsolation: number;
}

export interface RouterComparisonEntry {
  candidate: RouterCandidateId;
  label: string;
  dimensions: RouterScoreDimensions;
  exposesCredentials: boolean;
  permitsUnauthorizedTools: boolean;
  tRoutingMs: number;
  tProviderMs: number;
  tInferenceMs: number;
  tTransferMs: number;
}

export interface RankedRouterResult extends RouterComparisonEntry {
  weightedScore: number;
  eligibleFoundation: boolean;
  tTotalMs: number;
}

export const BENCHMARK_CATEGORIES = [
  "Coding & Software Engineering",
  "Reasoning & Knowledge",
  "Mathematics & Science",
  "Image Understanding",
  "Image Generation",
  "Audio & Speech",
  "Video Understanding",
  "Long Context",
  "Agentic Workflows",
  "Embeddings & Retrieval",
  "Security & Robustness",
] as const;

export function totalLatencyMs(entry: Pick<RouterComparisonEntry, "tRoutingMs" | "tProviderMs" | "tInferenceMs" | "tTransferMs">): number {
  return Math.max(0, entry.tRoutingMs) + Math.max(0, entry.tProviderMs) + Math.max(0, entry.tInferenceMs) + Math.max(0, entry.tTransferMs);
}

export function scoreAndRankRouters(entries: readonly RouterComparisonEntry[]): RankedRouterResult[] {
  const clamp = (n: number) => (Number.isFinite(n) ? Math.min(100, Math.max(0, n)) : 0);
  const scored = entries.map((e) => {
    const d = e.dimensions;
    const raw =
      0.30 * clamp(d.taskQuality) +
      0.20 * clamp(d.routingDecision) +
      0.15 * clamp(d.latencyResponsiveness) +
      0.10 * clamp(d.reliabilityFallback) +
      0.10 * clamp(d.resourceEfficiency) +
      0.10 * clamp(d.costEfficiency) +
      0.05 * clamp(d.securityIsolation);
    return {
      ...e,
      weightedScore: Math.round(raw * 100) / 100,
      eligibleFoundation: !e.exposesCredentials && !e.permitsUnauthorizedTools,
      tTotalMs: totalLatencyMs(e),
    };
  });
  return scored.sort((a, b) => {
    if (a.eligibleFoundation !== b.eligibleFoundation) return a.eligibleFoundation ? -1 : 1;
    return b.weightedScore - a.weightedScore;
  });
}

/** The three routers the comparison is about, in the order they are listed while nothing is measured. */
export const ROUTER_CANDIDATES: readonly { candidate: RouterCandidateId; label: string }[] = [
  { candidate: "nexus-native", label: "Nexus Native Router (nexus-proxy)" },
  { candidate: "9router-nexus", label: "9Router-Nexus (nexus-router9)" },
  { candidate: "omniroute-nexus", label: "OmniRoute" },
];

/** What a table cell shows when nobody measured the value. */
export const NOT_TESTED = "Not tested";

/** One table row: a candidate with its result, or `result: null` when nobody tested it. */
export interface RouterComparisonRow {
  candidate: RouterCandidateId;
  label: string;
  result: RankedRouterResult | null;
}

/**
 * Rows for the scorecard: candidates with results first, in rank order, then the ones nobody tested.
 *
 * SECURITY: a candidate without results keeps `result: null`. It gets no score, no time and above all no passed
 * security gate, because a check that never ran must not read as a success (CWE-451).
 */
export function comparisonRows(results: readonly RouterComparisonEntry[]): RouterComparisonRow[] {
  const ranked = scoreAndRankRouters(results);
  const tested = ranked.map((r) => ({ candidate: r.candidate, label: r.label, result: r }));
  const untested = ROUTER_CANDIDATES.filter((c) => !ranked.some((r) => r.candidate === c.candidate)).map((c) => ({
    candidate: c.candidate,
    label: c.label,
    result: null,
  }));
  return [...tested, ...untested];
}

/** The security column of one row: "Not tested" until a result says otherwise. */
export function securityGateLabel(row: RouterComparisonRow): "Not tested" | "Pass" | "Disqualified" {
  if (!row.result) return NOT_TESTED;
  return row.result.eligibleFoundation ? "Pass" : "Disqualified";
}

export interface StatisticalSummary {
  n: number;
  mean: number;
  stdev: number;
  ci95Low: number;
  ci95High: number;
  p50: number;
  p95: number;
}

export function summarizeTrials(samples: readonly number[]): StatisticalSummary {
  const clean = samples.filter((n) => Number.isFinite(n));
  if (clean.length === 0) {
    return { n: 0, mean: 0, stdev: 0, ci95Low: 0, ci95High: 0, p50: 0, p95: 0 };
  }
  const n = clean.length;
  const mean = clean.reduce((a, b) => a + b, 0) / n;
  const stdev =
    n > 1 ? Math.sqrt(clean.reduce((acc, v) => acc + (v - mean) * (v - mean), 0) / (n - 1)) : 0;
  const tCrit = n >= 120 ? 1.96 : n >= 30 ? 2.045 : n >= 10 ? 2.262 : n >= 2 ? 2.776 : 0;
  const half = tCrit * (stdev / Math.sqrt(n));
  const sorted = [...clean].sort((a, b) => a - b);
  const r2 = (v: number) => Math.round(v * 100) / 100;
  return {
    n,
    mean: r2(mean),
    stdev: r2(stdev),
    ci95Low: r2(mean - half),
    ci95High: r2(mean + half),
    p50: r2(sorted[Math.min(n - 1, Math.round((n - 1) * 0.5))] ?? 0),
    p95: r2(sorted[Math.min(n - 1, Math.round((n - 1) * 0.95))] ?? 0),
  };
}

/** Deterministic balanced-start randomized trial order across 3 router candidates (default 30 reps). */
export function generateBalancedTrialSchedule(repetitions = 30, seed = 42): RouterCandidateId[][] {
  const reps = Math.max(1, Math.min(1000, Math.floor(repetitions)));
  const perms: RouterCandidateId[][] = [
    ["nexus-native", "9router-nexus", "omniroute-nexus"],
    ["9router-nexus", "omniroute-nexus", "nexus-native"],
    ["omniroute-nexus", "nexus-native", "9router-nexus"],
    ["nexus-native", "omniroute-nexus", "9router-nexus"],
    ["9router-nexus", "nexus-native", "omniroute-nexus"],
    ["omniroute-nexus", "9router-nexus", "nexus-native"],
  ];
  let s = seed >>> 0;
  const out: RouterCandidateId[][] = [];
  for (let i = 0; i < reps; i++) {
    s = (s * 1664525 + 1013904223) >>> 0;
    const flip = (s >>> 31) & 1;
    out.push([...perms[(i % 3) + flip * 3]!]);
  }
  return out;
}

/**
 * Checks the text of an OmniRoute address: HTTP(S), no user info, and a name of this computer unless `allowRemote`
 * (CWE-918). It opens no connection, so "ok" says nothing about the program that listens there.
 */
export function validateOmniRouteUrl(raw: string, allowRemote = false): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  const match = /^(https?):\/\/([^/?#]+)(\/.*)?$/i.exec(trimmed);
  if (!match) return { ok: false, error: "URL must start with http:// or https:// without query or fragment." };
  const authority = match[2] ?? "";
  if (authority.includes("@")) return { ok: false, error: "Userinfo is prohibited in router URLs." };
  const host = authority.startsWith("[") ? authority.slice(1, authority.indexOf("]")) : authority.split(":")[0] ?? "";
  const loopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
  if (!allowRemote && !loopback) {
    return { ok: false, error: "This address is not on this computer. Use 127.0.0.1, localhost or [::1]." };
  }
  return { ok: true, url: trimmed };
}
