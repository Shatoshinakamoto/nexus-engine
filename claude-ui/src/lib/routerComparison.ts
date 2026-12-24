/**
 * File: claude-ui/src/lib/routerComparison.ts
 * Purpose: U22 (RTR-CMP-01..04) — 3-way router comparison (9Router-Nexus vs OmniRoute-Nexus vs
 *          Nexus Native Router), weighted scorecard (30/20/15/10/10/10/5), latency decomposition
 *          T_total = T_routing + T_provider + T_inference + T_transfer, and loopback-only OmniRoute config guard.
 * Security references: CWE-918 (SSRF prevention), CWE-522 (no secret exposure to UI), CWE-20.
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

export type ThermalState = "cold" | "warm";
export type BenchmarkPass = "pass1_simulation" | "pass2_real";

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

/** Validates an OmniRoute sidecar URL as HTTP(S) loopback-only by default (CWE-918). */
export function validateOmniRouteUrl(raw: string, allowRemote = false): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  const match = /^(https?):\/\/([^/?#]+)(\/.*)?$/i.exec(trimmed);
  if (!match) return { ok: false, error: "URL must start with http:// or https:// without query or fragment." };
  const authority = match[2] ?? "";
  if (authority.includes("@")) return { ok: false, error: "Userinfo is prohibited in router URLs." };
  const host = authority.startsWith("[") ? authority.slice(1, authority.indexOf("]")) : authority.split(":")[0] ?? "";
  const loopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
  if (!allowRemote && !loopback) {
    return { ok: false, error: "OmniRoute sidecar must bind to loopback (127.0.0.1 / localhost) by default." };
  }
  return { ok: true, url: trimmed };
}
