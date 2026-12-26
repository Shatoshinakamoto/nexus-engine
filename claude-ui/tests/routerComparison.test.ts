// File: claude-ui/tests/routerComparison.test.ts
// Purpose: Unit tests for U22 3-way router weighted scorecard, security disqualification, latency
//          decomposition, and OmniRoute loopback-only URL validation.
// Security references: CWE-918, CWE-522.
import assert from "node:assert/strict";
import test from "node:test";
import {
  generateBalancedTrialSchedule,
  scoreAndRankRouters,
  summarizeTrials,
  totalLatencyMs,
  validateOmniRouteUrl,
} from "../src/lib/routerComparison.js";

test("U22: weighted scorecard disqualifies credential-leaking candidate", () => {
  const ranked = scoreAndRankRouters([
    {
      candidate: "9router-nexus",
      label: "9Router",
      dimensions: {
        taskQuality: 95,
        routingDecision: 90,
        latencyResponsiveness: 95,
        reliabilityFallback: 90,
        resourceEfficiency: 90,
        costEfficiency: 90,
        securityIsolation: 0,
      },
      exposesCredentials: true,
      permitsUnauthorizedTools: false,
      tRoutingMs: 5,
      tProviderMs: 10,
      tInferenceMs: 50,
      tTransferMs: 5,
    },
    {
      candidate: "omniroute-nexus",
      label: "OmniRoute",
      dimensions: {
        taskQuality: 85,
        routingDecision: 85,
        latencyResponsiveness: 85,
        reliabilityFallback: 85,
        resourceEfficiency: 85,
        costEfficiency: 85,
        securityIsolation: 100,
      },
      exposesCredentials: false,
      permitsUnauthorizedTools: false,
      tRoutingMs: 10,
      tProviderMs: 15,
      tInferenceMs: 60,
      tTransferMs: 5,
    },
  ]);
  assert.equal(ranked[0]?.candidate, "omniroute-nexus");
  assert.equal(ranked[0]?.eligibleFoundation, true);
  assert.equal(ranked[1]?.eligibleFoundation, false);
  assert.equal(totalLatencyMs(ranked[0]!), 90);
});

test("U22: validateOmniRouteUrl allows loopback and blocks SSRF targets", () => {
  assert.equal(validateOmniRouteUrl("http://127.0.0.1:20128").ok, true);
  assert.equal(validateOmniRouteUrl("http://169.254.169.254/latest").ok, false);
  assert.equal(validateOmniRouteUrl("http://user:pass@127.0.0.1:20128").ok, false);
});

test("U22: 30-rep balanced trial schedule and 95% CI summary", () => {
  const schedule = generateBalancedTrialSchedule(30, 42);
  assert.equal(schedule.length, 30);
  const firstCounts = schedule.reduce<Record<string, number>>((acc, row) => {
    const first = row[0]!;
    acc[first] = (acc[first] ?? 0) + 1;
    return acc;
  }, {});
  assert.equal(firstCounts["nexus-native"], 10);
  assert.equal(firstCounts["9router-nexus"], 10);
  assert.equal(firstCounts["omniroute-nexus"], 10);

  const stats = summarizeTrials(Array.from({ length: 30 }, (_, i) => 100 + (i % 3)));
  assert.equal(stats.n, 30);
  assert.equal(stats.mean, 101);
  assert.ok(stats.ci95Low < stats.mean && stats.ci95High > stats.mean);
});
