// File: claude-ui/tests/routerComparison.test.ts
// Purpose: Unit tests for the 3-way router scorecard: weighting, security disqualification, latency
//          decomposition, the OmniRoute address check, and that an untested router never looks tested.
// Security references: CWE-918, CWE-451.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  comparisonRows,
  generateBalancedTrialSchedule,
  scoreAndRankRouters,
  securityGateLabel,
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

test("a router nobody tested has no score and no passed security check", () => {
  const untested = comparisonRows([]);
  assert.deepEqual(untested.map((r) => r.candidate), ["nexus-native", "9router-nexus", "omniroute-nexus"]);
  assert.ok(untested.every((r) => r.result === null && securityGateLabel(r) === "Not tested"));

  const zero = { taskQuality: 0, routingDecision: 0, latencyResponsiveness: 0, reliabilityFallback: 0, resourceEfficiency: 0, costEfficiency: 0, securityIsolation: 0 };
  const rows = comparisonRows([
    { candidate: "omniroute-nexus", label: "OmniRoute", dimensions: zero, exposesCredentials: true, permitsUnauthorizedTools: false, tRoutingMs: 1, tProviderMs: 2, tInferenceMs: 3, tTransferMs: 4 },
  ]);
  assert.equal(rows.length, 3);
  assert.equal(rows[0]?.candidate, "omniroute-nexus");
  assert.equal(securityGateLabel(rows[0]!), "Disqualified");
  assert.deepEqual(rows.slice(1).map(securityGateLabel), ["Not tested", "Not tested"]);
});

test("the OmniRoute page holds no typed-in results and no button that does nothing", () => {
  const page = readFileSync(new URL("../src/views/OmniRoute.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(page, /securityIsolation|95% CI|Loopback verified|Validate Sidecar|<Button/);
  assert.match(page, /does not install, start, set up or contact OmniRoute/);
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
