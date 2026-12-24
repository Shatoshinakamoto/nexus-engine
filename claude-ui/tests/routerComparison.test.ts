// File: claude-ui/tests/routerComparison.test.ts
// Purpose: Unit tests for U22 3-way router weighted scorecard, security disqualification, latency
//          decomposition, and OmniRoute loopback-only URL validation.
// Security references: CWE-918, CWE-522.
import assert from "node:assert/strict";
import test from "node:test";
import { scoreAndRankRouters, totalLatencyMs, validateOmniRouteUrl } from "../src/lib/routerComparison.js";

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
