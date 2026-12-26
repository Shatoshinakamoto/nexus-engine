/**
 * File: claude-ui/src/views/OmniRoute.tsx
 * Purpose: U22 (RTR-CMP-01..04) — OmniRoute-Nexus sidecar configuration and 3-way Router Comparison
 *          & Benchmark Scorecard view (9Router-Nexus vs OmniRoute-Nexus vs Nexus Native Router).
 * Security references: CWE-918 (loopback validation), CWE-522 (no UI secret exposure), CWE-79.
 */
import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Field, Input, Page, Select, TableWrap, Tabs } from "../components/ui";
import {
  BENCHMARK_CATEGORIES,
  generateBalancedTrialSchedule,
  scoreAndRankRouters,
  summarizeTrials,
  validateOmniRouteUrl,
  type BenchmarkPass,
  type RouterComparisonEntry,
  type ThermalState,
} from "../lib/routerComparison";
import { useTab } from "../lib/places";

const BASELINE_PENDING: RouterComparisonEntry[] = [
  {
    candidate: "nexus-native",
    label: "Nexus Native Router (nexus-proxy)",
    dimensions: {
      taskQuality: 0,
      routingDecision: 0,
      latencyResponsiveness: 0,
      reliabilityFallback: 0,
      resourceEfficiency: 0,
      costEfficiency: 0,
      securityIsolation: 100,
    },
    exposesCredentials: false,
    permitsUnauthorizedTools: false,
    tRoutingMs: 0,
    tProviderMs: 0,
    tInferenceMs: 0,
    tTransferMs: 0,
  },
  {
    candidate: "9router-nexus",
    label: "9Router-Nexus (nexus-router9)",
    dimensions: {
      taskQuality: 0,
      routingDecision: 0,
      latencyResponsiveness: 0,
      reliabilityFallback: 0,
      resourceEfficiency: 0,
      costEfficiency: 0,
      securityIsolation: 100,
    },
    exposesCredentials: false,
    permitsUnauthorizedTools: false,
    tRoutingMs: 0,
    tProviderMs: 0,
    tInferenceMs: 0,
    tTransferMs: 0,
  },
  {
    candidate: "omniroute-nexus",
    label: "OmniRoute-Nexus (sidecar)",
    dimensions: {
      taskQuality: 0,
      routingDecision: 0,
      latencyResponsiveness: 0,
      reliabilityFallback: 0,
      resourceEfficiency: 0,
      costEfficiency: 0,
      securityIsolation: 100,
    },
    exposesCredentials: false,
    permitsUnauthorizedTools: false,
    tRoutingMs: 0,
    tProviderMs: 0,
    tInferenceMs: 0,
    tTransferMs: 0,
  },
];

export function OmniRouteView() {
  const [tab, setTab] = useTab<string>("omniroute", "compare");
  const [thermal, setThermal] = useState<ThermalState>("cold");
  const [passMode, setPassMode] = useState<BenchmarkPass>("pass1_simulation");
  const [sidecarUrl, setSidecarUrl] = useState("http://127.0.0.1:20128");
  const urlCheck = useMemo(() => validateOmniRouteUrl(sidecarUrl, false), [sidecarUrl]);
  const ranked = useMemo(() => scoreAndRankRouters(BASELINE_PENDING), []);
  const schedule = useMemo(() => generateBalancedTrialSchedule(30, 42), []);
  const baselineSummary = useMemo(() => summarizeTrials(ranked.map((r) => r.tTotalMs)), [ranked]);

  return (
    <Page
      title="OmniRoute & Router Comparison"
      description="Controlled 3-way evaluation across Native Router, 9Router, and OmniRoute (30-rep Cold/Warm, Pass 1 Simulation vs Pass 2 Real)"
      actions={
        <Tabs
          label="OmniRoute and comparison sections"
          tabs={[
            { value: "compare", label: "Router Comparison" },
            { value: "results", label: "Benchmark Results" },
            { value: "native", label: "Native Router" },
            { value: "router9", label: "9Router" },
            { value: "sidecar", label: "OmniRoute" },
          ]}
          value={tab}
          onChange={setTab}
        />
      }
    >
      {tab === "compare" ? (
        <div className="stack">
          <div className="row" style={{ gap: 12 }}>
            <Field label="Thermal Run Mode" htmlFor="cmp-thermal">
              <Select
                id="cmp-thermal"
                value={thermal}
                onChange={(e) => setThermal(e.target.value as ThermalState)}
                options={[
                  { value: "cold", label: "Cold Start (fresh process / cleared KV cache)" },
                  { value: "warm", label: "Warm Run (steady-state pool)" },
                ]}
              />
            </Field>
            <Field label="Evaluation Pass" htmlFor="cmp-pass">
              <Select
                id="cmp-pass"
                value={passMode}
                onChange={(e) => setPassMode(e.target.value as BenchmarkPass)}
                options={[
                  { value: "pass1_simulation", label: "Pass 1: Deterministic Simulation" },
                  { value: "pass2_real", label: "Pass 2: Real Workload Matrix" },
                ]}
              />
            </Field>
          </div>
          <Callout tone="info" title={`Balanced 30-Repetition Randomized Schedule (${thermal}, ${passMode})`}>
            {`30 balanced ABC/BCA/CAB permutations prepared · Sample count: n=${baselineSummary.n}, 95% CI=[${baselineSummary.ci95Low}, ${baselineSummary.ci95High}] ms. First trial order: ${schedule[0]?.join(" -> ")}.`}
          </Callout>
          <Callout tone="info" title="Empirical comparison policy">
            Weighting: 30% Task Quality · 20% Routing Decision · 15% Latency · 10% Reliability · 10% Efficiency · 10% Cost · 5% Security.
            Any candidate exposing provider secrets or permitting unapproved tools is automatically disqualified from becoming the production foundation.
          </Callout>
          <Card title="Router Candidates (Pass 1 & Pass 2 Scorecard)" subtitle="Scores remain at 0 until controlled simulation and real-workload runs complete">
            <TableWrap label="Router comparison scorecard">
              <table className="table">
                <thead>
                  <tr>
                    <th>Candidate</th>
                    <th>Weighted Score</th>
                    <th>Security Gate</th>
                    <th>T_routing</th>
                    <th>T_provider</th>
                    <th>T_inference</th>
                    <th>T_transfer</th>
                    <th>T_total</th>
                  </tr>
                </thead>
                <tbody>
                  {ranked.map((r) => (
                    <tr key={r.candidate}>
                      <td><strong>{r.label}</strong></td>
                      <td>{r.weightedScore.toFixed(2)}</td>
                      <td><Badge tone={r.eligibleFoundation ? "ok" : "danger"}>{r.eligibleFoundation ? "Pass" : "Disqualified"}</Badge></td>
                      <td>{r.tRoutingMs} ms</td>
                      <td>{r.tProviderMs} ms</td>
                      <td>{r.tInferenceMs} ms</td>
                      <td>{r.tTransferMs} ms</td>
                      <td><strong>{r.tTotalMs} ms</strong></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          </Card>
        </div>
      ) : null}

      {tab === "results" ? (
        <div className="stack">
          <Card title="11-Category Evaluation Matrix (A-K)" subtitle={`Deliberately marked Pending until measured ${thermal} / ${passMode} 30-rep runs complete`}>
            <TableWrap label="Benchmark categories">
              <table className="table">
                <thead>
                  <tr><th>Category</th><th>9Router-Nexus</th><th>OmniRoute-Nexus</th><th>Nexus Native</th></tr>
                </thead>
                <tbody>
                  {BENCHMARK_CATEGORIES.map((cat) => (
                    <tr key={cat}>
                      <td>{cat}</td>
                      <td><Badge tone="neutral">Pending</Badge></td>
                      <td><Badge tone="neutral">Pending</Badge></td>
                      <td><Badge tone="neutral">Pending</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          </Card>
        </div>
      ) : null}

      {tab === "native" ? (
        <Card title="Nexus Native Router (nexus-proxy)" subtitle="Default in-process Rust router with fail-closed policy enforcement">
          <Callout tone="ok" title="Active Baseline Foundation">
            Handles /nexus/route, budget caps, workflow-v1 guardrails, and hardware-aware model tiering without exposing credentials to the UI.
          </Callout>
        </Card>
      ) : null}

      {tab === "router9" ? (
        <Card title="9Router-Nexus Adapter" subtitle="Maintained independently for controlled 3-way evaluation and fallback validation">
          <Callout tone="info" title="Isolated Comparator">
            Evaluated side-by-side in Pass 1 Simulation and Pass 2 Real Workloads under redacted telemetry rules (no API key exposure in stats).
          </Callout>
        </Card>
      ) : null}

      {tab === "sidecar" ? (
        <Card title="OmniRoute-Nexus Managed Sidecar" subtitle="Loopback-bound with isolated secret namespace and data directory (never exposes provider keys to UI)">
          <div className="stack">
            <Field label="Loopback base URL" htmlFor="omniroute-url" hint="Must stay on 127.0.0.1 / localhost by default to prevent SSRF (CWE-918).">
              <Input id="omniroute-url" value={sidecarUrl} spellCheck={false} onChange={(e) => setSidecarUrl(e.target.value)} />
              {!urlCheck.ok ? <span className="small" style={{ color: "var(--danger)" }}>{urlCheck.error}</span> : <Badge tone="ok">Loopback verified</Badge>}
            </Field>
            <div className="row">
              <Button disabled={!urlCheck.ok} onClick={() => setTab("compare")}>Validate Sidecar Boundary</Button>
            </div>
          </div>
        </Card>
      ) : null}
    </Page>
  );
}

export default OmniRouteView;
