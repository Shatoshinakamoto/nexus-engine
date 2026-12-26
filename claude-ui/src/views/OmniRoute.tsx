/**
 * File: claude-ui/src/views/OmniRoute.tsx
 * Purpose: The planned comparison of three routers (the NEXUS proxy, 9router and OmniRoute). No program runs the
 *          comparison yet, so every value reads "Not tested". The page also says plainly that this app does not start,
 *          set up or contact OmniRoute.
 * Inputs: the address a person types into the OmniRoute tab. It stays in this page: it is not saved and not contacted.
 * Outputs: none; the page makes no bridge call.
 * Security references: CWE-451 (a check that never ran must not look like a passed one), CWE-918 (address check),
 *          CWE-79 (all text is rendered by React).
 * Dependencies: ../components/ui, ../lib/routerComparison.
 */
import { useMemo, useState } from "react";
import { Badge, Callout, Card, Field, Input, Page, TableWrap, Tabs } from "../components/ui";
import {
  BENCHMARK_CATEGORIES,
  NOT_TESTED,
  comparisonRows,
  securityGateLabel,
  validateOmniRouteUrl,
  type RouterComparisonEntry,
} from "../lib/routerComparison";
import { useTab } from "../lib/places";

/** Measured results. Empty until a program measures the routers and this page can load its result file. */
const MEASURED: readonly RouterComparisonEntry[] = [];

const GATE_TONE = { [NOT_TESTED]: "neutral", Pass: "ok", Disqualified: "danger" } as const;

/** A latency cell: the measured time, or "Not tested". */
function ms(value: number | undefined): string {
  return value === undefined ? NOT_TESTED : `${value} ms`;
}

export function OmniRouteView() {
  const [tab, setTab] = useTab<string>("omniroute", "compare");
  const [omniUrl, setOmniUrl] = useState("http://127.0.0.1:20128");
  const urlCheck = useMemo(() => validateOmniRouteUrl(omniUrl, false), [omniUrl]);
  const rows = useMemo(() => comparisonRows(MEASURED), []);

  return (
    <Page
      title="OmniRoute and router comparison"
      description="A planned comparison of the NEXUS proxy, 9router and OmniRoute. Nothing has been measured yet."
      actions={
        <Tabs
          label="OmniRoute and comparison sections"
          tabs={[
            { value: "compare", label: "Router comparison" },
            { value: "results", label: "Test categories" },
            { value: "native", label: "NEXUS proxy" },
            { value: "router9", label: "9router" },
            { value: "omniroute", label: "OmniRoute" },
          ]}
          value={tab}
          onChange={setTab}
        />
      }
    >
      {tab === "compare" ? (
        <div className="stack">
          <Callout tone="warn" title="No router has been tested">
            There is no score, no time and no security result for any of the three. This page cannot start a test. Do not choose a router for your
            provider keys because of this table.
          </Callout>
          <Card title="Routers" subtitle="A value appears here only after it was measured">
            <TableWrap label="Router comparison scorecard">
              <table className="table">
                <thead>
                  <tr>
                    <th>Router</th>
                    <th>Weighted score</th>
                    <th>Security check</th>
                    <th>Routing</th>
                    <th>Provider</th>
                    <th>Inference</th>
                    <th>Transfer</th>
                    <th>Total time</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => {
                    const gate = securityGateLabel(row);
                    return (
                      <tr key={row.candidate}>
                        <td><strong>{row.label}</strong></td>
                        <td>{row.result ? row.result.weightedScore.toFixed(2) : NOT_TESTED}</td>
                        <td><Badge tone={GATE_TONE[gate]}>{gate}</Badge></td>
                        <td>{ms(row.result?.tRoutingMs)}</td>
                        <td>{ms(row.result?.tProviderMs)}</td>
                        <td>{ms(row.result?.tInferenceMs)}</td>
                        <td>{ms(row.result?.tTransferMs)}</td>
                        <td>{ms(row.result?.tTotalMs)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </TableWrap>
          </Card>
          <Callout tone="info" title="How a score will be made">
            Task quality 30%, routing decision 20%, latency 15%, reliability 10%, efficiency 10%, cost 10%, security 5%. A router that shows provider keys or
            lets tools run without approval is out, whatever its score.
          </Callout>
        </div>
      ) : null}

      {tab === "results" ? (
        <Card title="Test categories" subtitle="The kinds of work the comparison is meant to cover. None of them has been run.">
          <TableWrap label="Benchmark categories">
            <table className="table">
              <thead>
                <tr><th>Category</th><th>NEXUS proxy</th><th>9router</th><th>OmniRoute</th></tr>
              </thead>
              <tbody>
                {BENCHMARK_CATEGORIES.map((cat) => (
                  <tr key={cat}>
                    <td>{cat}</td>
                    <td><Badge tone="neutral">{NOT_TESTED}</Badge></td>
                    <td><Badge tone="neutral">{NOT_TESTED}</Badge></td>
                    <td><Badge tone="neutral">{NOT_TESTED}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </Card>
      ) : null}

      {tab === "native" ? (
        <Card title="NEXUS proxy" subtitle="The router this app uses">
          <p>
            The proxy picks the server by the name of the model: first the NEXUS runtime, then an engine you added in Settings, then Ollama. It does not
            limit what you spend, and it does not choose a model by the size of the task. It has not been compared with the other two routers.
          </p>
        </Card>
      ) : null}

      {tab === "router9" ? (
        <Card title="9router" subtitle="An optional router with its own page">
          <p>Set it up on the page &quot;9router&quot;. It has not been compared with the other two routers.</p>
        </Card>
      ) : null}

      {tab === "omniroute" ? (
        <Card title="OmniRoute" subtitle="A separate program, not connected to NEXUS">
          <div className="stack">
            <Callout tone="warn" title="OmniRoute is not connected">
              This app does not install, start, set up or contact OmniRoute. If you run it yourself, NEXUS has not checked it and does not protect the
              provider keys you give it.
            </Callout>
            <Field
              label="Does this address stay on this computer?"
              htmlFor="omniroute-url"
              hint="Looks only at the text you type. The address is not saved, and nothing is contacted."
            >
              <Input id="omniroute-url" value={omniUrl} maxLength={256} spellCheck={false} onChange={(e) => setOmniUrl(e.target.value)} />
              {urlCheck.ok ? (
                <Badge tone="neutral">This address is on this computer</Badge>
              ) : (
                <span className="small" style={{ color: "var(--danger)" }}>{urlCheck.error}</span>
              )}
            </Field>
          </div>
        </Card>
      ) : null}
    </Page>
  );
}

export default OmniRouteView;
