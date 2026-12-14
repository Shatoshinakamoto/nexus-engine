/**
 * File: claude-ui/src/components/develop/UsagePanel.tsx
 * Purpose: Develop › Agents & swarm › Usage (plan NTI-88, follow-up of NTI-20): the `nexus usage` summary in the app:
 *          tokens and model calls of saved `nexus` runs (manual and scheduled) per model and per day, with cost where
 *          the prices file `cli/prices.json` in the NEXUS data folder names a price; local models count as free.
 * Inputs: `usage.summary` (read-only, core/src/usage_run_bridge.rs). Outputs: none (display only).
 * Security: the summary holds model names, counts and dates only (no task text, folders or endpoints, CWE-200);
 *           React text rendering only (CWE-79); the window cannot name a file path.
 */

import { useEffect, useState } from "react";
import type { UsageRow, UsageSummaryResult } from "../../bridge/types";
import { useBridge } from "../../lib/bridge-context";
import { Card, EmptyState, Segmented, Skeleton, TableWrap } from "../ui";

/** Whole numbers with thousands separators. */
const n = (x: number | undefined) => (x ?? 0).toLocaleString();

/** Cost text: a number with the currency, or a dash when the price is unknown. */
export function costText(row: UsageRow, currency?: string): string {
  return row.cost === undefined ? "—" : `${row.cost.toFixed(row.cost < 1 ? 4 : 2)}${currency ? ` ${currency}` : ""}`;
}

export default function UsagePanel() {
  const bridge = useBridge();
  const [days, setDays] = useState<"7" | "30" | "0">("30");
  const [r, setR] = useState<UsageSummaryResult | null>(null);

  useEffect(() => {
    let live = true;
    setR(null);
    void bridge.usage.summary(Number(days)).then((x) => live && setR(x));
    return () => {
      live = false;
    };
  }, [bridge, days]);

  const head = (
    <Segmented
      label="Time range"
      value={days}
      onChange={setDays}
      options={[
        { value: "7", label: "7 days" },
        { value: "30", label: "30 days" },
        { value: "0", label: "All" },
      ]}
    />
  );
  if (!r) return <Card title="Usage" actions={head}><Skeleton lines={3} /></Card>;
  if (!r.ok) return <Card title="Usage" actions={head}><EmptyState icon="gauge" title="Usage is not available">{r.error}</EmptyState></Card>;
  const s = r.summary;
  return (
    <Card
      title="Usage"
      subtitle={`Saved nexus runs, endpoint-reported tokens. ${r.pricesFile ? "Prices from cli/prices.json." : "Add cli/prices.json to price cloud models; local models count as free."}`}
      actions={head}
    >
      {s.total.sessions === 0 ? (
        <EmptyState icon="gauge" title="No runs in this range">Runs of the nexus terminal agent and scheduled tasks show up here.</EmptyState>
      ) : (
        <>
          <p className="small">
            {n(s.total.sessions)} runs · {n(s.total.modelCalls)} model calls · {n(s.total.promptTokens)} prompt and {n(s.total.completionTokens)} answer tokens · cost {costText(s.total, s.currency)}
          </p>
          <TableWrap label="Usage by model">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Model</th>
                  <th scope="col">Runs</th>
                  <th scope="col">Prompt tokens</th>
                  <th scope="col">Answer tokens</th>
                  <th scope="col">Cost</th>
                </tr>
              </thead>
              <tbody>
                {s.byModel.map((m) => (
                  <tr key={m.model}>
                    <td>{m.model}</td>
                    <td>{n(m.sessions)}</td>
                    <td>{n(m.promptTokens)}</td>
                    <td>{n(m.completionTokens)}</td>
                    <td>{costText(m, s.currency)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <TableWrap label="Usage by day">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Day (UTC)</th>
                  <th scope="col">Runs</th>
                  <th scope="col">Prompt tokens</th>
                  <th scope="col">Answer tokens</th>
                </tr>
              </thead>
              <tbody>
                {s.byDay.map((d) => (
                  <tr key={d.day}>
                    <td>{d.day}</td>
                    <td>{n(d.sessions)}</td>
                    <td>{n(d.promptTokens)}</td>
                    <td>{n(d.completionTokens)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </>
      )}
    </Card>
  );
}
