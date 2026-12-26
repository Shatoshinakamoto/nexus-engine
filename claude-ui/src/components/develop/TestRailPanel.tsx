/**
 * File: claude-ui/src/components/develop/TestRailPanel.tsx
 * Purpose: The "Test rail" side panel of a Develop chat (SHP-8): the tests of a command the person started in a
 *          terminal with `nexus rail run -- COMMAND`, live while it runs, and the last 20 runs.
 * Inputs: `develop.act railGet` (read-only; core/src/terminal_bridge.rs). Outputs: none; a run is started in the
 *         terminal only, so the panel shows the command to type.
 * Security: test names, details and output come from any program (untrusted); they were cleaned and redacted by the
 *          shell and render as React text only (CWE-79). The shell refuses a model that asks for them (NIST AC-6).
 * Attribution: idea after Sheprd's test rail (Apache-2.0, CREDITS.md); no code copied.
 */

import { useEffect, useState } from "react";
import type { RailRun, RailTest, RailView } from "../../bridge/develop-types";
import { useBridge } from "../../lib/bridge-context";
import { t } from "../../strings/en";
import { Badge, Callout, EmptyState, Skeleton } from "../ui";

/** How often the panel asks: often while tests run, rarely otherwise (a new run has to show up by itself). */
export const RAIL_POLL_MS = { running: 1000, idle: 4000 };

const RUN_TONE = { running: "info", passed: "ok", failed: "danger", stopped: "warn", lost: "warn" } as const;
const TEST_MARK: Record<RailTest["state"], string> = { running: "…", passed: "✓", failed: "✗", skipped: "–", unfinished: "?" };
const runLabel = (s: RailRun["state"]) =>
  ({ running: t("rail.state.running"), passed: t("rail.state.passed"), failed: t("rail.state.failed"), stopped: t("rail.state.stopped"), lost: t("rail.state.lost") })[s];

/** "320 ms" or "4.2 s"; empty when the runner gave no time. */
export function railTime(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return "";
  return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`;
}

/** What the person looks for first goes first: failed, running, unfinished, then the rest in the runner's order. */
export function railOrder(tests: RailTest[]): RailTest[] {
  const rank = { failed: 0, running: 1, unfinished: 2, skipped: 3, passed: 3 };
  return tests.map((x, i) => [x, i] as const).sort((a, b) => rank[a[0].state] - rank[b[0].state] || a[1] - b[1]).map(([x]) => x);
}

const countsText = (r: RailRun) => t("rail.counts", { passed: r.counts.passed, failed: r.counts.failed, skipped: r.counts.skipped });

/** The panel's content for one answer of the shell. */
export function RailBody({ view, pick }: { view: RailView; pick: (id: string | null) => void }) {
  const run = view.run;
  if (!run) {
    return (
      <EmptyState icon="terminal" title={t("rail.emptyTitle")}>
        {t("rail.emptyBody")} <code>nexus rail run -- cargo test</code>
      </EmptyState>
    );
  }
  const total = run.counts.passed + run.counts.failed + run.counts.skipped;
  return (
    <div className="stack">
      <label className="small stack">
        {t("rail.pick")}
        <select className="input" value={run.id} onChange={(e) => pick(e.target.value === view.runs[0]?.id ? null : e.target.value)}>
          {view.runs.map((r) => (
            <option key={r.id} value={r.id}>
              {new Date(r.startedAt).toLocaleTimeString()} · {runLabel(r.state)} · {r.command.slice(0, 60)}
            </option>
          ))}
        </select>
      </label>
      <div className="row small" role="status">
        <Badge tone={RUN_TONE[run.state]}>{runLabel(run.state)}</Badge>
        <span>{total + run.counts.running > 0 ? countsText(run) : t("rail.noTests")}</span>
        {run.exitCode != null ? <span className="muted">{t("rail.exit", { code: run.exitCode })}</span> : null}
      </div>
      <code className="small">{run.command}</code>
      {run.state === "lost" ? <Callout tone="warn">{t("rail.lost")}</Callout> : null}
      {run.tests.length ? (
        <ul className="plain-list dev-ctxlist" aria-label={t("rail.tests")}>
          {railOrder(run.tests).map((x, i) => (
            <li key={`${x.suite}\n${x.name}\n${i}`} className="small">
              <span aria-hidden="true">{TEST_MARK[x.state]}</span> <span className="sr-only">{x.state}: </span>
              {x.suite ? <span className="muted">{x.suite} › </span> : null}
              {x.name}
              {x.count > 1 ? ` ×${x.count}` : ""} <span className="muted">{railTime(x.ms)}</span>
              {x.detail ? (
                <details open={x.state === "failed"}>
                  <summary>{t("rail.why")}</summary>
                  <pre className="small">{x.detail}</pre>
                </details>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {run.testsLeftOut > 0 ? <p className="small muted">{t("rail.leftOut", { n: run.testsLeftOut })}</p> : null}
      {run.tail ? (
        <details open={!run.tests.length}>
          <summary className="small">{t("rail.tail")}</summary>
          <pre className="small">{run.tail}</pre>
        </details>
      ) : null}
    </div>
  );
}

export default function TestRailPanel() {
  const bridge = useBridge();
  const [id, setId] = useState<string | null>(null);
  const [view, setView] = useState<RailView | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      const r = await bridge.develop.act("railGet", id ? { id } : {}).catch(() => null);
      if (!live) return;
      if (r?.ok) {
        const v = r.value as unknown as RailView;
        setView(v);
        setError(null);
        timer = setTimeout(load, v.run?.state === "running" ? RAIL_POLL_MS.running : RAIL_POLL_MS.idle);
      } else {
        // The chosen run may have been removed by newer ones: back to the newest.
        if (id) setId(null);
        else setError(r?.error ?? t("rail.unreadable"));
        timer = setTimeout(load, RAIL_POLL_MS.idle);
      }
    };
    void load();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [bridge, id]);

  if (error) return <Callout tone="danger">{error}</Callout>;
  if (!view) return <Skeleton lines={3} />;
  return <RailBody view={view} pick={setId} />;
}
