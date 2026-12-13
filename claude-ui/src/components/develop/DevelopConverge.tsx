/**
 * File: claude-ui/src/components/develop/DevelopConverge.tsx
 * Purpose: Develop › Plan · Todos · Goals · Roadmap › "Converge with the code" (NTI-82). The person picks the
 *          attached project folder and runs converge: the shell (claude-rust core/src/develop_converge.rs) compares the
 *          folder with each plan, todo, goal and roadmap item's acceptance lines (file:, symbol:, test:, text:,
 *          check:) and adds a "Left: ..." triage item for each item that is not built yet. The card shows what is
 *          built, what is left (and which lines are missing), items without acceptance lines, and the change size.
 *          Options: "Ask for a failing test first" and "Dry run (add nothing)".
 * Inputs: the board, the attached workspaces. Outputs: one `converge` action as the person, then a board refresh.
 * Security: the shell only reads the folder (no command, build or test runs; links not followed; CWE-78, CWE-59) and
 *          adds items through the board's own rules; converge never changes or closes an existing item (NIST AC-3).
 *          Every text here is rendered as plain text (CWE-79). A model can ask for converge only inside the
 *          project's Bypass permissions window (shell rule, develop_bridge.rs).
 */

import { useState } from "react";
import type { ConvergeReport } from "../../bridge/develop-types";
import { ACCEPTANCE_HELP, convergeSummary, laneLabel } from "../../lib/develop";
import { useBridge } from "../../lib/bridge-context";
import { toast } from "../../lib/store";
import { Badge, Button, Card } from "../ui";
import { WorkspacePicker } from "./DevelopChecks";
import type { DevPanelProps } from "../../views/Develop";

const LANE_TONE: Record<ConvergeReport["lane"], "ok" | "info" | "warn"> = { none: "ok", fast: "info", full: "warn" };

export default function DevelopConverge(props: DevPanelProps) {
  const bridge = useBridge();
  const [ws, setWs] = useState(props.workspaces[0]?.id ?? "");
  const [failingTest, setFailingTest] = useState(false);
  const [dryRun, setDryRun] = useState(false);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<ConvergeReport | null>(null);
  const [help, setHelp] = useState(false);
  const wsId = ws || props.workspaces[0]?.id || "";

  /** Runs converge once as the person; the board refreshes so new "Left: ..." items show in the queue. */
  const run = async () => {
    setBusy(true);
    const r = await bridge.develop.act("converge", { projectId: props.projectId, workspaceId: wsId, requireFailingTest: failingTest, dryRun });
    setBusy(false);
    if (!r.ok) return toast("danger", "Converge failed", r.error);
    setReport(r.converge ?? null);
    if (!dryRun) await props.refresh();
  };

  return (
    <Card
      title="Converge with the code"
      subtitle="Compares the project folder with each item's acceptance lines and adds what is left to Triage. Nothing runs; existing items are never changed."
      actions={
        <Button size="sm" variant="ghost" icon="info" onClick={() => setHelp((v) => !v)} aria-expanded={help}>
          Acceptance lines
        </Button>
      }
    >
      <div className="stack">
        {help ? (
          <div className="stack small">
            <p className="muted">Write one per line in an item's detail or checklist. An item with none is never added.</p>
            <ul>
              {ACCEPTANCE_HELP.map((l) => (
                <li key={l}>
                  <code>{l}</code>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <WorkspacePicker props={props} value={wsId} onChange={setWs} />
        <div className="row small">
          <label className="row">
            <input type="checkbox" checked={failingTest} onChange={(e) => setFailingTest(e.target.checked)} />
            Ask for a failing test first
          </label>
          <label className="row">
            <input type="checkbox" checked={dryRun} onChange={(e) => setDryRun(e.target.checked)} />
            Dry run (add nothing)
          </label>
          <Button size="sm" icon="refresh" busy={busy} disabled={!wsId} onClick={() => void run()}>
            Converge
          </Button>
        </div>
        {report ? <ConvergeResult report={report} /> : null}
      </div>
    </Card>
  );
}

/** The report: summary, change size, and the left / built / unchecked lists (plain text only). */
export function ConvergeResult({ report }: { report: ConvergeReport }) {
  return (
    <div className="stack" aria-live="polite">
      <div className="row">
        <span className="small">{convergeSummary(report)}</span>
        <Badge tone={LANE_TONE[report.lane]}>{laneLabel(report.lane)}</Badge>
        {report.truncated ? <Badge tone="warn">Folder too large: only part was read</Badge> : null}
        {report.codeNotRead ? <Badge tone="warn">{`${report.codeNotRead} code file(s) over 1 MiB or not text were not read`}</Badge> : null}
      </div>
      {report.left.length ? (
        <section className="stack" aria-label="Left to build">
          <h4>Left to build ({report.left.length})</h4>
          {report.left.map((l) => (
            <div key={l.id} className="dev-item">
              <div className="row">
                <strong>{l.title}</strong>
                {l.state ? <Badge tone={l.state === "done" ? "danger" : "neutral"}>{l.state}</Badge> : null}
                {l.added ? <Badge tone="info">added to Triage</Badge> : l.alreadyListed ? <Badge tone="neutral">already listed</Badge> : null}
              </div>
              <ul className="small">
                {l.missing.map((m) => (
                  <li key={m.line}>
                    <code>{m.line}</code> <span className="muted">({m.why})</span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </section>
      ) : null}
      {report.built.length ? (
        <details>
          <summary className="small">Built ({report.built.length})</summary>
          <ul className="small">
            {report.built.map((b) => (
              <li key={b.id}>
                {b.title}
                {b.openLeft ? <span className="muted"> (its &ldquo;Left&rdquo; item is still open: close it when you agree)</span> : null}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      {report.unchecked.length ? (
        <details>
          <summary className="small">Without acceptance lines ({report.unchecked.length})</summary>
          <ul className="small">
            {report.unchecked.map((u) => (
              <li key={u.id}>{u.title}</li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
