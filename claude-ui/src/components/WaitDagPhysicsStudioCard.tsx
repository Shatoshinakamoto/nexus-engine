/**
 * File: claude-ui/src/components/WaitDagPhysicsStudioCard.tsx
 * Purpose: Shows the wait timers the local runtime really holds for the session `desktop-research-01`, read on a button
 *          press. Adding a timer and firing a wake event from this card are not built yet (VID-1).
 * Inputs: the answer of the `waitsMcpCall` bridge method. Outputs: one `nexus_wait_dag_step` call with 0 elapsed seconds.
 * Security: shows only values the runtime returned, never a default in their place (CWE-754). React text nodes only
 *           (`CWE-79`); no polling (`CCR-1`, `CCR-5`).
 */
import { useState } from "react";
import { Badge, Button, Callout, Card, Field, Select } from "./ui";
import { useBridge } from "../lib/bridge-context";
import { readWaitDagDispatch, type LiveWaitDagView } from "../shared/waitDagPhysics";

const SESSION_ID = "desktop-research-01";
/** The only choice of a select that no code reads. */
const NOT_BUILT = [{ value: "", label: "Not built yet" }];

/** The card. Errors from the runtime are shown as errors and clear the last reading. */
export function WaitDagPhysicsStudioCard() {
  const bridge = useBridge();
  const [view, setView] = useState<LiveWaitDagView | null>(null);
  const [errorMsg, setErrorMsg] = useState("");
  const [busy, setBusy] = useState(false);

  // Button-triggered only: nothing is read while the card just sits open (CCR-1, CCR-5).
  const sync = async () => {
    setBusy(true);
    setErrorMsg("");
    setView(null);
    try {
      const res = await bridge.runtime.call<unknown>("waitsMcpCall", {
        session_id: SESSION_ID,
        tool: "nexus_wait_dag_step",
        arguments: { elapsed_secs: 0 },
      });
      if (!res.ok) {
        setErrorMsg(`Live WaitDAG sync unavailable: ${res.error}`);
        return;
      }
      const read = readWaitDagDispatch(res.data);
      if (read) setView(read);
      else setErrorMsg("The runtime answered in a form this app does not know, so nothing is shown.");
    } catch (e) {
      setErrorMsg(`Live WaitDAG sync unavailable: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="WaitDAG timers" subtitle="What the local runtime holds for this app's wait session.">
      <div className="stack" style={{ gap: 12 }}>
        <div className="row" style={{ gap: 10, flexWrap: "wrap", alignItems: "flex-end" }}>
          <Field label="Timer preset">
            <Select disabled value="" options={NOT_BUILT} />
          </Field>
          <Field label="Wake event">
            <Select disabled value="" options={NOT_BUILT} />
          </Field>
          <Button disabled>Add timer (not built yet)</Button>
          <Button disabled>Fire wake event (not built yet)</Button>
          <Button busy={busy} onClick={() => void sync()}>
            Sync Live WaitDAG (MCP)
          </Button>
        </div>

        {errorMsg ? <Callout tone="warn">{errorMsg}</Callout> : null}

        {view ? (
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <Badge tone="info">{`Active timers: ${view.activeTimers}`}</Badge>
            <Badge tone="neutral">{`Next subtask: ${view.nextSubtaskId ?? "none"}`}</Badge>
            <Badge tone="neutral">{`Skipped because they would interrupt: ${view.skippedInterrupting}`}</Badge>
          </div>
        ) : (
          <p className="small">No data yet. Press Sync to read it from the runtime.</p>
        )}
      </div>
    </Card>
  );
}
