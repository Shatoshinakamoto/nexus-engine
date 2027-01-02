/**
 * File: claude-ui/src/components/WorkflowRunForm.tsx
 * Purpose: "Run this workflow" as a small form (roadmap UIX-24): the boxes that the builder marked as "ask each time",
 *          filled with the saved values, one Run button, and the result below. "Edit as JSON" stays for people who prefer it.
 * Inputs: a saved workflow, the registered tools (for the kind of each box) and the person's answers.
 * Outputs: calls `run` with the filled steps; the caller sends them to the proxy.
 * Security: lib/workflowForm.ts changes marked arguments only (CWE-915); `buildSteps` in the caller keeps the size limits; the
 *           native question before the run and the gateway's own policy are unchanged (NIST SP 800-53 AC-3).
 */

import { useMemo, useState } from "react";
import { fillSteps, workflowForm, type FormStep, type WorkflowInput } from "../lib/workflowForm";
import { SchemaForm } from "./SchemaForm";
import { Button, Callout, Card } from "./ui";

export function WorkflowRunForm({
  name,
  steps,
  inputs,
  schemaOf,
  changes,
  run,
  onEdit,
  onClose,
}: {
  name: string;
  steps: readonly FormStep[];
  inputs: readonly WorkflowInput[];
  schemaOf: (tool: string) => unknown;
  /** How many steps can change things, said before the run. */
  changes: number;
  run: (steps: FormStep[]) => Promise<void>;
  onEdit: () => void;
  onClose: () => void;
}) {
  const form = useMemo(() => workflowForm(steps, inputs, schemaOf), [steps, inputs, schemaOf]);
  // `null` until the person changes something, so the saved values follow a schema that arrives late.
  const [typed, setTyped] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const answers = typed ?? form.answers;

  const go = async () => {
    const filled = fillSteps(steps, inputs, answers);
    if (!filled.ok) return setProblem(filled.error);
    setBusy(true);
    await run(filled.steps);
    setBusy(false);
  };

  return (
    <Card title={`Run “${name}”`} subtitle={`${steps.length} step${steps.length === 1 ? "" : "s"}, in order. You are asked once more before it starts.`}>
      <div className="stack">
        {inputs.length > 0 ? (
          <SchemaForm label="What to use this time" schema={form.schema} value={answers} onChange={(json, p) => {
            setTyped(json);
            setProblem(p);
          }} />
        ) : (
          <Callout>This workflow asks for nothing and runs with its saved values. To ask for something each time, open it in the builder and tick “Ask each time” in a step.</Callout>
        )}
        {problem ? <div className="small danger-text" role="alert">{problem}</div> : null}
        <div className="row">
          <Button variant="primary" icon="play" busy={busy} disabled={problem !== null} onClick={() => void go()}>
            Run
          </Button>
          <Button onClick={onEdit}>Open in the builder</Button>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          {changes > 0 ? <span className="small muted">{changes} step{changes === 1 ? "" : "s"} can change things.</span> : null}
        </div>
      </div>
    </Card>
  );
}
