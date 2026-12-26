/**
 * File: claude-ui/src/components/BenchPick.tsx
 * Purpose: The desktop "Score on this computer" card (network benchmark scoring plan row NBS-47,
 *          docs/features/network-benchmark-scoring.md): the person names a benchmark and a minimum score, and the
 *          card shows the smallest installed model whose own signed result from THIS computer meets it, with the
 *          score, the number of questions and the hardware named in the result, and why each other model was not
 *          picked. A model can score differently on different hardware, so only results made here count.
 * Inputs: the person's form values (UNTRUSTED); the runtime's `benchPick` answer through the bridge.
 * Outputs: one read-only `benchPick` runtime call per click (GET /v1/nexus/bench/pick, management token added by
 *          the shell). Nothing is changed, downloaded or sent to other computers.
 * Security:
 *  - Form values are checked with the runtime's own rules before a call (lib/benchPick.ts, CWE-20).
 *  - The answer is shape-checked and cleaned; everything renders as React text (CWE-79, CWE-150).
 *  - The route is opt-in at the runtime (two environment settings); when they are missing the card says how to
 *    turn it on and shows nothing else (fail closed, CWE-636).
 * Dependencies: React, the shared component kit, lib/benchPick.ts, lib/sharePreview.ts (formatBytes).
 */

import { useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { parsePick, pickRefusal, pickRequest, PICK_BENCHMARKS, type PickAnswer } from "../lib/benchPick";
import { formatBytes } from "../lib/sharePreview";
import { Badge, Button, Callout, Card, Field, KeyValues, Select, Switch } from "./ui";
import { NumberInput } from "./pickers";

export function BenchPick() {
  const bridge = useBridge();
  const [benchmark, setBenchmark] = useState(PICK_BENCHMARKS[0].value);
  const [percent, setPercent] = useState("50");
  const [minItems, setMinItems] = useState("100");
  const [confident, setConfident] = useState(false);
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<PickAnswer | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const check = async () => {
    const req = pickRequest({ benchmark, percent, minItems, confident });
    if (!req.ok) {
      setProblem(req.problem);
      setAnswer(null);
      return;
    }
    setBusy(true);
    // The first check hashes every model file once, which can take a while for large models.
    const r = await bridge.runtime.call<unknown>("benchPick", req.request);
    setBusy(false);
    const a = r.ok ? parsePick(r.data) : null;
    setAnswer(a);
    setProblem(a ? null : pickRefusal(r.ok ? "The runtime answered in a form this app does not know." : r.error));
  };

  return (
    <Card
      title="Score on this computer"
      subtitle="Find the smallest installed model that reaches a benchmark score on this computer's own hardware. Only signed results made here count."
    >
      <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "flex-end" }}>
        <Field label="Benchmark" htmlFor="bench-pick-benchmark">
          <Select id="bench-pick-benchmark" value={benchmark} onChange={(e) => setBenchmark(e.target.value)} options={PICK_BENCHMARKS} />
        </Field>
        <Field label="Minimum score (%)" htmlFor="bench-pick-min">
          <NumberInput id="bench-pick-min" value={percent} maxLength={8} onChange={(e) => setPercent(e.target.value)} style={{ width: 110 }} min={0} max={100} step={1} />
        </Field>
        <Field label="Fewest questions" htmlFor="bench-pick-items" help="Results from shorter runs are not accepted.">
          <NumberInput id="bench-pick-items" value={minItems} maxLength={8} onChange={(e) => setMinItems(e.target.value)} style={{ width: 110 }} min={1} step={10} />
        </Field>
        <Field label="Sure to reach it" help="On: the lower end of the 95 % range of the result must reach the minimum, not only the score itself.">
          <Switch checked={confident} onChange={setConfident} label="The lower end of the 95 % range must reach the minimum" />
        </Field>
        <Button variant="primary" busy={busy} onClick={check}>
          Check
        </Button>
      </div>
      <div style={{ marginTop: 12, display: "grid", gap: 8 }}>
        {problem ? <Callout tone="warn">{problem}</Callout> : null}
        {answer ? (
          answer.pick ? (
            <>
              <Callout tone="ok" title={answer.pick.name}>
                is the smallest installed model that meets the minimum on this computer.
              </Callout>
              <KeyValues
                items={[
                  ["Score here", `${answer.pick.percent} % on ${answer.pick.items} questions`],
                  ["Hardware in the result", answer.pick.hardware || "not stated"],
                  ["Size", formatBytes(answer.pick.bytes)],
                  ["Model content id", <code key="cid">{answer.pick.modelCid}</code>],
                ]}
              />
            </>
          ) : (
            <Callout tone="info">
              None of the {answer.models} installed model files meets this minimum on this computer.
            </Callout>
          )
        ) : null}
        {answer && answer.refused.length > 0 ? (
          <ul className="plain-list">
            {answer.refused.map((r) => (
              <li key={r.name}>
                <Badge>{r.name}</Badge> {r.reason}
              </li>
            ))}
          </ul>
        ) : null}
        {answer && answer.skippedFiles > 0 ? (
          <p className="muted">{answer.skippedFiles} result files in the results folder did not verify and were not used.</p>
        ) : null}
      </div>
    </Card>
  );
}
