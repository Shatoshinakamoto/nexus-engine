/**
 * File: claude-ui/src/components/MeasureSpeed.tsx
 * Purpose: Runtime > Device tuner > "Measure a model" (UIX-17). The estimate above it calculates; this card runs an
 *          installed model with twelve settings and shows how fast each was here.
 * Inputs: the runtime's model list. Outputs: one `tunerProfile` call; nothing is saved.
 * Security: the runtime runs one measurement at a time and only on the processor, never on the graphics card
 *           (CWE-400). Its answer is checked by shape (lib/measureSpeed.ts).
 */

import { useState } from "react";
import { asLoad, useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import { measureBody, parseMeasured, type Measured } from "../lib/measureSpeed";
import { useRuntimeUp } from "./PictureMaker";
import { NumberInput } from "./pickers";
import { Button, Callout, Card, Field, Select, TableWrap } from "./ui";

const speed = (n: number) => `${n < 10 ? n.toFixed(1) : Math.round(n)} tokens/s`;

export function MeasureSpeed() {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const models = useAsync(() => asLoad(bridge.runtime.call<{ data?: { id: string }[] }>("models")), [up]);
  const [model, setModel] = useState("");
  const [wanted, setWanted] = useState("12");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ model: string; m: Measured } | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const names = (models.data?.data ?? []).map((m) => m.id).filter((id) => typeof id === "string");

  const run = async () => {
    const body = measureBody(model, wanted);
    setDone(null);
    if (typeof body === "string") return setProblem(body);
    setProblem(null);
    setBusy(true);
    const r = await bridge.runtime.call<unknown>("tunerProfile", body);
    setBusy(false);
    if (!r.ok) {
      return setProblem(
        r.code === "E_TIMEOUT"
          ? "This model needs more than two minutes for all tries. Choose a smaller one. The runtime still finishes the tries it began."
          : r.error,
      );
    }
    const m = parseMeasured(r.data);
    if (m) setDone({ model, m });
    else setProblem("The runtime's answer was not a measurement.");
  };

  const best = done?.m.best ?? null;
  return (
    <Card title="Measure a model on this computer" subtitle="Runs it with twelve settings on the processor. Nothing is changed or saved.">
      <div className="stack">
        <div className="grid cols-2">
          <Field label="Model" htmlFor="ms-model">
            <Select id="ms-model" value={model} disabled={busy} onChange={(e) => setModel(e.target.value)} options={[{ value: "", label: names.length ? "Choose a model…" : "The runtime has no model" }, ...names.map((n) => ({ value: n, label: n }))]} />
          </Field>
          <Field label="Speed you want (tokens per second)" htmlFor="ms-speed">
            <NumberInput id="ms-speed" value={wanted} min={1} step={1} disabled={busy} choices={[{ value: "5", label: "5, reading along" }, { value: "12", label: "12, comfortable" }, { value: "30", label: "30, for long answers" }]} onChange={(e) => setWanted(e.target.value)} />
          </Field>
        </div>
        <div className="row">
          <Button icon="gauge" busy={busy} disabled={!up || !model} onClick={() => void run()}>Measure</Button>
          <span className="small muted">{busy ? "Measuring. Other answers are slower until it is done." : "About a minute for a small model."}</span>
        </div>
        <div aria-live="polite">
          {problem ? <Callout tone="danger" title="Not measured">{problem}</Callout> : null}
          {done ? (
            <Callout tone={done.m.reached ? "ok" : "warn"} title={best ? `Fastest here: ${speed(best.speed)}` : "No setting kept the answer the same"}>
              {best ? `${done.model} with ${best.threads} ${best.threads === 1 ? "thread" : "threads"}, ${best.drafting.toLowerCase()}, the question read ${best.reading}. The first word came after ${Math.round(best.firstWordMs)} ms. ` : ""}
              {done.m.reached ? "" : `That is below the ${wanted} you want. `}
              {!done.m.reached && done.m.limit !== null ? `The memory of this computer allows about ${speed(done.m.limit)} with this model without drafting; a smaller model is faster.` : ""}
            </Callout>
          ) : null}
        </div>
        {done ? (
          <TableWrap label="All settings that were tried">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Speed</th>
                  <th scope="col">First word</th>
                  <th scope="col">Threads</th>
                  <th scope="col">Drafting</th>
                  <th scope="col">Question read</th>
                  <th scope="col">Same answer</th>
                </tr>
              </thead>
              <tbody>
                {done.m.trials.map((t, i) => (
                  <tr key={i} className={t.usable ? undefined : "muted"}>
                    <td>{speed(t.speed)}</td>
                    <td>{Math.round(t.firstWordMs)} ms</td>
                    <td>{t.threads}</td>
                    <td>{t.drafting}</td>
                    <td>{t.reading}</td>
                    <td>{t.usable ? `${Math.round(t.same * 100)} %` : t.why}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : null}
      </div>
    </Card>
  );
}
