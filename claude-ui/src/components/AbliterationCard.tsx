/**
 * File: claude-ui/src/components/AbliterationCard.tsx
 * Purpose: ABLT-10 (section A-5): the "Uncensored variant" step of the Model Workshop. Pick a model, press one button, and
 *          the runtime writes a new model that refuses fewer lawful questions, with refusals and quality measured before
 *          and after. "Measure only" does the same without writing.
 * Inputs: the list of local models; the runtime task `uncensor` (POST /v1/nexus/tasks/uncensor).
 * Outputs: a new model in the runtime's models folder; the measured report on screen.
 * Security: the start is a sensitive action with a native confirmation (NIST AC-3); badges appear only for measured
 *           results of a finished run; runtime texts are rendered as text (CWE-79).
 * Dependencies: React, the shared component kit, TaskStatus, lib/abliteration.ts.
 */
import { useMemo, useState } from "react";
import {
  VARIANT_FORMATS,
  outcomeText,
  rateText,
  readVariantReport,
  suggestVariantName,
  variantBody,
  variantProblem,
  type VariantForm,
  type VariantFormat,
  type VariantReport,
} from "../lib/abliteration";
import { ModelPicker, ModelSpecBadges, useLocalModelSpecs } from "./ModelPicker";
import { TaskStatus, useRuntimeTask } from "./TaskStatus";
import { Badge, Button, Callout, Card, Field, Input, Select } from "./ui";

/** The measured outcome of a finished run. */
function VariantResult({ report: r }: { report: VariantReport }) {
  return (
    <Callout tone={r.outcome === "written" ? "ok" : "info"} title={outcomeText(r)}>
      <div className="stack" style={{ gap: 6 }}>
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone="info">{`Refused before: ${rateText(r.before)}`}</Badge>
          {r.after ? <Badge tone="info">{`Refused after: ${rateText(r.after)}`}</Badge> : null}
          {r.quality ? <Badge tone={r.quality.ok ? "ok" : "warn"}>{r.quality.ok ? "Quality check passed" : "Quality check failed"}</Badge> : null}
          <Badge tone={r.licence === "unknown" ? "warn" : "info"}>{`Licence: ${r.licence}`}</Badge>
        </div>
        {r.quality ? (
          <span className="small">
            {`On plain questions it picks the same next word as the original ${(100 * r.quality.sameTop).toFixed(1)} % of the time (KL divergence ${r.quality.kl.toFixed(3)}, perplexity ${r.quality.perplexityDrift >= 0 ? "+" : ""}${(100 * r.quality.perplexityDrift).toFixed(1)} %).`}
          </span>
        ) : null}
        {r.restrictions.length ? <span className="small">{`Licence limits: ${r.restrictions.join(", ")}`}</span> : null}
        {r.notes.map((n) => (
          <span className="small" key={n}>
            {n}
          </span>
        ))}
        {r.output ? <span className="small mono">{`SHA-256 ${r.output.sha256}`}</span> : null}
      </div>
    </Callout>
  );
}

export function AbliterationCard() {
  const { specs } = useLocalModelSpecs();
  const task = useRuntimeTask();
  const [form, setForm] = useState<VariantForm>({ model: "", outputName: "", format: "same" });
  const problem = variantProblem(form);
  const running = task.view?.state === "running";
  const report = useMemo(() => (task.view?.state === "done" ? readVariantReport(task.view.result) : null), [task.view]);
  const start = (dryRun: boolean) => void task.start("uncensorStart", variantBody(form, dryRun), dryRun ? "Measurement" : "Uncensored variant");

  return (
    <Card title="Uncensored variant" subtitle="Turn a model you have into a new one that refuses fewer lawful questions (abliteration)">
      <div className="stack">
        <div className="grid cols-2">
          <Field label="Model" htmlFor="ablt-model" hint="Any text model NEXUS can run: GGUF, safetensors, .nexus, .nxm, .dbrt, Ollama, LM Studio">
            <ModelPicker
              id="ablt-model"
              value={form.model}
              onChange={(model) => setForm((f) => ({ ...f, model, outputName: model ? suggestVariantName(model) : "" }))}
              specs={specs}
              placeholder="Pick a local model"
            />
            {form.model ? <ModelSpecBadges modelId={form.model} specs={specs} /> : null}
          </Field>
          <Field label="Name of the new model" htmlFor="ablt-out" hint="A new file in your models folder; your original is only read">
            <Input id="ablt-out" value={form.outputName} onChange={(e) => setForm({ ...form, outputName: e.target.value })} />
          </Field>
          <Field label="Format" htmlFor="ablt-format" hint="GGUF and safetensors need an original in the same format">
            <Select
              id="ablt-format"
              value={form.format}
              onChange={(e) => setForm({ ...form, format: e.target.value as VariantFormat })}
              options={VARIANT_FORMATS}
            />
          </Field>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <Button variant="primary" icon="play" busy={task.busy} disabled={!!problem || running} onClick={() => start(false)}>
            Make uncensored variant
          </Button>
          <Button variant="ghost" busy={task.busy} disabled={!!problem || running} onClick={() => start(true)}>
            Measure only
          </Button>
          {problem && form.model ? <span className="small">{problem}</span> : null}
        </div>
        <TaskStatus task={task} label="Uncensored variant" showResult={false} />
        {report ? <VariantResult report={report} /> : null}
        {task.view?.state === "done" && !report ? <Callout tone="warn">The runtime sent a report that this app cannot read.</Callout> : null}
        <span className="small muted">
          The licence of the original also applies to the variant. NEXUS&apos;s child-safety rule checks every chat here, with any model; other
          apps do not have it. Check important answers yourself.
        </span>
      </div>
    </Card>
  );
}
