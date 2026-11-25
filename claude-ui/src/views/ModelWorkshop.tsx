/**
 * File: claude-ui/src/views/ModelWorkshop.tsx
 * Purpose: Convert / Fuse / Compose wizard shown as a Models tab. Auto-detects local models (shell scan), then
 *          builds validated, copy-ready job commands/specs. Nothing is executed from here.
 */
import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Segmented, Select, Skeleton, Switch } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { useAsync } from "../lib/store";
import {
  FUSE_ALGORITHMS,
  composeSpec,
  conversionTargets,
  convertCommand,
  fuseSpec,
  normalizeWeights,
  validateCompose,
  validateFuse,
  type FuseAlgorithm,
  type FuseInput,
} from "../lib/unxModels";
import type { LocalModel, ModelFormat, ScanResult } from "../bridge/types";

function useLocalModels() {
  const bridge = useBridge();
  return useAsync(() => bridge.models.scan().then((r: ScanResult) => ({ ok: true as const, data: r.models as unknown })), []);
}

function Convert({ models }: { models: LocalModel[] }) {
  const [path, setPath] = useState("");
  const [target, setTarget] = useState<ModelFormat | "">("");
  const [calibrate, setCalibrate] = useState(true);
  const [sparsity, setSparsity] = useState(false);
  const [out, setOut] = useState("./compiled");
  const model = models.find((m) => m.path === path);
  const targets = model ? conversionTargets(model.format) : [];
  const chosen = targets.find((t) => t.target === target);
  let result: ReturnType<typeof convertCommand> | null = null;
  let err = "";
  if (model && chosen) {
    try {
      result = convertCommand({ input: model.path, outputDir: out, target: chosen.target, calibrate, profileSparsity: sparsity });
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    }
  }
  return (
    <Card title="Convert" subtitle="Detected model → target format">
      <Field label="Detected model" htmlFor="ws-model">
        <Select id="ws-model" value={path} onChange={(e) => { setPath(e.target.value); setTarget(""); }} options={[{ value: "", label: models.length ? "Choose a model…" : "No local models found" }, ...models.map((m) => ({ value: m.path, label: `${m.name} (${m.format})` }))]} />
      </Field>
      {model ? (
        <Field label="Convert to" htmlFor="ws-target">
          <Select id="ws-target" value={target} onChange={(e) => setTarget(e.target.value as ModelFormat)} options={[{ value: "", label: targets.length ? "Choose a target…" : "No conversion paths" }, ...targets.map((t) => ({ value: t.target, label: `${t.target} – ${t.note}${t.status === "planned" ? " (planned)" : ""}` }))]} />
        </Field>
      ) : null}
      {chosen?.target === "nexus-ternary" ? (
        <>
          <Field label="Output folder" htmlFor="ws-out"><Input id="ws-out" value={out} onChange={(e) => setOut(e.target.value)} /></Field>
          <div className="row" style={{ gap: 8 }}><Switch label="Calibrate (SVD report)" checked={calibrate} onChange={setCalibrate} /> Calibrate</div>
          <div className="row" style={{ gap: 8 }}><Switch label="Profile sparsity" checked={sparsity} onChange={setSparsity} /> Profile sparsity</div>
        </>
      ) : null}
      {err ? <Callout tone="danger">{err}</Callout> : null}
      {result ? (
        <>
          <Badge tone={result.status === "available" ? "ok" : "warn"}>{result.status === "available" ? "Tool available" : "Planned – backend not shipped"}</Badge>
          <CodeBlock code={result.command} label="Conversion command" />
        </>
      ) : null}
    </Card>
  );
}

function Fuse({ models }: { models: LocalModel[] }) {
  const [algo, setAlgo] = useState<FuseAlgorithm>("linear");
  const [inputs, setInputs] = useState<FuseInput[]>([]);
  const [output, setOutput] = useState("fused-model");
  const problem = inputs.length ? validateFuse(algo, inputs) : "Add models to fuse.";
  const toggle = (name: string) =>
    setInputs((cur) => normalizeWeights(cur.some((i) => i.model === name) ? cur.filter((i) => i.model !== name) : [...cur, { model: name, weight: 1 / (cur.length + 1) }]));
  return (
    <Card title="Fuse & merge" subtitle="Combine models into one">
      <Field label="Algorithm" htmlFor="ws-algo">
        <Select id="ws-algo" value={algo} onChange={(e) => setAlgo(e.target.value as FuseAlgorithm)} options={FUSE_ALGORITHMS.map((a) => ({ value: a.value, label: a.label }))} />
      </Field>
      <fieldset>
        <legend className="field-label">Source models</legend>
        {models.map((m) => (
          <label key={m.path} style={{ display: "block" }}>
            <input type="checkbox" checked={inputs.some((i) => i.model === m.name)} onChange={() => toggle(m.name)} /> {m.name} <span className="muted small">{m.format}</span>
          </label>
        ))}
      </fieldset>
      {inputs.map((i) => (
        <Field key={i.model} label={`${i.model} weight: ${i.weight.toFixed(2)}`} htmlFor={`w-${i.model}`}>
          <input id={`w-${i.model}`} type="range" min={0} max={1} step={0.01} value={i.weight} onChange={(e) => setInputs(inputs.map((x) => (x.model === i.model ? { ...x, weight: Number(e.target.value) } : x)))} />
        </Field>
      ))}
      <Field label="Output name" htmlFor="ws-fout"><Input id="ws-fout" value={output} onChange={(e) => setOutput(e.target.value)} /></Field>
      {inputs.length > 0 ? <Button onClick={() => setInputs(normalizeWeights(inputs))}>Normalise weights</Button> : null}
      {problem ? <Callout tone="warn">{problem}</Callout> : <><Badge tone="warn">Planned – runtime endpoint not shipped</Badge><CodeBlock code={fuseSpec(algo, inputs, output)} label="Fuse job spec" /></>}
    </Card>
  );
}

function Compose({ models }: { models: LocalModel[] }) {
  const [name, setName] = useState("my-model");
  const [mode, setMode] = useState<"linked" | "packed">("linked");
  const [payloads, setPayloads] = useState<string[]>([]);
  const spec = { name, mode, payloads };
  const problem = validateCompose(spec);
  return (
    <Card title="Compose .nxm" subtitle="Bundle payloads into a container">
      <Field label="Container name" htmlFor="ws-cname"><Input id="ws-cname" value={name} onChange={(e) => setName(e.target.value)} /></Field>
      <Segmented label="Payload mode" value={mode} onChange={setMode} options={[{ value: "linked", label: "Linked" }, { value: "packed", label: "Packed" }]} />
      <fieldset>
        <legend className="field-label">Payloads</legend>
        {models.map((m) => (
          <label key={m.path} style={{ display: "block" }}>
            <input type="checkbox" checked={payloads.includes(m.name)} onChange={() => setPayloads((p) => (p.includes(m.name) ? p.filter((x) => x !== m.name) : [...p, m.name]))} /> {m.name}
          </label>
        ))}
      </fieldset>
      {problem ? <Callout tone="warn">{problem}</Callout> : <><Badge tone="warn">Planned – runtime endpoint not shipped</Badge><CodeBlock code={composeSpec(spec)} label="Compose job spec" /></>}
    </Card>
  );
}

export function ModelWorkshop() {
  const list = useLocalModels();
  const [step, setStep] = useState<"convert" | "fuse" | "compose">("convert");
  const models = useMemo(() => (list.data as LocalModel[] | undefined) ?? [], [list.data]);
  if (list.loading && !list.data) return <Skeleton lines={6} />;
  return (
    <div className="stack">
      <Segmented label="Workshop step" value={step} onChange={setStep} options={[{ value: "convert", label: "Convert" }, { value: "fuse", label: "Fuse & merge" }, { value: "compose", label: "Compose" }]} />
      {step === "convert" ? <Convert models={models} /> : step === "fuse" ? <Fuse models={models} /> : <Compose models={models} />}
    </div>
  );
}
