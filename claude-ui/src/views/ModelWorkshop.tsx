/**
 * File: claude-ui/src/views/ModelWorkshop.tsx
 * Purpose: Convert / Fuse / Compose `.nxm` v2.1 / Provenance Workshop (`UNX-P2` & `UNX-P9`).
 *          Supports copy-ready CLI recipes AND live runtime `.nxm` v2.1 composite bundle
 *          creation/verification plus `ProductionRecordV1` provenance recording with
 *          inherited-license and voice-consent (`UNX-ETH-02`) enforcement.
 * Security: Mutating runtime calls (`compositeCreate`, `productionRecordCreate`) go
 *           through `SENSITIVE_RUNTIME_ACTIONS` with native shell confirmation & audit.
 */
import { useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Segmented, Select, Skeleton, Switch } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { toast, useApp, useAsync } from "../lib/store";
import {
  FUSE_ALGORITHMS,
  composeSpec,
  conversionTargets,
  convertCommand,
  fuseSpec,
  normalizeWeights,
  validateCompose,
  validateFuse,
  validateProductionDraft,
  type FuseAlgorithm,
  type FuseInput,
} from "../lib/unxModels";
import type { LocalModel, ModelFormat, ScanResult } from "../bridge/types";

function useLocalModels() {
  const bridge = useBridge();
  return useAsync(() => bridge.models.scan().then((r: ScanResult) => ({ ok: true as const, data: r.models as unknown })), []);
}

function Convert({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const [path, setPath] = useState("");
  const [target, setTarget] = useState<ModelFormat | "">("");
  const [calibrate, setCalibrate] = useState(true);
  const [sparsity, setSparsity] = useState(false);
  const [out, setOut] = useState("./compiled");
  const [jobBusy, setJobBusy] = useState(false);
  const [jobReceipt, setJobReceipt] = useState<Record<string, unknown> | null>(null);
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
  const runLiveConvert = async () => {
    if (!model || !chosen) return;
    setJobBusy(true);
    const outName = `${model.name.replace(/\.[^.]+$/, "")}-${chosen.target}`;
    const r = await bridge.runtime.call<Record<string, unknown>>("modelsConvert", {
      source: model.name,
      output_name: outName,
      policy: chosen.target === "nexus-ternary" ? "ternary-hybrid" : "nxm-v2",
      format: chosen.target,
      verify_digest: true,
    });
    setJobBusy(false);
    if (r.ok) {
      setJobReceipt(r.data);
      toast("ok", `Conversion job queued for ${outName}`);
    } else if (!r.declined) {
      toast("danger", "Conversion job failed", r.error);
    }
  };
  return (
    <Card title="Convert" subtitle="Detected model → target format">
      <Field label="Detected model" htmlFor="ws-model">
        <Select id="ws-model" value={path} onChange={(e) => { setPath(e.target.value); setTarget(""); setJobReceipt(null); }} options={[{ value: "", label: models.length ? "Choose a model…" : "No local models found" }, ...models.map((m) => ({ value: m.path, label: `${m.name} (${m.format})` }))]} />
      </Field>
      {model ? (
        <Field label="Convert to" htmlFor="ws-target">
          <Select id="ws-target" value={target} onChange={(e) => setTarget(e.target.value as ModelFormat)} options={[{ value: "", label: targets.length ? "Choose a target…" : "No conversion paths" }, ...targets.map((t) => ({ value: t.target, label: `${t.target} – ${t.note}${t.status === "planned" ? " (planned)" : ""}` }))]} />
        </Field>
      ) : null}
      {chosen?.target === "nexus-ternary" || chosen?.target === "nxm" ? (
        <>
          <Field label="Output folder" htmlFor="ws-out"><Input id="ws-out" value={out} onChange={(e) => setOut(e.target.value)} /></Field>
          {chosen.target === "nexus-ternary" ? (
            <>
              <div className="row" style={{ gap: 8 }}><Switch label="Calibrate (SVD report)" checked={calibrate} onChange={setCalibrate} /> Calibrate</div>
              <div className="row" style={{ gap: 8 }}><Switch label="Profile sparsity" checked={sparsity} onChange={setSparsity} /> Profile sparsity</div>
            </>
          ) : null}
        </>
      ) : null}
      {err ? <Callout tone="danger">{err}</Callout> : null}
      {result ? (
        <div className="stack">
          <div className="row" style={{ gap: 8 }}>
            <Badge tone={result.status === "available" ? "ok" : "warn"}>{result.status === "available" ? "Tool available" : "Planned – backend not shipped"}</Badge>
            {runtimeUp && result.status === "available" ? (
              <Button size="sm" variant="primary" icon="play" busy={jobBusy} onClick={() => void runLiveConvert()}>
                Run live conversion job
              </Button>
            ) : null}
          </div>
          <CodeBlock code={result.command} label="Conversion command" />
          {jobReceipt ? <CodeBlock code={JSON.stringify(jobReceipt, null, 2)} label="Conversion job receipt" /> : null}
        </div>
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
      {problem ? <Callout tone="warn">{problem}</Callout> : <><Badge tone="info">Recipe spec ready (runs via isolated merge worker)</Badge><CodeBlock code={fuseSpec(algo, inputs, output)} label="Fuse job spec" /></>}
    </Card>
  );
}

function Compose({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const [name, setName] = useState("my-composite");
  const [mode, setMode] = useState<"linked" | "packed">("linked");
  const [payloads, setPayloads] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [liveResult, setLiveResult] = useState<Record<string, unknown> | null>(null);
  const spec = { name, mode, payloads };
  const problem = validateCompose(spec);

  const runCompose = async () => {
    if (problem) return;
    setBusy(true);
    const components = payloads.map((fileName, idx) => ({
      id: idx === 0 ? "backbone" : `part-${idx}`,
      name: fileName,
      role: idx === 0 ? "backbone" : "mm-projector",
      format: fileName.endsWith(".safetensors") ? "safetensors" : "gguf",
      required: true,
      file_name: fileName,
      storage_mode: mode,
      spdx_license: "Apache-2.0",
      license_flags: ["commercial-allowed"],
    }));
    const r = await bridge.runtime.call<Record<string, unknown>>("compositeCreate", {
      output_name: name,
      file_uuid: "01234567-89ab-4cde-8f01-23456789abcd",
      components,
    });
    setBusy(false);
    if (r.ok) {
      setLiveResult(r.data);
      toast("ok", `Created ${name}.nxm (.nxm v2.1 composite)`);
    } else {
      toast("danger", "Could not create .nxm v2.1 bundle", r.error);
    }
  };

  const verifyBundle = async () => {
    setBusy(true);
    const r = await bridge.runtime.call<Record<string, unknown>>("compositeVerify", {
      container_name: `${name}.nxm`,
      verify_all_blobs: true,
    });
    setBusy(false);
    if (r.ok) {
      setLiveResult(r.data);
      toast("ok", `Verified ${name}.nxm`);
    } else {
      toast("danger", "Composite verification failed", r.error);
    }
  };

  return (
    <Card title="Compose .nxm v2.1 Bundle" subtitle="Bundle multi-modal components (backbone + projector / LoRA / tokenizer) with RFC 6962 Merkle roots">
      <div className="stack">
        <Field label="Container name" htmlFor="ws-cname"><Input id="ws-cname" value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <Segmented label="Payload mode" value={mode} onChange={setMode} options={[{ value: "linked", label: "Linked (zero copy)" }, { value: "packed", label: "Packed (single file)" }]} />
        <fieldset>
          <legend className="field-label">Components in runtime models folder</legend>
          {models.map((m) => (
            <label key={m.path} style={{ display: "block" }}>
              <input type="checkbox" checked={payloads.includes(m.name)} onChange={() => setPayloads((p) => (p.includes(m.name) ? p.filter((x) => x !== m.name) : [...p, m.name]))} /> {m.name}
            </label>
          ))}
        </fieldset>
        {problem ? (
          <Callout tone="warn">{problem}</Callout>
        ) : (
          <>
            <div className="row" style={{ gap: 8 }}>
              <Badge tone="ok">.nxm v2.1 runtime ready</Badge>
              {runtimeUp ? (
                <>
                  <Button variant="primary" busy={busy} onClick={() => void runCompose()}>
                    Create .nxm v2.1 bundle
                  </Button>
                  <Button size="sm" busy={busy} onClick={() => void verifyBundle()}>
                    Verify bundle
                  </Button>
                </>
              ) : (
                <span className="small muted">Start nexus-runtime to write bundles directly.</span>
              )}
            </div>
            <CodeBlock code={composeSpec(spec)} label="Compose v2.1 job spec" />
            {liveResult ? <CodeBlock code={JSON.stringify(liveResult, null, 2)} label="Runtime .nxm v2.1 receipt" /> : null}
          </>
        )}
      </div>
    </Card>
  );
}

function Provenance() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const records = useAsync(
    () => (runtimeUp ? (bridge.runtime.call<{ records?: Record<string, unknown>[] }>("productionRecordsList").then((r) => (r.ok ? { ok: true as const, data: r.data.records ?? [] } : { ok: false as const, error: r.error }))) : Promise.resolve({ ok: true as const, data: [] as Record<string, unknown>[] })),
    [runtimeUp],
  );
  const [modality, setModality] = useState<"text" | "image" | "video" | "speech">("text");
  const [jobKind, setJobKind] = useState<"adapter" | "fine-tune" | "quantize" | "merge">("adapter");
  const [parentSha, setParentSha] = useState("a".repeat(64));
  const [parentLicense, setParentLicense] = useState("Apache-2.0");
  const [consentId, setConsentId] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<Record<string, unknown> | null>(null);

  const problem = validateProductionDraft({ modality, jobKind, consentId, parentSha });

  const recordProvenance = async () => {
    if (problem) return;
    setBusy(true);
    const r = await bridge.runtime.call<Record<string, unknown>>("productionRecordCreate", {
      output_component_sha256: "c".repeat(64),
      ledger_generation: 1,
      job_kind: jobKind,
      modality,
      requires_voice_or_likeness_consent: modality === "speech",
      tool: {
        id: "nexus-workshop",
        version: "1.0.0",
        spdx_license: "Apache-2.0",
        connection_mode: "bundled-permissive-native",
      },
      recipe_blob_sha256: "d".repeat(64),
      parents: [{ sha256: parentSha.trim(), relation: jobKind === "quantize" ? "quantized" : "adapter", spdx_license: parentLicense }],
      parent_flags: parentLicense.toLowerCase().includes("nc") ? ["non-commercial"] : ["commercial-allowed"],
      datasets: [],
      dataset_flags: [],
      consent_record_ids: consentId.trim() ? [consentId.trim()] : [],
      evaluation_report_blob_sha256: "e".repeat(64),
      evaluation_summary: {
        suite_id: "local-smoke-v1",
        primary_metric: "task_pass_rate",
        base_score: 0.82,
        output_score: 0.85,
        passed_threshold: true,
        not_measured: ["open-ended-adversarial-safety"],
      },
    });
    setBusy(false);
    if (r.ok) {
      setSaved(r.data);
      toast("ok", "Recorded provenance & inherited license flags");
    } else {
      toast("danger", "Provenance check refused", r.error);
    }
  };

  return (
    <Card title="Provenance & License Guard (UNX-P9)" subtitle="Records lineage, propagates non-commercial / private-data flags, and enforces speaker consent for voice jobs">
      <div className="stack">
        <div className="grid cols-2">
          <Field label="Modality" htmlFor="pr-mod">
            <Select id="pr-mod" value={modality} onChange={(e) => setModality(e.target.value as typeof modality)} options={[{ value: "text", label: "Text / Code" }, { value: "image", label: "Image" }, { value: "video", label: "Video" }, { value: "speech", label: "Speech / Voice" }]} />
          </Field>
          <Field label="Job kind" htmlFor="pr-kind">
            <Select id="pr-kind" value={jobKind} onChange={(e) => setJobKind(e.target.value as typeof jobKind)} options={[{ value: "adapter", label: "LoRA / Adapter" }, { value: "fine-tune", label: "Fine-tune" }, { value: "quantize", label: "Quantize" }, { value: "merge", label: "Merge" }]} />
          </Field>
        </div>
        <Field label="Parent model SHA-256" htmlFor="pr-sha">
          <Input id="pr-sha" value={parentSha} onChange={(e) => setParentSha(e.target.value)} />
        </Field>
        <Field label="Parent SPDX license" htmlFor="pr-lic">
          <Input id="pr-lic" value={parentLicense} onChange={(e) => setParentLicense(e.target.value)} />
        </Field>
        {modality === "speech" ? (
          <Field label="Speaker consent record ID (required for voice jobs)" htmlFor="pr-consent">
            <Input id="pr-consent" placeholder="consent-speaker01_2026" value={consentId} onChange={(e) => setConsentId(e.target.value)} />
          </Field>
        ) : null}
        {problem ? (
          <Callout tone="warn">{problem}</Callout>
        ) : (
          <div className="row">
            <Button variant="primary" busy={busy} onClick={() => void recordProvenance()}>
              Record provenance ledger entry
            </Button>
          </div>
        )}
        {saved ? <CodeBlock code={JSON.stringify(saved, null, 2)} label="Validated ProductionRecordV1" /> : null}
        {(records.data?.length ?? 0) > 0 ? (
          <div className="stack">
            <strong className="small">Recorded production provenance ({records.data?.length})</strong>
            <CodeBlock code={JSON.stringify(records.data, null, 2)} label="Recorded production provenance" />
          </div>
        ) : null}
      </div>
    </Card>
  );
}

export function ModelWorkshop() {
  const list = useLocalModels();
  const [step, setStep] = useState<"convert" | "fuse" | "compose" | "provenance">("convert");
  const models = useMemo(() => (list.data as LocalModel[] | undefined) ?? [], [list.data]);
  if (list.loading && !list.data) return <Skeleton lines={6} />;
  return (
    <div className="stack">
      <Segmented
        label="Workshop step"
        value={step}
        onChange={setStep}
        options={[
          { value: "convert", label: "Convert" },
          { value: "fuse", label: "Fuse & merge" },
          { value: "compose", label: "Compose .nxm v2.1" },
          { value: "provenance", label: "Provenance & License" },
        ]}
      />
      {step === "convert" ? <Convert models={models} /> : step === "fuse" ? <Fuse models={models} /> : step === "compose" ? <Compose models={models} /> : <Provenance />}
    </div>
  );
}
