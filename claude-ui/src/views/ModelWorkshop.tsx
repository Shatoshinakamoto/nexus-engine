/**
 * File: claude-ui/src/views/ModelWorkshop.tsx
 * Purpose: Convert / Fuse / Compose `.nxm` v2.1 / Provenance Workshop (`UNX-P2` & `UNX-P9`).
 *          Every action runs a real runtime job (mock audit 2026-11-29, MA-05..MA-08):
 *            - Convert: `modelsConvert` with a valid policy and `nxm-v2` format.
 *            - Fuse: `modelsFuse` (`POST /v1/nexus/jobs/fuse`), polled with `jobGet` / `jobResult`, then an
 *              optional one-click conversion of the published model to `.nxm`.
 *            - Compose: a fresh random file UUID and the licence the person names (NOASSERTION when unknown).
 *            - Provenance: shows only the records the runtime wrote for real jobs; nothing is invented.
 *            - Growth limits (owner 2026-11-30): the most parameters and disk space a growing model may reach, and the
 *              free space to keep; read with `growthLimitsGet`, saved with `growthLimitsSet`.
 * Inputs: local model scan (shell), runtime job records. Outputs: runtime job submissions.
 * Security: Mutating runtime calls (`modelsConvert`, `modelsFuse`, `compositeCreate`, `growthLimitsSet`) go through
 *           `SENSITIVE_RUNTIME_ACTIONS` with native shell confirmation & audit (NIST AC-3, AU-2). Request bodies are
 *           built by allow-listing helpers in `lib/unxModels.ts` (CWE-20); the runtime re-validates paths (CWE-22).
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Segmented, Select, Skeleton, Switch } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { toast, useApp, useAsync } from "../lib/store";
import {
  CONVERT_POLICIES,
  FUSE_ALGORITHMS,
  composeSpec,
  conversionTargets,
  convertCommand,
  convertRequest,
  fuseRequest,
  jobIsTerminal,
  normalizeWeights,
  validateCompose,
  validateFuse,
  type ConvertPolicy,
  type FuseAlgorithm,
  type FuseInput,
} from "../lib/unxModels";
import type { LocalModel, ModelFormat, ScanResult } from "../bridge/types";
import { describe as describeLimits, fromForm, toForm, type GrowthLimits as GrowthPolicy, type GrowthLimitsForm } from "../lib/growthLimits";

function useLocalModels() {
  const bridge = useBridge();
  return useAsync(() => bridge.models.scan().then((r: ScanResult) => ({ ok: true as const, data: r.models as unknown })), []);
}

type JobRecord = { id?: string; state?: string; error?: string | null; progress?: unknown };

/**
 * Polls a runtime job every 2 s until it is final, then loads its result once.
 * @param jobId the id the submit call returned, or null when nothing runs.
 * Security: the id is checked against the runtime's own shape in the endpoint table before it is put in a path.
 */
function useJobPoll(jobId: string | null) {
  const bridge = useBridge();
  const [record, setRecord] = useState<JobRecord | null>(null);
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    setRecord(null);
    setResult(null);
    if (!jobId) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      const r = await bridge.runtime.call<JobRecord & { job?: JobRecord }>("jobGet", { job_id: jobId });
      if (!live.current) return;
      const rec = r.ok ? (r.data.job ?? r.data) : { state: "failed", error: r.error };
      setRecord(rec);
      if (jobIsTerminal(rec.state)) {
        if (rec.state === "completed") {
          const res = await bridge.runtime.call<Record<string, unknown>>("jobResult", { job_id: jobId });
          if (live.current && res.ok) setResult(res.data);
        }
        return;
      }
      timer = setTimeout(() => void tick(), 2000);
    };
    void tick();
    return () => {
      live.current = false;
      if (timer) clearTimeout(timer);
    };
  }, [bridge, jobId]);
  return { record, result };
}

/** Pulls the job id out of a submit answer (`{ job: { id } }`). */
function submittedJobId(data: Record<string, unknown>): string | null {
  const job = data.job as { id?: unknown } | undefined;
  return typeof job?.id === "string" ? job.id : null;
}

function Convert({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const [path, setPath] = useState("");
  const [target, setTarget] = useState<ModelFormat | "">("");
  const [calibrate, setCalibrate] = useState(true);
  const [sparsity, setSparsity] = useState(false);
  const [out, setOut] = useState("./compiled");
  const [policy, setPolicy] = useState<ConvertPolicy>("q8_0");
  const [jobBusy, setJobBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useJobPoll(jobId);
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
    const outName = `${model.name.replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9._-]/g, "-").slice(0, 48)}-${policy}`;
    let body: Record<string, unknown>;
    try {
      // MA-08: the ternary target uses a ternary policy; the .nxm target uses the policy the person picked.
      body = convertRequest(model.path, outName, chosen.target === "nexus-ternary" && !policy.startsWith("ternary") ? "ternary-hybrid" : policy);
    } catch (e) {
      toast("danger", "Conversion request refused", e instanceof Error ? e.message : String(e));
      return;
    }
    setJobBusy(true);
    const r = await bridge.runtime.call<Record<string, unknown>>("modelsConvert", body);
    setJobBusy(false);
    if (r.ok) {
      setJobId(submittedJobId(r.data));
      toast("ok", `Conversion job queued for ${String(body.output_name)}`);
    } else if (!r.declined) {
      toast("danger", "Conversion job failed", r.error);
    }
  };
  return (
    <Card title="Convert" subtitle="Detected model → target format">
      <Field label="Detected model" htmlFor="ws-model">
        <Select id="ws-model" value={path} onChange={(e) => { setPath(e.target.value); setTarget(""); setJobId(null); }} options={[{ value: "", label: models.length ? "Choose a model…" : "No local models found" }, ...models.map((m) => ({ value: m.path, label: `${m.name} (${m.format})` }))]} />
      </Field>
      {model ? (
        <Field label="Convert to" htmlFor="ws-target">
          <Select id="ws-target" value={target} onChange={(e) => setTarget(e.target.value as ModelFormat)} options={[{ value: "", label: targets.length ? "Choose a target…" : "No conversion paths" }, ...targets.map((t) => ({ value: t.target, label: `${t.target} – ${t.note}${t.status === "planned" ? " (planned)" : ""}` }))]} />
        </Field>
      ) : null}
      {chosen?.target === "nexus-ternary" || chosen?.target === "nxm" ? (
        <>
          <Field label="Quantisation" htmlFor="ws-policy">
            <Select id="ws-policy" value={policy} onChange={(e) => setPolicy(e.target.value as ConvertPolicy)} options={CONVERT_POLICIES.filter((p) => chosen.target !== "nexus-ternary" || p.startsWith("ternary")).map((p) => ({ value: p, label: p }))} />
          </Field>
          <Field label="Output folder (command line only)" htmlFor="ws-out"><Input id="ws-out" value={out} onChange={(e) => setOut(e.target.value)} /></Field>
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
                Convert to .nxm now
              </Button>
            ) : null}
          </div>
          <CodeBlock code={result.command} label="Conversion command" />
          {jobId ? <JobStatus record={job.record} result={job.result} label="Conversion job" /> : null}
        </div>
      ) : null}
    </Card>
  );
}

/** Shows a job's live state and, once it finished, its result. */
function JobStatus({ record, result, label }: { record: JobRecord | null; result: Record<string, unknown> | null; label: string }) {
  const state = record?.state ?? "queued";
  const tone = state === "completed" ? "ok" : state === "failed" || state === "cancelled" ? "danger" : "info";
  return (
    <div className="stack">
      <div className="row" style={{ gap: 8 }}>
        <Badge tone={tone}>{`${label}: ${state}`}</Badge>
        {record?.error ? <span className="small muted">{String(record.error)}</span> : null}
      </div>
      {result ? <CodeBlock code={JSON.stringify(result, null, 2)} label={`${label} result`} /> : null}
    </div>
  );
}

function Fuse({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const [algo, setAlgo] = useState<FuseAlgorithm>("linear");
  const [inputs, setInputs] = useState<FuseInput[]>([]);
  const [licenses, setLicenses] = useState<Record<string, string>>({});
  const [base, setBase] = useState("");
  const [output, setOutput] = useState("fused-model");
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [convertId, setConvertId] = useState<string | null>(null);
  const job = useJobPoll(jobId);
  const conv = useJobPoll(convertId);
  const needsBase = algo === "ties" || algo === "dare";
  const fuseFormats = new Set(["gguf", "safetensors"]);
  const usable = models.filter((m) => fuseFormats.has(m.format));
  const problem = inputs.length ? validateFuse(algo, inputs) ?? (needsBase && !base ? `${algo.toUpperCase()} needs a base model.` : null) : "Add models to fuse.";
  // The model path is sent: the runtime accepts an absolute path to the person's own file and checks it.
  const toggle = (p: string) =>
    setInputs((cur) => normalizeWeights(cur.some((i) => i.model === p) ? cur.filter((i) => i.model !== p) : [...cur, { model: p, weight: 1 / (cur.length + 1) }]));
  const nameOf = (p: string) => models.find((m) => m.path === p)?.name ?? p;
  const published = (job.result?.published ?? null) as { ok?: boolean; name?: string; reason?: string } | null;
  const report = (job.result?.report ?? null) as { mean_cosine_to_parents?: number[] } | null;

  const runFuse = async () => {
    let body: Record<string, unknown>;
    try {
      body = fuseRequest(algo, inputs, output.trim(), [...inputs.map((i) => licenses[i.model] ?? ""), licenses[base] ?? ""], needsBase ? base : undefined);
    } catch (e) {
      toast("danger", "Fuse request refused", e instanceof Error ? e.message : String(e));
      return;
    }
    setBusy(true);
    setConvertId(null);
    // SECURITY: `confirmed` is only sent after the shell's native confirmation dialog let this call through.
    const r = await bridge.runtime.call<Record<string, unknown>>("modelsFuse", { ...body, confirmed: true });
    setBusy(false);
    if (r.ok) {
      setJobId(submittedJobId(r.data));
      toast("ok", `Fuse job queued for ${output}`);
    } else if (!r.declined) {
      toast("danger", "Fuse job failed", r.error);
    }
  };

  const convertFused = async () => {
    if (!published?.ok || !published.name) return;
    let body: Record<string, unknown>;
    try {
      body = convertRequest(published.name, output.trim(), "q8_0");
    } catch (e) {
      toast("danger", "Conversion request refused", e instanceof Error ? e.message : String(e));
      return;
    }
    const r = await bridge.runtime.call<Record<string, unknown>>("modelsConvert", body);
    if (r.ok) setConvertId(submittedJobId(r.data));
    else if (!r.declined) toast("danger", "Conversion job failed", r.error);
  };

  return (
    <Card title="Fuse & merge" subtitle="Combine 2-8 local GGUF or SafeTensors models into one (runs in the runtime)">
      <Field label="Algorithm" htmlFor="ws-algo">
        <Select id="ws-algo" value={algo} onChange={(e) => setAlgo(e.target.value as FuseAlgorithm)} options={FUSE_ALGORITHMS.map((a) => ({ value: a.value, label: a.label }))} />
      </Field>
      <fieldset>
        <legend className="field-label">Source models (GGUF, Ollama blobs, SafeTensors or sharded SafeTensors)</legend>
        {usable.length === 0 ? <span className="small muted">No GGUF or SafeTensors models found.</span> : null}
        {usable.map((m) => (
          <label key={m.path} style={{ display: "block" }}>
            <input type="checkbox" checked={inputs.some((i) => i.model === m.path)} onChange={() => toggle(m.path)} /> {m.name} <span className="muted small">{m.format}</span>
          </label>
        ))}
      </fieldset>
      {inputs.map((i) => (
        <div key={i.model} className="grid cols-2">
          <Field label={`${nameOf(i.model)} weight: ${i.weight.toFixed(2)}`} htmlFor={`w-${i.model}`}>
            <input id={`w-${i.model}`} type="range" min={0} max={1} step={0.01} value={i.weight} onChange={(e) => setInputs(inputs.map((x) => (x.model === i.model ? { ...x, weight: Number(e.target.value) } : x)))} />
          </Field>
          <Field label="SPDX licence (blank = unknown)" htmlFor={`l-${i.model}`}>
            <Input id={`l-${i.model}`} placeholder="NOASSERTION" value={licenses[i.model] ?? ""} onChange={(e) => setLicenses({ ...licenses, [i.model]: e.target.value })} />
          </Field>
        </div>
      ))}
      {needsBase ? (
        <Field label="Base model (TIES / DARE)" htmlFor="ws-base">
          <Select id="ws-base" value={base} onChange={(e) => setBase(e.target.value)} options={[{ value: "", label: "Choose the base model…" }, ...usable.filter((m) => !inputs.some((i) => i.model === m.path)).map((m) => ({ value: m.path, label: `${m.name} (${m.format})` }))]} />
        </Field>
      ) : null}
      <Field label="Output name" htmlFor="ws-fout"><Input id="ws-fout" value={output} onChange={(e) => setOutput(e.target.value)} /></Field>
      {inputs.length > 0 ? <Button onClick={() => setInputs(normalizeWeights(inputs))}>Normalise weights</Button> : null}
      {problem ? (
        <Callout tone="warn">{problem}</Callout>
      ) : runtimeUp ? (
        <div className="row" style={{ gap: 8 }}>
          <Button variant="primary" icon="play" busy={busy} onClick={() => void runFuse()}>Fuse models</Button>
          <span className="small muted">GGUF inputs give a GGUF (F16) model; SafeTensors inputs give a SafeTensors folder with the first model's config and tokenizer.</span>
        </div>
      ) : (
        <span className="small muted">Start nexus-runtime to fuse models.</span>
      )}
      {jobId ? <JobStatus record={job.record} result={job.result} label="Fuse job" /> : null}
      {report?.mean_cosine_to_parents ? <span className="small">Similarity to each parent: {report.mean_cosine_to_parents.map((c) => c.toFixed(4)).join(", ")}</span> : null}
      {published && !published.ok ? <Callout tone="warn">The fused model was not added to the models folder: {published.reason}</Callout> : null}
      {published?.ok ? (
        <div className="row" style={{ gap: 8 }}>
          <Badge tone="ok">{`Published as ${published.name}`}</Badge>
          <Button size="sm" onClick={() => void convertFused()}>Convert to .nxm</Button>
        </div>
      ) : null}
      {convertId ? <JobStatus record={conv.record} result={conv.result} label="Conversion job" /> : null}
    </Card>
  );
}

function Compose({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const [name, setName] = useState("my-composite");
  const [mode, setMode] = useState<"linked" | "packed">("linked");
  const [payloads, setPayloads] = useState<string[]>([]);
  const [roles, setRoles] = useState<Record<string, string>>({});
  const [licenses, setLicenses] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [liveResult, setLiveResult] = useState<Record<string, unknown> | null>(null);
  const spec = { name, mode, payloads };
  const problem = validateCompose(spec);

  const runCompose = async () => {
    if (problem) return;
    setBusy(true);
    // MA-07: the role, format and licence come from the person and the scan, not from fixed values; an unknown
    // licence is left out (the runtime records NOASSERTION) instead of being claimed as Apache-2.0.
    const components = payloads.map((fileName, idx) => {
      const lic = (licenses[fileName] ?? "").trim();
      return {
        id: idx === 0 ? "backbone" : `part-${idx}`,
        name: fileName,
        role: roles[fileName] ?? (idx === 0 ? "backbone" : "adapter"),
        format: models.find((m) => m.name === fileName)?.format ?? "gguf",
        required: true,
        file_name: fileName,
        storage_mode: mode,
        ...(/^[A-Za-z0-9.+-]{1,64}$/.test(lic) ? { spdx_license: lic } : {}),
        license_flags: [],
      };
    });
    const r = await bridge.runtime.call<Record<string, unknown>>("compositeCreate", {
      output_name: name,
      // SECURITY: a fresh random v4 UUID per container from the platform CSPRNG (was a fixed value; CWE-330).
      file_uuid: crypto.randomUUID(),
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
        {payloads.map((p, idx) => (
          <div key={p} className="grid cols-2">
            <Field label={`${p} role`} htmlFor={`cr-${p}`}>
              <Select id={`cr-${p}`} value={roles[p] ?? (idx === 0 ? "backbone" : "adapter")} onChange={(e) => setRoles({ ...roles, [p]: e.target.value })} options={["backbone", "draft", "adapter", "mm-projector", "tokenizer", "data"].map((r) => ({ value: r, label: r }))} />
            </Field>
            <Field label="SPDX licence (blank = unknown)" htmlFor={`cl-${p}`}>
              <Input id={`cl-${p}`} placeholder="NOASSERTION" value={licenses[p] ?? ""} onChange={(e) => setLicenses({ ...licenses, [p]: e.target.value })} />
            </Field>
          </div>
        ))}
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

/**
 * Lists the provenance records the runtime wrote for real jobs (fuse, convert, production). MA-06: the old form
 * posted made-up output/recipe/evaluation hashes and scores 0.82 / 0.85; a record now only exists when a real job
 * produced the output, the recipe and the evaluation it names.
 */
function Provenance() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const records = useAsync(
    () => (runtimeUp ? (bridge.runtime.call<{ records?: Record<string, unknown>[] }>("productionRecordsList").then((r) => (r.ok ? { ok: true as const, data: r.data.records ?? [] } : { ok: false as const, error: r.error }))) : Promise.resolve({ ok: true as const, data: [] as Record<string, unknown>[] })),
    [runtimeUp],
  );
  const list = records.data ?? [];
  return (
    <Card title="Provenance & License Guard (UNX-P9)" subtitle="Lineage, inherited licence flags and consent records the runtime wrote for finished jobs">
      <div className="stack">
        <span className="small muted">
          Each fuse, conversion or production job writes its record when it finishes, with the real digests of its inputs,
          output, recipe and evaluation. Voice jobs are refused without a speaker consent record (UNX-ETH-02).
        </span>
        {!runtimeUp ? <span className="small muted">Start nexus-runtime to see its records.</span> : null}
        {records.error ? <Callout tone="warn">{records.error}</Callout> : null}
        {runtimeUp && !records.loading && list.length === 0 ? <span className="small muted">No records yet. Run a fuse or conversion job first.</span> : null}
        {list.length > 0 ? (
          <div className="stack">
            <div className="row" style={{ gap: 8 }}>
              <strong className="small">Recorded production provenance ({list.length})</strong>
              <Button size="sm" onClick={() => records.refresh()}>Refresh</Button>
            </div>
            <CodeBlock code={JSON.stringify(list, null, 2)} label="Recorded production provenance" />
          </div>
        ) : null}
      </div>
    </Card>
  );
}

/** Shape of `GET/POST /v1/nexus/growth/limits`. */
interface GrowthLimitsView {
  ok: boolean;
  limits?: GrowthPolicy;
  error?: string;
  persisted?: boolean;
  models_drive_free_bytes?: number | null;
}

/**
 * Growth limits settings card (owner 2026-11-30). The runtime enforces the limits on `nexus-runtime grow`, on live
 * growth routes and on train / fine-tune jobs, before and during the work (fail closed).
 * Security: saving is `growthLimitsSet`, a SENSITIVE_RUNTIME_ACTION (native confirmation + audit, NIST AC-3 / AU-2);
 * the body is built by `fromForm` from allow-listed numbers (CWE-20) and the runtime re-validates it.
 */
function GrowthLimitsCard() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && x.state === "running"));
  const [form, setForm] = useState<GrowthLimitsForm>({ paramsB: "", storageGiB: "", freeGiB: "10" });
  const [view, setView] = useState<GrowthLimitsView | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!runtimeUp) return;
    let live = true;
    void bridge.runtime.call<GrowthLimitsView>("growthLimitsGet").then((r) => {
      if (!live) return;
      if (r.ok) {
        setView(r.data);
        if (r.data.limits) setForm(toForm(r.data.limits));
      } else setErr(r.error);
    });
    return () => {
      live = false;
    };
  }, [bridge, runtimeUp]);

  const save = async (reset: boolean) => {
    const parsed = reset ? null : fromForm(form);
    if (parsed && !parsed.ok) {
      setErr(parsed.error);
      return;
    }
    setErr(null);
    setBusy(true);
    const r = await bridge.runtime.call<GrowthLimitsView>("growthLimitsSet", reset ? { reset: true } : parsed ? parsed.body : {});
    setBusy(false);
    if (r.ok && r.data.ok && r.data.limits) {
      setView(r.data);
      setForm(toForm(r.data.limits));
      toast("ok", "Growth limits saved", describeLimits(r.data.limits));
    } else {
      const message = r.ok ? (r.data.error ?? "refused") : r.error;
      setErr(message);
      toast("danger", "Growth limits were not saved", message);
    }
  };

  const free = view?.models_drive_free_bytes;
  return (
    <Card title="Growth limits" subtitle="The most a growing model may reach: parameters, disk space, and free space to keep">
      <div className="stack">
        {!runtimeUp ? <Callout tone="warn">Start the runtime to read and change the growth limits.</Callout> : null}
        {view && !view.ok ? <Callout tone="danger" title="The saved policy is invalid.">Growth and training are blocked until you save valid limits. {view.error}</Callout> : null}
        {view?.limits ? <Callout tone="info">{describeLimits(view.limits)}{view.persisted === false ? " (this runtime keeps them in memory only)" : ""}.</Callout> : null}
        <Field label="Maximum parameters (billions)" htmlFor="gl-params" hint="Blank or 0 = no cap. Example: 600 stops any grow past 600B.">
          <Input id="gl-params" inputMode="decimal" placeholder="no cap" value={form.paramsB} onChange={(e) => setForm({ ...form, paramsB: e.target.value })} />
        </Field>
        <Field label="Maximum disk space (GiB)" htmlFor="gl-storage" hint="The grown model, plus the whole .nxm it is added to. Blank or 0 = no cap.">
          <Input id="gl-storage" inputMode="decimal" placeholder="no cap" value={form.storageGiB} onChange={(e) => setForm({ ...form, storageGiB: e.target.value })} />
        </Field>
        <Field
          label="Free space to keep (GiB)"
          htmlFor="gl-free"
          hint={`Checked before and during growth on the output drive. 0 turns this off.${typeof free === "number" ? ` Models drive has ${(free / 2 ** 30).toFixed(1)} GiB free now.` : ""}`}
        >
          <Input id="gl-free" inputMode="decimal" value={form.freeGiB} onChange={(e) => setForm({ ...form, freeGiB: e.target.value })} />
        </Field>
        {err ? <Callout tone="danger">{err}</Callout> : null}
        <div className="row" style={{ gap: 8 }}>
          <Button variant="primary" icon="check" busy={busy} disabled={!runtimeUp} onClick={() => void save(false)}>
            Save limits
          </Button>
          <Button busy={busy} disabled={!runtimeUp} onClick={() => void save(true)}>
            Reset to defaults
          </Button>
        </div>
        <CodeBlock code={"nexus-runtime growth-limits --set-max-params-b 600 --set-max-storage-gib 400 --set-min-free-gib 10"} label="Same limits from the command line" />
      </div>
    </Card>
  );
}

export function ModelWorkshop() {
  const list = useLocalModels();
  const [step, setStep] = useState<"convert" | "fuse" | "compose" | "provenance" | "limits">("convert");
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
          { value: "limits", label: "Growth limits" },
        ]}
      />
      {step === "convert" ? <Convert models={models} /> : step === "fuse" ? <Fuse models={models} /> : step === "compose" ? <Compose models={models} /> : step === "limits" ? <GrowthLimitsCard /> : <Provenance />}
    </div>
  );
}
