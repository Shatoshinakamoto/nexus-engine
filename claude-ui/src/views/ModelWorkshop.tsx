/**
 * File: claude-ui/src/views/ModelWorkshop.tsx
 * Purpose: Convert / Merge / Fuse / Compose `.nxm` v2.1 / Provenance Workshop (`UNX-P2` & `UNX-P9`).
 *          Convert, Merge and Fuse take models from the detected list, from files or folders dropped on the window
 *          (folders recursively) and from the Browse files / Browse folder dialogs (owner request 2026-11-30;
 *          components/ModelIntake.tsx). Convert runs a queue of models one job at a time and can write `.nexus`
 *          (native runtime) or `.nxm` v2 (one model with checksums, not signed).
 *          Every action runs a real runtime job (mock audit 2026-11-29, MA-05..MA-08):
 *            - Convert: `modelsConvert` with a valid policy and `nxm-v2` format.
 *            - Fuse: `modelsFuse` (`POST /v1/nexus/jobs/fuse`), polled with `jobGet` / `jobResult`, then an
 *              optional one-click conversion of the published model to `.nxm`.
 *            - Compose: a fresh random file UUID and the licence the person names (NOASSERTION when unknown).
 *              "Change a combined model" (components/CombinedModel.tsx, UIX-38) edits the parts of an existing one.
 *            - Provenance: shows only the records the runtime wrote for real jobs; nothing is invented.
 *            - Train LoRA (owner 2026-11-30, desktop parity): `loraTrain` (`POST /v1/nexus/jobs/lora-train`) on a
 *              `.nexus` model with JSONL data, polled like the others; the signed `.nxu` result is inspected with
 *              `updateInspect` and installed as the model's chat adapter with `adapterSet` (`adaptersList` shows it).
 *            - Grow (owner 2026-11-30): `growScan` finds models that can grow together; `growStart` runs a depth,
 *              widen or MoE grow job whose `.gguf` lands in the models folder (lib/growPlan.ts builds the plan).
 *            - Passive training (owner 2026-11-30): `passiveGet` / `passiveRuns` show it; `passiveSet` turns a
 *              listed model on or off. The same step shows the Adapter generations card (components/NetworkTraining.tsx,
 *              NT-09): `generationsGet` lists stored generations; `generationsSet` enables, disables or deletes one.
 *            - Updates (.nxu) (owner 2026-11-30): `updateVerify` checks a signed update against a `.nexus` model;
 *              `aggregateStart` combines received updates into one signed update (lib/nxuTools.ts checks the form).
 *            - Growth limits (owner 2026-11-30): the most parameters and disk space a growing model may reach, and the
 *              free space to keep; read with `growthLimitsGet`, saved with `growthLimitsSet`.
 *            - Big models (owner 2026-12-01): slice plan / slice run / slice fuse of GGUF models of any size
 *              (components/BigModelTools.tsx; `slicesPlan`, `sliceRunStart`, `sliceFuseStart` runtime tasks).
 *            - Updates (.nxu) also signs adapters and packs / unpacks `.nxz` files (components/UpdatePackaging.tsx;
 *              `nxuSignStart`, `nxuPack`, `nxuUnpack`, owner 2026-12-01).
 * Inputs: local model scan (shell), runtime job records. Outputs: runtime job submissions.
 * Security: Mutating runtime calls (`modelsConvert`, `modelsFuse`, `compositeCreate`, `growthLimitsSet`, `loraTrain`,
 *           `adapterSet`, `growStart`, `passiveSet`, `generationsSet`, `aggregateStart`, `sliceRunStart`, `sliceFuseStart`, `nxuSignStart`) go through
 *           `SENSITIVE_RUNTIME_ACTIONS` with native shell confirmation & audit (NIST AC-3, AU-2). Request bodies are
 *           built by allow-listing helpers in `lib/unxModels.ts` (CWE-20); the runtime re-validates paths (CWE-22).
 */
import { BigModelTools } from "../components/BigModelTools";
import { AdapterGenerations } from "../components/NetworkTraining";
import { ChatAddons } from "../components/ChatAddons";
import { LessonsCard } from "../components/Lessons";
import { LoraOrderForm, LoraOrderList, TrainPlaceChoice } from "../components/LoraOrders";
import { dpLabel, loraDpFields } from "../lib/networkTraining";
import { powerText, waitingText } from "../lib/passiveTraining";
import type { TrainPlace } from "../lib/loraOrders";
import { UpdatePackaging } from "../components/UpdatePackaging";
import { CategoryDatabase } from "../components/CategoryDatabase";
import { NxdbStores } from "../components/NxdbStores";
import { OpenKnowledgePanel } from "../components/OpenKnowledgePanel";
import { AbliterationCard } from "../components/AbliterationCard";
import { PathPicker } from "../components/PathPicker";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Segmented, Select, Skeleton, Switch, TextArea, fmtBytes } from "../components/ui";
import { NeedsService } from "../components/NeedsService";
import { AddFolder, ComboInput, NumberInput } from "../components/pickers";
import { MODEL_LICENCES, memoryMib, numberChoices } from "../lib/pickers";
import { depthLayers, depthUpscale, growPlan, growProblem, type GrowForm, type GrowMethod, type GrowSegment } from "../lib/growPlan";
import { useBridge } from "../lib/bridge-context";
import { aggregateBody, aggregateProblem, nxuPath, type AggregateForm, type AggregateMethod } from "../lib/nxuTools";
import { CombinedModel } from "../components/CombinedModel";
import { ModelIntake, acceptConvertInput, acceptMergeInput } from "../components/ModelIntake";
import { toast, useApp, useAsync } from "../lib/store";
import {
  CONVERT_POLICIES,
  FUSE_ALGORITHMS,
  QUALITY_LIMITS,
  composeSpec,
  convertRequest,
  heldConversion,
  type HeldConversion,
  isNexusContainerFormat,
  type ConvertContainer,
  fuseRequest,
  jobIsTerminal,
  normalizeWeights,
  validateCompose,
  validateFuse,
  type ConvertPolicy,
  type FuseAlgorithm,
  type FuseInput,
} from "../lib/unxModels";
import type { LocalModel, ScanResult } from "../bridge/types";
import { describe as describeLimits, fromForm, toForm, type GrowthLimits as GrowthPolicy, type GrowthLimitsForm } from "../lib/growthLimits";
import { ModelDefaultsCard } from "./RuntimeRetrieval";
import { useTab } from "../lib/places";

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

/* Output container of a conversion (lib/unxModels.ts ConvertContainer): `.nexus` v1 runs in the native NEXUS runtime
 * (chat, vision, training); `.nxm` v2.1 is the composite bundle (signed directory, linked components); `.dbrt` is the
 * database-runtime container (per-tensor extents and digests, readable by the dbrt tools; 2026-12-07). */

/** What the chosen output is for; only the chosen one is shown. */
const CONTAINER_HINTS: Record<ConvertContainer, string> = {
  "nexus-v1": "Runs in the native NEXUS runtime: chat, vision, embeddings and LoRA training. The best choice for most people.",
  "nxm-v2": "One model with a SHA-256 checksum for each part. It runs in the runtime too, and it is not signed. To put several parts into one .nxm v2.1 file, use Bundle .nxm.",
  dbrt: "The database-runtime container, with one hashed extent per tensor. It runs in the runtime like .nexus.",
  nxdb: "Stores a GGUF's tensors unchanged in hashed partitions that the runtime reads by key (GGUF sources only). Converted back, tensors that NEXUS cannot run as stored (for example Q4_K_M) are packed again, so the file can be larger than the source.",
};

/** One model in the conversion queue and how far it got. */
interface QueueItem {
  model: LocalModel;
  state: "waiting" | "running" | "completed" | "failed" | "cancelled" | "refused";
  output?: string;
  error?: string;
  /** UIX-20: the person keeps the result although its quality is below the limit. */
  keepAnyway?: boolean;
  /** The choices it was converted with, so "keep it anyway" repeats the same conversion. */
  used?: { policy: ConvertPolicy; container: ConvertContainer; quality: string };
}

/** A safe output base name from a model name: letters, digits, . _ - only, at most 48 characters. */
function outputBase(name: string): string {
  const leaf = name.replace(/^ollama · /, "").split(/[\\/]/).pop() ?? name;
  return leaf.replace(/\.(gguf|safetensors|index\.json|bin|pt|pth|nexus|nxm|dbrt|nxdbm)$/i, "").replace(/\.safetensors$/i, "").replace(/[^A-Za-z0-9._-]/g, "-").replace(/^[-.]+/, "").slice(0, 48) || "model";
}

/** Adds models to a list without duplicates (same path). */
function addUnique(cur: LocalModel[], more: LocalModel[]): LocalModel[] {
  const seen = new Set(cur.map((m) => m.path));
  return [...cur, ...more.filter((m) => !seen.has(m.path) && (seen.add(m.path), true))];
}

/**
 * Convert: one or many models (detected, dropped, or chosen with Browse) into NEXUS models, one job at a time
 * (the runtime runs one conversion at once), in queue order.
 * Security: each job is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit); names and policies are
 * allow-listed in lib/unxModels.ts; the runtime re-validates every source path (CWE-22).
 */
function Convert({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const [queue, setQueue] = useState<QueueItem[]>([]);
  const [container, setContainer] = useState<ConvertContainer>("nexus-v1");
  const [policy, setPolicy] = useState<ConvertPolicy>("q8_0");
  const [quality, setQuality] = useState("");
  const [running, setRunning] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useJobPoll(jobId);
  const usable = models.filter((m) => acceptConvertInput(m) === null);
  const add = useCallback((more: LocalModel[]) => setQueue((q) => {
    const have = new Set(q.map((i) => i.model.path));
    return [...q, ...more.filter((m) => !have.has(m.path)).map((m) => ({ model: m, state: "waiting" as const }))];
  }), []);

  /** Submits the next waiting item; returns false when nothing is left. */
  const startNext = async (items: QueueItem[]): Promise<boolean> => {
    const k = items.findIndex((i) => i.state === "waiting");
    if (k < 0) return false;
    const item = items[k];
    const used = item.used ?? { policy, container, quality };
    // The output name carries the quantisation only when the policy re-packs the weights. A NEXUS container is
    // repacked as it is, and an NXDB model folder stores a GGUF's tensors byte for byte, so neither is named after a
    // policy (PC finding 2026-12-22, NXDB-51: a Q4_K_M import was named `-q8_0.nxdbm`).
    const out = isNexusContainerFormat(item.model.format) || used.container === "nxdb" ? outputBase(item.model.name) : `${outputBase(item.model.name)}-${used.policy}`;
    let body: Record<string, unknown>;
    try {
      body = convertRequest(item.model.path, out, used.policy, used.container, { min: used.quality ? Number(used.quality) : undefined, keepAnyway: item.keepAnyway });
    } catch (e) {
      setQueue((q) => q.map((x, i) => (i === k ? { ...x, state: "refused", error: e instanceof Error ? e.message : String(e) } : x)));
      return startNext(items.map((x, i) => (i === k ? { ...x, state: "refused" } : x)));
    }
    setQueue((q) => q.map((x, i) => (i === k ? { ...x, state: "running", output: String(body.output_name), used } : x)));
    const r = await bridge.runtime.call<Record<string, unknown>>("modelsConvert", body);
    if (r.ok && submittedJobId(r.data)) {
      setJobId(submittedJobId(r.data));
      return true;
    }
    const error = r.ok ? "The runtime did not return a job id." : r.declined ? "You declined the confirmation." : r.error;
    setQueue((q) => q.map((x, i) => (i === k ? { ...x, state: r.ok ? "failed" : r.declined ? "cancelled" : "failed", error } : x)));
    if (!r.ok && r.declined) return false;
    return startNext(items.map((x, i) => (i === k ? { ...x, state: "failed" } : x)));
  };

  // When the running job ends, record it and start the next model.
  useEffect(() => {
    const st = job.record?.state;
    if (!jobId || !jobIsTerminal(st)) return;
    setJobId(null);
    setQueue((q) => {
      const next = q.map((x) => (x.state === "running" ? { ...x, state: st as QueueItem["state"], error: job.record?.error ? String(job.record.error) : undefined } : x));
      void startNext(next).then((more) => setRunning(more));
      return next;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job.record?.state, jobId]);

  const run = async () => {
    setRunning(true);
    const more = await startNext(queue);
    if (!more) setRunning(false);
  };
  /** UIX-20: converts one held model again and keeps the result; the runtime writes that choice in the conversion's record. */
  const keepAnyway = async (path: string) => {
    const next = queue.map((q) => (q.model.path === path ? { ...q, state: "waiting" as const, error: undefined, keepAnyway: true } : q));
    setQueue(next);
    setRunning(true);
    if (!(await startNext(next))) setRunning(false);
  };
  const limit = QUALITY_LIMITS[policy];
  const waiting = queue.filter((q) => q.state === "waiting").length;
  const tone = (s: QueueItem["state"]) => (s === "completed" ? "ok" : s === "running" ? "info" : s === "waiting" ? "neutral" : "danger");

  return (
    <Card title="Convert" subtitle="GGUF, SafeTensors, PyTorch and Ollama models into native NEXUS models, or one NEXUS format into another (runs in the runtime)">
      <ModelIntake step="Convert" accept={acceptConvertInput} onAdd={add} />
      <Field label="Or add a detected model" htmlFor="ws-model">
        <Select id="ws-model" value="" onChange={(e) => { const m = usable.find((x) => x.path === e.target.value); if (m) add([m]); }} options={[{ value: "", label: usable.length ? "Choose a model…" : "No local models found" }, ...usable.map((m) => ({ value: m.path, label: `${m.name} (${m.format})` }))]} />
      </Field>
      <div className="grid cols-2">
        <Field label="Output" htmlFor="ws-container" hint={CONTAINER_HINTS[container]}>
          <Select id="ws-container" value={container} onChange={(e) => setContainer(e.target.value as ConvertContainer)} options={[{ value: "nexus-v1", label: ".nexus (native runtime)" }, { value: "nxm-v2", label: ".nxm v2 (one model)" }, { value: "dbrt", label: ".dbrt database runtime" }, { value: "nxdb", label: "NXDB model folder" }]} />
        </Field>
        <Field label="Quantisation" htmlFor="ws-policy" hint={container === "nxdb" ? "Not used for an NXDB model folder: the GGUF's tensors are stored exactly as they are." : "Used for GGUF, SafeTensors, PyTorch and Ollama sources, and for the tensors of an NXDB model folder that NEXUS cannot run as stored. Repacking a .nexus, .nxm or .dbrt model keeps its weights as they are."}>
          <Select id="ws-policy" value={policy} disabled={container === "nxdb"} onChange={(e) => { setPolicy(e.target.value as ConvertPolicy); setQuality(""); }} options={CONVERT_POLICIES.map((p) => ({ value: p, label: p }))} />
        </Field>
        <Field label="Quality limit" htmlFor="ws-quality" hint="How alike the weights must stay; 1 is the same. A result below the limit is not saved unless you say so. The normal limits are first estimates: they stop a badly damaged result, and do not measure how good the answers are.">
          <Select
            id="ws-quality"
            value={quality}
            disabled={container === "nxdb"}
            onChange={(e) => setQuality(e.target.value)}
            options={[{ value: "", label: limit === null ? "Normal (no limit for this one)" : `Normal (${limit})` }, ...["0.99", "0.995", "0.999", "0.9999"].filter((v) => limit === null || Number(v) > limit).map((v) => ({ value: v, label: `Stricter: ${v}` }))]}
          />
        </Field>
      </div>
      {queue.length ? (
        <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0, gap: 4 }} aria-label="Conversion queue">
          {queue.map((q) => (
            <li key={q.model.path} className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <Badge tone={heldConversion(q.error) ? "warn" : tone(q.state)}>{heldConversion(q.error) ? "not saved" : q.state}</Badge>
              <span title={q.model.path} style={{ flex: "1 1 180px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{q.model.name}</span>
              {q.output ? <span className="small muted">{`→ ${q.output}`}</span> : null}
              {heldConversion(q.error) ? <HeldNote held={heldConversion(q.error)!} name={q.model.name} disabled={running} onKeep={() => void keepAnyway(q.model.path)} /> : q.error ? <span className="small" style={{ color: "var(--danger)" }}>{q.error}</span> : null}
              {q.state === "waiting" && !running ? <Button size="sm" variant="ghost" icon="x" label={`Remove ${q.model.name}`} onClick={() => setQueue(queue.filter((x) => x.model.path !== q.model.path))} /> : null}
            </li>
          ))}
        </ul>
      ) : (
        <span className="small muted">Nothing to convert yet. Drop models above, browse for them, or pick a detected one.</span>
      )}
      {runtimeUp ? (
        <div className="row" style={{ gap: 8 }}>
          <Button variant="primary" icon="play" busy={running} disabled={waiting === 0} onClick={() => void run()}>
            {waiting > 1 ? `Convert ${waiting} models` : "Convert"}
          </Button>
          {queue.some((q) => q.state !== "waiting" && q.state !== "running") && !running ? <Button size="sm" variant="ghost" onClick={() => setQueue(queue.filter((q) => q.state === "waiting"))}>Clear finished</Button> : null}
          <span className="small muted">One conversion runs at a time; the rest wait in order. Converted models appear in the runtime's models folder.</span>
        </div>
      ) : (
        <span className="small muted">Start nexus-runtime (Home or Settings › Services) to convert models.</span>
      )}
      {jobId ? <JobStatus record={job.record} result={job.result} label="Current conversion" /> : null}
    </Card>
  );
}

/** UIX-20: a conversion that the quality check held, in plain words, with the choice to keep it. */
function HeldNote({ held, name, disabled, onKeep }: { held: HeldConversion; name: string; disabled: boolean; onKeep: () => void }) {
  return (
    <>
      <span className="small">{held.measured === null ? `The quality could not be measured (limit ${held.limit}).` : `Quality ${held.measured}, below the limit of ${held.limit}.`} Nothing was saved.</span>
      <Button size="sm" disabled={disabled} aria-label={`Keep it anyway: ${name}`} title="Converts it again and saves the result. The record of the conversion says that you kept it." onClick={onKeep}>Keep it anyway</Button>
    </>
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

/**
 * Merge (two models, plus a base for TIES / DARE) and Fuse (2-8 models): both run the runtime's real fuse job
 * (`POST /v1/nexus/jobs/fuse`). Merge is the two-model view with one mix slider; Fuse takes up to eight with a
 * weight each.
 * Security: SENSITIVE_RUNTIME_ACTION (native confirmation + audit); the runtime re-validates every path (absolute,
 * no "..", no link, allowed suffix or GGUF Ollama blob) and digests every input before it reads weights.
 */
function Fuse({ models, mode }: { models: LocalModel[]; mode: "merge" | "fuse" }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const merge = mode === "merge";
  const [algo, setAlgo] = useState<FuseAlgorithm>(merge ? "slerp" : "linear");
  const [inputs, setInputs] = useState<FuseInput[]>([]);
  const [extra, setExtra] = useState<LocalModel[]>([]);
  const [licenses, setLicenses] = useState<Record<string, string>>({});
  const [base, setBase] = useState("");
  const [output, setOutput] = useState(merge ? "merged-model" : "fused-model");
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [convertId, setConvertId] = useState<string | null>(null);
  const job = useJobPoll(jobId);
  const conv = useJobPoll(convertId);
  const needsBase = algo === "ties" || algo === "dare";
  const max = merge ? 2 : 8;
  const usable = useMemo(() => addUnique(models.filter((m) => acceptMergeInput(m) === null), extra), [models, extra]);
  const problem = inputs.length ? validateFuse(algo, inputs) ?? (needsBase && !base ? `${algo.toUpperCase()} needs a base model.` : null) : `Add ${merge ? "two" : "two to eight"} models.`;
  // The model path is sent: the runtime accepts an absolute path to the person's own file and checks it.
  const toggle = (p: string) =>
    setInputs((cur) => normalizeWeights(cur.some((i) => i.model === p) ? cur.filter((i) => i.model !== p) : cur.length >= max ? cur : [...cur, { model: p, weight: 1 / (cur.length + 1) }]));
  const onAdd = useCallback((more: LocalModel[]) => {
    setExtra((cur) => addUnique(cur, more));
    // Newly added models are selected straight away, up to the step's limit.
    setInputs((cur) => {
      let next = cur;
      for (const m of more) if (next.length < max && !next.some((i) => i.model === m.path)) next = [...next, { model: m.path, weight: 0 }];
      return next.map((i) => ({ ...i, weight: 1 / next.length }));
    });
  }, [max]);
  const nameOf = (p: string) => usable.find((m) => m.path === p)?.name ?? p;
  const published = (job.result?.published ?? null) as { ok?: boolean; name?: string; reason?: string } | null;
  const report = (job.result?.report ?? null) as { mean_cosine_to_parents?: number[] } | null;
  const algos = FUSE_ALGORITHMS.filter((a) => !merge || a.minModels <= 2);
  const mix = merge && inputs.length === 2 ? inputs[1].weight : 0.5;

  const runFuse = async () => {
    let body: Record<string, unknown>;
    try {
      body = fuseRequest(algo, inputs, output.trim(), [...inputs.map((i) => licenses[i.model] ?? ""), licenses[base] ?? ""], needsBase ? base : undefined);
    } catch (e) {
      toast("danger", `${merge ? "Merge" : "Fuse"} request refused`, e instanceof Error ? e.message : String(e));
      return;
    }
    setBusy(true);
    setConvertId(null);
    // SECURITY: `confirmed` is only sent after the shell's native confirmation dialog let this call through.
    const r = await bridge.runtime.call<Record<string, unknown>>("modelsFuse", { ...body, confirmed: true });
    setBusy(false);
    if (r.ok) {
      setJobId(submittedJobId(r.data));
      toast("ok", `${merge ? "Merge" : "Fuse"} job queued for ${output}`);
    } else if (!r.declined) {
      toast("danger", `${merge ? "Merge" : "Fuse"} job failed`, r.error);
    }
  };

  const convertFused = async () => {
    if (!published?.ok || !published.name) return;
    let body: Record<string, unknown>;
    try {
      body = convertRequest(published.name, output.trim(), "q8_0", "nexus-v1");
    } catch (e) {
      toast("danger", "Conversion request refused", e instanceof Error ? e.message : String(e));
      return;
    }
    const r = await bridge.runtime.call<Record<string, unknown>>("modelsConvert", body);
    if (r.ok) setConvertId(submittedJobId(r.data));
    else if (!r.declined) toast("danger", "Conversion job failed", r.error);
  };

  return (
    <Card
      title={merge ? "Merge" : "Fuse"}
      subtitle={merge ? "Merge two models of the same architecture (SLERP, linear, TIES or DARE); runs in the runtime" : "Combine 2-8 models of the same architecture into one, each with its own weight; runs in the runtime"}
    >
      <ModelIntake step={merge ? "Merge" : "Fuse"} accept={acceptMergeInput} onAdd={onAdd} />
      <Field label="Algorithm" htmlFor={`ws-algo-${mode}`}>
        <Select id={`ws-algo-${mode}`} value={algo} onChange={(e) => setAlgo(e.target.value as FuseAlgorithm)} options={algos.map((a) => ({ value: a.value, label: a.label }))} />
      </Field>
      <fieldset>
        <legend className="field-label">{`Source models (${merge ? "choose two" : "choose 2-8"}: GGUF, Ollama blobs, SafeTensors or sharded SafeTensors)`}</legend>
        {usable.length === 0 ? <span className="small muted">No GGUF or SafeTensors models yet. Drop some above or use Browse.</span> : null}
        {usable.map((m) => (
          <label key={m.path} style={{ display: "block" }}>
            <input type="checkbox" checked={inputs.some((i) => i.model === m.path)} disabled={!inputs.some((i) => i.model === m.path) && inputs.length >= max} onChange={() => toggle(m.path)} /> {m.name} <span className="muted small">{m.format}</span>
          </label>
        ))}
      </fieldset>
      {merge && inputs.length === 2 ? (
        <Field label={`Mix: ${Math.round((1 - mix) * 100)}% ${nameOf(inputs[0].model)} · ${Math.round(mix * 100)}% ${nameOf(inputs[1].model)}`} htmlFor="ws-mix">
          <input id="ws-mix" type="range" min={0} max={1} step={0.01} value={mix} onChange={(e) => { const t = Number(e.target.value); setInputs([{ ...inputs[0], weight: 1 - t }, { ...inputs[1], weight: t }]); }} />
        </Field>
      ) : null}
      {inputs.map((i) => (
        <div key={i.model} className="grid cols-2">
          {merge ? <span className="small">{nameOf(i.model)}</span> : (
            <Field label={`${nameOf(i.model)} weight: ${i.weight.toFixed(2)}`} htmlFor={`w-${mode}-${i.model}`}>
              <input id={`w-${mode}-${i.model}`} type="range" min={0} max={1} step={0.01} value={i.weight} onChange={(e) => setInputs(inputs.map((x) => (x.model === i.model ? { ...x, weight: Number(e.target.value) } : x)))} />
            </Field>
          )}
          <Field label="SPDX licence (blank = unknown)" htmlFor={`l-${mode}-${i.model}`}>
            <ComboInput id={`l-${mode}-${i.model}`} placeholder="NOASSERTION" value={licenses[i.model] ?? ""} onChange={(e) => setLicenses({ ...licenses, [i.model]: e.target.value })} choices={MODEL_LICENCES} />
          </Field>
        </div>
      ))}
      {needsBase ? (
        <Field label="Base model (TIES / DARE)" htmlFor={`ws-base-${mode}`}>
          <Select id={`ws-base-${mode}`} value={base} onChange={(e) => setBase(e.target.value)} options={[{ value: "", label: "Choose the base model…" }, ...usable.filter((m) => !inputs.some((i) => i.model === m.path)).map((m) => ({ value: m.path, label: `${m.name} (${m.format})` }))]} />
        </Field>
      ) : null}
      <Field label="Output name" htmlFor={`ws-fout-${mode}`}><Input id={`ws-fout-${mode}`} value={output} onChange={(e) => setOutput(e.target.value)} /></Field>
      {!merge && inputs.length > 0 ? <Button onClick={() => setInputs(normalizeWeights(inputs))}>Normalise weights</Button> : null}
      {problem ? (
        <Callout tone="warn">{problem}</Callout>
      ) : runtimeUp ? (
        <div className="row" style={{ gap: 8 }}>
          <Button variant="primary" icon="play" busy={busy} onClick={() => void runFuse()}>{merge ? "Merge models" : "Fuse models"}</Button>
          <span className="small muted">GGUF inputs give a GGUF (F16) model; SafeTensors inputs give a SafeTensors folder with the first model's config and tokenizer. Models must share one architecture.</span>
        </div>
      ) : (
        <span className="small muted">{`Start nexus-runtime to ${mode} models.`}</span>
      )}
      {jobId ? <JobStatus record={job.record} result={job.result} label={merge ? "Merge job" : "Fuse job"} /> : null}
      {report?.mean_cosine_to_parents ? <span className="small">Similarity to each parent: {report.mean_cosine_to_parents.map((c) => c.toFixed(4)).join(", ")}</span> : null}
      {published && !published.ok ? <Callout tone="warn">The result was not added to the models folder: {published.reason}</Callout> : null}
      {published?.ok ? (
        <div className="row" style={{ gap: 8 }}>
          <Badge tone="ok">{`Published as ${published.name}`}</Badge>
          <Button size="sm" onClick={() => void convertFused()}>Convert to .nexus for chat</Button>
        </div>
      ) : null}
      {convertId ? <JobStatus record={conv.record} result={conv.result} label="Conversion job" /> : null}
    </Card>
  );
}

function Compose({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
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
    <Card title="Bundle .nxm v2.1" subtitle="Bundle multi-modal components (backbone + projector / LoRA / tokenizer) with RFC 6962 Merkle roots">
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
              <ComboInput id={`cl-${p}`} placeholder="NOASSERTION" value={licenses[p] ?? ""} onChange={(e) => setLicenses({ ...licenses, [p]: e.target.value })} choices={MODEL_LICENCES} />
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
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const records = useAsync(
    () => (runtimeUp ? (bridge.runtime.call<{ records?: Record<string, unknown>[] }>("productionRecordsList").then((r) => (r.ok ? { ok: true as const, data: r.data.records ?? [] } : { ok: false as const, error: r.error }))) : Promise.resolve({ ok: true as const, data: [] as Record<string, unknown>[] })),
    [runtimeUp],
  );
  const list = records.data ?? [];
  return (
    <Card title="Provenance & License Guard" subtitle="Lineage, inherited licence flags and consent records the runtime wrote for finished jobs">
      <div className="stack">
        <span className="small muted">
          Each fuse, conversion or production job writes its record when it finishes, with the real digests of its inputs,
          output, recipe and evaluation. Voice jobs are refused without a speaker consent record.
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
 * growth routes, on train / fine-tune jobs and on merge / fuse jobs, before the work starts (fail closed).
 * Security: saving is `growthLimitsSet`, a SENSITIVE_RUNTIME_ACTION (native confirmation + audit, NIST AC-3 / AU-2);
 * the body is built by `fromForm` from allow-listed numbers (CWE-20) and the runtime re-validates it.
 */
function GrowthLimitsCard() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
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
    <Card title="Growth limits" subtitle="The most a grown or merged model may reach: parameters, disk space, and free space to keep">
      <div className="stack">
        {!runtimeUp ? <Callout tone="warn">Start the runtime to read and change the growth limits.</Callout> : null}
        {view && !view.ok ? <Callout tone="danger" title="The saved policy is invalid.">Growth and training are blocked until you save valid limits. {view.error}</Callout> : null}
        {view?.limits ? <Callout tone="info">{describeLimits(view.limits)}{view.persisted === false ? " (this runtime keeps them in memory only)" : ""}.</Callout> : null}
        <Field label="Maximum parameters (billions)" htmlFor="gl-params" hint="Blank or 0 = no cap. Example: 600 refuses any grow or merge that would pass 600B.">
          <NumberInput id="gl-params" placeholder="no cap" value={form.paramsB} onChange={(e) => setForm({ ...form, paramsB: e.target.value })} min={0} step={1} choices={numberChoices([7,14,30,70,120,600], "B", "No cap")} />
        </Field>
        <Field label="Maximum disk space (GiB)" htmlFor="gl-storage" hint="The grown or merged model; for a grow, plus the whole .nxm it is added to. Blank or 0 = no cap.">
          <NumberInput id="gl-storage" placeholder="no cap" value={form.storageGiB} onChange={(e) => setForm({ ...form, storageGiB: e.target.value })} min={0} step={10} choices={numberChoices([20,50,100,250,500,1000], "GiB", "No cap")} />
        </Field>
        <Field
          label="Free space to keep (GiB)"
          htmlFor="gl-free"
          hint={`Checked before and during growth on the output drive. 0 turns this off.${typeof free === "number" ? ` Models drive has ${(free / 2 ** 30).toFixed(1)} GiB free now.` : ""}`}
        >
          <NumberInput id="gl-free" value={form.freeGiB} onChange={(e) => setForm({ ...form, freeGiB: e.target.value })} min={0} step={5} choices={numberChoices([10,20,50,100], "GiB")} />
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

/** The model-folder name the runtime knows a `.nexus` file by (its file name without the extension). */
function nexusName(path: string): string {
  return (path.split(/[\\/]/).pop() ?? path).replace(/\.nexus$/i, "");
}

/** Whole number in [min, max] from form text, else null. */
function intIn(text: string, min: number, max: number): number | null {
  const n = Number(text.trim());
  return Number.isInteger(n) && n >= min && n <= max ? n : null;
}

/** Number in (0, max] from form text, else null. */
function posIn(text: string, max: number): number | null {
  const n = Number(text.trim());
  return Number.isFinite(n) && n > 0 && n <= max ? n : null;
}

/** An absolute path ending in `.jsonl` (the runtime checks again: no "..", no link, size cap). */
function jsonlPath(text: string): boolean {
  const t = text.trim();
  return /\.jsonl$/i.test(t) && (t.startsWith("/") || /^[A-Za-z]:[\\/]/.test(t)) && !/(^|[\\/])\.\.([\\/]|$)/.test(t);
}

/**
 * Train LoRA: native LoRA training of a `.nexus` model inside the runtime (NRT-9/NRT-10), the same work as the
 * `nexus-runtime train-lora` command, with the options it has: rank, alpha, learning rate, steps, batch, which
 * projections, slice-swept training and a memory budget, export precision and update lifetime. The result is a signed
 * `.nxu` update, which can be inspected and installed as the model's chat adapter.
 * Security: `loraTrain` and `adapterSet` are SENSITIVE_RUNTIME_ACTIONs (native confirmation + audit, NIST AC-3/AU-2);
 * every value is range-checked here and again in the runtime (CWE-20); the runtime validates the paths (CWE-22,
 * CWE-59) and verifies the update's signature and base before an adapter is installed (CWE-345).
 */
function TrainLora({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const nexus = useMemo(() => models.filter((m) => /\.nexus$/i.test(m.path)), [models]);
  const [model, setModel] = useState("");
  const [data, setData] = useState("");
  const [evalPath, setEvalPath] = useState("");
  const [output, setOutput] = useState("my-adapter");
  const [rank, setRank] = useState("8");
  const [alpha, setAlpha] = useState("16");
  const [lr, setLr] = useState("0.0005");
  const [steps, setSteps] = useState("100");
  const [batch, setBatch] = useState("4");
  const [sweep, setSweep] = useState(false);
  const [maxMb, setMaxMb] = useState("");
  const [dtype, setDtype] = useState("bf16");
  const [lifetime, setLifetime] = useState("168");
  const [roles, setRoles] = useState<string[]>([]);
  // Differential privacy (DP-SGD): off by default; the runtime signs the resulting epsilon into the update.
  const [dpOn, setDpOn] = useState(false);
  const [dpNoise, setDpNoise] = useState("1.0");
  const [dpClip, setDpClip] = useState("1.0");
  const [dpDelta, setDpDelta] = useState("0.00001");
  const [dpBudget, setDpBudget] = useState("8");
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [inspect, setInspect] = useState<Record<string, unknown> | null>(null);
  const [adapters, setAdapters] = useState<{ model: string; adapter: string | null }[]>([]);
  const [addonsAdded, setAddonsAdded] = useState(0);
  const job = useJobPoll(jobId);
  // LTS-8: who trains. Every start of the window begins with this computer; `orders` reloads the list of jobs.
  const [place, setPlace] = useState<TrainPlace>("local");
  const [orders, setOrders] = useState(0);
  const chosen = model || nexus[0]?.path || "";
  const ROLES = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"];

  const refreshAdapters = useCallback(async () => {
    const r = await bridge.runtime.call<{ models?: { model: string; adapter: string | null }[] }>("adaptersList");
    if (r.ok) setAdapters(r.data.models ?? []);
  }, [bridge]);
  useEffect(() => {
    if (runtimeUp) void refreshAdapters();
  }, [runtimeUp, refreshAdapters]);

  const dp = loraDpFields(dpOn, dpNoise, dpClip, dpDelta, dpBudget);
  const problem = !chosen
    ? "Choose a .nexus model (convert one in Convert with Output “.nexus”)."
    : !jsonlPath(data)
      ? "Training data: the full path of a .jsonl file with one {\"prompt\", \"answer\"} object per line."
      : evalPath.trim() && !jsonlPath(evalPath)
        ? "Held-out data: the full path of a .jsonl file, or leave it empty."
        : !/^[A-Za-z0-9._-]{1,64}$/.test(output.trim())
          ? "Output name: letters, digits, . _ - (at most 64)."
          : intIn(rank, 1, 64) === null
            ? "Rank: a whole number from 1 to 64."
            : posIn(alpha, 1024) === null
              ? "Alpha: a number above 0, at most 1024."
              : posIn(lr, 1) === null
                ? "Learning rate: a number above 0, at most 1."
                : intIn(steps, 1, 100000) === null
                  ? "Steps: a whole number from 1 to 100,000."
                  : intIn(batch, 1, 64) === null
                    ? "Batch: a whole number from 1 to 64."
                    : maxMb.trim() && intIn(maxMb, 1, 16 * 1024 * 1024) === null
                      ? "Memory budget: whole MiB, or leave it empty."
                      : intIn(lifetime, 1, 720) === null
                        ? "Update lifetime: 1 to 720 hours."
                        : dp.problem;

  const start = async () => {
    if (problem) return;
    setBusy(true);
    setInspect(null);
    const body: Record<string, unknown> = {
      model: chosen,
      data: data.trim(),
      ...(evalPath.trim() ? { eval: evalPath.trim() } : {}),
      output_name: output.trim(),
      rank: intIn(rank, 1, 64),
      alpha: posIn(alpha, 1024),
      lr: posIn(lr, 1),
      steps: intIn(steps, 1, 100000),
      batch: intIn(batch, 1, 64),
      ...(roles.length ? { roles } : {}),
      sweep,
      ...(maxMb.trim() ? { max_resident_mb: intIn(maxMb, 1, 16 * 1024 * 1024) } : {}),
      export_dtype: dtype,
      lifetime_hours: intIn(lifetime, 1, 720),
      ...(dp.fields ?? {}),
      // SECURITY: `confirmed` is only sent after the shell's native confirmation dialog let this call through.
      confirmed: true,
    };
    const r = await bridge.runtime.call<Record<string, unknown>>("loraTrain", body);
    setBusy(false);
    if (r.ok) {
      setJobId(submittedJobId(r.data));
      toast("ok", `LoRA training queued: ${output.trim()}`);
    } else if (!r.declined) {
      toast("danger", "LoRA training was refused", r.error);
    }
  };

  const doInspect = async () => {
    if (!jobId) return;
    const r = await bridge.runtime.call<Record<string, unknown>>("updateInspect", { job_id: jobId });
    if (r.ok) setInspect(r.data);
    else toast("danger", "The update could not be read", r.error);
  };

  const setAdapter = async (install: boolean) => {
    const name = nexusName(chosen);
    const r = await bridge.runtime.call<Record<string, unknown>>("adapterSet", install && jobId ? { model: name, job_id: jobId } : { model: name });
    if (r.ok) {
      toast("ok", install ? `Adapter installed on ${name}; chat with it in Chat` : `Adapter removed from ${name}`);
      void refreshAdapters();
    } else if (!r.declined) {
      toast("danger", install ? "The adapter was refused" : "The adapter could not be removed", r.error);
    }
  };

  /** UIX-23: keeps the result beside the model, so a chat can choose it; other chats stay as they are. */
  const keepForChats = async () => {
    const name = nexusName(chosen);
    const r = await bridge.runtime.call("adapterLibraryAdd", { model: name, job_id: jobId });
    if (r.ok) {
      toast("ok", "Add-on added", `Choose it in a chat with ${name}.`);
      setAddonsAdded((n) => n + 1);
    } else if (!r.declined) toast("danger", "The add-on was not added", r.error);
  };

  const report = (job.result?.report ?? null) as Record<string, unknown> | null;
  const gate = (job.result?.gate ?? null) as { verdict?: string; reason?: string | null } | null;
  return (
    <>
    <Card title="Train LoRA" subtitle="Train a .nexus model from your own examples, inside the native runtime; the result is a signed adapter you can turn on in chat">
      <NeedsService to="train" />
      <div className="stack" style={{ margin: "12px 0" }}>
        <TrainPlaceChoice value={place} onChange={setPlace} />
        {place !== "local" && runtimeUp ? <LoraOrderForm place={place} onOrdered={() => setOrders((n) => n + 1)} /> : null}
        {runtimeUp ? <LoraOrderList place={place} version={orders} /> : null}
      </div>
      {place === "local" ? (
        <>
          <div className="grid cols-2">
            <Field label="Model (.nexus)" hint={nexus.length ? "Models found in your model folders" : "No .nexus model found yet: convert one in Convert with Output “.nexus”"}>
              <Select aria-label="LoRA model" value={chosen} onChange={(e) => setModel(e.target.value)} options={nexus.map((m) => ({ value: m.path, label: m.name }))} />
            </Field>
            <Field label="Output name" hint="The adapter file's name (.nxu)">
              <Input aria-label="LoRA output name" value={output} onChange={(e) => setOutput(e.target.value)} />
            </Field>
            <Field label="Training data (.jsonl)" hint={'Full path; one {"prompt": "…", "answer": "…"} per line, at most 16 MiB'}>
              <PathPicker ariaLabel="LoRA training data" placeholder="/home/you/data/train.jsonl" value={data} onChange={setData} />
            </Field>
            <Field label="Held-out data (.jsonl, optional)" hint="Its loss is measured before and after; the adapter is kept only if it does not get worse">
              <PathPicker ariaLabel="LoRA held-out data" placeholder="/home/you/data/eval.jsonl" value={evalPath} onChange={setEvalPath} />
            </Field>
            <Field label="Rank" hint="1-64; higher learns more and is larger">
              <NumberInput aria-label="LoRA rank" value={rank} onChange={(e) => setRank(e.target.value)} min={1} step={1} choices={[{ value: "4", detail: "Small" }, { value: "8", detail: "Usual" }, { value: "16", detail: "More detail" }, { value: "32", detail: "Largest file" }]} />
            </Field>
            <Field label="Alpha" hint="Strength of the adapter (alpha / rank)">
              <NumberInput aria-label="LoRA alpha" value={alpha} onChange={(e) => setAlpha(e.target.value)} min={1} step={1} />
            </Field>
            <Field label="Learning rate" hint="Too high a rate makes a change the verifier refuses">
              <NumberInput aria-label="LoRA learning rate" value={lr} onChange={(e) => setLr(e.target.value)} min={0} step={0.0001} choices={[{ value: "0.00005", detail: "Careful" }, { value: "0.0002", detail: "Usual" }, { value: "0.001", detail: "Fast" }]} />
            </Field>
            <Field label="Steps and batch" hint="Training steps (1-100,000) and examples per step (1-64)">
              <div className="row" style={{ gap: 8 }}>
                <NumberInput aria-label="LoRA steps" value={steps} onChange={(e) => setSteps(e.target.value)} min={1} step={10} choices={numberChoices([50,100,500,1000], "steps")} />
                <NumberInput aria-label="LoRA batch" value={batch} onChange={(e) => setBatch(e.target.value)} min={1} step={1} />
              </div>
            </Field>
            <Field label="Memory budget (MiB, optional)" hint="Above it the base is trained one layer at a time (slice-swept); refused if even one layer does not fit">
              <NumberInput aria-label="LoRA memory budget" placeholder="no limit" value={maxMb} onChange={(e) => setMaxMb(e.target.value)} min={0} step={1024} choices={memoryMib("No limit")} />
            </Field>
            <Field label="Adapter precision and lifetime" hint="Export precision; hours the signed update stays valid (1-720)">
              <div className="row" style={{ gap: 8 }}>
                <Select aria-label="LoRA export precision" value={dtype} onChange={(e) => setDtype(e.target.value)} options={[{ value: "bf16", label: "bf16" }, { value: "f16", label: "f16" }, { value: "f32", label: "f32" }]} />
                <NumberInput aria-label="LoRA lifetime hours" value={lifetime} onChange={(e) => setLifetime(e.target.value)} min={1} step={1} choices={numberChoices([1,4,12,24], "hours")} />
              </div>
            </Field>
          </div>
          <div className="row" style={{ gap: 8, alignItems: "center" }}>
            <Switch checked={sweep} onChange={setSweep} label="Slice-swept training" />
            <span className="small">Slice-swept training: hold one layer in memory at a time (slower, much less memory)</span>
          </div>
          <div className="row" style={{ gap: 8, alignItems: "center" }}>
            <Switch checked={dpOn} onChange={setDpOn} label="Differential privacy" />
            <span className="small">Train with differential privacy: each example is clipped and noise is added, so the adapter reveals little about any one row; the signed update states its ε</span>
          </div>
          {dpOn ? (
            <Field label="Privacy settings" hint="Noise multiplier (0.3-20; more noise, smaller ε), per-example clip norm, δ (below 1 / number of rows), and the privacy budget: ε of every DP run on the same data file together (default 8); a run that would pass it is refused. This protects single rows, not a person with many rows, and an edited copy of the file starts a new budget. Batches are sampled at random, so the batch size is an average">
              <div className="row" style={{ gap: 8 }}>
                <NumberInput aria-label="DP noise multiplier" value={dpNoise} onChange={(e) => setDpNoise(e.target.value)} min={0} step={0.1} />
                <NumberInput aria-label="DP clip norm" value={dpClip} onChange={(e) => setDpClip(e.target.value)} min={0} step={0.1} />
                <NumberInput aria-label="DP delta" value={dpDelta} onChange={(e) => setDpDelta(e.target.value)} min={0} step={0.000001} />
                <NumberInput aria-label="DP privacy budget" value={dpBudget} onChange={(e) => setDpBudget(e.target.value)} min={0} step={1} />
              </div>
            </Field>
          ) : null}
          <Field label="Projections to adapt" hint="None ticked means all seven">
            <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
              {ROLES.map((r) => (
                <label key={r} className="small">
                  <input type="checkbox" aria-label={`Adapt ${r}`} checked={roles.includes(r)} onChange={() => setRoles((cur) => (cur.includes(r) ? cur.filter((x) => x !== r) : [...cur, r]))} /> {r}
                </label>
              ))}
            </div>
          </Field>
          {problem ? <span className="small muted">{problem}</span> : null}
          <div className="row" style={{ gap: 8 }}>
            <Button icon="play" busy={busy} disabled={!!problem || !runtimeUp} onClick={() => void start()}>Start training</Button>
          </div>
        </>
      ) : null}
      {jobId ? <JobStatus record={job.record} result={null} label="LoRA training" /> : null}
      {report ? (
        <div className="stack" style={{ gap: 6 }}>
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <Badge tone={gate?.verdict === "pass" ? "ok" : "warn"}>{gate?.verdict === "pass" ? "Adapter kept" : "Held"}</Badge>
            <span className="small">{`Loss ${Number(report.first_loss ?? NaN).toFixed(4)} → ${Number(report.last_loss ?? NaN).toFixed(4)}`}</span>
            {report.eval_loss_before != null ? <span className="small">{`Held-out ${Number(report.eval_loss_before).toFixed(4)} → ${Number(report.eval_loss_after).toFixed(4)}`}</span> : null}
            <span className="small muted">{`${String(report.mode)} · ${String(report.trainable_params)} trainable parameters · ${Number(report.seconds ?? 0).toFixed(1)} s`}</span>
            {typeof report.dp_epsilon === "number" ? <Badge tone="ok">{`Private: ${dpLabel(Math.ceil(report.dp_epsilon * 1000))} at δ ${String(report.dp_delta)}`}</Badge> : null}
            {typeof report.dp_epsilon_total === "number" ? <span className="small muted">{`This data so far: ε ${report.dp_epsilon_total.toFixed(2)} of ${String(report.dp_max_epsilon)}`}</span> : null}
            {/* SECURITY: the losses come from the training rows without noise, so they are outside the signed ε (CWE-359). */}
            {typeof report.dp_epsilon === "number" ? <span className="small muted">The loss values shown here carry no noise and are not covered by ε. Do not share them.</span> : null}
          </div>
          <div className="row" style={{ gap: 8 }}>
            <Button icon="search" variant="ghost" onClick={() => void doInspect()}>Inspect update</Button>
            <Button icon="check" disabled={gate?.verdict !== "pass"} onClick={() => void keepForChats()}>Offer in chats</Button>
            <Button variant="ghost" disabled={gate?.verdict !== "pass"} onClick={() => void setAdapter(true)}>Use in every chat</Button>
          </div>
        </div>
      ) : null}
      {inspect ? <CodeBlock code={JSON.stringify(inspect, null, 2)} label="Signed update (.nxu) manifest" /> : null}
      <div className="stack" style={{ gap: 4 }}>
        <strong className="small">Chat adapters on loaded models</strong>
        {adapters.length === 0 ? <span className="small muted">No model is loaded yet, or none has an adapter.</span> : null}
        {adapters.map((a) => (
          <div key={a.model} className="row" style={{ gap: 8 }}>
            <code>{a.model}</code>
            <span className="small muted">{a.adapter ? `adapter ${a.adapter.slice(0, 16)}…` : "no adapter"}</span>
            {a.adapter && nexusName(chosen) === a.model ? <Button size="sm" variant="ghost" onClick={() => void setAdapter(false)}>Remove</Button> : null}
          </div>
        ))}
      </div>
    </Card>
    <ChatAddons models={models} version={addonsAdded} />
    </>
  );
}

interface ScannedGrowModel {
  path: string;
  source?: string;
  name: string;
  arch: string;
  layers: number;
  parameters: number;
  bytes: number;
}
interface ScannedGrowGroup {
  signature: string;
  arch: string;
  moe_capable: boolean;
  models: string[];
  dense_parameters: number;
  per_expert_parameters: number;
  experts_for_target?: number | null;
  approx_bytes_for_target?: number | null;
  target_reachable?: boolean | null;
}

/** A parameter count in billions, for labels ("0.63B"). */
function paramsB(n: number): string {
  return Number.isFinite(n) && n > 0 ? `${(n / 1e9).toFixed(n >= 1e10 ? 0 : 2)}B` : "?";
}

/** Short file name of a path, for labels. */
function fileName(p: string): string {
  return p.split(/[\\/]/).pop() || p;
}

/**
 * Grow (owner 2026-11-30, desktop parity with `nexus-runtime grow` and `grow-scan`): scan local GGUF models for
 * growable groups (`growScan`), build a depth / widen / MoE plan and run it as a runtime job (`growStart`), polled
 * like the others; the grown `.gguf` lands in the models folder, ready for Convert.
 * Security: `growStart` is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit); the plan is checked by
 * `lib/growPlan.ts` and again by the runtime, which validates every file and applies the growth limits.
 */
function Grow({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const [scanPaths, setScanPaths] = useState("");
  const [targetB, setTargetB] = useState("0");
  const [withOllama, setWithOllama] = useState(false);
  const [withLmStudio, setWithLmStudio] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanned, setScanned] = useState<{ models: ScannedGrowModel[]; groups: ScannedGrowGroup[]; skipped: { model: string; reason: string }[] } | null>(null);
  const [method, setMethod] = useState<GrowMethod>("depth");
  const [base, setBase] = useState("");
  const [segments, setSegments] = useState<GrowSegment[]>([]);
  const [sources, setSources] = useState<{ model: string; weight: number }[]>([]);
  const [experts, setExperts] = useState<string[]>([]);
  const [perToken, setPerToken] = useState("2");
  const [keep, setKeep] = useState("");
  const [output, setOutput] = useState("grown-model");
  const [maxGib, setMaxGib] = useState("64");
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useJobPoll(jobId);

  // Candidates: the scan's models first (they have layer counts), then GGUF files the app found.
  const candidates = useMemo(() => {
    const out: { path: string; label: string; layers?: number }[] = [];
    for (const m of scanned?.models ?? []) out.push({ path: m.path, label: `${m.source || m.name} · ${m.arch} · ${m.layers} layers · ${paramsB(m.parameters)} parameters`, layers: m.layers });
    for (const m of models) if (/\.gguf$/i.test(m.path) && !out.some((o) => o.path === m.path)) out.push({ path: m.path, label: m.name });
    return out;
  }, [scanned, models]);
  const layersOf = (p: string) => candidates.find((c) => c.path === p)?.layers;
  const chosenBase = base || candidates[0]?.path || "";
  const form: GrowForm = { method, base: chosenBase, segments, sources, experts, expertsPerToken: Number(perToken), name: "" };
  const problem = growProblem(form) ?? (!/^[A-Za-z0-9._-]{1,64}$/.test(output.trim()) ? "Output name: letters, digits, . _ - (at most 64)." : !/^\d{1,4}$/.test(maxGib) || Number(maxGib) < 1 || Number(maxGib) > 2048 ? "Disk cap: 1 to 2048 GiB." : null);

  const scan = async () => {
    const paths = scanPaths.split("\n").map((l) => l.trim()).filter(Boolean);
    const t = Number(targetB);
    if (!(t >= 0 && t <= 100000)) return toast("danger", "Target size: 0 to 100000 billion parameters.");
    setScanning(true);
    const r = await bridge.runtime.call<{ models?: ScannedGrowModel[]; groups?: ScannedGrowGroup[]; skipped?: { model: string; reason: string }[]; error?: string }>("growScan", { paths, target_b: t, ollama: withOllama, lmstudio: withLmStudio });
    setScanning(false);
    if (r.ok) setScanned({ models: r.data.models ?? [], groups: r.data.groups ?? [], skipped: r.data.skipped ?? [] });
    else toast("danger", "The scan failed", r.error);
  };

  const useGroupAsExperts = (g: ScannedGrowGroup) => {
    setMethod("moe");
    setBase(g.models[0] ?? "");
    const n = Math.max(2, Math.min(256, g.experts_for_target ?? g.models.length));
    setExperts(Array.from({ length: n }, (_, i) => g.models[i % g.models.length] ?? ""));
  };

  const applyUpscale = () => {
    const layers = layersOf(chosenBase);
    const k = Number(keep);
    const segs = layers ? depthUpscale(chosenBase, layers, k) : [];
    if (!segs.length) return toast("danger", layers ? `Keep: a whole number from 1 to ${layers - 1}.` : "Scan first so the base model's layer count is known.");
    setSegments(segs);
  };

  const start = async () => {
    if (problem) return;
    setBusy(true);
    const r = await bridge.runtime.call<Record<string, unknown>>("growStart", {
      plan: growPlan(form),
      output_name: output.trim(),
      max_output_gib: Number(maxGib),
      publish: true,
      // SECURITY: `confirmed` is only sent after the shell's native confirmation dialog let this call through.
      confirmed: true,
    });
    setBusy(false);
    if (r.ok) {
      setJobId(submittedJobId(r.data));
      toast("ok", `Grow job queued: ${output.trim()}`);
    } else if (!r.declined) {
      toast("danger", "The grow job was refused", r.error);
    }
  };

  const report = (job.result?.report ?? null) as Record<string, unknown> | null;
  const published = (job.result?.published ?? null) as { ok?: boolean; name?: string; reason?: string } | null;
  const options = candidates.map((c) => ({ value: c.path, label: c.label }));
  return (
    <Card title="Grow" subtitle="Make a bigger model from GGUF models: repeat layers (depth), widen the feed-forward layers, or turn them into experts (MoE); runs in the runtime under your growth limits">
      <NeedsService to="scan and grow" />
      <div className="stack" style={{ gap: 6 }}>
        <strong className="small">1. Find models that can grow together</strong>
        <div className="grid cols-2">
          <Field label="Also scan these files or folders" hint="Full paths, one per line; the runtime's models folder is always scanned (folders four levels deep, links not followed)">
            <TextArea aria-label="Grow scan paths" rows={2} spellCheck={false} value={scanPaths} onChange={(e) => setScanPaths(e.target.value)} />
            <AddFolder value={scanPaths} onChange={setScanPaths} />
          </Field>
          <Field label="Target size (billions of parameters)" hint="How many experts reach it is shown per group; 0 for none">
            <NumberInput aria-label="Grow target size" value={targetB} onChange={(e) => setTargetB(e.target.value)} min={0} step={1} choices={numberChoices([7,14,30,70,120], "B")} />
          </Field>
        </div>
        <div className="row" style={{ gap: 16, alignItems: "center", flexWrap: "wrap" }}>
          <Switch checked={withOllama} onChange={setWithOllama} label="Include Ollama models" />
          <span className="small">Include Ollama models</span>
          <Switch checked={withLmStudio} onChange={setWithLmStudio} label="Include LM Studio models" />
          <span className="small">Include LM Studio models</span>
          <Button icon="search" busy={scanning} disabled={!runtimeUp} onClick={() => void scan()}>Scan</Button>
        </div>
        {scanned ? (
          <div className="stack" style={{ gap: 4 }} aria-label="Grow groups">
            <span className="small muted">{`${scanned.models.length} models, ${scanned.groups.length} groups${scanned.skipped.length ? `, ${scanned.skipped.length} skipped` : ""}`}</span>
            {scanned.groups.map((g) => (
              <div key={g.signature} className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <Badge tone={g.moe_capable ? "ok" : "neutral"}>{g.arch}</Badge>
                <span className="small">{`${g.models.length} model(s) · ${paramsB(g.dense_parameters)} parameters each`}</span>
                {g.experts_for_target ? <span className="small muted">{`${g.experts_for_target} experts reach the target (about ${fmtBytes(g.approx_bytes_for_target ?? 0)})${g.target_reachable === false ? " · not reachable" : ""}`}</span> : null}
                {g.moe_capable ? <Button size="sm" variant="ghost" onClick={() => useGroupAsExperts(g)}>Use as MoE experts</Button> : null}
              </div>
            ))}
            {scanned.skipped.slice(0, 20).map((k) => (
              <span key={k.model} className="small muted">{`Skipped ${fileName(k.model)}: ${k.reason}`}</span>
            ))}
          </div>
        ) : null}
      </div>
      <div className="stack" style={{ gap: 6 }}>
        <strong className="small">2. Plan</strong>
        <Segmented label="Grow method" value={method} onChange={setMethod} options={[{ value: "depth", label: "Depth (more layers)" }, { value: "widen", label: "Widen (FFN)" }, { value: "moe", label: "Experts (MoE)" }]} />
        <Field label="Base model" hint="Its tokenizer, embeddings and output head are kept">
          <Select aria-label="Grow base model" value={chosenBase} onChange={(e) => setBase(e.target.value)} options={options.length ? options : [{ value: "", label: "No GGUF model found: scan, or add one in Convert" }]} />
        </Field>
        {method === "depth" ? (
          <div className="stack" style={{ gap: 6 }}>
            <div className="row" style={{ gap: 8, alignItems: "flex-end", flexWrap: "wrap" }}>
              <Field label="Depth up-scaling: keep layers" hint={layersOf(chosenBase) ? `The base has ${layersOf(chosenBase)} layers; the first and last N are stacked` : "Scan to know the layer count"}>
                <NumberInput aria-label="Grow keep layers" value={keep} onChange={(e) => setKeep(e.target.value)} min={1} step={1} />
              </Field>
              <Button size="sm" variant="ghost" onClick={applyUpscale}>Fill layer ranges</Button>
              <Button size="sm" variant="ghost" onClick={() => setSegments([...segments, { model: chosenBase, from: 0, to: 1 }])}>Add layer range</Button>
            </div>
            {segments.map((sg, i) => (
              <div key={i} style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 90px 90px auto", gap: 8, alignItems: "center" }}>
                <Select aria-label={`Range ${i + 1} model`} value={sg.model} onChange={(e) => setSegments(segments.map((x, j) => (j === i ? { ...x, model: e.target.value } : x)))} options={options} />
                <NumberInput aria-label={`Range ${i + 1} from`} value={String(sg.from)} onChange={(e) => setSegments(segments.map((x, j) => (j === i ? { ...x, from: Number(e.target.value) } : x)))} type="number" min={0} step={1} />
                <NumberInput aria-label={`Range ${i + 1} to`} value={String(sg.to)} onChange={(e) => setSegments(segments.map((x, j) => (j === i ? { ...x, to: Number(e.target.value) } : x)))} type="number" min={0} step={1} />
                <Button size="sm" variant="ghost" icon="x" label={`Remove range ${i + 1}`} onClick={() => setSegments(segments.filter((_, j) => j !== i))} />
              </div>
            ))}
            {segments.length ? <span className="small muted">{`The grown model will have ${depthLayers(segments)} layers.`}</span> : null}
          </div>
        ) : method === "widen" ? (
          <div className="stack" style={{ gap: 6 }}>
            <Button size="sm" variant="ghost" onClick={() => setSources([...sources, { model: chosenBase, weight: 1 }])}>Add FFN source</Button>
            {sources.map((sc, i) => (
              <div key={i} style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 90px auto", gap: 8, alignItems: "center" }}>
                <Select aria-label={`FFN source ${i + 1} model`} value={sc.model} onChange={(e) => setSources(sources.map((x, j) => (j === i ? { ...x, model: e.target.value } : x)))} options={options} />
                <NumberInput aria-label={`FFN source ${i + 1} weight`} value={String(sc.weight)} onChange={(e) => setSources(sources.map((x, j) => (j === i ? { ...x, weight: Number(e.target.value) } : x)))} type="number" min={0} step={0.1} />
                <Button size="sm" variant="ghost" icon="x" label={`Remove FFN source ${i + 1}`} onClick={() => setSources(sources.filter((_, j) => j !== i))} />
              </div>
            ))}
          </div>
        ) : (
          <div className="stack" style={{ gap: 6 }}>
            <div className="row" style={{ gap: 8, alignItems: "flex-end" }}>
              <Field label="Experts per token" hint="1-16">
                <NumberInput aria-label="Grow experts per token" value={perToken} onChange={(e) => setPerToken(e.target.value)} min={1} step={1} />
              </Field>
              <Button size="sm" variant="ghost" onClick={() => setExperts([...experts, chosenBase])}>Add expert</Button>
            </div>
            {experts.map((ex, i) => (
              <div key={i} style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) auto", gap: 8, alignItems: "center" }}>
                <Select aria-label={`Expert ${i + 1} model`} value={ex} onChange={(e) => setExperts(experts.map((x, j) => (j === i ? e.target.value : x)))} options={options} />
                <Button size="sm" variant="ghost" icon="x" label={`Remove expert ${i + 1}`} onClick={() => setExperts(experts.filter((_, j) => j !== i))} />
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="grid cols-2">
        <Field label="Output name" hint="The grown .gguf in the models folder">
          <Input aria-label="Grow output name" value={output} onChange={(e) => setOutput(e.target.value)} />
        </Field>
        <Field label="Disk cap (GiB)" hint="Refused before writing when the grown model would be larger; your growth limits apply too">
          <NumberInput aria-label="Grow disk cap" value={maxGib} onChange={(e) => setMaxGib(e.target.value)} min={1} step={10} choices={numberChoices([20,50,100,250,500], "GiB")} />
        </Field>
      </div>
      {problem ? <span className="small muted">{problem}</span> : null}
      <div className="row" style={{ gap: 8 }}>
        <Button variant="primary" icon="play" busy={busy} disabled={!!problem || !runtimeUp} onClick={() => void start()}>Grow model</Button>
      </div>
      {jobId ? <JobStatus record={job.record} result={null} label="Grow job" /> : null}
      {report ? (
        <div className="stack" style={{ gap: 4 }}>
          <span className="small">{`${String(report.method)}: ${paramsB(Number(report.base_parameters))} → ${paramsB(Number(report.output_parameters))} parameters, ${String(report.layers)} layers${Number(report.experts) ? `, ${String(report.experts)} experts` : ""}${report.function_preserving ? " · same answers as the base until trained" : ""}`}</span>
          {published?.ok ? <Badge tone="ok">{`In the models folder as ${published.name}`}</Badge> : published ? <span className="small muted">{`Not placed in the models folder: ${published.reason ?? "unknown"}`}</span> : null}
          {Array.isArray(report.notes) ? (report.notes as string[]).map((n) => <span key={n} className="small muted">{n}</span>) : null}
        </div>
      ) : null}
    </Card>
  );
}

interface PassiveView {
  ok?: boolean;
  error?: string;
  scheduler?: { loop_enabled?: boolean; running?: boolean; idle_seconds?: number; on_ac_power?: boolean | null; tick_seconds?: number };
  policy?: { idle_minutes?: number; require_ac_power?: boolean; max_minutes_per_day?: number; max_generations?: number } | null;
  /** `waiting_for`: why the loop does not start this model now; null when it may start. */
  models?: { id: string; enabled: boolean; kind?: string; runs?: number; generations?: unknown[]; minutes_used_today?: number; waiting_for?: string | null }[];
}

/**
 * Passive training (owner 2026-11-30, desktop parity with `nexus-runtime passive`): shows the scheduler, the policy
 * and each listed model; turns a listed model on or off (`passiveSet`, confirmed + audited). Adding a model stays a
 * local command (`nexus-runtime passive enable`), because the runtime does not take file paths over HTTP for it.
 */
function PassiveTraining() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const [view, setView] = useState<PassiveView | null>(null);
  const [runs, setRuns] = useState<Record<string, unknown>[]>([]);
  const load = useCallback(async () => {
    const [v, r] = await Promise.all([bridge.runtime.call<PassiveView>("passiveGet"), bridge.runtime.call<{ runs?: Record<string, unknown>[] }>("passiveRuns")]);
    if (v.ok) setView(v.data);
    if (r.ok) setRuns(r.data.runs ?? []);
  }, [bridge]);
  useEffect(() => {
    if (runtimeUp) void load();
  }, [runtimeUp, load]);
  const toggle = async (id: string, enabled: boolean) => {
    const r = await bridge.runtime.call<Record<string, unknown>>("passiveSet", { id, enabled });
    if (r.ok) {
      toast("ok", `Passive training ${enabled ? "on" : "off"} for ${id}`);
      void load();
    } else if (!r.declined) toast("danger", "The change was refused", r.error);
  };
  const sch = view?.scheduler;
  const pol = view?.policy;
  return (
    <Card title="Passive training" subtitle="Trains listed models in the background while the computer is idle, within a daily time budget and your growth limits; kept results become signed updates">
      {!runtimeUp ? <Callout tone="warn">Start the NEXUS runtime to see passive training.</Callout> : null}
      {view?.error ? <Callout tone="danger">{view.error}</Callout> : null}
      {sch ? (
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Badge tone={sch.loop_enabled ? "ok" : "neutral"}>{sch.loop_enabled ? "Scheduler on" : "Scheduler off"}</Badge>
          {sch.running ? <Badge tone="info">Training now</Badge> : null}
          <span className="small muted">{[`Idle for ${Math.round(Number(sch.idle_seconds ?? 0) / 60)} min`, powerText(sch.on_ac_power)].filter(Boolean).join(" · ")}</span>
        </div>
      ) : null}
      {pol ? (
        <span className="small">{`Starts after ${pol.idle_minutes} idle minutes${pol.require_ac_power ? ", on mains power only" : ""}; at most ${pol.max_minutes_per_day} minutes a day and ${pol.max_generations} kept generations per model.`}</span>
      ) : view ? (
        <span className="small muted">No passive training policy yet.</span>
      ) : null}
      <div className="stack" style={{ gap: 4 }} aria-label="Passive training models">
        {(view?.models ?? []).map((m) => (
          <div key={m.id} className="row" style={{ gap: 8, alignItems: "center" }}>
            <Switch checked={m.enabled} onChange={(v) => void toggle(m.id, v)} label={`Passive training for ${m.id}`} />
            <code>{m.id}</code>
            <span className="small muted">{`${m.runs ?? 0} runs · ${Array.isArray(m.generations) ? m.generations.length : 0} kept · ${m.minutes_used_today ?? 0} min today`}</span>
            {sch?.loop_enabled && waitingText(m.enabled, m.waiting_for) ? <span className="small">{waitingText(m.enabled, m.waiting_for)}</span> : null}
          </div>
        ))}
      </div>
      <span className="small muted">
        To add a model, run <code>nexus-runtime passive enable ID --base BASE.safetensors --dataset DATA.jsonl</code> on this computer; it then appears here.
      </span>
      {runs.length ? <CodeBlock code={JSON.stringify(runs.slice(-8), null, 2)} label="Last passive training runs" /> : null}
    </Card>
  );
}

/**
 * Updates (.nxu) step: verify a signed update against a `.nexus` model, and combine received updates into one signed
 * update (owner request 2026-11-30; `nexus-runtime update verify` / `update aggregate` in the desktop app).
 * Security: `updateVerify` is read-only; `aggregateStart` is a SENSITIVE_RUNTIME_ACTION (native confirmation + audit)
 * because it signs with this computer's key. lib/nxuTools.ts checks the form first (CWE-20, CWE-22); the runtime
 * refuses links, digests inputs and fully verifies every update before it counts (CWE-59, CWE-345).
 */
function UpdateTools({ models }: { models: LocalModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const nexus = useMemo(() => models.filter((m) => /\.nexus$/i.test(m.path)), [models]);
  const [model, setModel] = useState("");
  const chosen = model || nexus[0]?.path || "";
  const [file, setFile] = useState("");
  const [checked, setChecked] = useState<{ ok: boolean; data: Record<string, unknown> | null; error?: string } | null>(null);
  const [form, setForm] = useState<Omit<AggregateForm, "model">>({ inbox: "", updates: "", reference: "", method: "trimmed-mean", trim: "0.2", krumF: "1", rank: "8", minUpdates: "3", output: "combined-update" });
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [skipped, setSkipped] = useState<string[]>([]);
  const job = useJobPoll(jobId);
  const full: AggregateForm = { ...form, model: chosen };
  const problem = aggregateProblem(full);
  const set = <K extends keyof typeof form>(k: K, v: (typeof form)[K]) => setForm((f) => ({ ...f, [k]: v }));

  const check = async (withBase: boolean) => {
    if (!nxuPath(file)) return;
    setChecked(null);
    const r = withBase
      ? await bridge.runtime.call<Record<string, unknown>>("updateVerify", { model: chosen, path: file.trim() })
      : await bridge.runtime.call<Record<string, unknown>>("updateInspect", { path: file.trim() });
    setChecked(r.ok ? { ok: true, data: r.data } : { ok: false, data: null, error: r.error });
  };

  const combine = async () => {
    if (problem) return;
    setBusy(true);
    const r = await bridge.runtime.call<Record<string, unknown>>("aggregateStart", aggregateBody(full));
    setBusy(false);
    if (r.ok) {
      setJobId(submittedJobId(r.data));
      setSkipped(Array.isArray(r.data.skipped) ? (r.data.skipped as string[]) : []);
      toast("ok", `Combining updates: ${form.output.trim()}`);
    } else if (!r.declined) toast("danger", "Combining was refused", r.error);
  };

  const install = async () => {
    if (!jobId) return;
    const name = nexusName(chosen);
    const r = await bridge.runtime.call<Record<string, unknown>>("adapterSet", { model: name, job_id: jobId });
    if (r.ok) toast("ok", `Combined update installed on ${name}; chat with it in Chat`);
    else if (!r.declined) toast("danger", "The adapter was refused", r.error);
  };

  const report = (job.result?.report ?? null) as { counted?: number; inputs?: number; method?: string; rank?: number; refused_files?: { file: string; refusal: string }[] } | null;
  return (
    <Card title="Updates (.nxu)" subtitle="Check signed model updates against your model, and combine updates from others into one signed update">
      <NeedsService to="check or combine updates" />
      <Field label="Model (.nexus)" hint={nexus.length ? "The model the updates are for" : "No .nexus model found yet: convert one in Convert with Output “.nexus”"}>
        <Select aria-label="Updates model" value={chosen} onChange={(e) => setModel(e.target.value)} options={nexus.map((m) => ({ value: m.path, label: m.name }))} />
      </Field>
      <div className="stack" style={{ gap: 6, marginTop: 12 }} aria-label="Check one update">
        <strong className="small">Check one update</strong>
        <Field label="Update file (.nxu)" hint="Full path. Verify runs every check against the model; Inspect reads only the signed manifest">
          <PathPicker ariaLabel="Update file to check" placeholder="/home/you/updates/peer1.nxu" value={file} onChange={setFile} />
        </Field>
        <div className="row" style={{ gap: 8 }}>
          <Button icon="check" disabled={!runtimeUp || !chosen || !nxuPath(file)} onClick={() => void check(true)}>Verify against model</Button>
          <Button icon="search" variant="ghost" disabled={!runtimeUp || !nxuPath(file)} onClick={() => void check(false)}>Inspect</Button>
        </div>
        {checked ? (
          checked.ok ? (
            <>
              <div className="row">
                <Badge tone="ok">{checked.data?.update ? "Verified" : "Signature and manifest OK"}</Badge>
              </div>
              <CodeBlock code={JSON.stringify(checked.data, null, 2)} label="Update check" />
            </>
          ) : (
            <Callout tone="danger">{`Refused: ${checked.error ?? "unknown reason"}`}</Callout>
          )
        ) : null}
      </div>
      <div className="stack" style={{ gap: 6, marginTop: 12 }} aria-label="Combine updates">
        <strong className="small">Combine updates</strong>
        <div className="grid cols-2">
          <Field label="Inbox folder (optional)" hint="Its .nxu files are added (not its subfolders); links are left out">
            <PathPicker folder ariaLabel="Updates inbox folder" placeholder="/home/you/updates/inbox" value={form.inbox} onChange={(v) => set("inbox", v)} />
          </Field>
          <Field label="Your own update (optional)" hint="Updates pointing away from it count for nothing">
            <PathPicker ariaLabel="Reference update" placeholder="/home/you/updates/mine.nxu" value={form.reference} onChange={(v) => set("reference", v)} />
          </Field>
        </div>
        <Field label="Update files" hint="Full .nxu paths, one per line (at most 256)">
          <TextArea aria-label="Update files to combine" rows={4} value={form.updates} onChange={(e) => set("updates", e.target.value)} />
        </Field>
        <Segmented label="Combine method" value={form.method} onChange={(v) => set("method", v as AggregateMethod)} options={[{ value: "trimmed-mean", label: "Trimmed mean" }, { value: "median", label: "Median" }, { value: "multi-krum", label: "Multi-Krum" }]} />
        <div className="grid cols-2">
          {form.method === "trimmed-mean" ? (
            <Field label="Trim" hint="Fraction cut from each end per number (0 to below 0.5). Above 0, at least one update is cut from each end">
              <NumberInput aria-label="Combine trim" value={form.trim} onChange={(e) => set("trim", e.target.value)} min={0} step={0.05} />
            </Field>
          ) : form.method === "multi-krum" ? (
            <Field label="Bad updates to expect" hint="Needs at least 2 × this + 3 updates">
              <NumberInput aria-label="Combine krum f" value={form.krumF} onChange={(e) => set("krumF", e.target.value)} min={0} step={1} />
            </Field>
          ) : null}
          <Field label="Rank and fewest counted" hint="Output rank (1-64); fewest updates that must count (3 or more)">
            <div className="row" style={{ gap: 8 }}>
              <NumberInput aria-label="Combine rank" value={form.rank} onChange={(e) => set("rank", e.target.value)} min={1} step={1} />
              <NumberInput aria-label="Combine min updates" value={form.minUpdates} onChange={(e) => set("minUpdates", e.target.value)} min={1} step={1} />
            </div>
          </Field>
          <Field label="Output name" hint="The combined update's file name (.nxu)">
            <Input aria-label="Combine output name" value={form.output} onChange={(e) => set("output", e.target.value)} />
          </Field>
        </div>
        {problem ? <span className="small muted">{problem}</span> : null}
        <div className="row" style={{ gap: 8 }}>
          <Button variant="primary" icon="play" busy={busy} disabled={!!problem || !runtimeUp} onClick={() => void combine()}>Combine updates</Button>
        </div>
        {skipped.length ? <span className="small muted">{`Left out of the inbox: ${skipped.join(", ")}`}</span> : null}
        {jobId ? <JobStatus record={job.record} result={null} label="Combine job" /> : null}
        {report ? (
          <div className="stack" style={{ gap: 6 }}>
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <Badge tone="ok">{`Combined ${report.counted ?? 0} of ${report.inputs ?? 0} updates`}</Badge>
              <span className="small muted">{`${String(report.method)} · rank ${String(report.rank)}`}</span>
            </div>
            {(report.refused_files ?? []).map((r) => (
              <span key={r.file} className="small">{`Refused ${r.file}: ${r.refusal}`}</span>
            ))}
            <div className="row" style={{ gap: 8 }}>
              <Button icon="check" onClick={() => void install()}>Use in chat</Button>
            </div>
          </div>
        ) : null}
      </div>
    </Card>
  );
}

export function ModelWorkshop() {
  const list = useLocalModels();
  const [step, setStep] = useTab<"convert" | "merge" | "fuse" | "abliterate" | "big" | "grow" | "train" | "passive" | "updates" | "compose" | "provenance" | "limits" | "retrieval" | "catdb" | "nxdb" | "knowledge">("workshop", "convert");
  const models = useMemo(() => (list.data as LocalModel[] | undefined) ?? [], [list.data]);
  if (list.loading && !list.data) return <Skeleton lines={6} />;
  const activeStep = step === "fuse" ? "merge" : step;
  return (
    <div className="stack">
      <div className="stack" style={{ gap: 6 }}>
        <div style={{ fontWeight: 600 }}>Build and train from existing models</div>
        <div style={{ fontSize: 12, opacity: 0.8 }}>
          <strong>Build:</strong> Merge, Grow, Bundle .nxm (measure the result of a Merge or Grow; training a LoRA on it can win back quality) ·{" "}
          <strong>Train:</strong> Train LoRA, Updates (.nxu), Passive training
        </div>
      </div>
      <Segmented
        label="Workshop step"
        value={activeStep}
        onChange={setStep}
        options={[
          { value: "convert", label: "Convert" },
          { value: "merge", label: "Merge (was Fuse)" },
          { value: "abliterate", label: "Variant (Abliterate)" },
          { value: "big", label: "Big models" },
          { value: "grow", label: "Grow" },
          { value: "train", label: "Train LoRA" },
          { value: "passive", label: "Passive training" },
          { value: "updates", label: "Updates (.nxu)" },
          { value: "compose", label: "Bundle .nxm" },
          { value: "provenance", label: "Provenance & License" },
          { value: "limits", label: "Growth limits" },
          // SWP-C6: per-model retrieval (sweep) defaults, written into a new model file.
          { value: "retrieval", label: "Retrieval defaults" },
          // Category database for .dbrt / NEXUS models (2026-12-07): routed context, teach/forget, research cache.
          { value: "catdb", label: "Category database" },
          // NXDB-39b (2026-12-13): the owner's own NXDB database format as chat context, with numbered sources.
          { value: "nxdb", label: "NXDB stores" },
          // KNOW-04 (2026-12-26): license-gated open-knowledge catalog, preview, and one-button ingest/train planner.
          { value: "knowledge", label: "Open knowledge" },
        ]}
      />
      {activeStep === "convert" ? <Convert models={models} /> : activeStep === "merge" ? <Fuse key="merge" models={models} mode="fuse" /> : activeStep === "abliterate" ? <AbliterationCard /> : activeStep === "big" ? (
        <div className="stack">
          <div style={{ fontSize: 12, opacity: 0.85 }}>
            Slicing and streamed merging for big models. For 2–8 model merges,{" "}
            <button type="button" className="link" onClick={() => setStep("merge")} style={{ textDecoration: "underline", background: "none", border: "none", padding: 0, cursor: "pointer", color: "inherit" }}>
              open Merge (was Fuse)
            </button>.
          </div>
          <BigModelTools models={models} />
        </div>
      ) : activeStep === "grow" ? <Grow models={models} /> : activeStep === "train" ? <TrainLora models={models} /> : activeStep === "passive" ? (
        <>
          <PassiveTraining />
          <LessonsCard />
          <AdapterGenerations />
        </>
      ) : activeStep === "updates" ? (
        <>
          <UpdateTools models={models} />
          <UpdatePackaging />
        </>
      ) : activeStep === "compose" ? <><Compose models={models} /><CombinedModel models={models} /></> : activeStep === "limits" ? <GrowthLimitsCard /> : activeStep === "retrieval" ? <ModelDefaultsCard /> : activeStep === "catdb" ? <CategoryDatabase models={models} /> : activeStep === "nxdb" ? <NxdbStores models={models} /> : activeStep === "knowledge" ? <OpenKnowledgePanel /> : <Provenance />}
    </div>
  );
}
