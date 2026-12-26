/**
 * File: claude-ui/src/components/BigModelTools.tsx
 * Purpose: Model Workshop → "Big models" step (owner request 2026-12-01; `nexus-ollama slice-plan`, `slice-run` and
 *          `slice-fuse` were command-line only): plan how a GGUF model (single file or a split 600B+ shard set) is cut
 *          into forward-order slices, load every slice under a RAM budget and measure it, and stream a linear or SLERP
 *          merge of two same-architecture models into a new model folder without loading either whole.
 * Inputs: full GGUF paths typed or picked by the person (local models list); numbers typed in the forms.
 * Outputs: `slicesPlan` (read-only), `sliceRunStart` and `sliceFuseStart` runtime tasks followed by TaskStatus.
 * Security: forms are checked with the runtime's own ranges first (lib/desktopTasks.ts, CWE-20, CWE-22); the run
 *           and the fuse are SENSITIVE_RUNTIME_ACTIONS (native confirmation + audit, NIST AC-3 / AU-2); the fuse writes
 *           only a new folder in the runtime's models folder (never overwrites, CWE-73); every runtime text renders as
 *           React text (CWE-79).
 * Dependencies: React, the shared component kit, TaskStatus, lib/desktopTasks.ts.
 */

import { useMemo, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { ggufPath, sliceFuseBody, sliceFuseProblem, sliceRunBody, sliceRunProblem, type SliceFuseForm, type SliceRunForm } from "../lib/desktopTasks";
import { toast, useApp } from "../lib/store";
import { TaskStatus, useRuntimeTask } from "./TaskStatus";
import { Badge, Button, Card, CodeBlock, Field, Input, KeyValues, Segmented, Select, fmtBytes, fmtCompact } from "./ui";
import { NeedsService } from "./NeedsService";
import { NumberInput } from "./pickers";
import { BLENDS, memoryMib, numberChoices } from "../lib/pickers";

/** What the drive safeguards measured and did in one slice run (runtime `storage_guard::StorageReport`). */
export interface StorageReport {
  drive_kind: "solid_state" | "rotational" | "unknown";
  bytes_read: number;
  baseline_bytes_per_s: number;
  slowest_bytes_per_s: number;
  slow_windows: number;
  cooldowns: number;
  waited_ms: number;
  volume_warning: boolean;
  events: { at_ms: number; kind: string; detail: string }[];
  throttle?: ThrottleReport;
}

/** What the automatic throttle learned and did (runtime `auto_throttle::ThrottleReport`, DRV-13). */
interface ThrottleReport {
  peak_bytes_per_s: number;
  level_pct: number;
  lowest_level_pct: number;
  cycles: number;
  throttled_s: number;
}

/** The auto-throttle part of a summary line ("" when it was off or never engaged). */
export function throttleSummary(t: ThrottleReport | undefined): string {
  if (!t) return "";
  if (t.throttled_s < 1) return `auto-throttle ready (peak ${fmtBytes(t.peak_bytes_per_s)}/s, not needed)`;
  return `auto-throttle ${Math.round(t.throttled_s / 60)} min, ${t.cycles} cycles, ${t.lowest_level_pct}–${t.level_pct} % of ${fmtBytes(t.peak_bytes_per_s)}/s`;
}

/**
 * One line for the run summary: drive type, slow windows, cool-downs, time waited.
 * Security: plain text rendered by React (escaped); no HTML from the runtime (CWE-79).
 */
export function storageSummary(r: StorageReport | undefined): string {
  if (!r) return "off for this run";
  const kind = r.drive_kind === "solid_state" ? "SSD" : r.drive_kind === "rotational" ? "spinning disk" : "drive type unknown";
  const parts = [kind, `${fmtBytes(r.bytes_read)} read`];
  if (r.slow_windows) parts.push(`${r.slow_windows} slow windows`);
  if (r.cooldowns) parts.push(`${r.cooldowns} cool-downs`);
  if (r.waited_ms >= 1) parts.push(`${(r.waited_ms / 1000).toFixed(1)} s waited`);
  if (r.volume_warning) parts.push("read-volume warning");
  if (r.events.some((e) => e.kind === "hdd-single-reader")) parts.push("one reader");
  const th = throttleSummary(r.throttle);
  if (th) parts.push(th);
  return parts.join(" · ");
}

/** What the write safeguards measured and did in one fuse (runtime `write_guard::WriteReport`, DRV-7). */
export interface WriteReport {
  config: { min_free_bytes?: number | null; slowdown_pause: boolean };
  bytes_written: number;
  write_s: number;
  baseline_bytes_per_s: number;
  slowest_bytes_per_s: number;
  slow_windows: number;
  cooldowns: number;
  paused_ms: number;
  free_checks: number;
  min_free_seen: number;
  events: { kind: string; detail: string }[];
  throttle?: ThrottleReport;
}

/**
 * One line for the fuse summary: bytes written, write speed, lowest free space, slowdowns and pauses.
 * Security: plain text rendered by React (escaped); no HTML from the runtime (CWE-79).
 */
export function writeSummary(r: WriteReport | undefined): string {
  if (!r) return "off for this run";
  const parts = [`${fmtBytes(r.bytes_written)} written`];
  if (r.write_s > 0) parts.push(`${fmtBytes(r.bytes_written / r.write_s)}/s while writing`);
  if (r.min_free_seen > 0) parts.push(`${fmtBytes(r.min_free_seen)} lowest free`);
  if (r.slow_windows) parts.push(`${r.slow_windows} slow windows`);
  if (r.cooldowns) parts.push(`${r.cooldowns} pauses`);
  if (!r.config.min_free_bytes) parts.push("free-space floor off");
  const th = throttleSummary(r.throttle);
  if (th) parts.push(th);
  return parts.join(" · ");
}

/** A local model as the Workshop lists it. */
export interface PathModel {
  name: string;
  path: string;
}

interface Plan {
  architecture: string;
  shards: number;
  tensors: number;
  layers: number;
  total_params: number;
  total_tensor_bytes: number;
  max_slice_bytes: number;
  slices: number;
  expert_group_slices: number;
  largest_slice_bytes: number | null;
  first_slices: { group: string; bytes: number }[];
}

/** A text field for a GGUF path with a picker of the GGUF models already found on this computer. */
function GgufField({ label, value, onChange, models, id }: { label: string; value: string; onChange: (v: string) => void; models: PathModel[]; id: string }) {
  return (
    <Field label={label} htmlFor={id} hint="Full path of a .gguf (for a split model, its first shard ...-00001-of-0000N.gguf)">
      <div className="stack" style={{ gap: 4 }}>
        {models.length ? (
          <Select
            aria-label={`${label} from local models`}
            value={models.some((m) => m.path === value) ? value : ""}
            onChange={(e) => onChange(e.target.value)}
            options={[{ value: "", label: "Pick a local GGUF model…" }, ...models.map((m) => ({ value: m.path, label: m.name }))]}
          />
        ) : null}
        <Input id={id} placeholder="/models/DeepSeek-V3-Q4_0-00001-of-00009.gguf" value={value} onChange={(e) => onChange(e.target.value)} />
      </div>
    </Field>
  );
}

/** The Big models step. */
export function BigModelTools({ models }: { models: PathModel[] }) {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const ggufs = useMemo(() => models.filter((m) => ggufPath(m.path)), [models]);
  const [model, setModel] = useState("");
  const [sliceMib, setSliceMib] = useState("2048");
  const [plan, setPlan] = useState<Plan | null>(null);
  const [planning, setPlanning] = useState(false);
  const [run, setRun] = useState<Omit<SliceRunForm, "model">>({ budgetMib: "", workers: "4", sweeps: "2", minFreeMib: "4096", limitSlices: "" });
  const [fuse, setFuse] = useState<SliceFuseForm>({ a: "", b: "", output: "fused-model", method: "linear", t: "0.5", outType: "q8_0", workers: "4" });
  const runTask = useRuntimeTask();
  const fuseTask = useRuntimeTask();
  const runForm: SliceRunForm = { ...run, model };
  const runProblem = sliceRunProblem(runForm);
  const fuseProblem = sliceFuseProblem(fuse);

  const makePlan = async () => {
    if (!ggufPath(model)) return;
    setPlanning(true);
    const n = Number(sliceMib);
    const r = await bridge.runtime.call<Plan>("slicesPlan", { model: model.trim(), max_slice_mib: Number.isInteger(n) ? n : 2048 });
    setPlanning(false);
    if (r.ok) setPlan(r.data);
    else {
      setPlan(null);
      toast("danger", "The slice plan was refused", r.error);
    }
  };

  const runRes = runTask.view?.result as {
    checks_passed?: boolean;
    budget_bytes?: number;
    peak_inflight_bytes?: number;
    planned_slices?: number;
    sweeps?: { wall_s: number; gib_per_s: number }[];
    storage?: StorageReport;
  } | null;
  const fuseRes = fuseTask.view?.result as { output_folder?: string; tensors?: number; min_cos_quant?: number; mean_cos_out_a?: number; mean_cos_out_b?: number; wall_s?: number; storage_write?: WriteReport } | null;

  return (
    <Card title="Big models" subtitle="Slice, load and merge GGUF models of any size (up to 600B+) without holding them in memory">
      <NeedsService to="use the big-model tools" />
      <div className="stack" aria-label="Slice plan and run">
        <strong className="small">Plan and load slices</strong>
        <GgufField id="big-model" label="Model" value={model} onChange={setModel} models={ggufs} />
        <div className="grid cols-2">
          <Field label="Largest slice (MiB)" htmlFor="big-slice" hint="16 to 65536; used by the plan">
            <NumberInput id="big-slice" value={sliceMib} onChange={(e) => setSliceMib(e.target.value)} min={1} step={64} choices={numberChoices([64,128,256,512,1024], "MiB")} />
          </Field>
          <Field label="RAM budget (MiB)" htmlFor="big-budget" hint="Empty: half of the free RAM when the run starts">
            <NumberInput id="big-budget" placeholder="automatic" value={run.budgetMib} onChange={(e) => setRun({ ...run, budgetMib: e.target.value })} min={0} step={1024} choices={memoryMib("Automatic")} />
          </Field>
          <Field label="Workers and sweeps" hint="Workers 1-16; sweeps 1-4 (two or more check that every read is identical)">
            <div className="row" style={{ gap: 8 }}>
              <NumberInput aria-label="Slice workers" value={run.workers} onChange={(e) => setRun({ ...run, workers: e.target.value })} min={1} step={1} />
              <NumberInput aria-label="Slice sweeps" value={run.sweeps} onChange={(e) => setRun({ ...run, sweeps: e.target.value })} min={1} step={1} />
            </div>
          </Field>
          <Field label="RAM kept free (MiB) and slice limit" hint="Slices shrink when free RAM drops below the first; the limit stops each sweep early (quick checks)">
            <div className="row" style={{ gap: 8 }}>
              <NumberInput aria-label="RAM kept free" value={run.minFreeMib} onChange={(e) => setRun({ ...run, minFreeMib: e.target.value })} min={0} step={512} choices={memoryMib()} />
              <NumberInput aria-label="Slice limit" placeholder="all" value={run.limitSlices} onChange={(e) => setRun({ ...run, limitSlices: e.target.value })} min={1} step={1} choices={numberChoices([1,4,16], "", "All slices")} />
            </div>
          </Field>
        </div>
        {runProblem && model ? <span className="small muted">{runProblem}</span> : null}
        <span className="small muted">
          Drive safeguards (Runtime › Safeguards › storage health) apply to this run: slowdown cool-down, read-volume warning and one reader on spinning disks are on by default; the read-rate cap and the automatic throttle for long runs are off.
        </span>
        <div className="row" style={{ gap: 8 }}>
          <Button icon="layers" busy={planning} disabled={!runtimeUp || !ggufPath(model)} onClick={() => void makePlan()}>
            Plan slices
          </Button>
          <Button variant="primary" icon="play" busy={runTask.busy} disabled={!runtimeUp || !!runProblem || runTask.view?.state === "running"} onClick={() => void runTask.start("sliceRunStart", sliceRunBody(runForm), "Slice run")}>
            Load every slice
          </Button>
        </div>
        {plan ? (
          <div className="stack" style={{ gap: 6 }} aria-label="Slice plan">
            <KeyValues
              items={[
                ["Architecture", plan.architecture],
                ["Parameters", fmtCompact(plan.total_params)],
                ["Size", fmtBytes(plan.total_tensor_bytes)],
                ["Shards / layers / tensors", `${plan.shards} / ${plan.layers} / ${plan.tensors}`],
                ["Slices", `${plan.slices} (largest ${fmtBytes(plan.largest_slice_bytes ?? 0)}, ${plan.expert_group_slices} expert groups)`],
              ]}
            />
            <CodeBlock code={plan.first_slices.map((s) => `${s.group}  ${fmtBytes(s.bytes)}`).join("\n")} label={`First ${plan.first_slices.length} slices`} />
          </div>
        ) : null}
        <TaskStatus task={runTask} label="Slice run" showResult={false} />
        {runRes ? (
          <div className="stack" style={{ gap: 6 }}>
            <Badge tone={runRes.checks_passed ? "ok" : "danger"}>{runRes.checks_passed ? "Every check passed" : "A check failed: see the report"}</Badge>
            <KeyValues
              items={[
                ["Budget", fmtBytes(runRes.budget_bytes ?? 0)],
                ["Peak in flight", fmtBytes(runRes.peak_inflight_bytes ?? 0)],
                ["Slices", String(runRes.planned_slices ?? 0)],
                ["Speed", (runRes.sweeps ?? []).map((s) => `${s.gib_per_s.toFixed(2)} GiB/s in ${s.wall_s.toFixed(1)} s`).join(" · ")],
                ["Drive safeguards", storageSummary(runRes.storage)],
              ]}
            />
            <CodeBlock code={JSON.stringify(runRes, null, 2)} label="Slice run report" />
          </div>
        ) : null}
      </div>

      <div className="stack" style={{ marginTop: 16 }} aria-label="Slice fuse">
        <strong className="small">Merge two big models slice by slice</strong>
        <GgufField id="big-a" label="Model A (its layout and metadata are kept)" value={fuse.a} onChange={(v) => setFuse({ ...fuse, a: v })} models={ggufs} />
        <GgufField id="big-b" label="Model B (same architecture, tensor for tensor)" value={fuse.b} onChange={(v) => setFuse({ ...fuse, b: v })} models={ggufs} />
        <Segmented label="Merge method" value={fuse.method} onChange={(v) => setFuse({ ...fuse, method: v })} options={[{ value: "linear", label: "Linear" }, { value: "slerp", label: "SLERP" }]} />
        <div className="grid cols-2">
          <Field label="Weight toward B" htmlFor="big-t" hint="0 keeps A, 1 is B">
            <NumberInput id="big-t" value={fuse.t} onChange={(e) => setFuse({ ...fuse, t: e.target.value })} min={0} max={1} step={0.05} choices={BLENDS} />
          </Field>
          <Field label="Output type" htmlFor="big-type">
            <Select id="big-type" value={fuse.outType} onChange={(e) => setFuse({ ...fuse, outType: e.target.value as SliceFuseForm["outType"] })} options={[{ value: "q8_0", label: "Q8_0" }, { value: "q4_0", label: "Q4_0" }, { value: "f16", label: "F16" }]} />
          </Field>
          <Field label="Workers" htmlFor="big-fw" hint="1 to 16">
            <NumberInput id="big-fw" value={fuse.workers} onChange={(e) => setFuse({ ...fuse, workers: e.target.value })} min={1} step={1} />
          </Field>
          <Field label="Output folder name" htmlFor="big-out" hint="A new folder in the runtime's models folder">
            <Input id="big-out" value={fuse.output} onChange={(e) => setFuse({ ...fuse, output: e.target.value })} />
          </Field>
        </div>
        {fuseProblem && (fuse.a || fuse.b) ? <span className="small muted">{fuseProblem}</span> : null}
        <span className="small muted">
          Drive safeguards (Runtime › Safeguards › storage health) apply to this fuse: it stops before the models drive would keep less than 16 GB free, and pauses writes when the drive slows down (both on by default); the automatic throttle for long runs is off by default.
        </span>
        <div className="row">
          <Button variant="primary" icon="play" busy={fuseTask.busy} disabled={!runtimeUp || !!fuseProblem || fuseTask.view?.state === "running"} onClick={() => void fuseTask.start("sliceFuseStart", sliceFuseBody(fuse), "Slice fuse")}>
            Merge models
          </Button>
        </div>
        <TaskStatus task={fuseTask} label="Slice fuse" showResult={false} />
        {fuseRes ? (
          <div className="stack" style={{ gap: 6 }}>
            <KeyValues
              items={[
                ["Written to", fuseRes.output_folder ?? ""],
                ["Tensors", String(fuseRes.tensors ?? 0)],
                ["Similarity to A / B", `${(fuseRes.mean_cos_out_a ?? 0).toFixed(4)} / ${(fuseRes.mean_cos_out_b ?? 0).toFixed(4)}`],
                ["Worst quantization fidelity", (fuseRes.min_cos_quant ?? 0).toFixed(4)],
                ["Drive safeguards", writeSummary(fuseRes.storage_write)],
              ]}
            />
            <CodeBlock code={JSON.stringify(fuseRes, null, 2)} label="Slice fuse report" />
          </div>
        ) : null}
      </div>
    </Card>
  );
}
