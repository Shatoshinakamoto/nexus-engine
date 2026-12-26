/**
 * File: claude-ui/src/views/RuntimeGpu.tsx
 * Purpose: Runtime → GPU tab (owner request 2026-12-01; `nexus-runtime gpu-test` and `bench --gpu-q8-tensor` were
 *          command-line only): list this computer's GPU adapters with the strict parity check, pick one Q8_0 matrix of
 *          a `.nexus` model, and benchmark one prompt on the CPU and then with that matrix on the GPU, showing whether
 *          the answers match and how the speed changed.
 * Inputs: `gpuCheckStart` and `gpuBenchStart` task results, `gpuTensors`, the local `.nexus` models.
 * Outputs: runtime tasks followed by TaskStatus.
 * GPU safety (owner report 2026-12-01: the Windows display stalled during the GPU check): "List GPUs" only lists
 *          adapters (`gpuAdapters`, nothing runs on any GPU); the test and the benchmark run only after a native
 *          confirmation that warns the GPU may be drawing the screen, and the runtime caps, serializes and time-limits
 *          every GPU job (docs/features/gpu-safety.md).
 * Security: honest status (mock audit rule): the page says this is experimental and only one matrix runs on the GPU;
 *           numbers shown are the runtime's measured ones. The benchmark is a SENSITIVE_RUNTIME_ACTION (native
 *           confirmation + audit, NIST AU-2); the form is range-checked first (lib/desktopTasks.ts, CWE-20) and the
 *           runtime checks the model path (CWE-22) and the GPU buffer budget again (CWE-400). React text only (CWE-79).
 * Dependencies: React, the shared component kit, TaskStatus, lib/desktopTasks.ts.
 */

import { useState } from "react";
import { Badge, Button, Callout, Card, Field, KeyValues, Select, TextArea, fmtBytes } from "../components/ui";
import { NeedsService } from "../components/NeedsService";
import { NumberInput } from "../components/pickers";
import { numberChoices } from "../lib/pickers";
import { ModelPicker, ModelSpecBadges, useLocalModelSpecs } from "../components/ModelPicker";
import { TaskStatus, useRuntimeTask } from "../components/TaskStatus";
import { useBridge } from "../lib/bridge-context";
import { gpuBenchBody, gpuBenchProblem, type GpuBenchForm } from "../lib/desktopTasks";
import { toast, useApp } from "../lib/store";

interface Adapter {
  index: number;
  name: string;
  backend: string;
  device_type: string;
  status: string;
}
interface Run {
  tokens_per_sec: number;
  ttft_ms: number;
  total_ms: number;
  generated_tokens: number;
  gpu_q8_matvecs: number;
  gpu_q8_device: unknown;
}
interface DeviceEntry {
  label: string;
  vendor_id: number;
  device_id: number;
  hardware: boolean;
  backends: string[];
}
interface DeviceInventory {
  devices?: DeviceEntry[];
  backends_not_compiled?: string[];
  cpu?: { name: string; logical_cpus: number; ram_bytes: number };
}
interface PlacementModel {
  model: string;
  placement_routing?: { strategy?: string; planned_gpu_layers?: number; planned_cpu_pinned_layers?: number; planned_cpu_streamed_layers?: number };
  tier_plan_is_advisory?: boolean;
}
interface PlacementResponse {
  execution_consumed?: boolean;
  note?: string;
  inventory?: DeviceInventory;
  models?: PlacementModel[];
}

/** Runtime → GPU. */
export function Gpu() {
  const bridge = useBridge();
  const runtimeUp = useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
  const check = useRuntimeTask();
  const bench = useRuntimeTask();
  const [form, setForm] = useState<GpuBenchForm>({ model: "", tensor: "", adapter: "", bufferMb: "512", tokens: "32", prompt: "NEXUS engine benchmark" });
  const [tensors, setTensors] = useState<{ name: string; shape: number[]; bytes: number }[]>([]);
  const [loading, setLoading] = useState(false);
  const [listed, setListed] = useState<Adapter[] | null>(null);
  const [listing, setListing] = useState(false);
  const [inventory, setInventory] = useState<DeviceInventory | null>(null);
  const [placement, setPlacement] = useState<PlacementResponse | null>(null);
  const [loadingPlan, setLoadingPlan] = useState(false);
  const localModels = useLocalModelSpecs([runtimeUp]);
  const tested = (check.view?.result as { adapters?: Adapter[] } | null)?.adapters ?? null;
  // A finished test wins over a plain listing: it carries each adapter's parity result.
  const adapters = (tested ?? listed ?? []).filter((a) => a && typeof a.index === "number");
  const checkStatus = (check.view?.result as { status?: string } | null)?.status;
  // Only adapters that passed the strict parity test can run the benchmark; software adapters (llvmpipe) are
  // listed but skipped by the check, so offering them would only lead to a refused run (found 2026-12-01).
  const usable = adapters.filter((a) => a.status === "passed");
  const problem = gpuBenchProblem(form);
  const res = bench.view?.result as { cpu?: Run; gpu?: Run; same_tokens?: boolean } | null;

  /** Lists adapters without running anything on any GPU (no confirmation needed). */
  const listAdapters = async () => {
    setListing(true);
    const r = await bridge.runtime.call<{ adapters?: Adapter[] }>("gpuAdapters");
    setListing(false);
    if (r.ok) setListed(r.data.adapters ?? []);
    else toast("danger", "The GPU list could not be read", r.error);
  };

  /** Read-only device inventory and advisory placement plan (creates no device). */
  const loadInventoryAndPlan = async () => {
    setLoadingPlan(true);
    const [inv, plc] = await Promise.all([
      bridge.runtime.call<DeviceInventory>("gpuInventory"),
      bridge.runtime.call<PlacementResponse>("gpuPlacement"),
    ]);
    setLoadingPlan(false);
    if (inv.ok) setInventory(inv.data);
    else toast("danger", "The device inventory could not be read", inv.error);
    if (plc.ok) setPlacement(plc.data);
    else toast("danger", "The placement plan could not be read", plc.error);
  };

  const loadTensors = async () => {
    if (!form.model.trim()) return;
    setLoading(true);
    const r = await bridge.runtime.call<{ tensors: { name: string; shape: number[]; bytes: number }[] }>("gpuTensors", { model: form.model.trim() });
    setLoading(false);
    if (r.ok) {
      setTensors(r.data.tensors ?? []);
      setForm((f) => ({ ...f, tensor: r.data.tensors?.[0]?.name ?? "" }));
      if (!r.data.tensors?.length) toast("info", "This model has no Q8_0 matrices; convert it with the q8_0 policy");
    } else toast("danger", "The model could not be read", r.error);
  };

  return (
    <div className="stack">
      <Callout tone="info" title="Experimental GPU offload">
        One Q8_0 matrix of a model can run on a GPU while everything else stays on the CPU. Use it to check that your GPU
        gives the same answers and to measure the effect; it does not yet speed up whole models.
      </Callout>
      <NeedsService to="check GPUs" />
      <Card
        title="GPU adapters"
        subtitle="Every graphics adapter the runtime can use, each with a strict parity test"
        actions={
          <div className="row" style={{ gap: 8 }}>
            <Button icon="search" busy={listing} disabled={!runtimeUp} onClick={() => void listAdapters()}>
              List GPUs
            </Button>
            <Button variant="primary" icon="gauge" busy={check.busy} disabled={!runtimeUp || check.view?.state === "running"} onClick={() => void check.start("gpuCheckStart", { confirmed: true }, "GPU check")}>
              Test GPUs
            </Button>
          </div>
        }
      >
        <Callout tone="warn" title="One of these GPUs may be drawing your screen">
          List GPUs only reads their names. Test GPUs and the benchmark run small calculations on them after you confirm:
          each is kept far below the time Windows allows before it resets the display, only one runs at a time, and
          NEXUS stops waiting after 1.5 seconds. Save your work in games or video tools first.
        </Callout>
        <TaskStatus task={check} label="GPU check" showResult={false} />
        {checkStatus ? <Badge tone={checkStatus === "passed" ? "ok" : "warn"}>{`Result: ${checkStatus}`}</Badge> : null}
        {adapters.length ? (
          <KeyValues items={adapters.map((a) => [`Adapter ${a.index}`, `${a.name} · ${a.backend} · ${a.device_type} · ${a.status}`] as [string, string])} />
        ) : check.view?.state === "done" || listed ? (
          <span className="small muted">No hardware GPU adapter was found on this computer.</span>
        ) : null}
      </Card>
      <Card
        title="Devices & placement plan"
        subtitle="Which devices the runtime sees, and where it would put the layers of a loaded model"
        actions={
          <Button icon="search" busy={loadingPlan} disabled={!runtimeUp} onClick={() => void loadInventoryAndPlan()}>
            Inspect devices
          </Button>
        }
      >
        <span className="small muted">
          This only reads names and sizes; nothing runs on a GPU from here. NEXUS cannot tell which GPU draws your screen, so the plan treats
          every GPU as one that does and keeps all layers on the CPU. The plan is for information: no model is moved by it.
        </span>
        {inventory ? (
          <div className="stack" style={{ gap: 6 }}>
            {inventory.cpu ? (
              <KeyValues items={[[`CPU`, `${inventory.cpu.name} · ${inventory.cpu.logical_cpus} logical CPUs · ${fmtBytes(inventory.cpu.ram_bytes)}`]]} />
            ) : null}
            {inventory.devices?.length ? (
              <KeyValues
                items={inventory.devices.map(
                  (d, i) =>
                    [
                      `Device ${i}`,
                      `${d.label} · ${d.hardware ? "hardware" : "software"} · ${d.backends.join(", ")} (0x${d.vendor_id.toString(16)}:0x${d.device_id.toString(16)})`,
                    ] as [string, string],
                )}
              />
            ) : (
              <span className="small muted">No GPU devices reported across compiled-in backends.</span>
            )}
            {inventory.backends_not_compiled?.length ? (
              <span className="small muted">{`Not compiled in this build: ${inventory.backends_not_compiled.join(", ")}`}</span>
            ) : null}
          </div>
        ) : null}
        {placement ? (
          <div className="stack" style={{ gap: 6 }}>
            <Badge tone="info">{placement.execution_consumed ? "Plan in use" : "For information only, not used"}</Badge>
            {placement.models?.length ? (
              <KeyValues
                items={placement.models.map(
                  (m) =>
                    [
                      m.model,
                      `${m.placement_routing?.strategy ?? "unknown"} · GPU layers: ${m.placement_routing?.planned_gpu_layers ?? 0} · CPU layers: ${(m.placement_routing?.planned_cpu_pinned_layers ?? 0) + (m.placement_routing?.planned_cpu_streamed_layers ?? 0)}`,
                    ] as [string, string],
                )}
              />
            ) : (
              <span className="small muted">No model is loaded, so there is no plan to show.</span>
            )}
          </div>
        ) : null}
      </Card>
      <Card title="Offload benchmark" subtitle="The same prompt on the CPU, then with one matrix on the GPU">
        <div className="grid cols-2">
          <Field label="Model (.nexus)" htmlFor="gpu-model" hint="Pick a local model or switch to manual entry">
            <div className="stack" style={{ gap: 6 }}>
              <ModelPicker id="gpu-model" value={form.model} onChange={(v) => setForm({ ...form, model: v })} specs={localModels.specs} allowManual />
              <div className="row" style={{ gap: 8, alignItems: "center" }}>
                <ModelSpecBadges modelId={form.model} specs={localModels.specs} />
                <Button icon="search" busy={loading} disabled={!runtimeUp || !form.model.trim()} onClick={() => void loadTensors()}>
                  List matrices
                </Button>
              </div>
            </div>
          </Field>
          <Field label="Matrix on the GPU" htmlFor="gpu-tensor" hint="Largest first">
            <Select id="gpu-tensor" value={form.tensor} onChange={(e) => setForm({ ...form, tensor: e.target.value })} options={tensors.map((t) => ({ value: t.name, label: `${t.name} (${t.shape.join("×")}, ${fmtBytes(t.bytes)})` }))} />
          </Field>
          <Field label="GPU adapter" htmlFor="gpu-adapter" hint="Adapters that passed Test GPUs; indices can change between runs">
            <Select id="gpu-adapter" value={form.adapter} onChange={(e) => setForm({ ...form, adapter: e.target.value })} options={[{ value: "", label: usable.length ? "Choose…" : "No adapter passed the check" }, ...usable.map((a) => ({ value: String(a.index), label: `${a.index}: ${a.name}` }))]} />
          </Field>
          <Field label="GPU buffer budget (MiB) and tokens" hint="Budget for that matrix only (1-65536); tokens 1-128">
            <div className="row" style={{ gap: 8 }}>
              <NumberInput aria-label="GPU buffer budget" value={form.bufferMb} onChange={(e) => setForm({ ...form, bufferMb: e.target.value })} min={1} step={64} choices={numberChoices([64,128,256,512], "MB")} />
              <NumberInput aria-label="Benchmark tokens" value={form.tokens} onChange={(e) => setForm({ ...form, tokens: e.target.value })} min={1} step={8} choices={numberChoices([8,16,32,64], "tokens")} />
            </div>
          </Field>
        </div>
        <Field label="Prompt" htmlFor="gpu-prompt">
          <TextArea id="gpu-prompt" rows={2} value={form.prompt} onChange={(e) => setForm({ ...form, prompt: e.target.value })} />
        </Field>
        {problem && form.model ? <span className="small muted">{problem}</span> : null}
        <div className="row">
          <Button variant="primary" icon="play" busy={bench.busy} disabled={!runtimeUp || !!problem || bench.view?.state === "running"} onClick={() => void bench.start("gpuBenchStart", gpuBenchBody(form), "GPU benchmark")}>
            Run benchmark
          </Button>
        </div>
        <TaskStatus task={bench} label="GPU benchmark" showResult={false} />
        {res?.cpu && res?.gpu ? (
          <div className="stack" style={{ gap: 6 }}>
            <Badge tone={res.same_tokens ? "ok" : "warn"}>{res.same_tokens ? "Same answer on CPU and GPU" : "The answers differ"}</Badge>
            <KeyValues
              items={[
                ["CPU", `${res.cpu.tokens_per_sec.toFixed(2)} tokens/s, first token ${Math.round(res.cpu.ttft_ms)} ms`],
                ["With GPU matrix", `${res.gpu.tokens_per_sec.toFixed(2)} tokens/s, first token ${Math.round(res.gpu.ttft_ms)} ms`],
                ["GPU matrix products", String(res.gpu.gpu_q8_matvecs)],
              ]}
            />
          </div>
        ) : null}
      </Card>
    </div>
  );
}
