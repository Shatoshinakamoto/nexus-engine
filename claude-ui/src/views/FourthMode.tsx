/**
 * File: claude-ui/src/views/FourthMode.tsx
 * Purpose: Fourth mode (dynamic slicing) – choose a model, set its slicing parameters and whether it may keep
 *          re-slicing itself under load (governor auto-trigger), then apply and preview the resulting allocation.
 * Security: uses only allow-listed runtime actions; applying goes through the shell's confirmation (governorSet).
 */
import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { Badge, Button, Callout, Card, Field, Input, Page, Select, Skeleton, Stat, Switch, fmtNumber } from "../components/ui";
import type { GovernorConfig } from "./Runtime";

interface GovResp {
  governor_config: GovernorConfig;
  available_policies: { id: string; label: string }[];
}
interface Decision {
  selected_policy: string;
  effective_slice_config: { concurrency_m: number; slice_size_b: number; total_model_b: number };
  effective_allocation?: { total_active_ram_mb: number; total_slices_count: number; steps_for_full_cycle: number };
  overload_detected: boolean;
}
interface SweepStepResp {
  sweep_id: string;
  mounted_slices: number[];
  coverage_ratio: number;
  proof_of_coverage_certificate?: string | null;
  certificate_details?: { certificate_id?: string; coverage_ratio?: number; steps_for_full_cycle?: number };
}

function SharedTrunkGaugeSvg({ totalB, coreB, sliceB, m }: { totalB: number; coreB: number; sliceB: number; m: number }) {
  const naiveActiveB = Math.max(totalB * m, 1);
  const sharedActiveB = Math.max(coreB + sliceB * m, 0.1);
  const savingRatio = Math.max(0, Math.min(99.9, ((naiveActiveB - sharedActiveB) / naiveActiveB) * 100));
  const sharedPct = Math.max(3, Math.round((sharedActiveB / naiveActiveB) * 100));
  return (
    <div className="stack">
      <svg viewBox="0 0 420 96" width="100%" height={96} role="img" aria-label="Shared-trunk vs naive RAM gauge">
        <text x={4} y={20} fontSize={11} fill="var(--text-2)">Naive M×#B ({naiveActiveB.toFixed(1)} B equiv)</text>
        <rect x={4} y={26} width={410} height={14} rx={7} fill="var(--surface-active)" />
        <rect x={4} y={26} width={410} height={14} rx={7} fill="var(--warn)" opacity={0.65} />
        <text x={4} y={62} fontSize={11} fill="var(--text-2)">Shared Trunk + M Slices ({sharedActiveB.toFixed(2)} B active)</text>
        <rect x={4} y={68} width={410} height={14} rx={7} fill="var(--surface-active)" />
        <rect x={4} y={68} width={Math.max(12, Math.round((410 * sharedPct) / 100))} height={14} rx={7} fill="var(--ok)" />
      </svg>
      <div className="row" style={{ gap: 8 }}>
        <Badge tone="ok">{savingRatio.toFixed(1)}% active footprint reduction</Badge>
        <Badge>{m} specialist arenas sharing 1 trunk ({coreB} B)</Badge>
      </div>
    </div>
  );
}

export function FourthModeView() {
  const bridge = useBridge();
  const [cfg, setCfg] = useState<GovernorConfig | null>(null);
  const [policies, setPolicies] = useState<{ id: string; label: string }[]>([]);
  const [models, setModels] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const [decision, setDecision] = useState<Decision | null>(null);
  const [sweep, setSweep] = useState<SweepStepResp | null>(null);
  const [sweepId] = useState("sweep-desktop-ui");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void bridge.runtime.call<GovResp>("governorGet").then((r) => {
      if (r.ok) {
        setCfg(r.data.governor_config);
        setPolicies(r.data.available_policies ?? []);
      } else setError("Could not load the governor – is the runtime running?");
    });
    void bridge.runtime.call<unknown>("models").then((r) => {
      if (!r.ok) return;
      const d = r.data as { models?: { name?: string; id?: string }[] } | { name?: string; id?: string }[];
      const list = Array.isArray(d) ? d : (d?.models ?? []);
      setModels(list.map((m) => m.name ?? m.id ?? "").filter(Boolean));
    });
  }, [bridge]);

  if (error) return <Page title="Fourth mode" description="Dynamic slicing"><Callout tone="danger">{error}</Callout></Page>;
  if (!cfg) return <Skeleton lines={6} />;

  const patch = (p: Partial<GovernorConfig>) => {
    setCfg({ ...cfg, ...p });
    setMsg("");
  };
  const num = (v: string, min: number) => Math.max(min, Number(v) || min);
  const valid = cfg.model_id.trim() !== "" && cfg.base_slice_size_b >= 0.1 && cfg.base_concurrency_m >= 1 && cfg.total_model_b >= cfg.base_slice_size_b;

  const apply = async () => {
    setBusy(true);
    const r = await bridge.runtime.call("governorSet", { ...cfg, enabled: true });
    setBusy(false);
    setMsg(r.ok ? "Slicing parameters applied." : "Not applied (declined or failed).");
  };
  const preview = async (cpuPct = 50) => {
    setBusy(true);
    const r = await bridge.runtime.call<{ decision: Decision }>("governorEvaluate", { observed_cpu_pct: cpuPct, observed_gpu_pct: cpuPct > 80 ? 88 : 50, observed_ram_mb: cfg.target_ram_mb / 2 });
    setBusy(false);
    if (r.ok) setDecision(r.data.decision);
  };
  const stepSweep = async (exhaust = false) => {
    setBusy(true);
    if (!sweep) {
      await bridge.runtime.call("sweepsStart", {
        sweep_id: sweepId,
        workspace_id: "desktop-ui",
        policy: "incremental_turns",
        config: {
          total_model_b: cfg.total_model_b,
          core_trunk_b: cfg.core_trunk_b,
          slice_size_b: cfg.base_slice_size_b,
          concurrency_m: cfg.base_concurrency_m,
          quorum_mode: cfg.quorum_mode,
        },
      });
    }
    const r = await bridge.runtime.call<SweepStepResp>("sweepsStep", { sweep_id: sweepId, steps: 1, exhaust });
    setBusy(false);
    if (r.ok) setSweep(r.data);
    else setMsg(r.error);
  };

  const slices = Math.ceil(cfg.total_model_b / Math.max(cfg.base_slice_size_b, 0.1));
  const steps = Math.ceil(slices / Math.max(cfg.base_concurrency_m, 1));

  return (
    <Page title="Fourth mode" description="Spawn a model with specific slicing parameters and decide whether it may re-slice itself dynamically.">
      <Card title="Model & slicing" actions={cfg.enabled ? <Badge tone="ok">Governor on</Badge> : <Badge>Governor off</Badge>}>
        <Field label="Model" htmlFor="fm-model">
          <Input id="fm-model" list="fm-models" value={cfg.model_id} onChange={(e) => patch({ model_id: e.target.value })} />
          <datalist id="fm-models">
            {models.map((m) => <option key={m} value={m} />)}
          </datalist>
        </Field>
        <div className="grid cols-3">
          <Field label="Total model size (B)" htmlFor="fm-total">
            <Input id="fm-total" type="number" min={0.1} value={cfg.total_model_b} onChange={(e) => patch({ total_model_b: num(e.target.value, 0.1) })} />
          </Field>
          <Field label="Slice size (B)" htmlFor="fm-slice">
            <Input id="fm-slice" type="number" min={0.1} step={0.1} value={cfg.base_slice_size_b} onChange={(e) => patch({ base_slice_size_b: num(e.target.value, 0.1) })} />
          </Field>
          <Field label="Slices at once (M)" htmlFor="fm-m">
            <Input id="fm-m" type="number" min={1} max={64} value={cfg.base_concurrency_m} onChange={(e) => patch({ base_concurrency_m: Math.min(64, num(e.target.value, 1)) })} />
          </Field>
          <Field label="Core trunk (B)" htmlFor="fm-trunk">
            <Input id="fm-trunk" type="number" min={0} value={cfg.core_trunk_b} onChange={(e) => patch({ core_trunk_b: num(e.target.value, 0) })} />
          </Field>
          <Field label="RAM budget (MB)" htmlFor="fm-ram">
            <Input id="fm-ram" type="number" min={1} value={cfg.target_ram_mb} onChange={(e) => patch({ target_ram_mb: num(e.target.value, 1) })} />
          </Field>
          <Field label="Slice policy" htmlFor="fm-policy">
            <Select id="fm-policy" value={cfg.preferred_policy} onChange={(e) => patch({ preferred_policy: e.target.value })} options={policies.map((p) => ({ value: p.id, label: p.label }))} />
          </Field>
        </div>
        <div className="row" style={{ gap: 12, alignItems: "center" }}>
          <Switch label="Allow automatic dynamic re-slicing" checked={cfg.overload_auto_trigger} onChange={(v) => patch({ overload_auto_trigger: v })} />
          <span>Allow it to re-slice itself automatically when the machine is overloaded</span>
        </div>
        <div className="row" style={{ gap: 12, alignItems: "center" }}>
          <Switch label="Offload to P2P peers" checked={cfg.allow_p2p_sweep_offload} onChange={(v) => patch({ allow_p2p_sweep_offload: v })} />
          <span>Allow offloading slices to swarm peers</span>
        </div>
        {!valid ? <Callout tone="warn">Pick a model and keep slice size ≤ total size, slices-at-once ≥ 1.</Callout> : null}
        <div className="row" style={{ gap: 6, flexWrap: "wrap", marginTop: 8 }}>
          <span className="small muted">Context presets:</span>
          {[131072, 10_000_000, 100_000_000, 1_000_000_000].map((tok) => (
            <Button key={tok} size="sm" aria-pressed={cfg.project_context_tokens === tok} variant={cfg.project_context_tokens === tok ? "primary" : "ghost"} onClick={() => patch({ project_context_tokens: tok })}>
              {tok >= 1_000_000 ? `${tok / 1_000_000}M` : "128K"}
            </Button>
          ))}
        </div>
        <div className="row" style={{ gap: 8, marginTop: 12, flexWrap: "wrap" }}>
          <Button variant="primary" busy={busy} disabled={!valid} onClick={() => void apply()}>Spawn with these settings</Button>
          <Button busy={busy} disabled={!valid} onClick={() => void preview(50)}>Preview decision</Button>
          <Button variant="ghost" busy={busy} disabled={!valid} onClick={() => void preview(94)}>+94% Load Burst</Button>
        </div>
        {msg ? <Callout tone="info">{msg}</Callout> : null}
      </Card>

      <Card title="Shared-Trunk vs. Naive M×#B RAM Gauge" subtitle="Memory footprint advantage of sharing one core trunk across concurrent specialist arenas">
        <SharedTrunkGaugeSvg totalB={cfg.total_model_b} coreB={cfg.core_trunk_b} sliceB={cfg.base_slice_size_b} m={cfg.base_concurrency_m} />
      </Card>

      <Card
        title="Cortical Slice Activation Heatmap"
        subtitle={`Up to ${Math.min(slices, 48)} shown cells across ${slices} total model slices`}
        actions={
          <div className="row" style={{ gap: 6 }}>
            <Button size="sm" icon="play" busy={busy} onClick={() => void stepSweep(false)}>
              Step sweep
            </Button>
            <Button size="sm" variant="ghost" busy={busy} onClick={() => void stepSweep(true)}>
              Exhaust full cycle
            </Button>
          </div>
        }
      >
        <div className="stack">
          <div className="heatmap-grid" aria-label="Cortical slice heatmap">
            {Array.from({ length: Math.min(Math.max(slices, 1), 48) }, (_, idx) => {
              const active = sweep?.mounted_slices?.includes(idx) ?? false;
              return <div key={idx} className={`heatmap-cell${active ? " active" : ""}`} title={`Slice #${idx}${active ? " (active)" : ""}`} />;
            })}
          </div>
          {sweep ? (
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <Badge tone="info">Coverage: {(sweep.coverage_ratio * 100).toFixed(1)}%</Badge>
              <Badge>Mounted: [{sweep.mounted_slices.join(", ")}]</Badge>
              {(sweep.proof_of_coverage_certificate || sweep.certificate_details?.certificate_id) ? (
                <Badge tone="ok">Cert: {sweep.proof_of_coverage_certificate ?? sweep.certificate_details?.certificate_id}</Badge>
              ) : null}
            </div>
          ) : (
            <div className="small muted">Press Step sweep to cycle cortical slices deterministically and mint an nxcert_ Proof-of-Coverage certificate.</div>
          )}
        </div>
      </Card>

      <Card title="Allocation estimate" subtitle="Computed from your parameters">
        <div className="grid cols-3">
          <Stat label="Slices" value={fmtNumber(slices)} icon="layers" />
          <Stat label="Steps for a full cycle" value={fmtNumber(steps)} icon="cpu" />
          <Stat label="Auto re-slice" value={cfg.overload_auto_trigger ? "on" : "off"} icon="zap" />
        </div>
        {decision ? (
          <Callout tone={decision.overload_detected ? "warn" : "ok"} title={`Policy ${decision.selected_policy}:`}>
            {decision.effective_slice_config.total_model_b} B in {decision.effective_slice_config.slice_size_b} B slices × {decision.effective_slice_config.concurrency_m}
            {decision.effective_allocation ? `, ~${decision.effective_allocation.total_active_ram_mb} MB active RAM, ${decision.effective_allocation.steps_for_full_cycle} steps` : ""}.
          </Callout>
        ) : null}
      </Card>
    </Page>
  );
}

export default FourthModeView;
