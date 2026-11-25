/**
 * File: claude-ui/src/views/FourthMode.tsx
 * Purpose: Fourth mode (dynamic slicing) – choose a model, set its slicing parameters and whether it may keep
 *          re-slicing itself under load (governor auto-trigger), then apply and preview the resulting allocation.
 * Security: uses only allow-listed runtime actions; applying goes through the shell's confirmation (governorSet).
 */
import { useEffect, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { Badge, Button, Callout, Card, Field, Input, Page, Select, Skeleton, Stat, Switch } from "../components/ui";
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

export function FourthModeView() {
  const bridge = useBridge();
  const [cfg, setCfg] = useState<GovernorConfig | null>(null);
  const [policies, setPolicies] = useState<{ id: string; label: string }[]>([]);
  const [models, setModels] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const [decision, setDecision] = useState<Decision | null>(null);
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
  const preview = async () => {
    setBusy(true);
    const r = await bridge.runtime.call<{ decision: Decision }>("governorEvaluate", { observed_cpu_pct: 50, observed_gpu_pct: 50, observed_ram_mb: cfg.target_ram_mb / 2 });
    setBusy(false);
    if (r.ok) setDecision(r.data.decision);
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
        <div className="row" style={{ gap: 8, marginTop: 12 }}>
          <Button variant="primary" busy={busy} disabled={!valid} onClick={() => void apply()}>Spawn with these settings</Button>
          <Button busy={busy} disabled={!valid} onClick={() => void preview()}>Preview decision</Button>
        </div>
        {msg ? <Callout tone="info">{msg}</Callout> : null}
      </Card>

      <Card title="Allocation estimate" subtitle="Computed from your parameters">
        <div className="grid cols-3">
          <Stat label="Slices" value={slices} icon="layers" />
          <Stat label="Steps for a full cycle" value={steps} icon="cpu" />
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
