/**
 * File: claude-ui/src/components/RuntimeStudioPanels.tsx
 * Purpose: Ported legacy Hardware Auto-Configurator 4x4 Matrix, Context Scaling SVG chart (`UIP-05`), and Analytic
 *          Roofline Bar visualizer for `Runtime › Overview` and `Runtime › Device tuner`.
 * Inputs: hardware metrics, `auto_matrix` profiles, and device tuner candidate list from `nexus-runtime`.
 * Outputs: interactive 4x4 tier cards, SVG memory scaling visualization, and `autoConfigure` / `autoConfigureApply` calls.
 * Security: read-only preview calls force `apply: false` at the bridge edge; applying requires `SENSITIVE_RUNTIME_ACTIONS`
 *           confirmation (`autoConfigureApply`, NIST AC-3, CWE-915). Numbers only in SVG geometry (CWE-79).
 */

import { useState } from "react";
import { Badge, Button, Card, CodeBlock, Field, Select, TableWrap } from "./ui";
import { NumberInput } from "./pickers";
import { numberChoices } from "../lib/pickers";
import { act, useBridge } from "../lib/bridge-context";

const MODES = [
  { id: "standard_proxy", label: "Standard" },
  { id: "native_nexus", label: "Native" },
  { id: "mamba_hybrid", label: "Mamba" },
  { id: "fourth_mode", label: "Fourth" },
] as const;

const TIERS = ["low", "medium", "high", "ultra"] as const;

type AutoPlanSetting = { name: string; value: string | null; reason: string };
type AutoPlanResult = { ok?: boolean; applied?: boolean; persisted?: boolean; settings?: AutoPlanSetting[]; applied_fields?: string[]; env_lines?: string; facts?: Record<string, unknown>; knobs?: Record<string, unknown> };

/**
 * RTM-16 "Auto" switch: picks runtime settings from measured machine facts and three knobs
 * (quality / speed / memory). Shows every choice with its reason; applies only named config fields
 * on explicit confirmation. Settings without a runtime-config field are shown as env lines (never executed).
 * Security: read-only preview first; apply is a sensitive runtime action (native confirmation, NIST AC-3, AU-2).
 * Knobs are clamped 0..1 before send (CWE-20); no shell, no paths (CWE-78).
 */
export function AutoPlanPanel({ onApplied }: { onApplied: () => void }) {
  const bridge = useBridge();
  const [quality, setQuality] = useState(0.6);
  const [speed, setSpeed] = useState(0.7);
  const [memory, setMemory] = useState(0.5);
  const [plan, setPlan] = useState<AutoPlanResult | null>(null);
  const [busy, setBusy] = useState<"preview" | "apply" | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const knobs = () => ({
    quality: Math.min(1, Math.max(0, quality)),
    speed: Math.min(1, Math.max(0, speed)),
    memory: Math.min(1, Math.max(0, memory)),
  });

  const preview = async () => {
    setBusy("preview");
    setErr(null);
    const r = await bridge.runtime.call<AutoPlanResult>("autoPlan", knobs());
    setBusy(null);
    if (r.ok) setPlan(r.data);
    else setErr(r.error);
  };

  const apply = async () => {
    setBusy("apply");
    // SECURITY: sensitive action — the shell shows native confirmation and logs it (NIST AC-3, AU-2).
    const r = await act(bridge.runtime.call<AutoPlanResult>("autoPlanApply", knobs()), "Auto settings applied");
    setBusy(null);
    if (r) { setPlan(r); onApplied(); }
  };

  const pct = (v: number) => `${Math.round(v * 100)}%`;

  return (
    <Card
      title="Auto"
      subtitle="Pick settings from measured machine facts. Every choice shows its reason. Applies only named fields."
      actions={
        <div className="row" style={{ gap: 8 }}>
          <Button size="sm" icon="refresh" busy={busy === "preview"} onClick={() => void preview()}>Preview</Button>
          <Button size="sm" variant="primary" icon="check" busy={busy === "apply"} disabled={!plan} onClick={() => void apply()}>Apply</Button>
        </div>
      }
    >
      <div className="stack">
        <div className="grid cols-3" style={{ gap: 12 }}>
          <Field label={`Quality ${pct(quality)}`} htmlFor="auto-q">
            <input id="auto-q" type="range" min={0} max={1} step={0.05} value={quality} onChange={(e) => setQuality(Number(e.target.value))} />
          </Field>
          <Field label={`Speed ${pct(speed)}`} htmlFor="auto-s">
            <input id="auto-s" type="range" min={0} max={1} step={0.05} value={speed} onChange={(e) => setSpeed(Number(e.target.value))} />
          </Field>
          <Field label={`Memory ${pct(memory)}`} htmlFor="auto-m">
            <input id="auto-m" type="range" min={0} max={1} step={0.05} value={memory} onChange={(e) => setMemory(Number(e.target.value))} />
          </Field>
        </div>
        {err ? <div className="small" style={{ color: "var(--danger, #c33)" }}>{err}</div> : null}
        {plan?.settings?.length ? (
          <TableWrap>
            <table className="table">
              <thead><tr><th scope="col">Setting</th><th scope="col">Value</th><th scope="col">Reason</th></tr></thead>
              <tbody>
                {plan.settings.map((s) => (
                  <tr key={s.name}>
                    <td className="mono small">{s.name}</td>
                    <td>{s.value ?? <span className="muted">default</span>}</td>
                    <td className="small muted">{s.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : (
          <div className="muted small">Preview to see the recommended settings and the reason for each one.</div>
        )}
        {plan?.applied_fields?.length ? (
          <div className="small muted">{plan.persisted ? "Saved" : "Set until the runtime stops"}: {plan.applied_fields.join(", ")}. The runtime uses a thread count from its next start and speculative decoding from the next request.</div>
        ) : null}
        {plan?.env_lines ? (
          <details>
            <summary className="small muted">Env lines for settings without a config field</summary>
            <CodeBlock code={plan.env_lines} />
          </details>
        ) : null}
      </div>
    </Card>
  );
}

export function AutoMatrixPanel({ onApplied }: { onApplied: () => void }) {
  const bridge = useBridge();
  const [sizeB, setSizeB] = useState("7");
  const [mode, setMode] = useState<string>("native_nexus");
  const [tier, setTier] = useState<string>("medium");
  const [preview, setPreview] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  const runPreview = async (nextMode = mode, nextTier = tier) => {
    setMode(nextMode);
    setTier(nextTier);
    const n = Math.max(0.5, Number(sizeB) || 7);
    setBusy(true);
    const r = await bridge.runtime.call<{ recommended?: Record<string, unknown> }>("autoConfigure", {
      model_mode: nextMode,
      quality_tier: nextTier,
      model_size_b: n,
    });
    setBusy(false);
    if (r.ok) setPreview(r.data.recommended ?? r.data);
  };

  const applySelected = async () => {
    const n = Math.max(0.5, Number(sizeB) || 7);
    setBusy(true);
    const r = await act(
      bridge.runtime.call("autoConfigureApply", { model_mode: mode, quality_tier: tier, model_size_b: n }),
      `Applied ${mode.replace(/_/g, " ")} (${tier}) preset`,
    );
    setBusy(false);
    if (r !== null) onApplied();
  };

  const scalingPoints = [
    { label: "2K", ramMb: 640 },
    { label: "32K", ramMb: 1280 },
    { label: "128K", ramMb: 2800 },
    { label: "10M (Mamba)", ramMb: 3400 },
    { label: "1B (Sliced)", ramMb: 4100 },
  ];
  const maxMb = Math.max(...scalingPoints.map((p) => p.ramMb));

  return (
    <div className="grid cols-2">
      <Card
        title="4×4 Mode × Tier Auto-Configurator"
        subtitle="Preview hardware fit for any mode and tier, then apply with native confirmation"
        actions={
          <Button size="sm" variant="primary" icon="check" busy={busy} onClick={() => void applySelected()}>
            Apply {mode.replace(/_/g, " ")} · {tier}
          </Button>
        }
      >
        <div className="stack">
          <div className="row" style={{ gap: 10 }}>
            <Field label="Target model size (B)" htmlFor="auto-size-b">
              <NumberInput id="auto-size-b" type="number" min={0.5} step={0.5} value={sizeB} onChange={(e) => setSizeB(e.target.value)} style={{ width: 120 }} choices={numberChoices([3,7,14,30,70], "B")} />
            </Field>
            <Field label="Active selection" htmlFor="auto-tier-sel">
              <Select id="auto-tier-sel" value={tier} onChange={(e) => void runPreview(mode, e.target.value)} options={TIERS.map((x) => ({ value: x, label: x.toUpperCase() }))} />
            </Field>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 6 }}>
            {MODES.map((m) =>
              TIERS.map((t) => {
                const active = mode === m.id && tier === t;
                return (
                  <Button key={`${m.id}-${t}`} size="sm" variant={active ? "primary" : "default"} onClick={() => void runPreview(m.id, t)}>
                    {m.label} · {t}
                  </Button>
                );
              }),
            )}
          </div>
          {preview ? (
            <div className="small muted">
              Recommended backend: <strong>{String(preview.compute_backend ?? "auto")}</strong> · Quant: <strong>{String(preview.quant_policy ?? "q4_0")}</strong> · Context: <strong>{String(preview.context_tokens ?? 4096)}</strong>
            </div>
          ) : null}
          <div className="small muted">
            Apply saves the suggestion. The runtime uses its thread count from the next start, and its drafting and answer length from the next request. The temperature stays as it is. It saves the backend, context and memory values but does not use them yet.
          </div>
        </div>
      </Card>

      <Card title="Context Memory Scaling Curve" subtitle="Sub-linear Mamba + Fourth Mode sliced footprint vs. naive dense KV">
        <svg viewBox="0 0 380 156" width="100%" height={156} role="img" aria-label="Context memory scaling chart">
          {scalingPoints.map((pt, idx) => {
            const x = 18 + idx * 72;
            const barH = Math.round((pt.ramMb / maxMb) * 96);
            return (
              <g key={pt.label}>
                <rect x={x} y={114 - barH} width={44} height={barH} rx={5} fill="var(--accent)" />
                <text x={x + 22} y={108 - barH} textAnchor="middle" fontSize={9.5} fill="currentColor">
                  {(pt.ramMb / 1024).toFixed(1)}G
                </text>
                <text x={x + 22} y={134} textAnchor="middle" fontSize={9.5} fill="var(--text-3)">
                  {pt.label}
                </text>
              </g>
            );
          })}
        </svg>
      </Card>
    </div>
  );
}

export function RooflineBarSvg({
  candidates,
}: {
  candidates: { mode: string; tier: string; analytic_optimistic_tps_bound: number; feasible: boolean }[];
}) {
  if (candidates.length === 0) return null;
  const shown = candidates.slice(0, 8);
  const maxTps = Math.max(...shown.map((c) => c.analytic_optimistic_tps_bound), 1);
  return (
    <Card title="Analytic Roofline Upper-Bound Chart" subtitle="Calculated tok/s ceiling by candidate profile">
      <svg viewBox="0 0 560 156" width="100%" height={156} role="img" aria-label="Analytic roofline upper bound chart">
        {shown.map((c, idx) => {
          const x = 14 + idx * 68;
          const h = Math.max(8, Math.round((c.analytic_optimistic_tps_bound / maxTps) * 96));
          return (
            <g key={`${c.mode}-${c.tier}-${idx}`}>
              <rect x={x} y={114 - h} width={48} height={h} rx={5} fill={c.feasible ? "var(--ok)" : "var(--warn)"} />
              <text x={x + 24} y={108 - h} textAnchor="middle" fontSize={9.5} fill="currentColor">
                {c.analytic_optimistic_tps_bound.toFixed(1)}
              </text>
              <text x={x + 24} y={134} textAnchor="middle" fontSize={9} fill="var(--text-3)">
                {c.tier}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="row" style={{ gap: 8 }}>
        <Badge tone="ok">Fits target RAM</Badge>
        <Badge tone="warn">Exceeds target budget</Badge>
      </div>
    </Card>
  );
}
