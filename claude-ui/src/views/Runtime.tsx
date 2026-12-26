/**
 * File: claude-ui/src/views/Runtime.tsx
 * Purpose: Runtime: controls for the native `nexus-runtime` (`.nexus` / `.nxm` models), shown with an Experimental
 *          label because the latest full validation passed 79 of 156 checks (2026-11-21). Tabs: Overview (health,
 *          hardware, current settings, suggested settings per tier, format self-test), Device tuner (dry run, then
 *          apply), Governor (settings and a what-if check), Retrieval (sweep modes and retrieval settings,
 *          RuntimeRetrieval.tsx), Speed (Neuro-Synaptic gate and expert mass per loaded model, RuntimeNeuro.tsx,
 *          NNS-13), Sessions (live request slots and KV cache use per loaded model, RuntimeSessions.tsx, RCR-13), Live telemetry (the runtime's telemetry bus as it happens, RuntimeTelemetry.tsx, 2026-12-08), Neural firing (live 3D view of the FFN cells that fire, RuntimeFiring.tsx, fourth mode CAP-114), Shared skills (make a .nxskill file, see every line of one, approve or keep it, RuntimePublishPreview.tsx, CAP-215), GPU (adapter check and single-tensor offload benchmark, RuntimeGpu.tsx, 2026-12-01), Safeguards (profiles and switches), Diagnostics (opt-in local log of run numbers, RuntimeDiagnostics.tsx, DIAG-5), Quorums
 *          (simulated deliberation), P2P peers (add, remove, plan) and State commits (plan §5.4 Runtime, P45).
 * Inputs: runtime `/health`, `/v1/nexus/{runtime/config, tune-for-device, governor/*, safeguards*, quorums*,
 *         distributed/sweep/*, format/verify, state/commits}` through the bridge. Shapes were checked against a
 *         real nexus-runtime 0.1.0 on 2026-11-23.
 * Security:
 *  - Every change (apply tuning, governor settings, safeguard switches and profiles, add or remove a peer) is a
 *    sensitive action: the shell asks in a native dialog and writes the decision to the audit log (NIST AU-2).
 *  - The tuner's dry run can never apply (the endpoint table forces `apply:false`), and the governor what-if check
 *    forwards only load-sample fields, so neither can change settings without that dialog (CWE-915).
 *  - Peer fields are checked with the runtime's own rules before sending, including its SSRF guard for peer URLs
 *    (CWE-918, CWE-20); the runtime checks again.
 *  - Safeguards: a rule that the runtime only stores carries the badge "Recorded only" and is not counted as a
 *    protection (CWE-1059); switching Strict Offline Mode refreshes the Offline pill at once.
 *  - Honest status: settings the runtime only saves stand apart from those it uses, quorum results are labelled
 *    Simulated, the tuner shows the runtime's estimate disclaimer word for word, and the format self-test says when
 *    no model file was read (plan §5.3).
 *  - All runtime text is rendered as React text (CWE-79).
 * Dependencies: React, the shared component kit.
 */

import { useMemo, useState, type ReactNode } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Dialog, EmptyState, Field, Input, KeyValues, Page, Select, SettingRow, Skeleton, Stat, Switch, Tabs, TextArea, fmtBytes, fmtNumber, type Tone, TableWrap } from "../components/ui";
import { NumberInput } from "../components/pickers";
import { AutoMatrixPanel, AutoPlanPanel, RooflineBarSvg } from "../components/RuntimeStudioPanels";
import { QuorumStudio, type QuorumDef } from "../components/QuorumStudio";
import { act, asLoad, useBridge } from "../lib/bridge-context";
import { settingRows, type RuntimeSettings, type RuntimeSettingsEffects } from "../lib/runtimeSettings";
import { enforcementBadge, safeguardSummary, STRICT_OFFLINE_SWITCH, switchedMessage } from "../lib/safeguardSwitches";
import { offlineChanged, toast, useApp, useAsync } from "../lib/store";
import { LINKS } from "../shared/links";
import { Retrieval } from "./RuntimeRetrieval";
import { Neuro } from "./RuntimeNeuro";
import { Sessions } from "./RuntimeSessions";
import { Telemetry } from "./RuntimeTelemetry";
import { Firing } from "./RuntimeFiring";
import { MeasureSpeed } from "../components/MeasureSpeed";
import { PublishPreview } from "./RuntimePublishPreview";
import { Gpu } from "./RuntimeGpu";
import { Diagnostics } from "./RuntimeDiagnostics";
import { DriveHealthCard } from "./RuntimeDriveHealth";
import { MediaRulesCard } from "./RuntimeMediaRules";
import { MemoryLimit } from "../components/MemoryLimit";
import { DirectLoadPanel } from "../components/DirectLoad";
import { ModelPicker, useLocalModelSpecs } from "../components/ModelPicker";
import { useTab } from "../lib/places";

/* ------------------------------------------------------------------ shapes (nexus-runtime 0.1.0) */

interface RuntimeHealth {
  status: string;
  service: string;
  simd: string;
  models_available: number;
  models_loaded: number;
}

interface Hardware {
  os: string;
  arch: string;
  active_simd: string;
  cpu_logical_cores: number;
  total_ram_bytes: number;
  available_ram_bytes: number;
  wgpu_available: boolean;
  storage?: { storage_type: string; estimated_read_mb_s: number; available_bytes: number; total_bytes: number; mount_point: string };
}

interface TierProfile {
  quality_tier: string;
  model_mode: string;
  compute_backend: string;
  context_tokens: number;
  threads: number;
  batch_size: number;
  ram_budget_mb: number;
  estimated_peak_ram_mb: number;
  fits_host_ram: boolean;
  kv_cache_dtype: string;
  quant_policy: string;
  max_tokens: number;
  rationale: string[];
}

interface RuntimeConfigResponse {
  hardware: Hardware;
  runtime_config: RuntimeSettings;
  /** What the saved settings do now; missing in the answer of an older runtime. */
  effects?: RuntimeSettingsEffects;
  auto_matrix: TierProfile[];
}

interface TuneCandidate {
  tier: string;
  mode: string;
  context_tokens: number;
  estimated_peak_ram_mb: number;
  full_model_weight_mb: number;
  analytic_optimistic_tps_bound: number;
  feasible: boolean;
  fits_ram_budget: boolean;
  full_model_fits_ram: boolean;
  limiting_factor: string;
  bottlenecks: string[];
  score: number;
  profile: TierProfile;
}

interface TuneResponse {
  applied: boolean;
  persisted: boolean;
  plan: {
    verdict: string;
    feasible: boolean;
    is_theoretical_roofline: boolean;
    measurement_disclaimer: string;
    model_size_b: number;
    target_tps: number;
    min_context_tokens: number;
    bottlenecks: string[];
    candidates: TuneCandidate[];
    recommended: TuneCandidate | null;
  };
}

export interface GovernorConfig {
  enabled: boolean;
  model_id: string;
  total_model_b: number;
  core_trunk_b: number;
  base_slice_size_b: number;
  base_concurrency_m: number;
  target_cpu_pct: number;
  target_gpu_pct: number;
  target_ram_mb: number;
  project_context_tokens: number;
  mamba_spatial_graph_enabled: boolean;
  overload_auto_trigger: boolean;
  anti_hallucination_guard: boolean;
  preferred_policy: string;
  allowed_policies: string[];
  allow_p2p_sweep_offload: boolean;
  quorum_mode: string;
  round_robin_cursor: number;
}

interface GovernorResponse {
  governor_config: GovernorConfig;
  available_policies: { id: string; label: string; is_randomized: boolean }[];
}

interface GovernorDecision {
  selected_policy: string;
  autonomous_action: string;
  overload_detected: boolean;
  overload_reasons: string[];
  effective_slice_config: { concurrency_m: number; slice_size_b: number; quorum_mode: string; total_model_b: number };
  effective_allocation?: { total_active_ram_mb: number; total_slices_count: number; steps_for_full_cycle: number };
  recommended_peer_batches: number;
  p2p_peer_offload_active: boolean;
  hallucination_risk_mitigation: string;
  receipt_id: string;
}

interface Safeguard {
  id: string;
  title: string;
  summary: string;
  description: string;
  category: string;
  risk_tier: string;
  configurable: boolean;
  enabled: boolean;
  default_enabled: boolean;
  examples_when_on: string;
  examples_when_off: string;
  policy_note: string;
  /** Whether the runtime acts on this switch (lib/safeguardSwitches.ts); missing on an older runtime. */
  enforcement?: string;
}

interface SafeguardsResponse {
  active_profile: string;
  profiles: { id: string; name: string; summary: string; intended_audience: string }[];
  safeguards: Safeguard[];
}

export interface PeerDraft {
  peer_id: string;
  display_name: string;
  endpoint_url: string;
  trust_tier: "private" | "trusted" | "public";
  slice_size_b: number;
  concurrency_m: number;
  target_cpu_pct: number;
  target_gpu_pct: number;
  target_ram_mb: number;
}

interface Peer extends PeerDraft {
  online: boolean;
  role: string;
}

interface SweepPlan {
  session_id: string;
  total_model_b: number;
  context_tokens: number;
  online_peers_count: number;
  aggregate_wave_capacity_b: number;
  solo_steps_without_network: number;
  network_waves_required: number;
  speedup_factor: number;
  schedule?: { full_cycle_coverage_guaranteed?: boolean; node_plans?: { node_id: string; slice_size_b: number; concurrency_m: number; total_runs_assigned: number; local_active_ram_mb: number }[] };
}

interface StateCommit {
  commit_id: string;
  parent_commit_id: string | null;
  branch_name: string;
  lessons_count: number;
  bindings_count: number;
}

/* ------------------------------------------------------------------ labels and rules */

const MODE_LABELS: Record<string, string> = {
  standard_proxy: "Standard (proxy)",
  native_nexus: "Native NEXUS",
  mamba_hybrid: "Mamba hybrid",
  fourth_mode: "Fourth mode (sliced)",
};
const LIMIT_LABELS: Record<string, string> = {
  within_roofline: "Within the estimate",
  ram_capacity: "Not enough memory",
  storage_streaming_bandwidth: "Model streams from disk",
  memory_bandwidth: "Memory speed",
};
const QUORUM_MODES = [
  { value: "single_slice", label: "Single slice" },
  { value: "parallel_sweep", label: "Parallel sweep" },
  { value: "red_blue_verifier_judge", label: "Builder, red team, verifier and judge" },
  { value: "epistemic_consensus", label: "Epistemic consensus" },
];
const RISK_TONE: Record<string, Tone> = { critical: "danger", high: "warn", moderate: "info", low: "neutral" };

const label = (map: Record<string, string>, v: string) => map[v] ?? v.replace(/_/g, " ");

/** The runtime's own peer id rule (`P2pSweepPeer::validate`). */
export const PEER_ID = /^[A-Za-z0-9._-]{1,64}$/;

/**
 * Mirrors the runtime's `validate_p2p_peer_endpoint` so the person sees the reason before anything is sent.
 * @returns an error sentence, or null when the URL would be accepted.
 * Security: refuses credentials in the URL, wildcard and cloud-metadata hosts, and non-http(s) schemes (CWE-918).
 */
export function peerUrlProblem(raw: string): string | null {
  const t = raw.trim();
  if (t.length === 0 || t.length > 256 || /[\u0000-\u001f\u007f]/.test(t)) return "Enter a URL of at most 256 characters.";
  const lower = t.toLowerCase();
  const rest = lower.startsWith("http://") ? lower.slice(7) : lower.startsWith("https://") ? lower.slice(8) : null;
  if (rest === null) return "The URL must start with http:// or https://.";
  const authority = rest.split("/")[0] ?? "";
  if (authority === "" || authority.includes("@")) return "The URL needs a host and must not contain a user name or password.";
  const host = authority.startsWith("[") ? authority.slice(1).split("]")[0] : authority.split(":")[0];
  if (!host || host === "0.0.0.0" || host === "::" || host.startsWith("169.254.") || host === "metadata.google.internal")
    return `The runtime blocks the host ${host || "(empty)"} because it can expose cloud credentials or every network interface.`;
  return null;
}

/** Checks a peer against the runtime's rules (`P2pSweepPeer::validate`); returns the first problem or null. */
export function peerProblem(p: PeerDraft): string | null {
  if (!PEER_ID.test(p.peer_id.trim())) return "Peer id: 1 to 64 letters, digits, dots, underscores or hyphens.";
  if (p.display_name.trim().length === 0 || p.display_name.length > 80) return "Give the peer a name of at most 80 characters.";
  const url = peerUrlProblem(p.endpoint_url);
  if (url) return url;
  if (!["private", "trusted", "public"].includes(p.trust_tier)) return "Pick a trust level.";
  if (!Number.isFinite(p.slice_size_b) || p.slice_size_b < 0.1) return "Slice size must be at least 0.1 B.";
  if (!Number.isInteger(p.concurrency_m) || p.concurrency_m < 1 || p.concurrency_m > 64) return "Concurrency must be a whole number from 1 to 64.";
  if (!(p.target_cpu_pct >= 5 && p.target_cpu_pct <= 100)) return "CPU target must be between 5 and 100 %.";
  if (!(p.target_gpu_pct >= 0 && p.target_gpu_pct <= 100)) return "GPU target must be between 0 and 100 %.";
  if (!(p.target_ram_mb >= 128 && p.target_ram_mb <= 2_097_152)) return "Memory target must be between 128 and 2,097,152 MiB.";
  return null;
}

/** Checks governor settings against the runtime's `AutonomousGovernorConfig::validate`; first problem or null. */
export function governorProblem(c: GovernorConfig): string | null {
  if (c.model_id.trim().length === 0 || c.model_id.length > 160) return "Model id: 1 to 160 characters.";
  if (!(c.total_model_b > 0 && c.total_model_b <= 50_000)) return "Total model size must be above 0 and at most 50,000 B.";
  if (!(c.core_trunk_b >= 0.05)) return "Core trunk must be at least 0.05 B.";
  if (!(c.base_slice_size_b >= 0.1)) return "Slice size must be at least 0.1 B.";
  if (!Number.isInteger(c.base_concurrency_m) || c.base_concurrency_m < 1 || c.base_concurrency_m > 64) return "Concurrency must be a whole number from 1 to 64.";
  if (!(c.target_cpu_pct >= 5 && c.target_cpu_pct <= 100)) return "CPU target must be between 5 and 100 %.";
  if (!(c.target_gpu_pct >= 0 && c.target_gpu_pct <= 100)) return "GPU target must be between 0 and 100 %.";
  if (!(c.target_ram_mb >= 128 && c.target_ram_mb <= 2_097_152)) return "Memory target must be between 128 and 2,097,152 MiB.";
  if (!Number.isInteger(c.project_context_tokens) || c.project_context_tokens < 0 || c.project_context_tokens > 2_000_000_000) return "Project context must be a whole number up to 2,000,000,000 tokens.";
  if (c.allowed_policies.length === 0) return "Allow at least one slice policy.";
  return null;
}

/** Parses a number input; empty or invalid text becomes NaN so the validators above reject it. */
const num = (s: string) => (s.trim() === "" ? Number.NaN : Number(s));

/* ------------------------------------------------------------------ shared pieces */

function useRuntimeUp(): boolean {
  return useApp((s) => s.services.some((x) => x.id === "runtime" && (x.state === "running" || x.state === "external")));
}

function ReportLink() {
  const bridge = useBridge();
  return (
    <a
      href={LINKS.runtimeValidation}
      onClick={(e) => {
        // SECURITY: the shell opens allow-listed https links; the webview never navigates (CWE-601).
        e.preventDefault();
        void bridge.app.openExternal(LINKS.runtimeValidation);
      }}
    >
      Read the validation report
    </a>
  );
}

function NumberField({ id, label: text, value, onChange, hint, min, max, step }: { id: string; label: string; value: string; onChange: (v: string) => void; hint?: string; min?: number; max?: number; step?: number | "any" }) {
  return (
    <Field label={text} hint={hint} htmlFor={id}>
      <NumberInput id={id} type="number" value={value} min={min} max={max} step={step ?? "any"} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

function LoadError({ what, error, onRetry }: { what: string; error: string; onRetry: () => void }) {
  return (
    <Callout tone="danger" title={`Could not load ${what}.`}>
      {error}{" "}
      <Button size="sm" variant="ghost" icon="refresh" onClick={onRetry}>
        Try again
      </Button>
    </Callout>
  );
}

/* ------------------------------------------------------------------ Overview */

function Overview() {
  const bridge = useBridge();
  const health = useAsync(() => asLoad(bridge.runtime.call<RuntimeHealth>("health")), [], 15_000);
  const cfg = useAsync(() => asLoad(bridge.runtime.call<RuntimeConfigResponse>("runtimeConfigGet")), []);
  const [selfTest, setSelfTest] = useState<Record<string, unknown> | null>(null);
  const [testing, setTesting] = useState(false);
  const [resetting, setResetting] = useState(false);
  const hw = cfg.data?.hardware;
  const rc = cfg.data?.runtime_config;
  const rows = rc ? settingRows(rc, label(MODE_LABELS, rc.active_mode), cfg.data?.effects) : null;

  const resetSettings = async () => {
    setResetting(true);
    const r = await act(bridge.runtime.call<unknown>("runtimeConfigReset"), "The runtime's settings are back to their defaults");
    setResetting(false);
    if (r) cfg.refresh();
  };

  const runSelfTest = async () => {
    setTesting(true);
    // No `model`: the runtime builds a small synthetic model in memory and checks the full format pipeline.
    const r = await bridge.runtime.call<Record<string, unknown>>("formatVerify", {});
    setTesting(false);
    if (r.ok) setSelfTest(r.data);
    else toast("danger", "The self-test did not run", r.error);
  };

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Status" icon="activity" value={health.data ? (health.data.status === "ok" ? "Healthy" : health.data.status) : "—"} foot={health.data ? `Using ${health.data.simd.toUpperCase()} instructions` : undefined} />
        <Stat label="Models" icon="cube" value={health.data ? fmtNumber(health.data.models_available) : "—"} foot={health.data ? `${fmtNumber(health.data.models_loaded)} loaded now` : undefined} />
        <Stat label="Processor" icon="cpu" value={hw ? `${hw.cpu_logical_cores} cores` : "—"} foot={hw ? `${hw.os} · ${hw.arch} · GPU ${hw.wgpu_available ? "available" : "not used"}` : undefined} />
        <Stat label="Memory" icon="gauge" value={hw ? fmtBytes(hw.total_ram_bytes) : "—"} foot={hw ? `${fmtBytes(hw.available_ram_bytes)} free${hw.storage ? ` · ${hw.storage.storage_type.toUpperCase()} about ${fmtNumber(hw.storage.estimated_read_mb_s)} MB/s` : ""}` : undefined} />
      </div>
      {health.error && !health.data ? <LoadError what="runtime health" error={health.error} onRetry={health.refresh} /> : null}

      <div className="grid cols-2">
        <Card title="Current settings" subtitle="What the runtime uses now, and what it only saves.">
          {cfg.loading && !cfg.data ? (
            <Skeleton lines={5} />
          ) : cfg.error && !cfg.data ? (
            <LoadError what="runtime settings" error={cfg.error} onRetry={cfg.refresh} />
          ) : rows ? (
            <div className="stack">
              <KeyValues items={rows.used} />
              <strong className="small">Saved, not used yet</strong>
              <div className="small muted">
                The runtime keeps these values, but they do not change how it runs a model today. The memory limit that works is “Memory for models” on this page.
              </div>
              <KeyValues items={rows.savedOnly} />
              <div className="row">
                <Button size="sm" icon="refresh" busy={resetting} onClick={() => void resetSettings()}>Back to defaults</Button>
              </div>
            </div>
          ) : null}
        </Card>

        <MemoryLimit total={hw?.total_ram_bytes} />

        <Card
          title="Format self-test"
          subtitle="Checks the .nexus and .nxm write, read and integrity steps on this computer."
          actions={
            <Button size="sm" icon="play" busy={testing} onClick={() => void runSelfTest()}>
              Run self-test
            </Button>
          }
        >
          {selfTest ? (
            <div className="stack">
              {selfTest.mode === "synthetic_pipeline_verify" ? (
                <Callout tone="info" title="Synthetic self-test.">
                  No model file was read. The runtime built a small test model in memory and checked it. To check a real file, use Models › Verify NEXUS files.
                </Callout>
              ) : null}
              <KeyValues
                items={[
                  ["Integrity hashes", selfTest.all_cells_sha256_valid === true ? <Badge tone="ok">All valid</Badge> : <Badge tone="danger">Mismatch</Badge>],
                  ["Cells checked", fmtNumber(Number(selfTest.cell_major_cells_verified))],
                  [".nxm round trip", selfTest.nxm_v2_roundtrip_ok === true ? <Badge tone="ok">OK</Badge> : <Badge tone="danger">Failed</Badge>],
                  ["Parity recovery", selfTest.neural_raid_parity_recovery_ok === true ? <Badge tone="ok">OK</Badge> : <Badge tone="danger">Failed</Badge>],
                  ["Compression", `${fmtNumber(Number(selfTest.nexus_v1_compression_ratio))}×`],
                  ["Mean similarity", fmtNumber(Number(selfTest.nexus_v1_mean_cosine_similarity))],
                  ["Merkle root", <span className="mono small">{String(selfTest.global_merkle_root ?? "").slice(0, 16)}…</span>],
                ]}
              />
            </div>
          ) : (
            <div className="muted small">Takes a second. Nothing is written to your models folder.</div>
          )}
        </Card>
      </div>

      <Card title="Suggested settings by quality tier" subtitle="What the runtime would pick for this computer at each tier. Open a row to see why.">
        {cfg.data ? (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Tier</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Context</th>
                  <th scope="col">Threads</th>
                  <th scope="col">Quantisation</th>
                  <th scope="col">Peak memory</th>
                  <th scope="col">Fits</th>
                </tr>
              </thead>
              <tbody>
                {cfg.data.auto_matrix.map((t) => (
                  <tr key={t.quality_tier}>
                    <td>
                      <details>
                        <summary>{t.quality_tier}</summary>
                        <ul className="small muted unstyled">
                          {t.rationale.map((r, i) => (
                            <li key={i}>{r}</li>
                          ))}
                        </ul>
                      </details>
                    </td>
                    <td>{label(MODE_LABELS, t.model_mode)}</td>
                    <td className="num">{fmtNumber(t.context_tokens)}</td>
                    <td className="num">{fmtNumber(t.threads)}</td>
                    <td>{t.quant_policy}</td>
                    <td className="num">{fmtNumber(t.estimated_peak_ram_mb)} MiB</td>
                    <td>{t.fits_host_ram ? <Badge tone="ok">Yes</Badge> : <Badge tone="warn">No</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        ) : (
          <Skeleton lines={4} />
        )}
      </Card>

      <AutoPlanPanel onApplied={cfg.refresh} />
      <AutoMatrixPanel onApplied={cfg.refresh} />
    </div>
  );
}

/* ------------------------------------------------------------------ Device tuner */

function Tuner() {
  const bridge = useBridge();
  const [size, setSize] = useState("7");
  const [tps, setTps] = useState("12");
  const [ctx, setCtx] = useState("4096");
  const [mode, setMode] = useState("");
  const [ram, setRam] = useState("");
  const [result, setResult] = useState<TuneResponse | null>(null);
  const [busy, setBusy] = useState<"estimate" | "apply" | null>(null);

  /** Builds the request with the runtime's own bounds, or returns a problem sentence. */
  const request = (): Record<string, unknown> | string => {
    const b = num(size);
    const t = num(tps);
    const c = num(ctx);
    if (!(b > 0 && b <= 1_000_000)) return "Model size must be above 0 and at most 1,000,000 B.";
    if (!(t > 0 && t <= 1_000_000)) return "Target speed must be above 0.";
    if (!Number.isInteger(c) || c < 256 || c > 1_048_576) return "Context must be a whole number from 256 to 1,048,576.";
    const body: Record<string, unknown> = { model_size_b: b, target_tps: t, min_context_tokens: c };
    if (mode) body.preferred_mode = mode;
    if (ram.trim() !== "") {
      const m = num(ram);
      if (!Number.isInteger(m) || m < 256 || m > 16_777_216) return "Memory limit must be a whole number from 256 to 16,777,216 MiB.";
      body.max_ram_budget_mb = m;
    }
    return body;
  };

  const estimate = async () => {
    const body = request();
    if (typeof body === "string") return toast("danger", body);
    setBusy("estimate");
    const r = await bridge.runtime.call<TuneResponse>("tuneForDevice", body);
    setBusy(null);
    if (r.ok) setResult(r.data);
    else toast("danger", "Could not estimate", r.error);
  };

  const apply = async () => {
    const body = request();
    if (typeof body === "string") return toast("danger", body);
    setBusy("apply");
    const r = await act(bridge.runtime.call<TuneResponse>("tuneForDeviceApply", body), "Recommended settings applied");
    setBusy(null);
    if (r) setResult(r);
  };

  const plan = result?.plan;
  const rec = plan?.recommended ?? null;
  return (
    <div className="stack">
      <div className="grid cols-2">
        <Card title="Describe the model you want to run" subtitle="The tuner compares it with this computer's memory, disk and processor.">
          <div className="stack">
            <NumberField id="tune-size" label="Model size (billions of parameters)" value={size} onChange={setSize} min={0.1} hint="For example 7 for a 7B model." />
            <NumberField id="tune-tps" label="Speed you want (tokens per second)" value={tps} onChange={setTps} min={0.1} />
            <NumberField id="tune-ctx" label="Smallest context you need (tokens)" value={ctx} onChange={setCtx} min={256} max={1048576} step={256} />
            <Field label="Preferred mode" htmlFor="tune-mode">
              <Select id="tune-mode" value={mode} onChange={(e) => setMode(e.target.value)} options={[{ value: "", label: "Let the tuner choose" }, ...Object.entries(MODE_LABELS).map(([value, l]) => ({ value, label: l }))]} />
            </Field>
            <NumberField id="tune-ram" label="Memory limit (MiB, optional)" value={ram} onChange={setRam} min={256} hint="Leave empty to use what this computer has free." />
            <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
              <span className="small muted">Presets:</span>
              <Button size="sm" variant="ghost" onClick={() => (setSize("3"), setTps("12"), setCtx("4096"))}>Edge 3B</Button>
              <Button size="sm" variant="ghost" onClick={() => (setSize("32"), setTps("25"), setCtx("16384"))}>Workstation 32B</Button>
              <Button size="sm" variant="ghost" onClick={() => (setSize("600"), setTps("10"), setCtx("32768"))}>Swarm 600B</Button>
            </div>
            <div className="row">
              <Button variant="primary" icon="gauge" busy={busy === "estimate"} onClick={() => void estimate()}>
                Estimate
              </Button>
              <Button icon="check" busy={busy === "apply"} disabled={!rec?.feasible} onClick={() => void apply()} title={rec?.feasible ? "Asks you to confirm first" : "Run an estimate with a feasible result first"}>
                Apply recommended
              </Button>
            </div>
            <div className="small muted">Estimate changes nothing. Apply asks you to confirm first and then saves the suggested settings. The runtime uses the thread count from its next start, and drafting, answer length and temperature from the next request. It saves the mode, context and memory values but does not use them yet.</div>
          </div>
        </Card>

        <Card title="Result" subtitle={plan ? `${fmtNumber(plan.model_size_b)} B model · ${fmtNumber(plan.target_tps)} tokens/s wanted` : undefined}>
          {!plan ? (
            <EmptyState icon="gauge" title="No estimate yet">
              Describe a model and press Estimate.
            </EmptyState>
          ) : (
            <div className="stack">
              {/* SECURITY/honesty: the runtime's own disclaimer, word for word (plan §5.3). */}
              <Callout tone="warn" title="Estimate only.">
                {plan.measurement_disclaimer}
              </Callout>
              <div className="row">
                {plan.verdict === "FEASIBLE" ? <Badge tone="ok" icon="check">Feasible on this computer</Badge> : <Badge tone="danger" icon="alert">Not feasible on this computer</Badge>}
                {result?.applied ? <Badge tone="accent">Applied{result.persisted ? " and saved" : ""}</Badge> : null}
              </div>
              {rec ? (
                <KeyValues
                  items={[
                    ["Recommended", `${label(MODE_LABELS, rec.mode)}, ${rec.tier} tier`],
                    ["Context", `${fmtNumber(rec.context_tokens)} tokens`],
                    ["Peak memory", `${fmtNumber(rec.estimated_peak_ram_mb)} MiB`],
                    ["Upper bound speed", `${fmtNumber(rec.analytic_optimistic_tps_bound)} tokens/s (calculated, not measured)`],
                    ["Limited by", label(LIMIT_LABELS, rec.limiting_factor)],
                  ]}
                />
              ) : (
                <div className="muted">No setting fits. Try a smaller model or a lower speed.</div>
              )}
              {plan.bottlenecks.length > 0 ? (
                <ul className="small">
                  {plan.bottlenecks.map((b, i) => (
                    <li key={i}>{b}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          )}
        </Card>
      </div>
      {/* The options table gets the full width so every column stays readable without scrolling sideways. */}
      {plan && plan.candidates.length > 0 ? (
        <>
          <RooflineBarSvg candidates={plan.candidates} />
          <Card title="Every option the tuner compared" subtitle="Speeds are calculated upper bounds, not measurements.">
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Option</th>
                  <th scope="col">Context</th>
                  <th scope="col">Peak memory</th>
                  <th scope="col">Upper bound</th>
                  <th scope="col">Limited by</th>
                </tr>
              </thead>
              <tbody>
                {plan.candidates.map((c, i) => (
                  <tr key={i}>
                    <td>
                      {label(MODE_LABELS, c.mode)} · {c.tier} {c.feasible ? null : <Badge tone="warn">Does not fit</Badge>}
                    </td>
                    <td className="num">{fmtNumber(c.context_tokens)}</td>
                    <td className="num">{fmtNumber(c.estimated_peak_ram_mb)} MiB</td>
                    <td className="num">{fmtNumber(c.analytic_optimistic_tps_bound)}/s</td>
                    <td>{label(LIMIT_LABELS, c.limiting_factor)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </Card>
        </>
      ) : null}
      <MeasureSpeed />
    </div>
  );
}

/* ------------------------------------------------------------------ Governor */

type GovernorDraft = Record<"model_id" | "total_model_b" | "core_trunk_b" | "base_slice_size_b" | "base_concurrency_m" | "target_cpu_pct" | "target_gpu_pct" | "target_ram_mb" | "project_context_tokens", string>;

function toDraft(c: GovernorConfig): GovernorDraft {
  return {
    model_id: c.model_id,
    total_model_b: String(c.total_model_b),
    core_trunk_b: String(c.core_trunk_b),
    base_slice_size_b: String(c.base_slice_size_b),
    base_concurrency_m: String(c.base_concurrency_m),
    target_cpu_pct: String(c.target_cpu_pct),
    target_gpu_pct: String(c.target_gpu_pct),
    target_ram_mb: String(c.target_ram_mb),
    project_context_tokens: String(c.project_context_tokens),
  };
}

function Governor() {
  const bridge = useBridge();
  const { specs: localModels } = useLocalModelSpecs();
  const gov = useAsync(() => asLoad(bridge.runtime.call<GovernorResponse>("governorGet")), []);
  const [flags, setFlags] = useState<GovernorConfig | null>(null);
  const [draft, setDraft] = useState<GovernorDraft | null>(null);
  const [saving, setSaving] = useState(false);
  const [sample, setSample] = useState({ cpu: "62", gpu: "70", ram: "1024", prompt: "" });
  const [decision, setDecision] = useState<GovernorDecision | null>(null);
  const [evaluating, setEvaluating] = useState(false);

  // Start editing from the loaded settings; keep the person's edits across background refreshes.
  const base = gov.data?.governor_config ?? null;
  const current = flags ?? base;
  const fields = draft ?? (base ? toDraft(base) : null);
  const set = (k: keyof GovernorDraft, v: string) => fields && setDraft({ ...fields, [k]: v });
  const setFlag = (patch: Partial<GovernorConfig>) => current && setFlags({ ...current, ...patch });
  const dirty = flags !== null || draft !== null;

  const merged = (): GovernorConfig | null => {
    if (!current || !fields) return null;
    return {
      ...current,
      model_id: fields.model_id.trim(),
      total_model_b: num(fields.total_model_b),
      core_trunk_b: num(fields.core_trunk_b),
      base_slice_size_b: num(fields.base_slice_size_b),
      base_concurrency_m: num(fields.base_concurrency_m),
      target_cpu_pct: num(fields.target_cpu_pct),
      target_gpu_pct: num(fields.target_gpu_pct),
      target_ram_mb: num(fields.target_ram_mb),
      project_context_tokens: num(fields.project_context_tokens),
    };
  };

  const save = async () => {
    const next = merged();
    if (!next) return;
    const problem = governorProblem(next);
    if (problem) return toast("danger", problem);
    setSaving(true);
    // The runtime replaces the whole governor config, so the full object is sent (it keeps round_robin_cursor).
    const r = await act(bridge.runtime.call("governorSet", next), "Governor settings saved");
    setSaving(false);
    if (r !== null) {
      setFlags(null);
      setDraft(null);
      gov.refresh();
    }
  };

  const evaluate = async () => {
    const cpu = num(sample.cpu);
    const gpu = num(sample.gpu);
    const ram = num(sample.ram);
    if (!(cpu >= 0 && cpu <= 100) || !(gpu >= 0 && gpu <= 100) || !(ram >= 0)) return toast("danger", "Use 0 to 100 % for CPU and GPU, and a positive memory number.");
    if (sample.prompt.length > 4000) return toast("danger", "Keep the prompt under 4,000 characters.");
    setEvaluating(true);
    const body: Record<string, unknown> = { observed_cpu_pct: cpu, observed_gpu_pct: gpu, observed_ram_mb: ram };
    if (sample.prompt.trim()) body.prompt = sample.prompt.trim();
    const r = await bridge.runtime.call<{ decision: GovernorDecision }>("governorEvaluate", body);
    setEvaluating(false);
    if (r.ok) setDecision(r.data.decision);
    else toast("danger", "Could not evaluate", r.error);
  };

  if (gov.loading && !gov.data) return <Skeleton lines={6} />;
  if (gov.error && !gov.data) return <LoadError what="the governor" error={gov.error} onRetry={gov.refresh} />;
  if (!current || !fields) return null;
  const policies = gov.data?.available_policies ?? [];

  return (
    <div className="grid cols-2">
      <Card
        title="Governor settings"
        subtitle="How the runtime splits a large model into slices and balances them against this computer's load."
        actions={
          <>
            {dirty ? (
              <Button size="sm" variant="ghost" onClick={() => (setFlags(null), setDraft(null))}>
                Discard
              </Button>
            ) : null}
            <Button size="sm" variant="primary" icon="check" busy={saving} disabled={!dirty} onClick={() => void save()}>
              Save
            </Button>
          </>
        }
      >
        <div className="stack">
          <SettingRow title="Governor on" description="Re-balances slices before each prompt.">
            <Switch label="Governor on" checked={current.enabled} onChange={(v) => setFlag({ enabled: v })} />
          </SettingRow>
          <Field label="Model id" htmlFor="gov-model" hint="Pick a discovered local model or enter a model id manually.">
            <ModelPicker
              id="gov-model"
              ariaLabel="Governor model id"
              value={fields.model_id}
              onChange={(v) => set("model_id", v.slice(0, 160))}
              specs={localModels}
              allowEmpty
              emptyLabel="Select a local model…"
              placeholder="e.g. llama3:8b or model.nexus"
            />
          </Field>
          <div className="grid cols-3">
            <NumberField id="gov-total" label="Total size (B)" value={fields.total_model_b} onChange={(v) => set("total_model_b", v)} min={0.1} max={50000} />
            <NumberField id="gov-core" label="Core trunk (B)" value={fields.core_trunk_b} onChange={(v) => set("core_trunk_b", v)} min={0.05} />
            <NumberField id="gov-slice" label="Slice size (B)" value={fields.base_slice_size_b} onChange={(v) => set("base_slice_size_b", v)} min={0.1} />
            <NumberField id="gov-m" label="Slices at once" value={fields.base_concurrency_m} onChange={(v) => set("base_concurrency_m", v)} min={1} max={64} step={1} />
            <NumberField id="gov-cpu" label="CPU target (%)" value={fields.target_cpu_pct} onChange={(v) => set("target_cpu_pct", v)} min={5} max={100} />
            <NumberField id="gov-gpu" label="GPU target (%)" value={fields.target_gpu_pct} onChange={(v) => set("target_gpu_pct", v)} min={0} max={100} />
            <NumberField id="gov-ram" label="Memory target (MiB)" value={fields.target_ram_mb} onChange={(v) => set("target_ram_mb", v)} min={128} />
            <NumberField id="gov-ctx" label="Project context (tokens)" value={fields.project_context_tokens} onChange={(v) => set("project_context_tokens", v)} min={0} step={1} />
          </div>
          <Field label="Preferred slice policy" htmlFor="gov-policy">
            <Select id="gov-policy" value={current.preferred_policy} onChange={(e) => setFlag({ preferred_policy: e.target.value })} options={policies.map((p) => ({ value: p.id, label: p.label }))} />
          </Field>
          <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
            <legend className="field-label">Policies the governor may choose from</legend>
            {policies.map((p) => (
              <label key={p.id} className="row small">
                <input
                  type="checkbox"
                  checked={current.allowed_policies.includes(p.id)}
                  onChange={(e) => setFlag({ allowed_policies: e.target.checked ? [...current.allowed_policies, p.id] : current.allowed_policies.filter((x) => x !== p.id) })}
                />
                {p.label}
                {p.is_randomized ? <Badge>Random</Badge> : null}
              </label>
            ))}
          </fieldset>
          <Field label="Quorum mode" htmlFor="gov-quorum">
            <Select id="gov-quorum" value={current.quorum_mode} onChange={(e) => setFlag({ quorum_mode: e.target.value })} options={QUORUM_MODES} />
          </Field>
          <SettingRow title="Re-slice when overloaded">
            <Switch label="Re-slice when overloaded" checked={current.overload_auto_trigger} onChange={(v) => setFlag({ overload_auto_trigger: v })} />
          </SettingRow>
          <SettingRow title="Spread slices across depth" description="Samples every depth band so no region of the model is skipped.">
            <Switch label="Spread slices across depth" checked={current.anti_hallucination_guard} onChange={(v) => setFlag({ anti_hallucination_guard: v })} />
          </SettingRow>
          <SettingRow title="Spatial state graph">
            <Switch label="Spatial state graph" checked={current.mamba_spatial_graph_enabled} onChange={(v) => setFlag({ mamba_spatial_graph_enabled: v })} />
          </SettingRow>
          <SettingRow title="Offload to P2P peers" description="Only peers you add in the P2P peers tab.">
            <Switch label="Offload to P2P peers" checked={current.allow_p2p_sweep_offload} onChange={(v) => setFlag({ allow_p2p_sweep_offload: v })} />
          </SettingRow>
          <div className="small muted">Saving asks you to confirm, then replaces the runtime's governor settings.</div>
        </div>
      </Card>

      <Card title="What if?" subtitle="See what the governor would do under a given load. It does not run a model or change these settings.">
        <div className="stack">
          <div className="grid cols-3">
            <NumberField id="ev-cpu" label="CPU in use (%)" value={sample.cpu} onChange={(v) => setSample({ ...sample, cpu: v })} min={0} max={100} />
            <NumberField id="ev-gpu" label="GPU in use (%)" value={sample.gpu} onChange={(v) => setSample({ ...sample, gpu: v })} min={0} max={100} />
            <NumberField id="ev-ram" label="Memory in use (MiB)" value={sample.ram} onChange={(v) => setSample({ ...sample, ram: v })} min={0} />
          </div>
          <Field label="Prompt (optional)" htmlFor="ev-prompt" hint="Only used to pick slices; it is not answered.">
            <TextArea id="ev-prompt" rows={2} maxLength={4000} value={sample.prompt} onChange={(e) => setSample({ ...sample, prompt: e.target.value })} />
          </Field>
          <div>
            <Button variant="primary" icon="play" busy={evaluating} onClick={() => void evaluate()}>
              Evaluate
            </Button>
          </div>
          {decision ? (
            <div className="stack">
              <div className="row">
                {decision.overload_detected ? <Badge tone="warn" icon="alert">Overload detected</Badge> : <Badge tone="ok">Within targets</Badge>}
                <Badge tone="info">{policies.find((p) => p.id === decision.selected_policy)?.label ?? decision.selected_policy}</Badge>
              </div>
              {decision.overload_reasons.length > 0 ? (
                <ul className="small">
                  {decision.overload_reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              ) : null}
              <KeyValues
                items={[
                  ["Action", decision.autonomous_action.replace(/_/g, " ")],
                  ["Slices at once", fmtNumber(decision.effective_slice_config.concurrency_m)],
                  ["Slice size", `${fmtNumber(decision.effective_slice_config.slice_size_b)} B`],
                  ["Active memory", decision.effective_allocation ? `${fmtNumber(decision.effective_allocation.total_active_ram_mb)} MiB` : "—"],
                  ["Steps for a full pass", decision.effective_allocation ? fmtNumber(decision.effective_allocation.steps_for_full_cycle) : "—"],
                  ["Peer offload", decision.p2p_peer_offload_active ? "Active" : "Off"],
                  ["Receipt", <span className="mono small">{decision.receipt_id}</span>],
                ]}
              />
              <div className="small muted">{decision.hallucination_risk_mitigation}</div>
            </div>
          ) : null}
        </div>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Safeguards */

function Safeguards() {
  const bridge = useBridge();
  const sg = useAsync(() => asLoad(bridge.runtime.call<SafeguardsResponse>("safeguardsGet")), []);
  const [busy, setBusy] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [catFilter, setCatFilter] = useState("all");
  const [evalId, setEvalId] = useState("pentesting_offensive_security");
  const [evalAction, setEvalAction] = useState("Verify local test harness on 127.0.0.1:8080");
  const [evalScope, setEvalScope] = useState("127.0.0.1/8");
  const [evalResult, setEvalResult] = useState<Record<string, unknown> | null>(null);
  const [driveKey, setDriveKey] = useState(0);

  const dryRunEval = async () => {
    setBusy("eval");
    const r = await bridge.runtime.call<Record<string, unknown>>("safeguardsEvaluate", {
      safeguard_id: evalId,
      action_summary: evalAction,
      target_scope: evalScope.trim() || undefined,
      confirmed: false,
    });
    setBusy(null);
    if (r.ok) setEvalResult(r.data);
    else toast("danger", "Dry-run failed", r.error);
  };

  const toggle = async (s: Safeguard, enabled: boolean) => {
    setBusy(s.id);
    const r = await act(bridge.runtime.call("safeguardsToggle", { id: s.id, enabled }), switchedMessage(s.title, enabled, s));
    setBusy(null);
    if (r !== null) {
      sg.refresh();
      // Strict Offline Mode switches the runtime's Offline Mode on, so the pill in the status bar reads it again.
      if (s.id === STRICT_OFFLINE_SWITCH) offlineChanged();
      // DRV-11: the drive-health card follows the drive-temperature switch.
      if (s.id === "storage_drive_health") setDriveKey((k) => k + 1);
    }
  };
  const applyProfile = async (id: string, name: string) => {
    setBusy(id);
    const r = await act(bridge.runtime.call("safeguardsProfile", { profile_id: id }), `${name} applied`);
    setBusy(null);
    if (r !== null) {
      sg.refresh();
      // A profile can switch Strict Offline Mode on too.
      offlineChanged();
    }
  };

  if (sg.loading && !sg.data) return <Skeleton lines={6} />;
  if (sg.error && !sg.data) return <LoadError what="safeguards" error={sg.error} onRetry={sg.refresh} />;
  if (!sg.data) return null;
  const { safeguards, profiles, active_profile } = sg.data;
  const categories = ["all", ...new Set(safeguards.map((s) => s.category))];
  const shownSafeguards = catFilter === "all" ? safeguards : safeguards.filter((s) => s.category === catFilter);

  return (
    <div className="stack">
      <Card title="Dry-Run Policy Evaluator (nxguard_)" subtitle="Shows what the stored rules answer to a program that asks about an action and a target. The answer blocks nothing by itself. It changes no switch, and each question is written to the safeguard log.">
        <div className="stack">
          <div className="grid cols-3">
            <Field label="Safeguard" htmlFor="sg-eval-id">
              <Select id="sg-eval-id" value={evalId} onChange={(e) => setEvalId(e.target.value)} options={safeguards.map((s) => ({ value: s.id, label: s.title }))} />
            </Field>
            <Field label="Action summary" htmlFor="sg-eval-act">
              <Input id="sg-eval-act" value={evalAction} onChange={(e) => setEvalAction(e.target.value)} />
            </Field>
            <Field label="Target scope (optional)" htmlFor="sg-eval-scope">
              <Input id="sg-eval-scope" value={evalScope} onChange={(e) => setEvalScope(e.target.value)} />
            </Field>
          </div>
          <div className="row" style={{ gap: 8 }}>
            <Button size="sm" variant="primary" icon="shield" busy={busy === "eval"} onClick={() => void dryRunEval()}>
              Evaluate policy
            </Button>
            {evalResult ? (
              <Badge tone={Boolean(evalResult.permitted ?? evalResult.allowed) ? "ok" : "warn"}>
                Answer: {String(evalResult.status ?? (evalResult.permitted ? "allowed" : "blocked")).replace(/_/g, " ")} · {String(evalResult.audit_receipt ?? evalResult.receipt_id ?? "")}
              </Badge>
            ) : null}
          </div>
          {evalResult ? <div className="small muted">{String(evalResult.explanation ?? evalResult.reason ?? "")}</div> : null}
        </div>
      </Card>

      <Card title="Safety profile" subtitle={`${safeguardSummary(safeguards)}${active_profile === "custom" ? " Custom: you changed switches after picking a profile." : ""}`}>
        <div className="grid cols-2">
          {profiles.map((p) => {
            const active = p.id === active_profile;
            return (
              <div key={p.id} className={`card flat${active ? " selected" : ""}`}>
                <div className="card-body stack">
                  <div className="row">
                    <strong style={{ flex: 1 }}>{p.name}</strong>
                    {active ? (
                      <Badge tone="accent" icon="check">
                        Active
                      </Badge>
                    ) : (
                      <Button size="sm" busy={busy === p.id} onClick={() => void applyProfile(p.id, p.name)}>
                        Apply
                      </Button>
                    )}
                  </div>
                  <div className="small">{p.summary}</div>
                  <div className="small muted">For: {p.intended_audience}</div>
                </div>
              </div>
            );
          })}
        </div>
      </Card>

      <DriveHealthCard reloadKey={driveKey} />

      {/* Media rules (child-safety broad screen switch, owner request 2026-12-13); a separate runtime registry. */}
      <MediaRulesCard />

      <Card
        title="Safeguards"
        subtitle="Each change asks you to confirm and is written to the activity log. A rule marked Recorded only is saved for programs that ask the runtime for it; the runtime itself does not act on it."
        actions={<Select aria-label="Filter safeguards by category" value={catFilter} onChange={(e) => setCatFilter(e.target.value)} options={categories.map((c) => ({ value: c, label: c === "all" ? "All categories" : c.replace(/_/g, " ") }))} />}
      >
        <div className="stack">
          {shownSafeguards.map((s) => (
            <div key={s.id} className="setting-row" style={{ alignItems: "flex-start" }}>
              <div className="setting-text">
                <div className="setting-title row">
                  {s.title}
                  <Badge tone={RISK_TONE[s.risk_tier] ?? "neutral"}>{s.risk_tier}</Badge>
                  {!s.configurable ? <Badge icon="lock">Always on</Badge> : enforcementBadge(s) ? <Badge>{enforcementBadge(s)}</Badge> : null}
                </div>
                <div className="setting-desc">{s.summary}</div>
                <button type="button" className="link-button small" aria-expanded={open === s.id} onClick={() => setOpen(open === s.id ? null : s.id)}>
                  {open === s.id ? "Hide details" : "What changes?"}
                </button>
                {open === s.id ? (
                  <div className="stack small" style={{ marginTop: 8 }}>
                    <div>{s.description}</div>
                    <div>
                      <strong>When on: </strong>
                      {s.examples_when_on}
                    </div>
                    {s.configurable ? (
                      <div>
                        <strong>When off: </strong>
                        {s.examples_when_off}
                      </div>
                    ) : null}
                    {s.policy_note ? <div className="muted">{s.policy_note}</div> : null}
                  </div>
                ) : null}
              </div>
              <div className="setting-control">
                {s.configurable ? <Switch label={s.title} checked={s.enabled} disabled={busy === s.id} onChange={(v) => void toggle(s, v)} /> : <Switch label={`${s.title} (always on)`} checked disabled onChange={() => undefined} />}
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ Quorums */

function Quorums() {
  const bridge = useBridge();
  const list = useAsync(() => asLoad(bridge.runtime.call<{ quorums: QuorumDef[] }>("quorumsList")), []);

  if (list.loading && !list.data) return <Skeleton lines={5} />;
  if (list.error && !list.data) return <LoadError what="quorums" error={list.error} onRetry={list.refresh} />;

  return (
    <div className="stack">
      <Callout tone="info" title="Simulated.">
        Quorum results are worked out from a fingerprint of the prompt, not by running models. Use them to compare voting rules, not to judge an answer.
      </Callout>
      <QuorumStudio quorums={list.data?.quorums ?? []} onRefresh={list.refresh} />
    </div>
  );
}

/* ------------------------------------------------------------------ P2P peers */

const EMPTY_PEER: Record<keyof PeerDraft, string> = {
  peer_id: "",
  display_name: "",
  endpoint_url: "http://",
  trust_tier: "private",
  slice_size_b: "1",
  concurrency_m: "2",
  target_cpu_pct: "70",
  target_gpu_pct: "0",
  target_ram_mb: "4096",
};

function Peers() {
  const bridge = useBridge();
  const list = useAsync(() => asLoad(bridge.runtime.call<{ peers: Peer[]; online_count: number }>("sweepPeersList")), []);
  const [form, setForm] = useState<Record<keyof PeerDraft, string> | null>(null);
  const [planInput, setPlanInput] = useState({ size: "70", ctx: "1000000" });
  const [plan, setPlan] = useState<SweepPlan | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const peers = list.data?.peers ?? [];

  const draft: PeerDraft | null = form
    ? {
        peer_id: form.peer_id.trim(),
        display_name: form.display_name.trim(),
        endpoint_url: form.endpoint_url.trim(),
        trust_tier: form.trust_tier as PeerDraft["trust_tier"],
        slice_size_b: num(form.slice_size_b),
        concurrency_m: num(form.concurrency_m),
        target_cpu_pct: num(form.target_cpu_pct),
        target_gpu_pct: num(form.target_gpu_pct),
        target_ram_mb: num(form.target_ram_mb),
      }
    : null;
  const problem = draft ? peerProblem(draft) : null;
  const plainHttpOutside = draft !== null && draft.trust_tier !== "private" && draft.endpoint_url.toLowerCase().startsWith("http://");

  const add = async () => {
    if (!draft || problem) return;
    setBusy("add");
    const r = await act(bridge.runtime.call("sweepPeersAdd", draft), `${draft.display_name} added`);
    setBusy(null);
    if (r !== null) {
      setForm(null);
      list.refresh();
    }
  };
  const remove = async (p: Peer) => {
    setBusy(p.peer_id);
    const r = await act(bridge.runtime.call("sweepPeersRemove", { peer_id: p.peer_id }), `${p.display_name} removed`);
    setBusy(null);
    if (r !== null) list.refresh();
  };
  const computePlan = async () => {
    const size = num(planInput.size);
    const ctx = num(planInput.ctx);
    if (!(size > 0 && size <= 50_000) || !Number.isInteger(ctx) || ctx < 1) return toast("danger", "Use a model size above 0 and a whole number of context tokens.");
    setBusy("plan");
    const r = await bridge.runtime.call<SweepPlan>("sweepPlan", { total_model_b: size, context_tokens: ctx });
    setBusy(null);
    if (r.ok) setPlan(r.data);
    else {
      setPlan(null);
      toast("danger", "Could not plan", r.error);
    }
  };
  const field = (k: keyof PeerDraft, v: string) => form && setForm({ ...form, [k]: v });

  return (
    <div className="stack">
      <Callout tone="warn" title="Only add computers you control.">
        Peers receive slices of your model and prompts. The runtime refuses cloud-metadata and wildcard addresses, but it cannot tell whether a computer is trustworthy.
      </Callout>
      <div className="grid cols-2">
        <Card
          title="Peers"
          subtitle={list.data ? `${list.data.online_count} of ${peers.length} online` : undefined}
          actions={
            <Button size="sm" variant="primary" icon="plus" onClick={() => setForm({ ...EMPTY_PEER })}>
              Add peer
            </Button>
          }
        >
          {list.loading && !list.data ? (
            <Skeleton lines={3} />
          ) : list.error && !list.data ? (
            <LoadError what="peers" error={list.error} onRetry={list.refresh} />
          ) : peers.length === 0 ? (
            <EmptyState icon="globe" title="No peers yet">
              Add another computer running nexus-runtime to share large sweeps.
            </EmptyState>
          ) : (
            <TableWrap>
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Peer</th>
                    <th scope="col">Trust</th>
                    <th scope="col">Capacity</th>
                    <th scope="col">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {peers.map((p) => (
                    <tr key={p.peer_id}>
                      <td>
                        <div className="row">
                          <span className={`dot${p.online ? " ok" : ""}`} aria-hidden="true" />
                          {p.display_name}
                        </div>
                        <div className="small muted mono truncate">{p.endpoint_url}</div>
                      </td>
                      <td>{p.trust_tier}</td>
                      <td className="num">
                        {fmtNumber(p.slice_size_b)} B × {p.concurrency_m}
                      </td>
                      <td>
                        <Button size="sm" variant="ghost" icon="trash" label={`Remove ${p.display_name}`} busy={busy === p.peer_id} onClick={() => void remove(p)} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
        </Card>

        <Card title="Plan a sweep" subtitle="How a full pass over a model would be split across your peers. Nothing runs.">
          <div className="stack">
            <div className="grid cols-3">
              <NumberField id="plan-size" label="Model size (B)" value={planInput.size} onChange={(v) => setPlanInput({ ...planInput, size: v })} min={0.1} />
              <NumberField id="plan-ctx" label="Context (tokens)" value={planInput.ctx} onChange={(v) => setPlanInput({ ...planInput, ctx: v })} min={1} step={1} />
            </div>
            <div>
              <Button icon="graph" busy={busy === "plan"} disabled={peers.length === 0} onClick={() => void computePlan()} title={peers.length === 0 ? "Add a peer first" : undefined}>
                Plan
              </Button>
            </div>
            {plan ? (
              <>
                <KeyValues
                  items={[
                    ["Waves needed", fmtNumber(plan.network_waves_required)],
                    ["On this computer alone", `${fmtNumber(plan.solo_steps_without_network)} steps`],
                    ["Speed-up", `${fmtNumber(plan.speedup_factor)}×`],
                    ["Capacity per wave", `${fmtNumber(plan.aggregate_wave_capacity_b)} B`],
                    ["Full coverage", plan.schedule?.full_cycle_coverage_guaranteed ? "Guaranteed" : "Not guaranteed"],
                  ]}
                />
                {plan.schedule?.node_plans?.length ? (
                  <TableWrap>
                    <table className="table">
                      <thead>
                        <tr>
                          <th scope="col">Peer</th>
                          <th scope="col">Runs</th>
                          <th scope="col">Memory each run</th>
                        </tr>
                      </thead>
                      <tbody>
                        {plan.schedule.node_plans.map((n) => (
                          <tr key={n.node_id}>
                            <td>{peers.find((p) => p.peer_id === n.node_id)?.display_name ?? n.node_id}</td>
                            <td className="num">{fmtNumber(n.total_runs_assigned)}</td>
                            <td className="num">{fmtNumber(n.local_active_ram_mb)} MiB</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </TableWrap>
                ) : null}
              </>
            ) : peers.length === 0 ? (
              <div className="small muted">The runtime needs at least one online peer to plan a sweep.</div>
            ) : null}
          </div>
        </Card>
      </div>

      <Dialog
        open={form !== null}
        title="Add a peer"
        onClose={() => setForm(null)}
        footer={
          <>
            <Button variant="ghost" onClick={() => setForm(null)}>
              Cancel
            </Button>
            <Button variant="primary" busy={busy === "add"} disabled={problem !== null} onClick={() => void add()}>
              Add peer
            </Button>
          </>
        }
      >
        {form ? (
          <div className="stack">
            <div className="grid cols-2">
              <Field label="Peer id" htmlFor="peer-id" hint="Letters, digits, dots, underscores, hyphens.">
                <Input id="peer-id" value={form.peer_id} maxLength={64} onChange={(e) => field("peer_id", e.target.value)} />
              </Field>
              <Field label="Name" htmlFor="peer-name">
                <Input id="peer-name" value={form.display_name} maxLength={80} onChange={(e) => field("display_name", e.target.value)} />
              </Field>
            </div>
            <Field label="Address" htmlFor="peer-url" hint="The peer's nexus-runtime, for example http://192.168.1.20:11436">
              <Input id="peer-url" value={form.endpoint_url} maxLength={256} spellCheck={false} onChange={(e) => field("endpoint_url", e.target.value)} />
            </Field>
            <Field label="Trust" htmlFor="peer-trust">
              <Select
                id="peer-trust"
                value={form.trust_tier}
                onChange={(e) => field("trust_tier", e.target.value)}
                options={[
                  { value: "private", label: "Private: my own computer on my network" },
                  { value: "trusted", label: "Trusted: someone I know" },
                  { value: "public", label: "Public: anyone" },
                ]}
              />
            </Field>
            <div className="grid cols-3">
              <NumberField id="peer-slice" label="Slice size (B)" value={form.slice_size_b} onChange={(v) => field("slice_size_b", v)} min={0.1} />
              <NumberField id="peer-m" label="Slices at once" value={form.concurrency_m} onChange={(v) => field("concurrency_m", v)} min={1} max={64} step={1} />
              <NumberField id="peer-ram" label="Memory (MiB)" value={form.target_ram_mb} onChange={(v) => field("target_ram_mb", v)} min={128} />
              <NumberField id="peer-cpu" label="CPU target (%)" value={form.target_cpu_pct} onChange={(v) => field("target_cpu_pct", v)} min={5} max={100} />
              <NumberField id="peer-gpu" label="GPU target (%)" value={form.target_gpu_pct} onChange={(v) => field("target_gpu_pct", v)} min={0} max={100} />
            </div>
            {problem && form.peer_id !== "" ? <Callout tone="warn">{problem}</Callout> : null}
            {plainHttpOutside ? <Callout tone="warn">This peer is outside your own network but uses http://, so slices and prompts travel unencrypted. Prefer https://.</Callout> : null}
            <div className="small muted">Adding asks you to confirm first.</div>
          </div>
        ) : null}
      </Dialog>
    </div>
  );
}

/* ------------------------------------------------------------------ State commits */

function Commits() {
  const bridge = useBridge();
  const data = useAsync(() => asLoad(bridge.runtime.call<{ commits: StateCommit[]; head_commit_id: string; branches: Record<string, string[]> }>("stateCommits")), []);
  const [branchName, setBranchName] = useState("experiment");
  const [diffResult, setDiffResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  if (data.loading && !data.data) return <Skeleton lines={3} />;
  if (data.error && !data.data) return <LoadError what="state commits" error={data.error} onRetry={data.refresh} />;
  const commits = data.data?.commits ?? [];

  const forkBranch = async () => {
    const clean = branchName.trim();
    if (!clean) return;
    setBusy(true);
    const r = await act(bridge.runtime.call("stateFork", { branch_name: clean }), `Forked branch ${clean}`);
    setBusy(false);
    if (r !== null) data.refresh();
  };

  const diffLatest = async () => {
    if (commits.length < 1) return;
    setBusy(true);
    const a = commits[0].commit_id;
    const b = commits[1]?.commit_id ?? a;
    const r = await bridge.runtime.call<Record<string, unknown>>("stateDiff", { commit_a: a, commit_b: b });
    setBusy(false);
    if (r.ok) setDiffResult(r.data);
    else toast("danger", "Could not compute state diff", r.error);
  };

  return (
    <div className="stack">
      <Card
        title="State commits"
        subtitle={`Snapshots of what the runtime learned. ${Object.keys(data.data?.branches ?? {}).length} branch(es).`}
        actions={
          <div className="row" style={{ gap: 6 }}>
            <Input aria-label="New branch name" value={branchName} maxLength={64} onChange={(e) => setBranchName(e.target.value)} style={{ width: 150 }} />
            <Button size="sm" variant="primary" busy={busy} onClick={() => void forkBranch()}>
              Fork branch
            </Button>
            <Button size="sm" busy={busy} disabled={commits.length === 0} onClick={() => void diffLatest()}>
              Diff commits
            </Button>
          </div>
        }
      >
        {commits.length === 0 ? (
          <EmptyState icon="layers" title="No commits yet" />
        ) : (
          <TableWrap>
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Commit</th>
                  <th scope="col">Branch</th>
                  <th scope="col">Parent</th>
                  <th scope="col">Lessons</th>
                  <th scope="col">Bindings</th>
                </tr>
              </thead>
              <tbody>
                {commits.map((c) => (
                  <tr key={c.commit_id}>
                    <td>
                      <span className="mono small">{c.commit_id}</span> {c.commit_id === data.data?.head_commit_id ? <Badge tone="accent">Current</Badge> : null}
                    </td>
                    <td>{c.branch_name}</td>
                    <td className="mono small">{c.parent_commit_id ?? "—"}</td>
                    <td className="num">{fmtNumber(c.lessons_count)}</td>
                    <td className="num">{fmtNumber(c.bindings_count)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      {diffResult ? <CodeBlock code={JSON.stringify(diffResult, null, 2)} label="Cognitive Git state diff" /> : null}
    </div>
  );
}

/* ------------------------------------------------------------------ view */

type RuntimeTab = "overview" | "formats" | "tuner" | "governor" | "retrieval" | "speed" | "sessions" | "telemetry" | "firing" | "publish" | "gpu" | "safeguards" | "diagnostics" | "quorums" | "peers" | "commits";

export function RuntimeView() {
  const bridge = useBridge();
  const up = useRuntimeUp();
  const status = useApp((s) => s.services.find((x) => x.id === "runtime")?.state ?? "stopped");
  const [tab, setTab] = useTab<RuntimeTab>("runtime", "overview");
  const [starting, setStarting] = useState(false);
  const tabs = useMemo(
    () => [
      { value: "overview" as const, label: "Overview" },
      { value: "formats" as const, label: "Model formats" },
      { value: "tuner" as const, label: "Device tuner" },
      { value: "governor" as const, label: "Governor" },
      { value: "retrieval" as const, label: "Retrieval" },
      { value: "speed" as const, label: "Speed" },
      { value: "sessions" as const, label: "Sessions" },
      { value: "telemetry" as const, label: "Live telemetry" },
      { value: "firing" as const, label: "Neural firing" },
      { value: "publish" as const, label: "Shared skills" },
      { value: "gpu" as const, label: "GPU" },
      { value: "safeguards" as const, label: "Safeguards" },
      { value: "diagnostics" as const, label: "Diagnostics" },
      { value: "quorums" as const, label: "Quorums" },
      { value: "peers" as const, label: "P2P peers" },
      { value: "commits" as const, label: "State commits" },
    ],
    [],
  );
  const views: Record<RuntimeTab, () => ReactNode> = {
    overview: () => <Overview />,
    formats: () => <DirectLoadPanel />,
    tuner: () => <Tuner />,
    governor: () => <Governor />,
    retrieval: () => <Retrieval />,
    speed: () => <Neuro />,
    sessions: () => <Sessions />,
    telemetry: () => <Telemetry />,
    firing: () => <Firing />,
    publish: () => <PublishPreview />,
    gpu: () => <Gpu />,
    safeguards: () => <Safeguards />,
    diagnostics: () => <Diagnostics />,
    quorums: () => <Quorums />,
    peers: () => <Peers />,
    commits: () => <Commits />,
  };

  return (
    <Page
      title="Runtime"
      description={
        <>
          The native NEXUS runtime for .nexus and .nxm models, and GGUF, safetensors, Ollama and LM Studio models loaded directly. <Badge tone="warn">Experimental</Badge>
        </>
      }
    >
      <Callout tone="warn" title="Experimental.">
        In the latest full check (21 November 2026) the runtime passed 79 of 156 tests. Try it out, but keep using the proxy with Ollama for work you rely on. <ReportLink />
      </Callout>
      {!up ? (
        <Card>
          <EmptyState
            icon="cpu"
            title={status === "starting" ? "The runtime is starting" : "The NEXUS runtime is not running"}
            action={
              <Button
                variant="primary"
                icon="play"
                busy={starting || status === "starting"}
                onClick={async () => {
                  setStarting(true);
                  await bridge.services.start("runtime").catch((e: unknown) => toast("danger", "Could not start the runtime", e instanceof Error ? e.message : String(e)));
                  setStarting(false);
                }}
              >
                Start runtime
              </Button>
            }
          >
            Start it to see this computer's hardware profile, tune settings, and manage safeguards.
          </EmptyState>
        </Card>
      ) : (
        <>
          <Tabs label="Runtime sections" value={tab} onChange={setTab} tabs={tabs} />
          {views[tab]()}
        </>
      )}
    </Page>
  );
}
