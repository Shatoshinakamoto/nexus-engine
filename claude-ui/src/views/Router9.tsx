/**
 * File: claude-ui/src/views/Router9.tsx
 * Purpose: The "9router" tab: control centre for the NEXUS port of 9router (crates/nexus-router9), mounted by the
 *          proxy under /r9 when the proxy runs with --router9. Live request phases (loading, waiting for first token, fallback
 *          and why), models in memory, combos (fallback, round robin, smart switch, fusion, warm first), providers
 *          from the ported 9router catalogue, client aliases (Claude Code, Hermes), router settings, a test prompt,
 *          and copy-ready client setup. The older "Router" tab is kept unchanged (owner, 2026-12-06).
 *          NEXUS additions (2026-12-06): "Warm pool & benchmark" (plan which local models stay loaded together from
 *          this machine's memory, keep them warm, test models and setups with could/couldn't results), swarm and
 *          router-model options on combos, and auto-fill of local servers (NEXUS runtime/proxy, Ollama, LM Studio,
 *          llama.cpp, vLLM) and provider model lists.
 * Inputs: bridge proxy actions r9Status / r9ConfigGet / r9ConfigSet / r9Providers / r9Models / r9Test,
 *         r9Discover / r9ProviderModels, r9PoolGet / r9PoolPlan / r9PoolApply / r9PoolRelease,
 *         r9BenchGet / r9BenchStart / r9BenchStop, r9Spend (components/Router9Spending.tsx).
 * Outputs: a new router config, confirmed by the person in the shell's native dialog (r9ConfigSet is sensitive);
 *          applying/releasing a pool and starting a benchmark are sensitive too (they load models, maybe on the GPU).
 * Security:
 *  - Everything from the router renders as text (React escaping), never as HTML (CWE-79).
 *  - API keys are never typed here: a provider names the environment variable that holds its key; the router only
 *    reports whether that variable is set (CWE-798, CWE-312).
 *  - Saving goes through the shell's approval dialog, which lists every server that will receive prompts.
 *  - Inputs are length-capped before they are sent; the router validates the whole config again (defence in depth).
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, CodeBlock, Field, Input, Page, Select, Skeleton, Stat, Switch, TableWrap, Tabs, TextArea, fmtBytes, fmtDuration } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { AppKeys, Spending, type SpendingConfig } from "../components/Router9Spending";
import { formatModelOptionLabel, useLocalModelSpecs } from "../components/ModelPicker";

type Strategy = "fallback" | "round-robin" | "smart" | "fusion" | "warm-first" | "swarm" | "lowest-cost" | "least-busy" | "lowest-latency";
type Member = string | { model: string; tags?: string[] };
interface Combo {
  name: string;
  strategy: Strategy;
  models: Member[];
  sticky_limit?: number;
  smart?: { policy: string; threshold: number; router_model?: string | null; router_timeout_s?: number };
  judge?: string | null;
  swarm?: { max_rounds: number; max_delegations: number; worker_max_tokens: number };
}
interface Provider {
  id: string;
  format: "ollama" | "openai" | "anthropic";
  base_url: string;
  key_env?: string | null;
  enabled?: boolean;
  /** NTI-28: output-token cap the router trims client requests to (the NEXUS runtime refuses more than 4096). */
  max_output_tokens?: number | null;
  /** NSR-40: a nexus-p2p-network gateway; models may carry `#selector` (tier, engine, route, mode, trust, pool). */
  network?: boolean;
  /** NSR-41: selector used when a model names none (the router checks it on save). */
  network_defaults?: string | null;
}
interface Settings {
  keep_alive: string;
  load_timeout_s: number;
  first_token_timeout_s: number;
  stall_timeout_s: number;
  min_num_ctx: number;
  max_num_ctx: number;
  heartbeat_s: number;
  ollama_think: string;
  local_round_robin_warm_only: boolean;
  warm_first_everywhere: boolean;
  /** ECO-REF-09: a model rests after this many failures in a row (0 = never). */
  failure_limit: number;
}
interface Config extends SpendingConfig {
  providers: Provider[];
  combos: Combo[];
  aliases: Record<string, string>;
  default_model?: string | null;
  settings: Settings;
}
interface Attempt {
  model: string;
  outcome: string;
  ms: number;
}
interface Req {
  id: string;
  api: string;
  requested: string;
  route: string;
  phase: string;
  model?: string | null;
  attempts: Attempt[];
  elapsed_ms: number;
  ok?: boolean | null;
  tokens_in: number;
  tokens_out: number;
}
interface StatusSnap {
  active: Req[];
  recent: Req[];
  counters: { served: number; failed: number; fallbacks: number; loads: number };
  loaded: { provider: string; model?: string; context_length?: number; vram_bytes?: number; error?: string }[];
}
interface CatalogEntry {
  id: string;
  name: string;
  format: Provider["format"];
  base_url: string;
  key_env: string | null;
  local: boolean;
  website?: string | null;
  max_output_tokens?: number | null;
  network?: boolean;
}

const STRATEGIES: { value: Strategy; label: string }[] = [
  { value: "fallback", label: "Fallback (in order)" },
  { value: "round-robin", label: "Round robin" },
  { value: "smart", label: "Smart switch" },
  { value: "fusion", label: "Fusion (panel + judge)" },
  { value: "warm-first", label: "Warm first (NEXUS)" },
  { value: "lowest-cost", label: "Lowest cost first" },
  { value: "least-busy", label: "Least busy first" },
  { value: "lowest-latency", label: "Quickest to answer first" },
  { value: "swarm", label: "Swarm: lead + warm helpers (NEXUS)" },
];
const memberName = (m: Member) => (typeof m === "string" ? m : m.model);
const clip = (s: string, n = 256) => s.slice(0, n);

type TabId = "live" | "combos" | "providers" | "pool" | "clients" | "spending" | "settings";

export function Router9View() {
  const bridge = useBridge();
  const [tab, setTab] = useState<TabId>("live");
  const [snap, setSnap] = useState<StatusSnap | null>(null);
  const [off, setOff] = useState<string>("");
  const [cfg, setCfg] = useState<Config | null>(null);
  const [keysSet, setKeysSet] = useState<Record<string, boolean>>({});
  const [models, setModels] = useState<string[]>([]);
  const [catalog, setCatalog] = useState<CatalogEntry[]>([]);
  const [dirty, setDirty] = useState(false);
  const [saveMsg, setSaveMsg] = useState("");
  const [loading, setLoading] = useState(true);
  // Model names fetched per provider (auto-fill for member pickers), merged with /v1/models.
  const [extra, setExtra] = useState<string[]>([]);
  const allModels = useMemo(() => Array.from(new Set([...models, ...extra])).sort(), [models, extra]);
  const fetchProviderModels = useCallback(
    async (id: string) => {
      const r = await bridge.proxy.call<{ models?: string[] }>("r9ProviderModels", { provider: clip(id, 128) });
      if (r.ok) setExtra((e) => Array.from(new Set([...e, ...(((r.data as { models?: string[] }).models ?? []).slice(0, 2000))])));
      return r.ok ? "" : r.error ?? "failed";
    },
    [bridge],
  );

  const loadAll = useCallback(async () => {
    const [st, cg, md, pr] = await Promise.all([
      bridge.proxy.call<StatusSnap>("r9Status"),
      bridge.proxy.call<{ config: Config; key_env_set: Record<string, boolean> }>("r9ConfigGet"),
      bridge.proxy.call<{ data?: { id: string }[] }>("r9Models"),
      bridge.proxy.call<{ providers?: CatalogEntry[] }>("r9Providers"),
    ]);
    if (!st.ok) setOff(st.status === 404 ? "The 9router endpoint is off, or its settings file cannot be used. Turn it on in Settings › Services › NEXUS Proxy › 9router endpoint, then restart the proxy." : "The proxy is not reachable.");
    else {
      setOff("");
      setSnap(st.data as StatusSnap);
    }
    if (cg.ok) {
      const d = cg.data as { config: Config; key_env_set: Record<string, boolean> };
      setCfg(d.config);
      setKeysSet(d.key_env_set ?? {});
      setDirty(false);
    }
    if (md.ok) setModels(((md.data as { data?: { id: string }[] }).data ?? []).map((m) => m.id));
    if (pr.ok) setCatalog((pr.data as { providers?: CatalogEntry[] }).providers ?? []);
    setLoading(false);
  }, [bridge]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // Live status poll while the Live tab is open (2 s): shows loading / waiting / fallback as it happens.
  useEffect(() => {
    if (tab !== "live" || off) return;
    let alive = true;
    const t = window.setInterval(async () => {
      const r = await bridge.proxy.call<StatusSnap>("r9Status");
      if (alive && r.ok) setSnap(r.data as StatusSnap);
    }, 2000);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
  }, [bridge, tab, off]);

  const edit = (f: (c: Config) => Config) => {
    if (!cfg) return;
    setCfg(f(structuredClone(cfg)));
    setDirty(true);
    setSaveMsg("");
  };
  const save = async () => {
    if (!cfg) return;
    // SECURITY: r9ConfigSet is a sensitive action: the shell shows every provider URL in a native dialog first.
    const r = await bridge.proxy.call("r9ConfigSet", cfg);
    if (r.ok) {
      setSaveMsg("Saved. New requests use it now.");
      setDirty(false);
      void loadAll();
    } else setSaveMsg(r.declined ? "Not saved (declined)." : `Not saved: ${r.error}`);
  };

  if (loading) return <Skeleton lines={10} />;

  return (
    <Page
      title="9router"
      description="NEXUS port of 9router: one endpoint for Claude Code, Hermes, Codex and others, routing to combos of local and cloud models with fallback, round robin, smart switch and fusion – with model-load status and context sizing that 9router lacked."
      actions={
        <>
          {dirty ? <Badge tone="warn">Unsaved changes</Badge> : null}
          <Button variant="primary" disabled={!dirty || !cfg} onClick={() => void save()}>Save routing</Button>
        </>
      }
    >
      {off ? <Callout tone="warn" title="Endpoint off">{off}</Callout> : null}
      {saveMsg ? <Callout tone={saveMsg.startsWith("Saved") ? "ok" : "warn"}>{saveMsg}</Callout> : null}
      <Tabs<TabId>
        label="9router sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "live", label: "Live", count: snap?.active.length },
          { value: "combos", label: "Combos", count: cfg?.combos.length },
          { value: "providers", label: "Providers", count: cfg?.providers.length },
          { value: "pool", label: "Warm pool & benchmark" },
          { value: "clients", label: "Clients & aliases" },
          { value: "spending", label: "Spending", count: cfg?.budgets?.length || undefined },
          { value: "settings", label: "Settings" },
        ]}
      />
      {tab === "live" ? <Live snap={snap} models={models} /> : null}
      {tab === "combos" && cfg ? <Combos cfg={cfg} models={allModels} edit={edit} /> : null}
      {tab === "providers" && cfg ? <Providers cfg={cfg} catalog={catalog} keysSet={keysSet} edit={edit} fetchModels={fetchProviderModels} /> : null}
      {tab === "pool" && cfg ? <WarmPool cfg={cfg} models={allModels} onApplied={() => void loadAll()} /> : null}
      {tab === "clients" && cfg ? <Clients cfg={cfg} models={allModels} edit={edit} /> : null}
      {tab === "spending" && cfg ? <Spending cfg={cfg} edit={(f) => edit((c) => ({ ...c, ...f(c), providers: c.providers }))} /> : null}
      {tab === "settings" && cfg ? <SettingsCard cfg={cfg} edit={edit} /> : null}
    </Page>
  );
}

function Live({ snap, models }: { snap: StatusSnap | null; models: string[] }) {
  const bridge = useBridge();
  const [model, setModel] = useState("");
  const [prompt, setPrompt] = useState("Say hello in five words.");
  const [answer, setAnswer] = useState("");
  const [busy, setBusy] = useState(false);
  const test = async () => {
    setBusy(true);
    setAnswer("");
    const t0 = performance.now();
    const r = await bridge.proxy.call<{ choices?: { message?: { content?: string } }[]; error?: { message?: string } }>("r9Test", {
      model: clip(model || models[0] || ""),
      messages: [{ role: "user", content: clip(prompt, 4000) }],
      max_tokens: 256,
    });
    const ms = Math.round(performance.now() - t0);
    const d = r.ok ? (r.data as { choices?: { message?: { content?: string } }[] }) : null;
    setAnswer(r.ok ? `${d?.choices?.[0]?.message?.content ?? "(empty)"}\n\n(${fmtDuration(ms)})` : `Failed: ${r.error}`);
    setBusy(false);
  };
  const rows = [...(snap?.active ?? []), ...(snap?.recent ?? [])];
  return (
    <>
      <div className="grid cols-4">
        <Stat label="Served" value={snap?.counters.served ?? 0} icon="check" />
        <Stat label="Failed" value={snap?.counters.failed ?? 0} icon="x" />
        <Stat label="Fallbacks" value={snap?.counters.fallbacks ?? 0} icon="flow" />
        <Stat label="Model loads" value={snap?.counters.loads ?? 0} icon="cpu" />
      </div>
      <Card title="In memory now" subtitle="Ollama models loaded, with the context window they were loaded with">
        <TableWrap label="Loaded models">
          <table className="table">
            <thead><tr><th>Provider</th><th>Model</th><th>Context</th><th>VRAM</th></tr></thead>
            <tbody>
              {(snap?.loaded ?? []).map((l, i) => (
                <tr key={`${l.provider}-${l.model ?? i}`}>
                  <td>{l.provider}</td>
                  <td>{l.error ? <Badge tone="warn">{l.error}</Badge> : l.model}</td>
                  <td>{l.context_length ?? "—"}</td>
                  <td>{l.vram_bytes ? fmtBytes(l.vram_bytes) : "—"}</td>
                </tr>
              ))}
              {(snap?.loaded ?? []).length === 0 ? <tr><td colSpan={4}>No model in memory.</td></tr> : null}
            </tbody>
          </table>
        </TableWrap>
      </Card>
      <Card title="Requests" subtitle="Live phase of each request, the route chosen, and every fallback with its reason">
        <TableWrap label="Requests">
          <table className="table">
            <thead><tr><th>Asked for</th><th>Phase</th><th>Route</th><th>Attempts</th><th>Time</th><th>Tokens</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>{r.requested} <span className="small muted">({r.api})</span></td>
                  <td>
                    {r.ok === true ? <Badge tone="ok">{r.phase}</Badge> : r.ok === false ? <Badge tone="danger">{r.phase}</Badge> : <Badge tone="info">{r.phase}</Badge>}
                    {r.model ? <div className="small muted">{r.model}</div> : null}
                  </td>
                  <td className="small">{r.route}</td>
                  <td className="small">{r.attempts.map((a) => `${a.model}: ${a.outcome} (${fmtDuration(a.ms)})`).join(" → ") || "—"}</td>
                  <td>{fmtDuration(r.elapsed_ms)}</td>
                  <td>{r.tokens_in || r.tokens_out ? `${r.tokens_in} / ${r.tokens_out}` : "—"}</td>
                </tr>
              ))}
              {rows.length === 0 ? <tr><td colSpan={6}>No requests yet.</td></tr> : null}
            </tbody>
          </table>
        </TableWrap>
      </Card>
      <Card title="Test prompt" subtitle="Sends one short request through the router (not streamed)">
        <div className="row">
          <Select aria-label="Model or combo" value={model} onChange={(e) => setModel(e.target.value)} options={[{ value: "", label: "Choose…" }, ...models.map((m) => ({ value: m, label: m }))]} />
          <Button variant="ghost" busy={busy} disabled={!(model || models[0]) || !prompt.trim()} onClick={() => void test()}>Send</Button>
        </div>
        <TextArea aria-label="Prompt" rows={2} value={prompt} onChange={(e) => setPrompt(e.target.value.slice(0, 4000))} />
        {answer ? <pre className="small" style={{ whiteSpace: "pre-wrap" }}>{answer}</pre> : null}
      </Card>
    </>
  );
}

function Combos({ cfg, models, edit }: { cfg: Config; models: string[]; edit: (f: (c: Config) => Config) => void }) {
  const [name, setName] = useState("");
  const memberChoices = useMemo(() => models.filter((m) => m.includes("/")), [models]);
  const add = () => {
    const n = name.trim();
    if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(n) || cfg.combos.some((c) => c.name === n)) return;
    edit((c) => ({ ...c, combos: [...c.combos, { name: n, strategy: "fallback", models: memberChoices.slice(0, 1), sticky_limit: 1, smart: { policy: "smart", threshold: 0.8 } }] }));
    setName("");
  };
  return (
    <>
      <Card title="New combo" subtitle="Clients send the combo name as the model">
        <div className="row">
          <Input aria-label="Combo name" placeholder="e.g. local-coding" value={name} onChange={(e) => setName(e.target.value.slice(0, 64))} />
          <Button variant="primary" disabled={!/^[A-Za-z0-9_.:-]{1,64}$/.test(name.trim())} onClick={add}>Add combo</Button>
        </div>
      </Card>
      {cfg.combos.map((combo, ci) => {
        const set = (f: (x: Combo) => Combo) => edit((c) => ({ ...c, combos: c.combos.map((x, i) => (i === ci ? f(x) : x)) }));
        return (
          <Card
            key={combo.name}
            title={combo.name}
            subtitle={STRATEGIES.find((s) => s.value === combo.strategy)?.label}
            actions={<Button size="sm" variant="ghost" icon="x" label={`Delete ${combo.name}`} onClick={() => edit((c) => ({ ...c, combos: c.combos.filter((_, i) => i !== ci) }))} />}
          >
            <Field label="Strategy">
              <Select value={combo.strategy} onChange={(e) => set((x) => ({ ...x, strategy: e.target.value as Strategy }))} options={STRATEGIES} />
            </Field>
            <TableWrap label={`Members of ${combo.name}`}>
              <table className="table">
                <thead><tr><th>#</th><th>Model</th><th>Tags (smart)</th><th /></tr></thead>
                <tbody>
                  {combo.models.map((m, mi) => (
                    <tr key={`${memberName(m)}-${mi}`}>
                      <td>{mi + 1}</td>
                      <td>{memberName(m)}</td>
                      <td>
                        <Input
                          aria-label={`Tags for ${memberName(m)}`}
                          placeholder="code, chat, fast, vision, long, reasoning"
                          value={typeof m === "string" ? "" : (m.tags ?? []).join(", ")}
                          onChange={(e) => {
                            const tags = e.target.value.slice(0, 200).split(",").map((t) => t.trim()).filter(Boolean).slice(0, 16);
                            set((x) => ({ ...x, models: x.models.map((y, j) => (j === mi ? (tags.length ? { model: memberName(y), tags } : memberName(y)) : y)) }));
                          }}
                        />
                      </td>
                      <td className="row">
                        <Button size="sm" variant="ghost" aria-label="Move up" disabled={mi === 0} onClick={() => set((x) => { const a = [...x.models]; [a[mi - 1], a[mi]] = [a[mi], a[mi - 1]]; return { ...x, models: a }; })}>↑</Button>
                        <Button size="sm" variant="ghost" icon="x" label="Remove" onClick={() => set((x) => ({ ...x, models: x.models.filter((_, j) => j !== mi) }))} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
            <div className="row">
              <Select aria-label="Add a model" value="" onChange={(e) => e.target.value && set((x) => ({ ...x, models: [...x.models, e.target.value].slice(0, 32) }))} options={[{ value: "", label: "Add a model…" }, ...memberChoices.map((m) => ({ value: m, label: m }))]} />
            </div>
            {combo.strategy === "round-robin" ? (
              <Field label="Requests per model before rotating" hint="9router's sticky limit">
                <Input type="number" min={1} max={100} value={combo.sticky_limit ?? 1} onChange={(e) => set((x) => ({ ...x, sticky_limit: Math.max(1, Math.min(100, Number(e.target.value) || 1)) }))} />
              </Field>
            ) : null}
            {combo.strategy === "smart" ? (
              <div className="row">
                <Field label="Policy">
                  <Select value={combo.smart?.policy ?? "smart"} onChange={(e) => set((x) => ({ ...x, smart: { policy: e.target.value, threshold: x.smart?.threshold ?? 0.8 } }))} options={[{ value: "smart", label: "Smart switch (stick, switch when confident)" }, { value: "strict", label: "Strict (lock the session's first pick)" }, { value: "per-turn", label: "Per turn (no stickiness)" }]} />
                </Field>
                <Field label="Switch confidence" hint="0.5 – 1.0">
                  <Input type="number" step={0.05} min={0} max={1} value={combo.smart?.threshold ?? 0.8} onChange={(e) => set((x) => ({ ...x, smart: { ...(x.smart ?? { policy: "smart" }), threshold: Math.max(0, Math.min(1, Number(e.target.value))) } }))} />
                </Field>
                <Field label="Router model" hint="Like 9router's jev router, but any model: a small model kept warm picks the member. Empty = built-in rules.">
                  <Select value={combo.smart?.router_model ?? ""} onChange={(e) => set((x) => ({ ...x, smart: { ...(x.smart ?? { policy: "smart", threshold: 0.8 }), router_model: e.target.value || null } }))} options={[{ value: "", label: "Built-in rules (no model)" }, ...memberChoices.map((m) => ({ value: m, label: m }))]} />
                </Field>
              </div>
            ) : null}
            {combo.strategy === "swarm" ? (
              <>
                <Callout tone="info">The member tagged "lead" (or the first one) answers and can hand sub-tasks to the other members, which should be kept warm in the warm pool. Helpers see only the task text and get no tools.</Callout>
                <div className="row">
                  <Field label="Lead turns with delegation">
                    <Input type="number" min={1} max={8} value={combo.swarm?.max_rounds ?? 4} onChange={(e) => set((x) => ({ ...x, swarm: { max_rounds: Math.max(1, Math.min(8, Number(e.target.value) || 4)), max_delegations: x.swarm?.max_delegations ?? 4, worker_max_tokens: x.swarm?.worker_max_tokens ?? 1024 } }))} />
                  </Field>
                  <Field label="Helpers per turn">
                    <Input type="number" min={1} max={8} value={combo.swarm?.max_delegations ?? 4} onChange={(e) => set((x) => ({ ...x, swarm: { max_rounds: x.swarm?.max_rounds ?? 4, max_delegations: Math.max(1, Math.min(8, Number(e.target.value) || 4)), worker_max_tokens: x.swarm?.worker_max_tokens ?? 1024 } }))} />
                  </Field>
                  <Field label="Helper answer limit (tokens)">
                    <Input type="number" min={64} max={8192} value={combo.swarm?.worker_max_tokens ?? 1024} onChange={(e) => set((x) => ({ ...x, swarm: { max_rounds: x.swarm?.max_rounds ?? 4, max_delegations: x.swarm?.max_delegations ?? 4, worker_max_tokens: Math.max(64, Math.min(8192, Number(e.target.value) || 1024)) } }))} />
                  </Field>
                </div>
              </>
            ) : null}
            {combo.strategy === "fusion" ? (
              <Field label="Judge model" hint="Writes the final answer from the panel's answers; default: first member">
                <Select value={combo.judge ?? ""} onChange={(e) => set((x) => ({ ...x, judge: e.target.value || null }))} options={[{ value: "", label: "First member" }, ...memberChoices.map((m) => ({ value: m, label: m }))]} />
              </Field>
            ) : null}
            {combo.strategy === "fusion" && combo.models.some((m) => memberName(m).startsWith("ollama")) ? (
              <Callout tone="info">Local panel members run one after another so they don't evict each other from memory.</Callout>
            ) : null}
          </Card>
        );
      })}
    </>
  );
}

interface Found {
  id: string;
  name: string;
  format: Provider["format"];
  base_url: string;
  up: boolean;
  models: string[];
  configured: boolean;
  /** Most output tokens the server accepts, when it has a known limit (the NEXUS runtime: 4096). */
  max_output_tokens?: number | null;
}

function Providers({ cfg, catalog, keysSet, edit, fetchModels }: { cfg: Config; catalog: CatalogEntry[]; keysSet: Record<string, boolean>; edit: (f: (c: Config) => Config) => void; fetchModels: (id: string) => Promise<string> }) {
  const bridge = useBridge();
  const [q, setQ] = useState("");
  const [found, setFound] = useState<Found[] | null>(null);
  const [scanning, setScanning] = useState(false);
  const [listMsg, setListMsg] = useState<Record<string, string>>({});
  const scan = async () => {
    setScanning(true);
    const r = await bridge.proxy.call<{ servers?: Found[] }>("r9Discover");
    setFound(r.ok ? ((r.data as { servers?: Found[] }).servers ?? []) : []);
    setScanning(false);
  };
  useEffect(() => {
    void scan();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const shown = catalog.filter((c) => !cfg.providers.some((p) => p.id === c.id) && (c.id + c.name).toLowerCase().includes(q.toLowerCase())).slice(0, 80);
  return (
    <>
      <Card
        title="Local servers on this computer"
        subtitle="NEXUS runtime and proxy, Ollama, LM Studio, llama.cpp and vLLM on their usual local ports, with the models each one has"
        actions={<Button size="sm" variant="ghost" busy={scanning} onClick={() => void scan()}>Scan again</Button>}
      >
        <TableWrap label="Local servers">
          <table className="table">
            <thead><tr><th>Server</th><th>Address</th><th>State</th><th>Models</th><th /></tr></thead>
            <tbody>
              {(found ?? []).map((f) => (
                <tr key={f.id}>
                  <td>{f.name}</td>
                  <td className="small"><code>{f.base_url}</code></td>
                  <td>{f.up ? <Badge tone="ok">running</Badge> : <Badge>not running</Badge>}</td>
                  <td className="small">{f.up ? `${f.models.length}: ${f.models.slice(0, 4).join(", ")}${f.models.length > 4 ? "…" : ""}` : "—"}</td>
                  <td>
                    {f.configured ? <Badge tone="ok">added</Badge> : (
                      <Button size="sm" variant="ghost" disabled={!f.up || cfg.providers.some((p) => p.id === f.id)} onClick={() => edit((x) => ({ ...x, providers: [...x.providers, { id: f.id, format: f.format, base_url: f.base_url, key_env: null, enabled: true, ...(f.max_output_tokens ? { max_output_tokens: f.max_output_tokens } : {}) }] }))}>Add</Button>
                    )}
                  </td>
                </tr>
              ))}
              {found && found.length === 0 ? <tr><td colSpan={5}>Scan failed.</td></tr> : null}
            </tbody>
          </table>
        </TableWrap>
        <p className="small muted">The NEXUS runtime is added in Ollama format, so the router can size its context, preload it and keep it in the warm pool.</p>
      </Card>
      <Card title="Configured providers" subtitle="Where models are served from. Keys come from environment variables, never from this page.">
        <TableWrap label="Providers">
          <table className="table">
            <thead><tr><th>On</th><th>Id</th><th>Format</th><th>Base URL</th><th>Network routing</th><th>Key</th><th /></tr></thead>
            <tbody>
              {cfg.providers.map((p, i) => (
                <tr key={p.id}>
                  <td><Switch label={`Enable ${p.id}`} checked={p.enabled !== false} onChange={(v) => edit((c) => ({ ...c, providers: c.providers.map((x, j) => (j === i ? { ...x, enabled: v } : x)) }))} /></td>
                  <td>{p.id}</td>
                  <td><Badge>{p.format}</Badge>{p.network ? <> <Badge tone="info">P2P network</Badge></> : null}</td>
                  <td>
                    <Input aria-label={`Base URL of ${p.id}`} value={p.base_url} onChange={(e) => edit((c) => ({ ...c, providers: c.providers.map((x, j) => (j === i ? { ...x, base_url: clip(e.target.value, 512) } : x)) }))} />
                  </td>
                  <td>
                    {p.network ? (
                      // NSR-41: the default routing for this gateway; the router refuses a selector the gateway would refuse.
                      <Input
                        aria-label={`Network routing defaults of ${p.id}`}
                        placeholder="e.g. tier=apex|mid,trust=trusted"
                        value={p.network_defaults ?? ""}
                        onChange={(e) => {
                          const v = clip(e.target.value, 200);
                          edit((c) => ({ ...c, providers: c.providers.map((x, j) => (j === i ? { ...x, network_defaults: v.trim() ? v : null } : x)) }));
                        }}
                      />
                    ) : null}
                  </td>
                  <td>{p.key_env ? <><code>{p.key_env}</code> {keysSet[p.key_env] ? <Badge tone="ok">set</Badge> : <Badge tone="warn">not set</Badge>}</> : <span className="muted">none</span>}</td>
                  <td className="row">
                    <Button size="sm" variant="ghost" onClick={async () => { const e = await fetchModels(p.id); setListMsg((m) => ({ ...m, [p.id]: e ? `failed: ${e}` : "models added to pickers" })); }}>List models</Button>
                    {listMsg[p.id] ? <span className="small muted">{listMsg[p.id]}</span> : null}
                    <Button size="sm" variant="ghost" icon="x" label={`Remove ${p.id}`} onClick={() => edit((c) => ({ ...c, providers: c.providers.filter((_, j) => j !== i) }))} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
        {cfg.providers.some((p) => p.network) ? (
          <p className="small muted">
            P2P network models run on other people's computers through your nexus-p2p-network gateway. Pick where a request goes by adding a selector to
            the model name, for example <code>nexus-p2p/qwen2.5:7b#tier=apex|mid,engine=nexus-native</code>, <code>…#route=climb-up</code> or{" "}
            <code>…#distributed</code>. Keys: tier, engine, route, mode, trust, pool. The selector on a model wins over the routing defaults above.
            Requests from this tab are free requests; paid network use goes through the 9Router app's Network Wallet.
          </p>
        ) : null}
      </Card>
      <Card title="Add from the 9router catalogue" subtitle={`${catalog.length} API-key and local providers ported from 9router (OAuth, web-cookie and client-impersonation providers are left out on purpose)`}>
        <Input aria-label="Search providers" placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value.slice(0, 64))} />
        <ul className="stack unstyled">
          {shown.map((c) => (
            <li key={c.id} className="row">
              <strong>{c.name}</strong> <Badge tone={c.network ? "info" : c.local ? "ok" : "neutral"}>{c.network ? "P2P network" : c.local ? "local" : "cloud"}</Badge> <Badge>{c.format}</Badge>
              <span className="small muted" style={{ flex: 1 }}>{c.base_url}{c.key_env ? ` · key from ${c.key_env}` : ""}</span>
              <Button size="sm" variant="ghost" disabled={c.base_url.includes("{")} onClick={() => edit((x) => ({ ...x, providers: [...x.providers, { id: c.id, format: c.format, base_url: c.base_url, key_env: c.key_env, enabled: true, ...(c.max_output_tokens ? { max_output_tokens: c.max_output_tokens } : {}), ...(c.network ? { network: true } : {}) }] }))}>Add</Button>
            </li>
          ))}
        </ul>
      </Card>
    </>
  );
}

interface Planned {
  model: string;
  role: string;
  num_ctx: number;
  est_bytes: number;
  params_b: number;
  tags: string[];
}
interface Plan {
  members: Planned[];
  total_bytes: number;
  budget_bytes: number;
  target: number;
  achieved: number;
  why: string;
  warnings: string[];
  ollama_env: string[];
}
interface Host {
  ram_total: number;
  ram_avail: number;
  /** RAM other programs hold only as file cache (Windows); the OS could free it. */
  ram_cache?: number;
  cpus: number;
  os: string;
}
interface KeeperMember {
  model: string;
  state: string;
  loads: number;
  evictions: number;
  last_load_ms?: number | null;
  measured_bytes?: number | null;
  note: string;
}
interface PoolInfo {
  pool: { enabled: boolean; members: { model: string; role: string; num_ctx: number }[]; vram_gb: number; headroom_pct: number; protect: boolean };
  keeper: { members: KeeperMember[]; warnings: string[] };
  host: Host;
}
interface TaskRow {
  task: string;
  what: string;
  could: boolean;
  reason: string;
  ms?: number;
  tokens_per_s?: number;
}
interface BenchModel {
  model: string;
  params_b: number;
  load_ms?: number | null;
  measured_bytes?: number | null;
  passed: number;
  of: number;
  agent_ready: boolean;
  tasks: TaskRow[];
}
interface BenchReport {
  models: BenchModel[];
  /** NSR-42: network models scored on the same single tasks (no load, no pool). */
  network_models?: { model: string; passed: number; of: number; avg_ms: number; tasks: TaskRow[] }[];
  plan?: Plan;
  pool_test?: { ran: boolean; could?: boolean; verdict?: string; concurrent_wall_ms?: number; reloads?: number };
  orchestration?: { setup: string; passed: number; of: number; total_ms: number; tasks: TaskRow[] }[];
  recommendation?: { agent_model?: string | null; best_setup?: string | null; pool: { model: string; role: string; num_ctx: number }[]; ollama_env: string[] };
  summary?: string[];
}
interface BenchInfo {
  running: boolean;
  phase: string;
  done: number;
  total: number;
  log: string[];
  report?: BenchReport | null;
  error?: string | null;
}

/** Warm pool planning/keeping and the setup benchmark. */
function WarmPool({ cfg, models, onApplied }: { cfg: Config; models: string[]; onApplied: () => void }) {
  const bridge = useBridge();
  const [info, setInfo] = useState<PoolInfo | null>(null);
  const [target, setTarget] = useState(3);
  const [ctx, setCtx] = useState(8192);
  const [vram, setVram] = useState(0);
  const [useCache, setUseCache] = useState(false);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [comboName, setComboName] = useState("swarm-local");
  const [msg, setMsg] = useState("");
  const [bench, setBench] = useState<BenchInfo | null>(null);
  const [picked, setPicked] = useState<string[]>([]);
  const local = useMemo(() => models.filter((m) => cfg.providers.some((p) => p.format === "ollama" && !p.network && m.startsWith(`${p.id}/`))), [models, cfg]);
  // NSR-42: network models are never planned into the warm pool; the benchmark can score them on the same tasks.
  const networkIds = useMemo(() => cfg.providers.filter((p) => p.network && p.enabled !== false).map((p) => p.id), [cfg]);
  const [networkPicked, setNetworkPicked] = useState("");
  const { specs: localModels } = useLocalModelSpecs();
  const networkList = networkPicked
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)
    .slice(0, 6);
  const networkBad = networkList.filter((m) => !networkIds.some((id) => m.startsWith(`${id}/`) && m.length > id.length + 1));

  const refresh = useCallback(async () => {
    const [p, b] = await Promise.all([bridge.proxy.call<PoolInfo>("r9PoolGet"), bridge.proxy.call<BenchInfo>("r9BenchGet")]);
    if (p.ok) {
      const d = p.data as PoolInfo;
      setInfo(d);
      setVram((v) => v || d.pool.vram_gb || 0);
    }
    if (b.ok) setBench(b.data as BenchInfo);
  }, [bridge]);
  useEffect(() => {
    void refresh();
    const t = window.setInterval(() => void refresh(), 3000);
    return () => window.clearInterval(t);
  }, [refresh]);

  const makePlan = async () => {
    setMsg("");
    const r = await bridge.proxy.call<{ plan: Plan }>("r9PoolPlan", { target, num_ctx: ctx, vram_gb: vram, use_cache: useCache, models: picked });
    if (r.ok) setPlan((r.data as { plan: Plan }).plan);
    else setMsg(`Planning failed: ${r.error}`);
  };
  const apply = async (members: { model: string; role: string; num_ctx: number }[]) => {
    // SECURITY: sensitive action; the shell lists every model that will stay loaded before anything loads.
    const r = await bridge.proxy.call("r9PoolApply", { members, combo: clip(comboName.trim(), 64) || undefined, vram_gb: vram });
    setMsg(r.ok ? "Pool on. The keeper is loading the models now." : r.declined ? "Not applied (declined)." : `Not applied: ${r.error}`);
    if (r.ok) onApplied();
    void refresh();
  };
  const release = async () => {
    const r = await bridge.proxy.call("r9PoolRelease");
    setMsg(r.ok ? "Pool released; its models were unloaded." : r.declined ? "Kept (declined)." : `Failed: ${r.error}`);
    if (r.ok) onApplied();
    void refresh();
  };
  const startBench = async () => {
    if (networkBad.length) {
      setMsg(`Not started: ${networkBad[0]} is not on a P2P network provider.`);
      return;
    }
    // SECURITY: sensitive action; the shell warns that models load (maybe on the GPU) before it starts (owner GPU rule).
    const r = await bridge.proxy.call("r9BenchStart", { models: picked, target, num_ctx: ctx, vram_gb: vram, use_cache: useCache, orchestration: true, task_timeout_s: 400, confirm_gpu: true, network_models: networkList });
    setMsg(r.ok ? "Benchmark started." : r.declined ? "Not started (declined)." : `Not started: ${r.error}`);
    void refresh();
  };
  const report = bench?.report ?? null;
  return (
    <>
      {msg ? <Callout tone={msg.startsWith("Pool on") || msg.startsWith("Benchmark") || msg.startsWith("Pool released") ? "ok" : "warn"}>{msg}</Callout> : null}
      <div className="grid cols-4">
        <Stat label="Memory free" value={info ? fmtBytes(info.host.ram_avail) : "—"} icon="cpu" />
        {info?.host.ram_cache ? <Stat label="File cache (freeable)" value={fmtBytes(info.host.ram_cache)} icon="cpu" /> : null}
        <Stat label="Memory total" value={info ? fmtBytes(info.host.ram_total) : "—"} icon="cpu" />
        <Stat label="CPU threads" value={info?.host.cpus ?? "—"} icon="cpu" />
        <Stat label="Pool" value={info?.pool.enabled ? `${info.pool.members.length} warm` : "off"} icon="flow" />
      </div>
      <Card title="Plan a warm pool" subtitle="Choose how many models to keep loaded together. The router fits them into this computer's memory, gives each a role, and keeps them loaded instead of loading and unloading per request.">
        <div className="row">
          <Field label="Models loaded at once" hint="0 = let the router choose">
            <Input type="number" min={0} max={12} value={target} onChange={(e) => setTarget(Math.max(0, Math.min(12, Number(e.target.value) || 0)))} />
          </Field>
          <Field label="Context per model (tokens)" hint="Agents need 16k–32k; more context uses more memory">
            <Input type="number" min={2048} max={131072} step={1024} value={ctx} onChange={(e) => setCtx(Math.max(2048, Math.min(131072, Number(e.target.value) || 8192)))} />
          </Field>
          <Field label="Graphics memory (GiB)" hint="Ollama does not report it; 0 plans with system memory only">
            <Input type="number" min={0} max={4096} step={1} value={vram} onChange={(e) => setVram(Math.max(0, Math.min(4096, Number(e.target.value) || 0)))} />
          </Field>
        </div>
        {/* Off by default: counting other programs' file cache makes the OS drop it, which slows those programs. */}
        <Switch label="Use file cache other programs hold (they slow down while the pool is loaded)" checked={useCache} onChange={setUseCache} />
        <Field label="Only these models (optional)" hint="Leave empty to consider every installed local model">
          <div className="row" style={{ flexWrap: "wrap" }}>
            {local.slice(0, 40).map((m) => (
              <Switch key={m} label={m} checked={picked.includes(m)} onChange={(v) => setPicked((p) => (v ? [...p, m] : p.filter((x) => x !== m)))} />
            ))}
          </div>
        </Field>
        <div className="row">
          <Button variant="primary" onClick={() => void makePlan()}>Plan</Button>
          <Input aria-label="Swarm combo name" value={comboName} onChange={(e) => setComboName(e.target.value.slice(0, 64))} />
          <Button disabled={!plan || plan.achieved === 0} onClick={() => plan && void apply(plan.members.map((m) => ({ model: m.model, role: m.role, num_ctx: m.num_ctx })))}>Keep these loaded + save swarm combo</Button>
          <Button variant="ghost" disabled={!info?.pool.enabled} onClick={() => void release()}>Release pool</Button>
        </div>
        {plan ? (
          <>
            <p className="small">{plan.why}</p>
            {plan.warnings.map((w) => <Callout key={w} tone="warn">{w}</Callout>)}
            <TableWrap label="Planned models">
              <table className="table">
                <thead><tr><th>Model</th><th>Role</th><th>Size</th><th>Context</th><th>Memory (est.)</th></tr></thead>
                <tbody>
                  {plan.members.map((m) => (
                    <tr key={m.model}><td>{m.model}</td><td><Badge tone={m.role === "lead" ? "info" : "neutral"}>{m.role}</Badge></td><td>{m.params_b}B</td><td>{m.num_ctx}</td><td>{fmtBytes(m.est_bytes)}</td></tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
            {plan.ollama_env.length ? <CodeBlock label="Start Ollama with" code={plan.ollama_env.join("\n")} /> : null}
          </>
        ) : null}
      </Card>
      <Card title="Warm pool now" subtitle="The keeper checks every minute and reloads a pool model Ollama dropped; a model dropped 3 times is parked with a warning">
        {(info?.keeper.warnings ?? []).map((w) => <Callout key={w} tone="warn">{w}</Callout>)}
        <TableWrap label="Pool models">
          <table className="table">
            <thead><tr><th>Model</th><th>State</th><th>Loads</th><th>Dropped</th><th>Last load</th><th>Memory</th><th>Note</th></tr></thead>
            <tbody>
              {(info?.keeper.members ?? []).map((m) => (
                <tr key={m.model}>
                  <td>{m.model}</td>
                  <td><Badge tone={m.state === "warm" ? "ok" : m.state === "loading" ? "info" : "warn"}>{m.state}</Badge></td>
                  <td>{m.loads}</td><td>{m.evictions}</td>
                  <td>{m.last_load_ms ? fmtDuration(m.last_load_ms) : "—"}</td>
                  <td>{m.measured_bytes ? fmtBytes(m.measured_bytes) : "—"}</td>
                  <td className="small">{m.note}</td>
                </tr>
              ))}
              {(info?.keeper.members ?? []).length === 0 ? <tr><td colSpan={7}>The pool is off.</td></tr> : null}
            </tbody>
          </table>
        </TableWrap>
      </Card>
      <Card
        title="Benchmark your setup"
        subtitle="Tests each local model on fixed tasks (instructions, arithmetic, code, JSON, a tool call, a fact in a long text), then the planned pool together, then lead alone vs swarm vs smallest alone, and says what each could or couldn't do"
        actions={bench?.running ? <Button variant="ghost" onClick={() => void bridge.proxy.call("r9BenchStop").then(() => refresh())}>Stop</Button> : <Button variant="primary" onClick={() => void startBench()}>Run benchmark</Button>}
      >
        <Callout tone="warn">Models load through Ollama and may use the graphics card, so the screen can slow down during the run. Uses the model choice, count and context above. Stop ends it between steps.</Callout>
        {networkIds.length ? (
          <Field label="P2P network models to include (optional)" hint={`Pick a local model + provider to append, or edit comma-separated entries (up to 6, e.g. ${networkIds[0]}/qwen2.5:7b#tier=apex). Nothing loads on this computer and they are never put in the warm pool.`}>
            <div className="stack" style={{ gap: 4 }}>
              {localModels.length ? (
                <Select
                  aria-label="Add P2P network model to benchmark"
                  value=""
                  onChange={(e) => {
                    const picked = e.target.value.trim();
                    if (!picked) return;
                    const entry = `${networkIds[0]}/${picked}`;
                    const cur = networkPicked.split(",").map((s) => s.trim()).filter(Boolean);
                    if (!cur.includes(entry) && cur.length < 6) {
                      setNetworkPicked(clip(cur.length ? `${cur.join(", ")}, ${entry}` : entry, 2000));
                    }
                  }}
                  options={[
                    { value: "", label: `Add model via ${networkIds[0]}/…` },
                    ...localModels.map((m) => ({ value: m.id, label: formatModelOptionLabel(m) })),
                  ]}
                />
              ) : null}
              <Input aria-label="P2P network models to benchmark" value={networkPicked} onChange={(e) => setNetworkPicked(clip(e.target.value, 2000))} />
            </div>
          </Field>
        ) : null}
        {networkBad.length ? <Callout tone="warn">{networkBad.join(", ")}: not on a P2P network provider.</Callout> : null}
        {bench?.running ? <p className="small"><Badge tone="info">{bench.phase}</Badge> {bench.done} / {bench.total}</p> : null}
        {bench?.error ? <Callout tone="warn">{bench.error}</Callout> : null}
        {bench?.log.length ? <pre className="small" style={{ maxHeight: 160, overflow: "auto", whiteSpace: "pre-wrap" }}>{bench.log.slice(-12).join("\n")}</pre> : null}
        {report ? <BenchReportView report={report} onApply={(pool) => void apply(pool)} /> : null}
      </Card>
    </>
  );
}

function BenchReportView({ report, onApply }: { report: BenchReport; onApply: (pool: { model: string; role: string; num_ctx: number }[]) => void }) {
  const taskIds = report.models[0]?.tasks.map((t) => t.task) ?? [];
  return (
    <>
      <TableWrap label="Each model alone">
        <table className="table">
          <thead><tr><th>Model</th><th>Load</th><th>Passed</th>{taskIds.map((t) => <th key={t}>{t}</th>)}<th>Agent ready</th></tr></thead>
          <tbody>
            {report.models.map((m) => (
              <tr key={m.model}>
                <td>{m.model} <span className="small muted">{m.params_b}B</span></td>
                <td>{m.load_ms ? fmtDuration(m.load_ms) : "—"}</td>
                <td>{m.passed}/{m.of}</td>
                {m.tasks.map((t) => (
                  <td key={t.task} title={`${t.what}: ${t.reason}`}>{t.could ? <Badge tone="ok">could</Badge> : <Badge tone="danger">couldn't</Badge>}</td>
                ))}
                <td>{m.agent_ready ? <Badge tone="ok">yes</Badge> : <Badge>no</Badge>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      {report.network_models?.length ? (
        <TableWrap label="P2P network models">
          <table className="table">
            <thead><tr><th>Network model</th><th>Passed</th><th>Avg time</th><th>Tasks</th></tr></thead>
            <tbody>
              {report.network_models.map((m) => (
                <tr key={m.model}>
                  <td>{m.model}</td><td>{m.passed}/{m.of}</td><td>{fmtDuration(m.avg_ms)}</td>
                  <td className="small">{m.tasks.map((t) => `${t.task}: ${t.could ? "could" : "couldn't"} (${t.reason})`).join(" · ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      ) : null}
      {report.pool_test?.ran ? <Callout tone={report.pool_test.could ? "ok" : "warn"} title="Pool test">{report.pool_test.verdict}{report.pool_test.concurrent_wall_ms ? ` (all answered in ${fmtDuration(report.pool_test.concurrent_wall_ms)})` : ""}</Callout> : null}
      {report.orchestration?.length ? (
        <TableWrap label="Orchestration comparison">
          <table className="table">
            <thead><tr><th>Setup</th><th>Passed</th><th>Time</th><th>Tasks</th></tr></thead>
            <tbody>
              {report.orchestration.map((o) => (
                <tr key={o.setup}>
                  <td>{o.setup}</td><td>{o.passed}/{o.of}</td><td>{fmtDuration(o.total_ms)}</td>
                  <td className="small">{o.tasks.map((t) => `${t.task}: ${t.could ? "could" : "couldn't"} (${t.reason})`).join(" · ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      ) : null}
      {report.recommendation ? (
        <Callout tone="info" title="Recommendation">
          {report.recommendation.agent_model ? `Best single model for agents: ${report.recommendation.agent_model}. ` : "No model passed both the tool-call and long-text tasks, so none is ready for agents like Claude Code. "}
          {report.recommendation.best_setup ? `Best setup on multi-part tasks: ${report.recommendation.best_setup}.` : ""}
          {report.recommendation.pool.length ? (
            <div className="row"><Button size="sm" onClick={() => onApply(report.recommendation!.pool)}>Keep the recommended pool loaded</Button></div>
          ) : null}
        </Callout>
      ) : null}
    </>
  );
}

function Clients({ cfg, models, edit }: { cfg: Config; models: string[]; edit: (f: (c: Config) => Config) => void }) {
  const [pat, setPat] = useState("");
  const [target, setTarget] = useState("");
  const base = "http://127.0.0.1:11435/r9";
  const first = cfg.combos[0]?.name ?? models[0] ?? "<combo>";
  return (
    <>
      <Card title="Aliases" subtitle="Map the model names a client sends (Claude Code sends claude-…) to a combo or provider/model. A trailing * matches a prefix.">
        <TableWrap label="Aliases">
          <table className="table">
            <thead><tr><th>Client model name</th><th>Goes to</th><th /></tr></thead>
            <tbody>
              {Object.entries(cfg.aliases).map(([k, v]) => (
                <tr key={k}>
                  <td><code>{k}</code></td>
                  <td>{v}</td>
                  <td><Button size="sm" variant="ghost" icon="x" label={`Remove ${k}`} onClick={() => edit((c) => { const a = { ...c.aliases }; delete a[k]; return { ...c, aliases: a }; })} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
        <div className="row">
          <Input aria-label="Pattern" placeholder="claude-*" value={pat} onChange={(e) => setPat(e.target.value.slice(0, 128))} />
          <Select aria-label="Target" value={target} onChange={(e) => setTarget(e.target.value)} options={[{ value: "", label: "Choose…" }, ...models.map((m) => ({ value: m, label: m }))]} />
          <Button disabled={!pat.trim() || !target} onClick={() => { edit((c) => ({ ...c, aliases: { ...c.aliases, [pat.trim()]: target } })); setPat(""); }}>Add alias</Button>
          <Button variant="ghost" disabled={!cfg.combos.length} onClick={() => edit((c) => ({ ...c, aliases: { ...c.aliases, "claude-*": first } }))}>Claude Code preset</Button>
        </div>
      </Card>
      <AppKeys cfg={cfg} edit={(f) => edit((c) => ({ ...c, ...f(c), providers: c.providers }))} />
      <Card title="Claude Code" subtitle="Anthropic Messages API">
        <CodeBlock label="Claude Code environment" code={`ANTHROPIC_BASE_URL=${base}\nANTHROPIC_AUTH_TOKEN=nexus-local   # or the key in NEXUS_ROUTER9_KEY, when you started the router by hand with one\nANTHROPIC_MODEL=${first}\nANTHROPIC_DEFAULT_HAIKU_MODEL=${first}   # keep background calls on the same loaded model\nCLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`} />
      </Card>
      <Card title="Hermes, Codex, OpenCode, Cline, Continue" subtitle="OpenAI Chat Completions API">
        <CodeBlock label="OpenAI-compatible settings" code={`base_url: ${base}/v1\napi_key: nexus-local   # or the key in NEXUS_ROUTER9_KEY, when you started the router by hand with one\nmodel: ${first}`} />
        <p className="muted small">GET {base}/v1/models reports the context the router will really give each model, so agents size their prompts correctly.</p>
      </Card>
    </>
  );
}

function SettingsCard({ cfg, edit }: { cfg: Config; edit: (f: (c: Config) => Config) => void }) {
  const s = cfg.settings;
  const num = (k: keyof Settings, min: number, max: number) => (
    <Input type="number" min={min} max={max} value={s[k] as number} onChange={(e) => edit((c) => ({ ...c, settings: { ...c.settings, [k]: Math.max(min, Math.min(max, Number(e.target.value) || min)) } }))} />
  );
  return (
    <Card title="Router settings" subtitle="Defaults suit local models on one GPU; the fixes for 9router's Ollama problems live here">
      <Field label="Keep models loaded for" hint="Ollama keep_alive, e.g. 30m, 2h, -1 for always">
        <Input value={s.keep_alive} onChange={(e) => edit((c) => ({ ...c, settings: { ...c.settings, keep_alive: e.target.value.slice(0, 16) } }))} />
      </Field>
      <Field label="Model load timeout (s)" hint="9router aborted at 60 s, before big models finish loading">{num("load_timeout_s", 10, 7200)}</Field>
      <Field label="First token timeout (s)" hint="Prompt reading on CPU can take minutes for agent prompts">{num("first_token_timeout_s", 10, 7200)}</Field>
      <Field label="Stall timeout (s)">{num("stall_timeout_s", 10, 7200)}</Field>
      <Field label="Smallest context (num_ctx)" hint="Ollama's own default can be 4096: too small for Claude Code or Hermes">{num("min_num_ctx", 2048, 1048576)}</Field>
      <Field label="Largest context (num_ctx)" hint="Memory guard; bigger prompts go to another member">{num("max_num_ctx", 2048, 1048576)}</Field>
      <Field label="Thinking (Ollama)">
        <Select value={s.ollama_think} onChange={(e) => edit((c) => ({ ...c, settings: { ...c.settings, ollama_think: e.target.value } }))} options={[{ value: "request", label: "Only when the client asks" }, { value: "off", label: "Off (faster for agents)" }, { value: "on", label: "On" }]} />
      </Field>
      <Field label="Rest a model after failures in a row" hint="It goes to the end of the order for a short time; 0 turns this off">{num("failure_limit", 0, 100)}</Field>
      <Switch label="Round robin rotates only among loaded local models (no reload per request)" checked={s.local_round_robin_warm_only} onChange={(v) => edit((c) => ({ ...c, settings: { ...c.settings, local_round_robin_warm_only: v } }))} />
      <Switch label="Prefer loaded models in every strategy" checked={s.warm_first_everywhere} onChange={(v) => edit((c) => ({ ...c, settings: { ...c.settings, warm_first_everywhere: v } }))} />
    </Card>
  );
}

export default Router9View;
