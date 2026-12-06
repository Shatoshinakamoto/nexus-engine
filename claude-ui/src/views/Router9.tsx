/**
 * File: claude-ui/src/views/Router9.tsx
 * Purpose: The "9router" tab: control centre for the NEXUS port of 9router (crates/nexus-router9), mounted by the
 *          proxy under /r9 when NEXUS_ROUTER9=1. Live request phases (loading, waiting for first token, fallback
 *          and why), models in memory, combos (fallback, round robin, smart switch, fusion, warm first), providers
 *          from the ported 9router catalogue, client aliases (Claude Code, Hermes), router settings, a test prompt,
 *          and copy-ready client setup. The older "Router" tab is kept unchanged (owner, 2026-12-06).
 * Inputs: bridge proxy actions r9Status / r9ConfigGet / r9ConfigSet / r9Providers / r9Models / r9Test.
 * Outputs: a new router config, confirmed by the person in the shell's native dialog (r9ConfigSet is sensitive).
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

type Strategy = "fallback" | "round-robin" | "smart" | "fusion" | "warm-first";
type Member = string | { model: string; tags?: string[] };
interface Combo {
  name: string;
  strategy: Strategy;
  models: Member[];
  sticky_limit?: number;
  smart?: { policy: string; threshold: number };
  judge?: string | null;
}
interface Provider {
  id: string;
  format: "ollama" | "openai" | "anthropic";
  base_url: string;
  key_env?: string | null;
  enabled?: boolean;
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
}
interface Config {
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
}

const STRATEGIES: { value: Strategy; label: string }[] = [
  { value: "fallback", label: "Fallback (in order)" },
  { value: "round-robin", label: "Round robin" },
  { value: "smart", label: "Smart switch" },
  { value: "fusion", label: "Fusion (panel + judge)" },
  { value: "warm-first", label: "Warm first (NEXUS)" },
];
const memberName = (m: Member) => (typeof m === "string" ? m : m.model);
const clip = (s: string, n = 256) => s.slice(0, n);

type TabId = "live" | "combos" | "providers" | "clients" | "settings";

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

  const loadAll = useCallback(async () => {
    const [st, cg, md, pr] = await Promise.all([
      bridge.proxy.call<StatusSnap>("r9Status"),
      bridge.proxy.call<{ config: Config; key_env_set: Record<string, boolean> }>("r9ConfigGet"),
      bridge.proxy.call<{ data?: { id: string }[] }>("r9Models"),
      bridge.proxy.call<{ providers?: CatalogEntry[] }>("r9Providers"),
    ]);
    if (!st.ok) setOff(st.status === 404 ? "The 9router endpoint is off. Start the proxy with NEXUS_ROUTER9=1 (or run the nexus-router9 program) to use it." : "The proxy is not reachable.");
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
          { value: "clients", label: "Clients & aliases" },
          { value: "settings", label: "Settings" },
        ]}
      />
      {tab === "live" ? <Live snap={snap} models={models} /> : null}
      {tab === "combos" && cfg ? <Combos cfg={cfg} models={models} edit={edit} /> : null}
      {tab === "providers" && cfg ? <Providers cfg={cfg} catalog={catalog} keysSet={keysSet} edit={edit} /> : null}
      {tab === "clients" && cfg ? <Clients cfg={cfg} models={models} edit={edit} /> : null}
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
                  <Input type="number" step={0.05} min={0} max={1} value={combo.smart?.threshold ?? 0.8} onChange={(e) => set((x) => ({ ...x, smart: { policy: x.smart?.policy ?? "smart", threshold: Math.max(0, Math.min(1, Number(e.target.value))) } }))} />
                </Field>
              </div>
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

function Providers({ cfg, catalog, keysSet, edit }: { cfg: Config; catalog: CatalogEntry[]; keysSet: Record<string, boolean>; edit: (f: (c: Config) => Config) => void }) {
  const [q, setQ] = useState("");
  const shown = catalog.filter((c) => !cfg.providers.some((p) => p.id === c.id) && (c.id + c.name).toLowerCase().includes(q.toLowerCase())).slice(0, 80);
  return (
    <>
      <Card title="Configured providers" subtitle="Where models are served from. Keys come from environment variables, never from this page.">
        <TableWrap label="Providers">
          <table className="table">
            <thead><tr><th>On</th><th>Id</th><th>Format</th><th>Base URL</th><th>Key</th><th /></tr></thead>
            <tbody>
              {cfg.providers.map((p, i) => (
                <tr key={p.id}>
                  <td><Switch label={`Enable ${p.id}`} checked={p.enabled !== false} onChange={(v) => edit((c) => ({ ...c, providers: c.providers.map((x, j) => (j === i ? { ...x, enabled: v } : x)) }))} /></td>
                  <td>{p.id}</td>
                  <td><Badge>{p.format}</Badge></td>
                  <td>
                    <Input aria-label={`Base URL of ${p.id}`} value={p.base_url} onChange={(e) => edit((c) => ({ ...c, providers: c.providers.map((x, j) => (j === i ? { ...x, base_url: clip(e.target.value, 512) } : x)) }))} />
                  </td>
                  <td>{p.key_env ? <><code>{p.key_env}</code> {keysSet[p.key_env] ? <Badge tone="ok">set</Badge> : <Badge tone="warn">not set</Badge>}</> : <span className="muted">none</span>}</td>
                  <td><Button size="sm" variant="ghost" icon="x" label={`Remove ${p.id}`} onClick={() => edit((c) => ({ ...c, providers: c.providers.filter((_, j) => j !== i) }))} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </Card>
      <Card title="Add from the 9router catalogue" subtitle={`${catalog.length} API-key and local providers ported from 9router (OAuth, web-cookie and client-impersonation providers are left out on purpose)`}>
        <Input aria-label="Search providers" placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value.slice(0, 64))} />
        <ul className="stack unstyled">
          {shown.map((c) => (
            <li key={c.id} className="row">
              <strong>{c.name}</strong> <Badge tone={c.local ? "ok" : "neutral"}>{c.local ? "local" : "cloud"}</Badge> <Badge>{c.format}</Badge>
              <span className="small muted" style={{ flex: 1 }}>{c.base_url}{c.key_env ? ` · key from ${c.key_env}` : ""}</span>
              <Button size="sm" variant="ghost" disabled={c.base_url.includes("{")} onClick={() => edit((x) => ({ ...x, providers: [...x.providers, { id: c.id, format: c.format, base_url: c.base_url, key_env: c.key_env, enabled: true }] }))}>Add</Button>
            </li>
          ))}
        </ul>
      </Card>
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
      <Card title="Claude Code" subtitle="Anthropic Messages API">
        <CodeBlock label="Claude Code environment" code={`ANTHROPIC_BASE_URL=${base}\nANTHROPIC_AUTH_TOKEN=nexus-local   # or your NEXUS_ROUTER9_KEY\nANTHROPIC_MODEL=${first}\nANTHROPIC_DEFAULT_HAIKU_MODEL=${first}   # keep background calls on the same loaded model\nCLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`} />
      </Card>
      <Card title="Hermes, Codex, OpenCode, Cline, Continue" subtitle="OpenAI Chat Completions API">
        <CodeBlock label="OpenAI-compatible settings" code={`base_url: ${base}/v1\napi_key: nexus-local   # or your NEXUS_ROUTER9_KEY\nmodel: ${first}`} />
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
      <Switch label="Round robin rotates only among loaded local models (no reload per request)" checked={s.local_round_robin_warm_only} onChange={(v) => edit((c) => ({ ...c, settings: { ...c.settings, local_round_robin_warm_only: v } }))} />
      <Switch label="Prefer loaded models in every strategy" checked={s.warm_first_everywhere} onChange={(v) => edit((c) => ({ ...c, settings: { ...c.settings, warm_first_everywhere: v } }))} />
    </Card>
  );
}

export default Router9View;
