/**
 * File: claude-ui/src/views/Router.tsx
 * Purpose: Router – 9router-style control centre over the models loaded in the local runtime (no API keys):
 *          live topology, loaded models, combos, token saver preview, usage, bundled programs and CLI snippets.
 * Inputs: runtime `models`, proxy `ps` and `metricsTokens`, store services/config.
 * Security: all values render as text; combos live in localStorage only (UI convenience, no secrets).
 */
import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Callout, Card, Page, Skeleton, Stat, TableWrap, TextArea, fmtBytes, fmtCompact } from "../components/ui";
import { BinaryInventory } from "../components/BinaryInventory";
import { ComboEditor, type Combo } from "../components/ComboEditor";
import { useBridge } from "../lib/bridge-context";
import { binaryInventory } from "../lib/binaries";
import { generateTopology } from "../lib/nexusRouter";
import { useApp } from "../lib/store";

const CLI: [string, string][] = [
  ["nexus-cli status", "inspect runtime state"],
  ["nexus-cli graph inspect --session main-session", "view the task graph"],
  ['nexus-cli tools route --query "read file contents" --top-k 3', "test tool routing"],
];

interface Pack {
  original_tokens?: number;
  packed_tokens?: number;
  tokens_saved?: number;
}
interface Totals {
  requests?: number;
  original_tokens?: number;
  packed_tokens?: number;
  saved_tokens?: number;
}
interface LoadedModel {
  name: string;
  size?: number;
  vram?: number;
}

const W = 720;
const TIER_Y = { 1: 50, 2: 130, 3: 210, 4: 300 } as const;

export function RouterView() {
  const bridge = useBridge();
  const services = useApp((s) => s.services);
  const config = useApp((s) => s.config);
  const [loading, setLoading] = useState(true);
  const [available, setAvailable] = useState<string[]>([]);
  const [loaded, setLoaded] = useState<LoadedModel[]>([]);
  const [totals, setTotals] = useState<Totals | null>(null);
  const [byModel, setByModel] = useState<[string, Totals][]>([]);
  const [packPrompt, setPackPrompt] = useState("");
  const [pack, setPack] = useState<Pack | null>(null);
  const [packBusy, setPackBusy] = useState(false);
  const [packErr, setPackErr] = useState("");
  const [showComboEditor, setShowComboEditor] = useState(false);
  const [combos, setCombos] = useState<Combo[]>(() => {
    try {
      const v = JSON.parse(window.localStorage.getItem("nexus.combos") ?? "[]");
      return Array.isArray(v) ? v : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    let alive = true;
    void (async () => {
      const [rt, ps, mt] = await Promise.all([
        bridge.runtime.call<{ data?: { id?: string }[] }>("models"),
        bridge.proxy.call<{ models?: { name: string; size?: number; size_vram?: number }[] }>("ps"),
        bridge.proxy.call<{ totals?: Totals; by_model?: Record<string, Totals> }>("metricsTokens"),
      ]);
      if (!alive) return;
      if (rt.ok) setAvailable(((rt.data as { data?: { id?: string }[] })?.data ?? []).map((m) => m.id ?? "").filter(Boolean));
      if (ps.ok) setLoaded(((ps.data as { models?: { name: string; size?: number; size_vram?: number }[] })?.models ?? []).map((m) => ({ name: m.name, size: m.size, vram: m.size_vram })));
      if (mt.ok) {
        const d = mt.data as { totals?: Totals; by_model?: Record<string, Totals> };
        setTotals(d.totals ?? null);
        setByModel(Object.entries(d.by_model ?? {}));
      }
      setLoading(false);
    })();
    return () => {
      alive = false;
    };
  }, [bridge]);

  const inventory = useMemo(() => binaryInventory(services, config), [services, config]);
  const modelNames = useMemo(() => [...new Set([...loaded.map((m) => m.name), ...available])], [loaded, available]);
  const topology = useMemo(() => generateTopology(inventory, modelNames), [inventory, modelNames]);

  const saveCombo = (c: Combo) => {
    const next = [...combos.filter((x) => x.name !== c.name), c];
    setCombos(next);
    try {
      window.localStorage.setItem("nexus.combos", JSON.stringify(next));
    } catch {
      /* storage blocked: keep in memory */
    }
  };
  const deleteCombo = (name: string) => {
    const next = combos.filter((x) => x.name !== name);
    setCombos(next);
    try {
      window.localStorage.setItem("nexus.combos", JSON.stringify(next));
    } catch {
      /* ignore */
    }
  };
  const preview = async () => {
    setPackBusy(true);
    setPackErr("");
    const r = await bridge.proxy.call<Pack>("packerPreview", { messages: [{ role: "user", content: packPrompt }] });
    setPackBusy(false);
    if (r.ok) setPack(r.data as Pack);
    else setPackErr("Not available – is the proxy running?");
  };

  const positions = useMemo(() => {
    const pos: Record<string, { x: number; y: number }> = {};
    for (const tier of [1, 2, 3, 4] as const) {
      const row = topology.nodes.filter((n) => n.tier === tier);
      row.forEach((n, i) => (pos[n.id] = { x: ((i + 1) * W) / (row.length + 1), y: TIER_Y[tier] }));
    }
    return pos;
  }, [topology]);

  if (loading) return <Skeleton lines={10} />;

  return (
    <Page title="Router" description="Control the models loaded in your local runtime – no API keys, everything stays on this computer.">
      <Card title="Topology" subtitle="Services → decision → slicer → models (live)">
        <svg viewBox={`0 0 ${W} 340`} width="100%" height={340} role="img" aria-label="Router topology">
          {topology.edges.map((e) => {
            const a = positions[e.from];
            const b = positions[e.to];
            return a && b ? <line key={`${e.from}>${e.to}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="var(--border)" strokeWidth={2} /> : null;
          })}
          {topology.nodes.map((n) => {
            const p = positions[n.id];
            const bad = n.state === "crashed" || n.state === "unavailable" || n.state === "stopped";
            return (
              <g key={n.id}>
                <circle cx={p.x} cy={p.y} r={18} fill="var(--surface)" stroke={bad ? "var(--danger, #c00)" : "var(--accent)"} strokeWidth={2} />
                <text x={p.x} y={p.y + 34} textAnchor="middle" fontSize={11} fill="currentColor">
                  {n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label}
                </text>
              </g>
            );
          })}
        </svg>
        {modelNames.length === 0 ? <Callout tone="info">No models reported yet – start the proxy/runtime or pull a model.</Callout> : null}
      </Card>

      <Card title="Loaded models" subtitle="In memory now (proxy) and available to the runtime">
        <TableWrap label="Loaded models">
          <table className="table">
            <thead>
              <tr><th>Model</th><th>Memory</th><th>VRAM</th><th>Status</th></tr>
            </thead>
            <tbody>
              {loaded.map((m) => (
                <tr key={m.name}>
                  <td>{m.name}</td>
                  <td>{m.size ? fmtBytes(m.size) : "—"}</td>
                  <td>{m.vram ? fmtBytes(m.vram) : "—"}</td>
                  <td><Badge tone="ok">loaded</Badge></td>
                </tr>
              ))}
              {available.filter((a) => !loaded.some((l) => l.name === a)).map((a) => (
                <tr key={a}>
                  <td>{a}</td><td>—</td><td>—</td><td><Badge>available</Badge></td>
                </tr>
              ))}
              {modelNames.length === 0 ? <tr><td colSpan={4}>Nothing loaded.</td></tr> : null}
            </tbody>
          </table>
        </TableWrap>
      </Card>

      <Card title="Combos & smart policy" subtitle="Fallback, round-robin or confidence escalation over your models" actions={<Button variant="primary" onClick={() => setShowComboEditor(true)}>New combo</Button>}>
        {combos.length === 0 ? <p className="muted">No combos yet.</p> : (
          <ul className="stack unstyled">
            {combos.map((c) => (
              <li key={c.name} className="row">
                <strong>{c.name}</strong> <Badge>{c.strategy}</Badge> <span className="small muted" style={{ flex: 1 }}>{c.models.join(" → ")}</span>
                <Button size="sm" variant="ghost" icon="x" label={`Delete ${c.name}`} onClick={() => deleteCombo(c.name)} />
              </li>
            ))}
          </ul>
        )}
        <p className="muted small">Combos are saved on this computer for planning; routing enforcement arrives with the runtime router endpoint.</p>
        <ComboEditor open={showComboEditor} models={modelNames} onSave={saveCombo} onClose={() => setShowComboEditor(false)} />
      </Card>

      <Card title="Prompt packing preview" subtitle="What the proxy's context packer would send for this prompt">
        <TextArea aria-label="Prompt to pack" rows={3} placeholder="Type a prompt to preview packing…" value={packPrompt} onChange={(e) => setPackPrompt(e.target.value.slice(0, 4000))} />
        <Button variant="ghost" busy={packBusy} disabled={!packPrompt.trim()} onClick={() => void preview()}>Show preview</Button>
        {packErr ? <Badge tone="warn">{packErr}</Badge> : null}
        {pack ? (
          <div className="grid cols-3">
            <Stat label="Original tokens" value={fmtCompact(pack.original_tokens ?? 0)} icon="activity" />
            <Stat label="Packed tokens" value={fmtCompact(pack.packed_tokens ?? 0)} icon="sparkles" />
            <Stat label="Saved" value={fmtCompact(pack.tokens_saved ?? Math.max(0, (pack.original_tokens ?? 0) - (pack.packed_tokens ?? 0)))} icon="check" />
          </div>
        ) : null}
      </Card>

      <Card title="Usage" subtitle="Token totals the proxy has seen (rolling window)">
        {totals ? (
          <>
            <div className="grid cols-4">
              <Stat label="Requests" value={fmtCompact(totals.requests ?? 0)} icon="chat" />
              <Stat label="Original tokens" value={fmtCompact(totals.original_tokens ?? 0)} icon="activity" />
              <Stat label="Packed tokens" value={fmtCompact(totals.packed_tokens ?? 0)} icon="sparkles" />
              <Stat label="Saved tokens" value={fmtCompact(totals.saved_tokens ?? 0)} icon="check" />
            </div>
            {byModel.length > 0 ? (
              <TableWrap label="Usage by model">
                <table className="table">
                  <thead><tr><th>Model</th><th>Requests</th><th>Saved tokens</th></tr></thead>
                  <tbody>
                    {byModel.map(([name, t]) => (
                      <tr key={name}><td>{name}</td><td>{t.requests ?? 0}</td><td>{fmtCompact(t.saved_tokens ?? 0)}</td></tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
            ) : null}
          </>
        ) : <p className="muted">No usage data – the proxy is not reachable.</p>}
      </Card>

      <Card title="Bundled programs" subtitle="Live version and state from the app's supervisor">
        <BinaryInventory />
      </Card>

      <Card title="CLI tools" subtitle="Copy-ready commands that exist in this repository">
        <ul className="stack unstyled">
          {CLI.map(([cmd, desc]) => (
            <li key={cmd} className="row">
              <code style={{ flex: 1 }}>{cmd}</code> <span className="small muted">{desc}</span>
              <Button size="sm" variant="ghost" icon="copy" label={`Copy ${cmd}`} onClick={() => void navigator.clipboard?.writeText(cmd)} />
            </li>
          ))}
        </ul>
        <p className="muted small">Fuse and merge jobs are in Models → Model Workshop.</p>
      </Card>
    </Page>
  );
}

export default RouterView;
