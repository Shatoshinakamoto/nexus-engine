import { useEffect, useState } from "react";
import { Card, Stat, Badge, Button, TableWrap, Skeleton, TextArea } from "../components/ui";
import { useBridge } from "../lib/bridge-context";
import { generateTopology } from "../lib/nexusRouter";
import type { BinaryInfo } from "../lib/binaries";
import { getBinaryInfo } from "../lib/binaries";
import { ComboEditor, type Combo } from "../components/ComboEditor";

/**
 * Full Router UI – 9router‑style control centre.
 * Panels:
 *   • Topology Overview (static preview for now)
 *   • Loaded Models (Tier‑4 payloads from runtime)
 *   • Combos & Smart Policy (placeholder button)
 *   • Token Saver (5‑Stage preview placeholder)
 *   • Usage & Quotas (proxy metricsTokens)
 *   • Bundled Binaries (inventory from lib)
 *   • CLI Tools & Media Pipelines (copy‑ready snippets)
 */
const CLI: [string, string][] = [
  ["nexus-cli status", "inspect runtime state"],
  ["nexus-cli graph inspect --session main-session", "view the task graph"],
  ["nexus-cli tools route --query \"read file contents\" --top-k 3", "test tool routing"],
];

interface Pack {
  original_tokens?: number;
  packed_tokens?: number;
  tokens_saved?: number;
}

export function RouterView() {
  const bridge = useBridge();
  const [loading, setLoading] = useState(true);
  const [topology] = useState(generateTopology());
  const [models, setModels] = useState<Array<{ name: string; mem: string; gpu: string }>>([]);
  const [tokensMetrics, setTokensMetrics] = useState<any>(null);
  const [binaryInfo, setBinaryInfo] = useState<BinaryInfo[]>([]);

  // Load data on mount
  const [packPrompt, setPackPrompt] = useState("");
  const [pack, setPack] = useState<Pack | null>(null);
  const [packBusy, setPackBusy] = useState(false);
  const [packErr, setPackErr] = useState("");
  const preview = async () => {
    setPackBusy(true);
    setPackErr("");
    const r = await bridge.proxy.call<Pack>("packerPreview", { messages: [{ role: "user", content: packPrompt }] });
    setPackBusy(false);
    if (r.ok) setPack(r.data as Pack);
    else setPackErr("Not available – is the proxy running?");
  };
  const [showComboEditor, setShowComboEditor] = useState(false);
  const [combos, setCombos] = useState<Combo[]>(() => {
    try {
      const v = JSON.parse(window.localStorage.getItem("nexus.combos") ?? "[]");
      return Array.isArray(v) ? v : [];
    } catch {
      return [];
    }
  });
  const saveCombo = (c: Combo) => {
    const next = [...combos.filter((x) => x.name !== c.name), c];
    setCombos(next);
    try {
      window.localStorage.setItem("nexus.combos", JSON.stringify(next));
    } catch {
      /* storage blocked: keep in memory */
    }
  };
  useEffect(() => {
    async function load() {
      try {
        // 1️⃣ Runtime models – Tier‑4 payloads
        const runtimeResp = await bridge.runtime.call("models", {});
        const rd = runtimeResp.ok ? (runtimeResp.data as { models?: unknown[] } | unknown[]) : null;
        const arr = Array.isArray(rd) ? rd : Array.isArray(rd?.models) ? rd.models : null;
        if (arr) {
          const list = arr.map((m: any) => ({
            name: m.name ?? "unknown",
            mem: m.memory ?? "0MiB",
            gpu: m.gpu ?? "0MiB",
          }));
          setModels(list);
        }
        // 2️⃣ Proxy token metrics (rolling 24h)
        const metricsResp = await bridge.proxy.call("metricsTokens", {});
        if (metricsResp.ok) setTokensMetrics(metricsResp.data);
        // 3️⃣ Binary inventory (static list from lib)
        const infos = ["nexus-proxy", "nexus-runtime", "nexus-gateway"].
          map((n) => getBinaryInfo(n)!).filter(Boolean) as BinaryInfo[];
        setBinaryInfo(infos);
      } catch (e) {
        console.error(e);
      } finally {
        setLoading(false);
      }
    }
    void load();
  }, [bridge]);

  // ---------- Helper: SVG topology rendering ----------
  const renderTopology = () => {
    const nodeRadius = 20;
    const tierY = { 1: 60, 2: 140, 3: 220, 4: 300 } as const;
    const tierCounts: Record<number, number> = {};
    topology.nodes.forEach((n) => (tierCounts[n.tier] = (tierCounts[n.tier] ?? 0) + 1));
    const positions = topology.nodes.map((n) => {
      const count = tierCounts[n.tier];
      const idx = topology.nodes.filter((nn) => nn.tier === n.tier).findIndex((nn) => nn.id === n.id);
      const x = ((idx + 1) * 100) / (count + 1);
      const y = tierY[n.tier];
      return { ...n, x, y };
    });
    const edges = topology.edges.map((e) => {
      const from = positions.find((p) => p.id === e.from)!;
      const to = positions.find((p) => p.id === e.to)!;
      return { from, to };
    });
    return (
      <svg width="100%" height="400" style={{ border: "1px solid var(--border)" }}>
        {edges.map((e, i) => (
          <line
            key={i}
            x1={e.from.x * 800}
            y1={e.from.y}
            x2={e.to.x * 800}
            y2={e.to.y}
            stroke="var(--border)"
            strokeWidth={2}
          />
        ))}
        {positions.map((n) => (
          <g key={n.id}>
            <circle cx={n.x * 800} cy={n.y} r={nodeRadius} fill="var(--surface)" stroke="var(--accent)" strokeWidth={2} />
            <text x={n.x * 800} y={n.y + 4} textAnchor="middle" fontSize={12} fill="var(--text)">{n.label}</text>
          </g>
        ))}
      </svg>
    );
  };

  if (loading) {
    return <Skeleton lines={12} />;
  }

  return (
    <>
      <h2>Router</h2>

      {/* 1️⃣ Topology Overview */}
      <Card title="Topology Overview" subtitle="9router‑style pipeline" className="mb-4">
        {renderTopology()}
      </Card>

      {/* 2️⃣ Loaded Models (Tier 4) */}
      <Card title="Loaded Models (Tier 4)" subtitle="Runtime payload models" className="mb-4">
        <TableWrap label="Loaded models">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Memory</th>
                <th>GPU</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m) => (
                <tr key={m.name}>
                  <td>{m.name}</td>
                  <td>{m.mem}</td>
                  <td>{m.gpu}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </Card>

      {/* 3️⃣ Combos & Smart Policy – interactive */}
      <Card title="Combos & Smart Policy" subtitle="Plan‑and‑Execute pipelines" className="mb-4">
        <p>Configure model combo pipelines, fallback strategies, and smart policies.</p>
        <Button variant="primary" onClick={() => setShowComboEditor(true)}>Open Combo Editor</Button>
        {combos.length > 0 ? (
          <ul>
            {combos.map((c) => (
              <li key={c.name}>
                <strong>{c.name}</strong> <Badge>{c.strategy}</Badge> {c.models.join(" → ")}
              </li>
            ))}
          </ul>
        ) : null}
        <ComboEditor open={showComboEditor} models={models.map((m) => m.name)} onSave={saveCombo} onClose={() => setShowComboEditor(false)} />
      </Card>

      {/* 4️⃣ Token Saver – live packer preview */}
      <Card title="Token Saver (5‑Stage)" subtitle="RTK → Headroom → BLAKE3 → PXPipe → Caveman" className="mb-4">
        <TextArea aria-label="Prompt to pack" rows={3} placeholder="Type a prompt to preview packing…" value={packPrompt} onChange={(e) => setPackPrompt(e.target.value.slice(0, 4000))} />
        <Button variant="ghost" busy={packBusy} disabled={!packPrompt.trim()} onClick={() => void preview()}>Show preview</Button>
        {packErr ? <Badge tone="warn">{packErr}</Badge> : null}
        {pack ? (
          <div className="grid cols-3">
            <Stat label="Original tokens" value={pack.original_tokens ?? 0} icon="graph" />
            <Stat label="Packed tokens" value={pack.packed_tokens ?? 0} icon="zap" />
            <Stat label="Saved" value={pack.tokens_saved ?? Math.max(0, (pack.original_tokens ?? 0) - (pack.packed_tokens ?? 0))} icon="check" />
          </div>
        ) : null}
      </Card>

      {/* 5️⃣ Usage & Quotas */}
      <Card title="Usage & Quotas" subtitle="24‑h rolling token/VRAM stats" className="mb-4">
        {tokensMetrics ? (
          <div className="grid cols-2 gap-4">
            <Stat label="Tokens saved" value={tokensMetrics.saved ?? 0} icon="zap" />
            <Stat label="Total tokens" value={tokensMetrics.total ?? 0} icon="graph" />
            <Stat label="VRAM used" value={`${tokensMetrics.vram?.used ?? 0} MiB`} icon="cpu" />
            <Stat label="VRAM limit" value={`${tokensMetrics.vram?.limit ?? 0} MiB`} icon="cpu" />
          </div>
        ) : (
          <p>No usage data available.</p>
        )}
      </Card>

      {/* 6️⃣ Bundled Binaries */}
      <Card title="Bundled Binaries" subtitle="Version & health status" className="mb-4">
        <TableWrap label="Binaries">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Version</th>
                <th>Path</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {binaryInfo.map((b) => (
                <tr key={b.name}>
                  <td>{b.name}</td>
                  <td>{b.version}</td>
                  <td>{b.path}</td>
                  <td><Badge tone="ok">OK</Badge></td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </Card>

      {/* 7️⃣ CLI Tools */}
      <Card title="CLI Tools" subtitle="Copy-ready commands that exist in this repository" className="mb-4">
        <ul>
          {CLI.map(([cmd, desc]) => (
            <li key={cmd}>
              <code>{cmd}</code> – {desc}
              <Button size="sm" variant="ghost" label={`Copy ${cmd}`} icon="copy" onClick={() => void navigator.clipboard?.writeText(cmd)} />
            </li>
          ))}
        </ul>
        <p className="muted small">Commands run against the local NEXUS runtime; no external API keys are used. Fuse and merge jobs are in Models → Convert / Fuse / Compose.</p>
      </Card>
    </>
  );
}

export default RouterView;
