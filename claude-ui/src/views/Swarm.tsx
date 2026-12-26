/**
 * File: claude-ui/src/views/Swarm.tsx
 * Purpose: Swarm & Graph editor – visual sliced-swarm topology (nodes/edges, cycle check, JSON import/export),
 *          peers from the runtime, and a sweep plan (a calculation; it starts nothing). Restores the deprecated UI's graph + network displays.
 *          Since 2026-12-01 it also hosts the Peer swarm card (components/PeerSwarm.tsx): status, opt-in consent,
 *          sharing switches, kill switch and downloads from peers (SWM-5 / SWM-9, previously command-line only),
 *          and since 2026-12-02 the Network training card (components/NetworkTraining.tsx, NT-09).
 *          Since 2026-12-22 the Community card (components/CommunityShare.tsx, CSH-10): seed and fetch community packages.
 *          Since 2026-12-22 the "Score on this computer" card (components/BenchPick.tsx, NBS-47): read-only.
 *          Since 2026-12-08 (NXLLM N4) router / cluster / peer nodes drive the swarm directly: "Run graph" compiles
 *          the graph (lib/swarmGraph.ts compileSwarmRun) into a split run and sends it to `swarmGenerate`.
 * Security: peers/labels render as text only; imports are shape-checked and size-limited.
 */
import { useEffect, useMemo, useState } from "react";
import { useBridge } from "../lib/bridge-context";
import { Badge, Button, Callout, Card, Field, Input, KeyValues, Page, Select, Stat, TableWrap, TextArea } from "../components/ui";
import { NumberInput } from "../components/pickers";
import { NetworkTrainingCard } from "../components/NetworkTraining";
import { PeerSwarm } from "../components/PeerSwarm";
import { CommunityShare } from "../components/CommunityShare";
import { BenchPick } from "../components/BenchPick";
import { ShareCompute } from "../components/ShareCompute";
import { ProviderCapacityCard } from "../components/ProviderCapacityCard";
import { ModelPicker, useLocalModelSpecs } from "../components/ModelPicker";
import { addNode, compileSwarmRun, connect, disconnect, emptyGraph, exportJSON, importJSON, isAcyclic, removeNode, type SwarmGraph, type SwarmNodeKind } from "../lib/swarmGraph";
import { swarmGenerateBody, swarmGenerateProblem, swarmGenerateResult, type SwarmGenerateResult } from "../lib/desktopTasks";

interface Peer {
  peer_id: string;
  display_name?: string;
  slice_size_b?: number;
  concurrency_m?: number;
  online?: boolean;
}
interface Plan {
  session_id: string;
  online_peers_count: number;
  aggregate_wave_capacity_b: number;
  solo_steps_without_network: number;
  network_waves_required: number;
  speedup_factor: number;
}

const MAX_IMPORT = 256 * 1024;
const W = 640;
const H = 360;

function layout(g: SwarmGraph): Record<string, { x: number; y: number }> {
  const pos: Record<string, { x: number; y: number }> = {};
  const n = g.nodes.length;
  g.nodes.forEach((node, i) => {
    const a = (2 * Math.PI * i) / Math.max(n, 1) - Math.PI / 2;
    pos[node.id] = { x: W / 2 + Math.cos(a) * (W / 2 - 70), y: H / 2 + Math.sin(a) * (H / 2 - 40) };
  });
  return pos;
}

export function SwarmView() {
  const bridge = useBridge();
  const [graph, setGraph] = useState<SwarmGraph>(emptyGraph);
  const [label, setLabel] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [peers, setPeers] = useState<Peer[] | null>(null);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [totalB, setTotalB] = useState(600);
  const [planErr, setPlanErr] = useState("");
  const [json, setJson] = useState("");
  const [jsonErr, setJsonErr] = useState("");
  const [routerModel, setRouterModel] = useState("");
  const { specs: localModels } = useLocalModelSpecs();
  const [graphPrompt, setGraphPrompt] = useState("");
  const [graphBusy, setGraphBusy] = useState(false);
  const [graphOut, setGraphOut] = useState<SwarmGenerateResult | null>(null);
  const [graphErr, setGraphErr] = useState("");

  useEffect(() => {
    void bridge.runtime.call<{ peers: Peer[] }>("sweepPeersList").then((r) => {
      if (r.ok && Array.isArray((r.data as { peers?: Peer[] })?.peers)) setPeers((r.data as { peers: Peer[] }).peers);
      else setPeers([]);
    });
  }, [bridge]);

  const acyclic = useMemo(() => isAcyclic(graph), [graph]);
  const pos = useMemo(() => layout(graph), [graph]);
  const options = graph.nodes.map((n) => ({ value: n.id, label: n.label }));

  const add = (id: string, lbl: string) => setGraph((g) => addNode(g, { id, label: lbl }));
  const onAdd = () => {
    const l = label.trim().slice(0, 40);
    if (!l) return;
    add(`n${Date.now().toString(36)}`, l);
    setLabel("");
  };
  // NXLLM N4: role nodes; ids are generated here, labels are fixed text.
  const addKind = (kind: SwarmNodeKind) => {
    const id = `${kind}-${Date.now().toString(36)}`;
    const lbl = kind === "router" ? "Router" : kind === "cluster" ? "Cluster" : "Peer stage";
    setGraph((g) => addNode(g, { id, label: lbl, kind }));
  };
  const setModelOnRouter = (m: string) => {
    setRouterModel(m);
    setGraph((g) => ({ nodes: g.nodes.map((n) => (n.kind === "router" ? { ...n, model: m.slice(0, 200) } : n)), edges: g.edges }));
  };
  const compiled = useMemo(() => compileSwarmRun(graph), [graph]);
  const graphForm = "run" in compiled
    ? { model: compiled.run.model, prompt: graphPrompt, stages: compiled.run.stages, maxTokens: 64, temperature: 0, seed: 0 }
    : null;
  const graphProblem = "problem" in compiled ? compiled.problem : graphForm ? swarmGenerateProblem(graphForm) : null;
  const runGraph = async () => {
    if (!graphForm || graphProblem) return;
    setGraphBusy(true);
    setGraphErr("");
    setGraphOut(null);
    // SECURITY: sensitive action: the bridge asks the person before the prompt's residuals leave this computer.
    const r = await bridge.runtime.call<unknown>("swarmGenerate", swarmGenerateBody(graphForm));
    setGraphBusy(false);
    const out = r.ok ? swarmGenerateResult(r.data) : null;
    if (out) setGraphOut(out);
    else setGraphErr(r.ok ? "The runtime's answer had an unexpected shape." : "The split run was refused or failed (is the peer swarm on with peers online?).");
  };
  const importPeers = () => (peers ?? []).forEach((p) => add(p.peer_id, p.display_name ?? p.peer_id));
  const doImport = () => {
    if (json.length > MAX_IMPORT) return setJsonErr("Too large.");
    const g = importJSON(json);
    if (g.nodes.length === 0) return setJsonErr("Not a valid graph (needs nodes and edges arrays).");
    setJsonErr("");
    setGraph({
      nodes: g.nodes
        .filter((n) => typeof n?.id === "string" && typeof n?.label === "string")
        // SECURITY: only a string model name survives import; it is checked again before any run (CWE-20).
        .map((n) => ({ ...n, model: typeof n.model === "string" ? n.model.slice(0, 200) : undefined }))
        .slice(0, 200),
      edges: g.edges.filter((e) => typeof e?.from === "string" && typeof e?.to === "string").slice(0, 2000),
    });
  };
  /** Asks the runtime to calculate a sweep plan. Nothing starts on this computer or on a peer. */
  const planSweep = async () => {
    setPlanErr("");
    const r = await bridge.runtime.call<Plan>("sweepPlan", { total_model_b: totalB, context_tokens: 1_000_000_000 });
    if (r.ok) setPlan(r.data as Plan);
    else setPlanErr("Plan failed – add at least one online peer in Runtime → Peers.");
  };

  return (
    <Page title="Swarm & Graph" description="Turn the peer swarm on or off, design the sliced-swarm topology, review peers and plan a distributed sweep.">
      <PeerSwarm />
      <CommunityShare />
      <BenchPick />
      <ShareCompute />
      <ProviderCapacityCard />
      <NetworkTrainingCard />
      <Card
        title="Topology"
        subtitle={`${graph.nodes.length} nodes · ${graph.edges.length} edges`}
        actions={acyclic ? <Badge tone="ok">Acyclic</Badge> : <Badge tone="danger">Cycle detected</Badge>}
      >
        {!acyclic ? <Callout tone="danger">The graph contains a cycle; a swarm schedule needs a DAG.</Callout> : null}
        <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Swarm topology graph" width="100%" height={H}>
          <defs>
            <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M0,0 L10,5 L0,10 z" fill="var(--text-muted, currentColor)" />
            </marker>
          </defs>
          {graph.edges.map((e) => {
            const a = pos[e.from];
            const b = pos[e.to];
            if (!a || !b) return null;
            return <line key={`${e.from}>${e.to}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="var(--text-muted, currentColor)" strokeWidth={1.5} markerEnd="url(#arrow)" />;
          })}
          {graph.nodes.map((n) => (
            <g key={n.id}>
              <circle cx={pos[n.id].x} cy={pos[n.id].y} r={22} fill="var(--surface, transparent)" stroke="var(--accent, currentColor)" strokeWidth={2} />
              <text x={pos[n.id].x} y={pos[n.id].y + 38} textAnchor="middle" fontSize={12} fill="currentColor">
                {n.kind ? `${n.label} (${n.kind})` : n.label}
              </text>
            </g>
          ))}
        </svg>
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <Input aria-label="New node label" placeholder="Node label" value={label} onChange={(e) => setLabel(e.target.value)} />
          <Button variant="primary" icon="plus" onClick={onAdd}>Add node</Button>
          <Button onClick={importPeers} disabled={!peers || peers.length === 0}>Add runtime peers</Button>
          <Button variant="danger" onClick={() => setGraph(emptyGraph)} disabled={graph.nodes.length === 0}>Clear</Button>
        </div>
        <div className="row" style={{ gap: 8, flexWrap: "wrap", marginTop: 8 }}>
          <Select aria-label="From node" value={from} onChange={(e) => setFrom(e.target.value)} options={[{ value: "", label: "From…" }, ...options]} />
          <Select aria-label="To node" value={to} onChange={(e) => setTo(e.target.value)} options={[{ value: "", label: "To…" }, ...options]} />
          <Button disabled={!from || !to || from === to} onClick={() => setGraph((g) => connect(g, from, to))}>Connect</Button>
          <Button disabled={!from || !to} onClick={() => setGraph((g) => disconnect(g, from, to))}>Disconnect</Button>
          <Button variant="ghost" disabled={!from} onClick={() => { setGraph((g) => removeNode(g, from)); setFrom(""); }}>Remove “from” node</Button>
        </div>
        <div className="row" style={{ gap: 8, flexWrap: "wrap", marginTop: 8 }}>
          <Button onClick={() => addKind("router")} disabled={graph.nodes.some((n) => n.kind === "router")}>Add router</Button>
          <Button onClick={() => addKind("cluster")}>Add cluster</Button>
          <Button onClick={() => addKind("peer")}>Add peer stage</Button>
          <div style={{ minWidth: 260, flex: "1 1 260px" }}>
            <ModelPicker
              ariaLabel="Router model file"
              value={routerModel}
              onChange={setModelOnRouter}
              specs={localModels}
              allowEmpty
              emptyLabel="Pick a router model…"
              placeholder="Router model (.gguf in models folder)"
            />
          </div>
        </div>
        <Field label="Message for a graph run" htmlFor="swarm-graph-prompt">
          <TextArea id="swarm-graph-prompt" rows={2} value={graphPrompt} onChange={(e) => setGraphPrompt(e.target.value)} />
        </Field>
        <Button variant="primary" disabled={!!graphProblem || graphBusy} onClick={() => void runGraph()}>{graphBusy ? "Running…" : "Run graph"}</Button>
        {graphProblem && graphPrompt ? <Callout tone="warn">{graphProblem}</Callout> : null}
        {graphErr ? <Callout tone="danger">{graphErr}</Callout> : null}
        {graphOut ? (
          <>
            <KeyValues items={[["Stages", graphOut.plan.map((p) => `${p.layers[0]}–${p.layers[1]} ${p.where}`).join(", ")], ["Seconds", graphOut.seconds.toFixed(2)], ["Finish", graphOut.finish]]} />
            <pre className="mono" style={{ whiteSpace: "pre-wrap" }}>{graphOut.text}</pre>
          </>
        ) : null}
      </Card>

      <Card title="Distributed fleet" subtitle="Peers registered with the runtime">
        <TableWrap label="Swarm peers">
          <table className="table">
            <thead>
              <tr><th>Peer</th><th>Slice (B)</th><th>Concurrency (M)</th><th>Status</th></tr>
            </thead>
            <tbody>
              {(peers ?? []).map((p) => (
                <tr key={p.peer_id}>
                  <td>{p.display_name ?? p.peer_id}</td>
                  <td>{p.slice_size_b ?? "–"}</td>
                  <td>{p.concurrency_m ?? "–"}</td>
                  <td><Badge tone={p.online === false ? "warn" : "ok"}>{p.online === false ? "offline" : "online"}</Badge></td>
                </tr>
              ))}
              {peers && peers.length === 0 ? <tr><td colSpan={4}>No peers yet. Add them under Runtime.</td></tr> : null}
            </tbody>
          </table>
        </TableWrap>
      </Card>

      <Card title="Plan a sliced swarm" subtitle="Works out how the online peers would share a model of this size. It is a calculation: no model is loaded and no peer starts work.">
        <Field label="Total model size (B parameters)" htmlFor="swarm-total">
          <NumberInput id="swarm-total" type="number" min={1} max={100000} value={totalB} onChange={(e) => setTotalB(Math.max(1, Number(e.target.value) || 1))} />
        </Field>
        <Button variant="primary" onClick={() => void planSweep()}>Plan sweep</Button>
        {planErr ? <Callout tone="warn">{planErr}</Callout> : null}
        {plan ? (
          <>
            <div className="grid cols-4" style={{ marginTop: 12 }}>
              <Stat label="Online peers" value={plan.online_peers_count} icon="graph" />
              <Stat label="Wave capacity (B)" value={plan.aggregate_wave_capacity_b} icon="layers" />
              <Stat label="Waves required" value={plan.network_waves_required} icon="cpu" />
              <Stat label="Calculated speedup" value={`${plan.speedup_factor}×`} icon="zap" />
            </div>
            <KeyValues items={[["Session", plan.session_id], ["Solo steps", plan.solo_steps_without_network]]} />
          </>
        ) : null}
      </Card>

      <Card title="P2P-AI Multi-Copy Flow Traces" subtitle="Read-only stage execution traces & OS copy badges (universal, linux, windows, macos, gateway)">
        <P2pFlowTraceSection />
      </Card>

      <Card title="Import / export" subtitle="Share the topology as JSON">
        <Button onClick={() => setJson(exportJSON(graph))}>Export to box</Button>{" "}
        <Button onClick={doImport} disabled={!json.trim()}>Import from box</Button>
        <TextArea aria-label="Graph JSON" rows={8} value={json} onChange={(e) => setJson(e.target.value)} />
        {jsonErr ? <Callout tone="danger">{jsonErr}</Callout> : null}
      </Card>
    </Page>
  );
}

interface P2pFlowStage {
  stage_id: string;
  role: string;
  copies: string[];
  peer_node_id: string;
  model: string;
  status: string;
  duration_ms: number;
  prompt_tokens: number;
  completion_tokens: number;
  tool_calls_emitted: string[];
}

interface P2pFlowTrace {
  trace_id: string;
  flow_id: string;
  title: string;
  topological_order: string[];
  active_copies_union: string[];
  stages: P2pFlowStage[];
}

function P2pFlowTraceSection() {
  const bridge = useBridge();
  const [traces, setTraces] = useState<P2pFlowTrace[]>([]);
  const [busy, setBusy] = useState(false);

  const loadTraces = async () => {
    const r = await bridge.runtime.call<{ traces?: P2pFlowTrace[] }>("p2pFlowTraces");
    if (r.ok && Array.isArray(r.data?.traces)) setTraces(r.data.traces);
  };

  useEffect(() => {
    void loadTraces();
  }, [bridge]);

  const validateSampleFlow = async () => {
    setBusy(true);
    await bridge.runtime.call("p2pFlowValidate", {
      flow: {
        flow_id: "cross-platform-build-verify",
        title: "Edit Universal -> Build Linux & Windows -> Verdict",
        nodes: [
          { id: "edit", role: "editor", copies: ["universal"] },
          { id: "test_linux", role: "tester", copies: ["linux"] },
          { id: "test_win", role: "tester", copies: ["windows"] },
          { id: "verdict", role: "arbiter", copies: ["universal"], join_mode: "collect", project_jsonpath: "$.result.passed" },
        ],
        edges: [
          { from: "edit", to: "test_linux" },
          { from: "edit", to: "test_win" },
          { from: "test_linux", to: "verdict" },
          { from: "test_win", to: "verdict" },
        ],
      },
      stages: [
        { stage_id: "edit", role: "editor", copies: ["universal"], peer_node_id: "local-node", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 640, prompt_tokens: 310, completion_tokens: 95, tool_calls_emitted: ["universal.filesystem.write_file"] },
        { stage_id: "test_linux", role: "tester", copies: ["linux"], peer_node_id: "peer-linux-01", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 1180, prompt_tokens: 290, completion_tokens: 52, tool_calls_emitted: ["linux.build.run"] },
        { stage_id: "test_win", role: "tester", copies: ["windows"], peer_node_id: "peer-win-02", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 1420, prompt_tokens: 290, completion_tokens: 58, tool_calls_emitted: ["windows.build.run"] },
        { stage_id: "verdict", role: "arbiter", copies: ["universal"], peer_node_id: "local-node", model: "qwen2.5-coder:7b", status: "ok", duration_ms: 340, prompt_tokens: 410, completion_tokens: 40, tool_calls_emitted: [] },
      ],
    });
    await loadTraces();
    setBusy(false);
  };

  return (
    <div className="stack">
      <div className="row" style={{ gap: 8 }}>
        <Button size="sm" icon="refresh" onClick={() => void loadTraces()}>Refresh traces</Button>
        <Button size="sm" variant="primary" busy={busy} onClick={() => void validateSampleFlow()}>Validate cross-platform DAG</Button>
      </div>
      {traces.length === 0 ? (
        <div className="muted small">No P2P flow traces recorded yet. Validate a flow DAG to inspect per-stage copy isolation.</div>
      ) : (
        traces.map((tr) => (
          <div key={tr.trace_id} className="card flat" style={{ padding: 12 }}>
            <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
              <strong>{tr.title}</strong>
              <span className="small muted">Order: {tr.topological_order.join(" → ")}</span>
              <span style={{ flex: 1 }} />
              {tr.active_copies_union.map((cp) => (
                <Badge key={cp} tone="accent">{cp}</Badge>
              ))}
            </div>
            <TableWrap label={`Flow stages for ${tr.flow_id}`}>
              <table className="table">
                <thead>
                  <tr><th>Stage</th><th>Copies</th><th>Peer</th><th>Tokens</th><th>Latency</th><th>OS-Prefixed Tool Calls</th></tr>
                </thead>
                <tbody>
                  {tr.stages.map((st) => (
                    <tr key={st.stage_id}>
                      <td><strong>{st.stage_id}</strong> <span className="muted small">({st.role})</span></td>
                      <td>{st.copies.map((c) => <Badge key={c} tone="info">{c}</Badge>)}</td>
                      <td className="small">{st.peer_node_id}</td>
                      <td className="num small">{st.prompt_tokens + st.completion_tokens}</td>
                      <td className="num small">{st.duration_ms} ms</td>
                      <td className="small">{st.tool_calls_emitted.length ? st.tool_calls_emitted.join(", ") : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          </div>
        ))
      )}
    </div>
  );
}

export default SwarmView;
