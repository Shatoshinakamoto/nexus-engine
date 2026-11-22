/**
 * File: desktop/rust/frontend/src/App.tsx
 * Purpose: Full React shell for the Tauri Command Center providing Overview,
 *          Models (+ pull planner), Swarm Graph editor, Chat & Tools, and
 *          Fourth Mode M x #B Fit Calculator wired to the Rust backend.
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  api,
  formatBytes,
  type ModelFile,
  type ModelSource,
  type PullPlan,
  type SwarmGraphSnapshot,
} from './api';

type Tab = 'overview' | 'models' | 'graph' | 'chat' | 'fit';
type NodeType = 'source' | 'router' | 'cluster' | 'convert' | 'runtime' | 'sink';

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'models', label: 'Models' },
  { id: 'graph', label: 'Swarm graph' },
  { id: 'chat', label: 'Chat & Tools' },
  { id: 'fit', label: 'Fit & Settings' },
];

export default function App() {
  const [tab, setTab] = useState<Tab>('overview');
  const [health, setHealth] = useState<{ status: string; supervised: boolean; base_url?: string }>({
    status: 'unknown',
    supervised: false,
  });
  const [stateOut, setStateOut] = useState<string>('—');

  // Models + Pull Planner
  const [models, setModels] = useState<ModelFile[]>([]);
  const [customRoots, setCustomRoots] = useState<string>('');
  const [scanning, setScanning] = useState(false);
  const [sources, setSources] = useState<ModelSource[]>([]);
  const [planSource, setPlanSource] = useState('ollama');
  const [planRef, setPlanRef] = useState('llama3.2:3b');
  const [planTarget, setPlanTarget] = useState('nexus-ternary');
  const [pullPlan, setPullPlan] = useState<PullPlan | null>(null);

  // Swarm Graph
  const [graphSnap, setGraphSnap] = useState<SwarmGraphSnapshot | null>(null);
  const [selectedNodeType, setSelectedNodeType] = useState<NodeType>('source');
  const [connectFrom, setConnectFrom] = useState('');
  const [connectTo, setConnectTo] = useState('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  // Chat & Tool Sandbox
  const [chatModel, setChatModel] = useState('llama3.2');
  const [chatInput, setChatInput] = useState('');
  const [chatOut, setChatOut] = useState('—');
  const [toolName, setToolName] = useState('math:calculate');
  const [toolArgs, setToolArgs] = useState('{"expression":"6 * 7"}');
  const [toolOut, setToolOut] = useState('—');

  // Proxy Start & Fourth Mode Fit Calculator
  const [proxyPort, setProxyPort] = useState(11435);
  const [mockOllama, setMockOllama] = useState(false);
  const [fitModelB, setFitModelB] = useState(600);
  const [fitSliceB, setFitSliceB] = useState(1.0);
  const [fitConcurrencyM, setFitConcurrencyM] = useState(4);
  const [fitHostGb, setFitHostGb] = useState(16);

  const [error, setError] = useState<string | null>(null);

  const refreshHealth = useCallback(async () => {
    try {
      const h = await api.health();
      setHealth(h);
    } catch {
      setHealth({ status: 'unavailable', supervised: false });
    }
  }, []);

  const scan = useCallback(async () => {
    setScanning(true);
    setError(null);
    try {
      const parsedRoots = customRoots
        .split(/[,;]+/)
        .map((r) => r.trim())
        .filter(Boolean);
      setModels(await api.scanModels(parsedRoots.length ? parsedRoots : undefined));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setScanning(false);
    }
  }, [customRoots]);

  const refreshGraph = useCallback(async (reload = false) => {
    try {
      const snap = await api.graphGet(reload);
      setGraphSnap(snap);
      if (snap.graph.nodes.length > 0) {
        setConnectFrom((prev) => prev || snap.graph.nodes[0].id);
        setConnectTo((prev) => prev || snap.graph.nodes[Math.min(1, snap.graph.nodes.length - 1)].id);
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
    void scan();
    void api.catalogSources().then(setSources).catch(() => {});
    void refreshGraph(false);
  }, [refreshHealth, scan, refreshGraph]);

  const totals = useMemo(() => {
    const bytes = models.reduce((sum, model) => sum + model.bytes, 0);
    const convertible = models.filter((model) => model.convertible).length;
    return { count: models.length, bytes, convertible };
  }, [models]);

  const fitReport = useMemo(() => {
    const modelB = Math.max(0.1, Number(fitModelB) || 600);
    const sliceB = Math.max(0.05, Number(fitSliceB) || 1.0);
    const m = Math.max(1, Math.floor(Number(fitConcurrencyM) || 4));
    const hostGb = Math.max(1, Number(fitHostGb) || 16);
    const coreB = Math.min(modelB, Math.min(0.5, sliceB * 0.5));
    const deltaB = Math.max(sliceB - coreB, 0.025);
    const bytesPerB = (2.25 / 8) * 1e9;
    const activeMb = Number(((coreB * bytesPerB + m * deltaB * bytesPerB) / (1024 * 1024) + m * 16.0).toFixed(1));
    const totalSlices = Math.ceil(modelB / sliceB);
    const stepsPerCycle = Math.ceil(totalSlices / m);
    const verdict = activeMb <= hostGb * 1024 * 0.85 ? 'FITS_COMFORTABLY' : 'REDUCE_M_OR_SLICE_B';
    return { modelB, sliceB, m, coreB, activeMb, totalSlices, stepsPerCycle, hostGb, verdict };
  }, [fitModelB, fitSliceB, fitConcurrencyM, fitHostGb]);

  const invokeProxyAction = async (action: string, body?: Record<string, unknown>, target?: (txt: string) => void) => {
    const res = await api.proxyCall(action, body);
    const rendered = JSON.stringify(res.ok ? res.data : { error: res.error }, null, 2);
    if (target) target(rendered);
    else setStateOut(rendered);
  };

  return (
    <div className="app">
      <header className="bar">
        <div>
          <h1>NEXUS Command Center</h1>
          <p className="mono">
            Tauri shell · {health.base_url || 'http://127.0.0.1:11435'} · proxy {health.status}
          </p>
        </div>
        <div className="row">
          <button
            type="button"
            className="btn primary"
            onClick={() =>
              void api
                .startProxy({ port: proxyPort, mock_ollama: mockOllama })
                .then(() => refreshHealth())
                .catch((e) => setError(String(e)))
            }
          >
            Start proxy
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => void api.stopProxy().then(() => refreshHealth())}
          >
            Stop
          </button>
        </div>
      </header>

      <nav className="tabs" role="tablist">
        {TABS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            role="tab"
            aria-selected={tab === entry.id}
            className={tab === entry.id ? 'tab active' : 'tab'}
            onClick={() => setTab(entry.id)}
          >
            {entry.label}
          </button>
        ))}
      </nav>

      {error && <p className="error">{error}</p>}

      <main className="view">
        {tab === 'overview' && (
          <section className="card">
            <h2>Proxy &amp; State Inspector</h2>
            <div className="row">
              <button type="button" className="btn small" onClick={() => void refreshHealth()}>
                Probe /health
              </button>
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('stateSummary')}>
                State Summary
              </button>
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('stateDetails')}>
                SQLite Details
              </button>
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('toolsList')}>
                ToolCards
              </button>
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('memoriesList')}>
                Memories
              </button>
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('failuresList')}>
                Failures
              </button>
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('ps')}>
                Running /api/ps
              </button>
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('statePrune', {})}>
                Prune WAL
              </button>
            </div>
            <pre className="out">{stateOut}</pre>
          </section>
        )}

        {tab === 'models' && (
          <section className="card">
            <div className="row">
              <h2>Local models</h2>
              <input
                type="text"
                value={customRoots}
                placeholder="Optional roots (comma-separated)..."
                onChange={(e) => setCustomRoots(e.target.value)}
              />
              <button type="button" className="btn small" onClick={() => void scan()} disabled={scanning}>
                {scanning ? 'Scanning…' : 'Scan disk'}
              </button>
            </div>
            <p className="meta">
              {totals.count} files · {formatBytes(totals.bytes)} · {totals.convertible} convertible
            </p>
            <ul className="list">
              {models.map((model) => (
                <li key={model.path} className="row-item">
                  <div className="row-main">
                    <span className="name">{model.name}</span>
                    <span className="badges">
                      <span className="badge violet">{model.format}</span>
                      <span className="badge muted">{formatBytes(model.bytes)}</span>
                      <span className="badge muted">{model.arch}</span>
                      {model.convertible && <span className="badge teal">convertible</span>}
                    </span>
                  </div>
                </li>
              ))}
              {!models.length && !scanning && <li className="empty">No model files found.</li>}
            </ul>

            <h3>Pull &amp; Conversion Planner</h3>
            <div className="row">
              <select value={planSource} onChange={(e) => setPlanSource(e.target.value)}>
                {sources.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label} ({s.status})
                  </option>
                ))}
              </select>
              <input type="text" value={planRef} onChange={(e) => setPlanRef(e.target.value)} />
              <select value={planTarget} onChange={(e) => setPlanTarget(e.target.value)}>
                <option value="nexus-ternary">nexus-ternary</option>
                <option value="nexus-gguf">nexus-gguf</option>
                <option value="nxm-v2">nxm-v2</option>
              </select>
              <button
                type="button"
                className="btn primary small"
                onClick={() =>
                  void api
                    .catalogPlan(planSource, planRef, planTarget)
                    .then(setPullPlan)
                    .catch((e) => setError(String(e)))
                }
              >
                Build Plan
              </button>
            </div>
            {pullPlan && <pre className="out">{JSON.stringify(pullPlan, null, 2)}</pre>}
          </section>
        )}

        {tab === 'graph' && (
          <section className="card">
            <h2>Swarm topology ({graphSnap?.graph.name || 'untitled'})</h2>
            <div className="row">
              <select
                value={selectedNodeType}
                onChange={(e) => setSelectedNodeType(e.target.value as NodeType)}
              >
                <option value="source">Model source</option>
                <option value="router">MoE router</option>
                <option value="cluster">Cluster shard</option>
                <option value="convert">Convert to NEXUS</option>
                <option value="runtime">Runtime</option>
                <option value="sink">OpenAI endpoint</option>
              </select>
              <button
                type="button"
                className="btn small"
                onClick={() => void api.graphApply({ kind: 'add', type: selectedNodeType }).then(setGraphSnap)}
              >
                Add node
              </button>
              <button type="button" className="btn small" onClick={() => void refreshGraph(true)}>
                Reload from disk
              </button>
              <button
                type="button"
                className="btn small"
                onClick={() => void api.graphApply({ kind: 'reset', name: 'untitled-swarm' }).then(setGraphSnap)}
              >
                Reset
              </button>
            </div>
            <div className="row">
              <select value={connectFrom} onChange={(e) => setConnectFrom(e.target.value)}>
                {(graphSnap?.graph.nodes || []).map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.id} ({n.type})
                  </option>
                ))}
              </select>
              <span>→</span>
              <select value={connectTo} onChange={(e) => setConnectTo(e.target.value)}>
                {(graphSnap?.graph.nodes || []).map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.id} ({n.type})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn small"
                onClick={() =>
                  void api.graphApply({ kind: 'connect', from: connectFrom, to: connectTo }).then(setGraphSnap)
                }
              >
                Link
              </button>
              {selectedNodeId && (
                <>
                  <button
                    type="button"
                    className="btn small"
                    onClick={() =>
                      void api.graphApply({ kind: 'unlinkNode', id: selectedNodeId }).then(setGraphSnap)
                    }
                  >
                    Unlink {selectedNodeId}
                  </button>
                  <button
                    type="button"
                    className="btn small"
                    onClick={() =>
                      void api
                        .graphApply({ kind: 'remove', id: selectedNodeId })
                        .then((snap) => {
                          setSelectedNodeId(null);
                          setGraphSnap(snap);
                        })
                    }
                  >
                    Remove {selectedNodeId}
                  </button>
                </>
              )}
            </div>
            <ul className="list">
              {(graphSnap?.graph.nodes || []).map((node) => (
                <li key={node.id} className="row-item">
                  <button
                    type="button"
                    className="btn small"
                    onClick={() => setSelectedNodeId(node.id)}
                  >
                    {node.id} · {node.label} {selectedNodeId === node.id ? '(selected)' : ''}
                  </button>
                </li>
              ))}
            </ul>
            <pre className="out">{JSON.stringify(graphSnap?.validation || {}, null, 2)}</pre>
          </section>
        )}

        {tab === 'chat' && (
          <section className="card">
            <h2>Chat &amp; Tool Sandbox</h2>
            <div className="row">
              <input type="text" value={chatModel} onChange={(e) => setChatModel(e.target.value)} />
              <input
                type="text"
                value={chatInput}
                placeholder="Ask the proxied model..."
                onChange={(e) => setChatInput(e.target.value)}
              />
              <button
                type="button"
                className="btn primary small"
                onClick={() =>
                  void invokeProxyAction(
                    'chat',
                    { model: chatModel, messages: [{ role: 'user', content: chatInput }], stream: false },
                    setChatOut,
                  )
                }
              >
                POST /api/chat
              </button>
            </div>
            <pre className="out">{chatOut}</pre>

            <h3>Execute Tool</h3>
            <div className="row">
              <input type="text" value={toolName} onChange={(e) => setToolName(e.target.value)} />
              <input type="text" value={toolArgs} onChange={(e) => setToolArgs(e.target.value)} />
              <button
                type="button"
                className="btn small"
                onClick={() => {
                  try {
                    const parsed = JSON.parse(toolArgs || '{}') as Record<string, unknown>;
                    void invokeProxyAction('executeTool', { tool_name: toolName, args: parsed }, setToolOut);
                  } catch {
                    setToolOut('Invalid JSON in arguments');
                  }
                }}
              >
                POST /nexus/tools/execute
              </button>
            </div>
            <pre className="out">{toolOut}</pre>
          </section>
        )}

        {tab === 'fit' && (
          <section className="card">
            <h2>Fourth Mode M &times; #B Fit Calculator &amp; Proxy Config</h2>
            <div className="row">
              <label>
                Port <input type="number" value={proxyPort} onChange={(e) => setProxyPort(Number(e.target.value) || 11435)} />
              </label>
              <label>
                <input type="checkbox" checked={mockOllama} onChange={(e) => setMockOllama(e.target.checked)} />
                Mock Ollama mode
              </label>
            </div>
            <div className="row">
              <label>
                Model #B <input type="number" value={fitModelB} onChange={(e) => setFitModelB(Number(e.target.value))} />
              </label>
              <label>
                Slice #B <input type="number" step="0.25" value={fitSliceB} onChange={(e) => setFitSliceB(Number(e.target.value))} />
              </label>
              <label>
                M <input type="number" value={fitConcurrencyM} onChange={(e) => setFitConcurrencyM(Number(e.target.value))} />
              </label>
              <label>
                RAM (GiB) <input type="number" value={fitHostGb} onChange={(e) => setFitHostGb(Number(e.target.value))} />
              </label>
            </div>
            <pre className="out">{JSON.stringify(fitReport, null, 2)}</pre>
          </section>
        )}
      </main>
    </div>
  );
}
