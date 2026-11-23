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

type Tab = 'overview' | 'models' | 'graph' | 'chat' | 'fit' | 'docs';
type NodeType = 'source' | 'router' | 'cluster' | 'convert' | 'runtime' | 'sink';
type WikiMode = 'simplified' | 'depth';

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'models', label: 'Models' },
  { id: 'graph', label: 'Swarm graph' },
  { id: 'chat', label: 'Chat & Tools' },
  { id: 'fit', label: 'Fit & Settings' },
  { id: 'docs', label: 'Wiki & API Docs' },
];

const WIKI_TOPICS = [
  {
    id: 'fourth-mode-nxm',
    title: 'Fourth Model Mode (.nxm v2 & SafeTensors-NX)',
    simplified: 'Runs any huge AI model in tiny 4 KB micro-skill slices without loading everything into RAM.',
    analogy: 'Reading one chapter from an indexed library instead of stacking every book on your desk.',
    bullets: ['Zero-copy 4 KB Cell-Major alignment.', 'Dual-transposed down_proj columns eliminate page thrash.', 'Works cleanly for 3B, 70B, 600B, and 5.00T+ models.'],
    depth: '8-segment .nxm v2 container + SafeTensors-NX polyglot headers; ZBS 1.35-bit codec and Neural RAID XOR parity.',
    example: 'POST /v1/nexus/slices/configure {"total_model_b":600,"core_trunk_b":0.5,"slice_size_b":1.0,"concurrency_m":4}',
  },
  {
    id: 'distributed-5t-swarm',
    title: 'Distributed 5.00T+ Parallel Swarm & Extra-Run Scheduler',
    simplified: 'Pools 1,250 ordinary devices running 4x1B slices (~734 MB RAM each) to finish a 5.00T model in 1 wave.',
    analogy: 'An orchestra playing movements in parallel rather than one musician playing every instrument sequentially.',
    bullets: ['Balanced extra_runs_needed when devices differ in capacity.', 'Automatically re-shards during live model growth (5.00T -> 5.50T).', 'Exchanges < 4 KB NXLP binary packets cleanly.'],
    depth: 'DistributedSwarmCoordinator computes C_wave = sum(M_i * B_i), P_deficit, and per-node disjoint slice batches + PoC receipt.',
    example: 'POST /v1/nexus/distributed/cluster/configure  &  POST /v1/nexus/distributed/prompt/execute',
  },
  {
    id: 'configurable-safeguards',
    title: 'Configurable Domain Safeguards & Authorized Pentest Lab Mode',
    simplified: '12 toggleable domain switches with summaries, descriptions & ON/OFF examples (plus Authorized Pentest Lab Mode scoped to 127.0.0.1/8 & ./lab) and 1 locked sandbox core.',
    analogy: 'Workshop circuit breakers: unlock the pentest bay for local tests while fire sprinklers and grounded outlets stay armed.',
    bullets: ['Inspect summaries and When-ON/When-OFF examples beside every toggle.', '4 OSS profiles: standard_safe, authorized_pentest_lab, strict_airgap, autonomous_research_sandbox.', 'Immutable runtime core (configurable: false) + nxguard_<sha256> audit receipts.'],
    depth: 'SafeguardPolicyRegistry stores overrides in RuntimeAppState snapshots, failing closed on locked core toggle-off attempts.',
    example: 'POST /v1/nexus/safeguards/profile {"profile_id":"authorized_pentest_lab"}',
  },
];

const WALKTHROUGH_TUTORIALS = [
  '1. Configure 4 x 1.0B Quorum Slice Budget -> POST /v1/nexus/slices/configure (~734.6 MiB RAM)',
  '2. Run Scale-Agnostic Exhaustive Sweep (3B to 5.00T+) -> POST /v1/nexus/sweeps/start',
  '3. Orchestrate 5.00T Parallel Swarm -> POST /v1/nexus/distributed/cluster/configure (1,250 peers)',
  '4. Inspect Middleware Airlock & Tool Firewall -> POST /nexus/airlock/ingest & /nexus/tools/execute',
  '5. Configure Domain Safeguards & Authorized Pentest Lab -> POST /v1/nexus/safeguards/profile',
];

const API_QUICK_REF = [
  { family: 'slicer', method: 'POST', path: '/v1/nexus/slices/configure', summary: 'Configure M x #B Shared-Trunk slices.' },
  { family: 'growth', method: 'POST', path: '/v1/nexus/grow/determined-size', summary: 'Compute live determined model scale (#B / #T).' },
  { family: 'swarm', method: 'POST', path: '/v1/nexus/distributed/cluster/configure', summary: 'Create 5.00T distributed slice swarm.' },
  { family: 'cognitive', method: 'POST', path: '/nexus/airlock/ingest', summary: 'Archive >250-token payload into SQLite Airlock.' },
  { family: 'safeguards', method: 'GET', path: '/v1/nexus/safeguards', summary: 'List all 13 safeguards w/ summaries, descriptions & audit log.' },
  { family: 'safeguards', method: 'POST', path: '/v1/nexus/safeguards/profile', summary: 'Switch profile (e.g. authorized_pentest_lab).' },
  { family: 'safeguards', method: 'POST', path: '/v1/nexus/safeguards/toggle', summary: 'Toggle domain safeguard ON/OFF + scope_allowlist.' },
  { family: 'safeguards', method: 'POST', path: '/v1/nexus/safeguards/evaluate', summary: 'Dry-run evaluate action + emit nxguard_* receipt.' },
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
  const [chatHistory, setChatHistory] = useState<Array<{ role: string; content: string }>>([]);
  const [chatOut, setChatOut] = useState('—');
  const [toolName, setToolName] = useState('math:calculate');
  const [toolArgs, setToolArgs] = useState('{"expression":"6 * 7"}');
  const [toolOut, setToolOut] = useState('—');
  const [airlockText, setAirlockText] = useState('');

  // Proxy Start & Fourth Mode Fit Calculator & Diagnostics
  const [proxyPort, setProxyPort] = useState(11435);
  const [mockOllama, setMockOllama] = useState(false);
  const [fitModelB, setFitModelB] = useState(600);
  const [fitSliceB, setFitSliceB] = useState(1.0);
  const [fitConcurrencyM, setFitConcurrencyM] = useState(4);
  const [fitHostGb, setFitHostGb] = useState(16);
  const [diagOut, setDiagOut] = useState<string>('Click "Safe Diagnostic Summary" to generate.');

  // Wiki & API Docs
  const [wikiTopicId, setWikiTopicId] = useState(WIKI_TOPICS[0].id);
  const [wikiMode, setWikiMode] = useState<WikiMode>('simplified');
  const [apiFamily, setApiFamily] = useState('all');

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
    return res;
  };

  const activeTopic = WIKI_TOPICS.find((t) => t.id === wikiTopicId) || WIKI_TOPICS[0];
  const filteredApis = API_QUICK_REF.filter((a) => apiFamily === 'all' || a.family === apiFamily);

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
            <div className="row wrap">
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
              <button type="button" className="btn small" onClick={() => void invokeProxyAction('openaiModels')}>
                Models /v1/models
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
            <div className="row wrap">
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
            <div className="row wrap">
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
            <h2>Chat &amp; Tool Sandbox ({chatHistory.length} turns)</h2>
            <div className="row wrap">
              <input type="text" value={chatModel} onChange={(e) => setChatModel(e.target.value)} />
              <input
                type="text"
                className="grow"
                value={chatInput}
                placeholder="Ask the proxied model..."
                onChange={(e) => setChatInput(e.target.value)}
              />
              <button
                type="button"
                className="btn primary small"
                onClick={() => {
                  const next = [...chatHistory, { role: 'user', content: chatInput || 'hello' }];
                  setChatHistory(next);
                  void invokeProxyAction(
                    'chat',
                    { model: chatModel, messages: next, stream: false },
                    (txt) => {
                      setChatOut(txt);
                      try {
                        const parsed = JSON.parse(txt) as { message?: { content?: string } };
                        if (parsed?.message?.content) {
                          setChatHistory((h) => [...h, { role: 'assistant', content: String(parsed.message?.content) }]);
                        }
                      } catch {
                        // ignore raw response
                      }
                    },
                  );
                }}
              >
                POST /api/chat
              </button>
              <button
                type="button"
                className="btn small"
                onClick={() =>
                  void invokeProxyAction(
                    'generate',
                    { model: chatModel, prompt: chatInput || 'hello', stream: false },
                    setChatOut,
                  )
                }
              >
                POST /api/generate
              </button>
              <button
                type="button"
                className="btn small"
                onClick={() => {
                  setChatHistory([]);
                  setChatOut('Thread cleared.');
                }}
              >
                Clear Thread
              </button>
            </div>
            <pre className="out">{chatOut}</pre>

            <h3>Execute Tool &amp; Data Airlock Ingest</h3>
            <div className="row wrap">
              <input type="text" value={toolName} onChange={(e) => setToolName(e.target.value)} />
              <input type="text" className="grow" value={toolArgs} onChange={(e) => setToolArgs(e.target.value)} />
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
            <div className="row wrap" style={{ marginTop: '0.5rem' }}>
              <input
                type="text"
                className="grow"
                value={airlockText}
                placeholder="Paste >250-token payload for Data Airlock archive..."
                onChange={(e) => setAirlockText(e.target.value)}
              />
              <button
                type="button"
                className="btn small"
                onClick={() =>
                  void invokeProxyAction(
                    'airlockIngest',
                    { tool_name: toolName || 'fs.read', payload: airlockText || '{"sample":"airlock"}' },
                    setToolOut,
                  )
                }
              >
                POST /nexus/airlock/ingest
              </button>
            </div>
            <pre className="out">{toolOut}</pre>
          </section>
        )}

        {tab === 'fit' && (
          <section className="card">
            <h2>Fourth Mode M &times; #B Fit Calculator, Proxy Config &amp; Diagnostics</h2>
            <div className="row wrap">
              <label>
                Port <input type="number" value={proxyPort} onChange={(e) => setProxyPort(Number(e.target.value) || 11435)} />
              </label>
              <label>
                <input type="checkbox" checked={mockOllama} onChange={(e) => setMockOllama(e.target.checked)} />
                Mock Ollama mode
              </label>
              <button
                type="button"
                className="btn small"
                onClick={() => {
                  const safeSummary = {
                    endpoint: health.base_url || 'http://127.0.0.1:11435',
                    proxy_status: health.status,
                    discovered_models: models.length,
                    total_bytes: totals.bytes,
                    graph_nodes: graphSnap?.graph.nodes.length || 0,
                    fit_verdict: fitReport.verdict,
                    note: 'Secret-free loopback summary; environment variables excluded.',
                  };
                  setDiagOut(JSON.stringify(safeSummary, null, 2));
                }}
              >
                Safe Diagnostic Summary
              </button>
            </div>
            <div className="row wrap" style={{ marginTop: '0.5rem' }}>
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
            <pre className="out">{diagOut}</pre>
          </section>
        )}

        {tab === 'docs' && (
          <div className="grid2">
            <section className="card">
              <h2>Offline Dual-Mode Knowledge Wiki</h2>
              <div className="row wrap">
                <select className="grow" value={wikiTopicId} onChange={(e) => setWikiTopicId(e.target.value)}>
                  {WIKI_TOPICS.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.title}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className={wikiMode === 'simplified' ? 'btn primary small' : 'btn small'}
                  onClick={() => setWikiMode('simplified')}
                >
                  Simplified
                </button>
                <button
                  type="button"
                  className={wikiMode === 'depth' ? 'btn primary small' : 'btn small'}
                  onClick={() => setWikiMode('depth')}
                >
                  In-Depth
                </button>
              </div>
              <div className="docs-box">
                <h3>{activeTopic.title}</h3>
                {wikiMode === 'simplified' ? (
                  <>
                    <p>{activeTopic.simplified}</p>
                    <p className="docs-callout">Analogy: {activeTopic.analogy}</p>
                    <ul className="docs-bullets">
                      {activeTopic.bullets.map((b) => (
                        <li key={b}>{b}</li>
                      ))}
                    </ul>
                  </>
                ) : (
                  <p>{activeTopic.depth}</p>
                )}
                <pre className="out">{activeTopic.example}</pre>
              </div>
            </section>

            <section className="card">
              <h2>Guided Walkthroughs &amp; API Reference</h2>
              <ul className="docs-bullets">
                {WALKTHROUGH_TUTORIALS.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
              <div className="row" style={{ marginTop: '0.6rem' }}>
                <span className="meta">Filter API Family</span>
                <select value={apiFamily} onChange={(e) => setApiFamily(e.target.value)}>
                  <option value="all">All endpoint families</option>
                  <option value="slicer">Elastic Slicer</option>
                  <option value="growth">Self-Growth &amp; Size</option>
                  <option value="swarm">Distributed 5.00T Swarm</option>
                  <option value="cognitive">Airlock &amp; Track 1</option>
                  <option value="safeguards">Configurable Safeguards</option>
                </select>
              </div>
              <ul className="list">
                {filteredApis.map((ep) => (
                  <li key={ep.path} className="row-item">
                    <div className="row-main">
                      <span className="badge teal">{ep.method}</span>{' '}
                      <span className="mono">{ep.path}</span>
                    </div>
                    <div className="meta">{ep.summary}</div>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
