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

type Tab = 'overview' | 'models' | 'graph' | 'chat' | 'fit' | 'toolkits' | 'docs';
type NodeType = 'source' | 'router' | 'cluster' | 'convert' | 'runtime' | 'sink';
type WikiMode = 'simplified' | 'depth';
type ThemeMode = 'dark' | 'midnight' | 'emerald' | 'contrast' | 'light';
type ModelExecMode = 'standard_proxy' | 'native_nexus' | 'mamba_hybrid' | 'fourth_mode';
type AutoTier = 'low' | 'medium' | 'high' | 'ultra';
type StorageKind = 'nvme' | 'sata_ssd' | 'hdd' | 'ramdisk';

function computeTauriAutoProfile(opts: {
  mode: ModelExecMode;
  tier: AutoTier;
  ramGb: number;
  storageKind: StorageKind;
  cpuCores: number;
  hasGpu: boolean;
}) {
  const safeRamGb = Math.max(2, Number(opts.ramGb) || 16);
  const cores = Math.max(1, Math.floor(Number(opts.cpuCores) || 8));
  const tierTable: Record<AutoTier, { ramFrac: number; budget: number; airlock: number; topK: number; sliceB: number; mCap: number; ctxLen: number; chunk: number; kv: string }> = {
    low:    { ramFrac: 0.40, budget: 1024, airlock: 180, topK: 3, sliceB: 0.5, mCap: 2, ctxLen: 2048,  chunk: 128,  kv: 'int8' },
    medium: { ramFrac: 0.58, budget: 2048, airlock: 250, topK: 5, sliceB: 1.0, mCap: 4, ctxLen: 4096,  chunk: 256,  kv: 'int8' },
    high:   { ramFrac: 0.72, budget: 4096, airlock: 384, topK: 7, sliceB: 1.5, mCap: 6, ctxLen: 8192,  chunk: 512,  kv: 'fp8' },
    ultra:  { ramFrac: 0.85, budget: 8192, airlock: 512, topK: 10, sliceB: 2.0, mCap: 8, ctxLen: 16384, chunk: 1024, kv: 'fp16' },
  };
  const ioTable: Record<StorageKind, { preload: number; ioThreads: number; prefetchMb: number; label: string }> = {
    ramdisk:  { preload: 6, ioThreads: Math.min(cores, 8), prefetchMb: 256, label: 'Ramdisk / tmpfs (~12000 MB/s class est.)' },
    nvme:     { preload: 4, ioThreads: Math.min(cores, 6), prefetchMb: 128, label: 'NVMe PCIe SSD (~3500 MB/s class est.)' },
    sata_ssd: { preload: 2, ioThreads: Math.min(cores, 4), prefetchMb: 64,  label: 'SATA SSD (~520 MB/s class est.)' },
    hdd:      { preload: 1, ioThreads: 2,                    prefetchMb: 32,  label: 'Rotational HDD (~140 MB/s class est.)' },
  };
  const ts = tierTable[opts.tier];
  const io = ioTable[opts.storageKind];
  const gpuBoostM = opts.hasGpu ? 2 : 0;
  const cpuM = Math.max(1, Math.min(ts.mCap + gpuBoostM, Math.max(1, Math.floor(cores / 2))));
  const sliceB = safeRamGb <= 8 && opts.tier === 'low' ? 0.5 : ts.sliceB;

  const modeSpec: Record<ModelExecMode, { label: string; modelB: number; m: number; quant: string; budget: number; airlock: number; topK: number }> = {
    standard_proxy: { label: 'Mode 1: Standard Proxy (GGUF/Ollama)', modelB: safeRamGb >= 32 ? 32 : safeRamGb >= 16 ? 14 : 7, m: Math.min(cpuM, 4), quant: opts.tier === 'low' ? 'Q4_K_M' : opts.tier === 'ultra' ? 'Q8_0' : 'Q5_K_M', budget: ts.budget + (safeRamGb >= 32 ? 1024 : 0), airlock: ts.airlock, topK: ts.topK },
    native_nexus:   { label: 'Mode 2: Native .nexus (1.58-bit)',      modelB: safeRamGb >= 32 ? 70 : safeRamGb >= 16 ? 32 : 14, m: cpuM,                 quant: 'I2_S_1.58bit',           budget: ts.budget,                                  airlock: ts.airlock, topK: ts.topK },
    mamba_hybrid:   { label: 'Mode 3: Mamba / SSM Hybrid',            modelB: safeRamGb >= 32 ? 120 : safeRamGb >= 16 ? 70 : 14, m: cpuM,                 quant: 'I2_S_SSM_Hybrid',        budget: Math.round(ts.budget * 1.25),               airlock: Math.round(ts.airlock * 1.2), topK: Math.min(12, ts.topK + 1) },
    fourth_mode:    { label: 'Mode 4: Fourth Mode (.nxm)',            modelB: opts.tier === 'ultra' || safeRamGb >= 16 ? 600 : 70, m: cpuM,                quant: 'NXM_2.25bit_SharedTrunk', budget: Math.round(ts.budget * 1.5),               airlock: ts.airlock, topK: Math.min(12, ts.topK + 2) },
  };
  const ms = modeSpec[opts.mode];

  return {
    mode: opts.mode,
    mode_label: ms.label,
    tier: opts.tier,
    hardware_inputs: {
      host_ram_gb: safeRamGb,
      usable_budget_mb: Math.round(safeRamGb * 1024 * ts.ramFrac),
      storage_kind: opts.storageKind,
      storage_estimate: io.label,
      cpu_cores: cores,
      gpu_wgpu_enabled: opts.hasGpu,
    },
    determined_settings: {
      model_b: ms.modelB,
      slice_size_b: sliceB,
      concurrency_m: ms.m,
      quantization: ms.quant,
      context_length: ts.ctxLen,
      kv_cache_quant: ts.kv,
      prefill_chunk_size: ts.chunk,
      worker_threads: Math.max(2, Math.min(cores, Math.floor(cores * 0.85))),
      preload_ahead_slices: opts.storageKind === 'hdd' && opts.tier === 'low' ? 1 : io.preload,
      io_threads: io.ioThreads,
      prefetch_window_mb: io.prefetchMb,
      token_budget: ms.budget,
      airlock_threshold: ms.airlock,
      top_k_tools: ms.topK,
      working_memory_max_words: opts.tier === 'low' ? 280 : opts.tier === 'medium' ? 450 : opts.tier === 'high' ? 900 : 1400,
      episodic_recall_budget_tokens: opts.tier === 'low' ? 128 : opts.tier === 'medium' ? 256 : opts.tier === 'high' ? 512 : 768,
      vision_dedup_enabled: true,
    },
  };
}

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'models', label: 'Models' },
  { id: 'graph', label: 'Swarm graph' },
  { id: 'chat', label: 'Chat & Tools' },
  { id: 'fit', label: 'Fit & Settings' },
  { id: 'toolkits', label: 'Toolkits & Quorums' },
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
  {
    id: 'universal-low-ultra-auto-tuner',
    title: 'Universal Low–Ultra Auto-Run Profiles Across All 4 Model Modes',
    simplified: 'Pick Low, Medium, High, or Ultra in any of the 4 model modes to auto-tune slice budgets, context length, prefetch depth, and proxy settings from your RAM, storage speed, GPU, and CPU.',
    analogy: 'Graphics quality presets that automatically size streaming and threads to your machine while keeping every advanced dial editable.',
    bullets: ['Supports Standard Proxy, Native .nexus, Mamba/SSM Hybrid, and Fourth Mode.', 'Adapts I/O threads and prefetch lookahead to NVMe vs SATA vs HDD vs Ramdisk.', 'Pushes live tuning via /nexus/config and /v1/nexus/runtime/config without restarts.'],
    depth: 'HardwareProfile::auto_configure calculates deterministic mode x tier schedules from host telemetry and keeps developer parameters unlocked.',
    example: 'POST /v1/nexus/auto-configure {"mode":"fourth_mode","tier":"high"}',
  },
];

const WALKTHROUGH_TUTORIALS = [
  '1. Configure 4 x 1.0B Quorum Slice Budget -> POST /v1/nexus/slices/configure (~734.6 MiB RAM)',
  '2. Run Scale-Agnostic Exhaustive Sweep (3B to 5.00T+) -> POST /v1/nexus/sweeps/start',
  '3. Orchestrate 5.00T Parallel Swarm -> POST /v1/nexus/distributed/cluster/configure (1,250 peers)',
  '4. Inspect Middleware Airlock & Tool Firewall -> POST /nexus/airlock/ingest & /nexus/tools/execute',
  '5. Configure Domain Safeguards & Authorized Pentest Lab -> POST /v1/nexus/safeguards/profile',
  '6. Auto-Run Models with Low–Ultra Profiles & Live /nexus/config -> Fit & Settings tab',
];

const API_QUICK_REF = [
  { family: 'slicer', method: 'POST', path: '/v1/nexus/slices/configure', summary: 'Configure M x #B Shared-Trunk slices.' },
  { family: 'slicer', method: 'POST', path: '/v1/nexus/auto-configure', summary: 'Auto-determine Low-Ultra profile across all 4 modes.' },
  { family: 'slicer', method: 'POST', path: '/v1/nexus/runtime/config', summary: 'Hot-update Fourth Mode context, KV quant & prefetch tuning.' },
  { family: 'growth', method: 'POST', path: '/v1/nexus/grow/determined-size', summary: 'Compute live determined model scale (#B / #T).' },
  { family: 'swarm', method: 'POST', path: '/v1/nexus/distributed/cluster/configure', summary: 'Create 5.00T distributed slice swarm.' },
  { family: 'cognitive', method: 'POST', path: '/nexus/airlock/ingest', summary: 'Archive >250-token payload into SQLite Airlock.' },
  { family: 'cognitive', method: 'POST', path: '/nexus/config', summary: 'Hot-update proxy ContextPacker budget, airlock threshold, top-K & vision dedup.' },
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

  // Proxy Start, Universal Low-Ultra Auto-Tuner & Fourth Mode Fit Calculator
  const [proxyPort, setProxyPort] = useState(11435);
  const [mockOllama, setMockOllama] = useState(false);
  const [theme, setTheme] = useState<ThemeMode>('dark');
  const [autoMode, setAutoMode] = useState<ModelExecMode>('native_nexus');
  const [autoTier, setAutoTier] = useState<AutoTier>('medium');
  const [autoStorage, setAutoStorage] = useState<StorageKind>('nvme');
  const [autoCpuCores, setAutoCpuCores] = useState(8);
  const [autoGpu, setAutoGpu] = useState(false);
  const [cfgTokenBudget, setCfgTokenBudget] = useState(2048);
  const [cfgAirlockThreshold, setCfgAirlockThreshold] = useState(250);
  const [cfgTopKTools, setCfgTopKTools] = useState(5);
  const [cfgWmWords, setCfgWmWords] = useState(450);
  const [cfgEpisodicBudget, setCfgEpisodicBudget] = useState(256);
  const [cfgFailureGuard, setCfgFailureGuard] = useState(true);
  const [cfgVisionDedup, setCfgVisionDedup] = useState(true);
  const [fitModelB, setFitModelB] = useState(600);
  const [fitSliceB, setFitSliceB] = useState(1.0);
  const [fitConcurrencyM, setFitConcurrencyM] = useState(4);
  const [fitHostGb, setFitHostGb] = useState(16);
  const [autoConfigOut, setAutoConfigOut] = useState<string>('');
  const [diagOut, setDiagOut] = useState<string>('Click "Safe Diagnostic Summary" to generate.');

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  // Wiki & API Docs
  const [wikiTopicId, setWikiTopicId] = useState(WIKI_TOPICS[0].id);
  const [wikiMode, setWikiMode] = useState<WikiMode>('simplified');
  const [apiFamily, setApiFamily] = useState('all');

  // Toolkits & Custom Quorums Designer
  const [tkId, setTkId] = useState('mcp-filesystem');
  const [tkName, setTkName] = useState('Filesystem Server');
  const [tkRuntime, setTkRuntime] = useState<'npx' | 'uvx' | 'uv' | 'npm' | 'python' | 'node' | 'docker' | 'go' | 'rust' | 'binary'>('npx');
  const [tkCmd, setTkCmd] = useState('npx');
  const [tkArgs, setTkArgs] = useState('-y @modelcontextprotocol/server-filesystem .');
  const [tkList, setTkList] = useState<Array<{ id: string; name: string; runtime: string; command: string; args: string[] }>>([]);
  const [qId, setQId] = useState('security_red_team_council');
  const [qName, setQName] = useState('Security Red-Team Council');
  const [qRule, setQRule] = useState('arbiter_veto');
  const [qThreshold, setQThreshold] = useState(0.75);
  const [qAuthor, setQAuthor] = useState('@community-builder');
  const [qNotes, setQNotes] = useState('Verified multi-slice voting council ready for Community Hub PR');
  const [qRepo, setQRepo] = useState('Shatoshinakamoto/nexus-engine');
  const [qHubFilter, setQHubFilter] = useState('');
  const [qImportJson, setQImportJson] = useState('');
  const [qPubIssueUrl, setQPubIssueUrl] = useState('');
  const [qSeats, setQSeats] = useState<Array<{ id: string; role_name: string; archetype: string; weight: number; has_veto: boolean }>>([
    { id: 'red', role_name: 'Red Adversary', archetype: 'adversarial', weight: 1.0, has_veto: false },
    { id: 'blue', role_name: 'Hardening Coder', archetype: 'coder', weight: 1.2, has_veto: false },
    { id: 'arbiter', role_name: 'CISO Gate', archetype: 'verifier', weight: 1.5, has_veto: true },
  ]);
  const [quorumOut, setQuorumOut] = useState('Configure or fork seats above to export Community Quorum JSON, simulate VETO gates, or generate MCP Gateway config.');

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

  const autoProfile = useMemo(
    () =>
      computeTauriAutoProfile({
        mode: autoMode,
        tier: autoTier,
        ramGb: fitHostGb,
        storageKind: autoStorage,
        cpuCores: autoCpuCores,
        hasGpu: autoGpu,
      }),
    [autoMode, autoTier, fitHostGb, autoStorage, autoCpuCores, autoGpu]
  );

  const applyAutoProfile = () => {
    const s = autoProfile.determined_settings;
    setFitModelB(s.model_b);
    setFitSliceB(s.slice_size_b);
    setFitConcurrencyM(s.concurrency_m);
    setCfgTokenBudget(s.token_budget);
    setCfgAirlockThreshold(s.airlock_threshold);
    setCfgTopKTools(s.top_k_tools);
    setCfgWmWords(s.working_memory_max_words);
    setCfgEpisodicBudget(s.episodic_recall_budget_tokens);
    setCfgVisionDedup(s.vision_dedup_enabled);
    setAutoConfigOut(JSON.stringify(autoProfile, null, 2));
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
          <select aria-label="Theme" value={theme} onChange={(e) => setTheme(e.target.value as ThemeMode)}>
            <option value="dark">Nexus Dark</option>
            <option value="midnight">Midnight Slate</option>
            <option value="emerald">Emerald Matrix</option>
            <option value="contrast">High Contrast</option>
            <option value="light">Daylight Light</option>
          </select>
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

      {tab !== 'docs' && (
        <section className="card" style={{ marginBottom: '0.75rem', padding: '0.6rem 0.9rem' }}>
          <div className="row wrap" style={{ gap: '0.5rem', alignItems: 'center' }}>
            <label className="meta">
              Mode{' '}
              <select value={autoMode} onChange={(e) => setAutoMode(e.target.value as ModelExecMode)}>
                <option value="standard_proxy">1: Standard Proxy</option>
                <option value="native_nexus">2: Native .nexus</option>
                <option value="mamba_hybrid">3: Mamba / SSM</option>
                <option value="fourth_mode">4: Fourth Mode (.nxm)</option>
              </select>
            </label>
            {(['low', 'medium', 'high', 'ultra'] as AutoTier[]).map((t) => (
              <button
                key={t}
                type="button"
                className={autoTier === t ? 'btn primary small' : 'btn small'}
                onClick={() => {
                  setAutoTier(t);
                  const nextProf = computeTauriAutoProfile({
                    mode: autoMode,
                    tier: t,
                    ramGb: fitHostGb,
                    storageKind: autoStorage,
                    cpuCores: autoCpuCores,
                    hasGpu: autoGpu,
                  });
                  const s = nextProf.determined_settings;
                  setFitModelB(s.model_b);
                  setFitSliceB(s.slice_size_b);
                  setFitConcurrencyM(s.concurrency_m);
                  setCfgTokenBudget(s.token_budget);
                  setCfgAirlockThreshold(s.airlock_threshold);
                  setCfgTopKTools(s.top_k_tools);
                  setCfgWmWords(s.working_memory_max_words);
                  setCfgEpisodicBudget(s.episodic_recall_budget_tokens);
                  setCfgVisionDedup(s.vision_dedup_enabled);
                  setAutoConfigOut(JSON.stringify(nextProf, null, 2));
                }}
              >
                {t.toUpperCase()}
              </button>
            ))}
            <button type="button" className="btn small" onClick={applyAutoProfile}>
              Sync &amp; Apply
            </button>
            <span className="meta mono">
              {autoProfile.determined_settings.quantization} · ctx={autoProfile.determined_settings.context_length} · {autoProfile.determined_settings.worker_threads}T · {autoProfile.hardware_inputs.storage_kind.toUpperCase()}
            </span>
          </div>
        </section>
      )}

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
          <div className="grid2">
            <section className="card">
              <h2>Universal 4-Mode &times; Low–Ultra Auto-Configurator</h2>
              <div className="row wrap">
                <label>
                  Mode{' '}
                  <select value={autoMode} onChange={(e) => setAutoMode(e.target.value as ModelExecMode)}>
                    <option value="standard_proxy">1: Standard Proxy</option>
                    <option value="native_nexus">2: Native .nexus</option>
                    <option value="mamba_hybrid">3: Mamba / SSM</option>
                    <option value="fourth_mode">4: Fourth Mode (.nxm)</option>
                  </select>
                </label>
                <label>
                  Tier{' '}
                  <select value={autoTier} onChange={(e) => setAutoTier(e.target.value as AutoTier)}>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="ultra">Ultra</option>
                  </select>
                </label>
                <label>
                  Storage{' '}
                  <select value={autoStorage} onChange={(e) => setAutoStorage(e.target.value as StorageKind)}>
                    <option value="nvme">NVMe SSD</option>
                    <option value="sata_ssd">SATA SSD</option>
                    <option value="hdd">HDD</option>
                    <option value="ramdisk">Ramdisk / tmpfs</option>
                  </select>
                </label>
              </div>
              <div className="row wrap" style={{ marginTop: '0.5rem' }}>
                <label>
                  CPU Cores <input type="number" min={1} max={512} value={autoCpuCores} onChange={(e) => setAutoCpuCores(Number(e.target.value) || 8)} style={{ width: '76px' }} />
                </label>
                <label>
                  RAM (GiB) <input type="number" min={2} max={2048} value={fitHostGb} onChange={(e) => setFitHostGb(Number(e.target.value) || 16)} style={{ width: '76px' }} />
                </label>
                <label>
                  <input type="checkbox" checked={autoGpu} onChange={(e) => setAutoGpu(e.target.checked)} />
                  GPU / WGPU
                </label>
                <button type="button" className="btn primary small" onClick={applyAutoProfile}>
                  Auto-Configure &amp; Apply
                </button>
              </div>
              <div className="row wrap" style={{ marginTop: '0.6rem' }}>
                <label>
                  Budget <input type="number" value={cfgTokenBudget} onChange={(e) => setCfgTokenBudget(Number(e.target.value) || 2048)} style={{ width: '84px' }} />
                </label>
                <label>
                  Airlock <input type="number" value={cfgAirlockThreshold} onChange={(e) => setCfgAirlockThreshold(Number(e.target.value) || 250)} style={{ width: '76px' }} />
                </label>
                <label>
                  Top-K <input type="number" value={cfgTopKTools} onChange={(e) => setCfgTopKTools(Number(e.target.value) || 5)} style={{ width: '64px' }} />
                </label>
                <label>
                  WM Words <input type="number" value={cfgWmWords} onChange={(e) => setCfgWmWords(Number(e.target.value) || 450)} style={{ width: '76px' }} />
                </label>
                <label>
                  Episodic (tok) <input type="number" value={cfgEpisodicBudget} onChange={(e) => setCfgEpisodicBudget(Number(e.target.value) || 256)} style={{ width: '76px' }} />
                </label>
                <label>
                  <input type="checkbox" checked={cfgFailureGuard} onChange={(e) => setCfgFailureGuard(e.target.checked)} />
                  Failure Guard
                </label>
                <label>
                  <input type="checkbox" checked={cfgVisionDedup} onChange={(e) => setCfgVisionDedup(e.target.checked)} />
                  Vision Dedup
                </label>
                <button
                  type="button"
                  className="btn small"
                  onClick={() =>
                    void invokeProxyAction(
                      'configPost',
                      {
                        token_budget: cfgTokenBudget,
                        airlock_threshold: cfgAirlockThreshold,
                        top_k_tools: cfgTopKTools,
                        working_memory_max_words: cfgWmWords,
                        episodic_recall_budget_tokens: cfgEpisodicBudget,
                        failure_loop_guard: cfgFailureGuard,
                        vision_dedup_enabled: cfgVisionDedup,
                        active_model_mode: autoMode,
                        quality_tier: autoTier,
                      },
                      setAutoConfigOut
                    ).catch((e) => setError(String(e)))
                  }
                >
                  Push /nexus/config
                </button>
                <button
                  type="button"
                  className="btn small"
                  onClick={() => {
                    setAutoMode('native_nexus');
                    setAutoTier('medium');
                    setCfgTokenBudget(2048);
                    setCfgAirlockThreshold(250);
                    setCfgTopKTools(5);
                    setCfgWmWords(450);
                    setCfgEpisodicBudget(256);
                    setCfgFailureGuard(true);
                    setCfgVisionDedup(true);
                    void invokeProxyAction('configReset', {}, setAutoConfigOut).catch((e) => setError(String(e)));
                  }}
                >
                  Reset /nexus/config
                </button>
              </div>
              <pre className="out">{autoConfigOut || JSON.stringify(autoProfile, null, 2)}</pre>
            </section>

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
                      theme,
                      auto_mode: autoMode,
                      auto_tier: autoTier,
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
          </div>
        )}

        {tab === 'toolkits' && (
          <div className="grid2">
            <section className="card">
              <h2>Multi-Runtime MCP Toolkit Builder</h2>
              <div className="row wrap">
                <label>
                  ID <input type="text" value={tkId} onChange={(e) => setTkId(e.target.value)} />
                </label>
                <label>
                  Name <input type="text" value={tkName} onChange={(e) => setTkName(e.target.value)} />
                </label>
                <label>
                  Runtime
                  <select
                    value={tkRuntime}
                    onChange={(e) => {
                      const rt = e.target.value as typeof tkRuntime;
                      setTkRuntime(rt);
                      const defCmd: Record<string, string> = { npx: 'npx', uvx: 'uvx', uv: 'uv', npm: 'npm', python: 'python3', node: 'node', docker: 'docker', go: 'go', rust: 'cargo', binary: tkId };
                      setTkCmd(defCmd[rt] ?? tkId);
                    }}
                  >
                    <option value="npx">npx</option>
                    <option value="uvx">uvx</option>
                    <option value="uv">uv</option>
                    <option value="npm">npm</option>
                    <option value="python">python</option>
                    <option value="node">node</option>
                    <option value="docker">docker</option>
                    <option value="go">go</option>
                    <option value="rust">rust</option>
                    <option value="binary">binary</option>
                  </select>
                </label>
                <label>
                  Cmd <input type="text" value={tkCmd} onChange={(e) => setTkCmd(e.target.value)} />
                </label>
                <label className="grow">
                  Args <input type="text" value={tkArgs} onChange={(e) => setTkArgs(e.target.value)} />
                </label>
              </div>
              <div className="row" style={{ marginTop: '0.5rem' }}>
                <button
                  type="button"
                  className="btn primary small"
                  onClick={() => {
                    if (/[;|&`$\r\n\0<>]/.test(tkCmd) || /[;|&`$\r\n\0<>]/.test(tkArgs)) {
                      setQuorumOut('Security rejection (CWE-78): shell metacharacters are forbidden in MCP commands/args.');
                      return;
                    }
                    const next = { id: tkId.trim(), name: tkName.trim(), runtime: tkRuntime, command: tkCmd.trim(), args: tkArgs.trim().split(/\s+/).filter(Boolean) };
                    const updated = [...tkList.filter((t) => t.id !== next.id), next];
                    setTkList(updated);
                    setQuorumOut(JSON.stringify({ NEXUS_MCP_SERVERS: updated.map((t) => ({ name: t.id, options: { type: 'stdio', command: t.command, args: t.args } })) }, null, 2));
                  }}
                >
                  + Add &amp; Export Gateway JSON
                </button>
              </div>
              <ul className="list">
                {tkList.map((tk) => (
                  <li key={tk.id} className="row-item">
                    <div className="row-main">
                      <span className="badge teal">{tk.runtime}</span> <span className="mono">{tk.id}</span>
                    </div>
                    <div className="meta mono">$ {tk.command} {tk.args.join(' ')}</div>
                  </li>
                ))}
              </ul>
            </section>

            <section className="card">
              <h2>Community Quorums Hub &amp; Custom Designer</h2>
              <div className="row wrap">
                <input
                  type="text"
                  className="grow"
                  placeholder="Filter community presets (appsec, coding, research)…"
                  value={qHubFilter}
                  onChange={(e) => setQHubFilter(e.target.value)}
                />
                {[
                  { id: 'security_red_team_council', name: 'Security Red-Team Council', rule: 'arbiter_veto', th: 0.75, author: '@sec-community', tags: 'appsec pentest' },
                  { id: 'community_appsec_audit_triad', name: 'Community AppSec Audit Triad', rule: 'arbiter_veto', th: 0.72, author: '@appsec-guild', tags: 'appsec audit' },
                  { id: 'community_polyglot_architect_ring', name: 'Polyglot Architect Ring', rule: 'weighted_consensus', th: 0.7, author: '@systems-builders', tags: 'architecture coding' },
                ]
                  .filter((p) => !qHubFilter.trim() || `${p.id} ${p.name} ${p.author} ${p.tags}`.toLowerCase().includes(qHubFilter.trim().toLowerCase()))
                  .map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      className="btn small"
                      onClick={() => {
                        setQId(preset.id);
                        setQName(preset.name);
                        setQRule(preset.rule);
                        setQThreshold(preset.th);
                        setQAuthor(preset.author);
                        setQuorumOut(`Loaded community quorum '${preset.name}' (${preset.author}).`);
                      }}
                    >
                      {preset.name}
                    </button>
                  ))}
              </div>
              <div className="row wrap" style={{ marginTop: '0.5rem' }}>
                <label>
                  Slug <input type="text" value={qId} onChange={(e) => setQId(e.target.value)} />
                </label>
                <label>
                  Name <input type="text" value={qName} onChange={(e) => setQName(e.target.value)} />
                </label>
                <label>
                  Author <input type="text" value={qAuthor} onChange={(e) => setQAuthor(e.target.value)} />
                </label>
                <label>
                  Rule
                  <select value={qRule} onChange={(e) => setQRule(e.target.value)}>
                    <option value="arbiter_veto">arbiter_veto</option>
                    <option value="weighted_consensus">weighted_consensus</option>
                    <option value="supermajority">supermajority</option>
                    <option value="majority">majority</option>
                    <option value="unanimous">unanimous</option>
                    <option value="parallel_sweep">parallel_sweep</option>
                  </select>
                </label>
                <label>
                  Threshold <input type="number" step="0.05" min="0.1" max="1" value={qThreshold} onChange={(e) => setQThreshold(Number(e.target.value))} />
                </label>
              </div>
              <div className="row wrap" style={{ marginTop: '0.5rem' }}>
                <input
                  type="text"
                  value={qRepo}
                  onChange={(e) => setQRepo(e.target.value)}
                  placeholder="Shatoshinakamoto/nexus-engine"
                />
                <input
                  type="text"
                  className="grow"
                  value={qNotes}
                  onChange={(e) => setQNotes(e.target.value)}
                  placeholder="Release notes for community PR"
                />
                <button
                  type="button"
                  className="btn small"
                  onClick={() => setQSeats([...qSeats, { id: `seat_${qSeats.length + 1}`, role_name: `Specialist ${qSeats.length + 1}`, archetype: 'specialist', weight: 1.0, has_veto: false }])}
                >
                  + Add Role Seat
                </button>
                <button
                  type="button"
                  className="btn small"
                  onClick={() => {
                    const hasVeto = qSeats.some((s) => s.has_veto);
                    setQuorumOut(JSON.stringify({ quorum_id: qId, scenario: 'adversarial_veto_test', approved: !hasVeto, veto_triggered: hasVeto, threshold: qThreshold, seats: qSeats.length }, null, 2));
                  }}
                >
                  Simulate Adversarial VETO
                </button>
                <button
                  type="button"
                  className="btn primary small"
                  onClick={() => {
                    const secretRe = /(sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|Bearer\s+[a-zA-Z0-9._-]{16,})/i;
                    const entry = {
                      id: qId.trim(),
                      name: qName.trim(),
                      author: qAuthor.trim() || '@community-builder',
                      version: '1.0.0',
                      is_builtin: false,
                      is_community: true,
                      voting_rule: qRule,
                      pass_threshold: qThreshold,
                      members: qSeats,
                    };
                    const jsonText = JSON.stringify(entry, null, 2);
                    if (secretRe.test(`${jsonText} ${qNotes}`)) {
                      setQuorumOut('Security rejection (CWE-798): secret token detected; publish blocked.');
                      return;
                    }
                    const md = `### Community Quorum Submission: ${entry.name} (\`${entry.id}\`)\n\n- **Author**: ${entry.author}\n- **Notes**: ${qNotes}\n\n\`\`\`json\n${jsonText}\n\`\`\``;
                    const cleanRepo = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(qRepo.trim()) ? qRepo.trim() : 'Shatoshinakamoto/nexus-engine';
                    setQPubIssueUrl(`https://github.com/${cleanRepo}/issues/new?title=${encodeURIComponent(`[Community Quorum] ${entry.name} (${entry.id})`)}&labels=community-quorum&body=${encodeURIComponent(md.slice(0, 4200))}`);
                    setQuorumOut(JSON.stringify({ kind: 'nexus-community-quorum-bundle', repo: cleanRepo, notes: qNotes, quorum: entry }, null, 2));
                  }}
                >
                  Publish Community Quorum Bundle
                </button>
                {qPubIssueUrl && (
                  <a className="btn small" href={qPubIssueUrl} target="_blank" rel="noopener noreferrer">
                    Open GitHub PR / Issue
                  </a>
                )}
              </div>
              <div className="row wrap" style={{ marginTop: '0.5rem' }}>
                <input
                  type="text"
                  className="grow"
                  placeholder="Paste .nxquorum.json bundle to import into designer…"
                  value={qImportJson}
                  onChange={(e) => setQImportJson(e.target.value)}
                />
                <button
                  type="button"
                  className="btn small"
                  onClick={() => {
                    try {
                      const raw = JSON.parse(qImportJson);
                      const q = raw.quorum || raw;
                      if (!q || !q.id || !Array.isArray(q.members)) throw new Error('Expected .nxquorum.json object');
                      setQId(String(q.id));
                      setQName(String(q.name || q.id));
                      setQRule(String(q.voting_rule || 'arbiter_veto'));
                      setQThreshold(Number(q.pass_threshold ?? 0.72));
                      setQAuthor(String(q.author || '@community-builder'));
                      setQSeats(q.members);
                      setQuorumOut(`Imported community quorum '${q.id}' (${q.members.length} seats).`);
                    } catch (err) {
                      setQuorumOut(`Import error: ${err instanceof Error ? err.message : String(err)}`);
                    }
                  }}
                >
                  Import .nxquorum.json
                </button>
              </div>
              <ul className="list">
                {qSeats.map((s, idx) => (
                  <li key={s.id} className="row-item">
                    <div className="row wrap">
                      <span className="badge teal">{s.has_veto ? 'VETO' : s.archetype}</span>
                      <input
                        type="text"
                        value={s.role_name}
                        onChange={(e) => {
                          const next = [...qSeats];
                          next[idx] = { ...next[idx], role_name: e.target.value };
                          setQSeats(next);
                        }}
                      />
                      <label>
                        Weight{' '}
                        <input
                          type="number"
                          step="0.1"
                          min="0.1"
                          max="10"
                          value={s.weight}
                          onChange={(e) => {
                            const next = [...qSeats];
                            next[idx] = { ...next[idx], weight: Number(e.target.value) || 1.0 };
                            setQSeats(next);
                          }}
                        />
                      </label>
                      <label>
                        <input
                          type="checkbox"
                          checked={s.has_veto}
                          onChange={(e) => {
                            const next = [...qSeats];
                            next[idx] = { ...next[idx], has_veto: e.target.checked };
                            setQSeats(next);
                          }}
                        />{' '}
                        Arbiter Veto
                      </label>
                    </div>
                  </li>
                ))}
              </ul>
              <pre className="out">{quorumOut}</pre>
            </section>
          </div>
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
