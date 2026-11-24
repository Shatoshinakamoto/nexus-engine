/**
 * File: deprecated/desktop-rust/frontend/src/App.tsx
 * Purpose: Full React shell for the Tauri Command Center providing Overview,
 *          Models (+ pull planner), Swarm Graph editor, Chat & Tools, and
 *          Fourth Mode M x #B Fit Calculator wired to the Rust backend.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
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
type UiDisplayMode = 'simple' | 'advanced';
type LayoutPreset = 'balanced' | 'focus' | 'builders' | 'ops';

interface TabLayoutState {
  preset: LayoutPreset;
  tabOrder: Tab[];
  cardOrder: Record<string, string[]>;
  wideCards: string[];
  hiddenCards: string[];
}

const DEFAULT_TAB_LAYOUT: TabLayoutState = {
  preset: 'balanced',
  tabOrder: ['overview', 'models', 'graph', 'chat', 'fit', 'toolkits', 'docs'],
  cardOrder: {},
  wideCards: [],
  hiddenCards: [],
};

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
    fourth_mode:    { label: 'Mode 4: Sliced Execution (.nxm)',     modelB: opts.tier === 'ultra' || safeRamGb >= 16 ? 600 : 70, m: cpuM,                quant: 'NXM_2.25bit_SharedTrunk', budget: Math.round(ts.budget * 1.5),               airlock: ts.airlock, topK: Math.min(12, ts.topK + 2) },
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

const TABS: Array<{ id: Tab; label: string; simpleLabel: string; advOnly?: boolean }> = [
  { id: 'overview', label: 'Overview', simpleLabel: 'Home' },
  { id: 'models', label: 'Unified Models', simpleLabel: 'AI Models' },
  { id: 'graph', label: 'Swarm graph', simpleLabel: 'Swarm graph', advOnly: true },
  { id: 'chat', label: 'Chat & Tools', simpleLabel: 'Ask AI' },
  { id: 'fit', label: 'Fit & Settings', simpleLabel: 'Performance' },
  { id: 'toolkits', label: 'Sliced Execution, Toolkits & P2P', simpleLabel: 'Apps, Councils & P2P' },
  { id: 'docs', label: 'Wiki & API Docs', simpleLabel: 'Learn' },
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

  const [uiMode, setUiMode] = useState<UiDisplayMode>(() => {
    try {
      const stored = window.localStorage?.getItem('nexus.tauri.uiMode');
      return stored === 'advanced' ? 'advanced' : 'simple';
    } catch {
      return 'simple';
    }
  });
  const [govCpu, setGovCpu] = useState(75);
  const [govGpu, setGovGpu] = useState(80);
  const [govRam, setGovRam] = useState(1024);
  const [govCtx, setGovCtx] = useState(1_000_000_000);
  const [govModelB, setGovModelB] = useState(600);
  const [govPolicies, setGovPolicies] = useState<string[]>(['incremental_round_robin', 'random_uniform', 'random_weighted_hotspot', 'random_stratified_bucket', 'random_paired_antithetic']);
  const [govNonce, setGovNonce] = useState(1);
  const [govOut, setGovOut] = useState('Ready: configure target CPU/GPU/RAM + 1B context Mamba slicing.');
  const [p2pPeerId, setP2pPeerId] = useState('peer-alice');
  const [p2pEndpoint, setP2pEndpoint] = useState('https://alice.lan:8443');
  const [layoutEditMode, setLayoutEditMode] = useState(false);
  const [dragCardId, setDragCardId] = useState<string | null>(null);
  const [dragOverCardId, setDragOverCardId] = useState<string | null>(null);
  const [dragTabId, setDragTabId] = useState<Tab | null>(null);
  const [dragOverTabId, setDragOverTabId] = useState<Tab | null>(null);
  const [layouts, setLayouts] = useState<Record<UiDisplayMode, TabLayoutState>>(() => {
    const fallback = (): Record<UiDisplayMode, TabLayoutState> => ({
      simple: { ...DEFAULT_TAB_LAYOUT, tabOrder: [...DEFAULT_TAB_LAYOUT.tabOrder] },
      advanced: { ...DEFAULT_TAB_LAYOUT, tabOrder: [...DEFAULT_TAB_LAYOUT.tabOrder] },
    });
    try {
      const raw = window.localStorage?.getItem('nexus.tauri.layout.v1');
      if (!raw) return fallback();
      const parsed = JSON.parse(raw) as Partial<Record<UiDisplayMode, Partial<TabLayoutState>>>;
      const base = fallback();
      for (const m of ['simple', 'advanced'] as UiDisplayMode[]) {
        if (parsed[m]) {
          base[m] = {
            preset: parsed[m]?.preset || 'balanced',
            tabOrder: Array.isArray(parsed[m]?.tabOrder) && parsed[m]!.tabOrder!.length ? parsed[m]!.tabOrder! : base[m].tabOrder,
            cardOrder: parsed[m]?.cardOrder || {},
            wideCards: Array.isArray(parsed[m]?.wideCards) ? parsed[m]!.wideCards! : [],
            hiddenCards: Array.isArray(parsed[m]?.hiddenCards) ? parsed[m]!.hiddenCards! : [],
          };
        }
      }
      return base;
    } catch {
      return fallback();
    }
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.setAttribute('data-ui-mode', uiMode);
    try {
      window.localStorage?.setItem('nexus.tauri.uiMode', uiMode);
    } catch {
      // ignore storage write
    }
  }, [uiMode]);

  useEffect(() => {
    try {
      window.localStorage?.setItem('nexus.tauri.layout.v1', JSON.stringify(layouts));
    } catch {
      // ignore storage write
    }
  }, [layouts]);

  const activeLayout = layouts[uiMode];

  const switchUiMode = (nextMode: UiDisplayMode) => {
    setUiMode(nextMode);
    if (nextMode === 'simple' && tab === 'graph') {
      setTab('overview');
    }
  };

  const updateActiveLayout = (updater: (cur: TabLayoutState) => TabLayoutState) => {
    setLayouts((prev) => ({ ...prev, [uiMode]: updater(prev[uiMode]) }));
  };

  const applyLayoutPreset = (preset: LayoutPreset) => {
    let tabOrder: Tab[] = [...DEFAULT_TAB_LAYOUT.tabOrder];
    let wideCards: string[] = [];
    if (preset === 'focus') {
      tabOrder = ['chat', 'models', 'toolkits', 'overview', 'docs', 'graph', 'fit'];
      wideCards = ['chat-main', 'ov-status'];
    } else if (preset === 'builders') {
      tabOrder = ['toolkits', 'chat', 'models', 'graph', 'docs', 'overview', 'fit'];
    } else if (preset === 'ops') {
      tabOrder = ['fit', 'overview', 'graph', 'models', 'chat', 'toolkits', 'docs'];
      wideCards = ['fit-auto', 'fit-calc', 'ov-inspector'];
    }
    updateActiveLayout(() => ({
      preset,
      tabOrder,
      cardOrder: {},
      wideCards,
      hiddenCards: [],
    }));
  };

  const resetActiveLayout = () => {
    updateActiveLayout(() => ({
      preset: 'balanced',
      tabOrder: [...DEFAULT_TAB_LAYOUT.tabOrder],
      cardOrder: {},
      wideCards: [],
      hiddenCards: [],
    }));
  };

  interface CardSpec {
    id: string;
    title: string;
    simpleTitle?: string;
    advOnly?: boolean;
    simpleOnly?: boolean;
    defaultWide?: boolean;
    render: () => ReactNode;
  }

  const CARD_CATALOG_TITLES: Record<string, string> = {
    'ov-status': 'Engine Status',
    'ov-inspector': 'Proxy & State Inspector',
    'mod-local': 'Local Models',
    'mod-pull': 'Pull & Conversion Planner',
    'chat-main': uiMode === 'simple' ? 'Ask AI' : 'Chat',
    'chat-tools': 'Execute Tool & Data Airlock',
    'fit-auto': 'Auto-Configurator',
    'fit-calc': 'M x #B Fit Calculator',
    'fit-diag': 'Safe Diagnostic Summary',
    'docs-wiki': 'Knowledge Wiki',
    'docs-api': 'Guided Tutorials & API Ref',
  };

  const renderCustomCards = (zoneId: string, specs: CardSpec[], gridClass = 'grid2') => {
    const modeVisible = specs.filter((c) => {
      if (uiMode === 'simple' && c.advOnly) return false;
      if (uiMode === 'advanced' && c.simpleOnly) return false;
      return !activeLayout.hiddenCards.includes(c.id);
    });
    const order = activeLayout.cardOrder[zoneId] || [];
    const sorted = [...modeVisible].sort((a, b) => {
      const ia = order.indexOf(a.id);
      const ib = order.indexOf(b.id);
      return (ia === -1 ? 999 : ia) - (ib === -1 ? 999 : ib);
    });

    const moveCard = (cardId: string, delta: -1 | 1) => {
      const ids = sorted.map((c) => c.id);
      const idx = ids.indexOf(cardId);
      const nextIdx = idx + delta;
      if (idx < 0 || nextIdx < 0 || nextIdx >= ids.length) return;
      const copy = [...ids];
      const [item] = copy.splice(idx, 1);
      copy.splice(nextIdx, 0, item);
      updateActiveLayout((cur) => ({ ...cur, cardOrder: { ...cur.cardOrder, [zoneId]: copy } }));
    };

    const reorderOnDrop = (targetId: string) => {
      if (!dragCardId || dragCardId === targetId) return;
      const ids = sorted.map((c) => c.id);
      const from = ids.indexOf(dragCardId);
      const to = ids.indexOf(targetId);
      if (from < 0 || to < 0) return;
      const copy = [...ids];
      const [moved] = copy.splice(from, 1);
      copy.splice(to, 0, moved);
      updateActiveLayout((cur) => ({ ...cur, cardOrder: { ...cur.cardOrder, [zoneId]: copy } }));
    };

    return (
      <div className={gridClass}>
        {sorted.map((cardSpec) => {
          const isWide = activeLayout.wideCards.includes(cardSpec.id) || Boolean(cardSpec.defaultWide && !activeLayout.wideCards.length && activeLayout.cardOrder[zoneId] === undefined);
          const classes = [
            'card',
            isWide ? 'card-wide' : '',
            layoutEditMode ? 'card-dnd-active' : '',
            dragCardId === cardSpec.id ? 'dnd-dragging' : '',
            dragOverCardId === cardSpec.id ? 'dnd-drop-target' : '',
          ]
            .filter(Boolean)
            .join(' ');
          return (
            <section
              key={cardSpec.id}
              className={classes}
              draggable={layoutEditMode}
              onDragStart={(e) => {
                if (!layoutEditMode) return;
                setDragCardId(cardSpec.id);
                e.dataTransfer.effectAllowed = 'move';
              }}
              onDragOver={(e) => {
                if (!layoutEditMode || !dragCardId || dragCardId === cardSpec.id) return;
                e.preventDefault();
                setDragOverCardId(cardSpec.id);
              }}
              onDragLeave={() => setDragOverCardId(null)}
              onDrop={(e) => {
                if (!layoutEditMode) return;
                e.preventDefault();
                reorderOnDrop(cardSpec.id);
                setDragCardId(null);
                setDragOverCardId(null);
              }}
              onDragEnd={() => {
                setDragCardId(null);
                setDragOverCardId(null);
              }}
            >
              {layoutEditMode && (
                <div className="dnd-card-toolbar">
                  <span className="dnd-handle">⋮⋮ {uiMode === 'simple' && cardSpec.simpleTitle ? cardSpec.simpleTitle : cardSpec.title}</span>
                  <div className="dnd-actions">
                    <button type="button" className="dnd-mini-btn" onClick={() => moveCard(cardSpec.id, -1)}>↑</button>
                    <button type="button" className="dnd-mini-btn" onClick={() => moveCard(cardSpec.id, 1)}>↓</button>
                    <button
                      type="button"
                      className="dnd-mini-btn"
                      onClick={() =>
                        updateActiveLayout((cur) => ({
                          ...cur,
                          wideCards: cur.wideCards.includes(cardSpec.id)
                            ? cur.wideCards.filter((id) => id !== cardSpec.id)
                            : [...cur.wideCards, cardSpec.id],
                        }))
                      }
                    >
                      {activeLayout.wideCards.includes(cardSpec.id) ? 'Half Width' : 'Full Width'}
                    </button>
                    <button
                      type="button"
                      className="dnd-mini-btn"
                      onClick={() =>
                        updateActiveLayout((cur) => ({
                          ...cur,
                          hiddenCards: cur.hiddenCards.includes(cardSpec.id) ? cur.hiddenCards : [...cur.hiddenCards, cardSpec.id],
                        }))
                      }
                    >
                      Hide
                    </button>
                  </div>
                </div>
              )}
              {cardSpec.render()}
            </section>
          );
        })}
      </div>
    );
  };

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
            {uiMode === 'simple'
              ? `Private Local AI · ${health.status === 'ok' ? 'Ready' : health.status}`
              : `Tauri shell · ${health.base_url || 'http://127.0.0.1:11435'} · proxy ${health.status}`}
          </p>
        </div>
        <div className="row wrap">
          <div className="segmented-control" role="group" aria-label="Interface Complexity Mode">
            <button
              type="button"
              className={uiMode === 'simple' ? 'seg-btn active' : 'seg-btn'}
              onClick={() => switchUiMode('simple')}
            >
              Simple
            </button>
            <button
              type="button"
              className={uiMode === 'advanced' ? 'seg-btn active' : 'seg-btn'}
              onClick={() => switchUiMode('advanced')}
            >
              Advanced
            </button>
          </div>
          <select
            aria-label="Layout Preset"
            className="pill-select"
            value={activeLayout.preset}
            onChange={(e) => applyLayoutPreset(e.target.value as LayoutPreset)}
          >
            <option value="balanced">Layout: Balanced</option>
            <option value="focus">Layout: Focus Chat</option>
            <option value="builders">Layout: Builders &amp; Quorums</option>
            <option value="ops">Layout: Ops Monitor</option>
          </select>
          <button
            type="button"
            className={layoutEditMode ? 'btn small pill-btn active' : 'btn small pill-btn'}
            onClick={() => setLayoutEditMode((v) => !v)}
          >
            ⋮⋮ Customize Layout
          </button>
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
        {activeLayout.tabOrder
          .map((id) => TABS.find((t) => t.id === id))
          .filter((entry): entry is (typeof TABS)[number] => Boolean(entry) && !(uiMode === 'simple' && entry.advOnly))
          .map((entry) => (
            <button
              key={entry.id}
              type="button"
              role="tab"
              draggable={layoutEditMode}
              aria-selected={tab === entry.id}
              className={[
                tab === entry.id ? 'tab active' : 'tab',
                layoutEditMode ? 'tab-dnd-active' : '',
                dragTabId === entry.id ? 'dnd-dragging' : '',
                dragOverTabId === entry.id ? 'dnd-drop-target' : '',
              ]
                .filter(Boolean)
                .join(' ')}
              onDragStart={(e) => {
                if (!layoutEditMode) return;
                setDragTabId(entry.id);
                e.dataTransfer.effectAllowed = 'move';
              }}
              onDragOver={(e) => {
                if (!layoutEditMode || !dragTabId || dragTabId === entry.id) return;
                e.preventDefault();
                setDragOverTabId(entry.id);
              }}
              onDragLeave={() => setDragOverTabId(null)}
              onDrop={(e) => {
                if (!layoutEditMode || !dragTabId || dragTabId === entry.id) return;
                e.preventDefault();
                updateActiveLayout((cur) => {
                  const list = [...cur.tabOrder];
                  const from = list.indexOf(dragTabId);
                  const to = list.indexOf(entry.id);
                  if (from < 0 || to < 0) return cur;
                  const [moved] = list.splice(from, 1);
                  list.splice(to, 0, moved);
                  return { ...cur, tabOrder: list };
                });
                setDragTabId(null);
                setDragOverTabId(null);
              }}
              onDragEnd={() => {
                setDragTabId(null);
                setDragOverTabId(null);
              }}
              onClick={() => setTab(entry.id)}
            >
              {uiMode === 'simple' ? entry.simpleLabel : entry.label}
            </button>
          ))}
      </nav>

      {layoutEditMode && (
        <div className="layout-customizer-bar">
          <div className="layout-customizer-row">
            <span>
              <strong>Customize Workspace Layout</strong>{' '}
              <span className="meta">
                · Drag card handles (<code>⋮⋮</code>) or navigation tabs, switch Half/Full width, or Hide/Restore widgets.
              </span>
            </span>
            <div className="row">
              <button type="button" className="btn small" onClick={resetActiveLayout}>
                Reset Layout
              </button>
              <button type="button" className="btn small primary" onClick={() => setLayoutEditMode(false)}>
                Done
              </button>
            </div>
          </div>
          <div className="layout-hidden-tray">
            {activeLayout.hiddenCards.length === 0 ? (
              <span className="meta">All cards visible. Click Hide on any card toolbar to stash it here.</span>
            ) : (
              <>
                <span className="meta">Hidden widgets ({activeLayout.hiddenCards.length}):</span>
                {activeLayout.hiddenCards.map((cid) => (
                  <button
                    key={cid}
                    type="button"
                    className="layout-restore-chip"
                    onClick={() =>
                      updateActiveLayout((cur) => ({
                        ...cur,
                        hiddenCards: cur.hiddenCards.filter((id) => id !== cid),
                      }))
                    }
                  >
                    + Show {CARD_CATALOG_TITLES[cid] || cid}
                  </button>
                ))}
              </>
            )}
          </div>
        </div>
      )}

      {error && <p className="error">{error}</p>}

      {tab !== 'docs' && (
        <section className="card" style={{ marginBottom: '0.75rem', padding: '0.6rem 0.9rem' }}>
          <div className="row wrap" style={{ gap: '0.5rem', alignItems: 'center' }}>
            {uiMode === 'advanced' ? (
              <label className="meta">
                Mode{' '}
                <select value={autoMode} onChange={(e) => setAutoMode(e.target.value as ModelExecMode)}>
                  <option value="standard_proxy">1: Standard Proxy</option>
                  <option value="native_nexus">2: Native .nexus</option>
                  <option value="mamba_hybrid">3: Mamba / SSM</option>
                  <option value="fourth_mode">4: Fourth Mode (.nxm)</option>
                </select>
              </label>
            ) : (
              <span className="meta">Performance Profile:</span>
            )}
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
            {uiMode === 'advanced' && (
              <span className="meta mono">
                {autoProfile.determined_settings.quantization} · ctx={autoProfile.determined_settings.context_length} · {autoProfile.determined_settings.worker_threads}T · {autoProfile.hardware_inputs.storage_kind.toUpperCase()}
              </span>
            )}
          </div>
        </section>
      )}

      <main className="view">
        {tab === 'overview' &&
          renderCustomCards('overview', [
            {
              id: 'ov-status',
              title: 'Engine Status & Quick Actions',
              simpleTitle: 'Engine Status & Quick Start',
              render: () => (
                <>
                  <h2>{uiMode === 'simple' ? 'Engine Status & Quick Start' : 'Engine Health'}</h2>
                  <p className="meta">
                    {uiMode === 'simple'
                      ? 'Run private local AI models, install MCP apps, or customize cards using drag-and-drop.'
                      : 'Local loopback proxy telemetry and fast shortcuts.'}
                  </p>
                  <div className="row wrap">
                    <button type="button" className="btn primary small" onClick={() => setTab('chat')}>
                      {uiMode === 'simple' ? 'Ask AI' : 'Open Chat'}
                    </button>
                    <button type="button" className="btn small" onClick={() => setTab('models')}>
                      AI Models
                    </button>
                    <button type="button" className="btn small" onClick={() => setTab('toolkits')}>
                      {uiMode === 'simple' ? 'Apps & AI Councils' : 'Toolkits & Quorums'}
                    </button>
                    <button type="button" className="btn small" onClick={() => void refreshHealth()}>
                      {uiMode === 'simple' ? 'Check Status' : 'Probe /health'}
                    </button>
                    {uiMode === 'simple' && (
                      <button type="button" className="btn small" onClick={() => switchUiMode('advanced')}>
                        Advanced Controls →
                      </button>
                    )}
                  </div>
                </>
              ),
            },
            {
              id: 'ov-inspector',
              title: 'Proxy & State Inspector',
              advOnly: true,
              render: () => (
                <>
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
                </>
              ),
            },
          ])}

        {tab === 'models' &&
          renderCustomCards('models', [
            {
              id: 'mod-local',
              title: 'Local Models',
              render: () => (
                <>
                  <div className="row">
                    <h2>{uiMode === 'simple' ? 'Your Local AI Models' : 'Local models'}</h2>
                    <input
                      type="text"
                      value={customRoots}
                      placeholder={uiMode === 'simple' ? 'Optional folders...' : 'Optional roots (comma-separated)...'}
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
                            <span className="badge muted">
                              {model.format === 'nxm-v2' ? 'SafeTensors-NX + Sliced' : 'Ternary + Sliced Ready'}
                            </span>
                          </span>
                        </div>
                      </li>
                    ))}
                    {!models.length && !scanning && <li className="empty">No model files found.</li>}
                  </ul>
                </>
              ),
            },
            {
              id: 'mod-pull',
              title: 'Pull & Conversion Planner',
              advOnly: true,
              render: () => (
                <>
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
                </>
              ),
            },
          ])}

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

        {tab === 'chat' &&
          renderCustomCards('chat', [
            {
              id: 'chat-main',
              title: 'Chat',
              simpleTitle: 'Ask AI',
              render: () => (
                <>
                  <h2>{uiMode === 'simple' ? `Ask AI (${chatHistory.length} turns)` : `Chat (${chatHistory.length} turns)`}</h2>
                  <div className="row wrap">
                    <input type="text" value={chatModel} onChange={(e) => setChatModel(e.target.value)} />
                    <input
                      type="text"
                      className="grow"
                      value={chatInput}
                      placeholder={uiMode === 'simple' ? 'Ask anything...' : 'Ask the proxied model...'}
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
                      {uiMode === 'simple' ? 'Send Message' : 'POST /api/chat'}
                    </button>
                    {uiMode === 'advanced' && (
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
                    )}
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
                </>
              ),
            },
            {
              id: 'chat-tools',
              title: 'Execute Tool & Data Airlock',
              advOnly: true,
              render: () => (
                <>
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
                </>
              ),
            },
          ])}

        {tab === 'fit' &&
          renderCustomCards('fit', [
            {
              id: 'fit-auto',
              title: 'Universal 4-Mode × Low–Ultra Auto-Configurator',
              simpleTitle: '1-Click Performance Auto-Configurator',
              render: () => (
                <>
                  <h2>
                    {uiMode === 'simple'
                      ? '1-Click Performance Auto-Configurator'
                      : 'Universal 4-Mode × Low–Ultra Auto-Configurator'}
                  </h2>
                  <div className="row wrap">
                    {uiMode === 'advanced' && (
                      <label>
                        Mode{' '}
                        <select value={autoMode} onChange={(e) => setAutoMode(e.target.value as ModelExecMode)}>
                          <option value="standard_proxy">1: Standard Proxy</option>
                          <option value="native_nexus">2: Native .nexus</option>
                          <option value="mamba_hybrid">3: Mamba / SSM</option>
                          <option value="fourth_mode">4: Fourth Mode (.nxm)</option>
                        </select>
                      </label>
                    )}
                    <label>
                      {uiMode === 'simple' ? 'Quality Tier' : 'Tier'}{' '}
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
                    {uiMode === 'advanced' && (
                      <label>
                        CPU Cores <input type="number" min={1} max={512} value={autoCpuCores} onChange={(e) => setAutoCpuCores(Number(e.target.value) || 8)} style={{ width: '76px' }} />
                      </label>
                    )}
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
                  {uiMode === 'advanced' && (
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
                  )}
                  <pre className="out">{autoConfigOut || JSON.stringify(autoProfile, null, 2)}</pre>
                </>
              ),
            },
            {
              id: 'fit-calc',
              title: 'Fourth Mode M × #B Fit Calculator',
              advOnly: true,
              render: () => (
                <>
                  <h2>Fourth Mode M &times; #B Fit Calculator &amp; Proxy Config</h2>
                  <div className="row wrap">
                    <label>
                      Port <input type="number" value={proxyPort} onChange={(e) => setProxyPort(Number(e.target.value) || 11435)} />
                    </label>
                    <label>
                      <input type="checkbox" checked={mockOllama} onChange={(e) => setMockOllama(e.target.checked)} />
                      Mock Ollama mode
                    </label>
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
                </>
              ),
            },
            {
              id: 'fit-diag',
              title: 'Safe Diagnostic Summary & Display Preferences',
              simpleTitle: 'Display Preferences & Diagnostics',
              render: () => (
                <>
                  <h2>{uiMode === 'simple' ? 'Display Mode & System Check' : 'Safe Diagnostic Summary'}</h2>
                  <div className="row wrap">
                    <button type="button" className="btn small" onClick={() => switchUiMode(uiMode === 'simple' ? 'advanced' : 'simple')}>
                      Switch to {uiMode === 'simple' ? 'Advanced Mode' : 'Simple Mode'}
                    </button>
                    <button type="button" className="btn small" onClick={() => setLayoutEditMode((v) => !v)}>
                      Customize Drag &amp; Drop Layout
                    </button>
                    <button
                      type="button"
                      className="btn small"
                      onClick={() => {
                        const safeSummary = {
                          endpoint: health.base_url || 'http://127.0.0.1:11435',
                          proxy_status: health.status,
                          theme,
                          ui_mode: uiMode,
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
                  <pre className="out">{diagOut}</pre>
                </>
              ),
            },
          ])}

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

            <section className="card wide">
              <h2>Autonomous Resource Governor (1B-Token Mamba Slicer) &amp; P2P Audit Sweep</h2>
              <div className="row wrap">
                <label>CPU % <input type="number" min={5} max={100} value={govCpu} onChange={(e) => setGovCpu(Number(e.target.value))} /></label>
                <label>GPU % <input type="number" min={0} max={100} value={govGpu} onChange={(e) => setGovGpu(Number(e.target.value))} /></label>
                <label>RAM MiB <input type="number" min={128} max={2097152} value={govRam} onChange={(e) => setGovRam(Number(e.target.value))} /></label>
                <label>Context Tokens <input type="number" min={1024} max={2000000000} value={govCtx} onChange={(e) => setGovCtx(Number(e.target.value))} /></label>
                <label>Model #B <input type="number" min={0.5} max={50000} value={govModelB} onChange={(e) => setGovModelB(Number(e.target.value))} /></label>
              </div>
              <div className="row wrap" style={{ marginTop: '0.45rem' }}>
                {['exhaustive_sweep', 'incremental_round_robin', 'random_uniform', 'random_weighted_hotspot', 'random_stratified_bucket', 'random_paired_antithetic'].map((pol) => (
                  <label key={pol} className="badge">
                    <input
                      type="checkbox"
                      checked={govPolicies.includes(pol)}
                      onChange={(e) =>
                        setGovPolicies(
                          e.target.checked
                            ? Array.from(new Set([...govPolicies, pol]))
                            : govPolicies.filter((x) => x !== pol),
                        )
                      }
                    />{' '}
                    {pol}
                  </label>
                ))}
              </div>
              <div className="row wrap" style={{ marginTop: '0.5rem' }}>
                <input type="text" value={p2pPeerId} onChange={(e) => setP2pPeerId(e.target.value)} placeholder="peer-id" />
                <input type="text" className="grow" value={p2pEndpoint} onChange={(e) => setP2pEndpoint(e.target.value)} placeholder="https://alice.lan:8443" />
                <button
                  type="button"
                  className="btn primary small"
                  onClick={() => {
                    const pool = govPolicies.length ? govPolicies : ['incremental_round_robin'];
                    const selected = pool[(govNonce + govCtx) % pool.length];
                    setGovNonce((n) => n + 1);
                    const bToMb = (b: number) => (b * 1_000_000_000 * 2.25) / (8 * 1024 * 1024);
                    let effSlice = 1.0;
                    let effM = 4;
                    for (const s of [2.0, 1.0, 0.5, 0.25]) {
                      let picked = false;
                      for (const m of [8, 4, 2, 1]) {
                        const core = Math.min(0.5, s);
                        const ram = bToMb(core) + m * bToMb(Math.max(0.05, s - core)) + m * 16;
                        if (ram <= govRam) {
                          effSlice = s;
                          effM = m;
                          picked = true;
                          break;
                        }
                      }
                      if (picked) break;
                    }
                    const chunks = Math.ceil(govCtx / 131072);
                    setGovOut(
                      JSON.stringify(
                        {
                          autonomous_action: govCtx >= 1_000_000 ? 'dynamically_resliced_and_balanced' : 'steady_state',
                          targets: { cpu_pct: govCpu, gpu_pct: govGpu, ram_mb: govRam },
                          context_tokens: govCtx,
                          context_window_partitions: chunks,
                          mamba_spatial_graph_mb: Math.round((effM * 16 + Math.min(64, (govCtx / 1_000_000) * 0.04)) * 10) / 10,
                          allowed_policies: pool,
                          selected_policy: selected,
                          effective_slice: `${effM} x ${effSlice}B / ${govModelB}B`,
                          p2p_peer: { peer_id: p2pPeerId, endpoint_url: p2pEndpoint },
                        },
                        null,
                        2,
                      ),
                    );
                  }}
                >
                  Evaluate 1B-Token Auto-Slice &amp; Policy Pool
                </button>
              </div>
              <pre className="out">{govOut}</pre>
            </section>
          </div>
        )}

        {tab === 'docs' &&
          renderCustomCards('docs', [
            {
              id: 'docs-wiki',
              title: 'Offline Dual-Mode Knowledge Wiki',
              simpleTitle: 'Learning Center & Guides',
              render: () => (
                <>
                  <h2>{uiMode === 'simple' ? 'Learning Center & Guides' : 'Offline Dual-Mode Knowledge Wiki'}</h2>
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
                </>
              ),
            },
            {
              id: 'docs-api',
              title: 'Guided Walkthroughs & API Reference',
              simpleTitle: 'Step-by-Step Walkthroughs',
              render: () => (
                <>
                  <h2>{uiMode === 'simple' ? 'Step-by-Step Walkthroughs' : 'Guided Walkthroughs & API Reference'}</h2>
                  <ul className="docs-bullets">
                    {WALKTHROUGH_TUTORIALS.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                  {uiMode === 'advanced' && (
                    <>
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
                    </>
                  )}
                </>
              ),
            },
          ])}
      </main>
    </div>
  );
}
