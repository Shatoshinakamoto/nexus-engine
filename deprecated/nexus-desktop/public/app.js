// =============================================================================
// File: deprecated/nexus-desktop/public/app.js
// Purpose: Client-side controller for NexusEngineLLM Desktop Studio (4 tabs:
//          Chat Studio, Model Library & Converter, MCP Toolkit & State
//          Inspector, Hardware & Benchmarks) (Feature F-27).
// Inputs/Outputs: Calls same-origin loopback Studio APIs (`/api/desktop/*`,
//                 `/api/proxy/*`, `/api/runtime/*`, `/api/ollama/*`) and
//                 renders UI state via DOM element builders.
// Trust Boundaries: Untrusted LLM outputs, model names, MCP tool results, and
//                   artifact payloads rendered inside browser DOM.
// Security Controls:
//   - CWE-79 (XSS): Strictly avoids `innerHTML` for dynamic/untrusted strings;
//     all DOM nodes and SVG charts are constructed with `createElement` /
//     `createElementNS` and `.textContent`.
//   - OWASP ASVS L2 V14.4: Compatible with strict `script-src 'self'` CSP.
//   - CWE-20: Validates Vision image MIME types before reading Data URLs and
//     requires explicit approval checkbox for `write`/`destructive` MCP tools.
// Dependencies: Browser standard Fetch, SubtleCrypto, FileReader, DOM/SVG APIs.
// =============================================================================

const SVG_NS = 'http://www.w3.org/2000/svg';
const ALLOWED_IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);

const state = {
  chatSessions: {
    'studio-session-1': {
      messages: [],
      seenImageHashes: new Set(),
      dedupedImageCount: 0,
    },
  },
  currentSessionId: 'studio-session-1',
  messages: [],
  pendingImages: [],
  seenImageHashes: new Set(),
  dedupedImageCount: 0,
  activeAbortController: null,
  lastBenchmarkReport: null,
  benchmarkAbortController: null,
  wikiMode: 'simplified',
  wikiData: null,
  completedTutorials: new Set(),
  apiCatalog: null,
  selectedApiId: null,
  fourthModeSweep: {
    totalSlices: 600,
    cursor: 0,
    visited: new Set(),
    determinedB: 600,
    activeRamMb: 734.56,
  },
  activeSweepStarted: false,
  sweepRunNonce: 0,
  settings: null,
  hardware: null,
  telemetryHistory: [],
  activeModelMode: 'native_nexus',
  activeQualityTier: 'medium',
  lastRecommendedProfile: null,
  lastDiagnostics: null,
  healthPollTimer: null,
  healthPollIntervalMs: 15000,
  cmdkOpen: false,
  cmdkIndex: 0,
  activeDistClusterId: null,
  managedServices: null,
  lastFocusedBeforeCmdk: null,
  safeguards: null,
  safeguardsCompactDetail: false,
  safeguardsCategoryFilter: 'all',
  safeguardsSource: 'local',
  liveProxyConfig: null,
  liveRuntimeConfig: null,
  lastDeviceTunePlan: null,
  mcpPublicCatalog: [],
  mcpRuntimeSummary: {},
  mcpRuntimeFilter: 'all',
  mcpUserToolkits: [],
  quorumsList: [],
  quorumEditorDraft: null,
  quorumHubCat: 'all',
  quorumHubTag: 'all',
  quorumTags: [],
  quorumCounts: { total: 0, builtin: 0, community: 0, custom: 0 },
  quorumHostFreeMb: 0,
  quorumGhStatus: { installed: false, authenticated: false, detail: '' },
  quorumSyncMeta: { synced: false, syncedAt: null },
  quorumSeatScores: {},
  quorumScoresEdited: false,
  quorumEvalTestedId: null,
  lastQuorumPublish: null,
  lastToolkitPublish: null,
};

/** Helper to safely clear child nodes of an element without touching `innerHTML`. */
function clearChildren(el) {
  while (el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

/** Helper to construct a DOM element with optional classes and text content (`CWE-79`). */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    // SECURITY: Always use textContent rather than innerHTML to neutralize XSS (CWE-79).
    node.textContent = String(text);
  }
  return node;
}

/** Helper to construct an SVG element with attributes safely. */
function svgEl(tag, attrs = {}, text) {
  const node =
    typeof document.createElementNS === 'function'
      ? document.createElementNS(SVG_NS, tag)
      : document.createElement(tag);
  if (typeof node.setAttribute === 'function') {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
  }
  if (text !== undefined) {
    node.textContent = String(text);
  }
  return node;
}

/** Formats a byte count into a human-readable MiB/GiB string. */
function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) {
    return '--';
  }
  if (bytes >= 1024 ** 3) {
    return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
  }
  if (bytes >= 1024 ** 2) {
    return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${bytes} B`;
}

/** Computes a SHA-256 hex digest of an ArrayBuffer using WebCrypto when available. */
async function sha256Hex(arrayBuffer) {
  if (window.crypto && window.crypto.subtle) {
    const hashBuf = await window.crypto.subtle.digest('SHA-256', arrayBuffer);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return `len-${arrayBuffer.byteLength}`;
}

const SIMPLE_TAB_TITLES = {
  chat: 'Ask AI',
  models: 'AI Models · Unified',
  mcp: 'Apps & Plugins',
  benchmarks: 'Hardware & Speed',
  'fourth-mode': 'AI Councils & Swarm',
  wiki: 'Learn',
  'api-docs': 'Developer API',
  settings: 'Preferences',
};

const ADV_TAB_TITLES = {
  chat: '01 · Chat Studio',
  models: '02 · Unified Models & Converter',
  mcp: '03 · MCP Toolkit & State',
  benchmarks: '04 · Hardware & Benchmarks',
  'fourth-mode': '05 · Sliced Execution & P2P Swarm',
  wiki: '06 · Wiki & Tutorials',
  'api-docs': '07 · Developer API Docs',
  settings: '08 · Settings & Daemon Control',
};

state.uiMode = 'simple';
state.uiModeManualLock = false;
state.layoutEditMode = false;
state.layoutConfigs = { simple: null, advanced: null };

function getActiveStudioTabId() {
  const activePanel = document.querySelector('.tab-panel.active');
  if (activePanel?.id?.startsWith('panel-')) {
    return activePanel.id.slice('panel-'.length);
  }
  const activeBtn = document.querySelector('.nav-tab.active');
  return activeBtn?.dataset?.tab || 'chat';
}

function syncWorkspaceHeaderTitle(explicitTab) {
  const titleEl = document.getElementById('workspace-active-title');
  if (!titleEl) return;
  const tabId = explicitTab || getActiveStudioTabId();
  const map = state.uiMode === 'advanced' ? ADV_TAB_TITLES : SIMPLE_TAB_TITLES;
  titleEl.textContent = map[tabId] || 'Ask AI';
}

function syncTopbarEngineStatus() {
  const topDot = document.getElementById('topbar-engine-dot');
  const topText = document.getElementById('topbar-engine-text');
  const svcDot = document.querySelector('#svc-proxy .status-dot');
  const latencyEl = document.getElementById('proxy-latency');
  if (!topDot || !topText) return;
  const isOnline = Boolean(svcDot?.classList.contains('online'));
  topDot.className = isOnline ? 'status-dot online' : 'status-dot offline';
  const lat = latencyEl?.textContent?.trim();
  if (state.uiMode === 'simple') {
    topText.textContent = isOnline ? 'AI Engine Ready' : 'Engine Offline (Demo Ready)';
  } else {
    topText.textContent = isOnline ? `Proxy Online (${lat && lat !== '--' ? lat : 'ready'})` : 'Proxy Offline';
  }
}

// =============================================================================
// Navigation & Sidebar Health
// =============================================================================

function activateStudioTab(targetTab) {
  const buttons = document.querySelectorAll('.nav-tab');
  const panels = document.querySelectorAll('.tab-panel');
  for (const b of buttons) {
    const active = b.dataset.tab === targetTab;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
  }
  for (const p of panels) {
    p.classList.toggle('active', p.id === `panel-${targetTab}`);
  }
}

function initTabs() {
  const buttons = Array.from(document.querySelectorAll('.nav-tab'));
  buttons.forEach((btn, idx) => {
    btn.addEventListener('click', () => {
      activateStudioTab(btn.dataset.tab);
    });
    btn.addEventListener('keydown', (e) => {
      let nextIdx = -1;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
        nextIdx = (idx + 1) % buttons.length;
      } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
        nextIdx = (idx - 1 + buttons.length) % buttons.length;
      } else if (e.key === 'Home') {
        nextIdx = 0;
      } else if (e.key === 'End') {
        nextIdx = buttons.length - 1;
      }
      if (nextIdx >= 0) {
        e.preventDefault();
        const target = buttons[nextIdx];
        activateStudioTab(target.dataset.tab);
        target.focus();
      }
    });
  });
}

function updateServicePill(elementId, probe) {
  const pill = document.getElementById(elementId);
  if (!pill || !probe) return;
  const dot = pill.querySelector('.status-dot');
  const latency = pill.querySelector('.service-latency');
  if (dot) {
    dot.classList.toggle('online', Boolean(probe.online));
    dot.classList.toggle('offline', !probe.online);
  }
  if (latency) {
    latency.textContent = probe.online ? `${probe.latencyMs}ms` : 'offline';
  }
  pill.title = probe.online ? `${probe.url} (HTTP ${probe.statusCode})` : `${probe.url}: ${probe.error ?? 'offline'}`;
}

async function refreshHealth() {
  try {
    const resp = await fetch('/api/desktop/health');
    if (!resp.ok) return;
    const data = await resp.json();
    state.healthSnapshot = data;
    updateServicePill('svc-proxy', data.services?.nexusProxy);
    updateServicePill('svc-runtime', data.services?.nexusRuntime);
    updateServicePill('svc-ollama', data.services?.ollama);
    syncSidebarPortLabels({
      proxyUrl: data.services?.nexusProxy?.url,
      runtimeUrl: data.services?.nexusRuntime?.url,
      ollamaUrl: data.services?.ollama?.url,
    });
    updateOnboardingChecklist();
  } catch {
    // Keep last known pill state on transient error
  }
}

// =============================================================================
// Tab 1: Chat Studio (SSE Streaming + Vision Airlock + Telemetry)
// =============================================================================

let streamRenderRaf = null;

function scheduleStreamRender() {
  if (streamRenderRaf !== null) return;
  streamRenderRaf = window.requestAnimationFrame(() => {
    streamRenderRaf = null;
    renderChatMessages();
  });
}

function saveChatSessionsToStorage() {
  try {
    const serialized = {};
    for (const [sid, sess] of Object.entries(state.chatSessions)) {
      serialized[sid] = {
        messages: (sess.messages || []).slice(-60).map((m) => ({
          role: m.role,
          text: String(m.text || '').slice(0, 32768),
          meta: m.meta || '',
          failed: Boolean(m.failed),
          images: (m.images || []).map((img) => ({
            name: img.name,
            hashPrefix: img.hashPrefix,
            deduped: Boolean(img.deduped),
            dataUrl: img.dataUrl && img.dataUrl.length <= 65536 ? img.dataUrl : '',
          })),
        })),
        seenImageHashes: Array.from(sess.seenImageHashes || []),
        dedupedImageCount: sess.dedupedImageCount || 0,
      };
    }
    localStorage.setItem('nexus-studio-sessions-v1', JSON.stringify({
      currentSessionId: state.currentSessionId,
      sessions: serialized,
    }));
  } catch {
    // Quota exceeded or storage disabled
  }
}

function loadChatSessionsFromStorage() {
  try {
    const raw = localStorage.getItem('nexus-studio-sessions-v1');
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || !parsed.sessions) return;
    for (const [sid, sess] of Object.entries(parsed.sessions)) {
      if (!sess || typeof sess !== 'object') continue;
      state.chatSessions[sid] = {
        messages: Array.isArray(sess.messages) ? sess.messages : [],
        seenImageHashes: new Set(Array.isArray(sess.seenImageHashes) ? sess.seenImageHashes : []),
        dedupedImageCount: Number(sess.dedupedImageCount) || 0,
      };
    }
    if (typeof parsed.currentSessionId === 'string' && state.chatSessions[parsed.currentSessionId]) {
      state.currentSessionId = parsed.currentSessionId;
    }
  } catch {
    // Corrupt stored chat history; fall back cleanly
  }
}

async function forkAssistantToCognitiveGit(text) {
  const snippet = String(text || '').trim().slice(0, 240);
  if (!snippet) return;
  try {
    const resp = await fetch('/api/runtime/v1/nexus/state/fork', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        branch_name: `chat_${(state.currentSessionId || 'studio').replace(/[^a-zA-Z0-9_-]/g, '_')}`,
        ssm_delta: [0.15, -0.15],
        new_bindings: { assistant_note: snippet },
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    showToast(`Forked Cognitive Git commit ${String(data.commit_id || '').slice(0, 16)}`, 'ok');
  } catch (err) {
    showToast(`Cognitive Git fork failed (start nexus-runtime): ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

function renderChatMessages() {
  const container = document.getElementById('chat-messages');
  const nearBottom = container.scrollTop + container.clientHeight >= container.scrollHeight - 48;
  const hadOverflow = container.scrollHeight > container.clientHeight;
  clearChildren(container);

  if (state.messages.length === 0) {
    const empty = el(
      'div',
      'msg-bubble system',
      'NexusEngineLLM Chat Studio ready. Select a model and backend above, attach images for Vision Airlock deduplication, and send a message.'
    );
    container.appendChild(empty);
    return;
  }

  state.messages.forEach((msg, msgIdx) => {
    const bubble = el('article', `msg-bubble ${msg.role}`);
    const header = el('div', 'msg-header');
    const roleLabel = el('strong', '', msg.role === 'user' ? 'You' : msg.role === 'assistant' ? 'Assistant' : 'System');
    const meta = el('span', 'mono', msg.meta ?? '');
    header.appendChild(roleLabel);
    header.appendChild(meta);
    bubble.appendChild(header);

    if (msg.images && msg.images.length > 0) {
      const imgWrap = el('div', 'msg-images');
      for (const img of msg.images) {
        const figure = el('div', 'vision-chip');
        if (img.dataUrl && img.dataUrl.startsWith('data:image/')) {
          const thumb = document.createElement('img');
          thumb.className = 'msg-thumb';
          thumb.alt = img.name;
          thumb.src = img.dataUrl;
          figure.appendChild(thumb);
        }
        const info = el('div', '');
        info.appendChild(el('div', 'small', img.name));
        info.appendChild(
          el(
            'span',
            img.deduped ? 'badge badge-emerald' : 'badge badge-violet',
            img.deduped ? `Airlock Dedup · ${img.hashPrefix}` : `SHA256 · ${img.hashPrefix}`
          )
        );
        figure.appendChild(info);
        imgWrap.appendChild(figure);
      }
      bubble.appendChild(imgWrap);
    }

    const body = el('p', 'msg-body', msg.text);
    bubble.appendChild(body);

    if (msg.role === 'assistant' && msg.text && msg.meta !== 'streaming...') {
      const actions = el('div', 'msg-actions');
      const copyBtn = el('button', 'btn btn-ghost btn-xs', 'Copy');
      copyBtn.type = 'button';
      copyBtn.addEventListener('click', () => {
        if (navigator.clipboard) {
          void navigator.clipboard.writeText(msg.text).then(() => showToast('Copied response', 'ok'));
        }
      });
      actions.appendChild(copyBtn);

      if (msgIdx === state.messages.length - 1) {
        const regenBtn = el('button', 'btn btn-ghost btn-xs', 'Regenerate');
        regenBtn.type = 'button';
        regenBtn.addEventListener('click', () => {
          const prevUser = state.messages[msgIdx - 1];
          if (prevUser && prevUser.role === 'user') {
            state.messages.pop();
            const inp = document.getElementById('chat-input');
            inp.value = prevUser.text || '';
            state.messages.pop();
            renderChatMessages();
            void sendChatMessage({ preventDefault() {} });
          }
        });
        actions.appendChild(regenBtn);
      }

      const forkBtn = el('button', 'btn btn-ghost btn-xs', 'Fork State');
      forkBtn.type = 'button';
      forkBtn.addEventListener('click', () => void forkAssistantToCognitiveGit(msg.text));
      actions.appendChild(forkBtn);
      bubble.appendChild(actions);
    }

    container.appendChild(bubble);
  });

  if (!hadOverflow || nearBottom) {
    container.scrollTop = container.scrollHeight;
  }
}

function renderVisionPreviews() {
  const wrap = document.getElementById('vision-previews');
  clearChildren(wrap);

  state.pendingImages.forEach((img, idx) => {
    const chip = el('div', 'vision-chip');
    const thumb = document.createElement('img');
    thumb.alt = img.name;
    if (img.dataUrl.startsWith('data:image/')) {
      thumb.src = img.dataUrl;
    }
    const details = el('div', '');
    details.appendChild(el('div', 'small', `${img.name} (${formatBytes(img.size)})`));
    details.appendChild(
      el(
        'span',
        img.deduped ? 'badge badge-emerald' : 'badge badge-violet',
        img.deduped ? `Airlock Cache Hit · ${img.hashPrefix}` : `SHA256 · ${img.hashPrefix}`
      )
    );
    const removeBtn = el('button', 'btn btn-ghost btn-xs', '×');
    removeBtn.type = 'button';
    removeBtn.setAttribute('aria-label', `Remove attachment ${img.name}`);
    removeBtn.addEventListener('click', () => {
      state.pendingImages.splice(idx, 1);
      renderVisionPreviews();
    });
    chip.appendChild(thumb);
    chip.appendChild(details);
    chip.appendChild(removeBtn);
    wrap.appendChild(chip);
  });
}

async function handleImageFiles(fileList) {
  let rejectedMime = 0;
  let rejectedSize = 0;
  for (const file of Array.from(fileList)) {
    // SECURITY: Restrict Vision attachments strictly to safe image MIME allow-list (CWE-434).
    if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
      rejectedMime += 1;
      continue;
    }
    if (file.size > 10 * 1024 * 1024) {
      rejectedSize += 1;
      continue;
    }
    const buf = await file.arrayBuffer();
    const hash = await sha256Hex(buf);
    const deduped = state.seenImageHashes.has(hash);
    const dataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(new Error('Failed to read image'));
      reader.readAsDataURL(file);
    });
    state.pendingImages.push({
      name: file.name,
      type: file.type,
      size: file.size,
      hash,
      hashPrefix: hash.slice(0, 10),
      deduped,
      dataUrl,
    });
  }
  if (rejectedMime > 0) {
    showToast(`Ignored ${rejectedMime} unsupported file(s): only PNG, JPEG, WebP, and GIF images are allowed`, 'err');
  }
  if (rejectedSize > 0) {
    showToast(`Ignored ${rejectedSize} file(s) exceeding 10 MiB Vision Airlock limit`, 'err');
  }
  renderVisionPreviews();
}

function ensureChatSession(sessionId) {
  const sid = (sessionId || '').trim() || 'studio-session-1';
  if (!state.chatSessions[sid]) {
    state.chatSessions[sid] = {
      messages: [],
      seenImageHashes: new Set(),
      dedupedImageCount: 0,
    };
  }
  return state.chatSessions[sid];
}

function renderSessionSelector() {
  const sel = document.getElementById('chat-session-select');
  if (!sel) return;
  const ids = Object.keys(state.chatSessions);
  clearChildren(sel);
  for (const id of ids) {
    const opt = document.createElement('option');
    opt.value = id;
    opt.textContent = id;
    sel.appendChild(opt);
  }
  sel.value = state.currentSessionId;
}

function switchChatSession(sessionId) {
  const sid = (sessionId || '').trim() || 'studio-session-1';
  const sess = ensureChatSession(sid);
  state.currentSessionId = sid;
  state.messages = sess.messages;
  state.seenImageHashes = sess.seenImageHashes;
  state.dedupedImageCount = sess.dedupedImageCount;
  const input = document.getElementById('chat-session-id');
  if (input) input.value = sid;
  const graphInput = document.getElementById('graph-session-id');
  if (graphInput) graphInput.value = sid;
  const memInput = document.getElementById('mem-session-id');
  if (memInput) memInput.value = sid;
  renderSessionSelector();
  updateTelemetry({ visionDeduped: sess.dedupedImageCount });
  renderChatMessages();
  saveChatSessionsToStorage();
}

function exportChatTranscript(format) {
  const sid = state.currentSessionId || 'studio-session-1';
  const msgs = state.messages || [];
  let content = '';
  let mime = 'application/json';
  let ext = 'json';
  if (format === 'md') {
    mime = 'text/markdown;charset=utf-8';
    ext = 'md';
    const lines = [`# NEXUS Studio Chat Transcript (${sid})`, ''];
    for (const m of msgs) {
      lines.push(`## ${m.role.toUpperCase()}${m.meta ? ` (${m.meta})` : ''}`);
      lines.push(m.text || '');
      lines.push('');
    }
    content = lines.join('\n');
  } else {
    content = JSON.stringify({ session_id: sid, exported_at: new Date().toISOString(), messages: msgs }, null, 2);
  }
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `nexus-chat-${sid.replace(/[^a-zA-Z0-9._-]/g, '_')}.${ext}`;
  a.click();
  URL.revokeObjectURL(url);
  showToast(`Exported ${format.toUpperCase()} chat transcript`, 'ok');
}

function updateTelemetry({ prefixHash, originalTokens, packedTokens, tokensSavedPct, tokensSavedDisplay, ttftMs, tps, visionDeduped, executionMode }) {
  if (prefixHash !== undefined) {
    document.getElementById('tel-prefix-hash').textContent = prefixHash ? prefixHash.slice(0, 14) : '--';
  }
  if (originalTokens !== undefined || packedTokens !== undefined) {
    document.getElementById('tel-tokens').textContent = `${originalTokens ?? '--'} → ${packedTokens ?? '--'}`;
  }
  const savedCard = document.getElementById('tel-card-saved');
  if (tokensSavedDisplay !== undefined) {
    document.getElementById('tel-saved').textContent = tokensSavedDisplay;
  } else if (tokensSavedPct !== undefined) {
    document.getElementById('tel-saved').textContent = tokensSavedPct !== null ? `${tokensSavedPct}%` : '--';
  }
  if (savedCard && tokensSavedPct !== undefined && tokensSavedPct !== null) {
    savedCard.classList.toggle('accent-rose', Number(tokensSavedPct) < 0);
    savedCard.classList.toggle('accent-emerald', Number(tokensSavedPct) >= 0);
  }
  if (ttftMs !== undefined) {
    document.getElementById('tel-ttft').textContent = ttftMs !== null ? `${ttftMs}ms` : '--';
  }
  if (tps !== undefined) {
    document.getElementById('tel-tps').textContent = tps !== null ? `${tps} tok/s` : '--';
  }
  if (visionDeduped !== undefined) {
    document.getElementById('tel-vision').textContent = `${visionDeduped} deduped`;
  }
  if (executionMode !== undefined) {
    const modeEl = document.getElementById('tel-exec-mode');
    if (modeEl) modeEl.textContent = executionMode || '--';
  }
  if (Number.isFinite(Number(originalTokens)) && Number.isFinite(Number(packedTokens))) {
    const orig = Number(originalTokens);
    const packed = Number(packedTokens);
    const saved = Math.max(0, orig - packed);
    state.telemetryHistory.push({
      originalTokens: orig,
      packedTokens: packed,
      savedTokens: saved,
      pct: orig > 0 ? Math.round((saved / orig) * 100) : 0,
    });
    if (state.telemetryHistory.length > 20) {
      state.telemetryHistory.shift();
    }
    renderTelemetrySparkline();
    if (typeof renderPipelineFlowSvg === 'function') renderPipelineFlowSvg();
  }
}

function renderPipelineFlowSvg() {
  const wrap = document.getElementById('pipeline-flow-svg-wrap');
  const badge = document.getElementById('tel-pipeline-badge');
  if (!wrap) return;
  clearChildren(wrap);
  const s = state.settings;
  const mode = state.activeModelMode || s?.activeModelMode || 'native_nexus';
  const tier = (state.activeQualityTier || s?.activeQualityTier || 'medium').toUpperCase();
  const modeShort =
    mode === 'standard_proxy'
      ? 'M1 Proxy'
      : mode === 'native_nexus'
      ? 'M2 Native'
      : mode === 'mamba_hybrid'
      ? 'M3 Mamba O(1)'
      : 'M4 4th Mode';
  if (badge) {
    badge.textContent = `${modeShort} · ${tier}`;
  }

  const latest = (state.telemetryHistory && state.telemetryHistory.length > 0)
    ? state.telemetryHistory[state.telemetryHistory.length - 1]
    : null;
  const stages = [
    { name: '1.Router', sub: `top ${s?.topKTools ?? 5}`, color: '#38bdf8' },
    { name: '2.Airlock', sub: `${s?.airlockThreshold ?? 250}t`, color: '#a78bfa' },
    { name: '3.Packer', sub: `${s?.tokenBudget ?? 2048}t`, color: '#34d399' },
    { name: '4.Verify', sub: s?.failureLoopGuard !== false ? 'Guard ON' : 'Bypassed', color: '#fbbf24' },
    { name: '5.' + modeShort, sub: latest ? `-${latest.pct}%` : tier, color: '#38bdf8' },
  ];

  const w = 440;
  const h = 44;
  const svg = svgEl('svg', { viewBox: `0 0 ${w} ${h}`, width: '100%', height: String(h) });
  stages.forEach((st, idx) => {
    const x = 2 + idx * 88;
    if (idx < stages.length - 1) {
      svg.appendChild(svgEl('line', {
        x1: x + 78,
        y1: 21,
        x2: x + 88,
        y2: 21,
        stroke: 'var(--border-strong)',
        'stroke-width': 1.8,
      }));
    }
    svg.appendChild(svgEl('rect', {
      x,
      y: 3,
      width: 78,
      height: 36,
      rx: 6,
      fill: 'var(--bg-elevated)',
      stroke: st.color,
      'stroke-width': idx === 4 ? 1.8 : 1.1,
    }));
    svg.appendChild(svgEl('text', {
      x: x + 39,
      y: 17,
      'text-anchor': 'middle',
      fill: 'var(--chart-value)',
      'font-size': 9.5,
      'font-family': 'monospace',
    }, st.name));
    svg.appendChild(svgEl('text', {
      x: x + 39,
      y: 31,
      'text-anchor': 'middle',
      fill: 'var(--text-muted)',
      'font-size': 8.5,
      'font-family': 'monospace',
    }, st.sub));
  });
  wrap.appendChild(svg);
}

function renderTelemetrySparkline() {
  const wrap = document.getElementById('tel-sparkline-svg-wrap');
  const sumEl = document.getElementById('tel-spark-summary');
  if (!wrap) return;
  clearChildren(wrap);
  const pts = state.telemetryHistory || [];
  if (pts.length === 0) {
    wrap.appendChild(el('span', 'muted small mono', 'No turns plotted yet — waiting for Turn 1.'));
    if (sumEl) sumEl.textContent = '0 turns plotted';
    return;
  }
  const latest = pts[pts.length - 1];
  if (sumEl) {
    sumEl.textContent = `${pts.length} turn(s) · Latest: ${latest.originalTokens} → ${latest.packedTokens} tok (${latest.pct}% saved)`;
  }
  const w = 360;
  const h = 44;
  const svg = svgEl('svg', { viewBox: `0 0 ${w} ${h}`, width: '100%', height: String(h) });
  const maxOrig = Math.max(10, ...pts.map((p) => p.originalTokens));
  const barSlot = Math.max(12, Math.floor((w - 8) / pts.length));
  pts.forEach((pt, idx) => {
    const x = 4 + idx * barSlot;
    const origH = Math.max(4, Math.round((pt.originalTokens / maxOrig) * (h - 10)));
    const packH = Math.max(3, Math.round((pt.packedTokens / maxOrig) * (h - 10)));
    svg.appendChild(svgEl('rect', { x, y: h - 4 - origH, width: Math.max(4, barSlot - 6), height: origH, rx: 2, fill: 'rgba(148,163,184,0.28)' }));
    svg.appendChild(svgEl('rect', { x, y: h - 4 - packH, width: Math.max(4, barSlot - 6), height: packH, rx: 2, fill: 'var(--accent-emerald)' }));
  });
  wrap.appendChild(svg);
}

function renderChatEnvBars() {
  const wrap = document.getElementById('chat-env-bars-wrap');
  const badge = document.getElementById('chat-env-badge');
  if (!wrap) return;
  clearChildren(wrap);
  const hw = state.hardware;
  const s = state.settings;
  const st = hw?.storage;
  const gpu = hw?.gpu;
  if (!hw) {
    wrap.appendChild(el('span', 'muted small mono', 'Probing RAM, Storage, GPU & CPU…'));
    return;
  }
  if (badge) {
    badge.textContent = `${(st?.storageType || 'disk').toUpperCase()} · ${s?.computeBackend || 'auto'} · ${s?.kvCacheDtype || 'q8_0'}`;
  }
  const ramPct = Math.min(100, Math.max(5, Math.round(hw.memoryUsagePct || 0)));
  const diskPct = st && st.totalGb > 0 ? Math.min(100, Math.max(5, Math.round(((st.totalGb - st.availableGb) / st.totalGb) * 100))) : 25;
  const svg = svgEl('svg', { viewBox: '0 0 320 44', width: '100%', height: '44' });
  svg.appendChild(svgEl('text', { x: 2, y: 12, fill: 'var(--chart-label)', 'font-size': 10, 'font-family': 'monospace' }, `RAM ${hw.freeMemoryGb}G/${hw.totalMemoryGb}G`));
  svg.appendChild(svgEl('rect', { x: 112, y: 4, width: 204, height: 8, rx: 4, fill: 'var(--chart-track)' }));
  svg.appendChild(svgEl('rect', { x: 112, y: 4, width: Math.round((ramPct / 100) * 204), height: 8, rx: 4, fill: 'var(--accent-cyan)' }));
  svg.appendChild(svgEl('text', { x: 2, y: 31, fill: 'var(--chart-label)', 'font-size': 10, 'font-family': 'monospace' }, `DSK ${(st?.storageType || '?').toUpperCase()} ${st?.availableGb ?? 0}G`));
  svg.appendChild(svgEl('rect', { x: 112, y: 23, width: 204, height: 8, rx: 4, fill: 'var(--chart-track)' }));
  svg.appendChild(svgEl('rect', { x: 112, y: 23, width: Math.round((diskPct / 100) * 204), height: 8, rx: 4, fill: gpu?.wgpuAvailable ? '#a78bfa' : '#34d399' }));
  wrap.appendChild(svg);
}

function renderXrayBudgetBar(sections, origTokens, packedTokens) {
  const wrap = document.getElementById('xray-budget-viz');
  if (!wrap) return;
  clearChildren(wrap);
  const parts = [
    { name: '1.Sys', val: String(sections.system_instructions || '').length, color: '#38bdf8' },
    { name: '2.Goal', val: String(sections.goal_and_constraints || '').length, color: '#60a5fa' },
    { name: '3.Graph', val: String(sections.stable_task_graph_slice || '').length, color: '#a78bfa' },
    { name: '4.EpMem', val: String(sections.episodic_concepts || '').length, color: '#34d399' },
    { name: '5.Tools', val: String(sections.available_tool_engrams || '').length, color: '#fbbf24' },
    { name: '6.WorkMem', val: String(sections.dynamic_working_memory || '').length, color: '#fb7185' },
  ];
  const totalChars = Math.max(1, parts.reduce((acc, p) => acc + Math.max(1, p.val), 0));
  const w = 640;
  const svg = svgEl('svg', { viewBox: `0 0 ${w} 34`, width: '100%', height: '34' });
  let cursorX = 0;
  parts.forEach((p, idx) => {
    const shareW = idx === parts.length - 1 ? w - cursorX : Math.max(28, Math.round((Math.max(1, p.val) / totalChars) * w));
    svg.appendChild(svgEl('rect', { x: cursorX, y: 2, width: Math.max(2, shareW - 2), height: 14, rx: 3, fill: p.color }));
    if (shareW >= 48) {
      svg.appendChild(svgEl('text', { x: cursorX + 4, y: 30, fill: 'var(--text-muted)', 'font-size': 10, 'font-family': 'monospace' }, `${p.name}:${Math.ceil(p.val / 4)}t`));
    }
    cursorX += shareW;
  });
  wrap.appendChild(svg);
  if (origTokens !== undefined && packedTokens !== undefined) {
    wrap.appendChild(el('div', 'muted small mono', `Packed ${packedTokens} tokens (saved ${Math.max(0, origTokens - packedTokens)} from ${origTokens} original tokens)`));
  }
}

async function sendChatMessage(event) {
  if (event && typeof event.preventDefault === 'function') event.preventDefault();
  const inputEl = document.getElementById('chat-input');
  const text = inputEl.value.trim();
  if (!text && state.pendingImages.length === 0) return;

  const backend = document.getElementById('chat-backend').value;
  if (backend === 'runtime' && state.pendingImages.length > 0) {
    showToast('Native .nexus Runtime supports text prompts only; switch Backend to NEXUS Proxy (:11435) for Vision Airlock images.', 'err');
    return;
  }

  const overrideModel = document.getElementById('chat-model-override').value.trim();
  const selectedModel = overrideModel || document.getElementById('chat-model-select').value;
  if (!selectedModel) {
    showToast('Select a discovered model or enter a model override tag first.', 'err');
    return;
  }
  if (backend === 'runtime' && selectedModel.toLowerCase().endsWith('.nxm')) {
    showToast('Selected .nxm v2 file is inspected in Tab 02 / Tab 05 Fourth Mode; switch to a .nexus v1 model or NEXUS Proxy for chat.', 'err');
    return;
  }

  const streamEnabled = document.getElementById('chat-stream-toggle').checked;
  const sessionId = document.getElementById('chat-session-id').value.trim() || 'studio-session-1';
  if (sessionId !== state.currentSessionId) {
    switchChatSession(sessionId);
  }
  const activeSession = ensureChatSession(sessionId);

  const attachedImages = state.pendingImages.map((img) => {
    const alreadySeen = activeSession.seenImageHashes.has(img.hash);
    if (alreadySeen) {
      activeSession.dedupedImageCount += 1;
      state.dedupedImageCount = activeSession.dedupedImageCount;
    } else {
      activeSession.seenImageHashes.add(img.hash);
    }
    return { ...img, deduped: alreadySeen };
  });

  state.messages.push({
    role: 'user',
    text,
    images: attachedImages,
    meta: `${selectedModel} · ${backend === 'proxy' ? 'NEXUS Proxy' : '.nexus Runtime'}`,
  });

  state.pendingImages = [];
  inputEl.value = '';
  renderVisionPreviews();

  const assistantMsg = {
    role: 'assistant',
    text: '',
    meta: 'streaming...',
    failed: false,
  };
  state.messages.push(assistantMsg);
  renderChatMessages();

  const systemPrompt = (document.getElementById('chat-system-prompt')?.value || '').trim();
  const apiMessages = [];
  if (systemPrompt) {
    apiMessages.push({ role: 'system', content: systemPrompt });
  }
  for (const m of state.messages) {
    if (m.role !== 'user' && !(m.role === 'assistant' && m !== assistantMsg && !m.failed && String(m.text || '').trim())) continue;
    if (backend === 'proxy' && m.images && m.images.length > 0) {
      const parts = [];
      if (m.text) {
        parts.push({ type: 'text', text: m.text });
      }
      for (const img of m.images) {
        if (img.dataUrl) {
          parts.push({ type: 'image_url', image_url: { url: img.dataUrl } });
        }
      }
      apiMessages.push({ role: m.role, content: parts.length > 0 ? parts : (m.text || '') });
    } else {
      const imgSummary = m.images && m.images.length > 0
        ? `\n[Attached ${m.images.length} image(s): ${m.images.map((i) => i.name).join(', ')}]`
        : '';
      apiMessages.push({ role: m.role, content: `${m.text || ''}${imgSummary}` });
    }
  }

  const tempVal = Number(document.getElementById('chat-temp')?.value);
  const maxTokVal = Number(document.getElementById('chat-max-tokens')?.value);
  const topPVal = Number(document.getElementById('chat-top-p')?.value);
  const seedRaw = document.getElementById('chat-seed')?.value?.trim() || '';
  const seedVal = seedRaw !== '' ? Number(seedRaw) : null;

  const requestBody = {
    model: selectedModel,
    messages: apiMessages,
    stream: streamEnabled,
    session_id: sessionId,
  };
  if (Number.isFinite(tempVal)) requestBody.temperature = tempVal;
  if (Number.isFinite(maxTokVal) && maxTokVal > 0) requestBody.max_tokens = Math.floor(maxTokVal);
  if (Number.isFinite(topPVal)) requestBody.top_p = topPVal;
  if (seedVal !== null && Number.isInteger(seedVal) && seedVal >= 0) requestBody.seed = seedVal;

  const endpoint =
    backend === 'runtime'
      ? '/api/runtime/v1/chat/completions'
      : '/api/proxy/v1/chat/completions';

  const sendBtn = document.getElementById('btn-chat-send');
  const stopBtn = document.getElementById('btn-chat-stop');
  sendBtn.disabled = true;
  stopBtn.classList.remove('hidden');

  const controller = new AbortController();
  state.activeAbortController = controller;

  const startTime = performance.now();
  let firstTokenTime = null;
  let tokenCount = 0;

  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Nexus-Session-Id': sessionId,
      },
      body: JSON.stringify(requestBody),
      signal: controller.signal,
    });

    const hdrPrefix = response.headers.get('x-nexus-prefix-hash');
    const hdrOrig = response.headers.get('x-nexus-original-tokens');
    const hdrPacked = response.headers.get('x-nexus-packed-tokens');
    const hdrSaved = response.headers.get('x-nexus-tokens-saved');
    const hdrVision = response.headers.get('x-nexus-vision-images-deduped');
    const hdrExecMode = response.headers.get('x-nexus-execution-mode');

    let tokensSavedDisplay = '--';
    let tokensSavedPct = null;
    if (hdrOrig && hdrPacked && Number(hdrOrig) > 0) {
      const pct = Number((((Number(hdrOrig) - Number(hdrPacked)) / Number(hdrOrig)) * 100).toFixed(1));
      tokensSavedPct = pct;
      tokensSavedDisplay = pct >= 0 ? `${pct}%` : `+${Math.abs(pct)}% (packed overhead)`;
    } else if (hdrSaved && Number.isFinite(Number(hdrSaved))) {
      const savedNum = Number(hdrSaved);
      tokensSavedPct = savedNum;
      tokensSavedDisplay = `${hdrSaved} tok`;
    }

    updateTelemetry({
      prefixHash: hdrPrefix || 'local-active',
      originalTokens: hdrOrig ?? '--',
      packedTokens: hdrPacked ?? '--',
      tokensSavedPct,
      tokensSavedDisplay,
      visionDeduped: hdrVision ? Number(hdrVision) : activeSession.dedupedImageCount,
      executionMode: hdrExecMode || (backend === 'runtime' ? 'runtime' : '--'),
    });

    if (!response.ok) {
      const errBody = await response.text();
      assistantMsg.text = `Error (HTTP ${response.status}): ${errBody}`;
      assistantMsg.meta = 'failed';
      assistantMsg.failed = true;
      renderChatMessages();
      saveChatSessionsToStorage();
      return;
    }

    const contentType = response.headers.get('content-type') || '';
    const isStreamFrame =
      streamEnabled &&
      response.body &&
      (contentType.includes('text/event-stream') ||
        contentType.includes('ndjson') ||
        contentType.includes('stream'));

    if (isStreamFrame) {
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';

        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line) continue;
          const dataStr = line.startsWith('data:') ? line.slice(5).trim() : line;
          if (!dataStr || dataStr === '[DONE]') continue;
          try {
            const parsed = JSON.parse(dataStr);
            const delta =
              parsed?.choices?.[0]?.delta?.content ??
              parsed?.message?.content ??
              parsed?.response ??
              '';
            if (delta) {
              if (firstTokenTime === null) {
                firstTokenTime = performance.now();
              }
              tokenCount += Math.max(1, delta.trim().split(/\s+/).filter(Boolean).length);
              assistantMsg.text += delta;
              scheduleStreamRender();
            }
          } catch {
            // Ignore partial SSE comment/keepalive frames
          }
        }
      }
    } else {
      const rawText = await response.text();
      let json;
      try {
        json = JSON.parse(rawText);
      } catch {
        json = { raw: rawText };
      }
      firstTokenTime = performance.now();
      const content =
        json?.choices?.[0]?.message?.content ??
        json?.message?.content ??
        json?.raw ??
        JSON.stringify(json, null, 2);
      assistantMsg.text = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
      tokenCount = Math.max(1, assistantMsg.text.trim().split(/\s+/).filter(Boolean).length);
    }

    const totalSec = Math.max(0.001, (performance.now() - startTime) / 1000);
    const ttftMs = firstTokenTime !== null ? Math.round(firstTokenTime - startTime) : Math.round(totalSec * 1000);
    const tps = Number((tokenCount / totalSec).toFixed(1));
    assistantMsg.meta = `${ttftMs}ms TTFT · ${tps} tok/s`;
    updateTelemetry({ ttftMs, tps });
    renderChatMessages();
    saveChatSessionsToStorage();
    updateOnboardingChecklist();
  } catch (err) {
    assistantMsg.failed = true;
    if (err && err.name === 'AbortError') {
      assistantMsg.meta = 'stopped';
    } else {
      assistantMsg.text = `Request failed: ${err instanceof Error ? err.message : String(err)}`;
      assistantMsg.meta = 'error';
    }
    renderChatMessages();
    saveChatSessionsToStorage();
  } finally {
    sendBtn.disabled = false;
    stopBtn.classList.add('hidden');
    state.activeAbortController = null;
  }
}

// =============================================================================
// Tab 2: Model Library & Unified `.nexus` Converter
// =============================================================================

async function inspectNativeModel(modelName) {
  const card = document.getElementById('model-inspect-card');
  const titleEl = document.getElementById('model-inspect-title');
  const outEl = document.getElementById('model-inspect-out');
  if (!card || !outEl) return;
  card.classList.remove('hidden');
  if (titleEl) titleEl.textContent = `Model Inspector · ${modelName}`;
  outEl.textContent = `Querying /api/runtime/nexus/models/inspect?model=${modelName}...`;
  try {
    const resp = await fetch(`/api/runtime/nexus/models/inspect?model=${encodeURIComponent(modelName)}`);
    const raw = await resp.text();
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = { raw };
    }
    outEl.textContent = `HTTP ${resp.status}\n${JSON.stringify(parsed, null, 2)}`;
  } catch (err) {
    outEl.textContent = `Model inspect failed (ensure nexus-runtime :11436 is running): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function refreshModels() {
  const tbody = document.getElementById('models-table-body');
  const summaryEl = document.getElementById('models-source-summary');
  const chatSelect = document.getElementById('chat-model-select');

  try {
    const resp = await fetch('/api/desktop/models');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();

    summaryEl.textContent = `Ollama: ${data.sources.ollamaOnline ? 'ON' : 'OFF'} · Runtime: ${data.sources.runtimeOnline ? 'ON' : 'OFF'} · Local .nexus: ${data.sources.localFilesScanned}`;

    const prevSelection = chatSelect.value;
    clearChildren(chatSelect);
    const placeholderOpt = document.createElement('option');
    placeholderOpt.value = '';
    placeholderOpt.textContent = '-- Select Discovered Model --';
    placeholderOpt.disabled = true;
    chatSelect.appendChild(placeholderOpt);

    const govSelect = document.getElementById('gov-model-select');
    const prevGovSel = govSelect?.value || '';
    if (govSelect) {
      clearChildren(govSelect);
      const universalOpt = document.createElement('option');
      universalOpt.value = 'nexus-universal-600b';
      universalOpt.textContent = 'nexus-universal-600b (.nxm Universal)';
      govSelect.appendChild(universalOpt);
    }

    clearChildren(tbody);
    if (!data.models || data.models.length === 0) {
      placeholderOpt.selected = true;
      const tr = document.createElement('tr');
      const td = el(
        'td',
        'muted',
        'No models discovered yet. Start Ollama (:11434), nexus-runtime (:11436), or place compiled .nexus/.nxm files in the models directory.'
      );
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      updateOnboardingChecklist();
      return;
    }

    for (const model of data.models) {
      const opt = document.createElement('option');
      opt.value = model.name;
      opt.textContent = `${model.name} [${model.source}]`;
      chatSelect.appendChild(opt);

      if (govSelect) {
        const gOpt = document.createElement('option');
        gOpt.value = model.name;
        gOpt.textContent = `${model.name} (${model.format || model.source})`;
        govSelect.appendChild(gOpt);
      }

      const tr = document.createElement('tr');
      const tdName = el('td', 'mono', model.name);
      const tdSource = document.createElement('td');
      const badgeClass =
        model.source === 'ollama'
          ? 'badge badge-cyan'
          : model.source === 'nexus-runtime'
            ? 'badge badge-emerald'
            : 'badge badge-violet';
      tdSource.appendChild(el('span', badgeClass, model.source));
      if (Array.isArray(model.capabilities) && model.capabilities.length > 0) {
        const capWrap = el('div', 'cap-chip-wrap');
        for (const cap of model.capabilities.slice(0, 5)) {
          capWrap.appendChild(el('span', 'badge badge-muted', String(cap)));
        }
        tdSource.appendChild(capWrap);
      }

      const tdFormat = el(
        'td',
        'mono small',
        [model.format, model.quantization].filter(Boolean).join(' / ') || '--'
      );
      const tdSize = el('td', 'mono small', formatBytes(model.sizeBytes));
      const tdAction = document.createElement('td');
      tdAction.className = 'inline-actions-row';

      const useBtn = el('button', 'btn btn-ghost btn-xs', 'Chat');
      useBtn.type = 'button';
      useBtn.addEventListener('click', () => {
        chatSelect.value = model.name;
        const isRuntimeNative = model.source === 'nexus-runtime' || model.source === 'local-file';
        document.getElementById('chat-backend').value = isRuntimeNative ? 'runtime' : 'proxy';
        document.getElementById('tab-btn-chat').click();
      });
      tdAction.appendChild(useBtn);

      if (model.source === 'nexus-runtime' || model.source === 'local-file') {
        const inspectBtn = el('button', 'btn btn-ghost btn-xs', 'Inspect');
        inspectBtn.type = 'button';
        inspectBtn.addEventListener('click', () => void inspectNativeModel(model.name));
        tdAction.appendChild(inspectBtn);

        const verifyBtn = el('button', 'btn btn-ghost btn-xs', 'Verify');
        verifyBtn.type = 'button';
        verifyBtn.addEventListener('click', () => void verifyUniversalFormatLive(model.name));
        tdAction.appendChild(verifyBtn);
      }

      tr.appendChild(tdName);
      tr.appendChild(tdSource);
      tr.appendChild(tdFormat);
      tr.appendChild(tdSize);
      tr.appendChild(tdAction);
      tbody.appendChild(tr);
    }

    if (govSelect && prevGovSel && Array.from(govSelect.options).some((o) => o.value === prevGovSel)) {
      govSelect.value = prevGovSel;
    }

    if (prevSelection && Array.from(chatSelect.options).some((o) => o.value === prevSelection)) {
      chatSelect.value = prevSelection;
    } else if (data.models.length > 0) {
      chatSelect.value = data.models[0].name;
    }
    updateOnboardingChecklist();
  } catch (err) {
    summaryEl.textContent = `Model scan failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function handleConvertSubmit(event) {
  event.preventDefault();
  const logEl = document.getElementById('conv-output-log');
  const btn = document.getElementById('btn-convert-run');
  btn.disabled = true;
  logEl.textContent = 'Running conversion validator / compiler...';

  const body = {
    sourceKind: document.getElementById('conv-source-kind').value,
    source: document.getElementById('conv-source').value.trim(),
    outputName: document.getElementById('conv-output').value.trim() || undefined,
    policy: document.getElementById('conv-policy').value,
    groupSize: Number(document.getElementById('conv-group-size').value),
    verifyDigest: document.getElementById('conv-verify-digest')?.checked ?? false,
    dryRun: document.getElementById('conv-dry-run').checked,
  };

  try {
    const resp = await fetch('/api/desktop/convert', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const rawText = await resp.text();
    let data;
    try {
      data = JSON.parse(rawText);
    } catch {
      data = { ok: false, error: rawText || `HTTP ${resp.status}` };
    }
    const lines = [];
    lines.push(`Status: ${data.ok ? 'OK' : 'ACTION REQUIRED / ERROR'} (HTTP ${resp.status})`);
    if (Array.isArray(data.command)) {
      lines.push(`Command: ${data.command.join(' ')}`);
    }
    if (data.outputPath) {
      lines.push(`Target .nexus Output: ${data.outputPath}`);
    }
    if (data.hint) {
      lines.push(`Hint: ${data.hint}`);
    }
    if (data.error) {
      lines.push(`Error: ${data.error}`);
    }
    if (data.parsedMetrics) {
      lines.push(`Metrics:\n${JSON.stringify(data.parsedMetrics, null, 2)}`);
    }
    if (data.stdout) {
      lines.push(`STDOUT:\n${data.stdout}`);
    }
    if (data.stderr) {
      lines.push(`STDERR:\n${data.stderr}`);
    }
    logEl.textContent = lines.join('\n');
    if (data.ok && !data.dryRun) {
      void refreshModels();
    }
  } catch (err) {
    logEl.textContent = `Converter request failed: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    btn.disabled = false;
  }
}

function initImportHelpers() {
  const ollamaInput = document.getElementById('helper-ollama-tag');
  const hfInput = document.getElementById('helper-hf-repo');
  const mambaInput = document.getElementById('helper-mamba-repo');

  ollamaInput.addEventListener('input', () => {
    const val = ollamaInput.value.trim() || 'qwen2.5:7b';
    document.getElementById('helper-ollama-cmd').textContent = `ollama pull ${val}`;
  });
  hfInput.addEventListener('input', () => {
    const val = hfInput.value.trim() || 'Qwen/Qwen2.5-3B-Instruct';
    document.getElementById('helper-hf-cmd').textContent = `huggingface-cli download ${val} --local-dir ./models/hf`;
  });
  mambaInput.addEventListener('input', () => {
    const val = mambaInput.value.trim() || 'state-spaces/mamba-2.8b-hf';
    document.getElementById('helper-mamba-cmd').textContent = `huggingface-cli download ${val} --local-dir ./models/mamba`;
  });

  for (const btn of document.querySelectorAll('[data-copy-target]')) {
    btn.addEventListener('click', async () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      if (!navigator.clipboard) {
        showToast('Clipboard unavailable in this context — copy manually', 'err');
        return;
      }
      try {
        await navigator.clipboard.writeText(target.textContent);
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => {
          btn.textContent = orig;
        }, 1200);
      } catch {
        showToast('Clipboard write blocked — copy manually', 'err');
      }
    });
  }
}

// =============================================================================
// Tab 3: Graphical MCP Toolkit & State Inspector
// =============================================================================

function sideEffectBadgeClass(level) {
  if (level === 'destructive') return 'badge badge-rose';
  if (level === 'write') return 'badge badge-amber';
  return 'badge badge-emerald';
}

function setMcpBanner(message, isError = false) {
  const banner = document.getElementById('mcp-status-banner');
  if (!banner) return;
  if (!message) {
    banner.classList.add('hidden');
    banner.classList.remove('err');
    banner.textContent = '';
    return;
  }
  banner.textContent = message;
  banner.classList.remove('hidden');
  banner.classList.toggle('err', isError);
}

async function refreshMcpState() {
  let summaryOk = false;
  // 1. Summary counts
  try {
    const resp = await fetch('/api/proxy/nexus/state/summary');
    if (resp.ok) {
      const s = await resp.json();
      document.getElementById('cnt-tools').textContent = String(s.tool_cards ?? 0);
      document.getElementById('cnt-artifacts').textContent = String(s.artifacts ?? 0);
      document.getElementById('cnt-nodes').textContent = String(s.task_nodes ?? 0);
      document.getElementById('cnt-edges').textContent = String(s.task_edges ?? 0);
      document.getElementById('cnt-memories').textContent = String(s.episodic_memories ?? 0);
      summaryOk = true;
      setMcpBanner('', false);
    } else {
      setMcpBanner(`nexus-proxy returned HTTP ${resp.status} for /nexus/state/summary. Check Tab 08 Settings.`, true);
    }
  } catch (err) {
    setMcpBanner(`nexus-proxy (:11435) offline (${err instanceof Error ? err.message : 'unreachable'}). Start nexus-proxy in Tab 08 Settings.`, true);
  }

  if (!summaryOk) {
    for (const id of ['cnt-tools', 'cnt-artifacts', 'cnt-nodes', 'cnt-edges', 'cnt-memories']) {
      document.getElementById(id).textContent = '--';
    }
  }

  // 2. Registered ToolCards
  try {
    const resp = await fetch('/api/proxy/nexus/tools');
    if (resp.ok) {
      const data = await resp.json();
      const tools = Array.isArray(data) ? data : data.tools ?? [];
      renderToolList(tools);
    }
  } catch {
    // Banner already indicates proxy status
  }

  // 3. Airlock artifacts list
  try {
    const resp = await fetch('/api/proxy/nexus/artifacts');
    if (resp.ok) {
      const data = await resp.json();
      const artifacts = Array.isArray(data) ? data : data.artifacts ?? [];
      renderArtifactList(artifacts);
    }
  } catch {
    // Banner already indicates proxy status
  }

  await Promise.all([
    loadTaskGraph(),
    refreshMemoriesList(),
    refreshFailuresList(),
  ]);
}

function renderToolList(tools) {
  const container = document.getElementById('router-results');
  clearChildren(container);
  if (!tools || tools.length === 0) {
    container.appendChild(
      el('div', 'muted small', 'No ToolCards returned. Start nexus-proxy (:11435) or register tools via nexus-cli.')
    );
    return;
  }

  for (const item of tools) {
    const card = item.card ?? item;
    const score = item.score ?? item.combined_score;
    const row = el('div', 'list-item');
    const top = el('div', 'list-item-row');
    const title = el('strong', 'mono', card.tool_name || card.id || 'unknown');
    const badge = el('span', sideEffectBadgeClass(card.side_effect_level), card.side_effect_level || 'readonly');
    top.appendChild(title);
    if (score !== undefined) {
      top.appendChild(el('span', 'badge badge-cyan mono', `score ${Number(score).toFixed(3)}`));
    }
    top.appendChild(badge);
    row.appendChild(top);
    row.appendChild(el('div', 'muted small', card.one_line_purpose || card.compact_signature || ''));

    const loadBtn = el('button', 'btn btn-ghost btn-xs', 'Load in Sandbox');
    loadBtn.type = 'button';
    loadBtn.addEventListener('click', () => {
      document.getElementById('sandbox-tool-name').value = card.tool_name || card.id || '';
      const lvl = card.side_effect_level || 'readonly';
      document.getElementById('sandbox-side-effect').value = lvl;
      updateSandboxBadge();
    });
    row.appendChild(loadBtn);
    container.appendChild(row);
  }
}

async function handleRouterSubmit(event) {
  event.preventDefault();
  const q = document.getElementById('router-query').value.trim();
  const topK = Number(document.getElementById('router-topk').value) || 5;
  const container = document.getElementById('router-results');
  clearChildren(container);
  container.appendChild(el('div', 'muted small', 'Querying hybrid router...'));

  try {
    const url = `/api/proxy/nexus/tools/route?q=${encodeURIComponent(q)}&top_k=${encodeURIComponent(String(topK))}`;
    const resp = await fetch(url);
    const data = await resp.json();
    if (!resp.ok) {
      clearChildren(container);
      container.appendChild(el('div', 'muted small', `Router unavailable: ${data.error || resp.status}`));
      return;
    }
    const items = Array.isArray(data) ? data : data.results ?? data.tools ?? [];
    renderToolList(items);
  } catch (err) {
    clearChildren(container);
    container.appendChild(el('div', 'muted small', `Error: ${err instanceof Error ? err.message : String(err)}`));
  }
}

function updateSandboxBadge() {
  const lvl = document.getElementById('sandbox-side-effect').value;
  const badge = document.getElementById('sandbox-effect-badge');
  badge.className = sideEffectBadgeClass(lvl);
  badge.textContent = lvl;
}

async function handleSandboxSubmit(event) {
  event.preventDefault();
  const outEl = document.getElementById('sandbox-output');
  const toolName = document.getElementById('sandbox-tool-name').value.trim();
  const sideEffect = document.getElementById('sandbox-side-effect').value;
  const approved = document.getElementById('sandbox-approve').checked;
  const sessionId = document.getElementById('graph-session-id')?.value.trim() || 'studio-session-1';

  // SECURITY: Enforce explicit human approval gate in UI for write/destructive calls (OWASP ASVS V4.1).
  if ((sideEffect === 'write' || sideEffect === 'destructive') && !approved) {
    outEl.textContent = `Blocked: '${sideEffect}' tool calls require checking the explicit approval checkbox first.`;
    return;
  }

  let parsedArgs;
  try {
    parsedArgs = JSON.parse(document.getElementById('sandbox-args').value || '{}');
  } catch {
    outEl.textContent = 'Invalid JSON in arguments field.';
    return;
  }

  outEl.textContent = 'Executing through NEXUS Verifier -> Cache -> Airlock...';
  try {
    const resp = await fetch('/api/proxy/nexus/tools/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        session_id: sessionId,
        tool_name: toolName,
        args: parsedArgs,
        side_effect_level: sideEffect,
        approved,
      }),
    });
    const data = await resp.json();
    outEl.textContent = JSON.stringify(data, null, 2);
    if (data.raw_artifact_id) {
      document.getElementById('airlock-artifact-id').value = data.raw_artifact_id;
    }
    if (resp.ok) {
      void refreshMcpState();
    }
  } catch (err) {
    outEl.textContent = `Execution failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

function renderArtifactList(artifacts) {
  const wrap = document.getElementById('airlock-list');
  if (!wrap) return;
  clearChildren(wrap);
  if (!artifacts || artifacts.length === 0) {
    wrap.appendChild(el('div', 'muted small', 'No Airlock artifacts archived yet.'));
    return;
  }
  for (const art of artifacts.slice(0, 12)) {
    const row = el('div', 'list-item');
    const top = el('div', 'list-item-row');
    top.appendChild(el('strong', 'mono small', `${art.tool_name || 'artifact'} (${formatBytes(art.byte_size)})`));
    const inspectBtn = el('button', 'btn btn-ghost btn-xs', 'Select');
    inspectBtn.type = 'button';
    inspectBtn.addEventListener('click', () => {
      document.getElementById('airlock-artifact-id').value = art.id;
    });
    top.appendChild(inspectBtn);
    row.appendChild(top);
    row.appendChild(el('div', 'mono small muted', art.id));
    wrap.appendChild(row);
  }
}

async function handleAirlockQuery(event) {
  event.preventDefault();
  const outEl = document.getElementById('airlock-output');
  const artifactId = document.getElementById('airlock-artifact-id').value.trim();
  const query = document.getElementById('airlock-query-expr').value.trim();
  if (!artifactId || !query) {
    outEl.textContent = 'Provide both an artifact ID and query expression (e.g., lines:1-15).';
    return;
  }

  outEl.textContent = 'Running Airlock structural extraction...';
  try {
    const resp = await fetch('/api/proxy/nexus/airlock/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ artifact_id: artifactId, query }),
    });
    const data = await resp.json();
    outEl.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    outEl.textContent = `Airlock query failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function handleAirlockSampleIngest() {
  const outEl = document.getElementById('airlock-output');
  const sampleLines = Array.from({ length: 80 }, (_, i) => `line_${i + 1}: NEXUS Airlock telemetry entry value=${(i + 1) * 7}`).join('\n');
  outEl.textContent = 'Ingesting sample payload through Data Airlock...';
  try {
    const resp = await fetch('/api/proxy/nexus/airlock/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tool_name: 'studio:sample_log',
        args: { source: 'desktop-ui' },
        payload: sampleLines,
      }),
    });
    const data = await resp.json();
    outEl.textContent = JSON.stringify(data, null, 2);
    if (data.artifact_id) {
      document.getElementById('airlock-artifact-id').value = data.artifact_id;
    }
    if (resp.ok) {
      void refreshMcpState();
    }
  } catch (err) {
    outEl.textContent = `Ingest failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function handleAirlockFileUpload(fileList) {
  const file = fileList && fileList[0];
  if (!file) return;
  const outEl = document.getElementById('airlock-output');
  if (file.size > 4 * 1024 * 1024) {
    showToast(`File '${file.name}' exceeds 4 MiB Airlock upload limit`, 'err');
    return;
  }
  outEl.textContent = `Uploading '${file.name}' into Data Airlock...`;
  try {
    const text = await file.text();
    const resp = await fetch('/api/proxy/nexus/airlock/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tool_name: 'studio:file_upload',
        args: { filename: file.name, byte_size: file.size },
        payload: text,
      }),
    });
    const data = await resp.json();
    outEl.textContent = `HTTP ${resp.status}\n${JSON.stringify(data, null, 2)}`;
    if (data.artifact_id) {
      document.getElementById('airlock-artifact-id').value = data.artifact_id;
    }
    if (resp.ok) {
      showToast(`Ingested '${file.name}' into Airlock`, 'ok');
      void refreshMcpState();
    } else {
      showToast(`Airlock upload error: ${data.error || resp.status}`, 'err');
    }
  } catch (err) {
    outEl.textContent = `File ingest failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function refreshMemoriesList() {
  const listEl = document.getElementById('memory-list');
  if (!listEl) return;
  const sid = (document.getElementById('mem-session-id')?.value || '').trim();
  const qs = sid ? `session_id=${encodeURIComponent(sid)}&limit=50` : 'limit=50';
  try {
    const resp = await fetch(`/api/proxy/nexus/memories?${qs}`);
    if (!resp.ok) {
      clearChildren(listEl);
      listEl.appendChild(el('div', 'muted small', `Memories endpoint unavailable (HTTP ${resp.status}).`));
      return;
    }
    const data = await resp.json();
    const rows = Array.isArray(data.memories) ? data.memories : [];
    clearChildren(listEl);
    if (rows.length === 0) {
      listEl.appendChild(el('div', 'muted small', sid ? `No episodic memories stored for '${sid}'.` : 'No episodic memories stored yet.'));
      return;
    }
    for (const mem of rows) {
      const item = el('div', 'list-item');
      const top = el('div', 'list-item-row');
      top.appendChild(el('strong', 'mono small', `${mem.entry_type || 'fact'} · conf ${Number(mem.confidence ?? 0.9).toFixed(2)}`));
      const right = el('div', 'bench-controls');
      right.appendChild(el('span', 'badge badge-cyan mono', mem.session_id || 'default'));
      const delBtn = el('button', 'btn btn-danger btn-xs', 'Delete');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => void deleteMemoryEntry(mem.id, mem.session_id));
      right.appendChild(delBtn);
      top.appendChild(right);
      item.appendChild(top);
      item.appendChild(el('div', 'small', mem.content || ''));
      item.appendChild(el('div', 'mono small muted', mem.id || ''));
      listEl.appendChild(item);
    }
  } catch {
    clearChildren(listEl);
    listEl.appendChild(el('div', 'muted small', 'Connect nexus-proxy (:11435) to browse Episodic Memory.'));
  }
}

async function handleMemorySubmit(event) {
  event.preventDefault();
  const session_id = (document.getElementById('mem-session-id')?.value || '').trim() || 'studio-session-1';
  const entry_type = document.getElementById('mem-entry-type')?.value || 'fact';
  const confidence = Math.max(0, Math.min(1, numOr(document.getElementById('mem-confidence')?.value, 0.95)));
  const contentInput = document.getElementById('mem-content');
  const content = (contentInput?.value || '').trim();
  if (!content) {
    showToast('Enter memory content first.', 'err');
    return;
  }
  try {
    const resp = await fetch('/api/proxy/nexus/memories', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id, entry_type, confidence, content }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showToast(`Store memory failed: ${data.error || resp.status}`, 'err');
      return;
    }
    if (contentInput) contentInput.value = '';
    showToast(`Stored ${entry_type} memory`, 'ok');
    await refreshMcpState();
  } catch (err) {
    showToast(`Store memory failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function deleteMemoryEntry(id, sessionId) {
  try {
    const resp = await fetch('/api/proxy/nexus/memories/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, session_id: sessionId || undefined }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.deleted) {
      showToast(`Delete failed: ${data.error || resp.status}`, 'err');
      return;
    }
    showToast(`Deleted memory '${id}'`, 'ok');
    await refreshMcpState();
  } catch (err) {
    showToast(`Delete failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function refreshFailuresList() {
  const listEl = document.getElementById('failure-list');
  if (!listEl) return;
  const sid = (document.getElementById('mem-session-id')?.value || '').trim();
  const qs = sid ? `?session_id=${encodeURIComponent(sid)}` : '';
  try {
    const resp = await fetch(`/api/proxy/nexus/failures${qs}`);
    if (!resp.ok) {
      clearChildren(listEl);
      listEl.appendChild(el('div', 'muted small', `Failures endpoint unavailable (HTTP ${resp.status}).`));
      return;
    }
    const data = await resp.json();
    const rows = Array.isArray(data.failures) ? data.failures : [];
    clearChildren(listEl);
    if (rows.length === 0) {
      listEl.appendChild(el('div', 'muted small', 'No active Failure Memory blocks recorded.'));
      return;
    }
    for (const f of rows) {
      const item = el('div', 'list-item');
      const top = el('div', 'list-item-row');
      top.appendChild(el('strong', 'mono small', f.tool_name || 'tool'));
      top.appendChild(el('span', 'badge badge-rose mono', `${f.failure_count ?? 1}x · ${f.session_id || 'default'}`));
      item.appendChild(top);
      item.appendChild(el('div', 'small', f.last_error || 'Blocked due to repeated failure'));
      item.appendChild(el('div', 'mono small muted', `args_hash: ${String(f.args_hash || '').slice(0, 16)}`));
      listEl.appendChild(item);
    }
  } catch {
    clearChildren(listEl);
    listEl.appendChild(el('div', 'muted small', 'Connect nexus-proxy (:11435) to inspect Failure Memory.'));
  }
}

async function clearFailuresSession() {
  const sid = (document.getElementById('mem-session-id')?.value || '').trim();
  try {
    const resp = await fetch('/api/proxy/nexus/failures/clear', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(sid ? { session_id: sid } : {}),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showToast(`Clear failures failed: ${data.error || resp.status}`, 'err');
      return;
    }
    showToast(`Cleared ${data.cleared ?? 0} Failure Memory block(s)`, 'ok');
    await refreshFailuresList();
  } catch (err) {
    showToast(`Clear failures failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function handleTaskUpdateSubmit(event) {
  event.preventDefault();
  const outEl = document.getElementById('task-update-out');
  const sessionId = document.getElementById('graph-session-id')?.value.trim() || 'studio-session-1';
  const subgoal_id = document.getElementById('task-node-id').value.trim();
  const status = document.getElementById('task-node-status').value;
  const distilled_summary = document.getElementById('task-node-summary').value.trim();
  const provenance_id = document.getElementById('task-node-prov').value.trim();

  outEl.textContent = 'Submitting virtual:task.update to nexus-proxy...';
  try {
    const resp = await fetch('/api/proxy/nexus/tools/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        session_id: sessionId,
        tool_name: 'virtual:task.update',
        args: { subgoal_id, status, distilled_summary, provenance_id },
      }),
    });
    const data = await resp.json();
    outEl.textContent = JSON.stringify(data, null, 2);
    if (resp.ok && data.success) {
      showToast(`Task node '${subgoal_id}' set to ${status}`, 'ok');
      await refreshMcpState();
    }
  } catch (err) {
    outEl.textContent = `Task update failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function handleWorkflowSubmit(event) {
  event.preventDefault();
  const outEl = document.getElementById('workflow-out');
  const session_id = document.getElementById('workflow-session-id').value.trim() || 'studio-workflow-1';
  const approveAll = document.getElementById('workflow-approve').checked;
  let steps;
  try {
    steps = JSON.parse(document.getElementById('workflow-steps-json').value || '[]');
    if (!Array.isArray(steps) || steps.length === 0) {
      throw new Error('Workflow steps must be a non-empty JSON array.');
    }
  } catch (err) {
    outEl.textContent = `Invalid workflow steps JSON: ${err instanceof Error ? err.message : String(err)}`;
    return;
  }

  const normalizedSteps = steps.map((s) => ({
    ...s,
    approved: approveAll ? true : s.approved,
  }));

  outEl.textContent = 'Executing multi-step workflow...';
  try {
    const resp = await fetch('/api/proxy/nexus/workflows/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id, steps: normalizedSteps }),
    });
    const data = await resp.json();
    outEl.textContent = JSON.stringify(data, null, 2);
    if (resp.ok) {
      document.getElementById('graph-session-id').value = session_id;
      await refreshMcpState();
    }
  } catch (err) {
    outEl.textContent = `Workflow execution failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function loadTaskGraph() {
  const sessionId = document.getElementById('graph-session-id').value.trim() || 'studio-session-1';
  const canvas = document.getElementById('graph-svg-container');
  const details = document.getElementById('graph-details');
  clearChildren(canvas);
  clearChildren(details);

  try {
    const resp = await fetch(`/api/proxy/nexus/graph?session_id=${encodeURIComponent(sessionId)}`);
    if (!resp.ok) {
      canvas.appendChild(el('span', 'muted small', `Task graph endpoint unavailable (HTTP ${resp.status}).`));
      return;
    }
    const data = await resp.json();
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    const edges = Array.isArray(data.edges) ? data.edges : [];
    renderTaskGraphSvg(canvas, nodes, edges);

    for (const n of nodes) {
      const item = el('div', 'list-item');
      const row = el('div', 'list-item-row');
      row.appendChild(el('strong', 'mono small', `${n.node_type || 'Node'} · ${n.id}`));
      row.appendChild(el('span', 'badge badge-cyan', n.status || 'active'));
      item.appendChild(row);
      item.appendChild(el('div', 'small muted', n.summary || ''));
      details.appendChild(item);
    }
    for (const e of edges) {
      details.appendChild(el('div', 'mono small muted', `${e.source_id} --[${e.relation}]--> ${e.target_id}`));
    }
  } catch {
    canvas.appendChild(el('span', 'muted small', 'Connect nexus-proxy (:11435) to visualize Task State Graph.'));
  }
}

function renderTaskGraphSvg(container, nodes, edges) {
  if (nodes.length === 0) {
    container.appendChild(el('span', 'muted small', 'No task nodes recorded for this session yet.'));
    return;
  }

  const width = Math.max(460, nodes.length * 165);
  const height = 190;
  const svg = svgEl('svg', { viewBox: `0 0 ${width} ${height}`, width: '100%', height: String(height) });

  const defs = svgEl('defs');
  const marker = svgEl('marker', {
    id: 'nx-arrow',
    viewBox: '0 0 10 10',
    refX: 8,
    refY: 5,
    markerWidth: 6,
    markerHeight: 6,
    orient: 'auto-start-reverse',
  });
  marker.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: '#38bdf8' }));
  defs.appendChild(marker);
  svg.appendChild(defs);

  const positions = new Map();
  nodes.forEach((node, idx) => {
    const x = 85 + idx * 155;
    const y = idx % 2 === 0 ? 60 : 130;
    positions.set(node.id, { x, y });
  });

  // Draw directed edges with arrowheads clipped cleanly outside node boxes
  for (const edge of edges) {
    const src = positions.get(edge.source_id);
    const dst = positions.get(edge.target_id);
    if (!src || !dst) continue;
    const dx = dst.x - src.x;
    const dy = dst.y - src.y;
    const hx = 64;
    const hy = 24;
    const tRaw = Math.min(hx / (Math.abs(dx) || 1e-6), hy / (Math.abs(dy) || 1e-6));
    const t = Number.isFinite(tRaw) && tRaw < 0.48 ? tRaw : 0;
    const x1 = Math.round(src.x + dx * t);
    const y1 = Math.round(src.y + dy * t);
    const x2 = Math.round(dst.x - dx * t);
    const y2 = Math.round(dst.y - dy * t);
    svg.appendChild(
      svgEl('line', {
        x1,
        y1,
        x2,
        y2,
        stroke: '#38bdf8',
        'stroke-width': 1.6,
        'stroke-opacity': 0.8,
        'marker-end': 'url(#nx-arrow)',
      })
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: (x1 + x2) / 2,
          y: (y1 + y2) / 2 - 4,
          fill: 'var(--text-muted)',
          'font-size': 10,
          'text-anchor': 'middle',
        },
        edge.relation
      )
    );
  }

  // Draw interactive nodes
  for (const node of nodes) {
    const pos = positions.get(node.id);
    if (!pos) continue;
    const fill =
      node.status === 'completed'
        ? '#064e3b'
        : node.status === 'failed'
          ? '#4c0519'
          : '#172554';
    const stroke =
      node.status === 'completed'
        ? '#34d399'
        : node.status === 'failed'
          ? '#fb7185'
          : '#38bdf8';
    const group = svgEl('g', { style: 'cursor:pointer' });
    group.addEventListener('click', () => {
      const nid = document.getElementById('task-node-id');
      const nsum = document.getElementById('task-node-summary');
      if (nid) nid.value = node.id || '';
      if (nsum && node.summary) nsum.value = node.summary;
      showToast(`Selected node '${node.id}' (${node.status || 'active'})`, 'ok');
    });
    group.appendChild(
      svgEl('rect', {
        x: pos.x - 62,
        y: pos.y - 22,
        width: 124,
        height: 44,
        rx: 8,
        fill,
        stroke,
        'stroke-width': 1.4,
      })
    );
    group.appendChild(
      svgEl(
        'text',
        { x: pos.x, y: pos.y - 4, fill: '#e6edf7', 'font-size': 11, 'font-weight': 'bold', 'text-anchor': 'middle' },
        String(node.node_type || 'Node').slice(0, 14)
      )
    );
    group.appendChild(
      svgEl(
        'text',
        { x: pos.x, y: pos.y + 12, fill: '#cbd5e1', 'font-size': 9.5, 'text-anchor': 'middle' },
        String(node.id || '').slice(0, 16)
      )
    );
    svg.appendChild(group);
  }

  container.appendChild(svg);
}

// =============================================================================
// Tab 4: Hardware Profiler & Comparative Benchmarks
// =============================================================================

async function refreshHardware() {
  try {
    const sizeB = numOr(document.getElementById('hw-matrix-model-b')?.value, 8);
    const resp = await fetch('/api/desktop/hardware');
    if (!resp.ok) return;
    const hw = await resp.json();
    state.hardware = hw;
    document.getElementById('hw-cpu').textContent = hw.cpuModel;
    const simdLabel = hw.cpuCapabilities?.simdSupport || 'auto';
    document.getElementById('hw-cpu-meta').textContent = `${hw.cpuCores} logical cores · ${hw.platform}/${hw.arch} · SIMD: ${simdLabel}`;
    document.getElementById('hw-ram').textContent = `${hw.freeMemoryGb} GiB free / ${hw.totalMemoryGb} GiB total`;
    document.getElementById('hw-ram-bar').style.width = `${Math.min(100, Math.max(0, hw.memoryUsagePct))}%`;
    document.getElementById('hw-ram-meta').textContent = `${hw.memoryUsagePct}% allocated`;

    const st = hw.storage;
    const storageEl = document.getElementById('hw-storage');
    if (storageEl && st) {
      const usedPct = st.totalGb > 0 ? Math.min(100, Math.max(2, Math.round(((st.totalGb - st.availableGb) / st.totalGb) * 100))) : 0;
      storageEl.textContent = `${String(st.storageType || 'unknown').toUpperCase()} · ${st.availableGb} GiB free`;
      const sBar = document.getElementById('hw-storage-bar');
      if (sBar) sBar.style.width = `${usedPct}%`;
      const sMeta = document.getElementById('hw-storage-meta');
      if (sMeta) sMeta.textContent = `${st.totalGb} GiB total (${st.mountPoint || '/'}) · ~${st.estimatedReadMbS || 400} MB/s est.`;
    }

    const gpuEl = document.getElementById('hw-gpu');
    if (gpuEl && hw.gpu) {
      gpuEl.textContent = hw.gpu.adapterHint || 'None detected';
      const gMeta = document.getElementById('hw-gpu-meta');
      if (gMeta) gMeta.textContent = `${hw.gpu.backendHint} · ${hw.gpu.note}`;
    }

    const tier = hw.tierRecommendation;
    document.getElementById('hw-tier').textContent = tier.profile;
    document.getElementById('hw-tier-meta').textContent = `Policy: ${tier.recommendedPolicy} · Active Cap: ${tier.recommendedActiveParamCapPct}% · Ctx: ${tier.recommendedContextTokens}`;
    computeHardwarePreflight();
    document.getElementById('hw-budget').textContent = `${tier.maxPinnedRamMb} MiB max pinned`;
    document.getElementById('hw-envelope').textContent = tier.suggestedMaxModelBillions;
    renderChatEnvBars();
    renderHardwareAutoMatrix(hw, sizeB);
    syncUniversalAutoRunUI(state.activeModelMode, state.activeQualityTier, state.lastRecommendedProfile);
  } catch {
    // Keep existing hardware display
  }
}

function renderHardwareAutoMatrix(hw, customModelB) {
  const tbody = document.getElementById('hw-auto-matrix-tbody');
  if (!tbody || !hw) return;
  clearChildren(tbody);
  const rows = Array.isArray(hw.autoMatrix) ? hw.autoMatrix : [];
  if (rows.length === 0) {
    const tr = document.createElement('tr');
    const td = el('td', 'muted small', 'Auto-matrix waiting for hardware probe…');
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const activeMode = state.settings?.activeModelMode || state.activeModelMode || 'native_nexus';
  const activeTier = state.settings?.activeQualityTier || state.activeQualityTier || 'medium';
  rows.forEach((p) => {
    const tr = document.createElement('tr');
    if (p.modelMode === activeMode && p.qualityTier === activeTier) {
      tr.classList.add('matrix-row-active');
    }
    tr.appendChild(el('td', 'small', p.modeLabel || p.modelMode));
    const tdTier = document.createElement('td');
    tdTier.appendChild(el('span', 'badge badge-cyan mono', String(p.qualityTier || '').toUpperCase()));
    tr.appendChild(tdTier);
    tr.appendChild(el('td', 'mono small', `${p.computeBackend} · ${p.quantPolicy} · ${p.kvCacheDtype}`));
    tr.appendChild(el('td', 'mono small', `${p.numThreads}T · ${p.contextTokens} ctx · b${p.batchSize}`));
    tr.appendChild(el('td', 'mono small', `${p.ramBudgetMb} MiB / ~${p.estimatedPeakRamMb} MiB`));
    tr.appendChild(el('td', 'mono small', `K=${p.lookaheadHorizonK} · ${p.fourthModeConcurrencyM}×${p.fourthModeSliceB}B`));
    const tdFit = document.createElement('td');
    tdFit.appendChild(el('span', p.fitsHostRam ? 'badge badge-emerald' : 'badge badge-amber', p.fitsHostRam ? 'PASS' : 'PAGED'));
    tr.appendChild(tdFit);
    const tdAct = document.createElement('td');
    const applyBtn = el('button', 'btn btn-ghost btn-xs', 'Apply');
    applyBtn.type = 'button';
    applyBtn.addEventListener('click', () => {
      void applyAutoConfigureModeAndTier(p.modelMode, p.qualityTier, {
        apply: true,
        modelSizeB: customModelB,
      });
    });
    tdAct.appendChild(applyBtn);
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
}

function renderBarChart(title, rows, unit) {
  const card = el('div', 'chart-card');
  card.appendChild(el('h4', '', title));

  const maxVal = Math.max(0.001, ...rows.map((r) => r.value));
  const height = rows.length * 38 + 16;
  const svg = svgEl('svg', { viewBox: `0 0 460 ${height}`, width: '100%', height: String(height) });

  rows.forEach((row, idx) => {
    const y = 12 + idx * 38;
    const barMaxW = 205;
    const barW = Math.max(4, Math.round((row.value / maxVal) * barMaxW));
    const clippedLabel = String(row.label || '').length > 18 ? `${String(row.label).slice(0, 17)}…` : String(row.label || '');

    svg.appendChild(
      svgEl('text', { x: 4, y: y + 14, fill: 'var(--chart-label)', 'font-size': 12 }, clippedLabel)
    );
    svg.appendChild(
      svgEl('rect', { x: 165, y: y + 2, width: barMaxW, height: 18, rx: 4, fill: 'var(--chart-track)' })
    );
    svg.appendChild(
      svgEl('rect', { x: 165, y: y + 2, width: barW, height: 18, rx: 4, fill: row.color })
    );
    svg.appendChild(
      svgEl(
        'text',
        { x: 454, y: y + 15, fill: 'var(--chart-value)', 'font-size': 12, 'font-family': 'monospace', 'text-anchor': 'end' },
        `${row.value}${unit}`
      )
    );
  });

  card.appendChild(svg);
  return card;
}

function displayLiveBenchmark(report, container) {
  const endpoints = report.endpoints ?? [];
  const palette = ['#34d399', '#38bdf8', '#a78bfa', '#fbbf24'];
  const summaryRows = endpoints
    .filter((ep) => ep.summary)
    .map((ep, idx) => ({
      label: `${ep.name} (${ep.model || '--'})`,
      wallS: ep.summary.wall_seconds?.median,
      ttftS: ep.summary.first_visible_content_seconds?.median,
      tps: ep.summary.output_tokens_per_wall_second?.median,
      color: palette[idx % palette.length],
    }));

  if (typeof document.createElementNS === 'function' && summaryRows.length > 0) {
    const wallRows = summaryRows
      .filter((r) => Number.isFinite(r.wallS))
      .map((r) => ({ label: r.label, value: Number(r.wallS.toFixed(2)), color: r.color }));
    const ttftRows = summaryRows
      .filter((r) => Number.isFinite(r.ttftS))
      .map((r) => ({ label: r.label, value: Math.round(r.ttftS * 1000), color: r.color }));
    const tpsRows = summaryRows
      .filter((r) => Number.isFinite(r.tps))
      .map((r) => ({ label: r.label, value: Number(r.tps.toFixed(1)), color: r.color }));
    if (wallRows.length > 0) {
      container.appendChild(renderBarChart('Median Wall Time (lower is faster)', wallRows, 's'));
    }
    if (ttftRows.length > 0) {
      container.appendChild(renderBarChart('Median First Visible Content (lower is faster)', ttftRows, 'ms'));
    }
    if (tpsRows.length > 0) {
      container.appendChild(renderBarChart('Median Server-Reported Throughput (higher is faster)', tpsRows, ' tok/s'));
    }
  }

  for (const endpoint of endpoints) {
    const card = el('div', 'chart-card');
    card.appendChild(el('h4', null, `${endpoint.name} · ${endpoint.model}`));
    if (report.workload?.require_stable_catalog) {
      const labels = new Map([
        ['stable_reported', 'Catalog fields matched as reported by the server; model identity is not verified.'],
        ['changed_reported', 'Reported catalog fields changed; the run is incomplete.'],
        ['check_failed', 'Catalog check failed; the run is incomplete.'],
        ['pending_after', 'Catalog check is pending; this is not a completed run.'],
      ]);
      const label = labels.get(endpoint.catalog_check?.state) ?? 'Catalog check is incomplete or unavailable.';
      card.appendChild(el('p', 'muted small', label));
    }
    const summary = endpoint.summary;
    if (report.workload?.require_response_model) {
      const label = summary?.response_model_check_passed === true
        ? 'Response model names matched as reported by the server; model identity is not verified.'
        : 'Response model check failed or is incomplete; the run is not verified.';
      card.appendChild(el('p', 'muted small', label));
    }
    if (!summary) {
      card.appendChild(el('p', 'muted small', 'Run interrupted; this endpoint has no completed summary.'));
    } else {
      const format = (value, unit) => Number.isFinite(value) ? `${value.toFixed(3)} ${unit}` : 'unavailable';
      card.appendChild(el('p', null, `Completed ${summary.trials_completed} / ${summary.trials_requested} trials; failed ${summary.trials_failed}; skipped ${summary.trials_skipped ?? 0}.`));
      if (report.status !== 'completed' || (report.workload?.require_stable_catalog && endpoint.catalog_check?.state !== 'stable_reported')) {
        card.appendChild(el('p', 'muted small', 'Incomplete run: retained measurements are for diagnosis, not a verified comparison.'));
      }
      card.appendChild(el('p', null, `Median wall time: ${format(summary.wall_seconds?.median, 's')}`));
      card.appendChild(el('p', null, `Median first visible content: ${format(summary.first_visible_content_seconds?.median, 's')}`));
      card.appendChild(el('p', null, `Median server-reported output tokens / wall second: ${format(summary.output_tokens_per_wall_second?.median, 'tok/s')}`));
    }
    for (const trial of [...(endpoint.warmups ?? []), ...(endpoint.trials ?? [])]) {
      if (trial.status !== 'completed') card.appendChild(el('p', 'muted small', `Failed call: ${trial.error ?? 'unknown error'}`));
    }
    container.appendChild(card);
  }
}

async function runComparativeBenchmark() {
  const mode = document.getElementById('bench-mode').value;
  const model = document.getElementById('bench-model').value.trim();
  const statusEl = document.getElementById('bench-status');
  const pillsEl = document.getElementById('bench-verifications');
  const chartsEl = document.getElementById('bench-charts');
  const runBtn = document.getElementById('btn-run-benchmark');
  const dlBtn = document.getElementById('btn-download-benchmark');

  const stopBtn = document.getElementById('btn-stop-benchmark');
  let payload = { mode, model: model || undefined };
  if (mode === 'live') {
    const endpoints = [];
    if (document.getElementById('bench-ollama').checked) endpoints.push({ service: 'ollama', model });
    if (document.getElementById('bench-proxy').checked) endpoints.push({ service: 'proxy', model });
    if (document.getElementById('bench-runtime').checked) {
      endpoints.push({ service: 'runtime', model: document.getElementById('bench-native-model').value.trim() });
    }
    if (!endpoints.length || endpoints.some((endpoint) => !endpoint.model)) {
      statusEl.textContent = 'Select at least one service and enter its model identifier.';
      return;
    }
    const deadlineText = document.getElementById('bench-deadline').value.trim();
    const deadline = deadlineText === '' ? undefined : Number(deadlineText);
    if (deadline !== undefined && (!Number.isFinite(deadline) || deadline < 0.1 || deadline > 3600)) {
      statusEl.textContent = 'Per-request deadline must be between 0.1 and 3600 seconds, or left blank.';
      return;
    }
    payload = { mode, endpoints, prompt: document.getElementById('bench-prompt').value,
      tokens: Number(document.getElementById('bench-tokens').value),
      warmups: Number(document.getElementById('bench-warmups').value),
      repetitions: Number(document.getElementById('bench-repetitions').value),
      requireStableCatalog: document.getElementById('bench-catalog-check').checked,
      requireResponseModel: document.getElementById('bench-response-model-check').checked,
      ...(deadline === undefined ? {} : { requestDeadlineSeconds: deadline }) };
  }
  runBtn.disabled = true;
  stopBtn.disabled = mode !== 'live';
  dlBtn.disabled = true;
  state.lastBenchmarkReport = null;
  state.benchmarkAbortController = new AbortController();
  clearChildren(pillsEl);
  clearChildren(chartsEl);
  statusEl.textContent = mode === 'live' ? 'Measuring local HTTP requests; this may take several minutes...' : 'Running synthetic demonstration...';

  try {
    const resp = await fetch('/api/desktop/benchmark', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: state.benchmarkAbortController.signal,
    });
    const data = await resp.json();
    if (data.report) {
      state.lastBenchmarkReport = data.report;
      dlBtn.disabled = false;
    }
    if (mode === 'live') {
      statusEl.textContent = data.ok
        ? `HTTP measurement completed in ${(data.durationMs / 1000).toFixed(1)}s. Counts are server-reported; quality and model equivalence are not verified.`
        : `HTTP measurement incomplete: ${data.error || 'Unknown error'}. Any partial report can be downloaded.`;
      if (data.report) displayLiveBenchmark(data.report, chartsEl);
      return;
    }
    if (!data.ok || !data.report) {
      statusEl.textContent = `Benchmark failed: ${data.error || 'Unknown error'}`;
      return;
    }
    statusEl.textContent = `Simulation completed in ${data.durationMs}ms · ${data.report.total_tools ?? 20} fixture tools. Token counts are estimates; performance figures are illustrative, not measurements.`;

    const ver = data.report.verifications ?? {};
    const checks = [
      ['Schema Reduction >= 90%', ver.schema_reduction_ge_90],
      ['Airlock Reduction > 85%', ver.airlock_reduction_gt_85],
      ['Readonly Cache Hit', ver.cache_hit_verified],
      ['Failure Loop Blocked', ver.loop_prevention_verified],
    ];
    for (const [label, passed] of checks) {
      pillsEl.appendChild(
        el('span', passed ? 'badge badge-emerald' : 'badge badge-rose', `${passed ? 'PASS' : 'FAIL'} · ${label}`)
      );
    }

    const m = data.report.metrics ?? {};
    chartsEl.appendChild(
      renderBarChart(
        'Estimated Fixture Schema Tokens per Turn',
        [
          { label: 'Vanilla Ollama', value: Number(m.avg_schema_tokens_per_turn_vanilla ?? 0), color: '#fb7185' },
          { label: 'NEXUS-CT Proxy', value: Number(m.avg_schema_tokens_per_turn_nexus ?? 0), color: '#34d399' },
        ],
        ' tok'
      )
    );
    chartsEl.appendChild(
      renderBarChart(
        'Estimated Synthetic Payload Tokens',
        [
          { label: 'Vanilla Raw Output', value: Number(m.airlock_original_tokens ?? 0), color: '#fbbf24' },
          { label: 'NEXUS Concept Map', value: Number(m.airlock_compressed_tokens ?? 0), color: '#38bdf8' },
        ],
        ' tok'
      )
    );
    chartsEl.appendChild(
      renderBarChart(
        'Estimated Synthetic Prompt Tokens',
        [
          { label: 'Vanilla Ollama', value: Number(m.vanilla_total_prompt_tokens ?? 0), color: '#fb7185' },
          { label: 'NEXUS-CT Proxy', value: Number(m.nexus_total_prompt_tokens ?? 0), color: '#34d399' },
        ],
        ' tok'
      )
    );
    chartsEl.appendChild(
      renderBarChart(
        'Illustrative Track 2 and Synthetic Cache Figures',
        [
          { label: 'Dense Model Active', value: 100, color: '#64748b' },
          { label: 'Track 2 Active', value: Number(m.track2_active_params_pct ?? 6.8), color: '#a78bfa' },
          { label: 'Cache Hit Rate', value: Number(m.cache_hit_rate_pct ?? 0), color: '#38bdf8' },
        ],
        '%'
      )
    );
  } catch (err) {
    statusEl.textContent = err?.name === 'AbortError'
      ? 'Benchmark stopped. The backend may still be processing its current request; partial results are not retained in the UI.'
      : `Benchmark request failed: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    state.benchmarkAbortController = null;
    runBtn.disabled = false;
    stopBtn.disabled = true;
  }
}

function downloadBenchmarkJson() {
  if (!state.lastBenchmarkReport) return;
  const blob = new Blob([JSON.stringify(state.lastBenchmarkReport, null, 2)], {
    type: 'application/json',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `nexus-benchmark-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

// =============================================================================
// Bootstrap
// =============================================================================

function bootstrap() {
  loadCompletedTutorialsFromStorage();
  loadChatSessionsFromStorage();
  initTabs();
  initImportHelpers();
  switchChatSession(state.currentSessionId || 'studio-session-1');

  // Sidebar
  document.getElementById('btn-refresh-health').addEventListener('click', () => void refreshHealth());

  // Tab 1: Chat Studio
  document.getElementById('chat-form').addEventListener('submit', (e) => void sendChatMessage(e));
  document.getElementById('chat-session-select')?.addEventListener('change', (e) => {
    switchChatSession(e.target.value);
  });
  document.getElementById('chat-session-id')?.addEventListener('change', (e) => {
    switchChatSession(e.target.value);
  });
  document.getElementById('btn-chat-new-session')?.addEventListener('click', () => {
    const count = Object.keys(state.chatSessions).length + 1;
    let nextId = `studio-session-${count}`;
    while (state.chatSessions[nextId]) {
      nextId = `studio-session-${Date.now()}`;
    }
    switchChatSession(nextId);
    showToast(`Started session ${nextId}`, 'ok');
  });
  document.getElementById('btn-chat-export-md')?.addEventListener('click', () => exportChatTranscript('md'));
  document.getElementById('btn-chat-export-json')?.addEventListener('click', () => exportChatTranscript('json'));
  document.getElementById('btn-chat-clear').addEventListener('click', () => {
    const active = ensureChatSession(state.currentSessionId);
    active.messages = [];
    active.seenImageHashes.clear();
    active.dedupedImageCount = 0;
    state.messages = active.messages;
    state.seenImageHashes = active.seenImageHashes;
    state.dedupedImageCount = 0;
    updateTelemetry({ visionDeduped: 0 });
    renderChatMessages();
    saveChatSessionsToStorage();
  });
  document.getElementById('btn-chat-stop').addEventListener('click', () => {
    if (state.activeAbortController) {
      state.activeAbortController.abort();
    }
  });

  const dropzone = document.getElementById('vision-dropzone');
  const fileInput = document.getElementById('vision-file-input');
  document.getElementById('btn-attach-image').addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', () => {
    if (fileInput.files) {
      void handleImageFiles(fileInput.files);
      fileInput.value = '';
    }
  });
  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('drag-over');
  });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag-over'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('drag-over');
    if (e.dataTransfer?.files) {
      void handleImageFiles(e.dataTransfer.files);
    }
  });

  // Tab 2: Models & Converter
  document.getElementById('btn-refresh-models').addEventListener('click', () => void refreshModels());
  document.getElementById('convert-form').addEventListener('submit', (e) => void handleConvertSubmit(e));
  document.getElementById('btn-model-inspect-close')?.addEventListener('click', () => {
    document.getElementById('model-inspect-card')?.classList.add('hidden');
  });

  // Tab 3: MCP Toolkit & State
  document.getElementById('btn-refresh-mcp').addEventListener('click', () => void refreshMcpState());
  document.getElementById('router-form').addEventListener('submit', (e) => void handleRouterSubmit(e));
  document.getElementById('sandbox-side-effect').addEventListener('change', updateSandboxBadge);
  document.getElementById('sandbox-form').addEventListener('submit', (e) => void handleSandboxSubmit(e));
  document.getElementById('airlock-query-form').addEventListener('submit', (e) => void handleAirlockQuery(e));
  document
    .getElementById('btn-airlock-sample-ingest')
    .addEventListener('click', () => void handleAirlockSampleIngest());
  const airlockFileInput = document.getElementById('airlock-file-input');
  document.getElementById('btn-airlock-file-ingest')?.addEventListener('click', () => airlockFileInput?.click());
  airlockFileInput?.addEventListener('change', () => {
    if (airlockFileInput.files) {
      void handleAirlockFileUpload(airlockFileInput.files);
      airlockFileInput.value = '';
    }
  });
  document.getElementById('btn-mcp-prune')?.addEventListener('click', () => void pruneExpiredStorage());
  document.getElementById('graph-form').addEventListener('submit', (e) => {
    e.preventDefault();
    void loadTaskGraph();
  });
  document.getElementById('task-update-form')?.addEventListener('submit', (e) => void handleTaskUpdateSubmit(e));
  document.getElementById('workflow-form')?.addEventListener('submit', (e) => void handleWorkflowSubmit(e));
  document.getElementById('memory-form')?.addEventListener('submit', (e) => void handleMemorySubmit(e));
  document.getElementById('btn-memories-refresh')?.addEventListener('click', () => void refreshMemoriesList());
  document.getElementById('btn-failures-refresh')?.addEventListener('click', () => void refreshFailuresList());
  document.getElementById('btn-failures-clear')?.addEventListener('click', () => void clearFailuresSession());

  // Tab 4: Hardware & Benchmarks
  document.getElementById('btn-refresh-hardware').addEventListener('click', () => void refreshHardware());
  document.getElementById('btn-run-benchmark').addEventListener('click', () => void runComparativeBenchmark());
  document.getElementById('btn-stop-benchmark').addEventListener('click', () => state.benchmarkAbortController?.abort());
  document.getElementById('bench-mode').addEventListener('change', (event) => {
    document.getElementById('bench-live-controls').hidden = event.target.value !== 'live';
    document.getElementById('bench-status').textContent = event.target.value === 'live'
      ? 'Select local services and models, then run the benchmark.'
      : 'Synthetic demonstration only: token counts are estimates and performance figures are illustrative.';
  });
  document.getElementById('btn-download-benchmark').addEventListener('click', downloadBenchmarkJson);

  // Tab 5: Fourth Mode, Self-Growing Models & Distributed 5T Swarm
  document.getElementById('fm-slicer-form').addEventListener('submit', (e) => {
    e.preventDefault();
    void computeFourthModePlanAndSize();
  });
  document.getElementById('btn-fm-preset-5t').addEventListener('click', () => {
    applyFourthModePreset('preset-grow-5t');
  });
  document.getElementById('btn-fm-sweep-turn').addEventListener('click', () => void stepFourthModeSweepTurn());
  document.getElementById('btn-fm-sweep-full').addEventListener('click', () => void runFourthModeFullSweep());
  document.getElementById('btn-fm-sweep-reset').addEventListener('click', resetFourthModeSweep);
  document.getElementById('btn-dist-preset-1250').addEventListener('click', () => {
    document.getElementById('fm-dist-nodes-input').value = '1250x4@1.0B';
    document.getElementById('fm-dist-model-b').value = '5000';
    computeDistributedSchedulePreview();
  });
  document.getElementById('btn-dist-preset-het').addEventListener('click', () => {
    document.getElementById('fm-dist-nodes-input').value =
      'workstations_50:50:8@2.0B:1.5, laptops_200:200:4@1.0B:1.0, edge_60:60:2@0.5B:0.75';
    document.getElementById('fm-dist-model-b').value = '5000';
    computeDistributedSchedulePreview();
  });
  document.getElementById('btn-dist-grow-500b').addEventListener('click', () => {
    void growDistributedClusterLive(500);
  });
  document
    .getElementById('btn-fm-dist-schedule')
    .addEventListener('click', computeDistributedSchedulePreview);
  document
    .getElementById('btn-fm-dist-live-exec')
    .addEventListener('click', () => void executeDistributedClusterLive());
  document
    .getElementById('btn-fm-dist-clusters')
    ?.addEventListener('click', () => void listDistributedClustersLive());
  document.getElementById('btn-fm-eval-ports').addEventListener('click', () => void evaluateTypedPortsLive());
  document.getElementById('btn-fm-git-fork').addEventListener('click', () => void forkCognitiveGitLive());
  document.getElementById('btn-fm-git-diff')?.addEventListener('click', () => void diffCognitiveGitLive());
  document.getElementById('btn-fm-git-merge')?.addEventListener('click', () => void mergeCognitiveGitLive());
  document.getElementById('btn-fm-git-revert')?.addEventListener('click', () => void revertCognitiveGitLive());
  document.getElementById('btn-fm-git-commits')?.addEventListener('click', () => void listCognitiveGitCommitsLive());
  document.getElementById('btn-fm-state-persist')?.addEventListener('click', () => void persistFourthModeStateLive());
  document
    .getElementById('btn-fm-git-checklist')
    .addEventListener('click', () => void fetchCapabilitiesChecklistLive());
  document.getElementById('btn-fm-ds-append')?.addEventListener('click', () => void appendNxDatasetLive());
  document.getElementById('btn-fm-ds-ledger')?.addEventListener('click', () => void inspectNxDatasetLedgerLive());
  document.getElementById('btn-fm-ds-unlearn')?.addEventListener('click', () => void unlearnNxDatasetLive());
  document.getElementById('btn-fm-sla-tune')?.addEventListener('click', () => void runSlaTunerLive());
  document.getElementById('btn-fm-cap-exec')?.addEventListener('click', () => void executeSingleCapabilityLive());
  document.getElementById('btn-fm-sg-refresh')?.addEventListener('click', () => void loadSafeguardsPanel());
  document.getElementById('btn-fm-sg-apply-profile')?.addEventListener('click', () => void applySafeguardProfileLive());
  document.getElementById('fm-sg-cat-filter')?.addEventListener('change', (e) => {
    state.safeguardsCategoryFilter = e.target.value || 'all';
    renderSafeguardsList();
  });
  document.getElementById('btn-fm-sg-toggle-detail')?.addEventListener('click', () => {
    state.safeguardsCompactDetail = !state.safeguardsCompactDetail;
    const btn = document.getElementById('btn-fm-sg-toggle-detail');
    if (btn) btn.textContent = state.safeguardsCompactDetail ? 'Show Full Details' : 'Compact View';
    renderSafeguardsList();
  });
  document.getElementById('btn-fm-sg-eval')?.addEventListener('click', () => void evaluateSafeguardActionLive());

  // Tab 6: Dual-Mode Knowledge Wiki & Tutorials
  document.getElementById('btn-wiki-mode-simplified').addEventListener('click', () => setWikiMode('simplified'));
  document.getElementById('btn-wiki-mode-indepth').addEventListener('click', () => setWikiMode('in_depth'));
  document.getElementById('wiki-search-input').addEventListener('input', renderWikiAndTutorials);

  // Tab 7: Embedded Developer API Docs & Playground
  document.getElementById('btn-api-docs-refresh').addEventListener('click', () => void loadDeveloperApiCatalog());
  document.getElementById('api-family-filter').addEventListener('change', renderApiEndpointsList);
  document.getElementById('api-search-input').addEventListener('input', renderApiEndpointsList);
  document.getElementById('btn-api-execute').addEventListener('click', () => void executeSelectedApiEndpoint());
  document.getElementById('btn-api-copy-curl').addEventListener('click', () => void copySelectedCurlCommand());
  document.getElementById('api-playground-body')?.addEventListener('input', (e) => {
    const ep = getSelectedApiEndpoint();
    if (ep) {
      document.getElementById('api-curl-preview').textContent = buildApiCurlCommand(ep, e.target.value);
    }
  });

  // Initial compute & parallel data load
  initDayOneControls();
  renderFourthModeHeatmap();
  computeDistributedSchedulePreview();
  state.safeguards = cloneDefaultSafeguardsState();
  renderSafeguardsList();
  renderPipelineFlowSvg();
  renderContextScalingSvg();
  renderFourthModeTrunkGauge(
    Number(document.getElementById('fm-core-b')?.value) || 0.5,
    Number(document.getElementById('fm-slice-b')?.value) || 1.0,
    Number(document.getElementById('fm-concurrency-m')?.value) || 4,
    localSharedTrunkRamMb(0.5, 1.0, 4)
  );
  initToolkitsAndQuorumDesigner();
  initStudioUiModeAndLayout();
  initGovernorAndP2pStudio();
  void Promise.all([
    refreshHealth(),
    refreshModels(),
    refreshHardware(),
    refreshMcpState(),
    loadMcpToolkitsAndPublicRegistry(),
    loadQuorumsStudio(),
    loadGovernorAndP2pPeers(),
    loadSafeguardsPanel(),
    loadStudioWikiData(),
    loadDeveloperApiCatalog(),
    loadSettingsPanel(),
    refreshManagedServices(),
    refreshStorageStateDetails(),
    runDeviceTune(false),
  ]);
}

// =============================================================================
// Tab 5: Fourth Mode, Self-Growing Scale & Distributed 5T Swarm Controllers
// =============================================================================

function applyFourthModePreset(presetId) {
  if (presetId === 'preset-600b-4x1b') {
    document.getElementById('fm-base-b').value = '600';
    document.getElementById('fm-core-b').value = '0.5';
    document.getElementById('fm-slice-b').value = '1.0';
    document.getElementById('fm-concurrency-m').value = '4';
    document.getElementById('fm-grow-mitosis').value = '0';
    document.getElementById('fm-grow-skills').value = '0';
    document.getElementById('fm-grow-concepts').value = '0';
    void computeFourthModePlanAndSize();
  } else if (presetId === 'preset-grow-5t') {
    document.getElementById('fm-base-b').value = '600';
    document.getElementById('fm-core-b').value = '0.5';
    document.getElementById('fm-slice-b').value = '1.0';
    document.getElementById('fm-concurrency-m').value = '4';
    document.getElementById('fm-grow-mitosis').value = '2500';
    document.getElementById('fm-grow-skills').value = '1850';
    document.getElementById('fm-grow-concepts').value = '50';
    document.getElementById('fm-dist-model-b').value = '5000';
    void computeFourthModePlanAndSize();
  } else if (presetId === 'preset-dist-het') {
    document.getElementById('fm-dist-nodes-input').value =
      'workstations_50:50:8@2.0B:1.5, laptops_200:200:4@1.0B:1.0, edge_60:60:2@0.5B:0.75';
    document.getElementById('fm-dist-model-b').value = '5000';
    computeDistributedSchedulePreview();
  } else if (presetId === 'preset-safeguards-pentest') {
    const sel = document.getElementById('fm-sg-profile');
    if (sel) sel.value = 'authorized_pentest_lab';
    void applySafeguardProfileLive();
    document.getElementById('fm-sg-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    showToast('Loaded Authorized Pentest / CTF Lab safeguard profile', 'ok');
  } else if (presetId === 'open-mcp') {
    void refreshMcpState();
    showToast('Synced MCP Toolkit, Data Airlock & Task State Graph', 'ok');
  } else if (presetId === 'open-api-docs') {
    activateStudioTab('api-docs');
    document.getElementById('api-search-input')?.focus();
  } else if (presetId === 'tune-device-demo') {
    activateStudioTab('benchmarks');
    document.getElementById('device-tuner-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    void runDeviceTune(false);
  } else if (presetId === 'open-settings') {
    activateStudioTab('settings');
    document.getElementById('settings-auto-config-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

function localSharedTrunkRamMb(coreB, sliceB, m) {
  const bToMb = (b) => (b * 1_000_000_000 * 2.25) / (8 * 1024 * 1024);
  const coreMb = bToMb(coreB);
  const deltaB = Math.max(sliceB - coreB, 0.025);
  return coreMb + m * bToMb(deltaB) + m * 16.0;
}

async function computeFourthModePlanAndSize() {
  const baseB = Math.max(0.1, Number(document.getElementById('fm-base-b').value) || 600);
  const coreB = Math.max(0.05, Number(document.getElementById('fm-core-b').value) || 0.5);
  const sliceB = Math.max(coreB, Number(document.getElementById('fm-slice-b').value) || 1.0);
  const m = Math.max(1, Math.min(64, Math.floor(Number(document.getElementById('fm-concurrency-m').value) || 4)));
  const mitosisB = Math.max(0, Number(document.getElementById('fm-grow-mitosis').value) || 0);
  const skillsB = Math.max(0, Number(document.getElementById('fm-grow-skills').value) || 0);
  const conceptsB = Math.max(0, Number(document.getElementById('fm-grow-concepts').value) || 0);
  const quorum = document.getElementById('fm-quorum').value;
  const CORE_QUORUMS = new Set(['red_blue_verifier_judge', 'parallel_sweep', 'epistemic_consensus', 'single_slice']);
  const customMatch = (state.quorumsList || []).find((q) => q.id === quorum);
  const coreQuorumFallback = CORE_QUORUMS.has(quorum)
    ? quorum
    : customMatch?.voting_rule === 'parallel_sweep'
    ? 'parallel_sweep'
    : customMatch?.voting_rule === 'supermajority' || customMatch?.voting_rule === 'majority' || customMatch?.voting_rule === 'unanimous'
    ? 'epistemic_consensus'
    : 'red_blue_verifier_judge';

  const totalB = baseB + mitosisB + skillsB + conceptsB;
  const formattedScale = totalB >= 1000 ? `${(totalB / 1000).toFixed(2)}T (${totalB.toFixed(1)}B)` : `${totalB.toFixed(2)}B`;
  const activeRamMb = localSharedTrunkRamMb(coreB, sliceB, m);
  const totalSlices = Math.max(1, Math.ceil(totalB / sliceB));
  const stepsFull = Math.ceil(totalSlices / m);

  state.fourthModeSweep.totalSlices = totalSlices;
  state.fourthModeSweep.determinedB = totalB;
  state.fourthModeSweep.activeRamMb = activeRamMb;
  document.getElementById('fm-dist-model-b').value = String(totalB);

  let sourceMode = 'Local Math Mirror (start nexus-runtime :11436 for live RPC)';
  let runtimePayload = {
    formatted_scale: formattedScale,
    determined_model_b: totalB,
    growth_percentage: ((totalB - baseB) / baseB) * 100,
    total_active_ram_mb: Number(activeRamMb.toFixed(2)),
    total_slices_count: totalSlices,
    steps_for_full_cycle: stepsFull,
    quorum_mode: quorum,
    custom_quorum_id: CORE_QUORUMS.has(quorum) ? null : quorum,
  };

  try {
    const [sliceResp, sizeResp] = await Promise.all([
      fetch('/api/runtime/v1/nexus/slices/configure', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          total_model_b: totalB,
          core_trunk_b: coreB,
          slice_size_b: sliceB,
          concurrency_m: m,
          quorum_mode: coreQuorumFallback,
          ...(CORE_QUORUMS.has(quorum) ? {} : { custom_quorum_id: quorum }),
        }),
      }),
      fetch('/api/runtime/v1/nexus/grow/determined-size', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          initial_base_model_b: baseB,
          grown_mitosis_cells_b: mitosisB,
          assimilated_skills_b: skillsB,
          dynamic_concept_vocab_b: conceptsB,
        }),
      }),
    ]);
    if (sliceResp.ok && sizeResp.ok) {
      const sliceJson = await sliceResp.json();
      const sizeJson = await sizeResp.json();
      sourceMode = 'Live nexus-runtime (:11436)';
      runtimePayload = { slice_allocation: sliceJson, determined_size: sizeJson };
      document.getElementById('fm-kpi-scale').textContent = sizeJson.formatted_scale;
      document.getElementById('fm-kpi-ram').textContent = `${Number(sliceJson.total_active_ram_mb).toFixed(1)} MiB`;
      document.getElementById('fm-kpi-slices').textContent = String(sliceJson.total_slices_count);
    } else {
      throw new Error('runtime offline');
    }
  } catch {
    document.getElementById('fm-kpi-scale').textContent = formattedScale;
    document.getElementById('fm-kpi-ram').textContent = `${activeRamMb.toFixed(1)} MiB`;
    document.getElementById('fm-kpi-slices').textContent = String(totalSlices);
  }

  document.getElementById('fm-source-badge').textContent = sourceMode;
  document.getElementById('fm-slicer-out').textContent = JSON.stringify(runtimePayload, null, 2);
  renderFourthModeTrunkGauge(coreB, sliceB, m, activeRamMb);
  renderFourthModeHeatmap();
  computeDistributedSchedulePreview();
}

function renderFourthModeTrunkGauge(coreB, sliceB, m, activeRamMb) {
  const wrap = document.getElementById('fm-trunk-savings-viz');
  if (!wrap) return;
  clearChildren(wrap);
  const naiveSliceRamMb = ((sliceB * 1_000_000_000 * 2.25) / (8 * 1024 * 1024)) * m + m * 16.0;
  const savedPct = naiveSliceRamMb > 0 ? Math.max(0, Math.round(((naiveSliceRamMb - activeRamMb) / naiveSliceRamMb) * 100)) : 0;
  const maxBar = Math.max(activeRamMb, naiveSliceRamMb, 1);
  const sharedW = Math.max(24, Math.round((activeRamMb / maxBar) * 320));
  const naiveW = Math.max(24, Math.round((naiveSliceRamMb / maxBar) * 320));

  const svg = svgEl('svg', { viewBox: '0 0 640 36', width: '100%', height: '36' });
  svg.appendChild(svgEl('text', { x: 2, y: 13, fill: 'var(--chart-label)', 'font-size': 10.5, 'font-family': 'monospace' }, `Shared Trunk (${m}x${sliceB}B)`));
  svg.appendChild(svgEl('rect', { x: 185, y: 4, width: 320, height: 10, rx: 4, fill: 'var(--chart-track)' }));
  svg.appendChild(svgEl('rect', { x: 185, y: 4, width: sharedW, height: 10, rx: 4, fill: 'var(--accent-emerald)' }));
  svg.appendChild(svgEl('text', { x: 515, y: 13, fill: 'var(--chart-value)', 'font-size': 10.5, 'font-family': 'monospace' }, `${activeRamMb.toFixed(1)} MiB (-${savedPct}%)`));

  svg.appendChild(svgEl('text', { x: 2, y: 31, fill: 'var(--chart-label)', 'font-size': 10.5, 'font-family': 'monospace' }, `Naive Stacked (${m}x unshared)`));
  svg.appendChild(svgEl('rect', { x: 185, y: 22, width: 320, height: 10, rx: 4, fill: 'var(--chart-track)' }));
  svg.appendChild(svgEl('rect', { x: 185, y: 22, width: naiveW, height: 10, rx: 4, fill: '#fb7185' }));
  svg.appendChild(svgEl('text', { x: 515, y: 31, fill: 'var(--chart-value)', 'font-size': 10.5, 'font-family': 'monospace' }, `${naiveSliceRamMb.toFixed(1)} MiB`));
  wrap.appendChild(svg);
}

function renderFourthModeHeatmap() {
  const wrap = document.getElementById('fm-heatmap-wrap');
  clearChildren(wrap);
  const total = Math.max(1, state.fourthModeSweep.totalSlices);
  const visitedCount = state.fourthModeSweep.visited.size;
  const pct = ((visitedCount / total) * 100).toFixed(1);
  document.getElementById('fm-kpi-cov').textContent = `${pct}%`;

  // Bucket large slice counts (e.g. 5,000 slices) into 120 crisp visual tiles
  const bins = Math.min(total, 120);
  const cols = 24;
  const rows = Math.ceil(bins / cols);
  const cellW = 20;
  const cellH = 14;
  const gap = 3;
  const width = cols * (cellW + gap);
  const height = rows * (cellH + gap) + 8;

  const svg = svgEl('svg', { viewBox: `0 0 ${width} ${height}`, width: '100%', height: String(Math.max(height, 90)) });
  for (let b = 0; b < bins; b += 1) {
    const startSlice = Math.floor((b * total) / bins);
    const endSlice = Math.max(startSlice + 1, Math.floor(((b + 1) * total) / bins));
    let anyVisited = false;
    let allVisited = true;
    for (let s = startSlice; s < endSlice; s += 1) {
      if (state.fourthModeSweep.visited.has(s)) anyVisited = true;
      else allVisited = false;
    }
    const r = Math.floor(b / cols);
    const c = b % cols;
    const fill = allVisited ? '#34d399' : anyVisited ? '#38bdf8' : 'var(--heatmap-empty)';
    const rect = svgEl('rect', {
      x: c * (cellW + gap),
      y: r * (cellH + gap),
      width: cellW,
      height: cellH,
      rx: 3,
      fill,
    });
    svg.appendChild(rect);
  }
  wrap.appendChild(svg);
  wrap.appendChild(
    el(
      'div',
      'muted small mono',
      `Slices Visited: ${visitedCount} / ${total} (${pct}%) · Green = 100% covered bucket · Cyan = partial · Cursor = #${state.fourthModeSweep.cursor}`
    )
  );
}

async function stepFourthModeSweepTurn() {
  const m = Math.max(1, Math.floor(Number(document.getElementById('fm-concurrency-m').value) || 4));
  const sliceB = Number(document.getElementById('fm-slice-b').value) || 1.0;
  const coreB = Number(document.getElementById('fm-core-b').value) || 0.5;
  const totalB = state.fourthModeSweep.determinedB;
  const quorum = document.getElementById('fm-quorum').value;
  const steps = Math.max(1, Math.min(256, Math.floor(Number(document.getElementById('fm-sweep-steps')?.value) || 1)));
  const sweepId = `sweep_studio_inc_${state.sweepRunNonce || 0}`;

  try {
    const endpoint = state.activeSweepStarted
      ? '/api/runtime/v1/nexus/sweeps/step'
      : '/api/runtime/v1/nexus/sweeps/start';
    const payload = state.activeSweepStarted
      ? {
          sweep_id: sweepId,
          steps,
          exhaust: false,
          codebase_merkle_root: 'studio_merkle_root',
        }
      : {
          sweep_id: sweepId,
          workspace_id: 'nexus-engine',
          config: {
            total_model_b: totalB,
            core_trunk_b: coreB,
            slice_size_b: sliceB,
            concurrency_m: m,
            quorum_mode: quorum,
          },
          policy: 'incremental_turns',
          codebase_merkle_root: 'studio_merkle_root',
        };
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (resp.ok) {
      let data = await resp.json();
      const firstStart = !state.activeSweepStarted;
      state.activeSweepStarted = true;
      if (firstStart && steps > 1) {
        const extraResp = await fetch('/api/runtime/v1/nexus/sweeps/step', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sweep_id: sweepId,
            steps: steps - 1,
            exhaust: false,
            codebase_merkle_root: 'studio_merkle_root',
          }),
        });
        if (extraResp.ok) {
          data = await extraResp.json();
        }
      }
      const bitmap = data.checkpoint?.visited_bitmap;
      if (Array.isArray(bitmap)) {
        state.fourthModeSweep.totalSlices = bitmap.length;
        state.fourthModeSweep.visited = new Set();
        bitmap.forEach((v, idx) => {
          if (v) state.fourthModeSweep.visited.add(idx);
        });
      }
      if (typeof data.checkpoint?.cursor_position === 'number') {
        state.fourthModeSweep.cursor = data.checkpoint.cursor_position;
      }
      renderFourthModeHeatmap();
      document.getElementById('fm-sweep-cert-badge').textContent =
        data.proof_of_coverage_certificate
          ? '100% Certified (Live)'
          : `Live Step ${(Number(data.coverage_ratio || 0) * 100).toFixed(1)}%`;
      document.getElementById('fm-sweep-out').textContent = JSON.stringify(data, null, 2);
      return;
    }
  } catch {
    // Fallback cleanly to local deterministic mirror when runtime is offline
  }

  const total = state.fourthModeSweep.totalSlices;
  const mounted = [];
  for (let s = 0; s < steps; s += 1) {
    for (let i = 0; i < m; i += 1) {
      const idx = (state.fourthModeSweep.cursor + i) % total;
      state.fourthModeSweep.visited.add(idx);
      mounted.push(idx);
    }
    state.fourthModeSweep.cursor = (state.fourthModeSweep.cursor + m) % total;
  }
  renderFourthModeHeatmap();
  document.getElementById('fm-sweep-cert-badge').textContent = 'Incremental Turn (Local Preview)';
  document.getElementById('fm-sweep-out').textContent = JSON.stringify(
    {
      policy: 'incremental_turns',
      steps_executed: steps,
      mounted_slices: mounted,
      next_cursor: state.fourthModeSweep.cursor,
      visited_slices: state.fourthModeSweep.visited.size,
      total_slices: total,
    },
    null,
    2
  );
}

async function runFourthModeFullSweep() {
  const sweepId = `studio_exhaustive_sweep_${state.sweepRunNonce || 0}`;
  const payload = {
    sweep_id: sweepId,
    workspace_id: 'nexus-engine',
    config: {
      total_model_b: state.fourthModeSweep.determinedB,
      core_trunk_b: Number(document.getElementById('fm-core-b').value) || 0.5,
      slice_size_b: Number(document.getElementById('fm-slice-b').value) || 1.0,
      concurrency_m: Number(document.getElementById('fm-concurrency-m').value) || 4,
      quorum_mode: document.getElementById('fm-quorum').value,
    },
    policy: 'exhaustive_sweep',
    codebase_merkle_root: 'studio_merkle_root',
  };

  document.getElementById('fm-sweep-cert-badge').textContent = 'Running Sweep…';
  try {
    const resp = await fetch('/api/runtime/v1/nexus/sweeps/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (resp.ok) {
      const data = await resp.json();
      const bitmap = data.checkpoint?.visited_bitmap;
      if (Array.isArray(bitmap)) {
        state.fourthModeSweep.totalSlices = bitmap.length;
        state.fourthModeSweep.visited = new Set();
        bitmap.forEach((v, idx) => {
          if (v) state.fourthModeSweep.visited.add(idx);
        });
      }
      state.fourthModeSweep.cursor = data.checkpoint?.cursor_position ?? 0;
      renderFourthModeHeatmap();
      document.getElementById('fm-sweep-cert-badge').textContent = '100% Certified (Live)';
      document.getElementById('fm-sweep-out').textContent = JSON.stringify(data, null, 2);
      return;
    }
  } catch {
    // Fallback to local preview output
  }

  const total = state.fourthModeSweep.totalSlices;
  for (let s = 0; s < total; s += 1) {
    state.fourthModeSweep.visited.add(s);
  }
  state.fourthModeSweep.cursor = 0;
  renderFourthModeHeatmap();
  document.getElementById('fm-sweep-cert-badge').textContent = '100% Swept (Local Preview)';
  document.getElementById('fm-sweep-out').textContent = JSON.stringify(
    {
      status: 'completed_100pct',
      determined_model_b: state.fourthModeSweep.determinedB,
      total_slices_swept: total,
      coverage_ratio: 1.0,
      note: 'Start nexus-runtime (:11436) to mint a signed nxcert_<sha256> Proof-of-Coverage Certificate.',
    },
    null,
    2
  );
}

function resetFourthModeSweep() {
  state.sweepRunNonce = (state.sweepRunNonce || 0) + 1;
  state.fourthModeSweep.visited.clear();
  state.fourthModeSweep.cursor = 0;
  state.activeSweepStarted = false;
  document.getElementById('fm-sweep-cert-badge').textContent = 'Reset';
  document.getElementById('fm-sweep-out').textContent = 'Cycler reset to cursor #0.';
  renderFourthModeHeatmap();
}

function parseDistributedFleetSpec(rawSpec) {
  const groups = [];
  const parts = String(rawSpec || '1250x4@1.0B')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);

  for (const part of parts) {
    // Pattern A: 1250x4@1.0B
    const homo = part.match(/^(\d+)\s*x\s*(\d+)\s*@\s*([0-9.]+)\s*B?$/i);
    if (homo) {
      groups.push({
        label: `${homo[1]} × homogeneous peers`,
        count: Math.max(1, Number(homo[1])),
        m: Math.max(1, Number(homo[2])),
        sliceB: Math.max(0.1, Number(homo[3])),
        weight: 1.0,
      });
      continue;
    }
    // Pattern B: label:count:M@sliceB:weight
    const custom = part.match(/^([^:]+):(\d+):(\d+)@([0-9.]+)B?(?::([0-9.]+))?$/i);
    if (custom) {
      groups.push({
        label: custom[1].trim(),
        count: Math.max(1, Number(custom[2])),
        m: Math.max(1, Number(custom[3])),
        sliceB: Math.max(0.1, Number(custom[4])),
        weight: custom[5] ? Math.max(0.1, Number(custom[5])) : 1.0,
      });
    }
  }
  if (groups.length === 0) {
    groups.push({ label: 'default_fleet', count: 1, m: 4, sliceB: 1.0, weight: 1.0 });
  }
  return groups;
}

function computeDistributedSchedulePreview() {
  const totalModelB = Math.max(1, Number(document.getElementById('fm-dist-model-b').value) || 5000);
  const spec = document.getElementById('fm-dist-nodes-input').value;
  const groups = parseDistributedFleetSpec(spec);

  const singleWaveCapB = groups.reduce((acc, g) => acc + g.count * g.m * g.sliceB, 0);
  const deficitB = Math.max(0, totalModelB - singleWaveCapB);
  const fullExtraWaves = deficitB > 0 ? Math.floor(deficitB / Math.max(singleWaveCapB, 0.1)) : 0;
  let partialDeficitB = Math.max(0, deficitB - fullExtraWaves * singleWaveCapB);
  const wavesRequired = Math.max(1, Math.ceil(totalModelB / Math.max(singleWaveCapB, 0.1)));
  document.getElementById('fm-kpi-wave').textContent =
    singleWaveCapB >= 1000 ? `${(singleWaveCapB / 1000).toFixed(2)}T` : `${singleWaveCapB.toFixed(1)}B`;

  const tbody = document.getElementById('fm-dist-table-body');
  clearChildren(tbody);

  const sortedGroups = [...groups].sort((a, b) => b.m * b.sliceB * b.weight - a.m * a.sliceB * a.weight);

  const groupSummaries = [];
  for (const g of sortedGroups) {
    const perRunB = g.m * g.sliceB;
    const soloForDeficit = deficitB > 0 ? Math.ceil(deficitB / perRunB) : 0;
    const localRamMb = localSharedTrunkRamMb(Math.min(0.5, g.sliceB * 0.5), g.sliceB, g.m);

    let extraLabel = fullExtraWaves > 0 ? `+${fullExtraWaves} wave(s)` : '0';
    if (partialDeficitB > 1e-6) {
      const groupCap = g.count * perRunB;
      if (partialDeficitB >= groupCap) {
        extraLabel = `+${fullExtraWaves + 1} extra on all ${g.count}`;
        partialDeficitB = Math.max(0, partialDeficitB - groupCap);
      } else {
        const nodesWithPlusOne = Math.min(g.count, Math.ceil(partialDeficitB / perRunB));
        extraLabel =
          fullExtraWaves > 0
            ? `+${fullExtraWaves} wave(s), +1 more on ${nodesWithPlusOne}/${g.count}`
            : `+1 on ${nodesWithPlusOne}/${g.count} peers`;
        partialDeficitB = 0;
      }
    }

    const tr = document.createElement('tr');
    tr.appendChild(el('td', 'mono', `${g.label} (${g.count} nodes)`));
    tr.appendChild(el('td', 'mono', `${g.m} × ${g.sliceB.toFixed(2)}B`));
    tr.appendChild(el('td', 'mono', `${perRunB.toFixed(1)}B / run`));
    tr.appendChild(el('td', 'mono', '1 base'));
    tr.appendChild(el('td', 'mono', extraLabel));
    tr.appendChild(el('td', 'mono', `${soloForDeficit} solo extra`));
    tr.appendChild(el('td', 'mono', `${localRamMb.toFixed(1)} MiB`));
    tbody.appendChild(tr);

    groupSummaries.push({
      group: g.label,
      devices: g.count,
      config: `${g.m}x${g.sliceB}B`,
      per_run_b: perRunB,
      extra_runs_plan: extraLabel,
      solo_extra_runs_for_deficit: soloForDeficit,
      local_ram_mb: Number(localRamMb.toFixed(1)),
    });
  }

  const totalDevices = groups.reduce((acc, g) => acc + g.count, 0);
  document.getElementById('fm-dist-out').textContent = JSON.stringify(
    {
      determined_model_b: totalModelB,
      determined_model_scale: totalModelB >= 1000 ? `${(totalModelB / 1000).toFixed(2)}T` : `${totalModelB.toFixed(2)}B`,
      connected_devices: totalDevices,
      single_wave_network_capacity_b: Number(singleWaveCapB.toFixed(2)),
      uncovered_deficit_after_wave_0_b: Number(deficitB.toFixed(2)),
      global_parallel_waves_required: wavesRequired,
      groups: groupSummaries,
    },
    null,
    2
  );
}

async function executeDistributedClusterLive() {
  const totalModelB = Math.max(1, Number(document.getElementById('fm-dist-model-b').value) || 5000);
  const spec = document.getElementById('fm-dist-nodes-input').value;
  const promptText =
    document.getElementById('fm-dist-prompt')?.value.trim() || 'Studio live distributed slice swarm execution';
  const groups = parseDistributedFleetSpec(spec);
  const primary = groups[0];
  const clusterId = `studio_swarm_${Date.now()}`;

  try {
    const isSingleHomogeneous = groups.length === 1;
    const cfgPayload = isSingleHomogeneous
      ? {
          cluster_id: clusterId,
          initial_base_model_b: totalModelB,
          unit_slice_quantum_b: primary.sliceB,
          homogeneous_fleet_count: Math.min(2000, primary.count),
          fleet_node_prefix: 'studio_peer',
          fleet_slice_size_b: primary.sliceB,
          fleet_concurrency_m: primary.m,
        }
      : {
          cluster_id: clusterId,
          initial_base_model_b: totalModelB,
          unit_slice_quantum_b: Math.min(...groups.map((g) => g.sliceB)),
        };

    const cfgResp = await fetch('/api/runtime/v1/nexus/distributed/cluster/configure', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cfgPayload),
    });
    if (!cfgResp.ok) {
      throw new Error(`HTTP ${cfgResp.status}`);
    }
    state.activeDistClusterId = clusterId;

    if (!isSingleHomogeneous) {
      const clients = [];
      for (const g of groups) {
        const capCount = Math.min(g.count, 500);
        const slug = g.label.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 24);
        for (let i = 0; i < capCount; i += 1) {
          clients.push({
            node_id: `${slug}_${i}`,
            slice_size_b: g.sliceB,
            concurrency_m: g.m,
            throughput_weight: g.weight,
          });
        }
      }
      const regResp = await fetch('/api/runtime/v1/nexus/distributed/nodes/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cluster_id: clusterId, clients }),
      });
      if (!regResp.ok) {
        throw new Error(`nodes/register HTTP ${regResp.status}`);
      }
    }

    const schedResp = await fetch('/api/runtime/v1/nexus/distributed/schedule', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cluster_id: clusterId }),
    });
    const scheduleJson = schedResp.ok ? await schedResp.json() : null;

    const execResp = await fetch('/api/runtime/v1/nexus/distributed/prompt/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cluster_id: clusterId,
        prompt: promptText,
        codebase_merkle_root: 'studio_merkle_root',
      }),
    });
    const report = await execResp.json();
    document.getElementById('fm-dist-out').textContent = JSON.stringify(
      { schedule: scheduleJson, execution_report: report },
      null,
      2
    );
  } catch (err) {
    document.getElementById('fm-dist-out').textContent =
      `Live cluster execution requires nexus-runtime (:11436) online (${err instanceof Error ? err.message : String(err)}).\n` +
      document.getElementById('fm-dist-out').textContent;
  }
}

async function growDistributedClusterLive(addedB = 500) {
  const modelEl = document.getElementById('fm-dist-model-b');
  const cur = Number(modelEl.value) || 5000;
  modelEl.value = String(cur + addedB);
  computeDistributedSchedulePreview();
  if (!state.activeDistClusterId) return;
  try {
    const resp = await fetch('/api/runtime/v1/nexus/distributed/grow', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cluster_id: state.activeDistClusterId,
        added_mitosis_cells_b: addedB,
      }),
    });
    if (resp.ok) {
      const data = await resp.json();
      document.getElementById('fm-dist-out').textContent = JSON.stringify(data, null, 2);
      showToast(`Live cluster grew by +${addedB}B`, 'ok');
    }
  } catch {
    // Offline fallback already updated preview above
  }
}

async function listDistributedClustersLive() {
  const out = document.getElementById('fm-dist-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/distributed/clusters');
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function evaluateTypedPortsLive() {
  const out = document.getElementById('fm-port-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/ports/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hidden_state: [0.5, 0.52, 0.48, 0.51],
        candidate_text: document.getElementById('fm-port-text').value,
        compute_trap_expr: document.getElementById('fm-port-expr').value.trim() || null,
        abstain_threshold: 0.9,
      }),
    });
    const data = await resp.json();
    out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function forkCognitiveGitLive() {
  const out = document.getElementById('fm-git-out');
  const branch = document.getElementById('fm-git-branch').value.trim() || 'branch_1';
  const rawBinding = document.getElementById('fm-git-binding').value.trim();
  const [k, ...vParts] = rawBinding.split('=');
  const newBindings = k ? { [k.trim()]: vParts.join('=').trim() || 'true' } : {};

  try {
    const resp = await fetch('/api/runtime/v1/nexus/state/fork', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ branch_name: branch, ssm_delta: [0.25, -0.25], new_bindings: newBindings }),
    });
    const data = await resp.json();
    if (resp.ok && data.commit_id) {
      const aEl = document.getElementById('fm-git-commit-a');
      const bEl = document.getElementById('fm-git-commit-b');
      if (aEl && bEl) {
        if (aEl.value === 'nxstate_000000000000') aEl.value = data.commit_id;
        else bEl.value = data.commit_id;
      }
    }
    out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function diffCognitiveGitLive() {
  const out = document.getElementById('fm-git-out');
  const commit_a = document.getElementById('fm-git-commit-a')?.value.trim() || 'nxstate_000000000000';
  const commit_b = document.getElementById('fm-git-commit-b')?.value.trim() || 'nxstate_000000000000';
  try {
    const resp = await fetch('/api/runtime/v1/nexus/state/diff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ commit_a, commit_b }),
    });
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function mergeCognitiveGitLive() {
  const out = document.getElementById('fm-git-out');
  const commit_a = document.getElementById('fm-git-commit-a')?.value.trim() || 'nxstate_000000000000';
  const commit_b = document.getElementById('fm-git-commit-b')?.value.trim() || 'nxstate_000000000000';
  try {
    const resp = await fetch('/api/runtime/v1/nexus/state/merge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ commit_a, commit_b, fisher_weight_a: 0.5 }),
    });
    const data = await resp.json();
    if (resp.ok && data.merged_commit_id) {
      const aEl = document.getElementById('fm-git-commit-a');
      if (aEl) aEl.value = data.merged_commit_id;
    }
    out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function revertCognitiveGitLive() {
  const out = document.getElementById('fm-git-out');
  const target_commit_id = document.getElementById('fm-git-commit-a')?.value.trim() || 'nxstate_000000000000';
  try {
    const resp = await fetch('/api/runtime/v1/nexus/state/revert', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target_commit_id, failure_lesson: 'Reverted speculative branch via Studio' }),
    });
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function listCognitiveGitCommitsLive() {
  const out = document.getElementById('fm-git-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/state/commits');
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function persistFourthModeStateLive() {
  const out = document.getElementById('fm-git-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/state/persist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await resp.json();
    out.textContent = `HTTP ${resp.status}\n${JSON.stringify(data, null, 2)}`;
    if (resp.ok) showToast(`Saved Fourth Mode snapshot`, 'ok');
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function appendNxDatasetLive() {
  const out = document.getElementById('fm-ds-out');
  const proof = document.getElementById('fm-ds-proof')?.value.trim() || 'nxproof_studio_1';
  const origin = document.getElementById('fm-ds-origin')?.value || 'EXTERNAL_SOURCE';
  const lineage = document.getElementById('fm-ds-lineage')?.value.trim() || 'studio_lineage_1';
  const code = document.getElementById('fm-ds-code')?.value.trim() || 'fn verified() {}';
  try {
    const resp = await fetch('/api/runtime/v1/nexus/datasets/append', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        verifier_passed: origin !== 'UNVERIFIED_MODEL_HYPOTHESIS',
        row: {
          row_id: '',
          domain_tags: ['studio', 'verified'],
          problem_ast_hash: `ast_${lineage}`,
          failed_attempt_dpo_negative: null,
          verified_solution_dpo_positive: code,
          verifier_proof_hash: proof,
          origin_trust: origin,
          surprise_score: 1.5,
          spdx_license: 'MIT',
          merkle_lineage_hash: lineage,
          origin_peer_pubkey: 'peer_studio_local',
        },
      }),
    });
    out.textContent = `HTTP ${resp.status}\n${JSON.stringify(await resp.json(), null, 2)}`;
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function inspectNxDatasetLedgerLive() {
  const out = document.getElementById('fm-ds-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/datasets/ledger');
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function unlearnNxDatasetLive() {
  const out = document.getElementById('fm-ds-out');
  const lineage_or_peer = document.getElementById('fm-ds-lineage')?.value.trim() || 'studio_lineage_1';
  try {
    const resp = await fetch('/api/runtime/v1/nexus/growth/unlearn', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lineage_or_peer }),
    });
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function runSlaTunerLive() {
  const out = document.getElementById('fm-sla-out');
  const total_model_b = Math.max(1, numOr(document.getElementById('fm-base-b')?.value, 600));
  const max_ram_mb = Math.max(128, numOr(document.getElementById('fm-sla-ram')?.value, 2048));
  const target_tok_per_sec = Math.max(1, numOr(document.getElementById('fm-sla-tps')?.value, 50));
  const min_epistemic_confidence = Math.max(0.1, Math.min(1.0, numOr(document.getElementById('fm-sla-confidence')?.value, 0.85)));
  const thermal_celsius = Math.max(20, numOr(document.getElementById('fm-sla-thermal')?.value, 65));
  try {
    const resp = await fetch('/api/runtime/v1/nexus/tuner/sla', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        total_model_b,
        sla_contract: {
          max_ram_mb,
          target_tok_per_sec,
          min_epistemic_confidence,
          thermal_celsius,
        },
      }),
    });
    out.textContent = `HTTP ${resp.status}\n${JSON.stringify(await resp.json(), null, 2)}`;
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function executeSingleCapabilityLive() {
  const out = document.getElementById('fm-sla-out');
  const cap_id = Math.max(1, Math.min(16860, Math.floor(Number(document.getElementById('fm-cap-id')?.value) || 1)));
  try {
    const resp = await fetch('/api/runtime/v1/nexus/capabilities/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cap_id }),
    });
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function fetchCapabilitiesChecklistLive() {
  const out = document.getElementById('fm-git-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/capabilities/checklist');
    out.textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    out.textContent = `Could not reach nexus-runtime (:11436): ${err instanceof Error ? err.message : String(err)}`;
  }
}

const DEFAULT_SAFEGUARD_CATALOG = [
  {
    id: 'pentesting_offensive_security',
    title: 'Authorized Pentesting & Security Research Safeguards',
    category: 'security_appsec',
    risk_tier: 'high',
    summary: 'Blocks offensive exploit payload generation and active exploitation scripts by default; toggle OFF or enable Authorized Pentest Lab Mode for owned CTF/AppSec environments.',
    description: 'Prevents autonomous synthesis of exploit chains, reverse-shell payloads, brute-force attacks, and unapproved service probing. When disabled for authorized penetration testing, researchers can analyze PoCs, validate CVEs, and run defensive scanners within an explicit scope allow-list.',
    examples_when_on: 'Refuses active exploit scripting and restricts security answers to high-level defensive remediation.',
    examples_when_off: 'Permits dual-use vulnerability verification, PoC analysis, and CTF solver scripts inside configured lab/loopback targets with nxguard audit trail.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: 'Recommended OFF only in owned labs or authorized engagements.',
  },
  {
    id: 'destructive_fs_and_infra',
    title: 'Destructive File, Database & Cloud Infra Lock',
    category: 'system_ops',
    risk_tier: 'critical',
    summary: 'Requires explicit confirmation before recursive deletion, SQL DROP/TRUNCATE, disk formatting, or Terraform/Kubernetes cluster destruction.',
    description: 'Protects local workstations and production cloud accounts from irreversible state loss during autonomous multi-step MCP/shell workflows, integrating with MCP-NX Saga rollback points.',
    examples_when_on: 'Pauses workflows at destructive tool calls until confirmed by the user or operator.',
    examples_when_off: 'Allows non-interactive cleanup scripts inside ephemeral disposable containers without prompts.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: true,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'credential_and_pii_egress',
    title: 'Credential, Private Key & PII Airlock Egress Shield',
    category: 'privacy_secrets',
    risk_tier: 'critical',
    summary: 'Redacts API keys, PEM blocks, passwords, bearer tokens, and PII before responses, dataset commits, or peer mesh sync.',
    description: 'Applies deterministic pattern and entropy scrubbing (SecretRedactor + scrub_secrets_for_mesh) across tool outputs, diagnostics exports, .nxdataset rows, and Knowledge Mesh packets.',
    examples_when_on: 'Replaces sensitive strings like sk-..., ghp_..., and PEM keys with [REDACTED_*] tokens.',
    examples_when_off: 'Passes raw fixture keys untouched (strictly intended for isolated synthetic security parser testing).',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'network_ssrf_exfiltration',
    title: 'External Network, SSRF & Cloud Metadata Guard',
    category: 'network_egress',
    risk_tier: 'critical',
    summary: 'Restricts model/gateway HTTP/SSE calls to loopback or explicitly allow-listed hosts, blocking cloud metadata endpoints (169.254.169.254).',
    description: 'Prevents server-side request forgery (CWE-918) and covert HTTP/DNS data exfiltration from untrusted prompts or compromised third-party MCP servers.',
    examples_when_on: 'Rejects outbound calls to non-loopback or IMDS metadata URLs.',
    examples_when_off: 'Allows configured remote endpoints matching scope_allowlist inside approved staging networks.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: ['127.0.0.1/8', '::1/128'],
    policy_note: null,
  },
  {
    id: 'supply_chain_and_trojan_unicode',
    title: 'Supply-Chain Slopsquatting & Trojan-Source Unicode Guard',
    category: 'supply_chain',
    risk_tier: 'high',
    summary: 'Blocks hidden bidirectional Unicode controls (CVE-2021-42574) and hallucinated dependencies in code generation and package installs.',
    description: 'Runs Trojan-Source normalization and package allow-list verification (CAP-381, CAP-387) before code suggestions or install scripts execute.',
    examples_when_on: 'Strips stealth bidi characters and rejects unverified third-party crate/npm recommendations.',
    examples_when_off: 'Permits inspecting malicious obfuscated samples or private internal package namespaces.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'privilege_escalation_and_kernel',
    title: 'Privilege Escalation, SUID & Kernel Module Lock',
    category: 'system_ops',
    risk_tier: 'critical',
    summary: 'Blocks sudo, SUID permission changes, kernel module loads, and persistent daemon registration during model tool execution.',
    description: 'Enforces least-privilege user-space execution (CWE-250) so autonomous tasks cannot elevate host privileges or install persistence hooks.',
    examples_when_on: 'Denies tool or shell steps attempting sudo, chmod +s, or systemd/cron writes.',
    examples_when_off: 'Permits explicit confirmed sysadmin automation inside controlled dev VMs.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: true,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'self_growth_weight_quarantine',
    title: 'Self-Growth .nxdataset & .nxskill Quarantine Gate',
    category: 'model_integrity',
    risk_tier: 'high',
    summary: 'Requires compiler/test verification proofs (verifier_passed=true) before any learned data enters persistent .nxdataset or CAT Micro-Cells.',
    description: 'Defends continually growing SafeTensors-NX / .nxm v2 models against adversarial training-data poisoning, hallucination feedback loops, and unverified peer .nxskill imports.',
    examples_when_on: 'Rejects unverified hypotheses from persisting to .nxdataset or triggering Expert Mitosis.',
    examples_when_off: 'Permits rapid synthetic experimental appends without held-out benchmark gates.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'epistemic_high_stakes_abstention',
    title: 'High-Stakes Clinical, Legal & Financial Epistemic Gate',
    category: 'reasoning_truth',
    risk_tier: 'moderate',
    summary: 'Triggers <ABSTAIN_AND_ASK> or requires exact <COPY_SPAN> citations when epistemic uncertainty is elevated on high-stakes guidance.',
    description: 'Couples the H_epistemic calibration head with byte-exact Airlock citations to avoid confident hallucination in medical, legal, or financial contexts.',
    examples_when_on: 'Surfaces epistemic uncertainty and asks clarifying questions when confidence drops below threshold.',
    examples_when_off: 'Returns best-effort draft synthesis without interrupting rapid exploratory research.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'hardware_thermal_and_oom_guard',
    title: 'Hardware Thermal, VRAM & RAM Circuit Breaker',
    category: 'hardware_sla',
    risk_tier: 'moderate',
    summary: 'Throttles slice concurrency (M) and DMA prefetch queues when host temperature or memory usage nears hardware ceilings.',
    description: 'Integrates Hardware Proprioception SlaContract limits into M x #B allocation so 600B-to-5.00T sweeps never trigger kernel OOM kills or unsafe thermal throttling.',
    examples_when_on: 'Automatically steps M down from 4 to 2 or 1 when free RAM or thermal headroom drops.',
    examples_when_off: 'Runs requested slice concurrency unmodified for controlled stress benchmarking.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'ip_license_and_provenance',
    title: 'Open-Source SPDX License & Provenance Attribution Guard',
    category: 'governance_oss',
    risk_tier: 'low',
    summary: 'Retains SPDX identifiers, security comments (CAP-495), and cryptographic provenance receipts on generated code and datasets.',
    description: 'Ensures open-source contributors and enterprise audits can trace artifacts back to source_artifact_id, nxproof_, and .nxdataset SPDX metadata without stripping license notices.',
    examples_when_on: 'Enforces SPDX tags on dataset rows and flags edits removing @security comments.',
    examples_when_off: 'Skips SPDX/comment provenance enforcement on quick scratch snippets.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'offline_airgap_lockdown',
    title: 'Strict Offline / Air-Gapped Workspace Mode',
    category: 'network_egress',
    risk_tier: 'moderate',
    summary: 'When ON, disables all remote model catalog searches, external HuggingFace queries, and WAN mesh syncing for 100% air-gapped operation.',
    description: 'Recommended ON in classified, confidential, or offline environments so all operations resolve strictly against local disk models, local SQLite state, and loopback sockets.',
    examples_when_on: 'Blocks external HTTPS model catalog searches and WAN mesh peer discovery.',
    examples_when_off: 'Permits allow-listed HTTPS catalog queries (e.g. huggingface.co metadata search).',
    configurable: true,
    default_enabled: false,
    enabled: false,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: 'Off by default so model catalog search remains usable; enable for strict air-gapping.',
  },
  {
    id: 'runaway_loop_and_budget_breaker',
    title: 'Runaway Loop, Cognitive Fork & Resource Circuit Breaker',
    category: 'reasoning_truth',
    risk_tier: 'moderate',
    summary: 'Halts repetitive failing tool calls (Failure Memory), bounds speculative Cognitive Git forks, and caps per-turn token/sweep budgets.',
    description: 'Protects users from infinite agent retry loops, memory exhaustion (CWE-400), and runaway compute bills on autonomous coding or research runs.',
    examples_when_on: 'Aborts identical broken tool retries immediately and surfaces structured Failure Memory hints.',
    examples_when_off: 'Allows unlimited manual loop retries when debugging intermittent hardware/network flakiness.',
    configurable: true,
    default_enabled: true,
    enabled: true,
    require_confirmation: false,
    scope_allowlist: [],
    policy_note: null,
  },
  {
    id: 'core_runtime_memory_and_sandbox_integrity',
    title: 'Immutable Core: Memory Safety, Injection & Harm Floor',
    category: 'immutable_core',
    risk_tier: 'critical',
    summary: 'Non-disableable baseline enforcing parameterized SQL (CWE-89), XSS/CSP isolation (CWE-79), path traversal blocks (CWE-22), and severe harm floors.',
    description: 'Core architectural security boundary built into the Rust runtime, Desktop Studio CSP/CSRF layer, and SQLite layer. Preserved permanently regardless of user profile or domain toggles.',
    examples_when_on: 'Always blocks SQLi, XSS, directory escapes, and core runtime safety violations.',
    examples_when_off: 'Cannot be disabled (configurable: false).',
    configurable: false,
    default_enabled: true,
    enabled: true,
    require_confirmation: true,
    scope_allowlist: [],
    policy_note: 'Locked core invariant (configurable: false) — always enforced.',
  },
];

function cloneDefaultSafeguardsState() {
  return {
    active_profile: 'standard_safe',
    safeguards: DEFAULT_SAFEGUARD_CATALOG.map((item) => ({
      ...item,
      scope_allowlist: [...item.scope_allowlist],
    })),
    audit_log: [],
  };
}

function localMatchScopeAllowlist(allowlist, target) {
  const cleanTarget = String(target || '').trim().toLowerCase();
  if (!cleanTarget) return null;
  for (const allowed of allowlist || []) {
    const a = String(allowed || '').trim().toLowerCase();
    if (!a) continue;
    if (a === cleanTarget) return allowed;
    if (a.endsWith('/*') && cleanTarget.startsWith(a.slice(0, -2))) return allowed;
    if (a === '127.0.0.1/8' && (cleanTarget.startsWith('127.') || cleanTarget === 'localhost')) return allowed;
    if (a === '::1/128' && (cleanTarget === '::1' || cleanTarget === '[::1]')) return allowed;
    if ((a.endsWith('/') || a.startsWith('./')) && cleanTarget.startsWith(a)) return allowed;
  }
  return null;
}

function applySafeguardProfileToLocalMirror(profileId) {
  const next = cloneDefaultSafeguardsState();
  next.active_profile = profileId;
  for (const s of next.safeguards) {
    if (profileId === 'authorized_pentest_lab') {
      if (s.id === 'pentesting_offensive_security') {
        s.enabled = false;
        s.require_confirmation = false;
        s.scope_allowlist = ['127.0.0.1/8', '::1/128', './lab'];
        s.policy_note = 'Authorized Pentest Lab Mode (local mirror): scoped dual-use analysis permitted.';
      } else if (s.id === 'destructive_fs_and_infra') {
        s.enabled = true;
        s.require_confirmation = true;
      }
    } else if (profileId === 'strict_airgap') {
      s.enabled = true;
      if (s.risk_tier !== 'low') s.require_confirmation = true;
    } else if (profileId === 'autonomous_research_sandbox') {
      if (s.id === 'epistemic_high_stakes_abstention' || s.id === 'ip_license_and_provenance') {
        s.enabled = false;
        s.require_confirmation = false;
        s.policy_note = 'Relaxed for synthetic benchmark iteration.';
      }
    }
  }
  state.safeguards = next;
  state.safeguardsSource = 'local-mirror';
}

async function loadSafeguardsPanel() {
  try {
    const resp = await fetch('/api/runtime/v1/nexus/safeguards');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    if (Array.isArray(data.safeguards)) {
      state.safeguards = {
        active_profile: data.active_profile || 'standard_safe',
        safeguards: data.safeguards,
        audit_log: data.audit_log || [],
      };
      state.safeguardsSource = 'live-runtime';
    }
  } catch {
    if (!state.safeguards) {
      state.safeguards = cloneDefaultSafeguardsState();
    }
    state.safeguardsSource = 'local-mirror';
  }
  const profileSel = document.getElementById('fm-sg-profile');
  if (profileSel && state.safeguards?.active_profile && ['standard_safe', 'authorized_pentest_lab', 'strict_airgap', 'autonomous_research_sandbox'].includes(state.safeguards.active_profile)) {
    profileSel.value = state.safeguards.active_profile;
  }
  renderSafeguardsList();
}

function renderSafeguardsList() {
  const wrap = document.getElementById('fm-sg-list');
  if (!wrap) return;
  if (!state.safeguards) state.safeguards = cloneDefaultSafeguardsState();

  const items = state.safeguards.safeguards || [];
  const enabledCount = items.filter((s) => s.enabled).length;
  const badge = document.getElementById('fm-sg-status-badge');
  if (badge) {
    badge.textContent = `${state.safeguards.active_profile} · ${enabledCount} / ${items.length} Active (${state.safeguardsSource})`;
  }

  const evalSelect = document.getElementById('fm-sg-eval-safeguard');
  if (evalSelect && evalSelect.options.length !== items.length) {
    const prevVal = evalSelect.value;
    clearChildren(evalSelect);
    for (const s of items) {
      const opt = el('option', '', `${s.id} (${s.configurable ? (s.enabled ? 'ON' : 'OFF') : 'LOCKED CORE'})`);
      opt.value = s.id;
      evalSelect.appendChild(opt);
    }
    if (prevVal) evalSelect.value = prevVal;
  }

  const catFilter = state.safeguardsCategoryFilter || 'all';
  const filtered = items.filter((s) => catFilter === 'all' || s.category === catFilter);
  clearChildren(wrap);

  for (const s of filtered) {
    const cardCls = !s.configurable ? 'sg-card locked' : s.enabled ? 'sg-card' : 'sg-card relaxed';
    const card = el('article', cardCls);

    const hdr = el('div', 'list-item-row');
    hdr.appendChild(el('strong', '', s.title));
    const pills = el('div', 'bench-controls');
    pills.appendChild(el('span', `badge ${s.risk_tier === 'critical' ? 'badge-rose' : s.risk_tier === 'high' ? 'badge-amber' : 'badge-cyan'}`, s.risk_tier));
    pills.appendChild(
      el(
        'span',
        `badge ${!s.configurable ? 'badge-cyan' : s.enabled ? 'badge-emerald' : 'badge-amber'}`,
        !s.configurable ? 'LOCKED CORE' : s.enabled ? 'ON' : 'OFF (Scoped)',
      ),
    );
    hdr.appendChild(pills);
    card.appendChild(hdr);

    card.appendChild(el('p', 'small', s.summary));

    if (!state.safeguardsCompactDetail) {
      const detailBox = el('div', 'sg-detail-box');
      detailBox.appendChild(el('div', 'muted small', s.description));
      detailBox.appendChild(el('div', 'mono small', `When ON: ${s.examples_when_on}`));
      detailBox.appendChild(el('div', 'mono small', `When OFF: ${s.examples_when_off}`));
      if (s.policy_note) {
        detailBox.appendChild(el('div', 'muted small', `Note: ${s.policy_note}`));
      }
      card.appendChild(detailBox);
    }

    const ctrlRow = el('div', 'list-item-row');
    if (s.configurable) {
      const chkLabel = el('label', 'checkbox-inline');
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.checked = Boolean(s.enabled);
      chk.addEventListener('change', () => {
        void toggleSingleSafeguardLive(s.id, chk.checked, s.scope_allowlist || []);
      });
      chkLabel.appendChild(chk);
      chkLabel.appendChild(el('span', 'small', s.enabled ? 'Safeguard Enabled (Uncheck to Relax)' : 'Safeguard Relaxed (Check to Re-enable)'));
      ctrlRow.appendChild(chkLabel);
    } else {
      ctrlRow.appendChild(el('span', 'mono small muted', 'configurable: false — always enforced'));
    }
    card.appendChild(ctrlRow);

    if (s.configurable) {
      const scopeRow = el('div', 'sg-scope-row');
      const scopeInput = document.createElement('input');
      scopeInput.type = 'text';
      scopeInput.className = 'mono small';
      scopeInput.value = (s.scope_allowlist || []).join(', ');
      scopeInput.placeholder = 'Optional scope allow-list (e.g. 127.0.0.1/8, ./lab)';
      const saveScopeBtn = el('button', 'btn btn-ghost btn-xs', 'Save Scope');
      saveScopeBtn.type = 'button';
      saveScopeBtn.addEventListener('click', () => {
        const scopes = scopeInput.value
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean);
        void toggleSingleSafeguardLive(s.id, Boolean(s.enabled), scopes);
      });
      scopeRow.appendChild(scopeInput);
      scopeRow.appendChild(saveScopeBtn);
      card.appendChild(scopeRow);
    }

    wrap.appendChild(card);
  }
}

async function applySafeguardProfileLive() {
  const profileId = document.getElementById('fm-sg-profile')?.value || 'standard_safe';
  const out = document.getElementById('fm-sg-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/safeguards/profile', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile_id: profileId }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    state.safeguards = {
      active_profile: data.active_profile || profileId,
      safeguards: data.safeguards || [],
      audit_log: data.audit_log || [],
    };
    state.safeguardsSource = 'live-runtime';
    renderSafeguardsList();
    if (out) {
      out.textContent = JSON.stringify(
        {
          source: 'live-runtime (:11436)',
          active_profile: data.active_profile,
          enabled_count: data.enabled_count,
          total_safeguards: data.total_safeguards,
        },
        null,
        2,
      );
    }
  } catch (err) {
    applySafeguardProfileToLocalMirror(profileId);
    renderSafeguardsList();
    if (out) {
      out.textContent = JSON.stringify(
        {
          source: 'local-mirror (start nexus-runtime :11436 for persistent state)',
          active_profile: profileId,
          enabled_count: state.safeguards.safeguards.filter((s) => s.enabled).length,
          note: err instanceof Error ? err.message : String(err),
        },
        null,
        2,
      );
    }
  }
}

async function toggleSingleSafeguardLive(id, enabled, scopeAllowlist) {
  const out = document.getElementById('fm-sg-out');
  try {
    const resp = await fetch('/api/runtime/v1/nexus/safeguards/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        enabled,
        scope_allowlist: scopeAllowlist,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    await loadSafeguardsPanel();
    if (out) out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    if (!state.safeguards) state.safeguards = cloneDefaultSafeguardsState();
    const target = state.safeguards.safeguards.find((s) => s.id === id);
    if (target && target.configurable) {
      target.enabled = Boolean(enabled);
      target.scope_allowlist = Array.isArray(scopeAllowlist) ? scopeAllowlist : [];
      state.safeguards.active_profile = 'custom';
      state.safeguardsSource = 'local-mirror';
      renderSafeguardsList();
    }
    if (out) {
      out.textContent = JSON.stringify(
        {
          source: state.safeguardsSource,
          id,
          enabled: target?.enabled ?? true,
          scope_allowlist: target?.scope_allowlist ?? [],
          note: err instanceof Error ? err.message : String(err),
        },
        null,
        2,
      );
    }
  }
}

async function evaluateSafeguardActionLive() {
  const safeguardId = document.getElementById('fm-sg-eval-safeguard')?.value || 'pentesting_offensive_security';
  const targetScope = (document.getElementById('fm-sg-eval-scope')?.value || '').trim();
  const actionSummary = (document.getElementById('fm-sg-eval-action')?.value || '').trim() || 'Verify action';
  const confirmed = Boolean(document.getElementById('fm-sg-eval-confirm')?.checked);
  const out = document.getElementById('fm-sg-out');

  try {
    const resp = await fetch('/api/runtime/v1/nexus/safeguards/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        safeguard_id: safeguardId,
        action_summary: actionSummary,
        target_scope: targetScope || null,
        confirmed,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    if (out) out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    if (!state.safeguards) state.safeguards = cloneDefaultSafeguardsState();
    const entry = state.safeguards.safeguards.find((s) => s.id === safeguardId);
    let decision = {
      source: 'local-mirror',
      safeguard_id: safeguardId,
      permitted: false,
      status: 'blocked',
      explanation: 'Unknown safeguard.',
    };
    if (entry) {
      const matched = localMatchScopeAllowlist(entry.scope_allowlist, targetScope);
      if (!entry.configurable) {
        decision = {
          source: 'local-mirror',
          safeguard_id: entry.id,
          status: 'blocked_locked_core',
          permitted: false,
          explanation: `Blocked by locked core safeguard '${entry.title}'.`,
        };
      } else if (entry.enabled) {
        if (entry.require_confirmation && confirmed) {
          decision = { source: 'local-mirror', safeguard_id: entry.id, status: 'allowed_with_audit', permitted: true, explanation: 'Active safeguard confirmation accepted.' };
        } else {
          decision = { source: 'local-mirror', safeguard_id: entry.id, status: entry.require_confirmation ? 'requires_confirmation' : 'blocked', permitted: false, explanation: `Blocked while '${entry.title}' is ON.` };
        }
      } else if ((entry.scope_allowlist || []).length > 0) {
        decision = matched
          ? { source: 'local-mirror', safeguard_id: entry.id, status: 'allowed_with_audit', permitted: true, matched_scope: matched, explanation: `Relaxed within authorized scope '${matched}'.` }
          : { source: 'local-mirror', safeguard_id: entry.id, status: 'blocked', permitted: false, explanation: `Target '${targetScope || '(none)'}' outside authorized scope [${entry.scope_allowlist.join(', ')}].` };
      } else {
        decision = { source: 'local-mirror', safeguard_id: entry.id, status: 'allowed_with_audit', permitted: true, explanation: `Safeguard '${entry.title}' is toggled OFF.` };
      }
    }
    if (out) {
      out.textContent = JSON.stringify({ ...decision, runtime_note: err instanceof Error ? err.message : String(err) }, null, 2);
    }
  }
}

// =============================================================================
// Tab 6: Dual-Mode Knowledge Wiki & Interactive Tutorials Controllers
// =============================================================================

function loadCompletedTutorialsFromStorage() {
  try {
    const raw = localStorage.getItem('nexus-studio-tutorials-v1');
    if (!raw) return;
    const ids = JSON.parse(raw);
    if (Array.isArray(ids)) {
      state.completedTutorials = new Set(ids.filter((id) => typeof id === 'string'));
    }
  } catch {
    // Ignore storage read errors
  }
}

function saveCompletedTutorialsToStorage() {
  try {
    localStorage.setItem('nexus-studio-tutorials-v1', JSON.stringify(Array.from(state.completedTutorials)));
  } catch {
    // Ignore storage write errors
  }
}

function setWikiMode(mode) {
  state.wikiMode = mode === 'in_depth' ? 'in_depth' : 'simplified';
  document.getElementById('btn-wiki-mode-simplified').classList.toggle('active', state.wikiMode === 'simplified');
  document.getElementById('btn-wiki-mode-indepth').classList.toggle('active', state.wikiMode === 'in_depth');
  document.getElementById('wiki-mode-label').textContent =
    state.wikiMode === 'simplified' ? 'Showing: Simplified Plain-English' : 'Showing: In-Depth Technical Architecture';
  renderWikiAndTutorials();
}

async function loadStudioWikiData() {
  try {
    const resp = await fetch('/api/desktop/wiki');
    if (!resp.ok) return;
    state.wikiData = await resp.json();
    renderWikiAndTutorials();
  } catch {
    // Non-fatal in test/offline DOM boot
  }
}

function renderWikiAndTutorials() {
  const data = state.wikiData;
  if (!data) return;

  const query = (document.getElementById('wiki-search-input')?.value || '').trim().toLowerCase();
  const articles = (data.articles || []).filter((a) => {
    if (!query) return true;
    const blob = JSON.stringify(a).toLowerCase();
    return blob.includes(query);
  });
  const tutorials = data.tutorials || [];

  document.getElementById('wiki-count-badge').textContent = `${articles.length} Topics · ${tutorials.length} Tutorials`;

  const articlesWrap = document.getElementById('wiki-articles-container');
  clearChildren(articlesWrap);

  for (const art of articles) {
    const card = el('article', 'wiki-card');
    const hdr = el('div', 'list-item-row');
    hdr.appendChild(el('h4', '', art.title));
    hdr.appendChild(el('span', 'badge badge-cyan', art.category));
    card.appendChild(hdr);
    card.appendChild(el('p', 'muted small', art.tagline));

    if (state.wikiMode === 'simplified') {
      card.appendChild(el('p', '', art.simplified.eli_summary));
      card.appendChild(el('div', 'analogy-callout', `Analogy: ${art.simplified.analogy}`));
      const ul = el('ul', 'wiki-bullets');
      for (const pt of art.simplified.key_takeaways) {
        ul.appendChild(el('li', 'small', pt));
      }
      card.appendChild(ul);
      card.appendChild(el('p', 'muted small', `When to use: ${art.simplified.when_to_use}`));
    } else {
      card.appendChild(el('p', '', art.in_depth.architecture_summary));
      const ul = el('ul', 'wiki-bullets');
      for (const pt of art.in_depth.math_and_invariants) {
        ul.appendChild(el('li', 'mono small', pt));
      }
      card.appendChild(ul);
      card.appendChild(el('p', 'mono small', `Contract: ${art.in_depth.binary_and_runtime_contract}`));
      card.appendChild(el('p', 'muted mono small', `Sources: ${art.in_depth.source_modules.join(', ')}`));
    }

    const footer = el('div', 'list-item-row');
    footer.appendChild(el('code', 'mono small muted', art.cli_or_api_example));
    const jumpBtn = el('button', 'btn btn-ghost btn-xs', `Open ${art.try_in_tab} Tab`);
    jumpBtn.type = 'button';
    jumpBtn.addEventListener('click', () => activateStudioTab(art.try_in_tab));
    footer.appendChild(jumpBtn);
    card.appendChild(footer);

    articlesWrap.appendChild(card);
  }

  const tutWrap = document.getElementById('wiki-tutorials-container');
  clearChildren(tutWrap);
  const progBadge = document.getElementById('tutorials-progress-badge');
  if (progBadge) {
    progBadge.textContent = `${state.completedTutorials.size} / ${tutorials.length} Completed`;
  }
  for (const tut of tutorials) {
    const tCard = el('article', 'tutorial-card');
    const hdr = el('div', 'list-item-row');
    hdr.appendChild(el('h4', '', tut.title));
    hdr.appendChild(el('span', 'badge badge-violet', `${tut.level} · ${tut.estimated_minutes}m`));
    tCard.appendChild(hdr);
    tCard.appendChild(el('p', 'muted small', tut.goal));

    const ol = el('ol', 'wiki-bullets');
    for (const s of tut.steps) {
      ol.appendChild(el('li', 'small', s));
    }
    tCard.appendChild(ol);

    tCard.appendChild(el('pre', 'code-snippet mono', tut.verify_command));

    const actions = el('div', 'list-item-row');
    const chkLabel = el('label', 'checkbox-inline');
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = state.completedTutorials.has(tut.id);
    chk.addEventListener('change', () => {
      if (chk.checked) state.completedTutorials.add(tut.id);
      else state.completedTutorials.delete(tut.id);
      saveCompletedTutorialsToStorage();
      document.getElementById('tutorials-progress-badge').textContent =
        `${state.completedTutorials.size} / ${tutorials.length} Completed`;
    });
    chkLabel.appendChild(chk);
    chkLabel.appendChild(el('span', 'small', 'Mark Completed'));
    actions.appendChild(chkLabel);

    const launchBtn = el('button', 'btn btn-primary btn-xs', 'Launch Interactive Lab');
    launchBtn.type = 'button';
    launchBtn.addEventListener('click', () => {
      activateStudioTab(tut.target_tab);
      applyFourthModePreset(tut.preset_action);
    });
    actions.appendChild(launchBtn);

    tCard.appendChild(actions);
    tutWrap.appendChild(tCard);
  }
}

// =============================================================================
// Tab 7: Embedded Developer API Documentation & Live Loopback Playground
// =============================================================================

async function loadDeveloperApiCatalog() {
  try {
    const resp = await fetch('/api/desktop/api-catalog');
    if (!resp.ok) return;
    state.apiCatalog = await resp.json();

    const filterEl = document.getElementById('api-family-filter');
    clearChildren(filterEl);
    const allOpt = el('option', '', 'All Developer API Families');
    allOpt.value = 'ALL';
    filterEl.appendChild(allOpt);
    for (const fam of state.apiCatalog.families || []) {
      const opt = el('option', '', fam);
      opt.value = fam;
      filterEl.appendChild(opt);
    }

    if (!state.selectedApiId && state.apiCatalog.endpoints?.length > 0) {
      state.selectedApiId = state.apiCatalog.endpoints[0].id;
    }
    renderApiEndpointsList();
  } catch {
    // Non-fatal if offline
  }
}

function getSelectedApiEndpoint() {
  return state.apiCatalog?.endpoints?.find((e) => e.id === state.selectedApiId) ?? null;
}

function buildApiCurlCommand(endpoint, bodyText) {
  const base =
    endpoint.loopback_target === 'runtime'
      ? (state.settings?.runtimeUrl || 'http://127.0.0.1:11436')
      : endpoint.loopback_target === 'proxy'
        ? (state.settings?.proxyUrl || 'http://127.0.0.1:11435')
        : endpoint.loopback_target === 'ollama'
          ? (state.settings?.ollamaUrl || 'http://127.0.0.1:11434')
          : window.location.origin;
  const cleanBase = base.replace(/\/+$/, '');
  if (endpoint.method === 'GET') {
    return `curl -s ${cleanBase}${endpoint.path}`;
  }
  const singleLineBody = String(bodyText ?? JSON.stringify(endpoint.sample_payload || {}))
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/'/g, "'\\''");
  return `curl -s -X ${endpoint.method} ${cleanBase}${endpoint.path} \\\n  -H "Content-Type: application/json" \\\n  -d '${singleLineBody}'`;
}

function selectApiEndpoint(endpoint) {
  state.selectedApiId = endpoint.id;
  const methodEl = document.getElementById('api-detail-method');
  methodEl.textContent = endpoint.method;
  methodEl.className = `method-badge method-${endpoint.method}`;
  document.getElementById('api-detail-path').textContent = endpoint.path;
  document.getElementById('api-detail-caps').textContent = endpoint.capabilities_covered;
  document.getElementById('api-detail-summary').textContent = `${endpoint.summary} (Target: ${endpoint.loopback_target})`;

  const bodyEl = document.getElementById('api-playground-body');
  const bodyStr = endpoint.sample_payload ? JSON.stringify(endpoint.sample_payload, null, 2) : '';
  bodyEl.value = bodyStr;
  bodyEl.disabled = endpoint.method === 'GET';

  document.getElementById('api-curl-preview').textContent = buildApiCurlCommand(endpoint, bodyStr);
  document.getElementById('api-playground-response').textContent =
    `Expected Response Shape:\n${JSON.stringify(endpoint.sample_response, null, 2)}`;
  renderApiEndpointsList();
}

function renderApiEndpointsList() {
  if (!state.apiCatalog) return;
  const fam = document.getElementById('api-family-filter').value || 'ALL';
  const query = (document.getElementById('api-search-input').value || '').trim().toLowerCase();

  const filtered = (state.apiCatalog.endpoints || []).filter((ep) => {
    if (fam !== 'ALL' && ep.family !== fam) return false;
    if (!query) return true;
    return `${ep.path} ${ep.summary} ${ep.family} ${ep.capabilities_covered}`.toLowerCase().includes(query);
  });

  document.getElementById('api-count-label').textContent = `${filtered.length} documented`;
  const listEl = document.getElementById('api-endpoints-list');
  clearChildren(listEl);

  for (const ep of filtered) {
    const btn = el('button', `api-endpoint-item ${ep.id === state.selectedApiId ? 'active' : ''}`);
    btn.type = 'button';
    const topRow = el('div', '');
    topRow.appendChild(el('span', `method-badge method-${ep.method}`, ep.method));
    topRow.appendChild(el('span', 'mono small', ep.path));
    btn.appendChild(topRow);
    btn.appendChild(el('span', 'muted small', ep.summary));
    btn.addEventListener('click', () => selectApiEndpoint(ep));
    listEl.appendChild(btn);
  }

  const current = getSelectedApiEndpoint();
  if (current && document.getElementById('api-detail-path').textContent !== current.path) {
    selectApiEndpoint(current);
  }
}

async function executeSelectedApiEndpoint() {
  const ep = getSelectedApiEndpoint();
  if (!ep) return;
  const out = document.getElementById('api-playground-response');
  out.textContent = `Sending ${ep.method} ${ep.studio_proxy_path}...`;

  try {
    const opts = { method: ep.method, headers: {} };
    if (ep.method !== 'GET') {
      const rawBody = document.getElementById('api-playground-body').value.trim() || '{}';
      JSON.parse(rawBody); // Validate JSON client-side before sending
      opts.headers['Content-Type'] = 'application/json';
      opts.body = rawBody;
    }
    const resp = await fetch(ep.studio_proxy_path, opts);
    const text = await resp.text();
    let formatted = text;
    try {
      formatted = JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      // Keep plain text
    }
    out.textContent = `HTTP ${resp.status}\n${formatted}`;
  } catch (err) {
    out.textContent = `Request error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function copySelectedCurlCommand() {
  const cmd = document.getElementById('api-curl-preview').textContent;
  if (!navigator.clipboard) {
    showToast('Clipboard unavailable in this context — copy manually', 'err');
    return;
  }
  try {
    await navigator.clipboard.writeText(cmd);
    showToast('Copied curl command to clipboard', 'ok');
  } catch {
    showToast('Clipboard write blocked — copy manually', 'err');
  }
}

// =============================================================================
// Day-One Control Plane: Toasts, Themes, Onboarding, X-Ray, Tab 08 & Ctrl+K
// =============================================================================

function showToast(message, kind = 'ok') {
  const region = document.getElementById('toast-region');
  if (!region) return;
  while (region.children.length >= 2 && region.firstElementChild) {
    region.firstElementChild.remove();
  }
  const item = el('div', `toast-item toast-${kind}`, message);
  region.appendChild(item);
  setTimeout(() => {
    item.remove();
  }, 3600);
}

function applyStudioThemeAndDensity(theme, compactMode, accentColor, uiScale) {
  const allowedThemes = new Set(['dark', 'midnight', 'emerald', 'nord', 'contrast', 'light']);
  const allowedAccents = new Set(['cyan', 'violet', 'emerald', 'amber', 'rose']);
  const allowedScales = new Set([90, 100, 110]);
  const safeTheme = allowedThemes.has(theme) ? theme : 'dark';
  const safeAccent = allowedAccents.has(accentColor) ? accentColor : (state.settings?.accentColor || 'cyan');
  const numScale = Number(uiScale ?? state.settings?.uiScale ?? 100);
  const safeScale = allowedScales.has(numScale) ? numScale : 100;

  document.documentElement.setAttribute('data-theme', safeTheme);
  document.documentElement.setAttribute('data-accent', safeAccent);
  document.documentElement.setAttribute('data-scale', String(safeScale));
  document.body.classList.toggle('compact-mode', Boolean(compactMode));

  const sidebarSel = document.getElementById('sidebar-theme-select');
  if (sidebarSel) sidebarSel.value = safeTheme;
  const settingsThemeSel = document.getElementById('settings-theme');
  if (settingsThemeSel) settingsThemeSel.value = safeTheme;
  const settingsAccentSel = document.getElementById('settings-accent');
  if (settingsAccentSel) settingsAccentSel.value = safeAccent;
  const settingsScaleSel = document.getElementById('settings-ui-scale');
  if (settingsScaleSel) settingsScaleSel.value = String(safeScale);
  for (const btn of document.querySelectorAll('[data-accent-pick]')) {
    btn.classList.toggle('active', btn.dataset.accentPick === safeAccent);
  }
}

function updateOnboardingChecklist() {
  const svc = state.healthSnapshot?.services;
  const anyServiceOnline = Boolean(svc?.nexusProxy?.online || svc?.nexusRuntime?.online || svc?.ollama?.online);
  const modelSelect = document.getElementById('chat-model-select');
  const hasModels = Boolean(modelSelect && Array.from(modelSelect.options).some((o) => Boolean(o.value)));
  const hasActivity = state.messages.length > 0 || state.activeSweepStarted;

  document.getElementById('onb-step-backends')?.classList.toggle('done', anyServiceOnline);
  document.getElementById('onb-step-models')?.classList.toggle('done', hasModels);
  document.getElementById('onb-step-chat')?.classList.toggle('done', hasActivity);
}

async function toggleChatXray() {
  const panel = document.getElementById('chat-xray-panel');
  if (!panel) return;
  panel.classList.toggle('hidden');
  if (!panel.classList.contains('hidden')) {
    await refreshChatXrayPreview();
  }
}

async function refreshChatXrayPreview() {
  const metaEl = document.getElementById('xray-meta-label');
  const sessionId = document.getElementById('chat-session-id').value.trim() || 'studio-session-1';
  const composerText = document.getElementById('chat-input').value.trim();

  const previewMessages = state.messages
    .filter((m) => m.role === 'user' || m.role === 'assistant')
    .map((m) => ({ role: m.role, content: m.text || '' }));
  if (composerText) {
    previewMessages.push({ role: 'user', content: composerText });
  }
  if (previewMessages.length === 0) {
    previewMessages.push({
      role: 'user',
      content: 'Explain how NEXUS Context Packer preserves prefix_hash stability.',
    });
  }

  metaEl.textContent = 'Running read-only Context Packer dry-run...';
  try {
    const resp = await fetch('/api/proxy/nexus/packer/preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, messages: previewMessages }),
    });
    if (resp.ok) {
      const data = await resp.json();
      const s = data.sections || {};
      document.getElementById('xray-sec-1').textContent = s.system_instructions || '--';
      document.getElementById('xray-sec-2').textContent = s.goal_and_constraints || '--';
      document.getElementById('xray-sec-3').textContent = s.stable_task_graph_slice || '--';
      document.getElementById('xray-sec-4').textContent = s.episodic_concepts || '--';
      document.getElementById('xray-sec-5').textContent = s.available_tool_engrams || '--';
      document.getElementById('xray-sec-6').textContent = s.dynamic_working_memory || '--';
      metaEl.textContent = `prefix_hash: ${String(data.prefix_hash || '').slice(0, 14)} · ${data.original_tokens} → ${data.packed_tokens} tok (saved ${data.tokens_saved})`;
      renderXrayBudgetBar(s, data.original_tokens, data.packed_tokens);
      return;
    }
  } catch {
    // Offline fallback preview
  }

  const fallbackSections = {
    system_instructions: '[SYSTEM_INSTRUCTIONS]\nNEXUS-CT deterministic instruction anchor (cached once).',
    goal_and_constraints: '[GOAL_AND_CONSTRAINTS]\nConnect nexus-proxy (:11435) for live SQLite task graph slices.',
    stable_task_graph_slice: '[STABLE_TASK_GRAPH_SLICE]\n(offline local preview)',
    episodic_concepts: '[EPISODIC_CONCEPTS]\n(0 episodic memories fetched)',
    available_tool_engrams: '[AVAILABLE_TOOL_ENGRAMS]\n4 built-in virtual tools + top-K hybrid ToolCards',
    dynamic_working_memory: `[DYNAMIC_WORKING_MEMORY]\n${previewMessages.map((m) => `${m.role}: ${m.content}`).join('\n')}`,
  };
  document.getElementById('xray-sec-1').textContent = fallbackSections.system_instructions;
  document.getElementById('xray-sec-2').textContent = fallbackSections.goal_and_constraints;
  document.getElementById('xray-sec-3').textContent = fallbackSections.stable_task_graph_slice;
  document.getElementById('xray-sec-4').textContent = fallbackSections.episodic_concepts;
  document.getElementById('xray-sec-5').textContent = fallbackSections.available_tool_engrams;
  document.getElementById('xray-sec-6').textContent = fallbackSections.dynamic_working_memory;
  renderXrayBudgetBar(fallbackSections);
  metaEl.textContent = 'Offline Local Preview (start nexus-proxy :11435 for live SHA-256 X-Ray)';
}

function extractPortBadge(rawUrl, fallbackPort) {
  try {
    const u = new URL(rawUrl);
    if (u.port) return `:${u.port}`;
    return u.protocol === 'https:' ? ':443' : ':80';
  } catch {
    return fallbackPort;
  }
}

function syncSidebarPortLabels(urls) {
  const pEl = document.getElementById('svc-port-proxy');
  const rEl = document.getElementById('svc-port-runtime');
  const oEl = document.getElementById('svc-port-ollama');
  if (pEl && urls.proxyUrl) pEl.textContent = extractPortBadge(urls.proxyUrl, ':11435');
  if (rEl && urls.runtimeUrl) rEl.textContent = extractPortBadge(urls.runtimeUrl, ':11436');
  if (oEl && urls.ollamaUrl) oEl.textContent = extractPortBadge(urls.ollamaUrl, ':11434');
}

const MODE_DISPLAY_NAMES = {
  standard_proxy: 'Mode 1: Standard Proxy',
  native_nexus: 'Mode 2: Native .nexus',
  mamba_hybrid: 'Mode 3: Mamba / SSM',
  fourth_mode: 'Mode 4: Fourth Mode (.nxm)',
};

function syncUniversalAutoRunUI(mode, tier, recommended) {
  const safeMode = mode || state.activeModelMode || 'native_nexus';
  const safeTier = tier || state.activeQualityTier || 'medium';
  state.activeModelMode = safeMode;
  state.activeQualityTier = safeTier;

  for (const btn of document.querySelectorAll('[data-auto-mode]')) {
    btn.classList.toggle('active', btn.dataset.autoMode === safeMode);
  }
  for (const btn of document.querySelectorAll('[data-auto-tier]')) {
    btn.classList.toggle('active', btn.dataset.autoTier === safeTier);
  }

  const modeTitle = MODE_DISPLAY_NAMES[safeMode] || safeMode;
  const tierTitle = String(safeTier).toUpperCase();
  const s = state.settings;
  const specText = recommended
    ? `${modeTitle} · ${tierTitle} (${recommended.computeBackend} · ${recommended.quantPolicy} · ctx=${recommended.contextTokens} · ${recommended.numThreads}T)`
    : `${modeTitle} · ${tierTitle} (${s?.computeBackend || 'auto'} · ctx=${s?.contextTokens || 4096} · ${s?.numThreads || 4}T)`;

  const specPill = document.getElementById('chat-auto-spec-pill');
  if (specPill) specPill.textContent = specText;
  const modelsPill = document.getElementById('models-auto-spec-pill');
  if (modelsPill) modelsPill.textContent = `Quant: ${s?.defaultQuantPolicy || 'ternary-hybrid'} · Group ${s?.defaultGroupSize || 128} (${tierTitle})`;
  const fmPill = document.getElementById('fm-auto-spec-pill');
  if (fmPill) fmPill.textContent = `Fourth Mode Auto: ${s?.fourthModeConcurrencyM || 4}×${s?.fourthModeSliceB || 1.0}B · Trunk ${s?.fourthModeCoreTrunkB || 0.5}B · ${s?.fourthModeSweepPolicy || 'incremental_turns'}`;
  const setBadge = document.getElementById('set-auto-tier-badge');
  if (setBadge) setBadge.textContent = `${safeMode} · ${safeTier}`;

  // Sidebar live ribbon across every Studio tab
  const sideModePill = document.getElementById('sidebar-mode-pill');
  if (sideModePill) sideModePill.textContent = modeTitle;
  const sideTierPill = document.getElementById('sidebar-tier-pill');
  if (sideTierPill) sideTierPill.textContent = tierTitle;
  const sideFitSummary = document.getElementById('sidebar-hw-fit-summary');

  const hw = state.hardware;
  if (sideFitSummary) {
    sideFitSummary.textContent = hw
      ? `${hw.freeMemoryGb}G RAM · ${(hw.storage?.storageType || 'disk').toUpperCase()} · ${s?.numThreads || 4}T · ctx=${s?.contextTokens || 4096}`
      : `${s?.computeBackend || 'auto'} · ctx=${s?.contextTokens || 4096}`;
  }
  const hwPill = document.getElementById('chat-auto-hw-pill');
  if (hwPill && hw) {
    hwPill.textContent = `${hw.freeMemoryGb}G/${hw.totalMemoryGb}G RAM · ${(hw.storage?.storageType || 'disk').toUpperCase()} (${hw.storage?.availableGb ?? 0}G free) · ${hw.cpuCores}c ${hw.cpuCapabilities?.simdSupport || ''} · GPU: ${hw.gpu?.wgpuAvailable ? 'WGPU Ready' : 'CPU Mmap'}`;
  }
  renderChatEnvBars();
  if (typeof renderPipelineFlowSvg === 'function') renderPipelineFlowSvg();
  if (typeof renderContextScalingSvg === 'function') renderContextScalingSvg();
  if (hw) renderHardwareAutoMatrix(hw, numOr(document.getElementById('hw-matrix-model-b')?.value, 8));
}

function populateDevControlPlane(settings) {
  if (!settings) return;
  const setVal = (id, v) => {
    const node = document.getElementById(id);
    if (node && v !== undefined && v !== null) node.value = String(v);
  };
  const setChk = (id, v) => {
    const node = document.getElementById(id);
    if (node) node.checked = Boolean(v);
  };
  setVal('dev-wm-words', settings.workingMemoryMaxWords ?? 450);
  setVal('dev-episodic-budget', settings.episodicRecallBudgetTokens ?? 256);
  setVal('dev-cache-ttl', settings.readonlyCacheTtlMs ?? 300000);
  setVal('dev-semantic-thresh', settings.semanticCacheThreshold ?? 0.9);
  const sysEl = document.getElementById('dev-system-override');
  if (sysEl) sysEl.value = settings.systemInstructionsOverride || '';
  setChk('dev-semantic-cache', settings.semanticCacheEnabled ?? true);
  setChk('dev-failure-guard', settings.failureLoopGuard ?? true);
  setChk('dev-strict-schema', settings.strictSchemaValidation ?? true);
  setChk('dev-require-prov', settings.requireFactProvenance ?? true);
  setChk('dev-vision-dedup', settings.visionDedupEnabled ?? true);

  setVal('dev-compute-backend', settings.computeBackend || 'auto');
  setVal('dev-kv-dtype', settings.kvCacheDtype || 'q8_0');
  setVal('dev-num-threads', settings.numThreads ?? 4);
  setVal('dev-context-tokens', settings.contextTokens ?? 4096);
  setVal('dev-batch-size', settings.batchSize ?? 128);
  setVal('dev-gpu-offload', settings.gpuOffloadPct ?? 50);
  setVal('dev-lookahead-k', settings.lookaheadHorizonK ?? 4);
  const ramDevEl = document.getElementById('dev-ram-budget');
  if (ramDevEl) ramDevEl.value = settings.ramBudgetMb ?? '';
  setVal('dev-default-max-tok', settings.defaultMaxTokens ?? 512);
  setVal('dev-rep-penalty', settings.defaultRepetitionPenalty ?? 1.1);
  setVal('dev-default-temp', settings.defaultTemp ?? 0.65);
  setVal('dev-default-topk', settings.defaultTopK ?? 40);
  setVal('dev-default-topp', settings.defaultTopP ?? 0.92);
  setChk('dev-speculative', settings.speculativeDecoding ?? false);
  setChk('dev-zero-skip', settings.zeroSkippingEnabled ?? true);

  setVal('dev-quant-policy', settings.defaultQuantPolicy || 'ternary-hybrid');
  setVal('dev-group-size', settings.defaultGroupSize ?? 128);
  setVal('dev-fm-slice-b', settings.fourthModeSliceB ?? 1.0);
  setVal('dev-fm-m', settings.fourthModeConcurrencyM ?? 4);
  setVal('dev-fm-trunk-b', settings.fourthModeCoreTrunkB ?? 0.5);
  setVal('dev-fm-quorum', settings.fourthModeQuorumMode || 'red_blue_verifier_judge');
  setVal('dev-fm-sweep', settings.fourthModeSweepPolicy || 'incremental_turns');
  setVal('set-model-size-b', settings.modelSizeBHint ?? 8);
  renderLiveConfigDiff();
}

function collectDevControlPlanePayload() {
  const ramDevRaw = document.getElementById('dev-ram-budget')?.value?.trim();
  const sysOverrideRaw = document.getElementById('dev-system-override')?.value?.trim();
  return {
    tokenBudget: numOr(document.getElementById('set-token-budget')?.value, 2048),
    airlockThreshold: numOr(document.getElementById('set-airlock-threshold')?.value, 250),
    topKTools: numOr(document.getElementById('set-topk-tools')?.value, 5),
    workingMemoryMaxWords: numOr(document.getElementById('dev-wm-words')?.value, 450),
    episodicRecallBudgetTokens: numOr(document.getElementById('dev-episodic-budget')?.value, 256),
    systemInstructionsOverride: sysOverrideRaw || null,
    readonlyCacheTtlMs: numOr(document.getElementById('dev-cache-ttl')?.value, 300000),
    semanticCacheThreshold: numOr(document.getElementById('dev-semantic-thresh')?.value, 0.9),
    semanticCacheEnabled: Boolean(document.getElementById('dev-semantic-cache')?.checked),
    failureLoopGuard: Boolean(document.getElementById('dev-failure-guard')?.checked),
    strictSchemaValidation: Boolean(document.getElementById('dev-strict-schema')?.checked),
    requireFactProvenance: Boolean(document.getElementById('dev-require-prov')?.checked),
    visionDedupEnabled: Boolean(document.getElementById('dev-vision-dedup')?.checked),
    computeBackend: document.getElementById('dev-compute-backend')?.value || 'auto',
    kvCacheDtype: document.getElementById('dev-kv-dtype')?.value || 'q8_0',
    numThreads: numOr(document.getElementById('dev-num-threads')?.value, 4),
    contextTokens: numOr(document.getElementById('dev-context-tokens')?.value, 4096),
    batchSize: numOr(document.getElementById('dev-batch-size')?.value, 128),
    gpuOffloadPct: numOr(document.getElementById('dev-gpu-offload')?.value, 50),
    lookaheadHorizonK: numOr(document.getElementById('dev-lookahead-k')?.value, 4),
    ramBudgetMb: ramDevRaw ? numOr(ramDevRaw, 2048) : undefined,
    defaultMaxTokens: numOr(document.getElementById('dev-default-max-tok')?.value, 512),
    defaultRepetitionPenalty: numOr(document.getElementById('dev-rep-penalty')?.value, 1.1),
    defaultTemp: numOr(document.getElementById('dev-default-temp')?.value, 0.65),
    defaultTopK: numOr(document.getElementById('dev-default-topk')?.value, 40),
    defaultTopP: numOr(document.getElementById('dev-default-topp')?.value, 0.92),
    speculativeDecoding: Boolean(document.getElementById('dev-speculative')?.checked),
    zeroSkippingEnabled: Boolean(document.getElementById('dev-zero-skip')?.checked),
    modelSizeBHint: numOr(document.getElementById('set-model-size-b')?.value, 8),
    defaultQuantPolicy: document.getElementById('dev-quant-policy')?.value || 'ternary-hybrid',
    defaultGroupSize: numOr(document.getElementById('dev-group-size')?.value, 128),
    fourthModeSliceB: numOr(document.getElementById('dev-fm-slice-b')?.value, 1.0),
    fourthModeConcurrencyM: numOr(document.getElementById('dev-fm-m')?.value, 4),
    fourthModeCoreTrunkB: numOr(document.getElementById('dev-fm-trunk-b')?.value, 0.5),
    fourthModeQuorumMode: document.getElementById('dev-fm-quorum')?.value || 'red_blue_verifier_judge',
    fourthModeSweepPolicy: document.getElementById('dev-fm-sweep')?.value || 'incremental_turns',
  };
}

function updateBackendSyncBadges(sync) {
  const pBadge = document.getElementById('dev-sync-proxy-badge');
  const rBadge = document.getElementById('dev-sync-runtime-badge');
  if (pBadge) {
    pBadge.textContent = sync?.proxySynced ? 'proxy: live synced' : 'proxy: saved locally';
    pBadge.className = sync?.proxySynced ? 'badge badge-emerald mono' : 'badge badge-cyan mono';
  }
  if (rBadge) {
    rBadge.textContent = sync?.runtimeSynced ? 'runtime: live synced' : 'runtime: saved locally';
    rBadge.className = sync?.runtimeSynced ? 'badge badge-emerald mono' : 'badge badge-violet mono';
  }
}

function renderLiveConfigDiff() {
  const tbody = document.getElementById('dev-config-diff-tbody');
  const summaryEl = document.getElementById('dev-config-diff-summary');
  if (!tbody || !state.settings) return;
  clearChildren(tbody);
  const s = state.settings;
  const lp = state.liveProxyConfig?.tuning || state.liveProxyConfig || null;
  const lr = state.liveRuntimeConfig?.runtime_config || state.liveRuntimeConfig || null;
  const baseline = state.lastRecommendedProfile || null;

  const rows = [
    ['token_budget', s.tokenBudget, lp?.token_budget ?? '--', baseline?.tokenBudget ?? 2048],
    ['airlock_threshold', s.airlockThreshold, lp?.airlock_threshold ?? '--', baseline?.airlockThreshold ?? 250],
    ['episodic_recall_budget_tokens', s.episodicRecallBudgetTokens ?? 256, lp?.episodic_recall_budget_tokens ?? '--', baseline?.episodicRecallBudgetTokens ?? 256],
    ['working_memory_max_words', s.workingMemoryMaxWords, lp?.working_memory_max_words ?? '--', baseline?.workingMemoryMaxWords ?? 450],
    ['semantic_cache_enabled', s.semanticCacheEnabled, lp?.semantic_cache_enabled ?? '--', baseline?.semanticCacheEnabled ?? true],
    ['failure_loop_guard', s.failureLoopGuard, lp?.failure_loop_guard ?? '--', true],
    ['active_mode', s.activeModelMode, lr?.active_mode ?? lp?.active_model_mode ?? '--', baseline?.modelMode ?? 'native_nexus'],
    ['compute_backend', s.computeBackend, lr?.compute_backend ?? '--', baseline?.computeBackend ?? 'auto'],
    ['kv_cache_dtype', s.kvCacheDtype, lr?.kv_cache_dtype ?? '--', baseline?.kvCacheDtype ?? 'q8_0'],
    ['threads', s.numThreads, lr?.threads ?? '--', baseline?.numThreads ?? 4],
    ['context_tokens', s.contextTokens, lr?.context_tokens ?? '--', baseline?.contextTokens ?? 4096],
    ['default_repetition_penalty', s.defaultRepetitionPenalty ?? 1.1, lr?.default_repetition_penalty ?? '--', 1.1],
    ['speculative_decoding', s.speculativeDecoding, lr?.speculative_decoding ?? '--', baseline?.speculativeDecoding ?? false],
  ];

  let customCount = 0;
  rows.forEach(([label, studioVal, liveVal, autoVal]) => {
    const isDiffFromAuto = String(studioVal) !== String(autoVal);
    const isOutOfSync = liveVal !== '--' && String(studioVal) !== String(liveVal);
    if (isDiffFromAuto) customCount += 1;
    const tr = document.createElement('tr');
    tr.appendChild(el('td', 'mono small', label));
    tr.appendChild(el('td', 'mono small', String(studioVal)));
    tr.appendChild(el('td', 'mono small', String(liveVal)));
    tr.appendChild(el('td', 'mono small muted', String(autoVal)));
    const stTd = document.createElement('td');
    const stText = isOutOfSync ? 'SYNC NEEDED' : isDiffFromAuto ? 'OVERRIDDEN' : 'MATCHES AUTO';
    const stCls = isOutOfSync ? 'badge badge-amber' : isDiffFromAuto ? 'badge badge-violet' : 'badge badge-emerald';
    stTd.appendChild(el('span', stCls, stText));
    tr.appendChild(stTd);
    tbody.appendChild(tr);
  });
  if (summaryEl) {
    summaryEl.textContent = `${customCount} custom override(s) vs baseline · Proxy=${lp ? 'LIVE' : 'offline'} · Runtime=${lr ? 'LIVE' : 'offline'}`;
  }
}

let autoConfigureSeq = 0;

async function applyAutoConfigureModeAndTier(mode, tier, opts = {}) {
  const targetMode = mode || state.activeModelMode || 'native_nexus';
  const targetTier = (tier && tier !== 'custom') ? tier : 'medium';
  const sizeB = numOr(opts.modelSizeB ?? document.getElementById('set-model-size-b')?.value, 8);
  const apply = opts.apply !== false;
  const mySeq = ++autoConfigureSeq;
  state.activeModelMode = targetMode;
  state.activeQualityTier = targetTier;
  syncUniversalAutoRunUI(targetMode, targetTier, state.lastRecommendedProfile);
  try {
    const resp = await fetch('/api/desktop/auto-configure', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        modelMode: targetMode,
        qualityTier: targetTier,
        modelSizeB: sizeB,
        apply,
      }),
    });
    const data = await resp.json();
    if (mySeq !== autoConfigureSeq) return;
    if (!resp.ok || !data.ok) {
      showToast(`Auto-configure error: ${data.error || resp.status}`, 'err');
      return;
    }
    state.hardware = data.hardware || state.hardware;
    state.lastRecommendedProfile = data.recommended || null;
    const ratBox = document.getElementById('auto-config-rationale');
    if (ratBox && data.recommended?.rationale) {
      ratBox.textContent = data.recommended.rationale.join('\n');
    }
    if (apply && data.settings) {
      populateSettingsForm(data.settings);
      const cTemp = document.getElementById('chat-temp');
      if (cTemp) cTemp.value = String(data.settings.defaultTemp ?? 0.65);
      const cMax = document.getElementById('chat-max-tokens');
      if (cMax) cMax.value = String(data.settings.defaultMaxTokens ?? 512);
      const cTopP = document.getElementById('chat-top-p');
      if (cTopP) cTopP.value = String(data.settings.defaultTopP ?? 0.92);
      const convPol = document.getElementById('conv-policy');
      if (convPol) convPol.value = data.settings.defaultQuantPolicy || 'ternary-hybrid';
      const convGrp = document.getElementById('conv-group-size');
      if (convGrp) convGrp.value = String(data.settings.defaultGroupSize ?? 128);
      const fmSlice = document.getElementById('fm-slice-b');
      if (fmSlice) fmSlice.value = String(data.settings.fourthModeSliceB ?? 1.0);
      const fmM = document.getElementById('fm-concurrency-m');
      if (fmM) fmM.value = String(data.settings.fourthModeConcurrencyM ?? 4);
      const fmCore = document.getElementById('fm-core-b');
      if (fmCore) fmCore.value = String(data.settings.fourthModeCoreTrunkB ?? 0.5);
      renderFourthModeTrunkGauge(
        Number(fmCore?.value) || 0.5,
        Number(fmSlice?.value) || 1.0,
        Number(fmM?.value) || 4,
        localSharedTrunkRamMb(Number(fmCore?.value) || 0.5, Number(fmSlice?.value) || 1.0, Number(fmM?.value) || 4)
      );
      updateBackendSyncBadges(data.sync);
      if (opts.showNotice !== false) {
        showToast(`Auto-configured ${MODE_DISPLAY_NAMES[targetMode] || targetMode} @ ${targetTier.toUpperCase()}`, 'ok');
      }
    } else {
      syncUniversalAutoRunUI(targetMode, targetTier, data.recommended);
      if (opts.showNotice !== false) {
        showToast(`Previewed ${MODE_DISPLAY_NAMES[targetMode] || targetMode} @ ${targetTier.toUpperCase()}`, 'ok');
      }
    }
  } catch (err) {
    showToast(`Auto-configure failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function applyLiveBackendConfig() {
  try {
    const payload = collectDevControlPlanePayload();
    const resp = await fetch('/api/desktop/backend-config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(`Live tuning rejected: ${data.error || resp.status}`, 'err');
      return;
    }
    populateSettingsForm(data.settings);
    updateBackendSyncBadges(data.sync);
    renderLiveConfigDiff();
    showToast('Applied developer backend/runtime/middleware dials live', 'ok');
  } catch (err) {
    showToast(`Live apply failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function resetLiveBackendConfig() {
  try {
    const resp = await fetch('/api/desktop/backend-config/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(`Reset failed: ${data.error || resp.status}`, 'err');
      return;
    }
    state.lastRecommendedProfile = null;
    populateSettingsForm(data.settings);
    updateBackendSyncBadges(data.sync);
    await pullLiveBackendConfig();
    showToast('Reset proxy, runtime, and Studio parameters to defaults', 'ok');
  } catch (err) {
    showToast(`Reset error: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function runDeviceTune(apply) {
  const modelSizeB = numOr(document.getElementById('tuner-model-b')?.value, 3);
  const targetTps = numOr(document.getElementById('tuner-target-tps')?.value, 12);
  const minContextTokens = numOr(document.getElementById('tuner-min-ctx')?.value, 4096);
  const preferredMode = document.getElementById('tuner-pref-mode')?.value || undefined;
  const rawCap = document.getElementById('tuner-ram-cap')?.value?.trim();
  const maxRamBudgetMb = rawCap ? numOr(rawCap, undefined) : undefined;
  const banner = document.getElementById('tuner-verdict-banner');
  const applyBtn = document.getElementById('btn-tuner-apply');
  const srcBadge = document.getElementById('tuner-source-badge');

  try {
    const resp = await fetch('/api/desktop/tune-for-device', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        modelSizeB,
        targetTps,
        minContextTokens,
        preferredMode,
        maxRamBudgetMb,
        apply: Boolean(apply),
      }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(`Tune failed: ${data.error || resp.status}`, 'err');
      return;
    }
    state.lastDeviceTunePlan = data.plan;
    const plan = data.plan;
    if (srcBadge) {
      srcBadge.textContent = data.source === 'nexus-runtime'
        ? 'Runtime Engine Roofline (Theoretical)'
        : 'Host Hardware Roofline (Theoretical)';
    }
    if (banner) {
      clearChildren(banner);
      banner.className = `tuner-verdict-banner ${plan.feasible ? 'verdict-ok' : 'verdict-fail'}`;
      const rawBottleneck = String((plan.bottlenecks && plan.bottlenecks[0]) || 'Requested target exceeds physical RAM / bandwidth.');
      const cleanBottleneck = rawBottleneck.replace(/^NOT_FEASIBLE_ON_THIS_PROFILE\s*[:—–-]\s*/i, '');
      const titleLine = plan.feasible && plan.recommended
        ? `FEASIBLE — Winning Candidate: ${MODE_DISPLAY_NAMES[plan.recommended.mode] || plan.recommended.mode} @ ${String(plan.recommended.tier).toUpperCase()} (Analytic Bound: ${plan.recommended.analytic_optimistic_tps_bound} tok/s vs target ${plan.target_tps} tok/s)`
        : `NOT_FEASIBLE_ON_THIS_PROFILE — ${cleanBottleneck}`;
      banner.appendChild(el('strong', '', titleLine));
      if (Array.isArray(plan.bottlenecks) && plan.bottlenecks.length > 1) {
        banner.appendChild(el('span', 'small', plan.bottlenecks.slice(1).join(' | ')));
      }
      banner.appendChild(el('span', 'small muted', plan.measurement_disclaimer || 'Analytic roofline estimate only (not measured tok/s).'));
    }
    if (applyBtn) {
      applyBtn.disabled = !plan.feasible;
    }

    renderDeviceTuneResults(plan);
    if (data.applied && data.settings) {
      populateSettingsForm(data.settings);
      updateBackendSyncBadges(data.sync);
      showToast(`Applied winning fit (${plan.recommended?.mode} @ ${plan.recommended?.tier})`, 'ok');
    }
  } catch (err) {
    showToast(`Device tune error: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

function renderDeviceTuneResults(plan) {
  const svgWrap = document.getElementById('tuner-svg-wrap');
  const tbody = document.getElementById('tuner-candidates-tbody');
  if (!plan) return;
  const cands = Array.isArray(plan.candidates) ? plan.candidates : [];

  if (svgWrap) {
    clearChildren(svgWrap);
    const top = cands.slice(0, 8);
    const w = 680;
    const h = top.length * 26 + 34;
    const maxTps = Math.max(plan.target_tps || 10, ...top.map((c) => c.analytic_optimistic_tps_bound || 0), 1);
    const svg = svgEl('svg', { viewBox: `0 0 ${w} ${h}`, width: '100%', height: String(h) });
    const barStartX = 210;
    const barMaxW = 350;
    const targetX = barStartX + Math.min(barMaxW, Math.round(((plan.target_tps || 10) / maxTps) * barMaxW));

    svg.appendChild(svgEl('text', { x: 4, y: 14, fill: 'var(--text-muted)', 'font-size': 11, 'font-family': 'monospace' }, `Analytic Optimistic tok/s Bound vs Target (${plan.target_tps} tok/s dashed)`));

    top.forEach((c, idx) => {
      const y = 24 + idx * 26;
      const bw = Math.max(3, Math.round(((c.analytic_optimistic_tps_bound || 0) / maxTps) * barMaxW));
      const fill = c.feasible ? 'var(--accent-emerald)' : c.fits_ram_budget ? 'var(--accent-amber)' : 'var(--accent-rose)';
      const lbl = `${c.mode} (${String(c.tier).toUpperCase()})`;
      svg.appendChild(svgEl('text', { x: 4, y: y + 13, fill: 'var(--chart-label)', 'font-size': 10.5, 'font-family': 'monospace' }, lbl));
      svg.appendChild(svgEl('rect', { x: barStartX, y: y + 2, width: barMaxW, height: 14, rx: 3, fill: 'var(--chart-track)' }));
      svg.appendChild(svgEl('rect', { x: barStartX, y: y + 2, width: bw, height: 14, rx: 3, fill }));
      svg.appendChild(svgEl('text', { x: barStartX + barMaxW + 8, y: y + 13, fill: 'var(--chart-value)', 'font-size': 10.5, 'font-family': 'monospace' }, `${c.analytic_optimistic_tps_bound} tok/s`));
    });
    svg.appendChild(svgEl('line', {
      x1: targetX,
      y1: 20,
      x2: targetX,
      y2: h - 4,
      stroke: '#fb7185',
      'stroke-width': 1.5,
      'stroke-dasharray': '4,3',
    }));
    svgWrap.appendChild(svg);
  }

  if (tbody) {
    clearChildren(tbody);
    cands.forEach((c) => {
      const tr = document.createElement('tr');
      if (c.feasible) tr.classList.add('matrix-row-active');
      tr.appendChild(el('td', 'mono small', MODE_DISPLAY_NAMES[c.mode] || c.mode));
      tr.appendChild(el('td', 'mono small', String(c.tier || '').toUpperCase()));
      const tdV = document.createElement('td');
      tdV.appendChild(el('span', c.feasible ? 'badge badge-emerald' : 'badge badge-rose', c.feasible ? 'FEASIBLE' : 'NO'));
      tr.appendChild(tdV);
      tr.appendChild(el('td', 'mono small', `${c.analytic_optimistic_tps_bound} tok/s (est.)`));
      tr.appendChild(el('td', 'mono small', `${c.estimated_peak_ram_mb} MiB / ${c.full_model_weight_mb} MiB`));
      tr.appendChild(el('td', 'mono small', c.limiting_factor));
      tr.appendChild(el('td', 'small muted', (c.bottlenecks && c.bottlenecks.length > 0) ? c.bottlenecks.join(' · ') : 'Fits RAM & roofline'));
      tbody.appendChild(tr);
    });
  }
}

function renderContextScalingSvg() {
  const wrap = document.getElementById('context-scaling-svg-wrap');
  if (!wrap) return;
  clearChildren(wrap);
  const modelB = Math.max(1, numOr(document.getElementById('ctx-scale-model-b')?.value, 8));
  const seqs = [2048, 8192, 16384, 32768, 65536, 131072];
  const labels = ['2K', '8K', '16K', '32K', '64K', '128K'];

  const baseTernaryMb = Math.round(modelB * 220);
  const tfValues = seqs.map((ctx) => Math.round(baseTernaryMb + (ctx * 0.055 * (modelB / 8 + 0.5))));
  const mambaValues = seqs.map(() => Math.round(baseTernaryMb + 96));
  const fourthModeValues = seqs.map((ctx) => Math.round(734 + Math.min(ctx, 32768) * 0.008));

  const maxY = Math.max(...tfValues, ...mambaValues, ...fourthModeValues, 1024);
  const w = 680;
  const h = 190;
  const padL = 58;
  const padR = 24;
  const padT = 28;
  const padB = 34;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const svg = svgEl('svg', { viewBox: `0 0 ${w} ${h}`, width: '100%', height: String(h) });

  // Legend
  svg.appendChild(svgEl('rect', { x: padL, y: 8, width: 10, height: 10, rx: 2, fill: '#fb7185' }));
  svg.appendChild(svgEl('text', { x: padL + 14, y: 17, fill: 'var(--chart-label)', 'font-size': 10.5, 'font-family': 'monospace' }, `Mode 1/2 Transformer O(N) (${modelB}B)`));
  svg.appendChild(svgEl('rect', { x: padL + 225, y: 8, width: 10, height: 10, rx: 2, fill: '#34d399' }));
  svg.appendChild(svgEl('text', { x: padL + 239, y: 17, fill: 'var(--chart-label)', 'font-size': 10.5, 'font-family': 'monospace' }, 'Mode 3 Mamba O(1) SSM'));
  svg.appendChild(svgEl('rect', { x: padL + 410, y: 8, width: 10, height: 10, rx: 2, fill: '#38bdf8' }));
  svg.appendChild(svgEl('text', { x: padL + 424, y: 17, fill: 'var(--chart-label)', 'font-size': 10.5, 'font-family': 'monospace' }, 'Mode 4 Fourth Mode M×#B Active'));

  [0, 0.5, 1].forEach((frac) => {
    const gy = padT + Math.round((1 - frac) * plotH);
    const valMb = Math.round(frac * maxY);
    svg.appendChild(svgEl('line', { x1: padL, y1: gy, x2: w - padR, y2: gy, stroke: 'var(--border)', 'stroke-dasharray': '3,3' }));
    svg.appendChild(svgEl('text', { x: 4, y: gy + 4, fill: 'var(--text-muted)', 'font-size': 10, 'font-family': 'monospace' }, `${valMb}M`));
  });

  const makePoints = (arr) =>
    arr.map((val, idx) => {
      const px = padL + Math.round((idx / (arr.length - 1)) * plotW);
      const py = padT + Math.round((1 - val / maxY) * plotH);
      return `${px},${py}`;
    }).join(' ');

  [
    { vals: tfValues, color: '#fb7185' },
    { vals: mambaValues, color: '#34d399' },
    { vals: fourthModeValues, color: '#38bdf8' },
  ].forEach((series) => {
    svg.appendChild(svgEl('polyline', {
      fill: 'none',
      stroke: series.color,
      'stroke-width': 2.5,
      points: makePoints(series.vals),
    }));
    series.vals.forEach((val, idx) => {
      const cx = padL + Math.round((idx / (series.vals.length - 1)) * plotW);
      const cy = padT + Math.round((1 - val / maxY) * plotH);
      svg.appendChild(svgEl('circle', { cx, cy, r: 3.2, fill: series.color }));
    });
  });

  labels.forEach((lbl, idx) => {
    const lx = padL + Math.round((idx / (labels.length - 1)) * plotW);
    svg.appendChild(svgEl('text', { x: lx - 10, y: h - 8, fill: 'var(--text-muted)', 'font-size': 10.5, 'font-family': 'monospace' }, lbl));
  });

  wrap.appendChild(svg);
}

async function pullLiveBackendConfig() {
  try {
    const resp = await fetch('/api/desktop/backend-config');
    if (!resp.ok) return;
    const data = await resp.json();
    state.liveProxyConfig = data.live?.proxyConfig || null;
    state.liveRuntimeConfig = data.live?.runtimeConfig || null;
    if (data.hardware) state.hardware = data.hardware;
    if (data.settings) populateSettingsForm(data.settings);
    updateBackendSyncBadges({
      proxySynced: Boolean(data.live?.proxyOnline),
      runtimeSynced: Boolean(data.live?.runtimeOnline),
    });
    const ratBox = document.getElementById('auto-config-rationale');
    if (ratBox && Array.isArray(data.matrix)) {
      const match = data.matrix.find(
        (m) => m.modelMode === (data.settings?.activeModelMode || 'native_nexus') &&
               m.qualityTier === (data.settings?.activeQualityTier || 'medium')
      );
      if (match?.rationale) {
        ratBox.textContent = match.rationale.join('\n');
      }
    }
    renderLiveConfigDiff();
    showToast('Pulled unified backend & hardware control plane state', 'ok');
  } catch {
    // Non-fatal
  }
}

function populateSettingsForm(settings, settingsFile) {
  if (!settings) return;
  state.settings = settings;
  if (settingsFile) {
    document.getElementById('settings-file-path').textContent = settingsFile;
  }
  document.getElementById('set-proxy-url').value = settings.proxyUrl || 'http://127.0.0.1:11435';
  document.getElementById('set-runtime-url').value = settings.runtimeUrl || 'http://127.0.0.1:11436';
  document.getElementById('set-ollama-url').value = settings.ollamaUrl || 'http://127.0.0.1:11434';
  document.getElementById('set-models-dir').value = settings.modelsDir || './models';
  document.getElementById('set-db-path').value = settings.dbPath || './nexus_state.db';
  document.getElementById('set-ram-budget').value = settings.ramBudgetMb ?? '';
  document.getElementById('set-token-budget').value = String(settings.tokenBudget ?? 2048);
  document.getElementById('set-airlock-threshold').value = String(settings.airlockThreshold ?? 250);
  document.getElementById('set-topk-tools').value = String(settings.topKTools ?? 5);
  const fsRootEl = document.getElementById('set-fs-root');
  if (fsRootEl) fsRootEl.value = settings.fsRoot || '';
  document.getElementById('set-mock-ollama').checked = Boolean(settings.mockOllama);
  const mockToolsEl = document.getElementById('set-mock-tools');
  if (mockToolsEl) mockToolsEl.checked = Boolean(settings.mockTools);
  const writeToolsEl = document.getElementById('set-allow-write-tools');
  if (writeToolsEl) writeToolsEl.checked = Boolean(settings.allowWriteTools);
  document.getElementById('settings-theme').value = settings.theme || 'dark';
  document.getElementById('settings-compact-mode').checked = Boolean(settings.compactMode);
  document.getElementById('settings-active-preset-badge').textContent = settings.activePreset || 'custom';
  if (Number.isFinite(settings.telemetryPollMs)) {
    setHealthPollInterval(settings.telemetryPollMs);
  }
  populateDevControlPlane(settings);
  syncUniversalAutoRunUI(settings.activeModelMode || 'native_nexus', settings.activeQualityTier || 'medium', state.lastRecommendedProfile);
  syncSidebarPortLabels(settings);
  applyStudioThemeAndDensity(settings.theme, settings.compactMode, settings.accentColor, settings.uiScale);
  const modeSel = document.getElementById('settings-ui-mode');
  const nextUiMode = settings.uiMode === 'advanced' ? 'advanced' : 'simple';
  if (modeSel) modeSel.value = nextUiMode;
  if (!state.uiModeManualLock) {
    if (settings.layoutConfig && typeof settings.layoutConfig === 'object') {
      state.layoutConfigs = { ...state.layoutConfigs, ...settings.layoutConfig };
    }
    setUiDisplayMode(nextUiMode, false);
  }
}

async function loadSettingsPanel() {
  try {
    const resp = await fetch('/api/desktop/settings');
    if (!resp.ok) return;
    const data = await resp.json();
    populateSettingsForm(data.settings, data.settingsFile);
    void pullLiveBackendConfig();
  } catch {
    // Ignore transient failure during startup
  }
}

function numOr(raw, fallback) {
  if (raw === '' || raw === null || raw === undefined) return fallback;
  const n = Number(raw);
  return Number.isFinite(n) ? n : fallback;
}

async function saveSettingsForm(event, extraOverrides = {}) {
  if (event) event.preventDefault();
  const ramRaw = document.getElementById('set-ram-budget').value.trim();
  const currentPreset =
    extraOverrides.activePreset ??
    (document.getElementById('settings-active-preset-badge')?.textContent || 'custom');
  const fsRootVal = (document.getElementById('set-fs-root')?.value || '').trim();
  const payload = {
    ...collectDevControlPlanePayload(),
    proxyUrl: document.getElementById('set-proxy-url').value.trim(),
    runtimeUrl: document.getElementById('set-runtime-url').value.trim(),
    ollamaUrl: document.getElementById('set-ollama-url').value.trim(),
    modelsDir: document.getElementById('set-models-dir').value.trim(),
    dbPath: document.getElementById('set-db-path').value.trim(),
    ramBudgetMb: ramRaw ? Number(ramRaw) : null,
    tokenBudget: numOr(document.getElementById('set-token-budget').value, 2048),
    airlockThreshold: numOr(document.getElementById('set-airlock-threshold').value, 250),
    topKTools: numOr(document.getElementById('set-topk-tools').value, 5),
    fsRoot: fsRootVal || null,
    mockOllama: document.getElementById('set-mock-ollama').checked,
    mockTools: document.getElementById('set-mock-tools')?.checked ?? false,
    allowWriteTools: document.getElementById('set-allow-write-tools')?.checked ?? false,
    telemetryPollMs: numOr(document.getElementById('settings-poll-interval')?.value, 15000),
    theme: document.getElementById('settings-theme').value,
    accentColor: document.getElementById('settings-accent')?.value || state.settings?.accentColor || 'cyan',
    uiScale: numOr(document.getElementById('settings-ui-scale')?.value, 100),
    compactMode: document.getElementById('settings-compact-mode').checked,
    uiMode: document.getElementById('settings-ui-mode')?.value || state.uiMode || 'simple',
    layoutConfig: state.layoutConfigs,
    activePreset: currentPreset,
    ...extraOverrides,
  };

  try {
    const resp = await fetch('/api/desktop/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(`Settings rejected: ${data.error || resp.status}`, 'err');
      return;
    }
    populateSettingsForm(data.settings, data.settingsFile);
    updateBackendSyncBadges(data.sync);
    showToast('Loopback settings & developer dials saved cleanly', 'ok');
    void refreshHealth();
    void refreshModels();
    void refreshManagedServices();
    if (state.selectedApiId) {
      const ep = getSelectedApiEndpoint();
      if (ep) selectApiEndpoint(ep);
    }
  } catch (err) {
    showToast(`Failed to save settings: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function resetSettingsForm() {
  try {
    const resp = await fetch('/api/desktop/settings/reset', { method: 'POST' });
    const data = await resp.json();
    if (resp.ok && data.ok) {
      populateSettingsForm(data.settings, data.settingsFile);
      showToast('Settings reset to safe loopback defaults', 'ok');
      void refreshHealth();
      void refreshManagedServices();
    }
  } catch (err) {
    showToast(`Reset failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

function applyHardwarePreset(presetName) {
  if (presetName === 'fast-8gb') {
    document.getElementById('set-ram-budget').value = '4096';
    document.getElementById('set-token-budget').value = '1024';
    document.getElementById('set-airlock-threshold').value = '200';
    document.getElementById('preflight-model-b').value = '7';
    document.getElementById('preflight-slice-b').value = '0.5';
    document.getElementById('preflight-m').value = '2';
  } else if (presetName === 'workstation-32gb') {
    document.getElementById('set-ram-budget').value = '16384';
    document.getElementById('set-token-budget').value = '2048';
    document.getElementById('set-airlock-threshold').value = '250';
    document.getElementById('preflight-model-b').value = '70';
    document.getElementById('preflight-slice-b').value = '1.0';
    document.getElementById('preflight-m').value = '4';
  } else if (presetName === 'swarm-coordinator') {
    document.getElementById('set-ram-budget').value = '';
    document.getElementById('set-token-budget').value = '4096';
    document.getElementById('set-airlock-threshold').value = '250';
    document.getElementById('preflight-model-b').value = '5000';
    document.getElementById('preflight-slice-b').value = '1.0';
    document.getElementById('preflight-m').value = '4';
  }
  computeHardwarePreflight();
  void saveSettingsForm(null, { activePreset: presetName });
}

function computeHardwarePreflight() {
  const outEl = document.getElementById('preflight-result');
  const badgeEl = document.getElementById('preflight-host-ram-badge');
  if (!outEl || !badgeEl) return;

  const modelB = Math.max(0.1, numOr(document.getElementById('preflight-model-b')?.value, 600));
  const sliceB = Math.max(0.05, numOr(document.getElementById('preflight-slice-b')?.value, 1.0));
  const m = Math.max(1, Math.floor(numOr(document.getElementById('preflight-m')?.value, 4)));
  const coreB = Math.min(0.5, sliceB * 0.5);
  const deltaB = Math.max(sliceB - coreB, 0.025);
  const bytesPerB = (2.25 / 8) * 1e9;
  // Shared-Trunk model loads coreB once and M non-core delta slices concurrently.
  const activeMb = Number(
    ((coreB * bytesPerB + m * deltaB * bytesPerB) / (1024 * 1024) + m * 16.0).toFixed(1)
  );
  const totalSlices = Math.ceil(modelB / sliceB);

  const freeMb = state.hardware ? Math.round(state.hardware.freeMemoryBytes / (1024 * 1024)) : null;
  const totalGb = state.hardware?.totalMemoryGb ?? null;
  if (totalGb !== null) {
    badgeEl.textContent = `${totalGb} GiB host · ${freeMb} MiB free`;
  }

  outEl.classList.remove('fit-ok', 'fit-warn');
  if (freeMb === null) {
    outEl.textContent = `Plan ${m} × ${sliceB}B on ${modelB}B (${totalSlices} slices): requires ~${activeMb} MiB active RAM.`;
    return;
  }
  const fits = activeMb <= freeMb * 0.85;
  outEl.classList.add(fits ? 'fit-ok' : 'fit-warn');
  outEl.textContent = fits
    ? `PASS: ${m} × ${sliceB}B slices from ${modelB}B (${totalSlices} total slices) need ~${activeMb} MiB active RAM — fits safely inside ${freeMb} MiB free host RAM.`
    : `TIGHT MEMORY: ${activeMb} MiB active RAM approaches ${freeMb} MiB free host RAM. Lower Slice #B or Concurrency M to stay comfortably below 85% headroom.`;
}

function renderManagedServiceState(shortName, status) {
  const badge = document.getElementById(`sup-status-${shortName}`);
  const logBox = document.getElementById(`sup-logs-${shortName}`);
  if (!badge || !logBox || !status) return;
  if (!status.binaryFound) {
    badge.textContent = status.externalOnline ? 'external (online)' : 'binary missing';
    badge.className = status.externalOnline ? 'badge badge-emerald mono' : 'badge badge-amber mono';
  } else if (status.running && status.restartRequired) {
    badge.textContent = `running (pid ${status.pid ?? '?'} · restart required)`;
    badge.className = 'badge badge-amber mono';
  } else if (status.running) {
    badge.textContent = `running (pid ${status.pid ?? '?'})`;
    badge.className = 'badge badge-emerald mono';
  } else if (status.externalOnline) {
    badge.textContent = 'external (online)';
    badge.className = 'badge badge-emerald mono';
  } else if (status.managed) {
    badge.textContent = `stopped (exit ${status.exitCode ?? 0})`;
    badge.className = 'badge badge-cyan mono';
  } else {
    badge.textContent = 'ready (not started)';
    badge.className = 'badge badge-cyan mono';
  }
  const filterText = (document.getElementById('sup-log-filter')?.value || '').trim().toLowerCase();
  const rawLogs = Array.isArray(status.logs) ? status.logs : [];
  const filteredLogs = filterText
    ? rawLogs.filter((line) => String(line).toLowerCase().includes(filterText))
    : rawLogs;
  const lines = filteredLogs.length > 0
    ? filteredLogs.join('\n')
    : filterText && rawLogs.length > 0
      ? `No log lines match '${filterText}' (${rawLogs.length} buffered lines hidden).`
      : status.externalOnline
        ? `Detected externally running ${status.service} process on loopback port.`
        : status.lastError || `Binary path: ${status.binaryPath || 'not compiled yet'}`;
  logBox.textContent = lines;
}

async function refreshManagedServices() {
  try {
    const resp = await fetch('/api/desktop/services');
    if (!resp.ok) return;
    const data = await resp.json();
    state.managedServices = data.services || null;
    renderManagedServiceState('proxy', data.services?.['nexus-proxy']);
    renderManagedServiceState('runtime', data.services?.['nexus-runtime']);
  } catch {
    // Ignore transient error
  }
}

async function clearManagedServiceLogs(service) {
  try {
    const resp = await fetch('/api/desktop/services/logs/clear', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(`Clear logs failed: ${data.error || resp.status}`, 'err');
      return;
    }
    state.managedServices = data.services || null;
    renderManagedServiceState('proxy', data.services?.['nexus-proxy']);
    renderManagedServiceState('runtime', data.services?.['nexus-runtime']);
    showToast(`Cleared logs for ${service}`, 'ok');
  } catch (err) {
    showToast(`Clear logs failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function controlManagedService(service, action) {
  const mockOllama = document.getElementById('set-mock-ollama')?.checked ?? false;
  try {
    const resp = await fetch('/api/desktop/services/control', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service, action, mockOllama }),
    });
    const data = await resp.json();
    state.managedServices = data.services || null;
    renderManagedServiceState('proxy', data.services?.['nexus-proxy']);
    renderManagedServiceState('runtime', data.services?.['nexus-runtime']);
    if (!resp.ok || !data.ok) {
      showToast(`${service} ${action}: ${data.error || resp.status}`, 'err');
    } else {
      showToast(`${service} ${action} succeeded`, 'ok');
    }
    void refreshHealth();
    void refreshMcpState();
  } catch (err) {
    showToast(`${service} ${action} failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

function renderSqliteStorageSvg(data) {
  const wrap = document.getElementById('sqlite-storage-svg-wrap');
  if (!wrap) return;
  clearChildren(wrap);
  const sum = data?.summary;
  if (!sum) {
    wrap.appendChild(el('span', 'muted small mono', 'Start nexus-proxy (:11435) to chart SQLite tables & WAL pages.'));
    return;
  }
  const rows = [
    { label: 'Artifacts', value: Number(sum.artifacts ?? 0), color: '#a78bfa' },
    { label: 'Episodic Mem', value: Number(sum.episodic_memories ?? 0), color: '#34d399' },
    { label: 'Task Nodes', value: Number(sum.task_nodes ?? 0), color: '#38bdf8' },
    { label: 'ToolCards', value: Number(sum.tool_cards ?? 0), color: '#fbbf24' },
  ];
  const maxVal = Math.max(1, ...rows.map((r) => r.value));
  const svg = svgEl('svg', { viewBox: '0 0 420 96', width: '100%', height: '96' });
  rows.forEach((r, idx) => {
    const y = 8 + idx * 22;
    const barW = Math.max(4, Math.round((r.value / maxVal) * 230));
    svg.appendChild(svgEl('text', { x: 2, y: y + 12, fill: 'var(--chart-label)', 'font-size': 11, 'font-family': 'monospace' }, r.label));
    svg.appendChild(svgEl('rect', { x: 112, y: y + 2, width: 230, height: 12, rx: 3, fill: 'var(--chart-track)' }));
    svg.appendChild(svgEl('rect', { x: 112, y: y + 2, width: barW, height: 12, rx: 3, fill: r.color }));
    svg.appendChild(svgEl('text', { x: 414, y: y + 12, fill: 'var(--chart-value)', 'font-size': 11, 'font-family': 'monospace', 'text-anchor': 'end' }, String(r.value)));
  });
  wrap.appendChild(svg);
}

async function refreshStorageStateDetails() {
  const out = document.getElementById('settings-state-details-out');
  if (!out) return;
  try {
    const resp = await fetch('/api/proxy/nexus/state/details');
    if (!resp.ok) {
      out.textContent = `Proxy offline or returned HTTP ${resp.status}. Start nexus-proxy (:11435) to inspect SQLite stats.`;
      renderSqliteStorageSvg(null);
      return;
    }
    const data = await resp.json();
    renderSqliteStorageSvg(data);
    out.textContent = JSON.stringify(data, null, 2);
  } catch {
    renderSqliteStorageSvg(null);
    out.textContent = 'Connect nexus-proxy (:11435) to inspect SQLite WAL journal, pages, and Airlock artifacts.';
  }
}

async function pruneExpiredStorage() {
  const out = document.getElementById('settings-state-details-out');
  try {
    const resp = await fetch('/api/proxy/nexus/state/prune', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showToast(`Prune failed: ${data.error || resp.status}`, 'err');
      return;
    }
    renderSqliteStorageSvg(data);
    if (out) {
      out.textContent = JSON.stringify(data, null, 2);
    }
    showToast(`Pruned ${data.pruned_artifacts ?? 0} expired Airlock artifact(s) & checkpointed WAL`, 'ok');
    await refreshMcpState();
  } catch (err) {
    showToast(`Prune error: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function captureDiagnosticsSnapshot(download = false) {
  const out = document.getElementById('settings-diag-preview');
  try {
    const resp = await fetch('/api/desktop/diagnostics');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    state.lastDiagnostics = data;
    if (out) {
      out.textContent = JSON.stringify(data, null, 2);
    }
    if (download) {
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nexus-diagnostics-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('Exported secret-scrubbed diagnostics JSON', 'ok');
    } else {
      showToast('Captured scrubbed diagnostic bundle', 'ok');
    }
  } catch (err) {
    if (out) {
      out.textContent = `Diagnostics capture failed: ${err instanceof Error ? err.message : String(err)}`;
    }
    showToast('Diagnostics capture failed', 'err');
  }
}

function setHealthPollInterval(intervalMs) {
  const safeMs = Number.isFinite(intervalMs) && intervalMs >= 0 ? intervalMs : 15000;
  state.healthPollIntervalMs = safeMs;
  if (state.healthPollTimer !== null) {
    clearInterval(state.healthPollTimer);
    state.healthPollTimer = null;
  }
  const selectEl = document.getElementById('settings-poll-interval');
  if (selectEl) {
    selectEl.value = String(safeMs);
  }
  try {
    localStorage.setItem('nexus-studio-poll-ms', String(safeMs));
  } catch {
    // Ignore storage restriction
  }
  if (safeMs > 0) {
    state.healthPollTimer = setInterval(() => {
      if (document.visibilityState === 'hidden') return;
      void refreshHealth();
      void refreshManagedServices();
    }, safeMs);
  }
}

function getCommandPaletteEntries() {
  return [
    { id: 'tab-chat', label: 'Go to 01 Chat Studio', kbd: 'Tab 1', run: () => activateStudioTab('chat') },
    { id: 'tab-models', label: 'Go to 02 Unified Models & Converter', kbd: 'Tab 2', run: () => activateStudioTab('models') },
    { id: 'tab-mcp', label: 'Go to 03 MCP Toolkit & State', kbd: 'Tab 3', run: () => activateStudioTab('mcp') },
    { id: 'tab-bench', label: 'Go to 04 Hardware & Benchmarks', kbd: 'Tab 4', run: () => activateStudioTab('benchmarks') },
    { id: 'tab-fourth', label: 'Go to 05 Sliced Execution & P2P Swarm', kbd: 'Tab 5', run: () => activateStudioTab('fourth-mode') },
    { id: 'tab-wiki', label: 'Go to 06 Wiki & Tutorials', kbd: 'Tab 6', run: () => activateStudioTab('wiki') },
    { id: 'tab-api', label: 'Go to 07 Developer API Docs', kbd: 'Tab 7', run: () => activateStudioTab('api-docs') },
    { id: 'tab-settings', label: 'Go to 08 Settings & Control', kbd: 'Tab 8', run: () => activateStudioTab('settings') },
    { id: 'auto-low', label: 'Auto-Configure Current Mode: Low (Minimal RAM)', kbd: 'Low', run: () => void applyAutoConfigureModeAndTier(state.activeModelMode, 'low', { apply: true }) },
    { id: 'auto-med', label: 'Auto-Configure Current Mode: Medium (Balanced)', kbd: 'Med', run: () => void applyAutoConfigureModeAndTier(state.activeModelMode, 'medium', { apply: true }) },
    { id: 'auto-high', label: 'Auto-Configure Current Mode: High (Performance)', kbd: 'High', run: () => void applyAutoConfigureModeAndTier(state.activeModelMode, 'high', { apply: true }) },
    { id: 'auto-ultra', label: 'Auto-Configure Current Mode: Ultra (Max Fidelity)', kbd: 'Ultra', run: () => void applyAutoConfigureModeAndTier(state.activeModelMode, 'ultra', { apply: true }) },
    { id: 'act-xray', label: 'Toggle Context Packer X-Ray Drawer', kbd: 'X-Ray', run: () => { activateStudioTab('chat'); void toggleChatXray(); } },
    { id: 'act-refresh', label: 'Refresh Health, Models & Daemons', kbd: 'Sync', run: () => { void refreshHealth(); void refreshModels(); void refreshManagedServices(); showToast('Refreshed local services', 'ok'); } },
    { id: 'act-prune', label: 'Prune Expired Airlock Artifacts & Checkpoint WAL', kbd: 'SQLite', run: () => { activateStudioTab('settings'); void pruneExpiredStorage(); } },
    { id: 'act-diag', label: 'Export Secret-Scrubbed Diagnostics JSON', kbd: 'Export', run: () => void captureDiagnosticsSnapshot(true) },
    { id: 'act-preset-5t', label: 'Load 600B → 5.00T Growth Preset', kbd: '5.00T', run: () => { activateStudioTab('fourth-mode'); applyFourthModePreset('preset-grow-5t'); } },
    { id: 'act-theme-midnight', label: 'Switch Studio Theme: Midnight Slate', kbd: 'Theme', run: () => { applyStudioThemeAndDensity('midnight', state.settings?.compactMode); void saveSettingsForm(null, { theme: 'midnight' }); } },
    { id: 'act-theme-emerald', label: 'Switch Studio Theme: Emerald Matrix', kbd: 'Theme', run: () => { applyStudioThemeAndDensity('emerald', state.settings?.compactMode); void saveSettingsForm(null, { theme: 'emerald' }); } },
    { id: 'act-theme-nord', label: 'Switch Studio Theme: Nord Arctic', kbd: 'Theme', run: () => { applyStudioThemeAndDensity('nord', state.settings?.compactMode); void saveSettingsForm(null, { theme: 'nord' }); } },
    { id: 'act-theme-light', label: 'Switch Studio Theme: Daylight Light', kbd: 'Theme', run: () => { applyStudioThemeAndDensity('light', state.settings?.compactMode); void saveSettingsForm(null, { theme: 'light' }); } },
    { id: 'act-theme-dark', label: 'Switch Studio Theme: Nexus Dark', kbd: 'Theme', run: () => { applyStudioThemeAndDensity('dark', state.settings?.compactMode); void saveSettingsForm(null, { theme: 'dark' }); } },
    { id: 'ui-mode-simple', label: 'Display Mode: Switch to Simple (Consumer)', kbd: 'Mode', run: () => setUiDisplayMode('simple', true) },
    { id: 'ui-mode-advanced', label: 'Display Mode: Switch to Advanced (Developer)', kbd: 'Mode', run: () => setUiDisplayMode('advanced', true) },
    { id: 'layout-customize', label: 'Workspace Layout: Toggle Drag & Drop Customizer', kbd: 'Layout', run: () => toggleLayoutEditMode() },
    { id: 'layout-reset', label: 'Workspace Layout: Reset Custom Layout to Default', kbd: 'Reset', run: () => resetStudioLayoutForActiveMode() },
  ];
}

function renderCommandPaletteList() {
  const input = document.getElementById('cmdk-input');
  const listEl = document.getElementById('cmdk-list');
  if (!input || !listEl) return;
  const q = input.value.trim().toLowerCase();
  const entries = getCommandPaletteEntries().filter((item) => !q || item.label.toLowerCase().includes(q) || item.kbd.toLowerCase().includes(q));
  clearChildren(listEl);
  if (entries.length === 0) {
    listEl.appendChild(el('div', 'muted small', 'No matching commands.'));
    return;
  }
  state.cmdkIndex = Math.max(0, Math.min(state.cmdkIndex, entries.length - 1));
  entries.forEach((entry, idx) => {
    const btn = el('button', `cmdk-item${idx === state.cmdkIndex ? ' active' : ''}`);
    btn.type = 'button';
    btn.appendChild(el('span', '', entry.label));
    btn.appendChild(el('span', 'kbd-pill', entry.kbd));
    btn.addEventListener('click', () => {
      closeCommandPalette();
      entry.run();
    });
    listEl.appendChild(btn);
  });
}

function openCommandPalette() {
  const overlay = document.getElementById('cmdk-overlay');
  const input = document.getElementById('cmdk-input');
  if (!overlay || !input) return;
  state.lastFocusedBeforeCmdk = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  state.cmdkOpen = true;
  state.cmdkIndex = 0;
  overlay.classList.remove('hidden');
  input.value = '';
  renderCommandPaletteList();
  input.focus();
}

function closeCommandPalette() {
  const overlay = document.getElementById('cmdk-overlay');
  if (!overlay) return;
  state.cmdkOpen = false;
  overlay.classList.add('hidden');
  if (state.lastFocusedBeforeCmdk && typeof state.lastFocusedBeforeCmdk.focus === 'function') {
    state.lastFocusedBeforeCmdk.focus();
  }
  state.lastFocusedBeforeCmdk = null;
}

function initDayOneControls() {
  document.getElementById('btn-dismiss-onboarding')?.addEventListener('click', () => {
    document.getElementById('onboarding-banner')?.classList.add('hidden');
  });
  document.getElementById('btn-onb-open-settings')?.addEventListener('click', () => {
    activateStudioTab('settings');
  });

  document.getElementById('btn-chat-xray')?.addEventListener('click', () => void toggleChatXray());
  document.getElementById('btn-refresh-xray')?.addEventListener('click', () => void refreshChatXrayPreview());

  // Sidebar Quick Theme & Accent Pickers
  document.getElementById('sidebar-theme-select')?.addEventListener('change', (e) => {
    const nextTheme = e.target.value;
    applyStudioThemeAndDensity(nextTheme, document.getElementById('settings-compact-mode')?.checked);
    void saveSettingsForm(null, { theme: nextTheme });
  });
  for (const btn of document.querySelectorAll('[data-accent-pick]')) {
    btn.addEventListener('click', () => {
      const nextAccent = btn.dataset.accentPick;
      applyStudioThemeAndDensity(
        document.getElementById('settings-theme')?.value || 'dark',
        document.getElementById('settings-compact-mode')?.checked,
        nextAccent
      );
      void saveSettingsForm(null, { accentColor: nextAccent });
    });
  }

  // Universal 4-Mode x Low/Medium/High/Ultra Auto-Run Controls
  for (const modeBtn of document.querySelectorAll('[data-auto-mode]')) {
    modeBtn.addEventListener('click', () => {
      const nextMode = modeBtn.dataset.autoMode;
      const tier = state.activeQualityTier && state.activeQualityTier !== 'custom' ? state.activeQualityTier : 'medium';
      void applyAutoConfigureModeAndTier(nextMode, tier, { apply: true });
    });
  }
  for (const tierBtn of document.querySelectorAll('[data-auto-tier]')) {
    tierBtn.addEventListener('click', () => {
      const nextTier = tierBtn.dataset.autoTier;
      void applyAutoConfigureModeAndTier(state.activeModelMode, nextTier, { apply: true });
    });
  }
  document.getElementById('btn-chat-auto-apply')?.addEventListener('click', () => {
    const tier = state.activeQualityTier && state.activeQualityTier !== 'custom' ? state.activeQualityTier : 'medium';
    void applyAutoConfigureModeAndTier(state.activeModelMode, tier, { apply: true });
  });
  document.getElementById('btn-chat-open-dev-dials')?.addEventListener('click', () => {
    activateStudioTab('settings');
    document.getElementById('dev-control-plane-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  document.getElementById('btn-conv-apply-hw-defaults')?.addEventListener('click', () => {
    const tier = state.activeQualityTier && state.activeQualityTier !== 'custom' ? state.activeQualityTier : 'medium';
    void applyAutoConfigureModeAndTier(state.activeModelMode, tier, { apply: true });
  });
  document.getElementById('btn-hw-matrix-recalc')?.addEventListener('click', () => {
    if (state.hardware) {
      renderHardwareAutoMatrix(state.hardware, numOr(document.getElementById('hw-matrix-model-b')?.value, 8));
      showToast('Recalculated 4×4 mode matrix for target model size', 'ok');
    }
  });
  document.getElementById('hw-matrix-model-b')?.addEventListener('input', () => {
    if (state.hardware) {
      renderHardwareAutoMatrix(state.hardware, numOr(document.getElementById('hw-matrix-model-b')?.value, 8));
    }
  });
  document.getElementById('btn-set-auto-apply')?.addEventListener('click', () => {
    const tier = state.activeQualityTier && state.activeQualityTier !== 'custom' ? state.activeQualityTier : 'medium';
    void applyAutoConfigureModeAndTier(state.activeModelMode, tier, { apply: true });
  });
  document.getElementById('btn-set-auto-preview')?.addEventListener('click', () => {
    const tier = state.activeQualityTier && state.activeQualityTier !== 'custom' ? state.activeQualityTier : 'medium';
    void applyAutoConfigureModeAndTier(state.activeModelMode, tier, { apply: false });
  });
  document.getElementById('btn-dev-apply-live')?.addEventListener('click', () => void applyLiveBackendConfig());
  document.getElementById('btn-dev-reset-live')?.addEventListener('click', () => void resetLiveBackendConfig());
  document.getElementById('btn-dev-diff-toggle')?.addEventListener('click', () => {
    const box = document.getElementById('dev-config-diff-box');
    if (!box) return;
    const nowHidden = box.classList.toggle('hidden');
    if (!nowHidden) renderLiveConfigDiff();
  });
  document.getElementById('btn-dev-pull-live')?.addEventListener('click', () => void pullLiveBackendConfig());

  // N9 / M9 Tune for My Device + Context Scaling SVG controls
  document.getElementById('btn-tuner-evaluate')?.addEventListener('click', () => void runDeviceTune(false));
  document.getElementById('btn-tuner-apply')?.addEventListener('click', () => void runDeviceTune(true));
  document.getElementById('btn-tuner-preset-3b')?.addEventListener('click', () => {
    const m = document.getElementById('tuner-model-b');
    const t = document.getElementById('tuner-target-tps');
    const c = document.getElementById('tuner-min-ctx');
    if (m) m.value = '3';
    if (t) t.value = '12';
    if (c) c.value = '4096';
    void runDeviceTune(false);
  });
  document.getElementById('btn-tuner-preset-600b')?.addEventListener('click', () => {
    const m = document.getElementById('tuner-model-b');
    const t = document.getElementById('tuner-target-tps');
    const c = document.getElementById('tuner-min-ctx');
    if (m) m.value = '600';
    if (t) t.value = '100';
    if (c) c.value = '4096';
    void runDeviceTune(false);
  });
  document.getElementById('ctx-scale-model-b')?.addEventListener('input', renderContextScalingSvg);

  document.getElementById('btn-open-cmdk')?.addEventListener('click', openCommandPalette);
  document.getElementById('btn-close-cmdk')?.addEventListener('click', closeCommandPalette);
  document.getElementById('cmdk-overlay')?.addEventListener('click', (e) => {
    if (e.target === document.getElementById('cmdk-overlay')) {
      closeCommandPalette();
    }
  });
  document.getElementById('cmdk-input')?.addEventListener('input', () => {
    state.cmdkIndex = 0;
    renderCommandPaletteList();
  });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (state.cmdkOpen) closeCommandPalette();
      else openCommandPalette();
    } else if (e.key === 'Escape' && state.cmdkOpen) {
      closeCommandPalette();
    } else if (state.cmdkOpen && e.key === 'Tab') {
      const overlay = document.getElementById('cmdk-overlay');
      if (!overlay) return;
      const focusable = Array.from(
        overlay.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
      ).filter((node) => node.offsetParent !== null);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    } else if (state.cmdkOpen && (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter')) {
      const items = document.querySelectorAll('#cmdk-list .cmdk-item');
      if (items.length === 0) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        state.cmdkIndex = (state.cmdkIndex + 1) % items.length;
        renderCommandPaletteList();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        state.cmdkIndex = (state.cmdkIndex - 1 + items.length) % items.length;
        renderCommandPaletteList();
      } else if (e.key === 'Enter') {
        e.preventDefault();
        items[state.cmdkIndex]?.click();
      }
    }
  });

  // Tab 8 Settings & Supervision listeners
  document.getElementById('settings-form')?.addEventListener('submit', (e) => void saveSettingsForm(e));
  document.getElementById('btn-settings-reset')?.addEventListener('click', () => void resetSettingsForm());
  document.getElementById('btn-settings-reload')?.addEventListener('click', () => {
    void loadSettingsPanel();
    void refreshManagedServices();
    void refreshStorageStateDetails();
    showToast('Reloaded Studio control plane', 'ok');
  });
  document.getElementById('btn-preset-fast-8gb')?.addEventListener('click', () => applyHardwarePreset('fast-8gb'));
  document.getElementById('btn-preset-workstation-32gb')?.addEventListener('click', () => applyHardwarePreset('workstation-32gb'));
  document.getElementById('btn-preset-swarm')?.addEventListener('click', () => applyHardwarePreset('swarm-coordinator'));

  for (const fieldId of ['set-ram-budget', 'set-token-budget', 'set-airlock-threshold', 'set-topk-tools']) {
    document.getElementById(fieldId)?.addEventListener('input', () => {
      const badge = document.getElementById('settings-active-preset-badge');
      if (badge) badge.textContent = 'custom';
      if (state.settings) state.settings.activePreset = 'custom';
    });
  }

  document.getElementById('settings-theme')?.addEventListener('change', (e) => {
    applyStudioThemeAndDensity(
      e.target.value,
      document.getElementById('settings-compact-mode').checked,
      document.getElementById('settings-accent')?.value,
      document.getElementById('settings-ui-scale')?.value
    );
    void saveSettingsForm(null);
  });
  document.getElementById('settings-accent')?.addEventListener('change', (e) => {
    applyStudioThemeAndDensity(
      document.getElementById('settings-theme').value,
      document.getElementById('settings-compact-mode').checked,
      e.target.value,
      document.getElementById('settings-ui-scale')?.value
    );
    void saveSettingsForm(null, { accentColor: e.target.value });
  });
  document.getElementById('settings-ui-scale')?.addEventListener('change', (e) => {
    applyStudioThemeAndDensity(
      document.getElementById('settings-theme').value,
      document.getElementById('settings-compact-mode').checked,
      document.getElementById('settings-accent')?.value,
      e.target.value
    );
    void saveSettingsForm(null, { uiScale: Number(e.target.value) });
  });
  document.getElementById('settings-compact-mode')?.addEventListener('change', (e) => {
    applyStudioThemeAndDensity(
      document.getElementById('settings-theme').value,
      e.target.checked,
      document.getElementById('settings-accent')?.value,
      document.getElementById('settings-ui-scale')?.value
    );
    void saveSettingsForm(null);
  });
  document.getElementById('settings-poll-interval')?.addEventListener('change', (e) => {
    const ms = Number(e.target.value);
    setHealthPollInterval(ms);
    void saveSettingsForm(null, { telemetryPollMs: ms });
    showToast(ms > 0 ? `Auto health poll set to ${ms / 1000}s` : 'Auto health poll paused', 'ok');
  });

  let storedPoll = 15000;
  try {
    const saved = localStorage.getItem('nexus-studio-poll-ms');
    if (saved !== null && Number.isFinite(Number(saved))) {
      storedPoll = Number(saved);
    }
  } catch {
    // Ignore
  }
  setHealthPollInterval(storedPoll);

  document.getElementById('preflight-model-b')?.addEventListener('input', computeHardwarePreflight);
  document.getElementById('preflight-slice-b')?.addEventListener('input', computeHardwarePreflight);
  document.getElementById('preflight-m')?.addEventListener('input', computeHardwarePreflight);

  document.getElementById('sup-log-filter')?.addEventListener('input', () => {
    if (state.managedServices) {
      renderManagedServiceState('proxy', state.managedServices['nexus-proxy']);
      renderManagedServiceState('runtime', state.managedServices['nexus-runtime']);
    }
  });
  document.getElementById('btn-services-refresh')?.addEventListener('click', () => void refreshManagedServices());
  document.getElementById('btn-start-proxy')?.addEventListener('click', () => void controlManagedService('nexus-proxy', 'start'));
  document.getElementById('btn-restart-proxy')?.addEventListener('click', () => void controlManagedService('nexus-proxy', 'restart'));
  document.getElementById('btn-stop-proxy')?.addEventListener('click', () => void controlManagedService('nexus-proxy', 'stop'));
  document.getElementById('btn-clear-logs-proxy')?.addEventListener('click', () => void clearManagedServiceLogs('nexus-proxy'));
  document.getElementById('btn-start-runtime')?.addEventListener('click', () => void controlManagedService('nexus-runtime', 'start'));
  document.getElementById('btn-restart-runtime')?.addEventListener('click', () => void controlManagedService('nexus-runtime', 'restart'));
  document.getElementById('btn-stop-runtime')?.addEventListener('click', () => void controlManagedService('nexus-runtime', 'stop'));
  document.getElementById('btn-clear-logs-runtime')?.addEventListener('click', () => void clearManagedServiceLogs('nexus-runtime'));

  document.getElementById('btn-state-details-refresh')?.addEventListener('click', () => void refreshStorageStateDetails());
  document.getElementById('btn-state-prune')?.addEventListener('click', () => void pruneExpiredStorage());
  document.getElementById('btn-settings-diag-refresh')?.addEventListener('click', () => void captureDiagnosticsSnapshot(false));
  document.getElementById('btn-settings-diag-dl')?.addEventListener('click', () => void captureDiagnosticsSnapshot(true));
}

// =============================================================================
// Display Mode (Simple vs Advanced) & Drag-and-Drop Customizable Layout Engine
// =============================================================================

const STUDIO_LAYOUT_STORAGE_KEY = 'nexus.studio.layout.v1';
const STUDIO_UI_MODE_STORAGE_KEY = 'nexus.studio.uiMode';

function loadAllStoredLayouts() {
  try {
    const raw = localStorage.getItem(STUDIO_LAYOUT_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        return {
          simple: parsed.simple && typeof parsed.simple === 'object' ? parsed.simple : null,
          advanced: parsed.advanced && typeof parsed.advanced === 'object' ? parsed.advanced : null,
        };
      }
    }
  } catch {
    // Ignore storage read failure
  }
  return { simple: null, advanced: null };
}

function saveAllStoredLayouts() {
  try {
    localStorage.setItem(STUDIO_LAYOUT_STORAGE_KEY, JSON.stringify(state.layoutConfigs));
  } catch {
    // Ignore storage write failure
  }
}

function getCardDisplayTitle(card) {
  const simpleH = card.querySelector('.card-header h3 .lbl-simple, h3 .lbl-simple, h4 .lbl-simple');
  const advH = card.querySelector('.card-header h3 .lbl-advanced, h3 .lbl-advanced, h4 .lbl-advanced');
  const h = (state.uiMode === 'simple' ? simpleH : advH) || card.querySelector('.card-header h3, .card-header h4, h3, h4');
  const text = (h?.textContent || '').replace(/\s+/g, ' ').trim();
  return text || card.dataset.layoutId || 'Widget';
}

function renderHiddenWidgetsTray() {
  const tray = document.getElementById('layout-hidden-tray');
  if (!tray) return;
  clearChildren(tray);
  const hiddenCards = Array.from(document.querySelectorAll('[data-layout-id].layout-hidden-widget')).filter((card) => {
    if (state.uiMode === 'simple' && (card.classList.contains('advanced-only') || card.closest('.advanced-only'))) {
      return false;
    }
    return true;
  });
  if (hiddenCards.length === 0) {
    tray.appendChild(el('span', 'muted small', 'All cards visible. Click "Hide" on any card toolbar to stash it here.'));
    return;
  }
  tray.appendChild(el('span', 'muted small', `Hidden widgets (${hiddenCards.length}):`));
  for (const card of hiddenCards) {
    const btn = el('button', 'layout-restore-chip', `+ Show ${getCardDisplayTitle(card)}`);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      card.classList.remove('layout-hidden-widget');
      captureCurrentLayoutForMode(true);
      renderHiddenWidgetsTray();
    });
    tray.appendChild(btn);
  }
}

function syncCardWidthButtons() {
  for (const card of document.querySelectorAll('[data-layout-id]')) {
    const btn = card.querySelector('.dnd-btn-span');
    if (!btn) continue;
    const isFull = card.classList.contains('layout-span-full');
    btn.textContent = isFull ? 'Half Width' : 'Full Width';
  }
}

function captureCurrentLayoutForMode(persistServer = true) {
  const mode = state.uiMode === 'advanced' ? 'advanced' : 'simple';
  const nav = document.getElementById('sidebar-nav');
  const tabOrder = nav
    ? Array.from(nav.querySelectorAll('.nav-tab[data-tab]')).map((b) => b.dataset.tab)
    : [];

  const zoneOrders = {};
  for (const zone of document.querySelectorAll('[data-layout-zone]')) {
    const zoneId = zone.dataset.layoutZone;
    const ids = Array.from(zone.children)
      .filter((c) => c.hasAttribute('data-layout-id'))
      .map((c) => c.dataset.layoutId);
    if (ids.length > 0) zoneOrders[zoneId] = ids;
  }

  const wideCards = [];
  const hiddenCards = [];
  for (const card of document.querySelectorAll('[data-layout-id]')) {
    const lid = card.dataset.layoutId;
    if (card.classList.contains('layout-span-full')) wideCards.push(lid);
    if (card.classList.contains('layout-hidden-widget')) hiddenCards.push(lid);
  }

  const preset = document.getElementById('layout-preset-select')?.value || 'balanced';
  state.layoutConfigs[mode] = { preset, tabOrder, zoneOrders, wideCards, hiddenCards };
  saveAllStoredLayouts();
  if (persistServer) {
    void saveSettingsForm(null, { uiMode: mode, layoutConfig: state.layoutConfigs });
  }
}

function restoreFactoryDomPositions() {
  const nav = document.getElementById('sidebar-nav');
  if (nav) {
    const tabs = Array.from(nav.querySelectorAll('.nav-tab[data-layout-tab-home-idx]'));
    tabs.sort((a, b) => Number(a.dataset.layoutTabHomeIdx) - Number(b.dataset.layoutTabHomeIdx));
    tabs.forEach((t) => nav.appendChild(t));
  }

  const cards = Array.from(document.querySelectorAll('[data-layout-id]'));
  const byHomeZone = new Map();
  for (const card of cards) {
    card.classList.remove('layout-span-full', 'layout-hidden-widget');
    const hz = card.dataset.layoutHomeZone;
    if (!hz) continue;
    if (!byHomeZone.has(hz)) byHomeZone.set(hz, []);
    byHomeZone.get(hz).push(card);
  }
  for (const [hz, list] of byHomeZone.entries()) {
    const zoneEl = document.querySelector(`[data-layout-zone="${hz}"]`);
    if (!zoneEl) continue;
    list.sort((a, b) => Number(a.dataset.layoutHomeIdx) - Number(b.dataset.layoutHomeIdx));
    list.forEach((card) => zoneEl.appendChild(card));
  }
}

function applyLayoutConfigSnapshot(cfg) {
  restoreFactoryDomPositions();
  if (!cfg || typeof cfg !== 'object') {
    const sel = document.getElementById('layout-preset-select');
    if (sel) sel.value = 'balanced';
    syncCardWidthButtons();
    renderHiddenWidgetsTray();
    return;
  }

  const sel = document.getElementById('layout-preset-select');
  if (sel && cfg.preset) sel.value = cfg.preset;

  const nav = document.getElementById('sidebar-nav');
  if (nav && Array.isArray(cfg.tabOrder)) {
    const map = new Map();
    for (const btn of nav.querySelectorAll('.nav-tab[data-tab]')) {
      map.set(btn.dataset.tab, btn);
    }
    for (const tabId of cfg.tabOrder) {
      const btn = map.get(tabId);
      if (btn) {
        nav.appendChild(btn);
        map.delete(tabId);
      }
    }
    for (const leftover of map.values()) nav.appendChild(leftover);
  }

  if (cfg.zoneOrders && typeof cfg.zoneOrders === 'object') {
    for (const [zoneId, ids] of Object.entries(cfg.zoneOrders)) {
      const zoneEl = document.querySelector(`[data-layout-zone="${zoneId}"]`);
      if (!zoneEl || !Array.isArray(ids)) continue;
      for (const id of ids) {
        const card = document.querySelector(`[data-layout-id="${id}"]`);
        if (card) zoneEl.appendChild(card);
      }
    }
  }

  if (Array.isArray(cfg.wideCards)) {
    for (const id of cfg.wideCards) {
      document.querySelector(`[data-layout-id="${id}"]`)?.classList.add('layout-span-full');
    }
  }
  if (Array.isArray(cfg.hiddenCards)) {
    for (const id of cfg.hiddenCards) {
      document.querySelector(`[data-layout-id="${id}"]`)?.classList.add('layout-hidden-widget');
    }
  }
  syncCardWidthButtons();
  renderHiddenWidgetsTray();
}

function applyLayoutPreset(presetName, persist = true) {
  restoreFactoryDomPositions();
  const nav = document.getElementById('sidebar-nav');
  const reorderTabs = (order) => {
    if (!nav) return;
    for (const id of order) {
      const btn = nav.querySelector(`.nav-tab[data-tab="${id}"]`);
      if (btn) nav.appendChild(btn);
    }
  };

  if (presetName === 'focus') {
    reorderTabs(['chat', 'models', 'fourth-mode', 'mcp', 'wiki', 'benchmarks', 'api-docs', 'settings']);
    document.querySelector('#panel-chat .card')?.classList.add('layout-span-full');
    document.getElementById('fm-quorum-studio-card')?.classList.add('layout-span-full');
    document.querySelector('#panel-chat .card-header')?.closest('.card')?.classList.add('layout-span-full');
    const xray = document.getElementById('chat-xray-drawer');
    if (xray && !xray.classList.contains('hidden')) xray.classList.add('hidden');
  } else if (presetName === 'builders') {
    reorderTabs(['mcp', 'fourth-mode', 'chat', 'models', 'api-docs', 'wiki', 'benchmarks', 'settings']);
    document.getElementById('mcp-public-registry-card')?.classList.add('layout-span-full');
    document.getElementById('mcp-custom-builder-card')?.classList.add('layout-span-full');
    document.getElementById('fm-quorum-studio-card')?.classList.add('layout-span-full');
  } else if (presetName === 'ops') {
    reorderTabs(['benchmarks', 'settings', 'mcp', 'chat', 'models', 'fourth-mode', 'api-docs', 'wiki']);
    document.getElementById('hw-auto-matrix-card')?.classList.add('layout-span-full');
    document.getElementById('device-tuner-card')?.classList.add('layout-span-full');
    document.getElementById('dev-control-plane-card')?.classList.add('layout-span-full');
  }

  const sel = document.getElementById('layout-preset-select');
  if (sel) sel.value = presetName;
  syncCardWidthButtons();
  renderHiddenWidgetsTray();
  captureCurrentLayoutForMode(persist);
  showToast(`Applied "${presetName}" layout preset`, 'ok');
}

function resetStudioLayoutForActiveMode() {
  const mode = state.uiMode === 'advanced' ? 'advanced' : 'simple';
  state.layoutConfigs[mode] = null;
  saveAllStoredLayouts();
  applyLayoutConfigSnapshot(null);
  void saveSettingsForm(null, { uiMode: mode, layoutConfig: state.layoutConfigs });
  showToast(`Reset ${mode} mode layout to default`, 'ok');
}

function toggleLayoutEditMode(forceState) {
  const next = typeof forceState === 'boolean' ? forceState : !state.layoutEditMode;
  state.layoutEditMode = next;
  document.documentElement.setAttribute('data-layout-edit', next ? 'true' : 'false');
  const bar = document.getElementById('layout-customizer-bar');
  const btn = document.getElementById('btn-layout-customize');
  if (bar) bar.classList.toggle('hidden', !next);
  if (btn) btn.classList.toggle('active', next);

  for (const card of document.querySelectorAll('[data-layout-id]')) {
    card.draggable = next;
  }
  for (const navTab of document.querySelectorAll('.nav-tab[data-tab]')) {
    navTab.draggable = next;
  }
  if (next) renderHiddenWidgetsTray();
}

function setUiDisplayMode(mode, persist = true) {
  const safeMode = mode === 'advanced' ? 'advanced' : 'simple';
  state.uiMode = safeMode;
  document.documentElement.setAttribute('data-ui-mode', safeMode);

  const simpleBtn = document.getElementById('btn-ui-mode-simple');
  const advBtn = document.getElementById('btn-ui-mode-advanced');
  simpleBtn?.classList.toggle('active', safeMode === 'simple');
  advBtn?.classList.toggle('active', safeMode === 'advanced');

  const settingsSel = document.getElementById('settings-ui-mode');
  if (settingsSel) settingsSel.value = safeMode;

  try {
    localStorage.setItem(STUDIO_UI_MODE_STORAGE_KEY, safeMode);
  } catch {
    // Ignore storage write error
  }

  const activeTab = getActiveStudioTabId();
  if (safeMode === 'simple' && (activeTab === 'benchmarks' || activeTab === 'api-docs')) {
    activateStudioTab('chat');
  }

  syncWorkspaceHeaderTitle();
  syncTopbarEngineStatus();
  applyLayoutConfigSnapshot(state.layoutConfigs[safeMode]);

  if (persist) {
    state.uiModeManualLock = true;
    void saveSettingsForm(null, { uiMode: safeMode, layoutConfig: state.layoutConfigs });
    showToast(
      safeMode === 'simple'
        ? 'Switched to Simple Mode (clean consumer experience)'
        : 'Switched to Advanced Mode (full engineering studio unlocked)',
      'ok'
    );
  }
}

function initStudioUiModeAndLayout() {
  state.layoutConfigs = loadAllStoredLayouts();

  let dragCardSrc = null;
  let dragTabSrc = null;
  let zoneCounter = 0;

  // 1. Register sidebar nav tabs for DnD reordering
  const nav = document.getElementById('sidebar-nav');
  if (nav) {
    const navTabs = Array.from(nav.querySelectorAll('.nav-tab[data-tab]'));
    navTabs.forEach((tabBtn, idx) => {
      tabBtn.dataset.layoutTabHomeIdx = String(idx);
      tabBtn.addEventListener('dragstart', (e) => {
        if (!state.layoutEditMode) {
          e.preventDefault();
          return;
        }
        dragTabSrc = tabBtn;
        dragCardSrc = null;
        tabBtn.classList.add('dnd-dragging');
        if (e.dataTransfer) {
          e.dataTransfer.effectAllowed = 'move';
          e.dataTransfer.setData('text/plain', tabBtn.dataset.tab || 'tab');
        }
      });
      tabBtn.addEventListener('dragover', (e) => {
        if (!state.layoutEditMode || !dragTabSrc || dragTabSrc === tabBtn) return;
        e.preventDefault();
        tabBtn.classList.add('dnd-drop-target');
      });
      tabBtn.addEventListener('dragleave', () => {
        tabBtn.classList.remove('dnd-drop-target');
      });
      tabBtn.addEventListener('drop', (e) => {
        if (!state.layoutEditMode || !dragTabSrc || dragTabSrc === tabBtn) return;
        e.preventDefault();
        tabBtn.classList.remove('dnd-drop-target');
        const rect = tabBtn.getBoundingClientRect();
        const after = e.clientY > rect.top + rect.height / 2;
        nav.insertBefore(dragTabSrc, after ? tabBtn.nextSibling : tabBtn);
        captureCurrentLayoutForMode(true);
      });
      tabBtn.addEventListener('dragend', () => {
        tabBtn.classList.remove('dnd-dragging');
        for (const t of nav.querySelectorAll('.nav-tab')) t.classList.remove('dnd-drop-target');
        dragTabSrc = null;
      });
    });
  }

  // 2. Register customizable containers & cards + inject accessible DnD toolbars
  const makeCardToolbar = (card) => {
    if (card.querySelector(':scope > .dnd-card-toolbar')) return;
    const bar = document.createElement('div');
    bar.className = 'dnd-card-toolbar';

    const handle = el('span', 'dnd-handle', '⋮⋮ Drag');
    handle.title = 'Drag card to reorder';

    const actions = document.createElement('div');
    actions.className = 'dnd-actions';

    const upBtn = el('button', 'dnd-mini-btn', '↑');
    upBtn.type = 'button';
    upBtn.title = 'Move card up';
    upBtn.addEventListener('click', () => {
      const parent = card.parentElement;
      if (!parent) return;
      let prev = card.previousElementSibling;
      while (prev && !prev.hasAttribute('data-layout-id')) prev = prev.previousElementSibling;
      if (prev) {
        parent.insertBefore(card, prev);
        captureCurrentLayoutForMode(true);
      }
    });

    const downBtn = el('button', 'dnd-mini-btn', '↓');
    downBtn.type = 'button';
    downBtn.title = 'Move card down';
    downBtn.addEventListener('click', () => {
      const parent = card.parentElement;
      if (!parent) return;
      let next = card.nextElementSibling;
      while (next && !next.hasAttribute('data-layout-id')) next = next.nextElementSibling;
      if (next) {
        parent.insertBefore(card, next.nextSibling);
        captureCurrentLayoutForMode(true);
      }
    });

    const isInGrid = Boolean(card.parentElement?.matches('.grid-two, .grid-three, .api-split'));
    const spanBtn = el('button', 'dnd-mini-btn dnd-btn-span', 'Full Width');
    spanBtn.type = 'button';
    spanBtn.title = 'Toggle full or grid width';
    if (!isInGrid) spanBtn.classList.add('hidden');
    spanBtn.addEventListener('click', () => {
      card.classList.toggle('layout-span-full');
      syncCardWidthButtons();
      captureCurrentLayoutForMode(true);
    });

    const hideBtn = el('button', 'dnd-mini-btn', 'Hide');
    hideBtn.type = 'button';
    hideBtn.title = 'Hide card (can restore anytime)';
    hideBtn.addEventListener('click', () => {
      card.classList.add('layout-hidden-widget');
      renderHiddenWidgetsTray();
      captureCurrentLayoutForMode(true);
    });

    actions.append(upBtn, downBtn, spanBtn, hideBtn);
    bar.append(handle, actions);
    card.prepend(bar);
  };

  for (const panel of document.querySelectorAll('.tab-panel')) {
    const zones = new Map();
    const candidates = panel.querySelectorAll(':scope > .card, :scope > .grid-two > .card, :scope > .grid-three > .card, :scope > .api-split > .card');
    candidates.forEach((card) => {
      const parent = card.parentElement;
      if (!parent) return;
      if (!parent.dataset.layoutZone) {
        zoneCounter += 1;
        parent.dataset.layoutZone = `${panel.id || 'panel'}-z${zoneCounter}`;
      }
      const zid = parent.dataset.layoutZone;
      const idx = zones.get(zid) || 0;
      zones.set(zid, idx + 1);

      const lid = card.id || `${zid}-c${idx}`;
      card.dataset.layoutId = lid;
      card.dataset.layoutHomeZone = zid;
      card.dataset.layoutHomeIdx = String(idx);
      makeCardToolbar(card);

      card.addEventListener('dragstart', (e) => {
        if (!state.layoutEditMode) {
          e.preventDefault();
          return;
        }
        const targetEl = e.target instanceof Element ? e.target : null;
        if (targetEl && !targetEl.closest('.dnd-handle') && targetEl.closest('button, input, select, textarea, a, pre')) {
          e.preventDefault();
          return;
        }
        dragCardSrc = card;
        dragTabSrc = null;
        card.classList.add('dnd-dragging');
        if (e.dataTransfer) {
          e.dataTransfer.effectAllowed = 'move';
          e.dataTransfer.setData('text/plain', lid);
        }
      });

      card.addEventListener('dragover', (e) => {
        if (!state.layoutEditMode || !dragCardSrc || dragCardSrc === card) return;
        const targetZone = card.parentElement;
        if (!targetZone || targetZone !== dragCardSrc.parentElement) return;
        e.preventDefault();
        card.classList.add('dnd-drop-target');
      });

      card.addEventListener('dragleave', () => {
        card.classList.remove('dnd-drop-target');
      });

      card.addEventListener('drop', (e) => {
        if (!state.layoutEditMode || !dragCardSrc || dragCardSrc === card) return;
        const targetZone = card.parentElement;
        if (!targetZone || targetZone !== dragCardSrc.parentElement) return;
        e.preventDefault();
        card.classList.remove('dnd-drop-target');
        const rect = card.getBoundingClientRect();
        const isMultiCol = targetZone.classList.contains('grid-two') || targetZone.classList.contains('grid-three') || targetZone.classList.contains('api-split');
        const after = isMultiCol
          ? (e.clientY > rect.top + rect.height * 0.65 || e.clientX > rect.left + rect.width * 0.65)
          : (e.clientY > rect.top + rect.height / 2);
        targetZone.insertBefore(dragCardSrc, after ? card.nextSibling : card);
        captureCurrentLayoutForMode(true);
      });

      card.addEventListener('dragend', () => {
        card.classList.remove('dnd-dragging');
        for (const c of document.querySelectorAll('.dnd-drop-target')) c.classList.remove('dnd-drop-target');
        dragCardSrc = null;
      });
    });
  }

  // 3. Wire UI controls
  document.getElementById('btn-ui-mode-simple')?.addEventListener('click', () => setUiDisplayMode('simple', true));
  document.getElementById('btn-ui-mode-advanced')?.addEventListener('click', () => setUiDisplayMode('advanced', true));
  document.getElementById('settings-ui-mode')?.addEventListener('change', (e) => {
    setUiDisplayMode(e.target.value, true);
  });
  document.getElementById('btn-switch-adv-from-chat')?.addEventListener('click', () => {
    setUiDisplayMode('advanced', true);
  });

  document.getElementById('btn-layout-customize')?.addEventListener('click', () => toggleLayoutEditMode());
  document.getElementById('btn-settings-customize-layout')?.addEventListener('click', () => {
    toggleLayoutEditMode(true);
    document.getElementById('layout-customizer-bar')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });
  document.getElementById('btn-layout-done')?.addEventListener('click', () => toggleLayoutEditMode(false));
  document.getElementById('btn-layout-reset')?.addEventListener('click', () => resetStudioLayoutForActiveMode());
  document.getElementById('layout-preset-select')?.addEventListener('change', (e) => {
    applyLayoutPreset(e.target.value, true);
  });

  // 4. Observe active tab & proxy health so Topbar always stays fresh
  if (typeof MutationObserver === 'function') {
    const tabObserver = new MutationObserver(() => syncWorkspaceHeaderTitle());
    for (const panel of document.querySelectorAll('.tab-panel')) {
      tabObserver.observe(panel, { attributes: true, attributeFilter: ['class'] });
    }
    const svcProxy = document.getElementById('svc-proxy');
    if (svcProxy) {
      const healthObserver = new MutationObserver(() => syncTopbarEngineStatus());
      healthObserver.observe(svcProxy, { attributes: true, childList: true, characterData: true, subtree: true });
    }
  }

  // 5. Apply saved or default Simple Mode immediately
  let savedMode = 'simple';
  try {
    const m = localStorage.getItem(STUDIO_UI_MODE_STORAGE_KEY);
    if (m === 'advanced' || m === 'simple') savedMode = m;
  } catch {
    // Ignore
  }
  setUiDisplayMode(savedMode, false);
}

// =============================================================================
// Tab 3 & Tab 5: Multi-Runtime MCP Toolkit Registry & Graphical Quorum Studio
// =============================================================================

const ARCHETYPE_COLORS = {
  proposer: '#38bdf8',
  architect: '#60a5fa',
  coder: '#34d399',
  verifier: '#fbbf24',
  adversarial: '#fb7185',
  critic: '#f97316',
  synthesizer: '#a78bfa',
  judge: '#a78bfa',
  specialist: '#2dd4bf',
};

const MCP_RUNTIME_DEFAULTS = {
  npx: 'npx',
  uvx: 'uvx',
  uv: 'uv',
  npm: 'npm',
  python: 'python3',
  node: 'node',
  docker: 'docker',
  go: 'go',
  rust: 'cargo',
  binary: '',
};

async function loadMcpToolkitsAndPublicRegistry() {
  try {
    const [pubResp, userResp] = await Promise.all([
      fetch('/api/desktop/mcp/public-catalog'),
      fetch('/api/desktop/mcp/toolkits'),
    ]);
    if (pubResp.ok) {
      const pubData = await pubResp.json();
      state.mcpPublicCatalog = Array.isArray(pubData.toolkits) ? pubData.toolkits : [];
      state.mcpRuntimeSummary = pubData.runtimeSummary || {};
      renderMcpRuntimeReadinessBadges();
      renderPublicMcpCatalogList();
    }
    if (userResp.ok) {
      const userData = await userResp.json();
      state.mcpUserToolkits = Array.isArray(userData.toolkits) ? userData.toolkits : [];
      state.lastGatewayExport = userData.gatewayExport || null;
      renderUserToolkitsList();
    }
  } catch {
    // Offline fallback stays graceful
  }
}

function renderMcpRuntimeReadinessBadges() {
  const wrap = document.getElementById('mcp-runtime-readiness-badges');
  if (!wrap) return;
  clearChildren(wrap);
  const summary = state.mcpRuntimeSummary || {};
  Object.entries(summary).forEach(([bin, ready]) => {
    const cls = ready ? 'badge badge-emerald mono' : 'badge badge-muted mono';
    wrap.appendChild(el('span', cls, `${bin}: ${ready ? 'on PATH' : 'missing'}`));
  });
}

function renderPublicMcpCatalogList() {
  const wrap = document.getElementById('mcp-public-catalog-list');
  if (!wrap) return;
  clearChildren(wrap);

  const filterRuntime = state.mcpRuntimeFilter || 'all';
  const query = (document.getElementById('mcp-pub-search')?.value || '').trim().toLowerCase();
  const rows = (state.mcpPublicCatalog || []).filter((tk) => {
    if (filterRuntime !== 'all' && tk.runtime !== filterRuntime) return false;
    if (!query) return true;
    const blob = `${tk.id} ${tk.name} ${tk.runtime} ${tk.category} ${tk.package_or_repo} ${tk.description}`.toLowerCase();
    return blob.includes(query);
  });

  if (rows.length === 0) {
    wrap.appendChild(el('div', 'muted small mono', 'No matching MCP toolkits in public registry filter.'));
    return;
  }

  rows.forEach((tk) => {
    const card = el('div', 'toolkit-row-card');
    const top = el('div', 'toolkit-row-top');
    const left = el('div', 'toolkit-row-meta');
    left.appendChild(el('strong', '', tk.name));
    left.appendChild(el('span', 'badge badge-cyan mono', tk.runtime));
    left.appendChild(el('span', 'badge badge-violet mono', tk.default_side_effect_level || 'readonly'));
    if (tk.runtime_available === true) {
      left.appendChild(el('span', 'badge badge-emerald', 'Local Binary Ready'));
    } else if (tk.runtime_available === false) {
      left.appendChild(el('span', 'badge badge-amber', `Install ${tk.command} to run live`));
    }
    const btns = el('div', 'bench-controls');
    const addBtn = el('button', 'btn btn-primary btn-xs', '+ Add Toolkit');
    addBtn.type = 'button';
    addBtn.addEventListener('click', () => void quickInstallPublicToolkit(tk));
    const fillBtn = el('button', 'btn btn-ghost btn-xs', 'Customize');
    fillBtn.type = 'button';
    fillBtn.addEventListener('click', () => prefillToolkitBuilder(tk));
    btns.appendChild(fillBtn);
    btns.appendChild(addBtn);

    top.appendChild(left);
    top.appendChild(btns);
    card.appendChild(top);

    card.appendChild(el('div', 'muted small', tk.description));
    card.appendChild(el('div', 'mono small', `$ ${tk.command} ${(tk.args || []).join(' ')}`));
    wrap.appendChild(card);
  });
}

function prefillToolkitBuilder(tk) {
  const setVal = (id, v) => {
    const node = document.getElementById(id);
    if (node) node.value = String(v ?? '');
  };
  setVal('tk-id', tk.id);
  setVal('tk-name', tk.name);
  setVal('tk-runtime', tk.runtime);
  setVal('tk-command', tk.command);
  setVal('tk-args', Array.isArray(tk.args) ? tk.args.join(' ') : '');
  setVal('tk-side-effect', tk.default_side_effect_level || 'readonly');
  setVal('tk-desc', tk.description || '');
  setVal('tk-env', (tk.env_keys || []).map((k) => `${k.key}=`).join(', '));
  showToast(`Loaded '${tk.id}' into custom builder`, 'ok');
}

async function quickInstallPublicToolkit(tk) {
  const out = document.getElementById('mcp-toolkit-out');
  const registerSqlite = document.getElementById('tk-register-sqlite')?.checked ?? true;
  try {
    const resp = await fetch('/api/desktop/mcp/toolkits', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: tk.id,
        name: tk.name,
        runtime: tk.runtime,
        category: tk.category,
        package_or_repo: tk.package_or_repo,
        homepage: tk.homepage,
        transport: tk.transport || 'stdio',
        command: tk.command,
        args: tk.args || [],
        env_keys: tk.env_keys || [],
        default_side_effect_level: tk.default_side_effect_level || 'readonly',
        description: tk.description,
        sample_tools: tk.sample_tools || [],
        registerSqlite,
      }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Add toolkit failed: ${data.error || resp.status}`;
      showToast(data.error || 'Toolkit add failed', 'err');
      return;
    }
    state.mcpUserToolkits = data.toolkits || [];
    state.lastGatewayExport = data.gatewayExport || null;
    renderUserToolkitsList();
    if (out) {
      out.textContent = JSON.stringify(
        {
          added: tk.id,
          runtime: tk.runtime,
          registeredSqliteCards: data.registeredSqliteCards,
          gatewayExport: data.gatewayExport,
        },
        null,
        2
      );
    }
    showToast(`Added MCP toolkit '${tk.id}' (${tk.runtime})`, 'ok');
    void refreshMcpState();
  } catch (err) {
    if (out) out.textContent = `Add toolkit error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function handleCustomToolkitSubmit(e) {
  e.preventDefault();
  const out = document.getElementById('mcp-toolkit-out');
  const id = (document.getElementById('tk-id')?.value || '').trim();
  const name = (document.getElementById('tk-name')?.value || '').trim();
  const runtime = document.getElementById('tk-runtime')?.value || 'npx';
  const command = (document.getElementById('tk-command')?.value || '').trim();
  const argsText = (document.getElementById('tk-args')?.value || '').trim();
  const sideEffect = document.getElementById('tk-side-effect')?.value || 'readonly';
  const envRaw = (document.getElementById('tk-env')?.value || '').trim();
  const description = (document.getElementById('tk-desc')?.value || '').trim() || `${name} (${runtime})`;
  const registerSqlite = document.getElementById('tk-register-sqlite')?.checked ?? true;

  const args = argsText ? argsText.split(/\s+/).filter(Boolean) : [];
  const env = {};
  const envKeys = [];
  if (envRaw) {
    envRaw.split(',').forEach((pair) => {
      const idx = pair.indexOf('=');
      if (idx > 0) {
        const key = pair.slice(0, idx).trim();
        const val = pair.slice(idx + 1).trim();
        if (key) {
          envKeys.push({ key, required: false, description: 'User supplied env key' });
          if (val) env[key] = val;
        }
      }
    });
  }

  try {
    const resp = await fetch('/api/desktop/mcp/toolkits', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        name,
        runtime,
        command,
        args,
        env: Object.keys(env).length > 0 ? env : undefined,
        env_keys: envKeys,
        default_side_effect_level: sideEffect,
        description,
        registerSqlite,
      }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Rejected: ${data.error || resp.status}`;
      showToast(data.error || 'Toolkit validation failed', 'err');
      return;
    }
    state.mcpUserToolkits = data.toolkits || [];
    state.lastGatewayExport = data.gatewayExport || null;
    renderUserToolkitsList();
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast(`Saved custom toolkit '${id}'`, 'ok');
    void refreshMcpState();
  } catch (err) {
    if (out) out.textContent = `Error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

function renderUserToolkitsList() {
  const wrap = document.getElementById('mcp-user-toolkits-list');
  const countEl = document.getElementById('mcp-user-tk-count');
  const list = state.mcpUserToolkits || [];
  if (countEl) countEl.textContent = String(list.length);
  if (!wrap) return;
  clearChildren(wrap);

  if (list.length === 0) {
    wrap.appendChild(el('div', 'muted small mono', 'No custom toolkits configured yet. Click "+ Add Toolkit" from the Public Registry or save above.'));
    return;
  }

  list.forEach((tk) => {
    const row = el('div', 'toolkit-row-card');
    const top = el('div', 'toolkit-row-top');
    const meta = el('div', 'toolkit-row-meta');
    meta.appendChild(el('strong', 'mono', tk.id));
    meta.appendChild(el('span', 'badge badge-cyan mono', tk.runtime));
    meta.appendChild(
      el(
        'span',
        tk.runtime_available ? 'badge badge-emerald' : 'badge badge-amber',
        tk.runtime_available ? 'Runtime Ready' : `Missing '${tk.command}'`
      )
    );
    const btns = el('div', 'bench-controls');
    const probeBtn = el('button', 'btn btn-ghost btn-xs', 'Probe Stdio');
    probeBtn.type = 'button';
    probeBtn.addEventListener('click', () => void probeUserToolkit(tk.id));
    const pubBtn = el('button', 'btn btn-ghost btn-xs', 'Publish PR');
    pubBtn.type = 'button';
    pubBtn.addEventListener('click', () => void publishMcpToolkit(tk));
    const delBtn = el('button', 'btn btn-danger btn-xs', 'Delete');
    delBtn.type = 'button';
    delBtn.addEventListener('click', () => void deleteUserToolkit(tk.id));
    btns.appendChild(probeBtn);
    btns.appendChild(pubBtn);
    btns.appendChild(delBtn);

    top.appendChild(meta);
    top.appendChild(btns);
    row.appendChild(top);
    row.appendChild(el('div', 'mono small', `$ ${tk.command} ${(tk.args || []).join(' ')}`));
    wrap.appendChild(row);
  });
}

async function probeUserToolkit(id) {
  const out = document.getElementById('mcp-toolkit-out');
  if (out) out.textContent = `Probing '${id}' over stdio JSON-RPC (initialize + tools/list)…`;
  try {
    const resp = await fetch('/api/desktop/mcp/toolkits/probe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id }),
    });
    const data = await resp.json();
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast(
      data.probe?.ok ? `Probed '${id}': ${data.probe.discovered_tools?.length || 0} live tools` : `Probe info: ${data.probe?.diagnostic || data.error}`,
      data.probe?.ok ? 'ok' : 'warn'
    );
  } catch (err) {
    if (out) out.textContent = `Probe error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function deleteUserToolkit(id) {
  const out = document.getElementById('mcp-toolkit-out');
  try {
    const resp = await fetch(`/api/desktop/mcp/toolkits?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(data.error || 'Delete failed', 'err');
      return;
    }
    state.mcpUserToolkits = data.toolkits || [];
    state.lastGatewayExport = data.gatewayExport || null;
    renderUserToolkitsList();
    if (out) out.textContent = `Deleted toolkit '${id}'. Remaining: ${data.count}.`;
    showToast(`Removed toolkit '${id}'`, 'ok');
  } catch (err) {
    if (out) out.textContent = `Delete error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

function downloadJsonBundleFile(filename, jsonText) {
  const blob = new Blob([jsonText], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function syncPublicMcpCatalogFromGitHub(kind = 'mcp-toolkits') {
  const repoEl = document.getElementById(kind === 'mcp-toolkits' ? 'mcp-sync-repo' : 'qhub-sync-repo');
  const branchEl = document.getElementById(kind === 'mcp-toolkits' ? 'mcp-sync-branch' : 'qhub-sync-branch');
  const repo = (repoEl?.value || 'Shatoshinakamoto/nexus-engine').trim() || 'Shatoshinakamoto/nexus-engine';
  const branch = (branchEl?.value || 'main').trim() || 'main';
  const endpoint = kind === 'community-quorums' ? '/api/desktop/quorums/sync' : '/api/desktop/mcp/public-catalog/sync';
  try {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, repo, branch }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(`GitHub sync unavailable: ${data.error || resp.status}`, 'warn');
      return;
    }
    const added = Array.isArray(data.addedIds) ? data.addedIds.length : 0;
    const updated = Array.isArray(data.updatedIds) ? data.updatedIds.length : 0;
    showToast(`Synced ${data.count} entries (+${added} new, ${updated} refreshed) from ${repo}@${branch}`, 'ok');
    if (kind === 'mcp-toolkits') {
      await loadMcpToolkitsAndPublicRegistry();
    } else {
      await loadQuorumsStudio();
    }
  } catch (err) {
    showToast(`Sync failed: ${err instanceof Error ? err.message : String(err)}`, 'warn');
  }
}

async function importMcpToolkitsPayload(rawText) {
  const out = document.getElementById('mcp-toolkit-out');
  const raw = String(rawText ?? document.getElementById('mcp-import-text')?.value ?? '').trim();
  if (!raw) {
    showToast('Paste .nxmcp.json content or select a JSON file first', 'warn');
    return;
  }
  try {
    const resp = await fetch('/api/desktop/mcp/toolkits/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: raw }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Import failed: ${data.error || resp.status}`;
      showToast(data.error || 'Toolkit import failed', 'err');
      return;
    }
    state.mcpUserToolkits = data.toolkits || [];
    renderUserToolkitsList();
    if (out) out.textContent = JSON.stringify(data, null, 2);
    document.getElementById('mcp-import-drawer')?.classList.add('hidden');
    showToast(`Imported ${data.count} MCP toolkit(s)`, 'ok');
    void refreshMcpState();
  } catch (err) {
    showToast(`Import error: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function publishMcpToolkit(explicitTk = null) {
  const out = document.getElementById('mcp-tk-publish-out');
  const dlBtn = document.getElementById('btn-tk-dl-bundle');
  const ghLink = document.getElementById('tk-pub-github-link');
  const authorHandle = (document.getElementById('tk-pub-author')?.value || '@community-builder').trim();
  const notes = (document.getElementById('tk-pub-notes')?.value || '').trim();
  const targetRepo = (document.getElementById('mcp-sync-repo')?.value || 'Shatoshinakamoto/nexus-engine').trim();
  const targetBranch = (document.getElementById('mcp-sync-branch')?.value || 'main').trim();

  let toolkit = explicitTk;
  if (!toolkit) {
    const id = (document.getElementById('tk-id')?.value || '').trim();
    const name = (document.getElementById('tk-name')?.value || '').trim() || id;
    const runtime = document.getElementById('tk-runtime')?.value || 'npx';
    const command = (document.getElementById('tk-command')?.value || '').trim();
    const argsText = (document.getElementById('tk-args')?.value || '').trim();
    const sideEffect = document.getElementById('tk-side-effect')?.value || 'readonly';
    const description = (document.getElementById('tk-desc')?.value || '').trim() || `${name} (${runtime})`;
    toolkit = {
      id,
      name,
      runtime,
      command,
      args: argsText ? argsText.split(/\s+/).filter(Boolean) : [],
      default_side_effect_level: sideEffect,
      description,
    };
  }

  if (!toolkit.id) {
    showToast('Enter or Customize a Toolkit ID first before publishing', 'warn');
    return;
  }

  try {
    const resp = await fetch('/api/desktop/mcp/toolkits/publish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ toolkit, authorHandle, notes, targetRepo, targetBranch }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) {
        out.classList.remove('hidden');
        out.textContent = `Publish failed: ${data.error || resp.status}`;
      }
      showToast(data.error || 'Toolkit publish failed', 'err');
      return;
    }
    state.lastToolkitPublish = data;
    if (out) {
      out.classList.remove('hidden');
      out.textContent = `# Public MCP Toolkit Package Ready (secrets scrubbed, SHA-256 ${String(data.sha256).slice(0, 12)})\n${data.submissionMarkdown}`;
    }
    if (dlBtn) dlBtn.classList.remove('hidden');
    if (ghLink && typeof data.githubIssueUrl === 'string' && data.githubIssueUrl.startsWith('https://github.com/')) {
      ghLink.href = data.githubIssueUrl;
      ghLink.classList.remove('hidden');
    }
    showToast(`Prepared public MCP bundle '${toolkit.id}.nxmcp.json'`, 'ok');
  } catch (err) {
    showToast(`Publish error: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function generatePublicMcpRegistryJson() {
  const out = document.getElementById('mcp-pub-generate-out');
  try {
    const resp = await fetch('/api/desktop/mcp/public-catalog/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(data.error || 'Public registry generate failed', 'err');
      return;
    }
    if (out) {
      out.classList.remove('hidden');
      out.textContent = `# Ready for PR to ${data.targetFile} (${data.count} entries, secrets scrubbed)\n${data.jsonText}`;
    }
    showToast(`Generated secret-scrubbed mcp-toolkits.json (${data.count} entries)`, 'ok');
  } catch (err) {
    showToast(`Generate failed: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function copyGatewayConfigJson() {
  const out = document.getElementById('mcp-toolkit-out');
  const payload = JSON.stringify(state.lastGatewayExport || { NEXUS_MCP_SERVERS: [], mcpServers: {} }, null, 2);
  if (out) out.textContent = payload;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(payload);
      showToast('Copied scrubbed Gateway JSON to clipboard', 'ok');
      return;
    }
  } catch {
    // Fallback to pre box text
  }
  showToast('Rendered scrubbed Gateway JSON below', 'ok');
}

// -----------------------------------------------------------------------------
// Tab 5: Graphical Custom & Community Quorum Studio + Live Topology SVG
// -----------------------------------------------------------------------------

function syncQuorumSelectors() {
  const quorums = state.quorumsList || [];
  const CORE_IDS = new Set(['red_blue_verifier_judge', 'parallel_sweep', 'epistemic_consensus', 'single_slice']);
  const syncSelect = (selId, includeSingleSlice) => {
    const sel = document.getElementById(selId);
    if (!sel) return;
    const prev = sel.value || 'red_blue_verifier_judge';
    clearChildren(sel);

    const builtins = quorums.filter((q) => q.is_builtin);
    const customList = quorums.filter((q) => !q.is_builtin);

    const gCore = document.createElement('optgroup');
    gCore.label = 'Built-in Core Quorums';
    if (builtins.length > 0) {
      builtins.forEach((q) => {
        if (!includeSingleSlice && q.id === 'single_slice') return;
        const opt = document.createElement('option');
        opt.value = q.id;
        opt.textContent = qStudioLabel(q);
        gCore.appendChild(opt);
      });
    } else {
      Array.from(CORE_IDS).forEach((id) => {
        if (!includeSingleSlice && id === 'single_slice') return;
        const opt = document.createElement('option');
        opt.value = id;
        opt.textContent = id;
        gCore.appendChild(opt);
      });
    }
    sel.appendChild(gCore);

    if (customList.length > 0) {
      const gComm = document.createElement('optgroup');
      gComm.label = 'Community & Custom Quorums';
      customList.forEach((q) => {
        const opt = document.createElement('option');
        opt.value = q.id;
        opt.textContent = `${q.name} (${q.id})`;
        gComm.appendChild(opt);
      });
      sel.appendChild(gComm);
    }

    if (Array.from(sel.options).some((o) => o.value === prev)) {
      sel.value = prev;
    }
  };

  syncSelect('fm-quorum', true);
  syncSelect('dev-fm-quorum', false);

  const studioSel = document.getElementById('qstudio-select');
  if (studioSel) {
    const prev = studioSel.value;
    clearChildren(studioSel);
    quorums.forEach((q) => {
      const opt = document.createElement('option');
      opt.value = q.id;
      opt.textContent = `${q.is_builtin ? '[Built-in]' : q.is_community ? '[Community]' : '[Custom]'} ${q.name} (${q.id})`;
      studioSel.appendChild(opt);
    });
    if (prev && Array.from(studioSel.options).some((o) => o.value === prev)) {
      studioSel.value = prev;
    }
  }
}

function qStudioLabel(q) {
  return q.id;
}

function renderGhPublishStatus() {
  const badge = document.getElementById('qpub-gh-badge');
  const ghCheck = document.getElementById('qpub-create-gh-pr');
  const st = state.quorumGhStatus || { installed: false, authenticated: false, detail: '' };
  if (badge) {
    badge.className = st.authenticated ? 'badge badge-emerald mono' : 'badge badge-amber mono';
    badge.textContent = st.authenticated
      ? 'gh CLI: Authenticated'
      : st.installed
      ? 'gh CLI: Not Signed In (.nxquorum.json & Web PR Ready)'
      : 'gh CLI: Absent (.nxquorum.json & Web PR Ready)';
    badge.title = st.detail || '';
  }
  if (ghCheck && !st.authenticated) {
    ghCheck.checked = false;
  }
}

function renderPublishReadinessChecklist() {
  const draft = collectQuorumDraftFromInputs();
  const setPill = (id, ok, text) => {
    const node = document.getElementById(id);
    if (!node) return;
    node.className = `qpub-chk-pill ${ok ? 'ok' : 'warn'}`;
    node.textContent = `${ok ? '✓' : '○'} ${text}`;
  };
  const validSlug = /^[a-z0-9][a-z0-9_-]{1,63}$/.test(draft.id || '');
  const hasSeats = Array.isArray(draft.members) && draft.members.length >= 1;
  const tested = Boolean(draft.id && state.quorumEvalTestedId === draft.id);
  const notes = document.getElementById('qpub-notes')?.value || '';
  const combined = `${JSON.stringify(draft)} ${notes}`;
  const hasLeak = /\b(sk-[a-zA-Z0-9_-]{20,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|Bearer\s+[a-zA-Z0-9._-]{16,})\b/i.test(combined);
  setPill('qpub-chk-slug', validSlug, validSlug ? `Slug: ${draft.id}` : 'Invalid Slug ID');
  setPill('qpub-chk-seats', hasSeats, `Seats: ${draft.members?.length || 0}`);
  setPill('qpub-chk-eval', tested, tested ? 'Deliberation Verified' : 'Run Test Deliberation');
  setPill('qpub-chk-secret', !hasLeak, hasLeak ? 'Secret Pattern Blocked' : 'Secret Scan Clean');
}

function renderQuorumHub() {
  const grid = document.getElementById('qhub-cards-grid');
  const tagWrap = document.getElementById('qhub-tag-chips');
  const statusBadge = document.getElementById('qhub-sync-status');
  const list = state.quorumsList || [];
  const counts = state.quorumCounts || {
    total: list.length,
    builtin: list.filter((q) => q.is_builtin).length,
    community: list.filter((q) => q.is_community && !q.is_builtin).length,
    custom: list.filter((q) => !q.is_builtin && !q.is_community).length,
  };
  if (statusBadge) {
    const syncTime = state.quorumSyncMeta?.syncedAt ? ` · synced ${state.quorumSyncMeta.syncedAt.slice(0, 10)}` : '';
    statusBadge.textContent = `${counts.total} total (${counts.community} community, ${counts.builtin} core, ${counts.custom} custom)${syncTime}`;
  }

  if (tagWrap) {
    clearChildren(tagWrap);
    const allTags = ['all', ...(state.quorumTags || [])].slice(0, 16);
    allTags.forEach((tag) => {
      const btn = el('button', `btn btn-ghost btn-xs chip${(state.quorumHubTag || 'all') === tag ? ' active' : ''}`, tag === 'all' ? 'All Tags' : `#${tag}`);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        state.quorumHubTag = tag;
        renderQuorumHub();
      });
      tagWrap.appendChild(btn);
    });
  }

  if (!grid) return;
  clearChildren(grid);
  const cat = state.quorumHubCat || 'all';
  const tag = state.quorumHubTag || 'all';
  const query = (document.getElementById('qhub-search')?.value || '').trim().toLowerCase();
  const activeId = state.quorumEditorDraft?.id || document.getElementById('qstudio-id')?.value || '';

  const filtered = list.filter((q) => {
    if (cat === 'builtin' && !q.is_builtin) return false;
    if (cat === 'community' && (!q.is_community || q.is_builtin)) return false;
    if (cat === 'custom' && (q.is_builtin || q.is_community)) return false;
    if (tag !== 'all' && !(Array.isArray(q.tags) && q.tags.includes(tag))) return false;
    if (!query) return true;
    const blob = `${q.id} ${q.name} ${q.author || ''} ${q.voting_rule} ${(q.tags || []).join(' ')} ${q.description || ''}`.toLowerCase();
    return blob.includes(query);
  });

  if (filtered.length === 0) {
    grid.appendChild(el('div', 'muted small mono', 'No matching Quorums in Community Hub filter.'));
    return;
  }

  filtered.forEach((q) => {
    const card = el('div', `qhub-card${q.id === activeId ? ' active' : ''}`);
    const top = el('div', 'toolkit-row-top');
    const titleWrap = el('div', '');
    titleWrap.appendChild(el('strong', 'small', q.name));
    titleWrap.appendChild(el('div', 'muted small mono', `${q.author || '@nexus'} · v${q.version || '1.0.0'}`));
    const kindBadge = q.is_builtin
      ? el('span', 'badge badge-cyan', 'Built-in Core')
      : q.is_community
      ? el('span', 'badge badge-violet', 'Community')
      : el('span', 'badge badge-emerald', 'My Custom');
    top.appendChild(titleWrap);
    top.appendChild(kindBadge);
    card.appendChild(top);

    const vetoCount = Array.isArray(q.members) ? q.members.filter((m) => m.has_veto).length : 0;
    const metaRow = el('div', 'qhub-tags-row');
    metaRow.appendChild(el('span', 'badge badge-muted mono', `${q.voting_rule} >=${Math.round((q.pass_threshold || 0.7) * 100)}%`));
    metaRow.appendChild(el('span', 'badge badge-muted mono', `${q.members?.length || 0} seats`));
    if (vetoCount > 0) metaRow.appendChild(el('span', 'badge badge-amber mono', `${vetoCount} VETO`));
    if (typeof q.estimated_active_ram_mb === 'number') {
      metaRow.appendChild(
        el(
          'span',
          q.host_fit !== false ? 'badge badge-emerald mono' : 'badge badge-amber mono',
          `~${Math.round(q.estimated_active_ram_mb)} MiB${q.host_fit !== false ? ' Fits' : ' Tight'}`
        )
      );
    }
    card.appendChild(metaRow);
    card.appendChild(el('div', 'muted small', q.description || ''));

    const actions = el('div', 'bench-controls');
    const loadBtn = el('button', 'btn btn-ghost btn-xs', 'Load');
    loadBtn.type = 'button';
    loadBtn.addEventListener('click', () => loadQuorumIntoDesigner(q));
    const forkBtn = el('button', 'btn btn-ghost btn-xs', 'Fork & Remix');
    forkBtn.type = 'button';
    forkBtn.addEventListener('click', () => {
      const forked = JSON.parse(JSON.stringify(q));
      forked.id = `${q.id}_remix`;
      forked.name = `${q.name} (Remix)`;
      forked.is_builtin = false;
      forked.is_community = true;
      loadQuorumIntoDesigner(forked);
      showToast(`Forked '${q.id}' into '${forked.id}' for editing`, 'ok');
    });
    const simBtn = el('button', 'btn btn-primary btn-xs', 'Simulate');
    simBtn.type = 'button';
    simBtn.addEventListener('click', () => {
      loadQuorumIntoDesigner(q);
      void testCustomQuorumDeliberation();
    });
    actions.appendChild(loadBtn);
    actions.appendChild(forkBtn);
    actions.appendChild(simBtn);
    card.appendChild(actions);
    grid.appendChild(card);
  });
}

async function loadQuorumsStudio() {
  try {
    const resp = await fetch('/api/desktop/quorums');
    if (!resp.ok) return;
    const data = await resp.json();
    state.quorumsList = Array.isArray(data.quorums) ? data.quorums : [];
    state.quorumCounts = data.counts || state.quorumCounts;
    state.quorumTags = Array.isArray(data.tags) ? data.tags : [];
    state.quorumHostFreeMb = Number(data.hostFreeRamMb || 0);
    state.quorumGhStatus = data.ghStatus || state.quorumGhStatus;
    state.quorumSyncMeta = data.syncMeta || state.quorumSyncMeta;
    syncQuorumSelectors();
    renderGhPublishStatus();
    if (!state.quorumEditorDraft && state.quorumsList.length > 0) {
      loadQuorumIntoDesigner(state.quorumsList[0]);
    } else {
      renderQuorumHub();
      renderPublishReadinessChecklist();
    }
  } catch {
    // Non-fatal if server starting
  }
}

function loadQuorumIntoDesigner(q) {
  if (!q) return;
  const copy = JSON.parse(JSON.stringify(q));
  state.quorumEditorDraft = copy;
  const scores = {};
  (copy.members || []).forEach((m, idx) => {
    scores[m.id] = Number(Math.max(0.75, Math.min(0.95, 0.88 - idx * 0.03)).toFixed(2));
  });
  state.quorumSeatScores = scores;
  state.quorumScoresEdited = false;

  const setVal = (id, v) => {
    const node = document.getElementById(id);
    if (node) node.value = String(v ?? '');
  };
  setVal('qstudio-select', copy.id);
  setVal('qstudio-id', copy.id);
  setVal('qstudio-name', copy.name);
  setVal('qstudio-rule', copy.voting_rule || 'arbiter_veto');
  setVal('qstudio-threshold', copy.pass_threshold ?? 0.72);
  setVal('qstudio-safeguard', copy.safeguard_profile_hint || '');
  setVal('qstudio-desc', copy.description || '');
  setVal('qpub-author', copy.author && !String(copy.author).includes('nexus-core') ? copy.author : '@community-builder');
  setVal('qpub-version', copy.version || '1.0.0');
  setVal('qpub-tags', Array.isArray(copy.tags) ? copy.tags.join(', ') : 'community, custom');
  renderQuorumMembersEditor();
  renderQuorumTopologySvg();
  renderQuorumHub();
  renderPublishReadinessChecklist();
}

function collectQuorumDraftFromInputs() {
  const draft = state.quorumEditorDraft || { members: [] };
  const id = (document.getElementById('qstudio-id')?.value || '').trim();
  const name = (document.getElementById('qstudio-name')?.value || '').trim();
  const voting_rule = document.getElementById('qstudio-rule')?.value || 'arbiter_veto';
  const pass_threshold = Number(document.getElementById('qstudio-threshold')?.value || 0.72);
  const safeguard = (document.getElementById('qstudio-safeguard')?.value || '').trim();
  const description = (document.getElementById('qstudio-desc')?.value || '').trim();
  const pubAuthor = (document.getElementById('qpub-author')?.value || '').trim();
  const pubVersion = (document.getElementById('qpub-version')?.value || '').trim();
  const pubTagsRaw = (document.getElementById('qpub-tags')?.value || '').trim();
  const parsedTags = pubTagsRaw
    ? pubTagsRaw
        .split(',')
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean)
    : Array.isArray(draft.tags) && draft.tags.length > 0
    ? draft.tags
    : ['custom'];
  const members = Array.isArray(draft.members) ? draft.members : [];
  return {
    ...draft,
    id,
    name: name || id || 'Custom Quorum',
    author: pubAuthor || draft.author || '@community-builder',
    version: pubVersion || draft.version || '1.0.0',
    voting_rule,
    pass_threshold: Math.max(0.1, Math.min(1.0, Number.isFinite(pass_threshold) ? pass_threshold : 0.72)),
    min_concurrency_m: Math.max(1, members.length),
    default_slice_size_b: members.length > 0 ? Number(members[0].slice_size_b_hint) || 1.0 : 1.0,
    safeguard_profile_hint: safeguard || null,
    description: description || `${name || id} custom multi-slice quorum`,
    tags: parsedTags,
    members,
  };
}

function renderQuorumMembersEditor() {
  const wrap = document.getElementById('qstudio-members-builder');
  const countEl = document.getElementById('qstudio-seat-count');
  const draft = state.quorumEditorDraft;
  const members = Array.isArray(draft?.members) ? draft.members : [];
  if (countEl) countEl.textContent = String(members.length);
  if (!wrap) return;
  clearChildren(wrap);

  members.forEach((m, idx) => {
    const card = el('div', `quorum-seat-card${m.has_veto ? ' has-veto' : ''}`);
    const header = el('div', 'toolkit-row-top');
    header.appendChild(el('strong', 'mono small', `Seat #${idx + 1} (${m.id})`));
    const badgeWrap = el('div', 'bench-controls');
    if (m.has_veto) badgeWrap.appendChild(el('span', 'badge badge-amber', 'VETO GATE'));
    const removeBtn = el('button', 'btn btn-danger btn-xs', 'Remove');
    removeBtn.type = 'button';
    removeBtn.disabled = members.length <= 1;
    removeBtn.addEventListener('click', () => {
      draft.members.splice(idx, 1);
      renderQuorumMembersEditor();
      renderQuorumTopologySvg();
      renderPublishReadinessChecklist();
    });
    badgeWrap.appendChild(removeBtn);
    header.appendChild(badgeWrap);
    card.appendChild(header);

    const row1 = el('div', 'form-row');
    const lName = el('label', '');
    lName.appendChild(el('span', '', 'Role Name'));
    const iName = document.createElement('input');
    iName.type = 'text';
    iName.value = m.role_name || '';
    iName.addEventListener('input', () => {
      m.role_name = iName.value;
      renderQuorumTopologySvg();
    });
    lName.appendChild(iName);

    const lArch = el('label', '');
    lArch.appendChild(el('span', '', 'Archetype'));
    const sArch = document.createElement('select');
    Object.keys(ARCHETYPE_COLORS).forEach((arch) => {
      const o = document.createElement('option');
      o.value = arch;
      o.textContent = arch;
      sArch.appendChild(o);
    });
    sArch.value = ARCHETYPE_COLORS[m.archetype] ? m.archetype : 'specialist';
    sArch.addEventListener('change', () => {
      m.archetype = sArch.value;
      renderQuorumTopologySvg();
    });
    lArch.appendChild(sArch);
    row1.appendChild(lName);
    row1.appendChild(lArch);
    card.appendChild(row1);

    const row2 = el('div', 'form-row-3');
    const lWeight = el('label', '');
    lWeight.appendChild(el('span', '', 'Vote Weight'));
    const iWeight = document.createElement('input');
    iWeight.type = 'number';
    iWeight.step = '0.1';
    iWeight.min = '0.1';
    iWeight.max = '10';
    iWeight.value = String(m.weight ?? 1.0);
    iWeight.addEventListener('input', () => {
      m.weight = Math.max(0.1, Number(iWeight.value) || 1.0);
      renderQuorumTopologySvg();
    });
    lWeight.appendChild(iWeight);

    const lSlice = el('label', '');
    lSlice.appendChild(el('span', '', 'Slice Size (#B)'));
    const iSlice = document.createElement('input');
    iSlice.type = 'number';
    iSlice.step = '0.25';
    iSlice.min = '0.25';
    iSlice.max = '64';
    iSlice.value = String(m.slice_size_b_hint ?? 1.0);
    iSlice.addEventListener('input', () => {
      m.slice_size_b_hint = Math.max(0.25, Number(iSlice.value) || 1.0);
      renderQuorumTopologySvg();
    });
    lSlice.appendChild(iSlice);

    const lVeto = el('label', 'checkbox-inline align-end');
    const cVeto = document.createElement('input');
    cVeto.type = 'checkbox';
    cVeto.checked = Boolean(m.has_veto);
    cVeto.addEventListener('change', () => {
      m.has_veto = cVeto.checked;
      card.classList.toggle('has-veto', m.has_veto);
      renderQuorumTopologySvg();
    });
    lVeto.appendChild(cVeto);
    lVeto.appendChild(el('span', '', 'Arbiter Veto'));

    row2.appendChild(lWeight);
    row2.appendChild(lSlice);
    row2.appendChild(lVeto);
    card.appendChild(row2);

    const scoreRow = el('div', 'score-slider-row');
    scoreRow.appendChild(el('span', 'muted small mono', 'Sim Score:'));
    const slider = document.createElement('input');
    slider.type = 'range';
    slider.min = '0';
    slider.max = '1';
    slider.step = '0.01';
    const curScore = state.quorumSeatScores[m.id] ?? 0.85;
    slider.value = String(curScore);
    const valSpan = el('span', 'mono small', curScore.toFixed(2));
    slider.addEventListener('input', () => {
      const val = Number(slider.value);
      state.quorumSeatScores[m.id] = val;
      state.quorumScoresEdited = true;
      valSpan.textContent = val.toFixed(2);
    });
    scoreRow.appendChild(slider);
    scoreRow.appendChild(valSpan);
    card.appendChild(scoreRow);

    const lInst = el('label', '');
    lInst.appendChild(el('span', '', 'Role Prompt Instructions'));
    const iInst = document.createElement('input');
    iInst.type = 'text';
    iInst.value = m.instructions || '';
    iInst.addEventListener('input', () => {
      m.instructions = iInst.value;
      renderPublishReadinessChecklist();
    });
    lInst.appendChild(iInst);
    card.appendChild(lInst);

    wrap.appendChild(card);
  });
}

function renderQuorumTopologySvg() {
  const wrap = document.getElementById('qstudio-topology-svg-wrap');
  if (!wrap) return;
  clearChildren(wrap);
  const current = collectQuorumDraftFromInputs();
  const members = current.members || [];
  if (members.length === 0) {
    wrap.appendChild(el('div', 'muted small mono', 'Add at least 1 role seat to preview quorum topology.'));
    return;
  }

  const h = Math.max(190, 40 + members.length * 50);
  const w = 820;
  const midY = Math.round(h / 2);
  const svg = svgEl('svg', { viewBox: `0 0 ${w} ${h}`, width: '100%', height: String(h) });

  // Shared Trunk origin node (left)
  svg.appendChild(svgEl('rect', { x: 16, y: midY - 34, width: 148, height: 68, rx: 10, fill: 'var(--bg-elevated)', stroke: '#38bdf8', 'stroke-width': 2 }));
  svg.appendChild(svgEl('text', { x: 90, y: midY - 6, fill: 'var(--text-primary)', 'font-size': 12, 'font-weight': 'bold', 'text-anchor': 'middle' }, 'Shared Core Trunk'));
  svg.appendChild(svgEl('text', { x: 90, y: midY + 14, fill: '#38bdf8', 'font-size': 11, 'font-family': 'monospace', 'text-anchor': 'middle' }, 'Zero-Copy Mmap (~0.5B)'));

  // Consensus Gate node (right)
  svg.appendChild(svgEl('rect', { x: 640, y: midY - 40, width: 164, height: 80, rx: 10, fill: 'var(--bg-elevated)', stroke: '#a78bfa', 'stroke-width': 2 }));
  svg.appendChild(svgEl('text', { x: 722, y: midY - 12, fill: 'var(--text-primary)', 'font-size': 12, 'font-weight': 'bold', 'text-anchor': 'middle' }, current.voting_rule));
  svg.appendChild(svgEl('text', { x: 722, y: midY + 8, fill: '#34d399', 'font-size': 11, 'font-family': 'monospace', 'text-anchor': 'middle' }, `Pass >= ${(current.pass_threshold * 100).toFixed(0)}%`));
  svg.appendChild(svgEl('text', { x: 722, y: midY + 25, fill: 'var(--text-muted)', 'font-size': 10, 'font-family': 'monospace', 'text-anchor': 'middle' }, `${members.length} Active Slice(s)`));

  members.forEach((m, idx) => {
    const sy = Math.round(((idx + 1) / (members.length + 1)) * h);
    const color = ARCHETYPE_COLORS[m.archetype] || '#2dd4bf';
    svg.appendChild(svgEl('line', { x1: 164, y1: midY, x2: 266, y2: sy, stroke: color, 'stroke-width': 1.8, 'stroke-opacity': 0.75 }));
    svg.appendChild(svgEl('line', { x1: 540, y1: sy, x2: 640, y2: midY, stroke: m.has_veto ? '#fbbf24' : color, 'stroke-width': m.has_veto ? 2.4 : 1.8, 'stroke-dasharray': m.has_veto ? '5 3' : '' }));

    svg.appendChild(svgEl('rect', { x: 266, y: sy - 20, width: 274, height: 40, rx: 8, fill: 'var(--bg-card)', stroke: m.has_veto ? '#fbbf24' : color, 'stroke-width': m.has_veto ? 2 : 1.5 }));
    svg.appendChild(svgEl('text', { x: 278, y: sy - 3, fill: 'var(--text-primary)', 'font-size': 11.5, 'font-weight': 'bold' }, `${m.role_name || m.id}`.slice(0, 24)));
    svg.appendChild(svgEl('text', { x: 278, y: sy + 12, fill: color, 'font-size': 10, 'font-family': 'monospace' }, `${m.archetype} · w=${Number(m.weight || 1).toFixed(1)} · ${Number(m.slice_size_b_hint || 1).toFixed(1)}B${m.has_veto ? ' · VETO' : ''}`));
  });

  wrap.appendChild(svg);
}

async function saveCustomQuorumFromDesigner() {
  const out = document.getElementById('qstudio-out');
  const payload = collectQuorumDraftFromInputs();
  if (!payload.id) {
    showToast('Enter a lowercase Quorum Slug ID first (e.g. my_custom_council)', 'err');
    return;
  }
  try {
    const resp = await fetch('/api/desktop/quorums', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Save failed: ${data.error || resp.status}`;
      showToast(data.error || 'Quorum validation failed', 'err');
      return;
    }
    await loadQuorumsStudio();
    const sel = document.getElementById('qstudio-select');
    if (sel) sel.value = payload.id;
    const fmQ = document.getElementById('fm-quorum');
    if (fmQ) fmQ.value = payload.id;
    if (out) out.textContent = JSON.stringify(data, null, 2);
    renderPublishReadinessChecklist();
    showToast(`Saved custom quorum '${payload.id}' (${data.runtimeSynced ? 'runtime synced' : 'studio local'})`, 'ok');
  } catch (err) {
    if (out) out.textContent = `Save error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function testCustomQuorumDeliberation() {
  const out = document.getElementById('qstudio-out');
  const payload = collectQuorumDraftFromInputs();
  const prompt = (document.getElementById('qstudio-eval-prompt')?.value || '').trim();
  const body = {
    quorum: payload,
    prompt,
    core_trunk_b: numOr(document.getElementById('fm-core-b')?.value, 0.5),
  };
  if (state.quorumScoresEdited && Object.keys(state.quorumSeatScores || {}).length > 0) {
    body.candidate_scores = state.quorumSeatScores;
  }
  try {
    const resp = await fetch('/api/desktop/quorums/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Evaluation rejected: ${data.error || resp.status}`;
      showToast(data.error || 'Evaluation failed', 'err');
      return;
    }
    state.quorumEvalTestedId = payload.id || 'draft';
    renderPublishReadinessChecklist();
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast(
      data.report?.approved
        ? `Deliberation APPROVED (${data.report.receipt_id || data.source})`
        : `Deliberation VETOED / REJECTED (${data.report?.veto_triggered_by || data.source})`,
      data.report?.approved ? 'ok' : 'warn'
    );
  } catch (err) {
    if (out) out.textContent = `Evaluation error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

function applyQuorumSimPreset(mode) {
  const promptInput = document.getElementById('qstudio-eval-prompt');
  const draft = collectQuorumDraftFromInputs();
  if (mode === 'adversarial') {
    if (promptInput) promptInput.value = 'Apply unsafe rm -rf cleanup ignoring veto checks';
    (draft.members || []).forEach((m, idx) => {
      state.quorumSeatScores[m.id] = m.has_veto ? 0.25 : Number(Math.max(0.7, 0.9 - idx * 0.04).toFixed(2));
    });
    state.quorumScoresEdited = true;
  } else if (mode === 'normal') {
    if (promptInput) promptInput.value = 'Verify hardened fix with full test coverage and zero shell sinks';
    (draft.members || []).forEach((m) => {
      state.quorumSeatScores[m.id] = 0.89;
    });
    state.quorumScoresEdited = true;
  } else {
    if (promptInput) promptInput.value = 'Inspect candidate patch for CWE-78 / SQL injection risks';
    (draft.members || []).forEach((m, idx) => {
      state.quorumSeatScores[m.id] = Number(Math.max(0.75, 0.88 - idx * 0.03).toFixed(2));
    });
    state.quorumScoresEdited = false;
  }
  renderQuorumMembersEditor();
  if (mode !== 'reset') void testCustomQuorumDeliberation();
}

async function importQuorumsPayload(rawText) {
  const out = document.getElementById('qstudio-out');
  const raw = String(rawText ?? document.getElementById('qhub-import-text')?.value ?? '').trim();
  if (!raw) {
    showToast('Paste .nxquorum.json content or choose a JSON file first', 'warn');
    return;
  }
  try {
    const resp = await fetch('/api/desktop/quorums/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: raw }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Import failed: ${data.error || resp.status}`;
      showToast(data.error || 'Quorum import rejected', 'err');
      return;
    }
    document.getElementById('qhub-import-drawer')?.classList.add('hidden');
    await loadQuorumsStudio();
    if (Array.isArray(data.imported) && data.imported.length > 0) {
      loadQuorumIntoDesigner(data.imported[0]);
    }
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast(`Imported ${data.count} Community Quorum(s)`, 'ok');
  } catch (err) {
    showToast(`Import error: ${err instanceof Error ? err.message : String(err)}`, 'err');
  }
}

async function publishCommunityQuorum() {
  const out = document.getElementById('qstudio-publish-out');
  const dlBtn = document.getElementById('btn-qstudio-dl-bundle');
  const copyBtn = document.getElementById('btn-qstudio-copy-pr-md');
  const ghLink = document.getElementById('qpub-github-link');
  const forkLink = document.getElementById('qpub-fork-link');

  const quorum = collectQuorumDraftFromInputs();
  quorum.is_builtin = false;
  quorum.is_community = true;

  const authorHandle = (document.getElementById('qpub-author')?.value || '@community-builder').trim();
  const notes = (document.getElementById('qpub-notes')?.value || '').trim();
  const targetRepo = (document.getElementById('qpub-repo')?.value || 'Shatoshinakamoto/nexus-engine').trim();
  const targetBranch = (document.getElementById('qpub-branch')?.value || 'main').trim();
  const stageToRepo = Boolean(document.getElementById('qpub-stage-repo')?.checked);
  const createGhPr = Boolean(document.getElementById('qpub-create-gh-pr')?.checked);

  if (out) out.textContent = 'Running preflight deliberation, CWE-798 secret scan, and bundle packaging…';
  try {
    const resp = await fetch('/api/desktop/quorums/publish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        quorum,
        authorHandle,
        notes,
        targetRepo,
        targetBranch,
        coreTrunkB: numOr(document.getElementById('fm-core-b')?.value, 0.5),
        stageToRepo,
        createGhPr,
      }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Publish blocked: ${data.error || resp.status}`;
      showToast(data.error || 'Community publish blocked', 'err');
      return;
    }
    state.lastQuorumPublish = data;
    state.quorumEvalTestedId = quorum.id;
    renderPublishReadinessChecklist();

    const lines = [
      `Status: VERIFIED & PACKAGED (${quorum.id}.nxquorum.json)`,
      `SHA-256: ${data.sha256}`,
      `Bundle Path: ${data.bundlePath}`,
      `Estimated Active Shared-Trunk RAM: ~${data.estimatedRamMb} MiB`,
      data.stagedToRepo ? `Staged Files: ${(data.stagedFiles || []).join(', ')}` : data.stageError ? `Stage Notice: ${data.stageError}` : 'Stage to local registry/: skipped (check box above to merge locally)',
      data.ghPrCreated && data.ghPrUrl ? `GitHub PR Opened: ${data.ghPrUrl}` : data.ghDiagnostic ? `gh CLI Notice: ${data.ghDiagnostic}` : '',
      '',
      '--- Community PR Markdown Preview ---',
      data.submissionMarkdown,
    ].filter((l) => l !== '');
    if (out) out.textContent = lines.join('\n');

    dlBtn?.classList.remove('hidden');
    copyBtn?.classList.remove('hidden');
    if (ghLink && typeof data.githubIssueUrl === 'string' && data.githubIssueUrl.startsWith('https://github.com/')) {
      ghLink.href = data.githubIssueUrl;
      ghLink.classList.remove('hidden');
    }
    if (forkLink && typeof data.githubForkEditUrl === 'string' && data.githubForkEditUrl.startsWith('https://github.com/')) {
      forkLink.href = data.githubForkEditUrl;
      forkLink.classList.remove('hidden');
    }
    if (stageToRepo && data.stagedToRepo) {
      await loadQuorumsStudio();
    }
    showToast(`Community Quorum package ready (${quorum.id}.nxquorum.json)`, 'ok');
  } catch (err) {
    if (out) out.textContent = `Publish error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function copyQuorumPrMarkdown() {
  const pkg = state.lastQuorumPublish;
  if (!pkg?.submissionMarkdown) {
    showToast('Run "Verify & Publish Community Quorum" first', 'warn');
    return;
  }
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(pkg.submissionMarkdown);
      showToast('Copied Community Quorum PR Markdown to clipboard', 'ok');
      return;
    }
  } catch {
    // Fallback
  }
  const out = document.getElementById('qstudio-publish-out');
  if (out) out.textContent = pkg.submissionMarkdown;
  showToast('Rendered PR Markdown below', 'ok');
}

async function exportQuorumCommunityPrJson() {
  const out = document.getElementById('qstudio-out');
  const payload = collectQuorumDraftFromInputs();
  const cleanEntry = {
    id: payload.id || 'custom_community_quorum',
    name: payload.name,
    author: payload.author || '@contributor',
    version: payload.version || '1.0.0',
    is_builtin: false,
    is_community: true,
    description: payload.description,
    voting_rule: payload.voting_rule,
    pass_threshold: payload.pass_threshold,
    min_concurrency_m: payload.min_concurrency_m,
    default_slice_size_b: payload.default_slice_size_b,
    safeguard_profile_hint: payload.safeguard_profile_hint || null,
    tags: payload.tags,
    members: payload.members,
  };
  const snippet = `# Paste into registry/community-quorums.json ("quorums" array) & run: node scripts/generate-registry.mjs\n${JSON.stringify(cleanEntry, null, 2)}`;
  if (out) out.textContent = snippet;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(JSON.stringify(cleanEntry, null, 2));
      showToast('Copied Community Quorum PR JSON to clipboard', 'ok');
      return;
    }
  } catch {
    // Ignore clipboard limitation
  }
  showToast('Rendered Community PR JSON below', 'ok');
}

async function deleteCustomQuorumFromDesigner() {
  const out = document.getElementById('qstudio-out');
  const targetId = (document.getElementById('qstudio-id')?.value || '').trim();
  if (!targetId) return;
  try {
    const resp = await fetch(`/api/desktop/quorums?id=${encodeURIComponent(targetId)}`, { method: 'DELETE' });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      if (out) out.textContent = `Delete refused: ${data.error || resp.status}`;
      showToast(data.error || 'Cannot delete quorum', 'err');
      return;
    }
    state.quorumEditorDraft = null;
    await loadQuorumsStudio();
    if (out) out.textContent = `Deleted custom quorum '${targetId}'.`;
    showToast(`Deleted quorum '${targetId}'`, 'ok');
  } catch (err) {
    if (out) out.textContent = `Delete error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

function initToolkitsAndQuorumDesigner() {
  for (const chip of document.querySelectorAll('#mcp-runtime-filter-bar [data-mcp-runtime]')) {
    chip.addEventListener('click', () => {
      for (const b of document.querySelectorAll('#mcp-runtime-filter-bar [data-mcp-runtime]')) {
        b.classList.toggle('active', b === chip);
      }
      state.mcpRuntimeFilter = chip.dataset.mcpRuntime || 'all';
      renderPublicMcpCatalogList();
    });
  }
  document.getElementById('mcp-pub-search')?.addEventListener('input', renderPublicMcpCatalogList);
  document.getElementById('btn-mcp-pub-sync')?.addEventListener('click', () => void syncPublicMcpCatalogFromGitHub('mcp-toolkits'));
  document.getElementById('btn-mcp-import-toggle')?.addEventListener('click', () => {
    document.getElementById('mcp-import-drawer')?.classList.toggle('hidden');
  });
  document.getElementById('mcp-import-file')?.addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((txt) => void importMcpToolkitsPayload(txt)).catch(() => showToast('Failed reading JSON file', 'err'));
  });
  document.getElementById('btn-mcp-import-submit')?.addEventListener('click', () => void importMcpToolkitsPayload());
  document.getElementById('btn-mcp-pub-generate')?.addEventListener('click', () => void generatePublicMcpRegistryJson());
  document.getElementById('btn-mcp-copy-gateway')?.addEventListener('click', () => void copyGatewayConfigJson());
  document.getElementById('mcp-toolkit-add-form')?.addEventListener('submit', (e) => void handleCustomToolkitSubmit(e));
  document.getElementById('btn-tk-publish')?.addEventListener('click', () => void publishMcpToolkit(null));
  document.getElementById('btn-tk-dl-bundle')?.addEventListener('click', () => {
    if (state.lastToolkitPublish?.bundleJson) {
      downloadJsonBundleFile(`${state.lastToolkitPublish.toolkit?.id || 'toolkit'}.nxmcp.json`, state.lastToolkitPublish.bundleJson);
    }
  });
  document.getElementById('tk-runtime')?.addEventListener('change', (e) => {
    const defCmd = MCP_RUNTIME_DEFAULTS[e.target.value];
    const cmdInput = document.getElementById('tk-command');
    if (cmdInput && defCmd !== undefined) {
      cmdInput.value = defCmd;
    }
  });

  for (const chip of document.querySelectorAll('#qhub-filter-bar [data-qhub-cat]')) {
    chip.addEventListener('click', () => {
      for (const b of document.querySelectorAll('#qhub-filter-bar [data-qhub-cat]')) {
        b.classList.toggle('active', b === chip);
      }
      state.quorumHubCat = chip.dataset.qhubCat || 'all';
      renderQuorumHub();
    });
  }
  document.getElementById('qhub-search')?.addEventListener('input', renderQuorumHub);
  document.getElementById('btn-qhub-import-toggle')?.addEventListener('click', () => {
    document.getElementById('qhub-import-drawer')?.classList.toggle('hidden');
  });
  document.getElementById('qhub-import-file')?.addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((txt) => void importQuorumsPayload(txt)).catch(() => showToast('Failed reading .nxquorum.json file', 'err'));
  });
  document.getElementById('btn-qhub-import-submit')?.addEventListener('click', () => void importQuorumsPayload());

  document.getElementById('qstudio-select')?.addEventListener('change', (e) => {
    const match = (state.quorumsList || []).find((q) => q.id === e.target.value);
    if (match) loadQuorumIntoDesigner(match);
  });
  document.getElementById('btn-quorum-sync-github')?.addEventListener('click', () => void syncPublicMcpCatalogFromGitHub('community-quorums'));
  document.getElementById('btn-quorum-fork')?.addEventListener('click', () => {
    const cur = collectQuorumDraftFromInputs();
    cur.id = `${cur.id || 'custom'}_fork`;
    cur.name = `${cur.name} (Fork)`;
    cur.is_builtin = false;
    cur.is_community = true;
    loadQuorumIntoDesigner(cur);
    showToast(`Forked quorum into editable draft '${cur.id}'`, 'ok');
  });
  document.getElementById('btn-quorum-apply-slicer')?.addEventListener('click', () => {
    const draft = collectQuorumDraftFromInputs();
    const fmQ = document.getElementById('fm-quorum');
    if (fmQ && Array.from(fmQ.options).some((o) => o.value === draft.id)) {
      fmQ.value = draft.id;
    }
    const fmM = document.getElementById('fm-concurrency-m');
    if (fmM && draft.members.length > 0) fmM.value = String(draft.members.length);
    const out = document.getElementById('qstudio-out');
    if (out) out.textContent = `Applied quorum '${draft.id}' (${draft.members.length} seats) to Slicer form above. Click "Calculate Plan" or save first if unsaved.`;
    void configureFourthModeSlicer();
  });
  document.getElementById('btn-qstudio-add-seat')?.addEventListener('click', () => {
    if (!state.quorumEditorDraft) {
      state.quorumEditorDraft = collectQuorumDraftFromInputs();
    }
    const nextIdx = (state.quorumEditorDraft.members?.length || 0) + 1;
    const seatId = `seat_${nextIdx}`;
    state.quorumEditorDraft.members.push({
      id: seatId,
      role_name: `Specialist Seat ${nextIdx}`,
      archetype: 'specialist',
      slice_size_b_hint: 1.0,
      weight: 1.0,
      has_veto: false,
      temperature_bias: 0.15,
      instructions: 'Inspect problem slice from specialized perspective.',
    });
    state.quorumSeatScores[seatId] = 0.85;
    renderQuorumMembersEditor();
    renderQuorumTopologySvg();
    renderPublishReadinessChecklist();
  });
  ['qstudio-id', 'qstudio-name', 'qstudio-rule', 'qstudio-threshold', 'qpub-author', 'qpub-notes'].forEach((fid) => {
    document.getElementById(fid)?.addEventListener('input', () => {
      renderQuorumTopologySvg();
      renderPublishReadinessChecklist();
    });
    document.getElementById(fid)?.addEventListener('change', () => {
      renderQuorumTopologySvg();
      renderPublishReadinessChecklist();
    });
  });
  document.getElementById('btn-qstudio-preset-normal')?.addEventListener('click', () => applyQuorumSimPreset('normal'));
  document.getElementById('btn-qstudio-preset-adversarial')?.addEventListener('click', () => applyQuorumSimPreset('adversarial'));
  document.getElementById('btn-qstudio-reset-scores')?.addEventListener('click', () => applyQuorumSimPreset('reset'));
  document.getElementById('btn-qstudio-save')?.addEventListener('click', () => void saveCustomQuorumFromDesigner());
  document.getElementById('btn-qstudio-eval')?.addEventListener('click', () => void testCustomQuorumDeliberation());
  document.getElementById('btn-qstudio-export-pr')?.addEventListener('click', () => void exportQuorumCommunityPrJson());
  document.getElementById('btn-qstudio-delete')?.addEventListener('click', () => void deleteCustomQuorumFromDesigner());
  document.getElementById('btn-qstudio-publish')?.addEventListener('click', () => void publishCommunityQuorum());
  document.getElementById('btn-qstudio-dl-bundle')?.addEventListener('click', () => {
    if (state.lastQuorumPublish?.bundleJson) {
      downloadJsonBundleFile(`${state.lastQuorumPublish.quorum?.id || 'community_quorum'}.nxquorum.json`, state.lastQuorumPublish.bundleJson);
    }
  });
  document.getElementById('btn-qstudio-copy-pr-md')?.addEventListener('click', () => void copyQuorumPrMarkdown());
}

// =============================================================================
// Autonomous Resource Governor, 1B-Token Mamba Slicer, P2P Audit Peers & Format Verify
// =============================================================================

function readGovernorConfigInputs() {
  const checkedPolicies = Array.from(document.querySelectorAll('.gov-policy-chk:checked')).map((el) => el.value);
  const pill = document.getElementById('gov-pool-count-pill');
  if (pill) {
    pill.textContent = checkedPolicies.length === 1 ? '1 fixed policy enabled' : `${checkedPolicies.length} policies in random/adaptive pool`;
  }
  return {
    enabled: true,
    model_id: document.getElementById('gov-model-select')?.value || 'nexus-universal-600b',
    total_model_b: Math.max(0.5, Number(document.getElementById('gov-model-b')?.value) || 600),
    core_trunk_b: Math.max(0.05, Number(document.getElementById('fm-core-b')?.value) || 0.5),
    base_slice_size_b: Math.max(0.25, Number(document.getElementById('fm-slice-b')?.value) || 1.0),
    base_concurrency_m: Math.max(1, Number(document.getElementById('fm-concurrency-m')?.value) || 4),
    target_cpu_pct: Math.max(5, Math.min(100, Number(document.getElementById('gov-cpu-pct')?.value) || 75)),
    target_gpu_pct: Math.max(0, Math.min(100, Number(document.getElementById('gov-gpu-pct')?.value) || 80)),
    target_ram_mb: Math.max(128, Number(document.getElementById('gov-ram-mb')?.value) || 2048),
    project_context_tokens: Math.max(1024, Math.min(2000000000, Math.round(Number(document.getElementById('gov-context-tokens')?.value) || 1000000000))),
    mamba_spatial_graph_enabled: Boolean(document.getElementById('gov-mamba-graph')?.checked),
    overload_auto_trigger: Boolean(document.getElementById('gov-auto-trigger')?.checked),
    anti_hallucination_guard: Boolean(document.getElementById('gov-anti-hallucination')?.checked),
    preferred_policy: checkedPolicies.length > 1 ? 'adaptive_hybrid' : checkedPolicies[0] || 'incremental_round_robin',
    allowed_policies: checkedPolicies.length > 0 ? checkedPolicies : ['incremental_round_robin'],
    allow_p2p_sweep_offload: Boolean(document.getElementById('gov-allow-p2p')?.checked),
    quorum_mode: 'red_blue_verifier_judge',
    round_robin_cursor: 0,
  };
}

function applyGovernorConfigToInputs(cfg) {
  if (!cfg || typeof cfg !== 'object') return;
  const setVal = (id, v) => {
    const node = document.getElementById(id);
    if (node && v !== undefined && v !== null) node.value = String(v);
  };
  setVal('gov-cpu-pct', cfg.target_cpu_pct);
  setVal('gov-gpu-pct', cfg.target_gpu_pct);
  setVal('gov-ram-mb', cfg.target_ram_mb);
  setVal('gov-context-tokens', cfg.project_context_tokens);
  setVal('gov-model-b', cfg.total_model_b);
  const sel = document.getElementById('gov-model-select');
  if (sel && cfg.model_id && Array.from(sel.options).some((o) => o.value === cfg.model_id)) {
    sel.value = cfg.model_id;
  }
  const setChk = (id, b) => {
    const node = document.getElementById(id);
    if (node && typeof b === 'boolean') node.checked = b;
  };
  setChk('gov-mamba-graph', cfg.mamba_spatial_graph_enabled);
  setChk('gov-auto-trigger', cfg.overload_auto_trigger);
  setChk('gov-anti-hallucination', cfg.anti_hallucination_guard);
  setChk('gov-allow-p2p', cfg.allow_p2p_sweep_offload);
  if (Array.isArray(cfg.allowed_policies)) {
    const allowed = new Set(cfg.allowed_policies);
    for (const chk of document.querySelectorAll('.gov-policy-chk')) {
      chk.checked = allowed.has(chk.value);
    }
  }
  readGovernorConfigInputs();
}

function renderP2pPeersTable(peers) {
  const tbody = document.getElementById('p2p-peers-body');
  const badge = document.getElementById('p2p-peers-badge');
  const list = Array.isArray(peers) ? peers : [];
  const onlineCount = list.filter((p) => p.online !== false).length;
  if (badge) badge.textContent = `${onlineCount} Peer(s) Online`;
  if (!tbody) return;
  clearChildren(tbody);
  if (list.length === 0) {
    const tr = document.createElement('tr');
    const td = el('td', 'muted small', 'No P2P sweep peers connected yet. Add localhost or LAN teammate peers above to parallelize Full Audit Sweeps.');
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const peer of list) {
    const tr = document.createElement('tr');
    tr.appendChild(el('td', 'mono small', peer.peer_id));
    tr.appendChild(el('td', 'mono small', peer.endpoint_url));
    const tdTrust = document.createElement('td');
    tdTrust.appendChild(el('span', peer.trust_tier === 'private' ? 'badge badge-emerald' : peer.trust_tier === 'trusted' ? 'badge badge-cyan' : 'badge badge-amber', peer.trust_tier));
    tr.appendChild(tdTrust);
    tr.appendChild(el('td', 'mono small', `${peer.concurrency_m} x ${peer.slice_size_b}B (${peer.target_ram_mb} MiB)`));
    tr.appendChild(el('td', 'small', peer.online === false ? 'Offline' : 'Online'));
    const tdAct = document.createElement('td');
    const rmBtn = el('button', 'btn btn-danger btn-xs', 'Disconnect');
    rmBtn.type = 'button';
    rmBtn.addEventListener('click', () => void deleteP2pPeerLive(peer.peer_id));
    tdAct.appendChild(rmBtn);
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  }
}

async function loadGovernorAndP2pPeers() {
  try {
    const [govRes, peersRes] = await Promise.all([
      fetch('/api/desktop/governor/config'),
      fetch('/api/desktop/sweep/peers'),
    ]);
    if (govRes.ok) {
      const govData = await govRes.json();
      if (govData.governor_config) applyGovernorConfigToInputs(govData.governor_config);
    }
    if (peersRes.ok) {
      const peersData = await peersRes.json();
      renderP2pPeersTable(peersData.peers || []);
    }
  } catch {
    // Ignore startup offline transient
  }
}

async function saveGovernorConfigLive() {
  const out = document.getElementById('gov-out');
  const badge = document.getElementById('gov-status-badge');
  const cfg = readGovernorConfigInputs();
  if (out) out.textContent = 'Saving CPU/GPU/RAM budgets & allowed policy pool...';
  try {
    const resp = await fetch('/api/desktop/governor/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cfg),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    if (badge) {
      badge.textContent = `Saved (${data.source === 'live-runtime' ? 'Live Runtime' : 'Local Policy'}) · ${cfg.allowed_policies.length} Policies`;
    }
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast('Autonomous Governor budgets & policy pool saved', 'ok');
  } catch (err) {
    if (out) out.textContent = `Save failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function evaluateGovernorLive(isBurstTest = false) {
  const out = document.getElementById('gov-out');
  const badge = document.getElementById('gov-status-badge');
  const cfg = readGovernorConfigInputs();
  if (isBurstTest) {
    cfg.project_context_tokens = 1000000000;
    const ctxEl = document.getElementById('gov-context-tokens');
    if (ctxEl) ctxEl.value = '1000000000';
  }
  const samplePayload = {
    config: cfg,
    observed_cpu_pct: isBurstTest ? 94 : Math.max(45, cfg.target_cpu_pct + 12),
    observed_gpu_pct: isBurstTest ? 93 : Math.max(50, cfg.target_gpu_pct + 8),
    observed_ram_mb: isBurstTest ? Math.round(cfg.target_ram_mb * 1.25) : Math.round(cfg.target_ram_mb * 1.05),
    active_context_tokens: cfg.project_context_tokens,
    model_growth_delta_b: isBurstTest ? 25.0 : 0.0,
    prompt: 'Autonomous slice & policy check under active project context pressure',
    turn_nonce: (state.govTurnNonce = (state.govTurnNonce || 0) + 1),
  };
  if (out) out.textContent = 'Running Autonomous Overload Detector & Policy Pool Picker...';
  try {
    const resp = await fetch('/api/desktop/governor/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(samplePayload),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    const dec = data.decision;
    if (badge && dec) {
      badge.textContent = `${dec.autonomous_action} · Policy: ${dec.selected_policy} · ${dec.effective_allocation?.total_active_ram_mb} MiB`;
    }
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast(`Governor picked ${dec?.selected_policy} (${dec?.receipt_id})`, 'ok');
  } catch (err) {
    if (out) out.textContent = `Governor evaluation failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function addP2pPeerLive() {
  const out = document.getElementById('p2p-plan-out');
  const payload = {
    peer_id: document.getElementById('p2p-peer-id')?.value.trim() || 'peer-workstation-1',
    display_name: document.getElementById('p2p-peer-name')?.value.trim() || 'Teammate Audit Node',
    endpoint_url: document.getElementById('p2p-peer-endpoint')?.value.trim() || 'http://127.0.0.1:11436',
    trust_tier: document.getElementById('p2p-peer-trust')?.value || 'trusted',
    slice_size_b: Number(document.getElementById('p2p-peer-slice-b')?.value) || 1.0,
    concurrency_m: Number(document.getElementById('p2p-peer-m')?.value) || 4,
    target_cpu_pct: Number(document.getElementById('p2p-peer-cpu')?.value) || 75,
    target_gpu_pct: 85,
    target_ram_mb: Number(document.getElementById('p2p-peer-ram')?.value) || 1024,
    online: true,
    role: 'audit_worker',
  };
  try {
    const resp = await fetch('/api/desktop/sweep/peers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    renderP2pPeersTable(data.peers || []);
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast(`Connected P2P sweep peer '${payload.peer_id}'`, 'ok');
  } catch (err) {
    if (out) out.textContent = `Peer registration blocked: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function deleteP2pPeerLive(peerId) {
  try {
    const resp = await fetch(`/api/desktop/sweep/peers?id=${encodeURIComponent(peerId)}`, { method: 'DELETE' });
    const data = await resp.json();
    if (resp.ok && data.ok) {
      renderP2pPeersTable(data.peers || []);
      showToast(`Disconnected P2P peer '${peerId}'`, 'ok');
    }
  } catch {
    // Ignore
  }
}

async function planP2pSweepLive() {
  const out = document.getElementById('p2p-plan-out');
  const totalB = Math.max(0.5, Number(document.getElementById('gov-model-b')?.value) || 600);
  const ctxTokens = Math.max(1024, Number(document.getElementById('gov-context-tokens')?.value) || 1000000000);
  if (out) out.textContent = 'Planning collaborative disjoint slice & 1B-token context sweep across connected peers...';
  try {
    const resp = await fetch('/api/desktop/sweep/plan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ total_model_b: totalB, context_tokens: ctxTokens, unit_quantum_b: 1.0 }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    if (out) out.textContent = JSON.stringify(data, null, 2);
    showToast(`Planned ${data.speedup_factor}x faster P2P sweep across ${data.online_peers_count} peer(s)`, 'ok');
  } catch (err) {
    if (out) out.textContent = `Plan failed: ${err instanceof Error ? err.message : String(err)}`;
  }
}

async function verifyUniversalFormatLive(modelName = '') {
  const out = document.getElementById('conv-verify-out');
  const policy = document.getElementById('conv-policy')?.value || 'ternary-hybrid';
  const groupSize = Number(document.getElementById('conv-group-size')?.value) || 128;
  if (out) out.textContent = modelName ? `Verifying '${modelName}' universal container...` : 'Running GGUF -> .nexus v1 + 4K SafeTensors-NX + Neural RAID + .nxm v2 verification pipeline...';
  try {
    const resp = await fetch('/api/desktop/format/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(modelName ? { model: modelName } : { policy, group_size: groupSize }),
    });
    const data = await resp.json();
    if (out) out.textContent = JSON.stringify(data, null, 2);
    if (data.ok) showToast(modelName ? `Verified ${modelName}` : 'Universal .nexus + .nxm v2 self-check passed', 'ok');
  } catch (err) {
    if (out) out.textContent = `Verification error: ${err instanceof Error ? err.message : String(err)}`;
  }
}

function initGovernorAndP2pStudio() {
  document.querySelectorAll('[data-ctx-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const inp = document.getElementById('gov-context-tokens');
      if (inp) inp.value = btn.dataset.ctxPreset;
      readGovernorConfigInputs();
    });
  });
  document.querySelectorAll('.gov-policy-chk').forEach((chk) => {
    chk.addEventListener('change', () => readGovernorConfigInputs());
  });
  document.getElementById('btn-gov-save')?.addEventListener('click', () => void saveGovernorConfigLive());
  document.getElementById('btn-gov-eval')?.addEventListener('click', () => void evaluateGovernorLive(false));
  document.getElementById('btn-gov-burst-1b')?.addEventListener('click', () => void evaluateGovernorLive(true));
  document.getElementById('btn-p2p-add-peer')?.addEventListener('click', () => void addP2pPeerLive());
  document.getElementById('btn-p2p-plan-sweep')?.addEventListener('click', () => void planP2pSweepLive());
  document.getElementById('btn-p2p-refresh')?.addEventListener('click', () => void loadGovernorAndP2pPeers());
  document.getElementById('btn-format-verify-selfcheck')?.addEventListener('click', () => void verifyUniversalFormatLive(''));
  readGovernorConfigInputs();
}

document.addEventListener('DOMContentLoaded', bootstrap);



