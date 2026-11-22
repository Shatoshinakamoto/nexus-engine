// =============================================================================
// File: packages/nexus-desktop/public/app.js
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
  lastDiagnostics: null,
  healthPollTimer: null,
  healthPollIntervalMs: 15000,
  cmdkOpen: false,
  cmdkIndex: 0,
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
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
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
  const buttons = document.querySelectorAll('.nav-tab');
  for (const btn of buttons) {
    btn.addEventListener('click', () => {
      activateStudioTab(btn.dataset.tab);
    });
  }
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
    updateOnboardingChecklist();
  } catch {
    // Keep last known pill state on transient error
  }
}

// =============================================================================
// Tab 1: Chat Studio (SSE Streaming + Vision Airlock + Telemetry)
// =============================================================================

function renderChatMessages() {
  const container = document.getElementById('chat-messages');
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

  for (const msg of state.messages) {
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
        const thumb = document.createElement('img');
        thumb.className = 'msg-thumb';
        thumb.alt = img.name;
        // SECURITY: Only render verified image data URLs created from allowed MIME types (CWE-79).
        if (img.dataUrl.startsWith('data:image/')) {
          thumb.src = img.dataUrl;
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
        figure.appendChild(thumb);
        figure.appendChild(info);
        imgWrap.appendChild(figure);
      }
      bubble.appendChild(imgWrap);
    }

    const body = el('p', 'msg-body', msg.text);
    bubble.appendChild(body);
    container.appendChild(bubble);
  }

  container.scrollTop = container.scrollHeight;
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
  for (const file of Array.from(fileList)) {
    // SECURITY: Restrict Vision attachments strictly to safe image MIME allow-list (CWE-434).
    if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
      continue;
    }
    if (file.size > 10 * 1024 * 1024) {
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
  renderSessionSelector();
  updateTelemetry({ visionDeduped: sess.dedupedImageCount });
  renderChatMessages();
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
  if (tokensSavedDisplay !== undefined) {
    document.getElementById('tel-saved').textContent = tokensSavedDisplay;
  } else if (tokensSavedPct !== undefined) {
    document.getElementById('tel-saved').textContent = tokensSavedPct !== null ? `${tokensSavedPct}%` : '--';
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
}

async function sendChatMessage(event) {
  event.preventDefault();
  const inputEl = document.getElementById('chat-input');
  const text = inputEl.value.trim();
  if (!text && state.pendingImages.length === 0) return;

  const backend = document.getElementById('chat-backend').value;
  if (backend === 'runtime' && state.pendingImages.length > 0) {
    showToast('Native .nexus Runtime supports text prompts only; switch Backend to NEXUS Proxy (:11435) for Vision Airlock images.', 'err');
    return;
  }

  const overrideModel = document.getElementById('chat-model-override').value.trim();
  const selectedModel = overrideModel || document.getElementById('chat-model-select').value || 'llama3.2:latest';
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
  };
  state.messages.push(assistantMsg);
  renderChatMessages();

  const systemPrompt = (document.getElementById('chat-system-prompt')?.value || '').trim();
  const apiMessages = [];
  if (systemPrompt) {
    apiMessages.push({ role: 'system', content: systemPrompt });
  }
  for (const m of state.messages) {
    if (m.role !== 'user' && !(m.role === 'assistant' && m !== assistantMsg)) continue;
    if (m.images && m.images.length > 0) {
      const parts = [];
      if (m.text) {
        parts.push({ type: 'text', text: m.text });
      }
      for (const img of m.images) {
        parts.push({ type: 'image_url', image_url: { url: img.dataUrl } });
      }
      apiMessages.push({ role: m.role, content: parts });
    } else {
      apiMessages.push({ role: m.role, content: m.text });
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
    if (hdrOrig && hdrPacked && Number(hdrOrig) > 0) {
      const pct = Number((((Number(hdrOrig) - Number(hdrPacked)) / Number(hdrOrig)) * 100).toFixed(1));
      tokensSavedDisplay = `${pct}%`;
    } else if (hdrSaved && Number.isFinite(Number(hdrSaved))) {
      tokensSavedDisplay = `${hdrSaved} tok`;
    }

    updateTelemetry({
      prefixHash: hdrPrefix || 'local-active',
      originalTokens: hdrOrig ?? '--',
      packedTokens: hdrPacked ?? '--',
      tokensSavedDisplay,
      visionDeduped: hdrVision ? Number(hdrVision) : activeSession.dedupedImageCount,
      executionMode: hdrExecMode || (backend === 'runtime' ? 'runtime' : '--'),
    });

    if (!response.ok) {
      const errBody = await response.text();
      assistantMsg.text = `Error (HTTP ${response.status}): ${errBody}`;
      assistantMsg.meta = 'failed';
      renderChatMessages();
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
              renderChatMessages();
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
    updateOnboardingChecklist();
  } catch (err) {
    if (err && err.name === 'AbortError') {
      assistantMsg.meta = 'stopped';
    } else {
      assistantMsg.text = `Request failed: ${err instanceof Error ? err.message : String(err)}`;
      assistantMsg.meta = 'error';
    }
    renderChatMessages();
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

    clearChildren(tbody);
    if (!data.models || data.models.length === 0) {
      const tr = document.createElement('tr');
      const td = el(
        'td',
        'muted',
        'No models discovered yet. Start Ollama (:11434), nexus-runtime (:11436), or place compiled .nexus files in the models directory.'
      );
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const prevSelection = chatSelect.value;
    clearChildren(chatSelect);

    for (const model of data.models) {
      const opt = document.createElement('option');
      opt.value = model.name;
      opt.textContent = `${model.name} [${model.source}]`;
      chatSelect.appendChild(opt);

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
      }

      tr.appendChild(tdName);
      tr.appendChild(tdSource);
      tr.appendChild(tdFormat);
      tr.appendChild(tdSize);
      tr.appendChild(tdAction);
      tbody.appendChild(tr);
    }

    if (prevSelection && Array.from(chatSelect.options).some((o) => o.value === prevSelection)) {
      chatSelect.value = prevSelection;
    }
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

  await loadTaskGraph();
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
  clearChildren(wrap);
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

  // Draw directed edges with arrowheads
  for (const edge of edges) {
    const src = positions.get(edge.source_id);
    const dst = positions.get(edge.target_id);
    if (!src || !dst) continue;
    svg.appendChild(
      svgEl('line', {
        x1: src.x,
        y1: src.y,
        x2: dst.x,
        y2: dst.y,
        stroke: '#38bdf8',
        'stroke-width': 1.6,
        'stroke-opacity': 0.75,
        'marker-end': 'url(#nx-arrow)',
      })
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: (src.x + dst.x) / 2,
          y: (src.y + dst.y) / 2 - 4,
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
    const resp = await fetch('/api/desktop/hardware');
    if (!resp.ok) return;
    const hw = await resp.json();
    state.hardware = hw;
    document.getElementById('hw-cpu').textContent = hw.cpuModel;
    document.getElementById('hw-cpu-meta').textContent = `${hw.cpuCores} logical cores · ${hw.platform}/${hw.arch}`;
    document.getElementById('hw-ram').textContent = `${hw.freeMemoryGb} GiB free / ${hw.totalMemoryGb} GiB total`;
    document.getElementById('hw-ram-bar').style.width = `${Math.min(100, Math.max(0, hw.memoryUsagePct))}%`;
    document.getElementById('hw-ram-meta').textContent = `${hw.memoryUsagePct}% allocated`;

    const tier = hw.tierRecommendation;
    document.getElementById('hw-tier').textContent = tier.profile;
    document.getElementById('hw-tier-meta').textContent = `Policy: ${tier.recommendedPolicy} · Active Cap: ${tier.recommendedActiveParamCapPct}% · Ctx: ${tier.recommendedContextTokens}`;
    computeHardwarePreflight();
    document.getElementById('hw-budget').textContent = `${tier.maxPinnedRamMb} MiB max pinned`;
    document.getElementById('hw-envelope').textContent = tier.suggestedMaxModelBillions;
  } catch {
    // Keep existing hardware display
  }
}

function renderBarChart(title, rows, unit) {
  const card = el('div', 'chart-card');
  card.appendChild(el('h4', '', title));

  const maxVal = Math.max(1, ...rows.map((r) => r.value));
  const height = rows.length * 38 + 16;
  const svg = svgEl('svg', { viewBox: `0 0 460 ${height}`, width: '100%', height: String(height) });

  rows.forEach((row, idx) => {
    const y = 12 + idx * 38;
    const barMaxW = 240;
    const barW = Math.max(4, Math.round((row.value / maxVal) * barMaxW));

    svg.appendChild(
      svgEl('text', { x: 4, y: y + 14, fill: 'var(--chart-label)', 'font-size': 12 }, row.label)
    );
    svg.appendChild(
      svgEl('rect', { x: 145, y: y + 2, width: barMaxW, height: 18, rx: 4, fill: 'var(--chart-track)' })
    );
    svg.appendChild(
      svgEl('rect', { x: 145, y: y + 2, width: barW, height: 18, rx: 4, fill: row.color })
    );
    svg.appendChild(
      svgEl(
        'text',
        { x: 394, y: y + 15, fill: 'var(--chart-value)', 'font-size': 12, 'font-family': 'monospace' },
        `${row.value}${unit}`
      )
    );
  });

  card.appendChild(svg);
  return card;
}

function displayLiveBenchmark(report, container) {
  for (const endpoint of report.endpoints ?? []) {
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
  initTabs();
  initImportHelpers();
  switchChatSession('studio-session-1');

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
  document.getElementById('btn-mcp-prune')?.addEventListener('click', () => void pruneExpiredStorage());
  document.getElementById('graph-form').addEventListener('submit', (e) => {
    e.preventDefault();
    void loadTaskGraph();
  });
  document.getElementById('task-update-form')?.addEventListener('submit', (e) => void handleTaskUpdateSubmit(e));
  document.getElementById('workflow-form')?.addEventListener('submit', (e) => void handleWorkflowSubmit(e));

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
    const cur = Number(document.getElementById('fm-dist-model-b').value) || 5000;
    document.getElementById('fm-dist-model-b').value = String(cur + 500);
    computeDistributedSchedulePreview();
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
  document
    .getElementById('btn-fm-git-checklist')
    .addEventListener('click', () => void fetchCapabilitiesChecklistLive());
  document.getElementById('btn-fm-ds-append')?.addEventListener('click', () => void appendNxDatasetLive());
  document.getElementById('btn-fm-ds-ledger')?.addEventListener('click', () => void inspectNxDatasetLedgerLive());
  document.getElementById('btn-fm-ds-unlearn')?.addEventListener('click', () => void unlearnNxDatasetLive());
  document.getElementById('btn-fm-sla-tune')?.addEventListener('click', () => void runSlaTunerLive());
  document.getElementById('btn-fm-cap-exec')?.addEventListener('click', () => void executeSingleCapabilityLive());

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
  void Promise.all([
    refreshHealth(),
    refreshModels(),
    refreshHardware(),
    refreshMcpState(),
    loadStudioWikiData(),
    loadDeveloperApiCatalog(),
    loadSettingsPanel(),
    refreshManagedServices(),
    refreshStorageStateDetails(),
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
  } else if (presetId === 'open-mcp') {
    void refreshMcpState();
    showToast('Synced MCP Toolkit, Data Airlock & Task State Graph', 'ok');
  } else if (presetId === 'open-api-docs') {
    activateStudioTab('api-docs');
    document.getElementById('api-search-input')?.focus();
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
          quorum_mode: quorum,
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
  renderFourthModeHeatmap();
  computeDistributedSchedulePreview();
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

async function appendNxDatasetLive() {
  const out = document.getElementById('fm-ds-out');
  const proof = document.getElementById('fm-ds-proof')?.value.trim() || 'nxproof_studio_1';
  const origin = document.getElementById('fm-ds-origin')?.value || 'HumanAuthored';
  const lineage = document.getElementById('fm-ds-lineage')?.value.trim() || 'studio_lineage_1';
  const code = document.getElementById('fm-ds-code')?.value.trim() || 'fn verified() {}';
  try {
    const resp = await fetch('/api/runtime/v1/nexus/datasets/append', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        verifier_passed: origin !== 'UnverifiedModelHypothesis',
        row: {
          row_id: 'pending',
          problem_ast_hash: `ast_${lineage}`,
          verified_solution_dpo_positive: code,
          verifier_proof_hash: proof,
          origin_trust: origin,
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
  const total_model_b = Math.max(1, Number(document.getElementById('fm-base-b')?.value) || 600);
  const max_ram_mb = Math.max(128, Number(document.getElementById('fm-sla-ram')?.value) || 2048);
  const max_vram_mb = Math.max(0, Number(document.getElementById('fm-sla-vram')?.value) || 1024);
  const max_latency_ms = Math.max(10, Number(document.getElementById('fm-sla-latency')?.value) || 250);
  try {
    const resp = await fetch('/api/runtime/v1/nexus/tuner/sla', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        total_model_b,
        sla_contract: { max_latency_ms, min_accuracy_cosine: 0.995, max_vram_mb, max_ram_mb },
      }),
    });
    out.textContent = JSON.stringify(await resp.json(), null, 2);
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

// =============================================================================
// Tab 6: Dual-Mode Knowledge Wiki & Interactive Tutorials Controllers
// =============================================================================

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
  const singleLineBody = String(bodyText ?? JSON.stringify(endpoint.sample_payload || {})).replace(/\s+/g, ' ').trim();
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
  const item = el('div', `toast-item toast-${kind}`, message);
  region.appendChild(item);
  setTimeout(() => {
    item.remove();
  }, 3600);
}

function applyStudioThemeAndDensity(theme, compactMode) {
  const safeTheme = theme === 'contrast' || theme === 'light' ? theme : 'dark';
  document.documentElement.setAttribute('data-theme', safeTheme);
  document.body.classList.toggle('compact-mode', Boolean(compactMode));
}

function updateOnboardingChecklist() {
  const svc = state.healthSnapshot?.services;
  const anyServiceOnline = Boolean(svc?.nexusProxy?.online || svc?.nexusRuntime?.online || svc?.ollama?.online);
  const modelSelect = document.getElementById('chat-model-select');
  const hasModels = Boolean(modelSelect && modelSelect.options.length > 0);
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
      return;
    }
  } catch {
    // Offline fallback preview
  }

  document.getElementById('xray-sec-1').textContent = '[SYSTEM_INSTRUCTIONS]\nNEXUS-CT deterministic instruction anchor (cached once).';
  document.getElementById('xray-sec-2').textContent = '[GOAL_AND_CONSTRAINTS]\nConnect nexus-proxy (:11435) for live SQLite task graph slices.';
  document.getElementById('xray-sec-3').textContent = '[STABLE_TASK_GRAPH_SLICE]\n(offline local preview)';
  document.getElementById('xray-sec-4').textContent = '[EPISODIC_CONCEPTS]\n(0 episodic memories fetched)';
  document.getElementById('xray-sec-5').textContent = '[AVAILABLE_TOOL_ENGRAMS]\n4 built-in virtual tools + top-K hybrid ToolCards';
  document.getElementById('xray-sec-6').textContent = `[DYNAMIC_WORKING_MEMORY]\n${previewMessages.map((m) => `${m.role}: ${m.content}`).join('\n')}`;
  metaEl.textContent = 'Offline Local Preview (start nexus-proxy :11435 for live SHA-256 X-Ray)';
}

function populateSettingsForm(settings, settingsFile) {
  if (!settings) return;
  state.settings = settings;
  document.getElementById('settings-file-path').textContent = settingsFile || '--';
  document.getElementById('set-proxy-url').value = settings.proxyUrl || 'http://127.0.0.1:11435';
  document.getElementById('set-runtime-url').value = settings.runtimeUrl || 'http://127.0.0.1:11436';
  document.getElementById('set-ollama-url').value = settings.ollamaUrl || 'http://127.0.0.1:11434';
  document.getElementById('set-models-dir').value = settings.modelsDir || './models';
  document.getElementById('set-db-path').value = settings.dbPath || './nexus_state.db';
  document.getElementById('set-ram-budget').value = settings.ramBudgetMb ?? '';
  document.getElementById('set-token-budget').value = String(settings.tokenBudget ?? 2048);
  document.getElementById('set-airlock-threshold').value = String(settings.airlockThreshold ?? 250);
  document.getElementById('set-topk-tools').value = String(settings.topKTools ?? 5);
  document.getElementById('set-mock-ollama').checked = Boolean(settings.mockOllama);
  document.getElementById('settings-theme').value = settings.theme || 'dark';
  document.getElementById('settings-compact-mode').checked = Boolean(settings.compactMode);
  document.getElementById('settings-active-preset-badge').textContent = settings.activePreset || 'custom';
  applyStudioThemeAndDensity(settings.theme, settings.compactMode);
}

async function loadSettingsPanel() {
  try {
    const resp = await fetch('/api/desktop/settings');
    if (!resp.ok) return;
    const data = await resp.json();
    populateSettingsForm(data.settings, data.settingsFile);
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
  const payload = {
    proxyUrl: document.getElementById('set-proxy-url').value.trim(),
    runtimeUrl: document.getElementById('set-runtime-url').value.trim(),
    ollamaUrl: document.getElementById('set-ollama-url').value.trim(),
    modelsDir: document.getElementById('set-models-dir').value.trim(),
    dbPath: document.getElementById('set-db-path').value.trim(),
    ramBudgetMb: ramRaw ? Number(ramRaw) : null,
    tokenBudget: numOr(document.getElementById('set-token-budget').value, 2048),
    airlockThreshold: numOr(document.getElementById('set-airlock-threshold').value, 250),
    topKTools: numOr(document.getElementById('set-topk-tools').value, 5),
    mockOllama: document.getElementById('set-mock-ollama').checked,
    theme: document.getElementById('settings-theme').value,
    compactMode: document.getElementById('settings-compact-mode').checked,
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
    showToast('Loopback settings saved & applied', 'ok');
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
  const lines = Array.isArray(status.logs) && status.logs.length > 0
    ? status.logs.join('\n')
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
    renderManagedServiceState('proxy', data.services?.['nexus-proxy']);
    renderManagedServiceState('runtime', data.services?.['nexus-runtime']);
  } catch {
    // Ignore transient error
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

async function refreshStorageStateDetails() {
  const out = document.getElementById('settings-state-details-out');
  if (!out) return;
  try {
    const resp = await fetch('/api/proxy/nexus/state/details');
    if (!resp.ok) {
      out.textContent = `Proxy offline or returned HTTP ${resp.status}. Start nexus-proxy (:11435) to inspect SQLite stats.`;
      return;
    }
    const data = await resp.json();
    out.textContent = JSON.stringify(data, null, 2);
  } catch {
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
    { id: 'tab-models', label: 'Go to 02 Models & Converter', kbd: 'Tab 2', run: () => activateStudioTab('models') },
    { id: 'tab-mcp', label: 'Go to 03 MCP Toolkit & State', kbd: 'Tab 3', run: () => activateStudioTab('mcp') },
    { id: 'tab-bench', label: 'Go to 04 Hardware & Benchmarks', kbd: 'Tab 4', run: () => activateStudioTab('benchmarks') },
    { id: 'tab-fourth', label: 'Go to 05 Fourth Mode & 5T Swarm', kbd: 'Tab 5', run: () => activateStudioTab('fourth-mode') },
    { id: 'tab-wiki', label: 'Go to 06 Wiki & Tutorials', kbd: 'Tab 6', run: () => activateStudioTab('wiki') },
    { id: 'tab-api', label: 'Go to 07 Developer API Docs', kbd: 'Tab 7', run: () => activateStudioTab('api-docs') },
    { id: 'tab-settings', label: 'Go to 08 Settings & Control', kbd: 'Tab 8', run: () => activateStudioTab('settings') },
    { id: 'act-xray', label: 'Toggle Context Packer X-Ray Drawer', kbd: 'X-Ray', run: () => { activateStudioTab('chat'); void toggleChatXray(); } },
    { id: 'act-refresh', label: 'Refresh Health, Models & Daemons', kbd: 'Sync', run: () => { void refreshHealth(); void refreshModels(); void refreshManagedServices(); showToast('Refreshed local services', 'ok'); } },
    { id: 'act-prune', label: 'Prune Expired Airlock Artifacts & Checkpoint WAL', kbd: 'SQLite', run: () => { activateStudioTab('settings'); void pruneExpiredStorage(); } },
    { id: 'act-diag', label: 'Export Secret-Scrubbed Diagnostics JSON', kbd: 'Export', run: () => void captureDiagnosticsSnapshot(true) },
    { id: 'act-preset-5t', label: 'Load 600B → 5.00T Growth Preset', kbd: '5.00T', run: () => { activateStudioTab('fourth-mode'); applyFourthModePreset('preset-grow-5t'); } },
    { id: 'act-theme-light', label: 'Switch Studio Theme: Daylight Light', kbd: 'Theme', run: () => { document.getElementById('settings-theme').value = 'light'; applyStudioThemeAndDensity('light', document.getElementById('settings-compact-mode').checked); void saveSettingsForm(null); } },
    { id: 'act-theme-dark', label: 'Switch Studio Theme: Nexus Dark', kbd: 'Theme', run: () => { document.getElementById('settings-theme').value = 'dark'; applyStudioThemeAndDensity('dark', document.getElementById('settings-compact-mode').checked); void saveSettingsForm(null); } },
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
    applyStudioThemeAndDensity(e.target.value, document.getElementById('settings-compact-mode').checked);
    void saveSettingsForm(null);
  });
  document.getElementById('settings-compact-mode')?.addEventListener('change', (e) => {
    applyStudioThemeAndDensity(document.getElementById('settings-theme').value, e.target.checked);
    void saveSettingsForm(null);
  });
  document.getElementById('settings-poll-interval')?.addEventListener('change', (e) => {
    const ms = Number(e.target.value);
    setHealthPollInterval(ms);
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

  document.getElementById('btn-services-refresh')?.addEventListener('click', () => void refreshManagedServices());
  document.getElementById('btn-start-proxy')?.addEventListener('click', () => void controlManagedService('nexus-proxy', 'start'));
  document.getElementById('btn-restart-proxy')?.addEventListener('click', () => void controlManagedService('nexus-proxy', 'restart'));
  document.getElementById('btn-stop-proxy')?.addEventListener('click', () => void controlManagedService('nexus-proxy', 'stop'));
  document.getElementById('btn-start-runtime')?.addEventListener('click', () => void controlManagedService('nexus-runtime', 'start'));
  document.getElementById('btn-restart-runtime')?.addEventListener('click', () => void controlManagedService('nexus-runtime', 'restart'));
  document.getElementById('btn-stop-runtime')?.addEventListener('click', () => void controlManagedService('nexus-runtime', 'stop'));

  document.getElementById('btn-state-details-refresh')?.addEventListener('click', () => void refreshStorageStateDetails());
  document.getElementById('btn-state-prune')?.addEventListener('click', () => void pruneExpiredStorage());
  document.getElementById('btn-settings-diag-refresh')?.addEventListener('click', () => void captureDiagnosticsSnapshot(false));
  document.getElementById('btn-settings-diag-dl')?.addEventListener('click', () => void captureDiagnosticsSnapshot(true));
}

document.addEventListener('DOMContentLoaded', bootstrap);


