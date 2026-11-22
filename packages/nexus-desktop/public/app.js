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
  messages: [],
  pendingImages: [],
  seenImageHashes: new Set(),
  dedupedImageCount: 0,
  activeAbortController: null,
  lastBenchmarkReport: null,
  benchmarkAbortController: null,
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

function initTabs() {
  const buttons = document.querySelectorAll('.nav-tab');
  const panels = document.querySelectorAll('.tab-panel');

  for (const btn of buttons) {
    btn.addEventListener('click', () => {
      const targetTab = btn.dataset.tab;
      for (const b of buttons) {
        const active = b.dataset.tab === targetTab;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', active ? 'true' : 'false');
      }
      for (const p of panels) {
        p.classList.toggle('active', p.id === `panel-${targetTab}`);
      }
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
    updateServicePill('svc-proxy', data.services?.nexusProxy);
    updateServicePill('svc-runtime', data.services?.nexusRuntime);
    updateServicePill('svc-ollama', data.services?.ollama);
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

function updateTelemetry({ prefixHash, originalTokens, packedTokens, tokensSavedPct, ttftMs, tps, visionDeduped }) {
  if (prefixHash !== undefined) {
    document.getElementById('tel-prefix-hash').textContent = prefixHash ? prefixHash.slice(0, 14) : '--';
  }
  if (originalTokens !== undefined || packedTokens !== undefined) {
    document.getElementById('tel-tokens').textContent = `${originalTokens ?? '--'} → ${packedTokens ?? '--'}`;
  }
  if (tokensSavedPct !== undefined) {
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
}

async function sendChatMessage(event) {
  event.preventDefault();
  const inputEl = document.getElementById('chat-input');
  const text = inputEl.value.trim();
  if (!text && state.pendingImages.length === 0) return;

  const backend = document.getElementById('chat-backend').value;
  const overrideModel = document.getElementById('chat-model-override').value.trim();
  const selectedModel = overrideModel || document.getElementById('chat-model-select').value || 'llama3.2:latest';
  const streamEnabled = document.getElementById('chat-stream-toggle').checked;
  const sessionId = document.getElementById('chat-session-id').value.trim() || 'studio-session-1';

  const attachedImages = state.pendingImages.map((img) => {
    const alreadySeen = state.seenImageHashes.has(img.hash);
    if (alreadySeen) {
      state.dedupedImageCount += 1;
    } else {
      state.seenImageHashes.add(img.hash);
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

  // Build OpenAI-compatible messages array (with multimodal parts when images are attached).
  const apiMessages = state.messages
    .filter((m) => m.role === 'user' || (m.role === 'assistant' && m !== assistantMsg))
    .map((m) => {
      if (m.images && m.images.length > 0) {
        const parts = [];
        if (m.text) {
          parts.push({ type: 'text', text: m.text });
        }
        for (const img of m.images) {
          parts.push({ type: 'image_url', image_url: { url: img.dataUrl } });
        }
        return { role: m.role, content: parts };
      }
      return { role: m.role, content: m.text };
    });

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
      body: JSON.stringify({
        model: selectedModel,
        messages: apiMessages,
        stream: streamEnabled,
        session_id: sessionId,
      }),
      signal: controller.signal,
    });

    const hdrPrefix = response.headers.get('x-nexus-prefix-hash');
    const hdrOrig = response.headers.get('x-nexus-original-tokens');
    const hdrPacked = response.headers.get('x-nexus-packed-tokens');
    const hdrSaved = response.headers.get('x-nexus-tokens-saved');
    const hdrVision = response.headers.get('x-nexus-vision-images-deduped');

    let savedPct = null;
    if (hdrOrig && hdrPacked && Number(hdrOrig) > 0) {
      savedPct = Number((((Number(hdrOrig) - Number(hdrPacked)) / Number(hdrOrig)) * 100).toFixed(1));
    } else if (hdrSaved) {
      savedPct = hdrSaved;
    }

    updateTelemetry({
      prefixHash: hdrPrefix || 'local-active',
      originalTokens: hdrOrig ?? '--',
      packedTokens: hdrPacked ?? '--',
      tokensSavedPct: savedPct,
      visionDeduped: hdrVision ? Number(hdrVision) : state.dedupedImageCount,
    });

    if (!response.ok) {
      const errBody = await response.text();
      assistantMsg.text = `Error (HTTP ${response.status}): ${errBody}`;
      assistantMsg.meta = 'failed';
      renderChatMessages();
      return;
    }

    const contentType = response.headers.get('content-type') || '';
    if (streamEnabled && contentType.includes('text/event-stream') && response.body) {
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
          if (!line.startsWith('data:')) continue;
          const dataStr = line.slice(5).trim();
          if (dataStr === '[DONE]') continue;
          try {
            const parsed = JSON.parse(dataStr);
            const delta = parsed?.choices?.[0]?.delta?.content ?? parsed?.message?.content ?? '';
            if (delta) {
              if (firstTokenTime === null) {
                firstTokenTime = performance.now();
              }
              tokenCount += Math.max(1, delta.trim().split(/\s+/).filter(Boolean).length);
              assistantMsg.text += delta;
              renderChatMessages();
            }
          } catch {
            // Ignore partial SSE comment frames
          }
        }
      }
    } else {
      const json = await response.json();
      firstTokenTime = performance.now();
      const content =
        json?.choices?.[0]?.message?.content ??
        json?.message?.content ??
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
      const useBtn = el('button', 'btn btn-ghost btn-xs', 'Chat');
      useBtn.type = 'button';
      useBtn.addEventListener('click', () => {
        chatSelect.value = model.name;
        document.getElementById('chat-backend').value =
          model.source === 'nexus-runtime' ? 'runtime' : 'proxy';
        document.getElementById('tab-btn-chat').click();
      });
      tdAction.appendChild(useBtn);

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
    dryRun: document.getElementById('conv-dry-run').checked,
  };

  try {
    const resp = await fetch('/api/desktop/convert', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await resp.json();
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
      if (!target || !navigator.clipboard) return;
      try {
        await navigator.clipboard.writeText(target.textContent);
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => {
          btn.textContent = orig;
        }, 1200);
      } catch {
        // Clipboard unavailable in restricted context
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

async function refreshMcpState() {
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
    }
  } catch {
    // Proxy offline
  }

  // 2. Registered ToolCards (if endpoint exposed by M7 proxy)
  try {
    const resp = await fetch('/api/proxy/nexus/tools');
    if (resp.ok) {
      const data = await resp.json();
      const tools = Array.isArray(data) ? data : data.tools ?? [];
      renderToolList(tools);
    }
  } catch {
    // Ignore when proxy offline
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
    // Ignore when proxy offline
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
  } catch (err) {
    outEl.textContent = `Ingest failed: ${err instanceof Error ? err.message : String(err)}`;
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

  const positions = new Map();
  nodes.forEach((node, idx) => {
    const x = 85 + idx * 155;
    const y = idx % 2 === 0 ? 60 : 130;
    positions.set(node.id, { x, y });
  });

  // Draw directed edges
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
        'stroke-opacity': 0.7,
      })
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: (src.x + dst.x) / 2,
          y: (src.y + dst.y) / 2 - 4,
          fill: '#8b9bb8',
          'font-size': 10,
          'text-anchor': 'middle',
        },
        edge.relation
      )
    );
  }

  // Draw nodes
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
    svg.appendChild(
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
    svg.appendChild(
      svgEl(
        'text',
        { x: pos.x, y: pos.y - 4, fill: '#e6edf7', 'font-size': 11, 'font-weight': 'bold', 'text-anchor': 'middle' },
        String(node.node_type || 'Node').slice(0, 14)
      )
    );
    svg.appendChild(
      svgEl(
        'text',
        { x: pos.x, y: pos.y + 12, fill: '#94a3b8', 'font-size': 9.5, 'text-anchor': 'middle' },
        String(node.id || '').slice(0, 16)
      )
    );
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
    document.getElementById('hw-cpu').textContent = hw.cpuModel;
    document.getElementById('hw-cpu-meta').textContent = `${hw.cpuCores} logical cores · ${hw.platform}/${hw.arch}`;
    document.getElementById('hw-ram').textContent = `${hw.freeMemoryGb} GiB free / ${hw.totalMemoryGb} GiB total`;
    document.getElementById('hw-ram-bar').style.width = `${Math.min(100, Math.max(0, hw.memoryUsagePct))}%`;
    document.getElementById('hw-ram-meta').textContent = `${hw.memoryUsagePct}% allocated`;

    const tier = hw.tierRecommendation;
    document.getElementById('hw-tier').textContent = tier.profile;
    document.getElementById('hw-tier-meta').textContent = `Policy: ${tier.recommendedPolicy} · Active Cap: ${tier.recommendedActiveParamCapPct}% · Ctx: ${tier.recommendedContextTokens}`;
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
      svgEl('text', { x: 4, y: y + 14, fill: '#cbd5e1', 'font-size': 12 }, row.label)
    );
    svg.appendChild(
      svgEl('rect', { x: 145, y: y + 2, width: barMaxW, height: 18, rx: 4, fill: '#0b111e' })
    );
    svg.appendChild(
      svgEl('rect', { x: 145, y: y + 2, width: barW, height: 18, rx: 4, fill: row.color })
    );
    svg.appendChild(
      svgEl(
        'text',
        { x: 394, y: y + 15, fill: '#e6edf7', 'font-size': 12, 'font-family': 'monospace' },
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
  renderChatMessages();

  // Sidebar
  document.getElementById('btn-refresh-health').addEventListener('click', () => void refreshHealth());

  // Tab 1: Chat Studio
  document.getElementById('chat-form').addEventListener('submit', (e) => void sendChatMessage(e));
  document.getElementById('btn-chat-clear').addEventListener('click', () => {
    state.messages = [];
    state.seenImageHashes.clear();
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

  // Tab 3: MCP Toolkit & State
  document.getElementById('btn-refresh-mcp').addEventListener('click', () => void refreshMcpState());
  document.getElementById('router-form').addEventListener('submit', (e) => void handleRouterSubmit(e));
  document.getElementById('sandbox-side-effect').addEventListener('change', updateSandboxBadge);
  document.getElementById('sandbox-form').addEventListener('submit', (e) => void handleSandboxSubmit(e));
  document.getElementById('airlock-query-form').addEventListener('submit', (e) => void handleAirlockQuery(e));
  document
    .getElementById('btn-airlock-sample-ingest')
    .addEventListener('click', () => void handleAirlockSampleIngest());
  document.getElementById('graph-form').addEventListener('submit', (e) => {
    e.preventDefault();
    void loadTaskGraph();
  });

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

  // Initial parallel data load
  void Promise.all([refreshHealth(), refreshModels(), refreshHardware(), refreshMcpState()]);
}

document.addEventListener('DOMContentLoaded', bootstrap);
