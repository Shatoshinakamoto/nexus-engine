/*
 * File: site/examples/apps/fullstack-console/app.js
 * Purpose: Standalone zero-build developer console exercising BOTH nexus-runtime
 *          (default http://127.0.0.1:11436) and nexus-proxy (default http://127.0.0.1:11435)
 *          from a plain browser page with real HTTP fetch() calls and zero mocks.
 *
 * Endpoints exercised:
 *   - GET  <runtime>/health                    -> runtime status, SIMD, model counts
 *   - GET  <runtime>/v1/models                 -> OpenAI-compatible model catalog
 *   - POST <runtime>/v1/chat/completions       -> SSE streaming chat + timing telemetry
 *   - GET  <proxy>/health                      -> proxy status, version, api_version
 *   - GET  <proxy>/nexus/state/summary         -> SQLite store counts
 *   - POST <proxy>/nexus/airlock/ingest        -> Data Airlock offload + Concept Map
 *   - POST <proxy>/nexus/airlock/query         -> bounded structural slice query
 *   - GET  <proxy>/nexus/tools/route?q=&top_k= -> hybrid BM25 + semantic ToolCard routing
 *   - GET  <proxy>/nexus/tools                 -> full registered ToolCard inventory
 *
 * Inputs / Outputs & Trust Boundaries:
 *   - Inputs: loopback base URLs, chat prompts, Airlock tool payloads/queries, and
 *     tool-routing queries entered by the developer in the browser.
 *   - Outputs: real HTTP requests to loopback services; untrusted JSON/SSE responses
 *     rendered strictly as plain text into the DOM.
 *
 * Security Controls:
 *   - SSRF / egress restriction (CWE-918, NIST SC-7): strict loopback allow-list regex
 *     `/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/` plus URL port validation before
 *     any fetch(); `redirect: 'error'` and `credentials: 'omit'` on every call.
 *   - XSS prevention (CWE-79, OWASP A03, ASVS V5.3): ZERO innerHTML anywhere; every
 *     response field and streamed token is inserted via textContent / createElement.
 *   - CSP compliance (ASVS V14.4): external script only, zero inline handlers or styles.
 *   - Input & resource bounds (CWE-20, CWE-400): input lengths and numeric parameters
 *     are clamped in JS as well as HTML; every fetch uses an AbortController timeout;
 *     SSE streaming supports manual Stop and caps wire-log and history sizes.
 *   - No secrets stored (CWE-798): nothing is persisted to localStorage or cookies.
 *
 * Dependencies: none (standard browser Fetch, ReadableStream, TextDecoder, and DOM APIs).
 */
'use strict';

/** Shorthand for document.getElementById. */
const $ = (id) => document.getElementById(id);

/** SECURITY: strict loopback origin allow-list regex (CWE-918, NIST SC-7). */
const LOOPBACK_RE = /^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/;

const CONTROL_TIMEOUT_MS = 15000;
const STREAM_TIMEOUT_MS = 300000;
const MAX_OUT_CHARS = 50000;
const MAX_WIRE_CHARS = 24000;
const MAX_HISTORY = 16;

const chatHistory = [];
let streamController = null;

/**
 * Made-up sample report (> 350 tokens; none of its values was measured) so clicking "Ingest into Airlock"
 * exceeds the proxy's default 250-token threshold and produces a real Intercepted
 * artifact_id + compact Concept Map ready for lines:/jsonpath:/regex: slice queries.
 */
const SAMPLE_AIRLOCK_PAYLOAD = JSON.stringify({
  report_type: 'local_runtime_diagnostics',
  cluster: 'loopback-dev-workstation',
  window_seconds: 300,
  services: [
    {
      name: 'nexus-runtime',
      bind: '127.0.0.1:11436',
      status: 'healthy',
      simd: 'avx2',
      models_loaded: 1,
      p50_ttft_ms: 412,
      p95_ttft_ms: 890,
      tokens_per_sec: 28.4,
      notes: 'Direct GGUF loader enabled with q8_0 transcoding and bounded output content gate.'
    },
    {
      name: 'nexus-proxy',
      bind: '127.0.0.1:11435',
      status: 'healthy',
      airlock_threshold_tokens: 250,
      token_budget: 2048,
      sqlite_journal_mode: 'WAL',
      cache_hit_ratio: 0.42,
      notes: 'Prefix-pinned context packer active; semantic cache and failure loop guard enabled.'
    },
    {
      name: 'mcp-filesystem-worker',
      bind: '127.0.0.1:11440',
      status: 'degraded',
      queue_depth: 19,
      last_warning: 'High directory scan latency on cold disk cache during repository indexing.',
      mitigation: 'Bound recursive scans and offload raw directory listings through the Data Airlock.'
    },
    {
      name: 'mcp-retrieval-worker',
      bind: '127.0.0.1:11441',
      status: 'healthy',
      indexed_chunks: 4820,
      bm25_index_kb: 1940,
      notes: 'Hybrid BM25 and vector tool ranking ready with deterministic 64-dim embeddings.'
    }
  ],
  recent_events: [
    'T+001s INFO  nexus-runtime ready on 127.0.0.1:11436 with strict localhost CORS policy.',
    'T+018s INFO  nexus-proxy opened SQLite WAL store and synced registered ToolCards.',
    'T+044s WARN  mcp-filesystem-worker marked degraded: cold scan exceeded 1200 ms budget.',
    'T+079s INFO  airlock intercepted oversized tool output and returned 28-token concept map.',
    'T+112s INFO  context packer pinned immutable system prefix hash across multi-turn chat.',
    'T+165s WARN  mcp-filesystem-worker remains degraded while background index finishes.',
    'T+220s INFO  bounded slice query extracted 6 lines with verifiable artifact provenance.'
  ]
}, null, 2);

$('airlockPayload').value = SAMPLE_AIRLOCK_PAYLOAD;

/**
 * Validates and normalizes a loopback-only HTTP base URL.
 * @param {string} raw  user-supplied address string
 * @returns {string} normalized origin (`http://127.0.0.1:<port>` or `http://localhost:<port>`)
 * @throws {Error} when the input fails the strict loopback allow-list check
 * Security: blocks SSRF, credential injection, and non-loopback exfiltration (CWE-918, CWE-20).
 */
function checkedBase(raw) {
  const cleaned = String(raw || '').trim().replace(/\/+$/, '');
  // SECURITY: allow-list regex check before parsing (CWE-918).
  if (!LOOPBACK_RE.test(cleaned)) {
    throw new Error('Address must match http://127.0.0.1:<port> or http://localhost:<port>.');
  }
  let u;
  try {
    u = new URL(cleaned);
  } catch {
    throw new Error('That is not a valid loopback URL.');
  }
  if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(u.hostname) || u.username || u.password) {
    throw new Error('Only plain HTTP loopback origins without credentials are allowed.');
  }
  if (u.port) {
    const portNum = Number(u.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error('Port must be between 1 and 65535.');
    }
  }
  return `${u.protocol}//${u.host}`;
}

/**
 * Updates a status element safely using textContent.
 * @param {HTMLElement} el    target status node
 * @param {string}      text  plain-text status message
 * @param {string}      kind  '', 'ok', 'bad', or 'warn'
 */
function say(el, text, kind = '') {
  el.textContent = text; // SECURITY: textContent only (CWE-79)
  el.className = `status ${kind}`.trim();
}

/**
 * Clamps a numeric form field into [lo, hi].
 * @param {string} id        input element id
 * @param {number} lo        inclusive lower bound
 * @param {number} hi        inclusive upper bound
 * @param {number} fallback  default when input is non-finite
 * @param {boolean} asInt    whether to round to an integer
 * @returns {number}
 */
function boundedNum(id, lo, hi, fallback, asInt = false) {
  const n = Number($(id).value);
  if (!Number.isFinite(n)) return fallback;
  const clamped = Math.min(hi, Math.max(lo, n));
  return asInt ? Math.round(clamped) : clamped;
}

/**
 * Truncates formatted JSON strings so huge payloads cannot freeze the DOM (CWE-400).
 * @param {unknown} value
 * @returns {string}
 */
function prettyBounded(value) {
  const text = JSON.stringify(value, null, 2);
  if (text.length <= MAX_OUT_CHARS) return text;
  return `${text.slice(0, MAX_OUT_CHARS)}\n… (truncated at ${MAX_OUT_CHARS} chars)`;
}

/**
 * Executes a bounded JSON HTTP request with AbortController timeout.
 * @param {string}      url        validated loopback URL
 * @param {RequestInit} init       fetch options
 * @param {number}      timeoutMs  request timeout in milliseconds
 * @returns {Promise<{data: any, status: number, ms: number, headers: Headers}>}
 * @throws {Error} on timeout, network/CORS error, or non-2xx HTTP response
 * Security: bounded wait (CWE-400), no cookies (`credentials: 'omit'`), no redirects (`redirect: 'error'`, CWE-918).
 */
async function requestJson(url, init = {}, timeoutMs = CONTROL_TIMEOUT_MS) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  const t0 = performance.now();
  try {
    const res = await fetch(url, {
      ...init,
      signal: ctl.signal,
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
    });
    const ms = Math.round(performance.now() - t0);
    const raw = await res.text();
    let body = null;
    try {
      body = raw ? JSON.parse(raw) : null;
    } catch {
      body = { raw: raw.slice(0, 2000) };
    }
    if (!res.ok) {
      const msg = body && (body.error?.message || body.error || body.message);
      throw new Error(`HTTP ${res.status}: ${typeof msg === 'string' ? msg : raw.slice(0, 240) || 'request refused'}`);
    }
    return { data: body, status: res.status, ms, headers: res.headers };
  } catch (e) {
    if (e.name === 'AbortError') throw new Error(`Timed out after ${Math.round(timeoutMs / 1000)} s.`);
    if (e instanceof TypeError) {
      throw new Error('Unreachable (service stopped, wrong port, or page not served from 127.0.0.1 / localhost).');
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/** Builds one table row from an array of cell specs: string or { text, className, badge }. */
function makeRow(cells) {
  const tr = document.createElement('tr');
  for (const cell of cells) {
    const td = document.createElement('td');
    if (typeof cell === 'string') {
      td.textContent = cell; // SECURITY: text only (CWE-79)
    } else {
      if (cell.className) td.className = cell.className;
      if (cell.badge) {
        const span = document.createElement('span');
        span.className = `badge ${cell.badge}`.trim();
        span.textContent = cell.text;
        td.append(span);
      } else {
        td.textContent = cell.text;
      }
    }
    tr.append(td);
  }
  return tr;
}

/** Appends a plain-text chat bubble to #chatLog and returns its text node container. */
function addChatBubble(role, text) {
  const wrap = document.createElement('div');
  wrap.className = 'reply';
  const label = document.createElement('strong');
  label.textContent = role === 'user' ? 'You: ' : 'Model: ';
  const body = document.createElement('span');
  body.textContent = text; // SECURITY: untrusted text rendered with textContent only (CWE-79)
  wrap.append(label, body);
  $('chatLog').append(wrap);
  return body;
}

/* ---------------------------------------------------------------- 1. Dual Health & Models */

/** Probes runtime /health, runtime /v1/models, and proxy /health concurrently. */
async function checkDualHealthAndModels() {
  const statusEl = $('connStatus');
  let rtBase;
  let pxBase;
  try {
    rtBase = checkedBase($('runtimeBase').value);
    pxBase = checkedBase($('proxyBase').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }

  say(statusEl, 'Probing nexus-runtime and nexus-proxy on loopback…');
  const [rtHealth, rtModels, pxHealth] = await Promise.allSettled([
    requestJson(`${rtBase}/health`),
    requestJson(`${rtBase}/v1/models`),
    requestJson(`${pxBase}/health`),
  ]);

  const rows = [];
  const rawDump = {};

  if (rtHealth.status === 'fulfilled') {
    const d = rtHealth.value.data || {};
    rawDump.runtime_health = d;
    const detail = `${d.service || 'nexus-runtime'} v${d.version || '?'} · SIMD ${d.simd || '?'} · ${d.models_loaded ?? '?'} loaded / ${d.models_available ?? '?'} available`;
    rows.push(makeRow([
      'nexus-runtime',
      `${rtBase}/health`,
      { text: String(d.status || 'ok'), badge: 'ok' },
      detail,
      { text: `${rtHealth.value.ms} ms`, className: 'num' },
    ]));
  } else {
    rawDump.runtime_health_error = rtHealth.reason.message;
    rows.push(makeRow([
      'nexus-runtime',
      `${rtBase}/health`,
      { text: 'unreachable', badge: 'bad' },
      rtHealth.reason.message,
      { text: '—', className: 'num' },
    ]));
  }

  const sel = $('model');
  if (rtModels.status === 'fulfilled') {
    const list = rtModels.value.data || {};
    rawDump.runtime_models = list;
    const entries = Array.isArray(list.data) ? list.data : [];
    const ids = entries.map((m) => String(m.id || '')).filter(Boolean);
    sel.replaceChildren(...ids.map((id) => {
      const opt = document.createElement('option');
      opt.value = id;
      opt.textContent = id;
      return opt;
    }));
    sel.disabled = ids.length === 0;
    $('send').disabled = ids.length === 0;
    const summary = ids.length
      ? `${ids.length} model(s): ${ids.slice(0, 4).join(', ')}${ids.length > 4 ? '…' : ''}`
      : 'Runtime responded, but no models are present in its models directory.';
    rows.push(makeRow([
      'nexus-runtime',
      `${rtBase}/v1/models`,
      { text: ids.length ? `${ids.length} model(s)` : '0 models', badge: ids.length ? 'ok' : 'warn' },
      summary,
      { text: `${rtModels.value.ms} ms`, className: 'num' },
    ]));
  } else {
    rawDump.runtime_models_error = rtModels.reason.message;
    sel.replaceChildren();
    sel.disabled = true;
    $('send').disabled = true;
    rows.push(makeRow([
      'nexus-runtime',
      `${rtBase}/v1/models`,
      { text: 'unreachable', badge: 'bad' },
      rtModels.reason.message,
      { text: '—', className: 'num' },
    ]));
  }

  if (pxHealth.status === 'fulfilled') {
    const d = pxHealth.value.data || {};
    rawDump.proxy_health = d;
    const detail = `${d.service || 'nexus-proxy'} v${d.version || '?'} · api_v${d.api_version ?? '?'} · build ${d.build || '?'}`;
    rows.push(makeRow([
      'nexus-proxy',
      `${pxBase}/health`,
      { text: String(d.status || 'ok'), badge: 'ok' },
      detail,
      { text: `${pxHealth.value.ms} ms`, className: 'num' },
    ]));
  } else {
    rawDump.proxy_health_error = pxHealth.reason.message;
    rows.push(makeRow([
      'nexus-proxy',
      `${pxBase}/health`,
      { text: 'unreachable', badge: 'bad' },
      pxHealth.reason.message,
      { text: '—', className: 'num' },
    ]));
  }

  $('healthBody').replaceChildren(...rows);
  $('healthRaw').textContent = prettyBounded(rawDump);

  const rtOk = rtHealth.status === 'fulfilled';
  const pxOk = pxHealth.status === 'fulfilled';
  if (rtOk && pxOk) {
    // Name the addresses that were really asked, because both fields can be changed.
    say(statusEl, `Both answered: nexus-runtime at ${rtBase} and nexus-proxy at ${pxBase}.`, 'ok');
  } else if (rtOk || pxOk) {
    say(statusEl, `${rtOk ? 'Runtime' : 'Proxy'} is reachable; ${rtOk ? 'proxy' : 'runtime'} is not responding. Start the missing service to exercise every panel.`, 'warn');
  } else {
    say(statusEl, 'Neither runtime nor proxy responded. Start nexus-runtime and/or nexus-proxy on loopback and retry.', 'bad');
  }
}

$('checkAll').addEventListener('click', checkDualHealthAndModels);

/* ---------------------------------------------------------------- 2. Live SSE Streaming Chat */

$('clearChat').addEventListener('click', () => {
  chatHistory.length = 0;
  $('chatLog').replaceChildren();
  $('chatWire').textContent = '';
  say($('chatStatus'), 'Cleared conversation history.');
});

$('stop').addEventListener('click', () => {
  streamController?.abort();
});

$('send').addEventListener('click', async () => {
  const statusEl = $('chatStatus');
  // SECURITY: enforce prompt length cap in JS in addition to HTML maxlength (CWE-20, CWE-400).
  const text = $('prompt').value.trim().slice(0, 4000);
  if (!text) return;

  let rtBase;
  try {
    rtBase = checkedBase($('runtimeBase').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }
  const model = $('model').value;
  if (!model) {
    say(statusEl, 'Discover models from nexus-runtime first.', 'bad');
    return;
  }

  chatHistory.push({ role: 'user', content: text });
  while (chatHistory.length > MAX_HISTORY) chatHistory.shift();
  addChatBubble('user', text);
  $('prompt').value = '';
  const replyNode = addChatBubble('assistant', '');
  const wireEl = $('chatWire');
  wireEl.textContent = '';

  const sys = $('system').value.trim().slice(0, 1000);
  const payload = {
    model,
    stream: true,
    max_tokens: boundedNum('maxTokens', 1, 2048, 160, true),
    temperature: boundedNum('temp', 0, 2, 0.2, false),
    messages: sys ? [{ role: 'system', content: sys }, ...chatHistory] : [...chatHistory],
  };

  streamController = new AbortController();
  // SECURITY: overall stream timeout alongside manual Stop button (CWE-400).
  const timer = setTimeout(() => streamController.abort(), STREAM_TIMEOUT_MS);
  $('send').disabled = true;
  $('stop').disabled = false;

  const t0 = performance.now();
  let ttftMs = null;
  let sseEvents = 0;
  let answer = '';
  let finishReason = null;
  say(statusEl, 'Streaming from nexus-runtime… (first request also loads the model)');

  try {
    const res = await fetch(`${rtBase}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: streamController.signal,
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
    });
    if (!res.ok || !res.body) {
      const errText = await res.text();
      throw new Error(`HTTP ${res.status}: ${errText.slice(0, 300)}`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let cut;
      while ((cut = buffer.indexOf('\n\n')) >= 0) {
        const frame = buffer.slice(0, cut);
        buffer = buffer.slice(cut + 2);
        for (const line of frame.split('\n')) {
          if (!line.startsWith('data:')) continue;
          const data = line.slice(5).trim();
          if (wireEl.textContent.length < MAX_WIRE_CHARS) {
            wireEl.textContent += `data: ${data}\n`;
          }
          if (data === '[DONE]') continue;
          let chunk;
          try {
            chunk = JSON.parse(data);
          } catch {
            continue;
          }
          sseEvents += 1;
          const choice = chunk.choices?.[0] || {};
          const piece = choice.delta?.content;
          if (typeof piece === 'string' && piece) {
            if (ttftMs === null) ttftMs = performance.now() - t0;
            answer += piece;
            replyNode.textContent = answer; // SECURITY: textContent only (CWE-79)
          }
          if (choice.finish_reason) finishReason = choice.finish_reason;
        }
      }
    }

    chatHistory.push({ role: 'assistant', content: answer });
    const totalMs = performance.now() - t0;
    const charsPerSec = totalMs > 0 ? (answer.length / (totalMs / 1000)).toFixed(1) : '0.0';
    say(
      statusEl,
      `Finished (${finishReason ?? 'closed'}) · TTFT ${Math.round(ttftMs ?? totalMs)} ms · ${sseEvents} SSE events · ${answer.length} chars (${charsPerSec} chars/s) in ${(totalMs / 1000).toFixed(2)} s.`,
      'ok',
    );
  } catch (e) {
    if (e.name === 'AbortError') {
      if (answer) chatHistory.push({ role: 'assistant', content: answer });
      say(statusEl, `Stopped after ${sseEvents} SSE event(s).`, 'warn');
    } else {
      chatHistory.pop();
      say(statusEl, e instanceof TypeError ? 'Could not reach nexus-runtime.' : e.message, 'bad');
    }
  } finally {
    clearTimeout(timer);
    streamController = null;
    $('send').disabled = !$('model').value;
    $('stop').disabled = true;
  }
});

/* ---------------------------------------------------------------- 3. Proxy State & Data Airlock */

/** Fetches GET /nexus/state/summary from nexus-proxy and updates the count table. */
async function refreshProxyState() {
  const statusEl = $('stateStatus');
  let pxBase;
  try {
    pxBase = checkedBase($('proxyBase').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }
  say(statusEl, 'Reading proxy SQLite state summary…');
  try {
    const { data, ms } = await requestJson(`${pxBase}/nexus/state/summary`);
    const metrics = [
      ['artifacts (Data Airlock)', data?.artifacts],
      ['episodic_memories', data?.episodic_memories],
      ['task_nodes', data?.task_nodes],
      ['task_edges', data?.task_edges],
      ['tool_cards', data?.tool_cards],
    ];
    $('stateBody').replaceChildren(
      ...metrics.map(([name, val]) => makeRow([name, { text: String(val ?? 0), className: 'num' }])),
    );
    say(statusEl, `Loaded state summary in ${ms} ms.`, 'ok');
  } catch (e) {
    $('stateBody').replaceChildren();
    say(statusEl, `State summary failed: ${e.message}`, 'bad');
  }
}

$('loadState').addEventListener('click', refreshProxyState);

$('ingestBtn').addEventListener('click', async () => {
  const statusEl = $('ingestStatus');
  let pxBase;
  try {
    pxBase = checkedBase($('proxyBase').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }
  // SECURITY: enforce tool name and payload bounds (CWE-20, CWE-400).
  const toolName = $('toolName').value.trim().slice(0, 128);
  const payload = $('airlockPayload').value.slice(0, 100000);
  if (!toolName) {
    say(statusEl, 'Tool name is required.', 'bad');
    return;
  }

  $('ingestBtn').disabled = true;
  say(statusEl, 'Sending payload to POST /nexus/airlock/ingest…');
  try {
    const { data, ms } = await requestJson(`${pxBase}/nexus/airlock/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool_name: toolName, payload }),
    });
    $('ingestRaw').textContent = prettyBounded(data);
    $('conceptMap').textContent = String(data?.concept_map ?? data?.summary ?? data?.text ?? '(empty)');

    if (data?.intercepted && data?.artifact_id) {
      $('artifactId').value = String(data.artifact_id);
      const orig = Number(data.original_tokens || 0);
      const comp = Number(data.compressed_tokens || 0);
      const pct = orig > 0 ? Math.round(((orig - comp) / orig) * 100) : 0;
      say(
        statusEl,
        `Intercepted in ${ms} ms · artifact_id=${data.artifact_id} · ${orig} -> ${comp} tokens (${pct}% saved, ${data.byte_size ?? '?'} B archived).`,
        'ok',
      );
      refreshProxyState();
    } else {
      say(
        statusEl,
        `PassThrough in ${ms} ms · ${data?.token_count ?? '?'} tokens (below proxy airlock_threshold; add more text to trigger archival).`,
        'warn',
      );
    }
  } catch (e) {
    $('conceptMap').textContent = '';
    $('ingestRaw').textContent = '';
    say(statusEl, `Airlock ingest failed: ${e.message}`, 'bad');
  } finally {
    $('ingestBtn').disabled = false;
  }
});

for (const btn of document.querySelectorAll('[data-query-preset]')) {
  btn.addEventListener('click', () => {
    $('airlockQuery').value = btn.getAttribute('data-query-preset') || '';
  });
}

$('queryBtn').addEventListener('click', async () => {
  const statusEl = $('queryStatus');
  let pxBase;
  try {
    pxBase = checkedBase($('proxyBase').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }
  const artifactId = $('artifactId').value.trim().slice(0, 128);
  const query = $('airlockQuery').value.trim().slice(0, 512);
  if (!artifactId) {
    say(statusEl, 'Ingest a payload first (or paste an existing artifact_id).', 'bad');
    return;
  }
  if (!query) {
    say(statusEl, 'Enter a slice query such as lines:1-8, jsonpath:$.services[0], or regex:degraded.', 'bad');
    return;
  }

  $('queryBtn').disabled = true;
  say(statusEl, `Querying ${artifactId} with ${query}…`);
  try {
    const { data, ms } = await requestJson(`${pxBase}/nexus/airlock/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ artifact_id: artifactId, query }),
    });
    const matched = String(data?.matched_content ?? '(no matched content)');
    const prov = data?.provenance ? `Provenance: ${data.provenance}\n\n` : '';
    $('queryMatch').textContent = `${prov}${matched}`.slice(0, MAX_OUT_CHARS);
    $('queryRaw').textContent = prettyBounded(data);
    say(statusEl, `Slice extracted in ${ms} ms (${matched.length} chars).`, 'ok');
  } catch (e) {
    $('queryMatch').textContent = '';
    $('queryRaw').textContent = '';
    say(statusEl, `Airlock query failed: ${e.message}`, 'bad');
  } finally {
    $('queryBtn').disabled = false;
  }
});

/* ---------------------------------------------------------------- 4. Capability Tool Router */

/** Renders routed ToolCard rows into #toolBody safely. */
function renderToolRows(entries) {
  if (!entries.length) {
    $('toolBody').replaceChildren(makeRow(['(none)', '—', 'No ToolCards matched or none are registered in proxy SQLite yet.', '—', '—']));
    return;
  }
  $('toolBody').replaceChildren(...entries.map((entry) => {
    const card = entry.card || entry;
    const scoreText = typeof entry.score === 'number'
      ? `${entry.score.toFixed(3)} / ${(entry.bm25_score ?? 0).toFixed(3)} / ${(entry.vector_score ?? 0).toFixed(3)}`
      : '—';
    const risk = String(card.side_effect_level || 'readonly');
    const badge = risk === 'destructive' ? 'bad' : (risk === 'write' ? 'warn' : 'ok');
    return makeRow([
      String(card.id || `${card.server_name || '?'}:${card.tool_name || '?'}`),
      String(card.compact_signature || '—'),
      String(card.one_line_purpose || '—'),
      { text: risk, badge },
      { text: scoreText, className: 'num' },
    ]);
  }));
}

$('routeBtn').addEventListener('click', async () => {
  const statusEl = $('toolStatus');
  let pxBase;
  try {
    pxBase = checkedBase($('proxyBase').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }
  // SECURITY: query capped to the proxy route's 1024-char limit and URL-encoded (CWE-20).
  const q = $('toolQuery').value.trim().slice(0, 1024);
  const topK = boundedNum('toolTopK', 1, 25, 5, true);
  const params = new URLSearchParams({ q, top_k: String(topK) });

  $('routeBtn').disabled = true;
  say(statusEl, `Calling GET /nexus/tools/route?${params.toString()}…`);
  try {
    const { data, ms } = await requestJson(`${pxBase}/nexus/tools/route?${params.toString()}`);
    const results = Array.isArray(data?.results) ? data.results : [];
    renderToolRows(results);
    $('toolRaw').textContent = prettyBounded(data);
    say(statusEl, `Routed ${results.length} ToolCard(s) in ${ms} ms (top_k=${topK}).`, 'ok');
  } catch (e) {
    $('toolBody').replaceChildren();
    $('toolRaw').textContent = '';
    say(statusEl, `Tool routing failed: ${e.message}`, 'bad');
  } finally {
    $('routeBtn').disabled = false;
  }
});

$('listToolsBtn').addEventListener('click', async () => {
  const statusEl = $('toolStatus');
  let pxBase;
  try {
    pxBase = checkedBase($('proxyBase').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }
  $('listToolsBtn').disabled = true;
  say(statusEl, 'Listing all registered ToolCards from GET /nexus/tools…');
  try {
    const { data, ms } = await requestJson(`${pxBase}/nexus/tools`);
    const tools = Array.isArray(data?.tools) ? data.tools : [];
    renderToolRows(tools);
    $('toolRaw').textContent = prettyBounded(data);
    say(statusEl, `${tools.length} registered ToolCard(s) loaded in ${ms} ms.`, 'ok');
  } catch (e) {
    $('toolBody').replaceChildren();
    $('toolRaw').textContent = '';
    say(statusEl, `Listing ToolCards failed: ${e.message}`, 'bad');
  } finally {
    $('listToolsBtn').disabled = false;
  }
});

/* ---------------------------------------------------------------- Localhost Origin Guard */

// The CORS headers of runtime and proxy allow only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any
// other origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  say(
    $('connStatus'),
    'This copy of the page is not served from your own computer, so the browser will not show it the answers of runtime and proxy. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/',
    'bad',
  );
} else {
  checkDualHealthAndModels();
  refreshProxyState();
}
