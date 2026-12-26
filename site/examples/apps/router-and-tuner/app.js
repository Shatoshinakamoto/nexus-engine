/**
 * File: site/examples/apps/router-and-tuner/app.js
 * Purpose: Zero-mock browser controller for the NEXUS MCP Tool Router,
 *          Speculative Decoding Prompt-Lookup Preview, Hardware Roofline
 *          Device Tuner, and Live Runtime Config Inspector.
 * Inputs:  User-entered loopback URLs for nexus-proxy (:11435) and nexus-runtime (:11436),
 *          an optional memory-only management Bearer token, semantic routing queries,
 *          token ID sequences, and hardware roofline parameters.
 * Outputs: Live loopback HTTP requests and DOM-safe tables/summaries built strictly
 *          with document.createElement and textContent.
 * Trust boundary: Localhost browser page -> loopback nexus-proxy and nexus-runtime.
 *                 All JSON payloads and error strings are treated as untrusted text.
 * Security controls:
 *   - CWE-918 / NIST SC-7: Strict loopback allow-list regex
 *     /^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/ with port/credential checks,
 *     credentials: 'omit', redirect: 'error', cache: 'no-store'.
 *   - CWE-79 / OWASP A03: Constructs all DOM nodes via createElement and textContent
 *     only (no raw HTML injection sinks, no eval, no inline styles).
 *   - CWE-312 / CWE-798: Management Bearer token is read transiently from the password
 *     input only when attaching the Authorization header; never stored in Web Storage,
 *     cookies, or logs.
 *   - CWE-20 / CWE-400: All numeric inputs, token arrays, and raw JSON displays are
 *     strictly bounded; every fetch carries an AbortController timeout (15 s).
 * Dependencies: Browser Fetch API and DOM APIs only.
 */
'use strict';

const LOOPBACK_RE = /^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/;
const REQUEST_TIMEOUT_MS = 15000;
const MAX_RAW_CHARS = 32768;
const MAX_PROMPT_TOKENS = 8192;
const MAX_CONTINUATION_TOKENS = 512;
const MAX_TOKEN_ID = 500000;
/**
 * The modes that `preferred_mode` may hold: exactly the names of `ModelExecutionMode` in
 * crates/nexus-runtime/src/hardware.rs. The runtime refuses any other name with HTTP 422.
 * SECURITY: allow-list, so a changed page cannot send free text here (CWE-20).
 */
const ALLOWED_MODES = new Set(['standard_proxy', 'native_nexus', 'mamba_hybrid', 'fourth_mode']);

const $ = (id) => document.getElementById(id);

/* ---------------------------------------------------------- Security & Format Helpers */

/**
 * Validates that a base URL strictly targets loopback HTTP with no credentials, path, or query.
 * Security: prevents SSRF / cross-origin token exfiltration (CWE-918, NIST SC-7).
 */
function checkedBase(raw, label) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '');
  if (!LOOPBACK_RE.test(trimmed)) {
    throw new Error(`${label} must match http://127.0.0.1:<port> or http://localhost:<port>.`);
  }
  const parsed = new URL(trimmed);
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new Error(`${label} must be a bare loopback origin with no credentials or path.`);
  }
  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error(`${label} port must be between 1 and 65535.`);
    }
  }
  return trimmed;
}

/** Updates a status box safely via textContent only (CWE-79). */
function setStatus(el, text, tone = '') {
  el.textContent = text;
  el.className = tone ? `status ${tone}` : 'status';
}

/** Updates a badge element via textContent only (CWE-79). */
function setBadge(el, text, tone = '') {
  el.textContent = text;
  el.className = tone ? `badge ${tone}` : 'badge';
}

/** Parses and clamps a numeric input value into [min, max] (CWE-20). */
function boundedNumber(id, min, max, fallback, integer) {
  const raw = Number($(id).value);
  if (!Number.isFinite(raw)) return fallback;
  const clamped = Math.min(max, Math.max(min, raw));
  return integer ? Math.round(clamped) : clamped;
}

/**
 * Parses a comma- or whitespace-separated list of non-negative integer token IDs.
 * Security: enforces the runtime's exact array length and MAX_TOKEN_ID caps (CWE-20, CWE-400).
 */
function parseTokenIds(raw, maxLen, fieldLabel) {
  const cleaned = String(raw || '').trim();
  if (!cleaned) return [];
  const parts = cleaned.split(/[\s,]+/).filter(Boolean);
  if (parts.length > maxLen) {
    throw new Error(`${fieldLabel} exceeds maximum length of ${maxLen} tokens.`);
  }
  const ids = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      throw new Error(`${fieldLabel} contains a non-integer token ID: "${part.slice(0, 24)}".`);
    }
    const n = Number(part);
    if (!Number.isSafeInteger(n) || n < 0 || n > MAX_TOKEN_ID) {
      throw new Error(`${fieldLabel} token IDs must be between 0 and ${MAX_TOKEN_ID}.`);
    }
    ids.push(n);
  }
  return ids;
}

/** Formats a byte count into human-readable GiB/MiB text. */
function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '—';
  const gib = n / (1024 ** 3);
  if (gib >= 1) return `${gib.toFixed(1)} GiB`;
  return `${Math.round(n / (1024 ** 2))} MiB`;
}

/** Formats JSON with a hard character cap so huge payloads never stall the DOM (CWE-400). */
function prettyBounded(value) {
  let text;
  try {
    text = JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  if (text.length > MAX_RAW_CHARS) {
    return `${text.slice(0, MAX_RAW_CHARS)}\n… [truncated to ${MAX_RAW_CHARS} chars]`;
  }
  return text;
}

/**
 * Builds a table row strictly with createElement and textContent (CWE-79).
 * Each cell spec is either a string or { text, className, badge }.
 */
function makeRow(cells) {
  const tr = document.createElement('tr');
  for (const cell of cells) {
    const td = document.createElement('td');
    if (cell && typeof cell === 'object') {
      if (cell.className) td.className = cell.className;
      if (cell.badge) {
        const span = document.createElement('span');
        span.className = `badge ${cell.badge}`;
        span.textContent = String(cell.text ?? '');
        td.appendChild(span);
      } else {
        td.textContent = String(cell.text ?? '');
      }
    } else {
      td.textContent = String(cell ?? '');
    }
    tr.appendChild(td);
  }
  return tr;
}

/** Appends a bold label + plain text line to a summary container (CWE-79). */
function appendSummaryLine(container, label, value) {
  const row = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = `${label} `;
  row.append(strong, document.createTextNode(String(value)));
  container.appendChild(row);
}

/**
 * Issues a bounded loopback JSON fetch with AbortController timeout and redirect refusal.
 * Security: credentials omitted, redirects refused, timeout enforced (CWE-918, CWE-400).
 */
async function requestJson(url, opts = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const started = performance.now();
  try {
    const res = await fetch(url, {
      method: opts.method || 'GET',
      headers: opts.headers || {},
      body: opts.body,
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      signal: controller.signal,
    });
    const elapsedMs = Math.round(performance.now() - started);
    const text = await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text.slice(0, 1024) };
      }
    }
    if (!res.ok) {
      const detail =
        (data && (data.error || data.message || data.refused)) ||
        res.statusText ||
        'request failed';
      throw new Error(`HTTP ${res.status}: ${String(detail).slice(0, 240)}`);
    }
    return { data, ms: elapsedMs, status: res.status };
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error(`Timed out after ${REQUEST_TIMEOUT_MS / 1000} s.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Builds the Authorization header from the token field, or no header when the field is empty.
 * A proxy or runtime that was started with NEXUS_MANAGEMENT_TOKEN answers 401 without it: the proxy on every route
 * but the model calls, so also on the two read-only tool routes of this page (docs/features/local-request-gate.md).
 * SECURITY: the token is read from page memory for this one request and never stored or printed (CWE-312). Every caller
 * sends it only to an address that checkedBase() accepted, so it cannot leave this computer (CWE-918, CWE-522).
 * @returns {Record<string, string>} the header, or an empty object
 */
function tokenHeaders() {
  const token = $('mgmtToken').value.trim();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

/**
 * Builds the request headers for the runtime's POST routes: a JSON body, and the token when one was typed in.
 * SECURITY: see tokenHeaders().
 * @returns {Record<string, string>} the headers
 */
function runtimeMgmtHeaders() {
  return { 'Content-Type': 'application/json', ...tokenHeaders() };
}

/* ---------------------------------------------------------- Panel 1 & 5: Health & Runtime Config */

function renderRuntimeConfig(data) {
  const hw = data?.hardware || {};
  const cfg = data?.runtime_config || {};
  const matrix = Array.isArray(data?.auto_matrix) ? data.auto_matrix : [];

  const hwBox = $('cfgHardware');
  hwBox.className = 'reply ok';
  hwBox.replaceChildren();
  appendSummaryLine(
    hwBox,
    'Host hardware:',
    `${hw.cpu_logical_cores ?? '?'} logical cores (${hw.arch || '?'}/${hw.os || '?'}, SIMD ${hw.active_simd || '?'}) · RAM ${formatBytes(hw.available_ram_bytes)} free / ${formatBytes(hw.total_ram_bytes)} total · storage ${hw.storage?.storage_type || '?'}`,
  );

  const activeRows = Object.entries(cfg).map(([k, v]) =>
    makeRow([k, typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? 'null')]),
  );
  $('cfgActiveBody').replaceChildren(...activeRows);

  const matrixRows = matrix.map((entry, idx) => {
    const label = entry.scale_label || entry.label || (entry.model_size_b != null ? `${entry.model_size_b}B` : `#${idx + 1}`);
    const p = entry.profile || entry;
    return makeRow([
      String(label),
      String(p.model_mode || p.mode || '?'),
      String(p.quality_tier || p.tier || '?'),
      { text: p.ram_budget_mb != null ? `${Math.round(p.ram_budget_mb)} MiB` : '—', className: 'num' },
      { text: String(p.context_tokens ?? '—'), className: 'num' },
    ]);
  });
  $('cfgMatrixBody').replaceChildren(...matrixRows);
  $('cfgRaw').textContent = prettyBounded(data);
}

async function inspectRuntimeConfig() {
  const statusEl = $('cfgStatus');
  let base;
  try {
    base = checkedBase($('runtimeBase').value, 'Runtime URL');
  } catch (err) {
    setStatus(statusEl, err.message, 'bad');
    return false;
  }

  $('refreshConfigBtn').disabled = true;
  setStatus(statusEl, 'Fetching GET /v1/nexus/runtime/config…');
  try {
    const { data, ms } = await requestJson(`${base}/v1/nexus/runtime/config`);
    renderRuntimeConfig(data);
    setStatus(statusEl, `Loaded live runtime config in ${ms} ms.`, 'ok');
    return true;
  } catch (err) {
    $('cfgHardware').replaceChildren();
    $('cfgHardware').className = 'reply';
    $('cfgActiveBody').replaceChildren();
    $('cfgMatrixBody').replaceChildren();
    $('cfgRaw').textContent = '';
    setStatus(statusEl, `GET /v1/nexus/runtime/config failed: ${err.message}`, 'bad');
    return false;
  } finally {
    $('refreshConfigBtn').disabled = false;
  }
}

async function checkBothServices() {
  const statusEl = $('connStatus');
  let proxyBase;
  let runtimeBase;
  try {
    proxyBase = checkedBase($('proxyBase').value, 'Proxy URL');
    runtimeBase = checkedBase($('runtimeBase').value, 'Runtime URL');
  } catch (err) {
    setStatus(statusEl, err.message, 'bad');
    return;
  }

  $('checkHealthBtn').disabled = true;
  setStatus(statusEl, 'Probing nexus-proxy (:11435) and nexus-runtime (:11436)…');

  const [proxyRes, runtimeRes] = await Promise.allSettled([
    requestJson(`${proxyBase}/health`),
    requestJson(`${runtimeBase}/health`),
  ]);

  let proxyOk = false;
  let runtimeOk = false;

  if (proxyRes.status === 'fulfilled') {
    proxyOk = true;
    setBadge($('proxyHealthBadge'), `online (${proxyRes.value.ms} ms)`, 'ok');
  } else {
    setBadge($('proxyHealthBadge'), 'offline / unreachable', 'bad');
  }

  if (runtimeRes.status === 'fulfilled') {
    runtimeOk = true;
    setBadge($('runtimeHealthBadge'), `online (${runtimeRes.value.ms} ms)`, 'ok');
    await inspectRuntimeConfig();
  } else {
    setBadge($('runtimeHealthBadge'), 'offline / unreachable', 'bad');
  }

  if (proxyOk && runtimeOk) {
    setStatus(statusEl, 'Both nexus-proxy and nexus-runtime responded on loopback.', 'ok');
  } else if (proxyOk || runtimeOk) {
    setStatus(
      statusEl,
      `Partial stack ready: proxy=${proxyOk ? 'online' : 'offline'}, runtime=${runtimeOk ? 'online' : 'offline'}. Panels for the online service remain usable.`,
      'warn',
    );
  } else {
    setStatus(
      statusEl,
      'Neither service answered on loopback. Start nexus-proxy (:11435) and/or nexus-runtime (:11436) locally and try again.',
      'bad',
    );
  }
  $('checkHealthBtn').disabled = false;
}

/* ---------------------------------------------------------- Panel 2: Semantic MCP Tool Routing */

function renderRouteResults(data) {
  const results = Array.isArray(data?.results) ? data.results : [];
  const rows = results.map((item) => {
    const card = item.card || item;
    const id = card.id || card.name || '?';
    const side = card.side_effect_level || card.risk_level || 'readonly';
    const lowConf = Boolean(item.low_confidence);
    return makeRow([
      String(id),
      { text: String(side), badge: side === 'readonly' ? 'ok' : 'warn' },
      { text: Number.isFinite(item.score) ? item.score.toFixed(3) : '—', className: 'num' },
      { text: Number.isFinite(item.bm25_score) ? item.bm25_score.toFixed(3) : '—', className: 'num' },
      { text: Number.isFinite(item.vector_score) ? item.vector_score.toFixed(3) : '—', className: 'num' },
      { text: lowConf ? 'low' : 'confident', badge: lowConf ? 'warn' : 'ok' },
    ]);
  });
  $('routeBody').replaceChildren(...rows);
  $('routeRaw').textContent = prettyBounded(data);
}

function renderToolCatalog(data) {
  const list = Array.isArray(data) ? data : (Array.isArray(data?.tools) ? data.tools : []);
  const rows = list.map((card) => {
    const side = card.side_effect_level || card.risk_level || 'readonly';
    return makeRow([
      String(card.id || card.name || '?'),
      { text: String(side), badge: side === 'readonly' ? 'ok' : 'warn' },
      { text: '—', className: 'num' },
      { text: '—', className: 'num' },
      { text: '—', className: 'num' },
      { text: 'catalog', badge: 'ok' },
    ]);
  });
  $('routeBody').replaceChildren(...rows);
  $('routeRaw').textContent = prettyBounded(data);
}

async function runToolRoute() {
  const statusEl = $('routeStatus');
  let base;
  try {
    base = checkedBase($('proxyBase').value, 'Proxy URL');
  } catch (err) {
    setStatus(statusEl, err.message, 'bad');
    return;
  }

  const query = $('routeQuery').value.trim().slice(0, 512);
  if (!query) {
    setStatus(statusEl, 'Enter a non-empty routing query.', 'warn');
    return;
  }
  // The proxy returns at most 25 tools, whatever is asked for, so the field stops there too (CWE-20).
  const topK = boundedNumber('routeTopK', 1, 25, 5, true);
  const url = `${base}/nexus/tools/route?q=${encodeURIComponent(query)}&top_k=${encodeURIComponent(String(topK))}`;

  $('runRouteBtn').disabled = true;
  setStatus(statusEl, `Routing "${query}" (top_k=${topK}) via nexus-proxy…`);
  try {
    const { data, ms } = await requestJson(url, { headers: tokenHeaders() });
    renderRouteResults(data);
    const count = Array.isArray(data?.results) ? data.results.length : 0;
    setStatus(statusEl, `Routed in ${ms} ms · ${count} ToolCard match(es) returned.`, count ? 'ok' : 'warn');
  } catch (err) {
    $('routeBody').replaceChildren();
    $('routeRaw').textContent = '';
    setStatus(statusEl, `GET /nexus/tools/route failed: ${err.message}`, 'bad');
  } finally {
    $('runRouteBtn').disabled = false;
  }
}

async function listRegisteredTools() {
  const statusEl = $('routeStatus');
  let base;
  try {
    base = checkedBase($('proxyBase').value, 'Proxy URL');
  } catch (err) {
    setStatus(statusEl, err.message, 'bad');
    return;
  }

  $('listToolsBtn').disabled = true;
  setStatus(statusEl, 'Fetching GET /nexus/tools from nexus-proxy…');
  try {
    const { data, ms } = await requestJson(`${base}/nexus/tools`, { headers: tokenHeaders() });
    renderToolCatalog(data);
    const count = Array.isArray(data) ? data.length : (Array.isArray(data?.tools) ? data.tools.length : 0);
    setStatus(statusEl, `Loaded ${count} registered ToolCard(s) in ${ms} ms.`, 'ok');
  } catch (err) {
    $('routeBody').replaceChildren();
    $('routeRaw').textContent = '';
    setStatus(statusEl, `GET /nexus/tools failed: ${err.message}`, 'bad');
  } finally {
    $('listToolsBtn').disabled = false;
  }
}

/* ---------------------------------------------------------- Panel 3: Speculative Decoding Preview */

function renderSpeculativeResult(data) {
  const totals = data?.totals || {};
  const cfg = data?.config || {};
  const ratio = Number.isFinite(totals.acceptance_ratio) ? totals.acceptance_ratio : 0;

  const box = $('specSummary');
  box.className = `reply ${ratio >= 0.5 ? 'ok' : 'warn'}`;
  box.replaceChildren();
  appendSummaryLine(box, 'Mode:', `${data?.mode || 'prompt-lookup'} (ngram_n=${cfg.ngram_n ?? '?'}, draft_m=${cfg.draft_m ?? '?'})`);
  appendSummaryLine(
    box,
    'Replay totals:',
    `${totals.steps ?? 0} step(s) · ${totals.proposed ?? 0} proposed · ${totals.matched ?? 0} matched · acceptance ${(ratio * 100).toFixed(1)}%`,
  );
  if (data?.note) {
    appendSummaryLine(box, 'Note:', data.note);
  }

  const steps = Array.isArray(data?.steps) ? data.steps : [];
  $('specStepsBody').replaceChildren(
    ...steps.map((s, idx) =>
      makeRow([
        { text: String(idx + 1), className: 'num' },
        { text: String(s.proposed ?? 0), className: 'num' },
        { text: String(s.matched ?? 0), className: 'num' },
        { text: s.mismatch_at != null ? String(s.mismatch_at) : '—', className: 'num' },
      ]),
    ),
  );
  $('specRaw').textContent = prettyBounded(data);
}

async function runSpeculativePreview() {
  const statusEl = $('specStatus');
  let base;
  let promptIds;
  let contIds;
  try {
    base = checkedBase($('runtimeBase').value, 'Runtime URL');
    promptIds = parseTokenIds($('specPromptIds').value, MAX_PROMPT_TOKENS, 'prompt_token_ids');
    contIds = parseTokenIds($('specContIds').value, MAX_CONTINUATION_TOKENS, 'continuation_token_ids');
    if (promptIds.length === 0) {
      throw new Error('prompt_token_ids must include at least one token ID.');
    }
  } catch (err) {
    setStatus(statusEl, err.message, 'bad');
    return;
  }

  const ngramN = boundedNumber('specNgramN', 1, 16, 6, true);
  const draftM = boundedNumber('specDraftM', 1, 64, 10, true);
  const body = {
    prompt_token_ids: promptIds,
    continuation_token_ids: contIds,
    ngram_n: ngramN,
    draft_m: draftM,
  };

  $('runSpecBtn').disabled = true;
  setStatus(statusEl, `Replaying prompt-lookup (${promptIds.length} prompt IDs, ${contIds.length} continuation IDs)…`);
  try {
    const { data, ms } = await requestJson(`${base}/v1/nexus/speculative/preview`, {
      method: 'POST',
      headers: runtimeMgmtHeaders(),
      body: JSON.stringify(body),
    });
    renderSpeculativeResult(data);
    const pct = ((data?.totals?.acceptance_ratio ?? 0) * 100).toFixed(1);
    setStatus(statusEl, `Speculative replay finished in ${ms} ms · acceptance ${pct}%.`, 'ok');
  } catch (err) {
    $('specSummary').replaceChildren();
    $('specSummary').className = 'reply';
    $('specStepsBody').replaceChildren();
    $('specRaw').textContent = '';
    setStatus(statusEl, `POST /v1/nexus/speculative/preview failed: ${err.message}`, 'bad');
  } finally {
    $('runSpecBtn').disabled = false;
  }
}

/* ---------------------------------------------------------- Panel 4: Hardware Roofline Device Tuner */

function renderTuneResult(data) {
  const plan = data?.plan || {};
  const hw = data?.hardware || {};
  const feasible = Boolean(plan.feasible);
  const verdict = String(plan.verdict || (feasible ? 'FEASIBLE' : 'NOT_FEASIBLE_ON_THIS_PROFILE'));

  const box = $('tuneVerdict');
  box.className = `reply ${feasible ? 'ok' : 'bad'}`;
  box.replaceChildren();

  appendSummaryLine(
    box,
    'Verdict:',
    `${verdict} (applied=${String(Boolean(data?.applied))}, theoretical_roofline=${String(Boolean(plan.is_theoretical_roofline))})`,
  );
  if (hw.cpu_logical_cores || hw.total_ram_bytes) {
    appendSummaryLine(
      box,
      'Probed host:',
      `${hw.cpu_logical_cores ?? '?'} cores (${hw.arch || '?'}/${hw.os || '?'}, SIMD ${hw.active_simd || '?'}) · RAM ${formatBytes(hw.available_ram_bytes)} free / ${formatBytes(hw.total_ram_bytes)} total`,
    );
  }
  if (plan.recommended) {
    const rec = plan.recommended;
    appendSummaryLine(
      box,
      'Recommended:',
      `${rec.mode} / ${rec.tier} · est. peak ${Math.round(rec.estimated_peak_ram_mb ?? 0)} MiB · optimistic bound ${(rec.analytic_optimistic_tps_bound ?? 0).toFixed(1)} tok/s · context ${rec.context_tokens ?? '?'} · limiter: ${rec.limiting_factor || 'none'}`,
    );
  }
  if (Array.isArray(plan.bottlenecks) && plan.bottlenecks.length) {
    appendSummaryLine(box, 'Bottlenecks:', plan.bottlenecks.join(' | '));
  }
  if (plan.measurement_disclaimer) {
    appendSummaryLine(box, 'Disclaimer:', plan.measurement_disclaimer);
  }

  const candidates = Array.isArray(plan.candidates) ? plan.candidates : [];
  $('tuneCandidatesBody').replaceChildren(
    ...candidates.map((c) =>
      makeRow([
        String(c.mode || '?'),
        String(c.tier || '?'),
        { text: c.feasible ? 'yes' : 'no', badge: c.feasible ? 'ok' : 'bad' },
        { text: `${Math.round(c.estimated_peak_ram_mb ?? 0)} MiB`, className: 'num' },
        { text: `${(c.analytic_optimistic_tps_bound ?? 0).toFixed(1)} tok/s`, className: 'num' },
        { text: String(c.context_tokens ?? '?'), className: 'num' },
        String(c.limiting_factor || '—'),
      ]),
    ),
  );
  $('tuneRaw').textContent = prettyBounded(data);
}

async function runRooflineTune() {
  const statusEl = $('tuneStatus');
  let base;
  try {
    base = checkedBase($('runtimeBase').value, 'Runtime URL');
  } catch (err) {
    setStatus(statusEl, err.message, 'bad');
    return;
  }

  const modelSizeB = boundedNumber('tuneModelB', 0.1, 1000, 7, false);
  const targetTps = boundedNumber('tuneTargetTps', 0.5, 1000, 12, false);
  const minContextTokens = boundedNumber('tuneMinCtx', 256, 1048576, 4096, true);
  const maxRamBudgetMb = boundedNumber('tuneRamMb', 256, 16777216, 16384, true);
  const prefRaw = $('tunePrefMode').value.trim();

  const body = {
    model_size_b: modelSizeB,
    target_tps: targetTps,
    min_context_tokens: minContextTokens,
    max_ram_budget_mb: maxRamBudgetMb,
    apply: false,
  };
  if (ALLOWED_MODES.has(prefRaw)) {
    body.preferred_mode = prefRaw;
  }

  $('runTuneBtn').disabled = true;
  setStatus(statusEl, `Posting roofline preflight (${modelSizeB}B @ ${targetTps} tok/s, ${maxRamBudgetMb} MiB RAM)…`);
  try {
    const { data, ms } = await requestJson(`${base}/v1/nexus/tune-for-device`, {
      method: 'POST',
      headers: runtimeMgmtHeaders(),
      body: JSON.stringify(body),
    });
    renderTuneResult(data);
    const verdict = data?.plan?.verdict || 'unknown';
    setStatus(
      statusEl,
      `Roofline preflight completed in ${ms} ms · verdict=${verdict}.`,
      data?.plan?.feasible ? 'ok' : 'warn',
    );
  } catch (err) {
    $('tuneVerdict').replaceChildren();
    $('tuneVerdict').className = 'reply';
    $('tuneCandidatesBody').replaceChildren();
    $('tuneRaw').textContent = '';
    setStatus(statusEl, `POST /v1/nexus/tune-for-device failed: ${err.message}`, 'bad');
  } finally {
    $('runTuneBtn').disabled = false;
  }
}

/* ---------------------------------------------------------- Event Wiring & Localhost Guard */

$('checkHealthBtn').addEventListener('click', checkBothServices);
$('clearTokenBtn').addEventListener('click', () => {
  $('mgmtToken').value = '';
  setStatus($('connStatus'), 'Cleared management token from page memory.', 'ok');
});

$('runRouteBtn').addEventListener('click', runToolRoute);
$('listToolsBtn').addEventListener('click', listRegisteredTools);
$('presetRouteSqlBtn').addEventListener('click', () => {
  $('routeQuery').value = 'query sqlite tables and inspect schema read only';
  $('routeTopK').value = '5';
});
$('presetRouteFsBtn').addEventListener('click', () => {
  $('routeQuery').value = 'find files matching pattern in local workspace';
  $('routeTopK').value = '5';
});

$('runSpecBtn').addEventListener('click', runSpeculativePreview);
$('presetSpecEchoBtn').addEventListener('click', () => {
  $('specPromptIds').value = '10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 10, 20, 30, 40';
  $('specContIds').value = '50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 999';
  $('specNgramN').value = '4';
  $('specDraftM').value = '10';
});
$('presetSpecNovelBtn').addEventListener('click', () => {
  $('specPromptIds').value = '10, 20, 30, 40, 50, 60, 70, 80';
  $('specContIds').value = '901, 902, 903, 904, 905, 906, 907, 908';
  $('specNgramN').value = '4';
  $('specDraftM').value = '8';
});

$('runTuneBtn').addEventListener('click', runRooflineTune);
$('presetTune7bBtn').addEventListener('click', () => {
  $('tuneModelB').value = '7';
  $('tuneTargetTps').value = '12';
  $('tuneMinCtx').value = '4096';
  $('tuneRamMb').value = '16384';
  $('tunePrefMode').value = '';
});
$('presetTune70bBtn').addEventListener('click', () => {
  $('tuneModelB').value = '70';
  $('tuneTargetTps').value = '60';
  $('tuneMinCtx').value = '8192';
  $('tuneRamMb').value = '4096';
  $('tunePrefMode').value = '';
});

$('refreshConfigBtn').addEventListener('click', inspectRuntimeConfig);

// The CORS headers of runtime and proxy allow only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any
// other origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  setStatus(
    $('connStatus'),
    'This copy of the page is not served from your own computer, so the browser will not show it the answers of runtime and proxy. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/',
    'bad',
  );
} else {
  checkBothServices();
}
