/*
 * File: site/examples/apps/runtime-inspector/app.js
 * Purpose: Standalone zero-build inspector for nexus-runtime (default http://127.0.0.1:11436)
 *          exercising real metadata, configuration, swarm status, and analytic hardware
 *          roofline preflight endpoints with zero mocks.
 *
 * Endpoints exercised:
 *   - GET  /api/version                  -> runtime semantic version
 *   - GET  /api/tags                     -> Ollama-compatible discovered model list + sizes
 *   - GET  /v1/nexus/direct-load         -> machine-wide direct GGUF/Ollama/LM Studio settings
 *   - GET  /v1/nexus/retrieval/settings  -> machine-wide retrieval defaults & persisted profile
 *   - GET  /v1/nexus/swarm/status        -> peer swarm networking, kill switch & peer count
 *   - POST /v1/nexus/tune-for-device     -> non-mutating (`apply: false`) roofline preflight
 *
 * Inputs / Outputs & Trust Boundaries:
 *   - Inputs: loopback runtime address, optional memory-only management token, and numeric
 *     roofline preflight inputs (RAM GB, model scale in B params, target tok/s, context, mode).
 *   - Outputs: real HTTP requests to loopback nexus-runtime; untrusted JSON responses rendered
 *     strictly as plain text via DOM textContent/createElement.
 *
 * Security Controls:
 *   - SSRF / egress restriction (CWE-918, NIST SC-7): strict loopback allow-list regex
 *     `/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/` plus URL port validation before
 *     any fetch(); `credentials: 'omit'` and `redirect: 'error'` on every call.
 *   - XSS prevention (CWE-79, OWASP A03, ASVS V5.3): ZERO innerHTML anywhere; textContent and
 *     createElement only.
 *   - CSP compliance (ASVS V14.4): external script only, zero inline styles or event handlers.
 *   - Input & resource bounds (CWE-20, CWE-400): numeric ranges and mode enum allow-list are
 *     enforced before sending; every request uses an AbortController timeout; displayed JSON is
 *     bounded in length.
 *   - Secret hygiene (CWE-312, CWE-798): optional management token is read directly from the
 *     password input into request headers in memory only; never persisted, echoed, or logged.
 *
 * Dependencies: none (standard browser Fetch and DOM APIs only).
 */
'use strict';

/** Shorthand for document.getElementById. */
const $ = (id) => document.getElementById(id);

/** SECURITY: strict loopback origin allow-list regex (CWE-918, NIST SC-7). */
const LOOPBACK_RE = /^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/;

/** SECURITY: allow-list of valid ModelExecutionMode wire strings (CWE-20). */
const ALLOWED_MODES = new Set(['standard_proxy', 'native_nexus', 'mamba_hybrid', 'fourth_mode']);

const REQUEST_TIMEOUT_MS = 15000;
const MAX_OUT_CHARS = 60000;

/**
 * Validates and normalizes a loopback-only HTTP base URL.
 * @param {string} raw  user-entered runtime origin
 * @returns {string} normalized loopback origin without trailing slash
 * @throws {Error} when the input is not a valid loopback http origin
 * Security: blocks SSRF and non-loopback exfiltration (CWE-918, CWE-20).
 */
function checkedBase(raw) {
  const cleaned = String(raw || '').trim().replace(/\/+$/, '');
  // SECURITY: allow-list regex check before URL parsing (CWE-918).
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

/** Updates a status line using textContent only (CWE-79). */
function say(el, text, kind = '') {
  el.textContent = text;
  el.className = `status ${kind}`.trim();
}

/** Clamps a numeric input element into [lo, hi] (CWE-20). */
function boundedNum(id, lo, hi, fallback, asInt = false) {
  const v = Number($(id).value);
  if (!Number.isFinite(v)) return fallback;
  const clamped = Math.min(hi, Math.max(lo, v));
  return asInt ? Math.round(clamped) : clamped;
}

/** Formats JSON with a strict character cap to prevent DOM exhaustion (CWE-400). */
function prettyBounded(value) {
  const text = JSON.stringify(value, null, 2);
  if (text.length <= MAX_OUT_CHARS) return text;
  return `${text.slice(0, MAX_OUT_CHARS)}\n… (truncated at ${MAX_OUT_CHARS} chars)`;
}

/** Formats a byte count cleanly in MiB or GiB. */
function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

/**
 * Executes a bounded JSON HTTP request against loopback nexus-runtime.
 * @param {string}      url        validated loopback URL
 * @param {RequestInit} init       fetch options
 * @param {number}      timeoutMs  request timeout in milliseconds
 * @returns {Promise<{data: any, status: number, ms: number}>}
 * @throws {Error} on timeout, network error, or non-2xx status
 * Security: AbortController timeout (CWE-400), no cookies, no redirects (CWE-918).
 */
async function requestJson(url, init = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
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
    return { data: body, status: res.status, ms };
  } catch (e) {
    if (e.name === 'AbortError') throw new Error(`Timed out after ${Math.round(timeoutMs / 1000)} s.`);
    if (e instanceof TypeError) {
      throw new Error('Could not reach nexus-runtime. Is it running on loopback, and is this page served from 127.0.0.1 or localhost?');
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/** Creates a table row safely using textContent only (CWE-79). */
function makeRow(cells) {
  const tr = document.createElement('tr');
  for (const cell of cells) {
    const td = document.createElement('td');
    if (typeof cell === 'string') {
      td.textContent = cell;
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

/** Populates a two-column key/value table safely. */
function renderKvTable(tbody, pairs) {
  tbody.replaceChildren(...pairs.map(([k, v]) => {
    if (v && typeof v === 'object' && 'badge' in v) {
      return makeRow([k, v]);
    }
    const text = v === null || v === undefined ? 'null' : (typeof v === 'object' ? JSON.stringify(v) : String(v));
    return makeRow([k, text]);
  }));
}

/* ---------------------------------------------------------------- 1-3. Five Runtime GET Probes */

/**
 * Request headers with the management token, when the reader typed one.
 * SECURITY: the token is read into memory only for this one request, goes to the checked loopback address only, and is
 * never stored, shown or put into a URL (CWE-312, CWE-598).
 * @param {Record<string,string>} base headers that are sent in any case
 * @returns {Record<string,string>}
 */
function withToken(base = {}) {
  const tok = $('mgmtToken').value.trim();
  return tok ? { ...base, Authorization: `Bearer ${tok}` } : base;
}

/** Queries /api/version, /api/tags, /v1/nexus/direct-load, /v1/nexus/retrieval/settings, and /v1/nexus/swarm/status. */
async function inspectAllRuntimeEndpoints() {
  const connEl = $('connStatus');
  let base;
  try {
    base = checkedBase($('base').value);
  } catch (e) {
    say(connEl, e.message, 'bad');
    return;
  }

  $('inspectAll').disabled = true;
  say(connEl, `Inspecting 5 read endpoints on ${base}…`);

  const [verRes, tagsRes, dlRes, retRes, swarmRes] = await Promise.allSettled([
    requestJson(`${base}/api/version`),
    requestJson(`${base}/api/tags`),
    // This answer names folders of the computer, so a runtime with a management token asks for it (CWE-200).
    requestJson(`${base}/v1/nexus/direct-load`, { headers: withToken() }),
    requestJson(`${base}/v1/nexus/retrieval/settings`),
    requestJson(`${base}/v1/nexus/swarm/status`),
  ]);

  let okCount = 0;

  // 1. Version + Tags
  const combinedTagsRaw = {};
  const verText = verRes.status === 'fulfilled'
    ? (okCount += 1, combinedTagsRaw.version = verRes.value.data, `v${verRes.value.data?.version ?? '?'} (${verRes.value.ms} ms)`)
    : (combinedTagsRaw.version_error = verRes.reason.message, `version error: ${verRes.reason.message}`);

  if (tagsRes.status === 'fulfilled') {
    okCount += 1;
    const d = tagsRes.value.data || {};
    combinedTagsRaw.tags = d;
    const models = Array.isArray(d.models) ? d.models : [];
    const rows = models.length
      ? models.map((m) => makeRow([
          String(m.name || m.model || '?'),
          String(m.details?.format || '—'),
          String(m.details?.quantization_level || '—'),
          String(m.details?.nexus_direct_label || '—'),
          { text: formatBytes(m.size), className: 'num' },
        ]))
      : [makeRow(['(no models discovered)', '—', '—', '—', '—'])];
    $('tagsBody').replaceChildren(...rows);
    say(
      $('versionSummary'),
      `Runtime ${verText} · ${models.length} tagged model(s) in ${tagsRes.value.ms} ms · offline=${String(d.offline ?? false)} · hidden_remote=${d.provider_declared_hidden_offline ?? 0}.`,
      verRes.status === 'fulfilled' ? 'ok' : 'warn',
    );
  } else {
    combinedTagsRaw.tags_error = tagsRes.reason.message;
    $('tagsBody').replaceChildren();
    say($('versionSummary'), `Runtime ${verText} · /api/tags failed: ${tagsRes.reason.message}`, 'bad');
  }
  $('tagsRaw').textContent = prettyBounded(combinedTagsRaw);

  // 2. Direct-Load Settings (GET /v1/nexus/direct-load)
  if (dlRes.status === 'fulfilled') {
    okCount += 1;
    const s = dlRes.value.data?.settings || {};
    renderKvTable($('directLoadBody'), [
      ['enabled', { text: String(Boolean(s.enabled)), badge: s.enabled ? 'ok' : 'warn' }],
      ['transcode', String(s.transcode ?? 'none')],
      ['ollama store discovery', String(Boolean(s.ollama))],
      ['lmstudio store discovery', String(Boolean(s.lmstudio))],
      ['max_transcoded_mb', s.max_transcoded_mb === null || s.max_transcoded_mb === undefined ? 'unlimited (null)' : `${s.max_transcoded_mb} MiB`],
      ['verify_ollama_digest', String(Boolean(s.verify_ollama_digest))],
    ]);
    $('directLoadRaw').textContent = prettyBounded(dlRes.value.data);
    say($('directLoadStatus'), `Loaded direct-load settings in ${dlRes.value.ms} ms.`, 'ok');
  } else {
    $('directLoadBody').replaceChildren();
    $('directLoadRaw').textContent = '';
    say($('directLoadStatus'), `GET /v1/nexus/direct-load failed: ${dlRes.reason.message}`, 'bad');
  }

  // 3. Retrieval Settings (GET /v1/nexus/retrieval/settings)
  if (retRes.status === 'fulfilled') {
    okCount += 1;
    const d = retRes.value.data || {};
    const s = d.settings || {};
    const profileKeys = s.profile && typeof s.profile === 'object' ? Object.keys(s.profile) : [];
    renderKvTable($('retrievalBody'), [
      ['ok', { text: String(Boolean(d.ok)), badge: d.ok ? 'ok' : 'bad' }],
      ['persisted', String(Boolean(d.persisted))],
      ['allow_model_defaults', String(Boolean(s.allow_model_defaults))],
      ['profile overrides', profileKeys.length ? JSON.stringify(s.profile) : '{} (using runtime/model defaults)'],
    ]);
    $('retrievalRaw').textContent = prettyBounded(d);
    say($('retrievalStatus'), `Loaded retrieval settings in ${retRes.value.ms} ms.`, 'ok');
  } else {
    $('retrievalBody').replaceChildren();
    $('retrievalRaw').textContent = '';
    say($('retrievalStatus'), `GET /v1/nexus/retrieval/settings failed: ${retRes.reason.message}`, 'bad');
  }

  // 4. Swarm Status (GET /v1/nexus/swarm/status)
  if (swarmRes.status === 'fulfilled') {
    okCount += 1;
    const d = swarmRes.value.data || {};
    const swarms = Array.isArray(d.swarms) ? d.swarms : [];
    const stateBadge = d.kill_engaged ? 'bad' : (d.state === 'on' || d.state === 'active' ? 'ok' : 'warn');
    renderKvTable($('swarmBody'), [
      ['state', { text: String(d.state ?? 'unknown'), badge: stateBadge }],
      ['networking', String(d.networking ?? '—')],
      ['kill_engaged', { text: String(Boolean(d.kill_engaged)), badge: d.kill_engaged ? 'bad' : 'ok' }],
      ['lan_listen', String(Boolean(d.lan_listen))],
      ['peers', String(d.peers ?? 0)],
      ['node_id', d.node_id ?? 'null'],
      ['public_address', d.public_address ?? 'null'],
      ['active swarms', swarms.length ? JSON.stringify(swarms) : '[] (none)'],
      ['last_event', d.last_event ?? 'null'],
      ['error', d.error ?? 'null'],
    ]);
    $('swarmRaw').textContent = prettyBounded(d);
    say($('swarmStatus'), `Loaded swarm status in ${swarmRes.value.ms} ms.`, 'ok');
  } else {
    $('swarmBody').replaceChildren();
    $('swarmRaw').textContent = '';
    say($('swarmStatus'), `GET /v1/nexus/swarm/status failed: ${swarmRes.reason.message}`, 'bad');
  }

  if (okCount === 5) {
    say(connEl, `All 5 runtime inspection endpoints succeeded against ${base}.`, 'ok');
  } else if (okCount > 0) {
    say(connEl, `${okCount}/5 runtime endpoints succeeded; inspect the failed sections below.`, 'warn');
  } else {
    say(connEl, `Could not reach ${base}. Start nexus-runtime on loopback and try again.`, 'bad');
  }
  $('inspectAll').disabled = false;
}

$('inspectAll').addEventListener('click', inspectAllRuntimeEndpoints);

/* ---------------------------------------------------------------- 4. Roofline Preflight (POST /v1/nexus/tune-for-device) */

$('presetFeasible').addEventListener('click', () => {
  $('ramGb').value = '8';
  $('modelScaleB').value = '1';
  $('targetTps').value = '10';
  $('minCtx').value = '4096';
  $('prefMode').value = '';
});

$('presetRefused').addEventListener('click', () => {
  $('ramGb').value = '4';
  $('modelScaleB').value = '600';
  $('targetTps').value = '100';
  $('minCtx').value = '4096';
  $('prefMode').value = '';
});

/** Renders the roofline verdict, hardware summary, bottlenecks, and candidate matrix safely. */
function renderTuneResult(data) {
  const plan = data?.plan || {};
  const hw = data?.hardware || {};
  const verdict = String(plan.verdict || (plan.feasible ? 'FEASIBLE' : 'NOT_FEASIBLE_ON_THIS_PROFILE'));
  const isFeasible = Boolean(plan.feasible);

  const box = $('tuneVerdict');
  box.className = `reply ${isFeasible ? 'ok' : 'bad'}`;
  box.replaceChildren();

  const appendLine = (label, text) => {
    const row = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = `${label} `;
    row.append(strong, document.createTextNode(text)); // SECURITY: text nodes only (CWE-79)
    box.append(row);
  };

  appendLine('Verdict:', `${verdict} (applied=${String(Boolean(data?.applied))}, theoretical_roofline=${String(Boolean(plan.is_theoretical_roofline))})`);
  if (hw.cpu_logical_cores || hw.total_ram_bytes) {
    const hwDesc = `${hw.cpu_logical_cores ?? '?'} logical cores (${hw.arch || '?'}/${hw.os || '?'}, SIMD ${hw.active_simd || '?'}) · RAM ${formatBytes(hw.available_ram_bytes)} free / ${formatBytes(hw.total_ram_bytes)} total · storage ${hw.storage?.storage_type || '?'}`;
    appendLine('Probed host:', hwDesc);
  }
  if (plan.recommended) {
    const rec = plan.recommended;
    appendLine(
      'Recommended:',
      `${rec.mode} / ${rec.tier} tier · est. peak ${Math.round(rec.estimated_peak_ram_mb ?? 0)} MiB RAM · optimistic bound ${(rec.analytic_optimistic_tps_bound ?? 0).toFixed(1)} tok/s · context ${rec.context_tokens ?? '?'} · limiter: ${rec.limiting_factor || 'none'}`,
    );
  }
  if (Array.isArray(plan.bottlenecks) && plan.bottlenecks.length) {
    appendLine('Bottlenecks:', plan.bottlenecks.join(' | '));
  }
  if (plan.measurement_disclaimer) {
    appendLine('Note:', String(plan.measurement_disclaimer));
  }

  const candidates = Array.isArray(plan.candidates) ? plan.candidates : [];
  $('tuneCandidatesBody').replaceChildren(...candidates.map((c) => makeRow([
    String(c.mode || '?'),
    String(c.tier || '?'),
    { text: c.feasible ? 'yes' : 'no', badge: c.feasible ? 'ok' : 'bad' },
    { text: `${Math.round(c.estimated_peak_ram_mb ?? 0)} MiB`, className: 'num' },
    { text: `${(c.analytic_optimistic_tps_bound ?? 0).toFixed(1)} tok/s`, className: 'num' },
    { text: String(c.context_tokens ?? '?'), className: 'num' },
    String(c.limiting_factor || '—'),
  ])));

  $('tuneRaw').textContent = prettyBounded(data);
}

$('runTune').addEventListener('click', async () => {
  const statusEl = $('tuneStatus');
  let base;
  try {
    base = checkedBase($('base').value);
  } catch (e) {
    say(statusEl, e.message, 'bad');
    return;
  }

  // SECURITY: clamp all numeric parameters to the server's documented valid intervals (CWE-20).
  const ramGb = boundedNum('ramGb', 0.5, 16384, 16, false);
  const maxRamBudgetMb = Math.min(16777216, Math.max(256, Math.round(ramGb * 1024)));
  const modelSizeB = boundedNum('modelScaleB', 0.1, 1000, 7, false);
  const targetTps = boundedNum('targetTps', 0.5, 1000, 12, false);
  const minContextTokens = boundedNum('minCtx', 256, 1048576, 4096, true);
  const modeRaw = $('prefMode').value.trim();

  const body = {
    model_size_b: modelSizeB,
    target_tps: targetTps,
    min_context_tokens: minContextTokens,
    max_ram_budget_mb: maxRamBudgetMb,
    apply: false,
  };
  if (ALLOWED_MODES.has(modeRaw)) {
    body.preferred_mode = modeRaw;
  }

  const headers = withToken({ 'Content-Type': 'application/json' });

  $('runTune').disabled = true;
  say(statusEl, `Posting roofline preflight (${modelSizeB}B @ ${targetTps} tok/s, ${ramGb} GB RAM budget)…`);
  try {
    const { data, ms } = await requestJson(`${base}/v1/nexus/tune-for-device`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
    renderTuneResult(data);
    const verdict = data?.plan?.verdict || 'unknown';
    say(
      statusEl,
      `Roofline preflight finished in ${ms} ms · verdict=${verdict} · ${(data?.plan?.candidates || []).length} candidate(s) evaluated.`,
      data?.plan?.feasible ? 'ok' : 'warn',
    );
  } catch (e) {
    $('tuneVerdict').textContent = '';
    $('tuneVerdict').className = 'reply';
    $('tuneCandidatesBody').replaceChildren();
    $('tuneRaw').textContent = '';
    say(statusEl, `POST /v1/nexus/tune-for-device failed: ${e.message}`, 'bad');
  } finally {
    $('runTune').disabled = false;
  }
});

/* ---------------------------------------------------------------- Localhost Origin Guard */

// The runtime's CORS header allows only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any other
// origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  say(
    $('connStatus'),
    "This copy of the page is not served from your own computer, so the browser will not show it the runtime's answers. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/",
    'bad',
  );
} else {
  inspectAllRuntimeEndpoints();
}
