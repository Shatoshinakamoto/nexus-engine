// NEXUS Engine — Example Web Client (app.js)
// A complete, dependency-free client for the NEXUS Engine HTTP API.
// Talks to the loopback proxy (:11435) and native runtime (:11436).
// Falls back to DEMO MODE (replayed sample data) when no engine is reachable,
// so the UI and exact request/response shapes are always demonstrable.

(() => {
  'use strict';

  // ---- DOM ----------------------------------------------------------------
  const $ = (id) => document.getElementById(id);
  const proxyUrl = $('proxyUrl');
  const runtimeUrl = $('runtimeUrl');
  const modeBadge = $('modeBadge');
  const connStatus = $('connStatus');
  const modelsBox = $('modelsBox');
  const stateBox = $('stateBox');
  const toolsBox = $('toolsBox');
  const configBox = $('configBox');
  const supervisorBox = $('supervisorBox');
  const directBox = $('directBox');
  const retrievalBox = $('retrievalBox');
  const trainingBox = $('trainingBox');
  const trainingRunsBox = $('trainingRunsBox');
  const productionBox = $('productionBox');
  const chatLog = $('chatLog');
  const prompt = $('prompt');

  // State. demoMode is true when we cannot reach a live engine.
  let demoMode = false;

  // ---- core request helper ------------------------------------------------
  // Calls the engine; returns { ok, status, data }. Never throws — a network
  // failure or non-2xx becomes a structured result so the UI stays responsive.
  async function call(base, path, options = {}) {
    if (demoMode) return demoResponse(path, options);
    try {
      const res = await fetch(base.replace(/\/$/, '') + path, {
        headers: { 'Content-Type': 'application/json' },
        ...options,
      });
      const text = await res.text();
      let data;
      try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
      return { ok: res.ok, status: res.status, data };
    } catch (err) {
      // CORS / unreachable / mixed-content: surface it, then let demo mode take over.
      return { ok: false, status: 0, error: String(err), data: null };
    }
  }

  // ---- demo fixtures (accurate shapes, illustrative values) ---------------
  function demoResponse(path, options) {
    const demo = {
      '/health': { status: 'ok', service: 'nexus-proxy', mode: 'demo' },
      '/v1/models': { object: 'list', data: [
        { id: 'nexus-demo-7b', object: 'model', owned_by: 'nexus-runtime' },
        { id: 'nexus-demo-13b', object: 'model', owned_by: 'nexus-runtime' },
      ]},
      '/api/tags': { models: [
        { name: 'nexus-demo-7b', size: '4.1 GB', digest: 'sha256:demo7b…' },
        { name: 'nexus-demo-13b', size: '7.6 GB', digest: 'sha256:demo13b…' },
      ]},
      '/nexus/state/summary': { session: 'sess_demo', active: 3, completed: 12, failed: 1,
        nodes: 15, edges: 18, memory_words: 480 },
      '/nexus/tools': { count: 3, tools: [
        { id: 'fs:read_file', capability_tags: 'filesystem,read', one_line_purpose: 'Read a file from disk' },
        { id: 'web:fetch', capability_tags: 'web,http', one_line_purpose: 'Fetch a URL over HTTP' },
        { id: 'db:query', capability_tags: 'database,sql', one_line_purpose: 'Run a read-only SQL query' },
      ]},
      '/nexus/config': { mode: 'mock', upstream: '127.0.0.1:11434', top_k: 5,
        cache_read: true, failure_memory: true, airlock_tokens: 250 },
      '/v1/nexus/supervisor': { count: 2, supervisors: [
        { name: 'ollama-upstream', state: 'running', pid: 4210 },
        { name: 'converter-helper', state: 'stopped' },
      ]},
      '/v1/nexus/direct-load': { enabled: false, note: 'NFL-1 direct loading is off; toggle via the management token.' },
      '/v1/nexus/retrieval/settings': { saved: false, sources: ['fts5', 'vector'], top_k: 5, hybrid: true },
      '/v1/nexus/training/passive': { scheduler: 'idle', policy: 'off',
        models: [{ name: 'granite-4-tiny', enabled: false }] },
      '/v1/nexus/training/runs': { count: 2, runs: [
        { model: 'granite-4-tiny', outcome: 'converged', tokens: 1024 },
        { model: 'llama-3-8b', outcome: 'skipped', reason: 'policy off' },
      ]},
      '/v1/nexus/production/records': { count: 2, records: [
        { id: 'rec_1', kind: 'text', consent: 'granted', status: 'live' },
        { id: 'rec_2', kind: 'audio', consent: 'revoked', status: 'quarantined' },
      ]},
    };
    // /api/chat is POST — synthesise a reply.
    if (path === '/api/chat') {
      return { ok: true, status: 200, data: {
        model: 'nexus-demo-7b',
        message: { role: 'assistant', content: 'I am NEXUS Engine — local-first AI infrastructure and model research (demo response).' },
        done: true,
      }};
    }
    const hit = demo[path];
    return hit ? { ok: true, status: 200, data: hit }
              : { ok: false, status: 404, data: { error: 'no demo fixture for ' + path } };
  }

  // ---- rendering helpers --------------------------------------------------
  function esc(s) {
    return String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  }
  function setMode(live) {
    demoMode = !live;
    modeBadge.textContent = live ? 'LIVE' : 'DEMO MODE';
    modeBadge.className = 'mode ' + (live ? 'live' : 'demo');
  }
  function logMsg(kind, text) {
    const div = document.createElement('div');
    div.className = 'msg ' + kind;
    if (kind === 'user') div.innerHTML = '<span class="who me">you</span>' + esc(text);
    else if (kind === 'assistant') div.innerHTML = '<span class="who">nexus</span>' + esc(text);
    else div.textContent = text;
    chatLog.appendChild(div);
    chatLog.scrollTop = chatLog.scrollHeight;
  }

  // ---- actions ------------------------------------------------------------
  async function checkServices() {
    const [p, r] = await Promise.all([
      call(proxyUrl.value, '/health'),
      call(runtimeUrl.value, '/health'),
    ]);
    const live = (p.ok && r.ok) || (p.status === 0 && r.status === 0 && false);
    // If both failed to connect at all, switch to demo mode.
    if (p.status === 0 && r.status === 0) setMode(false);
    else setMode((p.ok || r.ok));
    connStatus.innerHTML =
      '<span class="dot ' + (p.ok ? 'on' : 'off') + '"></span>proxy ' +
      esc(proxyUrl.value) + ' · ' + (p.ok ? 'ok' : (p.status === 0 ? 'unreachable' : 'HTTP ' + p.status)) +
      '<br><span class="dot ' + (r.ok ? 'on' : 'off') + '"></span>runtime ' +
      esc(runtimeUrl.value) + ' · ' + (r.ok ? 'ok' : (r.status === 0 ? 'unreachable' : 'HTTP ' + r.status));
    if (demoMode) connStatus.innerHTML += '<br><span class="dot demo"></span>Using demo data (no live engine detected).';
  }

  async function loadModels() {
    const res = await call(runtimeUrl.value, '/v1/models');
    const box = modelsBox;
    if (!res.ok || !res.data?.data) { box.textContent = 'No models returned.'; return; }
    box.innerHTML = '<table><thead><tr><th>Model</th><th>Owner</th></tr></thead><tbody>' +
      res.data.data.map((m) => `<tr><td>${esc(m.id)}</td><td>${esc(m.owned_by || '—')}</td></tr>`).join('') +
      '</tbody></table>';
  }

  async function loadState() {
    const res = await call(proxyUrl.value, '/nexus/state/summary');
    if (!res.ok || !res.data) { stateBox.textContent = 'No state returned.'; return; }
    const d = res.data;
    stateBox.innerHTML = `<table><tbody>
      <tr><th>Session</th><td>${esc(d.session || '—')}</td></tr>
      <tr><th>Active tasks</th><td>${esc(d.active ?? '—')}</td></tr>
      <tr><th>Completed</th><td>${esc(d.completed ?? '—')}</td></tr>
      <tr><th>Failed</th><td>${esc(d.failed ?? '—')}</td></tr>
      <tr><th>Graph nodes / edges</th><td>${esc(d.nodes ?? '—')} / ${esc(d.edges ?? '—')}</td></tr>
      <tr><th>Working-memory words</th><td>${esc(d.memory_words ?? '—')}</td></tr>
      </tbody></table>`;
  }

  async function loadTools() {
    const res = await call(proxyUrl.value, '/nexus/tools');
    if (!res.ok || !res.data?.tools) { toolsBox.textContent = 'No tools returned.'; return; }
    toolsBox.innerHTML = '<table><thead><tr><th>ToolCard</th><th>Capabilities</th><th>Purpose</th></tr></thead><tbody>' +
      res.data.tools.map((t) => `<tr><td><code>${esc(t.id)}</code></td><td>${esc(t.capability_tags)}</td><td>${esc(t.one_line_purpose)}</td></tr>`).join('') +
      '</tbody></table>';
  }

  async function loadConfig() {
    const res = await call(proxyUrl.value, '/nexus/config');
    if (!res.ok || !res.data) { configBox.textContent = 'No config returned.'; return; }
    configBox.innerHTML = `<pre style="margin:0;white-space:pre-wrap;">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
  }

  async function loadSupervisor() {
    const res = await call(runtimeUrl.value, '/v1/nexus/supervisor');
    if (!res.ok || !res.data?.supervisors) { supervisorBox.textContent = 'No supervisor data.'; return; }
    supervisorBox.innerHTML = '<table><thead><tr><th>Helper</th><th>State</th></tr></thead><tbody>' +
      res.data.supervisors.map((s) => `<tr><td>${esc(s.name)}</td><td><span class="pill ${s.state === 'running' ? 'ok' : ''}">${esc(s.state)}</span></td></tr>`).join('') +
      '</tbody></table>';
  }

  async function loadDirectLoad() {
    const res = await call(runtimeUrl.value, '/v1/nexus/direct-load');
    if (!res.ok || !res.data) { directBox.textContent = 'No direct-load data.'; return; }
    directBox.innerHTML = `<pre style="margin:0;white-space:pre-wrap;">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
  }

  async function loadRetrieval() {
    const res = await call(runtimeUrl.value, '/v1/nexus/retrieval/settings');
    if (!res.ok || !res.data) { retrievalBox.textContent = 'No retrieval data.'; return; }
    retrievalBox.innerHTML = `<pre style="margin:0;white-space:pre-wrap;">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
  }

  async function loadTraining() {
    const res = await call(runtimeUrl.value, '/v1/nexus/training/passive');
    if (!res.ok || !res.data) { trainingBox.textContent = 'No training data.'; return; }
    trainingBox.innerHTML = `<pre style="margin:0;white-space:pre-wrap;">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
  }

  async function loadTrainingRuns() {
    const res = await call(runtimeUrl.value, '/v1/nexus/training/runs');
    if (!res.ok || !res.data?.runs) { trainingRunsBox.textContent = 'No training runs.'; return; }
    trainingRunsBox.innerHTML = '<table><thead><tr><th>Model</th><th>Outcome</th></tr></thead><tbody>' +
      res.data.runs.map((r) => `<tr><td>${esc(r.model)}</td><td>${esc(r.outcome)}</td></tr>`).join('') +
      '</tbody></table>';
  }

  async function loadProduction() {
    const res = await call(runtimeUrl.value, '/v1/nexus/production/records');
    if (!res.ok || !res.data?.records) { productionBox.textContent = 'No production records.'; return; }
    productionBox.innerHTML = '<table><thead><tr><th>ID</th><th>Kind</th><th>Consent</th><th>Status</th></tr></thead><tbody>' +
      res.data.records.map((r) => `<tr><td>${esc(r.id)}</td><td>${esc(r.kind)}</td><td>${esc(r.consent)}</td><td><span class="pill ${r.status === 'live' ? 'ok' : ''}">${esc(r.status)}</span></td></tr>`).join('') +
      '</tbody></table>';
  }

  async function sendChat() {
    const text = prompt.value.trim();
    if (!text) return;
    logMsg('user', text);
    const body = { model: 'nexus-demo-7b', messages: [{ role: 'user', content: text }] };
    const res = await call(proxyUrl.value, '/api/chat', { method: 'POST', body: JSON.stringify(body) });
    if (res.ok && res.data?.message?.content) {
      logMsg('assistant', res.data.message.content);
    } else {
      logMsg('err', 'Error ' + res.status + ': ' + JSON.stringify(res.data || res.error));
    }
  }

  // ---- wiring -------------------------------------------------------------
  $('checkBtn').addEventListener('click', checkServices);
  $('demoBtn').addEventListener('click', () => { setMode(false); checkServices(); });
  $('loadModels').addEventListener('click', loadModels);
  $('loadState').addEventListener('click', loadState);
  $('loadTools').addEventListener('click', loadTools);
  $('loadConfig').addEventListener('click', loadConfig);
  $('loadSupervisor').addEventListener('click', loadSupervisor);
  $('loadDirectLoad').addEventListener('click', loadDirectLoad);
  $('loadRetrieval').addEventListener('click', loadRetrieval);
  $('loadTraining').addEventListener('click', loadTraining);
  $('loadTrainingRuns').addEventListener('click', loadTrainingRuns);
  $('loadProduction').addEventListener('click', loadProduction);
  $('sendBtn').addEventListener('click', sendChat);
  $('clearBtn').addEventListener('click', () => { chatLog.innerHTML = ''; });

  // Auto-detect on load: try the proxy; if unreachable, enter demo mode.
  checkServices();
})();
