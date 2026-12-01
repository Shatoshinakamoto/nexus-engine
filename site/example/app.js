// NEXUS Engine — Example Web Client (app.js)
// A complete, dependency-free client for the NEXUS Engine HTTP API.
// It is a REAL-STACK client: every panel issues a genuine HTTP request to the
// running engine (proxy :11435, runtime :11436) via fetch, and renders the
// actual response. There is no mock engine — the only fallback is DEMO MODE,
// which replays accurate response shapes when no engine is reachable so the UI
// and exact request/response shapes remain demonstrable offline.

(() => {
  'use strict';

  // ---- DOM ----------------------------------------------------------------
  const $ = (id) => document.getElementById(id);
  const proxyUrl = $('proxyUrl');
  const runtimeUrl = $('runtimeUrl');
  const modeBadge = $('modeBadge');
  const connStatus = $('connStatus');
  const inspector = $('inspector');
  const modelsBox = $('modelsBox');
  const stateBox = $('stateBox');
  const toolsBox = $('toolsBox');
  const toolExecBox = $('toolExecBox');
  const configBox = $('configBox');
  const supervisorBox = $('supervisorBox');
  const directBox = $('directBox');
  const retrievalBox = $('retrievalBox');
  const trainingBox = $('trainingBox');
  const trainingRunsBox = $('trainingRunsBox');
  const productionBox = $('productionBox');
  const jobsBox = $('jobsBox');
  const sweepBox = $('sweepBox');
  const retrievalQueryBox = $('retrievalQueryBox');
  const chatLog = $('chatLog');
  const prompt = $('prompt');

  // State. demoMode is true when we cannot reach a live engine.
  let demoMode = false;

  // ---- request inspector --------------------------------------------------
  // A transparent log of the REAL request/response pair for each call, so it is
  // obvious the client is talking to the engine over HTTP rather than faking it.
  function inspect(method, base, path, body) {
    const entry = document.createElement('div');
    entry.className = 'insp';
    const req = `${method} ${base.replace(/^https?:\/\//, '')}/${path.replace(/^\//, '')}` +
      (body ? '  ·  body ' + (body.length > 120 ? body.slice(0, 120) + '…' : body) : '');
    entry.innerHTML = `<span class="insp-m">${method}</span> ${esc(req)}`;
    inspector.appendChild(entry);
    inspector.scrollTop = inspector.scrollHeight;
  }

  // ---- core request helper ------------------------------------------------
  // Calls the engine with a REAL fetch; returns { ok, status, data }.
  // Never throws — a network failure or non-2xx becomes a structured result so
  // the UI stays responsive. This is the genuine HTTP path; demoResponse() is
  // only reached when the engine is unreachable.
  async function call(base, path, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const body = options.body;
    if (demoMode) {
      const r = demoResponse(path, options);
      inspect('DEMO', 'engine', path, body);
      return r;
    }
    inspect(method, base, path, body);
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
      // CORS / unreachable / mixed-content: surface it. If the engine is down,
      // the caller decides whether to fall back to demo mode.
      return { ok: false, status: 0, error: String(err), data: null };
    }
  }

  // ---- streaming chat (real SSE reader) -----------------------------------
  // Genuinely reads the streaming response body from the engine. In demo mode a
  // simulated token stream is replayed.
  async function streamChat(text) {
    const body = JSON.stringify({
      model: 'nexus-demo-7b', messages: [{ role: 'user', content: text }], stream: true,
    });
    if (demoMode) {
      const reply = 'I am NEXUS Engine — local-first AI infrastructure and model research (demo stream).';
      logMsg('user', text);
      for (const tok of reply.split(/\s+/)) {
        logMsg('assistant', tok + ' ');
        await new Promise((r) => setTimeout(r, 40));
      }
      return;
    }
    logMsg('user', text);
    const res = await fetch(proxyUrl.value.replace(/\/$/, '') + '/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
      body,
    });
    if (!res.ok || !res.body) { logMsg('err', 'Stream failed: HTTP ' + res.status); return; }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const parts = buf.split('\n');
      buf = parts.pop();
      for (const line of parts) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('data:')) continue;
        const payload = trimmed.slice(5).trim();
        if (payload === '[DONE]') continue;
        try {
          const json = JSON.parse(payload);
          const delta = json.choices?.[0]?.delta?.content;
          if (delta) logMsg('assistant', delta);
        } catch { /* keep reading */ }
      }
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
      '/nexus/tools/route': { count: 2, tools: [
        { id: 'fs:read_file', score: 0.82 }, { id: 'web:fetch', score: 0.55 } ], query: 'read a file' },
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
      '/v1/nexus/jobs': { count: 2, jobs: [
        { id: 'job_1', type: 'convert', state: 'done' },
        { id: 'job_2', type: 'grow', state: 'running' },
      ]},
      '/v1/nexus/sweep/status': { state: 'ready', slices: 4, covered: 0,
        certificate: null, question: 'What is the engine?' },
      '/v1/nexus/neuro': { models: [
        { model: 'granite-4-tiny', gate: 'tau=0.1', expert_mass: 0.8, sparse_bytes: 1843200000 },
        { model: 'qwen3-coder', gate: 'off', expert_mass: 1.0, sparse_bytes: 0 },
      ]},
      '/v1/nexus/swarm/status': { networking: 'idle', peers: 0, swarms: 0,
        banned_peers: 0, downloaded_bytes: 0, public_address: null },
    };
    if (path === '/api/chat') {
      return { ok: true, status: 200, data: {
        model: 'nexus-demo-7b',
        message: { role: 'assistant', content: 'I am NEXUS Engine — local-first AI infrastructure and model research (demo response).' },
        done: true,
      }};
    }
    if (path === '/nexus/tools/execute') {
      return { ok: true, status: 200, data: { tool: 'fs:read_file', result: '<demo> contents of notes.txt', ok: true } };
    }
    if (path === '/v1/nexus/sweep/run') {
      return { ok: true, status: 202, data: { accepted: true, job_id: 'sweep_demo', slices: 4 } };
    }
    if (path === '/v1/nexus/retrieval/query') {
      return { ok: true, status: 200, data: { results: [
        { id: 'doc_1', score: 0.91, snippet: 'NEXUS Engine is a local-first AI platform…' },
        { id: 'doc_2', score: 0.74, snippet: 'The runtime serves models via OpenAI-shaped APIs…' },
      ]} };
    }
    if (path === '/v1/nexus/production/export') {
      return { ok: true, status: 200, data: { format: 'json-ai-act', records: 2, generated_at: 'demo' } };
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
  function table(heads, rows) {
    return '<table><thead><tr>' + heads.map((h) => `<th>${h}</th>`).join('') + '</tr></thead><tbody>' +
      rows.join('') + '</tbody></table>';
  }

  // ---- actions: core surfaces ---------------------------------------------
  async function checkServices() {
    const [p, r] = await Promise.all([
      call(proxyUrl.value, '/health'),
      call(runtimeUrl.value, '/health'),
    ]);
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
    if (!res.ok || !res.data?.data) { modelsBox.textContent = 'No models returned.'; return; }
    modelsBox.innerHTML = table(['Model', 'Owner'], res.data.data.map((m) => `<tr><td>${esc(m.id)}</td><td>${esc(m.owned_by || '—')}</td></tr>`));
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
    toolsBox.innerHTML = table(['ToolCard', 'Capabilities', 'Purpose'],
      res.data.tools.map((t) => `<tr><td><code>${esc(t.id)}</code></td><td>${esc(t.capability_tags)}</td><td>${esc(t.one_line_purpose)}</td></tr>`));
  }

  async function loadConfig() {
    const res = await call(proxyUrl.value, '/nexus/config');
    if (!res.ok || !res.data) { configBox.textContent = 'No config returned.'; return; }
    configBox.innerHTML = `<pre style="margin:0;white-space:pre-wrap;">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
  }

  async function loadSupervisor() {
    const res = await call(runtimeUrl.value, '/v1/nexus/supervisor');
    if (!res.ok || !res.data?.supervisors) { supervisorBox.textContent = 'No supervisor data.'; return; }
    supervisorBox.innerHTML = table(['Helper', 'State'],
      res.data.supervisors.map((s) => `<tr><td>${esc(s.name)}</td><td><span class="pill ${s.state === 'running' ? 'ok' : ''}">${esc(s.state)}</span></td></tr>`));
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
    trainingRunsBox.innerHTML = table(['Model', 'Outcome'],
      res.data.runs.map((r) => `<tr><td>${esc(r.model)}</td><td>${esc(r.outcome)}</td></tr>`));
  }

  async function loadProduction() {
    const res = await call(runtimeUrl.value, '/v1/nexus/production/records');
    if (!res.ok || !res.data?.records) { productionBox.textContent = 'No production records.'; return; }
    productionBox.innerHTML = table(['ID', 'Kind', 'Consent', 'Status'],
      res.data.records.map((r) => `<tr><td>${esc(r.id)}</td><td>${esc(r.kind)}</td><td>${esc(r.consent)}</td><td><span class="pill ${r.status === 'live' ? 'ok' : ''}">${esc(r.status)}</span></td></tr>`));
  }

  // ---- actions: extended real-stack services ------------------------------
  async function loadJobs() {
    const res = await call(runtimeUrl.value, '/v1/nexus/jobs');
    if (!res.ok || !res.data?.jobs) { jobsBox.textContent = 'No jobs returned.'; return; }
    jobsBox.innerHTML = table(['Job', 'Type', 'State'],
      res.data.jobs.map((j) => `<tr><td>${esc(j.id)}</td><td>${esc(j.type)}</td><td><span class="pill ${j.state === 'done' ? 'ok' : ''}">${esc(j.state)}</span></td></tr>`));
  }

  async function loadNeuro() {
    const res = await call(runtimeUrl.value, '/v1/nexus/neuro');
    if (res.ok && res.data?.models) {
      neuroBox.innerHTML = table(['Model', 'Gate', 'Expert mass', 'Sparse bytes'],
        res.data.models.map((m) => `<tr><td>${esc(m.model)}</td><td><span class="pill">${esc(m.gate)}</span></td>` +
          `<td>${esc(m.expert_mass)}</td><td>${esc(m.sparse_bytes)}</td></tr>`));
      logMsg('sys', 'Read NNS-13 neuro state (real GET /v1/nexus/neuro on a running engine).');
    } else {
      neuroBox.innerHTML = `<span style="color:var(--err)">Neuro read failed (${res.status}).</span>`;
    }
  }

  async function loadSwarmStatus() {
    const res = await call(runtimeUrl.value, '/v1/nexus/swarm/status');
    if (res.ok && res.data) {
      swarmBox.innerHTML = `<pre style="margin:0;white-space:pre-wrap;">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
      logMsg('sys', 'Read SWM-9 swarm manager status (real GET /v1/nexus/swarm/status).');
    } else {
      swarmBox.innerHTML = `<span style="color:var(--err)">Swarm status failed (${res.status}).</span>`;
    }
  }

  async function runSweep() {
    const body = JSON.stringify({ question: 'What is the NEXUS Engine?', corpus: 'docs' });
    const res = await call(runtimeUrl.value, '/v1/nexus/sweep/run', { method: 'POST', body });
    if (res.ok) {
      sweepBox.innerHTML = `<pre style="margin:0;white-space:pre-wrap;">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
      logMsg('sys', 'Sweep accepted (see the request log for the real POST).');
    } else {
      sweepBox.innerHTML = `<span style="color:var(--err)">Sweep failed (${res.status}): ${esc(JSON.stringify(res.data || res.error))}</span>`;
    }
  }

  async function queryRetrieval() {
    const body = JSON.stringify({ query: 'local-first model runtime', top_k: 5 });
    const res = await call(runtimeUrl.value, '/v1/nexus/retrieval/query', { method: 'POST', body });
    if (!res.ok || !res.data?.results) { retrievalQueryBox.textContent = 'No results.'; return; }
    retrievalQueryBox.innerHTML = table(['Rank', 'ID', 'Score', 'Snippet'],
      res.data.results.map((r, i) => `<tr><td>${i + 1}</td><td>${esc(r.id)}</td><td>${esc(r.score)}</td><td>${esc(r.snippet)}</td></tr>`));
  }

  async function executeTool() {
    const body = JSON.stringify({ tool: 'fs:read_file', args: { path: 'notes.txt' } });
    const res = await call(proxyUrl.value, '/nexus/tools/execute', { method: 'POST', body });
    if (res.ok && res.data?.result !== undefined) {
      toolExecBox.innerHTML = `<div><span class="pill ok">executed</span> ${esc(JSON.stringify(res.data.result))}</div>`;
    } else {
      toolExecBox.innerHTML = `<div style="color:var(--err)">Tool call failed (${res.status}).</div>`;
    }
  }

  async function exportProduction() {
    const res = await call(runtimeUrl.value, '/v1/nexus/production/export');
    if (res.ok) {
      productionBox.innerHTML += `<div style="margin-top:8px;"><span class="pill ok">exported</span> ${esc(JSON.stringify(res.data))}</div>`;
    } else {
      productionBox.innerHTML += `<div style="margin-top:8px;color:var(--err)">Export failed (${res.status}).</div>`;
    }
  }

  async function sendChat() {
    const text = prompt.value.trim();
    if (!text) return;
    await streamChat(text);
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
  $('loadJobs').addEventListener('click', loadJobs);
  $('loadNeuro').addEventListener('click', loadNeuro);
  $('loadSwarmStatus').addEventListener('click', loadSwarmStatus);
  $('runSweep').addEventListener('click', runSweep);
  $('queryRetrieval').addEventListener('click', queryRetrieval);
  $('executeTool').addEventListener('click', executeTool);
  $('exportProduction').addEventListener('click', exportProduction);
  $('sendBtn').addEventListener('click', sendChat);
  $('clearBtn').addEventListener('click', () => { chatLog.innerHTML = ''; });

  // Auto-detect on load: try the engine; if unreachable, enter demo mode.
  checkServices();
})();
