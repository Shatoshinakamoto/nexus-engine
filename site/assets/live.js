/*
 * File: site/assets/live.js
 * Purpose: The "Run against my engine" panels. A panel shows a request (method,
 *          path, JSON body), can send it to a NEXUS engine running on the
 *          reader's own computer, and prints the real answer. Nothing here is
 *          simulated: when no engine answers, the panel says so and explains why.
 *
 * Inputs:  the panel description in the data-live attribute (written by the site
 *          builder), the path and body the reader edits, and optionally the
 *          reader's management token.
 * Outputs: one HTTP request to a loopback address, and the response as text.
 *
 * Trust boundary: the response comes from a model server and may contain any
 *          text. It is always written with textContent, never parsed as HTML.
 *
 * Security controls:
 *   - Loopback only: the base address must match http://127.0.0.1[:port] or
 *     http://localhost[:port] (allow-list check here, and the site's CSP
 *     connect-src enforces the same list in the browser) - CWE-918.
 *   - The management token is kept in a variable for the life of the page. It is
 *     never written to storage, to the page, or to a URL (CWE-312, CWE-598).
 *   - CWE-79: output is text only.
 *   - CWE-400: one request per panel at a time, a time limit, and a cap on how
 *     much of a response is shown.
 *
 * Why a panel may fail on the public copy of this site: the engine's CORS rule
 * accepts pages served from localhost and nothing else. That is deliberate. Open
 * the site from your own computer (see api/index.html#run-this-site-locally).
 */

import { copyText, store } from './site.js';

const BASE_RE = /^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/;
const DEFAULT_BASE = { runtime: 'http://127.0.0.1:11436', proxy: 'http://127.0.0.1:11435' };
const MAX_SHOWN = 400_000;          // characters of a response printed in the page
const TIMEOUT_MS = 180_000;         // a small model on a laptop CPU can take a while
let token = '';                     // SECURITY: memory only

const isLocalPage = /^(localhost|127\.0\.0\.1)$/.test(location.hostname);

/** The reader's engine address for a service, validated against the loopback allow-list. */
function baseOf(target) {
  const saved = store.get(`nexus.base.${target}`);
  return saved && BASE_RE.test(saved) ? saved : DEFAULT_BASE[target] || DEFAULT_BASE.runtime;
}

/** Show the stored base address in every panel. */
function paintBases() {
  for (const el of document.querySelectorAll('[data-live-base]')) el.textContent = baseOf(el.dataset.liveBase);
}

/** POSIX single-quote escaping for the "copy as curl" text. */
function shq(s) { return `'${String(s).replace(/'/g, `'\\''`)}'`; }

function setStatus(el, text, cls) {
  el.textContent = text;
  el.classList.remove('is-ok', 'is-err');
  if (cls) el.classList.add(cls);
}

/** Explanation shown when the browser could not reach the engine. */
function explainFailure(panel, base) {
  let help = panel.querySelector('.live-help');
  if (!help) { help = document.createElement('p'); help.className = 'live-help'; panel.appendChild(help); }
  help.replaceChildren();
  const add = (t) => help.appendChild(document.createTextNode(t));
  const code = (t) => { const c = document.createElement('code'); c.textContent = t; help.appendChild(c); };
  if (!isLocalPage) {
    add('No answer could be read. You are on the public copy of this site, and the engine only answers web pages that are served from your own computer: its CORS rule accepts ');
    code('http://localhost'); add(' and '); code('http://127.0.0.1'); add(' origins and nothing else. To run this panel, serve the site folder locally, for example ');
    code('python3 -m http.server 8080 --directory site'); add(', open '); code(`http://localhost:8080/${location.pathname.replace(/^\//, '')}`);
    add(' and press Run again. The "Copy as curl" button works from any terminal.');
  } else {
    add('No answer could be read from '); code(base); add('. Check that the engine is running there (for example ');
    code('curl -s ' + base + '/health'); add('), and that the address above matches its port. You can change the address by clicking it.');
  }
}

/** Let the reader change the engine address by clicking it. */
function editBase(el) {
  const target = el.dataset.liveBase;
  const input = document.createElement('input');
  input.type = 'text'; input.value = baseOf(target); input.className = 'live-path'; input.setAttribute('aria-label', 'Engine address');
  el.replaceChildren(input);
  input.focus(); input.select();
  const done = (save) => {
    const v = input.value.trim().replace(/\/+$/, '');
    // SECURITY: accept loopback addresses only (CWE-918).
    if (save && BASE_RE.test(v)) store.set(`nexus.base.${target}`, v);
    paintBases();
  };
  input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); done(true); } if (ev.key === 'Escape') done(false); });
  input.addEventListener('blur', () => done(true));
}

function setup(panel) {
  let spec;
  try { spec = JSON.parse(panel.dataset.live); } catch { return; }
  const pathInput = panel.querySelector('.live-path');
  const bodyInput = panel.querySelector('.live-body');
  const status = panel.querySelector('.live-status');
  const yours = panel.querySelector('[data-live-pane="yours"]');
  const out = yours.querySelector('code');
  const meta = yours.querySelector('.live-meta');
  const runBtn = panel.querySelector('[data-live-run]');
  let controller = null;

  if (spec.token) {
    const row = document.createElement('label');
    row.className = 'live-token';
    row.append('Management token, only if you set NEXUS_MANAGEMENT_TOKEN: ');
    const inp = document.createElement('input');
    inp.type = 'password'; inp.autocomplete = 'off'; inp.placeholder = 'leave empty when no token is configured'; inp.value = token;
    inp.addEventListener('input', () => { token = inp.value; });
    inp.addEventListener('focus', () => { inp.value = token; });
    row.appendChild(inp);
    panel.insertBefore(row, panel.querySelector('.live-actions'));
  }
  if (!isLocalPage) setStatus(status, 'Runs when this page is served from localhost.');
  if (spec.method === 'DELETE') { runBtn.disabled = true; setStatus(status, 'A browser cannot send DELETE to the engine (its CORS rule allows GET and POST). Use curl.'); }

  const request = () => {
    const path = pathInput.value.trim();
    const base = baseOf(spec.target);
    const headers = {};
    let body;
    if (bodyInput && spec.method !== 'GET') { body = bodyInput.value; headers['Content-Type'] = 'application/json'; }
    if (spec.token && token) headers.Authorization = `Bearer ${token}`;
    return { base, path, headers, body };
  };

  panel.querySelector('[data-live-curl]').addEventListener('click', (ev) => {
    const r = request();
    let cmd = `curl -s${spec.stream ? 'N' : ''} -X ${spec.method} ${shq(r.base + r.path)}`;
    if (r.body !== undefined) cmd += ` \\\n  -H 'Content-Type: application/json'`;
    // SECURITY: the token itself is never put into the copied command; the shell reads it from the environment.
    if (spec.token) cmd += ` \\\n  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"`;
    if (r.body !== undefined) cmd += ` \\\n  -d ${shq(r.body)}`;
    copyText(cmd, ev.currentTarget);
  });

  runBtn.addEventListener('click', async () => {
    if (controller) { controller.abort(); return; }
    const r = request();
    if (!r.path.startsWith('/') || /[\s#]/.test(r.path)) { setStatus(status, 'The path must start with / and contain no spaces.', 'is-err'); return; }
    if (/\/:[a-z_]+/.test(r.path)) { setStatus(status, 'Replace the :placeholder in the path with a real value first.', 'is-err'); return; }
    if (r.body !== undefined && r.body.trim()) {
      try { JSON.parse(r.body); } catch (e) { setStatus(status, `The request body is not valid JSON: ${e.message}`, 'is-err'); return; }
    }
    controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    runBtn.textContent = 'Stop';
    setStatus(status, `Sending to ${r.base} …`);
    yours.hidden = false; out.textContent = ''; meta.textContent = 'Your engine answered:';
    const started = performance.now();
    try {
      const resp = await fetch(r.base + r.path, { method: spec.method, headers: r.headers, body: r.body, signal: controller.signal, cache: 'no-store', credentials: 'omit', redirect: 'error' });
      const type = resp.headers.get('content-type') || '';
      let text = '';
      if (resp.body && (spec.stream || type.includes('event-stream') || type.includes('ndjson'))) {
        // Streamed answer: print it as it arrives.
        const reader = resp.body.getReader(); const dec = new TextDecoder();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          text += dec.decode(value, { stream: true });
          if (text.length > MAX_SHOWN) { text = `${text.slice(0, MAX_SHOWN)}\n… (cut: the response is longer than this panel shows)`; controller.abort(); break; }
          out.textContent = text;
        }
      } else {
        text = await resp.text();
        if (type.includes('json')) { try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* show as received */ } }
        if (text.length > MAX_SHOWN) text = `${text.slice(0, MAX_SHOWN)}\n… (cut: the response is longer than this panel shows)`;
      }
      out.textContent = text || '(empty body)';
      const ms = Math.round(performance.now() - started);
      const extra = [];
      for (const h of ['x-nexus-runtime-mode', 'x-nexus-tokens-saved', 'x-nexus-original-tokens', 'x-nexus-packed-tokens', 'x-nexus-execution-mode']) {
        const v = resp.headers.get(h); if (v) extra.push(`${h}: ${v}`);
      }
      meta.textContent = `Your engine answered: HTTP ${resp.status} in ${ms} ms${extra.length ? ` · ${extra.join(' · ')}` : ''}`;
      setStatus(status, resp.ok ? `Done: HTTP ${resp.status} in ${ms} ms.` : `The engine answered HTTP ${resp.status}. The body below says why.`, resp.ok ? 'is-ok' : 'is-err');
      const help = panel.querySelector('.live-help'); if (help) help.remove();
    } catch (err) {
      if (err && err.name === 'AbortError') setStatus(status, 'Stopped.', 'is-err');
      else { setStatus(status, 'The browser could not read an answer.', 'is-err'); yours.hidden = true; explainFailure(panel, r.base); }
    } finally {
      clearTimeout(timer); controller = null; runBtn.textContent = 'Run against my engine';
    }
  });
}

paintBases();
for (const panel of document.querySelectorAll('.live[data-live]')) setup(panel);
document.addEventListener('click', (ev) => {
  const base = ev.target.closest('code[data-live-base]');
  if (base && !base.querySelector('input')) editBase(base);
});
