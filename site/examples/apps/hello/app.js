/*
 * NEXUS example app 1: "hello" — app.js
 *
 * What it does
 *   1. GET  /v1/models            -> fills the model list (OpenAI-compatible shape: {data:[{id}]})
 *   2. POST /v1/chat/completions  -> one non-streamed answer ({choices:[{message:{content}}], usage})
 *
 * Inputs / trust boundaries
 *   - The engine address typed by the visitor (validated: loopback http only).
 *   - JSON returned by the runtime (treated as untrusted text: rendered with textContent).
 *
 * Security controls
 *   - SSRF / data-leak guard (CWE-918): the address must be http://127.0.0.1:<port> or
 *     http://localhost:<port>; anything else is refused before any request is made.
 *   - XSS (CWE-79): model output is never parsed as HTML; textContent only.
 *   - Resource limits (CWE-400): every request has a timeout through AbortController;
 *     the prompt is capped at 4000 characters by the page and again here.
 *   - No secrets: the runtime's chat routes need no token on loopback; this page stores nothing.
 *
 * Dependencies: none (browser fetch API only).
 */
'use strict';

/** Shorthand for document.getElementById. */
const $ = (id) => document.getElementById(id);

/**
 * Checks the engine address and returns it without a trailing slash.
 * @param {string} raw  what the visitor typed
 * @returns {string} a safe base URL
 * @throws {Error} when the address is not loopback http with a port
 * Security: allow-list of exactly two host names (CWE-918, CWE-20).
 */
function checkedBase(raw) {
  let u;
  try { u = new URL(raw.trim()); } catch { throw new Error('That is not a valid address.'); }
  // SECURITY: only plain http to this computer; no credentials, paths or other hosts.
  if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(u.hostname) || u.username || u.password) {
    throw new Error('Use http://127.0.0.1:<port> or http://localhost:<port>.');
  }
  return `${u.protocol}//${u.host}`;
}

/**
 * fetch() with a timeout and JSON handling.
 * @param {string} url
 * @param {RequestInit} init
 * @param {number} ms  timeout in milliseconds
 * @returns {Promise<any>} parsed JSON body
 * @throws {Error} on network failure, timeout or a non-2xx status (message from the runtime when present)
 */
async function getJson(url, init = {}, ms = 120000) {
  const ctl = new AbortController();
  // SECURITY: bounded wait so a stuck request cannot hang the page forever (CWE-400).
  const timer = setTimeout(() => ctl.abort(), ms);
  try {
    const res = await fetch(url, { ...init, signal: ctl.signal });
    const text = await res.text();
    let body = null;
    try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text.slice(0, 2000) }; }
    if (!res.ok) {
      const msg = body && (body.error?.message || body.error || body.message);
      throw new Error(`HTTP ${res.status}: ${typeof msg === 'string' ? msg : 'request refused'}`);
    }
    return body;
  } catch (e) {
    if (e.name === 'AbortError') throw new Error('Timed out.');
    if (e instanceof TypeError) throw new Error('Could not reach the runtime. Is it running, and is this page served from 127.0.0.1 or localhost?');
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/** Shows a status line. kind is '', 'ok' or 'bad'. */
function say(el, text, kind = '') {
  el.textContent = text;
  el.className = `status ${kind}`.trim();
}

$('connect').addEventListener('click', async () => {
  const status = $('connStatus');
  try {
    const base = checkedBase($('base').value);
    say(status, 'Asking the runtime for its models…');
    const t0 = performance.now();
    const list = await getJson(`${base}/v1/models`, {}, 15000);
    const ids = (list?.data || []).map((m) => String(m.id)).filter(Boolean);
    const sel = $('model');
    sel.replaceChildren(...ids.map((id) => { const o = document.createElement('option'); o.value = id; o.textContent = id; return o; }));
    sel.disabled = ids.length === 0;
    $('ask').disabled = ids.length === 0;
    say(status, ids.length ? `${ids.length} model(s) in ${Math.round(performance.now() - t0)} ms.` : 'The runtime answered but has no models in its folder.', ids.length ? 'ok' : 'bad');
  } catch (e) {
    say(status, e.message, 'bad');
  }
});

$('ask').addEventListener('click', async () => {
  const status = $('askStatus');
  const btn = $('ask');
  btn.disabled = true;
  $('reply').textContent = '';
  $('raw').textContent = '';
  try {
    const base = checkedBase($('base').value);
    // SECURITY: second cap on the prompt length (the page's maxlength can be edited away).
    const prompt = $('prompt').value.slice(0, 4000);
    const body = {
      model: $('model').value,
      messages: [{ role: 'user', content: prompt }],
      max_tokens: 96,
      temperature: 0,
    };
    say(status, 'Generating… (the first call also loads the model)');
    const t0 = performance.now();
    const out = await getJson(`${base}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const ms = Math.round(performance.now() - t0);
    // SECURITY: textContent, never innerHTML — model output is untrusted (CWE-79).
    $('reply').textContent = out?.choices?.[0]?.message?.content ?? '(no text in the reply)';
    $('raw').textContent = JSON.stringify(out, null, 2);
    const u = out?.usage || {};
    say(status, `Done in ${ms} ms · ${u.prompt_tokens ?? '?'} prompt tokens, ${u.completion_tokens ?? '?'} generated.`, 'ok');
  } catch (e) {
    say(status, e.message, 'bad');
  } finally {
    btn.disabled = false;
  }
});

// The runtime's CORS header allows only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any other
// origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  say($('connStatus'), "This copy of the page is not served from your own computer, so the browser will not show it the runtime's answers. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/", 'bad');
}
