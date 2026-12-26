/*
 * NEXUS example app 3: "mid-prompt-inject" — app.js
 *
 * Protocol (runtime, Ollama-shaped NDJSON: one JSON object per line)
 *   POST /api/chat {"model","messages","stream":true,"nexus_inject":true,"options":{"num_predict":N}}
 *     line 1: {"done":false,"nexus_session":"<32 hex>","nexus_inject_url":"/v1/nexus/sessions/<id>/inject",
 *              "message":{"role":"assistant","content":""}}
 *     lines : {"done":false,"message":{"content":"<piece>"}}
 *     last  : {"done":true,"nexus_injections_applied":[<token index>, ...], ...}
 *   POST /v1/nexus/sessions/<id>/inject {"content":"...","as":"user_turn"|"text"}
 *     -> 202 when queued; 404 (same answer for unknown, malformed and finished ids) when the stream ended.
 *
 * Security controls
 *   - CWE-918: loopback-only engine address.
 *   - CWE-20: the session id is accepted only if it is exactly 32 lowercase hex characters, and the inject URL
 *     is built by this page from that id (the page never follows a URL taken from the stream).
 *   - CWE-79: all model and server text goes through textContent.
 *   - CWE-400: Stop button + overall time limit; wire log capped; injected text capped at 2000 characters
 *     (the runtime enforces its own byte cap too).
 * Dependencies: none.
 */
'use strict';

const $ = (id) => document.getElementById(id);
const MAX_WIRE_CHARS = 30000;
let controller = null; // AbortController of the running stream
let session = null;    // nexus_session of the running stream, or null
let base = null;       // checked base URL of the running stream

/** Loopback-only address check (CWE-918). */
function checkedBase(raw) {
  let u;
  try { u = new URL(raw.trim()); } catch { throw new Error('That is not a valid address.'); }
  if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(u.hostname) || u.username || u.password) {
    throw new Error('Use http://127.0.0.1:<port> or http://localhost:<port>.');
  }
  return `${u.protocol}//${u.host}`;
}

function say(el, text, kind = '') { el.textContent = text; el.className = `status ${kind}`.trim(); }

/** Appends one line to the capped wire log. */
function wire(line) {
  const w = $('wire');
  if (w.textContent.length < MAX_WIRE_CHARS) w.textContent += `${line}\n`;
}

$('connect').addEventListener('click', async () => {
  try {
    const b = checkedBase($('base').value);
    const res = await fetch(`${b}/api/tags`, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    // Ollama shape: {"models":[{"name": ...}]}
    const names = ((await res.json()).models || []).map((m) => String(m.name || m.model));
    $('model').replaceChildren(...names.map((n) => Object.assign(document.createElement('option'), { value: n, textContent: n })));
    say($('connStatus'), `${names.length} model(s).`, names.length ? 'ok' : 'bad');
  } catch (e) {
    say($('connStatus'), `Could not list models: ${e.message}`, 'bad');
  }
});

$('stop').addEventListener('click', () => controller?.abort());

$('start').addEventListener('click', async () => {
  try { base = checkedBase($('base').value); } catch (e) { say($('status'), e.message, 'bad'); return; }
  const n = Math.min(1024, Math.max(1, Number($('maxTokens').value) || 300));
  const body = {
    model: $('model').value,
    stream: true,
    nexus_inject: true,
    options: { num_predict: n, temperature: 0 },
    messages: [{ role: 'user', content: $('prompt').value.slice(0, 4000) }],
  };
  $('reply').replaceChildren();
  $('wire').textContent = '';
  say($('injStatus'), '');
  controller = new AbortController();
  const limit = setTimeout(() => controller.abort(), 300000); // SECURITY: overall cap (CWE-400)
  $('start').disabled = true;
  $('stop').disabled = false;
  say($('status'), 'Starting… (the first request also loads the model)');
  const current = document.createTextNode('');
  $('reply').append(current);
  $('sent').replaceChildren();
  let pieces = 0;

  try {
    const res = await fetch(`${base}/api/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let obj;
        try { obj = JSON.parse(line); } catch { continue; }
        // Show every line except the token lines in full; token lines are summarised to keep the log readable.
        if (obj.nexus_session || obj.done || obj.nexus_injected || pieces < 3) wire(line);
        else if (pieces === 3) wire('… (one line per piece of text) …');
        if (typeof obj.nexus_session === 'string') {
          // SECURITY: accept only the documented id format before using it in a URL (CWE-20).
          if (/^[0-9a-f]{32}$/.test(obj.nexus_session)) {
            session = obj.nexus_session;
            $('send').disabled = false;
            say($('status'), 'Streaming. You can inject now.', 'ok');
          }
        }
        const piece = obj.message?.content;
        if (typeof piece === 'string' && piece) {
          pieces += 1;
          current.appendData(piece); // SECURITY: text node, not HTML (CWE-79)
        }
        if (obj.done) {
          const at = Array.isArray(obj.nexus_injections_applied) ? obj.nexus_injections_applied : [];
          say($('status'), `Finished (${obj.done_reason ?? 'done'}). Injections applied at token positions: ${at.length ? at.join(', ') : 'none'}.`, 'ok');
        }
      }
    }
  } catch (e) {
    say($('status'), e.name === 'AbortError' ? 'Stopped.' : (e instanceof TypeError ? 'Could not reach the runtime.' : e.message), e.name === 'AbortError' ? '' : 'bad');
  } finally {
    clearTimeout(limit);
    controller = null;
    session = null;
    $('start').disabled = false;
    $('stop').disabled = true;
    $('send').disabled = true;
  }
});

$('send').addEventListener('click', async () => {
  if (!session || !base) return;
  const content = $('inject').value.slice(0, 2000);
  if (!content) return;
  const as = $('as').value === 'text' ? 'text' : 'user_turn'; // allow-list (CWE-20)
  try {
    // The URL is built here from the checked id; it is never taken from the stream as is.
    const res = await fetch(`${base}/v1/nexus/sessions/${session}/inject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content, as }),
      signal: AbortSignal.timeout(15000),
    });
    const text = await res.text();
    wire(`(inject ${res.status}) ${text.slice(0, 400)}`);
    if (!res.ok) throw new Error(res.status === 404 ? 'The answer already finished; nothing to inject into.' : `HTTP ${res.status}`);
    // The marker goes in a separate list, not inside the reply: the runtime releases streamed text in checked
    // windows (about 160 bytes at a time, see the note on the page), so where text has ARRIVED is not where the
    // injection ENTERED. The exact entry point is the token index in nexus_injections_applied on the last line.
    const li = document.createElement('li');
    li.textContent = `${new Date().toLocaleTimeString()}: ${content} (${as})`; // SECURITY: text only (CWE-79)
    $('sent').append(li);
    say($('injStatus'), 'Queued. It enters at the next token boundary.', 'ok');
  } catch (e) {
    say($('injStatus'), e.message, 'bad');
  }
});


// The runtime's CORS header allows only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any other
// origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  say($('connStatus'), "This copy of the page is not served from your own computer, so the browser will not show it the runtime's answers. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/", 'bad');
}
else $('connect').click();
