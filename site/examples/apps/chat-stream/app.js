/*
 * NEXUS example app 2: "chat-stream" — app.js
 *
 * What it does
 *   GET  /v1/models                         -> model list
 *   POST /v1/chat/completions {stream:true} -> text/event-stream; each event is
 *        data: {"choices":[{"delta":{"content":"..."}, "finish_reason":null}]}
 *        and the stream ends with data: [DONE]
 *
 * How streaming is read: fetch() gives a ReadableStream of bytes. We decode it with
 * TextDecoder, split on blank lines (the SSE event separator), and parse each "data:" line.
 * We do not use EventSource because it can only send GET requests.
 *
 * Security controls
 *   - CWE-918: engine address restricted to http loopback (checkedBase).
 *   - CWE-79: every piece of model text is added with textContent / text nodes.
 *   - CWE-400: AbortController for Stop and an overall time limit; the wire log and the
 *     reply are capped in size; the conversation is trimmed to the last 20 messages.
 *   - Nothing is stored in the browser; nothing leaves this computer.
 * Dependencies: none.
 */
'use strict';

const $ = (id) => document.getElementById(id);
const MAX_WIRE_CHARS = 20000; // cap the raw log so a long answer cannot grow the page without bound
const MAX_HISTORY = 20;       // messages kept and resent each turn
const history = [];           // [{role, content}]
let controller = null;        // AbortController of the running request

/** Loopback-only address check (CWE-918). Returns "http://host:port". */
function checkedBase(raw) {
  let u;
  try { u = new URL(raw.trim()); } catch { throw new Error('That is not a valid address.'); }
  // SECURITY: plain http to this computer only.
  if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(u.hostname) || u.username || u.password) {
    throw new Error('Use http://127.0.0.1:<port> or http://localhost:<port>.');
  }
  return `${u.protocol}//${u.host}`;
}

/** Status line helper. */
function say(text, kind = '', el = $('status')) {
  el.textContent = text;
  el.className = `status ${kind}`.trim();
}

/** Reads a number input and clamps it to [lo, hi] (CWE-20). */
function num(id, lo, hi, fallback) {
  const v = Number($(id).value);
  return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : fallback;
}

/** Adds one message block to the visible conversation and returns its text element. */
function addBubble(role, text) {
  const wrap = document.createElement('div');
  wrap.className = 'reply';
  const who = document.createElement('strong');
  who.textContent = role === 'user' ? 'You: ' : 'Model: ';
  const body = document.createElement('span');
  body.textContent = text; // SECURITY: text only (CWE-79)
  wrap.append(who, body);
  $('log').append(wrap);
  return body;
}

$('connect').addEventListener('click', async () => {
  const st = $('connStatus');
  try {
    const base = checkedBase($('base').value);
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 15000);
    const res = await fetch(`${base}/v1/models`, { signal: ctl.signal }).finally(() => clearTimeout(t));
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const ids = ((await res.json()).data || []).map((m) => String(m.id));
    $('model').replaceChildren(...ids.map((id) => Object.assign(document.createElement('option'), { value: id, textContent: id })));
    say(`${ids.length} model(s) available.`, ids.length ? 'ok' : 'bad', st);
  } catch (e) {
    say(e.name === 'AbortError' ? 'Timed out.' : `Could not list models: ${e.message}`, 'bad', st);
  }
});

$('clear').addEventListener('click', () => {
  history.length = 0;
  $('log').replaceChildren();
  $('wire').textContent = '';
  say('Started a new conversation.');
});

$('stop').addEventListener('click', () => controller?.abort());

$('send').addEventListener('click', async () => {
  const text = $('prompt').value.trim().slice(0, 4000); // SECURITY: length cap (CWE-400)
  if (!text) return;
  let base;
  try { base = checkedBase($('base').value); } catch (e) { say(e.message, 'bad'); return; }
  if (!$('model').value) { say('Load the model list first.', 'bad'); return; }

  history.push({ role: 'user', content: text });
  while (history.length > MAX_HISTORY) history.shift();
  addBubble('user', text);
  $('prompt').value = '';
  const out = addBubble('assistant', '');
  const wire = $('wire');
  wire.textContent = '';

  const sys = $('system').value.trim().slice(0, 1000);
  const body = {
    model: $('model').value,
    stream: true,
    max_tokens: num('maxTokens', 1, 1024, 160),
    temperature: num('temp', 0, 2, 0.7),
    messages: sys ? [{ role: 'system', content: sys }, ...history] : [...history],
  };

  controller = new AbortController();
  // SECURITY: an overall limit as well as the Stop button (CWE-400).
  const limit = setTimeout(() => controller.abort(), 300000);
  $('send').disabled = true;
  // No new conversation while an answer runs: the rest of that answer would end up in the emptied history.
  $('clear').disabled = true;
  $('stop').disabled = false;
  const t0 = performance.now();
  let firstMs = null;
  let events = 0;
  let answer = '';
  let finish = null;
  say('Waiting for the first words… (the first request also loads the model)');

  try {
    const res = await fetch(`${base}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    if (!res.ok || !res.body) {
      const err = await res.text();
      throw new Error(`HTTP ${res.status}: ${err.slice(0, 300)}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      // SSE events are separated by a blank line; keep the last partial event in the buffer.
      let cut;
      while ((cut = buffer.indexOf('\n\n')) >= 0) {
        const event = buffer.slice(0, cut);
        buffer = buffer.slice(cut + 2);
        for (const line of event.split('\n')) {
          if (!line.startsWith('data:')) continue;
          const data = line.slice(5).trim();
          if (wire.textContent.length < MAX_WIRE_CHARS) wire.textContent += `data: ${data}\n`;
          if (data === '[DONE]') continue;
          let chunk;
          try { chunk = JSON.parse(data); } catch { continue; } // ignore a malformed event instead of failing the turn
          events += 1;
          const choice = chunk.choices?.[0] || {};
          const piece = choice.delta?.content;
          if (typeof piece === 'string' && piece) {
            if (firstMs === null) firstMs = performance.now() - t0;
            answer += piece;
            out.textContent = answer; // SECURITY: text only (CWE-79)
          }
          if (choice.finish_reason) finish = choice.finish_reason;
        }
      }
    }
    // A failure after the stream has started arrives with HTTP 200 and only this mark in the last event, so without
    // this check a broken turn would look finished and an empty answer would be sent back with the next question.
    if (finish === 'error') throw new Error('The runtime could not finish this answer. Possible reasons: the conversation is too long for the model, or this model cannot chat.');
    if (finish === 'content_filter') throw new Error('The content check of the runtime stopped this answer.');
    history.push({ role: 'assistant', content: answer });
    const total = performance.now() - t0;
    say(`Finished (${finish ?? 'stream closed'}) · first words after ${Math.round(firstMs ?? total)} ms · ${events} events in ${(total / 1000).toFixed(1)} s.`, 'ok');
  } catch (e) {
    if (e.name === 'AbortError') {
      // Keep what arrived so far; the runtime stops generating when the connection closes.
      // Stopped before the first words: take the question back too, or the next turn would send two in a row.
      if (answer) history.push({ role: 'assistant', content: answer }); else history.pop();
      say('Stopped.', '');
    } else {
      history.pop(); // the user turn did not get an answer; do not resend it next time
      say(e instanceof TypeError ? 'Could not reach the runtime. Is it running, and is this page served from 127.0.0.1 or localhost?' : e.message, 'bad');
    }
  } finally {
    clearTimeout(limit);
    controller = null;
    $('send').disabled = false;
    $('clear').disabled = false;
    $('stop').disabled = true;
  }
});


// The runtime's CORS header allows only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any other
// origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  say("This copy of the page is not served from your own computer, so the browser will not show it the runtime's answers. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/", 'bad', $('connStatus'));
}
else $('connect').click();
