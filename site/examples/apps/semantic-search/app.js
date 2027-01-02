/*
 * NEXUS example app 4: "semantic-search" — app.js
 *
 * Protocol
 *   POST /v1/embeddings {"model","input":[...], "prompt_variant":"passage"|"query"}
 *     -> {"data":[{"index":i,"embedding":[f32,...]}], "usage":{...}, "nexus_embedding_space":{...}}
 *   Notes are embedded as passages, the question as a query (the runtime applies the model's
 *   query/passage prompts when the model has them).
 *
 * Math: cosine(a, b) = (a·b) / (|a| |b|). Vectors are normalised once so ranking is a dot product.
 *
 * Security controls
 *   - CWE-918: loopback-only engine address.
 *   - CWE-400: at most 64 notes of 1000 characters, one request for all notes, request timeouts.
 *   - CWE-79: notes and scores are rendered with textContent.
 *   - Privacy: notes stay in this page's memory and go only to the local runtime; nothing is stored.
 * Dependencies: none.
 */
'use strict';

const $ = (id) => document.getElementById(id);
const MAX_NOTES = 64;
const MAX_NOTE_CHARS = 1000;
let indexed = null; // {base, model, notes:[string], vecs:[Float32Array]}

function checkedBase(raw) {
  let u;
  try { u = new URL(raw.trim()); } catch { throw new Error('That is not a valid address.'); }
  // SECURITY: loopback http only (CWE-918).
  if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(u.hostname) || u.username || u.password) {
    throw new Error('Use http://127.0.0.1:<port> or http://localhost:<port>.');
  }
  return `${u.protocol}//${u.host}`;
}
function say(el, text, kind = '') { el.textContent = text; el.className = `status ${kind}`.trim(); }

/** Scales a vector to length 1 so cosine similarity becomes a dot product. */
function normalise(v) {
  let s = 0;
  for (const x of v) s += x * x;
  const n = Math.sqrt(s) || 1;
  return Float32Array.from(v, (x) => x / n);
}
function dot(a, b) { let s = 0; for (let i = 0; i < a.length; i += 1) s += a[i] * b[i]; return s; }

/**
 * Calls /v1/embeddings.
 * @param {string} base  checked base URL
 * @param {string} model model name
 * @param {string[]} input texts
 * @param {'passage'|'query'} variant
 * @returns {Promise<{vecs: Float32Array[], body: object, ms: number}>}
 */
async function embed(base, model, input, variant) {
  const t0 = performance.now();
  const res = await fetch(`${base}/v1/embeddings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ model, input, prompt_variant: variant }),
    signal: AbortSignal.timeout(180000), // SECURITY: bounded wait (CWE-400)
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${text.slice(0, 300)}`);
  const body = JSON.parse(text);
  const rows = [...(body.data || [])].sort((a, b) => a.index - b.index);
  if (rows.length !== input.length) throw new Error('The runtime returned a different number of vectors.');
  return { vecs: rows.map((r) => normalise(r.embedding)), body, ms: performance.now() - t0 };
}

$('connect').addEventListener('click', async () => {
  try {
    const b = checkedBase($('base').value);
    const res = await fetch(`${b}/v1/models`, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const ids = ((await res.json()).data || []).map((m) => String(m.id));
    $('model').replaceChildren(...ids.map((id) => Object.assign(document.createElement('option'), { value: id, textContent: id })));
    say($('connStatus'), `${ids.length} model(s).`, ids.length ? 'ok' : 'bad');
  } catch (e) {
    say($('connStatus'), `Could not list models: ${e.message}`, 'bad');
  }
});

$('index').addEventListener('click', async () => {
  const st = $('idxStatus');
  try {
    const base = checkedBase($('base').value);
    const model = $('model').value;
    // SECURITY: bounded number and size of notes (CWE-400).
    const notes = $('notes').value.split('\n').map((s) => s.trim()).filter(Boolean).slice(0, MAX_NOTES).map((s) => s.slice(0, MAX_NOTE_CHARS));
    if (!notes.length) throw new Error('Write at least one note.');
    $('index').disabled = true;
    say(st, `Embedding ${notes.length} notes…`);
    const { vecs, body, ms } = await embed(base, model, notes, 'passage');
    indexed = { base, model, notes, vecs };
    $('search').disabled = false;
    say(st, `${notes.length} notes → ${vecs[0].length} numbers each, ${body.usage?.total_tokens ?? '?'} tokens, ${Math.round(ms)} ms (space ${body.nexus_embedding_space?.space_id ?? 'n/a'}, ${body.nexus_embedding_space?.pooling ?? '?'} pooling).`, 'ok');
  } catch (e) {
    say(st, e instanceof TypeError ? 'Could not reach the runtime.' : e.message, 'bad');
  } finally {
    $('index').disabled = false;
  }
});

$('search').addEventListener('click', async () => {
  const st = $('status');
  if (!indexed) return;
  try {
    const q = $('query').value.trim().slice(0, 1000);
    if (!q) return;
    const { vecs, ms } = await embed(indexed.base, indexed.model, [q], 'query');
    const ranked = indexed.notes.map((note, i) => ({ note, score: dot(vecs[0], indexed.vecs[i]) })).sort((a, b) => b.score - a.score);
    const lo = ranked[ranked.length - 1].score;
    const hi = ranked[0].score;
    $('results').replaceChildren(...ranked.map(({ note, score }) => {
      const tr = document.createElement('tr');
      const s = document.createElement('td'); s.className = 'num'; s.textContent = score.toFixed(3);
      const b = document.createElement('td'); const bar = document.createElement('div'); bar.className = 'bar';
      // Bar width shows the score relative to this result set (the spread is what matters for ranking).
      bar.style.width = `${Math.round(8 + 92 * ((score - lo) / ((hi - lo) || 1)))}px`;
      b.append(bar);
      const n = document.createElement('td'); n.textContent = note; // SECURITY: text only (CWE-79)
      tr.append(s, b, n);
      return tr;
    }));
    say(st, `Ranked ${ranked.length} notes in ${Math.round(ms)} ms.`, 'ok');
  } catch (e) {
    say(st, e instanceof TypeError ? 'Could not reach the runtime.' : e.message, 'bad');
  }
});


// The runtime's CORS header allows only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any other
// origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  say($('connStatus'), "This copy of the page is not served from your own computer, so the browser will not show it the runtime's answers. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/", 'bad');
}
else $('connect').click();
