/*
 * NEXUS example app 5: "sweep" — app.js
 *
 * Protocol
 *   POST /v1/nexus/sweep/run
 *     {"model","question","text","slice_chars", "options":{mode, order, slices_per_cycle, max_cycles, cycles?}, "state"?}
 *     (`cycles` is the fixed number of cycles; the runtime wants it for the mode `cycles` only)
 *   -> {"model", "report":{status, answer:{text,evidence,slice_id,cycle,confirmed,votes}|null,
 *        unverified_candidate, cycles:[{cycle,slice_ids,outcome,answer,prompt_tokens,generated_tokens,ms}],
 *        slices_total, slices_visited, coverage, prompt_tokens_total, generated_tokens_total, total_ms, state},
 *       "resolved":{sources,...}}
 *   status is one of in_progress | answered | exhausted | cycle_limit.
 *   In incremental mode the page sends report.state back unchanged to run the next cycle.
 *
 * Security controls
 *   - CWE-918: loopback-only engine address.
 *   - CWE-20: numeric options are clamped to the documented ranges and enum options are allow-listed
 *     before sending (the runtime validates them again with deny_unknown_fields).
 *   - CWE-79: every string from the report is rendered with textContent.
 *   - CWE-400: document capped at 200,000 characters here; request timeout.
 * Dependencies: none.
 */
'use strict';

const $ = (id) => document.getElementById(id);
const MODES = ['until_answered', 'incremental', 'cycles', 'full'];
const ORDERS = ['ranked', 'sequential', 'stratified'];
let lastState = null; // report.state from the previous incremental call
let cycleRows = [];   // all cycles seen in this sweep (incremental calls add to it)

// A sample document: a staff handbook with one fact the question asks about, buried in the middle.
const SAMPLE = [
  'Welcome to the handbook. This guide explains how our offices work, who to contact, and what to expect in your first weeks.',
  'Equipment. Every new colleague receives a laptop, a headset and a security key on the first day. Lost equipment must be reported to the service desk within one working day.',
  'Travel. Book trips through the travel portal at least ten days ahead. Economy class is the default for flights under six hours. Keep receipts for every expense above twenty euros.',
  'Meetings. Meetings start five minutes after the hour and end five minutes before it, so people have time to move between rooms. Share an agenda in the invitation.',
  'The Lisbon office. Lisbon is open from 08:00 to 19:00 Monday to Friday. The roof terrace is closed during storms. Parking is limited to twelve spaces, booked through reception.',
  'The Oslo office. Oslo opens at 07:30 on weekdays. From Monday to Thursday it closes at 18:00, and on Fridays it closes at 16:30 so the cleaning team can work before the weekend.',
  'The Toronto office. Toronto is open from 08:30 to 18:30. In winter, use the side entrance on King Street; the main door is kept closed to save heat.',
  'Holidays. Each office follows the public holidays of its country. Ask your manager before booking more than two consecutive weeks of leave in the busy season.',
  'Security. Lock your screen when you leave your desk. Never share your security key. Report suspicious emails with the button in the mail client instead of forwarding them.',
  'Learning. Everyone has a yearly learning budget. Courses, books and conference tickets count. Share what you learned in the monthly show-and-tell.',
].join('\n\n');
$('doc').value = SAMPLE;

function checkedBase(raw) {
  let u;
  try { u = new URL(raw.trim()); } catch { throw new Error('That is not a valid address.'); }
  // SECURITY: loopback http only (CWE-918).
  if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(u.hostname) || u.username || u.password) {
    throw new Error('Use http://127.0.0.1:<port> or http://localhost:<port>.');
  }
  return `${u.protocol}//${u.host}`;
}
function say(text, kind = '', el = $('status')) { el.textContent = text; el.className = `status ${kind}`.trim(); }
/** Integer input clamped to [lo, hi] (CWE-20). */
function int(id, lo, hi, d) { const v = Math.round(Number($(id).value)); return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d; }
/** Value from a select, checked against an allow-list (CWE-20). */
function pick(id, allowed) { const v = $(id).value; return allowed.includes(v) ? v : allowed[0]; }

/** Renders the cycle table and the answer block. */
function render(data) {
  const r = data.report;
  cycleRows = cycleRows.concat(r.cycles || []);
  $('cycles').replaceChildren(...cycleRows.map((c) => {
    const tr = document.createElement('tr');
    const cells = [String(c.cycle), (c.slice_ids || []).join(', '), c.outcome, c.answer ?? '', `${c.prompt_tokens} / ${c.generated_tokens}`, String(Math.round(c.ms ?? 0))];
    for (const [i, v] of cells.entries()) {
      const td = document.createElement('td');
      if (i === 0 || i >= 4) td.className = 'num';
      td.textContent = v; // SECURITY: text only (CWE-79)
      tr.append(td);
    }
    return tr;
  }));
  const box = $('answer');
  box.replaceChildren();
  const add = (label, text) => { const p = document.createElement('div'); const b = document.createElement('strong'); b.textContent = `${label} `; p.append(b, document.createTextNode(text)); box.append(p); };
  if (r.answer) {
    add('Answer:', r.answer.text);
    add('Evidence:', `“${r.answer.evidence}” (slice ${r.answer.slice_id}, cycle ${r.answer.cycle}${r.answer.confirmed ? ', confirmed' : ''}, votes ${r.answer.votes})`);
  } else if (r.unverified_candidate) {
    add('Not verified:', `${r.unverified_candidate} (the model said this, but its quote was not found in the text, so it is not accepted)`);
  } else {
    add('No answer yet.', '');
  }
  add('Status:', `${r.status} · coverage ${(100 * r.coverage).toFixed(0)}% (${r.slices_visited}/${r.slices_total} slices) · ${r.prompt_tokens_total} tokens in, ${r.generated_tokens_total} out · ${Math.round(r.total_ms)} ms`);
  $('raw').textContent = JSON.stringify(data, null, 2).slice(0, 50000);
}

/** Runs one sweep call; `state` continues an incremental sweep. */
async function run(state) {
  let base;
  try { base = checkedBase($('base').value); } catch (e) { say(e.message, 'bad'); return; }
  const text = $('doc').value.slice(0, 200000); // SECURITY: size cap (CWE-400)
  const body = {
    model: $('model').value,
    question: $('question').value.trim().slice(0, 1000),
    text,
    slice_chars: int('sliceChars', 200, 16000, 400),
    options: {
      mode: pick('mode', MODES),
      order: pick('order', ORDERS),
      slices_per_cycle: int('perCycle', 1, 64, 2),
      max_cycles: int('maxCycles', 1, 64, 6),
    },
  };
  // The mode `cycles` runs a fixed number of cycles and the runtime refuses it without that number (HTTP 400). The
  // field "Max cycles" gives it, already clamped above (CWE-20).
  if (body.options.mode === 'cycles') body.options.cycles = body.options.max_cycles;
  if (state) body.state = state;
  else cycleRows = [];
  $('run').disabled = true;
  $('cont').disabled = true;
  say('Sweeping… (the first request also loads the model)');
  try {
    const res = await fetch(`${base}/v1/nexus/sweep/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(600000), // SECURITY: bounded wait (CWE-400)
    });
    const raw = await res.text();
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${raw.slice(0, 300)}`);
    const data = JSON.parse(raw);
    render(data);
    lastState = data.report.state;
    const more = body.options.mode === 'incremental' && data.report.status === 'in_progress';
    $('cont').disabled = !more;
    say(more ? 'One cycle done. Press Continue to run the next.' : `Finished: ${data.report.status}.`, 'ok');
  } catch (e) {
    say(e instanceof TypeError ? 'Could not reach the runtime.' : (e.name === 'TimeoutError' ? 'Timed out.' : e.message), 'bad');
  } finally {
    $('run').disabled = false;
  }
}

$('run').addEventListener('click', () => run(null));
$('cont').addEventListener('click', () => run(lastState));

$('connect').addEventListener('click', async () => {
  try {
    const b = checkedBase($('base').value);
    const res = await fetch(`${b}/v1/models`, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const ids = ((await res.json()).data || []).map((m) => String(m.id));
    $('model').replaceChildren(...ids.map((id) => Object.assign(document.createElement('option'), { value: id, textContent: id })));
    say(`${ids.length} model(s).`, ids.length ? 'ok' : 'bad', $('connStatus'));
  } catch (e) {
    say(`Could not list models: ${e.message}`, 'bad', $('connStatus'));
  }
});

// The runtime's CORS header allows only pages served from http://127.0.0.1 or http://localhost (NIST SC-7). On any other
// origin (the public website, or a file:// page) the browser keeps the answers from the page, so explain how to run it.
const servedLocally = ['127.0.0.1', 'localhost'].includes(location.hostname) && location.protocol === 'http:';
if (!servedLocally) {
  say("This copy of the page is not served from your own computer, so the browser will not show it the runtime's answers. Download this folder and serve it locally, for example: python3 -m http.server 8080 --bind 127.0.0.1, then open http://127.0.0.1:8080/", 'bad', $('connStatus'));
}
else $('connect').click();
