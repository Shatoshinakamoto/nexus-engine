/**
 * File: site/assets/lab/scenes/mid-prompt-injection.js
 * Purpose: Visual Lab scene "Mid-prompt injection". A streamed chat opened with
 *          `"nexus_inject": true` gets a capability id in its first chunk; while it
 *          streams, the client posts new text to /v1/nexus/sessions/{id}/inject.
 *          The text is content-gated, tokenized with the model's own chat markers
 *          (never as control tokens from the client) and queued in the session's
 *          Injector mailbox. At the next step boundary the queued tokens run as a
 *          delta prefill at positions cursor..cursor+k; RoPE positions and the KV
 *          cache simply continue, and the next token is sampled after the last
 *          injected one. Another session generating at the same time is untouched.
 *
 * Sources: crates/nexus-runtime/src/inject_routes.rs, mid_prompt.rs, serving.rs
 *          (Injector), engine.rs (GenSession::inject_*). The counting example is the
 *          real run described in docs/features/rubiks-cube-runtime.md (Qwen 2.5 0.5B
 *          counting to 40 answered "DONE" after the injection).
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, lerp, snap } from '../core.js';

const PROMPT = ['<|im_start|>', 'user', '\\n', 'Count', ' from', ' 1', ' to', ' 40', ',', ' comma', ' separated', '<|im_end|>', '<|im_start|>', 'assistant', '\\n'];
const INJECT = ['<|im_end|>', '\\n', '<|im_start|>', 'user', '\\n', 'Stop', ' counting', ' now', '.', ' Reply', ' with', ' only', ' the', ' word', ' DONE', '.', '<|im_end|>', '\\n', '<|im_start|>', 'assistant', '\\n'];

function simulate(p) {
  const before = p.before;      // tokens generated before the injection arrives
  const tokens = PROMPT.map((t) => ({ t, kind: 'prompt' }));
  const other = [];             // session B, generating at the same time
  const state = { tokens, mailbox: 0, cursor: 0, phase: 'open', sid: '', other, applied: [], emitted: 0, http: null, injectedRange: null };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.5) => steps.push({ title, text, dur, snap: snap(state) });
  state.sid = '7f3c9a2e5b1d48c6a0e94f2b3d6c8e1a';
  state.http = { line: 'POST /v1/chat/completions  {"stream": true, "nexus_inject": true, …}', cls: 'hot' };
  push('Open an injectable stream', 'The client asks for a streamed chat with "nexus_inject": true. The server registers the stream under a random 128-bit id from the OS random generator and sends it only to this client, in the first chunk: {"nexus_session": "7f3c…", "nexus_inject_url": "/v1/nexus/sessions/7f3c…/inject"}. Knowing the id is the permission to inject into this one stream.', 2.6);
  state.phase = 'prefill'; state.cursor = PROMPT.length; state.http = null;
  push('Prefill the prompt', `The ${PROMPT.length} prompt tokens run through the model at positions 0–${PROMPT.length - 1}; every layer stores their keys and values in this session's KV cache.`, 1.8);
  const count = [];
  for (let i = 1; count.length < before; i++) { count.push(String(i)); if (count.length < before) count.push(','); }
  state.phase = 'decode';
  for (let i = 0; i < count.length; i++) {
    state.tokens.push({ t: count[i].length > 1 || /\d/.test(count[i]) ? ` ${count[i]}` : count[i], kind: 'gen' });
    state.cursor++; state.emitted++;
    if (i % 2 === 0) state.other.push({ t: ['The', ' sky', ' is', ' blue', ' because', ' air', ' scatters'][state.other.length % 7], kind: 'gen' });
    push(`Decode step ${state.emitted}`, `Sample one token from the logits after position ${state.cursor - 2}, stream it, feed it back at position ${state.cursor - 1}. Session B (the second row) steps in the same scheduler ticks with its own KV cache.`, 0.8);
  }
  state.http = { line: 'POST /v1/nexus/sessions/7f3c…/inject  {"content":"Stop counting now. Reply with only the word DONE.","as":"user_turn"}', cls: 'warn' };
  state.mailbox = INJECT.length; state.phase = 'queued';
  push('The client injects', `The id format is checked (32 lowercase hex), the text passes the same content gate as prompts, and it is encoded as a user turn with the model's own ChatML markers: ${INJECT.length} tokens. They wait in the session's Injector mailbox (cap 4,096 tokens). The server answers 202 {"queued_tokens": ${INJECT.length}} at once.`, 2.6);
  // The step that was already running finishes first.
  state.tokens.push({ t: `${count.length % 2 ? ',' : ` ${Math.ceil(count.length / 2) + 1}`}`, kind: 'gen' });
  state.cursor++; state.emitted++;
  push('The current step finishes', 'A decode step is never interrupted half-way. The token that was being computed is emitted normally; the injection enters at the next step boundary.', 1.5);
  const start = state.cursor;
  for (const t of INJECT) state.tokens.push({ t, kind: 'inject' });
  state.cursor += INJECT.length; state.mailbox = 0; state.phase = 'delta'; state.applied.push(state.emitted);
  state.injectedRange = [start, state.cursor - 1];
  state.http = null;
  push('Delta prefill at the step boundary', `begin_step finds tokens in the mailbox and runs them as a prefill at positions ${start}–${state.cursor - 1}: RoPE positions and the KV cache simply continue. Nothing already computed is recomputed, and nothing in session B changes.`, 2.4);
  state.tokens.push({ t: 'DONE', kind: 'gen' }); state.cursor++; state.emitted++; state.phase = 'after';
  push('The model follows the new turn', 'The next token is sampled from the logits after the last injected token. In the real run, Qwen 2.5 0.5B stopped counting and answered "DONE".', 1.8);
  state.tokens.push({ t: '<|im_end|>', kind: 'gen' }); state.cursor++; state.phase = 'end';
  state.http = { line: `final chunk: {"nexus_injections_applied": [${state.applied.join(', ')}], …}`, cls: 'good' };
  push('Stream ends, the id stops working', `The last chunk reports where each injection entered (after ${state.applied[0]} emitted tokens). The registry entry is dropped with the stream, so the id cannot be used again.`, 2.4);
  return { initial, steps };
}

const STEP = 0.52;
const tokX = (i) => -11 + i * STEP;

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  const view = { g, cubes: [], kv: [], other: [] };
  for (let i = 0; i < 60; i++) {
    const c = ctx.box(0.42, 0.42, 0.42, 'cyan', { edges: false });
    c.visible = false; g.add(c); view.cubes.push(c);
    const k = ctx.box(0.42, 0.16, 0.42, 'green', { opacity: 0.7, edges: false });
    k.visible = false; g.add(k); view.kv.push(k);
  }
  for (let i = 0; i < 20; i++) { const c = ctx.box(0.42, 0.42, 0.42, 'violet', { opacity: 0.6, edges: false }); c.visible = false; g.add(c); view.other.push(c); }
  view.mail = ctx.box(3.2, 1.0, 1.2, 'amber', { opacity: 0.25, edgeColor: 'amber' });
  view.mail.position.set(6, 3.4, 0); g.add(view.mail);
  view.cursor = ctx.box(0.06, 1.6, 0.8, 'red', { basic: true, edges: false }); g.add(view.cursor);
  ctx.label('rowA').set('session A', 'tokens by position →', 'title').at(-9.6, 2.0, 0).show();
  ctx.label('rowB').set('session B', 'its own KV cache, untouched', 'title').at(-9.6, -1.45, 0).show();
  ctx.label('kvA').set('KV cache', '', 'plain').at(-12.3, -0.55, 0).show();
  return view;
}

function draw(view, from, to, k, ctx) {
  const n = to.tokens.length; const n0 = from.tokens.length;
  view.cubes.forEach((c, i) => {
    const tk = to.tokens[i];
    c.visible = !!tk;
    if (!tk) { view.kv[i].visible = false; return; }
    const appear = i >= n0;
    const sc = appear ? Math.max(0.05, k) : 1;
    let y = 0.0;
    // Injected tokens drop from the mailbox into the row.
    if (appear && tk.kind === 'inject') y = lerp(3.4, 0, k);
    c.position.set(tokX(i), y, 0); c.scale.setScalar(sc);
    ctx.paint(c, tk.kind === 'prompt' ? 'cyan' : tk.kind === 'inject' ? 'amber' : 'accent', { emissive: appear ? 0.4 : 0.1 });
    const kv = view.kv[i];
    kv.visible = true; kv.position.set(tokX(i), -0.55, 0); kv.scale.set(1, sc, 1);
  });
  // Text of the last few tokens.
  for (let i = 0; i < 60; i++) {
    const tk = to.tokens[i];
    const lab = ctx.label(`t${i}`);
    const show = tk && (i >= n - 3 || tk.kind === 'inject' && (i === to.injectedRange?.[0] || i === to.injectedRange?.[1]) || i === 0);
    if (show) lab.set(tk.t, `pos ${i}`, tk.kind === 'inject' ? 'warn' : i >= n0 ? 'hot' : 'plain').at(tokX(i), 0.85 + (i % 3) * 0.55, 0).show(); else lab.show(false);
  }
  view.other.forEach((c, i) => {
    const tk = to.other[i];
    c.visible = !!tk;
    if (tk) { c.position.set(tokX(PROMPT.length + i * 2), -2.1, 0); c.scale.setScalar(i >= from.other.length ? Math.max(0.05, k) : 1); }
  });
  ctx.label('otherText').set(to.other.map((x) => x.t).join('') || '…', '', 'plain').at(tokX(PROMPT.length) + 4, -2.9, 0).show(to.other.length > 0);
  const mailOn = to.mailbox > 0 || from.mailbox > 0;
  view.mail.visible = mailOn;
  ctx.label('mail').set('Injector mailbox', `${to.mailbox || from.mailbox} tokens queued · cap 4096`, 'warn').at(6, 4.35, 0).show(mailOn);
  view.cursor.position.set(tokX(lerp(from.cursor, to.cursor, k)) - STEP / 2, 0.2, 0);
  view.cursor.visible = to.cursor > 0;
  ctx.label('cursor').set('cursor', `next position ${to.cursor}`, 'bad').at(tokX(to.cursor) - STEP / 2, -1.25, 0).show(to.cursor > 0);
  ctx.label('http').set(to.http ? to.http.line : '', '', to.http ? to.http.cls : 'plain').at(0, 5.6, 0).show(!!to.http);
  if (to.injectedRange) ctx.label('range').set(`injected at positions ${to.injectedRange[0]}–${to.injectedRange[1]}`, 'delta prefill, RoPE continues', 'warn').at(tokX((to.injectedRange[0] + to.injectedRange[1]) / 2), 2.6, 0).show(); else ctx.label('range').show(false);
}

function panel(to) {
  const counts = { prompt: 0, gen: 0, inject: 0 };
  for (const t of to.tokens) counts[t.kind]++;
  return [
    { kv: [
      ['session id', to.sid ? `${to.sid.slice(0, 4)}…${to.sid.slice(-4)} (128-bit)` : '-'],
      ['phase', to.phase, 'hot'],
      ['prompt tokens', String(counts.prompt)],
      ['generated (emitted)', String(to.emitted)],
      ['injected tokens', String(counts.inject), counts.inject ? 'warn' : ''],
      ['mailbox', `${to.mailbox} / 4096`],
      ['KV positions used', String(to.cursor)],
      ['injections applied at', to.applied.length ? to.applied.join(', ') : '-'],
    ] },
    { title: 'Stream so far', log: [{ text: to.tokens.filter((t) => t.kind !== 'prompt').map((t) => t.t.replace('\\n', '⏎')).join('') || '…', cls: 'hot' }] },
    { title: 'Positions', formula: 'prompt:     0 … p−1\ngenerated:  p … c−1\ninjected:   c … c+k−1   (delta prefill)\nnext token: sampled after c+k−1\nRoPE angle θ_i(pos) = pos · 10000^(−2i/d)' },
    { title: 'Limits (inject_routes.rs)', kv: [['open streams', '≤ 256'], ['content', '≤ 32 KiB'], ['tokens per mailbox', '≤ 4096'], ['unknown or ended id', '404, same answer']] },
  ];
}

export default {
  title: 'Mid-prompt injection',
  camera: { pos: [2.4, 4.5, 26], target: [2.4, 0.9, 0], fov: 40 },
  legend: [['cyan', 'prompt token'], ['accent', 'generated token'], ['amber', 'injected token'], ['green', 'KV cache entry'], ['violet', 'another session'], ['red', 'cursor']],
  params: [{ id: 'before', label: 'Tokens before the injection', min: 4, max: 14, value: 8 }],
  simulate,
  build,
  draw,
  panel,
};
