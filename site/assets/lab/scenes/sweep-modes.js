/**
 * File: site/assets/lab/scenes/sweep-modes.js
 * Purpose: Visual Lab scene "Sweep and cycle modes". It replays run_sweep from
 *          crates/nexus-runtime/src/sweep_exec.rs: a corpus cut into data slices,
 *          a visit order (sequential, BM25-ranked, stratified), a window schedule
 *          (fixed or doubling 1, 2, 4, ...), cycles that show the model a window of
 *          slices plus the notes carried so far, and the stopping rule: a reply stops
 *          the sweep only if it parses as ANSWER + EVIDENCE and the evidence (at least
 *          12 normalised characters) appears verbatim in a slice shown in that cycle.
 *          Modes: full (visit everything), cycles (exactly N), until_answered, and
 *          incremental (one cycle per call, state returned to the client).
 *
 * What is simulated: the model's replies (it finds the answer only when the window
 *          holds the slice that contains it; with "invents quotes" on it sometimes
 *          answers with a quote that is not in any shown slice). The order, schedule,
 *          window and stop rule follow the code.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, lerp, rng, snap } from '../core.js';

const N = 24;

/** visit_order: sequential, ranked by score (ties by position), or stratified bands. */
function visitOrder(order, scores, per) {
  const idx = [...Array(N).keys()];
  if (order === 'ranked') return idx.sort((a, b) => scores[b] - scores[a] || a - b);
  if (order === 'stratified') {
    const band = Math.ceil(N / per); const out = [];
    for (let r = 0; r < band; r++) for (let b = 0; b < per; b++) { const i = b * band + r; if (i < N) out.push(i); }
    return out;
  }
  return idx;
}

function simulate(p, mode) {
  const R = rng(11 + p.answer * 13 + p.per);
  const order = ['sequential', 'ranked', 'stratified'][p.order];
  const schedule = p.doubling ? 'doubling' : 'fixed';
  // BM25-like scores: the answer slice scores high, one decoy scores higher, the rest low.
  const scores = Array.from({ length: N }, () => R() * 2.2);
  scores[p.answer] = 6.4;
  const decoy = (p.answer + 7) % N; scores[decoy] = 7.1;
  const vo = visitOrder(order, scores, p.per);
  const maxCycles = mode === 'cycles' ? 3 : 64;
  const state = { mode, order, schedule, vo, scores, next: 0, cycle: 0, window: [], notes: [], status: 'in_progress', answer: null, records: [], seen: [], reply: '', verdict: '', tokens: 0, decoy, answerSlice: p.answer, calls: 0 };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });
  push('A corpus in slices', `The document is cut into ${N} slices (at most 32 KiB each). Visit order: ${order}${order === 'ranked' ? ' (highest BM25 score against the question first)' : order === 'stratified' ? ` (one slice from each of ${p.per} bands per cycle, so every cycle spans the corpus)` : ''}. The answer is in slice ${p.answer}; the question is "Which colour did the committee approve?".`, 2.6);
  let votes = 0;
  while (state.next < N && state.cycle < maxCycles) {
    const want = schedule === 'doubling' ? Math.min(2 ** Math.min(state.cycle, 16), p.per) : p.per;
    const take = Math.min(want, N - state.next);
    state.window = vo.slice(state.next, state.next + take);
    state.reply = ''; state.verdict = '';
    state.calls += mode === 'incremental' ? 1 : 0;
    push(`Cycle ${state.cycle + 1}: show ${take} slice${take > 1 ? 's' : ''}`, `The prompt holds the question, ${state.notes.length ? `${state.notes.length} note(s) carried from earlier cycles, ` : ''}and slices ${state.window.join(', ')}, marked as data (not instructions). If the window does not fit the prompt budget it shrinks one slice at a time.`, 1.6);
    state.tokens += 120 + take * 210;
    const has = state.window.includes(p.answer);
    let outcome;
    if (has) {
      state.reply = 'ANSWER: teal  EVIDENCE: "the committee approved teal for the cover"';
      outcome = 'answered';
      state.verdict = 'quote found verbatim in slice ' + p.answer + ' (≥ 12 chars)';
    } else if (p.invent && R() < 0.5) {
      state.reply = 'ANSWER: violet  EVIDENCE: "violet was chosen by vote"';
      outcome = 'ungrounded';
      state.verdict = 'quote is in no slice of this window: ignored';
    } else {
      state.reply = 'NOT FOUND  NOTE: slices discuss budget and dates';
      outcome = 'not_found';
      state.verdict = 'no answer; a short note is carried forward';
      if (state.notes.length < 4) state.notes.push(`c${state.cycle + 1}: budget/dates only`);
    }
    state.seen.push(...state.window);
    state.next += take; state.cycle++;
    state.records.push({ cycle: state.cycle, slices: state.window.join(','), outcome });
    const stopsEarly = mode === 'until_answered' || mode === 'incremental';
    if (outcome === 'answered') {
      votes++;
      if (!state.answer) state.answer = 'teal';
      if (stopsEarly) {
        state.status = 'answered';
        push(`Cycle ${state.cycle}: grounded answer, stop`, `The reply parses as ANSWER + EVIDENCE, and the code (not the model) finds the evidence quote verbatim in slice ${p.answer}, which was shown in this cycle. The sweep stops: ${state.cycle} of ${Math.ceil(N / p.per)}+ cycles, ${state.seen.length} of ${N} slices read.`, 2.4);
        break;
      }
      push(`Cycle ${state.cycle}: grounded answer, keep going`, `Accepted answer recorded (votes: ${votes}). Mode ${mode} never stops early: it ${mode === 'full' ? 'visits every slice (a full audit)' : 'runs exactly the requested cycles'}.`, 1.8);
    } else if (outcome === 'ungrounded') {
      push(`Cycle ${state.cycle}: invented quote rejected`, 'The model answered, but its evidence is not in any slice it was shown. An invented quote can never stop a sweep; it is kept only as an "unverified candidate" in the report.', 2.2);
    } else {
      push(`Cycle ${state.cycle}: not found`, `Nothing in slices ${state.window.join(', ')}. ${mode === 'incremental' ? 'The call returns; the client keeps the SweepState (bound to SHA-256 of the question and the slice set) and sends it back for the next cycle.' : 'The next window follows.'}`, 1.4);
    }
  }
  if (state.status !== 'answered') state.status = state.answer ? 'completed' : 'exhausted';
  state.window = [];
  push('Report', `Status ${state.status}. ${state.cycle} cycles, ${state.seen.length} slices read, about ${state.tokens.toLocaleString('en')} prompt tokens. ${state.answer ? `Answer "teal" grounded in slice ${p.answer}.` : 'No grounded answer.'} Try ranked order with until_answered to see how few cycles a good ranking needs.`, 3);
  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  const view = { g, slices: [], bars: [] };
  const R = 6.2;
  for (let i = 0; i < N; i++) {
    const a = (i / N) * Math.PI * 2 - Math.PI / 2;
    const b = ctx.box(0.95, 0.5, 0.5, 'surface-2');
    b.position.set(Math.cos(a) * R, 0, Math.sin(a) * R);
    b.rotation.y = -a;
    g.add(b);
    const bar = ctx.box(0.3, 1, 0.3, 'cyan', { opacity: 0.55, edges: false });
    bar.position.set(Math.cos(a) * (R + 0.95), 0, Math.sin(a) * (R + 0.95));
    g.add(bar);
    view.slices.push({ b, a, p: new THREE.Vector3(Math.cos(a) * R, 0, Math.sin(a) * R) });
    view.bars.push(bar);
  }
  view.model = ctx.box(2.4, 1.4, 1.6, 'violet', { opacity: 0.85, emissive: 0.2 });
  view.model.position.set(0, 0.7, 0); g.add(view.model);
  view.check = ctx.box(1.4, 0.8, 1.0, 'surface-2', { edgeColor: 'green' });
  view.check.position.set(0, 2.6, 0); g.add(view.check);
  ctx.label('model').set('model (native engine)', 'one generate() per cycle', 'packet').at(0, -0.4, 1.4).show();
  ctx.label('check').set('stop rule', 'verbatim evidence check', 'good').at(0, 3.4, 0).show();
  view.links = [];
  for (let i = 0; i < 64; i++) { const l = ctx.line([[0, 0, 0], [1, 0, 0]], 'accent', 0.8); l.frustumCulled = false; l.visible = false; g.add(l); view.links.push(l); }
  return view;
}

function draw(view, from, to, k, ctx) {
  const max = Math.max(...to.scores);
  view.slices.forEach((s, i) => {
    const inWin = to.window.includes(i);
    const seen = to.seen.includes(i);
    const col = inWin ? (i === to.answerSlice && to.reply.startsWith('ANSWER: teal') ? 'green' : 'accent') : seen ? 'muted' : 'surface-2';
    ctx.paint(s.b, col, inWin ? { emissive: 0.4 } : {});
    s.b.position.y = inWin ? 0.35 * Math.min(1, k * 2) : 0;
    const bar = view.bars[i];
    const h = to.order === 'ranked' ? 0.15 + (to.scores[i] / max) * 2.2 : 0.15;
    bar.scale.y = h; bar.position.y = h / 2 - 0.25;
    const lab = ctx.label(`s${i}`);
    const pos = s.p.clone().multiplyScalar(1.28);
    lab.set(`${i}`, i === to.answerSlice ? 'answer here' : i === to.decoy && to.order === 'ranked' ? 'decoy' : '', i === to.answerSlice ? 'good' : inWin ? 'hot' : 'plain').at(pos.x, 0.2, pos.z).show();
  });
  // Lines from the window slices to the model.
  view.links.forEach((l, j) => {
    const i = to.window[j];
    l.visible = i !== undefined;
    if (i === undefined) return;
    const p = view.slices[i].p;
    const arr = l.geometry.attributes.position.array;
    arr[0] = p.x; arr[1] = 0.4; arr[2] = p.z;
    arr[3] = lerp(p.x, 0, k); arr[4] = 0.7; arr[5] = lerp(p.z, 0, k);
    l.geometry.attributes.position.needsUpdate = true;
  });
  const v = to.reply.startsWith('ANSWER: teal') ? 'good' : to.reply.startsWith('ANSWER') ? 'bad' : 'plain';
  ctx.paint(view.check, v === 'good' ? 'green' : v === 'bad' ? 'red' : 'surface-2', v === 'plain' ? {} : { emissive: 0.4 });
  ctx.label('reply').set(to.reply || 'waiting for the window…', to.verdict, v === 'good' ? 'good' : v === 'bad' ? 'bad' : 'plain').at(0, 4.6, 0).show(to.cycle > 0 || to.window.length > 0);
  ctx.label('notes').set(`notes carried: ${to.notes.length}`, to.notes.slice(-2).join(' · '), 'warn').at(0, -1.6, -1.2).show(to.notes.length > 0);
}

function panel(to) {
  return [
    { kv: [
      ['mode', to.mode, 'hot'], ['order', to.order], ['schedule', to.schedule],
      ['cycle', String(to.cycle)], ['slices read', `${to.seen.length} / ${N}`],
      ['status', to.status, to.status === 'answered' || to.status === 'completed' ? 'good' : to.status === 'exhausted' ? 'bad' : ''],
      ['prompt tokens (approx.)', to.tokens.toLocaleString('en')],
      ...(to.mode === 'incremental' ? [['client calls', String(to.calls)]] : []),
    ] },
    { title: 'Cycles', table: { head: ['#', 'slices', 'outcome'], rows: to.records.map((r) => ({ cells: [String(r.cycle), r.slices, r.outcome], cls: r.outcome === 'answered' ? 'good' : r.outcome === 'ungrounded' ? 'bad' : 'dim' })) } },
    { title: 'Stop rule (sweep_exec.rs)', formula: 'stop only if  reply = ANSWER + EVIDENCE\n  and |norm(evidence)| ≥ 12\n  and norm(evidence) ⊂ norm(slice) for a\n      slice shown in this cycle\n  (and, with confirm, a second pass that\n   sees only that slice agrees)' },
    { title: 'BM25 (ranked order)', formula: 'score(D,Q) = Σ_q IDF(q) · f(q,D)(k1+1)\n            / (f(q,D) + k1(1 − b + b|D|/avgdl))\nk1 = 1.2, b = 0.75' },
    { note: 'Model replies are simulated; order, windows, schedule and the stop rule follow run_sweep.' },
  ];
}

export default {
  title: 'Sweep and cycle modes',
  camera: { pos: [0, 13, 17.5], target: [0, 0.2, 0.6], fov: 42 },
  legend: [['accent', 'slice in this cycle\'s window'], ['muted', 'already read'], ['green', 'grounded evidence'], ['red', 'invented quote rejected'], ['cyan', 'BM25 score (ranked order)'], ['violet', 'model']],
  modes: { label: 'Mode', value: 'until_answered', options: [{ id: 'until_answered', label: 'until_answered' }, { id: 'full', label: 'full (audit)' }, { id: 'cycles', label: 'cycles (N = 3)' }, { id: 'incremental', label: 'incremental' }] },
  params: [
    { id: 'order', label: 'Order', min: 0, max: 2, value: 0, format: (v) => ['sequential', 'ranked', 'stratified'][v] },
    { id: 'per', label: 'Slices per cycle', min: 1, max: 6, value: 3 },
    { id: 'doubling', label: 'Doubling window', min: 0, max: 1, value: 0, format: (v) => (v ? 'on' : 'off') },
    { id: 'answer', label: 'Answer in slice', min: 0, max: 23, value: 17 },
    { id: 'invent', label: 'Model invents quotes', min: 0, max: 1, value: 1, format: (v) => (v ? 'yes' : 'no') },
  ],
  simulate,
  build,
  draw,
  panel,
};
