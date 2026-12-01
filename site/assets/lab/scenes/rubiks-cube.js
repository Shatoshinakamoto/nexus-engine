/**
 * File: site/assets/lab/scenes/rubiks-cube.js
 * Purpose: Visual Lab scene "Rubik's Cube runtime: the cube scheduler". A port of
 *          CubeScheduler::tick / report from crates/nexus-runtime/src/cube_sched.rs
 *          (RCR-2), drawn on the cube's three axes:
 *            depth (x) = layer slices, width (y) = head / FFN sub-slices,
 *            time  (z) = session slots (the "virtual models").
 *          Ring (mode A) admits sessions only at a cycle boundary (every `slices`
 *          ticks); WorkStealing (mode B) gives a freed slot to the next waiting
 *          session on the very next tick. Sessions at the same slice in one tick
 *          form one tile, so that slice's weights are read once for all of them.
 *
 * Honest scope: the scheduler is implemented and unit-tested but not yet wired into
 *          the HTTP server (RCR-2 part 2, behind NEXUS_CUBE_SLICES). Width sub-slices
 *          (mode B of the owner's spec, sub-models) are planned and drawn faint.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, lerp, snap } from '../core.js';

const COLORS = ['accent', 'green', 'amber', 'violet', 'cyan', 'orange', 'red'];
const NAMES = ['A', 'B', 'C', 'D', 'E', 'F', 'G'];
/** Work per session: passes through the whole cube, and an optional tool-call pause. */
const SCRIPT = [
  { arrive: 0, passes: 3 }, { arrive: 0, passes: 5 }, { arrive: 2, passes: 4, yieldAfter: 2, pause: 3 }, { arrive: 3, passes: 2 },
  { arrive: 5, passes: 3 }, { arrive: 6, passes: 2 }, { arrive: 9, passes: 2 },
];

function simulate(p, mode) {
  const slices = p.slices; const maxSessions = p.sessions; const maxPerSlice = 8;
  const ring = mode === 'ring';
  const n = p.count;
  // Scheduler state, as in cube_sched.rs: queue, place (Queued | At(s) | Awaiting | Yielded), admission order.
  const queue = [];
  const place = {}; const order = {}; let nextOrder = 0; let tick = 0;
  const stats = { ticks: 0, slice_runs: 0, session_steps: 0, admitted: 0, finished: 0, refused: 0, idle_slot_ticks: 0 };
  const sess = {};
  const slots = Array(maxSessions).fill(null);
  for (let i = 0; i < n; i++) {
    const id = NAMES[i];
    sess[id] = { id, color: COLORS[i % COLORS.length], left: SCRIPT[i].passes, done: 0, yieldAfter: SCRIPT[i].yieldAfter ?? -1, pause: SCRIPT[i].pause ?? 0, resumeAt: -1, slot: -1, arrive: SCRIPT[i].arrive };
    place[id] = 'later';
  }
  const live = () => Object.values(place).filter((v) => typeof v === 'number' || v === 'awaiting').length;
  // submit(): sessions arrive over time, as requests do.
  const arrivals = () => {
    const got = [];
    for (const s of Object.values(sess)) if (place[s.id] === 'later' && s.arrive === tick) { queue.push(s.id); place[s.id] = 'queued'; got.push(s.id); }
    return got;
  };
  const view = () => ({
    tick, slices, maxSessions, ring,
    sessions: Object.values(sess).map((s) => ({ id: s.id, color: s.color, place: place[s.id] ?? 'finished', slot: s.slot, left: s.left, done: s.done, q: queue.indexOf(s.id) })),
    work: [], stats: { ...stats },
  });
  const state = { ...view(), events: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, extra = {}) => {
    const v = { ...view(), ...extra };
    steps.push({ title, text, dur: extra.dur || 1.7, snap: snap(v) });
  };
  push('The cube', `${slices} depth slices (layer ranges) × ${maxSessions} session slots. ${n} sessions will arrive over the first ticks. Mode ${ring ? 'A, Ring: sessions enter only at a cycle boundary, every ' + slices + ' ticks, so a cycle\'s cohort is fixed and latency is predictable' : 'B, WorkStealing: a slot freed by a finished or paused session is given to the next waiting session on the very next tick'}.`, { dur: 2.6 });

  let guard = 0;
  while (guard++ < 120) {
    // Resume sessions whose tool call finished (the caller calls resume()).
    const arrived = arrivals();
    const resumed = [];
    for (const s of Object.values(sess)) if (place[s.id] === 'yielded' && s.resumeAt === tick) { queue.push(s.id); place[s.id] = 'queued'; resumed.push(s.id); }
    // tick(): admission by mode.
    const boundary = tick % slices === 0;
    const admitted = [];
    if (!ring || boundary) {
      while (live() < maxSessions && queue.length) {
        const id = queue.shift();
        place[id] = 0; order[id] = nextOrder++; stats.admitted++;
        const slot = slots.indexOf(null); slots[slot] = id; sess[id].slot = slot;
        admitted.push(id);
      }
    }
    // Group by slice in admission order; at most maxPerSlice per tile.
    const bySlice = new Map();
    for (const [id, pl] of Object.entries(place)) if (typeof pl === 'number') { if (!bySlice.has(pl)) bySlice.set(pl, []); bySlice.get(pl).push(id); }
    const work = [];
    for (const s of [...bySlice.keys()].sort((a, b) => a - b)) {
      const run = bySlice.get(s).sort((a, b) => order[a] - order[b]).slice(0, maxPerSlice);
      for (const id of run) place[id] = s === slices - 1 ? 'awaiting' : s + 1;
      stats.slice_runs++; stats.session_steps += run.length;
      work.push({ slice: s, sessions: run, completes: s === slices - 1 });
    }
    const busySlots = slots.filter(Boolean).length;
    stats.idle_slot_ticks += maxSessions - busySlots;
    tick++; stats.ticks++;
    if (!work.length && !queue.length && !Object.values(place).some((v) => v === 'yielded' || v === 'awaiting' || v === 'later')) break;
    // Caption.
    const parts = work.map((w) => `slice ${w.slice}: ${w.sessions.join('+')}${w.sessions.length > 1 ? ' (one weight read)' : ''}`);
    const extra = [];
    if (arrived.length) extra.push(`${arrived.join(', ')} arrive${arrived.length === 1 ? 's' : ''}`);
    if (resumed.length) extra.push(`${resumed.join(', ')} back from a tool call and queued`);
    if (admitted.length) extra.push(`admitted ${admitted.join(', ')}`);
    else if (ring && queue.length && live() < maxSessions) extra.push(`free slot, but Ring waits for the cycle boundary at tick ${Math.ceil(tick / slices) * slices + 1}`);
    // The scheduler moved sessions forward; show the tick with the work positions BEFORE the move.
    const shown = view();
    shown.work = work;
    for (const w of work) for (const id of w.sessions) { const s = shown.sessions.find((x) => x.id === id); s.place = w.slice; s.running = true; }
    steps.push({ title: `Tick ${tick}`, text: `${extra.length ? `${extra.join('; ')}. ` : ''}${parts.length ? `Runs ${parts.join(' · ')}.` : 'No work: every live session is paused.'}`, dur: 1.5, snap: snap(shown) });
    // report(): sessions that crossed the last slice.
    const reports = [];
    for (const w of work) {
      if (!w.completes) continue;
      for (const id of w.sessions) {
        const s = sess[id];
        s.left -= 1; s.done += 1;
        if (s.left <= 0) { delete place[id]; slots[s.slot] = null; stats.finished++; reports.push(`${id} finished`); }
        else if (s.done === s.yieldAfter) { place[id] = 'yielded'; slots[s.slot] = null; s.resumeAt = tick + s.pause; reports.push(`${id} yields (tool call)`); }
        else { place[id] = 0; reports.push(`${id} continues at slice 0`); }
      }
    }
    if (reports.length) push(`Report after tick ${tick}`, `${reports.join('; ')}. Every session that crossed the last slice must be reported before the next tick, so none is dropped or run twice.`, { dur: 1.3 });
  }
  push('Done', `${stats.finished} sessions finished in ${stats.ticks} ticks. ${stats.session_steps} session-slice steps needed only ${stats.slice_runs} slice runs, so ${stats.session_steps - stats.slice_runs} weight reads were shared. Idle slot-ticks: ${stats.idle_slot_ticks}. Switch mode to compare Ring and WorkStealing on the same sessions.`, { dur: 3 });
  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D */

const W = 3; // width sub-slices drawn per cell
function cellPos(p, s, slot) {
  return new THREE.Vector3((s - (p.slices - 1) / 2) * 2.3, 0, (slot - (p.sessions - 1) / 2) * 1.7);
}

function build(ctx, p) {
  const g = new THREE.Group(); ctx.root.add(g);
  const view = { g, cells: [], marks: {}, p };
  // Lattice: every (slice, width, slot) cell as a faint cube.
  for (let s = 0; s < p.slices; s++) {
    const xs = cellPos(p, s, 0).x;
    const frame = ctx.box(2.0, W * 0.62 + 0.2, p.sessions * 1.7, 'accent', { opacity: 0.04, edgeColor: 'accent', edgeOpacity: 0.5 });
    frame.position.set(xs, (W - 1) * 0.31, 0); g.add(frame);
    ctx.label(`s${s}`).set(`slice ${s}`, 'layer range', 'plain').at(xs, W * 0.62 + 0.75, -p.sessions * 0.85).show();
    for (let slot = 0; slot < p.sessions; slot++) {
      for (let w = 0; w < W; w++) {
        const c = ctx.box(1.6, 0.5, 1.3, 'surface-2', { opacity: 0.25, edgeColor: 'border-strong', edgeOpacity: 0.5 });
        const pos = cellPos(p, s, slot); c.position.set(pos.x, w * 0.62, pos.z); g.add(c);
        view.cells.push({ c, s, slot, w });
      }
    }
  }
  for (let slot = 0; slot < p.sessions; slot++) {
    const pos = cellPos(p, p.slices - 1, slot);
    ctx.label(`slot${slot}`).set(`slot ${slot}`, '', 'plain').at(pos.x + 1.9, -0.45, pos.z).show();
  }
  ctx.label('axes').set('depth → layer slices · up → width (heads / FFN blocks) · back → session slots', '', 'title').at(0, -1.4, p.sessions * 0.85 + 0.6).show();
  for (let i = 0; i < p.count; i++) {
    const id = NAMES[i];
    const m = ctx.box(0.7, 0.7, 0.7, COLORS[i % COLORS.length], { emissive: 0.35 });
    g.add(m);
    view.marks[id] = m;
  }
  return view;
}

function posOf(view, s, ctx) {
  const p = view.p;
  if (typeof s.place === 'number') { const v = cellPos(p, s.place, s.slot); v.y = (W - 1) * 0.62 + 0.75; return v; }
  if (s.place === 'awaiting') { const v = cellPos(p, p.slices - 1, s.slot); v.x += 1.9; v.y = 1.2; return v; }
  if (s.place === 'later') return new THREE.Vector3(cellPos(p, 0, 0).x - 5.2, 0.4, (NAMES.indexOf(s.id) - 2) * 0.9);
  if (s.place === 'queued') return new THREE.Vector3(cellPos(p, 0, 0).x - 2.6, 0.4, (s.q - 1) * 0.95 - p.sessions * 0.4);
  if (s.place === 'yielded') { const v = cellPos(p, Math.floor((p.slices - 1) / 2), Math.max(0, s.slot)); v.y = 3.6; return v; }
  // finished
  return new THREE.Vector3(cellPos(p, p.slices - 1, 0).x + 3.4, 0.4 + (s.doneRank || 0) * 0.8, -p.sessions * 0.4 + NAMES.indexOf(s.id) * 0.8);
}

function draw(view, from, to, k, ctx) {
  // Light the cells of every slice that runs this tick, in the slots of its tile.
  const running = new Map();
  for (const w of to.work || []) for (const id of w.sessions) {
    const s = to.sessions.find((x) => x.id === id);
    running.set(`${w.slice}:${s.slot}`, s.color);
  }
  for (const { c, s, slot } of view.cells) {
    const col = running.get(`${s}:${slot}`);
    if (col) ctx.paint(c, col, { opacity: 0.75, emissive: 0.25 });
    else ctx.paint(c, 'surface-2', { opacity: 0.25 });
  }
  for (const s of to.sessions) {
    const a = from.sessions.find((x) => x.id === s.id) || s;
    const m = view.marks[s.id];
    const p0 = posOf(view, a, ctx); const p1 = posOf(view, s, ctx);
    const wrap = typeof a.place === 'number' && s.place === 0 && a.place !== 0;
    m.position.set(lerp(p0.x, p1.x, k), lerp(p0.y, p1.y, k) + (wrap ? Math.sin(k * Math.PI) * 2 : 0), lerp(p0.z, p1.z, k));
    m.visible = !(s.place === 'later' && a.place === 'later');
    if (!m.visible) { ctx.label(`m-${s.id}`).show(false); continue; }
    const tag = s.place === 'finished' ? 'done' : s.place === 'yielded' ? 'tool call' : s.place === 'queued' ? 'waiting' : s.place === 'awaiting' ? 'report' : `slice ${s.place}`;
    ctx.label(`m-${s.id}`).set(`${s.id}`, `${tag} · ${s.left} left`, s.running ? 'hot' : s.place === 'yielded' ? 'warn' : s.place === 'finished' ? 'good' : 'plain').at(m.position.x, m.position.y + 0.75, m.position.z).show();
  }
  const reads = (to.work || []).map((w) => `s${w.slice}×${w.sessions.length}`).join('  ');
  ctx.label('tick').set(`tick ${to.tick}`, reads ? `tiles: ${reads}` : '', 'title').at(0, 4.6, 0).show();
}

function panel(to) {
  const st = to.stats;
  return [
    { kv: [
      ['mode', to.ring ? 'A · Ring' : 'B · WorkStealing', 'hot'],
      ['tick', String(to.tick)],
      ['slice runs (weight reads)', String(st.slice_runs)],
      ['session-slice steps', String(st.session_steps)],
      ['reads shared', String(st.session_steps - st.slice_runs), 'good'],
      ['admitted / finished', `${st.admitted} / ${st.finished}`],
      ['idle slot-ticks', String(st.idle_slot_ticks), st.idle_slot_ticks ? 'warn' : ''],
    ] },
    { title: 'Sessions', table: { head: ['id', 'where', 'passes left'], rows: to.sessions.map((s) => ({ cells: [s.id, typeof s.place === 'number' ? `slice ${s.place}` : s.place, String(s.left)], cls: s.running ? 'hot' : s.place === 'finished' ? 'good' : s.place === 'yielded' ? 'bad' : '' })) } },
    { title: 'This tick (SliceWork)', log: (to.work || []).length ? to.work.map((w) => ({ text: `slice ${w.slice}: [${w.sessions.join(', ')}]${w.completes ? ' completes' : ''}`, cls: 'hot' })) : [{ text: 'none', cls: '' }] },
    { title: 'Why it pays', formula: 'weight reads per tick = slices with work\nsession steps per tick = Σ tile sizes\nshared reads = steps − reads\nRing: admit when tick mod slices = 0\nWorkStealing: admit on any tick' },
    { note: 'Scheduler logic ported from cube_sched.rs. It is implemented and tested, not yet wired into the server (RCR-2 part 2). Width sub-slices are drawn for the cube\'s shape only; running them as draft sub-models is planned.' },
  ];
}

export default {
  title: "Rubik's Cube runtime scheduler",
  camera: { pos: [9, 9.5, 14], target: [0.6, 0.8, 0], fov: 40 },
  legend: [['accent', 'session marker (one colour each)'], ['muted', 'idle lattice cell'], ['amber', 'tool-call pause']],
  modes: { label: 'Mode', value: 'ring', options: [{ id: 'ring', label: 'A · Ring (predictable latency)' }, { id: 'steal', label: 'B · WorkStealing (throughput)' }] },
  params: [
    { id: 'slices', label: 'Slices', min: 2, max: 6, value: 4 },
    { id: 'sessions', label: 'Slots', min: 2, max: 5, value: 3 },
    { id: 'count', label: 'Sessions', min: 2, max: 7, value: 5 },
  ],
  simulate,
  build,
  draw,
  panel,
};
