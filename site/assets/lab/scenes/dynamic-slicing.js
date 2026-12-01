/**
 * File: site/assets/lab/scenes/dynamic-slicing.js
 * Purpose: Visual Lab scene "Dynamic slicing under a RAM budget". It replays the
 *          admission loop of `run_slices` in crates/nexus-ollama/src/big_model.rs:
 *          a slice plan in forward order (head, per layer a core slice and MoE
 *          expert groups, tail), workers that read one slice at a time, the byte
 *          gate, SHA-256 + decode + finite checks, and the dynamic rules:
 *          the effective budget follows measured free RAM, a slice that cannot fit
 *          while nothing is in flight is cut in two (never below 1 MiB), and the
 *          budget is restored when memory comes back.
 *
 * Model of the code (kept in step with big_model.rs):
 *   max_slice   = clamp(budget / (workers + 1), 1 MiB, budget)
 *   headroom    = avail_phys - min_free
 *   effective   = min(budget, inflight + headroom)
 *   admit when  inflight + slice <= effective
 *   otherwise   wait for a release; if nothing is in flight, split the slice in two
 *               (dynamic re-slice), or wait up to pressure_wait when it is already minimal.
 *
 * Sizes follow the shape of the DeepSeek-V3 Q4_K_M slice plan from the W8 real run
 * (docs/qa/real-run/w8-600b.md), scaled down to a few layers so it fits on screen.
 * Digests and timings drawn here are illustrative, the rules are the code's.
 *
 * Security: pure function of its parameters; no network, no storage; text set via
 *           the player's label API (textContent).
 * Dependencies: ../core.js
 */

import { THREE, bytes, lerp, rng, snap } from '../core.js';

const GiB = 1024 ** 3;
const MiB = 1024 ** 2;
const MIN_SLICE = 1 * MiB;

/* ---------------------------------------------------------------- plan */

/** The slice plan in forward order (what plan_slices produces, scaled down). */
function planSlices(layers, maxSlice) {
  const out = [];
  const push = (name, b, group) => {
    // plan_slices cuts an oversized tensor group on row / expert boundaries.
    const parts = Math.max(1, Math.ceil(b / maxSlice));
    for (let i = 0; i < parts; i++) {
      out.push({ id: `s${out.length}`, name: parts > 1 ? `${name} (part ${i + 1}/${parts})` : name, bytes: Math.round(b / parts), group });
    }
  };
  push('token_embd (head)', 0.9 * GiB, 'head');
  for (let l = 0; l < layers; l++) {
    if (l === 0) { push(`blk.${l}.core (dense FFN)`, 1.4 * GiB, 'core'); continue; }
    push(`blk.${l}.core (attention, shared expert)`, 0.9 * GiB, 'core');
    for (let g = 0; g < 3; g++) push(`blk.${l}.experts[${g * 86}..${(g + 1) * 86})`, 2.0 * GiB, 'experts');
  }
  push('output_norm + output (tail)', 0.9 * GiB, 'tail');
  return out;
}

/* ---------------------------------------------------------------- simulation */

function simulate(p, mode) {
  const workers = p.workers;
  const budget = p.budget * GiB;
  const baseFree = 16 * GiB;            // free physical RAM when the run starts
  const minFree = 2 * GiB;              // --min-free-mib
  const maxSlice = Math.min(budget, Math.max(MIN_SLICE, budget / (workers + 1)));
  const plan = planSlices(p.layers, maxSlice);
  const R = rng(7 + p.layers * 31 + workers * 7 + p.budget);
  const hex = () => Array.from({ length: 8 }, () => '0123456789abcdef'[Math.floor(R() * 16)]).join('');

  const slices = plan.map((s, i) => ({ ...s, order: i, state: 'queued', worker: -1, parent: null }));
  const all = new Map(slices.map((s) => [s.id, { id: s.id, name: s.name, bytes: s.bytes }]));
  const queue = slices.map((s) => s.id);
  const byId = () => new Map(state.slices.map((s) => [s.id, s]));
  const state = {
    t: 0, slices, inflight: 0, peak: 0, budget, effective: budget, hog: 0, minFree, baseFree,
    workers: Array.from({ length: workers }, () => null), loaded: 0, loadedBytes: 0,
    events: [], maxSlice, shrunk: false, phase: 'plan', focus: null, digest: {},
  };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.6) => steps.push({ title, text, dur, snap: snap(state) });

  push('The slice plan', `The model (${bytes(slices.reduce((a, s) => a + s.bytes, 0))} of weights, shown at reduced size) is cut into ${slices.length} slices in forward order: the head, then per layer one core slice and the MoE expert groups (the gate, up and down weights of the same experts, which is what a router asks for), then the tail. No slice is larger than ${bytes(maxSlice)} = budget / (workers + 1).`, 2.6);

  // Pressure script (mode "pressure"): another program takes RAM after a few admissions.
  const hogAt = mode === 'pressure' ? 3 : -1;
  const hogBytes = 12.5 * GiB;
  const freeAt = mode === 'pressure' ? 9 : -1;
  let admissions = 0;
  let forceRestore = false;  // set when a pressure wait is the only way forward
  let releases = 0;
  // Work left (in seconds) for each slice in flight; throughput per worker 1.8 GiB/s (illustrative).
  const work = new Map();
  const rate = 1.8 * GiB;

  const avail = () => baseFree - state.inflight - state.hog;
  const effectiveNow = () => Math.min(budget, state.inflight + Math.max(0, avail() - minFree));

  const recomputeShrink = () => {
    state.effective = effectiveNow();
    const now = state.effective < budget;
    if (now !== state.shrunk) {
      state.shrunk = now;
      state.events.push({ kind: now ? 'budget-shrink' : 'budget-restore', text: `${now ? 'budget-shrink' : 'budget-restore'}: effective ${bytes(state.effective)} of ${bytes(budget)} (in flight ${bytes(state.inflight)})`, cls: now ? 'warn' : 'good' });
      return true;
    }
    return false;
  };

  let guard = 0;
  while ((queue.length || work.size) && guard++ < 400) {
    // Scripted memory pressure.
    if (admissions === hogAt && state.hog === 0) {
      state.hog = hogBytes;
      state.focus = null;
      const changed = recomputeShrink();
      push('Another program takes memory', `Free RAM drops by ${bytes(hogBytes)}. The gate re-reads free RAM before every admission: headroom = free − min_free, so the effective budget falls to ${bytes(state.effective)}${changed ? ' and a budget-shrink event is recorded' : ''}. Slices already in flight finish; new ones must fit the smaller budget.`, 2.6);
    }
    if (((releases >= freeAt && freeAt >= 0) || forceRestore) && state.hog > 0) {
      state.hog = 0;
      recomputeShrink();
      push('Memory comes back', `The other program exits. The next admission sees the full budget again (budget-restore), so ${workers > 1 ? 'several workers load in parallel again' : 'larger slices fit again'}.`, 2.2);
    }

    // Try to admit for every idle worker, in forward order.
    let admitted = false;
    for (let w = 0; w < workers && queue.length; w++) {
      if (state.workers[w] !== null) continue;
      const map = byId();
      const id = queue[0];
      const s = map.get(id);
      state.effective = effectiveNow();
      if (state.inflight + s.bytes <= state.effective) {
        queue.shift();
        s.state = 'loading'; s.worker = w;
        state.workers[w] = id;
        state.inflight += s.bytes;
        state.peak = Math.max(state.peak, state.inflight);
        work.set(id, s.bytes / rate);
        admissions++;
        state.focus = id;
        state.phase = 'admit';
        push(`Worker ${w + 1} admits ${s.name}`, `${bytes(state.inflight - s.bytes)} in flight + ${bytes(s.bytes)} ≤ effective budget ${bytes(state.effective)}, so the gate admits it. The worker reads the bytes with positional reads (no memory map, so the RAM figure is exactly what the loader holds) into an owned buffer.`, 1.5);
        admitted = true;
      } else if (state.inflight === 0) {
        // Nothing in flight and still too big: re-slice, or wait when already minimal.
        if (s.bytes <= MIN_SLICE * 2) {
          state.events.push({ kind: 'pressure-wait', text: `pressure-wait: ${s.name} (${bytes(s.bytes)}) waits: free RAM is below the floor`, cls: 'warn' });
          push('Pressure wait', 'The slice is already at the smallest useful size (1 MiB), so cutting further would only add overhead. The worker waits (bounded by pressure_wait) for memory to come back; past the limit the run fails closed.', 2);
          if (state.hog > 0) forceRestore = true; else guard = 1e9;
          break;
        }
        const idx = state.slices.findIndex((x) => x.id === id);
        const half = Math.floor(s.bytes / 2);
        const a = { ...s, id: `${id}a`, name: `${s.name} ½a`, bytes: half, parent: id, state: 'queued' };
        const b = { ...s, id: `${id}b`, name: `${s.name} ½b`, bytes: s.bytes - half, parent: id, state: 'queued' };
        state.slices.splice(idx, 1, a, b);
        all.set(a.id, { id: a.id, name: a.name, bytes: a.bytes, parent: id });
        all.set(b.id, { id: b.id, name: b.name, bytes: b.bytes, parent: id });
        queue.splice(0, 1, a.id, b.id);
        state.events.push({ kind: 're-slice', text: `re-slice: ${s.name} ${bytes(s.bytes)} → 2 × ${bytes(half)} (effective ${bytes(state.effective)})`, cls: 'hot' });
        state.focus = a.id;
        state.phase = 'split';
        push('Dynamic re-slice', `${s.name} (${bytes(s.bytes)}) does not fit the effective budget of ${bytes(state.effective)} and nothing is in flight to wait for, so the slicer cuts it in two at run time and puts both halves back at the front of the queue. Halves never go below 1 MiB.`, 2.2);
        w--; // the same worker tries again with the first half
        continue;
      } else {
        break; // wait for a release
      }
    }
    if (admitted) continue;
    if (!work.size) continue;

    // Advance to the next finishing slice.
    let next = null; let tmin = Infinity;
    for (const [id, left] of work) if (left < tmin) { tmin = left; next = id; }
    for (const [id, left] of work) work.set(id, left - tmin);
    state.t += tmin;
    work.delete(next);
    const map = byId();
    const s = map.get(next);
    state.focus = next;
    state.phase = 'verify';
    const dg = hex();
    state.digest[next] = dg;
    push(`Verify ${s.name}`, `Read complete. The worker hashes the buffer (SHA-256 ${dg}…), decodes a sample of the quantized blocks to f32, checks that every value is finite and records the RMS. A later sweep must produce the same digest for the same byte range.`, 1.3);
    s.state = 'done';
    state.workers[s.worker] = null;
    state.inflight -= s.bytes;
    state.loaded += 1;
    state.loadedBytes += s.bytes;
    releases++;
    state.phase = 'release';
    recomputeShrink();
    push(`Release ${bytes(s.bytes)}`, `The buffer is dropped and its bytes leave the gate (in flight now ${bytes(state.inflight)}). The disk slice turns green: covered once, digest recorded. A waiting worker re-checks the gate.`, 0.9);
  }
  state.focus = null; state.phase = 'done';
  const total = state.slices.reduce((a, s) => a + s.bytes, 0);
  push('Sweep complete', `Every planned byte was read exactly once (${bytes(total)} in ${state.loaded} slices${state.events.some((e) => e.kind === 're-slice') ? ', including the halves cut at run time' : ''}). Peak in flight ${bytes(state.peak)} never exceeded the budget of ${bytes(budget)}. The real 671B run did this twice over 404 GB with 8 workers and a 30.7 GB budget, and every slice matched byte for byte across sweeps.`, 3);
  return { initial, steps, all: [...all.values()] };
}

/* ---------------------------------------------------------------- 3D */

const RAM_H = 8.4;           // world height of the "free RAM at start" box (16 GiB)
const DISK_H = 8.4;

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const view = { g, disk: new Map(), ram: new Map(), workers: [], sim };
  const kRam = RAM_H / (16 * GiB);
  view.kRam = kRam;

  // Disk column: one slab per slice that ever exists; halves sit inside their parent's slab.
  const first = sim.initial.slices;
  const totalBytes = first.reduce((a, s) => a + s.bytes, 0);
  const kDisk = DISK_H / totalBytes;
  let y = DISK_H;
  const diskPos = new Map();
  for (const s of first) {
    const h = s.bytes * kDisk;
    diskPos.set(s.id, { y: y - h / 2, h });
    y -= h;
  }
  for (const s of sim.all) {
    if (diskPos.has(s.id) || !s.parent) continue;
    const par = diskPos.get(s.parent);
    const isA = s.id.endsWith('a');
    diskPos.set(s.id, { y: par.y + (isA ? par.h / 4 : -par.h / 4), h: par.h / 2 });
  }
  view.diskPos = diskPos;
  for (const s of sim.all) {
    const d = diskPos.get(s.id);
    const slab = ctx.box(2.6, Math.max(0.04, d.h - 0.035), 1.6, 'surface-2');
    slab.position.set(-7.2, d.y, 0);
    g.add(slab);
    view.disk.set(s.id, slab);
    const blk = ctx.box(2.4, 1, 1.4, 'accent', { emissive: 0.25 });
    blk.visible = false;
    g.add(blk);
    view.ram.set(s.id, blk);
  }
  const diskFrame = ctx.box(2.9, DISK_H + 0.2, 1.9, 'surface', { opacity: 0.12, edgeColor: 'muted' });
  diskFrame.position.set(-7.2, DISK_H / 2, 0);
  g.add(diskFrame);

  // RAM box: free RAM at the start of the run.
  const ramFrame = ctx.box(3.2, RAM_H, 2.0, 'surface', { opacity: 0.1, edgeColor: 'text-2' });
  ramFrame.position.set(1.2, RAM_H / 2, 0);
  g.add(ramFrame);
  view.hog = ctx.box(3.0, 1, 1.8, 'red', { opacity: 0.45 });
  view.hog.position.set(1.2, RAM_H, 0);
  g.add(view.hog);
  view.floor = ctx.box(3.0, 2 * GiB * kRam, 1.8, 'amber', { opacity: 0.16, edgeColor: 'amber' });
  g.add(view.floor);
  const plane = (color) => {
    const m = new THREE.Mesh(new THREE.PlaneGeometry(3.6, 2.4), ctx.mat(color, { opacity: 0.28, basic: true }));
    m.rotation.x = -Math.PI / 2;
    const e = ctx.line([[-1.8, 0, 1.2], [1.8, 0, 1.2], [1.8, 0, -1.2], [-1.8, 0, -1.2], [-1.8, 0, 1.2]], color);
    e.rotation.x = Math.PI / 2;
    m.add(e);
    g.add(m);
    return m;
  };
  view.budgetPlane = plane('accent');
  view.effPlane = plane('amber');

  // Workers between disk and RAM.
  for (let w = 0; w < p.workers; w++) {
    const s = new THREE.Mesh(new THREE.SphereGeometry(0.28, 20, 14), ctx.mat('violet', { emissive: 0.3 }));
    const wy = RAM_H * 0.78 - w * 1.25;
    s.position.set(-3.4, wy, 0);
    g.add(s);
    view.workers.push({ mesh: s, y: wy });
  }
  // Verify station on the right.
  view.station = ctx.box(2.2, 1.4, 1.4, 'surface-2', { edgeColor: 'green' });
  view.station.position.set(5.6, RAM_H * 0.55, 0);
  g.add(view.station);
  g.add(ctx.line([[2.9, RAM_H * 0.55, 0], [4.5, RAM_H * 0.55, 0]], 'green', 0.7));

  ctx.label('disk-title').set('Disk · model file', 'slices in forward order', 'title').at(-7.2, DISK_H + 0.75, 0).show();
  ctx.label('ram-title').set('RAM', 'free at start 16 GiB', 'title').at(1.2, RAM_H + 0.75, 0).show();
  ctx.label('station').set('verify', 'SHA-256 · decode · finite', 'good').at(5.6, RAM_H * 0.55 + 1.15, 0).show();
  return view;
}

/** RAM stack positions of the slices in flight (compacted bottom-up in admission order). */
function ramLayout(snapshot, kRam) {
  const pos = new Map();
  let y = 0;
  for (const s of snapshot.slices) {
    if (s.state !== 'loading') continue;
    const h = s.bytes * kRam;
    pos.set(s.id, { y: y + h / 2, h });
    y += h;
  }
  return pos;
}

function draw(view, from, to, k, ctx) {
  const fromMap = new Map(from.slices.map((s) => [s.id, s]));
  const toMap = new Map(to.slices.map((s) => [s.id, s]));
  const fromRam = ramLayout(from, view.kRam);
  const toRam = ramLayout(to, view.kRam);
  for (const [id, slab] of view.disk) {
    const a = fromMap.get(id); const b = toMap.get(id);
    const s = b || a;
    // A split parent disappears and its halves appear in its place.
    slab.visible = !!b || (!!a && k < 0.5);
    if (!s) { slab.visible = false; continue; }
    const st = b ? b.state : a.state;
    const isFocus = to.focus === id;
    if (st === 'done') ctx.paint(slab, 'green', { opacity: 0.85 });
    else if (st === 'loading') ctx.paint(slab, 'accent', { opacity: 0.35 });
    else if (isFocus || (b && b.parent && to.phase === 'split')) ctx.paint(slab, 'amber', { emissive: 0.25 });
    else ctx.paint(slab, 'surface-2');
  }
  // RAM blocks: fly in from the disk on admission, follow compaction, shrink away on release.
  for (const [id, blk] of view.ram) {
    const a = fromMap.get(id); const b = toMap.get(id);
    const inA = a && a.state === 'loading';
    const inB = b && b.state === 'loading';
    if (!inA && !inB) { blk.visible = false; ctx.label(`ram-${id}`).show(false); continue; }
    blk.visible = true;
    const d = view.diskPos.get(id);
    let y; let h; let x = 1.2; let scale = 1;
    if (!inA && inB) {
      const r = toRam.get(id);
      x = lerp(-7.2, 1.2, k); y = lerp(d.y, r.y, k); h = lerp(d.h, r.h, k);
    } else if (inA && inB) {
      const r0 = fromRam.get(id); const r1 = toRam.get(id);
      y = lerp(r0.y, r1.y, k); h = r1.h;
    } else {
      const r = fromRam.get(id);
      y = r.y; h = r.h;
      // On release the block moves to the verify station and shrinks.
      x = lerp(1.2, 5.6, Math.min(1, k * 1.2)); scale = 1 - k;
    }
    blk.position.set(x, y, 0);
    blk.scale.set(Math.max(0.02, scale), Math.max(0.02, h - 0.04) * Math.max(0.02, scale), Math.max(0.02, scale));
    ctx.paint(blk, to.focus === id && to.phase === 'verify' ? 'green' : 'accent', { emissive: 0.25 });
    const lab = ctx.label(`ram-${id}`);
    const s = b || a;
    const stage = to.focus === id ? (to.phase === 'verify' ? `SHA-256 ${to.digest[id] || ''}… · decode · finite ✓` : to.phase === 'admit' ? 'reading → owned buffer' : 'in RAM') : `worker ${s.worker + 1} · reading`;
    lab.set(`${s.name} · ${bytes(s.bytes)}`, stage, to.focus === id ? 'hot' : 'plain').at(x + 2.05, y, 0).show(scale > 0.25);
  }
  // Labels on the disk for the focused slice.
  for (const id of view.disk.keys()) {
    const lab = ctx.label(`disk-${id}`);
    const b = toMap.get(id);
    const show = b && to.focus === id && (to.phase === 'admit' || to.phase === 'split');
    if (show) {
      const d = view.diskPos.get(id);
      lab.set(b.name, `${bytes(b.bytes)} · ${to.phase === 'split' ? 'cut in two' : 'admitted'}`, to.phase === 'split' ? 'warn' : 'hot').at(-10.2, d.y, 0).show();
    } else lab.show(false);
  }
  // Other program, floor, budget planes.
  const hog = lerp(from.hog, to.hog, k) * view.kRam;
  view.hog.visible = hog > 0.01;
  view.hog.scale.y = Math.max(0.001, hog);
  view.hog.position.y = RAM_H - hog / 2;
  ctx.label('hog').set('another program', bytes(lerp(from.hog, to.hog, k)), 'bad').at(1.2, RAM_H - hog / 2, 1.2).show(hog > 0.3);
  const floorH = to.minFree * view.kRam;
  view.floor.position.set(1.2, RAM_H - hog - floorH / 2, 0);
  ctx.label('floor').set('kept free', `min_free ${bytes(to.minFree)}`, 'warn').at(3.75, RAM_H - hog - floorH / 2, 0).show();
  const by = to.budget * view.kRam;
  view.budgetPlane.position.set(1.2, by, 0);
  ctx.label('budget').set('budget', bytes(to.budget), 'hot').at(-1.25, by, 0).show();
  const eff = lerp(from.effective, to.effective, k) * view.kRam;
  view.effPlane.visible = to.effective < to.budget - 1 || from.effective < from.budget - 1;
  view.effPlane.position.set(1.2, eff, 0);
  ctx.label('eff').set('effective', bytes(lerp(from.effective, to.effective, k)), 'warn').at(-1.25, eff - 0.35, 0).show(view.effPlane.visible);
  // Workers.
  view.workers.forEach((w, i) => {
    const busy = to.workers[i];
    ctx.paint(w.mesh, busy ? 'violet' : 'muted', { emissive: busy ? 0.4 : 0 });
    const name = busy ? (toMap.get(busy) || {}).name || '' : 'idle';
    ctx.label(`w${i}`).set(`worker ${i + 1}`, name, busy ? 'packet' : 'plain').at(-3.4, w.y + 0.62, 0).show();
  });
}

function panel(to, from, k, p) {
  const total = to.slices.reduce((a, s) => a + s.bytes, 0);
  const queued = to.slices.filter((s) => s.state === 'queued').length;
  const focus = to.focus ? to.slices.find((s) => s.id === to.focus) : null;
  const near = [];
  const idx = focus ? to.slices.indexOf(focus) : to.slices.findIndex((s) => s.state !== 'done');
  const start = Math.max(0, (idx < 0 ? to.slices.length : idx) - 3);
  for (const s of to.slices.slice(start, start + 9)) {
    near.push({ cells: [s.name.replace(' (attention, shared expert)', ' core'), bytes(s.bytes), s.state], cls: s.id === to.focus ? 'hot' : s.state === 'done' ? 'good' : s.state === 'loading' ? '' : 'dim' });
  }
  const free = to.baseFree - to.inflight - to.hog;
  return [
    { title: 'RAM (free at start 16 GiB)', meter: {
      total: to.baseFree,
      parts: [{ value: to.inflight, cls: 'used' }, { value: to.hog, cls: 'over' }],
      marks: [{ value: to.budget, cls: 'mark2' }, ...(to.effective < to.budget ? [{ value: to.effective, cls: 'mark' }] : [])],
      left: `in flight ${bytes(to.inflight)}`, right: `free ${bytes(free)}`,
      aria: `In flight ${bytes(to.inflight)}, other programs ${bytes(to.hog)}, free ${bytes(free)}`,
    } },
    { kv: [
      ['budget', bytes(to.budget)],
      ['effective budget', bytes(to.effective), to.effective < to.budget ? 'warn' : ''],
      ['in flight', bytes(to.inflight), 'hot'],
      ['peak in flight', bytes(to.peak), to.peak <= to.budget ? 'good' : 'bad'],
      ['max slice', bytes(to.maxSlice)],
      ['slices loaded', `${to.loaded} of ${to.slices.length}`],
      ['bytes covered', `${bytes(to.loadedBytes)} of ${bytes(total)}`],
      ['queued', String(queued)],
    ] },
    { title: 'Admission gate (big_model.rs)', formula: 'headroom  = avail_phys − min_free\neffective = min(budget, in_flight + headroom)\nadmit if    in_flight + slice ≤ effective\nelse if in_flight = 0: split slice in two\n           (never below 1 MiB, then wait)\nmax_slice = budget / (workers + 1)' },
    { title: 'Slice queue (forward order)', table: { head: ['slice', 'size', 'state'], rows: near } },
    { title: 'Dynamic events', log: to.events.length ? to.events.map((e) => ({ text: e.text, cls: e.cls })) : [{ text: 'none yet (choose "Memory pressure" to see them)', cls: '' }] },
    { note: 'Sizes follow the DeepSeek-V3 Q4_K_M slice plan of the W8 real run, shortened to a few layers. Digests and timings are illustrative; the admission rules are the code\'s.' },
  ];
}

export default {
  title: 'Dynamic slicing under a RAM budget',
  camera: { pos: [-1.0, 6.8, 19.5], target: [-1.3, 4.1, 0], fov: 40 },
  legend: [['muted', 'queued on disk'], ['accent', 'in RAM (in flight)'], ['green', 'verified and released'], ['amber', 'split / effective budget'], ['red', 'other programs'], ['violet', 'worker']],
  modes: { label: 'Scenario', value: 'steady', options: [{ id: 'steady', label: 'Enough memory' }, { id: 'pressure', label: 'Memory pressure (re-slice)' }] },
  params: [
    { id: 'layers', label: 'Layers', min: 2, max: 5, value: 3 },
    { id: 'workers', label: 'Workers', min: 1, max: 4, value: 2 },
    { id: 'budget', label: 'Budget', min: 4, max: 12, value: 8, unit: 'GiB' },
  ],
  simulate,
  build,
  draw,
  panel,
};
