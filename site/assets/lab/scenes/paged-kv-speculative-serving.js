/**
 * File: site/assets/lab/scenes/paged-kv-speculative-serving.js
 * Purpose: Structural Visual Lab scene for N3 Serving: Paged KV CoW (`paged_kv.rs`),
 *          Watermark Continuous Batching (`batch.rs`), AG-01 Prompt-Lookup Speculative
 *          Decoding, and MLA / GatedDeltaNet O(1) state comparison.
 *
 * Security: Deterministic pure state updates; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  'paged-kv-cow': { label: '1 · Paged KV CoW & Prefix Fork', pages: 12, shared: 6 },
  'continuous-batch-preempt': { label: '2 · CB-01 Continuous Batch & Watermark', pages: 12, shared: 2 },
  'speculative-prompt-lookup': { label: '3 · AG-01 Prompt-Lookup Drafting', pages: 10, shared: 4 },
  'mla-and-deltanet': { label: '4 · MLA Latent & DeltaNet O(1) State', pages: 8, shared: 8 },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES['paged-kv-cow'];
  const pool = clamp(p.pagePool ?? 16, 8, 24);
  const watermark = clamp(p.watermark ?? 3, 1, 6);
  const draftK = clamp(p.draftK ?? 5, 1, 10);

  const slots = [];
  for (let i = 0; i < pool; i++) slots.push({ state: i < m.shared ? 'shared' : 'free', ref: i < m.shared ? 2 : 0 });

  const state = { mode, m, pool, watermark, draftK, used: m.shared, acceptedDraft: 0, slots, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.6) => steps.push({ title, text, dur, snap: snap(state) });

  push(`Initialize ${pool}-page KV pool`, `${m.shared} shared prefix pages (refcount=2) pinned via NEXUS_PREFIX_CACHE; watermark=${watermark} pages reserved.`, 1.9);

  for (let r = 0; r < 3; r++) {
    const idx = m.shared + r * 2;
    if (idx < pool) {
      state.slots[idx].state = 'cow';
      state.slots[idx].ref = 1;
      state.used++;
    }
    if (mode === 'speculative-prompt-lookup') {
      state.acceptedDraft = Math.max(1, draftK - r);
      state.log.push({ text: `Verify ${draftK} drafts → accept ${state.acceptedDraft} + 1 bonus token`, cls: 'good' });
    } else {
      state.log.push({ text: `Step ${r + 1}: used=${state.used}/${pool} free=${pool - state.used}`, cls: pool - state.used > watermark ? 'good' : 'bad' });
    }
    push(`Decode Wave ${r + 1}`, `Private CoW tails allocated on write; watermark guard (free=${pool - state.used} vs ${watermark}) prevents pool exhaustion.`, 1.6);
  }

  return { initial, steps };
}

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const pool = sim.initial.pool;
  const cols = 6;
  const cells = [];
  for (let i = 0; i < pool; i++) {
    const row = Math.floor(i / cols);
    const col = i % cols;
    const mesh = ctx.box(1.15, 0.75, 1.15, 'muted', { opacity: 0.45 });
    mesh.position.set((col - 2.5) * 1.45, (1.5 - row) * 1.15, 0);
    g.add(mesh);
    cells.push(mesh);
  }
  ctx.label('pkv_t').set('Physical 16-Tok KV Pool', `${pool} pages · CoW refcounts`, 'title').at(0, 2.7, 0).show();
  return { cells };
}

function draw(view, from, to, k, ctx) {
  to.slots.forEach((s, i) => {
    const mesh = view.cells[i];
    if (!mesh) return;
    const col = s.state === 'shared' ? 'cyan' : s.state === 'cow' ? 'green' : 'muted';
    ctx.paint(mesh, col, { opacity: s.state === 'free' ? 0.25 : 0.9, emissive: s.state === 'cow' ? 0.3 * k : 0 });
  });
}

function panel(to) {
  const free = to.pool - to.used;
  return [
    { kv: [['Serving mode', to.m.label, 'hot'], ['Used / Pool', `${to.used} / ${to.pool} pages`], ['Free vs Watermark', `${free} vs ${to.watermark}`, free <= to.watermark ? 'bad' : 'good'], ['Speculative accept', to.mode === 'speculative-prompt-lookup' ? `${to.acceptedDraft}/${to.draftK} + bonus` : `k=${to.draftK}`]] },
    { title: 'Pool State', meter: { total: to.pool, parts: [{ value: to.used, cls: 'green' }], marks: [{ value: to.pool - to.watermark, cls: 'mark' }], left: `used ${to.used} pages`, right: `watermark @ ${to.watermark} free` } },
    { title: 'Serving Log', log: to.log },
  ];
}

export default {
  title: 'Paged KV & Speculative Serving',
  camera: { pos: [0, 0.6, 12.2], target: [0, 0.2, 0], fov: 44 },
  legend: [['cyan', 'Shared Prefix (ref≥2)'], ['green', 'Private CoW Tail'], ['muted', 'Free KV Page']],
  modes: { label: 'Serving mode', value: 'paged-kv-cow', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'pagePool', label: 'KV pool pages', min: 8, max: 24, step: 4, value: 16 },
    { id: 'watermark', label: 'Preemption watermark', min: 1, max: 6, step: 1, value: 3 },
    { id: 'draftK', label: 'Speculative draft k', min: 1, max: 10, step: 1, value: 5 },
  ],
  simulate,
  build,
  draw,
  panel,
};
