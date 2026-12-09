/**
 * File: site/assets/lab/scenes-gemini/sqlite-nx-cognitive-workspace.js
 * Purpose: Gemini 3D Copy-on-Write page slab comparison for SQLite-NX and the
 *          Branchable Cognitive Workspace (main branch vs shadow CoW branch + KV anchor).
 *
 * Security: Deterministic 3D state; text rendered strictly via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

function simulate(p, mode) {
  const pages = clamp(p.pages ?? 8, 4, 12);
  const dirtyIdx = mode === 'hybrid_fts' ? -1 : 2;
  const state = { mode, pages, dirtyIdx, step: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  push('Main Workspace Page Ring (MVCC t0)', `${pages} read-only base pages + bound KV anchor tokens live at snapshot t0.`, 1.8);
  state.step = 1;
  state.log.push({ text: 'O(1) cognitive_fork() creates zero-copy branch pointer', cls: 'hot' });
  push('Fork Shadow Workspace Branch', 'Branch shares all base pages without copying bytes in RAM.', 1.7);
  state.step = 2;
  state.log.push({ text: dirtyIdx >= 0 ? `Page #${dirtyIdx} shadowed (Copy-on-Write) + WAL Merkle updated` : 'Hybrid BM25 + 64-D cosine query served with 0 copies', cls: 'good' });
  push('Isolated Mutation or Hybrid Query', dirtyIdx >= 0 ? `Writing modifies only Page #${dirtyIdx} inside the shadow branch while Main stays untouched.` : 'Hybrid FTS5 + cosine search returns provenance-checked passages.', 1.9);

  return { initial, steps };
}

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const mainSlabs = [];
  const branchSlabs = [];
  const n = sim.initial.pages;
  for (let i = 0; i < n; i++) {
    const x = (i - (n - 1) / 2) * 1.15;
    const m = ctx.box(0.95, 0.85, 0.95, 'cyan', { opacity: 0.8 });
    m.position.set(x, 1.3, 0);
    g.add(m);
    mainSlabs.push(m);

    const b = ctx.box(0.95, 0.85, 0.95, 'muted', { opacity: 0.25 });
    b.position.set(x, -1.3, 0);
    g.add(b);
    branchSlabs.push(b);
  }
  ctx.label('sq_m').set('Main Workspace Snapshot', 'Immutable MVCC base', 'title').at(0, 2.5, 0).show();
  ctx.label('sq_b').set('Forked Branch', 'O(1) shared + CoW dirty slab', 'packet').at(0, -2.5, 0).show();
  return { mainSlabs, branchSlabs };
}

function draw(view, from, to, k, ctx) {
  view.branchSlabs.forEach((b, i) => {
    const dirty = to.step >= 2 && i === to.dirtyIdx;
    const linked = to.step >= 1;
    ctx.paint(b, dirty ? 'amber' : linked ? 'green' : 'muted', { opacity: dirty || linked ? 0.9 : 0.2, emissive: dirty ? 0.4 * k : 0 });
    b.scale.setScalar(dirty ? lerp(1.0, 1.2, k) : 1.0);
  });
}

function panel(to) {
  return [
    { kv: [['Mode', to.mode === 'hybrid_fts' ? 'FTS5 + Cosine' : 'CoW Cognitive Fork', 'hot'], ['Base pages', `${to.pages}`], ['Shadow writes', to.step >= 2 && to.dirtyIdx >= 0 ? '1 page CoW' : '0 (zero-copy)', 'good']] },
    { title: 'Isolation Log', log: to.log },
  ];
}

export default {
  title: '3D Cognitive Workspace CoW Slabs',
  camera: { pos: [0, 0.8, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['cyan', 'Main Snapshot Page'], ['green', 'Zero-Copy Shared'], ['amber', 'CoW Shadow Write']],
  modes: { label: 'Workload', value: 'cow_branch', options: [{ id: 'cow_branch', label: 'Cognitive CoW Fork' }, { id: 'hybrid_fts', label: 'Hybrid FTS5 + Cosine' }] },
  params: [{ id: 'pages', label: 'Snapshot pages', min: 4, max: 12, step: 2, value: 8 }],
  simulate,
  build,
  draw,
  panel,
};
