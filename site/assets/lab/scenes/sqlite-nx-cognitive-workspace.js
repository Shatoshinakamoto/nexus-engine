/**
 * File: site/assets/lab/scenes/sqlite-nx-cognitive-workspace.js
 * Purpose: Structural Visual Lab scene for SQLite-NX Fourth Mode Storage Engine &
 *          Branchable Cognitive Workspace (zero-copy CoW page snapshots, MVCC
 *          isolation, KV anchor binding, and WAL Merkle lineage verification).
 *
 * Security: Deterministic CoW page simulation; text rendered via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  cow_branch: { label: 'Cognitive Workspace CoW Fork', ops: ['Main Snapshot mvcc=1', 'Branch Fork (O(1) zero copy)', 'Shadow Write Page #2', 'Merkle WAL Verify / Discard'] },
  hybrid_fts: { label: 'SQLite-NX FTS5 + Cosine Retrieval', ops: ['Sanitize FTS5 Query', 'BM25 + Cosine Fusion', 'Budget Token Cap', 'Provenance-Bound Results'] },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES.cow_branch;
  const pages = clamp(p.pages ?? 8, 4, 12);
  const state = { mode, m, pages, copied: 0, step: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  m.ops.forEach((op, i) => {
    state.step = i + 1;
    if (mode === 'cow_branch' && i === 2) state.copied = 1;
    state.log.push({ text: `${op}: CoW copies=${state.copied}/${pages} pages`, cls: 'good' });
    push(op, `Stage ${i + 1}/4 in ${m.label}. Branching shares immutable base pages and allocates only modified pages.`, 1.7);
  });

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const m = MODES[mode] || MODES.cow_branch;
  const cols = ['cyan', 'violet', 'amber', 'green'];
  const boxes = m.ops.map((nm, i) => {
    const x = -4.2 + i * 2.8;
    const mesh = ctx.box(2.1, 1.9, 1.3, cols[i], { opacity: 0.4 });
    mesh.position.set(x, 0, 0);
    g.add(mesh);
    ctx.label(`sq_${i}`).set(nm, `Stage ${i + 1}`, 'plain').at(x, 1.5, 0).show();
    return mesh;
  });
  return { boxes };
}

function draw(view, from, to, k, ctx) {
  const cols = ['cyan', 'violet', 'amber', 'green'];
  view.boxes.forEach((b, i) => {
    const active = to.step === i + 1;
    ctx.paint(b, cols[i], { opacity: to.step >= i + 1 ? 0.92 : 0.25, emissive: active ? 0.35 : 0 });
    b.scale.y = active ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Workspace op', to.m.label, 'hot'], ['Copied pages on write', `${to.copied} / ${to.pages}`, 'good'], ['Snapshot isolation', 'MVCC + WAL Merkle']] },
    { title: 'Workspace Meter', meter: { total: to.pages, parts: [{ value: to.pages - to.copied, cls: 'cyan' }, { value: to.copied, cls: 'amber' }], left: `${to.pages - to.copied} shared zero-copy`, right: `${to.copied} private CoW` } },
    { title: 'Journal Log', log: to.log },
  ];
}

export default {
  title: 'SQLite-NX & Cognitive Workspace',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['cyan', 'Shared Base Page'], ['violet', 'CoW Branch'], ['amber', 'Modified Page'], ['green', 'WAL Merkle OK']],
  modes: { label: 'Track', value: 'cow_branch', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [{ id: 'pages', label: 'Base snapshot pages', min: 4, max: 12, step: 2, value: 8 }],
  simulate,
  build,
  draw,
  panel,
};
