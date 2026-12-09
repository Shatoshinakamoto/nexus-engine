/**
 * File: site/assets/lab/scenes/catdb-and-site-learning.js
 * Purpose: Structural Visual Lab scene for Category Database (`catdb`) hierarchical
 *          routing, bit-exact teach/forget overlays, research URL cache, and
 *          polite Background Site Learning (`nexus-sitelearn`, `share.sites`).
 *
 * Security: Deterministic simulation; URLs are normalized without SSRF fetch in docs/lab.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  catdb_route: { label: '1 · CatDB Tree Routing + Exact Forget', ops: ['Tokenize + Normalize', 'Tree Beam Search', 'FTS5 Routed Context', 'Forget Subtracts Exact Counts'] },
  site_crawl: { label: '2 · Polite Site Learner (SL-1..7)', ops: ['Allow-List Host Check', 'Robots + Rate Window', 'Chunk & Scrub Passage', 'Teach CatDB + Sign Bundle'] },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES.catdb_route;
  const beam = clamp(p.beam ?? 2, 1, 6);
  const kDocs = clamp(p.k ?? 4, 1, 10);
  const state = { mode, m, beam, kDocs, step: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  m.ops.forEach((op, i) => {
    state.step = i + 1;
    state.log.push({ text: `${op} (beam=${beam}, k=${kDocs})`, cls: 'good' });
    push(op, `Stage ${i + 1}/4 in ${m.label}. All SQLite queries use bound parameters and SSRF private-IP blocks.`, 1.7);
  });

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const m = MODES[mode] || MODES.catdb_route;
  const cols = ['cyan', 'violet', 'amber', 'green'];
  const blocks = m.ops.map((name, i) => {
    const x = -4.2 + i * 2.8;
    const mesh = ctx.box(2.1, 1.9, 1.3, cols[i], { opacity: 0.4 });
    mesh.position.set(x, 0, 0);
    g.add(mesh);
    ctx.label(`cd_${i}`).set(name, `Step ${i + 1}`, 'plain').at(x, 1.5, 0).show();
    return mesh;
  });
  const ln = ctx.line([[-3.1, 0, 0], [-2.5, 0, 0], [-0.3, 0, 0], [0.3, 0, 0], [2.5, 0, 0], [3.1, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { blocks };
}

function draw(view, from, to, k, ctx) {
  const cols = ['cyan', 'violet', 'amber', 'green'];
  view.blocks.forEach((b, i) => {
    const active = to.step === i + 1;
    ctx.paint(b, cols[i], { opacity: to.step >= i + 1 ? 0.92 : 0.25, emissive: active ? 0.35 : 0 });
    b.scale.y = active ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Workflow', to.m.label, 'hot'], ['Beam width', `${to.beam}`], ['Passages k', `${to.kDocs}`, 'good']] },
    { title: 'Exact Math', formula: 'log P(child) + Σ q_t·log((c+α)/(N+αV))\nforget(id) subtracts exact passage counts bit-for-bit' },
    { title: 'Trace', log: to.log },
  ];
}

export default {
  title: 'Category DB & Site Learning',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['cyan', 'Ingest / Crawl'], ['violet', 'Tree Classifier'], ['amber', 'FTS5 / Scrub'], ['green', 'Verified Memory']],
  modes: { label: 'Track', value: 'catdb_route', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'beam', label: 'Tree beam width', min: 1, max: 6, step: 1, value: 2 },
    { id: 'k', label: 'Retrieved passages k', min: 1, max: 10, step: 1, value: 4 },
  ],
  simulate,
  build,
  draw,
  panel,
};
