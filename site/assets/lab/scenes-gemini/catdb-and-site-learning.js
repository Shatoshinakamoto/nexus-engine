/**
 * File: site/assets/lab/scenes-gemini/catdb-and-site-learning.js
 * Purpose: Gemini 3D hierarchical tree routing & site-bundle verification simulator
 *          for `nexus-catdb` and `nexus-sitelearn`.
 *
 * Security: Deterministic 3D hierarchy; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const TREE = [
  { id: 0, label: 'root', x: 0, y: 2.8, parent: -1 },
  { id: 1, label: 'science', x: -3.2, y: 0.6, parent: 0, p: 0.72 },
  { id: 2, label: 'systems', x: 0, y: 0.6, parent: 0, p: 0.19 },
  { id: 3, label: 'site/docs', x: 3.2, y: 0.6, parent: 0, p: 0.09 },
  { id: 4, label: 'space', x: -4.4, y: -1.8, parent: 1, p: 0.66 },
  { id: 5, label: 'physics', x: -2.0, y: -1.8, parent: 1, p: 0.06 },
  { id: 6, label: 'rust', x: 0, y: -1.8, parent: 2, p: 0.17 },
  { id: 7, label: 'crawl-v1', x: 3.2, y: -1.8, parent: 3, p: 0.09 },
];

function simulate(p, mode) {
  const beam = clamp(p.beam ?? 2, 1, 3);
  const queryTarget = mode === 'site_crawl' ? 'site/docs → crawl-v1' : 'science → space';
  const state = { mode, beam, queryTarget, level: 0, activeSet: [0], log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  push('Query or Polite Site Ingestion', `Target branch: ${queryTarget} with beam width ${beam}.`, 1.8);
  state.level = 1;
  state.activeSet = mode === 'site_crawl' ? [0, 3] : [0, 1];
  if (beam >= 2) state.activeSet.push(2);
  state.log.push({ text: `Depth 1 frontier expanded (${beam} branches kept)`, cls: 'hot' });
  push('Depth 1 Beam Competition', 'Computes Naive Bayes log-posterior strictly over prompt tokens via indexed node_token reads.', 1.7);

  state.level = 2;
  state.activeSet = mode === 'site_crawl' ? [0, 3, 7] : [0, 1, 4];
  state.log.push({ text: `Winning leaf: ${queryTarget}`, cls: 'good' });
  push('Depth 2 Passage Search & Exact Parity', 'Retrieves top-k FTS5 passages from winning subtree; forgetting later subtracts the exact passage counts bit-for-bit.', 2.0);

  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const nodes = TREE.map((n) => {
    const m = ctx.box(1.3, 0.85, 0.9, 'cyan', { opacity: 0.45 });
    m.position.set(n.x, n.y, 0);
    g.add(m);
    if (n.parent >= 0) {
      const pr = TREE[n.parent];
      g.add(ctx.line([[pr.x, pr.y - 0.45, 0], [n.x, n.y + 0.45, 0]], 'muted', 0.65));
    }
    ctx.label(`tr_${n.id}`).set(n.label, n.p !== undefined ? `p=${n.p}` : 'vocab root', 'plain').at(n.x, n.y + 0.72, 0).show();
    return m;
  });
  return { nodes };
}

function draw(view, from, to, k, ctx) {
  const set = new Set(to.activeSet);
  view.nodes.forEach((m, i) => {
    const hit = set.has(i);
    ctx.paint(m, hit ? 'green' : 'muted', { opacity: hit ? 0.94 : 0.25, emissive: hit ? 0.35 * k : 0 });
    m.scale.setScalar(hit ? lerp(0.96, 1.14, k) : 0.9);
  });
}

function panel(to) {
  return [
    { kv: [['Mode', to.mode === 'site_crawl' ? 'Site Learning Crawl' : 'CatDB Tree Search', 'hot'], ['Beam width', `${to.beam}`], ['Winning branch', to.queryTarget, 'good']] },
    { title: 'SSRF & Signature Rules', formula: 'No redirects to loopback/private CIDRs (CWE-918)\nSignedBundle Ed25519 over canonical crawl payload' },
    { title: 'Routing Log', log: to.log },
  ];
}

export default {
  title: '3D Category Tree & Site Crawler',
  camera: { pos: [0, 0.6, 11.5], target: [0, 0.4, 0], fov: 44 },
  legend: [['green', 'Selected Beam Path'], ['muted', 'Pruned Subtree']],
  modes: { label: 'Operation', value: 'catdb_route', options: [{ id: 'catdb_route', label: 'Category Tree Routing' }, { id: 'site_crawl', label: 'Site Learning Bundle' }] },
  params: [{ id: 'beam', label: 'Beam width', min: 1, max: 3, step: 1, value: 2 }],
  simulate,
  build,
  draw,
  panel,
};
