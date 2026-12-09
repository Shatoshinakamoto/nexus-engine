/**
 * File: site/assets/lab/scenes-gemini/experience-memory.js
 * Purpose: Gemini 3D state transition lifecycle for Experience Memory (`LRN-1..10`,
 *          `LRN-9b`) showing error convergence into one normalized signature core,
 *          fix ranking competition, raw sample eviction, and peer bundle broadcast.
 *
 * Security: Deterministic 3D animation; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

function simulate(p, mode) {
  const nErr = clamp(p.samples ?? 4, 2, 6);
  const regress = mode === 'regression';
  const state = { mode, nErr, phase: 0, cleared: false, peerCount: regress ? 0 : 2, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  push('Multiple Raw Failures Arrive', `${nErr} errors differing in timestamps, ports, and tmp paths feed the normalizer.`, 1.7);
  state.phase = 1;
  state.log.push({ text: 'Grouped 100% into 1 canonical error shape (one-slot / jaccard)', cls: 'hot' });
  push('Collapse Into One Canonical Signature', 'Path/number normalization eliminates duplicate noise rows.', 1.6);

  state.phase = 2;
  state.cleared = !regress;
  state.log.push({ text: regress ? 'Fix failed later → confidence *= 0.5' : 'Verified → raw errors purged; summary taught to catdb', cls: regress ? 'bad' : 'good' });
  push('Consolidation & Ranking', regress ? 'Regressed lesson shows prior fix with lower trust so agents avoid repeating it.' : 'All raw dumps deleted; compact verified summary enters routed retrieval.', 1.9);

  state.phase = 3;
  state.log.push({ text: regress ? 'No swarm publish while unverified' : 'Peer swarm pulls Ed25519 bundle as confidence=0.2 candidates', cls: regress ? 'bad' : 'good' });
  push('Swarm Lesson Mesh (`share.lessons`)', 'Peers import verified fixes as `peer` candidates without re-sharing imported fixes transitively.', 1.9);

  return { initial, steps };
}

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const core = ctx.box(1.5, 1.5, 1.5, 'violet', { opacity: 0.7 });
  g.add(core);
  ctx.label('core').set('Lesson Signature', 'SHA-256[:16]', 'title').at(0, 1.35, 0).show();

  const errs = [];
  for (let i = 0; i < sim.initial.nErr; i++) {
    const b = ctx.box(0.7, 0.7, 0.7, 'amber', { opacity: 0.85 });
    const a = (i / sim.initial.nErr) * Math.PI * 2;
    b.position.set(Math.cos(a) * 3.8, Math.sin(a) * 1.4, -1.5);
    g.add(b);
    errs.push({ b, a });
  }
  const peers = [-2.5, 2.5].map((px) => {
    const pr = ctx.box(1.1, 1.1, 1.1, 'cyan', { opacity: 0.35 });
    pr.position.set(px, -2.5, 0.8);
    g.add(pr);
    return pr;
  });
  return { core, errs, peers };
}

function draw(view, from, to, k, ctx) {
  ctx.paint(view.core, to.mode === 'regression' && to.phase >= 2 ? 'red' : to.phase >= 2 ? 'green' : 'violet', {
    opacity: 0.9,
    emissive: 0.3 * k,
  });
  view.errs.forEach((e) => {
    const r = to.phase >= 1 ? 1.8 : 3.8;
    e.b.position.set(Math.cos(e.a) * r, Math.sin(e.a) * (to.phase >= 1 ? 0.6 : 1.4), to.phase >= 1 ? 0 : -1.5);
    e.b.visible = !to.cleared;
  });
  view.peers.forEach((pr, idx) => {
    const on = to.phase === 3 && to.mode !== 'regression';
    ctx.paint(pr, on ? 'green' : 'muted', { opacity: on ? 0.9 : 0.25, emissive: on ? 0.35 : 0 });
    ctx.label(`peer_${idx}`).set(`Peer Node ${idx + 1}`, on ? 'Imported @ 0.2 conf' : 'waiting', on ? 'good' : 'plain').at(idx === 0 ? -2.5 : 2.5, -3.4, 0.8).show();
  });
}

function panel(to) {
  return [
    { kv: [['Outcome', to.mode === 'regression' ? 'Regression Trap' : 'Verified Consolidation', to.mode === 'regression' ? 'bad' : 'good'], ['Raw error samples', to.cleared ? '0 (purged)' : `${to.nErr} kept`], ['Peer nodes synced', `${to.peerCount}`]] },
    { title: 'Ranking Hierarchy', formula: 'verified > learned(person > test > agent > peer)\nEgressPath::LessonBundle refuses secret markers' },
    { title: 'Execution Trace', log: to.log },
  ];
}

export default {
  title: '3D Experience Convergence & Swarm',
  camera: { pos: [0, 1.2, 10.2], target: [0, -0.3, 0], fov: 44 },
  legend: [['amber', 'Raw Error Sample'], ['violet', 'Normalized Signature'], ['green', 'Verified & Shared'], ['red', 'Regressed Fix']],
  modes: { label: 'Simulation', value: 'clean', options: [{ id: 'clean', label: 'Verified & Shared' }, { id: 'regression', label: 'Regressed Fix' }] },
  params: [{ id: 'samples', label: 'Raw samples', min: 2, max: 6, step: 1, value: 4 }],
  simulate,
  build,
  draw,
  panel,
};
