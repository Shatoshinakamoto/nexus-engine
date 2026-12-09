/**
 * File: site/assets/lab/scenes/model-growth-fusion-dp.js
 * Purpose: Structural Visual Lab scene for Net2Net Model Growth / MoE Upcycling,
 *          SLERP/TIES/DARE Streaming Fusion, Differential Privacy Clip+Noise, and
 *          Byzantine Multi-Krum Aggregation.
 *
 * Security: Deterministic fixed vectors; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  'net2net-growth': { label: '1 · Net2Net & MoE Growth', blocks: ['Base Layers', 'Function-Preserving Expand', 'GrowthLimits Gate', 'Verified Checkpoint'] },
  'slerp-ties-fusion': { label: '2 · SLERP / TIES / DARE Fusion', blocks: ['Parent Models (2..8)', 'Trim & Sign Elect', 'Cosine Fidelity Check', 'Fused .nxm'] },
  'dp-clip-and-noise': { label: '3 · (ε, δ)-DP Clip & CSPRNG Noise', blocks: ['Per-Example Grad g_i', 'L2 Clip Ball C', 'OS CSPRNG N(0,σ²C²)', 'RDP Accountant'] },
  'byzantine-krum-agg': { label: '4 · Byzantine Multi-Krum', blocks: ['Peer .nxu Updates', '1-Key Sybil Filter', 'FLTrust + Krum Distance', 'Robust Global Delta'] },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES['net2net-growth'];
  const sigma = +(clamp(p.sigma ?? 1.2, 0.4, 3.0)).toFixed(2);
  const byzF = clamp(p.byzF ?? 2, 0, 4);
  const tiesDensity = clamp(p.tiesDensity ?? 40, 10, 90);
  const eps = +(2.8 / sigma).toFixed(2);

  const state = { mode, m, sigma, byzF, tiesDensity, eps, step: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  m.blocks.forEach((b, i) => {
    state.step = i + 1;
    state.log.push({ text: `${b}: passed (${mode === 'dp-clip-and-noise' ? `ε≈${eps}` : mode === 'byzantine-krum-agg' ? `${byzF} Byzantine rejected` : `density=${tiesDensity}%`})`, cls: 'good' });
    push(b, `Stage ${i + 1}/4 in ${m.label}. All caps, non-finite guards, and free-disk / privacy bounds verified before output.`, 1.7);
  });

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const m = MODES[mode] || MODES['net2net-growth'];
  const cols = ['cyan', 'amber', 'violet', 'green'];
  const nodes = m.blocks.map((name, i) => {
    const x = -4.2 + i * 2.8;
    const mesh = ctx.box(2.1, 1.9, 1.3, cols[i], { opacity: 0.4 });
    mesh.position.set(x, 0, 0);
    g.add(mesh);
    ctx.label(`mg_${i}`).set(name, `Stage ${i + 1}`, 'plain').at(x, 1.5, 0).show();
    return mesh;
  });
  const ln = ctx.line([[-3.1, 0, 0], [-2.5, 0, 0], [-0.3, 0, 0], [0.3, 0, 0], [2.5, 0, 0], [3.1, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { nodes };
}

function draw(view, from, to, k, ctx) {
  const cols = ['cyan', 'amber', 'violet', 'green'];
  view.nodes.forEach((m, i) => {
    const active = to.step === i + 1;
    const done = to.step >= i + 1;
    ctx.paint(m, cols[i], { opacity: done ? 0.9 : 0.25, emissive: active ? 0.35 : 0 });
    m.scale.y = active ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Pipeline', to.m.label, 'hot'], ['DP σ / ε', `${to.sigma} / ${to.eps}`, 'good'], ['TIES density', `${to.tiesDensity}%`], ['Byzantine rejected', `${to.byzF}`]] },
    { title: 'Guards', formula: 'GrowthLimits: min 10 GiB free disk\nRDP: ε(α) accumulated per round; Krum drops f outliers' },
    { title: 'Stage Log', log: to.log },
  ];
}

export default {
  title: 'Model Growth, Fusion & Privacy',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['cyan', 'Inputs'], ['amber', 'Transform / Clip'], ['violet', 'Fidelity / Krum'], ['green', 'Verified Output']],
  modes: { label: 'Track', value: 'net2net-growth', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'sigma', label: 'DP noise multiplier σ', min: 0.4, max: 3.0, step: 0.2, value: 1.2 },
    { id: 'byzF', label: 'Byzantine workers f', min: 0, max: 4, step: 1, value: 2 },
    { id: 'tiesDensity', label: 'TIES trim density', min: 10, max: 90, step: 10, value: 40, unit: '%' },
  ],
  simulate,
  build,
  draw,
  panel,
};
