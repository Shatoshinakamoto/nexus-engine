/**
 * File: site/assets/lab/scenes/model-detection-and-tagging.js
 * Purpose: Structural Visual Lab scene for Universal Model Detection (`nexus-detect`),
 *          `.nxm` v2.1 Composite Containers (`NXM21LOC` dual locators + Merkle DAG),
 *          and `UNX-DET-13` Hardware Fit Lattice.
 *
 * Security: Deterministic pure functions; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  'single-file-sniff': { label: '1 · Magic-Byte Prism Sniff', stages: ['Magic & Endian', 'Header Bounds', 'Pickle/Polyglot Guard', 'Capability RulePack'] },
  'composite-nxm-v21': { label: '2 · .nxm v2.1 Dual Locator & Merkle', stages: ['LocA / LocB Generation', 'JCS Directory Digest', '4 MiB Merkle DAG', 'ECDSA P-256 Envelope'] },
  'vram-fit-lattice': { label: '3 · Hardware Fit Lattice', stages: ['Model Footprint', 'KV Cache (ctx)', 'Headroom Safety Floor', 'Fit Verdict'] },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES['single-file-sniff'];
  const vramGb = clamp(p.vramGb ?? 8, 2, 48);
  const ramGb = clamp(p.ramGb ?? 16, 4, 128);
  const ctxTok = clamp(p.ctxTok ?? 4096, 1024, 32768);
  const needGb = +(4.2 + (ctxTok / 4096) * 0.9).toFixed(1);
  const verdict = needGb <= vramGb ? 'GPU Full Fit' : needGb <= ramGb ? 'Sliced CPU+RAM Fit' : 'Refused (Over Budget)';

  const state = { mode, m, vramGb, ramGb, ctxTok, needGb, verdict, stage: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  push('Inspect container or weight header', `${m.label}: read-only pipeline never executes untrusted code or pickle streams.`, 1.9);

  m.stages.forEach((st, idx) => {
    state.stage = idx + 1;
    state.log.push({ text: `Stage ${idx + 1}: ${st} — OK (${verdict})`, cls: idx === 3 && needGb > ramGb ? 'bad' : 'good' });
    push(st, `Verified stage ${idx + 1}/4 cleanly under bounded header caps. Estimated footprint: ${needGb} GiB at ctx=${ctxTok}. Verdict: ${verdict}.`, 1.6);
  });

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const m = MODES[mode] || MODES['single-file-sniff'];
  const colors = ['violet', 'cyan', 'amber', 'green'];
  const blocks = m.stages.map((name, i) => {
    const x = -4.2 + i * 2.8;
    const mesh = ctx.box(2.1, 2.0, 1.3, colors[i], { opacity: 0.4 });
    mesh.position.set(x, 0, 0);
    g.add(mesh);
    ctx.label(`dt_${i}`).set(name, `Stage ${i + 1}`, 'plain').at(x, 1.55, 0).show();
    return mesh;
  });
  const ln = ctx.line([[-3.1, 0, 0], [-2.5, 0, 0], [-0.3, 0, 0], [0.3, 0, 0], [2.5, 0, 0], [3.1, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { blocks };
}

function draw(view, from, to, k, ctx) {
  const colors = ['violet', 'cyan', 'amber', 'green'];
  view.blocks.forEach((m, i) => {
    const done = to.stage >= i + 1;
    const active = to.stage === i + 1;
    const col = i === 3 && to.verdict.startsWith('Refused') ? 'red' : colors[i];
    ctx.paint(m, col, { opacity: done ? 0.92 : 0.25, emissive: active ? 0.35 : 0 });
    m.scale.y = active ? lerp(0.95, 1.1, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Mode', to.m.label, 'hot'], ['Footprint', `${to.needGb} GiB`], ['Budget (VRAM/RAM)', `${to.vramGb} / ${to.ramGb} GiB`], ['Verdict', to.verdict, to.verdict.startsWith('Refused') ? 'bad' : 'good']] },
    { title: 'Verification Trace', log: to.log },
  ];
}

export default {
  title: 'Detection, .nxm v2.1 & Hardware Fit',
  camera: { pos: [0, 1.2, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['violet', 'Magic / Loc'], ['cyan', 'Header / JCS'], ['amber', 'Guard / Merkle'], ['green', 'RulePack / Fit']],
  modes: { label: 'Pipeline view', value: 'single-file-sniff', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'vramGb', label: 'Display/Compute VRAM', min: 2, max: 48, step: 2, value: 8, unit: 'GiB' },
    { id: 'ramGb', label: 'Host RAM', min: 4, max: 128, step: 4, value: 16, unit: 'GiB' },
    { id: 'ctxTok', label: 'Context tokens', min: 1024, max: 32768, step: 1024, value: 4096 },
  ],
  simulate,
  build,
  draw,
  panel,
};
