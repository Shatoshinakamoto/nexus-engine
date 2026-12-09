/**
 * File: site/assets/lab/scenes/omnimodal-cortex-mpx.js
 * Purpose: Structural Visual Lab scene for Omnimodal Generative Cortex (OGEC) and
 *          Mid-Prompt Extensions (MPX-1..5: queued follow-ups, carried context, budget extension).
 *
 * Security: Pure deterministic state transitions; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  mpx_after: { label: 'MPX-1 · Queued after_answer Follow-Up', reprefill: 0, note: 'Stop token withheld from KV so queued follow-up reuses 100% of cached prefix.' },
  mpx_context: { label: 'MPX-3 · Live as:context (Carry Answer)', reprefill: 48, note: 'Injects fresh context block at step boundary while carrying partial generation.' },
  mpx_extend: { label: 'MPX-2 · Dynamic extend_tokens + Vision', reprefill: 256, note: 'Extends generation ceiling cleanly inside context window bounds.' },
  ogec_diff: { label: 'OGEC-1/2 · Tiled VAE + Diffusion', reprefill: 0, note: 'Patch-convergence skips settled spatial tiles to save FLOPs without blur.' },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES.mpx_after;
  const extendTok = clamp(p.extendTok ?? 512, 128, 4096);
  const diffSteps = clamp(p.diffSteps ?? 12, 4, 24);
  const state = { mode, m, extendTok, diffSteps, step: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  const labels = ['Ingress + Content Gate', 'Step-Boundary Hook', 'KV / Latent Execution', 'Signed Provenance Egress'];
  labels.forEach((lbl, i) => {
    state.step = i + 1;
    state.log.push({ text: `${lbl} (re-prefill=${m.reprefill} tok, budget+${extendTok})`, cls: 'good' });
    push(lbl, `${m.note}`, 1.7);
  });

  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const names = ['Content Gate', 'MPX Hook', 'Cortex Exec', 'Provenance Sign'];
  const cols = ['amber', 'cyan', 'green', 'violet'];
  const bars = names.map((nm, i) => {
    const x = -4.2 + i * 2.8;
    const box = ctx.box(2.1, 1.9, 1.3, cols[i], { opacity: 0.4 });
    box.position.set(x, 0, 0);
    g.add(box);
    ctx.label(`og_${i}`).set(nm, `Stage ${i + 1}`, 'plain').at(x, 1.5, 0).show();
    return box;
  });
  const ln = ctx.line([[-3.1, 0, 0], [-2.5, 0, 0], [-0.3, 0, 0], [0.3, 0, 0], [2.5, 0, 0], [3.1, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { bars };
}

function draw(view, from, to, k, ctx) {
  const cols = ['amber', 'cyan', 'green', 'violet'];
  view.bars.forEach((b, i) => {
    const active = to.step === i + 1;
    const done = to.step >= i + 1;
    ctx.paint(b, cols[i], { opacity: done ? 0.92 : 0.25, emissive: active ? 0.35 : 0 });
    b.scale.y = active ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Scenario', to.m.label, 'hot'], ['Re-prefill cost', `${to.m.reprefill} tok`, 'good'], ['Budget extension', `+${to.extendTok} tok`], ['Diffusion steps', `${to.diffSteps}`]] },
    { title: 'Step Guarantee', note: to.m.note },
    { title: 'Timeline Log', log: to.log },
  ];
}

export default {
  title: 'Omnimodal Cortex & MPX Extensions',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['amber', 'Safety Gate'], ['cyan', 'MPX Hook'], ['green', 'Cortex Exec'], ['violet', 'Signed Output']],
  modes: { label: 'Scenario', value: 'mpx_after', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'extendTok', label: 'extend_tokens', min: 128, max: 4096, step: 128, value: 512 },
    { id: 'diffSteps', label: 'Diffusion steps', min: 4, max: 24, step: 2, value: 12 },
  ],
  simulate,
  build,
  draw,
  panel,
};
