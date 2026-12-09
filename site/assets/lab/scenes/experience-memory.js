/**
 * File: site/assets/lab/scenes/experience-memory.js
 * Purpose: Structural Visual Lab scene for Self-Learning Experience Memory (`LRN-1..10`,
 *          `LRN-9b`): normalizing errors into SHA-256 signatures, secret scrubbing,
 *          clearing raw samples once consolidated/verified, regression tracking, and
 *          swarm `share.lessons` bundle exchange with egress secret refusal.
 *
 * Security: Deterministic lifecycle; text rendered strictly via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const STAGES = ['1 · Fail & Scrub', '2 · Normalized Sig', '3 · Fix Recorded', '4 · Verify & Clear Samples', '5 · Swarm share.lessons'];

function simulate(p, mode) {
  const samples = clamp(p.samples ?? 4, 1, 8);
  const regress = mode === 'regression';
  const state = { mode, samples, keptSamples: samples, status: 'open', stage: 0, regress, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  state.stage = 1;
  state.log.push({ text: `Scrubbed bearer/tokens → ${samples} bounded samples kept`, cls: 'hot' });
  push(STAGES[0], 'Secrets/paths scrubbed at intake before SQLite write (CWE-532); per-signature sample cap prevents bloat.', 1.7);

  state.stage = 2;
  state.log.push({ text: 'SHA-256 signature groups numeric/path noise together', cls: 'good' });
  push(STAGES[1], 'Dynamic line numbers, paths, and IDs collapse into one canonical signature across sessions.', 1.6);

  state.stage = 3;
  state.status = 'learned';
  state.log.push({ text: 'Fix recorded as "learned" (person > test > agent > peer)', cls: 'hot' });
  push(STAGES[2], 'Candidate fix stored alongside evidence until an independent run proves the fix.', 1.6);

  state.stage = 4;
  state.status = regress ? 'regressed' : 'verified';
  state.keptSamples = regress ? samples : 0;
  state.log.push({ text: regress ? 'Same signature recurred → REGRESSED (trust halved)' : 'Fix verified → raw error dumps CLEARED (0 samples left)', cls: regress ? 'bad' : 'good' });
  push(STAGES[3], regress ? 'Regression drops confidence in half and re-opens evidence collection cleanly.' : 'Consolidation writes a short summary into catdb `lessons/*` and deletes all raw error dumps.', 2.0);

  state.stage = 5;
  state.log.push({ text: regress ? 'Withheld: only verified fixes publish on share.lessons' : 'Signed Ed25519 bundle passes EgressPath::LessonBundle check', cls: regress ? 'bad' : 'good' });
  push(STAGES[4], 'Nodes share verified fixes (never raw error text or peer candidates) via `share.lessons` with trusted key verification.', 2.0);

  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const cols = ['amber', 'cyan', 'violet', 'green', 'accent'];
  const boxes = STAGES.map((name, i) => {
    const x = -5.0 + i * 2.5;
    const b = ctx.box(1.9, 1.85, 1.25, cols[i], { opacity: 0.4 });
    b.position.set(x, 0, 0);
    g.add(b);
    ctx.label(`lr_${i}`).set(name, '', 'plain').at(x, 1.45, 0).show();
    return b;
  });
  return { boxes };
}

function draw(view, from, to, k, ctx) {
  const cols = ['amber', 'cyan', 'violet', 'green', 'accent'];
  view.boxes.forEach((b, i) => {
    const active = to.stage === i + 1;
    const warn = to.regress && i >= 3;
    ctx.paint(b, warn ? 'red' : cols[i], { opacity: to.stage >= i + 1 ? 0.92 : 0.25, emissive: active ? 0.35 : 0 });
    b.scale.y = active ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Lesson status', to.status, to.regress ? 'bad' : 'good'], ['Raw samples on disk', `${to.keptSamples} / ${to.samples}`], ['Swarm share', to.regress ? 'blocked (unverified)' : 'share.lessons (Ed25519)']] },
    { title: 'Sample Storage', meter: { total: Math.max(1, to.samples), parts: [{ value: to.keptSamples, cls: to.regress ? 'bad' : 'amber' }], left: `${to.keptSamples} raw error rows`, right: to.keptSamples === 0 ? 'consolidated & cleared' : 'pending verification' } },
    { title: 'Lifecycle Log', log: to.log },
  ];
}

export default {
  title: 'Experience Memory & Swarm Lessons',
  camera: { pos: [0, 1.1, 13.5], target: [0, 0, 0], fov: 44 },
  legend: [['amber', 'Capture & Scrub'], ['cyan', 'Normalize Sig'], ['violet', 'Fix Candidate'], ['green', 'Verified / Cleared'], ['red', 'Regression']],
  modes: { label: 'Outcome path', value: 'clean', options: [{ id: 'clean', label: 'Fix Verified & Consolidated' }, { id: 'regression', label: 'Regression Detected' }] },
  params: [{ id: 'samples', label: 'Captured samples before verify', min: 1, max: 8, step: 1, value: 4 }],
  simulate,
  build,
  draw,
  panel,
};
