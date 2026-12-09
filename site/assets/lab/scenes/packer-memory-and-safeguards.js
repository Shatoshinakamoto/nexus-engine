/**
 * File: site/assets/lab/scenes/packer-memory-and-safeguards.js
 * Purpose: Structural Visual Lab scene for RTK Token Knife Compactor, FTS5 Failure Memory
 *          (`nexus-store`), Fourth Mode Policy Gates (`LockedCore` immutable invariants), and
 *          SHA-256 Audit & Provenance Chains.
 *
 * Security: Pure deterministic state transitions; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  'rtk-token-packer': { label: '1 · RTK Request Token Knife', blocks: ['Raw ANSI + Spinners', 'Log Line Collapse', 'Skill Hash Dedup', 'Compacted Prompt'] },
  'fts5-failure-memory': { label: '2 · SQLite FTS5 Failure Memory', blocks: ['Failure Text + Path', 'Normalize + Scrub', 'FTS5 + Cosine Recall', 'P2P Non-Export Wall'] },
  'fourth-mode-policy': { label: '3 · Fourth Mode Safeguards', blocks: ['Action Proposal', 'LockedCore Immutable', 'Profile Gate Check', 'Chained nxguard Receipt'] },
  'provenance-audit-chain': { label: '4 · Provenance & Audit Chain', blocks: ['Canonical Payload', 'SHA-256 Prev Hash Link', 'Ed25519 / Chunk Sign', 'tamper == broken_at'] },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES['rtk-token-packer'];
  const noisePct = clamp(p.noisePct ?? 65, 10, 90);
  const rawTok = 1800;
  const savedTok = Math.round(rawTok * (noisePct / 100));
  const keptTok = rawTok - savedTok;
  const tamperStep = clamp(p.tamperStep ?? 0, 0, 4);

  const state = { mode, m, noisePct, rawTok, savedTok, keptTok, tamperStep, step: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  m.blocks.forEach((b, i) => {
    state.step = i + 1;
    const tampered = tamperStep > 0 && tamperStep === i + 1;
    state.log.push({ text: tampered ? `${b}: TAMPER CAUGHT at step ${i + 1}` : `${b}: OK (${keptTok} tok retained)`, cls: tampered ? 'bad' : 'good' });
    push(b, tampered ? `Tamper check caught byte mismatch at position ${i + 1}; verification stops fail-closed.` : `Stage ${i + 1}/4 completed cleanly. Noise stripped/guarded (${savedTok} tokens removed or isolated).`, 1.7);
  });

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const m = MODES[mode] || MODES['rtk-token-packer'];
  const cols = ['cyan', 'amber', 'violet', 'green'];
  const slabs = m.blocks.map((name, i) => {
    const x = -4.2 + i * 2.8;
    const box = ctx.box(2.1, 1.9, 1.3, cols[i], { opacity: 0.4 });
    box.position.set(x, 0, 0);
    g.add(box);
    ctx.label(`pm_${i}`).set(name, `Stage ${i + 1}`, 'plain').at(x, 1.5, 0).show();
    return box;
  });
  const ln = ctx.line([[-3.1, 0, 0], [-2.5, 0, 0], [-0.3, 0, 0], [0.3, 0, 0], [2.5, 0, 0], [3.1, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { slabs };
}

function draw(view, from, to, k, ctx) {
  const cols = ['cyan', 'amber', 'violet', 'green'];
  view.slabs.forEach((b, i) => {
    const active = to.step === i + 1;
    const done = to.step >= i + 1;
    const tampered = to.tamperStep > 0 && to.tamperStep === i + 1;
    ctx.paint(b, tampered ? 'red' : cols[i], { opacity: done ? 0.92 : 0.25, emissive: active ? 0.35 : 0 });
    b.scale.y = active ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Track', to.m.label, 'hot'], ['Compacted tokens', `${to.keptTok} / ${to.rawTok}`, 'good'], ['Tamper step', to.tamperStep ? `Fault @ ${to.tamperStep}` : 'None (clean)', to.tamperStep ? 'bad' : 'good']] },
    { title: 'Security Invariants', formula: 'LockedCore: immutable off-switch forbidden (CWE-284)\nAudit: H_n = SHA-256(H_{n-1} || canonical_row)' },
    { title: 'Event Log', log: to.log },
  ];
}

export default {
  title: 'RTK Packer, Memory & Safeguards',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['cyan', 'Ingress / Raw'], ['amber', 'Scrub / Gate'], ['violet', 'Policy / Chain'], ['green', 'Verified'], ['red', 'Tamper Caught']],
  modes: { label: 'Subsystem', value: 'rtk-token-packer', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'noisePct', label: 'Duplicate/noise reduction', min: 10, max: 90, step: 5, value: 65, unit: '%' },
    { id: 'tamperStep', label: 'Inject tamper @ stage', min: 0, max: 4, step: 1, value: 0 },
  ],
  simulate,
  build,
  draw,
  panel,
};
