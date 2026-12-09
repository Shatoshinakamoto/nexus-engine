/**
 * File: site/assets/lab/scenes-gemini/embodied-databases.js
 * Purpose: Gemini 3D Shared Spine & Embodied Faculty Visualizer (`nexus-embodb`) showing
 *          Screen Atlas, Task Ledger, Code Graph, Skills, Competence, Blind Vault, and
 *          Part-2 faculties orbiting the immutable timeline + SHA-256 blob spine.
 *
 * Security: Deterministic 3D orbital layout; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const FACULTIES = [
  { id: 'atlas', label: 'Screen Atlas', detail: 'EMB-1 dHash + Dijkstra' },
  { id: 'ledger', label: 'Task Ledger', detail: 'EMB-2 leases + chain' },
  { id: 'code', label: 'Code Graph', detail: 'EMB-3 SHA-256 edit' },
  { id: 'skills', label: 'Skills Library', detail: 'EMB-5 compiled macros' },
  { id: 'vault', label: 'Fact Vault', detail: 'EMB-17 blind fill' },
  { id: 'saga', label: 'Saga & Receipts', detail: 'EMB-18/23 undo + proof' },
];

function simulate(p, mode) {
  const activeIdx = FACULTIES.findIndex((f) => f.id === mode);
  const target = activeIdx >= 0 ? activeIdx : 0;
  const allowWrite = Boolean(p.allowWrite ?? 1);
  const state = { mode, target, allowWrite, phase: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  push('Shared Embodied Spine', '6 specialized SQLite faculties linked by timeline ns + SHA-256 content hashes (0600 permissions, trusted_schema=OFF).', 1.8);
  state.phase = 1;
  state.log.push({ text: `MCP routed call to ${FACULTIES[target].label}`, cls: 'hot' });
  push(`Activate ${FACULTIES[target].label}`, `${FACULTIES[target].detail}. Bound SQLite parameters and strict input validation guard every operation.`, 1.7);
  state.phase = 2;
  state.log.push({ text: allowWrite ? 'Committed to WAL + append-only proof receipt' : 'Read-only query answered without mutating disk', cls: 'good' });
  push('Spine Commit & Provenance', 'Result joins cross-faculty associative trails and audit receipts.', 1.9);

  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const spine = ctx.box(1.5, 1.5, 1.5, 'violet', { opacity: 0.85 });
  g.add(spine);
  ctx.label('spine').set('Shared Spine', 'ns + SHA-256', 'title').at(0, 1.35, 0).show();

  const orbs = FACULTIES.map((f, i) => {
    const a = (i / FACULTIES.length) * Math.PI * 2;
    const x = Math.cos(a) * 3.8;
    const z = Math.sin(a) * 3.8;
    const box = ctx.box(1.1, 1.1, 1.1, 'cyan', { opacity: 0.45 });
    box.position.set(x, 0, z);
    g.add(box);
    g.add(ctx.line([[0, 0, 0], [x, 0, z]], 'muted', 0.6));
    ctx.label(`fb_${i}`).set(f.label, f.detail, 'plain').at(x, 0.95, z).show();
    return box;
  });
  return { g, spine, orbs };
}

function draw(view, from, to, k, ctx) {
  view.g.rotation.y = lerp(from.phase * 0.25, to.phase * 0.25, k);
  view.orbs.forEach((m, i) => {
    const hit = i === to.target && to.phase >= 1;
    ctx.paint(m, hit ? 'green' : 'cyan', { opacity: hit ? 0.95 : 0.4, emissive: hit ? 0.4 * k : 0 });
    m.scale.setScalar(hit ? lerp(1.0, 1.25, k) : 0.92);
  });
}

function panel(to) {
  return [
    { kv: [['Focused faculty', FACULTIES[to.target].label, 'hot'], ['Detail', FACULTIES[to.target].detail], ['MCP mode', to.allowWrite ? '--allow-write' : 'read-only']] },
    { title: 'Security Invariants', formula: '0600 file perms · trusted_schema=OFF · CWE-89 bound params' },
    { title: 'Spine Log', log: to.log },
  ];
}

export default {
  title: '3D Embodied Intelligence Spine',
  camera: { pos: [0, 4.8, 9.2], target: [0, 0, 0], fov: 45 },
  legend: [['violet', 'Shared Spine'], ['green', 'Active Faculty'], ['cyan', 'Resident Faculty']],
  modes: { label: 'Focus faculty', value: 'atlas', options: FACULTIES.map((f) => ({ id: f.id, label: f.label })) },
  params: [{ id: 'allowWrite', label: 'Write tools', min: 0, max: 1, step: 1, value: 1, format: (v) => (v ? 'allowed' : 'read-only') }],
  simulate,
  build,
  draw,
  panel,
};
