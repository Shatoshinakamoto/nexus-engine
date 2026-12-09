/**
 * File: site/assets/lab/scenes/embodied-databases.js
 * Purpose: Structural Visual Lab scene for NEXUS Embodied Intelligence Databases
 *          (`nexus-embodb`): Screen Atlas (Dijkstra edge routes + dHash), Task Ledger
 *          (hash-chained WAL + crash recovery), Code Graph (SHA-256 symbol replace),
 *          Blind Fact Vault (`{vault:...}` executor fill), Saga/Receipts/Body Schema.
 *
 * Security: Deterministic simulation; blind vault values never enter model outputs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const TRACKS = {
  atlas_skills: { label: 'EMB-1/5 · Screen Atlas & Skills', stages: ['Observe Screen dHash', 'Dijkstra Min-Cost Plan', 'Verify Screen Match', 'Compile Skill Macro'] },
  ledger_saga: { label: 'EMB-2/18/23 · Ledger & Saga Undo', stages: ['Take 128-bit Lease', 'Execute Reversible Step', 'Write Undo Receipt', 'Verify Hash Chain'] },
  code_vault: { label: 'EMB-3/17 · Code Graph & Blind Vault', stages: ['Symbol Outline + SHA', 'Inject {vault:handle}', 'Executor Fill (Allowed App)', 'Atomic Swap + Zero Model Leak'] },
};

function simulate(p, mode) {
  const m = TRACKS[mode] || TRACKS.atlas_skills;
  const allowWrite = Boolean(p.allowWrite ?? 1);
  const state = { mode, m, allowWrite, step: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  m.stages.forEach((st, i) => {
    state.step = i + 1;
    const blocked = !allowWrite && mode === 'code_vault' && i >= 1;
    state.log.push({ text: blocked ? `${st}: DENIED (--allow-write off)` : `${st}: verified`, cls: blocked ? 'bad' : 'good' });
    push(st, blocked ? 'MCP server runs read-only by default (`--allow-write` required for writes).' : `Faculty stage ${i + 1}/4 checked under CWE-20 / CWE-367 bounds.`, 1.7);
  });

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const m = TRACKS[mode] || TRACKS.atlas_skills;
  const cols = ['cyan', 'amber', 'violet', 'green'];
  const blocks = m.stages.map((nm, i) => {
    const x = -4.2 + i * 2.8;
    const mesh = ctx.box(2.1, 1.9, 1.3, cols[i], { opacity: 0.4 });
    mesh.position.set(x, 0, 0);
    g.add(mesh);
    ctx.label(`em_${i}`).set(nm, `Stage ${i + 1}`, 'plain').at(x, 1.5, 0).show();
    return mesh;
  });
  return { blocks };
}

function draw(view, from, to, k, ctx) {
  const cols = ['cyan', 'amber', 'violet', 'green'];
  view.blocks.forEach((b, i) => {
    const blocked = !to.allowWrite && to.mode === 'code_vault' && i >= 1 && to.step >= i + 1;
    ctx.paint(b, blocked ? 'red' : cols[i], { opacity: to.step >= i + 1 ? 0.92 : 0.25, emissive: to.step === i + 1 ? 0.35 : 0 });
    b.scale.y = to.step === i + 1 ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Faculty track', to.m.label, 'hot'], ['Write flag', to.allowWrite ? '--allow-write ON' : 'Read-only default', to.allowWrite ? 'good' : 'bad']] },
    { title: 'Isolation Rules', formula: 'Atlas stores dHash & structure only (no passwords)\nVault uses AES-256-GCM; MCP never reveals values' },
    { title: 'Action Log', log: to.log },
  ];
}

export default {
  title: 'Embodied Intelligence Databases',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['cyan', 'Observe / Read'], ['amber', 'Plan / Policy'], ['violet', 'Execute / Vault'], ['green', 'Verified Audit'], ['red', 'Read-Only Blocked']],
  modes: { label: 'Faculty', value: 'atlas_skills', options: Object.entries(TRACKS).map(([id, m]) => ({ id, label: m.label })) },
  params: [{ id: 'allowWrite', label: 'MCP --allow-write', min: 0, max: 1, step: 1, value: 1, format: (v) => (v ? 'enabled' : 'read-only') }],
  simulate,
  build,
  draw,
  panel,
};
