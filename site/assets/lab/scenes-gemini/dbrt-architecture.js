/**
 * File: site/assets/lab/scenes-gemini/dbrt-architecture.js
 * Purpose: Gemini 3D Math & Runtime Simulation for `.dbrt` Architecture (`DBA-1..12`).
 *          Models the 4 KiB-aligned binary extent ring (`DBRT`/`DBEX`/`DBAR`), sparse
 *          MoE expert selection (`k/E`), Hot/Warm/Archive partition LRU transitions,
 *          and Ed25519 + SHA-256 verification gates.
 *
 * Security: Deterministic simulation over clamped UI controls; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap, bytes } from '../core.js';

const ARCH_MODES = {
  gated_routing: { label: '1 · Confidence-Gated Routing & Partitions', experts: 8, alignment: 4096 },
  tiered_extents: { label: '2 · mmap .dbex Extents & DBAR Seals', experts: 8, alignment: 4096 },
  moe_sparse: { label: '3 · Sparse k/E MoE & .nxm v2 SEG 4/5', experts: 12, alignment: 4096 },
  public_snapshot: { label: '4 · Opt-In Ed25519 Public Snapshot Client', experts: 6, alignment: 4096 },
};

function simulate(p, mode) {
  const m = ARCH_MODES[mode] || ARCH_MODES.gated_routing;
  const margin = +(clamp(p.margin ?? 0.35, 0.05, 0.85)).toFixed(2);
  const topK = clamp(p.topK ?? 2, 1, 4);
  const items = [];
  for (let i = 0; i < m.experts; i++) {
    const angle = (i / m.experts) * Math.PI * 2;
    const score = +(0.95 - (i * 0.13) % 0.85).toFixed(2);
    items.push({ i, angle, score, touched: false, tier: i < 3 ? 'hot' : i < 6 ? 'warm' : 'archive' });
  }
  const ranked = [...items].sort((a, b) => b.score - a.score);
  const selectedIds = new Set(ranked.slice(0, topK).map((x) => x.i));

  const state = {
    mode,
    m,
    margin,
    topK,
    queryMargin: +(ranked[0].score - ranked[1].score).toFixed(2),
    stage: 0,
    bytesRead: 0,
    items,
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  push('Mount 4 KiB-aligned virtual address space', `${m.experts} partitions/experts mapped at exact 4096 B page offsets with SHA-256 headers.`, 1.9);

  state.stage = 1;
  state.log.push({ text: `Margin Δp = ${state.queryMargin} vs threshold θ = ${margin}`, cls: 'hot' });
  push('Evaluate confidence gate & router logits', `Computes top-1 vs runner-up margin without decoding unselected extents.`, 1.7);

  state.stage = 2;
  state.items.forEach((it) => {
    if (selectedIds.has(it.i)) {
      it.touched = true;
      it.tier = 'hot';
      state.bytesRead += 32768;
    }
  });
  state.log.push({ text: `Touched strictly ${topK}/${m.experts} spans (${bytes(state.bytesRead)})`, cls: 'good' });
  push('Zero-copy mmap / sparse fetch', `Only the selected ${topK} shard(s) verify SHA-256 and page into L1 cache; the remaining ${m.experts - topK} stay zero-I/O cold.`, 2.0);

  state.stage = 3;
  state.log.push({ text: 'Seal/Merkle integrity verified (CWE-345/CWE-347)', cls: 'good' });
  push('Commit verified result & LRU demotion', 'Unused hot slabs demote cleanly Warm → Archive (.dbar chain with Ed25519 seal).', 1.9);

  return { initial, steps };
}

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const radius = 3.6;
  const meshes = [];
  const lines = [];
  const hub = ctx.box(1.5, 1.5, 1.5, 'violet', { opacity: 0.8 });
  g.add(hub);
  ctx.label('hub').set('Catalog / Router', 'SHA-256 Root', 'title').at(0, 1.35, 0).show();

  sim.initial.items.forEach((it) => {
    const x = Math.cos(it.angle) * radius;
    const z = Math.sin(it.angle) * radius;
    const box = ctx.box(0.85, 0.85, 0.85, 'cyan', { opacity: 0.4 });
    box.position.set(x, 0, z);
    g.add(box);
    const ln = ctx.line([[0, 0, 0], [x, 0, z]], 'muted', 0.55);
    g.add(ln);
    meshes.push(box);
    lines.push(ln);
  });
  return { g, hub, meshes, lines };
}

function draw(view, from, to, k, ctx) {
  view.g.rotation.y = lerp(from.stage * 0.25, to.stage * 0.25, k);
  to.items.forEach((it, idx) => {
    const col = it.touched ? 'green' : it.tier === 'archive' ? 'amber' : 'cyan';
    ctx.paint(view.meshes[idx], col, { opacity: it.touched ? 0.95 : 0.35, emissive: it.touched ? 0.4 : 0 });
    view.meshes[idx].scale.setScalar(it.touched ? lerp(1.0, 1.28, k) : 0.92);
    ctx.label(`n_${idx}`)
      .set(`Span ${idx}`, it.touched ? 'HOT (verified)' : it.tier.toUpperCase(), it.touched ? 'good' : 'plain')
      .at(Math.cos(it.angle) * 3.6, 0.85, Math.sin(it.angle) * 3.6)
      .show();
  });
}

function panel(to) {
  return [
    { kv: [['Engine mode', to.m.label, 'hot'], ['Selected spans', `${to.topK} / ${to.m.experts}`], ['Margin Δp / θ', `${to.queryMargin} / ${to.margin}`], ['Bytes paged', bytes(to.bytesRead), 'good']] },
    { title: 'Cryptographic Binding', formula: 'root_seal = SHA-256(prev_seal || db || part || sha256_extents)\noff_e mod 4096 == 0  ·  zero unselected I/O' },
    { title: 'Trace', log: to.log },
  ];
}

export default {
  title: '.dbrt 3D Extent & Partition Ring',
  camera: { pos: [0, 5.2, 8.8], target: [0, 0, 0], fov: 45 },
  legend: [['violet', 'Router / Merkle Root'], ['green', 'Selected Hot Span'], ['cyan', 'Warm Unselected'], ['amber', 'Archived .dbar']],
  modes: { label: '3D Simulation', value: 'gated_routing', options: Object.entries(ARCH_MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'margin', label: 'Margin gate θ', min: 0.05, max: 0.85, step: 0.05, value: 0.35 },
    { id: 'topK', label: 'Active top-k spans', min: 1, max: 4, step: 1, value: 2 },
  ],
  simulate,
  build,
  draw,
  panel,
};
