/**
 * File: site/assets/lab/scenes/dbrt-architecture.js
 * Purpose: Structural Visual Lab scene for NEXUS `.dbrt` Architecture (`DBA-1..12`):
 *          confidence-gated category routing, Hot/Warm/Archive SQLite partitions with
 *          LRU handle pools, `memmap2` `.dbex` inverted BM25 + F32/Q8_0 extents,
 *          sparse `k/E` MoE expert paging, `.nxm` v2 SEG 4/5 Merkle verification,
 *          and Ed25519-signed `DBAR` snapshot publication.
 *
 * Security: Deterministic simulation over allow-listed modes; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap, bytes } from '../core.js';

const MODES = {
  gated_routing: { label: 'DBA-1 · Confidence-Gated Routing', cols: ['CNB Tree (.dbrt)', 'Margin Gate p1-p2', 'Routed Partition', 'Answer Block'] },
  tiered_extents: { label: 'DBA-2/3/4 · Partitions & mmap .dbex', cols: ['Catalog SQLite', 'Hot LRU Pool', 'DBEX mmap Extent', 'Sealed DBAR Chain'] },
  moe_sparse: { label: 'DBA-7/8 · Sparse k/E MoE & .nxm v2', cols: ['Router Weights', 'Select Top-k Experts', '4 KiB Aligned Reads', 'Merkle Verified'] },
  public_snapshot: { label: 'DBA-11 · Signed Public Snapshots', cols: ['Privacy Scrub (No Lessons)', 'Ed25519 Manifest', 'Range Extent Fetch', 'Verified Local Query'] },
};

function simulate(p, mode) {
  const m = MODES[mode] || MODES.gated_routing;
  const margin = +(clamp(p.margin ?? 0.35, 0.05, 0.85)).toFixed(2);
  const topK = clamp(p.topK ?? 2, 1, 8);
  const totalExps = 32;
  const queryMargin = mode === 'gated_routing' ? 0.42 : 0.61;
  const fellBack = queryMargin < margin;
  const partBytesRead = mode === 'moe_sparse' ? topK * 16384 : fellBack ? 8 * 65536 : 65536;

  const state = {
    mode,
    m,
    margin,
    topK,
    totalExps,
    queryMargin,
    fellBack,
    partBytesRead,
    stage: 0,
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.7) => steps.push({ title, text, dur, snap: snap(state) });

  m.cols.forEach((col, i) => {
    state.step = i + 1;
    state.stage = i + 1;
    const msg = mode === 'moe_sparse' && i === 2
      ? `Read strictly ${topK}/${totalExps} 4 KiB-aligned experts (${bytes(partBytesRead)})`
      : mode === 'gated_routing' && i === 1
        ? `Margin ${queryMargin} vs gate θ=${margin} → ${fellBack ? 'Full fallback' : 'Routed Top-1'}`
        : `${col}: verified cleanly`;
    state.log.push({ text: msg, cls: i === 3 ? 'good' : 'hot' });
    push(col, `Stage ${i + 1}/4 in ${m.label}. Every tensor/extent SHA-256 is verified before use and offsets stay 4 KiB page-aligned.`, 1.7);
  });

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const m = MODES[mode] || MODES.gated_routing;
  const cols = ['violet', 'amber', 'cyan', 'green'];
  const nodes = m.cols.map((name, i) => {
    const x = -4.2 + i * 2.8;
    const mesh = ctx.box(2.15, 2.0, 1.35, cols[i], { opacity: 0.4 });
    mesh.position.set(x, 0, 0);
    g.add(mesh);
    ctx.label(`db_${i}`).set(name, `Stage ${i + 1}`, 'plain').at(x, 1.55, 0).show();
    return mesh;
  });
  const ln = ctx.line([[-3.1, 0, 0], [-2.5, 0, 0], [-0.3, 0, 0], [0.3, 0, 0], [2.5, 0, 0], [3.1, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { nodes };
}

function draw(view, from, to, k, ctx) {
  const cols = ['violet', 'amber', 'cyan', 'green'];
  view.nodes.forEach((m, i) => {
    const done = to.stage >= i + 1;
    const active = to.stage === i + 1;
    const warn = to.mode === 'gated_routing' && to.fellBack && i === 2;
    ctx.paint(m, warn ? 'orange' : cols[i], { opacity: done ? 0.92 : 0.25, emissive: active ? 0.35 : 0 });
    m.scale.y = active ? lerp(0.95, 1.12, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Subsystem', to.m.label, 'hot'], ['Gate margin θ', `${to.margin} (p1-p2=${to.queryMargin})`], ['I/O touched', bytes(to.partBytesRead), 'good'], ['Sparse experts', `${to.topK} / ${to.totalExps}`]] },
    { title: 'Invariants', formula: 'DBEX/DBRT align = 4096 B · SHA-256 per extent\nPublic snapshot scrubs lessons/* & signs with Ed25519' },
    { title: 'Execution Trace', log: to.log },
  ];
}

export default {
  title: '.dbrt Database Architecture',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['violet', 'Index / Router'], ['amber', 'Gate / Manifest'], ['cyan', 'Aligned Extents'], ['green', 'Verified Answer']],
  modes: { label: 'Architecture layer', value: 'gated_routing', options: Object.entries(MODES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'margin', label: 'Gate threshold θ', min: 0.05, max: 0.85, step: 0.05, value: 0.35 },
    { id: 'topK', label: 'Sparse MoE top-k', min: 1, max: 8, step: 1, value: 2 },
  ],
  simulate,
  build,
  draw,
  panel,
};
