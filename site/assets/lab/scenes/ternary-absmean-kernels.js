/**
 * File: site/assets/lab/scenes/ternary-absmean-kernels.js
 * Purpose: Structural Visual Lab scene for 2-bit ternary Absmean quantization and
 *          zero-skipping SIMD / WGPU accumulation (`crates/nexus-ternary-kernels`).
 *
 * Security: Deterministic seeded synthesis (`rng`), zero HTML injection or eval.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap, rng } from '../core.js';

const BACKENDS = {
  simd: { name: 'AVX2 / NEON Zero-Skipping SIMD', lanes: 8, note: 'Branchless mask skips zeros, accumulates +x and -x directly with 0 multiplies.' },
  wgpu: { name: 'WGPU Compute (gpu_safety.rs)', lanes: 16, note: 'Workgroup reduction capped at 256 Mi MACs per dispatch + 1.5 s fence watchdog.' },
  scalar: { name: 'Scalar Oracle (Reference)', lanes: 1, note: 'Bit-exact baseline used to verify SIMD & WGPU outputs.' },
};

function simulate(p, mode) {
  const n = clamp(p.cols ?? 16, 8, 32);
  const sparsityPct = clamp(p.sparsity ?? 50, 10, 85);
  const r = rng(1337 + n + sparsityPct);
  const weights = [];
  let absSum = 0;
  for (let i = 0; i < n; i++) {
    const w = (r() - 0.5) * 2.0 * (r() * 100 < sparsityPct ? 0.12 : 1.0);
    weights.push(w);
    absSum += Math.abs(w);
  }
  const alpha = absSum / n;
  const q = weights.map((w) => {
    const s = alpha > 1e-9 ? Math.round(w / alpha) : 0;
    return clamp(s, -1, 1);
  });
  const zeros = q.filter((v) => v === 0).length;

  const state = {
    mode,
    backend: BACKENDS[mode] || BACKENDS.simd,
    stage: 'float',
    weights,
    q,
    alpha: +alpha.toFixed(4),
    zeros,
    fp32Bytes: n * 4,
    packedBytes: Math.ceil(n / 4),
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.8) => steps.push({ title, text, dur, snap: snap(state) });

  push('Load FP32 weight row', `${n} continuous weights (${state.fp32Bytes} B). Computing absmean scale α = (1/N) Σ |W_i|.`, 1.8);
  state.stage = 'quantize';
  state.log.push({ text: `Absmean α = ${state.alpha}`, cls: 'good' });
  push('Absmean ternary rounding', `Clip(Round(W_i / ${state.alpha}), -1, +1) -> { -1, 0, +1 }. ${zeros}/${n} weights become exact 0.`, 2.0);
  state.stage = 'pack';
  state.log.push({ text: `2-bit pack: ${state.fp32Bytes} B → ${state.packedBytes} B`, cls: 'hot' });
  push('Pack 4 weights per byte', `0b00=0, 0b01=+1, 0b10=-1 (reserved 0b11 → 0 fail-safe). Compression ratio ${(state.fp32Bytes / state.packedBytes).toFixed(1)}×.`, 1.9);
  state.stage = 'accum';
  state.log.push({ text: `Zero-skip: skipped ${zeros}/${n} MACs (${state.backend.lanes}-wide)`, cls: 'good' });
  push('Zero-skipping add/sub kernel', `${state.backend.name} adds +x_i for +1, subtracts x_i for -1, skips ${zeros} zero entries completely, and multiplies once by α at the end.`, 2.2);

  return { initial, steps };
}

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const n = sim.initial.weights.length;
  const span = 12;
  const stepX = span / n;
  const cells = [];
  for (let i = 0; i < n; i++) {
    const box = ctx.box(stepX * 0.78, 1.0, 0.85, 'cyan', { opacity: 0.75 });
    const x = -span / 2 + (i + 0.5) * stepX;
    box.position.set(x, 0, 0);
    g.add(box);
    cells.push({ box, x });
  }
  const acc = ctx.box(4.2, 1.1, 1.3, 'violet', { opacity: 0.45 });
  acc.position.set(0, -2.5, 0);
  g.add(acc);
  const ln = ctx.line([[0, -0.6, 0], [0, -1.9, 0]], 'accent', 0.8);
  g.add(ln);
  ctx.label('hdr').set('2-Bit Ternary Pipeline', `${n} weights → ${sim.initial.packedBytes} B packed`, 'title').at(0, 2.3, 0).show();
  ctx.label('acc').set('Scale by α', '1 float multiply total', 'packet').at(0, -2.5, 0.8).show();
  return { cells, acc };
}

function draw(view, from, to, k, ctx) {
  to.q.forEach((v, i) => {
    const c = view.cells[i];
    let col = 'cyan';
    let h = Math.max(0.25, Math.abs(to.weights[i]) * 1.4);
    let op = 0.8;
    if (to.stage !== 'float') {
      col = v > 0 ? 'green' : v < 0 ? 'amber' : 'muted';
      h = v === 0 ? 0.25 : 1.15;
      op = v === 0 && to.stage === 'accum' ? 0.2 : 0.92;
    }
    ctx.paint(c.box, col, { opacity: op, emissive: to.stage === 'accum' && v !== 0 ? 0.3 : 0 });
    c.box.scale.y = lerp(c.box.scale.y, h, 0.45 + 0.55 * k);
  });
  ctx.paint(view.acc, to.stage === 'accum' ? 'green' : 'violet', { opacity: to.stage === 'accum' ? 0.9 : 0.35, emissive: to.stage === 'accum' ? 0.35 : 0 });
}

function panel(to) {
  return [
    { kv: [['Backend', to.backend.name, 'hot'], ['Scale α', `${to.alpha}`], ['Zeros skipped', `${to.zeros}/${to.q.length}`, 'good'], ['Memory', `${to.fp32Bytes} B → ${to.packedBytes} B`]] },
    { title: 'Formula (nexus-ternary-kernels)', formula: 'y = α · ( Σ_{q=+1} x_i − Σ_{q=-1} x_i )\n0b00=0 · 0b01=+1 · 0b10=-1 · 0b11→0 (safe)' },
    { title: 'Kernel Trace', log: to.log },
  ];
}

export default {
  title: '2-Bit Ternary Absmean & Zero-Skip',
  camera: { pos: [0, 0.6, 12], target: [0, -0.3, 0], fov: 44 },
  legend: [['green', '+1 weight'], ['amber', '-1 weight'], ['muted', '0 (skipped)'], ['cyan', 'FP32'], ['violet', 'α multiplier']],
  modes: { label: 'Backend', value: 'simd', options: Object.entries(BACKENDS).map(([id, b]) => ({ id, label: b.name })) },
  params: [
    { id: 'cols', label: 'Row width', min: 8, max: 32, step: 4, value: 16 },
    { id: 'sparsity', label: 'Zero density', min: 10, max: 85, step: 5, value: 50, unit: '%' },
  ],
  simulate,
  build,
  draw,
  panel,
};
