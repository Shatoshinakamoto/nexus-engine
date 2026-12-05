/**
 * File: site/assets/lab/scenes-gemini/ternary-absmean-kernels.js
 * Purpose: Interactive 3D Visual Lab scene for "2-Bit Ternary Absmean &
 *          Zero-Skipping SIMD/WGPU Kernels". Walks step-by-step through the
 *          real algorithm in `crates/nexus-ternary-kernels/src/lib.rs` and
 *          `research/weight-compiler/compile_weights.py`:
 *            1. FP16/FP32 weight matrix W (continuous signed amplitudes)
 *            2. Absmean scale alpha = (1/N) * sum(|W_ij|)
 *            3. Ternary rounding W_tilde = Clip(Round(W_ij / alpha), -1, +1)
 *            4. 2-bit packing (4 weights/byte: 0b00=0, 0b01=+1, 0b10=-1,
 *               0b11=reserved -> 0 fail-safe per CWE-20)
 *            5. Zero-skipping AVX2 / NEON / WGPU add/sub accumulator tree with
 *               ZERO weight multiplications, scaled once by alpha at the end.
 *
 * Inputs:  User-selected `mode` (`simd` | `wgpu` | `scalar`) and slider params
 *          (`sparsity`, `cols`, `groupSize`) clamped by LabPlayer.
 * Outputs: Pure deterministic simulation snapshots, Three.js geometry in
 *          `ctx.root`, projected labels, and side-panel compression & fidelity
 *          telemetry (cosine similarity, MSE, skip rate, bit-packing bytes).
 *
 * Trust boundaries: Browser-local visualization; uses seeded deterministic PRNG
 *          (`rng()` from `../core.js`, never for secrets) to synthesize a
 *          repeatable weight matrix.
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'` & CWE-79: `textContent` only.
 *   - CWE-20 (Input Validation): mirrors `from_two_bit_code` mapping reserved
 *     `0b11` safely to `0`.
 *   - CWE-369 (Divide-by-Zero Guard): explicit `alpha == 0` short-circuit.
 *   - GPU safety contract (`gpu_safety.rs` GS-1..GS-8): documents the 256 Mi
 *     MAC submission cap, 1.5 s polling deadline, and `Backend::Auto` CPU-SIMD
 *     default so the display GPU is never stalled.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap, rng } from '../core.js';

const BACKENDS = {
  simd: {
    label: 'AVX2 / NEON Zero-Skipping SIMD',
    laneWidth: 8,
    note: 'Backend::Auto default in nexus-ternary-kernels: 8-wide AVX2 / 4-wide NEON branchless add/sub with zero multiplications.',
  },
  wgpu: {
    label: 'WGPU Compute Shader (GS-1..GS-6)',
    laneWidth: 16,
    note: 'Opt-in GPU path bounded by gpu_safety.rs: Vulkan/DX12/Metal only, 256 Mi MAC cap, 1.5 s wait deadline, automatic CPU-SIMD fallback.',
  },
  scalar: {
    label: 'Scalar Reference Oracle (Rust)',
    laneWidth: 1,
    note: 'Exact scalar reference path verifying bit-identical outputs against SIMD and WGPU compute shaders.',
  },
};

/**
 * Encode a ternary value (-1, 0, +1) into its exact 2-bit physical code
 * matching `TernaryValue::to_two_bit_code` in `crates/nexus-ternary-kernels`.
 *
 * @param {number} v  Ternary weight (-1 | 0 | 1)
 * @returns {number}  2-bit code (`0b00`, `0b01`, `0b10`)
 */
function toTwoBitCode(v) {
  if (v > 0) return 0b01;
  if (v < 0) return 0b10;
  return 0b00;
}

/**
 * Decode a 2-bit code safely, mapping reserved `0b11` to `0` (CWE-20).
 *
 * @param {number} code
 * @returns {number}
 */
function fromTwoBitCode(code) {
  // SECURITY: Mask to 2 bits and map reserved 0b11 safely to 0 (CWE-20).
  const c = code & 0b11;
  if (c === 0b01) return 1;
  if (c === 0b10) return -1;
  return 0;
}

/**
 * Synthesize a deterministic floating-point weight matrix and input activation
 * vector, then run exact Absmean quantization, 2-bit packing, and zero-skipping
 * add/sub matrix-vector accumulation.
 *
 * @param {{ sparsity: number, cols: number, groupSize: number }} rawParams
 * @param {string} rawMode
 * @returns {{ initial: object, steps: Array<object> }}
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list backend mode and clamp dimensions (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(BACKENDS, rawMode) ? rawMode : 'simd';
  const targetSparsity = clamp(Math.round(rawParams.sparsity ?? 40), 15, 75) / 100;
  const dim = clamp(Math.round(rawParams.cols ?? 6), 4, 8);
  const groupSize = clamp(Math.round(rawParams.groupSize ?? 64), 16, 128);
  const backend = BACKENDS[mode];

  const rand = rng(20261202 + dim * 97 + Math.round(targetSparsity * 1000));
  const total = dim * dim;
  const weights = [];
  for (let i = 0; i < total; i++) {
    // Shape distribution so requested zero-weight sparsity emerges naturally under Absmean.
    const r = rand();
    let w;
    if (r < targetSparsity * 0.85) {
      w = (rand() - 0.5) * 0.24; // small near-zero weights -> quantize to 0
    } else {
      const sign = rand() < 0.5 ? -1 : 1;
      w = sign * (0.45 + rand() * 0.75);
    }
    weights.push(Math.round(w * 1000) / 1000);
  }

  // Input activation vector x (length dim).
  const xVec = Array.from({ length: dim }, (_, j) => Math.round((0.4 + ((j * 37) % 10) * 0.14) * 100) / 100);

  // Step 1: Exact Absmean scale alpha = (1/N) * sum(|W_ij|).
  const sumAbs = weights.reduce((acc, w) => acc + Math.abs(w), 0);
  const alpha = total > 0 ? sumAbs / total : 0;

  // Step 2: Quantize to {-1, 0, +1} with CWE-369 divide-by-zero protection.
  const ternary = weights.map((w) => {
    if (alpha === 0) return 0; // SECURITY: CWE-369 zero-scale guard.
    return clamp(Math.round(w / alpha), -1, 1);
  });

  // Step 3: Pack 4 ternary values per byte (LSB slot first, tail zero-padded).
  const packedBytes = [];
  for (let i = 0; i < total; i += 4) {
    let b = 0;
    for (let slot = 0; slot < 4; slot++) {
      const val = i + slot < total ? ternary[i + slot] : 0;
      b |= (toTwoBitCode(val) & 0b11) << (slot * 2);
    }
    packedBytes.push(b);
  }

  // Verify decode + compute cosine similarity, MSE, and sparsity metrics.
  let dot = 0;
  let normW = 0;
  let normQ = 0;
  let sqErr = 0;
  let zeros = 0;
  let posOnes = 0;
  let negOnes = 0;
  for (let i = 0; i < total; i++) {
    const decoded = fromTwoBitCode((packedBytes[Math.floor(i / 4)] >> ((i % 4) * 2)) & 0b11);
    if (decoded === 0) zeros += 1;
    else if (decoded === 1) posOnes += 1;
    else negOnes += 1;
    const approx = alpha * decoded;
    dot += weights[i] * approx;
    normW += weights[i] * weights[i];
    normQ += approx * approx;
    const diff = weights[i] - approx;
    sqErr += diff * diff;
  }
  const cosine = normW > 0 && normQ > 0 ? dot / (Math.sqrt(normW) * Math.sqrt(normQ)) : 1.0;
  const mse = total > 0 ? sqErr / total : 0;
  const skipRatePct = (zeros / total) * 100;

  // Compression metrics vs FP16 (16 bits/weight) including per-group FP16 scale overhead.
  const fp16BitsPerWeight = 16.0;
  const raw2BitRatio = fp16BitsPerWeight / 2.0; // exact 8.0x raw
  const effectiveBitsPerWeight = 2.0 + 16.0 / groupSize;
  const effectiveRatio = fp16BitsPerWeight / effectiveBitsPerWeight;

  // Step 4: Zero-skipping add/sub matrix-vector product y = alpha * (W_tilde * x).
  const yOut = [];
  const rowStats = [];
  let totalAdds = 0;
  let totalSubs = 0;
  let totalSkipped = 0;
  for (let r = 0; r < dim; r++) {
    let sumPos = 0;
    let sumNeg = 0;
    let rSkip = 0;
    for (let c = 0; c < dim; c++) {
      const w = ternary[r * dim + c];
      if (w === 0) { rSkip += 1; totalSkipped += 1; continue; } // ZERO-SKIPPED!
      if (w === 1) { sumPos += xVec[c]; totalAdds += 1; }
      else { sumNeg += xVec[c]; totalSubs += 1; }
    }
    const yVal = Math.round(alpha * (sumPos - sumNeg) * 1000) / 1000;
    yOut.push(yVal);
    rowStats.push({ row: r, sumPos, sumNeg, skipped: rSkip, yVal });
  }

  const makeSnap = (stage, quantBlend, packBlend, activeRow, log) => snap({
    mode,
    backend,
    dim,
    groupSize,
    weights,
    ternary,
    xVec,
    yOut,
    rowStats,
    packedBytes,
    alpha,
    cosine,
    mse,
    zeros,
    posOnes,
    negOnes,
    skipRatePct,
    raw2BitRatio,
    effectiveBitsPerWeight,
    effectiveRatio,
    totalAdds,
    totalSubs,
    totalSkipped,
    stage,
    quantBlend,
    packBlend,
    activeRow,
    log,
  });

  const logs = [];
  const initial = makeSnap('fp16', 0, 0, -1, []);
  const steps = [];

  logs.push({ text: `Loaded ${dim}×${dim} FP16 weight tile (${total * 2} bytes, 0 NaN/Inf)`, cls: 'hot' });
  steps.push({
    title: '1 · Source FP16 Weight Matrix W',
    text: `Before compilation, each weight consumes 16 bits (${total * 2} bytes for this ${dim}×${dim} tile). Every multiply-accumulate needs a floating-point multiplier.`,
    dur: 2.0,
    snap: makeSnap('fp16', 0, 0, -1, [...logs]),
  });

  logs.push({ text: `Absmean α = (1/${total})·Σ|W_ij| = ${alpha.toFixed(4)} -> Clip(Round(W/α), -1, +1)`, cls: 'hot' });
  steps.push({
    title: `2 · Absmean Quantization (α = ${alpha.toFixed(3)})`,
    text: `Dividing by α = ${alpha.toFixed(4)} and clipping to {-1, 0, +1} snaps ${posOnes} weights to +1 (green), ${negOnes} to -1 (red), and ${zeros} to 0 (translucent) — cosine similarity ${cosine.toFixed(3)}.`,
    dur: 2.1,
    snap: makeSnap('quantize', 1, 0, -1, [...logs]),
  });

  const sampleHex = packedBytes.slice(0, 4).map((b) => `0x${b.toString(16).padStart(2, '0')}`).join(' ');
  logs.push({ text: `Packed ${total} ternary weights into ${packedBytes.length} bytes (${sampleHex}…) · 8.0× raw vs FP16`, cls: 'good' });
  steps.push({
    title: `3 · 2-Bit Packing (${packedBytes.length} Bytes · 4 Weights / Byte)`,
    text: `Each group of 4 weights packs LSB-first into 1 byte (0b00=0, 0b01=+1, 0b10=-1, reserved 0b11->0 per CWE-20). Physical storage shrinks ${raw2BitRatio.toFixed(1)}× raw (${effectiveRatio.toFixed(2)}× with group-${groupSize} FP16 scales).`,
    dur: 2.1,
    snap: makeSnap('pack', 1, 1, -1, [...logs]),
  });

  // Animate zero-skipping accumulator sweep across rows.
  for (let r = 0; r < Math.min(3, dim); r++) {
    const rs = rowStats[r];
    logs.push({ text: `Row ${r}: skipped ${rs.skipped}/${dim} zeros · +acc=${rs.sumPos.toFixed(2)} −acc=${rs.sumNeg.toFixed(2)} -> y[${r}]=${rs.yVal.toFixed(3)}`, cls: 'good' });
    steps.push({
      title: `4.${r + 1} · Zero-Skipping ${backend.label} (Row ${r})`,
      text: `Row ${r} bypasses ${rs.skipped} zero-weight columns completely (0 ALU cycles). Non-zero columns route x_j directly into pure + / − adder lanes with ZERO weight multiplications, then scale once by α = ${alpha.toFixed(3)}.`,
      dur: 1.75,
      snap: makeSnap('accum', 1, 1, r, [...logs]),
    });
  }

  logs.push({ text: `Done: ${totalAdds + totalSubs} add/sub ops, ${totalSkipped} zeros skipped (${skipRatePct.toFixed(1)}%), 0 weight multiplies`, cls: 'good' });
  steps.push({
    title: `5 · Complete Output Vector y = α(Σ_+ x − Σ_- x)`,
    text: `${totalSkipped} of ${total} MACs (${skipRatePct.toFixed(1)}%) were skipped outright and all remaining ${totalAdds + totalSubs} used pure addition/subtraction. Only ${dim} scalar α multiplications were needed for the entire ${dim}×${dim} matrix!`,
    dur: 2.4,
    snap: makeSnap('done', 1, 1, dim - 1, [...logs]),
  });

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/**
 * Build the 3D ternary quantization matrix, Absmean sweep plane, packed byte
 * capsules, input activation vector x, and zero-skipping binary add/sub tree.
 */
function build(ctx, p) {
  const dim = clamp(Math.round(p.cols ?? 6), 4, 8);
  const sp = dim >= 8 ? 1.0 : 1.22;
  const half = (dim - 1) / 2;

  const root = new THREE.Group();
  ctx.root.add(root);

  // Weight matrix grid on the left/center.
  const matrixGroup = new THREE.Group();
  matrixGroup.position.set(-2.2, 0, 0);
  root.add(matrixGroup);

  const cells = [];
  for (let r = 0; r < dim; r++) {
    for (let c = 0; c < dim; c++) {
      const m = ctx.box(sp * 0.72, 1.0, sp * 0.72, 'accent', { opacity: 0.85, edgeColor: 'border-strong', edgeOpacity: 0.75 });
      const bx = (c - half) * sp;
      const bz = (r - half) * sp;
      m.position.set(bx, 0, bz);
      matrixGroup.add(m);
      cells.push({ mesh: m, r, c, bx, bz });
    }
  }

  // Translucent Absmean threshold plane alpha.
  const alphaPlane = ctx.box(dim * sp + 0.6, 0.05, dim * sp + 0.6, 'amber', { opacity: 0.25, edgeColor: 'amber', edgeOpacity: 0.85 });
  matrixGroup.add(alphaPlane);

  // Input activation vector x along the front of the matrix.
  const xNodes = [];
  for (let c = 0; c < dim; c++) {
    const sphere = new THREE.Mesh(new THREE.SphereGeometry(0.26, 12, 12), ctx.mat('cyan', { emissive: 0.35 }));
    sphere.position.set((c - half) * sp, 0.2, half * sp + 1.35);
    matrixGroup.add(sphere);
    xNodes.push(sphere);
  }
  ctx.label('x-lbl').set('Input Vector x_j', 'activations', 'plain').at(-2.2, 0.2, half * sp + 2.2).show();

  // Right: Zero-Skipping Add/Sub Binary Accumulator Tree.
  const treeGroup = new THREE.Group();
  treeGroup.position.set(4.8, 0.3, 0);
  root.add(treeGroup);

  const posLane = ctx.box(1.3, 0.85, 1.3, 'green', { opacity: 0.75, emissive: 0.3 });
  posLane.position.set(-1.1, 1.4, -1.2);
  const negLane = ctx.box(1.3, 0.85, 1.3, 'red', { opacity: 0.75, emissive: 0.3 });
  negLane.position.set(-1.1, 1.4, 1.2);
  const diffNode = new THREE.Mesh(new THREE.OctahedronGeometry(0.58, 0), ctx.mat('accent', { emissive: 0.4 }));
  diffNode.position.set(0.8, 0.5, 0);
  const alphaNode = new THREE.Mesh(new THREE.SphereGeometry(0.55, 16, 16), ctx.mat('amber', { emissive: 0.45 }));
  alphaNode.position.set(2.4, 0.5, 0);

  const branchPos = ctx.line([[-1.1, 1.4, -1.2], [0.8, 0.5, 0]], 'green', 0.9);
  const branchNeg = ctx.line([[-1.1, 1.4, 1.2], [0.8, 0.5, 0]], 'red', 0.9);
  const branchOut = ctx.line([[0.8, 0.5, 0], [2.4, 0.5, 0]], 'amber', 0.95);
  treeGroup.add(posLane, negLane, diffNode, alphaNode, branchPos, branchNeg, branchOut);

  ctx.label('pos-lbl').set('+1 Add Lane', '0b01 · add x_j', 'good').at(3.7, 2.55, -1.2).show();
  ctx.label('neg-lbl').set('−1 Sub Lane', '0b10 · sub x_j', 'bad').at(3.7, 2.55, 1.2).show();
  ctx.label('diff-lbl').set('Σ_+ − Σ_-', '0 multiplies!', 'hot').at(5.6, 1.55, 0).show();
  ctx.label('alp-lbl').set('× α Scale', 'y_i output', 'warn').at(7.2, 1.55, 0).show();

  return { root, matrixGroup, cells, alphaPlane, xNodes, posLane, negLane, diffNode, alphaNode, dim, sp, half };
}

/**
 * Draw interpolated quantization, 2-bit compression, and zero-skipping row
 * accumulation frame.
 */
function draw(view, from, to, k, ctx) {
  const qBlend = lerp(from.quantBlend ?? 0, to.quantBlend ?? 0, k);
  const pBlend = lerp(from.packBlend ?? 0, to.packBlend ?? 0, k);
  const activeRow = to.activeRow ?? -1;

  view.alphaPlane.visible = to.stage === 'quantize' || to.stage === 'fp16';
  view.alphaPlane.position.y = lerp(1.6, Math.max(0.25, (to.alpha || 0.4) * 1.4), qBlend);
  if (view.alphaPlane.visible) {
    ctx.label('alp-plane').set(`Absmean α = ${to.alpha.toFixed(3)}`, 'threshold plane', 'warn').at(-2.2, view.alphaPlane.position.y + 0.45, -view.half * view.sp - 0.8).show();
  } else {
    ctx.label('alp-plane').show(false);
  }

  for (const cell of view.cells) {
    const idx = cell.r * view.dim + cell.c;
    const rawW = to.weights[idx] ?? 0;
    const ternW = to.ternary[idx] ?? 0;
    const val = lerp(rawW, ternW * 0.9, qBlend);
    const absH = Math.max(0.1, Math.abs(val) * 1.45);
    const isZero = qBlend > 0.5 && ternW === 0;
    const inActiveRow = activeRow >= 0 && cell.r === activeRow;

    // During 2-bit packing, compress Z-thickness visually to illustrate 4 weights/byte.
    const packScaleZ = lerp(1.0, 0.45, pBlend);
    const packOffsetX = lerp(cell.bx, cell.bx * 0.82, pBlend);
    cell.mesh.scale.set(1, isZero ? 0.14 : absH, packScaleZ);
    cell.mesh.position.set(packOffsetX, isZero ? 0.05 : (val >= 0 ? absH * 0.5 : -absH * 0.5), cell.bz);

    if (isZero) {
      ctx.paint(cell.mesh, 'surface-2', { opacity: inActiveRow ? 0.14 : 0.22 });
    } else if (val > 0) {
      ctx.paint(cell.mesh, 'green', { opacity: inActiveRow ? 0.98 : 0.72, emissive: inActiveRow ? 0.5 : 0.16 });
    } else {
      ctx.paint(cell.mesh, 'red', { opacity: inActiveRow ? 0.98 : 0.72, emissive: inActiveRow ? 0.5 : 0.16 });
    }
  }

  // Pulse input vector nodes matching non-zero columns in the active row.
  for (let c = 0; c < view.xNodes.length; c++) {
    const node = view.xNodes[c];
    const activeW = activeRow >= 0 ? (to.ternary[activeRow * view.dim + c] ?? 0) : 0;
    const col = activeRow < 0 ? 'cyan' : activeW === 0 ? 'surface-2' : activeW > 0 ? 'green' : 'red';
    ctx.paint(node, col, { opacity: activeRow >= 0 && activeW === 0 ? 0.28 : 0.95, emissive: activeW !== 0 ? 0.5 : 0.2 });
  }

  // Pulse accumulator tree nodes during accumulation stages.
  const accumHot = to.stage === 'accum' || to.stage === 'done';
  view.diffNode.rotation.y = k * Math.PI * 1.6;
  ctx.paint(view.diffNode, accumHot ? 'accent' : 'surface-2', { emissive: accumHot ? 0.5 : 0.05 });
  ctx.paint(view.alphaNode, accumHot ? 'amber' : 'surface-2', { emissive: accumHot ? 0.5 : 0.05 });

  const rs = activeRow >= 0 ? to.rowStats[activeRow] : null;
  ctx.label('hdr').set(
    rs ? `Row ${activeRow}: skipped ${rs.skipped}/${view.dim} zeros -> y[${activeRow}] = ${rs.yVal.toFixed(3)}` : `2-Bit Ternary Matrix (${to.packedBytes.length} B packed)`,
    `skip ${to.skipRatePct.toFixed(1)}% · cosine ${to.cosine.toFixed(3)} · ${to.raw2BitRatio.toFixed(1)}× vs FP16`,
    'title',
  ).at(0.8, 3.6, 0).show();
}

/**
 * Render structured side-panel telemetry for Absmean quantization and SIMD/WGPU
 * zero-skipping accumulation.
 */
function panel(to) {
  return [
    {
      title: 'Absmean & 2-Bit Packing Metrics',
      kv: [
        ['backend', to.backend.label, 'hot'],
        ['absmean scale α', to.alpha.toFixed(4)],
        ['ternary counts (+1 / 0 / −1)', `${to.posOnes} / ${to.zeros} / ${to.negOnes}`],
        ['zero-skip FLOP reduction', `${to.skipRatePct.toFixed(1)}% skipped`, 'good'],
        ['compression vs FP16', `${to.raw2BitRatio.toFixed(1)}× raw (${to.effectiveRatio.toFixed(2)}× grouped)`, 'good'],
        ['cosine similarity', to.cosine.toFixed(4), to.cosine >= 0.9 ? 'good' : 'warn'],
        ['MSE reconstruction error', to.mse.toFixed(5)],
        ['weight multiplications', '0 (pure add/sub + 1× α/row)', 'good'],
      ],
    },
    {
      title: 'Zero-Skipping Operation Split',
      meter: {
        label: 'Skipped vs Add/Sub',
        total: Math.max(1, to.dim * to.dim),
        parts: [
          { value: to.zeros, cls: 'dim' },
          { value: to.posOnes, cls: 'ok' },
          { value: to.negOnes, cls: 'over' },
        ],
        left: `Skipped zeros ${to.skipRatePct.toFixed(0)}%`,
        right: `+1:${to.posOnes} · −1:${to.negOnes}`,
      },
    },
    {
      title: '2-Bit Physical Encoding (4 Weights / Byte)',
      table: {
        head: ['code', 'value', 'kernel action'],
        rows: [
          { cells: ['0b00', '0', 'Skip column (0 ALU ops)'], cls: 'dim' },
          { cells: ['0b01', '+1', 'Add x_j to +acc lane'], cls: 'good' },
          { cells: ['0b10', '−1', 'Add x_j to −acc lane'], cls: 'bad' },
          { cells: ['0b11', '0 (safe)', 'Reserved -> Zero (CWE-20)'], cls: 'warn' },
        ],
      },
    },
    {
      title: 'Kernel Execution Log',
      log: to.log || [],
    },
    {
      title: 'Exact Kernel Math',
      formula: [
        `α = (1/N) · Σ |W_ij| = ${to.alpha.toFixed(4)}`,
        `W̃_ij = Clip(Round(W_ij / α), -1, +1)`,
        `y_i = α · ( Σ_{W̃=+1} x_j  −  Σ_{W̃=-1} x_j )`,
        `bits/weight = 2 + 16/${to.groupSize} = ${to.effectiveBitsPerWeight.toFixed(2)} b/w`,
      ].join('\n'),
    },
    {
      note: to.backend.note,
    },
  ];
}

export default {
  title: '2-Bit Ternary Absmean & Zero-Skipping SIMD/WGPU Kernels',
  camera: { pos: [2.2, 7.6, 14.5], target: [0.8, 0.4, 0], fov: 39 },
  legend: [
    ['green', '+1 (0b01 -> add x_j)'],
    ['red', '−1 (0b10 -> sub x_j)'],
    ['muted', '0 (0b00 -> skipped)'],
    ['cyan', 'Input activation vector x_j'],
    ['amber', 'Absmean scale α'],
  ],
  modes: {
    label: 'Kernel Backend',
    value: 'simd',
    options: [
      { id: 'simd', label: 'AVX2 / NEON Zero-Skipping SIMD (Auto default)' },
      { id: 'wgpu', label: 'WGPU Compute Shader (GS-1..GS-6 bounded)' },
      { id: 'scalar', label: 'Scalar Reference Oracle (bit-exact)' },
    ],
  },
  params: [
    { id: 'sparsity', label: 'Zero Sparsity', min: 15, max: 75, step: 5, value: 40, unit: '%' },
    { id: 'cols', label: 'Matrix Dim N', min: 4, max: 8, step: 2, value: 6, format: (v) => `${v}×${v}` },
    { id: 'groupSize', label: 'Scale Group G', min: 16, max: 128, step: 16, value: 64 },
  ],
  simulate,
  build,
  draw,
  panel,
};
