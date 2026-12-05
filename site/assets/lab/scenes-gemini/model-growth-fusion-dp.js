/**
 * File: site/assets/lab/scenes-gemini/model-growth-fusion-dp.js
 * Purpose: Interactive 3D Visual Lab scene for "Model Growth (Net2Net/MoE),
 *          SLERP/TIES Fusion, Differential Privacy & Byzantine Multi-Krum".
 *          Visualizes NEXUS's native weight-evolution & decentralized training
 *          safeguards across 4 interactive modes:
 *            1. `net2net-growth` — Function-preserving Net2Net FFN widening
 *               (`sum_s w_s * FFN_s(x)`), SOLAR-style depth stacking, and Sparse
 *               Upcycling into MoE experts (`crates/nexus-runtime/src/grow_native.rs`)
 *               bounded by `GrowthLimits` (`growth_limits.rs`: `max_parameters`,
 *               `max_storage_bytes`, `min_free_disk_bytes = 10 GiB`).
 *            2. `slerp-ties-fusion` — Streaming multi-model weight fusion up to
 *               8 checkpoints / 1 TiB (`fuse_native.rs`, `merge_native.rs`):
 *               3D spherical interpolation (SLERP), TIES Trim-Elect-Disjoint-Merge,
 *               and DARE PCG64 stochastic mask rescaling `1 / (1 - p)` with
 *               measured per-parent cosine fidelity checks (`non_finite == 0`).
 *            3. `dp-clip-and-noise` — Per-example L2 gradient clipping onto the
 *               hypersphere of radius `C` + Box-Muller OS-CSPRNG Gaussian noise
 *               `N(0, (sigma * C)^2 I)` + live Rényi-DP accountant sweeping integer
 *               orders `alpha` (`dp.rs`: Mironov-Talwar-Zhang 2019 & Balle et al. 2020).
 *            4. `byzantine-krum-agg` — Local robust `.nxu` LoRA effective-delta
 *               aggregation (`aggregate.rs`): 1-update-per-key Sybil dampening,
 *               per-target median-norm clipping, FLTrust cosine gating, and
 *               Multi-Krum nearest-neighbor distance scoring rejecting poisoned
 *               Byzantine updates before rank-r subspace re-factoring.
 *
 * Inputs:  User-controlled parameters clamped by LabPlayer (`sigma`, `byzF`,
 *          `tiesDensity`) and `mode` allow-listed from the 4 modes.
 * Outputs: Pure deterministic simulation snapshots, Three.js scene graph inside
 *          `ctx.root`, projected DOM labels via `ctx.label()`, and structured
 *          side-panel telemetry (params/limits, cosine fidelity, (eps, delta), Krum scores).
 *
 * Trust boundaries: All inputs originate from local UI controls inside the
 *          same-origin browser page. Zero network calls, zero dynamic evaluation,
 *          zero HTML injection.
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'`, CWE-79 (XSS) & CWE-829:
 *     all text renders via LabPlayer `textContent` APIs; never `innerHTML`,
 *     never inline styles, fixed same-origin module imports only.
 *   - CWE-20 (Input Validation) & CWE-400 (Bounded Compute): all parameters are
 *     clamped and RDP/Krum loops are strictly bounded.
 *   - Determinism (NIST SSDF PW.8): zero `Math.random()` usage; simulation uses
 *     fixed deterministic vectors (production DP noise uses `ring::SystemRandom`).
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  'net2net-growth': {
    name: '1 · Net2Net Growth, Depth & MoE Upcycling',
    subtitle: 'grow_native.rs · GrowthLimits fail-closed caps (params / GiB / 10 GiB free)',
  },
  'slerp-ties-fusion': {
    name: '2 · SLERP / TIES / DARE Layer Fusion',
    subtitle: 'fuse_native.rs · 2..=8 models · measured cosine & zero non-finite gate',
  },
  'dp-clip-and-noise': {
    name: '3 · (ε, δ)-DP Clipping Hypersphere & RDP',
    subtitle: 'dp.rs · L2 clip ball C · OS-CSPRNG Gaussian · Balle 2020 RDP accountant',
  },
  'byzantine-krum-agg': {
    name: '4 · Byzantine Multi-Krum & FLTrust Aggregation',
    subtitle: 'aggregate.rs · Sybil cap · median clip · FLTrust · Multi-Krum rejection',
  },
};

/* ---------- Exact Rényi-DP helper mirroring crates/nexus-runtime/src/dp.rs ---------- */

function logAdd(a, b) {
  const lo = Math.min(a, b);
  const hi = Math.max(a, b);
  if (lo === -Infinity) return hi;
  return Math.log1p(Math.exp(lo - hi)) + hi;
}

function logComb(n, k) {
  const kk = Math.min(k, n - k);
  let sum = 0;
  for (let i = 1; i <= kk; i++) sum += Math.log((n - kk + i) / i);
  return sum;
}

/** Poisson-sampled Gaussian RDP at integer order alpha (Mironov, Talwar, Zhang 2019). */
function rdpStep(q, sigma, alpha) {
  if (q <= 0) return 0;
  if (q >= 1) return alpha / (2 * sigma * sigma);
  const lq = Math.log(q);
  const l1q = Math.log1p(-q);
  let logA = -Infinity;
  for (let i = 0; i <= alpha; i++) {
    const coef = logComb(alpha, i) + i * lq + (alpha - i) * l1q;
    const s = coef + (i * i - i) / (2 * sigma * sigma);
    logA = logAdd(logA, s);
  }
  return logA / (alpha - 1);
}

/** Balle et al. (2020) Theorem 21 RDP -> (eps, bestOrder) over integer orders 2..=64. */
function computeDpEpsilon(q, sigma, steps, delta) {
  let bestEps = Infinity;
  let bestAlpha = 2;
  for (let a = 2; a <= 64; a++) {
    const r = rdpStep(q, sigma, a) * steps;
    let eps;
    if (r < 0 || delta * delta + Math.expm1(-r) > 0) {
      eps = 0;
    } else {
      eps = r + Math.log1p(-1 / a) - Math.log(delta * a) / (a - 1);
    }
    if (eps < bestEps) {
      bestEps = eps;
      bestAlpha = a;
    }
  }
  return { epsilon: Math.max(0, bestEps), bestAlpha };
}

/* ---------- Deterministic Multi-Krum & FLTrust math mirroring aggregate.rs ---------- */

function computeKrumRound(byzF) {
  // 8 unique peer signing keys (plus 1 duplicate Sybil key dropped up front).
  // 2D/3D projected effective delta coordinates representing (alpha/r) * B * A.
  const honestBase = [
    { id: 'peer-01', pos: [1.05, 0.92, 0.40], byz: false, sybilDup: false },
    { id: 'peer-02', pos: [0.94, 1.08, 0.25], byz: false, sybilDup: false },
    { id: 'peer-03', pos: [1.12, 0.85, 0.55], byz: false, sybilDup: false },
    { id: 'peer-04', pos: [0.88, 1.02, 0.32], byz: false, sybilDup: false },
    { id: 'peer-05', pos: [1.01, 0.96, 0.48], byz: false, sybilDup: false },
    { id: 'peer-06', pos: [0.97, 0.89, 0.38], byz: false, sybilDup: false },
  ];
  const poisonPool = [
    { id: 'byz-A', pos: [-2.60, -2.10, 1.80], byz: true, sybilDup: false },
    { id: 'byz-B', pos: [-2.40, 2.30, -1.90], byz: true, sybilDup: false },
    { id: 'byz-C', pos: [2.85, -2.45, -1.55], byz: true, sybilDup: false },
  ];
  const peers = [
    ...honestBase.slice(0, 8 - byzF),
    ...poisonPool.slice(0, byzF),
  ];
  const refDir = [1.0, 1.0, 0.4];
  const normOf = (v) => Math.hypot(v[0], v[1], v[2]);
  const refNorm = normOf(refDir);

  // Median norm clipping.
  const norms = peers.map((p) => normOf(p.pos));
  const sortedNorms = [...norms].sort((a, b) => a - b);
  const medNorm = sortedNorms[Math.floor(sortedNorms.length / 2)];

  const clipped = peers.map((p, idx) => {
    const n = norms[idx];
    const scale = n > medNorm ? medNorm / n : 1.0;
    const cpos = [p.pos[0] * scale, p.pos[1] * scale, p.pos[2] * scale];
    const dot = cpos[0] * refDir[0] + cpos[1] * refDir[1] + cpos[2] * refDir[2];
    const cosRef = dot / Math.max(1e-9, normOf(cpos) * refNorm);
    const flTrustW = Math.max(0, cosRef);
    return {
      ...p,
      origNorm: n,
      wasClipped: n > medNorm,
      clippedPos: cpos,
      cosRef,
      flTrustW,
      krumScore: 0,
      selected: false,
    };
  });

  // Multi-Krum score: sum of squared distances to n - f - 2 nearest neighbors.
  const n = clipped.length;
  const kNeighbors = Math.max(1, n - byzF - 2);
  for (let i = 0; i < n; i++) {
    const dists = [];
    for (let j = 0; j < n; j++) {
      if (i === j) continue;
      const dx = clipped[i].clippedPos[0] - clipped[j].clippedPos[0];
      const dy = clipped[i].clippedPos[1] - clipped[j].clippedPos[1];
      const dz = clipped[i].clippedPos[2] - clipped[j].clippedPos[2];
      dists.push(dx * dx + dy * dy + dz * dz);
    }
    dists.sort((a, b) => a - b);
    clipped[i].krumScore = dists.slice(0, kNeighbors).reduce((a, b) => a + b, 0);
  }

  // Select n - f lowest-score updates that also pass FLTrust cosine > 0.
  const keepCount = Math.max(1, n - byzF);
  const ranked = [...clipped].sort((a, b) => a.krumScore - b.krumScore);
  const keepIds = new Set(ranked.slice(0, keepCount).filter((x) => x.flTrustW > 0).map((x) => x.id));
  for (const p of clipped) p.selected = keepIds.has(p.id);

  // Compute robust centroid of selected updates.
  let cx = 0; let cy = 0; let cz = 0; let wSum = 0;
  for (const p of clipped) {
    if (p.selected) {
      cx += p.clippedPos[0] * p.flTrustW;
      cy += p.clippedPos[1] * p.flTrustW;
      cz += p.clippedPos[2] * p.flTrustW;
      wSum += p.flTrustW;
    }
  }
  const centroid = wSum > 0 ? [cx / wSum, cy / wSum, cz / wSum] : [0, 0, 0];
  return { peers: clipped, medNorm, kNeighbors, keepCount, centroid };
}

/**
 * Deterministic discrete-time simulation across all 4 modes.
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp slider parameters (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(MODES, rawMode) ? rawMode : 'net2net-growth';
  const sigma = clamp(Number(rawParams.sigma ?? 1.25), 0.5, 4.0);
  const byzF = clamp(Math.round(rawParams.byzF ?? 2), 1, 3);
  const tiesDensity = clamp(Number(rawParams.tiesDensity ?? 0.5), 0.2, 0.9);

  const steps = [];
  const log = [];

  if (mode === 'net2net-growth') {
    const capParamsB = 70.0;
    const capStorageGiB = 50.0;
    const minFreeGiB = 10.0;

    const stages = [
      {
        stage: 0,
        method: 'base',
        paramsB: 7.2,
        storageGiB: 4.5,
        freeDiskGiB: 82.0,
        layers: 32,
        widthScale: 1.0,
        experts: 1,
        blocked: false,
        title: 'Base Checkpoint (7.2B Q4_K_M · 32 Layers)',
        text: 'Starting from a verified 7.2B GGUF checkpoint. GrowthLimits enforces max_parameters <= 70.0B, max_storage_bytes <= 50.0 GiB, and min_free_disk_bytes >= 10.0 GiB before a single byte is written.',
        logText: 'Base 7.2B verified (4.5 GiB); GrowthLimits armed (<=70B, <=50 GiB, >=10 GiB free)',
        logCls: 'hot',
      },
      {
        stage: 1,
        method: 'widen',
        paramsB: 13.8,
        storageGiB: 8.6,
        freeDiskGiB: 73.4,
        layers: 32,
        widthScale: 2.0,
        experts: 1,
        blocked: false,
        title: 'Net2Net Function-Preserving FFN Widening (GrowMethod::Widen)',
        text: 'Each layer FFN concatenates neurons from m=2 sources and scales down_proj quantization block scales by w_s = 1/2 byte-for-byte without dequant/requant round-trips, computing exactly sum_s w_s * FFN_s(x) = FFN(x).',
        logText: 'Widen 7.2B -> 13.8B (w=0.5 block-scale exact; 0 dequant round-trips)',
        logCls: 'good',
      },
      {
        stage: 2,
        method: 'depth',
        paramsB: 21.4,
        storageGiB: 13.4,
        freeDiskGiB: 60.0,
        layers: 48,
        widthScale: 2.0,
        experts: 1,
        blocked: false,
        title: 'SOLAR-Style Depth Up-Scaling (GrowMethod::Depth)',
        text: 'Passthrough layer segments [0..24) + [8..32) stack to 48 layers (MAX_DEPTH_SEGMENTS = 64, MAX_OUTPUT_LAYERS = 1024). Kinship check ensures unrelated bases are refused unless allow_unrelated is explicitly set.',
        logText: 'Depth stack 32 -> 48 layers (21.4B params, 13.4 GiB); kinship check PASS',
        logCls: 'good',
      },
      {
        stage: 3,
        method: 'moe',
        paramsB: 36.2,
        storageGiB: 22.8,
        freeDiskGiB: 37.2,
        layers: 48,
        widthScale: 2.0,
        experts: 4,
        blocked: false,
        title: 'Sparse Upcycling -> 36.2B 4-Expert MoE (GrowMethod::Moe)',
        text: 'Replaces dense FFNs with E=4 experts (top-k=2, MAX_EXPERTS=256) plus RouterInit::Tokens (cheap_embed unit-normalized prompt embeddings). Output streams to <out>.part via O_EXCL and hard-links atomically.',
        logText: 'MoE upcycle -> 36.2B (E=4, k=2, 22.8 GiB) atomic .part write committed',
        logCls: 'good',
      },
      {
        stage: 4,
        method: 'cap-refusal',
        paramsB: 671.0,
        storageGiB: 412.0,
        freeDiskGiB: 37.2,
        layers: 64,
        widthScale: 2.0,
        experts: 8,
        blocked: true,
        title: 'GrowthLimits Fail-Closed Refusal (671B Plan Exceeds 70B / 50 GiB Cap)',
        text: 'A 671B expansion plan (412 GiB) is checked BEFORE any write begins: GrowthLimits rejects it immediately with fixed path-free error codes (CWE-400) while preserving the 10.0 GiB free-disk floor.',
        logText: 'REFUSED 671B plan: exceeds max_parameters (70B) & max_storage (50 GiB); 0 bytes written',
        logCls: 'bad',
      },
    ];

    const makeSnap = (st) => snap({
      mode,
      sigma,
      byzF,
      tiesDensity,
      ...st,
      capParamsB,
      capStorageGiB,
      minFreeGiB,
      log: log.slice(-6),
    });

    const initial = makeSnap(stages[0]);
    for (const st of stages) {
      log.push({ text: st.logText, cls: st.logCls });
      steps.push({ title: st.title, text: st.text, dur: 2.1, snap: makeSnap(st) });
    }
    return { initial, steps };
  }

  if (mode === 'slerp-ties-fusion') {
    const t = tiesDensity; // reuse slider cleanly as SLERP t / TIES density!
    const omega = 0.92; // angle between parent A and parent B (radians)
    const wA = Math.sin((1 - t) * omega) / Math.sin(omega);
    const wB = Math.sin(t * omega) / Math.sin(omega);
    const cosToA = Math.cos(t * omega);
    const cosToB = Math.cos((1 - t) * omega);

    // 8 task-vector coordinates across 3 checkpoints for TIES Trim -> Elect -> Disjoint Merge.
    const rawDeltas = [
      [0.82, -0.14, 0.65, -0.78, 0.09, 0.54, -0.61, 0.18],
      [0.74, 0.68, -0.11, -0.71, 0.49, -0.19, -0.58, 0.62],
      [0.69, -0.52, 0.58, 0.15, 0.44, 0.61, -0.49, 0.55],
    ];
    const absThresh = (1 - t) * 0.72;
    const trimmed = rawDeltas.map((row) => row.map((v) => (Math.abs(v) >= absThresh ? v : 0)));
    const electedSign = Array.from({ length: 8 }, (_, j) => {
      const s = trimmed[0][j] + trimmed[1][j] + trimmed[2][j];
      return s >= 0 ? 1 : -1;
    });
    const merged = Array.from({ length: 8 }, (_, j) => {
      const aligned = [0, 1, 2].map((m) => trimmed[m][j]).filter((v) => v !== 0 && Math.sign(v) === electedSign[j]);
      return aligned.length ? aligned.reduce((a, b) => a + b, 0) / aligned.length : 0;
    });
    const dareDrop = clamp(1 - t, 0.1, 0.8);
    const dareScale = 1 / (1 - dareDrop);

    const stages = [
      {
        stage: 0,
        phase: 'slerp',
        title: `SLERP Great-Circle Interpolation (t = ${t.toFixed(1)}, Ω = ${omega.toFixed(2)} rad)`,
        text: `On two same-shape checkpoints (36B or 671B streamed one tensor at a time), SLERP preserves weight norm along the hypersphere arc: wA=${wA.toFixed(3)}, wB=${wB.toFixed(3)}, cos(M,A)=${cosToA.toFixed(3)}, cos(M,B)=${cosToB.toFixed(3)}.`,
        logText: `SLERP(t=${t.toFixed(1)}): wA=${wA.toFixed(3)}, wB=${wB.toFixed(3)}, worst_cos=${Math.min(cosToA, cosToB).toFixed(3)}`,
        logCls: 'hot',
      },
      {
        stage: 1,
        phase: 'ties-trim',
        title: `TIES Step 1 · Trim Small Task Deltas (density = ${Math.round(t * 100)}%)`,
        text: `For up to MAX_FUSE_MODELS = 8 fine-tunes minus a shared base (τ_i = θ_i - θ_base), TIES zeros redundant coordinates below |τ| < ${absThresh.toFixed(2)} to eliminate interference noise.`,
        logText: `TIES Trim: kept top ${Math.round(t * 100)}% magnitude entries across 3 task vectors`,
        logCls: 'warn',
      },
      {
        stage: 2,
        phase: 'ties-elect',
        title: 'TIES Step 2 · Elect Majority Sign Vector γ_m = sgn(Σ τ_i)',
        text: 'Across each parameter coordinate j, models vote by signed magnitude to elect one consensus direction γ_m ∈ {-1, +1}, preventing destructive sign cancellation between specialized fine-tunes.',
        logText: `TIES Elect: γ_m = [${electedSign.map((s) => (s > 0 ? '+' : '-')).join('')}]`,
        logCls: 'hot',
      },
      {
        stage: 3,
        phase: 'ties-merge',
        title: 'TIES Step 3 · Disjoint Merge + DARE PCG64 Rescale 1/(1-p)',
        text: `Only trimmed weights matching γ_m are averaged per coordinate. In DARE mode, a deterministic NumPy-compatible PCG64 mask drops p=${dareDrop.toFixed(1)} and rescales survivors by ${dareScale.toFixed(2)}×.`,
        logText: `Disjoint merge done (DARE scale ${dareScale.toFixed(2)}×); FuseReport: non_finite = 0, SHA-256 bound`,
        logCls: 'good',
      },
    ];

    const makeSnap = (st) => snap({
      mode,
      sigma,
      byzF,
      tiesDensity: t,
      ...st,
      omega,
      wA,
      wB,
      cosToA,
      cosToB,
      dareDrop,
      dareScale,
      rawDeltas,
      trimmed,
      electedSign,
      merged,
      log: log.slice(-6),
    });

    const initial = makeSnap(stages[0]);
    for (const st of stages) {
      log.push({ text: st.logText, cls: st.logCls });
      steps.push({ title: st.title, text: st.text, dur: 2.1, snap: makeSnap(st) });
    }
    return { initial, steps };
  }

  if (mode === 'dp-clip-and-noise') {
    const clipC = 1.0;
    const q = 0.02; // Poisson sampling rate
    const delta = 1e-5;
    const rawGrads = [
      { id: 'ex-1', v: [2.35, 1.45, 0.85] },
      { id: 'ex-2', v: [-1.85, 1.90, -0.70] },
      { id: 'ex-3', v: [0.62, 0.44, 0.28] },
      { id: 'ex-4', v: [1.72, -1.38, 1.15] },
      { id: 'ex-5', v: [-0.48, 0.72, 0.31] },
      { id: 'ex-6', v: [1.55, 0.92, -1.60] },
    ];
    const clippedGrads = rawGrads.map((g) => {
      const n = Math.hypot(g.v[0], g.v[1], g.v[2]);
      const sc = Math.min(1, clipC / Math.max(1e-9, n));
      return {
        id: g.id,
        raw: g.v,
        rawNorm: n,
        clipped: [g.v[0] * sc, g.v[1] * sc, g.v[2] * sc],
        wasClipped: n > clipC,
      };
    });
    const avg = [0, 1, 2].map((ax) => clippedGrads.reduce((a, g) => a + g.clipped[ax], 0) / clippedGrads.length);
    const noiseStd = (sigma * clipC) / clippedGrads.length;
    // Fixed illustrative Box-Muller draw vector scaled by noiseStd (production uses ring::SystemRandom).
    const noiseVec = [0.64 * noiseStd * 3, -0.48 * noiseStd * 3, 0.52 * noiseStd * 3];
    const noisyAvg = [avg[0] + noiseVec[0], avg[1] + noiseVec[1], avg[2] + noiseVec[2]];

    const stepCounts = [1, 100, 500, 2000];
    const rdpAt = stepCounts.map((s) => ({ steps: s, ...computeDpEpsilon(q, sigma, s, delta) }));

    const stages = [
      {
        stage: 0,
        phase: 'raw',
        dpSteps: 1,
        eps: rdpAt[0].epsilon,
        bestAlpha: rdpAt[0].bestAlpha,
        title: `Per-Example Gradients Before L2 Clipping (C = ${clipC.toFixed(1)})`,
        text: 'Four outlier training examples exceed the L2 sensitivity radius C=1.0. Without per-example clipping, a single rare training record could dominate the update and leak private text.',
        logText: `4/6 per-example gradients exceed L2 ball C=${clipC.toFixed(1)} (max norm ${Math.max(...clippedGrads.map((g) => g.rawNorm)).toFixed(2)})`,
        logCls: 'warn',
      },
      {
        stage: 1,
        phase: 'clip',
        dpSteps: 100,
        eps: rdpAt[1].epsilon,
        bestAlpha: rdpAt[1].bestAlpha,
        title: 'L2 Hypersphere Projection: ḡ_i = g_i · min(1, C / ||g_i||₂)',
        text: 'Every per-example gradient outside radius C is radially projected onto the unit L2 hypersphere, strictly bounding any single example’s sensitivity to Δ₂ = C.',
        logText: `Clipped 4 outliers onto L2 sphere C=${clipC.toFixed(1)}; bounded L2 sensitivity Δ₂=${clipC.toFixed(1)}`,
        logCls: 'hot',
      },
      {
        stage: 2,
        phase: 'noise',
        dpSteps: 500,
        eps: rdpAt[2].epsilon,
        bestAlpha: rdpAt[2].bestAlpha,
        title: `OS-CSPRNG Box-Muller Gaussian Noise N(0, (σC/B)² I) · σ = ${sigma.toFixed(2)}`,
        text: `DpRng(SystemRandom) injects calibrated Gaussian noise (std = σC/B = ${noiseStd.toFixed(3)}) using OS entropy (never a predictable seed). RDP composition at 500 steps yields ε = ${rdpAt[2].epsilon.toFixed(2)} (α* = ${rdpAt[2].bestAlpha}).`,
        logText: `Gaussian noise injected (σ=${sigma.toFixed(2)}); 500 steps -> (ε=${rdpAt[2].epsilon.toFixed(2)}, δ=1e-5, α*=${rdpAt[2].bestAlpha})`,
        logCls: 'good',
      },
      {
        stage: 3,
        phase: 'accountant',
        dpSteps: 2000,
        eps: rdpAt[3].epsilon,
        bestAlpha: rdpAt[3].bestAlpha,
        title: `Composed Rényi-DP Budget (2,000 Steps -> ε = ${rdpAt[3].epsilon.toFixed(2)}, δ = 10⁻⁵)`,
        text: `epsilon_composed sums per-order RDP across repeated passive runs before applying Balle et al. (2020) Theorem 21 once, giving a much tighter privacy budget than naive basic composition.`,
        logText: `2,000 steps composed: ε=${rdpAt[3].epsilon.toFixed(2)}, δ=1e-5 (best order α*=${rdpAt[3].bestAlpha})`,
        logCls: rdpAt[3].epsilon <= 8.0 ? 'good' : 'warn',
      },
    ];

    const makeSnap = (st) => snap({
      mode,
      sigma,
      byzF,
      tiesDensity,
      ...st,
      clipC,
      q,
      delta,
      noiseStd,
      clippedGrads,
      avg,
      noisyAvg,
      rdpAt,
      log: log.slice(-6),
    });

    const initial = makeSnap(stages[0]);
    for (const st of stages) {
      log.push({ text: st.logText, cls: st.logCls });
      steps.push({ title: st.title, text: st.text, dur: 2.1, snap: makeSnap(st) });
    }
    return { initial, steps };
  }

  // Mode 4: `byzantine-krum-agg`
  const krum = computeKrumRound(byzF);
  const stages = [
    {
      stage: 0,
      phase: 'ingest',
      title: `Round Ingest · 8 Peers (${byzF} Poisoned Byzantine) + Sybil Dedup`,
      text: 'Each node receives signed .nxu LoRA updates locally (no central server). Sybil dampening keeps at most 1 update per signing key per round and expands/combines effective deltas (α/r)·B·A — never averaging A and B separately.',
      logText: `Ingested 8 unique peer keys (dropped 1 duplicate Sybil key); f=${byzF} suspected Byzantine`,
      logCls: 'hot',
    },
    {
      stage: 1,
      phase: 'clip-fltrust',
      title: `Median-Norm Clip (med=${krum.medNorm.toFixed(2)}) & FLTrust Cosine Gate`,
      text: 'Per-target Frobenius norms above the round median are clipped down, and FLTrust computes cos(Δ_i, Δ_ref) against the node’s own local reference gradient. Updates pointing opposite (cos <= 0) receive trust weight 0.',
      logText: `Clipped outliers to median norm ${krum.medNorm.toFixed(2)}; FLTrust zeroed opposing vectors`,
      logCls: 'warn',
    },
    {
      stage: 2,
      phase: 'krum-score',
      title: `Multi-Krum Nearest-Neighbor Scoring (n - f - 2 = ${krum.kNeighbors} neighbors)`,
      text: `Every peer update i is scored by squared distance to its ${krum.kNeighbors} closest neighbors. Honest peers cluster tightly (low score) while poisoned Byzantine vectors score orders of magnitude higher.`,
      logText: `Multi-Krum scored 8 peers over ${krum.kNeighbors} nearest neighbors -> isolated ${byzF} outliers`,
      logCls: 'hot',
    },
    {
      stage: 3,
      phase: 'refactor',
      title: `Robust Centroid & Rank-r Subspace Re-Factoring (POWER_ITERS = 12)`,
      text: `The ${krum.keepCount} lowest-score FLTrust-verified updates form the robust centroid, which is re-factored into rank-r LoRA (A, B) factors with measured relative error ||Δ - B·A||_F / ||Δ||_F before the held-out keep gate.`,
      logText: `Selected ${krum.keepCount}/8 honest updates; rejected ${byzF} Byzantine; rank-8 LoRA re-factored`,
      logCls: 'good',
    },
  ];

  const makeSnap = (st) => snap({
    mode,
    sigma,
    byzF,
    tiesDensity,
    ...st,
    ...krum,
    log: log.slice(-6),
  });

  const initial = makeSnap(stages[0]);
  for (const st of stages) {
    log.push({ text: st.logText, cls: st.logCls });
    steps.push({ title: st.title, text: st.text, dur: 2.1, snap: makeSnap(st) });
  }
  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

function build(ctx, _p, mode) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // --- Mode 1: Net2Net Growth Stack + MoE Expert Array + GrowthLimits Gate ---
  const growGroup = new THREE.Group();
  growGroup.visible = mode === 'net2net-growth';
  root.add(growGroup);

  const growLayers = [];
  for (let i = 0; i < 6; i++) {
    const blk = ctx.box(2.2, 0.58, 1.6, 'accent', { opacity: 0.8, emissive: 0.22 });
    blk.position.set(-1.6, -2.0 + i * 0.78, 0);
    growGroup.add(blk);
    growLayers.push(blk);
  }
  const expertPods = [];
  for (let e = 0; e < 4; e++) {
    const pod = ctx.box(0.85, 0.85, 0.85, 'violet', { opacity: 0.82, emissive: 0.35 });
    pod.position.set(1.5 + (e % 2) * 1.25, -0.6 + Math.floor(e / 2) * 1.35, 0);
    growGroup.add(pod);
    expertPods.push(pod);
  }
  const capWall = ctx.box(0.24, 5.2, 3.2, 'red', { opacity: 0.38, edgeColor: 'red', edgeOpacity: 0.9 });
  capWall.position.set(4.5, 0.1, 0);
  growGroup.add(capWall);

  // --- Mode 2: SLERP Hypersphere Arc + TIES Coordinate Bars ---
  const fuseGroup = new THREE.Group();
  fuseGroup.visible = mode === 'slerp-ties-fusion';
  root.add(fuseGroup);

  const sphereWire = new THREE.Mesh(
    new THREE.SphereGeometry(2.35, 18, 12),
    ctx.mat('cyan', { opacity: 0.25, wire: true }),
  );
  sphereWire.position.set(-3.0, 0.2, 0);
  const vecA = ctx.line([[-3.0, 0.2, 0], [-3.0 + 2.35, 0.2, 0]], 'accent', 0.95);
  const vecB = ctx.line([[-3.0, 0.2, 0], [-3.0 + 2.35 * Math.cos(0.92), 0.2 + 2.35 * Math.sin(0.92), 0]], 'violet', 0.95);
  const slerpOrb = new THREE.Mesh(new THREE.OctahedronGeometry(0.32, 0), ctx.mat('green', { emissive: 0.5 }));
  fuseGroup.add(sphereWire, vecA, vecB, slerpOrb);

  const tiesBars = [];
  for (let j = 0; j < 8; j++) {
    const b = ctx.box(0.45, 1.0, 0.45, 'accent', { opacity: 0.82, emissive: 0.25 });
    b.position.set(0.6 + j * 0.65, 0.2, 0);
    fuseGroup.add(b);
    tiesBars.push(b);
  }
  const zeroPlane = ctx.box(5.6, 0.05, 1.4, 'muted', { opacity: 0.5, edges: false });
  zeroPlane.position.set(2.85, 0.2, 0);
  fuseGroup.add(zeroPlane);

  // --- Mode 3: DP L2 Hypersphere & Clipped Gradient Orbs + Gaussian Halo ---
  const dpGroup = new THREE.Group();
  dpGroup.visible = mode === 'dp-clip-and-noise';
  root.add(dpGroup);

  const clipSphere = new THREE.Mesh(
    new THREE.SphereGeometry(2.1, 22, 16),
    ctx.mat('cyan', { opacity: 0.24, wire: true }),
  );
  const noiseHalo = new THREE.Mesh(
    new THREE.SphereGeometry(0.9, 18, 14),
    ctx.mat('amber', { opacity: 0.28, emissive: 0.3 }),
  );
  const avgOrb = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.35, 0),
    ctx.mat('green', { emissive: 0.55 }),
  );
  dpGroup.add(clipSphere, noiseHalo, avgOrb);

  const gradOrbs = [];
  for (let i = 0; i < 6; i++) {
    const orb = new THREE.Mesh(new THREE.SphereGeometry(0.24, 14, 10), ctx.mat('accent', { emissive: 0.35 }));
    dpGroup.add(orb);
    gradOrbs.push(orb);
  }

  // --- Mode 4: Byzantine Multi-Krum Peer Constellation ---
  const krumGroup = new THREE.Group();
  krumGroup.visible = mode === 'byzantine-krum-agg';
  root.add(krumGroup);

  const medRing = new THREE.Mesh(
    new THREE.TorusGeometry(2.35, 0.05, 10, 48),
    ctx.mat('cyan', { opacity: 0.65, emissive: 0.3 }),
  );
  medRing.rotation.x = Math.PI * 0.35;
  const centroidOrb = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 0), ctx.mat('green', { emissive: 0.55 }));
  krumGroup.add(medRing, centroidOrb);

  const peerOrbs = [];
  for (let i = 0; i < 8; i++) {
    const orb = new THREE.Mesh(new THREE.SphereGeometry(0.32, 14, 10), ctx.mat('accent', { emissive: 0.35 }));
    krumGroup.add(orb);
    peerOrbs.push(orb);
  }

  return {
    root,
    growGroup,
    growLayers,
    expertPods,
    capWall,
    fuseGroup,
    sphereWire,
    slerpOrb,
    tiesBars,
    dpGroup,
    clipSphere,
    noiseHalo,
    avgOrb,
    gradOrbs,
    krumGroup,
    medRing,
    centroidOrb,
    peerOrbs,
  };
}

function draw(view, from, to, k, ctx) {
  view.growGroup.visible = to.mode === 'net2net-growth';
  view.fuseGroup.visible = to.mode === 'slerp-ties-fusion';
  view.dpGroup.visible = to.mode === 'dp-clip-and-noise';
  view.krumGroup.visible = to.mode === 'byzantine-krum-agg';

  const clear = [
    'grow-blk', 'grow-moe', 'grow-cap',
    'fuse-slerp', 'fuse-ties',
    'dp-sphere', 'dp-noise',
    'krum-cent', 'krum-ring',
  ];
  for (const key of clear) ctx.label(key).show(false);
  for (let i = 0; i < 8; i++) ctx.label(`peer-${i}`).show(false);

  if (to.mode === 'net2net-growth') {
    const wScale = lerp(from.widthScale ?? 1, to.widthScale ?? 1, k);
    const visLayers = to.layers >= 48 ? 6 : 4;
    for (let i = 0; i < view.growLayers.length; i++) {
      const m = view.growLayers[i];
      m.visible = i < visLayers;
      m.scale.set(wScale, 1, 1);
      ctx.paint(m, to.blocked ? 'red' : i >= 4 ? 'cyan' : wScale > 1.3 ? 'green' : 'accent', { opacity: 0.84, emissive: 0.25 });
    }
    const showExperts = to.experts > 1;
    for (let e = 0; e < view.expertPods.length; e++) {
      const pod = view.expertPods[e];
      pod.visible = showExperts;
      pod.rotation.y = k * Math.PI + e * 0.6;
      ctx.paint(pod, to.blocked ? 'red' : 'violet', { opacity: 0.85, emissive: 0.38 });
    }
    ctx.paint(view.capWall, to.blocked ? 'red' : 'amber', { opacity: to.blocked ? 0.72 : 0.26, emissive: to.blocked ? 0.5 : 0.1 });
    ctx.label('grow-blk').set(`${to.paramsB.toFixed(1)}B Params · ${to.layers}L`, `FFN width ${wScale.toFixed(1)}×`, to.blocked ? 'bad' : 'hot').at(-1.6, 2.75, 0).show();
    if (showExperts) ctx.label('grow-moe').set(`MoE E=${to.experts} Experts`, 'RouterInit::Tokens', to.blocked ? 'bad' : 'packet').at(2.1, 1.95, 0).show();
    ctx.label('grow-cap').set('GrowthLimits Gate', to.blocked ? 'REFUSED (671B > 70B)' : `<=70B · <=50 GiB · >=10 GiB free`, to.blocked ? 'bad' : 'warn').at(4.5, 3.05, 0).show();
    ctx.label('hdr').set('Net2Net Width/Depth Growth & MoE Sparse Upcycling', `${to.storageGiB.toFixed(1)} GiB · free disk ${to.freeDiskGiB.toFixed(1)} GiB`, 'title').at(0, 3.9, 0).show();
    return;
  }

  if (to.mode === 'slerp-ties-fusion') {
    const ang = to.tiesDensity * to.omega;
    const rad = 2.35;
    view.slerpOrb.position.set(-3.0 + rad * Math.cos(ang * k), 0.2 + rad * Math.sin(ang * k), 0);
    view.slerpOrb.rotation.y = k * Math.PI * 1.5;
    view.sphereWire.rotation.y = k * 0.4 + (to.stage || 0) * 0.3;

    const vals = to.phase === 'slerp'
      ? to.rawDeltas[0]
      : to.phase === 'ties-trim'
        ? to.trimmed[0]
        : to.phase === 'ties-elect'
          ? to.electedSign.map((s) => s * 0.65)
          : to.merged;

    for (let j = 0; j < 8; j++) {
      const b = view.tiesBars[j];
      const v = vals[j] || 0;
      const h = Math.max(0.08, Math.abs(v) * 2.4 * lerp(0.3, 1, k));
      b.scale.set(1, h, 1);
      b.position.y = 0.2 + (v >= 0 ? h * 0.5 : -h * 0.5);
      const col = Math.abs(v) < 0.01 ? 'surface-2' : to.phase === 'ties-merge' ? 'green' : v >= 0 ? 'cyan' : 'amber';
      ctx.paint(b, col, { opacity: Math.abs(v) < 0.01 ? 0.25 : 0.85, emissive: 0.25 });
    }
    ctx.label('fuse-slerp').set(`SLERP Arc (t=${to.tiesDensity.toFixed(1)})`, `cosA=${to.cosToA.toFixed(3)} · cosB=${to.cosToB.toFixed(3)}`, 'good').at(-3.0, 3.1, 0).show();
    ctx.label('fuse-ties').set(`TIES / DARE (${to.phase})`, `density=${Math.round(to.tiesDensity * 100)}% · DARE ${to.dareScale.toFixed(2)}×`, 'hot').at(2.85, 2.55, 0).show();
    ctx.label('hdr').set('Multi-Model SLERP, TIES & DARE Weight Fusion', `non_finite = 0 · streaming 1 tensor resident`, 'title').at(0, 3.9, 0).show();
    return;
  }

  if (to.mode === 'dp-clip-and-noise') {
    const scale = 2.1; // radius C=1.0 maps to 2.1 world units
    view.clipSphere.rotation.y = k * 0.5 + (to.stage || 0) * 0.4;
    const isClipped = to.stage >= 1;
    const showNoise = to.stage >= 2;

    for (let i = 0; i < view.gradOrbs.length; i++) {
      const g = to.clippedGrads[i];
      const orb = view.gradOrbs[i];
      const v0 = from.stage >= 1 ? g.clipped : g.raw;
      const v1 = isClipped ? g.clipped : g.raw;
      orb.position.set(
        lerp(v0[0], v1[0], k) * scale,
        lerp(v0[1], v1[1], k) * scale,
        lerp(v0[2], v1[2], k) * scale,
      );
      ctx.paint(orb, g.wasClipped ? (isClipped ? 'amber' : 'red') : 'green', { opacity: 0.9, emissive: 0.4 });
    }

    const a0 = from.stage >= 2 ? from.noisyAvg : from.avg;
    const a1 = showNoise ? to.noisyAvg : to.avg;
    view.avgOrb.position.set(
      lerp(a0[0], a1[0], k) * scale,
      lerp(a0[1], a1[1], k) * scale,
      lerp(a0[2], a1[2], k) * scale,
    );
    view.avgOrb.rotation.y = k * Math.PI * 2;
    view.noiseHalo.visible = showNoise;
    view.noiseHalo.position.copy(view.avgOrb.position);
    const haloRad = clamp(0.45 + to.sigma * 0.42, 0.6, 2.2) * lerp(0.4, 1, k);
    view.noiseHalo.scale.setScalar(haloRad);

    ctx.label('dp-sphere').set(`L2 Clip Sphere (C = ${to.clipC.toFixed(1)})`, isClipped ? 'Outliers projected to ||g|| <= C' : '4 unclipped outliers', isClipped ? 'good' : 'warn').at(0, 2.7, 0).show();
    if (showNoise) {
      ctx.label('dp-noise').set(`OS-CSPRNG Noise (σ=${to.sigma.toFixed(2)})`, `ε=${to.eps.toFixed(2)}, δ=1e-5, α*=${to.bestAlpha}`, 'hot').at(view.avgOrb.position.x, view.avgOrb.position.y + 1.15, view.avgOrb.position.z).show();
    }
    ctx.label('hdr').set('(ε, δ)-Differential Privacy & Rényi-DP Accountant', `steps=${to.dpSteps} · q=${to.q} · ε=${to.eps.toFixed(2)}`, 'title').at(0, 3.85, 0).show();
    return;
  }

  // Mode 4: `byzantine-krum-agg`
  const scale = 1.6;
  view.medRing.rotation.z = k * 0.6;
  const peers = to.peers || [];
  const clipped = to.stage >= 1;
  const scored = to.stage >= 2;
  for (let i = 0; i < view.peerOrbs.length; i++) {
    const p = peers[i];
    const orb = view.peerOrbs[i];
    if (!p) { orb.visible = false; continue; }
    orb.visible = true;
    const p0 = from.stage >= 1 ? p.clippedPos : p.pos;
    const p1 = clipped ? p.clippedPos : p.pos;
    orb.position.set(lerp(p0[0], p1[0], k) * scale, lerp(p0[1], p1[1], k) * scale, lerp(p0[2], p1[2], k) * scale);
    const col = scored ? (p.selected ? 'green' : 'red') : (p.byz ? 'amber' : 'accent');
    ctx.paint(orb, col, { opacity: scored && !p.selected ? 0.55 : 0.92, emissive: p.selected ? 0.42 : 0.3 });
    const sub = scored ? `s=${p.krumScore.toFixed(1)} · ${p.selected ? 'KEEP' : 'REJECT'}` : `cos=${p.cosRef.toFixed(2)}`;
    ctx.label(`peer-${i}`).set(p.id, sub, scored ? (p.selected ? 'good' : 'bad') : (p.byz ? 'warn' : 'plain')).at(orb.position.x, orb.position.y + 0.52, orb.position.z).show();
  }

  view.centroidOrb.visible = to.stage >= 3;
  view.centroidOrb.position.set(to.centroid[0] * scale, to.centroid[1] * scale, to.centroid[2] * scale);
  view.centroidOrb.rotation.y = k * Math.PI * 2;
  if (view.centroidOrb.visible) {
    ctx.label('krum-cent').set('Robust LoRA Centroid', `rank-8 · ${to.keepCount}/8 honest kept`, 'good').at(view.centroidOrb.position.x, view.centroidOrb.position.y - 0.72, view.centroidOrb.position.z).show();
  }
  ctx.label('krum-ring').set(`Median-Norm Clip Ball (r=${to.medNorm.toFixed(2)})`, '1 key / round · FLTrust cos > 0', 'plain').at(-3.2, 2.7, 0).show();
  ctx.label('hdr').set('Byzantine-Resilient Multi-Krum & FLTrust Aggregation', `n=8 · f=${to.byzF} rejected · n-f-2=${to.kNeighbors} neighbors`, 'title').at(0, 3.85, 0).show();
}

function panel(to) {
  if (to.mode === 'net2net-growth') {
    return [
      {
        title: 'GrowNative & GrowthLimits Telemetry',
        kv: [
          ['growth method', to.method, to.blocked ? 'bad' : 'hot'],
          ['parameters / cap', `${to.paramsB.toFixed(1)}B / ${to.capParamsB.toFixed(0)}B`, to.paramsB > to.capParamsB ? 'bad' : 'good'],
          ['storage / cap', `${to.storageGiB.toFixed(1)} GiB / ${to.capStorageGiB.toFixed(0)} GiB`, to.storageGiB > to.capStorageGiB ? 'bad' : 'good'],
          ['free disk / floor', `${to.freeDiskGiB.toFixed(1)} GiB / >= ${to.minFreeGiB.toFixed(0)} GiB`, 'good'],
          ['architecture shape', `${to.layers}L · ${to.widthScale.toFixed(1)}× FFN · E=${to.experts}`],
        ],
      },
      {
        title: 'Parameter Budget Meter',
        meter: {
          label: 'Parameters vs GrowthLimits cap',
          total: to.capParamsB,
          parts: [{ value: Math.min(to.paramsB, to.capParamsB), cls: to.blocked ? 'over' : 'ok' }],
          left: `${to.paramsB.toFixed(1)}B planned`,
          right: `Cap ${to.capParamsB.toFixed(0)}B`,
        },
      },
      {
        title: 'Growth Trace',
        log: to.log,
      },
      {
        title: 'Function-Preserving Growth Laws',
        formula: [
          'Net2Net Widen:  FFN_new(x) = Σ_s w_s · FFN_s(x)   (w_s = 1/m)',
          'Block-scale:    scale_out = f16(w_s · scale_in)   (0 dequant)',
          'GrowthLimits:   params <= P_max && bytes <= S_max && free >= 10 GiB',
        ].join('\n'),
      },
    ];
  }

  if (to.mode === 'slerp-ties-fusion') {
    return [
      {
        title: 'FuseNative Telemetry (2..=8 Models)',
        kv: [
          ['active stage', to.phase, 'hot'],
          ['SLERP t / density', `${to.tiesDensity.toFixed(1)} (${Math.round(to.tiesDensity * 100)}%)`],
          ['SLERP weights (wA, wB)', `${to.wA.toFixed(3)}, ${to.wB.toFixed(3)}`],
          ['mean cosine (A / B)', `${to.cosToA.toFixed(3)} / ${to.cosToB.toFixed(3)}`, 'good'],
          ['DARE drop / rescale', `p=${to.dareDrop.toFixed(1)} -> ${to.dareScale.toFixed(2)}×`],
          ['non-finite gate', '0 NaN / Inf (PASS)', 'good'],
        ],
      },
      {
        title: 'TIES Sign & Disjoint Merge Vector',
        table: {
          head: ['coord', 'τ_0', 'sign γ_m', 'merged'],
          rows: to.merged.map((v, j) => ({
            cells: [`c${j}`, to.rawDeltas[0][j].toFixed(2), to.electedSign[j] > 0 ? '+1' : '-1', v.toFixed(2)],
            cls: Math.abs(v) > 0.01 ? 'good' : 'dim',
          })),
        },
      },
      {
        title: 'Fusion Equations',
        formula: [
          'SLERP:  [sin((1-t)Ω)/sin Ω]·v0 + [sin(tΩ)/sin Ω]·v1',
          'TIES:   τ_i = θ_i - θ_base -> Trim -> γ_m = sgn(Σ τ_i) -> Avg',
          'DARE:   τ̃ = (m ⊙ τ) / (1 - p),  m ~ Bernoulli(1 - p) [PCG64]',
        ].join('\n'),
      },
    ];
  }

  if (to.mode === 'dp-clip-and-noise') {
    return [
      {
        title: 'DP-SGD & Rényi-DP Accountant',
        kv: [
          ['noise multiplier σ', `${to.sigma.toFixed(2)} (range 0.3..=20)`, 'hot'],
          ['L2 clip norm C', `${to.clipC.toFixed(1)} (delta = 1e-5)`],
          ['sampling rate q', `${to.q} (Poisson OS-CSPRNG)`],
          ['steps / best order α*', `${to.dpSteps} steps / α* = ${to.bestAlpha}`],
          ['privacy budget ε', `${to.eps.toFixed(2)}`, to.eps <= 8 ? 'good' : 'warn'],
        ],
      },
      {
        title: 'RDP Budget Curve (δ = 10⁻⁵)',
        table: {
          head: ['steps', 'ε', 'best α*', 'status'],
          rows: (to.rdpAt || []).map((r) => ({
            cells: [String(r.steps), r.epsilon.toFixed(2), String(r.bestAlpha), r.epsilon <= 8 ? 'tight' : 'elevated'],
            cls: r.steps === to.dpSteps ? 'hot' : r.epsilon <= 8 ? 'good' : 'warn',
          })),
        },
      },
      {
        title: 'DP-SGD & Balle (2020) Equations',
        formula: [
          'Clip:   ḡ_i = g_i · min(1, C / ||g_i||₂)',
          'Noise:  g̃ = (1/B)[ Σ ḡ_i + N(0, σ² C² I) ]   (SystemRandom)',
          'RDP->ε: ε = min_{α∈2..256} [T·ρ(α) + ln(1-1/α) - ln(δα)/(α-1)]',
        ].join('\n'),
      },
    ];
  }

  // Mode 4: `byzantine-krum-agg`
  return [
    {
      title: 'Robust Aggregation Telemetry (NT-04)',
      kv: [
        ['method', `Method::MultiKrum { f: ${to.byzF} }`, 'hot'],
        ['median clip norm', to.medNorm.toFixed(3)],
        ['neighbors (n - f - 2)', String(to.kNeighbors)],
        ['selected / total peers', `${to.keepCount} / ${(to.peers || []).length} (rejected ${to.byzF} Byz)`, 'good'],
        ['re-factoring', 'rank-8 subspace SVD (POWER_ITERS = 12)'],
      ],
    },
    {
      title: 'Peer Contribution & Krum Scores',
      table: {
        head: ['peer', 'cos_ref', 'krum s(i)', 'verdict'],
        rows: (to.peers || []).map((p) => ({
          cells: [p.id, p.cosRef.toFixed(2), p.krumScore.toFixed(2), p.selected ? 'KEEP' : 'REJECT'],
          cls: p.selected ? 'good' : 'bad',
        })),
      },
    },
    {
      title: 'Byzantine Defense Formulas',
      formula: [
        'Effective LoRA: Δ_i = (α / r) · B_i · A_i',
        'FLTrust weight: w_i = max(0, cos(Δ_i, Δ_ref))',
        'Multi-Krum:     s(i) = Σ_{j ∈ N_{n-f-2}(i)} ||Δ_i - Δ_j||_F²',
      ].join('\n'),
    },
  ];
}

export default {
  title: 'Model Growth (Net2Net/MoE), SLERP/TIES Fusion, DP-SGD & Multi-Krum',
  camera: { pos: [0.5, 4.1, 13.4], target: [0.2, 0.2, 0], fov: 39 },
  legend: [
    ['green', 'Preserved / Honest kept / Tight DP'],
    ['cyan', 'Depth stack / Clip sphere / Median ball'],
    ['violet', 'MoE experts / Parent B'],
    ['amber', 'Clipped outlier / TIES trim / Noise halo'],
    ['red', 'GrowthLimits refusal / Byzantine rejected'],
  ],
  modes: {
    label: 'Weight Evolution Stage',
    value: 'net2net-growth',
    options: [
      { id: 'net2net-growth', label: '1 · Net2Net Growth, Depth & MoE (grow_native.rs)' },
      { id: 'slerp-ties-fusion', label: '2 · SLERP / TIES / DARE Fusion (fuse_native.rs)' },
      { id: 'dp-clip-and-noise', label: '3 · (ε, δ)-DP Clipping & RDP Accountant (dp.rs)' },
      { id: 'byzantine-krum-agg', label: '4 · Byzantine Multi-Krum & FLTrust (aggregate.rs)' },
    ],
  },
  params: [
    { id: 'sigma', label: 'DP Noise σ', min: 0.5, max: 4.0, step: 0.25, value: 1.25 },
    { id: 'byzF', label: 'Byzantine Faults f', min: 1, max: 3, step: 1, value: 2 },
    { id: 'tiesDensity', label: 'SLERP t / TIES Density', min: 0.2, max: 0.9, step: 0.1, value: 0.5 },
  ],
  simulate,
  build,
  draw,
  panel,
};
