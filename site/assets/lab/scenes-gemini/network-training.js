/**
 * File: site/assets/lab/scenes-gemini/network-training.js
 * Purpose: Gemini 3D Visual Lab scene — Federated LoRA, Differential Privacy & Robust
 *          Aggregation. Renders a 3D hub-and-spoke peer training ring (`r = 7.4`)
 *          modeling NEXUS Engine's decentralized training pipeline (`lora_train.rs`,
 *          `dp.rs` NT-06, `aggregate.rs` NT-04, `nxu.rs`, `nxu_wire.rs`):
 *            1. Local low-rank LoRA updates `ΔW_i = (α / r) · B_i · A_i` at each peer.
 *            2. Per-update L2 norm clipping `ḡ_i = g_i / max(1, ‖g_i‖₂ / C)` against the
 *               concentric clipping boundary ring.
 *            3. Isotropic Gaussian DP-SGD noise injection `g̃_i = ḡ_i + 𝒩(0, σ² C² I)`
 *               (modeled from OS CSPRNG `ring::rand::SystemRandom`) with live Rényi-DP
 *               `(ε, δ)` privacy accounting (`dp.rs` orders `α ∈ 2..=256`).
 *            4. Fail-closed `.nxu` Ed25519 signature & base-digest verification.
 *            5. Byzantine-malicious outlier rejection via Multi-Krum (`f = 2`),
 *               Coordinate-Wise Median, or Trimmed Mean (`β = 20%`).
 *            6. Re-factorization to rank `r` and signed `.nxu` / compressed `.nxz`
 *               (`NXZ1` byte-plane DEFLATE) generation rollout broadcast.
 *
 * Inputs:  Aggregator mode (`krum` | `median` | `trimmed`) and clamped sliders
 *          (`clipC`, `sigma`, `rank`) provided by `LabPlayer` (`../core.js`).
 * Outputs: Pure simulation snapshots, 3D hub-and-spoke peer ring with LoRA factor slabs,
 *          oriented 3D gradient cones, DP noise halos, and rollout wave in `ctx.root`,
 *          plus angular-error, RDP ε, and wire-size meters in the side panel.
 *
 * Trust Boundaries:
 *   - Peer `.nxu` updates are fully untrusted and may be Byzantine or forged (`CWE-345`);
 *     every peer file passes signature, base-SHA-256, and norm-poisoning checks first.
 *   - UI sliders are range-checked and allow-listed prior to simulation (CWE-20).
 *
 * Security Controls:
 *   - CSP (`script-src 'self'`, `style-src 'self'`) & CWE-79: zero `innerHTML`, zero
 *     inline styles, zero network calls; all labels/tables via `LabPlayer` APIs.
 *   - Modeled cryptographic & privacy controls: Ed25519 signing, OS CSPRNG DP noise
 *     (never seeded PRNG in production — `dp.rs` uses `ring::rand::SystemRandom`; here
 *     `rng()` is strictly for deterministic educational visualization), CWE-409 `.nxz`
 *     decompression cap, and CWE-400 bounded 10-peer geometry & quantized material keys.
 *
 * Dependencies: ../core.js (Three.js r187 via vendored ES module and `LabPlayer` helpers).
 */

import { THREE, lerp, clamp, rng, bytes, snap } from '../core.js';

/** Ground-truth honest gradient direction in 3D visualization space. */
const TRUE_DIR = Object.freeze([0.86, 0.36, 0.36]);
const DELTA_TARGET = 1e-5;
const SAMPLING_Q = 0.02;
const DP_STEPS = 400;

/** 3D vector helpers. */
function norm3(v) { return Math.hypot(v[0], v[1], v[2]); }
function dot3(a, b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
function angleDeg(a, b) {
  const na = norm3(a);
  const nb = norm3(b);
  if (na < 1e-9 || nb < 1e-9) return 0;
  return (Math.acos(clamp(dot3(a, b) / (na * nb), -1, 1)) * 180) / Math.PI;
}

/**
 * Compute Rényi-DP privacy budget `ε` at target `δ = 1e-5` across integer orders α ∈ [2, 128]
 * using the subsampled Gaussian mechanism bound + Balle et al. (2020) conversion matching `dp.rs`.
 */
function computeRdpEpsilon(sigma, q = SAMPLING_Q, steps = DP_STEPS, delta = DELTA_TARGET) {
  const s = clamp(sigma, 0.3, 20.0);
  let bestEps = Infinity;
  let bestAlpha = 2;
  for (let alpha = 2; alpha <= 128; alpha++) {
    // Subsampled Gaussian upper-bound RDP per step (Mironov et al. 2019 regime q << 1)
    const rdpStep = (q * q * alpha) / (2 * s * s) * (1 + (2 * q * (alpha - 1)) / (3 * s * s));
    const rdpTotal = steps * rdpStep;
    const eps = rdpTotal + Math.log(1 / delta) / (alpha - 1);
    if (eps < bestEps) {
      bestEps = eps;
      bestAlpha = alpha;
    }
  }
  return { eps: bestEps, bestAlpha };
}

/** Build deterministic 10-peer cohort: 7 honest, 2 Byzantine outliers, 1 invalid signature. */
function makePeers() {
  const R = rng(42);
  const gauss = () => {
    const u = Math.max(1e-8, R());
    const v = R();
    return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
  };
  const peers = [];
  for (let i = 0; i < 7; i++) {
    const mag = 1.05 + R() * 0.95; // some exceed C so L2 clipping visibly engages
    peers.push({
      id: `peer-${i + 1}`,
      kind: 'honest',
      raw: [
        TRUE_DIR[0] * mag + gauss() * 0.16,
        TRUE_DIR[1] * mag + gauss() * 0.16,
        TRUE_DIR[2] * mag + gauss() * 0.16,
      ],
      noiseUnit: [gauss(), gauss(), gauss()],
    });
  }
  // 2 Byzantine peers attempting coordinated directional poisoning
  peers.push({
    id: 'byz-1',
    kind: 'byzantine',
    raw: [-2.45, -0.95, 1.85],
    noiseUnit: [0, 0, 0],
  });
  peers.push({
    id: 'byz-2',
    kind: 'byzantine',
    raw: [-2.15, 1.45, -1.65],
    noiseUnit: [0, 0, 0],
  });
  // 1 forged / bad Ed25519 signature peer dropped before aggregation
  peers.push({
    id: 'forged-1',
    kind: 'forged',
    raw: [1.8, -2.2, 0.9],
    noiseUnit: [0, 0, 0],
  });
  return peers;
}

/** Robust aggregators matching `crates/nexus-runtime/src/aggregate.rs`. */
function mean3(vecs) {
  if (!vecs.length) return [0, 0, 0];
  return [0, 1, 2].map((d) => vecs.reduce((a, v) => a + v[d], 0) / vecs.length);
}

function coordMedian3(vecs) {
  return [0, 1, 2].map((d) => {
    const s = vecs.map((v) => v[d]).sort((a, b) => a - b);
    const m = Math.floor(s.length / 2);
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
  });
}

function trimmedMean3(vecs, beta = 0.2) {
  const k = Math.max(1, Math.floor(beta * vecs.length));
  return [0, 1, 2].map((d) => {
    const s = vecs.map((v) => v[d]).sort((a, b) => a - b);
    const kept = s.slice(k, Math.max(k + 1, s.length - k));
    return kept.reduce((a, x) => a + x, 0) / kept.length;
  });
}

function multiKrum3(vecs, f = 2) {
  const n = vecs.length;
  const m = Math.max(1, n - f - 2);
  const scores = vecs.map((v, i) => {
    const dists = vecs
      .map((u, j) => (i === j ? Infinity : (v[0] - u[0]) ** 2 + (v[1] - u[1]) ** 2 + (v[2] - u[2]) ** 2))
      .sort((a, b) => a - b);
    return dists.slice(0, m).reduce((a, b) => a + b, 0);
  });
  const keepIdx = vecs
    .map((_, i) => i)
    .sort((a, b) => scores[a] - scores[b])
    .slice(0, Math.max(1, n - f));
  return { vec: mean3(keepIdx.map((i) => vecs[i])), keepIdx, scores };
}

/**
 * Run the deterministic Federated LoRA + DP-SGD + Robust Aggregation simulation.
 *
 * @param {object} p    Clamped slider params `{ clipC, sigma, rank }`.
 * @param {string} mode Allow-listed aggregator mode (`krum` | `median` | `trimmed`).
 * @returns {{ initial: object, steps: Array<object> }}
 *
 * Security: Allow-lists `mode` and clamps numerical bounds to `dp.rs` safe limits (CWE-20).
 */
function simulate(p, mode) {
  // SECURITY: strict allow-list for aggregator and clamping to dp.rs parameter bounds (CWE-20).
  const validAgg = new Set(['krum', 'median', 'trimmed']);
  const aggMode = validAgg.has(mode) ? mode : 'krum';
  const clipC = clamp(Number(p.clipC) || 1.25, 0.5, 3.0);
  const sigma = clamp(Number(p.sigma) || 1.1, 0.3, 3.0);
  const rank = clamp(Math.round(Number(p.rank) || 16), 4, 64);
  const alpha = rank * 2;

  const { eps, bestAlpha } = computeRdpEpsilon(sigma);

  // Realistic .nxu raw LoRA size vs .nxz byte-plane DEFLATE wire size for a 1.5B-class model
  const nxuBytes = rank * 28 * 4 * 2048 * 2; // rank * 28 layers * 4 targets * d_model * f16
  const nxzBytes = Math.round(nxuBytes * 0.42); // ~58% lossless reduction via stride-2 byte-plane DEFLATE

  const rawPeers = makePeers();
  const peers = rawPeers.map((pr, idx) => ({
    idx,
    id: pr.id,
    kind: pr.kind,
    raw: pr.raw,
    cur: pr.raw,
    noiseUnit: pr.noiseUnit,
    normRaw: norm3(pr.raw),
    clipped: false,
    status: 'local', // 'local' | 'refused' | 'clipped' | 'noised' | 'accepted' | 'quarantined'
    krumScore: 0,
  }));

  const state = {
    mode: aggMode,
    clipC,
    sigma,
    rank,
    alpha,
    eps,
    bestAlpha,
    nxuBytes,
    nxzBytes,
    stage: 0, // 0=init, 1=lora, 2=verify, 3=clip, 4=dp, 5=aggregate, 6=rollout
    naiveVec: null,
    robustVec: null,
    naiveErrDeg: 0,
    robustErrDeg: 0,
    peers: [],
    log: [],
  };

  const sync = () => {
    state.peers = peers.map((pr) => ({
      idx: pr.idx,
      id: pr.id,
      kind: pr.kind,
      cur: [...pr.cur],
      norm: norm3(pr.cur),
      clipped: pr.clipped,
      status: pr.status,
      krumScore: pr.krumScore,
    }));
  };

  sync();
  const initial = snap(state);
  const steps = [];
  const push = (title, text, dur = 2.3) => {
    sync();
    steps.push({ title, text, dur, snap: snap(state) });
  };

  // Step 1: Local low-rank LoRA updates ΔW = (α/r)·B·A
  state.stage = 1;
  state.log.push({ text: `Local LoRA rank r=${rank}, α=${alpha}: ΔW = (α/r)BA`, cls: 'hot' });
  push(
    `1. Local Low-Rank LoRA Training (r = ${rank}, α = ${alpha})`,
    `10 peers in the decentralized ring train local adapters ΔWᵢ = (α/r)·BᵢAᵢ on private data without ever sharing raw training text. 7 honest peers cluster near the true gradient; 2 Byzantine peers inject inverted poisoning deltas; 1 peer carries a forged signature.`,
    2.4,
  );

  // Step 2: Fail-closed .nxu Ed25519 signature & base-digest verification
  state.stage = 2;
  for (const pr of peers) {
    if (pr.kind === 'forged') {
      pr.status = 'refused';
      state.log.push({ text: `${pr.id}: bad_signature (Ed25519 rejected fail-closed)`, cls: 'bad' });
    }
  }
  push(
    '2. Fail-Closed .nxu Signature & Base-Digest Gate',
    'Before any delta enters aggregation, every received .nxu passes Ed25519 signature verification ("NEXUS-NXU-V1\\n"), base model SHA-256 matching, canonical JSON header checking, and poisoning norm cap (‖ΔW‖ ≤ 0.05‖W₀‖). forged-1 is dropped immediately.',
    2.2,
  );

  // Step 3: Per-peer L2 norm clipping ḡ_i = g_i / max(1, ‖g_i‖₂ / C)
  state.stage = 3;
  let clippedCount = 0;
  for (const pr of peers) {
    if (pr.status === 'refused') continue;
    const n = norm3(pr.cur);
    const scale = Math.max(1, n / clipC);
    if (scale > 1) {
      pr.cur = pr.cur.map((x) => x / scale);
      pr.clipped = true;
      clippedCount += 1;
    }
    pr.status = 'clipped';
  }
  state.log.push({ text: `L2 Clipping (C=${clipC.toFixed(2)}): ${clippedCount} vectors bounded onto C-sphere`, cls: 'warn' });
  push(
    `3. L2 Norm Gradient Clipping (C = ${clipC.toFixed(2)})`,
    `Every verified update is clipped via ḡᵢ = gᵢ / max(1, ‖gᵢ‖₂ / C). ${clippedCount} peer updates (including both oversized Byzantine attacks) shrink onto the amber clipping shell of radius C = ${clipC.toFixed(2)}, bounding sensitivity for both DP and Byzantine defense.`,
    2.4,
  );

  // Step 4: Gaussian DP-SGD Noise Injection 𝒩(0, σ² C² I) + RDP Accounting
  state.stage = 4;
  // Scale visual perturbation conservatively for 3D legibility while scaling proportionally with σ·C
  const visNoiseScale = 0.085 * sigma * clipC;
  for (const pr of peers) {
    if (pr.status === 'refused') continue;
    if (pr.kind === 'honest') {
      pr.cur = pr.cur.map((x, d) => x + pr.noiseUnit[d] * visNoiseScale);
    }
    pr.status = 'noised';
  }
  state.log.push({ text: `DP-SGD σ=${sigma.toFixed(1)} (OS CSPRNG) → ε=${eps.toFixed(2)} @ δ=1e-5`, cls: 'hot' });
  push(
    `4. Gaussian Differential Privacy (σ = ${sigma.toFixed(1)}, ε = ${eps.toFixed(2)})`,
    `Each honest peer injects calibrated Gaussian noise g̃ᵢ = ḡᵢ + 𝒩(0, σ²C²I) drawn from OS CSPRNG (ring::rand::SystemRandom, dp.rs). The Rényi-DP accountant (best order α* = ${bestAlpha}) guarantees (ε = ${eps.toFixed(2)}, δ = 10⁻⁵) across ${DP_STEPS} steps.`,
    2.5,
  );

  // Step 5: Robust Aggregation (Multi-Krum / Coordinate Median / Trimmed Mean) vs Naive Mean
  state.stage = 5;
  const live = peers.filter((pr) => pr.status !== 'refused');
  const liveVecs = live.map((pr) => pr.cur);
  const naive = mean3(liveVecs);
  let robust;

  if (aggMode === 'krum') {
    const kr = multiKrum3(liveVecs, 2);
    robust = kr.vec;
    live.forEach((pr, idx) => {
      pr.krumScore = kr.scores[idx];
      if (kr.keepIdx.includes(idx)) {
        pr.status = 'accepted';
      } else {
        pr.status = 'quarantined';
        state.log.push({ text: `${pr.id}: krum_outlier (score ${kr.scores[idx].toFixed(2)}) quarantined`, cls: 'bad' });
      }
    });
  } else if (aggMode === 'median') {
    robust = coordMedian3(liveVecs);
    live.forEach((pr) => {
      pr.status = pr.kind === 'byzantine' ? 'quarantined' : 'accepted';
    });
    state.log.push({ text: 'Coordinate-wise median: Byzantine extremes neutralized', cls: 'good' });
  } else {
    robust = trimmedMean3(liveVecs, 0.22);
    live.forEach((pr) => {
      pr.status = pr.kind === 'byzantine' ? 'quarantined' : 'accepted';
    });
    state.log.push({ text: 'Trimmed mean (β=22%): low/high tails trimmed per coordinate', cls: 'good' });
  }

  state.naiveVec = naive;
  state.robustVec = robust;
  state.naiveErrDeg = angleDeg(naive, TRUE_DIR);
  state.robustErrDeg = angleDeg(robust, TRUE_DIR);
  state.log.push({
    text: `${aggMode.toUpperCase()} error ${state.robustErrDeg.toFixed(1)}° vs naive mean ${state.naiveErrDeg.toFixed(1)}°`,
    cls: 'good',
  });
  push(
    `5. Robust Aggregation (${aggMode.toUpperCase()}) & Byzantine Rejection`,
    `${aggMode === 'krum' ? 'Multi-Krum (f=2) scores each peer by summed squared distance to its n−f−2 nearest neighbors and quarantines byz-1 & byz-2.' : aggMode === 'median' ? 'Coordinate-wise median resists up to 50% Byzantine weight along every tensor coordinate.' : 'Trimmed mean drops extreme 22% low/high coordinate tails before averaging.'} Robust angular error = ${state.robustErrDeg.toFixed(1)}° vs ${state.naiveErrDeg.toFixed(1)}° for a vulnerable plain average!`,
    2.7,
  );

  // Step 6: Re-factor to rank r, sign .nxu, pack .nxz wire rollout
  state.stage = 6;
  state.log.push({ text: `Rollout: signed .nxu (${bytes(nxuBytes)}) → .nxz (${bytes(nxzBytes)})`, cls: 'good' });
  push(
    '6. Signed .nxu / Compressed .nxz Generation Rollout',
    `The aggregated ΔW is re-factored to rank r=${rank} via subspace iteration (A = Qᵀ, B = ΔW·Q), signed with Ed25519 into a verified .nxu (${bytes(nxuBytes)}), and byte-plane DEFLATE packed into a lossless .nxz wire envelope (${bytes(nxzBytes)}, 58% smaller) for P2P rollout.`,
    2.6,
  );

  return { initial, steps };
}

const RING_R = 7.4;
const UP_VEC = new THREE.Vector3(0, 1, 0);

/** Helper to orient a cylinder+cone 3D vector arrow from origin to tip vector `v`. */
function orientArrow(arrow, origin, vec, scaleLen, ctx, color, op) {
  const len = Math.max(0.08, norm3(vec) * scaleLen);
  const dir = new THREE.Vector3(vec[0], vec[1], vec[2]).normalize();
  arrow.grp.position.copy(origin);
  arrow.grp.quaternion.setFromUnitVectors(UP_VEC, dir);
  arrow.shaft.scale.y = len;
  arrow.shaft.position.y = len / 2;
  arrow.cone.position.y = len + 0.18;
  const qOp = Math.round(op * 20) / 20;
  ctx.paint(arrow.shaft, color, { opacity: qOp, emissive: 0.25 });
  ctx.paint(arrow.cone, color, { opacity: qOp, emissive: 0.35 });
}

/** Build a reusable 3D vector cone assembly (cylinder shaft + cone tip). */
function makeArrow3D(ctx, color, radius = 0.065) {
  const grp = new THREE.Group();
  const shaft = new THREE.Mesh(
    new THREE.CylinderGeometry(radius, radius, 1.0, 10),
    ctx.mat(color, { opacity: 0.9, emissive: 0.25 }),
  );
  const cone = new THREE.Mesh(
    new THREE.ConeGeometry(radius * 2.8, 0.42, 12),
    ctx.mat(color, { opacity: 0.95, emissive: 0.35 }),
  );
  grp.add(shaft, cone);
  return { grp, shaft, cone };
}

/**
 * Build the 3D Hub-and-Spoke Federated Peer Ring, Clipping & DP Shields,
 * LoRA factor slabs, oriented gradient cones, and Signed Rollout Spire.
 */
function build(ctx, p, mode, sim) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // Outer peer training ring torus
  const outerRing = new THREE.Mesh(
    new THREE.TorusGeometry(RING_R, 0.055, 10, 72),
    ctx.mat('border-strong', { opacity: 0.5 }),
  );
  outerRing.rotation.x = Math.PI / 2;
  outerRing.position.y = -0.6;
  root.add(outerRing);

  // Concentric L2 Clipping Boundary Torus (radius dynamically scaled by C)
  const clipRing = new THREE.Mesh(
    new THREE.TorusGeometry(4.3, 0.075, 12, 64),
    ctx.mat('amber', { opacity: 0.75, emissive: 0.25 }),
  );
  clipRing.rotation.x = Math.PI / 2;
  clipRing.position.y = -0.3;
  root.add(clipRing);

  // Concentric DP-SGD Gaussian Shield Torus
  const dpRing = new THREE.Mesh(
    new THREE.TorusGeometry(2.85, 0.06, 12, 56),
    ctx.mat('cyan', { opacity: 0.65, emissive: 0.2 }),
  );
  dpRing.rotation.x = Math.PI / 2;
  dpRing.position.y = 0.0;
  root.add(dpRing);

  // Central Robust Aggregation Core
  const hubCore = new THREE.Mesh(
    new THREE.OctahedronGeometry(1.15, 0),
    ctx.mat('violet', { opacity: 0.85, emissive: 0.35 }),
  );
  hubCore.position.set(0, 0.1, 0);
  root.add(hubCore);

  // Signed .nxu / .nxz Generation Rollout Spire & Expanding Broadcast Wave Ring
  const rolloutSpire = new THREE.Mesh(
    new THREE.CylinderGeometry(0.55, 0.85, 1.35, 6),
    ctx.mat('green', { opacity: 0.85, emissive: 0.45 }),
  );
  rolloutSpire.position.set(0, 3.6, 0);
  rolloutSpire.visible = false;
  root.add(rolloutSpire);

  const rolloutWave = new THREE.Mesh(
    new THREE.TorusGeometry(1.0, 0.09, 12, 64),
    ctx.mat('green', { opacity: 0.85, emissive: 0.5 }),
  );
  rolloutWave.rotation.x = Math.PI / 2;
  rolloutWave.position.y = 0.2;
  rolloutWave.visible = false;
  root.add(rolloutWave);

  // Central comparison arrows: True Honest Direction, Naive Mean, Robust Result
  const trueArrow = makeArrow3D(ctx, 'muted', 0.045);
  const naiveArrow = makeArrow3D(ctx, 'orange', 0.06);
  const robustArrow = makeArrow3D(ctx, 'green', 0.085);
  root.add(trueArrow.grp, naiveArrow.grp, robustArrow.grp);
  naiveArrow.grp.visible = false;
  robustArrow.grp.visible = false;

  // Build 10 Peer Stations around the outer ring
  const peerViews = [];
  const totalPeers = sim.initial.peers.length;
  sim.initial.peers.forEach((pr, idx) => {
    const theta = (idx / totalPeers) * Math.PI * 2 - Math.PI / 2;
    const px = Math.cos(theta) * RING_R;
    const pz = Math.sin(theta) * RING_R;
    const pos = new THREE.Vector3(px, -0.5, pz);

    const col = pr.kind === 'byzantine' ? 'red' : pr.kind === 'forged' ? 'amber' : 'accent';
    const ped = new THREE.Mesh(
      new THREE.CylinderGeometry(0.68, 0.78, 0.5, 16),
      ctx.mat(col, { opacity: 0.75 }),
    );
    ped.position.copy(pos);
    root.add(ped);

    // Dual low-rank LoRA matrix factor slabs (A and B) sitting beside each peer
    const slabA = ctx.box(0.45, 0.65, 0.14, 'cyan', { opacity: 0.8 });
    slabA.position.set(px - 0.3, 0.15, pz);
    root.add(slabA);

    const slabB = ctx.box(0.45, 0.65, 0.14, 'violet', { opacity: 0.8 });
    slabB.position.set(px + 0.3, 0.15, pz);
    root.add(slabB);

    // Gaussian DP noise wireframe halo sphere
    const dpHalo = new THREE.Mesh(
      new THREE.IcosahedronGeometry(0.95, 1),
      ctx.mat('cyan', { opacity: 0.25, wire: true }),
    );
    dpHalo.position.set(px, 0.4, pz);
    dpHalo.visible = false;
    root.add(dpHalo);

    // Byzantine / Forged Quarantine Ring
    const qRing = new THREE.Mesh(
      new THREE.TorusGeometry(1.12, 0.07, 10, 28),
      ctx.mat('red', { opacity: 0.9, emissive: 0.55 }),
    );
    qRing.rotation.x = Math.PI / 2;
    qRing.position.set(px, 0.0, pz);
    qRing.visible = false;
    root.add(qRing);

    // Peer's 3D gradient vector cone
    const arrow = makeArrow3D(ctx, col, 0.055);
    root.add(arrow.grp);

    // Spoke link from peer pedestal to central hub
    const spoke = ctx.line([[px, -0.2, pz], [0, 0.1, 0]], col, 0.45);
    root.add(spoke);

    peerViews.push({ idx, pos, px, pz, ped, slabA, slabB, dpHalo, qRing, arrow, spoke, kind: pr.kind });
  });

  ctx.label('ringT').set('FEDERATED LORA PEER RING (10 PEERS)', 'ΔW = (α/r)·B·A · zero central server', 'title').at(0, -2.55, 7.2).show();
  ctx.label('hubT').set('ROBUST AGGREGATOR CORE', 'Krum · Median · Trimmed Mean', 'title').at(0, -1.65, 0).show();

  return {
    root,
    outerRing,
    clipRing,
    dpRing,
    hubCore,
    rolloutSpire,
    rolloutWave,
    trueArrow,
    naiveArrow,
    robustArrow,
    peerViews,
  };
}

/**
 * Animate L2 norm clipping shrinkage, DP noise halo pulsing, Byzantine quarantine,
 * robust vs naive comparison vectors, and signed .nxu/.nxz rollout wave.
 */
function draw(view, from, to, k, ctx) {
  const hubOrigin = new THREE.Vector3(0, 0.9, 0);

  // Clip ring radius visually responds to C slider
  const clipScale = clamp(to.clipC / 1.25, 0.55, 1.55);
  view.clipRing.scale.setScalar(clipScale);
  ctx.paint(view.clipRing, 'amber', {
    opacity: to.stage >= 3 ? 0.9 : 0.35,
    emissive: to.stage === 3 ? 0.55 : 0.15,
  });

  // DP shield ring pulses on stage 4
  ctx.paint(view.dpRing, 'cyan', {
    opacity: to.stage >= 4 ? 0.85 : 0.25,
    emissive: to.stage === 4 ? 0.55 : 0.1,
  });
  view.dpRing.rotation.z = k * Math.PI;

  // Central aggregator core
  view.hubCore.rotation.y = k * Math.PI * (to.stage >= 5 ? 1.8 : 0.4);
  ctx.paint(view.hubCore, to.stage >= 6 ? 'green' : to.stage >= 5 ? 'violet' : 'accent', {
    opacity: 0.9,
    emissive: to.stage >= 5 ? 0.45 : 0.2,
  });

  // Ground-truth direction reference vector at center
  orientArrow(view.trueArrow, hubOrigin, TRUE_DIR, 2.8, ctx, 'muted', 0.55);

  // Naive vs Robust result vectors appear at stage >= 5
  const showAgg = to.stage >= 5 && to.robustVec && to.naiveVec;
  view.naiveArrow.grp.visible = !!showAgg;
  view.robustArrow.grp.visible = !!showAgg;
  if (showAgg) {
    const grow = from.stage < 5 ? k : 1;
    orientArrow(view.naiveArrow, hubOrigin, to.naiveVec, 2.1 * grow, ctx, 'orange', 0.9);
    orientArrow(view.robustArrow, hubOrigin, to.robustVec, 2.4 * grow, ctx, 'green', 0.95);
  }

  // Update each peer node on the ring
  to.peers.forEach((pr, i) => {
    const pv = view.peerViews[i];
    const prev = from.peers[i] || pr;
    const interpVec = [
      lerp(prev.cur[0], pr.cur[0], k),
      lerp(prev.cur[1], pr.cur[1], k),
      lerp(prev.cur[2], pr.cur[2], k),
    ];

    const refused = pr.status === 'refused';
    const quar = pr.status === 'quarantined';
    const dead = refused || quar;
    const baseCol = pr.kind === 'byzantine' ? 'red' : pr.kind === 'forged' ? 'amber' : 'accent';

    // LoRA factor slabs scale subtly with rank r
    const rScale = clamp(0.65 + (to.rank / 64) * 0.7, 0.65, 1.35);
    pv.slabA.scale.set(1, rScale, 1);
    pv.slabB.scale.set(1, rScale, 1);
    ctx.paint(pv.slabA, dead ? 'muted' : 'cyan', { opacity: dead ? 0.2 : 0.85 });
    ctx.paint(pv.slabB, dead ? 'muted' : 'violet', { opacity: dead ? 0.2 : 0.85 });

    ctx.paint(pv.ped, dead ? 'red' : to.stage === 6 ? 'green' : baseCol, {
      opacity: dead ? 0.45 : 0.9,
      emissive: dead ? 0.2 : to.stage === 6 ? 0.35 : 0.1,
    });

    // Peer's 3D gradient cone smoothly shrinks on clipping & jitters on DP injection
    const arrowOrigin = new THREE.Vector3(pv.px, 0.55, pv.pz);
    orientArrow(pv.arrow, arrowOrigin, interpVec, 1.05, ctx, dead ? 'muted' : pr.status === 'accepted' ? 'green' : baseCol, dead ? 0.25 : 0.92);

    // Gaussian DP halo visible from stage 4 on live honest peers
    const showDp = to.stage >= 4 && !dead && pr.kind === 'honest';
    pv.dpHalo.visible = showDp;
    if (showDp) {
      const nScale = clamp(0.6 + to.sigma * 0.38, 0.65, 1.75);
      pv.dpHalo.scale.setScalar(nScale * (0.94 + 0.08 * Math.sin(k * Math.PI * 4 + i)));
      pv.dpHalo.rotation.y = k * Math.PI + i;
      ctx.paint(pv.dpHalo, 'cyan', { opacity: 0.3, wire: true });
    }

    // Quarantine crimson ring on rejected / Byzantine peers
    pv.qRing.visible = dead;
    if (dead) {
      pv.qRing.rotation.z = k * Math.PI * 2;
      ctx.paint(pv.qRing, 'red', { opacity: 0.95, emissive: 0.6 });
    }

    // Spoke beam state
    const spokeCol = dead ? 'red' : to.stage >= 6 ? 'green' : to.stage >= 5 ? 'green' : baseCol;
    const spokeOp = dead ? 0.15 : to.stage >= 5 ? 0.85 : 0.4;
    pv.spoke.material = ctx.lineMat(spokeCol, Math.round(spokeOp * 20) / 20);

    // Labels for Byzantine, forged, and alternating honest peers
    const showLbl = pr.kind !== 'honest' || i % 2 === 0;
    const sub = refused ? 'BAD SIG' : quar ? 'REJECTED' : pr.clipped ? `‖ḡ‖=${norm3(interpVec).toFixed(2)}` : `‖g‖=${norm3(interpVec).toFixed(2)}`;
    ctx.label(`pr-${i}`)
      .set(pr.id, sub, dead ? 'bad' : pr.status === 'accepted' ? 'good' : 'plain')
      .at(pv.px * 1.15, 1.55, pv.pz * 1.15)
      .show(showLbl);
  });

  // Signed .nxu/.nxz Generation Rollout Spire + Expanding Wave
  const rolling = to.stage === 6;
  view.rolloutSpire.visible = rolling;
  view.rolloutWave.visible = rolling;
  if (rolling) {
    view.rolloutSpire.rotation.y = k * Math.PI * 2;
    view.rolloutSpire.position.y = lerp(1.5, 3.8, clamp(k * 2, 0, 1));
    const waveR = lerp(1.2, RING_R + 0.5, k);
    view.rolloutWave.scale.setScalar(waveR);
    ctx.paint(view.rolloutWave, 'green', { opacity: Math.round(lerp(0.95, 0.2, k) * 20) / 20, emissive: 0.55 });
  }

  ctx.label('aggRes')
    .set(
      rolling ? `ROLLOUT: .nxu → .nxz (${bytes(to.nxzBytes)})` : showAgg ? `${to.mode.toUpperCase()}: ${to.robustErrDeg.toFixed(1)}° err` : '',
      rolling ? 'Ed25519 signed · byte-plane DEFLATE' : showAgg ? `vs naive mean ${to.naiveErrDeg.toFixed(1)}° err` : '',
      'good',
    )
    .at(0, 4.95, 0)
    .show(!!showAgg || rolling);
}

/**
 * Render Byzantine error comparison meter, RDP privacy ε meter, peer status table, and formulas.
 */
function panel(to) {
  const wirePct = to.nxuBytes > 0 ? ((to.nxuBytes - to.nxzBytes) / to.nxuBytes) * 100 : 0;
  return [
    {
      kv: [
        ['aggregator', to.mode.toUpperCase(), 'hot'],
        ['LoRA shape', `rank r = ${to.rank} · α = ${to.alpha}`],
        ['L2 clip / DP σ', `C = ${to.clipC.toFixed(2)} · σ = ${to.sigma.toFixed(1)}`],
        ['RDP privacy (δ=1e-5)', `ε = ${to.eps.toFixed(2)} (α* = ${to.bestAlpha})`, to.eps <= 3.0 ? 'good' : to.eps <= 8.0 ? 'warn' : 'bad'],
        ['naive mean error', to.naiveVec ? `${to.naiveErrDeg.toFixed(1)}° off true` : '-', 'warn'],
        ['robust error', to.robustVec ? `${to.robustErrDeg.toFixed(1)}° off true` : '-', 'good'],
        ['.nxu → .nxz wire', `${bytes(to.nxuBytes)} → ${bytes(to.nxzBytes)} (-${wirePct.toFixed(0)}%)`, 'good'],
      ],
    },
    {
      title: 'Byzantine Resilience (Angular Error vs Honest)',
      meter: {
        total: Math.max(90, to.naiveErrDeg * 1.15),
        parts: [{ value: to.robustErrDeg, cls: 'green' }],
        marks: to.naiveVec ? [{ value: to.naiveErrDeg, cls: 'mark' }] : [],
        left: `robust ${to.robustErrDeg.toFixed(1)}°`,
        right: `naive ${to.naiveErrDeg.toFixed(1)}°`,
        aria: 'Robust aggregation angular error versus vulnerable plain average',
      },
    },
    {
      title: 'Privacy Budget ε (Lower = Stronger Privacy)',
      meter: {
        total: 15,
        parts: [{ value: Math.min(15, to.eps), cls: to.eps <= 3 ? 'green' : to.eps <= 8 ? 'amber' : 'red' }],
        marks: [{ value: 3.0, cls: 'mark2' }],
        left: `ε = ${to.eps.toFixed(2)} (σ=${to.sigma.toFixed(1)})`,
        right: 'strong ≤ 3.0',
        aria: 'Renyi differential privacy epsilon budget',
      },
    },
    {
      title: 'Peer Cohort Audit',
      table: {
        head: ['peer', 'role', 'status'],
        rows: to.peers.map((pr) => ({
          cells: [
            pr.id,
            pr.kind,
            pr.status === 'quarantined' ? 'QUARANTINED' : pr.status === 'refused' ? 'BAD SIG' : pr.status,
          ],
          cls: pr.status === 'refused' || pr.status === 'quarantined' ? 'bad' : pr.status === 'accepted' ? 'good' : pr.clipped ? 'warn' : 'dim',
        })),
      },
    },
    {
      title: 'Federated LoRA, DP & Krum Math',
      formula:
        'ΔWᵢ = (α / r) · Bᵢ Aᵢ,   ‖ΔWᵢ‖_F ≤ 0.05 · ‖W₀‖_F\n'
        + 'Clip:   ḡᵢ = gᵢ / max(1, ‖gᵢ‖₂ / C)\n'
        + 'DP-SGD: g̃ᵢ = ḡᵢ + 𝒩(0, σ² C² I)   [OS CSPRNG]\n'
        + 'RDP:    ε(δ) = min_α [T·RDP(α) + ln(1/δ)/(α−1)]\n'
        + 'Krum:   s(i) = Σ_{j ∈ N_{n−f−2}(i)} ‖g̃ᵢ − g̃ⱼ‖₂²',
    },
    {
      title: 'Round Audit Log',
      log: to.log.length ? to.log : [{ text: 'awaiting round start', cls: '' }],
    },
  ];
}

export default {
  title: 'Federated LoRA, Differential Privacy & Robust Aggregation',
  camera: { pos: [0, 8.8, 21.8], target: [0, 0.3, 0], fov: 40 },
  legend: [
    ['accent', 'honest peer LoRA'],
    ['amber', 'L2 clipping shell / forged sig'],
    ['cyan', 'Gaussian DP noise cloud'],
    ['violet', 'robust aggregator core'],
    ['green', 'robust consensus / .nxz rollout'],
    ['orange', 'vulnerable naive mean'],
    ['red', 'Byzantine outlier quarantined'],
  ],
  modes: {
    label: 'Robust aggregator',
    value: 'krum',
    options: [
      { id: 'krum', label: 'Multi-Krum (f = 2 Byzantine rejection)' },
      { id: 'median', label: 'Coordinate-Wise Median (50% breakdown)' },
      { id: 'trimmed', label: 'Trimmed Mean (β = 22%, NEXUS default)' },
    ],
  },
  params: [
    { id: 'clipC', label: 'L2 clip C', min: 0.5, max: 3.0, step: 0.25, value: 1.25, format: (v) => v.toFixed(2) },
    { id: 'sigma', label: 'DP noise σ', min: 0.3, max: 3.0, step: 0.1, value: 1.1, format: (v) => v.toFixed(1) },
    { id: 'rank', label: 'LoRA rank r', min: 4, max: 64, step: 4, value: 16 },
  ],
  simulate,
  build,
  draw,
  panel,
};
