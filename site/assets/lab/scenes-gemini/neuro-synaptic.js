/**
 * File: site/assets/lab/scenes-gemini/neuro-synaptic.js
 * Purpose: Gemini 3D Visual Lab scene — Neuro-Synaptic `.nxn` Cortical Gate & Reuse Cache.
 *          Visualizes NEXUS Engine's Neuro-Synaptic runtime architecture across a 3D
 *          4×4 cortical column lattice (`crates/nexus-runtime/src/neuro_thalamus.rs` NNS-8,
 *          `reuse_cache.rs` NNS-4, `neuro_gate.rs` / `nxn.rs` NNS-6, `neuro_elastic.rs` NNS-9):
 *            - `ThalamusMux` event-driven intake dispatching typed session packets with
 *              zero idle polling CPU.
 *            - Exact / Step Reuse Cache (`NNS-4`, `NEXUS_NNS_REUSE=on`): length-prefixed
 *              SHA-256 content keys bypass all cortical columns on repeat inputs for 100%
 *              FLOP savings and bit-identical output.
 *            - Top-k Sparse Cortical Gating (`y = Σ_{i ∈ TopK(g(x))} g_i(x) · E_i(x)`) and
 *              Elastic Adaptive Threshold (`g_i(x) ≥ τ · μ_g`) calibrated from signed `.nxn`
 *              profile sidecars, plus Elastic Precision hot `Q8_0` (34 B/32) vs cold `Q4_0`
 *              (18 B/32, `MADV_DONTNEED`) column pedestals.
 *
 * Inputs:  Routing mode (`topk` | `elastic` | `reuse` | `dense`) and clamped parameters
 *          (`topK`, `tau`, `reuseOn`) provided by `LabPlayer` (`../core.js`).
 * Outputs: Pure simulation snapshots, 3D cortical column lattice + Thalamus + upper reuse
 *          bypass arch in `ctx.root`, and quantitative FLOP/RAM meters in the side panel.
 *
 * Trust Boundaries:
 *   - Untrusted session packets enter `ThalamusMux` under strict payload caps (≤ 64 MiB)
 *     and bounded receptor queues (`CWE-400`); `.nxn` sidecars are Ed25519-verified and
 *     advisory-only (`NNS-SR-1`: gates & caches stay off by default).
 *   - UI sliders and mode selectors are strictly clamped/allow-listed (CWE-20).
 *
 * Security Controls:
 *   - CSP (`script-src 'self'`, `style-src 'self'`) & CWE-79: zero `innerHTML`, zero
 *     inline styles, zero network calls; text rendered via `LabPlayer` APIs.
 *   - CWE-328 / NIST SC-13 (modeled): SHA-256 length-prefixed domain keys prevent reuse
 *     cache hash collisions; CWE-208 timing side-channel risk noted for shared servers.
 *   - CWE-400: bounded 16-column 3D lattice and quantized material cache keys.
 *
 * Dependencies: ../core.js (Three.js r187 via vendored ES module and `LabPlayer` helpers).
 */

import { THREE, lerp, clamp, rng, snap } from '../core.js';

const GRID = 4;
const NUM_COLS = GRID * GRID; // 16 cortical columns
const DENSE_GFLOPS_PER_TOKEN = 12.8;
const Q8_COL_MIB = 48.0; // 34 B / 32 weights per column
const Q4_COL_MIB = 48.0 * (18 / 34); // 18 B / 32 weights (~25.4 MiB)

/** Sequence of typed multimodal packets entering `ThalamusMux` across simulation turns. */
const PACKET_STREAM = Object.freeze([
  { id: 'pkt-1', kind: 'Text', label: 'System prompt token #42', seed: 11, repeatOf: null, keyHex: '7c2e…91a0' },
  { id: 'pkt-2', kind: 'Image', label: 'UI screenshot tile (256×256)', seed: 29, repeatOf: null, keyHex: '4b9f…d308' },
  { id: 'pkt-3', kind: 'Image', label: 'Identical UI screenshot tile (repeat)', seed: 29, repeatOf: 'pkt-2', keyHex: '4b9f…d308' },
  { id: 'pkt-4', kind: 'Audio', label: '16 kHz speech window #07', seed: 47, repeatOf: null, keyHex: 'e18a…62c4' },
  { id: 'pkt-5', kind: 'Text', label: 'System prompt token #42 (step repeat)', seed: 11, repeatOf: 'pkt-1', keyHex: '7c2e…91a0' },
  { id: 'pkt-6', kind: 'Tool', label: 'Concept Map observation token', seed: 73, repeatOf: null, keyHex: '9f03…b84e' },
]);

/** Generate deterministic heavy-tailed cortical gate logits g(x) = softmax(W_g x) for a packet. */
function makeGateLogits(seed) {
  const R = rng(seed * 97 + 13);
  const raw = [];
  for (let i = 0; i < NUM_COLS; i++) {
    // Heavy-tailed activation pattern matching real sparse FFN / MoE column routing
    const u = Math.max(1e-6, R());
    const peak = (i % 5 === seed % 5 || i === (seed * 3) % NUM_COLS) ? 2.4 : 0.6;
    raw.push(peak + -Math.log(u) * 0.85);
  }
  const maxRaw = Math.max(...raw);
  const exps = raw.map((v) => Math.exp((v - maxRaw) * 1.15));
  const sumExp = exps.reduce((a, b) => a + b, 0) || 1;
  return exps.map((e) => e / sumExp);
}

/**
 * Compute column selection mask, normalized routing weights, active FLOPs, and elastic RAM.
 */
function evaluateGate(logits, mode, topK, tau, hotSet) {
  const meanG = logits.reduce((a, b) => a + b, 0) / NUM_COLS;
  const keep = new Array(NUM_COLS).fill(false);

  if (mode === 'dense') {
    keep.fill(true);
  } else if (mode === 'elastic') {
    const thresh = tau * meanG;
    logits.forEach((g, i) => {
      if (g >= thresh) keep[i] = true;
    });
    // Guarantee at least the highest-energy column stays active (neuro_gate.rs invariant)
    if (!keep.some(Boolean)) {
      const best = logits.indexOf(Math.max(...logits));
      keep[best] = true;
    }
  } else {
    // topk or reuse miss -> TopK(g(x))
    const ranked = logits.map((g, i) => ({ g, i })).sort((a, b) => b.g - a.g);
    for (let r = 0; r < topK; r++) keep[ranked[r].i] = true;
  }

  // Renormalize selected gating weights g_i(x)
  const keptSum = logits.reduce((acc, g, i) => acc + (keep[i] ? g : 0), 0) || 1;
  const weights = logits.map((g, i) => (keep[i] ? g / keptSum : 0));
  const activeCount = keep.filter(Boolean).length;

  // Elastic precision factor: cold columns run from 4-bit Q4_0 copies (lower bandwidth/FLOP cost)
  let effWork = 0;
  for (let i = 0; i < NUM_COLS; i++) {
    if (!keep[i]) continue;
    const isColdElastic = mode === 'elastic' && !hotSet.has(i);
    effWork += isColdElastic ? 0.62 : 1.0;
  }
  const activeGflops = DENSE_GFLOPS_PER_TOKEN * (effWork / NUM_COLS);
  const energyKept = logits.reduce((acc, g, i) => acc + (keep[i] ? g * g : 0), 0)
    / (logits.reduce((acc, g) => acc + g * g, 0) || 1);

  return { keep, weights, activeCount, activeGflops, energyKept, meanG };
}

/**
 * Run the deterministic Neuro-Synaptic cortical gating & NNS-4 reuse cache simulation.
 *
 * @param {object} p    Clamped slider params `{ topK, tau, reuseOn }`.
 * @param {string} mode Allow-listed mode (`topk` | `elastic` | `reuse` | `dense`).
 * @returns {{ initial: object, steps: Array<object> }}
 *
 * Security: Allow-lists `mode` and clamps numerical controls (CWE-20).
 */
function simulate(p, mode) {
  // SECURITY: strict allow-list check on gate mode and clamping of numeric bounds (CWE-20).
  const validModes = new Set(['topk', 'elastic', 'reuse', 'dense']);
  const gateMode = validModes.has(mode) ? mode : 'topk';
  const topK = clamp(Math.round(Number(p.topK) || 4), 2, 12);
  const tau = clamp(Number(p.tau) || 1.2, 0.4, 2.4);
  const reuseEnabled = gateMode === 'reuse' ? true : clamp(Math.round(Number(p.reuseOn) ?? 1), 0, 1) === 1;

  // Hot column set for NNS-9 Elastic Precision (top 6 frequently routed columns stay in Q8_0)
  const hotSet = new Set([0, 2, 5, 6, 9, 10]);
  const residentRamMiB = gateMode === 'elastic'
    ? hotSet.size * Q8_COL_MIB + (NUM_COLS - hotSet.size) * Q4_COL_MIB
    : NUM_COLS * Q8_COL_MIB;
  const denseRamMiB = NUM_COLS * Q8_COL_MIB;

  const state = {
    mode: gateMode,
    topK,
    tau,
    reuseEnabled,
    packet: null,
    cacheHit: false,
    cacheKeys: [],
    logits: new Array(NUM_COLS).fill(1 / NUM_COLS),
    keep: new Array(NUM_COLS).fill(false),
    weights: new Array(NUM_COLS).fill(0),
    hotMask: Array.from({ length: NUM_COLS }, (_, i) => hotSet.has(i)),
    activeCount: 0,
    activeGflops: 0,
    energyKept: 0,
    cumActiveGflops: 0,
    cumDenseGflops: 0,
    hits: 0,
    totalPkts: 0,
    residentRamMiB,
    denseRamMiB,
    log: [],
  };

  const initial = snap(state);
  const steps = [];
  const push = (title, text, dur = 2.2) => steps.push({ title, text, dur, snap: snap(state) });

  push(
    'ThalamusMux & 16-Column Cortical Lattice (NNS)',
    `16 cortical columns arranged in a 4×4 lattice behind ThalamusMux (NNS-8 wake-on-packet intake, zero idle CPU). Mode: "${gateMode}" · top-k=${topK} · elastic τ=${tau.toFixed(1)} · NNS-4 Reuse Cache ${reuseEnabled ? 'ON (NEXUS_NNS_REUSE=on)' : 'OFF (NNS-SR-1 default)'}.`,
    2.5,
  );

  for (const pkt of PACKET_STREAM) {
    state.packet = pkt;
    state.totalPkts += 1;
    state.cumDenseGflops += DENSE_GFLOPS_PER_TOKEN;

    const alreadyCached = reuseEnabled && state.cacheKeys.includes(pkt.keyHex);
    if (alreadyCached) {
      state.cacheHit = true;
      state.hits += 1;
      state.logits = makeGateLogits(pkt.seed);
      state.keep = new Array(NUM_COLS).fill(false);
      state.weights = new Array(NUM_COLS).fill(0);
      state.activeCount = 0;
      state.activeGflops = 0;
      state.energyKept = 1.0;
      state.log.push({ text: `${pkt.id} [${pkt.kind}]: REUSE HIT (${pkt.keyHex}) → 0.0 GFLOPs`, cls: 'good' });
      push(
        `NNS-4 Exact/Step Reuse Hit: ${pkt.label}`,
        `SHA-256 key ${pkt.keyHex} (length-prefixed domain + input bytes, CWE-328) hits the in-RAM reuse cache! All 16 cortical columns stay asleep while the bit-identical cached vector shoots across the upper bypass arch—saving 100% of compute (0.0 vs ${DENSE_GFLOPS_PER_TOKEN.toFixed(1)} GFLOPs).`,
        2.5,
      );
      continue;
    }

    state.cacheHit = false;
    const logits = makeGateLogits(pkt.seed);
    const res = evaluateGate(logits, gateMode, topK, tau, hotSet);
    state.logits = logits;
    state.keep = res.keep;
    state.weights = res.weights;
    state.activeCount = res.activeCount;
    state.activeGflops = res.activeGflops;
    state.energyKept = res.energyKept;
    state.cumActiveGflops += res.activeGflops;
    if (reuseEnabled && !state.cacheKeys.includes(pkt.keyHex)) {
      state.cacheKeys.push(pkt.keyHex);
    }

    const flopSavedPct = ((DENSE_GFLOPS_PER_TOKEN - res.activeGflops) / DENSE_GFLOPS_PER_TOKEN) * 100;
    state.log.push({
      text: `${pkt.id} [${pkt.kind}]: ${res.activeCount}/16 cols · ${res.activeGflops.toFixed(1)} GFLOPs (-${flopSavedPct.toFixed(0)}%)`,
      cls: res.activeCount <= 6 ? 'hot' : '',
    });

    const modeDetail =
      gateMode === 'dense'
        ? `Dense baseline activates all 16/16 columns (${DENSE_GFLOPS_PER_TOKEN.toFixed(1)} GFLOPs).`
        : gateMode === 'elastic'
          ? `Signed .nxn elastic threshold (g_i ≥ ${tau.toFixed(1)}·μ_g) fires ${res.activeCount}/16 columns capturing ${(res.energyKept * 100).toFixed(1)}% of gate energy; cold columns read 4-bit Q4_0 copies while releasing Q8_0 pages via MADV_DONTNEED.`
          : `Sparse Top-k cortical gate selects the ${res.activeCount} highest-logit columns (capturing ${(res.energyKept * 100).toFixed(1)}% of routing energy) and skips dormant zero blocks—cutting FLOPs by ${flopSavedPct.toFixed(0)}%.`;
    push(
      `Cortical Gate Dispatch: ${pkt.label}`,
      `ThalamusMux wakes the ${pkt.kind} receptor and routes into the cortical lattice. ${modeDetail}${reuseEnabled ? ` Output stored in NNS-4 cache under key ${pkt.keyHex}.` : ''}`,
      2.3,
    );
  }

  return { initial, steps };
}

/**
 * Build the 3D ThalamusMux intake, 4×4 cortical column lattice, upper Reuse Cache arch,
 * and Residual Summation Sphere.
 */
function build(ctx, p, mode, sim) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // --- Left: ThalamusMux Event-Driven Router (NNS-8) ---
  const thalamusCore = new THREE.Mesh(
    new THREE.IcosahedronGeometry(0.95, 1),
    ctx.mat('violet', { opacity: 0.85, emissive: 0.35 }),
  );
  thalamusCore.position.set(-9.2, 0.4, 0);
  root.add(thalamusCore);

  const thalamusRingA = new THREE.Mesh(
    new THREE.TorusGeometry(1.42, 0.06, 10, 40),
    ctx.mat('cyan', { opacity: 0.8, emissive: 0.25 }),
  );
  thalamusRingA.position.set(-9.2, 0.4, 0);
  root.add(thalamusRingA);

  const thalamusRingB = new THREE.Mesh(
    new THREE.TorusGeometry(1.65, 0.045, 10, 40),
    ctx.mat('violet', { opacity: 0.55 }),
  );
  thalamusRingB.rotation.x = Math.PI / 2;
  thalamusRingB.position.set(-9.2, 0.4, 0);
  root.add(thalamusRingB);

  // --- Upper Express Arch: Exact / Step Reuse Cache Bypass (NNS-4) ---
  const reuseTorus = new THREE.Mesh(
    new THREE.TorusGeometry(1.15, 0.14, 14, 40),
    ctx.mat('cyan', { opacity: 0.75, emissive: 0.25 }),
  );
  reuseTorus.position.set(0, 4.7, 0);
  root.add(reuseTorus);

  const reuseVault = new THREE.Mesh(
    new THREE.CylinderGeometry(0.75, 0.75, 0.9, 12),
    ctx.mat('cyan', { opacity: 0.35, wire: true }),
  );
  reuseVault.position.set(0, 4.7, 0);
  root.add(reuseVault);

  const archPoints = [];
  for (let s = 0; s <= 24; s++) {
    const f = s / 24;
    const x = lerp(-9.2, 9.2, f);
    const y = 0.4 + Math.sin(f * Math.PI) * 4.3;
    archPoints.push([x, y, 0]);
  }
  const reuseArch = ctx.line(archPoints, 'cyan', 0.45);
  root.add(reuseArch);

  // --- Center: 4×4 Sparse Cortical Column Lattice ---
  const latticeBase = ctx.box(9.6, 0.18, 9.6, 'surface-2', { opacity: 0.45, edgeColor: 'border-strong' });
  latticeBase.position.set(0, -2.55, 0);
  root.add(latticeBase);

  const columns = [];
  const spacing = 2.15;
  for (let r = 0; r < GRID; r++) {
    for (let c = 0; c < GRID; c++) {
      const idx = r * GRID + c;
      const cx = (c - 1.5) * spacing;
      const cz = (r - 1.5) * spacing;

      const grp = new THREE.Group();
      grp.position.set(cx, -2.4, cz);
      root.add(grp);

      // Elastic precision pedestal (Q8_0 hot = green, Q4_0 cold = amber)
      const ped = new THREE.Mesh(
        new THREE.CylinderGeometry(0.68, 0.76, 0.32, 16),
        ctx.mat(sim.initial.hotMask[idx] ? 'green' : 'amber', { opacity: 0.7 }),
      );
      ped.position.y = 0.16;
      grp.add(ped);

      // Cortical expert column cylinder (height scales dynamically with g_i(x))
      const bodyGeom = new THREE.CylinderGeometry(0.46, 0.52, 2.4, 16);
      const body = new THREE.Mesh(bodyGeom, ctx.mat('accent', { opacity: 0.55 }));
      body.position.y = 1.55;
      body.add(new THREE.LineSegments(new THREE.EdgesGeometry(bodyGeom), ctx.lineMat('border-strong', 0.5)));
      grp.add(body);

      // Top gate-logit halo ring
      const halo = new THREE.Mesh(
        new THREE.TorusGeometry(0.62, 0.055, 10, 28),
        ctx.mat('amber', { opacity: 0.85, emissive: 0.4 }),
      );
      halo.rotation.x = Math.PI / 2;
      halo.position.y = 2.95;
      halo.visible = false;
      grp.add(halo);

      // Routing beam from ThalamusMux -> Column -> Summation Sphere
      const inBeam = ctx.line([[-9.2, 0.4, 0], [cx, 0.4, cz]], 'violet', 0.65);
      inBeam.visible = false;
      root.add(inBeam);

      const outBeam = ctx.line([[cx, 0.8, cz], [9.2, 0.4, 0]], 'green', 0.75);
      outBeam.visible = false;
      root.add(outBeam);

      columns.push({ grp, ped, body, halo, inBeam, outBeam, cx, cz, idx });
    }
  }

  // --- Right: Residual Output Summation Sphere ---
  const sumSphere = new THREE.Mesh(
    new THREE.SphereGeometry(1.05, 24, 18),
    ctx.mat('green', { opacity: 0.8, emissive: 0.35 }),
  );
  sumSphere.position.set(9.2, 0.4, 0);
  root.add(sumSphere);

  const sumRing = new THREE.Mesh(
    new THREE.TorusGeometry(1.48, 0.06, 10, 40),
    ctx.mat('green', { opacity: 0.75, emissive: 0.25 }),
  );
  sumRing.position.set(9.2, 0.4, 0);
  root.add(sumRing);

  // Travelling signal packet cube (either crosses upper Reuse Arch or enters lattice)
  const signalPkt = ctx.box(0.54, 0.54, 0.54, 'cyan', { opacity: 0.95, emissive: 0.65 });
  signalPkt.visible = false;
  root.add(signalPkt);

  // Persistent stage titles
  ctx.label('thLbl').set('THALAMUS MUX (NNS-8)', 'wake-on-packet intake', 'title').at(-9.2, -1.75, 0).show();
  ctx.label('rcLbl').set('NNS-4 EXACT / STEP REUSE CACHE', 'SHA-256 bypass · 0 FLOPs', 'title').at(0, 6.25, 0).show();
  ctx.label('latLbl').set('4×4 CORTICAL COLUMN LATTICE (.nxn)', 'Top-k & Elastic Q8_0 / Q4_0', 'title').at(0, -3.75, 3.6).show();
  ctx.label('sumLbl').set('RESIDUAL OUTPUT Σ', 'y = Σ gᵢ(x)·Eᵢ(x)', 'title').at(9.2, -1.75, 0).show();

  return {
    root,
    thalamusCore,
    thalamusRingA,
    thalamusRingB,
    reuseTorus,
    reuseVault,
    reuseArch,
    columns,
    sumSphere,
    sumRing,
    signalPkt,
  };
}

/**
 * Animate Thalamus rotation, upper reuse bypass flights, cortical column firing, and output summation.
 */
function draw(view, from, to, k, ctx) {
  view.thalamusCore.rotation.y = k * Math.PI * 1.2;
  view.thalamusRingA.rotation.x = Math.PI * 0.3 + k * Math.PI;
  view.thalamusRingB.rotation.z = -k * Math.PI * 0.8;

  // Reuse cache ring glow
  const hit = to.cacheHit;
  view.reuseTorus.rotation.y = k * Math.PI * (hit ? 2.5 : 0.4);
  view.reuseVault.rotation.y = -k * Math.PI;
  ctx.paint(view.reuseTorus, hit ? 'green' : to.reuseEnabled ? 'cyan' : 'muted', {
    opacity: hit ? 0.95 : to.reuseEnabled ? 0.65 : 0.25,
    emissive: hit ? 0.65 : to.reuseEnabled ? 0.2 : 0,
  });
  view.reuseArch.material = ctx.lineMat(hit ? 'green' : 'cyan', hit ? 1.0 : to.reuseEnabled ? 0.35 : 0.12);

  // Animate each cortical column in the 4×4 lattice
  const maxL = Math.max(...to.logits, 0.08);
  view.columns.forEach((col, i) => {
    const active = to.keep[i];
    const wasActive = from.keep[i];
    const w0 = from.weights[i] || 0;
    const w1 = to.weights[i] || 0;
    const logitFrac = clamp(to.logits[i] / maxL, 0.15, 1.0);

    const hScale = active
      ? lerp(wasActive ? 0.55 + logitFrac * 0.8 : 0.35, 0.65 + logitFrac * 1.15, k)
      : lerp(wasActive ? 0.9 : 0.3, 0.28, k);
    col.body.scale.y = clamp(hScale, 0.2, 2.0);
    col.body.position.y = 0.34 + 1.2 * col.body.scale.y;

    const isElasticCold = to.mode === 'elastic' && !to.hotMask[i];
    const colToken = hit ? 'border' : active ? (isElasticCold ? 'amber' : 'violet') : 'border';
    const op = hit ? 0.18 : active ? 0.92 : 0.22;
    const em = active && !hit ? Math.round((0.25 + lerp(w0, w1, k) * 0.6) * 10) / 10 : 0;
    ctx.paint(col.body, colToken, { opacity: Math.round(op * 20) / 20, emissive: em });

    // Elastic pedestal colors
    const pedCol = to.mode === 'elastic' ? (to.hotMask[i] ? 'green' : 'amber') : active ? 'accent' : 'muted';
    ctx.paint(col.ped, pedCol, { opacity: active || to.mode === 'elastic' ? 0.85 : 0.35, emissive: active ? 0.2 : 0 });

    // Top gate halo ring
    col.halo.visible = active && !hit;
    if (col.halo.visible) {
      col.halo.position.y = 0.34 + 2.4 * col.body.scale.y + 0.2;
      col.halo.rotation.z = k * Math.PI * 2;
      ctx.paint(col.halo, isElasticCold ? 'amber' : 'cyan', { opacity: 0.9, emissive: 0.5 });
    }

    col.inBeam.visible = active && !hit && k > 0.1;
    col.outBeam.visible = active && !hit && k > 0.45;
    col.inBeam.material = ctx.lineMat('violet', 0.65);
    col.outBeam.material = ctx.lineMat(isElasticCold ? 'amber' : 'green', 0.8);

    // Label only top active columns to maintain crystal clarity
    ctx.label(`col-${i}`)
      .set(`E${i}`, `${(to.weights[i] * 100).toFixed(0)}%${isElasticCold ? ' Q4' : ''}`, isElasticCold ? 'warn' : 'hot')
      .at(col.cx, -2.4 + 0.34 + 2.4 * col.body.scale.y + 0.65, col.cz)
      .show(active && !hit && to.weights[i] >= 0.08);
  });

  // Output residual summation sphere
  view.sumRing.rotation.x = Math.PI * 0.4 + k * Math.PI * 1.4;
  view.sumRing.rotation.y = k * Math.PI;
  ctx.paint(view.sumSphere, hit ? 'cyan' : 'green', {
    opacity: to.packet ? 0.95 : 0.55,
    emissive: to.packet ? 0.45 : 0.15,
  });

  // Travelling packet cube
  view.signalPkt.visible = !!to.packet;
  if (to.packet) {
    if (hit) {
      const px = lerp(-9.2, 9.2, k);
      const py = 0.4 + Math.sin(k * Math.PI) * 4.3;
      view.signalPkt.position.set(px, py, 0.2);
      ctx.paint(view.signalPkt, 'green', { opacity: 0.95, emissive: 0.65 });
      ctx.label('sigLbl').set('NNS-4 REUSE HIT', '0 FLOPs · bit-exact', 'good').at(px, py + 0.85, 0.3).show();
    } else {
      const px = lerp(-9.2, 9.2, k);
      const py = 0.4 + Math.sin(k * Math.PI) * 0.7;
      view.signalPkt.position.set(px, py, 0.3);
      ctx.paint(view.signalPkt, 'violet', { opacity: 0.95, emissive: 0.6 });
      ctx.label('sigLbl').set(`${to.packet.kind} packet`, `${to.activeCount}/16 active cols`, 'packet').at(px, py + 0.9, 0.3).show();
    }
  } else {
    ctx.label('sigLbl').show(false);
  }
}

/**
 * Render active-FLOP reduction meter, elastic precision RAM meter, column table, and formulas.
 */
function panel(to) {
  const flopSavedPct = to.packet
    ? ((DENSE_GFLOPS_PER_TOKEN - to.activeGflops) / DENSE_GFLOPS_PER_TOKEN) * 100
    : 0;
  const cumSavedPct = to.cumDenseGflops > 0
    ? ((to.cumDenseGflops - to.cumActiveGflops) / to.cumDenseGflops) * 100
    : 0;
  const topCols = to.logits
    .map((g, i) => ({ i, g, w: to.weights[i], kept: to.keep[i], hot: to.hotMask[i] }))
    .sort((a, b) => b.g - a.g)
    .slice(0, 6);

  return [
    {
      kv: [
        ['gate mode', to.mode.toUpperCase(), 'hot'],
        ['packet', to.packet ? `${to.packet.kind}: ${to.packet.label.slice(0, 22)}` : 'idle'],
        ['NNS-4 reuse cache', to.cacheHit ? 'EXACT HIT (0 FLOPs)' : to.reuseEnabled ? `on · ${to.hits} hit(s)` : 'off (NNS-SR-1)', to.cacheHit ? 'good' : ''],
        ['active columns', `${to.activeCount} / ${NUM_COLS}`, to.activeCount <= 4 ? 'good' : 'warn'],
        ['energy retained', `${(to.energyKept * 100).toFixed(1)} %`, to.energyKept >= 0.7 ? 'good' : 'warn'],
        ['session FLOP savings', `${cumSavedPct.toFixed(1)} %`, cumSavedPct >= 50 ? 'good' : 'hot'],
      ],
    },
    {
      title: 'Active FLOPs vs Dense Baseline (Current Token)',
      meter: {
        total: DENSE_GFLOPS_PER_TOKEN,
        parts: [{ value: to.activeGflops, cls: to.cacheHit ? 'green' : to.activeCount <= 6 ? 'cyan' : 'violet' }],
        marks: [{ value: DENSE_GFLOPS_PER_TOKEN, cls: 'mark2' }],
        left: `${to.activeGflops.toFixed(1)} GFLOPs (-${flopSavedPct.toFixed(0)}%)`,
        right: `dense ${DENSE_GFLOPS_PER_TOKEN.toFixed(1)}`,
        aria: 'Active FLOPs compared to dense 16-column execution',
      },
    },
    {
      title: 'Resident Expert Memory (NNS-9 Elastic Precision)',
      meter: {
        total: to.denseRamMiB,
        parts: [
          { value: to.mode === 'elastic' ? 6 * Q8_COL_MIB : to.denseRamMiB, cls: 'green' },
          { value: to.mode === 'elastic' ? 10 * Q4_COL_MIB : 0, cls: 'amber' },
        ],
        left: `${to.residentRamMiB.toFixed(0)} MiB resident`,
        right: `dense Q8_0 ${to.denseRamMiB.toFixed(0)} MiB`,
        aria: 'Resident expert weight memory with elastic hot Q8_0 and cold Q4_0 columns',
      },
    },
    {
      title: 'Top-6 Cortical Column Logits',
      table: {
        head: ['col', 'g(x)', 'weight', 'prec'],
        rows: topCols.map((c) => ({
          cells: [
            `E${c.i}`,
            c.g.toFixed(3),
            c.kept ? `${(c.w * 100).toFixed(1)}%` : 'skipped',
            to.mode === 'elastic' ? (c.hot ? 'Q8_0' : 'Q4_0') : 'Q8_0',
          ],
          cls: c.kept ? (to.mode === 'elastic' && !c.hot ? 'warn' : 'good') : 'dim',
        })),
      },
    },
    {
      title: 'Cortical Gating & Reuse Math (.nxn)',
      formula:
        'y = Σ_{i ∈ TopK(g(x))} g_i(x) · E_i(x),   g(x) = softmax(W_g x)\n'
        + 'Elastic gate: keep i iff g_i(x) ≥ τ · (1/M) Σ g_j(x)\n'
        + 'NNS-4 key: SHA-256(len(dom)‖dom‖len(x)‖x)  → 0 FLOPs\n'
        + 'NNS-9 Elastic: hot Q8_0 (34B/32) · cold Q4_0 (18B/32)',
    },
    {
      title: 'Neuro-Synaptic Trace',
      log: to.log.length ? to.log : [{ text: 'awaiting ThalamusMux packet', cls: '' }],
    },
  ];
}

export default {
  title: 'Neuro-Synaptic .nxn Cortical Gate & Reuse Cache',
  camera: { pos: [0, 7.6, 22.8], target: [0, 0.3, 0], fov: 40 },
  legend: [
    ['violet', 'ThalamusMux / active Q8_0 column'],
    ['cyan', 'NNS-4 Reuse Cache / active gate halo'],
    ['green', 'reuse hit / hot Q8_0 / output Σ'],
    ['amber', 'elastic cold Q4_0 column'],
    ['muted', 'dormant / pruned column'],
  ],
  modes: {
    label: 'Cortical policy',
    value: 'topk',
    options: [
      { id: 'topk', label: 'Top-k sparse cortical gate + Reuse' },
      { id: 'elastic', label: 'Elastic adaptive threshold τ + Q4_0 cold' },
      { id: 'reuse', label: 'NNS-4 Exact/Step Reuse Cache focus' },
      { id: 'dense', label: 'Dense baseline (16/16 columns, 0% skip)' },
    ],
  },
  params: [
    { id: 'topK', label: 'Top-k columns', min: 2, max: 12, step: 1, value: 4 },
    { id: 'tau', label: 'Elastic τ', min: 0.4, max: 2.4, step: 0.2, value: 1.2, format: (v) => v.toFixed(1) },
    { id: 'reuseOn', label: 'NNS-4 Reuse', min: 0, max: 1, step: 1, value: 1, format: (v) => (v ? 'on' : 'off') },
  ],
  simulate,
  build,
  draw,
  panel,
};
