/**
 * File: site/assets/lab/scenes-gemini/cycle-modes.js
 * Purpose: Interactive 3D Visual Lab scene for "Cycle Modes & Hardware Roofline
 *          Dynamics". Visualizes Low, Balanced (Medium), High, and Ultra cycle
 *          modes ported from `crates/nexus-runtime/src/hardware.rs`
 *          (`auto_configure` and `evaluate_device_tune`) across 3B, 70B, 600B,
 *          and 5.00T swarm scales with:
 *            - L0..L3 CPU Lookahead Router tower
 *            - Active VRAM / Unified Memory slab ring
 *            - Animated PCIe / DDR5 / NVMe / LAN transfer arrows
 *            - Live 3D Roofline ceiling curve:
 *                tok/s = min(pi_peak / F_tok, beta_mem / B_active)
 *            - Honest `FEASIBLE` vs `NOT_FEASIBLE_ON_THIS_PROFILE` gate beacon.
 *
 * Inputs:  User-selected `mode` (`low` | `balanced` | `high` | `ultra`) and
 *          slider params (`scaleIdx`, `vramGb`, `targetTps`) clamped by LabPlayer.
 * Outputs: Pure deterministic simulation snapshots, Three.js geometry in
 *          `ctx.root`, projected labels via `ctx.label()`, and side-panel metrics.
 *
 * Trust boundaries: Local client-side educational simulation; no network I/O,
 *          no host probing, no dynamic code evaluation.
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'` & CWE-79: text only via
 *     LabPlayer's DOM helpers (`textContent`), never `innerHTML`.
 *   - CWE-20 & CWE-400: parameter ranges clamped before math; fixed step count.
 *   - Epistemic integrity (N10/M10 notebook rule 1): roofline ceilings are
 *     explicitly labeled "Analytic Bound", never measured hardware throughput.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

/** Cycle modes mirroring QualityTier::{Low, Medium, High, Ultra} in hardware.rs. */
const CYCLE_MODES = {
  low: {
    label: 'Low (Edge / Battery)',
    ramFrac: 0.28,
    threadFrac: 0.35,
    gpuOffloadPct: 0,
    lookaheadK: 2,
    quant: 'ternary-all',
    bytesPerParam: 0.25,
    kvDtype: 'q4',
    ctxTokens: 1024,
    specBoost: 1.0,
    computeTflops: 1.8,
  },
  balanced: {
    label: 'Balanced (Medium Default)',
    ramFrac: 0.48,
    threadFrac: 0.60,
    gpuOffloadPct: 50,
    lookaheadK: 4,
    quant: 'ternary-hybrid',
    bytesPerParam: 0.34,
    kvDtype: 'q8',
    ctxTokens: 4096,
    specBoost: 1.35,
    computeTflops: 16.0,
  },
  high: {
    label: 'High (Workstation)',
    ramFrac: 0.68,
    threadFrac: 0.85,
    gpuOffloadPct: 85,
    lookaheadK: 6,
    quant: 'q4_0',
    bytesPerParam: 0.56,
    kvDtype: 'q8',
    ctxTokens: 8192,
    specBoost: 1.35,
    computeTflops: 42.0,
  },
  ultra: {
    label: 'Ultra (Full Bandwidth)',
    ramFrac: 0.82,
    threadFrac: 1.00,
    gpuOffloadPct: 100,
    lookaheadK: 8,
    quant: 'q8_0',
    bytesPerParam: 1.06,
    kvDtype: 'f16',
    ctxTokens: 16384,
    specBoost: 1.35,
    computeTflops: 78.0,
  },
};

/** Representative model scales matching N10 notebook + Fourth Mode 5.00T swarm. */
const MODEL_SCALES = [
  { id: '3b', label: '3B Dense', totalB: 3.0, activeB: 3.0, isSwarm: false, layers: 28 },
  { id: '70b', label: '70B Dense', totalB: 70.0, activeB: 70.0, isSwarm: false, layers: 80 },
  { id: '600b', label: '600B-A37B MoE', totalB: 600.0, activeB: 37.0, isSwarm: false, layers: 61 },
  { id: '5t', label: '5.00T Swarm', totalB: 5000.0, activeB: 120.0, isSwarm: true, layers: 128 },
];

/**
 * Evaluate the analytic roofline ceiling matching `evaluate_device_tune` in
 * `crates/nexus-runtime/src/hardware.rs` plus dual compute/memory ceiling:
 *   tok/s = min(pi_peak / F_tok, beta_mem / B_active) * spec_boost
 *
 * @param {object} cfg       Cycle mode config.
 * @param {object} model     Selected model scale.
 * @param {number} vramGb    Host VRAM / Unified memory budget (GiB).
 * @param {number} targetTps Desired interactive decode speed (tok/s).
 * @returns {object}
 */
function evaluateRoofline(cfg, model, vramGb, targetTps) {
  const dramBwGb = 75.0; // Dual-channel DDR5
  const vramBwGb = vramGb >= 128 ? 800.0 : 936.0; // Unified LPDDR5X / GDDR6X
  const pcieBwGb = 24.0; // PCIe 4.0 x16 sustained
  const nvmeBwGb = 6.0;  // PCIe Gen4 NVMe
  const lanBwGb = 1.1;   // 10 GbE peer swarm link

  const totalWeightGb = (model.totalB * cfg.bytesPerParam);
  const activeWeightGb = (model.activeB * cfg.bytesPerParam);
  const kvGb = (cfg.ctxTokens * (cfg.kvDtype === 'f16' ? 0.00009 : cfg.kvDtype === 'q8' ? 0.00005 : 0.00003));
  const usableBudgetGb = vramGb * cfg.ramFrac;
  const fullFitsVram = (totalWeightGb + kvGb) <= usableBudgetGb && cfg.gpuOffloadPct > 0;
  const hostRamGb = Math.max(32, vramGb * 2);
  const fullFitsHostRam = (totalWeightGb + kvGb) <= hostRamGb;

  // Effective memory bandwidth across the active tier boundary.
  const offload = cfg.gpuOffloadPct / 100;
  let betaMemGb = dramBwGb;
  let activeTier = 'DDR5 Host RAM';
  let limitingFactor = 'within_roofline';

  if (model.isSwarm) {
    // Distributed 5.00T swarm bounded by inter-node link + per-shard residency.
    betaMemGb = Math.min(pcieBwGb, lanBwGb * 6.5);
    activeTier = 'Multi-Node Swarm (LAN/TB4)';
  } else if (fullFitsVram) {
    betaMemGb = dramBwGb * (1 - offload) + vramBwGb * offload;
    activeTier = offload >= 0.8 ? 'VRAM Resident' : 'Hybrid VRAM + DDR5';
  } else if (fullFitsHostRam) {
    betaMemGb = Math.min(dramBwGb, pcieBwGb * (0.6 + 0.4 * offload) + dramBwGb * 0.45);
    activeTier = 'PCIe Slab Spill + DDR5';
  } else {
    betaMemGb = nvmeBwGb;
    activeTier = 'NVMe Cold Slice Stream';
  }

  // Zero-skipping sparsity factor matching hardware.rs (0.72 when ternary enabled).
  const sparsity = cfg.quant.startsWith('ternary') ? 0.72 : 1.0;
  const bActiveGb = Math.max(0.12, activeWeightGb * sparsity + kvGb * 0.08);
  // FLOPs per generated token ~ 2 * active parameters (in GFLOPs).
  const fTokGflops = Math.max(1.0, 2.0 * model.activeB);
  const piPeakGflops = cfg.computeTflops * 1000.0;

  const memBoundTps = betaMemGb / bActiveGb;
  const computeBoundTps = piPeakGflops / fTokGflops;
  const rawRooflineTps = Math.min(computeBoundTps, memBoundTps);
  const analyticBoundTps = Math.round(rawRooflineTps * cfg.specBoost * 100) / 100;

  const ridgeIntensity = piPeakGflops / Math.max(0.1, betaMemGb); // FLOP/Byte
  const opIntensity = fTokGflops / bActiveGb; // FLOP/Byte for batch=1 decode

  const feasible = analyticBoundTps >= targetTps && (!model.isSwarm || vramGb >= 64);
  if (!feasible) {
    if (model.isSwarm && vramGb < 64) limitingFactor = 'swarm_shard_budget';
    else if (!fullFitsHostRam && !model.isSwarm) limitingFactor = 'storage_streaming_bandwidth';
    else if (memBoundTps <= computeBoundTps) limitingFactor = 'memory_bandwidth';
    else limitingFactor = 'compute_ceiling';
  }

  return {
    totalWeightGb,
    activeWeightGb,
    bActiveGb,
    kvGb,
    usableBudgetGb,
    fullFitsVram,
    fullFitsHostRam,
    betaMemGb,
    activeTier,
    fTokGflops,
    piPeakGflops,
    memBoundTps,
    computeBoundTps,
    analyticBoundTps,
    ridgeIntensity,
    opIntensity,
    feasible,
    verdict: feasible ? 'FEASIBLE' : 'NOT_FEASIBLE_ON_THIS_PROFILE',
    limitingFactor,
    buses: { vramBwGb, dramBwGb, pcieBwGb, nvmeBwGb, lanBwGb },
  };
}

/**
 * Simulate the 6-stage hardware preflight and lookahead execution cycle.
 *
 * @param {{ scaleIdx: number, vramGb: number, targetTps: number }} rawParams
 * @param {string} rawMode
 * @returns {{ initial: object, steps: Array<object> }}
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp slider parameters (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(CYCLE_MODES, rawMode) ? rawMode : 'balanced';
  const scaleIdx = clamp(Math.round(rawParams.scaleIdx ?? 1), 0, MODEL_SCALES.length - 1);
  const vramGb = clamp(Math.round(rawParams.vramGb ?? 24), 8, 192);
  const targetTps = clamp(Math.round(rawParams.targetTps ?? 40), 5, 120);

  const cfg = CYCLE_MODES[mode];
  const model = MODEL_SCALES[scaleIdx];
  const roof = evaluateRoofline(cfg, model, vramGb, targetTps);

  const makeSnap = (phase, routerLevel, activeSlab, transferPulse, gateChecked, log) => snap({
    mode,
    cfg,
    model,
    vramGb,
    targetTps,
    roof,
    phase,
    routerLevel,
    activeSlab,
    transferPulse,
    gateChecked,
    log,
  });

  const logs = [];
  const initial = makeSnap('init', 0, 0, 0, false, []);
  const steps = [];

  logs.push({ text: `Profile ${cfg.label} · quant=${cfg.quant} · offload=${cfg.gpuOffloadPct}% · lookahead k=${cfg.lookaheadK}`, cls: 'hot' });
  steps.push({
    title: `1 · Hardware Probe & Tier Selection (${cfg.label})`,
    text: `auto_configure() sets RAM budget to ${(cfg.ramFrac * 100).toFixed(0)}% (${roof.usableBudgetGb.toFixed(1)} GiB of ${vramGb} GiB), ${cfg.quant} weights (${cfg.bytesPerParam} B/param), and lookahead horizon k=${cfg.lookaheadK} for ${model.label}.`,
    dur: 2.1,
    snap: makeSnap('probe', 0, 0, 0.1, false, [...logs]),
  });

  logs.push({ text: `L0 Router computes active parameter bytes: ${roof.bActiveGb.toFixed(2)} GB/tok (${model.activeB}B active)`, cls: 'hot' });
  steps.push({
    title: '2 · L0/L1 CPU Lookahead Router Scheduling',
    text: `The L0 router inspects upcoming layers (horizon k=${cfg.lookaheadK}) while L1 pins hot embeddings, norms, and active KV cache (${(roof.kvGb * 1024).toFixed(0)} MiB).`,
    dur: 1.9,
    snap: makeSnap('router', 1, 1, 0.45, false, [...logs]),
  });

  logs.push({ text: `L2/L3 Prefetch bus: ${roof.activeTier} @ ${roof.betaMemGb.toFixed(1)} GB/s`, cls: roof.fullFitsVram ? 'good' : 'warn' });
  steps.push({
    title: `3 · Slab Ring Prefetch (${roof.activeTier})`,
    text: roof.fullFitsVram
      ? `Entire ${model.label} working set (${roof.totalWeightGb.toFixed(1)} GB) fits inside the VRAM/Unified slab ring; zero PCIe or NVMe stalls occur during decode.`
      : `Model weights (${roof.totalWeightGb.toFixed(1)} GB) exceed usable budget (${roof.usableBudgetGb.toFixed(1)} GB). L2 DDR5 and L3 ${model.isSwarm ? 'Swarm QUIC' : 'NVMe'} stream slabs into the active ring over ${roof.activeTier}.`,
    dur: 2.0,
    snap: makeSnap('prefetch', 2, 3, 0.85, false, [...logs]),
  });

  logs.push({ text: `Decode sweep: active ring cycles 8 slabs (AI = ${roof.opIntensity.toFixed(2)} FLOP/B vs ridge ${roof.ridgeIntensity.toFixed(1)})`, cls: 'hot' });
  steps.push({
    title: '4 · Active Slab Ring Execution Sweep',
    text: `Single-stream decode has low operational intensity (${roof.opIntensity.toFixed(2)} FLOP/Byte < ridge ${roof.ridgeIntensity.toFixed(1)} FLOP/Byte), placing execution squarely on the memory-bandwidth slope of the roofline.`,
    dur: 2.0,
    snap: makeSnap('sweep', 3, 5, 1.0, false, [...logs]),
  });

  logs.push({
    text: `Roofline ceiling = ${roof.analyticBoundTps.toFixed(2)} tok/s vs target ${targetTps} tok/s -> ${roof.verdict}`,
    cls: roof.feasible ? 'good' : 'bad',
  });
  steps.push({
    title: `5 · Roofline Feasibility Gate: ${roof.verdict}`,
    text: roof.feasible
      ? `Analytic optimistic ceiling (${roof.analyticBoundTps.toFixed(2)} tok/s) meets the ${targetTps} tok/s target on ${roof.activeTier}. Marked FEASIBLE (analytic preflight; empirical benchmark still required).`
      : `Analytic optimistic ceiling (${roof.analyticBoundTps.toFixed(2)} tok/s) falls below ${targetTps} tok/s due to ${roof.limitingFactor}. Gate fails closed with NOT_FEASIBLE_ON_THIS_PROFILE.`,
    dur: 2.5,
    snap: makeSnap('verdict', 3, 7, 0.5, true, [...logs]),
  });

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/**
 * Build the 3D execution cycler: L0..L3 Lookahead Router tower (left), Active
 * VRAM Slab Ring (center), PCIe/DDR5/NVMe transfer arrows + packets, and a 3D
 * Roofline Curve backdrop with live operating point and feasibility beacon.
 */
function build(ctx) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // Left: L0..L3 CPU Lookahead Router stack.
  const routerGroup = new THREE.Group();
  routerGroup.position.set(-5.8, 0.2, 0.6);
  root.add(routerGroup);
  const routerTiers = [];
  const tierNames = ['L0 Lookahead Router', 'L1 Pinned Trunk & KV', 'L2 DDR5 Prefetch', 'L3 NVMe / Swarm Cold'];
  const tierColors = ['accent', 'cyan', 'amber', 'violet'];
  for (let i = 0; i < 4; i++) {
    const y = 2.2 - i * 1.45;
    const slab = ctx.box(2.8, 0.82, 2.0, tierColors[i], { opacity: 0.45, edgeColor: tierColors[i], edgeOpacity: 0.85 });
    slab.position.set(0, y, 0);
    routerGroup.add(slab);
    routerTiers.push({ mesh: slab, color: tierColors[i], y });
    ctx.label(`tier-${i}`).set(tierNames[i], '', 'plain').at(-5.8, y + 0.68, 0.6).show();
  }

  // Center: Active VRAM Slab Ring (8 radial slabs mounted on a glowing torus).
  const ringGroup = new THREE.Group();
  ringGroup.position.set(0.1, 0.2, 0.8);
  root.add(ringGroup);
  const baseTorus = new THREE.Mesh(
    new THREE.TorusGeometry(2.55, 0.12, 14, 48),
    ctx.mat('accent', { opacity: 0.55, emissive: 0.25 }),
  );
  baseTorus.rotation.x = Math.PI * 0.5;
  ringGroup.add(baseTorus);

  const slabs = [];
  for (let i = 0; i < 8; i++) {
    const ang = (i / 8) * Math.PI * 2;
    const slab = ctx.box(0.85, 1.35, 0.55, 'surface-2', { opacity: 0.55, edgeColor: 'border-strong', edgeOpacity: 0.8 });
    slab.position.set(Math.cos(ang) * 2.55, 0.45, Math.sin(ang) * 2.55);
    slab.rotation.y = -ang;
    ringGroup.add(slab);
    slabs.push({ mesh: slab, ang });
  }
  ctx.label('ring-lbl').set('Active VRAM / Slab Ring', '', 'title').at(0.1, -1.6, 0.8).show();

  // Bus transfer pipe & moving data packets (Router -> Slab Ring).
  const busTube = new THREE.Mesh(
    new THREE.CylinderGeometry(0.11, 0.11, 2.5, 12),
    ctx.mat('cyan', { opacity: 0.5 }),
  );
  busTube.rotation.z = Math.PI * 0.5;
  busTube.position.set(-3.1, 0.2, 0.7);
  root.add(busTube);
  const busArrow = new THREE.Mesh(
    new THREE.ConeGeometry(0.28, 0.55, 12),
    ctx.mat('cyan', { emissive: 0.35 }),
  );
  busArrow.rotation.z = -Math.PI * 0.5;
  busArrow.position.set(-1.75, 0.2, 0.7);
  root.add(busArrow);

  const packets = [];
  const pktGeom = new THREE.SphereGeometry(0.24, 12, 12);
  for (let i = 0; i < 3; i++) {
    const pkt = new THREE.Mesh(pktGeom, ctx.mat('amber', { emissive: 0.5 }));
    root.add(pkt);
    packets.push(pkt);
  }

  // Right/Back: 3D Roofline Ceiling Curve (Log-style schematic slope + flat ceiling).
  const roofGroup = new THREE.Group();
  roofGroup.position.set(5.4, -1.3, -0.6);
  root.add(roofGroup);

  const frameBack = ctx.box(4.6, 4.0, 0.12, 'surface', { opacity: 0.35, edgeColor: 'border-strong', edgeOpacity: 0.7 });
  frameBack.position.set(0, 2.0, -0.1);
  roofGroup.add(frameBack);

  const roofLine = ctx.line([
    [-2.0, 0.3, 0.05],
    [-0.2, 3.2, 0.05],
    [2.0, 3.2, 0.05],
  ], 'cyan', 1.0);
  const targetLine = ctx.line([
    [-2.0, 2.0, 0.06],
    [2.0, 2.0, 0.06],
  ], 'amber', 0.85);
  roofGroup.add(roofLine, targetLine);

  const opDot = new THREE.Mesh(new THREE.SphereGeometry(0.26, 14, 14), ctx.mat('green', { emissive: 0.55 }));
  roofGroup.add(opDot);

  // Feasibility Gate Beacon atop the roofline panel.
  const gateBeacon = new THREE.Mesh(new THREE.OctahedronGeometry(0.45, 0), ctx.mat('green', { emissive: 0.5 }));
  gateBeacon.position.set(0, 4.65, 0);
  roofGroup.add(gateBeacon);

  ctx.label('roof-title').set('Hardware Roofline Ceiling', 'min(π_peak/F_tok, β_mem/B_active)', 'title').at(5.4, 3.3, -0.6).show();

  return { root, routerTiers, ringGroup, slabs, packets, roofGroup, targetLine, opDot, gateBeacon };
}

/**
 * Draw interpolated hardware cycler frame: spins active slab ring, pulses
 * transfer packets along the PCIe/DDR5/NVMe bus, positions operating point on
 * the roofline curve, and flips the feasibility gate beacon.
 */
function draw(view, from, to, k, ctx) {
  const roof = to.roof;
  const cfg = to.cfg;

  // Highlight active L0..L3 router tiers up to current routerLevel.
  for (let i = 0; i < view.routerTiers.length; i++) {
    const t = view.routerTiers[i];
    const hot = i <= (to.routerLevel ?? 0);
    ctx.paint(t.mesh, t.color, { opacity: hot ? 0.85 : 0.25, emissive: hot ? 0.32 : 0.04 });
  }

  // Rotate slab ring gently and color slabs according to GPU offload + active position.
  const activeStart = to.activeSlab ?? 0;
  const offloadedCount = Math.round((cfg.gpuOffloadPct / 100) * 8);
  view.ringGroup.rotation.y = lerp((from.activeSlab ?? 0) * 0.35, activeStart * 0.35, k);
  for (let i = 0; i < view.slabs.length; i++) {
    const s = view.slabs[i];
    const isActive = i === activeStart % 8 || i === (activeStart + 1) % 8;
    const isGpu = i < offloadedCount;
    const col = isActive ? 'green' : isGpu ? 'accent' : 'amber';
    ctx.paint(s.mesh, col, { opacity: isActive ? 0.92 : isGpu ? 0.62 : 0.32, emissive: isActive ? 0.42 : 0.1 });
  }

  // Animate transfer packets along the router -> ring bus.
  const pulse = lerp(from.transferPulse ?? 0, to.transferPulse ?? 0, k);
  for (let i = 0; i < view.packets.length; i++) {
    const pkt = view.packets[i];
    const phase = (k + i / view.packets.length) % 1;
    pkt.position.set(lerp(-4.35, -1.75, phase), 0.2 + Math.sin(phase * Math.PI) * 0.28, 0.7);
    pkt.visible = pulse > 0.15;
    ctx.paint(pkt, roof.fullFitsVram ? 'green' : 'amber', { emissive: 0.5 });
  }
  ctx.label('bus-lbl').set(roof.activeTier, `${roof.betaMemGb.toFixed(1)} GB/s`, roof.fullFitsVram ? 'good' : 'warn').at(-3.1, 1.05, 0.7).show();

  // Place target line & operating point on roofline chart (log-normalized 0.1..500 tok/s).
  const normY = (tps) => clamp((Math.log10(Math.max(0.05, tps)) + 1.3) / 4.1, 0.08, 0.95) * 3.1 + 0.25;
  const opY = normY(roof.analyticBoundTps);
  const tgtY = normY(to.targetTps);
  const opX = clamp(Math.log10(Math.max(0.1, roof.opIntensity)) / 2.2, -0.9, 0.9) * 1.9;
  view.opDot.position.set(opX, opY, 0.14);
  view.targetLine.position.y = tgtY - 2.0;

  const col = !to.gateChecked ? 'accent' : roof.feasible ? 'green' : 'red';
  ctx.paint(view.opDot, col, { emissive: 0.55 });
  ctx.paint(view.gateBeacon, col, { emissive: 0.5 });
  view.gateBeacon.rotation.y = k * Math.PI * 1.5;

  ctx.label('op-lbl').set(`${roof.analyticBoundTps.toFixed(1)} tok/s`, `target ${to.targetTps}`, col === 'red' ? 'bad' : col === 'green' ? 'good' : 'hot').at(5.4 + opX, -1.3 + opY + 0.55, -0.45).show();
  ctx.label('gate-lbl').set(to.gateChecked ? roof.verdict : 'PREFLIGHT CHECK', `${to.model.label} · ${cfg.quant}`, to.gateChecked ? (roof.feasible ? 'good' : 'bad') : 'hot').at(5.4, 3.95, -0.6).show();
}

/**
 * Render structured side panel with roofline math, working-set meter, and
 * honest analytic-bound notice.
 */
function panel(to) {
  const roof = to.roof;
  const cfg = to.cfg;
  return [
    {
      title: 'Cycle Mode & Roofline Preflight',
      kv: [
        ['cycle mode', cfg.label, 'hot'],
        ['model scale', `${to.model.label} (${to.model.activeB}B active)`],
        ['quant / KV dtype', `${cfg.quant} / ${cfg.kvDtype}`],
        ['GPU offload / lookahead', `${cfg.gpuOffloadPct}% / k=${cfg.lookaheadK}`],
        ['analytic bound (optimistic)', `${roof.analyticBoundTps.toFixed(2)} tok/s`, roof.feasible ? 'good' : 'bad'],
        ['target throughput', `${to.targetTps} tok/s`],
        ['preflight verdict', roof.verdict, roof.feasible ? 'good' : 'bad'],
        ['limiting factor', roof.limitingFactor, roof.feasible ? 'good' : 'warn'],
      ],
    },
    {
      title: 'Active Working Set vs Usable Budget',
      meter: {
        label: 'Residency',
        total: Math.max(roof.usableBudgetGb, roof.totalWeightGb + roof.kvGb),
        parts: [
          { value: Math.min(roof.usableBudgetGb, roof.activeWeightGb), cls: 'ok' },
          { value: Math.max(0, roof.totalWeightGb - roof.activeWeightGb), cls: roof.fullFitsVram ? 'used' : 'over' },
        ],
        marks: [{ value: roof.usableBudgetGb, cls: 'mark' }],
        left: `Total ${roof.totalWeightGb.toFixed(1)} GB (active ${roof.activeWeightGb.toFixed(1)} GB)`,
        right: `Budget ${roof.usableBudgetGb.toFixed(1)} GB`,
      },
    },
    {
      title: 'Memory Hierarchy Tiers',
      table: {
        head: ['tier', 'bandwidth', 'role'],
        rows: [
          { cells: ['VRAM / Unified', `${roof.buses.vramBwGb} GB/s`, 'Active slab ring'], cls: roof.fullFitsVram ? 'good' : '' },
          { cells: ['DDR5 Host RAM', `${roof.buses.dramBwGb} GB/s`, 'L1/L2 prefetch'], cls: !roof.fullFitsVram && roof.fullFitsHostRam ? 'hot' : '' },
          { cells: ['PCIe 4.0 x16', `${roof.buses.pcieBwGb} GB/s`, 'Host ↔ GPU spill'], cls: '' },
          { cells: ['NVMe / 10GbE', `${to.model.isSwarm ? roof.buses.lanBwGb : roof.buses.nvmeBwGb} GB/s`, 'Cold slice / swarm'], cls: !roof.fullFitsHostRam || to.model.isSwarm ? 'bad' : '' },
        ],
      },
    },
    {
      title: 'Preflight Trace',
      log: to.log || [],
    },
    {
      title: 'Roofline Equations (hardware.rs)',
      formula: [
        `tok/s_roof = min(π_peak / F_tok, β_mem / B_active) · S_spec`,
        `  π_peak / F_tok  = ${roof.piPeakGflops.toFixed(0)} GF/s / ${roof.fTokGflops.toFixed(1)} GF = ${roof.computeBoundTps.toFixed(1)} tok/s`,
        `  β_mem / B_active = ${roof.betaMemGb.toFixed(1)} GB/s / ${roof.bActiveGb.toFixed(2)} GB = ${roof.memBoundTps.toFixed(2)} tok/s`,
        `  Analytic Bound  = ${roof.analyticBoundTps.toFixed(2)} tok/s (spec ×${cfg.specBoost})`,
      ].join('\n'),
    },
    {
      note: 'Analytic Bound only (evaluate_device_tune in hardware.rs), never a measured benchmark. Single-node consumer hosts honestly return NOT_FEASIBLE_ON_THIS_PROFILE for 600B @ 100 tok/s.',
    },
  ];
}

export default {
  title: 'Cycle Modes & Hardware Roofline Dynamics',
  camera: { pos: [1.5, 6.2, 16.4], target: [0.3, 0.3, 0], fov: 39 },
  legend: [
    ['accent', 'VRAM-offloaded slab / L0 router'],
    ['green', 'Active executing slab / FEASIBLE'],
    ['cyan', 'L1 trunk / roofline ceiling'],
    ['amber', 'DDR5/PCIe spill / target speed'],
    ['red', 'NOT_FEASIBLE_ON_THIS_PROFILE'],
  ],
  modes: {
    label: 'Cycle Mode',
    value: 'balanced',
    options: [
      { id: 'low', label: 'Low (28% RAM · CPU SIMD · ternary-all)' },
      { id: 'balanced', label: 'Balanced (48% RAM · 50% GPU · ternary-hybrid)' },
      { id: 'high', label: 'High (68% RAM · 85% GPU · q4_0)' },
      { id: 'ultra', label: 'Ultra (82% RAM · 100% GPU · q8_0)' },
    ],
  },
  params: [
    {
      id: 'scaleIdx',
      label: 'Model Scale',
      min: 0,
      max: 3,
      step: 1,
      value: 1,
      format: (v) => (MODEL_SCALES[clamp(Math.round(v), 0, 3)] || MODEL_SCALES[1]).label,
    },
    { id: 'vramGb', label: 'Host VRAM/Unified', min: 8, max: 192, step: 8, value: 24, unit: 'GiB' },
    { id: 'targetTps', label: 'Target Speed', min: 5, max: 120, step: 5, value: 40, unit: 'tok/s' },
  ],
  simulate,
  build,
  draw,
  panel,
};
