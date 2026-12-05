/**
 * File: site/assets/lab/scenes-gemini/dynamic-slicing.js
 * Purpose: Gemini 3D Visual Lab scene — "Elastic M × #B Memory-Roofline Slicer".
 *          Visualizes the three-tier memory hierarchy of elastic model slicing:
 *            Tier 1: NVMe / Disk model slab stack (full parameter store M)
 *            Tier 2: Host RAM circular staging ring (pinned DMA admission gate)
 *            Tier 3: GPU / Active VRAM compute core (active window B_active)
 *          Animated PCIe / DMA transfer packets flow along 3D conduits between tiers.
 *          Under host memory pressure, the effective budget shrinks dynamically and
 *          oversized slabs partition elastically (slice -> 1/2a + 1/2b, floor 1 MiB)
 *          while live roofline telemetry computes tok/s = min(pi_peak, beta_mem / W_active).
 *
 * Inputs:  Validated parameters { budget, bw, activeB } and mode ('elastic' | 'moe' |
 *          'steady') from LabPlayer (core.js); user orbit and timeline controls.
 * Outputs: Pure snapshot sequence ({ initial, steps, all }), Three.js scene mounted
 *          under ctx.root, projected labels via ctx.label, and telemetry side panel.
 *
 * Security controls:
 *   - CWE-79 / CSP (script-src 'self', style-src 'self'): zero HTML strings, zero
 *     innerHTML, zero inline styles; all text passes through LabPlayer's textContent APIs.
 *   - CWE-20 (Input Validation): parameters defensively clamped and mode allow-listed.
 *   - CWE-400 (Resource Exhaustion): strict simulation step guard (<= 160 iterations),
 *     minimum slice floor (1 MiB prevents infinite halving), and zero per-frame Three.js
 *     geometry/material allocations in draw(); geometries disposed cleanly via ctx.root.
 *   - Deterministic seeded PRNG (illustrative SHA-256 hex prefixes only; never for crypto).
 *
 * Dependencies: ../core.js (Three.js r187, theme-synced material cache, LabPlayer).
 */

import { THREE, lerp, clamp, bytes, snap, rng } from '../core.js';

const GiB = 1024 ** 3;
const MiB = 1024 ** 2;
const MIN_SLICE = 1 * MiB;
const BYTES_PER_PARAM_Q4 = 0.5625; // Q4_K_M effective ~4.5 bits/param
const GPU_PEAK_TFLOPS = 80;        // illustrative workstation FP16/BF16 tensor peak (80 TFLOP/s)
const PCIE_GEN4_GBS = 24;          // practical PCIe Gen4 x16 sustained H2D DMA ceiling (GB/s)
const NVME_GEN4_GBS = 6.4;         // sustained NVMe positional read bandwidth (GB/s)
const VALID_MODES = new Set(['elastic', 'moe', 'steady']);

/**
 * Compute roofline metrics for a given active parameter window and effective bandwidth.
 *
 * @param {number} activeB  - Active parameters in billions (B_active).
 * @param {number} effBwGbs - Effective memory/DMA bandwidth in GB/s (beta_eff).
 * @returns {object} Roofline breakdown: W_active, piPeak, memCeiling, tokSec, regime, ridge.
 */
function computeRoofline(activeB, effBwGbs) {
  const wActiveGb = Math.max(0.25, activeB * BYTES_PER_PARAM_Q4);
  const flopsPerTokT = (2 * activeB) / 1000; // 2 FLOPs/param in TFLOPs
  const piPeak = GPU_PEAK_TFLOPS / Math.max(1e-6, flopsPerTokT);
  const memCeiling = effBwGbs / wActiveGb;
  const tokSec = Math.min(piPeak, memCeiling);
  const intensity = (2 * activeB) / wActiveGb; // FLOP / Byte at batch=1
  const ridge = (GPU_PEAK_TFLOPS * 1000) / Math.max(1, effBwGbs);
  const regime = tokSec >= piPeak - 0.01 ? 'compute-bound' : 'memory-bound';
  return { wActiveGb, piPeak, memCeiling, tokSec, intensity, ridge, regime };
}

/**
 * Partition the model tensor groups into forward-order slabs bounded by maxSlice.
 *
 * @param {number} activeB  - Active billions of parameters.
 * @param {number} maxSlice - Initial max slice byte budget.
 * @param {boolean} isMoe   - True for MoE sparse active window mode.
 * @returns {Array<object>} Planned slab definitions.
 */
function buildPlan(activeB, maxSlice, isMoe) {
  const totalBytes = Math.round(activeB * BYTES_PER_PARAM_Q4 * (isMoe ? 2.6 : 1.0) * GiB);
  const specs = isMoe
    ? [
      { name: 'tok_embd + norm', frac: 0.08, tier: 'core', active: true },
      { name: 'L0-7 attn + shared', frac: 0.14, tier: 'core', active: true },
      { name: 'L0-7 MoE hot experts', frac: 0.16, tier: 'expert-hot', active: true },
      { name: 'L0-7 MoE cold experts', frac: 0.16, tier: 'expert-cold', active: false },
      { name: 'L8-15 attn + shared', frac: 0.14, tier: 'core', active: true },
      { name: 'L8-15 MoE hot experts', frac: 0.16, tier: 'expert-hot', active: true },
      { name: 'L8-15 MoE cold experts', frac: 0.10, tier: 'expert-cold', active: false },
      { name: 'lm_head + out_norm', frac: 0.06, tier: 'core', active: true },
    ]
    : [
      { name: 'tok_embd (head)', frac: 0.10, tier: 'core', active: true },
      { name: 'blk.0-5 QKV+FFN', frac: 0.22, tier: 'core', active: true },
      { name: 'blk.6-11 QKV+FFN', frac: 0.22, tier: 'core', active: true },
      { name: 'blk.12-17 QKV+FFN', frac: 0.22, tier: 'core', active: true },
      { name: 'blk.18-23 QKV+FFN', frac: 0.16, tier: 'core', active: true },
      { name: 'lm_head (tail)', frac: 0.08, tier: 'core', active: true },
    ];

  const out = [];
  for (const sp of specs) {
    const rawBytes = Math.max(64 * MiB, Math.round(totalBytes * sp.frac));
    const parts = clamp(Math.ceil(rawBytes / Math.max(MIN_SLICE, maxSlice)), 1, 3);
    for (let i = 0; i < parts; i++) {
      out.push({
        id: `s${out.length}`,
        name: parts > 1 ? `${sp.name} [${i + 1}/${parts}]` : sp.name,
        bytes: Math.round(rawBytes / parts),
        tier: sp.tier,
        active: sp.active,
        parent: null,
      });
    }
  }
  return out;
}

/**
 * Simulate multi-tier NVMe -> Host RAM -> GPU VRAM slicing with elastic budget pressure
 * and live roofline throughput evaluation.
 *
 * @param {object} rawParams - { budget: 4..24, bw: 32..512, activeB: 4..32 }
 * @param {string} rawMode   - 'elastic' | 'moe' | 'steady'
 * @returns {{ initial: object, steps: Array<object>, all: Array<object> }}
 * Security: clamps inputs (CWE-20), allow-lists mode, bounds loop iterations (CWE-400).
 */
function simulate(rawParams, rawMode) {
  // SECURITY: validate and clamp every caller parameter before computing byte budgets (CWE-20).
  const budgetGiB = clamp(Number(rawParams.budget) || 10, 4, 24);
  const bwGbs = clamp(Number(rawParams.bw) || 160, 32, 512);
  const activeB = clamp(Number(rawParams.activeB) || 12, 4, 32);
  const mode = VALID_MODES.has(rawMode) ? rawMode : 'elastic';

  const isMoe = mode === 'moe';
  const hasPressure = mode === 'elastic';
  const budget = budgetGiB * GiB;
  const hostTotal = 28 * GiB;
  const minFree = 2 * GiB;
  const vramCap = Math.max(4 * GiB, Math.round(activeB * BYTES_PER_PARAM_Q4 * 0.45 * GiB));
  const workers = 2;
  const maxSlice = Math.min(budget, Math.max(MIN_SLICE, Math.floor(budget / (workers + 1))));

  const plan = buildPlan(activeB, maxSlice, isMoe);
  const rand = rng(41 + budgetGiB * 17 + bwGbs + activeB * 13);
  const shortSha = () => Array.from({ length: 8 }, () => '0123456789abcdef'[Math.floor(rand() * 16)]).join('');

  const slices = plan.map((s, idx) => ({
    ...s,
    idx,
    state: s.active ? 'disk' : 'skipped',
    bay: -1,
    sha: '',
  }));
  const all = new Map(slices.map((s) => [s.id, { id: s.id, name: s.name, bytes: s.bytes, parent: null, tier: s.tier }]));
  const queue = slices.filter((s) => s.active).map((s) => s.id);
  const totalModelBytes = slices.reduce((a, s) => a + s.bytes, 0);
  const activeTotalBytes = slices.filter((s) => s.active).reduce((a, s) => a + s.bytes, 0);

  const initRoof = computeRoofline(activeB, bwGbs);
  const state = {
    mode,
    budget,
    effective: budget,
    hostTotal,
    minFree,
    hog: 0,
    vramCap,
    ramBytes: 0,
    vramBytes: 0,
    peakRam: 0,
    slices,
    bays: Array(6).fill(null), // 6 radial staging bays in Host RAM ring
    vramActiveId: null,
    dmaNvmeActive: false,
    dmaPcieActive: false,
    focus: null,
    phase: 'init',
    activeB,
    totalB: isMoe ? Math.round(activeB * 2.6) : activeB,
    bwGbs,
    effBwGbs: bwGbs,
    roof: initRoof,
    completed: 0,
    completedBytes: 0,
    skippedBytes: totalModelBytes - activeTotalBytes,
    splits: 0,
    events: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.6) => {
    steps.push({ title, text, dur, snap: snap(state) });
  };

  const byId = () => new Map(state.slices.map((s) => [s.id, s]));
  const recomputeEff = () => {
    const avail = Math.max(0, hostTotal - state.ramBytes - state.hog);
    state.effective = Math.min(budget, state.ramBytes + Math.max(0, avail - minFree));
    const spillPenalty = state.hog > 0 ? Math.min(bwGbs, PCIE_GEN4_GBS * 1.4) : bwGbs;
    state.effBwGbs = state.splits > 0 && state.hog > 0 ? Math.min(bwGbs, PCIE_GEN4_GBS) : spillPenalty;
    state.roof = computeRoofline(activeB, state.effBwGbs);
  };

  push(
    `M × #B Memory-Roofline Plan (${state.totalB}B total · ${activeB}B active)`,
    `Total store M = ${bytes(totalModelBytes)} on NVMe; active parameter window B_active = ${activeB}B (${bytes(activeTotalBytes)} at Q4_K_M 4.5 bpw). Host RAM staging ring budget = ${bytes(budget)} (max slice ${bytes(maxSlice)}). Roofline ceiling = ${initRoof.tokSec.toFixed(1)} tok/s (${initRoof.regime}).`,
    2.6,
  );

  let dispatched = 0;
  let pressureTriggered = false;
  let pressureReleased = false;
  // SECURITY: strict loop bound guarantees finite timeline even under extreme split pressure (CWE-400).
  let guard = 0;
  while ((queue.length || state.bays.some(Boolean) || state.vramActiveId) && guard++ < 160) {
    // Trigger scripted external memory pressure mid-run in 'elastic' mode.
    if (hasPressure && !pressureTriggered && dispatched === 2) {
      pressureTriggered = true;
      state.hog = Math.round(hostTotal - minFree - Math.max(1.5 * GiB, budget * 0.28));
      recomputeEff();
      state.dmaNvmeActive = false;
      state.dmaPcieActive = false;
      state.focus = null;
      state.phase = 'pressure';
      state.events.push({
        text: `pressure: host RAM hog ${bytes(state.hog)} -> eff budget ${bytes(state.effective)}`,
        cls: 'warn',
      });
      push(
        'Host RAM pressure clamps effective budget',
        `An external workload claims ${bytes(state.hog)} of host RAM. Headroom = avail − min_free shrinks the effective staging ring ceiling from ${bytes(budget)} down to ${bytes(state.effective)}. Oversized queued slabs must elastically partition before DMA admission.`,
        2.3,
      );
    }

    // Release memory pressure after elastic re-slicing has demonstrated adaptation.
    if (hasPressure && pressureTriggered && !pressureReleased && dispatched >= 5 && state.splits > 0) {
      pressureReleased = true;
      state.hog = 0;
      recomputeEff();
      state.focus = null;
      state.phase = 'restore';
      state.events.push({
        text: `restore: effective budget recovered to ${bytes(state.effective)}`,
        cls: 'good',
      });
      push(
        'Memory pressure clears · roofline restored',
        `External RAM hog exits. Effective staging ceiling rebounds to ${bytes(budget)} and effective bandwidth restores to ${state.effBwGbs.toFixed(0)} GB/s (${state.roof.tokSec.toFixed(1)} tok/s).`,
        2.0,
      );
    }

    // Step 1: If a slice is currently executing on GPU VRAM, complete compute & release.
    if (state.vramActiveId) {
      const m = byId();
      const s = m.get(state.vramActiveId);
      if (s) {
        s.state = 'done';
        state.vramBytes = 0;
        state.vramActiveId = null;
        state.completed += 1;
        state.completedBytes += s.bytes;
        state.dmaNvmeActive = false;
        state.dmaPcieActive = false;
        state.focus = s.id;
        state.phase = 'release';
        recomputeEff();
        push(
          `GPU finishes ${s.name} · release active window`,
          `GEMV/GEMM complete on ${bytes(s.bytes)} (SHA-256 ${s.sha}… verified). Roofline rate ${state.roof.tokSec.toFixed(1)} tok/s (${state.roof.regime}). Active VRAM window freed for the next staged slab.`,
          1.25,
        );
      }
    }

    // Step 2: Promote oldest staged slice from Host RAM ring -> GPU VRAM over PCIe H2D DMA.
    const stagedBay = state.bays.findIndex((id) => id !== null);
    if (stagedBay >= 0 && !state.vramActiveId) {
      const id = state.bays[stagedBay];
      const m = byId();
      const s = m.get(id);
      if (s) {
        state.bays[stagedBay] = null;
        state.ramBytes = Math.max(0, state.ramBytes - s.bytes);
        s.bay = -1;
        s.state = 'vram';
        state.vramActiveId = id;
        state.vramBytes = s.bytes;
        state.dmaNvmeActive = false;
        state.dmaPcieActive = true;
        state.focus = id;
        state.phase = 'h2d';
        dispatched += 1;
        recomputeEff();
        const dmaMs = (s.bytes / GiB) / PCIE_GEN4_GBS * 1000;
        push(
          `PCIe H2D DMA: ${s.name} → GPU VRAM`,
          `Stream ${bytes(s.bytes)} from Host RAM bay ${stagedBay} into the active GPU compute core (~${dmaMs.toFixed(0)} ms @ ${PCIE_GEN4_GBS} GB/s PCIe). Active compute evaluates at ${state.roof.tokSec.toFixed(1)} tok/s.`,
          1.5,
        );
        continue;
      }
    }

    // Step 3: Admit next queued slab from NVMe -> Host RAM staging ring, or elastically split!
    if (queue.length) {
      const m = byId();
      const id = queue[0];
      const s = m.get(id);
      const freeBay = state.bays.indexOf(null);
      recomputeEff();

      if (freeBay >= 0 && state.ramBytes + s.bytes <= state.effective) {
        queue.shift();
        s.state = 'ram';
        s.bay = freeBay;
        s.sha = shortSha();
        state.bays[freeBay] = id;
        state.ramBytes += s.bytes;
        state.peakRam = Math.max(state.peakRam, state.ramBytes);
        state.dmaNvmeActive = true;
        state.dmaPcieActive = false;
        state.focus = id;
        state.phase = 'stage';
        const nvmeMs = (s.bytes / GiB) / NVME_GEN4_GBS * 1000;
        push(
          `NVMe DMA stage: ${s.name} → RAM Bay ${freeBay}`,
          `Admitted (${bytes(state.ramBytes)} ≤ effective ${bytes(state.effective)}). Positional read from NVMe (~${nvmeMs.toFixed(0)} ms @ ${NVME_GEN4_GBS} GB/s), hashed SHA-256 ${s.sha}… into pinned Host RAM bay ${freeBay}.`,
          1.45,
        );
      } else if (state.ramBytes === 0 && s.bytes > MIN_SLICE * 2) {
        // Elastic dynamic re-slice: bisect slab into two half-slabs while enforcing >= 1 MiB floor.
        const idx = state.slices.findIndex((x) => x.id === id);
        const half = Math.floor(s.bytes / 2);
        const a = { ...s, id: `${id}a`, name: `${s.name} ½a`, bytes: half, parent: id, state: 'disk', bay: -1 };
        const b = { ...s, id: `${id}b`, name: `${s.name} ½b`, bytes: s.bytes - half, parent: id, state: 'disk', bay: -1 };
        state.slices.splice(idx, 1, a, b);
        all.set(a.id, { id: a.id, name: a.name, bytes: a.bytes, parent: id, tier: a.tier });
        all.set(b.id, { id: b.id, name: b.name, bytes: b.bytes, parent: id, tier: b.tier });
        queue.splice(0, 1, a.id, b.id);
        state.splits += 1;
        state.dmaNvmeActive = false;
        state.dmaPcieActive = false;
        state.focus = a.id;
        state.phase = 'split';
        recomputeEff();
        state.events.push({
          text: `elastic-split: ${s.name} (${bytes(s.bytes)}) → 2 × ${bytes(half)}`,
          cls: 'hot',
        });
        push(
          `Elastic re-slice: ${s.name} → ½a + ½b`,
          `Slab (${bytes(s.bytes)}) exceeds effective RAM ceiling (${bytes(state.effective)}) with 0 bytes in flight. Slicer cuts on tensor row boundaries into 2 × ${bytes(half)} so execution continues under tight RAM without OOM.`,
          1.95,
        );
      } else if (state.ramBytes === 0 && state.hog > 0) {
        // Fallback safety valve if floor reached while hog is active.
        state.hog = 0;
        pressureReleased = true;
        recomputeEff();
      }
    }
  }

  state.dmaNvmeActive = false;
  state.dmaPcieActive = false;
  state.focus = null;
  state.phase = 'done';
  recomputeEff();

  push(
    `Roofline sweep complete · ${state.roof.tokSec.toFixed(1)} tok/s`,
    `Streamed ${bytes(state.completedBytes)} across ${state.completed} verified slices${isMoe ? ` (skipping ${bytes(state.skippedBytes)} of cold MoE experts)` : ''}. Peak Host RAM ${bytes(state.peakRam)} never breached ${bytes(budget)}; elastic splits: ${state.splits}.`,
    2.8,
  );

  return { initial, steps, all: [...all.values()] };
}

/* ---------------------------------------------------------------- 3D Scene */

const VAULT_H = 7.4;
const RING_R = 2.55;
const RING_Y = 1.6;

/**
 * Build the 3D 3-tier hierarchy (NVMe Slab Tower -> Host RAM Staging Ring -> GPU Core)
 * with curved PCIe/DMA conduits, reusable animated transfer packets, and roofline gauges.
 *
 * @param {object} ctx - LabPlayer context.
 * @param {object} p   - Scene parameters.
 * @param {string} mode - Selected scenario mode.
 * @param {object} sim - Output from simulate().
 * @returns {object} Reusable mesh/curve handles for draw().
 */
function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);

  const view = {
    g,
    diskMeshes: new Map(),
    diskPos: new Map(),
    bayMeshes: [],
    bayRings: [],
    vramPillars: [],
    nvmePackets: [],
    pciePackets: [],
    nvmeCurve: null,
    pcieCurve: null,
    budgetRing: null,
    effRing: null,
    hogCylinder: null,
    gpuCore: null,
    gpuRingA: null,
    gpuRingB: null,
    barMem: null,
    barPeak: null,
    barAchieved: null,
  };

  /* ---- Tier 1 (Left x = -8.2): NVMe / Disk Slab Stack ---- */
  const first = sim.initial.slices;
  const totalBytes = Math.max(1, first.reduce((a, s) => a + s.bytes, 0));
  const kVault = VAULT_H / totalBytes;
  let yCursor = VAULT_H;
  for (const s of first) {
    const h = s.bytes * kVault;
    view.diskPos.set(s.id, { y: yCursor - h / 2, h });
    yCursor -= h;
  }
  // Map dynamically split children into their parent's exact vertical slot.
  for (const s of sim.all) {
    if (view.diskPos.has(s.id) || !s.parent) continue;
    const par = view.diskPos.get(s.parent);
    if (!par) continue;
    const isA = s.id.endsWith('a');
    view.diskPos.set(s.id, { y: par.y + (isA ? par.h / 4 : -par.h / 4), h: par.h / 2 });
  }

  const vaultCage = ctx.box(3.1, VAULT_H + 0.35, 2.2, 'surface', {
    opacity: 0.1,
    edgeColor: 'muted',
    edgeOpacity: 0.75,
  });
  vaultCage.position.set(-8.2, VAULT_H / 2, 0);
  g.add(vaultCage);

  for (const s of sim.all) {
    const pos = view.diskPos.get(s.id);
    if (!pos) continue;
    const slab = ctx.box(2.75, Math.max(0.08, pos.h - 0.05), 1.85, 'surface-2', { opacity: 0.88 });
    slab.position.set(-8.2, pos.y, 0);
    g.add(slab);
    view.diskMeshes.set(s.id, slab);
  }
  ctx.label('tier-nvme')
    .set('Tier 1 · NVMe / Disk Vault', `M = ${bytes(totalBytes)}`, 'title')
    .at(-8.2, VAULT_H + 0.9, 0)
    .show();

  /* ---- Tier 2 (Center x = 0): Host RAM Circular Staging Ring ---- */
  const ramBase = new THREE.Mesh(
    new THREE.TorusGeometry(RING_R, 0.14, 14, 48),
    ctx.mat('surface-2', { opacity: 0.75, emissive: 0.1 }),
  );
  ramBase.rotation.x = Math.PI / 2;
  ramBase.position.set(0, RING_Y, 0);
  g.add(ramBase);

  // Central Host RAM DMA controller hub.
  const ramHub = new THREE.Mesh(
    new THREE.CylinderGeometry(0.62, 0.78, 1.3, 16),
    ctx.mat('accent', { opacity: 0.4, emissive: 0.25 }),
  );
  ramHub.position.set(0, RING_Y + 0.5, 0);
  g.add(ramHub);

  // 6 radial staging bays placed around the circular Host RAM ring.
  for (let i = 0; i < 6; i++) {
    const angle = (i / 6) * Math.PI * 2 - Math.PI / 2;
    const bx = Math.cos(angle) * RING_R;
    const bz = Math.sin(angle) * RING_R;

    const pad = new THREE.Mesh(
      new THREE.CylinderGeometry(0.55, 0.62, 0.14, 16),
      ctx.mat('surface-2', { opacity: 0.65 }),
    );
    pad.position.set(bx, RING_Y, bz);
    g.add(pad);
    view.bayRings.push(pad);

    const block = ctx.box(0.82, 1.0, 0.82, 'accent', { opacity: 0.9, emissive: 0.35 });
    block.position.set(bx, RING_Y + 0.6, bz);
    block.visible = false;
    g.add(block);
    view.bayMeshes.push({ mesh: block, x: bx, z: bz });
  }

  // Translucent budget ceiling halo and dynamic effective-budget halo around RAM ring.
  view.budgetRing = new THREE.Mesh(
    new THREE.TorusGeometry(RING_R + 0.72, 0.055, 10, 56),
    ctx.mat('accent', { opacity: 0.85, emissive: 0.45 }),
  );
  view.budgetRing.rotation.x = Math.PI / 2;
  g.add(view.budgetRing);

  view.effRing = new THREE.Mesh(
    new THREE.TorusGeometry(RING_R + 0.56, 0.065, 10, 56),
    ctx.mat('amber', { opacity: 0.9, emissive: 0.55 }),
  );
  view.effRing.rotation.x = Math.PI / 2;
  g.add(view.effRing);

  // External pressure hog cylinder descending from above when another process claims RAM.
  view.hogCylinder = new THREE.Mesh(
    new THREE.CylinderGeometry(RING_R + 0.4, RING_R + 0.4, 1.0, 28, 1, true),
    ctx.mat('red', { opacity: 0.32, emissive: 0.35 }),
  );
  view.hogCylinder.visible = false;
  g.add(view.hogCylinder);

  ctx.label('tier-ram')
    .set('Tier 2 · Host RAM Staging Ring', '6 pinned DMA bays · byte gate', 'title')
    .at(0, VAULT_H + 0.9, 0)
    .show();

  /* ---- Tier 3 (Right x = +8.2): GPU / Active VRAM Compute Core ---- */
  const gpuGroup = new THREE.Group();
  gpuGroup.position.set(8.2, 2.7, 0);
  g.add(gpuGroup);

  view.gpuCore = new THREE.Mesh(
    new THREE.OctahedronGeometry(1.15, 0),
    ctx.mat('violet', { opacity: 0.9, emissive: 0.5 }),
  );
  gpuGroup.add(view.gpuCore);

  view.gpuRingA = new THREE.Mesh(
    new THREE.TorusGeometry(1.8, 0.05, 10, 44),
    ctx.mat('cyan', { opacity: 0.75, emissive: 0.35 }),
  );
  gpuGroup.add(view.gpuRingA);

  view.gpuRingB = new THREE.Mesh(
    new THREE.TorusGeometry(2.15, 0.04, 10, 44),
    ctx.mat('green', { opacity: 0.6, emissive: 0.3 }),
  );
  view.gpuRingB.rotation.x = Math.PI / 2;
  gpuGroup.add(view.gpuRingB);

  // 4 HBM3 VRAM stack pillars surrounding the compute core.
  for (let i = 0; i < 4; i++) {
    const a = (i / 4) * Math.PI * 2 + Math.PI / 4;
    const pillar = new THREE.Mesh(
      new THREE.CylinderGeometry(0.28, 0.28, 2.2, 12),
      ctx.mat('cyan', { opacity: 0.55, emissive: 0.25 }),
    );
    pillar.position.set(8.2 + Math.cos(a) * 2.1, 1.3, Math.sin(a) * 2.1);
    g.add(pillar);
    view.vramPillars.push(pillar);
  }

  ctx.label('tier-gpu')
    .set('Tier 3 · GPU Active VRAM Core', `B_active = ${sim.initial.activeB}B window`, 'title')
    .at(8.2, VAULT_H + 0.9, 0)
    .show();

  // 3D Roofline Comparison Bars floating above GPU core (Memory Ceiling vs Compute Peak vs Achieved).
  view.barMem = ctx.box(0.45, 1.0, 0.45, 'cyan', { opacity: 0.85, emissive: 0.3 });
  view.barPeak = ctx.box(0.45, 1.0, 0.45, 'violet', { opacity: 0.85, emissive: 0.3 });
  view.barAchieved = ctx.box(0.45, 1.0, 0.45, 'green', { opacity: 0.92, emissive: 0.45 });
  g.add(view.barMem, view.barPeak, view.barAchieved);

  /* ---- Animated Curved PCIe / DMA Conduits ---- */
  view.nvmeCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(-6.6, 3.6, 0),
    new THREE.Vector3(-4.6, 5.2, 0.4),
    new THREE.Vector3(-2.6, 3.2, 0),
  ]);
  const nvmeTube = new THREE.Mesh(
    new THREE.TubeGeometry(view.nvmeCurve, 28, 0.06, 8, false),
    ctx.mat('cyan', { opacity: 0.45 }),
  );
  g.add(nvmeTube);

  view.pcieCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(2.6, 3.2, 0),
    new THREE.Vector3(4.8, 5.2, -0.4),
    new THREE.Vector3(6.4, 3.2, 0),
  ]);
  const pcieTube = new THREE.Mesh(
    new THREE.TubeGeometry(view.pcieCurve, 28, 0.06, 8, false),
    ctx.mat('violet', { opacity: 0.45 }),
  );
  g.add(pcieTube);

  for (let i = 0; i < 4; i++) {
    const np = new THREE.Mesh(
      new THREE.SphereGeometry(0.19, 14, 10),
      ctx.mat('cyan', { emissive: 0.65 }),
    );
    np.visible = false;
    g.add(np);
    view.nvmePackets.push(np);

    const pp = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.22, 0),
      ctx.mat('violet', { emissive: 0.65 }),
    );
    pp.visible = false;
    g.add(pp);
    view.pciePackets.push(pp);
  }

  ctx.label('dma-nvme').set('NVMe DMA', `${NVME_GEN4_GBS} GB/s pos-read`, 'plain').at(-4.6, 5.7, 0.4).show();
  ctx.label('dma-pcie').set('PCIe H2D DMA', `${PCIE_GEN4_GBS} GB/s`, 'plain').at(4.8, 5.7, -0.4).show();

  return view;
}

/**
 * Update 3D multi-tier hierarchy, DMA packet motion, elastic split highlights, and
 * roofline gauge heights for interpolation progress k in [0, 1].
 * Security: zero geometry/material allocations per frame (CWE-400).
 */
function draw(view, from, to, k, ctx) {
  const fromMap = new Map(from.slices.map((s) => [s.id, s]));
  const toMap = new Map(to.slices.map((s) => [s.id, s]));

  // Tier 1: NVMe vault slabs (parents vanish when split into halves).
  for (const [id, mesh] of view.diskMeshes) {
    const a = fromMap.get(id);
    const b = toMap.get(id);
    const s = b || a;
    mesh.visible = !!b || (!!a && k < 0.45);
    if (!s || !mesh.visible) continue;
    const st = b ? b.state : a.state;
    const isFocus = to.focus === id;
    if (st === 'done') ctx.paint(mesh, 'green', { opacity: 0.85, emissive: 0.15 });
    else if (st === 'vram') ctx.paint(mesh, 'violet', { opacity: 0.65, emissive: 0.35 });
    else if (st === 'ram') ctx.paint(mesh, 'accent', { opacity: 0.55, emissive: 0.2 });
    else if (st === 'skipped') ctx.paint(mesh, 'surface-2', { opacity: 0.22 });
    else if (isFocus || (to.phase === 'split' && b && b.parent)) ctx.paint(mesh, 'amber', { opacity: 0.95, emissive: 0.45 });
    else ctx.paint(mesh, 'surface-2', { opacity: 0.78 });
  }

  // Tier 2: Host RAM circular staging bays & budget/pressure rings.
  const kRingH = 4.6 / Math.max(1, to.hostTotal);
  const budgetY = RING_Y + clamp(to.budget * kRingH, 0.5, 4.8);
  const effY = RING_Y + clamp(lerp(from.effective, to.effective, k) * kRingH, 0.35, 4.8);
  view.budgetRing.position.set(0, budgetY, 0);
  view.effRing.position.set(0, effY, 0);
  view.effRing.visible = to.effective < to.budget - 1 || from.effective < from.budget - 1;

  ctx.label('ram-budget')
    .set(`Budget ${bytes(to.budget)}`, '', 'hot')
    .at(0, budgetY + 0.32, RING_R + 0.8)
    .show();
  ctx.label('ram-eff')
    .set(`Effective ${bytes(lerp(from.effective, to.effective, k))}`, 'RAM pressure clamp', 'warn')
    .at(0, effY - 0.35, RING_R + 0.8)
    .show(view.effRing.visible);

  const hogBytes = lerp(from.hog, to.hog, k);
  const hogH = hogBytes * kRingH;
  view.hogCylinder.visible = hogH > 0.08;
  if (view.hogCylinder.visible) {
    view.hogCylinder.scale.set(1, Math.max(0.05, hogH), 1);
    view.hogCylinder.position.set(0, RING_Y + 4.9 - hogH * 0.5, 0);
  }
  ctx.label('ram-hog')
    .set('External RAM Pressure', bytes(hogBytes), 'bad')
    .at(0, RING_Y + 4.9 - hogH * 0.5, 0)
    .show(hogH > 0.25);

  for (let bIdx = 0; bIdx < 6; bIdx++) {
    const bay = view.bayMeshes[bIdx];
    const sid = to.bays[bIdx];
    const prevSid = from.bays[bIdx];
    const show = !!sid || !!prevSid;
    bay.mesh.visible = show;
    const sObj = toMap.get(sid || prevSid);
    if (!show || !sObj) {
      ctx.label(`bay-${bIdx}`).show(false);
      continue;
    }
    const h = clamp((sObj.bytes / GiB) * 0.52, 0.35, 2.2);
    const sc = !prevSid && sid ? Math.max(0.08, k) : prevSid && !sid ? Math.max(0.08, 1 - k) : 1;
    bay.mesh.scale.set(sc, h * sc, sc);
    bay.mesh.position.set(bay.x, RING_Y + (h * sc) * 0.5 + 0.1, bay.z);
    ctx.paint(bay.mesh, sObj.id === to.focus ? 'cyan' : 'accent', { opacity: 0.9, emissive: 0.35 });
    ctx.label(`bay-${bIdx}`)
      .set(sObj.name.split(' ')[0], bytes(sObj.bytes), sObj.id === to.focus ? 'hot' : 'plain')
      .at(bay.x, RING_Y + h * sc + 0.55, bay.z)
      .show(sc > 0.35);
  }

  // Tier 3: GPU Active VRAM Core animation and HBM pillars.
  const gpuActive = !!to.vramActiveId;
  const spin = (from.completed + k) * 1.4;
  view.gpuCore.rotation.y = spin;
  view.gpuCore.rotation.x = spin * 0.55;
  view.gpuRingA.rotation.z = spin * 1.3;
  view.gpuRingB.rotation.y = -spin * 1.1;
  ctx.paint(view.gpuCore, gpuActive ? 'green' : 'violet', { opacity: 0.92, emissive: gpuActive ? 0.65 : 0.3 });
  const vramRatio = clamp(lerp(from.vramBytes, to.vramBytes, k) / Math.max(1, to.vramCap), 0.15, 1.15);
  for (const pil of view.vramPillars) {
    pil.scale.set(1, vramRatio, 1);
    pil.position.y = 0.2 + vramRatio * 1.1;
    ctx.paint(pil, gpuActive ? 'green' : 'cyan', { opacity: 0.72, emissive: gpuActive ? 0.45 : 0.18 });
  }
  const activeSlice = to.vramActiveId ? toMap.get(to.vramActiveId) : null;
  ctx.label('gpu-active')
    .set(activeSlice ? activeSlice.name : 'VRAM idle / ready', activeSlice ? `${bytes(activeSlice.bytes)} · ${to.roof.tokSec.toFixed(1)} tok/s` : `${to.roof.tokSec.toFixed(1)} tok/s ceiling`, gpuActive ? 'good' : 'plain')
    .at(8.2, 0.2, 0)
    .show();

  // Floating 3D Roofline Gauge bars above GPU core.
  const maxRate = Math.max(40, to.roof.piPeak, to.roof.memCeiling);
  const scaleH = (v) => clamp((v / maxRate) * 2.2, 0.18, 2.2);
  const hMem = scaleH(to.roof.memCeiling);
  const hPeak = scaleH(to.roof.piPeak);
  const hAch = scaleH(to.roof.tokSec);
  const baseRoofY = 4.95;
  view.barMem.scale.set(1, hMem, 1);
  view.barMem.position.set(7.35, baseRoofY + hMem * 0.5, 0);
  view.barAchieved.scale.set(1, hAch, 1);
  view.barAchieved.position.set(8.2, baseRoofY + hAch * 0.5, 0);
  view.barPeak.scale.set(1, hPeak, 1);
  view.barPeak.position.set(9.05, baseRoofY + hPeak * 0.5, 0);
  ctx.paint(view.barAchieved, to.hog > 0 ? 'amber' : 'green', { opacity: 0.95, emissive: 0.5 });
  ctx.label('roof-hud')
    .set(`Roofline: ${to.roof.tokSec.toFixed(1)} tok/s`, `${to.roof.regime} (β=${to.effBwGbs.toFixed(0)} GB/s)`, to.hog > 0 ? 'warn' : 'good')
    .at(8.2, baseRoofY + Math.max(hMem, hPeak, hAch) + 0.55, 0)
    .show();

  // Animated PCIe & NVMe DMA packet streams along 3D curves.
  for (let i = 0; i < view.nvmePackets.length; i++) {
    const pkt = view.nvmePackets[i];
    pkt.visible = to.dmaNvmeActive;
    if (pkt.visible) {
      const u = (k + i * 0.25) % 1;
      view.nvmeCurve.getPoint(u, pkt.position);
    }
  }
  for (let i = 0; i < view.pciePackets.length; i++) {
    const pkt = view.pciePackets[i];
    pkt.visible = to.dmaPcieActive;
    if (pkt.visible) {
      const u = (k + i * 0.25) % 1;
      view.pcieCurve.getPoint(u, pkt.position);
      pkt.rotation.y = u * Math.PI * 4;
    }
  }
}

/**
 * Render multi-tier residency meter, roofline math telemetry, slab queue, and event log.
 */
function panel(to) {
  const roof = to.roof;
  const freeHost = Math.max(0, to.hostTotal - to.ramBytes - to.hog);
  const focusIdx = to.focus ? to.slices.findIndex((s) => s.id === to.focus) : 0;
  const start = Math.max(0, focusIdx - 2);
  const rows = to.slices.slice(start, start + 7).map((s) => ({
    cells: [s.name, bytes(s.bytes), s.state],
    cls: s.id === to.focus ? 'hot' : s.state === 'done' ? 'good' : s.state === 'vram' ? 'hot' : s.state === 'skipped' ? 'dim' : '',
  }));

  return [
    {
      title: `Host RAM Staging Ring (${bytes(to.hostTotal)} physical)`,
      meter: {
        total: to.hostTotal,
        parts: [
          { value: to.ramBytes, cls: 'used' },
          { value: to.vramBytes, cls: 'violet' },
          { value: to.hog, cls: 'over' },
        ],
        marks: [
          { value: to.budget, cls: 'mark2' },
          ...(to.effective < to.budget ? [{ value: to.effective, cls: 'mark' }] : []),
        ],
        left: `RAM ${bytes(to.ramBytes)} · VRAM ${bytes(to.vramBytes)}`,
        right: `free ${bytes(freeHost)}`,
        aria: `Host RAM staged ${bytes(to.ramBytes)}, VRAM ${bytes(to.vramBytes)}, external pressure ${bytes(to.hog)}`,
      },
    },
    {
      kv: [
        ['roofline tok/s', `${roof.tokSec.toFixed(1)} tok/s (${roof.regime})`, to.hog > 0 ? 'warn' : 'good'],
        ['mem ceiling β/W_act', `${roof.memCeiling.toFixed(1)} tok/s @ ${to.effBwGbs.toFixed(0)} GB/s`, 'hot'],
        ['compute peak π_peak', `${roof.piPeak.toFixed(1)} tok/s (${GPU_PEAK_TFLOPS} TF)`],
        ['active window B_act', `${to.activeB}B of ${to.totalB}B (${roof.wActiveGb.toFixed(2)} GB)`],
        ['arith intensity I / I*', `${roof.intensity.toFixed(2)} / ${roof.ridge.toFixed(0)} FLOP/B`],
        ['effective RAM cap', `${bytes(to.effective)} / ${bytes(to.budget)}`, to.effective < to.budget ? 'warn' : 'good'],
        ['peak RAM / splits', `${bytes(to.peakRam)} · ${to.splits} split${to.splits === 1 ? '' : 's'}`],
      ],
    },
    {
      title: 'Exact M × #B Roofline Equations',
      formula: 'W_active = B_active × 0.5625 B/param (Q4_K_M)\nπ_peak   = TFLOPS_gpu / (2 × B_active)\ntok/s    = min(π_peak, β_mem / W_active)\nM_eff    = min(budget, in_flight + max(0, free − min_free))\nElastic:   if slice > M_eff & in_flight=0 → split 2 × ⌊s/2⌋ (≥1 MiB)',
    },
    {
      title: 'Multi-Tier Slab Stream',
      table: { head: ['slab', 'size', 'tier'], rows },
    },
    {
      title: 'Elastic Budget Events',
      log: to.events.length
        ? to.events.map((e) => ({ text: e.text, cls: e.cls }))
        : [{ text: 'No pressure events (select Elastic Budget Pressure mode to trigger re-slicing)', cls: '' }],
    },
    {
      note: 'Shows how elastic slicing keeps peak Host RAM strictly bounded while MoE sparse routing shrinks B_active to raise the memory-bandwidth roofline β_mem / W_active.',
    },
  ];
}

export default {
  title: 'Gemini 3D Elastic M × #B Memory-Roofline Slicer',
  camera: { pos: [0.2, 7.6, 20.8], target: [0.0, 3.2, 0], fov: 40 },
  legend: [
    ['muted', 'NVMe slab queued / cold MoE'],
    ['accent', 'staged in Host RAM ring'],
    ['cyan', 'NVMe DMA / mem roofline bar'],
    ['violet', 'PCIe H2D / GPU compute peak'],
    ['green', 'verified & active roofline'],
    ['amber', 'elastic ½ split / effective cap'],
    ['red', 'external host RAM pressure'],
  ],
  modes: {
    label: 'Memory Scenario',
    value: 'elastic',
    options: [
      { id: 'elastic', label: 'Elastic Budget Pressure (Dynamic Re-Slice)' },
      { id: 'moe', label: 'MoE Sparse Window (B_active ≪ B_total)' },
      { id: 'steady', label: 'Steady Pinned DMA (Full Headroom)' },
    ],
  },
  params: [
    { id: 'budget', label: 'RAM Budget', min: 4, max: 24, step: 2, value: 10, unit: 'GiB' },
    { id: 'bw', label: 'Mem BW β', min: 32, max: 512, step: 32, value: 160, unit: 'GB/s' },
    { id: 'activeB', label: 'Active #B', min: 4, max: 32, step: 4, value: 12, unit: 'B' },
  ],
  simulate,
  build,
  draw,
  panel,
};
