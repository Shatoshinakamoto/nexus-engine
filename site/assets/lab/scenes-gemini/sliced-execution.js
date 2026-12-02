/**
 * File: site/assets/lab/scenes-gemini/sliced-execution.js
 * Purpose: Gemini 3D Visual Lab scene — "Double-Buffered Layer Execution Pipeline".
 *          Visualizes a 32-layer Transformer sliced across a 3D execution assembly line
 *          showing:
 *            - Residual stream activation tensor propagation
 *              h^(l+1) = h^(l) + FFN(Attn(h^(l))) across slice chambers with skip arcs
 *            - Ping-Pong Buffer A (executing slice s) vs Buffer B (concurrently
 *              prefetching slice s+1 over async DMA) and instant role swap per stage
 *            - Compute-vs-IO overlap ratio eta = min(1, t_compute / t_io) and stall gaps
 *            - Pinned KV-cache page banks (KV_PAGE_TOKENS = 16) anchored beneath every
 *              layer slice so streaming weights never evict session attention state.
 *
 * Inputs:  Validated parameters { slices, computeMs, ioMs } and mode ('double_buf' |
 *          'serial' | 'io_bound') from LabPlayer (core.js); user orbit/timeline input.
 * Outputs: Pure snapshot timeline ({ initial, steps }), Three.js scene graph mounted
 *          under ctx.root, DOM labels via ctx.label, and side-panel telemetry.
 *
 * Security controls:
 *   - CWE-79 / CSP (script-src 'self', style-src 'self'): zero HTML strings, zero
 *     innerHTML, zero inline styles; all text passes through LabPlayer's textContent APIs.
 *   - CWE-20 (Input Validation): numeric parameters defensively clamped; mode validated
 *     against an explicit allow-list before computing timings and buffer indices.
 *   - CWE-400 (Resource Exhaustion): bounded slice count (4..8), zero Three.js geometry
 *     or material allocations inside draw(), and full geometry disposal via ctx.root.
 *   - No network requests; deterministic pure simulation.
 *
 * Dependencies: ../core.js (Three.js r187 wrapper, theme-synced material cache, player).
 */

import { THREE, lerp, clamp, bytes, snap } from '../core.js';

const TOTAL_LAYERS = 32;
const D_MODEL = 4096;
const N_KV_HEADS = 8;
const HEAD_DIM = 128;
const KV_PAGE_TOKENS = 16;
const LAYER_WEIGHT_BYTES = 148 * 1024 * 1024; // ~148 MiB/layer (8B-class Q4_K_M)
const KV_BYTES_PER_TOK_LAYER = 2 * N_KV_HEADS * HEAD_DIM * 2; // K+V fp16 = 4 KiB/tok/layer
const VALID_MODES = new Set(['double_buf', 'serial', 'io_bound']);

/**
 * Partition 32 Transformer layers into S contiguous layer slices of near-equal size.
 *
 * @param {number} sliceCount - Number of slices (4..8).
 * @returns {Array<object>} Slice plan array.
 */
function planSlices(sliceCount) {
  const out = [];
  const base = Math.floor(TOTAL_LAYERS / sliceCount);
  const rem = TOTAL_LAYERS % sliceCount;
  let start = 0;
  for (let i = 0; i < sliceCount; i++) {
    const count = base + (i < rem ? 1 : 0);
    out.push({
      index: i,
      start,
      end: start + count,
      layers: count,
      bytes: count * LAYER_WEIGHT_BYTES,
    });
    start += count;
  }
  return out;
}

/**
 * Simulate double-buffered (Ping-Pong) vs single-buffered serial vs IO-bound sliced
 * execution for a prefill + decode token pass.
 *
 * @param {object} rawParams - { slices: 4..8, computeMs: 6..36, ioMs: 6..36 }
 * @param {string} rawMode   - 'double_buf' | 'serial' | 'io_bound'
 * @returns {{ initial: object, steps: Array<object> }} Complete timeline snapshots.
 * Security: clamps all inputs (CWE-20) and uses bounded iteration over fixed slices (CWE-400).
 */
function simulate(rawParams, rawMode) {
  // SECURITY: defensive parameter clamping & mode allow-listing (CWE-20).
  const sliceCount = clamp(Math.round(Number(rawParams.slices) || 6), 4, 8);
  const tCompute = clamp(Number(rawParams.computeMs) || 18, 6, 36);
  const baseIo = clamp(Number(rawParams.ioMs) || 14, 6, 36);
  const mode = VALID_MODES.has(rawMode) ? rawMode : 'double_buf';

  // In io_bound stress mode, ensure t_io exceeds t_compute so exposed stall bubbles appear clearly.
  const tIo = mode === 'io_bound' ? Math.max(baseIo, Math.round(tCompute * 1.65)) : baseIo;
  const isDouble = mode !== 'serial';
  const eta = isDouble ? Math.min(1, tCompute / Math.max(0.1, tIo)) : 0;
  const plan = planSlices(sliceCount);

  const state = {
    mode,
    isDouble,
    sliceCount,
    plan,
    tCompute,
    tIo,
    eta,
    passName: 'prefill',
    tileTokens: 64,
    seqLen: 0,
    cursorSlice: -1, // -1 = embed, 0..S-1 = slice, S = lm_head
    bufA: { slice: -1, role: 'idle', progress: 0 },
    bufB: { slice: -1, role: isDouble ? 'idle' : 'disabled', progress: 0 },
    pinnedKvPages: Array(sliceCount).fill(0),
    elapsedMs: 0,
    computeTotalMs: 0,
    hiddenIoMs: 0,
    stallIoMs: 0,
    serialBaselineMs: 0,
    diskReadBytes: 0,
    phase: 'init',
    residualNorm: 1.0,
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.55) => {
    steps.push({ title, text, dur, snap: snap(state) });
  };

  const singleSliceBytes = plan[0].bytes;
  const bufRamFootprint = (isDouble ? 2 : 1) * singleSliceBytes;

  push(
    `Double-Buffered Layer Pipeline (${TOTAL_LAYERS}L → ${sliceCount} slices)`,
    `${isDouble ? `Ping-Pong staging reserves 2 × ${bytes(singleSliceBytes)} = ${bytes(bufRamFootprint)} (Buffer A + Buffer B) so DMA prefetches slice s+1 while GPU/CPU executes slice s.` : `Serial single-buffer reserves 1 × ${bytes(singleSliceBytes)}; every slice blocks on full IO (${tIo} ms) before compute (${tCompute} ms) starts.`} Compute-vs-IO overlap ratio η = min(1, t_compute / t_io) = ${eta.toFixed(2)}.`,
    2.5,
  );

  const runPass = (passName, tileTokens, tokLabel) => {
    state.passName = passName;
    state.tileTokens = tileTokens;
    state.cursorSlice = -1;
    state.phase = 'embed';
    state.residualNorm = 1.0;

    // Cold-start prefetch of Slice 0 into Buffer A before the first slice runs.
    state.bufA = { slice: 0, role: 'prefetch', progress: 1 };
    state.bufB = { slice: -1, role: isDouble ? 'idle' : 'disabled', progress: 0 };
    state.elapsedMs += tIo;
    state.stallIoMs += tIo;
    state.serialBaselineMs += tIo;
    state.diskReadBytes += plan[0].bytes;
    state.log.push({ text: `[${passName}] cold DMA load slice 0 → Buffer A (${tIo} ms)`, cls: 'warn' });

    push(
      `${passName.toUpperCase()}: Embed h^(0) + cold-load Slice 0 → Buffer A`,
      `Token embedding constructs activation tensor h^(0) (${tileTokens} × ${D_MODEL} × 2 B = ${bytes(tileTokens * D_MODEL * 2)}). Buffer A performs the one-time cold DMA fetch of Slice 0 (${bytes(plan[0].bytes)}, ${tIo} ms).`,
      1.6,
    );

    for (let s = 0; s < sliceCount; s++) {
      const next = s + 1 < sliceCount ? s + 1 : -1;
      const execInA = !isDouble || (s % 2 === 0);
      const execName = execInA ? 'Buffer A' : 'Buffer B';
      const prefName = execInA ? 'Buffer B' : 'Buffer A';

      // In serial mode, non-zero slices must explicitly stall to load into Buffer A before executing.
      if (!isDouble && s > 0) {
        state.cursorSlice = s;
        state.phase = 'stall';
        state.bufA = { slice: s, role: 'stall', progress: 1 };
        state.bufB = { slice: -1, role: 'disabled', progress: 0 };
        state.elapsedMs += tIo;
        state.stallIoMs += tIo;
        state.serialBaselineMs += tIo;
        state.diskReadBytes += plan[s].bytes;
        state.log.push({ text: `slice ${s}: SERIAL STALL loading ${bytes(plan[s].bytes)} (+${tIo} ms)`, cls: 'bad' });
        push(
          `Slice ${s} · Blocking IO Stall (+${tIo} ms)`,
          `Single-buffered mode cannot prefetch ahead. Compute pipeline stalls for ${tIo} ms while Buffer A overwrites Slice ${s - 1} with Slice ${s} (${bytes(plan[s].bytes)}). Pinned KV blocks remain untouched.`,
          1.35,
        );
      }

      // Execute Slice s while (in double-buffered mode) prefetching Slice s+1 concurrently.
      state.cursorSlice = s;
      state.phase = 'exec';
      const hasPrefetch = isDouble && next >= 0;
      const hidden = hasPrefetch ? Math.min(tCompute, tIo) : 0;
      const exposedStall = hasPrefetch ? Math.max(0, tIo - tCompute) : 0;

      if (execInA) {
        state.bufA = { slice: s, role: 'exec', progress: 1 };
        state.bufB = hasPrefetch
          ? { slice: next, role: exposedStall > 0 ? 'prefetch-slow' : 'prefetch', progress: 1 }
          : { slice: -1, role: isDouble ? 'idle' : 'disabled', progress: 0 };
      } else {
        state.bufB = { slice: s, role: 'exec', progress: 1 };
        state.bufA = hasPrefetch
          ? { slice: next, role: exposedStall > 0 ? 'prefetch-slow' : 'prefetch', progress: 1 }
          : { slice: -1, role: 'idle', progress: 0 };
      }

      state.elapsedMs += tCompute + exposedStall;
      state.computeTotalMs += tCompute;
      state.hiddenIoMs += hidden;
      state.stallIoMs += exposedStall;
      state.serialBaselineMs += tCompute + (hasPrefetch ? tIo : 0);
      if (hasPrefetch) state.diskReadBytes += plan[next].bytes;

      const newSeq = state.seqLen + tileTokens;
      state.pinnedKvPages[s] = Math.ceil(newSeq / KV_PAGE_TOKENS);
      state.residualNorm = Number((1.0 + (s + 1) * 0.14).toFixed(2));

      state.log.push({
        text: hasPrefetch
          ? `s${s} EXEC(${execName}) ∥ s${next} DMA(${prefName}): hid ${hidden} ms${exposedStall > 0 ? `, stall +${exposedStall} ms` : ' (0 stall)'}`
          : `s${s} EXEC(${execName}): ${tCompute} ms (final slice)`,
        cls: exposedStall > 0 ? 'warn' : hasPrefetch ? 'good' : 'hot',
      });

      const overlapText = hasPrefetch
        ? exposedStall === 0
          ? `${prefName} prefetches Slice ${next} (${tIo} ms) completely hidden inside the ${tCompute} ms compute window (η = ${eta.toFixed(2)}, 0 ms stall!).`
          : `${prefName} prefetches Slice ${next} (${tIo} ms) while ${execName} computes (${tCompute} ms): hides ${hidden} ms, exposing +${exposedStall} ms IO stall (η = ${eta.toFixed(2)}).`
        : 'Final slice completes without further prefetch.';

      push(
        `Slice ${s} (L${plan[s].start}–${plan[s].end - 1}) · ${execName} EXEC${hasPrefetch ? ` ∥ ${prefName} PREFETCH s${next}` : ''}`,
        `Residual tensor updates h^(${plan[s].end}) = h^(${plan[s].start}) + FFN(Attn(h^(${plan[s].start}))) and appends ${tileTokens} tok into pinned KV bank (${state.pinnedKvPages[s]} pages locked). ${overlapText}`,
        1.5,
      );
    }

    // LM Head projection and token emission.
    state.seqLen += tileTokens;
    state.cursorSlice = sliceCount;
    state.phase = 'head';
    state.bufA = { slice: -1, role: 'idle', progress: 0 };
    state.bufB = { slice: -1, role: isDouble ? 'idle' : 'disabled', progress: 0 };
    push(
      `${passName.toUpperCase()} complete · emit “${tokLabel}”`,
      `Final RMSNorm + LM Head projects h^(${TOTAL_LAYERS}) to vocabulary logits and samples “${tokLabel}”. All ${state.pinnedKvPages.reduce((a, b) => a + b, 0)} KV pages remain pinned across slice banks for zero-recompute decode.`,
      1.6,
    );
  };

  runPass('prefill', 64, 'Token_65');
  runPass('decode', 1, 'Token_66');

  const speedup = state.serialBaselineMs / Math.max(1, state.elapsedMs);
  state.phase = 'done';
  push(
    `Pipeline summary · ${speedup.toFixed(2)}× vs serial (η = ${eta.toFixed(2)})`,
    `Total elapsed ${state.elapsedMs.toFixed(0)} ms (compute ${state.computeTotalMs.toFixed(0)} ms, hidden IO ${state.hiddenIoMs.toFixed(0)} ms, exposed stall ${state.stallIoMs.toFixed(0)} ms) vs serial ${state.serialBaselineMs.toFixed(0)} ms. Switch modes or tune t_compute / t_io to explore the overlap knee at t_compute = t_io.`,
    2.8,
  );

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/** Compute world X coordinate along the assembly line for slice index i in [-1..S]. */
function stageX(sliceCount, idx) {
  const span = 14.4;
  const step = span / (sliceCount + 1);
  return -span * 0.5 + (idx + 1) * step;
}

/**
 * Build the 3D layer-slice assembly line, residual skip-connection arcs, twin Ping-Pong
 * Buffer A / Buffer B cradles with DMA conduits, and pinned KV-cache page banks.
 *
 * @param {object} ctx - LabPlayer context.
 * @param {object} p   - Scene parameters.
 * @returns {object} Reusable mesh handles for draw().
 */
function build(ctx, p) {
  const sliceCount = clamp(Math.round(Number(p.slices) || 6), 4, 8);
  const g = new THREE.Group();
  ctx.root.add(g);

  const view = {
    g,
    sliceCount,
    chambers: [],
    kvBanks: [],
    skipArcs: [],
    bufA: null,
    bufB: null,
    ringA: null,
    ringB: null,
    beamA: null,
    beamB: null,
    dmaPktsA: [],
    dmaPktsB: [],
    carrier: null,
    carrierWire: null,
  };

  const trackY = 1.9;
  const kvY = -0.55;
  const bufY = 1.1;
  const bufAZ = 3.55;
  const bufBZ = -3.55;
  const vaultY = -2.45;

  // Main residual stream assembly rail from Embed (-1) to LM Head (sliceCount).
  const railStart = stageX(sliceCount, -1);
  const railEnd = stageX(sliceCount, sliceCount);
  const rail = new THREE.Mesh(
    new THREE.CylinderGeometry(0.06, 0.06, railEnd - railStart + 0.6, 12),
    ctx.mat('muted', { opacity: 0.4 }),
  );
  rail.rotation.z = Math.PI / 2;
  rail.position.set(0, trackY, 0);
  g.add(rail);

  // Embed node (left) and LM Head node (right).
  const embedPod = ctx.box(1.1, 1.4, 1.1, 'cyan', { opacity: 0.75, emissive: 0.25 });
  embedPod.position.set(railStart, trackY, 0);
  g.add(embedPod);
  ctx.label('embed').set('Embed h^(0)', 'residual entry', 'title').at(railStart, trackY + 1.35, 0).show();

  const headPod = ctx.box(1.1, 1.4, 1.1, 'green', { opacity: 0.75, emissive: 0.25 });
  headPod.position.set(railEnd, trackY, 0);
  g.add(headPod);
  ctx.label('head').set('LM Head', 'logits → sample', 'title').at(railEnd, trackY + 1.35, 0).show();

  // Layer-slice chambers along the assembly line.
  const chamberW = clamp(12.2 / sliceCount - 0.35, 1.0, 1.8);
  for (let s = 0; s < sliceCount; s++) {
    const sx = stageX(sliceCount, s);

    // Outer chamber shell.
    const shell = ctx.box(chamberW, 1.9, 1.75, 'surface', {
      opacity: 0.14,
      edgeColor: 'border-strong',
      edgeOpacity: 0.75,
    });
    shell.position.set(sx, trackY, 0);
    g.add(shell);

    // Internal Attn (left half) and SwiGLU FFN (right half) tensor sub-blocks.
    const attn = ctx.box(chamberW * 0.4, 1.05, 1.15, 'surface-2', { opacity: 0.65 });
    attn.position.set(sx - chamberW * 0.22, trackY - 0.12, 0);
    g.add(attn);

    const ffn = ctx.box(chamberW * 0.4, 1.05, 1.15, 'surface-2', { opacity: 0.65 });
    ffn.position.set(sx + chamberW * 0.22, trackY - 0.12, 0);
    g.add(ffn);

    // Curved residual skip-connection arc arching over each chamber: h^(l) + FFN(Attn(h^(l))).
    const arcCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(sx - chamberW * 0.48, trackY + 0.55, 0),
      new THREE.Vector3(sx, trackY + 1.55, 0),
      new THREE.Vector3(sx + chamberW * 0.48, trackY + 0.55, 0),
    ]);
    const arcMesh = new THREE.Mesh(
      new THREE.TubeGeometry(arcCurve, 18, 0.045, 8, false),
      ctx.mat('muted', { opacity: 0.45 }),
    );
    g.add(arcMesh);
    view.skipArcs.push(arcMesh);

    view.chambers.push({ shell, attn, ffn, x: sx });

    // Pinned KV-Cache page bank directly underneath slice s (locked green frame).
    const kvCage = ctx.box(chamberW * 0.88, 1.1, 1.15, 'green', {
      opacity: 0.08,
      edgeColor: 'green',
      edgeOpacity: 0.7,
    });
    kvCage.position.set(sx, kvY, 0);
    g.add(kvCage);

    const kvCore = new THREE.Mesh(
      new THREE.CylinderGeometry(chamberW * 0.3, chamberW * 0.3, 0.9, 14),
      ctx.mat('green', { opacity: 0.78, emissive: 0.25 }),
    );
    kvCore.position.set(sx, kvY - 0.4, 0);
    kvCore.scale.set(1, 0.12, 1);
    g.add(kvCore);
    view.kvBanks.push({ cage: kvCage, core: kvCore, x: sx });

    ctx.label(`sl-${s}`)
      .set(`Slice ${s}`, 'Attn + FFN', 'plain')
      .at(sx, trackY + 2.05, 0)
      .show();
  }

  ctx.label('kv-pin-title')
    .set('Pinned KV-Cache Page Banks (16 tok/page · zero eviction)', '', 'good')
    .at(0, kvY - 1.05, 0)
    .show();

  // Backing NVMe Weight Vault slab beneath the Ping-Pong decks.
  const vault = ctx.box(15.2, 0.35, 8.6, 'surface-2', { opacity: 0.28, edgeColor: 'muted' });
  vault.position.set(0, vaultY, 0);
  g.add(vault);
  ctx.label('nvme-floor')
    .set('NVMe Weight Vault (streamed via async DMA into Ping-Pong Buffers A / B)', '', 'title')
    .at(0, vaultY - 0.65, 3.6)
    .show();

  // Twin Ping-Pong Staging Cradles: Buffer A (front Z+) and Buffer B (back Z-).
  const makeBufferRig = (zPos, baseColor) => {
    const cradle = ctx.box(3.2, 1.25, 1.5, baseColor, { opacity: 0.35, edgeColor: baseColor, edgeOpacity: 0.9 });
    cradle.position.set(0, bufY, zPos);
    g.add(cradle);

    const ring = new THREE.Mesh(
      new THREE.TorusGeometry(1.15, 0.055, 10, 42),
      ctx.mat(baseColor, { opacity: 0.75, emissive: 0.4 }),
    );
    ring.rotation.x = Math.PI / 2;
    ring.position.set(0, bufY + 0.8, zPos);
    g.add(ring);

    // Dynamic connector beam from buffer cradle toward the currently active slice X.
    const beam = new THREE.Mesh(
      new THREE.CylinderGeometry(0.08, 0.08, 1.0, 10),
      ctx.mat(baseColor, { opacity: 0.75, emissive: 0.5 }),
    );
    beam.visible = false;
    g.add(beam);

    // Vertical NVMe DMA loader conduit + 3 animated prefetch packets.
    const conduit = new THREE.Mesh(
      new THREE.CylinderGeometry(0.06, 0.06, bufY - vaultY - 0.6, 10),
      ctx.mat('muted', { opacity: 0.35 }),
    );
    conduit.position.set(0, (bufY + vaultY) * 0.5 - 0.25, zPos);
    g.add(conduit);

    const pkts = [];
    for (let i = 0; i < 3; i++) {
      const sMesh = new THREE.Mesh(
        new THREE.SphereGeometry(0.18, 14, 10),
        ctx.mat('amber', { emissive: 0.6 }),
      );
      sMesh.visible = false;
      g.add(sMesh);
      pkts.push(sMesh);
    }
    return { cradle, ring, beam, conduit, pkts, zPos };
  };

  view.bufA = makeBufferRig(bufAZ, 'cyan');
  view.bufB = makeBufferRig(bufBZ, 'violet');

  // Residual Stream Activation Tensor Carrier h^(l).
  view.carrier = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.42, 0),
    ctx.mat('accent', { opacity: 0.95, emissive: 0.65 }),
  );
  view.carrierWire = ctx.box(0.86, 0.86, 0.86, 'accent', { wire: true, edges: false });
  view.carrier.add(view.carrierWire);
  view.carrier.position.set(railStart, trackY, 0);
  g.add(view.carrier);

  return view;
}

/** Position and orient a reusable cylinder beam between two 3D points (zero allocations). */
const _dir = new THREE.Vector3();
const _mid = new THREE.Vector3();
const _up = new THREE.Vector3(0, 1, 0);
function placeBeam(mesh, x0, y0, z0, x1, y1, z1) {
  _dir.set(x1 - x0, y1 - y0, z1 - z0);
  const len = _dir.length();
  if (len < 0.01) { mesh.visible = false; return; }
  mesh.visible = true;
  _mid.set((x0 + x1) * 0.5, (y0 + y1) * 0.5, (z0 + z1) * 0.5);
  mesh.position.copy(_mid);
  mesh.scale.set(1, len, 1);
  mesh.quaternion.setFromUnitVectors(_up, _dir.normalize());
}

/**
 * Animate residual tensor flow, Ping-Pong Buffer A/B EXEC vs PREFETCH swapping,
 * DMA packets, and pinned KV-page bank fill height.
 * Security: zero Three.js geometry/material allocations per frame (CWE-400).
 */
function draw(view, from, to, k, ctx) {
  const trackY = 1.9;
  const kvY = -0.55;
  const bufY = 1.1;
  const vaultY = -2.45;

  // Move residual tensor carrier smoothly along the assembly line.
  const x0 = stageX(view.sliceCount, from.cursorSlice);
  const x1 = stageX(view.sliceCount, to.cursorSlice);
  const cx = lerp(x0, x1, k);
  const archY = to.phase === 'exec' ? Math.sin(k * Math.PI) * 0.35 : 0;
  view.carrier.position.set(cx, trackY + archY, 0);
  view.carrier.rotation.y = (from.cursorSlice + k) * 2.2;
  view.carrier.rotation.x = k * Math.PI;
  const carrierCol = to.phase === 'stall' ? 'red' : to.phase === 'head' ? 'green' : 'accent';
  ctx.paint(view.carrier, carrierCol, { opacity: 0.95, emissive: 0.65 });
  ctx.label('carrier')
    .set(`h^(${to.cursorSlice >= 0 && to.cursorSlice < view.sliceCount ? to.plan[to.cursorSlice].end : to.cursorSlice < 0 ? 0 : TOTAL_LAYERS})`, `${to.passName} · ${to.tileTokens} tok`, to.phase === 'stall' ? 'bad' : 'hot')
    .at(cx, trackY + 1.05 + archY, 0)
    .show();

  // Light up active slice chamber, skip-connection arc, and pinned KV bank heights.
  for (let s = 0; s < view.sliceCount; s++) {
    const ch = view.chambers[s];
    const isExec = to.cursorSlice === s && to.phase === 'exec';
    const isStall = to.cursorSlice === s && to.phase === 'stall';
    const isPrefA = to.bufA.slice === s && to.bufA.role.startsWith('prefetch');
    const isPrefB = to.bufB.slice === s && to.bufB.role.startsWith('prefetch');
    const isPref = isPrefA || isPrefB;

    ctx.paint(ch.attn, isExec ? 'cyan' : isStall ? 'red' : isPref ? 'amber' : 'surface-2', {
      opacity: isExec ? 0.92 : isStall ? 0.85 : isPref ? 0.6 : 0.45,
      emissive: isExec ? 0.5 : isStall ? 0.45 : isPref ? 0.25 : 0,
    });
    ctx.paint(ch.ffn, isExec ? 'violet' : isStall ? 'red' : isPref ? 'amber' : 'surface-2', {
      opacity: isExec ? 0.92 : isStall ? 0.85 : isPref ? 0.6 : 0.45,
      emissive: isExec ? 0.5 : isStall ? 0.45 : isPref ? 0.25 : 0,
    });
    ctx.paint(view.skipArcs[s], isExec ? 'green' : isStall ? 'red' : 'muted', {
      opacity: isExec ? 0.95 : 0.35,
      emissive: isExec ? 0.55 : 0,
    });

    // Update pinned KV bank height (monotonic: never evicted!).
    const pages = lerp(from.pinnedKvPages[s] || 0, to.pinnedKvPages[s] || 0, k);
    const fill = clamp(pages / 6, 0.1, 1.0);
    const bank = view.kvBanks[s];
    bank.core.scale.set(1, fill, 1);
    bank.core.position.y = kvY - 0.52 + fill * 0.48;
    ctx.paint(bank.core, pages > 0 ? 'green' : 'muted', {
      opacity: pages > 0 ? 0.88 : 0.25,
      emissive: isExec ? 0.55 : pages > 0 ? 0.2 : 0,
    });
  }

  // Update Ping-Pong Buffer A and Buffer B rigs.
  const updateBuf = (rig, stateBuf, prevBuf, labelKey, name) => {
    const role = stateBuf.role;
    const isExec = role === 'exec';
    const isPref = role === 'prefetch' || role === 'prefetch-slow';
    const isStall = role === 'stall';
    const isDisabled = role === 'disabled';

    const targetSlice = stateBuf.slice >= 0 ? stateBuf.slice : prevBuf.slice >= 0 ? prevBuf.slice : Math.floor(view.sliceCount / 2);
    const prevSlice = prevBuf.slice >= 0 ? prevBuf.slice : targetSlice;
    const bx = lerp(stageX(view.sliceCount, prevSlice), stageX(view.sliceCount, targetSlice), k);

    rig.cradle.position.x = bx;
    rig.ring.position.x = bx;
    rig.conduit.position.x = bx;

    const col = isDisabled ? 'muted' : isExec ? 'green' : isStall ? 'red' : role === 'prefetch-slow' ? 'amber' : isPref ? 'cyan' : 'surface-2';
    ctx.paint(rig.cradle, col, {
      opacity: isDisabled ? 0.14 : isExec ? 0.88 : isPref ? 0.72 : isStall ? 0.85 : 0.32,
      emissive: isExec ? 0.48 : isPref ? 0.38 : isStall ? 0.5 : 0,
    });
    ctx.paint(rig.ring, col, {
      opacity: isDisabled ? 0.1 : isExec || isPref || isStall ? 0.92 : 0.25,
      emissive: isExec || isPref || isStall ? 0.55 : 0,
    });
    if (isExec || isPref || isStall) rig.ring.rotation.z = k * Math.PI * 2;

    // Connect buffer beam to target slice chamber when active.
    if ((isExec || isPref || isStall) && stateBuf.slice >= 0) {
      const sx = stageX(view.sliceCount, stateBuf.slice);
      placeBeam(rig.beam, bx, bufY + 0.5, rig.zPos, sx, trackY - 0.3, 0);
      ctx.paint(rig.beam, col, { opacity: 0.75, emissive: 0.5 });
    } else {
      rig.beam.visible = false;
    }

    // Animate upward DMA loader packets from NVMe floor during prefetch / stall load.
    for (let i = 0; i < rig.pkts.length; i++) {
      const pkt = rig.pkts[i];
      pkt.visible = isPref || isStall;
      if (pkt.visible) {
        const u = (k + i / rig.pkts.length) % 1;
        pkt.position.set(bx, lerp(vaultY + 0.2, bufY - 0.5, u), rig.zPos);
        ctx.paint(pkt, isStall ? 'red' : role === 'prefetch-slow' ? 'amber' : 'cyan', { emissive: 0.65 });
      }
    }

    const sub = isDisabled
      ? 'disabled (serial)'
      : stateBuf.slice >= 0
        ? `${role.toUpperCase()} · Slice ${stateBuf.slice}`
        : 'idle';
    const cls = isExec ? 'good' : isStall ? 'bad' : role === 'prefetch-slow' ? 'warn' : isPref ? 'hot' : 'plain';
    ctx.label(labelKey)
      .set(name, sub, cls)
      .at(bx, bufY + 1.35, rig.zPos)
      .show();
  };

  updateBuf(view.bufA, to.bufA, from.bufA, 'bufA', 'Ping-Pong Buffer A');
  updateBuf(view.bufB, to.bufB, from.bufB, 'bufB', 'Ping-Pong Buffer B');
}

/**
 * Render pipeline overlap telemetry, latency meter, Ping-Pong buffer state, and math.
 */
function panel(to) {
  const totalTime = Math.max(1, to.computeTotalMs + to.stallIoMs);
  const speedup = to.serialBaselineMs / Math.max(1, to.elapsedMs || 1);
  const kvTotalPages = to.pinnedKvPages.reduce((a, b) => a + b, 0);
  const kvPinnedBytes = kvTotalPages * KV_PAGE_TOKENS * (TOTAL_LAYERS / to.sliceCount) * KV_BYTES_PER_TOK_LAYER;
  const residualBytes = to.tileTokens * D_MODEL * 2;
  const hidePct = to.isDouble ? Math.min(100, (to.tCompute / Math.max(0.1, to.tIo)) * 100) : 0;

  return [
    {
      title: 'Pipeline Overlap & IO-Hiding Breakdown',
      meter: {
        total: Math.max(1, to.computeTotalMs + to.hiddenIoMs + to.stallIoMs),
        parts: [
          { value: to.computeTotalMs, cls: 'ok' },
          { value: to.hiddenIoMs, cls: 'cyan' },
          { value: to.stallIoMs, cls: 'over' },
        ],
        left: `η = ${to.eta.toFixed(2)} (hides ${hidePct.toFixed(0)}% IO)`,
        right: `${speedup.toFixed(2)}× vs serial`,
        aria: `Compute ${to.computeTotalMs} ms, hidden IO ${to.hiddenIoMs} ms, stall IO ${to.stallIoMs} ms`,
      },
    },
    {
      kv: [
        ['pipeline mode', to.mode === 'double_buf' ? 'Double-Buffered Ping-Pong' : to.mode === 'serial' ? 'Single-Buffered Serial' : 'IO-Bound Stress', to.mode === 'double_buf' ? 'good' : 'warn'],
        ['overlap ratio η', `${to.eta.toFixed(2)} = min(1, ${to.tCompute}/${to.tIo})`, to.eta >= 1 ? 'good' : to.eta > 0 ? 'warn' : 'bad'],
        ['t_compute / t_io', `${to.tCompute} ms / ${to.tIo} ms per slice`],
        ['elapsed / serial', `${to.elapsedMs.toFixed(0)} ms / ${to.serialBaselineMs.toFixed(0)} ms`, speedup > 1.2 ? 'good' : ''],
        ['hidden IO / stall', `${to.hiddenIoMs.toFixed(0)} ms / ${to.stallIoMs.toFixed(0)} ms`, to.stallIoMs > to.tIo ? 'warn' : 'good'],
        ['residual h^(l) size', `${bytes(residualBytes)} (${to.tileTokens} × ${D_MODEL} fp16)`],
        ['pinned KV banks', `${kvTotalPages} pages (${bytes(kvPinnedBytes)} locked)`, 'good'],
        ['weights streamed', bytes(to.diskReadBytes)],
      ],
    },
    {
      title: 'Ping-Pong Staging Registers',
      table: {
        head: ['buffer', 'role', 'slice', 'bytes'],
        rows: [
          {
            cells: ['Buffer A', to.bufA.role, to.bufA.slice >= 0 ? `s${to.bufA.slice}` : '—', to.bufA.slice >= 0 ? bytes(to.plan[to.bufA.slice].bytes) : '0 B'],
            cls: to.bufA.role === 'exec' ? 'good' : to.bufA.role === 'stall' ? 'bad' : to.bufA.role.startsWith('prefetch') ? 'hot' : 'dim',
          },
          {
            cells: ['Buffer B', to.bufB.role, to.bufB.slice >= 0 ? `s${to.bufB.slice}` : '—', to.bufB.slice >= 0 ? bytes(to.plan[to.bufB.slice].bytes) : '0 B'],
            cls: to.bufB.role === 'exec' ? 'good' : to.bufB.role === 'disabled' ? 'dim' : to.bufB.role.startsWith('prefetch') ? 'hot' : 'dim',
          },
        ],
      },
    },
    {
      title: 'Double-Buffered Execution Equations',
      formula: 'h^(ℓ+1) = h^(ℓ) + FFN(Attn(h^(ℓ)))\nη       = min(1, t_compute / t_io)  [overlap ratio]\nT_db    = t_io(cold) + Σ_s max(t_compute, t_io)\nT_ser   = S × (t_compute + t_io)\nKV_pin  = 2 · L · n_kv · d_head · ⌈seq/16⌉ · 16 · 2 B',
    },
    {
      title: 'Execution Trace',
      log: to.log.length ? to.log.slice(-8) : [{ text: 'Pipeline ready.', cls: '' }],
    },
    {
      note: 'Double buffering eliminates per-slice IO stalls whenever t_compute ≥ t_io (η = 1.00), while KV-cache page banks remain permanently pinned underneath each layer slice.',
    },
  ];
}

export default {
  title: 'Gemini 3D Double-Buffered Layer Execution Pipeline',
  camera: { pos: [0.4, 8.6, 17.6], target: [0, 0.9, 0], fov: 40 },
  legend: [
    ['accent', 'residual stream h^(l)'],
    ['green', 'EXEC buffer / pinned KV bank / skip arc'],
    ['cyan', 'async DMA prefetch / Attn block'],
    ['violet', 'SwiGLU FFN / Buffer B'],
    ['amber', 'IO-bound partial overlap stall'],
    ['red', 'serial blocking IO stall'],
  ],
  modes: {
    label: 'Buffering Strategy',
    value: 'double_buf',
    options: [
      { id: 'double_buf', label: 'Double-Buffered Ping-Pong (Async Prefetch)' },
      { id: 'io_bound', label: 'IO-Bound Stress (t_io > t_compute)' },
      { id: 'serial', label: 'Single-Buffered Serial (Blocking IO)' },
    ],
  },
  params: [
    { id: 'slices', label: 'Layer Slices', min: 4, max: 8, step: 1, value: 6 },
    { id: 'computeMs', label: 't_compute', min: 6, max: 36, step: 2, value: 18, unit: 'ms' },
    { id: 'ioMs', label: 't_io (DMA)', min: 6, max: 36, step: 2, value: 14, unit: 'ms' },
  ],
  simulate,
  build,
  draw,
  panel,
};
