/**
 * File: site/assets/lab/scenes-gemini/rubiks-cube.js
 * Purpose: Gemini 3D Visual Lab scene — "Rubik's Tensor-Cubie Group Scheduler".
 *          Models the three-axis tensor-cube runtime (depth X = rotatable layer slices,
 *          width Y = QKV/Attn/SwiGLU sub-tensor blocks, lane Z = concurrent session
 *          slots) as an interactive 3x3x3 or 4x4x4 glowing Rubik's tensor-cube with
 *          physically rotating slice faces, orbital paged KV-cache tracks, HBM weight-bus
 *          telemetry, tile coalescing speedup S = Sum(|T_i|) / |runs|, and memory-bus
 *          utilization across three deterministic scheduling policies:
 *            - Mode A · Ring (cycle-boundary admission: tick mod N === 0)
 *            - Mode B · WorkStealing (immediate freed-slot refill on any tick)
 *            - Mode C · Commutator Wave (paired wavefront barrier to maximize |T_i|)
 *
 * Inputs:  Validated parameter map { dim, sessions, sliceGb } and mode string from
 *          LabPlayer (core.js); user pointer/keyboard orbit and timeline controls.
 * Outputs: Pure simulation snapshot timeline ({ initial, steps }), Three.js scene graph
 *          mounted under ctx.root, DOM projection labels via ctx.label, and structured
 *          side-panel data (kv, meter, table, log, formula, note).
 *
 * Security controls:
 *   - CWE-79 / CSP (script-src 'self', style-src 'self'): zero HTML strings, zero
 *     innerHTML, zero inline styles/scripts; all text is emitted through LabPlayer's
 *     textContent-backed label and panel APIs.
 *   - CWE-20 (Input Validation): all numeric parameters are defensively clamped and
 *     scheduling modes are validated against an explicit allow-list inside simulate().
 *   - CWE-400 (Resource Exhaustion): simulation loop has a strict upper bound, all
 *     Three.js geometries are pre-allocated once in build() (zero allocations in draw()),
 *     and every geometry lives under ctx.root for deterministic disposal on rebuild().
 *   - No network access, no external assets, deterministic PRNG only (non-cryptographic).
 *
 * Dependencies: ../core.js (Three.js r187 wrapper, theme-synced material cache, player).
 */

import { THREE, lerp, clamp, bytes, snap } from '../core.js';

const GiB = 1024 ** 3;
const KV_PAGE_TOKENS = 16;
const KV_BYTES_PER_PAGE = 2 * 32 * 8 * 128 * KV_PAGE_TOKENS * 2; // 2(K,V) * 32L * 8kv * 128d * 16tok * fp16 = 2 MiB
const VALID_MODES = new Set(['ring', 'steal', 'commutator']);
const SESSION_COLORS = ['accent', 'green', 'cyan', 'violet', 'amber', 'orange', 'red', 'accent'];
const SESSION_IDS = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7'];

/** Deterministic workload profile: arrival tick, layer passes, optional tool-call yield. */
const WORKLOAD = [
  { arrive: 0, passes: 3, yieldAfter: -1, pause: 0, promptTok: 24 },
  { arrive: 0, passes: 4, yieldAfter: -1, pause: 0, promptTok: 32 },
  { arrive: 1, passes: 3, yieldAfter: 1, pause: 2, promptTok: 18 },
  { arrive: 2, passes: 3, yieldAfter: -1, pause: 0, promptTok: 28 },
  { arrive: 3, passes: 2, yieldAfter: -1, pause: 0, promptTok: 16 },
  { arrive: 4, passes: 3, yieldAfter: 1, pause: 2, promptTok: 22 },
  { arrive: 5, passes: 2, yieldAfter: -1, pause: 0, promptTok: 20 },
  { arrive: 6, passes: 2, yieldAfter: -1, pause: 0, promptTok: 16 },
];

/**
 * Simulate the Rubik's Tensor-Cubie Group Scheduler deterministically.
 *
 * @param {object} rawParams - { dim: 3|4, sessions: 4..8, sliceGb: 0.5..4 }
 * @param {string} rawMode   - 'ring' | 'steal' | 'commutator'
 * @returns {{ initial: object, steps: Array<object> }} Complete timeline snapshots.
 * Security: clamps all numeric parameters (CWE-20), allow-lists mode, and bounds
 *           the simulation loop to <= 128 ticks to prevent runaway execution (CWE-400).
 */
function simulate(rawParams, rawMode) {
  // SECURITY: defensive parameter clamping & mode allow-listing (CWE-20, CWE-400).
  const dim = clamp(Math.round(Number(rawParams.dim) || 3), 3, 4);
  const count = clamp(Math.round(Number(rawParams.sessions) || 6), 4, 8);
  const sliceGb = clamp(Number(rawParams.sliceGb) || 2, 0.5, 4);
  const mode = VALID_MODES.has(rawMode) ? rawMode : 'ring';
  const sliceBytes = Math.round(sliceGb * GiB);
  const maxSlots = dim; // Z-axis lanes = dim (3 or 4 concurrent session slots)

  const queue = [];
  const place = {};
  const admitOrder = {};
  let nextOrder = 0;
  let tick = 0;
  const slots = Array(maxSlots).fill(null);
  const sliceTurns = Array(dim).fill(0); // cumulative quarter-turns per depth slice X

  const stats = {
    ticks: 0,
    sliceRuns: 0,
    sessionSteps: 0,
    admitted: 0,
    finished: 0,
    busySlotTicks: 0,
    idleSlotTicks: 0,
    maxTileSize: 0,
    commutatorFlips: 0,
  };

  const sess = {};
  for (let i = 0; i < count; i++) {
    const id = SESSION_IDS[i];
    const w = WORKLOAD[i];
    sess[id] = {
      id,
      idx: i,
      color: SESSION_COLORS[i % SESSION_COLORS.length],
      arrive: w.arrive,
      left: w.passes,
      done: 0,
      yieldAfter: w.yieldAfter,
      pause: w.pause,
      resumeAt: -1,
      slot: -1,
      tokens: w.promptTok,
      kvPages: Math.ceil(w.promptTok / KV_PAGE_TOKENS),
    };
    place[id] = 'later';
  }

  const liveCount = () => Object.values(place).filter((v) => typeof v === 'number' || v === 'awaiting').length;

  const makeSnap = (work = [], waveAxis = 'X', noteEvent = '') => ({
    tick,
    dim,
    maxSlots,
    mode,
    sliceBytes,
    sliceTurns: [...sliceTurns],
    waveAxis,
    noteEvent,
    sessions: Object.values(sess).map((s) => ({
      id: s.id,
      idx: s.idx,
      color: s.color,
      place: place[s.id] ?? 'finished',
      slot: s.slot,
      left: s.left,
      done: s.done,
      tokens: s.tokens,
      kvPages: s.kvPages,
      q: queue.indexOf(s.id),
      running: false,
    })),
    work,
    stats: { ...stats },
  });

  const initial = snap(makeSnap([], 'X', 'Tensor-cube initialized'));
  const steps = [];
  const push = (title, text, sObj, dur = 1.5) => {
    steps.push({ title, text, dur, snap: snap(sObj) });
  };

  const modeDesc = mode === 'ring'
    ? `Mode A · Ring: admits queued sessions only at cycle boundary t ≡ 0 (mod ${dim}), locking cohort cadence.`
    : mode === 'steal'
      ? 'Mode B · WorkStealing: immediately fills any freed Z-lane on the very next tick to cut idle slot bubbles.'
      : 'Mode C · Commutator Wave: aligns arrivals on even wave barriers t ≡ 0 (mod 2) (or full free-slot flush) so sessions enter slice 0 together as one coalesced tile T_i.';

  push(
    `Initialize ${dim}×${dim}×${dim} Tensor-Cube (${dim ** 3} cubies)`,
    `X-axis = ${dim} rotatable depth slices (${bytes(sliceBytes)}/slice), Y-axis = ${dim} width sub-tensors (QKV / Attn / SwiGLU), Z-axis = ${maxSlots} session lanes with orbital KV-page rings. ${modeDesc}`,
    makeSnap([], 'X', `boot ${dim}x${dim}x${dim} · ${mode}`),
    2.4,
  );

  // SECURITY: strict loop guard prevents non-termination for any parameter combination (CWE-400).
  let guard = 0;
  while (guard++ < 128) {
    const arrived = [];
    for (const s of Object.values(sess)) {
      if (place[s.id] === 'later' && s.arrive === tick) {
        queue.push(s.id);
        place[s.id] = 'queued';
        arrived.push(s.id);
      }
    }
    const resumed = [];
    for (const s of Object.values(sess)) {
      if (place[s.id] === 'yielded' && s.resumeAt === tick) {
        queue.push(s.id);
        place[s.id] = 'queued';
        resumed.push(s.id);
      }
    }

    const freeSlots = maxSlots - liveCount();
    const canAdmit = mode === 'steal'
      ? true
      : mode === 'ring'
        ? (tick % dim === 0)
        : (tick % 2 === 0 || queue.length >= freeSlots || liveCount() === 0);

    const admitted = [];
    if (canAdmit && freeSlots > 0) {
      while (liveCount() < maxSlots && queue.length) {
        const id = queue.shift();
        place[id] = 0;
        admitOrder[id] = nextOrder++;
        stats.admitted++;
        const slot = slots.indexOf(null);
        slots[slot] = id;
        sess[id].slot = slot;
        admitted.push(id);
      }
    }

    // Group active sessions at identical depth slice s into a single coalesced tile T_s.
    const bySlice = new Map();
    for (const [id, pl] of Object.entries(place)) {
      if (typeof pl === 'number') {
        if (!bySlice.has(pl)) bySlice.set(pl, []);
        bySlice.get(pl).push(id);
      }
    }

    const work = [];
    const preMovePlace = { ...place };
    for (const sIdx of [...bySlice.keys()].sort((a, b) => a - b)) {
      const tile = bySlice.get(sIdx).sort((a, b) => admitOrder[a] - admitOrder[b]);
      for (const id of tile) {
        place[id] = sIdx === dim - 1 ? 'awaiting' : sIdx + 1;
        sess[id].tokens += 4;
        sess[id].kvPages = Math.ceil(sess[id].tokens / KV_PAGE_TOKENS);
      }
      sliceTurns[sIdx] += 1; // rotate active face 90 degrees around X
      stats.sliceRuns += 1;
      stats.sessionSteps += tile.length;
      stats.maxTileSize = Math.max(stats.maxTileSize, tile.length);
      work.push({
        slice: sIdx,
        sessions: tile,
        slots: tile.map((id) => sess[id].slot),
        completes: sIdx === dim - 1,
        bytesRead: sliceBytes,
        bytesSaved: Math.max(0, tile.length - 1) * sliceBytes,
      });
    }

    const waveAxis = mode === 'commutator' && tick % 2 === 1 ? 'XY' : 'X';
    if (mode === 'commutator' && work.length) stats.commutatorFlips += 1;

    const busy = slots.filter(Boolean).length;
    stats.busySlotTicks += busy;
    stats.idleSlotTicks += maxSlots - busy;
    tick += 1;
    stats.ticks += 1;

    const hasRemaining = work.length > 0
      || queue.length > 0
      || Object.values(place).some((v) => v === 'yielded' || v === 'awaiting' || v === 'later');
    if (!hasRemaining) break;

    // Build snapshot depicting sessions ON the slice faces currently rotating during this tick.
    const shown = makeSnap(work, waveAxis, work.map((w) => `s${w.slice}:[${w.sessions.join('+')}]`).join(' · ') || 'idle');
    for (const w of work) {
      for (const id of w.sessions) {
        const rec = shown.sessions.find((x) => x.id === id);
        if (rec) {
          rec.place = preMovePlace[id];
          rec.running = true;
        }
      }
    }

    const notes = [];
    if (arrived.length) notes.push(`arrived: ${arrived.join(', ')}`);
    if (resumed.length) notes.push(`tool-resumed: ${resumed.join(', ')}`);
    if (admitted.length) notes.push(`admitted into Z-lanes: ${admitted.join(', ')}`);
    else if (queue.length && freeSlots > 0) {
      notes.push(mode === 'ring'
        ? `Ring barrier holds ${queue.join(', ')} until t ≡ 0 (mod ${dim})`
        : `Commutator barrier aligns ${queue.join(', ')} for paired tile coalescing`);
    }

    const tileSummary = work.length
      ? work.map((w) => `Face X=${w.slice} rotates 90° for tile [${w.sessions.join('+')}] (|T|=${w.sessions.length}, 1 HBM read = ${bytes(sliceBytes)})`).join('; ')
      : 'All live slots paused on external tool calls.';

    push(
      `Tick ${tick} · ${work.length} face rotation${work.length === 1 ? '' : 's'}`,
      `${notes.length ? `${notes.join(' · ')}. ` : ''}${tileSummary}.`,
      shown,
      1.45,
    );

    // Report sessions completing the final depth slice (s === dim - 1).
    const reports = [];
    for (const w of work) {
      if (!w.completes) continue;
      for (const id of w.sessions) {
        const sObj = sess[id];
        sObj.left -= 1;
        sObj.done += 1;
        if (sObj.left <= 0) {
          delete place[id];
          slots[sObj.slot] = null;
          sObj.slot = -1;
          stats.finished += 1;
          reports.push(`${id} complete (${sObj.kvPages} KV pages released)`);
        } else if (sObj.done === sObj.yieldAfter) {
          place[id] = 'yielded';
          slots[sObj.slot] = null;
          sObj.slot = -1;
          sObj.resumeAt = tick + sObj.pause;
          reports.push(`${id} yields to tool call (KV pinned for ${sObj.pause} ticks)`);
        } else {
          place[id] = 0;
          reports.push(`${id} wraps to face X=0 (${sObj.left} passes left)`);
        }
      }
    }

    if (reports.length) {
      push(
        `Commit & KV-orbit update (after tick ${tick})`,
        `${reports.join('; ')}. Weight pages stay shared while per-session KV orbital rings preserve exact context.`,
        makeSnap([], waveAxis, reports.join(' | ')),
        1.15,
      );
    }
  }

  const S = stats.sliceRuns > 0 ? stats.sessionSteps / stats.sliceRuns : 1;
  const savedBytes = Math.max(0, stats.sessionSteps - stats.sliceRuns) * sliceBytes;
  const utilPct = stats.ticks > 0 ? (100 * stats.busySlotTicks) / (stats.ticks * maxSlots) : 0;

  push(
    `Schedule complete · Speedup S = ${S.toFixed(2)}×`,
    `Finished ${stats.finished} sessions in ${stats.ticks} ticks. Coalesced ${stats.sessionSteps} session-slice ops into ${stats.sliceRuns} HBM weight reads (S = ${S.toFixed(2)}×, saving ${bytes(savedBytes)} of memory-bus traffic; slot utilization ${utilPct.toFixed(1)}%). Switch modes to compare Ring vs WorkStealing vs Commutator Wave.`,
    makeSnap([], 'X', `done · S=${S.toFixed(2)}x`),
    2.8,
  );

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/**
 * Build the 3D Rubik's Tensor-Cube, rotating face pivots, orbital KV tracks,
 * and HBM weight-bus conduits. All geometries are created once under ctx.root.
 *
 * @param {object} ctx - LabPlayer context providing mat(), lineMat(), box(), label(), root.
 * @param {object} p   - Scene parameters { dim, sessions, sliceGb }.
 * @returns {object} Reusable view handles for zero-allocation draw() updates.
 * Security: bounded geometry count (dim <= 4 -> max 64 cubies); disposed by core.js (CWE-400).
 */
function build(ctx, p) {
  const dim = clamp(Math.round(Number(p.dim) || 3), 3, 4);
  const count = clamp(Math.round(Number(p.sessions) || 6), 4, 8);
  const g = new THREE.Group();
  ctx.root.add(g);

  const spacing = dim === 4 ? 1.18 : 1.48;
  const cubieSize = dim === 4 ? 0.92 : 1.16;
  const half = ((dim - 1) * spacing) / 2;
  const cubeCenterY = 1.6;

  const view = {
    g,
    dim,
    count,
    spacing,
    half,
    cubeCenterY,
    slicePivots: [],
    sliceRings: [],
    sliceFrames: [],
    cubies: [], // { mesh, s, w, slot }
    busConduits: [],
    busPackets: [],
    kvOrbits: [],
    sessionPods: {},
  };

  // Central Rubik's Tensor-Cube organized into N rotatable depth-slice face pivots.
  const cubeGroup = new THREE.Group();
  cubeGroup.position.set(0, cubeCenterY, 0);
  g.add(cubeGroup);

  const faceExtent = dim * spacing + 0.16;
  const ringRadius = Math.hypot(faceExtent * 0.5, faceExtent * 0.5) + 0.25;

  for (let s = 0; s < dim; s++) {
    const xPos = s * spacing - half;
    const pivot = new THREE.Group();
    pivot.position.set(xPos, 0, 0);
    cubeGroup.add(pivot);
    view.slicePivots.push(pivot);

    // Outer face frame bounding this rotatable layer slice.
    const frame = ctx.box(spacing * 0.86, faceExtent, faceExtent, 'accent', {
      opacity: 0.04,
      edgeColor: 'accent',
      edgeOpacity: 0.45,
    });
    pivot.add(frame);
    view.sliceFrames.push(frame);

    // Glowing YZ halo ring that illuminates when this slice rotates.
    const halo = new THREE.Mesh(
      new THREE.TorusGeometry(ringRadius, 0.045, 10, 40),
      ctx.mat('muted', { opacity: 0.25 }),
    );
    halo.rotation.y = Math.PI / 2;
    pivot.add(halo);
    view.sliceRings.push(halo);

    // N x N tensor cubies inside this depth slice (Y = width sub-tensors, Z = session slots).
    for (let w = 0; w < dim; w++) {
      for (let slot = 0; slot < dim; slot++) {
        const yOff = w * spacing - half;
        const zOff = slot * spacing - half;
        const cubie = ctx.box(cubieSize * 0.88, cubieSize, cubieSize, 'surface-2', {
          opacity: 0.34,
          edgeColor: 'border-strong',
          edgeOpacity: 0.65,
        });
        cubie.position.set(0, yOff, zOff);
        pivot.add(cubie);
        view.cubies.push({ mesh: cubie, s, w, slot, baseY: yOff, baseZ: zOff });
      }
    }

    ctx.label(`slice-${s}`)
      .set(`Face X=${s}`, `layers ${s * 8}..${(s + 1) * 8 - 1}`, 'plain')
      .at(xPos, cubeCenterY + faceExtent * 0.5 + 0.95, 0)
      .show();

    // Vertical HBM weight-bus conduit rising from the manifold into slice s.
    const conduitH = 2.6;
    const conduit = new THREE.Mesh(
      new THREE.CylinderGeometry(0.07, 0.07, conduitH, 12),
      ctx.mat('muted', { opacity: 0.35 }),
    );
    conduit.position.set(xPos, cubeCenterY - faceExtent * 0.5 - conduitH * 0.5 - 0.15, 0);
    g.add(conduit);
    view.busConduits.push(conduit);

    // Reusable weight-read burst packet (2 spheres per slice for pipelined stream visual).
    const pktPair = [];
    for (let pIdx = 0; pIdx < 2; pIdx++) {
      const pkt = new THREE.Mesh(
        new THREE.SphereGeometry(0.2, 16, 12),
        ctx.mat('cyan', { emissive: 0.6 }),
      );
      pkt.visible = false;
      g.add(pkt);
      pktPair.push(pkt);
    }
    view.busPackets.push({
      pkts: pktPair,
      x: xPos,
      y0: cubeCenterY - faceExtent * 0.5 - conduitH - 0.1,
      y1: cubeCenterY - faceExtent * 0.5 - 0.1,
    });
  }

  // HBM Weight Bus horizontal manifold beneath the cube.
  const busY = cubeCenterY - faceExtent * 0.5 - 2.85;
  const busBar = new THREE.Mesh(
    new THREE.CylinderGeometry(0.18, 0.18, dim * spacing + 2.2, 16),
    ctx.mat('surface-2', { opacity: 0.85, emissive: 0.12 }),
  );
  busBar.rotation.z = Math.PI / 2;
  busBar.position.set(0, busY, 0);
  g.add(busBar);
  ctx.label('hbm-bus')
    .set('HBM / DRAM Weight Bus', '1 shared read per active face tile T_i', 'title')
    .at(0, busY - 0.72, 0)
    .show();

  // Tilted orbital KV-page tracks surrounding the tensor-cube (one orbit per Z-lane slot).
  const baseOrbitR = Math.hypot(half + 1.2, faceExtent * 0.55) + 1.15;
  for (let slot = 0; slot < dim; slot++) {
    const r = baseOrbitR + slot * 0.52;
    const orbitGroup = new THREE.Group();
    orbitGroup.position.set(0, cubeCenterY, 0);
    orbitGroup.rotation.x = 0.34 + slot * 0.14;
    orbitGroup.rotation.z = -0.22 + slot * 0.11;
    g.add(orbitGroup);

    const track = new THREE.Mesh(
      new THREE.TorusGeometry(r, 0.032, 10, 64),
      ctx.mat('muted', { opacity: 0.28 }),
    );
    track.rotation.x = Math.PI / 2;
    orbitGroup.add(track);

    // 6 orbiting KV-page octahedra per slot ring.
    const pages = [];
    for (let kIdx = 0; kIdx < 6; kIdx++) {
      const oct = new THREE.Mesh(
        new THREE.OctahedronGeometry(0.22, 0),
        ctx.mat('green', { emissive: 0.45 }),
      );
      oct.visible = false;
      orbitGroup.add(oct);
      pages.push(oct);
    }
    view.kvOrbits.push({ group: orbitGroup, track, pages, r });
  }

  // Staging pedestals: Admission queue (left) and Finished archive (right).
  const queueRack = ctx.box(1.9, 0.25, 3.6, 'surface-2', { opacity: 0.4, edgeColor: 'amber' });
  queueRack.position.set(-half - 4.4, -0.8, 0);
  g.add(queueRack);
  ctx.label('q-rack').set('Admission Queue', 'waiting sessions', 'title').at(-half - 4.4, -1.4, 0).show();

  const doneRack = ctx.box(1.9, 0.25, 3.6, 'surface-2', { opacity: 0.4, edgeColor: 'green' });
  doneRack.position.set(half + 4.4, -0.8, 0);
  g.add(doneRack);
  ctx.label('d-rack').set('Completed', 'streams drained', 'title').at(half + 4.4, -1.4, 0).show();

  // Session marker pods (orbit above active cube or sit in queue/yield/done zones).
  for (let i = 0; i < count; i++) {
    const id = SESSION_IDS[i];
    const col = SESSION_COLORS[i % SESSION_COLORS.length];
    const pod = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.36, 0),
      ctx.mat(col, { emissive: 0.5 }),
    );
    g.add(pod);
    view.sessionPods[id] = pod;
  }

  ctx.label('axes')
    .set('X: Depth Slices (Rotating) · Y: Attn/FFN Width · Z: Session Lanes + KV Orbits', '', 'plain')
    .at(0, busY - 1.35, 0)
    .show();

  return view;
}

/** Compute 3D world position for a session pod from its scheduler state. */
function sessionPos(view, s) {
  const { dim, spacing, half, cubeCenterY } = view;
  const faceTop = cubeCenterY + (dim * spacing) * 0.5 + 0.55;
  if (typeof s.place === 'number') {
    const x = s.place * spacing - half;
    const z = s.slot * spacing - half;
    return new THREE.Vector3(x, faceTop, z);
  }
  if (s.place === 'awaiting') {
    return new THREE.Vector3(half + 1.85, cubeCenterY + 0.5, (s.slot >= 0 ? s.slot : 0) * spacing - half);
  }
  if (s.place === 'queued') {
    return new THREE.Vector3(-half - 4.4, 0.05 + (s.q >= 0 ? s.q : 0) * 0.65, ((s.idx % 3) - 1) * 0.9);
  }
  if (s.place === 'yielded') {
    return new THREE.Vector3((s.idx - 3) * 0.9, faceTop + 2.1, -1.6);
  }
  if (s.place === 'later') {
    return new THREE.Vector3(-half - 6.4, -0.3, (s.idx - 3.5) * 0.6);
  }
  // finished
  return new THREE.Vector3(half + 4.4, -0.1 + (s.idx % 4) * 0.65, (s.idx >= 4 ? 0.8 : -0.8));
}

/**
 * Update Three.js transforms, materials, and projected DOM labels for frame k in [0, 1].
 * Security: zero Three.js geometry/material allocations per frame (CWE-400).
 */
function draw(view, from, to, k, ctx) {
  const activeWork = new Map();
  const runningCellColor = new Map();
  for (const w of to.work || []) {
    activeWork.set(w.slice, w);
    for (const id of w.sessions) {
      const sObj = to.sessions.find((x) => x.id === id);
      if (sObj) runningCellColor.set(`${w.slice}:${sObj.slot}`, sObj.color);
    }
  }

  // Rotate each depth-slice face pivot smoothly by 90 degrees when active this tick.
  for (let s = 0; s < view.dim; s++) {
    const t0 = (from.sliceTurns && from.sliceTurns[s]) || 0;
    const t1 = (to.sliceTurns && to.sliceTurns[s]) || 0;
    const angle = lerp(t0, t1, k) * (Math.PI / 2);
    view.slicePivots[s].rotation.x = angle;

    const wObj = activeWork.get(s);
    const active = !!wObj;
    const coalesced = active && wObj.sessions.length > 1;
    ctx.paint(
      view.sliceRings[s],
      coalesced ? 'green' : active ? 'accent' : 'muted',
      { opacity: active ? 0.9 : 0.2, emissive: active ? 0.55 : 0 },
    );
    ctx.paint(
      view.busConduits[s],
      coalesced ? 'green' : active ? 'cyan' : 'muted',
      { opacity: active ? 0.9 : 0.25, emissive: active ? 0.45 : 0 },
    );

    // Animate HBM weight-read burst packets rising along active conduits.
    const bp = view.busPackets[s];
    for (let i = 0; i < bp.pkts.length; i++) {
      const pkt = bp.pkts[i];
      pkt.visible = active;
      if (active) {
        const phase = (k + i * 0.45) % 1;
        pkt.position.set(bp.x, lerp(bp.y0, bp.y1, phase), 0);
        ctx.paint(pkt, coalesced ? 'green' : 'cyan', { emissive: 0.65 });
      }
    }
  }

  // Paint individual tensor cubies; add commutator width wave shimmer in mode C.
  const commPulse = to.mode === 'commutator' && to.waveAxis === 'XY';
  for (const c of view.cubies) {
    const col = runningCellColor.get(`${c.s}:${c.slot}`);
    if (col) {
      ctx.paint(c.mesh, col, { opacity: 0.88, emissive: commPulse ? 0.55 : 0.35 });
      const pulse = 1 + Math.sin(k * Math.PI) * (commPulse ? 0.14 : 0.08);
      c.mesh.scale.setScalar(pulse);
    } else {
      ctx.paint(c.mesh, 'surface-2', { opacity: 0.22 });
      c.mesh.scale.setScalar(1);
    }
  }

  // Update orbital KV-page tracks for each Z-lane slot.
  const slotOccupant = Array(view.dim).fill(null);
  for (const sObj of to.sessions) {
    if (sObj.slot >= 0 && sObj.slot < view.dim && (typeof sObj.place === 'number' || sObj.place === 'awaiting')) {
      slotOccupant[sObj.slot] = sObj;
    }
  }
  const orbitAngleBase = (lerp(from.tick, to.tick, k)) * 0.72;
  for (let slot = 0; slot < view.dim; slot++) {
    const orb = view.kvOrbits[slot];
    const occ = slotOccupant[slot];
    ctx.paint(orb.track, occ ? occ.color : 'muted', { opacity: occ ? 0.55 : 0.16, emissive: occ ? 0.25 : 0 });
    const visPages = occ ? clamp(occ.kvPages, 1, orb.pages.length) : 0;
    for (let i = 0; i < orb.pages.length; i++) {
      const oct = orb.pages[i];
      oct.visible = i < visPages;
      if (oct.visible) {
        const theta = orbitAngleBase * (slot % 2 === 0 ? 1 : -1) + (i / visPages) * Math.PI * 2;
        oct.position.set(Math.cos(theta) * orb.r, 0, Math.sin(theta) * orb.r);
        oct.rotation.y = theta * 2;
        ctx.paint(oct, occ.color, { emissive: 0.55 });
      }
    }
  }

  // Move session pods and update their labels.
  for (const sObj of to.sessions) {
    const prev = from.sessions.find((x) => x.id === sObj.id) || sObj;
    const pod = view.sessionPods[sObj.id];
    const p0 = sessionPos(view, prev);
    const p1 = sessionPos(view, sObj);
    const wrap = typeof prev.place === 'number' && sObj.place === 0 && prev.place !== 0;
    pod.position.set(
      lerp(p0.x, p1.x, k),
      lerp(p0.y, p1.y, k) + (wrap ? Math.sin(k * Math.PI) * 1.9 : 0),
      lerp(p0.z, p1.z, k),
    );
    pod.rotation.y = k * Math.PI + sObj.idx;
    pod.visible = !(sObj.place === 'later' && prev.place === 'later');
    const lab = ctx.label(`sess-${sObj.id}`);
    if (!pod.visible) {
      lab.show(false);
      continue;
    }
    const status = sObj.place === 'finished'
      ? 'done'
      : sObj.place === 'yielded'
        ? 'tool-yield'
        : sObj.place === 'queued'
          ? `q#${sObj.q + 1}`
          : sObj.place === 'awaiting'
            ? 'commit'
            : `X=${sObj.place} · ${sObj.kvPages}p`;
    const cls = sObj.running ? 'hot' : sObj.place === 'yielded' ? 'warn' : sObj.place === 'finished' ? 'good' : 'plain';
    lab.set(sObj.id, status, cls).at(pod.position.x, pod.position.y + 0.65, pod.position.z).show();
  }

  const runs = to.stats.sliceRuns;
  const steps = to.stats.sessionSteps;
  const speedup = runs > 0 ? steps / runs : 1;
  ctx.label('hud')
    .set(`Tick ${to.tick} · S = ${speedup.toFixed(2)}×`, to.noteEvent || 'ready', 'title')
    .at(0, view.cubeCenterY + view.dim * view.spacing * 0.5 + 2.45, 0)
    .show();
}

/**
 * Produce structured side-panel telemetry, memory-bus utilization meter, active tile
 * table, and exact scheduling equations.
 */
function panel(to) {
  const st = to.stats;
  const S = st.sliceRuns > 0 ? st.sessionSteps / st.sliceRuns : 1;
  const totalSlots = Math.max(1, st.ticks * to.maxSlots);
  const busUtil = (st.busySlotTicks / totalSlots) * 100;
  const fetchedBytes = st.sliceRuns * to.sliceBytes;
  const naiveBytes = st.sessionSteps * to.sliceBytes;
  const savedBytes = Math.max(0, naiveBytes - fetchedBytes);
  const savedPct = naiveBytes > 0 ? (savedBytes / naiveBytes) * 100 : 0;
  const activeKvPages = to.sessions
    .filter((s) => s.place !== 'finished' && s.place !== 'later')
    .reduce((acc, s) => acc + s.kvPages, 0);

  const modeTitle = to.mode === 'ring'
    ? 'A · Ring (t mod N = 0)'
    : to.mode === 'steal'
      ? 'B · WorkStealing'
      : 'C · Commutator Wave';

  return [
    {
      title: 'Memory-Bus Utilization & Tile Coalescing',
      meter: {
        total: totalSlots,
        parts: [
          { value: st.busySlotTicks, cls: S >= 1.5 ? 'ok' : 'used' },
          { value: st.idleSlotTicks, cls: 'warn' },
        ],
        left: `bus util ${busUtil.toFixed(1)}%`,
        right: `S = ${S.toFixed(2)}×`,
        aria: `Memory bus slot utilization ${busUtil.toFixed(1)} percent, coalescing speedup ${S.toFixed(2)}x`,
      },
    },
    {
      kv: [
        ['scheduler mode', modeTitle, 'hot'],
        ['tensor cube', `${to.dim}×${to.dim}×${to.dim} (${to.dim ** 3} cubies)`],
        ['coalescing speedup S', `${S.toFixed(2)}× (max |T|=${st.maxTileSize})`, S >= 1.5 ? 'good' : 'hot'],
        ['HBM reads (|runs|)', `${st.sliceRuns} (${bytes(fetchedBytes)})`],
        ['session-slice ops Σ|T_i|', `${st.sessionSteps} (naive ${bytes(naiveBytes)})`],
        ['bandwidth saved', `${bytes(savedBytes)} (${savedPct.toFixed(1)}%)`, savedBytes > 0 ? 'good' : ''],
        ['active KV orbits', `${activeKvPages} pages (${bytes(activeKvPages * KV_BYTES_PER_PAGE)})`],
        ['idle slot-ticks', String(st.idleSlotTicks), st.idleSlotTicks > 0 ? 'warn' : 'good'],
      ],
    },
    {
      title: 'Rotating Slice Tiles (This Tick)',
      table: {
        head: ['face', 'tile T_i', '|T_i|', 'saved', 'rot'],
        rows: (to.work || []).length
          ? to.work.map((w) => ({
            cells: [
              `X=${w.slice}`,
              w.sessions.join('+'),
              String(w.sessions.length),
              bytes(w.bytesSaved),
              `${(to.sliceTurns[w.slice] * 90) % 360}°`,
            ],
            cls: w.sessions.length > 1 ? 'good' : 'hot',
          }))
          : [{ cells: ['—', 'no active face', '0', '0 B', '—'], cls: 'dim' }],
      },
    },
    {
      title: 'Session Lanes & KV Orbits',
      table: {
        head: ['id', 'state', 'lane', 'KV pages', 'passes'],
        rows: to.sessions.map((s) => ({
          cells: [
            s.id,
            typeof s.place === 'number' ? `X=${s.place}` : s.place,
            s.slot >= 0 ? `Z${s.slot}` : '—',
            `${s.kvPages}p`,
            `${s.done}/${s.done + s.left}`,
          ],
          cls: s.running ? 'hot' : s.place === 'finished' ? 'good' : s.place === 'yielded' ? 'warn' : 'dim',
        })),
      },
    },
    {
      title: 'Scheduler Equations',
      formula: 'S = (Σ |T_i|) / |runs|         [tile coalescing speedup]\nB_saved = (Σ |T_i| − |runs|) × W_slice\nU_bus = Σ_t busy_slots(t) / (T × N)\nRing (A):        admit iff t ≡ 0 (mod N)\nWorkStealing (B): admit ∀t when free_slots > 0\nCommutator (C):  align wave at t ≡ 0 (mod 2) to boost |T_i|',
    },
    {
      note: 'Each 90° face rotation commits one shared HBM weight read across every session co-located on depth slice X=s, while per-session KV pages orbit independently at 16 tokens/page.',
    },
  ];
}

export default {
  title: "Gemini 3D Rubik's Tensor-Cubie Group Scheduler",
  camera: { pos: [9.5, 7.6, 15.2], target: [0, 1.3, 0], fov: 40 },
  legend: [
    ['accent', 'active rotating face / single tile'],
    ['green', 'coalesced multi-session tile (|T_i| ≥ 2)'],
    ['cyan', 'HBM weight-bus read burst'],
    ['amber', 'queued / tool-yield barrier'],
    ['violet', 'concurrent session KV orbits'],
  ],
  modes: {
    label: 'Scheduler Mode',
    value: 'commutator',
    options: [
      { id: 'ring', label: 'A · Ring (Cycle Boundary)' },
      { id: 'steal', label: 'B · WorkStealing (Immediate Fill)' },
      { id: 'commutator', label: 'C · Commutator Wave (Coalescing)' },
    ],
  },
  params: [
    { id: 'dim', label: 'Cube Order', min: 3, max: 4, step: 1, value: 3, format: (v) => `${v}×${v}×${v}` },
    { id: 'sessions', label: 'Sessions', min: 4, max: 8, step: 1, value: 6 },
    { id: 'sliceGb', label: 'Slice Weight', min: 0.5, max: 4, step: 0.5, value: 2, unit: 'GiB' },
  ],
  simulate,
  build,
  draw,
  panel,
};
