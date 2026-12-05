/**
 * File: site/assets/lab/scenes-gemini/rubiks-flow-topologies.js
 * Purpose: Interactive 3D Visual Lab scene for "Rubik's Pattern Execution & All
 *          Flow Manners". Simulates a 3D N×N×N Rubik's tensor-cube lattice
 *          (Depth Z = layer slices, Width X = head/expert sub-slices,
 *          Time Y = concurrent session slots) across all 6 flow manners:
 *            1. Cyclic Layer Ring (Z-axis cohort)
 *            2. Orthogonal Slice Commutator ([A, B] = A B A^-1 B^-1)
 *            3. Diagonal Wavefront Pipelining (skewed Z + X wave)
 *            4. Multi-Session Latin-Square Interleave
 *            5. Toroidal Swarm Face-Swap (Z_N x Z_N torus boundary)
 *            6. Adaptive Memory-Pressure Twist (live re-slice under RAM dip)
 *
 * Inputs:  User-controlled parameters clamped by LabPlayer (`cubeN`, `sessions`,
 *          `kvPage`) and `mode` allow-listed from the 6 topology ids.
 * Outputs: Pure deterministic simulation snapshots, Three.js scene graph inside
 *          `ctx.root`, projected DOM labels via `ctx.label()`, and structured
 *          side-panel data (coalescing factor, group order, KV fragmentation,
 *          bus utilization, live formulas).
 *
 * Trust boundaries: All inputs originate from local UI sliders/selects inside
 *          the same-origin browser page. Zero network calls, zero dynamic code
 *          evaluation, zero DOM HTML injection.
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'` & CWE-79 (XSS): all text is
 *     rendered through LabPlayer's `textContent` APIs; never `innerHTML`.
 *   - CWE-20 (Input Validation) & CWE-400 (Bounded Compute): `cubeN`, `sessions`,
 *     and `kvPage` are clamped and simulation steps are strictly bounded.
 *   - Determinism (NIST SSDF PW.8): zero `Math.random()` usage; pure
 *     deterministic state transitions produce reproducible traces.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const SESSION_COLORS = ['accent', 'green', 'amber', 'violet', 'cyan', 'orange', 'red', 'accent'];
const SESSION_NAMES = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7'];

/** Static algebraic metadata for each of the 6 Rubik's flow manners. */
const FLOW_META = {
  ring: {
    name: '1 · Cyclic Layer Ring',
    generator: 'g = R_Z (order N)',
    orderFormula: (n) => n,
    coalesceBase: 1.0,
    busEfficiency: 0.92,
    note: 'Cohort rides each depth slice together; 1 weight read serves all cohort sessions.',
  },
  commutator: {
    name: '2 · Orthogonal Slice Commutator',
    generator: '[A, B] = A · B · A⁻¹ · B⁻¹',
    orderFormula: (n) => n * 2,
    coalesceBase: 0.88,
    busEfficiency: 0.86,
    note: 'Depth twist A and Width twist B compose cleanly; isolates a 3-cycle of active sub-slices without disturbing resident weights.',
  },
  wavefront: {
    name: '3 · Diagonal Wavefront Pipelining',
    generator: 'W_t = {(z, x) : (z + x) ≡ t (mod N)}',
    orderFormula: (n) => 2 * n - 1,
    coalesceBase: 0.78,
    busEfficiency: 0.95,
    note: 'Hyperplane slices fire simultaneously across depth and width, filling every compute lane like systolic wavefronts.',
  },
  latin: {
    name: '4 · Multi-Session Latin-Square Interleave',
    generator: 'L(z, y) = (z + y) mod N',
    orderFormula: (n) => n,
    coalesceBase: 0.94,
    busEfficiency: 0.96,
    note: 'Every session visits every slice exactly once per cycle with zero bank conflicts across N parallel memory channels.',
  },
  toroidal: {
    name: '5 · Toroidal Swarm Face-Swap',
    generator: 'T = Z_N × Z_N (periodic wrap)',
    orderFormula: (n) => n * n,
    coalesceBase: 0.84,
    busEfficiency: 0.89,
    note: 'Opposing faces wrap over peer QUIC links so the last slice of node k hands activations directly into slice 0 of node (k+1) mod P.',
  },
  pressure: {
    name: '6 · Adaptive Memory-Pressure Twist',
    generator: 'Π_mem : N_Z → 2·N_Z (re-slice twist)',
    orderFormula: (n) => n + 2,
    coalesceBase: 0.81,
    busEfficiency: 0.82,
    note: 'When host free RAM dips, the scheduler twists active slabs onto half-width sub-slices so resident working set stays below budget.',
  },
};

/**
 * Compute exact paged-KV internal fragmentation percentage for a set of
 * sequence lengths under fixed page size `kvPage` (default `KV_PAGE_TOKENS = 16`).
 * Matches the RCR-14 measurement definition (~14.3% at 16-token pages).
 *
 * @param {number[]} seqLens  Current token length per active session.
 * @param {number} kvPage     Fixed tokens per KV page (8..32).
 * @returns {{ reserved: number, used: number, fragPct: number }}
 */
function kvFragmentation(seqLens, kvPage) {
  const page = clamp(Math.round(kvPage) || 16, 8, 32);
  let reserved = 0;
  let used = 0;
  for (const len of seqLens) {
    const pages = Math.max(1, Math.ceil(len / page));
    reserved += pages * page;
    used += len;
  }
  const fragPct = reserved > 0 ? ((reserved - used) / reserved) * 100 : 0;
  return { reserved, used, fragPct };
}

/**
 * Run a deterministic discrete-time simulation of the selected Rubik's tensor
 * flow manner.
 *
 * @param {{ cubeN: number, sessions: number, kvPage: number }} rawParams
 * @param {string} rawMode
 * @returns {{ initial: object, steps: Array<object> }}
 *
 * Security: clamps all slider parameters (CWE-20) and bounds iteration count
 *           to prevent runaway browser work (CWE-400).
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp numeric parameters before simulation (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(FLOW_META, rawMode) ? rawMode : 'ring';
  const n = clamp(Math.round(rawParams.cubeN || 3), 3, 4);
  const sessCount = clamp(Math.round(rawParams.sessions || 4), 2, 8);
  const kvPage = clamp(Math.round(rawParams.kvPage || 16), 8, 32);
  const meta = FLOW_META[mode];

  // Representative prompt lengths calibrated so KV page fragmentation sits near
  // the real RCR-14 measurement (~14.3% at KV_PAGE_TOKENS = 16).
  const baseLens = [27, 41, 28, 55, 27, 42, 28, 54];
  const sessionList = Array.from({ length: sessCount }, (_, i) => ({
    id: SESSION_NAMES[i],
    color: SESSION_COLORS[i],
    z: 0,
    x: i % n,
    y: i % n,
    seqLen: baseLens[i % baseLens.length],
    tokensDone: 0,
    active: false,
  }));

  let sliceRuns = 0;
  let sessionSteps = 0;
  let ramBudgetPct = 88;
  let ramPressureDip = false;
  const log = [];

  const makeSnap = (stepNum, twistAxis, twistLayer, twistAngle, activeCells, moveLabel) => {
    const kv = kvFragmentation(sessionList.map((s) => s.seqLen), kvPage);
    const coalesce = sliceRuns > 0 ? sessionSteps / sliceRuns : 1.0;
    const sharedReads = Math.max(0, sessionSteps - sliceRuns);
    const activeRatio = clamp(activeCells.length / (n * n), 0.15, 1.0);
    const busUtilPct = clamp(Math.round(meta.busEfficiency * (0.68 + 0.32 * activeRatio) * 100), 18, 99);
    return snap({
      mode,
      n,
      kvPage,
      stepNum,
      twistAxis,
      twistLayer,
      twistAngle,
      activeCells,
      moveLabel,
      sessions: sessionList,
      sliceRuns,
      sessionSteps,
      sharedReads,
      coalesce,
      kv,
      busUtilPct,
      ramBudgetPct,
      ramPressureDip,
      groupOrder: meta.orderFormula(n),
      log: log.slice(-6),
    });
  };

  const initial = makeSnap(0, 'none', -1, 0, [], 'Identity e');
  const steps = [];
  const totalTicks = mode === 'commutator' ? 6 : mode === 'pressure' ? 7 : n + 3;

  steps.push({
    title: `${meta.name} — Initial Lattice`,
    text: `${n}×${n}×${n} Rubik's tensor cube (Depth Z = ${n} layer slices, Width X = ${n} head/expert sub-slices, Time Y = ${n} cohort slots) serving ${sessCount} sessions with ${kvPage}-token KV pages. ${meta.note}`,
    dur: 2.3,
    snap: makeSnap(0, 'none', -1, 0, [], 'Identity e'),
  });

  for (let t = 1; t <= totalTicks; t++) {
    const activeCells = [];
    let twistAxis = 'none';
    let twistLayer = -1;
    let twistAngle = 0;
    let moveLabel = '';
    let title = '';
    let text = '';

    // Reset active flags before computing this tick's active tiles.
    for (const s of sessionList) s.active = false;

    if (mode === 'ring') {
      const zSlice = (t - 1) % n;
      twistAxis = 'x';
      twistLayer = zSlice;
      twistAngle = Math.PI * 0.5;
      moveLabel = `R_Z(slice ${zSlice})`;
      const touched = new Set();
      for (let i = 0; i < sessionList.length; i++) {
        const s = sessionList[i];
        s.z = zSlice;
        s.x = i % n;
        s.y = Math.floor(i / n) % n;
        s.active = true;
        if (zSlice === n - 1) { s.tokensDone += 1; s.seqLen += 1; }
        activeCells.push({ z: s.z, x: s.x, y: s.y, color: s.color });
        touched.add(`${s.z}`);
      }
      sliceRuns += touched.size;
      sessionSteps += sessionList.length;
      log.push({ text: `t=${t}: Ring sweep slice Z=${zSlice} (${sessionList.length} sessions -> 1 weight read)`, cls: 'hot' });
      title = `Tick ${t} · Depth Ring Slice Z=${zSlice}`;
      text = `All ${sessionList.length} sessions march in lock-step across layer slice Z=${zSlice}. The weights of slice ${zSlice} stream from RAM once and serve every session in the cohort.`;
    } else if (mode === 'commutator') {
      // Exact 4-move commutator [A, B] = A * B * A^-1 * B^-1 plus verify settle.
      const phase = (t - 1) % 4;
      const moves = [
        { axis: 'x', layer: 0, angle: Math.PI * 0.5, label: 'A = Depth Twist +90°', desc: 'Depth slice Z=0 twists +90°, routing sessions into head sub-slice X=0.' },
        { axis: 'y', layer: n - 1, angle: Math.PI * 0.5, label: 'B = Width Twist +90°', desc: 'Orthogonal width plane X=max twists +90°, coupling active experts across slots.' },
        { axis: 'x', layer: 0, angle: -Math.PI * 0.5, label: 'A⁻¹ = Depth Untwist -90°', desc: 'Inverse depth twist restores non-target slabs while preserving the active 3-cycle commutator.' },
        { axis: 'y', layer: n - 1, angle: -Math.PI * 0.5, label: 'B⁻¹ = Width Untwist -90°', desc: 'Commutator [A,B] closes: only the targeted 3-cycle of sub-slices mutated; all other resident weight tiles stay undisturbed.' },
      ];
      const mv = moves[phase];
      twistAxis = mv.axis;
      twistLayer = mv.layer;
      twistAngle = mv.angle;
      moveLabel = mv.label;
      const uniqueSlices = new Set();
      for (let i = 0; i < sessionList.length; i++) {
        const s = sessionList[i];
        if (phase === 0) { s.z = 0; s.x = i % n; s.y = (i + 1) % n; }
        else if (phase === 1) { s.z = i % n; s.x = n - 1; s.y = (i + 1) % n; }
        else if (phase === 2) { s.z = 0; s.x = (i + 1) % n; s.y = i % n; }
        else { s.z = (i + 1) % n; s.x = n - 1; s.y = i % n; s.tokensDone += 1; s.seqLen += 1; }
        s.active = true;
        activeCells.push({ z: s.z, x: s.x, y: s.y, color: s.color });
        uniqueSlices.add(`${s.z}:${s.x}`);
      }
      sliceRuns += Math.max(1, Math.min(2, uniqueSlices.size));
      sessionSteps += sessionList.length;
      log.push({ text: `t=${t}: ${mv.label} (${uniqueSlices.size} active sub-tiles)`, cls: phase === 3 ? 'good' : 'hot' });
      title = `Tick ${t} · Commutator ${mv.label}`;
      text = mv.desc;
    } else if (mode === 'wavefront') {
      const diag = (t - 1) % (2 * n - 1);
      twistAxis = 'z';
      twistLayer = diag % n;
      twistAngle = Math.PI * 0.25;
      moveLabel = `Wave (z + x = ${diag})`;
      const sliceSet = new Set();
      for (let z = 0; z < n; z++) {
        for (let x = 0; x < n; x++) {
          if ((z + x) % (2 * n - 1) === diag) {
            const sIdx = (z + x * 2 + t) % sessionList.length;
            const s = sessionList[sIdx];
            s.z = z; s.x = x; s.y = sIdx % n; s.active = true;
            if (z === n - 1) { s.tokensDone += 1; s.seqLen += 1; }
            activeCells.push({ z, x, y: s.y, color: s.color });
            sliceSet.add(z);
          }
        }
      }
      sliceRuns += Math.max(1, sliceSet.size);
      sessionSteps += Math.max(sessionList.length, activeCells.length);
      log.push({ text: `t=${t}: Wavefront z+x=${diag} fires ${activeCells.length} diagonal tiles in parallel`, cls: 'hot' });
      title = `Tick ${t} · Diagonal Wavefront (z + x = ${diag})`;
      text = `Skewed hyperplane z + x = ${diag} fires ${activeCells.length} independent (depth, width) tiles simultaneously, overlapping attention on slice z with FFN/experts on slice z-1.`;
    } else if (mode === 'latin') {
      twistAxis = 'y';
      twistLayer = (t - 1) % n;
      twistAngle = Math.PI * 0.5;
      moveLabel = `Latin Perm σ_${(t - 1) % n}`;
      const usedSlices = new Set();
      for (let i = 0; i < sessionList.length; i++) {
        const s = sessionList[i];
        // Orthogonal Latin-square assignment: L(i, t) = (i + t - 1) mod N.
        s.z = (i + t - 1) % n;
        s.x = (i * 2 + t - 1) % n;
        s.y = i % n;
        s.active = true;
        if (s.z === n - 1) { s.tokensDone += 1; s.seqLen += 1; }
        activeCells.push({ z: s.z, x: s.x, y: s.y, color: s.color });
        usedSlices.add(s.z);
      }
      sliceRuns += usedSlices.size;
      sessionSteps += sessionList.length;
      log.push({ text: `t=${t}: Latin row σ_${(t - 1) % n} -> zero bank conflict across ${usedSlices.size} slices`, cls: 'good' });
      title = `Tick ${t} · Latin-Square Interleave σ_${(t - 1) % n}`;
      text = `Each session occupies a distinct (slice, channel) pair L(i,t) = (i + t) mod ${n}. Every memory channel stays saturated with zero serialization stalls across cohorts.`;
    } else if (mode === 'toroidal') {
      const face = (t - 1) % n;
      twistAxis = 'x';
      twistLayer = face;
      twistAngle = Math.PI * 0.5;
      moveLabel = `Torus Swap Z=${face} → ${(face + 1) % n}`;
      for (let i = 0; i < sessionList.length; i++) {
        const s = sessionList[i];
        s.z = (face + (i % 2)) % n;
        s.x = (i + t) % n;
        s.y = i % n;
        s.active = true;
        if (s.z === 0 && t > 1) { s.tokensDone += 1; s.seqLen += 1; }
        activeCells.push({ z: s.z, x: s.x, y: s.y, color: s.color });
      }
      sliceRuns += Math.min(2, n);
      sessionSteps += sessionList.length;
      log.push({ text: `t=${t}: Toroidal QUIC wrap Z=${n - 1} -> Z=0 across swarm face`, cls: 'hot' });
      title = `Tick ${t} · Toroidal Swarm Face-Swap`;
      text = `Activations wrap seamlessly across the Z_${n} × Z_${n} torus: Peer A's exit face Z=${n - 1} streams compressed residual vectors directly into Peer B's entry face Z=0.`;
    } else {
      // Adaptive memory-pressure twist: RAM budget drops at ticks 3..5 then recovers.
      ramPressureDip = t >= 3 && t <= 5;
      ramBudgetPct = ramPressureDip ? 46 : t === 6 ? 72 : 88;
      const zSlice = (t - 1) % n;
      twistAxis = ramPressureDip ? 'y' : 'x';
      twistLayer = ramPressureDip ? 0 : zSlice;
      twistAngle = ramPressureDip ? -Math.PI * 0.5 : Math.PI * 0.5;
      moveLabel = ramPressureDip ? `Pressure Twist (RAM ${ramBudgetPct}%)` : `Normal Ring Z=${zSlice}`;
      const activeWidthCap = ramPressureDip ? 1 : n;
      for (let i = 0; i < sessionList.length; i++) {
        const s = sessionList[i];
        s.z = zSlice;
        s.x = i % activeWidthCap;
        s.y = i % n;
        s.active = true;
        if (zSlice === n - 1) { s.tokensDone += 1; s.seqLen += 1; }
        activeCells.push({ z: s.z, x: s.x, y: s.y, color: s.color });
      }
      sliceRuns += ramPressureDip ? 2 : 1;
      sessionSteps += sessionList.length;
      log.push({
        text: ramPressureDip
          ? `t=${t}: RAM dip (${ramBudgetPct}%) -> adaptive twist cuts active width to ${activeWidthCap}/${n}`
          : `t=${t}: RAM healthy (${ramBudgetPct}%) -> full-width slice Z=${zSlice}`,
        cls: ramPressureDip ? 'warn' : 'good',
      });
      title = ramPressureDip ? `Tick ${t} · Adaptive Pressure Twist (${ramBudgetPct}% RAM)` : `Tick ${t} · Full-Width Execution (${ramBudgetPct}% RAM)`;
      text = ramPressureDip
        ? `Another host process claimed memory. Before admitting the next slice, the runtime twists the active face to 1/${n} width (half-slab split) so working set stays strictly under the live RAM gate.`
        : `Free RAM allows full ${n}-wide layer slabs without re-slicing. All ${sessionList.length} sessions coalesce onto the resident slab.`;
    }

    steps.push({
      title,
      text,
      dur: 1.85,
      snap: makeSnap(t, twistAxis, twistLayer, twistAngle, activeCells, moveLabel),
    });
  }

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/**
 * Convert lattice coordinate `(z, x, y)` in `[0..n-1]^3` to centered 3D world space.
 * Depth Z maps to world X (left -> right), Width X maps to world Y (bottom -> top),
 * Session Slot Y maps to world Z (front -> back).
 *
 * @param {number} n
 * @param {number} z  depth slice index
 * @param {number} x  width sub-slice index
 * @param {number} y  session slot index
 * @returns {THREE.Vector3}
 */
function cubiePos(n, z, x, y) {
  const sp = n === 4 ? 1.38 : 1.72;
  const half = (n - 1) / 2;
  return new THREE.Vector3((z - half) * sp, (x - half) * sp, (y - half) * sp);
}

/**
 * Build the 3D Rubik's tensor-cube lattice, axis guides, toroidal swarm ring,
 * RAM pressure pillar, and floating session orb markers.
 */
function build(ctx, p, mode) {
  const n = clamp(Math.round(p.cubeN || 3), 3, 4);
  const sessCount = clamp(Math.round(p.sessions || 4), 2, 8);
  const sp = n === 4 ? 1.38 : 1.72;
  const extent = n * sp + 0.3;

  const root = new THREE.Group();
  ctx.root.add(root);

  const cubeGroup = new THREE.Group();
  root.add(cubeGroup);

  // Outer translucent bounding wireframe cage for the tensor-cube.
  const cage = ctx.box(extent, extent, extent, 'accent', { opacity: 0.04, edgeColor: 'accent', edgeOpacity: 0.45 });
  cubeGroup.add(cage);

  // N×N×N cubies with individual base positions so any slice plane can rotate smoothly.
  const cubies = [];
  const sz = n === 4 ? 1.02 : 1.24;
  for (let z = 0; z < n; z++) {
    for (let x = 0; x < n; x++) {
      for (let y = 0; y < n; y++) {
        const mesh = ctx.box(sz, sz, sz, 'surface-2', { opacity: 0.3, edgeColor: 'border-strong', edgeOpacity: 0.55 });
        const base = cubiePos(n, z, x, y);
        mesh.position.copy(base);
        cubeGroup.add(mesh);
        cubies.push({ mesh, z, x, y, base });
      }
    }
  }

  // Axis guide arrows (Depth Z = accent, Width X = cyan, Time Y = violet).
  const axLen = extent * 0.62;
  const zLine = ctx.line([[-axLen, -extent * 0.56, extent * 0.56], [axLen, -extent * 0.56, extent * 0.56]], 'accent', 0.9);
  const xLine = ctx.line([[-extent * 0.56, -axLen, extent * 0.56], [-extent * 0.56, axLen, extent * 0.56]], 'cyan', 0.9);
  const yLine = ctx.line([[-extent * 0.56, -extent * 0.56, -axLen], [-extent * 0.56, -extent * 0.56, axLen]], 'violet', 0.9);
  root.add(zLine, xLine, yLine);

  ctx.label('ax-z').set('Depth Z (Layer Slices)', '', 'hot').at(axLen + 0.4, -extent * 0.56, extent * 0.56).show();
  ctx.label('ax-x').set('Width X (Heads / Experts)', '', 'plain').at(-extent * 0.56, axLen + 0.45, extent * 0.56).show();
  ctx.label('ax-y').set('Time Y (Session Slots)', '', 'packet').at(-extent * 0.56, -extent * 0.56, axLen + 0.55).show();

  // Toroidal swarm boundary ring (shown prominently in toroidal mode).
  const torusGeom = new THREE.TorusGeometry(extent * 0.72, 0.08, 12, 48);
  const torus = new THREE.Mesh(torusGeom, ctx.mat('cyan', { opacity: 0.55, emissive: 0.35 }));
  torus.rotation.x = Math.PI * 0.5;
  torus.visible = mode === 'toroidal';
  root.add(torus);

  // Adaptive RAM pressure meter pillar on the right (shown in pressure mode).
  const ramGroup = new THREE.Group();
  ramGroup.position.set(extent * 0.85, 0, 0);
  const ramFrame = ctx.box(1.1, extent, 1.1, 'surface', { opacity: 0.14, edgeColor: 'amber', edgeOpacity: 0.65 });
  const ramFill = ctx.box(0.86, extent * 0.85, 0.86, 'green', { opacity: 0.75, emissive: 0.25 });
  ramGroup.add(ramFrame, ramFill);
  ramGroup.visible = mode === 'pressure';
  root.add(ramGroup);

  // Glowing session markers orbiting / jumping through the tensor lattice.
  const markers = {};
  const orbGeom = new THREE.OctahedronGeometry(0.36, 0);
  for (let i = 0; i < sessCount; i++) {
    const id = SESSION_NAMES[i];
    const m = new THREE.Mesh(orbGeom, ctx.mat(SESSION_COLORS[i], { emissive: 0.45 }));
    root.add(m);
    markers[id] = m;
  }

  return { root, cubeGroup, cubies, torus, ramGroup, ramFill, markers, n, extent };
}

/**
 * Render one interpolated frame between snapshots `from` and `to`.
 * Applies genuine 3D slice-plane rotation for the active twist axis so readers
 * see the Rubik's group generator acting directly on the tensor lattice.
 */
function draw(view, from, to, k, ctx) {
  const activeMap = new Map();
  for (const cell of to.activeCells || []) {
    activeMap.set(`${cell.z}:${cell.x}:${cell.y}`, cell.color);
  }

  // Smoothly animate the active slice twist during the middle of the step (bell curve or ramp).
  const twistProg = Math.sin(clamp(k, 0, 1) * Math.PI);
  const angle = (to.twistAngle || 0) * twistProg * 0.48;
  const rotAxis = to.twistAxis === 'x'
    ? new THREE.Vector3(1, 0, 0)
    : to.twistAxis === 'y'
      ? new THREE.Vector3(0, 1, 0)
      : to.twistAxis === 'z'
        ? new THREE.Vector3(0, 0, 1)
        : null;

  const tmpPos = new THREE.Vector3();
  for (const c of view.cubies) {
    const col = activeMap.get(`${c.z}:${c.x}:${c.y}`);
    if (col) ctx.paint(c.mesh, col, { opacity: 0.84, emissive: 0.32 });
    else ctx.paint(c.mesh, 'surface-2', { opacity: 0.24 });

    tmpPos.copy(c.base);
    const inTwist = rotAxis && (
      (to.twistAxis === 'x' && c.z === to.twistLayer) ||
      (to.twistAxis === 'y' && c.x === to.twistLayer) ||
      (to.twistAxis === 'z' && ((c.z + c.x) % view.n === to.twistLayer))
    );
    if (inTwist) {
      tmpPos.applyAxisAngle(rotAxis, angle);
      c.mesh.setRotationFromAxisAngle(rotAxis, angle);
    } else {
      c.mesh.rotation.set(0, 0, 0);
    }
    c.mesh.position.copy(tmpPos);
  }

  // Animate torus ring in toroidal mode.
  view.torus.visible = to.mode === 'toroidal';
  if (view.torus.visible) {
    view.torus.rotation.z = k * Math.PI * 0.5 + (to.stepNum || 0) * 0.4;
    ctx.label('torus-lbl').set('Toroidal QUIC Wrap', 'Z_last → Z_0 peer ring', 'hot').at(0, -view.extent * 0.52, -view.extent * 0.72).show();
  } else {
    ctx.label('torus-lbl').show(false);
  }

  // Animate RAM pressure pillar in adaptive pressure mode.
  view.ramGroup.visible = to.mode === 'pressure';
  if (view.ramGroup.visible) {
    const pct = lerp(from.ramBudgetPct ?? 88, to.ramBudgetPct ?? 88, k);
    const hScale = clamp(pct / 100, 0.12, 1.0);
    view.ramFill.scale.set(1, hScale, 1);
    view.ramFill.position.y = -(1 - hScale) * view.extent * 0.42;
    ctx.paint(view.ramFill, to.ramPressureDip ? 'red' : 'green', { opacity: 0.8, emissive: 0.3 });
    ctx.label('ram-lbl').set(`RAM Gate ${Math.round(pct)}%`, to.ramPressureDip ? 'RE-SLICE TWIST!' : 'full-width OK', to.ramPressureDip ? 'bad' : 'good').at(view.extent * 0.85, view.extent * 0.62, 0).show();
  } else {
    ctx.label('ram-lbl').show(false);
  }

  // Animate session markers moving between tensor coordinates.
  for (let i = 0; i < (to.sessions || []).length; i++) {
    const s = to.sessions[i];
    const a = (from.sessions && from.sessions[i]) || s;
    const m = view.markers[s.id];
    if (!m) continue;
    const p0 = cubiePos(view.n, a.z, a.x, a.y);
    const p1 = cubiePos(view.n, s.z, s.x, s.y);
    // Offset slightly outside front/top face so orbs remain visible over cubies.
    const arc = Math.sin(k * Math.PI) * 0.65;
    m.position.set(lerp(p0.x, p1.x, k), lerp(p0.y, p1.y, k) + 0.55 + arc, lerp(p0.z, p1.z, k) + 0.35);
    m.rotation.y = k * Math.PI + i * 0.7;
    ctx.label(`sess-${s.id}`).set(s.id, `Z${s.z}·X${s.x} (${s.seqLen}t)`, s.active ? 'hot' : 'plain').at(m.position.x, m.position.y + 0.52, m.position.z).show();
  }

  ctx.label('hdr').set(to.moveLabel || 'Rubik Tensor Cube', `coalesce ${to.coalesce.toFixed(2)}× · KV frag ${to.kv.fragPct.toFixed(1)}% · bus ${to.busUtilPct}%`, 'title').at(0, view.extent * 0.76, 0).show();
}

/**
 * Produce structured side-panel telemetry and algebraic formulas.
 */
function panel(to, _from, _k, _params, mode) {
  const meta = FLOW_META[to.mode] || FLOW_META.ring;
  return [
    {
      title: 'Flow Topology Telemetry',
      kv: [
        ['flow manner', meta.name, 'hot'],
        ['generator', meta.generator],
        ['subgroup order |⟨g⟩|', String(to.groupOrder)],
        ['coalescing factor', `${to.coalesce.toFixed(2)}× (${to.sharedReads} shared reads)`, to.coalesce >= 2.0 ? 'good' : 'hot'],
        ['KV page frag.', `${to.kv.fragPct.toFixed(1)}% (page=${to.kvPage} tok)`, to.kv.fragPct > 18 ? 'warn' : 'good'],
        ['bus utilization', `${to.busUtilPct}%`, to.busUtilPct >= 85 ? 'good' : 'warn'],
      ],
    },
    {
      title: 'Memory Bus & KV Occupancy',
      meter: {
        label: 'Bus utilization',
        total: 100,
        parts: [
          { value: to.busUtilPct, cls: to.ramPressureDip ? 'warn' : 'ok' },
          { value: Math.max(0, 100 - to.busUtilPct), cls: 'dim' },
        ],
        left: `Bus active ${to.busUtilPct}%`,
        right: `KV used ${to.kv.used}/${to.kv.reserved} tok`,
      },
    },
    {
      title: 'Active Session Coordinates',
      table: {
        head: ['id', 'slice (Z,X,Y)', 'seq len', 'tokens'],
        rows: (to.sessions || []).map((s) => ({
          cells: [s.id, `(${s.z}, ${s.x}, ${s.y})`, String(s.seqLen), `+${s.tokensDone}`],
          cls: s.active ? 'hot' : '',
        })),
      },
    },
    {
      title: 'Group-Move Event Log',
      log: (to.log || []).length ? to.log : [{ text: 'Waiting for first group generator tick', cls: '' }],
    },
    {
      title: 'Live Algebraic Formulas',
      formula: [
        `Commutator:  [A, B] = A · B · A⁻¹ · B⁻¹`,
        `Coalescing:  C = session_steps / slice_runs = ${to.sessionSteps}/${Math.max(1, to.sliceRuns)} = ${to.coalesce.toFixed(2)}×`,
        `KV Frag:     1 − (Σ L_i) / (Σ ⌈L_i / P⌉·P) = ${to.kv.fragPct.toFixed(1)}%`,
        `Bus Util:    U_bus = η_mode · (active_tiles / N²) = ${to.busUtilPct}%`,
      ].join('\n'),
    },
    {
      note: 'RCR-14 measured 14.2–14.3% KV page fragmentation (P=16) and 1.7×–3.5× batched throughput gain; Granite 3 MoE 8-slice ring hit 33.2 vs 17.5 tok/s before parallel-expert batching brought whole-pass to 28.7 tok/s.',
    },
  ];
}

export default {
  title: "Rubik's Pattern Execution & All Flow Manners",
  camera: { pos: [9.8, 7.6, 12.2], target: [0.3, 0.2, 0], fov: 39 },
  legend: [
    ['accent', 'Depth Z / active cohort'],
    ['cyan', 'Width X / torus link'],
    ['violet', 'Time Y / session slot'],
    ['green', 'Coalesced / healthy RAM'],
    ['amber', 'Commutator / RAM gate'],
  ],
  modes: {
    label: 'Flow Manner',
    value: 'ring',
    options: [
      { id: 'ring', label: '1 · Cyclic Layer Ring' },
      { id: 'commutator', label: '2 · Orthogonal Slice Commutator [A,B]' },
      { id: 'wavefront', label: '3 · Diagonal Wavefront Pipelining' },
      { id: 'latin', label: '4 · Multi-Session Latin-Square Interleave' },
      { id: 'toroidal', label: '5 · Toroidal Swarm Face-Swap' },
      { id: 'pressure', label: '6 · Adaptive Memory-Pressure Twist' },
    ],
  },
  params: [
    { id: 'cubeN', label: 'Cube Order N', min: 3, max: 4, step: 1, value: 3, format: (v) => `${v}×${v}×${v}` },
    { id: 'sessions', label: 'Sessions', min: 2, max: 8, step: 1, value: 4 },
    { id: 'kvPage', label: 'KV Page Size', min: 8, max: 32, step: 8, value: 16, unit: 'tok' },
  ],
  simulate,
  build,
  draw,
  panel,
};
