/**
 * File: site/assets/lab/scenes-gemini/omnimodal-cortex-mpx.js
 * Purpose: Interactive 3D Visual Lab scene for "Omnimodal Generative Cortex
 *          (OGEC) & Mid-Prompt Extensions (MPX)". Synchronizes continuous
 *          multimodal latent trajectories (text tokens, tiled VAE / patch
 *          convergence diffusion `OGEC-1`/`OGEC-2`, streaming audio NDJSON
 *          clip clock `OGEC-3`/`OGEC-4`/`OGEC-6`) with live Mid-Prompt
 *          Extensions (`MPX-1..5`: `after_answer` queued follow-up, `as:context`
 *          carry-answer update with fresh budget, `extend_tokens`, and vision
 *          image attachment) docked cleanly at exact step boundaries.
 *
 * Inputs:  User-selected `mode` (5 OGEC/MPX scenarios) and clamped parameters
 *          (`diffSteps`, `extendTok`, `tileSize`).
 * Outputs: Pure deterministic snapshots, Three.js geometry in `ctx.root`,
 *          projected labels, and live ODE / Tiled VAE / MPX budget telemetry.
 *
 * Trust boundaries: Client-side simulation; documents real server security
 *          boundaries (`deny_unknown_fields`, content gate before any preview
 *          or chunk leaves the server, locked child-safety rule, `extend_tokens
 *          <= 8192`, `MAX_QUEUED_INJECTIONS = 16`, signed AI provenance).
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'` & CWE-79: `textContent` only.
 *   - CWE-20 & CWE-400: mode allow-list and bounded simulation step counts.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  mpx_after: {
    label: 'MPX-1 · Queued after_answer Follow-Up',
    channel: 'Text Stream + Deferred Follow-Up Queue',
    when: 'after_answer',
    asKind: 'user_turn',
    reprefillTokens: 0,
    modality: 'text',
    note: 'When the model samples its stop token, that token is NOT written to KV. Appending the queued turn reuses 100% of the cached prefix with 0 re-prefill.',
  },
  mpx_context: {
    label: 'MPX-3 · Live as:context Update (Carry Answer)',
    channel: 'Text Stream + Carried Partial Answer',
    when: 'now (next step boundary)',
    asKind: 'context',
    reprefillTokens: 48,
    modality: 'text',
    note: 'Wraps client text in a fixed server context frame and carries the partial answer written so far so small models continue mid-sentence instead of restarting.',
  },
  mpx_extend: {
    label: 'MPX-2 · Dynamic extend_tokens + Vision Frame',
    channel: 'Text + SigLIP Vision Attachment',
    when: 'now (next step boundary)',
    asKind: 'user_turn + image',
    reprefillTokens: 256,
    modality: 'vision',
    note: 'Raises answer budget by up to 8,192 tokens (bounded by context window) while injecting 1 base64 image encoded into 256 bidirectional SigLIP soft tokens.',
  },
  ogec_diff: {
    label: 'OGEC-1/2 · Tiled VAE + Patch-Convergence Diffusion',
    channel: 'SD 2.1 Continuous Latent ODE + Tiled VAE',
    when: 'StepHook / SkipHook boundary',
    asKind: 'latent patch delta',
    reprefillTokens: 0,
    modality: 'diffusion',
    note: '768 px full VAE takes 58.6 s & 3,270 MB vs 32-cell tiles at 470 MB (105 s, 3–5 dB lower PSNR; lossless OGEC-1b planned). OGEC-2 found few patches freeze early.',
  },
  ogec_audio: {
    label: 'OGEC-3/4/6 · Streaming Audio Cortex (NDJSON)',
    channel: 'MusicGen / Parler-TTS Clip-Clock Stream',
    when: 'NDJSON chunk boundary',
    asKind: 'audio frame chunk',
    reprefillTokens: 0,
    modality: 'audio',
    note: 'MusicGen emits first audio in ~4 s instead of 75 s for an 8 s clip; Parler-TTS tiny streams in 3.3–3.7 s (RTF 11–12 CPU, Whisper WER 0.19) with zero voice cloning.',
  },
};

/**
 * Compute exact tiled VAE tile count and estimated peak memory for a 768 px
 * (96×96 latent) image given tile size `t` and overlap `o = 8`.
 * Matches the formula in `site/content/learn/generative-cortex.page`.
 *
 * @param {number} tileSize  Latent tile side `t` (16..64 cells).
 * @returns {{ tiles: number, peakMb: number, fullMb: number, overlap: number }}
 */
function tiledVaeMetrics(tileSize) {
  const h = 96;
  const w = 96;
  const t = clamp(Math.round(tileSize) || 32, 16, 64);
  const o = Math.min(8, Math.floor(t / 4));
  const nx = Math.ceil((h - o) / (t - o));
  const ny = Math.ceil((w - o) / (t - o));
  const tiles = nx * ny;
  // Calibrated to archived OGEC-1 run: 96x96 full = 3270 MB, t=32 = 470 MB.
  const fullMb = 3270;
  const peakMb = Math.round(clamp(fullMb * ((t * t) / (h * w)) * 1.29, 180, fullMb));
  return { tiles, peakMb, fullMb, overlap: o };
}

/**
 * Simulate the 6-step synchronized Omnimodal Cortex & MPX timeline.
 *
 * @param {{ diffSteps: number, extendTok: number, tileSize: number }} rawParams
 * @param {string} rawMode
 * @returns {{ initial: object, steps: Array<object> }}
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp slider values (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(MODES, rawMode) ? rawMode : 'mpx_after';
  const diffSteps = clamp(Math.round(rawParams.diffSteps ?? 16), 8, 24);
  const extendTok = clamp(Math.round(rawParams.extendTok ?? 1024), 0, 4096);
  const tileSize = clamp(Math.round(rawParams.tileSize ?? 32), 16, 64);

  const info = MODES[mode];
  const vae = tiledVaeMetrics(tileSize);
  const baseBudget = 512;

  const makeSnap = (stepIdx, progress, emittedTokens, budgetTokens, mpxDocked, audioChunks, gatePassed, frozenPatches, activeTile, log) => snap({
    mode,
    info,
    diffSteps,
    extendTok,
    tileSize,
    vae,
    stepIdx,
    progress,
    emittedTokens,
    budgetTokens,
    mpxDocked,
    audioChunks,
    gatePassed,
    frozenPatches,
    activeTile,
    log,
  });

  const logs = [];
  const initial = makeSnap(0, 0, 0, baseBudget, false, 0, true, 0, 0, []);
  const steps = [];

  logs.push({ text: `Content gate PASS (locked child-safety rule enforced before any token/chunk)`, cls: 'good' });
  steps.push({
    title: `1 · Safety Gate & Stream Start (${info.label})`,
    text: `Every prompt, text injection, and voice description passes the content gate before generation begins. Session opens with budget ${baseBudget} tokens (${diffSteps} latent synthesis steps).`,
    dur: 2.0,
    snap: makeSnap(1, 0.15, 48, baseBudget, false, 0, true, 1, 0, [...logs]),
  });

  logs.push({ text: `Streaming phase 1: 180/${baseBudget} tok emitted · latent trajectory converging from z_T`, cls: 'hot' });
  steps.push({
    title: '2 · Active Autoregressive / ODE Synthesis',
    text: info.modality === 'diffusion'
      ? `U-Net steps through the probability-flow ODE (StepHook inspects per-patch noise delta Δε_p across the 8×8 latent patch grid).`
      : info.modality === 'audio'
        ? `Audio cortex generates early codebook frames; first NDJSON audio chunk flushes to client in ~3.3–4.0 s instead of blocking 75 s.`
        : `Tokens stream cleanly from GenSession while the MPX mailbox listens on POST /v1/nexus/sessions/{id}/inject.`,
    dur: 1.9,
    snap: makeSnap(2, 0.42, 180, baseBudget, false, 2, true, 3, 2, [...logs]),
  });

  const midBudget = mode === 'mpx_extend' ? baseBudget + extendTok : mode === 'mpx_context' ? 320 + baseBudget : baseBudget;
  logs.push({ text: `Step-boundary event (${info.when}): ${info.channel} docked atomically`, cls: 'warn' });
  steps.push({
    title: `3 · Atomic Step-Boundary Dock (${info.when})`,
    text: mode === 'mpx_after'
      ? `Client queues a follow-up with when="after_answer" while the first answer finishes. The mailbox holds it in the bounded follow-up queue (cap MAX_QUEUED_INJECTIONS=16).`
      : mode === 'mpx_context'
        ? `as="context" arrives at the Safe Mutation Window: the fixed server frame + carried partial answer enter as a tiny delta prefill, refreshing the answer budget without restarting.`
        : mode === 'mpx_extend'
          ? `extend_tokens=${extendTok} lifts the live budget from ${baseBudget} to ${midBudget} tokens (capped at 8,192 per injection) while SigLIP injects 256 vision soft tokens.`
          : mode === 'ogec_diff'
            ? `OGEC-2 patch profiler tracks per-patch change: only a few patches freeze early while predictions continue evolving at late steps; Tiled VAE prepares ${vae.tiles} tiles of ${tileSize}×${tileSize} cells.`
            : `OGEC-3 clip clock dispatches verified NDJSON audio chunks continuously while later frames synthesize in the background.`,
    dur: 2.2,
    snap: makeSnap(3, 0.64, 320, midBudget, true, 4, true, 6, 4, [...logs]),
  });

  const postBudget = mode === 'mpx_after' ? baseBudget + baseBudget + extendTok : midBudget;
  logs.push({
    text: mode === 'mpx_after'
      ? `Stop token reached -> can_follow_up=true -> nexus_follow_up emitted (0 KV re-prefill!)`
      : `Post-boundary continuation active (budget=${postBudget} tok, 0 corrupted mid-layer states)`,
    cls: 'good',
  });
  steps.push({
    title: mode === 'mpx_after' ? '4 · Zero-Reprefill Follow-Up Reopen' : '4 · Synchronized Multimodal Continuation',
    text: mode === 'mpx_after'
      ? `First answer ends cleanly on its stop token (not written to KV). GenSession::reopen_for_follow_up emits nexus_follow_up {tokens, at_bytes, at_chars} and answers the queued turn in the same stream.`
      : mode === 'ogec_diff'
        ? `Tiled VAE decodes overlapping ${tileSize}×${tileSize} tiles (${vae.tiles} tiles, overlap ${vae.overlap}): peak activation memory drops from ${vae.fullMb} MB to ~${vae.peakMb} MB.`
        : `Synthesis continues smoothly past the step boundary with updated guidance, extended token budget (${postBudget} tok), or continuous audio chunks.`,
    dur: 2.1,
    snap: makeSnap(4, 0.85, Math.min(postBudget - 40, 560), postBudget, true, 7, true, 14, Math.max(0, vae.tiles - 1), [...logs]),
  });

  logs.push({ text: `Final frame signed & marked AI-generated · dropped_follow_ups=0`, cls: 'good' });
  steps.push({
    title: '5 · Signed Completion & Provenance Frame',
    text: `Stream closes with final provenance counters (nexus_injections_applied, nexus_follow_ups_applied, nexus_follow_ups_dropped=0). Finished media clips are stored and signed; cancelled streams store nothing.`,
    dur: 2.3,
    snap: makeSnap(5, 1.0, Math.min(postBudget, 680), postBudget, true, 10, true, 22, vae.tiles, [...logs]),
  });

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/**
 * Build the 3D Omnimodal Synthesis Nexus: continuous 3D ODE spiral trajectory
 * manifold (left-center), 8×8 OGEC-2 patch convergence / tiled VAE grid (center),
 * streaming audio equalizer bars (front-right), discrete text token ribbon
 * (back), and glowing green Step-Boundary Gate Plane where MPX channels dock.
 */
function build(ctx) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // 1. Continuous 3D Diffusion / Latent ODE Spiral Curve (z_T -> z_0).
  const spiralPts = [];
  for (let i = 0; i <= 48; i++) {
    const u = i / 48;
    const rad = lerp(2.1, 0.2, u);
    const ang = u * Math.PI * 4.5;
    spiralPts.push(new THREE.Vector3(-4.8 + Math.cos(ang) * rad, lerp(2.6, -0.4, u), Math.sin(ang) * rad));
  }
  const odeLine = ctx.line(spiralPts, 'violet', 0.9);
  root.add(odeLine);
  const latentOrb = new THREE.Mesh(new THREE.SphereGeometry(0.36, 16, 16), ctx.mat('violet', { emissive: 0.55 }));
  root.add(latentOrb);
  ctx.label('ode-lbl').set('Latent ODE Trajectory', 'z_T → z_0 denoising', 'packet').at(-4.8, 3.15, 0).show();

  // 2. Center: 6×6 Patch Convergence & Tiled VAE Grid (OGEC-1 / OGEC-2).
  const gridGroup = new THREE.Group();
  gridGroup.position.set(0.1, -0.5, 0.2);
  root.add(gridGroup);
  const patches = [];
  for (let r = 0; r < 6; r++) {
    for (let c = 0; c < 6; c++) {
      const m = ctx.box(0.54, 0.22, 0.54, 'surface-2', { opacity: 0.55, edgeColor: 'border-strong', edgeOpacity: 0.7 });
      m.position.set((c - 2.5) * 0.62, 0, (r - 2.5) * 0.62);
      gridGroup.add(m);
      patches.push({ mesh: m, r, c });
    }
  }
  const tileFrame = ctx.box(1.95, 0.45, 1.95, 'amber', { opacity: 0.2, edgeColor: 'amber', edgeOpacity: 0.95 });
  gridGroup.add(tileFrame);
  ctx.label('grid-lbl').set('OGEC-1/2 Patch & Tiled VAE Grid', 'overlapping t×t decode', 'warn').at(0.1, -1.3, 2.5).show();

  // 3. Back Ribbon: Autoregressive Text Token Stream + Safe Step-Boundary Plane.
  const tokenCubes = [];
  for (let i = 0; i < 10; i++) {
    const m = ctx.box(0.52, 0.52, 0.52, 'accent', { opacity: 0.4, edgeColor: 'accent', edgeOpacity: 0.8 });
    m.position.set(-4.2 + i * 0.96, 2.5, -3.0);
    root.add(m);
    tokenCubes.push(m);
  }
  ctx.label('tok-lbl').set('Text Token Stream (KV Cache)', '0 re-prefill on follow-up', 'hot').at(0.1, 3.35, -3.0).show();

  // Safe Step-Boundary Gate Plane cutting vertically across the token ribbon.
  const boundaryPlane = ctx.box(0.12, 3.2, 4.4, 'green', { opacity: 0.24, edgeColor: 'green', edgeOpacity: 0.95 });
  boundaryPlane.position.set(0.6, 1.5, -1.6);
  root.add(boundaryPlane);
  ctx.label('bnd-lbl').set('Safe Step-Boundary Gate', 'MPX atomic dock', 'good').at(0.6, 3.6, -1.6).show();

  // MPX Mailbox Capsule dropping onto the Step Boundary.
  const mpxCapsule = ctx.box(1.1, 0.72, 1.1, 'amber', { emissive: 0.45 });
  root.add(mpxCapsule);

  // 4. Right: Streaming Audio Waveform Bars (OGEC-3/4/6 NDJSON chunks).
  const audioGroup = new THREE.Group();
  audioGroup.position.set(5.1, -0.3, 0.6);
  root.add(audioGroup);
  const audioBars = [];
  for (let i = 0; i < 8; i++) {
    const b = ctx.box(0.36, 1.0, 0.55, 'cyan', { opacity: 0.5, edgeColor: 'cyan', edgeOpacity: 0.85 });
    b.position.set((i - 3.5) * 0.48, 0.4, 0);
    audioGroup.add(b);
    audioBars.push(b);
  }
  ctx.label('aud-lbl').set('Streaming Audio Cortex', 'NDJSON clip clock (3.3–4 s)', 'hot').at(5.1, 2.25, 0.6).show();

  return { root, spiralPts, latentOrb, patches, tileFrame, tokenCubes, boundaryPlane, mpxCapsule, audioBars };
}

/**
 * Draw interpolated Omnimodal Cortex + MPX frame.
 */
function draw(view, from, to, k, ctx) {
  const prog = lerp(from.progress ?? 0, to.progress ?? 0, k);

  // Move latent orb along the ODE spiral curve.
  const idxF = clamp(prog, 0, 1) * (view.spiralPts.length - 1);
  const i0 = Math.floor(idxF);
  const i1 = Math.min(view.spiralPts.length - 1, i0 + 1);
  const frac = idxF - i0;
  view.latentOrb.position.lerpVectors(view.spiralPts[i0], view.spiralPts[i1], frac);

  // Update OGEC-1/2 patch convergence grid & sliding tiled VAE window.
  const frozen = Math.round(lerp(from.frozenPatches ?? 0, to.frozenPatches ?? 0, k));
  for (let i = 0; i < view.patches.length; i++) {
    const p = view.patches[i];
    const score = ((p.r * 7 + p.c * 13) % 36);
    const isFrozen = score < frozen;
    ctx.paint(p.mesh, isFrozen ? 'green' : prog > 0.3 ? 'violet' : 'surface-2', {
      opacity: isFrozen ? 0.88 : 0.45,
      emissive: isFrozen ? 0.32 : 0.08,
    });
  }
  const tPos = (to.activeTile || 0) % 4;
  const tx = (tPos % 2 === 0 ? -0.9 : 0.9);
  const tz = (tPos < 2 ? -0.9 : 0.9);
  view.tileFrame.position.set(lerp(view.tileFrame.position.x, tx, 0.35), 0.16, lerp(view.tileFrame.position.z, tz, 0.35));

  // Light up text tokens progressively along the KV ribbon.
  const litTokens = Math.round(prog * view.tokenCubes.length);
  for (let i = 0; i < view.tokenCubes.length; i++) {
    const afterBoundary = i >= 5;
    const lit = i < litTokens;
    const col = lit ? (afterBoundary && to.mpxDocked ? 'green' : 'accent') : 'surface-2';
    ctx.paint(view.tokenCubes[i], col, { opacity: lit ? 0.9 : 0.25, emissive: lit ? 0.35 : 0 });
  }

  // Dock MPX mailbox capsule cleanly onto the green step-boundary plane.
  const dockFrom = from.mpxDocked ? 2.5 : 4.9;
  const dockTo = to.mpxDocked ? 2.5 : 4.9;
  view.mpxCapsule.position.set(0.6, lerp(dockFrom, dockTo, k), -3.0);
  ctx.paint(view.mpxCapsule, to.mpxDocked ? 'green' : 'amber', { emissive: 0.45 });
  ctx.label('mpx-lbl').set(
    to.mpxDocked ? `DOCKED (${to.info.asKind})` : `MPX Mailbox (${to.info.when})`,
    `budget ${to.budgetTokens} tok`,
    to.mpxDocked ? 'good' : 'warn',
  ).at(0.6, view.mpxCapsule.position.y + 0.78, -3.0).show();

  // Animate streaming audio bars (OGEC-3/4/6).
  const chunks = lerp(from.audioChunks ?? 0, to.audioChunks ?? 0, k);
  for (let i = 0; i < view.audioBars.length; i++) {
    const active = i < Math.ceil(chunks * 0.8);
    const h = active ? 0.55 + Math.abs(Math.sin(k * Math.PI * 2 + i * 0.9)) * 1.4 : 0.22;
    view.audioBars[i].scale.set(1, h, 1);
    view.audioBars[i].position.y = h * 0.5;
    ctx.paint(view.audioBars[i], active ? 'cyan' : 'surface-2', { opacity: active ? 0.88 : 0.28, emissive: active ? 0.35 : 0 });
  }
}

/**
 * Render structured side-panel metrics for OGEC & MPX.
 */
function panel(to) {
  return [
    {
      title: 'OGEC & MPX Live Telemetry',
      kv: [
        ['active mode', to.info.label, 'hot'],
        ['trigger timing (when)', to.info.when],
        ['payload kind (as)', to.info.asKind],
        ['KV prefix recompute', `${to.info.reprefillTokens} tok`, to.info.reprefillTokens === 0 ? 'good' : 'hot'],
        ['answer token budget', `${to.emittedTokens} / ${to.budgetTokens} tok`, 'hot'],
        ['tiled VAE (768 px)', `${to.vae.tiles} tiles · ~${to.vae.peakMb} MB (vs ${to.vae.fullMb} MB)`, 'good'],
        ['content safety gate', to.gatePassed ? 'PASS (pre-stream)' : 'BLOCKED', 'good'],
      ],
    },
    {
      title: 'Live Answer Budget Utilization',
      meter: {
        label: 'Budget tokens',
        total: Math.max(512, to.budgetTokens),
        parts: [
          { value: to.emittedTokens, cls: 'ok' },
          { value: Math.max(0, to.budgetTokens - to.emittedTokens), cls: 'dim' },
        ],
        left: `Emitted ${to.emittedTokens} tok`,
        right: `Budget ${to.budgetTokens} tok (+${to.extendTok} ext cap)`,
      },
    },
    {
      title: 'MPX / OGEC Capabilities Matrix',
      table: {
        head: ['id', 'capability', 'measured / status'],
        rows: [
          { cells: ['MPX-1', 'when: after_answer', '0 re-prefill, 15/15 click'], cls: to.mode === 'mpx_after' ? 'good' : '' },
          { cells: ['MPX-2', 'extend_tokens', 'up to +8192 / inject'], cls: to.mode === 'mpx_extend' ? 'good' : '' },
          { cells: ['MPX-3', 'as: context (carry)', 'continues mid-sentence'], cls: to.mode === 'mpx_context' ? 'good' : '' },
          { cells: ['OGEC-1', 'Tiled VAE + TAESD', '470 MB vs 3270 MB (768px)'], cls: to.mode === 'ogec_diff' ? 'good' : '' },
          { cells: ['OGEC-4/6', 'MusicGen / Parler-TTS', '3.3–4.0 s first audio'], cls: to.mode === 'ogec_audio' ? 'good' : '' },
        ],
      },
    },
    {
      title: 'Timeline Event Log',
      log: to.log || [],
    },
    {
      title: 'Diffusion ODE & Tiled VAE Math',
      formula: [
        `ODE:     dz = [f(z,t) − ½ g(t)² ∇_z log p_t(z)] dt`,
        `Tiles:   ⌈(h−o)/(t−o)⌉ · ⌈(w−o)/(t−o)⌉ = ${to.vae.tiles} tiles (t=${to.tileSize})`,
        `Budget:  min(budget + extend_tokens, ctx_window)  (ext <= 8192)`,
      ].join('\n'),
    },
    {
      note: to.info.note,
    },
  ];
}

export default {
  title: 'Omnimodal Generative Cortex (OGEC) & Mid-Prompt Extensions (MPX)',
  camera: { pos: [0.8, 7.2, 16.5], target: [0.2, 0.8, -0.5], fov: 39 },
  legend: [
    ['violet', 'Diffusion ODE latent / active patches'],
    ['accent', 'Autoregressive text token ribbon'],
    ['green', 'Safe step-boundary gate / MPX docked'],
    ['amber', 'MPX mailbox / tiled VAE window'],
    ['cyan', 'Streaming audio NDJSON chunks'],
  ],
  modes: {
    label: 'Cortex / MPX Channel',
    value: 'mpx_after',
    options: [
      { id: 'mpx_after', label: 'MPX-1 · Queued after_answer Follow-Up (0 re-prefill)' },
      { id: 'mpx_context', label: 'MPX-3 · Live as:context Update (carry + fresh budget)' },
      { id: 'mpx_extend', label: 'MPX-2 · Dynamic extend_tokens + Vision Attachment' },
      { id: 'ogec_diff', label: 'OGEC-1/2 · Tiled VAE + Patch Convergence Diffusion' },
      { id: 'ogec_audio', label: 'OGEC-3/4/6 · Streaming Audio Cortex (NDJSON)' },
    ],
  },
  params: [
    { id: 'diffSteps', label: 'Synthesis Steps', min: 8, max: 24, step: 4, value: 16 },
    { id: 'extendTok', label: 'extend_tokens', min: 0, max: 4096, step: 512, value: 1024, unit: 'tok' },
    { id: 'tileSize', label: 'VAE Tile Size t', min: 16, max: 64, step: 16, value: 32, unit: 'cells' },
  ],
  simulate,
  build,
  draw,
  panel,
};
