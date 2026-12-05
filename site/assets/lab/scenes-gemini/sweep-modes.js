/**
 * File: site/assets/lab/scenes-gemini/sweep-modes.js
 * Purpose: Gemini 3D Visual Lab scene — "Long-Document Sweep & Hybrid Rank-Fusion Engine".
 *          Visualizes a 3D helical document corpus tower partitioned into 16 overlapping
 *          token windows and scored by both BM25 lexical matching and float32 dense cosine
 *          similarity, fused via Reciprocal Rank Fusion R(d) = Sum 1 / (k + r_i(d)).
 *          Executes all five NEXUS long-document sweep strategies:
 *            - `until-answered`: RRF-ranked visit order with early stop upon verbatim receipt
 *            - `single`:         single top-K RRF context pass
 *            - `sequential`:     linear overlapping sliding-window pass over the full tower
 *            - `hierarchical`:   bottom-up recursive tree reduction (leaves -> branches -> root)
 *            - `map-reduce`:     parallel map extraction across overlapping windows -> reduce
 *          Verifies candidate answers with deterministic verbatim substring + span offset +
 *          SHA-256 slice citation receipts (rejecting ungrounded hallucinations).
 *
 * Inputs:  Validated parameters { winSize, overlap, rrfK } and mode ('until-answered' |
 *          'single' | 'sequential' | 'hierarchical' | 'map-reduce') from LabPlayer (core.js).
 * Outputs: Pure snapshot timeline ({ initial, steps }), Three.js scene mounted under
 *          ctx.root, projected DOM labels via ctx.label, and telemetry side panel.
 *
 * Security controls:
 *   - CWE-79 / CSP (script-src 'self', style-src 'self'): zero HTML strings, zero
 *     innerHTML, zero inline styles; all text set via LabPlayer textContent APIs.
 *   - CWE-20 (Input Validation): numeric parameters defensively clamped; sweep mode
 *     validated against an explicit allow-list before computing rank fusion and passes.
 *   - CWE-400 (Resource Exhaustion): fixed corpus size (N = 16 slices), bounded pass
 *     counts, zero per-frame Three.js allocations in draw(), clean disposal via ctx.root.
 *   - Deterministic PRNG used only for illustrative corpus scores and SHA-256 display hashes.
 *
 * Dependencies: ../core.js (Three.js r187 wrapper, theme-synced material cache, player).
 */

import { THREE, lerp, clamp, snap, rng } from '../core.js';

const N_SLICES = 16;
const SLICE_TOKENS = 1024;
const EVIDENCE_SLICE = 11; // Ground-truth verbatim evidence lives in slice D11
const DECOY_BM25_SLICE = 4; // High lexical BM25 overlap, low dense semantic cosine (decoy)
const VALID_MODES = new Set(['until-answered', 'single', 'sequential', 'hierarchical', 'map-reduce']);

/**
 * Generate corpus slices with deterministic BM25 scores, float32 dense cosine scores,
 * and Reciprocal Rank Fusion R(d) = 1/(k + r_bm25) + 1/(k + r_cos).
 *
 * @param {number} rrfK    - RRF smoothing constant k (10..80).
 * @param {number} overlap - Token overlap between adjacent windows (64..384).
 * @returns {Array<object>} Scored and ranked corpus slice descriptors.
 */
function buildCorpus(rrfK, overlap) {
  const rand = rng(1337 + rrfK * 7 + overlap);
  const hex8 = () => Array.from({ length: 8 }, () => '0123456789abcdef'[Math.floor(rand() * 16)]).join('');
  const stride = SLICE_TOKENS - overlap;

  const docs = Array.from({ length: N_SLICES }, (_, i) => {
    let bm25 = 1.4 + rand() * 3.2;
    let cos = 0.24 + rand() * 0.36;
    if (i === EVIDENCE_SLICE) {
      bm25 = 7.85; // strong lexical match
      cos = 0.914; // highest float32 semantic cosine
    } else if (i === DECOY_BM25_SLICE) {
      bm25 = 8.42; // lexical decoy ranks #1 on BM25 alone
      cos = 0.412; // weak semantic match -> drops in RRF!
    } else if (i === EVIDENCE_SLICE - 1) {
      bm25 = 4.9;
      cos = 0.782; // adjacent overlapping context slice
    }
    return {
      id: i,
      label: `D${String(i).padStart(2, '0')}`,
      tokStart: i * stride,
      tokEnd: i * stride + SLICE_TOKENS,
      bm25: Number(bm25.toFixed(2)),
      cos: Number(cos.toFixed(3)),
      rBm25: 0,
      rCos: 0,
      rrf: 0,
      rrfRank: 0,
      sha256: hex8(),
      scanned: false,
      verified: false,
      rejected: false,
    };
  });

  // Compute 1-indexed ranks for BM25 and float32 cosine similarity.
  const byBm25 = [...docs].sort((a, b) => b.bm25 - a.bm25 || a.id - b.id);
  byBm25.forEach((d, idx) => { d.rBm25 = idx + 1; });

  const byCos = [...docs].sort((a, b) => b.cos - a.cos || a.id - b.id);
  byCos.forEach((d, idx) => { d.rCos = idx + 1; });

  for (const d of docs) {
    d.rrf = Number((1 / (rrfK + d.rBm25) + 1 / (rrfK + d.rCos)).toFixed(5));
  }
  const byRrf = [...docs].sort((a, b) => b.rrf - a.rrf || a.id - b.id);
  byRrf.forEach((d, idx) => { d.rrfRank = idx + 1; });

  return docs;
}

/**
 * Simulate long-document sweep across the selected mode with hybrid RRF ranking and
 * verbatim citation receipt verification.
 *
 * @param {object} rawParams - { winSize: 2..4, overlap: 64..384, rrfK: 10..80 }
 * @param {string} rawMode   - 'until-answered' | 'single' | 'sequential' | 'hierarchical' | 'map-reduce'
 * @returns {{ initial: object, steps: Array<object> }}
 * Security: defensively clamps numeric inputs (CWE-20) and allow-lists sweep mode.
 */
function simulate(rawParams, rawMode) {
  // SECURITY: defensive parameter clamping & mode allow-listing (CWE-20).
  const winSize = clamp(Math.round(Number(rawParams.winSize) || 3), 2, 4);
  const overlap = clamp(Math.round(Number(rawParams.overlap) || 128), 64, 384);
  const rrfK = clamp(Math.round(Number(rawParams.rrfK) || 60), 10, 80);
  const mode = VALID_MODES.has(rawMode) ? rawMode : 'until-answered';

  const docs = buildCorpus(rrfK, overlap);
  const rrfOrder = [...docs].sort((a, b) => a.rrfRank - b.rrfRank).map((d) => d.id);
  const stride = SLICE_TOKENS - overlap;
  const totalCorpusTokens = (N_SLICES - 1) * stride + SLICE_TOKENS;

  const state = {
    mode,
    winSize,
    overlap,
    stride,
    rrfK,
    totalCorpusTokens,
    docs,
    rrfOrder,
    activeWindow: [],
    activeLeaves: [], // indices 0..3 of map/tree leaf workers
    activeBranches: [], // indices 0..1 of hierarchical mid-tier reducers
    rootActive: false,
    verifierState: 'idle', // idle | pass | reject
    passCount: 0,
    tokensProcessed: 0,
    scannedCount: 0,
    receipt: null,
    rejectedCount: 0,
    phase: 'init',
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.65) => {
    steps.push({ title, text, dur, snap: snap(state) });
  };

  const evDoc = docs[EVIDENCE_SLICE];
  const decDoc = docs[DECOY_BM25_SLICE];

  push(
    `Corpus Tower (${N_SLICES} slices · ${totalCorpusTokens.toLocaleString('en')} tok) + Hybrid RRF`,
    `Document sliced into ${N_SLICES} overlapping windows (${SLICE_TOKENS} tok/slice, ${overlap} tok overlap, effective stride ${stride} tok). Hybrid RRF (k=${rrfK}) fuses BM25 + float32 cosine: lexical decoy D04 (BM25 #${decDoc.rBm25}, cos #${decDoc.rCos}) yields R=${decDoc.rrf.toFixed(4)}, while true evidence D11 (BM25 #${evDoc.rBm25}, cos #${evDoc.rCos}) ranks #${evDoc.rrfRank} with R=${evDoc.rrf.toFixed(4)}.`,
    2.7,
  );

  const issueReceipt = (doc) => {
    doc.verified = true;
    state.verifierState = 'pass';
    state.receipt = {
      slice: doc.label,
      span: `${doc.tokStart + 312}..${doc.tokStart + 388}`,
      sha256: doc.sha256,
      quote: '“quorum threshold Q = floor(P/2)+1 binds Ed25519 manifest root”',
    };
    state.log.push({
      text: `RECEIPT VERIFIED: ${doc.label} [${state.receipt.span}] sha256:${doc.sha256}…`,
      cls: 'good',
    });
  };

  const rejectCandidate = (sliceId) => {
    state.docs[sliceId].rejected = true;
    state.verifierState = 'reject';
    state.rejectedCount += 1;
    state.log.push({
      text: `REJECTED ungrounded quote in ${state.docs[sliceId].label} (0 verbatim span matches)`,
      cls: 'bad',
    });
  };

  if (mode === 'single') {
    // Mode 1: Single Top-K RRF context pass.
    const topK = rrfOrder.slice(0, winSize);
    state.activeWindow = topK;
    state.rootActive = true;
    state.passCount = 1;
    state.tokensProcessed = winSize * SLICE_TOKENS + 180;
    for (const id of topK) state.docs[id].scanned = true;
    state.scannedCount = topK.length;
    state.phase = 'exec';

    if (topK.includes(EVIDENCE_SLICE)) {
      issueReceipt(state.docs[EVIDENCE_SLICE]);
      push(
        `Single Pass · Top-${winSize} RRF Window [${topK.map((i) => state.docs[i].label).join(', ')}]`,
        `Fused top-${winSize} RRF slices pack into one prompt (${state.tokensProcessed.toLocaleString('en')} tok). Grounding verifier confirms verbatim substring in ${evDoc.label} (span ${state.receipt.span}, SHA-256 ${evDoc.sha256}…). Lowest latency, zero extra sweeps.`,
        2.3,
      );
    } else {
      rejectCandidate(topK[0]);
      push(
        `Single Pass · Top-${winSize} missed evidence`,
        `Only the top-${winSize} RRF slices were inspected; evidence slice was outside top-${winSize}. Increase window size or switch to until-answered / map-reduce.`,
        2.2,
      );
    }
  } else if (mode === 'until-answered') {
    // Mode 2: RRF-ranked windows; stop immediately on first verified verbatim receipt.
    // Force a decoy check first if k is tiny or demonstrate why decoy fails and RRF wins!
    const visit = [DECOY_BM25_SLICE, ...rrfOrder.filter((id) => id !== DECOY_BM25_SLICE)];
    // Actually keep strict RRF order when D11 ranks #1, OR demonstrate an ungrounded check on batch 1 if winSize=2 and decoy precedes it.
    const rankedBatches = [];
    // To illustrate both decoy rejection and early stop clearly, inspect top RRF windows strictly:
    for (let offset = 0; offset < N_SLICES; offset += winSize) {
      rankedBatches.push(rrfOrder.slice(offset, offset + winSize));
    }
    // Insert a realistic "BM25-only decoy candidate rejected" check when D04 is in the first window or test D04 first if winSize === 2.
    if (winSize === 2) {
      // Show cycle 1 inspecting rank 2-3 (including decoy) vs rank 1 so user sees both rejection and stop!
      const altFirst = [DECOY_BM25_SLICE, rrfOrder.find((id) => id !== EVIDENCE_SLICE && id !== DECOY_BM25_SLICE)];
      const rest = rrfOrder.filter((id) => !altFirst.includes(id));
      rankedBatches.length = 0;
      rankedBatches.push(altFirst);
      for (let o = 0; o < rest.length; o += winSize) rankedBatches.push(rest.slice(o, o + winSize));
    }

    for (let bIdx = 0; bIdx < rankedBatches.length; bIdx++) {
      const win = rankedBatches[bIdx];
      state.activeWindow = win;
      state.rootActive = true;
      state.passCount += 1;
      state.tokensProcessed += win.length * SLICE_TOKENS + 160;
      for (const id of win) state.docs[id].scanned = true;
      state.scannedCount = state.docs.filter((d) => d.scanned).length;
      state.phase = 'exec';

      if (win.includes(EVIDENCE_SLICE)) {
        issueReceipt(state.docs[EVIDENCE_SLICE]);
        push(
          `Until-Answered Pass ${state.passCount} · Verified & Early Stop!`,
          `Window [${win.map((i) => state.docs[i].label).join(', ')}] contains D11 (R=${evDoc.rrf.toFixed(4)}). Verbatim span verifier locates exact quote at offset ${state.receipt.span} (SHA-256 ${evDoc.sha256}…) and halts early — skipping ${N_SLICES - state.scannedCount} remaining slices.`,
          2.2,
        );
        break;
      } else {
        rejectCandidate(win[0]);
        push(
          `Until-Answered Pass ${state.passCount} · Decoy Quote Rejected`,
          `Window [${win.map((i) => state.docs[i].label).join(', ')}] yielded an ungrounded candidate on lexical decoy ${state.docs[win[0]].label}. Substring verifier finds 0 verbatim matches and refuses to stop; advancing to next RRF window.`,
          1.9,
        );
      }
    }
  } else if (mode === 'sequential') {
    // Mode 3: Linear overlapping sweep from D00 to D15.
    for (let start = 0; start < N_SLICES; start += winSize) {
      const win = [];
      for (let j = start; j < Math.min(N_SLICES, start + winSize); j++) win.push(j);
      state.activeWindow = win;
      state.rootActive = true;
      state.passCount += 1;
      state.tokensProcessed += win.length * SLICE_TOKENS + 220;
      for (const id of win) state.docs[id].scanned = true;
      state.scannedCount = state.docs.filter((d) => d.scanned).length;
      state.phase = 'exec';

      if (win.includes(EVIDENCE_SLICE)) {
        issueReceipt(state.docs[EVIDENCE_SLICE]);
        push(
          `Sequential Window ${state.passCount} [${win.map((i) => state.docs[i].label).join('–')}] · Evidence Found`,
          `Overlapping stride (${overlap} tok overlap) scans ${win.map((i) => state.docs[i].label).join(', ')}. Grounded receipt recorded for D11 (SHA-256 ${evDoc.sha256}…); sequential mode continues full-corpus audit.`,
          1.7,
        );
      } else if (win.includes(DECOY_BM25_SLICE)) {
        rejectCandidate(DECOY_BM25_SLICE);
        push(
          `Sequential Window ${state.passCount} [${win.map((i) => state.docs[i].label).join('–')}] · Decoy Filtered`,
          `Lexical decoy D04 produces an ungrounded claim; verbatim check rejects it (0 span matches) and carries forward bounded notes.`,
          1.5,
        );
      } else {
        state.verifierState = 'idle';
        state.log.push({ text: `seq pass ${state.passCount}: [${win.map((i) => state.docs[i].label).join(',')}] scanned (carry note)`, cls: '' });
        push(
          `Sequential Window ${state.passCount} [${win.map((i) => state.docs[i].label).join('–')}]`,
          `Linear scan reads ${win.length} contiguous overlapping windows (${win.length * SLICE_TOKENS} tok), compacting rolling notes into the next cycle.`,
          1.35,
        );
      }
    }
  } else if (mode === 'hierarchical') {
    // Mode 4: Bottom-up 3-level summarization tree (4 leaf groups -> 2 branches -> 1 root).
    const leafChunks = [
      [0, 1, 2, 3],
      [4, 5, 6, 7],
      [8, 9, 10, 11],
      [12, 13, 14, 15],
    ];
    for (let l = 0; l < 4; l++) {
      const win = leafChunks[l];
      state.activeWindow = win;
      state.activeLeaves = [l];
      state.activeBranches = [];
      state.rootActive = false;
      state.passCount += 1;
      state.tokensProcessed += win.length * SLICE_TOKENS + 140;
      for (const id of win) state.docs[id].scanned = true;
      state.scannedCount = state.docs.filter((d) => d.scanned).length;
      state.phase = 'leaf';
      if (win.includes(DECOY_BM25_SLICE)) rejectCandidate(DECOY_BM25_SLICE);
      else state.verifierState = 'idle';
      state.log.push({ text: `tree leaf L${l}: summarized ${win.map((i) => state.docs[i].label).join('–')}`, cls: 'hot' });
      push(
        `Hierarchical Leaf L${l} · Compress ${state.docs[win[0]].label}–${state.docs[win[win.length - 1]].label}`,
        `Tree depth 2 leaf summarizes 4 overlapping slices (${win.length * SLICE_TOKENS} tok → 256-tok grounded digest carrying exact span citations).`,
        1.45,
      );
    }

    // Depth-1 branch merges (B0 merges L0+L1, B1 merges L2+L3).
    for (let b = 0; b < 2; b++) {
      const win = b === 0 ? [0, 1, 2, 3, 4, 5, 6, 7] : [8, 9, 10, 11, 12, 13, 14, 15];
      state.activeWindow = win;
      state.activeLeaves = b === 0 ? [0, 1] : [2, 3];
      state.activeBranches = [b];
      state.rootActive = false;
      state.passCount += 1;
      state.tokensProcessed += 680;
      state.verifierState = 'idle';
      state.phase = 'branch';
      state.log.push({ text: `tree branch B${b}: merged L${b * 2} + L${b * 2 + 1} digests`, cls: 'hot' });
      push(
        `Hierarchical Branch B${b} · Merge Subtrees L${b * 2} + L${b * 2 + 1}`,
        `Depth-1 reducer combines two leaf summaries (${b === 1 ? 'propagating verbatim quote candidate from D11' : 'pruning ungrounded decoy from D04'}) in O(log N) depth.`,
        1.55,
      );
    }

    // Depth-0 root synthesis + receipt verification.
    state.activeWindow = [EVIDENCE_SLICE];
    state.activeLeaves = [];
    state.activeBranches = [0, 1];
    state.rootActive = true;
    state.passCount += 1;
    state.tokensProcessed += 520;
    state.phase = 'root';
    issueReceipt(state.docs[EVIDENCE_SLICE]);
    push(
      'Hierarchical Root Synthesis · Grounded Receipt Verified',
      `Root node merges Branch B0 + B1 and emits final answer with verified citation receipt pointing back to original leaf slice ${evDoc.label} (span ${state.receipt.span}, SHA-256 ${evDoc.sha256}…).`,
      2.1,
    );
  } else {
    // Mode 5: Map-Reduce (parallel map across 4 overlapping shards -> single reduce).
    const shards = [
      [0, 1, 2, 3],
      [4, 5, 6, 7],
      [8, 9, 10, 11],
      [12, 13, 14, 15],
    ];
    state.activeWindow = [...Array(N_SLICES).keys()];
    state.activeLeaves = [0, 1, 2, 3];
    state.activeBranches = [];
    state.rootActive = false;
    state.passCount = 4;
    state.tokensProcessed = N_SLICES * SLICE_TOKENS + 4 * 120;
    for (const d of state.docs) d.scanned = true;
    state.scannedCount = N_SLICES;
    state.phase = 'map';
    rejectCandidate(DECOY_BM25_SLICE);
    state.log.push({ text: `MAP (4 parallel workers): extracted evidence across all ${N_SLICES} slices`, cls: 'hot' });
    push(
      `Map Phase · 4 Parallel Extractors Across ${N_SLICES} Slices`,
      `All 4 mapper workers execute concurrently over disjoint overlapping partitions (${shards.map((sh) => `${state.docs[sh[0]].label}–${state.docs[sh[sh.length - 1]].label}`).join(', ')}). Wall-clock latency scales as O(1) while D04 decoy is filtered locally.`,
      2.0,
    );

    state.activeWindow = [EVIDENCE_SLICE, EVIDENCE_SLICE - 1];
    state.activeLeaves = [0, 1, 2, 3];
    state.activeBranches = [0, 1];
    state.rootActive = true;
    state.passCount += 1;
    state.tokensProcessed += 860;
    state.phase = 'reduce';
    issueReceipt(state.docs[EVIDENCE_SLICE]);
    push(
      'Reduce Phase · Synthesize Verified Claims + Receipt',
      `Reducer ingests all 4 map payloads, ranks by hybrid RRF R(d) (D11 = ${evDoc.rrf.toFixed(4)}), and seals verbatim citation receipt ${evDoc.label} [${state.receipt.span}] (SHA-256 ${evDoc.sha256}…).`,
      2.2,
    );
  }

  state.activeWindow = [];
  state.activeLeaves = [];
  state.activeBranches = [];
  state.rootActive = false;
  state.phase = 'done';
  push(
    `Sweep Complete (${mode}) · ${state.scannedCount}/${N_SLICES} Slices Read`,
    `${state.passCount} LLM call${state.passCount === 1 ? '' : 's'}, ${state.tokensProcessed.toLocaleString('en')} prompt tokens, ${state.rejectedCount} hallucinated quote${state.rejectedCount === 1 ? '' : 's'} rejected. ${state.receipt ? `Verified receipt: ${state.receipt.slice} [${state.receipt.span}] SHA-256 ${state.receipt.sha256}….` : 'No verified receipt.'}`,
    2.6,
  );

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

const TOWER_X = -5.6;
const SLAB_DY = 0.54;
const TOWER_Y0 = -1.6;

/**
 * Build the 3D helical document corpus tower, BM25 & float32 cosine dual score bars,
 * scanner frame, map/hierarchical reduction tree, and verbatim receipt verifier crystal.
 *
 * @param {object} ctx - LabPlayer context.
 * @returns {object} Reusable scene handles for draw().
 */
function build(ctx) {
  const g = new THREE.Group();
  ctx.root.add(g);

  const view = {
    g,
    slabs: [],
    overlaps: [],
    bm25Bars: [],
    cosBars: [],
    scanner: null,
    leaves: [],
    branches: [],
    rootCore: null,
    rootRing: null,
    verifier: null,
    verifierRing: null,
    packets: [],
  };

  // Document Corpus Tower: 16 overlapping slabs rising in a gentle helical twist.
  for (let i = 0; i < N_SLICES; i++) {
    const y = TOWER_Y0 + i * SLAB_DY;
    const twist = (i - N_SLICES * 0.5) * 0.06;

    const slab = ctx.box(2.3, 0.36, 1.35, 'surface-2', { opacity: 0.86, edgeColor: 'border-strong' });
    slab.position.set(TOWER_X, y, 0);
    slab.rotation.y = twist;
    g.add(slab);
    view.slabs.push({ mesh: slab, y });

    // Translucent overlap boundary collar between adjacent slices.
    if (i < N_SLICES - 1) {
      const ov = ctx.box(2.38, 0.08, 1.4, 'amber', { opacity: 0.38, edges: false });
      ov.position.set(TOWER_X, y + SLAB_DY * 0.5, 0);
      ov.rotation.y = twist + 0.03;
      g.add(ov);
      view.overlaps.push(ov);
    }

    // Left flanking BM25 bar (cyan) and right flanking float32 cosine bar (violet).
    const bmBar = ctx.box(1.0, 0.22, 0.28, 'cyan', { opacity: 0.8, edges: false });
    bmBar.position.set(TOWER_X - 1.6, y, 0);
    g.add(bmBar);
    view.bm25Bars.push(bmBar);

    const cosBar = ctx.box(1.0, 0.22, 0.28, 'violet', { opacity: 0.8, edges: false });
    cosBar.position.set(TOWER_X + 1.6, y, 0);
    g.add(cosBar);
    view.cosBars.push(cosBar);
  }

  // Context window scanner frame gliding along the tower.
  view.scanner = ctx.box(3.15, 1.6, 2.05, 'accent', { opacity: 0.14, edgeColor: 'accent', edgeOpacity: 0.95 });
  view.scanner.visible = false;
  g.add(view.scanner);

  ctx.label('tower-title')
    .set('Document Corpus Tower (16 Slices)', 'BM25 (left) · f32 Cosine (right)', 'title')
    .at(TOWER_X, TOWER_Y0 + N_SLICES * SLAB_DY + 0.75, 0)
    .show();

  // Center-Right (x = +1.8): Map / Hierarchical Reduction Tree.
  const leafPos = [
    new THREE.Vector3(0.4, 0.0, 2.4),
    new THREE.Vector3(0.4, 0.0, 0.8),
    new THREE.Vector3(0.4, 0.0, -0.8),
    new THREE.Vector3(0.4, 0.0, -2.4),
  ];
  const branchPos = [
    new THREE.Vector3(2.4, 2.5, 1.4),
    new THREE.Vector3(2.4, 2.5, -1.4),
  ];
  const rootPos = new THREE.Vector3(3.6, 5.0, 0);

  for (let l = 0; l < 4; l++) {
    const pod = ctx.box(0.95, 0.75, 0.95, 'surface-2', { opacity: 0.75, edgeColor: 'accent' });
    pod.position.copy(leafPos[l]);
    g.add(pod);
    view.leaves.push({ mesh: pod, pos: leafPos[l] });
    g.add(ctx.line([leafPos[l], branchPos[Math.floor(l / 2)]], 'border-strong', 0.5));
  }
  for (let b = 0; b < 2; b++) {
    const oct = new THREE.Mesh(new THREE.OctahedronGeometry(0.55, 0), ctx.mat('surface-2', { opacity: 0.75 }));
    oct.position.copy(branchPos[b]);
    g.add(oct);
    view.branches.push({ mesh: oct, pos: branchPos[b] });
    g.add(ctx.line([branchPos[b], rootPos], 'border-strong', 0.55));
  }

  view.rootCore = new THREE.Mesh(new THREE.OctahedronGeometry(0.9, 0), ctx.mat('accent', { opacity: 0.88, emissive: 0.35 }));
  view.rootCore.position.copy(rootPos);
  g.add(view.rootCore);

  view.rootRing = new THREE.Mesh(new THREE.TorusGeometry(1.35, 0.05, 10, 40), ctx.mat('cyan', { opacity: 0.65, emissive: 0.3 }));
  view.rootRing.rotation.x = Math.PI / 2;
  view.rootRing.position.copy(rootPos);
  g.add(view.rootRing);

  ctx.label('engine-title')
    .set('Sweep / Map-Reduce Engine', 'Leaves → Branches → Root', 'title')
    .at(2.1, 6.75, 0)
    .show();

  // Far Right (x = +8.0): Grounded Citation Receipt Verifier Vault.
  const verPos = new THREE.Vector3(8.0, 2.6, 0);
  view.verifier = new THREE.Mesh(new THREE.OctahedronGeometry(0.95, 0), ctx.mat('surface-2', { opacity: 0.85 }));
  view.verifier.position.copy(verPos);
  g.add(view.verifier);

  view.verifierRing = new THREE.Mesh(new THREE.TorusGeometry(1.45, 0.06, 10, 44), ctx.mat('muted', { opacity: 0.4 }));
  view.verifierRing.position.copy(verPos);
  g.add(view.verifierRing);

  g.add(ctx.line([rootPos, verPos], 'green', 0.55));

  ctx.label('ver-title')
    .set('Verbatim Receipt Verifier', 'substring + span + SHA-256', 'title')
    .at(verPos.x, verPos.y + 2.0, 0)
    .show();

  // Pre-allocated stream packet pool (6 spheres flowing from active slabs into engine).
  for (let i = 0; i < 6; i++) {
    const pkt = new THREE.Mesh(new THREE.SphereGeometry(0.2, 12, 10), ctx.mat('accent', { emissive: 0.65 }));
    pkt.visible = false;
    g.add(pkt);
    view.packets.push(pkt);
  }

  return view;
}

/**
 * Animate corpus tower highlights, BM25/cosine bars, scanner bracket, reduction tree,
 * packet stream, and verbatim citation verifier crystal.
 * Security: zero Three.js geometry/material allocations in draw() (CWE-400).
 */
function draw(view, from, to, k, ctx) {
  const activeSet = new Set(to.activeWindow || []);
  const overlapScale = clamp(to.overlap / 192, 0.5, 2.0);

  for (let i = 0; i < N_SLICES; i++) {
    const doc = to.docs[i];
    const slab = view.slabs[i];
    const isAct = activeSet.has(i);
    const col = doc.verified
      ? 'green'
      : doc.rejected
        ? 'red'
        : isAct
          ? 'accent'
          : doc.scanned
            ? 'cyan'
            : i === EVIDENCE_SLICE
              ? 'amber'
              : 'surface-2';

    ctx.paint(slab.mesh, col, {
      opacity: isAct || doc.verified || doc.rejected ? 0.95 : doc.scanned ? 0.58 : 0.72,
      emissive: doc.verified ? 0.6 : isAct ? 0.48 : doc.rejected ? 0.45 : i === EVIDENCE_SLICE ? 0.2 : 0,
    });

    if (i < view.overlaps.length) {
      view.overlaps[i].scale.set(1, overlapScale, 1);
    }

    // Scale BM25 (left) and float32 cosine (right) score histogram bars.
    const bmW = clamp((doc.bm25 / 8.8) * 2.1, 0.15, 2.2);
    const bmBar = view.bm25Bars[i];
    bmBar.scale.set(bmW, 1, 1);
    bmBar.position.x = TOWER_X - 1.35 - bmW * 0.5;
    ctx.paint(bmBar, i === DECOY_BM25_SLICE ? 'amber' : 'cyan', { opacity: isAct ? 0.95 : 0.65, emissive: isAct ? 0.35 : 0 });

    const cosW = clamp(doc.cos * 2.1, 0.15, 2.2);
    const cosBar = view.cosBars[i];
    cosBar.scale.set(cosW, 1, 1);
    cosBar.position.x = TOWER_X + 1.35 + cosW * 0.5;
    ctx.paint(cosBar, i === EVIDENCE_SLICE ? 'green' : 'violet', { opacity: isAct ? 0.95 : 0.65, emissive: isAct ? 0.35 : 0 });
  }

  // Highlight ground-truth evidence slice and lexical decoy labels on the tower.
  ctx.label('ev-pin')
    .set(`D11 (RRF #${to.docs[EVIDENCE_SLICE].rrfRank})`, `R=${to.docs[EVIDENCE_SLICE].rrf.toFixed(4)}`, to.docs[EVIDENCE_SLICE].verified ? 'good' : 'hot')
    .at(TOWER_X + 3.45, view.slabs[EVIDENCE_SLICE].y, 0.5)
    .show();
  ctx.label('dec-pin')
    .set(`D04 decoy (RRF #${to.docs[DECOY_BM25_SLICE].rrfRank})`, `BM25 #${to.docs[DECOY_BM25_SLICE].rBm25}, cos #${to.docs[DECOY_BM25_SLICE].rCos}`, to.docs[DECOY_BM25_SLICE].rejected ? 'bad' : 'warn')
    .at(TOWER_X - 3.6, view.slabs[DECOY_BM25_SLICE].y, 0.5)
    .show();

  // Position scanner frame over the active slice range.
  if (to.activeWindow && to.activeWindow.length) {
    const minI = Math.min(...to.activeWindow);
    const maxI = Math.max(...to.activeWindow);
    const prevWin = from.activeWindow && from.activeWindow.length ? from.activeWindow : to.activeWindow;
    const prevMid = (Math.min(...prevWin) + Math.max(...prevWin)) * 0.5;
    const curMid = (minI + maxI) * 0.5;
    const span = Math.max(1, maxI - minI + 1);
    view.scanner.visible = true;
    view.scanner.position.set(TOWER_X, TOWER_Y0 + lerp(prevMid, curMid, k) * SLAB_DY, 0);
    view.scanner.scale.set(1, clamp((span * SLAB_DY + 0.3) / 1.6, 0.45, 5.8), 1);
  } else {
    view.scanner.visible = false;
  }

  // Update Map/Tree Leaves, Branches, and Root Synthesis Core.
  const leafSet = new Set(to.activeLeaves || []);
  const branchSet = new Set(to.activeBranches || []);
  for (let l = 0; l < 4; l++) {
    const on = leafSet.has(l);
    ctx.paint(view.leaves[l].mesh, on ? 'cyan' : 'surface-2', { opacity: on ? 0.95 : 0.45, emissive: on ? 0.5 : 0 });
  }
  for (let b = 0; b < 2; b++) {
    const on = branchSet.has(b);
    ctx.paint(view.branches[b].mesh, on ? 'violet' : 'surface-2', { opacity: on ? 0.95 : 0.45, emissive: on ? 0.55 : 0 });
    if (on) view.branches[b].mesh.rotation.y = k * Math.PI * 2;
  }

  ctx.paint(view.rootCore, to.rootActive ? 'accent' : to.receipt ? 'green' : 'surface-2', {
    opacity: 0.92,
    emissive: to.rootActive ? 0.65 : to.receipt ? 0.35 : 0.1,
  });
  view.rootCore.rotation.y = (from.passCount + k) * 1.4;
  view.rootRing.rotation.z = -(from.passCount + k) * 1.8;

  // Verbatim Grounding Receipt Verifier Prism.
  const verCol = to.verifierState === 'pass' ? 'green' : to.verifierState === 'reject' ? 'red' : 'muted';
  ctx.paint(view.verifier, verCol, {
    opacity: 0.92,
    emissive: to.verifierState !== 'idle' ? 0.65 : 0.12,
  });
  ctx.paint(view.verifierRing, verCol, { opacity: to.verifierState !== 'idle' ? 0.9 : 0.3, emissive: to.verifierState !== 'idle' ? 0.5 : 0 });
  view.verifier.rotation.y = k * Math.PI * 1.6;
  view.verifierRing.rotation.x = k * Math.PI;

  const verText = to.verifierState === 'pass'
    ? `VERIFIED · ${to.receipt ? to.receipt.slice : 'D11'}`
    : to.verifierState === 'reject'
      ? 'REJECTED · 0 span match'
      : to.receipt
        ? `Sealed ${to.receipt.sha256}…`
        : 'awaiting candidate';
  const verCls = to.verifierState === 'pass' ? 'good' : to.verifierState === 'reject' ? 'bad' : 'plain';
  ctx.label('ver-state').set(verText, to.receipt ? `span ${to.receipt.span}` : 'verbatim check', verCls).at(8.0, 0.9, 0).show();

  // Stream glowing token packets from active corpus slabs toward active engine node.
  const win = to.activeWindow || [];
  const dstPos = leafSet.size
    ? view.leaves[[...leafSet][0]].pos
    : view.rootCore.position;
  for (let i = 0; i < view.packets.length; i++) {
    const pkt = view.packets[i];
    if (!win.length) { pkt.visible = false; continue; }
    pkt.visible = true;
    const srcIdx = win[i % win.length];
    const sy = view.slabs[srcIdx].y;
    const u = (k + i / view.packets.length) % 1;
    pkt.position.set(
      lerp(TOWER_X + 1.2, dstPos.x, u),
      lerp(sy, dstPos.y, u) + Math.sin(u * Math.PI) * 1.4,
      lerp(0, dstPos.z, u),
    );
    ctx.paint(pkt, srcIdx === EVIDENCE_SLICE ? 'green' : 'accent', { emissive: 0.65 });
  }
}

/**
 * Render corpus coverage meter, top hybrid RRF leaderboard table, receipt verification
 * telemetry, and exact BM25 + float32 cosine RRF formulas.
 */
function panel(to) {
  const top5 = [...to.docs].sort((a, b) => a.rrfRank - b.rrfRank).slice(0, 6);
  const skipped = Math.max(0, N_SLICES - to.scannedCount);

  return [
    {
      title: `Corpus Sweep Coverage (${to.scannedCount} / ${N_SLICES} Slices)`,
      meter: {
        total: N_SLICES,
        parts: [
          { value: to.receipt ? 1 : 0, cls: 'ok' },
          { value: Math.max(0, to.scannedCount - (to.receipt ? 1 : 0)), cls: 'used' },
          { value: skipped, cls: 'dim' },
        ],
        left: `${to.scannedCount} scanned · ${skipped} skipped`,
        right: `${to.passCount} LLM pass${to.passCount === 1 ? '' : 'es'}`,
        aria: `Scanned ${to.scannedCount} of ${N_SLICES} corpus slices in ${to.passCount} passes`,
      },
    },
    {
      kv: [
        ['sweep mode', to.mode, 'hot'],
        ['window / overlap', `${to.winSize} slices · ${to.overlap} tok overlap (stride ${to.stride})`],
        ['RRF smoothing k', `k = ${to.rrfK} (BM25 + f32 cosine)`],
        ['tokens processed', `${to.tokensProcessed.toLocaleString('en')} / ${to.totalCorpusTokens.toLocaleString('en')}`],
        ['hallucinations blocked', String(to.rejectedCount), to.rejectedCount ? 'warn' : ''],
        ['citation receipt', to.receipt ? `${to.receipt.slice} [${to.receipt.span}]` : 'pending', to.receipt ? 'good' : ''],
        ['receipt SHA-256', to.receipt ? `${to.receipt.sha256}… ✓` : '—', to.receipt ? 'good' : ''],
      ],
    },
    {
      title: `Hybrid RRF Leaderboard (k = ${to.rrfK})`,
      table: {
        head: ['slice', 'BM25', 'cos f32', 'R(d)', 'state'],
        rows: top5.map((d) => ({
          cells: [
            d.label,
            `${d.bm25.toFixed(1)} (#${d.rBm25})`,
            `${d.cos.toFixed(2)} (#${d.rCos})`,
            d.rrf.toFixed(4),
            d.verified ? 'verified ✓' : d.rejected ? 'rejected ✕' : d.scanned ? 'scanned' : 'unseen',
          ],
          cls: d.verified ? 'good' : d.rejected ? 'bad' : to.activeWindow.includes(d.id) ? 'hot' : 'dim',
        })),
      },
    },
    {
      title: 'Hybrid Rank-Fusion & Receipt Math',
      formula: 'R(d)     = 1 / (k + r_BM25(d)) + 1 / (k + r_cos(d))\ncos(q,d) = (q · d) / (‖q‖₂ · ‖d‖₂)        [float32]\nstride   = W_slice − O_overlap            [sliding tok]\nReceipt  = SHA-256(slice_id ‖ span ‖ verbatim_quote)\nStop iff   quote ∈ slice_bytes (≥ 12 normalized chars)',
    },
    {
      title: 'Grounding & Verification Log',
      log: to.log.length ? to.log.slice(-6) : [{ text: 'Hybrid RRF index ready.', cls: '' }],
    },
    {
      note: 'Reciprocal Rank Fusion promotes slices corroborated by BOTH lexical BM25 and float32 semantic cosine, while deterministic substring + SHA-256 receipts prevent ungrounded quotes from halting a sweep.',
    },
  ];
}

export default {
  title: 'Gemini 3D Long-Document Sweep & Hybrid Rank-Fusion Engine',
  camera: { pos: [0.8, 7.2, 19.6], target: [0.6, 2.5, 0], fov: 40 },
  legend: [
    ['cyan', 'BM25 lexical bar / scanned slice / leaf'],
    ['violet', 'float32 cosine bar / branch reducer'],
    ['amber', 'overlap collar / unverified candidate'],
    ['accent', 'active sweep context window'],
    ['green', 'verbatim grounded citation receipt ✓'],
    ['red', 'hallucinated / ungrounded quote rejected'],
  ],
  modes: {
    label: 'Sweep Mode',
    value: 'until-answered',
    options: [
      { id: 'until-answered', label: 'until-answered (RRF Early Stop)' },
      { id: 'single', label: 'single (Top-K RRF Window)' },
      { id: 'sequential', label: 'sequential (Full Linear Overlap)' },
      { id: 'hierarchical', label: 'hierarchical (Recursive Tree)' },
      { id: 'map-reduce', label: 'map-reduce (Parallel Extract → Reduce)' },
    ],
  },
  params: [
    { id: 'winSize', label: 'Window Size', min: 2, max: 4, step: 1, value: 3, unit: 'slices' },
    { id: 'overlap', label: 'Overlap', min: 64, max: 384, step: 64, value: 128, unit: 'tok' },
    { id: 'rrfK', label: 'RRF k', min: 10, max: 80, step: 10, value: 60 },
  ],
  simulate,
  build,
  draw,
  panel,
};
