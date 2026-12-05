/**
 * File: site/assets/lab/scenes-gemini/mid-prompt-injection.js
 * Purpose: Gemini 3D Visual Lab scene — "KV-Cache Timeline & MPX Live-Steering Simulator".
 *          Visualizes a growing 3D K/V-tensor block ribbon along the token position axis
 *          with 16-token KV-page frames, a continuous RoPE phase helix, a sliding
 *          max_tokens budget gate, an overhead MPX steering mailbox, and a Copy-on-Write
 *          (CoW) rollback fork track across all five live-steering control modes:
 *            - `now`:           mid-stream `user_turn` interrupt at next decode boundary
 *                               (delta prefill, 100% prefix reuse, monotonic RoPE)
 *            - `context`:       fresh-budget context update carrying partial answer per
 *                               MPX-D5 (compacts prompt + partial output under new budget)
 *            - `after_answer`:  queued follow-up spliced at `<|im_end|>` stop-token
 *                               boundary with zero KV recompute per MPX-D2
 *            - `extend_tokens`: live mid-stream `max_tokens` ceiling extension with zero
 *                               interruption to KV pages or RoPE continuity
 *            - `rcr6_rollback`: RCR-6 Copy-on-Write checkpoint undo rollback rewinding
 *                               in O(1) page-table swap to p_ckpt and freeing dirty pages.
 *
 * Inputs:  Validated parameters { steerAt, layers, maxTok } and mode ('now' | 'context' |
 *          'after_answer' | 'extend_tokens' | 'rcr6_rollback') from LabPlayer (core.js).
 * Outputs: Pure snapshot timeline ({ initial, steps }), Three.js scene mounted under
 *          ctx.root, projected DOM labels via ctx.label, and telemetry side panel.
 *
 * Security controls:
 *   - CWE-79 / CSP (script-src 'self', style-src 'self'): zero HTML strings, zero
 *     innerHTML, zero inline styles; all text set via LabPlayer textContent APIs.
 *   - CWE-20 (Input Validation): numeric parameters defensively clamped; MPX mode
 *     validated against an explicit allow-list before simulating token timelines.
 *   - CWE-400 (Resource Exhaustion): token ribbon capped strictly at MAX_SLOTS = 46,
 *     zero per-frame Three.js allocations in draw(), deterministic disposal via ctx.root.
 *   - Capability session ID shown is a static illustrative placeholder (never a real secret).
 *
 * Dependencies: ../core.js (Three.js r187 wrapper, theme-synced material cache, player).
 */

import { THREE, lerp, clamp, bytes, snap } from '../core.js';

const MAX_SLOTS = 46;
const KV_PAGE_TOKENS = 16;
const N_KV_HEADS = 8;
const HEAD_DIM = 128;
const VALID_MODES = new Set(['now', 'context', 'after_answer', 'extend_tokens', 'rcr6_rollback']);

const PROMPT_TOKS = ['<|sys|>', 'Explain', 'QUIC', '0-RTT', 'step', 'by', 'step', '<|asst|>'];
const GEN_STREAM = ['1.', 'Client', 'caches', 'server', 'TLS', 'ticket', ',', '2.', 'Sends', 'early', 'data', 'in', 'first', 'UDP', 'flight', '.'];
const STEER_NOW = ['<|end|>', '<|usr|>', 'Focus', 'only', 'on', 'replay', 'risk', '<|asst|>'];
const STEER_AFTER = ['<|usr|>', 'Now', 'add', 'anti-replay', 'bloom', 'filter', '<|asst|>'];
const STEER_CTX = ['<|sys|>', 'Carry', 'partial:', 'Client', 'caches', 'ticket', '+', 'Explain', 'replay', 'mitigation', '<|asst|>'];
const REPLY_STEERED = ['Replay', 'risk:', 'bind', 'nonces', '+', 'single-use', 'tickets', '<|end|>'];
const REPLY_EXTEND = ['3.', 'Server', 'verifies', 'anti-replay', 'strike', 'register', '<|end|>'];

/**
 * Compute exact KV-cache bytes per token for a given layer count (fp16 K + V).
 *
 * @param {number} layers - Transformer layer count L (16..64).
 * @returns {number} Bytes per token across all layers.
 */
function kvBytesPerToken(layers) {
  return 2 * layers * N_KV_HEADS * HEAD_DIM * 2; // 2(K,V) * L * n_kv * d_head * fp16
}

/**
 * Simulate the 3D KV-cache ribbon timeline for the chosen MPX / RCR-6 steering mode.
 *
 * @param {object} rawParams - { steerAt: 4..10, layers: 16..64, maxTok: 10..20 }
 * @param {string} rawMode   - 'now' | 'context' | 'after_answer' | 'extend_tokens' | 'rcr6_rollback'
 * @returns {{ initial: object, steps: Array<object> }}
 * Security: clamps all numeric inputs (CWE-20), allow-lists mode, bounds slots <= MAX_SLOTS (CWE-400).
 */
function simulate(rawParams, rawMode) {
  // SECURITY: defensive parameter clamping & mode allow-listing (CWE-20, CWE-400).
  const steerAt = clamp(Math.round(Number(rawParams.steerAt) || 6), 4, 10);
  const layers = clamp(Math.round(Number(rawParams.layers) || 32), 16, 64);
  const initMaxTok = clamp(Math.round(Number(rawParams.maxTok) || 14), 10, 20);
  const mode = VALID_MODES.has(rawMode) ? rawMode : 'now';
  const bPerTok = kvBytesPerToken(layers);

  const state = {
    mode,
    layers,
    bPerTok,
    initMaxTok,
    budgetCapPos: PROMPT_TOKS.length + initMaxTok,
    tokens: [], // { t, kind: 'prompt'|'gen'|'inject'|'steered'|'carried', rope }
    abandoned: [], // RCR-6 rolled-back dirty tokens shown on parallel +Z track
    cursor: 0,
    ckptPos: -1, // RCR-6 CoW checkpoint position
    cowRefcount: 1,
    mailboxCount: 0,
    mailboxLabel: '',
    spliceRange: null,
    reusedPrefix: 0,
    recomputedTokens: 0,
    freedCowTokens: 0,
    emitted: 0,
    phase: 'open',
    httpLine: '',
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.55) => {
    // SECURITY: enforce strict slot bound so draw() never indexes past pre-allocated meshes (CWE-400).
    if (state.tokens.length > MAX_SLOTS) state.tokens = state.tokens.slice(0, MAX_SLOTS);
    steps.push({ title, text, dur, snap: snap(state) });
  };

  // Step 1: Open capability-scoped MPX stream & prefill prompt prefix.
  state.httpLine = 'POST /v1/chat/completions  {"stream": true, "nexus_inject": true}';
  state.phase = 'prefill';
  for (let i = 0; i < PROMPT_TOKS.length; i++) {
    state.tokens.push({ t: PROMPT_TOKS[i], kind: 'prompt', rope: i });
  }
  state.cursor = state.tokens.length;
  state.log.push({ text: `prefill: ${PROMPT_TOKS.length} prompt tok → KV pages 0..${Math.ceil(state.cursor / KV_PAGE_TOKENS) - 1}`, cls: 'hot' });
  push(
    `Prefill Prompt Prefix (${PROMPT_TOKS.length} tok · ${bytes(PROMPT_TOKS.length * bPerTok)} KV)`,
    `Stream opens with a 128-bit session capability ID. Prompt tokens populate K/V planes at RoPE positions 0–${PROMPT_TOKS.length - 1} (${layers} layers × fp16 = ${bytes(bPerTok)}/tok). Budget gate sits at max_tokens = ${initMaxTok}.`,
    2.1,
  );

  const emitGen = (count, kind = 'gen') => {
    for (let i = 0; i < count; i++) {
      if (state.tokens.length >= MAX_SLOTS) break;
      const tok = GEN_STREAM[state.emitted % GEN_STREAM.length];
      state.tokens.push({ t: tok, kind, rope: state.cursor });
      state.cursor += 1;
      state.emitted += 1;
    }
  };

  if (mode === 'now') {
    // Mode 1: Mid-stream interrupt `user_turn` at next decode step boundary.
    emitGen(steerAt);
    state.phase = 'decode';
    state.httpLine = '';
    state.log.push({ text: `decode: emitted ${steerAt} tok (cursor=${state.cursor})`, cls: '' });
    push(
      `Decode Stream Active (${steerAt} tok emitted)`,
      `Autoregressive decode appends K/V slabs monotonically along RoPE positions ${PROMPT_TOKS.length}–${state.cursor - 1}.`,
      1.5,
    );

    state.mailboxCount = STEER_NOW.length;
    state.mailboxLabel = 'mode=now · as=user_turn';
    state.phase = 'queued';
    state.httpLine = 'POST /v1/nexus/sessions/{id}/inject  {"mode":"now","as":"user_turn"}';
    state.log.push({ text: `MPX mailbox queued ${STEER_NOW.length} steering tok (mode=now)`, cls: 'warn' });
    push(
      `MPX Live-Steer Arrives (mode: now · ${STEER_NOW.length} tok queued)`,
      `Client posts steering prompt while generation is active. Content gate validates and tokenizes with model-owned ChatML markers into the Injector mailbox (202 Accepted). Current decode step completes cleanly.`,
      1.9,
    );

    // Finish 1 in-flight token, then splice delta prefill at exact token boundary!
    emitGen(1);
    const spliceStart = state.cursor;
    state.reusedPrefix = spliceStart;
    for (const t of STEER_NOW) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'inject', rope: state.cursor });
      state.cursor += 1;
    }
    state.mailboxCount = 0;
    state.spliceRange = [spliceStart, state.cursor - 1];
    state.phase = 'splice';
    state.log.push({ text: `delta prefill [${spliceStart}..${state.cursor - 1}] · reused ${state.reusedPrefix} KV tok (0 recompute)`, cls: 'good' });
    push(
      `Token-Boundary Splice · Delta Prefill [${spliceStart}..${state.cursor - 1}]`,
      `At the decode boundary, begin_step runs a ${STEER_NOW.length}-token delta prefill directly at RoPE ${spliceStart}–${state.cursor - 1}. All ${state.reusedPrefix} prior KV slabs are 100% reused with zero recompute!`,
      2.0,
    );

    state.phase = 'after';
    state.httpLine = '';
    for (const t of REPLY_STEERED) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'steered', rope: state.cursor });
      state.cursor += 1;
      state.emitted += 1;
    }
    state.log.push({ text: `steered reply emitted (${REPLY_STEERED.length} tok) · RoPE monotonic`, cls: 'good' });
    push(
      'Steered Continuation Follows Immediately',
      `Sampling immediately pivots onto the replay-risk constraint with continuous RoPE positions up to ${state.cursor - 1}.`,
      1.9,
    );
  } else if (mode === 'context') {
    // Mode 2: MPX-D5 Fresh-Budget Context Update carrying partial answer.
    emitGen(steerAt);
    state.phase = 'decode';
    state.httpLine = '';
    push(
      `Decode Near Tight Window (${steerAt} partial tokens emitted)`,
      `Assistant has emitted ${steerAt} tokens of partial answer toward budget ceiling ${initMaxTok}.`,
      1.5,
    );

    state.mailboxCount = 6;
    state.mailboxLabel = 'MPX-D5 · mode=context (fresh budget)';
    state.phase = 'queued';
    state.httpLine = 'POST /v1/nexus/sessions/{id}/inject  {"mode":"context","carry_partial":true}';
    state.log.push({ text: 'MPX-D5: fresh-budget context update requested (carrying partial answer)', cls: 'warn' });
    push(
      'MPX-D5 Context Update Queued (Carry Partial Answer)',
      `User updates task constraints under mode=context (MPX-D5). Instead of overflowing the old budget, the runtime preserves the partial assistant output and builds a compacted fresh-budget context.`,
      2.0,
    );

    // Compacted fresh-budget context: re-anchors KV ribbon cleanly with carried partial answer + fresh budget!
    const oldLen = state.tokens.length;
    state.recomputedTokens = STEER_CTX.length;
    state.reusedPrefix = 3; // system prefix stays warm
    state.tokens = STEER_CTX.map((t, idx) => ({
      t,
      kind: idx >= 2 && idx <= 5 ? 'carried' : idx >= 6 ? 'inject' : 'prompt',
      rope: idx,
    }));
    state.cursor = state.tokens.length;
    state.budgetCapPos = Math.min(MAX_SLOTS - 1, state.cursor + initMaxTok);
    state.mailboxCount = 0;
    state.spliceRange = [2, state.cursor - 1];
    state.phase = 'splice';
    state.log.push({ text: `MPX-D5 re-anchor: ${oldLen} tok → ${state.cursor} tok fresh frame (+${initMaxTok} budget)`, cls: 'hot' });
    push(
      `MPX-D5 Fresh-Budget Re-Anchor (${state.cursor} tok · Budget Reset)`,
      `Partial assistant answer tokens (violet) are carried forward verbatim alongside the new constraint (amber). The budget gate resets cleanly to +${initMaxTok} fresh decode tokens from cursor ${state.cursor}.`,
      2.1,
    );

    state.phase = 'after';
    state.httpLine = '';
    for (const t of REPLY_STEERED) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'steered', rope: state.cursor });
      state.cursor += 1;
      state.emitted += 1;
    }
    state.log.push({ text: `MPX-D5 completion emitted under fresh budget (cursor=${state.cursor})`, cls: 'good' });
    push(
      'Fresh-Budget Answer Completes Cleanly',
      `Model resumes directly from the carried partial answer under the full fresh token budget without truncation.`,
      1.9,
    );
  } else if (mode === 'after_answer') {
    // Mode 3: MPX-D2 Queued follow-up at `<|im_end|>` stop-token boundary with ZERO KV recompute.
    emitGen(steerAt);
    state.phase = 'decode';
    state.httpLine = '';
    push(
      `Turn 1 Generating (${steerAt} tok emitted)`,
      `First assistant answer is actively streaming; user submits a follow-up with mode=after_answer (MPX-D2).`,
      1.5,
    );

    state.mailboxCount = STEER_AFTER.length;
    state.mailboxLabel = 'MPX-D2 · queued until <|end|>';
    state.phase = 'queued';
    state.httpLine = 'POST /v1/nexus/sessions/{id}/inject  {"mode":"after_answer"}';
    state.log.push({ text: `MPX-D2: ${STEER_AFTER.length} follow-up tok held in mailbox until stop token`, cls: 'warn' });
    push(
      'MPX-D2 Follow-Up Held Until Stop-Token Boundary',
      `Unlike mode=now, MPX-D2 does NOT interrupt Turn 1. The ${STEER_AFTER.length} follow-up tokens wait safely in the mailbox until Turn 1 emits its natural <|end|> stop token.`,
      1.9,
    );

    // Turn 1 finishes naturally and emits `<|end|>`.
    emitGen(3);
    state.tokens.push({ t: '<|end|>', kind: 'gen', rope: state.cursor });
    state.cursor += 1;
    state.emitted += 1;
    state.phase = 'boundary';
    state.log.push({ text: `Turn 1 hit <|end|> stop token at pos ${state.cursor - 1}`, cls: 'hot' });
    push(
      `Turn 1 Hits Natural Stop Token <|end|> (pos ${state.cursor - 1})`,
      `The stop-token boundary triggers MPX-D2 dequeue immediately inside the same live KV session — no new HTTP round-trip and zero prefix eviction.`,
      1.7,
    );

    const spliceStart = state.cursor;
    state.reusedPrefix = spliceStart;
    for (const t of STEER_AFTER) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'inject', rope: state.cursor });
      state.cursor += 1;
    }
    state.mailboxCount = 0;
    state.spliceRange = [spliceStart, state.cursor - 1];
    state.phase = 'splice';
    state.log.push({ text: `MPX-D2 splice [${spliceStart}..${state.cursor - 1}] · 100% KV reuse (${state.reusedPrefix} tok)`, cls: 'good' });
    push(
      `MPX-D2 Zero-Recompute Splice at Stop Boundary [${spliceStart}..${state.cursor - 1}]`,
      `All ${state.reusedPrefix} KV slabs from Prompt + Turn 1 remain hot in paged memory (0 recomputed tokens!). Turn 2 prefill costs only ${STEER_AFTER.length} delta tokens.`,
      2.0,
    );

    state.phase = 'after';
    state.httpLine = '';
    for (const t of REPLY_STEERED) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'steered', rope: state.cursor });
      state.cursor += 1;
      state.emitted += 1;
    }
    push(
      'Turn 2 Streams Seamlessly Over Shared KV Ribbon',
      `Follow-up response streams on the exact same continuous RoPE + KV-cache timeline (${state.cursor} total tokens, 0 KV recompute).`,
      1.9,
    );
  } else if (mode === 'extend_tokens') {
    // Mode 4: Live max_tokens ceiling extension mid-generation.
    const nearCap = Math.max(4, initMaxTok - 2);
    emitGen(nearCap);
    state.phase = 'near-cap';
    state.httpLine = '';
    state.log.push({ text: `decode at ${nearCap}/${initMaxTok} max_tokens (approaching gate)`, cls: 'warn' });
    push(
      `Approaching max_tokens Gate (${nearCap} / ${initMaxTok} emitted)`,
      `Generation cursor (${state.cursor}) approaches the red max_tokens budget wall at position ${state.budgetCapPos}. Without intervention, decoding would truncate cleanly at the gate.`,
      1.8,
    );

    const extDelta = 10;
    state.mailboxCount = 1;
    state.mailboxLabel = `extend_tokens +${extDelta}`;
    state.httpLine = `POST /v1/nexus/sessions/{id}/inject  {"mode":"extend_tokens","add":${extDelta}}`;
    state.budgetCapPos = Math.min(MAX_SLOTS - 1, state.budgetCapPos + extDelta);
    state.reusedPrefix = state.cursor;
    state.phase = 'extend';
    state.log.push({ text: `extend_tokens: raised max_tokens ${initMaxTok} → ${initMaxTok + extDelta} (0 KV pause)`, cls: 'good' });
    push(
      `Live Ceiling Extension (+${extDelta} tokens · Gate Slides Right)`,
      `Control message mutates the session's remaining decode allowance atomically (${initMaxTok} → ${initMaxTok + extDelta}). Zero delta-prefill tokens, zero KV page invalidation, uninterrupted RoPE.`,
      2.0,
    );

    state.mailboxCount = 0;
    state.httpLine = '';
    state.phase = 'after';
    for (const t of REPLY_EXTEND) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'steered', rope: state.cursor });
      state.cursor += 1;
      state.emitted += 1;
    }
    push(
      'Extended Answer Finishes Past Original Cap',
      `Decode crosses the old position ${PROMPT_TOKS.length + initMaxTok} barrier cleanly and terminates naturally at <|end|> with 100% KV prefix reuse.`,
      1.9,
    );
  } else {
    // Mode 5: RCR-6 Copy-on-Write (CoW) Checkpoint Undo Rollback!
    emitGen(steerAt);
    state.ckptPos = state.cursor;
    state.cowRefcount = 2;
    state.phase = 'checkpoint';
    state.httpLine = `POST /v1/nexus/sessions/{id}/checkpoint  {"rcr6_cow": true} → pos=${state.ckptPos}`;
    state.log.push({ text: `RCR-6 CoW checkpoint pinned at pos ${state.ckptPos} (pages refcount=2)`, cls: 'good' });
    push(
      `RCR-6 Copy-on-Write Checkpoint Pinned at Pos ${state.ckptPos}`,
      `Engine pins a CoW snapshot handle at cursor ${state.ckptPos} in O(1) time by bumping KV page refcounts to 2 (${Math.ceil(state.ckptPos / KV_PAGE_TOKENS)} shared physical page${Math.ceil(state.ckptPos / KV_PAGE_TOKENS) === 1 ? '' : 's'}, 0 bytes copied).`,
      2.0,
    );

    // Speculative / undesired branch appends 6 dirty tokens past checkpoint.
    const dirtyCount = 6;
    emitGen(dirtyCount, 'gen');
    state.phase = 'speculate';
    state.httpLine = '';
    state.log.push({ text: `branch diverged: +${dirtyCount} dirty CoW tokens [${state.ckptPos}..${state.cursor - 1}]`, cls: 'warn' });
    push(
      `Speculative Trajectory Diverges (+${dirtyCount} Dirty CoW Tokens)`,
      `Generation continues along positions ${state.ckptPos}–${state.cursor - 1} onto newly allocated Copy-on-Write tail pages while the checkpointed prefix [0..${state.ckptPos - 1}] stays immutable.`,
      1.8,
    );

    // Trigger RCR-6 CoW Undo Rollback!
    const rolledBack = state.tokens.slice(state.ckptPos);
    state.abandoned = rolledBack.map((tk, i) => ({ ...tk, origPos: state.ckptPos + i }));
    state.tokens = state.tokens.slice(0, state.ckptPos);
    state.cursor = state.ckptPos;
    state.freedCowTokens = rolledBack.length;
    state.reusedPrefix = state.ckptPos;
    state.cowRefcount = 1;
    state.phase = 'rollback';
    state.httpLine = `POST /v1/nexus/sessions/{id}/rollback  {"to_ckpt": ${state.ckptPos}}`;
    state.log.push({ text: `RCR-6 UNDO: O(1) rewind → pos ${state.ckptPos}, freed ${state.freedCowTokens} dirty tok (${bytes(state.freedCowTokens * bPerTok)})`, cls: 'bad' });
    push(
      `RCR-6 O(1) CoW Undo Rollback → Pos ${state.ckptPos}`,
      `Page-table pointer swaps back to checkpoint ${state.ckptPos} in O(1) time! The ${state.freedCowTokens} abandoned tokens peel off to the freed-CoW track (${bytes(state.freedCowTokens * bPerTok)} reclaimed) while all ${state.ckptPos} pinned prefix KV slabs survive with zero recompute.`,
      2.3,
    );

    // Splice corrected steering tokens at ckptPos and finish cleanly.
    const spliceStart = state.cursor;
    for (const t of STEER_NOW.slice(1)) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'inject', rope: state.cursor });
      state.cursor += 1;
    }
    state.spliceRange = [spliceStart, state.cursor - 1];
    state.phase = 'splice';
    state.httpLine = '';
    push(
      `Steered Branch Spliced at Checkpoint Pos ${spliceStart}`,
      `New steered prompt tokens fill positions ${spliceStart}–${state.cursor - 1} directly atop the restored CoW prefix with exact RoPE continuity from ${state.ckptPos}.`,
      1.8,
    );

    state.phase = 'after';
    for (const t of REPLY_STEERED) {
      if (state.tokens.length >= MAX_SLOTS) break;
      state.tokens.push({ t, kind: 'steered', rope: state.cursor });
      state.cursor += 1;
      state.emitted += 1;
    }
    state.log.push({ text: `post-rollback branch complete (cursor=${state.cursor}, 0 prefix recompute)`, cls: 'good' });
    push(
      'Restored Branch Completes With Zero Prefix Recompute',
      `RCR-6 CoW rollback preserved ${state.reusedPrefix} prefix tokens (${bytes(state.reusedPrefix * bPerTok)} KV) untouched while replacing only the rolled-back tail.`,
      2.0,
    );
  }

  state.phase = 'done';
  const totalKvBytes = state.tokens.length * bPerTok;
  const reuseRatio = state.tokens.length > 0 ? (state.reusedPrefix / state.tokens.length) * 100 : 0;
  push(
    `Timeline Summary (${mode}) · ${state.tokens.length} KV Slots (${bytes(totalKvBytes)})`,
    `Reused ${state.reusedPrefix} prefix tokens (${reuseRatio.toFixed(0)}% of final timeline), recomputed ${state.recomputedTokens}, freed ${state.freedCowTokens} CoW tokens. Switch MPX modes to compare boundary semantics.`,
    2.6,
  );

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

const STEP_X = 0.54;
const X_START = -11.6;
const tokX = (pos) => X_START + pos * STEP_X;

/**
 * Build the 3D growing KV-cache block ribbon (token + K plane + V plane), 16-token
 * page cages, RoPE phase helix, max_tokens budget gate wall, MPX steering mailbox pod,
 * CoW checkpoint portal, and abandoned RCR-6 fork ribbon.
 *
 * @param {object} ctx - LabPlayer context.
 * @returns {object} Reusable scene handles for draw().
 */
function build(ctx) {
  const g = new THREE.Group();
  ctx.root.add(g);

  const view = {
    g,
    tokMeshes: [],
    kMeshes: [],
    vMeshes: [],
    abandonedMeshes: [],
    pageFrames: [],
    cursorRing: null,
    budgetWall: null,
    mailbox: null,
    mailOrb: null,
    mailPacket: null,
    ckptPortal: null,
  };

  // Pre-allocate MAX_SLOTS token + K-slab + V-slab columns along the X axis.
  for (let i = 0; i < MAX_SLOTS; i++) {
    const x = tokX(i);

    const tok = ctx.box(0.42, 0.46, 0.46, 'cyan', { opacity: 0.92, edges: false });
    tok.position.set(x, 0.72, 0);
    tok.visible = false;
    g.add(tok);
    view.tokMeshes.push(tok);

    const kSlab = ctx.box(0.44, 0.24, 1.35, 'green', { opacity: 0.75, edges: false });
    kSlab.position.set(x, -0.02, 0);
    kSlab.visible = false;
    g.add(kSlab);
    view.kMeshes.push(kSlab);

    const vSlab = ctx.box(0.44, 0.24, 1.35, 'accent', { opacity: 0.72, edges: false });
    vSlab.position.set(x, -0.52, 0);
    vSlab.visible = false;
    g.add(vSlab);
    view.vMeshes.push(vSlab);
  }

  // 16-token KV-Page framing brackets along the ribbon (3 pages cover 0..45).
  for (let pg = 0; pg < 3; pg++) {
    const startP = pg * KV_PAGE_TOKENS;
    const endP = Math.min(MAX_SLOTS, (pg + 1) * KV_PAGE_TOKENS);
    const count = endP - startP;
    const midX = (tokX(startP) + tokX(endP - 1)) * 0.5;
    const width = count * STEP_X - 0.08;
    const frame = ctx.box(width, 1.25, 1.72, 'surface', {
      opacity: 0.05,
      edgeColor: 'border-strong',
      edgeOpacity: 0.65,
    });
    frame.position.set(midX, -0.25, 0);
    g.add(frame);
    view.pageFrames.push({ frame, pg, startP, endP, midX });
    ctx.label(`pg-${pg}`).set(`KV Page #${pg}`, `pos ${startP}..${endP - 1}`, 'plain').at(midX, -1.25, 0.95).show();
  }

  // RoPE Continuous Rotary Phase Helix running underneath the KV ribbon.
  const ropePts = [];
  for (let s = 0; s <= 90; s++) {
    const u = s / 90;
    const x = lerp(tokX(0) - 0.4, tokX(MAX_SLOTS - 1) + 0.4, u);
    const phase = u * Math.PI * 10;
    ropePts.push(new THREE.Vector3(x, -1.85 + Math.sin(phase) * 0.22, Math.cos(phase) * 0.42));
  }
  const ropeCurve = new THREE.CatmullRomCurve3(ropePts);
  const ropeHelix = new THREE.Mesh(
    new THREE.TubeGeometry(ropeCurve, 120, 0.045, 8, false),
    ctx.mat('cyan', { opacity: 0.55, emissive: 0.3 }),
  );
  g.add(ropeHelix);
  ctx.label('rope-title').set('RoPE Continuous Positional Helix θ_m', '', 'plain').at(0, -2.55, 0).show();

  // Live RoPE / Decode Cursor Ring riding along the ribbon.
  view.cursorRing = new THREE.Mesh(
    new THREE.TorusGeometry(1.1, 0.06, 10, 36),
    ctx.mat('accent', { opacity: 0.9, emissive: 0.6 }),
  );
  view.cursorRing.rotation.y = Math.PI / 2;
  g.add(view.cursorRing);

  // Sliding max_tokens Budget Gate Wall.
  view.budgetWall = ctx.box(0.14, 3.0, 2.6, 'red', { opacity: 0.26, edgeColor: 'red', edgeOpacity: 0.9 });
  g.add(view.budgetWall);

  // RCR-6 CoW Checkpoint Shield Portal (glowing green vertical ring at ckptPos).
  view.ckptPortal = new THREE.Mesh(
    new THREE.TorusGeometry(1.45, 0.08, 12, 42),
    ctx.mat('green', { opacity: 0.92, emissive: 0.65 }),
  );
  view.ckptPortal.rotation.y = Math.PI / 2;
  view.ckptPortal.visible = false;
  g.add(view.ckptPortal);

  // Pre-allocated RCR-6 Abandoned Fork Track (parallel at z = +3.3).
  for (let i = 0; i < 12; i++) {
    const ab = ctx.box(0.42, 0.52, 0.95, 'red', { opacity: 0.45, edges: true, edgeColor: 'red' });
    ab.visible = false;
    g.add(ab);
    view.abandonedMeshes.push(ab);
  }

  // Hovering MPX Live-Steering Injector Mailbox Pod above the ribbon.
  view.mailbox = ctx.box(3.8, 1.15, 1.4, 'amber', { opacity: 0.25, edgeColor: 'amber', edgeOpacity: 0.9 });
  view.mailbox.position.set(1.5, 4.35, 0);
  g.add(view.mailbox);

  view.mailOrb = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.42, 0),
    ctx.mat('amber', { opacity: 0.9, emissive: 0.6 }),
  );
  view.mailOrb.position.set(1.5, 4.35, 0);
  g.add(view.mailOrb);

  view.mailPacket = new THREE.Mesh(
    new THREE.SphereGeometry(0.28, 14, 10),
    ctx.mat('amber', { emissive: 0.7 }),
  );
  view.mailPacket.visible = false;
  g.add(view.mailPacket);

  ctx.label('kv-ribbon-title')
    .set('3D KV-Cache Block Ribbon', 'Top: Tokens · Mid: Key Slab · Bottom: Value Slab', 'title')
    .at(-7.8, 2.35, 0)
    .show();

  return view;
}

/**
 * Animate KV ribbon growth, boundary token drops, sliding budget gate, RCR-6 CoW
 * checkpoint portal & peeled-off dirty pages, and live RoPE cursor ring.
 * Security: zero geometry/material allocations in draw() (CWE-400).
 */
function draw(view, from, to, k, ctx) {
  const n0 = from.tokens.length;
  const n1 = to.tokens.length;

  for (let i = 0; i < MAX_SLOTS; i++) {
    const tk = to.tokens[i];
    const tokM = view.tokMeshes[i];
    const kM = view.kMeshes[i];
    const vM = view.vMeshes[i];

    if (!tk) {
      tokM.visible = false;
      kM.visible = false;
      vM.visible = false;
      ctx.label(`tk-${i}`).show(false);
      continue;
    }

    tokM.visible = true;
    kM.visible = true;
    vM.visible = true;

    const isNew = i >= n0 || (from.mode === 'context' && to.phase === 'splice');
    const sc = isNew ? Math.max(0.08, k) : 1;
    const dropY = isNew && tk.kind === 'inject' ? lerp(4.1, 0.72, k) : 0.72;
    tokM.position.set(tokX(i), dropY, 0);
    tokM.scale.setScalar(sc);
    kM.scale.set(1, sc, 1);
    vM.scale.set(1, sc, 1);

    const col = tk.kind === 'prompt'
      ? 'cyan'
      : tk.kind === 'inject'
        ? 'amber'
        : tk.kind === 'carried'
          ? 'violet'
          : tk.kind === 'steered'
            ? 'green'
            : 'accent';

    ctx.paint(tokM, col, { opacity: 0.94, emissive: isNew ? 0.55 : 0.18 });
    ctx.paint(kM, tk.kind === 'inject' ? 'amber' : 'green', { opacity: 0.78, emissive: isNew ? 0.35 : 0.1 });
    ctx.paint(vM, tk.kind === 'carried' ? 'violet' : 'accent', { opacity: 0.74, emissive: isNew ? 0.35 : 0.1 });

    // Show clean sparse token labels at start, splice edges, and cursor tip.
    const showLab = i === 0
      || i === n1 - 1
      || (to.spliceRange && (i === to.spliceRange[0] || i === to.spliceRange[1]))
      || (to.ckptPos > 0 && i === to.ckptPos - 1);
    if (showLab) {
      const lCls = tk.kind === 'inject' ? 'warn' : tk.kind === 'steered' ? 'good' : tk.kind === 'carried' ? 'packet' : 'plain';
      ctx.label(`tk-${i}`)
        .set(tk.t, `m=${tk.rope}`, lCls)
        .at(tokX(i), dropY + 0.78 + (i % 2) * 0.42, 0)
        .show();
    } else {
      ctx.label(`tk-${i}`).show(false);
    }
  }

  // Highlight KV page frames when CoW pinned (refcount === 2).
  for (const pf of view.pageFrames) {
    const pinned = to.ckptPos > pf.startP && to.cowRefcount > 1;
    ctx.paint(pf.frame, pinned ? 'green' : 'surface', {
      opacity: pinned ? 0.14 : 0.04,
      emissive: pinned ? 0.3 : 0,
    });
  }

  // Live RoPE / Decode Cursor Ring.
  const curX = tokX(lerp(from.cursor, to.cursor, k)) - STEP_X * 0.48;
  view.cursorRing.position.set(curX, -0.05, 0);
  view.cursorRing.rotation.x = k * Math.PI;
  view.cursorRing.visible = to.cursor > 0;
  ctx.label('cursor')
    .set(`cursor m=${to.cursor}`, `Pages: ${Math.ceil(to.cursor / KV_PAGE_TOKENS)}`, 'hot')
    .at(curX, -2.0, 1.0)
    .show(to.cursor > 0);

  // Sliding max_tokens Budget Gate Wall.
  const gateX = tokX(lerp(from.budgetCapPos, to.budgetCapPos, k)) - STEP_X * 0.45;
  view.budgetWall.position.set(gateX, 0.25, 0);
  const extended = to.budgetCapPos > PROMPT_TOKS.length + to.initMaxTok;
  ctx.paint(view.budgetWall, extended ? 'green' : 'red', { opacity: 0.26, emissive: extended ? 0.35 : 0.2 });
  ctx.label('budget-gate')
    .set(extended ? 'Extended Budget Gate ✓' : 'max_tokens Gate', `pos ${to.budgetCapPos}`, extended ? 'good' : 'bad')
    .at(gateX, 2.25, 0)
    .show();

  // RCR-6 CoW Checkpoint Shield Portal & Abandoned Fork Track.
  view.ckptPortal.visible = to.ckptPos > 0;
  if (view.ckptPortal.visible) {
    const px = tokX(to.ckptPos) - STEP_X * 0.48;
    view.ckptPortal.position.set(px, 0.05, 0);
    view.ckptPortal.rotation.x = -k * Math.PI;
    ctx.label('ckpt-lab')
      .set(`RCR-6 CoW Ckpt (pos ${to.ckptPos})`, `refcount=${to.cowRefcount}`, 'good')
      .at(px, 2.15, -1.1)
      .show();
  } else {
    ctx.label('ckpt-lab').show(false);
  }

  const abList = to.abandoned || [];
  for (let i = 0; i < view.abandonedMeshes.length; i++) {
    const m = view.abandonedMeshes[i];
    const item = abList[i];
    m.visible = !!item;
    if (item) {
      const zSlide = from.abandoned && from.abandoned.length ? 3.25 : lerp(0, 3.25, k);
      m.position.set(tokX(item.origPos), 0.15, zSlide);
    }
  }
  ctx.label('ab-track')
    .set('RCR-6 Freed Dirty CoW Pages', `${abList.length} rolled-back tok reclaimed`, 'bad')
    .at(abList.length ? tokX(abList[0].origPos + abList.length * 0.5) : 0, 1.2, 3.25)
    .show(abList.length > 0);

  // MPX Mailbox Pod & Drop Packet.
  const mailOn = to.mailboxCount > 0 || from.mailboxCount > 0;
  view.mailbox.visible = mailOn;
  view.mailOrb.visible = mailOn;
  if (mailOn) {
    view.mailOrb.rotation.y = k * Math.PI * 3;
    ctx.label('mpx-mail')
      .set('MPX Steering Mailbox', to.mailboxLabel || from.mailboxLabel || 'queued', 'warn')
      .at(1.5, 5.4, 0)
      .show();
  } else {
    ctx.label('mpx-mail').show(false);
  }

  const firing = to.phase === 'splice' || to.phase === 'extend';
  view.mailPacket.visible = firing;
  if (firing) {
    const dstX = to.spliceRange ? tokX(to.spliceRange[0]) : gateX;
    view.mailPacket.position.set(lerp(1.5, dstX, k), lerp(4.35, 0.85, k), 0);
  }

  ctx.label('http-banner')
    .set(to.httpLine || '', '', to.phase === 'rollback' ? 'bad' : to.phase === 'extend' || to.phase === 'checkpoint' ? 'good' : 'warn')
    .at(0, 6.4, 0)
    .show(!!to.httpLine);
}

/**
 * Render prefix reuse efficiency meter, live MPX / RCR-6 KV telemetry, and exact
 * KV-page + RoPE continuity equations.
 */
function panel(to) {
  const counts = { prompt: 0, gen: 0, inject: 0, steered: 0, carried: 0 };
  for (const t of to.tokens) counts[t.kind] = (counts[t.kind] || 0) + 1;
  const totalTok = Math.max(1, to.tokens.length);
  const reused = Math.min(totalTok, to.reusedPrefix);
  const deltaNew = Math.max(0, totalTok - reused);
  const reusePct = (reused / totalTok) * 100;
  const pages = Math.ceil(to.tokens.length / KV_PAGE_TOKENS);
  const kvActiveBytes = to.tokens.length * to.bPerTok;
  const kvPageBytes = pages * KV_PAGE_TOKENS * to.bPerTok;

  const modeNames = {
    now: 'now · Mid-Stream Interrupt',
    context: 'context · MPX-D5 Fresh Budget',
    after_answer: 'after_answer · MPX-D2 Stop Boundary',
    extend_tokens: 'extend_tokens · Live Cap Raise',
    rcr6_rollback: 'RCR-6 · CoW Checkpoint Undo',
  };

  return [
    {
      title: 'Prefix Reuse & KV-Cache Efficiency',
      meter: {
        total: Math.max(1, totalTok + to.freedCowTokens),
        parts: [
          { value: reused, cls: 'ok' },
          { value: deltaNew, cls: 'used' },
          { value: to.freedCowTokens, cls: 'over' },
        ],
        left: `reused ${reused}/${to.tokens.length} (${reusePct.toFixed(0)}%)`,
        right: `${pages} KV page${pages === 1 ? '' : 's'}`,
        aria: `Reused ${reused} prefix tokens, ${deltaNew} delta tokens, ${to.freedCowTokens} freed CoW tokens`,
      },
    },
    {
      kv: [
        ['MPX mode', modeNames[to.mode] || to.mode, 'hot'],
        ['phase / cursor', `${to.phase} · m = ${to.cursor}`],
        ['KV memory (exact)', `${bytes(kvActiveBytes)} (${bytes(to.bPerTok)}/tok · ${to.layers}L)`],
        ['paged allocation', `${pages} × 16-tok pages = ${bytes(kvPageBytes)}`],
        ['prefix reused', `${to.reusedPrefix} tok (recomputed: ${to.recomputedTokens})`, to.recomputedTokens === 0 ? 'good' : 'warn'],
        ['budget cap pos', `pos ${to.budgetCapPos} (init +${to.initMaxTok})`, to.budgetCapPos > PROMPT_TOKS.length + to.initMaxTok ? 'good' : ''],
        ['RCR-6 CoW state', to.ckptPos > 0 ? `ckpt=${to.ckptPos} · ref=${to.cowRefcount} · freed=${to.freedCowTokens}` : 'inactive', to.freedCowTokens ? 'warn' : ''],
      ],
    },
    {
      title: 'Token Ribbon Composition',
      table: {
        head: ['segment', 'tokens', 'KV size'],
        rows: [
          { cells: ['Prompt prefix', String(counts.prompt), bytes(counts.prompt * to.bPerTok)], cls: '' },
          { cells: ['Assistant decode', String(counts.gen), bytes(counts.gen * to.bPerTok)], cls: 'hot' },
          { cells: ['Carried partial (D5)', String(counts.carried), bytes(counts.carried * to.bPerTok)], cls: counts.carried ? 'hot' : 'dim' },
          { cells: ['MPX injected splice', String(counts.inject), bytes(counts.inject * to.bPerTok)], cls: counts.inject ? 'warn' : 'dim' },
          { cells: ['Steered continuation', String(counts.steered), bytes(counts.steered * to.bPerTok)], cls: counts.steered ? 'good' : 'dim' },
        ],
      },
    },
    {
      title: 'KV-Cache & MPX Continuity Equations',
      formula: 'B_kv     = 2 · L · n_kv · d_head · 2 B (fp16)\nPages    = ⌈cursor / 16⌉            [KV_PAGE_TOKENS = 16]\nρ_reuse  = N_prefix_reused / N_total\nRoPE:      ⟨R_m q, R_n k⟩ = g(q, k, m − n)\nMPX-D2:    splice at <|end|> → 0 recomputed KV tokens\nMPX-D5:    compact(partial) + fresh max_tokens gate\nRCR-6:     CoW undo rewinds page table in O(1) to p_ckpt',
    },
    {
      title: 'MPX / CoW Event Log',
      log: to.log.length ? to.log.slice(-7) : [{ text: 'Stream initialized.', cls: '' }],
    },
    {
      note: 'All five steering modes operate on a single capability-scoped session ID. Only MPX-D5 re-anchors context to grant a fresh budget; `now`, `after_answer`, `extend_tokens`, and `RCR-6` undo preserve prefix KV pages with zero recompute.',
    },
  ];
}

export default {
  title: 'Gemini 3D KV-Cache Timeline & MPX Live-Steering Simulator',
  camera: { pos: [0.4, 5.4, 17.8], target: [-0.2, 0.8, 0], fov: 40 },
  legend: [
    ['cyan', 'prompt prefix / RoPE helix'],
    ['accent', 'assistant decode / V-slab'],
    ['green', 'steered output / K-slab / RCR-6 CoW shield'],
    ['amber', 'MPX steering mailbox / injected tokens'],
    ['violet', 'MPX-D5 carried partial answer'],
    ['red', 'max_tokens gate / RCR-6 freed dirty CoW pages'],
  ],
  modes: {
    label: 'MPX / RCR Mode',
    value: 'now',
    options: [
      { id: 'now', label: 'now · Mid-Stream Interrupt (user_turn)' },
      { id: 'context', label: 'context · Fresh-Budget Carry Partial (MPX-D5)' },
      { id: 'after_answer', label: 'after_answer · Stop-Boundary Queue (MPX-D2)' },
      { id: 'extend_tokens', label: 'extend_tokens · Live Budget Extension' },
      { id: 'rcr6_rollback', label: 'RCR-6 · CoW Checkpoint Undo Rollback' },
    ],
  },
  params: [
    { id: 'steerAt', label: 'Steer After', min: 4, max: 10, step: 1, value: 6, unit: 'tok' },
    { id: 'layers', label: 'Model Layers', min: 16, max: 64, step: 8, value: 32, unit: 'L' },
    { id: 'maxTok', label: 'max_tokens', min: 10, max: 20, step: 2, value: 14, unit: 'tok' },
  ],
  simulate,
  build,
  draw,
  panel,
};
