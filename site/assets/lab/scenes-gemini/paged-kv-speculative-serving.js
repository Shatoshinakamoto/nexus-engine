/**
 * File: site/assets/lab/scenes-gemini/paged-kv-speculative-serving.js
 * Purpose: Interactive 3D Visual Lab scene for "Paged KV Copy-on-Write,
 *          Continuous Batching, Speculative Decoding & MLA / Gated DeltaNet".
 *          Visualizes NEXUS's `N3` serving engine across 4 interactive modes:
 *            1. `paged-kv-cow` — 3D physical KV block pool (`PKV-01`, `paged_kv.rs`),
 *               logical sequence page tables, shared prompt prefix forking
 *               (`NEXUS_PREFIX_CACHE`, refcounts > 1), Copy-on-Write tail page
 *               splitting (`ensure_private_tail`), and bit-exact lane-blocked
 *               paged attention (`PA-02`, `paged_attention_kernel.rs`).
 *            2. `continuous-batch-preempt` — Watermark-gated continuous batching
 *               (`CB-01`, `batch.rs`) admitting FIFO queued requests while
 *               `pages_free > watermark_pages`, advancing decode slots, and
 *               deterministically preempting the victim (`VictimPolicy::Fifo` /
 *               `Priority`) to free KV pages for recompute under `MemoryArbiter`.
 *            3. `speculative-prompt-lookup` — Model-free `AG-01` prompt-lookup
 *               n-gram drafting (`PromptLookupDrafter`, `ngram_n = 6`, `draft_m = 10`)
 *               paired with exact Leviathan/Chen rejection sampling
 *               (`verify_stochastic_speculative_step`, `min(1, p(x)/q(x))`),
 *               residual resampling `norm(max(0, p - q))`, bonus token `k + 1`,
 *               and adaptive `SpeculativeTelemetry::recommend_draft_k`.
 *            4. `mla-and-deltanet` — Side-by-side 3D state-growth geometry comparing
 *               standard GQA KV cache (`O(L)`), DeepSeek Multi-Head Latent Attention
 *               compressed latent `c_t^KV + k_R` (`kv_lora_rank + qk_rope_dim`),
 *               and Qwen3.5 `GatedDeltaNet` (`gated_delta.rs`) `O(1)` recurrent
 *               state matrix `S_t in R^{d_k x d_v}`.
 *
 * Inputs:  User-controlled parameters clamped by LabPlayer (`pagePool`,
 *          `watermark`, `draftK`) and `mode` allow-listed from the 4 modes.
 * Outputs: Pure deterministic simulation snapshots, Three.js scene graph inside
 *          `ctx.root`, projected DOM labels via `ctx.label()`, and structured
 *          side-panel telemetry (block tables, refcounts, acceptance rate, state bytes).
 *
 * Trust boundaries: All inputs originate from local UI controls inside the
 *          same-origin browser page. Zero network calls, zero dynamic evaluation,
 *          zero HTML injection.
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'`, CWE-79 (XSS) & CWE-829:
 *     all text renders via LabPlayer `textContent` APIs; never `innerHTML`,
 *     never inline styles, fixed same-origin module imports only.
 *   - CWE-20 (Input Validation) & CWE-400 (Bounded Compute): all parameters are
 *     clamped and step counts are bounded.
 *   - Determinism (NIST SSDF PW.8): zero `Math.random()` usage; pure deterministic
 *     state transitions match `PagedKvCache` first-fit and `BatchScheduler` ordering.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const PAGE_SIZE = 16; // KV_DEFAULT_PAGE_SIZE = 16 tokens

const MODES = {
  'paged-kv-cow': {
    name: '1 · Paged KV CoW & Prefix Forking',
    subtitle: 'PKV-01 block pool · refcounts · NEXUS_PREFIX_CACHE · PA-02',
  },
  'continuous-batch-preempt': {
    name: '2 · CB-01 Continuous Batching & Preemption',
    subtitle: 'Watermark admission gate · deterministic victim recompute',
  },
  'speculative-prompt-lookup': {
    name: '3 · AG-01 Prompt-Lookup & Rejection Tree',
    subtitle: 'N-gram drafter · min(1, p(x)/q(x)) · residual resample + bonus',
  },
  'mla-and-deltanet': {
    name: '4 · DeepSeek MLA & Qwen3.5 Gated DeltaNet',
    subtitle: 'GQA KV vs MLA c_t^KV latent vs O(1) DeltaNet S_t matrix',
  },
};

/**
 * Deterministic simulation across all 4 serving modes.
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp slider parameters (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(MODES, rawMode) ? rawMode : 'paged-kv-cow';
  const pagePool = clamp(Math.round(rawParams.pagePool ?? 32), 16, 48);
  const watermark = clamp(Math.round(rawParams.watermark ?? 3), 1, 8);
  const draftK = clamp(Math.round(rawParams.draftK ?? 4), 2, 8);

  const steps = [];
  const log = [];

  if (mode === 'paged-kv-cow') {
    const pages = Array.from({ length: pagePool }, (_, id) => ({
      id,
      ref: 0,
      owner: 'free',
      shared: false,
      cowNew: false,
    }));
    const seqs = [];

    const allocPage = (owner) => {
      const p = pages.find((x) => x.ref === 0);
      if (!p) return -1;
      p.ref = 1;
      p.owner = owner;
      p.shared = false;
      p.cowNew = false;
      return p.id;
    };

    const makeSnap = (stepNum, activeSeq, cowEvent) => {
      const used = pages.filter((p) => p.ref > 0).length;
      const shared = pages.filter((p) => p.ref > 1).length;
      return snap({
        mode,
        pagePool,
        watermark,
        draftK,
        stepNum,
        activeSeq,
        cowEvent,
        pages,
        seqs,
        used,
        free: pagePool - used,
        shared,
        utilPermille: Math.round((used / pagePool) * 1000),
        log: log.slice(-6),
      });
    };

    const initial = makeSnap(0, '', '');
    steps.push({
      title: `PKV-01 Physical Block Pool (${pagePool} pages × 16 tok)`,
      text: `PagedKvCache initializes ${pagePool} physical KV blocks in an ascending deterministic first-fit free list (capacity = ${pagePool * PAGE_SIZE} tokens). Token position maps to (page = pos / 16, offset = pos % 16).`,
      dur: 2.0,
      snap: makeSnap(0, '', ''),
    });

    // Step 1: System prompt cached in NEXUS_PREFIX_CACHE (44 tokens = 3 pages: 0, 1, 2; tail 12/16).
    const pSys = [allocPage('sys'), allocPage('sys'), allocPage('sys')];
    seqs.push({ id: 'sys-prefix', tokens: 44, pages: [...pSys], color: 'cyan', state: 'cached' });
    log.push({ text: `NEXUS_PREFIX_CACHE pinned sys-prefix (44 tok) -> pages [${pSys.join(',')}]`, cls: 'good' });
    steps.push({
      title: 'Step 1 · Pin Shared System Prompt (NEXUS_PREFIX_CACHE)',
      text: 'A 44-token system prompt allocates physical pages [0, 1, 2] via deterministic first-fit. Page 2 is partially filled (12/16 slots).',
      dur: 2.0,
      snap: makeSnap(1, 'sys-prefix', ''),
    });

    // Step 2: Fork S1 & S2 from sys-prefix with zero copies (refcounts rise to 3).
    for (const id of pSys) {
      pages[id].ref += 2;
      pages[id].shared = true;
      pages[id].owner = 'shared';
    }
    seqs.push({ id: 'seq-A', tokens: 44, pages: [...pSys], color: 'accent', state: 'forked' });
    seqs.push({ id: 'seq-B', tokens: 44, pages: [...pSys], color: 'violet', state: 'forked' });
    log.push({ text: 'fork_prefix(sys -> seq-A, seq-B): 0 pages copied; refcount[0..2] = 3', cls: 'hot' });
    steps.push({
      title: 'Step 2 · Zero-Copy Prefix Fork (seq-A & seq-B)',
      text: 'fork_prefix gives seq-A and seq-B logical block tables pointing directly at pages [0, 1, 2]. Refcounts rise to 3 with zero KV recomputation or memory duplication.',
      dur: 2.1,
      snap: makeSnap(2, 'seq-A', 'fork'),
    });

    // Step 3: seq-A appends 1 token into shared partial tail page 2 -> Copy-on-Write split!
    const cowPageA = allocPage('seq-A');
    pages[cowPageA].cowNew = true;
    pages[2].ref -= 1;
    seqs[1].pages[2] = cowPageA;
    seqs[1].tokens = 45;
    seqs[1].state = 'cow-split';
    log.push({ text: `ensure_private_tail(seq-A): CoW split page 2 -> private page ${cowPageA}`, cls: 'warn' });
    steps.push({
      title: `Step 3 · Copy-on-Write Tail Split (seq-A: Page 2 -> Page ${cowPageA})`,
      text: `seq-A writes token 45 into shared partial tail page 2 (ref > 1). ensure_private_tail allocates fresh page ${cowPageA}, copies prefix tail slot, decrements page 2 refcount to 2, and preserves exact (page, offset) addressing.`,
      dur: 2.2,
      snap: makeSnap(3, 'seq-A', `CoW 2 -> ${cowPageA}`),
    });

    // Step 4: seq-B appends 20 tokens -> CoW split page 2 + allocate fresh page 4.
    const cowPageB = allocPage('seq-B');
    const extPageB = allocPage('seq-B');
    pages[cowPageB].cowNew = true;
    pages[2].ref -= 1;
    pages[2].shared = false;
    pages[2].owner = 'sys';
    seqs[2].pages[2] = cowPageB;
    seqs[2].pages.push(extPageB);
    seqs[2].tokens = 64;
    seqs[2].state = 'decoding';
    log.push({ text: `seq-B appends 20 tok -> CoW page ${cowPageB} + fresh page ${extPageB}`, cls: 'hot' });
    steps.push({
      title: `Step 4 · Divergent Decode (seq-B -> Pages ${cowPageB}, ${extPageB})`,
      text: `seq-B triggers its own CoW tail split into page ${cowPageB} and grows into page ${extPageB}. Full prefix pages [0, 1] remain shared (ref=3), saving 64 token slots across active sessions.`,
      dur: 2.1,
      snap: makeSnap(4, 'seq-B', `CoW 2 -> ${cowPageB}`),
    });

    // Step 5: Speculative draft fork on seq-A allocates 2 speculative pages then truncates rejected tail.
    const draftP1 = allocPage('draft');
    const draftP2 = allocPage('draft');
    seqs[1].pages.push(draftP1, draftP2);
    seqs[1].tokens = 68;
    seqs[1].state = 'spec-draft';
    log.push({ text: `Speculative draft appended pages [${draftP1},${draftP2}] (68 tok)`, cls: 'hot' });
    steps.push({
      title: `Step 5 · Lane-Blocked PA-02 Attention & Draft Append`,
      text: `paged_attention_kernel::attention_lanes gathers K/V rows through the logical page table with bit-exact accumulation across lane_width <= 64 while speculative draft extends seq-A into pages [${draftP1}, ${draftP2}].`,
      dur: 2.0,
      snap: makeSnap(5, 'seq-A', 'PA-02 gather'),
    });

    // Step 6: Truncate rejected draft tail -> O(1) page release back to ascending free list.
    pages[draftP2].ref = 0;
    pages[draftP2].owner = 'free';
    seqs[1].pages.pop();
    seqs[1].tokens = 54;
    seqs[1].state = 'truncated';
    log.push({ text: `truncate(seq-A -> 54 tok): freed page ${draftP2} back to ascending free list`, cls: 'good' });
    steps.push({
      title: `Step 6 · Zero-Recompute Truncate Releases Page ${draftP2}`,
      text: `When speculative verification rejects tokens beyond position 54, truncate() immediately releases page ${draftP2} back into the sorted free list with zero prefix recomputation.`,
      dur: 2.0,
      snap: makeSnap(6, 'seq-A', `freed p${draftP2}`),
    });

    return { initial, steps };
  }

  if (mode === 'continuous-batch-preempt') {
    // Model a bounded page pool so preemption is clearly observable at any slider value.
    const effPool = clamp(pagePool, 16, 48);
    const reqs = [
      { id: 'R1', promptPages: Math.max(4, Math.floor(effPool * 0.28)), prio: 1, arrival: 1, maxNew: 3 },
      { id: 'R2', promptPages: Math.max(4, Math.floor(effPool * 0.28)), prio: 2, arrival: 2, maxNew: 3 },
      { id: 'R3', promptPages: Math.max(4, Math.floor(effPool * 0.25)), prio: 5, arrival: 3, maxNew: 3 },
      { id: 'R4', promptPages: Math.max(4, Math.floor(effPool * 0.22)), prio: 1, arrival: 4, maxNew: 2 },
    ];
    let queue = reqs.map((r) => ({ ...r, generated: 0, pagesHeld: 0, preempted: 0, state: 'queued' }));
    let running = [];
    let finished = [];
    let freePages = effPool;
    let preemptTotal = 0;

    const makeSnap = (tick, lastEvent, victimId) => snap({
      mode,
      pagePool: effPool,
      watermark,
      draftK,
      tick,
      lastEvent,
      victimId,
      freePages,
      usedPages: effPool - freePages,
      preemptTotal,
      running,
      queue,
      finished,
      log: log.slice(-6),
    });

    const initial = makeSnap(0, 'Queue loaded (4 requests)', '');
    steps.push({
      title: `CB-01 Scheduler Init · Pool ${effPool} Pages, Watermark ${watermark}`,
      text: `BatchScheduler gates admission on pages_free > watermark_pages (${watermark}) so running decode steps retain headroom. VictimPolicy::Priority evicts max(priority, arrival) cleanly when pages exhaust.`,
      dur: 2.0,
      snap: makeSnap(0, 'Init', ''),
    });

    for (let tick = 1; tick <= 6; tick++) {
      let ev = '';
      let victimId = '';

      // 1. Admit from queue while pages_free - needed > watermark.
      while (queue.length > 0 && running.length < 4) {
        const next = queue[0];
        if (freePages - next.promptPages >= watermark) {
          queue.shift();
          next.pagesHeld = next.promptPages;
          next.state = 'running';
          freePages -= next.promptPages;
          running.push(next);
          ev = `Admitted ${next.id} (${next.promptPages}p)`;
          log.push({ text: `t=${tick}: admit ${next.id} (${next.promptPages}p) -> free=${freePages}`, cls: 'good' });
        } else {
          log.push({ text: `t=${tick}: watermark gate held ${next.id} (free ${freePages} <= wm ${watermark})`, cls: 'warn' });
          break;
        }
      }

      // 2. Advance every running sequence by 1 decode step (each crosses a page boundary at ticks 2..4).
      let needDecodePages = tick >= 2 && tick <= 4 ? running.length : 0;
      while (needDecodePages > freePages && running.length > 1) {
        // Deterministic VictimPolicy::Priority: largest (priority, arrival).
        let vIdx = 0;
        for (let j = 1; j < running.length; j++) {
          if (
            running[j].prio > running[vIdx].prio ||
            (running[j].prio === running[vIdx].prio && running[j].arrival > running[vIdx].arrival)
          ) {
            vIdx = j;
          }
        }
        const victim = running.splice(vIdx, 1)[0];
        freePages += victim.pagesHeld;
        victim.pagesHeld = 0;
        victim.generated = 0;
        victim.preempted += 1;
        victim.state = 'preempted';
        preemptTotal += 1;
        victimId = victim.id;
        queue.unshift(victim);
        needDecodePages = running.length;
        ev = `PREEMPTED ${victim.id} (prio=${victim.prio})`;
        log.push({ text: `t=${tick}: PREEMPT ${victim.id} (prio=${victim.prio}, arr=${victim.arrival}) -> freed pages, requeued front`, cls: 'bad' });
      }

      const newlyFinished = [];
      for (const r of running) {
        if (needDecodePages > 0 && freePages > 0) {
          r.pagesHeld += 1;
          freePages -= 1;
        }
        r.generated += 1;
        if (r.generated >= r.maxNew) newlyFinished.push(r.id);
      }

      if (newlyFinished.length) {
        for (const fid of newlyFinished) {
          const idx = running.findIndex((x) => x.id === fid);
          if (idx >= 0) {
            const done = running.splice(idx, 1)[0];
            freePages += done.pagesHeld;
            done.pagesHeld = 0;
            done.state = 'finished';
            finished.push(done);
            ev = `Finished ${done.id}, freed pages -> free=${freePages}`;
            log.push({ text: `t=${tick}: FINISH ${done.id} (preempts=${done.preempted}) -> pages returned`, cls: 'good' });
          }
        }
      }

      steps.push({
        title: `Step ${tick} · ${ev || `Decode Batch (${running.length} running, ${freePages}p free)`}`,
        text: victimId
          ? `Free pages dropped below decode demand. CB-01 deterministically selected victim ${victimId} by max(priority, arrival), released all its KV blocks, reset computed tokens to 0, and re-inserted it at the front of the waiting queue for recompute.`
          : `Running cohort (${running.map((r) => r.id).join(', ') || 'draining'}) advances 1 decode token per step. Watermark (${watermark} pages) protects in-flight decode allocations from thrashing.`,
        dur: 2.0,
        snap: makeSnap(tick, ev || 'Decode step', victimId),
      });
    }

    return { initial, steps };
  }

  if (mode === 'speculative-prompt-lookup') {
    // Deterministic prompt-lookup + Leviathan/Chen rejection sampling over k = draftK proposals.
    const ngramN = 6;
    const sampleRounds = [
      {
        label: 'Code refactor (n-gram match at offset -42)',
        matchedNgram: true,
        q: [0.88, 0.85, 0.90, 0.82, 0.78, 0.75, 0.70, 0.65],
        p: [0.91, 0.86, 0.88, 0.84, 0.79, 0.76, 0.72, 0.68],
        u: [0.21, 0.44, 0.61, 0.35, 0.52, 0.40, 0.55, 0.48],
      },
      {
        label: 'JSON schema copy (partial drift at pos 2)',
        matchedNgram: true,
        q: [0.84, 0.80, 0.78, 0.72, 0.70, 0.68, 0.66, 0.60],
        p: [0.86, 0.81, 0.24, 0.55, 0.50, 0.48, 0.45, 0.42],
        u: [0.33, 0.51, 0.72, 0.40, 0.45, 0.42, 0.39, 0.37],
      },
      {
        label: 'RAG citation span (exact match -> free bonus!)',
        matchedNgram: true,
        q: [0.92, 0.90, 0.89, 0.87, 0.85, 0.83, 0.81, 0.79],
        p: [0.94, 0.91, 0.90, 0.88, 0.86, 0.84, 0.82, 0.80],
        u: [0.18, 0.29, 0.41, 0.53, 0.22, 0.31, 0.44, 0.19],
      },
      {
        label: 'Creative phrase (early reject at pos 1 -> residual)',
        matchedNgram: true,
        q: [0.76, 0.82, 0.74, 0.70, 0.68, 0.65, 0.62, 0.60],
        p: [0.78, 0.19, 0.40, 0.35, 0.30, 0.28, 0.25, 0.22],
        u: [0.25, 0.64, 0.50, 0.48, 0.41, 0.39, 0.33, 0.30],
      },
      {
        label: 'Boilerplate test harness (full accept -> adaptive k+1)',
        matchedNgram: true,
        q: [0.89, 0.87, 0.85, 0.84, 0.82, 0.80, 0.78, 0.76],
        p: [0.90, 0.88, 0.86, 0.85, 0.83, 0.81, 0.79, 0.77],
        u: [0.12, 0.30, 0.42, 0.50, 0.33, 0.28, 0.45, 0.21],
      },
    ];

    let totalProposed = 0;
    let totalAccepted = 0;
    let totalEmitted = 0;
    let bonusCount = 0;
    let stepCount = 0;

    const makeSnap = (roundIdx, tokens, emitted, bonus, curLabel) => {
      const alpha = totalProposed > 0 ? totalAccepted / totalProposed : 0;
      const speedup = stepCount > 0 ? totalEmitted / stepCount : 1;
      const recK = stepCount < 4
        ? draftK
        : alpha >= 0.75
          ? Math.min(8, draftK + 1)
          : alpha < 0.35
            ? Math.max(1, draftK - 1)
            : draftK;
      return snap({
        mode,
        pagePool,
        watermark,
        draftK,
        ngramN,
        roundIdx,
        curLabel,
        tokens,
        emitted,
        bonus,
        totalProposed,
        totalAccepted,
        totalEmitted,
        bonusCount,
        alpha,
        speedup,
        recK,
        log: log.slice(-6),
      });
    };

    const initial = makeSnap(-1, [], 0, false, 'Awaiting n-gram key');
    steps.push({
      title: `AG-01 Prompt-Lookup (n=${ngramN}) + Leviathan/Chen Verifier (k=${draftK})`,
      text: `PromptLookupDrafter scans backward over live context tokens for the trailing ${ngramN}-gram (0 extra VRAM, 0 companion model). One target forward pass verifies all k=${draftK} proposals losslessly under min(1, p(x)/q(x)).`,
      dur: 2.1,
      snap: initial,
    });

    for (let r = 0; r < sampleRounds.length; r++) {
      const rd = sampleRounds[r];
      const tokens = [];
      let accepted = 0;
      let rejected = false;
      for (let i = 0; i < draftK; i++) {
        const qx = rd.q[i];
        const px = rd.p[i];
        const ratio = Math.min(1, px / Math.max(1e-6, qx));
        const ui = rd.u[i];
        if (!rejected && ui < ratio) {
          tokens.push({ pos: i, qx, px, ratio, u: ui, status: 'accepted' });
          accepted += 1;
        } else if (!rejected) {
          tokens.push({ pos: i, qx, px, ratio, u: ui, status: 'resampled' });
          rejected = true;
        } else {
          tokens.push({ pos: i, qx, px, ratio, u: ui, status: 'pruned' });
        }
      }
      const bonus = !rejected;
      if (bonus) {
        tokens.push({ pos: draftK, qx: 0, px: 0.93, ratio: 1.0, u: 0.0, status: 'bonus' });
      }
      const emitted = accepted + 1;
      stepCount += 1;
      totalProposed += draftK;
      totalAccepted += accepted;
      totalEmitted += emitted;
      if (bonus) bonusCount += 1;

      log.push({
        text: `Step ${r + 1}: accepted ${accepted}/${draftK} -> emitted ${emitted} tok${bonus ? ' (+BONUS!)' : ' (residual norm(max(0,p-q)))'}`,
        cls: bonus ? 'good' : accepted >= Math.ceil(draftK / 2) ? 'hot' : 'warn',
      });
      steps.push({
        title: `Verify Round ${r + 1} · ${bonus ? `All ${draftK} Accepted + Bonus Token!` : `Reject @ pos ${accepted} -> Residual Resample`}`,
        text: `${rd.label}. Target pass emitted ${emitted} exact-distribution tokens (${accepted} drafted + 1 ${bonus ? 'free bonus from p_target[k]' : 'replacement from norm(max(0, p - q))'}).`,
        dur: 2.1,
        snap: makeSnap(r, tokens, emitted, bonus, rd.label),
      });
    }

    return { initial, steps };
  }

  // Mode 4: `mla-and-deltanet`
  // Compare KV / state memory footprint across sequence lengths L = [512, 2048, 8192, 32768, 131072].
  // Standard 32-layer GQA (8 KV heads, d_head = 128, FP16 K+V): 2 * 32 * 8 * 128 * 2 = 131,072 B/tok (128 KiB/tok)
  // DeepSeek MLA (32 layers, kv_lora_rank = 512, qk_rope_dim = 64, FP16): 32 * 576 * 2 = 36,864 B/tok (36 KiB/tok, ~3.56x smaller vs GQA, ~14.2x vs MHA)
  // Qwen3.5 Gated DeltaNet (32 layers, v_heads = 16, dk = 128, dv = 128, FP32 state + conv): O(1) constant ~33.6 MiB total!
  const seqLens = [512, 2048, 8192, 32768, 131072];
  const makeArchSnap = (idx, gdnDecay, gdnBeta) => {
    const seqLen = seqLens[Math.max(0, idx)];
    const gqaMiB = (seqLen * 131072) / (1024 * 1024);
    const mlaMiB = (seqLen * 36864) / (1024 * 1024);
    const gdnMiB = 33.6; // O(1) recurrent S_t + causal depthwise conv state
    const compressionMla = gqaMiB / mlaMiB;
    const compressionGdn = gqaMiB / gdnMiB;
    return snap({
      mode,
      pagePool,
      watermark,
      draftK,
      stepIdx: idx,
      seqLen,
      gqaMiB,
      mlaMiB,
      gdnMiB,
      compressionMla,
      compressionGdn,
      gdnDecay,
      gdnBeta,
      log: log.slice(-6),
    });
  };

  const initial = makeArchSnap(0, 0.91, 0.42);
  steps.push({
    title: 'Memory Scaling: GQA KV vs DeepSeek MLA vs Qwen3.5 Gated DeltaNet',
    text: 'Compare three native attention/recurrence caches implemented in crates/nexus-runtime: paged GQA KV (linear O(L)), DeepSeek MLA compressed latent c_t^KV + k_R (kv_lora_rank + qk_rope_dim), and Qwen3.5 Gated DeltaNet recurrent state matrix S_t (strict O(1)).',
    dur: 2.1,
    snap: initial,
  });

  const decays = [0.91, 0.87, 0.94, 0.89, 0.92];
  const betas = [0.42, 0.58, 0.36, 0.64, 0.51];
  for (let i = 0; i < seqLens.length; i++) {
    const L = seqLens[i];
    const gqaMiB = (L * 131072) / (1024 * 1024);
    const mlaMiB = (L * 36864) / (1024 * 1024);
    log.push({
      text: `L=${L}: GQA ${gqaMiB.toFixed(0)} MiB | MLA ${mlaMiB.toFixed(0)} MiB (${(gqaMiB / mlaMiB).toFixed(1)}x) | DeltaNet 33.6 MiB (O(1))`,
      cls: L >= 32768 ? 'good' : 'hot',
    });
    steps.push({
      title: `Context L = ${L.toLocaleString()} Tokens · State Footprint Comparison`,
      text: `At ${L.toLocaleString()} tokens, paged GQA grows to ${gqaMiB.toFixed(0)} MiB while DeepSeek MLA caches only c_t^KV + k_R (${mlaMiB.toFixed(0)} MiB, 3.6× smaller) and Qwen3.5 Gated DeltaNet updates its fixed-size S_t matrix in place (33.6 MiB constant, ${(gqaMiB / 33.6).toFixed(1)}× smaller).`,
      dur: 2.1,
      snap: makeArchSnap(i, decays[i], betas[i]),
    });
  }

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

function build(ctx, p, mode) {
  const pagePool = clamp(Math.round(p.pagePool ?? 32), 16, 48);
  const draftK = clamp(Math.round(p.draftK ?? 4), 2, 8);
  const root = new THREE.Group();
  ctx.root.add(root);

  // --- Mode 1: Physical KV Page Grid + Logical Page Table Cards ---
  const cowGroup = new THREE.Group();
  cowGroup.visible = mode === 'paged-kv-cow';
  root.add(cowGroup);

  const cols = 8;
  const rows = Math.ceil(pagePool / cols);
  const pageMeshes = [];
  for (let i = 0; i < pagePool; i++) {
    const c = i % cols;
    const r = Math.floor(i / cols);
    const m = ctx.box(0.92, 0.62, 0.92, 'surface-2', { opacity: 0.35, edgeColor: 'border-strong' });
    m.position.set((c - (cols - 1) / 2) * 1.18, -1.6 + (rows - 1 - r) * 0.95, -1.2);
    cowGroup.add(m);
    pageMeshes.push(m);
  }

  const seqCards = [0, 1, 2].map((idx) => {
    const card = ctx.box(2.6, 0.72, 1.0, 'accent', { opacity: 0.3, edgeColor: 'accent' });
    card.position.set((idx - 1) * 3.4, 3.1, 1.5);
    cowGroup.add(card);
    return card;
  });

  // CoW bridge orb animating on split
  const cowOrb = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 0), ctx.mat('amber', { emissive: 0.55 }));
  cowOrb.visible = false;
  cowGroup.add(cowOrb);

  // --- Mode 2: CB-01 Continuous Batching Lanes + Watermark Pool ---
  const batchGroup = new THREE.Group();
  batchGroup.visible = mode === 'continuous-batch-preempt';
  root.add(batchGroup);

  const queueTray = ctx.box(3.0, 4.2, 1.8, 'surface', { opacity: 0.14, edgeColor: 'cyan', edgeOpacity: 0.7 });
  queueTray.position.set(-4.3, 0.2, 0);
  const runBay = ctx.box(3.8, 4.2, 1.8, 'surface', { opacity: 0.14, edgeColor: 'green', edgeOpacity: 0.75 });
  runBay.position.set(0.0, 0.2, 0);
  const poolTank = ctx.box(2.2, 4.2, 1.8, 'surface', { opacity: 0.14, edgeColor: 'amber', edgeOpacity: 0.8 });
  poolTank.position.set(4.3, 0.2, 0);
  const poolFill = ctx.box(1.9, 3.8, 1.5, 'accent', { opacity: 0.76, emissive: 0.25 });
  poolFill.position.set(4.3, 0.2, 0);
  const wmLine = ctx.box(2.5, 0.1, 2.0, 'red', { opacity: 0.85, emissive: 0.45, edges: false });
  wmLine.position.set(4.3, -1.2, 0);
  batchGroup.add(queueTray, runBay, poolTank, poolFill, wmLine);

  const reqMeshes = ['R1', 'R2', 'R3', 'R4'].map((id, idx) => {
    const col = ['accent', 'cyan', 'amber', 'violet'][idx];
    const m = ctx.box(1.8, 0.74, 1.1, col, { opacity: 0.85, emissive: 0.25 });
    m.position.set(-4.3, 1.5 - idx * 1.0, 0);
    batchGroup.add(m);
    return { id, mesh: m, col };
  });

  // --- Mode 3: Speculative Rejection-Sampling Probability Tree ---
  const specGroup = new THREE.Group();
  specGroup.visible = mode === 'speculative-prompt-lookup';
  root.add(specGroup);

  const maxSlots = draftK + 1;
  const specCols = [];
  for (let i = 0; i < maxSlots; i++) {
    const x = (i - (maxSlots - 1) / 2) * 1.75;
    const qBar = ctx.box(0.58, 1.0, 0.58, 'cyan', { opacity: 0.76, emissive: 0.2 });
    qBar.position.set(x - 0.34, -1.5, 0);
    const pBar = ctx.box(0.58, 1.0, 0.58, 'green', { opacity: 0.84, emissive: 0.28 });
    pBar.position.set(x + 0.34, -1.5, 0);
    const tokenNode = new THREE.Mesh(new THREE.SphereGeometry(0.36, 16, 12), ctx.mat('accent', { emissive: 0.35 }));
    tokenNode.position.set(x, 2.35, 0);
    specGroup.add(qBar, pBar, tokenNode);
    specCols.push({ qBar, pBar, tokenNode, x });
  }
  const treeSpine = ctx.line([[-(maxSlots - 1) * 0.875, 2.35, 0], [(maxSlots - 1) * 0.875, 2.35, 0]], 'muted', 0.8);
  specGroup.add(treeSpine);

  // --- Mode 4: GQA vs DeepSeek MLA vs Qwen3.5 Gated DeltaNet ---
  const archGroup = new THREE.Group();
  archGroup.visible = mode === 'mla-and-deltanet';
  root.add(archGroup);

  const gqaTower = ctx.box(2.1, 1.0, 2.1, 'red', { opacity: 0.76, emissive: 0.25 });
  gqaTower.position.set(-4.0, -2.0, 0);
  const mlaLatent = new THREE.Mesh(new THREE.CylinderGeometry(0.95, 0.95, 1.0, 24), ctx.mat('cyan', { opacity: 0.84, emissive: 0.32 }));
  mlaLatent.position.set(0.0, -2.0, 0);
  const gdnMatrixGroup = new THREE.Group();
  gdnMatrixGroup.position.set(4.1, 0.2, 0);
  const gdnCells = [];
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const cell = ctx.box(0.55, 0.55, 0.55, 'green', { opacity: 0.8, emissive: 0.28 });
      cell.position.set((c - 1.5) * 0.66, (r - 1.5) * 0.66, 0);
      gdnMatrixGroup.add(cell);
      gdnCells.push({ cell, r, c });
    }
  }
  archGroup.add(gqaTower, mlaLatent, gdnMatrixGroup);

  return {
    root,
    cowGroup,
    pageMeshes,
    seqCards,
    cowOrb,
    batchGroup,
    poolFill,
    wmLine,
    reqMeshes,
    specGroup,
    specCols,
    archGroup,
    gqaTower,
    mlaLatent,
    gdnMatrixGroup,
    gdnCells,
  };
}

function draw(view, from, to, k, ctx) {
  view.cowGroup.visible = to.mode === 'paged-kv-cow';
  view.batchGroup.visible = to.mode === 'continuous-batch-preempt';
  view.specGroup.visible = to.mode === 'speculative-prompt-lookup';
  view.archGroup.visible = to.mode === 'mla-and-deltanet';

  const clear = [
    'seq-0', 'seq-1', 'seq-2', 'cow-lbl', 'pool-lbl',
    'q-lbl', 'run-lbl', 'tank-lbl', 'wm-lbl',
    'arch-gqa', 'arch-mla', 'arch-gdn',
  ];
  for (const key of clear) ctx.label(key).show(false);
  for (let i = 0; i < 4; i++) ctx.label(`req-${i}`).show(false);
  for (let i = 0; i < 9; i++) ctx.label(`sp-${i}`).show(false);

  if (to.mode === 'paged-kv-cow') {
    const pages = to.pages || [];
    for (let i = 0; i < view.pageMeshes.length; i++) {
      const m = view.pageMeshes[i];
      const pg = pages[i];
      if (!pg || pg.ref === 0) {
        ctx.paint(m, 'surface-2', { opacity: 0.2 });
        m.scale.set(1, 0.7, 1);
      } else if (pg.ref > 1) {
        ctx.paint(m, 'cyan', { opacity: 0.88, emissive: 0.36 });
        m.scale.set(1.06, 1.1 + 0.1 * pg.ref, 1.06);
      } else if (pg.cowNew) {
        ctx.paint(m, 'amber', { opacity: 0.9, emissive: 0.42 });
        m.scale.set(1.08, 1.25, 1.08);
      } else if (pg.owner === 'draft') {
        ctx.paint(m, 'violet', { opacity: 0.85, emissive: 0.35 });
        m.scale.set(1.02, 1.05, 1.02);
      } else {
        ctx.paint(m, 'green', { opacity: 0.82, emissive: 0.25 });
        m.scale.set(1.02, 1.05, 1.02);
      }
    }

    const seqs = to.seqs || [];
    for (let i = 0; i < 3; i++) {
      const card = view.seqCards[i];
      const s = seqs[i];
      card.visible = !!s;
      if (s) {
        ctx.paint(card, s.color, { opacity: s.id === to.activeSeq ? 0.86 : 0.42, emissive: s.id === to.activeSeq ? 0.35 : 0.1 });
        ctx.label(`seq-${i}`).set(s.id, `[${s.pages.join(',')}] · ${s.tokens}t`, s.id === to.activeSeq ? 'hot' : 'plain').at(card.position.x, card.position.y + 0.65, card.position.z).show();
      }
    }

    if (to.cowEvent && to.cowEvent.startsWith('CoW')) {
      view.cowOrb.visible = true;
      const pSrc = view.pageMeshes[2].position;
      const dstIdx = to.activeSeq === 'seq-A' ? 3 : 4;
      const pDst = view.pageMeshes[Math.min(dstIdx, view.pageMeshes.length - 1)].position;
      view.cowOrb.position.set(lerp(pSrc.x, pDst.x, k), lerp(pSrc.y, pDst.y, k) + Math.sin(k * Math.PI) * 1.4, lerp(pSrc.z, pDst.z, k) + 0.8);
      view.cowOrb.rotation.y = k * Math.PI * 2;
      ctx.label('cow-lbl').set(to.cowEvent, 'ensure_private_tail()', 'warn').at(view.cowOrb.position.x, view.cowOrb.position.y + 0.65, view.cowOrb.position.z).show();
    } else {
      view.cowOrb.visible = false;
    }

    ctx.label('pool-lbl').set(`Physical KV Pool (${to.used}/${to.pagePool} used)`, `${to.shared} shared (ref > 1) · ${to.free} free`, 'plain').at(0, -3.1, -1.0).show();
    ctx.label('hdr').set('PKV-01 Copy-on-Write Paged KV & Prefix Cache', `utilization ${(to.utilPermille / 10).toFixed(1)}% · page_size = 16 tok`, 'title').at(0, 4.5, 0).show();
    return;
  }

  if (to.mode === 'continuous-batch-preempt') {
    const usedRatio = clamp(lerp(from.usedPages ?? 0, to.usedPages ?? 0, k) / Math.max(1, to.pagePool), 0.05, 1.0);
    view.poolFill.scale.set(1, usedRatio, 1);
    view.poolFill.position.set(4.3, -1.7 + usedRatio * 1.9, 0);
    const nearFull = to.freePages <= to.watermark;
    ctx.paint(view.poolFill, nearFull ? 'red' : 'accent', { opacity: 0.82, emissive: nearFull ? 0.4 : 0.22 });

    const wmY = -1.7 + ((to.pagePool - to.watermark) / Math.max(1, to.pagePool)) * 3.8;
    view.wmLine.position.set(4.3, wmY, 0);

    ctx.label('q-lbl').set(`Waiting Queue (${(to.queue || []).length})`, 'FIFO / recompute front', 'plain').at(-4.3, 2.7, 0).show();
    ctx.label('run-lbl').set(`Running Batch (${(to.running || []).length})`, '1 decode tok / step', 'good').at(0, 2.7, 0).show();
    ctx.label('tank-lbl').set(`KV Pool ${to.usedPages}/${to.pagePool}`, `free ${to.freePages}p`, nearFull ? 'bad' : 'hot').at(4.3, 2.7, 0).show();
    ctx.label('wm-lbl').set(`Watermark (${to.watermark}p)`, 'admission ceiling', 'bad').at(4.3, wmY + 0.35, 1.1).show();

    const posOf = (snapObj, id) => {
      const qi = (snapObj.queue || []).findIndex((x) => x.id === id);
      if (qi >= 0) return { x: -4.3, y: 1.4 - qi * 0.95, z: 0, state: snapObj.queue[qi].state, rec: snapObj.queue[qi] };
      const ri = (snapObj.running || []).findIndex((x) => x.id === id);
      if (ri >= 0) return { x: 0.0, y: 1.4 - ri * 0.95, z: 0, state: 'running', rec: snapObj.running[ri] };
      const fi = (snapObj.finished || []).findIndex((x) => x.id === id);
      return { x: 0.0, y: -2.6 - Math.max(0, fi) * 0.4, z: 1.6, state: 'finished', rec: fi >= 0 ? snapObj.finished[fi] : null };
    };

    for (let i = 0; i < view.reqMeshes.length; i++) {
      const rm = view.reqMeshes[i];
      const p0 = posOf(from, rm.id);
      const p1 = posOf(to, rm.id);
      const arc = p0.x !== p1.x ? Math.sin(k * Math.PI) * 0.9 : 0;
      rm.mesh.position.set(lerp(p0.x, p1.x, k), lerp(p0.y, p1.y, k) + arc, lerp(p0.z, p1.z, k));
      const col = p1.state === 'preempted' ? 'red' : p1.state === 'finished' ? 'green' : p1.state === 'running' ? rm.col : 'surface-2';
      ctx.paint(rm.mesh, col, { opacity: p1.state === 'finished' ? 0.55 : 0.88, emissive: p1.state === 'preempted' ? 0.48 : 0.25 });
      const sub = p1.rec ? `p=${p1.rec.prio} · ${p1.rec.pagesHeld}pg · +${p1.rec.generated}t` : p1.state;
      ctx.label(`req-${i}`).set(rm.id, sub, p1.state === 'preempted' ? 'bad' : p1.state === 'running' ? 'hot' : 'plain').at(rm.mesh.position.x, rm.mesh.position.y + 0.58, rm.mesh.position.z).show();
    }

    ctx.label('hdr').set('CB-01 Continuous Batching & Victim Preemption', `${to.preemptTotal} preemption(s) · ${(to.finished || []).length} finished`, 'title').at(0, 3.8, 0).show();
    return;
  }

  if (to.mode === 'speculative-prompt-lookup') {
    const tokens = to.tokens || [];
    for (let i = 0; i < view.specCols.length; i++) {
      const col = view.specCols[i];
      const tk = tokens[i];
      if (!tk) {
        col.qBar.scale.set(1, 0.12, 1);
        col.qBar.position.y = -2.2;
        col.pBar.scale.set(1, 0.12, 1);
        col.pBar.position.y = -2.2;
        ctx.paint(col.tokenNode, 'surface-2', { opacity: 0.35 });
        continue;
      }
      const qH = Math.max(0.15, tk.qx * 3.4 * lerp(0.25, 1, k));
      const pH = Math.max(0.15, tk.px * 3.4 * lerp(0.25, 1, k));
      col.qBar.scale.set(1, qH, 1);
      col.qBar.position.y = -2.3 + qH * 0.5;
      col.pBar.scale.set(1, pH, 1);
      col.pBar.position.y = -2.3 + pH * 0.5;

      const nodeColor = tk.status === 'accepted' ? 'green' : tk.status === 'bonus' ? 'violet' : tk.status === 'resampled' ? 'amber' : 'red';
      ctx.paint(col.tokenNode, nodeColor, { opacity: 0.92, emissive: 0.45 });
      ctx.paint(col.qBar, tk.status === 'pruned' ? 'surface-2' : 'cyan', { opacity: tk.status === 'pruned' ? 0.25 : 0.78 });
      ctx.paint(col.pBar, tk.status === 'pruned' ? 'surface-2' : nodeColor, { opacity: tk.status === 'pruned' ? 0.25 : 0.85, emissive: 0.25 });

      const tag = tk.status === 'bonus' ? 'BONUS k+1' : `pos ${tk.pos}`;
      const sub = tk.status === 'bonus' ? `p=${tk.px.toFixed(2)}` : `p/q=${tk.ratio.toFixed(2)} (${tk.status})`;
      ctx.label(`sp-${i}`).set(tag, sub, tk.status === 'accepted' || tk.status === 'bonus' ? 'good' : tk.status === 'resampled' ? 'warn' : 'bad').at(col.x, 3.05, 0).show();
    }

    ctx.label('hdr').set('AG-01 Prompt-Lookup + Leviathan/Chen Speculative Verifier', `α=${(to.alpha * 100).toFixed(1)}% · ${to.speedup.toFixed(2)}× tok/pass · rec k=${to.recK}`, 'title').at(0, 4.15, 0).show();
    return;
  }

  // Mode 4: `mla-and-deltanet`
  const logH = (mib) => clamp(Math.log2(Math.max(16, mib)) * 0.52 - 1.4, 0.45, 5.4);
  const hGqa = lerp(logH(from.gqaMiB ?? 64), logH(to.gqaMiB ?? 64), k);
  const hMla = lerp(logH(from.mlaMiB ?? 18), logH(to.mlaMiB ?? 18), k);

  view.gqaTower.scale.set(1, hGqa, 1);
  view.gqaTower.position.set(-4.0, -2.6 + hGqa * 0.5, 0);
  view.mlaLatent.scale.set(1, hMla, 1);
  view.mlaLatent.position.set(0.0, -2.6 + hMla * 0.5, 0);
  view.mlaLatent.rotation.y = k * Math.PI * 0.8 + (to.stepIdx || 0) * 0.5;

  view.gdnMatrixGroup.rotation.y = Math.sin(k * Math.PI) * 0.45 + (to.stepIdx || 0) * 0.35;
  for (const c of view.gdnCells) {
    const wave = 0.5 + 0.5 * Math.sin(k * Math.PI * 2 + c.r * 0.9 + c.c * 1.1);
    ctx.paint(c.cell, wave > 0.65 ? 'green' : 'cyan', { opacity: 0.72 + wave * 0.2, emissive: 0.2 + wave * 0.35 });
  }

  ctx.label('arch-gqa').set('Standard Paged GQA', `${to.gqaMiB.toFixed(0)} MiB · O(L) linear`, to.gqaMiB > 2048 ? 'bad' : 'warn').at(-4.0, -2.6 + hGqa + 0.65, 0).show();
  ctx.label('arch-mla').set('DeepSeek MLA Latent', `${to.mlaMiB.toFixed(0)} MiB · ${to.compressionMla.toFixed(1)}× smaller`, 'hot').at(0.0, -2.6 + hMla + 0.65, 0).show();
  ctx.label('arch-gdn').set('Qwen3.5 Gated DeltaNet', `${to.gdnMiB.toFixed(1)} MiB · O(1) (${to.compressionGdn.toFixed(1)}×)`, 'good').at(4.1, 2.25, 0).show();
  ctx.label('hdr').set(`Context L = ${to.seqLen.toLocaleString()} tok · KV / State Compression`, `MLA c_t^KV (512+64) vs DeltaNet S_t (exp(g)=${to.gdnDecay}, β=${to.gdnBeta})`, 'title').at(0, 3.85, 0).show();
}

function panel(to) {
  if (to.mode === 'paged-kv-cow') {
    return [
      {
        title: 'PKV-01 Paged KV Telemetry',
        kv: [
          ['physical pool', `${to.used} / ${to.pagePool} pages (${(to.utilPermille / 10).toFixed(1)}%)`, 'hot'],
          ['shared prefix pages', `${to.shared} pages (refcount > 1)`, to.shared > 0 ? 'good' : ''],
          ['page geometry', `KV_DEFAULT_PAGE_SIZE = 16 tok`],
          ['CoW / kernel event', to.cowEvent || 'steady state', to.cowEvent && to.cowEvent.startsWith('CoW') ? 'warn' : 'good'],
        ],
      },
      {
        title: 'Physical Pool Occupancy',
        meter: {
          label: 'KV block pool',
          total: to.pagePool,
          parts: [
            { value: to.shared, cls: 'cyan' },
            { value: Math.max(0, to.used - to.shared), cls: 'ok' },
            { value: to.free, cls: 'dim' },
          ],
          left: `Shared ${to.shared}p · Private ${Math.max(0, to.used - to.shared)}p`,
          right: `Free ${to.free}p`,
        },
      },
      {
        title: 'Logical Sequence Page Tables',
        table: {
          head: ['seq_id', 'tokens', 'page_table', 'state'],
          rows: (to.seqs || []).map((s) => ({
            cells: [s.id, String(s.tokens), `[${s.pages.join(',')}]`, s.state],
            cls: s.id === to.activeSeq ? 'hot' : '',
          })),
        },
      },
      {
        title: 'Event Log',
        log: to.log.length ? to.log : [{ text: 'Pool initialized with ascending free list', cls: '' }],
      },
      {
        title: 'PagedAttention & CoW Mapping',
        formula: [
          'phys_page = table[pos / 16],   slot = pos % 16',
          'fork_prefix:  ref[p] += 1  (0 bytes copied)',
          'CoW write:    if ref[tail] > 1 => alloc fresh, ref[tail] -= 1',
          'PA-02 kernel: bit-identical for lane_width in 1..=64',
        ].join('\n'),
      },
    ];
  }

  if (to.mode === 'continuous-batch-preempt') {
    return [
      {
        title: 'CB-01 Scheduler Telemetry',
        kv: [
          ['running / queued / done', `${(to.running || []).length} / ${(to.queue || []).length} / ${(to.finished || []).length}`, 'hot'],
          ['free pages / watermark', `${to.freePages}p / wm=${to.watermark}p`, to.freePages <= to.watermark ? 'bad' : 'good'],
          ['victim policy', 'VictimPolicy::Priority (max prio, arrival)'],
          ['preemptions total', String(to.preemptTotal), to.preemptTotal > 0 ? 'warn' : 'good'],
        ],
      },
      {
        title: 'KV Pool & Watermark Gate',
        meter: {
          label: 'Pool consumption vs watermark',
          total: to.pagePool,
          parts: [
            { value: to.usedPages, cls: to.freePages <= to.watermark ? 'over' : 'accent' },
            { value: to.freePages, cls: 'dim' },
          ],
          marks: [{ value: to.pagePool - to.watermark, cls: 'mark' }],
          left: `Used ${to.usedPages}/${to.pagePool}p`,
          right: `Gate @ ${to.pagePool - to.watermark}p`,
        },
      },
      {
        title: 'Active & Queued Requests',
        table: {
          head: ['id', 'prio', 'pages', 'gen/max', 'state'],
          rows: [...(to.running || []), ...(to.queue || []), ...(to.finished || [])].map((r) => ({
            cells: [r.id, String(r.prio), String(r.pagesHeld), `${r.generated}/${r.maxNew}`, r.state],
            cls: r.state === 'preempted' ? 'bad' : r.state === 'running' ? 'hot' : r.state === 'finished' ? 'good' : 'dim',
          })),
        },
      },
      {
        title: 'Scheduler Trace',
        log: to.log.length ? to.log : [{ text: 'Waiting for step 1 admission', cls: '' }],
      },
      {
        title: 'CB-01 Rules',
        formula: [
          'Admit iff:  pages_free - prompt_pages >= watermark_pages',
          'Victim:     argmax_{r in running} (r.priority, r.arrival)',
          'Preempt:    free KV pages -> computed=0 -> requeue front',
        ].join('\n'),
      },
    ];
  }

  if (to.mode === 'speculative-prompt-lookup') {
    return [
      {
        title: 'AG-01 + Leviathan/Chen Telemetry',
        kv: [
          ['drafter config', `ngram_n=${to.ngramN}, draft_k=${to.draftK} (0 extra VRAM)`],
          ['rolling acceptance α', `${(to.alpha * 100).toFixed(1)}% (${to.totalAccepted}/${Math.max(1, to.totalProposed)})`, to.alpha >= 0.75 ? 'good' : to.alpha < 0.35 ? 'warn' : 'hot'],
          ['tokens / target pass', `${to.speedup.toFixed(2)}× (${to.bonusCount} bonus)`, 'good'],
          ['adaptive rec_draft_k', `k = ${to.recK}`, 'hot'],
        ],
      },
      {
        title: 'Token Verification Breakdown',
        table: {
          head: ['pos', 'q(x)', 'p(x)', 'min(1,p/q)', 'verdict'],
          rows: (to.tokens || []).map((t) => ({
            cells: [
              t.status === 'bonus' ? 'k+1' : String(t.pos),
              t.status === 'bonus' ? '—' : t.qx.toFixed(2),
              t.px.toFixed(2),
              t.ratio.toFixed(2),
              t.status,
            ],
            cls: t.status === 'accepted' || t.status === 'bonus' ? 'good' : t.status === 'resampled' ? 'warn' : 'bad',
          })),
        },
      },
      {
        title: 'Verification Log',
        log: to.log.length ? to.log : [{ text: 'Ready for first n-gram draft', cls: '' }],
      },
      {
        title: 'Lossless Rejection-Sampling Law',
        formula: [
          'Accept x_i iff:  u_i < min(1, p_target(x_i) / p_draft(x_i))',
          'On reject at i:  x_i ~ norm(max(0, p_target - p_draft))',
          'All k accepted:  emit free bonus x_{k+1} ~ p_target[k]',
          'Expected gain:   E[tok] = (1 - α^(k+1)) / (1 - α)',
        ].join('\n'),
      },
    ];
  }

  // Mode 4: `mla-and-deltanet`
  return [
    {
      title: 'Attention & Recurrent State Footprint',
      kv: [
        ['sequence length L', `${to.seqLen.toLocaleString()} tokens`, 'hot'],
        ['Standard Paged GQA', `${to.gqaMiB.toFixed(1)} MiB (128 KiB/tok)`, to.gqaMiB > 2048 ? 'bad' : 'warn'],
        ['DeepSeek MLA c_t^KV', `${to.mlaMiB.toFixed(1)} MiB (${to.compressionMla.toFixed(1)}× smaller)`, 'hot'],
        ['Qwen3.5 Gated DeltaNet', `${to.gdnMiB.toFixed(1)} MiB O(1) (${to.compressionGdn.toFixed(1)}×)`, 'good'],
        ['DeltaNet gates', `exp(g)=${to.gdnDecay}, β=${to.gdnBeta}`],
      ],
    },
    {
      title: 'Relative Memory Consumption',
      meter: {
        label: 'MLA & DeltaNet vs GQA',
        total: Math.max(to.gqaMiB, 1),
        parts: [
          { value: Math.min(to.gdnMiB, to.gqaMiB), cls: 'ok' },
          { value: Math.max(0, to.mlaMiB - to.gdnMiB), cls: 'cyan' },
          { value: Math.max(0, to.gqaMiB - to.mlaMiB), cls: 'over' },
        ],
        left: `GDN ${to.gdnMiB.toFixed(0)} / MLA ${to.mlaMiB.toFixed(0)} MiB`,
        right: `GQA ${to.gqaMiB.toFixed(0)} MiB`,
      },
    },
    {
      title: 'Scaling Trace',
      log: to.log.length ? to.log : [{ text: 'Sweeping sequence length 512 -> 131,072 tokens', cls: '' }],
    },
    {
      title: 'MLA & Gated DeltaNet Equations',
      formula: [
        'MLA stride:   kv_lora_rank + qk_rope_dim  (e.g. 512 + 64)',
        'MLA cache:    c_t^KV = W_DKV h_t,  k_t^R = RoPE(W_KR h_t)',
        'GDN decay:    g = A·softplus(a + dt_bias),  β = σ(b)',
        'GDN update:   S_t = exp(g)·S_{t-1} + k(β(v - S^T k))^T',
      ].join('\n'),
    },
  ];
}

export default {
  title: 'Paged KV CoW, Continuous Batching, Speculation & MLA/DeltaNet',
  camera: { pos: [0.4, 4.3, 13.8], target: [0.0, 0.2, 0], fov: 39 },
  legend: [
    ['cyan', 'Shared CoW prefix / MLA latent / draft q(x)'],
    ['green', 'Private KV / Accepted token / O(1) DeltaNet'],
    ['amber', 'CoW split / Watermark / Residual resample'],
    ['violet', 'Speculative draft / Free bonus token k+1'],
    ['red', 'Victim preemption / Pruned / GQA O(L) growth'],
  ],
  modes: {
    label: 'Serving Subsystem',
    value: 'paged-kv-cow',
    options: [
      { id: 'paged-kv-cow', label: '1 · Paged KV CoW & Prefix Forking (PKV-01)' },
      { id: 'continuous-batch-preempt', label: '2 · Continuous Batching & Preemption (CB-01)' },
      { id: 'speculative-prompt-lookup', label: '3 · Prompt-Lookup & Rejection Tree (AG-01 / N3)' },
      { id: 'mla-and-deltanet', label: '4 · DeepSeek MLA & Qwen3.5 Gated DeltaNet' },
    ],
  },
  params: [
    { id: 'pagePool', label: 'Physical KV Pool', min: 16, max: 48, step: 8, value: 32, unit: 'pages' },
    { id: 'watermark', label: 'CB-01 Watermark', min: 1, max: 8, step: 1, value: 3, unit: 'pages' },
    { id: 'draftK', label: 'Speculative Lookahead k', min: 2, max: 8, step: 1, value: 4, unit: 'tok' },
  ],
  simulate,
  build,
  draw,
  panel,
};
