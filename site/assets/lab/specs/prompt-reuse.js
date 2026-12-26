/**
 * File: site/assets/lab/specs/prompt-reuse.js
 * Purpose: Visual Lab spec for prompt reuse (the prefix cache). It follows `PrefixCache` in
 *          crates/nexus-runtime/src/engine.rs: after a prompt is finished its whole pages of 16 tokens are kept,
 *          and a later prompt that starts with the same tokens takes those pages instead of working them out again.
 * Inputs:  slider values (length of the shared start, length of the new part, memory for each kept token) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops,
 *           so one run costs the same for every setting (CWE-400).
 * Source of every constant: `KV_PAGE_TOKENS` = 16 tokens, `PREFIX_CACHE_DEFAULT_ENTRIES` = 8 kept prompts and
 *          `PREFIX_CACHE_DEFAULT_MIB` = 512 MiB in crates/nexus-runtime/src/engine.rs; 16,384 tokens is the token
 *          limit the server passes to `enable_prefix_cache` in crates/nexus-runtime/src/server.rs.
 */

/** Tokens in one page: `KV_PAGE_TOKENS`. */
const PAGE = 16;
/** Kept prompts at most: `PREFIX_CACHE_DEFAULT_ENTRIES`. */
const ENTRIES = 8;
/** Kept tokens at most, all prompts together: the server's call of `enable_prefix_cache`. */
const MAX_TOKENS = 16384;
/** Memory for kept prompts in KiB: `PREFIX_CACHE_DEFAULT_MIB` = 512 MiB. */
const MAX_KIB = 512 * 1024;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

export default {
  id: 'prompt-reuse',
  title: 'Reusing the start of a prompt',
  summary: 'A chat sends its whole history with every new question. The runtime keeps the finished work for the last prompts in pages of 16 tokens. When a new prompt starts with the same tokens, it takes those pages and reads only the rest.',
  status: 'on',
  statusNote: 'On for the runtime server. Off with the p2p-ai profile, with NEXUS_BATCHING=1 and with --ephemeral-zero-retention. NEXUS_PREFIX_CACHE sets the number of kept prompts, and NEXUS_PREFIX_CACHE=0 turns it off.',
  sources: [
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['PrefixCache', 'lookup_aligned', 'insert_aligned', 'evict', 'KV_PAGE_TOKENS', 'PREFIX_CACHE_DEFAULT_ENTRIES', 'PREFIX_CACHE_DEFAULT_MIB', 'server_prefix_cache_default'] },
    { path: 'crates/nexus-runtime/src/server.rs', symbols: ['enable_prefix_cache', 'server_prefix_cache_default'] },
  ],
  formula: 'kept = floor(earlier ÷ 16) × 16, if kept ≤ 16,384 and kept × memory ≤ 512 MiB, else 0;  read again = new prompt − kept',
  archetype: 'pipeline',
  nodes: ['Earlier prompt', 'Keep whole pages', 'Compare from start', 'Read the rest'],
  controls: [
    { id: 'shared', label: 'Shared start', min: 8, max: 20000, step: 8, value: 1000, unit: 'tokens' },
    { id: 'rest', label: 'New part', min: 1, max: 2000, step: 1, value: 50, unit: 'tokens' },
    { id: 'kib', label: 'Memory for each kept token', min: 4, max: 400, step: 4, value: 24, unit: 'KiB' },
  ],
  modes: [
    { id: 'server', label: 'Runtime server' },
    { id: 'shared-node', label: 'With the p2p-ai profile' },
  ],

  /**
   * @param {{shared:number, rest:number, kib:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'server' (the default) or 'shared-node' (prompt reuse is off).
   */
  model(p, mode) {
    const on = mode === 'server';
    const prompt = p.shared + p.rest;
    // insert_aligned: n = prompt.len() / align * align
    const whole = Math.floor(p.shared / PAGE) * PAGE;
    const needKib = whole * p.kib;
    // insert_aligned refuses an entry over the token limit or over the memory limit.
    const tooLong = whole > MAX_TOKENS;
    const tooBig = needKib > MAX_KIB;
    const kept = on && whole > 0 && !tooLong && !tooBig ? whole : 0;
    // lookup_aligned: the last token of a prompt is always worked out again. The new prompt is at least one token
    // longer than the shared start here, so this never cuts the shared pages.
    const reused = Math.min(kept, prompt - 1);
    const again = prompt - reused;

    let why;
    if (!on) why = 'With the p2p-ai profile several people share one runtime. A fast answer would tell one person that somebody else had sent the same text, so nothing is kept.';
    else if (whole === 0) why = `The earlier prompt has fewer than ${PAGE} tokens. It does not fill one page, so nothing is kept.`;
    else if (tooLong) why = `${n(whole)} tokens are more than the limit of ${n(MAX_TOKENS)} kept tokens, so this prompt is not kept at all.`;
    else if (tooBig) why = `The pages need ${n(Math.ceil(needKib / 1024))} MiB. That is more than the limit of 512 MiB, so this prompt is not kept at all.`;
    else why = `${n(whole / PAGE)} full pages are kept, up to ${ENTRIES} prompts at a time. When a limit is reached, the prompt that was not used for the longest time goes first.`;

    const state = reused > 0 ? 'ok' : (on ? 'warn' : 'bad');
    return {
      metric: { label: 'Tokens reused', value: reused, unit: 'tokens', limit: prompt },
      steps: [
        {
          title: 'The earlier prompt is worked out',
          text: `The model reads ${n(p.shared)} tokens and stores a key and a value for each token in every layer. Models that also carry a running state, such as state-space models, are left out.`,
          node: 0,
          state: 'ok',
          kv: [['Earlier prompt', `${n(p.shared)} tokens`], ['Memory for a token', `${p.kib} KiB`]],
        },
        {
          title: 'Whole pages are kept',
          text: why,
          node: 1,
          state,
          kv: [
            ['Tokens in full pages', n(whole)],
            ['Memory they need', `${n(Math.ceil(needKib / 1024))} MiB`, tooBig ? 'warn' : 'good'],
            ['Kept', kept > 0 ? `${n(kept / PAGE)} pages` : 'nothing', kept > 0 ? 'good' : 'warn'],
          ],
          meter: {
            title: 'Memory for kept prompts (512 MiB)',
            total: MAX_KIB,
            parts: [{ value: Math.min(needKib, MAX_KIB), cls: tooBig ? 'over' : 'ok' }],
            left: `Needs ${n(Math.ceil(needKib / 1024))} MiB`,
            right: 'Limit 512 MiB',
          },
        },
        {
          title: 'The new prompt is compared from its start',
          text: reused > 0
            ? 'The runtime counts how many tokens are the same from the first one on, and rounds down to whole pages. One changed word near the start would end the match there.'
            : 'There is no kept prompt with the same start, so nothing can be reused.',
          node: 2,
          state,
          kv: [['New prompt', `${n(prompt)} tokens`], ['Same from the start', kept > 0 ? `${n(reused)} tokens` : 'nothing', reused > 0 ? 'good' : 'warn']],
        },
        {
          title: 'Only the rest is read',
          text: reused > 0
            ? `The model reads ${n(again)} tokens in place of ${n(prompt)}. The answer is the same as without reuse, because the kept pages hold exactly what would be worked out again.`
            : `The model reads all ${n(prompt)} tokens.`,
          node: 3,
          state,
          kv: [['Reused', n(reused), reused > 0 ? 'good' : 'warn'], ['Read again', n(again)]],
          meter: {
            title: 'Tokens of the new prompt',
            total: prompt,
            parts: [{ value: reused, cls: 'ok' }, { value: again, cls: 'over' }],
            left: `Reused ${n(reused)}`,
            right: `Read ${n(again)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from insert_aligned and lookup_aligned.
  // 1. 1000 ÷ 16 = 62.5, so 62 pages = 992 tokens. 992 × 24 KiB = 23,808 KiB, under 524,288. Reused: 992.
  // 2. 8 tokens do not fill a page of 16. Reused: 0.
  // 3. 17,000 ÷ 16 = 1062.5, so 1062 pages = 16,992 tokens, over 16,384. Not kept. Reused: 0.
  // 4. 112 KiB a token: 4680 ÷ 16 = 292.5, so 292 pages = 4672 tokens. 4672 × 112 = 523,264 KiB, under 524,288. Reused: 4672.
  // 5. 112 KiB a token: 4704 ÷ 16 = 294 pages = 4704 tokens. 4704 × 112 = 526,848 KiB, over 524,288. Reused: 0.
  // 6. The p2p-ai profile keeps nothing. Reused: 0.
  checks: [
    { params: { shared: 1000, rest: 50, kib: 24 }, mode: 'server', metric: 992, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { shared: 8, rest: 50, kib: 24 }, mode: 'server', metric: 0, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { shared: 17000, rest: 50, kib: 24 }, mode: 'server', metric: 0, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { shared: 4680, rest: 50, kib: 112 }, mode: 'server', metric: 4672 },
    { params: { shared: 4704, rest: 50, kib: 112 }, mode: 'server', metric: 0 },
    { params: { shared: 1000, rest: 50, kib: 24 }, mode: 'shared-node', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
  ],
};
