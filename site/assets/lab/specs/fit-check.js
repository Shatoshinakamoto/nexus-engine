/**
 * File: site/assets/lab/specs/fit-check.js
 * Purpose: Visual Lab spec for the check that says whether a model fits in the memory of a computer. It follows
 *          `verdict` in crates/nexus-runtime/src/fit_facts.rs and the same sum in the desktop app, `fit_verdict` and
 *          `fit_badge` in claude-rust/core/src/hub.rs.
 * Inputs:  slider values (weights in memory, free memory, conversation memory per token) cleaned by
 *          ../studio-model.js, and the case (length of the conversation, or only the file size is known).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so one
 *           run costs the same for every setting (CWE-400).
 * Source of every constant: `verdict` counts weights × 110 ÷ 100, plus conversation memory per token × tokens, plus
 *          256 MiB (`256u128 << 20`). It says "fits" up to 70 % of the free memory, "tight" up to 85 % and "wont-fit"
 *          above that. The default length is 4096 tokens: `DEFAULT_FIT_CTX` in
 *          crates/nexus-runtime/src/fit_route_http.rs and `SHELF_CTX` in claude-rust/core/src/hub_shelf.rs.
 * Slider positions at the start are only examples; the source has no default for them.
 * On by default: the badges of the built-in model list (`to_value` in claude-rust/core/src/hub_shelf.rs) need no network
 *          and count only the file size. Online search and `hub_fit` ask `hub_allowed` first, and that setting
 *          (`allow_catalog_search`) is off until the person allows it.
 * Rounding: whole bytes as in the source, weights × 110 ÷ 100 rounded down, so a sum exactly on a line gives the same word.
 */

const KIB = 1024;
const MIB = 1024 * KIB;
const GIB = 1024 * MIB;
/** `verdict`: `resident_bytes * 110 / 100`, one tenth extra for the weights. */
const WEIGHT_PERCENT = 110;
/** `verdict`: `256u128 << 20`, a fixed 256 MiB for working memory. */
const HEADROOM = 256 * MIB;
/** `verdict`: "fits" while the sum is at most 70 % of the free memory. */
const FITS_PERCENT = 70;
/** `verdict`: "tight" while it is at most 85 %. */
const TIGHT_PERCENT = 85;
/** Tokens counted in each case. 4096 is the default; `size-only` counts no conversation, as `fit_verdict(size, 0, ..)`. */
const CTX = { 'ctx-4096': 4096, 'ctx-32768': 32768, 'size-only': 0 };

/** 1638.4 -> "1,638.4", without the reader's own number format, so every reader sees the same text. */
const num = (v, digits) => {
  const [whole, rest] = v.toFixed(digits).split('.');
  const frac = rest ? rest.replace(/0+$/, '') : '';
  return whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (frac ? `.${frac}` : '');
};
/** Bytes as MiB below 1 GiB, else as GiB. */
const size = (bytes) => (bytes >= GIB ? `${num(bytes / GIB, 2)} GiB` : `${num(bytes / MIB, 1)} MiB`);

/** The word of `verdict` with the badge text of `fit_badge` and the step state shown for it. */
const ANSWERS = {
  fits: { badge: 'Fits this PC', state: 'ok', cls: 'good', bar: 'ok' },
  tight: { badge: 'Tight fit', state: 'warn', cls: 'warn', bar: 'warn' },
  'wont-fit': { badge: 'Likely too large', state: 'bad', cls: 'bad', bar: 'over' },
};

export default {
  id: 'fit-check',
  title: 'Will this model fit on this computer?',
  summary: 'Before you download a model, NEXUS adds up the memory it would need and compares the sum with the memory that is free now. The answer is one of three: it fits, it is a tight fit, or it is likely too large.',
  status: 'on',
  statusNote: 'On in the desktop app for its built-in model list. For online search and the exact check, first allow "Search model catalogs" in Settings. It is advice and blocks no download. The route GET /v1/nexus/fit needs NEXUS_FIT_ROUTE=1.',
  sources: [
    { path: 'crates/nexus-runtime/src/fit_facts.rs', symbols: ['verdict', 'FitVerdict', 'ram_needed_bytes', 'resident_bytes', 'kv_bytes_per_token', 'kv_bytes_at_ctx'] },
    { path: 'claude-rust/core/src/hub.rs', symbols: ['fit_verdict', 'fit_badge', 'variants'] },
    { path: 'claude-rust/core/src/hub_shelf.rs', symbols: ['SHELF_CTX', 'to_value', 'fit_verdict', 'fit_badge'] },
    { path: 'claude-rust/core/src/hub_bridge.rs', symbols: ['hub_fit', 'hub_allowed', 'fit_verdict'] },
    { path: 'crates/nexus-runtime/src/fit_route_http.rs', symbols: ['DEFAULT_FIT_CTX', 'NEXUS_FIT_ROUTE'] },
  ],
  formula: 'needed = weights × 1.10 + conversation per token × tokens + 256 MiB;  fits if needed ≤ 70% of free memory;  tight if ≤ 85%;  else too large',
  archetype: 'shield',
  nodes: ['Weights in memory', 'Conversation memory', 'Free memory', 'Answer'],
  controls: [
    { id: 'weights', label: 'Weights in memory', min: 0.5, max: 256, step: 0.5, value: 8, unit: 'GiB' },
    { id: 'free', label: 'Free memory', min: 1, max: 256, step: 1, value: 16, unit: 'GiB' },
    { id: 'kib', label: 'Conversation, per token', min: 0, max: 400, step: 4, value: 24, unit: 'KiB' },
  ],
  modes: [
    { id: 'ctx-4096', label: '4,096 tokens (default)' },
    { id: 'ctx-32768', label: '32,768 tokens' },
    { id: 'size-only', label: 'Only file size known' },
  ],

  /**
   * @param {{weights:number, free:number, kib:number}} p Clean slider values.
   * @param {string} mode One key of CTX: the conversation length that is counted.
   */
  model(p, mode) {
    const ctx = CTX[mode];
    const sizeOnly = mode === 'size-only';
    const weights = p.weights * GIB;
    const free = p.free * GIB;
    // verdict: need = resident * 110 / 100 + kv_per_token * ctx + 256 MiB
    const padded = Math.floor((weights * WEIGHT_PERCENT) / 100);
    const talk = p.kib * KIB * ctx;
    const need = padded + talk + HEADROOM;
    // verdict: need * 100 <= avail * 70 -> fits; need * 100 <= avail * 85 -> tight; else wont-fit
    let word = 'wont-fit';
    if (need * 100 <= free * FITS_PERCENT) word = 'fits';
    else if (need * 100 <= free * TIGHT_PERCENT) word = 'tight';
    const answer = ANSWERS[word];
    const fitsLine = (free * FITS_PERCENT) / 100;
    const tightLine = (free * TIGHT_PERCENT) / 100;

    let endText = 'The sum is over 85% of the free memory. The model probably does not fit next to your other programs. Pick a smaller version, or close other programs and check again.';
    if (word === 'fits') endText = 'The sum is at most 70% of the free memory. There is room left for the system and for other programs.';
    if (word === 'tight') endText = 'The sum is over 70% but at most 85% of the free memory. The model should fit, but little room is left for other programs.';

    return {
      metric: { label: 'Memory needed', value: need / GIB, unit: 'GiB', limit: tightLine / GIB },
      steps: [
        {
          title: 'The weights are counted',
          text: sizeOnly
            ? 'Only the size of the file is known, so it stands for the weights in memory. The check adds one tenth.'
            : 'The check reads the header at the start of the model file and works out how much memory the weights take after loading. Then it adds one tenth.',
          node: 0,
          state: 'ok',
          kv: [[sizeOnly ? 'Size of the file' : 'Weights in memory', size(weights)], ['With one tenth more', size(padded), 'hot']],
        },
        {
          title: sizeOnly ? 'The conversation is not counted yet' : 'The conversation is counted',
          text: sizeOnly
            ? 'The file size does not say how much memory a conversation takes, so it counts as zero. For a GGUF file, "Check exact fit" in the app reads the header and counts it.'
            : 'A model keeps notes about every token of the conversation. A token is a short piece of text. The check counts the notes for the full length, plus a fixed 256 MiB for working memory.',
          node: 1,
          state: 'ok',
          kv: [
            ['Tokens counted', num(ctx, 0)],
            ['Conversation memory', size(talk), 'hot'],
            ['Working memory', size(HEADROOM)],
          ],
        },
        {
          title: 'The sum is compared with free memory',
          text: 'Not all free memory may be used. Up to 70% counts as a good fit. Up to 85% is tight. The rest stays free for the system and other programs.',
          node: 2,
          state: answer.state,
          kv: [['Free now', size(free)], ['Good fit up to 70%', size(fitsLine), 'good'], ['Tight up to 85%', size(tightLine), 'warn']],
          meter: {
            title: 'Needed, out of free memory',
            total: free,
            parts: [{ value: Math.min(need, free), cls: answer.bar }],
            marks: [{ value: fitsLine }, { value: tightLine }],
            left: `Needed ${size(need)}`,
            right: `Free ${size(free)}`,
          },
        },
        {
          title: `The answer: ${answer.badge}`,
          text: endText,
          node: 3,
          state: answer.state,
          kv: [['Badge in the app', answer.badge, answer.cls], ['Word in the engine', word]],
          table: {
            title: 'The sum',
            head: ['Part', 'Memory'],
            rows: [
              { cells: ['Weights and one tenth', size(padded)] },
              { cells: ['Conversation', size(talk)] },
              { cells: ['Working memory', size(HEADROOM)] },
              { cells: ['Needed', size(need)], cls: answer.cls },
            ],
          },
        },
      ],
    };
  },

  // Worked by hand from `verdict` in fit_facts.rs. All sizes in GiB; 256 MiB = 0.25. With 16 free: 70 % = 11.2, 85 % = 13.6.
  // 1. 8 × 1.1 = 8.8. Conversation 24 KiB × 4,096 = 96 MiB = 0.09375. Sum 9.14375 ≤ 11.2: fits.
  // 2. 10 × 1.1 = 11, no conversation, + 0.25 = 11.25. Over 11.2, at most 13.6: tight. (Also a case of the source's own tests.)
  // 3. 15 × 1.1 = 16.5, + 0.25 = 16.75. Over 13.6: wont-fit. (Also a case of the source's own tests.)
  // 4. 8.8 + 200 KiB × 32,768 = 6.25, + 0.25 = 15.3. Over 13.6: wont-fit. The same model fits in check 1.
  // 5. 8.8 + 112 KiB × 32,768 = 3.5, + 0.25 = 12.55. Over 11.2, at most 13.6: tight.
  // 6. 5.5 × 1.1 = 6.05, + 0.25 = 6.3. With 9 free, 70 % is 6.3 too. The rule is "at most 70 %", so it still fits.
  checks: [
    { params: { weights: 8, free: 16, kib: 24 }, mode: 'ctx-4096', metric: 9.14375, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { weights: 10, free: 16, kib: 24 }, mode: 'size-only', metric: 11.25, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { weights: 15, free: 16, kib: 24 }, mode: 'size-only', metric: 16.75, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { weights: 8, free: 16, kib: 200 }, mode: 'ctx-32768', metric: 15.3, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { weights: 8, free: 16, kib: 112 }, mode: 'ctx-32768', metric: 12.55, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { weights: 5.5, free: 9, kib: 24 }, mode: 'size-only', metric: 6.3, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
