/**
 * File: site/assets/lab/specs/paged-kv-speculative-serving.js
 * Purpose: Visual Lab spec for guessing ahead with prompt lookup. The runtime copies a guess from earlier in the same
 *          text, and the model checks all guessed tokens in one pass. The lab follows `PromptLookupDrafter` and
 *          `verify_greedy_speculative_step` (speculative.rs), the rule that turns guessing off (spec_auto_off.rs)
 *          and the rule that changes the guess length (spec_adaptive.rs), called from `begin_step` and
 *          `complete_step` in crates/nexus-runtime/src/engine.rs.
 * Inputs:  slider values (right guesses in a round, longest guess, rounds) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); at most
 *           40 rounds with 63 lengths each (CWE-400).
 * Source of every constant: `ngram_n` = 6 and `draft_m` = 10 (`PromptLookupConfig`) and
 *          `PROMPT_LOOKUP_MAX_DRAFT_M` = 64 in speculative.rs; `MIN_PROPOSED` = 24 and `MIN_ACCEPT_PCT` = 15 in
 *          spec_auto_off.rs; `DECAY` = 0.25, `PRIOR_SLOPE` = 0.1, `MAX_WIDTH` = 64 and the starting counts 1 of 2
 *          (`DraftTuner::new`) in spec_adaptive.rs.
 * Assumptions of this lab: every round finds a repeat, and every round has the same number of right guesses. The
 *          adaptive rule uses the built-in cost estimate `PRIOR_SLOPE`. A real run replaces it with its own timings.
 * What is left out: the reuse of an earlier prompt (its own lab), the other ways to guess (suffix, early-exit, mtp and
 *          a draft model), the cut of a guess at the end of an answer, and the cases without any guess: a temperature
 *          above 0, a repetition penalty, or the batching scheduler, which always uses `SpecOptions::off`.
 */

/** Tokens the lookup compares: `ngram_n` in `PromptLookupConfig`. */
const KEY = 6;
/** Longest guess by default: `draft_m` in `PromptLookupConfig`. */
const DRAFT = 10;
/** Longest guess that can be set: `PROMPT_LOOKUP_MAX_DRAFT_M`. */
const DRAFT_MAX = 64;
/** Guessed tokens needed before the rule may stop guessing: `MIN_PROPOSED`. */
const MIN_PROPOSED = 24;
/** Guessing stops when fewer than this many percent were right: `MIN_ACCEPT_PCT`. */
const MIN_PCT = 15;
/** Weight of the newest round in the running average: `DECAY`. */
const DECAY = 0.25;
/** Extra cost of one more token in a pass, before anything was timed: `PRIOR_SLOPE`. */
const SLOPE = 0.1;
/** Most tokens in one pass for the adaptive rule: `MAX_WIDTH`. */
const MAX_WIDTH = 64;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 token", "2 tokens". */
const count = (v, one, many) => `${n(v)} ${v === 1 ? one : many}`;

/** `should_stop`: enough tokens were guessed and too few of them were right. Whole numbers, as in the source. */
const shouldStop = (guessed, kept) => guessed >= MIN_PROPOSED && kept * 100 < guessed * MIN_PCT;

/**
 * `DraftTuner::choose` with the built-in cost estimate: the length with the most expected tokens for its cost.
 * @param {number} a Share of right guesses so far (0.01 to 0.99).
 * @param {number} maxK Longest guess allowed.
 */
function chooseLength(a, maxK) {
  let best = 0;
  let bestRate = 1; // length 0: one token for a cost of 1
  for (let k = 1; k <= Math.min(maxK, MAX_WIDTH - 1); k++) {
    const expected = (1 - a ** (k + 1)) / (1 - a);
    const rate = expected / (1 + SLOPE * k); // a pass with k guesses holds k + 1 tokens
    if (rate > bestRate) { best = k; bestRate = rate; }
  }
  return best;
}

export default {
  id: 'paged-kv-speculative-serving',
  title: 'Guessing ahead from the text itself',
  summary: 'A model writes one token (a piece of a word) at a time. When the last few tokens appeared earlier in the text, the runtime copies what followed them as a guess. The model checks the whole guess in one pass and keeps the part that is right.',
  status: 'opt-in',
  statusNote: 'Set NEXUS_SPECULATIVE=prompt-lookup, or (main branch since 26 December 2026) save speculative_decoding. Only at temperature 0 and without a repetition penalty. NEXUS_SPEC_DRAFT sets the longest guess, NEXUS_SPEC_AUTO_OFF=0 never stops.',
  sources: [
    { path: 'crates/nexus-runtime/src/speculative.rs', symbols: ['PromptLookupConfig', 'PromptLookupDrafter', 'draft', 'ngram_n', 'draft_m', 'PROMPT_LOOKUP_MAX_DRAFT_M', 'verify_greedy_speculative_step'] },
    { path: 'crates/nexus-runtime/src/spec_auto_off.rs', symbols: ['MIN_PROPOSED', 'MIN_ACCEPT_PCT', 'should_stop', 'enabled'] },
    { path: 'crates/nexus-runtime/src/spec_adaptive.rs', symbols: ['DraftTuner', 'choose', 'expected_tokens', 'on_complete', 'DECAY', 'PRIOR_SLOPE', 'MAX_WIDTH'] },
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['SpecOptions', 'SpecReport', 'begin_step', 'complete_step', 'auto_off'] },
  ],
  formula: 'kept in a round = right guesses before the first wrong one;  guessing stops when guessed ≥ 24 and kept × 100 < guessed × 15',
  archetype: 'pipeline',
  nodes: ['Find a repeat', 'Copy a guess', 'Check in one pass', 'Count and decide'],
  controls: [
    { id: 'right', label: 'Right guesses in a round', min: 0, max: 20, step: 1, value: 3, unit: 'tokens' },
    { id: 'longest', label: 'Longest guess', min: 1, max: DRAFT_MAX, step: 1, value: DRAFT, unit: 'tokens' },
    { id: 'rounds', label: 'Rounds', min: 1, max: 40, step: 1, value: 8, unit: 'rounds' },
  ],
  modes: [
    { id: 'fixed', label: 'Fixed guess length (default)' },
    { id: 'adaptive', label: 'Guess length adapts' },
    { id: 'never-stop', label: 'Never stop guessing' },
  ],

  /**
   * @param {{right:number, longest:number, rounds:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'fixed' (the default), 'adaptive' (NEXUS_SPEC_ADAPTIVE=1) or 'never-stop' (NEXUS_SPEC_AUTO_OFF=0).
   */
  model(p, mode) {
    const adaptive = mode === 'adaptive';
    const mayStop = mode !== 'never-stop';
    let guessed = 0;
    let kept = 0;
    let stoppedAt = 0; // the first round without a guess, 0 = never
    let acc = 1; // DraftTuner::new starts with 1 right guess of 2
    let prop = 2;
    let first = 0;
    let last = 0;
    const rows = [];
    for (let r = 1; r <= p.rounds; r++) {
      // begin_step: the rule is asked first, with the totals of all rounds before this one.
      if (!stoppedAt && mayStop && shouldStop(guessed, kept)) stoppedAt = r;
      if (stoppedAt) {
        rows.push({ cells: [r, 'no guess', 0, 1], cls: 'dim' });
        continue;
      }
      const share = Math.min(0.99, Math.max(0.01, acc / prop));
      const length = adaptive ? Math.max(1, chooseLength(share, p.longest)) : p.longest;
      // verify_greedy_speculative_step: right guesses are kept up to the first wrong one.
      const good = Math.min(p.right, length);
      guessed += length;
      kept += good;
      if (adaptive) {
        acc = (1 - DECAY) * acc + DECAY * good;
        prop = (1 - DECAY) * prop + DECAY * length;
      }
      if (!first) first = length;
      last = length;
      rows.push({ cells: [r, length, good, good + 1], cls: good > 0 ? 'good' : 'warn' });
    }

    const written = p.rounds + kept;
    const wrong = guessed - kept;
    const low = kept * 100 < guessed * MIN_PCT;
    const stopsNext = !stoppedAt && mayStop && shouldStop(guessed, kept);
    const pct = `${Math.floor((kept * 1000) / guessed) / 10} %`;

    let lengthText;
    if (!adaptive) lengthText = `The runtime copies the ${count(p.longest, 'token', 'tokens')} that followed the repeat. Without a setting the longest guess is ${DRAFT}, and ${DRAFT_MAX} is the most you can set.`;
    else lengthText = `The length changes with the share of right guesses. ${first === last
      ? `Here it stays at ${count(last, 'token', 'tokens')}.`
      : `Here it starts at ${count(first, 'token', 'tokens')} and ends at ${n(last)}.`} It uses a built-in cost estimate. A real run uses its own timings.`;

    let decide;
    if (stoppedAt) decide = `After ${n(guessed)} guessed tokens fewer than ${MIN_PCT} % were right. Guessing turned itself off in round ${stoppedAt} and stays off for this answer.`;
    else if (stopsNext) decide = `${n(guessed)} tokens were guessed and fewer than ${MIN_PCT} % were right. The next round will not guess any more.`;
    else if (low && !mayStop) decide = `Fewer than ${MIN_PCT} % were right. The rule would stop after ${MIN_PROPOSED} guessed tokens, but it was switched off, so guessing goes on.`;
    else if (low) decide = `Fewer than ${MIN_PCT} % were right so far. The rule waits until ${MIN_PROPOSED} tokens were guessed before it decides.`;
    else decide = `At least ${MIN_PCT} % of the guessed tokens were right, so guessing goes on.`;

    let decideState = 'ok';
    if (stoppedAt) decideState = 'bad';
    else if (low) decideState = 'warn';

    return {
      metric: { label: 'Guessed tokens kept', value: kept, unit: 'tokens', limit: guessed },
      steps: [
        {
          title: 'Look for the same words earlier in the text',
          text: `The runtime takes the last ${KEY} tokens and looks for the newest place before them where the same ${KEY} stood. This lab assumes that every round finds one. Without a repeat there is no guess in that round.`,
          node: 0,
          state: 'ok',
          kv: [['Tokens compared', KEY], ['Rounds in this lab', p.rounds]],
        },
        {
          title: 'Copy what came next as a guess',
          text: lengthText,
          node: 1,
          state: 'ok',
          kv: [
            ['Longest guess allowed', count(p.longest, 'token', 'tokens')],
            ['Guess in the first round', count(first, 'token', 'tokens')],
            ['Guess in the last round', stoppedAt ? 'none' : count(last, 'token', 'tokens'), stoppedAt ? 'warn' : undefined],
          ],
        },
        {
          title: 'Check the whole guess in one pass',
          text: kept > 0
            ? 'The model works out its own best token for every place. Guesses are kept as long as they are the same. From the first wrong one on, the rest is thrown away and removed from memory.'
            : 'The first guessed token was already wrong every time, so nothing was kept. The model still wrote its own token in each round.',
          node: 2,
          state: kept > 0 ? 'ok' : 'warn',
          kv: [
            ['Tokens guessed', n(guessed)],
            ['Kept', n(kept), kept > 0 ? 'good' : 'warn'],
            ['Thrown away', n(wrong)],
          ],
          table: { title: 'Rounds, one by one', head: ['Round', 'Guessed', 'Kept', 'Tokens written'], rows: rows.slice(0, 8) },
        },
        {
          title: 'Count the right guesses and decide',
          text: decide,
          node: 3,
          state: decideState,
          kv: [
            ['Right so far', pct, low ? 'warn' : 'good'],
            ['Limit to go on', `${MIN_PCT} % after ${MIN_PROPOSED} tokens`],
            ['Guessing', stoppedAt ? `off since round ${stoppedAt}` : (stopsNext ? 'off in the next round' : 'on'), stoppedAt || stopsNext ? 'warn' : 'good'],
          ],
          meter: {
            title: 'Guessed tokens',
            total: guessed,
            parts: [{ value: kept, cls: 'ok' }, { value: wrong, cls: 'over' }],
            marks: [{ value: (guessed * MIN_PCT) / 100 }],
            left: `Kept ${n(kept)}`,
            right: `Thrown away ${n(wrong)}`,
          },
        },
        {
          title: 'What the answer gained',
          text: `Each round writes one token of the model itself plus the kept guesses. The answer is the same as without guessing. A pass with a guess does more work than a plain one, so this is not a speed number.`,
          node: 3,
          state: low ? 'warn' : 'ok',
          kv: [
            ['Tokens written', n(written)],
            ['Passes used', n(p.rounds)],
            ['Tokens from guesses', n(kept), kept > 0 ? 'good' : 'warn'],
          ],
        },
      ],
    };
  },

  // Worked by hand from should_stop, choose and verify_greedy_speculative_step.
  // 1. 8 rounds of 10 guessed, 3 right: 80 guessed, 24 kept. 24 × 100 = 2,400 is not under 80 × 15 = 1,200, so it goes on.
  // 2. 1 right of 10: after round 2 only 20 were guessed (under 24). After round 3: 30 guessed, 3 kept, 300 < 450.
  //    Round 4 does not guess any more. Kept: 3.
  // 3. 2 right of 10: 20 % is not under 15 %. 8 rounds keep 16.
  // 4. As 2, but the rule is switched off: 8 rounds keep 8. 800 < 1,200, so the share is low.
  // 5. Adaptive: the start share is 1 ÷ 2 = 0.5. Expected tokens for their cost: length 1 gives 1.5 ÷ 1.1 = 1.364, length 2
  //    gives 1.75 ÷ 1.2 = 1.458, length 3 gives 1.875 ÷ 1.3 = 1.442. So 2 are guessed. 1 of 2 is right, the share stays
  //    0.5, and all 8 rounds are the same: 16 guessed, 8 kept.
  // 6. 2 rounds with no right guess: 20 guessed, 0 kept. 20 is under 24, so the rule still waits.
  // 7. A guess of 4 with 20 possible right tokens keeps all 4. 5 rounds keep 20.
  checks: [
    { params: { right: 3, longest: 10, rounds: 8 }, mode: 'fixed', metric: 24, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { right: 1, longest: 10, rounds: 8 }, mode: 'fixed', metric: 3, states: ['ok', 'ok', 'ok', 'bad', 'warn'] },
    { params: { right: 2, longest: 10, rounds: 8 }, mode: 'fixed', metric: 16, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { right: 1, longest: 10, rounds: 8 }, mode: 'never-stop', metric: 8, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { right: 1, longest: 10, rounds: 8 }, mode: 'adaptive', metric: 8, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { right: 0, longest: 10, rounds: 2 }, mode: 'fixed', metric: 0, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { right: 20, longest: 4, rounds: 5 }, mode: 'fixed', metric: 20 },
  ],
};
