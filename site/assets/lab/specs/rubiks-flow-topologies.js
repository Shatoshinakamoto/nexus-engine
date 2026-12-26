/**
 * File: site/assets/lab/specs/rubiks-flow-topologies.js
 * Purpose: Visual Lab spec for the ways a new token can go through the layers of a model in the code that writes
 *          answers. It follows `GenSession::begin_step` and `complete_step`, `early_exit_drafts` and
 *          `forward_chain` in crates/nexus-runtime/src/engine.rs: one token through all layers, a short trip through
 *          the first layers that guesses tokens, or guesses copied from earlier text. A full trip checks all guesses.
 * Inputs:  slider values (layers, guesses in a round, right guesses) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so one
 *           run costs the same for every setting (CWE-400).
 * Source of every constant: a short trip uses three quarters of the layers, `(layers_n * 3 / 4).max(1)`, and
 *          `MAX_EARLY_EXIT_DRAFT` = 16 guesses at most, both in engine.rs; 4 guesses in a round is the default that
 *          `SpecOptions::from_env` sets for early exit; `PromptLookupConfig::default` in speculative.rs looks for the
 *          last 6 tokens (`ngram_n`) and copies up to 10 (`draft_m`); `MIN_PROPOSED` = 24 guesses and
 *          `MIN_ACCEPT_PCT` = 15 percent in spec_auto_off.rs.
 * Not modelled: the last normalisation and the output table, which run once for every token that is guessed or checked;
 *          models with a running state, for which `begin_session` leaves both ways of guessing off by default.
 */

/** Guesses a session must have made before it can be judged: `MIN_PROPOSED`. */
const MIN_PROPOSED = 24;
/** Below this share of right guesses the guessing stops: `MIN_ACCEPT_PCT`. */
const MIN_ACCEPT_PCT = 15;
/** Tokens the copy method looks for: `ngram_n` of `PromptLookupConfig::default`. */
const NGRAM = 6;

/** Guesses in a round for early exit when NEXUS_SPEC_DRAFT is not set: `SpecOptions::from_env`. */
const DEFAULT_DRAFT_EARLY = 4;
/** Copied tokens in a round when NEXUS_SPEC_DRAFT is not set: `draft_m` of `PromptLookupConfig::default`. */
const DEFAULT_DRAFT_COPY = 10;

/** 12345 -> "12,345", the same text for every reader. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** One digit after the point at most. */
const one = (v) => n(Math.round(v * 10) / 10);
/** "1 token", "2 tokens". */
const many = (v, word) => `${n(v)} ${word}${v === 1 ? '' : 's'}`;

export default {
  id: 'rubiks-flow-topologies',
  title: 'Three ways a new token can go through the layers',
  summary: 'A model writes an answer token by token (a token is a piece of a word). Each token normally goes through all layers. The runtime can also guess some tokens first and then check them all in one trip. That changes which layers run, in which order and how often.',
  status: 'opt-in',
  statusNote: 'One token at a time is the default. NEXUS_SPECULATIVE=early-exit or prompt-lookup turns guessing on, and NEXUS_SPEC_DRAFT sets the guesses in a round. Only at temperature 0, without a repetition penalty and without NEXUS_BATCHING=1.',
  sources: [
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['SpecOptions', 'early_exit_drafts', 'forward_token_layers', 'forward_chain', 'chain_takes_batched_pass', 'begin_step', 'complete_step', 'MAX_EARLY_EXIT_DRAFT'] },
    { path: 'crates/nexus-runtime/src/speculative.rs', symbols: ['PromptLookupConfig', 'PromptLookupDrafter', 'verify_greedy_speculative_step'] },
    { path: 'crates/nexus-runtime/src/spec_auto_off.rs', symbols: ['MIN_PROPOSED', 'MIN_ACCEPT_PCT', 'should_stop'] },
  ],
  formula: 'layer runs for a token = (guesses × short trip + (guesses + 1) × layers) ÷ (1 + right guesses);  short trip = floor(layers × 3 ÷ 4), or 0 when guesses are copied from the text',
  archetype: 'wave',
  nodes: ['Next token', 'Guess ahead', 'Check in all layers', 'Keep what is right'],
  controls: [
    { id: 'layers', label: 'Layers in the model', min: 4, max: 96, step: 1, value: 32, unit: 'layers' },
    { id: 'guesses', label: 'Guesses in a round', min: 1, max: 16, step: 1, value: 4, unit: 'guesses' },
    { id: 'right', label: 'Right guesses', min: 0, max: 16, step: 1, value: 2, unit: 'guesses' },
  ],
  modes: [
    { id: 'plain', label: 'One token at a time' },
    { id: 'early-exit', label: 'Guess with first layers' },
    { id: 'prompt-lookup', label: 'Guess by copying text' },
  ],

  /**
   * @param {{layers:number, guesses:number, right:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'plain' (default), 'early-exit' or 'prompt-lookup' (values of NEXUS_SPECULATIVE).
   */
  model(p, mode) {
    const plain = mode === 'plain';
    const early = mode === 'early-exit';
    const d = plain ? 0 : p.guesses;
    // There cannot be more right guesses than guesses.
    const right = Math.min(p.right, d);
    // begin_session: exit = (layers_n * 3 / 4).max(1)
    const exit = early ? Math.max(1, Math.floor((p.layers * 3) / 4)) : 0;
    // early_exit_drafts: one short trip for each guess, layers 0..exit, one token at a time.
    const guessRuns = d * exit;
    // step: forward_chain over the sure token and all guesses, all layers.
    const checkRuns = (d + 1) * p.layers;
    const total = guessRuns + checkRuns;
    // complete_step: the sure token and the right guesses before the first wrong one are kept.
    const kept = 1 + right;
    const each = total / kept;
    // should_stop: proposed >= MIN_PROPOSED and accepted * 100 < proposed * MIN_ACCEPT_PCT
    const stops = !plain && right * 100 < d * MIN_ACCEPT_PCT;
    const rounds = plain ? 0 : Math.ceil(MIN_PROPOSED / d);

    const rows = [];
    if (early) rows.push({ cells: [d === 1 ? '1' : `1 to ${d}`, `1 to ${exit}`, d === 1 ? '1 token' : '1 token in each trip'] });
    rows.push({ cells: [String((early ? d : 0) + 1), `1 to ${p.layers}`, many(d + 1, 'token')], cls: 'good' });

    let guessText;
    if (plain) guessText = 'No guess is made. The token goes straight through the model.';
    else if (early) guessText = `The model runs only its first ${exit} of ${p.layers} layers and takes the most likely token as a guess. It does this ${d === 1 ? 'once' : `${d} times`}, each time from the last guess. What these layers stored for the guesses is thrown away again.`;
    else guessText = `The runtime looks for an earlier place in the text with the same last ${NGRAM} tokens and copies what came after it. No layer runs for this. If there is no such place, the round is a normal single token.`;

    let endText;
    if (plain) endText = 'One trip gives one token. This is what the runtime does unless you change the setting.';
    else if (stops) endText = `Fewer than ${MIN_ACCEPT_PCT} of 100 guesses are right. After ${MIN_PROPOSED} guesses (${many(rounds, 'round')}) the runtime stops guessing for the rest of the answer and goes on with one token at a time.`;
    else if (right < d) endText = `The first wrong guess ends the round. Of ${d} guesses ${d - right} did not count, so part of the work was for nothing. The text is the same as without guessing.`;
    else endText = 'All guesses are right, so one full trip gives several tokens. The text is the same as without guessing.';

    return {
      metric: { label: 'Layer runs for a token', value: each, unit: 'layer runs' },
      steps: [
        {
          title: 'The next token is picked',
          text: 'The last trip already showed which token comes next, so this one is sure. It still has to go through the layers before the token after it can be picked.',
          node: 0,
          state: 'ok',
          kv: [['Sure tokens', 1, 'good'], ['Layers in the model', p.layers]],
        },
        {
          title: plain ? 'Nothing is guessed' : 'More tokens are guessed',
          text: guessText,
          node: 1,
          state: 'ok',
          kv: [
            ['Guesses', d],
            ['Guesses by default', plain ? 0 : (early ? DEFAULT_DRAFT_EARLY : DEFAULT_DRAFT_COPY)],
            ['Layers for one guess', exit],
            ['Layer runs for guessing', n(guessRuns), guessRuns > 0 ? 'warn' : 'good'],
          ],
        },
        {
          title: plain ? 'The token goes through all layers' : 'All of them go through all layers',
          text: plain
            ? `The token visits layer 1, then layer 2, up to layer ${p.layers}. Each layer needs the result of the layer before.`
            : `The sure token and the guesses go through all ${p.layers} layers. When the model fits in half of the memory they go side by side, layer by layer. A larger model takes them one after another.`,
          node: 2,
          state: 'ok',
          kv: [['Layer runs for the check', n(checkRuns)]],
          table: { title: 'Trips in one round', head: ['Trip', 'Layers', 'Tokens'], rows },
        },
        {
          title: plain ? 'One token is done' : (stops ? 'Guessing is switched off' : 'Right guesses are kept'),
          text: endText,
          node: 3,
          state: stops ? 'bad' : (right < d ? 'warn' : 'ok'),
          kv: [
            ['Tokens from this round', kept, kept > 1 ? 'good' : undefined],
            ['Layer runs in this round', n(total)],
            ['Full trips for a token', one(1 / kept) === '0' ? 'under 0.1' : one(1 / kept)],
            ['One token at a time', many(p.layers, 'layer run')],
          ],
          meter: {
            title: 'Layer runs in this round',
            total,
            parts: [{ value: guessRuns, cls: 'warn' }, { value: checkRuns, cls: 'ok' }],
            left: `Guess ${n(guessRuns)}`,
            right: `Check ${n(checkRuns)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from early_exit_drafts, step and complete_step.
  // 1. One token at a time: 1 token through 32 layers = 32.
  // 2. First layers: 32 × 3 ÷ 4 = 24. 4 guesses × 24 = 96. Check: 5 tokens × 32 = 160. Together 256. Kept: 1 + 2 = 3.
  //    256 ÷ 3 = 85.333. 2 of 4 is 50 percent, so guessing goes on. 2 guesses are thrown away.
  // 3. Copying: 0 + 160 = 160. 160 ÷ 3 = 53.333.
  // 4. Copying, 10 guesses, all right: 11 × 32 = 352, kept 11, 352 ÷ 11 = 32. Nothing is thrown away.
  // 5. First layers of 10: floor(7.5) = 7. 8 × 7 = 56, check 9 × 10 = 90, together 146, kept 2: 73.
  //    1 of 8 is 12.5 percent, under 15, so guessing stops.
  checks: [
    { params: { layers: 32, guesses: 4, right: 2 }, mode: 'plain', metric: 32, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { layers: 32, guesses: 4, right: 2 }, mode: 'early-exit', metric: 85.3333, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { layers: 32, guesses: 4, right: 2 }, mode: 'prompt-lookup', metric: 53.3333, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { layers: 32, guesses: 10, right: 10 }, mode: 'prompt-lookup', metric: 32, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { layers: 10, guesses: 8, right: 1 }, mode: 'early-exit', metric: 73, states: ['ok', 'ok', 'ok', 'bad'] },
  ],
};
