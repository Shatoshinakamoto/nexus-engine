/**
 * File: site/assets/lab/specs/packer-memory-and-safeguards.js
 * Purpose: Visual Lab spec for the code that shortens the output of tools before a model reads it. Three things are
 *          shortened: a log line that is repeated, a progress line that was written over again and again, and a long
 *          block of text that was sent before. The lab follows `apply_request_token_knife` in
 *          crates/nexus-packer/src/rtk.rs. The last step shows the separate rule for how many words of background a
 *          question may get: `task_complexity` and `budget_for` in crates/nexus-packer/src/budget.rs.
 * Inputs:  slider values (repeats, lines to keep, files named) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on small whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           (CWE-400). The real code finds a repeated block by its SHA-256 fingerprint. This lab computes none.
 * Source of every constant: `RTK_MIN_DEDUP_CHARS` = 240 in rtk.rs; `MIN_WORDS` = 250 and `MAX_WORDS` = 2000 in
 *          budget.rs, with the factors 0.12 for each named file (6 at most), 0.10 for 200 words of question, the dead
 *          zone below 0.05 and 1.3 tokens for each word; the token counts follow `estimate_tokens` in nexus-airlock.
 * How tokens are counted: `estimate_tokens` counts a word of up to 6 characters as 1 token and a longer word as its
 *          length divided by 4, rounded up. The sentences that stand in for the left-out lines cost tokens too.
 * Made up for this lab: the example texts, and a question of 40 words that asks for one thing. "Lines to keep" has no
 *          default in the code. The caller must choose it; 1 is what the test in rtk.rs uses.
 * What is left out: colour codes of the terminal, which are removed too, and the other points of the budget rule
 *          (words such as "refactor", code blocks and lists in the question).
 */

/** Smallest block, in bytes, that is replaced when it comes again: `RTK_MIN_DEDUP_CHARS`. */
const MIN_BLOCK_BYTES = 240;
/** Fewest and most words of background: `MIN_WORDS` and `MAX_WORDS` in budget.rs. */
const MIN_WORDS = 250;
const MAX_WORDS = 2000;
/** Most named files that count: `paths.min(6)` in `task_complexity`. */
const MAX_FILES = 6;
/** The question of this lab has 40 words. `task_complexity` gives 0.10 x 40 / 200 = 0.02 for them, here in hundredths. */
const QUESTION_POINTS = 2;

/**
 * Log line "WARN retryable socket stall": WARN 1, retryable (9 characters) 3, socket 1, stall 1 = 6 tokens.
 * Its stand-in "[... RTK collapsed 39 identical line(s) ...]": 1 + 1 + 3 + 1 + 3 + 2 + 1 = 12 tokens.
 */
const LOG = { line: 6, standIn: 12 };
/** Progress line "Downloading model 50%": Downloading (11 characters) 3, model 1, 50% 1 = 5 tokens. */
const PROGRESS = { line: 5 };
/**
 * Block of 60 words with five letters: 60 x 5 + 59 spaces = 359 bytes, 60 tokens. Its stand-in
 * "[RTK-DEDUP sha256=<16 characters> tokens_saved=60]": 10 characters 3, 23 characters 6, 16 characters 4 = 13 tokens.
 */
const BLOCK = { tokens: 60, bytes: 359, standIn: 13 };

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 line", "2 lines". */
const count = (v, one, many) => `${n(v)} ${v === 1 ? one : many}`;

export default {
  id: 'packer-memory-and-safeguards',
  title: 'Shortening the output of tools',
  summary: 'Tools can print the same line a hundred times. A model would have to read all of it, piece by piece. This code keeps the first copies and puts one short sentence in place of the rest. Other text stays, apart from colour codes and lines that were written over.',
  status: 'experimental',
  statusNote: 'No server, app or command uses this shortening yet. Only its own tests call it. There is no switch. The word budget in the last step is called only by tests and by one experiment.',
  sources: [
    { path: 'crates/nexus-packer/src/rtk.rs', symbols: ['RTK_MIN_DEDUP_CHARS', 'strip_ansi_and_terminal_noise', 'compact_boilerplate_logs', 'RtkSessionSkillDeduplicator', 'deduplicate_session_blocks', 'apply_request_token_knife'] },
    { path: 'crates/nexus-packer/src/budget.rs', symbols: ['MIN_WORDS', 'MAX_WORDS', 'mentioned_paths', 'task_complexity', 'budget_for'] },
    { path: 'crates/nexus-airlock/src/lib.rs', symbols: ['estimate_tokens'] },
  ],
  formula: 'tokens after = kept copies × tokens of one copy + tokens of the stand-in sentences;  words = 250 + points × 1,750, where points = 0.12 × files (6 at most) + 0.10 × question words ÷ 200',
  archetype: 'pipeline',
  nodes: ['Tool output', 'Clean lines', 'Fold repeats', 'What is left'],
  controls: [
    { id: 'repeats', label: 'The same text comes', min: 1, max: 200, step: 1, value: 40, unit: 'times' },
    { id: 'keep', label: 'Equal lines to keep', min: 1, max: 10, step: 1, value: 1, unit: 'lines' },
    { id: 'files', label: 'Files named in the question', min: 0, max: 10, step: 1, value: 1, unit: 'files' },
  ],
  modes: [
    { id: 'log-line', label: 'The same log line' },
    { id: 'progress', label: 'A progress line' },
    { id: 'block', label: 'A long block, sent again' },
  ],
  /**
   * @param {{repeats:number, keep:number, files:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'log-line' (compact_boilerplate_logs), 'progress' (strip_ansi_and_terminal_noise) or 'block'
   *                      (deduplicate_session_blocks).
   */
  model(p, mode) {
    let before;
    let after;
    let kept;
    let foldText;
    if (mode === 'log-line') {
      // compact_boilerplate_logs: the first `keep` copies stay, one sentence says how many are hidden.
      kept = Math.min(p.repeats, p.keep);
      before = p.repeats * LOG.line;
      after = kept * LOG.line + (p.repeats > p.keep ? LOG.standIn : 0);
      foldText = p.repeats > p.keep
        ? `The line comes ${p.repeats} times in a row. The first ${kept === 1 ? 'copy stays' : `${kept} copies stay`}. One sentence takes the place of the rest and says how many lines it hides: ${p.repeats - kept}.`
        : `The line comes ${count(p.repeats, 'time', 'times')} in a row and up to ${p.keep} may stay, so nothing is folded.`;
    } else if (mode === 'progress') {
      // strip_ansi_and_terminal_noise: of a line that was written over, only the last version stays.
      kept = 1;
      before = p.repeats * PROGRESS.line;
      after = PROGRESS.line;
      foldText = 'After the cleaning there is only one line, so there is nothing to fold.';
    } else {
      // deduplicate_session_blocks: the first copy stays, every later copy becomes one short mark.
      kept = 1;
      before = p.repeats * BLOCK.tokens;
      after = BLOCK.tokens + (p.repeats - 1) * BLOCK.standIn;
      foldText = p.repeats > 1
        ? `The first copy stays. Each of the ${count(p.repeats - 1, 'later copy', 'later copies')} becomes a short mark with a fingerprint of the text. That happens only to blocks of ${MIN_BLOCK_BYTES} bytes or more. This one has ${BLOCK.bytes}.`
        : 'The block comes for the first time, so it stays whole. Only a block that this conversation has seen before is replaced.';
    }
    const hidden = p.repeats - kept;
    const cleaned = mode === 'progress' && p.repeats > 1;
    const folded = mode !== 'progress' && hidden > 0;
    // apply_request_token_knife: tokens_saved never goes below 0, also when the stand-in is longer than the lines.
    const saved = Math.max(0, before - after);
    const longer = after > before;

    // task_complexity in hundredths, so that every sum is a whole number: 12 for each file, 2 for the question.
    const points = MAX_FILES >= p.files ? 12 * p.files + QUESTION_POINTS : 12 * MAX_FILES + QUESTION_POINTS;
    // budget_for: below 0.05 the question gets exactly the minimum.
    const words = MIN_WORDS + Math.round(((points < 5 ? 0 : points) * (MAX_WORDS - MIN_WORDS)) / 100);
    const budgetTokens = Math.ceil((words * 13) / 10);

    let resultText;
    if (longer) resultText = 'Here the sentence is longer than what it replaces, so the text has grown a little. The code reports 0 tokens saved in that case.';
    else if (saved > 0) resultText = 'The model reads fewer tokens. It can still see what the line or block said, because one copy is there.';
    else resultText = 'Nothing was saved, because nothing was left out or because the sentence costs as much as the lines did.';

    return {
      metric: { label: 'Tokens after shortening', value: after, unit: 'tokens' },
      steps: [
        {
          title: 'Read the output',
          text: 'A token is a piece of a word. The code guesses the number: a word of up to 6 characters is one token, a longer word is one token for every 4 characters.',
          node: 0,
          state: 'ok',
          kv: [
            ['Example text', mode === 'log-line' ? 'WARN retryable socket stall' : mode === 'progress' ? 'Downloading model 50%' : '60 words of five letters', 'hot'],
            ['Comes', count(p.repeats, 'time', 'times')],
            ['Tokens before', n(before)],
          ],
        },
        {
          title: 'Clean the lines',
          text: cleaned
            ? `A progress line is written over the old one again and again. ${count(p.repeats, 'version', 'versions')} came, and only the last one stays. That is what you would see on the screen.`
            : 'Colour codes and other hidden control characters are taken out. In a line that was written over again and again, only the last version stays. Here there is nothing to clean.',
          node: 1,
          state: cleaned ? 'warn' : 'ok',
          kv: [['Old versions left out', mode === 'progress' ? n(hidden) : '0', cleaned ? 'warn' : undefined]],
        },
        {
          title: 'Fold what is repeated',
          text: foldText,
          node: 2,
          state: folded ? 'warn' : 'ok',
          kv: [
            ['Copies kept', n(kept), 'good'],
            ['Copies replaced', folded ? n(hidden) : '0', folded ? 'warn' : undefined],
          ],
        },
        {
          title: 'What is never shortened',
          text: 'The first copy of a line or block always stays. A line is folded only when it equals the line before, letter for letter. Empty lines stay too. Error lines get no special care: an error that comes again and again is folded like any line.',
          node: 2,
          state: 'ok',
          kv: [['Smallest block replaced', `${MIN_BLOCK_BYTES} bytes`]],
        },
        {
          title: 'What the model gets',
          text: resultText,
          node: 3,
          state: longer ? 'bad' : 'ok',
          kv: [['Tokens before', n(before)], ['Tokens after', n(after), longer ? 'bad' : 'good'], ['Reported as saved', n(saved)]],
          meter: {
            title: 'Tokens left of the output',
            total: Math.max(before, after),
            parts: [{ value: after, cls: longer ? 'over' : 'used' }],
            marks: [{ value: before }],
            left: `${n(after)} after`,
            right: `${n(before)} before`,
          },
        },
        {
          title: 'A separate rule: room for background',
          text: 'Another function decides how many words of background a question may get. Named files make the question look harder and give more room, up to 6 files. This lab uses a question of 40 words. The rule does not change the folding above.',
          node: 3,
          state: 'ok',
          kv: [['Words of background', n(words), 'hot'], ['As tokens', n(budgetTokens)], ['Smallest and largest', `${MIN_WORDS} and ${n(MAX_WORDS)} words`]],
          meter: {
            title: 'Room for background',
            total: MAX_WORDS,
            parts: [{ value: words, cls: 'accent' }],
            marks: [{ value: MIN_WORDS }],
            left: `${n(words)} words`,
            right: `most ${n(MAX_WORDS)}`,
          },
        },
      ],
    };
  },
  // Worked by hand from rtk.rs with the token counts above.
  // 1. Log line, 40 times, keep 1: 1 x 6 + 12 = 18 tokens. Before: 40 x 6 = 240.
  // 2. Log line, 5 times, keep 10: nothing is folded. 5 x 6 = 30 tokens.
  // 3. Log line, 2 times, keep 1: 6 + 12 = 18 tokens, but before it was 2 x 6 = 12. The text has grown.
  // 4. Log line, 40 times, keep 3: 3 x 6 + 12 = 30 tokens.
  // 5. Progress line, 40 versions: only the last one stays, 5 tokens. Before: 200.
  // 6. Block, 3 times: 60 + 2 x 13 = 86 tokens. Before: 180.
  // 7. Block, once: 60 tokens, nothing to replace.
  checks: [
    { params: { repeats: 40, keep: 1, files: 1 }, mode: 'log-line', metric: 18, states: ['ok', 'ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { repeats: 5, keep: 10, files: 0 }, mode: 'log-line', metric: 30, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { repeats: 2, keep: 1, files: 1 }, mode: 'log-line', metric: 18, states: ['ok', 'ok', 'warn', 'ok', 'bad', 'ok'] },
    { params: { repeats: 40, keep: 3, files: 6 }, mode: 'log-line', metric: 30, states: ['ok', 'ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { repeats: 40, keep: 1, files: 1 }, mode: 'progress', metric: 5, states: ['ok', 'warn', 'ok', 'ok', 'ok', 'ok'] },
    { params: { repeats: 3, keep: 1, files: 1 }, mode: 'block', metric: 86, states: ['ok', 'ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { repeats: 1, keep: 1, files: 1 }, mode: 'block', metric: 60, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
