/**
 * File: site/assets/lab/specs/sweep-modes.js
 * Purpose: Visual Lab spec for reading a long document in parts. It follows `chunk_text` (how the text is cut) and
 *          the pass loop of `run_sweep_observed` (how many parts one pass shows and when the sweep ends) in
 *          crates/nexus-runtime/src/sweep_exec.rs.
 * Inputs:  slider values (length of the document, part size, parts in one pass) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79). The pass loop
 *           ends at `MAX_CYCLES` = 256 turns at the latest (CWE-400).
 * Source of every constant: sweep_exec.rs has `MAX_SLICES` = 4096, `MAX_CYCLES` = 256, `default_max_cycles` = 32,
 *          `default_slices_per_cycle` = 4, `MIN_EVIDENCE_CHARS` = 12 and the allowed part size 200 to 16,000 in
 *          `chunk_text`; `slice_chars` = 1500 is the default part size in server.rs and in the command line. When the caller
 *          names no part size, `slice_chars_for` takes a larger one for a long text, so that it stays below the limit.
 * Lab assumptions, not code: the document has no line or sentence end in the last third of a part, so all parts are full
 *          (a row shows the other extreme); no pass finds an answer; every pass fits into the memory of the model. The
 *          code also limits a part to 32 KiB and all text to 8 MiB (`MAX_SLICE_BYTES`, `MAX_TOTAL_BYTES`). Plain
 *          English text stays below both here.
 */

/** Most parts one document may have: `MAX_SLICES`. */
const MAX_SLICES = 4096;
/** Most passes of any sweep: `MAX_CYCLES`. */
const MAX_CYCLES = 256;
/** Passes allowed unless the caller sets another limit: `default_max_cycles`. */
const DEFAULT_MAX_CYCLES = 32;
/** Shortest quote that counts as proof: `MIN_EVIDENCE_CHARS`. */
const MIN_EVIDENCE_CHARS = 12;

/** 12345 -> "12,345", the same text for every reader. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 part", "2 parts"; "1 pass", "2 passes". */
const many = (v, word) => `${n(v)} ${word}${v === 1 ? '' : (word === 'pass' ? 'es' : 's')}`;

/** The loop of run_sweep_observed when no pass finds an answer: returns the parts shown in each pass. */
function passes(parts, per, doubling, cap) {
  const shown = [];
  let next = 0;
  while (next < parts && shown.length < cap) {
    // Schedule::Doubling: 1, 2, 4, ... parts, never more than slices_per_cycle. Schedule::Fixed: always that many.
    const want = doubling ? Math.min(2 ** Math.min(shown.length, 16), per) : per;
    const take = Math.min(want, parts - next);
    shown.push(take);
    next += take;
  }
  return shown;
}

export default {
  id: 'sweep-modes',
  title: 'Reading a long document in parts, pass by pass',
  summary: 'A document can be longer than what a model can hold at once. A sweep cuts it into parts and shows the model a few parts in each pass, the best matching ones first. The lab shows how many passes that takes when no pass finds the answer.',
  status: 'opt-in',
  statusNote: 'Runs only when you ask for it: the command "nexus-runtime sweep" with --model, --question and --file, or POST /v1/nexus/sweep/run. Reading until an answer is found is the default way of a sweep. The other ways are options.',
  sources: [
    { path: 'crates/nexus-runtime/src/sweep_exec.rs', symbols: ['chunk_text', 'run_sweep_observed', 'MAX_SLICES', 'MAX_CYCLES', 'default_max_cycles', 'default_slices_per_cycle', 'MIN_EVIDENCE_CHARS', 'slice_chars_for'] },
    { path: 'crates/nexus-runtime/src/retrieval_settings.rs', symbols: ['UntilAnswered'] },
    { path: 'crates/nexus-runtime/src/server.rs', symbols: ['slice_chars', 'handle_v1_nexus_sweep_run'] },
  ],
  formula: 'parts = document ÷ part size, rounded up;  each pass shows min(parts in a pass, parts left);  doubling: pass k shows min(2^(k − 1), parts in a pass);  stop when no part is left or at the pass limit',
  archetype: 'pipeline',
  nodes: ['Cut the document', 'Fill one pass', 'Pass after pass', 'Last pass'],
  controls: [
    { id: 'chars', label: 'Document length', min: 1000, max: 2000000, step: 1000, value: 60000, unit: 'characters' },
    { id: 'size', label: 'Part size', min: 200, max: 16000, step: 100, value: 1500, unit: 'characters' },
    { id: 'per', label: 'Parts in one pass', min: 1, max: 64, step: 1, value: 4, unit: 'parts' },
  ],
  modes: [
    { id: 'until', label: 'Until an answer is found' },
    { id: 'full', label: 'Read everything' },
    { id: 'doubling', label: 'Small first pass, then more' },
  ],

  /**
   * @param {{chars:number, size:number, per:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'until' (`SweepMode::UntilAnswered`), 'full' (`SweepMode::Full`) or 'doubling' (the first
   *                      with `Schedule::Doubling`).
   */
  model(p, mode) {
    const full = mode === 'full';
    const parts = Math.ceil(p.chars / p.size);
    // chunk_text looks for a break from floor = max_chars * 2 / 3 on, so the shortest part has floor + 1 characters.
    const shortest = Math.floor((p.size * 2) / 3) + 1;
    const most = p.chars <= p.size ? 1 : 1 + Math.ceil((p.chars - p.size) / shortest);
    const cutRows = [
      ['Parts, all full', n(parts), parts > MAX_SLICES ? 'bad' : 'hot'],
      ['Parts, all cut early', `up to ${n(most)}`, most > MAX_SLICES ? 'warn' : undefined],
      ['Most parts allowed', n(MAX_SLICES)],
      ['Text shown twice', 'none', 'good'],
    ];
    if (parts > MAX_SLICES) {
      return {
        metric: { label: 'Passes', value: 0, unit: 'passes' },
        steps: [
          { title: 'The document makes too many parts', text: `${n(parts)} parts are more than the ${n(MAX_SLICES)} the code allows. It refuses the document and asks for a larger part size.`, node: 0, state: 'bad', kv: cutRows },
          { title: 'No pass is prepared', text: 'The refusal comes before the model sees any text.', node: 1, state: 'bad', kv: [['Parts in the first pass', 0]] },
          { title: 'Nothing is read', text: 'Choose a larger part size or a shorter document. If you name no part size, the code takes a larger one by itself (main branch since 26 December 2026).', node: 2, state: 'bad', kv: [['Parts read', 0, 'bad']] },
          { title: 'There is no last pass', text: 'The caller gets an error text, not an empty answer.', node: 3, state: 'bad', kv: [['Passes', 0]] },
        ],
      };
    }
    const cap = full ? MAX_CYCLES : DEFAULT_MAX_CYCLES;
    const shown = passes(parts, p.per, mode === 'doubling', cap);
    const read = shown.reduce((a, b) => a + b, 0);
    const left = parts - read;
    const last = shown[shown.length - 1];
    const before = read - last;
    const rows = shown.slice(0, 6).map((take, i) => ({ cells: [i + 1, take], cls: '' }));
    if (shown.length > 6) rows.push({ cells: [shown.length, last], cls: left > 0 ? 'warn' : 'good' });

    return {
      metric: { label: 'Passes', value: shown.length, unit: 'passes', limit: cap },
      steps: [
        {
          title: 'The document is cut into parts',
          text: `A part has at most ${n(p.size)} characters. In the last third of a part the code looks for a paragraph end, then a line end, then a sentence end, and cuts there. If there is none, the part is full. The next part starts where this one ends.`,
          node: 0,
          state: 'ok',
          kv: cutRows,
        },
        {
          title: 'A pass is filled with parts',
          text: mode === 'doubling'
            ? `The first pass shows 1 part, then 2, then 4, up to ${p.per}. The best matching parts come first. If a pass is too long for the model, the code leaves out parts at the end and shows them later.`
            : `Each pass shows up to ${many(p.per, 'part')}, the best matching ones first. If a pass is too long for the model, the code leaves out parts at the end and shows them later.`,
          node: 1,
          state: 'ok',
          kv: [['Parts in the first pass', shown[0]], ['Characters in the first pass', `up to ${n(Math.min(shown[0] * p.size, p.chars))}`]],
          table: { title: 'Parts in each pass', head: ['Pass', 'Parts'], rows },
        },
        {
          title: left > 0 ? 'The pass limit ends the sweep' : 'The passes go through all parts',
          text: left > 0
            ? `After ${many(cap, 'pass')} the sweep stops, although ${many(left, 'part')} ${left === 1 ? 'was' : 'were'} never shown. The result says so in one sentence, "stopped_early", with the number of parts that were not read (main branch since 26 December 2026).${full ? '' : ' The caller can raise the limit up to 256.'}`
            : (full
              ? 'Every part is shown once. If several passes give an answer, the answer with the most votes is taken.'
              : `The sweep ends earlier when a pass gives an answer with a quote of at least ${MIN_EVIDENCE_CHARS} characters that really stands in a part of this pass. For an answer of more than 8 words the model is asked once more before it counts. Here no pass gives one.`),
          node: 2,
          state: left > 0 ? 'warn' : 'ok',
          kv: [['Parts read', n(read), left > 0 ? 'warn' : 'good'], ['Parts never shown', n(left), left > 0 ? 'bad' : 'good'], ['Pass limit', cap]],
          meter: {
            title: 'Parts of the document',
            total: parts,
            parts: [{ value: read, cls: 'ok' }, { value: left, cls: 'dim' }],
            left: `Read ${n(read)}`,
            right: `Not read ${n(left)}`,
          },
        },
        {
          title: 'The last pass',
          text: left > 0
            ? 'This is the last pass the limit allows. An answer that stands only in the unread rest cannot be found.'
            : (last < p.per
              ? 'The last pass shows only what is left, so it is smaller than a full one. After it the sweep reports that the text was read and no answer was found.'
              : 'The last pass is full. After it the sweep reports that the text was read and no answer was found.'),
          node: 3,
          state: left > 0 ? 'bad' : 'ok',
          kv: [['Parts shown before', n(before)], ['Parts in the last pass', last], ['End of the sweep', left > 0 ? 'pass limit reached' : 'all parts read', left > 0 ? 'bad' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from chunk_text and the pass loop.
  // 1. 60,000 ÷ 1,500 = 40 parts. 40 ÷ 4 = 10 passes.
  // 2. The same with a small first pass: 1 + 2 = 3 parts in 2 passes, then 37 ÷ 4 = 9.25, so 10 more. Together 12.
  // 3. 600,000 ÷ 1,500 = 400 parts would need 100 passes. The limit is 32, so 128 parts are read and 272 are not.
  // 4. The same when everything is read: the limit is 256, so 100 passes.
  // 5. 2,000,000 ÷ 500 = 4,000 parts would need 1,000 passes. Even reading everything ends at 256 passes.
  // 6. 2,000,000 ÷ 200 = 10,000 parts, more than 4,096: refused.
  checks: [
    { params: { chars: 60000, size: 1500, per: 4 }, mode: 'until', metric: 10, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { chars: 60000, size: 1500, per: 4 }, mode: 'doubling', metric: 12, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { chars: 600000, size: 1500, per: 4 }, mode: 'until', metric: 32, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { chars: 600000, size: 1500, per: 4 }, mode: 'full', metric: 100, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { chars: 2000000, size: 500, per: 4 }, mode: 'full', metric: 256, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { chars: 2000000, size: 200, per: 4 }, mode: 'until', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
  ],
};
