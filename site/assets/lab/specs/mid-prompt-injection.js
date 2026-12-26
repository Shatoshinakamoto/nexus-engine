/**
 * File: site/assets/lab/specs/mid-prompt-injection.js
 * Purpose: Visual Lab spec for adding text to an answer that is still being written. It follows `inject_turn`,
 *          `apply_injection` and `rewind` of `GenSession` in crates/nexus-runtime/src/engine.rs: which tokens the
 *          model must work out for a new message, for a note that lets the answer go on, and for a changed question.
 * Inputs:  slider values (new text, answer so far, text after the change) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so one
 *           run costs the same for every setting (CWE-400).
 * Source of every constant: `MAX_INJECT_TOKENS` = 4096 in engine.rs; `MAX_BOUNDARY_WAIT_TOKENS` = 32,
 *          `MAX_UNDO_POINTS` = 8 and `MAX_REWIND_TOKENS` = 131,072 in serving.rs.
 * Lab assumptions, not code: nothing else is waiting to be added, the new text already contains the marks that a
 *          chat message needs (and, for a note, the fixed sentences of `context_update_text`), and the whole
 *          conversation fits into the memory of the model.
 */

/** Most tokens that can wait to be added: `MAX_INJECT_TOKENS`. */
const MAX_INJECT_TOKENS = 4096;
/** Longest wait for the end of a sentence or line: `MAX_BOUNDARY_WAIT_TOKENS`. */
const MAX_BOUNDARY_WAIT_TOKENS = 32;
/** Points to go back to that are kept: `MAX_UNDO_POINTS`. */
const MAX_UNDO_POINTS = 8;
/** Longest changed question: `MAX_REWIND_TOKENS`. */
const MAX_REWIND_TOKENS = 131072;

/** 12345 -> "12,345", the same text for every reader. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 token", "2 tokens". */
const tokens = (v) => `${n(v)} token${v === 1 ? '' : 's'}`;

export default {
  id: 'mid-prompt-injection',
  title: 'Adding text while an answer is being written',
  summary: 'You can send more text while the model is still answering. The text before that point stays worked out. The model only has to work out the new tokens (pieces of words). How many that are depends on whether you add a message, add a note, or change the question.',
  status: 'opt-in',
  statusNote: 'A streamed request must ask for it with "nexus_inject": true. Text is then sent to /v1/nexus/sessions/{id}/inject, and a changed question to /v1/nexus/sessions/{id}/rewind. A new message is the default kind of added text.',
  sources: [
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['inject_turn', 'inject_tokens', 'apply_injection', 'rewind', 'MAX_INJECT_TOKENS'] },
    { path: 'crates/nexus-runtime/src/serving.rs', symbols: ['InjectWhen', 'is_boundary_ready', 'MAX_BOUNDARY_WAIT_TOKENS', 'MAX_UNDO_POINTS', 'MAX_REWIND_TOKENS'] },
    { path: 'crates/nexus-runtime/src/inject_routes.rs', symbols: ['nexus_inject', 'user_turn', 'context'] },
  ],
  formula: 'message: new text;  note: new text + min(answer so far, 4,096 − new text);  changed question: new text + text after it.  Message and note are refused above 4,096 new tokens',
  archetype: 'journal',
  nodes: ['Answer is running', 'New text arrives', 'Find the place', 'Work out new tokens', 'Answer goes on'],
  controls: [
    { id: 'add', label: 'New text', min: 10, max: 5000, step: 5, value: 40, unit: 'tokens' },
    { id: 'answer', label: 'Answer so far', min: 0, max: 4000, step: 10, value: 300, unit: 'tokens' },
    { id: 'tail', label: 'Text after the change', min: 0, max: 2000, step: 5, value: 20, unit: 'tokens' },
  ],
  modes: [
    { id: 'message', label: 'Add a message' },
    { id: 'note', label: 'Add a note, go on writing' },
    { id: 'rewind', label: 'Change the question' },
  ],

  /**
   * @param {{add:number, answer:number, tail:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'message' (inject as `user_turn`), 'note' (inject as `context`) or 'rewind'.
   */
  model(p, mode) {
    const rewind = mode === 'rewind';
    const note = mode === 'note';
    const running = {
      title: 'The model is writing an answer',
      text: `${tokens(p.answer)} of the answer ${p.answer === 1 ? 'is' : 'are'} written. For all text so far the model keeps its finished work in memory (the KV cache), so it does not have to read that text again.`,
      node: 0,
      state: 'ok',
      kv: [['Answer so far', tokens(p.answer)]],
    };

    // inject_tokens: more than MAX_INJECT_TOKENS waiting tokens is an error. rewind has its own, larger limit.
    if (!rewind && p.add > MAX_INJECT_TOKENS) {
      return {
        metric: { label: 'Tokens to work out', value: 0, unit: 'tokens' },
        steps: [
          running,
          { title: 'The new text is too long', text: `At most ${n(MAX_INJECT_TOKENS)} tokens may wait to be added. ${n(p.add)} are more, so the request is refused.`, node: 1, state: 'bad', kv: [['New text', tokens(p.add), 'bad'], ['Most allowed', tokens(MAX_INJECT_TOKENS)]] },
          { title: 'No place is needed', text: 'Nothing is put into the conversation.', node: 2, state: 'bad', kv: [['Tokens added', 0]] },
          { title: 'Nothing is worked out', text: 'The model does no extra work.', node: 3, state: 'bad', kv: [['Tokens to work out', 0]] },
          { title: 'The first answer goes on', text: 'The refusal does not disturb the answer that is being written.', node: 4, state: 'ok', kv: [['Answer kept', tokens(p.answer), 'good']] },
        ],
      };
    }

    // inject_turn with carry_answer: room = MAX_INJECT_TOKENS - turn, the last `room` tokens of the answer are copied.
    const carried = note ? Math.min(p.answer, MAX_INJECT_TOKENS - p.add) : 0;
    const cut = note ? p.answer - carried : 0;
    const again = rewind ? p.tail : 0;
    const total = p.add + carried + again;
    const dropped = rewind ? p.answer : 0;

    const parts = [{ value: p.add, cls: 'accent' }];
    if (note) parts.push({ value: carried, cls: 'warn' });
    if (rewind) parts.push({ value: again, cls: 'warn' });

    let placeText;
    if (rewind) placeText = 'The code compares the old and the new question token by token from the start. Everything before the first difference is kept. The rest of the question and the old answer are cut off.';
    else placeText = `New text is always added at the end, after the last written token. It can go in at once, or wait for the end of a sentence or line (${MAX_BOUNDARY_WAIT_TOKENS} tokens at most), or wait until the answer is done.`;

    let workText;
    if (rewind) workText = 'The model works out the changed text and all text after it. Text after a change must be read again, because the stored work for it depends on all text before it.';
    else if (note) workText = `The model works out the note and then a copy of its own answer, so that the new answer starts with the old words.${cut > 0 ? ` The copy is cut: only its last ${tokens(carried)} fit.` : ''}`;
    else workText = 'The model works out only the new message. Nothing before it is read again.';

    let endText;
    if (rewind) endText = p.answer > 0 ? 'The old answer is thrown away and a new one starts from the changed question. The points to go back to are cleared too.' : 'The answer starts from the changed question. Nothing was written yet, so nothing is lost.';
    else if (note) endText = cut > 0 ? 'The answer goes on from the copied part. The model still sees the full old answer further up.' : 'The answer goes on where it stopped, now with the note in mind.';
    else endText = 'The old answer is closed where it stood. The model starts a new answer to the message and still sees all text before it.';

    return {
      metric: { label: 'Tokens to work out', value: total, unit: 'tokens' },
      steps: [
        running,
        {
          title: rewind ? 'A changed question arrives' : 'New text arrives',
          text: rewind
            ? `The program sends the whole new question, up to ${n(MAX_REWIND_TOKENS)} tokens. This does not work for a question with a picture, or for models that carry a running state, such as state-space models.`
            : 'The text is checked and put in a waiting line. The model takes it between two tokens, never in the middle of one.',
          node: 1,
          state: 'ok',
          kv: [['New text', tokens(p.add), 'hot'], rewind ? ['Text after the change', tokens(p.tail)] : ['Most allowed', tokens(MAX_INJECT_TOKENS)]],
        },
        {
          title: rewind ? 'The first difference is found' : 'The place is the end of the text',
          text: placeText,
          node: 2,
          state: 'ok',
          kv: rewind
            ? [['Kept', 'all before the change', 'good'], ['Cut off', `${tokens(p.tail)} and the answer`]]
            : [['Kept', 'all text so far', 'good'], ['Points to go back to', `the last ${MAX_UNDO_POINTS}`]],
        },
        {
          title: 'Only this part is worked out',
          text: workText,
          node: 3,
          // Tokens the model had worked out before are worked out a second time.
          state: carried + again > 0 ? 'warn' : 'ok',
          kv: [
            ['New text', n(p.add)],
            ['Copy of the answer', n(carried), carried > 0 ? 'warn' : undefined],
            ['Old text read again', n(again), again > 0 ? 'warn' : undefined],
            ['Together', tokens(total), 'hot'],
          ],
          meter: {
            title: 'Tokens to work out',
            total,
            parts,
            left: `New ${n(p.add)}`,
            right: note ? `Copy ${n(carried)}` : (rewind ? `Again ${n(again)}` : 'Nothing else'),
          },
        },
        {
          title: rewind ? 'The answer starts again' : (note ? 'The same answer goes on' : 'A new answer starts'),
          text: endText,
          node: 4,
          state: dropped > 0 || cut > 0 ? 'warn' : 'ok',
          kv: [['Answer thrown away', tokens(dropped), dropped > 0 ? 'bad' : 'good'], ['Answer not copied', tokens(cut), cut > 0 ? 'warn' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from inject_tokens, inject_turn and rewind.
  // 1. A message of 40 tokens: only these 40.
  // 2. A note of 40 tokens: room for the copy is 4,096 - 40 = 4,056, the answer has 300, so 40 + 300 = 340.
  // 3. A note of 1,000 tokens and an answer of 4,000: room is 3,096, so 1,000 + 3,096 = 4,096. 904 are not copied.
  // 4. A message of 4,100 tokens: more than 4,096, refused.
  // 5. A changed question with 40 new tokens and 20 after them: 60. The 300 answer tokens are thrown away.
  // 6. A changed question with 5,000 new tokens and 20 after them: 5,020. The limit of 4,096 does not count here.
  checks: [
    { params: { add: 40, answer: 300, tail: 20 }, mode: 'message', metric: 40, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { add: 40, answer: 300, tail: 20 }, mode: 'note', metric: 340, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { add: 1000, answer: 4000, tail: 20 }, mode: 'note', metric: 4096, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { add: 4100, answer: 300, tail: 20 }, mode: 'message', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'ok'] },
    { params: { add: 40, answer: 300, tail: 20 }, mode: 'rewind', metric: 60, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { add: 5000, answer: 0, tail: 20 }, mode: 'rewind', metric: 5020, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
  ],
};
