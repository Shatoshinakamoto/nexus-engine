/**
 * File: site/assets/lab/specs/quick-decisions.js
 * Purpose: Visual Lab spec for quick decisions. A model answers a question with yes or no in one step, without writing
 *          a sentence. Its scores for the two words give the answer and say how sure it is. When it is not sure enough,
 *          a second, larger model can be asked once. The lab follows `decide` and `normalise` in
 *          crates/nexus-runtime/src/decision.rs and `run` in crates/nexus-runtime/src/decide_escalate.rs.
 * Inputs:  slider values (two differences of scores, one limit) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. No model is run.
 * Security: arithmetic on small finite numbers (CWE-20 handled by the caller). The exponent stays between -6 and 6, so
 *           nothing can overflow (CWE-190). Text only (CWE-79); no loops (CWE-400).
 * Source of every constant: `MAX_OPTIONS` = 255 and `MAX_SCORE_LEVELS` = 11 in decision.rs. The limit has no default in
 *          the code: --escalate-below is off until it is given, and must lie between 0 and 1. The lab starts at 80 %,
 *          which is the 0.8 of the examples in docs/commands/decide.md.
 * Assumptions of this lab: the scores are the natural logarithms that `decide` works with, already added up over the
 *          spellings of each word ("yes", "Yes" and so on). They are read as they are (--raw-confidence). With
 *          --temps they would first be divided by a stored number for each model.
 *          The second model is larger than the first. With --next-models-dir the code makes sure of that. With
 *          --next-model the person names it, and the code only refuses the first model itself.
 * What is left out: questions with several choices or a scale (same arithmetic, more words), how the larger model is
 *          found (with --next-models-dir its measured scores decide, and there may be none), and a second model that
 *          fails (`NEXT_MODEL_FAILED`: the first answer stays and is marked uncertain).
 */

/** Most choices in one question: `MAX_OPTIONS` in decision.rs. */
const MAX_OPTIONS = 255;

/** 73.1058 -> "73.1 %". One digit is enough to read; the main number keeps more. */
const percent = (share) => `${(share * 100).toFixed(1)} %`;
/**
 * The confidence as text. A value just below the limit can look like the limit after rounding (68.997 % and 69 %), and
 * the text would contradict itself. Then it says "just under".
 */
const sureText = (sure, limit) => (sure * 100 < limit && Number((sure * 100).toFixed(1)) >= limit ? `just under ${limit} %` : percent(sure));
/** 1 -> "+1.0", -1.5 -> "-1.5": the difference of the two scores. */
const signed = (v) => `${v > 0 ? '+' : ''}${v.toFixed(1)}`;

/**
 * `normalise` for two words: p(yes) = e^yes / (e^yes + e^no) = 1 / (1 + e^-(yes - no)). Only the difference counts.
 * The word with the larger share is the answer. With equal shares the first word in the list wins, which is "yes".
 * @param {number} gap Score of yes minus score of no.
 * @returns {{yes:number, answer:string, sure:number}} Share of yes, the answer, and the share of the answer.
 */
function read(gap) {
  const yes = 1 / (1 + Math.exp(-gap));
  return { yes, answer: yes >= 0.5 ? 'yes' : 'no', sure: Math.max(yes, 1 - yes) };
}

export default {
  id: 'quick-decisions',
  title: 'Yes, no or not sure in one step',
  summary: 'For a yes or no question a model does not have to write a sentence. It reads the question once, and its scores for the words yes and no give the answer. They also say how sure it is. If that is below your limit, a larger model can be asked once.',
  status: 'opt-in',
  statusNote: 'A separate command: nexus-runtime decide. It asks a larger model only with --escalate-below, plus --raw-confidence or --temps, plus --next-model or --next-models-dir.',
  sources: [
    { path: 'crates/nexus-runtime/src/decision.rs', symbols: ['decide', 'normalise', 'log_sum_exp', 'log_softmax', 'label_spellings', 'DecisionKind', 'MAX_OPTIONS', 'confidence'] },
    { path: 'crates/nexus-runtime/src/decide_escalate.rs', symbols: ['run', 'ask_again', 'Plan', 'Reading', 'BELOW_THRESHOLD', 'NO_NEXT_MODEL'] },
    { path: 'crates/nexus-runtime/src/main.rs', symbols: ['EscalateOptions', 'escalation_plan', 'escalate_below', 'raw_confidence', 'next_model', 'next_models_dir'] },
  ],
  formula: 'share of yes = e^yes ÷ (e^yes + e^no) = 1 ÷ (1 + e^−(yes − no));  confidence = the larger share;  sure when confidence ≥ limit;  one more model at most',
  archetype: 'pipeline',
  nodes: ['Question', 'First model', 'Sure enough?', 'Answer'],
  controls: [
    { id: 'gap', label: 'Score of yes minus no', min: -6, max: 6, step: 0.1, value: 1, unit: '' },
    { id: 'limit', label: 'Sure from', min: 51, max: 99, step: 1, value: 80, unit: '%' },
    { id: 'gap2', label: 'Same, for the larger model', min: -6, max: 6, step: 0.1, value: 3, unit: '' },
  ],
  modes: [
    { id: 'ask-larger', label: 'Ask a larger model if unsure' },
    { id: 'no-larger', label: 'No larger model is found' },
    { id: 'one-model', label: 'One model, no limit' },
  ],
  /**
   * @param {{gap:number, limit:number, gap2:number}} p Clean slider values.
   * @param {string} mode 'ask-larger', 'no-larger' (reason `NO_NEXT_MODEL`) or 'one-model' (no --escalate-below).
   */
  model(p, mode) {
    const first = read(p.gap);
    const hasLimit = mode !== 'one-model';
    // The answer is accepted when its confidence is at the limit or above it.
    const firstSure = !hasLimit || first.sure * 100 >= p.limit;
    const asked = mode === 'ask-larger' && !firstSure;
    const second = read(p.gap2);
    // ask_again: the answer of the second model takes the place of the first one, whatever it says.
    const final = asked ? second : first;
    const finalSure = !hasLimit || final.sure * 100 >= p.limit;

    let limitText;
    if (!hasLimit) limitText = 'No limit is set. The answer is given together with its confidence, and you decide yourself whether that is enough.';
    else if (firstSure) limitText = `The confidence is ${percent(first.sure)}. That is not below your limit of ${p.limit} %, so the answer counts and nobody else is asked.`;
    else limitText = `The confidence is ${sureText(first.sure, p.limit)}. That is below your limit of ${p.limit} %, so this answer does not count as sure.`;

    let largerText;
    if (!hasLimit) largerText = 'Without a limit no second model is ever asked.';
    else if (firstSure) largerText = 'The first model is sure, so a second one is not needed.';
    else if (!asked) largerText = 'No larger model on this computer fits what you asked for. So the first answer stays, with the mark "uncertain".';
    else largerText = `The first model leaves the memory, then the larger one reads the same question. It says ${second.answer} with ${sureText(second.sure, p.limit)}. Its answer takes the place of the first one. There is no third model.`;

    let endText;
    if (!hasLimit) endText = `The answer is ${final.answer}. It has no mark, because there was no limit to compare it with.`;
    else if (finalSure) endText = `The answer is ${final.answer}, and it counts as sure. Sure does not mean right: a model can be too sure of itself.`;
    else endText = `The best answer is ${final.answer}, but it is given with the mark "uncertain". That means "not sure": better let a person look.`;

    return {
      metric: { label: 'Confidence of the answer', value: final.sure * 100, unit: '%' },
      steps: [
        {
          title: 'Ask the question',
          text: `The question is given with the words that may be the answer. Here these are yes and no. A question can also have up to ${MAX_OPTIONS} choices. The model reads everything once and writes nothing.`,
          node: 0,
          state: 'ok',
          kv: [['Allowed answers', 'yes, no', 'hot']],
        },
        {
          title: 'Read the scores of the two words',
          text: 'A model gives every word a score for coming next. Only the scores of yes and no are used here. What counts is the difference between them. Above zero means yes, below zero means no.',
          node: 1,
          state: 'ok',
          kv: [['Score of yes minus no', signed(p.gap), 'hot']],
        },
        {
          title: 'Turn the scores into shares',
          text: 'The two scores are turned into shares that add up to 100 %. This step is called softmax. The larger share is the answer, and its size is the confidence. If both are equal, yes wins because it stands first.',
          node: 1,
          state: 'ok',
          kv: [['Share of yes', percent(first.yes)], ['Share of no', percent(1 - first.yes)], ['First answer', first.answer, 'good']],
          meter: {
            title: 'Shares of yes and no',
            total: 100,
            parts: [{ value: first.yes * 100, cls: 'green' }, { value: (1 - first.yes) * 100, cls: 'amber' }],
            marks: [{ value: 50 }],
            left: `yes ${percent(first.yes)}`,
            right: `no ${percent(1 - first.yes)}`,
          },
        },
        {
          title: 'Is that sure enough?',
          text: limitText,
          node: 2,
          state: firstSure ? 'ok' : 'warn',
          meter: {
            title: 'Confidence and limit',
            total: 100,
            parts: [{ value: first.sure * 100, cls: firstSure ? 'ok' : 'warn' }],
            marks: hasLimit ? [{ value: p.limit }] : [],
            left: `confidence ${hasLimit ? sureText(first.sure, p.limit) : percent(first.sure)}`,
            right: hasLimit ? `limit ${p.limit} %` : 'no limit',
          },
        },
        {
          title: 'Ask a larger model once',
          text: largerText,
          node: 2,
          state: asked && finalSure ? 'ok' : hasLimit && !firstSure ? 'warn' : 'ok',
          kv: [['Models asked', asked ? '2' : '1'], ['Answer of the larger one', asked ? `${second.answer}, ${sureText(second.sure, p.limit)}` : 'not asked']],
        },
        {
          title: 'Give the answer',
          text: endText,
          node: 3,
          state: finalSure ? 'ok' : 'warn',
          kv: [
            ['Answer', final.answer, finalSure ? 'good' : 'warn'],
            ['Mark', !hasLimit ? 'none' : finalSure ? 'sure' : 'uncertain', finalSure ? undefined : 'warn'],
            ['Given by', asked ? 'the larger model' : 'the first model'],
          ],
        },
      ],
    };
  },
  // Worked by hand with share of yes = 1 / (1 + e^-gap).
  // 1. Gap 1: e^-1 = 0.367879, 1 / 1.367879 = 0.731059 -> 73.1 % < 80 %. The larger model has gap 3:
  //    e^-3 = 0.049787, 1 / 1.049787 = 0.952574 -> 95.2574 % >= 80 %. Sure.
  // 2. Gap 2: e^-2 = 0.135335, 1 / 1.135335 = 0.880797 -> 88.0797 % >= 80 %. Nobody else is asked.
  // 3. Gap 1, no larger model: it stays at 73.1059 %, uncertain.
  // 4. Gap 0, one model, no limit: 1 / 2 = 50 %. A tie, so the answer is yes.
  // 5. Gap -1.5: share of yes = 1 / (1 + e^1.5) = 1 / 5.481689 = 0.182426, so no has 81.7574 % >= 80 %. Sure, no.
  // 6. Gap 1, the larger model has gap -0.5: 1 / (1 + e^0.5) = 1 / 2.648721 = 0.377541, so no has 62.2459 % < 80 %.
  //    Two models were asked, that is the most. Uncertain.
  checks: [
    { params: { gap: 1, limit: 80, gap2: 3 }, mode: 'ask-larger', metric: 95.2574, states: ['ok', 'ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { gap: 2, limit: 80, gap2: 3 }, mode: 'ask-larger', metric: 88.0797, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 1, limit: 80, gap2: 3 }, mode: 'no-larger', metric: 73.1059, states: ['ok', 'ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { gap: 0, limit: 80, gap2: 3 }, mode: 'one-model', metric: 50, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gap: -1.5, limit: 80, gap2: 3 }, mode: 'ask-larger', metric: 81.7574, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 1, limit: 80, gap2: -0.5 }, mode: 'ask-larger', metric: 62.2459, states: ['ok', 'ok', 'ok', 'warn', 'warn', 'warn'] },
  ],
};
