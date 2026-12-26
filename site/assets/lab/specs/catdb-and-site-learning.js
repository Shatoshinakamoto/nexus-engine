/**
 * File: site/assets/lab/specs/catdb-and-site-learning.js
 * Purpose: Visual Lab spec for the category database: how it picks a topic for a question and which texts it adds. It
 *          follows `classify` and `context` in crates/nexus-catdb/src/db.rs, and `context_with_routing` in routing.rs for
 *          requests that ask for the careful way. How websites get into the database is a lab of its own.
 * Inputs:  slider values (how often a word of the question occurs in topic A and in topic B, words that match) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400).
 * Source of every constant: db.rs: `ALPHA` = 1.0, `MAX_QUERY_TOKENS` = 256, `MAX_BEAM` = 8, `MAX_K` = 50, `MAX_CONTEXT_CHARS` =
 *          32,000, and the fixed 0.05 in `context` (a second topic needs 5 % or more). routing.rs:
 *          `DEFAULT_MARGIN_THRESHOLD` = 0.35 and `DEFAULT_GATED_TOP_K` = 2. catdb_routes.rs: `chat_context_parts` calls
 *          context(question, 4, 4000, 2) = 4 passages, 4,000 characters, 2 topics.
 * Simplified: the lab has two topics with the same number of texts and the same number of words. Then these parts of the
 *          score are equal on both sides and cancel, and only (count + 1) per word is left. Every matching word occurs
 *          equally often and stands once in the question. A real database can have many topics, and topics inside topics (6 levels at most).
 */

/** Added to every word count, so that a word a topic does not have never makes its share exactly 0: `ALPHA`. */
const ALPHA = 1;
/** A second topic is searched only with this share or more, in percent: 0.05 in `context` and `context_with_routing`. */
const SECOND = 5;
/** The careful way trusts its topic only with this lead or more, in percent points: `DEFAULT_MARGIN_THRESHOLD` 0.35. */
const LEAD = 35;
/** Passages and characters for one question: the values in `chat_context_parts`. */
const PASSAGES = 4;
const CHARS = '4,000';

/** 90 -> "90 %", 97.297 -> "97.3 %". */
const pct = (v) => `${Number(v.toFixed(1))} %`;
/** "1 time", "2 times". */
const times = (v) => `${v} ${v === 1 ? 'time' : 'times'}`;

export default {
  id: 'catdb-and-site-learning',
  title: 'How the category database picks a topic for your question',
  summary: 'A category database keeps your texts sorted by topic. For a question it gives each topic a share, based on how often the words of the question occur there. It searches the best topic first and adds a few matching texts to the question.',
  status: 'opt-in',
  statusNote: 'Off by default. Switch it on in the app (Model Workshop, Category database) or with POST /v1/nexus/catdb/config {"enabled": true}. A chat then names a database in the field nexus_catdb.',
  sources: [
    { path: 'crates/nexus-catdb/src/db.rs', symbols: ['CatDb', 'classify', 'context', 'ALPHA', 'MAX_QUERY_TOKENS', 'MAX_BEAM', 'MAX_K', 'MAX_CONTEXT_CHARS'] },
    { path: 'crates/nexus-catdb/src/routing.rs', symbols: ['context_with_routing', 'routing_margin', 'DEFAULT_MARGIN_THRESHOLD', 'DEFAULT_GATED_TOP_K', 'fell_back_to_full'] },
    { path: 'crates/nexus-runtime/src/catdb_routes.rs', symbols: ['chat_context_parts', 'CatDbConfig', 'auto_bound', 'routing_mode'] },
  ],
  formula: 'points of a topic = (count + 1) to the power of the matching words;  share = points ÷ points of all topics;  second topic only from 5 %',
  archetype: 'tree',
  nodes: ['Question', 'Topics', 'Other texts', 'Texts added'],
  controls: [
    { id: 'a', label: 'Word count in topic A', min: 0, max: 20, step: 1, value: 5, unit: 'times' },
    { id: 'b', label: 'Word count in topic B', min: 0, max: 20, step: 1, value: 1, unit: 'times' },
    { id: 'words', label: 'Matching question words', min: 1, max: 6, step: 1, value: 2, unit: 'words' },
  ],
  modes: [
    { id: 'chat', label: 'Chat (the normal way)' },
    { id: 'gated', label: 'Careful way, on request' },
  ],

  /**
   * @param {{a:number, b:number, words:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'chat' (the default: `context`) or 'gated' (`context_with_routing`, asked for in a request).
   */
  model(p, mode) {
    const careful = mode === 'gated';
    // classify: the score adds ln(count + 1) for each word. Turned back from logarithms this is a product.
    const pointsA = (p.a + ALPHA) ** p.words;
    const pointsB = (p.b + ALPHA) ** p.words;
    const shareA = (100 * pointsA) / (pointsA + pointsB);
    const shareB = 100 - shareA;
    const best = p.b > p.a ? 'B' : 'A';
    const other = best === 'A' ? 'B' : 'A';
    const high = Math.max(shareA, shareB);
    const low = Math.min(shareA, shareB);
    // routing_margin: first share minus second share.
    const lead = high - low;
    // No text holds any of the words, so the word search finds nothing in any topic.
    const none = p.a === 0 && p.b === 0;
    const unsure = careful && lead < LEAD;
    const both = !unsure && low >= SECOND;

    let pickText;
    if (none) pickText = 'None of the words occurs in a topic, so both shares are equal and say nothing. The search still runs, but it cannot find a text.';
    else if (unsure) pickText = `Topic ${best} leads by only ${pct(lead)}. The careful way wants a lead of ${LEAD} % or more. So it does not trust the topics and searches all texts.`;
    else if (both) pickText = `Topic ${best} is searched first. Topic ${other} has ${SECOND} % or more, so it is searched too if fewer than ${PASSAGES} texts were found.`;
    else pickText = `Topic ${best} is searched first. Topic ${other} has less than ${SECOND} %, so it is not searched as a topic.`;

    let restText;
    if (none) restText = 'All texts are searched, but none holds a word of the question.';
    else if (unsure) restText = 'All texts of the database are searched together, whatever their topic.';
    else if (careful) restText = 'The careful way stays inside the chosen topics. It searches all texts only when those topics gave no text at all.';
    else restText = `If fewer than ${PASSAGES} texts were found, the search goes on in all other texts. So a wrong topic does not hide a good text.`;

    const mood = none || unsure ? 'warn' : 'ok';
    return {
      metric: { label: 'Share of topic A', value: shareA, unit: '%', limit: 100 },
      steps: [
        {
          title: 'Take the words of the question',
          text: 'The question is split into words. At most 256 different words are used to pick the topic. No language model is asked. This is only counting.',
          node: 0,
          state: none ? 'warn' : 'ok',
          kv: [
            ['Matching words', p.words],
            ['Each one in topic A', times(p.a)],
            ['Each one in topic B', times(p.b)],
          ],
        },
        {
          title: 'Give each topic a share',
          text: 'More uses of a word give a topic more points. The 1 that is added keeps a missing word from making the share zero. The share compares the topics with each other. It does not say how good an answer will be.',
          node: 1,
          state: none ? 'warn' : 'ok',
          kv: [
            ['Topic A', pct(shareA), best === 'A' && !none ? 'good' : undefined],
            ['Topic B', pct(shareB), best === 'B' ? 'good' : undefined],
            ['Lead', pct(lead)],
          ],
          meter: {
            title: 'Shares',
            total: 100,
            parts: [{ value: shareA, cls: 'accent' }, { value: shareB, cls: 'violet' }],
            left: `Topic A ${pct(shareA)}`,
            right: `Topic B ${pct(shareB)}`,
          },
        },
        {
          title: 'Choose where to search first',
          text: pickText,
          node: 1,
          state: mood,
          kv: [
            ['Searched first', unsure ? 'all texts' : `topic ${best}`],
            ['Second topic', unsure ? 'not chosen' : both ? `topic ${other}` : 'left out'],
            [careful ? 'Lead it needs' : 'A second topic needs', careful ? `${LEAD} %` : `${SECOND} %`],
            ['This way is used', careful ? 'with routing_mode "gated" in a request' : 'by chats and by plain requests'],
          ],
        },
        {
          title: 'Look at the other texts',
          text: restText,
          node: 2,
          state: mood,
          kv: [['All texts searched', none || unsure ? 'yes' : careful ? 'only if nothing was found' : `only if fewer than ${PASSAGES} were found`]],
        },
        {
          title: none ? 'Nothing to add' : careful ? 'Send back the texts' : 'Add the texts to the question',
          text: none
            ? careful
              ? 'No text was found, so the answer to the request holds no text.'
              : 'No text was found, so nothing is added. The model gets your question as it is.'
            : careful
              ? `The answer holds up to ${PASSAGES} texts, together at most ${CHARS} characters, for the program that asked. They are marked as background facts, not as orders. A request may ask for other limits. Chats do not use this way.`
              : `The model gets up to ${PASSAGES} texts, together at most ${CHARS} characters. They are marked as background facts, not as orders. In a chat these limits are fixed.`,
          node: 3,
          state: none ? 'warn' : 'ok',
          kv: [
            ['Texts, at most', none ? '0' : `${PASSAGES}`, none ? 'warn' : 'good'],
            ['Characters, at most', none ? '0' : CHARS],
            careful ? ['Highest limit in a request', '50 texts, 32,000 characters'] : ['These limits in a chat', 'fixed'],
          ],
        },
      ],
    };
  },

  // Worked by hand from classify (share), context (5 %) and context_with_routing (lead of 35 %).
  // 1. A 5, B 1, 2 words: 6 x 6 = 36 and 2 x 2 = 4. 36 / 40 = 90 %. B has 10 %, so it is searched too.
  // 2. A 5, B 0, 2 words: 36 and 1. 36 / 37 = 97.2973 %. B has 2.7 %, below 5 %.
  // 3. A 3, B 2, 1 word, careful way: 4 and 3. 4 / 7 = 57.1429 %, lead 14.3 %, below 35 %. All texts are searched.
  // 4. The same numbers in a chat: the same share, but topic A is still searched first.
  // 5. No word occurs anywhere: 1 and 1. 50 %, and nothing is found or added.
  // 6. A 0, B 3, 1 word: 1 and 4. 1 / 5 = 20 %. Topic B is best.
  // 7. A 5, B 1, 2 words, careful way: lead 90 - 10 = 80 %, which is 35 % or more, so the topics are trusted.
  checks: [
    { params: { a: 5, b: 1, words: 2 }, mode: 'chat', metric: 90, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { a: 5, b: 0, words: 2 }, mode: 'chat', metric: 97.2973, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { a: 3, b: 2, words: 1 }, mode: 'gated', metric: 57.1429, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
    { params: { a: 3, b: 2, words: 1 }, mode: 'chat', metric: 57.1429, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { a: 0, b: 0, words: 2 }, mode: 'chat', metric: 50, states: ['warn', 'warn', 'warn', 'warn', 'warn'] },
    { params: { a: 0, b: 3, words: 1 }, mode: 'chat', metric: 20, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { a: 5, b: 1, words: 2 }, mode: 'gated', metric: 90, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
