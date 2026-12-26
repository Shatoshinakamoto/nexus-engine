/**
 * File: site/assets/lab/specs/capability-router.js
 * Purpose: Visual Lab spec for the capability router. A request names a task and the kinds of data it holds. The router
 *          drops the models that cannot do it, picks one, and works out which other models must leave memory first.
 *          The lab follows `route`, `takes_all_media` and `plan_load` in
 *          crates/nexus-runtime/src/capability_router.rs.
 * Inputs:  slider values (memory budget, one priority, one yes/no) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on small whole numbers (CWE-20 handled by the caller); text only (CWE-79); the loop that
 *           makes room removes one model per turn from a list of four, so it always ends (CWE-400, CWE-835).
 * Source of every constant: `impl Default for CapabilityRouter` sets `policy` = `EvictionPolicy::Lru`, `budget_bytes`
 *          = 0 (not set yet, every load is refused) and `max_loaded` = 4. `MEDIA_KINDS` = text, image, audio, video.
 * Made up for this lab: the five models, their sizes, their priorities and the order in which they were used. The code
 *          ships no models. The budget slider starts at 16 GiB and not at the code's 0, because 0 means "not set".
 * What is left out: the other two ways to choose who leaves (`LargestFirst`, `PriorityThenLru`), and the checks of
 *          names and data kinds before the choice. The router has no rule for context size and gives no score.
 */

/** `max_loaded` in `impl Default for CapabilityRouter`: how many models may be in memory at once. */
const MAX_LOADED = 4;

/**
 * Models that can do the task "chat". Made up for this lab. `id` also breaks a tie: `route` sorts by priority, highest
 * first, and then by id, lowest first.
 */
const SMALL = { id: 'chat-small', takes: ['text'], gib: 4, priority: 5 };
const VISION = { id: 'chat-vision', takes: ['text', 'image'], gib: 8 };

/** Other models that are in memory at the start. `used` is the order of last use, 1 = longest ago. Made up. */
const OTHERS = [
  { id: 'speech', gib: 6, pinned: false, used: 1 },
  { id: 'embed', gib: 2, pinned: true, used: 2 },
  { id: 'draw', gib: 5, pinned: false, used: 3 },
];

/** Sum of the sizes of a list of models in GiB. */
const sum = (list) => list.reduce((total, m) => total + m.gib, 0);
/** "speech, draw" or "none". */
const names = (list) => (list.length ? list.map((m) => m.id).join(', ') : 'none');

export default {
  id: 'capability-router',
  title: 'Which model gets the request',
  summary: 'A request says what it needs, for example a chat about a picture. The router drops every model that cannot do that. It prefers a model that is in memory already, then the highest priority. If it must still be loaded, the plan says which others leave memory first.',
  status: 'opt-in',
  statusNote: 'The addresses are always there, but the model list is empty and the budget is 0. No load is planned until models are registered and /v1/nexus/router/policy sets a budget. Normal chat requests do not use this router.',
  sources: [
    { path: 'crates/nexus-runtime/src/capability_router.rs', symbols: ['CapabilityRouter', 'route', 'takes_all_media', 'plan_load', 'apply_plan', 'EvictionPolicy', 'max_loaded', 'MEDIA_KINDS'] },
    { path: 'crates/nexus-runtime/src/unx_routes.rs', symbols: ['handle_v1_nexus_router_components', 'handle_v1_nexus_router_policy', 'handle_v1_nexus_router_plan', 'RouterPlanRequest'] },
    { path: 'crates/nexus-runtime/src/capability_graph.rs', symbols: ['CapabilityRouter', 'route'] },
  ],
  formula: 'fits = same task and takes every kind of data;  order = in memory first, then higher priority, then lower name;  load only when used + new ≤ budget and models in memory < 4',
  archetype: 'tree',
  nodes: ['Request', 'Models that fit', 'Chosen model', 'Memory'],
  controls: [
    { id: 'budget', label: 'Memory budget', min: 0, max: 32, step: 1, value: 16, unit: 'GiB' },
    { id: 'priority', label: 'Priority of chat-vision', min: 0, max: 10, step: 1, value: 5, unit: '' },
    { id: 'small', label: 'chat-small in memory (1=yes)', min: 0, max: 1, step: 1, value: 0, unit: '' },
  ],
  modes: [
    { id: 'text', label: 'Chat with text' },
    { id: 'picture', label: 'Chat about a picture' },
    { id: 'video', label: 'Chat about a video' },
  ],
  /**
   * @param {{budget:number, priority:number, small:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'text', 'picture' or 'video': the kinds of data in the request.
   */
  model(p, mode) {
    const needs = mode === 'text' ? ['text'] : mode === 'picture' ? ['text', 'image'] : ['text', 'video'];
    const chat = [
      { ...SMALL, loaded: p.small === 1, pinned: false, used: 4 },
      { ...VISION, priority: p.priority, loaded: false, pinned: false, used: 0 },
    ];
    const before = [...OTHERS, ...chat.filter((m) => m.loaded)];

    // takes_all_media: a model stays only when it takes every kind of data in the request.
    const fits = (m) => needs.every((k) => m.takes.includes(k));
    // route: highest priority first, then the lower id. After that the first one that is in memory already wins.
    const order = chat.filter(fits).sort((a, b) => b.priority - a.priority || (a.id < b.id ? -1 : 1));
    const chosen = order.find((m) => m.loaded) ?? order[0] ?? null;

    // plan_load: only for a model that is not in memory yet.
    let refusal = '';
    const leaving = [];
    let staying = before;
    if (chosen && !chosen.loaded) {
      if (p.budget === 0) refusal = 'no budget is set';
      else if (chosen.gib > p.budget) refusal = 'the model alone is larger than the budget';
      while (!refusal && !(sum(staying) + chosen.gib <= p.budget && staying.length < MAX_LOADED)) {
        // EvictionPolicy::Lru: the model that was used longest ago leaves first. A pinned model never leaves.
        const victim = staying.filter((m) => !m.pinned).sort((a, b) => a.used - b.used)[0];
        if (!victim) { refusal = 'only the pinned model is left'; break; }
        leaving.push(victim);
        staying = staying.filter((m) => m !== victim);
      }
    }
    // A refusal is an error: plan_load returns before apply_plan can run, so no model is marked as loaded or unloaded.
    const loads = chosen !== null && !chosen.loaded && !refusal;
    const after = loads ? [...staying, chosen] : before;
    const gone = loads ? leaving : [];
    const used = sum(after);

    let pickText;
    if (!chosen) pickText = 'No model is left, so there is nothing to pick. The answer is "no-route" and the memory stays as it is.';
    else if (chosen.loaded) pickText = `${chosen.id} is in memory already, so it wins. That counts more than priority, because nothing has to be loaded.`;
    else if (order.length > 1 && order[0].priority === order[1].priority) pickText = `None of them is in memory and both have priority ${chosen.priority}. In a tie the name that comes first in the alphabet wins, so the same request always gets the same model.`;
    else if (order.length > 1) pickText = `None of them is in memory, so the highest priority wins: ${chosen.id} with ${chosen.priority}.`;
    else pickText = `${chosen.id} is the only model left, so it is picked. Its priority does not matter here.`;

    let roomText;
    if (!chosen) roomText = 'Nothing is loaded and nothing leaves.';
    else if (chosen.loaded) roomText = 'Nothing has to be loaded, so nothing has to leave.';
    else if (refusal) roomText = `The load is refused: ${refusal}. Nothing is loaded and nothing leaves. The models that were in memory stay there, even when they use more than a budget that was set later.`;
    else if (gone.length === 0) roomText = `${chosen.id} fits next to the others, so nothing has to leave.`;
    else roomText = `The model that was used longest ago leaves first, until there is room and fewer than ${MAX_LOADED} models are in memory. A pinned model never leaves.`;

    const rowOf = (m) => {
      const goes = gone.includes(m);
      return { cells: [m.id, `${m.gib} GiB`, goes ? 'leaves' : m.pinned ? 'stays (pinned)' : 'stays'], cls: goes ? 'warn' : undefined };
    };
    const table = before.map(rowOf);
    if (loads) table.push({ cells: [chosen.id, `${chosen.gib} GiB`, 'is loaded'], cls: 'good' });

    const metric = { label: 'Memory in use after', value: used, unit: 'GiB' };
    if (p.budget > 0) metric.limit = p.budget;
    return {
      metric,
      steps: [
        {
          title: 'Read what the request needs',
          text: 'The request names a task and the kinds of data in it. There are four kinds: text, image, audio and video. The router asks no model and guesses nothing.',
          node: 0,
          state: 'ok',
          kv: [['Task', 'chat'], ['Kinds of data', needs.join(', '), 'hot']],
        },
        {
          title: 'Drop the models that cannot do it',
          text: 'A model stays only when it has the same task and takes every kind of data in the request. The models here are examples for this lab.',
          node: 1,
          state: order.length ? 'ok' : 'bad',
          table: {
            title: 'Models with the task chat',
            head: ['Model', 'Takes', 'Priority', 'Fits'],
            rows: chat.map((m) => ({ cells: [m.id, m.takes.join(', '), String(m.priority), fits(m) ? 'yes' : 'no'], cls: fits(m) ? 'good' : 'bad' })),
          },
        },
        {
          title: 'Pick one model',
          text: pickText,
          node: 2,
          state: chosen ? 'ok' : 'bad',
          kv: [
            ['Picked', chosen ? chosen.id : 'none', chosen ? 'good' : 'bad'],
            ['In memory already', chosen ? (chosen.loaded ? 'yes' : 'no') : 'not asked'],
          ],
        },
        {
          title: 'Make room in memory',
          text: roomText,
          node: 3,
          state: refusal ? 'bad' : gone.length ? 'warn' : 'ok',
          table: { title: 'Models in memory', head: ['Model', 'Size', 'What happens'], rows: table },
        },
        {
          title: 'The plan',
          text: 'The plan is only shown unless the request also says "apply". The router keeps a list and does sums. It does not open model files itself.',
          node: 3,
          state: !chosen || refusal ? 'bad' : 'ok',
          kv: [
            ['Result', !chosen ? 'no-route' : refusal ? 'refused' : 'routed', !chosen || refusal ? 'bad' : 'good'],
            ['Leaves memory', names(gone), gone.length ? 'warn' : undefined],
            ['Models in memory after', `${after.length} of at most ${MAX_LOADED}`],
          ],
          meter: {
            title: 'Memory after the plan',
            total: Math.max(p.budget, used, 1),
            parts: [{ value: used, cls: used > p.budget ? 'over' : 'used' }],
            marks: [{ value: p.budget }],
            left: `${used} GiB in use`,
            right: p.budget === 0 ? 'no budget set' : `budget ${p.budget} GiB`,
          },
        },
      ],
    };
  },
  // Worked by hand from `route` and `plan_load`. In memory at the start: speech 6 (used longest ago), embed 2 (pinned),
  // draw 5, together 13 GiB in 3 models.
  // 1. Text, budget 16, equal priority 5: chat-small wins the tie by name. 13 + 4 = 17 > 16, speech leaves,
  //    7 + 4 = 11 <= 16. After: 11 GiB.
  // 2. Text, budget 20: 13 + 4 = 17 <= 20 and 3 < 4 models. Nothing leaves. After: 17 GiB.
  // 3. Text, budget 5: 17 > 5, speech leaves (7 + 4 = 11 > 5), draw leaves (2 + 4 = 6 > 5), only embed is left and it is
  //    pinned. Refused, nothing changes: 13 GiB.
  // 4. Text, budget 16, chat-vision has priority 6 > 5: 13 + 8 = 21 > 16, speech leaves, 7 + 8 = 15. After: 15 GiB.
  // 5. Picture, budget 32, chat-small in memory: only chat-vision takes pictures. 17 + 8 = 25 <= 32, but 4 models are in
  //    memory and 4 < 4 is false. Speech leaves: 11 + 8 = 19 GiB.
  // 6. Text, budget 16, chat-small in memory: it is there already, so it wins even against priority 10. 13 + 4 = 17 GiB.
  // 7. Video: no model takes video. "no-route", 13 GiB.
  checks: [
    { params: { budget: 16, priority: 5, small: 0 }, mode: 'text', metric: 11, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { budget: 20, priority: 5, small: 0 }, mode: 'text', metric: 17, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { budget: 5, priority: 5, small: 0 }, mode: 'text', metric: 13, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { budget: 16, priority: 6, small: 0 }, mode: 'text', metric: 15, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { budget: 32, priority: 5, small: 1 }, mode: 'picture', metric: 19, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { budget: 16, priority: 10, small: 1 }, mode: 'text', metric: 17, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { budget: 16, priority: 5, small: 0 }, mode: 'video', metric: 13, states: ['ok', 'bad', 'bad', 'ok', 'bad'] },
  ],
};
