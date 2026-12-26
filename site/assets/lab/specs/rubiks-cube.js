/**
 * File: site/assets/lab/specs/rubiks-cube.js
 * Purpose: Visual Lab spec for the "cube" scheduler. It follows `plan_layer_slices` in
 *          crates/nexus-runtime/src/cube.rs, which cuts the layers of a model into groups, and
 *          `CubeScheduler::tick` in crates/nexus-runtime/src/cube_sched.rs, which says which chat runs which group
 *          of layers next, when a waiting chat may enter, and when a chat is refused.
 * Inputs:  slider values (number of chats, number of groups, number of layers) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79). The schedule
 *           loop ends by itself: at most 120 chats of at most 16 steps each (CWE-400).
 * Source of every constant: `MAX_LAYER_SLICES` = 1024 in cube.rs (never reached here, because the slider ends
 *          at 16). `CubeConfig` has no default values in the code. The lab uses values from the scheduler's own unit tests
 *          (`cfg` in cube_sched.rs): `max_sessions` = 4 as in the test with 4 chats, `max_queued` = 64 and
 *          `max_per_slice` = 8.
 * Lab assumptions, not code: all layers have the same size, one new chat arrives before every tick, and every
 *          chat wants one trip through the model.
 * Not modelled: chats at one group share a read only when the model has a shared pass (`cube_begin` asks for it).
 *          State-space models have none, so `cube_advance` runs their chats one after another.
 */

/** Chats inside the cube at once: `max_sessions` in the unit test with 4 chats. */
const MAX_SESSIONS = 4;
/** Chats that may wait: `max_queued` in the unit tests. */
const MAX_QUEUED = 64;
/** Chats that run one group together in one tick: `max_per_slice` in the unit tests. */
const MAX_PER_SLICE = 8;

/** 12345 -> "12,345", the same text for every reader. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 layer", "2 layers". */
const many = (v, word) => `${n(v)} ${word}${v === 1 ? '' : 's'}`;

/**
 * plan_layer_slices for layers of equal size. Returns the number of layers in each group.
 * The code compares bytes: cut when acc >= total / slices * (made + 1). With equal layers this is the same as
 * (i + 1) * slices >= layers * (made + 1).
 */
function planGroups(layers, slices) {
  const plan = [];
  let start = 0;
  for (let i = 0; i < layers; i++) {
    const made = plan.length;
    const remainingSlices = slices - made - 1;
    const remainingLayers = layers - (i + 1);
    const mustCut = remainingLayers === remainingSlices;
    const mayCut = remainingLayers >= remainingSlices;
    const reached = (i + 1) * slices >= layers * (made + 1);
    if (made + 1 < slices && mayCut && (mustCut || reached)) {
      plan.push(i + 1 - start);
      start = i + 1;
    }
  }
  plan.push(layers - start);
  return plan;
}

/** CubeScheduler: submit one chat, then tick, until every accepted chat has crossed the last group. */
function runSchedule(chats, plan, ring) {
  const last = plan.length - 1;
  const queue = [];
  let live = [];
  const s = { ticks: 0, reads: 0, runs: 0, refused: 0, served: 0, longestWait: 0, biggest: 0, log: [] };
  let arrived = 0;
  while (arrived < chats || queue.length > 0 || live.length > 0) {
    if (arrived < chats) {
      arrived += 1;
      // submit: a full queue refuses the new chat.
      if (queue.length >= MAX_QUEUED) s.refused += 1;
      else queue.push({ id: arrived, since: s.ticks });
    }
    // tick: ring admits only when tick mod slices = 0, work stealing on every tick.
    if (!ring || s.ticks % plan.length === 0) {
      while (live.length < MAX_SESSIONS && queue.length > 0) {
        const c = queue.shift();
        s.longestWait = Math.max(s.longestWait, s.ticks - c.since);
        live.push({ id: c.id, at: 0 });
        s.served += 1;
      }
    }
    // Every group with chats runs once, for all chats that stand at it.
    const before = live.map((c) => c.at);
    for (let g = 0; g <= last; g++) {
      const run = live.filter((c, i) => before[i] === g).slice(0, MAX_PER_SLICE);
      if (run.length === 0) continue;
      s.runs += 1;
      s.reads += plan[g];
      s.biggest = Math.max(s.biggest, run.length);
      if (s.log.length < 8) s.log.push({ cells: [s.ticks, g + 1, `chat ${run.map((c) => c.id).join(', ')}`], cls: run.length > 1 ? 'good' : '' });
      for (const c of run) c.at += 1;
    }
    // A chat that crossed the last group is reported as finished before the next tick and frees its place.
    live = live.filter((c) => c.at <= last);
    s.ticks += 1;
  }
  return s;
}

export default {
  id: 'rubiks-cube',
  title: 'Sending several chats through a model that is cut into groups',
  summary: 'A model is a stack of layers. This scheduler cuts the stack into groups and moves chats from group to group, one group for each tick. Chats that stand at the same group share one read of its weights. The rule for letting new chats in decides how often that happens.',
  status: 'experimental',
  statusNote: 'Not connected to the server. Only tests run the scheduler (crates/nexus-runtime/tests/cube_slices.rs). The cutting is also used by the cube_bench example. The switch NEXUS_CUBE_SLICES is named in the docs, but no code reads it yet.',
  sources: [
    { path: 'crates/nexus-runtime/src/cube.rs', symbols: ['plan_layer_slices', 'cube_advance', 'LayerSlice', 'MAX_LAYER_SLICES'] },
    { path: 'crates/nexus-runtime/src/cube_sched.rs', symbols: ['CubeScheduler', 'CubeMode', 'CubeConfig', 'CubeStats', 'max_sessions', 'max_queued', 'max_per_slice', 'tick'] },
  ],
  formula: 'cut after layer i when i × groups ≥ layers × (groups made + 1);  ring: new chats enter only when tick mod groups = 0;  layers read = layers of each group that runs, counted once for each tick',
  archetype: 'matrix',
  nodes: ['Cut the layers', 'Let chats in', 'Run each group once', 'Leave at the end'],
  controls: [
    { id: 'chats', label: 'Chats, one for each tick', min: 1, max: 120, step: 1, value: 8, unit: 'chats' },
    { id: 'groups', label: 'Groups', min: 1, max: 16, step: 1, value: 4, unit: 'groups' },
    { id: 'layers', label: 'Layers in the model', min: 8, max: 96, step: 1, value: 24, unit: 'layers' },
  ],
  modes: [
    { id: 'ring', label: 'Ring: enter together' },
    { id: 'stealing', label: 'Enter at any free place' },
  ],

  /**
   * @param {{chats:number, groups:number, layers:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'ring' (`CubeMode::Ring`) or 'stealing' (`CubeMode::WorkStealing`).
   */
  model(p, mode) {
    const ring = mode === 'ring';
    // plan_layer_slices: slices == 0 || slices > total_layers is refused before anything runs.
    if (p.groups > p.layers) {
      const why = 'Every group needs at least one layer.';
      return {
        metric: { label: 'Layers read', value: 0, unit: 'layers' },
        steps: [
          { title: 'The plan is refused', text: `${n(p.layers)} layers cannot fill ${n(p.groups)} groups. ${why} The code returns an error and does not guess another number.`, node: 0, state: 'bad', kv: [['Groups asked for', p.groups, 'bad'], ['Most groups allowed', p.layers]] },
          { title: 'No chat enters', text: 'Without a plan there is nothing to schedule.', node: 1, state: 'bad', kv: [['Chats served', 0, 'bad']] },
          { title: 'No group runs', text: 'No weights are read.', node: 2, state: 'bad', kv: [['Group runs', 0]] },
          { title: 'Nothing comes out', text: 'Choose fewer groups than the model has layers.', node: 3, state: 'bad', kv: [['Ticks', 0]] },
        ],
      };
    }
    const plan = planGroups(p.layers, p.groups);
    const s = runSchedule(p.chats, plan, ring);
    const alone = s.served * p.layers;
    let from = 1;
    const rows = plan.slice(0, 8).map((size, i) => {
      const r = { cells: [i + 1, size === 1 ? String(from) : `${from} to ${from + size - 1}`, size] };
      from += size;
      return r;
    });
    const shared = s.reads < alone;

    return {
      metric: { label: 'Layers read', value: s.reads, unit: 'layers', limit: alone },
      steps: [
        {
          title: 'The layers are cut into groups',
          text: `The code cuts ${n(p.layers)} layers into ${many(p.groups, 'group')} with about the same number of bytes in each. Only sizes are looked at. No weights are read yet. This lab takes all layers as equally large.`,
          node: 0,
          state: 'ok',
          kv: [['Largest group', many(Math.max(...plan), 'layer')], ['Smallest group', many(Math.min(...plan), 'layer')]],
          table: { title: plan.length > 8 ? 'The first 8 groups' : 'Groups', head: ['Group', 'Layers', 'Count'], rows },
        },
        {
          title: s.refused > 0 ? 'The waiting line is full' : 'New chats are let in',
          text: s.refused > 0
            ? `${n(MAX_QUEUED)} chats are waiting already, so ${many(s.refused, 'new chat')} got a refusal. The line never grows without end.`
            : (ring
              ? `Ring: chats enter only when a new round starts. A round is ${many(p.groups, 'tick')} long. Up to ${MAX_SESSIONS} chats enter at once and then travel together.`
              : `A chat enters on the next tick when one of the ${MAX_SESSIONS} places is free. It does not wait for others.`),
          node: 1,
          state: s.refused > 0 ? 'bad' : (s.longestWait > 0 ? 'warn' : 'ok'),
          kv: [
            ['Places in the cube', MAX_SESSIONS],
            ['Longest wait', many(s.longestWait, 'tick'), s.longestWait > 0 ? 'warn' : 'good'],
            ['Chats refused', s.refused, s.refused > 0 ? 'bad' : 'good'],
          ],
        },
        {
          title: 'Each group runs once for all chats in it',
          text: shared
            ? `Chats that stand at the same group are worked on together. Its weights are read one time for all of them, up to ${MAX_PER_SLICE} chats in one run. Some models, such as state-space models, have no shared run and still read them for each chat.`
            : 'Here no two chats stand at the same group in the same tick. Every run serves one chat, so no read is shared.',
          node: 2,
          state: shared ? 'ok' : 'warn',
          kv: [
            ['Group runs', n(s.runs)],
            ['Most chats in one run', s.biggest, s.biggest > 1 ? 'good' : 'warn'],
            ['Each chat alone', many(alone, 'layer')],
          ],
          table: { title: 'The first runs', head: ['Tick', 'Group', 'Chats'], rows: s.log },
        },
        {
          title: 'A chat leaves after the last group',
          text: `All chats are through after ${many(s.ticks, 'tick')}. The scheduler refuses the next tick until every chat that crossed the last group is reported, so none is lost or run twice. Fewer reads do not by themselves mean a faster answer.`,
          node: 3,
          state: s.refused > 0 ? 'bad' : 'ok',
          kv: [['Ticks', n(s.ticks)], ['Chats served', s.served, 'good'], ['Layers read', n(s.reads)]],
          meter: {
            title: 'Layers read',
            total: alone,
            parts: [{ value: s.reads, cls: shared ? 'ok' : 'warn' }],
            left: `Read ${n(s.reads)}`,
            right: `Each chat alone ${n(alone)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from plan_layer_slices, submit and tick. Chat 1 arrives before tick 0, chat 2 before tick 1, ...
  // 1. Ring, 4 groups: chat 1 enters at tick 0, chats 2 to 5 at tick 4, chats 6 to 8 at tick 8. Three trips through
  //    24 layers = 72 layers. Chat 2 waited 3 ticks. Chats shared runs.
  // 2. Any free place, 4 groups: chat 1 leaves after tick 3, so chat 5 finds a place at tick 4, and so on. Nobody
  //    waits and nobody travels together: 8 × 24 = 192 layers.
  // 3. Any free place, 8 groups: chats 1 to 4 hold the 4 places until tick 7. Chat 5 arrives at tick 4 and enters
  //    at tick 8. Still one chat in each run: 8 × 24 = 192 layers, and now with a wait.
  // 4. 16 groups in a model with 8 layers: 16 > 8, refused.
  // 5. Ring, 16 groups, 120 chats, 24 layers. After the first entry the line holds 12, 24, 36, 48 chats after ticks
  //    16, 32, 48, 64 and 60 after tick 80. It is full (64) after tick 84. Arrivals at ticks 85 to 96 are refused
  //    (12), 101 to 112 (12) and 117 to 119 (3), together 27. Served: 93 = 1 + 23 × 4, so 24 trips × 24 = 576.
  checks: [
    { params: { chats: 8, groups: 4, layers: 24 }, mode: 'ring', metric: 72, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { chats: 8, groups: 4, layers: 24 }, mode: 'stealing', metric: 192, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { chats: 8, groups: 8, layers: 24 }, mode: 'stealing', metric: 192, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { chats: 8, groups: 16, layers: 8 }, mode: 'ring', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { chats: 120, groups: 16, layers: 24 }, mode: 'ring', metric: 576, states: ['ok', 'bad', 'ok', 'bad'] },
  ],
};
