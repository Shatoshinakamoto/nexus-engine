/**
 * File: site/assets/lab/specs/sliced-execution.js
 * Purpose: Visual Lab spec for running a model that is larger than the memory. It follows `TierPlanner::plan` in
 *          crates/nexus-runtime/src/hardware.rs: at every model load the runtime goes through the layers in order and
 *          marks each one as "stays in memory" or "read from the file when needed", and works out how much memory the
 *          whole model may take. The third case adds the refusal of `plan_evictions` in
 *          crates/nexus-runtime/src/residency.rs.
 * Inputs:  slider values (memory, number of layers, size of one layer) cleaned by ../studio-model.js, and the case
 *          (automatic budget, budget set by hand, or budget plus hard limit).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400).
 * Source of every constant: in crates/nexus-runtime/src/hardware.rs the automatic budget is
 *          `available_ram_bytes` × 3 ÷ 4, `MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES` = 160 MiB and
 *          `MODEL_PRIVATE_WORKING_SET_DIVISOR` = 5.
 * Slider positions at the start are only examples; the source has no default for them.
 * What is left out: all layers have the same size here. The tables that belong to no layer (word table, output
 *          table) come off the budget first in the source; they are 0 here. No graphics card: with one, layers that
 *          fit in its first 512 MiB get a third mark and leave more of the budget for the others. Their weights still
 *          count in the total. Weights that the runtime copies while loading (see the lab native-backported-runtimes)
 *          are not used straight from the file, so the system cannot simply drop them.
 */

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;
/** Working memory of the program itself, at least: `MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES` = 160 MiB. */
const PRIVATE_FLOOR = 160 * MIB;
/** ... or one fifth of the weights: `MODEL_PRIVATE_WORKING_SET_DIVISOR` = 5. */
const PRIVATE_DIVISOR = 5;

/** 1638.4 -> "1,638.4", without the reader's own number format, so every reader sees the same text. */
const num = (v, digits) => {
  const [whole, rest] = v.toFixed(digits).split('.');
  const frac = rest ? rest.replace(/0+$/, '') : '';
  return whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (frac ? `.${frac}` : '');
};
/** Bytes as MiB below 1 GiB, else as GiB. */
const size = (bytes) => (bytes >= GIB ? `${num(bytes / GIB, 2)} GiB` : `${num(bytes / MIB, 1)} MiB`);
/** "1 layer", "2 layers". */
const layers = (count) => `${count} ${count === 1 ? 'layer' : 'layers'}`;

export default {
  id: 'sliced-execution',
  title: 'Running a model that is larger than the memory',
  summary: 'A language model is a stack of layers that run one after another. So not every layer has to be in memory at the same time. When a model is loaded, the runtime plans which layers can stay in memory and which ones are read from the file when they are needed. The plan is advice, not a guarantee.',
  status: 'on',
  statusNote: 'The plan is made at every load. It is advice: the engine does not enforce it. nexus-runtime serve --ram-budget-mb sets the budget. The hard limit NEXUS_RESIDENCY_BUDGET_MB is off until you set it.',
  sources: [
    { path: 'crates/nexus-runtime/src/hardware.rs', symbols: ['TierPlanner', 'plan', 'LayerResidency', 'PinnedRam', 'StreamedMmap', 'estimated_ram_footprint_bytes', 'MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES', 'MODEL_PRIVATE_WORKING_SET_DIVISOR'] },
    { path: 'crates/nexus-runtime/src/residency.rs', symbols: ['ResidencyPolicy', 'plan_evictions', 'NoRoom', 'budget_bytes'] },
    { path: 'crates/nexus-runtime/src/server.rs', symbols: ['plan_evictions', 'estimated_ram_footprint_bytes'] },
  ],
  formula: 'budget = free memory × ¾ or your own;  a layer stays if its size ≤ budget left, else it is read from the file;  total = weights + one read layer + max(160 MiB, weights ÷ 5)',
  archetype: 'tiers',
  nodes: ['Model file on disk', 'Memory budget', 'Layer by layer', 'Total to expect'],
  controls: [
    { id: 'mem', label: 'Free memory, or your limit', min: 1, max: 256, step: 1, value: 16, unit: 'GiB' },
    { id: 'count', label: 'Layers in the model', min: 4, max: 128, step: 1, value: 32, unit: 'layers' },
    { id: 'layer', label: 'Size of one layer', min: 16, max: 4096, step: 16, value: 512, unit: 'MiB' },
  ],
  modes: [
    { id: 'auto', label: 'Automatic budget' },
    { id: 'given', label: 'Budget you set' },
    { id: 'hard', label: 'Budget plus hard limit' },
  ],

  /**
   * @param {{mem:number, count:number, layer:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'auto' (three quarters of the free memory), 'given' (--ram-budget-mb is the slider value) or
   *                      'hard' (the same, and NEXUS_RESIDENCY_BUDGET_MB is the slider value too).
   */
  model(p, mode) {
    const mem = p.mem * GIB;
    const one = p.layer * MIB;
    const weights = p.count * one;
    // plan: Some(mb) => mb * 1 MiB, None => available_ram_bytes * 3 / 4
    const budget = mode === 'auto' ? Math.floor((mem * 3) / 4) : mem;
    // plan: each layer in order takes its size from `remaining_ram`, or is marked StreamedMmap when it no longer fits.
    const kept = Math.min(p.count, Math.floor(budget / one));
    const read = p.count - kept;
    // plan: stream_overhead = the largest layer that is read from the file, 0 when there is none.
    const extra = read > 0 ? one : 0;
    // plan: private_working_set_bytes = FLOOR.max(disk / DIVISOR)
    const own = Math.max(PRIVATE_FLOOR, Math.floor(weights / PRIVATE_DIVISOR));
    const total = weights + extra + own;
    // plan_evictions with no other model loaded: refuse when the estimate is over the hard limit.
    const refused = mode === 'hard' && total > mem;

    const planState = read > 0 ? 'warn' : 'ok';
    let budgetText = 'You did not set a budget, so the runtime takes three quarters of the memory that is free now.';
    if (mode === 'given') budgetText = 'You set the budget with --ram-budget-mb. The runtime plans with exactly this amount.';
    if (mode === 'hard') budgetText = 'You set the same amount twice: as budget for the plan and as hard limit for all loaded models together.';

    let endTitle = 'The total is worked out';
    let endText = 'The estimate counts every weight plus working memory, and it aims high on purpose. The system can drop weights that are used straight from the file and read them again. So a model larger than the memory may still run, but slowly.';
    if (mode === 'hard') {
      endTitle = refused ? 'The model is refused' : 'The model is accepted';
      endText = refused
        ? 'With a hard limit the runtime does not count on dropping weights. The full estimate is over the limit and there is no idle model to unload, so the model is refused with a message that names both sizes.'
        : 'With a hard limit the runtime compares the full estimate with the limit. It fits, so the model is kept ready to answer.';
    }

    return {
      metric: { label: 'Layers to read from the file', value: read, unit: 'layers', limit: p.count },
      steps: [
        {
          title: 'The model file is measured',
          text: 'The file lists the size of every block of weights and the layer it belongs to. The layers run in order, one after another, and each one needs only its own weights while it runs.',
          node: 0,
          state: 'ok',
          kv: [['Layers', `${p.count}`], ['One layer', size(one)], ['All weights', size(weights)]],
        },
        {
          title: 'The memory budget is set',
          text: budgetText,
          node: 1,
          state: 'ok',
          kv: [[mode === 'auto' ? 'Free memory' : 'Your limit', size(mem)], ['Budget', size(budget), 'good']],
        },
        {
          title: read > 0 ? 'Some layers do not fit' : 'Every layer fits',
          text: read > 0
            ? 'The runtime goes through the layers in order. A layer that fits in the rest of the budget is marked to stay in memory, the others to be read from the file when needed. The marks are advice: the system decides what really stays.'
            : 'The runtime goes through the layers in order. Each one fits in the rest of the budget, so all of them are marked to stay in memory.',
          node: 2,
          state: planState,
          kv: [
            ['Stay in memory', layers(kept), kept > 0 ? 'good' : 'warn'],
            ['Read from the file', layers(read), read > 0 ? 'warn' : 'good'],
            ['Memory for kept layers', size(kept * one)],
          ],
          meter: {
            title: 'Layers of the model',
            total: p.count,
            parts: [{ value: kept, cls: 'ok' }, { value: read, cls: 'warn' }],
            left: `Stay ${kept}`,
            right: `Read again ${read}`,
          },
        },
        {
          title: endTitle,
          text: endText,
          node: 3,
          state: refused ? 'bad' : (mode === 'hard' ? 'ok' : planState),
          kv: [
            ['If every layer stayed', size(weights + own)],
            ['Estimate for this plan', size(total), refused ? 'bad' : 'hot'],
            [mode === 'auto' ? 'Free memory' : 'Your limit', size(mem)],
          ],
          table: {
            title: 'What the total counts',
            head: ['Part', 'Memory'],
            rows: [
              { cells: ['All weights', size(weights)] },
              { cells: ['One layer being read', extra > 0 ? size(extra) : 'none'] },
              { cells: ['Working memory of the program', size(own)] },
            ],
          },
        },
      ],
    };
  },

  // Worked by hand from TierPlanner::plan and plan_evictions.
  // 1. 16 GiB free, budget 12 GiB = 12,288 MiB. 12,288 ÷ 512 = 24 layers stay, 32 − 24 = 8 are read from the file.
  // 2. 24 GiB free, budget 18 GiB = 18,432 MiB. 18,432 ÷ 512 = 36, more than 32. All stay: 0.
  // 3. Budget set to 16 GiB = 16,384 MiB. 16,384 ÷ 512 = 32. All stay: 0.
  // 4. The same with a hard limit of 16 GiB. All stay: 0. Total = 16,384 + 16,384 ÷ 5 = 19,660.8 MiB, over 16,384. Refused.
  // 5. Hard limit 20 GiB = 20,480 MiB. The total of 19,660.8 MiB fits. Accepted: 0.
  // 6. 1 GiB free, budget 768 MiB, layers of 4,096 MiB. None fits: all 32 are read from the file.
  checks: [
    { params: { mem: 16, count: 32, layer: 512 }, mode: 'auto', metric: 8, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { mem: 24, count: 32, layer: 512 }, mode: 'auto', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { mem: 16, count: 32, layer: 512 }, mode: 'given', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { mem: 16, count: 32, layer: 512 }, mode: 'hard', metric: 0, states: ['ok', 'ok', 'ok', 'bad'] },
    { params: { mem: 20, count: 32, layer: 512 }, mode: 'hard', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { mem: 1, count: 32, layer: 4096 }, mode: 'auto', metric: 32, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
