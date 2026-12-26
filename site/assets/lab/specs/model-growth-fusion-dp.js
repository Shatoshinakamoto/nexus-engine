/**
 * File: site/assets/lab/specs/model-growth-fusion-dp.js
 * Purpose: Visual Lab spec for making a model larger. It counts the numbers of the new model as `plan_depth` (add
 *          layers) and `plan_widen` (wider layers) in crates/nexus-runtime/src/grow_native.rs do, and applies the
 *          limits in the order of `run_grow_capped` and `check_planned` (growth_limits.rs): parameters, storage,
 *          free disk space.
 * Inputs:  slider values (copies of the model's own layers, parameter limit, free disk space) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops,
 *           so one run costs the same for every setting (CWE-400).
 * Source of every constant: `DEFAULT_MIN_FREE_DISK_BYTES` = 10 GiB in crates/nexus-runtime/src/growth_limits.rs, where
 *          `max_parameters` and `max_storage_bytes` have no value by default; `max_output_gib` = 2048 in
 *          crates/nexus-runtime/src/main.rs.
 * Made up for this lab: the example model (the usual shape of a model with 7 billion parameters: 32 layers, 4,096
 *          numbers for each token, 11,008 in the middle of the feed-forward part, 32,000 tokens), stored with 2 bytes
 *          for each number (F16) and 4 bytes for the numbers of the normalisation (F32); and the 64 GiB storage limit
 *          of the third case.
 * What is left out: the file header (small), growing with parts of other models (these must be related to the base,
 *          `KINSHIP_MIN`), growing with experts (`plan_moe`), the size of an .nxm file that already holds parts, and
 *          the refusal by `max_output_gib` (the largest file here has 193.5 GiB, so it is never reached).
 */

/** Bytes in one GiB, the `GIB` of growth_limits.rs. */
const GIB = 1024 ** 3;
/** Space that stays free on the drive, in GiB: `DEFAULT_MIN_FREE_DISK_BYTES`. */
const KEEP_FREE_GIB = 10;
/** Largest output file in GiB when nothing else is set: the default of `--max-output-gib`. */
const MAX_OUTPUT_GIB = 2048;
/** Storage limit in GiB of the third case, as `--max-storage-gib 64` would set it. An example, not a default. */
const EXAMPLE_STORAGE_GIB = 64;

// The example model (made up, see the file header).
const LAYERS = 32;
const EMBD = 4096;
const FF = 11008;
const VOCAB = 32000;
/** Four attention tables of EMBD × EMBD in every layer. */
const ATTENTION = 4 * EMBD * EMBD;
/** Three feed-forward tables of EMBD × FF in every layer (gate, up, down). */
const FEED = 3 * EMBD * FF;
/** Two normalisation lists in every layer. */
const NORMS = 2 * EMBD;
/** Outside the layers: the token table, the output table and one normalisation list. */
const OUTSIDE = 2 * VOCAB * EMBD + EMBD;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** Parameters in billions with two decimals, as the refusal text of the program shows them. */
const billions = (v) => `${(v / 1e9).toFixed(2)} billion`;
/** GiB with one decimal. */
const gib = (v) => `${n(v.toFixed(1))} GiB`;

export default {
  id: 'model-growth-fusion-dp',
  title: 'Growing a model: more layers, wider layers and size limits',
  summary: 'NEXUS can build a larger model file from a finished model. It repeats the layers or makes each layer wider. Widening with copies keeps the answers the same. Repeated layers change the answers and need more training. Limits on parameters, storage and free disk space are checked before anything is written.',
  status: 'opt-in',
  statusNote: 'Runs only when you start it: nexus-runtime grow with --plan and --out, or a grow job. Limits: --max-params-b, --max-storage-gib and --min-free-gib, or nexus-runtime growth-limits.',
  sources: [
    { path: 'crates/nexus-runtime/src/grow_native.rs', symbols: ['plan_depth', 'plan_widen', 'run_grow_capped', 'output_parameters', 'function_preserving', 'size_gate'] },
    { path: 'crates/nexus-runtime/src/growth_limits.rs', symbols: ['GrowthLimits', 'check_planned', 'check_free', 'max_parameters', 'max_storage_bytes', 'DEFAULT_MIN_FREE_DISK_BYTES', 'DiskWatch'] },
    { path: 'crates/nexus-runtime/src/grow_nxm.rs', symbols: ['composite_footprint_bytes'] },
    { path: 'crates/nexus-runtime/src/main.rs', symbols: ['max_params_b', 'max_storage_gib', 'min_free_gib', 'max_output_gib'] },
  ],
  formula: 'repeat: outside + copies × 32 × layer;  widen: outside + 32 × (attention + norms + copies × feed-forward);  refused if parameters > limit, file > storage limit, or free space < file + 10 GiB',
  archetype: 'journal',
  nodes: ['Plan the new model', 'Parameter limit', 'Storage limit', 'Free disk space', 'Write the file'],
  controls: [
    { id: 'times', label: 'Copies (of layers or width)', min: 2, max: 16, step: 1, value: 2, unit: 'copies' },
    { id: 'cap', label: 'Parameter limit (0 = none)', min: 0, max: 200, step: 1, value: 0, unit: 'billion' },
    { id: 'free', label: 'Free disk space', min: 10, max: 500, step: 5, value: 100, unit: 'GiB' },
  ],
  modes: [
    { id: 'depth', label: 'Repeat the layers' },
    { id: 'widen', label: 'Widen the layers' },
    { id: 'storage', label: 'Repeat, limit of 64 GiB' },
  ],

  /**
   * @param {{times:number, cap:number, free:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'depth' (repeat all layers), 'widen' (wider feed-forward part) or 'storage' (repeat all
   *        layers, with a storage limit of 64 GiB).
   */
  model(p, mode) {
    const widen = mode === 'widen';
    const layers = widen ? LAYERS : LAYERS * p.times;
    const width = widen ? FF * p.times : FF;
    // plan_depth copies whole layers. plan_widen adds up the feed-forward widths and takes the rest from the base.
    const layer = ATTENTION + NORMS + (widen ? FEED * p.times : FEED);
    const base = OUTSIDE + LAYERS * (ATTENTION + NORMS + FEED);
    const params = OUTSIDE + layers * layer;
    // F16 tables take 2 bytes for each number, F32 normalisation lists 4.
    const norms = layers * NORMS + EMBD;
    const file = ((params - norms) * 2 + norms * 4) / GIB;

    // run_grow_capped and check_planned: a limit of 0 on the command line means no limit.
    const cap = p.cap * 1e9;
    const overParams = cap > 0 && params > cap;
    const store = mode === 'storage' ? EXAMPLE_STORAGE_GIB : 0;
    const overStore = store > 0 && file > store;
    // check_free: free < need + floor is refused.
    const need = file + KEEP_FREE_GIB;
    const overDisk = p.free < need;

    const steps = [{
      title: widen ? 'Every layer gets wider' : 'The layers are repeated',
      text: widen
        ? `The number of layers stays ${LAYERS}. Only the feed-forward part of each layer grows: ${p.times} copies stand side by side, and each copy counts for a share of the result.`
        : `The ${LAYERS} layers of the model are used ${p.times} times, one block after the other. The token table and the output table stay as they are, so the total grows a little less than ${p.times} times.`,
      node: 0,
      state: 'ok',
      kv: [
        ['Example model', billions(base)],
        ['Layers', `${LAYERS} → ${n(layers)}`, widen ? undefined : 'hot'],
        ['Feed-forward width', `${n(FF)} → ${n(width)}`, widen ? 'hot' : undefined],
        ['Parameters planned', billions(params), 'hot'],
        ['File size', gib(file)],
      ].map((r) => (r[2] ? r : r.slice(0, 2))),
    }];

    steps.push({
      title: 'Is the parameter limit kept?',
      text: cap === 0
        ? 'A parameter is one stored number of the model. No limit is set here, which is the default, so this check always passes.'
        : (overParams
          ? 'The new model would have more parameters than the limit allows. The run stops here, before a file is made.'
          : 'The new model stays within the limit, so the plan goes on to the next check.'),
      node: 1,
      state: overParams ? 'bad' : 'ok',
      kv: [['Parameters planned', billions(params)], ['Limit', cap === 0 ? 'none' : billions(cap), overParams ? 'bad' : 'good']],
      ...(cap > 0 ? {
        meter: {
          title: 'Parameters against the limit',
          total: Math.max(cap, params),
          parts: [{ value: Math.min(cap, params), cls: 'ok' }, { value: Math.max(0, params - cap), cls: 'over' }],
          marks: [{ value: cap }],
          left: `Planned ${billions(params)}`,
          right: `Limit ${billions(cap)}`,
        },
      } : {}),
    });

    if (!overParams) {
      steps.push({
        title: 'Is the storage limit kept?',
        text: store === 0
          ? `This limit is for the finished file, and for the .nxm file it is added to, if there is one. No limit is set here, which is the default. The grow command has one more limit: ${n(MAX_OUTPUT_GIB)} GiB for one output file (--max-output-gib).`
          : (overStore
            ? 'The finished file would be larger than the storage limit. The run stops here, before a file is made.'
            : 'The finished file is within the storage limit, so the plan goes on to the next check.'),
        node: 2,
        state: overStore ? 'bad' : 'ok',
        kv: [['File size', gib(file)], ['Limit', store === 0 ? 'none' : gib(store), overStore ? 'bad' : 'good']],
        ...(store > 0 ? {
          meter: {
            title: 'File against the limit',
            total: Math.max(store, file),
            parts: [{ value: Math.min(store, file), cls: 'ok' }, { value: Math.max(0, file - store), cls: 'over' }],
            marks: [{ value: store }],
            left: `File ${gib(file)}`,
            right: `Limit ${gib(store)}`,
          },
        } : {}),
      });
    }

    if (!overParams && !overStore) {
      steps.push({
        title: 'Is there room on the drive?',
        text: overDisk
          ? `The file must fit and ${KEEP_FREE_GIB} GiB must stay free on the drive. That is not the case, so the run is refused.`
          : `The file fits and ${KEEP_FREE_GIB} GiB stay free. The free space is looked at again while the file is written. If another program fills the drive, the run stops.`,
        node: 3,
        state: overDisk ? 'bad' : 'ok',
        kv: [
          ['File size', gib(file)],
          ['Must stay free', gib(KEEP_FREE_GIB)],
          ['Needed in total', gib(need), overDisk ? 'bad' : 'good'],
          ['Free now', gib(p.free)],
        ],
        meter: {
          title: 'Needed space and free space',
          total: Math.max(p.free, need),
          parts: [{ value: file, cls: overDisk ? 'over' : 'ok' }, { value: KEEP_FREE_GIB, cls: 'dim' }],
          marks: [{ value: p.free }],
          left: `Needed ${gib(need)}`,
          right: `Free ${gib(p.free)}`,
        },
      });
    }

    const refused = overParams || overStore || overDisk;
    steps.push({
      title: refused ? 'Refused: nothing is written' : 'The new file is written',
      text: refused
        ? 'All limits are checked before the first byte is written. The model you started from is not changed either. Choose a smaller plan, or raise the limit if there is room.'
        : (widen
          ? 'The copies are copies of the model itself and their shares add up to 1. So the answers stay the same, apart from rounding. The extra width has learned nothing new yet.'
          : 'The new file is ready, but its answers are not those of the old model. A model with repeated layers needs more training before it is useful. The report of the run says so.'),
      node: 4,
      state: refused ? 'bad' : (widen ? 'ok' : 'warn'),
      kv: refused
        ? [['Stopped by', overParams ? 'parameter limit' : (overStore ? 'storage limit' : 'free disk space'), 'bad'], ['Written', 'nothing']]
        : [['Parameters', billions(params), 'hot'], ['File size', gib(file)], ['Answers', widen ? 'same as before' : 'changed, needs training', widen ? 'good' : 'warn']],
    });

    return {
      metric: { label: 'Parameters planned', value: params / 1e9, unit: 'billion', ...(cap > 0 ? { limit: p.cap } : {}) },
      steps,
    };
  },

  // Worked by hand from plan_depth, plan_widen, run_grow_capped, check_planned and check_free.
  // Attention 4 × 4096² = 67,108,864. Feed-forward 3 × 4096 × 11008 = 135,266,304. Norms 8,192. A layer has
  // 202,383,360 numbers. Outside the layers: 2 × 32,000 × 4096 + 4096 = 262,148,096.
  // 1. Repeat 2 times: 262,148,096 + 64 × 202,383,360 = 13,214,683,136. Its file has 13,214,154,752 numbers of 2 bytes
  //    and 528,384 of 4 bytes = 26,430,423,040 bytes = 24.6 GiB. 100 GiB are free, 34.6 are needed: written.
  // 2. Widen 2 times: 262,148,096 + 32 × (67,108,864 + 8,192 + 270,532,608) = 11,066,937,344. Written.
  // 3. Repeat 8 times with a limit of 50 billion: 262,148,096 + 256 × 202,383,360 = 52,072,288,256. Over the limit.
  // 4. Storage limit 64 GiB, repeat 6 times: 262,148,096 + 192 × 202,383,360 = 39,119,753,216 numbers, file
  //    78,242,660,352 bytes = 72.9 GiB. Over 64.
  // 5. Storage limit 64 GiB, repeat 5 times: 262,148,096 + 160 × 202,383,360 = 32,643,485,696 numbers, file
  //    65,289,601,024 bytes = 60.8 GiB. Within 64, but 70.8 GiB are needed and only 70 are free: refused.
  checks: [
    { params: { times: 2, cap: 0, free: 100 }, mode: 'depth', metric: 13.214683136, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { times: 2, cap: 0, free: 100 }, mode: 'widen', metric: 11.066937344, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { times: 8, cap: 50, free: 500 }, mode: 'depth', metric: 52.072288256, states: ['ok', 'bad', 'bad'] },
    { params: { times: 6, cap: 0, free: 500 }, mode: 'storage', metric: 39.119753216, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { times: 5, cap: 0, free: 70 }, mode: 'storage', metric: 32.643485696, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
  ],
};
