/**
 * File: site/assets/lab/specs/direct-loading.js
 * Purpose: Visual Lab spec for loading GGUF files directly. It follows `NativeWeights::rule` in
 *          crates/nexus-ollama/src/native_weights.rs, the one place that decides which tensors (tables of weights)
 *          are used in place from the file and which are copied into memory in another format, and the memory limit
 *          `idle_room` in crates/nexus-ollama/src/paging_guard.rs.
 * Inputs:  slider values (weights in the model, installed memory) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so one
 *           run costs the same for every setting (CWE-400).
 * Source of every constant: 34 bytes for 32 copied weights is the Q8_0 row of `copied_bytes`; Q8_0 is the default of
 *          the `transcode` setting (`default_transcode` in crates/nexus-runtime/src/direct_load.rs). `HEADROOM_BYTES`
 *          = 2 GiB and `UNCOUNTED_RAM_DIVISOR` = 8 in paging_guard.rs. `MEASURED_IN_PLACE` = Q2_K only, and only on a
 *          processor with AVX2. Block sizes in the file: `GgmlType::block` in crates/nexus-ollama/src/quant.rs:
 *          Q8_0 32 weights in 34 bytes, Q4_K 256 in 144, Q2_K 256 in 84.
 * Simplification: only GGUF files follow this memory rule; safetensors files keep F32 and F16 in place and copy the
 *          rest. A real GGUF file is a mixture. The lab counts every weight in the file's main type. The few tensors
 *          that have to be split or joined are always copied and are left out, and so are types without a kernel of
 *          their own, which `rule` copies even when the copy is over the limit.
 */

/** Bytes for 32 copied weights with the default policy: `copied_bytes`, `QuantPolicy::Q8_0`. */
const COPY_BYTES_PER_32 = 34;
/** Memory always left free, in GiB: `HEADROOM_BYTES`. */
const HEADROOM_GIB = 2;
/** One part in this many of the installed memory is left out: `UNCOUNTED_RAM_DIVISOR`. */
const UNCOUNTED = 8;
const GIB = 1024 * 1024 * 1024;

/** The three cases. `always`: used in place in every file. `measured`: in place by the rule for the main type. */
const TYPES = {
  q4k: { name: 'Q4_K', weights: 256, bytes: 144, always: false, measured: false },
  q2k: { name: 'Q2_K', weights: 256, bytes: 84, always: false, measured: true },
  'q8-0': { name: 'Q8_0', weights: 32, bytes: 34, always: true, measured: false },
};

/** Two decimals and "1,234.5" grouping, without the reader's own number format. */
const g = (v) => String(Math.round(v * 100) / 100).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

export default {
  id: 'direct-loading',
  title: 'Running a downloaded model file as it is',
  summary: 'NEXUS can run GGUF and safetensors files, the common download formats, without converting them first. Tables of weights in a few formats are used straight from the file. Others are copied into memory in a simpler format. For many GGUF formats this copy is only made when it fits. The lab shows that rule.',
  status: 'on',
  statusNote: 'On by default. NEXUS_DIRECT_LOAD=0 turns it off, and such files are then refused. In the server, a setting saved in direct-load.json wins. NEXUS_DIRECT_MAX_RAM_MB can lower the memory limit.',
  sources: [
    { path: 'crates/nexus-ollama/src/native_weights.rs', symbols: ['NativeWeights', 'for_file', 'rule', 'copied_bytes', 'dtype_for', 'MEASURED_IN_PLACE', 'CopyPlan'] },
    { path: 'crates/nexus-ollama/src/paging_guard.rs', symbols: ['idle_room', 'HEADROOM_BYTES', 'UNCOUNTED_RAM_DIVISOR'] },
    { path: 'crates/nexus-ollama/src/direct.rs', symbols: ['DirectSink', 'borrow', 'push', 'open_gguf_direct', 'native_weights'] },
    { path: 'crates/nexus-runtime/src/direct_load.rs', symbols: ['open_if_direct', 'DirectLoadSettings', 'default_transcode', 'from_env'] },
    { path: 'crates/nexus-ollama/src/quant.rs', symbols: ['GgmlType', 'block'] },
  ],
  formula: 'copy = weights ÷ 32 × 34 bytes, for formats that are not used in place;  limit = memory − memory ÷ 8 − 2 GiB;  copy > limit: nothing is copied',
  archetype: 'pipeline',
  nodes: ['Read the file header', 'Check the format', 'Compare with memory', 'Run the model'],
  controls: [
    { id: 'billions', label: 'Weights in the model', min: 0.5, max: 120, step: 0.5, value: 7, unit: 'billion' },
    { id: 'ram', label: 'Installed memory', min: 4, max: 128, step: 4, value: 16, unit: 'GiB' },
  ],
  modes: [
    { id: 'q4k', label: 'Q4_K file' },
    { id: 'q2k', label: 'Q2_K file, AVX2 processor' },
    { id: 'q8-0', label: 'Q8_0 file' },
  ],

  /**
   * @param {{billions:number, ram:number}} p Clean slider values (billions of weights, installed memory in GiB).
   * @param {string} mode Main format of the file: 'q4k', 'q2k' or 'q8-0'.
   */
  model(p, mode) {
    const type = TYPES[mode];
    const weights = Math.round(p.billions * 1e9);
    const fileGib = ((weights / type.weights) * type.bytes) / GIB;
    // idle_room: (total - total / 8) - 2 GiB
    const limitGib = p.ram - p.ram / UNCOUNTED - HEADROOM_GIB;
    // rule: first the choice for the main type, then the size of what would still be copied.
    const stays = type.always || type.measured;
    const wantedGib = stays ? 0 : (Math.ceil(weights / 32) * COPY_BYTES_PER_32) / GIB;
    const tooBig = wantedGib > limitGib;
    const copyGib = tooBig ? 0 : wantedGib;

    let check;
    if (type.always) check = 'Q8_0 is one of four formats that always stay in the file. The others are F32, F16 and Q4_0. NEXUS computes with them exactly as they are stored.';
    else if (type.measured) check = 'A file whose main format is Q2_K stays as it is when the processor has AVX2, a set of fast instructions. Without AVX2 it is handled like the Q4_K file.';
    else check = 'Q4_K is not on the list of formats that stay in the file by default. The plan is to unpack each table once and keep it in memory as Q8_0, which takes 34 bytes for 32 weights.';

    let fit;
    if (stays) fit = 'Nothing has to be copied, so the memory limit does not matter here. The limit is the installed memory without one eighth of it and without 2 GiB for other programs.';
    else if (tooBig) fit = 'The copy is larger than the limit. The limit is the installed memory without one eighth of it and without 2 GiB for other programs. So the plan changes and nothing is copied.';
    else fit = 'The copy fits. The limit is the installed memory without one eighth of it and without 2 GiB for other programs. It uses installed memory, not free memory, so the answer is the same at every start.';

    let run;
    if (stays) run = 'The weights are read from the file while the model runs. The system keeps the parts it needs in memory and can drop them again, because they are still in the file.';
    else if (tooBig) run = 'All weights are read from the file in the format they are stored in. The code treats this as the slower way of computing, but prefers it to a load that fails or a computer that keeps moving memory to the drive.';
    else run = 'The model runs from the Q8_0 copy in memory. The copy is larger than the file, because each weight takes more space in Q8_0.';

    return {
      metric: { label: 'Memory for copies', value: copyGib, unit: 'GiB' },
      steps: [
        {
          title: 'The file header is read',
          text: 'The first four bytes say GGUF. The header then lists every table of weights with its format and size. The format that holds the most weights is the main format of the file.',
          node: 0,
          state: 'ok',
          kv: [['Weights', `${g(p.billions)} billion`], ['Main format', type.name], ['Size of the weights', `${g(fileGib)} GiB`]],
        },
        {
          title: 'Can this format be used as it is?',
          text: check,
          node: 1,
          state: stays ? 'ok' : 'warn',
          kv: [['Plan', stays ? 'use it in the file' : 'copy it as Q8_0', stays ? 'good' : 'warn'], ['Bits for each weight', g((type.bytes * 8) / type.weights)], ['Bits in a Q8_0 copy', '8.5']],
        },
        {
          title: 'Would the copy fit in memory?',
          text: fit,
          node: 2,
          state: tooBig ? 'warn' : 'ok',
          kv: [['Copy needs', stays ? 'nothing' : `${g(wantedGib)} GiB`, tooBig ? 'warn' : 'good'], ['Limit', `${g(limitGib)} GiB`]],
          meter: {
            title: 'Copy against the limit',
            total: limitGib,
            parts: [{ value: Math.min(wantedGib, limitGib), cls: tooBig ? 'over' : 'ok' }],
            left: stays ? 'Needs nothing' : `Needs ${g(wantedGib)} GiB`,
            right: `Limit ${g(limitGib)} GiB`,
          },
        },
        {
          title: tooBig ? 'The model runs from the file after all' : (stays ? 'The model runs from the file' : 'The model runs from the copy'),
          text: run,
          node: 3,
          state: tooBig ? 'warn' : 'ok',
          kv: [['Copied into memory', copyGib > 0 ? `${g(copyGib)} GiB` : 'nothing', copyGib > 0 ? 'warn' : 'good'], ['Used in place', copyGib > 0 ? 'nothing' : `${g(fileGib)} GiB`]],
        },
      ],
    };
  },

  // Worked by hand from copied_bytes (Q8_0: weights ÷ 32 × 34) and idle_room (memory − memory ÷ 8 − 2 GiB).
  // 1. 7 billion ÷ 32 = 218,750,000 blocks × 34 = 7,437,500,000 bytes ÷ 1,073,741,824 = 6.9267 GiB.
  //    Limit: 16 − 2 − 2 = 12 GiB. It fits, so it is copied.
  // 2. 14 billion: 14,875,000,000 bytes = 13.85 GiB, over 12 GiB. Nothing is copied: 0.
  // 3. The same 7 billion with 8 GiB installed: limit 8 − 1 − 2 = 5 GiB, less than 6.93. Nothing is copied: 0.
  // 4. 1 billion with 4 GiB: 1,062,500,000 bytes = 0.98953 GiB, limit 4 − 0.5 − 2 = 1.5 GiB. Copied.
  // 5. and 6. Q2_K with AVX2 and Q8_0 stay in the file whatever the size: 0.
  checks: [
    { params: { billions: 7, ram: 16 }, mode: 'q4k', metric: 6.9267, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { billions: 14, ram: 16 }, mode: 'q4k', metric: 0, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { billions: 7, ram: 8 }, mode: 'q4k', metric: 0, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { billions: 1, ram: 4 }, mode: 'q4k', metric: 0.98953, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { billions: 70, ram: 16 }, mode: 'q2k', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { billions: 7, ram: 16 }, mode: 'q8-0', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
