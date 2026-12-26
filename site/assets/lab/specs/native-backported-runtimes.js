/**
 * File: site/assets/lab/specs/native-backported-runtimes.js
 * Purpose: Visual Lab spec for how NEXUS runs a GGUF model file that was made for other programs. It follows
 *          `NativeWeights::rule` in crates/nexus-ollama/src/native_weights.rs: the weights run exactly as they are
 *          stored, or they are copied to the type Q8_0 in memory. A type that is not known is refused by
 *          `GgmlType::from_id` in crates/nexus-ollama/src/quant.rs.
 * Inputs:  slider values (number of weights, installed memory) cleaned by ../studio-model.js, and the case (the type
 *          that holds most of the weights).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so one
 *           run costs the same for every setting (CWE-400).
 * Source of every constant: a Q8_0 copy takes 34 bytes for each 32 weights (`copied_bytes`). The most a copy may take
 *          is `idle_room` in crates/nexus-ollama/src/paging_guard.rs: installed memory − 1 ÷ `UNCOUNTED_RAM_DIVISOR`
 *          (8) of it − `HEADROOM_BYTES` (2 GiB). Q2_K is the only entry of `MEASURED_IN_PLACE`. The sizes in the file
 *          are from `ggml_block` in crates/nexus-runtime/src/fit_facts.rs: Q4_K 144 bytes and Q2_K 84 bytes for each
 *          256 weights.
 * Slider positions at the start are only examples; the source has no default for them.
 * What is left out: real files are mixtures of types; here one type holds all weights. The processor has AVX2 (a fast
 *          instruction set); without it a Q2_K file is copied like the others. The two switches are not set, the type
 *          of the copy is the default Q8_0, and the optional own limit `max_transcoded_mb` is not set.
 */

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;
/** One step of the first slider is counted in billions of weights. */
const BILLION = 1e9;
/** `copied_bytes`: `QuantPolicy::Q8_0 => 34` bytes for each group of 32 weights. */
const COPY_BYTES = 34;
const COPY_GROUP = 32;
/** paging_guard.rs: `UNCOUNTED_RAM_DIVISOR` = 8 and `HEADROOM_BYTES` = 2 << 30. */
const UNCOUNTED_RAM_DIVISOR = 8;
const HEADROOM_BYTES = 2 * GIB;
/** `ggml_block`: bytes for each 256 weights as stored in the file. */
const STORED_GROUP = 256;
/** The three cases. `inPlace` is true for a type in `MEASURED_IN_PLACE`; `known` is what `from_id` answers. */
const TYPES = {
  'q4-k': { name: 'Q4_K', known: true, inPlace: false, storedBytes: 144 },
  'q2-k': { name: 'Q2_K', known: true, inPlace: true, storedBytes: 84 },
  unknown: { name: 'not known', known: false, inPlace: false, storedBytes: 0 },
};

/** 1638.4 -> "1,638.4", without the reader's own number format, so every reader sees the same text. */
const num = (v, digits) => {
  const [whole, rest] = v.toFixed(digits).split('.');
  const frac = rest ? rest.replace(/0+$/, '') : '';
  return whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (frac ? `.${frac}` : '');
};
/** Bytes as MiB below 1 GiB, else as GiB. */
const size = (bytes) => (bytes >= GIB ? `${num(bytes / GIB, 2)} GiB` : `${num(bytes / MIB, 1)} MiB`);

export default {
  id: 'native-backported-runtimes',
  title: 'Running a model file without converting it first',
  summary: 'Many model files are made for other programs. NEXUS can load a GGUF file directly. It looks at the type of the weights, which says how each number is stored. Then it runs the weights as they are, makes a copy in memory, or refuses the file.',
  status: 'on',
  statusNote: 'On by default when you load a GGUF file. NEXUS_DIRECT_LOAD=0 turns direct loading off. NEXUS_LOWBIT_NATIVE and NEXUS_KQUANT_NATIVE force the choice for their types: 1 runs them as stored, 0 copies them.',
  sources: [
    { path: 'crates/nexus-ollama/src/native_weights.rs', symbols: ['NativeWeights', 'rule', 'copied_bytes', 'main_type', 'MEASURED_IN_PLACE', 'CopyPlan', 'NEXUS_LOWBIT_NATIVE', 'NEXUS_KQUANT_NATIVE'] },
    { path: 'crates/nexus-ollama/src/paging_guard.rs', symbols: ['idle_room', 'UNCOUNTED_RAM_DIVISOR', 'HEADROOM_BYTES'] },
    { path: 'crates/nexus-ollama/src/quant.rs', symbols: ['GgmlType', 'from_id'] },
    { path: 'crates/nexus-runtime/src/direct_load.rs', symbols: ['DirectLoadSettings', 'NEXUS_DIRECT_LOAD', 'max_transcoded_mb'] },
    { path: 'crates/nexus-runtime/src/fit_facts.rs', symbols: ['ggml_block'] },
  ],
  formula: 'copy = weights ÷ 32 × 34 bytes;  limit = installed memory × ⅞ − 2 GiB;  Q2_K file: as stored;  other: copy if copy ≤ limit, else as stored;  type not known: refused',
  archetype: 'tree',
  nodes: ['Header of the file', 'Type of the weights', 'Room for a copy', 'How the file runs'],
  controls: [
    { id: 'weights', label: 'Weights in the model', min: 0.5, max: 70, step: 0.5, value: 7, unit: 'billion' },
    { id: 'ram', label: 'Installed memory', min: 4, max: 256, step: 4, value: 16, unit: 'GiB' },
  ],
  modes: [
    { id: 'q4-k', label: 'File made of Q4_K' },
    { id: 'q2-k', label: 'File made of Q2_K' },
    { id: 'unknown', label: 'Type NEXUS cannot read' },
  ],

  /**
   * @param {{weights:number, ram:number}} p Clean slider values.
   * @param {string} mode One key of TYPES: the type that holds the weights of the file.
   */
  model(p, mode) {
    const type = TYPES[mode];
    const weights = p.weights * BILLION;
    const ram = p.ram * GIB;
    // idle_room: (total - total / 8) - 2 GiB, never below 0
    const limit = Math.max(0, ram - Math.floor(ram / UNCOUNTED_RAM_DIVISOR) - HEADROOM_BYTES);
    const readStep = {
      title: 'The header is read',
      text: 'The header at the start of the file lists every block of weights with its type and size. NEXUS reads it before it loads any weight.',
      node: 0,
      state: 'ok',
      kv: [['Weights', `${num(p.weights, 1)} billion`], ['Installed memory', size(ram)]],
    };

    // GgmlType::from_id: an id that is not in the list gives the error "unknown ggml type id", while the header is read.
    if (!type.known) {
      return {
        metric: { label: 'Memory for a copy', value: 0, unit: 'GiB', limit: limit / GIB },
        steps: [
          readStep,
          {
            title: 'The type is not known',
            text: 'NEXUS has a fixed list of types that it can read. The number in this file is not on the list. NEXUS does not guess what the bytes mean.',
            node: 1,
            state: 'bad',
            kv: [['Type of the weights', 'not on the list', 'bad']],
          },
          {
            title: 'The file is refused',
            text: 'Loading stops with an error that names the number of the type. Nothing is loaded and the file is not changed. Look for a version of the model in another type.',
            node: 3,
            state: 'bad',
            kv: [['Error message', 'unknown ggml type id', 'bad'], ['Weights loaded', 'none']],
          },
        ],
      };
    }

    // ggml_block: size of the weights as they are stored in the file
    const stored = Math.ceil(weights / STORED_GROUP) * type.storedBytes;
    // copied_bytes: weights / 32, rounded up, times 34
    const wouldTake = Math.ceil(weights / COPY_GROUP) * COPY_BYTES;
    // rule: a measured main type needs no copy; else copy when `copy <= limit`, else keep the weights in place
    const tooBig = !type.inPlace && wouldTake > limit;
    const asStored = type.inPlace || tooBig;
    const copy = asStored ? 0 : wouldTake;

    let roomTitle = 'The copy fits';
    let roomText = 'A copy may use the installed memory, less one eighth, less 2 GiB. The copy is within this limit. The rule uses installed memory, not free memory, so the answer is the same at every start.';
    if (type.inPlace) {
      roomTitle = 'No copy is needed';
      roomText = 'A file of this type needs no copy, so the limit does not matter. The numbers show what a copy would have taken.';
    } else if (tooBig) {
      roomTitle = 'The copy is too big';
      roomText = 'A copy may use the installed memory, less one eighth, less 2 GiB. This copy is over the limit. It would push the computer into using the disk as memory, so NEXUS does not make it.';
    }

    let endTitle = 'The model runs from a copy';
    let endText = 'NEXUS copies the weights to the type Q8_0 in memory and runs the copy. The copy is larger than the file. The file itself is not changed.';
    if (type.inPlace) {
      endTitle = 'The model runs as stored';
      endText = 'NEXUS runs the weights exactly as they are in the file. No copy is made and the file is not changed.';
    } else if (tooBig) {
      endTitle = 'The model runs as stored';
      endText = 'NEXUS runs the weights exactly as they are in the file. This can be slower than a copy, but it is better than a load that fails or uses the disk all the time.';
    }

    return {
      metric: { label: 'Memory for a copy', value: copy / GIB, unit: 'GiB', limit: limit / GIB },
      steps: [
        readStep,
        {
          title: `The type is ${type.name}`,
          text: type.inPlace
            ? 'NEXUS looks for the type that holds the most weights. A file made mostly of Q2_K runs as stored when the processor has AVX2, a set of fast instructions. This lab assumes that it has.'
            : 'NEXUS looks for the type that holds the most weights. It can run Q4_K directly, but by default it prefers a copy in the type Q8_0.',
          node: 1,
          state: 'ok',
          kv: [
            ['Main type', type.name, 'hot'],
            ['Size in the file', size(stored)],
            ['First choice', type.inPlace ? 'run as stored' : 'copy to Q8_0', 'good'],
          ],
        },
        {
          title: roomTitle,
          text: roomText,
          node: 2,
          state: tooBig ? 'warn' : 'ok',
          kv: [['A copy would take', size(wouldTake), tooBig ? 'warn' : 'hot'], ['Limit for a copy', size(limit)]],
          meter: {
            title: 'Copy, out of all memory',
            total: ram,
            parts: [{ value: Math.min(wouldTake, ram), cls: type.inPlace ? 'dim' : (tooBig ? 'warn' : 'ok') }],
            marks: [{ value: limit }],
            left: `Copy ${size(wouldTake)}`,
            right: `Installed ${size(ram)}`,
          },
        },
        {
          title: endTitle,
          text: endText,
          node: 3,
          state: tooBig ? 'warn' : 'ok',
          kv: [
            ['How it runs', asStored ? 'as stored' : 'from a Q8_0 copy', tooBig ? 'warn' : 'good'],
            ['Size in the file', size(stored)],
            ['File changed', 'no'],
          ],
        },
      ],
    };
  },

  // Worked by hand from `rule`, `copied_bytes` and `idle_room`. 16 GiB installed: limit 16 − 2 − 2 = 12 GiB.
  // 1. 7 billion ÷ 32 = 218,750,000 groups × 34 = 7,437,500,000 bytes ÷ 1,073,741,824 = 6.9267 GiB. Under 12: copied.
  // 2. 14 billion: twice as much, 14,875,000,000 bytes = 13.853 GiB. Over 12: runs as stored, no copy: 0.
  // 3. The same 14 billion with 32 GiB: limit 32 − 4 − 2 = 26 GiB. 13.853 fits: copied.
  // 4. 7 billion in Q2_K: in the list of types that run as stored: 0.
  // 5. A type that is not on the list: refused at the second step: 0.
  checks: [
    { params: { weights: 7, ram: 16 }, mode: 'q4-k', metric: 6.9267, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { weights: 14, ram: 16 }, mode: 'q4-k', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { weights: 14, ram: 32 }, mode: 'q4-k', metric: 13.853, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { weights: 7, ram: 16 }, mode: 'q2-k', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { weights: 7, ram: 16 }, mode: 'unknown', metric: 0, states: ['ok', 'bad', 'bad'] },
  ],
};
