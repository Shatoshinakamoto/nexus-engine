/**
 * File: site/assets/lab/specs/quantised-weights.js
 * Purpose: Visual Lab spec for packed weights. It follows `encode_tensor` in crates/nexus-ollama/src/compiler.rs,
 *          which picks the format of each table of weights, and the block sizes in `GgmlType::block`
 *          (crates/nexus-ollama/src/quant.rs): bytes in a block divided by the weights in it.
 * Inputs:  slider values (weights in the model, weights in one row, share of the word tables) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops over
 *           slider values, so one run costs the same for every setting (CWE-400).
 * Source of every constant: `GgmlType::block` in quant.rs: F32 (1, 4), F16 (1, 2), Q8_0 (32, 34), Q4_0 (32, 18),
 *          Q6_K (256, 210), Q5_K (256, 176), Q4_K (256, 144), Q2_K (256, 84), as (weights, bytes).
 *          `encode_tensor` packs a table as Q8_0 or Q4_0 only when `shape[1] & 31 == 0` (a row is a whole number of
 *          32s) and keeps it as F16 otherwise. With Q4_0 it also keeps the tables named by `is_sensitive_tensor`
 *          (crates/nexus-ollama/src/arch.rs) as F16, of which the word tables `token_embd` and `output` are large.
 * Left out: lists with one value for each channel, such as norms. They stay F32 in every case and are very small.
 */

/** Bytes for one weight in F16: `GgmlType::block` (1, 2). */
const F16_BYTES = 2;
/** Weights in one Q8_0 or Q4_0 block. */
const BLOCK = 32;
const GIB = 1024 * 1024 * 1024;

/** The converter's policies: block of the format and whether the word tables stay F16. */
const POLICIES = {
  'q8-0': { name: 'Q8_0', weights: 32, bytes: 34, keepsWords: false },
  'q4-0': { name: 'Q4_0', weights: 32, bytes: 18, keepsWords: true },
  f16: { name: 'F16', weights: 1, bytes: 2, keepsWords: false },
};

/** `GgmlType::block` for eight common formats: [name, weights in a block, bytes in a block]. */
const FORMATS = [
  ['F32', 1, 4], ['F16', 1, 2], ['Q8_0', 32, 34], ['Q6_K', 256, 210],
  ['Q5_K', 256, 176], ['Q4_K', 256, 144], ['Q4_0', 32, 18], ['Q2_K', 256, 84],
];

/** Two decimals and "1,234.5" grouping, without the reader's own number format. */
const g = (v) => String(Math.round(v * 100) / 100).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

export default {
  id: 'quantised-weights',
  title: 'How small packed weights get',
  summary: 'A model is mostly a long list of numbers, its weights. Packing stores groups of 32 or 256 weights as small whole numbers with a shared scale. Fewer bits for each weight make a smaller model and a rougher copy. Tables whose rows do not fit the groups stay larger.',
  status: 'on',
  statusNote: 'On by default: a loaded table in a format that NEXUS copies is packed as Q8_0. NEXUS_DIRECT_TRANSCODE=q4_0 or f16 changes that. nexus-ollama compile --policy q8_0, q4_0 or f16 writes a packed file.',
  sources: [
    { path: 'crates/nexus-ollama/src/quant.rs', symbols: ['GgmlType', 'block', 'byte_size', 'quantize_q8_0', 'quantize_q4_0'] },
    { path: 'crates/nexus-ollama/src/compiler.rs', symbols: ['encode_tensor', 'QuantPolicy', 'keep_f32'] },
    { path: 'crates/nexus-ollama/src/arch.rs', symbols: ['is_sensitive_tensor'] },
    { path: 'crates/nexus-runtime/src/direct_load.rs', symbols: ['default_transcode', 'NEXUS_DIRECT_TRANSCODE'] },
  ],
  formula: 'size = weights × bytes in a block ÷ weights in a block;  Q8_0: 34 ÷ 32, Q4_0: 18 ÷ 32, F16: 2;  a row that is not a multiple of 32 stays F16',
  archetype: 'matrix',
  nodes: ['One block', 'Row length', 'Word tables', 'Whole model'],
  controls: [
    { id: 'billions', label: 'Weights in the model', min: 0.1, max: 100, step: 0.1, value: 7, unit: 'billion' },
    { id: 'row', label: 'Weights in one row', min: 40, max: 8192, step: 8, value: 4096 },
    { id: 'words', label: 'Share of the word tables', min: 0, max: 50, step: 1, value: 4, unit: '%' },
  ],
  modes: [
    { id: 'q8-0', label: 'Packed as Q8_0' },
    { id: 'q4-0', label: 'Packed as Q4_0' },
    { id: 'f16', label: 'Kept as F16' },
  ],

  /**
   * @param {{billions:number, row:number, words:number}} p Clean slider values (billions of weights, whole number of
   *        weights in a row, whole per cent of the weights that sit in the word tables).
   * @param {string} mode Policy of the converter: 'q8-0', 'q4-0' or 'f16'.
   */
  model(p, mode) {
    const pol = POLICIES[mode];
    const weights = Math.round(p.billions * 1e9);
    const bytesEach = pol.bytes / pol.weights;
    // encode_tensor: shape[1] & 31 == 0, else the table is written as F16.
    const rowFits = mode === 'f16' || p.row % BLOCK === 0;
    // encode_tensor, Q4_0 only: a sensitive table is written as F16.
    const wordWeights = pol.keepsWords ? (weights * p.words) / 100 : 0;
    const packed = rowFits ? weights - wordWeights : 0;
    const wide = weights - packed;
    const packedGib = (packed * bytesEach) / GIB;
    const wideGib = (wide * F16_BYTES) / GIB;
    const total = packedGib + wideGib;
    const f32Gib = (weights * 4) / GIB;

    let words;
    if (mode === 'f16') words = 'The word tables turn words into numbers and back. They are kept as F16 like every other table here.';
    else if (!rowFits) words = 'The word tables turn words into numbers and back. Their rows have the same length here, so they are not packed either.';
    else if (!pol.keepsWords) words = 'The word tables turn words into numbers and back. With Q8_0 they are packed like every other table, so their share does not change the size.';
    else words = 'The word tables turn words into numbers and back. With Q4_0 they are not packed. The code has a list of sensitive tables that keep more bits to protect the answers. They stay F16, with 2 bytes for each weight.';

    return {
      metric: { label: 'Size of the weights', value: total, unit: 'GiB' },
      steps: [
        {
          title: mode === 'f16' ? 'F16 stores each weight on its own' : 'A block of weights shares its scale',
          text: mode === 'f16'
            ? 'F16 is a number with 16 bits, half of the usual 32. There is no block and no shared scale.'
            : `32 weights form one block. It holds a scale of 2 bytes and ${pol.bytes - 2} bytes with 32 small whole numbers. A weight is read back as its small number times the scale.`,
          node: 0,
          state: 'ok',
          kv: [['Weights in a block', pol.weights], ['Bytes in a block', pol.bytes], ['Bits for each weight', g(bytesEach * 8)]],
        },
        {
          title: 'A row must hold whole blocks',
          text: mode === 'f16'
            ? 'Without blocks, any row length fits.'
            : (rowFits
              ? 'The row length is a multiple of 32, so every row is a whole number of blocks. The tables can be packed.'
              : 'The row length is not a multiple of 32, so a block would reach into the next row. The converter does not pack such a table. It keeps it as F16.'),
          node: 1,
          state: rowFits ? 'ok' : 'warn',
          kv: [['Weights in a row', g(p.row)], ['Blocks in a row', g(p.row / pol.weights), rowFits ? 'good' : 'warn'], ['Stored as', rowFits ? pol.name : 'F16', rowFits ? 'good' : 'warn']],
        },
        {
          title: 'The word tables can be an exception',
          text: words,
          node: 2,
          state: 'ok',
          kv: [['Share of the weights', `${p.words}%`], ['Stored as', pol.keepsWords || !rowFits ? 'F16' : pol.name]],
        },
        {
          title: 'The size of all weights',
          text: mode === 'f16'
            ? 'All weights stay F16, with 2 bytes each. The bar compares the size with F32, the full format with 4 bytes for each weight.'
            : rowFits
            ? 'Packed and unpacked tables are added up. The bar compares the sum with F32, the full format with 4 bytes for each weight.'
            : 'No table could be packed, so all weights stay F16. The bar compares the size with F32, the full format with 4 bytes for each weight.',
          node: 3,
          state: rowFits ? 'ok' : 'warn',
          kv: [
            [`In ${pol.name}`, `${g(packedGib)} GiB`],
            // With the F16 policy nothing is an exception, so the row would only repeat a zero.
            ...(mode === 'f16' ? [] : [['Kept as F16 instead', `${g(wideGib)} GiB`, wideGib > 0 ? 'warn' : 'good']]),
            ['As F32', `${g(f32Gib)} GiB`],
          ],
          meter: {
            title: 'Compared with F32',
            total: f32Gib,
            parts: [{ value: packedGib, cls: 'ok' }, { value: wideGib, cls: 'warn' }],
            left: `${g(total)} GiB`,
            right: `F32 ${g(f32Gib)} GiB`,
          },
        },
        {
          title: 'The same weights in other formats',
          text: rowFits
            ? 'GGUF files can also use Q2_K to Q6_K. Their blocks hold 256 weights and several smaller scales. The table counts every weight in one format, as if each row held whole blocks. Small lists that stay F32, such as norms, are left out.'
            : 'The table counts every weight in one format, as if each row held whole blocks. With the row length chosen here only the F32 and F16 sizes can be reached. Small lists that stay F32, such as norms, are left out.',
          node: 3,
          // The lab's result takes its colour from the last step, so it repeats the warning of the size step.
          state: rowFits ? 'ok' : 'warn',
          kv: [['Weights', `${g(p.billions)} billion`]],
          table: {
            title: 'Size for each format',
            head: ['Format', 'Weights and bytes', 'Bits', 'Size'],
            rows: FORMATS.map(([name, w, b]) => ({
              cells: [name, `${w} in ${b} bytes`, g((b * 8) / w), `${g((weights * b) / w / GIB)} GiB`],
              cls: name === pol.name ? 'hot' : '',
            })),
          },
        },
      ],
    };
  },

  // Worked by hand from GgmlType::block and encode_tensor.
  // 1. Q8_0: 7 billion ÷ 32 × 34 = 7,437,500,000 bytes ÷ 1,073,741,824 = 6.9267 GiB. The word tables are packed too.
  // 2. Q4_0 with 4% word tables: 280,000,000 × 2 = 560,000,000 bytes; 6,720,000,000 ÷ 32 × 18 = 3,780,000,000 bytes.
  //    Sum 4,340,000,000 bytes = 4.0419 GiB.
  // 3. Row of 4,104: 4,104 ÷ 32 = 128.25, not whole. All 7 billion stay F16: 14,000,000,000 bytes = 13.0385 GiB.
  // 4. F16 takes any row: the same 13.0385 GiB, but without a warning.
  // 5. Q4_0, 1 billion, no word tables, row 576 = 18 blocks: 1,000,000,000 ÷ 32 × 18 = 562,500,000 bytes = 0.52387 GiB.
  checks: [
    { params: { billions: 7, row: 4096, words: 4 }, mode: 'q8-0', metric: 6.9267, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { billions: 7, row: 4096, words: 4 }, mode: 'q4-0', metric: 4.0419, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { billions: 7, row: 4104, words: 4 }, mode: 'q8-0', metric: 13.0385, states: ['ok', 'warn', 'ok', 'warn', 'warn'] },
    { params: { billions: 7, row: 4104, words: 4 }, mode: 'f16', metric: 13.0385, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { billions: 1, row: 576, words: 0 }, mode: 'q4-0', metric: 0.52387 },
  ],
};
