/**
 * File: site/assets/lab/specs/conversation-memory.js
 * Purpose: Visual Lab spec for the memory of a conversation (the key/value cache). It follows `KvLayerCache` in
 *          crates/nexus-runtime/src/engine.rs, which keeps keys and values in pages of 16 tokens, and the page
 *          formats in crates/nexus-runtime/src/kv_store.rs (`KvStore`, `KvPageBuf::bytes`).
 * Inputs:  slider values (tokens, layers, key/value heads) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           over slider values, so one run costs the same for every setting (CWE-400).
 * Source of every constant: `KV_PAGE_TOKENS` = 16 tokens in engine.rs. Bytes for each stored number come from
 *          `KvPageBuf::bytes`: f32 4; f16 2; int8c 1 and one 4-byte scale for each token and head; k8v5 keys 1 and
 *          values 1/2, with 2 bytes (keys) and 4 + 2 + 2 bytes (values) for each `K8V5_BLOCK` = 32 numbers.
 *          `append_rows` keeps the first page of an int8c or k8v5 cache in f32. The default is f32
 *          (`KvStore::from_env`, `NEXUS_KV_DTYPE`).
 * Example value: the lab uses 64 numbers in a head. The runtime reads the real head size from the model file. The
 *          default slider values are examples too.
 * Left out: the one average row that int8c and k8v5 keep for each layer, and models that store less (state-space
 *          layers, one shared row for key and value, layers that share a cache).
 */

/** Tokens in one page: `KV_PAGE_TOKENS`. */
const PAGE = 16;
/** Numbers in one head. An example value, not a constant of the code: the runtime takes `head_dim` from the file. */
const HEAD = 64;
/** Numbers in one k8v5 block: `K8V5_BLOCK`. */
const BLOCK = 32;
const MIB = 1024 * 1024;

/** 12345.6 -> "12,345.6", at most two decimals, without the reader's own number format. */
const g = (v) => String(Math.round(v * 100) / 100).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

/**
 * Bytes of the key page and the value page together, for one layer (`KvPageBuf::bytes`).
 * @param {string} format 'f32', 'f16', 'int8c' or 'k8v5'.
 * @param {number} heads Key/value heads in a layer.
 */
function pageBytes(format, heads) {
  const numbers = PAGE * heads * HEAD;
  if (format === 'f32') return 2 * numbers * 4;
  if (format === 'f16') return 2 * numbers * 2;
  if (format === 'int8c') return 2 * (numbers + PAGE * heads * 4);
  const blocks = numbers / BLOCK;
  return (numbers + blocks * 2) + (numbers / 2 + blocks * (4 + 2 + 2));
}

/** Bytes of the whole cache: int8c and k8v5 keep the first page in f32. */
function cacheBytes(format, pages, heads, layers) {
  const first = format === 'f16' ? 'f16' : 'f32';
  return layers * (pageBytes(first, heads) + (pages - 1) * pageBytes(format, heads));
}

export default {
  id: 'conversation-memory',
  title: 'How much memory a conversation takes',
  summary: 'While you chat, the model keeps two rows of numbers for every token, a key and a value, in every layer. A token is a word or a piece of one. This memory grows with the length of the chat. A smaller number format makes it shrink, but it rounds the numbers.',
  status: 'on',
  statusNote: 'This memory is always in use, with exact f32 numbers by default. The smaller formats are off until you choose one: NEXUS_KV_DTYPE=f16, int8c or k8v5.',
  sources: [
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['KvLayerCache', 'KV_PAGE_TOKENS', 'append_rows', 'stored_bytes', 'kv_stride', 'new_state'] },
    { path: 'crates/nexus-runtime/src/kv_store.rs', symbols: ['KvStore', 'KvPageBuf', 'Int8Centered', 'K8V5', 'K8V5_BLOCK', 'from_env', 'NEXUS_KV_DTYPE', 'bytes'] },
  ],
  formula: 'memory = layers × pages × 16 × heads × 64 × 2 × bytes;  pages = tokens ÷ 16, rounded up;  bytes: f32 4, f16 2, int8c 1 + 4 ÷ 64 after the first page',
  archetype: 'tiers',
  nodes: ['One token', 'Pages of 16 tokens', 'Number format', 'All layers'],
  controls: [
    { id: 'tokens', label: 'Length of the chat', min: 10, max: 32000, step: 10, value: 4000, unit: 'tokens' },
    { id: 'layers', label: 'Layers in the model', min: 1, max: 80, step: 1, value: 32, unit: 'layers' },
    { id: 'heads', label: 'Key/value heads in a layer', min: 1, max: 32, step: 1, value: 8, unit: 'heads' },
  ],
  modes: [
    { id: 'f32', label: 'f32, the default' },
    { id: 'f16', label: 'f16' },
    { id: 'int8c', label: 'int8c' },
  ],

  /**
   * @param {{tokens:number, layers:number, heads:number}} p Clean slider values (whole numbers).
   * @param {string} mode Page format: 'f32', 'f16' or 'int8c'.
   */
  model(p, mode) {
    // A new page is claimed when the last one is full, so the last page may be partly empty.
    const pages = Math.ceil(p.tokens / PAGE);
    const free = pages * PAGE - p.tokens;
    const row = p.heads * HEAD;
    const mib = (format) => cacheBytes(format, pages, p.heads, p.layers) / MIB;
    const total = mib(mode);
    const plain = mib('f32');
    // int8c keeps the first page in f32, so a chat of one page saves nothing.
    const noGain = mode === 'int8c' && pages === 1;
    const each = { f32: '4 bytes', f16: '2 bytes', int8c: '1 byte, plus 4 bytes per token and head' }[mode];

    let format;
    if (mode === 'f32') format = 'f32 stores each number in 4 bytes, exactly as the model worked it out. This is the default.';
    else if (mode === 'f16') format = 'f16 stores each number in 2 bytes and rounds it. If a number is too large for f16, above 65,504, that page is kept in f32. The lab counts all pages as f16.';
    else if (noGain) format = 'int8c keeps the first page in f32, because its average is needed to store later keys well. This chat has only one page, so nothing is saved yet.';
    else format = 'int8c stores each number in 1 byte, plus a scale of 4 bytes for each token and head. The first page stays in f32. Its average key is taken off all later keys, which makes the rounding finer.';

    return {
      metric: { label: 'Memory for the chat', value: total, unit: 'MiB' },
      steps: [
        {
          title: 'Every token leaves a key and a value',
          text: 'In each layer, a token gets a key and a value. Both have heads × 64 numbers. A head is one of several lookups that run side by side. 64 numbers in a head is an example; the model file sets it.',
          node: 0,
          state: 'ok',
          kv: [['Numbers in a key', g(row)], ['Key and value', `${g(row * 2)} numbers`], ['In all layers', `${g(row * 2 * p.layers)} numbers`]],
        },
        {
          title: 'Memory is taken in pages of 16 tokens',
          text: 'A new page is taken when the last one is full. The chat never has to be copied to a larger place, and unused room is at most 15 tokens.',
          node: 1,
          state: 'ok',
          kv: [['Tokens', g(p.tokens)], ['Pages in each layer', g(pages)], ['Unused room', `${free} tokens`]],
        },
        {
          title: 'The format sets the size of a number',
          text: format,
          node: 2,
          state: noGain ? 'warn' : 'ok',
          kv: [['Format', mode], ['For each number', each], ['Key and value page', `${g(pageBytes(noGain ? 'f32' : mode, p.heads) / 1024)} KiB`]],
        },
        {
          title: 'All layers together',
          text: noGain
            ? 'The sum is the same as with f32. A longer chat is needed before int8c saves memory.'
            : (mode === 'f32'
              ? 'The sum over all layers grows in step with the chat. Twice the pages take twice the memory. Some models have layers that store less, or share this memory. The lab leaves them out.'
              : 'The sum over all layers is compared with f32. The numbers are rounded, so an answer can differ from the one with f32.'),
          node: 3,
          state: noGain ? 'warn' : 'ok',
          // In the f32 case both rows would be equal, so only one is shown.
          kv: [['With f32', `${g(plain)} MiB`], ...(mode === 'f32' ? [] : [[`With ${mode}`, `${g(total)} MiB`, noGain ? 'warn' : 'good']])],
          meter: {
            title: 'Compared with f32',
            total: plain,
            parts: [{ value: total, cls: noGain ? 'warn' : 'ok' }],
            left: `${g(total)} MiB`,
            right: `f32 ${g(plain)} MiB`,
          },
        },
        {
          title: 'The same chat in every format',
          text: pages === 1
            ? 'This chat has only one page. int8c and k8v5 keep the first page in f32, so here they take as much as f32. Only f16 is smaller.'
            : 'For a longer chat, k8v5 is the smallest. It stores a key number in 8.5 bits and a value number in 6 bits. It works for heads of 32, 64, 128 numbers and so on. Other head sizes use f16.',
          node: 2,
          // The lab's result takes its colour from the last step, so it repeats the warning of the step before.
          state: noGain ? 'warn' : 'ok',
          kv: [['Switch', 'NEXUS_KV_DTYPE'], ['Default', 'f32']],
          table: {
            title: 'Memory for each format',
            head: ['Format', 'Memory', 'Numbers'],
            rows: [
              { cells: ['f32', `${g(plain)} MiB`, 'exact'], cls: mode === 'f32' ? 'hot' : '' },
              { cells: ['f16', `${g(mib('f16'))} MiB`, 'rounded'], cls: mode === 'f16' ? 'hot' : '' },
              { cells: ['int8c', `${g(mib('int8c'))} MiB`, 'rounded, first page exact'], cls: mode === 'int8c' ? 'hot' : '' },
              { cells: ['k8v5', `${g(mib('k8v5'))} MiB`, 'rounded, first page exact'] },
            ],
          },
        },
      ],
    };
  },

  // Worked by hand from append_rows and KvPageBuf::bytes, with 64 numbers in a head.
  // 1. 8 heads × 64 = 512 numbers. Page in f32: 2 × 16 × 512 × 4 = 65,536 bytes. 4,000 ÷ 16 = 250 pages.
  //    250 × 65,536 × 32 layers = 524,288,000 bytes = 500 MiB.
  // 2. f16 needs half: 250 MiB.
  // 3. int8c page: 2 × (16 × 512 + 16 × 8 × 4) = 2 × 8,704 = 17,408 bytes. First page 65,536 + 249 × 17,408 =
  //    4,400,128 bytes × 32 layers = 140,804,096 bytes = 134.28125 MiB.
  // 4. 10 tokens fit in one page, which int8c keeps in f32: 65,536 × 32 = 2,097,152 bytes = 2 MiB. Nothing saved.
  // 5. 100 tokens ÷ 16 = 6.25, so 7 pages: 7 × 65,536 × 32 = 14,680,064 bytes = 14 MiB.
  // 6. 24 layers, 2 heads: page 2 × 16 × 128 × 4 = 16,384 bytes. 1,000 ÷ 16 = 62.5, so 63 pages.
  //    63 × 16,384 × 24 = 24,772,608 bytes = 23.625 MiB.
  checks: [
    { params: { tokens: 4000, layers: 32, heads: 8 }, mode: 'f32', metric: 500, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { tokens: 4000, layers: 32, heads: 8 }, mode: 'f16', metric: 250, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { tokens: 4000, layers: 32, heads: 8 }, mode: 'int8c', metric: 134.28125, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { tokens: 10, layers: 32, heads: 8 }, mode: 'int8c', metric: 2, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { tokens: 100, layers: 32, heads: 8 }, mode: 'f32', metric: 14 },
    { params: { tokens: 1000, layers: 24, heads: 2 }, mode: 'f32', metric: 23.625 },
  ],
};
