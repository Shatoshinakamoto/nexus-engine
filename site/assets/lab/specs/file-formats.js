/**
 * File: site/assets/lab/specs/file-formats.js
 * Purpose: Visual Lab spec for the layout of one `.nxm` model file. It follows the writer that
 *          `nexus-ollama compile` uses for a `.nxm` output name (`wrap_nexus_v1_into_nxm_v2_streaming` in
 *          crates/nexus-ollama/src/universal.rs) and the check every open runs (`open_nxm_v2_from_handle`, same
 *          file): one first page with a table, eight parts that each start on a page, and one hash over the parts.
 * Inputs:  slider values (size of the weights part, size of the description part) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops,
 *           so one run costs the same for every setting (CWE-400).
 * Source of every constant: `SAFETENSORS_NX_PAGE_ALIGNMENT` = 4096 bytes in crates/nexus-ollama/src/safetensors_nx.rs.
 *          `align_page` in universal.rs gives an empty part one page. The table is 176 bytes: 8 (`NXM_V2_MAGIC`) +
 *          1 (mask) + 7 (zeros) + 32 (hash) + 8 parts x 16. The parts are the eight `seg_lens` of the writer: part 0
 *          is the description, part 1 a short text on how to run it, part 2 the weights (a complete `.nexus` file),
 *          part 5 a short rules text; parts 3, 4, 6 and 7 are empty for a model without a running state (part 3 is
 *          filled for state-space models, still far below one page).
 * Simplification: the description the writer makes holds only short fields (`seg0_json`), so in a real file it stays
 *          under one page. The slider goes further only to show how `align_page` rounds.
 */

/** Bytes in one page: `SAFETENSORS_NX_PAGE_ALIGNMENT`. */
const PAGE = 4096;
/** Pages that do not depend on the sliders: the first page, two short texts (parts 1, 5), four empty parts. */
const FIXED_PAGES = 7;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

/** Pages for a part of `len` bytes, as `align_page`: whole pages, and one page when it is empty. */
const pagesFor = (len) => Math.max(1, Math.ceil(len / PAGE));

export default {
  id: 'file-formats',
  title: 'Inside a .nxm model file',
  summary: 'A .nxm file holds a whole model in eight parts. Every part starts at a page border, a multiple of 4,096 bytes, so the computer can use the file directly from the drive. One hash, a short fingerprint, covers all parts. If the weights were changed, the file is refused.',
  status: 'opt-in',
  statusNote: 'Such a file is written when you ask for it: nexus-ollama compile with an output name that ends in .nxm. Opening one and checking its hash is always on.',
  sources: [
    { path: 'crates/nexus-ollama/src/universal.rs', symbols: ['wrap_nexus_v1_into_nxm_v2_streaming', 'align_page', 'compute_nxm_segments_root', 'open_nxm_v2_from_handle', 'NXM_COMPILED_MERKLE_SCHEME'] },
    { path: 'crates/nexus-ollama/src/safetensors_nx.rs', symbols: ['SAFETENSORS_NX_PAGE_ALIGNMENT', 'NXM_V2_MAGIC'] },
    { path: 'crates/nexus-ollama/src/compiler.rs', symbols: ['compile_auto_format', 'verify_written_container'] },
  ],
  formula: 'file size = 4 KiB × (7 + pages(description) + pages(weights));  pages(part) = part ÷ 4,096 bytes, rounded up, at least 1',
  archetype: 'journal',
  nodes: ['First page', 'Description', 'Weights', 'Short parts', 'Hash check'],
  controls: [
    { id: 'weights', label: 'Weights part', min: 1, max: 4000, step: 1, value: 1001, unit: 'KiB' },
    { id: 'about', label: 'Description part', min: 400, max: 12000, step: 100, value: 600, unit: 'bytes' },
  ],
  modes: [
    { id: 'intact', label: 'File as written' },
    { id: 'part-byte', label: 'One byte of weights changed' },
    { id: 'filler-byte', label: 'One filler byte changed' },
  ],

  /**
   * @param {{weights:number, about:number}} p Clean slider values (whole numbers; weights in KiB, about in bytes).
   * @param {string} mode 'intact', 'part-byte' (a byte inside the weights differs) or 'filler-byte' (a byte of the
   *        zeros between two parts differs).
   */
  model(p, mode) {
    const weightBytes = p.weights * 1024;
    const aboutPages = pagesFor(p.about);
    const weightPages = pagesFor(weightBytes);
    const pages = FIXED_PAGES + aboutPages + weightPages;
    const sizeKib = (pages * PAGE) / 1024;
    const aboutFill = aboutPages * PAGE - p.about;
    const weightFill = weightPages * PAGE - weightBytes;
    // Where each part starts: the writer adds `align_page(length)` to a running offset that begins after page 0.
    const at1 = 1 + aboutPages;
    const at2 = at1 + 1;
    const at3 = at2 + weightPages;
    const start = (page) => n(page * PAGE);

    // open_nxm_v2_from_handle hashes exactly [start, start + length) of each part, so the filler is not covered.
    const verdict = {
      intact: { state: 'ok', text: 'On opening, each part is hashed again. The eight hashes give one hash, and it is the same as the one in the first page. The file is opened.', row: 'same, file opened', cls: 'good' },
      'part-byte': { state: 'bad', text: 'On opening, each part is hashed again. The changed byte gives the weights another hash, so the one hash over all parts differs from the one in the first page. The file is refused before the model runs.', row: 'different, file refused', cls: 'bad' },
      'filler-byte': { state: 'warn', text: 'The hash covers the parts by their exact length, not the zeros after them. A changed filler byte is not noticed. The model does not use these bytes, so its answers stay the same.', row: 'same, change not noticed', cls: 'warn' },
    }[mode];

    return {
      metric: { label: 'File size', value: sizeKib, unit: 'KiB' },
      steps: [
        {
          title: 'The first page holds the table',
          text: 'Eight fixed bytes name the format. Then come 8 bytes for marks that are all zero here, one hash of 32 bytes, and the start and the length of eight parts. That is 176 bytes. Zeros fill the rest of the page.',
          node: 0,
          state: 'ok',
          kv: [['Name, hash and table', '176 bytes'], ['Page size', `${n(PAGE)} bytes`], ['Filler zeros', `${n(PAGE - 176)} bytes`]],
        },
        {
          title: 'The description comes first',
          text: 'This text names the model family, its number of layers and how it was converted. In a real file it fits in one page. The slider goes further to show the rule: the next part starts at a page border, so zeros fill the last page.',
          node: 1,
          state: 'ok',
          kv: [['Length', `${n(p.about)} bytes`], ['Pages', n(aboutPages)], ['Filler zeros', `${n(aboutFill)} bytes`]],
        },
        {
          title: 'The weights start at a page border',
          text: 'The weights part is a complete .nexus file, the older NEXUS format, copied in unchanged. It starts at a multiple of 4,096 bytes. That way it can be mapped, which means used from the drive without a copy.',
          node: 2,
          state: 'ok',
          kv: [['Starts at byte', start(at2)], ['Length', `${n(weightBytes)} bytes`], ['Pages', n(weightPages)], ['Filler zeros', `${n(weightFill)} bytes`]],
          meter: {
            title: 'Share of the file',
            total: sizeKib,
            parts: [{ value: p.weights, cls: 'ok' }, { value: sizeKib - p.weights, cls: 'warn' }],
            left: `Weights ${n(p.weights)} KiB`,
            right: `Everything else ${n(sizeKib - p.weights)} KiB`,
          },
        },
        {
          title: 'Short and empty parts take one page each',
          text: 'Two parts are short texts. Four are empty here, but an empty part still gets one page. With the first page that is 28 KiB in every file. A model of many gigabytes carries the same 28 KiB.',
          node: 3,
          state: 'ok',
          kv: [['Pages that never change', FIXED_PAGES], ['Size of these pages', '28 KiB'], ['Pages in the file', n(pages)]],
          table: {
            title: 'The eight parts',
            head: ['Part', 'Starts at byte', 'Pages'],
            rows: [
              { cells: ['0 Description', start(1), n(aboutPages)] },
              { cells: ['1 How to run it', start(at1), '1'] },
              { cells: ['2 Weights', start(at2), n(weightPages)], cls: 'hot' },
              { cells: ['3 Running state (empty)', start(at3), '1'], cls: 'dim' },
              { cells: ['4 Index (empty)', start(at3 + 1), '1'], cls: 'dim' },
              { cells: ['5 Rules', start(at3 + 2), '1'] },
              { cells: ['6 Images and sound (empty)', start(at3 + 3), '1'], cls: 'dim' },
              { cells: ['7 Later changes (empty)', start(at3 + 4), '1'], cls: 'dim' },
            ],
          },
        },
        {
          title: 'One hash is checked when the file opens',
          text: verdict.text,
          node: 4,
          state: verdict.state,
          kv: [['Hash over the eight parts', verdict.row, verdict.cls], ['Kind of hash', 'SHA-256']],
        },
      ],
    };
  },

  // Worked by hand from the writer: one first page, then align_page(length) for each of the eight parts.
  // 1. 1,001 KiB = 1,025,024 bytes; ÷ 4096 = 250.25, so 251 pages. 600 bytes: 1 page. 7 + 1 + 251 = 259 pages.
  //    259 × 4 KiB = 1,036 KiB.
  // 2. 4 KiB is exactly 1 page. 5,000 bytes ÷ 4096 = 1.22, so 2 pages. 7 + 2 + 1 = 10 pages = 40 KiB.
  // 3. 1 KiB still takes 1 page, 400 bytes too. 7 + 1 + 1 = 9 pages = 36 KiB.
  // 4. A changed byte of weights leaves the size alone. The hash differs, so the last step refuses the file.
  // 5. 4,000 KiB ÷ 4 = 1,000 pages. 12,000 ÷ 4096 = 2.93, so 3 pages. 7 + 3 + 1,000 = 1,010 pages = 4,040 KiB.
  //    A changed filler byte lies outside every hashed range, so it is not noticed.
  checks: [
    { params: { weights: 1001, about: 600 }, mode: 'intact', metric: 1036, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { weights: 4, about: 5000 }, mode: 'intact', metric: 40 },
    { params: { weights: 1, about: 400 }, mode: 'intact', metric: 36 },
    { params: { weights: 1001, about: 600 }, mode: 'part-byte', metric: 1036, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { weights: 4000, about: 12000 }, mode: 'filler-byte', metric: 4040, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
  ],
};
