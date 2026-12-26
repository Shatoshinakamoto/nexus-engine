/**
 * File: site/assets/lab/specs/dbrt-architecture.js
 * Purpose: Visual Lab spec for the .dbrt file: what it holds, how much of it is read and how each piece is checked. It
 *          follows `forward_topk` and `verify_and_slice` in crates/nexus-ollama/src/dbrt_moe.rs (reading only the parts
 *          that are needed) and `verify_tensors` in dbrt.rs, which `open_container` in
 *          crates/nexus-runtime/src/engine.rs calls for a model file (reading the whole file once).
 * Inputs:  slider values (experts used, experts in the layer, size of one expert) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400). It explains the check that finds changed bytes (CWE-345).
 * Source of every constant: dbrt.rs: `DBRT_ALIGN` = 4096 bytes, `MAX_DBRT_HEADER` = 16 << 20 bytes = 16 MiB,
 *          `MAX_DBRT_TENSORS` = 100,000. dbrt_moe.rs: three pieces for each expert ("gate", "up", "down"), and
 *          `extents_touched` adds 3 for each expert used.
 * Simplified: the lab counts one layer and only the pieces of its experts. The table of contents and the empty space up
 *          to the next 4,096 byte line are small and left out. The three pieces of one expert have the same size, because
 *          they have the same number of values. The sizes are examples from the slider, not those of a real model.
 *          `export_dbrt` in nexus-catdb writes the word weights and the topic tree of a category database, not its texts.
 * Two kinds of file: the expert store is written by `write_dbrt_moe` and is not opened by the runtime. The case "Model
 *          file in the runtime" puts the same amount of numbers into a normal model file, to compare the two ways to read.
 */

/** Pieces for one expert: "gate", "up" and "down" in `forward_topk`. */
const PIECES = 3;

/** "1 piece", "2 pieces". */
const pieces = (v) => `${v} ${v === 1 ? 'piece' : 'pieces'}`;
/** "1 expert", "2 experts". */
const experts = (v) => `${v} ${v === 1 ? 'expert' : 'experts'}`;

export default {
  id: 'dbrt-architecture',
  title: 'What a .dbrt file holds, and how much of it is read',
  summary: 'A .dbrt file starts with a table of contents. After it come the numbers of a model, cut into pieces. Each piece has its own fingerprint. A program can jump to the pieces it needs, check only those and leave the rest on the disk.',
  status: 'experimental',
  statusNote: 'Reading single experts (DbrtMoeModel) is a library part with tests. No command or server uses it yet. A normal model file made with nexus-ollama dbrt-pack works today, but the runtime reads and checks that whole file.',
  sources: [
    { path: 'crates/nexus-ollama/src/dbrt_moe.rs', symbols: ['DbrtMoeModel', 'forward_topk', 'verify_and_slice', 'MoeForwardStats', 'extents_touched', 'bytes_touched', 'write_dbrt_moe'] },
    { path: 'crates/nexus-ollama/src/dbrt.rs', symbols: ['verify_tensors', 'parse_dbrt_header', 'write_dbrt', 'DBRT_ALIGN', 'MAX_DBRT_HEADER', 'MAX_DBRT_TENSORS'] },
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['open_container', 'verify_tensors', 'NEXUS_VERIFY_WEIGHTS'] },
    { path: 'crates/nexus-ollama/src/main.rs', symbols: ['DbrtPack'] },
    { path: 'crates/nexus-catdb/src/dbrt_export.rs', symbols: ['export_dbrt', 'DBRT_KIND'] },
  ],
  formula: 'read = experts used × size of one expert;  whole layer = experts in the layer × size of one expert;  checks = 3 × experts read',
  archetype: 'tiers',
  nodes: ['Table of contents', 'Pieces on the disk', 'Fingerprint check', 'Used by the model'],
  controls: [
    { id: 'used', label: 'Experts used', min: 1, max: 16, step: 1, value: 2, unit: 'experts' },
    { id: 'experts', label: 'Experts in the layer', min: 1, max: 16, step: 1, value: 8, unit: 'experts' },
    { id: 'size', label: 'Size of one expert', min: 3, max: 300, step: 3, value: 60, unit: 'MiB' },
  ],
  modes: [
    { id: 'parts', label: 'Read only what is needed' },
    { id: 'damaged', label: 'A needed piece is damaged' },
    { id: 'whole', label: 'Model file in the runtime' },
  ],

  /**
   * @param {{used:number, experts:number, size:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'parts' (the default), 'damaged' (the first piece of the last expert was changed) or 'whole'
   *        (`open_container` checks every piece of the file before the model starts).
   */
  model(p, mode) {
    const whole = mode === 'whole';
    const all = p.experts * p.size;
    const allPieces = p.experts * PIECES;
    // forward_topk: an expert number that is not in the file, or the same one twice, is refused before any read. So
    // more experts than the layer has can never be asked for.
    const refused = !whole && p.used > p.experts;
    const damaged = mode === 'damaged' && !refused;

    // Pieces read and checked. The damaged piece is the first one of the last expert: the ones before it were fine,
    // it is read and checked itself, and then the work stops.
    let checked;
    if (whole) checked = allPieces;
    else if (refused) checked = 0;
    else if (damaged) checked = PIECES * (p.used - 1) + 1;
    else checked = PIECES * p.used;
    const read = (checked * p.size) / PIECES;
    const rest = all - read;

    let findText;
    if (whole) findText = 'The runtime wants to know that the whole file is sound before the model starts. So it goes through every piece, also those that will be used later or never.';
    else if (refused) findText = `${experts(p.used)} were asked for, but this layer has only ${p.experts}. Such a request is refused before anything is read.`;
    else findText = `The model needs ${p.used} of ${experts(p.experts)} for this word. An expert is a small part of the model, and only a few of them work on each word. Each one is stored as ${PIECES} pieces, so ${pieces(PIECES * p.used)} are needed.`;

    let checkText;
    if (refused) checkText = 'Nothing was read, so there is nothing to check.';
    else if (damaged) checkText = `The first piece of the last expert gives a different fingerprint. Its bytes were changed or damaged. The program stops at once, after ${pieces(checked)}.`;
    else if (whole) checkText = `All ${pieces(checked)} give the right fingerprint. If one did not, the model would not start. The check can be turned off with NEXUS_VERIFY_WEIGHTS=0 for files you trust.`;
    else checkText = `The fingerprint of each piece is worked out again and compared with the table of contents. All ${pieces(checked)} fit. A piece is checked the first time it is used, and not again while the file stays open.`;

    let endText;
    if (refused) endText = 'The program reports an error. No result is made.';
    else if (damaged) endText = 'The program reports which piece is wrong. No result is made from damaged numbers.';
    else if (whole) endText = 'The model can start. The check of the whole file happens once, when the model is loaded.';
    else if (rest === 0) endText = 'All experts of the layer are needed, so nothing stays on the disk this time.';
    else endText = `The model works with ${read} MiB. The other ${rest} MiB of this layer stay on the disk, unread and unchecked.`;

    const bad = refused || damaged;
    return {
      metric: { label: 'Read and checked', value: read, unit: 'MiB', limit: all },
      steps: [
        {
          title: 'Read the table of contents',
          text: `The file begins with a list: the name, place, size and fingerprint of every piece. A fingerprint is a short number made from all bytes of a piece (SHA-256). ${whole ? 'The runtime reads this list first and then the rest of the file.' : 'Only this list is read when the file is opened.'}`,
          node: 0,
          state: 'ok',
          kv: [
            ['Largest list', '16 MiB'],
            ['Pieces in a file, at most', '100,000'],
            ['Each piece starts on', 'a multiple of 4,096 bytes'],
            ['Can also hold', 'the topic picker of a category database'],
          ],
        },
        {
          title: whole ? 'Go through the whole file' : 'Find the pieces that are needed',
          text: findText,
          node: 1,
          state: refused ? 'bad' : 'ok',
          kv: [
            ['Pieces in this layer', allPieces],
            ['Pieces wanted', whole ? allPieces : PIECES * p.used, refused ? 'bad' : 'hot'],
          ],
        },
        {
          title: 'Check the fingerprints',
          text: checkText,
          node: 2,
          state: bad ? 'bad' : 'ok',
          kv: [
            ['Pieces checked', checked],
            ['Pieces that do not fit', damaged ? 1 : 0, damaged ? 'bad' : 'good'],
          ],
        },
        {
          title: bad ? 'Stop' : 'Use the numbers',
          text: endText,
          node: 3,
          state: bad ? 'bad' : 'ok',
          kv: [
            ['This layer in the file', `${all} MiB`],
            ['Not read', `${rest} MiB`],
          ],
          meter: {
            title: 'This layer',
            total: all,
            parts: [{ value: read, cls: bad ? 'over' : 'accent' }, { value: rest, cls: 'dim' }],
            left: `${read} MiB read`,
            right: `${all} MiB in the file`,
          },
        },
      ],
    };
  },

  // Worked by hand from forward_topk, verify_and_slice and verify_tensors.
  // 1. 2 of 8 experts, 60 MiB each: 2 x 60 = 120 MiB of 480. 2 x 3 = 6 pieces checked.
  // 2. The same request, first piece of the second expert damaged: 3 + 1 = 4 pieces of 60 / 3 = 20 MiB = 80 MiB, stop.
  // 3. Model file in the runtime: all 8 x 60 = 480 MiB, 24 pieces.
  // 4. 3 experts of a layer with 2: refused before a read. 0.
  // 5. 4 of 4 experts, 30 MiB each: 4 x 30 = 120 MiB, nothing is left out.
  // 6. 1 of 8 damaged: the very first piece fails. 1 x 20 = 20 MiB.
  checks: [
    { params: { used: 2, experts: 8, size: 60 }, mode: 'parts', metric: 120, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { used: 2, experts: 8, size: 60 }, mode: 'damaged', metric: 80, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { used: 2, experts: 8, size: 60 }, mode: 'whole', metric: 480, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { used: 3, experts: 2, size: 60 }, mode: 'parts', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { used: 4, experts: 4, size: 30 }, mode: 'parts', metric: 120, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { used: 1, experts: 8, size: 60 }, mode: 'damaged', metric: 20, states: ['ok', 'ok', 'bad', 'bad'] },
  ],
};
