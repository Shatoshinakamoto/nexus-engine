/**
 * File: site/assets/lab/specs/model-detection-and-tagging.js
 * Purpose: Visual Lab spec for the first stage of model detection. It follows `sniff_reader` in
 *          crates/nexus-detect/src/sniff.rs: which bytes of a file are read, how many at most, and what the answer is
 *          when the file name and the bytes disagree.
 * Inputs:  slider values (length of the table list at the start of the file, file size) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); the one loop
 *           doubles an offset up to the file size, so it runs at most 26 times here (CWE-400).
 * Source of every constant: `HEAD_BYTES` = 64 × 1024 in sniff.rs; the search for an HDF5 signature reads 8 bytes at
 *          512, 1024, 2048 and so on in `sniff_reader`; `max_metadata_bytes` = 64 MiB, `per_file_timeout` = 10 s and
 *          `max_archive_entries` = 65,536 in `Limits::default` (crates/nexus-detect/src/acquire.rs);
 *          `EOCD_SEARCH_WINDOW` = 22 + 65,535 = 65,557 bytes in crates/nexus-detect/src/zip.rs. The safety classes
 *          (safetensors S0, pickle S2) and the action for pickle come from registry/unx-formats.json. A file without
 *          a class counts as S2 (`safety_class.unwrap_or(SafetyClass::S2)` in crates/nexus-detect/src/record.rs).
 * Left out: the extra reads for a ZIP or tar archive (its list of names). None of the three example files is one. Also
 *          left out: everything after this first stage. `explain_with_budget` (crates/nexus-runtime/src/tags.rs) then
 *          reads the header again and the whole file once for its SHA-256 (`content_digest`), as the status note says.
 */

/** Bytes read from the start of every file: `HEAD_BYTES`. */
const HEAD = 64 * 1024;
/** Bytes read from the end of every file: `EOCD_SEARCH_WINDOW`. */
const TAIL = 22 + 65535;
/** Longest table list that is read: `Limits::max_metadata_bytes`. */
const MAX_LIST = 64 * 1024 * 1024;
const MIB = 1024 * 1024;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** At most one decimal. */
const one = (v) => n(Math.round(v * 10) / 10);

export default {
  id: 'model-detection-and-tagging',
  title: 'Finding out what a model file really is',
  summary: 'A file name can be wrong, by mistake or on purpose. To find the format, NEXUS reads a few known places in the file and compares them with a list of formats. The bytes decide. The name is only a hint, and a name that does not fit is reported.',
  status: 'on',
  statusNote: 'On by default in the runtime server. GET /nexus/models/explain?file=<name> shows the answer for one file in the models folder. After this check, that request also reads the whole file once for its fingerprint (SHA-256).',
  sources: [
    { path: 'crates/nexus-detect/src/sniff.rs', symbols: ['sniff_reader', 'HEAD_BYTES', 'HDF5_MAGIC', 'refine_pickle', 'SniffReport', 'extension_mismatch', 'Trust', 'polyglot'] },
    { path: 'crates/nexus-detect/src/acquire.rs', symbols: ['Limits', 'max_metadata_bytes', 'per_file_timeout', 'max_archive_entries'] },
    { path: 'crates/nexus-detect/src/zip.rs', symbols: ['EOCD_SEARCH_WINDOW', 'find_eocd'] },
    { path: 'crates/nexus-detect/src/registry.rs', symbols: ['SafetyClass', 'claimed_by_extension', 'FormatRegistry'] },
    { path: 'crates/nexus-detect/src/record.rs', symbols: ['safety_class', 'SafetyClass'] },
    { path: 'crates/nexus-runtime/src/tags.rs', symbols: ['explain_with_budget', 'sniff_file', 'content_digest'] },
  ],
  formula: 'bytes read = first 65,536 + 8 at 512, 1,024, 2,048 and so on + table list (if ≤ 64 MiB and inside the file) + last 65,557',
  archetype: 'journal',
  nodes: ['Start of the file', 'Table list', 'End of the file', 'File name', 'Answer'],
  controls: [
    { id: 'list', label: 'Table list at the start', min: 0.1, max: 100, step: 0.1, value: 0.5, unit: 'MiB' },
    { id: 'size', label: 'File size', min: 10, max: 20000, step: 10, value: 500, unit: 'MiB' },
  ],
  modes: [
    { id: 'fits', label: 'Name fits the content' },
    { id: 'renamed', label: 'Wrong name: model.gguf' },
    { id: 'pickle', label: 'Pickle with a safe name' },
  ],

  /**
   * @param {{list:number, size:number}} p Clean slider values (both in MiB). The list length has no effect on the
   *        pickle file, because that format has no such list.
   * @param {string} mode 'fits' (safetensors bytes, name model.safetensors), 'renamed' (safetensors bytes, name
   *        model.gguf) or 'pickle' (pickle bytes, name model.safetensors).
   */
  model(p, mode) {
    const len = p.size * MIB;
    const list = Math.round(p.list * MIB);
    const pickle = mode === 'pickle';
    // The list is read only when it is at most 64 MiB and lies inside the file (8 length bytes + list <= length).
    const tooLong = !pickle && list > MAX_LIST;
    const cutOff = !pickle && !tooLong && 8 + list > len;
    const listRead = !pickle && !tooLong && !cutOff;

    let probes = 0;
    for (let off = 512; off + 8 <= len; off *= 2) probes += 1;
    const head = Math.min(HEAD, len);
    const tail = Math.min(TAIL, len);
    const bytes = head + probes * 8 + (listRead ? list : 0) + tail;

    const known = pickle || listRead;
    const claim = mode === 'renamed' ? 'gguf' : 'safetensors';
    const nameFits = mode === 'fits' && listRead;

    let second;
    if (pickle) second = 'The first byte is 0x80 and the next one is a version from 2 to 5. That is a Python pickle, a file that can run a program when it is opened. It has no table list, so nothing more is read here.';
    else if (tooLong) second = 'The first 8 bytes say how long the table list is. It is longer than the limit of 64 MiB, so it is not read and the file does not count as safetensors.';
    else if (cutOff) second = 'The first 8 bytes say how long the table list is. It would end after the end of the file, so it is not read and the file does not count as safetensors.';
    else second = 'The first 8 bytes say how long the table list is. The list starts with a curly bracket, is at most 64 MiB long and ends inside the file. That is the safetensors format.';

    let name;
    if (nameFits) name = 'The name ends in .safetensors and the bytes match safetensors. Name and content agree.';
    else if (known) name = `The name says ${claim}, but the bytes match ${pickle ? 'a pickle' : 'safetensors'}. This is reported as a mismatch. The name does not change what the file is.`;
    else name = `The name says ${claim}, but the bytes match no known format. This is reported as a mismatch.`;

    let answer;
    if (pickle) answer = 'The answer is pickle, class S2, the strictest of three safety classes. NEXUS refuses the file and says why. Renaming it did not help.';
    else if (!known) answer = 'No format is given. The file is listed for a person to look at, and it is treated like class S2, the strictest of three safety classes.';
    else if (nameFits) answer = 'The answer is safetensors, proven by the bytes. Class S0 means plain data that cannot run a program. Bytes that fit two formats at once would only count as a guess and get class S2.';
    else answer = 'The answer is still safetensors, proven by the bytes, with a note about the wrong name. Class S0 means plain data that cannot run a program.';

    return {
      metric: { label: 'Read to find the format', value: bytes / 1024, unit: 'KiB' },
      steps: [
        {
          title: 'The start is compared with known formats',
          text: 'The first 64 KiB are read. Many formats have fixed bytes at or near the start, and all of them are compared. The test does not stop at the first match. For one format, HDF5, 8 bytes are also read at 512, 1,024, 2,048 and so on.',
          node: 0,
          state: 'ok',
          kv: [['Read at the start', `${n(head)} bytes`], ['Extra places checked', n(probes)], ['Time limit for a file', '10 seconds']],
        },
        {
          title: pickle ? 'The first bytes are a pickle' : 'The table list is checked',
          text: second,
          node: 1,
          state: listRead ? 'ok' : 'bad',
          kv: pickle
            ? [['Table list', 'none in this format'], ['Bytes match', 'pickle', 'bad']]
            : [['Length of the list', `${one(p.list)} MiB`, listRead ? 'good' : 'bad'], ['Limit', '64 MiB'], ['List read', listRead ? 'yes' : 'no', listRead ? 'good' : 'bad']],
          meter: pickle ? undefined : {
            title: 'Limit for the list',
            total: MAX_LIST,
            parts: [{ value: Math.min(list, MAX_LIST), cls: listRead ? 'ok' : 'over' }],
            left: `List ${one(p.list)} MiB`,
            right: 'Limit 64 MiB',
          },
        },
        {
          title: 'The end is searched for a hidden archive',
          text: 'A ZIP archive is recognised by its end. The last 65,557 bytes are searched, so a ZIP hidden behind other data is found too. None is found here. Of an archive, at most 65,536 names would be read.',
          node: 2,
          state: 'ok',
          kv: [['Read at the end', `${n(tail)} bytes`], ['ZIP found', 'no', 'good']],
        },
        {
          title: 'The name is compared with the bytes',
          text: name,
          node: 3,
          state: nameFits ? 'ok' : 'warn',
          kv: [['Name', mode === 'renamed' ? 'model.gguf' : 'model.safetensors'], ['Bytes match', known ? (pickle ? 'pickle' : 'safetensors') : 'no known format', nameFits ? 'good' : 'warn']],
        },
        {
          title: 'The bytes decide',
          text: answer,
          node: 4,
          state: pickle || !known ? 'bad' : (nameFits ? 'ok' : 'warn'),
          kv: [
            ['Format', known ? (pickle ? 'pickle' : 'safetensors') : 'unknown', known && !pickle ? 'good' : 'bad'],
            ['Safety class', pickle ? 'S2, can run programs' : (known ? 'S0, plain data' : 'S2, because it is unknown'), known && !pickle ? 'good' : 'bad'],
            ['Read to find the format', `${one(bytes / 1024)} KiB`],
            ['Size of the file', `${n(p.size * 1024)} KiB`],
          ],
        },
      ],
    };
  },

  // Worked by hand from sniff_reader. Every file: 65,536 + 65,557 = 131,093 bytes, plus 8 bytes for each extra place.
  // 500 MiB = 524,288,000 bytes: places 2^9 (512) to 2^28 (268,435,456) = 20 places = 160 bytes. Sum 131,253 bytes.
  // 1. List of 0.5 MiB = 524,288 bytes: 131,253 + 524,288 = 655,541 bytes ÷ 1024 = 640.18 KiB.
  // 2. List of exactly 64 MiB is still read: 131,253 + 67,108,864 = 67,240,117 bytes ÷ 1024 = 65,664.18 KiB.
  // 3. List of 64.1 MiB is over the limit, so it is not read: 131,253 ÷ 1024 = 128.177 KiB, no format.
  // 4. List of 50 MiB in a file of 10 MiB = 10,485,760 bytes ends outside the file. Places 2^9 to 2^23 = 15 = 120
  //    bytes: 131,213 ÷ 1024 = 128.138 KiB, no format.
  // 5. The wrong name reads the same bytes as 1. and gives a warning.
  // 6. A pickle has no list: 131,253 ÷ 1024 = 128.177 KiB, class S2.
  checks: [
    { params: { list: 0.5, size: 500 }, mode: 'fits', metric: 640.18, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { list: 64, size: 500 }, mode: 'fits', metric: 65664.18, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { list: 64.1, size: 500 }, mode: 'fits', metric: 128.177, states: ['ok', 'bad', 'ok', 'warn', 'bad'] },
    { params: { list: 50, size: 10 }, mode: 'fits', metric: 128.138, states: ['ok', 'bad', 'ok', 'warn', 'bad'] },
    { params: { list: 0.5, size: 500 }, mode: 'renamed', metric: 640.18, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { list: 0.5, size: 500 }, mode: 'pickle', metric: 128.177, states: ['ok', 'bad', 'ok', 'warn', 'bad'] },
  ],
};
