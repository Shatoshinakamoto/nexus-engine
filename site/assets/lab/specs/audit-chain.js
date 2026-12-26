/**
 * File: site/assets/lab/specs/audit-chain.js
 * Purpose: Visual Lab spec for the activity log of NEXUS Desktop. Every line holds a fingerprint (SHA-256) of the line
 *          before it, so the lines form a chain. The lab shows what the check finds when somebody changes the file, and
 *          what it does not find. It follows `chain_entry` and `verify_chain` in claude-rust/core/src/audit.rs and
 *          `verify_blocking` in claude-rust/core/src/audit_log.rs.
 * Inputs:  slider values (which line, how many lines, length of the log) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. No log is read.
 * Security: whole numbers up to 50 (CWE-20 handled by the caller); text only (CWE-79); the only loop fills a table of at
 *           most 5 rows (CWE-400). SECURITY: this lab computes no fingerprints. It only reasons about which ones still
 *           match, so there is no home-made cryptography here.
 * Source of every constant: `GENESIS_HASH` = 64 zeros in canonical.rs; `AUDIT_ROTATE_BYTES` = 5 MiB and
 *          `AUDIT_KEEP_FILES` = 5 in limits.rs.
 * Assumptions of this lab: a changed line is still a well-formed line with its old number, for example another word in
 *          the target. The log starts at line 1. NEXUS Desktop is closed while the file is touched. Two different lines
 *          never have the same fingerprint.
 * What is left out: a line that is no longer well formed. `verify_blocking` counts that as a break at that place.
 */

/** Older files that are kept: `AUDIT_KEEP_FILES`. */
const KEEP_FILES = 5;
/** A new file starts when the old one would grow beyond this many MiB: `AUDIT_ROTATE_BYTES` = 5 * MIB. */
const ROTATE_MIB = 5;

export default {
  id: 'audit-chain',
  title: 'A log in which a change shows',
  summary: 'NEXUS Desktop writes down what was allowed and what was declined. Each line also holds a fingerprint of the line before it. If someone changes or takes out a line in the middle, the next line no longer matches. A change at the very end, or a whole new chain, is not noticed.',
  status: 'on',
  statusNote: 'On by default in NEXUS Desktop. The lines go to audit.jsonl in its data folder. The check runs when you open Activity and press Check the log.',
  sources: [
    { path: 'claude-rust/core/src/audit.rs', symbols: ['AuditEntry', 'chain_entry', 'verify_chain', 'ChainCheck', 'broken_at', 'canonical_text', 'parse_audit_line'] },
    { path: 'claude-rust/core/src/audit_log.rs', symbols: ['AuditLog', 'append_blocking', 'verify_blocking', 'rotate'] },
    { path: 'claude-rust/core/src/canonical.rs', symbols: ['GENESIS_HASH'] },
    { path: 'claude-rust/core/src/limits.rs', symbols: ['AUDIT_ROTATE_BYTES', 'AUDIT_KEEP_FILES'] },
  ],
  formula: 'prev of line n = SHA-256(all of line n − 1);  prev of line 1 = 64 zeros;  a break is the first line whose number is not the last one + 1 or whose prev does not match',
  archetype: 'journal',
  nodes: ['Write a line', 'Fingerprint', 'File on disk', 'Check each line', 'Answer'],
  controls: [
    { id: 'line', label: 'First line that is touched', min: 1, max: 50, step: 1, value: 10, unit: '' },
    { id: 'count', label: 'Lines touched in a row', min: 1, max: 20, step: 1, value: 1, unit: 'lines' },
    { id: 'length', label: 'Lines in the log', min: 2, max: 50, step: 1, value: 50, unit: 'lines' },
  ],
  modes: [
    { id: 'change', label: 'Lines are changed' },
    { id: 'remove', label: 'Lines are taken out' },
    { id: 'rebuild', label: 'Changed and chain rebuilt' },
  ],
  /**
   * @param {{line:number, count:number, length:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'change', 'remove' or 'rebuild' (changed, and every later fingerprint worked out again).
   */
  model(p, mode) {
    const total = p.length;
    // The sliders are independent, so the touched lines are kept inside the log.
    const first = Math.min(p.line, total);
    const last = Math.min(total, first + p.count - 1);
    const touched = last - first + 1;
    const atEnd = last === total;
    const range = touched === 1 ? `Line ${first}` : `Lines ${first} to ${last}`;

    // verify_chain, reasoned through for each case. 0 means: the check finds nothing.
    let broken = 0;
    if (mode === 'change') {
      // The changed line still has a matching prev itself. The line after it holds the fingerprint of the old text.
      broken = first < total ? first + 1 : 0;
    } else if (mode === 'remove') {
      // First number not 1: the check takes the log for one whose older files are gone (`rotated`) and does not check
      // the prev of the first line. Taken off the end: nothing comes after the gap. Otherwise the first line after the
      // gap has the wrong number.
      broken = first === 1 || atEnd ? 0 : last + 1;
    }
    const found = broken > 0;
    const left = mode === 'remove' ? total - touched : total;
    const checkedOk = found ? (mode === 'remove' ? first - 1 : first) : left;

    let whatText;
    if (mode === 'change') whatText = `${range} ${touched === 1 ? 'is' : 'are'} changed in the file, for example "declined" becomes "allowed". All other lines stay as they were.`;
    else if (mode === 'remove') whatText = `${range} ${touched === 1 ? 'is' : 'are'} taken out of the file. ${left === 0 ? 'Nothing is left.' : 'All other lines stay as they were.'}`;
    else whatText = `${range} ${touched === 1 ? 'is' : 'are'} changed. Then somebody works out the fingerprint of every later line again and writes it into the file. That needs no secret key.`;

    let endText;
    if (found) endText = `The check says: broken at line ${broken}. It names the first line that does not match. It cannot say what stood there before, and it does not repair anything.`;
    else if (mode === 'rebuild') endText = 'The check finds nothing, because every link fits again. The chain shows careless changes. It does not stop somebody who can write to the file and builds the whole chain again.';
    else if (mode === 'change') endText = 'The check finds nothing. The last line has no line after it that holds its fingerprint. A change to a line can show only after the next line has stored its fingerprint.';
    else if (first === 1) endText = 'The check finds nothing. Old files are thrown away after a while, so a log may start with a later number. Lines taken off the start look just like that.';
    else endText = 'The check finds nothing. What is left is a complete, shorter chain. After a restart, NEXUS goes on from the last line it finds.';

    // The table shows the lines around the place, as `verify_chain` sees them one after the other.
    const rows = [];
    const show = (number, link, cls) => rows.push({ cells: [`line ${number}`, link], cls });
    const isGone = (number) => mode === 'remove' && number >= first && number <= last;
    if (first > 1) show(first - 1, first === 2 ? 'matches (64 zeros)' : 'matches', 'good');
    if (mode === 'remove') show(touched === 1 ? first : `${first} to ${last}`, 'missing', 'warn');
    else show(first, first === 1 ? 'matches (64 zeros)' : mode === 'rebuild' ? 'matches' : 'matches, but its text is new', 'warn');
    const next = mode === 'remove' ? last + 1 : first + 1;
    if (next <= total && !isGone(next)) {
      const isBreak = next === broken;
      const link = isBreak ? (mode === 'remove' ? 'wrong number, wrong link' : 'does not match') : first === 1 && mode === 'remove' ? 'first line, link not checked' : 'matches';
      show(next, link, isBreak ? 'bad' : 'good');
    }

    return {
      metric: { label: 'First line that fails', value: broken, unit: '' },
      steps: [
        {
          title: 'Write a line',
          text: `Each line holds a number, the time, what was asked, and the decision. Lines are only added at the end. Before a file grows beyond ${ROTATE_MIB} MiB, a new one starts, and the last ${KEEP_FILES} old ones are kept.`,
          node: 0,
          state: 'ok',
          kv: [['Lines in this log', String(total), 'hot']],
        },
        {
          title: 'Add the fingerprint of the line before',
          text: 'A hash (here SHA-256) is a short fingerprint of a text. Another text gives another fingerprint. Every line stores the one of the line before, and that text holds the one before it. So all lines are linked.',
          node: 1,
          state: 'ok',
          kv: [['Stored in line 1', '64 zeros'], ['Stored in line 2', 'the fingerprint of line 1']],
        },
        {
          title: 'Somebody touches the file',
          text: whatText,
          node: 2,
          state: 'warn',
          kv: [['Touched', touched === 1 ? `line ${first}` : `lines ${first} to ${last}`, 'warn'], ['Lines left in the file', String(left)]],
        },
        {
          title: 'Check line after line',
          text: 'The check reads all kept files from the oldest line on. For each line it works out the fingerprint of the line before and compares. It also looks for gaps in the numbers. It stops at the first line that does not fit.',
          node: 3,
          state: found ? 'warn' : 'ok',
          table: { title: 'Lines around the place', head: ['Line', 'Fingerprint of the one before'], rows },
          meter: {
            title: 'Lines that fit',
            total: Math.max(1, left),
            parts: [{ value: checkedOk, cls: 'ok' }, { value: Math.max(0, left - checkedOk), cls: 'over' }],
            marks: [],
            left: `${checkedOk} fit`,
            right: `${left} in the file`,
          },
        },
        {
          title: found ? 'The change shows' : 'The change does not show',
          text: endText,
          node: 4,
          state: found ? 'ok' : 'bad',
          kv: [
            ['Change noticed', found ? 'yes' : 'no', found ? 'good' : 'bad'],
            ['Not noticed: at the end', 'last line changed, lines cut off'],
            ['Not noticed: at the start', 'first lines taken out'],
            ['Not noticed: rebuilt chain', 'all later links made new'],
          ],
        },
      ],
    };
  },
  // Worked by hand from `verify_chain`, for a log of 50 lines unless the example says otherwise.
  // 1. Line 10 is changed: line 11 holds the fingerprint of the old line 10. The check fails at 11.
  // 2. Line 50 of 50 is changed: there is no line 51 that could disagree. Nothing is found: 0.
  // 3. Lines 10 to 14 are taken out: after 9 comes 15, but 10 is expected. The check fails at 10 + 5 = 15.
  // 4. Lines 48 to 50 are cut off: lines 1 to 47 are a complete chain. 0.
  // 5. Lines 1 to 3 are taken out: the log starts at 4, which is not 1, so it counts as rotated. 0.
  // 6. Line 10 is changed and lines 11 to 50 get new fingerprints: every link fits. 0.
  // 7. Log of 2 lines, line 1 is changed: line 2 disagrees. The check fails at 2.
  checks: [
    { params: { line: 10, count: 1, length: 50 }, mode: 'change', metric: 11, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
    { params: { line: 50, count: 1, length: 50 }, mode: 'change', metric: 0, states: ['ok', 'ok', 'warn', 'ok', 'bad'] },
    { params: { line: 10, count: 5, length: 50 }, mode: 'remove', metric: 15, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
    { params: { line: 48, count: 3, length: 50 }, mode: 'remove', metric: 0, states: ['ok', 'ok', 'warn', 'ok', 'bad'] },
    { params: { line: 1, count: 3, length: 50 }, mode: 'remove', metric: 0, states: ['ok', 'ok', 'warn', 'ok', 'bad'] },
    { params: { line: 10, count: 1, length: 50 }, mode: 'rebuild', metric: 0, states: ['ok', 'ok', 'warn', 'ok', 'bad'] },
    { params: { line: 1, count: 1, length: 2 }, mode: 'change', metric: 2, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
  ],
};
