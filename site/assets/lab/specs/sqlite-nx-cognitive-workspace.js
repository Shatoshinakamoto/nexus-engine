/**
 * File: site/assets/lab/specs/sqlite-nx-cognitive-workspace.js
 * Purpose: Visual Lab spec for the cognitive workspace of the runtime: a small working database with branches, like
 *          versions of a document that can be tried out side by side and joined again. It follows `fork`,
 *          `snapshot_db` and `merge` in crates/nexus-runtime/src/cognitive_workspace.rs.
 * Inputs:  slider values (rows changed in branch B, how many of them were changed in A too, size of the database)
 *          cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so
 *           one run costs the same for every setting (CWE-400).
 * Source of every constant: cognitive_workspace.rs: `MAX_DB_IMAGE_BYTES` = 16 << 20 bytes = 16 MiB for one copy,
 *          `MAX_DB_IMAGES_TOTAL_BYTES` = 256 << 20 bytes = 256 MiB for all copies.
 * Not in this lab: SQLite-NX, the fast in-memory tables of the proxy (switched on with NEXUS_SQLITE_NX=1). It is a
 *          separate part and has no branches. The lab's name joins the two only for old links.
 * Simplified: every copy has the size on the slider. Only changed rows are counted; new and deleted rows follow the
 *          same rule.
 */

/** Largest copy of the working database, MiB: `MAX_DB_IMAGE_BYTES`. */
const ONE = 16;
/** Largest size of all copies together, MiB: `MAX_DB_IMAGES_TOTAL_BYTES`. */
const ALL = 256;

/** "1 row", "2 rows". */
const rows = (v) => `${v} ${v === 1 ? 'row' : 'rows'}`;

export default {
  id: 'sqlite-nx-cognitive-workspace',
  title: 'Two branches of one database, and how they are joined',
  summary: 'The runtime can keep a small working database with branches. A branch is a version you can change without touching the other one. When two branches are joined, they are compared row by row with the version they both started from.',
  status: 'opt-in',
  statusNote: 'Off when the runtime starts. Switch it on with POST /v1/nexus/state/workspace/enable and the management token. Copies are kept in memory and are gone after a restart. SQLite-NX (NEXUS_SQLITE_NX=1) is another part.',
  sources: [
    { path: 'crates/nexus-runtime/src/cognitive_workspace.rs', symbols: ['CognitiveWorkspace', 'fork', 'snapshot_db', 'revert', 'merge', 'conflicting_rows', 'MAX_DB_IMAGE_BYTES', 'MAX_DB_IMAGES_TOTAL_BYTES'] },
    { path: 'crates/nexus-runtime/src/server.rs', symbols: ['handle_v1_nexus_state_workspace_enable'] },
  ],
  formula: 'rows taken from B = rows changed in B − rows that A changed too;  same new value = no conflict;  different values = conflict, A is kept;  one copy ≤ 16 MiB',
  archetype: 'pipeline',
  nodes: ['Common start', 'Branch A and branch B', 'Compare row by row', 'Joined version'],
  controls: [
    { id: 'changed', label: 'Rows changed in branch B', min: 0, max: 50, step: 1, value: 10, unit: 'rows' },
    { id: 'shared', label: 'Of these, changed in A too', min: 0, max: 50, step: 1, value: 3, unit: 'rows' },
    { id: 'size', label: 'Size of the database', min: 1, max: 20, step: 1, value: 2, unit: 'MiB' },
  ],
  modes: [
    { id: 'differ', label: 'A and B wrote other values' },
    { id: 'equal', label: 'A and B wrote the same' },
    { id: 'tables', label: 'A table was changed' },
  ],

  /**
   * @param {{changed:number, shared:number, size:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'differ' (the default), 'equal' (the same new values) or 'tables' (other columns in B).
   */
  model(p, mode) {
    // snapshot_db: refused only when the copy is larger than 16 MiB, so exactly 16 MiB still fits.
    const fits = p.size <= ONE;
    // merge: the table definitions of the start, A and B must be the same.
    const sameTables = mode !== 'tables';
    const joins = fits && sameTables;
    // A row cannot be changed in both branches more often than it was changed in B.
    const overlap = Math.min(p.shared, p.changed);
    // merge: B's row is taken when only B changed it.
    const taken = joins ? p.changed - overlap : 0;
    // merge: "vb == va" means both agree, so nothing has to be done. Otherwise A is kept and the row is reported.
    const conflicts = joins && mode === 'differ' ? overlap : 0;
    // Start, A, B and the joined version: at most 4 copies. Without a joined version 3.
    const copies = !fits ? 0 : joins ? 4 : 3;
    const memory = copies * p.size;

    const stop = 'bad';
    let compareText;
    if (!fits) compareText = 'Without copies there are no branches to compare.';
    else if (!sameTables) compareText = 'Branch B changed a table itself, for example it added a column. Rows can no longer be compared one by one, so the program refuses to join the branches. Nothing is changed.';
    else if (p.changed === 0) compareText = 'Branch B changed nothing, so there is nothing to bring over.';
    else if (overlap === 0) compareText = `Branch B changed ${rows(p.changed)} and branch A did not touch any of them. So there is no conflict.`;
    else if (mode === 'equal') compareText = `Both branches changed the same ${rows(overlap)} and wrote the same values. They agree, so there is no conflict.`;
    else compareText = `Both branches changed the same ${rows(overlap)} but wrote other values. This is a conflict. The version of branch A is kept and each of these rows is listed for you.`;

    let endText;
    if (!fits) endText = 'There is no joined version. Make the working database smaller first.';
    else if (!sameTables) endText = 'There is no joined version. Both branches stay as they were.';
    else endText = `The joined version starts as a copy of branch A. ${taken === 0 ? 'No row is taken from branch B.' : `${rows(taken)} of branch B ${taken === 1 ? 'replaces the older one' : 'replace the older ones'}.`} The stored prompt is that of branch A.`;

    return {
      metric: { label: 'Rows taken from branch B', value: taken, unit: 'rows' },
      steps: [
        {
          title: 'Save the common start',
          text: fits
            ? `The whole working database (${p.size} MiB) is copied, together with the prompt you stored for it, if any. The copy gets a fingerprint, so a damaged copy is noticed later.`
            : `The working database is ${p.size} MiB. One copy may be ${ONE} MiB at most, so the program refuses to make a branch.`,
          node: 0,
          state: fits ? 'ok' : stop,
          kv: [
            ['Copied', fits ? 'all tables and the stored prompt' : 'nothing', fits ? undefined : 'bad'],
            ['Size', `${p.size} MiB`],
            ['Limit for one copy', `${ONE} MiB`],
          ],
          meter: {
            title: 'One copy',
            total: Math.max(ONE, p.size),
            parts: [{ value: Math.min(p.size, ONE), cls: 'ok' }, { value: Math.max(0, p.size - ONE), cls: 'over' }],
            marks: [{ value: ONE }],
            left: `${p.size} MiB`,
            right: `Limit ${ONE} MiB`,
          },
        },
        {
          title: 'Change the two branches',
          text: fits
            ? 'You work on one branch at a time. Its copy is loaded, changed and saved as a new copy, so the other branch does not see the change. Copies that are exactly the same are kept only once.'
            : 'No branch was made.',
          node: 1,
          state: fits ? 'ok' : stop,
          kv: [
            ['Rows changed in B', fits ? p.changed : 0],
            ['Of these, also in A', fits ? overlap : 0, fits && overlap > 0 ? 'warn' : undefined],
          ],
        },
        {
          title: 'Compare with the common start',
          text: compareText,
          node: 2,
          state: !joins ? stop : conflicts > 0 ? 'warn' : 'ok',
          table: {
            title: 'What happens to a row',
            head: ['Changed in', 'Result'],
            rows: [
              { cells: ['only A', 'A is kept'] },
              { cells: ['only B', 'B is taken'], cls: taken > 0 ? 'good' : '' },
              { cells: ['both, same value', 'nothing to do'], cls: joins && mode === 'equal' && overlap > 0 ? 'good' : '' },
              { cells: ['both, other values', 'A is kept and you are told'], cls: conflicts > 0 ? 'warn' : '' },
            ],
          },
        },
        {
          title: joins ? 'Save the joined version' : 'Nothing is joined',
          text: endText,
          node: 3,
          state: !joins ? stop : conflicts > 0 ? 'warn' : 'ok',
          kv: [
            ['Taken from B', rows(taken), taken > 0 ? 'good' : undefined],
            ['Conflicts to look at', conflicts, conflicts > 0 ? 'warn' : 'good'],
            ['Copies, at most', copies],
          ],
          meter: {
            title: 'Memory for all copies',
            total: ALL,
            parts: [{ value: memory, cls: 'used' }, { value: ALL - memory, cls: 'dim' }],
            left: `Up to ${memory} MiB`,
            right: `Limit ${ALL} MiB`,
          },
        },
      ],
    };
  },

  // Worked by hand from snapshot_db (16 MiB) and merge (row rule).
  // 1. 10 rows in B, 3 of them in A with other values: 10 - 3 = 7 taken, 3 conflicts, A kept for those.
  // 2. The same, but both wrote the same values: 7 taken, no conflict.
  // 3. No row changed in both: 10 - 0 = 10 taken, no conflict.
  // 4. The tables differ: joining is refused. 0.
  // 5. A database of 17 MiB: larger than 16, no branch at all. 0.
  // 6. Exactly 16 MiB still fits: 7 taken. Four copies are 4 x 16 = 64 MiB of 256.
  // 7. 2 rows in B, slider "also in A" at 5: only 2 can overlap. 2 - 2 = 0 taken, 2 conflicts.
  checks: [
    { params: { changed: 10, shared: 3, size: 2 }, mode: 'differ', metric: 7, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { changed: 10, shared: 3, size: 2 }, mode: 'equal', metric: 7, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { changed: 10, shared: 0, size: 2 }, mode: 'differ', metric: 10, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { changed: 10, shared: 3, size: 2 }, mode: 'tables', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { changed: 10, shared: 3, size: 17 }, mode: 'differ', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { changed: 10, shared: 3, size: 16 }, mode: 'differ', metric: 7, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { changed: 2, shared: 5, size: 2 }, mode: 'differ', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
