/**
 * File: site/assets/lab/specs/peer-swarm.js
 * Purpose: Visual Lab spec for one rule of the peer swarm: how a model file is cut into slices, how many slices are
 *          fetched at once, and what happens to a slice whose content is wrong. It follows `Download::run`,
 *          `Worker::fetch` and `Download::finish` in crates/nexus-swarm/src/exchange.rs.
 * Inputs:  slider values (size of one weight table, computers that share it, computers that send wrong data) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops,
 *           so one run costs the same for every setting (CWE-400).
 * Source of every constant: `SWARM_SLICE_BYTES` = 64 MiB in crates/nexus-runtime/src/swarm_manifest.rs;
 *          `DownloadOptions` defaults `chunk_bytes` = 1 MiB and `per_peer` = 4 in crates/nexus-swarm/src/exchange.rs;
 *          `FETCH_PEERS` = 8 and `MAX_STRIKES` = 3 in crates/nexus-swarm/src/manager.rs; `enabled` = false in
 *          `SwarmSettings`, crates/nexus-swarm/src/settings.rs.
 * Made up for this lab: the size of the table, the number of computers, and rows of 4 KiB (a table is cut between
 *          rows only; with this row size 64 MiB is a whole number of rows). The wrong computers are taken to be among
 *          the ones that are asked, which is the worst case. Every computer is taken to hold every slice.
 * What is left out: small tables packed together into one slice, tables of experts (these are cut by groups of
 *          experts), the slices for the file header, finding computers, the disk limit, upload limits, relays, and
 *          computers that go away in the middle.
 */

/** Largest slice in MiB: `SWARM_SLICE_BYTES`. */
const SLICE_MIB = 64;
/** One request in MiB: `chunk_bytes` of `DownloadOptions`. */
const CHUNK_MIB = 1;
/** Slices fetched at once from one computer: `per_peer` of `DownloadOptions`. */
const PER_PEER = 4;
/** Computers asked at most for one download: `FETCH_PEERS`. */
const FETCH_PEERS = 8;
/** Strikes after which a computer is not asked again until the swarm restarts: `MAX_STRIKES`. */
const MAX_STRIKES = 3;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 slice" or "3 slices". */
const count = (v, one, many) => `${n(v)} ${v === 1 ? one : many}`;

export default {
  id: 'peer-swarm',
  title: 'Fetching a model in checked slices',
  summary: 'The peer swarm lets NEXUS programs pass model files to each other. It is off until you switch it on. A file is fetched in slices of at most 64 MiB. Each slice has its own fingerprint, a SHA-256 hash. A slice with the wrong hash is thrown away and its sender is not asked again in that download.',
  status: 'opt-in',
  statusNote: 'Off by default. Switch it on with nexus-runtime swarm enable --accept. The swarm runs inside nexus-runtime serve, and POST /v1/nexus/swarm/fetch starts a download. NEXUS_SWARM_NETWORK=0 keeps it off.',
  sources: [
    { path: 'crates/nexus-swarm/src/exchange.rs', symbols: ['DownloadOptions', 'chunk_bytes', 'per_peer', 'fetch', 'Lied', 'banned', 'finish', 'fetch_manifest'] },
    { path: 'crates/nexus-swarm/src/manager.rs', symbols: ['FETCH_PEERS', 'MAX_STRIKES', 'dial_offering_only', 'strikes'] },
    { path: 'crates/nexus-swarm/src/settings.rs', symbols: ['SwarmSettings', 'enabled', 'consent_version'] },
    { path: 'crates/nexus-runtime/src/swarm_manifest.rs', symbols: ['SWARM_SLICE_BYTES', 'gguf_manifest'] },
    { path: 'crates/nexus-ollama/src/big_model.rs', symbols: ['plan_slices', 'chop_part'] },
    { path: 'crates/nexus-runtime/src/swarm_node.rs', symbols: ['handle_fetch', 'ENV_NETWORK'] },
  ],
  formula: 'slices = table size ÷ 64 MiB, rounded up;  at once = the smaller of slices and 4 × computers asked (8 at most);  a slice counts only if its SHA-256 is the one in the list',
  archetype: 'journal',
  nodes: ['Cut into slices', 'Ask the computers', 'Check every slice', 'Leave out the sender', 'Check the whole file'],
  controls: [
    { id: 'size', label: 'Size of one weight table', min: 4, max: 1024, step: 4, value: 500, unit: 'MiB' },
    { id: 'peers', label: 'Computers that share it', min: 1, max: 12, step: 1, value: 4, unit: 'computers' },
    { id: 'wrong', label: 'Of these, send wrong data', min: 0, max: 12, step: 1, value: 1, unit: 'computers' },
  ],
  modes: [
    { id: 'changed', label: 'On, wrong bytes' },
    { id: 'short', label: 'On, pieces too short' },
    { id: 'off', label: 'Off (the default)' },
  ],

  /**
   * @param {{size:number, peers:number, wrong:number}} p Clean slider values (whole numbers). More wrong computers than
   *        computers means that all of them are wrong.
   * @param {string} mode 'changed' (right length, wrong bytes), 'short' (a piece of the wrong length) or 'off'.
   */
  model(p, mode) {
    // chop_part: pieces of cap / row_bytes rows, and the rest in a last piece.
    const slices = Math.ceil(p.size / SLICE_MIB);
    const last = p.size - (slices - 1) * SLICE_MIB;

    if (mode === 'off') {
      return {
        metric: { label: 'Slices accepted', value: 0, unit: 'slices', limit: slices },
        steps: [
          {
            title: 'The swarm is off',
            text: 'A new installation has the swarm off and no consent stored. The program does not look for other computers and does not offer your files to them.',
            node: 0,
            state: 'warn',
            kv: [['Switched on', 'no', 'warn'], ['Consent stored', 'no', 'warn']],
          },
          {
            title: 'A download is refused',
            text: 'A request to fetch a model is answered with "swarm is not running". No other computer is asked and nothing is written.',
            node: 1,
            state: 'warn',
            kv: [['Computers asked', '0'], ['Slices fetched', `0 of ${n(slices)}`]],
          },
        ],
      };
    }

    // dial_offering_only: .take(FETCH_PEERS)
    const asked = Math.min(p.peers, FETCH_PEERS);
    const wrongAsked = Math.min(p.wrong, asked);
    const honest = asked - wrongAsked;
    // Download::run starts per_peer workers for every computer that answered.
    const atOnce = Math.min(slices, PER_PEER * asked);
    // Worker::run: after the first wrong slice the computer gets no new slice. Up to per_peer slices were under way.
    const wrongSlices = wrongAsked * Math.min(PER_PEER, slices);
    // Worker::fetch: a piece of the wrong length ends the slice at once; wrong bytes show after the last piece only.
    // The slices under way from one computer are different ones, so together they are never more than the table.
    const thrown = mode === 'short' ? wrongSlices * CHUNK_MIB : wrongAsked * Math.min(PER_PEER * SLICE_MIB, p.size);
    // Every refused slice goes back to the queue. An honest computer serves it, if there is one.
    const accepted = honest > 0 ? slices : 0;
    const arrived = honest > 0 ? p.size : 0;
    const allGood = accepted === slices;
    const checkState = wrongAsked === 0 ? 'ok' : (allGood ? 'warn' : 'bad');

    let checkText;
    if (wrongAsked === 0) checkText = 'The hash is worked out while the pieces arrive. After the last piece it is compared with the hash in the list. Here every slice matches, so every slice is kept.';
    else if (mode === 'short') checkText = 'A piece with fewer bytes than asked for counts as a lie at once. Here the first piece is already too short, so the slice is dropped after it and little data is wasted.';
    else checkText = 'The bytes have the right length, so the lie shows only after the last piece, when the hash does not match the list. The whole slice is thrown away.';

    let banText;
    if (wrongAsked === 0) banText = 'No computer sent a wrong slice, so all of them stay in use.';
    else if (allGood) banText = `A slice comes from one computer only, so the sender is known. It gets no more slices in this download, and the slice goes to another computer. After ${MAX_STRIKES} such downloads it is not asked again until the swarm restarts.`;
    else banText = 'Every computer that was asked sent wrong data, so all of them are out of this download. No one is left to take the slices.';

    return {
      metric: { label: 'Slices accepted', value: accepted, unit: 'slices', limit: slices },
      steps: [
        {
          title: slices > 1 ? 'The table is cut into slices' : 'The table fits in one slice',
          text: `A weight table that is larger than ${SLICE_MIB} MiB is cut between two rows. A list holds the SHA-256 hash of every slice. The id of the model you asked for is worked out from this list, so a changed list is refused.`,
          node: 0,
          state: 'ok',
          kv: [
            ['Table', `${n(p.size)} MiB`],
            ['Slices', n(slices), 'hot'],
            ['Last slice', `${n(last)} MiB`],
            ['Requests for the last slice', n(Math.ceil(last / CHUNK_MIB))],
          ],
        },
        {
          title: 'Computers are asked',
          text: `At most ${FETCH_PEERS} computers are asked in one download, and at most ${PER_PEER} slices at a time are taken from each. Slices that few computers have go first. A slice is asked for in pieces of 1 MiB.`,
          node: 1,
          state: 'ok',
          kv: [
            ['Computers that share it', n(p.peers)],
            ['Asked', n(asked)],
            ['Slices at the same time', n(atOnce), 'hot'],
          ],
          meter: {
            title: 'Slices at the same time',
            total: PER_PEER * FETCH_PEERS,
            parts: [{ value: atOnce, cls: 'ok' }],
            left: `Here ${n(atOnce)}`,
            right: `At most ${PER_PEER} × ${FETCH_PEERS} = ${PER_PEER * FETCH_PEERS}`,
          },
        },
        {
          title: 'Every slice is checked',
          text: checkText,
          node: 2,
          state: checkState,
          kv: [
            ['Wrong slices, at most', n(wrongSlices), wrongSlices > 0 ? 'warn' : 'good'],
            ['Thrown away, at most', `${n(thrown)} MiB`, thrown > 0 ? 'warn' : 'good'],
            ['Slices accepted', `${n(accepted)} of ${n(slices)}`, allGood ? 'good' : 'bad'],
          ],
          meter: {
            title: 'Data that arrives, at most',
            total: arrived + thrown,
            parts: [{ value: arrived, cls: 'ok' }, { value: thrown, cls: 'over' }],
            left: `Kept ${n(arrived)} MiB`,
            right: `Thrown away ${n(thrown)} MiB`,
          },
        },
        {
          title: 'A computer that lied is left out',
          text: banText,
          node: 3,
          state: checkState,
          kv: [
            ['Left out of this download', count(wrongAsked, 'computer', 'computers'), wrongAsked > 0 ? 'warn' : 'good'],
            ['Still in use', count(honest, 'computer', 'computers'), honest > 0 ? 'good' : 'bad'],
            ['Strikes until it is refused', String(MAX_STRIKES)],
          ],
        },
        {
          title: allGood ? 'The whole file is checked once more' : 'The download stays incomplete',
          text: allGood
            ? 'When every slice is there, the SHA-256 of the whole file is worked out from the disk. Only if it matches does the file leave the folder for unfinished downloads. A file with the same name is never overwritten.'
            : 'The file stays in the folder for unfinished downloads and is not offered as a model. Slices that were accepted are remembered, so a later try fetches only the missing ones.',
          node: 4,
          state: allGood ? 'ok' : 'bad',
          kv: [['Result', allGood ? 'file is ready' : 'nothing usable', allGood ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from chop_part, dial_offering_only, Worker::run and Worker::fetch.
  // 1. 500 ÷ 64 = 7.8, so 8 slices (7 × 64 = 448, the last one is 52 MiB). 4 computers asked, 1 wrong, 3 honest:
  //    all 8 slices are accepted in the end. Something was thrown away, so the check and the ban are a warning.
  // 2. 64 ÷ 64 = 1 slice, no wrong computer: 1 slice accepted, nothing to warn about.
  // 3. 1024 ÷ 64 = 16 slices. 2 computers share, 5 "wrong" means both are wrong. No honest one is left: 0 accepted.
  // 4. 12 computers share, 8 are asked, 7 of them are wrong: 1 honest computer is enough. 68 ÷ 64 = 1.06: 2 slices.
  // 5. Swarm off: nothing is fetched, 0 accepted.
  checks: [
    { params: { size: 500, peers: 4, wrong: 1 }, mode: 'changed', metric: 8, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
    { params: { size: 64, peers: 3, wrong: 0 }, mode: 'changed', metric: 1, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 1024, peers: 2, wrong: 5 }, mode: 'short', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { size: 68, peers: 12, wrong: 7 }, mode: 'short', metric: 2, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
    { params: { size: 500, peers: 4, wrong: 1 }, mode: 'off', metric: 0, states: ['warn', 'warn'] },
  ],
};
