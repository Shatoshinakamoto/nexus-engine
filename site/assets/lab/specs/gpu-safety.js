/**
 * File: site/assets/lab/specs/gpu-safety.js
 * Purpose: Visual Lab spec for the limits on graphics card (GPU) work. The same GPU often draws the screen, so NEXUS
 *          asks first, runs one job at a time, limits the size of a job and stops waiting after a fixed time. The lab
 *          follows `check_submission`, `lock` and `wait_for_map` in crates/nexus-ternary-kernels/src/gpu_safety.rs and
 *          the cutting rule of `CubeclQ8::matvec` in crates/nexus-gpu-backends/src/cubecl_backend.rs.
 * Inputs:  slider values (rows, columns, time of one job) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports, no GPU use at all.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); the largest product is about
 *           2.1 billion, far inside exact whole numbers (CWE-190); text only (CWE-79); no loops (CWE-400).
 * Source of every constant: `MAX_SUBMISSION_MACS` = 256 << 20 = 268,435,456 and `SUBMISSION_TIMEOUT` = 1,500 ms in
 *          gpu_safety.rs, whose comments also give the Windows display limit of 2 s and the example table of
 *          151,936 rows and 896 columns; `PREPARE_TIMEOUT` = 60 s in crates/nexus-gpu-backends/src/lib.rs.
 * Assumption of this lab: the time of one job is a number the reader picks. It is not a measurement and it does not
 *          follow from the size. The GPU program is already prepared (the first job may take longer).
 * What is left out: the memory of the graphics card, the choice of a card, and the size limit of the attention test.
 */

/** Largest job in multiply-adds: `MAX_SUBMISSION_MACS`. */
const MAX_JOB = 268435456;
/** Longest wait for one job in ms: `SUBMISSION_TIMEOUT`. */
const WAIT_MS = 1500;
/** Windows resets the display driver after this time in ms (comment at `SUBMISSION_TIMEOUT`). */
const WINDOWS_MS = 2000;
/** Longest wait for the first job of the optional code in seconds, while its program is prepared: `PREPARE_TIMEOUT`. */
const PREPARE_S = 60;

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** "1 job", "2 jobs". */
const count = (v, one, many) => `${n(v)} ${v === 1 ? one : many}`;

export default {
  id: 'gpu-safety',
  title: 'Keeping the screen safe during GPU work',
  summary: 'The graphics card (GPU) that does the maths often draws your screen too. A job that runs too long can make the screen go black for a moment. So NEXUS asks first, runs one job at a time, limits its size and stops waiting after 1.5 seconds.',
  status: 'opt-in',
  statusNote: 'GPU work starts only after a yes, for example the button Test GPUs in the desktop app, nexus-runtime gpu-test or nexus-gpu-bench run --yes-use-gpu. The code that cuts is only in builds with a cubecl feature.',
  sources: [
    { path: 'crates/nexus-ternary-kernels/src/gpu_safety.rs', symbols: ['MAX_SUBMISSION_MACS', 'SUBMISSION_TIMEOUT', 'check_submission', 'lock', 'wait_for_map'] },
    { path: 'crates/nexus-ternary-kernels/src/gpu_q8.rs', symbols: ['PreparedQ8Matvec', 'check_submission', 'wait_for_map'] },
    { path: 'crates/nexus-gpu-backends/src/cubecl_backend.rs', symbols: ['CubeclQ8', 'matvec', 'MAX_SUBMISSION_MACS', 'PREPARE_TIMEOUT'] },
    { path: 'crates/nexus-gpu-backends/src/worker.rs', symbols: ['Worker', 'SUBMISSION_TIMEOUT', 'recv_timeout'] },
    { path: 'crates/nexus-runtime/src/server/desktop_task_routes.rs', symbols: ['GpuCheckRequest', 'handle_task_gpu_check', 'confirmed'] },
    { path: 'crates/nexus-runtime/src/gpu_diagnostic.rs', symbols: ['run_gpu_diagnostic'] },
  ],
  formula: 'work = rows × columns ≤ 268,435,456;  rows in one job = floor(268,435,456 ÷ columns);  wait for one job ≤ 1,500 ms',
  archetype: 'shield',
  nodes: ['Your yes', 'One job at a time', 'Size limit', 'Time limit'],
  controls: [
    { id: 'rows', label: 'Rows of the table', min: 64, max: 256000, step: 64, value: 151936, unit: 'rows' },
    { id: 'cols', label: 'Columns of the table', min: 32, max: 8192, step: 32, value: 896, unit: 'columns' },
    { id: 'ms', label: 'If one job takes', min: 10, max: 3000, step: 10, value: 50, unit: 'ms' },
  ],
  modes: [
    { id: 'built-in', label: 'Built-in GPU code' },
    { id: 'cutting', label: 'Optional code that cuts' },
    { id: 'no-yes', label: 'Nobody said yes' },
  ],

  /**
   * @param {{rows:number, cols:number, ms:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'built-in' (PreparedQ8Matvec), 'cutting' (CubeclQ8) or 'no-yes' (confirmed is false).
   */
  model(p, mode) {
    const yes = mode !== 'no-yes';
    const cuts = mode === 'cutting';
    const work = p.rows * p.cols;
    // check_submission refuses only when the work is larger than the limit. Exactly the limit is allowed.
    const tooBig = work > MAX_JOB;
    const refused = yes && tooBig && !cuts;
    // CubeclQ8::matvec: per = (MAX_SUBMISSION_MACS / cols).clamp(1, rows). A column count of 8,192 at most always
    // leaves room for at least one row here.
    const rowsInJob = cuts ? Math.min(p.rows, Math.max(1, Math.floor(MAX_JOB / p.cols))) : p.rows;
    const runs = yes && !refused;
    const jobs = runs ? Math.ceil(p.rows / rowsInJob) : 0;
    const largest = runs ? rowsInJob * p.cols : 0;
    // wait_for_map and Worker::run: an answer that comes within the time limit is taken, later ones are not.
    const inTime = p.ms <= WAIT_MS;
    const done = runs && inTime;

    let sizeText;
    if (!yes) sizeText = 'No job is built, so there is no size to check.';
    else if (refused) sizeText = `This table needs ${n(work)} multiply-adds, more than one job may do. The built-in code does not cut it. It refuses with a message, and the GPU gets nothing.`;
    else if (jobs > 1) sizeText = `The whole table is too large for one job. It is cut into ${count(jobs, 'job', 'jobs')} of at most ${n(rowsInJob)} rows. Each job is finished before the next one starts, so the screen gets its turn in between.`;
    else sizeText = 'One multiply-add multiplies two numbers and adds the result to a sum. Every number in the table costs one. This table does not go over the limit, so it is one job.';

    let timeText;
    if (!runs) timeText = 'No job runs, so there is nothing to wait for.';
    else if (inTime) timeText = `You set ${n(p.ms)} ms for one job. NEXUS waits up to ${n(WAIT_MS)} ms. Windows resets the display driver after ${n(WINDOWS_MS)} ms by default, so NEXUS gives up earlier than Windows would.`;
    else timeText = `You set ${n(p.ms)} ms for one job. After ${n(WAIT_MS)} ms NEXUS stops waiting and gives up this GPU connection. A job that already runs cannot be called back, so the size limit has to come first.`;

    let endText;
    if (!yes) endText = 'Nothing was sent to the GPU. Listing the cards of a computer is still allowed, because that runs no job.';
    else if (refused) endText = 'Nothing was sent to the GPU. A smaller table, or the code that cuts, is needed.';
    else if (!inTime) endText = 'The result is thrown away and an error is shown. NEXUS does not try the same job again by itself.';
    else endText = `${count(jobs, 'job was', 'jobs were')} sent one after the other, and none was larger than the limit. The result is complete.`;

    let sizeState = 'ok';
    if (!runs) sizeState = 'bad';
    else if (jobs > 1) sizeState = 'warn';

    const timeRows = [
      ['One job takes (you set it)', `${n(p.ms)} ms`, runs && !inTime ? 'bad' : undefined],
      ['NEXUS waits at most', `${n(WAIT_MS)} ms`],
      ['Windows display limit', `${n(WINDOWS_MS)} ms by default`],
    ];
    if (cuts) timeRows.push(['The very first job', `up to ${PREPARE_S} s, to prepare`]);

    return {
      metric: { label: 'Largest GPU job', value: largest, unit: 'mult-adds', limit: MAX_JOB },
      steps: [
        {
          title: 'Ask before any GPU work',
          text: yes
            ? 'A person pressed the button and agreed, or typed the command. Only then may a job go to the GPU, because it may also draw the screen.'
            : 'Nobody agreed, so the request is refused before any work is prepared for the GPU.',
          node: 0,
          state: yes ? 'ok' : 'bad',
          kv: [['A person said yes', yes ? 'yes' : 'no', yes ? 'good' : 'bad']],
        },
        {
          title: 'Wait until no other job is running',
          text: runs
            ? 'There is one lock for the whole program. A second job waits until the first has given back its result, so jobs never pile up on the GPU.'
            : 'There is one lock for the whole program, so only one job can run at a time. Here no job gets that far.',
          node: 1,
          state: yes ? 'ok' : 'bad',
          kv: [['Jobs at the same time', 'at most 1'], ['Jobs for this table', n(jobs), jobs > 0 ? 'good' : 'warn']],
        },
        {
          title: 'Check the size of the job',
          text: sizeText,
          node: 2,
          state: sizeState,
          kv: [
            ['Work for the whole table', n(work), tooBig ? 'warn' : 'good'],
            ['Limit for one job', n(MAX_JOB)],
            ['Rows in one job', runs ? n(rowsInJob) : 'none'],
            ['Largest job', runs ? n(largest) : 'none', runs ? 'good' : 'bad'],
          ],
          meter: {
            title: 'Whole table and one job',
            total: Math.max(MAX_JOB, work),
            parts: [{ value: largest, cls: 'ok' }, { value: work - largest, cls: runs ? 'dim' : 'over' }],
            marks: [{ value: MAX_JOB }],
            left: runs ? `One job ${n(largest)}` : 'No job',
            right: `Limit ${n(MAX_JOB)}`,
          },
        },
        {
          title: 'Wait only for a limited time',
          text: timeText,
          node: 3,
          state: done ? 'ok' : 'bad',
          kv: timeRows,
          meter: {
            title: 'Time of one job in ms',
            total: Math.max(WINDOWS_MS, p.ms),
            parts: [{ value: runs ? p.ms : 0, cls: inTime ? 'ok' : 'over' }],
            marks: [{ value: WAIT_MS }, { value: WINDOWS_MS }],
            left: runs ? `One job ${n(p.ms)} ms` : 'No job',
            right: `Limits ${n(WAIT_MS)} and ${n(WINDOWS_MS)} ms`,
          },
        },
        {
          title: 'Use the result or stop safely',
          text: endText,
          node: 3,
          state: done ? 'ok' : 'bad',
          kv: [
            ['Jobs sent', done ? n(jobs) : (runs ? 'stopped at the first slow one' : 'none'), done ? 'good' : 'bad'],
            ['Result', done ? 'complete' : 'none', done ? 'good' : 'bad'],
          ],
        },
      ],
    };
  },

  // Worked by hand from check_submission, CubeclQ8::matvec and wait_for_map.
  // 1. 151,936 × 896 = 136,134,656, under 268,435,456: one job.
  // 2. 151,936 × 8,192 = 1,244,659,712, over the limit. The built-in code refuses: 0.
  // 3. The same table with cutting: 268,435,456 ÷ 8,192 = 32,768 rows in one job. 151,936 ÷ 32,768 = 4.6, so 5 jobs. The
  //    largest is 32,768 × 8,192 = 268,435,456.
  // 4. 131,072 × 2,048 = 268,435,456 is exactly the limit and allowed. With 64 rows more it is 268,566,528: refused.
  // 5. 1,500 ms is still in time, 1,510 ms is not. The size of the job stays the same.
  // 6. Without a yes nothing is sent: 0.
  checks: [
    { params: { rows: 151936, cols: 896, ms: 50 }, mode: 'built-in', metric: 136134656, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 151936, cols: 8192, ms: 50 }, mode: 'built-in', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { rows: 151936, cols: 8192, ms: 50 }, mode: 'cutting', metric: 268435456, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { rows: 131072, cols: 2048, ms: 50 }, mode: 'built-in', metric: 268435456, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 131136, cols: 2048, ms: 50 }, mode: 'built-in', metric: 0 },
    { params: { rows: 151936, cols: 896, ms: 1500 }, mode: 'built-in', metric: 136134656, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { rows: 151936, cols: 896, ms: 1510 }, mode: 'built-in', metric: 136134656, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { rows: 151936, cols: 896, ms: 50 }, mode: 'no-yes', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
  ],
};
