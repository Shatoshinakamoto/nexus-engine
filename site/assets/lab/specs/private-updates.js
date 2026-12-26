/**
 * File: site/assets/lab/specs/private-updates.js
 * Purpose: Visual Lab spec for private training of an update (differential privacy, DP). It follows `step_dp` in
 *          crates/nexus-runtime/src/lora_train.rs (cut every row's update, add noise to the sum), `rdp_step` and
 *          `epsilon` in crates/nexus-runtime/src/dp.rs (the count called epsilon), and `check` and `Booking` in
 *          crates/nexus-runtime/src/dp_ledger.rs (one budget for all runs on the same data, written down before the
 *          first step).
 * Inputs:  slider values (noise setting, number of runs, size of one row's update) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); fixed loops: 255 orders
 *           of at most 257 terms, and 13 search steps for the runs that fit (CWE-400). No random numbers: the lab
 *           shows how large the noise is, it does not draw any.
 * Source of every constant: `ORDERS` = 2 to 256 in dp.rs; `DEFAULT_MAX_EPSILON` = 8.0 and `MAX_LEDGER_RUNS` = 4096 in
 *          dp_ledger.rs; the defaults of `nexus-runtime train-lora` in crates/nexus-runtime/src/main.rs: `dp_clip`
 *          1.0, `dp_delta` 1e-5, `steps` 100 and `batch` 4. `DpParams` allows a noise setting from 0.3 to 20.
 * Made up for this lab: the three data sizes (100, 400 and 4,000 rows), the size of one row's update, and that every
 *          run on the data uses the same settings and was finished (a run that stops
 *          early counts with the steps it started; a run that is killed counts with all its steps).
 * What is left out: how the noise is drawn, how much worse the model learns with noise, and budgets of other data.
 */

/** Size limit for the update of one row: `--dp-clip`. */
const CLIP = 1;
/** Small allowance of the promise: `--dp-delta`. */
const DELTA = 1e-5;
/** Budget for all runs on the same data: `DEFAULT_MAX_EPSILON`. */
const BUDGET = 8;
/** Runs recorded for one data file at most: `MAX_LEDGER_RUNS`. */
const MAX_RUNS = 4096;
/** Training steps in one run: `--steps`. */
const STEPS = 100;
/** Rows used in one step on average: `--batch`. */
const BATCH = 4;
/** Highest order: the end of `ORDERS` (the first one is 2). */
const MAX_ORDER = 256;
/** Example data sizes in rows, by case. */
const ROWS = { medium: 400, small: 100, large: 4000 };

/** LN_FACT[k] = ln(k!), used for `log_comb`. */
const LN_FACT = [0];
for (let k = 1; k <= MAX_ORDER; k++) LN_FACT.push(LN_FACT[k - 1] + Math.log(k));

/** 12345 -> "12,345", without the reader's own number format, so every reader sees the same text. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** Fixed decimals with grouped thousands. */
const dec = (v, d = 2) => {
  const [whole, rest] = v.toFixed(d).split('.');
  return rest ? `${n(whole)}.${rest}` : n(whole);
};
/** "1 run" or "3 runs". */
const count = (v, one, many) => `${n(v)} ${v === 1 ? one : many}`;

/** `log_add`: ln(e^a + e^b) without leaving the range of numbers. */
function logAdd(a, b) {
  const lo = Math.min(a, b);
  const hi = Math.max(a, b);
  return lo === -Infinity ? hi : Math.log1p(Math.exp(lo - hi)) + hi;
}

/** `rdp_step`: the loss of one training step at one order, for sampling rate q and noise setting sigma. */
function rdpStep(q, sigma, order) {
  if (q >= 1) return order / (2 * sigma * sigma);
  const lq = Math.log(q);
  const l1q = Math.log1p(-q);
  let sum = -Infinity;
  for (let i = 0; i <= order; i++) {
    const comb = LN_FACT[order] - LN_FACT[i] - LN_FACT[order - i];
    sum = logAdd(sum, comb + i * lq + (order - i) * l1q + (i * i - i) / (2 * sigma * sigma));
  }
  return sum / (order - 1);
}

/** `epsilon`: turns the loss of all steps into one number and takes the smallest over all orders. */
function epsilon(perStep, steps) {
  let best = Infinity;
  for (let a = 2; a <= MAX_ORDER; a++) {
    const r = perStep[a] * steps;
    const eps = r < 0 || DELTA * DELTA + Math.expm1(-r) > 0
      ? 0
      : r + Math.log1p(-1 / a) - Math.log(DELTA * a) / (a - 1);
    best = Math.min(best, eps);
  }
  return Math.max(0, best);
}

export default {
  id: 'private-updates',
  title: 'Limits and noise that protect each row of training data',
  summary: 'An update that you share can give away something about the data it was trained on. With private training, the effect of each row is cut to a limit and random noise is added. A count called epsilon shows how much the update can still reveal about one row. A budget stops further runs on the same data.',
  status: 'opt-in',
  statusNote: 'Off by default. nexus-runtime train-lora uses it when --dp-noise is given. Defaults then: --dp-clip 1.0, --dp-delta 1e-5, --dp-max-epsilon 8.0.',
  sources: [
    { path: 'crates/nexus-runtime/src/dp.rs', symbols: ['clip_factor', 'rdp_step', 'epsilon', 'epsilon_composed', 'ORDERS', 'DpParams', 'noise_multiplier'] },
    { path: 'crates/nexus-runtime/src/dp_ledger.rs', symbols: ['check', 'Booking', 'DEFAULT_MAX_EPSILON', 'MAX_LEDGER_RUNS'] },
    { path: 'crates/nexus-runtime/src/lora_train.rs', symbols: ['step_dp', 'add_clipped', 'LoraDp', 'sample', 'expected'] },
    { path: 'crates/nexus-runtime/src/main.rs', symbols: ['dp_noise', 'dp_clip', 'dp_delta', 'dp_max_epsilon', 'dp_ledger'] },
  ],
  formula: 'cut = update × min(1, limit ÷ size);  noise = noise setting × limit;  epsilon = smallest over a = 2 to 256 of r + ln(1 − 1/a) − ln(delta × a) ÷ (a − 1), where r = loss of all steps at a',
  archetype: 'journal',
  nodes: ['Rows are picked', 'Cut to the limit', 'Noise is added', 'Epsilon is counted', 'Start or refuse'],
  controls: [
    { id: 'noise', label: 'Noise setting', min: 0.5, max: 5, step: 0.1, value: 1, unit: '' },
    { id: 'runs', label: 'Runs on the same data', min: 1, max: 200, step: 1, value: 1, unit: 'runs' },
    { id: 'size', label: "Size of one row's update", min: 0, max: 10, step: 0.1, value: 3, unit: '' },
  ],
  modes: [
    { id: 'medium', label: 'Data with 400 rows' },
    { id: 'small', label: 'Data with 100 rows' },
    { id: 'large', label: 'Data with 4,000 rows' },
  ],

  /**
   * @param {{noise:number, runs:number, size:number}} p Clean slider values. `runs` counts this run too.
   * @param {string} mode One of 'medium', 'small' or 'large': how many rows the training data has.
   */
  model(p, mode) {
    const rows = ROWS[mode] ?? ROWS.medium;
    // LoraDp::new: q = min(1, batch / rows)
    const q = Math.min(1, BATCH / rows);

    // clip_factor and add_clipped: scale down only when the size is over the limit.
    const factor = p.size > CLIP ? CLIP / p.size : 1;
    const after = p.size * factor;
    const isCut = factor < 1;

    const perStep = [];
    for (let a = 2; a <= MAX_ORDER; a++) perStep[a] = rdpStep(q, p.noise, a);
    const one = epsilon(perStep, STEPS);
    // check: the losses of the earlier runs and of this one are added up first, then turned into one epsilon.
    const total = epsilon(perStep, STEPS * p.runs);
    const spent = p.runs > 1 ? epsilon(perStep, STEPS * (p.runs - 1)) : 0;
    // How many runs with these settings pass the check. More runs never give a smaller epsilon, so halving works.
    let fit = 0;
    let none = MAX_RUNS + 1;
    while (none - fit > 1) {
      const mid = Math.floor((fit + none) / 2);
      if (epsilon(perStep, STEPS * mid) <= BUDGET) fit = mid;
      else none = mid;
    }
    // check refuses when total > max_epsilon.
    const allowed = total <= BUDGET;
    const isLast = allowed && fit === p.runs;
    const state = !allowed ? 'bad' : (isLast ? 'warn' : 'ok');

    let endText;
    if (!allowed) endText = `The total is over the budget, so the run is refused before any training. ${fit === 0 ? 'Not even one run with these settings fits.' : `Only the first ${count(fit, 'run', 'runs')} would have been allowed.`} New data, more noise or fewer steps would help.`;
    else if (isLast) endText = 'The run may start, but it uses up the budget: one more run like it would be refused. It is written to the ledger before its first step, so it also counts when it fails. The number is about one row. A person with many rows is protected less.';
    else endText = 'The run may start. It is written to the ledger before its first step, so it also counts when it fails. The number is about one row. It is not proof: others see the number you signed, but cannot check how you trained.';

    return {
      metric: { label: 'Budget used (epsilon)', value: total, unit: '', limit: BUDGET },
      steps: [
        {
          title: 'Rows are picked by chance',
          text: `In each step every row takes part with a chance of ${BATCH} in ${n(rows)}. The less often a row is used, the less the update can tell about it.`,
          node: 0,
          state: 'ok',
          kv: [
            ['Rows in the data', n(rows)],
            ['Rows in a step, on average', String(BATCH)],
            ['Steps in a run', String(STEPS)],
            ['Chance of a row in a step', `${dec(q * 100, 1)}%`, 'hot'],
          ],
        },
        {
          title: "Each row's update is cut to the limit",
          text: isCut
            ? 'The update of this row is longer than the limit. All its numbers are scaled down together until its size is the limit, so one unusual row cannot count for more than that.'
            : 'The update of this row is not longer than the limit, so it is used as it is.',
          node: 1,
          state: isCut ? 'warn' : 'ok',
          kv: [
            ['Size before', dec(p.size, 1)],
            ['Limit', dec(CLIP, 1)],
            ['Multiplied by', dec(factor, 3), isCut ? 'warn' : 'good'],
            ['Size after', dec(after, 1), 'hot'],
          ],
          meter: {
            title: "Size of the row's update",
            total: Math.max(p.size, CLIP),
            parts: [{ value: after, cls: 'ok' }, { value: p.size - after, cls: 'over' }],
            marks: [{ value: CLIP }],
            left: `Used ${dec(after, 1)}`,
            right: `Cut off ${dec(p.size - after, 1)}`,
          },
        },
        {
          title: 'Noise is added to the sum',
          text: `The cut updates of the step are added up. Every number of the sum gets its own random number, with a typical size of noise setting × limit. Then the sum is divided by ${BATCH}, the average number of rows.`,
          node: 2,
          state: 'ok',
          kv: [
            ['Typical noise on each number', dec(p.noise * CLIP, 1), 'hot'],
            ['Most that one row can add', dec(CLIP, 1)],
            ['Noise after dividing', dec((p.noise * CLIP) / BATCH, 3)],
          ],
        },
        {
          title: 'Epsilon is counted before the run',
          text: 'Epsilon limits how much the update can tell about whether one row was in the data. Smaller is more private. A small allowance of 1 in 100,000 (delta) remains. Runs on the same data add up, also after you rename the file.',
          node: 3,
          state,
          kv: [
            ['This run alone', dec(one)],
            ['Earlier runs', p.runs > 1 ? `${n(p.runs - 1)}, epsilon ${dec(spent)}` : 'none'],
            ['All runs together', dec(total), allowed ? 'good' : 'bad'],
          ],
          meter: {
            title: 'Budget for this data',
            total: Math.max(BUDGET, total),
            parts: [{ value: Math.min(total, BUDGET), cls: allowed ? 'ok' : 'warn' }, { value: Math.max(0, total - BUDGET), cls: 'over' }],
            marks: [{ value: BUDGET }],
            left: `Epsilon ${dec(total)}`,
            right: `Budget ${dec(BUDGET, 1)}`,
          },
        },
        {
          title: allowed ? 'The run may start' : 'The run is refused',
          text: endText,
          node: 4,
          state,
          kv: [
            ['Decision', allowed ? 'start' : 'refuse', allowed ? 'good' : 'bad'],
            ['Runs like this that fit', fit === MAX_RUNS ? `${n(MAX_RUNS)}, the most that is recorded` : n(fit), 'hot'],
          ],
        },
      ],
    };
  },

  // Worked by hand from clip_factor, rdp_step, epsilon and check. The best order is named in each case.
  // 1. 4,000 rows: q = 0.001, noise 0.5, so 1 ÷ (2 × 0.5²) = 2. Order 4: 0.999⁴ + 4 × 0.001 × 0.999³ = 0.999994008;
  //    6 × 0.001² × 0.999² × e⁴ = 0.000326934; 4 × 0.001³ × 0.999 × e¹² = 0.000650368; 0.001⁴ × e²⁴ = 0.026489122.
  //    Sum 1.027460432, ln = 0.027090165, ÷ 3 = 0.009030055, × 100 steps = 0.9030055. Epsilon: 0.9030055 + ln(3/4)
  //    − ln(0.00004) ÷ 3 = 0.9030055 − 0.2876821 + 3.3755437 = 3.990867. Under 8. A size of 0.8 is not cut.
  // 2. 100 rows: q = 0.04, noise 0.5. Order 2: 0.96² + 2 × 0.04 × 0.96 + 0.04² × e⁴ = 1.0857570, ln = 0.0822775,
  //    × 100 = 8.227747. Epsilon: 8.227747 − 0.693147 − ln(0.00002) = 8.227747 − 0.693147 + 10.819778 = 18.354378.
  //    Over 8: refused. (Order 3 gives far more: its sum is 11.66, ln ÷ 2 × 100 = 122.8.)
  // 3. 400 rows: q = 0.01, noise 0.5. Order 2: 0.99² + 2 × 0.01 × 0.99 + 0.01² × e⁴ = 1.005359815, ln = 0.005345502,
  //    × 100 = 0.5345502. Epsilon: 0.5345502 − 0.693147 + 10.819778 = 10.661181. Over 8: refused.
  // 4. 400 rows, noise 1.1, 10 runs = 1000 steps: the reference value 1.7252908180449444 that dp.rs tests against.
  checks: [
    { params: { noise: 0.5, runs: 1, size: 0.8 }, mode: 'large', metric: 3.990867, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { noise: 0.5, runs: 1, size: 3 }, mode: 'small', metric: 18.354378, states: ['ok', 'warn', 'ok', 'bad', 'bad'] },
    { params: { noise: 0.5, runs: 1, size: 1 }, mode: 'medium', metric: 10.661181, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { noise: 1.1, runs: 10, size: 3 }, mode: 'medium', metric: 1.7252908, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
  ],
};
