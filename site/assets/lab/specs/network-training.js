/**
 * File: site/assets/lab/specs/network-training.js
 * Purpose: Visual Lab spec for combining training updates from several people so that a few bad ones have little
 *          effect. It works out the change of two weights with the steps of `aggregate` in
 *          crates/nexus-runtime/src/aggregate.rs: shorten long updates to the middle size, drop the extremes
 *          (always at least one at each end, see `trim_count`), average the rest. For very large weight tables it follows `factored_target` in the same file.
 * Inputs:  slider values (what a bad update asks for, honest updates, bad updates) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); loops run over 8
 *           updates at most (CWE-400).
 * Source of every constant: `min_updates` = 3 in `Params` (aggregate.rs) and in `AggregateSettings`
 *          (crates/nexus-runtime/src/aggregate_job.rs); the share to drop `trim` = 0.2 there and `d_trim` = 200
 *          thousandths in crates/nexus-runtime/src/network_training.rs; `DEFAULT_MAX_DENSE_PER_TARGET` = 16 × 1024 ×
 *          1024 numbers in aggregate.rs; `DEFAULT_MAX_REL_NORM` = 0.05 in crates/nexus-runtime/src/nxu.rs.
 * Made up for this lab: the numbers of the honest updates (HONEST below), and that all bad updates ask for the same
 *          change on both weights.
 * What is left out: the check of the signature and of the size limit (the example starts after it), a trusted
 *          update of your own that can weigh the others (`reference`), the Multi-Krum setting, and the last step that
 *          stores the result in a compact form. The way for very large tables is also taken when all tables of a
 *          round together are too large to be written out in full.
 */

/** Updates needed before anything is combined: `min_updates`. */
const MIN_UPDATES = 3;
/** Share dropped at each end, in thousandths: `trim_milli`. */
const TRIM_MILLI = 200;
/** Example only: the change that each honest update asks for, on two weights. */
const HONEST = [[1.0, 0.4], [1.2, 0.5], [0.9, 0.3], [1.1, 0.6], [0.8, 0.2]];

/** Fixed decimals with a real minus sign, and no "-0.00". */
const dec = (v, d = 2) => {
  const t = Math.abs(v).toFixed(d);
  return v < 0 && Number(t) !== 0 ? `−${t}` : t;
};
/** "(1.00, 0.40)" */
const pair = (w) => `(${dec(w[0])}, ${dec(w[1])})`;
/** "1 bad update" or "2 bad updates". */
const count = (v, one, many) => `${v} ${v === 1 ? one : many}`;
/** Size of an update: the square root of the sum of squares (`frob`). */
const size = (w) => Math.sqrt(w[0] * w[0] + w[1] * w[1]);

/** `trimmed` without its cut: the mean of the listed values, summed as f64 and stored as f32. */
function mean32(values) {
  let s = 0;
  for (const v of values) s += v;
  return Math.fround(s / values.length);
}

/** `trim_count` for 3 or more updates: 0.2 × n, rounded down, but at least 1. A round has 3 updates or more. */
const trimCount = (count) => Math.max(1, Math.floor((count * TRIM_MILLI) / 1000));

/**
 * `coordinatewise` with `trimmed`: sort the values of one weight, leave out k at each end, average the rest.
 * @returns {{value:number, kept:boolean[]}} kept[i] tells whether update i takes part for this weight.
 */
function trimmed(values, k) {
  const order = values.map((_, i) => i).sort((a, b) => values[a] - values[b] || a - b);
  const keep = order.slice(k, order.length - k);
  const kept = values.map((_, i) => keep.includes(i));
  return { value: mean32(keep.map((i) => values[i])), kept };
}

/** `wmedian` with equal weights: the middle value, or the mean of the two middle values. */
function median(values) {
  const order = values.map((_, i) => i).sort((a, b) => values[a] - values[b] || a - b);
  const m = order.length;
  const keep = m % 2 ? [order[(m - 1) / 2]] : [order[m / 2 - 1], order[m / 2]];
  return { value: mean32(keep.map((i) => values[i])), kept: values.map((_, i) => keep.includes(i)) };
}

/**
 * `factored_target`: gives every update a score (its squared distances to its nearest neighbours) and leaves out the
 * f updates with the highest score, with f = the smaller of n × 0.2 and (n − 3) ÷ 2, both rounded down but at least 1.
 * @returns {{scores:number[], used:boolean[], f:number}}
 */
function farthest(updates) {
  const m = updates.length;
  const f = Math.min(trimCount(m), Math.max(1, Math.floor((m - 3) / 2)));
  const scores = updates.map((x, i) => {
    const d = updates.filter((_, j) => j !== i).map((y) => (x[0] - y[0]) ** 2 + (x[1] - y[1]) ** 2);
    d.sort((a, b) => a - b);
    return d.slice(0, Math.max(1, m - f - 2)).reduce((s, v) => s + v, 0);
  });
  const order = scores.map((_, i) => i).sort((a, b) => scores[a] - scores[b] || a - b);
  const chosen = order.slice(0, m - f);
  return { scores, used: updates.map((_, i) => chosen.includes(i)), f };
}

export default {
  id: 'network-training',
  title: 'Combining shared training updates when some are bad',
  summary: 'Several people train the same model and share small updates. A plain average lets one bad update pull the result far away. NEXUS first shortens long updates, then drops the extremes, then averages the rest. The example shows the change of two weights and how far bad updates still get.',
  status: 'opt-in',
  statusNote: 'Off by default. nexus-runtime update aggregate combines the update files in a folder that you choose. Rounds from the peer swarm need nexus-runtime network-training enable and the swarm switch share_nxu.',
  sources: [
    { path: 'crates/nexus-runtime/src/aggregate.rs', symbols: ['aggregate', 'trimmed', 'trim_count', 'wmedian', 'factored_target', 'min_updates', 'trim_milli', 'DEFAULT_MAX_DENSE_PER_TARGET'] },
    { path: 'crates/nexus-runtime/src/aggregate_job.rs', symbols: ['AggregateSettings', 'combine_updates', 'trim', 'min_updates'] },
    { path: 'crates/nexus-runtime/src/network_training.rs', symbols: ['aggregate_settings', 'd_method', 'd_trim', 'd_min'] },
    { path: 'crates/nexus-runtime/src/nxu.rs', symbols: ['DEFAULT_MAX_REL_NORM', 'verified_factors'] },
  ],
  formula: 'longer than the middle size: update × middle size ÷ its size;  then for each weight: drop the lowest and highest floor(0.2 × updates) values, at least 1 at each end, and average the rest',
  archetype: 'shield',
  nodes: ['Updates come in', 'Shorten long ones', 'Drop the extremes', 'The combined change'],
  controls: [
    { id: 'ask', label: 'What a bad update asks for', min: -20, max: 20, step: 0.5, value: -10, unit: '' },
    { id: 'honest', label: 'Honest updates', min: 1, max: 5, step: 1, value: 4, unit: 'updates' },
    { id: 'bad', label: 'Bad updates', min: 0, max: 3, step: 1, value: 1, unit: 'updates' },
  ],
  modes: [
    { id: 'trimmed', label: 'Trimmed mean (default)' },
    { id: 'large', label: 'Same, very large table' },
    { id: 'median', label: 'Median' },
  ],

  /**
   * @param {{ask:number, honest:number, bad:number}} p Clean slider values. `ask` is the change of both weights in
   *        every bad update.
   * @param {string} mode 'trimmed' (the default method), 'large' (the default method on a table so large that whole
   *        updates are compared) or 'median'.
   */
  model(p, mode) {
    const total = p.honest + p.bad;
    const sent = [
      ...HONEST.slice(0, p.honest),
      ...Array.from({ length: p.bad }, () => [p.ask, p.ask]),
    ].map((w) => [Math.fround(w[0]), Math.fround(w[1])]);
    const name = (i) => (i < p.honest ? `Honest ${i + 1}` : `Bad ${i - p.honest + 1}`);
    // The yardstick of this lab, not a step of the program: the plain average of the honest updates.
    const goal = [0, 1].map((c) => sent.slice(0, p.honest).reduce((s, w) => s + w[c], 0) / p.honest);
    const plain = [0, 1].map((c) => sent.reduce((s, w) => s + w[c], 0) / total);
    const off = (w) => size([w[0] - goal[0], w[1] - goal[1]]);

    const first = {
      title: 'Signed updates come in',
      text: 'Every update is signed. For each signing key only the newest one counts, so one key has one vote. An update that would change a weight table by more than 5% of its size (the default limit) is refused before this point.',
      node: 0,
      state: total < MIN_UPDATES ? 'bad' : 'ok',
      kv: [
        ['Updates for this table', count(total, 'update', 'updates')],
        ['Needed', `${MIN_UPDATES} updates`, total < MIN_UPDATES ? 'bad' : 'good'],
        ['Honest average', pair(goal)],
        ['Plain average of all', pair(plain), p.bad > 0 ? 'warn' : 'good'],
      ],
    };

    // aggregate: members.len() < need -> the table is skipped, and with no table left the whole round is refused.
    if (total < MIN_UPDATES) {
      return {
        metric: { label: 'Distance from honest average', value: size(goal) },
        steps: [first, {
          title: 'Nothing is combined',
          text: 'With fewer than 3 updates nobody can tell which one is wrong. The round is refused and the model stays as it is, so the honest change is missing too.',
          node: 3,
          state: 'bad',
          kv: [['Combined change', 'none', 'bad'], ['Distance from honest average', dec(size(goal), 3)]],
        }],
      };
    }

    // Step 3 of aggregate: norms sorted, med = norms[n / 2] (the upper middle one for an even number of updates).
    const sizes = sent.map(size);
    const limit = [...sizes].sort((a, b) => a - b)[Math.floor(total / 2)];
    const isLong = sizes.map((s) => s > limit && s > 0);
    // The dense path scales with an f32 factor, the factored path with an f64 factor.
    const cut = sent.map((w, i) => {
      if (!isLong[i]) return w;
      const f = limit / sizes[i];
      return mode === 'large' ? [w[0] * f, w[1] * f] : w.map((x) => Math.fround(x * Math.fround(f)));
    });
    // The limit protects only while it comes from an honest update.
    const limitIsBad = limit > Math.max(...sizes.slice(0, p.honest));
    // From half on, the bad updates can decide the middle size, also when they ask for little here.
    const halfBad = 2 * p.bad >= total;

    // Steps 4 and 5: choose what takes part, and combine.
    let result;
    let used;
    let dropped;
    let table;
    let dropText;
    if (mode === 'large') {
      const k = farthest(cut);
      used = k.used;
      dropped = k.f;
      const rest = cut.filter((_, i) => used[i]);
      result = [0, 1].map((c) => Math.fround(rest.reduce((s, w) => s + w[c], 0) / rest.length));
      table = {
        title: 'Distance to its neighbours',
        head: ['Update', 'Score', 'Result'],
        rows: cut.map((_, i) => ({ cells: [name(i), dec(k.scores[i], 3), used[i] ? 'used' : 'dropped'], cls: used[i] ? (i < p.honest ? '' : 'warn') : 'dim' })),
      };
      dropText = 'Above 16,777,216 numbers (table size × updates), whole updates are compared. The score is the squared distance to the nearest others. The highest ones are dropped: 0.2 × updates, rounded down, but at least 1.';
    } else {
      const k = trimCount(total);
      const share = Math.floor((total * TRIM_MILLI) / 1000);
      const cols = [0, 1].map((c) => {
        const values = cut.map((w) => w[c]);
        return mode === 'median' ? median(values) : trimmed(values, k);
      });
      used = cut.map((_, i) => cols[0].kept[i] || cols[1].kept[i]);
      dropped = mode === 'median' ? Math.floor((total - 1) / 2) : k;
      result = [cols[0].value, cols[1].value];
      const mark = (i, c) => `${dec(cut[i][c])} ${cols[c].kept[i] ? 'used' : 'dropped'}`;
      table = {
        title: 'Values for each weight',
        head: ['Update', 'Weight 1', 'Weight 2'],
        rows: cut.map((_, i) => ({ cells: [name(i), mark(i, 0), mark(i, 1)], cls: used[i] ? (i < p.honest ? '' : 'warn') : 'dim' })),
      };
      dropText = mode === 'median'
        ? 'For each weight the values are sorted and only the one in the middle is used. With an even number of updates it is the average of the two in the middle.'
        : `For each weight the values are sorted. ${share === 0 ? `0.2 × ${total}, rounded down, is 0, but at least 1 value is always dropped at each end.` : `0.2 × ${total}, rounded down, is ${dropped}: ${dropped} value is dropped at each end.`}`;
    }

    const stay = used.filter((u, i) => u && i >= p.honest).length;
    // The median holds as long as the bad values cannot reach the middle: at most (n - 1) / 2 of them.
    const holds = mode === 'median' ? p.bad <= dropped : stay === 0;
    const state = holds ? 'ok' : (limitIsBad ? 'bad' : 'warn');
    const distance = off(result);

    let endText;
    if (p.bad === 0) endText = 'No bad update came in. The result is close to the plain average, but not equal to it, because long updates were shortened and extremes may have been dropped.';
    else if (holds && mode === 'median') endText = 'Fewer than half of the updates are bad, so the middle value lies between honest values, however large the bad ones are.';
    else if (holds) endText = 'All bad updates were dropped. The result is made of honest updates only.';
    else if (limitIsBad) endText = 'Half or more of the updates are bad. Then the middle size is a bad one and too few extremes are dropped. No rule of this kind can help against that.';
    else if (halfBad) endText = 'Half or more of the updates are bad, and they take part. Here they are no larger than the honest ones. Larger bad numbers would raise the middle size and pull the result further.';
    else endText = `${count(stay, 'bad update still takes part', 'bad updates still take part')}. The pull is limited: however large its numbers are, no update counts with more than the middle size. That size is not above the largest honest one.`;

    return {
      metric: { label: 'Distance from honest average', value: distance },
      steps: [
        first,
        {
          title: 'Long updates are shortened',
          text: limitIsBad
            ? 'The middle size is the size of a bad update here, because half or more of the updates are bad. So the bad ones are not shortened.'
            : 'The size of an update is the square root of the sum of its squared numbers. The sizes are sorted, and the one in the middle is the limit. Longer updates are scaled down to it and keep their direction.',
          node: 1,
          state: limitIsBad ? 'bad' : 'ok',
          kv: [['Middle size', dec(limit, 3), limitIsBad ? 'bad' : 'hot'], ['Shortened', count(isLong.filter(Boolean).length, 'update', 'updates')]],
          table: {
            title: 'Change of the two weights',
            head: ['Update', 'Sent', 'Size', 'Counts as'],
            rows: sent.map((w, i) => ({ cells: [name(i), pair(w), dec(sizes[i], 3), pair(cut[i])], cls: i < p.honest ? '' : 'warn' })),
          },
        },
        {
          title: mode === 'median' ? 'Only the middle value is used' : 'The extremes are dropped',
          text: dropText,
          node: 2,
          state,
          kv: [
            [mode === 'large' ? 'Dropped updates' : 'Dropped at each end', String(dropped)],
            ['Bad updates that take part', String(stay), stay > 0 ? 'warn' : 'good'],
          ],
          table,
        },
        {
          title: 'The combined change',
          text: endText,
          node: 3,
          state,
          kv: [
            ['Combined change', pair(result), 'hot'],
            ['Honest average', pair(goal)],
            ['Distance from it', dec(distance, 3), state === 'ok' ? 'good' : state],
            ['Plain average: distance', dec(off(plain), 3), p.bad > 0 ? 'warn' : 'good'],
          ],
        },
      ],
    };
  },

  // Worked by hand from aggregate, trim_count, trimmed, wmedian and factored_target.
  // 1. Trimmed mean, 4 honest and 1 bad (−10, −10). Sizes: 1.077033, 1.3, 0.948683, 1.252996 and 14.142136. The
  //    middle one is 1.252996. The second honest update becomes × 0.963843 = (1.156612, 0.481922), the bad one
  //    (−0.886002, −0.886002). floor(0.2 × 5) = 1 value is dropped at each end. Weight 1: (0.9 + 1.0 + 1.1) ÷ 3 = 1.0.
  //    Weight 2: (0.3 + 0.4 + 0.481922) ÷ 3 = 0.393974. Honest average (1.05, 0.45).
  //    Distance: √(0.05² + 0.056026²) = 0.075093. The bad update is gone from both weights.
  // 2. The same on a very large table: f = min(floor(0.2 × 5), floor((5 − 3) ÷ 2)) = 1. The bad update is farthest
  //    away and is dropped. Weight 1: (1.0 + 1.156612 + 0.9 + 1.1) ÷ 4 = 1.039153. Weight 2: (0.4 + 0.481922 + 0.3 +
  //    0.6) ÷ 4 = 0.4454805. Distance: √(0.010847² + 0.0045195²) = 0.011751.
  // 3. Trimmed mean, 2 honest and 3 bad. The middle size is 14.142136, so nothing is shortened. One value is dropped
  //    at each end. Weight 1: (−10 − 10 + 1) ÷ 3 = −6.333333. Weight 2: (−10 − 10 + 0.4) ÷ 3 = −6.533333. Honest
  //    average (1.1, 0.45). Distance: √(7.433333² + 6.983333²) = 10.199088. The bad ones win.
  // 4. Median, 3 honest and none bad. The middle size is 1.077033, so the second one becomes × 0.828487 =
  //    (0.994184, 0.414243). Middle values: 0.994184 and 0.4. Honest average (1.033333, 0.4). Distance: 0.039149.
  // 5. 1 honest and 1 bad are 2 updates, fewer than 3. Nothing is combined, so the honest change (1.0, 0.4) is
  //    missing: √(1 + 0.16) = 1.077033.
  // 6. Trimmed mean, 3 honest and 1 bad: 4 updates. Sizes: 1.077033, 1.3, 0.948683 and 14.142136. The upper middle one
  //    is 1.3, so the bad update becomes (−0.919239, −0.919239). floor(0.2 × 4) = 0, but at least 1 value is dropped at
  //    each end. Weight 1: (0.9 + 1.0) ÷ 2 = 0.95. Weight 2: (0.3 + 0.4) ÷ 2 = 0.35. Honest average (1.033333, 0.4).
  //    Distance: √(0.083333² + 0.05²) = 0.097183. The bad update is gone from both weights.
  checks: [
    { params: { ask: -10, honest: 4, bad: 1 }, mode: 'trimmed', metric: 0.075093, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { ask: -10, honest: 4, bad: 1 }, mode: 'large', metric: 0.011751, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { ask: -10, honest: 2, bad: 3 }, mode: 'trimmed', metric: 10.199088, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { ask: -10, honest: 3, bad: 0 }, mode: 'median', metric: 0.039149, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { ask: -10, honest: 1, bad: 1 }, mode: 'trimmed', metric: 1.077033, states: ['bad', 'bad'] },
    { params: { ask: -10, honest: 3, bad: 1 }, mode: 'trimmed', metric: 0.097183, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
