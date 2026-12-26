/**
 * File: site/assets/lab/specs/model-fusion.js
 * Purpose: Visual Lab spec for mixing two models into one. It runs the four mixing rules of
 *          crates/nexus-runtime/src/merge_native.rs (`linear`, `slerp`, `ties`, `dare`) on one small table of eight
 *          weights, and then the likeness check that a fuse job makes in crates/nexus-runtime/src/native_work.rs.
 * Inputs:  slider values (share of model B, share of changes that TIES keeps, chance that DARE drops a change) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); loops run over 8
 *           weights (CWE-400). No random numbers are drawn: the draws of DARE are the fixed list DRAWS below.
 * Source of every constant: `MERGE_MIN_MEAN_COSINE` = 0.90 and the defaults 0.5 (share), 0.5 (density) and 0.3 (drop)
 *          in crates/nexus-runtime/src/native_work.rs; 0.9995 (`slerp`: almost the same direction) in
 *          merge_native.rs; `MAX_FUSE_MODELS` = 8 in crates/nexus-runtime/src/fuse_native.rs.
 * Made up for this lab: all weights below, and the table name "example.weight". DRAWS holds the numbers that the
 *          program's own generator (`NumpyPcg64`, started from `dare_entropy` with seed 0 and that name) gives for this
 *          table. They were worked out once with the source code and with NumPy, and both gave the same numbers.
 * What is left out: mixing three to eight models, the average of the check over all tables of a real model, and the
 *          number format of the written file.
 */

/** Lowest likeness to every parent that is accepted: `MERGE_MIN_MEAN_COSINE`. */
const MIN_LIKENESS = 0.9;
/** Models in one fuse job at most: `MAX_FUSE_MODELS`. */
const MAX_MODELS = 8;

const f32 = Math.fround;
/** The common parent of the example, and models A and B that were trained from it. */
const BASE = [0.5, -0.3, 0.2, 0.8, -0.6, 0.1, 0.4, -0.2].map(f32);
const MODEL_A = [0.6, -0.22, 0, 0.8, -0.45, 0.06, 0.7, -0.32].map(f32);
const MODEL_B = [0.44, -0.48, 0.3, 1.02, -0.8, 0.26, 0.16, -0.18].map(f32);
/** A model B of the same shape that was trained on its own. */
const STRANGER = [-0.4, 0.6, 0.3, 0.7, 0.2, -0.5, 0.6, 0.9].map(f32);
/** The first 16 draws of `NumpyPcg64` for seed 0 and "example.weight": eight for A, then eight for B. */
const DRAWS = [
  0.22918447387307406, 0.32029188956778054, 0.08273856609139907, 0.4748332003957242,
  0.41793669408630907, 0.39117307377995447, 0.8974750768973341, 0.8980553409766944,
  0.4734318742999811, 0.5753554889989811, 0.15431271857345996, 0.6604976848306486,
  0.9012464666532427, 0.6839008091255903, 0.8399464698729646, 0.8655119251113642,
];

/** Fixed decimals with a real minus sign, and no "-0.00". */
const dec = (v, d = 2) => {
  const t = Math.abs(v).toFixed(d);
  return v < 0 && Number(t) !== 0 ? `−${t}` : t;
};

/** Length of a list of weights: the square root of the sum of squares. */
const len = (a) => Math.sqrt(a.reduce((s, v) => s + v * v, 0));
/** `cosine` of native_io.rs: 1 means the same direction, 0 means nothing in common. */
const cosine = (a, b) => a.reduce((s, v, i) => s + v * b[i], 0) / (len(a) * len(b));

/** `linear`: (1 − t) × a + t × b, in single precision like the program. */
function linear(a, b, t) {
  const ca = f32(1 - t);
  const cb = f32(t);
  return a.map((x, i) => f32(f32(ca * x) + f32(cb * b[i])));
}

/** `slerp`: moves along the arc between the two directions, so the length is not lost on the way. */
function slerp(a, b, t) {
  const cos = Math.min(1, Math.max(-1, cosine(a, b)));
  if (cos > 0.9995) return linear(a, b, t);
  const angle = Math.acos(cos);
  const c1 = Math.sin((1 - t) * angle) / Math.sin(angle);
  const c2 = Math.sin(t * angle) / Math.sin(angle);
  return a.map((x, i) => f32(c1 * x + c2 * b[i]));
}

/** How many changes TIES keeps: density × n, a half goes to the even number, at least 1. */
function keepCount(density, n) {
  const x = density * n;
  const low = Math.floor(x);
  const up = x - low > 0.5 || (x - low === 0.5 && low % 2 === 1);
  return Math.min(n, Math.max(1, up ? low + 1 : low));
}

/** First half of `ties`: the change from the parent, with everything but the `keep` largest changes set to 0. */
function largest(model, keep) {
  const change = model.map((x, i) => f32(x - BASE[i]));
  const limit = change.map(Math.abs).sort((x, y) => x - y)[change.length - keep];
  return change.map((v) => (Math.abs(v) >= limit ? v : 0));
}

/** Second half of `ties`: for each weight the heavier direction wins, and only changes in that direction count. */
function ties(ka, kb, t) {
  const w = [f32(1 - t), f32(t)];
  return BASE.map((base, i) => {
    const s = [f32(ka[i] * w[0]), f32(kb[i] * w[1])];
    const sign = Math.sign(f32(s[0] + s[1]));
    const on = s.map((v) => (v !== 0 && Math.sign(v) === sign ? 1 : 0));
    const num = f32(s[0] * on[0] + s[1] * on[1]);
    const den = f32(w[0] * on[0] + w[1] * on[1]);
    return f32(base + (den > 0 ? f32(num / den) : 0));
  });
}

/** `dare`: a change stays if its draw is at least `drop`, and is then divided by 1 − drop. */
function dare(a, b, drop, t) {
  const scale = f32(1 - drop);
  const part = (model, from) => model.map((x, i) => (DRAWS[from + i] >= drop ? f32(f32(x - BASE[i]) / scale) : 0));
  const da = part(a, 0);
  const db = part(b, a.length);
  const out = BASE.map((base, i) => f32(f32(base + f32(f32(1 - t) * da[i])) + f32(f32(t) * db[i])));
  return { out, kept: DRAWS.filter((d) => d >= drop).length, da, db };
}

export default {
  id: 'model-fusion',
  title: 'Mixing two models into one',
  summary: 'Two models with the same tables can be mixed weight by weight. A mixing job uses one of four rules: a linear mix, SLERP, TIES or DARE. This lab runs all four on one small made-up table. At the end the program compares the result with both parents. A result that is too far from one of them is thrown away.',
  status: 'opt-in',
  statusNote: 'Runs only when you start and confirm it: the Merge step of the Model Workshop in NEXUS Desktop, or POST /v1/nexus/jobs/fuse on the runtime server. TIES and DARE also need the common parent model.',
  sources: [
    { path: 'crates/nexus-runtime/src/merge_native.rs', symbols: ['linear', 'slerp', 'ties', 'dare', 'dare_entropy', 'NumpyPcg64', 'MergeParams', 'merge_tensor'] },
    { path: 'crates/nexus-runtime/src/fuse_native.rs', symbols: ['check_layouts', 'fuse_tensor', 'run_fuse', 'MAX_FUSE_MODELS'] },
    { path: 'crates/nexus-runtime/src/native_work.rs', symbols: ['MERGE_MIN_MEAN_COSINE', 'half', 'dflt_drop', 'mean_cosine_to_parents'] },
    { path: 'crates/nexus-runtime/src/native_io.rs', symbols: ['cosine'] },
    { path: 'crates/nexus-runtime/src/server.rs', symbols: ['FuseJobStartRequest', 'handle_jobs_fuse_post'] },
  ],
  formula: 'linear = (1 − t) × A + t × B;  TIES = parent + average of the largest changes that agree;  DARE = parent + kept changes ÷ (1 − drop);  accepted if the likeness to both ≥ 0.90',
  archetype: 'mesh',
  nodes: ['Do they match?', 'Linear mix', 'SLERP', 'TIES', 'DARE', 'Likeness check'],
  controls: [
    { id: 't', label: 'Share of model B (t)', min: 0, max: 1, step: 0.05, value: 0.5, unit: '' },
    { id: 'density', label: 'TIES: share of changes kept', min: 0.05, max: 1, step: 0.05, value: 0.5, unit: '' },
    { id: 'drop', label: 'DARE: chance to drop', min: 0, max: 0.9, step: 0.05, value: 0.3, unit: '' },
  ],
  modes: [
    { id: 'related', label: 'Two models, same parent' },
    { id: 'stranger', label: 'Two unrelated models' },
    { id: 'shape', label: 'Different table shapes' },
  ],

  /**
   * @param {{t:number, density:number, drop:number}} p Clean slider values.
   * @param {string} mode 'related' (A and B were trained from one parent), 'stranger' (same shape, trained apart) or
   *        'shape' (the tables do not have the same shape).
   */
  model(p, mode) {
    const match = {
      title: 'Do the two models match?',
      text: '',
      node: 0,
      state: 'ok',
      kv: [['Same table names', 'yes', 'good'], ['Same shapes', 'yes', 'good'], ['Models in one job', `2 to ${MAX_MODELS} (SLERP: 2)`]],
    };
    if (mode === 'shape') {
      return {
        metric: { label: 'Likeness of the linear mix', value: 0, unit: '', limit: MIN_LIKENESS },
        steps: [
          {
            ...match,
            text: 'Every table of one model must be in the other one too, with the same name and the same shape. Here a table has another shape, as in models of different sizes or of different families.',
            state: 'bad',
            kv: [['Same table names', 'yes', 'good'], ['Same shapes', 'no', 'bad']],
          },
          {
            title: 'Refused: nothing is mixed',
            text: 'There is no partner for each weight, so no rule can be used. The job stops before a file is written and says that a shape differs between the models.',
            node: 5,
            state: 'bad',
            kv: [['Result', 'refused', 'bad']],
          },
        ],
      };
    }

    const a = MODEL_A;
    const b = mode === 'stranger' ? STRANGER : MODEL_B;
    const keep = keepCount(p.density, a.length);
    const ka = largest(a, keep);
    const kb = largest(b, keep);
    const d = dare(a, b, p.drop, p.t);
    const mixes = [linear(a, b, p.t), slerp(a, b, p.t), ties(ka, kb, p.t), d.out];
    // run_fuse: the cosine of the result to every parent. native_work.rs takes the lowest one and compares it.
    const like = mixes.map((m) => [cosine(m, a), cosine(m, b)]);
    const lowest = like.map((c) => Math.min(c[0], c[1]));
    const good = lowest.map((c) => c >= MIN_LIKENESS);
    const passed = good.filter(Boolean).length;
    const verdict = (i) => ['Lower likeness to a parent', dec(lowest[i], 3), good[i] ? 'good' : 'warn'];
    const state = (i) => (good[i] ? 'ok' : 'warn');
    const angle = (Math.acos(cosine(a, b)) * 180) / Math.PI;
    const changes = 2 * a.length;

    return {
      metric: { label: 'Likeness of the linear mix', value: Math.max(0, lowest[0]), unit: '', limit: MIN_LIKENESS },
      steps: [
        {
          ...match,
          text: mode === 'stranger'
            ? 'Names and shapes are the same, so the mix may start. This check cannot see that the two models were trained apart and that the same place means something else in each.'
            : 'Every table of one model must be in the other one too, with the same name and shape. Two models trained from the same parent usually fulfil this. The lab shows one table with 8 weights.',
        },
        {
          title: 'Linear: a weighted average',
          text: `Each weight is ${dec((1 - p.t) * 100, 0)}% of model A plus ${dec(p.t * 100, 0)}% of model B. This is the simplest rule. Where the two models pull in opposite directions, the weights shrink.`,
          node: 1,
          state: state(0),
          kv: [verdict(0)],
          table: {
            title: 'The eight weights',
            head: ['Model A', 'Model B', 'Mix'],
            rows: a.map((x, i) => ({ cells: [dec(x), dec(b[i]), dec(mixes[0][i], 3)] })),
          },
        },
        {
          title: 'SLERP: along the arc',
          text: 'The table is seen as an arrow. SLERP turns the arrow from A to B, while a linear mix takes the short cut and gets shorter. It is used for tables with rows and columns. Plain lists, and tables that point almost the same way, are mixed linearly.',
          node: 2,
          state: state(1),
          kv: [
            verdict(1),
            ['Angle between A and B', `${dec(angle, 1)}°`],
            ['Length of A and B', `${dec(len(a), 3)} and ${dec(len(b), 3)}`],
            ['Length, linear mix', dec(len(mixes[0]), 3)],
            ['Length, SLERP', dec(len(mixes[1]), 3), 'hot'],
          ],
        },
        {
          title: 'TIES: only the largest changes',
          text: 'TIES looks at what each model changed in the parent. Only the largest changes stay. Where A and B still disagree, the heavier direction wins and the other one is left out. The weighted average of the rest is added to the parent.',
          node: 3,
          state: state(2),
          kv: [verdict(2), ['Changes kept for each model', `${keep} of ${a.length}`, 'hot']],
          meter: {
            title: 'Changes kept, both models',
            total: changes,
            parts: [{ value: 2 * keep, cls: 'ok' }, { value: changes - 2 * keep, cls: 'dim' }],
            left: `Kept ${2 * keep}`,
            right: `Set to 0: ${changes - 2 * keep}`,
          },
          table: {
            title: 'Changes from the parent',
            head: ['Parent', 'Change A', 'Change B', 'Mix'],
            rows: BASE.map((x, i) => ({ cells: [dec(x), ka[i] === 0 ? '0' : dec(ka[i]), kb[i] === 0 ? '0' : dec(kb[i]), dec(mixes[2][i], 3)] })),
          },
        },
        {
          title: 'DARE: drop by chance',
          text: 'DARE drops each change by chance and makes the others larger, so that their sum stays about the same on average. The draws depend only on the seed and the name of the table, so the same job gives the same file again.',
          node: 4,
          state: state(3),
          kv: [verdict(3), ['Kept changes are divided by', dec(1 - p.drop), 'hot']],
          meter: {
            title: 'Changes kept, both models',
            total: changes,
            parts: [{ value: d.kept, cls: 'ok' }, { value: changes - d.kept, cls: 'dim' }],
            left: `Kept ${d.kept}`,
            right: `Dropped ${changes - d.kept}`,
          },
          table: {
            title: 'Changes from the parent',
            head: ['Parent', 'Change A', 'Change B', 'Mix'],
            rows: BASE.map((x, i) => ({ cells: [dec(x), d.da[i] === 0 ? '0' : dec(d.da[i]), d.db[i] === 0 ? '0' : dec(d.db[i]), dec(mixes[3][i], 3)] })),
          },
        },
        {
          title: 'Is the result close to both parents?',
          text: 'The result is compared with each parent: 1 means the same direction, 0 nothing in common. A real job takes the average over its tables. If the lower value is under 0.90, the file is removed and the job fails. How well the new model answers is not tested.',
          node: 5,
          state: passed === mixes.length ? 'ok' : (passed > 0 ? 'warn' : 'bad'),
          table: {
            title: 'Likeness for each rule',
            head: ['Rule', 'To model A', 'To model B', 'Decision'],
            rows: ['Linear', 'SLERP', 'TIES', 'DARE'].map((name, i) => ({ cells: [name, dec(like[i][0], 3), dec(like[i][1], 3), good[i] ? 'kept' : 'removed'], cls: good[i] ? 'good' : 'bad' })),
          },
        },
      ],
    };
  },

  // Worked by hand from `linear`, `cosine` and MERGE_MIN_MEAN_COSINE. Sums over the eight weights:
  // A · A = 1.8469, B · B = 2.32, A · B = 1.7308; for the unrelated model A · U = 0.2, U · U = 2.56.
  // 1. t = 0.5, same parent: the mix M is (0.52, −0.35, 0.15, 0.91, −0.625, 0.16, 0.43, −0.25). M · M = 1.907125,
  //    M · A = 1.78885, M · B = 2.0254. To A: 1.78885 ÷ √(1.907125 × 1.8469) = 0.953153. To B: 2.0254 ÷
  //    √(1.907125 × 2.32) = 0.962891. The lower one, 0.953, is over 0.90: kept.
  // 2. t = 1, same parent: the mix is model B itself. To B: 1. To A: 1.7308 ÷ √(1.8469 × 2.32) = 0.836144. Under 0.90.
  // 3. t = 0.5, unrelated models: M = (0.1, 0.19, 0.15, 0.75, −0.125, −0.22, 0.65, 0.29). M · M = 1.201725,
  //    M · A = 1.02345. To A: 1.02345 ÷ √(1.201725 × 1.8469) = 0.686977. Under 0.90, and so are all other rules.
  // 4. Different shapes: refused, there is no result.
  checks: [
    { params: { t: 0.5, density: 0.5, drop: 0.3 }, mode: 'related', metric: 0.953153, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { t: 1, density: 0.5, drop: 0.3 }, mode: 'related', metric: 0.836144 },
    { params: { t: 0.5, density: 0.5, drop: 0.3 }, mode: 'stranger', metric: 0.686977, states: ['ok', 'warn', 'warn', 'warn', 'warn', 'bad'] },
    { params: { t: 0.5, density: 0.5, drop: 0.3 }, mode: 'shape', metric: 0, states: ['bad', 'bad'] },
  ],
};
