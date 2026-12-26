/**
 * File: site/assets/lab/specs/cycle-modes.js
 * Purpose: Visual Lab spec for the speed ceiling of a language model. It follows the arithmetic of the command
 *          `nexus-fit` (crates/nexus-runtime/src/bin/nexus-fit.rs): tokens per second can never be more than the
 *          memory bandwidth divided by the bytes that must be read for one token.
 * Inputs:  slider values (memory bandwidth, weights read per token, conversation memory per token) cleaned by
 *          ../studio-model.js, and the case (length of the conversation).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops, so one
 *           run costs the same for every setting (CWE-400). The divisor is at least 0.5 GiB, so it is never 0 (CWE-369).
 * Source of every constant: in crates/nexus-runtime/src/bin/nexus-fit.rs the flag `--ctx` is 2048 tokens when not
 *          given and may be 0, `--floor-tps` is 8 tokens per second when not given, and `--bw-gbs` counts in GB of
 *          10^9 bytes (`g * 1e9`). The conversation is read at half its full size (`kv_ctx` ÷ 2).
 * Slider positions at the start are only examples; the source has no default for them. None of them is measured.
 * What is left out: the command also checks if the model fits in memory; that rule has its own lab (fit-check). With
 *          `--eta` the command multiplies the ceiling by a measured share of it and compares that number with the limit;
 *          the lab shows only the ceiling. `roofline_tok_s` in crates/nexus-runtime/src/fit_recommend.rs, used by
 *          `nexus-fit --recommend`, counts the weights alone, like the case "Weights only", and has its own limit.
 */

const KIB = 1024;
const MIB = 1024 * KIB;
const GIB = 1024 * MIB;
/** nexus-fit.rs: `--bw-gbs` is given in GB per second, `g * 1e9`. */
const GB = 1e9;
/** nexus-fit.rs: `--floor-tps`, `.unwrap_or(8.0)`. */
const FLOOR_TPS = 8;
/** Conversation length of each case, in tokens. 2048 is the default of `--ctx`; the command accepts 0 to 4,194,304. */
const CTX = { 'ctx-2048': 2048, 'ctx-0': 0, 'ctx-32768': 32768 };

/** 1638.4 -> "1,638.4", without the reader's own number format, so every reader sees the same text. */
const num = (v, digits) => {
  const [whole, rest] = v.toFixed(digits).split('.');
  const frac = rest ? rest.replace(/0+$/, '') : '';
  return whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (frac ? `.${frac}` : '');
};
/** Bytes as MiB below 1 GiB, else as GiB. */
const size = (bytes) => (bytes >= GIB ? `${num(bytes / GIB, 2)} GiB` : `${num(bytes / MIB, 1)} MiB`);

export default {
  id: 'cycle-modes',
  title: 'The speed limit set by memory',
  summary: 'A language model writes its answer in tokens, which are short pieces of text. For every token it reads its weights from memory again. So the speed has a ceiling: what the memory can deliver per second, divided by what one token needs.',
  status: 'experimental',
  statusNote: 'Runs only when you call the command nexus-fit with a model file. The result is a calculated ceiling for one answer at a time, not a measured speed. The real speed is normally lower.',
  sources: [
    { path: 'crates/nexus-runtime/src/bin/nexus-fit.rs', symbols: ['roofline', 'bytes_per_tok', 'kv_ctx', 'floor_tps', 'recommended'] },
    { path: 'crates/nexus-runtime/src/fit_facts.rs', symbols: ['model_facts', 'ModelFacts', 'active_bytes_per_token', 'kv_bytes_per_token'] },
    { path: 'crates/nexus-runtime/src/fit_recommend.rs', symbols: ['roofline_tok_s', 'mem_bandwidth_mb_s'] },
  ],
  formula: 'tokens per second ≤ memory bandwidth ÷ (weights read per token + conversation memory ÷ 2)',
  archetype: 'wave',
  nodes: ['Weights to read', 'Conversation to read', 'Memory bandwidth', 'Speed ceiling'],
  controls: [
    { id: 'bw', label: 'Memory bandwidth', min: 5, max: 1000, step: 5, value: 60, unit: 'GB/s' },
    { id: 'weights', label: 'Weights read per token', min: 0.5, max: 200, step: 0.5, value: 4, unit: 'GiB' },
    { id: 'kib', label: 'Conversation, per token', min: 0, max: 400, step: 4, value: 24, unit: 'KiB' },
  ],
  modes: [
    { id: 'ctx-2048', label: '2,048 tokens (default)' },
    { id: 'ctx-0', label: 'Weights only' },
    { id: 'ctx-32768', label: '32,768 tokens' },
  ],

  /**
   * @param {{bw:number, weights:number, kib:number}} p Clean slider values.
   * @param {string} mode One key of CTX: the length of the conversation that `--ctx` plans for.
   */
  model(p, mode) {
    const ctx = CTX[mode];
    const weights = p.weights * GIB;
    // nexus-fit: kv_ctx = kv_bytes_per_token * ctx
    const full = p.kib * KIB * ctx;
    // nexus-fit: bytes_per_tok = active_bytes_per_token + kv_ctx / 2
    const talk = full / 2;
    const perToken = weights + talk;
    // nexus-fit: roofline = bw / bytes_per_tok
    const ceiling = (p.bw * GB) / perToken;
    // nexus-fit: "recommended" when speed >= floor_tps, else "fits-but-slow" (for a model that fits in memory)
    const fast = ceiling >= FLOOR_TPS;

    return {
      metric: { label: 'Speed ceiling', value: ceiling, unit: 'tokens/s' },
      steps: [
        {
          title: 'One token needs the weights',
          text: 'To write one token, the model reads the weights that are active. In a normal model that is nearly the whole model. A mixture-of-experts model uses only some of its parts for each token, so it reads less.',
          node: 0,
          state: 'ok',
          kv: [['Weights read per token', size(weights), 'hot']],
        },
        {
          title: ctx === 0 ? 'No conversation is counted' : 'It also reads the conversation',
          text: ctx === 0
            ? 'In this case the conversation length is set to 0, so only the weights count. This gives the highest possible ceiling.'
            : 'The model keeps notes about every earlier token and reads them again. The conversation grows from empty to full, so the command counts half of the full size as the average.',
          node: 1,
          state: 'ok',
          kv: [['Conversation length', `${num(ctx, 0)} tokens`], ['Notes when full', size(full)], ['Counted per token', size(talk), 'hot']],
          meter: {
            title: 'Bytes read for one token',
            total: perToken,
            parts: [{ value: weights, cls: 'used' }, { value: talk, cls: 'accent' }],
            left: `Weights ${size(weights)}`,
            right: `Conversation ${size(talk)}`,
          },
        },
        {
          title: 'The memory delivers bytes at a fixed rate',
          text: 'Bandwidth is how many bytes the memory can deliver in one second. The command measures it with a short test, or takes the number that you give with --bw-gbs. Here you choose it with the slider.',
          node: 2,
          state: 'ok',
          kv: [['Bandwidth', `${num(p.bw, 0)} GB per second`], ['Needed for one token', `${num(perToken / GB, 2)} GB`]],
        },
        {
          title: fast ? 'The ceiling is high enough' : 'The ceiling is low',
          text: fast
            ? 'Bandwidth divided by bytes per token gives the ceiling. It reaches 8 tokens per second, the limit the command uses unless you set another. If the model also fits in memory, the command says "recommended".'
            : 'Bandwidth divided by bytes per token gives the ceiling. It is under 8 tokens per second, the limit the command uses unless you set another. If the model fits in memory, the command says "fits-but-slow".',
          node: 3,
          state: fast ? 'ok' : 'warn',
          kv: [
            ['Limit used by the command', `${FLOOR_TPS} tokens per second`],
            ['Verdict, if it fits', fast ? 'recommended' : 'fits-but-slow', fast ? 'good' : 'warn'],
          ],
        },
      ],
    };
  },

  // Worked by hand from the roofline lines of nexus-fit.rs.
  // 1. Weights 4 × 1,073,741,824 = 4,294,967,296 bytes. Conversation 24 × 1,024 × 2,048 ÷ 2 = 25,165,824 bytes.
  //    Sum 4,320,133,120. 60,000,000,000 ÷ 4,320,133,120 = 13.888. At least 8: recommended.
  // 2. No conversation: 60,000,000,000 ÷ 4,294,967,296 = 13.970.
  // 3. Conversation 400 × 1,024 × 32,768 ÷ 2 = 6,710,886,400 bytes. Sum 11,005,853,696.
  //    60,000,000,000 ÷ 11,005,853,696 = 5.4516. Under 8: fits-but-slow.
  // 4. Half the bandwidth of check 1: 13.888 ÷ 2 = 6.944. Under 8: fits-but-slow.
  checks: [
    { params: { bw: 60, weights: 4, kib: 24 }, mode: 'ctx-2048', metric: 13.888, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { bw: 60, weights: 4, kib: 24 }, mode: 'ctx-0', metric: 13.97, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { bw: 60, weights: 4, kib: 400 }, mode: 'ctx-32768', metric: 5.4516, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { bw: 30, weights: 4, kib: 24 }, mode: 'ctx-2048', metric: 6.944, states: ['ok', 'ok', 'ok', 'warn'] },
  ],
};
