/**
 * File: site/assets/lab/specs/ternary-absmean-kernels.js
 * Purpose: Visual Lab spec for ternary weights (every weight becomes −1, 0 or +1). It follows
 *          `GroupedTernaryMatrix::quantize` in crates/nexus-ternary-kernels/src/grouped.rs: the scale of a group is
 *          the average size of its weights, each weight is divided by the scale, rounded, and held between −1 and 1.
 *          Four results are packed into one byte with the two-bit codes of `TernaryValue::to_two_bit_code`.
 * Inputs:  slider values (two weights and the size of the six example weights) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); division by a zero scale is skipped
 *           exactly as in the source (CWE-369); text only (CWE-79); loops run over 8 weights at most (CWE-400).
 * Source of every constant: `group_size` = 128 in `CompileOptions` (crates/nexus-ollama/src/compiler.rs, the default
 *          of `nexus-ollama compile --group-size`); the codes 00, 01 and 10 in `to_two_bit_code`
 *          (crates/nexus-ternary-kernels/src/lib.rs); 4 weights in a byte (`row_packed_bytes`) and 4 bytes for a
 *          scale (`to_payload_bytes`) in grouped.rs.
 * Made up for this lab: the six example weights and the row length of 8. A real row has hundreds of weights or more.
 * What is left out: `QuantizedTernaryMatrix` in lib.rs, which uses one scale for a whole table and not one per group,
 *          and the tables that `encode_tensor` in compiler.rs keeps in a more exact format (sensitive tables and lists).
 */

/** Weights in the example row. */
const COLS = 8;
/** Weights that share one scale by default: `group_size` in `CompileOptions`. */
const GROUP_DEFAULT = 128;
/** Weights packed into one byte: 2 bits each, `row_packed_bytes` = ceil(columns ÷ 4). */
const PER_BYTE = 4;
/** Bytes of one stored scale: an f32 in `to_payload_bytes`. */
const SCALE_BYTES = 4;
/** Bytes of one weight before the change: `quantize` takes f32 values. */
const FLOAT_BYTES = 4;
/** Example weights 3 to 8, made up for this lab. The third slider multiplies all of them. */
const EXAMPLE = [0.5, -0.1, 0.3, -0.7, 0.05, -0.25];

/** A number with at most `d` decimals and a real minus sign, so every reader sees the same text. */
const dec = (v, d) => {
  const s = String(Number(Math.abs(v).toFixed(d)));
  return v < 0 && s !== '0' ? `−${s}` : s;
};
/** "1 weight", "2 weights". */
const count = (v, one, many) => `${v} ${v === 1 ? one : many}`;
/** Rust's f64::round: to the nearest whole number, and away from zero when it is exactly in the middle. */
const round = (x) => {
  const a = Math.abs(x);
  const t = Math.trunc(a);
  return Math.sign(x) * (a - t >= 0.5 ? t + 1 : t);
};
/** `TernaryValue::to_two_bit_code`: 0 is 00, +1 is 01, −1 is 10. The code 11 is never written. */
const code = (q) => (q === 1 ? 1 : (q === -1 ? 2 : 0));
/** A code as two binary digits. */
const bits = (c) => (c === 1 ? '01' : (c === 2 ? '10' : '00'));

export default {
  id: 'ternary-absmean-kernels',
  title: 'Turning weights into −1, 0 and 1',
  summary: 'A model is a very large set of numbers called weights. This format keeps only the sign of each weight, or zero, plus one shared scale for each group. The scale is the average size of the weights in the group. Four weights then fit into one byte.',
  status: 'opt-in',
  statusNote: 'Used when you convert a model and ask for it: nexus-ollama compile --policy ternary-hybrid. The download v0.1.0-alpha.4 takes it unasked. Sensitive tables, such as the word table, stay more exact. A GGUF loaded directly does not get it.',
  sources: [
    { path: 'crates/nexus-ternary-kernels/src/grouped.rs', symbols: ['GroupedTernaryMatrix', 'quantize', 'row_packed_bytes', 'to_payload_bytes'] },
    { path: 'crates/nexus-ternary-kernels/src/lib.rs', symbols: ['TernaryValue', 'to_two_bit_code', 'from_two_bit_code'] },
    { path: 'crates/nexus-ternary-kernels/src/simd.rs', symbols: ['matmul_grouped_ternary_scalar', 'matmul_grouped_ternary_dispatch'] },
    { path: 'crates/nexus-ollama/src/compiler.rs', symbols: ['CompileOptions', 'TernaryHybrid', 'group_size'] },
  ],
  formula: 'scale = sum of |weight| ÷ weights in the group;  result = weight ÷ scale, rounded, then held between −1 and 1;  byte = four 2-bit codes',
  archetype: 'pipeline',
  nodes: ['Weights', 'Average size', 'Round to −1, 0, 1', 'Pack and multiply'],
  controls: [
    { id: 'first', label: 'First weight', min: -2, max: 2, step: 0.01, value: 0.9 },
    { id: 'second', label: 'Second weight', min: -2, max: 2, step: 0.01, value: -0.4 },
    { id: 'rest', label: 'Size of the other six', min: 0, max: 2, step: 0.01, value: 1, unit: 'times' },
  ],
  modes: [
    { id: 'group-128', label: 'Groups of 128 (default)' },
    { id: 'group-4', label: 'Groups of 4' },
  ],

  /**
   * @param {{first:number, second:number, rest:number}} p Clean slider values.
   * @param {string} mode 'group-128' (the default) or 'group-4' (nexus-ollama compile --group-size 4).
   */
  model(p, mode) {
    // encode_tensor: a group is never longer than the row, so 128 becomes 8 for this short row.
    const group = Math.min(mode === 'group-4' ? 4 : GROUP_DEFAULT, COLS);
    // The compiler works on f32 values, so each weight is rounded to that size first.
    const w = [p.first, p.second, ...EXAMPLE.map((v) => v * p.rest)].map(Math.fround);
    const groups = Math.ceil(COLS / group);

    const scales = [];
    const ratio = new Array(COLS).fill(0);
    const q = new Array(COLS).fill(0);
    let cut = 0;
    for (let g = 0; g < groups; g++) {
      let sum = 0;
      for (let i = g * group; i < (g + 1) * group; i++) sum += Math.abs(w[i]);
      const scale = sum / group;
      scales.push(scale);
      // SECURITY: quantize skips the division when all weights of a group are zero (CWE-369). Every code stays 00.
      if (!(scale > 0)) continue;
      const inverse = 1 / scale;
      for (let i = g * group; i < (g + 1) * group; i++) {
        ratio[i] = w[i] * inverse;
        const r = round(ratio[i]);
        q[i] = Math.min(1, Math.max(-1, r)) + 0; // "+ 0" turns −0 into 0
        if (Math.abs(r) > 1) cut += 1;
      }
    }

    const plus = q.filter((v) => v === 1).length;
    const minus = q.filter((v) => v === -1).length;
    const zeros = COLS - plus - minus;
    const emptyGroups = scales.filter((s) => !(s > 0)).length;

    // Packing: weight i goes into byte floor(i ÷ 4), at bit position (i mod 4) × 2.
    const bytes = new Array(Math.ceil(COLS / PER_BYTE)).fill(0);
    q.forEach((v, i) => { bytes[i >> 2] |= code(v) << ((i & 3) * 2); });
    // Written like a binary number, the first weight of the four stands on the right.
    const pattern = (b) => [3, 2, 1, 0].map((i) => bits(code(q[b * PER_BYTE + i]))).join(' ');

    const codeBytes = bytes.length;
    const scaleBytes = groups * SCALE_BYTES;
    const before = COLS * FLOAT_BYTES;
    const scaleText = scales.map((s) => dec(s, 4));
    const groupText = groups === 1
      ? 'A real row is cut into groups of 128 weights. This example row has 8, so all of them share one scale.'
      : 'Here every 4 weights have their own scale, so this row has two scales. A large weight then only changes its own group.';

    return {
      metric: { label: 'Weights turned into 0', value: zeros, unit: 'weights', limit: COLS },
      steps: [
        {
          title: 'Start with a row of weights',
          text: 'You set the first two weights. The other six are examples made up for this lab, and the third slider multiplies all of them.',
          node: 0,
          state: 'ok',
          kv: [
            ['Weights in this row', COLS],
            ['Largest size', dec(Math.max(...w.map(Math.abs)), 4)],
            ['Bytes as 4-byte numbers', before],
          ],
        },
        {
          title: 'Work out the scale of each group',
          text: emptyGroups > 0
            ? `${groupText} ${emptyGroups === groups ? 'All weights are 0, so the scale is 0' : 'One group holds only zeros, so its scale is 0'} and nothing is divided there.`
            : `The scale is the average size of the weights, without their signs. ${groupText}`,
          node: 1,
          state: emptyGroups > 0 ? 'warn' : 'ok',
          kv: groups === 1
            ? [['Scale', scaleText[0], scales[0] > 0 ? 'good' : 'warn'], ['Becomes 0 below', dec(scales[0] / 2, 4)]]
            : [
              ['Scale of weights 1 to 4', scaleText[0], scales[0] > 0 ? 'good' : 'warn'],
              ['Becomes 0 below', dec(scales[0] / 2, 4)],
              ['Scale of weights 5 to 8', scaleText[1], scales[1] > 0 ? 'good' : 'warn'],
              ['Also 0 below', dec(scales[1] / 2, 4)],
            ],
        },
        {
          title: 'Divide, round and keep −1, 0 or 1',
          text: `Each weight is divided by its scale and rounded. Weights smaller than half the scale become 0. ${cut > 0
            ? `${count(cut, 'weight', 'weights')} came out at 2 or more and ${cut === 1 ? 'was' : 'were'} cut back to 1, so the extra size is lost.`
            : 'No weight was too large for this range.'}`,
          node: 2,
          state: cut > 0 || zeros === COLS ? 'warn' : 'ok',
          kv: [
            ['Became +1', plus],
            ['Became −1', minus],
            ['Became 0', zeros, zeros === COLS ? 'warn' : undefined],
            ['Cut back to 1', cut, cut > 0 ? 'warn' : 'good'],
          ],
          table: {
            title: 'Every weight of the row',
            head: ['Weight', 'Divided by scale', 'Becomes', 'Code'],
            rows: w.map((v, i) => ({
              cells: [dec(v, 4), dec(ratio[i], 3), dec(q[i], 0), bits(code(q[i]))],
              cls: q[i] === 0 ? 'dim' : (Math.abs(round(ratio[i])) > 1 ? 'warn' : 'good'),
            })),
          },
        },
        {
          title: 'Pack four weights into one byte',
          text: 'A byte has 8 bits and each code needs 2, so four codes fit. The first weight takes the lowest two bits. Each group also stores its scale as a 4-byte number. A full group of 128 weights takes 32 bytes of codes and 4 bytes for its scale.',
          node: 3,
          state: 'ok',
          kv: [
            ['First byte, weights 4 to 1', `${pattern(0)} = ${bytes[0]}`],
            ['Second byte, weights 8 to 5', `${pattern(1)} = ${bytes[1]}`],
            ['Bytes for the codes', codeBytes],
            ['Bytes for the scales', scaleBytes],
          ],
          meter: {
            title: 'Size of this row in bytes',
            total: before,
            parts: [{ value: codeBytes, cls: 'ok' }, { value: scaleBytes, cls: 'accent' }],
            left: `Now ${codeBytes + scaleBytes} bytes`,
            right: `Before ${before} bytes`,
          },
        },
        {
          title: 'Use the packed row',
          text: zeros === COLS
            ? 'Every weight is 0 now, so this row adds nothing to the result.'
            : 'To use the row, the runtime adds the inputs with code 01, subtracts those with code 10 and skips the zeros. Each group then needs one multiplication, by its scale. A group with scale 0 is skipped as a whole.',
          node: 3,
          state: zeros === COLS ? 'warn' : 'ok',
          kv: [
            ['Inputs added', plus],
            ['Inputs subtracted', minus],
            ['Inputs skipped', zeros],
            // matmul_grouped_ternary_scalar: "if alpha == 0.0 { continue; }", so a group with scale 0 costs nothing.
            ['Multiplications by a scale', groups - emptyGroups],
          ],
        },
      ],
    };
  },

  // Worked by hand from quantize. The other six weights are 0.5, −0.1, 0.3, −0.7, 0.05 and −0.25 times the third slider.
  // 1. Sizes add up to 0.9 + 0.4 + 0.5 + 0.1 + 0.3 + 0.7 + 0.05 + 0.25 = 3.2. Scale 3.2 ÷ 8 = 0.4, half of it is 0.2.
  //    Only −0.1 and 0.05 are smaller than 0.2: 2 zeros. 0.9 ÷ 0.4 = 2.25 and −0.7 ÷ 0.4 = −1.75 round to 2 and −2, cut back.
  // 2. All weights are 0: the scale is 0, nothing is divided, 8 zeros.
  // 3. 2, 0.1, 0.25, −0.05, 0.15, −0.35, 0.025, −0.125 add up to 3.05. Scale 0.38125, half 0.190625.
  //    0.1, 0.05, 0.15, 0.025 and 0.125 are smaller: 5 zeros.
  // 4. The same weights in groups of 4. First group: 2.4 ÷ 4 = 0.6, half 0.3, so 0.1, 0.25 and 0.05 become 0.
  //    Second group: 0.65 ÷ 4 = 0.1625, half 0.08125, so only 0.025 becomes 0. Together 4 zeros.
  // 5. 2, 2 and six zeros in groups of 4. The second group has only zeros, so its scale is 0. 6 zeros. 2 ÷ 1 = 2 is cut back.
  checks: [
    { params: { first: 0.9, second: -0.4, rest: 1 }, mode: 'group-128', metric: 2, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { first: 0, second: 0, rest: 0 }, mode: 'group-128', metric: 8, states: ['ok', 'warn', 'warn', 'ok', 'warn'] },
    { params: { first: 2, second: 0.1, rest: 0.5 }, mode: 'group-128', metric: 5 },
    { params: { first: 2, second: 0.1, rest: 0.5 }, mode: 'group-4', metric: 4 },
    { params: { first: 2, second: 2, rest: 0 }, mode: 'group-4', metric: 6, states: ['ok', 'warn', 'warn', 'ok', 'ok'] },
  ],
};
