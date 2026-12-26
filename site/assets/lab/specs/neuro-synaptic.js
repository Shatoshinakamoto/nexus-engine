/**
 * File: site/assets/lab/specs/neuro-synaptic.js
 * Purpose: Visual Lab spec for the activation gate, which skips weak values inside a model layer. It follows
 *          `ActivationGate::parse_mode` and `ActivationGate::select` in crates/nexus-runtime/src/neuro_gate.rs.
 * Inputs:  slider values (gate setting, number of groups, how fast the example values fall) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79). At most 512 groups are
 *           looked at (CWE-400).
 * Source of every constant: `MIN_KEEP` = 0.05 and `MAX_TAU` = 4.0 in neuro_gate.rs; `GATE_BLOCK` = 32 values in one
 *          group in crates/nexus-ternary-kernels/src/block_sparse.rs; the default is `GateMode::Off`. There is no
 *          default threshold in the code. The first slider starts at 0.1 because the feature page uses "tau=0.1" as its
 *          example.
 * Lab assumption, not code: group 1 has energy 1 and every next group has a fixed share less. In a real model the
 *          energies come from the text and are different for every token.
 *          The slider for that share starts at 1 %, because with equal groups the code would keep the last one.
 * Not modelled: the code also runs the full calculation when the layer width is not a multiple of 32, and the two
 *          settings shown here do nothing in layers that are split into experts. `matvec_tensor_active_blocks` skips
 *          weights only for Q8_0, Q4_0, F16 and F32 weights on the processor. For other weights, and on a graphics
 *          card, the skipped groups are set to zero but all weights are read.
 */

/** Values in one group: `GATE_BLOCK`. */
const GATE_BLOCK = 32;
/** Smallest share that may be kept: `MIN_KEEP`. */
const MIN_KEEP = 0.05;
/** Largest threshold: `MAX_TAU`. The slider ends here. */
const MAX_TAU = 4;

/** 12345 -> "12,345", the same text for every reader. */
const n = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
/** Energy with three digits, or a note that it is very small. */
const show = (v) => (v !== 0 && v < 0.001 ? 'under 0.001' : String(Math.round(v * 1000) / 1000));

export default {
  id: 'neuro-synaptic',
  title: 'Skipping weak values inside a model layer',
  summary: 'Inside a layer many values are close to zero and change the result very little. This gate looks at groups of 32 values, measures how strong each group is and skips the weak ones. The next step can then read fewer weights. Skipped values count as zero, so answers can change.',
  status: 'opt-in',
  statusNote: 'Off by default. Set NEXUS_NNS_GATE to a value such as tau=0.1 (threshold) or keep=0.5 (share to keep) before the start, or send the setting to POST /v1/nexus/neuro/set while the server runs.',
  sources: [
    { path: 'crates/nexus-runtime/src/neuro_gate.rs', symbols: ['GateMode', 'parse_mode', 'from_env', 'select', 'zero_inactive', 'matvec_tensor_active_blocks', 'MIN_KEEP', 'MAX_TAU'] },
    { path: 'crates/nexus-ternary-kernels/src/block_sparse.rs', symbols: ['GATE_BLOCK'] },
    { path: 'crates/nexus-runtime/src/engine.rs', symbols: ['run_dense_mlp_block'] },
  ],
  formula: 'energy = sum of the 32 squared values;  threshold: keep a group when energy ≥ setting × mean energy, always at least the strongest;  share: keep the ceil(setting × groups) strongest;  setting 0 to 4 or 0.05 to 1',
  archetype: 'shield',
  nodes: ['Read the setting', 'Measure each group', 'Choose the groups', 'Skip the rest'],
  controls: [
    { id: 'setting', label: 'Gate setting', min: 0, max: MAX_TAU, step: 0.05, value: 0.1 },
    { id: 'groups', label: 'Groups of 32 values', min: 4, max: 512, step: 4, value: 64, unit: 'groups' },
    { id: 'drop', label: 'Weaker from group to group', min: 1, max: 50, step: 1, value: 10, unit: '%' },
  ],
  modes: [
    { id: 'threshold', label: 'Threshold (tau)' },
    { id: 'share', label: 'Keep a share (keep)' },
    { id: 'off', label: 'Gate off (default)' },
  ],

  /**
   * @param {{setting:number, groups:number, drop:number}} p Clean slider values.
   * @param {string} mode 'threshold' (`GateMode::Threshold`), 'share' (`GateMode::Keep`) or 'off' (`GateMode::Off`).
   */
  model(p, mode) {
    // The slider moves in steps of 0.05. Rounding removes the tiny error of repeated decimal steps.
    const setting = Math.round(p.setting * 100) / 100;
    const count = p.groups;
    const off = mode === 'off';
    const share = mode === 'share';
    // parse_mode: keep must be MIN_KEEP..=1, tau must be 0..=MAX_TAU. The tau slider cannot leave its range.
    const refused = share && (setting < MIN_KEEP || setting > 1);
    const energy = Array.from({ length: count }, (_, i) => Math.pow(1 - p.drop / 100, i));
    const mean = energy.reduce((a, b) => a + b, 0) / count;
    const cut = setting * mean;

    // The energies never rise, so the kept groups are always the first `kept` ones.
    let kept = count;
    if (!off && !refused) {
      if (share) {
        // ((f * n as f32).ceil() as usize).clamp(1, n), in 32-bit numbers like the source.
        kept = Math.min(count, Math.max(1, Math.ceil(Math.fround(Math.fround(setting) * count))));
      } else {
        // Keep energy >= tau * mean; when no group reaches it, the strongest one stays.
        kept = Math.max(1, energy.filter((e) => e >= cut).length);
      }
    }
    const skipped = count - kept;
    const text = share ? `keep=${setting}` : `tau=${setting}`;

    // A few groups to look at: the first ones, the two on both sides of the border, and the last.
    const picks = [...new Set([1, 2, kept, kept + 1, count])].filter((g) => g >= 1 && g <= count).sort((a, b) => a - b);
    const rows = picks.map((g) => ({ cells: [g, show(energy[g - 1]), g <= kept ? 'stays' : 'skipped'], cls: g <= kept ? 'good' : 'warn' }));

    let first;
    if (off) first = { title: 'The gate is off', text: 'Without a setting the gate does nothing. All values are used and answers are exactly those of the plain model.', state: 'ok' };
    else if (refused) first = { title: 'The setting is refused', text: `${text} is outside ${MIN_KEEP} to 1. At the start the program prints a warning and leaves the gate off, so a typing error cannot change answers. Sent to a running server, it gives an error and changes nothing.`, state: 'bad' };
    else first = { title: 'The setting is read', text: `${text} is inside the allowed range (${share ? `${MIN_KEEP} to 1` : `0 to ${MAX_TAU}`}), so the gate is on.`, state: 'ok' };

    let chooseText;
    if (off || refused) chooseText = 'Nothing is chosen. Every group stays.';
    else if (share) chooseText = `The groups are ranked by energy. The strongest ${n(kept)} stay: ${setting} × ${n(count)}, rounded up.`;
    else if (cut > energy[0]) chooseText = 'No group reaches the threshold. The code then keeps the strongest group, so a layer is never silent.';
    else chooseText = `A group stays when its energy is at least ${setting} times the mean energy.`;

    return {
      metric: { label: 'Groups skipped', value: skipped, unit: 'groups', limit: count },
      steps: [
        {
          title: first.title,
          text: first.text,
          node: 0,
          state: first.state,
          kv: [['Setting', off ? 'off' : text, refused ? 'bad' : 'hot'], ['Gate', off || refused ? 'off' : 'on', off || refused ? undefined : 'good']],
        },
        {
          title: off || refused ? 'No group is measured' : 'Each group is measured',
          text: off || refused
            ? `When the gate is on, it takes ${GATE_BLOCK} neighbouring values as a group and adds up their squares. Now it is off, so this work is left out.`
            : `A group is ${GATE_BLOCK} neighbouring values. Its energy is the sum of their squares. In this example each group is ${p.drop} % weaker than the one before. A real model has other values for every token.`,
          node: 1,
          state: 'ok',
          kv: [['Values in the layer', n(count * GATE_BLOCK)], ['Mean energy', off || refused ? 'not measured' : show(mean)]],
        },
        {
          title: off || refused ? 'All groups stay' : 'Strong groups are chosen',
          text: chooseText,
          node: 2,
          state: !off && !refused && !share && cut > energy[0] ? 'warn' : 'ok',
          kv: [
            [share ? 'Groups to keep' : 'Energy needed', off || refused ? 'no rule' : (share ? n(kept) : show(cut)), 'hot'],
            ['Groups that stay', n(kept), 'good'],
          ],
          table: off || refused ? undefined : { title: 'Some of the groups', head: ['Group', 'Energy', 'Result'], rows },
        },
        {
          title: skipped > 0 ? 'Weak groups are skipped' : 'The layer runs as usual',
          text: skipped > 0
            ? 'Skipped groups count as zero. The last of the three multiplications in this part of the layer then reads weights only for the groups that stay. Some weight formats and graphics cards cannot skip and still read all. The first two always run in full.'
            : 'No group is skipped, so the normal full calculation runs and nothing changes.',
          node: 3,
          state: skipped > 0 ? 'warn' : 'ok',
          kv: [['Groups skipped', n(skipped), skipped > 0 ? 'warn' : 'good'], ['Can answers change?', skipped > 0 ? 'yes' : 'no', skipped > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Groups in the layer',
            total: count,
            parts: [{ value: kept, cls: 'ok' }, { value: skipped, cls: 'dim' }],
            left: `Used ${n(kept)}`,
            right: `Skipped ${n(skipped)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from ActivationGate::parse_mode and select.
  // 1. 64 groups, each 10 % weaker: the sum is (1 - 0.9^64) ÷ 0.1 = 9.988, mean 0.1561, needed 0.1 × that = 0.01561.
  //    0.9^39 = 0.01642 reaches it, 0.9^40 = 0.01478 does not. 40 groups stay, 24 are skipped.
  // 2. 4 groups with energies 1, 0.5, 0.25, 0.125: mean 0.46875. Setting 0.5 needs 0.234, so only 0.125 is skipped.
  // 3. The same with setting 4: needed 1.875, no group reaches it, the strongest stays, 3 are skipped.
  // 4. Keep a share of 0.1 of 64: 6.4, rounded up 7 stay, 57 are skipped.
  // 5. A share of 1.05 is above 1: refused, the gate stays off, nothing is skipped.
  // 6. Gate off: nothing is skipped.
  checks: [
    { params: { setting: 0.1, groups: 64, drop: 10 }, mode: 'threshold', metric: 24, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { setting: 0.5, groups: 4, drop: 50 }, mode: 'threshold', metric: 1, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { setting: 4, groups: 4, drop: 50 }, mode: 'threshold', metric: 3, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { setting: 0.1, groups: 64, drop: 10 }, mode: 'share', metric: 57, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { setting: 1.05, groups: 64, drop: 10 }, mode: 'share', metric: 0, states: ['bad', 'ok', 'ok', 'ok'] },
    { params: { setting: 0.1, groups: 64, drop: 10 }, mode: 'off', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
