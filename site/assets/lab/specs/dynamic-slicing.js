/**
 * File: site/assets/lab/specs/dynamic-slicing.js
 * Purpose: Visual Lab spec for loading a big model in slices. It follows `run_slices` in
 *          crates/nexus-ollama/src/big_model.rs: a memory budget is set from the free memory, the largest slice
 *          follows from that budget and the number of workers, and just before each slice is loaded the free memory
 *          is read again. A slice that no longer fits is cut in two, made to wait, or refused.
 * Inputs:  slider values (free memory at the start, free memory while it runs, number of workers) cleaned by
 *          ../studio-model.js, and the case (is another slice in memory or not).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); one loop that
 *           halves a size until it is at most 1 MiB, so it runs at most 17 times (CWE-400).
 * Source of every constant: `MIN_SLICE_BYTES` = 1 MiB in crates/nexus-ollama/src/big_model.rs. The defaults of the
 *          command `slice-run` in crates/nexus-ollama/src/main.rs: `auto_fraction` = 0.5, `workers` = 4,
 *          `min_free_mib` = 4096 MiB, `pressure_wait_s` = 30 seconds.
 * What is left out: a real slice holds whole tensors (tables of weights), so it can be smaller than the largest size,
 *          and a cut follows the borders between tensors or rows. The lab uses a full slice and exact halves. A slice
 *          that cannot be cut any more (one row of a table) waits in the same way as one of 1 MiB; that is not shown.
 *          By default the tool reads every byte twice and compares the two reads (`sweeps` = 2), but it looks at the
 *          values of only a part of the weights (`spot_elements` = 65,536 for each piece of a tensor).
 */

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;
/** Smallest useful slice: `MIN_SLICE_BYTES` = 1 << 20 bytes. */
const MIN_SLICE = MIB;
/** Part of the free memory used as budget: `auto_fraction` = 0.5. */
const AUTO_FRACTION = 0.5;
/** Memory left free for other programs: `min_free_mib` = 4096 MiB. */
const MIN_FREE = 4096 * MIB;
/** Longest wait for memory before the run stops: `pressure_wait_s` = 30 seconds. */
const WAIT_S = 30;

/** 1638.4 -> "1,638.4", without the reader's own number format, so every reader sees the same text. */
const num = (v, digits) => {
  const [whole, rest] = v.toFixed(digits).split('.');
  const frac = rest ? rest.replace(/0+$/, '') : '';
  return whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (frac ? `.${frac}` : '');
};
/** Bytes as MiB below 1 GiB, else as GiB. */
const size = (bytes) => (bytes >= GIB ? `${num(bytes / GIB, 2)} GiB` : `${num(bytes / MIB, 1)} MiB`);

export default {
  id: 'dynamic-slicing',
  title: 'Cutting a big model into slices that fit the memory',
  summary: 'A model file can be larger than the memory of a computer. This tool loads it piece by piece. The size of a piece, called a slice, comes from the free memory. Before each slice it measures the free memory again. A slice that no longer fits has to wait or is cut in two.',
  status: 'opt-in',
  statusNote: 'You start it yourself: the command nexus-ollama slice-run, or Model Workshop, Big models in the desktop app. It reads the whole model and checks what it read. It does not write answers.',
  sources: [
    { path: 'crates/nexus-ollama/src/big_model.rs', symbols: ['run_slices', 'plan_slices', 'split_slice', 'BudgetMode', 'MIN_SLICE_BYTES', 'min_free_bytes', 'effective', 'headroom'] },
    { path: 'crates/nexus-ollama/src/main.rs', symbols: ['SliceRun', 'auto_fraction', 'workers', 'min_free_mib', 'pressure_wait_s'] },
  ],
  formula: 'budget = free at start × 0.5;  largest slice = budget ÷ (workers + 1);  room = min(budget, in memory + free now − 4 GiB);  load if in memory + slice ≤ room, else wait or cut',
  archetype: 'pipeline',
  nodes: ['Set the budget', 'Pick the slice size', 'Measure again', 'Load, cut or stop'],
  controls: [
    { id: 'start', label: 'Free memory at the start', min: 1, max: 256, step: 1, value: 16, unit: 'GiB' },
    { id: 'now', label: 'Free memory while it runs', min: 0, max: 64, step: 0.25, value: 5, unit: 'GiB' },
    { id: 'workers', label: 'Slices loaded side by side', min: 1, max: 16, step: 1, value: 4, unit: 'workers' },
  ],
  modes: [
    { id: 'alone', label: 'No other slice in memory' },
    { id: 'busy', label: 'Other workers hold slices' },
  ],

  /**
   * @param {{start:number, now:number, workers:number}} p Clean slider values.
   * @param {string} mode 'alone' (nothing else is loaded) or 'busy' (every other worker holds one full slice).
   */
  model(p, mode) {
    // run_slices: budget = (avail_phys as f64 * fraction) as u64
    const budget = Math.floor(p.start * GIB * AUTO_FRACTION);
    // run_slices: max_slice = (budget / (workers + 1)).clamp(MIN_SLICE_BYTES, budget)
    const planned = Math.min(budget, Math.max(MIN_SLICE, Math.floor(budget / (p.workers + 1))));
    // Bytes of slices that other workers hold right now (`inflight` in the source).
    const inflight = mode === 'busy' ? (p.workers - 1) * planned : 0;
    // run_slices: headroom = avail_phys.saturating_sub(min_free_bytes); effective = budget.min(inflight + headroom)
    const headroom = Math.max(0, p.now * GIB - MIN_FREE);
    const effective = Math.min(budget, inflight + headroom);

    let slice = planned;
    let cuts = 0;
    let waits = false;
    let refused = false;
    if (inflight + slice > effective) {
      if (inflight > 0) {
        // Another slice will be released soon, so the worker waits and does not cut.
        waits = true;
      } else {
        // Nothing to wait for: cut in two until the first half fits. At 1 MiB or less it waits 30 s, then fails.
        while (slice > effective && !refused) {
          if (slice <= MIN_SLICE) refused = true;
          else { slice /= 2; cuts += 1; }
        }
      }
    }
    const loaded = refused ? 0 : slice;

    const roomState = effective === 0 ? 'bad' : (effective < budget ? 'warn' : 'ok');
    let endState = 'ok';
    let endTitle = 'The slice is loaded whole';
    let endText = 'The slice fits. The worker reads it, checks it, and then gives the memory back for the next slice.';
    if (refused) {
      endState = 'bad';
      endTitle = 'The run waits, then stops';
      endText = `Free memory is at or below the 4 GiB that must stay free. The slice was cut down to 1 MiB or less and still has no room. The tool waits up to ${WAIT_S} seconds. If no memory comes back, the run stops with an error.`;
    } else if (waits) {
      endState = 'warn';
      endTitle = 'The slice waits';
      endText = 'There is no room yet, but other slices are still in memory. The worker waits until one of them is released. Only when nothing else is in memory would it cut the slice.';
    } else if (cuts > 0) {
      endState = 'warn';
      endTitle = cuts === 1 ? 'The slice is cut in two' : `The slice is cut in two, ${cuts} times`;
      endText = 'The slice is too big for the room that is left. It is cut in two and both halves go back to the front of the queue. The first half is tried next and is cut again if needed. No weight is skipped.';
    }

    return {
      metric: { label: 'Slice size to load', value: loaded / MIB, unit: 'MiB' },
      steps: [
        {
          title: 'A memory budget is set',
          text: 'The tool reads how much memory is free and takes half of it as its budget. The other half is left for the system and other programs.',
          node: 0,
          state: 'ok',
          kv: [['Free at the start', `${num(p.start, 0)} GiB`], ['Part used', 'half'], ['Budget', size(budget), 'good']],
        },
        {
          title: 'The largest slice follows from the budget',
          text: 'The budget is divided by the number of workers plus one. So every worker can hold one slice, and one share is left over.',
          node: 1,
          state: 'ok',
          kv: [['Budget', size(budget)], ['Shares', `${p.workers + 1}`], ['Largest slice', size(planned), 'good']],
          meter: {
            title: 'Budget, all workers busy',
            total: budget,
            parts: [{ value: planned * p.workers, cls: 'used' }],
            left: `${p.workers} × ${size(planned)}`,
            right: `Budget ${size(budget)}`,
          },
        },
        {
          title: 'Free memory is measured again',
          text: 'Just before a slice is loaded, the free memory is read once more. 4 GiB of it must stay free. The room for slices is never larger than the budget.',
          node: 2,
          state: roomState,
          kv: [
            ['Free now', `${num(p.now, 2)} GiB`],
            ['Kept free', '4 GiB'],
            ['Already in memory', inflight > 0 ? size(inflight) : 'nothing'],
            ['Room for slices', effective > 0 ? size(effective) : 'none', roomState === 'ok' ? 'good' : roomState],
          ],
        },
        {
          title: endTitle,
          text: endText,
          node: 3,
          state: endState,
          kv: [
            ['Planned slice', size(planned)],
            ['Loaded now', refused || waits ? 'nothing yet' : size(slice), endState === 'ok' ? 'good' : endState],
            ['Cuts', `${cuts}`],
          ],
          meter: {
            title: 'Room for slices',
            total: Math.max(effective, inflight + planned),
            parts: [{ value: inflight, cls: 'dim' }, { value: loaded, cls: endState === 'ok' ? 'ok' : 'warn' }],
            marks: [{ value: effective }],
            left: `This slice ${size(loaded)}`,
            right: `Room ${size(effective)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from run_slices with the defaults of slice-run.
  // 1. Budget 16 × 0.5 = 8 GiB = 8192 MiB. Slice 8192 ÷ 5 = 1638.4 MiB. Free now 16 − 4 = 12 GiB, so the room is the
  //    whole budget of 8 GiB. The slice fits: 1638.4 MiB.
  // 2. Free now 5 − 4 = 1 GiB = 1024 MiB. 1638.4 does not fit, one cut gives 819.2, which fits.
  // 3. Free now 4 − 4 = 0. No size fits. After the last cut the slice is under 1 MiB, the run waits and stops: 0.
  // 4. Three other workers hold 3 × 1638.4 = 4915.2 MiB. Room = min(8192, 4915.2 + 1024) = 5939.2. The slice needs
  //    4915.2 + 1638.4 = 6553.6. No room, but others are in memory, so it waits. The size stays 1638.4 MiB.
  // 5. Budget 64 × 0.5 = 32 GiB, one worker: 32 ÷ 2 = 16 GiB. Free now 8 − 4 = 4 GiB. 16, 8, 4: two cuts, 4096 MiB.
  checks: [
    { params: { start: 16, now: 16, workers: 4 }, mode: 'alone', metric: 1638.4, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { start: 16, now: 5, workers: 4 }, mode: 'alone', metric: 819.2, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { start: 16, now: 4, workers: 4 }, mode: 'alone', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { start: 16, now: 5, workers: 4 }, mode: 'busy', metric: 1638.4, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { start: 64, now: 8, workers: 1 }, mode: 'alone', metric: 4096, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
