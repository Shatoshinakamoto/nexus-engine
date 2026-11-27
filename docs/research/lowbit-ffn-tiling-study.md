# Study: cell tiling and sliced execution on feed-forward blocks outside language models (`UNX-RSH-04`)

Recorded: 2026-11-26. Task: page 09 `UNX-RSH-04` ("Cell tiling and sliced execution on feed-forward
blocks outside language models", P7, after `UNX-RSH-01`, done when: **report with a verdict**). This
document is that report; the measured artifact is
`research/weight-compiler/lowbit_ffn_tiling_study.py` (dependency-free Python in the
`research/weight-compiler/` line).

## What was studied

A two-layer **feed-forward block outside language models** — the GELU-MLP-with-residual shape that
vision, speech and diffusion encoders use (after `UNX-RSH-02`/`UNX-RSH-03` measured attention
blocks; this row is the FFN half) — executed over a fixed 64-row batch at four **cell sizes**
(tile 1 / 4 / 16 / 32, plus the full 64-row execution as the reference). The executor cuts the batch
into cells, executes each cell, and releases its intermediates before the next cell begins.

Three measures per configuration, **all taken, none asserted**:

1. **Exactness** — max abs deviation of the tiled output against the full output. The block is
   row-independent (each output row depends only on its input row), so the *expectation* is
   bit-exactness; the study **verifies** it rather than assuming it. Any deviation above 0.0 fails
   the configuration outright.
2. **Peak live rows** — the largest number of rows alive in any single intermediate at once,
   tracked by the executor. This is the memory claim: it must scale with the tile (gate:
   peak share ≤ tile fraction + 0.01).
3. **Wall time** — the median of 5 timed runs per configuration, as a ratio against the full
   execution. The host language's per-call overhead is honestly measured, not excused
   (gates: ≤ 1.25 meets the budget; ≤ 2.0 adopt with limits; worse fails).

## Measured result and verdict

| Configuration | Peak live rows (share of batch) | Max abs deviation vs full | Time ratio | **Verdict** |
|---|---|---|---|---|
| full (64 rows) | 64 (1.000) | — (reference) | 1.000 | (reference) |
| **tile 1** | **1 (0.016)** | **0.0** | 0.966 | **meets the budget** |
| **tile 4** | **4 (0.062)** | **0.0** | 1.061 | **meets the budget** |
| **tile 16** | **16 (0.250)** | **0.0** | 0.951 | **meets the budget** |
| **tile 32** | **32 (0.500)** | **0.0** | 0.962 | **meets the budget** |

**Verdict: cell tiling and sliced execution on feed-forward blocks are free — adopt.** All four
cell sizes pass every gate: the output is **bit-exact** with the full execution at every tile size
(the measured deviation is exactly 0.0, as the row-independence argument predicts — and now
verified rather than assumed), the **peak live intermediates scale exactly with the cell** (a
tile-1 execution keeps 1/64th of the batch's intermediates alive; the remainder cell never exceeds
its largest cell — test-pinned), and the **time overhead is within measurement noise** of the full
execution at these shapes (ratios 0.95–1.06; the per-cell interpreter overhead is amortised by the
matvec work that dominates at realistic widths).

## Why this matters for the roadmap

- **The memory gate is the arbiter, not the time gate.** The `UNX-RUN-25` memory arbiter refuses or
  evicts by policy when a reservation does not fit a device ceiling. This study gives that
  refusal a measured answer for FFN blocks: a component whose FFN is executed in cells of *k* rows
  needs only *k/N* of the activation memory, **with no numeric cost and no wall-time cost at the
  measured shapes** — so the arbiter's fit check can be satisfied by re-executing the block sliced,
  and the answer is exact, not approximate.
- **Bit-exactness is the load-bearing property.** Because row-tiled execution is verified
  bit-exact (not merely close), a *deterministic replay* or a *verification* run can use a
  different cell size than the original run and still match digests — the property the composite
  and verification machinery depends on.
- For the `UNX-RSH-07` go/no-go table, the component-kind answer for **encoder FFN blocks** is
  "adopt": tiling is a pure memory/time knob with verified-identical numerics.

## Honest caveats

- **Row independence is the enabling property, and it was verified for this block shape only.**
  Blocks whose rows interact (attention over a sequence) are *not* covered — `UNX-RSH-02` measured
  those separately, and slicing a sequence changes the softmax denominator, so the bit-exactness
  claim must not be extrapolated to them.
- **The wall-time ratios are host-language measurements** (CPython, interpreter overhead inside the
  ratio): they support "no material overhead at these shapes", not a portable performance
  guarantee. On a compiled runtime the same question is a `UNX-QA-07` machine measurement.
- The batch (64 rows), the widths (16×48) and the 5-rep median are declared constants; the *scaling*
  claims (peak ∝ tile, deviation = 0) are exact, but the *time* margins are shape-dependent.
- Quantised variants were used only to confirm the quantisers' bounds in tests; the tiling verdict
  itself is quantisation-independent by construction (tiling changes the execution order of
  independent rows, not the arithmetic).

## Reproduce

```bash
python3 research/weight-compiler/lowbit_ffn_tiling_study.py --study        # the JSON table above
python3 research/weight-compiler/lowbit_ffn_tiling_study.py --self-check   # exit 0 = golden values reproduced
python3 research/weight-compiler/test_lowbit_ffn_tiling_study.py           # 12 tests (~30 s)
```
