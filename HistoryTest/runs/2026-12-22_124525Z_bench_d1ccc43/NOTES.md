# Notes for 2026-12-22_124525Z_bench_d1ccc43

## 2026-12-22 12:45 UTC

Precision: with the default limits two rows were written (BBH on 135 items, GSM8K on 100 items) and three runs were left out as too small (IFEval, MATH-500 and MMLU-Pro, 60 items each), not only IFEval as the description says. With --min-items 60 all five rows are written: bbh 0.214815, gsm8k 0.510000, ifeval 0.366667, math-500 0.283333, mmlu-pro 0.116667; 27.2 to 37.0 generated tokens per second on the one host of class cpu-cloud.
