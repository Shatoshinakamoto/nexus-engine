# Notes for 2026-12-22_161330Z_bench_9d09f01

## 2026-12-22 16:23 UTC

The check itself was too strict, not the program: it compared the temperature in the answer (2.545258076569755) with the one in temps.json (2.5452580765697554) exactly. serde_json's default number reader may be off in the last digit. The script now allows a relative difference of 1e-12 for fractions and prints each measured run at once. The five groups with tiny models passed in this run; the real-model group is run again in a later run of the same area.
