# Notes for 2026-12-26_174204Z_runtime-nxdb81_b642306

## 2026-12-26 17:42 UTC

2026-12-26, correction: the results above quote the first run of the measurement, made by hand a few minutes earlier; the log in this folder is this run and its timings differ, because the container's disk is shared. Byte counts are identical in both (8,193 / 2,305 / 577 B per token per layer). Timings, first run then this run: MHA write 89.8 then 111.5 ms, read 97.6 then 99.1 ms; latent f32 write 29.9 then 26.8 ms, read 24.7 then 22.5 ms; int8 proxy write 7.7 then 7.7 ms, read 4.0 then 3.9 ms, dequantisation 2.8 then 2.3 ms. Read the log as this run's result and treat the timings as a range, not a single figure. The ratios hold in both: int8 is about 4x fewer bytes and 3.6x less read time than an f32 latent file.
