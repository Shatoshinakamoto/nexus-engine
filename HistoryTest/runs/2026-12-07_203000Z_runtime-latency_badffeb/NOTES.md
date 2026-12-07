# Notes for 2026-12-07_203000Z_runtime-latency_badffeb

## 2026-12-07 21:24 UTC

2026-12-07 21:30Z correction (from the multi-device thread, MDC-2): in this build NEXUS_MATVEC_THREADS above 16 was ignored and fell back to the default min(CPUs, 8). Check E's '24' runs therefore used 8 threads, the same as 'unset'; the 5298 vs 5809 ms prefill gap is noise, not a thread-count effect. 6 and 12 were applied as set.
