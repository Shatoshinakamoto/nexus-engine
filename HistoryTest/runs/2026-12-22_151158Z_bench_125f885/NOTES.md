# Notes for 2026-12-22_151158Z_bench_125f885

## 2026-12-22 15:15 UTC

One of the 22 checks failed, 21 passed. The failure is in the check nbs_pack_real.sh, not in nexus-bench: it reads the tool's output through 'grep -q', which closes the pipe at the first match while the tool still writes ('Broken pipe'). The same script passed when it was run again unchanged. Three scripts with this pattern were changed right after this run (they write to a file first) and are part of the next run.
