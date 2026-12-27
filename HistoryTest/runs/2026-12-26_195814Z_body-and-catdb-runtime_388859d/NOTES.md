# Notes for 2026-12-26_195814Z_body-and-catdb-runtime_388859d

## 2026-12-26 20:34 UTC

27 of the 32 failures: the drive had 4 GiB free, below the programs' own floor of 10 GiB, so merges and training were refused. Those seven test programs ran again with more space in 2026-12-26_202823Z_body-and-catdb-runtime-disk_388859d. The other 5 (fourth_mode_ix_x_real) need pinned public models and a release build, as in ci.yml.
