# Notes for 2026-12-26_212908Z_e2e_23cc032

## 2026-12-26 21:30 UTC

The failures are all calls of compile_weights.py, which stopped at 'import scipy': the Python of this run lacked the packages of research/weight-compiler/requirements.txt. Run again with them in the record of the same tier that follows.
