# Notes for 2026-11-28_192911Z_scripts-sweep_7a2ee2c

## 2026-11-28 19:29 UTC

Scope: 147 cases = 123 verify-*-requirements.py + checkers, tests, node and bash scripts and failure paths. 47 'Python mirror' checks inside the verify scripts print SKIP because the mirror files are not in the repository (RRB-070), so those 47 checks are unverified. Not run: benchmark-*, live-model-validation, gpu-kernel-validation (need a model/GPU), full validate-all (stopped at the cargo release build; gates 13-14 found RRB-071), PowerShell/.cmd scripts (Windows). Run in a venv with research/weight-compiler/requirements.txt installed.
