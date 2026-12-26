# 2026-12-22_130120Z_sites2-ci-replay_6960d75 — sites2 branch: the converter, weight-compiler and unit test step of the CI job e2e-validate, in a virtual environment

- **Date (UTC) / duration:** 2026-12-22T13:01:20Z / 28.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 6960d75a3f45054f4a6ec461c4404f0e2412f4b4 / PR 529
- **Area / components under test:** sites2-ci-replay (unit test)
- **Machine:** cloud container

## What was tested and why

The three test commands of the GitHub Actions step 'Test Track 2 converter and weight compiler' (job e2e-validate in .github/workflows/ci.yml), on the head of the sites2 branch after the merge of main at c6c56bff. Why: runs 2026-12-22_125048Z_sites2-merge-checks_28ca26e and 2026-12-22_125709Z_sites2-merge-checks_e3cdb87 say they replay the Python steps of that job, but they ran the unit test discovery with the container's system Python and did not run the two test scripts of this step at all. This run closes that gap, so that every test command of the job has been run on this branch before review. This branch changes no file under research/ and no file these two scripts read.

## How it was run

A virtual environment was made outside the repository (python3 -m venv, then pip install --quiet -r research/weight-compiler/requirements.txt, as the CI step does inside the repository). The scratch script in artifacts/venv-checks.sh then ran the three commands in command.txt from the repository root on a clean checkout of the commit and printed 'exit <n>: <command>' after each; it does not stop at a failure. Its whole output is in logs/venv-output.log, including the package versions pip chose. Differences from the CI job: Python 3.13.18 here, 3.11 there; the environment sits outside the repository; the sibling repository that the job clones is not needed by these three commands and was not cloned for this run. This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 of 3 commands exited 0 in 28 s. research/converter/test_gguf_reader.py: 12 tests OK. research/weight-compiler/test_compile_weights.py: 3 tests OK. unittest discover over tests/: 220 tests OK, 4 skipped (with the system Python in the two runs before, 6 were skipped). git status showed no changed or untracked file before and after.

passed 3, failed 0, skipped 0; duration 28.0 s.

## Failures and analysis

None in this run.

## Verdict: pass

All three commands exited 0.

## How to reproduce

On this commit, from the repository root: python3 -m venv .venv; .venv/bin/pip install --quiet -r research/weight-compiler/requirements.txt; then the three commands in command.txt with .venv/bin/python in place of the interpreter path written there.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/venv-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/venv-output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_130120Z_sites2-ci-replay_6960d75`
