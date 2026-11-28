# `scripts/script-sweep.py` - run every offline-safe script and check its exit code

**Purpose.** One command that shows the scripts in `scripts/` still work. It runs each `verify-*-requirements.py`, the roadmap and docs checkers, the unit tests, the safe Node and Bash scripts, and the failure paths (a bad flag must exit non-zero and must not do work). It is test tooling; nothing in the product reads it.

**Synopsis.**

```
python3 scripts/script-sweep.py [--json FILE] [--only TEXT]
```

**Privileges.** An ordinary user. It needs Python 3.9+, Node 22 and Bash on `PATH`, and `pip install -r research/weight-compiler/requirements.txt` for `verify-rsh07-verdicts.py` (scikit-learn). No network is used by the cases it runs.

## Options

| Option | Type, default | What it does |
|---|---|---|
| `--json FILE` | path, none | Also writes every case (command, exit code, expected code, verdict) as JSON. |
| `--only TEXT` | string, none | Runs only the cases whose label contains `TEXT`, for a quick re-run of one script. |
| `-h`, `--help` | flag | Shows the usage line. |

No environment variables are read by the sweep. `NEXUS_MIRROR_DIR` is read by the verify scripts it runs (see [`docs/files/verify-mirror-scripts.md`](../files/verify-mirror-scripts.md)).

**Exit codes.** 0 when every case exited with the code it is expected to (some cases expect 1, 2 or 3 because they test a refusal), 1 otherwise. **Output.** One `[PASS]` or `[FAIL]` line per case, the last two output lines of a failing case, and a summary line `# N/M cases behaved as expected`.

## What is not run, and why

| Script | Reason | Where it is tested |
|---|---|---|
| `benchmark-http.py`, `benchmark-native.py`, `live-model-validation.py`, `gpu-kernel-validation.py`, `conformance-suite.py` against a live runtime | Need a running runtime, a model or a GPU | real-run workstreams W1 and W4 |
| `real/fetch_models.py fetch`, `unx-fetch-headers.py`, `unx-gen-github-fixtures.py` (without `--dry-run`) | Download large files | run on demand |
| `validate-all.py` / `run-all.py` (full), `setup-dev.sh`, `release-check.sh` (full), `build-all.py` (full) | Install packages or build for many minutes | run by hand, see the evidence run |
| `run-proxy.sh`, `gen-container-token.sh` | Start a server / write `secrets/` in the checkout | checked by hand in a scratch copy |
| `scripts/win/*`, `scripts/windows/*` | Need Windows or an installer | Windows PC thread |

## How it is secure

Each case is an argument list run without a shell (CWE-78, ASVS V5.3), with stdin closed and a time limit (CWE-400). The sweep writes only inside a temporary folder. Failure-path cases assert that unknown flags and missing inputs are refused (CWE-20, fail closed).

## Test evidence

147/147 cases as expected on 2026-11-28: [`HistoryTest/runs/2026-11-28_192911Z_scripts-sweep_7a2ee2c`](../../HistoryTest/runs/2026-11-28_192911Z_scripts-sweep_7a2ee2c/RUN.md).
