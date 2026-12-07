# 2026-12-07_053102Z_settings-compression-lab_e9565f4 — Can settings reach 16 or 1024 characters? Arena codecs, repeated passes, primed codecs

- **Date (UTC) / duration:** 2026-12-07T05:31:02Z / not recorded
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** e9565f4f11d9b4657ccc2a413447ae3592eba89e / not recorded
- **Area / components under test:** settings-compression-lab (bench test)
- **Machine:** cloud container

## What was tested and why

Owner asked whether arena-nexus-engine's recursive compression (many passes, slow is fine) can shrink a full settings bundle to a 16-character or 1024-character code without loss. Re-ran arena's own hybrid search on four settings samples, ran 1..64 repeated passes of deflate/dict/xz/bz2, and measured slow primed codecs (PPMd, brotli, zstd with the frozen settings dictionary).

## How it was run

arena-nexus-engine checkout (commit 8b2e3b1) hybrid max search depth 4, beam 8, 64 passes; Python 3.13 venv with pyppmd, brotli, zstandard; samples S0..S3 as in the Rust bench run; scripts in artifacts/.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Arena: 16 chars below_format_floor on every sample; 1024 hex not reached (S1 1,703 B -> best 932 B). Repeated passes never shrink after pass 1 (each extra pass adds framing). Frozen dictionary: S1 1,703 -> 431 B; PPMd primed est. S1 366 B, S3 4,568 B. Conclusion: a self-contained 16-character code is impossible (64 bits); 16 characters work only as a key to a stored encrypted bundle; typical redacted settings fit the 1024-character offline code with the dictionary.

passed 4, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Measurements done and byte-exact where a codec ran; results support the design.

## How to reproduce

python3 bench.py / passes.py / slow.py from artifacts (adjust the repo paths at the top), arena: python3 -m arena hybrid search on the S*.json inputs

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/scripts/bench.py`: other evidence
- `artifacts/scripts/passes.py`: other evidence
- `artifacts/scripts/slow.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/S0.json`: test project as it was given to the test
- `projects/input/S1.json`: test project as it was given to the test
- `projects/input/S2v.json`: test project as it was given to the test
- `projects/input/S3.json`: test project as it was given to the test
- `results/results/arena-max.txt`: result file
- `results/results/passes-results.json`: result file
- `results/results/slow-results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_053102Z_settings-compression-lab_e9565f4`
