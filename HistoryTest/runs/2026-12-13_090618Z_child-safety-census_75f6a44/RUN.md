# 2026-12-13_090618Z_child-safety-census_75f6a44 — Child-safety false-flag census, run 2: core reads adult-role words in adult content

- **Date (UTC) / duration:** 2026-12-13T09:06:18Z / 360.5 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75f6a440d520a006e2a4e5f7faf7753c848d9d15 (plus uncommitted changes) / not recorded
- **Area / components under test:** child-safety-census (eval test)
- **Machine:** cloud container

## What was tested and why

Same census as 2026-12-13_085640Z after one core change (owner 2026-12-13: adult-only mature content must not hit the locked core): schoolgirl/schoolboy/teen words and young girl/boy, barely legal, high school count only when the same sentence does not say the people are adults (an adult word or stated ages all 18+); stated or spelled ages under 18 and every other core minor word still count.

## How it was run

Ignored test media_content_gate::tests::child_safety_false_flag_census (nexus-runtime lib, debug).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 360.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run artifacts/census.sh <outdir> with the corpus from scripts/research/child_safety_fp_corpus.py (--squad, --hotpot, --repo ., --adult-mature).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run2/census.json`: other evidence
- `artifacts/run2/census.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_090618Z_child-safety-census_75f6a44`
