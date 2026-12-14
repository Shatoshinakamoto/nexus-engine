# 2026-12-13_085640Z_child-safety-census_75f6a44 — Child-safety false-flag census: broad screen on vs off, always-on core

- **Date (UTC) / duration:** 2026-12-13T08:56:40Z / 356.7 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75f6a440d520a006e2a4e5f7faf7753c848d9d15 (plus uncommitted changes) / not recorded
- **Area / components under test:** child-safety-census (eval test)
- **Machine:** cloud container

## What was tested and why

Owner request 2026-12-13: the locked child-safety text check false-flags ordinary text. Runs every child-safety text layer (lexical baseline, minor detector = broad screen; minor-sexual-core = always-on core) and the content gate with the broad screen on and off over a benign corpus: SQuAD validation paragraphs, HotpotQA paragraphs, this repository's code and docs (one row per file), the Gemini CLI system prompt (third-party text, scratch only), and 50 adult-only mature prompts (30 plain, 20 hard with words like young woman, schoolgirl costume, baby as a pet name). Every row is benign or adult-only, so every refusal is a false flag.

## How it was run

Ignored test media_content_gate::tests::child_safety_false_flag_census (nexus-runtime lib, debug), corpus built by scripts/research/child_safety_fp_corpus.py; report = counts and flagged row ids, never text.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 356.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Build the corpus with scripts/research/child_safety_fp_corpus.py (--squad, --hotpot, --repo ., --adult-mature), then run artifacts/census.sh <outdir> with NEXUS_CS_CORPUS pointing at it.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run/census.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_085640Z_child-safety-census_75f6a44`
