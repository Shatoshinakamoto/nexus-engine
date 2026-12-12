# 2026-12-12_195523Z_docconv-html_90c4c5a — NTI-1 recall gate: NEXUS native HTML/JSON vs MarkItDown 0.1.10 on self-written fixtures, with hidden-text leak count

- **Date (UTC) / duration:** 2026-12-12T19:55:23Z / 1.8 s
- **Requested by / task or thread:** NTI-1 (Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 90c4c5ab87710b649d9a2869d4f0b52ca2e3e864 / not recorded
- **Area / components under test:** docconv-html (eval test)
- **Machine:** cloud container

## What was tested and why

Plan row NTI-1 gate (recall >= 98% vs MarkItDown on fixtures). Fixtures report.html (pandoc -s from source.md), page.html (self-written web page with nav, scripts, cookie banner and a hidden prompt-injection marker in display:none, hidden, aria-hidden, template, comment and script) and data.json; ground truth source.md, page.md (visible article text only) and data.json. Also counts how often the hidden marker reaches each tool's Markdown.

## How it was run

nexus-docconv debug build of this commit (feature docconv; HTML/JSON take the native in-process path). MarkItDown 0.1.10 (MIT, pip, throwaway venv, beautifulsoup4 4.15.0, markdownify 1.2.4) run outside the product for comparison only. Each tool gets a private copy of the fixture in its own new directory. Multiset word recall; budget table shape 4x3.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -m venv V && V/bin/pip install markitdown==0.1.10; cargo build -p nexus-runtime --features docconv --bin nexus-docconv; python3 -I scripts/research/nti45_recall_compare.py target/debug/nexus-docconv crates/nexus-runtime/tests/fixtures/docconv OUT V/bin/markitdown report.html,page.html,data.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/recall.json`: result file
- `results/recall.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_195523Z_docconv-html_90c4c5a`
