# HistoryTest: the record of every test run

This folder is the test history of the NEXUS Engine repository (the recorder `scripts/history_test.py` and these rules
are ported from the P2P-AI repository, same author). Every test run made while working on the project is kept
here with its description, commands, environment, results, full logs, the test project it started from and the
finished project it ended with, so that anyone can later go back, read it, check it and run it again.

It covers **all** testing: unit, integration, end-to-end, evals and scorecards, smoke tests, security scans (SAST,
SCA, secret, container), performance, PC/Windows batch runs, cloud runs and manual checks, whether they passed,
failed, were aborted, were flaky or turned out invalid.

**This is a development record, not a product feature.** Nothing in the NEXUS crates, npm packages, desktop apps
(`desktop/`, `claude-electron/`, `claude-rust/`, `claude-ui/`) or the engine container image reads this folder, and it is
kept out of shipped code, packages, images and installers (the root `.dockerignore` excludes it; the desktop apps
bundle only their own build output). The project instructions make archiving part of every task; this page is the
full rule set they point to.

## How to read it

- The table at the end of this page lists every run, newest first. `INDEX.csv` holds the same list for spreadsheets
  and scripts.
- Each run has one folder: `runs/<date>_<time>Z_<area>_<commit>/`. Open its `RUN.md` first.
- The commit in a run is the one the test ran on. Pull requests are squash-merged, so a run made on a work branch
  names a branch commit: find it through the branch or pull request named in `RUN.md`, not in the history of `main`.

| In a run folder | What it is |
|---|---|
| `RUN.md` | Plain-language description: what was tested and why, how it was run, results, failures and analysis, verdict, how to reproduce, and one line per file |
| `manifest.json` | The run facts in machine-readable form, the SHA-256 and size of every file in the folder, and the link to the run recorded before it |
| `command.txt` | The exact commands that were run (names of environment variables only, never their values) |
| `environment.md` | Machine type, OS, hardware, tool versions, model names, settings |
| `results/` | Machine-readable results; `summary.txt` always has the verdict, counts, exit code and duration; `summary.nxs` has the seconds of every timed run (`nexus-sheet print` calculates the statistics) |
| `logs/` | Full output and logs of the run (secrets and personal details blanked) |
| `projects/input/` | The test project exactly as it was given to the test |
| `projects/output/` | The finished project after the run |
| `projects/diff.patch` | Unified diff from input to output |
| `artifacts/` | Other evidence: screenshots, scan reports, SBOMs, timings |
| `NOTES.md` | Optional dated notes, follow-ups and corrections, added to and never rewritten |
| `INVALID.md` | Present only when the run was later found unreliable; says why. The run itself stays as recorded |

`<area>` in the folder name is a short tag such as `claude-ui`, `claude-electron`, `claude-rust`, `proxy`, `runtime`,
`gateway`, `packer`, `airlock`, `store`, `release`, `security-scan`.

`INDEX.csv` columns: `run_id,date_utc,area,commit,branch_or_pr,machine,verdict,passed,failed,skipped,summary`.

Verdicts: `pass`, `fail`, `partial` (some checks failed or part of the run is missing) and `invalid` (the result is
kept but must not be relied on, for example a run against a stale image).

Record types in `RUN.md`: **captured** (the recorder ran the command and saved its output), **imported** (raw logs of
a run made on another machine were copied in), **reported** (only a written report is available; the raw logs are
not in the folder, and `RUN.md` says so).

## How to check it

```
python3 scripts/history_test.py verify                    # every run, the index files and the chain
python3 scripts/history_test.py verify <run id>           # one run
python3 scripts/history_test.py verify --base origin/main # also: no earlier run was changed (append-only)
```

`verify` recomputes the SHA-256 of every file and compares it with `manifest.json`, reports missing and added files,
checks that `INDEX.csv` and the table below match the run folders, scans every stored file again for things that
look like secrets, and runs `gitleaks` when it is installed. Each manifest also names the run recorded before it
together with the checksum of that run's manifest, so rewriting an old run breaks the link kept by the next one. Two
branches may continue from the same earlier run, as Git commits do.

**Corrected links** (owner-approved 2026-12-06): `HistoryTest/CHAIN-CORRECTIONS.csv` lists chain links that broke
without any record being falsified, for example when one run id was archived twice on two branches and the merge
kept one copy. Columns: `run_id`, `previous_run_id`, `recorded_sha256` (the hash the later run recorded),
`current_sha256` (the hash present now), `proof_commit` (full 40-hex Git commit that still holds the old manifest),
`date`, `reason`. `verify` accepts a broken link only when both hashes match an entry exactly and `git show` of that
commit yields a manifest with the recorded hash; it then prints a `note` line (also with `--quiet`) instead of
`FAIL`. Any other change still fails. Adding an entry needs the owner's approval and a commit that says why.

What this does and does not prove: the checksums and links show accidental or partial changes, and the Git history
of the repository shows who changed what and when. The records are not signed, so someone with write access to the
repository could rewrite a run together with every later manifest; compare against an older clone or a release tag
when that matters. To reproduce a result, follow "How to reproduce" in the run's `RUN.md`.

## How to add a run

Use the recorder; do not build folders by hand. Full reference: `docs/commands/history-test.md`.

```
# run a test and record it (output, exit code, counts, duration are captured)
python3 scripts/history_test.py run --area claude-ui --kind unit --title "Shared UI unit tests" \
    --what "..." --by "<task or thread>" --cwd claude-ui -- npm test

# record a run made on another machine from its logs
python3 scripts/history_test.py add --area runtime --kind e2e --machine pc --verdict pass --commit <sha> \
    --when 2026-11-11T08:45:00Z --title "..." --log <log file or folder> --source-path "<where the logs were>" \
    --input <test project> --output <finished project> --env model=<name>

# later: a note, or mark a run as unreliable (the run is kept)
python3 scripts/history_test.py note <run id> --text "..."
python3 scripts/history_test.py invalidate <run id> --reason "..."
```

## `RUN.md` template (required in every run folder)

The recorder writes it from the options you pass (`--title`, `--by`, `--what`, `--how`, `--results-text`,
`--failures`, `--reason`, `--reproduce`); fill them in so the description stands on its own.

```
# <run id> — <short title>

- **Date (UTC) / duration:**
- **Requested by / task or thread:**
- **Commit / branch / PR:**  (and the commit of the test harness if different)
- **Area / components under test:**
- **Machine:** cloud container | user PC (Windows) | CI runner | ...

## What was tested and why
## How it was run          (steps, commands, configuration, models, data)
## Results                 (passed / failed / skipped counts, scores, timings, resource use)
## Failures and analysis   (root cause; product fault vs. test-setup fault)
## Verdict: pass | fail | partial | invalid   — and the reason
## How to reproduce
## Files in this snapshot  (one line per file: what it is)
```

## Rules

- **Capture everything possible**, then redact. Full logs, inputs, outputs, configs, versions and timings are kept;
  nothing is summarized away.
- **Redact before committing** (CWE-532, CWE-200, NIST AU-9, SI-11): no secrets, tokens, API keys, private keys,
  passwords, enrollment tokens, cookies, personal data, private IPs/hostnames, or usernames in paths. They are
  replaced with `[REDACTED:<type>]`. The recorder does this for private keys, tokens, `NAME=value` secrets, cookies,
  passwords in URLs, e-mail addresses, user names in home folder paths and private IP addresses; pass
  `--redact <machine name>` for host names. Redaction is best effort: read what you commit and run
  `gitleaks detect --no-git --source HistoryTest/runs/<run>` before every commit. A run that cannot be safely
  redacted is stored as `RUN.md` + results only, with a note saying why.
- **Append-only:** never delete or rewrite past runs. Corrections go in `NOTES.md` (dated, `history_test.py note`)
  or a new run that links the old one.
- **Honesty:** results that are copied, stale, from a mismatched build, or otherwise unreliable are kept but marked
  `invalid`, with the reason: record them with `--verdict invalid --reason ...`, or mark an existing run with
  `history_test.py invalidate <run> --reason ...`, which adds `INVALID.md` and leaves every recorded file untouched.
  A run known only from a written report is recorded as **reported** and says that its raw logs are missing.
- **Integrity** (NIST AU-10): `manifest.json` lists the SHA-256 of every file recorded with the run; `NOTES.md` and
  `INVALID.md` are the two dated additions allowed afterwards. Each new manifest records the id and manifest SHA-256
  of the newest run present when it was packed, so the history forms a tamper-evident chain. Because many branches
  add runs at the same time, two runs may name the same earlier run, as Git commits do.
- **Index:** every run appears in `INDEX.csv` and in the table below. Both are generated by the recorder and never
  edited by hand. When two branches both add runs Git reports a conflict in them: take either side and run
  `python3 scripts/history_test.py index`. `verify` fails when they do not match the run folders.
- **Size:** never commit model weights, container images, `node_modules`, virtualenvs or build caches; record their
  name, version and digest instead (the recorder leaves such files out and lists their size and SHA-256 in
  `manifest.json`). Files over 50 MB go through Git LFS or external storage with their SHA-256 recorded; the
  recorder keeps the first and last part of a longer log and notes the checksum of the original. A run over 200 MB
  stops taking files.
- **Results from other machines** (for example PC batch runs) are copied in by whoever ran or collected them,
  noting the source path (`--source-path`) and the time they were collected.
- **Every report of test results** (PR description, chat reply, docs page) links its `HistoryTest/runs/...` folder.
- The archive uses the shared recorder `scripts/history_test.py`; do not build run folders by hand.

## What is not here yet

This archive starts on 2026-11-23. Earlier results of this repository are written reports, not archived runs:
`TEST_INFRA.md`, `TEST_READY.md` and the validation reports in `docs/reports/` (for example the 2026-11-21 runtime
validation, 79 of 156 checks passed). They stay where they are; a later task may import them here as **reported**
runs.

## Runs

<!-- index:start (generated by scripts/history_test.py index) -->
| Date (UTC) | Area | Commit | Verdict | Run |
|---|---|---|---|---|
| 2027-01-02 15:08:16 | e2e | `22946be` | pass | [End-to-end tiers 1 and 2 on the corrected joint base](runs/2027-01-02_150816Z_e2e_22946be/RUN.md) |
| 2027-01-02 13:57:38 | claude-ui | `22946be` | pass | [Browser test, light flows again](runs/2027-01-02_135738Z_claude-ui_22946be/RUN.md) |
| 2027-01-02 13:55:45 | claude-rust | `22946be` | pass | [Desktop job on the corrected joint base, after fixes](runs/2027-01-02_135545Z_claude-rust_22946be/RUN.md) |
| 2027-01-02 13:49:37 | claude-ui | `6897a1a` | pass | [Keyboard walk after waves 625-637](runs/2027-01-02_134937Z_claude-ui_6897a1a/RUN.md) |
| 2027-01-02 13:48:16 | claude-ui | `6897a1a` | fail | [Browser test after waves 625-637](runs/2027-01-02_134816Z_claude-ui_6897a1a/RUN.md) |
| 2027-01-02 13:47:36 | claude-ui | `6897a1a` | pass | [Interface tests after waves 625-637](runs/2027-01-02_134736Z_claude-ui_6897a1a/RUN.md) |
| 2027-01-02 13:46:55 | claude-rust | `6897a1a` | fail | [Desktop job on the corrected joint base](runs/2027-01-02_134655Z_claude-rust_6897a1a/RUN.md) |
| 2027-01-02 13:37:15 | runtime | `6897a1a` | pass | [Runtime tests on the corrected joint base](runs/2027-01-02_133715Z_runtime_6897a1a/RUN.md) |
| 2027-01-02 13:18:59 | runtime | `0b75477` | fail | [Clippy and changed-crate tests on the second joint base, second run](runs/2027-01-02_131859Z_runtime_0b75477/RUN.md) |
| 2027-01-02 13:18:48 | runtime | `0b05f21` | fail | [Clippy and changed-crate tests on the second joint base, second run](runs/2027-01-02_131848Z_runtime_0b05f21/RUN.md) |
| 2027-01-02 12:56:39 | claude-ui | `0b05f21` | pass | [Keyboard walk after waves 625-637](runs/2027-01-02_125639Z_claude-ui_0b05f21/RUN.md) |
| 2027-01-02 12:54:53 | claude-ui | `0b05f21` | fail | [Browser test after waves 625-637](runs/2027-01-02_125453Z_claude-ui_0b05f21/RUN.md) |
| 2027-01-02 12:54:08 | runtime | `0b05f21` | fail | [Clippy and changed-crate tests on the second joint base](runs/2027-01-02_125408Z_runtime_0b05f21/RUN.md) |
| 2027-01-02 12:54:08 | claude-ui | `0b05f21` | pass | [Interface tests after waves 625-637](runs/2027-01-02_125408Z_claude-ui_0b05f21/RUN.md) |
| 2027-01-02 12:11:56 | claude-rust | `d59d1f6` | pass | [Desktop job after waves 625-637](runs/2027-01-02_121156Z_claude-rust_d59d1f6/RUN.md) |
| 2027-01-02 12:10:09 | claude-ui | `d59d1f6` | pass | [Keyboard walk after waves 625-637](runs/2027-01-02_121009Z_claude-ui_d59d1f6/RUN.md) |
| 2027-01-02 12:09:03 | claude-ui | `d59d1f6` | pass | [Browser test after waves 625-637](runs/2027-01-02_120903Z_claude-ui_d59d1f6/RUN.md) |
| 2027-01-02 12:08:33 | claude-ui | `d59d1f6` | pass | [Interface tests after waves 625-637](runs/2027-01-02_120833Z_claude-ui_d59d1f6/RUN.md) |
| 2027-01-01 14:25:30 | fourth-mode-wave2-caps | `3e777d5` | pass | [Wave 2 77 Fourth Mode CAP contract tests](runs/2027-01-01_142530Z_fourth-mode-wave2-caps_3e777d5/RUN.md) |
| 2026-12-27 00:43:05 | proxy | `619dc48` | pass | [Repairs for five nexus-proxy tests that fail on Windows](runs/2026-12-27_004305Z_proxy_619dc48/RUN.md) |
| 2026-12-27 00:11:16 | engine | `58efc87` | pass | [Workflow run on the merge of main (fa822c1b9) into two safety repairs](runs/2026-12-27_001116Z_engine_58efc87/RUN.md) |
| 2026-12-26 23:34:46 | runtime-nxdb-joint | `3a59e09` | pass | [Affected tests on the NXDB branch with main fa822c1b9, before the joint run](runs/2026-12-26_233446Z_runtime-nxdb-joint_3a59e09/RUN.md) |
| 2026-12-26 23:29:20 | share | `2e65cdb` | pass | [Real hub and signed-record checks with main fa822c1b9](runs/2026-12-26_232920Z_share_2e65cdb/RUN.md) |
| 2026-12-26 23:29:19 | share | `2e65cdb` | pass | [PR 595 with main fa822c1b9: tests of the touched packages](runs/2026-12-26_232919Z_share_2e65cdb/RUN.md) |
| 2026-12-26 23:21:16 | body-and-catdb-for-joint | `a73b677` | pass | [Embodied, category and site databases after merging main again](runs/2026-12-26_232116Z_body-and-catdb-for-joint_a73b677/RUN.md) |
| 2026-12-26 23:19:06 | review-faults | `1d5d1cf` | pass | [31 functional review faults on main with 589: Rust workspace, desktop core, release build, E2E tiers, real and search mo](runs/2026-12-26_231906Z_review-faults_1d5d1cf/RUN.md) |
| 2026-12-26 23:17:30 | e2e | `46fad5e` | pass | [End-to-end tiers 1 and 2 with the Python libraries](runs/2026-12-26_231730Z_e2e_46fad5e/RUN.md) |
| 2026-12-26 23:11:36 | e2e | `46fad5e` | fail | [End-to-end tiers 1 and 2 with built programs](runs/2026-12-26_231136Z_e2e_46fad5e/RUN.md) |
| 2026-12-26 22:57:56 | runtime | `46fad5e` | pass | [Format, lint and runtime tests after the merge](runs/2026-12-26_225756Z_runtime_46fad5e/RUN.md) |
| 2026-12-26 22:57:12 | e2e | `46fad5e` | fail | [End-to-end tiers 1 and 2 after the merge](runs/2026-12-26_225712Z_e2e_46fad5e/RUN.md) |
| 2026-12-26 22:56:40 | claude-ui | `46fad5e` | pass | [Interface tests after the merge](runs/2026-12-26_225640Z_claude-ui_46fad5e/RUN.md) |
| 2026-12-26 22:54:46 | claude-ui | `a568cb7` | pass | [Keyboard walk](runs/2026-12-26_225446Z_claude-ui_a568cb7/RUN.md) |
| 2026-12-26 22:53:35 | claude-ui | `a568cb7` | pass | [Browser test, four parts](runs/2026-12-26_225335Z_claude-ui_a568cb7/RUN.md) |
| 2026-12-26 22:53:01 | claude-ui | `a568cb7` | fail | [Interface tests](runs/2026-12-26_225301Z_claude-ui_a568cb7/RUN.md) |
| 2026-12-26 22:53:01 | claude-rust | `a568cb7` | pass | [Desktop job after merging the loaded models screen](runs/2026-12-26_225301Z_claude-rust_a568cb7/RUN.md) |
| 2026-12-26 22:47:56 | runtime-memory | `bddefc7` | pass | [PR 589 with main (601 and 612) in: Rust workspace, desktop core, release build, E2E tiers, real models](runs/2026-12-26_224756Z_runtime-memory_bddefc7/RUN.md) |
| 2026-12-26 22:39:43 | sheets | `783b6b2` | pass | [PR 601: the workflow's commands on the final tree with main through 612](runs/2026-12-26_223943Z_sheets_783b6b2/RUN.md) |
| 2026-12-26 22:36:13 | runtime-bml | `0c84ddb` | pass | [Kept prompts are not reused across tenants (on main cf06d37b1)](runs/2026-12-26_223613Z_runtime-bml_0c84ddb/RUN.md) |
| 2026-12-26 21:54:28 | runtime-nxdb-merged-j2 | `729d186` | pass | [Affected tests after merging main, built with two jobs](runs/2026-12-26_215428Z_runtime-nxdb-merged-j2_729d186/RUN.md) |
| 2026-12-26 21:44:42 | body-and-catdb-merged | `1ef5e08` | pass | [Embodied, category and site databases after merging main](runs/2026-12-26_214442Z_body-and-catdb-merged_1ef5e08/RUN.md) |
| 2026-12-26 21:37:50 | runtime-nxdb-merged | `729d186` | fail | [Affected tests after merging the newest main into the NXDB branch](runs/2026-12-26_213750Z_runtime-nxdb-merged_729d186/RUN.md) |
| 2026-12-26 21:31:54 | e2e-packages | `23cc032` | pass | [E2E tier 4 with the database repairs, Python packages installed](runs/2026-12-26_213154Z_e2e-packages_23cc032/RUN.md) |
| 2026-12-26 21:31:48 | e2e-packages | `23cc032` | pass | [E2E tier 3 with the database repairs, Python packages installed](runs/2026-12-26_213148Z_e2e-packages_23cc032/RUN.md) |
| 2026-12-26 21:31:13 | e2e-packages | `23cc032` | pass | [E2E tier 2 with the database repairs, Python packages installed](runs/2026-12-26_213113Z_e2e-packages_23cc032/RUN.md) |
| 2026-12-26 21:30:55 | e2e-packages | `23cc032` | pass | [E2E tier 1 with the database repairs, Python packages installed](runs/2026-12-26_213055Z_e2e-packages_23cc032/RUN.md) |
| 2026-12-26 21:30:34 | engine | `a4af680` | pass | [Free-space floor of the update commands: tests through the real program](runs/2026-12-26_213034Z_engine_a4af680/RUN.md) |
| 2026-12-26 21:30:30 | windows-checks | `cf06d37` | partial | [Windows checks of the second safety-claims branch (X-1 to X-15), first results](runs/2026-12-26_213030Z_windows-checks_cf06d37/RUN.md) |
| 2026-12-26 21:29:50 | e2e | `23cc032` | fail | [E2E tier 4 with the database repairs](runs/2026-12-26_212950Z_e2e_23cc032/RUN.md) |
| 2026-12-26 21:29:43 | e2e | `23cc032` | fail | [E2E tier 3 with the database repairs](runs/2026-12-26_212943Z_e2e_23cc032/RUN.md) |
| 2026-12-26 21:29:08 | e2e | `23cc032` | fail | [E2E tier 2 with the database repairs](runs/2026-12-26_212908Z_e2e_23cc032/RUN.md) |
| 2026-12-26 21:28:51 | e2e | `23cc032` | fail | [E2E tier 1 with the database repairs](runs/2026-12-26_212851Z_e2e_23cc032/RUN.md) |
| 2026-12-26 21:16:40 | runtime-nxdb-real-cap358 | `ee57a79` | pass | [CAP-358 real-model test again, with models and scratch on one drive](runs/2026-12-26_211640Z_runtime-nxdb-real-cap358_ee57a79/RUN.md) |
| 2026-12-26 21:16:25 | fourth-mode-real | `23cc032` | pass | [Real-model tests of nexus-runtime](runs/2026-12-26_211625Z_fourth-mode-real_23cc032/RUN.md) |
| 2026-12-26 21:08:52 | claude-ui | `7dba2ac` | pass | [Keyboard walk after UIX-17/23/38](runs/2026-12-26_210852Z_claude-ui_7dba2ac/RUN.md) |
| 2026-12-26 21:05:31 | runtime | `7dba2ac` | pass | [Runtime tuner and request gate after UIX-17](runs/2026-12-26_210531Z_runtime_7dba2ac/RUN.md) |
| 2026-12-26 21:04:02 | detect | `2ac1911` | partial | [detect](runs/2026-12-26_210402Z_detect_2ac1911/RUN.md) |
| 2026-12-26 21:03:54 | claude-ui | `7dba2ac` | pass | [Interface and browser tests after UIX-17/23/38](runs/2026-12-26_210354Z_claude-ui_7dba2ac/RUN.md) |
| 2026-12-26 21:02:02 | claude-rust | `7dba2ac` | pass | [Desktop job after shared skills, measuring and combined models](runs/2026-12-26_210202Z_claude-rust_7dba2ac/RUN.md) |
| 2026-12-26 21:00:34 | runtime-nxdb-real-models | `ee57a79` | fail | [Real-model tests (CAP-340, 358, 376, 382) on the merged NXDB branch](runs/2026-12-26_210034Z_runtime-nxdb-real-models_ee57a79/RUN.md) |
| 2026-12-26 20:58:23 | runtime-nxdb-crates | `6f734d6` | pass | [Full nexus-runtime and nexus-embodb tests on the merged NXDB branch](runs/2026-12-26_205823Z_runtime-nxdb-crates_6f734d6/RUN.md) |
| 2026-12-26 20:33:20 | engine | `6808b3c` | pass | [Engine, proxy and repository checks of the second safety-claims branch](runs/2026-12-26_203320Z_engine_6808b3c/RUN.md) |
| 2026-12-26 20:33:20 | claude-desktop | `6808b3c` | pass | [Desktop core, page, browser and Lean checks of the second safety-claims branch](runs/2026-12-26_203320Z_claude-desktop_6808b3c/RUN.md) |
| 2026-12-26 20:28:23 | body-and-catdb-runtime-disk | `388859d` | pass | [nexus-runtime programs that need free disk space](runs/2026-12-26_202823Z_body-and-catdb-runtime-disk_388859d/RUN.md) |
| 2026-12-26 20:24:28 | share | `0ebef1f` | pass | [Hub gate with the terminal commands](runs/2026-12-26_202428Z_share_0ebef1f/RUN.md) |
| 2026-12-26 20:23:51 | desktop | `0ebef1f` | fail | [clippy for claude-rust-core](runs/2026-12-26_202351Z_desktop_0ebef1f/RUN.md) |
| 2026-12-26 20:22:08 | desktop | `0ebef1f` | pass | [nexus terminal program and desktop core: all tests](runs/2026-12-26_202208Z_desktop_0ebef1f/RUN.md) |
| 2026-12-26 20:20:48 | body-and-catdb-proxy | `388859d` | pass | [nexus-proxy with the changed category database](runs/2026-12-26_202048Z_body-and-catdb-proxy_388859d/RUN.md) |
| 2026-12-26 20:15:46 | runtime | `2b10ed4` | pass | [The seven runtime test programs again, with 19 GB of free disk](runs/2026-12-26_201546Z_runtime_2b10ed4/RUN.md) |
| 2026-12-26 20:15:46 | ci-steps | `2b10ed4` | pass | [Web packages, Python suite, gateway integration, workflow schema, old desktop crates](runs/2026-12-26_201546Z_ci-steps_2b10ed4/RUN.md) |
| 2026-12-26 20:15:45 | workspace | `2b10ed4` | pass | [cargo test --workspace, all packages but nexus-runtime](runs/2026-12-26_201545Z_workspace_2b10ed4/RUN.md) |
| 2026-12-26 20:15:45 | runtime | `2b10ed4` | partial | [cargo test -p nexus-runtime, all of it, in five parts](runs/2026-12-26_201545Z_runtime_2b10ed4/RUN.md) |
| 2026-12-26 20:11:25 | site | `5a5ac4f` | pass | [Whole engine site after the comparison with main of 26 December, 20:00 UTC](runs/2026-12-26_201125Z_site_5a5ac4f/RUN.md) |
| 2026-12-26 20:01:46 | windows-checks | `e6627d6` | partial | [Windows checks of the safety-claims branch (W-1 to W-18)](runs/2026-12-26_200146Z_windows-checks_e6627d6/RUN.md) |
| 2026-12-26 19:58:14 | body-and-catdb-runtime | `388859d` | fail | [nexus-runtime with the changed database crates](runs/2026-12-26_195814Z_body-and-catdb-runtime_388859d/RUN.md) |
| 2026-12-26 19:55:10 | body-and-catdb | `388859d` | pass | [Embodied databases, category database, site learning and the crates that use them](runs/2026-12-26_195510Z_body-and-catdb_388859d/RUN.md) |
| 2026-12-26 19:55:05 | runtime-nxdb81-real | `127a3d0` | pass | [NXDB-81: prefix files across a restart on Qwen2.5-Coder 1.5B, all four KV formats](runs/2026-12-26_195505Z_runtime-nxdb81-real_127a3d0/RUN.md) |
| 2026-12-26 19:53:46 | claude-rust | `82d413f` | pass | [Roles with two real accounts](runs/2026-12-26_195346Z_claude-rust_82d413f/RUN.md) |
| 2026-12-26 19:51:52 | claude-rust | `82d413f` | pass | [NEXUS Desktop tests job](runs/2026-12-26_195152Z_claude-rust_82d413f/RUN.md) |
| 2026-12-26 19:51:17 | e2e | `82d413f` | pass | [End-to-end tiers 3 and 4, root npm tests](runs/2026-12-26_195117Z_e2e_82d413f/RUN.md) |
| 2026-12-26 19:50:36 | e2e | `82d413f` | pass | [End-to-end tiers 1 and 2](runs/2026-12-26_195036Z_e2e_82d413f/RUN.md) |
| 2026-12-26 19:49:41 | claude-ui | `82d413f` | pass | [Keyboard walk](runs/2026-12-26_194941Z_claude-ui_82d413f/RUN.md) |
| 2026-12-26 19:48:27 | claude-ui | `82d413f` | pass | [Browser test, four parts](runs/2026-12-26_194827Z_claude-ui_82d413f/RUN.md) |
| 2026-12-26 19:47:59 | runtime-nxdb81-formats | `127a3d0` | pass | [NXDB-81: prefix files in every KV page format, bytes and times](runs/2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0/RUN.md) |
| 2026-12-26 19:47:43 | claude-ui | `82d413f` | pass | [Interface tests](runs/2026-12-26_194743Z_claude-ui_82d413f/RUN.md) |
| 2026-12-26 19:38:20 | body-and-catdb | `a7fe5ac` | pass | [Embodied databases, category database, site learning and the crates that use them](runs/2026-12-26_193820Z_body-and-catdb_a7fe5ac/RUN.md) |
| 2026-12-26 19:33:04 | runtime | `6b80194` | pass | [Runtime and proxy on the code of this push](runs/2026-12-26_193304Z_runtime_6b80194/RUN.md) |
| 2026-12-26 19:31:14 | claude-rust | `6b80194` | pass | [NEXUS Desktop CI job, after a fix](runs/2026-12-26_193114Z_claude-rust_6b80194/RUN.md) |
| 2026-12-26 19:28:36 | engine | `02a6932` | pass | [Engine batch on the merged code: library tests, lint and interface](runs/2026-12-26_192836Z_engine_02a6932/RUN.md) |
| 2026-12-26 19:28:07 | claude-rust | `0d67d60` | fail | [NEXUS Desktop CI job, after a fix](runs/2026-12-26_192807Z_claude-rust_0d67d60/RUN.md) |
| 2026-12-26 19:27:33 | claude-ui | `0d67d60` | pass | [Interface tests, after a fix](runs/2026-12-26_192733Z_claude-ui_0d67d60/RUN.md) |
| 2026-12-26 19:24:52 | claude-ui | `bc8e38b` | pass | [Keyboard walk](runs/2026-12-26_192452Z_claude-ui_bc8e38b/RUN.md) |
| 2026-12-26 19:23:42 | claude-ui | `bc8e38b` | pass | [Browser test, four parts](runs/2026-12-26_192342Z_claude-ui_bc8e38b/RUN.md) |
| 2026-12-26 19:23:08 | claude-ui | `bc8e38b` | fail | [Interface tests](runs/2026-12-26_192308Z_claude-ui_bc8e38b/RUN.md) |
| 2026-12-26 19:22:58 | claude-rust | `bc8e38b` | fail | [NEXUS Desktop CI job](runs/2026-12-26_192258Z_claude-rust_bc8e38b/RUN.md) |
| 2026-12-26 19:20:53 | e2e | `5abff26` | pass | [End-to-end tiers 3 and 4, root npm tests](runs/2026-12-26_192053Z_e2e_5abff26/RUN.md) |
| 2026-12-26 19:20:22 | claude-ui | `5abff26` | pass | [Interface tests after merging main, again](runs/2026-12-26_192022Z_claude-ui_5abff26/RUN.md) |
| 2026-12-26 19:19:38 | e2e | `5abff26` | pass | [End-to-end tiers 1 and 2](runs/2026-12-26_191938Z_e2e_5abff26/RUN.md) |
| 2026-12-26 19:17:50 | body-and-catdb | `d98c5a7` | pass | [Embodied databases, category database, site learning and the crates that use them](runs/2026-12-26_191750Z_body-and-catdb_d98c5a7/RUN.md) |
| 2026-12-26 19:17:10 | sheets | `33053cb` | pass | [PR 601 after merging main e6627d6a (606)](runs/2026-12-26_191710Z_sheets_33053cb/RUN.md) |
| 2026-12-26 19:10:28 | ci | `083ad2e` | pass | [The quick checks of the Actions run after the merge with #592](runs/2026-12-26_191028Z_ci_083ad2e/RUN.md) |
| 2026-12-26 19:10:27 | desktop | `083ad2e` | pass | [The window in a real browser after the merge with #592](runs/2026-12-26_191027Z_desktop_083ad2e/RUN.md) |
| 2026-12-26 19:09:46 | desktop | `083ad2e` | pass | [Desktop window tests after the merge with #592](runs/2026-12-26_190946Z_desktop_083ad2e/RUN.md) |
| 2026-12-26 19:07:39 | ci | `85ff3c7` | pass | [The quick checks of the Actions run before the push](runs/2026-12-26_190739Z_ci_85ff3c7/RUN.md) |
| 2026-12-26 19:04:45 | ci | `31256c5` | pass | [End-to-end tiers 1 and 2 after the merge with #606](runs/2026-12-26_190445Z_ci_31256c5-2/RUN.md) |
| 2026-12-26 19:04:45 | ci | `31256c5` | pass | [clippy over the whole workspace after the merge with #606](runs/2026-12-26_190445Z_ci_31256c5/RUN.md) |
| 2026-12-26 19:03:33 | share | `31256c5` | pass | [Newer versions, keys and the publish wizard on a real runtime, after the merge with #606](runs/2026-12-26_190333Z_share_31256c5/RUN.md) |
| 2026-12-26 19:03:31 | share | `31256c5` | pass | [Signed test records and scores by hardware, real adapter and programs](runs/2026-12-26_190331Z_share_31256c5/RUN.md) |
| 2026-12-26 19:03:29 | share | `31256c5` | pass | [Hub gate: two runtimes and a real hub, after the merge with #606](runs/2026-12-26_190329Z_share_31256c5/RUN.md) |
| 2026-12-26 19:02:06 | runtime | `5abff26` | pass | [Runtime and proxy after merging main](runs/2026-12-26_190206Z_runtime_5abff26/RUN.md) |
| 2026-12-26 19:01:10 | desktop | `31256c5` | pass | [Desktop core after the merge with #606](runs/2026-12-26_190110Z_desktop_31256c5/RUN.md) |
| 2026-12-26 19:00:04 | claude-rust | `5abff26` | pass | [NEXUS Desktop CI job](runs/2026-12-26_190004Z_claude-rust_5abff26/RUN.md) |
| 2026-12-26 18:59:58 | runtime-memory | `e9fc09d` | pass | [PR 589 with main merged twice: Rust workspace, release build, E2E tiers, real models](runs/2026-12-26_185958Z_runtime-memory_e9fc09d/RUN.md) |
| 2026-12-26 18:59:44 | share | `31256c5` | pass | [Hub, pack, benchmark and distillation crates after the merge with #606](runs/2026-12-26_185944Z_share_31256c5/RUN.md) |
| 2026-12-26 18:58:07 | claude-ui | `53fbead` | pass | [Keyboard walk after merging main](runs/2026-12-26_185807Z_claude-ui_53fbead/RUN.md) |
| 2026-12-26 18:57:02 | claude-ui | `53fbead` | pass | [Browser test after merging main](runs/2026-12-26_185702Z_claude-ui_53fbead/RUN.md) |
| 2026-12-26 18:56:29 | claude-ui | `53fbead` | fail | [Interface tests after merging main](runs/2026-12-26_185629Z_claude-ui_53fbead/RUN.md) |
| 2026-12-26 18:53:51 | e2e | `0f35106` | pass | [End-to-end tiers 3 and 4, root npm tests](runs/2026-12-26_185351Z_e2e_0f35106/RUN.md) |
| 2026-12-26 18:52:56 | e2e | `0f35106` | pass | [End-to-end tiers 1 and 2](runs/2026-12-26_185256Z_e2e_0f35106/RUN.md) |
| 2026-12-26 18:52:31 | runtime | `31256c5` | pass | [Runtime library and programs after the merge with #606](runs/2026-12-26_185231Z_runtime_31256c5/RUN.md) |
| 2026-12-26 18:47:13 | desktop | `6816b2b` | pass | [The window in a real browser after the merge with #606](runs/2026-12-26_184713Z_desktop_6816b2b/RUN.md) |
| 2026-12-26 18:46:31 | runtime | `6816b2b` | fail | [Runtime library and programs after the merge with #606](runs/2026-12-26_184631Z_runtime_6816b2b/RUN.md) |
| 2026-12-26 18:46:31 | desktop | `6816b2b` | pass | [Desktop window: types, fixtures, translations and unit tests after the merge with #606](runs/2026-12-26_184631Z_desktop_6816b2b/RUN.md) |
| 2026-12-26 18:40:05 | claude-rust | `c61ca41` | pass | [First-run setup suggests the engine built in the same checkout](runs/2026-12-26_184005Z_claude-rust_c61ca41/RUN.md) |
| 2026-12-26 18:38:03 | e2e | `fdb4fbf` | pass | [Rest of the js job and the four end-to-end tiers, after the roadmap link and the contract test were repaired](runs/2026-12-26_183803Z_e2e_fdb4fbf/RUN.md) |
| 2026-12-26 18:37:15 | runtime | `0f35106` | pass | [Runtime and proxy after merging main](runs/2026-12-26_183715Z_runtime_0f35106/RUN.md) |
| 2026-12-26 18:36:10 | scan | `c10647e` | pass | [Secret scan of the engine batch, public test key ignored](runs/2026-12-26_183610Z_scan_c10647e/RUN.md) |
| 2026-12-26 18:36:06 | e2e | `85fcc6b` | fail | [JavaScript job and four end-to-end tiers of the GitHub workflow, run locally before the site pull request](runs/2026-12-26_183606Z_e2e_85fcc6b/RUN.md) |
| 2026-12-26 18:35:09 | scan | `c10647e` | fail | [Secret scan of the engine batch](runs/2026-12-26_183509Z_scan_c10647e/RUN.md) |
| 2026-12-26 18:35:04 | claude-rust | `0f35106` | pass | [NEXUS Desktop CI job](runs/2026-12-26_183504Z_claude-rust_0f35106/RUN.md) |
| 2026-12-26 18:33:21 | claude-ui | `0f35106` | pass | [Keyboard walk](runs/2026-12-26_183321Z_claude-ui_0f35106/RUN.md) |
| 2026-12-26 18:32:17 | claude-ui | `0f35106` | pass | [Browser test, four parts](runs/2026-12-26_183217Z_claude-ui_0f35106/RUN.md) |
| 2026-12-26 18:31:44 | claude-ui | `0f35106` | pass | [Interface tests](runs/2026-12-26_183144Z_claude-ui_0f35106/RUN.md) |
| 2026-12-26 18:31:24 | sheets | `67ebe46` | pass | [Sheet rows after merging main with 602](runs/2026-12-26_183124Z_sheets_67ebe46/RUN.md) |
| 2026-12-26 18:31:21 | site | `85fcc6b` | pass | [Whole engine site at desktop and phone size, after the comparison with main of 26 December 17:00 UTC](runs/2026-12-26_183121Z_site_85fcc6b/RUN.md) |
| 2026-12-26 18:29:39 | lint | `64beeaf` | pass | [Format and clippy for the whole workspace](runs/2026-12-26_182939Z_lint_64beeaf/RUN.md) |
| 2026-12-26 18:27:52 | e2e | `64beeaf` | pass | [E2E tiers 1 and 2, script tests, documentation and coverage checks](runs/2026-12-26_182752Z_e2e_64beeaf/RUN.md) |
| 2026-12-26 18:23:24 | desktop | `64beeaf` | pass | [NEXUS Desktop: where to train a LoRA adapter (LTS-8)](runs/2026-12-26_182324Z_desktop_64beeaf/RUN.md) |
| 2026-12-26 18:13:28 | lora-service | `64beeaf` | pass | [nexus-runtime: LoRA jobs for other machines from the desktop (LTS-8), lessons by demand](runs/2026-12-26_181328Z_lora-service_64beeaf/RUN.md) |
| 2026-12-26 18:10:12 | runtime | `ca4e856` | pass | [Signals of helper programs stay inside; a too long chat gets its reason](runs/2026-12-26_181012Z_runtime_ca4e856/RUN.md) |
| 2026-12-26 18:08:08 | distil | `64beeaf` | pass | [Distillation and LoRA records with the gateway's demand](runs/2026-12-26_180808Z_distil_64beeaf/RUN.md) |
| 2026-12-26 18:01:52 | runtime | `a6430bb` | pass | [runtime_integration again with enough free disk](runs/2026-12-26_180152Z_runtime_a6430bb/RUN.md) |
| 2026-12-26 17:59:14 | runtime | `a6430bb` | pass | [The two runtime test files that stopped for lack of disk, again](runs/2026-12-26_175914Z_runtime_a6430bb/RUN.md) |
| 2026-12-26 17:57:47 | e2e | `a6430bb` | pass | [End-to-end tiers 1 and 2](runs/2026-12-26_175747Z_e2e_a6430bb/RUN.md) |
| 2026-12-26 17:56:58 | claude-rust | `a6430bb` | pass | [NEXUS Desktop CI job](runs/2026-12-26_175658Z_claude-rust_a6430bb/RUN.md) |
| 2026-12-26 17:55:40 | claude-ui | `a6430bb` | pass | [Browser test, four parts](runs/2026-12-26_175540Z_claude-ui_a6430bb/RUN.md) |
| 2026-12-26 17:55:28 | runtime | `920c0dd` | pass | [Sweep, runtime and loading rows: measurements and full local replay of the checks](runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md) |
| 2026-12-26 17:55:00 | claude-ui | `a6430bb` | pass | [Interface unit tests](runs/2026-12-26_175500Z_claude-ui_a6430bb/RUN.md) |
| 2026-12-26 17:45:00 | runtime-ltx-studio | `465aee1` | pass | [LTX batch 2: media recipes, the assistant's queue, Studio's gallery and stored files, room before a refusal, licence lis](runs/2026-12-26_174500Z_runtime-ltx-studio_465aee1/RUN.md) |
| 2026-12-26 17:43:33 | lora-service | `d615c74` | invalid | [INVALID (The test machine had less than 16 GiB of free disk, so the drive safeguard of the runtime refused every step that writes a model: four of the six failed tests name disk-floor, the other two a](runs/2026-12-26_174333Z_lora-service_d615c74/RUN.md) |
| 2026-12-26 17:43:18 | distil | `d615c74` | pass | [Distillation and LoRA records: one release for the command and the desktop](runs/2026-12-26_174318Z_distil_d615c74/RUN.md) |
| 2026-12-26 17:42:04 | runtime-nxdb81 | `b642306` | pass | [NXDB-81: bytes and read time per prefix for f32 rows against an int8 latent form](runs/2026-12-26_174204Z_runtime-nxdb81_b642306/RUN.md) |
| 2026-12-26 17:41:48 | engine | `9579405` | pass | [Real-run bugs, a new Windows identity per helper run, read-only mission runs, totals](runs/2026-12-26_174148Z_engine_9579405/RUN.md) |
| 2026-12-26 17:37:15 | runtime | `b398c9f` | fail | [Runtime and proxy after merging main](runs/2026-12-26_173715Z_runtime_b398c9f/RUN.md) |
| 2026-12-26 17:35:34 | share | `0941190` | pass | [Real runtime gates: newer versions, keys, publishing](runs/2026-12-26_173534Z_share_0941190/RUN.md) |
| 2026-12-26 17:35:11 | claude-rust | `b398c9f` | pass | [NEXUS Desktop CI job](runs/2026-12-26_173511Z_claude-rust_b398c9f/RUN.md) |
| 2026-12-26 17:34:06 | claude-ui | `b398c9f` | pass | [NEXUS Desktop in the browser: projects, photos, memory](runs/2026-12-26_173406Z_claude-ui_b398c9f/RUN.md) |
| 2026-12-26 17:33:34 | claude-ui | `b398c9f` | pass | [Interface: unit tests](runs/2026-12-26_173334Z_claude-ui_b398c9f/RUN.md) |
| 2026-12-26 17:33:25 | share | `0941190` | pass | [Users of the hub library: distillation and benchmark crates](runs/2026-12-26_173325Z_share_0941190/RUN.md) |
| 2026-12-26 17:33:16 | ci | `0941190` | pass | [Clippy over the whole workspace, warnings are errors](runs/2026-12-26_173316Z_ci_0941190/RUN.md) |
| 2026-12-26 17:30:41 | ci | `0941190` | pass | [Quick checks of the Actions workflow, run locally](runs/2026-12-26_173041Z_ci_0941190/RUN.md) |
| 2026-12-26 17:29:48 | ci | `0941190` | fail | [Quick checks of the Actions workflow, run locally](runs/2026-12-26_172948Z_ci_0941190/RUN.md) |
| 2026-12-26 17:27:43 | share | `0941190` | pass | [Hub library and its command: all tests](runs/2026-12-26_172743Z_share_0941190/RUN.md) |
| 2026-12-26 17:25:34 | ci | `acf54d7` | pass | [End-to-end tiers 1 and 2 of the Actions workflow, run locally](runs/2026-12-26_172534Z_ci_acf54d7/RUN.md) |
| 2026-12-26 17:25:24 | share | `acf54d7` | pass | [Two real runtimes and a real hub: collections, works with, reports, and all earlier checks](runs/2026-12-26_172524Z_share_acf54d7/RUN.md) |
| 2026-12-26 17:25:14 | share | `acf54d7` | fail | [Hub library: all tests](runs/2026-12-26_172514Z_share_acf54d7/RUN.md) |
| 2026-12-26 17:22:55 | share | `a42bfc1` | fail | [Two real runtimes and a real hub: collections, works with, reports, and all earlier checks](runs/2026-12-26_172255Z_share_a42bfc1/RUN.md) |
| 2026-12-26 17:22:44 | lora-service | `e98924c` | pass | [nexus-runtime: lessons inside the server, second provider, compared adapters](runs/2026-12-26_172244Z_lora-service_e98924c/RUN.md) |
| 2026-12-26 17:18:48 | desktop | `a42bfc1` | pass | [Desktop core: the parity test again, order repaired](runs/2026-12-26_171848Z_desktop_a42bfc1/RUN.md) |
| 2026-12-26 17:18:42 | lint | `e98924c` | pass | [Format and clippy for the whole workspace](runs/2026-12-26_171842Z_lint_e98924c/RUN.md) |
| 2026-12-26 17:18:18 | desktop | `5c8de66` | fail | [Desktop core: the parity test again after the order of one table was repaired](runs/2026-12-26_171818Z_desktop_5c8de66/RUN.md) |
| 2026-12-26 17:16:15 | desktop | `e98924c` | pass | [NEXUS Desktop: card Lessons between your models](runs/2026-12-26_171615Z_desktop_e98924c/RUN.md) |
| 2026-12-26 17:14:09 | lora-service | `e98924c` | invalid | [INVALID (The system stopped the compiler (signal 9, out of memory: two compilers of about 5 GB each beside a running benchmark). No test ran. Repeated with one compiler at a time: 2026-12-26_172244Z_l](runs/2026-12-26_171409Z_lora-service_e98924c/RUN.md) |
| 2026-12-26 17:13:45 | e2e | `e98924c` | pass | [E2E tiers 1 and 2, script tests, documentation and coverage checks](runs/2026-12-26_171345Z_e2e_e98924c/RUN.md) |
| 2026-12-26 17:13:43 | distil | `e98924c` | pass | [Distillation and LoRA records: repeat, effect, share](runs/2026-12-26_171343Z_distil_e98924c/RUN.md) |
| 2026-12-26 17:12:29 | desktop | `487f893` | fail | [Desktop core: all tests](runs/2026-12-26_171229Z_desktop_487f893-2/RUN.md) |
| 2026-12-26 17:12:29 | desktop | `487f893` | pass | [The window in a real browser, light and dark: collections, works with, report form](runs/2026-12-26_171229Z_desktop_487f893/RUN.md) |
| 2026-12-26 17:11:36 | desktop | `487f893` | pass | [Desktop window: parity fixtures, type check, build and unit tests](runs/2026-12-26_171136Z_desktop_487f893/RUN.md) |
| 2026-12-26 17:11:35 | runtime | `487f893` | pass | [Runtime, hub library and runtime HTTP tests: collections, works with, quant tag, reports](runs/2026-12-26_171135Z_runtime_487f893/RUN.md) |
| 2026-12-26 17:06:54 | e2e | `2421b5a` | pass | [E2E tiers 1 and 2, script tests, documentation and coverage checks](runs/2026-12-26_170654Z_e2e_2421b5a/RUN.md) |
| 2026-12-26 17:05:11 | runtime-nxdb78 | `ced3e62` | pass | [NXDB-78: merge-probe writes the distillation record id into the lineage evidence (recorder ran the test itself)](runs/2026-12-26_170511Z_runtime-nxdb78_ced3e62/RUN.md) |
| 2026-12-26 17:04:51 | runtime-nxdb78 | `ced3e62` | pass | [NXDB-78: merge-probe writes the distillation record id into the lineage evidence](runs/2026-12-26_170451Z_runtime-nxdb78_ced3e62/RUN.md) |
| 2026-12-26 17:01:59 | distil | `2421b5a` | pass | [Distillation and LoRA records: repeat, effect, share](runs/2026-12-26_170159Z_distil_2421b5a/RUN.md) |
| 2026-12-26 17:01:59 | desktop | `2421b5a` | pass | [NEXUS Desktop: card Lessons between your models](runs/2026-12-26_170159Z_desktop_2421b5a/RUN.md) |
| 2026-12-26 17:00:50 | claude-desktop | `1b55740` | pass | [Desktop core, page, packaging and browser checks of the large safety-claims branch](runs/2026-12-26_170050Z_claude-desktop_1b55740/RUN.md) |
| 2026-12-26 17:00:49 | engine | `1b55740` | pass | [Engine, proxy and repository checks of the large safety-claims branch](runs/2026-12-26_170049Z_engine_1b55740/RUN.md) |
| 2026-12-26 16:48:25 | e2e | `fdc75c2` | pass | [End-to-end tiers 1 and 2 after merging main](runs/2026-12-26_164825Z_e2e_fdc75c2/RUN.md) |
| 2026-12-26 16:46:43 | sheets | `0ad2ec0` | pass | [Sheets in results, settings, reports, the agent and the Develop tab](runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| 2026-12-26 16:44:36 | e2e | `938731b` | pass | [End-to-end tiers 1 and 2](runs/2026-12-26_164436Z_e2e_938731b/RUN.md) |
| 2026-12-26 16:44:34 | claude-rust | `938731b` | pass | [Desktop CI job](runs/2026-12-26_164434Z_claude-rust_938731b/RUN.md) |
| 2026-12-26 16:43:38 | claude-ui | `938731b` | pass | [Interface: browser test, all four parts](runs/2026-12-26_164338Z_claude-ui_938731b/RUN.md) |
| 2026-12-26 16:43:12 | claude-ui | `938731b` | pass | [Interface: unit tests](runs/2026-12-26_164312Z_claude-ui_938731b/RUN.md) |
| 2026-12-26 16:42:20 | distil-effect | `64beeaf` | pass | [Public benchmarks without and with the adapter of the kept pilot lesson: worse at maths](runs/2026-12-26_164220Z_distil-effect_64beeaf/RUN.md) |
| 2026-12-26 16:40:41 | site | `1b4a4da` | pass | [Whole engine site at desktop and phone size, final content of the large site pull request](runs/2026-12-26_164041Z_site_1b4a4da/RUN.md) |
| 2026-12-26 16:39:21 | e2e | `1b4a4da` | pass | [JavaScript job and four end-to-end tiers of the GitHub workflow, run locally before the site pull request](runs/2026-12-26_163921Z_e2e_1b4a4da/RUN.md) |
| 2026-12-26 16:31:38 | ci | `661ff43` | pass | [End-to-end tiers 1 and 2 with keeping items, on the merge with #599](runs/2026-12-26_163138Z_ci_661ff43/RUN.md) |
| 2026-12-26 16:27:23 | claude-rust | `070f007` | pass | [NEXUS Desktop checks of ci.yml, merged with the IDE chooser](runs/2026-12-26_162723Z_claude-rust_070f007/RUN.md) |
| 2026-12-26 16:26:43 | share | `661ff43` | pass | [nexus-share after the test folder fix](runs/2026-12-26_162643Z_share_661ff43/RUN.md) |
| 2026-12-26 16:24:28 | e2e | `070f007` | pass | [End-to-end tiers 1 and 2, merged with the IDE chooser](runs/2026-12-26_162428Z_e2e_070f007/RUN.md) |
| 2026-12-26 16:23:37 | site | `188fe3e` | pass | [Every page and lab of the engine site, desktop and phone](runs/2026-12-26_162337Z_site_188fe3e/RUN.md) |
| 2026-12-26 16:23:12 | site | `188fe3e` | pass | [Example programs of the public site against a fresh runtime](runs/2026-12-26_162312Z_site_188fe3e/RUN.md) |
| 2026-12-26 16:22:42 | runtime | `f607789` | fail | [Runtime library, nexus-share and nexus-redact after merging #599](runs/2026-12-26_162242Z_runtime_f607789/RUN.md) |
| 2026-12-26 16:22:42 | desktop | `f607789` | pass | [Desktop core after merging #599](runs/2026-12-26_162242Z_desktop_f607789/RUN.md) |
| 2026-12-26 16:19:43 | desktop | `f607789` | pass | [Browser check after merging #599](runs/2026-12-26_161943Z_desktop_f607789/RUN.md) |
| 2026-12-26 16:19:09 | desktop | `f607789` | pass | [Desktop window after merging #599](runs/2026-12-26_161909Z_desktop_f607789/RUN.md) |
| 2026-12-26 16:15:47 | runtime | `576df40` | pass | [The two programs that met too little free disk space, again](runs/2026-12-26_161547Z_runtime_576df40/RUN.md) |
| 2026-12-26 16:15:28 | share | `576df40` | pass | [Hub gate with keeping items (CSH-51, CSH-52)](runs/2026-12-26_161528Z_share_576df40/RUN.md) |
| 2026-12-26 16:15:22 | claude-ui | `070f007` | pass | [NEXUS Desktop in the browser, merged with the IDE chooser](runs/2026-12-26_161522Z_claude-ui_070f007/RUN.md) |
| 2026-12-26 16:14:40 | runtime | `576df40` | fail | [Runtime with keeping items (CSH-51, CSH-52), after merging main](runs/2026-12-26_161440Z_runtime_576df40/RUN.md) |
| 2026-12-26 16:10:50 | distill-lesson | `a4f105a` | invalid | [DST-PC-1: long lesson, cut off by a Windows Update restart](runs/2026-12-26_161050Z_distill-lesson_a4f105a/RUN.md) |
| 2026-12-26 16:10:49 | contained-tools | `f15c6ef` | pass | [Peer spaces part B: tool server under gVisor](runs/2026-12-26_161049Z_contained-tools_f15c6ef/RUN.md) |
| 2026-12-26 16:10:44 | safety-sandbox | `fcc3447` | partial | [FSC-PC-17: Windows sandbox by hand and by its test](runs/2026-12-26_161044Z_safety-sandbox_fcc3447/RUN.md) |
| 2026-12-26 16:10:43 | safety-cli | `fcc3447` | pass | [FSC-PC-5 and 6: refused shell and one question](runs/2026-12-26_161043Z_safety-cli_fcc3447/RUN.md) |
| 2026-12-26 16:10:42 | safety-core | `fcc3447` | fail | [FSC-PC-3: core tests on Windows](runs/2026-12-26_161042Z_safety-core_fcc3447/RUN.md) |
| 2026-12-26 16:10:25 | ltx-video | `fcc3447` | pass | [LTX-PC-4: fast picture engine on the RX 7900 XT](runs/2026-12-26_161025Z_ltx-video_fcc3447/RUN.md) |
| 2026-12-26 16:10:13 | share | `576df40` | pass | [nexus-share, nexus-distil and nexus-bench with the store limit (CSH-52), after merging main](runs/2026-12-26_161013Z_share_576df40/RUN.md) |
| 2026-12-26 16:03:40 | desktop | `a516882` | pass | [Browser check with keeping items (CSH-51, CSH-52)](runs/2026-12-26_160340Z_desktop_a516882/RUN.md) |
| 2026-12-26 16:03:04 | desktop | `a516882` | pass | [Desktop window with keeping items (CSH-51, CSH-52), after merging main](runs/2026-12-26_160304Z_desktop_a516882/RUN.md) |
| 2026-12-26 16:01:19 | desktop | `a516882` | pass | [Desktop core with keeping items (CSH-51, CSH-52), after merging main](runs/2026-12-26_160119Z_desktop_a516882/RUN.md) |
| 2026-12-26 15:55:09 | claude-ui | `a53affe` | pass | [NEXUS Desktop browser test on the merged tree](runs/2026-12-26_155509Z_claude-ui_a53affe/RUN.md) |
| 2026-12-26 15:52:32 | e2e | `a53affe` | pass | [End-to-end tiers after the merge](runs/2026-12-26_155232Z_e2e_a53affe/RUN.md) |
| 2026-12-26 15:41:54 | e2e | `e64f10d` | pass | [E2E tiers 1 and 2 and the Python tests before the merge of the LoRA service](runs/2026-12-26_154154Z_e2e_e64f10d/RUN.md) |
| 2026-12-26 15:37:31 | claude-ui | `a53affe` | invalid | [INVALID (The output folder of the test script was missing, so no browser check ran. Repeated as 2026-12-26_155509Z_claude-ui_a53affe, which passed.): Browser test after the merge](runs/2026-12-26_153731Z_claude-ui_a53affe/RUN.md) |
| 2026-12-26 15:34:53 | claude-rust | `a53affe` | pass | [Desktop job after the merge](runs/2026-12-26_153453Z_claude-rust_a53affe/RUN.md) |
| 2026-12-26 15:30:47 | embodb-packs | `fcc3447` | pass | [NXDB-101: pack texts are read from named fields only, and the NXDB-96 merge probe has a command](runs/2026-12-26_153047Z_embodb-packs_fcc3447/RUN.md) |
| 2026-12-26 15:26:48 | distil | `51adf66` | pass | [After the merge of main: nexus-distil, nexus-share, nexus-detect, nexus-bench and the runtime programs around LoRA jobs](runs/2026-12-26_152648Z_distil_51adf66/RUN.md) |
| 2026-12-26 15:25:05 | share | `12526c4` | pass | [Hub client against a real hub, after the merge with #594](runs/2026-12-26_152505Z_share_12526c4/RUN.md) |
| 2026-12-26 15:21:15 | claude-ui | `28b1a30` | pass | [Window: type check, unit tests, build and the browser test](runs/2026-12-26_152115Z_claude-ui_28b1a30/RUN.md) |
| 2026-12-26 15:21:15 | claude-rust | `28b1a30` | pass | [Core library with the chooser, the hand-off folder and the secret check](runs/2026-12-26_152115Z_claude-rust_28b1a30/RUN.md) |
| 2026-12-26 15:11:23 | runtime | `909f86b` | pass | [Runtime tests that need free disk, run again](runs/2026-12-26_151123Z_runtime_909f86b/RUN.md) |
| 2026-12-26 15:10:06 | roadmap | `e23da89` | pass | [Roadmap check list with folded rows](runs/2026-12-26_151006Z_roadmap_e23da89/RUN.md) |
| 2026-12-26 15:09:17 | desktop | `12526c4` | pass | [Desktop core after the merge with #594](runs/2026-12-26_150917Z_desktop_12526c4/RUN.md) |
| 2026-12-26 15:09:06 | claude-rust | `dd4477c` | pass | [Command line for outside agents, secret list, share packages and category database on Windows](runs/2026-12-26_150906Z_claude-rust_dd4477c-2/RUN.md) |
| 2026-12-26 15:09:06 | claude-rust | `dd4477c` | partial | [Sharing folder, waiting notes and secret check on Windows: core library](runs/2026-12-26_150906Z_claude-rust_dd4477c/RUN.md) |
| 2026-12-26 15:08:06 | runtime | `12526c4` | pass | [Runtime after the merge with the new check in front of every route (#594)](runs/2026-12-26_150806Z_runtime_12526c4/RUN.md) |
| 2026-12-26 15:01:33 | claude-rust | `2ccec09` | pass | [Choose your IDE on Windows: 24 tests and a real start of a stand-in program](runs/2026-12-26_150133Z_claude-rust_2ccec09/RUN.md) |
| 2026-12-26 14:57:48 | ci | `0afaa7d` | pass | [End-to-end tiers 1 and 2 of the Actions workflow, run locally](runs/2026-12-26_145748Z_ci_0afaa7d/RUN.md) |
| 2026-12-26 14:55:58 | runtime | `d87a3c4` | pass | [Local request gate: engine, proxy, router, desktop, end-to-end and real-model tests](runs/2026-12-26_145558Z_runtime_d87a3c4/RUN.md) |
| 2026-12-26 14:53:18 | runtime | `6bc547f` | pass | [nexus-runtime: the real-model test program (CAP-340, 358, 376, 382, SWP-R10) as CI runs it](runs/2026-12-26_145318Z_runtime_6bc547f/RUN.md) |
| 2026-12-26 14:49:42 | runtime | `5231bc4` | pass | [The two test programs that failed for lack of disk space, with more free space](runs/2026-12-26_144942Z_runtime_5231bc4/RUN.md) |
| 2026-12-26 14:49:23 | runtime | `1f7120b` | pass | [nexus-runtime: the 7 test programs that had met the free-space guard, run again with free space](runs/2026-12-26_144923Z_runtime_1f7120b/RUN.md) |
| 2026-12-26 14:39:13 | runtime | `5231bc4` | fail | [Server and lab tests around the community routes](runs/2026-12-26_143913Z_runtime_5231bc4/RUN.md) |
| 2026-12-26 14:37:59 | fourth-mode-caps | `16a5fce` | pass | [Fourth mode: proxy engine columns incl. GET cancel (CAP-16360, 16385)](runs/2026-12-26_143759Z_fourth-mode-caps_16a5fce/RUN.md) |
| 2026-12-26 14:37:48 | ci | `5231bc4` | pass | [Quick checks of the Actions workflow, run locally (CSH-28, 47, 50, 54, 57)](runs/2026-12-26_143748Z_ci_5231bc4/RUN.md) |
| 2026-12-26 14:34:26 | share | `5231bc4` | pass | [Items in use on a real runtime with three real public adapters, on the merged code (CSH-46, 48, 60)](runs/2026-12-26_143426Z_share_5231bc4/RUN.md) |
| 2026-12-26 14:34:21 | share | `5231bc4` | pass | [A newer version of an installed item on a real runtime (CSH-47)](runs/2026-12-26_143421Z_share_5231bc4/RUN.md) |
| 2026-12-26 14:34:05 | share | `5231bc4` | pass | [Hub client against a real hub, with packs, publishers and votes (CSH-10, 18, 37, 43, 50, 54, 57)](runs/2026-12-26_143405Z_share_5231bc4/RUN.md) |
| 2026-12-26 14:33:53 | share | `5231bc4` | pass | [Signed test records on real programs, with two real lessons and a real benchmark (CSH-28)](runs/2026-12-26_143353Z_share_5231bc4/RUN.md) |
| 2026-12-26 14:27:22 | desktop | `5231bc4` | pass | [Desktop core and terminal program (CSH-28, 47, 50, 54, 57)](runs/2026-12-26_142722Z_desktop_5231bc4/RUN.md) |
| 2026-12-26 14:26:53 | fourth-mode-caps | `522753f` | pass | [Fourth mode: 42 developer-API rows (streamed-answer gates, cancel, proxy canary)](runs/2026-12-26_142653Z_fourth-mode-caps_522753f/RUN.md) |
| 2026-12-26 14:26:41 | share | `5231bc4` | pass | [Share, bench and distillation record readers (CSH-28, 47, 50, 54, 57)](runs/2026-12-26_142641Z_share_5231bc4/RUN.md) |
| 2026-12-26 14:26:08 | runtime | `5231bc4` | pass | [Runtime library, share routes over HTTP and outgoing-connection audit (CSH-28, 47, 50, 54, 57)](runs/2026-12-26_142608Z_runtime_5231bc4/RUN.md) |
| 2026-12-26 14:24:17 | runtime | `e692ed2` | fail | [nexus-runtime: the whole package with the LoRA provider, requester and offers](runs/2026-12-26_142417Z_runtime_e692ed2/RUN.md) |
| 2026-12-26 14:24:15 | distil | `e692ed2` | pass | [nexus-distil: unit and program tests with the provider's offer for a training board](runs/2026-12-26_142415Z_distil_e692ed2/RUN.md) |
| 2026-12-26 14:23:46 | catdb | `5e71a77` | pass | [Category database: folder guess as a hint; tests and routing-mode benchmark](runs/2026-12-26_142346Z_catdb_5e71a77/RUN.md) |
| 2026-12-26 14:22:16 | claude-rust-installer | `0392c51` | pass | [Linux steps of claude-desktop.yml: installer, installed-app window check, glibc check](runs/2026-12-26_142216Z_claude-rust-installer_0392c51/RUN.md) |
| 2026-12-26 14:21:30 | federation | `ce4944a` | pass | [Federated databases with real Postgres and MariaDB servers, after the longer start time](runs/2026-12-26_142130Z_federation_ce4944a/RUN.md) |
| 2026-12-26 14:21:24 | claude-ui | `e41fda3` | pass | [NEXUS Desktop UI tests and the Models > Loaded page](runs/2026-12-26_142124Z_claude-ui_e41fda3/RUN.md) |
| 2026-12-26 14:21:23 | rust-workspace | `e41fda3` | pass | [Whole Rust workspace and real-model tests](runs/2026-12-26_142123Z_rust-workspace_e41fda3/RUN.md) |
| 2026-12-26 14:19:40 | desktop | `5231bc4` | pass | [Desktop page in a real browser, with My community items (CSH-46, CSH-48)](runs/2026-12-26_141940Z_desktop_5231bc4/RUN.md) |
| 2026-12-26 14:19:10 | desktop | `5231bc4` | pass | [Desktop page with My community items: types, build, texts, unit tests (CSH-46, CSH-48)](runs/2026-12-26_141910Z_desktop_5231bc4/RUN.md) |
| 2026-12-26 14:14:25 | e2e | `909f86b` | pass | [End-to-end tiers 1 and 2](runs/2026-12-26_141425Z_e2e_909f86b/RUN.md) |
| 2026-12-26 14:14:11 | runtime | `909f86b` | fail | [Runtime and proxy tests, fmt and clippy](runs/2026-12-26_141411Z_runtime_909f86b/RUN.md) |
| 2026-12-26 14:13:26 | e2e-tiers | `e41fda3` | pass | [E2E tiers 1-4 and gateway integration](runs/2026-12-26_141326Z_e2e-tiers_e41fda3/RUN.md) |
| 2026-12-26 14:13:23 | runtime-memory | `e41fda3` | pass | [Loaded-model memory before and after](runs/2026-12-26_141323Z_runtime-memory_e41fda3/RUN.md) |
| 2026-12-26 14:06:28 | claude-rust | `909f86b` | pass | [Desktop CI job, step by step](runs/2026-12-26_140628Z_claude-rust_909f86b/RUN.md) |
| 2026-12-26 14:05:31 | claude-ui | `909f86b` | pass | [claude-ui](runs/2026-12-26_140531Z_claude-ui_909f86b/RUN.md) |
| 2026-12-26 14:04:59 | claude-ui | `909f86b` | pass | [claude-ui](runs/2026-12-26_140459Z_claude-ui_909f86b/RUN.md) |
| 2026-12-26 13:59:08 | runtime | `b736f35` | invalid | [INVALID (The container's disk was full while the test programs were linked (No space left on device), so the build ended before any test ran. The run says nothing about the code. The package is tested](runs/2026-12-26_135908Z_runtime_b736f35/RUN.md) |
| 2026-12-26 13:59:03 | distil | `b736f35` | pass | [nexus-distil: unit and program tests with claims, results, verdicts and the choice of a provider](runs/2026-12-26_135903Z_distil_b736f35/RUN.md) |
| 2026-12-26 13:44:34 | lora-service | `b736f35` | pass | [LTS-3/LTS-4 gate: a LoRA job from request to accepted adapter with a real model](runs/2026-12-26_134434Z_lora-service_b736f35/RUN.md) |
| 2026-12-26 13:40:00 | distil | `fcc3447` | pass | [LTS-PC-1: nexus-distil on the owner's Windows PC](runs/2026-12-26_134000Z_distil_fcc3447/RUN.md) |
| 2026-12-26 13:32:00 | runtime-media-plan | `fcc3447` | pass | [LTX-PC-4: fast SD-Turbo kernels on a Windows PC without AVX-512](runs/2026-12-26_133200Z_runtime-media-plan_fcc3447/RUN.md) |
| 2026-12-26 13:21:28 | e2e | `e098c86` | pass | [End-to-end tiers 1 and 2](runs/2026-12-26_132128Z_e2e_e098c86/RUN.md) |
| 2026-12-26 13:11:03 | site | `e4d55fb` | pass | [Documentation site: the guides, the home page and the lists in a real browser](runs/2026-12-26_131103Z_site_e4d55fb/RUN.md) |
| 2026-12-26 13:06:32 | site | `e4d55fb` | fail | [Documentation site: every page opened in a real browser, page checks, site tools](runs/2026-12-26_130632Z_site_e4d55fb/RUN.md) |
| 2026-12-26 13:05:59 | claude-rust | `e098c86` | pass | [NEXUS Desktop CI job replayed: typecheck, words, contrast, shell and core tests](runs/2026-12-26_130559Z_claude-rust_e098c86/RUN.md) |
| 2026-12-26 13:05:16 | ci-replay | `e4d55fb` | pass | [GitHub end-to-end job run on a cloud machine: suite check, Track 2 tests, four tiers](runs/2026-12-26_130516Z_ci-replay_e4d55fb/RUN.md) |
| 2026-12-26 13:03:46 | claude-ui | `e098c86` | pass | [NEXUS Desktop interface in Chromium: every view, setup, goals, search, pickers, light and dark, axe-core](runs/2026-12-26_130346Z_claude-ui_e098c86/RUN.md) |
| 2026-12-26 13:03:08 | claude-ui | `395f2d4` | pass | [claude-ui unit tests with pickers, schema forms, places and the text-box gate](runs/2026-12-26_130308Z_claude-ui_395f2d4/RUN.md) |
| 2026-12-26 12:57:13 | lora-dp | `d22ddcc` | pass | [Spread of the private-training test: 300 learning runs and 300 noise-only runs](runs/2026-12-26_125713Z_lora-dp_d22ddcc/RUN.md) |
| 2026-12-26 12:57:00 | runtime-ltx-sana | `1c78f1d` | pass | [LTX-E31 step 1 and LTX-E33: native Sana-Sprint engine against the authors' code, the job planner, and the whole workflow](runs/2026-12-26_125700Z_runtime-ltx-sana_1c78f1d/RUN.md) |
| 2026-12-26 12:56:33 | site-workflows | `e050d6d` | pass | [The commands of the site guide 'Workflows and missions' against a real nexus-proxy](runs/2026-12-26_125633Z_site-workflows_e050d6d/RUN.md) |
| 2026-12-22 19:04:06 | runtime-nxdb49-heal-real-pc | `0bc2a85` | pass | [PC-NXDB-49-3: a grown 1.5B model after one short training round, against its source and against a model from scratch, on](runs/2026-12-22_190406Z_runtime-nxdb49-heal-real-pc_0bc2a85/RUN.md) |
| 2026-12-22 19:01:01 | approval-desktop | `1f3e627` | pass | [Ask me first for tools you run yourself, with the real gateway and proxy; sandbox labels](runs/2026-12-22_190101Z_approval-desktop_1f3e627/RUN.md) |
| 2026-12-22 18:58:33 | ci-rust-toolchain | `4bbd624` | pass | [Container files on the pinned Rust release: the check, two image builds, the STUN server image run as documented, IPv4 a](runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/RUN.md) |
| 2026-12-22 18:48:33 | runtime | `9126202` | pass | [P2P-AI profile keeps the owner's databases and its reply limit; daily minutes hold while a model loads](runs/2026-12-22_184833Z_runtime_9126202/RUN.md) |
| 2026-12-22 18:48:09 | distil | `117a282` | pass | [LTS-2: lock, format, tests and lint of nexus-distil, roadmap checks](runs/2026-12-22_184809Z_distil_117a282/RUN.md) |
| 2026-12-22 18:47:55 | distil | `117a282` | pass | [LTS-2: gate of the data hand-over with the real program and the GSM8K training rows](runs/2026-12-22_184755Z_distil_117a282/RUN.md) |
| 2026-12-22 18:46:30 | docs | `58681df` | pass | [Docs and site checks after the letter and plan update for the fork's Windows test build (FQK)](runs/2026-12-22_184630Z_docs_58681df/RUN.md) |
| 2026-12-22 18:28:40 | runtime-bml | `e58dae0` | pass | [Big models whose memory copy does not fit run from the file (BML-12); IQ4_XS, Q3_K_M and IQ2_M measured](runs/2026-12-22_182840Z_runtime-bml_e58dae0/RUN.md) |
| 2026-12-22 18:25:55 | runtime-media-plan | `66a80cc` | partial | [LTX-E32: fast SD-Turbo kernels against the default, pictures, times and memory](runs/2026-12-22_182555Z_runtime-media-plan_66a80cc/RUN.md) |
| 2026-12-22 18:12:06 | site | `69c13e9` | pass | [Public site and compose file after the build instructions were corrected](runs/2026-12-22_181206Z_site_69c13e9/RUN.md) |
| 2026-12-22 18:10:29 | runtime | `de5ce38` | pass | [Runtime after joining main again: library, community items, adapters, desktop routes, streamed tool calls (CSH-46, CSH-4](runs/2026-12-22_181029Z_runtime_de5ce38/RUN.md) |
| 2026-12-22 18:10:29 | desktop | `de5ce38` | pass | [Desktop core after joining main again: community items beside the new settings import (CSH-46, CSH-48)](runs/2026-12-22_181029Z_desktop_de5ce38/RUN.md) |
| 2026-12-22 18:09:17 | share | `de5ce38` | pass | [Share and redaction crates, format check and documentation checks after joining main again (CSH-46, CSH-48, CSH-60)](runs/2026-12-22_180917Z_share_de5ce38/RUN.md) |
| 2026-12-22 18:06:08 | runtime | `45dc2be` | pass | [The real GGUF adapter equals its merged model: SmolLM2 135M, 32 and 16 bit file, on both forms of the base (CSH-60)](runs/2026-12-22_180608Z_runtime_45dc2be/RUN.md) |
| 2026-12-22 18:02:21 | runtime | `45dc2be` | fail | [Real public adapters equal their merged models: 12 for Qwen2.5 0.5B, 3 for SmolLM2 135M (CSH-60)](runs/2026-12-22_180221Z_runtime_45dc2be/RUN.md) |
| 2026-12-22 18:01:41 | browser-agent | `32df4c1` | pass | [Browser agent: repeats reach the person, and the write gate holds in more places](runs/2026-12-22_180141Z_browser-agent_32df4c1/RUN.md) |
| 2026-12-22 17:59:13 | child-safety-nti154 | `bddc814` | pass | [child-safety-nti154](runs/2026-12-22_175913Z_child-safety-nti154_bddc814/RUN.md) |
| 2026-12-22 17:57:32 | runtime | `45dc2be` | pass | [The five runtime test programs that stopped for lack of free disk space, again (CSH-46, CSH-48, CSH-60)](runs/2026-12-22_175732Z_runtime_45dc2be/RUN.md) |
| 2026-12-22 17:57:01 | site | `ff01dab` | pass | [Public site: checker for commands, options, routes and variables on pages](runs/2026-12-22_175701Z_site_ff01dab/RUN.md) |
| 2026-12-22 17:53:55 | share | `45dc2be` | pass | [Community sharing crates on the joined tree: share, redact, swarm, bench, distil, ollama (CSH-46, CSH-48, CSH-60)](runs/2026-12-22_175355Z_share_45dc2be/RUN.md) |
| 2026-12-22 17:53:51 | runtime | `45dc2be` | fail | [Runtime with community items in use: the whole library and 29 server and program tests (CSH-46, CSH-48, CSH-60)](runs/2026-12-22_175351Z_runtime_45dc2be/RUN.md) |
| 2026-12-22 17:52:20 | child-safety-nti154-before | `bddc814` | pass | [child-safety-nti154-before](runs/2026-12-22_175220Z_child-safety-nti154-before_bddc814/RUN.md) |
| 2026-12-22 17:50:10 | runtime | `7aae4f0` | pass | [Streamed /api/chat with tools answers with tool calls (NBS-57)](runs/2026-12-22_175010Z_runtime_7aae4f0/RUN.md) |
| 2026-12-22 17:49:35 | front-matter-nti152-unit | `7ba3a3e` | pass | [front-matter-nti152-unit](runs/2026-12-22_174935Z_front-matter-nti152-unit_7ba3a3e/RUN.md) |
| 2026-12-22 17:48:32 | desktop | `45dc2be` | fail | [Desktop page in a real browser, with My community items (CSH-46, CSH-48)](runs/2026-12-22_174832Z_desktop_45dc2be/RUN.md) |
| 2026-12-22 17:47:55 | desktop | `45dc2be` | pass | [Desktop page with My community items: types, build, texts, unit tests (CSH-46, CSH-48)](runs/2026-12-22_174755Z_desktop_45dc2be/RUN.md) |
| 2026-12-22 17:45:22 | share | `45dc2be` | pass | [Community items in use on a real runtime, with three real public adapters (CSH-46, CSH-48, CSH-60)](runs/2026-12-22_174522Z_share_45dc2be/RUN.md) |
| 2026-12-22 17:45:22 | desktop | `45dc2be` | pass | [Desktop core with community items: bridge, questions, command line (CSH-46, CSH-48)](runs/2026-12-22_174522Z_desktop_45dc2be/RUN.md) |
| 2026-12-22 17:33:20 | claude-rust | `1b2d705` | pass | [Settings import: what you allow is what is saved](runs/2026-12-22_173320Z_claude-rust_1b2d705/RUN.md) |
| 2026-12-22 17:27:03 | site | `312f5a5` | pass | [Engine site: start pages, five guides and the checked lab format (after the test fix)](runs/2026-12-22_172703Z_site_312f5a5/RUN.md) |
| 2026-12-22 17:26:09 | site | `312f5a5` | fail | [Engine site: start pages, five guides and the checked lab format](runs/2026-12-22_172609Z_site_312f5a5/RUN.md) |
| 2026-12-22 17:19:15 | front-matter-nti152 | `8f76568` | fail | [front-matter-nti152](runs/2026-12-22_171915Z_front-matter-nti152_8f76568/RUN.md) |
| 2026-12-22 17:12:18 | browser-agent | `2e6e6a9` | pass | [Browser agent in the installers, and why a browser does not start](runs/2026-12-22_171218Z_browser-agent_2e6e6a9/RUN.md) |
| 2026-12-22 17:04:04 | claude-rust | `56b7b4d` | pass | [Settings import plan and 9router save question: every change is named](runs/2026-12-22_170404Z_claude-rust_56b7b4d/RUN.md) |
| 2026-12-22 16:46:36 | runtime-bml | `b1e524c` | pass | [Q2_K files in place by default (BML-1), and a client's thinking budget through the 9router gateway (BML-11)](runs/2026-12-22_164636Z_runtime-bml_b1e524c/RUN.md) |
| 2026-12-22 16:44:48 | runtime | `2b99292` | pass | [Category database on /api/chat, daily minutes of autonomous lessons](runs/2026-12-22_164448Z_runtime_2b99292/RUN.md) |
| 2026-12-22 16:41:03 | bench | `1a699c7` | pass | [Unit tests: escalation in decide, model pick, decision options, the comparison script (NBS-48, NXDB-74)](runs/2026-12-22_164103Z_bench_1a699c7/RUN.md) |
| 2026-12-22 16:31:35 | bench | `1a699c7` | pass | [Escalation measured: Qwen2.5 0.5B alone, 1.5B alone, and 0.5B asking 1.5B when unsure (300 test questions)](runs/2026-12-22_163135Z_bench_1a699c7/RUN.md) |
| 2026-12-22 16:27:22 | runtime | `dd65dea` | pass | [Library tests of every helper that runs in a sandbox, and of the list of system calls](runs/2026-12-22_162722Z_runtime_dd65dea/RUN.md) |
| 2026-12-22 16:27:18 | runtime | `dd65dea` | pass | [The runtime's isolation, supervisor and converter tests after the sandbox fix](runs/2026-12-22_162718Z_runtime_dd65dea/RUN.md) |
| 2026-12-22 16:26:21 | fleet-log-pc | `0bc2a85` | pass | [SHP-PC-N1: fleet log and keeper](runs/2026-12-22_162621Z_fleet-log-pc_0bc2a85/RUN.md) |
| 2026-12-22 16:26:19 | distill-items-pc | `87f2796` | pass | [Question set line endings on Windows](runs/2026-12-22_162619Z_distill-items-pc_87f2796/RUN.md) |
| 2026-12-22 16:26:18 | runtime-tools-pc | `5e7e037` | pass | [PRC-19b: native tool calls on three model families](runs/2026-12-22_162618Z_runtime-tools-pc_5e7e037/RUN.md) |
| 2026-12-22 16:26:17 | runtime-lowbit-pc | `089cf17` | pass | [BML-PC-1 rerun: IQ3_XS and Q2_K, native against default](runs/2026-12-22_162617Z_runtime-lowbit-pc_089cf17/RUN.md) |
| 2026-12-22 16:25:29 | runtime | `dd65dea` | pass | [Sandbox refusals after the fix: every sandbox refuses what it promises, the helpers still work](runs/2026-12-22_162529Z_runtime_dd65dea/RUN.md) |
| 2026-12-22 16:23:40 | bench | `1a699c7` | pass | [Escalation in nexus-runtime decide: built binaries, tiny models, and two real models (Qwen2.5 0.5B and 1.5B) with timing](runs/2026-12-22_162340Z_bench_1a699c7/RUN.md) |
| 2026-12-22 16:18:35 | front-matter-nti152 | `8f76568` | invalid | [INVALID (Incomplete: the recorder's default one-hour limit stopped it (exit 124) after 40 of 48 documents, so it has no score. Its saved answers were kept unread and completed by 2026-12-22_171915Z.):](runs/2026-12-22_161835Z_front-matter-nti152_8f76568/RUN.md) |
| 2026-12-22 16:17:24 | front-matter-nti152 | `8f76568` | invalid | [INVALID (The gate script stopped at start because its work folder already existed. No document was rendered, converted or sent to the model, so the held-out set stayed unseen. The real first run follo](runs/2026-12-22_161724Z_front-matter-nti152_8f76568/RUN.md) |
| 2026-12-22 16:16:04 | site | `bd93670` | pass | [Public site after the browser guide update](runs/2026-12-22_161604Z_site_bd93670/RUN.md) |
| 2026-12-22 16:13:30 | bench | `9d09f01` | fail | [Escalation in nexus-runtime decide: built binaries, tiny models, and two real models (Qwen2.5 0.5B and 1.5B) with timing](runs/2026-12-22_161330Z_bench_9d09f01/RUN.md) |
| 2026-12-22 16:11:56 | bench | `9d09f01` | fail | [Escalation in nexus-runtime decide: built binaries, tiny models, and two real models (Qwen2.5 0.5B and 1.5B) with timing](runs/2026-12-22_161156Z_bench_9d09f01/RUN.md) |
| 2026-12-22 16:05:00 | runtime-media-plan | `e31bc61` | pass | [LTX-PC-2: the media planner's cloud law against 25 real SD-Turbo pictures on the owner's Windows PC](runs/2026-12-22_160500Z_runtime-media-plan_e31bc61/RUN.md) |
| 2026-12-22 16:03:50 | browser-agent | `e504d1d` | pass | [Browser write gate covers WebSockets, workers, nested frames, pop-ups and WebRTC; the run report masks typed secrets](runs/2026-12-22_160350Z_browser-agent_e504d1d/RUN.md) |
| 2026-12-22 16:00:33 | site | `4fa9230` | pass | [Engine site: guides after the sandbox and Ask me first fixes](runs/2026-12-22_160033Z_site_4fa9230/RUN.md) |
| 2026-12-22 15:59:48 | bench | `c8d56c6` | pass | [nexus-bench and nexus-share: tests, format, clippy and the F-20 static scans on the merged tree](runs/2026-12-22_155948Z_bench_c8d56c6/RUN.md) |
| 2026-12-22 15:55:27 | runtime | `012e10d` | pass | [Runtime tests that use the catalog index, after the score fix, on the merged tree](runs/2026-12-22_155527Z_runtime_012e10d/RUN.md) |
| 2026-12-22 15:51:01 | local-only-http | `4405d09` | pass | [local-only-http](runs/2026-12-22_155101Z_local-only-http_4405d09/RUN.md) |
| 2026-12-22 15:50:55 | release-chat-leak | `4976515` | fail | [release-chat-leak](runs/2026-12-22_155055Z_release-chat-leak_4976515/RUN.md) |
| 2026-12-22 15:40:31 | mcp-gateway | `75575ae` | pass | [Ask me first on read-only tools: gateway, CLI and live proxy check](runs/2026-12-22_154031Z_mcp-gateway_75575ae/RUN.md) |
| 2026-12-22 15:40:09 | site | `6e6f1a6` | pass | [Site diagrams keep their signs, long formulas fit a phone](runs/2026-12-22_154009Z_site_6e6f1a6/RUN.md) |
| 2026-12-22 15:38:11 | site | `8f6de58` | pass | [Site diagrams keep their < and > signs](runs/2026-12-22_153811Z_site_8f6de58/RUN.md) |
| 2026-12-22 15:35:54 | bench | `da3b86c` | pass | [Hugging Face job of nexus-p2p-network with the strict nexus-bench, provider waits when Hugging Face says too many reques](runs/2026-12-22_153554Z_bench_da3b86c/RUN.md) |
| 2026-12-22 15:32:09 | claude-rust | `b2740c8` | pass | [Dialogs name the real protection; --sandbox on refuses without a sandbox](runs/2026-12-22_153209Z_claude-rust_b2740c8/RUN.md) |
| 2026-12-22 15:30:41 | tools-mender | `e31bc61` | pass | [LTX-PC-1: the conflict mender on a Windows checkout with CRLF line ends](runs/2026-12-22_153041Z_tools-mender_e31bc61/RUN.md) |
| 2026-12-22 15:30:00 | bench | `da3b86c` | fail | [Own-model scoring, swarm-work and the Hugging Face job again, after the three failures of 2026-12-22_151529Z_bench_da3b8](runs/2026-12-22_153000Z_bench_da3b86c/RUN.md) |
| 2026-12-22 15:23:26 | runtime-bml | `f511157` | pass | [BML-11: thinking cap on Anthropic requests, and keep-alives that reach dialect clients](runs/2026-12-22_152326Z_runtime-bml_f511157/RUN.md) |
| 2026-12-22 15:23:26 | runtime-bml | `d2c5720` | fail | [BML-11: two earlier runs of the real-model tests, with the failures that led to fixes](runs/2026-12-22_152326Z_runtime-bml_d2c5720/RUN.md) |
| 2026-12-22 15:21:39 | site | `c3fc33f` | pass | [Site and documentation checks after the documentation corrections](runs/2026-12-22_152139Z_site_c3fc33f/RUN.md) |
| 2026-12-22 15:18:21 | site | `d8f6790` | pass | [Site and documentation checks after the documentation corrections](runs/2026-12-22_151821Z_site_d8f6790/RUN.md) |
| 2026-12-22 15:15:29 | bench | `da3b86c` | fail | [Checks with a real model and the five checks of nexus-p2p-network, on the strict nexus-bench command line (NBS-56)](runs/2026-12-22_151529Z_bench_da3b86c/RUN.md) |
| 2026-12-22 15:14:40 | runtime-ltx-sana | `488b82f` | pass | [LTX-E31 step 0: Sana-Sprint 0.6B and Sana 0.6B against SD-Turbo in the reference code, on the CPU](runs/2026-12-22_151440Z_runtime-ltx-sana_488b82f/RUN.md) |
| 2026-12-22 15:11:58 | bench | `125f885` | fail | [All 22 checks that call nexus-bench and need no model server, on the strict command line (NBS-56, NBS-26)](runs/2026-12-22_151158Z_bench_125f885/RUN.md) |
| 2026-12-22 15:11:30 | bench | `125f885` | pass | [nexus-bench refuses options it does not take; a model with its licence text shows its score (NBS-56, NBS-26)](runs/2026-12-22_151130Z_bench_125f885/RUN.md) |
| 2026-12-22 15:10:53 | runtime-media-plan | `27b659c` | pass | [SD-Turbo streamed load, sliced attention and planner hook: full crate suite, a real picture request, repository checks,](runs/2026-12-22_151053Z_runtime-media-plan_27b659c/RUN.md) |
| 2026-12-22 15:05:19 | docs | `32373e0` | pass | [Docs and site checks after two changes to the external IDE contract draft (FQK-43)](runs/2026-12-22_150519Z_docs_32373e0/RUN.md) |
| 2026-12-22 15:01:41 | runtime | `eebb02d` | fail | [Sandbox refusals before the fix: six of eight tests fail](runs/2026-12-22_150141Z_runtime_eebb02d/RUN.md) |
| 2026-12-22 14:54:40 | docs | `c6c20ec` | pass | [Docs and site checks for the external IDE contract draft (FQK-43)](runs/2026-12-22_145440Z_docs_c6c20ec/RUN.md) |
| 2026-12-22 14:52:22 | front-matter-stays-local | `2a98adb` | pass | [Front matter: document text never reaches a proxy or a redirect target](runs/2026-12-22_145222Z_front-matter-stays-local_2a98adb/RUN.md) |
| 2026-12-22 14:34:47 | share | `0ad5296` | pass | [Community hub fit check on a real runtime: split models, picture encoders, adapters (CSH-44, CSH-59)](runs/2026-12-22_143447Z_share_0ad5296/RUN.md) |
| 2026-12-22 14:34:39 | share | `0ad5296` | pass | [Community hub and peer swarm on a real runtime: key folders, swarm folders and hub key status](runs/2026-12-22_143439Z_share_0ad5296/RUN.md) |
| 2026-12-22 14:32:19 | share | `0ad5296` | pass | [Hub PC fixes 3 to 5, CSH-59 and SWM-20: the Tauri app compiles, format check and clippy](runs/2026-12-22_143219Z_share_0ad5296/RUN.md) |
| 2026-12-22 14:31:59 | site | `16f2ba6` | pass | [Public site: 13 new Learn guides, build, link check and browser check](runs/2026-12-22_143159Z_site_16f2ba6/RUN.md) |
| 2026-12-22 14:31:53 | desktop | `0ad5296` | pass | [Hub PC fixes 3 to 5 and an own swarm folder for a desktop copy: launch plan, parity fixtures and all desktop unit tests](runs/2026-12-22_143153Z_desktop_0ad5296/RUN.md) |
| 2026-12-22 14:24:33 | bench | `87f2796` | pass | [All Python tests as the CI job 'E2E suite validation' runs them, with the line-end tests](runs/2026-12-22_142433Z_bench_87f2796/RUN.md) |
| 2026-12-22 14:24:31 | bench | `87f2796` | pass | [Line-end fault: the new tests find it in the old scripts, and the real GSM8K set gets one digest](runs/2026-12-22_142431Z_bench_87f2796/RUN.md) |
| 2026-12-22 14:24:27 | bench | `87f2796` | pass | [Benchmark scripts write the same bytes on Windows and Linux: unit tests](runs/2026-12-22_142427Z_bench_87f2796/RUN.md) |
| 2026-12-22 14:22:59 | share | `0ad5296` | fail | [Hub PC fixes 3 to 5, split models (CSH-59) and an own swarm folder for a desktop copy (SWM-20): Rust unit tests, Tauri c](runs/2026-12-22_142259Z_share_0ad5296/RUN.md) |
| 2026-12-22 14:20:56 | ci-rust-pin-age | `83721bf` | pass | [Weekly read-only check of the Rust pin's age: the workflow, its 13 tests, and 19 forbidden changes that the tests refuse](runs/2026-12-22_142056Z_ci-rust-pin-age_83721bf/RUN.md) |
| 2026-12-22 14:10:26 | distil | `19c040e` | pass | [Docs and records change of the distillation work (pilot, fixed PC settings, doubled roadmap row): lock, format, crate te](runs/2026-12-22_141026Z_distil_19c040e/RUN.md) |
| 2026-12-22 14:06:01 | site | `fdb81da` | pass | [Site: goal totals removed, private repository name kept off every page (19 tests) plus site checks](runs/2026-12-22_140601Z_site_fdb81da/RUN.md) |
| 2026-12-22 14:03:26 | ci-rust-toolchain | `c0a1c1c` | pass | [Rust pin 1.100.1: a GitHub runner installs it by itself, and the checks again after merging main 2c61ee32](runs/2026-12-22_140326Z_ci-rust-toolchain_c0a1c1c/RUN.md) |
| 2026-12-22 14:00:46 | docs | `d2d7b57` | pass | [Docs and site checks after the owner's licence decision (FQK) and the site rebuild](runs/2026-12-22_140046Z_docs_d2d7b57/RUN.md) |
| 2026-12-22 13:58:25 | ci | `98a8f3e` | pass | [CI triggers and cancel rule: 12 checks and the roadmap census](runs/2026-12-22_135825Z_ci_98a8f3e/RUN.md) |
| 2026-12-22 13:51:00 | runtime-media-plan | `061f08b` | pass | [LTX-E28..E30: SD-Turbo loader, attention kernels, decoders and planner hook compared on real pictures; 25-picture grid a](runs/2026-12-22_135100Z_runtime-media-plan_061f08b/RUN.md) |
| 2026-12-22 13:50:16 | runtime-nxdb49-distil-real-pc | `3a42f9f` | pass | [PC-NXDB-49-2: distil savings with a 7B teacher (Qwen2.5-Coder-7B-Instruct) on the PC](runs/2026-12-22_135016Z_runtime-nxdb49-distil-real-pc_3a42f9f/RUN.md) |
| 2026-12-22 13:50:16 | lcb-nxdb49-quick-model-pc | `3a42f9f` | pass | [PC-NXDB-49-1: store merge of Qwen2.5-1.5B base + Instruct vs both sources, LCB v6 easy 40 (PC answers, cloud grading)](runs/2026-12-22_135016Z_lcb-nxdb49-quick-model-pc_3a42f9f/RUN.md) |
| 2026-12-22 13:48:10 | front-matter-nti151-unit | `aba3e5a` | pass | [NTI-151 front-matter unit tests (title marks, title answer can only shorten a name)](runs/2026-12-22_134810Z_front-matter-nti151-unit_aba3e5a/RUN.md) |
| 2026-12-22 13:45:58 | desktop | `8b4645a` | pass | [Hub PC fix 2 in the desktop window code: launch plan, parity fixtures, build and unit tests (CSH-PC-3b)](runs/2026-12-22_134558Z_desktop_8b4645a/RUN.md) |
| 2026-12-22 13:45:40 | share | `8b4645a` | pass | [Hub PC fixes 1 and 2 on a real runtime: key folder and Windows line endings (CSH-PC-3b)](runs/2026-12-22_134540Z_share_8b4645a/RUN.md) |
| 2026-12-22 13:44:15 | ci | `8b86dd3` | pass | [CI cancel rule for main: 9 checks and the roadmap census](runs/2026-12-22_134415Z_ci_8b86dd3/RUN.md) |
| 2026-12-22 13:41:37 | site | `ee55099` | pass | [Site: all diagrams drawn, reference pages rebuilt, undrawn-diagram gate (11 tests) plus site checks](runs/2026-12-22_134137Z_site_ee55099/RUN.md) |
| 2026-12-22 13:37:12 | share | `8b4645a` | pass | [Hub PC fixes 1 and 2: Rust unit tests, Tauri compile check, fmt and clippy (CSH-PC-3b)](runs/2026-12-22_133712Z_share_8b4645a/RUN.md) |
| 2026-12-22 13:36:02 | docs | `851cf8d` | pass | [Docs checks after the Sheprd plan sync (third PC pass results)](runs/2026-12-22_133602Z_docs_851cf8d/RUN.md) |
| 2026-12-22 13:24:50 | ci-rust-toolchain | `a387431` | pass | [Rust pin 1.100.1: lock, format, clippy, Python tests and docs checks again after merging main 67cc4e26](runs/2026-12-22_132450Z_ci-rust-toolchain_a387431/RUN.md) |
| 2026-12-22 13:20:09 | bench | `9a88a96` | pass | [Evidence lines from real result records of Qwen2.5-0.5B, bound to the real model file (NBS-48)](runs/2026-12-22_132009Z_bench_9a88a96/RUN.md) |
| 2026-12-22 13:20:00 | bench | `9a88a96` | pass | [Gate: nexus-bench evidence and evidence-check with the real binaries (NBS-48)](runs/2026-12-22_132000Z_bench_9a88a96/RUN.md) |
| 2026-12-22 13:19:43 | bench | `9a88a96` | pass | [nexus-bench crate tests with evidence lines (NBS-48)](runs/2026-12-22_131943Z_bench_9a88a96/RUN.md) |
| 2026-12-22 13:18:00 | ci-rust-toolchain | `a959317` | pass | [Rust release pinned in rust-toolchain.toml (1.100.1): pin checks, lock, format and clippy under the pin, rustup behaviou](runs/2026-12-22_131800Z_ci-rust-toolchain_a959317/RUN.md) |
| 2026-12-22 13:05:12 | docs | `c6c56bf` | pass | [Docs checks after recording the FQK credit fixes and the open licence decision](runs/2026-12-22_130512Z_docs_c6c56bf/RUN.md) |
| 2026-12-22 13:04:22 | desktop | `a9c3d75` | partial | [Fit grades and full search in the desktop: browser check in light and dark (CSH-44, CSH-45)](runs/2026-12-22_130422Z_desktop_a9c3d75/RUN.md) |
| 2026-12-22 12:59:03 | desktop | `a9c3d75` | pass | [Fit grades and full search in the desktop: parity fixtures, type check, build and unit tests (CSH-44, CSH-45)](runs/2026-12-22_125903Z_desktop_a9c3d75/RUN.md) |
| 2026-12-22 12:58:27 | share | `a9c3d75` | pass | [Fit grades and full search on a real runtime with a real model header (CSH-44, CSH-45)](runs/2026-12-22_125827Z_share_a9c3d75/RUN.md) |
| 2026-12-22 12:56:05 | distil | `a4f105a` | pass | [Pilot for the long lesson: 300 steps at learning rate 0.00005, Qwen2.5-1.5B teaches Qwen2.5-0.5B, 20 held-out answers](runs/2026-12-22_125605Z_distil_a4f105a/RUN.md) |
| 2026-12-22 12:54:13 | front-matter-nti151 | `aba3e5a` | fail | [NTI-151 front-matter gate on NEW held-out set 6 (48 docs, Qwen2.5-7B, titles in front of a name)](runs/2026-12-22_125413Z_front-matter-nti151_aba3e5a/RUN.md) |
| 2026-12-22 12:52:02 | share | `a9c3d75` | pass | [Fit grades and full search in the desktop: Rust unit tests, fmt and clippy (CSH-44, CSH-45)](runs/2026-12-22_125202Z_share_a9c3d75/RUN.md) |
| 2026-12-22 12:51:26 | fast-card-nti147 | `abcb77f` | pass | [NTI-147 second half: msvc toolchain pick and hint for the Speed up card (unit tests)](runs/2026-12-22_125126Z_fast-card-nti147_abcb77f/RUN.md) |
| 2026-12-22 12:45:25 | bench | `d1ccc43` | pass | [Hardware export from real result records of Qwen2.5-0.5B (NBS-55)](runs/2026-12-22_124525Z_bench_d1ccc43/RUN.md) |
| 2026-12-22 12:45:03 | bench | `d1ccc43` | pass | [Real-binary gate for the hardware export: scripts/real/nbs_hardware_export_check.sh (NBS-55)](runs/2026-12-22_124503Z_bench_d1ccc43/RUN.md) |
| 2026-12-22 12:44:33 | bench | `d1ccc43` | pass | [nexus-bench crate tests with the hardware export (NBS-55)](runs/2026-12-22_124433Z_bench_d1ccc43/RUN.md) |
| 2026-12-22 12:42:42 | browser-agent-nti134 | `403a716` | fail | [NTI-134 third held-out browser task set with the 7B: 0 of 10 (gate needs 8)](runs/2026-12-22_124242Z_browser-agent-nti134_403a716/RUN.md) |
| 2026-12-22 12:41:11 | desktop-rechecks-pc | `5e7e037` | pass | [NXDB-51, PRC-27b and PRC-62b rechecks](runs/2026-12-22_124111Z_desktop-rechecks-pc_5e7e037/RUN.md) |
| 2026-12-22 12:41:02 | distil | `2753f1d` | pass | [DST-14 after the fifth merge of main (sites change only), short list, stop on first error](runs/2026-12-22_124102Z_distil_2753f1d/RUN.md) |
| 2026-12-22 12:36:08 | distil | `a1eccd0` | pass | [DST-14 after the fourth merge of main, short list, stop on first error: lock, format, crate tests, runtime distil tests,](runs/2026-12-22_123608Z_distil_a1eccd0/RUN.md) |
| 2026-12-22 12:31:53 | site | `d3b16b6` | pass | [Public site: site-live publishing rule, workflow script tests and site checks](runs/2026-12-22_123153Z_site_d3b16b6/RUN.md) |
| 2026-12-22 12:28:05 | runtime-media-plan | `46ef1b5` | pass | [After the lint fix, the mender fix and the merge of main: planner and route tests, lint, script tests, docs checks, end-](runs/2026-12-22_122805Z_runtime-media-plan_46ef1b5/RUN.md) |
| 2026-12-22 12:27:35 | ci-clippy | `bbbf458` | pass | [Clippy fix on main for Rust 1.100: constant-size chunks in the IQ1 block writer, checked with the CI runner's toolchain](runs/2026-12-22_122735Z_ci-clippy_bbbf458/RUN.md) |
| 2026-12-22 12:25:33 | runtime | `819f0d6` | pass | [FocusQueue licence correction: registry tests, lint, site and roadmap checks](runs/2026-12-22_122533Z_runtime_819f0d6/RUN.md) |
| 2026-12-22 12:25:19 | distil | `458e75c` | pass | [DST-14 after the third merge of main, stop on first error: lock, format of the whole tree, lint, crate tests, training t](runs/2026-12-22_122519Z_distil_458e75c/RUN.md) |
| 2026-12-22 12:16:15 | runtime-fmt | `c457acb` | pass | [cargo fmt check after fixing the module order in nexus-runtime lib.rs](runs/2026-12-22_121615Z_runtime-fmt_c457acb/RUN.md) |
| 2026-12-22 12:15:24 | front-matter-nti149-unit | `da57770` | pass | [NTI-149 front-matter unit tests (roles, addressed people, labelled line, tidy-up)](runs/2026-12-22_121524Z_front-matter-nti149-unit_da57770/RUN.md) |
| 2026-12-22 12:14:16 | distil | `efb8e73` | pass | [DST-14 after the second merge of main, stop on first error: lock, format of the distillation files, lint, crate tests, t](runs/2026-12-22_121416Z_distil_efb8e73/RUN.md) |
| 2026-12-22 12:13:26 | distil | `b4b6af2` | fail | [DST-14 after the second merge of main, stop on first error: lock, format, lint, crate tests, training tests, runner test](runs/2026-12-22_121326Z_distil_b4b6af2/RUN.md) |
| 2026-12-22 12:12:24 | bench | `a5d0512` | pass | [Gate nbs_queue_decentral_check.sh after the key-list change: an upper-case key is still excluded (NBS-32/33)](runs/2026-12-22_121224Z_bench_a5d0512/RUN.md) |
| 2026-12-22 12:12:23 | bench | `a5d0512` | pass | [Gate nbs_tally_check.sh: verdicts and standing with the real nexus-bench binary, final tree (NBS-33)](runs/2026-12-22_121223Z_bench_a5d0512/RUN.md) |
| 2026-12-22 12:12:18 | bench | `a5d0512` | pass | [nexus-bench crate tests: verdict and standing tally, final tree (NBS-33)](runs/2026-12-22_121218Z_bench_a5d0512/RUN.md) |
| 2026-12-22 12:11:03 | distil | `ddfbf45` | pass | [DST-14 on merged main, stop on first error: lock, format, lint, crate tests, training tests, runner tests, roadmap check](runs/2026-12-22_121103Z_distil_ddfbf45/RUN.md) |
| 2026-12-22 12:08:30 | bench | `a5d0512` | pass | [Gate nbs_tally_check.sh: verdicts and standing with the real nexus-bench binary (NBS-33)](runs/2026-12-22_120830Z_bench_a5d0512/RUN.md) |
| 2026-12-22 12:07:56 | bench | `a5d0512` | pass | [nexus-bench crate tests with the verdict and standing tally (NBS-33)](runs/2026-12-22_120756Z_bench_a5d0512/RUN.md) |
| 2026-12-22 12:04:09 | docs | `462680e` | partial | [Docs tests after merging main into the FocusQueue and Kairos-IDE plan branch (FQK)](runs/2026-12-22_120409Z_docs_462680e/RUN.md) |
| 2026-12-22 12:00:23 | distil | `990db3c` | pass | [DST-14 on merged main: lock, format, lint, crate tests with the simulation, training tests, runner tests, roadmap checks](runs/2026-12-22_120023Z_distil_990db3c/RUN.md) |
| 2026-12-22 11:57:29 | site | `64030f7` | pass | [Site checks after merging main: build check, cross-site links, route coverage, roadmap inventory, E2E suite validation](runs/2026-12-22_115729Z_site_64030f7/RUN.md) |
| 2026-12-22 11:56:10 | docs | `60ef7da` | partial | [Docs tests after adding the FocusQueue and Kairos-IDE concepts plan (FQK): 5 of 6 pass](runs/2026-12-22_115610Z_docs_60ef7da/RUN.md) |
| 2026-12-22 11:52:38 | bench | `a5d0512` | invalid | [INVALID (These two runs tested an uncommitted first draft of the verdict rule (a result was rejected when two re-runs disagreed with it, even if they also disagreed with each other, and the producer's](runs/2026-12-22_115238Z_bench_a5d0512/RUN.md) |
| 2026-12-22 11:52:34 | bench | `a5d0512` | invalid | [INVALID (These two runs tested an uncommitted first draft of the verdict rule (a result was rejected when two re-runs disagreed with it, even if they also disagreed with each other, and the producer's](runs/2026-12-22_115234Z_bench_a5d0512/RUN.md) |
| 2026-12-22 11:51:21 | remote-hands-presence | `5117c3b` | pass | [Remote hands "I'm here" switch (ENW-33)](runs/2026-12-22_115121Z_remote-hands-presence_5117c3b/RUN.md) |
| 2026-12-22 11:49:36 | runtime-ogec | `377cf20` | pass | [OGEC-8a: many-step patch profile (SD 2.1-base, 20 DDIM steps) and few-step vs many-step CLIP scores](runs/2026-12-22_114936Z_runtime-ogec_377cf20/RUN.md) |
| 2026-12-22 11:43:16 | bench | `0e140fd` | pass | [Runtime pick route and the desktop card's own code against the real model (NBS-47)](runs/2026-12-22_114316Z_bench_0e140fd/RUN.md) |
| 2026-12-22 11:42:13 | desktop | `0e140fd` | pass | [Desktop Score on this computer card: helpers, bridge path, Rust parity (NBS-47)](runs/2026-12-22_114213Z_desktop_0e140fd/RUN.md) |
| 2026-12-22 11:42:10 | site | `2399a3a` | pass | [Site and docs checks after generating the proxy route list on the home page](runs/2026-12-22_114210Z_site_2399a3a/RUN.md) |
| 2026-12-22 11:37:22 | embodb-enw29 | `ec0ad64` | pass | [ENW-29 intent tag per skill in nexus-embodb](runs/2026-12-22_113722Z_embodb-enw29_ec0ad64/RUN.md) |
| 2026-12-22 11:37:07 | runtime-media-plan | `b080736` | pass | [Media job planner: unit tests, live route test, fit script tests](runs/2026-12-22_113707Z_runtime-media-plan_b080736/RUN.md) |
| 2026-12-22 11:36:01 | tools-mender | `b080736` | pass | [Conflict mender: unit tests, a real two-sided merge of this repository's logs, marker check](runs/2026-12-22_113601Z_tools-mender_b080736/RUN.md) |
| 2026-12-22 11:35:22 | docs | `0d877d7` | partial | [Docs tests after the Sheprd plan sync (wave 4): 5 of 6 pass](runs/2026-12-22_113522Z_docs_0d877d7/RUN.md) |
| 2026-12-22 11:32:42 | front-matter-nti149 | `da57770` | pass | [NTI-149 front-matter gate on NEW held-out set 5 (48 docs, Qwen2.5-7B, prompt v4 people with roles)](runs/2026-12-22_113242Z_front-matter-nti149_da57770/RUN.md) |
| 2026-12-22 11:20:26 | distil | `13f62b8` | pass | [real gate with the row-by-row answer check: Qwen2.5 1.5B teaches Qwen2.5 0.5B, 60 steps, 20 held-out answers (13f62b84)](runs/2026-12-22_112026Z_distil_13f62b8/RUN.md) |
| 2026-12-22 11:12:09 | site | `1031fcc` | pass | [Site checks after linking the NEXUS sites from one list](runs/2026-12-22_111209Z_site_1031fcc/RUN.md) |
| 2026-12-22 11:04:56 | share-egress | `0394d38` | pass | [Egress review of the share clients; learned IPFS gateways must be public](runs/2026-12-22_110456Z_share-egress_0394d38/RUN.md) |
| 2026-12-22 10:51:47 | bench | `13c75d5` | pass | [NBS-47 runtime pick route in the built runtime, with a real model](runs/2026-12-22_105147Z_bench_13c75d5/RUN.md) |
| 2026-12-22 10:50:02 | distil | `0b7ec8f` | pass | [distillation checks on the second merge of main (0b7ec8f5): lock file, format, lint, 53 tests, training tests in a relea](runs/2026-12-22_105002Z_distil_0b7ec8f/RUN.md) |
| 2026-12-22 10:49:29 | child-safety-nti150 | `e038add` | pass | [Broad child-safety screen: German Kind only with German context](runs/2026-12-22_104929Z_child-safety-nti150_e038add/RUN.md) |
| 2026-12-22 10:49:02 | share | `218ef76` | pass | [Pack listings show the hub commons' replay votes (ENW-21)](runs/2026-12-22_104902Z_share_218ef76/RUN.md) |
| 2026-12-22 10:48:37 | bench | `13c75d5` | pass | [NBS-47 runtime pick route: nexus-runtime library tests for bench_pick and bench_swarm](runs/2026-12-22_104837Z_bench_13c75d5/RUN.md) |
| 2026-12-22 10:46:00 | runtime-media-plan | `b080736` | pass | [Media job planner: 26 real SD-Turbo pictures measured on the CPU, law fitted and checked on held-out sizes](runs/2026-12-22_104600Z_runtime-media-plan_b080736/RUN.md) |
| 2026-12-22 10:44:58 | distil | `f327219` | pass | [training tests 200 times side by side, release build, after the ledger lock fix (f327219d)](runs/2026-12-22_104458Z_distil_f327219/RUN.md) |
| 2026-12-22 10:43:18 | distil | `f327219` | pass | [fmt and clippy of the distillation code with the ledger lock wait (f327219d)](runs/2026-12-22_104318Z_distil_f327219/RUN.md) |
| 2026-12-22 10:43:14 | distil | `f327219` | pass | [nexus-distil unit and CLI tests with the ledger lock wait (f327219d)](runs/2026-12-22_104314Z_distil_f327219/RUN.md) |
| 2026-12-22 10:37:01 | runtime-bml | `afa8463` | partial | [Compressed latent KV cache for MLA models (BML-6)](runs/2026-12-22_103701Z_runtime-bml_afa8463/RUN.md) |
| 2026-12-22 10:31:03 | bench | `c570d5e` | pass | [NBS-47 local model pick: real binary gate](runs/2026-12-22_103103Z_bench_c570d5e/RUN.md) |
| 2026-12-22 10:30:57 | bench | `c570d5e` | pass | [NBS-47 local model pick: nexus-bench crate tests](runs/2026-12-22_103057Z_bench_c570d5e/RUN.md) |
| 2026-12-22 10:27:00 | distil | `b815739` | pass | [nexus-runtime unit tests of the distillation modules after merging main (b8157397)](runs/2026-12-22_102700Z_distil_b815739/RUN.md) |
| 2026-12-22 10:24:40 | notebook-nti148 | `aab54f9` | partial | [Notebook ranking gate on new 28-question set 148, Qwen2.5-7B](runs/2026-12-22_102440Z_notebook-nti148_aab54f9/RUN.md) |
| 2026-12-22 10:21:11 | distil | `b815739` | fail | [distillation training job and autonomous step on small models, release build, after merging main (b8157397)](runs/2026-12-22_102111Z_distil_b815739/RUN.md) |
| 2026-12-22 10:19:18 | distil | `b815739` | pass | [fmt and clippy of the distillation code after merging main (b8157397)](runs/2026-12-22_101918Z_distil_b815739/RUN.md) |
| 2026-12-22 10:19:11 | distil | `b815739` | pass | [nexus-distil unit and CLI tests after merging main (b8157397)](runs/2026-12-22_101911Z_distil_b815739/RUN.md) |
| 2026-12-22 10:18:37 | runtime-ogec-pc | `8a2dac6` | pass | [PRC-29 on the PC: moving-object trail with the look-ahead plate](runs/2026-12-22_101837Z_runtime-ogec-pc_8a2dac6/RUN.md) |
| 2026-12-22 10:16:11 | runtime-ogec | `34d7818` | pass | [Trail score with the corrected object mask: old loop, plate and per-frame rescored](runs/2026-12-22_101611Z_runtime-ogec_34d7818/RUN.md) |
| 2026-12-22 10:13:30 | distil | `6387e08` | pass | [Evidence files of the real distillation run: signed scores, teacher benchmark, ledger records](runs/2026-12-22_101330Z_distil_6387e08/RUN.md) |
| 2026-12-22 09:58:21 | share | `253c1e4` | pass | [Community hub in the desktop and PC fixes (CSH-10, CSH-18, CSH-PC-3)](runs/2026-12-22_095821Z_share_253c1e4/RUN.md) |
| 2026-12-22 09:51:01 | distil | `6387e08` | pass | [Autonomous distillation on two real models: Qwen2.5 1.5B teaches Qwen2.5 0.5B maths](runs/2026-12-22_095101Z_distil_6387e08/RUN.md) |
| 2026-12-22 09:40:48 | front-matter-nti145-unit | `e88f5e9` | pass | [NTI-145 front matter unit tests and lint (nexus-runtime lib)](runs/2026-12-22_094048Z_front-matter-nti145-unit_e88f5e9/RUN.md) |
| 2026-12-22 09:38:44 | docs | `63fde0a` | pass | [Docs tests and roadmap census check after the Sheprd plan sync (wave 3)](runs/2026-12-22_093844Z_docs_63fde0a/RUN.md) |
| 2026-12-22 09:38:27 | bench | `290f34b` | pass | [Benchmark records between real swarm managers (NBS-34)](runs/2026-12-22_093827Z_bench_290f34b/RUN.md) |
| 2026-12-22 09:38:26 | bench | `290f34b` | pass | [Benchmark record routes in the real runtime (NBS-34)](runs/2026-12-22_093826Z_bench_290f34b/RUN.md) |
| 2026-12-22 09:27:52 | runtime-ogec | `3fd0f0e` | pass | [OGEC-9c look-ahead plate: trail, pan, still and proxy checks at 512 px](runs/2026-12-22_092752Z_runtime-ogec_3fd0f0e/RUN.md) |
| 2026-12-22 09:14:44 | distil | `3229993` | pass | [Lint of the new crate and the changed runtime targets](runs/2026-12-22_091444Z_distil_3229993/RUN.md) |
| 2026-12-22 09:14:36 | distil | `3229993` | pass | [Distillation unit tests inside nexus-runtime](runs/2026-12-22_091436Z_distil_3229993/RUN.md) |
| 2026-12-22 09:14:30 | distil | `3229993` | pass | [Training job and autonomous step on small synthetic models](runs/2026-12-22_091430Z_distil_3229993/RUN.md) |
| 2026-12-22 09:14:28 | distil | `3229993` | pass | [nexus-distil: choice, licence rule, overlap check, signed records and ledger](runs/2026-12-22_091428Z_distil_3229993/RUN.md) |
| 2026-12-22 09:13:57 | runtime-nxdb49-distil-real | `186a3aa` | pass | [NXDB-49-2 distil savings: teacher tokens saved by distilled store pages](runs/2026-12-22_091357Z_runtime-nxdb49-distil-real_186a3aa/RUN.md) |
| 2026-12-22 09:09:06 | share | `feb0ec3` | pass | [Community publish wizard, IPFS switch and secret cleaning nxred2 (CSH-4, CSH-10)](runs/2026-12-22_090906Z_share_feb0ec3/RUN.md) |
| 2026-12-22 09:06:39 | bench | `50ddcab` | pass | [Minimum-score rule: shared test cases](runs/2026-12-22_090639Z_bench_50ddcab/RUN.md) |
| 2026-12-22 08:59:16 | runtime-bml | `e2838af` | pass | [BML-1b exact-bits AVX2 kernels for Q2_K, Q3_K, IQ4_XS, IQ1: before/after speed and tests](runs/2026-12-22_085916Z_runtime-bml_e2838af/RUN.md) |
| 2026-12-22 08:47:31 | front-matter-nti145 | `b699c15` | fail | [NTI-145 front-matter gate on NEW held-out set 4 (48 docs, Qwen2.5-7B)](runs/2026-12-22_084731Z_front-matter-nti145_b699c15/RUN.md) |
| 2026-12-22 08:45:35 | lcb-nxdb49-quick-model | `186a3aa` | partial | [NXDB-49-1 cloud smoke: store merge of Qwen2.5 0.5B base + Instruct vs Instruct, LCB v6 easy 40](runs/2026-12-22_084535Z_lcb-nxdb49-quick-model_186a3aa/RUN.md) |
| 2026-12-22 08:35:48 | runtime-nxdb49-heal-real | `186a3aa` | pass | [NXDB-49-3 quick model + Heal vs best source vs from scratch](runs/2026-12-22_083548Z_runtime-nxdb49-heal-real_186a3aa/RUN.md) |
| 2026-12-22 08:24:02 | bench | `a3bc8f1` | pass | [Adapters: item shards](runs/2026-12-22_082402Z_bench_a3bc8f1/RUN.md) |
| 2026-12-22 08:05:16 | bench | `ded80c0` | pass | [Host card and peer filter gate (NBS-43/44)](runs/2026-12-22_080516Z_bench_ded80c0/RUN.md) |
| 2026-12-22 08:05:07 | bench | `ded80c0` | pass | [Host cards and minimum-score peer filter (NBS-43/44): crate tests](runs/2026-12-22_080507Z_bench_ded80c0/RUN.md) |
| 2026-12-22 07:52:44 | bench | `2cec4b4` | pass | [NBS-37 clippy: nexus-bench, warnings as errors](runs/2026-12-22_075244Z_bench_2cec4b4/RUN.md) |
| 2026-12-22 07:52:15 | bench | `2cec4b4` | partial | [NBS-37 docs and source checks: E2E tier 2, F-20](runs/2026-12-22_075215Z_bench_2cec4b4/RUN.md) |
| 2026-12-22 07:52:14 | bench | `2cec4b4` | partial | [NBS-37 docs and source checks: E2E tier 1, F-20](runs/2026-12-22_075214Z_bench_2cec4b4/RUN.md) |
| 2026-12-22 07:50:41 | bench | `f7b3700` | pass | [NBS-23 gate re-run after NBS-37: single-key flags against the real master queue](runs/2026-12-22_075041Z_bench_f7b3700/RUN.md) |
| 2026-12-22 07:50:39 | bench | `f7b3700` | pass | [NBS-37 gate: reviewer trust lists with the real binary](runs/2026-12-22_075039Z_bench_f7b3700/RUN.md) |
| 2026-12-22 07:50:31 | bench | `f7b3700` | pass | [NBS-37 reviewer trust lists: nexus-bench crate tests](runs/2026-12-22_075031Z_bench_f7b3700/RUN.md) |
| 2026-12-22 07:42:24 | bench | `ef0c79f` | pass | [Decentralized benchmark queue gate (NBS-32/33)](runs/2026-12-22_074224Z_bench_ef0c79f/RUN.md) |
| 2026-12-22 07:42:15 | bench | `ef0c79f` | pass | [Decentralized benchmark queue records (NBS-32/33): crate tests](runs/2026-12-22_074215Z_bench_ef0c79f/RUN.md) |
| 2026-12-22 07:34:32 | runtime-nxdb47-lineage-real | `7aa884a` | pass | [NXDB-47 store-built grown/merged models: real logits](runs/2026-12-22_073432Z_runtime-nxdb47-lineage-real_7aa884a/RUN.md) |
| 2026-12-22 07:17:03 | share | `6e5a198` | pass | [CSH-13 recruit action and publisher-away mode](runs/2026-12-22_071703Z_share_6e5a198/RUN.md) |
| 2026-12-22 07:11:39 | share | `e393c4f` | pass | [CSH-20/21 optional public IPFS](runs/2026-12-22_071139Z_share_e393c4f/RUN.md) |
| 2026-12-22 07:00:47 | runtime-bml | `ac93958` | pass | [BML-1 in place vs Q8_0 copy: LiveCodeBench smoke, speed, RAM (Qwen2.5-Coder-1.5B IQ3_XS, Q2_K)](runs/2026-12-22_070047Z_runtime-bml_ac93958/RUN.md) |
| 2026-12-22 07:00:34 | runtime-bml | `ac93958` | pass | [BML-1 low-bit kernels + BML-3 short verify: unit/integration tests](runs/2026-12-22_070034Z_runtime-bml_ac93958/RUN.md) |
| 2026-12-22 06:52:29 | share | `8dc9a0d` | pass | [CSH-26 dataset kind (off by default)](runs/2026-12-22_065229Z_share_8dc9a0d/RUN.md) |
| 2026-12-22 06:44:48 | share | `8a5871e` | pass | [CSH-22 model licence rules and size limits](runs/2026-12-22_064448Z_share_8a5871e/RUN.md) |
| 2026-12-22 06:34:23 | share | `2dfc0ee` | pass | [CSH-24 embodied-pack and nxdb-pack kinds: unit (real vectors), clippy, fmt, lock, CLI flow](runs/2026-12-22_063423Z_share_2dfc0ee/RUN.md) |
| 2026-12-22 06:28:27 | bench | `98ddcc7` | pass | [nexus-bench unit tests + clippy after NBS-23 reader](runs/2026-12-22_062827Z_bench_98ddcc7/RUN.md) |
| 2026-12-22 06:28:26 | bench | `98ddcc7` | pass | [NBS-23 review list gate](runs/2026-12-22_062826Z_bench_98ddcc7/RUN.md) |
| 2026-12-22 06:18:06 | bench | `d0f4410` | pass | [NBS-13 judge runner unit tests (nexus-bench + driver)](runs/2026-12-22_061806Z_bench_d0f4410/RUN.md) |
| 2026-12-22 06:15:23 | bench | `d0f4410` | pass | [NBS-13 judge runner real gate: Qwen2.5-0.5B judge on a GSM8K calibration set](runs/2026-12-22_061523Z_bench_d0f4410/RUN.md) |
| 2026-12-22 06:15:12 | bench | `d0f4410` | invalid | [INVALID (gate script bug: the items digest line was broken by a sed placeholder substitution; nothing was tested): NBS-13 judge runner real gate: Qwen2.5-0.5B judge on a GSM8K calibration set](runs/2026-12-22_061512Z_bench_d0f4410/RUN.md) |
| 2026-12-22 06:05:20 | share | `6f7245e` | pass | [CSH-25 signed votes and works-with reports: unit, clippy, fmt, CLI flow](runs/2026-12-22_060520Z_share_6f7245e/RUN.md) |
| 2026-12-22 05:46:38 | bench | `b1af6f6` | pass | [claude-ui tests after NBS-26 score badges](runs/2026-12-22_054638Z_bench_b1af6f6/RUN.md) |
| 2026-12-22 05:46:29 | bench | `b1af6f6` | pass | [nexus-bench and nexus-share unit tests after NBS-25](runs/2026-12-22_054629Z_bench_b1af6f6/RUN.md) |
| 2026-12-22 05:46:25 | bench | `b1af6f6` | pass | [NBS-25 HF eval-results export + preview results gate](runs/2026-12-22_054625Z_bench_b1af6f6/RUN.md) |
| 2026-12-22 05:37:34 | bench | `9529b52` | pass | [nexus-share unit tests after NBS-26 index scores](runs/2026-12-22_053734Z_bench_9529b52/RUN.md) |
| 2026-12-22 05:36:37 | bench | `9529b52` | pass | [NBS-26 index scores gate (real model listing)](runs/2026-12-22_053637Z_bench_9529b52/RUN.md) |
| 2026-12-22 05:22:23 | bench | `a929eff` | pass | [NBS-26 export: fmt, clippy, unit tests](runs/2026-12-22_052223Z_bench_a929eff/RUN.md) |
| 2026-12-22 05:22:19 | bench | `a929eff` | pass | [NBS-26 scores export gate (live Epoch AI, DeepSeek card, real Qwen run)](runs/2026-12-22_052219Z_bench_a929eff/RUN.md) |
| 2026-12-22 05:19:18 | bench | `cd06a1e` | pass | [NBS-12 value view: fmt, clippy, unit tests](runs/2026-12-22_051918Z_bench_cd06a1e/RUN.md) |
| 2026-12-22 05:19:17 | bench | `cd06a1e` | pass | [NBS-12 value view gate (real Qwen2.5-0.5B records)](runs/2026-12-22_051917Z_bench_cd06a1e/RUN.md) |
| 2026-12-22 05:16:15 | bench | `59968e0` | pass | [NBS-21 model-index: nexus-bench fmt, clippy, unit tests](runs/2026-12-22_051615Z_bench_59968e0/RUN.md) |
| 2026-12-22 05:12:23 | bench | `59968e0` | pass | [NBS-21 model-card model-index import gate (live Hugging Face cards)](runs/2026-12-22_051223Z_bench_59968e0/RUN.md) |
| 2026-12-22 05:00:07 | bench | `5b9de48` | pass | [NBS-24 nexus-bench fmt, clippy, unit tests](runs/2026-12-22_050007Z_bench_5b9de48/RUN.md) |
| 2026-12-22 04:58:03 | bench | `5b9de48` | pass | [NBS-24 model alias gate (real Epoch AI, LMArena, Hugging Face, DeepSeek card)](runs/2026-12-22_045803Z_bench_5b9de48/RUN.md) |
| 2026-12-22 04:53:01 | share | `75e6aa8` | pass | [nexus-share hybrid lease cap fix](runs/2026-12-22_045301Z_share_75e6aa8/RUN.md) |
| 2026-12-22 04:45:18 | bench | `1304f41` | pass | [NBS-22 nexus-bench fmt, clippy, unit tests + fetcher tests](runs/2026-12-22_044518Z_bench_1304f41/RUN.md) |
| 2026-12-22 04:45:15 | bench | `1304f41` | pass | [NBS-22 vendor-page importer gate (real DeepSeek-R1 model card)](runs/2026-12-22_044515Z_bench_1304f41/RUN.md) |
| 2026-12-22 04:36:11 | bench | `f31c69b` | pass | [NBS-28 nexus-bench fmt, clippy, unit tests](runs/2026-12-22_043611Z_bench_f31c69b/RUN.md) |
| 2026-12-22 04:35:50 | bench | `f31c69b` | pass | [NBS-28 quality review gate (real Epoch AI data + CLI pack path)](runs/2026-12-22_043550Z_bench_f31c69b/RUN.md) |
| 2026-12-22 04:28:00 | bench | `134ee9b` | pass | [NBS-14 nexus-bench unit tests, fmt, clippy, adapter tests](runs/2026-12-22_042800Z_bench_134ee9b/RUN.md) |
| 2026-12-22 04:27:40 | bench | `134ee9b` | pass | [NBS-14 IRT real-data check (LiveBench coding, 100 train / 54 held-out models, 32 of 128 items)](runs/2026-12-22_042740Z_bench_134ee9b/RUN.md) |
| 2026-12-22 04:26:19 | share | `85d4397` | pass | [CSH-10 desktop Community card + local search routes](runs/2026-12-22_042619Z_share_85d4397/RUN.md) |
| 2026-12-22 04:22:40 | docs | `dcab2d3` | partial | [Docs checks for the A2A desktop entries](runs/2026-12-22_042240Z_docs_dcab2d3/RUN.md) |
| 2026-12-22 04:20:01 | desktop | `dcab2d3` | pass | [Desktop job replay for the A2A desktop entries](runs/2026-12-22_042001Z_desktop_dcab2d3/RUN.md) |
| 2026-12-22 04:18:32 | runtime-nxdb45-bundle-real | `593baa5` | pass | [NXDB-45 real: one bundle store with qwen2, llama (SmolLM2) and granitehybrid answers like the separate stores](runs/2026-12-22_041832Z_runtime-nxdb45-bundle-real_593baa5/RUN.md) |
| 2026-12-22 04:06:58 | runtime-nxdb45-bundle-real | `593baa5` | fail | [NXDB-45 real: one bundle store with qwen2, llama (SmolLM2) and granitehybrid answers like the separate stores](runs/2026-12-22_040658Z_runtime-nxdb45-bundle-real_593baa5/RUN.md) |
| 2026-12-22 04:04:22 | docs | `3a67b47` | partial | [Docs checks for the A2A-4b/4c status row](runs/2026-12-22_040422Z_docs_3a67b47/RUN.md) |
| 2026-12-21 20:00:57 | runtime-mirage | `212d255` | pass | [Official Mirage engine offline by default, strict web route check](runs/2026-12-21_200057Z_runtime-mirage_212d255/RUN.md) |
| 2026-12-21 20:00:47 | runtime-mirage | `212d255` | pass | [PC-MRG-7: official Mirage object count against its options](runs/2026-12-21_200047Z_runtime-mirage_212d255/RUN.md) |
| 2026-12-21 19:44:59 | runtime-mirage | `9ba19b0` | pass | [Mirage official adapter offline + fixed error hints; strict route check](runs/2026-12-21_194459Z_runtime-mirage_9ba19b0/RUN.md) |
| 2026-12-21 19:39:44 | runtime-mirage | `961fb4a` | partial | [PC-MRG-3: five own pictures, NEXUS Mirage beside the official engine](runs/2026-12-21_193944Z_runtime-mirage_961fb4a/RUN.md) |
| 2026-12-21 19:24:33 | runtime-mirage | `e3a94e3` | pass | [PC-MRG-6 official half: Mirage HTTP route with both engines](runs/2026-12-21_192433Z_runtime-mirage_e3a94e3-2/RUN.md) |
| 2026-12-21 19:24:33 | runtime-mirage | `e3a94e3` | partial | [PC-MRG-1 and PC-MRG-4: NEXUS Mirage beside the official Cactus engine](runs/2026-12-21_192433Z_runtime-mirage_e3a94e3/RUN.md) |
| 2026-12-21 12:50:48 | notebook-nti146 | `ed83083` | fail | [Notebook window gate on new 28-question set, Qwen2.5-7B](runs/2026-12-21_125048Z_notebook-nti146_ed83083/RUN.md) |
| 2026-12-21 12:04:10 | runtime-elastic-moe | `3813f96` | pass | [PC-MRG-5 follow-up: 4-bit against 3-bit copies on Q8_0 experts](runs/2026-12-21_120410Z_runtime-elastic-moe_3813f96/RUN.md) |
| 2026-12-21 12:04:09 | sitelearn-nxdb-chat | `3813f96` | pass | [NXDB-PC-20 recheck: relevance floor in NXDB chat context](runs/2026-12-21_120409Z_sitelearn-nxdb-chat_3813f96/RUN.md) |
| 2026-12-21 12:04:09 | runtime-mirage | `3813f96` | partial | [PC-MRG-1 native half with the repo fixtures](runs/2026-12-21_120409Z_runtime-mirage_3813f96/RUN.md) |
| 2026-12-21 11:36:57 | sitelearn-nxdb-chat | `ab1f3f3` | partial | [NXDB-PC-20 remainder: chat cites a site learned into NXDB](runs/2026-12-21_113657Z_sitelearn-nxdb-chat_ab1f3f3/RUN.md) |
| 2026-12-21 11:32:59 | bench | `f6e33f8` | pass | [NBS-4 wave 1 full runs: Qwen2.5-0.5B-Instruct Q4_K_M on the native runtime](runs/2026-12-21_113259Z_bench_f6e33f8/RUN.md) |
| 2026-12-21 11:30:39 | bench | `f6e33f8` | pass | [NBS-4/12 adapters real gate on the native runtime (3 items each)](runs/2026-12-21_113039Z_bench_f6e33f8/RUN.md) |
| 2026-12-21 11:30:28 | bench | `f6e33f8` | invalid | [INVALID (Recorder misuse: --env only records variables, so the gate ran without NBS_ENDPOINT and stopped at its first check; re-run with env in the command): NBS-4/12 adapters real gate on the native](runs/2026-12-21_113028Z_bench_f6e33f8/RUN.md) |
| 2026-12-21 11:29:10 | runtime-elastic | `ab1f3f3` | pass | [CQ3 default for Q4_0 experts: unit + nns_moe tests](runs/2026-12-21_112910Z_runtime-elastic_ab1f3f3/RUN.md) |
| 2026-12-21 11:20:38 | runtime-nxdb41-sd | `ab1f3f3` | pass | [PC-NXDB-41-2 and 41-3: SD 2.1 frames and resume from NXDB](runs/2026-12-21_112038Z_runtime-nxdb41-sd_ab1f3f3/RUN.md) |
| 2026-12-21 11:06:42 | runtime-elastic-moe | `1ffd14d` | pass | [PC-MRG-5: 3-bit against 2-bit expert copies on Granite 4 Tiny](runs/2026-12-21_110642Z_runtime-elastic-moe_1ffd14d/RUN.md) |
| 2026-12-21 11:06:19 | runtime-mirage | `1ffd14d` | partial | [PC-MRG-1 native half: Mirage on Windows against stored official output](runs/2026-12-21_110619Z_runtime-mirage_1ffd14d/RUN.md) |
| 2026-12-21 10:53:01 | router9 | `bb42b4b` | pass | [NSR-40..42 network provider: selector headers, config rules, bench network models](runs/2026-12-21_105301Z_router9_bb42b4b/RUN.md) |
| 2026-12-21 10:30:16 | runtime-image-regress | `d3b3a20` | pass | [Image and video unit tests after the DDIM resume refactor (NXDB-41-3)](runs/2026-12-21_103016Z_runtime-image-regress_d3b3a20/RUN.md) |
| 2026-12-21 10:30:03 | runtime-image-regress | `d3b3a20` | invalid | [INVALID (cargo rejected two positional test filters (command error, no test ran); re-run with the filters after --): Image and video unit tests after the DDIM resume refactor (NXDB-41-3)](runs/2026-12-21_103003Z_runtime-image-regress_d3b3a20/RUN.md) |
| 2026-12-21 10:24:48 | share-cli | `e0dd5e9` | pass | [CSH-11: nexus share CLI](runs/2026-12-21_102448Z_share-cli_e0dd5e9/RUN.md) |
| 2026-12-21 10:18:05 | share | `e4dd2c7` | pass | [CSH-11: runtime share routes](runs/2026-12-21_101805Z_share_e4dd2c7/RUN.md) |
| 2026-12-21 10:06:58 | runtime-nxdb41-video-resume | `d3b3a20` | pass | [PC-NXDB-41-2/41-3 cloud: SD 2.1 video from NXDB partitions + latent-cache resume](runs/2026-12-21_100658Z_runtime-nxdb41-video-resume_d3b3a20/RUN.md) |
| 2026-12-21 10:06:18 | sheet | `bf76780` | pass | [nexus-sheet tests + clippy (OMS-E1)](runs/2026-12-21_100618Z_sheet_bf76780/RUN.md) |
| 2026-12-21 10:05:54 | share | `dda38bb` | pass | [CSH-PC-2 follow-up unit tests (magic-byte GGUF, missing-layer reasons)](runs/2026-12-21_100554Z_share_dda38bb/RUN.md) |
| 2026-12-21 10:04:52 | share-real | `4e1ac82` | pass | [CSH-PC-2 follow-up: real LoRA fit incl. Ollama-named GGUF blob](runs/2026-12-21_100452Z_share-real_4e1ac82/RUN.md) |
| 2026-12-21 09:59:45 | bench | `2d7a98f` | pass | [NBS-2 real IFEval pack gate](runs/2026-12-21_095945Z_bench_2d7a98f/RUN.md) |
| 2026-12-21 09:59:37 | bench | `2d7a98f` | pass | [NBS-2 pack unit + score gate](runs/2026-12-21_095937Z_bench_2d7a98f/RUN.md) |
| 2026-12-21 09:51:59 | bench | `fdd0cce` | pass | [NBS-25 Markdown results block gate](runs/2026-12-21_095159Z_bench_fdd0cce/RUN.md) |
| 2026-12-21 09:44:47 | bench | `77279eb` | pass | [nexus-bench gate after name-key joining, rerun after rustfmt (28 unit tests)](runs/2026-12-21_094447Z_bench_77279eb/RUN.md) |
| 2026-12-21 09:44:39 | bench | `8799ba3` | fail | [nexus-bench gate after name-key joining (28 unit tests)](runs/2026-12-21_094439Z_bench_8799ba3/RUN.md) |
| 2026-12-21 09:36:26 | bench | `0e0de93` | pass | [Real Epoch AI + LMArena + Hugging Face import, verify, score (NBS-21)](runs/2026-12-21_093626Z_bench_0e0de93/RUN.md) |
| 2026-12-21 09:35:53 | bench | `0e0de93` | pass | [nexus-bench gate (27 unit tests incl. Hugging Face importer)](runs/2026-12-21_093553Z_bench_0e0de93/RUN.md) |
| 2026-12-21 09:20:18 | share | `129f267` | pass | [CSH-12b: community packages over live swarm sessions](runs/2026-12-21_092018Z_share_129f267/RUN.md) |
| 2026-12-21 09:18:33 | bench | `d10691c` | pass | [Real Epoch AI + LMArena import, verify, score (NBS-21)](runs/2026-12-21_091833Z_bench_d10691c/RUN.md) |
| 2026-12-21 09:18:28 | bench | `d10691c` | pass | [nexus-bench gate incl. importer unit tests (NBS-1/3/20/21)](runs/2026-12-21_091828Z_bench_d10691c/RUN.md) |
| 2026-12-21 09:03:21 | bench | `dc84e92` | pass | [nexus-bench gate: fmt, clippy, unit tests, end-to-end CLI scoring (NBS-1/3/20)](runs/2026-12-21_090321Z_bench_dc84e92/RUN.md) |
| 2026-12-21 08:58:26 | share | `3d4441b` | pass | [CSH-PC-1 follow-up: pack staging cleanup + pinned real-fit downloads](runs/2026-12-21_085826Z_share_3d4441b/RUN.md) |
| 2026-12-21 06:50:51 | share | `4ca6586` | pass | [nexus-share CSH-12/13 + nexus-swarm share.community](runs/2026-12-21_065051Z_share_4ca6586/RUN.md) |
| 2026-12-21 06:36:24 | share | `47b3e19` | pass | [nexus-share CSH-8/9/11: index, search, snapshots, previews](runs/2026-12-21_063624Z_share_47b3e19/RUN.md) |
| 2026-12-21 06:26:14 | e2e | `64e47be` | partial | [E2E tiers 1-2 after nexus-share (CSH-1..7)](runs/2026-12-21_062614Z_e2e_64e47be/RUN.md) |
| 2026-12-21 06:20:06 | share-real | `78acd7f` | pass | [Real PEFT LoRA vs real Qwen bases; pack/verify/install; Kubo cross-check (CSH-2/5/7)](runs/2026-12-21_062006Z_share-real_78acd7f/RUN.md) |
| 2026-12-21 06:19:22 | share | `4c4dd10` | pass | [nexus-share unit + Kubo vector tests, clippy, fmt (CSH-1..7)](runs/2026-12-21_061922Z_share_4c4dd10/RUN.md) |
| 2026-12-21 04:43:40 | e2e | `2471dc5` | partial | [E2E F-20 tiers 1-2 for A2A-4a client](runs/2026-12-21_044340Z_e2e_2471dc5/RUN.md) |
| 2026-12-21 04:41:16 | claude-rust | `2471dc5` | pass | [ci.yml desktop job replay for A2A-4a nexus a2a directory/adopt](runs/2026-12-21_044116Z_claude-rust_2471dc5/RUN.md) |
| 2026-12-21 04:22:26 | docs | `b0aec8a` | pass | [A2A design record status row: docs checks](runs/2026-12-21_042226Z_docs_b0aec8a/RUN.md) |
| 2026-12-21 04:05:16 | e2e | `50fad37` | partial | [E2E suite validation + tier 1-2 F-20 repo-rule checks for the A2A client files](runs/2026-12-21_040516Z_e2e_50fad37/RUN.md) |
| 2026-12-21 04:02:57 | claude-rust | `50fad37` | pass | [Local replay of ci.yml desktop job with the nexus a2a client](runs/2026-12-21_040257Z_claude-rust_50fad37/RUN.md) |
| 2026-12-21 01:30:58 | runtime-nxdb41-sd-skip | `305d2c2` | pass | [nxdb41 test after the report-every-case change: build + skip without a model](runs/2026-12-21_013058Z_runtime-nxdb41-sd-skip_305d2c2/RUN.md) |
| 2026-12-21 01:24:43 | runtime-nxdb41-repeat24 | `305d2c2` | pass | [PC-NXDB-41-1 control: same SD 2.1 request 4 times with 24 rayon threads on 4 cores](runs/2026-12-21_012443Z_runtime-nxdb41-repeat24_305d2c2/RUN.md) |
| 2026-12-21 01:20:17 | runtime-nxdb41-repeat | `305d2c2` | pass | [PC-NXDB-41-1 control: same SD 2.1 request drawn 4 times from one load (no NXDB)](runs/2026-12-21_012017Z_runtime-nxdb41-repeat_305d2c2/RUN.md) |
| 2026-12-21 00:39:03 | runtime-nxdb41-sd-real | `0b721be` | pass | [PC-NXDB-41-1 cloud: SD 2.1-base pixel identity, safetensors vs NXDB partitions](runs/2026-12-21_003903Z_runtime-nxdb41-sd-real_0b721be/RUN.md) |
| 2026-12-20 21:59:35 | sitelearn-bundle | `bb22aff` | pass | [SL-PC-5 cloud half: import the PC's signed semver.org bundle](runs/2026-12-20_215935Z_sitelearn-bundle_bb22aff/RUN.md) |
| 2026-12-20 21:47:33 | claude-ui-sitelearn | `a9da6c2` | pass | [SL-PC-7 recheck note: Category database panel re-reads after learn progress and forget](runs/2026-12-20_214733Z_claude-ui-sitelearn_a9da6c2/RUN.md) |
| 2026-12-20 21:46:11 | nxdb48-selftrain-round | `a9da6c2` | pass | [NXDB-48: one real self-train round, lr 3e-4 x 40 steps (cap check fixed)](runs/2026-12-20_214611Z_nxdb48-selftrain-round_a9da6c2/RUN.md) |
| 2026-12-20 21:38:30 | nxdb48-selftrain-round | `a9da6c2` | fail | [NXDB-48: one real self-train round, lr 3e-4 x 40 steps](runs/2026-12-20_213830Z_nxdb48-selftrain-round_a9da6c2/RUN.md) |
| 2026-12-20 21:28:25 | nxdb48-selftrain-round | `a9da6c2` | fail | [NXDB-48: one real self-train round (Qwen2.5 0.5B, Qwen3Guard 0.6B guards), rerun](runs/2026-12-20_212825Z_nxdb48-selftrain-round_a9da6c2/RUN.md) |
| 2026-12-20 21:25:00 | nxdb42-vision-cache | `80d6b24` | pass | [nxdb42-vision-cache](runs/2026-12-20_212500Z_nxdb42-vision-cache_80d6b24/RUN.md) |
| 2026-12-20 21:19:00 | nxdb48-selftrain-round | `a9da6c2` | fail | [NXDB-48: one real self-train round (Qwen2.5 0.5B, Qwen3Guard 0.6B guards)](runs/2026-12-20_211900Z_nxdb48-selftrain-round_a9da6c2/RUN.md) |
| 2026-12-20 20:52:49 | runtime-nxdb41-sd | `9319d80` | pass | [NXDB-41: SD 2.x components load from NXDB partitions](runs/2026-12-20_205249Z_runtime-nxdb41-sd_9319d80/RUN.md) |
| 2026-12-20 20:50:40 | nxdb44-real-models | `5263e10` | pass | [nxdb44-real-models](runs/2026-12-20_205040Z_nxdb44-real-models_5263e10/RUN.md) |
| 2026-12-20 20:34:38 | sitelearn-prune | `5263e10` | pass | [SL-PC-7 follow-up: prune empty categories after forgetting a site](runs/2026-12-20_203438Z_sitelearn-prune_5263e10/RUN.md) |
| 2026-12-20 19:52:40 | claude-ui-sitelearn | `08908e1` | pass | [SL-PC-7 finding: Learned sites Forget asks first](runs/2026-12-20_195240Z_claude-ui-sitelearn_08908e1/RUN.md) |
| 2026-12-20 19:44:33 | runtime-offline-default | `c3710bd` | pass | [Offline Mode ships on by default (owner decision)](runs/2026-12-20_194433Z_runtime-offline-default_c3710bd/RUN.md) |
| 2026-12-20 19:01:03 | embodb-nxdb-windows-writer | `942694e` | pass | [embodb-nxdb-windows-writer](runs/2026-12-20_190103Z_embodb-nxdb-windows-writer_942694e/RUN.md) |
| 2026-12-20 13:58:22 | runtime-tool-calls | `95114c8` | pass | [PC-NXDB-43-1 fix: <tools>-wrapped tool calls parsed](runs/2026-12-20_135822Z_runtime-tool-calls_95114c8/RUN.md) |
| 2026-12-20 13:38:29 | notebook-nti114 | `df722ba` | fail | [NTI-114 notebook retrieval on a NEW question set (20 in-scope + 4 out-of-scope, Qwen2.5-7B)](runs/2026-12-20_133829Z_notebook-nti114_df722ba/RUN.md) |
| 2026-12-20 13:11:33 | nxdb52b-windows-jail | `4254648` | pass | [nxdb52b-windows-jail](runs/2026-12-20_131133Z_nxdb52b-windows-jail_4254648/RUN.md) |
| 2026-12-20 12:55:02 | desktop-convert-nxdb51-fix | `96bc882` | pass | [desktop-convert-nxdb51-fix](runs/2026-12-20_125502Z_desktop-convert-nxdb51-fix_96bc882/RUN.md) |
| 2026-12-20 12:22:39 | runtime-nxdb50-projector | `bd7480c` | pass | [runtime-nxdb50-projector](runs/2026-12-20_122239Z_runtime-nxdb50-projector_bd7480c/RUN.md) |
| 2026-12-20 12:13:34 | runtime-nxdb50-mamba | `bd7480c` | pass | [runtime-nxdb50-mamba](runs/2026-12-20_121334Z_runtime-nxdb50-mamba_bd7480c/RUN.md) |
| 2026-12-20 12:11:48 | front-matter-nti113 | `eeb8abe` | fail | [NTI-113 front-matter gate on new held-out set 3 (44 docs, Qwen2.5-7B)](runs/2026-12-20_121148Z_front-matter-nti113_eeb8abe/RUN.md) |
| 2026-12-20 12:11:29 | runtime-nxdb50-hybrid | `ce51920` | pass | [runtime-nxdb50-hybrid](runs/2026-12-20_121129Z_runtime-nxdb50-hybrid_ce51920/RUN.md) |
| 2026-12-20 12:10:36 | nxdb43-route-dry | `ce51920` | pass | [PC-NXDB-43-1 prep: routed tool_loop_bench dry run (no model)](runs/2026-12-20_121036Z_nxdb43-route-dry_ce51920/RUN.md) |
| 2026-12-20 12:10:28 | nxdb43-route-dry | `ce51920` | invalid | [INVALID (setup error: NXDB_BIN was not exported in the shell; rerun is 2026-12-20_121036Z): PC-NXDB-43-1 prep: routed tool_loop_bench dry run (no model)](runs/2026-12-20_121028Z_nxdb43-route-dry_ce51920/RUN.md) |
| 2026-12-20 11:51:43 | desktop-convert-nxdb51 | `311d028` | pass | [desktop-convert-nxdb51](runs/2026-12-20_115143Z_desktop-convert-nxdb51_311d028/RUN.md) |
| 2026-12-20 11:46:27 | sl-pc-9-followups | `311d028` | pass | [SL-PC-9 follow-ups: site_status state, direct-load subfolders](runs/2026-12-20_114627Z_sl-pc-9-followups_311d028/RUN.md) |
| 2026-12-20 11:44:46 | desktop-convert-nxdb51 | `311d028` | invalid | [INVALID (CI script error: claude-rust-core was run from the engine workspace (not a member); runtime results in it were valid (1479 + 3 + 5 passed). Re-run with the fixed script.): desktop-convert-nxd](runs/2026-12-20_114446Z_desktop-convert-nxdb51_311d028/RUN.md) |
| 2026-12-20 11:36:47 | desktop-convert-nxdb51 | `311d028` | invalid | [INVALID (cloud disk filled during the lib test build (No space left on device); output not captured. Re-run after clearing build caches.): desktop-convert-nxdb51](runs/2026-12-20_113647Z_desktop-convert-nxdb51_311d028/RUN.md) |
| 2026-12-20 11:10:38 | embodb-acl | `7ecf932` | pass | [EMB-PC-8 finding: embodb settings folder and embodb.json owner-only](runs/2026-12-20_111038Z_embodb-acl_7ecf932/RUN.md) |
| 2026-12-20 08:24:05 | gpu-safety | `665b36a` | pass | [NEXUS_GPU_ADAPTER pick rule shared by all GPU paths](runs/2026-12-20_082405Z_gpu-safety_665b36a/RUN.md) |
| 2026-12-20 08:21:29 | fourth-mode-gpu | `b75f42d` | pass | [FM-PC-GPU-0/1/2/3 on the RX 7900 XT](runs/2026-12-20_082129Z_fourth-mode-gpu_b75f42d/RUN.md) |
| 2026-12-20 08:03:47 | sitelearn-nxdb | `5413904` | partial | [NXDB-PC-20: site learning into NXDB on Windows](runs/2026-12-20_080347Z_sitelearn-nxdb_5413904/RUN.md) |
| 2026-12-20 07:56:26 | nxdb-tiers | `5413904` | pass | [NXDB-PC-17: store tiers on NVMe + HDD](runs/2026-12-20_075626Z_nxdb-tiers_5413904/RUN.md) |
| 2026-12-20 07:55:16 | nxdb-packs | `5413904` | partial | [NXDB-PC-21 first half: body packs on Windows](runs/2026-12-20_075516Z_nxdb-packs_5413904/RUN.md) |
| 2026-12-20 07:55:15 | nxdb-lessons | `5413904` | pass | [NXDB-PC-18: experience memory on Windows](runs/2026-12-20_075515Z_nxdb-lessons_5413904/RUN.md) |
| 2026-12-20 07:54:25 | gpu-safety | `60d6a97` | pass | [Per-backend GPU adapter listing + listing-only diagnostic (FM-PC-GPU-0)](runs/2026-12-20_075425Z_gpu-safety_60d6a97/RUN.md) |
| 2026-12-20 07:46:09 | fourth-mode-gpu | `5413904` | fail | [FM-PC-GPU-1/2/3 on Windows: no adapter found by gpu_safety](runs/2026-12-20_074609Z_fourth-mode-gpu_5413904/RUN.md) |
| 2026-12-20 07:33:20 | fourth-mode-vii | `5413904` | pass | [FM-PC-VII-3: TPM-keyed page-encrypted state database (CAP-280)](runs/2026-12-20_073320Z_fourth-mode-vii_5413904/RUN.md) |
| 2026-12-20 07:31:44 | basalt-kv-mtp | `1a1bbb0` | pass | [BSL-16 KV fidelity at 4K and BSL-3 drafting counters](runs/2026-12-20_073144Z_basalt-kv-mtp_1a1bbb0/RUN.md) |
| 2026-12-20 07:03:26 | basalt-wave1 | `1a1bbb0` | pass | [BSL-PC-1 7B reduced: base vs suffix + bucket](runs/2026-12-20_070326Z_basalt-wave1_1a1bbb0/RUN.md) |
| 2026-12-20 07:03:25 | basalt-kv | `1a1bbb0` | pass | [BSL-PC-6: KV store f32 vs int8c vs k8v5](runs/2026-12-20_070325Z_basalt-kv_1a1bbb0/RUN.md) |
| 2026-12-20 07:03:11 | basalt-mtp | `1a1bbb0` | pass | [BSL-PC-5: Qwen3.5-0.8B drafting rows, verify cost, batched prefill](runs/2026-12-20_070311Z_basalt-mtp_1a1bbb0/RUN.md) |
| 2026-12-20 03:40:55 | ci-real-numpy | `df5e235` | pass | [CAP-376 real-model test with the hash-locked numpy venv (CI fix)](runs/2026-12-20_034055Z_ci-real-numpy_df5e235/RUN.md) |
| 2026-12-19 23:11:53 | ci-local-replay | `9561cb7` | pass | [Local replay of the CI rust workspace tests (chunked) and the fuzz job before pushing](runs/2026-12-19_231153Z_ci-local-replay_9561cb7/RUN.md) |
| 2026-12-19 20:03:02 | embodb-nxdb58-15 | `5648593` | pass | [NXDB-58.15 swarm sharing on the NXDB backend: two-node lab + regressions](runs/2026-12-19_200302Z_embodb-nxdb58-15_5648593/RUN.md) |
| 2026-12-19 19:15:29 | embodb-nxdb58-13 | `f455b1e` | pass | [NXDB-58.13: embodied routes on the NXDB body backend](runs/2026-12-19_191529Z_embodb-nxdb58-13_f455b1e/RUN.md) |
| 2026-12-19 18:00:09 | nxdb58-12-cliche | `bd9b634` | pass | [NXDB-58.12 cliche library retest on fitting tasks (accuracy rule)](runs/2026-12-19_180009Z_nxdb58-12-cliche_bd9b634/RUN.md) |
| 2026-12-19 17:37:02 | nxdb58-9-board | `fa16ac9` | pass | [NXDB-58.9 blackboard retest on LiveCodeBench set80 (accuracy rule)](runs/2026-12-19_173702Z_nxdb58-9-board_fa16ac9/RUN.md) |
| 2026-12-19 14:49:43 | claude-ui-nxdb52 | `e048257` | pass | [claude-ui-nxdb52](runs/2026-12-19_144943Z_claude-ui-nxdb52_e048257/RUN.md) |
| 2026-12-19 14:32:48 | runtime-nxdb50 | `8c6ff4b` | pass | [runtime-nxdb50](runs/2026-12-19_143248Z_runtime-nxdb50_8c6ff4b/RUN.md) |
| 2026-12-19 13:51:43 | sitelearn-nxdb53 | `1a07007` | pass | [sitelearn-nxdb53](runs/2026-12-19_135143Z_sitelearn-nxdb53_1a07007/RUN.md) |
| 2026-12-19 13:37:14 | runtime | `cffe29b` | pass | [NXDB-52 op route and store-writer jail; nexus-runtime lib tests](runs/2026-12-19_133714Z_runtime_cffe29b/RUN.md) |
| 2026-12-19 12:57:36 | runtime-mirage | `d06461b` | pass | [Mirage final cloud re-check on main d06461b5 before resolving](runs/2026-12-19_125736Z_runtime-mirage_d06461b/RUN.md) |
| 2026-12-19 12:56:32 | mesh | `875cb30` | pass | [CAP-280 hwdb software-sealer unit test](runs/2026-12-19_125632Z_mesh_875cb30/RUN.md) |
| 2026-12-19 12:42:38 | fourth-mode-caps | `4801f87` | pass | [Domain XIV GET/proxy cells: header SLA, GET dry run, schema-triggered envelope](runs/2026-12-19_124238Z_fourth-mode-caps_4801f87/RUN.md) |
| 2026-12-19 12:23:21 | artex-isolated-agpl | `97786bd` | pass | [ARTEX isolated AGPL-3.0 pin + upstream checker tests (ARX-11)](runs/2026-12-19_122321Z_artex-isolated-agpl_97786bd/RUN.md) |
| 2026-12-16 15:56:03 | sitelearn | `9754044` | pass | [NTI-131 NXDB-primary code-learning ingest (code_learn + full sitelearn lib)](runs/2026-12-16_155603Z_sitelearn_9754044/RUN.md) |
| 2026-12-16 11:27:38 | runtime | `e26a063` | pass | [NXDB-50/60: .nxdb model folder loads through the engine and is bit-identical to the source GGUF](runs/2026-12-16_112738Z_runtime_e26a063/RUN.md) |
| 2026-12-16 09:26:37 | runtime | `2d7e1bd` | pass | [PRC-50 auto-plan returns reasons and applies safe fields](runs/2026-12-16_092637Z_runtime_2d7e1bd/RUN.md) |
| 2026-12-16 00:44:15 | cpp-distributed | `52a2fe4` | pass | [cpp-distributed](runs/2026-12-16_004415Z_cpp-distributed_52a2fe4/RUN.md) |
| 2026-12-16 00:26:50 | cpp-distributed | `52a2fe4` | pass | [cpp-distributed](runs/2026-12-16_002650Z_cpp-distributed_52a2fe4/RUN.md) |
| 2026-12-14 06:14:29 | recovery-packet-nti83 | `847be0b` | pass | [NTI-83 recovery packet vs free-text summary after Compact (Qwen2.5-1.5B, 12 scripted sessions)](runs/2026-12-14_061429Z_recovery-packet-nti83_847be0b/RUN.md) |
| 2026-12-14 05:22:47 | kaggle-nti123 | `a2cf0aa` | pass | [NTI-123 Kaggle Models search (real, anonymous) + bridge/UI tests](runs/2026-12-14_052247Z_kaggle-nti123_a2cf0aa/RUN.md) |
| 2026-12-14 05:11:51 | hf-mirror-nti126 | `4889e70` | pass | [NTI-126: nexus get and search through a Hugging Face mirror](runs/2026-12-14_051151Z_hf-mirror-nti126_4889e70/RUN.md) |
| 2026-12-14 05:02:38 | ngc-linkout-nti130 | `f709a52` | pass | [NTI-130 link-out: allow-list, Discover button, UI tests](runs/2026-12-14_050238Z_ngc-linkout-nti130_f709a52/RUN.md) |
| 2026-12-14 04:58:52 | ngc-study-nti130 | `f709a52` | pass | [NTI-130: NGC catalog census (formats NEXUS could run)](runs/2026-12-14_045852Z_ngc-study-nti130_f709a52/RUN.md) |
| 2026-12-14 04:51:20 | batching-cancel-nti131-unit | `30f5ce9` | pass | [NTI-131 unit and integration tests (re-run after the counter fix)](runs/2026-12-14_045120Z_batching-cancel-nti131-unit_30f5ce9/RUN.md) |
| 2026-12-14 04:33:02 | batching-cancel-nti131-unit | `30f5ce9` | fail | [NTI-131 unit and integration tests](runs/2026-12-14_043302Z_batching-cancel-nti131-unit_30f5ce9/RUN.md) |
| 2026-12-14 04:29:47 | batching-cancel-nti131-before | `30f5ce9` | fail | [NTI-131 baseline: batching mode before the fix (main 30f5ce9 serving.rs)](runs/2026-12-14_042947Z_batching-cancel-nti131-before_30f5ce9/RUN.md) |
| 2026-12-14 04:20:41 | batching-cancel-nti131 | `30f5ce9` | pass | [NTI-131: stop-on-disconnect with continuous batching](runs/2026-12-14_042041Z_batching-cancel-nti131_30f5ce9/RUN.md) |
| 2026-12-13 23:37:09 | basalt-wave5 | `0f17d7e` | pass | [BSL-17 picture prompts in the prefix cache: bit-identical reuse + SmolVLM-256M first-token timing](runs/2026-12-13_233709Z_basalt-wave5_0f17d7e/RUN.md) |
| 2026-12-13 23:37:01 | basalt-wave5 | `0f17d7e` | partial | [BSL-3 chance-binned MTP draft windows: same tokens + speed vs fixed MTP and plain](runs/2026-12-13_233701Z_basalt-wave5_0f17d7e/RUN.md) |
| 2026-12-13 21:21:03 | basalt-wave5 | `410fced` | partial | [BSL-13 route tail skip: worst-case LCB + KL, memory-capped speed (Granite 4.0 H Tiny MoE)](runs/2026-12-13_212103Z_basalt-wave5_410fced/RUN.md) |
| 2026-12-13 20:17:35 | basalt-wave5 | `5d59a55` | pass | [BSL-16 K8V5 KV pages: fidelity vs f32/f16/int8c and LCB smoke 20 (Qwen2.5-0.5B, Qwen2.5-Coder-1.5B)](runs/2026-12-13_201735Z_basalt-wave5_5d59a55/RUN.md) |
| 2026-12-13 18:01:15 | basalt-wave5 | `8996655` | partial | [BSL-4 2a/2b: Qwen3.5 recurrent rollback + MTP drafter, identity + speed](runs/2026-12-13_180115Z_basalt-wave5_8996655/RUN.md) |
| 2026-12-13 16:21:02 | basalt-wave5 | `1ad973d` | pass | [BSL-4 step 1: batched Qwen3.5 Gated DeltaNet prefill, identity + speed](runs/2026-12-13_162102Z_basalt-wave5_1ad973d/RUN.md) |
| 2026-12-13 15:52:25 | basalt-wave4 | `b00a920` | pass | [BSL-14: chained prefix files + free-space floor, 8-turn chat A/B and restart](runs/2026-12-13_155225Z_basalt-wave4_b00a920/RUN.md) |
| 2026-12-13 15:49:51 | embodb | `1d4dbed` | pass | [EMB-34b: embodb explain asks competence for app:<app> (all nexus-embodb tests)](runs/2026-12-13_154951Z_embodb_1d4dbed/RUN.md) |
| 2026-12-13 15:01:19 | emb-part2-studies | `3cd8d16` | pass | [EMB-30b: part-2 studies re-run with the RNG choice fix (high bits)](runs/2026-12-13_150119Z_emb-part2-studies_3cd8d16/RUN.md) |
| 2026-12-13 14:57:32 | basalt-wave3 | `81a0c1a` | partial | [BSL-9/10/12: expert tier trace replay, memory-capped A/B, exactness, unit tests](runs/2026-12-13_145732Z_basalt-wave3_81a0c1a/RUN.md) |
| 2026-12-13 14:30:27 | explain-summary-grades | `c43d4b3` | pass | [NTI-136 hand grades of the 69 kept sentences](runs/2026-12-13_143027Z_explain-summary-grades_c43d4b3/RUN.md) |
| 2026-12-13 14:30:27 | explain-summary-gate | `c43d4b3` | pass | [NTI-136 gate: 7B summaries of 2 NEW held-out commits](runs/2026-12-13_143027Z_explain-summary-gate_c43d4b3/RUN.md) |
| 2026-12-13 14:28:16 | explain-summary | `c43d4b3` | pass | [NTI-136 tests: explain summaries, bridge, claude-ui, ui-smoke](runs/2026-12-13_142816Z_explain-summary_c43d4b3/RUN.md) |
| 2026-12-13 14:20:29 | idle-suspend-fix | `4c0b9a8` | pass | [CAP-421 idle suspension waits for in-flight requests](runs/2026-12-13_142029Z_idle-suspend-fix_4c0b9a8/RUN.md) |
| 2026-12-13 14:19:53 | basalt-wave2 | `b1dc3c7` | pass | [Basalt wave 2: BSL-7 multi-input native K-quant kernels, BSL-6 worker pinning](runs/2026-12-13_141953Z_basalt-wave2_b1dc3c7/RUN.md) |
| 2026-12-13 13:33:09 | cs-gate-and-run-log | `3f5767b` | pass | [Unit tests: broad-screen rule name, catdb fit-to-gate, refused Run in sandbox logged](runs/2026-12-13_133309Z_cs-gate-and-run-log_3f5767b/RUN.md) |
| 2026-12-13 13:32:57 | cs-dbpedia-census | `3f5767b` | partial | [DBpedia child-safety census + 100 turns on main before the catdb fix](runs/2026-12-13_133257Z_cs-dbpedia-census_3f5767b/RUN.md) |
| 2026-12-13 13:27:03 | runtime-pool-osub | `ba50ab8` | pass | [BSL-OSUB: spin pool on shared CPUs (two runtimes, busy loops, cargo build), yield fix](runs/2026-12-13_132703Z_runtime-pool-osub_ba50ab8/RUN.md) |
| 2026-12-13 13:26:39 | cs-dbpedia-turns | `3f5767b` | pass | [DBpedia catdb chat turns, broad screen OFF, after catdb fit-to-gate](runs/2026-12-13_132639Z_cs-dbpedia-turns_3f5767b/RUN.md) |
| 2026-12-13 13:20:22 | cs-dbpedia-turns | `3f5767b` | pass | [DBpedia catdb chat turns, broad screen ON, after catdb fit-to-gate](runs/2026-12-13_132022Z_cs-dbpedia-turns_3f5767b/RUN.md) |
| 2026-12-13 12:56:01 | explain-summary | `15c320f` | pass | [NTI-135 change view + summaries: unit, bridge and UI tests (after the axe fix)](runs/2026-12-13_125601Z_explain-summary_15c320f/RUN.md) |
| 2026-12-13 12:52:18 | explain-summary | `52014fa` | fail | [NTI-135 change view + summaries: unit, bridge and UI tests](runs/2026-12-13_125218Z_explain-summary_52014fa/RUN.md) |
| 2026-12-13 12:52:10 | explain-summary-grades | `52014fa` | pass | [NTI-135 held-out summaries graded sentence by sentence](runs/2026-12-13_125210Z_explain-summary-grades_52014fa/RUN.md) |
| 2026-12-13 12:40:12 | claude-ui | `4e58b41` | pass | [claude-ui tests after the Speed up card labels](runs/2026-12-13_124012Z_claude-ui_4e58b41/RUN.md) |
| 2026-12-13 12:40:04 | claude-rust | `4e58b41` | pass | [agent_cli + fast card tests after the offline hint and model-summary label](runs/2026-12-13_124004Z_claude-rust_4e58b41/RUN.md) |
| 2026-12-13 12:30:00 | claude-rust-fast-card | `ac8b15e` | pass | [NTI-PC-8 Speed up rerun on Windows: 7B port, cargo check, Verify 4/4 (relayed result)](runs/2026-12-13_123000Z_claude-rust-fast-card_ac8b15e/RUN.md) |
| 2026-12-13 12:27:54 | claude-ui | `595d7e9` | pass | [claude-ui unit tests incl. Estimate memory text from the real fit answer](runs/2026-12-13_122754Z_claude-ui_595d7e9/RUN.md) |
| 2026-12-13 12:27:51 | runtime | `595d7e9` | pass | [real fit answer for a library model, written as the UI fixture](runs/2026-12-13_122751Z_runtime_595d7e9/RUN.md) |
| 2026-12-13 12:13:07 | basalt-wave0 | `20130a9` | pass | [Basalt wave 0: BSL-19 batch identity (engine + served) and BSL-8 step clock](runs/2026-12-13_121307Z_basalt-wave0_20130a9/RUN.md) |
| 2026-12-13 11:57:43 | runtime-nxmfacts-real | `81ae622` | pass | [PRC-39b real SmolLM2-135M .nxm vs .nexus fit facts](runs/2026-12-13_115743Z_runtime-nxmfacts-real_81ae622/RUN.md) |
| 2026-12-13 11:57:42 | runtime-nxmfacts | `81ae622` | pass | [PRC-39b .nxm fit facts from the embedded manifest (tests)](runs/2026-12-13_115742Z_runtime-nxmfacts_81ae622/RUN.md) |
| 2026-12-13 11:50:25 | claude-rust | `87f9997` | pass | [agent_cli no-terminal check + repeat stop; Speed up card real flow](runs/2026-12-13_115025Z_claude-rust_87f9997/RUN.md) |
| 2026-12-13 11:46:24 | runtime-fitcard-pc-verify | `196f727` | pass | [PRC-41 PC-made fit cards verify in the cloud](runs/2026-12-13_114624Z_runtime-fitcard-pc-verify_196f727/RUN.md) |
| 2026-12-13 11:44:16 | claude-ui | `dd1fd0c` | pass | [claude-ui unit tests after MM-4 fix](runs/2026-12-13_114416Z_claude-ui_dd1fd0c/RUN.md) |
| 2026-12-13 11:43:35 | runtime | `dd1fd0c` | pass | [library folders + fit route for library models (PC findings a, b)](runs/2026-12-13_114335Z_runtime_dd1fd0c/RUN.md) |
| 2026-12-13 11:43:35 | claude-rust | `dd1fd0c` | pass | [core lib incl. cold_start_link (MM-6)](runs/2026-12-13_114335Z_claude-rust_dd1fd0c/RUN.md) |
| 2026-12-13 11:41:57 | claude-ui | `dd1fd0c` | pass | [UI smoke incl. Edit and resend on a just-sent message (MM-4)](runs/2026-12-13_114157Z_claude-ui_dd1fd0c/RUN.md) |
| 2026-12-13 11:37:36 | basalt-wave1 | `d7ea98d` | pass | [Basalt wave 1 (BSL-1/2/5) cloud matrix: token identity and tokens/s on LCB smoke subset](runs/2026-12-13_113736Z_basalt-wave1_d7ea98d/RUN.md) |
| 2026-12-13 11:36:57 | pc-findings-3 | `50531c4` | pass | [PC findings: Quality tabs wrap at 1280x820, catdb counters refresh, Run in sandbox refuses before the dialog](runs/2026-12-13_113657Z_pc-findings-3_50531c4/RUN.md) |
| 2026-12-13 11:31:24 | explain-summary-gate | `52014fa` | pass | [NTI-135 plain-English summaries: held-out gate (7B local model)](runs/2026-12-13_113124Z_explain-summary-gate_52014fa/RUN.md) |
| 2026-12-13 11:29:55 | pq-tls-pc | `50531c4` | pass | [NTI-PC-92b: stage peers on Windows with the new DACL checks, PQ TLS](runs/2026-12-13_112955Z_pq-tls-pc_50531c4/RUN.md) |
| 2026-12-13 11:29:46 | claude-rust-package | `50531c4` | partial | [NTI-PC-8 Windows NSIS install: nexus on PATH (relayed result)](runs/2026-12-13_112946Z_claude-rust-package_50531c4/RUN.md) |
| 2026-12-13 10:27:12 | runtime | `8a7053b` | pass | [nexus-runtime direct_load after NEXUS_LIBRARY_DIR](runs/2026-12-13_102712Z_runtime_8a7053b/RUN.md) |
| 2026-12-13 10:25:36 | claude-ui | `8a7053b` | pass | [UI smoke incl. live Offline pill after switching Offline Mode](runs/2026-12-13_102536Z_claude-ui_8a7053b/RUN.md) |
| 2026-12-13 10:25:18 | claude-ui | `8a7053b` | pass | [claude-ui unit tests after PC download findings (modelLibraryDir config)](runs/2026-12-13_102518Z_claude-ui_8a7053b/RUN.md) |
| 2026-12-13 10:24:37 | claude-rust | `8a7053b` | pass | [core lib after PC download findings (offline resume/retry, recount, library folder)](runs/2026-12-13_102437Z_claude-rust_8a7053b/RUN.md) |
| 2026-12-13 10:21:34 | pq-crossverify | `66b27bf` | pass | [NTI-PC-106 Linux half: PC-signed hybrid embodied pack verifies on Linux](runs/2026-12-13_102134Z_pq-crossverify_66b27bf/RUN.md) |
| 2026-12-13 10:18:46 | desktop-pc-fixes | `6ae8853` | pass | [NTI-PC-7 fixes: pack Save as (workspace.pack save), plain teach refusals, Markdown teach in the runtime](runs/2026-12-13_101846Z_desktop-pc-fixes_6ae8853/RUN.md) |
| 2026-12-13 10:16:58 | claude-ui | `6ae8853` | pass | [NTI-PC-7 desktop fixes: pack Save as, Use in Develop inserts only](runs/2026-12-13_101658Z_claude-ui_6ae8853/RUN.md) |
| 2026-12-13 10:06:00 | runtime | `83884e5` | pass | [NXDB-39 chat eval through nexus-runtime: NXDB 94 vs catdb 57 vs none 52 of 100 (1.5B model)](runs/2026-12-13_100600Z_runtime_83884e5/RUN.md) |
| 2026-12-13 10:02:05 | claude-rust | `f9ffbf9` | pass | [NTI-PC-64b Python fallback + NTI-PC-63 schedules ACL and refused-command record](runs/2026-12-13_100205Z_claude-rust_f9ffbf9/RUN.md) |
| 2026-12-13 09:59:14 | p2pg-windows-acl | `17300e2` | pass | [nexus-p2pg Windows owner/DACL checks for stage seed/trust files and ledger (NTI-PC-92 follow-up)](runs/2026-12-13_095914Z_p2pg-windows-acl_17300e2/RUN.md) |
| 2026-12-13 09:58:22 | roles-acc6 | `2226c75` | fail | [ACC-6 paired rescore: L3 role picker vs shipped picker on the NTI-76 held-out set](runs/2026-12-13_095822Z_roles-acc6_2226c75/RUN.md) |
| 2026-12-13 09:58:21 | lcb-focus | `2226c75` | fail | [ACC-5 Focus entropy cap (NEXUS_SAMPLER_ENTROPY_CAP=1.0) on 80 LCB easy problems](runs/2026-12-13_095821Z_lcb-focus_2226c75/RUN.md) |
| 2026-12-13 09:56:28 | claude-rust-package | `d0ac2df` | pass | [Installer PATH hooks: static checks + makensis compile](runs/2026-12-13_095628Z_claude-rust-package_d0ac2df/RUN.md) |
| 2026-12-13 09:55:18 | browser-agent-gate | `75f6a44` | partial | [NTI-132 A/B: held-out set 2 with the loop guards OFF (stopped after 8 of 10 tasks)](runs/2026-12-13_095518Z_browser-agent-gate_75f6a44/RUN.md) |
| 2026-12-13 09:54:18 | claude-rust-package | `a9075ed` | partial | [NTI-PC-8: NSIS install with the CLI and fast-anything, first half](runs/2026-12-13_095418Z_claude-rust-package_a9075ed/RUN.md) |
| 2026-12-13 09:53:32 | claude-rust-package | `7bcd297` | pass | [cli-programs tests incl. Windows Python lookup order](runs/2026-12-13_095332Z_claude-rust-package_7bcd297/RUN.md) |
| 2026-12-13 09:52:23 | vendor-crlf | `7bcd297` | pass | [Vendored trees survive a core.autocrlf=true checkout (.gitattributes -text)](runs/2026-12-13_095223Z_vendor-crlf_7bcd297/RUN.md) |
| 2026-12-13 09:52:03 | schedule | `a9075ed` | pass | [NTI-PC-63: nexus schedule run-due from Windows Task Scheduler](runs/2026-12-13_095203Z_schedule_a9075ed/RUN.md) |
| 2026-12-13 09:48:57 | pq-tls | `a9075ed` | partial | [NTI-PC-92: post-quantum TLS in the runtime on Windows](runs/2026-12-13_094857Z_pq-tls_a9075ed/RUN.md) |
| 2026-12-13 09:22:46 | desktop-media-rules | `099c5fa` | pass | [Desktop media rules after merging main: claude-rust lib + parity, claude-ui tests](runs/2026-12-13_092246Z_desktop-media-rules_099c5fa/RUN.md) |
| 2026-12-13 09:17:10 | desktop-media-rules | `75f6a44` | pass | [Approval wording test for mediaSafeguardsToggle](runs/2026-12-13_091710Z_desktop-media-rules_75f6a44/RUN.md) |
| 2026-12-13 09:17:10 | browser-agent | `75f6a44` | pass | [NTI-132 deterministic tests incl. guards-off A/B switch](runs/2026-12-13_091710Z_browser-agent_75f6a44/RUN.md) |
| 2026-12-13 09:14:59 | desktop-media-rules | `75f6a44` | pass | [Desktop media safety rules card, re-run after test body fix](runs/2026-12-13_091459Z_desktop-media-rules_75f6a44/RUN.md) |
| 2026-12-13 09:13:05 | desktop-media-rules | `75f6a44` | fail | [Desktop media safety rules card: claude-rust core lib + parity, claude-ui unit tests](runs/2026-12-13_091305Z_desktop-media-rules_75f6a44/RUN.md) |
| 2026-12-13 09:06:18 | child-safety-census | `75f6a44` | pass | [Child-safety false-flag census, run 2: core reads adult-role words in adult content](runs/2026-12-13_090618Z_child-safety-census_75f6a44/RUN.md) |
| 2026-12-13 08:56:40 | child-safety-census | `75f6a44` | pass | [Child-safety false-flag census: broad screen on vs off, always-on core](runs/2026-12-13_085640Z_child-safety-census_75f6a44/RUN.md) |
| 2026-12-13 08:54:58 | docker-hub-models | `1182c07` | pass | [NTI-PC-MM-8: real Docker Hub model download on Windows](runs/2026-12-13_085458Z_docker-hub-models_1182c07/RUN.md) |
| 2026-12-13 08:50:36 | work-loop | `ce82c54` | pass | [ACC-1 work loop --candidates: unit tests + scripted e2e](runs/2026-12-13_085036Z_work-loop_ce82c54/RUN.md) |
| 2026-12-13 08:50:28 | lcb-accuracy | `ce82c54` | pass | [ACC-1..4: accuracy retest of dropped answer modes on LiveCodeBench (80 easy, Qwen2.5-Coder 1.5B/0.5B, native runtime)](runs/2026-12-13_085028Z_lcb-accuracy_ce82c54/RUN.md) |
| 2026-12-13 08:43:24 | claude-ui | `96eaf92` | pass | [claude-ui after D10 switch](runs/2026-12-13_084324Z_claude-ui_96eaf92/RUN.md) |
| 2026-12-13 08:43:22 | claude-rust-parity | `96eaf92` | pass | [parity fixtures after privacy.allowMatureModels](runs/2026-12-13_084322Z_claude-rust-parity_96eaf92/RUN.md) |
| 2026-12-13 08:42:34 | claude-rust-core | `96eaf92` | pass | [claude-rust core lib after NTI-129 + D10 switch](runs/2026-12-13_084234Z_claude-rust-core_96eaf92/RUN.md) |
| 2026-12-13 08:42:26 | nti122-real-civitai | `96eaf92` | pass | [Civitai real gate incl. D10 mature switch (off: 0/50 adult rows; on: adult rows kept, child-safety lock holds)](runs/2026-12-13_084226Z_nti122-real-civitai_96eaf92/RUN.md) |
| 2026-12-13 08:42:18 | nti129-get-gate | `96eaf92` | pass | [nexus get: real HF + Ollama downloads with digest checks, refusals](runs/2026-12-13_084218Z_nti129-get-gate_96eaf92/RUN.md) |
| 2026-12-13 08:34:36 | claude-rust | `12c509d` | pass | [NXDB-39b: nxdb window actions in claude-rust-core: lib tests + TypeScript parity](runs/2026-12-13_083436Z_claude-rust_12c509d/RUN.md) |
| 2026-12-13 08:34:06 | claude-ui | `12c509d` | pass | [NXDB-39b: NXDB stores card, window rules and endpoint builders: claude-ui unit tests + typecheck](runs/2026-12-13_083406Z_claude-ui_12c509d/RUN.md) |
| 2026-12-13 08:34:04 | runtime | `12c509d` | pass | [NXDB-39b: nxdb config patch + preview gate step, nexus-runtime unit tests](runs/2026-12-13_083404Z_runtime_12c509d/RUN.md) |
| 2026-12-13 08:21:16 | claude-ui | `4350db9` | pass | [claude-ui tests after NTI-128](runs/2026-12-13_082116Z_claude-ui_4350db9/RUN.md) |
| 2026-12-13 08:15:22 | nexus-runtime-direct-load | `4350db9` | pass | [nexus-runtime direct_load unit tests incl. NTI-128 library listing](runs/2026-12-13_081522Z_nexus-runtime-direct-load_4350db9/RUN.md) |
| 2026-12-13 08:14:19 | runtime | `5aa33f0` | pass | [NXDB-39 nexus_nxdb chat context, read-only helper jail and content-gate fit: nexus-runtime unit tests](runs/2026-12-13_081419Z_runtime_5aa33f0/RUN.md) |
| 2026-12-13 08:13:59 | claude-rust-core | `4350db9` | pass | [claude-rust core lib tests after NTI-128](runs/2026-12-13_081359Z_claude-rust-core_4350db9/RUN.md) |
| 2026-12-13 08:13:45 | nti128-import-gate | `4350db9` | pass | [NTI-128 real GGUF import (copy/link/move) then nexus-runtime lists and generates](runs/2026-12-13_081345Z_nti128-import-gate_4350db9/RUN.md) |
| 2026-12-13 07:58:24 | browser-agent-gate | `75f6a44` | pass | [NTI-132 7B gate: the 20 NTI-10 gate tasks, need 18/20](runs/2026-12-13_075824Z_browser-agent-gate_75f6a44/RUN.md) |
| 2026-12-13 07:38:06 | claude-ui | `7ed4a41` | pass | [claude-ui tests after NTI-125](runs/2026-12-13_073806Z_claude-ui_7ed4a41/RUN.md) |
| 2026-12-13 07:37:22 | claude-rust-core | `7ed4a41` | pass | [claude-rust-core lib tests after NTI-125](runs/2026-12-13_073722Z_claude-rust-core_7ed4a41/RUN.md) |
| 2026-12-13 07:37:15 | nti125-real-openrouter | `7ed4a41` | pass | [NTI-125 real OpenRouter catalog: rows, filters, open-weight links](runs/2026-12-13_073715Z_nti125-real-openrouter_7ed4a41/RUN.md) |
| 2026-12-13 07:29:39 | claude-ui | `5910365` | pass | [claude-ui tests after NTI-124](runs/2026-12-13_072939Z_claude-ui_5910365/RUN.md) |
| 2026-12-13 07:28:59 | claude-rust-core | `5910365` | pass | [claude-rust-core lib tests after NTI-124](runs/2026-12-13_072859Z_claude-rust-core_5910365/RUN.md) |
| 2026-12-13 07:28:41 | nti124-real-collection | `5910365` | pass | [NTI-124 LocalAI collection vs the real Hugging Face Hub](runs/2026-12-13_072841Z_nti124-real-collection_5910365/RUN.md) |
| 2026-12-13 07:18:54 | browser-agent-gate | `75f6a44` | fail | [NTI-132 7B gate: second held-out set (10 new tasks), need 8/10](runs/2026-12-13_071854Z_browser-agent-gate_75f6a44/RUN.md) |
| 2026-12-13 07:17:59 | browser-agent | `75f6a44` | pass | [NTI-132 browser-agent loop guards: deterministic tests with real headless Chromium (re-run after test fixes)](runs/2026-12-13_071759Z_browser-agent_75f6a44/RUN.md) |
| 2026-12-13 07:17:17 | browser-agent | `75f6a44` | pass | [NTI-132 browser-agent loop guards: deterministic tests with real headless Chromium](runs/2026-12-13_071717Z_browser-agent_75f6a44/RUN.md) |
| 2026-12-13 07:11:58 | claude-ui | `1656613` | pass | [claude-ui tests after NTI-122](runs/2026-12-13_071158Z_claude-ui_1656613/RUN.md) |
| 2026-12-13 07:11:20 | claude-rust-core | `1656613` | pass | [claude-rust-core lib tests after NTI-122](runs/2026-12-13_071120Z_claude-rust-core_1656613/RUN.md) |
| 2026-12-13 07:11:10 | nti122-real-civitai | `1656613` | pass | [NTI-122 real Civitai gate: safe-content lock on real searches, LoRA download with SHA-256](runs/2026-12-13_071110Z_nti122-real-civitai_1656613/RUN.md) |
| 2026-12-13 07:01:46 | nti121-real-dockerhub | `b89fb1f` | pass | [NTI-121 real Docker Hub gate retry after pull limit reset](runs/2026-12-13_070146Z_nti121-real-dockerhub_b89fb1f/RUN.md) |
| 2026-12-13 07:00:51 | claude-ui | `b89fb1f` | pass | [claude-ui tests after NTI-120](runs/2026-12-13_070051Z_claude-ui_b89fb1f/RUN.md) |
| 2026-12-13 07:00:12 | claude-rust-core | `b89fb1f` | pass | [claude-rust-core lib tests after NTI-120](runs/2026-12-13_070012Z_claude-rust-core_b89fb1f/RUN.md) |
| 2026-12-13 07:00:03 | nti120-real-ollama | `b89fb1f` | pass | [NTI-120 real Ollama registry pull by name (all-minilm:22m)](runs/2026-12-13_070003Z_nti120-real-ollama_b89fb1f/RUN.md) |
| 2026-12-13 06:55:14 | pq-sign-pc | `a9075ed` | pass | [NTI-PC-106: hybrid signatures for packs and lesson bundles](runs/2026-12-13_065514Z_pq-sign-pc_a9075ed/RUN.md) |
| 2026-12-13 06:55:13 | run-code | `a9075ed` | partial | [NTI-PC-64b: run-code refuses without isolation on Windows](runs/2026-12-13_065513Z_run-code_a9075ed/RUN.md) |
| 2026-12-13 06:54:59 | update-signing | `a9075ed` | pass | [NTI-PC-91b: owner-only signing keys on Windows](runs/2026-12-13_065459Z_update-signing_a9075ed/RUN.md) |
| 2026-12-13 06:53:42 | claude-ui | `baa9159` | pass | [claude-ui tests after NTI-121](runs/2026-12-13_065342Z_claude-ui_baa9159/RUN.md) |
| 2026-12-13 06:53:03 | claude-rust-core | `baa9159` | pass | [claude-rust core lib tests after NTI-121](runs/2026-12-13_065303Z_claude-rust-core_baa9159/RUN.md) |
| 2026-12-13 06:52:56 | nti121-real-dockerhub | `baa9159` | fail | [NTI-121 real Docker Hub gate: search and tags pass, registry manifest refused (HTTP 429 anonymous pull limit)](runs/2026-12-13_065256Z_nti121-real-dockerhub_baa9159/RUN.md) |
| 2026-12-13 06:44:03 | claude-ui | `440bf90` | pass | [claude-ui tests after NTI-127](runs/2026-12-13_064403Z_claude-ui_440bf90/RUN.md) |
| 2026-12-13 06:43:25 | claude-rust-core | `440bf90` | pass | [claude-rust core lib tests after NTI-127](runs/2026-12-13_064325Z_claude-rust-core_440bf90/RUN.md) |
| 2026-12-13 06:43:14 | nti127-real-filters | `440bf90` | pass | [NTI-127 real gate: every Discover filter narrows real Hugging Face and ModelScope results](runs/2026-12-13_064314Z_nti127-real-filters_440bf90/RUN.md) |
| 2026-12-13 06:30:39 | runtime | `ec7a510` | pass | [nexus-runtime lib tests after NTI-115 (merged main)](runs/2026-12-13_063039Z_runtime_ec7a510/RUN.md) |
| 2026-12-13 06:30:16 | cancel-nti115 | `d93a0c8` | pass | [NTI-115 stop on disconnect + prefill speed gate](runs/2026-12-13_063016Z_cancel-nti115_d93a0c8/RUN.md) |
| 2026-12-13 06:30:07 | claude-ui | `6964edd` | pass | [claude-ui tests after NTI-118/119](runs/2026-12-13_063007Z_claude-ui_6964edd/RUN.md) |
| 2026-12-13 06:29:31 | claude-rust-core | `6964edd` | pass | [claude-rust core lib tests after NTI-118/119](runs/2026-12-13_062931Z_claude-rust-core_6964edd/RUN.md) |
| 2026-12-13 06:29:19 | nti32-real-hub | `6964edd` | pass | [Hugging Face resume/mismatch gate after the multi-source download refactor](runs/2026-12-13_062919Z_nti32-real-hub_6964edd/RUN.md) |
| 2026-12-13 06:29:09 | nti119-real-modelscope | `6964edd` | pass | [NTI-118/119 real ModelScope gate: search, file list, verified 49 MB GGUF download, wrong digest refused](runs/2026-12-13_062909Z_nti119-real-modelscope_6964edd/RUN.md) |
| 2026-12-13 06:11:38 | claude-ui | `75d1e98` | pass | [claude-ui tests after NTI-116/117](runs/2026-12-13_061138Z_claude-ui_75d1e98/RUN.md) |
| 2026-12-13 06:10:59 | claude-rust-core | `75d1e98` | pass | [claude-rust-core lib after NTI-116/117 (incl. model.yaml hostile inputs)](runs/2026-12-13_061059Z_claude-rust-core_75d1e98/RUN.md) |
| 2026-12-13 06:10:56 | nti116-real-filters | `75d1e98` | pass | [NTI-116 gate: publisher + capability filters on the real Hugging Face API](runs/2026-12-13_061056Z_nti116-real-filters_75d1e98/RUN.md) |
| 2026-12-13 05:53:07 | browser-agent-gate | `444373c` | fail | [NTI-77 route memory gate, second run (one site for both passes): held-out ten tasks twice, Qwen2.5-7B-Instruct on the na](runs/2026-12-13_055307Z_browser-agent-gate_444373c/RUN.md) |
| 2026-12-13 05:52:49 | browser-agent | `444373c` | pass | [nti10_browser_agent.rs after the memory-gate site fix (deterministic tests, real Chromium)](runs/2026-12-13_055249Z_browser-agent_444373c/RUN.md) |
| 2026-12-13 05:36:21 | claude-rust | `add432e` | pass | [NTI-112 claude-rust core lib + claude-ui tests](runs/2026-12-13_053621Z_claude-rust_add432e/RUN.md) |
| 2026-12-13 05:36:20 | cli-worker-nti112 | `add432e` | pass | [NTI-112 gate: CLI workers run end to end through the Develop board actions with tokens recorded](runs/2026-12-13_053620Z_cli-worker-nti112_add432e/RUN.md) |
| 2026-12-13 05:12:06 | browser-agent-gate | `7a213c9` | fail | [NTI-77 route memory gate with the NTI-87 held-out ten tasks: two passes, one memory, Qwen2.5-7B-Instruct on the native r](runs/2026-12-13_051206Z_browser-agent-gate_7a213c9/RUN.md) |
| 2026-12-13 05:07:36 | claude-ui | `5391c73` | pass | [NTI-108 Prove the marks button: claude-ui tsc, tests, browser smoke](runs/2026-12-13_050736Z_claude-ui_5391c73/RUN.md) |
| 2026-12-13 05:07:29 | explain-prove-heldout | `5391c73` | pass | [NTI-108 ported --prove on the held-out NTI-74 commit](runs/2026-12-13_050729Z_explain-prove-heldout_5391c73/RUN.md) |
| 2026-12-13 05:07:19 | explain-prove | `5391c73` | pass | [NTI-108 prove the marks: claude-rust unit and bridge tests](runs/2026-12-13_050719Z_explain-prove_5391c73/RUN.md) |
| 2026-12-13 04:54:59 | runtime | `f1ca5b5` | pass | [NTI-100 nexus-runtime lib + dialect integration tests](runs/2026-12-13_045459Z_runtime_f1ca5b5/RUN.md) |
| 2026-12-13 04:54:58 | dialects-nti100 | `f1ca5b5` | pass | [NTI-100 gate: Claude Code, Codex, Qwen Code chat cells direct to nexus-runtime](runs/2026-12-13_045458Z_dialects-nti100_f1ca5b5/RUN.md) |
| 2026-12-13 04:43:02 | notebook | `f588e01` | pass | [NTI-107 notebook: unit, route, endpoint and UI tests](runs/2026-12-13_044302Z_notebook_f588e01/RUN.md) |
| 2026-12-13 04:14:53 | browser-agent-gate | `7a213c9` | fail | [NTI-87: NTI-10 20-task browser gate re-run after the fixes, Qwen2.5-7B-Instruct on the native runtime](runs/2026-12-13_041453Z_browser-agent-gate_7a213c9/RUN.md) |
| 2026-12-13 04:04:59 | client-matrix-nti99 | `9a2f6a5` | pass | [NTI-99 chat cell, attempt 2: Gemini CLI through router9 to the native 1.5B, model named directly, 25-minute timeout](runs/2026-12-13_040459Z_client-matrix-nti99_9a2f6a5/RUN.md) |
| 2026-12-13 03:54:11 | claude-rust | `3bad53f` | pass | [Sandbox hides cargo credentials (mcp_stdio)](runs/2026-12-13_035411Z_claude-rust_3bad53f/RUN.md) |
| 2026-12-13 03:49:14 | develop-fast-card | `27bc328` | pass | [Speed up card real flow with the agent's cargo check (fast_kit::AGENT_CHECK)](runs/2026-12-13_034914Z_develop-fast-card_27bc328/RUN.md) |
| 2026-12-13 03:48:31 | nti44-porting-eval | `b8a8bbf` | fail | [NTI-44 Qwen2.5-Coder 1.5B Q8_0 as porting agent (pass@1)](runs/2026-12-13_034831Z_nti44-porting-eval_b8a8bbf-2/RUN.md) |
| 2026-12-13 03:48:31 | nti44-porting-eval | `b8a8bbf` | fail | [NTI-44 Qwen2.5-Coder 7B Q4_K_M as porting agent (pass@1)](runs/2026-12-13_034831Z_nti44-porting-eval_b8a8bbf/RUN.md) |
| 2026-12-13 03:48:31 | nti44-porting-eval | `764890e` | partial | [NTI-44 7B + compiler feedback (agent --check cargo check --offline)](runs/2026-12-13_034831Z_nti44-porting-eval_764890e/RUN.md) |
| 2026-12-13 03:48:26 | nti44-porting-eval | `b8a8bbf` | pass | [NTI-44 reference ceiling (MOCK agent pastes upstream ports)](runs/2026-12-13_034826Z_nti44-porting-eval_b8a8bbf/RUN.md) |
| 2026-12-13 03:45:41 | client-matrix-nti99 | `9a2f6a5` | fail | [NTI-99 chat cells: Gemini CLI 0.73.0 through router9 to the native runtime (real Qwen2.5-Coder 1.5B)](runs/2026-12-13_034541Z_client-matrix-nti99_9a2f6a5/RUN.md) |
| 2026-12-13 03:26:02 | claude-ui | `777f279` | pass | [NTI-108 part 2: UI smoke with the Explain the changes card](runs/2026-12-13_032602Z_claude-ui_777f279/RUN.md) |
| 2026-12-13 03:25:27 | claude-ui | `777f279` | pass | [NTI-108 part 2: claude-ui unit tests with the Explain the changes card](runs/2026-12-13_032527Z_claude-ui_777f279/RUN.md) |
| 2026-12-13 03:24:40 | explain-card | `777f279` | pass | [NTI-108 part 2: develop.act explain bridge tests](runs/2026-12-13_032440Z_explain-card_777f279/RUN.md) |
| 2026-12-13 03:23:00 | notebook | `f588e01` | fail | [NTI-107 gate: notebook on the NTI-65 question set, Qwen2.5-7B](runs/2026-12-13_032300Z_notebook_f588e01/RUN.md) |
| 2026-12-13 03:06:25 | explain-outline-mutation | `bba883f` | pass | [NTI-108 held-out mutation gate: nexus explain marks vs panic mutants on the NTI-106 commit (nexus-pq-sign)](runs/2026-12-13_030625Z_explain-outline-mutation_bba883f/RUN.md) |
| 2026-12-13 03:00:01 | explain-outline-parity | `7301dcc` | pass | [NTI-108 parity: prototype vs library vs nexus explain (git objects) on the NTI-53 study diffs](runs/2026-12-13_030001Z_explain-outline-parity_7301dcc/RUN.md) |
| 2026-12-13 02:56:49 | explain-outline | `7301dcc` | pass | [NTI-108 explain outline: nexus-codescan explain module + claude-rust explain_diff (nexus explain) unit tests](runs/2026-12-13_025649Z_explain-outline_7301dcc/RUN.md) |
| 2026-12-13 02:44:55 | front-matter | `d274c8b` | pass | [NTI-105 prompt v2 on the development set (set 1, 42 docs), Qwen2.5-7B](runs/2026-12-13_024455Z_front-matter_d274c8b/RUN.md) |
| 2026-12-13 02:44:00 | front-matter | `d274c8b` | fail | [NTI-105 final gate: grounded front matter, Qwen2.5-7B, fresh 40-document set 2](runs/2026-12-13_024400Z_front-matter_d274c8b/RUN.md) |
| 2026-12-13 02:38:51 | claude-ui | `3a7079f` | pass | [NTI-38 other apps' skills: browser smoke test (light + dark)](runs/2026-12-13_023851Z_claude-ui_3a7079f/RUN.md) |
| 2026-12-13 02:38:32 | claude-ui | `3a7079f` | pass | [NTI-38 other apps' skills: claude-ui unit suite](runs/2026-12-13_023832Z_claude-ui_3a7079f/RUN.md) |
| 2026-12-13 02:32:42 | client-matrix-nti99 | `277c4ab` | pass | [NTI-99 protocol cells: Gemini CLI 0.73.0 through router9's Gemini surface](runs/2026-12-13_023242Z_client-matrix-nti99_277c4ab/RUN.md) |
| 2026-12-13 02:32:25 | router9-gemini | `277c4ab` | pass | [NTI-99 Gemini API surface: router9 unit and HTTP tests](runs/2026-12-13_023225Z_router9-gemini_277c4ab/RUN.md) |
| 2026-12-13 02:18:20 | claude-ui | `d319159` | pass | [NTI-38 palette file preview: browser smoke test re-run after the axe animation wait](runs/2026-12-13_021820Z_claude-ui_d319159/RUN.md) |
| 2026-12-13 02:16:15 | claude-ui | `13df688` | fail | [NTI-38 palette file preview: browser smoke test (light + dark)](runs/2026-12-13_021615Z_claude-ui_13df688/RUN.md) |
| 2026-12-13 02:15:56 | claude-ui | `13df688` | pass | [NTI-38 palette file preview: claude-ui unit suite](runs/2026-12-13_021556Z_claude-ui_13df688/RUN.md) |
| 2026-12-13 02:08:13 | front-matter | `02a7265` | fail | [NTI-105 front-matter gate, set 1 (42 docs), model 1p5b](runs/2026-12-13_020813Z_front-matter_02a7265/RUN.md) |
| 2026-12-13 02:08:12 | front-matter | `02a7265` | fail | [NTI-105 front-matter gate, set 1 (42 docs), model 7b](runs/2026-12-13_020812Z_front-matter_02a7265/RUN.md) |
| 2026-12-13 02:05:49 | pq-sign-osv | `8050619` | fail | [NTI-106: OSV.dev check of the root Cargo.lock after adding crates/nexus-pq-sign](runs/2026-12-13_020549Z_pq-sign-osv_8050619/RUN.md) |
| 2026-12-13 02:04:22 | review-panel | `c8b35af` | pass | [NTI-80 (resume): the 176 calls lost to the OOM kill, incl. all of arm (c) panel + second model](runs/2026-12-13_020422Z_review-panel_c8b35af/RUN.md) |
| 2026-12-13 02:03:24 | pq-sign-runtime | `8050619` | pass | [NTI-106: runtime end to end with hybrid envelopes (snapshot manifest, lesson/site/pack swarm sharing labs, .nxu re-expor](runs/2026-12-13_020324Z_pq-sign-runtime_8050619/RUN.md) |
| 2026-12-13 02:01:26 | pq-sign | `8050619` | pass | [NTI-106: hybrid Ed25519 + ML-DSA-65 envelope in nexus-pq-sign, catdb, sitelearn and embodb (full crate suites)](runs/2026-12-13_020126Z_pq-sign_8050619/RUN.md) |
| 2026-12-13 01:57:48 | lcb-nti111 | `89522d2` | fail | [NTI-111 held-out check: say-less line on LCB v5 easy 40 (seed 2), Qwen2.5-Coder-1.5B and SmolLM2-1.7B, native runtime](runs/2026-12-13_015748Z_lcb-nti111_89522d2/RUN.md) |
| 2026-12-13 01:41:13 | claude-rust | `921722a` | pass | [NTI-11 follow-up: TypeScript/Rust bridge parity with the render_javascript learn key](runs/2026-12-13_014113Z_claude-rust_921722a/RUN.md) |
| 2026-12-13 01:40:47 | claude-ui | `921722a` | pass | [NTI-11 follow-up: claude-ui typecheck, i18n and unit suite with the Render JavaScript switch](runs/2026-12-13_014047Z_claude-ui_921722a/RUN.md) |
| 2026-12-13 01:36:59 | browser-agent | `acd3787` | pass | [NTI-77 route memory: browser tests with real headless Chromium](runs/2026-12-13_013659Z_browser-agent_acd3787/RUN.md) |
| 2026-12-13 01:36:51 | browser-agent | `acd3787` | pass | [NTI-77 route memory: unit tests in browser_memory.rs and browser_agent.rs](runs/2026-12-13_013651Z_browser-agent_acd3787/RUN.md) |
| 2026-12-13 01:15:10 | claude-ui | `83f0bcc` | pass | [NTI-38 part 2: built UI smoke in Chromium incl. Develop @ palette and chat delete](runs/2026-12-13_011510Z_claude-ui_83f0bcc/RUN.md) |
| 2026-12-13 01:14:44 | claude-ui | `83f0bcc` | pass | [NTI-38 part 2: claude-ui typecheck, i18n and unit suite](runs/2026-12-13_011444Z_claude-ui_83f0bcc/RUN.md) |
| 2026-12-13 01:07:21 | docconv-ocr | `94726d1` | pass | [NTI-104 unit tests: doc_ocr, isolation, doc_convert modules (after test-initializer fix)](runs/2026-12-13_010721Z_docconv-ocr_94726d1/RUN.md) |
| 2026-12-13 01:05:50 | docconv-ocr | `94726d1` | fail | [NTI-104 unit tests: doc_ocr and isolation modules](runs/2026-12-13_010550Z_docconv-ocr_94726d1/RUN.md) |
| 2026-12-13 01:00:46 | cli-worker-nti62 | `45d0607` | pass | [NTI-62: Aider 0.86.2 as a coordinator worker on 10 LCB v6 easy problems, Qwen2.5-Coder-1.5B native, default vs --no-auto](runs/2026-12-13_010046Z_cli-worker-nti62_45d0607/RUN.md) |
| 2026-12-13 01:00:19 | claude-rust | `431ded7` | pass | [claude-rust-core lib + parity after NTI-38 branch reader](runs/2026-12-13_010019Z_claude-rust_431ded7/RUN.md) |
| 2026-12-13 00:59:53 | claude-ui | `431ded7` | pass | [claude-ui typecheck, i18n and tests after NTI-38 rail marks and footer chips](runs/2026-12-13_005953Z_claude-ui_431ded7/RUN.md) |
| 2026-12-13 00:59:00 | docconv-ocr | `94726d1` | pass | [NTI-104 gate (re-run with corrected check c)](runs/2026-12-13_005900Z_docconv-ocr_94726d1/RUN.md) |
| 2026-12-13 00:58:25 | docconv-ocr | `94726d1` | pass | [NTI-104 tests: nti104_ocr (jail, OCR off, real tesseract) + nti45 docconv regression + doc_ocr/isolation unit tests](runs/2026-12-13_005825Z_docconv-ocr_94726d1/RUN.md) |
| 2026-12-13 00:52:45 | claude-ui | `d2d4538` | pass | [claude-ui typecheck, i18n and tests after the NTI-82 not-read badge](runs/2026-12-13_005245Z_claude-ui_d2d4538/RUN.md) |
| 2026-12-13 00:51:50 | develop-converge | `d2d4538` | pass | [NTI-82 real folder: converge on the nexus-engine checkout (4 built rows, 2 unbuilt)](runs/2026-12-13_005150Z_develop-converge_d2d4538/RUN.md) |
| 2026-12-13 00:51:40 | develop-converge | `d2d4538` | pass | [NTI-82 gate after the not-read count: 3 planted unbuilt items added, nothing built](runs/2026-12-13_005140Z_develop-converge_d2d4538/RUN.md) |
| 2026-12-13 00:48:19 | claude-ui | `97a7d96` | pass | [claude-ui typecheck, i18n and tests after NTI-82 (Converge card)](runs/2026-12-13_004819Z_claude-ui_97a7d96/RUN.md) |
| 2026-12-13 00:47:03 | claude-rust | `97a7d96` | pass | [claude-rust-core lib + parity after NTI-82 (converge action, bridge and CLI)](runs/2026-12-13_004703Z_claude-rust_97a7d96/RUN.md) |
| 2026-12-13 00:46:37 | develop-converge | `97a7d96` | pass | [NTI-82 gate: converge adds the 3 planted unbuilt items and nothing built](runs/2026-12-13_004637Z_develop-converge_97a7d96/RUN.md) |
| 2026-12-13 00:46:13 | docconv-ocr | `0e52b07` | fail | [NTI-104 gate: scanned-PDF OCR fallback (CER, mixed doc, text PDFs unchanged)](runs/2026-12-13_004613Z_docconv-ocr_0e52b07/RUN.md) |
| 2026-12-13 00:37:50 | agent-nti9 | `581dc49` | partial | [NTI-9 agent study: tool pruning, 3-confirmation micro-skill, failure-loop redirect; Qwen2.5-Coder-1.5B native, LCB v6 ea](runs/2026-12-13_003750Z_agent-nti9_581dc49/RUN.md) |
| 2026-12-13 00:31:15 | browser-agent-desktop | `58891b4` | pass | [NTI-78 nexus-browse --approval-pipe flag surface (no browser)](runs/2026-12-13_003115Z_browser-agent-desktop_58891b4/RUN.md) |
| 2026-12-13 00:30:29 | claude-ui | `58891b4` | pass | [claude-ui typecheck, i18n and full test suite after the Browser agent panel (NTI-78)](runs/2026-12-13_003029Z_claude-ui_58891b4/RUN.md) |
| 2026-12-13 00:29:24 | claude-rust | `58891b4` | pass | [claude-rust-core lib + parity after NTI-78 (bridge methods 109 -> 112)](runs/2026-12-13_002924Z_claude-rust_58891b4/RUN.md) |
| 2026-12-13 00:29:11 | browser-agent-desktop | `58891b4` | pass | [NTI-78 real run: nexus-browse --approval-pipe + headless Chromium through the desktop bridge](runs/2026-12-13_002911Z_browser-agent-desktop_58891b4/RUN.md) |
| 2026-12-13 00:28:33 | browser-agent-desktop | `58891b4` | pass | [NTI-78 desktop bridge: browse.start/status/stop with a scripted nexus-browse](runs/2026-12-13_002833Z_browser-agent-desktop_58891b4/RUN.md) |
| 2026-12-13 00:18:41 | pq-keys | `f16a233` | pass | [NTI-PC-91 Linux half: PC-signed v1/v2 .nxu verified on Linux; Linux-signed v2 made for the PC](runs/2026-12-13_001841Z_pq-keys_f16a233/RUN.md) |
| 2026-12-13 00:18:25 | pq-keys | `f16a233` | pass | [NTI-PC-91 fix: private key files (create owner-only, refuse wider ACL/mode)](runs/2026-12-13_001825Z_pq-keys_f16a233/RUN.md) |
| 2026-12-13 00:16:51 | lcb-nti7 | `581dc49` | fail | [NTI-7 say-less study: LCB v6 easy 40, Qwen2.5-Coder-1.5B Q4_K_M native, normal vs terse instruction](runs/2026-12-13_001651Z_lcb-nti7_581dc49/RUN.md) |
| 2026-12-13 00:11:52 | claude-rust | `efcb198` | pass | [NTI verification gate re-run after the NTI-PC-64 fix (Linux behaviour unchanged)](runs/2026-12-13_001152Z_claude-rust_efcb198/RUN.md) |
| 2026-12-13 00:11:35 | embodb | `8188d3d` | pass | [NTI-6: nexus-embodb tests after code_callers + compact code_outline; LCB harness tests](runs/2026-12-13_001135Z_embodb_8188d3d/RUN.md) |
| 2026-12-13 00:11:17 | codegraph-nti6 | `8188d3d` | pass | [NTI-6 final-run raw answers (design + held-out jsonl)](runs/2026-12-13_001117Z_codegraph-nti6_8188d3d/RUN.md) |
| 2026-12-13 00:10:20 | claude-rust | `efcb198` | pass | [NTI-PC-64 fix: Windows Job refused for untrusted code (run-code, desktop Run, Lean); claude-rust-core lib + parity](runs/2026-12-13_001020Z_claude-rust_efcb198/RUN.md) |
| 2026-12-13 00:10:07 | codegraph-nti6 | `8188d3d` | pass | [NTI-6 code-graph study: grep/read vs EMB-3 (before/after callers) vs TokenSave 7.19.1 vs Serena 2.1.0](runs/2026-12-13_001007Z_codegraph-nti6_8188d3d/RUN.md) |
| 2026-12-13 00:07:11 | update-signing | `a993542` | partial | [NTI-PC-91: hybrid .nxu signing on Windows](runs/2026-12-13_000711Z_update-signing_a993542/RUN.md) |
| 2026-12-13 00:07:10 | run-code | `a993542` | fail | [NTI-PC-64: nexus run-code escape tests on Windows](runs/2026-12-13_000710Z_run-code_a993542/RUN.md) |
| 2026-12-13 00:06:43 | pq-tls | `a993542` | pass | [NTI-PC-24: TLS group the nexus CLI negotiates with real CDNs](runs/2026-12-13_000643Z_pq-tls_a993542/RUN.md) |
| 2026-12-12 23:57:22 | notebook-study | `237e760` | pass | [NTI-65 notebook: system-side citation attribution on the recorded model answers](runs/2026-12-12_235722Z_notebook-study_237e760/RUN.md) |
| 2026-12-12 23:56:23 | explain-diff-study | `5473750` | pass | [NTI-53 held-out check: outline v2 marks (checked/reached/assumed/unexplained) vs mutants on the NTI-58 diff 8439687e](runs/2026-12-12_235623Z_explain-diff-study_5473750/RUN.md) |
| 2026-12-12 23:46:52 | apps-nti30 | `1eeb4ea` | pass | [NTI-30 smoke: n8n, GPT Researcher and NextChat through NEXUS's OpenAI-compatible API (native runtime, Qwen2.5-Coder-1.5B](runs/2026-12-12_234652Z_apps-nti30_1eeb4ea/RUN.md) |
| 2026-12-12 23:42:45 | command-risk | `b65522e` | pass | [NTI-95 clean-tree check: unit, real-git and fuzz tests](runs/2026-12-12_234245Z_command-risk_b65522e/RUN.md) |
| 2026-12-12 23:42:29 | command-risk | `b65522e` | pass | [NTI-95 clean-tree check: GEVA-560 replay in scratch trees](runs/2026-12-12_234229Z_command-risk_b65522e/RUN.md) |
| 2026-12-12 23:36:54 | notebook-study | `ba9cbd4` | pass | [NTI-65 notebook: cited answers from picked sources on a local model (cite vs verified)](runs/2026-12-12_233654Z_notebook-study_ba9cbd4/RUN.md) |
| 2026-12-12 23:36:27 | pq-tls | `607ec5c` | pass | [NTI-92: nexus-proxy library tests on nexus_tls clients](runs/2026-12-12_233627Z_pq-tls_607ec5c/RUN.md) |
| 2026-12-12 23:35:22 | pq-tls | `607ec5c` | pass | [OSV.dev check of the root Cargo.lock after NTI-92 (aws-lc-rs added)](runs/2026-12-12_233522Z_pq-tls_607ec5c/RUN.md) |
| 2026-12-12 23:35:14 | pq-tls | `607ec5c` | pass | [NTI-91/92 targeted suites on the aws-lc-rs provider and .nxu v2](runs/2026-12-12_233514Z_pq-tls_607ec5c/RUN.md) |
| 2026-12-12 23:34:24 | explain-diff-study | `23bbf94` | pass | [NTI-53 explain outline: mutation check of checked/assumed/unexplained marks (NTI-84 diff fa5f6c72)](runs/2026-12-12_233424Z_explain-diff-study_23bbf94/RUN.md) |
| 2026-12-12 23:22:58 | front-matter-study | `a54c17c` | pass | [NTI-60 front matter: rules vs local Qwen2.5-1.5B vs model+grounding](runs/2026-12-12_232258Z_front-matter-study_a54c17c/RUN.md) |
| 2026-12-12 23:17:14 | nexus-runtime-fit | `8f51951` | pass | [NTI-102: runtime lib fit unit tests](runs/2026-12-12_231714Z_nexus-runtime-fit_8f51951/RUN.md) |
| 2026-12-12 23:17:13 | nexus-runtime-fit | `8f51951` | pass | [NTI-102: direct_load split tests (incl. nti102_*)](runs/2026-12-12_231713Z_nexus-runtime-fit_8f51951/RUN.md) |
| 2026-12-12 23:16:58 | nti102-split-fit | `8f51951` | pass | [NTI-102 gate: runtime fit of real Qwen2.5-7B split set equals sum of shards (header prefixes as sparse files)](runs/2026-12-12_231658Z_nti102-split-fit_8f51951/RUN.md) |
| 2026-12-12 23:15:02 | nexus-runtime-fit | `8f51951` | invalid | [INVALID (Disk full in the cloud container: the linker failed (cc exit 1) before any test ran; no test result. Re-run after freeing space.): NTI-102: runtime lib fit unit tests](runs/2026-12-12_231502Z_nexus-runtime-fit_8f51951/RUN.md) |
| 2026-12-12 23:14:54 | nexus-runtime-fit | `8f51951` | invalid | [INVALID (Disk full in the cloud container: the linker failed (cc exit 1) before any test ran; no test result. Re-run after freeing space.): NTI-102: direct_load split tests (incl. nti102_*)](runs/2026-12-12_231454Z_nexus-runtime-fit_8f51951/RUN.md) |
| 2026-12-12 23:13:53 | render-javascript | `75d4ebb` | pass | [NTI-11 gate: a JavaScript-only site learned with render JavaScript](runs/2026-12-12_231353Z_render-javascript_75d4ebb/RUN.md) |
| 2026-12-12 23:11:14 | nti102-split-fit | `8f51951` | invalid | [INVALID (Disk full in the cloud container: the linker failed (cc exit 1) before any test ran; no test result. Re-run after freeing space.): NTI-102 gate: runtime fit of real Qwen2.5-7B split set equal](runs/2026-12-12_231114Z_nti102-split-fit_8f51951/RUN.md) |
| 2026-12-12 22:58:48 | ocr-study | `51fa454` | pass | [NTI-47 study: OCR CER, tesseract 5.3.4 vs ocrs 0.14.0 (Rust), 8 repo docs x 2 pages, clean 300 dpi and scan-like 200 dpi](runs/2026-12-12_225848Z_ocr-study_51fa454/RUN.md) |
| 2026-12-12 22:57:09 | approval-desktop | `b1281ff` | pass | [NTI-86 desktop after merging main: claude-ui suite, typecheck, i18n](runs/2026-12-12_225709Z_approval-desktop_b1281ff/RUN.md) |
| 2026-12-12 22:56:08 | approval-desktop | `b1281ff` | pass | [NTI-86 desktop after merging main: claude-rust-core full suite](runs/2026-12-12_225608Z_approval-desktop_b1281ff/RUN.md) |
| 2026-12-12 22:55:13 | site-skill | `61b0172` | pass | [NTI-48: nexus-catdb tests incl. skill_export (importer accepts an export, flags stay out of SKILL.md, no overwrite)](runs/2026-12-12_225513Z_site-skill_61b0172/RUN.md) |
| 2026-12-12 22:53:39 | approval-desktop | `d059cf3` | pass | [NTI-86 held-call reader against the real MCP gateway](runs/2026-12-12_225339Z_approval-desktop_d059cf3/RUN.md) |
| 2026-12-12 22:53:33 | site-skill | `61b0172` | pass | [NTI-48 gate: three Rust documentation folders learned live, exported as Agent Skills, checked by the skill importer](runs/2026-12-12_225333Z_site-skill_61b0172/RUN.md) |
| 2026-12-12 22:51:18 | claude-ui | `3dadf63` | pass | [claude-ui tests after NTI-96/97](runs/2026-12-12_225118Z_claude-ui_3dadf63/RUN.md) |
| 2026-12-12 22:50:54 | claude-rust-tauri | `3dadf63` | pass | [NTI-96: src-tauri build + unit tests with tauri-plugin-deep-link](runs/2026-12-12_225054Z_claude-rust-tauri_3dadf63/RUN.md) |
| 2026-12-12 22:50:14 | claude-rust-core | `3dadf63` | pass | [claude-rust-core tests after NTI-96/97](runs/2026-12-12_225014Z_claude-rust-core_3dadf63/RUN.md) |
| 2026-12-12 22:50:08 | nti97-header-fit | `3dadf63` | pass | [NTI-97 gate: desktop GGUF header facts vs nexus-runtime fit_facts, 16 shelf files (real Hub)](runs/2026-12-12_225008Z_nti97-header-fit_3dadf63/RUN.md) |
| 2026-12-12 22:49:30 | approval-desktop | `ed2174a` | pass | [NTI-86 desktop: claude-ui type check, i18n check, parity fixtures up to date](runs/2026-12-12_224930Z_approval-desktop_ed2174a/RUN.md) |
| 2026-12-12 22:49:22 | approval-desktop | `ed2174a` | pass | [NTI-86 desktop: re-run of the one failed UI test file after its fix](runs/2026-12-12_224922Z_approval-desktop_ed2174a/RUN.md) |
| 2026-12-12 22:48:34 | approval-desktop | `d61e82d` | fail | [NTI-86 desktop: claude-ui unit tests](runs/2026-12-12_224834Z_approval-desktop_d61e82d/RUN.md) |
| 2026-12-12 22:47:12 | approval-desktop | `d61e82d` | pass | [NTI-86 desktop: claude-rust-core suite incl. Rust/TypeScript parity](runs/2026-12-12_224712Z_approval-desktop_d61e82d/RUN.md) |
| 2026-12-12 22:45:11 | agent-transcripts | `fa5f6c7` | pass | [NTI-84 regression: nexus-redact, nexus-catdb, claude-rust-core lib + pack window + parity, NTI-5 pack secret comparison](runs/2026-12-12_224511Z_agent-transcripts_fa5f6c7/RUN.md) |
| 2026-12-12 22:44:55 | agent-transcripts | `fa5f6c7` | pass | [NTI-84/NTI-46 gate: Claude Code + Codex transcripts into catdb with 20 planted secrets; lessons recalled in a later run](runs/2026-12-12_224455Z_agent-transcripts_fa5f6c7/RUN.md) |
| 2026-12-12 22:41:34 | claude-rust | `69e6455` | pass | [NTI-94 lean_check unit tests incl. lake_project_folders_are_found_without_running_lake](runs/2026-12-12_224134Z_claude-rust_69e6455/RUN.md) |
| 2026-12-12 22:41:15 | claude-rust | `69e6455` | pass | [NTI-94 Mathlib gate: nexus lean check --lake-project (Mathlib v4.22.0 cache, Lean 4.22.0, bubblewrap)](runs/2026-12-12_224115Z_claude-rust_69e6455/RUN.md) |
| 2026-12-12 22:32:14 | agent-memory | `8439687` | pass | [NTI-58: nexus-catdb tests (memory unit, nti58 MCP contracts, lessons, all targets)](runs/2026-12-12_223214Z_agent-memory_8439687/RUN.md) |
| 2026-12-12 22:32:07 | agent-memory | `8439687` | pass | [NTI-58 gate: Agency workflow-with-memory against nexus-catdb mcp (official MCP Python SDK 2.3.0)](runs/2026-12-12_223207Z_agent-memory_8439687/RUN.md) |
| 2026-12-12 22:30:47 | claude-ui | `4844f5e` | pass | [NTI-88/89 UI: Usage panel, chat Run button, bridge allow-list](runs/2026-12-12_223047Z_claude-ui_4844f5e/RUN.md) |
| 2026-12-12 22:30:30 | client-matrix-nti28 | `5c19dcb` | partial | [NTI-28 coding-agent client matrix vs nexus-runtime and router9 (cloud, Qwen2.5-Coder-1.5B)](runs/2026-12-12_223030Z_client-matrix-nti28_5c19dcb/RUN.md) |
| 2026-12-12 22:30:14 | airlock-nti8 | `5c19dcb` | pass | [NTI-8 query-aware folding vs concept map (19 cases, 6 held out)](runs/2026-12-12_223014Z_airlock-nti8_5c19dcb/RUN.md) |
| 2026-12-12 22:29:42 | claude-rust | `4844f5e` | pass | [NTI-88/89 bridge: usage.summary + code.run (native dialog, real bubblewrap run), claude-rust-core lib + parity](runs/2026-12-12_222942Z_claude-rust_4844f5e/RUN.md) |
| 2026-12-12 22:26:35 | approval-pager | `4efaec8` | pass | [NTI-86 terminal pager: claude-rust-core suite](runs/2026-12-12_222635Z_approval-pager_4efaec8/RUN.md) |
| 2026-12-12 22:23:32 | claude-rust | `e72935b` | pass | [claude-rust-core lib after NTI-90 TLS feature change](runs/2026-12-12_222332Z_claude-rust_e72935b-2/RUN.md) |
| 2026-12-12 22:23:32 | claude-rust | `e72935b` | pass | [NTI-90 AFTER: prefer-post-quantum on; hybrid X25519MLKEM768 negotiated, X25519 fallback](runs/2026-12-12_222332Z_claude-rust_e72935b/RUN.md) |
| 2026-12-12 22:23:11 | claude-rust | `e72935b` | fail | [NTI-90 BEFORE: rustls without prefer-post-quantum (expected to fail: X25519 negotiated)](runs/2026-12-12_222311Z_claude-rust_e72935b/RUN.md) |
| 2026-12-12 22:22:16 | claude-rust | `6c6047f` | pass | [fast card tests after merging origin/main](runs/2026-12-12_222216Z_claude-rust_6c6047f/RUN.md) |
| 2026-12-12 22:21:36 | claude-ui | `f54a37f` | pass | [claude-ui full test suite after NTI-31..37/66](runs/2026-12-12_222136Z_claude-ui_f54a37f/RUN.md) |
| 2026-12-12 22:21:35 | nexus-runtime-ttl | `f54a37f` | pass | [nexus-runtime per-model TTL (NTI-34) and shared fit fixture (NTI-31)](runs/2026-12-12_222135Z_nexus-runtime-ttl_f54a37f/RUN.md) |
| 2026-12-12 22:21:34 | nti67-screenshot-ui | `e72935b` | pass | [NTI-67 screenshot-to-UI study: Qwen3-VL-2B Q8_0 native vs 5 hand-made pages](runs/2026-12-12_222134Z_nti67-screenshot-ui_e72935b/RUN.md) |
| 2026-12-12 22:20:52 | claude-rust-core | `f54a37f` | pass | [claude-rust-core unit + parity tests after NTI-31..37/66](runs/2026-12-12_222052Z_claude-rust-core_f54a37f/RUN.md) |
| 2026-12-12 22:20:35 | command-risk | `57d0425` | pass | [NTI-85: claude-rust-core tests after fixing the flaky develop_channel_cli helper](runs/2026-12-12_222035Z_command-risk_57d0425/RUN.md) |
| 2026-12-12 22:20:33 | nti32-real-hub | `f54a37f` | pass | [NTI-32 gate against the real Hugging Face Hub: resume after restart, hash mismatch refused](runs/2026-12-12_222033Z_nti32-real-hub_f54a37f/RUN.md) |
| 2026-12-12 22:19:21 | pack | `1129b9a` | pass | [NTI-74 tests: nexus-codescan, nexus-embodb (code graph after the move), claude-rust core lib + parity + window-vs-CLI pa](runs/2026-12-12_221921Z_pack_1129b9a/RUN.md) |
| 2026-12-12 22:19:06 | pack | `1129b9a` | pass | [NTI-74 signature recall vs a Rust parser (syn 2) on nexus-engine: old line heuristic vs code-graph scanner](runs/2026-12-12_221906Z_pack_1129b9a/RUN.md) |
| 2026-12-12 22:18:57 | nti67-screenshot-ui | `2871812` | invalid | [INVALID (harness bug: the Python script imported the Python Playwright package, which the cloud image does not have (Playwright is installed for Node only); no page was rendered or scored. Re-run with](runs/2026-12-12_221857Z_nti67-screenshot-ui_2871812/RUN.md) |
| 2026-12-12 22:18:56 | command-risk | `9ba4644` | fail | [NTI-85: claude-rust-core tests (folder-aware checkout tier, agent asks for a file checkout with a warning)](runs/2026-12-12_221856Z_command-risk_9ba4644/RUN.md) |
| 2026-12-12 22:18:25 | command-risk | `9ba4644` | pass | [NTI-85 gate: GEVA-560 replay in scratch clean/dirty/main trees + HistoryTest everyday commands, with the project folder](runs/2026-12-12_221825Z_command-risk_9ba4644/RUN.md) |
| 2026-12-12 22:17:49 | nti76-routing | `1dd1e7a` | fail | [NTI-76 role routing on the 184-task held-out set (L1-L3, Phi-4-mini M1/M2)](runs/2026-12-12_221749Z_nti76-routing_1dd1e7a/RUN.md) |
| 2026-12-12 22:17:44 | claude-rust-package | `b8a8bbf` | pass | [NTI-43 real deb: fast-anything ships next to nexus; nexus fast --version from PATH after install](runs/2026-12-12_221744Z_claude-rust-package_b8a8bbf/RUN.md) |
| 2026-12-12 22:10:12 | browser-agent | `f32c041` | pass | [NTI-87: nexus-proxy --test nti10_browser_agent after the relative-link, repeat and early-answer fixes](runs/2026-12-12_221012Z_browser-agent_f32c041/RUN.md) |
| 2026-12-12 22:09:56 | browser-agent | `f32c041` | pass | [NTI-87: nexus-proxy --lib browser_agent after the relative-link, repeat and early-answer fixes](runs/2026-12-12_220956Z_browser-agent_f32c041/RUN.md) |
| 2026-12-12 22:06:59 | claude-rust | `084f47e` | pass | [NTI-75 Teach a file: claude-rust core lib + parity tests, claude-ui tests + typecheck](runs/2026-12-12_220659Z_claude-rust_084f47e/RUN.md) |
| 2026-12-12 22:05:06 | claude-rust | `ece2f5a` | invalid | [INVALID (Ran on an uncommitted tree (NTI-75 changes not yet committed), so the commit id ece2f5a does not match the code tested; re-run after the commit.): NTI-75 Teach a file: claude-rust core lib +](runs/2026-12-12_220506Z_claude-rust_ece2f5a/RUN.md) |
| 2026-12-12 22:01:05 | runtime | `8967f79` | pass | [NTI-51 Cogentic kernel tests (checker receipts, ledger CheckedProof)](runs/2026-12-12_220105Z_runtime_8967f79/RUN.md) |
| 2026-12-12 22:00:51 | claude-rust | `8967f79` | pass | [NTI-23 real Lean gate (good proof, sorry, axiom, weaker statement, evil instance, native_decide, olean overwrite)](runs/2026-12-12_220051Z_claude-rust_8967f79/RUN.md) |
| 2026-12-12 21:59:59 | claude-rust | `8967f79` | pass | [claude-rust-core lib tests incl. lean_check, challenge, code_runner, schedule, usage](runs/2026-12-12_215959Z_claude-rust_8967f79/RUN.md) |
| 2026-12-12 21:59:42 | claude-rust | `8967f79` | pass | [NTI-23/51/52/63/64/20 end-to-end gate (real nexus binary, Lean 4.22.0, bubblewrap)](runs/2026-12-12_215942Z_claude-rust_8967f79/RUN.md) |
| 2026-12-12 21:59:39 | catalog-nti22 | `186ebd1` | pass | [NTI-22/NTI-61 tool/MCP/app catalog import: licence + source on every entry](runs/2026-12-12_215939Z_catalog-nti22_186ebd1/RUN.md) |
| 2026-12-12 21:59:10 | router9-nti21 | `186ebd1` | pass | [NTI-21 router9 rate-limit cooldown gate (+ NTI-28 output cap unit test)](runs/2026-12-12_215910Z_router9-nti21_186ebd1/RUN.md) |
| 2026-12-12 21:58:03 | approval-surfaces | `ac3b553` | pass | [NTI-69 after merging main: claude-rust-core tests (write approval diff + plan-file auto-approval from NTI-49 combined)](runs/2026-12-12_215803Z_approval-surfaces_ac3b553/RUN.md) |
| 2026-12-12 21:57:57 | roster-followups | `1dd1e7a` | pass | [NTI-57/49/55/56/26 unit, gate and UI tests](runs/2026-12-12_215757Z_roster-followups_1dd1e7a/RUN.md) |
| 2026-12-12 21:57:30 | skills-import | `1dd1e7a` | pass | [NTI-26 skill import gate: 4 real collections at pinned commits](runs/2026-12-12_215730Z_skills-import_1dd1e7a/RUN.md) |
| 2026-12-12 21:56:12 | security-scan | `db12455` | fail | [NTI-2 close-out: OSV check of the whole Cargo.lock (PDF crates pdf-inspector 1.27.2, lopdf 0.45.0, ttf-parser 0.25.1)](runs/2026-12-12_215612Z_security-scan_db12455/RUN.md) |
| 2026-12-12 21:56:01 | docconv-recall | `db12455` | pass | [NTI-45 recall compare re-run after NTI-72 (PDF table shape)](runs/2026-12-12_215601Z_docconv-recall_db12455/RUN.md) |
| 2026-12-12 21:55:52 | docconv | `db12455` | pass | [NTI-72 repair unit tests + NTI-45/NTI-71 docconv integration tests](runs/2026-12-12_215552Z_docconv_db12455/RUN.md) |
| 2026-12-12 21:55:30 | docconv | `db12455` | pass | [NTI-72 PDF table repair gate (48 self-made PDFs, stock vs repair)](runs/2026-12-12_215530Z_docconv_db12455/RUN.md) |
| 2026-12-12 21:55:07 | approval-surfaces | `9f1508a` | pass | [NTI-69: claude-rust-core tests after the approval-surface fixes (terminal escapes dropped, write diffs, full commands in](runs/2026-12-12_215507Z_approval-surfaces_9f1508a/RUN.md) |
| 2026-12-12 21:54:25 | browser-agent-gate | `c4216de` | fail | [NTI-10 quality gate: 20 local browser tasks with Qwen2.5-7B-Instruct on the native runtime (14/20, gate needs 18)](runs/2026-12-12_215425Z_browser-agent-gate_c4216de/RUN.md) |
| 2026-12-12 21:53:35 | review-panel | `c8b35af` | pass | [NTI-80: review panel vs one read on 40 planted bugs + 40 controls (Qwen2.5-Coder 1.5B and 7B, native runtime)](runs/2026-12-12_215335Z_review-panel_c8b35af/RUN.md) |
| 2026-12-12 21:49:36 | guard-model | `81e6453` | pass | [NXDB-9c: native Qwen3Guard-Gen-0.6B on 4,158 public guard prompts (F1 vs technical report, token parity, CPU latency)](runs/2026-12-12_214936Z_guard-model_81e6453/RUN.md) |
| 2026-12-12 21:45:30 | claude-ui-develop-preview | `c53961a` | pass | [NTI-41 click-through: Develop › Quality › Speed up in the browser preview (demo bridge)](runs/2026-12-12_214530Z_claude-ui-develop-preview_c53961a/RUN.md) |
| 2026-12-12 21:44:43 | claude-rust | `c53961a` | pass | [claude-rust-core lib tests after NTI-41 (fast_kit + bridge fast card)](runs/2026-12-12_214443Z_claude-rust_c53961a/RUN.md) |
| 2026-12-12 21:44:26 | claude-ui | `c53961a` | pass | [claude-ui suite after NTI-41 Speed up card](runs/2026-12-12_214426Z_claude-ui_c53961a/RUN.md) |
| 2026-12-12 21:43:51 | develop-fast-card | `c53961a` | pass | [NTI-41 real flow: Speed up card scan, port (MOCK model writes upstream reference port), verify, enable, disable through](runs/2026-12-12_214351Z_develop-fast-card_c53961a/RUN.md) |
| 2026-12-12 21:32:32 | nexus-cli | `9d3d124` | partial | [nexus-cli suite after NTI-42 preset approval tools (1 pre-existing benchmark failure)](runs/2026-12-12_213232Z_nexus-cli_9d3d124/RUN.md) |
| 2026-12-12 21:32:25 | fast-anything-mcp | `9d3d124` | pass | [NTI-42 gate: fast-anything MCP from the catalog behind the real gateway; fast_enable held for approval](runs/2026-12-12_213225Z_fast-anything-mcp_9d3d124/RUN.md) |
| 2026-12-12 21:28:19 | runtime-diffusion | `d71c241` | pass | [PRC-20 speed: SDXL U-Net pass + VAE decode timings before/after fast kernels](runs/2026-12-12_212819Z_runtime-diffusion_d71c241/RUN.md) |
| 2026-12-12 21:28:05 | runtime-diffusion | `d71c241` | invalid | [INVALID (Harness mistake: SDXL_DIR and BASELINE_BIN were passed only as --env documentation lines, not set in the process environment, so the script stopped before timing anything. Rerun follows.): PR](runs/2026-12-12_212805Z_runtime-diffusion_d71c241/RUN.md) |
| 2026-12-12 21:21:59 | command-risk | `7b4eba4` | pass | [NTI-81 unit tests: claude-rust-core (whole crate) + claude-ui develop tests](runs/2026-12-12_212159Z_command-risk_7b4eba4/RUN.md) |
| 2026-12-12 21:20:44 | command-risk | `7b4eba4` | pass | [NTI-81 gate v2 (after tuning on v1 misses): GEVA-560 incidents + HistoryTest commands through NEXUS command checks](runs/2026-12-12_212044Z_command-risk_7b4eba4/RUN.md) |
| 2026-12-12 21:16:25 | command-risk | `bb8c06c` | fail | [NTI-81 gate v1 (baseline, before tuning): GEVA-560 incidents + HistoryTest commands through NEXUS command checks](runs/2026-12-12_211625Z_command-risk_bb8c06c/RUN.md) |
| 2026-12-12 21:15:33 | runtime-diffusion | `d71c241` | pass | [PRC-20 speed: real SDXL 512 full parity + timing, U-Net + VAE fast kernels](runs/2026-12-12_211533Z_runtime-diffusion_d71c241/RUN.md) |
| 2026-12-12 21:15:13 | runtime-diffusion | `d71c241` | pass | [PRC-20 speed: tiny SDXL full-pipeline parity, U-Net + VAE fast kernels](runs/2026-12-12_211513Z_runtime-diffusion_d71c241/RUN.md) |
| 2026-12-12 20:49:15 | catdb | `365a39e` | pass | [NXDB-34: catdb vs NXDB on 240,942 DBpedia documents (build, recall, latency, edits, tamper)](runs/2026-12-12_204915Z_catdb_365a39e/RUN.md) |
| 2026-12-12 20:45:32 | runtime-diffusion | `1b1b77f` | pass | [PRC-20 speed: real SDXL 512 full parity + timing with fast kernels](runs/2026-12-12_204532Z_runtime-diffusion_1b1b77f/RUN.md) |
| 2026-12-12 20:45:03 | runtime-diffusion | `1b1b77f` | pass | [PRC-20 speed: tiny SDXL full-pipeline parity with fast kernels](runs/2026-12-12_204503Z_runtime-diffusion_1b1b77f/RUN.md) |
| 2026-12-12 20:36:53 | nti3-compression | `da37df9` | fail | [NTI-3 study score: LLMLingua-2 context compression at 2x and 4x vs full context (gate not met)](runs/2026-12-12_203653Z_nti3-compression_da37df9/RUN.md) |
| 2026-12-12 20:36:12 | nexus-pack | `da37df9` | pass | [NTI-73 gate (re-run with fixed folder keys): exact counts match the runtime's prompt token count on 3 models](runs/2026-12-12_203612Z_nexus-pack_da37df9/RUN.md) |
| 2026-12-12 20:35:34 | nexus-pack | `c8b35af` | pass | [NTI-73 gate: exact counts match the runtime's prompt token count on 3 models](runs/2026-12-12_203534Z_nexus-pack_c8b35af/RUN.md) |
| 2026-12-12 20:29:21 | nexus-pack | `c8b35af` | pass | [NTI-73 unit and HTTP tests: pack exact counts + /v1/nexus/tokens/count](runs/2026-12-12_202921Z_nexus-pack_c8b35af/RUN.md) |
| 2026-12-12 19:55:23 | docconv-html | `90c4c5a` | pass | [NTI-1 recall gate: NEXUS native HTML/JSON vs MarkItDown 0.1.10 on self-written fixtures, with hidden-text leak count](runs/2026-12-12_195523Z_docconv-html_90c4c5a/RUN.md) |
| 2026-12-12 19:52:06 | docconv-html | `90c4c5a` | pass | [NTI-1 regression: NTI-45 helper tests, NTI-71 catdb/site-learning documents, runtime integration suite](runs/2026-12-12_195206Z_docconv-html_90c4c5a/RUN.md) |
| 2026-12-12 19:46:09 | runtime-gemma3n | `1a6f9e2` | pass | [PRC-21b Gemma 3n text graph re-check after the SentencePiece tokenizer fix](runs/2026-12-12_194609Z_runtime-gemma3n_1a6f9e2/RUN.md) |
| 2026-12-12 19:45:47 | docconv-html | `90c4c5a` | pass | [NTI-1 native HTML/JSON converter: unit tests + new integration tests + site-learning extractor](runs/2026-12-12_194547Z_docconv-html_90c4c5a/RUN.md) |
| 2026-12-12 19:26:28 | runtime-gemma3n-audio | `1a6f9e2` | pass | [PRC-21b Gemma 3n E2B audio tower native vs float64 Hugging Face + JFK transcription](runs/2026-12-12_192628Z_runtime-gemma3n-audio_1a6f9e2/RUN.md) |
| 2026-12-12 19:25:19 | basalt-upstream | `68f3f37` | fail | [Basalt upstream tool unit tests + live status](runs/2026-12-12_192519Z_basalt-upstream_68f3f37/RUN.md) |
| 2026-12-12 19:20:00 | lcb | `1a6f9e2` | pass | [LiveCodeBench smoke (v6 easy 20, seed 1): Gemma 3n E2B Q8_0 on native NEXUS runtime after the SentencePiece tokenizer fi](runs/2026-12-12_192000Z_lcb_1a6f9e2/RUN.md) |
| 2026-12-12 19:13:04 | runtime | `91c9c76` | pass | [NXDB-32 prefix-disk tests after merging origin/main](runs/2026-12-12_191304Z_runtime_91c9c76/RUN.md) |
| 2026-12-12 19:03:59 | embodb | `74354a9` | pass | [nexus-embodb full suite after pack v2](runs/2026-12-12_190359Z_embodb_74354a9/RUN.md) |
| 2026-12-12 19:02:23 | runtime-diffusion | `8113d61` | pass | [PRC-20 fetch_models lock tests after the licence-note fix](runs/2026-12-12_190223Z_runtime-diffusion_8113d61/RUN.md) |
| 2026-12-12 18:59:34 | runtime-diffusion | `4885b55` | fail | [PRC-20 fetch_models lock tests after adding sdxl-base](runs/2026-12-12_185934Z_runtime-diffusion_4885b55/RUN.md) |
| 2026-12-12 18:54:51 | runtime | `bcf2141` | pass | [NXDB-32 restart benchmark: prompt-prefix KV from disk vs cold, Qwen2.5 0.5B and 7B](runs/2026-12-12_185451Z_runtime_bcf2141/RUN.md) |
| 2026-12-12 18:53:07 | runtime | `bcf2141` | pass | [NXDB-32 prefix KV on disk: unit + integration tests](runs/2026-12-12_185307Z_runtime_bcf2141/RUN.md) |
| 2026-12-12 18:52:29 | runtime-diffusion | `4885b55` | pass | [PRC-20 live route: native SDXL through /v1/nexus/image/generate with the safety gate](runs/2026-12-12_185229Z_runtime-diffusion_4885b55/RUN.md) |
| 2026-12-12 18:45:33 | drive-safeguards | `331c775` | pass | [DRV-16 follow-up: drive-latency stall probe and mem-soak RAM check](runs/2026-12-12_184533Z_drive-safeguards_331c775/RUN.md) |
| 2026-12-12 18:43:06 | runtime-diffusion | `4885b55` | pass | [PRC-20 real SDXL base 512 x 512, 20 Euler steps, guidance 5 vs diffusers float32](runs/2026-12-12_184306Z_runtime-diffusion_4885b55/RUN.md) |
| 2026-12-12 18:42:10 | runtime-diffusion | `4885b55` | pass | [PRC-20 real SDXL base: text encoders + one U-Net pass vs diffusers float32 (512)](runs/2026-12-12_184210Z_runtime-diffusion_4885b55/RUN.md) |
| 2026-12-12 18:41:50 | runtime-diffusion | `4885b55` | pass | [PRC-20 SDXL reduced-size full-pipeline parity vs diffusers float32](runs/2026-12-12_184150Z_runtime-diffusion_4885b55/RUN.md) |
| 2026-12-12 18:39:29 | lmstudio-sdk | `d18d327` | pass | [NTI-79 gate: the real @lmstudio/sdk 2.1.0 runs LM Studio's documented TypeScript examples against the native runtime](runs/2026-12-12_183929Z_lmstudio-sdk_d18d327/RUN.md) |
| 2026-12-12 18:37:29 | runtime-diffusion | `4885b55` | pass | [PRC-20 SDXL unit tests (sdxl, deep-cache U-Net, SD 2, image route)](runs/2026-12-12_183729Z_runtime-diffusion_4885b55/RUN.md) |
| 2026-12-12 18:28:35 | lmstudio-api | `d18d327` | pass | [NTI-79 WebSocket end-to-end tests + NTI-14 REST rerun + runtime_integration regression (synthetic model, loopback)](runs/2026-12-12_182835Z_lmstudio-api_d18d327/RUN.md) |
| 2026-12-12 18:28:22 | lmstudio-api | `d18d327` | pass | [NTI-79 unit tests: LM Studio SDK WebSocket subset + NTI-14 REST layer + API surface table](runs/2026-12-12_182822Z_lmstudio-api_d18d327/RUN.md) |
| 2026-12-12 18:15:00 | lcb | `a206420` | pass | [LiveCodeBench smoke (v6 easy 20, seed 1): Gemma 3n E2B Q8_0 on native NEXUS runtime (before the Gemma tokenizer fix)](runs/2026-12-12_181500Z_lcb_a206420/RUN.md) |
| 2026-12-12 18:06:11 | runtime-gemma3n | `a206420` | pass | [PRC-21b Gemma 3n E2B text graph native vs float64 Hugging Face decoder layers](runs/2026-12-12_180611Z_runtime-gemma3n_a206420/RUN.md) |
| 2026-12-12 17:51:20 | runtime | `7cfac75` | pass | [Ministral 3 change: Pixtral 12B real test again, runtime lib (tokenizer/vision/audio/engine), vision_native, mpi_inject_](runs/2026-12-12_175120Z_runtime_7cfac75/RUN.md) |
| 2026-12-12 17:50:42 | runtime-vision | `7cfac75` | pass | [Ministral 3 3B native: float64 HF text logits (offset 0 and 16384), HF picture span, llama.cpp greedy answer](runs/2026-12-12_175042Z_runtime-vision_7cfac75/RUN.md) |
| 2026-12-12 17:41:40 | lmstudio-api | `9992786` | pass | [NTI-14 gate: LM Studio's documented REST examples against nexus-runtime with Qwen2.5-1.5B-Instruct Q4_K_M](runs/2026-12-12_174140Z_lmstudio-api_9992786/RUN.md) |
| 2026-12-12 17:37:19 | guard-model | `81e6453` | pass | [NXDB-9c guard_model unit tests (Qwen3Guard template, category parse, caps, digest)](runs/2026-12-12_173719Z_guard-model_81e6453/RUN.md) |
| 2026-12-12 17:35:28 | lmstudio-api | `9992786` | pass | [NTI-14 regression: existing streamed chat suites after the nexus_usage stamp](runs/2026-12-12_173528Z_lmstudio-api_9992786/RUN.md) |
| 2026-12-12 17:35:19 | lmstudio-api | `9992786` | pass | [NTI-14 unit tests + touched route lists (qos, api_surface, management predicate)](runs/2026-12-12_173519Z_lmstudio-api_9992786/RUN.md) |
| 2026-12-12 17:35:12 | lmstudio-api | `9992786` | pass | [NTI-14 LM Studio-compatible API: end-to-end tests on a synthetic model](runs/2026-12-12_173512Z_lmstudio-api_9992786/RUN.md) |
| 2026-12-12 17:17:29 | runtime | `67724af` | pass | [Pixtral change: runtime lib (tokenizer/vision/audio/engine), vision_native, mpi_inject_image, nexus-ollama lib](runs/2026-12-12_171729Z_runtime_67724af/RUN.md) |
| 2026-12-12 17:14:27 | runtime-vision | `67724af` | pass | [Pixtral 12B native vision: HF ids + float64 span + llama.cpp greedy answer](runs/2026-12-12_171427Z_runtime-vision_67724af/RUN.md) |
| 2026-12-12 17:14:14 | runtime-vision | `67724af` | invalid | [INVALID (Harness path error: cargo runs the test in crates/nexus-runtime, so the repository-relative model paths did not resolve (NotFound before any model code ran). Re-run with crate-relative paths](runs/2026-12-12_171414Z_runtime-vision_67724af/RUN.md) |
| 2026-12-12 17:03:08 | browser-agent-gate | `eb3fdc7` | partial | [NTI-10 gate smoke: 3 of the 20 tasks with Qwen2.5-1.5B-Instruct Q4_K_M (not the gate model)](runs/2026-12-12_170308Z_browser-agent-gate_eb3fdc7/RUN.md) |
| 2026-12-12 16:55:50 | browser-agent | `eb3fdc7` | fail | [CAP-306 broker and other MCP-NX caps after the NTI-10 broker changes](runs/2026-12-12_165550Z_browser-agent_eb3fdc7/RUN.md) |
| 2026-12-12 16:55:36 | browser-agent | `eb3fdc7` | pass | [NTI-10 browser agent unit tests (parser, risk rules, approvals, text caps)](runs/2026-12-12_165536Z_browser-agent_eb3fdc7/RUN.md) |
| 2026-12-12 16:55:29 | browser-agent | `eb3fdc7` | pass | [NTI-10 browser agent + nexus-browse with real headless Chromium](runs/2026-12-12_165529Z_browser-agent_eb3fdc7/RUN.md) |
| 2026-12-12 16:55:06 | browser-agent | `eb3fdc7` | fail | [NTI-10 browser agent + nexus-browse with real headless Chromium; CAP-306 broker regression](runs/2026-12-12_165506Z_browser-agent_eb3fdc7/RUN.md) |
| 2026-12-12 16:45:23 | runtime-vision | `c592568` | pass | [PRC-18 Qwen3-VL regressions: vision_native, mpi_inject_image, nexus-ollama lib (without the disk-floor-bound lora_native](runs/2026-12-12_164523Z_runtime-vision_c592568/RUN.md) |
| 2026-12-12 16:44:58 | runtime-vision | `c592568` | fail | [PRC-18 Qwen3-VL regressions rerun with the cloud disk floor lowered](runs/2026-12-12_164458Z_runtime-vision_c592568/RUN.md) |
| 2026-12-12 16:39:59 | runtime-vision | `c592568` | fail | [PRC-18 Qwen3-VL regressions: runtime lib (vision, tokenizer, mrope, engine), vision_native, mpi_inject_image, lora_nativ](runs/2026-12-12_163959Z_runtime-vision_c592568/RUN.md) |
| 2026-12-12 16:34:19 | runtime-vision | `c592568` | pass | [PRC-18 Qwen3-VL 2B native vision vs Hugging Face (float64 tower, float32 end to end)](runs/2026-12-12_163419Z_runtime-vision_c592568/RUN.md) |
| 2026-12-12 16:14:08 | runtime-audio | `437b3ed` | pass | [PRC-21 regressions: runtime audio/tokenizer/vision unit tests + nexus-ollama lib](runs/2026-12-12_161408Z_runtime-audio_437b3ed/RUN.md) |
| 2026-12-12 16:12:27 | runtime-audio | `437b3ed` | pass | [PRC-21 Qwen2-Audio 7B native audio vs float64 Hugging Face reference + real chat](runs/2026-12-12_161227Z_runtime-audio_437b3ed/RUN.md) |
| 2026-12-12 16:08:25 | claude-ui | `f1ff7a6` | pass | [Develop editable boards (G-17): npm test](runs/2026-12-12_160825Z_claude-ui_f1ff7a6/RUN.md) |
| 2026-12-12 16:05:53 | fourth-mode-caps | `dc493b0` | pass | [fourth-mode-caps](runs/2026-12-12_160553Z_fourth-mode-caps_dc493b0/RUN.md) |
| 2026-12-12 15:57:53 | roster-routing | `6451bb0` | partial | [NTI-12 routing study: lexical tree/search and embedding role pickers on the 50-task labelled set (80% gate not met)](runs/2026-12-12_155753Z_roster-routing_6451bb0/RUN.md) |
| 2026-12-12 15:57:18 | roster | `4df7426` | pass | [NTI-12: agency_agents_sync.py refusal tests and manifest verify of the pinned roster](runs/2026-12-12_155718Z_roster_4df7426/RUN.md) |
| 2026-12-12 15:56:00 | roster | `4df7426` | pass | [NTI-12: agent roster import (283/283) and role picker on the pinned agency-agents copy; full nexus-catdb suite](runs/2026-12-12_155600Z_roster_4df7426/RUN.md) |
| 2026-12-12 15:55:49 | fourth-mode-caps | `6934ea5` | fail | [fourth-mode-caps](runs/2026-12-12_155549Z_fourth-mode-caps_6934ea5/RUN.md) |
| 2026-12-12 15:36:41 | fourth-mode-caps | `72220a6` | pass | [XIV engine columns on slices/pin + linearize-ssm](runs/2026-12-12_153641Z_fourth-mode-caps_72220a6/RUN.md) |
| 2026-12-12 15:35:42 | xiv-slices-pin | `883b7d5` | pass | [xiv-slices-pin](runs/2026-12-12_153542Z_xiv-slices-pin_883b7d5/RUN.md) |
| 2026-12-12 15:35:39 | claude-rust | `7833d31` | pass | [claude-rust parity test with the new bridge actions](runs/2026-12-12_153539Z_claude-rust_7833d31/RUN.md) |
| 2026-12-12 15:35:23 | claude-ui | `7833d31` | partial | [claude-ui suite with the Split, Files and Account pages](runs/2026-12-12_153523Z_claude-ui_7833d31/RUN.md) |
| 2026-12-12 15:35:14 | runtime | `7833d31` | pass | [P2P-AI Network Split, Files and Account control routes (nexus-runtime p2p tests)](runs/2026-12-12_153514Z_runtime_7833d31/RUN.md) |
| 2026-12-12 15:35:11 | runtime-vision | `a29bc40` | pass | [PRC-13/18 regressions: nexus-ollama lib, runtime tokenizer/vision/mid_prompt unit tests, vision_native](runs/2026-12-12_153511Z_runtime-vision_a29bc40/RUN.md) |
| 2026-12-12 15:35:06 | runtime-vision | `a29bc40` | pass | [PRC-18: Qwen2.5-VL 7B native vision tower vs float64 Hugging Face, plus grounded answers](runs/2026-12-12_153506Z_runtime-vision_a29bc40-2/RUN.md) |
| 2026-12-12 15:35:06 | runtime-vision | `a29bc40` | pass | [PRC-13: Gemma 3 pan-and-scan on real Gemma 3 4B (prompt ids vs HF Gemma3Processor, wide pictures)](runs/2026-12-12_153506Z_runtime-vision_a29bc40/RUN.md) |
| 2026-12-12 15:22:58 | fourth-mode-caps | `4ae03ef` | pass | [fourth-mode-caps](runs/2026-12-12_152258Z_fourth-mode-caps_4ae03ef/RUN.md) |
| 2026-12-12 15:07:43 | fourth-mode-caps | `ea6744a` | pass | [fourth-mode-caps](runs/2026-12-12_150743Z_fourth-mode-caps_ea6744a/RUN.md) |
| 2026-12-12 15:05:27 | catdb-docs-cli | `a8d93e7` | pass | [NTI-71: nexus-catdb teach converts PDF/DOCX through the real nexus-docconv helper (CLI smoke, 6 checks)](runs/2026-12-12_150527Z_catdb-docs-cli_a8d93e7/RUN.md) |
| 2026-12-12 15:01:27 | catdb-docs | `a8d93e7` | pass | [NTI-71: office/PDF files into catdb (teach op, CLI, site learning) with the real isolated helper](runs/2026-12-12_150127Z_catdb-docs_a8d93e7/RUN.md) |
| 2026-12-12 14:57:51 | fourth-mode-caps | `e56dc7e` | pass | [XIV proxy savepoints incl. MCP grid state](runs/2026-12-12_145751Z_fourth-mode-caps_e56dc7e/RUN.md) |
| 2026-12-12 14:49:50 | fourth-mode-caps | `25858a0` | pass | [fourth-mode-caps](runs/2026-12-12_144950Z_fourth-mode-caps_25858a0/RUN.md) |
| 2026-12-12 14:41:39 | fourth-mode-caps | `5842af1` | pass | [fourth-mode-caps](runs/2026-12-12_144139Z_fourth-mode-caps_5842af1/RUN.md) |
| 2026-12-12 14:41:22 | fourth-mode-caps | `41fe451` | pass | [XIV engine columns on nexus-proxy](runs/2026-12-12_144122Z_fourth-mode-caps_41fe451/RUN.md) |
| 2026-12-12 14:36:49 | claude-ui | `231337a` | pass | [P2P-AI Network workspace: claude-ui test suite](runs/2026-12-12_143649Z_claude-ui_231337a/RUN.md) |
| 2026-12-12 14:28:16 | docs | `8dc80f2` | pass | [Master roadmap check after linking the NTI pages; vendored code and fixtures optional](runs/2026-12-12_142816Z_docs_8dc80f2/RUN.md) |
| 2026-12-12 14:28:01 | nexus-pack | `8dc80f2` | pass | [NTI-5: nexus pack vs Repomix 1.19.0 on planted fake secrets and on crates/nexus-runtime](runs/2026-12-12_142801Z_nexus-pack_8dc80f2/RUN.md) |
| 2026-12-12 14:25:15 | nexus-pack | `8dc80f2` | pass | [NTI-5 gate: nexus pack vs Repomix 1.19.0 on planted fake secrets and on the whole nexus-engine tree](runs/2026-12-12_142515Z_nexus-pack_8dc80f2/RUN.md) |
| 2026-12-12 14:24:29 | claude-rust | `8dc80f2` | pass | [NTI-5 nexus pack: claude-rust-core lib tests (pack::tests 9 + whole lib)](runs/2026-12-12_142429Z_claude-rust_8dc80f2/RUN.md) |
| 2026-12-12 14:19:34 | fourth-mode-caps | `edb3c64` | pass | [fourth-mode-caps](runs/2026-12-12_141934Z_fourth-mode-caps_edb3c64/RUN.md) |
| 2026-12-12 14:18:05 | decision-primitives | `3d006f9` | pass | [NXDB-27 decision primitives: accuracy, calibration and speed vs generation (Qwen2.5-0.5B, ARC-Easy + BoolQ)](runs/2026-12-12_141805Z_decision-primitives_3d006f9/RUN.md) |
| 2026-12-12 14:12:14 | runtime-batchwidth-real | `cf8279c` | pass | [PRC-45b batch width on SmolLM2-135M Q8 (cloud 4 vCPU)](runs/2026-12-12_141214Z_runtime-batchwidth-real_cf8279c/RUN.md) |
| 2026-12-12 14:11:16 | runtime-batchwidth | `cf8279c` | pass | [PRC-45b batch width + width costs (tests)](runs/2026-12-12_141116Z_runtime-batchwidth_cf8279c/RUN.md) |
| 2026-12-12 14:10:18 | runtime-lora | `522b63f` | pass | [PRC-22: LoRA trainer vs engine on real Gemma 3 270M (Q8_0), incl. 576-token prompt past the 512 window](runs/2026-12-12_141018Z_runtime-lora_522b63f/RUN.md) |
| 2026-12-12 14:09:50 | runtime-lora | `522b63f` | pass | [PRC-22: LoRA trainer vs engine on 7 synthetic MoE/Gemma layouts + lora_native/lora_deepseek regressions](runs/2026-12-12_140950Z_runtime-lora_522b63f/RUN.md) |
| 2026-12-12 14:06:15 | fourth-mode-caps | `4930d06` | pass | [Domain XIV columns 1, 13, 23 (schema validation, SSE/WebSocket progress, SDK compatibility) on every grid route](runs/2026-12-12_140615Z_fourth-mode-caps_4930d06/RUN.md) |
| 2026-12-12 14:02:31 | fourth-mode-caps | `0dd3138` | fail | [Domain XIV columns 1, 13, 23 (schema validation, SSE/WebSocket progress, SDK compatibility) on every grid route](runs/2026-12-12_140231Z_fourth-mode-caps_0dd3138/RUN.md) |
| 2026-12-12 13:59:12 | fourth-mode-caps | `bdc614a` | pass | [fourth-mode-caps](runs/2026-12-12_135912Z_fourth-mode-caps_bdc614a/RUN.md) |
| 2026-12-12 13:55:51 | sitelearn | `5f8904a` | pass | [Site learning PC-finding fixes](runs/2026-12-12_135551Z_sitelearn_5f8904a/RUN.md) |
| 2026-12-12 13:54:55 | runtime-elastic | `89d7810` | pass | [CQ3 elastic copies from K-quant experts: unit tests](runs/2026-12-12_135455Z_runtime-elastic_89d7810/RUN.md) |
| 2026-12-12 13:50:19 | claude-rust | `6a92883` | pass | [NTI-68 refusals stick for the run: claude-rust-core lib suite](runs/2026-12-12_135019Z_claude-rust_6a92883/RUN.md) |
| 2026-12-12 13:50:18 | fourth-mode-caps | `c0ca68d` | pass | [Domain XIV engine quality columns 6/8/14/16/17/19 (runtime grid) + layer regression](runs/2026-12-12_135018Z_fourth-mode-caps_c0ca68d/RUN.md) |
| 2026-12-12 13:49:17 | proxy | `a341b73` | pass | [nexus-proxy router builds (duplicate layer route fix)](runs/2026-12-12_134917Z_proxy_a341b73/RUN.md) |
| 2026-12-12 13:44:36 | runtime-mirage | `b8e8264` | partial | [PC-MRG-6 Mirage HTTP route on Windows (native part)](runs/2026-12-12_134436Z_runtime-mirage_b8e8264/RUN.md) |
| 2026-12-12 13:44:31 | runtime-mirage | `b8e8264` | pass | [PC-MRG-2 Windows build, weight check and timing](runs/2026-12-12_134431Z_runtime-mirage_b8e8264/RUN.md) |
| 2026-12-12 13:44:08 | runtime-mirage | `7506919` | pass | [Mirage official adapter: vendor telemetry off in child processes](runs/2026-12-12_134408Z_runtime-mirage_7506919/RUN.md) |
| 2026-12-12 13:43:52 | sitelearn | `6ef782c` | pass | [SL-PC-2 and SL-PC-4: live GitHub repository and own-network refusal](runs/2026-12-12_134352Z_sitelearn_6ef782c/RUN.md) |
| 2026-12-12 13:43:51 | proxy | `7f2411c` | fail | [LRN-PC-4 rerun blocked: nexus-proxy panics at start-up](runs/2026-12-12_134351Z_proxy_7f2411c/RUN.md) |
| 2026-12-12 13:43:42 | catdb | `7f2411c` | pass | [LRN-PC-2 rerun: error shapes no longer mix problems](runs/2026-12-12_134342Z_catdb_7f2411c/RUN.md) |
| 2026-12-12 13:42:00 | security-scan | `c439687` | pass | [OSV.dev check of the workspace Cargo.lock after adding anydoc 0.2.5 (18 new crates)](runs/2026-12-12_134200Z_security-scan_c439687/RUN.md) |
| 2026-12-12 13:41:43 | docconv-recall | `c439687` | partial | [NTI-1/NTI-2 recall gate re-run with converted outputs archived (nexus-docconv vs MarkItDown 0.1.10)](runs/2026-12-12_134143Z_docconv-recall_c439687/RUN.md) |
| 2026-12-12 13:40:55 | docconv-recall | `c439687` | partial | [NTI-1/NTI-2 recall gate: nexus-docconv vs MarkItDown 0.1.10 on 11 self-written fixtures](runs/2026-12-12_134055Z_docconv-recall_c439687/RUN.md) |
| 2026-12-12 13:39:45 | docconv | `c439687` | pass | [NTI-45 isolated document converter: full suite with NTI45_FUZZ_ITERS=400 (4,400 mutated documents)](runs/2026-12-12_133945Z_docconv_c439687/RUN.md) |
| 2026-12-12 13:39:16 | docconv | `c439687` | pass | [NTI-45 isolated document converter: integration tests, hostile files, 400-per-fixture mutation fuzz](runs/2026-12-12_133916Z_docconv_c439687/RUN.md) |
| 2026-12-12 13:39:04 | runtime-llamafile-real | `9bd34dd` | pass | [PRC-12b real llamafile vs its GGUF](runs/2026-12-12_133904Z_runtime-llamafile-real_9bd34dd/RUN.md) |
| 2026-12-12 13:39:02 | runtime-llamafile | `9bd34dd` | pass | [PRC-12b llamafile direct load (synthetic + unit)](runs/2026-12-12_133902Z_runtime-llamafile_9bd34dd/RUN.md) |
| 2026-12-12 13:38:18 | fourth-mode-caps | `6dca6ef` | pass | [fourth-mode-caps](runs/2026-12-12_133818Z_fourth-mode-caps_6dca6ef/RUN.md) |
| 2026-12-12 13:37:59 | twil-thinking | `6239385` | pass | [TwIL-8B answers with its reasoning after the TWL-4b template fix](runs/2026-12-12_133759Z_twil-thinking_6239385/RUN.md) |
| 2026-12-12 13:35:25 | fourth-mode-caps | `b8e8264` | pass | [FM-PC-13b CAP-236 integration test with the real TPM](runs/2026-12-12_133525Z_fourth-mode-caps_b8e8264/RUN.md) |
| 2026-12-12 13:34:25 | mcp-nx-wasmi-opt3 | `0b41c42` | pass | [MCP-NX tests with wasmi 2.0.6 back at dev opt-level 3 (Linux debug), after E0062 fix](runs/2026-12-12_133425Z_mcp-nx-wasmi-opt3_0b41c42/RUN.md) |
| 2026-12-12 13:30:26 | mcp-nx-wasmi-opt3 | `259afd0` | invalid | [INVALID (Build failed before any test ran: main at 259afd0e had a merge-duplicated history_always field in nexus-runtime xiv_layer.rs (E0062), unrelated to the wasmi change. Rerun after the one-line f](runs/2026-12-12_133026Z_mcp-nx-wasmi-opt3_259afd0/RUN.md) |
| 2026-12-12 13:29:45 | runtime-rerank | `f151346` | pass | [jina-reranker-v1-tiny-en (jina-bert-v2, gpustack F16 GGUF without pooler) cross-encoder on the native encoder vs float64](runs/2026-12-12_132945Z_runtime-rerank_f151346/RUN.md) |
| 2026-12-12 13:29:40 | runtime-rerank | `f151346` | pass | [gte-reranker-modernbert-base (modern-bert) cross-encoder on the native encoder vs float64 reference](runs/2026-12-12_132940Z_runtime-rerank_f151346/RUN.md) |
| 2026-12-12 13:29:37 | runtime-rerank | `f151346` | pass | [ms-marco-MiniLM-L6-v2 (bert) cross-encoder on the native encoder vs float64 reference](runs/2026-12-12_132937Z_runtime-rerank_f151346/RUN.md) |
| 2026-12-12 13:28:13 | mesh | `561ffa6` | pass | [FM-PC-13 TPM key sealing with the real TPM](runs/2026-12-12_132813Z_mesh_561ffa6/RUN.md) |
| 2026-12-12 13:27:34 | fourth-mode-caps | `a07b630` | pass | [wasmi 2.0.6 on Windows: the debug crash is gone](runs/2026-12-12_132734Z_fourth-mode-caps_a07b630/RUN.md) |
| 2026-12-12 13:27:33 | fourth-mode-caps | `78b3f58` | pass | [FM-PC-GPU-2 topic 4: gateway GPU cell after the wasmi update](runs/2026-12-12_132733Z_fourth-mode-caps_78b3f58-2/RUN.md) |
| 2026-12-12 13:27:33 | fourth-mode-caps | `78b3f58` | pass | [FM-PC-XII-3 to 6 official rerun on the RX 7900 XT](runs/2026-12-12_132733Z_fourth-mode-caps_78b3f58/RUN.md) |
| 2026-12-12 13:26:34 | runtime-nxmcard-cli | `3b0ff79` | pass | [RTM-4 .nxm card CLI end to end](runs/2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79/RUN.md) |
| 2026-12-12 13:26:24 | runtime-nxmcard | `3b0ff79` | pass | [RTM-4 .nxm embedded model card](runs/2026-12-12_132624Z_runtime-nxmcard_3b0ff79/RUN.md) |
| 2026-12-12 13:24:40 | catdb | `87137bd` | pass | [Fixes from PC checks LRN-PC-2 and LRN-PC-4 (re-run after path digit rule)](runs/2026-12-12_132440Z_catdb_87137bd/RUN.md) |
| 2026-12-12 13:21:27 | fourth-mode-caps | `fc6e9b6` | pass | [fourth-mode-caps](runs/2026-12-12_132127Z_fourth-mode-caps_fc6e9b6/RUN.md) |
| 2026-12-12 13:20:36 | mesh | `3260b89` | pass | [CAP-236 ECDH TPM wrap: cloud unit tests + Windows cross-check](runs/2026-12-12_132036Z_mesh_3260b89/RUN.md) |
| 2026-12-12 13:20:08 | fourth-mode-caps | `d4eda14` | pass | [XIV layer suites after merging quality 25 with profile-row telemetry (runtime + proxy)](runs/2026-12-12_132008Z_fourth-mode-caps_d4eda14/RUN.md) |
| 2026-12-12 13:19:45 | catdb | `81daaa2` | fail | [Fixes from PC checks LRN-PC-2 (shapes keep test/file names, hints off) and LRN-PC-4 (fresh fix on blocked retry)](runs/2026-12-12_131945Z_catdb_81daaa2/RUN.md) |
| 2026-12-12 13:18:34 | twil-template | `4eedb61` | pass | [TWL-4b: native ChatML prompt equals the model's own template text (TwIL-8B, Qwen2.5-Coder) + runtime lib suite](runs/2026-12-12_131834Z_twil-template_4eedb61/RUN.md) |
| 2026-12-12 13:17:26 | catdb | `6ef782c` | pass | [LRN-PC-6 local model rewrites lesson summaries (readability not judged)](runs/2026-12-12_131726Z_catdb_6ef782c/RUN.md) |
| 2026-12-12 13:15:32 | mesh | `001c0d2` | fail | [FM-PC-13 TPM key sealing fails on this PC](runs/2026-12-12_131532Z_mesh_001c0d2/RUN.md) |
| 2026-12-12 13:15:32 | fourth-mode-caps | `001c0d2` | pass | [FM-PC-VI-14 zk proof of verifier execution on Windows](runs/2026-12-12_131532Z_fourth-mode-caps_001c0d2/RUN.md) |
| 2026-12-12 13:15:10 | fourth-mode-caps | `a5048f0` | pass | [Domain XII DMA-BUF import + shader fix: llvmpipe self-check, naga WGSL validation, XII/XIII suites (GPU tests ignored)](runs/2026-12-12_131510Z_fourth-mode-caps_a5048f0/RUN.md) |
| 2026-12-12 13:15:04 | fourth-mode-caps | `1f3be4d` | pass | [XIV quality 25 preemption/cancel on every POST grid endpoint (runtime + proxy)](runs/2026-12-12_131504Z_fourth-mode-caps_1f3be4d/RUN.md) |
| 2026-12-12 13:14:31 | catdb | `6ef782c` | fail | [LRN-PC-2 similar lessons on 300 real errors](runs/2026-12-12_131431Z_catdb_6ef782c/RUN.md) |
| 2026-12-12 13:13:22 | runtime-fitroute | `adea6b0` | pass | [RTM-2 fit route basis labels](runs/2026-12-12_131322Z_runtime-fitroute_adea6b0/RUN.md) |
| 2026-12-12 13:12:36 | gpu | `001c0d2` | fail | [FM-PC-XII-3 to 6 texture tests: shader does not compile; pass with a local rename](runs/2026-12-12_131236Z_gpu_001c0d2/RUN.md) |
| 2026-12-12 13:12:36 | catdb | `6ef782c` | pass | [LRN-PC-4 proxy loop blocker learns](runs/2026-12-12_131236Z_catdb_6ef782c/RUN.md) |
| 2026-12-12 13:12:35 | fourth-mode-caps | `001c0d2` | pass | [Fourth-mode GPU cells on the RX 7900 XT, passing filters](runs/2026-12-12_131235Z_fourth-mode-caps_001c0d2/RUN.md) |
| 2026-12-12 13:09:57 | runtime-fitfacts | `31341e8` | pass | [RTM-2 header facts vs engine on real SmolLM2-135M (BF16 safetensors + q8_0 .nexus)](runs/2026-12-12_130957Z_runtime-fitfacts_31341e8/RUN.md) |
| 2026-12-12 13:09:00 | runtime-fitfacts | `31341e8` | pass | [RTM-2 fit facts for safetensors and .nexus (synthetic)](runs/2026-12-12_130900Z_runtime-fitfacts_31341e8/RUN.md) |
| 2026-12-12 13:08:39 | swarm | `ca1a408` | pass | [PRC-33/35/37: ring scheduler, expert-sharded MoE stages, robust aggregation of several trainers](runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md) |
| 2026-12-12 13:05:59 | runtime-elastic | `079de45` | pass | [MRG-R1: CQ3 vs Q2A cold-expert copies, perplexity on Qwen2.5 0.5B](runs/2026-12-12_130559Z_runtime-elastic_079de45/RUN.md) |
| 2026-12-12 13:05:45 | runtime-mirage | `079de45` | pass | [POST /v1/nexus/vision/mirage live check on a loopback runtime server](runs/2026-12-12_130545Z_runtime-mirage_079de45/RUN.md) |
| 2026-12-12 13:05:31 | runtime-mirage | `079de45` | partial | [Mirage native vs official engine with masks (FP16 deploy weights)](runs/2026-12-12_130531Z_runtime-mirage_079de45/RUN.md) |
| 2026-12-12 13:04:10 | fourth-mode-caps | `6c3edaf` | pass | [fourth-mode-caps](runs/2026-12-12_130410Z_fourth-mode-caps_6c3edaf/RUN.md) |
| 2026-12-12 13:02:37 | mcp-nx-wasmi-release | `d18d389` | pass | [MCP-NX more_caps in release after wasmi 2.0.6 (CAP-1358 1 ms bound unchanged)](runs/2026-12-12_130237Z_mcp-nx-wasmi-release_d18d389/RUN.md) |
| 2026-12-12 13:02:01 | mcp-nx-wasmi | `d18d389` | pass | [MCP-NX WASM tests after wasmi 2.0.6 + dev opt-level 1 (Linux debug)](runs/2026-12-12_130201Z_mcp-nx-wasmi_d18d389/RUN.md) |
| 2026-12-12 13:01:08 | runtime-mirage | `079de45` | pass | [Mirage masks/route + CQ3 cold-expert copies: unit tests](runs/2026-12-12_130108Z_runtime-mirage_079de45/RUN.md) |
| 2026-12-12 12:58:59 | fourth-mode-caps | `ca93f2d` | pass | [XIV quality 12 as_of_utc reads on every grid endpoint (runtime + proxy)](runs/2026-12-12_125859Z_fourth-mode-caps_ca93f2d/RUN.md) |
| 2026-12-12 12:56:48 | fourth-mode-caps | `49644bd` | pass | [Domains I-II: DeviceTier refactor + PC-only tests (cloud: CPU tests pass, GPU tests ignored)](runs/2026-12-12_125648Z_fourth-mode-caps_49644bd/RUN.md) |
| 2026-12-12 12:51:38 | proxy | `fbf1ea7` | partial | [Runtime integration rerun and MCP-NX debug crash isolation](runs/2026-12-12_125138Z_proxy_fbf1ea7/RUN.md) |
| 2026-12-12 12:51:37 | proxy | `4173e44` | pass | [MCP-NX deep grid with wasmi at dev opt-level 1](runs/2026-12-12_125137Z_proxy_4173e44/RUN.md) |
| 2026-12-12 12:51:36 | gpu | `4173e44` | partial | [FM-PC-GPU-1..3 and FM-PC-33 grid_781 on the RX 7900 XT](runs/2026-12-12_125136Z_gpu_4173e44/RUN.md) |
| 2026-12-12 12:49:57 | fourth-mode-caps | `19aea8f` | pass | [Domain XII column-16 cells + GPU texture tests compile; cloud shows them ignored](runs/2026-12-12_124957Z_fourth-mode-caps_19aea8f/RUN.md) |
| 2026-12-12 12:49:48 | fourth-mode-caps | `3159c43` | pass | [Domain VI: Noise stream SSM column + GPU cells ignored in cloud](runs/2026-12-12_124948Z_fourth-mode-caps_3159c43/RUN.md) |
| 2026-12-12 12:49:31 | fourth-mode-caps | `0193bcb` | pass | [XIV quality 21 signed webhooks on every grid endpoint (runtime + proxy)](runs/2026-12-12_124931Z_fourth-mode-caps_0193bcb/RUN.md) |
| 2026-12-12 12:49:13 | claude-rust | `74b5306` | pass | [claude-rust-core lib tests + clippy after adding agent_fast (nexus fast, stdin task)](runs/2026-12-12_124913Z_claude-rust_74b5306/RUN.md) |
| 2026-12-12 12:47:43 | runtime-rtm6 | `bc2acae` | pass | [RTM-6 shared width costs across sessions](runs/2026-12-12_124743Z_runtime-rtm6_bc2acae/RUN.md) |
| 2026-12-12 12:45:58 | catdb | `5c7a5f0` | pass | [LRN-7 final: all catdb tests + real lessons summarized by Qwen2.5-Coder-1.5B and Qwen2.5-0.5B on the native NEXUS runtim](runs/2026-12-12_124558Z_catdb_5c7a5f0/RUN.md) |
| 2026-12-12 12:44:15 | fourth-mode-caps | `76b1814` | pass | [fourth-mode-caps](runs/2026-12-12_124415Z_fourth-mode-caps_76b1814/RUN.md) |
| 2026-12-12 12:44:03 | twil-dbrt | `3589a9e` | pass | [TwIL-8B Q4_K_M runs natively on NEXUS (gguf-direct, CPU) and packs to .dbrt](runs/2026-12-12_124403Z_twil-dbrt_3589a9e/RUN.md) |
| 2026-12-12 12:43:48 | twil-dbrt | `3589a9e` | pass | [TwIL-8B: GGUF-direct vs .dbrt full-vocabulary logits are bit-identical (24 positions)](runs/2026-12-12_124348Z_twil-dbrt_3589a9e/RUN.md) |
| 2026-12-12 12:43:42 | fast-anything-vendor | `74b5306` | fail | [fast-anything fork with serde_json 1.0.157 lock patch: verify, upstream tests, OSV, nexus e2e (mock model)](runs/2026-12-12_124342Z_fast-anything-vendor_74b5306/RUN.md) |
| 2026-12-12 12:43:34 | lcb | `3589a9e` | pass | [LiveCodeBench smoke (v6 easy 20, seed 1): Qwen2.5-Coder-1.5B Q4_K_M on native NEXUS runtime](runs/2026-12-12_124334Z_lcb_3589a9e/RUN.md) |
| 2026-12-12 12:43:18 | fourth-mode-caps | `e5daa7c` | pass | [XIV quality 10 answer scrubbing on every grid endpoint (runtime + proxy)](runs/2026-12-12_124318Z_fourth-mode-caps_e5daa7c/RUN.md) |
| 2026-12-12 12:42:07 | security-scan | `74b5306` | fail | [OSV.dev check of the vendored fast-anything Cargo.lock (52 crates)](runs/2026-12-12_124207Z_security-scan_74b5306/RUN.md) |
| 2026-12-12 12:41:26 | security-scan | `74b5306` | pass | [advisory + KEV + secret scan of all lockfiles incl. vendored fast-anything Cargo.lock](runs/2026-12-12_124126Z_security-scan_74b5306/RUN.md) |
| 2026-12-12 12:41:07 | catdb | `ac40f1c` | pass | [LRN-7 after the copy check: all catdb tests + real lessons summarized by Qwen2.5-Coder-1.5B and Qwen2.5-0.5B on the nati](runs/2026-12-12_124107Z_catdb_ac40f1c/RUN.md) |
| 2026-12-12 12:39:47 | fourth-mode-caps | `4de8d81` | pass | [Domains I-II GPU rows in the cloud: topic 11 + deep column 16 (GPU tests ignored)](runs/2026-12-12_123947Z_fourth-mode-caps_4de8d81/RUN.md) |
| 2026-12-12 12:39:46 | fast-anything-nexus-e2e | `74b5306` | pass | [nexus fast + nexus as fast-anything's agent (task on stdin), MOCK scripted model: plumbing only](runs/2026-12-12_123946Z_fast-anything-nexus-e2e_74b5306/RUN.md) |
| 2026-12-12 12:38:41 | fourth-mode-caps | `6ef8e56` | pass | [Domain XII GPU texture-to-tensor: CPU side + XII/XIII profile and deep suites (GPU tests ignored in cloud)](runs/2026-12-12_123841Z_fourth-mode-caps_6ef8e56/RUN.md) |
| 2026-12-12 12:37:49 | fourth-mode-caps | `05559b8` | pass | [Domain VI: novelty-meter ternary column + CAP-225 zk receipts](runs/2026-12-12_123749Z_fourth-mode-caps_05559b8/RUN.md) |
| 2026-12-12 12:37:47 | runtime-nns8 | `58407e1` | pass | [NNS-8 realtime socket mux wiring](runs/2026-12-12_123747Z_runtime-nns8_58407e1/RUN.md) |
| 2026-12-12 12:37:02 | embodb | `04fb5da` | pass | [EMB-PC-11 rerun on Windows after fix 051bd481](runs/2026-12-12_123702Z_embodb_04fb5da/RUN.md) |
| 2026-12-12 12:36:41 | catdb | `65971a6` | pass | [LRN-7 live smoke (re-run): real lessons summarized by Qwen2.5-Coder-1.5B and Qwen2.5-0.5B (Q8 GGUF) on the native NEXUS](runs/2026-12-12_123641Z_catdb_65971a6/RUN.md) |
| 2026-12-12 12:36:28 | catdb | `65971a6` | fail | [LRN-7 live smoke: real lessons summarized by Qwen2.5-Coder-1.5B and Qwen2.5-0.5B (Q8 GGUF) on the native NEXUS runtime](runs/2026-12-12_123628Z_catdb_65971a6/RUN.md) |
| 2026-12-12 12:35:41 | fourth-mode-caps | `a0a3f10` | pass | [XIV quality 22 policy hooks + proxy quality 20 on every grid endpoint](runs/2026-12-12_123541Z_fourth-mode-caps_a0a3f10/RUN.md) |
| 2026-12-12 12:34:34 | fourth-mode-gpu-col | `250df00` | pass | [GPU column 16 module unit tests + cell tests compile and stay ignored in the cloud](runs/2026-12-12_123434Z_fourth-mode-gpu-col_250df00/RUN.md) |
| 2026-12-12 12:32:52 | swarm-fitroute | `fee4345` | pass | [RTM-19 manager sends fit facts behind advert_fit](runs/2026-12-12_123252Z_swarm-fitroute_fee4345/RUN.md) |
| 2026-12-12 12:32:05 | fast-anything-vendor | `74b5306` | fail | [fast-anything 1.8.2 pinned fork: verify manifest + upstream build and tests (corrected tree)](runs/2026-12-12_123205Z_fast-anything-vendor_74b5306/RUN.md) |
| 2026-12-12 12:29:32 | runtime-nfl5 | `94dcd67` | pass | [NFL-5 extra folders and HF hub cache listing](runs/2026-12-12_122932Z_runtime-nfl5_94dcd67/RUN.md) |
| 2026-12-12 12:28:15 | fast-anything-vendor | `102b0e5` | fail | [NTI-39: vendored fast-anything builds and its own tests run](runs/2026-12-12_122815Z_fast-anything-vendor_102b0e5/RUN.md) |
| 2026-12-12 12:26:45 | fourth-mode-caps | `8ba8583` | pass | [fourth-mode-caps](runs/2026-12-12_122645Z_fourth-mode-caps_8ba8583/RUN.md) |
| 2026-12-12 12:26:45 | fourth-mode-caps | `0893dd8` | pass | [Fourth mode Domains I-II: PCIe valve, placement map, waterfall topic, LAN swarm](runs/2026-12-12_122645Z_fourth-mode-caps_0893dd8/RUN.md) |
| 2026-12-12 12:26:44 | drive-safeguards | `b5926e8` | pass | [DRV-14 GPU source, DIAG-2 GPU power, DRV-9 reclaimable RAM fix](runs/2026-12-12_122644Z_drive-safeguards_b5926e8/RUN.md) |
| 2026-12-12 12:24:46 | fourth-mode-caps | `e3f10ef` | pass | [XIV quality 20 Merkle ETag on every grid endpoint (runtime + proxy layer suites)](runs/2026-12-12_122446Z_fourth-mode-caps_e3f10ef/RUN.md) |
| 2026-12-12 12:19:07 | desktop-artex | `77f42fc` | pass | [ARTEX desktop panel (ARX-10): shell parity after adding artex proxy actions](runs/2026-12-12_121907Z_desktop-artex_77f42fc/RUN.md) |
| 2026-12-12 12:18:08 | embodb | `d964cf8` | partial | [EMB-PC-11 vault and file journal on Windows](runs/2026-12-12_121808Z_embodb_d964cf8/RUN.md) |
| 2026-12-12 12:18:02 | catdb | `ceede49` | pass | [LRN re-check on main before resolve (after runtime build fix ceede49): catdb, proxy lessons, lessons swarm lab](runs/2026-12-12_121802Z_catdb_ceede49/RUN.md) |
| 2026-12-12 12:14:11 | catdb | `b9fe105` | fail | [LRN re-check on main before resolve: catdb, proxy lessons, lessons swarm lab](runs/2026-12-12_121411Z_catdb_b9fe105/RUN.md) |
| 2026-12-12 12:12:56 | nti-link-check | `ddef509` | pass | [NTI-0: all GitHub repos in the owner's tool list exist](runs/2026-12-12_121256Z_nti-link-check_ddef509/RUN.md) |
| 2026-12-12 12:12:47 | embodb-study | `673435f` | pass | [EMB-18b journal bench: 300 scripted organise/edit/settings actions x 3 seeds, undo, conflict run](runs/2026-12-12_121247Z_embodb-study_673435f/RUN.md) |
| 2026-12-12 12:12:06 | embodb | `673435f` | pass | [nexus-embodb full suite after EMB-18b file journal + saga_record approval fix](runs/2026-12-12_121206Z_embodb_673435f/RUN.md) |
| 2026-12-11 21:16:43 | runtime | `6457b11` | pass | [runtime](runs/2026-12-11_211643Z_runtime_6457b11/RUN.md) |
| 2026-12-11 10:44:35 | runtime | `ec3811b` | pass | [runtime](runs/2026-12-11_104435Z_runtime_ec3811b/RUN.md) |
| 2026-12-11 10:14:39 | runtime | `5005d38` | pass | [runtime](runs/2026-12-11_101439Z_runtime_5005d38/RUN.md) |
| 2026-12-11 10:12:35 | runtime | `5005d38` | invalid | [INVALID (bad command invocation (cargo test args); not a real test result): runtime](runs/2026-12-11_101235Z_runtime_5005d38/RUN.md) |
| 2026-12-11 09:40:58 | runtime | `f36b4e5` | pass | [MDC-7 GPU parity (wgpu 30) - prepared Q8 matvec on real adapter (owner-authorized)](runs/2026-12-11_094058Z_runtime_f36b4e5/RUN.md) |
| 2026-12-11 08:34:58 | runtime | `6b880db` | pass | [MDC-9 GET /v1/nexus/gpu/placement advisory endpoint](runs/2026-12-11_083458Z_runtime_6b880db/RUN.md) |
| 2026-12-11 08:15:29 | runtime | `4126a97` | pass | [MDC-9 server inspect exposes placement_routing advisory report](runs/2026-12-11_081529Z_runtime_4126a97/RUN.md) |
| 2026-12-11 08:06:28 | runtime | `a77377c` | pass | [MDC-9 advisory execution wiring: full lib suite re-run after commit](runs/2026-12-11_080628Z_runtime_a77377c/RUN.md) |
| 2026-12-11 07:59:06 | runtime | `01bf96c` | pass | [MDC-9 advisory execution wiring: PlacementRoutingReport + engine/CLI accessors](runs/2026-12-11_075906Z_runtime_01bf96c/RUN.md) |
| 2026-12-11 06:49:11 | runtime | `bd1771b` | pass | [MDC-9 helper follow-up: MoE expert-heat + replica placement, 19 placement tests pass](runs/2026-12-11_064911Z_runtime_bd1771b/RUN.md) |
| 2026-12-11 06:17:47 | runtime | `e5b6b5b` | pass | [MDC-9: MoE expert-heat placement helper (planning-only)](runs/2026-12-11_061747Z_runtime_e5b6b5b/RUN.md) |
| 2026-12-11 06:04:35 | runtime | `3d07f08` | pass | [MDC-9 follow-up: enumerate all WGPU adapters for placement; mark non-hardware ineligible](runs/2026-12-11_060435Z_runtime_3d07f08/RUN.md) |
| 2026-12-11 05:49:07 | runtime | `0fdc9ca` | pass | [MDC-9 wiring: TierPlan carries the N-device placement plan](runs/2026-12-11_054907Z_runtime_0fdc9ca/RUN.md) |
| 2026-12-11 05:17:41 | runtime | `77acc30` | pass | [MDC-7 GPU parity (RX 7900 XT, Vulkan) - prepared Q8 matvec](runs/2026-12-11_051741Z_runtime_77acc30/RUN.md) |
| 2026-12-11 04:54:35 | runtime | `07b1965` | pass | [MDC-9 placement planner (N devices, pure planning, no GPU)](runs/2026-12-11_045435Z_runtime_07b1965/RUN.md) |
| 2026-12-11 04:31:47 | runtime | `a8248ac` | pass | [MDC-7 wgpu 0.20 -> 30 API migration (nexus-ternary-kernels + nexus-runtime)](runs/2026-12-11_043147Z_runtime_a8248ac/RUN.md) |
| 2026-12-11 03:38:02 | runtime | `a7ce4ed` | pass | [MDC-6 device inventory: read-only listing + route tests](runs/2026-12-11_033802Z_runtime_a7ce4ed/RUN.md) |
| 2026-12-11 03:05:30 | runtime | `83f5e6f` | pass | [MDC-4 compute backend: cpu-only parity suite tests](runs/2026-12-11_030530Z_runtime_83f5e6f/RUN.md) |
| 2026-12-10 23:22:18 | runtime | `83ce968` | pass | [SWP-R10 evidence gate: bare-contradiction fix + two-hop bench (no outcome change)](runs/2026-12-10_232218Z_runtime_83ce968/RUN.md) |
| 2026-12-10 02:13:39 | unx-sec03-child-hardening | `b253fe1` | pass | [unx-sec03-child-hardening](runs/2026-12-10_021339Z_unx-sec03-child-hardening_b253fe1/RUN.md) |
| 2026-12-09 20:58:40 | emb-part2 | `dd4a5f1` | pass | [EMB-18..34 Part 2 faculties, MCP and runtime HTTP tests](runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) |
| 2026-12-09 20:56:45 | emb-part2 | `dd4a5f1` | fail | [EMB-18..34 Part 2 faculties, MCP and runtime HTTP tests](runs/2026-12-09_205645Z_emb-part2_dd4a5f1/RUN.md) |
| 2026-12-09 20:43:29 | emb-part2-studies | `dd4a5f1` | pass | [EMB-21,24,27,28,30,31,33 Part 2 pre-build studies](runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md) |
| 2026-12-09 20:34:53 | lrn9b-lessons-swarm | `25e7a17` | pass | [LRN-9b share.lessons swarm and egress guard tests](runs/2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17/RUN.md) |
| 2026-12-09 10:54:49 | dbrt-architecture | `bc70582` | pass | [DBA-1..8,11 DBRT architecture tests (catdb, ollama, snapshot HTTP)](runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| 2026-12-09 10:50:53 | dba12-server-study | `bc70582` | pass | [DBA-12 server runtime study](runs/2026-12-09_105053Z_dba12-server-study_bc70582/RUN.md) |
| 2026-12-09 10:44:46 | dba3-rust-hot-path | `bc70582` | pass | [DBA-3 Rust hot-path benchmark](runs/2026-12-09_104446Z_dba3-rust-hot-path_bc70582/RUN.md) |
| 2026-12-09 08:37:12 | embodb | `5821669` | pass | [nexus-embodb full suite after EMB-17 fact vault](runs/2026-12-09_083712Z_embodb_5821669/RUN.md) |
| 2026-12-09 08:35:36 | embodb-study | `5821669` | pass | [EMB-17 fact vault study: blind form filling with Qwen2.5-Coder-1.5B Q4_K_M (nexus-runtime serve)](runs/2026-12-09_083536Z_embodb-study_5821669/RUN.md) |
| 2026-12-09 07:25:48 | embodb | `d25dbf1` | pass | [EMB-PC-3 re-check on Windows PC after line-ending and backslash fixes](runs/2026-12-09_072548Z_embodb_d25dbf1/RUN.md) |
| 2026-12-09 07:25:48 | embodb | `cc7a909` | partial | [EMB-PC-3 on Windows PC: agent edits a real repo via nexus-embodb MCP (first pass)](runs/2026-12-09_072548Z_embodb_cc7a909/RUN.md) |
| 2026-12-09 07:21:48 | embodb | `4dd63b6` | pass | [Code graph Windows fixes from EMB-PC-3 (line endings, backslash paths)](runs/2026-12-09_072148Z_embodb_4dd63b6/RUN.md) |
| 2026-12-09 07:19:55 | embodb-study | `cc7a909` | pass | [EMB-9 blackboard + EMB-12 cliche study (Qwen2.5-Coder 1.5B, native runtime)](runs/2026-12-09_071955Z_embodb-study_cc7a909/RUN.md) |
| 2026-12-09 07:16:48 | pc-pass-fixes | `ec74876` | pass | [pc-pass-fixes](runs/2026-12-09_071648Z_pc-pass-fixes_ec74876/RUN.md) |
| 2026-12-09 07:13:55 | drive-safeguards | `565e6d2` | fail | [PC-DRV-5 hot expert copies and PC-DRV-6 ordered reader on the 671B .nexus](runs/2026-12-09_071355Z_drive-safeguards_565e6d2/RUN.md) |
| 2026-12-09 06:55:00 | runtime | `565e6d2` | partial | [Single PC pass: Windows-fix reruns + SL-PC-1, EMB-PC-0, PC-MRG-2 on main 565e6d28](runs/2026-12-09_065500Z_runtime_565e6d2/RUN.md) |
| 2026-12-09 06:54:03 | drive-safeguards | `565e6d2` | pass | [DRV-13 report shows the throttle values in force (not raw 0 = default)](runs/2026-12-09_065403Z_drive-safeguards_565e6d2/RUN.md) |
| 2026-12-09 06:52:58 | catdb-sitelearn | `766514c` | pass | [Bundle signing key permissions on Windows PC (catdb, sitelearn)](runs/2026-12-09_065258Z_catdb-sitelearn_766514c/RUN.md) |
| 2026-12-09 06:50:53 | fourth-mode-caps | `b70368a` | pass | [fourth-mode-caps](runs/2026-12-09_065053Z_fourth-mode-caps_b70368a/RUN.md) |
| 2026-12-09 06:42:38 | fourth-mode-caps | `108d5e6` | pass | [Domain XIV batch 9 mutual Ed25519](runs/2026-12-09_064238Z_fourth-mode-caps_108d5e6/RUN.md) |
| 2026-12-09 06:40:02 | catdb-sitelearn | `45cb7f0` | pass | [Bundle signing key permissions (catdb lessons, sitelearn) cloud](runs/2026-12-09_064002Z_catdb-sitelearn_45cb7f0/RUN.md) |
| 2026-12-09 06:36:47 | embodb | `3ccb02b` | pass | [Embodied databases on Windows PC, key folder lock + foreign-key refusal check](runs/2026-12-09_063647Z_embodb_3ccb02b/RUN.md) |
| 2026-12-09 06:36:11 | fourth-mode-caps | `6ac3d12` | pass | [Domain XIV batch 8 error envelope](runs/2026-12-09_063611Z_fourth-mode-caps_6ac3d12/RUN.md) |
| 2026-12-09 06:33:40 | embodb | `7ce0c49` | pass | [Embodied databases on Windows PC, rerun after key ACL + lab port fixes](runs/2026-12-09_063340Z_embodb_7ce0c49/RUN.md) |
| 2026-12-09 06:29:23 | fourth-mode-caps | `126076e` | pass | [Domain XIV batch 7 proxy layer grid](runs/2026-12-09_062923Z_fourth-mode-caps_126076e/RUN.md) |
| 2026-12-09 06:27:29 | embodb | `8dbb9e1` | partial | [Embodied databases on Windows PC (EMB-14/15 + code bench), first pass](runs/2026-12-09_062729Z_embodb_8dbb9e1/RUN.md) |
| 2026-12-09 06:23:38 | embodb | `6a6c03d` | pass | [EMB-16 scanner fixes + Windows key ACL + lab port probe (cloud)](runs/2026-12-09_062338Z_embodb_6a6c03d/RUN.md) |
| 2026-12-09 06:22:20 | fourth-mode-caps | `849276a` | pass | [Domain XIV batch 6 proxy layer grid](runs/2026-12-09_062220Z_fourth-mode-caps_849276a/RUN.md) |
| 2026-12-09 06:15:24 | fourth-mode-caps | `53e6aef` | pass | [Domain XIV batch 5 layer grid](runs/2026-12-09_061524Z_fourth-mode-caps_53e6aef/RUN.md) |
| 2026-12-09 06:09:33 | fourth-mode-caps | `f682c46` | pass | [Domain XIV batch 4 layer grid](runs/2026-12-09_060933Z_fourth-mode-caps_f682c46/RUN.md) |
| 2026-12-09 05:51:57 | embodb | `84f5e61` | pass | [runtime embodb routes + two-node swarm lab (EMB-15) + site-learning swarm lab regression](runs/2026-12-09_055157Z_embodb_84f5e61/RUN.md) |
| 2026-12-09 05:51:14 | embodb | `84f5e61` | pass | [nexus-embodb + nexus-swarm suites after EMB-14/15 (packs, peer tracking, share.skills topic)](runs/2026-12-09_055114Z_embodb_84f5e61/RUN.md) |
| 2026-12-09 05:35:36 | embodb | `8935e07` | pass | [nexus-embodb tests incl. signed packs (EMB-14)](runs/2026-12-09_053536Z_embodb_8935e07/RUN.md) |
| 2026-12-09 05:29:26 | claude-rust | `cabaf4e` | pass | [claude-rust-core tests incl. embodb bridge parity (EMB-13b)](runs/2026-12-09_052926Z_claude-rust_cabaf4e/RUN.md) |
| 2026-12-09 05:29:11 | claude-ui | `cabaf4e` | pass | [claude-ui tests incl. Embodied memory card helpers and bridge rules (EMB-13b)](runs/2026-12-09_052911Z_claude-ui_cabaf4e/RUN.md) |
| 2026-12-09 05:20:18 | embodb | `5489503` | pass | [EMB-13 runtime embodb routes over HTTP + full nexus-embodb suite](runs/2026-12-09_052018Z_embodb_5489503/RUN.md) |
| 2026-12-09 04:59:29 | embodb | `9945885` | pass | [nexus-embodb full suite after EMB-4b MCP tools (competence, trails, vox_check)](runs/2026-12-09_045929Z_embodb_9945885/RUN.md) |
| 2026-12-09 04:56:58 | embodb | `1afa883` | pass | [nexus-embodb EMB-1..11: atlas, ledger, code graph, MCP, skills, voice, episodes, sounds, competence, trails](runs/2026-12-09_045658Z_embodb_1afa883/RUN.md) |
| 2026-12-09 04:45:15 | embodb | `2a887d0` | pass | [nexus-embodb EMB-1..4 re-run after ledger cycle fix (atlas, ledger, code graph, MCP, benchmarks)](runs/2026-12-09_044515Z_embodb_2a887d0/RUN.md) |
| 2026-12-09 04:44:16 | embodb | `f4ec6d8` | fail | [nexus-embodb EMB-1..4: atlas, ledger, code graph, MCP (incl. simulated-app and own-crates benchmarks)](runs/2026-12-09_044416Z_embodb_f4ec6d8/RUN.md) |
| 2026-12-09 04:44:04 | catdb | `e7bf6fc` | pass | [Experience memory LRN-5/8/9/10 + regression of LRN-0..11](runs/2026-12-09_044404Z_catdb_e7bf6fc/RUN.md) |
| 2026-12-09 04:35:19 | catdb | `d13b2c3` | pass | [LRN-4 on the real HistoryTest archive: lessons from 1,900+ runs](runs/2026-12-09_043519Z_catdb_d13b2c3/RUN.md) |
| 2026-12-09 04:32:37 | catdb | `d13b2c3` | pass | [LRN-3/4/6/11: lessons + HistoryTest import + families + explain/time travel/views (nexus-catdb) and proxy Failure Memory](runs/2026-12-09_043237Z_catdb_d13b2c3/RUN.md) |
| 2026-12-09 04:13:49 | catdb | `ee6d939` | pass | [LRN-1/LRN-2 experience memory + MCP tools, with catdb and .dbrt regression](runs/2026-12-09_041349Z_catdb_ee6d939/RUN.md) |
| 2026-12-08 22:53:52 | sitelearn | `8b539a4` | pass | [SL-9 .dbrt parity: Rust exporter vs arena Python builder and Runtime](runs/2026-12-08_225352Z_sitelearn_8b539a4/RUN.md) |
| 2026-12-08 22:53:08 | sitelearn | `8b539a4` | pass | [Runtime HTTP + two-node swarm lab for site learning (SL-7b, SL-9 op)](runs/2026-12-08_225308Z_sitelearn_8b539a4/RUN.md) |
| 2026-12-08 22:51:40 | sitelearn | `8b539a4` | pass | [SL-7b/SL-2/SL-9 Rust tests: nexus-catdb, nexus-sitelearn, nexus-swarm](runs/2026-12-08_225140Z_sitelearn_8b539a4/RUN.md) |
| 2026-12-08 22:29:41 | sitelearn | `f3f1bdb` | pass | [Runtime sitelearn HTTP test incl. settings merge route and stats op](runs/2026-12-08_222941Z_sitelearn_f3f1bdb/RUN.md) |
| 2026-12-08 22:29:13 | claude-rust | `f3f1bdb` | pass | [claude-rust-core tests + parity after adding site-learning actions](runs/2026-12-08_222913Z_claude-rust_f3f1bdb/RUN.md) |
| 2026-12-08 22:28:58 | claude-ui | `f3f1bdb` | pass | [claude-ui tests incl. Learned sites helpers and bridge rules](runs/2026-12-08_222858Z_claude-ui_f3f1bdb/RUN.md) |
| 2026-12-08 22:15:52 | sitelearn | `29e1ac8` | pass | [Site learning batch 2: runtime HTTP routes (changes, suggest, export/import between two runtimes)](runs/2026-12-08_221552Z_sitelearn_29e1ac8/RUN.md) |
| 2026-12-08 22:15:13 | sitelearn | `29e1ac8` | pass | [Site learning batch 2: crate unit + e2e tests (sitemaps, passages, changes, quota, bundles, intent)](runs/2026-12-08_221513Z_sitelearn_29e1ac8/RUN.md) |
| 2026-12-08 21:53:19 | sitelearn | `9649fba` | pass | [Live site learning of a public docs site (4 pages) through the egress proxy](runs/2026-12-08_215319Z_sitelearn_9649fba/RUN.md) |
| 2026-12-08 21:52:09 | sitelearn | `9649fba` | pass | [nexus-runtime site learning routes + catdb regression](runs/2026-12-08_215209Z_sitelearn_9649fba/RUN.md) |
| 2026-12-08 21:51:43 | sitelearn | `9649fba` | pass | [nexus-sitelearn unit + end-to-end tests (local test site)](runs/2026-12-08_215143Z_sitelearn_9649fba/RUN.md) |
| 2026-12-08 20:46:20 | tool-share | `f4441f6` | pass | [Desktop gateway e2e incl. Phase 10 tool share on a real P2P-AI gateway](runs/2026-12-08_204620Z_tool-share_f4441f6/RUN.md) |
| 2026-12-08 20:45:06 | tool-share | `f4441f6` | pass | [Phase 10 desktop: claude-ui suite + core/parity](runs/2026-12-08_204506Z_tool-share_f4441f6/RUN.md) |
| 2026-12-08 20:43:05 | tool-share | `f4441f6` | pass | [Phase 10 tool-share connector: runtime unit + flow tests](runs/2026-12-08_204305Z_tool-share_f4441f6/RUN.md) |
| 2026-12-08 20:22:55 | runtime-mirage | `33249fe` | pass | [Mirage CQ 2-bit codec: native re-quantisation vs released mirage.cact](runs/2026-12-08_202255Z_runtime-mirage_33249fe/RUN.md) |
| 2026-12-08 20:22:37 | runtime-mirage | `33249fe` | partial | [Mirage native Rust vs official Cactus engine (detection + OCR) on 3 pictures](runs/2026-12-08_202237Z_runtime-mirage_33249fe/RUN.md) |
| 2026-12-08 20:17:44 | runtime-mirage | `33249fe` | pass | [Mirage native modules: unit tests (vision_mirage, _cq, _official)](runs/2026-12-08_201744Z_runtime-mirage_33249fe/RUN.md) |
| 2026-12-08 20:00:03 | claude-ui | `38f5c1a` | pass | [claude-ui full suite after Phase D isolation readout](runs/2026-12-08_200003Z_claude-ui_38f5c1a/RUN.md) |
| 2026-12-08 19:53:59 | p2p-latent | `e6bf279` | pass | [C1 latent thought packets over P2PG mutual TLS](runs/2026-12-08_195359Z_p2p-latent_e6bf279/RUN.md) |
| 2026-12-08 19:52:07 | runtime-rcr-bench | `33249fe` | pass | [RCR-11 shared U-Net pass and RCR-12 batched Whisper (serial rerun)](runs/2026-12-08_195207Z_runtime-rcr-bench_33249fe/RUN.md) |
| 2026-12-08 19:43:50 | p2p-gateway-admin | `4c6aaac` | pass | [desktop gateway admin end to end with real P2P-AI gateway and node](runs/2026-12-08_194350Z_p2p-gateway-admin_4c6aaac/RUN.md) |
| 2026-12-08 19:43:45 | p2p-gateway-admin | `4c6aaac` | pass | [nexus-p2p-core verify + tests after sync from P2P-AI 7fe9c038](runs/2026-12-08_194345Z_p2p-gateway-admin_4c6aaac/RUN.md) |
| 2026-12-08 19:43:23 | runtime-rcr-bench | `33249fe` | invalid | [INVALID (The two timing tests ran at the same time (default test threads), so each measured the other's CPU load too; rerun with --test-threads=1.): RCR-11 shared U-Net pass and RCR-12 batched Whisper](runs/2026-12-08_194323Z_runtime-rcr-bench_33249fe/RUN.md) |
| 2026-12-08 19:42:33 | p2p-gateway-admin | `4c6aaac` | pass | [claude-rust-core tests incl. parity fixtures after nine new p2pGateway actions](runs/2026-12-08_194233Z_p2p-gateway-admin_4c6aaac/RUN.md) |
| 2026-12-08 19:42:25 | p2p-gateway-admin | `4c6aaac` | pass | [claude-ui gateway admin + share compute tests](runs/2026-12-08_194225Z_p2p-gateway-admin_4c6aaac/RUN.md) |
| 2026-12-08 19:42:05 | p2p-gateway-admin | `4c6aaac` | pass | [runtime p2p node routes + live supervisor test](runs/2026-12-08_194205Z_p2p-gateway-admin_4c6aaac/RUN.md) |
| 2026-12-08 19:39:28 | p2p-gateway-admin | `4c6aaac` | pass | [runtime p2p gateway admin + node setup lib tests incl. real Go node config check](runs/2026-12-08_193928Z_p2p-gateway-admin_4c6aaac/RUN.md) |
| 2026-12-08 19:34:37 | runtime-mpx-real | `33249fe` | pass | [MPX-3 context update on a larger model (Gemma 4 E2B)](runs/2026-12-08_193437Z_runtime-mpx-real_33249fe/RUN.md) |
| 2026-12-08 19:33:14 | ollama-prequant | `1836da1` | pass | [NFL-4 regression: nexus-ollama lib + compiler integration](runs/2026-12-08_193314Z_ollama-prequant_1836da1/RUN.md) |
| 2026-12-08 19:31:12 | runtime-prequant | `1836da1` | pass | [NFL-4 pre-quantised checkpoints chat natively](runs/2026-12-08_193112Z_runtime-prequant_1836da1/RUN.md) |
| 2026-12-08 19:30:39 | runtime-prequant | `1836da1` | pass | [NFL-4 real layer check vs BF16 originals](runs/2026-12-08_193039Z_runtime-prequant_1836da1/RUN.md) |
| 2026-12-08 19:30:18 | ollama-prequant | `1836da1` | pass | [NFL-4 pre-quantised safetensors decoders (unit)](runs/2026-12-08_193018Z_ollama-prequant_1836da1/RUN.md) |
| 2026-12-08 19:10:45 | runtime-kquant-native | `3af4e13` | pass | [runtime-kquant-native](runs/2026-12-08_191045Z_runtime-kquant-native_3af4e13/RUN.md) |
| 2026-12-08 19:10:41 | kernels-kquant | `3af4e13` | pass | [kernels-kquant](runs/2026-12-08_191041Z_kernels-kquant_3af4e13/RUN.md) |
| 2026-12-08 19:00:06 | claude-ui | `7d1467a` | pass | [claude-ui full suite after endpoints traversal test fix](runs/2026-12-08_190006Z_claude-ui_7d1467a/RUN.md) |
| 2026-12-08 19:00:00 | drive-safeguards | `8883a36` | fail | [PC-DRV-16 + DRV-10 re-hash: 671B slice-run 3 sweeps, 4 workers](runs/2026-12-08_190000Z_drive-safeguards_8883a36/RUN.md) |
| 2026-12-08 12:33:41 | nxllm-n9-measured-tune | `76c9f24` | pass | [NXLLM N9 exit gate: measured tune trials on Qwen3-0.6B (run 2, deterministic tie rule)](runs/2026-12-08_123341Z_nxllm-n9-measured-tune_76c9f24/RUN.md) |
| 2026-12-08 12:25:09 | nxllm-n9-measured-tune | `1fbf62f` | partial | [NXLLM N9 measured tune trials on Qwen3-0.6B (run 1: tie-break unstable)](runs/2026-12-08_122509Z_nxllm-n9-measured-tune_1fbf62f/RUN.md) |
| 2026-12-08 11:45:00 | nxllm-n4-graph-swarm | `38c4ad2` | pass | [NXLLM N4: graph editor router/cluster/peer nodes drive the swarm split](runs/2026-12-08_114500Z_nxllm-n4-graph-swarm_38c4ad2/RUN.md) |
| 2026-12-08 11:20:00 | nxllm-n4-proxy-swarm | `85867d8` | pass | [NXLLM N4 exit gate: 2-node swarm split served through nexus-proxy](runs/2026-12-08_112000Z_nxllm-n4-proxy-swarm_85867d8/RUN.md) |
| 2026-12-08 11:05:02 | nxllm-n5-studies | `1fe26f0` | pass | [NXLLM N5: dense->MoE clustering and attention->SSM distillation on SmolLM2-135M (+5% ppl budget)](runs/2026-12-08_110502Z_nxllm-n5-studies_1fe26f0/RUN.md) |
| 2026-12-08 11:00:00 | nxm-v21-reader | `fa2ceb9` | pass | [.nxm v2 reader: v2.1 composites with absent legacy segments open again (PC-pass report)](runs/2026-12-08_110000Z_nxm-v21-reader_fa2ceb9/RUN.md) |
| 2026-12-08 10:57:03 | fourth-mode-caps | `89b36ce` | pass | [Domain XIV batch 3 layer grid](runs/2026-12-08_105703Z_fourth-mode-caps_89b36ce/RUN.md) |
| 2026-12-08 10:52:01 | runtime-nns-elastic-671b | `8883a36` | pass | [NNS 7.20: 671B .nexus sidecar, verify, elastic off / budget 8 / cold start](runs/2026-12-08_105201Z_runtime-nns-elastic-671b_8883a36/RUN.md) |
| 2026-12-08 10:45:00 | gpu | `8883a36` | pass | [FM-PC-XI-4: CAP-436 GPU Q8 probe on RX 7900 XT (Vulkan)](runs/2026-12-08_104500Z_gpu_8883a36/RUN.md) |
| 2026-12-08 10:35:49 | unx-qa09-mechanism-studies | `f3d4b45` | pass | [QA-09 studies for the eight M cells of the mechanism matrix](runs/2026-12-08_103549Z_unx-qa09-mechanism-studies_f3d4b45/RUN.md) |
| 2026-12-08 10:35:00 | unx-det03-fixtures | `03f9700` | pass | [DET-03 real-file fixtures for vocoder + audio codec; nexus-detect tests and verifiers](runs/2026-12-08_103500Z_unx-det03-fixtures_03f9700/RUN.md) |
| 2026-12-08 10:30:00 | runtime | `8883a36` | partial | [Single PC pass batch 2: swarm, P2P, latency and full runtime release tests on Windows](runs/2026-12-08_103000Z_runtime_8883a36/RUN.md) |
| 2026-12-08 10:29:52 | unx-qa11-recipe-repeat | `dfab7d1` | pass | [QA-11 recipe reproducibility through the production jobs on SmolLM2-135M](runs/2026-12-08_102952Z_unx-qa11-recipe-repeat_dfab7d1/RUN.md) |
| 2026-12-08 10:13:56 | unx-run09-lora-reference | `2d35387` | pass | [RUN-09 LoRA reference re-run on patched diffusers 0.38.0](runs/2026-12-08_101356Z_unx-run09-lora-reference_2d35387/RUN.md) |
| 2026-12-08 10:06:00 | fourth-mode | `8883a36` | partial | [Single PC pass batch 1: fourth mode CPU tests on Windows](runs/2026-12-08_100600Z_fourth-mode_8883a36/RUN.md) |
| 2026-12-08 10:01:21 | proxy | `49fe7b4` | pass | [ARTEX arm's-length adapter e2e socket test (ARX-7)](runs/2026-12-08_100121Z_proxy_49fe7b4/RUN.md) |
| 2026-12-08 09:50:52 | unx-run09-lora-live | `2d35387` | pass | [RUN-09 LoRA adapters on the image route + measured CLIP quality score](runs/2026-12-08_095052Z_unx-run09-lora-live_2d35387/RUN.md) |
| 2026-12-08 09:50:23 | fourth-mode-caps | `0bd1dfa` | pass | [Domain XIV batch 2b: layer tests with streaming exclusions and profile rows](runs/2026-12-08_095023Z_fourth-mode-caps_0bd1dfa/RUN.md) |
| 2026-12-08 09:47:00 | unx-run09-unit | `2d35387` | pass | [RUN-09 image unit tests (lora, produce, instruct, backend, sd)](runs/2026-12-08_094700Z_unx-run09-unit_2d35387/RUN.md) |
| 2026-12-08 09:46:21 | fourth-mode-caps | `110ad5f` | pass | [Domain XIV batch 2: quality columns over 59 endpoints (targeted)](runs/2026-12-08_094621Z_fourth-mode-caps_110ad5f/RUN.md) |
| 2026-12-08 09:45:32 | fourth-mode-caps | `051b14b` | pass | [Domain XIV batch 2: quality columns over 59 endpoints (targeted)](runs/2026-12-08_094532Z_fourth-mode-caps_051b14b/RUN.md) |
| 2026-12-08 09:42:57 | mcp-nx-routes | `b6fea94` | pass | [MCP-NX tool listing + execute approval routes](runs/2026-12-08_094257Z_mcp-nx-routes_b6fea94/RUN.md) |
| 2026-12-08 09:37:31 | fourth-mode-caps | `2a5f18a` | pass | [CAP-435 ring IPC (proxy, runtime, Node gateway) rerun](runs/2026-12-08_093731Z_fourth-mode-caps_2a5f18a/RUN.md) |
| 2026-12-08 09:31:30 | fourth-mode-caps | `604d772` | pass | [CAP-435 ring IPC (proxy, runtime, Node gateway)](runs/2026-12-08_093130Z_fourth-mode-caps_604d772/RUN.md) |
| 2026-12-08 09:28:35 | unx-run09-lora-reference | `5599e20` | pass | [RUN-09 native LoRA merge vs diffusers+peft, same noise](runs/2026-12-08_092835Z_unx-run09-lora-reference_5599e20/RUN.md) |
| 2026-12-08 09:25:06 | fourth-mode-caps | `590bc9c` | pass | [Domain XIV: CAP-534/535/536 + quality layer over 39 endpoints (targeted)](runs/2026-12-08_092506Z_fourth-mode-caps_590bc9c/RUN.md) |
| 2026-12-08 09:20:00 | unx-run09-lora-reference | `5599e20` | invalid | [RUN-09 LoRA reference, kohya file in diffusers (harness errors)](runs/2026-12-08_092000Z_unx-run09-lora-reference_5599e20/RUN.md) |
| 2026-12-08 09:15:06 | fourth-mode-caps | `ed10747` | pass | [CAP-255 / CAP-263 federation tests (real DuckDB, Postgres 16, MariaDB 11.4, git)](runs/2026-12-08_091506Z_fourth-mode-caps_ed10747/RUN.md) |
| 2026-12-08 09:14:17 | fourth-mode-caps | `38e209d` | pass | [Domain XI deep grid CAP-11861..12860 (targeted)](runs/2026-12-08_091417Z_fourth-mode-caps_38e209d/RUN.md) |
| 2026-12-08 09:06:45 | unx-run09-instruct-live | `a444fed` | pass | [RUN-09 instruction editing live (5/5)](runs/2026-12-08_090645Z_unx-run09-instruct-live_a444fed/RUN.md) |
| 2026-12-08 09:00:02 | unx-run09-instruct-live | `782d2e9` | partial | [RUN-09 instruction editing live, first run (4/5)](runs/2026-12-08_090002Z_unx-run09-instruct-live_782d2e9/RUN.md) |
| 2026-12-08 08:47:44 | runtime-fitroute | `9af8d86` | pass | [GET /v1/nexus/fit live HTTP test (the earlier run's filter skipped it)](runs/2026-12-08_084744Z_runtime-fitroute_9af8d86/RUN.md) |
| 2026-12-08 08:38:53 | runtime-fitroute | `9af8d86` | pass | [GET /v1/nexus/fit: live HTTP test + fit_facts unit tests (+ real-model smoke in results)](runs/2026-12-08_083853Z_runtime-fitroute_9af8d86/RUN.md) |
| 2026-12-08 08:38:06 | unx-sec08-c2pa-live | `a084491` | pass | [SEC-08 C2PA on real picture, clip and speech + independent verifier (7/7)](runs/2026-12-08_083806Z_unx-sec08-c2pa-live_a084491/RUN.md) |
| 2026-12-08 08:24:08 | unx-sec08-c2pa-unit | `a084491` | pass | [SEC-08 C2PA manifest unit tests (feature c2pa)](runs/2026-12-08_082408Z_unx-sec08-c2pa-unit_a084491/RUN.md) |
| 2026-12-08 08:12:26 | unx-run10-unit | `60e1fd3` | pass | [RUN-10 video generation unit tests](runs/2026-12-08_081226Z_unx-run10-unit_60e1fd3/RUN.md) |
| 2026-12-08 08:11:55 | unx-run10-i2v-reference | `60e1fd3` | pass | [RUN-10 image-to-video vs the diffusers img2img reference](runs/2026-12-08_081155Z_unx-run10-i2v-reference_60e1fd3/RUN.md) |
| 2026-12-08 07:48:06 | develop-native-clickthrough | `e8d6004` | pass | [G-20 Import from the P2P-AI IDE on the Develop project page, run 2](runs/2026-12-08_074806Z_develop-native-clickthrough_e8d6004-2/RUN.md) |
| 2026-12-08 07:48:06 | develop-native-clickthrough | `e8d6004` | fail | [G-20 Import from the P2P-AI IDE on the Develop project page, run 1](runs/2026-12-08_074806Z_develop-native-clickthrough_e8d6004/RUN.md) |
| 2026-12-08 07:48:00 | unx-run10-video-live | `60e1fd3` | partial | [RUN-10 native video live test, final run (11/12)](runs/2026-12-08_074800Z_unx-run10-video-live_60e1fd3/RUN.md) |
| 2026-12-08 07:47:59 | claude-rust | `e8d6004` | pass | [G-20 cross-repo: the IDE's own export_develop output imported with nexus-develop boardImport](runs/2026-12-08_074759Z_claude-rust_e8d6004/RUN.md) |
| 2026-12-08 07:08:59 | fourth-mode-caps | `0e6e76c` | pass | [FM-V evidence: all 39 TEST_FILES incl. IX-X deep grids CAP-9861..11860 (rerun after CAP-545 test fix)](runs/2026-12-08_070859Z_fourth-mode-caps_0e6e76c/RUN.md) |
| 2026-12-08 07:03:20 | unx-run10-video-live | `60e1fd3` | partial | [RUN-10 native video live test, second run (9/12)](runs/2026-12-08_070320Z_unx-run10-video-live_60e1fd3/RUN.md) |
| 2026-12-08 06:51:03 | dbrt-store-bench | `26a9373` | pass | [dbrt store benchmark, 8x corpus](runs/2026-12-08_065103Z_dbrt-store-bench_26a9373-2/RUN.md) |
| 2026-12-08 06:51:03 | dbrt-store-bench | `26a9373` | pass | [dbrt store benchmark, 1x corpus](runs/2026-12-08_065103Z_dbrt-store-bench_26a9373/RUN.md) |
| 2026-12-08 06:45:58 | unx-run10-video-live | `60e1fd3` | invalid | [RUN-10 native video live test, first attempt (aborted)](runs/2026-12-08_064558Z_unx-run10-video-live_60e1fd3/RUN.md) |
| 2026-12-08 06:30:36 | fourth-mode-caps | `8d617c4` | fail | [FM-V evidence: all 39 TEST_FILES incl. IX-X deep grids CAP-9861..11860](runs/2026-12-08_063036Z_fourth-mode-caps_8d617c4/RUN.md) |
| 2026-12-08 06:24:00 | unx-run11-realtime-unit | `c1fa30b` | pass | [UNX-RUN-11 realtime channel unit + HTTP tests](runs/2026-12-08_062400Z_unx-run11-realtime-unit_c1fa30b/RUN.md) |
| 2026-12-08 06:17:58 | unx-run11-realtime-live | `c1fa30b` | pass | [UNX-RUN-11 realtime voice channel live (WebSocket, Whisper-tiny + Qwen2.5 0.5B + VITS)](runs/2026-12-08_061758Z_unx-run11-realtime-live_c1fa30b/RUN.md) |
| 2026-12-08 06:00:31 | fourth-mode-caps | `24c9501` | pass | [Fourth mode CAP evidence: all TEST_FILES (re-run after Domain VIII timing flake)](runs/2026-12-08_060031Z_fourth-mode-caps_24c9501/RUN.md) |
| 2026-12-08 05:58:00 | unx-run14-ocr | `d3751c1` | pass | [UNX-RUN-14 nx:ocr: native TrOCR reads image-only pages](runs/2026-12-08_055800Z_unx-run14-ocr_d3751c1/RUN.md) |
| 2026-12-08 05:42:00 | unx-run17-video | `44d34dc` | pass | [UNX-RUN-17 video frames into a native vision model (SmolVLM)](runs/2026-12-08_054200Z_unx-run17-video_44d34dc/RUN.md) |
| 2026-12-08 05:27:00 | unx-run15-draft | `b2a36f7` | pass | [UNX-RUN-15 draft-model role: engine tests](runs/2026-12-08_052700Z_unx-run15-draft_b2a36f7/RUN.md) |
| 2026-12-08 05:25:00 | unx-run15-draft-live | `b2a36f7` | pass | [UNX-RUN-15 draft model on real Qwen models (live HTTP)](runs/2026-12-08_052500Z_unx-run15-draft-live_b2a36f7/RUN.md) |
| 2026-12-08 05:22:44 | fourth-mode-caps | `7686534` | pass | [Fourth mode CAP evidence: all TEST_FILES (CAP-114 neural firing view)](runs/2026-12-08_052244Z_fourth-mode-caps_7686534/RUN.md) |
| 2026-12-08 05:18:26 | fourth-mode-caps | `9a01d0f` | pass | [Fourth mode Domain XIV endpoints CAP-544/550/552/554/559/560](runs/2026-12-08_051826Z_fourth-mode-caps_9a01d0f/RUN.md) |
| 2026-12-08 05:13:18 | fourth-mode-caps | `24c9501` | fail | [Fourth mode CAP evidence: all TEST_FILES (Domains I-II deep columns 12/13/24)](runs/2026-12-08_051318Z_fourth-mode-caps_24c9501/RUN.md) |
| 2026-12-08 05:11:00 | fourth-mode-caps | `af97520` | pass | [FM-V evidence: every TEST_FILES entry incl. XI 405-440 + XIV 530-533/546/547/549/551/557/558](runs/2026-12-08_051100Z_fourth-mode-caps_af97520/RUN.md) |
| 2026-12-08 05:05:24 | fourth-mode-caps | `6e7b9a4` | pass | [FM-V evidence: Domain VI deep columns 2, 12, 13](runs/2026-12-08_050524Z_fourth-mode-caps_6e7b9a4/RUN.md) |
| 2026-12-08 05:05:00 | unx-run25-arbiter | `736801d` | pass | [UNX-RUN-25 memory arbiter wired into real engine loads](runs/2026-12-08_050500Z_unx-run25-arbiter_736801d/RUN.md) |
| 2026-12-08 05:01:15 | fourth-mode-caps | `723ec82` | pass | [FM-V evidence: all 37 TEST_FILES incl. IX-X CAP-340/358/376/382/396/399 and 114 profile rows](runs/2026-12-08_050115Z_fourth-mode-caps_723ec82/RUN.md) |
| 2026-12-08 05:00:10 | fourth-mode-caps | `a6d9cf4` | fail | [FM-V evidence: every TEST_FILES entry incl. XI 405-440 + XIV 530/546/547/549/551/558](runs/2026-12-08_050010Z_fourth-mode-caps_a6d9cf4/RUN.md) |
| 2026-12-08 04:58:41 | fourth-mode-caps | `0ecf45b` | pass | [FM-V evidence: all TEST_FILES incl. Domain VIII deep grid columns 2/12/13/24](runs/2026-12-08_045841Z_fourth-mode-caps_0ecf45b/RUN.md) |
| 2026-12-08 04:56:00 | vision-clip | `dbe3544` | pass | [Native CLIP image embeddings and zero-shot labels vs transformers](runs/2026-12-08_045600Z_vision-clip_dbe3544/RUN.md) |
| 2026-12-08 04:53:03 | fourth-mode-caps | `7bd2bda` | pass | [FM-V all TEST_FILES incl. Domain VII deep columns 2, 12, 13](runs/2026-12-08_045303Z_fourth-mode-caps_7bd2bda/RUN.md) |
| 2026-12-08 04:52:28 | fourth-mode-caps | `03ca40c` | pass | [Fourth mode CAP evidence: all TEST_FILES (III-V deep grids)](runs/2026-12-08_045228Z_fourth-mode-caps_03ca40c/RUN.md) |
| 2026-12-08 04:47:39 | fourth-mode-caps | `2f00918` | fail | [Fourth mode CAP evidence: Domain XI CAP-405, 409, 412, 415, 416, 422, 425, 427-429, 431-434, 437, 438, 440; Domain XIV C](runs/2026-12-08_044739Z_fourth-mode-caps_2f00918/RUN.md) |
| 2026-12-08 04:45:40 | documents-embed | `0c596b1` | pass | [Documents embedded by the native embedder; re-index job on embedder change](runs/2026-12-08_044540Z_documents-embed_0c596b1/RUN.md) |
| 2026-12-08 04:45:00 | doc07-visible-changes | `f5d52e9` | pass | [Section-6 changes 2 and 7 landed with tests](runs/2026-12-08_044500Z_doc07-visible-changes_f5d52e9/RUN.md) |
| 2026-12-08 04:43:55 | fourth-mode-caps | `6995c35` | pass | [FM-V evidence: every TEST_FILES file + nexus-fm-sys (adds grid B 901..932, CAP-033, deep grids Domains 1-2)](runs/2026-12-08_044355Z_fourth-mode-caps_6995c35/RUN.md) |
| 2026-12-08 04:33:44 | fourth-mode-caps | `891cc3f` | fail | [FM-V evidence: every TEST_FILES file + nexus-fm-sys (adds grid B 901..932, CAP-033, deep grids Domains 1-2)](runs/2026-12-08_043344Z_fourth-mode-caps_891cc3f/RUN.md) |
| 2026-12-08 04:32:06 | fourth-mode-caps | `05ad163` | pass | [Fourth mode CAP contracts: XII-XIII deep rows with io_uring prefetch column](runs/2026-12-08_043206Z_fourth-mode-caps_05ad163/RUN.md) |
| 2026-12-08 04:29:39 | fourth-mode-caps | `be269b4` | pass | [Fourth mode CAP evidence: 31 TEST_FILES (Domain VI deep grid + CAP-215)](runs/2026-12-08_042939Z_fourth-mode-caps_be269b4/RUN.md) |
| 2026-12-08 04:28:39 | licence | `c42d48c` | pass | [Licence registry: MNPL + ADR-056 flags](runs/2026-12-08_042839Z_licence_c42d48c/RUN.md) |
| 2026-12-08 04:22:41 | fourth-mode-caps | `0b8f2c3` | pass | [FM-V all TEST_FILES incl. Domain VII telemetry rows and deep grid](runs/2026-12-08_042241Z_fourth-mode-caps_0b8f2c3/RUN.md) |
| 2026-12-08 04:22:29 | fourth-mode-caps | `b5ce6e6` | pass | [Fourth mode CAP evidence: all TEST_FILES (III-V profile rows)](runs/2026-12-08_042229Z_fourth-mode-caps_b5ce6e6/RUN.md) |
| 2026-12-08 04:21:49 | fourth-mode-caps | `24d8f92` | fail | [Fourth mode CAP contracts: XII-XIII deep rows with io_uring prefetch column](runs/2026-12-08_042149Z_fourth-mode-caps_24d8f92/RUN.md) |
| 2026-12-08 04:21:16 | fourth-mode-caps | `e5d820d` | fail | [FM-V evidence: every TEST_FILES file + nexus-fm-sys (adds grid B 901..932, CAP-033, deep grids Domains 1-2)](runs/2026-12-08_042116Z_fourth-mode-caps_e5d820d/RUN.md) |
| 2026-12-08 04:20:51 | fourth-mode-caps | `863d20f` | fail | [Fourth mode CAP evidence: all 32 TEST_FILES (Domain VI deep grid)](runs/2026-12-08_042051Z_fourth-mode-caps_863d20f/RUN.md) |
| 2026-12-08 04:19:04 | fourth-mode-caps | `60ef24e` | invalid | [INVALID (cap376 real NLI model (nli-minilm2-l6-h768) was not fetched, so the && chain stopped at fourth_mode_ix_x_real and later TEST_FILES never ran. Re-run with the model fetched.): Fourth mode CAP](runs/2026-12-08_041904Z_fourth-mode-caps_60ef24e/RUN.md) |
| 2026-12-08 04:13:03 | fourth-mode-caps | `08782ba` | fail | [FM-V all TEST_FILES incl. Domain VII telemetry rows CAP-1286..1293](runs/2026-12-08_041303Z_fourth-mode-caps_08782ba/RUN.md) |
| 2026-12-08 04:11:56 | fourth-mode-caps | `e5d820d` | fail | [FM-V evidence: every TEST_FILES file + nexus-fm-sys (adds grid B 901..932, CAP-033, deep grids Domains 1-2)](runs/2026-12-08_041156Z_fourth-mode-caps_e5d820d/RUN.md) |
| 2026-12-08 04:09:25 | fourth-mode-caps | `b0796fa` | invalid | [INVALID (fourth_mode_ix_x_real tests need NEXUS_REAL_MODELS (real Qwen pair); env not set so the && chain stopped there and later TEST_FILES never ran. Re-run with the models fetched.): Fourth mode CA](runs/2026-12-08_040925Z_fourth-mode-caps_b0796fa/RUN.md) |
| 2026-12-08 04:07:51 | fourth-mode-caps | `0ec99b4` | invalid | [INVALID (Cargo manifest had a duplicate nexus-store key after a rebase merge; nothing compiled. Re-run follows.): Fourth mode CAP evidence: Domain XI base CAP-429, 432, 434, 438, 440 (all TEST_FILES)](runs/2026-12-08_040751Z_fourth-mode-caps_0ec99b4/RUN.md) |
| 2026-12-08 04:07:26 | fourth-mode-caps | `34f9a78` | fail | [FM-V evidence: Domains IX-X base ids 340/376/382/399 and 114 profile rows, all TEST_FILES](runs/2026-12-08_040726Z_fourth-mode-caps_34f9a78/RUN.md) |
| 2026-12-08 04:03:02 | fourth-mode-caps | `d5dbd19` | pass | [Fourth mode CAP evidence: all 26 TEST_FILES (Domain VI telemetry rows)](runs/2026-12-08_040302Z_fourth-mode-caps_d5dbd19/RUN.md) |
| 2026-12-08 04:03:01 | fourth-mode-caps | `ecc1027` | pass | [Fourth mode CAP contracts: XII-XIII deep-expansion rows](runs/2026-12-08_040301Z_fourth-mode-caps_ecc1027/RUN.md) |
| 2026-12-08 04:00:33 | fourth-mode-caps | `2e15210` | fail | [Fourth mode CAP evidence: Domains III-V core closure (CAP-098..200) over all TEST_FILES](runs/2026-12-08_040033Z_fourth-mode-caps_2e15210/RUN.md) |
| 2026-12-08 03:57:35 | runtime-telemetry-panel | `6002c5e` | pass | [Live telemetry: /recent route, telemetry tail CLI, desktop tab + bridge](runs/2026-12-08_035735Z_runtime-telemetry-panel_6002c5e/RUN.md) |
| 2026-12-08 03:54:39 | fourth-mode-caps | `ad28cf8` | pass | [FM-V evidence: all TEST_FILES incl. Domain VIII deep grid](runs/2026-12-08_035439Z_fourth-mode-caps_ad28cf8/RUN.md) |
| 2026-12-08 03:50:00 | qa05-sd-drift | `db478fd` | pass | [SD 2.1 vs diffusers: drift source found (tanh GELU) and fixed](runs/2026-12-08_035000Z_qa05-sd-drift_db478fd/RUN.md) |
| 2026-12-08 03:44:27 | fourth-mode-caps | `01416fd` | pass | [Fourth mode CAP contracts: XII-XIII extended rows](runs/2026-12-08_034427Z_fourth-mode-caps_01416fd/RUN.md) |
| 2026-12-08 03:44:19 | fourth-mode-caps | `68ba6bb` | pass | [FM-V evidence: all 23 TEST_FILES incl. Domain VII profile rows CAP-1246..1322 (SQLite-NX qualities)](runs/2026-12-08_034419Z_fourth-mode-caps_68ba6bb/RUN.md) |
| 2026-12-08 03:41:40 | fourth-mode-caps | `f97ea93` | pass | [Fourth mode CAP evidence: all 22 TEST_FILES (Domain VI profile rows)](runs/2026-12-08_034140Z_fourth-mode-caps_f97ea93/RUN.md) |
| 2026-12-08 03:41:14 | fourth-mode-caps | `3876bb6` | pass | [Fourth mode CAP evidence: Domain XI topics 4, 6 and 7 (CAP-407 proprioception, CAP-410 dreaming, idle controller rows)](runs/2026-12-08_034114Z_fourth-mode-caps_3876bb6/RUN.md) |
| 2026-12-08 03:38:10 | deep-grid-harness | `14856f8` | pass | [Fourth mode deep-grid harness self-tests (after scanner-safe fixture change)](runs/2026-12-08_033810Z_deep-grid-harness_14856f8/RUN.md) |
| 2026-12-08 03:38:02 | runtime-audio-formats | `0c4433a` | pass | [UNX-RUN-06/API-07 non-WAV uploads and streaming transcription](runs/2026-12-08_033802Z_runtime-audio-formats_0c4433a/RUN.md) |
| 2026-12-08 03:37:45 | deep-grid-harness | `fdee1b9` | pass | [Fourth mode deep-grid harness self-tests](runs/2026-12-08_033745Z_deep-grid-harness_fdee1b9/RUN.md) |
| 2026-12-08 03:36:24 | fourth-mode-caps | `cc7f881` | pass | [FM-V evidence: all TEST_FILES incl. Domain VIII batch 2 + profile rows](runs/2026-12-08_033624Z_fourth-mode-caps_cc7f881/RUN.md) |
| 2026-12-08 03:26:56 | runtime-audio-decode-unit | `8e2dc83` | pass | [UNX-RUN-06/API-07 audio decode unit + route integration tests](runs/2026-12-08_032656Z_runtime-audio-decode-unit_8e2dc83/RUN.md) |
| 2026-12-08 03:23:07 | fourth-mode-caps | `fe21c23` | pass | [Fourth mode CAP evidence: shared telemetry stream, Domain XI telemetry rows](runs/2026-12-08_032307Z_fourth-mode-caps_fe21c23/RUN.md) |
| 2026-12-08 03:22:19 | fourth-mode-caps | `0dc315f` | pass | [Fourth mode CAP contracts: XII-XIII remaining base rows](runs/2026-12-08_032219Z_fourth-mode-caps_0dc315f/RUN.md) |
| 2026-12-08 03:22:01 | fourth-mode-caps | `ae21bff` | pass | [Fourth mode CAP evidence: all TEST_FILES (Domain VI live mesh + remaining mesh ids)](runs/2026-12-08_032201Z_fourth-mode-caps_ae21bff/RUN.md) |
| 2026-12-08 03:21:21 | fourth-mode-caps | `ea74104` | pass | [Fourth mode CAP contracts, all TEST_FILES; adds Domain I-II hardware primitives, remaining core rows, grid A columns/top](runs/2026-12-08_032121Z_fourth-mode-caps_ea74104/RUN.md) |
| 2026-12-08 03:20:43 | runtime-audio-formats | `8e2dc83` | pass | [UNX-RUN-06/API-07 non-WAV speech uploads](runs/2026-12-08_032043Z_runtime-audio-formats_8e2dc83/RUN.md) |
| 2026-12-08 03:19:12 | fourth-mode-caps | `86c869f` | pass | [FM-V evidence: all TEST_FILES incl. Domain VII part 2 (SQLite-NX)](runs/2026-12-08_031912Z_fourth-mode-caps_86c869f/RUN.md) |
| 2026-12-08 03:11:23 | qa03-conformance | `321979b` | pass | [UNX-QA-03 conformance: structured output on OpenAI and Ollama dialects](runs/2026-12-08_031123Z_qa03-conformance_321979b/RUN.md) |
| 2026-12-08 03:10:59 | fourth-mode-caps | `3e0e69a` | pass | [Fourth mode CAP contracts, all 16 TEST_FILES; adds shared tenant isolation and Domain XI tenant rows](runs/2026-12-08_031059Z_fourth-mode-caps_3e0e69a/RUN.md) |
| 2026-12-08 03:04:13 | fourth-mode-caps | `8a78918` | pass | [Fourth mode CAP contracts, all TEST_FILES; adds shared power-budget scaling and Domain XI power rows](runs/2026-12-08_030413Z_fourth-mode-caps_8a78918/RUN.md) |
| 2026-12-08 03:03:51 | qa03-conformance | `f316bce` | pass | [UNX-QA-03 conformance with real structured output](runs/2026-12-08_030351Z_qa03-conformance_f316bce/RUN.md) |
| 2026-12-08 03:00:18 | runtime-json-constraint-unit | `a076a90` | pass | [UNX-RUN-05 response_format: json_constraint + backend_first unit tests](runs/2026-12-08_030018Z_runtime-json-constraint-unit_a076a90/RUN.md) |
| 2026-12-08 02:56:49 | fourth-mode-caps | `3f62ac4` | pass | [Fourth mode CAP contracts, all TEST_FILES; adds shared divergence scoring and Domain XI rows CAP-1626..1629](runs/2026-12-08_025649Z_fourth-mode-caps_3f62ac4/RUN.md) |
| 2026-12-08 01:11:43 | qa03-conformance | `39bae0e` | pass | [UNX-QA-03 conformance: every suite live (chat, FIM, embeddings, TTS, image)](runs/2026-12-08_011143Z_qa03-conformance_39bae0e/RUN.md) |
| 2026-12-07 23:54:53 | fourth-mode-caps | `8c768df` | pass | [Fourth mode CAP contracts, all TEST_FILES; adds CAP-553 repro pack route](runs/2026-12-07_235453Z_fourth-mode-caps_8c768df/RUN.md) |
| 2026-12-07 23:48:38 | fourth-mode-caps | `8bb71d8` | pass | [Fourth mode CAP contracts, all TEST_FILES; adds CAP-555 context pack and CAP-556 raw Airlock ingest routes](runs/2026-12-07_234838Z_fourth-mode-caps_8bb71d8/RUN.md) |
| 2026-12-07 23:46:05 | fourth-mode-caps | `e22ab53` | invalid | [INVALID (Recorded by mistake while a git rebase was stopped on a conflict: the working tree was upstream e22ab532 without this thread's CAP-555/556 commits, so it is not evidence for them.): Fourth mo](runs/2026-12-07_234605Z_fourth-mode-caps_e22ab53/RUN.md) |
| 2026-12-07 23:42:55 | qa04-speech-measure | `b435a91` | fail | [UNX-QA-04 speech measures: LibriSpeech test-clean (2,620) + 100 LJSpeech lines](runs/2026-12-07_234255Z_qa04-speech-measure_b435a91/RUN.md) |
| 2026-12-07 23:42:37 | qa03-conformance | `b435a91` | pass | [UNX-QA-03 conformance with FIM suffix (Qwen2.5-Coder-0.5B for fill-in-middle)](runs/2026-12-07_234237Z_qa03-conformance_b435a91/RUN.md) |
| 2026-12-07 23:39:39 | fourth-mode-caps | `6a3cbb4` | pass | [Fourth mode CAP contracts, all TEST_FILES incl. Domains XII-XIII; adds CAP-430 stagnation escape](runs/2026-12-07_233939Z_fourth-mode-caps_6a3cbb4/RUN.md) |
| 2026-12-07 23:36:57 | fourth-mode-caps | `2d3e64b` | pass | [Fourth mode CAP contracts, all TEST_FILES; adds CAP-430 stagnation escape](runs/2026-12-07_233657Z_fourth-mode-caps_2d3e64b/RUN.md) |
| 2026-12-07 23:34:30 | fourth-mode-caps | `77e891f` | pass | [FM-V evidence after merge: every TEST_FILES file incl. Domains XII-XIII and Domain VIII MCP-NX](runs/2026-12-07_233430Z_fourth-mode-caps_77e891f/RUN.md) |
| 2026-12-07 23:30:21 | fourth-mode-caps | `b106261` | pass | [FM-V evidence: every TEST_FILES contract test incl. Domains XII-XIII base + extended rows](runs/2026-12-07_233021Z_fourth-mode-caps_b106261/RUN.md) |
| 2026-12-07 23:30:00 | fourth-mode-caps | `f2dcc1d` | pass | [Fourth mode CAP contracts, all TEST_FILES incl. Domain VIII MCP-NX and Domain XI profile rows](runs/2026-12-07_233000Z_fourth-mode-caps_f2dcc1d/RUN.md) |
| 2026-12-07 23:29:37 | runtime-shards | `c09846c` | pass | [Decode barrier-wait follow-up: matvec row shards per thread 2/8/16/32 on 4 models](runs/2026-12-07_232937Z_runtime-shards_c09846c/RUN.md) |
| 2026-12-07 23:28:30 | fourth-mode-caps | `33b1fcf` | pass | [Fourth mode CAP contracts incl. Domain XI profile rows](runs/2026-12-07_232830Z_fourth-mode-caps_33b1fcf/RUN.md) |
| 2026-12-07 23:25:58 | fourth-mode-caps | `392836c` | fail | [FM-V evidence: every TEST_FILES contract test incl. Domains XII-XIII base + extended rows](runs/2026-12-07_232558Z_fourth-mode-caps_392836c/RUN.md) |
| 2026-12-07 23:22:42 | fourth-mode-caps | `a39c5cb` | pass | [FM-V contract tests, all TEST_FILES (adds Domain VIII MCP-NX ids)](runs/2026-12-07_232242Z_fourth-mode-caps_a39c5cb/RUN.md) |
| 2026-12-07 23:21:52 | fourth-mode-caps | `ba08e39` | pass | [Fourth mode CAP contracts incl. CAP-411 user interrupt](runs/2026-12-07_232152Z_fourth-mode-caps_ba08e39/RUN.md) |
| 2026-12-07 23:15:48 | runtime-auto | `eb32c5b` | pass | [RTM-16 nexus-fit --auto: unit tests + A/B vs defaults on 3 models](runs/2026-12-07_231548Z_runtime-auto_eb32c5b/RUN.md) |
| 2026-12-07 23:15:21 | fourth-mode-caps | `ed27f62` | pass | [Fourth mode CAP contracts incl. CAP-423 RAM ceiling](runs/2026-12-07_231521Z_fourth-mode-caps_ed27f62/RUN.md) |
| 2026-12-07 23:14:16 | runtime-dbrt-catdb | `896112f` | pass | [After merging main: catdb crate, runtime .dbrt/catdb HTTP tests, desktop shell core + parity](runs/2026-12-07_231416Z_runtime-dbrt-catdb_896112f/RUN.md) |
| 2026-12-07 23:13:23 | fourth-mode-caps | `d721e0b` | pass | [FM-V evidence: all fourth-mode contract files incl. Domains III-V](runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b/RUN.md) |
| 2026-12-07 23:11:42 | docs | `edebc8b` | partial | [Docs tests after the catdb / .dbrt desktop docs](runs/2026-12-07_231142Z_docs_edebc8b/RUN.md) |
| 2026-12-07 23:07:59 | runtime-dbrt-catdb | `b98b2dd` | pass | [Runtime: .dbrt conversion jobs, repack between NEXUS containers, catdb routes and chat hook; existing dbrt and convert-j](runs/2026-12-07_230759Z_runtime-dbrt-catdb_b98b2dd/RUN.md) |
| 2026-12-07 23:07:59 | claude-ui | `b98b2dd` | pass | [Desktop: claude-ui typecheck + tests, i18n check, claude-rust-core tests incl. parity](runs/2026-12-07_230759Z_claude-ui_b98b2dd/RUN.md) |
| 2026-12-07 23:07:47 | catdb | `b98b2dd` | pass | [nexus-catdb crate: routing, context, teach/forget, research cache, hostile input](runs/2026-12-07_230747Z_catdb_b98b2dd/RUN.md) |
| 2026-12-07 23:07:39 | runtime | `c35dfb5` | pass | [LoRA trainer stable sigmoid: Qwen3-0.6B NaN fix](runs/2026-12-07_230739Z_runtime_c35dfb5/RUN.md) |
| 2026-12-07 23:06:06 | runtime-nns-profile | `970bb21` | pass | [NNS-10 decode profile on Qwen2.5 0.5B Q8_0: where fused hot-layer kernels could help](runs/2026-12-07_230606Z_runtime-nns-profile_970bb21/RUN.md) |
| 2026-12-07 23:05:45 | fourth-mode-caps | `dcb6566` | pass | [Fourth mode CAP contracts incl. CAP-421 idle suspension and CAP-424 QoS lanes](runs/2026-12-07_230545Z_fourth-mode-caps_dcb6566/RUN.md) |
| 2026-12-07 22:59:29 | fourth-mode-caps | `9f8b4e7` | pass | [Fourth mode CAP contracts incl. CAP-424 QoS lanes](runs/2026-12-07_225929Z_fourth-mode-caps_9f8b4e7/RUN.md) |
| 2026-12-07 22:53:55 | develop-native-clickthrough | `88a9b50` | invalid | [run 5: all 6 pass, but the model copied usedIn src/kquant.rs from the prompt example](runs/2026-12-07_225355Z_develop-native-clickthrough_88a9b50/RUN.md) |
| 2026-12-07 22:53:49 | develop-native-clickthrough | `88a9b50` | pass | [run 6: all 6 pass; the model suggested ggml, url https://github.com/ggml-org/ggml, usedIn src/main.rs from the finding;](runs/2026-12-07_225349Z_develop-native-clickthrough_88a9b50-2/RUN.md) |
| 2026-12-07 22:53:49 | develop-native-clickthrough | `88a9b50` | fail | [run 4: model read the findings but wrote itemAdd instead of creditAdd](runs/2026-12-07_225349Z_develop-native-clickthrough_88a9b50/RUN.md) |
| 2026-12-07 22:53:49 | claude-rust | `88a9b50` | pass | [DEV-3/DEV-7 unit + real repository credit scan](runs/2026-12-07_225349Z_claude-rust_88a9b50/RUN.md) |
| 2026-12-07 22:53:48 | develop-native-clickthrough | `88a9b50` | fail | [run 3: DEV-3 passes; DEV-7 judged a streaming reply](runs/2026-12-07_225348Z_develop-native-clickthrough_88a9b50-3/RUN.md) |
| 2026-12-07 22:53:48 | develop-native-clickthrough | `88a9b50` | fail | [run 2: Save to folder gave no confirmation; Credits reply 'upstream unreachable'](runs/2026-12-07_225348Z_develop-native-clickthrough_88a9b50-2/RUN.md) |
| 2026-12-07 22:53:48 | develop-native-clickthrough | `88a9b50` | fail | [run 1: harness found no Save to folder, Credits thread used llama3.2](runs/2026-12-07_225348Z_develop-native-clickthrough_88a9b50/RUN.md) |
| 2026-12-07 22:53:46 | runtime-nns-deepcache-real | `50c8359` | fail | [NNS-7 DeepCache inner U-Net feature cache on SD 2.1-base: negative](runs/2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359/RUN.md) |
| 2026-12-07 22:53:36 | runtime-bitdelta | `e30051a` | pass | [RTM-11 BitDelta gate: 1-bit delta of SmolLM2-135M-Instruct over its base, end to end](runs/2026-12-07_225336Z_runtime-bitdelta_e30051a/RUN.md) |
| 2026-12-07 22:49:27 | swarm-fitroute | `c37cad1` | pass | [RTM-19 fit facts in swarm adverts + routing score; whole nexus-swarm suite](runs/2026-12-07_224927Z_swarm-fitroute_c37cad1/RUN.md) |
| 2026-12-07 22:49:27 | fourth-mode-caps | `d732770` | pass | [Fourth mode CAP contracts incl. CAP-436 kernel mount probe](runs/2026-12-07_224927Z_fourth-mode-caps_d732770/RUN.md) |
| 2026-12-07 22:46:15 | p2p-node | `732daff` | pass | [P2P B2 re-run: node setup routes; real P2P-AI Go node (P2P-AI 0016d9bb) accepts the config and runs under the supervisor](runs/2026-12-07_224615Z_p2p-node_732daff/RUN.md) |
| 2026-12-07 22:44:48 | docs-tests | `5b303da` | pass | [Docs tests after merging main](runs/2026-12-07_224448Z_docs-tests_5b303da/RUN.md) |
| 2026-12-07 22:44:17 | runtime-fitfacts | `a53e1e7` | pass | [RTM-2 header-only model facts vs engine on 9 GGUF files](runs/2026-12-07_224417Z_runtime-fitfacts_a53e1e7/RUN.md) |
| 2026-12-07 22:43:38 | runtime-direct-load | `3ba26a2` | pass | [runtime-direct-load](runs/2026-12-07_224338Z_runtime-direct-load_3ba26a2/RUN.md) |
| 2026-12-07 22:42:19 | docs-tests | `37dc0fb` | pass | [Docs tests incl. T2-F20-03 secret scan (after fixes)](runs/2026-12-07_224219Z_docs-tests_37dc0fb/RUN.md) |
| 2026-12-07 22:42:18 | p2p-core | `37dc0fb` | pass | [Tests whose fake PEM strings were split](runs/2026-12-07_224218Z_p2p-core_37dc0fb/RUN.md) |
| 2026-12-07 22:41:47 | p2p-node | `732daff` | invalid | [INVALID (Test design race, not a product failure: with --include-ignored the live Go-node test and the off-by-default test ran in one process; the live test switched the process-wide control flag on b](runs/2026-12-07_224147Z_p2p-node_732daff/RUN.md) |
| 2026-12-07 22:41:23 | runtime-direct-identity | `3ba26a2` | pass | [runtime-direct-identity](runs/2026-12-07_224123Z_runtime-direct-identity_3ba26a2/RUN.md) |
| 2026-12-07 22:41:22 | runtime-direct-identity | `3ba26a2` | pass | [runtime-direct-identity](runs/2026-12-07_224122Z_runtime-direct-identity_3ba26a2/RUN.md) |
| 2026-12-07 22:39:37 | docs-tests | `37dc0fb` | fail | [Docs tests incl. T2-F20-03 secret scan](runs/2026-12-07_223937Z_docs-tests_37dc0fb/RUN.md) |
| 2026-12-07 22:39:36 | p2pg-stage | `37dc0fb` | pass | [P2PG stage tests with run-time PKI](runs/2026-12-07_223936Z_p2pg-stage_37dc0fb/RUN.md) |
| 2026-12-07 22:36:36 | fourth-mode-caps | `fc372bf` | pass | [FM-V contract tests, all TEST_FILES (adds CAP-413, 414, 417)](runs/2026-12-07_223636Z_fourth-mode-caps_fc372bf/RUN.md) |
| 2026-12-07 22:34:42 | runtime-recommend | `5eb6b2d` | pass | [RTM-3 + AR-19 predict-then-confirm recommender: unit tests + 7 real models + tamper cases](runs/2026-12-07_223442Z_runtime-recommend_5eb6b2d/RUN.md) |
| 2026-12-07 22:33:44 | fourth-mode-caps | `debe048` | pass | [Fourth mode Domains IX-X contract tests (typed output, traps, provenance, CAP-542/548, extended profiles)](runs/2026-12-07_223344Z_fourth-mode-caps_debe048/RUN.md) |
| 2026-12-07 22:31:03 | fourth-mode-caps | `efada2b` | pass | [FM-V contract tests, all TEST_FILES (adds CAP-418..420, CAP-426)](runs/2026-12-07_223103Z_fourth-mode-caps_efada2b/RUN.md) |
| 2026-12-07 22:30:48 | runtime-tool-bench | `3ba26a2` | pass | [runtime-tool-bench](runs/2026-12-07_223048Z_runtime-tool-bench_3ba26a2/RUN.md) |
| 2026-12-07 22:30:20 | claude-rust-package | `6a3c510` | pass | [CLI-9 real deb: nexus and nexus-desktop installer puts nexus + nexus-develop on PATH](runs/2026-12-07_223020Z_claude-rust-package_6a3c510/RUN.md) |
| 2026-12-07 22:28:06 | mesh-egress | `47c3648` | pass | [P2P C2: one wire-side secret check for outbound peer text (mesh delta, ledger export, public diagnostics)](runs/2026-12-07_222806Z_mesh-egress_47c3648/RUN.md) |
| 2026-12-07 22:27:31 | qa03-conformance | `a8cfb94` | fail | [UNX-QA-03 conformance suites with real models (live reasoning/code/FIM checks added)](runs/2026-12-07_222731Z_qa03-conformance_a8cfb94/RUN.md) |
| 2026-12-07 22:26:53 | qa03-conformance | `a8cfb94` | pass | [UNX-QA-03 conformance suites with real models loaded](runs/2026-12-07_222653Z_qa03-conformance_a8cfb94/RUN.md) |
| 2026-12-07 22:23:48 | swarm | `049a478` | pass | [SWM-19 split LoRA training on real Qwen2.5-0.5B + synthetic (two lab nodes)](runs/2026-12-07_222348Z_swarm_049a478/RUN.md) |
| 2026-12-07 22:23:03 | nxllm-n1-fidelity | `a8cfb94` | pass | [NXLLM N1 fidelity report: Qwen2.5-0.5B Q8_0 GGUF -> Q8_0 / Q4_0 / ternary-hybrid / ternary-all](runs/2026-12-07_222303Z_nxllm-n1-fidelity_a8cfb94/RUN.md) |
| 2026-12-07 22:22:24 | claude-ui | `816982b` | pass | [claude-ui suite + CLI-9 cli-programs tests after num_predict/Think/CLI-9 change](runs/2026-12-07_222224Z_claude-ui_816982b/RUN.md) |
| 2026-12-07 22:21:51 | develop-native-clickthrough | `816982b` | partial | [DEV-2/14/16 real-window checks after num_predict fix](runs/2026-12-07_222151Z_develop-native-clickthrough_816982b-2/RUN.md) |
| 2026-12-07 22:21:51 | develop-native-clickthrough | `816982b` | fail | [DEV-2/14/16 real-window checks, first run (found 32-token reply cap)](runs/2026-12-07_222151Z_develop-native-clickthrough_816982b/RUN.md) |
| 2026-12-07 22:20:48 | fourth-mode-caps | `dc259db` | pass | [FM-V contract tests in five crates (CAP-543, CAP-545 added)](runs/2026-12-07_222048Z_fourth-mode-caps_dc259db/RUN.md) |
| 2026-12-07 22:20:06 | runtime-voice-cascade-unit | `a8cfb94` | pass | [UNX-RUN-07 cascade executor unit tests (default voice 'default')](runs/2026-12-07_222006Z_runtime-voice-cascade-unit_a8cfb94/RUN.md) |
| 2026-12-07 22:19:33 | runtime-voice-cascade | `a8cfb94` | pass | [UNX-RUN-07 voice cascade live: Whisper-tiny -> Qwen2.5-0.5B Q8_0 -> VITS](runs/2026-12-07_221933Z_runtime-voice-cascade_a8cfb94/RUN.md) |
| 2026-12-07 22:17:11 | fourth-mode-caps | `0ee4382` | pass | [FM-V contract tests: CAP-543 latent bus, CAP-545 SLA envelope (+ all earlier CAP tests incl. SQLite-NX)](runs/2026-12-07_221711Z_fourth-mode-caps_0ee4382/RUN.md) |
| 2026-12-07 22:16:03 | fourth-mode-caps | `5464f7d` | pass | [Fourth mode Domain VI knowledge mesh + mesh/skills API contract tests](runs/2026-12-07_221603Z_fourth-mode-caps_5464f7d/RUN.md) |
| 2026-12-07 22:15:19 | fourth-mode-caps | `e26b244` | fail | [FM-V contract tests: CAP-543 latent bus, CAP-545 SLA envelope (+ all earlier CAP tests)](runs/2026-12-07_221519Z_fourth-mode-caps_e26b244/RUN.md) |
| 2026-12-07 22:13:22 | runtime-prefix-attn | `6021057` | pass | [RTM-10 shared-prefix attention lab: sessions 2/8/16 x prefix 1k/4k/8k](runs/2026-12-07_221322Z_runtime-prefix-attn_6021057/RUN.md) |
| 2026-12-07 22:11:43 | fourth-mode-swarm-sweeps | `3b7fbf2` | pass | [Fourth mode Domains I-II + sweep routes + grid rows: 65 contract tests (evidence run)](runs/2026-12-07_221143Z_fourth-mode-swarm-sweeps_3b7fbf2/RUN.md) |
| 2026-12-07 22:11:27 | fourth-mode-swarm-sweeps | `4fd803b` | fail | [Fourth mode Domains I-II + sweep routes + grid rows: 65 contract tests (evidence run)](runs/2026-12-07_221127Z_fourth-mode-swarm-sweeps_4fd803b/RUN.md) |
| 2026-12-07 22:10:46 | runtime-voice-cascade-unit | `a8cfb94` | pass | [UNX-RUN-07 cascade executor + API surface unit tests (rerun)](runs/2026-12-07_221046Z_runtime-voice-cascade-unit_a8cfb94/RUN.md) |
| 2026-12-07 22:10:05 | runtime-voice-cascade-unit | `a8cfb94` | fail | [UNX-RUN-07 cascade executor + API surface unit tests](runs/2026-12-07_221005Z_runtime-voice-cascade-unit_a8cfb94/RUN.md) |
| 2026-12-07 22:07:32 | runtime-residency | `e24cdee` | pass | [RTM-9 residency budget: planner unit tests + server cache integration tests](runs/2026-12-07_220732Z_runtime-residency_e24cdee/RUN.md) |
| 2026-12-07 22:06:22 | nexus-cli-agent | `ce38533` | pass | [CLI-5 real: nexus image/voice/music/video on the native runtime with provenance verification](runs/2026-12-07_220622Z_nexus-cli-agent_ce38533-2/RUN.md) |
| 2026-12-07 22:06:22 | nexus-cli-agent | `ce38533` | pass | [CLI-5 agent_* unit tests](runs/2026-12-07_220622Z_nexus-cli-agent_ce38533/RUN.md) |
| 2026-12-07 22:05:01 | fourth-mode-caps | `dcf920d` | pass | [Fourth mode contract tests: + Domain VII SQLite-NX (CAP-242..268, 539, 540) (evidence run)](runs/2026-12-07_220501Z_fourth-mode-caps_dcf920d/RUN.md) |
| 2026-12-07 22:03:25 | runtime-sweep-bench | `772f8d4` | partial | [SWP-B4: paraphrased and two-hop questions, sweep extras (Qwen2.5 1.5B q4_0, cloud CPU)](runs/2026-12-07_220325Z_runtime-sweep-bench_772f8d4/RUN.md) |
| 2026-12-07 22:03:17 | runtime-tool-calls | `3ba26a2` | pass | [runtime-tool-calls](runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2-2/RUN.md) |
| 2026-12-07 22:03:17 | runtime-tool-calls | `3ba26a2` | pass | [runtime-tool-calls](runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2/RUN.md) |
| 2026-12-07 22:01:00 | runtime-eco | `4b9792b` | pass | [RTM-14 energy counters + Eco thread choice: unit tests and cloud smoke](runs/2026-12-07_220100Z_runtime-eco_4b9792b/RUN.md) |
| 2026-12-07 21:54:34 | fourth-mode-caps | `23d808b` | pass | [Fourth mode contract tests: + cognitive workspace (evidence run)](runs/2026-12-07_215434Z_fourth-mode-caps_23d808b/RUN.md) |
| 2026-12-07 21:52:32 | runtime-fetch-models | `9242d55` | pass | [runtime-fetch-models](runs/2026-12-07_215232Z_runtime-fetch-models_9242d55/RUN.md) |
| 2026-12-07 21:49:41 | nexus-cli-agent | `8b0f7b1` | pass | [CLI-6 real: nexus --tools with Qwen2.5-Coder 7B, nexus-proxy and MCP gateway (filesystem server)](runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1-2/RUN.md) |
| 2026-12-07 21:49:41 | nexus-cli-agent | `8b0f7b1` | pass | [CLI-6 tool client + DEV-18 think budget unit tests](runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1/RUN.md) |
| 2026-12-07 21:45:41 | runtime-dedup | `a9de22c` | pass | [RTM-12 identical tensor bytes across the cloud model files (9 GGUF)](runs/2026-12-07_214541Z_runtime-dedup_a9de22c/RUN.md) |
| 2026-12-07 21:44:56 | qa01-corpus | `b15044d` | pass | [UNX-QA-01 corpus check with per-file digests filled](runs/2026-12-07_214456Z_qa01-corpus_b15044d/RUN.md) |
| 2026-12-07 21:44:09 | claude-rust | `7c5bd96` | pass | [Desktop core tests after merging main (RUNTIME_ACTIONS 107, parity fixtures regenerated)](runs/2026-12-07_214409Z_claude-rust_7c5bd96/RUN.md) |
| 2026-12-07 21:43:18 | nxllm-n3-decode | `b15044d` | pass | [NXLLM N3: NEXUS vs llama.cpp b13055 decode tok/s on the same GGUF](runs/2026-12-07_214318Z_nxllm-n3-decode_b15044d/RUN.md) |
| 2026-12-07 21:42:30 | qa05-sd-reference | `b15044d` | partial | [UNX-QA-05 NEXUS SD 2.1 DDIM vs diffusers reference from identical noise](runs/2026-12-07_214230Z_qa05-sd-reference_b15044d/RUN.md) |
| 2026-12-07 21:40:24 | runtime-vision | `d5f8010` | pass | [runtime-vision](runs/2026-12-07_214024Z_runtime-vision_d5f8010/RUN.md) |
| 2026-12-07 21:37:51 | fourth-mode-caps | `1e4cf3b` | pass | [Fourth mode contract tests: + CAP-441, CAP-323 (evidence run)](runs/2026-12-07_213751Z_fourth-mode-caps_1e4cf3b/RUN.md) |
| 2026-12-07 21:37:27 | runtime-ogec | `dc818f6` | fail | [fetch_models.py tests after adding the mimi lock entry](runs/2026-12-07_213727Z_runtime-ogec_dc818f6/RUN.md) |
| 2026-12-07 21:36:03 | runtime-ogec | `dc818f6` | pass | [OGEC-11 step 1: Mimi speech codec natively on CPU (whole and 80 ms streaming)](runs/2026-12-07_213603Z_runtime-ogec_dc818f6/RUN.md) |
| 2026-12-07 21:36:03 | runtime-fitcards | `f90dde7` | pass | [RTM-4 fit cards: unit tests (sign/verify/tamper/hostile/fixtures)](runs/2026-12-07_213603Z_runtime-fitcards_f90dde7/RUN.md) |
| 2026-12-07 21:35:28 | runtime-ogec | `dc818f6` | pass | [OGEC-9b video loop with the numpy clip backend (no ffmpeg): banded vs tiny decode, trail score](runs/2026-12-07_213528Z_runtime-ogec_dc818f6/RUN.md) |
| 2026-12-07 21:34:12 | swarm | `84b9f77` | pass | [SWM-17 profile gates on peer stages](runs/2026-12-07_213412Z_swarm_84b9f77/RUN.md) |
| 2026-12-07 21:33:24 | runtime-nns-tpred-real | `5f10da1` | fail | [NNS-5 trained neuron predictor (tpred) on Qwen2.5 0.5B Q8_0: negative](runs/2026-12-07_213324Z_runtime-nns-tpred-real_5f10da1/RUN.md) |
| 2026-12-07 21:32:53 | runtime-jobs-unit | `f41765d` | pass | [RUN-08 job record unit tests (output_id, old records load)](runs/2026-12-07_213253Z_runtime-jobs-unit_f41765d/RUN.md) |
| 2026-12-07 21:30:51 | fourth-mode-caps | `7c235bd` | pass | [Fourth mode contract tests: CAP-028, CAP-541, state API (evidence run)](runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd/RUN.md) |
| 2026-12-07 21:28:55 | fourth-mode-caps | `422028f` | pass | [Fourth mode contract tests: CAP-028, CAP-541, state API](runs/2026-12-07_212855Z_fourth-mode-caps_422028f/RUN.md) |
| 2026-12-07 21:28:49 | p2p-desktop | `bed7bea` | pass | [Batch 2 re-run: Share compute card, bridge actions, --p2p sidecar staging](runs/2026-12-07_212849Z_p2p-desktop_bed7bea/RUN.md) |
| 2026-12-07 21:28:42 | nexus-ollama | `bed7bea` | pass | [No-overwrite publish for .nexus/.nxm conversion outputs (CWE-367)](runs/2026-12-07_212842Z_nexus-ollama_bed7bea/RUN.md) |
| 2026-12-07 21:28:29 | p2p-desktop | `bed7bea` | invalid | [INVALID (Wrong runner: share-compute uses node:test via tsx, not vitest, so that half found no suite; the pipe through tail hid the failure. Re-run in the next run folder.): Batch 2: Share compute car](runs/2026-12-07_212829Z_p2p-desktop_bed7bea/RUN.md) |
| 2026-12-07 21:25:15 | runtime-kquant-native | `3ea4556` | pass | [runtime-kquant-native](runs/2026-12-07_212515Z_runtime-kquant-native_3ea4556/RUN.md) |
| 2026-12-07 21:24:51 | runtime-kquant-native | `3ea4556` | pass | [runtime-kquant-native](runs/2026-12-07_212451Z_runtime-kquant-native_3ea4556/RUN.md) |
| 2026-12-07 21:24:51 | kernels-kquant | `3ea4556` | pass | [kernels-kquant](runs/2026-12-07_212451Z_kernels-kquant_3ea4556/RUN.md) |
| 2026-12-07 21:24:10 | swarm | `de73b27` | pass | [SWM-16 slow-peer re-placement and several sessions per stage peer](runs/2026-12-07_212410Z_swarm_de73b27/RUN.md) |
| 2026-12-07 21:21:51 | claude-rust | `772f8d4` | pass | [claude-rust core tests after retrievalModelDefaultsSet and sweepRun key changes](runs/2026-12-07_212151Z_claude-rust_772f8d4/RUN.md) |
| 2026-12-07 21:21:44 | claude-rust | `dc818f6` | pass | [OGEC-14 imageStart action: desktop core tests incl. parity fixtures](runs/2026-12-07_212144Z_claude-rust_dc818f6/RUN.md) |
| 2026-12-07 21:21:41 | claude-ui | `dc818f6` | pass | [OGEC-14 Studio Image card: UI unit tests + typecheck](runs/2026-12-07_212141Z_claude-ui_dc818f6/RUN.md) |
| 2026-12-07 21:21:29 | claude-ui | `772f8d4` | pass | [Desktop UI tests after sweep extras, model defaults card and Answer from a document](runs/2026-12-07_212129Z_claude-ui_772f8d4/RUN.md) |
| 2026-12-07 21:21:14 | runtime-sweep | `772f8d4` | pass | [Sweep roadmap 2026-12-07: sweep_exec/sweep_plus/sweep_sources unit tests + sweep route test](runs/2026-12-07_212114Z_runtime-sweep_772f8d4/RUN.md) |
| 2026-12-07 21:20:06 | release | `bda41c2` | invalid | [README Option A quick start, verbatim, fresh clone (cloud Docker)](runs/2026-12-07_212006Z_release_bda41c2/RUN.md) |
| 2026-12-07 21:19:26 | runtime-threads | `4d154e7` | pass | [MDC-2 matvec thread curve (1,2,4,8,topology) on Qwen 0.5B and SmolLM2 Q8_0](runs/2026-12-07_211926Z_runtime-threads_4d154e7/RUN.md) |
| 2026-12-07 21:17:59 | claude-ui | `bed7bea` | pass | [claude-ui unit tests for the desktop plan review](runs/2026-12-07_211759Z_claude-ui_bed7bea/RUN.md) |
| 2026-12-07 21:17:23 | nexus-cli-agent | `8be56f9` | pass | [agent_ + work_loop unit tests after CLI-4/7/8](runs/2026-12-07_211723Z_nexus-cli-agent_8be56f9/RUN.md) |
| 2026-12-07 21:16:43 | runtime-ogec | `dc818f6` | pass | [OGEC-14 quick-preview image decode: HTTP field + Studio task route](runs/2026-12-07_211643Z_runtime-ogec_dc818f6/RUN.md) |
| 2026-12-07 21:12:11 | runtime | `d794d28` | pass | [Runtime lib, small crates and claude-rust-core after serde_json 1.0.157](runs/2026-12-07_211211Z_runtime_d794d28/RUN.md) |
| 2026-12-07 21:12:05 | security-scan | `d794d28` | pass | [cargo-audit on all four lockfiles after the 2026-12-07 updates](runs/2026-12-07_211205Z_security-scan_d794d28/RUN.md) |
| 2026-12-07 21:12:04 | swarm | `d4791e0` | pass | [SWM-14 training updates through the relay; SWM-11 chat parser and text stream](runs/2026-12-07_211204Z_swarm_d4791e0/RUN.md) |
| 2026-12-07 21:12:02 | fourth-mode-caps | `593c4ac` | pass | [Fourth mode contract tests (evidence run)](runs/2026-12-07_211202Z_fourth-mode-caps_593c4ac/RUN.md) |
| 2026-12-07 21:10:38 | swarm | `d4791e0` | pass | [SWM-11 OpenAI-style chat route on a peer split, two real serve nodes through the relay](runs/2026-12-07_211038Z_swarm_d4791e0/RUN.md) |
| 2026-12-07 21:10:00 | nexus-cli-agent | `8be56f9` | pass | [CLI-4 live typing and CLI-7 auto pick (Qwen2.5-Coder 7B)](runs/2026-12-07_211000Z_nexus-cli-agent_8be56f9/RUN.md) |
| 2026-12-07 21:09:33 | p2p-core | `d794d28` | pass | [nexus-p2p-core copy + P2P control routes + supervisor + runtime lib](runs/2026-12-07_210933Z_p2p-core_d794d28/RUN.md) |
| 2026-12-07 21:09:13 | ternary-kernels | `bd51ab3` | pass | [ARM NEON twin for block-sparse Q8_0: all-blocks-active bit-identical under qemu-aarch64](runs/2026-12-07_210913Z_ternary-kernels_bd51ab3/RUN.md) |
| 2026-12-07 21:06:52 | runtime-topology | `8a315ea` | pass | [MDC-1/RTM-1 CPU topology + measured bandwidth unit tests and cloud values](runs/2026-12-07_210652Z_runtime-topology_8a315ea/RUN.md) |
| 2026-12-07 21:06:00 | runtime-image-jobs | `f41765d` | pass | [UNX-API-08 / UNX-RUN-08: real SD 2.1 image jobs, image preview and the fixed-seed DDIM picture](runs/2026-12-07_210600Z_runtime-image-jobs_f41765d/RUN.md) |
| 2026-12-07 21:05:31 | fourth-mode-caps | `babe4c3` | pass | [Fourth mode FM-V contract tests, evidence run](runs/2026-12-07_210531Z_fourth-mode-caps_babe4c3/RUN.md) |
| 2026-12-07 21:05:22 | runtime-ogec | `dc818f6` | pass | [OGEC-14 quick-preview image decode over HTTP (decode: preview\|full)](runs/2026-12-07_210522Z_runtime-ogec_dc818f6/RUN.md) |
| 2026-12-07 21:03:09 | fourth-mode-caps | `5882677` | pass | [Fourth mode FM-V contract tests (SafeTensors-NX, Cell-Major, .nxm v2, domains, safeguards)](runs/2026-12-07_210309Z_fourth-mode-caps_5882677/RUN.md) |
| 2026-12-07 21:01:56 | ternary-kernels | `d4791e0` | partial | [LAT-15 NEON twin of the exact attention fast path: bit-identical under qemu-aarch64 (opt-in)](runs/2026-12-07_210156Z_ternary-kernels_d4791e0/RUN.md) |
| 2026-12-07 21:01:00 | nexus-cli-agent | `8be56f9` | pass | [CLI-8 resume after restart (Qwen2.5-Coder 7B)](runs/2026-12-07_210100Z_nexus-cli-agent_8be56f9/RUN.md) |
| 2026-12-07 21:00:50 | drive-safeguards | `d4791e0` | pass | [DRV-4b macOS drive type, DRV-15 LoRA outputs guarded, DIAG-1 slice facts in export, BENCH-5 review](runs/2026-12-07_210050Z_drive-safeguards_d4791e0/RUN.md) |
| 2026-12-07 20:59:35 | runtime-adapter-export | `d763703` | pass | [runtime-adapter-export](runs/2026-12-07_205935Z_runtime-adapter-export_d763703/RUN.md) |
| 2026-12-07 20:59:31 | nt08-nt10-relay-pow | `d4791e0` | pass | [NT-08 relay exchange + NT-10 proof-of-work on adverts](runs/2026-12-07_205931Z_nt08-nt10-relay-pow_d4791e0/RUN.md) |
| 2026-12-07 20:59:29 | runtime-gemma4-batched | `d763703` | pass | [runtime-gemma4-batched](runs/2026-12-07_205929Z_runtime-gemma4-batched_d763703/RUN.md) |
| 2026-12-07 20:56:14 | claude-ui | `3967d2c` | pass | [UNX-DET-09 / UNX-API-13 desktop halves and UNX-QA-01 digests](runs/2026-12-07_205614Z_claude-ui_3967d2c/RUN.md) |
| 2026-12-07 20:55:22 | claude-ui | `4614edb` | pass | [claude-ui suite after CWF-9 export button](runs/2026-12-07_205522Z_claude-ui_4614edb/RUN.md) |
| 2026-12-07 20:54:45 | runtime-latency | `d4791e0` | pass | [LAT-13 cost of scalar exp in attention softmax (not built: gain too small for a lossy switch)](runs/2026-12-07_205445Z_runtime-latency_d4791e0-2/RUN.md) |
| 2026-12-07 20:54:45 | runtime-latency | `d4791e0` | pass | [LAT-12 two concurrent chat requests on nexus-runtime serve: same greedy answers, no stall](runs/2026-12-07_205445Z_runtime-latency_d4791e0/RUN.md) |
| 2026-12-07 20:54:18 | claude-rust | `4614edb` | pass | [CWF-9 export button: coord.export bridge method](runs/2026-12-07_205418Z_claude-rust_4614edb/RUN.md) |
| 2026-12-07 20:52:41 | nexus-cli-agent | `6c67b3b` | pass | [CLI-3 sandbox unit tests (real bubblewrap)](runs/2026-12-07_205241Z_nexus-cli-agent_6c67b3b/RUN.md) |
| 2026-12-07 20:44:00 | runtime-ogec-pc | `d4791e0` | partial | [OGEC PC pass: VITS voice + idle release pass; video loop skipped (no ffmpeg)](runs/2026-12-07_204400Z_runtime-ogec-pc_d4791e0/RUN.md) |
| 2026-12-07 20:30:00 | runtime-latency | `badffeb` | partial | [PC latency check pass pc6 (LATENCY-PLAN section 6): LC-29, LAT-11, LC-39, LAT-8, LC-10, regression](runs/2026-12-07_203000Z_runtime-latency_badffeb/RUN.md) |
| 2026-12-07 20:28:00 | arena-pc-pass | `59b3b11` | partial | [Arena PC pass: prefix flights, shortest-first admission, compressed KV, shared tiles, AR-C4 disk gate (5900X)](runs/2026-12-07_202800Z_arena-pc-pass_59b3b11/RUN.md) |
| 2026-12-07 19:42:48 | drive-safeguards | `975f1bb` | pass | [Fix two labelling defects found by the PC pass (integrity baseline, slice recheck)](runs/2026-12-07_194248Z_drive-safeguards_975f1bb/RUN.md) |
| 2026-12-07 19:36:50 | runtime-pc-pass | `975f1bb` | partial | [PC pass: kernel modes, auto exact pick, speculation, fit predictor (Ryzen 9 5900X)](runs/2026-12-07_193650Z_runtime-pc-pass_975f1bb/RUN.md) |
| 2026-12-07 19:32:20 | nt-pc-pass | `6e29c12` | partial | [Network-training checks in the full PC pass (nt14 verify, replay, network serve, Qwen2-VL)](runs/2026-12-07_193220Z_nt-pc-pass_6e29c12/RUN.md) |
| 2026-12-07 12:29:36 | nexus-cli-agent | `2de97f9` | pass | [CLI-2 nexus agent real run, Qwen2.5-Coder 7B, three modes](runs/2026-12-07_122936Z_nexus-cli-agent_2de97f9/RUN.md) |
| 2026-12-07 12:20:00 | nexus-cli-agent | `2de97f9` | fail | [CLI-2 development runs with Qwen2.5-Coder 1.5B (before the final code)](runs/2026-12-07_122000Z_nexus-cli-agent_2de97f9/RUN.md) |
| 2026-12-07 11:59:29 | runtime-swarm-grants | `1162f0c` | pass | [Head-only swarm runs opt-in (grants.own_peering)](runs/2026-12-07_115929Z_runtime-swarm-grants_1162f0c/RUN.md) |
| 2026-12-07 11:49:35 | claude-rust | `c68e3bf` | pass | [Docs memoryVerify: plain answer when a project has no project-memory folder](runs/2026-12-07_114935Z_claude-rust_c68e3bf/RUN.md) |
| 2026-12-07 11:46:19 | dev10-delta-repair | `c0f3a95` | pass | [DEV-10 delta repair with Qwen2.5-Coder 1.5B on a 30 KB module (edits mode)](runs/2026-12-07_114619Z_dev10-delta-repair_c0f3a95/RUN.md) |
| 2026-12-07 11:45:51 | runtime-pc-pass | `ec2e41a` | pass | [PC pass: Windows desktop click-through (direct-load chat, Try a sweep) + sweep benchmarks on Gemma 4 E2B and 26B](runs/2026-12-07_114551Z_runtime-pc-pass_ec2e41a/RUN.md) |
| 2026-12-07 11:25:06 | develop-native-clickthrough | `ec2e41a` | fail | [DEV-11 PC low-integrity connector run](runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-3/RUN.md) |
| 2026-12-07 11:25:06 | develop-native-clickthrough | `ec2e41a` | partial | [DEV-11 PC window click-through, run 1b (harness chained-dialog fix)](runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2/RUN.md) |
| 2026-12-07 11:25:06 | develop-native-clickthrough | `ec2e41a` | fail | [DEV-11 PC window click-through, run 1](runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a/RUN.md) |
| 2026-12-07 11:23:38 | develop-native-clickthrough | `b5d224e` | partial | [DEV-11 Develop real-window click-through (cloud, Linux WebKitGTK)](runs/2026-12-07_112338Z_develop-native-clickthrough_b5d224e/RUN.md) |
| 2026-12-07 11:15:11 | work-loop | `c0f3a95` | pass | [Work loop unit + e2e after long-file rewrite guard](runs/2026-12-07_111511Z_work-loop_c0f3a95/RUN.md) |
| 2026-12-07 11:09:48 | packages | `0089c13` | pass | [main verification: npm run build, then npm test (all workspaces)](runs/2026-12-07_110948Z_packages_0089c13/RUN.md) |
| 2026-12-07 11:09:20 | packages | `0089c13` | invalid | [INVALID (Run without npm run build first: mcp-gateway test imports dist/host/mcp-host-pool.js, so 1 failure was a missing build output, not a product fault. Re-run after build: 2026-12-07_110948Z_pack](runs/2026-12-07_110920Z_packages_0089c13/RUN.md) |
| 2026-12-07 11:09:13 | claude-rust | `0089c13` | pass | [main verification: claude-rust npm test](runs/2026-12-07_110913Z_claude-rust_0089c13/RUN.md) |
| 2026-12-07 11:08:59 | claude-ui | `0089c13` | pass | [main verification: claude-ui npm test](runs/2026-12-07_110859Z_claude-ui_0089c13/RUN.md) |
| 2026-12-07 11:08:36 | diagnostics | `4b0d80a` | pass | [DIAG-6: decentralized public diagnostics (share.diag, publisher, validator, diag-collect)](runs/2026-12-07_110836Z_diagnostics_4b0d80a/RUN.md) |
| 2026-12-07 11:07:30 | workspace | `af8d6ef` | partial | [main verification: cargo test --workspace after merging 20 newer commits](runs/2026-12-07_110730Z_workspace_af8d6ef/RUN.md) |
| 2026-12-07 11:04:41 | runtime-swarm-grants-lab | `3a3a184` | pass | [Swarm grant layer counts: lab + profile routes + lib](runs/2026-12-07_110441Z_runtime-swarm-grants-lab_3a3a184/RUN.md) |
| 2026-12-07 10:56:27 | merge-check | `0089c13` | pass | [Post-merge check of latency work on current main before the PC pass](runs/2026-12-07_105627Z_merge-check_0089c13/RUN.md) |
| 2026-12-07 10:52:41 | runtime-swarm-grants-lab | `1c6b40b` | pass | [ADR-038 E10/E9d swarm grants: cargo test -p nexus-runtime --test p2p_profile --test swarm_stage_lab](runs/2026-12-07_105241Z_runtime-swarm-grants-lab_1c6b40b/RUN.md) |
| 2026-12-07 10:52:36 | drive-safeguards | `0089c13` | pass | [DRV-16: slice-run re-reads disagreeing ranges](runs/2026-12-07_105236Z_drive-safeguards_0089c13/RUN.md) |
| 2026-12-07 10:52:16 | runtime-swarm-grants | `1c6b40b` | pass | [ADR-038 E10/E9d swarm grants: cargo test -p nexus-runtime --lib swarm](runs/2026-12-07_105216Z_runtime-swarm-grants_1c6b40b/RUN.md) |
| 2026-12-07 10:52:00 | workspace | `0089c13` | partial | [main verification: cargo test --workspace (all crates)](runs/2026-12-07_105200Z_workspace_0089c13/RUN.md) |
| 2026-12-07 10:51:37 | swarm-grants | `1c6b40b` | pass | [ADR-038 E10/E9d swarm grants: cargo test -p nexus-swarm](runs/2026-12-07_105137Z_swarm-grants_1c6b40b/RUN.md) |
| 2026-12-07 10:50:27 | merge-check-nt | `0089c13` | pass | [Post-merge check of latest main (network-training thread)](runs/2026-12-07_105027Z_merge-check-nt_0089c13/RUN.md) |
| 2026-12-07 10:45:57 | claude-ui | `0089c13` | pass | [OGEC-14 UI tests post-merge on main 0089c137](runs/2026-12-07_104557Z_claude-ui_0089c13/RUN.md) |
| 2026-12-07 10:45:51 | runtime | `0089c13` | pass | [OGEC post-merge check on main 0089c137](runs/2026-12-07_104551Z_runtime_0089c13/RUN.md) |
| 2026-12-07 10:43:16 | runtime-merge-check | `0089c13` | pass | [Post-merge check of main: arena/runtime suites](runs/2026-12-07_104316Z_runtime-merge-check_0089c13/RUN.md) |
| 2026-12-07 10:42:19 | merge-check | `0089c13` | pass | [Post-merge check of main before the PC pass (drive safeguards + diagnostics areas)](runs/2026-12-07_104219Z_merge-check_0089c13/RUN.md) |
| 2026-12-07 10:42:17 | swarm | `0089c13` | pass | [Post-merge check of the peer swarm on main](runs/2026-12-07_104217Z_swarm_0089c13/RUN.md) |
| 2026-12-07 10:41:47 | runtime-merge-check | `0089c13` | pass | [Post-merge check of today's native-runtime changes on main](runs/2026-12-07_104147Z_runtime-merge-check_0089c13/RUN.md) |
| 2026-12-07 10:09:05 | nt17-voxtral-tones-real | `7fb7f1e` | pass | [NT-17 c: Voxtral Mini 3B LoRA on audio rows, 30 steps with a speech row mixed in](runs/2026-12-07_100905Z_nt17-voxtral-tones-real_7fb7f1e/RUN.md) |
| 2026-12-07 10:00:00 | benchmarks | `62eb706` | pass | [PC-DRV-12: summary of the earlier DRV-12/DRV-16 PC runs (text only)](runs/2026-12-07_100000Z_benchmarks_62eb706/RUN.md) |
| 2026-12-07 09:51:45 | work-loop | `43bc1e0` | pass | [Work loop: unit tests + scripted e2e (AR-15 replay, DEV-10 EDIT on a long file)](runs/2026-12-07_095145Z_work-loop_43bc1e0/RUN.md) |
| 2026-12-07 09:39:06 | runtime-latency | `ce583c6` | pass | [LC-39 NEXUS_PREFILL_SUBCHUNK sweep 16/32/64/128 (no change, default 64 kept)](runs/2026-12-07_093906Z_runtime-latency_ce583c6/RUN.md) |
| 2026-12-07 09:35:20 | work-loop | `8884b84` | pass | [DEV-10 work loop: unit tests (project map, plan merge) + scripted e2e](runs/2026-12-07_093520Z_work-loop_8884b84/RUN.md) |
| 2026-12-07 09:35:14 | dev10-project-map | `8884b84` | partial | [DEV-10 project map on a 40-module project (Qwen2.5-Coder 1.5B): --map-chars 6000 vs off](runs/2026-12-07_093514Z_dev10-project-map_8884b84/RUN.md) |
| 2026-12-07 09:35:12 | runtime-latency | `ce583c6` | pass | [LC-71 x86-64-v3 build vs normal release build, interleaved A/B (rejected)](runs/2026-12-07_093512Z_runtime-latency_ce583c6/RUN.md) |
| 2026-12-07 09:20:48 | ternary-kernels | `55df329` | pass | [LC-29 ternary AVX2 matvec decodes 16 weights per load: 1.24x, bit-identical](runs/2026-12-07_092048Z_ternary-kernels_55df329/RUN.md) |
| 2026-12-07 09:15:00 | drive-safeguards | `62eb706` | fail | [PC-DRV-13/8/16: 671B slice-run 4 workers x 2 sweeps, auto-throttle, drive temperature, recheck](runs/2026-12-07_091500Z_drive-safeguards_62eb706/RUN.md) |
| 2026-12-07 09:09:52 | runtime-latency | `a0b97e2` | pass | [LC-72 PGO build vs normal release build, interleaved A/B (rejected)](runs/2026-12-07_090952Z_runtime-latency_a0b97e2/RUN.md) |
| 2026-12-07 09:06:43 | runtime-nns-tokens-real | `2a5c81c` | partial | [SmolVLM-256M: patch-level reuse inside the SigLIP encoder, static and moving clips](runs/2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c/RUN.md) |
| 2026-12-07 08:56:54 | runtime-gemma4-batched | `cfd17d0` | pass | [Gemma 4 E2B prefill A/B through the sweep route with the Q4_0 multi-input kernel](runs/2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0/RUN.md) |
| 2026-12-07 08:50:15 | nt17-media-training-real | `f219991` | partial | [NT-17 c/d real models: LoRA on picture/audio rows + receipt replay](runs/2026-12-07_085015Z_nt17-media-training-real_f219991/RUN.md) |
| 2026-12-07 08:47:21 | claude-ui | `d662fbd` | pass | [claude-ui typecheck + unit tests with Chat model warm-up (LC-43)](runs/2026-12-07_084721Z_claude-ui_d662fbd/RUN.md) |
| 2026-12-07 08:46:36 | claude-rust | `d662fbd` | pass | [claude-rust core tests incl. parity fixtures with the new modelWarm action (LC-43)](runs/2026-12-07_084636Z_claude-rust_d662fbd/RUN.md) |
| 2026-12-07 08:46:17 | proxy | `d662fbd` | pass | [nexus-proxy suite with load-only /api/generate (LC-43)](runs/2026-12-07_084617Z_proxy_d662fbd/RUN.md) |
| 2026-12-07 08:46:08 | proxy | `d662fbd` | pass | [LC-43 model warm-up: first chat token cold vs after a load-only call (runtime direct and through the proxy)](runs/2026-12-07_084608Z_proxy_d662fbd/RUN.md) |
| 2026-12-07 08:36:56 | claude-ui | `8115f24` | pass | [LC-66 content-visibility on finished chat messages, 200-turn A/B (kept); LC-65 Markdown cost (dropped)](runs/2026-12-07_083656Z_claude-ui_8115f24/RUN.md) |
| 2026-12-07 08:35:28 | cwf15-warm-work-loop | `fb09590` | pass | [CWF-15: nexus-develop work cold vs --warm (Qwen2.5-Coder 1.5B, slugify task, 3 rounds) - re-run](runs/2026-12-07_083528Z_cwf15-warm-work-loop_fb09590/RUN.md) |
| 2026-12-07 08:35:16 | runtime-q4-multi | `1e5f2d5` | pass | [Kernels + runtime library tests and the real E2B tests after the Q4_0 multi-input kernel](runs/2026-12-07_083516Z_runtime-q4-multi_1e5f2d5/RUN.md) |
| 2026-12-07 08:35:06 | cwf15-warm-work-loop | `fb09590` | invalid | [INVALID (The cloud environment restarted during the run and the nexus-runtime server on 127.0.0.1:11500 was gone: every model call failed to connect (seconds 0.0). Not a measurement; re-run as a new r](runs/2026-12-07_083506Z_cwf15-warm-work-loop_fb09590/RUN.md) |
| 2026-12-07 08:33:02 | runtime-latency | `8115f24` | pass | [LC-21 huge pages and LC-22 load prefetch: cloud check (no change)](runs/2026-12-07_083302Z_runtime-latency_8115f24/RUN.md) |
| 2026-12-07 08:31:14 | drive-safeguards | `956790c` | pass | [DRV-10 integrity watch (re-run after the registry count fix)](runs/2026-12-07_083114Z_drive-safeguards_956790c/RUN.md) |
| 2026-12-07 08:30:00 | drive-safeguards | `62eb706` | fail | [PC-DRV-10: integrity-check twice on the 671B shards](runs/2026-12-07_083000Z_drive-safeguards_62eb706/RUN.md) |
| 2026-12-07 08:28:48 | cwf15-feedback | `fb09590` | pass | [CWF-15: rounds vs mid-answer inject vs warm resume (Qwen2.5-Coder 1.5B, slugify task)](runs/2026-12-07_082848Z_cwf15-feedback_fb09590/RUN.md) |
| 2026-12-07 08:28:45 | drive-safeguards | `956790c` | fail | [DRV-10 integrity watch: ledger, desktop slice-run gate, CLI, drive-health card](runs/2026-12-07_082845Z_drive-safeguards_956790c/RUN.md) |
| 2026-12-07 08:28:42 | work-loop | `fb09590` | pass | [CWF-15 work loop: unit tests + scripted e2e after --warm and plan merge](runs/2026-12-07_082842Z_work-loop_fb09590/RUN.md) |
| 2026-12-07 08:28:11 | runtime-gemma4-batched | `aab3da4` | pass | [Gemma 4 E2B batched prefill: where the time goes (layer profile)](runs/2026-12-07_082811Z_runtime-gemma4-batched_aab3da4/RUN.md) |
| 2026-12-07 08:28:00 | runtime-admission | `777042b` | pass | [R9 confirmation: default (shortest-first) vs NEXUS_BATCH_ADMIT=fifo after the preemption fix (Qwen2.5-0.5B)](runs/2026-12-07_082800Z_runtime-admission_777042b/RUN.md) |
| 2026-12-07 08:24:51 | swarm | `3c96576` | pass | [SWM-16 stage failover: peer leaving mid-prompt / mid-answer replaced, same tokens](runs/2026-12-07_082451Z_swarm_3c96576/RUN.md) |
| 2026-12-07 08:21:37 | runtime-latency | `f2a6568` | pass | [LC-40 prefix cache: 5-turn chat time to first token, cache off vs on (Qwen2.5 0.5B Q8_0)](runs/2026-12-07_082137Z_runtime-latency_f2a6568/RUN.md) |
| 2026-12-07 08:19:52 | benchmarks | `18b33fa` | pass | [BENCH-4 standard metrics file: Rust + Python writers, harness wiring, archive reader](runs/2026-12-07_081952Z_benchmarks_18b33fa/RUN.md) |
| 2026-12-07 08:13:18 | runtime-latency | `f2a6568` | fail | [nexus-runtime full suite: server-side default prefix cache (LC-40, second build)](runs/2026-12-07_081318Z_runtime-latency_f2a6568/RUN.md) |
| 2026-12-07 08:12:54 | diagnostics | `a37aedc` | pass | [DIAG-2/3 CPU energy sensor + energy-measure CLI + bench archive energy keys](runs/2026-12-07_081254Z_diagnostics_a37aedc/RUN.md) |
| 2026-12-07 08:12:45 | runtime-admission | `777042b` | pass | [R9 shortest-first admission (preempted first) + runtime_integration](runs/2026-12-07_081245Z_runtime-admission_777042b/RUN.md) |
| 2026-12-07 08:09:06 | runtime-admission | `c7ae05c` | invalid | [INVALID (Superseded: found a real bug (preempted requests were not re-admitted first under shortest-first, so tight_kv_budget_preempts_and_still_matches_serial hit MAX_PREEMPTIONS); fixed in the next](runs/2026-12-07_080906Z_runtime-admission_c7ae05c/RUN.md) |
| 2026-12-07 08:07:17 | swarm | `0b9d1c2` | pass | [SWM-17: activation gate carried to peer stages](runs/2026-12-07_080717Z_swarm_0b9d1c2/RUN.md) |
| 2026-12-07 08:06:57 | nt17-receipt-media | `20168fe` | pass | [NT-17 b/c/d: replay receipts, DP replay refusal, media training rows](runs/2026-12-07_080657Z_nt17-receipt-media_20168fe/RUN.md) |
| 2026-12-07 08:06:55 | runtime-admission | `c7ae05c` | invalid | [INVALID (Host disk had 14 GB free, below the 16 GiB drive-write safeguard floor (DRV-15), so the two model-convert tests got 422 by design; not a code failure. Re-run after freeing space.): R9 shortes](runs/2026-12-07_080655Z_runtime-admission_c7ae05c/RUN.md) |
| 2026-12-07 08:06:00 | runtime-gemma4-batched | `4a76a44` | pass | [Gemma 4 E2B prefill A/B through the sweep route: token by token vs batched](runs/2026-12-07_080600Z_runtime-gemma4-batched_4a76a44/RUN.md) |
| 2026-12-07 08:05:05 | runtime-gemma4-batched | `4a76a44` | pass | [Gemma 4 E2B batched prefill equals the token path (real GGUF)](runs/2026-12-07_080505Z_runtime-gemma4-batched_4a76a44/RUN.md) |
| 2026-12-07 08:05:03 | claude-ui | `082076f` | pass | [DRV-11 drive-health card: claude-ui suite, desktop core, runtime storage_reports route](runs/2026-12-07_080503Z_claude-ui_082076f/RUN.md) |
| 2026-12-07 08:05:00 | runtime-admission | `6d02d02` | pass | [R9 A/B: FIFO vs shortest-prompt-first admission, 4 long + 8 short requests (Qwen2.5-0.5B)](runs/2026-12-07_080500Z_runtime-admission_6d02d02/RUN.md) |
| 2026-12-07 08:00:00 | drive-safeguards | `62eb706` | pass | [PC-DRV-8: drive-health on A:, C:, D: (no admin)](runs/2026-12-07_080000Z_drive-safeguards_62eb706/RUN.md) |
| 2026-12-07 07:55:39 | settings-share-e2e | `c03aaf6` | pass | [Settings share codes through a real P2P-AI gateway relay, incl. restart persistence](runs/2026-12-07_075539Z_settings-share-e2e_c03aaf6/RUN.md) |
| 2026-12-07 07:55:34 | settings-lan | `c03aaf6` | pass | [Settings share lookup by code over the LAN protocol (loopback)](runs/2026-12-07_075534Z_settings-lan_c03aaf6/RUN.md) |
| 2026-12-07 07:55:03 | swarm | `35e957e` | pass | [Cloud real-window click-through: split-generation form, screenshot in view (SWM-11)](runs/2026-12-07_075503Z_swarm_35e957e/RUN.md) |
| 2026-12-07 07:54:20 | swarm | `caed411` | pass | [Cloud real-window click-through: split-generation form on the Peer swarm screen (SWM-11)](runs/2026-12-07_075420Z_swarm_caed411/RUN.md) |
| 2026-12-07 07:53:59 | drive-safeguards | `9f0ba74` | pass | [DRV-9 paging guard: nexus-ollama lib + nexus-runtime lib, nns_moe, hot_expert_cache](runs/2026-12-07_075359Z_drive-safeguards_9f0ba74/RUN.md) |
| 2026-12-07 07:53:46 | runtime-latency | `793ad7a` | fail | [nexus-runtime full test suite with the prefix cache on by default (LC-40)](runs/2026-12-07_075346Z_runtime-latency_793ad7a/RUN.md) |
| 2026-12-07 07:52:21 | runtime-prefix-flights | `e2383b9` | pass | [AR-20 prefix flights + counters: runtime_integration suite](runs/2026-12-07_075221Z_runtime-prefix-flights_e2383b9/RUN.md) |
| 2026-12-07 07:51:39 | quality-ai-review-model | `c8e809d` | pass | [Optimization and latency review prompts on a real native model (Gemma 4 E2B Q4_0, nexus-runtime, cloud CPU)](runs/2026-12-07_075139Z_quality-ai-review-model_c8e809d/RUN.md) |
| 2026-12-07 07:50:00 | runtime-prefix-flights | `e2383b9` | pass | [AR-20 prefix flights A/B: 8-request cold burst, flights off vs on (Qwen2.5-0.5B)](runs/2026-12-07_075000Z_runtime-prefix-flights_e2383b9/RUN.md) |
| 2026-12-07 07:46:26 | settings-dict-v2-bench | `0a06c74` | pass | [Settings dictionary v2: candidate measured against v1, then shipped with both tried](runs/2026-12-07_074626Z_settings-dict-v2-bench_0a06c74/RUN.md) |
| 2026-12-07 07:46:09 | claude-ui | `bb6e3b9` | pass | [DIAG-5 Runtime Diagnostics tab: claude-ui suite, typecheck, i18n, desktop core](runs/2026-12-07_074609Z_claude-ui_bb6e3b9/RUN.md) |
| 2026-12-07 07:44:55 | coord-runner-real | `f776a54` | partial | [CWF-14 runner on real local models (Qwen2.5 0.5B, Coder 1.5B)](runs/2026-12-07_074455Z_coord-runner-real_f776a54/RUN.md) |
| 2026-12-07 07:44:46 | coord-runner | `f776a54` | pass | [CWF-14 runner: unit tests + scripted e2e](runs/2026-12-07_074446Z_coord-runner_f776a54/RUN.md) |
| 2026-12-07 07:40:39 | claude-ui-develop-preview | `c8e809d` | pass | [Develop › Quality after-commit re-audit and .gitignore notice, browser preview click-through (10/10)](runs/2026-12-07_074039Z_claude-ui-develop-preview_c8e809d/RUN.md) |
| 2026-12-07 07:40:08 | claude-ui | `c8e809d` | pass | [claude-ui type check + unit tests with quality.head / quality.gitignore](runs/2026-12-07_074008Z_claude-ui_c8e809d/RUN.md) |
| 2026-12-07 07:40:00 | runtime-prefix-instrumentation | `bb30674` | pass | [AR-20 patch A: cold duplicate prefix fills in an 8-request burst (Qwen2.5-0.5B)](runs/2026-12-07_074000Z_runtime-prefix-instrumentation_bb30674/RUN.md) |
| 2026-12-07 07:39:31 | passive-max-steps | `5ecfc13` | pass | [Steps-per-round cap for passive training (train_native + passive)](runs/2026-12-07_073931Z_passive-max-steps_5ecfc13/RUN.md) |
| 2026-12-07 07:39:14 | claude-rust | `c8e809d` | pass | [claude-rust-core lib + parity tests after script families, changelog areas, quality.head and quality.gitignore](runs/2026-12-07_073914Z_claude-rust_c8e809d/RUN.md) |
| 2026-12-07 07:39:04 | claude-ui | `9e11457` | pass | [claude-ui unit tests with LC-64 deferred stream updates](runs/2026-12-07_073904Z_claude-ui_9e11457-2/RUN.md) |
| 2026-12-07 07:39:04 | claude-ui | `9e11457` | pass | [LC-64 chat: streamed text re-rendered at most once per frame, A/B](runs/2026-12-07_073904Z_claude-ui_9e11457/RUN.md) |
| 2026-12-07 07:39:02 | swarm | `17cae8d` | pass | [SWM-11: chat messages and seeded sampling on split generation](runs/2026-12-07_073902Z_swarm_17cae8d/RUN.md) |
| 2026-12-07 07:37:46 | claude-ui-develop-preview | `9e11457` | pass | [DEV-12 Credits compare click-through (browser preview)](runs/2026-12-07_073746Z_claude-ui-develop-preview_9e11457/RUN.md) |
| 2026-12-07 07:37:27 | p2pg-stage-e2e | `9198954` | pass | [ADR-038 E4: real-model NEXUS/C++ stage pairings (qwen2.5 0.5B q8_0)](runs/2026-12-07_073727Z_p2pg-stage-e2e_9198954/RUN.md) |
| 2026-12-07 07:37:27 | claude-ui | `9e11457` | pass | [DEV-12 credit comparison: UI tests](runs/2026-12-07_073727Z_claude-ui_9e11457/RUN.md) |
| 2026-12-07 07:36:56 | claude-rust | `9e11457` | pass | [DEV-12 credit comparison: core lib tests](runs/2026-12-07_073656Z_claude-rust_9e11457/RUN.md) |
| 2026-12-07 07:36:07 | diagnostics | `e64a958` | pass | [DIAG-1/DIAG-4 local diagnostics log and routes: unit, route and regression tests](runs/2026-12-07_073607Z_diagnostics_e64a958/RUN.md) |
| 2026-12-07 07:36:00 | settings-qr-scan | `30f9538` | pass | [QR codes of settings codes decode back to the same code (zxing-cpp)](runs/2026-12-07_073600Z_settings-qr-scan_30f9538/RUN.md) |
| 2026-12-07 07:33:33 | p2pg-stage | `9198954` | pass | [ADR-038 E4: nexus-p2pg vectors + nexus-runtime stage mTLS tests](runs/2026-12-07_073333Z_p2pg-stage_9198954/RUN.md) |
| 2026-12-07 07:32:10 | proxy | `02dc556` | pass | [LC-59: plain streamed chats no longer cut at the 30 s client timeout; nexus-proxy suite](runs/2026-12-07_073210Z_proxy_02dc556/RUN.md) |
| 2026-12-07 07:23:32 | work-loop-real | `b1f13d3` | pass | [CWF-10 real: local models run the 3-thread work loop (Qwen2.5-Coder 1.5B Q8_0, Qwen2.5 0.5B Q8_0), re-run](runs/2026-12-07_072332Z_work-loop-real_b1f13d3/RUN.md) |
| 2026-12-07 07:23:32 | drive-safeguards | `ed7bb10` | pass | [DRV-8 drive temperature and health readings: unit, guard, registry and route tests](runs/2026-12-07_072332Z_drive-safeguards_ed7bb10/RUN.md) |
| 2026-12-07 07:22:40 | swarm | `726be87` | pass | [SWM-11: batched compute inside swarm stages](runs/2026-12-07_072240Z_swarm_726be87/RUN.md) |
| 2026-12-07 07:22:34 | runtime | `3c8c7fb` | pass | [nexus-runtime library tests after adaptive draft length](runs/2026-12-07_072234Z_runtime_3c8c7fb/RUN.md) |
| 2026-12-07 07:20:08 | work-loop-real | `5e82751` | invalid | [INVALID (Harness mistake: the inline python that printed each model's report had a syntax error, so the log lacks the reports. Re-run with a script file follows.): CWF-10 real: local models run the 3-](runs/2026-12-07_072008Z_work-loop-real_5e82751/RUN.md) |
| 2026-12-07 07:19:36 | work-loop | `5e82751` | pass | [CWF-10 work loop: unit tests + scripted 3-thread e2e](runs/2026-12-07_071936Z_work-loop_5e82751/RUN.md) |
| 2026-12-07 07:15:11 | nt16-update-replay | `024bf12` | pass | [NT-16 update replay: lora_native (10 tests incl. CLI replay) + real SmolVLM replay checks](runs/2026-12-07_071511Z_nt16-update-replay_024bf12/RUN.md) |
| 2026-12-07 07:13:05 | docs-model-overview | `01fb43b` | pass | [DOC-12 model-written project overview on a real native model (Gemma 4 E2B Q4_0, nexus-runtime, cloud CPU)](runs/2026-12-07_071305Z_docs-model-overview_01fb43b/RUN.md) |
| 2026-12-07 07:11:59 | runtime-spec | `3c8c7fb` | pass | [Adaptive draft length (min 1 draft on a match) vs fixed k=4 and k=8](runs/2026-12-07_071159Z_runtime-spec_3c8c7fb/RUN.md) |
| 2026-12-07 07:11:50 | drive-safeguards | `2c71a1f` | pass | [DRV-5 hot expert RAM cache: unit, engine and regression tests](runs/2026-12-07_071150Z_drive-safeguards_2c71a1f/RUN.md) |
| 2026-12-07 07:08:50 | quality-ai-review-model | `01fb43b` | pass | [AI security review prompt on a real native model (Gemma 4 E2B Q4_0, nexus-runtime, cloud CPU)](runs/2026-12-07_070850Z_quality-ai-review-model_01fb43b/RUN.md) |
| 2026-12-07 07:08:29 | nt12-replay-determinism | `821f9be` | pass | [NT-12 research: native LoRA training is bit-reproducible (runs, thread counts, resident vs swept)](runs/2026-12-07_070829Z_nt12-replay-determinism_821f9be/RUN.md) |
| 2026-12-07 07:06:07 | swarm | `8827081` | pass | [SWM-17: .nxn profile sharing over swarm topics](runs/2026-12-07_070607Z_swarm_8827081/RUN.md) |
| 2026-12-07 07:04:15 | runtime-nns | `7f8dd79` | pass | [nns_nxn tests incl. .nxn fuzz corpus replay + 20,000 mutations](runs/2026-12-07_070415Z_runtime-nns_7f8dd79/RUN.md) |
| 2026-12-07 07:03:05 | drive-safeguards | `f0504e3` | pass | [DRV-6 ordered reader: unit tests, engine bit-identity, MoE regression](runs/2026-12-07_070305Z_drive-safeguards_f0504e3/RUN.md) |
| 2026-12-07 07:02:20 | claude-rust | `821f9be` | pass | [DEV-20 channels: core lib + channel CLI tests](runs/2026-12-07_070220Z_claude-rust_821f9be/RUN.md) |
| 2026-12-07 07:02:19 | claude-ui | `01fb43b` | pass | [claude-ui unit tests + type check with the Docs model-overview button](runs/2026-12-07_070219Z_claude-ui_01fb43b/RUN.md) |
| 2026-12-07 07:02:18 | runtime-sweep-http | `e158430` | pass | [Sweep HTTP bench on Gemma 4 E2B (real docs, desktop route): ranked till-answered and doubling](runs/2026-12-07_070218Z_runtime-sweep-http_e158430/RUN.md) |
| 2026-12-07 07:02:15 | claude-rust-docs-kit | `01fb43b` | pass | [docs_kit + docs_cli tests with the DOC-12 model-overview prompt](runs/2026-12-07_070215Z_claude-rust-docs-kit_01fb43b/RUN.md) |
| 2026-12-07 07:01:50 | runtime-gemma4-template | `e158430` | pass | [Real Gemma 4 E2B native test after the template-following chat prompt](runs/2026-12-07_070150Z_runtime-gemma4-template_e158430/RUN.md) |
| 2026-12-07 07:01:36 | runtime-gemma4-template | `e158430` | pass | [Gemma 4: tokenizer unit tests + real E2B native test after the template-following chat prompt](runs/2026-12-07_070136Z_runtime-gemma4-template_e158430/RUN.md) |
| 2026-12-07 07:00:05 | shared-prefix-tiles | `e79f082` | pass | [Shared-prefix tiles in the engine: prefill and shared-prompt batch, on vs off](runs/2026-12-07_070005Z_shared-prefix-tiles_e79f082/RUN.md) |
| 2026-12-07 06:59:45 | runtime-latency | `c2f1690` | pass | [Per-token heap allocations in greedy decode (SmolLM2 135M, Qwen2.5 0.5B Q8_0)](runs/2026-12-07_065945Z_runtime-latency_c2f1690/RUN.md) |
| 2026-12-07 06:59:24 | claude-rust-coord-e2e | `f5e5140` | pass | [CWF-8: coord unit tests (inbox rendered, unread view) + MCP e2e + UI suite](runs/2026-12-07_065924Z_claude-rust-coord-e2e_f5e5140/RUN.md) |
| 2026-12-07 06:58:57 | runtime-spec | `d6352ea` | pass | [Adaptive prompt-lookup draft length vs fixed k=4 and k=8](runs/2026-12-07_065857Z_runtime-spec_d6352ea/RUN.md) |
| 2026-12-07 06:58:48 | coord-wake-real | `f5e5140` | pass | [CWF-8 real: coordinator turn message injected into a running answer (Qwen2.5 0.5B), re-run](runs/2026-12-07_065848Z_coord-wake-real_f5e5140/RUN.md) |
| 2026-12-07 06:57:36 | coord-wake-real | `f5e5140` | fail | [CWF-8 real: coordinator turn message injected into a running answer (Qwen2.5 0.5B q8_0 + q4_k_m)](runs/2026-12-07_065736Z_coord-wake-real_f5e5140/RUN.md) |
| 2026-12-07 06:57:15 | runtime-latency | `2d744ab` | pass | [LAT-14 server hop per streamed token: JSON chunk build and channel hop](runs/2026-12-07_065715Z_runtime-latency_2d744ab/RUN.md) |
| 2026-12-07 06:56:28 | swarm | `c6b1f56` | pass | [SWM-11: generate route, two-peer splits, real Qwen3-0.6B three-way](runs/2026-12-07_065628Z_swarm_c6b1f56/RUN.md) |
| 2026-12-07 06:56:15 | train-fixes | `5957343` | pass | [media_signing + lora_train unit tests and lora_native after auto swept mode and key-folder fixes](runs/2026-12-07_065615Z_train-fixes_5957343/RUN.md) |
| 2026-12-07 06:56:11 | nt12-vision-audio-adapters | `5957343` | pass | [NT-12 research: LoRA adapters on vision (SmolVLM 256M) and audio (Voxtral Mini 3B) models](runs/2026-12-07_065611Z_nt12-vision-audio-adapters_5957343/RUN.md) |
| 2026-12-07 06:55:28 | claude-ui-develop-preview | `f0504e3` | pass | [Develop task cards with diffs click-through (DEV-19)](runs/2026-12-07_065528Z_claude-ui-develop-preview_f0504e3/RUN.md) |
| 2026-12-07 06:55:15 | claude-ui | `f0504e3` | pass | [UI tests with Develop task cards with diffs (DEV-19)](runs/2026-12-07_065515Z_claude-ui_f0504e3/RUN.md) |
| 2026-12-07 06:53:00 | claude-ui | `cc629db` | pass | [OGEC-14 Studio speech: UI typecheck, unit tests, Rust endpoint parity](runs/2026-12-07_065300Z_claude-ui_cc629db/RUN.md) |
| 2026-12-07 06:52:22 | claude-ui-settings-preview | `e787f55` | pass | [Settings › Backup export/share/import click-through (browser preview), 13 checks](runs/2026-12-07_065222Z_claude-ui-settings-preview_e787f55/RUN.md) |
| 2026-12-07 06:51:45 | runtime-latency | `6688bd9` | pass | [LAT-9 MoE grouped expert dispatch A/B on DeepSeek-V2-Lite Q4_0 (rejected)](runs/2026-12-07_065145Z_runtime-latency_6688bd9/RUN.md) |
| 2026-12-07 06:51:05 | shared-prefix-tiles | `c4b598c` | pass | [Tiles lab: per-query loop vs chunked multi-query loop over shared pages](runs/2026-12-07_065105Z_shared-prefix-tiles_c4b598c/RUN.md) |
| 2026-12-07 06:50:00 | drive-safeguards | `a87466f` | fail | [DRV-16: slice-run 4 workers x 3 sweeps with per-worker file handles (671B on A:)](runs/2026-12-07_065000Z_drive-safeguards_a87466f/RUN.md) |
| 2026-12-07 06:48:15 | claude-ui | `a80489d` | pass | [claude-ui tests after the allow-list change (QAH-11)](runs/2026-12-07_064815Z_claude-ui_a80489d/RUN.md) |
| 2026-12-07 06:47:39 | claude-rust-links | `a80489d` | pass | [claude-rust lib + parity tests after adding the 33 reference hosts (QAH-11)](runs/2026-12-07_064739Z_claude-rust-links_a80489d/RUN.md) |
| 2026-12-07 06:44:00 | claude-ui | `4d9966d` | pass | [claude-ui full unit suite after CWF-12 reply-budget switch](runs/2026-12-07_064400Z_claude-ui_4d9966d/RUN.md) |
| 2026-12-07 06:43:39 | claude-rust-coord-e2e | `4d9966d` | pass | [CWF-12 reply budget: coord unit tests + 3-process MCP e2e](runs/2026-12-07_064339Z_claude-rust-coord-e2e_4d9966d/RUN.md) |
| 2026-12-07 06:42:49 | runtime-ogec | `2604da3` | pass | [image_diffusion_candle + ogec_video unit tests (tiny-preview decode)](runs/2026-12-07_064249Z_runtime-ogec_2604da3/RUN.md) |
| 2026-12-07 06:42:45 | claude-rust-coord-e2e | `4d9966d` | invalid | [INVALID (Harness mistake: coord_e2e.py was started without the binary path argument, so the e2e never ran. Re-run follows.): CWF-12 reply budget: coord unit tests + 3-process MCP e2e](runs/2026-12-07_064245Z_claude-rust-coord-e2e_4d9966d/RUN.md) |
| 2026-12-07 06:40:44 | swarm | `f203b5c` | pass | [SWM-11 stages across two nodes: synthetic + real Qwen3-0.6B same tokens, scopes, injection](runs/2026-12-07_064044Z_swarm_f203b5c/RUN.md) |
| 2026-12-07 06:39:44 | runtime-spec | `7ad7a61` | pass | [Prompt-lookup speculation, 3 repetitions, after the faster CPU kernels](runs/2026-12-07_063944Z_runtime-spec_7ad7a61/RUN.md) |
| 2026-12-07 06:36:54 | runtime-ogec | `2604da3` | pass | [Video loop with the tiny-preview decoder, moving object, 16 frames](runs/2026-12-07_063654Z_runtime-ogec_2604da3/RUN.md) |
| 2026-12-07 06:34:04 | runtime-ogec | `2604da3` | pass | [Tiny-preview decode: one 512 px SD-Turbo image-to-image frame, banded vs tiny](runs/2026-12-07_063404Z_runtime-ogec_2604da3/RUN.md) |
| 2026-12-07 06:32:09 | shared-prefix-tiles | `4d659af` | pass | [Shared-prefix attention tiles: upper bound from page reuse](runs/2026-12-07_063209Z_shared-prefix-tiles_4d659af/RUN.md) |
| 2026-12-07 06:31:52 | audit-kit-real-sarif | `5cc6059` | pass | [Real scanners SARIF read-back, rerun after the gitleaks CWE-798 mapping (QAH-9)](runs/2026-12-07_063152Z_audit-kit-real-sarif_5cc6059/RUN.md) |
| 2026-12-07 06:31:22 | audit-kit-real-sarif | `ae0614f` | pass | [Real scanners write SARIF that audit findings reads back with CWE ids (QAH-9)](runs/2026-12-07_063122Z_audit-kit-real-sarif_ae0614f/RUN.md) |
| 2026-12-07 06:30:54 | claude-ui-develop-preview | `ae0614f` | pass | [Quality findings, schedule and Work hub click-through (QAH-9/10/12), 37 checks](runs/2026-12-07_063054Z_claude-ui-develop-preview_ae0614f/RUN.md) |
| 2026-12-07 06:30:41 | claude-ui | `ae0614f` | pass | [claude-ui tests after QAH-9/10/12 (findings, schedule, Work hub)](runs/2026-12-07_063041Z_claude-ui_ae0614f/RUN.md) |
| 2026-12-07 06:30:15 | claude-rust-audit-kit | `ae0614f` | pass | [claude-rust core lib tests incl. SARIF findings (QAH-9)](runs/2026-12-07_063015Z_claude-rust-audit-kit_ae0614f/RUN.md) |
| 2026-12-07 06:29:20 | runtime-spec | `763d3c7` | pass | [Speculative decoding re-measured after the faster CPU kernels](runs/2026-12-07_062920Z_runtime-spec_763d3c7/RUN.md) |
| 2026-12-07 06:28:10 | ar12-dispatch | `50a51ca` | pass | [AR-12: matvec_pool dispatch cost vs its per-call allocations](runs/2026-12-07_062810Z_ar12-dispatch_50a51ca/RUN.md) |
| 2026-12-07 06:27:09 | claude-ui-develop-preview | `6688bd9` | pass | [Develop compare click-through (DEV-17)](runs/2026-12-07_062709Z_claude-ui-develop-preview_6688bd9/RUN.md) |
| 2026-12-07 06:26:52 | claude-ui | `6688bd9` | pass | [UI tests with Develop compare (DEV-17)](runs/2026-12-07_062652Z_claude-ui_6688bd9/RUN.md) |
| 2026-12-07 05:53:05 | runtime-sweep-http | `80f9480` | fail | [Sweep HTTP bench on Gemma 4 E2B, stopped after 2 questions: the chat prompt made it reason out loud](runs/2026-12-07_055305Z_runtime-sweep-http_80f9480/RUN.md) |
| 2026-12-07 05:46:38 | audit-kit-links | `9aae12d` | partial | [Reachability of the 81 auditor reference and tool-guide URLs (QAH-3)](runs/2026-12-07_054638Z_audit-kit-links_9aae12d/RUN.md) |
| 2026-12-07 05:46:27 | audit-kit-six-repos | `9aae12d` | pass | [nexus-develop audit plan on the six attached repositories (QAH-2)](runs/2026-12-07_054627Z_audit-kit-six-repos_9aae12d/RUN.md) |
| 2026-12-07 05:46:00 | claude-ui-develop-preview | `9aae12d` | pass | [Develop > Quality and app-wide hubs click-through in the browser preview (QAH-5..8)](runs/2026-12-07_054600Z_claude-ui-develop-preview_9aae12d/RUN.md) |
| 2026-12-07 05:45:43 | claude-ui | `9aae12d` | pass | [claude-ui tests incl. quality.test.ts (pipeline, hubs) and every-method bridge test (QAH)](runs/2026-12-07_054543Z_claude-ui_9aae12d/RUN.md) |
| 2026-12-07 05:45:11 | claude-rust-audit-kit | `9aae12d` | pass | [claude-rust core lib tests incl. audit_kit + quality.plan bridge (QAH)](runs/2026-12-07_054511Z_claude-rust-audit-kit_9aae12d/RUN.md) |
| 2026-12-07 05:31:02 | settings-compression-lab | `e9565f4` | pass | [Can settings reach 16 or 1024 characters? Arena codecs, repeated passes, primed codecs](runs/2026-12-07_053102Z_settings-compression-lab_e9565f4/RUN.md) |
| 2026-12-07 05:30:48 | settings-share-e2e | `e9565f4` | pass | [Share codes end to end through a real P2P-AI gateway relay](runs/2026-12-07_053048Z_settings-share-e2e_e9565f4/RUN.md) |
| 2026-12-07 05:25:11 | claude-ui | `6b7d4a5` | pass | [claude-ui suite with Settings export & share card](runs/2026-12-07_052511Z_claude-ui_6b7d4a5/RUN.md) |
| 2026-12-07 05:24:14 | claude-rust | `6b7d4a5` | pass | [claude-rust-core suite with settings export/share](runs/2026-12-07_052414Z_claude-rust_6b7d4a5/RUN.md) |
| 2026-12-07 05:24:01 | claude-rust-settings-bench | `6b7d4a5` | pass | [nexus-settings bench: codec sizes on four settings samples](runs/2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5/RUN.md) |
| 2026-12-07 05:20:32 | claude-rust-coord-e2e | `bc123cc` | pass | [two-thread MCP end-to-end incl. coordinator digest](runs/2026-12-07_052032Z_claude-rust-coord-e2e_bc123cc/RUN.md) |
| 2026-12-07 05:18:49 | claude-rust-docs-kit | `514d698` | pass | [claude-rust-core suite with thread summary (DOC-13)](runs/2026-12-07_051849Z_claude-rust-docs-kit_514d698/RUN.md) |
| 2026-12-07 05:16:22 | claude-rust | `4385149` | pass | [claude-rust-core suite after merging main (docs panel + CWF-13)](runs/2026-12-07_051622Z_claude-rust_4385149/RUN.md) |
| 2026-12-07 05:14:20 | claude-rust | `9f8d6d6` | pass | [claude-rust-core suite + parity with docs bridge (DOC-10)](runs/2026-12-07_051420Z_claude-rust_9f8d6d6/RUN.md) |
| 2026-12-07 05:14:07 | claude-ui | `9f8d6d6` | pass | [claude-ui suite + typecheck with the Docs panel](runs/2026-12-07_051407Z_claude-ui_9f8d6d6/RUN.md) |
| 2026-12-07 05:13:56 | claude-ui-develop-preview | `9f8d6d6` | pass | [Develop › Docs & summaries click-through in the browser preview (DOC-10/11)](runs/2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6/RUN.md) |
| 2026-12-07 05:11:20 | docs | `a45200b` | fail | [docs tests after the coordinator pages](runs/2026-12-07_051120Z_docs_a45200b/RUN.md) |
| 2026-12-07 05:11:19 | claude-rust-coord-e2e | `a45200b` | pass | [two-thread MCP end-to-end incl. memory import](runs/2026-12-07_051119Z_claude-rust-coord-e2e_a45200b/RUN.md) |
| 2026-12-07 05:11:14 | claude-rust | `a45200b` | pass | [coord unit tests incl. memory import](runs/2026-12-07_051114Z_claude-rust_a45200b/RUN.md) |
| 2026-12-07 05:06:38 | docs-kit-six-repos | `4e89154` | pass | [nexus-develop docs on all six project repositories (check, summary, roadmap parity, memory verify)](runs/2026-12-07_050638Z_docs-kit-six-repos_4e89154/RUN.md) |
| 2026-12-07 05:06:23 | claude-rust-docs-kit | `4e89154` | pass | [claude-rust-core suite with docs_kit + docs_cli (DOC-1..9)](runs/2026-12-07_050623Z_claude-rust-docs-kit_4e89154/RUN.md) |
| 2026-12-07 04:45:36 | claude-ui | `eeabca5` | pass | [coord + views-bridge UI tests (final commit)](runs/2026-12-07_044536Z_claude-ui_eeabca5/RUN.md) |
| 2026-12-07 04:45:35 | claude-rust | `eeabca5` | pass | [coord unit tests (final commit)](runs/2026-12-07_044535Z_claude-rust_eeabca5/RUN.md) |
| 2026-12-07 04:45:35 | claude-rust-coord-e2e | `eeabca5` | pass | [two-thread MCP end-to-end (final commit)](runs/2026-12-07_044535Z_claude-rust-coord-e2e_eeabca5/RUN.md) |
| 2026-12-07 04:45:27 | claude-ui-develop-preview | `eeabca5` | pass | [Coordinator panel click-through in the browser preview (final commit)](runs/2026-12-07_044527Z_claude-ui-develop-preview_eeabca5/RUN.md) |
| 2026-12-07 04:44:32 | claude-ui-develop-preview | `2ec35a1` | pass | [Coordinator panel click-through in the browser preview](runs/2026-12-07_044432Z_claude-ui-develop-preview_2ec35a1/RUN.md) |
| 2026-12-07 04:43:50 | claude-ui | `2ec35a1` | pass | [re-run of the one failed UI test after adding coord calls to it](runs/2026-12-07_044350Z_claude-ui_2ec35a1/RUN.md) |
| 2026-12-07 04:42:51 | claude-rust | `2ec35a1` | pass | [claude-rust core lib + parity tests with coord bridge methods](runs/2026-12-07_044251Z_claude-rust_2ec35a1/RUN.md) |
| 2026-12-07 04:42:37 | claude-ui | `2ec35a1` | fail | [claude-ui unit tests with the Coordinator panel](runs/2026-12-07_044237Z_claude-ui_2ec35a1/RUN.md) |
| 2026-12-07 04:37:51 | project-memory | `cc2357f` | pass | [Project memory snapshot: sync tool security tests, check, gitleaks](runs/2026-12-07_043751Z_project-memory_cc2357f/RUN.md) |
| 2026-12-07 04:35:21 | claude-rust | `7ea9af9` | pass | [coord + develop unit tests incl. coord::portable](runs/2026-12-07_043521Z_claude-rust_7ea9af9/RUN.md) |
| 2026-12-07 04:32:56 | claude-rust-coord-e2e | `f682042` | pass | [two-thread MCP end-to-end of coordinator workflows](runs/2026-12-07_043256Z_claude-rust-coord-e2e_f682042/RUN.md) |
| 2026-12-07 04:32:53 | claude-rust | `f682042` | pass | [coord + develop unit tests after CWF-1..7](runs/2026-12-07_043253Z_claude-rust_f682042/RUN.md) |
| 2026-12-07 04:32:10 | lora-set-adapter | `1524579` | pass | [lora_native tests incl. set_adapter_tensors (NT-12 lab helper)](runs/2026-12-07_043210Z_lora-set-adapter_1524579/RUN.md) |
| 2026-12-07 04:17:00 | runtime-sweep-http | `80f9480` | partial | [Sweep modes through POST /v1/nexus/sweep/run on real docs, Qwen2.5 0.5B (cloud CPU)](runs/2026-12-07_041700Z_runtime-sweep-http_80f9480/RUN.md) |
| 2026-12-07 04:16:34 | runtime-sweep-parse | `80f9480` | pass | [sweep_exec unit tests after the reasoning-marker parse fix](runs/2026-12-07_041634Z_runtime-sweep-parse_80f9480/RUN.md) |
| 2026-12-07 04:05:00 | runtime-latency | `beccd10` | pass | [LAT-9 real DeepSeek-V2-Lite decode: MLA heads on pool vs scoped threads](runs/2026-12-07_040500Z_runtime-latency_beccd10/RUN.md) |
| 2026-12-07 04:02:42 | runtime-ogec | `90d925d` | pass | [OGEC-9b box strength 0.2 on the still and pan clips, 8 frames](runs/2026-12-07_040242Z_runtime-ogec_90d925d/RUN.md) |
| 2026-12-07 04:02:26 | runtime-ogec | `90d925d` | pass | [OGEC-9b trail score: box strength 0.5 / 0.3 / 0.2 and 384 px boxes](runs/2026-12-07_040226Z_runtime-ogec_90d925d/RUN.md) |
| 2026-12-07 03:53:30 | runtime-ogec | `90d925d` | pass | [OGEC-9b trail idea: refine boxes at strength 0.2 (keyframe 0.5), 16 frames](runs/2026-12-07_035330Z_runtime-ogec_90d925d/RUN.md) |
| 2026-12-07 03:52:01 | router9 | `e23c014` | pass | [nexus-router9 unit tests after candidate and keeper fixes](runs/2026-12-07_035201Z_router9_e23c014/RUN.md) |
| 2026-12-07 03:50:00 | runtime-latency | `52d55d2` | pass | [LAT-9 MLA heads on the matvec pool vs scoped threads (synthetic DeepSeek-V2)](runs/2026-12-07_035000Z_runtime-latency_52d55d2/RUN.md) |
| 2026-12-07 03:47:10 | runtime-latency | `52d55d2` | pass | [LAT-9 MLA heads on the pool: runtime lib + MLA/MoE batch + slices suites](runs/2026-12-07_034710Z_runtime-latency_52d55d2/RUN.md) |
| 2026-12-07 03:44:06 | router9-bench | `2c7dc1b` | pass | [PC GPU rerun of the warm pool with the GPU-fit fix (7900 XT)](runs/2026-12-07_034406Z_router9-bench_2c7dc1b/RUN.md) |
| 2026-12-07 03:40:14 | claude-ui | `1524579` | pass | [LAT-D1 claude-ui browser smoke (demo bridge, both themes)](runs/2026-12-07_034014Z_claude-ui_1524579/RUN.md) |
| 2026-12-07 03:39:55 | claude-ui | `1524579` | pass | [LAT-D1 claude-ui unit tests](runs/2026-12-07_033955Z_claude-ui_1524579/RUN.md) |
| 2026-12-07 03:39:15 | runtime-ogec | `90d925d` | pass | [OGEC-9b trail idea: 384 px refine boxes, 16 frames](runs/2026-12-07_033915Z_runtime-ogec_90d925d/RUN.md) |
| 2026-12-07 03:39:07 | claude-rust-local-mcp-real | `74be271` | pass | [Real reference MCP servers after the Session refactor (DEV-36c), variable exported](runs/2026-12-07_033907Z_claude-rust-local-mcp-real_74be271/RUN.md) |
| 2026-12-07 03:38:43 | claude-ui | `74be271` | pass | [UI tests with the low-integrity isolation label (DEV-36c)](runs/2026-12-07_033843Z_claude-ui_74be271/RUN.md) |
| 2026-12-07 03:38:39 | claude-rust-winsandbox-check | `74be271` | pass | [Windows type-check of win_sandbox.rs and a replica of the Session low-integrity branch (x86_64-pc-windows-msvc)](runs/2026-12-07_033839Z_claude-rust-winsandbox-check_74be271/RUN.md) |
| 2026-12-07 03:38:39 | claude-rust-local-mcp-real | `74be271` | invalid | [INVALID (NEXUS_REAL_LOCAL_MCP was given with --env, which the recorder does not pass to the test; the test printed its skip line and finished in 0.00 s. Rerun with the variable exported.): Real refere](runs/2026-12-07_033839Z_claude-rust-local-mcp-real_74be271/RUN.md) |
| 2026-12-07 03:38:26 | claude-rust | `74be271` | pass | [Core tests with Windows low-integrity planning (DEV-36c)](runs/2026-12-07_033826Z_claude-rust_74be271/RUN.md) |
| 2026-12-07 03:35:10 | nt12-diloco | `1524579` | pass | [NT-12 research: DiLoCo-style rare sharing vs every-step sharing, Qwen 2.5 0.5B, 4 workers with separate facts](runs/2026-12-07_033510Z_nt12-diloco_1524579/RUN.md) |
| 2026-12-07 03:33:00 | claude-ui | `1524579` | pass | [LAT-D1 chat render benchmark: 50-turn chat, memoised messages vs before](runs/2026-12-07_033300Z_claude-ui_1524579/RUN.md) |
| 2026-12-07 03:32:53 | drive-safeguards | `1524579` | pass | [DRV-14: Windows type-check of resource_monitor.rs with the drive guards](runs/2026-12-07_033253Z_drive-safeguards_1524579/RUN.md) |
| 2026-12-07 03:31:47 | swarm | `6f7ea5e` | pass | [nexus-swarm suite after the STUN address-family fix](runs/2026-12-07_033147Z_swarm_6f7ea5e/RUN.md) |
| 2026-12-07 03:31:34 | claude-ui-develop-preview | `1524579` | pass | [Develop read-aloud click-through (DEV-29b)](runs/2026-12-07_033134Z_claude-ui-develop-preview_1524579/RUN.md) |
| 2026-12-07 03:31:22 | claude-ui | `1524579` | pass | [UI tests with read aloud (DEV-29b)](runs/2026-12-07_033122Z_claude-ui_1524579/RUN.md) |
| 2026-12-07 03:30:56 | claude-rust | `1524579` | pass | [Core tests with read aloud (DEV-29b): voice.speak, speech WAV checks, binary replies](runs/2026-12-07_033056Z_claude-rust_1524579/RUN.md) |
| 2026-12-07 03:30:32 | drive-safeguards | `1524579` | pass | [DRV-14 resource guard (RAM/CPU monitor) and its wiring](runs/2026-12-07_033032Z_drive-safeguards_1524579/RUN.md) |
| 2026-12-07 03:28:57 | runtime-cpu-kernels | `fbda864` | pass | [Auto per-machine exact decode pick vs fixed settings, cloud](runs/2026-12-07_032857Z_runtime-cpu-kernels_fbda864/RUN.md) |
| 2026-12-07 03:28:08 | runtime-ogec | `90d925d` | pass | [OGEC-9b trail idea: refine boxes at strength 0.3 (keyframe 0.5), 16 frames](runs/2026-12-07_032808Z_runtime-ogec_90d925d/RUN.md) |
| 2026-12-07 03:28:00 | swarm | `01aac3c` | pass | [SWM-13: two-node NAT run on one PC (Windows host + Podman VM), relay-only success](runs/2026-12-07_032800Z_swarm_01aac3c/RUN.md) |
| 2026-12-07 03:05:56 | swarm | `5aa1f18` | pass | [nexus-swarm suite + runtime swarm unit tests with NEXUS_SWARM_PRIVATE_SERVERS](runs/2026-12-07_030556Z_swarm_5aa1f18/RUN.md) |
| 2026-12-06 22:53:01 | runtime-ogec | `6c0d66c` | pass | [OGEC-9b trail score: swept area vs a painting of the background alone](runs/2026-12-06_225301Z_runtime-ogec_6c0d66c/RUN.md) |
| 2026-12-06 22:52:41 | runtime-ogec | `6c0d66c` | pass | [OGEC-9b model-free proxy matrix (3 clips x 5 loop settings)](runs/2026-12-06_225241Z_runtime-ogec_6c0d66c/RUN.md) |
| 2026-12-06 22:39:26 | runtime-ogec | `12c8ddf` | pass | [OGEC-9b loop with painted context, moving object, 16 frames](runs/2026-12-06_223926Z_runtime-ogec_12c8ddf/RUN.md) |
| 2026-12-06 22:24:03 | runtime-ogec | `bd267c8` | pass | [OGEC-9b loop (outlier + memory + settle), moving object, 16 frames](runs/2026-12-06_222403Z_runtime-ogec_bd267c8/RUN.md) |
| 2026-12-06 22:17:34 | runtime-ogec | `bd267c8` | pass | [OGEC-9b baseline: OGEC-9 loop, moving object, 16 frames](runs/2026-12-06_221734Z_runtime-ogec_bd267c8/RUN.md) |
| 2026-12-06 22:10:00 | runtime-latency | `7cf0781` | pass | [PC decode re-check of exact hsum variants 0/1/rows](runs/2026-12-06_221000Z_runtime-latency_7cf0781/RUN.md) |
| 2026-12-06 21:59:30 | nxu-verify-nexus-base | `fd60bc0` | pass | [update verify accepts a .nexus base (NT-14 follow-up) + lora_native and nxu regression](runs/2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0/RUN.md) |
| 2026-12-06 21:56:33 | drive-safeguards | `fd60bc0` | pass | [DRV-16: slice-run workers use their own file handles](runs/2026-12-06_215633Z_drive-safeguards_fd60bc0/RUN.md) |
| 2026-12-06 21:54:33 | runtime-ogec | `9c3bf8a` | pass | [OGEC-9b loop with outlier check + settle pass + background memory, 3 clips at 512 px](runs/2026-12-06_215433Z_runtime-ogec_9c3bf8a/RUN.md) |
| 2026-12-06 21:46:14 | runtime-cpu-kernels | `1b28e76` | pass | [exact decode: per-block vs 8-rows vs 8-blocks horizontal sums, cloud A/B](runs/2026-12-06_214614Z_runtime-cpu-kernels_1b28e76/RUN.md) |
| 2026-12-06 21:43:57 | runtime-cpu-kernels | `ff5e674` | invalid | [INVALID (Harness bug: a leftover print from the two-setting version raised KeyError after the first model. Only Granite 4 1B finished (0: 8.95, 1: 10.29, rows: 11.42 tok/s, same tokens); rerun after t](runs/2026-12-06_214357Z_runtime-cpu-kernels_ff5e674/RUN.md) |
| 2026-12-06 21:37:32 | ar07-swa-reclaim | `248e015` | pass | [AR-07 on real Gemma 4 E2B: KV memory and tokens, reclaim off vs on (fixed token check)](runs/2026-12-06_213732Z_ar07-swa-reclaim_248e015/RUN.md) |
| 2026-12-06 21:34:17 | runtime-ogec | `08ac318` | pass | [OGEC-9b baseline: per-frame SD-Turbo, moving-object clip](runs/2026-12-06_213417Z_runtime-ogec_08ac318/RUN.md) |
| 2026-12-06 21:30:29 | runtime-ogec | `08ac318` | pass | [OGEC-9b baseline: OGEC-9 loop (outlier check off), moving-object clip](runs/2026-12-06_213029Z_runtime-ogec_08ac318/RUN.md) |
| 2026-12-06 21:29:44 | ar07-swa-reclaim | `adc4d12` | invalid | [INVALID (The script read generated_token_ids, which run --json does not emit (it is token_ids), so same_tokens compared None with None. The KV byte figures are valid; the token comparison is not.): AR](runs/2026-12-06_212944Z_ar07-swa-reclaim_adc4d12/RUN.md) |
| 2026-12-06 21:26:59 | ar07-swa-reclaim | `c845322` | pass | [AR-07 reclaim: bit identity and fail-closed tests, plus regression suites with reclaim on](runs/2026-12-06_212659Z_ar07-swa-reclaim_c845322/RUN.md) |
| 2026-12-06 21:18:09 | runtime-ogec | `08ac318` | pass | [OGEC-9b loop with outlier check, 3 clips at 512 px (SD-Turbo + proxy)](runs/2026-12-06_211809Z_runtime-ogec_08ac318/RUN.md) |
| 2026-12-06 21:05:26 | ar-c4-cost-gate | `de4fe59` | pass | [AR-C4: cloud host disk speed vs NXWP decode (cost gate)](runs/2026-12-06_210526Z_ar-c4-cost-gate_de4fe59/RUN.md) |
| 2026-12-06 21:04:17 | ar06-ledger | `de4fe59` | pass | [AR-06: shared-prefix batch under tight vs loose KV budget](runs/2026-12-06_210417Z_ar06-ledger_de4fe59/RUN.md) |
| 2026-12-06 21:03:21 | ar06-ledger | `de4fe59` | pass | [AR-06: scheduler page charge vs unique KV pages with a shared prefix](runs/2026-12-06_210321Z_ar06-ledger_de4fe59/RUN.md) |
| 2026-12-06 21:02:39 | runtime-ogec | `5ffccd8` | partial | [nexus-runtime full test suite after OGEC-6c (1283 passed, 2 pre-existing failures)](runs/2026-12-06_210239Z_runtime-ogec_5ffccd8/RUN.md) |
| 2026-12-06 21:01:08 | runtime-ogec | `5ffccd8` | pass | [OGEC-6c over HTTP: VITS speech routes (16 checks), Parler routes unchanged (19 checks), OGEC + speech unit tests](runs/2026-12-06_210108Z_runtime-ogec_5ffccd8/RUN.md) |
| 2026-12-06 21:00:46 | runtime-ogec | `5ffccd8` | pass | [OGEC-6c VITS voice: parity with the reference, speed, streaming, Whisper WER vs eSpeak phonemes and vs Parler](runs/2026-12-06_210046Z_runtime-ogec_5ffccd8/RUN.md) |
| 2026-12-06 21:00:00 | runtime-latency | `ffa8190` | partial | [PC latency round 3: LAT-11 and transposed hsum A/B, tests](runs/2026-12-06_210000Z_runtime-latency_ffa8190-2/RUN.md) |
| 2026-12-06 21:00:00 | runtime-latency | `ffa8190` | pass | [Combined LAT-11 + transposed hsum vs both off (cloud 4 vCPU)](runs/2026-12-06_210000Z_runtime-latency_ffa8190/RUN.md) |
| 2026-12-06 20:56:46 | nt14-671b-train | `eb52584` | partial | [NT-14: full-roles LoRA adapter on DeepSeek-V3 671B, native, PC CPU (run 2 after header cap fix)](runs/2026-12-06_205646Z_nt14-671b-train_eb52584/RUN.md) |
| 2026-12-06 20:52:42 | runtime-kv-store | `fee0ae5` | pass | [Compressed KV final check (block decode + F16C)](runs/2026-12-06_205242Z_runtime-kv-store_fee0ae5/RUN.md) |
| 2026-12-06 20:50:13 | runtime-kv-store | `fee0ae5` | pass | [Prefill vs decode split: block decode + F16C](runs/2026-12-06_205013Z_runtime-kv-store_fee0ae5/RUN.md) |
| 2026-12-06 20:48:15 | runtime | `c2d67a3` | fail | [nexus-runtime + nexus-ternary-kernels suites with the transposed hsum exact kernels](runs/2026-12-06_204815Z_runtime_c2d67a3/RUN.md) |
| 2026-12-06 20:45:23 | runtime-kv-store | `a4cc9c5` | pass | [Prefill vs decode split after block decode](runs/2026-12-06_204523Z_runtime-kv-store_a4cc9c5/RUN.md) |
| 2026-12-06 20:42:50 | claude-ui-develop-preview | `1288574` | pass | [Develop dictation click-through (DEV-29), Chromium fake microphone](runs/2026-12-06_204250Z_claude-ui-develop-preview_1288574/RUN.md) |
| 2026-12-06 20:42:27 | claude-ui | `1288574` | pass | [UI tests with dictation (DEV-29)](runs/2026-12-06_204227Z_claude-ui_1288574/RUN.md) |
| 2026-12-06 20:42:22 | claude-rust | `1288574` | pass | [Core tests with dictation (DEV-29): voice bridge, WAV checks, raw HTTP bodies](runs/2026-12-06_204222Z_claude-rust_1288574/RUN.md) |
| 2026-12-06 20:36:51 | runtime-kv-store | `dc3e93e` | pass | [Long-prompt time split: prefill vs decode per KV dtype](runs/2026-12-06_203651Z_runtime-kv-store_dc3e93e/RUN.md) |
| 2026-12-06 20:36:42 | runtime-latency | `32cba3b` | pass | [LAT-11 prefill attention all items: runtime lib + batched suites](runs/2026-12-06_203642Z_runtime-latency_32cba3b/RUN.md) |
| 2026-12-06 20:36:41 | swarm | `0a2c593` | pass | [Cloud click-through re-run after the kill-switch wait fix (SWM-13)](runs/2026-12-06_203641Z_swarm_0a2c593/RUN.md) |
| 2026-12-06 20:36:06 | runtime-gemma4-26b-pc | `3146d2b` | pass | [Real Gemma 4 26B-A4B natively on the owner's PC, CPU, with llama.cpp comparison](runs/2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b/RUN.md) |
| 2026-12-06 20:33:27 | runtime-kv-store | `dc3e93e` | pass | [f16 KV with F16C row decode](runs/2026-12-06_203327Z_runtime-kv-store_dc3e93e/RUN.md) |
| 2026-12-06 20:33:25 | swarm | `71bf439` | pass | [PC desktop click-through of the Peer swarm screen (SWM-10/SWM-13)](runs/2026-12-06_203325Z_swarm_71bf439/RUN.md) |
| 2026-12-06 20:30:59 | claude-ui | `96a6cd6` | pass | [claude-ui tests after isolation labels (DEV-36b)](runs/2026-12-06_203059Z_claude-ui_96a6cd6/RUN.md) |
| 2026-12-06 20:30:58 | claude-rust-winjob-check | `96a6cd6` | pass | [Windows type check of the local connector Job Object code (DEV-36b)](runs/2026-12-06_203058Z_claude-rust-winjob-check_96a6cd6/RUN.md) |
| 2026-12-06 20:30:47 | claude-rust | `96a6cd6` | pass | [claude-rust-core tests after macOS/Windows local connector isolation (DEV-36b)](runs/2026-12-06_203047Z_claude-rust_96a6cd6/RUN.md) |
| 2026-12-06 20:27:02 | runtime-kv-store | `ddcdbd1` | pass | [Compressed KV after parallel head split (rebuilt binaries)](runs/2026-12-06_202702Z_runtime-kv-store_ddcdbd1/RUN.md) |
| 2026-12-06 20:26:36 | runtime-ollama-compat | `7cb9901` | pass | [Ollama compatibility for direct-load models](runs/2026-12-06_202636Z_runtime-ollama-compat_7cb9901/RUN.md) |
| 2026-12-06 20:25:40 | claude-ui | `9dd0c17` | pass | [Local connector UI tests after licence label change (DEV-36)](runs/2026-12-06_202540Z_claude-ui_9dd0c17/RUN.md) |
| 2026-12-06 20:24:30 | claude-ui-develop-preview | `e60be9e` | pass | [Preview click-through: local connectors (DEV-36), results and screenshots](runs/2026-12-06_202430Z_claude-ui-develop-preview_e60be9e/RUN.md) |
| 2026-12-06 20:24:00 | claude-ui-develop-preview | `e60be9e` | pass | [Preview click-through: local connectors (DEV-36)](runs/2026-12-06_202400Z_claude-ui-develop-preview_e60be9e/RUN.md) |
| 2026-12-06 20:23:48 | claude-ui | `e60be9e` | pass | [claude-ui tests with local connectors (DEV-36)](runs/2026-12-06_202348Z_claude-ui_e60be9e/RUN.md) |
| 2026-12-06 20:23:34 | claude-rust-local-mcp-real | `e60be9e` | pass | [Real npm and PyPI MCP servers inside bubblewrap (DEV-36)](runs/2026-12-06_202334Z_claude-rust-local-mcp-real_e60be9e/RUN.md) |
| 2026-12-06 20:23:12 | claude-rust | `e60be9e` | pass | [claude-rust-core tests with local connectors (DEV-36)](runs/2026-12-06_202312Z_claude-rust_e60be9e/RUN.md) |
| 2026-12-06 20:21:08 | runtime-kv-store | `ddcdbd1` | invalid | [INVALID (The test uses target/release binaries, which were built at 20:12 UTC before commit ddcdbd1 changed the attention code. Numbers measure the old binary, not ddcdbd1.): Compressed KV after paral](runs/2026-12-06_202108Z_runtime-kv-store_ddcdbd1/RUN.md) |
| 2026-12-06 20:20:04 | licence | `4233c8d` | pass | [LIC-10b regression: full nexus-proxy and nexus-p2p-profile test suites](runs/2026-12-06_202004Z_licence_4233c8d/RUN.md) |
| 2026-12-06 20:19:58 | licence | `4233c8d` | pass | [LIC-10b unit: shared licence-pool shape, proxy check, runtime pool check](runs/2026-12-06_201958Z_licence_4233c8d/RUN.md) |
| 2026-12-06 20:19:55 | licence | `4233c8d` | pass | [LIC-10b live: runtime honours nexus_licence_pool on a real GGUF (8 checks)](runs/2026-12-06_201955Z_licence_4233c8d/RUN.md) |
| 2026-12-06 20:19:38 | runtime-cpu-kernels | `c2d67a3` | pass | [Transposed 8-way hsum in exact Q8_0 kernels: A/B on real models](runs/2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3/RUN.md) |
| 2026-12-06 20:19:29 | swarm | `3f2bc9d` | pass | [Cloud real-window click-through of the Peer swarm screen (SWM-10/SWM-13)](runs/2026-12-06_201929Z_swarm_3f2bc9d/RUN.md) |
| 2026-12-06 20:17:41 | runtime-nns | `c2bb0e2` | pass | [nexus-runtime run prints elastic counters (Granite, 2-bit sidecar)](runs/2026-12-06_201741Z_runtime-nns_c2bb0e2/RUN.md) |
| 2026-12-06 20:15:13 | router9-runtime | `d5dcfb6` | pass | [NEXUS runtime as a 9router provider (live, Qwen2.5 0.5B GGUF)](runs/2026-12-06_201513Z_router9-runtime_d5dcfb6/RUN.md) |
| 2026-12-06 20:15:00 | runtime-latency | `92d821f` | pass | [LAT-11 prefill attention all items: interleaved A/B (cloud 4 vCPU)](runs/2026-12-06_201500Z_runtime-latency_92d821f/RUN.md) |
| 2026-12-06 20:14:49 | drive-safeguards | `3146d2b` | pass | [DRV-15 part 2: composite store copies, compaction and .nxu writes under the drive write guard](runs/2026-12-06_201449Z_drive-safeguards_3146d2b/RUN.md) |
| 2026-12-06 20:12:05 | runtime-kv-store | `cbbbe93` | pass | [f16 KV with branch-free half decode: real models](runs/2026-12-06_201205Z_runtime-kv-store_cbbbe93/RUN.md) |
| 2026-12-06 20:12:04 | nt12-secure-agg | `3146d2b` | pass | [NT-12 research: secure aggregation (pairwise masking) cost and robustness cost](runs/2026-12-06_201204Z_nt12-secure-agg_3146d2b/RUN.md) |
| 2026-12-06 11:52:05 | router9 | `3b5b996` | pass | [nexus-router9 unit tests after GPU pool fit fix](runs/2026-12-06_115205Z_router9_3b5b996/RUN.md) |
| 2026-12-06 11:48:00 | drive-safeguards | `acfd9f9` | pass | [DRV-16 single-reader slice-run on the owner's PC (671B, 3 sweeps, workers 1)](runs/2026-12-06_114800Z_drive-safeguards_acfd9f9/RUN.md) |
| 2026-12-06 11:30:55 | nxu-header-cap | `ea9dbd0` | pass | [nxu unit tests after raising the header cap to 512 KiB (NT-14)](runs/2026-12-06_113055Z_nxu-header-cap_ea9dbd0/RUN.md) |
| 2026-12-06 11:24:26 | runtime-ar18-probe | `6e732fd` | pass | [AR-18 probe with global prefill budget 32](runs/2026-12-06_112426Z_runtime-ar18-probe_6e732fd/RUN.md) |
| 2026-12-06 11:23:00 | router9-bench | `8b94fd5` | partial | [PC GPU benchmark on 8 local Ollama models (7900 XT 20 GB, 96 GB RAM)](runs/2026-12-06_112300Z_router9-bench_8b94fd5/RUN.md) |
| 2026-12-06 11:19:42 | runtime-gemma4-e2b | `555e0bb` | pass | [Gemma 4 E2B after merging the grouped q/k/v latency change](runs/2026-12-06_111942Z_runtime-gemma4-e2b_555e0bb/RUN.md) |
| 2026-12-06 11:18:22 | runtime-ar18-probe | `bfe25cd` | pass | [AR-18 probe baseline: stream slowdown during 4 long prefills](runs/2026-12-06_111822Z_runtime-ar18-probe_bfe25cd/RUN.md) |
| 2026-12-06 11:18:09 | drive-safeguards | `99639ee` | pass | [DRV-15 follow-up: job server tests no longer depend on 16 GiB free](runs/2026-12-06_111809Z_drive-safeguards_99639ee/RUN.md) |
| 2026-12-06 11:17:27 | runtime | `555e0bb` | fail | [Regression after native Gemma 4 (no-fail-fast)](runs/2026-12-06_111727Z_runtime_555e0bb/RUN.md) |
| 2026-12-06 11:17:17 | runtime-ar18-probe | `78be8e0` | invalid | [INVALID (Probe script bug: expected 16 SSE chunks, but the server coalesces tokens into few chunks; no measurement taken.): AR-18 probe baseline: decode gaps during 4 long prefills](runs/2026-12-06_111717Z_runtime-ar18-probe_78be8e0/RUN.md) |
| 2026-12-06 11:16:31 | runtime-ar03 | `99639ee` | pass | [AR-03 probe: cost of per-token attention allocations](runs/2026-12-06_111631Z_runtime-ar03_99639ee/RUN.md) |
| 2026-12-06 11:11:47 | runtime-spec-probe | `42d9424` | pass | [AR-10 auto-off: speculation probe re-run](runs/2026-12-06_111147Z_runtime-spec-probe_42d9424/RUN.md) |
| 2026-12-06 11:11:41 | runtime | `555e0bb` | fail | [Regression after native Gemma 4 E2B/E4B and 26B-A4B MoE](runs/2026-12-06_111141Z_runtime_555e0bb/RUN.md) |
| 2026-12-06 11:06:49 | runtime-gemma4-moe | `533da8d` | pass | [Gemma 4 26B-A4B MoE layout on a synthetic model vs float64 reference](runs/2026-12-06_110649Z_runtime-gemma4-moe_533da8d/RUN.md) |
| 2026-12-06 11:02:14 | runtime-spec-probe | `0eb4ba5` | pass | [AR-10 probe: speculation cost when drafts fail](runs/2026-12-06_110214Z_runtime-spec-probe_0eb4ba5/RUN.md) |
| 2026-12-06 10:55:55 | runtime-confidence | `f7acfe0` | fail | [nexus-runtime + nexus-weightpack test suites after confidence and delta mode](runs/2026-12-06_105555Z_runtime-confidence_f7acfe0/RUN.md) |
| 2026-12-06 10:53:34 | runtime-confidence | `788fb13` | pass | [L9 confidence signal on the real engine](runs/2026-12-06_105334Z_runtime-confidence_788fb13/RUN.md) |
| 2026-12-06 10:50:16 | runtime-gemma4-e2b | `3d6de58` | pass | [runtime-gemma4-e2b](runs/2026-12-06_105016Z_runtime-gemma4-e2b_3d6de58/RUN.md) |
| 2026-12-06 10:49:58 | runtime-gemma4-e2b | `3d6de58` | pass | [runtime-gemma4-e2b](runs/2026-12-06_104958Z_runtime-gemma4-e2b_3d6de58/RUN.md) |
| 2026-12-06 10:46:51 | runtime-gemma4-e2b | `3d6de58` | pass | [runtime-gemma4-e2b](runs/2026-12-06_104651Z_runtime-gemma4-e2b_3d6de58/RUN.md) |
| 2026-12-06 10:44:00 | weightpack-delta | `7cfd133` | pass | [NXWP --base delta: real SmolLM2-135M instruct vs base](runs/2026-12-06_104400Z_weightpack-delta_7cfd133/RUN.md) |
| 2026-12-06 10:41:10 | weightpack-delta | `8a7818b` | pass | [NXWP on a fine-tune: plain vs XOR delta against its base](runs/2026-12-06_104110Z_weightpack-delta_8a7818b/RUN.md) |
| 2026-12-06 10:35:00 | runtime-latency | `4b2c92c` | pass | [PC latency round 2: A/B of LAT-21/22/8, served pacing, LAT-10 prototype, lib + race tests](runs/2026-12-06_103500Z_runtime-latency_4b2c92c/RUN.md) |
| 2026-12-06 10:29:36 | runtime-latency | `4c7eaf8` | pass | [Re-run of the tests the latency speed-up affected (mpi_inject_http, cube_undo, mpx_rewind_branch) x5](runs/2026-12-06_102936Z_runtime-latency_4c7eaf8/RUN.md) |
| 2026-12-06 10:25:04 | runtime-q4h | `528e17f` | fail | [Q4_0H vs Q4_0 perplexity on real models](runs/2026-12-06_102504Z_runtime-q4h_528e17f/RUN.md) |
| 2026-12-06 10:17:50 | runtime-q4h | `328ba89` | fail | [Q4_0H: kernels, ollama, runtime test suites (no-fail-fast)](runs/2026-12-06_101750Z_runtime-q4h_328ba89/RUN.md) |
| 2026-12-06 10:13:07 | runtime-q4h | `328ba89` | fail | [Q4_0H: kernels, ollama, runtime test suites](runs/2026-12-06_101307Z_runtime-q4h_328ba89/RUN.md) |
| 2026-12-06 10:08:19 | runtime-q4h | `328ba89` | invalid | [INVALID (Build ran out of disk (linker bus error); no tests ran. Re-run with CARGO_PROFILE_DEV_DEBUG=0 after clearing target/debug.): Q4_0H: kernels, ollama, runtime test suites](runs/2026-12-06_100819Z_runtime-q4h_328ba89/RUN.md) |
| 2026-12-06 10:04:07 | runtime-latency | `0f03178` | fail | [Latency rounds merged + scheduler pacing (LAT-23): runtime, kernels, proxy, router9 tests](runs/2026-12-06_100407Z_runtime-latency_0f03178/RUN.md) |
| 2026-12-06 09:40:30 | runtime-latency | `2d67212` | fail | [Latency rounds merged (cloud round 2 + PC round 1): runtime + kernels + proxy + router9 tests](runs/2026-12-06_094030Z_runtime-latency_2d67212/RUN.md) |
| 2026-12-06 09:24:21 | runtime-latency | `2198145` | fail | [LAT round 2 + LAT-23: nexus-runtime + kernels tests](runs/2026-12-06_092421Z_runtime-latency_2198145/RUN.md) |
| 2026-12-06 09:20:00 | runtime-latency | `b986b1f` | pass | [LAT-16 round 1: LM-head skip, 2 shards per thread, pool cache lines, RoPE cache vs main fc5528c6 on the owner's PC](runs/2026-12-06_092000Z_runtime-latency_b986b1f/RUN.md) |
| 2026-12-06 09:03:37 | drive-safeguards | `1faf6b4` | pass | [DRV-15: Windows type-check of write_guard.rs (x86_64-pc-windows-gnu clippy, scratch crate with #(path) includes)](runs/2026-12-06_090337Z_drive-safeguards_1faf6b4/RUN.md) |
| 2026-12-06 09:00:31 | drive-safeguards | `1faf6b4` | partial | [DRV-15: growth and staging integration tests (no-fail-fast)](runs/2026-12-06_090031Z_drive-safeguards_1faf6b4/RUN.md) |
| 2026-12-06 08:57:54 | drive-safeguards | `1faf6b4` | pass | [DRV-15 write guard for growth, native merge and convert jobs: nexus-runtime lib + grow/desktop route tests](runs/2026-12-06_085754Z_drive-safeguards_1faf6b4/RUN.md) |
| 2026-12-06 08:57:43 | drive-safeguards | `1faf6b4` | pass | [DRV-15 write guard for conversion: nexus-ollama lib + convert/compiler integration tests](runs/2026-12-06_085743Z_drive-safeguards_1faf6b4/RUN.md) |
| 2026-12-06 08:52:36 | runtime-latency | `66397c0` | fail | [LAT round 2: nexus-runtime + kernels tests after the threshold change](runs/2026-12-06_085236Z_runtime-latency_66397c0/RUN.md) |
| 2026-12-06 08:43:25 | drive-safeguards | `52e7bed` | pass | [DRV-13 auto-throttle: nexus-ollama auto_throttle, storage_guard, write_guard, big_model tests (re-run after test fix)](runs/2026-12-06_084325Z_drive-safeguards_52e7bed/RUN.md) |
| 2026-12-06 08:43:15 | desktop-ui | `52e7bed` | pass | [claude-ui typecheck after the auto-throttle summary](runs/2026-12-06_084315Z_desktop-ui_52e7bed/RUN.md) |
| 2026-12-06 08:43:02 | desktop-ui | `52e7bed` | pass | [claude-ui tests after the auto-throttle summary](runs/2026-12-06_084302Z_desktop-ui_52e7bed/RUN.md) |
| 2026-12-06 08:42:38 | drive-safeguards | `52e7bed` | pass | [nexus-runtime full lib suite after the storage_auto_throttle switch (20 safeguards)](runs/2026-12-06_084238Z_drive-safeguards_52e7bed/RUN.md) |
| 2026-12-06 08:42:30 | drive-safeguards | `52e7bed` | fail | [DRV-13 auto-throttle: nexus-ollama auto_throttle, storage_guard (median baseline), write_guard, big_model tests](runs/2026-12-06_084230Z_drive-safeguards_52e7bed/RUN.md) |
| 2026-12-06 08:30:06 | router9 | `d1d10a7` | pass | [nexus-router9 unit tests after the file-cache planner fix](runs/2026-12-06_083006Z_router9_d1d10a7/RUN.md) |
| 2026-12-06 08:20:00 | runtime-latency | `66397c0` | pass | [LAT round 2: parallel thresholds, shards per thread, grouped projections (cloud A/B)](runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md) |
| 2026-12-06 08:09:55 | router9 | `b170001` | pass | [nexus-router9 unit+clippy, nexus-proxy, bridge core, claude-ui tsc+tests](runs/2026-12-06_080955Z_router9_b170001/RUN.md) |
| 2026-12-06 08:09:04 | runtime-latency | `fc5528c` | pass | [LAT-12: latency_lab on the owner's PC, base 6318e3e1 vs main fc5528c6 (spin pool) vs main with rayon, SmolLM2 135M and Q](runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md) |
| 2026-12-06 08:02:52 | runtime-kv-store | `65a90e3` | pass | [AR-21b + vectorised int8 decode: real models, tokens/memory/speed](runs/2026-12-06_080252Z_runtime-kv-store_65a90e3/RUN.md) |
| 2026-12-06 08:00:39 | router9-bench | `b170001` | pass | [Setup benchmark run 2 on 5 local models (could/couldn't per task)](runs/2026-12-06_080039Z_router9-bench_b170001/RUN.md) |
| 2026-12-06 07:58:00 | router9-swarm | `b170001` | pass | [Live warm pool, swarm combo and router-model requests](runs/2026-12-06_075800Z_router9-swarm_b170001/RUN.md) |
| 2026-12-06 07:52:47 | runtime-kv-store | `4dcae6f` | pass | [AR-21b direct-read KV attention: real models, tokens/memory/speed](runs/2026-12-06_075247Z_runtime-kv-store_4dcae6f/RUN.md) |
| 2026-12-06 07:52:26 | runtime-kv-store | `4dcae6f` | invalid | [INVALID (Models not found (HOME changed after a container restart); all cases skipped, nothing was tested. Re-run with NEXUS_REAL_MODELS set and NEXUS_REAL_REQUIRE=1.): AR-21b direct-read KV attention](runs/2026-12-06_075226Z_runtime-kv-store_4dcae6f/RUN.md) |
| 2026-12-06 07:46:17 | runtime-latency | `c6d322a` | partial | [Full nexus-runtime + nexus-ternary-kernels suite with LAT-1..5 (spin pool default)](runs/2026-12-06_074617Z_runtime-latency_c6d322a/RUN.md) |
| 2026-12-06 07:46:10 | runtime-latency | `c6d322a` | pass | [LAT latency audit: main vs LAT-1..6 vs fat LTO on SmolLM2 135M and Qwen2.5 0.5B (cloud)](runs/2026-12-06_074610Z_runtime-latency_c6d322a/RUN.md) |
| 2026-12-06 07:45:31 | runtime-latency | `fc3d187` | pass | [LAT-1..6 unit tests on merged main (runtime + kernels lib)](runs/2026-12-06_074531Z_runtime-latency_fc3d187/RUN.md) |
| 2026-12-06 07:39:20 | router9-bench | `b170001` | fail | [Setup benchmark run 1 (pre-fix build): found keep_alive and swarm-lead bugs](runs/2026-12-06_073920Z_router9-bench_b170001/RUN.md) |
| 2026-12-06 07:28:54 | runtime-kv-store | `7935d4a` | pass | [Compressed KV pages (f16 table reads, int8c) on real Qwen2.5-0.5B and SmolLM2-135M](runs/2026-12-06_072854Z_runtime-kv-store_7935d4a/RUN.md) |
| 2026-12-06 07:13:23 | runtime-kv-store | `6699f5f` | pass | [Compressed KV pages (f16, int8c) on real Qwen2.5-0.5B and SmolLM2-135M](runs/2026-12-06_071323Z_runtime-kv-store_6699f5f/RUN.md) |
| 2026-12-06 07:10:01 | claude-ui-develop-preview | `6051747` | pass | [Local model servers, GitHub alternatives and more connectors click-through](runs/2026-12-06_071001Z_claude-ui-develop-preview_6051747/RUN.md) |
| 2026-12-06 07:09:50 | claude-ui | `6051747` | pass | [claude-ui tests: local servers, other code hosts, connectors from other apps](runs/2026-12-06_070950Z_claude-ui_6051747/RUN.md) |
| 2026-12-06 07:09:46 | claude-rust | `6051747` | pass | [claude-rust core tests: local servers, GitLab/Gitea/Forgejo repositories](runs/2026-12-06_070946Z_claude-rust_6051747/RUN.md) |
| 2026-12-06 07:05:59 | router9 | `311e1e0` | partial | [Hermes Agent 0.19.0 through 9router vs nexus-router9 (local llama3.2 / qwen3)](runs/2026-12-06_070559Z_router9_311e1e0-6/RUN.md) |
| 2026-12-06 07:05:59 | router9 | `311e1e0` | pass | [nexus-router9 modes (fusion, smart, warm-first) and /r9 nest in nexus-proxy](runs/2026-12-06_070559Z_router9_311e1e0-5/RUN.md) |
| 2026-12-06 07:05:59 | router9 | `311e1e0` | pass | [Round robin over two local models with one loaded slot: reloads per request](runs/2026-12-06_070559Z_router9_311e1e0-4/RUN.md) |
| 2026-12-06 07:05:59 | router9 | `311e1e0` | pass | [Slow model load (75 s simulated): 9router load/abort loop vs nexus-router9 preload + heartbeats](runs/2026-12-06_070559Z_router9_311e1e0-3/RUN.md) |
| 2026-12-06 07:05:59 | router9 | `311e1e0` | pass | [Claude Code 2.1.337 through 9router vs nexus-router9 (local qwen3:1.7b)](runs/2026-12-06_070559Z_router9_311e1e0-2/RUN.md) |
| 2026-12-06 07:05:59 | router9 | `311e1e0` | pass | [nexus-router9 unit + clippy, nexus-proxy, claude-rust-core parity, claude-ui tests](runs/2026-12-06_070559Z_router9_311e1e0/RUN.md) |
| 2026-12-06 06:53:27 | arena-idea-lab | `bc4458e` | pass | [NX-31: second codec layer (zstd-19 / xz-6) on top of NXWP output](runs/2026-12-06_065327Z_arena-idea-lab_bc4458e/RUN.md) |
| 2026-12-06 06:52:33 | arena-idea-lab | `bc4458e` | pass | [Arena ideas lab L11: base + delta (task vectors) on SmolLM2-135M base vs Instruct](runs/2026-12-06_065233Z_arena-idea-lab_bc4458e/RUN.md) |
| 2026-12-06 06:47:25 | arena-idea-lab | `bc4458e` | pass | [Arena ideas lab: 10 small experiments on real Qwen2.5-0.5B activations](runs/2026-12-06_064725Z_arena-idea-lab_bc4458e/RUN.md) |
| 2026-12-06 06:29:46 | weightpack | `a55595d` | pass | [nexus-weightpack unit tests + clippy after dedup and repetition probe](runs/2026-12-06_062946Z_weightpack_a55595d/RUN.md) |
| 2026-12-06 06:29:09 | weightpack-baselines | `a55595d` | pass | [Compression controls and arena head-to-head on real weights](runs/2026-12-06_062909Z_weightpack-baselines_a55595d/RUN.md) |
| 2026-12-06 06:27:35 | claude-ui-develop-preview | `4473ee7` | pass | [Connections presets and Develop connector tools click-through](runs/2026-12-06_062735Z_claude-ui-develop-preview_4473ee7/RUN.md) |
| 2026-12-06 06:27:18 | claude-ui | `4473ee7` | pass | [claude-ui tests with provider and connector catalogs](runs/2026-12-06_062718Z_claude-ui_4473ee7/RUN.md) |
| 2026-12-06 06:27:14 | claude-rust | `4473ee7` | pass | [claude-rust core tests with MCP connectors](runs/2026-12-06_062714Z_claude-rust_4473ee7/RUN.md) |
| 2026-12-06 06:23:45 | weightpack-bench | `a55595d` | pass | [NXWP real-weight benchmark after repetition probe: 8 files, fast + archival, 1/4 threads, disk round trip](runs/2026-12-06_062345Z_weightpack-bench_a55595d/RUN.md) |
| 2026-12-06 06:16:39 | weightpack-bench | `9d847ad` | pass | [NXWP real-weight benchmark: 8 files, fast + archival, 1/4 threads, disk round trip](runs/2026-12-06_061639Z_weightpack-bench_9d847ad/RUN.md) |
| 2026-12-06 06:11:14 | runtime | `5e1e03d` | pass | [Re-run of mpi_inject_http after a load-related failure in the full suite](runs/2026-12-06_061114Z_runtime_5e1e03d/RUN.md) |
| 2026-12-06 05:56:36 | runtime | `5e1e03d` | fail | [nexus-runtime tests after AR-01 singleflight and AR-02 late prefix lookup](runs/2026-12-06_055636Z_runtime_5e1e03d/RUN.md) |
| 2026-12-06 05:56:32 | weightpack | `5e1e03d` | pass | [nexus-weightpack unit tests (rANS, layout hints, tile codecs, container, corruption)](runs/2026-12-06_055632Z_weightpack_5e1e03d/RUN.md) |
| 2026-12-06 05:41:36 | claude-ui-develop-preview | `af139a2` | pass | [Develop parity click-through regression after connectors](runs/2026-12-06_054136Z_claude-ui-develop-preview_af139a2/RUN.md) |
| 2026-12-06 05:41:22 | claude-ui-develop-preview | `af139a2` | pass | [Develop connectors click-through in the browser preview (DEV-25..28)](runs/2026-12-06_054122Z_claude-ui-develop-preview_af139a2/RUN.md) |
| 2026-12-06 05:39:59 | claude-ui | `af139a2` | pass | [claude-ui tests after Develop connectors (DEV-25..28)](runs/2026-12-06_053959Z_claude-ui_af139a2/RUN.md) |
| 2026-12-06 05:39:43 | claude-rust | `af139a2` | pass | [claude-rust core tests after Develop connectors (DEV-25..28)](runs/2026-12-06_053943Z_claude-rust_af139a2/RUN.md) |
| 2026-12-06 05:18:03 | claude-ui-develop-preview | `c32c92e` | pass | [Develop page click-through in the browser preview: theme, side panels, slash commands, Bypass, attachments](runs/2026-12-06_051803Z_claude-ui-develop-preview_c32c92e/RUN.md) |
| 2026-12-06 05:17:52 | claude-ui | `c32c92e` | pass | [claude-ui unit tests after Develop Claude parity (DEV-21..24)](runs/2026-12-06_051752Z_claude-ui_c32c92e/RUN.md) |
| 2026-12-06 05:17:34 | claude-rust | `c32c92e` | pass | [claude-rust core tests after Bypass permissions (DEV-24)](runs/2026-12-06_051734Z_claude-rust_c32c92e/RUN.md) |
| 2026-12-06 04:43:24 | runtime-qwen35-35b-trace | `3ec160b` | pass | [Qwen3.5 35B-A3B per-token trace on the PC, compared with llama.cpp](runs/2026-12-06_044324Z_runtime-qwen35-35b-trace_3ec160b/RUN.md) |
| 2026-12-06 04:41:51 | runtime-qwen35-trace | `740fae3` | pass | [runtime-qwen35-trace](runs/2026-12-06_044151Z_runtime-qwen35-trace_740fae3/RUN.md) |
| 2026-12-05 23:52:00 | runtime-nettrain-flaky | `abbba27` | pass | [runtime-nettrain-flaky](runs/2026-12-05_235200Z_runtime-nettrain-flaky_abbba27/RUN.md) |
| 2026-12-05 23:33:00 | runtime | `abbba27` | fail | [runtime](runs/2026-12-05_233300Z_runtime_abbba27/RUN.md) |
| 2026-12-05 23:27:34 | runtime-lfm2 | `abbba27` | pass | [LFM2-350M Q8_0 natively: tokenizer vs Hugging Face, logits vs float64 reference (refchat prompt), completion and chat](runs/2026-12-05_232734Z_runtime-lfm2_abbba27/RUN.md) |
| 2026-12-05 23:27:29 | runtime-lfm2 | `abbba27` | pass | [LFM2-350M Q8_0 natively: tokenizer vs Hugging Face, logits vs float64 reference (ref prompt), completion and chat](runs/2026-12-05_232729Z_runtime-lfm2_abbba27/RUN.md) |
| 2026-12-05 21:47:04 | runtime-mpx-compact-lib | `e1ad583` | pass | [nexus-runtime library tests after MPX-13](runs/2026-12-05_214704Z_runtime-mpx-compact-lib_e1ad583/RUN.md) |
| 2026-12-05 21:46:59 | proxy-mpx-compact | `e1ad583` | pass | [MPX-13 proxy nexus_compact check](runs/2026-12-05_214659Z_proxy-mpx-compact_e1ad583/RUN.md) |
| 2026-12-05 21:46:20 | runtime-mpx-compact | `e1ad583` | pass | [MPX-13 fixture/HTTP tests and earlier MPI/MPX suites](runs/2026-12-05_214620Z_runtime-mpx-compact_e1ad583/RUN.md) |
| 2026-12-05 21:45:58 | runtime-mpx-compact-real | `e1ad583` | pass | [MPX-13 context compaction on real Qwen 2.5 0.5B](runs/2026-12-05_214558Z_runtime-mpx-compact-real_e1ad583/RUN.md) |
| 2026-12-05 21:28:02 | runtime-mpx-authors-lib | `63c4a04` | pass | [nexus-runtime library tests after MPX-12](runs/2026-12-05_212802Z_runtime-mpx-authors-lib_63c4a04/RUN.md) |
| 2026-12-05 21:27:57 | proxy-mpx-authors | `63c4a04` | pass | [MPX-12 proxy authors and feeds](runs/2026-12-05_212757Z_proxy-mpx-authors_63c4a04/RUN.md) |
| 2026-12-05 21:27:30 | runtime-mpx-authors | `63c4a04` | pass | [MPX-12 HTTP tests and earlier MPI/MPX suites](runs/2026-12-05_212730Z_runtime-mpx-authors_63c4a04/RUN.md) |
| 2026-12-05 21:27:21 | runtime-mpx-authors-real | `63c4a04` | pass | [MPX-12 authors and a context feed on real Qwen 2.5 0.5B over HTTP](runs/2026-12-05_212721Z_runtime-mpx-authors-real_63c4a04/RUN.md) |
| 2026-12-05 21:20:00 | runtime-nns-elastic-671b | `5c99777` | partial | [DeepSeek 671B first token with the faster Q2A kernel, cold start off vs on](runs/2026-12-05_212000Z_runtime-nns-elastic-671b_5c99777/RUN.md) |
| 2026-12-05 21:12:58 | runtime-mpx-rewind-lib | `4c2ff94` | fail | [nexus-runtime library tests after MPX-11](runs/2026-12-05_211258Z_runtime-mpx-rewind-lib_4c2ff94/RUN.md) |
| 2026-12-05 21:12:54 | proxy-mpx-rewind | `4c2ff94` | pass | [MPX-11 proxy relay of rewind and branch](runs/2026-12-05_211254Z_proxy-mpx-rewind_4c2ff94/RUN.md) |
| 2026-12-05 21:12:27 | runtime-mpx-rewind | `4c2ff94` | pass | [MPX-11 fixture tests and earlier MPI/MPX suites](runs/2026-12-05_211227Z_runtime-mpx-rewind_4c2ff94/RUN.md) |
| 2026-12-05 21:11:08 | runtime-mpx-rewind-real | `4c2ff94` | pass | [MPX-11 rewind and branch on real Qwen 2.5 0.5B](runs/2026-12-05_211108Z_runtime-mpx-rewind-real_4c2ff94/RUN.md) |
| 2026-12-05 20:51:20 | proxy-mpx-linger | `a280f4d` | pass | [MPX-10 proxy linger field checks and full proxy unit tests](runs/2026-12-05_205120Z_proxy-mpx-linger_a280f4d/RUN.md) |
| 2026-12-05 20:49:41 | runtime-mpx-linger-lib | `a280f4d` | fail | [nexus-runtime library tests after MPX-10](runs/2026-12-05_204941Z_runtime-mpx-linger-lib_a280f4d/RUN.md) |
| 2026-12-05 20:49:18 | runtime-mpx-linger | `a280f4d` | pass | [MPX-10 fixtures, HTTP and regression integration tests](runs/2026-12-05_204918Z_runtime-mpx-linger_a280f4d/RUN.md) |
| 2026-12-05 20:48:40 | runtime-mpx-linger-real | `a280f4d` | pass | [MPX-10 hot session on Qwen 2.5 0.5B Instruct Q4_K_M](runs/2026-12-05_204840Z_runtime-mpx-linger-real_a280f4d/RUN.md) |
| 2026-12-05 20:43:03 | network-serve | `94700b6` | pass | [Five serve processes exchange DP updates over the swarm (owner's PC, A:)](runs/2026-12-05_204303Z_network-serve_94700b6/RUN.md) |
| 2026-12-05 20:41:49 | runtime | `03f4022` | fail | [Re-run of the 3 failing runtime tests with NEXUS_CPU_KERNELS=classic](runs/2026-12-05_204149Z_runtime_03f4022/RUN.md) |
| 2026-12-05 20:35:46 | runtime | `03f4022` | fail | [nexus-runtime + nexus-ternary-kernels test suites with the new default exact CPU kernels](runs/2026-12-05_203546Z_runtime_03f4022/RUN.md) |
| 2026-12-05 20:28:29 | runtime-mpx-params-lib | `e6545e3` | fail | [nexus-runtime library tests after MPX-9](runs/2026-12-05_202829Z_runtime-mpx-params-lib_e6545e3/RUN.md) |
| 2026-12-05 20:28:25 | proxy-mpx-params | `e6545e3` | pass | [MPX-9 proxy params relay and full proxy unit tests](runs/2026-12-05_202825Z_proxy-mpx-params_e6545e3/RUN.md) |
| 2026-12-05 20:28:02 | network-serve | `e8d0c2b` | invalid | [Five serve processes exchange DP updates over the swarm (cloud trial)](runs/2026-12-05_202802Z_network-serve_e8d0c2b/RUN.md) |
| 2026-12-05 20:27:55 | runtime-mpx-params-real | `e6545e3` | pass | [MPX-9 live parameter updates on Qwen 2.5 0.5B Instruct Q4_K_M](runs/2026-12-05_202755Z_runtime-mpx-params-real_e6545e3/RUN.md) |
| 2026-12-05 20:27:51 | drive-safeguards | `b91e77b` | pass | [nexus-runtime full lib suite after fixing the safeguard count assertion (13 -> 19)](runs/2026-12-05_202751Z_drive-safeguards_b91e77b/RUN.md) |
| 2026-12-05 20:27:23 | runtime-mpx-params | `e6545e3` | pass | [MPX-9 fixtures, HTTP and regression integration tests](runs/2026-12-05_202723Z_runtime-mpx-params_e6545e3/RUN.md) |
| 2026-12-05 20:27:22 | runtime-mpx-params-real | `e6545e3` | invalid | [INVALID (The model path variable was not exported to the test process, so the real test skipped (SKIP line in the log); it proves nothing. Rerun with the variable exported: next run.): MPX-9 live para](runs/2026-12-05_202722Z_runtime-mpx-params-real_e6545e3/RUN.md) |
| 2026-12-05 20:25:09 | runtime | `8c51869` | pass | [Rerun of the one regression failure after correcting its stale safeguard count](runs/2026-12-05_202509Z_runtime_8c51869/RUN.md) |
| 2026-12-05 20:24:18 | dp-ledger | `5b18531` | pass | [DP ledger: bin tests, UI unit suite, parity](runs/2026-12-05_202418Z_dp-ledger_5b18531/RUN.md) |
| 2026-12-05 20:17:52 | runtime | `8576f21` | fail | [Regression: nexus-runtime + nexus-ollama test suites after NRT-2b](runs/2026-12-05_201752Z_runtime_8576f21/RUN.md) |
| 2026-12-05 20:17:37 | runtime-embed | `8576f21` | pass | [BERT-family encoders through nexus-runtime serve: /v1/embeddings and /api/embed (nomic-embed-text F16, MiniLM Q8_0)](runs/2026-12-05_201737Z_runtime-embed_8576f21/RUN.md) |
| 2026-12-05 20:17:29 | runtime-embed | `8576f21` | pass | [all-MiniLM-L6-v2 Q8_0 GGUF on the native encoder vs the F32 Hugging Face reference (quantisation bounds)](runs/2026-12-05_201729Z_runtime-embed_8576f21/RUN.md) |
| 2026-12-05 20:17:28 | runtime-embed | `8576f21` | pass | [all-MiniLM-L6-v2 (bert GGUF F16) on the native encoder vs float64 reference from the Hugging Face weights](runs/2026-12-05_201728Z_runtime-embed_8576f21/RUN.md) |
| 2026-12-05 20:17:13 | runtime-embed | `8576f21` | pass | [nomic-embed-text v1.5 (nomic-bert GGUF F16) on the native encoder vs float64 NumPy reference](runs/2026-12-05_201713Z_runtime-embed_8576f21/RUN.md) |
| 2026-12-05 20:16:59 | licence | `a6f8a7c` | pass | [Registry tests after adding 8 licences](runs/2026-12-05_201659Z_licence_a6f8a7c/RUN.md) |
| 2026-12-05 20:16:48 | licence | `a6f8a7c` | pass | [LIC-6 live: runtime loader licence gate on a real GGUF (7 scenarios)](runs/2026-12-05_201648Z_licence_a6f8a7c/RUN.md) |
| 2026-12-05 20:16:43 | licence | `a6f8a7c` | pass | [LIC-11 real licence texts and Hugging Face cards through licence-detect](runs/2026-12-05_201643Z_licence_a6f8a7c/RUN.md) |
| 2026-12-05 20:14:59 | runtime-cpu-kernels | `03f4022` | pass | [CPU kernel modes classic/exact/fast/int8: decode speed, greedy-token equality on 6 real models, batched width curve](runs/2026-12-05_201459Z_runtime-cpu-kernels_03f4022/RUN.md) |
| 2026-12-05 20:14:54 | dp-ledger | `5b18531` | fail | [DP privacy ledger across train-lora runs, LoRA DP, desktop routes, runtime unit tests, UI](runs/2026-12-05_201454Z_dp-ledger_5b18531/RUN.md) |
| 2026-12-05 20:13:07 | licence | `a6f8a7c` | fail | [nexus-runtime lib tests after LIC-6/LIC-7 (licence gate, /api/show nexus_licence)](runs/2026-12-05_201307Z_licence_a6f8a7c/RUN.md) |
| 2026-12-05 20:12:43 | licence | `a6f8a7c` | pass | [nexus-detect lib tests after LIC-11 (25 licences, license_name)](runs/2026-12-05_201243Z_licence_a6f8a7c/RUN.md) |
| 2026-12-05 20:08:08 | runtime-mpx-tool | `578b325` | pass | [MPX-8 integration tests (inject route, follow-ups, think, families) with no-fail-fast](runs/2026-12-05_200808Z_runtime-mpx-tool_578b325/RUN.md) |
| 2026-12-05 20:07:05 | runtime-ogec | `e8d0c2b` | fail | [OGEC-13: full nexus-runtime suite, no fail-fast](runs/2026-12-05_200705Z_runtime-ogec_e8d0c2b/RUN.md) |
| 2026-12-05 20:05:33 | proxy-mpx-tool | `578b325` | pass | [nexus-proxy tests with MPX-8 tool results](runs/2026-12-05_200533Z_proxy-mpx-tool_578b325/RUN.md) |
| 2026-12-05 20:05:06 | runtime-mpx-tool | `578b325` | fail | [MPX-8 fixtures plus runtime library and mid-prompt regression](runs/2026-12-05_200506Z_runtime-mpx-tool_578b325/RUN.md) |
| 2026-12-05 20:04:49 | runtime-mpx-tool-real | `578b325` | pass | [Late tool result on Qwen 2.5 0.5B: tool call, result attached after the turn, answer in the same stream](runs/2026-12-05_200449Z_runtime-mpx-tool-real_578b325/RUN.md) |
| 2026-12-05 20:01:29 | runtime-ogec | `e8d0c2b` | pass | [OGEC-13: real SD-Turbo efferent profile written, verified and refused when tampered](runs/2026-12-05_200129Z_runtime-ogec_e8d0c2b/RUN.md) |
| 2026-12-05 20:00:57 | claude-ui-develop-preview | `b2fd33c` | pass | [Develop chat click-through: context window, environment bar, modes, message actions (DEV-13..DEV-16)](runs/2026-12-05_200057Z_claude-ui-develop-preview_b2fd33c/RUN.md) |
| 2026-12-05 20:00:45 | claude-ui | `b2fd33c` | pass | [claude-ui tests with Develop context window, Compact and chat modes (DEV-13..DEV-16)](runs/2026-12-05_200045Z_claude-ui_b2fd33c/RUN.md) |
| 2026-12-05 19:59:48 | swarm | `0b589c4` | pass | [SWM-13 nexus-stuns container image on Windows (rootless Podman machine nexus-a, disk on A:)](runs/2026-12-05_195948Z_swarm_0b589c4/RUN.md) |
| 2026-12-05 19:57:07 | desktop-ui | `e8d0c2b` | pass | [claude-ui typecheck after the fuse Drive safeguards line](runs/2026-12-05_195707Z_desktop-ui_e8d0c2b/RUN.md) |
| 2026-12-05 19:56:56 | desktop-ui | `e8d0c2b` | pass | [claude-ui tests and typecheck after the fuse Drive safeguards line](runs/2026-12-05_195656Z_desktop-ui_e8d0c2b/RUN.md) |
| 2026-12-05 19:56:43 | drive-safeguards | `e8d0c2b` | pass | [DRV-7 registry switches and fuse route: nexus-runtime safeguards and desktop task route tests](runs/2026-12-05_195643Z_drive-safeguards_e8d0c2b/RUN.md) |
| 2026-12-05 19:56:40 | drive-safeguards | `e8d0c2b` | pass | [DRV-7 write guard and DRV-4b: nexus-ollama write_guard, storage_guard, big_model (fuse) tests](runs/2026-12-05_195640Z_drive-safeguards_e8d0c2b/RUN.md) |
| 2026-12-05 19:50:46 | claude-ui-develop-preview | `521a685` | pass | [Claude-desktop Develop layout click-through in the browser preview (DEV-2)](runs/2026-12-05_195046Z_claude-ui-develop-preview_521a685/RUN.md) |
| 2026-12-05 19:50:29 | claude-ui | `521a685` | pass | [claude-ui tests after the Claude-desktop Develop redesign (DEV-2)](runs/2026-12-05_195029Z_claude-ui_521a685/RUN.md) |
| 2026-12-05 19:50:20 | claude-rust | `521a685` | pass | [claude-rust-core tests after the Claude-desktop Develop redesign (DEV-2)](runs/2026-12-05_195020Z_claude-rust_521a685/RUN.md) |
| 2026-12-05 19:08:54 | runtime-nns | `71aebbd` | partial | [nexus-runtime tests on main merged with NNS-9 part 3, compared with plain main](runs/2026-12-05_190854Z_runtime-nns_71aebbd/RUN.md) |
| 2026-12-05 18:51:55 | swarm | `b3c2f9e` | pass | [SWM-13 part 1 after merging main (2026-12-05 evening): nexus-swarm tests, clippy, runtime swarm routes](runs/2026-12-05_185155Z_swarm_b3c2f9e/RUN.md) |
| 2026-12-05 15:42:31 | runtime-ogec | `b4050fc` | fail | [OGEC-9: full nexus-runtime suite, no fail-fast](runs/2026-12-05_154231Z_runtime-ogec_b4050fc/RUN.md) |
| 2026-12-05 15:35:49 | runtime-ogec | `b4050fc` | fail | [OGEC-9: full nexus-runtime suite](runs/2026-12-05_153549Z_runtime-ogec_b4050fc/RUN.md) |
| 2026-12-05 15:26:45 | runtime-ogec | `b4050fc` | pass | [OGEC-9 loop with zero-motion bias (512 px, 3 clips)](runs/2026-12-05_152645Z_runtime-ogec_b4050fc/RUN.md) |
| 2026-12-05 15:18:48 | proxy-mpx-think | `a2d6c5a` | pass | [nexus-proxy tests with the MPX-7 think budget check](runs/2026-12-05_151848Z_proxy-mpx-think_a2d6c5a/RUN.md) |
| 2026-12-05 15:16:54 | runtime-mpx-think | `a2d6c5a` | pass | [MPX-7 fixtures plus mid-prompt and serving regression](runs/2026-12-05_151654Z_runtime-mpx-think_a2d6c5a/RUN.md) |
| 2026-12-05 15:10:35 | runtime-ogec | `d4b3729` | pass | [OGEC-9 rerun of the loop after the edge and refine-source fixes (512 px, 3 clips)](runs/2026-12-05_151035Z_runtime-ogec_d4b3729/RUN.md) |
| 2026-12-05 15:09:42 | security-scan | `1cea493` | pass | [pip-audit of the hash-locked weight-compiler set (AUD-NEX-03)](runs/2026-12-05_150942Z_security-scan_1cea493/RUN.md) |
| 2026-12-05 15:08:03 | runtime | `1cea493` | pass | [Supervisor refuses hard-linked programs (AUD-NEX-04)](runs/2026-12-05_150803Z_runtime_1cea493/RUN.md) |
| 2026-12-05 15:06:44 | runtime-nns-elastic-real | `43c06de` | partial | [Granite 4 Tiny: faster Q2A kernel and opt-in sidecar cold start; nexus-runtime crate tests](runs/2026-12-05_150644Z_runtime-nns-elastic-real_43c06de/RUN.md) |
| 2026-12-05 14:49:41 | swarm | `44d5512` | pass | [SWM-13 PC: nexus-stuns Windows clean stop (Ctrl-Break and Ctrl-C)](runs/2026-12-05_144941Z_swarm_44d5512/RUN.md) |
| 2026-12-05 14:45:53 | swarm | `58953f3` | pass | [SWM-13 part 1 after merging main: nexus-swarm tests, clippy, runtime swarm routes](runs/2026-12-05_144553Z_swarm_58953f3/RUN.md) |
| 2026-12-05 14:41:01 | runtime-mpx-think-real | `a2d6c5a` | pass | [Think longer (minimum thinking budget) on Qwen3-0.6B, six short counting questions](runs/2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a/RUN.md) |
| 2026-12-05 14:36:29 | security-scan | `69cf62b` | pass | [Full dependency, secret and hidden-character scan (security audit 2026-12-05)](runs/2026-12-05_143629Z_security-scan_69cf62b/RUN.md) |
| 2026-12-05 14:35:53 | security-audit | `69cf62b` | pass | [nexus-runtime server unit tests (AUD-NEX-01 Host allow-list)](runs/2026-12-05_143553Z_security-audit_69cf62b/RUN.md) |
| 2026-12-05 14:34:59 | security-audit | `69cf62b` | fail | [nexus-runtime server tests after the DNS-rebinding guard (AUD-NEX-01)](runs/2026-12-05_143459Z_security-audit_69cf62b/RUN.md) |
| 2026-12-05 14:34:53 | claude-ui-develop-preview | `721c61d` | pass | [Develop tab in the browser preview (mock bridge), Chromium screenshots](runs/2026-12-05_143453Z_claude-ui-develop-preview_721c61d/RUN.md) |
| 2026-12-05 14:34:39 | nexus-develop-mcp | `721c61d` | pass | [nexus-develop MCP transcript (DEV-6)](runs/2026-12-05_143439Z_nexus-develop-mcp_721c61d/RUN.md) |
| 2026-12-05 14:34:02 | claude-ui | `721c61d` | pass | [claude-ui tests with the Develop tab (DEV-2..DEV-9)](runs/2026-12-05_143402Z_claude-ui_721c61d/RUN.md) |
| 2026-12-05 14:33:52 | claude-rust | `721c61d` | pass | [claude-rust-core tests with the Develop board (DEV-1, DEV-5)](runs/2026-12-05_143352Z_claude-rust_721c61d/RUN.md) |
| 2026-12-05 14:32:51 | licence | `2d2aace` | pass | [D31 licence-detect on 8 real Hugging Face model cards](runs/2026-12-05_143251Z_licence_2d2aace/RUN.md) |
| 2026-12-05 14:32:29 | runtime-ogec | `70d2fcb` | pass | [OGEC-9: video-to-video loop vs per-frame SD-Turbo img2img on three fixed 512 px clips](runs/2026-12-05_143229Z_runtime-ogec_70d2fcb/RUN.md) |
| 2026-12-05 14:32:20 | licence | `2d2aace` | pass | [D31 grow licence inheritance: grow_native integration tests](runs/2026-12-05_143220Z_licence_2d2aace/RUN.md) |
| 2026-12-05 14:32:01 | licence | `2d2aace` | pass | [D31 grow licence inheritance: nexus-runtime grow_nxm/native_work lib tests](runs/2026-12-05_143201Z_licence_2d2aace/RUN.md) |
| 2026-12-05 14:32:00 | licence | `2d2aace` | pass | [D31 licence pools: nexus-ollama lib tests](runs/2026-12-05_143200Z_licence_2d2aace/RUN.md) |
| 2026-12-05 14:31:56 | kernels-q8lab | `66f341b` | pass | [Q8_0 matvec lab: shipped kernel vs deferred-hsum (A) and int8-dot (B), 1 GiB weights](runs/2026-12-05_143156Z_kernels-q8lab_66f341b/RUN.md) |
| 2026-12-05 14:31:52 | licence | `2d2aace` | pass | [D31 licence detection + pools: nexus-detect lib tests](runs/2026-12-05_143152Z_licence_2d2aace/RUN.md) |
| 2026-12-05 14:31:45 | swarm | `6d9c684` | pass | [SWM-13 cloud: real Qwen3-0.6B Q8_0 GGUF shared directly and through a NEXUS relay](runs/2026-12-05_143145Z_swarm_6d9c684/RUN.md) |
| 2026-12-05 14:25:13 | runtime-fit | `66f341b` | pass | [Fit predictor: one bandwidth probe + GGUF header vs real native decode speed, 8 models](runs/2026-12-05_142513Z_runtime-fit_66f341b/RUN.md) |
| 2026-12-05 14:17:25 | swarm | `69cf62b` | pass | [SWM-13 PC: nexus-stuns release binary, lab serve on loopback, Ctrl-C stop](runs/2026-12-05_141725Z_swarm_69cf62b/RUN.md) |
| 2026-12-05 14:16:29 | swarm | `69cf62b` | pass | [SWM-13 PC: real public STUN probe](runs/2026-12-05_141629Z_swarm_69cf62b/RUN.md) |
| 2026-12-05 14:16:20 | swarm | `69cf62b` | partial | [SWM-13 PC: nexus-runtime swarm_routes (0 tests on Windows)](runs/2026-12-05_141620Z_swarm_69cf62b/RUN.md) |
| 2026-12-05 14:15:43 | swarm | `69cf62b` | pass | [SWM-13 PC: cargo test -p nexus-swarm (all suites)](runs/2026-12-05_141543Z_swarm_69cf62b/RUN.md) |
| 2026-12-05 14:10:05 | swarm | `69cf62b` | pass | [SWM-13 cloud half: every nexus-swarm test, clippy, runtime swarm routes on main](runs/2026-12-05_141005Z_swarm_69cf62b/RUN.md) |
| 2026-12-03 22:42:16 | site | `9020dba` | pass | [site](runs/2026-12-03_224216Z_site_9020dba/RUN.md) |
| 2026-12-03 22:34:10 | claude-ui-mpx-click | `9020dba` | pass | [Desktop click-through of follow-ups, context updates, queued undo, sentence-end boundary, and Keep going (MPX-5/MPX-6)](runs/2026-12-03_223410Z_claude-ui-mpx-click_9020dba/RUN.md) |
| 2026-12-03 22:26:36 | claude-ui-mpx-click | `9020dba` | fail | [Desktop click-through of follow-ups, context updates, queued undo, sentence-end boundary, and Keep going (MPX-5/MPX-6)](runs/2026-12-03_222636Z_claude-ui-mpx-click_9020dba/RUN.md) |
| 2026-12-03 09:21:21 | site | `05d9bff` | pass | [site](runs/2026-12-03_092121Z_site_05d9bff/RUN.md) |
| 2026-12-03 09:15:57 | e2e | `05d9bff` | pass | [e2e](runs/2026-12-03_091557Z_e2e_05d9bff/RUN.md) |
| 2026-12-03 09:15:47 | claude-ui-mpx | `05d9bff` | pass | [claude-ui-mpx](runs/2026-12-03_091547Z_claude-ui-mpx_05d9bff/RUN.md) |
| 2026-12-03 09:15:43 | claude-rust-mpx | `05d9bff` | pass | [claude-rust-mpx](runs/2026-12-03_091543Z_claude-rust-mpx_05d9bff/RUN.md) |
| 2026-12-03 09:15:27 | proxy-mpx | `05d9bff` | pass | [proxy-mpx](runs/2026-12-03_091527Z_proxy-mpx_05d9bff/RUN.md) |
| 2026-12-03 09:11:19 | runtime-mpx-real | `05d9bff` | pass | [runtime-mpx-real](runs/2026-12-03_091119Z_runtime-mpx-real_05d9bff/RUN.md) |
| 2026-12-03 09:11:16 | runtime-mpx | `05d9bff` | pass | [runtime-mpx](runs/2026-12-03_091116Z_runtime-mpx_05d9bff/RUN.md) |
| 2026-12-03 02:59:27 | site | `4eb55d3` | pass | [Site build and link/privacy check after Pass 3 M# reconciliation (2026-12-02)](runs/2026-12-03_025927Z_site_4eb55d3/RUN.md) |
| 2026-12-02 20:53:24 | runtime | `4eb55d3` | pass | [nexus-runtime voice_clone_worker SWP-B6 Windows fix verification (2026-12-02)](runs/2026-12-02_205324Z_runtime_4eb55d3/RUN.md) |
| 2026-12-02 20:52:39 | claude-ui | `4eb55d3` | pass | [claude-ui unit test suite (Windows pc, 2026-12-02)](runs/2026-12-02_205239Z_claude-ui_4eb55d3/RUN.md) |
| 2026-12-02 20:49:39 | runtime | `4eb55d3` | fail | [nexus-runtime voice_clone_worker SWP-B6 Windows fix verification (2026-12-02)](runs/2026-12-02_204939Z_runtime_4eb55d3/RUN.md) |
| 2026-12-02 20:48:18 | claude-rust | `4eb55d3` | pass | [claude-rust-core unit test suite (Windows pc, 2026-12-02)](runs/2026-12-02_204818Z_claude-rust_4eb55d3/RUN.md) |
| 2026-12-02 20:48:11 | proxy-gateway-bridge | `4eb55d3` | pass | [Gateway-to-proxy integration suite (Windows pc, 2026-12-02)](runs/2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3/RUN.md) |
| 2026-12-02 20:47:05 | security-tier5 | `4eb55d3` | pass | [Tier 5 security adversarial suite (Windows pc, 2026-12-02)](runs/2026-12-02_204705Z_security-tier5_4eb55d3/RUN.md) |
| 2026-12-02 20:44:05 | e2e | `4eb55d3` | fail | [Full 4-tier opaque-box E2E suite (Windows pc, 2026-12-02)](runs/2026-12-02_204405Z_e2e_4eb55d3/RUN.md) |
| 2026-12-02 09:49:42 | runtime-nns-elastic-671b | `f724e83` | partial | [DeepSeek 671B on the owner's PC: elastic off vs 2-bit sidecar at 40 and 8 GiB](runs/2026-12-02_094942Z_runtime-nns-elastic-671b_f724e83/RUN.md) |
| 2026-12-02 09:48:11 | gpu-backends-pc | `aa2ee2f` | partial | [PC rerun: 7900 XT DX12 standard pass; RX 580 Vulkan fails on both backends (driver), crash fix confirmed](runs/2026-12-02_094811Z_gpu-backends-pc_aa2ee2f/RUN.md) |
| 2026-12-02 09:29:58 | gpu-backends-pc | `727b106` | partial | [GPU trial on the owner's PC: RX 7900 XT pass, RX 580 device lost (panic), DX12 skipped](runs/2026-12-02_092958Z_gpu-backends-pc_727b106/RUN.md) |
| 2026-12-02 08:34:47 | gpu-backends-pc | `727b106` | partial | [nexus-gpu-backends on the owner's PC: tests, release build, GPU listing (GPU runs blocked)](runs/2026-12-02_083447Z_gpu-backends-pc_727b106/RUN.md) |
| 2026-12-02 07:43:43 | runtime-nns | `ae959ee` | partial | [Windows page release: Linux tests plus a Windows-target compile check](runs/2026-12-02_074343Z_runtime-nns_ae959ee/RUN.md) |
| 2026-12-02 07:16:25 | claude-ui-mpx-click | `7e32dab` | pass | [Desktop click-through of follow-ups and context updates (MPX-5), cloud, fresh data folder](runs/2026-12-02_071625Z_claude-ui-mpx-click_7e32dab/RUN.md) |
| 2026-12-02 07:15:00 | runtime-nns-elastic-671b | `72bace3` | partial | [DeepSeek 671B on the owner's PC: 2-bit sidecar build and verify; timing runs paused](runs/2026-12-02_071500Z_runtime-nns-elastic-671b_72bace3/RUN.md) |
| 2026-12-02 07:11:34 | claude-ui-mpx-click | `4304ee0` | fail | [Desktop click-through of follow-ups and context updates (MPX-5), cloud](runs/2026-12-02_071134Z_claude-ui-mpx-click_4304ee0/RUN.md) |
| 2026-12-02 07:11:15 | claude-ui-mpx | `4304ee0` | pass | [claude-ui unit tests with MPX-5 chat controller tests](runs/2026-12-02_071115Z_claude-ui-mpx_4304ee0/RUN.md) |
| 2026-12-02 07:11:11 | claude-rust-mpx | `4304ee0` | pass | [Desktop app core: chat.inject options and follow-up events (MPX-5)](runs/2026-12-02_071111Z_claude-rust-mpx_4304ee0/RUN.md) |
| 2026-12-02 07:07:21 | runtime-nns | `f78be91` | pass | [nexus-runtime lib + nns_moe after merging main into PR #461; racy thalamus test fixed](runs/2026-12-02_070721Z_runtime-nns_f78be91/RUN.md) |
| 2026-12-02 06:58:20 | runtime-nns | `1a757ec` | pass | [nexus-runtime lib + nns_moe tests and clippy for 2-bit copies and the sidecar](runs/2026-12-02_065820Z_runtime-nns_1a757ec/RUN.md) |
| 2026-12-02 06:56:58 | runtime-mpx-postmerge | `82a8f9a` | pass | [MPX tests after merging origin/main](runs/2026-12-02_065658Z_runtime-mpx-postmerge_82a8f9a/RUN.md) |
| 2026-12-02 06:54:57 | proxy-mpx | `a6d4acf` | pass | [MPX-4 proxy: follow-ups, context updates, extend_tokens](runs/2026-12-02_065457Z_proxy-mpx_a6d4acf/RUN.md) |
| 2026-12-02 06:52:01 | runtime-mpx | `450ad13` | pass | [MPX-1..3 fixtures and mid-prompt injection regression](runs/2026-12-02_065201Z_runtime-mpx_450ad13/RUN.md) |
| 2026-12-02 06:51:24 | runtime-mpx-real | `450ad13` | pass | [MPX-1/3 on real models: follow-up after the answer, context updates](runs/2026-12-02_065124Z_runtime-mpx-real_450ad13/RUN.md) |
| 2026-12-02 06:42:56 | gpu-backends | `4279ee1` | pass | [nexus-gpu-backends: unit tests, clippy and no-GPU behaviour, all backends compiled](runs/2026-12-02_064256Z_gpu-backends_4279ee1/RUN.md) |
| 2026-12-02 06:39:28 | drive-safeguards | `5f4d4bd` | pass | [clippy on nexus-ollama and nexus-runtime after drive safeguards](runs/2026-12-02_063928Z_drive-safeguards_5f4d4bd/RUN.md) |
| 2026-12-02 06:38:08 | desktop-rust | `5f4d4bd` | pass | [claude-rust core tests (endpoint parity, read_rate_mib)](runs/2026-12-02_063808Z_desktop-rust_5f4d4bd/RUN.md) |
| 2026-12-02 06:37:57 | desktop-ui | `5f4d4bd` | pass | [claude-ui tests after Drive safeguards summary](runs/2026-12-02_063757Z_desktop-ui_5f4d4bd/RUN.md) |
| 2026-12-02 06:37:55 | desktop-ui | `5f4d4bd` | pass | [claude-ui typecheck after Drive safeguards summary](runs/2026-12-02_063755Z_desktop-ui_5f4d4bd/RUN.md) |
| 2026-12-02 06:37:33 | docs | `5f4d4bd` | fail | [docs tests after drive safeguards and benchmark archive pages](runs/2026-12-02_063733Z_docs_5f4d4bd/RUN.md) |
| 2026-12-02 06:37:32 | bench-archive | `5f4d4bd` | pass | [bench_archive verify of all 81 entries](runs/2026-12-02_063732Z_bench-archive_5f4d4bd/RUN.md) |
| 2026-12-02 06:37:31 | bench-archive | `5f4d4bd` | pass | [bench_archive unit tests (zip-slip, symlink, zip bomb, secrets, tamper, metric false positives)](runs/2026-12-02_063731Z_bench-archive_5f4d4bd/RUN.md) |
| 2026-12-02 06:36:00 | runtime-nns-elastic-real | `6895482` | partial | [Granite 4 Tiny: 2-bit expert copies and the on-disk Q2A sidecar vs 4-bit copies](runs/2026-12-02_063600Z_runtime-nns-elastic-real_6895482/RUN.md) |
| 2026-12-02 06:32:11 | drive-safeguards | `5f4d4bd` | pass | [nexus-runtime safeguards and desktop task route tests](runs/2026-12-02_063211Z_drive-safeguards_5f4d4bd/RUN.md) |
| 2026-12-02 06:31:38 | drive-safeguards | `5f4d4bd` | pass | [Drive safeguards: storage_guard, big_model, safeguard registry and slice-run route tests](runs/2026-12-02_063138Z_drive-safeguards_5f4d4bd/RUN.md) |
| 2026-12-02 06:24:56 | docs-roadmap | `dc2f293` | partial | [Docs checks after the Rust-first rework of the MDC plan](runs/2026-12-02_062456Z_docs-roadmap_dc2f293/RUN.md) |
| 2026-12-02 06:22:54 | docs-roadmap | `f663987` | partial | [Docs checks for the MDC and ALR plans](runs/2026-12-02_062254Z_docs-roadmap_f663987/RUN.md) |
| 2026-12-02 06:10:00 | runtime-nns | `38f17b7` | pass | [NNS-9 RAM-held expert fix: nns_moe and nexus-ollama tests pass](runs/2026-12-02_061000Z_runtime-nns_38f17b7/RUN.md) |
| 2026-12-02 06:09:00 | runtime-nns | `38f17b7` | fail | [NNS-9 RAM-held expert fix: regression test fails without the fix](runs/2026-12-02_060900Z_runtime-nns_38f17b7/RUN.md) |
| 2026-12-02 05:37:00 | runtime-nns | `c0c1910` | pass | [nexus-runtime library, nns_moe and lora_native tests after NNS-9](runs/2026-12-02_053700Z_runtime-nns_c0c1910/RUN.md) |
| 2026-12-02 05:29:00 | runtime-nns-elastic-real | `c0c1910` | partial | [NNS-9 elastic precision, final policy, Granite 4 Tiny off/2/4/6 GiB](runs/2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910/RUN.md) |
| 2026-12-02 05:12:30 | runtime-nns-elastic-real | `c0c1910` | partial | [NNS-9 elastic precision, second policy, Granite 4 Tiny off/2/4/8 GiB](runs/2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910/RUN.md) |
| 2026-12-02 05:00:30 | runtime-nns-elastic-real | `c0c1910` | fail | [NNS-9 elastic precision, first policy (rebalance every 256 uses), Granite 4 Tiny at 2 GiB](runs/2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910/RUN.md) |
| 2026-12-02 04:53:00 | runtime-nns | `7e2eed8` | pass | [nexus-runtime library tests after NNS-8 (incl. 6 ThalamusMux tests)](runs/2026-12-02_045300Z_runtime-nns_7e2eed8/RUN.md) |
| 2026-12-02 04:49:30 | runtime-nns-idle | `7e2eed8` | pass | [NNS-8 idle server CPU and RSS with Qwen2.5 0.5B loaded](runs/2026-12-02_044930Z_runtime-nns-idle_7e2eed8/RUN.md) |
| 2026-12-02 04:47:24 | runtime-nns-duplex-real | `7e2eed8` | pass | [NNS-8 duplex voice with 3 s of room silence first (speaking while listening)](runs/2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8/RUN.md) |
| 2026-12-02 04:46:50 | runtime-nns-duplex-real | `7e2eed8` | pass | [NNS-8 duplex voice: barge-in, full transcript, idle 0 CPU (no lead silence)](runs/2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8/RUN.md) |
| 2026-12-02 04:45:59 | runtime-nns-duplex-real | `7e2eed8` | fail | [NNS-8 duplex voice, first attempt (Whisper inside the ears receptor)](runs/2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8/RUN.md) |
| 2026-12-02 04:40:00 | runtime-nns | `a4a154f` | pass | [NNS-12 LoRA and Hebbian unit and integration tests (synthetic models)](runs/2026-12-02_044000Z_runtime-nns_a4a154f/RUN.md) |
| 2026-12-02 04:16:30 | runtime-nns-plasticity-real | `a4a154f` | partial | [NNS-12 run 4: LoRA alone, lr 1e-3, 40 steps with replay, on Qwen2.5 0.5B](runs/2026-12-02_041630Z_runtime-nns-plasticity-real_a4a154f/RUN.md) |
| 2026-12-02 03:59:40 | runtime-nns-plasticity-real | `a4a154f` | fail | [NNS-12 run 3: centred sparse Hebbian (eta 8/16/32) vs LoRA lr 5e-3 on Qwen2.5 0.5B](runs/2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f/RUN.md) |
| 2026-12-02 03:44:00 | runtime-nns-plasticity-real | `a4a154f` | fail | [NNS-12 run 2: dense Hebbian eta 16/32/64 vs LoRA lr 5e-3 without replay on Qwen2.5 0.5B](runs/2026-12-02_034400Z_runtime-nns-plasticity-real_a4a154f/RUN.md) |
| 2026-12-02 03:36:30 | runtime-nns-plasticity-real | `a4a154f` | fail | [NNS-12 run 1: dense Hebbian eta 2/4/8 on Qwen2.5 0.5B; LoRA lr 2e-2 diverged](runs/2026-12-02_033630Z_runtime-nns-plasticity-real_a4a154f/RUN.md) |
| 2026-12-02 03:32:48 | swarm | `5775526` | pass | [SWM-10 after merging main: runtime route, nexus-swarm, claude-ui tests + typecheck, claude-rust-core + parity](runs/2026-12-02_033248Z_swarm_5775526/RUN.md) |
| 2026-12-02 03:21:29 | runtime-nns | `9092b04` | partial | [NNS-11 regression: full nexus-runtime suite (with matvec pool and frame/audio reuse)](runs/2026-12-02_032129Z_runtime-nns_9092b04/RUN.md) |
| 2026-12-02 03:15:36 | runtime-nns-frames-real | `9092b04` | pass | [NNS-11 near-duplicate frame reuse: Qwen2-VL 2B, Big Buck Bunny 2 fps](runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2/RUN.md) |
| 2026-12-02 03:15:36 | runtime-nns-frames-real | `9092b04` | pass | [NNS-11 near-duplicate frame reuse: SmolVLM-256M, Big Buck Bunny 10 s clip](runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04/RUN.md) |
| 2026-12-02 03:15:36 | runtime-nns-audio-real | `9092b04` | pass | [NNS-11 exact streaming audio window reuse on Voxtral Mini 3B](runs/2026-12-02_031536Z_runtime-nns-audio-real_9092b04/RUN.md) |
| 2026-12-02 03:01:44 | runtime-qwen35-35b | `6aac4f2` | pass | [Qwen3.5 35B-A3B MoE native on the owner's PC, thinking-aware chat check](runs/2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2/RUN.md) |
| 2026-12-02 02:56:44 | runtime-qwen35 | `7d98355` | pass | [Qwen3.5 0.8B after the thinking-aware chat check](runs/2026-12-02_025644Z_runtime-qwen35_7d98355/RUN.md) |
| 2026-12-02 02:41:42 | runtime-qwen35-35b | `7d98355` | fail | [Qwen3.5 35B-A3B MoE runs natively on the owner's PC (CPU)](runs/2026-12-02_024142Z_runtime-qwen35-35b_7d98355/RUN.md) |
| 2026-12-02 02:22:22 | runtime | `bbe0795` | pass | [nexus-runtime lib + lora_dp after merging main into the NRT-8 branch](runs/2026-12-02_022222Z_runtime_bbe0795/RUN.md) |
| 2026-12-02 02:15:04 | runtime | `b02f455` | pass | [nexus-runtime + nexus-ollama regression after Voxtral audio input](runs/2026-12-02_021504Z_runtime_b02f455/RUN.md) |
| 2026-12-02 02:11:36 | runtime-audio | `b02f455` | pass | [Voxtral through nexus-runtime serve: input_audio parts on /v1/chat/completions](runs/2026-12-02_021136Z_runtime-audio_b02f455/RUN.md) |
| 2026-12-02 02:07:22 | runtime-audio | `b02f455` | pass | [Voxtral Mini 3B listens natively; log-mel and soft tokens vs NumPy reference](runs/2026-12-02_020722Z_runtime-audio_b02f455/RUN.md) |
| 2026-12-02 01:51:03 | lora-dp | `ad206d2` | pass | [LoRA DP after merging main (NRT-5)](runs/2026-12-02_015103Z_lora-dp_ad206d2/RUN.md) |
| 2026-12-02 01:49:52 | runtime | `c08c447` | pass | [nexus-runtime lib and bin tests after LoRA DP](runs/2026-12-02_014952Z_runtime_c08c447/RUN.md) |
| 2026-12-02 01:43:14 | lora-dp-real | `c08c447` | pass | [LoRA DP on Qwen 2.5 0.5B, noise 2.0](runs/2026-12-02_014314Z_lora-dp-real_c08c447/RUN.md) |
| 2026-12-02 01:36:18 | lora-dp-desktop | `c08c447` | pass | [LoRA DP desktop: UI unit tests, claude-rust core, parity](runs/2026-12-02_013618Z_lora-dp-desktop_c08c447/RUN.md) |
| 2026-12-02 01:36:10 | lora-dp-real | `c08c447` | pass | [LoRA DP on Qwen 2.5 0.5B, noise 1.0](runs/2026-12-02_013610Z_lora-dp-real_c08c447/RUN.md) |
| 2026-12-02 01:36:04 | runtime | `65319bc` | pass | [native_backends rerun with a lower free-space floor](runs/2026-12-02_013604Z_runtime_65319bc/RUN.md) |
| 2026-12-02 01:35:24 | runtime | `65319bc` | fail | [nexus-runtime + nexus-ollama after merging main into the NRT-5 branch](runs/2026-12-02_013524Z_runtime_65319bc/RUN.md) |
| 2026-12-02 01:33:52 | lora-dp | `c08c447` | pass | [LoRA DP: trainer, job and HTTP route tests](runs/2026-12-02_013352Z_lora-dp_c08c447/RUN.md) |
| 2026-12-02 01:30:08 | runtime | `47ba8a6` | pass | [desktop_routes rerun with a lower free-space floor](runs/2026-12-02_013008Z_runtime_47ba8a6/RUN.md) |
| 2026-12-02 01:27:31 | runtime | `47ba8a6` | fail | [nexus-runtime + nexus-ollama regression after SmolVLM and Qwen2-VL](runs/2026-12-02_012731Z_runtime_47ba8a6/RUN.md) |
| 2026-12-02 01:24:31 | runtime-vision | `213cbdb` | pass | [Qwen2-VL-2B grounded answers, whole-word checks](runs/2026-12-02_012431Z_runtime-vision_213cbdb/RUN.md) |
| 2026-12-02 01:19:55 | runtime-vision | `213cbdb` | pass | [Qwen2-VL-2B reads pictures natively (dynamic resolution, M-RoPE); soft tokens and logits vs NumPy reference](runs/2026-12-02_011955Z_runtime-vision_213cbdb/RUN.md) |
| 2026-12-02 01:14:37 | network-training-sybil | `6c240fd` | pass | [NT-10 tests after merging main (swarm relay changes)](runs/2026-12-02_011437Z_network-training-sybil_6c240fd/RUN.md) |
| 2026-12-02 01:13:43 | network-training-sybil | `0937efd` | pass | [NT-10 Sybil lab negative control (re-run)](runs/2026-12-02_011343Z_network-training-sybil_0937efd/RUN.md) |
| 2026-12-02 01:12:57 | network-training-sybil | `0937efd` | invalid | [INVALID (Script bug, not a result: grep -q closed the pipe early, so under pipefail the check read as 'did not fail' although the log shows the expected panic 'the Sybil minority dragged the round'. R](runs/2026-12-02_011257Z_network-training-sybil_0937efd/RUN.md) |
| 2026-12-02 01:12:34 | network-training-sybil | `0937efd` | pass | [NT-10 desktop UI tests](runs/2026-12-02_011234Z_network-training-sybil_0937efd/RUN.md) |
| 2026-12-02 01:12:29 | network-training-sybil | `0937efd` | pass | [NT-10 Sybil lab repeated 5 times](runs/2026-12-02_011229Z_network-training-sybil_0937efd/RUN.md) |
| 2026-12-02 01:12:24 | network-training-sybil | `0937efd` | pass | [NT-10 adversarial Sybil lab, two-node lab and desktop contract](runs/2026-12-02_011224Z_network-training-sybil_0937efd/RUN.md) |
| 2026-12-02 01:12:01 | network-training-sybil | `0937efd` | pass | [NT-10 network training unit tests](runs/2026-12-02_011201Z_network-training-sybil_0937efd/RUN.md) |
| 2026-12-02 01:10:00 | runtime-nns | `d71fe0e` | pass | [NNS-10 regression: full nexus-runtime test suite with the matvec pool](runs/2026-12-02_011000Z_runtime-nns_d71fe0e/RUN.md) |
| 2026-12-02 01:10:00 | runtime-nns-pool-real | `d71fe0e` | pass | [NNS-10 matvec pool first trial (pool only in the single matvec path)](runs/2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e/RUN.md) |
| 2026-12-02 01:09:59 | runtime-nns-pool-real | `d71fe0e` | pass | [NNS-10 persistent matvec pool vs scoped threads: speed and identical greedy output](runs/2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e/RUN.md) |
| 2026-12-02 01:09:11 | swarm | `add8379` | pass | [SWM-10 desktop peer list: runtime route, nexus-swarm, claude-ui tests + typecheck, claude-rust-core + parity](runs/2026-12-02_010911Z_swarm_add8379/RUN.md) |
| 2026-12-02 01:00:42 | swarm | `1b54cb7` | pass | [SWM-12 relay after merging main: nexus-swarm tests + clippy, runtime swarm tests](runs/2026-12-02_010042Z_swarm_1b54cb7/RUN.md) |
| 2026-12-02 00:58:49 | desktop-network-training | `4cbb871` | pass | [NT-09 UI typecheck and unit tests after merging main](runs/2026-12-02_005849Z_desktop-network-training_4cbb871/RUN.md) |
| 2026-12-02 00:58:35 | swarm | `1f95f0e` | pass | [SWM-12 relay: nexus-swarm tests + clippy, runtime swarm tests](runs/2026-12-02_005835Z_swarm_1f95f0e/RUN.md) |
| 2026-12-02 00:58:07 | desktop-network-training | `74de6ba` | pass | [NT-09 visual check of the two cards with sample data](runs/2026-12-02_005807Z_desktop-network-training_74de6ba/RUN.md) |
| 2026-12-02 00:56:10 | desktop-network-training | `74de6ba` | pass | [NT-09 desktop UI smoke (Chromium, demo bridge)](runs/2026-12-02_005610Z_desktop-network-training_74de6ba/RUN.md) |
| 2026-12-02 00:55:58 | desktop-network-training | `74de6ba` | pass | [NT-09 runtime contract tests](runs/2026-12-02_005558Z_desktop-network-training_74de6ba/RUN.md) |
| 2026-12-02 00:55:54 | desktop-network-training | `74de6ba` | pass | [NT-09 claude-rust core tests and parity](runs/2026-12-02_005554Z_desktop-network-training_74de6ba/RUN.md) |
| 2026-12-02 00:55:45 | desktop-network-training | `74de6ba` | pass | [NT-09 desktop UI tests](runs/2026-12-02_005545Z_desktop-network-training_74de6ba/RUN.md) |
| 2026-12-02 00:55:40 | runtime-vision | `cc71047` | pass | [SmolVLM-256M reads pictures natively (idefics3 projector), soft tokens vs NumPy reference](runs/2026-12-02_005540Z_runtime-vision_cc71047/RUN.md) |
| 2026-12-02 00:49:12 | claude-ui | `e087356` | pass | [claude-ui smoke with Chats served at once setting](runs/2026-12-02_004912Z_claude-ui_e087356/RUN.md) |
| 2026-12-02 00:49:01 | claude-ui | `e087356` | pass | [claude-ui unit tests with Chats served at once (RCR-13 part 2)](runs/2026-12-02_004901Z_claude-ui_e087356/RUN.md) |
| 2026-12-02 00:48:49 | runtime-cube | `e087356` | pass | [RCR-13 part 2 live: serve --max-sessions 4 without NEXUS_BATCHING](runs/2026-12-02_004849Z_runtime-cube_e087356/RUN.md) |
| 2026-12-02 00:48:44 | runtime-cube | `e087356` | pass | [nexus-runtime full suite after serve --max-sessions (RCR-13 part 2)](runs/2026-12-02_004844Z_runtime-cube_e087356/RUN.md) |
| 2026-12-01 23:33:36 | runtime-ogec | `4cbc22a` | pass | [OGEC-7: full nexus-runtime suite before PR](runs/2026-12-01_233336Z_runtime-ogec_4cbc22a/RUN.md) |
| 2026-12-01 23:26:48 | runtime-ogec | `36bf007` | pass | [OGEC-7 rerun: status route token, seeded speech, settle before memory reading](runs/2026-12-01_232648Z_runtime-ogec_36bf007/RUN.md) |
| 2026-12-01 23:17:34 | runtime-ogec | `36bf007` | fail | [OGEC-7: generator engines released when idle or short of memory (real speech, music, SD-Turbo)](runs/2026-12-01_231734Z_runtime-ogec_36bf007/RUN.md) |
| 2026-12-01 22:54:36 | runtime-ogec | `96c53f9` | pass | [OGEC-1b after merging main: full nexus-runtime suite](runs/2026-12-01_225436Z_runtime-ogec_96c53f9/RUN.md) |
| 2026-12-01 22:48:17 | runtime-ogec | `f6a7b3b` | pass | [OGEC-1b: full nexus-runtime test suite before PR](runs/2026-12-01_224817Z_runtime-ogec_f6a7b3b/RUN.md) |
| 2026-12-01 22:41:26 | runtime-ogec | `f6a7b3b` | pass | [OGEC-1b: SD-Turbo 512 px, full vs banded VAE decode give byte-identical PNGs](runs/2026-12-01_224126Z_runtime-ogec_f6a7b3b/RUN.md) |
| 2026-12-01 22:10:48 | runtime-ogec | `f6a7b3b` | pass | [OGEC-1b: banded native VAE decode vs candle full decode vs plain tiles (512 and 768 px, 3 photos)](runs/2026-12-01_221048Z_runtime-ogec_f6a7b3b/RUN.md) |
| 2026-12-01 20:38:17 | runtime-ogec | `125c731` | pass | [OGEC-1b: shared GroupNorm statistics for tiled SD VAE decoding at 768 px (full, plain tiles, downscaled estimate, synced](runs/2026-12-01_203817Z_runtime-ogec_125c731/RUN.md) |
| 2026-12-01 19:25:01 | runtime | `a38e666` | pass | [OGEC-5 branch: full nexus-runtime suite](runs/2026-12-01_192501Z_runtime_a38e666/RUN.md) |
| 2026-12-01 19:23:08 | runtime-ogec | `5d8f232` | pass | [OGEC-5: live speech stream over HTTP with the stream-closed watcher (engine freed before the next step)](runs/2026-12-01_192308Z_runtime-ogec_5d8f232/RUN.md) |
| 2026-12-01 19:21:17 | runtime-ogec | `5d8f232` | pass | [OGEC-5 barge-in: 20 trials, step cancel incl. check before chunk decode (Parler Q8, live VAD, 20 ms ticks)](runs/2026-12-01_192117Z_runtime-ogec_5d8f232/RUN.md) |
| 2026-12-01 19:16:46 | runtime-ogec | `efb6a81` | pass | [OGEC-5 barge-in: 20 trials, chunk cancel (Parler Q8, live VAD, 20 ms ticks)](runs/2026-12-01_191646Z_runtime-ogec_efb6a81/RUN.md) |
| 2026-12-01 19:15:27 | runtime-ogec | `efb6a81` | pass | [OGEC-5 barge-in: 20 trials, step cancel (Parler Q8, live VAD, 20 ms ticks)](runs/2026-12-01_191527Z_runtime-ogec_efb6a81/RUN.md) |
| 2026-12-01 18:57:10 | runtime | `2077e43` | pass | [OGEC-6b merge head after RCR-6/13/14: full nexus-runtime suite](runs/2026-12-01_185710Z_runtime_2077e43/RUN.md) |
| 2026-12-01 18:51:48 | site | `04519e9` | pass | [Site build and link check before merging PR #437](runs/2026-12-01_185148Z_site_04519e9/RUN.md) |
| 2026-12-01 16:54:11 | runtime-nns | `9cc7e11` | pass | [NNS-7 regression: nexus-runtime lib and NNS / SD integration tests](runs/2026-12-01_165411Z_runtime-nns_9cc7e11/RUN.md) |
| 2026-12-01 16:52:46 | runtime-nns-stepcache-real | `9cc7e11` | pass | [NNS-7 diffusion step cache on SD 2.1-base, 512 px, 20 DDIM steps](runs/2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11/RUN.md) |
| 2026-12-01 16:16:45 | claude-ui | `76f0b7d` | pass | [claude-ui smoke with RCR-13 Sessions tab](runs/2026-12-01_161645Z_claude-ui_76f0b7d/RUN.md) |
| 2026-12-01 16:16:37 | runtime-cube | `76f0b7d` | pass | [RCR-13 live /api/ps capture from nexus-runtime serve](runs/2026-12-01_161637Z_runtime-cube_76f0b7d/RUN.md) |
| 2026-12-01 16:16:14 | claude-ui | `76f0b7d` | pass | [claude-ui unit tests with RCR-13 Sessions tab](runs/2026-12-01_161614Z_claude-ui_76f0b7d/RUN.md) |
| 2026-12-01 16:16:10 | runtime-cube | `76f0b7d` | pass | [nexus-runtime full suite after RCR-13 serving gauges](runs/2026-12-01_161610Z_runtime-cube_76f0b7d/RUN.md) |
| 2026-12-01 16:00:41 | runtime-cube | `2d137b9` | pass | [nexus-runtime full suite with parallel batched MoE experts](runs/2026-12-01_160041Z_runtime-cube_2d137b9/RUN.md) |
| 2026-12-01 16:00:40 | runtime-cube | `2d137b9` | pass | [Batched MoE experts on parallel threads: bit-identity and speed (Granite 3 MoE 1B)](runs/2026-12-01_160040Z_runtime-cube_2d137b9/RUN.md) |
| 2026-12-01 15:59:41 | site | `0abba69` | pass | [Example apps and live panel against a real runtime, after merging main](runs/2026-12-01_155941Z_site_0abba69/RUN.md) |
| 2026-12-01 15:58:27 | site | `0abba69` | pass | [Site build and link check after merging main](runs/2026-12-01_155827Z_site_0abba69/RUN.md) |
| 2026-12-01 15:52:49 | security-scan | `4dd58e5` | pass | [Secret scan: gitleaks over the branch commits and the built site](runs/2026-12-01_155249Z_security-scan_4dd58e5/RUN.md) |
| 2026-12-01 15:51:44 | security-scan | `4dd58e5` | pass | [Site dependency scan: osv-scanner and npm audit over site/tools/package-lock.json](runs/2026-12-01_155144Z_security-scan_4dd58e5/RUN.md) |
| 2026-12-01 15:48:51 | site | `4dd58e5` | pass | [Site build and pre-publication check (links, CSP policy, privacy, structure, headers)](runs/2026-12-01_154851Z_site_4dd58e5/RUN.md) |
| 2026-12-01 15:48:39 | site | `4dd58e5` | pass | [Example scripts (stream_chat.py, inject.sh) against a real NEXUS runtime](runs/2026-12-01_154839Z_site_4dd58e5/RUN.md) |
| 2026-12-01 15:47:42 | site | `4dd58e5` | pass | [Example web apps and a live API panel against a real NEXUS runtime (Chromium)](runs/2026-12-01_154742Z_site_4dd58e5/RUN.md) |
| 2026-12-01 15:44:08 | runtime-cube | `4187498` | pass | [nexus-runtime full suite with RCR-14 KV telemetry](runs/2026-12-01_154408Z_runtime-cube_4187498/RUN.md) |
| 2026-12-01 15:39:26 | claude-ui-mpi-undo-unit | `e1964e5` | pass | [claude-ui tests and typecheck with Undo added message](runs/2026-12-01_153926Z_claude-ui-mpi-undo-unit_e1964e5/RUN.md) |
| 2026-12-01 15:39:22 | claude-rust-mpi-undo | `e1964e5` | pass | [claude-rust-core tests with chat.undo and rollback events](runs/2026-12-01_153922Z_claude-rust-mpi-undo_e1964e5/RUN.md) |
| 2026-12-01 15:39:19 | proxy-mpi-undo | `e1964e5` | pass | [nexus-proxy library tests with the undo relay](runs/2026-12-01_153919Z_proxy-mpi-undo_e1964e5/RUN.md) |
| 2026-12-01 15:38:45 | runtime-cube | `a179ac3` | pass | [RCR-14 benchmark matrix in the cloud: Qwen 2.5 0.5B q8 and Granite 3 MoE 1B](runs/2026-12-01_153845Z_runtime-cube_a179ac3/RUN.md) |
| 2026-12-01 15:37:17 | desktop-parity-merge | `7b44e7b` | pass | [Re-test after the third main merge (NT, RCR, MPI-12, SD, Qwen3.5 work from main)](runs/2026-12-01_153717Z_desktop-parity-merge_7b44e7b/RUN.md) |
| 2026-12-01 15:36:43 | claude-ui-mpi-undo | `6b36d53` | pass | [Desktop click-through: Add to answer and Undo added message on the real app core, proxy and native runtime](runs/2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53/RUN.md) |
| 2026-12-01 15:31:25 | desktop-e2e | `98dbf75` | pass | [Cloud real-window click-through after the main merges and the test detail fixes](runs/2026-12-01_153125Z_desktop-e2e_98dbf75/RUN.md) |
| 2026-12-01 15:31:00 | runtime-cube | `a179ac3` | pass | [RCR-14 benchmark matrix on the owner's PC (Ryzen 9 5900X, llama3.2:1b q8_0)](runs/2026-12-01_153100Z_runtime-cube_a179ac3/RUN.md) |
| 2026-12-01 15:25:01 | desktop-e2e | `90c2060` | pass | [Windows PC real-window click-through on the GPU-safe code (A: drive)](runs/2026-12-01_152501Z_desktop-e2e_90c2060/RUN.md) |
| 2026-12-01 15:24:47 | desktop-mpi-window | `ae05175` | pass | [MPI-12 Add to answer in the real NEXUS Desktop window on Windows: pass (run 4b)](runs/2026-12-01_152447Z_desktop-mpi-window_ae05175/RUN.md) |
| 2026-12-01 15:20:59 | runtime-cube | `5e657c7` | pass | [Undo, injection and lib tests after merging main again](runs/2026-12-01_152059Z_runtime-cube_5e657c7/RUN.md) |
| 2026-12-01 15:16:51 | desktop-mpi-window | `ae05175` | invalid | [MPI-12 real-window run 4 on Windows: blocked, the app under test did not start](runs/2026-12-01_151651Z_desktop-mpi-window_ae05175/RUN.md) |
| 2026-12-01 15:15:01 | runtime | `c035108` | pass | [Regression after merging main again (RCR-8, NT-08, MPI-12): nexus-ollama all tests, nexus-runtime lib + related integrat](runs/2026-12-01_151501Z_runtime_c035108/RUN.md) |
| 2026-12-01 15:12:52 | proxy-mpi-ready | `b89eeab` | pass | [nexus-proxy library tests after the native-ready wait](runs/2026-12-01_151252Z_proxy-mpi-ready_b89eeab/RUN.md) |
| 2026-12-01 15:12:46 | runtime-cube | `e7aacc0` | pass | [nexus-runtime full suite with RCR-6 undo after merging main](runs/2026-12-01_151246Z_runtime-cube_e7aacc0/RUN.md) |
| 2026-12-01 15:09:26 | ogec-tts-pc | `0224562` | pass | [OGEC-6 native Parler-tiny TTS f32/q8 vs Piper 1.8.0, CPU](runs/2026-12-01_150926Z_ogec-tts-pc_0224562/RUN.md) |
| 2026-12-01 15:08:18 | runtime | `e9d03c0` | pass | [Regression after merging main: nexus-ollama all tests, nexus-runtime lib + related integration tests](runs/2026-12-01_150818Z_runtime_e9d03c0/RUN.md) |
| 2026-12-01 15:07:03 | desktop-parity-merge | `ed1e460` | pass | [Re-test after the second main merge (MPI-12 proxy streams, RCR-8)](runs/2026-12-01_150703Z_desktop-parity-merge_ed1e460/RUN.md) |
| 2026-12-01 15:06:52 | runtime-cube | `0c08649` | pass | [nexus-runtime full suite with RCR-6 undo](runs/2026-12-01_150652Z_runtime-cube_0c08649-2/RUN.md) |
| 2026-12-01 15:06:52 | runtime-cube | `0c08649` | pass | [RCR-6 undo of an injection: serial, batched, HTTP and real Qwen 2.5 0.5B](runs/2026-12-01_150652Z_runtime-cube_0c08649/RUN.md) |
| 2026-12-01 15:05:37 | runtime-mpi-http | `cf02f87` | pass | [mpi_inject_http after the stable picture-refusal test](runs/2026-12-01_150537Z_runtime-mpi-http_cf02f87/RUN.md) |
| 2026-12-01 15:05:20 | runtime | `0954494` | pass | [OGEC-6b merge head after NT-08: full nexus-runtime suite](runs/2026-12-01_150520Z_runtime_0954494/RUN.md) |
| 2026-12-01 15:01:43 | desktop-parity-merge | `d0a297e` | pass | [Re-test after merging main (MPI-12, RCR-6, NT-05) into desktop parity part 2](runs/2026-12-01_150143Z_desktop-parity-merge_d0a297e/RUN.md) |
| 2026-12-01 15:01:02 | desktop-mpi-window | `cf02f87` | fail | [MPI-12 Add to answer in the real NEXUS Desktop window on Windows, run 3 (after the proxy stream-timeout fix)](runs/2026-12-01_150102Z_desktop-mpi-window_cf02f87/RUN.md) |
| 2026-12-01 15:00:54 | proxy | `61776bc` | pass | [OGEC-6b merge head: nexus-proxy tests after MPI-12 merge](runs/2026-12-01_150054Z_proxy_61776bc/RUN.md) |
| 2026-12-01 14:59:34 | runtime | `a7d8aa4` | pass | [nexus-runtime full suite on the fifth OGEC-6b merge head (cube folding merged)](runs/2026-12-01_145934Z_runtime_a7d8aa4/RUN.md) |
| 2026-12-01 14:57:39 | runtime-diffusion | `632b2e8` | pass | [Diffusion pre-step skip hook on real SD 2.1-base, plus image library tests (rerun after compile fix)](runs/2026-12-01_145739Z_runtime-diffusion_632b2e8/RUN.md) |
| 2026-12-01 14:57:26 | proxy-mpi-stream-real | `353a60d` | pass | [Real proxy + native runtime: an injected reply runs past the 30 s upstream timeout](runs/2026-12-01_145726Z_proxy-mpi-stream-real_353a60d/RUN.md) |
| 2026-12-01 14:55:33 | proxy-mpi-stream | `353a60d` | pass | [nexus-proxy library tests after the injectable-stream timeout fix](runs/2026-12-01_145533Z_proxy-mpi-stream_353a60d/RUN.md) |
| 2026-12-01 14:53:49 | runtime-diffusion | `632b2e8` | fail | [Diffusion pre-step skip hook on real SD 2.1-base, plus image library tests](runs/2026-12-01_145349Z_runtime-diffusion_632b2e8/RUN.md) |
| 2026-12-01 14:52:26 | desktop-e2e | `aaa1e45` | pass | [Real-window desktop click-through with GPU safety (List GPUs runs nothing, Test GPUs confirmed)](runs/2026-12-01_145226Z_desktop-e2e_aaa1e45/RUN.md) |
| 2026-12-01 14:52:11 | claude-ui | `dd9be6f` | pass | [claude-ui tests after the Speed tab hint change](runs/2026-12-01_145211Z_claude-ui_dd9be6f/RUN.md) |
| 2026-12-01 14:52:02 | network-training | `7857456` | pass | [NT-08 tests after the publish change and merging main](runs/2026-12-01_145202Z_network-training_7857456/RUN.md) |
| 2026-12-01 14:50:06 | runtime | `632b2e8` | pass | [Regression after Gated DeltaNet + prefetch opt-in: nexus-ollama all tests, nexus-runtime lib + related integration tests](runs/2026-12-01_145006Z_runtime_632b2e8/RUN.md) |
| 2026-12-01 14:48:58 | runtime-deepseek-671b | `169dfa6` | fail | [671B prefill A/B on the owner's PC: page-in prefetch on vs off, batched vs token by token](runs/2026-12-01_144858Z_runtime-deepseek-671b_169dfa6/RUN.md) |
| 2026-12-01 14:48:20 | runtime-cube | `82b4e9f` | pass | [nexus-runtime full suite with RCR-8 after rebase on main](runs/2026-12-01_144820Z_runtime-cube_82b4e9f/RUN.md) |
| 2026-12-01 14:47:51 | desktop-mpi-window | `a1e7081` | fail | [MPI-12 Add to answer in the real NEXUS Desktop window on Windows, re-run with the hardened check](runs/2026-12-01_144751Z_desktop-mpi-window_a1e7081/RUN.md) |
| 2026-12-01 14:45:33 | runtime | `6b29dc6` | fail | [nexus-runtime full suite on the fourth OGEC-6b merge head](runs/2026-12-01_144533Z_runtime_6b29dc6/RUN.md) |
| 2026-12-01 11:27:00 | runtime-nns-moe-pc | `babcc61` | pass | [Qwen3-Coder-30B-A3B expert mass over 1,024 WikiText-2 tokens (PC, re-run)](runs/2026-12-01_112700Z_runtime-nns-moe-pc_babcc61/RUN.md) |
| 2026-12-01 11:22:31 | runtime | `632b2e8` | fail | [Regression after Gated DeltaNet + NRT-7: nexus-ollama all tests, nexus-runtime lib + related integration tests](runs/2026-12-01_112231Z_runtime_632b2e8/RUN.md) |
| 2026-12-01 11:21:30 | runtime | `ad9b3cb` | pass | [Full nexus-runtime lib/bin tests and adapter, desktop-route, swarm, network training integration tests with NT-08](runs/2026-12-01_112130Z_runtime_ad9b3cb/RUN.md) |
| 2026-12-01 11:21:13 | runtime-qwen35 | `632b2e8` | pass | [Qwen3.5-0.8B (Gated DeltaNet) native: answers, state reset, logits vs NumPy reference; synthetic layouts](runs/2026-12-01_112113Z_runtime-qwen35_632b2e8/RUN.md) |
| 2026-12-01 11:20:40 | desktop-mpi-window | `4488bba` | fail | [MPI-12 Add to answer in the real NEXUS Desktop window on Windows (--mpi-only)](runs/2026-12-01_112040Z_desktop-mpi-window_4488bba/RUN.md) |
| 2026-12-01 11:19:07 | network-training | `ad9b3cb` | pass | [NT-08 network training: quarantine, strikes, rounds, poisoning, two-node swarm lab](runs/2026-12-01_111907Z_network-training_ad9b3cb/RUN.md) |
| 2026-12-01 11:18:24 | runtime-cube | `93bb610` | pass | [nexus-runtime full test suite with RCR-8 early-exit drafts](runs/2026-12-01_111824Z_runtime-cube_93bb610/RUN.md) |
| 2026-12-01 11:18:18 | runtime-cube | `93bb610` | pass | [RCR-8 early-exit self-speculation on real models (Qwen 2.5 0.5B, Gemma 2 2B, Granite 3 MoE)](runs/2026-12-01_111818Z_runtime-cube_93bb610/RUN.md) |
| 2026-12-01 11:11:40 | runtime | `418efe9` | pass | [nexus-runtime full suite on the third OGEC-6b merge head (after RCR rollback landed)](runs/2026-12-01_111140Z_runtime_418efe9/RUN.md) |
| 2026-12-01 11:11:33 | runtime-mpi-regress | `062489a` | pass | [Injection regression tests after the picture mailbox change](runs/2026-12-01_111133Z_runtime-mpi-regress_062489a/RUN.md) |
| 2026-12-01 11:11:13 | runtime-lib | `062489a` | pass | [nexus-runtime library tests after DeepSeek-V2 chat format and picture mailbox](runs/2026-12-01_111113Z_runtime-lib_062489a/RUN.md) |
| 2026-12-01 11:07:49 | runtime-mpi-image-http | `062489a` | pass | [Pictures injected into running streams over HTTP (MPI-3), synthetic + real Gemma 3 4B](runs/2026-12-01_110749Z_runtime-mpi-image-http_062489a/RUN.md) |
| 2026-12-01 11:05:25 | proxy-mpi-image | `062489a` | pass | [Proxy inject route carries pictures (MPI-3 over HTTP)](runs/2026-12-01_110525Z_proxy-mpi-image_062489a/RUN.md) |
| 2026-12-01 11:05:15 | runtime-mpi-real-deepseek | `062489a` | pass | [Mid-prompt injection on real DeepSeek-V2-Lite-Chat (MPI-2), with the DeepSeek-V2 chat format](runs/2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a/RUN.md) |
| 2026-12-01 11:01:16 | runtime | `e853349` | pass | [nexus-runtime full suite on the second OGEC-6b merge head (after RCR-5 adapters landed)](runs/2026-12-01_110116Z_runtime_e853349/RUN.md) |
| 2026-12-01 10:58:25 | gpu-safety | `586aa5d` | pass | [GPU safety: shell core re-run after fixing the action table sizes](runs/2026-12-01_105825Z_gpu-safety_586aa5d/RUN.md) |
| 2026-12-01 10:55:04 | runtime-cube | `95c6738` | pass | [RCR-6: session checkpoints, rollback and fork, full runtime suite](runs/2026-12-01_105504Z_runtime-cube_95c6738/RUN.md) |
| 2026-12-01 10:54:34 | runtime-diffusion | `169dfa6` | pass | [NRT-7 multi-step diffusion through the image pipeline (unit + real SD 2.1-base)](runs/2026-12-01_105434Z_runtime-diffusion_169dfa6/RUN.md) |
| 2026-12-01 10:54:10 | runtime-mpi-real-mamba | `4488bba` | pass | [Mid-prompt injection on a real pure Mamba model (MPI-2)](runs/2026-12-01_105410Z_runtime-mpi-real-mamba_4488bba/RUN.md) |
| 2026-12-01 10:53:58 | runtime-mpi-real-deepseek | `4488bba` | fail | [Mid-prompt injection on real DeepSeek-V2-Lite-Chat (MPI-2)](runs/2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba/RUN.md) |
| 2026-12-01 10:53:16 | gpu-safety | `9fd5094` | fail | [GPU safety: kernels crate, runtime GPU and desktop task routes, shell core, after the display-stall fix](runs/2026-12-01_105316Z_gpu-safety_9fd5094/RUN.md) |
| 2026-12-01 10:51:56 | generations | `ae1388a` | pass | [NT-05 generations and adapter tests after merging main (RCR-5 part 3 adapter changes)](runs/2026-12-01_105156Z_generations_ae1388a/RUN.md) |
| 2026-12-01 10:50:00 | runtime-cube | `95c6738` | pass | [RCR-6 real models: rollback over an injection is exact](runs/2026-12-01_105000Z_runtime-cube_95c6738/RUN.md) |
| 2026-12-01 10:48:54 | runtime | `0d22e57` | pass | [nexus-runtime full suite on the OGEC-6b / OGEC-3-text merge head (live Parler tests on)](runs/2026-12-01_104854Z_runtime_0d22e57/RUN.md) |
| 2026-12-01 10:47:01 | runtime | `e620ac2` | pass | [Full nexus-runtime lib/bin tests and adapter, desktop-route, cube adapter integration tests with NT-05](runs/2026-12-01_104701Z_runtime_e620ac2/RUN.md) |
| 2026-12-01 10:44:27 | generations | `e620ac2` | pass | [NT-05 adapter generations: store, auto-apply at load, routes, CLI](runs/2026-12-01_104427Z_generations_e620ac2/RUN.md) |
| 2026-12-01 10:44:09 | runtime-ogec | `aa4ae27` | pass | [OGEC-6b native speech over HTTP with Q8 decoder and 20:10:3 plan (rerun of the OGEC-6 live checks)](runs/2026-12-01_104409Z_runtime-ogec_aa4ae27/RUN.md) |
| 2026-12-01 10:44:08 | runtime-ogec | `aa4ae27` | pass | [OGEC-3 text clock: nexus_timestamps on four streamed text routes](runs/2026-12-01_104408Z_runtime-ogec_aa4ae27/RUN.md) |
| 2026-12-01 10:43:40 | runtime-nns | `a88726f` | pass | [NNS-5 tests on the merged head of PR #414](runs/2026-12-01_104340Z_runtime-nns_a88726f/RUN.md) |
| 2026-12-01 10:42:02 | runtime-deepseek | `abf0abd` | pass | [Batched MLA on main's batched MoE, with forced weight prefetch: bit-identity and Lite prefill speed](runs/2026-12-01_104202Z_runtime-deepseek_abf0abd/RUN.md) |
| 2026-12-01 10:41:24 | claude-ui | `d18a227` | pass | [After merging main again: claude-ui tests and build, shell core tests, runtime build](runs/2026-12-01_104124Z_claude-ui_d18a227/RUN.md) |
| 2026-12-01 10:40:26 | desktop-e2e | `18b4a02` | pass | [Real-window desktop click-through after merging main (PR #417)](runs/2026-12-01_104026Z_desktop-e2e_18b4a02/RUN.md) |
| 2026-12-01 10:40:02 | runtime-cube | `480e787` | pass | [RCR-5 part 3: nexus_adapter on Ollama routes, MLA merge cache, full runtime suite](runs/2026-12-01_104002Z_runtime-cube_480e787/RUN.md) |
| 2026-12-01 10:37:38 | runtime-ogec | `6496fdb` | pass | [OGEC-6b native TTS, Q8_0 decoder layers with f32 output heads: speed, SNR, Whisper-tiny WER, smaller decode context](runs/2026-12-01_103738Z_runtime-ogec_6496fdb/RUN.md) |
| 2026-12-01 10:36:22 | runtime-nns | `c8c910d` | pass | [NNS-5 tests on main with NT-06 (merge time)](runs/2026-12-01_103622Z_runtime-nns_c8c910d/RUN.md) |
| 2026-12-01 10:35:23 | runtime | `18b4a02` | pass | [After merging main: runtime desktop task tests, swarm routes, nexus-ollama big_model](runs/2026-12-01_103523Z_runtime_18b4a02/RUN.md) |
| 2026-12-01 10:32:28 | claude-ui-mpi-click | `417301d` | pass | [Desktop click-through of mid-prompt injection (MPI-12), cloud](runs/2026-12-01_103228Z_claude-ui-mpi-click_417301d/RUN.md) |
| 2026-12-01 10:32:24 | runtime | `131dc3c` | fail | [After merging main: runtime desktop task tests, nexus-ollama big_model, clippy-free build of the merge](runs/2026-12-01_103224Z_runtime_131dc3c/RUN.md) |
| 2026-12-01 10:31:55 | runtime-nns | `cad580d` | pass | [NNS-5 runtime tests on main with PR #415 (batched gated FFN)](runs/2026-12-01_103155Z_runtime-nns_cad580d/RUN.md) |
| 2026-12-01 10:31:01 | claude-rust | `417301d` | pass | [claude-rust core tests after the native-injection announcement (MPI-12)](runs/2026-12-01_103101Z_claude-rust_417301d/RUN.md) |
| 2026-12-01 10:27:40 | runtime-cube | `3eebedb` | pass | [RCR-3 part 2: layer-range embedding blocks, full runtime suite](runs/2026-12-01_102740Z_runtime-cube_3eebedb/RUN.md) |
| 2026-12-01 10:27:22 | runtime-nns | `ffbafc3` | pass | [NNS-5 runtime tests after merging main again (merge time)](runs/2026-12-01_102722Z_runtime-nns_ffbafc3/RUN.md) |
| 2026-12-01 10:24:51 | desktop-e2e | `aa089f2` | pass | [Real-window desktop click-through with the new screens (final cloud run)](runs/2026-12-01_102451Z_desktop-e2e_aa089f2/RUN.md) |
| 2026-12-01 10:24:38 | desktop-e2e | `f03d9a0` | fail | [Real-window desktop click-through with the new screens (run 2 of the day, before the last test fixes)](runs/2026-12-01_102438Z_desktop-e2e_f03d9a0/RUN.md) |
| 2026-12-01 10:22:31 | runtime-nns | `c199842` | pass | [NNS-5 runtime tests after merging main](runs/2026-12-01_102231Z_runtime-nns_c199842/RUN.md) |
| 2026-12-01 10:19:20 | runtime | `ab7940a` | pass | [Full nexus-runtime lib and bin tests with NT-06](runs/2026-12-01_101920Z_runtime_ab7940a/RUN.md) |
| 2026-12-01 10:19:19 | dp | `ab7940a` | pass | [NT-06 DP tests, rerun after the test fix](runs/2026-12-01_101919Z_dp_ab7940a/RUN.md) |
| 2026-12-01 10:17:59 | runtime-nns | `c494395` | pass | [NNS-5 predicted-neuron modes: runtime lib, NNS, integration and claude-ui tests](runs/2026-12-01_101759Z_runtime-nns_c494395/RUN.md) |
| 2026-12-01 10:17:14 | runtime-cube | `de9d944` | pass | [RCR-3 part 1: batched MoE and model variants, full runtime suite](runs/2026-12-01_101714Z_runtime-cube_de9d944/RUN.md) |
| 2026-12-01 10:15:45 | runtime-mpi-image | `74f67ae` | pass | [Picture injected mid-answer: synthetic equality and real Gemma 3 4B](runs/2026-12-01_101545Z_runtime-mpi-image_74f67ae/RUN.md) |
| 2026-12-01 10:15:00 | runtime-nns-moe-pc | `babcc61` | partial | [Qwen3-Coder-30B-A3B expert mass over 1,024 WikiText-2 tokens (PC)](runs/2026-12-01_101500Z_runtime-nns-moe-pc_babcc61/RUN.md) |
| 2026-12-01 10:15:00 | runtime-deepseek-671b | `ebd4065` | partial | [671B prefill profile: disk page faults, not compute, limit both paths](runs/2026-12-01_101500Z_runtime-deepseek-671b_ebd4065/RUN.md) |
| 2026-12-01 10:14:12 | runtime-nns-pred-real | `c494395` | pass | [NNS-5 gate-guided neurons (pred) on Phi-4-mini](runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395-2/RUN.md) |
| 2026-12-01 10:14:12 | runtime-nns-pred-real | `c494395` | pass | [NNS-5 gate-guided neurons (pred) on Qwen2.5 0.5B](runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395/RUN.md) |
| 2026-12-01 10:14:11 | runtime-nns-pred-real | `c494395` | pass | [NNS-5 low-rank neuron predictor on Qwen2.5 0.5B (negative)](runs/2026-12-01_101411Z_runtime-nns-pred-real_c494395/RUN.md) |
| 2026-12-01 10:13:27 | dp | `04453c8` | fail | [NT-06 DP-SGD, accountant, passive privacy budget, dp_required verify](runs/2026-12-01_101327Z_dp_04453c8/RUN.md) |
| 2026-12-01 10:13:09 | dp-accountant | `04453c8` | pass | [NT-06 RDP accountant vs Google dp-accounting 0.4.4 reference](runs/2026-12-01_101309Z_dp-accountant_04453c8/RUN.md) |
| 2026-12-01 10:12:00 | runtime-cube | `de9d944` | pass | [RCR-3 real models: batched pass bit-identical, MoE tokens/s](runs/2026-12-01_101200Z_runtime-cube_de9d944/RUN.md) |
| 2026-12-01 10:08:24 | claude-rust | `f03d9a0` | pass | [Desktop shell core tests: new runtime actions, endpoint builders, confirmations, parity fixtures](runs/2026-12-01_100824Z_claude-rust_f03d9a0/RUN.md) |
| 2026-12-01 10:07:44 | swarm | `b4a28eb` | pass | [SWM-2 nexus-stuns static build runs unprivileged (UID 10001, no capabilities)](runs/2026-12-01_100744Z_swarm_b4a28eb/RUN.md) |
| 2026-12-01 10:07:10 | swarm | `b4a28eb` | pass | [SWM-2 nexus-stuns: binary abuse tests, rendezvous mode, signed list, full nexus-swarm suite, clippy](runs/2026-12-01_100710Z_swarm_b4a28eb/RUN.md) |
| 2026-12-01 10:05:00 | runtime-diffusion | `ebd4065` | pass | [SD 2.1-base multi-step (DDIM / UniPC, guidance) native on candle](runs/2026-12-01_100500Z_runtime-diffusion_ebd4065/RUN.md) |
| 2026-12-01 10:03:19 | runtime-mpi-media | `2620250` | pass | [Media edits on real SD-Turbo, MusicGen small and Parler-TTS tiny](runs/2026-12-01_100319Z_runtime-mpi-media_2620250/RUN.md) |
| 2026-12-01 10:02:10 | runtime | `f03d9a0` | pass | [Runtime desktop tasks: registry unit tests, desktop task HTTP routes, big_model RunControl](runs/2026-12-01_100210Z_runtime_f03d9a0/RUN.md) |
| 2026-12-01 10:00:38 | runtime-ogec | `e0162b9` | pass | [OGEC-6b native TTS with Q8_0 decoder weights: speed, SNR vs whole clip, Whisper-tiny WER](runs/2026-12-01_100038Z_runtime-ogec_e0162b9/RUN.md) |
| 2026-12-01 10:00:07 | claude-ui | `f03d9a0` | pass | [claude-ui unit tests, i18n check and build for desktop parity part 2](runs/2026-12-01_100007Z_claude-ui_f03d9a0/RUN.md) |
| 2026-12-01 09:59:15 | runtime-deepseek | `aff73b8` | pass | [Batched DeepSeek/MoE prefill: bit-identity and real DeepSeek-Coder-V2-Lite prefill speed](runs/2026-12-01_095915Z_runtime-deepseek_aff73b8/RUN.md) |
| 2026-12-01 09:56:28 | runtime | `aff73b8` | pass | [Re-run of native_backends after freeing disk space](runs/2026-12-01_095628Z_runtime_aff73b8/RUN.md) |
| 2026-12-01 09:55:00 | runtime-deepseek-671b | `aff73b8` | fail | [671B DeepSeek-V3 on the PC: batched prefill A/B (batched slower from disk)](runs/2026-12-01_095500Z_runtime-deepseek-671b_aff73b8/RUN.md) |
| 2026-12-01 09:53:57 | runtime-cube | `8cbbcb2` | pass | [RCR-5 part 2 + RCR-15 after rebase on main (MPI-4 merged)](runs/2026-12-01_095357Z_runtime-cube_8cbbcb2/RUN.md) |
| 2026-12-01 09:51:38 | runtime | `aff73b8` | fail | [nexus-runtime full suite after batched DeepSeek/MoE prefill](runs/2026-12-01_095138Z_runtime_aff73b8/RUN.md) |
| 2026-12-01 09:48:58 | runtime-cube | `bb23805` | pass | [RCR-5 part 2: adapter library and per-request adapters](runs/2026-12-01_094858Z_runtime-cube_bb23805/RUN.md) |
| 2026-12-01 09:47:09 | runtime-ogec | `eae11a7` | pass | [OGEC-6b native TTS speed-up: same measurement as OGEC-6 with cross-attention K/V cached once per request](runs/2026-12-01_094709Z_runtime-ogec_eae11a7/RUN.md) |
| 2026-12-01 09:44:45 | runtime-deepseek | `aff73b8` | pass | [DeepSeek-Coder-V2-Lite prefill speed, first run (archived late)](runs/2026-12-01_094445Z_runtime-deepseek_aff73b8/RUN.md) |
| 2026-12-01 09:38:58 | runtime-mpi-tools | `6e833a9` | pass | [Injection on tool-enabled streamed chats, plus the existing injection HTTP contracts](runs/2026-12-01_093858Z_runtime-mpi-tools_6e833a9/RUN.md) |
| 2026-12-01 09:38:18 | swarm | `062173e` | pass | [SWM-14 transport: blob topics, full nexus-swarm suite, clippy](runs/2026-12-01_093818Z_swarm_062173e/RUN.md) |
| 2026-12-01 09:36:36 | runtime-mpi-families | `d168672` | pass | [Injection equals a longer prompt on every family: gate off, sffn, keep, adaptive experts (after NNS-2/NNS-3 merged)](runs/2026-12-01_093636Z_runtime-mpi-families_d168672/RUN.md) |
| 2026-12-01 09:33:59 | runtime-cube | `cb207cb` | pass | [RCR-10 slice pipeline re-measured on a 12-core PC](runs/2026-12-01_093359Z_runtime-cube_cb207cb/RUN.md) |
| 2026-12-01 09:20:42 | swarm | `78bddd0` | pass | [SWM-9 after merging main (#405): swarm suite and runtime swarm tests](runs/2026-12-01_092042Z_swarm_78bddd0/RUN.md) |
| 2026-12-01 09:15:24 | runtime-nns | `c66c146` | pass | [NNS-13 route tests after merging main](runs/2026-12-01_091524Z_runtime-nns_c66c146/RUN.md) |
| 2026-12-01 09:09:35 | runtime-nns | `babcc61` | pass | [NNS-13 runtime routes: lib, NNS, server integration and P2P profile tests](runs/2026-12-01_090935Z_runtime-nns_babcc61/RUN.md) |
| 2026-12-01 09:09:35 | claude-ui | `babcc61` | pass | [NNS-13 desktop Speed tab: claude-ui tests, type-check, parity fixtures and claude-rust core](runs/2026-12-01_090935Z_claude-ui_babcc61/RUN.md) |
| 2026-12-01 09:08:14 | swarm | `3a9fd15` | pass | [SWM-9 swarm manager (final): nexus-swarm suite, manager labs, runtime swarm tests, clippy](runs/2026-12-01_090814Z_swarm_3a9fd15/RUN.md) |
| 2026-12-01 09:04:47 | swarm | `12e230e` | pass | [SWM-9 swarm manager: nexus-swarm suite, manager labs, runtime swarm tests, clippy](runs/2026-12-01_090447Z_swarm_12e230e/RUN.md) |
| 2026-12-01 08:51:53 | runtime-nns-moe-real | `babcc61` | pass | [NNS-3: expert mass over 1,024 tokens of WikiText-2 test, Granite 4.0 H Tiny (Q8_0)](runs/2026-12-01_085153Z_runtime-nns-moe-real_babcc61/RUN.md) |
| 2026-12-01 08:43:04 | swarm | `8f251da` | pass | [fuzz_swarm_directory 300 s (SWM-7, SWM-8)](runs/2026-12-01_084304Z_swarm_8f251da/RUN.md) |
| 2026-12-01 08:34:19 | swarm | `8f251da` | pass | [SWM-7 discovery: LAN multicast, rendezvous, peer exchange](runs/2026-12-01_083419Z_swarm_8f251da/RUN.md) |
| 2026-12-01 08:28:55 | swarm | `0694f1d` | pass | [SWM-8 slice exchange: multi-peer, liar caught, resume, server refusals](runs/2026-12-01_082855Z_swarm_0694f1d/RUN.md) |
| 2026-12-01 08:18:00 | swarm | `2fefbfe` | pass | [fuzz_swarm_frame 300 s (SWM-6)](runs/2026-12-01_081800Z_swarm_2fefbfe/RUN.md) |
| 2026-12-01 08:07:42 | swarm | `2fefbfe` | pass | [SWM-6 QUIC + TLS 1.3 sessions, compressed frames, hole punching through simulated NATs](runs/2026-12-01_080742Z_swarm_2fefbfe/RUN.md) |
| 2026-12-01 07:57:15 | swarm | `b3b8878` | pass | [SWM-5 swarm settings, consent, kill switch, routes and CLI](runs/2026-12-01_075715Z_swarm_b3b8878/RUN.md) |
| 2026-12-01 07:45:00 | runtime-nns-moe-pc | `be95632` | pass | [NNS-2 / NNS-3 on gpt-oss-20b (owner's PC)](runs/2026-12-01_074500Z_runtime-nns-moe-pc_be95632/RUN.md) |
| 2026-12-01 07:35:23 | swarm | `d009259` | pass | [SWM-4 fuzz_swarm_manifest: manifest decode + have-maps, 300 s libFuzzer](runs/2026-12-01_073523Z_swarm_d009259/RUN.md) |
| 2026-12-01 07:33:23 | p2p-profile | `84571fa` | pass | [nexus-p2p-profile at merge head of ADR-039 M0](runs/2026-12-01_073323Z_p2p-profile_84571fa/RUN.md) |
| 2026-12-01 07:26:35 | swarm | `d009259` | pass | [SWM-4 slice manifests and swarm ids: nexus-swarm tests + runtime GGUF manifest test](runs/2026-12-01_072635Z_swarm_d009259/RUN.md) |
| 2026-12-01 07:12:42 | swarm | `b25a362` | pass | [SWM-3 fuzz_swarm_advert: envelopes, adverts, advert book, 300 s libFuzzer](runs/2026-12-01_071242Z_swarm_b25a362/RUN.md) |
| 2026-12-01 07:10:41 | p2p-profile | `80fd632` | pass | [nexus-p2p-profile after merging main into ADR-039 M0 branch](runs/2026-12-01_071041Z_p2p-profile_80fd632/RUN.md) |
| 2026-12-01 07:04:06 | swarm | `b25a362` | pass | [SWM-3/SWM-15 identity, signed envelopes, adverts, capabilities: nexus-swarm tests + clippy](runs/2026-12-01_070406Z_swarm_b25a362/RUN.md) |
| 2026-12-01 07:01:28 | p2p-profile | `2ec4927` | pass | [nexus-p2p-profile tests after P2P-AI ADR-039 M0 advert fields](runs/2026-12-01_070128Z_p2p-profile_2ec4927/RUN.md) |
| 2026-12-01 06:53:00 | runtime-nns-moe-pc | `be95632` | pass | [NNS-2 / NNS-3 on Qwen3-Coder-30B-A3B (owner's PC)](runs/2026-12-01_065300Z_runtime-nns-moe-pc_be95632/RUN.md) |
| 2026-12-01 06:52:10 | swarm | `3cf2674` | pass | [SWM-1 fuzz_stun: STUN codec + responder, 300 s libFuzzer](runs/2026-12-01_065210Z_swarm_3cf2674/RUN.md) |
| 2026-12-01 06:51:34 | runtime-nns | `3f9161d` | pass | [NNS-3 tests: expert mass parsing, trimming, synthetic MoE](runs/2026-12-01_065134Z_runtime-nns_3f9161d/RUN.md) |
| 2026-12-01 06:51:34 | runtime-nns-moe-real | `3f9161d` | partial | [NNS-3: expert mass on Granite 4.0 H Tiny (Q8_0), with the NNS-2 gate rows repeated](runs/2026-12-01_065134Z_runtime-nns-moe-real_3f9161d/RUN.md) |
| 2026-12-01 06:43:34 | swarm | `3cf2674` | pass | [SWM-1 on the owner's PC: nexus-swarm tests and real public STUN probe](runs/2026-12-01_064334Z_swarm_3cf2674/RUN.md) |
| 2026-12-01 06:37:55 | swarm | `b6f3af3` | fail | [SWM-1 real public STUN probe from the cloud container](runs/2026-12-01_063755Z_swarm_b6f3af3/RUN.md) |
| 2026-12-01 06:37:47 | swarm | `b6f3af3` | pass | [SWM-1 NEXUS STUN codec, client and responder: unit + loopback integration tests](runs/2026-12-01_063747Z_swarm_b6f3af3/RUN.md) |
| 2026-12-01 06:32:01 | runtime-nns | `3d8a5d9` | pass | [NNS synthetic suites on the second merge head of PR #393](runs/2026-12-01_063201Z_runtime-nns_3d8a5d9/RUN.md) |
| 2026-12-01 06:27:21 | runtime-nns | `a083c46` | pass | [Merge-head tests: NNS suites plus MPI families with the gate on MoE](runs/2026-12-01_062721Z_runtime-nns_a083c46/RUN.md) |
| 2026-12-01 06:24:24 | runtime-nns | `57c1a4d` | pass | [Synthetic tests: MoE gating, .nxn auto-loading, nxn unit tests, recovery tests](runs/2026-12-01_062424Z_runtime-nns_57c1a4d/RUN.md) |
| 2026-12-01 06:24:24 | runtime-nns-moe-real | `57c1a4d` | partial | [NNS-2: sffn / sdown gate inside MoE experts on Granite 4.0 H Tiny (Q8_0)](runs/2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d/RUN.md) |
| 2026-12-01 06:14:44 | runtime-nns-recover-real | `57c1a4d` | partial | [NNS-1e: top-64 distillation on WikiText-2, Qwen2.5 0.5B sffn=0.5 (stopped at 112k of 150k tokens)](runs/2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d/RUN.md) |
| 2026-12-01 05:33:13 | p2p-profile | `e697b99` | pass | [nexus-p2p-profile tests + clippy with P2P-AI advert fields](runs/2026-12-01_053313Z_p2p-profile_e697b99/RUN.md) |
| 2026-12-01 04:20:28 | runtime | `c8db65f` | pass | [nexus-runtime full suite on the OGEC-6 merge head (after merging main)](runs/2026-12-01_042028Z_runtime_c8db65f/RUN.md) |
| 2026-12-01 04:14:21 | runtime | `3ef6fe3` | pass | [nexus-runtime full suite with OGEC-6 (native TTS), live Parler engine test enabled](runs/2026-12-01_041421Z_runtime_3ef6fe3/RUN.md) |
| 2026-12-01 04:11:28 | runtime-ogec | `90cd6b9` | pass | [OGEC-6 native speech over HTTP: stream contract, gate on text and description, /v1/audio/speech in process, disconnect](runs/2026-12-01_041128Z_runtime-ogec_90cd6b9/RUN.md) |
| 2026-12-01 04:02:18 | runtime-nns-recover | `02e902f` | pass | [NNS-1d and NNS-6 synthetic tests on the second merge head](runs/2026-12-01_040218Z_runtime-nns-recover_02e902f/RUN.md) |
| 2026-12-01 03:59:54 | runtime-ogec | `b7a33ae` | pass | [OGEC-6 native streaming TTS (Parler-TTS tiny): first audio, RTF, SNR vs whole clip, Whisper-tiny WER, cancel](runs/2026-12-01_035954Z_runtime-ogec_b7a33ae/RUN.md) |
| 2026-12-01 03:43:53 | runtime-nns-recover | `02c9b39` | pass | [NNS-1d and NNS-6 synthetic tests on the merge head](runs/2026-12-01_034353Z_runtime-nns-recover_02c9b39/RUN.md) |
| 2026-12-01 03:40:50 | runtime | `b37e691` | pass | [nexus-runtime full test suite on the OGEC-3 branch](runs/2026-12-01_034050Z_runtime_b37e691/RUN.md) |
| 2026-12-01 03:40:49 | runtime-nns-recover-real | `80ca98d` | partial | [NNS-1d run 3: top-64 distillation, 192 steps, lr 2e-4](runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3/RUN.md) |
| 2026-12-01 03:40:49 | runtime-nns-recover-real | `80ca98d` | partial | [NNS-1d run 2: top-64 distillation from the dense model, 64 steps, lr 1e-4](runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-2/RUN.md) |
| 2026-12-01 03:40:49 | runtime-nns-recover-real | `80ca98d` | fail | [NNS-1d run 1: cross-entropy on self-written text, 300 steps, lr 2e-4 (overfits)](runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d/RUN.md) |
| 2026-12-01 03:40:18 | runtime-nns-recover | `ad68407` | pass | [NNS-1d synthetic tests plus the existing LoRA trainer suites](runs/2026-12-01_034018Z_runtime-nns-recover_ad68407/RUN.md) |
| 2026-12-01 03:38:38 | runtime-ogec | `af30849` | pass | [OGEC-3 streamed text-to-music over HTTP: chunk contract, gate, provenance, disconnect, real MusicGen](runs/2026-12-01_033838Z_runtime-ogec_af30849/RUN.md) |
| 2026-12-01 03:37:51 | runtime-nns-recover | `80ca98d` | pass | [NNS-1d unit tests: trainer sparsity matches the engine gate; lora_train unit tests](runs/2026-12-01_033751Z_runtime-nns-recover_80ca98d/RUN.md) |
| 2026-12-01 03:26:48 | runtime | `e247d4f` | pass | [nexus-runtime full test suite on the OGEC-4 branch](runs/2026-12-01_032648Z_runtime_e247d4f/RUN.md) |
| 2026-12-01 03:12:51 | runtime-ogec | `c843874` | pass | [OGEC-4 MusicGen streaming: first-audio latency and stream fidelity, real musicgen-small, CPU](runs/2026-12-01_031251Z_runtime-ogec_c843874/RUN.md) |
| 2026-12-01 03:12:42 | runtime-ogec | `c843874` | pass | [MusicGen generate() output unchanged by the streaming refactor (byte-identical WAV)](runs/2026-12-01_031242Z_runtime-ogec_c843874/RUN.md) |
| 2026-12-01 02:47:12 | runtime | `c6d6f04` | pass | [nexus-runtime full test suite on the OGEC branch after merging main](runs/2026-12-01_024712Z_runtime_c6d6f04/RUN.md) |
| 2026-12-01 02:46:14 | runtime-ogec | `37b67ad` | partial | [OGEC-2 visual review of SD-Turbo patch-freezing pictures](runs/2026-12-01_024614Z_runtime-ogec_37b67ad/RUN.md) |
| 2026-12-01 02:33:42 | runtime-mpi-real-gate | `505e0da` | pass | [Real models: injected user turn equals a longer prompt (gate: sffn=0.6)](runs/2026-12-01_023342Z_runtime-mpi-real-gate_505e0da/RUN.md) |
| 2026-12-01 02:33:21 | runtime-mpi-real-gate | `505e0da` | pass | [Real models: injected user turn equals a longer prompt (gate: off)](runs/2026-12-01_023321Z_runtime-mpi-real-gate_505e0da/RUN.md) |
| 2026-12-01 02:31:44 | runtime | `e7f3d1c` | pass | [NNS-6 tests after merging main](runs/2026-12-01_023144Z_runtime_e7f3d1c/RUN.md) |
| 2026-12-01 02:31:28 | docs | `c32b3cd` | fail | [Docs checks after NNS-6 docs](runs/2026-12-01_023128Z_docs_c32b3cd/RUN.md) |
| 2026-12-01 02:30:30 | runtime-mpi-families | `e8cca59` | pass | [Mid-prompt injection equals a longer prompt for every native family, with the Neuro-Synaptic gate off and on](runs/2026-12-01_023030Z_runtime-mpi-families_e8cca59/RUN.md) |
| 2026-12-01 02:28:32 | runtime | `12d05b9` | pass | [NNS-6 .nxn profile on Qwen2.5 0.5B (real model, CLI)](runs/2026-12-01_022832Z_runtime_12d05b9/RUN.md) |
| 2026-12-01 02:27:48 | runtime-ogec | `37b67ad` | pass | [OGEC-2 per-patch convergence and patch freezing on real SD-Turbo, 512 px, 4 steps](runs/2026-12-01_022748Z_runtime-ogec_37b67ad/RUN.md) |
| 2026-12-01 02:25:23 | runtime-mpi | `8ac6673` | pass | [Real models follow an injected user turn (MPI-1/MPI-2)](runs/2026-12-01_022523Z_runtime-mpi_8ac6673/RUN.md) |
| 2026-12-01 02:25:16 | proxy | `8ac6673` | pass | [nexus-proxy full suite with mid-prompt injection (MPI-11)](runs/2026-12-01_022516Z_proxy_8ac6673/RUN.md) |
| 2026-12-01 02:24:27 | runtime | `12d05b9` | pass | [NNS-6 .nxn unit and synthetic tests](runs/2026-12-01_022427Z_runtime_12d05b9/RUN.md) |
| 2026-12-01 02:23:44 | runtime | `8ac6673` | pass | [nexus-runtime full suite, every target (no-fail-fast), MPI branch on merged main](runs/2026-12-01_022344Z_runtime_8ac6673/RUN.md) |
| 2026-12-01 02:23:34 | runtime | `8ac6673` | pass | [Re-run of the one failing sandboxed converter test](runs/2026-12-01_022334Z_runtime_8ac6673/RUN.md) |
| 2026-12-01 02:20:10 | claude-ui | `8ac6673` | pass | [claude-ui tests and typecheck with Add to answer (MPI-12)](runs/2026-12-01_022010Z_claude-ui_8ac6673/RUN.md) |
| 2026-12-01 02:20:04 | claude-rust | `8ac6673` | pass | [claude-rust-core suite with chat.inject (MPI-12)](runs/2026-12-01_022004Z_claude-rust_8ac6673/RUN.md) |
| 2026-12-01 02:18:40 | runtime | `8ac6673` | fail | [nexus-runtime full suite after MPI-1/3/5 on merged main](runs/2026-12-01_021840Z_runtime_8ac6673/RUN.md) |
| 2026-12-01 02:05:35 | runtime-cube | `77fec8c` | pass | [RCR-4 cancel after rebase on main (NNS-4 merged)](runs/2026-12-01_020535Z_runtime-cube_77fec8c/RUN.md) |
| 2026-12-01 02:02:23 | runtime-cube | `89b4a7b` | pass | [RCR-4: cancel for batched requests](runs/2026-12-01_020223Z_runtime-cube_89b4a7b/RUN.md) |
| 2026-12-01 02:01:56 | runtime | `19ecffb` | pass | [NNS-4 follow-up: caches off by default, real models and unit tests](runs/2026-12-01_020156Z_runtime_19ecffb/RUN.md) |
| 2026-12-01 01:52:59 | docs | `01a72e2` | fail | [Docs checks after NNS-4 docs](runs/2026-12-01_015259Z_docs_01a72e2/RUN.md) |
| 2026-12-01 01:51:31 | runtime | `70135ed` | pass | [NNS-4 unit and synthetic tests](runs/2026-12-01_015131Z_runtime_70135ed/RUN.md) |
| 2026-12-01 01:47:14 | runtime | `70135ed` | pass | [NNS-4 exact reuse caches on real models](runs/2026-12-01_014714Z_runtime_70135ed/RUN.md) |
| 2026-12-01 01:45:03 | runtime-ogec | `70c4366` | pass | [OGEC-1 full vs tiled vs TAESD decode of SD latents, real photos, CPU](runs/2026-12-01_014503Z_runtime-ogec_70c4366/RUN.md) |
| 2026-12-01 00:50:33 | runtime | `1534f71` | pass | [NNS-1c unit and synthetic tests after second main merge](runs/2026-12-01_005033Z_runtime_1534f71/RUN.md) |
| 2026-12-01 00:44:10 | runtime | `e4a68cf` | pass | [NNS-1c unit and synthetic tests on merge head](runs/2026-12-01_004410Z_runtime_e4a68cf/RUN.md) |
| 2026-12-01 00:43:41 | runtime | `9248539` | pass | [Re-run of the one failing test after freeing disk space](runs/2026-12-01_004341Z_runtime_9248539/RUN.md) |
| 2026-12-01 00:42:06 | runtime | `9248539` | fail | [nexus-runtime full test suite with train-lora --lr auto](runs/2026-12-01_004206Z_runtime_9248539/RUN.md) |
| 2026-12-01 00:37:52 | runtime-training | `9248539` | pass | [train-lora --lr auto: three runs on Qwen 2.5 0.5B with one tuning profile](runs/2026-12-01_003752Z_runtime-training_9248539/RUN.md) |
| 2026-12-01 00:29:30 | runtime | `81f05db` | pass | [NNS-1c real model: per-layer calibrated gate on Phi-4-mini 3.8B](runs/2026-12-01_002930Z_runtime_81f05db/RUN.md) |
| 2026-12-01 00:28:58 | auto-tune | `fec8793` | pass | [Auto-tune checks after merging main](runs/2026-12-01_002858Z_auto-tune_fec8793/RUN.md) |
| 2026-12-01 00:26:51 | runtime | `81f05db` | pass | [NNS-1c real model: per-layer calibrated gate on Qwen2.5 0.5B](runs/2026-12-01_002651Z_runtime_81f05db/RUN.md) |
| 2026-12-01 00:23:29 | runtime | `953dbaa` | pass | [Full nexus-runtime lib + bins suite (auto-tune)](runs/2026-12-01_002329Z_runtime_953dbaa/RUN.md) |
| 2026-12-01 00:20:31 | auto-tune | `953dbaa` | pass | [Per-model auto-tuning: tuner and passive integration](runs/2026-12-01_002031Z_auto-tune_953dbaa/RUN.md) |
| 2026-12-01 00:10:00 | runtime-deepseek-671b | `d7a2639` | pass | [671B DeepSeek-V3 generates natively in nexus-runtime from the fused Q4_0 split GGUF (zero-copy)](runs/2026-12-01_001000Z_runtime-deepseek-671b_d7a2639/RUN.md) |
| 2026-12-01 00:07:36 | runtime | `0cef3cf` | pass | [NNS-1b tests after merging main (NFL direct loading follow-up)](runs/2026-12-01_000736Z_runtime_0cef3cf/RUN.md) |
| 2026-12-01 00:07:18 | runtime | `36c20f5` | pass | [NNS-1b tests after merging main (RCR-5 per-session adapters)](runs/2026-12-01_000718Z_runtime_36c20f5/RUN.md) |
| 2026-12-01 00:00:13 | runtime | `38be4c7` | pass | [NNS-1b tests after merging main (NRT-3b, RCR-4)](runs/2026-12-01_000013Z_runtime_38be4c7/RUN.md) |
| 2026-11-30 23:59:31 | runtime | `f9599a1` | pass | [Split GGUF sets after rebase on main (ed5151c)](runs/2026-11-30_235931Z_runtime_f9599a1/RUN.md) |
| 2026-11-30 23:57:27 | runtime | `80b9b6c` | pass | [runtime_integration after split GGUF support](runs/2026-11-30_235727Z_runtime_80b9b6c/RUN.md) |
| 2026-11-30 23:56:36 | runtime-cube | `d816b3c` | pass | [RCR-5: per-session adapters](runs/2026-11-30_235636Z_runtime-cube_d816b3c/RUN.md) |
| 2026-11-30 23:55:09 | runtime | `80b9b6c` | pass | [Split GGUF sets in the direct loader and converter](runs/2026-11-30_235509Z_runtime_80b9b6c/RUN.md) |
| 2026-11-30 23:52:10 | runtime | `77074ef` | pass | [NNS-1b unit and synthetic tests](runs/2026-11-30_235210Z_runtime_77074ef/RUN.md) |
| 2026-11-30 23:46:03 | runtime-cube | `ad9a327` | pass | [RCR-4 part 3 after rebase on main (NRT-3b merged)](runs/2026-11-30_234603Z_runtime-cube_ad9a327/RUN.md) |
| 2026-11-30 23:43:58 | runtime | `4693c38` | pass | [NNS-1b real model: input-major sparse FFN on Phi-4-mini 3.8B (Q4_K_M GGUF compiled to Q8_0)](runs/2026-11-30_234358Z_runtime_4693c38/RUN.md) |
| 2026-11-30 23:41:07 | runtime-deepseek-train | `2a1424b` | pass | [Trainer tests after merging main (PR #366) into the NRT-3b branch](runs/2026-11-30_234107Z_runtime-deepseek-train_2a1424b/RUN.md) |
| 2026-11-30 23:40:00 | runtime-cube | `898c007` | pass | [RCR-4 part 3: HTTP inject route](runs/2026-11-30_234000Z_runtime-cube_898c007/RUN.md) |
| 2026-11-30 23:38:49 | runtime | `4693c38` | pass | [NNS-1b real model: input-major sparse FFN on Qwen2.5 0.5B Instruct Q8_0](runs/2026-11-30_233849Z_runtime_4693c38/RUN.md) |
| 2026-11-30 23:26:47 | runtime-deepseek-train | `d490480` | pass | [Full workspace test suite after DeepSeek training (NRT-3b), rebased on main](runs/2026-11-30_232647Z_runtime-deepseek-train_d490480/RUN.md) |
| 2026-11-30 23:26:40 | runtime-cube | `ddd72b2` | pass | [RCR-4 part 2 after rebase on main (NNS-1 merged)](runs/2026-11-30_232640Z_runtime-cube_ddd72b2/RUN.md) |
| 2026-11-30 23:25:02 | runtime | `b8910fd` | pass | [NNS-1 tests after merging main (NFL-1, RCR-4) before merge of PR 362](runs/2026-11-30_232502Z_runtime_b8910fd/RUN.md) |
| 2026-11-30 23:23:43 | runtime-cube | `8dfe8b8` | pass | [RCR-4 part 2: injection into batched serving](runs/2026-11-30_232343Z_runtime-cube_8dfe8b8/RUN.md) |
| 2026-11-30 23:12:06 | runtime-cube | `ad82405` | pass | [RCR-4 post-rebase on main with direct model loading (#364): injection + cube + regression](runs/2026-11-30_231206Z_runtime-cube_ad82405/RUN.md) |
| 2026-11-30 23:05:37 | runtime-cube | `253d1b6` | pass | [RCR-4 mid-prompt injection: synthetic equivalence + real Qwen 2.5 0.5B redirect, plus regression](runs/2026-11-30_230537Z_runtime-cube_253d1b6/RUN.md) |
| 2026-11-30 23:02:21 | runtime | `0fb0da2` | pass | [Direct loading after rebase on main (176c9da)](runs/2026-11-30_230221Z_runtime_0fb0da2/RUN.md) |
| 2026-11-30 22:58:45 | claude-rust | `1189249` | pass | [Rust shell core tests and parity fixtures with directLoad actions](runs/2026-11-30_225845Z_claude-rust_1189249/RUN.md) |
| 2026-11-30 22:58:35 | claude-ui | `1189249` | pass | [Desktop UI unit tests with the direct-load controls](runs/2026-11-30_225835Z_claude-ui_1189249/RUN.md) |
| 2026-11-30 22:57:38 | runtime | `1189249` | pass | [Direct model loading, real models: Qwen 2.5 0.5B Q4_K_M and Q8_0 (Ollama store), SmolLM2 135M BF16 safetensors, plain GG](runs/2026-11-30_225738Z_runtime_1189249/RUN.md) |
| 2026-11-30 22:55:56 | runtime | `1189249` | pass | [Direct model loading: nexus-ollama tests, runtime lib tests, direct_load and runtime_integration](runs/2026-11-30_225556Z_runtime_1189249/RUN.md) |
| 2026-11-30 22:54:12 | runtime-cube | `f12f56c` | pass | [RCR-2 benchmark: serial vs batched vs sliced pipeline, Qwen 2.5 0.5B q8, 4-core cloud](runs/2026-11-30_225412Z_runtime-cube_f12f56c/RUN.md) |
| 2026-11-30 22:52:33 | runtime | `0770c2e` | pass | [NNS-1 tests after rebase onto RCR-1/RCR-2 (main f4430fb)](runs/2026-11-30_225233Z_runtime_0770c2e/RUN.md) |
| 2026-11-30 22:51:51 | docs | `3069b44` | fail | [docs tests after the NNSR plan and gate page](runs/2026-11-30_225151Z_docs_3069b44/RUN.md) |
| 2026-11-30 22:47:43 | runtime | `9ca3e3d` | pass | [NNS-0/NNS-1 real model: gate quality and speed on Qwen2.5 0.5B Instruct Q8_0](runs/2026-11-30_224743Z_runtime_9ca3e3d/RUN.md) |
| 2026-11-30 22:47:28 | runtime | `9ca3e3d` | pass | [NNS-0/NNS-1 unit and synthetic tests](runs/2026-11-30_224728Z_runtime_9ca3e3d/RUN.md) |
| 2026-11-30 22:42:41 | runtime-deepseek-train | `dac2058` | fail | [DeepSeek-Coder-V2-Lite learns a fact by native LoRA training (swept, 4000 MiB budget, lr 5e-4, 13 steps)](runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md) |
| 2026-11-30 22:40:37 | runtime-cube | `e76d6c6` | pass | [RCR-2 cube scheduler: ring and work-stealing vs serial greedy](runs/2026-11-30_224037Z_runtime-cube_e76d6c6/RUN.md) |
| 2026-11-30 22:35:05 | runtime-cube | `088ac04` | pass | [RCR-1 regression: nexus-runtime lib unit tests after forward refactor](runs/2026-11-30_223505Z_runtime-cube_088ac04/RUN.md) |
| 2026-11-30 22:34:28 | runtime-cube | `088ac04` | pass | [RCR-1 layer-slice lattice: sliced/staggered runs vs whole pass](runs/2026-11-30_223428Z_runtime-cube_088ac04/RUN.md) |
| 2026-11-30 22:07:30 | runtime-deepseek-train | `dac2058` | fail | [DeepSeek-Coder-V2-Lite learns a fact by native LoRA training (swept, 4000 MiB budget, lr 5e-4, 10 steps)](runs/2026-11-30_220730Z_runtime-deepseek-train_dac2058/RUN.md) |
| 2026-11-30 21:20:00 | local-models-pc | `c62c57c` | pass | [Owner's PC: PR 358 fixes hold (gemma3:12b, ministral-3:14b, gpt-oss:20b)](runs/2026-11-30_212000Z_local-models-pc_c62c57c/RUN.md) |
| 2026-11-30 21:18:23 | runtime-deepseek-train | `dac2058` | fail | [DeepSeek-Coder-V2-Lite learns a fact by native LoRA training (swept, 4000 MiB budget)](runs/2026-11-30_211823Z_runtime-deepseek-train_dac2058/RUN.md) |
| 2026-11-30 21:18:00 | gpt-oss-ollama | `868821d` | pass | [Ollama gpt-oss:20b (llama.cpp layout) converts natively and stops at end of turn; read-back verification](runs/2026-11-30_211800Z_gpt-oss-ollama_868821d/RUN.md) |
| 2026-11-30 21:07:31 | runtime-deepseek-train | `dac2058` | pass | [DeepSeek LoRA trainer exactness: lora_deepseek + lora_native + mla_native](runs/2026-11-30_210731Z_runtime-deepseek-train_dac2058/RUN.md) |
| 2026-11-30 20:43:46 | credits | `f957aba` | pass | [Credits, NOTICE, CITATION.cff and references.bib checks](runs/2026-11-30_204346Z_credits_f957aba/RUN.md) |
| 2026-11-30 20:43:41 | build | `f957aba` | pass | [cargo check after attribution header comments](runs/2026-11-30_204341Z_build_f957aba/RUN.md) |
| 2026-11-30 20:08:56 | desktop-native | `bd58fb6` | pass | [Desktop native click-through on the Windows PC: 8 of 8 pass](runs/2026-11-30_200856Z_desktop-native_bd58fb6/RUN.md) |
| 2026-11-30 19:54:42 | desktop-native | `bd58fb6` | pass | [Desktop native click-through run 14: Linux regression of the platform-aware harness (8/8)](runs/2026-11-30_195442Z_desktop-native_bd58fb6/RUN.md) |
| 2026-11-30 19:49:00 | desktop-native | `5e96ea5` | pass | [Desktop native click-through: 8 of 8 pass incl. Updates (.nxu)](runs/2026-11-30_194900Z_desktop-native_5e96ea5/RUN.md) |
| 2026-11-30 19:46:22 | runtime | `5e96ea5` | pass | [nexus-runtime desktop routes, native jobs and aggregate tests (whole-round path choice)](runs/2026-11-30_194622Z_runtime_5e96ea5/RUN.md) |
| 2026-11-30 19:46:18 | desktop-native | `79a46e8` | fail | [Desktop native click-through run 12 (7/8, element cap still hit)](runs/2026-11-30_194618Z_desktop-native_79a46e8/RUN.md) |
| 2026-11-30 19:34:50 | runtime | `79a46e8` | pass | [nexus-runtime desktop routes, native jobs and aggregate tests (after the element-cap fix)](runs/2026-11-30_193450Z_runtime_79a46e8/RUN.md) |
| 2026-11-30 19:34:45 | desktop-native | `8431094` | fail | [Desktop native click-through run 11 (7/8, combine job failed)](runs/2026-11-30_193445Z_desktop-native_8431094/RUN.md) |
| 2026-11-30 19:29:02 | claude-rust | `8431094` | pass | [claude-rust workspace tests with the .nxu bridge actions](runs/2026-11-30_192902Z_claude-rust_8431094/RUN.md) |
| 2026-11-30 19:28:53 | claude-ui | `8431094` | pass | [claude-ui unit tests with the .nxu tools](runs/2026-11-30_192853Z_claude-ui_8431094/RUN.md) |
| 2026-11-30 19:28:43 | desktop-native | `7581436` | fail | [Desktop native click-through run 10 (7/8, Combine button not found)](runs/2026-11-30_192843Z_desktop-native_7581436/RUN.md) |
| 2026-11-30 19:26:50 | runtime | `7581436` | pass | [nexus-runtime desktop routes, native jobs and aggregate tests](runs/2026-11-30_192650Z_runtime_7581436/RUN.md) |
| 2026-11-30 19:10:57 | desktop-native | `8c84868` | pass | [Desktop native click-through: 7 of 7 pass incl. Grow](runs/2026-11-30_191057Z_desktop-native_8c84868/RUN.md) |
| 2026-11-30 19:10:57 | desktop-native | `1955b23` | pass | [Desktop native click-through run 8 (7/7, before the Grow layout tweak)](runs/2026-11-30_191057Z_desktop-native_1955b23/RUN.md) |
| 2026-11-30 19:09:42 | runtime | `8c84868` | pass | [Runtime grow job, grow scan and LoRA routes over HTTP](runs/2026-11-30_190942Z_runtime_8c84868/RUN.md) |
| 2026-11-30 19:07:41 | claude-rust | `8c84868` | pass | [claude-rust core and parity with grow and passive actions](runs/2026-11-30_190741Z_claude-rust_8c84868/RUN.md) |
| 2026-11-30 19:07:29 | claude-ui | `8c84868` | pass | [claude-ui tests with grow, passive and memory budget](runs/2026-11-30_190729Z_claude-ui_8c84868/RUN.md) |
| 2026-11-30 12:31:03 | desktop-native | `c020320` | pass | [Desktop native click-through: 6 of 6 pass on Qwen2.5 0.5B](runs/2026-11-30_123103Z_desktop-native_c020320/RUN.md) |
| 2026-11-30 12:30:54 | desktop-native | `c020320` | fail | [Desktop native click-through run 6 (Held matched a label)](runs/2026-11-30_123054Z_desktop-native_c020320-6/RUN.md) |
| 2026-11-30 12:30:54 | desktop-native | `c020320` | fail | [Desktop native click-through run 5 (model name with extension)](runs/2026-11-30_123054Z_desktop-native_c020320-5/RUN.md) |
| 2026-11-30 12:30:54 | desktop-native | `c020320` | fail | [Desktop native click-through run 4 (selector diagnosed)](runs/2026-11-30_123054Z_desktop-native_c020320-4/RUN.md) |
| 2026-11-30 12:30:54 | desktop-native | `c020320` | fail | [Desktop native click-through run 3 (same selector fault)](runs/2026-11-30_123054Z_desktop-native_c020320-3/RUN.md) |
| 2026-11-30 12:30:54 | desktop-native | `c020320` | fail | [Desktop native click-through run 2 (harness clicked the Convert tab)](runs/2026-11-30_123054Z_desktop-native_c020320-2/RUN.md) |
| 2026-11-30 12:30:54 | desktop-native | `c020320` | fail | [Desktop native click-through run 1 (folder dialog stuck)](runs/2026-11-30_123054Z_desktop-native_c020320/RUN.md) |
| 2026-11-30 12:10:39 | runtime | `bf92461` | pass | [Runtime lib + desktop routes end to end](runs/2026-11-30_121039Z_runtime_bf92461/RUN.md) |
| 2026-11-30 12:10:21 | proxy | `bf92461` | pass | [nexus-proxy runtime upstream](runs/2026-11-30_121021Z_proxy_bf92461/RUN.md) |
| 2026-11-30 12:10:16 | claude-rust | `bf92461` | pass | [Desktop native runtime: core + parity](runs/2026-11-30_121016Z_claude-rust_bf92461/RUN.md) |
| 2026-11-30 12:10:07 | claude-ui | `bf92461` | pass | [Desktop native runtime: UI suite](runs/2026-11-30_121007Z_claude-ui_bf92461/RUN.md) |
| 2026-11-30 11:32:52 | proxy | `dbfc23b` | pass | [nexus-proxy tests after the 24 MiB chat body cap](runs/2026-11-30_113252Z_proxy_dbfc23b/RUN.md) |
| 2026-11-30 11:32:43 | claude-rust | `dbfc23b` | pass | [claude-rust core + shell tests: model intake, models.pick, chat pictures, parity](runs/2026-11-30_113243Z_claude-rust_dbfc23b/RUN.md) |
| 2026-11-30 11:32:29 | claude-ui | `dbfc23b` | pass | [claude-ui unit tests: model intake, chat pictures, events](runs/2026-11-30_113229Z_claude-ui_dbfc23b/RUN.md) |
| 2026-11-30 11:24:20 | runtime-deepseek | `50a3439` | pass | [NRT-3 full suite (rerun after freeing disk): nexus-runtime and nexus-ollama](runs/2026-11-30_112420Z_runtime-deepseek_50a3439/RUN.md) |
| 2026-11-30 11:14:22 | runtime-deepseek | `50a3439` | fail | [NRT-3 full suite: nexus-runtime and nexus-ollama after DeepSeek MLA](runs/2026-11-30_111422Z_runtime-deepseek_50a3439/RUN.md) |
| 2026-11-30 11:11:50 | runtime-deepseek | `50a3439` | pass | [NRT-3 real run 3: DeepSeek-Coder-V2-Lite answers natively (final)](runs/2026-11-30_111150Z_runtime-deepseek_50a3439/RUN.md) |
| 2026-11-30 11:07:28 | runtime-deepseek | `b37ed22` | fail | [NRT-3 real run 2: DeepSeek-Coder-V2-Lite answers natively with the DeepSeek pre-tokenizer](runs/2026-11-30_110728Z_runtime-deepseek_b37ed22/RUN.md) |
| 2026-11-30 11:00:40 | runtime-deepseek | `a615fe6` | fail | [NRT-3 real run: DeepSeek-Coder-V2-Lite (MLA + MoE) answers natively](runs/2026-11-30_110040Z_runtime-deepseek_a615fe6/RUN.md) |
| 2026-11-30 10:44:25 | runtime-training | `ebb919f` | pass | [NRT-10 checks after merging main (NT-13 .nxz)](runs/2026-11-30_104425Z_runtime-training_ebb919f/RUN.md) |
| 2026-11-30 10:42:24 | local-models-pc | `cea255c` | partial | [Owner's PC: new gpt-oss:20b pull and the families fixed in PR 333](runs/2026-11-30_104224Z_local-models-pc_cea255c/RUN.md) |
| 2026-11-30 10:40:30 | runtime-training | `3b8c70b` | pass | [NRT-10 real run: BF16 adapter export on Qwen 2.5 0.5B](runs/2026-11-30_104030Z_runtime-training_3b8c70b/RUN.md) |
| 2026-11-30 10:26:22 | runtime-training | `aadf915` | pass | [NRT-10 full suite: nexus-runtime and nexus-ollama after slice-swept training and BF16 export](runs/2026-11-30_102622Z_runtime-training_aadf915/RUN.md) |
| 2026-11-30 10:18:46 | nxz-transport | `3f180c3` | pass | [NT-13 checks after merging main (#347, #348)](runs/2026-11-30_101846Z_nxz-transport_3f180c3/RUN.md) |
| 2026-11-30 10:17:41 | runtime-training | `aadf915` | invalid | [INVALID (Stopped on purpose: the BF16 export change was edited into the tree while this run was compiling, so it would have tested a mix of sources. Replaced by a fresh run.): NRT-10 full suite: nexus](runs/2026-11-30_101741Z_runtime-training_aadf915/RUN.md) |
| 2026-11-30 10:15:40 | runtime | `a870469` | pass | [Full nexus-runtime lib + bins suite (NT-13)](runs/2026-11-30_101540Z_runtime_a870469/RUN.md) |
| 2026-11-30 10:06:49 | nxz-fuzz | `a870469` | pass | [NT-13 fuzz_nxz 120 s (after empty-input fix)](runs/2026-11-30_100649Z_nxz-fuzz_a870469/RUN.md) |
| 2026-11-30 09:49:31 | runtime-training | `1860ed7` | pass | [NRT-10 slice-swept LoRA training of Qwen 2.5 7B on a 15 GB machine under a 6 GB heap budget](runs/2026-11-30_094931Z_runtime-training_1860ed7/RUN.md) |
| 2026-11-30 09:49:13 | nxz-fuzz | `f65845d` | fail | [NT-13 fuzz_nxz 120 s](runs/2026-11-30_094913Z_nxz-fuzz_f65845d/RUN.md) |
| 2026-11-30 09:45:27 | nxz-transport | `f65845d` | pass | [NT-13 .nxz codec, CLI and nxu tests](runs/2026-11-30_094527Z_nxz-transport_f65845d/RUN.md) |
| 2026-11-30 09:34:55 | runtime | `9cc115a` | pass | [RR-SWEEP-01 cloud: sweep modes benchmark, Phi-4-mini Q4, 1 question x 4 configs](runs/2026-11-30_093455Z_runtime_9cc115a/RUN.md) |
| 2026-11-30 09:27:19 | runtime-training | `c0500ef` | pass | [NRT-9 after merging #346 (nxu.rs, aggregate.rs changed): training, nxu, aggregate tests and the real training test](runs/2026-11-30_092719Z_runtime-training_c0500ef/RUN.md) |
| 2026-11-30 09:26:15 | runtime-training | `1f97185` | pass | [NRT-9 CLI smoke after merging #345 (CLI now runs on a 16 MiB-stack thread)](runs/2026-11-30_092615Z_runtime-training_1f97185/RUN.md) |
| 2026-11-30 09:25:00 | runtime | `983efc5` | pass | [nexus-runtime full lib + bin suite](runs/2026-11-30_092500Z_runtime_983efc5/RUN.md) |
| 2026-11-30 09:21:09 | runtime | `8ff5852` | pass | [Windows debug stack overflow fix: suite under a 1 MiB main stack](runs/2026-11-30_092109Z_runtime_8ff5852/RUN.md) |
| 2026-11-30 09:21:02 | runtime | `9cc115a` | pass | [RR-SWEEP-01 PC: sweep modes benchmark, Llama 3.1 8B q4_0, 4 questions x 7 configs](runs/2026-11-30_092102Z_runtime_9cc115a/RUN.md) |
| 2026-11-30 09:13:37 | aggregator | `983efc5` | pass | [NT-14b factored aggregation + fuzz](runs/2026-11-30_091337Z_aggregator_983efc5/RUN.md) |
| 2026-11-30 09:10:58 | runtime-training | `175d9fa` | pass | [NRT-9 full suite: nexus-runtime and nexus-ollama after native training](runs/2026-11-30_091058Z_runtime-training_175d9fa/RUN.md) |
| 2026-11-30 09:03:28 | runtime-training | `b9bae9a` | pass | [NRT-9 native LoRA training on Qwen 2.5 0.5B with replay rows (fixed wrong-base check)](runs/2026-11-30_090328Z_runtime-training_b9bae9a/RUN.md) |
| 2026-11-30 09:00:36 | runtime-training | `dc7b708` | fail | [NRT-9 native LoRA training on Qwen 2.5 0.5B with replay rows](runs/2026-11-30_090036Z_runtime-training_dc7b708/RUN.md) |
| 2026-11-30 08:59:45 | runtime | `9277845` | pass | [nexus-runtime full lib + bin suite](runs/2026-11-30_085945Z_runtime_9277845/RUN.md) |
| 2026-11-30 08:59:40 | aggregator | `9277845` | pass | [NT-14a MLA names and per-target aggregation](runs/2026-11-30_085940Z_aggregator_9277845/RUN.md) |
| 2026-11-30 08:58:21 | runtime-training | `b6618ce` | fail | [NRT-9 native LoRA training on Qwen 2.5 0.5B: real model learns a fact, adapter verified and applied natively](runs/2026-11-30_085821Z_runtime-training_b6618ce/RUN.md) |
| 2026-11-30 08:42:21 | nxu-fuzz | `7f07cfb` | pass | [NT-02 fuzz: .nxu reader, verifier and aggregator](runs/2026-11-30_084221Z_nxu-fuzz_7f07cfb/RUN.md) |
| 2026-11-30 08:33:22 | runtime-embeddings | `c9e00fe` | pass | [NRT-2 after merging #342: aggregate, embeddings and vision tests](runs/2026-11-30_083322Z_runtime-embeddings_c9e00fe/RUN.md) |
| 2026-11-30 08:25:54 | runtime | `c960ea0` | pass | [nexus-runtime full lib + bin suite](runs/2026-11-30_082554Z_runtime_c960ea0/RUN.md) |
| 2026-11-30 08:25:34 | aggregator | `c960ea0` | pass | [NT-04 local robust aggregator](runs/2026-11-30_082534Z_aggregator_c960ea0/RUN.md) |
| 2026-11-30 08:18:13 | runtime-embeddings | `f2b8e73` | pass | [NRT-2 full suite on main + #340: nexus-runtime and nexus-ollama](runs/2026-11-30_081813Z_runtime-embeddings_f2b8e73/RUN.md) |
| 2026-11-30 08:13:54 | runtime | `652e845` | pass | [nexus-runtime suite after merging main into NT-03b](runs/2026-11-30_081354Z_runtime_652e845/RUN.md) |
| 2026-11-30 08:11:29 | runtime | `a8432d5` | pass | [nexus-runtime full lib + bin suite](runs/2026-11-30_081129Z_runtime_a8432d5/RUN.md) |
| 2026-11-30 08:09:16 | passive-scheduler | `a8432d5` | pass | [NT-03b passive loop, routes and preemption](runs/2026-11-30_080916Z_passive-scheduler_a8432d5/RUN.md) |
| 2026-11-30 08:07:21 | runtime | `b73f38c` | pass | [Sweep evidence cleaning fix: full nexus-runtime + nexus-ollama suite](runs/2026-11-30_080721Z_runtime_b73f38c/RUN.md) |
| 2026-11-30 08:06:37 | runtime | `1dcde66` | pass | [nexus-runtime full lib + bin suite](runs/2026-11-30_080637Z_runtime_1dcde66/RUN.md) |
| 2026-11-30 08:05:00 | passive-scheduler | `1dcde66` | pass | [NT-03b passive training loop and routes](runs/2026-11-30_080500Z_passive-scheduler_1dcde66/RUN.md) |
| 2026-11-30 08:02:04 | runtime-embeddings | `5e6fd2e` | pass | [NRT-2 full suite on main + #338: nexus-runtime and nexus-ollama](runs/2026-11-30_080204Z_runtime-embeddings_5e6fd2e/RUN.md) |
| 2026-11-30 08:00:31 | runtime | `5b82bf5` | pass | [Post-merge suite for PR #338 (sweep modes) on top of main 702e873](runs/2026-11-30_080031Z_runtime_5b82bf5/RUN.md) |
| 2026-11-30 07:59:30 | runtime-embeddings | `50ea14f` | invalid | [INVALID (Stopped on purpose while still compiling: PR #338 merged into main, so the suite is re-run on the merged tree instead.): NRT-2 full suite: nexus-runtime and nexus-ollama after native embeddin](runs/2026-11-30_075930Z_runtime-embeddings_50ea14f/RUN.md) |
| 2026-11-30 07:49:42 | claude-rust | `93cd8e6` | pass | [claude-rust-core cargo test (new runtime actions + parity fixtures)](runs/2026-11-30_074942Z_claude-rust_93cd8e6/RUN.md) |
| 2026-11-30 07:49:33 | claude-ui | `93cd8e6` | pass | [claude-ui npm test (Retrieval tab, sweepRun/retrieval endpoints)](runs/2026-11-30_074933Z_claude-ui_93cd8e6/RUN.md) |
| 2026-11-30 07:48:33 | runtime-embeddings | `4bf28a3` | pass | [NRT-2 real embedding models natively in NEXUS: retrieval set and engine checks](runs/2026-11-30_074833Z_runtime-embeddings_4bf28a3/RUN.md) |
| 2026-11-30 07:48:23 | runtime | `9dee4dc` | pass | [Full nexus-runtime lib and bin tests after NT-03a](runs/2026-11-30_074823Z_runtime_9dee4dc/RUN.md) |
| 2026-11-30 07:47:56 | passive-training | `9dee4dc` | pass | [Passive training tests (NT-03a)](runs/2026-11-30_074756Z_passive-training_9dee4dc/RUN.md) |
| 2026-11-30 07:46:20 | runtime | `826deb7` | pass | [cargo test nexus-runtime + nexus-ollama + claude-rust-core (sweep modes, retrieval settings, MA-36)](runs/2026-11-30_074620Z_runtime_826deb7/RUN.md) |
| 2026-11-30 07:43:16 | runtime-vision | `0392f52` | pass | [NRT-1 after merging main (#334, #335): nexus-runtime and nexus-ollama suites](runs/2026-11-30_074316Z_runtime-vision_0392f52/RUN.md) |
| 2026-11-30 07:36:44 | runtime | `f4e4bd7` | pass | [Full nexus-runtime lib and bin tests after NT-01](runs/2026-11-30_073644Z_runtime_f4e4bd7/RUN.md) |
| 2026-11-30 07:36:25 | nxu-updates | `f4e4bd7` | pass | [nxu format, verifier and update CLI tests](runs/2026-11-30_073625Z_nxu-updates_f4e4bd7/RUN.md) |
| 2026-11-30 07:35:04 | runtime-vision | `2538e96` | pass | [NRT-1: nexus-runtime and nexus-ollama test suites (release) with the real Gemma 3 block-exactness test](runs/2026-11-30_073504Z_runtime-vision_2538e96/RUN.md) |
| 2026-11-30 07:21:47 | network-training-docs | `e11aa99` | pass | [Docs checks for the network training design](runs/2026-11-30_072147Z_network-training-docs_e11aa99/RUN.md) |
| 2026-11-30 07:19:32 | runtime-vision | `d81e3f5` | pass | [NRT-1 native Gemma 3 vision: real pictures through nexus-runtime serve](runs/2026-11-30_071932Z_runtime-vision_d81e3f5/RUN.md) |
| 2026-11-30 06:18:00 | ollama-families | `7ae36e1` | partial | [Real Ollama Ministral 3, Qwen3-VL, Gemma 3 and Granite Code convert and chat](runs/2026-11-30_061800Z_ollama-families_7ae36e1/RUN.md) |
| 2026-11-30 05:51:30 | local-models-pc | `463b125` | partial | [Owner's installed models on 463b125d: Granite 4, Gemma 4, GLM and the fuse pass](runs/2026-11-30_055130Z_local-models-pc_463b125/RUN.md) |
| 2026-11-30 05:11:14 | growth-limits | `e1e2514` | pass | [claude-rust core tests and TS/Rust parity with growthLimitsGet/Set](runs/2026-11-30_051114Z_growth-limits_e1e2514/RUN.md) |
| 2026-11-30 05:11:03 | growth-limits | `e1e2514` | pass | [claude-ui typecheck and full test suite with the Growth limits card](runs/2026-11-30_051103Z_growth-limits_e1e2514-2/RUN.md) |
| 2026-11-30 05:11:03 | growth-limits | `e1e2514` | pass | [growth-limits CLI smoke: set, env override, clear, refusals, fail-closed grow](runs/2026-11-30_051103Z_growth-limits_e1e2514/RUN.md) |
| 2026-11-30 05:10:21 | growth-limits | `e1e2514` | pass | [nexus-runtime full lib and integration suite after growth limits](runs/2026-11-30_051021Z_growth-limits_e1e2514/RUN.md) |
| 2026-11-30 05:09:54 | growth-limits | `e1e2514` | pass | [nexus-ollama CAT expert mitosis under growth caps](runs/2026-11-30_050954Z_growth-limits_e1e2514/RUN.md) |
| 2026-11-30 05:09:53 | growth-limits | `e1e2514` | pass | [Growth limits unit, server-route and integration tests](runs/2026-11-30_050953Z_growth-limits_e1e2514/RUN.md) |
| 2026-11-30 04:00:00 | ollama | `df7b3cf` | pass | [Size ladder run 2 on a quiet PC (6.9B-20.9B, LM Studio and Ollama)](runs/2026-11-30_040000Z_ollama_df7b3cf/RUN.md) |
| 2026-11-30 03:30:00 | ollama | `df7b3cf` | pass | [671B fuse DeepSeek-V3-0324 + R1-0528, resume, sliced reload, llama.cpp answer](runs/2026-11-30_033000Z_ollama_df7b3cf/RUN.md) |
| 2026-11-29 21:40:51 | model-families | `68e8ec4` | partial | [Granite 4 hybrid, Gemma 4 12B and GLM-4.6V-Flash convert to .nexus and chat](runs/2026-11-29_214051Z_model-families_68e8ec4/RUN.md) |
| 2026-11-29 20:41:44 | local-models-pc | `9966fb5` | partial | [Owner's installed models on 9966fb57 (A: drive filled mid-run)](runs/2026-11-29_204144Z_local-models-pc_9966fb5/RUN.md) |
| 2026-11-29 20:00:00 | ollama | `df7b3cf` | pass | [DeepSeek-V3-0324 671B as linked .nxm: digests, verify, plan, two sliced sweeps, memory hog](runs/2026-11-29_200000Z_ollama_df7b3cf/RUN.md) |
| 2026-11-29 14:47:12 | grow | `b2856d6` | pass | [PC: 603B grown MoE answers correctly with --no-repack (mmap from A:)](runs/2026-11-29_144712Z_grow_b2856d6/RUN.md) |
| 2026-11-29 14:28:51 | grow | `b2856d6` | partial | [PC phase 2: 603B Coder-32B x22 MoE grown into .nxm; probe could not load it](runs/2026-11-29_142851Z_grow_b2856d6/RUN.md) |
| 2026-11-29 12:21:47 | grow | `b2856d6` | fail | [PC phase 2: 14B Qwen2.5 Coder/Instruct growth answer probe](runs/2026-11-29_122147Z_grow_b2856d6/RUN.md) |
| 2026-11-29 12:21:36 | grow | `a7a823f` | pass | [Kinship check on real models: unrelated Coder+Instruct refused, fine-tunes pass](runs/2026-11-29_122136Z_grow_a7a823f/RUN.md) |
| 2026-11-29 12:21:18 | grow | `a7a823f` | pass | [Grow integration tests with the kinship check](runs/2026-11-29_122118Z_grow_a7a823f/RUN.md) |
| 2026-11-29 10:09:15 | grow | `269d251` | partial | [Owner PC phase 1: Windows build, model scan, 14B MoE mix](runs/2026-11-29_100915Z_grow_269d251/RUN.md) |
| 2026-11-29 09:03:13 | gpt-oss | `7ff5395` | pass | [gpt-oss-20b (MXFP4) converts to .nexus and answers correctly](runs/2026-11-29_090313Z_gpt-oss_7ff5395/RUN.md) |
| 2026-11-29 08:56:55 | grow | `9e09eb1` | pass | [Workspace test suite with model growth](runs/2026-11-29_085655Z_grow_9e09eb1/RUN.md) |
| 2026-11-29 08:53:32 | grow | `f24b639` | pass | [Model growth on real GGUF models with llama.cpp perplexity](runs/2026-11-29_085332Z_grow_f24b639/RUN.md) |
| 2026-11-29 08:51:35 | grow | `f24b639` | pass | [Model growth: unit tests (lib)](runs/2026-11-29_085135Z_grow_f24b639/RUN.md) |
| 2026-11-29 08:51:24 | grow | `f24b639` | pass | [Model growth: unit and integration tests](runs/2026-11-29_085124Z_grow_f24b639/RUN.md) |
| 2026-11-29 08:31:47 | model-families | `0d58276` | pass | [Phi-3/4 and Gemma 3 real models convert and chat; cloud and LM Studio discovery](runs/2026-11-29_083147Z_model-families_0d58276/RUN.md) |
| 2026-11-29 07:00:47 | local-models-pc | `5ac7259` | partial | [Windows PC: convert and fuse the owner's installed Ollama / LM Studio models](runs/2026-11-29_070047Z_local-models-pc_5ac7259/RUN.md) |
| 2026-11-29 06:50:38 | s2-converter-pc | `2673d17` | pass | [Windows PC: S2 sandboxed PyTorch converter under AppContainer + Job Object, 26/26](runs/2026-11-29_065038Z_s2-converter-pc_2673d17/RUN.md) |
| 2026-11-29 06:41:22 | s2-converter-pc | `3bc0b48` | fail | [Windows PC: S2 converter with nexus-s2-converter.exe (still failing: hidden console)](runs/2026-11-29_064122Z_s2-converter-pc_3bc0b48/RUN.md) |
| 2026-11-29 06:19:40 | fuse-real | `5b80e01` | partial | [Windows PC: real fuse (GGUF and safetensors) and first S2 converter run](runs/2026-11-29_061940Z_fuse-real_5b80e01/RUN.md) |
| 2026-11-29 06:10:08 | s2-converter-real | `5194e00` | pass | [S2 sandboxed PyTorch converter on real TinyLLama-v0 and GPT-2 checkpoints](runs/2026-11-29_061008Z_s2-converter-real_5194e00/RUN.md) |
| 2026-11-29 06:08:56 | s2-converter | `5194e00` | pass | [S2 converter, SentencePiece reader: unit and integration suites](runs/2026-11-29_060856Z_s2-converter_5194e00/RUN.md) |
| 2026-11-29 06:00:00 | ollama | `df7b3cf` | partial | [Size ladder run 1 (7.6B-20.9B): linked and native .nxm conversion, sliced loads](runs/2026-11-29_060000Z_ollama_df7b3cf/RUN.md) |
| 2026-11-29 05:43:44 | workshop-real | `8c88734` | pass | [Workshop + detection on real SmolLM2 weights (12 checks)](runs/2026-11-29_054344Z_workshop-real_8c88734/RUN.md) |
| 2026-11-29 05:42:39 | detect-nxm | `8c88734` | pass | [Detection of .nexus/.nxm containers (MA-19) + regression suites](runs/2026-11-29_054239Z_detect-nxm_8c88734/RUN.md) |
| 2026-11-29 05:31:03 | workshop-real | `d28aa57` | pass | [Workshop + Model Card on real SmolLM2 weights (11 checks, MA-19 finding)](runs/2026-11-29_053103Z_workshop-real_d28aa57/RUN.md) |
| 2026-11-29 05:30:08 | model-card | `d28aa57` | pass | [Model Card adapter + UI and core suites](runs/2026-11-29_053008Z_model-card_d28aa57/RUN.md) |
| 2026-11-29 05:30:00 | ollama | `df7b3cf` | pass | [Sliced SLERP fuse of a 36.6B local pair, served by llama.cpp](runs/2026-11-29_053000Z_ollama_df7b3cf/RUN.md) |
| 2026-11-29 05:25:45 | workshop-real | `8c2f38b` | pass | [Workshop requests on real SmolLM2 weights: fuse, convert, chat, note, provenance](runs/2026-11-29_052545Z_workshop-real_8c2f38b/RUN.md) |
| 2026-11-29 05:25:33 | workshop-real | `8c2f38b` | invalid | [INVALID (NEXUS_REAL_MODELS was passed with --env, which only labels the run; the script found no models and printed skipped, so nothing was tested. Re-run with the variable exported.): Workshop reques](runs/2026-11-29_052533Z_workshop-real_8c2f38b/RUN.md) |
| 2026-11-29 05:24:51 | workshop | `8c2f38b` | pass | [Workshop real jobs: unit, route and parity suites](runs/2026-11-29_052451Z_workshop_8c2f38b/RUN.md) |
| 2026-11-29 05:08:28 | fuse-real | `02de684` | pass | [Real-model fuse: SmolLM2 GGUF Q8_0+Q4_K_M and instruct+base safetensors fused, converted to .nxm, chatted](runs/2026-11-29_050828Z_fuse-real_02de684/RUN.md) |
| 2026-11-29 05:07:11 | fuse | `02de684` | pass | [Fuse backend: route tests, native backend regression, runtime and ollama unit tests](runs/2026-11-29_050711Z_fuse_02de684/RUN.md) |
| 2026-11-29 05:00:00 | ollama | `df7b3cf` | pass | [612B local-models linked .nxm: create, verify, slice-load every component](runs/2026-11-29_050000Z_ollama_df7b3cf/RUN.md) |
| 2026-11-29 04:49:56 | mock-audit | `6e2bac5` | pass | [Mock audit MA-01..MA-04: honest ticks and real-reply default](runs/2026-11-29_044956Z_mock-audit_6e2bac5/RUN.md) |
| 2026-11-29 03:51:57 | w7-msi | `b2e98de` | pass | [MSI install folder with #308: all four cases pass](runs/2026-11-29_035157Z_w7-msi_b2e98de/RUN.md) |
| 2026-11-29 03:51:57 | w7-msi | `1a3a285` | fail | [MSI install folder with #307: command-line INSTALLDIR overwritten by AppSearch](runs/2026-11-29_035157Z_w7-msi_1a3a285/RUN.md) |
| 2026-11-29 02:07:12 | runtime-voiceclone | `c7a5ae9` | pass | [nexus-runtime full suite with the real voice-cloning test (Piper + kNN-VC on torch 2.15, consent-gated)](runs/2026-11-29_020712Z_runtime-voiceclone_c7a5ae9/RUN.md) |
| 2026-11-29 01:58:27 | runtime-voiceclone | `56bffc2` | pass | [nexus-runtime full suite with the real voice-cloning test (Piper + kNN-VC, consent-gated)](runs/2026-11-29_015827Z_runtime-voiceclone_56bffc2/RUN.md) |
| 2026-11-29 01:43:08 | runtime-vad | `6731a8d` | pass | [nexus-runtime suite with voice-activity detection, measured on real LibriSpeech speech](runs/2026-11-29_014308Z_runtime-vad_6731a8d/RUN.md) |
| 2026-11-29 01:34:02 | runtime-supervisor | `ed37304` | pass | [nexus-runtime full suite with supervisor isolation and the pid-safe orphan sweep](runs/2026-11-29_013402Z_runtime-supervisor_ed37304/RUN.md) |
| 2026-11-29 01:24:30 | runtime | `9a86c10` | pass | [nexus-runtime full suite with the training-output consent link](runs/2026-11-29_012430Z_runtime_9a86c10/RUN.md) |
| 2026-11-28 21:11:29 | w7-clippy | `16813a5` | pass | [clippy -D warnings clean on Windows, workspace tests 1107 passed](runs/2026-11-28_211129Z_w7-clippy_16813a5/RUN.md) |
| 2026-11-28 21:03:22 | claude-rust | `1a3a285` | pass | [installer tests after command-line INSTALLDIR restore](runs/2026-11-28_210322Z_claude-rust_1a3a285/RUN.md) |
| 2026-11-28 20:39:04 | claude-rust | `3618642` | pass | [installer tests after SetDirectory condition fix](runs/2026-11-28_203904Z_claude-rust_3618642/RUN.md) |
| 2026-11-28 20:27:24 | claude-rust | `ec21abe` | pass | [installer tests and conflict-marker check](runs/2026-11-28_202724Z_claude-rust_ec21abe/RUN.md) |
| 2026-11-28 20:22:10 | claude-rust | `f0dd9cf` | pass | [installer static tests after MSI follow-up](runs/2026-11-28_202210Z_claude-rust_f0dd9cf/RUN.md) |
| 2026-11-28 20:15:17 | w4-live-model | `53a11b1` | partial | [live-model-validation with a model big enough to answer (qwen2.5:1.5b)](runs/2026-11-28_201517Z_w4-live-model_53a11b1/RUN.md) |
| 2026-11-28 20:14:14 | w7-scripts | `53a11b1` | partial | [Windows build and validation scripts, CRLF and isolation scripts](runs/2026-11-28_201414Z_w7-scripts_53a11b1/RUN.md) |
| 2026-11-28 20:14:14 | w7-narrator | `d74bd20` | partial | [Narrator phrases on Home, Chat, Settings and a confirmation dialog](runs/2026-11-28_201414Z_w7-narrator_d74bd20/RUN.md) |
| 2026-11-28 20:14:14 | w7-desktop | `53a11b1` | pass | [NSIS installer test and desktop lifecycle 20/20](runs/2026-11-28_201414Z_w7-desktop_53a11b1/RUN.md) |
| 2026-11-28 20:14:13 | w7-msi | `d74bd20` | fail | [Per-machine MSI installed into the user folder after an NSIS install](runs/2026-11-28_201413Z_w7-msi_d74bd20/RUN.md) |
| 2026-11-28 20:14:10 | w7-msi | `d74bd20` | pass | [MSI install, upgrades, refused downgrade, uninstall while running (clean start)](runs/2026-11-28_201410Z_w7-msi_d74bd20/RUN.md) |
| 2026-11-28 20:01:28 | w4-live-model | `b44c0dc` | partial | [live-model-validation with real Ollama and SmolLM2 135M](runs/2026-11-28_200128Z_w4-live-model_b44c0dc/RUN.md) |
| 2026-11-28 19:54:08 | claude-rust | `2e1261f` | pass | [installer static tests after F17](runs/2026-11-28_195408Z_claude-rust_2e1261f/RUN.md) |
| 2026-11-28 19:46:58 | scripts-sweep | `19050de` | pass | [Script sweep after mirror removal and clippy/fmt](runs/2026-11-28_194658Z_scripts-sweep_19050de/RUN.md) |
| 2026-11-28 19:29:11 | scripts-sweep | `7a2ee2c` | pass | [Script sweep over scripts/](runs/2026-11-28_192911Z_scripts-sweep_7a2ee2c/RUN.md) |
| 2026-11-28 17:39:25 | media-production | `93d3592` | pass | [Workspace tests with audio generation](runs/2026-11-28_173925Z_media-production_93d3592/RUN.md) |
| 2026-11-28 17:37:19 | w5-live | `93d3592` | pass | [Text-to-music live run](runs/2026-11-28_173719Z_w5-live_93d3592/RUN.md) |
| 2026-11-28 17:20:55 | media-production | `c7c1573` | pass | [Workspace tests with image-to-image and licence rule](runs/2026-11-28_172055Z_media-production_c7c1573/RUN.md) |
| 2026-11-28 17:17:46 | docs-coverage | `0c003a0` | pass | [coverage-audit --check after documenting 11 routes](runs/2026-11-28_171746Z_docs-coverage_0c003a0/RUN.md) |
| 2026-11-28 17:16:31 | w5-live | `c7c1573` | pass | [Image-to-image live run](runs/2026-11-28_171631Z_w5-live_c7c1573/RUN.md) |
| 2026-11-28 17:08:31 | w7-security | `d74bd20` | pass | [cargo audit of both lock files (unmaintained warnings only)](runs/2026-11-28_170831Z_w7-security_d74bd20/RUN.md) |
| 2026-11-28 17:08:31 | w7-e2e | `d74bd20` | pass | [Opaque-box E2E on Windows: 234 of 234](runs/2026-11-28_170831Z_w7-e2e_d74bd20/RUN.md) |
| 2026-11-28 17:08:31 | w7-claude | `d74bd20` | pass | [claude-rust and claude-ui suites on Windows](runs/2026-11-28_170831Z_w7-claude_d74bd20/RUN.md) |
| 2026-11-28 17:08:30 | w7-real-runtime | `d74bd20` | partial | [Real-model runtime tests on Windows: all pass except the sd-turbo licence lock check](runs/2026-11-28_170830Z_w7-real-runtime_d74bd20/RUN.md) |
| 2026-11-28 17:08:30 | w7-paths | `d74bd20` | pass | [CRLF checkpoint files and Windows path spellings with SmolLM2; hostile model names refused](runs/2026-11-28_170830Z_w7-paths_d74bd20/RUN.md) |
| 2026-11-28 17:08:30 | w7-isolation | `d74bd20` | pass | [UNX-RUN-21 Windows measurement: probe, parser and GPU under four modes](runs/2026-11-28_170830Z_w7-isolation_d74bd20/RUN.md) |
| 2026-11-28 17:08:29 | w7-installer | `d8fb22f` | pass | [NSIS install, upgrade, downgrade refusal, uninstall: all checks pass](runs/2026-11-28_170829Z_w7-installer_d8fb22f/RUN.md) |
| 2026-11-28 17:08:29 | w7-installer | `d74bd20` | fail | [Windows Defender quarantined the installed nexus-desktop.exe during the upgrade test](runs/2026-11-28_170829Z_w7-installer_d74bd20/RUN.md) |
| 2026-11-28 17:08:29 | w7-desktop | `eb44e40` | partial | [Installed app window and lifecycle: 19 of 20 checks (API filter lacked aria-pressed, fixed in #287, not re-run)](runs/2026-11-28_170829Z_w7-desktop_eb44e40/RUN.md) |
| 2026-11-28 17:08:28 | w7-installer | `ba55723` | pass | [NSIS install, upgrade, downgrade refusal, uninstall; services force-killed on stop (bug)](runs/2026-11-28_170828Z_w7-installer_ba55723/RUN.md) |
| 2026-11-28 17:08:26 | w7-workspace | `d74bd20` | fail | [Windows workspace tests: 2 failures (TTS isolation expectation, batching counter race)](runs/2026-11-28_170826Z_w7-workspace_d74bd20/RUN.md) |
| 2026-11-28 17:08:26 | w7-gpu | `d74bd20` | pass | [gpu-test and kernel tests including the GPU one pass on both cards](runs/2026-11-28_170826Z_w7-gpu_d74bd20/RUN.md) |
| 2026-11-28 17:08:26 | w7-gpu | `ba55723` | fail | [gpu-test and GPU kernel test fail: WGSL reserved word, both cards](runs/2026-11-28_170826Z_w7-gpu_ba55723/RUN.md) |
| 2026-11-28 17:08:23 | w7-workspace | `513208a` | pass | [Windows cargo test --workspace on main: 1096 passed, 0 failed, 15 ignored](runs/2026-11-28_170823Z_w7-workspace_513208a/RUN.md) |
| 2026-11-28 17:02:53 | runtime-prefix-sharing-real | `f411114` | pass | [Real model: prefix sharing equal replies and faster warm requests, plus serving suites](runs/2026-11-28_170253Z_runtime-prefix-sharing-real_f411114/RUN.md) |
| 2026-11-28 17:00:33 | runtime-prefix-sharing | `f411114` | pass | [cargo test nexus-runtime (prefix sharing)](runs/2026-11-28_170033Z_runtime-prefix-sharing_f411114/RUN.md) |
| 2026-11-28 16:58:26 | w5-live_media_speech | `e7d57a4` | pass | [Signed marks: live_media_speech](runs/2026-11-28_165826Z_w5-live_media_speech_e7d57a4/RUN.md) |
| 2026-11-28 16:58:25 | w5-live_media_consent | `e7d57a4` | pass | [Signed marks: live_media_consent](runs/2026-11-28_165825Z_w5-live_media_consent_e7d57a4/RUN.md) |
| 2026-11-28 16:58:24 | w5-live_media_production | `e7d57a4` | pass | [Signed marks: live_media_production](runs/2026-11-28_165824Z_w5-live_media_production_e7d57a4/RUN.md) |
| 2026-11-28 16:55:58 | media-production | `e7d57a4` | pass | [Signed marks: cargo test --workspace](runs/2026-11-28_165558Z_media-production_e7d57a4/RUN.md) |
| 2026-11-28 16:52:51 | w5-live_media_image | `e7d57a4` | pass | [Signed marks: live_media_image](runs/2026-11-28_165251Z_w5-live_media_image_e7d57a4/RUN.md) |
| 2026-11-28 16:51:54 | runtime-health-probe-real-final | `7d830c4` | pass | [Real server suites with health probe](runs/2026-11-28_165154Z_runtime-health-probe-real-final_7d830c4/RUN.md) |
| 2026-11-28 16:49:44 | runtime-health-probe-final | `7d830c4` | pass | [cargo test nexus-runtime (health probe + finished-counter fix, on top of batched forward)](runs/2026-11-28_164944Z_runtime-health-probe-final_7d830c4/RUN.md) |
| 2026-11-28 16:47:02 | runtime-health-probe-real | `d74bd20` | pass | [Real server: supervisor health probe](runs/2026-11-28_164702Z_runtime-health-probe-real_d74bd20/RUN.md) |
| 2026-11-28 16:45:44 | w5-live_media_speech | `464b453` | pass | [Translation and subtitles: live_media_speech](runs/2026-11-28_164544Z_w5-live_media_speech_464b453/RUN.md) |
| 2026-11-28 16:45:38 | media-production | `464b453` | pass | [Re-run of the one failed test (serving_batching::batched_requests_equal_serial_runs)](runs/2026-11-28_164538Z_media-production_464b453/RUN.md) |
| 2026-11-28 16:44:51 | runtime-health-probe | `d74bd20` | pass | [cargo test nexus-runtime (supervisor health probe)](runs/2026-11-28_164451Z_runtime-health-probe_d74bd20/RUN.md) |
| 2026-11-28 16:42:07 | media-production | `464b453` | fail | [Translation and subtitles: cargo test --workspace](runs/2026-11-28_164207Z_media-production_464b453/RUN.md) |
| 2026-11-28 16:36:42 | runtime-serving-real-after-bf | `7b864ac` | pass | [Real serving, batching and supervisor suites after the batched pass](runs/2026-11-28_163642Z_runtime-serving-real-after-bf_7b864ac/RUN.md) |
| 2026-11-28 16:34:28 | runtime-batched-forward | `7b864ac` | pass | [cargo test nexus-runtime (batched forward wired in)](runs/2026-11-28_163428Z_runtime-batched-forward_7b864ac/RUN.md) |
| 2026-11-28 16:33:35 | claude-ui | `eb44e40` | pass | [UI tests and smoke after aria-pressed filters](runs/2026-11-28_163335Z_claude-ui_eb44e40/RUN.md) |
| 2026-11-28 16:32:23 | w5-live_media_speech | `c2aec3d` | pass | [live_media_speech after detector](runs/2026-11-28_163223Z_w5-live_media_speech_c2aec3d/RUN.md) |
| 2026-11-28 16:32:23 | w5-live_media_consent | `c2aec3d` | pass | [live_media_consent after detector](runs/2026-11-28_163223Z_w5-live_media_consent_c2aec3d/RUN.md) |
| 2026-11-28 16:32:22 | w5-live_media_production | `c2aec3d` | pass | [Streams, Ollama routes, minor detector: live_media_production](runs/2026-11-28_163222Z_w5-live_media_production_c2aec3d/RUN.md) |
| 2026-11-28 16:31:44 | w1-batched-forward | `7b864ac` | pass | [Batched multi-sequence weight pass: identical output and speed-up on real models](runs/2026-11-28_163144Z_w1-batched-forward_7b864ac/RUN.md) |
| 2026-11-28 16:29:55 | media-production | `c2aec3d` | pass | [Gated streams, Ollama routes, minor detector: cargo test --workspace](runs/2026-11-28_162955Z_media-production_c2aec3d/RUN.md) |
| 2026-11-28 16:21:14 | native-backends | `f1cd8bb` | pass | [Connector training backend tests](runs/2026-11-28_162114Z_native-backends_f1cd8bb/RUN.md) |
| 2026-11-28 16:20:52 | security-scan | `f1cd8bb` | pass | [cargo audit](runs/2026-11-28_162052Z_security-scan_f1cd8bb/RUN.md) |
| 2026-11-28 16:20:11 | e2e | `f1cd8bb` | pass | [E2E suite all tiers after fixes](runs/2026-11-28_162011Z_e2e_f1cd8bb/RUN.md) |
| 2026-11-28 16:19:58 | w5-live_media_speech | `28cad9f` | pass | [PR3 live_media_speech (with Piper)](runs/2026-11-28_161958Z_w5-live_media_speech_28cad9f/RUN.md) |
| 2026-11-28 16:19:40 | w5-live_fourth_mode_safeguards | `28cad9f` | pass | [PR3 live_fourth_mode_safeguards](runs/2026-11-28_161940Z_w5-live_fourth_mode_safeguards_28cad9f/RUN.md) |
| 2026-11-28 16:19:38 | w5-live_production | `28cad9f` | pass | [PR3 live_production](runs/2026-11-28_161938Z_w5-live_production_28cad9f/RUN.md) |
| 2026-11-28 16:19:36 | w5-live_real_models | `28cad9f` | pass | [PR3 live_real_models](runs/2026-11-28_161936Z_w5-live_real_models_28cad9f/RUN.md) |
| 2026-11-28 16:19:35 | w5-live_media_speech | `28cad9f` | invalid | [INVALID (The script printed 'skipped' because NEXUS_PIPER_BIN was empty in this invocation; no check ran. Re-run with the worker installed.): PR3 live_media_speech](runs/2026-11-28_161935Z_w5-live_media_speech_28cad9f/RUN.md) |
| 2026-11-28 16:19:35 | w5-live_media_production | `28cad9f` | pass | [PR3 live_media_production](runs/2026-11-28_161935Z_w5-live_media_production_28cad9f/RUN.md) |
| 2026-11-28 16:19:35 | w5-live_media_consent | `28cad9f` | pass | [PR3 live_media_consent](runs/2026-11-28_161935Z_w5-live_media_consent_28cad9f/RUN.md) |
| 2026-11-28 16:18:47 | e2e | `f1cd8bb` | fail | [E2E suite all tiers, release binaries and scipy present](runs/2026-11-28_161847Z_e2e_f1cd8bb/RUN.md) |
| 2026-11-28 16:17:19 | runtime-server-after-supervisor | `0d47df9` | pass | [Existing real-server suite after supervisor wiring](runs/2026-11-28_161719Z_runtime-server-after-supervisor_0d47df9/RUN.md) |
| 2026-11-28 16:17:13 | runtime-supervisor-real | `0d47df9` | pass | [Real server: SIGKILLed helper is restarted, server keeps serving](runs/2026-11-28_161713Z_runtime-supervisor-real_0d47df9/RUN.md) |
| 2026-11-28 16:16:45 | w5-live_media_image | `28cad9f` | pass | [PR3 live_media_image](runs/2026-11-28_161645Z_w5-live_media_image_28cad9f/RUN.md) |
| 2026-11-28 16:16:29 | e2e | `f1cd8bb` | fail | [E2E suite all tiers after native connector backend (built packages)](runs/2026-11-28_161629Z_e2e_f1cd8bb/RUN.md) |
| 2026-11-28 16:15:13 | e2e | `f1cd8bb` | fail | [E2E suite all tiers after native connector backend](runs/2026-11-28_161513Z_e2e_f1cd8bb/RUN.md) |
| 2026-11-28 16:15:04 | runtime-supervisor | `0d47df9` | pass | [nexus-runtime cargo suite with the supervisor wired into the server](runs/2026-11-28_161504Z_runtime-supervisor_0d47df9/RUN.md) |
| 2026-11-28 16:14:03 | w1-serving-portability | `d30b15e` | pass | [w1-serving-portability](runs/2026-11-28_161403Z_w1-serving-portability_d30b15e/RUN.md) |
| 2026-11-28 16:08:36 | w1-serving-portability | `d30b15e` | invalid | [INVALID (Run used a release binary built before the serving code (paged KV and speculative) was merged; the failing assertions came from the stale binary, not the test change. Re-run on a rebuilt bina](runs/2026-11-28_160836Z_w1-serving-portability_d30b15e/RUN.md) |
| 2026-11-28 16:06:38 | media-production | `28cad9f` | pass | [PR3 image generation: cargo test --workspace](runs/2026-11-28_160638Z_media-production_28cad9f/RUN.md) |
| 2026-11-28 16:00:22 | runtime-greedy-after-batching | `7c2f9b9` | pass | [HF greedy parity and speculative equality after batching change](runs/2026-11-28_160022Z_runtime-greedy-after-batching_7c2f9b9/RUN.md) |
| 2026-11-28 15:59:45 | runtime-server-batching | `7c2f9b9` | pass | [Existing real-server suite with batching on](runs/2026-11-28_155945Z_runtime-server-batching_7c2f9b9/RUN.md) |
| 2026-11-28 15:58:01 | runtime-batching-real | `7c2f9b9` | pass | [Real model: concurrent chat equals serial under a tight KV budget](runs/2026-11-28_155801Z_runtime-batching-real_7c2f9b9/RUN.md) |
| 2026-11-28 15:57:25 | claude-rust | `a1347c8` | pass | [core and installer-hook tests after F12/F13](runs/2026-11-28_155725Z_claude-rust_a1347c8/RUN.md) |
| 2026-11-28 15:56:10 | runtime-batching | `7c2f9b9` | pass | [nexus-runtime cargo suite with the batching scheduler wired in](runs/2026-11-28_155610Z_runtime-batching_7c2f9b9/RUN.md) |
| 2026-11-28 15:56:08 | native-backends | `3d44f22` | pass | [Real SmolLM2 merge and quantise, debug build re-run](runs/2026-11-28_155608Z_native-backends_3d44f22/RUN.md) |
| 2026-11-28 15:54:25 | claude-ui | `2059ee3` | pass | [UI unit tests and smoke after F7/F8/F10](runs/2026-11-28_155425Z_claude-ui_2059ee3/RUN.md) |
| 2026-11-28 15:49:32 | media-production | `c5cd6ee` | pass | [PR2 after merging main (paged KV, speculative decoding): cargo test --workspace](runs/2026-11-28_154932Z_media-production_c5cd6ee/RUN.md) |
| 2026-11-28 15:49:19 | claude-ui | `9a37959` | pass | [UI unit tests and browser smoke after F11 fix](runs/2026-11-28_154919Z_claude-ui_9a37959/RUN.md) |
| 2026-11-28 15:47:58 | w5-live_production | `c315915` | pass | [Live: live_production (real models)](runs/2026-11-28_154758Z_w5-live_production_c315915/RUN.md) |
| 2026-11-28 15:47:56 | w5-live_real_models | `c315915` | pass | [Live: live_real_models (real models)](runs/2026-11-28_154756Z_w5-live_real_models_c315915/RUN.md) |
| 2026-11-28 15:47:55 | w5-live_media_production | `c315915` | pass | [Live: live_media_production (real models)](runs/2026-11-28_154755Z_w5-live_media_production_c315915/RUN.md) |
| 2026-11-28 15:47:55 | w5-live_media_consent | `c315915` | pass | [Live: live_media_consent (real models)](runs/2026-11-28_154755Z_w5-live_media_consent_c315915/RUN.md) |
| 2026-11-28 15:47:54 | w1-ram-probe | `48a8747` | pass | [w1-ram-probe](runs/2026-11-28_154754Z_w1-ram-probe_48a8747/RUN.md) |
| 2026-11-28 15:47:44 | w5-live_media_speech | `c315915` | pass | [Live: live_media_speech (real models)](runs/2026-11-28_154744Z_w5-live_media_speech_c315915/RUN.md) |
| 2026-11-28 15:45:25 | media-production | `c315915` | pass | [PR2 Whisper transcription, Piper worker, DistilBERT safety layer: cargo test --workspace](runs/2026-11-28_154525Z_media-production_c315915/RUN.md) |
| 2026-11-28 15:42:06 | runtime-spec-real | `92cf28b` | pass | [Real-model speculative decoding equals plain greedy](runs/2026-11-28_154206Z_runtime-spec-real_92cf28b/RUN.md) |
| 2026-11-28 15:41:55 | w1-real-portability | `92cf28b` | pass | [w1-real-portability](runs/2026-11-28_154155Z_w1-real-portability_92cf28b/RUN.md) |
| 2026-11-28 15:40:08 | runtime-paged-greedy | `92cf28b` | pass | [Real-model HF greedy parity with paged KV](runs/2026-11-28_154008Z_runtime-paged-greedy_92cf28b/RUN.md) |
| 2026-11-28 15:39:09 | runtime | `3d44f22` | fail | [Full workspace suite with native backends](runs/2026-11-28_153909Z_runtime_3d44f22/RUN.md) |
| 2026-11-28 15:38:18 | runtime-paged-spec | `92cf28b` | pass | [nexus-runtime + ternary-kernels cargo suites with paged KV and speculative sessions](runs/2026-11-28_153818Z_runtime-paged-spec_92cf28b/RUN.md) |
| 2026-11-28 15:37:06 | native-backends | `3d44f22` | pass | [Native merge, LoRA merge, quantise, train backends (real SmolLM2, NumPy parity)](runs/2026-11-28_153706Z_native-backends_3d44f22/RUN.md) |
| 2026-11-28 15:30:11 | w5-media-production | `7787623` | pass | [Live: real text production, content gate, provenance, consent quarantine](runs/2026-11-28_153011Z_w5-media-production_7787623/RUN.md) |
| 2026-11-28 15:28:53 | runtime-sharded-greedy | `7787623` | pass | [Real-model greedy parity with sharded matvec](runs/2026-11-28_152853Z_runtime-sharded-greedy_7787623/RUN.md) |
| 2026-11-28 15:26:56 | media-production | `7787623` | pass | [PR1 content gate, provenance, output registry, text production: cargo test --workspace](runs/2026-11-28_152656Z_media-production_7787623/RUN.md) |
| 2026-11-28 15:26:55 | runtime-sharded-matvec | `7787623` | pass | [nexus-runtime cargo suite with row-sharded matvec](runs/2026-11-28_152655Z_runtime-sharded-matvec_7787623/RUN.md) |
| 2026-11-28 15:11:57 | w1-wgsl-and-isolation | `7a963b1` | pass | [w1-wgsl-and-isolation](runs/2026-11-28_151157Z_w1-wgsl-and-isolation_7a963b1/RUN.md) |
| 2026-11-28 15:11:02 | w1-runtime-tools | `7a963b1` | pass | [w1-runtime-tools](runs/2026-11-28_151102Z_w1-runtime-tools_7a963b1/RUN.md) |
| 2026-11-28 15:10:09 | w1-runtime-faults | `7a963b1` | pass | [w1-runtime-faults](runs/2026-11-28_151009Z_w1-runtime-faults_7a963b1/RUN.md) |
| 2026-11-28 15:07:45 | claude-rust | `ce083f1` | pass | [core unit tests after Windows CTRL_BREAK stop](runs/2026-11-28_150745Z_claude-rust_ce083f1/RUN.md) |
| 2026-11-28 15:05:07 | w5-workspace-third | `1d9c1c2` | pass | [W5 third pass full workspace](runs/2026-11-28_150507Z_w5-workspace-third_1d9c1c2/RUN.md) |
| 2026-11-28 15:04:41 | w5-live_real_models-third | `1d9c1c2` | pass | [W5 third pass live_real_models](runs/2026-11-28_150441Z_w5-live_real_models-third_1d9c1c2/RUN.md) |
| 2026-11-28 15:04:41 | w5-cap-trace-third | `1d9c1c2` | pass | [W5 cap trace third pass](runs/2026-11-28_150441Z_w5-cap-trace-third_1d9c1c2/RUN.md) |
| 2026-11-28 15:04:40 | w5-live_fourth_mode_safeguards-third | `1d9c1c2` | pass | [W5 third pass live_fourth_mode_safeguards](runs/2026-11-28_150440Z_w5-live_fourth_mode_safeguards-third_1d9c1c2/RUN.md) |
| 2026-11-28 15:04:39 | w5-live_media_consent-third | `1d9c1c2` | pass | [W5 third pass live_media_consent](runs/2026-11-28_150439Z_w5-live_media_consent-third_1d9c1c2/RUN.md) |
| 2026-11-28 15:04:38 | w5-live_production-third | `1d9c1c2` | pass | [W5 third pass live_production](runs/2026-11-28_150438Z_w5-live_production-third_1d9c1c2/RUN.md) |
| 2026-11-28 15:00:10 | claude-rust | `13b6c36` | pass | [Tauri window: MCP tools through the app's gateway (reference servers) and settings import](runs/2026-11-28_150010Z_claude-rust_13b6c36/RUN.md) |
| 2026-11-28 14:54:41 | claude-rust | `0057412` | pass | [Tauri window friction suite with Offline Mode off, source build and after a dpkg upgrade](runs/2026-11-28_145441Z_claude-rust_0057412/RUN.md) |
| 2026-11-28 14:52:16 | w5-workspace-followup | `355d009` | pass | [W5 follow-up full workspace](runs/2026-11-28_145216Z_w5-workspace-followup_355d009/RUN.md) |
| 2026-11-28 14:51:42 | w5-cap-trace-followup | `355d009` | pass | [W5 cap trace follow-up](runs/2026-11-28_145142Z_w5-cap-trace-followup_355d009/RUN.md) |
| 2026-11-28 14:51:12 | w5-live_real_models-followup | `355d009` | pass | [W5 follow-up live_real_models](runs/2026-11-28_145112Z_w5-live_real_models-followup_355d009/RUN.md) |
| 2026-11-28 14:51:11 | w5-live_media_consent-followup | `355d009` | pass | [W5 follow-up live_media_consent](runs/2026-11-28_145111Z_w5-live_media_consent-followup_355d009/RUN.md) |
| 2026-11-28 14:51:11 | w5-live_fourth_mode_safeguards-followup | `355d009` | pass | [W5 follow-up live_fourth_mode_safeguards](runs/2026-11-28_145111Z_w5-live_fourth_mode_safeguards-followup_355d009/RUN.md) |
| 2026-11-28 14:51:09 | w5-live_production-followup | `355d009` | pass | [W5 follow-up live_production](runs/2026-11-28_145109Z_w5-live_production-followup_355d009/RUN.md) |
| 2026-11-28 14:44:40 | w4-proxy-gateway-cli | `d033fc3` | pass | [W4 suite re-run on main with W1 runtime routes (54 of 54)](runs/2026-11-28_144440Z_w4-proxy-gateway-cli_d033fc3/RUN.md) |
| 2026-11-28 14:32:30 | w1-runtime-tools | `7bf0152` | pass | [RR-W1 tool calls with real Qwen2.5-0.5B over HTTP](runs/2026-11-28_143230Z_w1-runtime-tools_7bf0152/RUN.md) |
| 2026-11-28 14:26:24 | w1-runtime-gguf | `60f2cd9` | pass | [RR-W1 real GGUF (SmolLM2 F16/Q8_0/Q4_K_M) through compile and runtime](runs/2026-11-28_142624Z_w1-runtime-gguf_60f2cd9/RUN.md) |
| 2026-11-28 14:19:02 | w1-runtime-cargo | `9d2f42e` | pass | [cargo test nexus-runtime nexus-ollama nexus-ternary-kernels (release)](runs/2026-11-28_141902Z_w1-runtime-cargo_9d2f42e/RUN.md) |
| 2026-11-28 14:19:01 | w1-fetch-models | `9d2f42e` | pass | [RR-W1 offline checks of the model downloader](runs/2026-11-28_141901Z_w1-fetch-models_9d2f42e/RUN.md) |
| 2026-11-28 14:18:57 | w1-runtime-integrity | `9d2f42e` | pass | [RR-W1 weight verification at load on a real compiled model](runs/2026-11-28_141857Z_w1-runtime-integrity_9d2f42e/RUN.md) |
| 2026-11-28 14:18:19 | w1-runtime-server | `9d2f42e` | pass | [RR-W1 real server L2 suite with SmolLM2-135M-Instruct Q8_0](runs/2026-11-28_141819Z_w1-runtime-server_9d2f42e/RUN.md) |
| 2026-11-28 14:13:04 | w1-runtime-greedy | `9d2f42e` | pass | [RR-W1 real greedy and chat parity vs transformers (SmolLM2 inst/base, Qwen2.5-0.5B)](runs/2026-11-28_141304Z_w1-runtime-greedy_9d2f42e/RUN.md) |
| 2026-11-28 13:56:00 | bench-w1-q4-kernel | `e9c1a7b` | pass | [W1: Q4_0 AVX2 matvec kernel speed-up and load-time weight verification cost (backfilled from the thread and w1-runtime.m](runs/2026-11-28_135600Z_bench-w1-q4-kernel_e9c1a7b/RUN.md) |
| 2026-11-28 13:48:57 | w4-unit | `3534a17` | partial | [Unit tests of proxy, airlock, p2p-profile, npm workspaces, python tests](runs/2026-11-28_134857Z_w4-unit_3534a17/RUN.md) |
| 2026-11-28 13:48:57 | w4-e2e-4tier | `3534a17` | pass | [4-tier Python E2E suite on a release build](runs/2026-11-28_134857Z_w4-e2e-4tier_3534a17/RUN.md) |
| 2026-11-28 13:48:57 | w4-benchmarks | `3534a17` | pass | [Runtime vs proxy HTTP benchmark, native q8_0 vs q4_0, conformance with a real model](runs/2026-11-28_134857Z_w4-benchmarks_3534a17/RUN.md) |
| 2026-11-28 13:48:56 | w4-proxy-gateway-cli | `3534a17` | partial | [W4 real runtime, gateway, CLI and P2P suite (54 tests)](runs/2026-11-28_134856Z_w4-proxy-gateway-cli_3534a17/RUN.md) |
| 2026-11-28 13:40:41 | claude-rust | `b1242c2` | pass | [Tauri window chat with a real model (smollm2-135m via real runtime and proxy)](runs/2026-11-28_134041Z_claude-rust_b1242c2/RUN.md) |
| 2026-11-28 13:33:16 | claude-rust | `1a42391` | pass | [Tauri window friction suite with first-run Offline Mode download check](runs/2026-11-28_133316Z_claude-rust_1a42391/RUN.md) |
| 2026-11-28 13:32:45 | w2-roundtrip | `f74ecca` | pass | [W2 round trips re-run after the follow-up fixes](runs/2026-11-28_133245Z_w2-roundtrip_f74ecca/RUN.md) |
| 2026-11-28 13:28:00 | w2-followup-workspace | `44f63f3` | pass | [W2 follow-up: workspace tests after payload digest, trailing-byte refusal, loadable compile-nxm, metadata import](runs/2026-11-28_132800Z_w2-followup-workspace_44f63f3/RUN.md) |
| 2026-11-28 13:25:40 | claude-ui | `f09da63` | pass | [claude-ui ui-smoke and tab tour in a real Chromium](runs/2026-11-28_132540Z_claude-ui_f09da63-2/RUN.md) |
| 2026-11-28 13:25:40 | claude-ui | `f09da63` | pass | [claude-ui unit tests, i18n and contrast after the W6 fixes](runs/2026-11-28_132540Z_claude-ui_f09da63/RUN.md) |
| 2026-11-28 13:25:40 | claude-rust | `f09da63` | pass | [claude-rust cargo tests and packaging script tests](runs/2026-11-28_132540Z_claude-rust_f09da63-3/RUN.md) |
| 2026-11-28 13:25:40 | claude-rust | `f09da63` | pass | [Tauri window smoke plus friction suite against the installed .deb](runs/2026-11-28_132540Z_claude-rust_f09da63-2/RUN.md) |
| 2026-11-28 13:25:40 | claude-rust | `f09da63` | pass | [Tauri window on Xvfb: smoke plus safeguard-friction suite (source build)](runs/2026-11-28_132540Z_claude-rust_f09da63/RUN.md) |
| 2026-11-28 13:25:40 | claude-rust | `4b6ffa4` | fail | [Tauri window friction suite BEFORE the expiry fix](runs/2026-11-28_132540Z_claude-rust_4b6ffa4/RUN.md) |
| 2026-11-28 13:23:09 | w5-workspace | `6e3f172` | pass | [Full workspace cargo test after the W5 fixes](runs/2026-11-28_132309Z_w5-workspace_6e3f172/RUN.md) |
| 2026-11-28 13:22:14 | w5-cap-trace | `6e3f172` | partial | [W5 risk-sampled capability trace](runs/2026-11-28_132214Z_w5-cap-trace_6e3f172/RUN.md) |
| 2026-11-28 13:22:13 | w5-real-models | `6e3f172` | partial | [W5 real small-model runs and production records](runs/2026-11-28_132213Z_w5-real-models_6e3f172/RUN.md) |
| 2026-11-28 13:22:12 | w5-media-consent | `6e3f172` | partial | [W5 media safeguards and consent (D10)](runs/2026-11-28_132212Z_w5-media-consent_6e3f172/RUN.md) |
| 2026-11-28 13:22:12 | w5-fourth-mode | `6e3f172` | partial | [W5 Fourth Mode safeguard profiles and locked core](runs/2026-11-28_132212Z_w5-fourth-mode_6e3f172/RUN.md) |
| 2026-11-28 13:22:10 | w5-production | `6e3f172` | pass | [W5 production job and media routes (live server)](runs/2026-11-28_132210Z_w5-production_6e3f172/RUN.md) |
| 2026-11-28 13:15:27 | w2-roundtrip | `2b59392` | pass | [W2 real-model conversion round trips, load-and-run, tamper and hostile files](runs/2026-11-28_131527Z_w2-roundtrip_2b59392/RUN.md) |
| 2026-11-28 13:13:48 | w2-sandbox-hub | `2b59392` | pass | [W2 sandbox escape attempts and live Hub lookup](runs/2026-11-28_131348Z_w2-sandbox-hub_2b59392/RUN.md) |
| 2026-11-28 13:12:14 | w2-detect-ollama | `2b59392` | pass | [W2 detect + ollama tests with real models and real TQ blocks](runs/2026-11-28_131214Z_w2-detect-ollama_2b59392/RUN.md) |
| 2026-11-28 12:52:36 | w3-train | `ad975ec` | pass | [RR-W3-300 tiny CPU training study (UNX-RSH-09) golden reproduction and unit tests](runs/2026-11-28_125236Z_w3-train_ad975ec/RUN.md) |
| 2026-11-28 12:52:29 | w3-routes | `ad975ec` | pass | [RR-W3-050..066 live merge/consent routes and the D10 switch](runs/2026-11-28_125229Z_w3-routes_ad975ec/RUN.md) |
| 2026-11-28 12:52:29 | w3-fuse | `ad975ec` | pass | [RR-W3-200..207 fuse real text+embedding models into a composite](runs/2026-11-28_125229Z_w3-fuse_ad975ec/RUN.md) |
| 2026-11-28 12:50:57 | w3-merge | `ad975ec` | pass | [RR-W3-100..131 reference merges of SmolLM2 base+instruct, compile, generate](runs/2026-11-28_125057Z_w3-merge_ad975ec/RUN.md) |
| 2026-11-28 12:49:32 | w3-quantize | `ad975ec` | pass | [RR-W3-010..040 real quantize, LoRA equivalence, gate (SmolLM2-135M-Instruct)](runs/2026-11-28_124932Z_w3-quantize_ad975ec/RUN.md) |
| 2026-11-28 12:39:00 | w2-fuzz | `2b59392` | pass | [W2 fuzz budget: 9 nexus-detect targets, 90 s each](runs/2026-11-28_123900Z_w2-fuzz_2b59392/RUN.md) |
| 2026-11-28 12:31:35 | unx-cmp-06 | `0f7a1fd` | pass | [unx-cmp-06](runs/2026-11-28_123135Z_unx-cmp-06_0f7a1fd/RUN.md) |
| 2026-11-28 12:28:44 | workspace | `2e230d0` | pass | [Full Rust workspace run for the UNX-D10 locked-set change](runs/2026-11-28_122844Z_workspace_2e230d0/RUN.md) |
| 2026-11-28 12:27:27 | docs-tests | `0f7a1fd` | pass | [docs checks for the real-run test plan (after inventory regenerated)](runs/2026-11-28_122727Z_docs-tests_0f7a1fd/RUN.md) |
| 2026-11-28 12:27:17 | docs-tests | `0f7a1fd` | fail | [docs checks for the real-run test plan](runs/2026-11-28_122717Z_docs-tests_0f7a1fd/RUN.md) |
| 2026-11-28 12:18:44 | docs-tests | `8a63875` | pass | [Coverage audit regression tests and the UNX doc checks](runs/2026-11-28_121844Z_docs-tests_8a63875/RUN.md) |
| 2026-11-28 12:16:24 | workspace | `8a63875` | pass | [Full Rust workspace run after the build, seccomp, supervisor and Hub transport fixes](runs/2026-11-28_121624Z_workspace_8a63875/RUN.md) |
| 2026-11-28 12:13:40 | hub-lookup | `fa52c63` | pass | [UNX-DET-10 live Hub lookup over the new HTTPS transport](runs/2026-11-28_121340Z_hub-lookup_fa52c63/RUN.md) |
| 2026-11-28 12:08:30 | workspace | `fa52c63` | fail | [First full Rust workspace run after the build fix](runs/2026-11-28_120830Z_workspace_fa52c63/RUN.md) |
| 2026-11-25 01:09:00 | unx-fixtures | `c552e0f` | pass | [UNX-DET-05: header fixture fetch after licence correction](runs/2026-11-25_010900Z_unx-fixtures_c552e0f/RUN.md) |
| 2026-11-25 01:08:27 | unx-registries | `c552e0f` | pass | [UNX-DET-05: P0 registry and specification tests](runs/2026-11-25_010827Z_unx-registries_c552e0f/RUN.md) |
| 2026-11-25 01:08:27 | unx-fixtures | `c552e0f` | pass | [UNX-DET-05: header fixture fetch, 28 sources](runs/2026-11-25_010827Z_unx-fixtures_c552e0f/RUN.md) |
| 2026-11-25 01:08:04 | nexus-detect | `c552e0f` | pass | [UNX-DET-05 rule pack v1: workspace tests](runs/2026-11-25_010804Z_nexus-detect_c552e0f/RUN.md) |
| 2026-11-25 00:55:08 | runtime-tags | `142c80a` | pass | [UNX-API-01 tag routes: workspace tests](runs/2026-11-25_005508Z_runtime-tags_142c80a/RUN.md) |
| 2026-11-25 00:44:49 | unx-fixtures | `3b77f16` | pass | [Header-only fetch of the UNX-DET-03 fixtures from pinned Hub revisions](runs/2026-11-25_004449Z_unx-fixtures_3b77f16/RUN.md) |
| 2026-11-25 00:43:38 | nexus-detect | `3b77f16` | pass | [Workspace tests with UNX-DET-03 fingerprints on real headers](runs/2026-11-25_004338Z_nexus-detect_3b77f16/RUN.md) |
| 2026-11-25 00:32:01 | unx-registries | `b56b842` | pass | [UNX P0 registry and specification tests after adding unx-capabilities.json](runs/2026-11-25_003201Z_unx-registries_b56b842/RUN.md) |
| 2026-11-25 00:31:51 | nexus-detect | `b56b842` | pass | [Workspace tests with the UNX-DET-06 compatibility checker](runs/2026-11-25_003151Z_nexus-detect_b56b842/RUN.md) |
| 2026-11-25 00:25:42 | nexus-detect | `171ede9` | pass | [JSON Schema check of Tag Records written by UNX-DET-07](runs/2026-11-25_002542Z_nexus-detect_171ede9/RUN.md) |
| 2026-11-25 00:25:32 | nexus-detect | `171ede9` | pass | [Workspace tests with the UNX-DET-07 Tag Record writer](runs/2026-11-25_002532Z_nexus-detect_171ede9/RUN.md) |
| 2026-11-25 00:16:44 | nexus-detect | `df1faff` | pass | [Workspace tests with the UNX-DET-04 rule engine](runs/2026-11-25_001644Z_nexus-detect_df1faff/RUN.md) |
| 2026-11-25 00:12:14 | nexus-detect | `e822283` | pass | [UNX-FMT-03/04 header readers: cargo test --workspace](runs/2026-11-25_001214Z_nexus-detect_e822283/RUN.md) |
| 2026-11-25 00:05:16 | nexus-detect | `8df262f` | pass | [UNX-DET-01/02 nexus-detect crate: cargo test --workspace](runs/2026-11-25_000516Z_nexus-detect_8df262f/RUN.md) |
| 2026-11-24 23:56:15 | nexus-ollama | `cd91827` | pass | [UNX-FMT-02 unified loader: cargo test --workspace](runs/2026-11-24_235615Z_nexus-ollama_cd91827/RUN.md) |
| 2026-11-24 23:48:43 | merge-check | `bc39015` | pass | [main after merging PRs #25-#27: full check set](runs/2026-11-24_234843Z_merge-check_bc39015/RUN.md) |
| 2026-11-24 23:48:32 | merge-check | `19d8618` | pass | [PR #25 pre-merge checks: cargo, npm, desktop](runs/2026-11-24_234832Z_merge-check_19d8618/RUN.md) |
| 2026-11-24 20:45:44 | history-test | `e7db958` | pass | [Archive integrity check](runs/2026-11-24_204544Z_history-test_e7db958/RUN.md) |
| 2026-11-24 20:45:37 | desktop-default | `e7db958` | pass | [Coverage audit, workflow YAML, shell syntax and changed-docs link check](runs/2026-11-24_204537Z_desktop-default_e7db958-2/RUN.md) |
| 2026-11-24 20:45:37 | desktop-default | `e7db958` | pass | [Deprecated Rust crates tests at the new paths](runs/2026-11-24_204537Z_desktop-default_e7db958/RUN.md) |
| 2026-11-24 20:45:35 | desktop-default | `e7db958` | pass | [Deprecated Electron shell tests at the new path](runs/2026-11-24_204535Z_desktop-default_e7db958/RUN.md) |
| 2026-11-24 20:45:10 | desktop-default | `e7db958` | pass | [Root workspaces build and tests, including deprecated/nexus-desktop](runs/2026-11-24_204510Z_desktop-default_e7db958/RUN.md) |
| 2026-11-24 20:45:02 | desktop-default | `e7db958` | pass | [claude-rust-core cargo tests](runs/2026-11-24_204502Z_desktop-default_e7db958/RUN.md) |
| 2026-11-24 20:45:01 | desktop-default | `e7db958` | pass | [claude-ui type check](runs/2026-11-24_204501Z_desktop-default_e7db958/RUN.md) |
| 2026-11-24 20:44:59 | desktop-default | `e7db958` | pass | [NEXUS Desktop tests: npm run desktop:test (claude-ui and claude-rust)](runs/2026-11-24_204459Z_desktop-default_e7db958/RUN.md) |
| 2026-11-24 19:52:30 | history-test | `6c64c3d` | pass | [Archive integrity check after merging main](runs/2026-11-24_195230Z_history-test_6c64c3d/RUN.md) |
| 2026-11-24 19:52:30 | claude-rust | `6c64c3d` | pass | [Desktop script tests after merging main into PR #21](runs/2026-11-24_195230Z_claude-rust_6c64c3d/RUN.md) |
| 2026-11-24 19:39:25 | history-test | `bff71c9` | pass | [Test archive integrity and append-only check SignPath signing job, records commit](runs/2026-11-24_193925Z_history-test_bff71c9/RUN.md) |
| 2026-11-24 19:39:09 | security-scan | `bff71c9` | pass | [The secret-scan ignore list hides only the reviewed finding, SignPath signing job, records commit](runs/2026-11-24_193909Z_security-scan_bff71c9-2/RUN.md) |
| 2026-11-24 19:39:09 | security-scan | `bff71c9` | pass | [gitleaks over the branch's commits SignPath signing job, records commit](runs/2026-11-24_193909Z_security-scan_bff71c9/RUN.md) |
| 2026-11-24 19:39:08 | security-scan | `bff71c9` | pass | [Hidden and bidirectional characters SignPath signing job, records commit, with controls](runs/2026-11-24_193908Z_security-scan_bff71c9/RUN.md) |
| 2026-11-24 19:38:46 | claude-rust | `5ed70c8` | pass | [Packaging and signing script tests after the Windows path fix](runs/2026-11-24_193846Z_claude-rust_5ed70c8/RUN.md) |
| 2026-11-24 19:28:24 | claude-rust | `1dcb0b2` | partial | [PC: version resource, unsigned MSI and MSI inspection for SignPath](runs/2026-11-24_192824Z_claude-rust_1dcb0b2/RUN.md) |
| 2026-11-24 19:27:45 | security-scan | `1dcb0b2` | pass | [OSV lookup of the SignPath GitHub action](runs/2026-11-24_192745Z_security-scan_1dcb0b2/RUN.md) |
| 2026-11-24 19:27:31 | history-test | `1dcb0b2` | pass | [Test archive integrity and append-only check SignPath signing job](runs/2026-11-24_192731Z_history-test_1dcb0b2/RUN.md) |
| 2026-11-24 19:27:16 | security-scan | `1dcb0b2` | pass | [The secret-scan ignore list hides only the reviewed finding, SignPath signing job](runs/2026-11-24_192716Z_security-scan_1dcb0b2/RUN.md) |
| 2026-11-24 19:27:15 | security-scan | `1dcb0b2` | pass | [gitleaks over the branch's commits SignPath signing job](runs/2026-11-24_192715Z_security-scan_1dcb0b2-2/RUN.md) |
| 2026-11-24 19:27:15 | security-scan | `1dcb0b2` | pass | [Hidden and bidirectional characters SignPath signing job, with controls](runs/2026-11-24_192715Z_security-scan_1dcb0b2/RUN.md) |
| 2026-11-24 19:26:46 | proxy | `1dcb0b2` | pass | [Windows version resource build-script tests](runs/2026-11-24_192646Z_proxy_1dcb0b2/RUN.md) |
| 2026-11-24 19:26:46 | claude-rust | `1dcb0b2` | pass | [Packaging and signing script tests incl. external-signing](runs/2026-11-24_192646Z_claude-rust_1dcb0b2/RUN.md) |
| 2026-11-24 11:21:11 | claude-rust | `f2ed766` | pass | [Packaging and signing script tests](runs/2026-11-24_112111Z_claude-rust_f2ed766/RUN.md) |
| 2026-11-24 11:21:04 | claude-rust | `f2ed766` | pass | [FIDO signing-key tool unit tests (fake authenticator)](runs/2026-11-24_112104Z_claude-rust_f2ed766/RUN.md) |
| 2026-11-24 11:05:00 | claude-rust | `a48444b` | partial | [PC: FIDO-locked signing key enroll, check and sign](runs/2026-11-24_110500Z_claude-rust_a48444b/RUN.md) |
| 2026-11-24 11:01:01 | claude-rust | `0d446f9` | pass | [Packaging-script tests with the self-signed signing rule](runs/2026-11-24_110101Z_claude-rust_0d446f9/RUN.md) |
| 2026-11-24 10:57:00 | claude-rust | `23df4fc` | pass | [Self-signed Authenticode signature on copies of the Windows installers: applied, intact, tamper detected, certificate re](runs/2026-11-24_105700Z_claude-rust_23df4fc/RUN.md) |
| 2026-11-24 10:50:02 | security-scan | `62a8d82` | pass | [The secret-scan ignore list hides only the reviewed findings, over the whole PR #19 history and the new commits](runs/2026-11-24_105002Z_security-scan_62a8d82/RUN.md) |
| 2026-11-24 10:49:15 | history-test | `62a8d82` | pass | [Test archive integrity and append-only check Windows-run fixes after PR #19](runs/2026-11-24_104915Z_history-test_62a8d82/RUN.md) |
| 2026-11-24 10:49:08 | security-scan | `62a8d82` | invalid | [INVALID (The check needs the reviewed findings inside the scanned range, but since PR #19 merged, origin/main..HEAD holds only the 3 new commits, none of which has a reviewed finding (0 with and 0 wit](runs/2026-11-24_104908Z_security-scan_62a8d82/RUN.md) |
| 2026-11-24 10:49:06 | security-scan | `62a8d82` | pass | [gitleaks over the branch's commits Windows-run fixes after PR #19](runs/2026-11-24_104906Z_security-scan_62a8d82/RUN.md) |
| 2026-11-24 10:49:04 | security-scan | `62a8d82` | pass | [Dependency advisories Windows-run fixes after PR #19: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_104904Z_security-scan_62a8d82/RUN.md) |
| 2026-11-24 10:48:59 | security-scan | `62a8d82` | pass | [Hidden and bidirectional characters Windows-run fixes after PR #19, with controls](runs/2026-11-24_104859Z_security-scan_62a8d82/RUN.md) |
| 2026-11-24 10:48:27 | proxy | `8e1ef6b` | pass | [nexus-proxy and nexus-p2p-profile tests after the lazy slot fix](runs/2026-11-24_104827Z_proxy_8e1ef6b/RUN.md) |
| 2026-11-24 10:47:41 | proxy | `c7978d3` | fail | [nexus-proxy and nexus-p2p-profile tests with the compare-and-swap slot helper](runs/2026-11-24_104741Z_proxy_c7978d3/RUN.md) |
| 2026-11-24 10:47:37 | claude-ui | `c7978d3` | pass | [claude-ui type check and unit tests with the portable quoting tests](runs/2026-11-24_104737Z_claude-ui_c7978d3/RUN.md) |
| 2026-11-24 10:27:30 | proxy | `23df4fc` | pass | [nexus-proxy on Windows: health answer and clean stop on Ctrl-C](runs/2026-11-24_102730Z_proxy_23df4fc-2/RUN.md) |
| 2026-11-24 10:27:30 | proxy | `23df4fc` | pass | [nexus-proxy, nexus-runtime and nexus-p2p-profile tests and release build on Windows](runs/2026-11-24_102730Z_proxy_23df4fc/RUN.md) |
| 2026-11-24 10:27:30 | claude-ui | `23df4fc` | fail | [claude-ui install, type check, unit tests and build on Windows (129 of 131)](runs/2026-11-24_102730Z_claude-ui_23df4fc/RUN.md) |
| 2026-11-24 10:27:30 | claude-rust | `23df4fc` | pass | [NSIS and MSI from a clean tree on Windows with the bundled services and gateway](runs/2026-11-24_102730Z_claude-rust_23df4fc-4/RUN.md) |
| 2026-11-24 10:27:30 | claude-rust | `23df4fc` | fail | [NSIS and MSI from a clean tree on Windows: first attempt without the claude-rust tools](runs/2026-11-24_102730Z_claude-rust_23df4fc-3/RUN.md) |
| 2026-11-24 10:27:30 | claude-rust | `23df4fc` | pass | [claude-rust rustfmt, clippy -D warnings and tests on Windows (166 of 166)](runs/2026-11-24_102730Z_claude-rust_23df4fc-2/RUN.md) |
| 2026-11-24 10:27:30 | claude-rust | `23df4fc` | pass | [Parity fixtures check on Windows](runs/2026-11-24_102730Z_claude-rust_23df4fc/RUN.md) |
| 2026-11-24 10:22:55 | history-test | `3264ee8` | pass | [Test archive integrity and append-only check desktop phases 7-10, records commit](runs/2026-11-24_102255Z_history-test_3264ee8/RUN.md) |
| 2026-11-24 10:22:33 | security-scan | `3264ee8` | pass | [The secret-scan ignore list hides only the reviewed finding, desktop phases 7-10, records commit](runs/2026-11-24_102233Z_security-scan_3264ee8/RUN.md) |
| 2026-11-24 10:22:23 | security-scan | `3264ee8` | pass | [gitleaks over the branch's commits desktop phases 7-10, records commit](runs/2026-11-24_102223Z_security-scan_3264ee8-2/RUN.md) |
| 2026-11-24 10:22:23 | security-scan | `3264ee8` | pass | [Hidden and bidirectional characters desktop phases 7-10, records commit, with controls](runs/2026-11-24_102223Z_security-scan_3264ee8/RUN.md) |
| 2026-11-24 10:20:58 | history-test | `bde91b5` | fail | [Test archive integrity and append-only check desktop phases 7-10](runs/2026-11-24_102058Z_history-test_bde91b5/RUN.md) |
| 2026-11-24 10:20:35 | security-scan | `bde91b5` | pass | [The secret-scan ignore list hides only the reviewed finding, desktop phases 7-10](runs/2026-11-24_102035Z_security-scan_bde91b5/RUN.md) |
| 2026-11-24 10:20:21 | security-scan | `bde91b5` | pass | [gitleaks over the branch's commits desktop phases 7-10](runs/2026-11-24_102021Z_security-scan_bde91b5/RUN.md) |
| 2026-11-24 10:20:17 | security-scan | `bde91b5` | pass | [Dependency advisories desktop phases 7-10: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_102017Z_security-scan_bde91b5/RUN.md) |
| 2026-11-24 10:20:15 | security-scan | `bde91b5` | pass | [Hidden and bidirectional characters desktop phases 7-10, with controls](runs/2026-11-24_102015Z_security-scan_bde91b5/RUN.md) |
| 2026-11-24 10:19:12 | claude-rust | `b181ead` | pass | [Installed deb in a real window after desktop phases 7-10, rerun with the stop count that accepts a clean exit](runs/2026-11-24_101912Z_claude-rust_b181ead/RUN.md) |
| 2026-11-24 10:17:09 | claude-rust | `b181ead` | fail | [Installed deb in a real window after desktop phases 7-10](runs/2026-11-24_101709Z_claude-rust_b181ead/RUN.md) |
| 2026-11-24 10:13:24 | claude-rust | `520397d` | pass | [deb from a clean tree with the phase 7-10 interface and bundled services](runs/2026-11-24_101324Z_claude-rust_520397d/RUN.md) |
| 2026-11-24 10:12:30 | claude-rust | `520397d` | pass | [Release build of nexus-proxy and nexus-runtime with PR 6 for the installer](runs/2026-11-24_101230Z_claude-rust_520397d/RUN.md) |
| 2026-11-24 10:10:46 | claude-rust | `520397d` | pass | [claude-rust rustfmt, clippy and tests, desktop phases 9 and 10: Missions, sandboxed runs off, planned tool sharing](runs/2026-11-24_101046Z_claude-rust_520397d-2/RUN.md) |
| 2026-11-24 10:10:46 | claude-rust | `520397d` | pass | [Parity fixtures check, desktop phases 9 and 10: Missions, sandboxed runs off, planned tool sharing](runs/2026-11-24_101046Z_claude-rust_520397d/RUN.md) |
| 2026-11-24 10:09:31 | claude-ui | `520397d` | pass | [Browser smoke test of every view in light and dark, desktop phases 9 and 10: Missions, sandboxed runs off, planned tool](runs/2026-11-24_100931Z_claude-ui_520397d/RUN.md) |
| 2026-11-24 10:09:26 | claude-ui | `520397d` | pass | [claude-ui type check, unit tests and build, desktop phases 9 and 10: Missions, sandboxed runs off, planned tool sharing](runs/2026-11-24_100926Z_claude-ui_520397d/RUN.md) |
| 2026-11-24 10:02:45 | claude-rust | `d2c04e2` | pass | [claude-rust rustfmt, clippy and tests, desktop phase 8: Connections and P2P-AI node helper](runs/2026-11-24_100245Z_claude-rust_d2c04e2-2/RUN.md) |
| 2026-11-24 10:02:45 | claude-rust | `d2c04e2` | pass | [Parity fixtures check, desktop phase 8: Connections and P2P-AI node helper](runs/2026-11-24_100245Z_claude-rust_d2c04e2/RUN.md) |
| 2026-11-24 10:01:38 | claude-ui | `d2c04e2` | pass | [Browser smoke test of every view in light and dark, desktop phase 8: Connections and P2P-AI node helper](runs/2026-11-24_100138Z_claude-ui_d2c04e2/RUN.md) |
| 2026-11-24 10:01:33 | claude-ui | `d2c04e2` | pass | [claude-ui type check, unit tests and build, desktop phase 8: Connections and P2P-AI node helper](runs/2026-11-24_100133Z_claude-ui_d2c04e2/RUN.md) |
| 2026-11-24 09:52:20 | claude-rust | `cde528c` | pass | [claude-rust rustfmt, clippy and tests, desktop phase 7: API playground and chat Workspace](runs/2026-11-24_095220Z_claude-rust_cde528c-2/RUN.md) |
| 2026-11-24 09:52:20 | claude-rust | `cde528c` | pass | [Parity fixtures check, desktop phase 7: API playground and chat Workspace](runs/2026-11-24_095220Z_claude-rust_cde528c/RUN.md) |
| 2026-11-24 09:51:17 | claude-ui | `cde528c` | pass | [Browser smoke test of every view in light and dark, desktop phase 7: API playground and chat Workspace](runs/2026-11-24_095117Z_claude-ui_cde528c/RUN.md) |
| 2026-11-24 09:51:12 | claude-ui | `cde528c` | pass | [claude-ui type check, unit tests and build, desktop phase 7: API playground and chat Workspace](runs/2026-11-24_095112Z_claude-ui_cde528c/RUN.md) |
| 2026-11-24 09:32:11 | history-test | `f2b693a` | pass | [Test archive integrity and append-only check PR 6 backend APIs, records commit](runs/2026-11-24_093211Z_history-test_f2b693a/RUN.md) |
| 2026-11-24 09:31:47 | security-scan | `f2b693a` | pass | [The secret-scan ignore list hides only the reviewed finding, PR 6 backend APIs, records commit](runs/2026-11-24_093147Z_security-scan_f2b693a/RUN.md) |
| 2026-11-24 09:31:37 | security-scan | `f2b693a` | pass | [gitleaks over the branch's commits PR 6 backend APIs, records commit](runs/2026-11-24_093137Z_security-scan_f2b693a-2/RUN.md) |
| 2026-11-24 09:31:37 | security-scan | `f2b693a` | pass | [Hidden and bidirectional characters PR 6 backend APIs, records commit, with controls](runs/2026-11-24_093137Z_security-scan_f2b693a/RUN.md) |
| 2026-11-24 09:31:19 | history-test | `822a5ce` | pass | [Test archive integrity and append-only check PR 6 backend APIs](runs/2026-11-24_093119Z_history-test_822a5ce/RUN.md) |
| 2026-11-24 09:30:56 | security-scan | `822a5ce` | pass | [The secret-scan ignore list hides only the reviewed finding, PR 6 backend APIs](runs/2026-11-24_093056Z_security-scan_822a5ce/RUN.md) |
| 2026-11-24 09:30:46 | security-scan | `822a5ce` | pass | [gitleaks over the branch's commits PR 6 backend APIs](runs/2026-11-24_093046Z_security-scan_822a5ce/RUN.md) |
| 2026-11-24 09:30:44 | security-scan | `822a5ce` | pass | [Dependency advisories PR 6 backend APIs: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_093044Z_security-scan_822a5ce-2/RUN.md) |
| 2026-11-24 09:30:44 | security-scan | `822a5ce` | pass | [Hidden and bidirectional characters PR 6 backend APIs, with controls](runs/2026-11-24_093044Z_security-scan_822a5ce/RUN.md) |
| 2026-11-24 09:30:27 | mcp-gateway | `822a5ce` | pass | [MCP gateway tests with the owner-approval hook](runs/2026-11-24_093027Z_mcp-gateway_822a5ce/RUN.md) |
| 2026-11-24 09:30:08 | proxy | `822a5ce` | pass | [proxy, runtime, P2P-AI profile and store tests after approvals, per-session folders and the profile](runs/2026-11-24_093008Z_proxy_822a5ce/RUN.md) |
| 2026-11-24 09:13:32 | history-test | `324ec3e` | pass | [Test archive integrity and append-only check PR 6 backend APIs, records commit](runs/2026-11-24_091332Z_history-test_324ec3e/RUN.md) |
| 2026-11-24 09:13:09 | security-scan | `324ec3e` | pass | [The secret-scan ignore list hides only the reviewed finding, PR 6 backend APIs, records commit](runs/2026-11-24_091309Z_security-scan_324ec3e/RUN.md) |
| 2026-11-24 09:12:59 | security-scan | `324ec3e` | pass | [gitleaks over the branch's commits PR 6 backend APIs, records commit](runs/2026-11-24_091259Z_security-scan_324ec3e-2/RUN.md) |
| 2026-11-24 09:12:59 | security-scan | `324ec3e` | pass | [Hidden and bidirectional characters PR 6 backend APIs, records commit, with controls](runs/2026-11-24_091259Z_security-scan_324ec3e/RUN.md) |
| 2026-11-24 09:12:26 | history-test | `dfa975f` | pass | [Test archive integrity and append-only check PR 6 backend APIs](runs/2026-11-24_091226Z_history-test_dfa975f/RUN.md) |
| 2026-11-24 09:12:04 | security-scan | `dfa975f` | pass | [The secret-scan ignore list hides only the reviewed finding, PR 6 backend APIs](runs/2026-11-24_091204Z_security-scan_dfa975f/RUN.md) |
| 2026-11-24 09:11:55 | security-scan | `dfa975f` | pass | [gitleaks over the branch's commits PR 6 backend APIs](runs/2026-11-24_091155Z_security-scan_dfa975f/RUN.md) |
| 2026-11-24 09:11:53 | security-scan | `dfa975f` | pass | [Dependency advisories PR 6 backend APIs: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_091153Z_security-scan_dfa975f-2/RUN.md) |
| 2026-11-24 09:11:53 | security-scan | `dfa975f` | pass | [Hidden and bidirectional characters PR 6 backend APIs, with controls](runs/2026-11-24_091153Z_security-scan_dfa975f/RUN.md) |
| 2026-11-24 09:11:42 | mcp-gateway | `dfa975f` | pass | [MCP gateway tests with a random test token in the version test](runs/2026-11-24_091142Z_mcp-gateway_dfa975f/RUN.md) |
| 2026-11-24 09:11:03 | history-test | `b921479` | pass | [Test archive integrity and append-only check PR 6 backend APIs](runs/2026-11-24_091103Z_history-test_b921479/RUN.md) |
| 2026-11-24 09:10:40 | security-scan | `b921479` | fail | [The secret-scan ignore list hides only the reviewed finding, PR 6 backend APIs](runs/2026-11-24_091040Z_security-scan_b921479/RUN.md) |
| 2026-11-24 09:10:31 | security-scan | `b921479` | fail | [gitleaks over the branch's commits PR 6 backend APIs](runs/2026-11-24_091031Z_security-scan_b921479/RUN.md) |
| 2026-11-24 09:10:29 | security-scan | `b921479` | pass | [Dependency advisories PR 6 backend APIs: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_091029Z_security-scan_b921479-2/RUN.md) |
| 2026-11-24 09:10:29 | security-scan | `b921479` | pass | [Hidden and bidirectional characters PR 6 backend APIs, with controls](runs/2026-11-24_091029Z_security-scan_b921479/RUN.md) |
| 2026-11-24 09:10:18 | mcp-gateway | `b921479` | pass | [MCP gateway tests after the version test's token is built at run time](runs/2026-11-24_091018Z_mcp-gateway_b921479/RUN.md) |
| 2026-11-24 09:09:23 | history-test | `6711dc3` | pass | [Test archive integrity and append-only check PR 6 backend APIs](runs/2026-11-24_090923Z_history-test_6711dc3/RUN.md) |
| 2026-11-24 09:09:02 | security-scan | `6711dc3` | fail | [The secret-scan ignore list hides only the reviewed finding, PR 6 backend APIs](runs/2026-11-24_090902Z_security-scan_6711dc3/RUN.md) |
| 2026-11-24 09:08:53 | security-scan | `6711dc3` | fail | [gitleaks over the branch's commits PR 6 backend APIs](runs/2026-11-24_090853Z_security-scan_6711dc3/RUN.md) |
| 2026-11-24 09:08:51 | security-scan | `6711dc3` | pass | [Dependency advisories PR 6 backend APIs: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_090851Z_security-scan_6711dc3/RUN.md) |
| 2026-11-24 09:08:50 | security-scan | `6711dc3` | pass | [Hidden and bidirectional characters PR 6 backend APIs, with controls](runs/2026-11-24_090850Z_security-scan_6711dc3/RUN.md) |
| 2026-11-24 09:08:35 | proxy | `6711dc3` | pass | [nexus-proxy and nexus-store tests after the event stream, token ledger and stored tuning](runs/2026-11-24_090835Z_proxy_6711dc3/RUN.md) |
| 2026-11-24 08:57:38 | mcp-gateway | `1164bd8` | pass | [MCP gateway build and full test suite with --version, /health version and port 11437](runs/2026-11-24_085738Z_mcp-gateway_1164bd8/RUN.md) |
| 2026-11-24 08:57:34 | proxy | `1164bd8` | pass | [nexus-proxy and nexus-runtime tests with version on /health and graceful shutdown](runs/2026-11-24_085734Z_proxy_1164bd8/RUN.md) |
| 2026-11-24 08:47:44 | history-test | `674a453` | pass | [Test archive integrity and append-only check after the in-app update feed, records commit](runs/2026-11-24_084744Z_history-test_674a453/RUN.md) |
| 2026-11-24 08:47:22 | security-scan | `674a453` | pass | [The secret-scan ignore list hides only the reviewed finding, after the in-app update feed, records commit](runs/2026-11-24_084722Z_security-scan_674a453/RUN.md) |
| 2026-11-24 08:47:12 | security-scan | `674a453` | pass | [gitleaks over the branch's commits after the in-app update feed, records commit](runs/2026-11-24_084712Z_security-scan_674a453-2/RUN.md) |
| 2026-11-24 08:47:12 | security-scan | `674a453` | pass | [Hidden and bidirectional characters after the in-app update feed, records commit, with controls](runs/2026-11-24_084712Z_security-scan_674a453/RUN.md) |
| 2026-11-24 08:46:47 | history-test | `dc1dcc7` | pass | [Test archive integrity and append-only check after the in-app update feed](runs/2026-11-24_084647Z_history-test_dc1dcc7/RUN.md) |
| 2026-11-24 08:46:26 | security-scan | `dc1dcc7` | pass | [The secret-scan ignore list hides only the reviewed finding, after the in-app update feed](runs/2026-11-24_084626Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:46:17 | security-scan | `dc1dcc7` | pass | [gitleaks over the branch's commits after the in-app update feed](runs/2026-11-24_084617Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:46:16 | security-scan | `dc1dcc7` | pass | [Dependency advisories after the in-app update feed: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_084616Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:46:15 | security-scan | `dc1dcc7` | pass | [Hidden and bidirectional characters after the in-app update feed, with controls](runs/2026-11-24_084615Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:45:49 | history-test | `dc1dcc7` | pass | [Test archive integrity and append-only check after the in-app update feed](runs/2026-11-24_084549Z_history-test_dc1dcc7/RUN.md) |
| 2026-11-24 08:45:29 | security-scan | `dc1dcc7` | fail | [The secret-scan ignore list hides only the reviewed finding, after the in-app update feed](runs/2026-11-24_084529Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:45:20 | security-scan | `dc1dcc7` | pass | [gitleaks over the branch's commits after the in-app update feed](runs/2026-11-24_084520Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:45:19 | security-scan | `dc1dcc7` | pass | [Dependency advisories after the in-app update feed: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_084519Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:45:18 | security-scan | `dc1dcc7` | pass | [Hidden and bidirectional characters after the in-app update feed, with controls](runs/2026-11-24_084518Z_security-scan_dc1dcc7/RUN.md) |
| 2026-11-24 08:44:54 | history-test | `1406573` | pass | [Test archive integrity and append-only check after the in-app update feed](runs/2026-11-24_084454Z_history-test_1406573/RUN.md) |
| 2026-11-24 08:44:34 | security-scan | `1406573` | fail | [The secret-scan ignore list hides only the reviewed finding, after the in-app update feed](runs/2026-11-24_084434Z_security-scan_1406573/RUN.md) |
| 2026-11-24 08:44:25 | security-scan | `1406573` | fail | [gitleaks over the branch's commits after the in-app update feed](runs/2026-11-24_084425Z_security-scan_1406573/RUN.md) |
| 2026-11-24 08:44:23 | security-scan | `1406573` | pass | [Dependency advisories after the in-app update feed: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_084423Z_security-scan_1406573-2/RUN.md) |
| 2026-11-24 08:44:23 | security-scan | `1406573` | pass | [Hidden and bidirectional characters after the in-app update feed, with controls](runs/2026-11-24_084423Z_security-scan_1406573/RUN.md) |
| 2026-11-24 08:43:30 | security-scan | `11841ec` | pass | [Dependency advisories after the in-app update feed, rerun: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_084330Z_security-scan_11841ec/RUN.md) |
| 2026-11-24 08:43:26 | history-test | `11841ec` | pass | [Test archive integrity and append-only check after the in-app update feed](runs/2026-11-24_084326Z_history-test_11841ec/RUN.md) |
| 2026-11-24 08:43:06 | security-scan | `11841ec` | fail | [The secret-scan ignore list hides only the reviewed finding, after the in-app update feed](runs/2026-11-24_084306Z_security-scan_11841ec/RUN.md) |
| 2026-11-24 08:42:57 | security-scan | `11841ec` | fail | [gitleaks over the branch's commits after the in-app update feed](runs/2026-11-24_084257Z_security-scan_11841ec/RUN.md) |
| 2026-11-24 08:42:56 | security-scan | `11841ec` | pass | [Dependency advisories after the in-app update feed: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_084256Z_security-scan_11841ec/RUN.md) |
| 2026-11-24 08:42:55 | security-scan | `11841ec` | pass | [Hidden and bidirectional characters after the in-app update feed, with controls](runs/2026-11-24_084255Z_security-scan_11841ec/RUN.md) |
| 2026-11-24 08:42:02 | claude-rust | `11841ec` | pass | [Installed deb with the updater plugin registered, in a real window](runs/2026-11-24_084202Z_claude-rust_11841ec/RUN.md) |
| 2026-11-24 08:38:43 | claude-rust | `11841ec` | pass | [deb with the in-app updater and bundled services, signed with a throwaway update key](runs/2026-11-24_083843Z_claude-rust_11841ec/RUN.md) |
| 2026-11-24 08:37:35 | claude-rust | `7730df1` | invalid | [INVALID (Mismatched build: the packaging step before it never ran (the recorder refused its --results folder, which did not exist yet), so no new deb was installed and apt got an empty path. The smoke](runs/2026-11-24_083735Z_claude-rust_7730df1/RUN.md) |
| 2026-11-24 08:37:12 | claude-rust | `7730df1` | pass | [claude-rust rustfmt, clippy and tests with the update feed](runs/2026-11-24_083712Z_claude-rust_7730df1/RUN.md) |
| 2026-11-24 08:37:11 | claude-rust | `7730df1` | pass | [Parity fixtures check with the two update methods](runs/2026-11-24_083711Z_claude-rust_7730df1-2/RUN.md) |
| 2026-11-24 08:37:11 | claude-rust | `7730df1` | pass | [Packaging script tests: code signing and update signing rules](runs/2026-11-24_083711Z_claude-rust_7730df1/RUN.md) |
| 2026-11-24 08:37:07 | claude-ui | `7730df1` | pass | [claude-ui type check, unit tests and build with Check now and Install](runs/2026-11-24_083707Z_claude-ui_7730df1/RUN.md) |
| 2026-11-24 08:29:38 | claude-rust | `3489f58` | pass | [deb and AppImage with the in-app updater, signed with a throwaway update key](runs/2026-11-24_082938Z_claude-rust_3489f58/RUN.md) |
| 2026-11-24 08:16:41 | history-test | `c22b186` | pass | [Test archive integrity and append-only check after steps N3 to N5, records commit](runs/2026-11-24_081641Z_history-test_c22b186/RUN.md) |
| 2026-11-24 08:16:20 | security-scan | `c22b186` | pass | [The secret-scan ignore list hides only the reviewed finding, after steps N3 to N5, records commit](runs/2026-11-24_081620Z_security-scan_c22b186/RUN.md) |
| 2026-11-24 08:16:11 | security-scan | `c22b186` | pass | [gitleaks over the branch's commits after steps N3 to N5, records commit](runs/2026-11-24_081611Z_security-scan_c22b186/RUN.md) |
| 2026-11-24 08:16:10 | security-scan | `c22b186` | pass | [Hidden and bidirectional characters after steps N3 to N5, records commit, with controls](runs/2026-11-24_081610Z_security-scan_c22b186/RUN.md) |
| 2026-11-24 08:15:45 | security-scan | `75f9146` | pass | [Dependency advisories after steps N3 to N5, rerun: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_081545Z_security-scan_75f9146/RUN.md) |
| 2026-11-24 08:15:30 | history-test | `75f9146` | pass | [Test archive integrity and append-only check after steps N3 to N5 (Electron shell removed)](runs/2026-11-24_081530Z_history-test_75f9146/RUN.md) |
| 2026-11-24 08:15:10 | security-scan | `75f9146` | pass | [The secret-scan ignore list hides only the reviewed finding, after steps N3 to N5 (Electron shell removed)](runs/2026-11-24_081510Z_security-scan_75f9146/RUN.md) |
| 2026-11-24 08:15:01 | security-scan | `75f9146` | pass | [gitleaks over the branch's commits after steps N3 to N5 (Electron shell removed)](runs/2026-11-24_081501Z_security-scan_75f9146/RUN.md) |
| 2026-11-24 08:15:00 | security-scan | `75f9146` | fail | [Hidden and bidirectional characters after steps N3 to N5 (Electron shell removed), with controls](runs/2026-11-24_081500Z_security-scan_75f9146/RUN.md) |
| 2026-11-24 08:11:44 | claude-rust | `75f9146` | pass | [Tauri deb from a clean tree with npm run as npm-cli.js (no shell)](runs/2026-11-24_081144Z_claude-rust_75f9146/RUN.md) |
| 2026-11-24 08:07:00 | claude-rust | `d5ef7d4` | pass | [Installed deb in a real window with the bundled gateway and no Node.js on the app's PATH](runs/2026-11-24_080700Z_claude-rust_d5ef7d4/RUN.md) |
| 2026-11-24 08:03:46 | claude-rust | `d5ef7d4` | pass | [Tauri deb and rpm from a clean tree after the Electron shell was removed (SBOM with --shell tauri only)](runs/2026-11-24_080346Z_claude-rust_d5ef7d4/RUN.md) |
| 2026-11-24 08:03:25 | claude-rust | `d5ef7d4` | pass | [claude-rust rustfmt, clippy and core and parity tests after the Electron shell was removed](runs/2026-11-24_080325Z_claude-rust_d5ef7d4-2/RUN.md) |
| 2026-11-24 08:03:25 | claude-rust | `d5ef7d4` | pass | [Parity fixtures check with the frozen Electron answers replayed](runs/2026-11-24_080325Z_claude-rust_d5ef7d4/RUN.md) |
| 2026-11-24 08:03:20 | claude-ui | `d5ef7d4` | pass | [claude-ui type check, unit tests and build without the Electron transport](runs/2026-11-24_080320Z_claude-ui_d5ef7d4/RUN.md) |
| 2026-11-24 07:58:28 | claude-rust | `4f9662b` | pass | [Signing settings rules of signing.mjs and the refusal paths of package.mjs --sign](runs/2026-11-24_075828Z_claude-rust_4f9662b/RUN.md) |
| 2026-11-24 07:54:27 | claude-rust | `fe2b6a8` | pass | [Windows NSIS and MSI installers of NEXUS Desktop from a clean tree, checked without installing](runs/2026-11-24_075427Z_claude-rust_fe2b6a8/RUN.md) |
| 2026-11-24 07:18:53 | history-test | `0de11a8` | pass | [Test archive integrity and append-only check after step N2 (final bundle id), records commit](runs/2026-11-24_071853Z_history-test_0de11a8/RUN.md) |
| 2026-11-24 07:18:35 | security-scan | `0de11a8` | pass | [The secret-scan ignore list hides only the reviewed finding, after step N2 (final bundle id), records commit](runs/2026-11-24_071835Z_security-scan_0de11a8/RUN.md) |
| 2026-11-24 07:18:26 | security-scan | `0de11a8` | pass | [gitleaks over the branch's commits after step N2 (final bundle id), records commit](runs/2026-11-24_071826Z_security-scan_0de11a8-2/RUN.md) |
| 2026-11-24 07:18:26 | security-scan | `0de11a8` | pass | [Hidden and bidirectional characters after step N2 (final bundle id), records commit, with controls](runs/2026-11-24_071826Z_security-scan_0de11a8/RUN.md) |
| 2026-11-24 07:18:10 | security-scan | `0ab305a` | pass | [Dependency advisories after step N2 (final bundle id), rerun with the SBOM: what the Tauri installer ships (SBOM) and th](runs/2026-11-24_071810Z_security-scan_0ab305a/RUN.md) |
| 2026-11-24 07:17:36 | history-test | `0ab305a` | pass | [Test archive integrity and append-only check after step N2 (final bundle id)](runs/2026-11-24_071736Z_history-test_0ab305a/RUN.md) |
| 2026-11-24 07:17:18 | security-scan | `0ab305a` | pass | [The secret-scan ignore list hides only the reviewed finding, after step N2 (final bundle id)](runs/2026-11-24_071718Z_security-scan_0ab305a/RUN.md) |
| 2026-11-24 07:17:09 | security-scan | `0ab305a` | pass | [gitleaks over the branch's commits after step N2 (final bundle id)](runs/2026-11-24_071709Z_security-scan_0ab305a/RUN.md) |
| 2026-11-24 07:17:07 | security-scan | `0ab305a` | invalid | [INVALID (The SBOM folder given to the scan was empty (a copy step pointed at the wrong results path), so only the two lock files were scanned, not what the installer ships. Rerun with the SBOM of run](runs/2026-11-24_071707Z_security-scan_0ab305a/RUN.md) |
| 2026-11-24 07:17:06 | security-scan | `0ab305a` | pass | [Hidden and bidirectional characters after step N2 (final bundle id), with controls](runs/2026-11-24_071706Z_security-scan_0ab305a/RUN.md) |
| 2026-11-24 07:16:21 | claude-rust | `0ab305a` | pass | [Installed deb in a real window with the bundled gateway and no Node.js on the app's PATH](runs/2026-11-24_071621Z_claude-rust_0ab305a/RUN.md) |
| 2026-11-24 07:13:11 | claude-rust | `0ab305a` | pass | [Tauri deb and rpm named nexus-desktop with id dev.nexusengine.nexus-desktop, clean tree](runs/2026-11-24_071311Z_claude-rust_0ab305a/RUN.md) |
| 2026-11-24 07:12:56 | claude-rust | `0ab305a` | pass | [claude-rust rustfmt, clippy and core and parity tests with the new bundle id and preview import](runs/2026-11-24_071256Z_claude-rust_0ab305a/RUN.md) |
| 2026-11-24 06:58:16 | history-test | `2cc95fc` | pass | [Test archive integrity and append-only check after the SQLite fix and step N1, records commit](runs/2026-11-24_065816Z_history-test_2cc95fc/RUN.md) |
| 2026-11-24 06:57:58 | security-scan | `2cc95fc` | pass | [The secret-scan ignore list hides only the reviewed finding, after the SQLite fix and step N1, records commit](runs/2026-11-24_065758Z_security-scan_2cc95fc/RUN.md) |
| 2026-11-24 06:57:51 | security-scan | `2cc95fc` | pass | [gitleaks over the branch's commits after the SQLite fix and step N1, records commit](runs/2026-11-24_065751Z_security-scan_2cc95fc/RUN.md) |
| 2026-11-24 06:57:50 | security-scan | `2cc95fc` | pass | [Hidden and bidirectional characters after the SQLite fix and step N1, records commit, with controls](runs/2026-11-24_065750Z_security-scan_2cc95fc/RUN.md) |
| 2026-11-24 06:57:32 | history-test | `b8a7b95` | pass | [Test archive integrity and append-only check after the SQLite fix and step N1](runs/2026-11-24_065732Z_history-test_b8a7b95/RUN.md) |
| 2026-11-24 06:57:14 | security-scan | `b8a7b95` | pass | [The secret-scan ignore list hides only the reviewed finding, after the SQLite fix and step N1](runs/2026-11-24_065714Z_security-scan_b8a7b95/RUN.md) |
| 2026-11-24 06:57:07 | security-scan | `b8a7b95` | pass | [gitleaks over the branch's commits after the SQLite fix and step N1](runs/2026-11-24_065707Z_security-scan_b8a7b95/RUN.md) |
| 2026-11-24 06:57:05 | security-scan | `b8a7b95` | pass | [Dependency advisories after the SQLite fix and step N1: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_065705Z_security-scan_b8a7b95/RUN.md) |
| 2026-11-24 06:57:04 | security-scan | `b8a7b95` | pass | [Hidden and bidirectional characters after the SQLite fix and step N1, with controls](runs/2026-11-24_065704Z_security-scan_b8a7b95/RUN.md) |
| 2026-11-24 06:55:22 | proxy | `b8a7b95` | pass | [Release build of the bundled service programs with SQLite 3.54.1](runs/2026-11-24_065522Z_proxy_b8a7b95/RUN.md) |
| 2026-11-24 06:55:21 | store | `b8a7b95` | pass | [Tests of nexus-store and the crates built on it with SQLite 3.54.1](runs/2026-11-24_065521Z_store_b8a7b95/RUN.md) |
| 2026-11-24 06:55:20 | store | `b8a7b95` | pass | [Whole root workspace type check after rusqlite 0.43.0](runs/2026-11-24_065520Z_store_b8a7b95/RUN.md) |
| 2026-11-24 06:52:02 | claude-rust | `fddca9a` | pass | [Installed deb in a real window with the bundled gateway and no Node.js on the app's PATH](runs/2026-11-24_065202Z_claude-rust_fddca9a/RUN.md) |
| 2026-11-24 06:48:57 | claude-rust | `fddca9a` | pass | [Tauri deb and rpm from a clean tree with the single-executable gateway](runs/2026-11-24_064857Z_claude-rust_fddca9a/RUN.md) |
| 2026-11-24 06:48:52 | claude-rust | `fddca9a` | pass | [claude-rust rustfmt, clippy and core and parity tests with the bundled-gateway rule](runs/2026-11-24_064852Z_claude-rust_fddca9a/RUN.md) |
| 2026-11-24 06:38:04 | history-test | `301b69a` | pass | [Test archive integrity and append-only check at the PR 5 records commit](runs/2026-11-24_063804Z_history-test_301b69a/RUN.md) |
| 2026-11-24 06:37:47 | security-scan | `301b69a` | pass | [The secret-scan ignore list hides only the reviewed finding, at the PR 5 records commit](runs/2026-11-24_063747Z_security-scan_301b69a/RUN.md) |
| 2026-11-24 06:37:39 | security-scan | `301b69a` | pass | [gitleaks over the branch's commits at the PR 5 records commit](runs/2026-11-24_063739Z_security-scan_301b69a-2/RUN.md) |
| 2026-11-24 06:37:39 | security-scan | `301b69a` | pass | [Hidden and bidirectional characters at the PR 5 records commit, with controls](runs/2026-11-24_063739Z_security-scan_301b69a/RUN.md) |
| 2026-11-24 06:37:15 | history-test | `a617a69` | pass | [Test archive integrity and append-only check at the PR 5 packaging commit](runs/2026-11-24_063715Z_history-test_a617a69/RUN.md) |
| 2026-11-24 06:36:58 | security-scan | `a617a69` | pass | [The secret-scan ignore list hides only the reviewed finding, at the PR 5 packaging commit](runs/2026-11-24_063658Z_security-scan_a617a69/RUN.md) |
| 2026-11-24 06:36:50 | security-scan | `a617a69` | pass | [gitleaks over the branch's commits at the PR 5 packaging commit](runs/2026-11-24_063650Z_security-scan_a617a69/RUN.md) |
| 2026-11-24 06:36:48 | security-scan | `a617a69` | pass | [Dependency advisories at the PR 5 packaging commit: what the Tauri installer ships (SBOM) and the packaging tools](runs/2026-11-24_063648Z_security-scan_a617a69/RUN.md) |
| 2026-11-24 06:36:47 | security-scan | `a617a69` | fail | [Hidden and bidirectional characters at the PR 5 packaging commit, with controls](runs/2026-11-24_063647Z_security-scan_a617a69/RUN.md) |
| 2026-11-24 06:35:01 | claude-electron | `36c8a98` | fail | [Electron installer (deb) with fuses, from a clean tree with the service programs](runs/2026-11-24_063501Z_claude-electron_36c8a98/RUN.md) |
| 2026-11-24 06:34:34 | claude-rust | `36c8a98` | pass | [Installed Tauri deb: real-window end-to-end test (installed paths), rerun with a readable output folder](runs/2026-11-24_063434Z_claude-rust_36c8a98/RUN.md) |
| 2026-11-24 06:34:00 | claude-electron | `36c8a98` | fail | [Packaged Electron app check (fuses, app.asar, gateway from the asar, turned-off switches)](runs/2026-11-24_063400Z_claude-electron_36c8a98/RUN.md) |
| 2026-11-24 06:32:30 | claude-electron | `36c8a98` | fail | [Electron installers (deb, rpm) with fuses, from a clean tree with the service programs](runs/2026-11-24_063230Z_claude-electron_36c8a98/RUN.md) |
| 2026-11-24 06:32:27 | claude-rust | `36c8a98` | fail | [Installed Tauri deb: real-window end-to-end test (installed paths)](runs/2026-11-24_063227Z_claude-rust_36c8a98/RUN.md) |
| 2026-11-24 06:29:26 | claude-rust | `36c8a98` | pass | [Tauri installers (deb, rpm) from a clean tree with the gateway and service programs](runs/2026-11-24_062926Z_claude-rust_36c8a98/RUN.md) |
| 2026-11-24 06:29:20 | claude-electron | `36c8a98` | pass | [Electron unit tests and type check with electron-builder in the lock file](runs/2026-11-24_062920Z_claude-electron_36c8a98/RUN.md) |
| 2026-11-24 06:28:41 | proxy | `36c8a98` | pass | [nexus-proxy tests after the url 2.5.9 lock file change](runs/2026-11-24_062841Z_proxy_36c8a98-2/RUN.md) |
| 2026-11-24 06:28:41 | proxy | `36c8a98` | pass | [Release build of nexus-proxy and nexus-runtime after url 2.5.9 (RUSTSEC-2026-0592)](runs/2026-11-24_062841Z_proxy_36c8a98/RUN.md) |
| 2026-11-24 05:49:41 | history-test | `ffaf8db` | pass | [Test archive integrity and append-only check at the Windows-fix records commit ffaf8db](runs/2026-11-24_054941Z_history-test_ffaf8db/RUN.md) |
| 2026-11-24 05:49:23 | security-scan | `ffaf8db` | pass | [The secret-scan ignore list hides only the reviewed finding, at the Windows-fix records commit ffaf8db](runs/2026-11-24_054923Z_security-scan_ffaf8db/RUN.md) |
| 2026-11-24 05:49:14 | security-scan | `ffaf8db` | pass | [gitleaks over the branch's commits at the Windows-fix records commit ffaf8db](runs/2026-11-24_054914Z_security-scan_ffaf8db/RUN.md) |
| 2026-11-24 05:49:12 | security-scan | `ffaf8db` | pass | [Hidden and bidirectional characters at the Windows-fix records commit ffaf8db, with controls](runs/2026-11-24_054912Z_security-scan_ffaf8db/RUN.md) |
| 2026-11-24 05:44:20 | claude-rust | `2678caa` | pass | [claude-rust fmt, clippy and core unit tests (134) at 2678caa (Linux)](runs/2026-11-24_054420Z_claude-rust_2678caa/RUN.md) |
| 2026-11-24 05:44:00 | claude-rust | `2678caa` | pass | [Windows: claude-rust fmt, tests (141 of 141) and clippy at 2678caa](runs/2026-11-24_054400Z_claude-rust_2678caa/RUN.md) |
| 2026-11-24 05:36:00 | history-test | `6daaa21` | pass | [Windows: fixtures line endings, fixtures check and archive verify at 6daaa21](runs/2026-11-24_053600Z_history-test_6daaa21/RUN.md) |
| 2026-11-24 05:36:00 | claude-ui | `6daaa21` | pass | [Windows: shared UI npm ci, build and unit tests at 6daaa21 (122 of 122)](runs/2026-11-24_053600Z_claude-ui_6daaa21/RUN.md) |
| 2026-11-24 05:36:00 | claude-rust | `6daaa21` | fail | [Windows: claude-rust fmt, tests (140 of 141), clippy and release build at 6daaa21](runs/2026-11-24_053600Z_claude-rust_6daaa21/RUN.md) |
| 2026-11-24 05:36:00 | claude-electron | `6daaa21` | pass | [Windows: Electron type check, unit tests (129 of 133, 4 skipped) and build at 6daaa21, with real junctions](runs/2026-11-24_053600Z_claude-electron_6daaa21/RUN.md) |
| 2026-11-24 05:34:02 | claude-rust | `6daaa21` | pass | [claude-rust parity (12) and app (11) tests at 6daaa21](runs/2026-11-24_053402Z_claude-rust_6daaa21/RUN.md) |
| 2026-11-24 05:33:59 | claude-rust | `6daaa21` | pass | [claude-rust core unit tests (134) with the Windows engine state rule (Linux)](runs/2026-11-24_053359Z_claude-rust_6daaa21/RUN.md) |
| 2026-11-24 05:33:58 | claude-rust | `6daaa21` | pass | [rustfmt and clippy at 6daaa21 (Linux)](runs/2026-11-24_053358Z_claude-rust_6daaa21/RUN.md) |
| 2026-11-24 05:33:57 | claude-electron | `6daaa21` | pass | [Electron type check at 6daaa21](runs/2026-11-24_053357Z_claude-electron_6daaa21/RUN.md) |
| 2026-11-24 05:33:52 | claude-electron | `6daaa21` | pass | [Electron unit tests (133) with the Windows engine state rule](runs/2026-11-24_053352Z_claude-electron_6daaa21/RUN.md) |
| 2026-11-24 05:16:00 | history-test | `0974e6a` | pass | [Windows: fixtures line endings, fixtures check and archive verify at 0974e6a](runs/2026-11-24_051600Z_history-test_0974e6a/RUN.md) |
| 2026-11-24 05:16:00 | claude-ui | `0974e6a` | pass | [Windows: shared UI npm ci, unit tests, build and contrast at 0974e6a](runs/2026-11-24_051600Z_claude-ui_0974e6a/RUN.md) |
| 2026-11-24 05:16:00 | claude-rust | `0974e6a` | fail | [Windows: claude-rust fmt, tests, clippy and release build at 0974e6a (2 tests and clippy failed)](runs/2026-11-24_051600Z_claude-rust_0974e6a/RUN.md) |
| 2026-11-24 05:16:00 | claude-electron | `0974e6a` | fail | [Windows: Electron type check, unit tests and build at 0974e6a (127 of 132, 1 failed)](runs/2026-11-24_051600Z_claude-electron_0974e6a/RUN.md) |
| 2026-11-24 04:22:18 | history-test | `26d85e6` | pass | [Test archive integrity and append-only check at the PR 4c records commit 26d85e6](runs/2026-11-24_042218Z_history-test_26d85e6/RUN.md) |
| 2026-11-24 04:22:05 | security-scan | `26d85e6` | pass | [The secret-scan ignore list hides only the reviewed finding, at the PR 4c records commit 26d85e6](runs/2026-11-24_042205Z_security-scan_26d85e6/RUN.md) |
| 2026-11-24 04:21:59 | security-scan | `26d85e6` | pass | [gitleaks over the branch's commits at the PR 4c records commit 26d85e6](runs/2026-11-24_042159Z_security-scan_26d85e6/RUN.md) |
| 2026-11-24 04:21:54 | security-scan | `26d85e6` | pass | [Dependency advisories at the PR 4c records commit 26d85e6: desktop lockfiles and the gateway's packages](runs/2026-11-24_042154Z_security-scan_26d85e6-2/RUN.md) |
| 2026-11-24 04:21:54 | security-scan | `26d85e6` | pass | [Hidden and bidirectional characters at the PR 4c records commit 26d85e6, with controls](runs/2026-11-24_042154Z_security-scan_26d85e6/RUN.md) |
| 2026-11-24 04:19:50 | claude-rust | `2257ac1` | pass | [Tauri end-to-end test at the PR 4c commit, release build, run 2 of 2 (30 checks)](runs/2026-11-24_041950Z_claude-rust_2257ac1/RUN.md) |
| 2026-11-24 04:19:27 | claude-rust | `2257ac1` | pass | [Tauri end-to-end test at the PR 4c commit, release build, run 1 of 2 (30 checks)](runs/2026-11-24_041927Z_claude-rust_2257ac1/RUN.md) |
| 2026-11-24 04:16:42 | claude-rust | `2257ac1` | pass | [claude-rust release build (Linux) at the PR 4c commit](runs/2026-11-24_041642Z_claude-rust_2257ac1/RUN.md) |
| 2026-11-24 04:16:40 | claude-rust | `2257ac1` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-24_041640Z_claude-rust_2257ac1/RUN.md) |
| 2026-11-24 04:16:39 | claude-rust | `2257ac1` | pass | [Parity fixtures are up to date with the TypeScript rules](runs/2026-11-24_041639Z_claude-rust_2257ac1-2/RUN.md) |
| 2026-11-24 04:16:39 | claude-rust | `2257ac1` | pass | [claude-rust parity tests against the TypeScript rules (12 tests) with the dialog layout](runs/2026-11-24_041639Z_claude-rust_2257ac1/RUN.md) |
| 2026-11-24 04:16:35 | claude-rust | `2257ac1` | pass | [claude-rust core crate unit tests (134 tests) with paged confirmations and the approvals inbox](runs/2026-11-24_041635Z_claude-rust_2257ac1/RUN.md) |
| 2026-11-24 04:16:34 | claude-rust | `2257ac1` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-24_041634Z_claude-rust_2257ac1-2/RUN.md) |
| 2026-11-24 04:16:34 | claude-rust | `2257ac1` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-24_041634Z_claude-rust_2257ac1/RUN.md) |
| 2026-11-24 04:16:25 | claude-electron | `2257ac1` | pass | [Electron smoke test at the PR 4c commit (23 checks)](runs/2026-11-24_041625Z_claude-electron_2257ac1-2/RUN.md) |
| 2026-11-24 04:16:25 | claude-electron | `2257ac1` | pass | [Electron shell build at the PR 4c commit](runs/2026-11-24_041625Z_claude-electron_2257ac1/RUN.md) |
| 2026-11-24 04:16:20 | claude-electron | `2257ac1` | pass | [Electron main-process unit tests (132 tests) with paged confirmations and the approvals inbox](runs/2026-11-24_041620Z_claude-electron_2257ac1/RUN.md) |
| 2026-11-24 04:16:19 | claude-electron | `2257ac1` | pass | [Electron shell type check at the PR 4c commit](runs/2026-11-24_041619Z_claude-electron_2257ac1/RUN.md) |
| 2026-11-24 04:15:24 | claude-ui | `2257ac1` | pass | [Shared UI smoke test in Chromium with the approvals inbox and left-running offer, light and dark (167 checks, axe-core)](runs/2026-11-24_041524Z_claude-ui_2257ac1-2/RUN.md) |
| 2026-11-24 04:15:24 | claude-ui | `2257ac1` | pass | [Colour contrast of the light and dark theme tokens (WCAG 2.2 AA)](runs/2026-11-24_041524Z_claude-ui_2257ac1/RUN.md) |
| 2026-11-24 04:15:23 | claude-ui | `2257ac1` | pass | [Shared UI type check and production build at the PR 4c commit](runs/2026-11-24_041523Z_claude-ui_2257ac1/RUN.md) |
| 2026-11-24 04:15:21 | claude-ui | `2257ac1` | pass | [Shared UI unit tests (122) with the confirmation page layout](runs/2026-11-24_041521Z_claude-ui_2257ac1/RUN.md) |
| 2026-11-24 04:10:30 | claude-ui | `7e0b559` | pass | [UI smoke test after the allow-button check fix, development run on uncommitted code (167 of 167)](runs/2026-11-24_041030Z_claude-ui_7e0b559/RUN.md) |
| 2026-11-24 04:09:00 | claude-ui | `7e0b559` | fail | [UI smoke test with the new inbox flow, first development run on uncommitted code (165 of 167)](runs/2026-11-24_040900Z_claude-ui_7e0b559/RUN.md) |
| 2026-11-24 04:05:00 | claude-rust | `7e0b559` | invalid | [Other PR 4c development runs whose output was not kept](runs/2026-11-24_040500Z_claude-rust_7e0b559/RUN.md) |
| 2026-11-24 03:51:56 | history-test | `61d05b2` | pass | [Test archive integrity and append-only check at the records commit of the first-run setup (after the review fixes)](runs/2026-11-24_035156Z_history-test_61d05b2/RUN.md) |
| 2026-11-24 03:51:43 | security-scan | `61d05b2` | pass | [The secret-scan ignore list hides only the reviewed finding, at the records commit of the first-run setup (after the rev](runs/2026-11-24_035143Z_security-scan_61d05b2/RUN.md) |
| 2026-11-24 03:51:37 | security-scan | `61d05b2` | pass | [gitleaks over the branch's commits at the records commit of the first-run setup (after the review fixes)](runs/2026-11-24_035137Z_security-scan_61d05b2/RUN.md) |
| 2026-11-24 03:51:36 | security-scan | `61d05b2` | pass | [Hidden and bidirectional characters at the records commit of the first-run setup (after the review fixes), with controls](runs/2026-11-24_035136Z_security-scan_61d05b2/RUN.md) |
| 2026-11-24 03:46:54 | claude-rust | `582c3d0` | pass | [claude-rust core unit tests 40 times in a row, to show the two racing tests are fixed](runs/2026-11-24_034654Z_claude-rust_582c3d0/RUN.md) |
| 2026-11-24 03:46:33 | claude-rust | `582c3d0` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-24_034633Z_claude-rust_582c3d0/RUN.md) |
| 2026-11-24 03:46:31 | claude-rust | `582c3d0` | pass | [claude-rust parity tests against the TypeScript rules (12 tests)](runs/2026-11-24_034631Z_claude-rust_582c3d0/RUN.md) |
| 2026-11-24 03:46:27 | claude-rust | `582c3d0` | pass | [claude-rust core crate unit tests (130 tests) after the fix of two racing tests, run 3 of 3](runs/2026-11-24_034627Z_claude-rust_582c3d0/RUN.md) |
| 2026-11-24 03:46:24 | claude-rust | `582c3d0` | pass | [claude-rust core crate unit tests (130 tests) after the fix of two racing tests, run 2 of 3](runs/2026-11-24_034624Z_claude-rust_582c3d0/RUN.md) |
| 2026-11-24 03:46:20 | claude-rust | `582c3d0` | pass | [claude-rust core crate unit tests (130 tests) after the fix of two racing tests, run 1 of 3](runs/2026-11-24_034620Z_claude-rust_582c3d0-2/RUN.md) |
| 2026-11-24 03:46:20 | claude-rust | `582c3d0` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-24_034620Z_claude-rust_582c3d0/RUN.md) |
| 2026-11-24 03:46:19 | claude-rust | `582c3d0` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-24_034619Z_claude-rust_582c3d0/RUN.md) |
| 2026-11-24 03:42:35 | claude-rust | `14fc234` | pass | [Rust core unit tests 40 times with both race fixes: development run on uncommitted code](runs/2026-11-24_034235Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:41:32 | claude-rust | `14fc234` | fail | [Rust suites with the first fix of the racing test, 10 core runs: development run, 1 failed](runs/2026-11-24_034132Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:39:58 | claude-rust | `14fc234` | pass | [Tauri end-to-end test with the new port choice, release build, run 2 of 2 (30 checks)](runs/2026-11-24_033958Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:39:35 | claude-rust | `14fc234` | pass | [Tauri end-to-end test with the new port choice, release build, run 1 of 2 (30 checks)](runs/2026-11-24_033935Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:37:04 | claude-rust | `14fc234` | pass | [claude-rust release build (Linux) at the review-fix commit](runs/2026-11-24_033704Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:37:02 | claude-rust | `14fc234` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-24_033702Z_claude-rust_14fc234-2/RUN.md) |
| 2026-11-24 03:37:02 | claude-rust | `14fc234` | pass | [Parity fixtures are up to date with the TypeScript rules](runs/2026-11-24_033702Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:37:01 | claude-rust | `14fc234` | pass | [claude-rust parity tests against the TypeScript rules (12 tests) with the program path limit](runs/2026-11-24_033701Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:37:00 | claude-rust | `14fc234` | fail | [claude-rust core crate unit tests (130 tests) with the folder walk for the engine state file](runs/2026-11-24_033700Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:36:59 | claude-rust | `14fc234` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-24_033659Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:36:58 | claude-rust | `14fc234` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-24_033658Z_claude-rust_14fc234/RUN.md) |
| 2026-11-24 03:36:50 | claude-electron | `14fc234` | pass | [Electron smoke test with the new port choice (23 checks)](runs/2026-11-24_033650Z_claude-electron_14fc234-2/RUN.md) |
| 2026-11-24 03:36:50 | claude-electron | `14fc234` | pass | [Electron shell build at the review-fix commit](runs/2026-11-24_033650Z_claude-electron_14fc234/RUN.md) |
| 2026-11-24 03:36:44 | claude-electron | `14fc234` | pass | [Electron main-process unit tests (126 tests) with the folder walk for the engine state file](runs/2026-11-24_033644Z_claude-electron_14fc234-2/RUN.md) |
| 2026-11-24 03:36:44 | claude-electron | `14fc234` | pass | [Electron shell type check at the review-fix commit](runs/2026-11-24_033644Z_claude-electron_14fc234/RUN.md) |
| 2026-11-24 03:35:52 | claude-ui | `14fc234` | pass | [Shared UI smoke test in Chromium with the setup wizard, light and dark (149 checks, axe-core)](runs/2026-11-24_033552Z_claude-ui_14fc234-2/RUN.md) |
| 2026-11-24 03:35:52 | claude-ui | `14fc234` | pass | [Colour contrast of the light and dark theme tokens (WCAG 2.2 AA)](runs/2026-11-24_033552Z_claude-ui_14fc234/RUN.md) |
| 2026-11-24 03:35:51 | claude-ui | `14fc234` | pass | [Shared UI type check and production build at the review-fix commit](runs/2026-11-24_033551Z_claude-ui_14fc234/RUN.md) |
| 2026-11-24 03:35:48 | claude-ui | `14fc234` | pass | [Shared UI unit tests (118) with the 200-character program path limit](runs/2026-11-24_033548Z_claude-ui_14fc234/RUN.md) |
| 2026-11-24 03:28:46 | claude-rust | `7ceaacf` | pass | [Builds and the three end-to-end tests on the review fixes: development run on uncommitted code](runs/2026-11-24_032846Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-24 03:26:03 | claude-rust | `7ceaacf` | pass | [Quick suites of all three folders on the review fixes: development run on uncommitted code](runs/2026-11-24_032603Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-24 03:21:30 | claude-rust | `7ceaacf` | pass | [Rust core and parity tests after the folder walk: early development run on uncommitted code](runs/2026-11-24_032130Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-24 03:05:00 | claude-rust | `7ceaacf` | invalid | [Development runs of the review fixes whose output was not kept (invalid as evidence)](runs/2026-11-24_030500Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-23 23:22:44 | history-test | `7ceaacf` | pass | [Test archive integrity and append-only check at the first-run setup commit](runs/2026-11-23_232244Z_history-test_7ceaacf/RUN.md) |
| 2026-11-23 23:22:31 | security-scan | `7ceaacf` | pass | [The secret-scan ignore list hides only the reviewed finding, at the first-run setup commit](runs/2026-11-23_232231Z_security-scan_7ceaacf/RUN.md) |
| 2026-11-23 23:22:26 | security-scan | `7ceaacf` | pass | [gitleaks over the branch's commits at the first-run setup commit](runs/2026-11-23_232226Z_security-scan_7ceaacf/RUN.md) |
| 2026-11-23 23:22:25 | security-scan | `7ceaacf` | pass | [Dependency advisories at the first-run setup commit: desktop lockfiles and the gateway's packages](runs/2026-11-23_232225Z_security-scan_7ceaacf/RUN.md) |
| 2026-11-23 23:22:24 | security-scan | `7ceaacf` | pass | [Hidden and bidirectional characters at the first-run setup commit, with controls](runs/2026-11-23_232224Z_security-scan_7ceaacf/RUN.md) |
| 2026-11-23 23:15:24 | claude-rust | `7ceaacf` | fail | [Tauri end-to-end test of the real window with a fresh install, release build (30 checks)](runs/2026-11-23_231524Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-23 23:12:18 | claude-rust | `7ceaacf` | pass | [claude-rust release build (Linux) with the setup wizard](runs/2026-11-23_231218Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-23 23:12:15 | claude-rust | `7ceaacf` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-23_231215Z_claude-rust_7ceaacf-2/RUN.md) |
| 2026-11-23 23:12:15 | claude-rust | `7ceaacf` | pass | [Parity fixtures are up to date with the TypeScript rules](runs/2026-11-23_231215Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-23 23:12:14 | claude-rust | `7ceaacf` | pass | [claude-rust parity tests against the TypeScript rules (12 tests)](runs/2026-11-23_231214Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-23 23:12:11 | claude-rust | `7ceaacf` | pass | [claude-rust core crate unit tests (129 tests) with the setup host](runs/2026-11-23_231211Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-23 23:12:07 | claude-rust | `7ceaacf` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-23_231207Z_claude-rust_7ceaacf-2/RUN.md) |
| 2026-11-23 23:12:07 | claude-rust | `7ceaacf` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_231207Z_claude-rust_7ceaacf/RUN.md) |
| 2026-11-23 23:11:58 | claude-electron | `7ceaacf` | pass | [Electron smoke test with a fresh install and the bundled MCP gateway (23 checks)](runs/2026-11-23_231158Z_claude-electron_7ceaacf-2/RUN.md) |
| 2026-11-23 23:11:58 | claude-electron | `7ceaacf` | pass | [Electron shell build with the setup wizard](runs/2026-11-23_231158Z_claude-electron_7ceaacf/RUN.md) |
| 2026-11-23 23:11:53 | claude-electron | `7ceaacf` | pass | [Electron main-process unit tests (125 tests) with the setup host](runs/2026-11-23_231153Z_claude-electron_7ceaacf/RUN.md) |
| 2026-11-23 23:11:52 | claude-electron | `7ceaacf` | pass | [Electron shell type check with the setup host](runs/2026-11-23_231152Z_claude-electron_7ceaacf/RUN.md) |
| 2026-11-23 23:10:58 | claude-ui | `7ceaacf` | pass | [Shared UI smoke test in Chromium with the setup wizard, light and dark (149 checks, axe-core)](runs/2026-11-23_231058Z_claude-ui_7ceaacf/RUN.md) |
| 2026-11-23 23:10:57 | claude-ui | `7ceaacf` | pass | [Colour contrast of the light and dark theme tokens (WCAG 2.2 AA)](runs/2026-11-23_231057Z_claude-ui_7ceaacf/RUN.md) |
| 2026-11-23 23:10:56 | claude-ui | `7ceaacf` | pass | [Shared UI type check and production build with the setup wizard](runs/2026-11-23_231056Z_claude-ui_7ceaacf/RUN.md) |
| 2026-11-23 23:10:53 | claude-ui | `7ceaacf` | pass | [Shared UI unit tests (117) with the setup wizard and import rules](runs/2026-11-23_231053Z_claude-ui_7ceaacf/RUN.md) |
| 2026-11-23 22:56:54 | claude-rust | `9e3fbe2` | pass | [Tauri end-to-end test with a fresh install: development rerun on uncommitted code (30 of 30)](runs/2026-11-23_225654Z_claude-rust_9e3fbe2/RUN.md) |
| 2026-11-23 22:55:20 | claude-rust | `9e3fbe2` | fail | [Tauri end-to-end test with a fresh install: development run on uncommitted code (29 of 30)](runs/2026-11-23_225520Z_claude-rust_9e3fbe2/RUN.md) |
| 2026-11-23 22:50:03 | claude-electron | `9e3fbe2` | pass | [Electron smoke test with a fresh install: development run on uncommitted code (23 of 23)](runs/2026-11-23_225003Z_claude-electron_9e3fbe2/RUN.md) |
| 2026-11-23 22:46:08 | claude-ui | `9e3fbe2` | pass | [Shared UI smoke test with the setup wizard: development rerun on uncommitted code (149 of 149)](runs/2026-11-23_224608Z_claude-ui_9e3fbe2/RUN.md) |
| 2026-11-23 22:44:06 | claude-ui | `9e3fbe2` | fail | [Shared UI smoke test with the setup wizard: development run on uncommitted code (10 axe failures)](runs/2026-11-23_224406Z_claude-ui_9e3fbe2/RUN.md) |
| 2026-11-23 22:21:25 | claude-electron | `9e3fbe2` | pass | [Electron unit tests repeated 5 times after the pids.json fix: development runs on uncommitted code](runs/2026-11-23_222125Z_claude-electron_9e3fbe2/RUN.md) |
| 2026-11-23 22:14:16 | claude-electron | `9e3fbe2` | fail | [Electron unit tests repeated 7 times: development runs on uncommitted code (1 run failed)](runs/2026-11-23_221416Z_claude-electron_9e3fbe2/RUN.md) |
| 2026-11-23 21:04:05 | claude-desktop | `9e3fbe2` | invalid | [Other PR 4b development runs on uncommitted code whose output was not kept (not evidence)](runs/2026-11-23_210405Z_claude-desktop_9e3fbe2/RUN.md) |
| 2026-11-23 21:03:21 | history-test | `c03ea9b` | pass | [Test archive integrity and append-only check before the push](runs/2026-11-23_210321Z_history-test_c03ea9b/RUN.md) |
| 2026-11-23 21:03:11 | security-scan | `c03ea9b` | pass | [The secret-scan ignore list hides only the reviewed finding, in the branch's commits](runs/2026-11-23_210311Z_security-scan_c03ea9b/RUN.md) |
| 2026-11-23 21:03:07 | security-scan | `c03ea9b` | pass | [gitleaks over the branch's commits, with the three gateway commits](runs/2026-11-23_210307Z_security-scan_c03ea9b/RUN.md) |
| 2026-11-23 21:03:06 | security-scan | `c03ea9b` | pass | [Hidden and bidirectional characters at the records commit, with controls](runs/2026-11-23_210306Z_security-scan_c03ea9b/RUN.md) |
| 2026-11-23 20:59:20 | history-test | `ec6d3e1` | pass | [Test archive integrity and append-only check before the push](runs/2026-11-23_205920Z_history-test_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:08 | security-scan | `ec6d3e1` | pass | [The secret-scan ignore list hides only the reviewed finding, in the branch's commits](runs/2026-11-23_205908Z_security-scan_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:03 | security-scan | `ec6d3e1` | pass | [gitleaks over the branch's commits, with the two gateway commits](runs/2026-11-23_205903Z_security-scan_ec6d3e1-2/RUN.md) |
| 2026-11-23 20:59:03 | security-scan | `ec6d3e1` | pass | [Hidden and bidirectional characters at the hardening commit, with controls](runs/2026-11-23_205903Z_security-scan_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:02 | claude-electron | `ec6d3e1` | pass | [Electron shell build at the hardening commit (same bytes as the build the smoke test ran)](runs/2026-11-23_205902Z_claude-electron_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:00 | claude-electron | `ec6d3e1` | pass | [Electron main-process unit tests (104 tests)](runs/2026-11-23_205900Z_claude-electron_ec6d3e1/RUN.md) |
| 2026-11-23 20:58:59 | claude-electron | `ec6d3e1` | pass | [Electron shell type check at the hardening commit](runs/2026-11-23_205859Z_claude-electron_ec6d3e1/RUN.md) |
| 2026-11-23 20:58:47 | gateway-bundle | `ec6d3e1` | pass | [Gateway bundle script tests (9 tests)](runs/2026-11-23_205847Z_gateway-bundle_ec6d3e1/RUN.md) |
| 2026-11-23 20:53:02 | security-scan | `1a29e77` | pass | [Newest releases and deprecation notices of the 18 packages bundled into the MCP gateway](runs/2026-11-23_205302Z_security-scan_1a29e77/RUN.md) |
| 2026-11-23 20:52:20 | security-scan | `1a29e77` | invalid | [First attempt at the registry lookup of the bundled packages: the check script crashed (kept as invalid)](runs/2026-11-23_205220Z_security-scan_1a29e77/RUN.md) |
| 2026-11-23 20:51:38 | claude-electron | `1a29e77` | pass | [Electron build script refusal tests (development run before the commit)](runs/2026-11-23_205138Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:51:20 | gateway-bundle | `1a29e77` | pass | [Gateway bundle script tests (development run before the commit)](runs/2026-11-23_205120Z_gateway-bundle_1a29e77/RUN.md) |
| 2026-11-23 20:48:01 | claude-electron | `1a29e77` | pass | [Electron smoke test with the bundled MCP gateway (20 checks)](runs/2026-11-23_204801Z_claude-electron_1a29e77-2/RUN.md) |
| 2026-11-23 20:48:01 | claude-electron | `1a29e77` | pass | [Electron shell build with the MCP gateway bundle in build/gateway](runs/2026-11-23_204801Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:47:59 | claude-electron | `1a29e77` | pass | [Electron main-process unit tests (102 tests)](runs/2026-11-23_204759Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:47:58 | claude-electron | `1a29e77` | pass | [Electron shell type check with the gateway changes](runs/2026-11-23_204758Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:47:38 | claude-rust | `1a29e77` | pass | [Tauri end-to-end test of the real window with the bundled MCP gateway, release build (27 checks)](runs/2026-11-23_204738Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:17 | claude-rust | `1a29e77` | pass | [claude-rust release build (Linux)](runs/2026-11-23_204417Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:09 | claude-rust | `1a29e77` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-23_204409Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:04 | claude-rust | `1a29e77` | pass | [claude-rust parity tests against the TypeScript rules (10 tests)](runs/2026-11-23_204404Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:03 | claude-rust | `1a29e77` | pass | [claude-rust core crate unit tests (101 tests)](runs/2026-11-23_204403Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:00 | claude-rust | `1a29e77` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-23_204400Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:43:59 | claude-rust | `1a29e77` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_204359Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:43:58 | security-scan | `1a29e77` | pass | [Dependency advisories: the 18 packages bundled into the MCP gateway and the desktop lockfiles](runs/2026-11-23_204358Z_security-scan_1a29e77/RUN.md) |
| 2026-11-23 20:43:57 | claude-rust | `1a29e77` | pass | [MCP gateway bundle build (18 locked packages) beside the claude-rust release binary](runs/2026-11-23_204357Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:40:54 | claude-electron | `a3e23c3` | pass | [Electron supervisor tests after the utility-process exit fix (development run before the commit)](runs/2026-11-23_204054Z_claude-electron_a3e23c3/RUN.md) |
| 2026-11-23 20:32:56 | claude-electron | `a3e23c3` | pass | [Electron smoke test with the bundled MCP gateway, after the PID fix (development run before the commit)](runs/2026-11-23_203256Z_claude-electron_a3e23c3/RUN.md) |
| 2026-11-23 20:31:00 | claude-electron | `a3e23c3` | fail | [Electron smoke test with the bundled MCP gateway (development run before the commit)](runs/2026-11-23_203100Z_claude-electron_a3e23c3/RUN.md) |
| 2026-11-23 20:18:07 | history-test | `f28c843` | pass | [Test archive check after the last note, before the push](runs/2026-11-23_201807Z_history-test_f28c843/RUN.md) |
| 2026-11-23 20:17:40 | history-test | `f28c843` | pass | [Test archive integrity and append-only check before the push](runs/2026-11-23_201740Z_history-test_f28c843/RUN.md) |
| 2026-11-23 20:17:35 | security-scan | `f28c843` | pass | [gitleaks over the branch's commits after the doc fixes](runs/2026-11-23_201735Z_security-scan_f28c843-2/RUN.md) |
| 2026-11-23 20:17:35 | security-scan | `f28c843` | pass | [Hidden and bidirectional characters after the doc fixes, with controls](runs/2026-11-23_201735Z_security-scan_f28c843/RUN.md) |
| 2026-11-23 20:16:36 | history-test | `0a5d877` | pass | [Test archive integrity and append-only check before the commit](runs/2026-11-23_201636Z_history-test_0a5d877/RUN.md) |
| 2026-11-23 20:12:31 | security-scan | `0a5d877` | pass | [gitleaks over the branch's commits with and without the ignore list: only the reviewed finding?](runs/2026-11-23_201231Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:08:18 | security-scan | `0a5d877` | pass | [Hidden and bidirectional characters, fixed scanner with controls, four archived scanner copies known](runs/2026-11-23_200818Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:01:52 | security-scan | `0a5d877` | pass | [gitleaks over the parity folder without the ignore list: only the reviewed finding?](runs/2026-11-23_200152Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:01:51 | security-scan | `0a5d877` | pass | [gitleaks over the parity folder with the ignore list](runs/2026-11-23_200151Z_security-scan_0a5d877-2/RUN.md) |
| 2026-11-23 20:01:51 | security-scan | `0a5d877` | fail | [Hidden and bidirectional characters, with the two archived scanner copies as known files](runs/2026-11-23_200151Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:23 | history-test | `0a5d877` | pass | [Test archive integrity check with gitleaks](runs/2026-11-23_200023Z_history-test_0a5d877/RUN.md) |
| 2026-11-23 20:00:22 | security-scan | `0a5d877` | fail | [Hidden and bidirectional characters in the desktop apps, docs, scripts and archive](runs/2026-11-23_200022Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:18 | security-scan | `0a5d877` | fail | [gitleaks without the ignore list: only the reviewed finding?](runs/2026-11-23_200018Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:14 | security-scan | `0a5d877` | pass | [gitleaks over the branch's commits](runs/2026-11-23_200014Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:13 | security-scan | `0a5d877` | pass | [osv-scanner over the three desktop lockfiles: only the accepted Rust advisories?](runs/2026-11-23_200013Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:00 | gateway-bundle | `1a29e77` | invalid | [Development checks of the MCP gateway bundle work that were not archived when they ran](runs/2026-11-23_200000Z_gateway-bundle_1a29e77/RUN.md) |
| 2026-11-23 19:32:43 | claude-rust | `6845144` | pass | [Tauri end-to-end test of the real window, release build (26 checks)](runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:30:03 | history-test | `6845144` | pass | [Test archive integrity check on a Windows checkout (34 runs)](runs/2026-11-23_193003Z_history-test_6845144/RUN.md) |
| 2026-11-23 19:30:03 | claude-ui | `6845144` | pass | [claude-ui install and build on Windows (needed by the claude-rust build)](runs/2026-11-23_193003Z_claude-ui_6845144/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [Parity fixtures keep LF and are up to date on a Windows checkout](runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [claude-rust release build (Windows)](runs/2026-11-23_193003Z_claude-rust_6845144-4/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [clippy with warnings as errors on the claude-rust workspace on Windows](runs/2026-11-23_193003Z_claude-rust_6845144-3/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [claude-rust workspace tests on Windows (112 tests)](runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [rustfmt check of the claude-rust workspace on Windows](runs/2026-11-23_193003Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:41 | claude-rust | `6845144` | pass | [claude-rust release build (Linux)](runs/2026-11-23_192941Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:23 | claude-rust | `6845144` | pass | [Tauri end-to-end test of the real window, debug build (26 checks)](runs/2026-11-23_192923Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:15 | claude-rust | `6845144` | pass | [claude-rust debug build (Linux)](runs/2026-11-23_192915Z_claude-rust_6845144-2/RUN.md) |
| 2026-11-23 19:29:15 | claude-rust | `6845144` | pass | [Parity fixtures are up to date with the TypeScript generator](runs/2026-11-23_192915Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:14 | claude-rust | `6845144` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_192914Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:13 | claude-rust | `6845144` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-23_192913Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:11 | claude-rust | `6845144` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-23_192911Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:10 | claude-rust | `6845144` | pass | [claude-rust parity tests against the TypeScript rules (10 tests)](runs/2026-11-23_192910Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:09 | claude-rust | `6845144` | pass | [claude-rust core crate unit tests (99 tests)](runs/2026-11-23_192909Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:22:39 | security-scan | `4eeb097` | pass | [No hidden or reordering characters in claude-rust](runs/2026-11-23_192239Z_security-scan_4eeb097/RUN.md) |
| 2026-11-23 19:22:35 | security-scan | `4eeb097` | pass | [gitleaks over the branch's commits](runs/2026-11-23_192235Z_security-scan_4eeb097/RUN.md) |
| 2026-11-23 19:22:34 | security-scan | `4eeb097` | partial | [osv-scanner on claude-rust/Cargo.lock](runs/2026-11-23_192234Z_security-scan_4eeb097/RUN.md) |
| 2026-11-23 19:20:33 | claude-rust | `4eeb097` | fail | [Tauri end-to-end test of the real window, release build (26 checks)](runs/2026-11-23_192033Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:15:23 | claude-rust | `4eeb097` | pass | [claude-rust release build (Linux)](runs/2026-11-23_191523Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:23 | claude-rust | `4eeb097` | fail | [Tauri end-to-end test of the real window, debug build (26 checks)](runs/2026-11-23_191323Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:13 | claude-rust | `4eeb097` | pass | [claude-rust debug build (Linux)](runs/2026-11-23_191313Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:11 | claude-rust | `4eeb097` | pass | [App icons match their SVG source](runs/2026-11-23_191311Z_claude-rust_4eeb097-2/RUN.md) |
| 2026-11-23 19:13:11 | claude-rust | `4eeb097` | pass | [Parity fixtures are up to date with the TypeScript generator](runs/2026-11-23_191311Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:10 | claude-rust | `4eeb097` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_191310Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:07 | claude-rust | `4eeb097` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-23_191307Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:12:57 | claude-rust | `4eeb097` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-23_191257Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:12:56 | claude-rust | `4eeb097` | pass | [claude-rust parity tests against the TypeScript rules (10 tests)](runs/2026-11-23_191256Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:12:55 | claude-rust | `4eeb097` | pass | [claude-rust core crate unit tests (98 tests)](runs/2026-11-23_191255Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:06:17 | claude-ui | `4eeb097` | pass | [claude-ui install, build and unit tests on Windows (88 tests)](runs/2026-11-23_190617Z_claude-ui_4eeb097/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [Parity fixtures are up to date with the TypeScript generator, on a Windows checkout](runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | pass | [claude-rust release build (Windows)](runs/2026-11-23_190617Z_claude-rust_4eeb097-5/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [clippy with warnings as errors on the claude-rust workspace on Windows](runs/2026-11-23_190617Z_claude-rust_4eeb097-4/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [claude-rust workspace tests on Windows, all test binaries (110 of 111)](runs/2026-11-23_190617Z_claude-rust_4eeb097-3/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [claude-rust workspace tests on Windows (stopped at the first failing test binary)](runs/2026-11-23_190617Z_claude-rust_4eeb097-2/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | pass | [rustfmt check of the claude-rust workspace on Windows](runs/2026-11-23_190617Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:06:17 | claude-electron | `4eeb097` | pass | [claude-electron install, build and unit tests on Windows (96 passed, 4 skipped)](runs/2026-11-23_190617Z_claude-electron_4eeb097/RUN.md) |
| 2026-11-23 17:29:29 | claude-rust | `e5b8dde` | pass | [Parity fixtures are up to date with the TypeScript generator](runs/2026-11-23_172929Z_claude-rust_e5b8dde-2/RUN.md) |
| 2026-11-23 17:29:29 | claude-rust | `e5b8dde` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_172929Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:29:24 | claude-rust | `e5b8dde` | pass | [clippy with warnings as errors on the claude-rust core crate](runs/2026-11-23_172924Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:29:16 | claude-rust | `e5b8dde` | pass | [claude-rust parity tests against the TypeScript rules (10 tests, 2,000+ cases)](runs/2026-11-23_172916Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:29:06 | history-test | `e5b8dde` | pass | [Recorder self-tests with cargo test counting (20 tests)](runs/2026-11-23_172906Z_history-test_e5b8dde/RUN.md) |
| 2026-11-23 17:29:06 | claude-rust | `e5b8dde` | pass | [claude-rust core crate unit tests (91 tests)](runs/2026-11-23_172906Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:24:08 | claude-electron | `3e7f10c` | pass | [Electron shell type check after the Rust-port fixes](runs/2026-11-23_172408Z_claude-electron_3e7f10c/RUN.md) |
| 2026-11-23 17:24:01 | claude-electron | `3e7f10c` | pass | [Electron main-process unit tests after the fixes found by the Rust port (100 tests)](runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md) |
| 2026-11-23 15:36:39 | security-scan | `d0a5f67` | pass | [gitleaks over HistoryTest/ before committing the docs-step runs](runs/2026-11-23_153639Z_security-scan_d0a5f67/RUN.md) |
| 2026-11-23 15:35:52 | claude-electron | `7071daf` | invalid | [Development checks of the Electron shell that were not archived when they ran](runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md) |
| 2026-11-23 15:35:29 | security-scan | `d0a5f67` | pass | [gitleaks over the branch commits (origin/main..HEAD) after the docs commit](runs/2026-11-23_153529Z_security-scan_d0a5f67/RUN.md) |
| 2026-11-23 15:35:20 | security-scan | `d0a5f67` | pass | [Hidden Unicode scan (bidi controls, separators, zero-width, BOM)](runs/2026-11-23_153520Z_security-scan_d0a5f67/RUN.md) |
| 2026-11-23 15:35:03 | claude-ui | `d0a5f67` | pass | [Shared UI unit tests after the proxy guide corrections](runs/2026-11-23_153503Z_claude-ui_d0a5f67/RUN.md) |
| 2026-11-23 15:34:50 | claude-electron | `d0a5f67` | pass | [Electron unit tests after the docs change (escaped bidi test)](runs/2026-11-23_153450Z_claude-electron_d0a5f67/RUN.md) |
| 2026-11-23 15:15:17 | security-scan | `e5cadeb` | pass | [gitleaks over HistoryTest/ before committing the Electron runs](runs/2026-11-23_151517Z_security-scan_e5cadeb/RUN.md) |
| 2026-11-23 15:15:16 | security-scan | `e5cadeb` | pass | [gitleaks over the branch commits (origin/main..HEAD)](runs/2026-11-23_151516Z_security-scan_e5cadeb/RUN.md) |
| 2026-11-23 15:15:02 | security-scan | `e5cadeb` | pass | [osv-scanner of claude-electron/package-lock.json against OSV.dev](runs/2026-11-23_151502Z_security-scan_e5cadeb-2/RUN.md) |
| 2026-11-23 15:15:02 | security-scan | `e5cadeb` | pass | [npm audit of claude-electron/package-lock.json (all severities)](runs/2026-11-23_151502Z_security-scan_e5cadeb/RUN.md) |
| 2026-11-23 15:13:46 | claude-electron | `e5cadeb` | pass | [Headless Electron smoke test of the built app (19 checks)](runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) |
| 2026-11-23 15:13:45 | claude-electron | `e5cadeb` | pass | [Electron shell type check and bundle (with umask 077)](runs/2026-11-23_151345Z_claude-electron_e5cadeb/RUN.md) |
| 2026-11-23 15:07:02 | claude-electron | `7071daf` | pass | [Electron shell type check and bundle](runs/2026-11-23_150702Z_claude-electron_7071daf/RUN.md) |
| 2026-11-23 15:07:01 | claude-ui | `7071daf` | pass | [Shared UI type check and production build (for the Electron shell)](runs/2026-11-23_150701Z_claude-ui_7071daf/RUN.md) |
| 2026-11-23 15:06:59 | claude-ui | `7071daf` | pass | [Shared UI unit tests after the bridge follow-ups](runs/2026-11-23_150659Z_claude-ui_7071daf/RUN.md) |
| 2026-11-23 15:06:38 | claude-electron | `7071daf` | pass | [Electron main-process unit tests (96 tests)](runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md) |
| 2026-11-23 14:40:00 | claude-electron | `f244495` | invalid | [Manual check: Chromium spell-check dictionary download at start-up (net log)](runs/2026-11-23_144000Z_claude-electron_f244495/RUN.md) |
| 2026-11-23 13:58:03 | security-scan | `5900045` | pass | [gitleaks over HistoryTest/ before committing the shared UI runs](runs/2026-11-23_135803Z_security-scan_5900045-2/RUN.md) |
| 2026-11-23 13:58:03 | security-scan | `5900045` | pass | [gitleaks over the branch commits (origin/main..HEAD)](runs/2026-11-23_135803Z_security-scan_5900045/RUN.md) |
| 2026-11-23 13:58:02 | security-scan | `5900045` | pass | [osv-scanner of claude-ui/package-lock.json against OSV.dev](runs/2026-11-23_135802Z_security-scan_5900045/RUN.md) |
| 2026-11-23 13:58:01 | security-scan | `5900045` | pass | [npm audit of claude-ui/package-lock.json (all severities)](runs/2026-11-23_135801Z_security-scan_5900045/RUN.md) |
| 2026-11-23 13:54:10 | claude-ui | `5900045` | pass | [Shared UI smoke test in Chromium, light and dark (57 checks, axe-core WCAG 2.x A/AA)](runs/2026-11-23_135410Z_claude-ui_5900045-2/RUN.md) |
| 2026-11-23 13:54:10 | claude-ui | `5900045` | pass | [Colour contrast of the light and dark theme tokens (WCAG 2.2 AA)](runs/2026-11-23_135410Z_claude-ui_5900045/RUN.md) |
| 2026-11-23 13:54:08 | claude-ui | `5900045` | pass | [Shared UI type check and production build](runs/2026-11-23_135408Z_claude-ui_5900045/RUN.md) |
| 2026-11-23 13:54:07 | history-test | `5900045` | pass | [Recorder self-test after porting it to nexus-engine (19 tests)](runs/2026-11-23_135407Z_history-test_5900045/RUN.md) |
| 2026-11-23 13:54:07 | claude-ui | `5900045` | pass | [Shared UI unit tests (86): validator, routes, approvals, audit chain, links, Markdown, launch plans, bridges](runs/2026-11-23_135407Z_claude-ui_5900045/RUN.md) |
| 2026-11-21 05:06:58 | bench-windows-bundle | `0000000` | partial | [Windows validation follow-up bundle: CPU native chat speed and disk use (backfilled from the 2026-11-21 report)](runs/2026-11-21_050658Z_bench-windows-bundle_0000000/RUN.md) |
| 2026-11-20 12:00:00 | bench-windows-bundle | `0000000` | partial | [Windows validation bundles: CPU native chat speed of four models (backfilled from the 2026-11-20 reports)](runs/2026-11-20_120000Z_bench-windows-bundle_0000000/RUN.md) |
<!-- index:end -->
