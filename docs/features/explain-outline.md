# `nexus explain`: where to look first in a large diff (NTI-108)

Plan row `NTI-108` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), built from the
`NTI-53` study ([write-up](../research/nti53-explain-layer-study.md)). Status 2026-12-13: library and terminal command
built and the held-out mutation gate met (95.7%); the Develop card "Explain the changes" built (links from each
row to its code and to the test that names it); "prove the marks" (`nexus explain --prove` and the card's **Prove
the marks** button, section 2.1) built: held-out NTI-74 commit checked + reached 29 of 29 caught. After the
owner's review (`NTI-PC-53`): the change itself and plain-English summaries (`NTI-135`, section 2.2).

## 1. Overview

Agents now write diffs of 1,000+ lines in one go. A reviewer needs to know which parts a test really exercises,
which parts are only explained, and which parts nobody explained. `nexus explain` prints an **explain outline**: every
changed code symbol (function, method, type ...) with one mark, files ordered so that code comes after the code it
uses (callees first), so the outline reads top to bottom.

| Mark | Meaning | What to do |
|---|---|---|
| `checked` | a test names it (a test changed in the diff, or one already in the same crate's `tests/`) | read the named test |
| `reached` | no test names it, but a `checked` changed symbol uses it, directly or through others | tests run it indirectly |
| `assumed` | no test reaches it, but it is explained: a doc comment on it, the commit message or changed docs name it | check the explanation against the code |
| `unexplained` | neither | **review these first** |

In the study, `checked` was caught by tests 18 of 18 times in a mutation check and `reached` 8 of 8 on the held-out
diff; the "look here first" list of the NTI-84 commit shrank from 67 symbols to 19.

## 2. How it works

```mermaid
flowchart LR
  P[patch file --diff] --> L
  R[commit range BASE..HEAD] -->|config allow-list, then hardened git: diff, log, ls-tree, cat-file| L
  W[uncommitted changes] -->|config allow-list, then git diff HEAD| L
  L[nexus_codescan::explain] --> M[Markdown outline]
  L --> J[JSON outline]
```

- **Library** `crates/nexus-codescan/src/explain.rs` (`explain(diff, tree, message) -> Outline`): parses the unified
  diff (new-side changed lines), finds the innermost symbol around each changed line with the same scanners as the
  EMB-3 code graph and `nexus pack`, finds the tests (changed test symbols, and files directly in each crate's
  `tests/` at the new side), marks every changed code symbol, spreads `reached` from `checked` symbols along "uses"
  links, and orders files with a topological sort (a cycle is broken at the first path). It reads files only through
  a `Tree` (`DirTree` for a folder on disk). It is the NTI-53 prototype made deterministic (scan order instead of a
  hash map), faster (identifier sets instead of substring scans) and bounded.
- **Command** `claude-rust/core/src/explain_diff.rs` + `nexus explain` in `claude-rust/core/src/bin/nexus.rs`. Three
  sources:
  - `--diff FILE` (or `-` for standard input): a patch you made; the new side is read from `--folder`. No git.
  - `BASE..HEAD` (or `BASE`): git makes the patch (`git diff --unified=0`) and the commit messages (`git log
    --format=%B`); the new side is read from git's **objects** at HEAD (`ls-tree`, `cat-file blob`), so the outline is
    about the commits even when the working tree has other edits.
  - nothing: the uncommitted changes (`git diff HEAD`), new side read from the folder. New files git does not track
    yet are not in the outline (`git add -N FILE` adds them); the outline says so.
- The study example `crates/nexus-codescan/examples/nti53_explain_diff.rs` now wraps the library (same flags, same JSON
  for the mutation script).
- **Develop card** "Explain the changes" (Develop › Work · Plan · Ideas › Plan · Todos · Goals · Roadmap, under the
  Converge card): `claude-ui/src/components/develop/DevelopExplain.tsx` sends `develop.act` action `explain`
  `{workspaceId, projectId, range}` to the shell (`develop_explain` in `claude-rust/core/src/develop_bridge.rs`), which
  runs the same `explain_diff::run` as the terminal command (no range = uncommitted changes; a range = those commits)
  and returns `{ok, explain: Outline, untrackedHint}`. The card shows the counts per mark, one table per file in
  reading order (callees first) with the mark, kind, name, line span, the tests that name it and the symbols it uses,
  and an "Only assumed and unexplained" filter. Each row has a **Code** button and one button per naming test: they
  read that file of the attached folder with `workspace.read` and show the symbol's lines (or the test's line and
  what follows), cut at 120 lines, under the row.

### 2.1 Prove the marks (opt-in mutation check)

A mark is a guess from names. "Prove the marks" checks it with the person's own tests
(`claude-rust/core/src/explain_prove.rs`):

1. Only a commit range that ends at the checked-out commit (`HEAD`), in a folder with no uncommitted edits to
   tracked files (`explain_diff::check_clean_at`: same `.git/config` allow-list, then `git rev-parse` and
   `git status --porcelain`), because the files on disk are what the tests build.
2. The test command runs once unchanged (the baseline); if it fails or times out nothing is mutated.
3. For every `checked` and `reached` Rust function or method (plus `--sample N` assumed or unexplained ones, default 5, the first
   in reading order), and only under `--prove-path` folders when given, `panic!("nexus-explain-mutant")` is put
   first in the function body; the test command runs; the file is written back byte for byte (a drop guard also
   restores it on error or panic). Result per mutant: `caught` (the tests failed), `survived`, `no-build` (the
   mutant did not compile; not counted), `timeout`, `no-body`.
4. The report counts caught / run per mark and `checked_and_reached_caught_pct`, and lists every function a mutant
   survived in: those marks should not be trusted.

`--prove-path` matters: a function the test command does not build (an example, another workspace, a crate not in
`-p`) always "survives". Limit the mutants to the code your command really runs.

In the desktop card, **Prove the marks** (under the outline, when a range was explained) sends `develop.act`
`explainProve` with the range, the test command, up to 8 folders and a sample of 0 to 20. The shell counts the runs
first (at most 60 on the desktop; larger runs go to the terminal), then shows the native dialog with the full
program and arguments, the folder, the commits, the folders and the run count, and a risk warning when
`command_risk` flags the command.

### 2.2 What changed, for people: the change itself and plain-English summaries (NTI-135)

The owner's review of the outline (`NTI-PC-53`, 2026-12-13) said the outline tells a reviewer *where* to look but
not *what* changed, and that a person usually looks at the change in git or asks for a short and a detailed
explanation. So the outline now carries both:

- **The change itself.** Next to the outline's `git diff --unified=0`, a second `git diff` with 3 lines of context
  (same hardened arguments) is split per file (`nexus_codescan::explain_view`): status (added, deleted, changed,
  binary), lines added and removed, and the hunks. `nexus explain` prints them under **The change itself** (one
  collapsible `diff` block per file; `--no-changes` leaves them out) and adds them to `--json` as `changes`. On the
  card, each file has **Show the change** (green added, red removed lines) and each changed function has a
  **Change** button showing only the hunks that touch its lines, plus whether it is *new* or *changed*.
- **Plain-English summaries, on request.** `nexus explain --summarize --model M` and the card's **Summarize in plain
  English** button (`claude-rust/core/src/explain_summary.rs`) make one model call per changed text file (at most
  40; its hunks, cut at 12,000 characters, with the names of its changed functions marked new or changed) and one
  call for the whole change. The answer gives one or two sentences per file and one short sentence per changed
  function, shown above the outline (**What changed**), under each file heading and under each function name.
  Every sentence is checked before it is kept: each code-like word in it (backticked text, `snake_case`,
  `CamelCase`, `a::b`, `name()`, file names such as `lib.rs`, ids such as `ABC-12`) must appear in that file's
  diff, path or names (for the whole-change paragraph: in any file's). A sentence that names something the change
  does not contain is left out and counted. So the words can still be vague or wrong, but they cannot send the
  reader to a function, file or ticket that is not in the change. The summary always says which model wrote it.

  **NTI-136 fixes (2026-12-13):** every file and function the summaries cover is part of the change, so a sentence
  that says one did not change ("No changes.", "is unchanged", "remains the same") is false and is left out too,
  unless the same sentence also says what did change ("... is unchanged, but it now rounds"). Functions left with no
  sentence (the model skipped the line, or every sentence was left out) get one follow-up call that names only them
  and says each one changed. A file whose call fails (most often a time-out on a slow CPU) is tried once more with
  its diff cut to half; its summary is then marked as covering the start of the change. So a file costs at most 3
  calls (first try, half-diff retry, follow-up), and the counts are reported (`retried`, `follow_ups`,
  `no_change_dropped` in the JSON; one stderr line in the CLI).

### 2.3 Merge risk by rules (`NTI-165`)

Every outline carries a note: **high**, **medium** or **low**, with one sentence and the places (at most eight, then a
count) for each reason. Fixed rules make it (`crates/nexus-codescan/src/merge_risk.rs`); no model is asked.

| Rule | Level | Says |
|---|---|---|
| `tests-removed`, `tests-skipped` | high | tests were taken away or switched off |
| `protection-off` | high | a new line switches off a certificate check, a sandbox or a hook |
| `build-pipeline` | high | files that build, test or publish the project changed |
| `database-migration`, `access-code` | high | stored data, or code for sign-in, permissions, keys or isolation |
| `not-read` | high | a part was too long or could not be read, so the note does not cover it |
| `runs-text` | medium | a new line runs text as code or as a command |
| `dependency-lock`, `dependency-list`, `binary-file` | medium | outside code, or a file nobody can read as text |
| `code-deleted`, `no-test-changed`, `unexplained`, `large` | medium | deleted code files, no test, unexplained functions, a large change |

The rules look at names and words, so they can warn about a harmless line (a file about the rules names them all) and can
miss a fault that uses other words. **Low is not a proof that a change is safe.** The note blocks nothing.

## 3. How it is secure

- The merge-risk note reads only the outline and the shown diff; it runs nothing. An empty or cut diff gives a warning
  and never "low" (fail closed, NIST SP 800-53 SI-17). Places are cleaned and cut before they are shown (CWE-79, CWE-117).

Threat model: the folder, its files and its `.git` may have been written by a model working there. The person's own
`git` program and global git config are trusted; the repository is not.

| Threat | Control | Reference |
|---|---|---|
| Repository config makes git start a program (`core.fsmonitor`, `diff.external`, textconv and filter drivers, `log.showSignature` + `gpg.program`, a promisor remote's lazy fetch, `include.path` ...) | Before git starts, `.git/config` is read by NEXUS and **every key must be on an allow-list** of keys git never runs anything for; any other key, any `[include]`/`[includeIf]`, an unreadable line, a `.git` that is a file or link: refused, with the patch-file route as the way out | CWE-94, NIST CM-7 (deny by default), the `NTI-85` rule |
| Same, below the allow-list (defence in depth) | `-c core.fsmonitor=false -c core.pager=cat -c log.showSignature=false -c protocol.allow=never -c core.hooksPath=/dev/null --no-pager`, `--no-ext-diff --no-textconv --no-renames --no-relative`, fixed `a/` `b/` prefixes; `GIT_DIR`/`GIT_WORK_TREE` pinned to the folder (an inherited `GIT_DIR` cannot point at another config), `GIT_NO_LAZY_FETCH=1`, no prompt, pager or optional locks; a test plants fsmonitor/pager/external/textconv/gpg programs and checks that none runs | CWE-94, CWE-78 |
| A range turned into a git option | revisions checked by `valid_rev` (no leading `-`, no `..` inside a side) and passed after `--end-of-options`; argument vectors only, no shell | CWE-88, CWE-78 |
| Paths in a crafted diff (`../../etc/passwd.rs`, `/abs`) | only plain relative paths are read (`safe_rel`); others are listed as "refused path" and never opened | CWE-22 |
| Links in the folder or the tree | `DirTree` uses `symlink_metadata` and reads regular files only; in range mode only blobs with mode 100644/100755 are read (links 120000 and submodules 160000 never) | CWE-59 |
| Huge diffs or files | diff 64 MiB, file 4 MiB, 2,000 code files, 5,000 symbols, 500 test files per crate, `ls-tree` 64 MiB, messages 1 MiB; what the caps leave out is counted ("Outline cut"), never silently dropped | CWE-400 |
| A crafted name breaking the outline or the terminal | names and paths escaped for Markdown table cells; names from `.git/config` shown in errors are cut to letters, digits, `.`, `_`, `-` | CWE-116, CWE-150 |
| Leaking details in errors | fixed messages, no absolute paths, no OS errors, git's stderr dropped | CWE-209 |
| Overwriting files | `-o` creates a new owner-only file (`create_new`, mode 0600) and never overwrites | CWE-59, CWE-367, CWE-276 |
| A model in the Develop chat asking for outlines of folders it should not read | `explain` is a person action; a model gets it only inside the project's open Bypass permissions window (same rule as `converge`, `checkRun`); the folder must be attached to the project | NIST AC-3, AC-6 |
| "Prove the marks" running something the person did not choose | person only: the shell refuses `explainProve` from a model even inside Bypass; the native dialog shows the full program and every argument (never cut, NTI-69), the folder, commits and run count, plus the `command_risk` warning; argument vectors only, no shell | NIST AC-3, AC-6, CWE-78, CWE-88 |
| Prove leaving the person's code broken | one function at a time; the original bytes are kept and written back by a drop guard (also on error or panic); refused unless the folder is clean and at the range's HEAD, so `git diff` shows any leftover; the test checks every file is restored | CWE-460, NIST SI-7 |
| Prove editing files outside the project or through links | `--prove-path` must be plain relative paths (`safe_rel`, at most 32 on the CLI, 8 on the desktop); the folder must be a directory owned by the current user; only regular files are mutated, never through a link (`symlink_metadata`) | CWE-22, CWE-59 |
| Prove leaking the person's environment into tests, or running forever | desktop: the tests get only the Develop checks' allow-listed environment plus `CI=true` (CWE-526); every run has a time limit (CLI `--test-timeout` 10..7200 s, desktop 900 s), at most 100 sampled others (CLI) or 60 runs (desktop); one check at a time; the audit log records counts and the outcome, never test output | CWE-526, CWE-400, NIST AU-2 |
| Summaries sending the project's code somewhere the person did not expect | the desktop asks first in a native dialog naming the model, the number of files, about how many KB of diff and the number of calls, and warns that a cloud model means the code leaves the computer; the model is reached through the NEXUS proxy like the chat; `nexus explain --summarize` only talks to https or loopback http (`HttpModel`), key only from `NEXUS_API_KEY`; a model in the Develop chat cannot ask for summaries, even in Bypass | NIST AC-3, AC-6, SC-7, OWASP LLM02 |
| Instructions planted in the code being summarized, or a model inventing things | the diff goes in between fixed markers with a system line saying it is data; the answer is only text, parsed line by line against the expected names (unknown lines ignored), each sentence checked against the change's own text (names not in the change are dropped and counted), capped (400 characters a sentence, 800 an item) and stripped of control characters; it is never run or used as a path; the card shows it as plain React text | OWASP LLM01, LLM09, CWE-150, CWE-79 |
| A huge change making thousands of calls or a huge window reply | at most 40 files + 1 call, 12,000 characters each, a time limit per call; the card gets at most 1.5 MiB of diff text (files past it keep their counts and say "too large to show here"); views capped at 256 KiB a file and 4 MiB in all; the audit line has counts only, never code or summaries | CWE-400, CWE-532, NIST AU-2 |
| Card snippets reaching outside the folder, or hiding text | snippets use the capped inside-the-folder `workspace.read` (no `..`, no links out), at most 120 lines and 16,000 characters; hidden and bidi characters are shown as a visible mark (`previewText`); every text is plain React text, no HTML | CWE-22, CWE-59, CWE-400, CWE-451, CWE-79 |

Nothing is uploaded and no model is called. Writing code that follows these controls does not by itself make a
system compliant with any standard; that needs an assessment.

## 4. How to use it

```sh
# The uncommitted changes in this folder.
nexus explain

# The commits since main, as Markdown into a new file.
nexus explain main..HEAD -o review.md

# The last 3 commits, as JSON (one object per symbol: handle, path, name, kind, start, end, lines, mark, tests,
# uses, explained).
nexus explain HEAD~3 --json

# A repository nexus explain will not run git in (for example .git/config sets core.fsmonitor): make the patch
# yourself and pass the commit message as the explanation.
git diff --unified=0 main HEAD > change.patch
git log --format=%B main..HEAD > change.txt
nexus explain --diff change.patch --message change.txt --folder .
```

Options: see [commands/nexus.md](../commands/nexus.md#nexus-explain-nti-108). The summary line on standard error
gives the counts per mark.

In NEXUS Desktop:

1. Attach the project folder (Develop › Projects).
2. Open Develop › Work · Plan · Ideas › Plan · Todos · Goals · Roadmap and scroll to **Explain the changes**.
3. Pick the folder. Leave **Commit range** empty for the uncommitted changes, or type `main..HEAD` or `HEAD~3`.
4. Press **Explain**. Read the `unexplained` rows first (tick **Only assumed and unexplained** to hide the rest);
   press **Code** to see a symbol, or a test's name to see the test that marks it `checked`.
5. Read the change itself: **Show the change** under a file heading shows its diff (green added, red removed);
   **Change** on a row shows only that function's part. Each row says whether the function is *new* or *changed*.
6. For a plain-English explanation, pick a model (the chat's default is filled in) and press **Summarize in plain
   English**. The dialog names the model and how much code is sent; press **Send and summarize**. A paragraph on
   the whole change appears at the top (**What changed**), a sentence or two under each file, and a short sentence
   under each function. Sentences that named something the change does not contain are left out and listed.
7. To prove the marks, explain a range that ends at HEAD (commit your edits first), open **Prove the marks with
   your tests**, type your test command (for example `cargo test -p my-crate`), optionally the folders it covers,
   and press **Prove the marks**. Check the dialog and press **Run the tests**. The result lists the functions no
   test caught.

```sh
# What changed, in plain English, written by the local model on the NEXUS runtime (sends the changed code to it).
nexus explain main..HEAD --summarize --model qwen2.5-7b-instruct-q4_k_m -o review.md

# Prove the marks of a branch with one crate's tests, only for that crate's code.
nexus explain main..HEAD --prove --test "cargo test -p my-crate" --prove-path crates/my-crate -o proof.md
```

## 5. Dependencies

No new dependencies. `nexus-codescan` (workspace crate: serde 1, sha2 0.10, both already pinned in `Cargo.lock`),
`claude-rust-core` (serde_json, already used), and the person's own `git` (tested with git 2.43.0). The OSV check of
the lock files is unchanged by this row (no lock file change).

## 6. Limitations and known risks

- **Name matching, not a type-aware call graph** (as in the study): a common name can make a false `checked` or
  `reached`; macros and trait dispatch are invisible. Generic names (`new`, `get`, `parse` ...) need their type name in
  the same test.
- Rust, Python, JS/TS and Go symbols get marks; the marks were measured with mutants on Rust only.
- Repositories with uncommon config keys are refused even when harmless; the patch-file route always works.
- Linked worktrees and submodules (`.git` is a file) are refused for git; use `--diff`.
- Uncommitted mode: untracked new files are left out until `git add -N`.
- **Held-out gate met (2026-12-13):** on the `NTI-106` commit `80506193` (written after the study, never used to tune
  the marks), every changed function of `nexus-pq-sign` got a panic mutant: `checked` 15 of 16 caught (13 by the very
  test the outline named), `reached` 7 of 7, so 22 of 23 = 95.7% (gate: at least 90%). The miss shows the
  name-matching limit: `Refusal::code` was marked `checked` because a test contains the word `code`. The `assumed`
  `PqSigningKey::fmt` survived (really untested). `winacl.rs` (Windows only, 7 functions) could not be measured on Linux.
- The Develop card's snippets are read from the folder **as it is now**; with a commit range and later edits in the
  working tree, the lines can differ from the commits (the caption says so).
- The card was built before the owner's review of the NTI-84 outline (`NTI-PC-53`); the marks or the order may change
  after that review.
- **Summaries** are written by a model and can be wrong or vague: the grounding check stops them naming things
  that are not in the change, not wrong claims about real names. They say which model wrote them; read them with the
  change next to them. Small models (1.5B) often skip parts of the answer format (missing file or function lines);
  the 7B followed it on the development change. On the cloud's 4 CPU cores the 7B takes about 2 to 3 minutes a
  file; on a GPU it is much faster. At most 40 files are summarized (the rest are listed), and a file's diff is cut
  at 12,000 characters for the model (the summary says "summary of the start of a long change").
- **Prove the marks** mutates Rust functions only (other languages are listed but not proved), runs the tests once
  per function (minutes to hours on large ranges), and treats any test failure as "caught" (a flaky test inflates the
  score: run twice if in doubt). A `panic!` first in a function whose result is never used can survive even with
  good tests. The test command is split on spaces with no shell, so quoting and `&&` are not supported: wrap them
  in a script.
- **Prove held-out check (2026-12-13):** on the NTI-74 commit `1129b9a7` (never used to build or tune the prove code),
  per suite with `--prove-path`: crates checked 4/4, reached 21/21, assumed 2/2; claude-rust checked 3/3, reached
  1/1; 29 of 29 checked and reached caught, the clone left with no edits.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `this repository's .git/config sets <key> ...` | a key that can start a program, or one not on the allow-list | check the key; make the patch yourself and use `--diff` |
| `.git here is a file or a link` | a linked worktree or submodule | use `--diff` |
| `git refused the request` | not a repository, or a revision does not exist | check the range with `git log BASE..HEAD` |
| `the range must be BASE..HEAD or BASE` | options, `...`, spaces or other characters in the range | use names, hashes or `HEAD~N` |
| `git printed more than nexus explain reads` | the change is over 64 MiB | explain a smaller range |
| `the range must end at the commit checked out in the folder (HEAD) to prove the marks` | prove with a range like `HEAD~3..HEAD~1`, or a different branch checked out | check out the range's last commit, or use `BASE..HEAD` |
| `the folder has uncommitted edits; commit or stash them before proving the marks` | tracked files differ from HEAD | commit or `git stash`, then prove |
| `Your tests fail before any change` (`baseline-failed`) | the test command fails as it is | fix the tests or the command first |
| Many `survived` in code the command does not build | the command does not cover that folder (examples, another workspace) | add `--prove-path` (desktop: **Only under**) for the code the command runs |
| `That is N test runs; the desktop does at most 60` | too many checked/reached functions | narrow with folders, or run `nexus explain ... --prove` in a terminal |
| `Choose a model to write the summaries.` | no model typed and no chat default | type a model the proxy serves (Models page) |
| `There is no text change to summarize.` | only binary files changed, or nothing | nothing to summarize |
| A file or function has no sentence | the model skipped that line twice (the first answer and the NTI-136 follow-up), or every sentence named something outside the change or claimed no change (listed under "left out"); a file both of whose calls failed is listed under "Not summarized" | try a larger model or a faster machine, or read the change itself |
| `--summarize needs --model M` / `The endpoint must be https, or http on this computer` | CLI flags | add `--model`; use a local runtime URL or https |
| A symbol you expected is missing | it is in a file the caps left out (see "Outline cut"), an untracked file, or a language the scanners do not read | check "Other changed files" |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`2026-12-13_025649Z_explain-outline_7301dcc`](../../HistoryTest/runs/2026-12-13_025649Z_explain-outline_7301dcc/RUN.md) | 14 nexus-codescan unit tests (11 explain) + 9 explain_diff tests (planted `.git/config` programs never run, git flags alone block fsmonitor/textconv/external/pager/gpg, range from objects while the working tree differs) | pass, 23 |
| [`2026-12-13_030001Z_explain-outline-parity_7301dcc`](../../HistoryTest/runs/2026-12-13_030001Z_explain-outline-parity_7301dcc/RUN.md) | Prototype vs library vs `nexus explain BASE..HEAD` on the two study diffs (67 and 48 symbols) | pass: same handles and marks (13/35/9/10 and 11/21/4/12) |
| [`2026-12-13_030625Z_explain-outline-mutation_bba883f`](../../HistoryTest/runs/2026-12-13_030625Z_explain-outline-mutation_bba883f/RUN.md) | Held-out mutation gate: one panic mutant per changed `nexus-pq-sign` function of `80506193` (marks from `nexus explain`) | pass: checked + reached 22/23 caught (95.7%) |
| [`2026-12-13_032440Z_explain-card_777f279`](../../HistoryTest/runs/2026-12-13_032440Z_explain-card_777f279/RUN.md) | Bridge tests for `develop.act explain` (model refused outside Bypass and allowed inside it, not a repository, option-looking and non-text ranges refused, an untested changed function marked `unexplained` with the untracked hint, `HEAD` range empty) + the explain_diff tests | pass, 19 |
| [`2026-12-13_032527Z_claude-ui_777f279`](../../HistoryTest/runs/2026-12-13_032527Z_claude-ui_777f279/RUN.md) | claude-ui type check + every unit test (9 new for the card: mark counts, summary, test references, snippet cuts, mock refusals) | pass, 565 (2 skipped) |
| [`2026-12-13_032602Z_claude-ui_777f279`](../../HistoryTest/runs/2026-12-13_032602Z_claude-ui_777f279/RUN.md) | Browser smoke: the card refuses an option-looking range, shows the outline, opens a symbol's code; axe scan, light and dark | pass, 253 checks (count in the run's note) |
| [`2026-12-13_050719Z_explain-prove_5391c73`](../../HistoryTest/runs/2026-12-13_050719Z_explain-prove_5391c73/RUN.md) | Prove the marks: explain_prove unit tests (scratch crate proved, every file restored, dirty folder and HEAD~1 refused) + the Develop bridge test with `explainProve` (model refused even in Bypass, declined dialog runs nothing, dirty folder refused after approval) | pass, 17 |
| [`2026-12-13_050729Z_explain-prove-heldout_5391c73`](../../HistoryTest/runs/2026-12-13_050729Z_explain-prove-heldout_5391c73/RUN.md) | Held-out check of the ported `--prove` on the NTI-74 commit `1129b9a7`, per suite with `--prove-path` | pass: checked + reached 29/29 caught (crates 25/25, claude-rust 4/4), clone left clean |
| [`2026-12-13_113124Z_explain-summary-gate_52014fa`](../../HistoryTest/runs/2026-12-13_113124Z_explain-summary-gate_52014fa/RUN.md) | Summaries gate (NTI-135): 7B summaries of two held-out commits (5391c739, 8a7053be) | partial: files 27/29 (2 calls hit the 900 s CPU limit), functions 49/49, ungrounded names 0 |
| [`2026-12-13_125210Z_explain-summary-grades_52014fa`](../../HistoryTest/runs/2026-12-13_125210Z_explain-summary-grades_52014fa/RUN.md) | Hand grading of all 78 summary sentences against the diff | pass: 91.0% with no false claim (69 correct, 5 partly, 2 wrong, 2 vague) |
| [`2026-12-13_125218Z_explain-summary_52014fa`](../../HistoryTest/runs/2026-12-13_125218Z_explain-summary_52014fa/RUN.md) | Unit, bridge, UI and ui-smoke tests for the change view and summaries | fail: 2 axe label-content-name-mismatch (fixed in 15c320f2) |
| [`2026-12-13_125601Z_explain-summary_15c320f`](../../HistoryTest/runs/2026-12-13_125601Z_explain-summary_15c320f/RUN.md) | Same tests after the label fix | pass: codescan 19, claude-rust 23, claude-ui 596, ui-smoke 257/257 |
| [`2026-12-13_142816Z_explain-summary_c43d4b3`](../../HistoryTest/runs/2026-12-13_142816Z_explain-summary_c43d4b3/RUN.md) | NTI-136 tests: no-change claims, half-diff retry, follow-up call; explain, bridge and UI suites | pass: claude-rust 25, codescan 19, claude-ui 599, ui-smoke 259/259 |
| [`2026-12-13_143027Z_explain-summary-gate_c43d4b3`](../../HistoryTest/runs/2026-12-13_143027Z_explain-summary-gate_c43d4b3/RUN.md) | NTI-136 gate: 7B summaries of NEW held-out commits dd1fd0c5 and 20130a93 | pass: files 21/21, functions 43/43, ungrounded 0, failed calls 0 |
| [`2026-12-13_143027Z_explain-summary-grades_c43d4b3`](../../HistoryTest/runs/2026-12-13_143027Z_explain-summary-grades_c43d4b3/RUN.md) | Hand grades of the 69 kept sentences | pass: 94.2% no false claim (60 correct, 5 vague, 3 partly, 1 wrong) |
| [`2026-12-13_050736Z_claude-ui_5391c73`](../../HistoryTest/runs/2026-12-13_050736Z_claude-ui_5391c73/RUN.md) | claude-ui tsc + 570 tests (Prove form, report, mock) + ui-smoke browser pass | pass, 570 + 253 |
