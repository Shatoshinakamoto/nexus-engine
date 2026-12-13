# `nexus explain`: where to look first in a large diff (NTI-108)

Plan row `NTI-108` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), built from the
`NTI-53` study ([write-up](../research/nti53-explain-layer-study.md)). Status 2026-12-13: library and terminal command
built and the held-out mutation gate met (95.7%); the Develop board view and the "prove the marks" button are
still open (section 6).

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

## 3. How it is secure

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
- **Still open in `NTI-108`:** the Develop board view (after the owner's review of the NTI-84 outline, `NTI-PC-53`),
  links from each row to the code and the naming test there, and the opt-in "prove the marks" mutation button.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `this repository's .git/config sets <key> ...` | a key that can start a program, or one not on the allow-list | check the key; make the patch yourself and use `--diff` |
| `.git here is a file or a link` | a linked worktree or submodule | use `--diff` |
| `git refused the request` | not a repository, or a revision does not exist | check the range with `git log BASE..HEAD` |
| `the range must be BASE..HEAD or BASE` | options, `...`, spaces or other characters in the range | use names, hashes or `HEAD~N` |
| `git printed more than nexus explain reads` | the change is over 64 MiB | explain a smaller range |
| A symbol you expected is missing | it is in a file the caps left out (see "Outline cut"), an untracked file, or a language the scanners do not read | check "Other changed files" |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`2026-12-13_025649Z_explain-outline_7301dcc`](../../HistoryTest/runs/2026-12-13_025649Z_explain-outline_7301dcc/RUN.md) | 14 nexus-codescan unit tests (11 explain) + 9 explain_diff tests (planted `.git/config` programs never run, git flags alone block fsmonitor/textconv/external/pager/gpg, range from objects while the working tree differs) | pass, 23 |
| [`2026-12-13_030001Z_explain-outline-parity_7301dcc`](../../HistoryTest/runs/2026-12-13_030001Z_explain-outline-parity_7301dcc/RUN.md) | Prototype vs library vs `nexus explain BASE..HEAD` on the two study diffs (67 and 48 symbols) | pass: same handles and marks (13/35/9/10 and 11/21/4/12) |
| [`2026-12-13_030625Z_explain-outline-mutation_bba883f`](../../HistoryTest/runs/2026-12-13_030625Z_explain-outline-mutation_bba883f/RUN.md) | Held-out mutation gate: one panic mutant per changed `nexus-pq-sign` function of `80506193` (marks from `nexus explain`) | pass: checked + reached 22/23 caught (95.7%) |
