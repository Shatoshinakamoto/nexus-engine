# Line-ending rules (`.gitattributes`)

**What this is.** Git attributes for files whose exact bytes matter. There are two files:

- [`.gitattributes`](../../.gitattributes) at the repository root;
- [`HistoryTest/.gitattributes`](../../HistoryTest/.gitattributes) inside the test history archive (its patterns
  are relative to `HistoryTest/`).

Git reads both on every checkout, add and commit, on every system; for a path that both files match, the rule in
the deeper file wins. No product code reads them.

**Why they exist.** Git for Windows usually runs with `core.autocrlf=true`, which turns LF into CRLF in text files
when they are checked out. Two kinds of files in this repository are compared byte for byte, so the conversion
breaks their checks on Windows only:

- generated files whose `--check` compares the committed bytes with what the generator writes;
- the test history archive, whose `manifest.json` files hold the SHA-256 of every archived file
  (`scripts/history_test.py verify`, NIST AU-10).

**Format.** One rule per line: a path pattern, then attributes. `#` starts a comment.

- `text eol=lf`: a text file that is always stored and checked out with LF line endings, whatever
  `core.autocrlf` says.
- `-text`: never converted at all; the bytes in the working tree are the bytes in the repository.

```text
# .gitattributes (repository root)
claude-rust/parity/fixtures.json text eol=lf
HistoryTest/** -text

# HistoryTest/.gitattributes
runs/** -text
```

## Entries

| File | Entry | Added | Requested by | Why |
|---|---|---|---|---|
| `HistoryTest/.gitattributes` | `runs/** -text` | 2026-11-23 (5900045, with the archive) | CLAUDE.md Section 9 (integrity of the archive) | A CRLF checkout would change every archived text file, so each SHA-256 in the manifests would differ and `history_test.py verify` would fail. `-text` rather than `eol=lf`: a file archived with CRLF must also keep its bytes, or its hash would not match after a fresh clone. |
| `.gitattributes` | `claude-rust/parity/fixtures.json text eol=lf` | 2026-11-23 (6845144) | NEXUS Desktop redesign (Rust port), Windows run of 4eeb097 on the owner's PC | The file was checked out with CRLF on all 34 lines, so `claude-rust/parity/generate-fixtures.ts --check` reported it out of date. The generator always writes LF. |
| `.gitattributes` | `HistoryTest/** -text` | 2026-11-23 (6845144) | added with the fix of that Windows run, as a precaution | Repeats the archive rule for the whole folder, so `INDEX.csv` and `README.md` keep their bytes too. The run folders were already covered by `HistoryTest/.gitattributes`; `verify` reads `INDEX.csv` and the README table with either line ending, so this entry is not needed for the check to pass. Either rule alone protects the run folders. |
| `.gitattributes` | `registry/{mcp-toolkits,community-quorums,REGISTRY_MANIFEST}.json text eol=lf` | 2026-11-25 | Roadmap `N9` registry attestation gate | `scripts/verify-registry-attestations.py --check` checks `raw_sha256` byte-for-byte across Linux, macOS, and Windows checkouts. |
| `.gitattributes` | `third_party/fast-anything/** -text`, `third_party/agency-agents/** -text` | 2026-12-13 | Windows installer build on the owner's PC (relayed by the coordinator) | With `core.autocrlf=true`, 161 of 162 fast-anything files (and all 308 agency-agents files) checked out as CRLF, so `scripts/vendor/*_sync.py verify` and `package.mjs --fast-anything` failed. `-text` (not `eol=lf`): the trees are upstream's bytes, pinned by SHA-256, and some upstream files may carry CRLF on purpose. A checkout made before this rule keeps its CRLF files: `verify` marks them "line endings only"; fix with `git rm -r -q --cached third_party/fast-anything && git checkout HEAD -- third_party/fast-anything`. Run `2026-12-13_095223Z_vendor-crlf_7bcd297`. |
| `.gitattributes` | `sites2/** text=auto eol=lf`, and `binary` for `sites2/**/*.woff2`, `*.webp`, `*.png`, `*.wav` | 2026-12-22 | sites2 prototype site (the owner's prototype task), added as a precaution before any Windows run | `sites2/tools/build.mjs --check` and `check.mjs` compare the SHA-256 of the committed pages and media files, and `assets/fonts/VERSION` records the SHA-256 of the licence texts. A CRLF checkout would change every text file and fail those checks. `text=auto eol=lf` (not `-text`): the pages are written by the builder with LF, and edited sources are normalised to LF on commit. The four `binary` lines make sure fonts, pictures and sound are never treated as text. Not yet checked on a Windows checkout. |

## How to change it

Add a rule only for a file that a tool compares byte for byte, or whose format needs a fixed line ending (for
example a shell script that must keep LF). Add a row above with the date, the reason and who asked. A new rule
does not rewrite files already in the working tree: after adding one, check the effect with
`git ls-files --eol <path>` and, if needed, `git add --renormalize <path>` in a separate commit. Never remove the
archive rule in `HistoryTest/.gitattributes`. The project owner approves in a reviewed pull request.

## Risks

- `-text` on a folder means git never fixes line endings there; a file added from Windows with CRLF keeps CRLF.
  That is intended for the archive (the hash covers the bytes as archived).
- A rule that is too broad (`* text eol=lf`) would also apply to files that need CRLF, such as Windows batch
  files, and could rewrite many files at the next commit.
- Removing the archive rule would make `verify` fail on every Windows checkout with `core.autocrlf=true`, which
  could be mistaken for tampering.

## Verify

```sh
# Expect "eol: lf" for the fixtures and "text: unset" for the archive.
git check-attr -a claude-rust/parity/fixtures.json HistoryTest/INDEX.csv HistoryTest/runs/<run>/RUN.md
# On a Windows checkout: the working tree copy has LF ("w/lf").
git ls-files --eol claude-rust/parity/fixtures.json
python scripts/history_test.py verify
```

Checked on the owner's Windows PC at 6845144 with `core.autocrlf=true`: the fixtures file has LF in the index and
the working tree, `generate-fixtures.ts --check` passes, and `verify` finds all 34 archived runs of that commit
intact ([`2026-11-23_193003Z_claude-rust_6845144-5`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md),
[`2026-11-23_193003Z_history-test_6845144`](../../HistoryTest/runs/2026-11-23_193003Z_history-test_6845144/RUN.md)).
The Windows run of 4eeb097, before the fixtures rule, failed the fixtures check
([`2026-11-23_190617Z_claude-rust_4eeb097-6`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md)).
