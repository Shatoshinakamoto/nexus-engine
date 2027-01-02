# Line-ending rules (`.gitattributes`)

**What this is.** Git attributes for files whose exact bytes matter. There are two files:

- [`.gitattributes`](../../.gitattributes) at the repository root;
- [`HistoryTest/.gitattributes`](../../HistoryTest/.gitattributes) inside the test history archive (its patterns
  are relative to `HistoryTest/`).

Git reads both on every checkout, add and commit, on every system; for a path that both files match, the rule in
the deeper file wins. No product code reads them.

**Why they exist.** Git for Windows usually runs with `core.autocrlf=true`, which turns LF into CRLF in text files
when they are checked out. The exact bytes of these kinds of files count, so the conversion breaks them on Windows
only:

- files that are compiled into a program and pinned by their SHA-256, or hashed into a record. The Rust compiler does
  not change the line endings of `include_str!` and `include_bytes!` files, so a CRLF checkout gives another program:
  a desktop built that way had an empty model collection and settings codes that other computers could not read;
- generated files whose `--check` compares the committed bytes with what the generator writes;
- lists that hold the SHA-256 of other files, such as the test history archive (`scripts/history_test.py verify`,
  NIST AU-10), the imported catalogs and the project memory snapshot;
- test files that are compared byte for byte, and test inputs whose offsets count (a PDF for example).

The desktop's own pinned files are also protected in the code: the model shelf and the collection are compared
without CRLF, and the settings dictionaries are turned into LF while the program is compiled. The rules here are the
first protection; the code is the second.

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
| `.gitattributes` | `deploy/volunteer/options.json text eol=lf`, `crates/nexus-p2p-core/** text eol=lf` | 2026-12-08 | Windows PC pass | `crates/nexus-p2p-core/UPSTREAM.json` holds their SHA-256 and a test compares it. |
| `.gitattributes` | `claude-rust/core/model-shelf/*.json text eol=lf` | 2026-12-26 | Windows test run of the desktop core | `collections.rs` and `hub_shelf.rs` pin the SHA-256 of the two files. With CRLF the pins did not match and the program shipped without its model shelf. |
| `.gitattributes` | `claude-rust/core/src/settings_dict/*.txt text eol=lf` | 2026-12-26 | the same run | The frozen dictionaries of the settings codes. With other bytes a code from another computer does not open. |
| `.gitattributes` | `claude-rust/core/src/lean/*.lean text eol=lf` | 2026-12-26 | review after the same run | `lean_check.rs` writes the SHA-256 of the script into every result. |
| `.gitattributes` | `crates/nexus-detect/src/fingerprint.rs text eol=lf`, `registry/unx-rules-v1.json text eol=lf` | 2026-12-26 | review after the same run | Their SHA-256 is written into detection records, which are compared between computers. |
| `.gitattributes` | `registry/catalog/** text eol=lf`, `docs/project-memory/** text eol=lf` | 2026-12-26 | review after the same run | A `manifest.json` in each folder holds the SHA-256 of the files next to it. |
| `.gitattributes` | `crates/nexus-sheet/examples/bench.* text eol=lf`, `crates/nexus-embodb/testdata/** text eol=lf`, `crates/nexus-bench/tests/data/** text eol=lf` | 2026-12-26 | review after the same run | Tests compare the files byte for byte with what the program writes. |
| `.gitattributes` | `crates/nexus-share/tests/data/hub-authority-vector.json text eol=lf` | 2026-12-26 (row; the rule is older) | hub authority test vector | The test compiles the file in and compares it with the vector another implementation wrote. |
| `.gitattributes` | `crates/nexus-runtime/tests/golden/** -text`, `crates/nexus-runtime/tests/fixtures/** -text`, `crates/nexus-airlock/tests/fixtures/** -text`, `fuzz/corpus/** -text`, `tests/fixtures/** -text` | 2026-12-26 | review after the same run | Test inputs. The prompt texts are compared by the token, the document fixtures have a SHA-256 list, git takes a PDF and an RTF for text although a changed byte moves their offsets, and one fuzz seed is stored with CRLF (so `eol=lf` would be wrong). |
| `.gitattributes` | `third_party/fast-anything/** -text`, `third_party/agency-agents/** -text` | 2026-12-13 | Windows installer build on the owner's PC (relayed by the coordinator) | With `core.autocrlf=true`, 161 of 162 fast-anything files (and all 308 agency-agents files) checked out as CRLF, so `scripts/vendor/*_sync.py verify` and `package.mjs --fast-anything` failed. `-text` (not `eol=lf`): the trees are upstream's bytes, pinned by SHA-256, and some upstream files may carry CRLF on purpose. A checkout made before this rule keeps its CRLF files: `verify` marks them "line endings only"; fix with `git rm -r -q --cached third_party/fast-anything && git checkout HEAD -- third_party/fast-anything`. Run `2026-12-13_095223Z_vendor-crlf_7bcd297`. |
| `.gitattributes` | `crates/nexus-audit/catalog/** -text`, `crates/nexus-audit/tests/data/** -text` | 2026-12-26 | Windows CI of nexus-p2p-network, which holds the same catalogue | The catalogue is compiled in and pinned by SHA-256, and kernel patches only apply with LF. Without the rule a `nexus-audit` built on Windows refuses its own catalogue (NIST SI-7). |
| `.gitattributes` | `tests/golden/cli/** text eol=lf`, `crates/nexus-sheet/examples/** text eol=lf` | 2026-12-26 | Row OMS-E7 | `scripts/cli_golden.py` compares these files byte for byte with what the programs print |

## How to change it

Add a rule only for a file that a tool compares byte for byte, whose bytes are hashed or compiled in and count, or
whose format needs a fixed line ending (for example a shell script that must keep LF). JSON and TOML files that are
only parsed need no rule: their parsers accept CRLF. Add a row above with the date, the reason and who asked. A new rule
does not rewrite files already in the working tree: after adding one, check the effect with
`git ls-files --eol <path>` and, if needed, `git add --renormalize <path>` in a separate commit. On a Windows checkout
that is older than a rule, write the files again with `git rm -r -q --cached <path>` and then
`git checkout HEAD -- <path>` (this discards your own changes in that path). Never remove the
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
# On a Windows checkout: the working tree copies have LF ("w/lf").
git ls-files --eol claude-rust/parity/fixtures.json claude-rust/core/model-shelf claude-rust/core/src/settings_dict
python scripts/history_test.py verify
```

Checked on the owner's Windows PC at 6845144 with `core.autocrlf=true`: the fixtures file has LF in the index and
the working tree, `generate-fixtures.ts --check` passes, and `verify` finds all 34 archived runs of that commit
intact ([`2026-11-23_193003Z_claude-rust_6845144-5`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md),
[`2026-11-23_193003Z_history-test_6845144`](../../HistoryTest/runs/2026-11-23_193003Z_history-test_6845144/RUN.md)).
The Windows run of 4eeb097, before the fixtures rule, failed the fixtures check
([`2026-11-23_190617Z_claude-rust_4eeb097-6`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md)).
