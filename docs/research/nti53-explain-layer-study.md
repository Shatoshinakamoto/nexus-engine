# NTI-53 study: an explain layer for large machine-made diffs

Plan row: `NTI-53` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Date: 2026-12-12/13. Evidence: HistoryTest runs `2026-12-12_233424Z_explain-diff-study_23bbf94` (v1, in sample) and
`2026-12-12_235623Z_explain-diff-study_5473750` (v2, held-out diff).

## Question

Agents now write diffs of 1,000+ lines in one go. A reviewer needs to know where to look first: which parts a test
actually exercises, which parts are only explained, and which parts nobody explained. Can the code graph scanners
(`nexus-codescan`, the same ones as the EMB-3 code graph and `nexus pack`) give a dependency outline with those
marks? Gate: an outline of a real large diff, reviewed by the owner (that review is `NTI-PC-53`).

## What was built (prototype)

`crates/nexus-codescan/examples/nti53_explain_diff.rs` reads `git diff --unified=0 BASE HEAD`, the tree at HEAD and
the commit message. It never runs git or a build itself (running git on an untrusted repository can execute
filters, CWE-94). It finds the innermost symbol around each changed line and marks every changed code symbol:

| Mark | Meaning |
|---|---|
| checked | a test (changed in the diff, or in the same crate's `tests/`) names it |
| reached | no test names it, but a checked changed symbol uses it, directly or through others (added in v2) |
| assumed | explained (doc comment on it, the commit message, or changed docs name it) but no test reaches it |
| unexplained | neither: review these first |

Files are ordered so that a file comes after the changed code it uses. Each row lists what the symbol uses and which
test names it. Example: [outline of the NTI-84 commit](data/nti53-outline-nti84.md) (67 symbols, 1,173 lines).

Paths from the diff are accepted only when relative and without `..` (CWE-22), links are not followed, files are
capped at 4 MiB and the diff at 64 MiB (CWE-400), and names are escaped for Markdown tables.

## How the marks were measured

A mark is only useful if it predicts reality. `scripts/research/nti53_mutation_check.py` makes one mutant per
changed Rust function (a `panic!` as the first statement), runs the crate's tests in a throw-away worktree, and
records whether any test failed and whether the named test was among the failures. Sample: every `checked`
function plus 10 seeded others.

## Results

| Run | Mark | Mutants | Caught by any test | Caught by the named test |
|---|---|---:|---:|---:|
| v1 on NTI-84 (`fa5f6c72`), in sample | checked | 10 | 10 | 9 |
| | assumed | 8 | 7 | - |
| | unexplained | 2 | 1 | - |
| **v2 on NTI-58 (`8439687e`), held out** | **checked** | 8 | **8** | **8** |
| | **reached** | 8 | **8** | - |
| | assumed | 1 | 0 | - |
| | unexplained | 1 | 0 | - |

- `checked` is reliable: 18/18 mutants caught across both diffs, 17 by the very test the outline named.
- v1 over-warned: 8 of 10 symbols without a test name were covered indirectly. The `reached` mark fixed that, and
  on the held-out diff it was right 8/8, while both remaining symbols (`assumed`, `unexplained`) really were untested
  (their mutants survived).
- Outline sizes (v2): NTI-84 13 checked / 35 reached / 9 assumed / 10 unexplained symbols; NTI-58 11 / 21 / 4 / 12.
  The reviewer's "look here first" list shrinks from 67 to 19 symbols and from 48 to 16.

## Decision

Build it as new plan row **`NTI-108`**: an explain outline in the Develop board and `nexus` CLI (for example
`nexus explain BASE..HEAD`), using the person's own git only to produce the patch from a trusted folder (the NTI-85
rule: never run git on an untrusted repository), with the outline above, links from each row to the code and the
test, and the same mutation check available as an opt-in "prove the marks" button. The owner first reviews the
NTI-84 outline (`NTI-PC-53`); its feedback shapes the layout before the build.

## Built (2026-12-13)

`NTI-108` moved the prototype into the library module `nexus_codescan::explain` and added `nexus explain`
([feature page](../features/explain-outline.md)). The example above now wraps the library; on both study diffs it,
the prototype and `nexus explain BASE..HEAD` give the same handles and marks (run
`2026-12-13_030001Z_explain-outline-parity_7301dcc`). The library takes symbols in scan order, so its outline is the
same on every run (the prototype iterated a hash map: which 3 of more than 3 naming tests it listed could vary).

Held-out check of the built version (the `NTI-108` gate): on the `NTI-106` commit `80506193`, every changed function
of `nexus-pq-sign` mutated: checked 15/16 caught (13 by the named test), reached 7/7, assumed 0/1; checked + reached
95.7% (run `2026-12-13_030625Z_explain-outline-mutation_bba883f`).

## Limitations

- Name matching, not a type-aware call graph: a common name can make a false `checked`/`reached` (generic names
  like `new` or `name` need their type in the same test); macros and trait dispatch are invisible.
- Rust only for the mutation check; Python/JS/Go symbols get marks but were not measured.
- 38 mutants over two diffs, both written by the same author (Claude) in the same style.
- "Explained" means named somewhere, not that the explanation is right.

## Reproduce

```sh
cargo build --release -p nexus-codescan --example nti53_explain_diff
git diff --unified=0 8439687e^ 8439687e > /tmp/d.patch; git log -1 --format=%B 8439687e > /tmp/m.txt
git worktree add --detach /tmp/tree 8439687e
./target/release/examples/nti53_explain_diff --diff /tmp/d.patch --root /tmp/tree --message /tmp/m.txt \
  --json /tmp/marks.json > /tmp/outline.md
python3 -I scripts/research/nti53_mutation_check.py --marks /tmp/marks.json --tree /tmp/tree \
  --crates nexus-catdb --sample 10 --target target/nti53 --out /tmp/mut.json
```
