# `scripts/cli_golden.py`

Golden outputs of the command line reports (row OMS-E7): runs `nexus-sheet print`, `nexus-bench block` and
`nexus explain` on small committed inputs and compares every byte with `tests/golden/cli/NAME.expected`.

```text
python3 -I scripts/cli_golden.py [--bins DIR]... [--only TOOL]... [--write]
```

Privileges: none. No network. The programs must be built first.

| Option | Type, default | Meaning |
|---|---|---|
| `--bins DIR` | folder, repeatable; default `target/debug` and `claude-rust/target/debug` | Where the built programs are. Only these folders are searched, never `PATH` (CWE-427) |
| `--only TOOL` | `nexus`, `nexus-bench`, `nexus-sheet`; repeatable; default all | Run only this program's cases |
| `--write` | switch, off | Rewrite the `.expected` files. Look at the diff before you commit: this accepts whatever the program prints now |

Exit codes: `0` all equal or written, `1` a difference or a failed run, `2` wrong usage or a program that is not built (a
missing program is never counted as a pass). Output: one line per case and a unified diff for a mismatch.
Environment variables read: none; the programs get only `PATH` and the temporary-folder variables.

```sh
# Basic: compare everything with the debug builds.
python3 -I scripts/cli_golden.py
# Common: accept a wanted change of the benchmark block, then review it.
python3 -I scripts/cli_golden.py --only nexus-bench --write && git diff tests/golden/cli
# As in CI, with the release builds.
python3 -I scripts/cli_golden.py --bins target/release --only nexus-sheet --only nexus-bench
```

## Files in `tests/golden/cli/`

| File | What it is | Added |
|---|---|---|
| `*.expected` | Expected output, one per case of the table in the script | 2026-12-26, OMS-E7 |
| `records/*.json` | Three signed test records from `crates/nexus-bench/tests/data/evidence-vectors.json` (public vectors, no private key) | 2026-12-26, OMS-E7 |
| `explain.patch`, `explain/` | A small made-up change with one tested and one untested function | 2026-12-26, OMS-E7 |

To add a case: add its input and one line in `CASES`, run `--write`, review the new file. The files keep LF line ends
([`.gitattributes`](../files/gitattributes.md)). Tests of the script: `python3 -I scripts/test_cli_golden.py`.
CI runs it after the builds of the Rust job and of the desktop job ([workflow](../configuration/ci-workflow.md)).
