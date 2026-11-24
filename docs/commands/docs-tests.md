# `scripts/docs-tests.py` - run the five documentation tests directly

**Purpose.** This script runs the repository's documentation tests without building the product, as a quick check after a docs-only change. The tests are `T1-F20-01`, `T1-F20-02`, `T1-F20-03`, `T2-F20-03` and `T2-F20-04` in `tests/e2e/`. They need only the repository root, so the script calls them as plain functions with a small stand-in context. The full suite still runs through `python3 tests/e2e/run_e2e.py`.

**Synopsis.**

```
python3 scripts/docs-tests.py [REPO_ROOT]
```

**Privileges.** An ordinary user. It needs no network and starts no processes. It needs Python 3.9 or newer.

## Tests it runs

| Test | What it checks |
|---|---|
| `T1-F20-01` | The core docs files exist and the specs are mirrored. |
| `T1-F20-02` | Every feature page has the seven required sections. |
| `T1-F20-03` | `docs/commands`, `docs/configuration` and `docs/files` each hold at least one page, and no page is nearly empty. |
| `T2-F20-03` | A static scan finds no hard-coded secrets. |
| `T2-F20-04` | Every relative link in `docs/` resolves, and the index is complete. |

## Arguments and options

| Argument | Type, default | What it does |
|---|---|---|
| `REPO_ROOT` | path, default the repository that contains the script | The repository whose docs are checked and whose `tests/e2e` package is imported. |

There are no options, and no environment variables are read.

## Output and exit codes

The script prints one line per test: `PASS <name>`, or `FAIL <name> :: <error>`, with the error cut to 300 characters. Every test runs, even after one fails.

| Exit code | Meaning |
|---|---|
| 0 | All five tests pass. |
| 1 | At least one test failed. |

## How it is secure

- **Read-only.** The tests only read files (NIST SP 800-53 CM-7).
- **Trusted imports only.** Only the given repository's own `tests/e2e` package is put on the import path (CWE-427). Do not point `REPO_ROOT` at a repository you have not reviewed, because its test code runs.

## Examples

```
# From the repository root
python3 scripts/docs-tests.py

# For another checkout
python3 scripts/docs-tests.py /path/to/nexus-engine
```

## Related

- [`unx-plan-check.md`](unx-plan-check.md): the plan's own consistency check.
- `python3 scripts/coverage-audit.py --check`: the scope coverage audit, run with the docs tests before a docs PR.
