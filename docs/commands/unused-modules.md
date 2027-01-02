# `scripts/unused-modules.py`

Finds engine modules that no program, route or page uses, and checks that each one says so. A module can have good tests
and still give a person nothing, and a roadmap row that says "done" because of it is only half true (row PRC-78 in
[the closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md)). It needs Python 3.9 or later, no packages and no special
rights.

```
python3 -I scripts/unused-modules.py [--check]
```

| Option | Default | What it does |
|---|---|---|
| none | | prints every such module with its size and whether it is marked |
| `--check` | off | fails when a module lacks the line, or still has it although something uses the module now. CI runs this |
| `-h`, `--help` | | shows the options |

Exit codes: `0` fine; `1` a line is missing or outdated; `2` there is no `crates/` folder, or a wrong option. No environment
variables are read. A run takes about 20 seconds.

## The line in the header

It stands within the first 12 lines of the file:

```
//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
```

When CI reports your new module, call it from a route, a page or another module. If that comes later, add the line and
leave the roadmap row open or partial. When you connect a module, remove the line.

## What counts as use

The name of the module in the code of any other Rust file under `crates`, `claude-rust`, `benchmarks` or `research`.
Comments, tests, benches and examples do not count, nor does the `mod` line itself. The script misses a module that is used
only by another unused module, and one whose name also occurs elsewhere with another meaning.

## Security

Read-only, no network, starts no program. Links are not followed (CWE-59) and a source file over 8 MB is refused (CWE-400).

The modules of today: [list](../qa/unused-modules-2026-12-26.md).
