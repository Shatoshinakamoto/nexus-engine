# `csh_update_check.sh`: a newer version of an installed community item (CSH-47)

`scripts/real/csh_update_check.sh` installs and uses a skill and a quorum, lists a newer version of both, and follows
the whole way with the real `nexus-runtime`, `nexus-share` and `nexus share` commands (see
[features/community-sharing-hub.md](../features/community-sharing-hub.md), section 4i). Its two questions: does anything
change before the person asks for it, and are the shown lines the whole truth? Security references: CWE-22, CWE-150,
CWE-306, CWE-345, CWE-451, CWE-829, NIST CM-3, NIST CM-11, NIST SI-7.

## Synopsis

```
bash scripts/real/csh_update_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN NEXUS_BIN
```

Privileges: an ordinary user (never root). No GPU, no model. No network beyond loopback port 18440. Everything is
written to a private temporary folder that is removed on exit; `HOME` and the community folder point into it for the
run, so your own settings, keys and items are not touched. The management token and the signing keys are made for the run.

## Arguments

| Name | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `NEXUS_RUNTIME_BIN` | path | required | a built `nexus-runtime` | announces and compares the versions | started with `serve` on loopback only |
| `NEXUS_SHARE_BIN` | path | required | a built `nexus-share` | packs and installs | signs with throwaway keys |
| `NEXUS_BIN` | path | required | a built `nexus` (`cargo build -p claude-rust-core --bin nexus` inside `claude-rust/`) | `nexus share updates`, `changes`, `use`, `remove` | gets the token through the environment |

The script takes no flags and reads no settings from the environment. It needs `bash`, `curl`, `python3` (standard
library only) and the usual core utilities.

## What it checks

1. No notice while nothing newer is listed.
2. A version 9.0.0 of the same name by another key is not announced.
3. A listed 1.1.0 by the same key is announced. Before the download only names and sizes are known. Nothing is fetched,
   and the skill in use stays the same file.
4. After the install the new script, the changed licence and a character that nobody can see are named. Applied to the
   old file, the shown lines give exactly the new file.
5. `use` puts the newer versions into the place of the older ones. The quorum was changed by the person before: that
   copy is kept as `mine-council-1`, and the answer says so.
6. Refused: the way back and another key's package (422), an unknown item (404), a path (422), and no token (401 or 403).

## Exit codes and output

- `0` and a last line `PASS`: every check passed. Each check prints `ok <name>`; the texts of `updates` and `changes`
  are printed too.
- `1`: the first failed check prints `FAIL <name>` with the answer and the end of the runtime's log.

## Example

```bash
cargo build -p nexus-runtime --bin nexus-runtime -p nexus-share --bin nexus-share
(cd claude-rust && cargo build -p claude-rust-core --bin nexus)
bash scripts/real/csh_update_check.sh target/debug/nexus-runtime target/debug/nexus-share claude-rust/target/debug/nexus
```

## Troubleshooting

- Port 18440 is in use: stop the other program, or wait for an earlier run of this script to end.
- `FAIL listed ...: 401`: the runtime on the port is not the one of this run; stop it.

Test evidence: [`2026-12-26_143421Z_share_5231bc4`](../../HistoryTest/runs/2026-12-26_143421Z_share_5231bc4/RUN.md)
(pass, 35 checks).
