# `nexus-runtime diag-collect`

Collects the public diagnostics summaries (DIAG-6) that NEXUS nodes share on the swarm with `share_diag`, under hard
caps, into a new folder. Feature page: [public-diagnostics.md](../features/public-diagnostics.md).

```
nexus-runtime diag-collect --out DIR [--seconds N] [--max-files N] [--max-bytes N] [--max-per-node N]
                           [--settings FILE] [--lan-port PORT]
```

Privileges: an ordinary user. It opens a UDP socket for the swarm; no admin rights.

## Options

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--out` | path | required | a folder that does not exist or is empty | where reports, `summary.json` and `collect-log.json` go |
| `--seconds` | integer | `120` | 1..=3600 | how long to collect |
| `--max-files` | integer | `1000` | 1..=100000 | most report files kept; collection stops when reached |
| `--max-bytes` | integer | `67108864` (64 MiB) | 1..=1073741824 | most bytes of report files kept; collection stops when reached |
| `--max-per-node` | integer | `4` | 1..=64 | most reports kept from one node (limits one node's weight) |
| `--settings` | path | per-user `swarm.json` | a swarm settings file | only its STUN, rendezvous and relay lists are used; its switches are ignored |
| `--lan-port` | integer | swarm default | UDP port | listen for LAN adverts on another port (labs) |

The caps cannot be switched off; out-of-range values are refused.

## Security

- Joins the swarm with a throw-away identity and only the `share_diag` switch on (never seeds, trains or runs
  inference), so a collection is not tied to the computer's swarm id (NIST AC-3).
- Every summary is untrusted: size cap, strict typed parse, allow-lists and ranges; refused ones are only counted by
  reason. Saved files are re-serialized from the checked value, named `<sha256>.json` by the collector, created new
  (never overwrite) in `DIR/reports/` (CWE-20, CWE-22, CWE-73, CWE-400).
- The swarm state folder `DIR/swarm-state/` holds nothing of value; delete it with the folder.

## Output

- `DIR/reports/<sha256>.json`: one valid `nexus-public-diag/1` summary each.
- `DIR/summary.json`: `nexus-public-diag-summary/1` counts per OS, CPU type, RAM and thread range; spread of tokens/s
  medians; slice-load wrong-read totals (multi-worker vs single-worker).
- `DIR/collect-log.json`: the caps, files and bytes kept, duplicates, refusals by reason, reports over the per-node
  cap, the cap that ended the run (`max_files`, `max_bytes` or `seconds`), and the number of nodes.
- Standard output: the folder, log and summary as JSON.

Exit code: 0 on success (also when nothing was found); non-zero for a bad option, an unusable folder or a swarm that
cannot start.

## Examples

```sh
nexus-runtime diag-collect --out ./diag-today
nexus-runtime diag-collect --out ./diag-long --seconds 1800 --max-files 20000 --max-bytes 536870912
nexus-runtime diag-collect --out ./lab --seconds 30 --lan-port 47100 --max-per-node 1
```
