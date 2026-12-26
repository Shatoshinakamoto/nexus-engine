# `nexus teleport`: move a git checkout to another of your machines

Status: the engine half of SHP-18, built 2026-12-26. Plan: [Sheprd concepts](../roadmap/SHEPRD-CONCEPTS-PLAN.md).

## Purpose

Takes a git checkout, with unpushed commits and uncommitted changes, to another machine of yours, and asks your
gateway which machine fits a job best. NEXUS does not do the work itself: it starts the P2P-AI node program that it
already uses to join a gateway, and hands it your terminal.

## Synopsis

```
nexus teleport pack|send|accept|unpack|confirm|status [--teleport-... --fleet-... --relays-... arguments]
nexus teleport where [--fleet-label L] [--fleet-model M] [--fleet-min-vram-gb N] [--fleet-log FILE] [--json]
nexus teleport --help
```

Needs no administrator rights. The arguments after the action are those of `p2p-node --teleport-op` and
`p2p-node --fleet-op dispatch`; every one of them is described in the P2P-AI network repository, pages
`docs/commands/p2pnode-teleport.md` and `docs/commands/p2pnode-fleet.md`.

| Action | What it runs | What it does |
|---|---|---|
| `pack` | `--teleport-op pack` | Scans for secrets, shows what would leave, asks, and writes a pack file |
| `send` | `--teleport-op send` | The same and sends it to the other machine |
| `accept` | `--teleport-op accept` | The inbox on the receiving machine; needs `--teleport-accept on` |
| `unpack` | `--teleport-op unpack` | Turns a pack file into a new folder |
| `confirm` | `--teleport-op confirm` | Reads the receipt that came back |
| `status` | `--teleport-op status` | What was sent and confirmed |
| `where` | `--fleet-op dispatch` | Names the machine that fits best; starts nothing |

## Arguments, environment and exit codes

* Only `--teleport-*`, `--fleet-*` (not `--fleet-op` or `--teleport-op`), `--relays-*`, `--allow-private-relay`,
  `--config` and, with `where`, `--json` are passed on. Single-dash spellings are refused.
* `NEXUS_SUPERVISOR_DIR`: absolute folder of `p2p-node`; without it, the folder of `nexus`. It is never searched for
  in `PATH`. On Unix neither the program nor the folder may be writable by group or others.
* `NEXUS_P2P_NODE_DIR`: folder of `node.json`, used when neither `--config` nor `--fleet-key` is given (not for
  `status`).
* Exit code: that of the node program; 2 when `nexus` refuses or cannot start it.

## How it is secure

* The program gets an argument list, no shell (CWE-78), and only the arguments listed above (CWE-88).
* It comes from one folder that others cannot change (CWE-426, CWE-427).
* An agent's terminal or a test run cannot start it, because it sends files to another machine (OWASP LLM06).
* The secret scan, the list of what leaves and the typed yes are the node program's own.
* `--teleport-yes` passes through: a person who adds it answers yes beforehand.

## Examples

```
nexus teleport where --fleet-log fleet.json --fleet-model qwen2.5:7b
nexus teleport pack --teleport-from ./project --teleport-to DEVICE_ID --teleport-file ../project.teleport --fleet-log fleet.json
nexus teleport unpack --teleport-file project.teleport --teleport-into ~/work --fleet-log fleet.json
```

## Limitations

* It needs the P2P-AI node program; NEXUS does not ship it.
* The way between machines is that program's tunnel or relays, not `nexus-swarm` as the plan first named.
* Not tried on Windows yet.
