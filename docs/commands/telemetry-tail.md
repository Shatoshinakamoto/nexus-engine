# `nexus-runtime telemetry tail`

Prints the shared fourth mode telemetry bus of a running `nexus-runtime serve`, one line per event. It is the
terminal twin of the desktop **Runtime > Live telemetry** tab (both read `GET /v1/nexus/telemetry/recent`).
Added 2026-12-08. Code: `crates/nexus-runtime/src/telemetry_tail.rs`. Feature page:
[telemetry-stream.md](../features/telemetry-stream.md).

## Synopsis
```text
nexus-runtime telemetry tail [--source runtime|db] [--url URL] [--topics a,b] [--interval-ms N] [--polls N] [--stats]
```

**Privileges:** none. Runs as a normal user; it only makes HTTP GET requests to the runtime.

## Options
| Flag | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--source` | `runtime` or `db` | `runtime` | `runtime`, `db` | Which bus to read: the runtime's shared bus (`/v1/nexus/telemetry/recent`) or the SQLite-NX database bus on nexus-proxy (`/v1/nexus/db/telemetry/recent`, needs `NEXUS_SQLITE_NX=1`; fourth mode CAP-1286..1293) | The path is fixed per source, never operator text, so the token cannot be sent to another route (CWE-20). |
| `--url` | URL | `http://127.0.0.1:11436` (`--source db`: `http://127.0.0.1:11435`) | `https://...`, or `http://` to 127.0.0.1, ::1, localhost | Runtime base URL | Plain http to any other host is refused, so the token never crosses a network in clear text (NIST SC-8, CWE-319). `user:pass@` in the URL is refused (CWE-522). |
| `--topics` | text | empty (all topics) | up to 32 names `[a-z0-9_.:-]{1,64}`, comma-separated | Topic filter | Checked before any request (CWE-20). |
| `--interval-ms` | integer | `500` | clamped to 100..60000 | Time between polls | The clamp prevents a busy loop against the server (CWE-400). |
| `--polls` | integer | none (run until Ctrl+C) | 1.. | Stop after this many polls | - |
| `--stats` | switch | off | - | Also print the bus counters after each page with events | - |

## Environment variables
| Name | Purpose |
|---|---|
| `NEXUS_MANAGEMENT_TOKEN` | The runtime's management token, sent as `Authorization: Bearer`. Read only from the environment (never a flag), so it does not show in the process list (CWE-214). Never printed. Leave it unset only for a runtime started without a token on loopback. |

## Output
```text
     412 mesh.acl peer-a epistemic 1 / 1 done
     413 mesh.noise conn-7 progress 1184
     414 cognitive_git.merge br-2 progress 3 / 10 (+4 coalesced)
lagged: 120 events left the ring before they were read
stats: published 950 delivered 802 coalesced 148 dropped 0
```
Columns: sequence number, topic, id, kind (`progress`, `coverage`, `epistemic`), value (`/ total` when known),
`done` when the operation finished, and how many updates were coalesced into this one (60 Hz limit). A topic or id
that fails the name allow-list is printed as `?`, so a hostile server cannot write terminal escape codes (CWE-150).
The first poll prints what is still in the runtime's 4096-event ring (at most 500), later polls only newer events.

## Exit codes
| Code | Meaning |
|---|---|
| 0 | `--polls` reached |
| 1 | bad `--url` / `--topics`, runtime unreachable, 401/403 (token missing or wrong), other HTTP error, page over 1 MiB or not a telemetry page |

Error messages never echo the server's body (CWE-209).

## Examples
```bash
# Everything, from a local runtime started without a token
nexus-runtime telemetry tail

# Private mesh topics with counters, token from the environment
export NEXUS_MANAGEMENT_TOKEN=...   # from your secrets store, not typed into history
nexus-runtime telemetry tail --topics mesh.noise,mesh.acl,mesh.sync --stats

# SQLite-NX database topics (twin syncs and hybrid queries) on the local proxy
nexus-runtime telemetry tail --source db --topics db.twin_sync,db.hybrid

# One snapshot for a script
nexus-runtime telemetry tail --topics cognitive_git.merge --polls 1

# A remote node over TLS
nexus-runtime telemetry tail --url https://node.example:8443 --topics latent_bus.exchange --interval-ms 2000
```
