# `scripts/local_http_reviewed.txt`

The reviewed places where shipped code may use a general HTTP client, one that obeys proxy settings and follows
redirects. Read by [`scripts/check_local_http.py`](../commands/check-local-http.md) in CI.

## Format

One line per file: `path | number of uses | kind | reason`. Lines that start with `#` are notes.

| Kind | Meaning |
|---|---|
| `internet` | The server is on the internet or another machine |
| `mixed` | Either one; the reason says how a local address is protected |
| `shared` | The shared local-only client itself |

A reason has at least 20 characters. An incomplete or repeated line stops the check (exit 2).

## Entries

The file holds the reason for each entry. All of them were added on 2026-12-22 by the privacy check of the HTTP clients.
Five are the shared clients. The others are model hubs and downloads, public lists, remote agents, the site crawler, and
the P2P-AI home and gateway clients, which already use no proxy and no redirect.

## Changing it safely

1. Never add code that talks only to this computer: use the shared client ([local-only HTTP](../features/local-only-http.md)).
2. For internet code, say in the reason what is sent and to whom. Raise the number only for uses you have read.
3. Review a new line like a firewall rule. An entry for local code hides exactly the fault this list exists for (CWE-200).

The [network-I/O allowlist](egress-allowlist.md) is the wider list: which files may use the network at all.
