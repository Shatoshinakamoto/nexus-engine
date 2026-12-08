# `nexus-artex` — opt-in CLI for the arm's-length ARTEX adapter

`nexus-artex` lets a developer drive their **own, separately installed** ARTEX pentesting console
from the terminal, without writing Rust. It is a thin client over `crate::artex`: it only talks to
the ARTEX endpoint the developer configured, bundles nothing offensive, and runs nothing itself.
ARTEX owns scope rules and the human-approval gate on every active/offensive step. It is **not**
part of the P2P-AI network.

**Required privileges:** none (runs as the developer; no root). It fails closed unless the adapter
is enabled and configured.

## Synopsis

```
nexus-artex <status|health|engagement|findings|install> [flags]
```

## Environment (read, never printed)

| Variable | Required for | Meaning |
|---|---|---|
| `NEXUS_ARTEX` | everything except `--help` | master switch; must be `1` |
| `NEXUS_ARTEX_ENDPOINT` | health/engagement/findings | base URL of your ARTEX server, e.g. `http://127.0.0.1:8787` |
| `NEXUS_ARTEX_TOKEN` | health/engagement/findings | ARTEX API bearer token (from a secrets manager) |
| `NEXUS_ARTEX_AUTHORIZED` | engagement | the engagement/authorization you hold; stamped on every created task |
| `NEXUS_ARTEX_INSTALL` | install | must be `1` to allow downloading |

## Subcommands and flags

- `status` — prints `{enabled, configured, endpoint}`. No flags. Never prints the token.
- `health` — pings `GET /api/health` on your ARTEX. No flags.
- `engagement` — creates a task on your ARTEX (`POST /api/tasks`).
  - `--name <string>` (required) — engagement name.
  - `--goal <string>` (required) — goal in your words.
  - `--target <host|url>` (required, repeatable) — an in-scope target you are authorized to test.
- `findings` — lists findings (`GET /api/exploration/findings`), read-only. No flags.
- `install` — downloads and SHA-256-verifies your own pinned ARTEX release, then writes it; it does
  **not** extract or run it. Requires `NEXUS_ARTEX_INSTALL=1`.
  - `--repo <owner/repo>` — your chosen ARTEX source (validated; github.com only).
  - `--tag <tag>` — release tag.
  - `--asset <filename>` — exact asset file name.
  - `--sha256 <hex>` — required 64-hex expected digest (no unverified downloads; CWE-494 / SI-7).
  - `--out <path>` — output file (written `0600` on Unix).

## Exit codes

`0` success; `1` on any adapter error (disabled/unconfigured, authorization missing, invalid input,
upstream/transport error, or SHA-256 mismatch). Error text is the adapter's fixed message and never
contains the token.

## Security notes

- Deny by default (NIST CM-7/AC-3): fails closed unless the switch + full config are present.
- Token is read from the environment and never printed or logged (CWE-522/532).
- `install` verifies integrity before writing and never executes the artifact (CWE-494, NIST SI-7).
- Authorized engagements only. The `--target` values are yours to be authorized for; ARTEX enforces
  scope and approvals.

## Examples

```bash
# Is it on?
NEXUS_ARTEX=1 NEXUS_ARTEX_ENDPOINT=http://127.0.0.1:8787 \
NEXUS_ARTEX_TOKEN=$(cat ~/.secrets/artex) nexus-artex status

# Create an authorized engagement
NEXUS_ARTEX=1 NEXUS_ARTEX_ENDPOINT=http://127.0.0.1:8787 \
NEXUS_ARTEX_TOKEN=$(cat ~/.secrets/artex) NEXUS_ARTEX_AUTHORIZED="PO-2026-114" \
nexus-artex engagement --name "staging web" --goal "assess staging auth" \
  --target staging.example.com --target api.staging.example.com

# Download your own pinned ARTEX build and verify it
NEXUS_ARTEX_INSTALL=1 nexus-artex install --repo baarai/artex --tag v1.2.3 \
  --asset artex-linux-amd64.tar.gz --sha256 <64-hex> --out ./artex.tar.gz
```
