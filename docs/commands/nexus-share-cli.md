# `nexus share` — community packages from the main NEXUS CLI (CSH-11)

**Purpose.** One front door to the community sharing hub from the `nexus` terminal program. Network actions
(status, seed, fetch) go to the local NEXUS runtime's share routes; packaging, signing, search, preview and LoRA fit
are handed to the [`nexus-share`](nexus-share.md) tool. Code: `claude-rust/core/src/share_cli.rs`. Feature page:
[community sharing hub](../features/community-sharing-hub.md).

**Synopsis.**

```
nexus share status [--runtime URL]
nexus share seed NAME [--runtime URL]
nexus share fetch MANIFEST.json [--runtime URL]
nexus share <pack|verify|install|inspect-lora|profile|fit|cid|index-add|index-merge|search|show|snapshot|preview|lease|availability|vote|votes|away|recruit> ...
nexus share help-tool
```

**Privileges.** Normal user. No files are written by the network commands themselves (the runtime writes under its
`swarm/share/` folder). The tool commands write only where their options say.

## Commands

| Command | What it does | Runtime route |
|---|---|---|
| `status` | Seeding store use and cap, package folders ready to seed, installed packages, the last fetch's state and result | `GET /v1/nexus/swarm/share/status` |
| `seed NAME` | Verifies `swarm/share/packages/NAME/` (signed manifest, CAR root = signed root) and adds its blocks to the seeding store | `POST /v1/nexus/swarm/share/seed` |
| `fetch MANIFEST.json` | Sends the signed manifest text; the runtime fetches the package from community seeders and installs it in `swarm/share/installed/<manifest CID>/` (answers 202; follow with `status`) | `POST /v1/nexus/swarm/share/fetch` |
| `pack`, `verify`, `install`, `inspect-lora`, `profile`, `fit`, `cid`, `index-add`, `index-merge`, `search`, `show`, `snapshot`, `preview`, `lease`, `availability`, `vote`, `votes`, `away`, `recruit` | Passed unchanged to `nexus-share` (beside `nexus`, else on PATH); see [nexus-share](nexus-share.md) for every flag | none |
| `help-tool` | Shows `nexus-share --help` | none |

## Options

| Option | Type | Default | Description | Security |
|---|---|---|---|---|
| `--runtime URL` | URL | `http://127.0.0.1:11435` | Runtime address for status/seed/fetch | Only loopback `http` or `https` are accepted, and no user name or password in the URL, so the management key never crosses a network in clear text (CWE-319). |
| `-h`, `--help` | flag | | Help | |

`NAME` must be a plain folder name (`A-Z a-z 0-9 . _ -`, at most 100, no leading dot); the runtime checks it again.
`MANIFEST.json` is read up to 256 KiB and sent as text; the runtime verifies its signature.

## Environment

| Variable | Meaning |
|---|---|
| `NEXUS_API_KEY` | The runtime's management key, sent as a bearer token. Never a flag, never stored or printed. |

## Exit codes and output

`0` success (the runtime's JSON answer is printed); `1` refused or failed (runtime error text, missing tool,
unreadable manifest); `2` usage error. Tool commands return the tool's own exit code.

## Security

- The helper tool is started with an argument list, never through a shell (CWE-78).
- Answers are capped at 1 MiB and requests time out after 30 s (CWE-400); redirects are not followed and no proxy
  is used for the runtime call.
- The runtime routes need the management token and work only with `share_community` on (NIST AC-3).

## Examples

```bash
# Basic: what is seeded and installed.
NEXUS_API_KEY=... nexus share status
# Common: pack an adapter into the packages folder, then seed it.
nexus share pack ./my-adapter --out ~/.nexus/swarm/share/packages/my-adapter --kind lora --name my-adapter \
  --version 1.0.0 --title "My adapter" --summary "What it does." --licence Apache-2.0 --key-dir ~/.nexus/share-keys
NEXUS_API_KEY=... nexus share seed my-adapter
# Advanced: fetch someone's package by its signed manifest, from a runtime behind https.
NEXUS_API_KEY=... nexus share fetch ./their-manifest.json --runtime https://my-node.example:11435
nexus share fit --adapter ~/.nexus/swarm/share/installed/<cid> --model ~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf
```

## Test evidence

Unit tests `share_cli::tests` (URL rules, request plans, refusals, manifest cap) and the built binary's help and
URL refusal: [2026-12-21_102448Z_share-cli_e0dd5e9](../../HistoryTest/runs/2026-12-21_102448Z_share-cli_e0dd5e9/RUN.md)
(pass). Not yet run against a live runtime with `share_community` on (the routes are covered by the runtime's lab
test, see the feature page).
