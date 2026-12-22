# `nexus share` — community packages from the main NEXUS CLI (CSH-11, CSH-46, CSH-48)

**Purpose.** One front door to the community sharing hub from the `nexus` terminal program. Network actions
(status, seed, fetch) and the actions on installed items (installed, use, stop, remove) go to the local NEXUS
runtime's share routes; packaging, signing, search, preview and LoRA fit are handed to the
[`nexus-share`](nexus-share.md) tool. Code: `claude-rust/core/src/share_cli.rs`. Feature page:
[community sharing hub](../features/community-sharing-hub.md).

**Synopsis.**

```
nexus share status [--runtime URL]
nexus share seed NAME [--runtime URL]
nexus share fetch MANIFEST.json [--runtime URL]
nexus share installed [--runtime URL]
nexus share use MANIFEST.json|CID [--model ID] [--runtime URL]
nexus share stop CID [--model NAME] [--runtime URL]
nexus share remove CID [--runtime URL]
nexus share <pack|verify|install|inspect-lora|profile|fit|cid|index-add|index-merge|search|show|snapshot|preview|lease|availability|vote|votes|away|recruit> ...
nexus share help-tool
```

**Privileges.** Normal user. No files are written by the runtime commands themselves: the runtime writes under its
`swarm/share/` folder, and `use` makes it write a prepared adapter, a quorum or a copy of a skill (see
[the feature page](../features/community-sharing-hub.md)). The tool commands write only where their options say.

## Commands

| Command | What it does | Runtime route |
|---|---|---|
| `status` | Seeding store use and cap, package folders ready to seed, installed packages, the last fetch's state and result | `GET /v1/nexus/swarm/share/status` |
| `seed NAME` | Verifies `swarm/share/packages/NAME/` (signed manifest, CAR root = signed root) and adds its blocks to the seeding store | `POST /v1/nexus/swarm/share/seed` |
| `fetch MANIFEST.json` | Sends the signed manifest text; the runtime fetches the package from community seeders and installs it in `swarm/share/installed/<manifest CID>/` (answers 202; follow with `status`) | `POST /v1/nexus/swarm/share/fetch` |
| `installed` | Lists the installed items (address, kind, name, version, publisher, size, warnings), what uses each one, and the last `use` request | `GET /v1/nexus/swarm/share/installed` |
| `use MANIFEST.json\|CID` | Uses an installed item: fits an adapter to the model named with `--model`, adds a quorum to the quorum list, copies a skill to the skills folder, or shows a model in My Models. Waits until the runtime has finished and prints the result | `POST /v1/nexus/swarm/share/use`, then `GET .../installed` every 2 s; for a CID first `GET .../manifest?cid=` |
| `stop CID` | Stops using an item. Its files stay installed, so `use` brings it back | `POST /v1/nexus/swarm/share/stop` |
| `remove CID` | Stops every use of an item, then deletes its installed copy. There is no question first | `POST /v1/nexus/swarm/share/remove` |
| `pack`, `verify`, `install`, `inspect-lora`, `profile`, `fit`, `cid`, `index-add`, `index-merge`, `search`, `show`, `snapshot`, `preview`, `lease`, `availability`, `vote`, `votes`, `away`, `recruit` | Passed unchanged to `nexus-share` (beside `nexus`, else on PATH); see [nexus-share](nexus-share.md) for every flag | none |
| `help-tool` | Shows `nexus-share --help` | none |

## Options

| Option | Type | Default | Description | Security |
|---|---|---|---|---|
| `--runtime URL` | URL | `http://127.0.0.1:11435` | Runtime address for every command that has a route above | Only loopback `http` or `https` are accepted, and no user name or password in the URL, so the management key never crosses a network in clear text (CWE-319). |
| `--model ID` (`use`) | text, 1 to 255 bytes | none | For an adapter, and required there: the file name of the model to use it with, for example `qwen2.5-0.5b-instruct-q4_k_m.gguf`. Leave it out for every other kind | The runtime uses the adapter only with a model it was shown to fit (grade `exact`, `same_weights` or `compatible_variant`), whatever is named here (CWE-602). |
| `--model NAME` (`stop`) | text, 1 to 255 bytes | every model | For an adapter: stop only for this model. The name is the `target` that `installed` shows | Control characters are refused (CWE-20). |
| `-h`, `--help` | flag | | Help | |

`NAME` must be a plain folder name (`A-Z a-z 0-9 . _ -`, at most 100, no leading dot); the runtime checks it again.
`MANIFEST.json` is read up to 256 KiB and sent as text; the runtime verifies its signature.
`CID` is the address of an installed item as `installed` and `nexus-share cid` print it: `bafkrei` and 52 more
characters. An argument of `use` in exactly that form is always read as an address; anything else is a file.

## Environment

| Variable | Meaning |
|---|---|
| `NEXUS_API_KEY` | The runtime's management key, sent as a bearer token. Never a flag, never stored or printed. |

## Exit codes and output

`0` success (the runtime's JSON answer is printed); `1` refused or failed (runtime error text, missing tool,
unreadable manifest); `2` usage error. Tool commands return the tool's own exit code.

`use` prints one line of JSON when the item is in use, for example
`{"kind":"lora","layers":168,"model":"qwen2.5-0.5b-instruct-q4_k_m","rank":16,"state":"applied","strongest_percent":6.7,...}`.
`state` is `applied`, or `next_load` when the model must be loaded again first. The progress note goes to standard
error, so the output can be read by a script. `use` ends with exit code `1` when the item was not used, when the
runtime does not answer three times in a row, or after 30 minutes; in the last two cases the runtime goes on, and
`installed` shows how it ended.

The reason of a refusal is a code, sometimes with a detail after a colon:

| Code | Meaning |
|---|---|
| `not_installed`, `withdrawn`, `files_changed` | The item is not installed, was withdrawn by the hub's authority (it can only be stopped and removed), or its files differ from the signed list |
| `busy` | Another item is being prepared. Try again when it is done |
| `needs_model`, `bad_model`, `no_such_model`, `model_unreadable` | An adapter needs `--model`; the name is not valid, not installed, or its file cannot be read |
| `does_not_fit:GRADE` | The adapter has no proven fit with this model (`nexus share fit` explains the grades) |
| `too_strong:PERCENT` | One layer would change by more than 50 percent, which usually means a damaged or wrongly scaled adapter |
| `no_use_for_kind`, `name_taken`, `not_in_use`, `no_room`, `no_identity`, `use_failed` | This kind cannot be used yet, the name is taken, there is nothing to stop, no room, the runtime's signing key cannot be read, or an unexpected failure (see the runtime's log) |
| `option_unsupported:OPTION`, `base_changed_by_training:METHOD`, `not_plain_lora`, `layer_...`, `shape_mismatch`, `rank_...`, `adapter_...`, `bad_adapter_config:FIELD`, `bad_strength`, `row_order_unknown`, `too_many_layers`, `update_refused:CODE` | The adapter cannot be carried over exactly, so it is not used at all |

## Security

- The helper tool is started with an argument list, never through a shell (CWE-78).
- Answers are capped at 1 MiB and requests time out after 30 s (CWE-400); redirects are not followed and no proxy
  is used for the runtime call.
- The runtime routes need the management token (NIST AC-3). Seed and fetch work only with `share_community` on.
- `use`, `stop` and `remove` are commands you type, so they do not ask again. The desktop app shows what will change
  and asks before it uses or removes an item.
- An address is checked character by character before it is put into a URL (CWE-74). A refusal is printed without
  control and direction characters and cut after 2,000 characters, because it can repeat names out of a stranger's
  file (CWE-150).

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

Installed items:

```bash
# What is installed, and what uses it.
NEXUS_API_KEY=... nexus share installed
# Use an adapter with one model; the command waits for the result.
NEXUS_API_KEY=... nexus share use bafkrei... --model qwen2.5-0.5b-instruct-q4_k_m.gguf
# Use a quorum, a skill or a model: no --model.
NEXUS_API_KEY=... nexus share use ./their-manifest.json
# Stop for one model only, then stop everywhere and delete the copy.
NEXUS_API_KEY=... nexus share stop bafkrei... --model qwen2.5-0.5b-instruct-q4_k_m
NEXUS_API_KEY=... nexus share remove bafkrei...
```

## Test evidence

Unit tests `share_cli::tests` (URL rules, request plans, refusals, manifest cap) and the built binary's help and
URL refusal: [2026-12-21_102448Z_share-cli_e0dd5e9](../../HistoryTest/runs/2026-12-21_102448Z_share-cli_e0dd5e9/RUN.md)
(pass). Not yet run against a live runtime with `share_community` on (the routes are covered by the runtime's lab
test, see the feature page).

`installed`, `use`, `stop` and `remove` (2026-12-22): unit tests `share_cli::tests` check the requests, the address and
model rules, how the end of a `use` request is read, and the whole `use` flow against a local test server (address to
manifest, request, wait, one missed answer, refusal, time limit). The recorded runs are listed under "Test evidence" of
[the feature page](../features/community-sharing-hub.md).
