# `nexus share` — community packages from the main NEXUS CLI (CSH-11, 28, 31, 46, 47, 48, 50, 51, 54, 55, 57)

**Purpose.** One front door to the community sharing hub from the `nexus` terminal program. Network actions
(status, seed, fetch), the signed test records of an item (proof) and the actions on installed items (installed, use,
stop, remove) go to the local NEXUS runtime's share routes; packaging, signing, search, preview and LoRA fit are handed to the
[`nexus-share`](nexus-share.md) tool. Code: `claude-rust/core/src/share_cli.rs` and `share_people_cli.rs`. Feature page:
[community sharing hub](../features/community-sharing-hub.md).

**Synopsis.**

```
nexus share status [--runtime URL]
nexus share seed NAME [--runtime URL]
nexus share fetch MANIFEST.json|CID [--runtime URL]
nexus share installed [--runtime URL]
nexus share proof CID [--runtime URL]
nexus share updates [--json] [--runtime URL]
nexus share changes CID [NEWER_CID] [--json] [--runtime URL]
nexus share use MANIFEST.json|CID [--model ID] [--runtime URL]
nexus share stop CID [--model NAME] [--runtime URL]
nexus share remove CID [--runtime URL]
nexus share publishers | kept | needed [--runtime URL]
nexus share publisher KEY [--mature] [--runtime URL]
nexus share trust KEY [--name NAME] [--runtime URL]
nexus share forget KEY | seen KEY [--runtime URL]
nexus share hardware CID | unkeep CID | keepers CID [--runtime URL]
nexus share tried CID [--ask-hub] [--runtime URL]
nexus share works CID | broken CID [--with sha256:HEX] [--note TEXT] [--yes] [--runtime URL]
nexus share keep CID --days N [--announce] [--yes] [--runtime URL]
nexus share report CID --reason REASON [--note TEXT] [--yes] [--runtime URL]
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
| `fetch MANIFEST.json\|CID` | Reads the signed manifest from the file, or for an address from the listings of the runtime. Sends the signed manifest text; the runtime fetches the package from community seeders and installs it in `swarm/share/installed/<manifest CID>/` (answers 202; follow with `status`) | `POST /v1/nexus/swarm/share/fetch` |
| `installed` | Lists the installed items (address, kind, name, version, publisher, size, warnings), what uses each one, and the last `use` request | `GET /v1/nexus/swarm/share/installed` |
| `proof CID` | Prints what the signed test records of an item say: benchmark scores, how it was trained, who measured it again, and the records that do not count with the reason. Works for installed items, for items whose files this computer passes on, and for listings; for a listing whose files are not here it says so (`"read": false`). Reads only ([fields](../features/community-sharing-hub.md#4h-what-was-measured-signed-test-records-csh-28)) | `GET /v1/nexus/swarm/share/proof?cid=` |
| `updates` | Lists the installed items for which a higher version of the same publisher is listed on this computer, with the next command for each. Fetches nothing | `GET /v1/nexus/swarm/share/installed` |
| `changes CID [NEWER_CID]` | Prints what a newer version changes: scripts, licence, base model, files, and the changed lines once the newer version is installed. Without `NEWER_CID` it takes the version that `updates` names. Reads only ([details](../features/community-sharing-hub.md#4i-newer-versions-of-what-you-installed-csh-47)) | `GET /v1/nexus/swarm/share/changes?from=&to=` |
| `use MANIFEST.json\|CID` | Uses an installed item: fits an adapter to the model named with `--model`, adds a quorum to the quorum list, copies a skill to the skills folder, or shows a model in My Models. Waits until the runtime has finished and prints the result | `POST /v1/nexus/swarm/share/use`, then `GET .../installed` until it is done, at most every 2 s; for a CID first `GET .../manifest?cid=` |
| `stop CID` | Stops using an item. Its files stay installed, so `use` brings it back | `POST /v1/nexus/swarm/share/stop` |
| `remove CID` | Stops every use of an item, then deletes its installed copy. There is no question first | `POST /v1/nexus/swarm/share/remove` |
| `publishers` | The publishers you trust, and what is new from each | `GET /v1/nexus/swarm/share/publishers` |
| `publisher KEY` | What this computer knows about one publisher: listed items, first seen, withdrawn or not | `GET .../share/publisher?key=&mature=` |
| `trust KEY`, `forget KEY`, `seen KEY` | Trusts a publisher (search filter and notices; no check is skipped), stops that, or marks the new items as seen | `POST .../share/publishers` |
| `hardware CID` | Scores of an item measured on computers like yours | `GET .../share/hardware?cid=` |
| `tried CID` | What you used an item with, your vote, and the last known votes of others. `--ask-hub` asks your hub for the votes first | `GET` or `POST .../share/votes` |
| `works CID`, `broken CID` | **Public.** Says with a signed vote that an item worked here, or did not. Only for an item you used, never for your own | `POST .../share/vote` |
| `kept` | The items you keep available, and the space for them | `GET .../share/keep` |
| `needed` | Your installed items that too few people keep, as your hub counts | `POST .../share/needed` |
| `keep CID` | Keeps an item available for 1 to 30 days. **Public** with `--announce`: your hub then lists the promise | `POST .../share/keep` |
| `unkeep CID` | Takes the promise back on this computer | `POST .../share/keep/stop` |
| `keepers CID` | How many others keep the item | `POST .../share/keepers` |
| `report CID` | Reports a listing to the moderators of your hub | `POST .../share/report` |
| `pack`, `verify`, `install`, `inspect-lora`, `profile`, `fit`, `cid`, `index-add`, `index-merge`, `search`, `show`, `snapshot`, `preview`, `lease`, `availability`, `vote`, `votes`, `away`, `recruit` | Passed unchanged to `nexus-share` (beside `nexus`, else on PATH); see [nexus-share](nexus-share.md) for every flag | none |
| `help-tool` | Shows `nexus-share --help` | none |

## Options

| Option | Type | Default | Description | Security |
|---|---|---|---|---|
| `--runtime URL` | URL | `http://127.0.0.1:11436` | Runtime address for every command that has a route above. The default is the runtime's own port; the proxy (port 11435) does not serve these routes | Only `http` or `https` on this computer (`localhost`, `127.x.x.x`, `::1`) is accepted, without a user name or password in the URL; anything else ends with exit code 2 before a request is made. So the management key never leaves this computer (CWE-319, CWE-522, CWE-918). |
| `--model ID` (`use`) | text, 1 to 255 bytes | none | For an adapter, and required there: the file name of the model to use it with, for example `qwen2.5-0.5b-instruct-q4_k_m.gguf`. Leave it out for every other kind | The runtime uses the adapter only with a model it was shown to fit (grade `exact`, `same_weights` or `compatible_variant`), whatever is named here (CWE-602). |
| `--model NAME` (`stop`) | text, 1 to 255 bytes | every model | For an adapter: stop only for this model. The name is the `target` that `installed` shows | Control characters are refused (CWE-20). |
| `--json` (`updates`, `changes`) | flag | off | One line of JSON instead of text | File names and lines come out of a stranger's package. As text they are printed without control characters and always behind characters of this program (CWE-150, CWE-451); a script that reads the JSON has to do that itself |
| `--yes` (`works`, `broken`, `report`, `keep --announce`) | flag | off | Sends it. Without it nothing leaves this computer: the program prints exactly what would be sent and ends with exit code 2 | Read from this command line only, never from a variable or a file, so every public action is one decision (CWE-862, CWE-359) |
| `--with sha256:HEX` (`works`, `broken`) | `sha256:` and 64 characters | none | For an adapter, and required there: the model file it was used with. `tried CID` shows the values | Public. A file name is refused; the runtime takes only a model the item was really used with |
| `--note TEXT` | one line, up to 280 characters (vote) or 500 (report) | none | Your own words | Public in a vote. Control and direction characters are refused (CWE-117, CWE-150) |
| `--days N` (`keep`) | 1 to 30 | required | Length of the promise | |
| `--announce` (`keep`) | flag | off | Also tells your hub | Public: the item, the period and your publisher key |
| `--reason REASON` (`report`) | `malware`, `secret_leak`, `illegal`, `child_safety`, `spam`, `licence`, `impersonation`, `other` | required | Why you report the item | Goes to the moderators; your key is not sent, the server sees your network address |
| `--name NAME` (`trust`) | one line, up to 60 characters | none | Your own name for the key | Stays on this computer |
| `--mature` (`publisher`) | flag | off | Counts mature (18+) items too | |
| `--ask-hub` (`tried`) | flag | off | Asks your hub for the votes | The hub learns which item you ask about |
| `-h`, `--help` | flag | | Help | |

`NAME` must be a plain folder name (`A-Z a-z 0-9 . _ -`, at most 100, no leading dot); the runtime checks it again.
`MANIFEST.json` is read up to 256 KiB and sent as text; the runtime verifies its signature.
`KEY` is a publisher's whole public key, 64 characters `0-9 a-f`. A name is never accepted, because two publishers can
use the same one (CWE-345).
`CID` is the address of an item as `installed`, `search` and `nexus-share cid` print it: `bafkrei` and 52 more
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
`state` is `applied`, or `next_load` when the adapter is used from the next load of the model on. The other kinds
answer `{"kind":"quorum","quorum":"hub-...","name":"..."}` (with `"kept":["mine-..."]` when you had changed the version
before), `{"kind":"skill","name":"...","folder":"..."}` and
`{"kind":"model","models":["hub--..."]}`. The progress note goes to standard error, so the output can be read by a
script. `use` ends with exit code `1` when the item was not used, when the
runtime does not answer three times in a row, or after 30 minutes; in the last two cases the runtime goes on, and
`installed` shows how it ended.

`stop` prints `{"ok":true,"stopped":[...],"kept":[...]}` and `remove` prints `{"ok":true,"kept":[...]}`. `kept` names
what you had changed yourself since and what therefore stays: a quorum in your list, or a skill folder moved to
`skills-kept`.

`proof` prints one line, for example
`{"cid":"bafkrei...","listed":3,"not_counted":[],"ok":true,"read":true,"scores":[...],"services":[...],"trainings":[...]}`. It ends with
exit code `0` also when no record counts: that is an answer, not a failure.

The reason of a refusal is a code, sometimes with a detail after a colon:

| Code | Meaning |
|---|---|
| `not_installed`, `not_in_use` | This item is not installed, or there is nothing to stop |
| `withdrawn` | The hub's authority has withdrawn the item. It can only be stopped and removed |
| `files_changed` | The installed files differ from the signed list. Remove the item and get it again |
| `not_listed` | `proof`: this item is not listed and not installed here |
| `not_an_update` | `changes`: the second item is not a higher version of the same package by the same key |
| `too_many_proofs`, `proofs_too_big` | `proof`: the listing names more or larger records than a package may hold, so none is read |
| `busy` | Another item is being prepared. Try again when it is done |
| `files_in_use` | A file of the item is still open, for example in an answer that is being written. Try again in a moment |
| `needs_model`, `bad_model`, `no_such_model`, `model_unreadable` | An adapter needs `--model`; the name is not valid, not installed, or its file cannot be read |
| `direct_load_off` | The model is loaded straight from its own file and that is switched off ("Direct loading" under Runtime › Model formats, or `NEXUS_DIRECT_LOAD=0`) |
| `does_not_fit:GRADE` | The adapter has no proven fit with this model (`nexus share fit` explains the grades) |
| `too_strong:PERCENT` | One layer would change by more than 50 percent, which usually means a damaged or wrongly scaled adapter |
| `stale_adapters` | The model still has adapters of your own for an older version of its file. Delete them under Model Workshop › Passive training |
| `no_use_for_kind` | This kind has no use of its own; look at the files in the `folder` that `installed` shows |
| `name_taken` | A quorum, skill or model with this name exists and was not made from this package |
| `bad_quorum` | The quorum does not follow the rules for quorums |
| `no_room` | Too little free disk space, or a storage limit is reached |
| `no_identity` | The runtime's own signing key cannot be read, so it cannot prepare an adapter |
| `used_unreadable` | The runtime's record of items in use (`used.json`) is damaged. It changes nothing until you move that file away |
| `hub_settings_unreadable`, `revocations_unreadable` | The stored hub settings or the stored list of withdrawn items are damaged, so nothing new is used |
| `bad_cid`, `bad_manifest` | The address or the listing is not valid |
| `use_failed` | An unexpected failure; the runtime's log says more |
| `option_unsupported:OPTION`, `base_changed_by_training:METHOD`, `not_plain_lora`, `layer_unknown`, `layer_missing`, `layer_not_allowed`, `shape_mismatch`, `rank_mismatch`, `rank_too_high:RANK`, `too_many_layers`, `row_order_unknown`, `bad_strength`, `bad_adapter_config:FIELD`, `adapter_unreadable`, `adapter_too_large:MIB`, `update_refused:CODE` | The adapter cannot be carried over exactly to this model, so it is not used at all |

## Security

- The helper tool is started with an argument list, never through a shell (CWE-78).
- Answers are capped at 1 MiB (CWE-400). A question times out after 30 s; `seed`, `fetch`, `use`, `stop` and `remove`
  after 120 s, because stopping an adapter can mean that a large model file is read once more. The runtime finishes a
  request that it has accepted also when the command has given up waiting.
- Redirects are not followed and no proxy is used, whatever `HTTP_PROXY` says (CWE-200, CWE-601; see
  [local-only HTTP](../features/local-only-http.md)).
- The runtime routes need the management token (NIST AC-3). Seed and fetch work only with `share_community` on.
- A vote, a report and an announced promise are public, so they need `--yes`. Their text is shown first.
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
nexus share pack ./my-adapter --out ~/.config/nexus/swarm/share/packages/my-adapter --kind lora --name my-adapter \
  --version 1.0.0 --title "My adapter" --summary "What it does." --licence Apache-2.0 --key-dir ~/.nexus/share-keys
NEXUS_API_KEY=... nexus share seed my-adapter
# Advanced: fetch someone's package by its signed manifest, with a runtime on another port.
NEXUS_API_KEY=... nexus share fetch ./their-manifest.json --runtime http://127.0.0.1:11500
nexus share fit --adapter ~/.config/nexus/swarm/share/installed/<cid> --model ~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf
```

Installed items:

```bash
# What is installed, and what uses it.
NEXUS_API_KEY=... nexus share installed
# What was measured about it, and by whom?
NEXUS_API_KEY=... nexus share proof bafkrei...
# Is there a newer version, what does it change, and get it. Nothing is replaced until you `use` it.
NEXUS_API_KEY=... nexus share updates
NEXUS_API_KEY=... nexus share changes bafkrei...
NEXUS_API_KEY=... nexus share fetch bafkrei...
# Use an adapter with one model; the command waits for the result.
NEXUS_API_KEY=... nexus share use bafkrei... --model qwen2.5-0.5b-instruct-q4_k_m.gguf
# Use a quorum, a skill or a model: no --model.
NEXUS_API_KEY=... nexus share use ./their-manifest.json
# Stop for one model only, then stop everywhere and delete the copy.
NEXUS_API_KEY=... nexus share stop bafkrei... --model qwen2.5-0.5b-instruct-q4_k_m
NEXUS_API_KEY=... nexus share remove bafkrei...
```

People and availability:

```bash
# Trust a publisher, and see what is new from the ones you trust.
NEXUS_API_KEY=... nexus share trust 5f0c... --name "Ada"
NEXUS_API_KEY=... nexus share publishers
# Say that a skill worked here: look at it first, then send it.
NEXUS_API_KEY=... nexus share works bafkrei... --note "Used on a laptop with 16 GB."
NEXUS_API_KEY=... nexus share works bafkrei... --note "Used on a laptop with 16 GB." --yes
# Which of my items need keepers? Keep one for two weeks and tell the hub.
NEXUS_API_KEY=... nexus share needed
NEXUS_API_KEY=... nexus share keep bafkrei... --days 14 --announce --yes
```

## Test evidence

The commands about people and availability (2026-12-26): unit tests `share_people_cli::tests`; the gate
[csh-hub-check](csh-hub-check.md) runs the built program against a real runtime and a real hub (20 checks).

Unit tests `share_cli::tests` (URL rules, request plans, refusals, manifest cap) and the built binary's help and
URL refusal: [2026-12-21_102448Z_share-cli_e0dd5e9](../../HistoryTest/runs/2026-12-21_102448Z_share-cli_e0dd5e9/RUN.md)
(pass). Not yet run against a live runtime with `share_community` on (the routes are covered by the runtime's lab
test, see the feature page).

`proof` (2026-12-22): unit tests `share_cli::tests` check the request and the address rules; the gate
[csh-proof-check](csh-proof-check.md) runs the built program against a real runtime with real records.

`updates`, `changes` and `fetch CID` (2026-12-26): unit tests `share_cli::tests` and `share_updates::tests`; the gate
[csh-update-check](csh-update-check.md) runs the built program against a real runtime.

`installed`, `use`, `stop` and `remove` (2026-12-22): unit tests `share_cli::tests` check the requests, the address and
model rules, how the end of a `use` request is read, and the whole `use` flow against a local test server (address to
manifest, request, wait, one missed answer, refusal, time limit). The recorded runs are listed under "Test evidence" of
[the feature page](../features/community-sharing-hub.md).
