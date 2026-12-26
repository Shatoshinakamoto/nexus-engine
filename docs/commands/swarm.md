# `nexus-runtime swarm`: peer swarm settings, consent and kill switch

Feature: [`features/peer-swarm.md`](../features/peer-swarm.md). Config:
[`configuration/swarm-json.md`](../configuration/swarm-json.md). Plan row: `SWM-5` in
[`roadmap/PEER-SWARM-PLAN.md`](../roadmap/PEER-SWARM-PLAN.md).

```text
nexus-runtime swarm [--settings FILE] status
nexus-runtime swarm [--settings FILE] consent
nexus-runtime swarm [--settings FILE] enable [--accept]
nexus-runtime swarm [--settings FILE] disable
nexus-runtime swarm [--settings FILE] kill
nexus-runtime swarm [--settings FILE] set KEY VALUE
nexus-runtime swarm [--settings FILE] trust add|remove NODE_ID
nexus-runtime swarm [--settings FILE] grants on|off
nexus-runtime swarm [--settings FILE] grants add|remove ISSUER_KEY
nexus-runtime swarm [--settings FILE] grants own-peering-on|own-peering-off
nexus-runtime swarm [--settings FILE] grants pq-on|pq-off
nexus-runtime swarm [--settings FILE] grants add-pq|remove-pq KEY_ID
nexus-runtime swarm [--settings FILE] stun default|HOST:PORT[,HOST:PORT...]
nexus-runtime swarm [--settings FILE] identity
```

**Privileges:** a normal user; never root or administrator. The command only reads and writes the settings file and
the node key; it sends nothing on the network itself. The swarm runs inside `nexus-runtime serve` (`SWM-9`).

**Output:** JSON on stdout; exit code 0 on success, 1 with a one-line error on stderr otherwise.

**Environment:** `NEXUS_SWARM_SETTINGS` (settings file); `NEXUS_SWARM_NETWORK=0` keeps the server's swarm off; `NEXUS_SWARM_PRIVATE_SERVERS=1` (**INSECURE — DEV ONLY**) lets pinned rendezvous/relay servers sit at private LAN addresses (see `docs/configuration/environment-variables.md`)
whatever the file says. Without it the file is `swarm.json` in the per-user NEXUS
folder (the growth-limits folder: `%APPDATA%\nexus\` on Windows, `$XDG_CONFIG_HOME/nexus/` or `~/.config/nexus/`
elsewhere). A NEXUS Desktop copy started with `--nexus-data-dir=<folder>` keeps its own file at
`<folder>/peer-swarm/swarm.json`; name it with `--settings` to look at or change that copy.

## Global options

| Option | Type | Default | What it does |
|---|---|---|---|
| `--settings` | path | `NEXUS_SWARM_SETTINGS` or the per-user `swarm.json` | Settings file to read and write. The node key lives in `swarm/identity.pk8` next to it. A folder that does not exist yet is made readable by its owner only (CWE-732); an existing one keeps its permissions, so name only a folder that nobody else can write. |

## `status`

Prints the file location, the effective state (`on`, `off` or `killed`), the node id if a key exists, and the
settings. The CLI only reads the file, so `networking` reads `not started`; the server's status route shows the live
manager (`running` / `not running`).

## `consent`

Prints the consent text and its version. Read it before `enable --accept`.

## `enable [--accept]`

| Option | Type | Default | What it does |
|---|---|---|---|
| `--accept` | flag | off | Records that you accept the current consent version and turns the swarm on. |

Without `--accept` it prints the consent text and fails (exit 1); nothing is turned on. Writes a security event
(`consent-accepted`, `swarm-enabled`). Turning the swarm on uploads nothing by itself: uploading model slices is a
switch of its own (`set seed on`), and so is every other kind of sharing.

## `disable`

Turns the swarm off and saves it. Other switches keep their values for next time.

## `kill`

The kill switch: stops swarm activity in this process at once, then saves `enabled: false`. If the file cannot be
written, the in-process stop still holds (fail safe). Writes a `kill-switch` security event.

## `set KEY VALUE`

Only these keys can be changed here; other keys (limits, port, rendezvous list) are edited in the file.

| Key | Values | Default | Security impact |
|---|---|---|---|
| `lan_listen` | `on` / `off` | `on` | Listens for NEXUS adverts on the local network (receive only; announcing needs consent). |
| `seed` | `on` / `off` | `off` | Uploads verified slices of the GGUF models in your models folder, within your upload limit. Peers see which of these models you have. Off by default since 2026-12-26; a value saved before that stays as it is. |
| `share_nxn` | `on` / `off` | `off` | Shares `.nxn` neuro-synaptic containers. |
| `share_nxu` | `on` / `off` | `off` | Shares signed `.nxu` training updates. |
| `share_community` | `on` / `off` | `off` | CSH-12: seeds community packages you chose and fetches others'. See [community-sharing-hub.md](../features/community-sharing-hub.md). |
| `share_ipfs` | `on` / `off` | `off` | CSH-20/21: allows public IPFS for community packages. Public gateways then see your address and the package ids you ask for. |
| `share_bench` | `on` / `off` | `off` | NBS-34: passes signed benchmark records on to peers and collects theirs; needs `share_community`. Those peers can read every record you hold. See [benchmark-record-swarm.md](../features/benchmark-record-swarm.md). |
| `share_distil` | `on` / `off` | `off` | DST-9: passes the signed training records of your ledger on to peers and collects those of the signers you believe; needs `share_community` and lessons that are set up. Every community peer can read the records. See [training-record-swarm.md](../features/training-record-swarm.md). |
| `share_diag` | `on` / `off` | `off` | DIAG-6: shares this computer's redacted public diagnostics summary and lets it collect others'. **Public**: any authenticated NEXUS peer can read it. See [public-diagnostics.md](../features/public-diagnostics.md). |
| `inference` | `on` / `off` | `off` | Lets peers run inference stages on this machine and lets you use theirs. **Peers see the prompts involved.** |
| `training` | `on` / `off` | `off` | Lets swarm training use this machine, including LoRA training stages of shared models (`SWM-19`: peers train the adapters of a layer range on residuals this node sends, or this node does for them). **Peers see the training data involved.** |
| `inference_peers` | `trusted` / `all` | `trusted` | `all` lets any authenticated NEXUS peer compute for you or with you. Prints a warning and writes an audit event. |
| `training_peers` | `trusted` / `all` | `trusted` | Same, for training. |
| `advert_work_bits` | 0-28 | 0 | Proof-of-work bits for this node's key, carried in its adverts (NT-10). |
| `advert_fit` | true/false | false | Send fit facts from `<state dir>/fit-summary.json` in adverts (RTM-19). |
| `min_peer_work_bits` | 0-28 | 0 | Ignore peer adverts with fewer proof-of-work bits (Sybil cost per identity). |

**Dangerous values:** `inference_peers all` and `training_peers all`. The owner asked for this switch on 2026-12-01
("allow trusting all peers regardless"); it stays off by default and is never turned on by an update.

## `trust add|remove NODE_ID`

Adds or removes a trusted peer. `NODE_ID` is the 64-character lowercase hex id another user gets from
`swarm identity`. Anything else is refused. At most 256 entries.

## `stun default|LIST`

Sets the NEXUS STUN list (this list is separate from P2P-AI's). `default` restores the built-in list in
[`files/nexus-stun-servers.md`](../files/nexus-stun-servers.md). Each entry must be `host:port` (bracketed IPv6
allowed); at most 16.

## `identity`

Creates the node key on first use (Ed25519; folder and file readable by their owner only: 0700 and 0600, on Windows an
owner-only access list; never overwritten) and prints the node id. Running it again prints the same id. The private key
never leaves the file.

## HTTP routes

The runtime server offers the same controls. POST routes need the management token
(`Authorization: Bearer ...`, see `NEXUS_MANAGEMENT_TOKEN`).

| Route | Token | Body | Answer |
|---|---|---|---|
| `GET /v1/nexus/swarm/status` | no | none | `state`, `kill_engaged`, `node_id`, `networking` (`running` / `not running`), `peers`, `swarms` (ids), `public_address` (port only), `banned_peers`, `downloaded_bytes`, `relay_connected` (registered at a NEXUS relay, `SWM-12`), `last_event` |
| `GET /v1/nexus/swarm/settings` | no | none | settings view (no file paths) and the consent text |
| `POST /v1/nexus/swarm/settings` | yes | any of `enabled`, `accept_consent`, `lan_listen`, `seed`, `share_nxn`, `share_nxu`, `share_community`, `share_ipfs`, `share_bench`, `share_distil`, `share_diag`, `inference_enabled`, `inference_peers`, `training_enabled`, `training_peers` | 200 with the new view; 422 for missing consent or a bad value; unknown keys refused |
| `POST /v1/nexus/swarm/kill` | yes | none | `{"ok": true, "state": "killed"}`; the manager stops at once |
| `GET /v1/nexus/swarm/peers` | yes (a read, but it shows which nodes are in which swarms) | none | `running`, `peers`: up to 200 of `{node_id, lan, models: [{swarm, caps}], expires_in_s}`, newest advert first. No addresses (CWE-200). Empty while the swarm is off (`SWM-10`) |
| `POST /v1/nexus/swarm/generate` | yes | `model` (plain `.gguf` name in the models folder, shared by this node), `prompt` (1 to 16 KiB) or `messages` (1 to 64 of role `system`/`user`/`assistant` + `content`, at most 16 KiB of text, rendered with the model's chat template), `temperature` (0 to 2, default 0 = greedy), `top_p` ((0, 1], default 0.9), `top_k` (0 to 1000, default 40), `seed` (default 42), `gate` (optional activation gate for every layer, here and on the peers: `off`, `keep=`, `tau=`, `sdown=`, `sffn=`, `pred=` or `profile=<16 hex>` naming a verified `.nxn` profile this node and the peers hold; `SWM-17`), `max_tokens` (1 to 256, default 32), `stages` (1 to 4 peer stages, default 1), `local_layers` (optional; default an equal share, 0 = all layers on peers) | 200 with `text`, `finish_reason` (`stop` or `length`), `token_ids`, `plan` (layer ranges, `here` or `peer`, no peer addresses), `failovers` (stages moved to another peer after one failed, `SWM-16`), `migrations` (stages moved off a slow peer), `ring` (ring scheduler statistics when `NEXUS_SWARM_RING=1`: tiles, rows and busy time per peer, most peers busy at once; `null` otherwise, PRC-33) and `seconds`; 409 when the swarm is not running; 422 for a bad body; 429 while 4 others run; 502 when no stage peer was found or one failed. Peers see the prompt's residuals (`SWM-11`, `SWM-D7`) |
| `POST /v1/nexus/swarm/chat/completions` | yes | OpenAI Chat Completions body: `model` (plain `.gguf` name), `messages` (required), `max_tokens` / `max_completion_tokens`, `temperature`, `top_p`, `seed`, `stop` (string or up to 4 strings of 1 to 64 bytes), `stream`, `n` (must be 1); NEXUS extras in `nexus_swarm`: `stages`, `local_layers`, `gate`, `top_k`. `user`, `stream_options`, `presence_penalty`, `frequency_penalty`, `store`, `metadata` are accepted and ignored; `tools`, `tool_choice`, `functions`, `response_format`, `logprobs`, `logit_bias`, `audio`, `modalities`, `prediction` and unknown fields are refused (422) | 200 `chat.completion` (`choices[0].message.content`, `finish_reason`, `usage`, plus `nexus_swarm` with `plan`, `failovers`, `seconds`), or with `stream: true` `chat.completion.chunk` server-sent events ending in `data: [DONE]` (a failed run sends one `error` event before `[DONE]`); other codes as `generate`. Same split run as `generate` (`SWM-11`) |
| `POST /v1/nexus/swarm/fetch` | yes | `swarm` (64 lowercase hex), `names` (1 to 16 plain file names, one per file of the model) | 202 and the download runs in the background into the models folder; 409 when the swarm is not running; 422 for a bad id or name; 429 while another fetch runs. The result shows in `last_event` (`swarm-fetch-complete`, `swarm-fetch-failed: swarm-no-peers`, `...exchange-too-large`) |

## `grants`

Swarm grants (ADR-038 E10 / E9d; feature page [`features/swarm-grants.md`](../features/swarm-grants.md)).

| Form | What it does |
|---|---|
| `grants on` / `grants off` | Sets `grants.accept`. Off (the default) refuses every grant. |
| `grants add KEY` / `grants remove KEY` | Pins or unpins an issuer: a 64-character lowercase hex Ed25519 public key, at most 4. |
| `grants own-peering-on` / `grants own-peering-off` | Sets `grants.own_peering` (off by default): allows grantless "head only" runs through the p2p profile (P2P-AI ADR-039 M6 option B). Counts only while grants are on and an issuer is pinned. **Security:** the prompt's activations then go to stage peers found by NEXUS's own peering, not only to gateway-named members; turn it on only if you accept that. |
| `grants pq-on` / `grants pq-off` | Sets `grants.require_pq` (off by default): only grants with both an Ed25519 and an ML-DSA-65 signature pass, and the ML-DSA-65 key must be pinned. While no key is pinned, **every grant is refused**, and the answer of the command says so in `note`. `NEXUS_REQUIRE_PQ=1` has the same effect whatever this setting says. |
| `grants add-pq KEY_ID` / `grants remove-pq KEY_ID` | Pins or unpins an issuer's ML-DSA-65 key by its key id: 16 lowercase hex characters, at most 4. A pinned key also turns the requirement on. |

**Security:** a pinned issuer can name who computes stages with this node (or reads one training topic) within the
switches you set, for at most 1 h (inference) or 24 h (training). Pin only your own P2P-AI gateway's node-command key
(the key your P2P-AI node already pins). Each change is a security event. The grant routes read the file on every
request, so changes apply at once.

### p2p-ai profile routes (local P2P-AI node only)

Served only with `serve --profile p2p-ai`, behind the profile's bearer token (`--p2p-token-file`); 404 otherwise.

| Route | Body | Answer |
|---|---|---|
| `GET /nexus/p2p/swarm` | none | `running`; when running: `key` (this node's swarm key), `inference`, `training` (training sharing and `share_nxu` on), `grants_accept` (accept on and an issuer pinned), `grants_require_pq` (version 2 grants required), `grants_pq_pinned` (how many ML-DSA-65 keys are pinned; 0 with `grants_require_pq` true means every grant is refused), `own_peering` (`grants.own_peering` on and grants accepted), `models` (up to 16 of `swarm_id`, `base_sha256`, `name`, `layers`: the layer count from the manifest's `blk.N.*` groups, 0 when none), `grants` (id, kind, member count, expiry; never member keys) |
| `POST /nexus/p2p/swarm/grant` | `{"grant": "<canonical JSON>", "sig": "<128 hex>"}`, plus `pq_alg`, `pq_issuer_key` and `pq_sig` in a version 2 grant; at most 24 KiB | 200 `{grant_id, kind, expires, members}`; 403 `grants-not-accepted` / `grant-issuer-not-pinned` / `grant-not-a-member`; 404 `grant-model-not-here`; 409 `grant-replayed` or swarm not running; 413; 422 for other refusals (`grant-bad-signature`, `grant-not-canonical`, `grant-not-valid-now`, `grant-window-too-long`, `grant-bad-members`, `grant-malformed`, `grant-pq-required`, `grant-pq-issuer-not-pinned`); 429 `grant-store-full` |
| `POST /nexus/p2p/swarm/revoke` | `{"grant_id": "<32 hex>"}` | `{"ok": true, "revoked": bool}` |
| `POST /nexus/p2p/swarm/generate` | as `POST /v1/nexus/swarm/generate` | as that route, but refused (502 with a fixed text) unless a live inference grant names this node as head for the model's swarm (the stages then go only to the grant's stage members), or `own_peering` is on (a "head only" run: stages found by NEXUS's own peering, whose own scopes decide; security event `swarm-own-peering-run`) |

Trusted peers, grant issuers, the STUN and rendezvous lists cannot be changed over HTTP. A fetch never overwrites a file and never
writes outside the models folder (names are single file names, CWE-22 / CWE-367).

## Examples

```sh
# Basic: see where things stand (off by default).
nexus-runtime swarm status

# Common: read the consent, then turn the swarm on, keep sharing compute off.
nexus-runtime swarm consent
nexus-runtime swarm enable --accept

# Advanced: share inference with one friend only, then stop everything.
nexus-runtime swarm trust add 3f2a...(64 hex)
nexus-runtime swarm set inference on
nexus-runtime swarm kill

# Advanced: download a model a peer shares (swarm id from that peer's status), then watch the result.
curl -s -X POST http://127.0.0.1:8080/v1/nexus/swarm/fetch \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"swarm": "<64 hex swarm id>", "names": ["model.gguf"]}'
curl -s http://127.0.0.1:8080/v1/nexus/swarm/status

# Advanced (SWM-11): run a shared model with half its layers on a peer that has inference sharing on.
curl -s -X POST http://127.0.0.1:8080/v1/nexus/swarm/generate \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"model": "model.gguf", "prompt": "The capital of France is", "max_tokens": 16, "stages": 1}'

# Chat messages, sampled with a seed (repeatable), split over two peer stages.
curl -s -X POST http://127.0.0.1:8080/v1/nexus/swarm/generate \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"model": "model.gguf", "messages": [{"role": "user", "content": "Name a planet."}], "temperature": 0.8, "seed": 7, "stages": 2}'

# Over HTTP (token from your environment, never typed into scripts):
curl -s -X POST http://127.0.0.1:8080/v1/nexus/swarm/settings \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled": true, "accept_consent": 1}'
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | refused or failed (no consent, bad value, unreadable or invalid file); the file is unchanged |

### OpenAI-style chat on a peer split (`SWM-11`)

```bash
# Half the layers here, half on one stage peer; streamed like any OpenAI chat answer.
curl -N -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H "Content-Type: application/json" \
  -d '{"model":"Qwen3-0.6B-Q8_0.gguf","messages":[{"role":"user","content":"Name three primary colors."}],
       "max_tokens":64,"temperature":0,"stop":["\n\n"],"stream":true,"nexus_swarm":{"stages":1}}' \
  http://127.0.0.1:8080/v1/nexus/swarm/chat/completions
```

Stop strings are cut from the answer, and streamed text that could still become a stop string is held back until it
is decided. At temperature 0 the answer equals the local `/v1/chat/completions` answer (checked end to end in
`tests/real/runtime/swarm_chat_e2e.sh`).

