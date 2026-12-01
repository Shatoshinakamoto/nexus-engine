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
nexus-runtime swarm [--settings FILE] stun default|HOST:PORT[,HOST:PORT...]
nexus-runtime swarm [--settings FILE] identity
```

**Privileges:** a normal user; never root or administrator. The command only reads and writes the settings file and
the node key. It sends nothing on the network: peer networking arrives with `SWM-6` / `SWM-7`.

**Output:** JSON on stdout; exit code 0 on success, 1 with a one-line error on stderr otherwise.

**Environment:** `NEXUS_SWARM_SETTINGS` (settings file). Without it the file is `swarm.json` in the per-user NEXUS
folder (the growth-limits folder: `%APPDATA%\nexus\` on Windows, `$XDG_CONFIG_HOME/nexus/` or `~/.config/nexus/`
elsewhere).

## Global options

| Option | Type | Default | What it does |
|---|---|---|---|
| `--settings` | path | `NEXUS_SWARM_SETTINGS` or the per-user `swarm.json` | Settings file to read and write. The node key lives in `swarm/identity.pk8` next to it. |

## `status`

Prints the file location, the effective state (`on`, `off` or `killed`), the node id if a key exists, and the
settings. `networking` reads `not started` until `SWM-6`.

## `consent`

Prints the consent text and its version. Read it before `enable --accept`.

## `enable [--accept]`

| Option | Type | Default | What it does |
|---|---|---|---|
| `--accept` | flag | off | Records that you accept the current consent version and turns the swarm on. |

Without `--accept` it prints the consent text and fails (exit 1); nothing is turned on. Writes a security event
(`consent-accepted`, `swarm-enabled`).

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
| `seed` | `on` / `off` | `on` | Uploads verified slices of models you allow, within your upload and disk limits. |
| `share_nxn` | `on` / `off` | `off` | Shares `.nxn` neuro-synaptic containers. |
| `share_nxu` | `on` / `off` | `off` | Shares signed `.nxu` training updates. |
| `inference` | `on` / `off` | `off` | Lets peers run inference stages on this machine and lets you use theirs. **Peers see the prompts involved.** |
| `training` | `on` / `off` | `off` | Lets swarm training use this machine. **Peers see the training data involved.** |
| `inference_peers` | `trusted` / `all` | `trusted` | `all` lets any authenticated NEXUS peer compute for you or with you. Prints a warning and writes an audit event. |
| `training_peers` | `trusted` / `all` | `trusted` | Same, for training. |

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

Creates the node key on first use (Ed25519, folder mode 0700, file mode 0600 on Unix, never overwritten) and prints the
node id. Running it again prints the same id. The private key never leaves the file.

## HTTP routes

The runtime server offers the same controls. POST routes need the management token
(`Authorization: Bearer ...`, see `NEXUS_MANAGEMENT_TOKEN`).

| Route | Token | Body | Answer |
|---|---|---|---|
| `GET /v1/nexus/swarm/status` | no | none | `state`, `kill_engaged`, `node_id`, `networking`, `peers`, `swarms` |
| `GET /v1/nexus/swarm/settings` | no | none | settings view (no file paths) and the consent text |
| `POST /v1/nexus/swarm/settings` | yes | any of `enabled`, `accept_consent`, `lan_listen`, `seed`, `share_nxn`, `share_nxu`, `inference_enabled`, `inference_peers`, `training_enabled`, `training_peers` | 200 with the new view; 422 for missing consent or a bad value; unknown keys refused |
| `POST /v1/nexus/swarm/kill` | yes | none | `{"ok": true, "state": "killed"}` |

Trusted peers and the STUN list cannot be changed over HTTP.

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
