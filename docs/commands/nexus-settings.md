# `nexus-settings`

Export, import and share NEXUS project settings from a terminal. Same formats and checks as **Settings › Backup**
in NEXUS Desktop. Feature page: [`features/settings-export-and-share.md`](../features/settings-export-and-share.md).

```
nexus-settings export [--profile full|redacted] [--sections a,b] [--project NAME] [--include-secrets]
                      [--memory-dir DIR] [--extra-terms FILE] [-o FILE] [--force]
nexus-settings code   [FILE] [--encrypt] [--layers N] [export options]
nexus-settings share  [FILE] [--bits 64|128] [--expires 7d] [--uses N | --once] [--store DIR] [--relay URL]
                      [--passphrase] [export options]
nexus-settings import FILE|CODE|SHARE-CODE [--apply] [-o FILE] [--store DIR] [--relay URL] [--memory-dir DIR]
                      [--overwrite]
nexus-settings revoke SHARE-CODE [--store DIR] [--relay URL]     (revoke token read from stdin)
nexus-settings bench  FILE...
nexus-settings layers FILE [--max N]                              (experimental)
```

**Privileges:** a normal user account. It reads and writes only this user's NEXUS data folder, the files you name,
the share folder and the relays you give. Never run it as root.

## Commands

| Command | What it does |
|---|---|
| `--version`, `-V` | Prints the version and the Git commit of the build. |
| `export` | Writes a plain `nexus-settings/1` JSON file (stdout or `-o`). |
| `code` | Prints an offline `NXS:` code (compressed bundle; with `--encrypt` a passphrase envelope). Without FILE it exports first. |
| `share` | Encrypts the bundle under a new random share code, stores it in the share folder and/or relays, and prints JSON with `code`, `revokeToken`, `expiresAt`, `stores`. |
| `import` | Reads a file, an `NXS:` code or a share code, checks it and prints the plan: one line for every change, long texts in full. Changes nothing unless `--apply`. A file that a store refuses, a store that cannot be read and a wrong passphrase stop before the first change. Desktop settings that cannot be used are left out and named; the rest is imported. |
| `revoke` | Deletes a share from the folder and relays. Reads the revoke token from stdin (never argv). |
| `serve` | With `--lan`: offers the share folder on the home network until Ctrl-C (UDP 47731 + a TCP port). Only local addresses are answered. |
| `bench` | JSON: every codec's size, the best one, offline-code length, byte-exact check, timings, forced-layer sizes. |
| `layers` | Experimental: sizes after 1..N forced DEFLATE layers (shows they grow). |

## Options

| Option | Type | Default | Allowed | Applies to | Meaning / security note |
|---|---|---|---|---|---|
| `--profile` | word | `redacted` | `full`, `redacted` | export, code, share | `full` keeps local paths and ids (not secret values); share it only with yourself. |
| `--sections` | list | all except `secrets` | `desktopConfig,routing,projects,connections,localConnectors,memory,secrets` | export… | Which parts to include. |
| `--project` | text | all | a project id or name | export… | Only this Develop project. |
| `--include-secrets` | switch | off | | export… | Adds secret values **encrypted** with a passphrase (>= 12 chars). Dangerous if the passphrase is weak. |
| `--memory-dir` | path | none | a `docs/project-memory` folder | export, import | Export: memory files to include. Import: where to write them. |
| `--extra-terms` | file | none | one word per line | export | Extra words removed by the redacted profile (rule R01). |
| `-o`, `--out` | path | stdout | | export, code, share, import | Output file. On import keeps a copy of what was fetched. Refuses to replace a file without `--force`. |
| `--force` | switch | off | | with `-o` | Replace an existing output file. |
| `--encrypt` | switch | off | | code | Passphrase envelope (PBKDF2 600k + AES-256-GCM). |
| `--qr` | switch | off | | code | Also print the code as a QR code on stderr (codes up to 1,500 characters). |
| `--layers` | 1..64 | none | | code | **Experimental** forced layers; larger output. |
| `--bits` | number | 64 | 64, 128 | share | Share code length (16 or 32 hex digits). Use 128 for anything sensitive. |
| `--expires` | duration | `7d` | `30m`..`30d` (`m`, `h`, `d`) | share | Share removed after this. |
| `--uses` | number | 0 | 0 = until expiry | share | Fetch limit. |
| `--once` | switch | off | | share | Same as `--uses 1`. |
| `--passphrase` | switch | off (on when secrets are included) | | share | The code alone is not enough; the passphrase is needed too. |
| `--passphrase-stdin` | switch | off | | all | Read the passphrase from stdin instead of `NEXUS_SETTINGS_PASSPHRASE`. |
| `--store` | path | `<data>/shares` | a folder | share, import, revoke | Folder store (LAN share, USB stick, synced folder). Limits there are advisory. |
| `--relay` | URL, repeatable | none | https, or http to loopback | share, import, revoke | Relay base address, e.g. a P2P-AI gateway. |
| `--lan` | switch | off | | import, serve | import: also ask the home network (multicast 239.255.73.88:47731, TTL 1). serve: required; opens a network listener. |
| `--lan-target` | ADDRESS:PORT | none | | import | Ask this one computer instead of multicast (networks that block multicast). |
| `--port` | 1..65535 | 47731 | | serve | UDP port to listen on. Importers use 47731 unless they give `--lan-target`. |
| `--dict` | file | none | | bench | Also measure a candidate dictionary (`trialDict` in the JSON). Used to decide whether a new dictionary is worth freezing. |
| `--apply` | switch | off | | import | Make the changes shown in the plan. You are the person approving them, and there is no further question: run it without `--apply` first and read the plan. |
| `--overwrite` | switch | off | | import | Replace memory files that already exist. |
| `--max` | 1..64 | 16 | | layers | Highest layer count to try. |
| `--nexus-data-dir=PATH` | path | this user's NEXUS Desktop data folder | | all | Which data folder to read and change. |

## Environment variables

| Name | Meaning |
|---|---|
| `NEXUS_SETTINGS_PASSPHRASE` | Passphrase for secrets, `--encrypt` and passphrase shares. Never put it on the command line. |
| `NEXUS_SHARE_RELAYS` | Comma-separated relay addresses, added to `--relay`. |
| `NEXUS_SHARE_RELAY_KEY` | API key for relays that run in `keys` mode (sent as a bearer header only to those relays). |

## Exit codes and output

`0` done, `1` refused or failed (message on stderr, no secret detail), `2` usage error. `share` and `bench` print
JSON; the revoke token appears only on stdout.

## Examples

```bash
# Basic: a redacted file and an offline code
nexus-settings export -o settings.json
nexus-settings code settings.json

# Common: a one-time 16-character code in a LAN folder, valid 2 days
nexus-settings share --once --expires 2d --store /mnt/team-share/nexus
nexus-settings import 30b6-f63d-9ad3-c973 --store /mnt/team-share/nexus -o got.json
nexus-settings import got.json --apply

# Home network: offer on one computer, fetch by code on another
nexus-settings serve --lan                       # computer A (Ctrl-C to stop)
nexus-settings import 30b6-f63d-9ad3-c973 --lan -o got.json   # computer B
nexus-settings code --qr                         # offline code + QR in the terminal

# Advanced: full settings with keys, through a P2P-AI gateway in keys mode, 128-bit code
export NEXUS_SETTINGS_PASSPHRASE='a long passphrase you share by phone'
export NEXUS_SHARE_RELAY_KEY='…'          # from your key store
nexus-settings share --profile full --include-secrets --bits 128 --relay https://gw.example.net
echo "$REVOKE_TOKEN" | nexus-settings revoke 30b6-f63d-9ad3-c973-… --relay https://gw.example.net
```

## Development check script

`scripts/real/settings_share_e2e.sh GATEWAY NEXUS-SETTINGS NEXUS-DEVELOP` (not shipped) seeds a data folder,
exports it, starts two P2P-AI gateways on loopback (`open` and `keys` mode, random admin key) and checks share,
use limits, revoke, passphrases, relay keys, single-use preview + apply, and that shares survive a gateway restart
with `GATEWAY_SETTINGS_SHARES_DIR` (no plaintext on disk). Exit code 0 when all checks pass.
