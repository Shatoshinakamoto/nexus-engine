# `nexus-stuns`: NEXUS public STUN server, rendezvous directory and server-list signer

Feature: [`features/peer-swarm.md`](../features/peer-swarm.md). Plan row: `SWM-2` in
[`roadmap/PEER-SWARM-PLAN.md`](../roadmap/PEER-SWARM-PLAN.md). Source: `crates/nexus-swarm/src/bin/nexus-stuns.rs`.
Image: [`deploy/nexus-stuns/Containerfile`](../../deploy/nexus-stuns/Containerfile).

`nexus-stuns` is NEXUS's own server, separate from the P2P-AI network (`SWM-D1`). It answers STUN Binding requests
(RFC 8489) so nodes learn their public address. It can also run a rendezvous directory, where swarm nodes register
their own signed adverts and look up peers. It also signs and verifies the NEXUS server list.

```text
nexus-stuns serve [--listen ADDR]... [--rate N] [--burst N] [--global-rate N] [--global-burst N]
                  [--stats-every SECS] [--rendezvous-listen ADDR --key FILE] [--lab]
nexus-stuns identity --key FILE
nexus-stuns list sign --key FILE --seq N --days N [--stun HOST:PORT]... [--rendezvous ID@HOST:PORT]...
nexus-stuns list verify --signer HEX FILE
```

**Privileges:** a normal, unprivileged user. Ports 3478 and 3479 are above 1023, so no capability is needed. The
image runs as UID 10001 with every capability dropped. Never run it as root.

**Environment variables:** none.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | done, or stopped cleanly by SIGTERM / Ctrl-C |
| 1 | bad arguments, a port that cannot be bound, an unreadable key or list, or a list that fails verification; one line on stderr |

**Output:**
- `serve` writes JSON lines on stderr, and never writes peer addresses or request contents:
  - `{"event":"listening","stun":[...],"rendezvous":{"pin":"<node id>@ip:port"}|null,"lab":bool}` at start;
  - `{"event":"alive","t":...}` every `--stats-every` seconds;
  - `{"event":"stopped","answered":...,"dropped_*":...}` with the counters at shutdown.
- `identity` and `list` write JSON on stdout.

## `serve`

| Option | Type | Default | Allowed | What it does | Security impact |
|---|---|---|---|---|---|
| `--listen` | `IP:PORT`, repeatable | `0.0.0.0:3478` | up to 4 | UDP addresses for STUN | Expose only what you need; add `[::]:3478` for IPv6 |
| `--rate` | number | `10` | > 0 | Requests per second per source prefix (/24 IPv4, /48 IPv6) | Lower = less reflection use per network (CWE-406) |
| `--burst` | number | `20` | ≥ 1 | Burst per source prefix | |
| `--global-rate` | number | `5000` | > 0 | Requests per second for the whole server | Caps outgoing traffic under a flood (CWE-770) |
| `--global-burst` | number | `10000` | ≥ 1 | Global burst | |
| `--stats-every` | seconds | `60` | ≥ 1 | How often to print the `alive` line | |
| `--rendezvous-listen` | `IP:PORT` | off | | Runs the rendezvous directory on this UDP port (QUIC + TLS 1.3) | Opt-in. The server learns which nodes are in which swarms. A node may register only its own advert, and lookups are capped (CWE-290, CWE-400) |
| `--key` | path | none | | Server key for rendezvous mode (Ed25519). Created on first use: folder mode 0700, file mode 0600, never overwritten | Keep it on a private volume. Its node id goes into users' `rendezvous` entries, which pin it (CWE-295) |
| `--lab` | flag | off | | Answers private and loopback sources and accepts loopback peers | **Dangerous. INSECURE — DEV ONLY.** It turns off the public-source filter that stops the server being used against LAN hosts (CWE-406) |

In the default public mode:
- Requests from private, loopback and reserved sources are dropped.
- An answer is never more than 24 bytes larger than its request.
- Errors get no answer at all.

## `identity`

Creates the key at `--key` if it does not exist and prints `{"node_id": "<64 hex>"}`. A rendezvous entry in a user's
`swarm.json` is `<node id>@host:port`.

## `list sign` / `list verify`

These sign and verify the NEXUS server list. The format is in [`files/nexus-stun-servers.md`](../files/nexus-stun-servers.md).

| Option | Type | Default | What it does |
|---|---|---|---|
| `--key` | path | required | The list key. It must already exist (`identity` creates one); signing never creates one. Keep it offline |
| `--seq` | integer | `0` | Sequence number. Raise it with every new list; verifiers keep the highest seen |
| `--days` | integer | `30` | Validity in days (at most 90) |
| `--stun` | `host:port`, repeatable | none | STUN entries, at most 16 |
| `--rendezvous` | `id@host:port`, repeatable | none | Rendezvous entries, at most 16 |
| `--signer` | 64 hex | required (verify) | The pinned list key; a list from any other key is refused |

## Container image

```sh
# Build (from the repository root; podman or docker).
podman build -f deploy/nexus-stuns/Containerfile -t nexus-stuns:dev .

# Basic: STUN only, rootless, read-only root, no capabilities, UDP 3478 only.
podman run -d --name nexus-stuns --read-only --cap-drop=ALL --security-opt no-new-privileges \
  -p 3478:3478/udp nexus-stuns:dev

# Common: STUN on IPv4 and IPv6 with stricter per-network limits.
podman run -d --read-only --cap-drop=ALL --security-opt no-new-privileges -p 3478:3478/udp \
  nexus-stuns:dev serve --listen 0.0.0.0:3478 --listen [::]:3478 --rate 5 --burst 10

# Advanced: add the rendezvous directory on UDP 3479; the key lives on a named volume.
podman volume create nexus-stuns-key
podman run -d --read-only --cap-drop=ALL --security-opt no-new-privileges \
  -p 3478:3478/udp -p 3479:3479/udp -v nexus-stuns-key:/var/lib/nexus-stuns:Z \
  nexus-stuns:dev serve --listen 0.0.0.0:3478 --rendezvous-listen 0.0.0.0:3479 --key /var/lib/nexus-stuns/identity.pk8
podman logs nexus-stuns 2>&1 | head -1        # the "pin" to publish in the signed list
```

On OpenShift the image fits `restricted-v2`: it uses a non-root numeric UID, needs no capabilities and works with a
read-only root filesystem. Use a UDP `Service`.

Image security settings (also commented in the Containerfile):
- Base images are pinned by digest: `rust:1.90-bookworm` for the build, `ubi9/ubi-micro` 9.9 to run. UBI micro has no
  shell and no package manager.
- The binary is static (musl) and read-only.
- The service runs as user 10001.
- The only writable path is `/var/lib/nexus-stuns`, mode 0700.

## Examples

```sh
# Basic: local test (lab mode answers loopback; never use --lab on a public host).
nexus-stuns serve --lab --listen 127.0.0.1:3478

# Common: public STUN on the default port.
nexus-stuns serve

# Advanced: sign a list with the offline key, then check it.
nexus-stuns identity --key ~/nexus-list-key/identity.pk8
nexus-stuns list sign --key ~/nexus-list-key/identity.pk8 --seq 2 --days 30 \
  --stun stun1.example.org:3478 --rendezvous <node id>@rv1.example.org:3479 > nexus-servers.json
nexus-stuns list verify --signer <list key id> nexus-servers.json
```
