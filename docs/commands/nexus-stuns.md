# `nexus-stuns`: NEXUS public STUN server, rendezvous directory, relay and server-list signer

Feature: [`features/peer-swarm.md`](../features/peer-swarm.md). Plan row: `SWM-2` in
[`roadmap/PEER-SWARM-PLAN.md`](../roadmap/PEER-SWARM-PLAN.md). Source: `crates/nexus-swarm/src/bin/nexus-stuns.rs`.
Image: [`deploy/nexus-stuns/Containerfile`](../../deploy/nexus-stuns/Containerfile).

`nexus-stuns` is NEXUS's own server, separate from the P2P-AI network (`SWM-D1`). It answers STUN Binding requests
(RFC 8489) so nodes learn their public address. It can also run a rendezvous directory, where swarm nodes register
their own signed adverts and look up peers, and a relay (`SWM-12`) for nodes that cannot connect directly. The relay
only copies bytes of the nodes' own end-to-end TLS 1.3 sessions, so it cannot read them. It also signs and verifies
the NEXUS server list.

```text
nexus-stuns serve [--listen ADDR]... [--rate N] [--burst N] [--global-rate N] [--global-burst N]
                  [--stats-every SECS] [--rendezvous-listen ADDR --key FILE]
                  [--relay-listen ADDR --key FILE [--relay-kbps N] [--relay-max-mb N] [--relay-per-node N]
                   [--relay-max N]] [--lab]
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
  - `{"event":"listening","stun":[...],"rendezvous":{"pin":"<node id>@ip:port"}|null,"relay":{"pin":...,
    "node_kbps":...,"max_mb_per_splice":...,"splices_per_node":...,"max_splices":...}|null,"lab":bool}` at start;
  - `{"event":"alive","t":...}` every `--stats-every` seconds;
  - `{"event":"stopped","answered":...,"dropped_*":...,"relay":{"listeners","active_splices","splices",
    "refused_quota","not_found","cut_byte_cap","bytes_forwarded","bad_requests"}|null}` with the counters at shutdown,
    one line for each `--listen` address.
- `identity` and `list` write JSON on stdout.

## `serve`

| Option | Type | Default | Allowed | What it does | Security impact |
|---|---|---|---|---|---|
| `--listen` | `IP:PORT`, repeatable | `0.0.0.0:3478` | up to 4 | UDP addresses for STUN | Expose only what you need; add `[::]:3478` for IPv6. An IPv6 address takes IPv6 traffic only, so IPv4 and IPv6 can use the same port and each needs its own `--listen` |
| `--rate` | number | `10` | > 0 | Requests per second per source prefix (/24 IPv4, /48 IPv6), for each `--listen` address | Lower = less reflection use per network (CWE-406) |
| `--burst` | number | `20` | ≥ 1 | Burst per source prefix | |
| `--global-rate` | number | `5000` | > 0 | Requests per second for one `--listen` address, all sources together | Caps outgoing traffic under a flood (CWE-770). Every address counts for itself, so with IPv4 and IPv6 the server can answer up to twice this number |
| `--global-burst` | number | `10000` | ≥ 1 | Burst for one `--listen` address, all sources together | |
| `--stats-every` | seconds | `60` | ≥ 1 | How often to print the `alive` line | |
| `--rendezvous-listen` | `IP:PORT` | off | | Runs the rendezvous directory on this UDP port (QUIC + TLS 1.3) | Opt-in. The server learns which nodes are in which swarms. A node may register only its own advert, and lookups are capped (CWE-290, CWE-400) |
| `--relay-listen` | `IP:PORT` | off | | Runs the relay on this UDP port (QUIC + TLS 1.3). Needs `--key` | Opt-in. Forwards ciphertext only, but learns which nodes talk and how much; uses bandwidth, so set the quotas below |
| `--relay-kbps` | integer kbit/s | `16777` (2 MiB/s) | 1 to 10,000,000 | Bytes per second one node may send through the relay | Caps what one node can cost the operator (CWE-770) |
| `--relay-max-mb` | integer MiB | `1024` | 1 to 1,048,576 | Bytes one splice may carry before it is cut | Caps one session (CWE-770) |
| `--relay-per-node` | integer | `8` | 1 to 1,000 | Splices open at once involving one node | Stops one node taking every slot (CWE-770) |
| `--relay-max` | integer | `1000` | 1 to 100,000 | Splices open at once in total | Caps memory and bandwidth (CWE-400) |
| `--key` | path | none | | Server key for rendezvous and relay mode (Ed25519). Created on first use: folder mode 0700, file mode 0600, never overwritten | Keep it on a private volume. Its node id goes into users' `rendezvous` entries, which pin it (CWE-295) |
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
# Build (from the repository root; podman or docker). The nexus-database repository must lie beside this one.
podman build --build-context nexus-database=../nexus-database -f deploy/nexus-stuns/Containerfile -t nexus-stuns:dev .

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

`--build-context nexus-database=../nexus-database` gives the build a second folder. Cargo reads the manifest of every crate
in the workspace, also when it builds only this one, and two crates name `nxdb` from the
[nexus-database](https://github.com/Shatoshinakamoto/nexus-database) repository. Always pass it: without it the build looks for
an image called `nexus-database` on a public registry, where a stranger could take that name (CWE-427). Nothing from that
folder is compiled into `nexus-stuns`. The other flags are described in the
[podman build manual](https://docs.podman.io/en/latest/markdown/podman-build.1.html).

The image was built and these three commands were run on 2026-12-22, with Docker
([test run](../../HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/RUN.md)). A run with rootless Podman has not been done yet.

On OpenShift the image fits `restricted-v2`: it uses a non-root numeric UID, needs no capabilities and works with a
read-only root filesystem. Use a UDP `Service`.

Image security settings (also commented in the Containerfile):
- Base images are pinned by digest: `rust:1.100.1-bookworm` for the build, `ubi9/ubi-micro` 9.9 (build 1797409667 of
  2026-12-16) to run. A digest does not get updates by itself, and nothing reports a newer UBI build yet: look for one when
  you raise the Rust image. This command shows the newest build and its digest:
  `docker buildx imagetools inspect registry.access.redhat.com/ubi9/ubi-micro:latest`.
- UBI micro has no package manager and no download tool. It does contain `bash` and the basic file commands (coreutils), so
  the other settings below still matter if someone breaks into the server.
- The builder is the official image of the Rust release that
  [`rust-toolchain.toml`](../configuration/rust-toolchain.md) pins. The build stops when the image brings another compiler,
  and [`scripts/rust_toolchain.py`](rust-toolchain.md) compares both files in CI and once a week.
- The binary is static (musl) and read-only.
- The service runs as user 10001.
- The only writable path is `/var/lib/nexus-stuns`, mode 0700.

## Examples

```sh
# Basic: local test (lab mode answers loopback; never use --lab on a public host).
nexus-stuns serve --lab --listen 127.0.0.1:3478

# Common: public STUN on the default port.
nexus-stuns serve

# Advanced: rendezvous and a relay with tighter quotas (both use the same server key, separate UDP ports).
nexus-stuns serve --rendezvous-listen 0.0.0.0:3479 --relay-listen 0.0.0.0:3480 --key ~/nexus-server/identity.pk8 \
  --relay-kbps 8000 --relay-max-mb 512 --relay-per-node 4
# Users add the printed relay pin to "relays" in swarm.json.

# Advanced: sign a list with the offline key, then check it.
nexus-stuns identity --key ~/nexus-list-key/identity.pk8
nexus-stuns list sign --key ~/nexus-list-key/identity.pk8 --seq 2 --days 30 \
  --stun stun1.example.org:3478 --rendezvous <node id>@rv1.example.org:3479 > nexus-servers.json
nexus-stuns list verify --signer <list key id> nexus-servers.json
```
