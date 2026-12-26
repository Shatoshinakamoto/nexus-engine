# `nexus-mesh.toml` (private knowledge mesh)

Read by `crates/nexus-mesh/src/config.rs` (`MeshConfig::load`). Feature page:
[features/knowledge-mesh.md](../features/knowledge-mesh.md). CAP-201, 203, 207, 208, 209, 220, 221, 224.

- **Location:** `<models_dir>/.nexus-mesh/nexus-mesh.toml` for the runtime (the CLI takes `--dir`).
- **Format:** TOML, max 256 KiB. Unknown keys are errors (strict parsing, CWE-20).
- **Load order:** one file, no layering. Read fresh on every CLI command and every HTTP request, so
  edits apply at once (no restart). `POST /v1/nexus/mesh/config` validates and writes it atomically.
- **Secrets:** none in this file. The namespace master key comes from `NEXUS_MESH_MASTER_KEY` (64 hex)
  or the owner-only file `master.key`; the node key is `identity.pk8`.

## Keys

| Key | Type | Default | Allowed | Req. | Description | Security impact / recommended |
|---|---|---|---|---|---|---|
| `enabled` | bool | `false` | | no | master switch | keep false until peers and namespaces are set (NIST CM-7) |
| `node.label` | string | `nexus-node` | <= 64 chars | no | display name | not used for trust |
| `node.trusted_cluster_ca_pubkey` | hex | | 64 lower-case hex | **yes** | the team's offline CA key | pinning: only certificates from this key are accepted (IA-5(2)); keep the CA key offline |
| `node.max_guest_hours` | int | 8 | 1..=168 | no | longest guest grant | short is safer (CAP-228) |
| `node.key_protection` | string | `file` | `file`, `tpm` | no | where the mesh master key is kept (CAP-236) | `tpm`: master key wrapped to a non-exportable TPM 2.0 ECDH P-384 key (P-256 if the TPM refuses P-384) through the Windows Platform Crypto Provider: ephemeral ECDH + HKDF-SHA-384 + AES-256-GCM, stored as `master.key.tpm` (format `NXTW2`); needs a build with `--features tpm` on Windows, otherwise the node refuses to open (`hardware_key_unavailable`, fail closed). Recommended `tpm` where available (NIST SC-12, SC-28; SP 800-56A/56C, SP 800-38D) |
| `transport.kind` | string | `quic_tls13` | `quic_tls13`, `noise_ik` | no | transport | `noise_ik` = Noise_IK_25519_ChaChaPoly_SHA256 with Ed25519 certificate binding (live sync, consultation, sweeps). Other values refused (`bad_transport`) |
| `transport.bind_addr` | socket addr | `127.0.0.1:19443` | | no | listen address | loopback by default; LAN only on trusted networks |
| `peers[].node_pubkey` | hex | | 64 hex, unique | yes per entry | peer key | only listed keys can be named in namespaces (AC-3) |
| `peers[].addr` | socket addr | none | | no | where to reach the peer | use RFC 1918 / VPN addresses only |
| `peers[].label` | string | none | | no | display | |
| `peers[].noise_pubkey` | hex | none | 64 hex | no (yes to dial it over `noise_ik`) | the peer's static X25519 key (`noise.key` public half) | pinned out of band like the Ed25519 key; a wrong key makes the handshake fail (`bad_peer_noise_pubkey` when malformed) |
| `namespaces.<name>` | table | | name `[a-z0-9][a-z0-9-]{0,62}`, <= 64 | no | one namespace | each has its own AES-256-GCM key |
| `namespaces.<name>.peers` | hex list | `[]` | listed peers | no | allow-list | deny by default (AC-3) |
| `namespaces.<name>.subscribe_tags` | list | `[]` (all) | tags `[a-z0-9][a-z0-9_.+-]{0,31}`, <= 64 | no | pull only these tags (CAP-224) | narrow lists reduce exposure and disk use |
| `namespaces.<name>.allow_export` | bool | `false` | | no | may this node publish capsules from it | false for sensitive namespaces (AC-4) |
| `namespaces.<name>.cross_tenant` | bool | `false` | | no | exports leave the tenant | then capsules with cells need a DP receipt |
| `airlock.require_pii_scrub` | bool | `true` | must be true | no | mandatory scrubber | false is refused |
| `airlock.require_secret_entropy_scan` | bool | `true` | must be true | no | mandatory secret scan | false is refused |
| `airlock.entropy_threshold_bits` | float | 4.0 | 3.0..=5.5 | no | entropy cut-off | lower catches more, with more false positives |
| `airlock.block_raw_conversation_logs` | bool | `true` | must be true | no | CAP-208 | false is refused |
| `airlock.strip_code_literals` | bool | `true` | | no | replace string literals >= 8 chars in code | keep true |
| `airlock.workspace_roots` | list | `[]` | <= 32, each <= 512 chars | no | rewritten to `<workspace>` | list every project root |
| `quarantine.min_heldout_benchmark_delta` | float | 0.0 | finite | no | capsule gate | >= 0 means no regression allowed |
| `quarantine.max_perplexity_regression` | float | 0.002 | >= 0 | no | capsule gate | |
| `quarantine.min_peer_trust` | float | 0.2 | 0..=1 | no | reputation floor (CAP-221) | |
| `sync.windows` | list | `[]` (always) | `HH:MM-HH:MM`, <= 16, may wrap midnight | no | when replication may run | |
| `sync.max_kbps` | int | 0 (unlimited) | | no | bandwidth cap | |
| `sync.interfaces` | list | `[]` (= lan) | `lan`, `vpn`, `any` | no | allowed interface kinds | avoid `any` |
| `sync.max_delta_rows` | int | 10000 | 1..=1000000 | no | items per delta | bounds memory (CWE-400) |
| `privacy.max_epsilon` | float | 8.0 | (0, 16] | no | DP budget for cross-tenant capsules | lower is more private |

## Example (placeholders only)

```toml
enabled = true                       # opt in

[node]
label = "workstation"
trusted_cluster_ca_pubkey = "<64 hex of the team CA public key>"
max_guest_hours = 8
key_protection = "file"              # "tpm" on a Windows build with --features tpm

[transport]
kind = "noise_ik"                    # live mesh link; "quic_tls13" = bundles / HTTP only
bind_addr = "127.0.0.1:19443"        # loopback until a LAN link is wanted

[[peers]]
node_pubkey = "<64 hex>"
addr = "192.0.2.20:19443"            # documentation address
noise_pubkey = "<64 hex of the peer's noise.key public half>"
label = "nas"

[namespaces.team-security-core]
peers = ["<64 hex>"]
subscribe_tags = ["rust", "cwe"]
allow_export = true

[namespaces.personal-homelab]
peers = []                           # nobody else

[airlock]
entropy_threshold_bits = 4.0
workspace_roots = ["/srv/projects"]

[quarantine]
min_heldout_benchmark_delta = 0.0
max_perplexity_regression = 0.002
min_peer_trust = 0.2

[sync]
windows = ["02:00-06:00"]
max_kbps = 2048
interfaces = ["lan"]

[privacy]
max_epsilon = 8.0
```
