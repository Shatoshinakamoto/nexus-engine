# `nexus-mesh` command

The command line of the private knowledge mesh ([features/knowledge-mesh.md](../features/knowledge-mesh.md)).
Source: `crates/nexus-mesh/src/bin/nexus_mesh.rs`. Build: `cargo build --release -p nexus-mesh`.

**Synopsis:** `nexus-mesh <subcommand> [flags]`

**Privileges:** a normal user account. Never run it as root: key files are created for the current user only, 0600 on
Linux and macOS, and with an access list that names only this account on Windows (since 2026-12-26). When the system
refuses to set this, the command writes no key and ends with `key_permissions` (CWE-732).
**Two limits on Windows:** other files (certificates, bundles, approvals, `nexus-mesh.toml`) keep the permissions of
their folder, because many of them are made to be handed on. A key file from an older version keeps the permissions that
it had; this command gives such a file to your account alone:
`icacls "PATH\TO\master.key" /inheritance:r /grant:r "%USERNAME%:F"`. If other accounts could read the folder before,
they may have a copy: start a new mesh folder with new keys instead (a new `master.key` cannot open the old store).

**Output:** JSON on stdout. **Errors:** `error: <code>` on stderr (codes in the feature page).
**Exit codes:** 0 ok, 1 error, 2 usage error (clap).

**Environment:** `NEXUS_MESH_MASTER_KEY` (64 hex, overrides `master.key`), `NEXUS_MESH_PASSPHRASE`
(for `brain-export` / `brain-restore`; never a flag, because flags show in process lists, CWE-214).

| Subcommand | Flags (all long form, no short forms) | Does | Security notes |
|---|---|---|---|
| `keygen` | `--out PATH` | new Ed25519 key (node or CA), prints public key | refuses to overwrite; keep the CA key offline |
| `pubkey` | `--key PATH` | prints a key file's public key | |
| `noise-pubkey` | `--dir DIR` | creates `DIR/noise.key` once (owner-only) and prints its X25519 public key for peers' `noise_pubkey` (added 2026-12-08) | prints only the public half; pin it out of band like the Ed25519 key |
| `cert` | `--ca-key PATH --node-pubkey HEX --namespaces a,b [--label S] [--allow-export] [--guest] [--days N=90 (1..=397)] --out PATH` | CA-signed node certificate | `--allow-export` is ignored for `--guest`; short lifetimes are safer |
| `check` | `--dir DIR` | validates `nexus-mesh.toml`, prints digest, namespaces, peer count | |
| `status` | `--dir DIR` | counts, per-namespace roots, reputations | |
| `audit` | `--dir DIR [--limit N=50]` | verifies the hash chain, prints the tail | keep the last hash elsewhere to detect truncation |
| `revoke` | `--dir DIR --peer HEX [--ca-key PATH] [--reason S]` | tombstones a peer; with `--ca-key` the tombstone is mesh-wide | without the CA key the effect is local only (by design) |
| `export-bundle` | `--dir DIR --namespace NS [--since ROOT] --out FILE` | signed `.nxbundle` (incremental with `--since`) | items stay encrypted with the namespace key |
| `import-bundle` | `--dir DIR --in FILE` | imports through quarantine | rows are accepted on scrubber + receipt checks only (see limits) |
| `inspect-bundle` | `--in FILE` | checks the signature, prints the header | works on a relay without keys |
| `inspect-skill` | `--in FILE` | verifies a `.nxskill`, prints its manifest | |
| `preview-skill` | `--in FILE` | CAP-215: prints every line the capsule would export (`+ kind text`, diff style) and the preview digest on stderr; JSON summary on stdout | control characters in claims are shown as `?` (CWE-150) |
| `approve-skill` | `--in FILE --key PATH [--confirm PREFIX] --out FILE` | CAP-215: shows the preview, then signs an Ed25519 approval over the capsule id + digest with `--key` and writes it as JSON | default deny: `--confirm` (or the terminal prompt) must be the digest's first 12 characters, so only a preview that was shown is signed; the approval only matches this exact capsule |
| `brain-export` | `--dir DIR --out FILE` | encrypted `.nxbrain` backup | file contains the master and node keys, encrypted |
| `brain-restore` | `--in FILE --dir DIR` | restores into an empty folder | refuses to overwrite |

## Examples

```bash
# Basic: create a node key and check the config.
nexus-mesh keygen --out mesh/identity.pk8
nexus-mesh check --dir mesh
# Common: weekly sneakernet update for an air-gapped lab.
nexus-mesh export-bundle --dir mesh --namespace team --since "$(cat last-root)" --out week.nxbundle
# Advanced: mesh-wide revocation signed by the CA, then a backup.
nexus-mesh revoke --dir mesh --peer <hex> --ca-key /media/offline/ca.pk8 --reason compromised
NEXUS_MESH_PASSPHRASE="$(pass show nexus/brain)" nexus-mesh brain-export --dir mesh --out me.nxbrain
```
