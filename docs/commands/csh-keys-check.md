# `csh_keys_check.sh`: Windows line endings, the publisher key and the swarm folder on a real runtime (CSH-PC-3b, SWM-20)

`scripts/real/csh_keys_check.sh` starts a real `nexus-runtime` six times and uses the real `nexus-share` tool to
check four fixes of 2026-12-22 (see [features/community-sharing-hub.md](../features/community-sharing-hub.md),
sections 4b, 4d and 4e): a skill with Windows line endings is accepted and signed byte for byte; a runtime that is
told to use its own key folder and its own peer swarm folder never touches the usual ones; and the hub status names
the access key that is really used. Security references: CWE-345, CWE-353, CWE-636, CWE-668, CWE-732, CWE-200,
CWE-532, NIST AC-3, NIST SC-12.

## Synopsis

```
bash scripts/real/csh_keys_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN
```

Privileges: an ordinary user (never root). No GPU. No network beyond loopback port 18438: the run switches the peer
swarm on in its own settings, so `NEXUS_SWARM_NETWORK=0` keeps the swarm's network off for every runtime it starts,
and the hub address it saves (`hub.example.org`) is never contacted. Everything is written to a private temporary
folder that is removed on exit; `HOME` points into that folder for the run, so your own keys, settings and packages
are not touched. The management token and the two hub access keys are random, made for the run and never printed. The
private keys the run makes are never printed either: only SHA-256 digests of the key files are compared.

## Arguments and variables

| Name | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `NEXUS_RUNTIME_BIN` | path | required | a built `nexus-runtime` (debug is fine) | the runtime under test | it is started with `serve` on loopback only |
| `NEXUS_SHARE_BIN` | path | required | a built `nexus-share` | packs with `--key-dir`, verifies and installs the packages | none |

The script takes no flags and reads no variable of yours. It sets `NEXUS_SHARE_KEY_DIR`, `NEXUS_SWARM_SETTINGS` and
`NEXUS_SHARE_HUB_KEY` for the runtimes it starts (not set, a value, empty). It needs `bash`, `curl`, `python3`
(standard library only) and the usual core utilities (`mktemp`, `sha256sum`, `stat`, `find`, `diff`, `cmp`, `od`,
`grep`, `ln`, `seq`).

## What it checks

1. **Fixtures**: one skill written three times: with a byte order mark and CRLF line endings (as a Windows editor
   saves it), with CRLF only (as git on Windows checks it out) and with LF; two broken CRLF skills (no
   description, header never closed); a one-file prompt.
2. **What the person already has**: `nexus-share pack --key-dir ~/.nexus/share-keys` makes the usual key, and
   `nexus-runtime swarm enable --accept` and `swarm identity` make a peer swarm that is on. The public key, the node
   id, the digests of the files and the folder listings are remembered.
3. **A runtime with nothing set**: it is the person's own peer (swarm on, usual node id); a hub with an access key is
   saved and the status says `saved`. The review of the skill with mark and CRLF lists both files and finds nothing to
   remove; the pack is signed with the key the person already has; `nexus-share install` accepts it (install runs
   the skill check again) and the installed files equal the source byte for byte, the mark and CRLF included; a
   hybrid (Ed25519 + ML-DSA-65) pack of the CRLF skill verifies; both broken skills are still refused as
   `bad_skill`; the key file is unchanged after use.
4. **The command-line tool**: `nexus-share pack` accepts the same skill and keeps the bytes; the CRLF and the LF
   skill get different addresses (nothing is normalised); both broken skills are refused.
5. **A runtime with its own folders** (`NEXUS_SHARE_KEY_DIR` and `NEXUS_SWARM_SETTINGS`, what NEXUS Desktop sets for
   a `--nexus-data-dir` copy). Keys: the pack is signed with a new key; that key is in the named folder, key file mode
   600 and folder mode 700; the usual key file has the same digest, and the usual folder the same names, modes and
   file digests as before; a second, hybrid pack uses the copy's key again and puts its ML-DSA-65 key into the
   copy's folder too; the copy's key folder cannot be published (`source_not_allowed`). Swarm: the new folder has mode
   700; the swarm is off, there is no node id and nobody accepted the consent text; turning it on asks for the
   consent although the usual folder has it; no hub, no hub key and none of the person's packages are there; new
   packages go into the copy's folder; the copy's node id is a new one, its key file mode 600; and the usual
   `swarm.json` and `swarm/` have the same names, modes and digests as before.
6. **Keeping the old folder**: a copy whose `peer-swarm` folder is a link to the usual one is the person's own peer
   again, with the saved hub key. This is the way described in
   [claude-rust.md](claude-rust.md#a-copy-with-its-own-data-folder).
7. **Empty, unusable and good values**: with `NEXUS_SHARE_KEY_DIR=`, `NEXUS_SWARM_SETTINGS=` and
   `NEXUS_SHARE_HUB_KEY=` the runtime uses the usual key, the usual swarm folder and the saved hub key (status
   `saved`); with an unusable hub key the status is `invalid` and the saved key is not used instead; with a good one it
   is `environment`. The status and the log never hold a hub key, the key from the environment is not written to disk,
   and the log names no key file and holds no token.

## Exit codes and output

- `0` and a last line `PASS`: every check passed (59 checks). Each check prints `ok <name>`; the line before
  `PASS` is the `nexus-share` version.
- `1`: the first failed check prints `FAIL <name>: <answer>` and the script stops.

## Examples

```bash
# Basic: debug builds.
cargo build -p nexus-runtime --bin nexus-runtime -p nexus-share --bin nexus-share
bash scripts/real/csh_keys_check.sh target/debug/nexus-runtime target/debug/nexus-share

# Common: optimised builds, after a release build.
bash scripts/real/csh_keys_check.sh target/release/nexus-runtime target/release/nexus-share

# Advanced: keep the output as a record (see docs/commands/history-test.md).
python3 scripts/history_test.py run --area share --kind e2e --machine cloud --title "Key folder gate" \
  -- bash scripts/real/csh_keys_check.sh target/debug/nexus-runtime target/debug/nexus-share
```

## Troubleshooting

- `FAIL nexus-share installs it ...: error: bad_skill`: the `nexus-share` binary is older than 2026-12-22 (it
  refuses CRLF skills on install as well as on pack). Build both binaries from the same commit. This is also how
  the gate was shown to catch the old behaviour: run with a `nexus-share` built from commit `a9c3d75e`, it stops at
  this line with exit code 1.

- `FAIL the copy's swarm folder is made for its owner only`: the `nexus-runtime` binary is older than plan row `SWM-20`
  (it leaves a new settings folder with the permissions of its parent), or the temporary folder does not keep Unix
  modes (see below).
- Port 18438 is in use: stop the other program, or wait for an earlier run of this script to end.
- `FAIL the runtime did not start`: run the binary by hand
  (`nexus-runtime serve --models-dir <empty folder> --port 18438`) to see why, then run the script again.
- `FAIL the new key is in the named folder, owner-only`: the file system does not keep Unix modes (some network
  and FAT mounts). Run the script with its temporary folder on a local disk (`TMPDIR=/var/tmp`).
- The script is written for Linux (GNU `stat` and `find`). On Windows the key is protected by an owner-only
  access list instead of a mode; the PC check of this fix looks at that (see the feature page, section 8).

Test evidence: see the CSH-PC-3b entry in section 8 of the feature page.
